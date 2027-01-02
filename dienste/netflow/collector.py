# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

import os, socket, struct, time, signal, sys
from datetime import datetime, timezone
from opensearchpy import OpenSearch, helpers

LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "2055"))
OS_HOST     = os.getenv("OS_HOST", "opensearch")
OS_PORT     = int(os.getenv("OS_PORT", "9200"))
INDEX       = os.getenv("INDEX_NAME", "ndr-flow")

client = OpenSearch(hosts=[{"host": OS_HOST, "port": OS_PORT}],
                    use_ssl=False, verify_certs=False, timeout=30)

MAPPING = {"properties": {
    "@timestamp":  {"type": "date"},
    "ingested_at": {"type": "date"},
    "exporter_ip": {"type": "ip"},
    "flow_type":   {"type": "keyword"},
    "src_ip":      {"type": "ip"},
    "dst_ip":      {"type": "ip"},
    "src_port":    {"type": "integer"},
    "dst_port":    {"type": "integer"},
    "protocol":    {"type": "keyword"},
    "bytes":       {"type": "long"},
    "packets":     {"type": "long"},
    "direction":   {"type": "keyword"},
    "src_mac":     {"type": "keyword"},
    "dst_mac":     {"type": "keyword"},
    "vlan_src":    {"type": "integer"},
    "vlan_dst":    {"type": "integer"},
    "tcp_flags":   {"type": "keyword"},
    "app_id":      {"type": "integer"},
    "sampling":    {"type": "integer"},
    "raw_version": {"type": "integer"},
    "flow_time_source": {"type": "keyword"},
}}

def ensure_index():
    if client.indices.exists(index=INDEX):
        client.indices.put_mapping(index=INDEX, body=MAPPING)
        return
    client.indices.create(index=INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": MAPPING})
    print(f"[init] Index {INDEX} angelegt", flush=True)

# --- NetFlow v9 / IPFIX Parser ---
PROTO = {1:"icmp", 6:"tcp", 17:"udp", 47:"gre", 50:"esp", 51:"ah", 58:"icmpv6", 132:"sctp"}

# Feld-IDs die wir verstehen (v9 und IPFIX teilen die meisten)
FIELD_NAMES = {
    1: "bytes", 2: "packets", 4: "protocol", 5: "tos", 6: "tcp_flags",
    7: "src_port", 8: "src_ip", 9: "src_mask", 10: "input_snmp",
    11: "dst_port", 12: "dst_ip", 13: "dst_mask", 14: "output_snmp",
    15: "next_hop", 16: "src_as", 17: "dst_as", 21: "last_switched",
    22: "first_switched", 27: "src_ip6", 28: "dst_ip6", 29: "src_mask6",
    30: "dst_mask6", 32: "icmp_type", 48: "flow_sampler_id",
    56: "src_mac", 57: "dst_mac", 58: "vlan_src", 59: "vlan_dst",
    60: "ip_version", 61: "direction", 62: "next_hop6",
    80: "dst_mac", 95: "app_id", 136: "flow_end_reason", 148: "flow_id",
    150: "flow_start_ms", 209: "template_id",
    151: "flow_end_ms", 152: "flow_start_us", 153: "flow_end_us",
    176: "icmp_type_ipfix", 225: "post_nat_src_ip", 226: "post_nat_dst_ip",
    227: "post_nat_src_port", 228: "post_nat_dst_port",
}

SIZES = {
    1:4, 2:4, 4:1, 5:1, 6:1, 7:2, 8:4, 9:1, 10:4, 11:2, 12:4, 13:1, 14:4,
    15:4, 16:4, 17:4, 21:4, 22:4, 27:16, 28:16, 29:1, 30:1, 32:2, 48:1,
    56:6, 57:6, 58:2, 59:2, 60:1, 61:1, 62:16, 95:4, 148:8,
    80:6, 136:1, 150:8, 151:8, 152:8, 153:8, 176:1, 209:4, 225:4, 226:4, 227:2, 228:2,
}

def ip_str(b):
    return ".".join(str(x) for x in b) if len(b) == 4 else ""

def ip6_str(b):
    try:
        return socket.inet_ntop(socket.AF_INET6, b)
    except Exception:
        return ""

def mac_str(b):
    return ":".join("%02x" % x for x in b) if len(b) == 6 else ""

def tcp_flags_str(v):
    names = [(0x01,"F"),(0x02,"S"),(0x04,"R"),(0x08,"P"),(0x10,"A"),(0x20,"U")]
    return "".join(n for bit,n in names if v & bit) or "-"

# -1: Template-Zwischenspeicher ueber Datagramme hinweg.

#
# Schluessel: (Exporter-IP, Observation Domain, Template-ID). Alterung
# 30 Minuten - so lange schickt jeder Exporter seine Templates neu.
_TEMPLATES = {}          # {(ip, domain, tid): (fields, zeit)}
_TEMPLATE_TTL = 30 * 60
_TEMPLATE_VERWORFEN = [0]


def _templates_fuer(exporter_ip, domain=0):
    """-1: Sicht auf den Speicher, nur fuer diesen Exporter und diese

    Observation Domain.

    Rueckgabe ist ein dict-artiges Objekt: der Parser kann unveraendert
    `templates[tid] = fields` und `templates[fs_id]` benutzen.
    """
    jetzt = time.time()
    for k in list(_TEMPLATES):
        if jetzt - _TEMPLATES[k][1] > _TEMPLATE_TTL:
            del _TEMPLATES[k]

    class _Sicht(dict):
        def __getitem__(self, tid):
            eintrag = _TEMPLATES.get((exporter_ip, domain, tid))
            if not eintrag:
                raise KeyError(tid)
            return eintrag[0]

        def __setitem__(self, tid, fields):
            _TEMPLATES[(exporter_ip, domain, tid)] = (fields, time.time())

        def __delitem__(self, tid):
            _TEMPLATES.pop((exporter_ip, domain, tid), None)

        def __contains__(self, tid):
            return (exporter_ip, domain, tid) in _TEMPLATES

        def get(self, tid, standard=None):
            return self[tid] if tid in self else standard

    return _Sicht()


def parse_netflow(data, exporter_ip):
    """Gibt Liste von Flow-Dicts zurück. Unterstützt v9 und IPFIX (v10)."""
    flows = []
    try:
        version = struct.unpack("!H", data[0:2])[0]
    except Exception:
        return flows

    # -1: GEMESSEN - `templates` lebte nur fuer EIN Datagramm.

    # NetFlow v9 und IPFIX senden Template und Daten oft getrennt; das
    # Datenpaket fand sein Template nicht und wurde still verworfen.
    # Jetzt global, mit Schluessel (Exporter, Domain, Template-ID) und
    # Alterung.
    templates = _templates_fuer(exporter_ip)

    if version == 9:
        try:
            count = struct.unpack("!H", data[2:4])[0]
            sysuptime = struct.unpack("!I", data[4:8])[0]
            unix_secs = struct.unpack("!I", data[8:12])[0]
        except Exception:
            return flows
        off = 20
        # -4: GEMESSEN - `for _ in range(count)` nahm den Headerwert

        # als Zahl der FLOWSETS. Der Header nennt aber die Zahl der
        # RECORDS. Ein Paket mit einem Set und drei Records brach damit
        # nach dem ersten Set ab.
        # Jetzt: bis zum Paketende, `count` ignorieren.
        while off + 4 <= len(data):
            flowset_id, fs_len = struct.unpack("!HH", data[off:off+4])
            # -6: GEMESSEN - fs_len wurde nicht geprueft. Bei 2

            # bewegte sich `off` rueckwaerts oder gar nicht.
            if fs_len < 4 or off + fs_len > len(data):
                break
            off += 4
            if flowset_id == 0:      # Template
                toff = off
                while toff + 4 <= off + fs_len - 4:
                    # -5: vor dem Unpack pruefen, ob vier Bytes da sind.

                    if toff + 4 > off + fs_len - 4:
                        break
                    tid, field_count = struct.unpack("!HH", data[toff:toff+4])
                    toff += 4
                    fields = []
                    for _f in range(field_count):
                        if toff + 4 > off + fs_len - 4:
                            fields = []      # abgeschnitten: Set verwerfen
                            break
                        fid, flen = struct.unpack("!HH", data[toff:toff+4])
                        toff += 4
                        fields.append((fid, flen))
                    if fields:
                        templates[tid] = fields
            elif flowset_id >= 256 and flowset_id in templates:
                fields = templates[flowset_id]
                roff = off
                if not fields:
                    break
                while roff + 4 <= off + fs_len - 4:
                    rec, verbraucht = _record(fields, data, roff,
                                              off + fs_len - 4)
                    if rec is None or verbraucht <= 0:
                        break
                    roff += verbraucht
                    flow = build_flow(rec, exporter_ip, "netflow_v9",
                                      v9_zeit=(unix_secs, sysuptime))
                    if flow: flows.append(flow)
            elif flowset_id >= 256:
                # -1: Datenpaket ohne Template - zaehlen, nicht

                # still verwerfen.
                _TEMPLATE_VERWORFEN[0] += 1
            off += fs_len - 4
    elif version == 10:  # IPFIX
        try:
            length = struct.unpack("!H", data[2:4])[0]
            export_time = struct.unpack("!I", data[4:8])[0]
            seq = struct.unpack("!I", data[8:12])[0]
        except Exception:
            return flows
        off = 16
        while off + 4 <= len(data):
            set_id, set_len = struct.unpack("!HH", data[off:off+4])
            if set_len < 4: break
            off += 4
            if set_id == 2:      # Template Set
                toff = off
                while toff + 4 <= off + set_len - 4:
                    tid, field_count = struct.unpack("!HH", data[toff:toff+4])
                    toff += 4
                    fields = []
                    for _f in range(field_count):
                        if toff + 4 > off + set_len - 4:
                            fields = []
                            break
                        fid, flen = struct.unpack("!HH", data[toff:toff+4])
                        toff += 4
                        # -7: GEMESSEN - bei gesetztem Enterprise-Bit

                        # folgt eine 4-Byte-Herstellerkennung, die NICHT
                        # uebersprungen wurde. Alle folgenden Felder waren
                        # damit verschoben.
                        if fid & 0x8000:
                            if toff + 4 > off + set_len - 4:
                                fields = []
                                break
                            toff += 4          # Enterprise-Nummer
                        fields.append((fid & 0x7FFF, flen))
                    if field_count == 0:
                        # IPFIX: Template mit 0 Feldern ist ein Widerruf.
                        try:
                            del templates[tid]
                        except KeyError:
                            pass
                    elif fields:
                        templates[tid] = fields
            elif set_id >= 256 and set_id in templates:
                fields = templates[set_id]
                roff = off
                if fields:
                    while roff + 4 <= off + set_len - 4:
                        rec, verbraucht = _record(fields, data, roff,
                                                  off + set_len - 4)
                        # Fortschritt erzwingen. Ein leeres oder

                        # widerrufenes Template lieferte 0 Bytes und die
                        # Schleife lief endlos.
                        if rec is None or verbraucht <= 0:
                            break
                        roff += verbraucht
                        flow = build_flow(rec, exporter_ip, "ipfix")
                        if flow: flows.append(flow)
                else:
                    _TEMPLATE_VERWORFEN[0] += 1
            off += set_len - 4
    return flows

def _record(fields, data, roff, ende):
    """-8: EIN Record lesen. Gibt (rec, verbrauchte Bytes) oder (None, 0).


    GEMESSEN: Feldlaenge 65535 heisst in IPFIX "variabel". Der Wert wurde
    direkt zu rec_len addiert - jeder Record mit variablem Feld war damit
    falsch lang, und alle folgenden auch.

    Bei variabler Laenge steht EIN Laengenbyte vor dem Wert; ist es 255,
    folgen DREI weitere Bytes (Laenge 255..65535).
    """
    rec = {}
    p = roff
    for fid, flen in fields:
        if flen == 65535:
            if p >= ende:
                return None, 0
            klein = data[p]
            p += 1
            if klein < 255:
                laenge = klein
            else:
                if p + 3 > ende:
                    return None, 0
                laenge = int.from_bytes(data[p:p + 3], "big")
                p += 3
            if p + laenge > ende:
                return None, 0
        else:
            laenge = flen
            if p + laenge > ende:
                return None, 0
        name = FIELD_NAMES.get(fid)
        if name:
            rec[name] = data[p:p + laenge]
        p += laenge
    return rec, p - roff


def build_flow(rec, exporter_ip, flow_type, v9_zeit=None):
    now = datetime.now(timezone.utc).isoformat()
    f = {"@timestamp": now, "ingested_at": now,
         "exporter_ip": exporter_ip, "flow_type": flow_type}
    # -10: GEMESSEN - NetFlow v9 liest sysuptime/unix_secs, benutzte

    # sie aber nicht fuer @timestamp. Die Zeit war immer die Empfangszeit.
    # first_switched ist ein Uptime-Wert: Zeit = unix_secs -
    # (sysuptime - first_switched)/1000.
    if v9_zeit and rec.get("flow_start"):
        try:
            _u, _upt = v9_zeit
            _fs = int.from_bytes(rec["flow_start"], "big")
            _sek = _u - ((_upt - _fs) / 1000.0)
            _d = datetime.fromtimestamp(max(0, _sek), timezone.utc)
            f["@timestamp"] = _d.isoformat()
        except Exception:
            pass

    def num(key, default=0):
        b = rec.get(key)
        if not b: return default
        try: return int.from_bytes(b, "big")
        except Exception: return default

    try: f["bytes"] = num("bytes")
    except: pass
    f["packets"] = num("packets")

    proto = num("protocol", -1)
    if proto >= 0:
        f["protocol"] = PROTO.get(proto, str(proto))

    sp, dp = num("src_port"), num("dst_port")
    if sp: f["src_port"] = sp
    if dp: f["dst_port"] = dp

    if rec.get("src_ip"): f["src_ip"] = ip_str(rec["src_ip"])
    if rec.get("dst_ip"): f["dst_ip"] = ip_str(rec["dst_ip"])
    # -12: GEMESSEN - ein kaputtes IPv6-Feld setzte `src_ip` auf ""

    # und lehnte damit das ganze Dokument ab. Nur setzen, wenn die
    # Umwandlung etwas ergibt.
    if rec.get("src_ip6"):
        _v = ip6_str(rec["src_ip6"])
        if _v: f["src_ip"] = _v
    if rec.get("dst_ip6"):
        _v = ip6_str(rec["dst_ip6"])
        if _v: f["dst_ip"] = _v

    if rec.get("src_mac"): f["src_mac"] = mac_str(rec["src_mac"])
    if rec.get("dst_mac"): f["dst_mac"] = mac_str(rec["dst_mac"])

    vs, vd = num("vlan_src"), num("vlan_dst")
    if vs: f["vlan_src"] = vs
    if vd: f["vlan_dst"] = vd

    if rec.get("tcp_flags"):
        f["tcp_flags"] = tcp_flags_str(num("tcp_flags"))

    d = num("direction")
    if d in (0, 1):
        f["direction"] = "ingress" if d == 0 else "egress"

    app = num("app_id")
    if app: f["app_id"] = app

    f["raw_version"] = 9 if flow_type == "netflow_v9" else 10

    if not f.get("src_ip") and not f.get("dst_ip"):
        return None

    # Zeitstempel aus Flow-Start. UniFi sendet flow_start_us (Feld 152, Mikrosekunden),
    # nicht flow_start_ms (Feld 150). Ohne diese Unterscheidung ist @timestamp die
    # Empfangszeit - bei 5-Minuten-Timeout bis zu 5 Minuten daneben.
    # Zeitstempel aus Flow-Start.
    # ACHTUNG: UniFi sendet im Feld flow_start_us (152) MILLISEKUNDEN, nicht
    # Mikrosekunden - der Feldname ist irreführend. Erkennung über die Größenordnung:
    #   ~1.7e12 = ms (Unix ms, 2023-2050)   ~1.7e15 = µs   ~1.7e9 = s
    def _epoch_to_iso(v):
        if v > 1e17: return None                    # Unsinn
        if v > 1e15: return datetime.fromtimestamp(v / 1_000_000, timezone.utc).isoformat()  # µs
        if v > 1e12: return datetime.fromtimestamp(v / 1_000, timezone.utc).isoformat()      # ms
        if v > 1e9:  return datetime.fromtimestamp(v, timezone.utc).isoformat()              # s
        return None

    ts_set = False
    for key in ("flow_start_us", "flow_start_ms"):
        if rec.get(key):
            iso = _epoch_to_iso(num(key))
            if iso:
                f["@timestamp"] = iso
                ts_set = True
                break

    f["flow_time_source"] = "flow_start" if ts_set else "received"

    return f

def shutdown(sig, frame):
    # -11: GEMESSEN - sys.exit(0) ohne flush. Bei jedem Neustart

    # des Containers verfielen die gepufferten Flows.
    print("[stop] schreibe Puffer", flush=True)
    try:
        flush()
    except Exception as e:
        print("[stop] Flush: " + str(e)[:100], flush=True)
    print("[stop] beende", flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((LISTEN_HOST, LISTEN_PORT))
sock.settimeout(5.0)
print(f"[listen] UDP {LISTEN_HOST}:{LISTEN_PORT} -> {OS_HOST}:{OS_PORT}/{INDEX}", flush=True)

ensure_index()
buf, total, pkts, last_log, last_flush = [], 0, 0, time.time(), time.time()

def flush(refresh=True):
    global buf, total
    if not buf: return
    _body = [{"_index": INDEX, "_source": d} for d in buf]
    # -2/3: GEMESSEN - `buf = []` stand hinter dem try, also auch

    # nach einem Fehler. Alle gepufferten Flows waren weg. Und die
    # Teil-Fehler aus `helpers.bulk` wurden nie ausgewertet.
    # Jetzt: je Aktion auswerten (streaming_bulk liefert Position und
    # Ergebnis in Reihenfolge) - nur Erfolg entfernt den Flow, abgelehnte
    # bleiben im Puffer.
    _retry = []
    _erfolg = 0
    _verworfen = 0
    _erster_grund = ""
    _pos = -1
    try:
        for _pos, (ok, _info) in enumerate(helpers.streaming_bulk(
                client, _body, refresh=refresh, raise_on_error=False)):
            if ok:
                _erfolg += 1
                continue
            status = 0
            try:
                _daten = (next(iter(_info.values()))
                          if isinstance(_info, dict) else {})
                status = int(_daten.get("status") or 0)
            except Exception:
                status = 0
            if status == 429 or status >= 500:
                if 0 <= _pos < len(buf):
                    _retry.append(buf[_pos])
            else:
                # 4xx (ausser 429) ist dauerhaft: dasselbe Dokument wuerde
                # beim naechsten Lauf wieder abgelehnt. Wie im
                # Syslog-Collector verwerfen, statt den Puffer zu verstopfen.
                _verworfen += 1
                if not _erster_grund:
                    _erster_grund = str(_info)[:140]
    except Exception as e:
        total += _erfolg
        buf = _retry + buf[_pos + 1:]
        print(f"[bulk-err] {e} - {len(buf)} Flows bleiben gepuffert",
              flush=True)
        return
    total += _erfolg
    buf = _retry
    if _verworfen:
        print(f"[bulk] {_verworfen} abgelehnt - verworfen: {_erster_grund}",
              flush=True)
    if _retry:
        print(f"[bulk] {len(_retry)} abgelehnt - bleiben im Puffer",
              flush=True)

while True:
    try:
        data, addr = sock.recvfrom(65535)
        pkts += 1
        buf.extend(parse_netflow(data, addr[0]))
        if len(buf) >= 500:
            flush(refresh=False); last_flush = time.time()
    except socket.timeout:
        pass
    except Exception as e:
        print(f"[err] {e}", flush=True)

    if buf and time.time() - last_flush >= 2:
        flush(refresh=True); last_flush = time.time()
    if time.time() - last_log >= 30:
        print(f"[stats] {pkts} Pakete, {total} Flows", flush=True)
        last_log = time.time()
