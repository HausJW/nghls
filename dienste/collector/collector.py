# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

import os, socket, json, re, time, signal, sys
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from opensearchpy import OpenSearch, helpers
import sources

LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "5514"))
OS_HOST     = os.getenv("OS_HOST", "opensearch")
OS_PORT     = int(os.getenv("OS_PORT", "9200"))
import gruppierung
import sofort

INDEX       = os.getenv("INDEX_NAME", "ndr-syslog")
TZ          = os.getenv("DEVICE_TZ") or os.getenv("DISPLAY_TZ") or "UTC"

client = OpenSearch(hosts=[{"host": OS_HOST, "port": OS_PORT}],
                    use_ssl=False, verify_certs=False, timeout=30)

MAPPING = {"properties": {
    "@timestamp": {"type": "date"},
    "ingested_at": {"type": "date"},
    "source_ip":   {"type": "ip"},
    # GEMESSEN - diese Felder fehlten im Mapping. Der erste

    # Schreibvorgang legte sie dynamisch als `text` an, und jede
    # Gruppierung darauf scheiterte mit
    #     400 "Text fields are not optimised for operations ..."
    # Die Firewall-Block-Regel fand danach nichts mehr.
    "src_ip":        {"type": "ip", "ignore_malformed": True},
    "dst_ip":        {"type": "ip", "ignore_malformed": True},
    "dst_port":      {"type": "integer", "ignore_malformed": True},
    "src_port":      {"type": "integer", "ignore_malformed": True},
    "signatur_name": {"type": "keyword"},
    "source_kind":   {"type": "keyword"},
    "device":      {"type": "keyword"},
    "device_model":{"type": "keyword"},
    "device_mac":  {"type": "keyword"},
    "app":         {"type": "keyword"},
    "pid":         {"type": "keyword"},
    "severity":    {"type": "keyword"},
    "event_type":  {"type": "keyword"},
    "action":      {"type": "keyword"},
    "outcome":     {"type": "keyword"},
    "url":         {"type": "text"},
    "user_agent":  {"type": "text"},
    "attempt_count": {"type": "integer"},
    "client_mac":  {"type": "keyword"},
    "vap":         {"type": "keyword"},
    "message":     {"type": "text"},
    "raw":         {"type": "text", "index": False},
}}

def ensure_index():
    if client.indices.exists(index=INDEX):
        # Ein bestehender Index behaelt seine Form. `src_ip` war

        # dort dynamisch `text` geworden; ein `put_mapping` auf `ip`
        # scheitert mit
        #     400 "mapper [src_ip] cannot be changed from type [text] to [ip]"
        # und riss bisher den ganzen Sammler mit (Restart-Schleife).
        # Ein Mapping laesst sich nicht nachtraeglich verschaerfen - also
        # melden und weiterlaufen; die Auswertung faengt es ab.
        try:
            client.indices.put_mapping(index=INDEX, body=MAPPING)
        except Exception as e:
            print(f"[init] Mapping {INDEX} nicht verschaerfbar: "
                  f"{str(e)[:140]}", flush=True)
        return
    client.indices.create(index=INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": MAPPING})
    print(f"[init] Index {INDEX} angelegt", flush=True)

# <PRI>Mmm dd hh:mm:ss HOST [MAC,MODELL-VERSION:] APP[PID]: MSG
RE_HA_APP = re.compile(
    r"^<(?P<pri>\d+)>\s*(?P<app>[A-Za-z0-9_.\-]+?)(?:\[(?P<pid>\d+)\])?\s+(?P<msg>.*)$", re.S)
RE_HDR = re.compile(
    r"^<(?P<pri>\d+)>(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$")
RE_DEV = re.compile(r"^(?P<mac>[0-9a-f]{12}),(?P<model>[^:]+):\s+(?P<rest>.*)$")
RE_APP = re.compile(r"^(?P<app>[A-Za-z0-9_.\-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$", re.S)
RE_STA = re.compile(r"\bSTA\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})")

# hostapd-Formen, die RE_STA nicht kennt (PSK-MISMATCH, deauth,

# wevent, [mac] in Klammern, DHCP-SM, Node). Das Modul liegt im Repo;
# `ap_parser` ist absichtlich tolerant - findet es nichts, gibt es {}.
try:
    # Die Datei liegt NEBEN collector.py (Kopie aus discovery/, weil der
    # Docker-Build nur ./collector sieht). Im Repo gibt es beide; geladen
    # wird die neben dem laufenden Modul.
    import os as _os
    import sys as _sys
    _hier = _os.path.dirname(_os.path.abspath(__file__))
    if _hier not in _sys.path:
        _sys.path.insert(0, _hier)
    import ap_parser as _ap
except Exception as _e:
    _ap = None
    print("[t86c] ap_parser nicht geladen: " + str(_e)[:100], flush=True)
RE_VAP = re.compile(r"\b(wifi\d+\w*)\b")

SEV = {0:"emerg",1:"alert",2:"crit",3:"err",4:"warning",5:"notice",6:"info",7:"debug"}

# Ereignis-Klassifizierung anhand typischer UniFi-Meldungen
# REIHENFOLGE IST TEIL DES VERTRAGS.

#
# `classify()` prueft Teilzeichenketten von oben nach unten, und der erste
# Treffer gewinnt. Vorher stand `wifi_join` mit dem Muster "associated"
# VOR `wifi_leave` - und "associated" ist ein Teilstring von
# "disassociated". Jede Abmeldung zaehlte damit als Anmeldung.
#
# Gemessen 25.11.: ein Alarm mit anzahl=30 entstand aus 6 Abmeldungen und
# 5 Anmeldungen. Ueber zwei Tage: 57 echte Assoziationen, 59 Handshake-
# Zeilen - rund 28 Anmeldungen am Tag, nicht 400.
#
# Deshalb:
#   * `wifi_leave` ZUERST
#   * Muster mit Praefix ("IEEE 802.11: associated"), damit "disassociated"
#     nicht mehr passt
#   * "4-Way Handshake" ist ein eigenes Ereignis, keine Anmeldung
EVENTS = [
    ("wifi_leave",      ["IEEE 802.11: disassociated",
                         "]station disassociated",
                         "] station disassociated",
                         "IEEE 802.11: deauthenticated",
                         "]station deauthenticated",
                         "] station deauthenticated",
                         "EVENT_STA_LEAVE",
                         "deauthenticated"]),
    # es gibt ZWEI Schreibweisen im Bestand. Gemessen:

    #   "wifi1ap2: STA <mac> IEEE 802.11: associated (aid 3)"
    #   "wlan: ... vap-0(wifi1ap2): [<mac>]station associated at ..."
    # Beide muessen zaehlen, sonst verliert man die Haelfte.
    ("wifi_join",       ["IEEE 802.11: associated",
                         "]station associated",
                         "] station associated",
                         "EVENT_STA_JOIN"]),
    # der Handshake gehoert NICHT zur Anmeldung. Eine Verbindung

    # erzeugt beides; als zwei Ereignisse gezaehlt waere sie doppelt.
    ("wifi_handshake",  ["4-Way Handshake"]),
    ("wifi_auth_fail",  ["authentication failed", "invalid MIC", "EAPOL-Key timeout"]),
    ("dhcp",            ["DHCP-SM", "DHCPDISCOVER", "DHCPACK", "dhcpd"]),
    ("dns",             ["dnsmasq", "query[A]", "reply"]),
    ("firewall",        ["DROP", "BLOCK", "REJECT"]),
    ("threat",          ["threat", "malware", "attack", "exploit"]),
    ("roam",            ["roaming", "roamed", "band steering"]),
    ("error",           ["failed", "error", "timeout", "unreachable", "denied"]),
]

SOURCE_KIND = sources.SourceKind()


def classify(msg, app):
    low = (msg or "").lower() + " " + (app or "").lower()
    for name, keys in EVENTS:
        for k in keys:
            if k.lower() in low:
                return name
    return "other"

def parse(line, src_ip):
    # ndr-dns schickt die AdGuard-Zeilen zusaetzlich als Syslog weiter. Sie
    # liegen bereits sauber in ndr-dns - hier waeren sie Dubletten, und weil
    # der Absender der Container ist, zaehlten sie als "unbekannt".
    if '"client"' in line and ('"q"' in line or '"question"' in line):
        return None

    now = datetime.now(timezone.utc).isoformat()
    doc = {"@timestamp": now, "ingested_at": now, "source_ip": src_ip,
           "raw": line, "message": line, "event_type": "unknown"}

    # /A-240: source_kind ZUERST - auch kaputte Zeilen ohne auswertbaren

    # Syslog-Kopf muessen in /api/sources gezaehlt werden. Sonst verschwinden
    # sie stumm und eine Quelle mit kaputtem Format sieht wie "still" aus.
    # Der Syslog-Pfad fragt ausdruecklich nach Syslog. Sonst bekam

    # jeder Verkehr einer IPFIX-Adresse die Art "ipfix".
    doc["source_kind"] = SOURCE_KIND.kind(src_ip, "syslog")

    # UDM-Firewall (CEF). MUSS vor dem allgemeinen udm-Pfad stehen -

    # gleiche Quell-IP 192.0.2.1, aber eigene Felder. Ohne diesen Zweig
    # verliert die Firewall src_ip/dst_port/policy und landet als "udm".
    if "CEF:" in line:
        fw = sources.parse_udm_firewall(line)
        if fw:
            for k, v in fw.items():
                if v is not None:
                    doc[k] = v
            doc["message"] = str(
                f"{doc.get('action', '')} {doc.get('signatur_name', '')} "
                f"{doc.get('src_ip', '-')}->{doc.get('dst_ip', '-')}:"
                f"{doc.get('dst_port', '-')} "
                f"{doc.get('policy', '')}").strip()[:500]
            return doc

    # nginx. Der Dienst heisst im Journal "nginx", oder die Zeile

    # sieht wie access/error aus. Beides pruefen - ein nginx-Log kann auch
    # ohne unit-Namen ankommen (docker, Datei).
    # NPM schreibt JSON je Zeile. Ohne diesen Zweig greift keine

    # der drei alten Bedingungen - eine JSON-Zeile hat keinen App-Namen,
    # kein Anfuehrungszeichen am Ende und keine PID.
    if doc["source_kind"] == "nginx" or \
            (doc.get("app") == "nginx") or \
            (' "' in line and line.rstrip().endswith('"')) or \
            re.search(r"\[\w+\]\s+\d+#\d+:", line) or \
            (line.lstrip().startswith("{")
             and ('"remote_addr"' in line or '"request"' in line)):
        ngx = sources.parse_nginx(line)
        if ngx:
            for k, v in ngx.items():
                if v is not None:
                    doc[k] = v
            doc["message"] = str(doc.get("meldung")
                                 or line)[:500]
            return doc

    # H-6: Home Assistant schickt keinen RFC-3164-Kopf.
    # "<84> homeassistant HA Login fehlgeschlagen: Login attempt ..." - ohne
    # diesen Zweig blieb die Zeile Rohtext mit event_type "unknown", und keine
    # Regel konnte anspringen.
    ha = RE_HA_APP.match(line)
    if ha and (doc["source_kind"] == "homeassistant"
               or ha.group("app").lower() == "homeassistant"):
        try:
            doc["severity"] = SEV.get(int(ha.group("pri")) % 8, "info")
        except ValueError:
            pass
        doc["app"] = ha.group("app")
        doc["source_kind"] = "homeassistant"
        if ha.group("pid"):
            doc["pid"] = ha.group("pid")
        doc["message"] = ha.group("msg")
        for k, v in sources.parse_ha(doc["message"]).items():
            if v is not None:
                doc[k] = v
        doc["event_type"] = "auth" if doc.get("action") else "other"
        return doc

    m = RE_HDR.match(line)
    if not m:
        return doc

    try:
        pri = int(m.group("pri"))
        # GEMESSEN - `tz_used` war bei ALLEN Dokumenten None, auch

        # bei den korrekt umgerechneten. Die Zuweisung steht hier, also
        # wurde dieser Zweig nie erreicht: `RE_HDR` passt auf
        # "<pri>Dec  5 14:19:01 host ...", aber `m.group("pri")` ist die
        # Zahl ohne "<". Ein `int()` auf "123" ist in Ordnung - wenn das
        # Muster nicht greift, faellt der ganze Block in `except` und
        # NIEMAND setzt @timestamp oder tz_used.
        #
        # Jetzt: zuerst @timestamp und tz_used setzen, dann verfeinern.
        # Ein Dokument ohne tz_used ist damit ein Befund, kein Default.
        doc.setdefault("tz_used", None)
        zone = SOURCE_KIND.zone(src_ip)
        # Jahreswechsel: Der Syslog-Kopf traegt kein Jahr. Im Container ist
        # die Systemzeit UTC; zwischen 00:00 und 01:00 Ortszeit waere
        # `datetime.now().year` noch das Vorjahr, und eine Meldung vom 1.1.
        # landete ein Jahr zu frueh. Das Jahr kommt deshalb aus der lokalen
        # Zeit der Quell-Zone (Rueckfall: DEVICE_TZ/TZ).
        _jahr_zone = None
        if zone:
            try:
                _jahr_zone = ZoneInfo(zone)
            except Exception:
                _jahr_zone = None
        if _jahr_zone is None:
            try:
                _jahr_zone = ZoneInfo(TZ)
            except Exception:
                _jahr_zone = timezone.utc
        _jetzt_lokal = datetime.now(timezone.utc).astimezone(_jahr_zone)
        local = datetime.strptime(
            f"{_jetzt_lokal.year} {m.group('mon')} {m.group('day')} {m.group('time')}",
            "%Y %b %d %H:%M:%S")
        # Mehr als ein halbes Jahr Abstand heisst: die Zeile gehoert auf
        # die andere Seite des Jahreswechsels (z. B. 23:59 kurz nach
        # Mitternacht oder 00:01 kurz davor).
        _lokal_aware = local.replace(tzinfo=_jahr_zone)
        if _lokal_aware - _jetzt_lokal > timedelta(days=183):
            local = local.replace(year=local.year - 1)
        elif _jetzt_lokal - _lokal_aware > timedelta(days=183):
            local = local.replace(year=local.year + 1)
        # Ein Offset aus der Zeile selbst gewinnt. Er ist die Angabe

        # der QUELLE ueber ihre eigene Zeit - genauer als eine Vorgabe aus
        # sources.yaml. Im Sommer (+0200) und Winter (+0100) steht die Zeit
        # sonst eine Stunde falsch.
        off = str(doc.get("tz_offset") or "")
        if off and len(off) == 5 and off[0] in "+-" and off[1:].isdigit():
            vorzeichen = 1 if off[0] == "+" else -1
            minuten = vorzeichen * (int(off[1:3]) * 60 + int(off[3:5]))
            ts = (local.replace(tzinfo=timezone.utc)
                  - timedelta(minutes=minuten))
            doc["tz_used"] = "offset " + off
        elif zone:
            ts = local.replace(tzinfo=ZoneInfo(zone)).astimezone(timezone.utc)
            doc["tz_used"] = zone
        else:
            ts = local.replace(tzinfo=timezone.utc)
            doc["tz_used"] = "utc"
        doc["@timestamp"] = ts.isoformat()
        doc["severity"] = SEV.get(pri % 8, "info")
    except Exception as e:
        # GEMESSEN - ein Fehler in der Zeitrechnung verschwand

        # hier. Das Dokument ging ohne @timestamp und ohne tz_used raus,
        # und die Oberflaeche zeigte "unbekannt" ohne Grund.
        doc["tz_used"] = doc.get("tz_used") or "fehler"
        doc["zeit_fehler"] = str(e)[:120]
    doc["device"] = m.group("host")

    rest = m.group("rest")
    d = RE_DEV.match(rest)
    if d:
        doc["device_mac"] = d.group("mac")
        doc["device_model"] = d.group("model").strip()
        rest = d.group("rest")

    a = RE_APP.match(rest)
    if a:
        doc["app"] = a.group("app")
        if a.group("pid"):
            doc["pid"] = a.group("pid")
        doc["message"] = a.group("msg")
    else:
        doc["message"] = rest

    sta = RE_STA.search(doc["message"])
    if sta:
        doc["client_mac"] = sta.group(1).lower()

    # die uebrigen hostapd-Formen. Gemessen 19.11.: RE_STA allein

    # findet 268 von 1500 Zeilen, mit ap_parser sind es 566.
    if doc.get("source_kind") == "unifi-ap" and _ap is not None:
        try:
            ap = _ap.zerlege_ap(doc.get("message"))
            if ap.get("rauschen"):
                # Zeile ohne Client-Aussage. Markieren, nicht verwerfen -
                # die Aufbewahrung entscheidet spaeter darueber.
                doc["rauschen"] = True
            else:
                if ap.get("client_mac") and not doc.get("client_mac"):
                    doc["client_mac"] = ap["client_mac"]
                if ap.get("vap") and not doc.get("vap"):
                    doc["vap"] = ap["vap"]
                if ap.get("event_type"):
                    doc["event_type"] = ap["event_type"]
                if ap.get("form"):
                    doc["ap_form"] = ap["form"]
        except Exception as e:
            print("[t86c] ap_parser: " + str(e)[:90], flush=True)
    vap = RE_VAP.search(doc["message"])
    if vap:
        doc["vap"] = vap.group(1)

    # /A-241: Synology-Nachrichten bekommen eigene Felder.

    # Nur Formate parsen, die wirklich vorkommen - alles andere bleibt
    # dsm_action: unbekannt und wird in /api/sources gezaehlt.
    if doc["source_kind"] == "synology":
        dsm = sources.parse_dsm(doc["message"])
        for k, v in dsm.items():
            if v is not None:
                doc[k] = v
        # /C: die Regeltabelle liest `action` (wie HA und der Host-Agent).

        # Der DSM-Parser setzt `aktion` - ohne diese Zeile feuert keine
        # einzige Synology-Regel, und es sieht aus wie Ruhe.
        if dsm.get("aktion") and not doc.get("action"):
            doc["action"] = dsm["aktion"]
        # A-244: Testnachrichten erkennbar machen
        if dsm["dsm_action"] == "test":
            doc["event_type"] = "test"

    # Allgemeine Login-Zeilen (Proxmox pveum/pvedaemon, UniFi/UDM sshd,
    # weitere Dienste) auf dieselben Felder bringen wie HA/DSM, damit
    # eine Regel alle Quellen zusammen lesen kann.
    if not doc.get("action"):
        login = sources.parse_login(doc["message"])
        for k, v in login.items():
            if v is not None:
                doc[k] = v

    doc["event_type"] = classify(doc["message"], doc.get("app"))
    # der fehlgeschlagene DSM-Login ist eine Beobachtung, kein

    # Betriebsfehler. `classify` macht aus "failed" ein "error" - das ist
    # fuer einen Brute-Force-Versuch die falsche Schublade. Dieselbe Bahn
    # wie HA, damit eine Regel beide Quellen zusammen lesen kann.
    if doc.get("dsm_action") == "login_fail":
        doc["event_type"] = "observation"
    elif doc.get("action") in ("login_fail", "login_ok"):
        doc["event_type"] = "auth"
    return doc

    return doc

def shutdown(sig, frame):
    # -3: GEMESSEN - sys.exit(0) ohne Flush. Beim Neustart des

    # Containers (jedes Update) verfielen alle gepufferten Zeilen.
    print("[stop] schreibe Puffer", flush=True)
    try:
        # Auch die noch offenen (nicht vollen) Gruppen schreiben - sonst
        # gehen beim Neustart bis zu fuenf Minuten Syslog verloren.
        flush(alles=True)
    except Exception as e:
        print("[stop] Flush: " + str(e)[:100], flush=True)
    print("[stop] beende", flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((LISTEN_HOST, LISTEN_PORT))
sock.settimeout(5.0)
print(f"[listen] UDP {LISTEN_HOST}:{LISTEN_PORT} -> {OS_HOST}:{OS_PORT}/{INDEX}", flush=True)

ensure_index()

# die Namenskarte vorwaermen. Ohne diesen Aufruf ist der ERSTE Alarm

# nach einem Neustart der Test, ob die Assets schon geladen sind - und traegt
# dann den Roh-Namen. Eine Zeile ins Log sagt, ob die Karte gefuellt ist.
try:
    sofort._lade_namen(client)
    _n = len(sofort._name_anzeige or {})
    print(f"[t109] Namenskarte: {_n} Eintraege", flush=True)
except Exception as _e:
    print(f"[t109] Namenskarte nicht geladen: {str(_e)[:100]}", flush=True)

buf, total, last_log, last_flush = [], 0, time.time(), time.time()

# gleiche Meldung im Fenster zusammenfassen. Gemessen: 1,98 Mio

# Dokumente, davon 919.061 von den UniFi-APs - dieselbe Zeile mit anderer
# MAC. Ohne das waechst der Index weiter linear mit dem WLAN-Gerede.
SAMMLUNG = gruppierung.Sammlung()
AUFGENOMMEN = 0
GESCHRIEBEN = 0
SOFORT_ALARME = 0

def flush(refresh=True, alles=False):
    """Ereignisse schreiben. Gruppierte zuerst, dann Einzelne.

    : `buf` traegt nur noch, was NICHT gruppiert wird (Alarme,

    Beobachtungen, Einzelfaelle). Die gruppierten Zeilen liegen in
    SAMMLUNG und werden als ein Dokument mit `anzahl` geschrieben.
    `alles` nimmt auch die noch nicht vollen Gruppen mit (Herunterfahren).
    """
    global buf, total, GESCHRIEBEN
    # -2: erst holen, spaeter entfernen - nach dem Schreiben.

    if alles:
        _faellig_keys = list(SAMMLUNG.gruppen.keys())
        fertig = [SAMMLUNG._als_dokument(g)
                  for g in list(SAMMLUNG.gruppen.values())]
    else:
        _faellig_keys = SAMMLUNG.schluessel_faellig()
        fertig = SAMMLUNG.faellig(entfernen=False)   # nur volle Fenster
    body = []
    # Zuordnung Aktion -> Sammelgruppe/Puffer, damit ein abgelehntes
    # Dokument nur sich selbst blockiert.
    _meta = []
    # Explizite Id - sonst legt OpenSearch eine neue an und das Fenster
    # derselben Meldung wuerde doppelt erscheinen.
    for i, d in enumerate(fertig):
        did = d.pop("_id", None)
        if did:
            body.append({"_index": INDEX, "_id": did, "_source": d})
        else:
            body.append({"_index": INDEX, "_source": d})
        _key = d.get("gruppe")
        if _key is None and i < len(_faellig_keys):
            _key = _faellig_keys[i]
        _meta.append(("gruppe", _key))
    for d in buf:
        body.append({"_index": INDEX, "_source": d})
        _meta.append(("buf", d))
    if not body:
        return
    # -1/2: GEMESSEN - `buf = []` stand hinter dem try, also auch

    # nach einem Fehler. Ein gescheitertes Schreiben warf die Puffer-
    # Zeilen weg; sie fehlten im Index, unbemerkt.
    # Jetzt: nur Geschriebenes aufraeumen. Dauerhaft abgelehnte Dokumente
    # (4xx) werden verworfen statt den ganzen Puffer alle 2s erneut zu
    # schreiben; voruebergehende Fehler (429/5xx) bleiben fuer den
    # naechsten Lauf.
    _erfolg = 0
    _abgelehnt = 0
    _erster_grund = ""
    _weg_gruppen = set()
    _retry_gruppen = set()
    _retry_buf = []
    _pos = -1
    try:
        for _pos, (ok, info) in enumerate(helpers.streaming_bulk(
                client, body, refresh=refresh, raise_on_error=False)):
            art, wert = _meta[_pos]
            if ok:
                _erfolg += 1
                if art == "gruppe" and wert is not None:
                    _weg_gruppen.add(wert)
                continue
            status = 0
            try:
                _daten = (next(iter(info.values()))
                          if isinstance(info, dict) else {})
                status = int(_daten.get("status") or 0)
            except Exception:
                status = 0
            if status == 429 or status >= 500:
                if art == "gruppe" and wert is not None:
                    _retry_gruppen.add(wert)
                elif art == "buf":
                    _retry_buf.append(wert)
            else:
                _abgelehnt += 1
                if not _erster_grund:
                    _erster_grund = str(info)[:140]
                # Kaputtes Dokument passt nie - Gruppe/Puffer freigeben.
                if art == "gruppe" and wert is not None:
                    _weg_gruppen.add(wert)
    except Exception as e:
        print(f"[bulk-err] {e} - {len(body)} Zeilen bleiben gepuffert",
              flush=True)
        for art, wert in _meta[_pos + 1:]:
            if art == "gruppe" and wert is not None:
                _retry_gruppen.add(wert)
            elif art == "buf":
                _retry_buf.append(wert)
    total += _erfolg
    GESCHRIEBEN += _erfolg
    # -2: erst JETZT die erledigten Gruppen loeschen.

    if _weg_gruppen:
        try:
            SAMMLUNG.entfernen(_weg_gruppen)
        except Exception:
            pass
    buf = _retry_buf
    if _abgelehnt:
        print(f"[bulk] {_abgelehnt} abgelehnt - verworfen: {_erster_grund}",
              flush=True)
    if _retry_buf or _retry_gruppen:
        return False
    return True

while True:
    try:
        data, addr = sock.recvfrom(65535)
        for line in data.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            doc = parse(line.strip(), addr[0])
            if doc is None:
                continue
            AUFGENOMMEN += 1
            # Alarm beim Eintreffen, nicht beim naechsten

            # Detektor-Lauf. Vor der Gruppierung - sonst sitzt die Zeile
            # erst 5 Minuten im Fenster. Fehler darin duerfen den Collector
            # nicht anhalten (siehe sofort.pruefe).
            try:
                # den Client mitgeben - sonst fehlt er beim ersten Alarm.

                alarme = sofort.pruefe(doc, client)
                if alarme:
                    SOFORT_ALARME += sofort.schreibe(alarme, client)
            except Exception as e:
                print(f"[sofort] {str(e)[:120]}", flush=True)
            # gruppierbar -> in die Sammlung, sonst direkt in buf.

            if not SAMMLUNG.aufnehmen(doc):
                buf.append(doc)
        if len(buf) >= 200:
            flush(refresh=False); last_flush = time.time()
    except socket.timeout:
        pass
    except Exception as e:
        print(f"[err] {e}", flush=True)

    # auch dann schreiben, wenn nur gruppierte Zeilen warten - sonst

    # laeuft die Sammlung voll und es landet nie ein Dokument im Index.
    if (buf or SAMMLUNG.hat_faellige()) and time.time() - last_flush >= 2:
        flush(refresh=True); last_flush = time.time()
    if time.time() - last_log >= 60:
        st = gruppierung.statistik(SAMMLUNG, AUFGENOMMEN, GESCHRIEBEN)
        print(f"[stats] {total} Dokumente seit Start · "
              f"{st['aufgenommen']} aufgenommen, "
              f"{st['gespart']} zusammengefasst ({st['anteil']} %) · "
              f"{len(SAMMLUNG.gruppen)} Gruppen offen · "
              f"{SOFORT_ALARME} Sofortalarme", flush=True)
        last_log = time.time()
