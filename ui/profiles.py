# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Asset-Profil - wie ein Geraet normalerweise arbeitet.


Fuenf Dimensionen aus den Flow-Daten der letzten sieben Tage:
  peers      - mit wem spricht es (intern/extern), ueber welche Ports
  services   - welche Zielports, ausgehend und eingehend
  volume     - Bytes und Verbindungen pro Stunde (Median + p95)
  time       - aktive Stunden und Tage
  namespace  - welche Domain-Familien (aus DNS, nicht aus Flow)

Median und p95, nicht Mittelwert: ein einzelner Ausreisser darf das "Normale"
nicht verschieben.

Was dieses Modul NICHT macht: Alarme erzeugen. Ein Profil beschreibt, es urteilt
nicht. Alarme entstehen in aus dem Risikokonto.

"""
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from opensearchpy import OpenSearch

import settings

client: OpenSearch = None
FLOW_INDEX = "ndr-flow"

# Ein Resolver spricht mit 2.300 externen Zielen. Das ist normal, aber als
# "Profil" unbrauchbar (Dokument 211 KB, Abweichungserkennung wertlos).
# Wir behalten die relevantesten: die mit den meisten Treffern.
PEER_LIMIT = int(settings.get("PROFILE_PEER_LIMIT") or 150)
DNS_INDEX = "ndr-dns"
PROFILE_INDEX = "ndr-profiles"

PROFILE_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "asset_id": {"type": "keyword"},
        "role": {"type": "keyword"},
        "updated": {"type": "date"},
        "history_days": {"type": "float"},
        "window_days": {"type": "float"},
        "flow_count": {"type": "long"},
        # Objekte NICHT dynamisch mappen: jeder Peer wuerde ein eigenes Feld
        # erzeugen und das Limit von 1000 Feldern sprengen (gemessen 13.11.).
        "peers": {"type": "object", "enabled": False},
        "services": {"type": "object", "enabled": False},
        "volume": {"type": "object", "enabled": False},
        "time": {"type": "object", "enabled": False},
        "namespace": {"type": "object", "enabled": False},
        "peers_internal_count": {"type": "integer"},
        "peers_external_count": {"type": "integer"},
        "families_count": {"type": "integer"},
        "maturity": {"type": "keyword"},
        "dimensions_available": {"type": "keyword"},
    }},
}

# Zwei Teil-Endungen, damit "namespace" auch ohne domain_utils funktioniert
_MULTI = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
          "co.jp", "or.jp", "ne.jp", "ac.jp", "com.br", "co.za", "com.cn",
          "com.hk", "com.sg", "com.mx", "com.ar", "co.in", "co.kr", "com.tw",
          "com.ua", "com.ru", "co.il", "com.tr", "com.pl"}
_KEINE = {"local", "invalid", "test", "arpa", "localhost", "onion", "internal",
          "lan", "home", "corp", "example"}


def registrierbare_domain(domain):
    """eTLD+1. Gleiche Logik wie domain_utils, hier eigenstaendig."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return ""
    teile = d.split(".")
    if teile[-1] in _KEINE:
        return ""
    if len(teile) <= 2:
        return d
    if ".".join(teile[-2:]) in _MULTI:
        return ".".join(teile[-3:])
    return ".".join(teile[-2:])


def _ist_intern(ip):
    """Intern nach settings.INTERNAL_CIDR, nicht nach hartem Praefix."""
    if not ip:
        return False
    cidr = settings.get("INTERNAL_CIDR")
    if not cidr:
        # Kein Raten. Fehlt die Einstellung, ist die Antwort "weiss ich nicht" -
        # nicht "10.0.0.0/8". Genau dieser Fallback waere bei einer fremden
        # Installation falsch.
        print("[profiles] INTERNAL_CIDR nicht gesetzt - "
              "intern/extern nicht unterscheidbar", flush=True)
        return False
    try:
        import ipaddress
        adresse = ipaddress.ip_address(ip)
        # INTERNAL_CIDR darf eine Liste sein ("10.0.0.0/8,172.16.0.0/12").
        # Frueher wurde der ganze Text als EIN Netz geparst; das scheiterte
        # immer, und JEDE interne Adresse galt als extern. Beaconing und
        # Upload-Regeln meldeten dadurch LAN-Verkehr.
        for teil in str(cidr).replace(";", ",").split(","):
            teil = teil.strip()
            if not teil:
                continue
            try:
                if adresse in ipaddress.ip_network(teil, strict=False):
                    return True
            except Exception:
                continue
        return False
    except Exception:
        return False


def _lokale_zone():
    try:
        return ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")
    except Exception:
        return timezone.utc


def _lokale_tz_name():
    try:
        return str(settings.get("DISPLAY_TZ") or "UTC")
    except Exception:
        return "UTC"


def _lokale_tag(ts):
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(_lokale_zone()).strftime("%Y-%m-%d")
    except Exception:
        return str(ts or "")[:10]


def _tagesbeginn(jetzt=None):
    jetzt = jetzt or datetime.now(timezone.utc)
    return jetzt.astimezone(_lokale_zone()).replace(
        hour=0, minute=0, second=0, microsecond=0)


def _interne_cidrs():
    roh = settings.get("INTERNAL_CIDR")
    if isinstance(roh, (list, tuple)):
        teile = [str(x).strip() for x in roh]
    elif roh:
        teile = [x.strip() for x in str(roh).replace(";", ",").split(",")]
    else:
        teile = []
    gueltig = []
    for teil in teile:
        if not teil:
            continue
        try:
            import ipaddress
            ipaddress.ip_network(teil, strict=False)
            if teil not in gueltig:
                gueltig.append(teil)
        except Exception:
            continue
    if gueltig:
        return gueltig
    return list(getattr(settings, "STANDARD_CIDR",
                        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def _interne_clauseln():
    return [{"term": {"dst_ip": c}} for c in _interne_cidrs()]


def _exporter_intern():
    try:
        import exporter
        return [str(x).lower() for x in (exporter.rollen().get("intern") or []) if x]
    except Exception:
        return []


def _exporter_extern():
    try:
        import exporter
        return [str(x).lower() for x in (exporter.rollen().get("extern") or []) if x]
    except Exception:
        return []


def _extern_flow_filter():
    ext = _exporter_extern()
    if not ext:
        return {"match_none": {}}
    return {"bool": {"filter": [{"terms": {"exporter_ip": ext}}],
                     "must_not": _interne_clauseln()}}


def _flow_dedup_filter():
    ext, intern = _exporter_extern(), _exporter_intern()
    if not ext and not intern:
        return {"match_none": {}}
    if not ext or not intern:
        # Nur ein Exporter eingerichtet: dessen Flows zaehlen alle.
        return {"terms": {"exporter_ip": ext or intern}}
    # Beide: externe Ziele nur von der UDM, interne vom internen Exporter.
    # Mehrere interne Netze sind ODER-Klauseln, kein "must" (sonst
    # scheitert jede Adresse an den anderen Netzen).
    return {"bool": {"should": [
        {"bool": {"filter": [{"terms": {"exporter_ip": ext}}],
                  "must_not": _interne_clauseln()}},
        {"bool": {"filter": [{"terms": {"exporter_ip": intern}}],
                  "should": _interne_clauseln(),
                  "minimum_should_match": 1}},
    ], "minimum_should_match": 1}}


def median(werte):
    """Median einer Zahlenliste. Leere Liste -> 0."""
    if not werte:
        return 0
    s = sorted(werte)
    n = len(s)
    mitte = n // 2
    if n % 2:
        return s[mitte]
    return (s[mitte - 1] + s[mitte]) / 2


def p95(werte):
    """95. Perzentil, naechstliegender Rang. Leere Liste -> 0."""
    if not werte:
        return 0
    s = sorted(werte)
    idx = min(len(s) - 1, int(math.ceil(0.95 * len(s))) - 1)
    return s[max(0, idx)]


def _alle_hits(index, body, size=1000):
    """: alle Treffer über from/size."""

    out = []
    start = 0
    while True:
        koerper = dict(body)
        koerper["size"] = size
        koerper["from"] = start
        r = client.search(index=index, body=koerper)
        hits = r["hits"]["hits"]
        out.extend(hits)
        if len(hits) < size:
            break
        start += size
    return out


def _rollen():
    """asset_id -> role aus ndr-assets (alle, nicht die ersten 1000)."""
    out = {}
    try:
        for h in _alle_hits("ndr-assets", {
                "query": {"match_all": {}},
                "_source": ["ip", "role", "hostname"]}):
            s = h["_source"]
            if s.get("ip"):
                out[s["ip"]] = {
                    "role": s.get("role") or "unknown",
                    "hostname": s.get("hostname"),
                }
    except Exception as e:
        print(f"[profiles] Assets nicht lesbar: {str(e)[:100]}", flush=True)
    return out


def _fluss_anzahl(flows):
    if isinstance(flows, dict) and flows.get("__aggregat"):
        return int(flows.get("flow_count") or 0)
    return len(flows)


def _flows(fenster_tage, min_flows=1):
    """Flows des Fensters als Aggregation aus OpenSearch holen.

    Vorher wurden alle Dokumente (7 Tage, rund 49 Mio.) nach Python geholt
    und nach `_id` sortiert. Das belastete Fielddata und den Heap. Jetzt
    aggregiert OpenSearch je Quell-IP: Peers, Ports, Stunden-/Tagesvolumen,
    aktive Zeiten und Flusszahl. Es kommen nur die Aggregate zurueck.
    """
    seit = (datetime.now(timezone.utc) - timedelta(days=fenster_tage)).isoformat()
    info = _rollen()
    ips = [str(ip) for ip in info if ip]
    if not ips:
        return {}, True
    intern = [ip for ip in ips if _ist_intern(ip)]

    def _peer_agg(filt):
        return {"filter": filt, "aggs": {
            "n": {"cardinality": {"field": "dst_ip"}},
            "p": {"terms": {"field": "dst_ip", "size": PEER_LIMIT},
                  "aggs": {"letzt": {"max": {"field": "ingested_at"}}}}}}

    intern_filter = ({"terms": {"dst_ip": intern}} if intern
                     else {"match_none": {}})
    extern_filter = ({"bool": {"must_not": [{"terms": {"dst_ip": intern}}]}}
                     if intern else {"match_all": {}})
    body = {
        "size": 0,
        "query": {"bool": {"filter": [
            {"range": {"ingested_at": {"gte": seit}}},
            {"terms": {"src_ip": ips}},
            _flow_dedup_filter()]}},
        "aggs": {"quellen": {
            "terms": {"field": "src_ip", "size": 2000, "min_doc_count": 1},
            "aggs": {
                "erst": {"min": {"field": "ingested_at"}},
                "letzt": {"max": {"field": "ingested_at"}},
                "ports_out": {"terms": {"field": "dst_port", "size": 200}},
                "ports_in": {"terms": {"field": "src_port", "size": 200}},
                "stunden": {
                    "date_histogram": {"field": "ingested_at",
                                       "calendar_interval": "hour",
                                       "time_zone": _lokale_tz_name(),
                                       "min_doc_count": 1},
                    "aggs": {"bytes": {"sum": {"field": "bytes"}}}},
                "tage": {
                    "date_histogram": {"field": "ingested_at",
                                       "calendar_interval": "day",
                                       "time_zone": _lokale_tz_name(),
                                       "min_doc_count": 1},
                    "aggs": {"bytes": {"sum": {"field": "bytes"}}}},
                "tage_extern": {
                    "filter": _extern_flow_filter(),
                    "aggs": {"tage": {
                        "date_histogram": {"field": "ingested_at",
                                           "calendar_interval": "day",
                                           "time_zone": _lokale_tz_name(),
                                           "min_doc_count": 1},
                        "aggs": {"bytes": {"sum": {"field": "bytes"}}}}}},
                "peers_int": _peer_agg(intern_filter),
                "peers_ext": _peer_agg(extern_filter),
            }}}}
    try:
        # Die Aggregation ueber sieben Tage kann laenger als das
        # Standard-Zeitlimit (10 s) brauchen; sie laeuft im Hintergrund.
        r = client.search(index=FLOW_INDEX, body=body, request_timeout=300)
    except Exception as e:
        print(f"[profiles] Flows nicht lesbar: {str(e)[:120]}", flush=True)
        return {}, False

    nach_ip = {}
    for b in (r.get("aggregations", {}).get("quellen", {}) or {}).get("buckets", []):
        ip = str(b.get("key") or "")
        if not ip:
            continue
        def _peers(agg):
            return {
                "total": int((agg or {}).get("n", {}).get("value") or 0),
                "peers": [{
                    "ip": str(x.get("key")),
                    "hits": int(x.get("doc_count") or 0),
                    "ports": [],
                    "last": (x.get("letzt") or {}).get("value_as_string"),
                } for x in ((agg or {}).get("p", {}) or {}).get("buckets", [])],
            }
        nach_ip[ip] = {
            "__aggregat": True,
            "flow_count": int(b.get("doc_count") or 0),
            "erst": (b.get("erst") or {}).get("value_as_string"),
            "letzt": (b.get("letzt") or {}).get("value_as_string"),
            "stunden": [(
                x.get("key_as_string"), int(x.get("doc_count") or 0),
                int((x.get("bytes") or {}).get("value") or 0))
                for x in (b.get("stunden", {}) or {}).get("buckets", [])],
            "tage": [(
                x.get("key_as_string"),
                int((x.get("bytes") or {}).get("value") or 0))
                for x in (b.get("tage", {}) or {}).get("buckets", [])],
            "tage_extern": [(
                x.get("key_as_string"),
                int((x.get("bytes") or {}).get("value") or 0))
                for x in ((b.get("tage_extern") or {}).get("tage") or {}
                          ).get("buckets", [])],
            "ports_out": {str(x.get("key")): int(x.get("doc_count") or 0)
                          for x in (b.get("ports_out", {}) or {}).get("buckets", [])},
            "ports_in": {str(x.get("key")): int(x.get("doc_count") or 0)
                         for x in (b.get("ports_in", {}) or {}).get("buckets", [])},
            "peers_internal": _peers(b.get("peers_int")),
            "peers_external": _peers(b.get("peers_ext")),
        }
    return nach_ip, True


def _baue_profil_agg(asset_id, agg, asset_info, fenster_tage):
    """Profil aus der Aggregation bauen, gleiche Felder wie baue_profil."""
    def _peer_dict(seite):
        out = {}
        for p in (seite or {}).get("peers", []):
            eintrag = {"hits": p.get("hits", 0),
                       "ports": sorted(p.get("ports") or []),
                       "last": p.get("last")}
            if p.get("ip") in asset_info and asset_info[p["ip"]].get("hostname"):
                eintrag["name"] = asset_info[p["ip"]]["hostname"]
            out[p.get("ip")] = eintrag
        return out

    stunden = agg.get("stunden") or []
    bytes_werte = [x[2] for x in stunden]
    conns_werte = [x[1] for x in stunden]
    heute_tag = _lokale_tag(datetime.now(timezone.utc))
    tages_werte = [b for tag, b in (agg.get("tage") or [])
                   if str(tag)[:10] != heute_tag and b > 0]
    roh_extern = agg.get("tage_extern") or []
    if isinstance(roh_extern, dict):
        roh_extern = (roh_extern.get("buckets")
                      or (roh_extern.get("tage") or {}).get("buckets") or [])
        roh_extern = [(x.get("key_as_string"),
                       int((x.get("bytes") or {}).get("value") or 0))
                      for x in roh_extern]
    tages_werte_extern = [b for tag, b in roh_extern
                          if str(tag)[:10] != heute_tag and b > 0]
    stunden_des_tages = set()
    for tag, _conns, _bytes in stunden:
        if tag and len(tag) >= 13:
            try:
                stunden_des_tages.add(int(tag[11:13]))
            except ValueError:
                pass
    aktiv_tage = {str(tag)[:10] for tag, _b in (agg.get("tage") or [])
                  if tag}
    history_tage = 0
    try:
        if agg.get("erst") and agg.get("letzt"):
            a = datetime.fromisoformat(str(agg["erst"]).replace("Z", "+00:00"))
            b = datetime.fromisoformat(str(agg["letzt"]).replace("Z", "+00:00"))
            history_tage = round((b - a).total_seconds() / 86400, 2)
    except Exception:
        history_tage = 0
    info = asset_info.get(asset_id, {})
    pint = _peer_dict(agg.get("peers_internal"))
    pext = _peer_dict(agg.get("peers_external"))
    return {
        "asset_id": asset_id,
        "role": info.get("role") or "unknown",
        "updated": datetime.now(timezone.utc).isoformat(),
        "history_days": history_tage,
        "window_days": fenster_tage,
        "flow_count": int(agg.get("flow_count") or 0),
        "peers": {"internal": pint, "external": pext},
        "peers_internal_total": int((agg.get("peers_internal") or {}).get("total") or 0),
        "peers_external_total": int((agg.get("peers_external") or {}).get("total") or 0),
        "peer_limit": PEER_LIMIT,
        "services": {
            "dst_ports_out": dict(list(sorted((agg.get("ports_out") or {}).items(),
                                              key=lambda x: -x[1]))[:200]),
            "dst_ports_in": dict(list(sorted((agg.get("ports_in") or {}).items(),
                                             key=lambda x: -x[1]))[:200]),
        },
        "volume": {
            "bytes_per_hour": {"median": int(median(bytes_werte)),
                               "p95": int(p95(bytes_werte)),
                               "samples": len(bytes_werte)},
            "bytes_per_day": {"median": int(median(tages_werte)),
                              "samples": len(tages_werte)},
            "bytes_per_day_extern": {
                "median": int(median(tages_werte_extern)),
                "samples": len(tages_werte_extern)},
            "conns_per_hour": {"median": int(median(conns_werte)),
                               "p95": int(p95(conns_werte)),
                               "samples": len(conns_werte)},
        },
        "time": {"active_hours": sorted(stunden_des_tages),
                 "active_days": len(aktiv_tage)},
        "namespace": {"families": [], "unique": 0},
    }


def _namen():
    """Haeufige Hostnamen als Kurznamen: IP -> sprechender Name."""
    return {}


def baue_profil(asset_id, flows, asset_info, fenster_tage, namen=None):
    """Ein Profil aus den Flows eines Assets."""
    if isinstance(flows, dict) and flows.get("__aggregat"):
        return _baue_profil_agg(asset_id, flows, asset_info, fenster_tage)
    namen = namen or {}

    def kurz(ip):
        """Anzeigename: Hostname wenn bekannt, sonst IP."""
        info = asset_info.get(ip)
        if info and info.get("hostname"):
            return info["hostname"]
        return ip

    # ---- peers ----
    intern, extern = {}, {}
    ports_out = Counter()
    ports_in = Counter()
    for f in flows:
        ziel = f.get("dst_ip")
        if not ziel:
            continue
        b = int(f.get("bytes") or 0)
        p = f.get("dst_port")
        eintrag = {"hits": 1, "ports": set(), "last": f.get("ingested_at")}
        if _ist_intern(ziel):
            if ziel in intern:
                intern[ziel]["hits"] += 1
                intern[ziel]["last"] = max(intern[ziel]["last"] or "",
                                           f.get("ingested_at") or "")
            else:
                intern[ziel] = eintrag
            if p:
                intern[ziel]["ports"].add(p)
        else:
            if ziel in extern:
                extern[ziel]["hits"] += 1
                extern[ziel]["last"] = max(extern[ziel]["last"] or "",
                                           f.get("ingested_at") or "")
            else:
                extern[ziel] = eintrag
            if p:
                extern[ziel]["ports"].add(p)
        if p:
            ports_out[p] += 1
        # Quellports der beobachteten Verbindungen.

        sp = f.get("src_port")
        if sp:
            ports_in[sp] += 1

    def _fertig(d):
        # Nach Treffern sortieren, dann begrenzen - die wichtigen Peers bleiben.
        # Peers immer unter der IP: der Abgleich gegen neue Verbindungen laeuft
        # ueber IPs. Ein Hostname als Schluessel macht den Vergleich wertlos
        # (gemessen: new_internal_peer meldete 7324 Treffer statt weniger).
        sortiert = sorted(d.items(), key=lambda x: -x[1]["hits"])[:PEER_LIMIT]
        out = {}
        for ip, v in sortiert:
            eintrag = {
                "hits": v["hits"],
                "ports": sorted(v["ports"])[:10],
                "last": v["last"],
            }
            name = kurz(ip)
            if name and name != ip:
                eintrag["name"] = name
            out[ip] = eintrag
        return out

    # ---- volume: Bytes und Verbindungen pro Stunde ----
    pro_stunde = defaultdict(lambda: {"bytes": 0, "conns": 0})
    for f in flows:
        ts = f.get("ingested_at") or f.get("flow_start")
        if not ts:
            continue
        stunde = ts[:13]          # 2026-11-12T22
        pro_stunde[stunde]["bytes"] += int(f.get("bytes") or 0)
        pro_stunde[stunde]["conns"] += 1
    bytes_werte = [v["bytes"] for v in pro_stunde.values()]
    conns_werte = [v["conns"] for v in pro_stunde.values()]

    # Tagesvolumen. Die Regel `outbound_volume` vergleicht den heutigen

    # Tag mit dem Median der eigenen Tage - nicht mit einer absoluten Zahl.
    pro_tag = defaultdict(int)
    pro_tag_extern = defaultdict(int)
    ext = _exporter_extern()
    for f in flows:
        ts = f.get("ingested_at") or f.get("flow_start")
        if ts:
            tag = _lokale_tag(ts)
            if tag:
                pro_tag[tag] += int(f.get("bytes") or 0)
                if (not _ist_intern(f.get("dst_ip"))
                        and str(f.get("exporter_ip") or "").lower() in ext):
                    pro_tag_extern[tag] += int(f.get("bytes") or 0)
    # Der laufende Tag ist unvollständig und würde den Median nach unten
    # ziehen - verglichen wird mit abgeschlossenen Tagen.
    heute_tag = _lokale_tag(datetime.now(timezone.utc))
    tages_werte = [v for tag, v in pro_tag.items()
                   if tag != heute_tag and v > 0]
    tages_werte_extern = [v for tag, v in pro_tag_extern.items()
                          if tag != heute_tag and v > 0]

    # ---- time: aktive Stunden ----
    stunden = set()
    tage = set()
    for f in flows:
        ts = f.get("ingested_at") or f.get("flow_start")
        if ts and len(ts) >= 13:
            try:
                stunden.add(int(ts[11:13]))
            except ValueError:
                pass
        if ts and len(ts) >= 10:
            tage.add(ts[:10])
    active_days = len(tage)

    # ---- history ----
    zeiten = sorted(t for f in flows
                    if (t := (f.get("ingested_at") or f.get("flow_start"))))
    if zeiten:
        try:
            a = datetime.fromisoformat(zeiten[0].replace("Z", "+00:00"))
            b = datetime.fromisoformat(zeiten[-1].replace("Z", "+00:00"))
            history_tage = round((b - a).total_seconds() / 86400, 2)
        except Exception:
            history_tage = 0
    else:
        history_tage = 0

    info = asset_info.get(asset_id, {})
    return {
        "asset_id": asset_id,
        "role": info.get("role") or "unknown",
        "updated": datetime.now(timezone.utc).isoformat(),
        "history_days": history_tage,
        "window_days": fenster_tage,
        "flow_count": len(flows),
        "peers": {"internal": _fertig(intern), "external": _fertig(extern)},
        # Die Gesamtzahl vor der Begrenzung - sonst sieht das Profil aus, als
        # haette der Resolver nur 150 Ziele.
        "peers_internal_total": len(intern),
        "peers_external_total": len(extern),
        "peer_limit": PEER_LIMIT,
        "services": {
            "dst_ports_out": {str(k): v for k, v in ports_out.most_common(200)},
            "dst_ports_in": {str(k): v for k, v in ports_in.most_common(200)},
        },
        "volume": {
            "bytes_per_hour": {
                "median": int(median(bytes_werte)),
                "p95": int(p95(bytes_werte)),
                "samples": len(bytes_werte),
            },
            # Median der Tageswerte, für den relativen Volumenvergleich.

            "bytes_per_day": {
                "median": int(median(tages_werte)),
                "samples": len(tages_werte),
            },
            "bytes_per_day_extern": {
                "median": int(median(tages_werte_extern)),
                "samples": len(tages_werte_extern),
            },
            "conns_per_hour": {
                "median": int(median(conns_werte)),
                "p95": int(p95(conns_werte)),
                "samples": len(conns_werte),
            },
        },
        "time": {"active_hours": sorted(stunden), "active_days": active_days},
        "namespace": {"families": [], "unique": 0},
    }


def ergaenze_namespace(profil, asset_id):
    """Domain-Familien aus ndr-dns - der Flow-Index hat kein domain-Feld."""
    try:
        seit = (datetime.now(timezone.utc)
                - timedelta(days=profil.get("window_days", 7))).isoformat()
        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"term": {"client_ip": asset_id}},
                {"range": {"@timestamp": {"gte": seit}}},
            ]}},
            "aggs": {"d": {"terms": {"field": "domain", "size": 2000}},
                     "u": {"cardinality": {"field": "domain"}}},
        })
        doms = [b["key"] for b in r["aggregations"]["d"]["buckets"]]
        fams = sorted({f for d in doms if (f := registrierbare_domain(d))})
        # unique ist die Kardinalität, nicht die Länge der

        # auf 2000 gedeckelten Terms-Liste.
        unique = int((r["aggregations"].get("u") or {}).get("value") or 0)
        profil["namespace"] = {"families": fams[:50], "unique": unique,
                               "families_listed": len(fams),
                               "truncated": unique > len(doms)}
    except Exception as e:
        print(f"[profiles] DNS fuer {asset_id} nicht lesbar: {str(e)[:80]}",
              flush=True)
    return profil


def reifegrad(history_days, window_days):
    """Ehrlicher Reifegrad. Ein frisches Profil ist nicht falsch, nur unbelastbar."""
    if not history_days or history_days < 1:
        return "frisch"
    anteil = history_days / max(window_days, 1)
    if anteil < 0.3:
        return "frisch"
    if anteil < 0.7:
        return "im Aufbau"
    return "belastbar"


def ensure_index():
    try:
        if not client.indices.exists(index=PROFILE_INDEX):
            client.indices.create(index=PROFILE_INDEX, body=PROFILE_MAPPING)
            print(f"[profiles] {PROFILE_INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[profiles] Index: {str(e)[:100]}", flush=True)


def neu_berechnen(fenster_tage=None, min_flows=None):
    """Alle Profile neu schreiben. Laeuft im Scheduler, nicht im Request (A-170)."""
    if fenster_tage is None:
        fenster_tage = float(settings.get("PROFILE_WINDOW_DAYS") or 7)
    if min_flows is None:
        min_flows = int(settings.get("PROFILE_MIN_FLOWS") or 5)

    t0 = datetime.now(timezone.utc)
    ensure_index()

    asset_info = _rollen()
    nach_ip, vollstaendig = _flows(fenster_tage, min_flows)
    if not vollstaendig:
        # Ein Teilabruf darf kein bestehendes Profil überschreiben.

        print("[profiles] Abruf unvollständig - Profile bleiben unverändert",
              flush=True)
        return {"assets_total": len(asset_info), "assets_with_flows": 0,
                "profiles_written": 0, "profiles_removed": 0,
                "without_dns": 0, "duration_s": 0.0,
                "unvollstaendig": True}

    # Nur Assets mit genug Daten UND die wirklich Geraete sind.
    # Die Flow-Daten enthalten das halbe Internet als Quelle (gemessen: 5205
    # verschiedene Quell-IPs, davon 169 echte Assets). IPv6-Link-Local und
    # externe Adressen sind keine Assets.
    def _ist_asset(ip):
        if not ip:
            return False
        if ip.startswith("fe80:") or ip.startswith("::"):
            return False
        if ip in asset_info:
            return True
        return _ist_intern(ip)

    kandidaten = {ip: fl for ip, fl in nach_ip.items()
                  if _fluss_anzahl(fl) >= min_flows and _ist_asset(ip)}

    geschrieben = 0
    without_dns = 0
    for ip, flows in kandidaten.items():
        p = baue_profil(ip, flows, asset_info, fenster_tage)
        ergaenze_namespace(p, ip)
        if not p["namespace"]["families"]:
            without_dns += 1
        # "duenn" bei wenig Verkehr: das Profil ist nicht falsch, aber die
        # Stichprobe traegt keine Aussage. Ein Geraet mit 8 Flows am Tag ist
        # genau das, was auffaellt, wenn es ploetzlich 20 hat - es darf nicht
        # ausgeschlossen werden, nur weil es leise ist.
        if _fluss_anzahl(flows) < 50:
            p["maturity"] = "dünn"
        else:
            p["maturity"] = reifegrad(p["history_days"], fenster_tage)
        p["peers_internal_count"] = len(p["peers"]["internal"])
        p["peers_external_count"] = len(p["peers"]["external"])
        p["families_count"] = p["namespace"]["unique"]
        dims = []
        if p["peers"]["internal"] or p["peers"]["external"]:
            dims.append("peers")
        if p["services"]["dst_ports_out"]:
            dims.append("services")
        if p["volume"]["bytes_per_hour"]["samples"]:
            dims.append("volume")
        if p["time"]["active_hours"]:
            dims.append("time")
        if p["namespace"]["families"]:
            dims.append("namespace")
        p["dimensions_available"] = dims
        try:
            client.index(index=PROFILE_INDEX, id=ip, body=p, refresh=False)
            geschrieben += 1
        except Exception as e:
            print(f"[profiles] {ip}: {str(e)[:100]}", flush=True)

    # Profile entfernen, deren Geraet nicht mehr qualifiziert.

    entfernt = 0
    try:
        vorhanden = {h["_id"] for h in _alle_hits(
            PROFILE_INDEX, {"query": {"match_all": {}}, "_source": False})}
        for pid in vorhanden - set(kandidaten):
            try:
                client.delete(index=PROFILE_INDEX, id=pid, refresh=False)
                entfernt += 1
            except Exception:
                pass
    except Exception:
        pass

    try:
        client.indices.refresh(index=PROFILE_INDEX)
    except Exception:
        pass

    dauer = (datetime.now(timezone.utc) - t0).total_seconds()
    print(f"[profiles] {geschrieben} Profile in {dauer:.1f}s "
          f"(Fenster {fenster_tage}d, min {min_flows} Flows, "
          f"{without_dns} ohne DNS-Daten)", flush=True)

    return {
        "assets_total": len(asset_info),
        "assets_with_flows": len(nach_ip),
        "profiles_written": geschrieben,
        "profiles_removed": entfernt,
        "without_dns": without_dns,
        "duration_s": round(dauer, 1),
    }


def hole(asset_id):
    """Ein Profil aus dem Index, oder None."""
    try:
        r = client.get(index=PROFILE_INDEX, id=asset_id)
        return r["_source"]
    except Exception:
        return None


def liste(sort="risk", limit=None):
    """Alle Profile - ohne Deckel; `limit` schneidet nur bewusst ab."""
    try:
        hits = _alle_hits(PROFILE_INDEX, {
            "query": {"match_all": {}},
            "sort": [{"flow_count": "desc"}]})
        out = [h["_source"] for h in hits]
        return out[:limit] if limit else out
    except Exception:
        return []
