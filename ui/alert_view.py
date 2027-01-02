import profiles
"""
nghls - Alarm-Ansicht, Stufe A


Öffnen, verstehen, entscheiden - ohne woanders nachzuschauen.

Was hier passiert, ist bewusst nur Lesen und Zusammenführen: ±30 Minuten um den
Alarm, drei Spuren (DNS, Flow, Syslog), chronologisch verschmolzen. Dazu die
Verknüpfung, die bisher fehlte: eine DNS-Antwort liefert eine IP, und die Flüsse
zu dieser IP stehen direkt daneben.

Keine Testdaten, keine Schreibzugriffe auf Indizes (A-190).
"""
import ipaddress
import re
from datetime import datetime, timedelta, timezone

WINDOW_MIN = 30
MAX_EVENTS = 300
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"
SYSLOG_INDEX = "ndr-syslog"

_IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")


def _parse(ts):
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _local(dt, tz):
    return dt.astimezone(tz).isoformat(timespec="seconds")


def _hhmm(dt, tz):
    return dt.astimezone(tz).strftime("%H:%M:%S")


def _answer_ips(answer):
    """Eine DNS-Antwort kann 'A=203.0.113.4', 'AAAA=…' oder nackt sein."""
    if not answer:
        return []
    return [m for m in _IP_RE.findall(str(answer)) if _valid_ip(m)]


def _valid_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except Exception:
        return False


def _search(client, index, body):
    try:
        return client.search(index=index, body=body)
    except Exception:
        return {"hits": {"hits": []}}


def context(client, asset_ip):
    """Stufe B: Was ist hier normal (Profil) und wie ist es bewertet (Findings/Risiko).

    Beides kann fehlen - liefert die Findings erst. Dann steht dort ein Satz,

    keine leere Tabelle.
    """
    out = {"profile": None, "findings": [], "risk": None}

    # Profil, Konto und Findings fuehren dasselbe Geraet unter
    # verschiedenen Kennungen: das Konto unter dem Asset-Schluessel (bei
    # MAC-Geraeten die MAC), Profil und Findings unter der IP. Ohne die
    # Bruecke blieben hier Profil und Konto leer.
    kennungen = [asset_ip] if asset_ip else []
    try:
        import risk as _risk
        _, namen = _risk.kennungen(asset_ip, client)
        kennungen = sorted({str(n).strip() for n in (namen or [])
                            if str(n).strip()}) or kennungen
    except Exception:
        pass
    if len(kennungen) == 1:
        asset_filter = {"term": {"asset_id": kennungen[0]}}
    elif kennungen:
        asset_filter = {"terms": {"asset_id": kennungen}}
    else:
        asset_filter = {"term": {"asset_id": asset_ip}}

    r = _search(client, "ndr-profiles", {
        "size": 1, "query": asset_filter})
    if r["hits"]["hits"]:
        p = r["hits"]["hits"][0]["_source"]
        peers = []
        for scope in ("internal", "external"):
            for name, info in (p.get("peers", {}).get(scope) or {}).items():
                peers.append({"scope": scope, "peer": name,
                              "hits": info.get("hits", 0),
                              "ports": info.get("ports", [])})
        peers.sort(key=lambda x: -x["hits"])
        out["profile"] = {
            "flow_count": p.get("flow_count"),
            "history_days": p.get("history_days"),
            "window_days": p.get("window_days"),
            "updated": p.get("updated"),
            "peers": peers[:6],
        }

    # Das KONTO existiert je Lauf als eigenes Dokument. Ohne Sortierung
    # liefert OpenSearch irgendeines - gemessen wurde ein altes Konto mit
    # höheren Punkten gezeigt, obwohl das neueste längst unter der Schwelle lag.
    r = _search(client, "ndr-risk", {
        "size": 1, "query": asset_filter,
        "sort": [{"ts": "desc"}]})
    if r["hits"]["hits"]:
        out["risk"] = r["hits"]["hits"][0]["_source"]

    r = _search(client, "ndr-findings", {
        "size": 20, "query": {"bool": {"filter": [asset_filter],
                                       "must_not": [{"exists": {"field": "expired"}}]}},
        "sort": [{"ts": "desc"}]})
    out["findings"] = [h["_source"] for h in r["hits"]["hits"]]

    return out


def build(client, tz, asset_ip, asset_mac, center_ts, from_ip=None):
    """Gibt Zeitachse, Verknüpfungen, Rohbelege und Kennzahlen zurück."""
    center = _parse(center_ts)
    if center is None:
        return {"events": [], "links": [], "raw_flows": [], "counts": {},
                "window": None, "note": "Zeitstempel des Alarms unlesbar"}
    start = center - timedelta(minutes=WINDOW_MIN)
    end = center + timedelta(minutes=WINDOW_MIN)
    rng = {"range": {"@timestamp": {"gte": start.astimezone(timezone.utc).isoformat(),
                                    "lte": end.astimezone(timezone.utc).isoformat()}}}

    events = []
    counts = {"DNS": 0, "Flow": 0, "Syslog": 0}

    # ---- DNS ----
    dns_hits = []
    if asset_ip:
        r = _search(client, DNS_INDEX, {
            "size": 200, "sort": [{"@timestamp": "asc"}], "query": {"bool": {"filter": [
                {"term": {"client_ip": asset_ip}}, rng]}},
            "_source": ["@timestamp", "domain", "qtype", "status", "answer", "blocked"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            dns_hits.append(s)
            dt = _parse(s.get("@timestamp"))
            if not dt:
                continue
            text = f"{s.get('domain')} ({s.get('qtype')}) → {s.get('status')}"
            if s.get("blocked"):
                text += " · blockiert"
            events.append({"ts": dt.timestamp(), "t": _hhmm(dt, tz), "track": "DNS",
                           "text": text, "raw": s})
            counts["DNS"] += 1

    # ---- Flow ----
    flow_hits = []
    if asset_ip:
        r = _search(client, FLOW_INDEX, {
            "size": 200, "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {
                "filter": [rng, profiles._flow_dedup_filter()],
                "should": [{"term": {"src_ip": asset_ip}},
                           {"term": {"dst_ip": asset_ip}}],
                "minimum_should_match": 1}},
            "_source": ["@timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
                        "protocol", "bytes", "packets", "exporter_ip"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            flow_hits.append(s)
            dt = _parse(s.get("@timestamp"))
            if not dt:
                continue
            # ICMP und Multicast haben keinen Port - "None" im Text sieht wie ein
            # Fehler aus, ein Strich ist die ehrliche Aussage.
            sp = s.get("src_port")
            dp = s.get("dst_port")
            text = (f"{s.get('src_ip')}:{sp if sp is not None else '-'} → "
                    f"{s.get('dst_ip')}:{dp if dp is not None else '-'} "
                    f"{s.get('protocol') or ''} · {s.get('bytes') or 0} B")
            events.append({"ts": dt.timestamp(), "t": _hhmm(dt, tz), "track": "Flow",
                           "text": text, "raw": s})
            counts["Flow"] += 1

    # ---- Syslog ----
    # Über die MAC normalerweise; bei -Alarmen ist der Absender die

    # interessante Adresse (`from_ip`), nicht der Host, auf dem HA läuft.
    syslog_hits = []
    syslog_should = []
    if asset_mac:
        syslog_should.append({"term": {"client_mac": str(asset_mac).lower()}})
    if from_ip:
        syslog_should.append({"term": {"from_ip": str(from_ip)}})
    if syslog_should:
        r = _search(client, SYSLOG_INDEX, {
            "size": 100, "sort": [{"@timestamp": "asc"}], "query": {"bool": {
                "filter": [rng],
                "should": syslog_should,
                "minimum_should_match": 1}},
            "_source": ["@timestamp", "device", "app", "message", "event_type",
                        "action", "outcome", "from_ip", "source_ip"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            syslog_hits.append(s)
            dt = _parse(s.get("@timestamp"))
            if not dt:
                continue
            msg = str(s.get("message") or "")[:110]
            events.append({"ts": dt.timestamp(), "t": _hhmm(dt, tz), "track": "Syslog",
                           "text": f"{s.get('device') or ''} {s.get('app') or ''}: {msg}".strip(),
                           "raw": s})
            counts["Syslog"] += 1

    events.sort(key=lambda e: e["ts"])
    truncated = len(events) > MAX_EVENTS
    events = events[:MAX_EVENTS]

    # ---- DNS → Flow verknüpfen ----
    # Für jede aufgelöste IP: die Flüsse zu genau dieser IP im Fenster.
    links = []
    seen = {}
    for s in dns_hits:
        dom = s.get("domain")
        for ip in _answer_ips(s.get("answer")):
            key = (dom, ip)
            if key in seen:
                continue
            related = [f for f in flow_hits
                       if f.get("dst_ip") == ip or f.get("src_ip") == ip]
            if not related:
                continue
            seen[key] = True
            links.append({
                "domain": dom,
                "ip": ip,
                "flows": len(related),
                "bytes": sum(int(f.get("bytes") or 0) for f in related),
                "first": _hhmm(_parse(related[0].get("@timestamp")), tz)
                if _parse(related[0].get("@timestamp")) else None,
                "last": _hhmm(_parse(related[-1].get("@timestamp")), tz)
                if _parse(related[-1].get("@timestamp")) else None,
            })
    links.sort(key=lambda x: -x["flows"])

    # Rohbelege: die ersten drei Flüsse zu verknüpften IPs, unverändert
    linked_ips = {l["ip"] for l in links}
    raw_flows = [f for f in flow_hits
                 if f.get("dst_ip") in linked_ips or f.get("src_ip") in linked_ips][:3]

    return {
        "events": events,
        "links": links,
        "raw_flows": raw_flows,
        "raw_dns": dns_hits[:3],
        "counts": counts,
        "truncated": truncated,
        "window": {"from": _local(start, tz), "to": _local(end, tz),
                   "minutes": WINDOW_MIN, "center": _local(center, tz)},
        "note": None if (dns_hits or flow_hits or syslog_hits)
                else "keine Ereignisse im Fenster",
    }
