"""
nghls - WAN- und Auflöser-Status


Eine Störung, drei Ursachen. Das Tool muss sie unterscheiden können, sonst zeigt
"keine Daten" in die falsche Richtung:

  1. Internet weg        -> DNS still UND keine externen Flows
  2. Auflöser kaputt     -> DNS liefert SERVFAIL, Flows laufen weiter
  3. Quelle kaputt       -> nur eine Quelle still (das prüft /system ohnehin)

Primärquelle ist die UDM: sie schreibt `wan-failover-group-base: ... is down [b]`
ins Syslog. Die Ableitung aus DNS + Flows ist die Rückfallebene, wenn Syslog
fehlt oder die Quelle nicht die UDM ist.

Stufe 1 ist rein passiv: kein neuer Container, kein neuer Index, nur Abfragen
auf vorhandenen Daten (A-135). Stufe 2 (aktive Sonde) kommt später.
"""
import ipaddress
import statistics
from datetime import datetime, timezone, timedelta

from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError
import settings

SYSLOG_INDEX = "ndr-syslog"
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"

# Fenster und Schwellen aus dem Auftrag (T17_WAN_Status.md)
WINDOW_MIN = 5
SERVFAIL_WARN = 0.05
SERVFAIL_DOWN = 0.30
FLOW_EMPTY_MIN = 3          # so lange ohne externen Flow = "Internet weg"
BASELINE_MIN = 60           # Minuten für den Median

# Die UDM schreibt zwei Sorten Abschaltungen; A-136 zählt die [b]-Ereignisse.
WAN_DOWN_PHRASE = "is down [b]"
WAN_STATE_PHRASE = "wan-failover-group-base"

client = None
TZ = None


def init(app_client, tz):
    global client, TZ
    client, TZ = app_client, tz


# ---------- Helfer ----------

def _now():
    return datetime.now(TZ)


def _iso(dt):
    return dt.astimezone(TZ).isoformat(timespec="seconds")


def _utc(dt):
    return dt.astimezone(timezone.utc).isoformat()


def _range(field, start, end=None):
    r = {"range": {field: {"gte": _utc(start)}}}
    if end is not None:
        r["range"][field]["lt"] = _utc(end)
    return r


def _count(index, query):
    r = client.search(index=index, body={"size": 0, "query": query,
                                         "track_total_hits": True})
    total = r["hits"]["total"]
    return total["value"] if isinstance(total, dict) else total


def _search(index, body):
    return client.search(index=index, body=body)


def _interne_cidrs():
    """: INTERNAL_CIDR als Liste gueltiger Netze.


    Leer, None oder ein ungueltiger Teil darf nie in eine Query gelangen.
    Fehlt alles, gilt der eingebaute Heimnetz-Bereich.
    """
    roh = settings.get("INTERNAL_CIDR")
    if isinstance(roh, (list, tuple)):
        teile = [str(x).strip() for x in roh]
    elif roh:
        teile = [x.strip() for x in str(roh).split(",")]
    else:
        teile = []
    gueltig, falsch = [], []
    for teil in teile:
        if not teil:
            continue
        try:
            ipaddress.ip_network(teil, strict=False)
            if teil not in gueltig:
                gueltig.append(teil)
        except ValueError:
            falsch.append(teil)
    if falsch:
        print(f"[wan] INTERNAL_CIDR enthaelt ungueltige Teile "
              f"{', '.join(falsch)!r} - verworfen", flush=True)
    if gueltig:
        return gueltig
    eingebaut = list(getattr(settings, "STANDARD_CIDR",
                             ("10.0.0.0/8", "172.16.0.0/12",
                              "192." "168.0.0/16")))
    print("[wan] INTERNAL_CIDR fehlt oder ungueltig - benutze eingebauten "
          f"Bereich {', '.join(eingebaut)}", flush=True)
    return eingebaut


def _interne_clauseln():
    """Ein `term` je internem CIDR - mehrere Netze sind mehrere Klauseln."""
    return [{"term": {"dst_ip": c}} for c in _interne_cidrs()]


def _external_flows_since(start):
    """Flows, deren Ziel nicht im lokalen Netz liegt.
    `term` mit CIDR funktioniert auf `ip`-Feldern; ohne diesen Filter zählt man
    den halben internen Verkehr mit und merkt einen WAN-Ausfall nie."""
    return _count(FLOW_INDEX, {"bool": {
        "filter": [_range("ingested_at", start)],
        "must_not": _interne_clauseln()}})


# ---------- Signale ----------

def dns_window(minutes=WINDOW_MIN):
    """SERVFAIL-Anteil im rollierenden Fenster. Ohne Mindestmenge ist der Anteil
    bedeutungslos - 1 Abfrage mit SERVFAIL ist 100 % und kein Ausfall."""
    start = _now() - timedelta(minutes=minutes)
    r = _search(DNS_INDEX, {
        "size": 0, "query": _range("@timestamp", start),
        "aggs": {"sf": {"filter": {"term": {"status": "SERVFAIL"}}}}})
    total = r["hits"]["total"]
    total = total["value"] if isinstance(total, dict) else total
    sf = r["aggregations"]["sf"]["doc_count"]
    return {"window_min": minutes, "queries": total, "servfail": sf,
            "share": (sf / total) if total else None,
            "enough": total >= 20}


def flow_signals():
    now = _now()
    recent = _external_flows_since(now - timedelta(minutes=WINDOW_MIN))
    quiet = _external_flows_since(now - timedelta(minutes=FLOW_EMPTY_MIN))

    # Median der letzten Stunde als Bezug: nachts fallen die Flows ohnehin.
    start = now - timedelta(minutes=BASELINE_MIN + WINDOW_MIN)
    r = _search(FLOW_INDEX, {
        "size": 0,
        "query": {"bool": {
            "filter": [_range("ingested_at", start)],
            "must_not": _interne_clauseln()}},
        "aggs": {"b": {"date_histogram": {"field": "ingested_at",
                                          "fixed_interval": "5m",
                                          "min_doc_count": 0}}}})
    buckets = [b["doc_count"] for b in r["aggregations"]["b"]["buckets"]][:-1]
    median = statistics.median(buckets) if buckets else None
    return {"window_min": WINDOW_MIN, "external": recent,
            "empty_window_min": FLOW_EMPTY_MIN, "external_recent": quiet,
            "baseline_median": median,
            "below_half": (median is not None and recent < median / 2)}


def wan_state():
    """A-137: ein `is down` ohne folgendes `is up` ist offen, nicht behoben."""
    r = _search(SYSLOG_INDEX, {
        "size": 1, "sort": [{"@timestamp": "desc"}],
        "query": {"match_phrase": {"message": WAN_STATE_PHRASE}},
        "_source": ["@timestamp", "message"]})
    hits = r["hits"]["hits"]
    if not hits:
        return {"known": False, "open": False, "since": None, "since_display": None,
                "age_s": None, "line": None}
    s = hits[0]["_source"]
    msg = s.get("message") or ""
    open_ = " is down" in msg
    ts = s.get("@timestamp")
    since = None
    try:
        since = datetime.fromisoformat(str(ts).replace("Z", "+00:00")).astimezone(TZ)
    except Exception:
        pass
    return {
        "known": True, "open": open_, "since": ts,
        "since_display": since.strftime("%H:%M:%S") if since else None,
        "age_s": (datetime.now(timezone.utc) - since).total_seconds() if since else None,
        "line": msg[-60:],
    }


def wan_events(hours=24):
    """A-136: Abschaltungen je Stunde. Gezählt werden die [b]-Ereignisse -
    die CEF-Zeilen derselben Störung liefern andere Stundenzahlen."""
    end = _now()
    start = end - timedelta(hours=hours)
    q = {"bool": {
        "filter": [_range("@timestamp", start, end)],
        "must": [{"match_phrase": {"message": WAN_DOWN_PHRASE}}]}}
    r = _search(SYSLOG_INDEX, {
        "size": 0, "query": q, "track_total_hits": True,
        "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h",
                                          "time_zone": getattr(TZ, "key", settings.get("DISPLAY_TZ") or "UTC"),
                                          "min_doc_count": 0}}}})
    total = r["hits"]["total"]
    total = total["value"] if isinstance(total, dict) else total
    rows = [{"hour": b["key_as_string"][11:16], "count": b["doc_count"]}
            for b in r["aggregations"]["h"]["buckets"] if b["doc_count"]]
    return {"hours": hours, "total": total, "hourly": rows}


def incidents(hours=24):
    """5-Minuten-Buckets mit SERVFAIL-Anteil >= 5 %, mit den Flows desselben
    Buckets. So lässt sich im Nachhinein sagen, welche Ursache es war."""
    end = _now()
    start = end - timedelta(hours=hours)

    d = _search(DNS_INDEX, {
        "size": 0, "query": _range("@timestamp", start, end),
        "aggs": {"b": {"date_histogram": {"field": "@timestamp", "fixed_interval": "5m",
                                          "time_zone": getattr(TZ, "key", settings.get("DISPLAY_TZ") or "UTC"),
                                          "min_doc_count": 0},
                       "aggs": {"sf": {"filter": {"term": {"status": "SERVFAIL"}}}}}}})

    f = _search(FLOW_INDEX, {
        "size": 0,
        "query": {"bool": {
            "filter": [_range("ingested_at", start, end)],
            "must_not": _interne_clauseln()}},
        "aggs": {"b": {"date_histogram": {"field": "ingested_at", "fixed_interval": "5m",
                                          "min_doc_count": 0}}}})
    flow_map = {b["key"]: b["doc_count"] for b in f["aggregations"]["b"]["buckets"]}

    out = []
    for b in d["aggregations"]["b"]["buckets"]:
        total = b["doc_count"]
        sf = b["sf"]["doc_count"]
        if not total or sf == 0:
            continue
        share = sf / total
        if share < SERVFAIL_WARN:
            continue
        flows = flow_map.get(b["key"], 0)
        if share >= SERVFAIL_DOWN:
            verdict = "Auflöser ausgefallen" if flows else "Internet weg"
        else:
            verdict = "Auflöser gestört" + ("" if flows else " - ohne externe Flows")
        out.append({
            "t": b["key_as_string"],
            "queries": total, "servfail": sf,
            "share_pct": round(share * 100, 1),
            "flows": flows, "verdict": verdict,
        })
    return out[-24:]


def verdict(state, dns, flow):
    """A-130/A-131/A-132: erst die UDM, dann die Ableitung."""
    if state.get("open"):
        return {"status": "down", "label": "ausgefallen",
                "cause": f"UDM meldet WAN down seit {state.get('since_display')}",
                "source": "syslog"}

    share = dns.get("share")
    if dns.get("queries", 0) == 0:
        # Ohne DNS-Daten lässt sich der Auflöser nicht beurteilen. Ein Urteil
        # aus dem Bauch wäre schlimmer als "weiß nicht".
        if flow["external_recent"] == 0:
            if not state.get("known"):
                # Frische Installation: nichts da, auch keine UDM-Meldung.
                # "Internet ausgefallen" wäre hier eine Behauptung ohne Grundlage.
                return {"status": "unknown", "label": "unbekannt",
                        "cause": "keine Daten - weder DNS-Abfragen noch Flows, "
                                 "keine Meldung der UDM",
                        "source": "keine"}
            return {"status": "down", "label": "ausgefallen",
                    "cause": f"keine DNS-Daten und keine externen Flows seit "
                             f"{FLOW_EMPTY_MIN} min",
                    "source": "dns+flow"}
        return {"status": "unknown", "label": "keine Daten",
                "cause": "DNS liefert keine Abfragen - Auflöser nicht beurteilbar",
                "source": "dns"}

    if share >= SERVFAIL_DOWN:
        if flow["external_recent"] == 0:
            return {"status": "down", "label": "ausgefallen",
                    "cause": f"Internet weg - {round(share*100,1)} % SERVFAIL und keine "
                             f"externen Flows seit {FLOW_EMPTY_MIN} min",
                    "source": "dns+flow"}
        return {"status": "down", "label": "ausgefallen",
                "cause": f"Auflöser ausgefallen - {round(share*100,1)} % SERVFAIL, "
                         f"externe Flows laufen weiter",
                "source": "dns+flow"}

    if share >= SERVFAIL_WARN:
        return {"status": "degraded", "label": "gestört",
                "cause": f"Auflöser gestört - {round(share*100,1)} % SERVFAIL, "
                         f"externe Flows laufen",
                "source": "dns+flow"}

    # A-132: ein einzelner leerer Bucket ist kein Ausfall. Erst wenn seit
    # FLOW_EMPTY_MIN kein externer Flow mehr kam UND das Fenster leer ist.
    if flow["external"] == 0 and flow["external_recent"] == 0:
        return {"status": "down", "label": "ausgefallen",
                "cause": f"keine externen Flows seit {FLOW_EMPTY_MIN} min - "
                         f"DNS antwortet normal",
                "source": "dns+flow"}

    return {"status": "ok", "label": "ok",
            "cause": "DNS und externe Flows unauffällig", "source": "dns+flow"}


def quick():
    """Nur das Urteil plus die zwei Signale - für die Übersicht.

    `build_wan()` rechnet zusätzlich 24 h Verläufe und Vorfälle; das ist für die
    Systemseite richtig, für eine Kachel zu teuer.
    """
    try:
        state = wan_state()
        dns = dns_window()
        flow = flow_signals()
        v = verdict(state, dns, flow)
        v["signals"] = {"dns": dns, "flow": flow}
        return v
    except Exception as e:
        # nicht still verschlucken. Die Kachel nennt den Grund,

        # statt "Keine Aussage" ohne Erklärung zu zeigen.
        grund = f"{type(e).__name__}: {str(e)[:140]}"
        print(f"[wan] WAN-Abfrage fehlgeschlagen: {grund}", flush=True)
        return {"status": "unknown", "label": "unbekannt",
                "cause": f"WAN-Abfrage fehlgeschlagen: {grund}",
                "source": "fehler", "error": grund}


def build_wan():
    """Ein Aufruf, ein Urteil, alle Belege."""
    try:
        state = wan_state()
        dns = dns_window()
        flow = flow_signals()
        v = verdict(state, dns, flow)
        v["signals"] = {
            "syslog": {"open": state.get("open"), "since": state.get("since_display"),
                       "known": state.get("known")},
            "dns": dns,
            "flow": flow,
        }
        v["events"] = wan_events()
        v["incidents"] = incidents()
        v["generated_at"] = _iso(_now())
        v["window_min"] = WINDOW_MIN
        return v
    except (OSConnError, TransportError):
        return None
