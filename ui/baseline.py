# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Baseline pro Asset (Schritt 4)

Erzeugt eine statistische Beschreibung dessen, was für ein Asset normal war.

Auflagen aus Hermes' Review (A-50..A-57):
- A-50: window_days = tatsächlich gemessener Zeitraum, nicht 7
- A-51: *_per_day ist null, solange < 24 h Daten - keine Hochrechnung
- A-52: Asset ohne Beobachtung -> confidence none, Null-Felder
- A-53: Zwei Läufe -> 167 Dokumente, keine Duplikate (Upsert)
- A-54: POST /recompute gegen parallele Läufe geschützt
- A-55: Alle Zeiten mit Offset
- A-56: Laufzeit messen und speichern (compute_ms)
- A-57: data_coverage macht Datenlücken sichtbar
"""
import json
import threading
import time
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Request, Query
from fastapi.responses import HTMLResponse, JSONResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError
import settings
import profiles

router = APIRouter()

BASELINE_INDEX = "ndr-baseline"
ASSET_INDEX = "ndr-assets"
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"

MAX_WINDOW_DAYS = 7
RECOMPUTE_INTERVAL_MIN = 15

client: OpenSearch = None
templates = None
TZ = None

_recompute_lock = threading.Lock()

MAPPING = {"properties": {
    "asset_ip":       {"type": "ip"},
    "asset_name":     {"type": "keyword"},
    "role":           {"type": "keyword"},
    "computed_at":    {"type": "date"},
    "window_minutes": {"type": "integer"},
    "window_days":    {"type": "float"},
    "data_coverage":  {"type": "float"},
    "confidence":     {"type": "keyword"},
    "sample_count":   {"type": "integer"},
    "compute_ms":     {"type": "integer"},
    "dns":            {"type": "object"},
    "domains_listed": {"type": "integer"},
    "flow":           {"type": "object"},
    # Kennzeichnung der Rechenart. Alte Dokumente (globales Fenster)

    # haben diese Felder nicht. `long`, weil OpenSearch Zahlen aus bereits
    # geschriebenen Dokumenten dynamisch als long abgelegt hat und ein
    # spaeteres put_mapping mit `integer` daran scheitert.
    "rechenart":         {"type": "long"},
    "fenster_je_geraet": {"type": "boolean"},
}}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _local(iso_utc):
    if not iso_utc:
        return None
    try:
        dt = datetime.fromisoformat(iso_utc.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ).isoformat()
    except Exception:
        return iso_utc


def _tz_name():
    try:
        return getattr(TZ, "key", str(TZ))
    except Exception:
        return None


def ensure_index():
    if client.indices.exists(index=BASELINE_INDEX):
        client.indices.put_mapping(index=BASELINE_INDEX, body=MAPPING)
        return False
    client.indices.create(index=BASELINE_INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": MAPPING})
    return True


def _geraete_filter(name, ip, hostname=None):
    """: Der Query-Filter, der "dieses Gerät" meint - je Quelle.


    Eine Stelle: `measure_window()` und `referenz.erste_vollstaendige_woche()`
    brauchen ihn. Eine zweite Kopie würde auseinanderlaufen.

    dns     -> client_ip
    flow    -> src_ip ODER dst_ip (beide Richtungen)
    syslog  -> source_ip ODER host.keyword (Adresse oder Name)
    """
    if not ip:
        return {"match_all": {}}
    if name == "dns":
        return {"term": {"client_ip": ip}}
    if name == "flow":
        return {"bool": {"should": [
            {"term": {"src_ip": ip}},
            {"term": {"dst_ip": ip}},
        ], "minimum_should_match": 1,
            "filter": [profiles._flow_dedup_filter()]}}
    # syslog
    soll = [{"term": {"source_ip": ip}}, {"term": {"host.keyword": ip}}]
    if hostname:
        soll.append({"term": {"host.keyword": hostname}})
    return {"bool": {"should": soll, "minimum_should_match": 1}}


def _zeitklausel(von, bis):
    """: fester Zeitraum [von, bis) - fuer die Referenzwoche."""

    if not von or not bis:
        return []
    return [{"range": {"@timestamp": {"gte": von, "lt": bis}}}]


def _mit_zeit(query, von, bis):
    """Nur mit Fenster umhüllen - ohne bleibt die Query-Form unverändert."""
    klauseln = _zeitklausel(von, bis)
    if not klauseln:
        return query
    return {"bool": {"filter": [query] + klauseln}}


def measure_window(ip=None, hostname=None, von=None, bis=None):
    """: Das Fenster DIESES Geraets, nicht des ganzen Index.


    A-50 hat den Zeitraum gemessen statt 7 anzunehmen - aber ueber alle
    Dokumente. Ein Index mit 17 Tagen Fremddaten und einem Geraet mit
    1 Tag Historie ergab window_days 17,5 und data_coverage 2,493.

    Ohne `ip` bleibt das alte Verhalten (global) - fuer den Gesamtueberblick
    eines Laufs, nicht fuer Raten je Geraet.
    """
    spans = {}
    for name, index in [("dns", DNS_INDEX), ("flow", FLOW_INDEX), ("syslog", "ndr-syslog")]:
        try:
            koerper = {
                "size": 0,
                "aggs": {"mn": {"min": {"field": "@timestamp"}},
                         "mx": {"max": {"field": "@timestamp"}},
                         "cnt": {"value_count": {"field": "@timestamp"}}}}
            koerper["query"] = _mit_zeit(
                _geraete_filter(name, ip, hostname), von, bis)
            r = client.search(index=index, body=koerper)
            a = r["aggregations"]
            mn, mx = a["mn"].get("value_as_string"), a["mx"].get("value_as_string")
            if mn and mx:
                d0 = datetime.fromisoformat(mn.replace("Z", "+00:00"))
                d1 = datetime.fromisoformat(mx.replace("Z", "+00:00"))
                spans[name] = {"from": mn, "to": mx,
                               "minutes": max(0, (d1 - d0).total_seconds() / 60),
                               "docs": int(a["cnt"]["value"])}
        except Exception:
            spans[name] = None
    return spans


def confidence_for(window_minutes, samples):
    """Hermes' korrigierte Tabelle: Zeit UND Stichproben.
    Ein Gerät mit 3 Beobachtungen in 7 Tagen ist nicht 'high' - es war nur selten da."""
    if window_minutes < 60 or samples < 10:
        return "none"
    if window_minutes < 60 * 48 or samples < 50:
        return "low"
    if window_minutes < 60 * 24 * 7 or samples < 200:
        return "medium"
    return "high"


def compute_asset(asset, span_limits, von=None, bis=None):
    """Baseline für ein Asset. Rechnet nur, was die Datenlage hergibt.

    : Mit `von`/`bis` rechnet sie einen FESTEN Zeitraum - so entsteht

    die Referenzwoche aus ihrem historischen Fenster, nicht aus den letzten
    sieben Tagen.

    : Raten und Abdeckung beziehen sich auf das Fenster DIESES Geraets

    (aus `measure_window(ip)`), nicht auf das globale `span_limits`. Sonst
    teilt ein Geraet mit einem Tag Historie durch siebzehn.
    """
    ip = asset.get("ip")
    hostname = asset.get("hostname")
    role = asset.get("role")
    name = hostname or ip

    # --- DNS ---
    dns = {"total_queries": 0, "unique_domains": 0, "domains": [],
           "blocked": 0, "blocked_share": None}
    samples = 0
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": _mit_zeit({"term": {"client_ip": ip}}, von, bis),
            "aggs": {
                "doms": {"terms": {"field": "domain", "size": 30}},
                "card": {"cardinality": {"field": "domain", "precision_threshold": 40000}},
                "blocked": {"filter": {"term": {"blocked": True}}},
            }})
        total = r["hits"]["total"]["value"]
        samples += total
        if total:
            doms = [{"name": b["key"], "count": b["doc_count"],
                     "share": round(b["doc_count"] / total, 4)}
                    for b in r["aggregations"]["doms"]["buckets"]]
            blocked = r["aggregations"]["blocked"]["doc_count"]
            # A-43: unique_domains ist die KARDINALITÄT, nicht die Länge der Anzeigeliste.
            # Die Liste ist bei 30 gedeckelt - für die Anzeige reicht das, als Zähler wäre
            # es gelogen (Iphone: 516 Domains, Liste 30).
            dns.update({
                "total_queries": total,
                "unique_domains": int(r["aggregations"]["card"]["value"] or 0),
                "domains_listed": len(doms),
                "domains": doms,
                "blocked": blocked,
                "blocked_share": round(blocked / total, 4) if total else None,
            })
    except Exception:
        pass

    # das eigene Fenster. Gekappt auf MAX_WINDOW_DAYS.

    eigene_min = 0.0
    if ip:
        eigen = measure_window(ip, hostname, von, bis) or {}
        for _name, _sp in eigen.items():
            if _sp and _sp.get("minutes"):
                eigene_min = max(eigene_min, float(_sp["minutes"]))
    if von and bis:
        try:
            d0 = datetime.fromisoformat(str(von).replace("Z", "+00:00"))
            d1 = datetime.fromisoformat(str(bis).replace("Z", "+00:00"))
            eigene_min = max(0.0, (d1 - d0).total_seconds() / 60)
        except ValueError:
            pass
    eigene_min = min(eigene_min, MAX_WINDOW_DAYS * 24 * 60)
    eigene_h = eigene_min / 60.0
    eigene_tage = eigene_min / (24 * 60)

    # auch die DNS-Rate durch das eigene Fenster - und wie A-51

    # keine Hochrechnung unter 24 h Daten.
    dns["queries_per_day"] = (int(dns["total_queries"] / eigene_h * 24)
                              if dns.get("total_queries") and eigene_h >= 24
                              else None)

    # --- Flow ---
    flow = {"bytes_out_total": 0, "bytes_in_total": 0,
            "bytes_out_per_day": None, "bytes_in_per_day": None,
            "connections_total": 0, "partners_internal": [], "partners_external": []}
    try:
        out_b, in_b, conn = 0, 0, 0
        peers = {}
        for field_self, field_peer, direction in [
                ("src_ip", "dst_ip", "out"), ("dst_ip", "src_ip", "in")]:
            f = client.search(index=FLOW_INDEX, body={
                "size": 0,
                "query": _mit_zeit({"bool": {"filter": [
                    {"term": {field_self: ip}},
                    profiles._flow_dedup_filter()]}}, von, bis),
                "aggs": {
                    "b": {"sum": {"field": "bytes"}},
                    "peers": {"terms": {"field": field_peer, "size": 50},
                              "aggs": {"b": {"sum": {"field": "bytes"}}}},
                }})
            gb = int(f["aggregations"]["b"]["value"] or 0)
            gc = f["hits"]["total"]["value"]
            conn += gc
            samples += gc
            if direction == "out":
                out_b += gb
            else:
                in_b += gb
            for b in f["aggregations"]["peers"]["buckets"]:
                peer = b["key"]
                if peer == ip:
                    continue
                peers[peer] = peers.get(peer, 0) + int(b["b"]["value"] or 0)
        _prefixes = settings.get("INTERNAL_PREFIXES") or []
        internal = sorted([p for p in peers
                           if any(p.startswith(pref) for pref in _prefixes)])
        external = sorted([p for p in peers if p not in internal])
        flow.update({
            "bytes_out_total": out_b, "bytes_in_total": in_b,
            "connections_total": conn,
            "partners_internal": internal[:20], "partners_external": external[:20],
        })
        # durch das EIGENE Fenster teilen, nicht durch das globale.

        # `hours` kommt aus `span_limits` (global) - hier gilt `eigene_h`.
        if eigene_h >= 24:
            flow["bytes_out_per_day"] = int(out_b / eigene_h * 24)
            flow["bytes_in_per_day"] = int(in_b / eigene_h * 24)
    except Exception:
        pass

    return {
        "asset_ip": ip,
        "asset_name": name,
        "role": role,
        "computed_at": datetime.now(TZ).isoformat(),
        # das eigene Fenster, nicht das globale.

        "window_minutes": int(round(eigene_min)),
        "window_days": round(eigene_tage, 2),
        "data_coverage": round(min(1.0, eigene_tage / MAX_WINDOW_DAYS), 3),
        "confidence": confidence_for(eigene_min, samples),
        # Punkt 5: die Kennzeichnung. Ohne sie weiss spaeter niemand,

        # welche Dokumente noch nach der alten Rechenart entstanden sind.
        "rechenart": 2,
        "fenster_je_geraet": True,
        "sample_count": samples,
        "dns": dns,
        "flow": flow,
    }


def recompute():
    """Ein vollständiger Durchlauf über alle Assets. A-54: nur ein Lauf gleichzeitig."""
    if not _recompute_lock.acquire(blocking=False):
        return None, "Lauf bereits aktiv"
    try:
        t0 = time.time()
        created = ensure_index()

        spans = measure_window()
        # A-50: gemeinsames Fenster = das kürzeste verfügbare
        avail = [s["minutes"] for s in spans.values() if s]
        window = {"minutes": min(avail) if avail else 0,
                  "from": min((s["from"] for s in spans.values() if s), default=None),
                  "to": max((s["to"] for s in spans.values() if s), default=None)}

        r = client.search(index=ASSET_INDEX, body={"size": 500,
                                                   "query": {"match_all": {}}})
        assets = [h["_source"] for h in r["hits"]["hits"]]

        docs = []
        verwaist = 0
        for a in assets:
            d = compute_asset(a, window)
            # Ohne IP kann dieses Dokument nie Daten bekommen.

            # Gemessen 01.12.: 2.474 von 2.650 hatten keine IP und
            # sample_count 0 - sie zaehlten als "lernt" mit, obwohl sie
            # unbekannt sind. Kein Baseline-Dokument fuer sie.
            if not d.get("asset_ip"):
                verwaist += 1
                continue
            docs.append(d)
        if verwaist:
            print(f"[baseline] {verwaist} Assets ohne IP uebersprungen "
                  f"(kein Baseline-Dokument)", flush=True)

        compute_ms = int((time.time() - t0) * 1000)
        for d in docs:
            d["compute_ms"] = compute_ms

        body = [{"_index": BASELINE_INDEX, "_id": d["asset_ip"], "_source": d}
                for d in docs]
        if body:
            from opensearchpy import helpers
            helpers.bulk(client, body, refresh=True, raise_on_error=False)

        return {
            "assets": len(docs),
            "compute_ms": compute_ms,
            "index_created": created,
            "window": {"minutes": window["minutes"],
                       "days": round(window["minutes"] / 1440, 3),
                       "from": _local(window["from"]), "to": _local(window["to"]),
                       "tz": _tz_name()},
        }, None
    finally:
        _recompute_lock.release()


@router.post("/api/baseline/recompute")
def api_recompute():
    """A-54: 409, wenn schon ein Lauf aktiv ist."""
    if _recompute_lock.locked():
        return JSONResponse({"error": "Lauf bereits aktiv"}, status_code=409)
    res, err = recompute()
    if err:
        return JSONResponse({"error": err}, status_code=409)
    return res


def lage():
    """ Punkt 2: drei Zahlen statt "X von Y bereit".


    bereit         eigene Historie, ab MAX_WINDOW_DAYS
    lernt          eigene Historie, aber unter MAX_WINDOW_DAYS
    ohne_zuordnung keine IP - diese Baseline kann nie Daten bekommen
                   und ist damit nicht "am Lernen", sondern unbekannt

    Ein Sender ohne IP ist nicht lernend. Das war die Verwechslung, die
    aus 81 bereiten Saendern "81 von 2.578" machte.
    """
    if client is None:
        return {"bereit": 0, "lernt": 0, "ohne_zuordnung": 0, "gesamt": 0}
    try:
        r = client.search(index=BASELINE_INDEX, body={
            "size": 0,
            "aggs": {
                "ohne": {"filter": {"bool": {"must_not": {
                    "exists": {"field": "asset_ip"}}}}},
                "bereit": {"filter": {"bool": {"must": [
                    {"exists": {"field": "asset_ip"}},
                    {"range": {"data_coverage": {"gte": 0.99}}}]}}},
                "lernt": {"filter": {"bool": {"must": [
                    {"exists": {"field": "asset_ip"}},
                    {"range": {"data_coverage": {"lt": 0.99}}}]}}},
            }})
        a = r["aggregations"]
        return {
            "bereit": a["bereit"]["doc_count"],
            "lernt": a["lernt"]["doc_count"],
            "ohne_zuordnung": a["ohne"]["doc_count"],
            "gesamt": r["hits"]["total"]["value"],
        }
    except Exception:
        return {"bereit": 0, "lernt": 0, "ohne_zuordnung": 0, "gesamt": 0}


def domain_seen_before(ip, domain, lookback_days=30):
    """A-43 Weg 2: Die Wahrheit steht nicht in der Baseline-Liste (30er-Deckel),
    sondern im Rohindex. Fuer die Anomalie-Erkennung ist das die verlaessliche Quelle.

    Rueckgabe: {seen: bool, first_seen: iso, count: int}
    """
    try:
        # Bewusst KEIN Zeitfilter auf das Baseline-Fenster: "je zuvor" heisst je zuvor.
        r = client.search(index=DNS_INDEX, body={
            "size": 1,
            "query": {"bool": {"filter": [
                {"term": {"client_ip": ip}},
                {"term": {"domain": domain}},
            ]}},
            "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp"],
            "track_total_hits": True,
        })
        total = r["hits"]["total"]["value"]
        first = None
        if r["hits"]["hits"]:
            first = _local(r["hits"]["hits"][0]["_source"].get("@timestamp"))
        return {"seen": total > 0, "first_seen": first, "count": total}
    except Exception:
        return {"seen": None, "first_seen": None, "count": 0}


@router.get("/api/baseline/{ip}/domain-check")
def api_domain_check(ip: str, domain: str):
    """Prueft gegen den Rohindex, nicht gegen die gekuerzte Baseline-Liste."""
    return {"ip": ip, "domain": domain, **domain_seen_before(ip, domain)}


@router.get("/api/baseline/lage")
def api_baseline_lage():
    """: bereit / lernt / ohne Zuordnung - getrennt."""

    return lage()


@router.get("/api/baseline")
def api_baseline(confidence: str = None, limit: int = 500):
    body = {"size": limit, "query": {"match_all": {}}}
    if confidence:
        body["query"] = {"term": {"confidence": confidence}}
    try:
        r = client.search(index=BASELINE_INDEX, body=body)
        items = [h["_source"] for h in r["hits"]["hits"]]
        return {"total": r["hits"]["total"]["value"], "items": items}
    except Exception:
        return {"total": 0, "items": []}


@router.get("/api/baseline/{ip}")
def api_baseline_one(ip: str):
    try:
        r = client.search(index=BASELINE_INDEX, body={
            "size": 1, "query": {"term": {"asset_ip": ip}}})
        hits = r["hits"]["hits"]
        if not hits:
            return JSONResponse({"error": "keine Baseline"}, status_code=404)
        return hits[0]["_source"]
    except Exception:
        return JSONResponse({"error": "nicht verfügbar"}, status_code=503)
