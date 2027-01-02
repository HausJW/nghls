# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Lebenszeichen der Agenten aus `ndr-host` (`source: agent`).


Das ist nicht „letztes Ereignis": Ein stiller Rechner schreibt keine
Logzeile, der Agent meldet sich trotzdem. schreibt dafuer stuendlich

ein Dokument mit `source: agent`.
"""
from datetime import datetime, timezone

import i18n

INDEX = "ndr-host"
FELDER = ["ts", "@timestamp", "asset_id", "host"]
KURZ_S = 7200          # zwei Stunden


def _leer():
    return {"vorhanden": False, "alter_s": None, "zeit": None,
            "text": i18n.t("agent.heartbeat_none")}


def _zeitpunkt(quelle):
    roh = (quelle or {}).get("ts") or (quelle or {}).get("@timestamp")
    if not roh:
        return None
    try:
        d = datetime.fromisoformat(str(roh).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d


def _vor(sekunden):
    if sekunden < 90:
        return i18n.t("agent.just_now")
    if sekunden < 3600:
        return i18n.t("agent.minutes_ago", n=int(sekunden // 60))
    if sekunden < 48 * 3600:
        return i18n.t("agent.hours_ago", n=int(sekunden // 3600))
    return i18n.t("agent.days_ago", n=int(sekunden // 86400))


def _seit(sekunden):
    if sekunden < 48 * 3600:
        return i18n.t("agent.dur_hours", n=int(sekunden // 3600))
    return i18n.t("agent.dur_days", n=int(sekunden // 86400))


def _info(quelle):
    d = _zeitpunkt(quelle)
    if d is None:
        return _leer()
    jetzt = datetime.now(timezone.utc)
    sekunden = max(0.0, (jetzt - d).total_seconds())
    kurz = _vor(sekunden)
    if sekunden < KURZ_S:
        text = i18n.t("agent.heartbeat", dauer=kurz)
    else:
        text = i18n.t("agent.heartbeat_late", dauer=_seit(sekunden))
    return {"vorhanden": True, "alter_s": sekunden, "kurz": kurz,
            "zeit": d.isoformat(), "text": text}


def alle(client):
    """Neuestes Lebenszeichen je Asset/Host und das neueste insgesamt.

    Aggregation statt Blaettern: `ndr-host` hat Millionen Zeilen, davon
    ueber 60.000 mit `source: agent`. Der alte Durchlauf las ALLE Seiten
    ueber `from` - ab 10.000 Zeilen wirft OpenSearch `Result window is
    too large`, die Ausnahme machte aus allem "nie gemeldet".
    Lebenszeichen sind `action: lebenszeichen` (stuendlich), das sind ein
    paar hundert Zeilen; ein Max je Schluessel reicht.
    """
    leer = {"map": {}, "neueste": _leer()}
    if client is None:
        return leer
    try:
        r = client.search(index=INDEX, body={
            "size": 0, "track_total_hits": False,
            "query": {"bool": {"filter": [
                {"term": {"source": "agent"}},
                {"term": {"action": "lebenszeichen"}},
                {"range": {"@timestamp": {"gte": "now-400d"}}}]}},
            "aggs": {
                "neu": {"max": {"field": "@timestamp"}},
                "a": {"terms": {"field": "asset_id", "size": 1000},
                      "aggs": {"m": {"max": {"field": "@timestamp"}}}},
                "h": {"terms": {"field": "host", "size": 1000},
                      "aggs": {"m": {"max": {"field": "@timestamp"}}}}}})
    except Exception:
        return leer
    map_ = {}
    neueste, nt = _leer(), None
    for agg in ("a", "h"):
        for b in r.get("aggregations", {}).get(agg, {}).get("buckets", []):
            v = (b.get("m") or {}).get("value")
            if v is None:
                continue
            try:
                d = datetime.fromtimestamp(float(v) / 1000.0, timezone.utc)
            except (TypeError, ValueError, OSError):
                continue
            info = _info({"@timestamp": d.isoformat()})
            if not info.get("vorhanden"):
                continue
            if nt is None or d > nt:
                neueste, nt = info, d
            k = b.get("key")
            if k and (k not in map_ or str(map_[k].get("zeit")) < str(info["zeit"])):
                map_[k] = info
    return {"map": map_, "neueste": neueste}
