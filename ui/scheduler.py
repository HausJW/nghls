"""
nghls - Scheduler für die Baseline

- Alle 15 Minuten: Baseline neu berechnen (Upsert, hält 169 Dokumente)
- Täglich 00:05: Snapshot nach ndr-baseline-history (167 Docs/Tag, für Drift)

Ohne diesen Prozess existiert die Baseline nur, wenn jemand POST /recompute aufruft.
"""
import os
import threading
import time
from datetime import datetime, timedelta

import baseline
import settings
import findings
import profiles
import risk
import alerts_from_risk
import verfall
import mitteilungen

INTERVAL_MIN = settings.get("BASELINE_INTERVAL_MIN")
HISTORY_HOUR = settings.get("BASELINE_HISTORY_HOUR")
HISTORY_MINUTE = settings.get("BASELINE_HISTORY_MINUTE")
HISTORY_INDEX = "ndr-baseline-history"

_stop = threading.Event()
_last_findings = None
_last_profile_hour = None
_last_history_day = None
_last_verfall_hour = None

# Ein Datensatz je Geraet und Tag, damit Verlaufsgrafiken einen

# Verlauf haben und kein Sprungbild der Erstaufnahme.
VERLAUF_INDEX = "ndr-verlauf"
_last_verlauf_day = None

# eigener Zeiger fuer den Sigma-Auswerter (Stunden-Takt).

_last_sigma = None
_last_synology = None


def _verlauf_schreiben():
    """: ein Dokument je Geraet und Tag in `ndr-verlauf`.


    Idempotent: die Kennung ist `<asset_id>_<datum>`, ein zweiter Lauf am
    selben Tag ueberschreibt statt zu doppeln.

    Felder: datum, asset_id, offen, behoben, neu, kev, hoechste_stufe.
    """
    client = baseline.client
    heute = datetime.now(baseline.TZ).strftime("%Y-%m-%d")
    try:
        if not client.indices.exists(index=VERLAUF_INDEX):
            client.indices.create(index=VERLAUF_INDEX, body={
                "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                "mappings": {"properties": {
                    "datum": {"type": "keyword"},
                    "asset_id": {"type": "keyword"},
                    "offen": {"type": "integer"},
                    "behoben": {"type": "integer"},
                    "neu": {"type": "integer"},
                    "kev": {"type": "integer"},
                    "hoechste_stufe": {"type": "keyword"},
                }}})
            print(f"[sched] Index {VERLAUF_INDEX} angelegt", flush=True)

        r = client.search(index="ndr-schwachstellen", body={
            "size": 0,
            "aggs": {"g": {
                "terms": {"field": "asset_id", "size": 2000},
                "aggs": {
                    "st": {"terms": {"field": "status", "size": 10}},
                    "kev": {"filter": {"term": {"kev": True}}},
                    "stufe": {"terms": {"field": "stufe", "size": 5}},
                }}}})
        from opensearchpy import helpers
        zeilen = []
        STUFEN = ["kritisch", "hoch", "mittel", "niedrig", "info"]
        for b in r["aggregations"]["g"]["buckets"]:
            asset = b["key"]
            stat = {x["key"]: x["doc_count"] for x in b["st"]["buckets"]}
            stufen = [x["key"] for x in b["stufe"]["buckets"]]
            hoechste = next((x for x in STUFEN if x in stufen), "")
            zeilen.append({
                "_index": VERLAUF_INDEX,
                "_id": f"{asset}_{heute}",
                "_source": {
                    "datum": heute,
                    "asset_id": asset,
                    "offen": stat.get("offen", 0),
                    "behoben": (stat.get("behoben", 0)
                                + stat.get("gepatcht", 0)
                                + stat.get("entfernt", 0)),
                    "neu": 0,
                    "kev": b["kev"]["doc_count"],
                    "hoechste_stufe": hoechste,
                },
            })
        if zeilen:
            helpers.bulk(client, zeilen, refresh=True, raise_on_error=False)
        print(f"[sched] Verlauf {len(zeilen)} Geraete fuer {heute}", flush=True)
        return len(zeilen)
    except Exception as e:
        print(f"[sched] Verlauf-Fehler: {str(e)[:120]}", flush=True)
        return 0


def _snapshot_history():
    """Ein Dokument pro Asset und Tag - die einzige Historie, die einen Preis wert ist."""
    client = baseline.client
    try:
        if not client.indices.exists(index=HISTORY_INDEX):
            client.indices.create(index=HISTORY_INDEX, body={
                "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                "mappings": baseline.MAPPING})
            print(f"[sched] Index {HISTORY_INDEX} angelegt", flush=True)

        from opensearchpy import helpers
        r = client.search(index=baseline.BASELINE_INDEX,
                          body={"size": 500, "query": {"match_all": {}}})
        today = datetime.now(baseline.TZ).strftime("%Y-%m-%d")
        body = []
        for h in r["hits"]["hits"]:
            doc = h["_source"]
            body.append({
                "_index": HISTORY_INDEX,
                "_id": f"{doc['asset_ip']}_{today}",
                "_source": {**doc, "snapshot_date": today},
            })
        if body:
            helpers.bulk(client, body, refresh=True, raise_on_error=False)
        print(f"[sched] Snapshot {len(body)} Assets für {today}", flush=True)
    except Exception as e:
        print(f"[sched] Snapshot-Fehler: {e}", flush=True)


def _loop():
    global _last_history_day, _last_profile_hour, _last_findings, _last_sigma
    global _last_verfall_hour, _last_verlauf_day, _last_synology
    print(f"[sched] gestartet - Baseline alle {INTERVAL_MIN} min, "
          f"Snapshot täglich {HISTORY_HOUR:02d}:{HISTORY_MINUTE:02d}", flush=True)

    while not _stop.is_set():
        try:
            res, err = baseline.recompute()
            if err:
                print(f"[sched] übersprungen: {err}", flush=True)
            else:
                print(f"[sched] {res['assets']} Assets in {res['compute_ms']} ms", flush=True)

            # Regelwerk alle 5 Minuten, danach Konten und Alarme.

            # Ohne diesen Takt passiert nichts: findings.lauf() hatte vorher
            # nur einen Aufrufer (den Test-Endpunkt), ableiten() gar keinen.
            try:
                if baseline.client is not None:
                    findings.client = baseline.client
                    profiles.client = baseline.client
                    risk.client = baseline.client
                    alerts_from_risk.client = baseline.client

                jetzt_f = datetime.now()
                schluessel = jetzt_f.strftime("%Y-%m-%dT%H:%M")[:-1]  # 10-Minuten-Takt
                schluessel_s = jetzt_f.strftime("%Y-%m-%dT%H:%M")[:-1]  # : 10-Minuten-Takt (Reihum, 90 Regeln)

                if _last_findings != schluessel:
                    res_f = findings.lauf(stunden=1, schreiben=True)
                    prof_by = {p["asset_id"]: p for p in profiles.liste()}
                    res_k = risk.materialisiere(prof_by)
                    res_a = alerts_from_risk.ableiten()
                    _last_findings = schluessel
                    print(f"[sched] Regeln: {res_f['befunde']} Befunde "
                          f"({res_f['geschrieben']} neu), "
                          f"{res_k['accounts']} Konten, "
                          f"{res_a['alarme']} Alarme", flush=True)
            except Exception as e:
                print(f"[sched] Regeln/Befunde: {str(e)[:120]}", flush=True)

            # Sigma-Regeln auswerten.

            #
            # GEMESSEN 02.12.: `grep -rn sigma_auswerter ui/*.py` fand
            # keinen Aufrufer. 1.265 Regeln lagen da, niemand wertete sie
            # aus. Der Trockenlauf ist durch (6 Regeln mit Treffern, drei
            # Dauerfeuer abgeschaltet), also kann der Takt laufen.
            #
            # Eigener try und eigener Zeiger: faellt Sigma aus, laufen
            # Regeln und Alarme weiter. Ein Ausfall darf den Takt nicht
            # anhalten.
            try:
                if _last_sigma != schluessel_s:
                    import sigma_auswerter as _sigma
                    _sigma.init(baseline.client)
                    res_s = _sigma.lauf(seit="now-3h", schreibe=True)
                    _last_sigma = schluessel_s
                    print(f"[sched] Sigma: {res_s.get('geprueft', 0)} Regeln, "
                          f"{len(res_s.get('treffer') or [])} mit Treffern, "
                          f"{len(res_s.get('uebersprungen') or [])} Fehler",
                          flush=True)
            except Exception as e:
                print(f"[sched] Sigma: {str(e)[:120]}", flush=True)

            # Synology einmal je Stunde abfragen und das Asset

            # anreichern. Eigener try - eine stumme NAS haelt den Takt nicht an.
            try:
                jetzt_y = datetime.now()
                if _last_synology != jetzt_y.strftime("%Y-%m-%dT%H"):
                    import synology_quelle as _syn
                    _res = _syn.lauf(baseline.client)
                    _last_synology = jetzt_y.strftime("%Y-%m-%dT%H")
                    if _res.get("ok"):
                        print(f"[sched] Synology: {_res['ip']}, "
                              f"{_res['pakete']} Pakete, "
                              f"{_res['volumes']} Volumes, "
                              f"{_res.get('container', 0)} Container", flush=True)
                        if _res.get("container_fehler"):
                            print(f"[sched] Synology Container: "
                                  f"{_res['container_fehler']}", flush=True)
                    else:
                        print(f"[sched] Synology: {_res.get('fehler')}",
                              flush=True)
            except Exception as e:
                print(f"[sched] Synology: {str(e)[:120]}", flush=True)

            # Mitteilungen in die Glocke. Ohne diesen Takt hatte

            # `melde()` keinen Aufrufer und ndr-mitteilungen existierte nie.
            try:
                if baseline.client is not None:
                    if mitteilungen.client is None:
                        mitteilungen.init(baseline.client,
                                          getattr(baseline, "TZ", None))
                    else:
                        mitteilungen.client = baseline.client
                    res_m = mitteilungen.lauf(stunden=24)
                    if res_m.get("neu") or res_m.get("index"):
                        print(f"[sched] Glocke: {res_m.get('neu', 0)} neu, "
                              f"Index angelegt: {res_m.get('index')}",
                              flush=True)
            except Exception as e:
                print(f"[sched] Glocke: {str(e)[:120]}", flush=True)

            # Verfall: offene Alarme, die niemand angefasst hat, schliessen.
            # Hohe bleiben stehen (siehe verfall.py).
            try:
                if baseline.client is not None:
                    verfall.client = baseline.client
                jetzt_v = datetime.now()
                if _last_verfall_hour != jetzt_v.strftime("%Y-%m-%dT%H"):
                    res_v = verfall.schliesse_alte()
                    _last_verfall_hour = jetzt_v.strftime("%Y-%m-%dT%H")
                    if res_v.get("closed"):
                        print(f"[sched] Verfall: {res_v['closed']} Alarme "
                              f"geschlossen", flush=True)
            except Exception as e:
                print(f"[sched] Verfall: {str(e)[:120]}", flush=True)


            # Profile stuendlich neu (A-170) und Risikokonto fortschreiben.

            # Laeuft im Scheduler, nicht im Request - deshalb ueberlebt das
            # Profil einen Neustart und die Seiten bleiben schnell.
            try:
                if baseline.client is not None:
                    profiles.client = baseline.client
                    risk.client = baseline.client
                jetzt = datetime.now()
                if (_last_profile_hour != jetzt.strftime("%Y-%m-%dT%H")):
                    res_p = profiles.neu_berechnen()
                    profile_by_asset = {p["asset_id"]: p
                                        for p in profiles.liste()}
                    res_r = risk.materialisiere(profile_by_asset)
                    _last_profile_hour = jetzt.strftime("%Y-%m-%dT%H")
                    print(f"[sched] Profile: {res_p['profiles_written']} in "
                          f"{res_p['duration_s']}s, Konten: {res_r['accounts']}",
                          flush=True)
            except Exception as e:
                print(f"[sched] Profile/Konto: {str(e)[:120]}", flush=True)

            now = datetime.now(baseline.TZ)
            today = now.strftime("%Y-%m-%d")
            if (now.hour == HISTORY_HOUR and now.minute >= HISTORY_MINUTE
                    and _last_history_day != today):
                _snapshot_history()
                _last_history_day = today

            # derselbe Takt, eigener Zeiger. Faellt der Verlauf aus,

            # laeuft der Baseline-Snapshot weiter.
            if (now.hour == HISTORY_HOUR and now.minute >= HISTORY_MINUTE
                    and _last_verlauf_day != today):
                _verlauf_schreiben()
                _last_verlauf_day = today

        except Exception as e:
            print(f"[sched] Fehler: {e}", flush=True)

        _stop.wait(INTERVAL_MIN * 60)


def start():
    t = threading.Thread(target=_loop, name="baseline-scheduler", daemon=True)
    t.start()
    return t


def stop():
    _stop.set()
