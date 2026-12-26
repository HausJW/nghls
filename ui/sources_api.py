# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""/A-243: Quellen-Uebersicht - sieht man, ob eine Quelle still stirbt?


Je source_kind: Events der letzten 24 h, letzter Eingang, Anteil unbekannter
DSM-Aktionen. Das ist die Antwort auf "schickt die Quelle noch was, und ist es
brauchbar?" - ohne SSH.
"""
from datetime import datetime, timezone

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

client: OpenSearch = None
SYSLOG_INDEX = "ndr-syslog"
# DNS-Quellen schreiben in `ndr-dns`, nicht ins Syslog. Wer hier

# fehlt, steht in der Quellentabelle mit 0 Ereignissen da, obwohl laufend
# Abfragen ankommen.
# index, Feld, Zeitfeld. Cloudflare legt Tageszeilen mit `gesehen` ab,
# der Agent schreibt nach `ndr-host` mit source=agent.
FREMD_INDEX = {
    "adguard": ("ndr-dns", "resolver", "@timestamp"),
    "pihole": ("ndr-dns", "resolver", "@timestamp"),
    "agent": ("ndr-host", "source", "@timestamp"),
    "cloudflare": ("ndr-cloudflare", "quelle", "gesehen"),
    # Die Fritzbox liefert Geraete fuer den Bestand, keine Ereignisse:
    "fritzbox": ("ndr-assets", "sources", "updated_at"),
    "proxmox": ("ndr-proxmox", "quelle", "@timestamp"),
}

router = APIRouter()


def init(c: OpenSearch):
    global client
    client = c


def _jetzt():
    return datetime.now(timezone.utc)


@router.get("/api/sources")
def api_sources():
    """Quellen mit Volumen, letztem Eingang und Parse-Qualitaet."""
    try:
        # Alle source_kind mit Volumen der letzten 24 h
        r = client.search(index=SYSLOG_INDEX, body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {
                "kinds": {
                    "terms": {"field": "source_kind", "size": 30},
                    "aggs": {
                        "letzter": {"max": {"field": "@timestamp"}},
                        "unbekannt": {
                            "filter": {"term": {"dsm_action": "unbekannt"}}},
                        "test": {"filter": {"term": {"dsm_action": "test"}}},
                        # Hat der Parser aus der Zeile ein Feld gemacht,

                        # das eine Regel lesen kann (action/dsm_action)?
                        "strukturiert": {"filter": {"bool": {"should": [
                            {"exists": {"field": "action"}},
                            {"exists": {"field": "dsm_action"}}],
                            "minimum_should_match": 1}}},
                    },
                },
            },
        })

        jetzt = _jetzt()
        quellen = []
        for b in r["aggregations"]["kinds"]["buckets"]:
            kind = b["key"]
            gesamt = b["doc_count"]
            unbekannt = b["unbekannt"]["doc_count"]
            test = b["test"]["doc_count"]
            strukturiert = b["strukturiert"]["doc_count"]
            letzter = b["letzter"].get("value_as_string")

            alter_s = None
            if letzter:
                try:
                    a = datetime.fromisoformat(letzter.replace("Z", "+00:00"))
                    alter_s = round((jetzt - a).total_seconds())
                except Exception:
                    pass

            anteil = round(unbekannt / gesamt * 100, 1) if gesamt else 0.0

            quellen.append({
                "source_kind": kind,
                "events_24h": gesamt,
                "letzter_eingang": letzter,
                "alter_s": alter_s,
                "unbekannt": unbekannt,
                "unbekannt_prozent": anteil,
                "test": test,
                # Auswertung heißt „aus der Zeile wurde ein Feld".

                # Ohne action/dsm_action bleibt nur der Rohtext.
                "strukturiert": strukturiert,
                "auswertung": "ausgewertet" if strukturiert else "Rohtext",
                "status": ("ok" if alter_s is not None and alter_s < 300
                           else "warn" if alter_s is not None and alter_s < 1800
                           else "still"),
            })

        vorhanden = {q["source_kind"] for q in quellen}
        for art, (index, feld, zeit) in FREMD_INDEX.items():
            if art in vorhanden:
                continue
            try:
                f = client.search(index=index, body={
                    "size": 0,
                    # Ohne das kappt Elasticsearch die Gesamtzahl bei 10.000 -
                    # AdGuard steht dann mit exakt 10.000 da, egal wie viel
                    # wirklich ankommt.
                    "track_total_hits": True,
                    "query": {"bool": {"must": [
                        {"term": {feld: art}},
                        {"range": {zeit: {"gte": "now-24h"}}}]}},
                    "aggs": {"letzter": {"max": {"field": zeit}}}})
                anzahl = f["hits"]["total"]["value"]
                if not anzahl:
                    continue
                letzter = f["aggregations"]["letzter"].get("value_as_string")
                alter_s = None
                if letzter:
                    a = datetime.fromisoformat(letzter.replace("Z", "+00:00"))
                    alter_s = round((jetzt - a).total_seconds())
                quellen.append({
                    "source_kind": art,
                    "events_24h": anzahl,
                    "letzter_eingang": letzter,
                    "alter_s": alter_s,
                    "unbekannt": 0, "unbekannt_prozent": 0.0, "test": 0,
                    "strukturiert": anzahl, "auswertung": "ausgewertet",
                    "status": ("ok" if alter_s is not None and alter_s < 300
                               else "warn" if alter_s is not None and alter_s < 1800
                               else "still"),
                })
            except Exception:
                continue

        quellen.sort(key=lambda x: -(x.get("events_24h") or 0))
        return {"quellen": quellen, "gesamt": len(quellen)}
    except (OSConnError, TransportError):
        return JSONResponse({"quellen": [], "gesamt": 0,
                             "hinweis": "OpenSearch nicht erreichbar"}, 200)


@router.get("/api/sources/{kind}")
def api_source_detail(kind: str, stunden: int = 24):
    """Eine Quelle im Detail: welche Aktionen, welche Nutzer, welche Shares."""
    try:
        frist = f"now-{stunden}h"
        r = client.search(index=SYSLOG_INDEX, body={
            "size": 0,
            "query": {"bool": {"must": [
                {"term": {"source_kind": kind}},
                {"range": {"@timestamp": {"gte": frist}}},
            ]}},
            "aggs": {
                "aktionen": {"terms": {"field": "dsm_action.keyword", "size": 20}},
                "nutzer": {"terms": {"field": "user.keyword", "size": 20}},
                "shares": {"terms": {"field": "share.keyword", "size": 20}},
                "protokolle": {"terms": {"field": "protocol.keyword", "size": 20}},
                "von_ip": {"terms": {"field": "from_ip.keyword", "size": 20}},
            },
        })
        a = r["aggregations"]

        def werte(schluessel):
            return [{schluessel.rstrip("s") + "_name": b["key"],
                     "anzahl": b["doc_count"]}
                    for b in a[schluessel]["buckets"]]

        return {
            "source_kind": kind,
            "stunden": stunden,
            "events": r["hits"]["total"]["value"],
            "aktionen": [{"aktion": b["key"], "anzahl": b["doc_count"]}
                         for b in a["aktionen"]["buckets"]],
            "nutzer": [{"nutzer": b["key"], "anzahl": b["doc_count"]}
                       for b in a["nutzer"]["buckets"]],
            "shares": [{"share": b["key"], "anzahl": b["doc_count"]}
                       for b in a["shares"]["buckets"]],
            "protokolle": [{"protokoll": b["key"], "anzahl": b["doc_count"]}
                           for b in a["protokolle"]["buckets"]],
            "von_ip": [{"ip": b["key"], "anzahl": b["doc_count"]}
                       for b in a["von_ip"]["buckets"]],
        }
    except (OSConnError, TransportError):
        return JSONResponse({"source_kind": kind, "events": 0}, 200)
