# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": eine Zählung für den Asset-Bestand.


„Assets" heißt auf jeder Seite dasselbe: aktiv (nicht archiviert, nicht
schlafend), im Archiv, gesamt. Keine Seite zählt anders.
"""

INDEX = "ndr-assets"
client = None


def init(os_client):
    global client
    client = os_client


def zahlen():
    leer = {"aktiv": None, "archiv": None, "schlaeft": None, "gesamt": None,
            "zusammengefuehrt": None, "ohne_adresse": None, "ohne_ip": None}
    if client is None:
        return leer
    def _c(body):
        try:
            return int(client.count(index=INDEX, body=body)["count"])
        except Exception:
            return 0
    try:
        gesamt = int(client.count(index=INDEX)["count"])
        archiv = _c({"query": {"term": {"archiviert": True}}})
        zusammengefuehrt = _c({"query": {"exists": {"field": "zusammengefuehrt_in"}}})
        ohne_adresse = _c({"query": {"bool": {"should": [
            {"bool": {"must_not": [{"exists": {"field": "ip"}}]}},
            {"term": {"ohne_ip": True}}], "minimum_should_match": 1}}})
        schlaeft = _c({"query": {"bool": {
            "must": [{"term": {"praesenz.zustand.keyword": "schlaeft"}}],
            "must_not": [{"term": {"archiviert": True}}]}}})
        aktiv = _c({"query": {"bool": {"must_not": [
            {"term": {"archiviert": True}},
            {"exists": {"field": "zusammengefuehrt_in"}},
            {"term": {"ohne_ip": True}},
            {"bool": {"must_not": [{"exists": {"field": "ip"}}]}},
            {"term": {"praesenz.zustand.keyword": "schlaeft"}}]}}})
    except Exception:
        return leer
    return {"aktiv": max(0, aktiv), "archiv": archiv,
            "schlaeft": schlaeft, "gesamt": gesamt,
            "zusammengefuehrt": zusammengefuehrt,
            "ohne_adresse": ohne_adresse, "ohne_ip": ohne_adresse}
