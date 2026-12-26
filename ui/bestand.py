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
    leer = {"aktiv": None, "archiv": None, "schlaeft": None, "gesamt": None}
    if client is None:
        return leer
    try:
        gesamt = int(client.count(index=INDEX)["count"])
        archiv = int(client.count(index=INDEX, body={
            "query": {"term": {"archiviert": True}}})["count"])
        schlaeft = int(client.count(index=INDEX, body={
            "query": {"bool": {
                "must": [{"term": {"praesenz.zustand.keyword": "schlaeft"}}],
                "must_not": [{"term": {"archiviert": True}}]}}})["count"])
    except Exception:
        return leer
    return {"aktiv": max(0, gesamt - archiv - schlaeft), "archiv": archiv,
            "schlaeft": schlaeft, "gesamt": gesamt}
