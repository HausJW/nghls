# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Mitteilungen: Speicher, Quellen, Dedupe.


WAS EINE MITTEILUNG IST
    Ein Alarm sagt: jemand muss JETZT handeln.
    Eine Mitteilung sagt: etwas hat sich geaendert - hinsehen ja, sofort
    handeln nein.

    Darum: Link auf den Ort, an dem es weitergeht, und sie bleibt liegen,
    bis sie gelesen wurde.

DER DEDUPE-SCHLUESSEL
    Nicht der Text entscheidet, ob es dieselbe Mitteilung ist, sondern der
    Schluessel:

        neues_geraet:192.0.2.40
        agent_schweigt:192.0.2.33
        scan_ziel_unerreichbar:192.0.2.55
        cve_feed_alt

    Tritt er erneut auf: `anzahl + 1`, `ts` neu - aber **kein** zweites
    Dokument, und **nicht** wieder auf ungelesen. Das ist der Unterschied
    zwischen einer Mitteilung und einem Protokoll.

WARUM NICHT UEBER DEN TEXT
    Zwei Laeufe mit gleichem Inhalt erzeugen denselben Text. Aber "neues
    Geraet X" und "neues Geraet Y" haben denselben Bauplan und verschiedene
    Texte. Der Schluessel macht beides richtig, der Text keines.
"""
import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone

# /: /app haengt hinten. Das Repo (/src) muss gewinnen, sonst

# laufen Aenderungen in die Image-Kopie (gemessen: sources_page aus /app).
if "/app" not in sys.path:
    sys.path.append("/app")

import lebenszeichen  # noqa: E402

INDEX = "ndr-mitteilungen"

# Punkt 5: 30 Tage behalten, hoechstens 500 Dokumente.

BEHALTEN_TAGE = 30
MAX_DOKUMENTE = 500

# Punkt 3: ab so vielen neuen Geraeten eine Sammelmitteilung.

BUENDEL_AB = 3

client = None
TZ = None


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def _jetzt():
    return datetime.now(timezone.utc)


def _iso(dt=None):
    return (dt or _jetzt()).isoformat()


def ensure_index():
    """Der Index. Wird nur angelegt, nicht geaendert."""
    if client is None:
        return False
    try:
        if client.indices.exists(index=INDEX):
            return False
        client.indices.create(index=INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {
                "ts": {"type": "date"},
                "art": {"type": "keyword"},
                "titel": {"type": "keyword"},
                "text": {"type": "text"},
                "ref": {"type": "keyword"},
                "schwere": {"type": "keyword"},
                "quelle": {"type": "keyword"},
                "schluessel": {"type": "keyword"},
                "gelesen": {"type": "boolean"},
                "gelesen_am": {"type": "date"},
                "anzahl": {"type": "integer"},
            }}})
        return True
    except Exception as e:
        print(f"[mitteilung] Index: {str(e)[:100]}", flush=True)
        return False


def _id_von(schluessel):
    """Die Id aus dem Schluessel. Dieselbe Sache, dieselbe Id."""
    return hashlib.sha1(str(schluessel).encode("utf-8")).hexdigest()[:32]


def melde(schluessel, titel, text, art="hinweis", schwere="info",
          ref="", quelle="system"):
    """Eine Mitteilung schreiben oder eine vorhandene fortschreiben.

    Punkt 2: Tritt der Schluessel erneut auf, wird `anzahl + 1` und

    `ts` aktualisiert - kein neues Dokument, und **nicht** wieder auf
    ungelesen. Wer eine Mitteilung gelesen hat, hat sie gelesen; dass sie
    sich wiederholt, macht sie nicht neu.

    Rueckgabe: (dokument, "neu"|"ergaenzt"|"fehler")
    """
    if client is None or not schluessel:
        return None, "fehler"

    did = _id_von(schluessel)
    jetzt = _iso()

    # atomar hochzaehlen. Read-Modify-Write verliert bei zwei

    # gleichzeitigen Meldungen einen Zaehlerstand.
    try:
        r = client.update(index=INDEX, id=did, body={
            "script": {
                "source": ("ctx._source.anzahl = "
                           "(ctx._source.anzahl == null ? 0 "
                           ": ctx._source.anzahl) + 1; "
                           "ctx._source.ts = params.t; "
                           "if (params.ref != null && params.ref != '') "
                           "{ ctx._source.ref = params.ref; }"),
                "params": {"t": jetzt, "ref": str(ref or "").strip()[:300]}},
            "_source": True}, refresh=True)
        doc = (r.get("get") or {}).get("_source")
        if doc:
            return doc, "ergaenzt"
        return {"ts": jetzt}, "ergaenzt"
    except Exception as e:
        if "404" not in str(e) and "NotFound" not in type(e).__name__:
            print(f"[mitteilung] update {schluessel}: {str(e)[:80]}",
                  flush=True)
            return None, "fehler"
        # noch nicht vorhanden -> unten anlegen

    doc = {
        "ts": jetzt,
        "art": str(art)[:40],
        "titel": str(titel)[:120],
        "text": str(text)[:600],
        "ref": str(ref)[:300],
        "schwere": str(schwere)[:20],
        "quelle": str(quelle)[:40],
        "schluessel": str(schluessel)[:200],
        "gelesen": False,
        "gelesen_am": None,
        "anzahl": 1,
    }
    try:
        client.index(index=INDEX, id=did, body=doc, refresh=True)
        return doc, "neu"
    except Exception as e:
        print(f"[mitteilung] schreiben {schluessel}: {str(e)[:80]}", flush=True)
        return None, "fehler"


def _kennung(g):
    """: was dieses Geraet in Schluessel und Link benennt.


    Die IP, wenn es eine gibt. Ohne IP (Proxmox-Container, ) der

    `asset_key` - nicht der leere String: zwei Geraete ohne IP teilten
    sonst einen Schluessel und eines verschwaende in der Glocke.
    """
    return str(g.get("ip") or g.get("asset_key")
               or g.get("hostname") or "?").strip()


def _existiert(schluessel):
    """: steht diese Mitteilung schon?


    Ein Takt, der alle 15 Minuten laeuft, darf nicht zaehlen: `melde()`
    erhoeht `anzahl` bei jedem Aufruf. Fuer die Quellen im Takt heisst
    eine vorhandene Mitteilung: schon gemeldet, nichts zu tun.
    """
    if client is None:
        return False
    try:
        return bool(client.exists(index=INDEX, id=_id_von(schluessel)))
    except Exception:
        return False


def neue_geraete(geraete, lauf="discovery", nur_neu=False):
    """ Punkt 3: mehrere neue Geraete ergeben EINE Mitteilung.


    Bis `BUENDEL_AB` Geraete einzeln, darueber eine Sammelmitteilung. Sonst
    stehen bei einem Discovery-Lauf ueber ein Gastnetz zwanzig Zeilen in
    der Glocke - und niemand sieht die eine, die zaehlt.

    : `nur_neu` ueberspringt, was schon in der Glocke steht. Der

    Scheduler fragt damit regelmaessig nach neuen Assets.
    """
    liste = [g for g in (geraete or []) if g]
    if not liste:
        return []

    if len(liste) <= BUENDEL_AB:
        aus = []
        for g in liste:
            name = g.get("hostname") or g.get("ip") or "?"
            ip = str(g.get("ip") or "")
            kennung = _kennung(g)
            schluessel = f"neues_geraet:{kennung}"
            if nur_neu and _existiert(schluessel):
                continue
            if ip:
                text = (f"{name} ({ip}) ist neu im Netz - zum ersten Mal "
                        f"gesehen.")
            else:
                text = (f"{name} ist dem NDR bekannt, hat aber keine "
                        f"IP-Adresse - das Geraet laesst sich keinem "
                        f"Netzplatz zuordnen.")
            d, _ = melde(
                schluessel=schluessel,
                titel=f"Neues Gerät: {name}",
                text=text,
                art="neues_geraet", schwere="info",
                ref=f"/assets/{kennung}", quelle=lauf)
            aus.append(d)
        return aus

    # Sammelmitteilung
    namen = [g.get("hostname") or g.get("ip") or "?" for g in liste[:5]]
    text = (f"{len(liste)} neue Geräte im Netz: "
            + ", ".join(namen)
            + (" …" if len(liste) > 5 else ""))
    # Der Schluessel nennt die Gerätemenge, nicht nur ihre Anzahl.

    menge = sorted(_kennung(g) for g in liste)
    finger = hashlib.sha1(",".join(menge).encode("utf-8")).hexdigest()[:10]
    schluessel = f"neue_geraete_sammel:{lauf}:{len(liste)}:{finger}"
    if nur_neu and _existiert(schluessel):
        return []
    d, _ = melde(
        schluessel=schluessel,
        titel=f"{len(liste)} neue Geräte erkannt",
        text=text + " - bitte durchsehen.",
        art="neue_geraete", schwere="hinweis",
        # der Klick soll genau diese Geräte zeigen.

        ref="/assets?neu=168", quelle=lauf)
    return [d]


def neue_assets_melden(stunden=24, hoechstens=200):
    """: Assets mit frischem `first_seen` in die Glocke.


    Nimmt die letzten `stunden`, nicht nur die letzte Runde: beim ersten
    Lauf nach dem Einschalten waere sonst alles weg, was der Scheduler
    noch nicht gesehen hat. Gegen Doppeltes schuetzt `nur_neu` - der
    Schluessel steht dann schon in `ndr-mitteilungen`.
    """
    if client is None:
        return []
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        r = client.search(index="ndr-assets", body={
            "size": hoechstens,
            "sort": [{"first_seen": "asc"}],
            "query": {"range": {"first_seen": {"gte": seit}}},
            "_source": ["ip", "hostname", "hostname_override",
                        "asset_key", "first_seen"]})
    except Exception as e:
        print(f"[mitteilung] Assets nicht lesbar: {str(e)[:80]}", flush=True)
        return []
    geraete = []
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        key = s.get("asset_key") or h.get("_id")
        geraete.append({
            "ip": s.get("ip") or "",
            "hostname": s.get("hostname_override") or s.get("hostname") or key,
            "asset_key": key,
        })
    if not geraete:
        return []
    return neue_geraete(geraete, lauf="assets", nur_neu=True)


def lauf(stunden=24):
    """: der Takt fuer die Glocke - vom Scheduler aufgerufen.


    Ohne diesen Aufruf existieren die Mitteilungen nur als Code: `melde`
    hatte keinen Aufrufer, `ndr-mitteilungen` wurde nie angelegt.
    """
    if client is None:
        return {"neu": 0, "weg": 0, "index": False}
    angelegt = ensure_index()
    neu = []
    try:
        neu = neue_assets_melden(stunden=stunden)
    except Exception as e:
        print(f"[mitteilung] neue Geraete: {str(e)[:90]}", flush=True)
    for pruefung in (pruefe_cve_feed, pruefe_schweigende_agenten):
        try:
            pruefung()
        except Exception as e:
            print(f"[mitteilung] {pruefung.__name__}: {str(e)[:90]}",
                  flush=True)
    weg = 0
    try:
        weg = aufraeumen()
    except Exception:
        pass
    if neu or angelegt:
        print(f"[mitteilung] {len(neu)} neue Geraete, Index neu: {angelegt}",
              flush=True)
    return {"neu": len(neu), "weg": weg, "index": bool(angelegt)}


def als_gelesen(ids=None):
    """ Punkt 6: IDs oder `alle`."""

    if client is None:
        return 0
    jetzt = _iso()
    n = 0
    if ids == "alle" or ids is None:
        try:
            r = client.update_by_query(index=INDEX, body={
                "query": {"term": {"gelesen": False}},
                "script": {"source": ("ctx._source.gelesen = true; "
                                     "ctx._source.gelesen_am = params.t"),
                           "params": {"t": jetzt}}}, refresh=True)
            return int(r.get("updated") or 0)
        except Exception as e:
            print(f"[mitteilung] alle gelesen: {str(e)[:90]}", flush=True)
            return 0
    for i in ids:
        try:
            client.update(index=INDEX, id=_id_von(i) if ":" in str(i) else i,
                          body={"doc": {"gelesen": True,
                                        "gelesen_am": jetzt}}, refresh=True)
            n += 1
        except Exception:
            pass
    return n


def liste(ungelesen=False, limit=20):
    """Die letzten Mitteilungen, neueste zuerst."""
    if client is None:
        return []
    koerper = {
        "size": max(1, min(int(limit or 20), 100)),
        "sort": [{"ts": "desc"}],
        "_source": ["ts", "art", "titel", "text", "ref", "schwere",
                    "quelle", "schluessel", "gelesen", "gelesen_am",
                    "anzahl"],
    }
    if ungelesen:
        koerper["query"] = {"term": {"gelesen": False}}
    try:
        r = client.search(index=INDEX, body=koerper)
        aus = []
        for h in r["hits"]["hits"]:
            d = dict(h["_source"])
            d["_id"] = h["_id"]
            aus.append(d)
        return aus
    except Exception:
        return []


def zaehle_ungelesen():
    if client is None:
        return 0
    try:
        return int(client.count(index=INDEX, body={
            "query": {"term": {"gelesen": False}}})["count"])
    except Exception:
        return 0


def aufraeumen():
    """ Punkt 5: 30 Tage behalten, hoechstens 500 Dokumente.


    Ungelesenes wird nicht vor 30 Tagen geloescht - auch wenn das mehr als
    500 Dokumente bedeutet. Eine Mitteilung, die niemand gesehen hat, ist
    nicht alt, nur weil sie alt ist.
    """
    if client is None:
        return 0
    grenze = (_jetzt() - timedelta(days=BEHALTEN_TAGE)).isoformat()
    weg = 0
    try:
        r = client.delete_by_query(index=INDEX, body={
            "query": {"bool": {"must": [
                {"range": {"ts": {"lt": grenze}}},
                {"term": {"gelesen": True}},
            ]}}}, refresh=True)
        weg += int(r.get("deleted") or 0)
    except Exception as e:
        print(f"[mitteilung] aufraeumen alt: {str(e)[:80]}", flush=True)

    # Ueber 500: die aeltesten GELESENEN entfernen.
    try:
        gesamt = int(client.count(index=INDEX)["count"])
        if gesamt > MAX_DOKUMENTE:
            zuviel = gesamt - MAX_DOKUMENTE
            r2 = client.search(index=INDEX, size=zuviel, body={
                "query": {"term": {"gelesen": True}},
                "sort": [{"ts": "asc"}], "_source": ["ts"]})
            for h in r2["hits"]["hits"]:
                try:
                    client.delete(index=INDEX, id=h["_id"])
                    weg += 1
                except Exception:
                    pass
    except Exception as e:
        print(f"[mitteilung] aufraeumen menge: {str(e)[:80]}", flush=True)
    return weg


# ---------------------------------------------------------------- Quellen

def pruefe_cve_feed():
    """ Punkt 4: CVE-Feed aelter als 24 h."""

    if client is None:
        return None
    try:
        r = client.get(index="ndr-cve-feed", id="_meta")["_source"]
        stand = str(r.get("stand") or "")
        if not stand:
            return None
        t = datetime.fromisoformat(stand.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        alter_h = (_jetzt() - t).total_seconds() / 3600
        if alter_h > 24:
            return melde(
                schluessel="cve_feed_alt",
                titel="CVE-Feed ist veraltet",
                text=(f"Der NVD-Feed wurde zuletzt vor {int(alter_h)} Stunden "
                      f"geladen. Neue Schwachstellen werden nicht erkannt."),
                art="cve_feed", schwere="warnung",
                # auf die Box zeigen, nicht auf die nackte Seite.

                ref="/sources/quelle/cve-feed/fenster", quelle="feed")[0]
    except Exception:
        pass
    return None


def pruefe_schweigende_agenten(stunden=24):
    """ Punkt 4: Agent schweigt.


    Ein Geraet, das vorher meldete und jetzt laenger als `stunden` nichts
    mehr geschickt hat.
    """
    if client is None:
        return []
    # Das Lebenszeichen ist aktueller als das Tagesinventar und

    # kennt alle Assets (keine 200er-Grenze).
    grenze = stunden * 3600
    aus = []
    try:
        karte = lebenszeichen.alle(client)["map"]
    except Exception:
        return []
    for aid, info in karte.items():
        if not info.get("vorhanden"):
            continue
        if (info.get("alter_s") or 0) <= grenze:
            continue
        name = aid
        d, _ = melde(
            schluessel=f"agent_schweigt:{aid}",
            titel=f"Agent schweigt: {name}",
            text=(f"{name} hat seit über {stunden} Stunden nichts "
                  f"mehr gemeldet."),
            art="agent_schweigt", schwere="warnung",
            ref="/agent", quelle="lebenszeichen")
        aus.append(d)
    return aus


# ---------------------------------------------------------------- API
# -api: die zwei Endpunkte. Eigene Kennzeichnung, weil der Docstring

# oben " Punkt 6" schon enthaelt und ein Guard darauf nicht greift.



def registriere(app):
    """Die zwei Endpunkte an die App haengen."""
    from fastapi import Request
    from fastapi.responses import JSONResponse

    @app.get("/api/mitteilungen")
    def api_mitteilungen(ungelesen: int = 0, limit: int = 20):
        docs = liste(ungelesen=bool(ungelesen), limit=limit)
        return {"mitteilungen": docs,
                "ungelesen": zaehle_ungelesen(),
                "anzahl": len(docs)}

    @app.post("/api/mitteilungen/gelesen")
    async def api_gelesen(request: Request):
        # kaputtes JSON oder fehlende ids markierte bisher ALLES

        # als gelesen. Jetzt 400.
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"error": "kein JSON"}, status_code=400)
        if not isinstance(daten, dict):
            return JSONResponse({"error": "JSON muss ein Objekt sein"},
                                status_code=400)
        ids = daten.get("ids")
        if ids is None:
            return JSONResponse(
                {"error": "ids fehlt: Liste von IDs oder 'alle'"},
                status_code=400)
        if ids != "alle" and not isinstance(ids, list):
            return JSONResponse(
                {"error": "ids muss eine Liste oder 'alle' sein"},
                status_code=400)
        n = als_gelesen(ids)
        return {"ok": True, "gesetzt": n,
                "ungelesen": zaehle_ungelesen()}
