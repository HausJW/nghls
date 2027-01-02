# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Übersicht als freies Raster: Position, Breite, an/aus - je Ansicht gespeichert.

Gespeichert wird in `ndr-dashboard`, ein Dokument je Ansicht (Slug = `_id`).
Eine Anmeldung gibt es noch nicht; Ansichten sind deshalb geteilt und

jeder darf sie ändern - so war es gewollt. Die Standard-Ansicht entsteht aus
dem Code und lässt sich jederzeit wiederherstellen.

Positionen sind Rasterzellen: `x` 0-11, `y` ab 0, `w` 1-12 Spalten, `h` in
Zeilen. Die Höhe setzt im Browser GridStack aus dem Inhalt (`sizeToContent`);
gespeichert wird sie trotzdem, damit ein Ansicht ohne JavaScript nicht kippt.
"""
import re
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from opensearchpy import OpenSearch

INDEX = "ndr-dashboard"
client: OpenSearch = None
router = APIRouter()

# Reihenfolge, Vorgabebreite (-höhe), Titel. Neue Widgets werden beim Laden
# ans Ende gehängt, damit alte gespeicherte Ansichten sie nicht verlieren.
WIDGETS = [
    ("kpi", 12, 2, "Kennzahlen"),
    ("prio", 12, 2, "Offene Alarme"),
    ("risiko", 6, 8, "Assets nach Risiko"),
    ("ziele", 6, 8, "Top-Ziele (DNS)"),
    ("timeline", 12, 7, "Ereignisse und Alarme"),
    ("syslog", 12, 6, "Syslog-Events"),
    ("feed_events", 6, 7, "Letzte Ereignisse"),
    ("feed_alerts", 6, 7, "Letzte Alarme"),
]
BEKANNT = {w[0]: {"w": w[1], "h": w[2], "titel": w[3]} for w in WIDGETS}

# Alte gespeicherte Kurzformen (s/m/l gab es vor dem freien Raster).
ALIAS = {"xs": 3, "s": 4, "m": 6, "l": 12}


def init(os_client):
    global client
    client = os_client


def _packen(items, y_start=0):
    """Ohne Position in Leserichtung packen: volle Zeile, dann nächste."""
    x = 0
    y = y_start
    reihe_unten = y_start
    for it in items:
        if x + it["w"] > 12:
            x = 0
            y = reihe_unten
        it["x"], it["y"] = x, y
        x += it["w"]
        reihe_unten = max(reihe_unten, y + it["h"])
        if x >= 12:
            x = 0
            y = reihe_unten
    return items


def standard():
    roh = [{"id": w[0], "w": w[1], "h": w[2], "hidden": False,
            "auto": True} for w in WIDGETS]
    return _packen(roh)


def _slug(wert):
    roh = str(wert or "").strip().lower()
    if not roh:
        return "standard"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", roh):
        raise ValueError("Ansicht: nur a-z, 0-9 und - (höchstens 40 Zeichen)")
    return roh


def _zahl(wert, klein, gross, vorgabe):
    try:
        zahl = int(wert)
    except (TypeError, ValueError):
        return vorgabe
    return zahl if klein <= zahl <= gross else vorgabe


def normalisieren(widgets):
    """Unbekannte und Doppelte raus, Werte begrenzen, fehlende anhängen.

    Alte Dokumente tragen `size` statt `x/y/w/h`; sie werden beim Laden
    umgelegt und ohne Position in Leserichtung gepackt.
    """
    if not isinstance(widgets, list):
        return standard()
    gesehen = set()
    sauber = []
    offen = []
    for w in widgets[:50]:
        if not isinstance(w, dict):
            continue
        wid = str(w.get("id") or "")
        if wid not in BEKANNT or wid in gesehen:
            continue
        gesehen.add(wid)
        vorgabe = BEKANNT[wid]
        roh_w = w.get("w")
        if roh_w is None:
            alt = str(w.get("size") or "").strip().lower()
            if alt in ALIAS:
                roh_w = ALIAS[alt]
            else:
                try:
                    roh_w = int(alt)
                except (TypeError, ValueError):
                    roh_w = vorgabe["w"]
        breite = _zahl(roh_w, 1, 12, vorgabe["w"])
        hoehe = _zahl(w.get("h"), 1, 60, vorgabe["h"])
        it = {"id": wid, "w": breite, "h": hoehe,
              "hidden": bool(w.get("hidden")),
              "auto": bool(w.get("auto", True))}
        try:
            x = int(w.get("x"))
            y = int(w.get("y"))
            if not (0 <= y <= 9999):
                raise ValueError
            it["x"] = min(max(0, x), 12 - breite)
            it["y"] = y
        except (TypeError, ValueError):
            offen.append(it)
        sauber.append(it)
    for w in standard():
        if w["id"] not in gesehen:
            neu = {"id": w["id"], "w": w["w"], "h": w["h"], "hidden": False,
                   "auto": True}
            sauber.append(neu)
            offen.append(neu)
    if offen:
        unten = max([it["y"] + it["h"] for it in sauber if "y" in it] or [0])
        _packen(offen, y_start=unten)
    return sauber


def _index_anlegen():
    try:
        if not client.indices.exists(index=INDEX):
            client.indices.create(index=INDEX, body={
                "settings": {"number_of_shards": 1, "number_of_replicas": 0}})
            print(f"[dashboard] {INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[dashboard] Index: {str(e)[:100]}", flush=True)


def laden(slug):
    try:
        slug = _slug(slug)
    except ValueError:
        slug = "standard"
    roh = None
    try:
        roh = client.get(index=INDEX, id=slug)["_source"]
    except Exception:
        roh = None
    name = (roh or {}).get("name") or ("Standard" if slug == "standard" else slug)
    widgets = normalisieren((roh or {}).get("widgets"))
    return {"slug": slug, "name": str(name), "widgets": widgets,
            "ausgeblendet": [{"id": it["id"],
                              "titel": BEKANNT[it["id"]]["titel"]}
                             for it in widgets if it["hidden"]]}


def speichern(slug, name, widgets):
    slug = _slug(slug)
    _index_anlegen()
    name = str(name or "").strip()[:60] or ("Standard" if slug == "standard" else slug)
    doc = {"slug": slug, "name": name, "widgets": normalisieren(widgets),
           "updated_at": datetime.now(timezone.utc).isoformat()}
    client.index(index=INDEX, id=slug, body=doc, refresh=True)
    return doc


def ansichten():
    """Standard plus alles, was gespeichert ist - nach Name sortiert."""
    _index_anlegen()
    standard_eintrag = {"slug": "standard", "name": "Standard"}
    weitere = []
    try:
        r = client.search(index=INDEX, body={
            "size": 100, "_source": ["slug", "name"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            slug = str(s.get("slug") or h["_id"])
            if slug == "standard":
                standard_eintrag["name"] = str(s.get("name") or "Standard")
            else:
                weitere.append({"slug": slug, "name": str(s.get("name") or slug)})
    except Exception:
        pass
    weitere.sort(key=lambda x: x["name"].lower())
    return [standard_eintrag] + weitere


@router.get("/api/dashboard/{slug}")
def api_laden(slug: str):
    return laden(slug)


@router.put("/api/dashboard/{slug}")
async def api_speichern(slug: str, request: Request):
    try:
        daten = await request.json()
    except Exception:
        raise HTTPException(400, "kein JSON")
    if not isinstance(daten, dict):
        raise HTTPException(400, "Objekt erwartet")
    try:
        doc = speichern(slug, daten.get("name"), daten.get("widgets"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(503, f"nicht gespeichert: {str(e)[:120]}")
    return {"ok": True, "slug": doc["slug"], "name": doc["name"],
            "widgets": doc["widgets"]}


@router.delete("/api/dashboard/{slug}")
def api_loeschen(slug: str):
    """Ansicht entfernen. Die Standard-Ansicht bleibt immer."""
    try:
        slug = _slug(slug)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if slug == "standard":
        raise HTTPException(400, "die Standard-Ansicht bleibt")
    try:
        client.delete(index=INDEX, id=slug, refresh=True)
    except Exception as e:
        if "404" not in str(e) and "NotFound" not in type(e).__name__:
            raise HTTPException(503, f"nicht gelöscht: {str(e)[:120]}")
    return {"ok": True, "slug": slug}
