# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Faelle, die bleiben.


Die Alarmgruppe aus `cases.build_cases` ist gerechnet: sie entsteht bei jedem
Aufruf neu und vergisst alles, was ein Mensch dazu gesagt hat. Ein Fall ist
aber mehr als eine Gruppe - er hat einen Bearbeiter, einen Stand, Notizen und
ein Ergebnis.

Dieses Modul legt den Fall als Dokument ab und schreibt ihn fort. Die Gruppe
bleibt die Quelle der Wahrheit fuer Inhalte; Status, Bearbeiter, Notizen und
Ergebnis gehoeren dem Menschen und werden beim Abgleich **nicht** ueberschrieben.
"""
import hashlib
from datetime import datetime, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import cases

router = APIRouter()

client = None
templates = None
TZ = None

INDEX = "ndr-cases"
STATUS = ("offen", "in_arbeit", "geschlossen", "verworfen")

MAPPING = {
    "properties": {
        "fall_id": {"type": "keyword"},
        "key": {"type": "keyword"},
        "title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
        "rule_id": {"type": "keyword"},
        "family": {"type": "keyword"},
        "severity": {"type": "keyword"},
        "count": {"type": "integer"},
        "asset_count": {"type": "integer"},
        "first_seen": {"type": "date"},
        "last_seen": {"type": "date"},
        "status": {"type": "keyword"},
        "owner": {"type": "keyword"},
        "conclusion": {"type": "text"},
        "notes": {"type": "object", "enabled": False},
        "alert_ids": {"type": "keyword"},
        "updated_at": {"type": "date"},
    }
}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def ensure_index():
    if client is None:
        return
    try:
        if not client.indices.exists(index=INDEX):
            client.indices.create(index=INDEX, body={"mappings": MAPPING})
    except Exception:
        pass


def _fall_id(key):
    return hashlib.sha1(str(key).encode("utf-8")).hexdigest()[:16]


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def synchronisiere():
    """Offene Gruppen in den Fallindex schreiben, ohne Menschliches zu ueberschreiben."""
    if client is None:
        return {"neu": 0, "aktualisiert": 0}
    ensure_index()
    daten = cases.build_cases(status="open")
    neu = akt = 0
    for c in daten.get("cases", []):
        # eine Meldung („neues Gerät") wird kein Fall.

        if c.get("meldung"):
            continue
        key = c.get("key")
        if not key:
            continue
        fid = _fall_id(key)
        inhalt = {
            "fall_id": fid,
            "key": key,
            "title": c.get("rule_name") or c.get("rule_id"),
            "rule_id": c.get("rule_id"),
            "family": c.get("family") or "",
            "severity": c.get("severity") or "info",
            "count": int(c.get("count") or 0),
            "asset_count": int(c.get("asset_count") or 0),
            "first_seen": c.get("first_seen"),
            "last_seen": c.get("last_seen"),
            "alert_ids": [d for dev in (c.get("devices") or [])
                          for d in (dev.get("alert_ids") or [])][:2000],
            "updated_at": _jetzt(),
        }
        try:
            if not client.exists(index=INDEX, id=fid):
                doc = dict(inhalt, status="offen", owner="", notes=[],
                           conclusion="", created_at=_jetzt())
                client.index(index=INDEX, id=fid, body=doc, refresh=False)
                neu += 1
            else:
                # Nur Inhalte fortschreiben. Status, Bearbeiter und Notizen
                # gehoeren dem Menschen.
                client.update(index=INDEX, id=fid, body={"doc": inhalt},
                              refresh=False)
                akt += 1
        except Exception:
            continue
    try:
        client.indices.refresh(index=INDEX)
    except Exception:
        pass
    return {"neu": neu, "aktualisiert": akt}


def _liste(status=None, owner=None):
    ensure_index()
    must = []
    if status:
        must.append({"term": {"status": status}})
    if owner:
        must.append({"term": {"owner": owner}})
    else:
        # verworfene und geschlossene nur auf Wunsch zeigen
        must.append({"terms": {"status": ["offen", "in_arbeit"]}})
    try:
        # alle Faelle, nicht die ersten 500.

        out = []
        start = 0
        while True:
            r = client.search(index=INDEX, body={
                "size": 1000, "from": start,
                "query": {"bool": {"must": must or [{"match_all": {}}]}},
                "sort": [{"last_seen": {"order": "desc",
                                        "unmapped_type": "date"}}],
            })
            hits = r["hits"]["hits"]
            out.extend(h["_source"] for h in hits)
            if len(hits) < 1000:
                break
            start += 1000
        return out
    except Exception:
        return []


def _hole(fid):
    ensure_index()
    try:
        return client.get(index=INDEX, id=fid)["_source"]
    except Exception:
        return None


def _alarme(ids):
    ids = [i for i in (ids or []) if i][:200]
    if not ids:
        return []
    try:
        antwort = client.mget(index="ndr-alerts", body={"ids": ids})
        out = []
        for d in antwort.get("docs", []):
            if d.get("found"):
                s = d["_source"]
                s["_id"] = d["_id"]
                out.append(s)
        out.sort(key=lambda x: str(x.get("@timestamp") or ""), reverse=True)
        return out
    except Exception:
        return []


@router.get("/faelle", response_class=HTMLResponse)
def seite(request: Request, status: str = "", owner: str = ""):
    """: Eine Wahrheit für Fälle - die Seite aus cases.py.


    Diese Liste las einen eigenen Index, den niemand gefüllt hat; deshalb
    war sie leer, während die Kennzahl Fälle zählte.
    """
    from fastapi.responses import RedirectResponse
    return RedirectResponse("/alerts", status_code=303)


@router.get("/faelle/{fid}", response_class=HTMLResponse)
def detail(request: Request, fid: str):
    fall = _hole(fid)
    if not fall:
        return RedirectResponse(url="/faelle", status_code=303)
    alle_ids = [i for i in (fall.get("alert_ids") or []) if i]
    return templates.TemplateResponse("fall_detail.html", {
        "request": request, "fall": fall, "statuswahl": STATUS,
        # Kuerzung sichtbar machen.

        "alarme": _alarme(alle_ids),
        "alarm_gesamt": len(alle_ids),
    })


@router.post("/faelle/{fid}/status")
def status_setzen(request: Request, fid: str, status: str = Form("offen"),
                  owner: str = Form(""), conclusion: str = Form("")):
    if status not in STATUS:
        status = "offen"
    # Leere Werte muessen schreibbar sein - sonst laesst sich ein

    # Bearbeiter oder eine Schlussfolgerung nie wieder entfernen.
    doc = {"status": status, "updated_at": _jetzt(),
           "owner": (owner or "").strip()[:80],
           "conclusion": (conclusion or "").strip()[:2000]}
    try:
        client.update(index=INDEX, id=fid, body={"doc": doc}, refresh=True)
    except Exception:
        pass
    return RedirectResponse(url=f"/faelle/{fid}", status_code=303)


@router.post("/faelle/{fid}/note")
def note(request: Request, fid: str, text: str = Form("")):
    text = (text or "").strip()
    if not text:
        return RedirectResponse(url=f"/faelle/{fid}", status_code=303)
    wer = getattr(request.state, "benutzer", "") or "unbekannt"
    eintrag = {"ts": datetime.now(TZ).isoformat(timespec="minutes")
               if TZ else _jetzt(), "von": wer, "text": text[:2000]}
    try:
        client.update(index=INDEX, id=fid, body={"script": {
            "source": ("ctx._source.notes = ctx._source.notes ?: [];"
                       "ctx._source.notes.add(params.e);"
                       "ctx._source.updated_at = params.jetzt"),
            "params": {"e": eintrag, "jetzt": _jetzt()},
        }}, refresh=True)
    except Exception:
        pass
    return RedirectResponse(url=f"/faelle/{fid}", status_code=303)
