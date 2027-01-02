# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""/: Befunde als eigene Seite.


Ein Befund ist das, was eine Regel produziert - unterhalb der Alarm-Schwelle.
Bis jetzt waren sie nur über die API lesbar; die Marke „Netz/Agent/System/Extern"
und bei importierten Regeln der Autor gehören an eine sichtbare Stelle.
"""
from datetime import datetime

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

import rules as rules_mod

try:
    from kern import geraete as kern_geraete
except ImportError:
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

router = APIRouter()

client = None
templates = None
TZ = None
INDEX = "ndr-findings"


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _lokal(ts):
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return d.astimezone(TZ).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(ts or "-")


def _familien():
    return {r.get("id"): r for r in rules_mod.alle()[0]}


def _regel_info(rid, katalog):
    r = katalog.get(rid) or {}
    return {"familie": r.get("familie") or "unbekannt",
            "author": r.get("author") or "",
            "sigma_id": r.get("sigma_id") or "",
            "license": r.get("license") or "",
            "title": r.get("title") or rid}


def _asset_namen():
    """Kennung (IP/MAC/UUID/ips) -> Anzeigename aus dem aktuellen Bestand."""
    try:
        r = client.search(index="ndr-assets", body={
            "size": 2000,
            "_source": ["asset_id", "asset_key", "ip", "ip_alt", "hostname",
                        "hostname_override", "mac", "macs", "uuid", "ips",
                        "wan_ip"]})
        docs = {}
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            k = kern_geraete.asset_schluessel(s, h.get("_id"))
            if k:
                docs[str(k)] = s
        alias, _ = kern_geraete.alias_tabelle(docs)
        namen = {}
        for k, s in docs.items():
            n = s.get("hostname_override") or s.get("hostname")
            if n:
                namen[k] = str(n)
        aus = {}
        for kennung, ziel in alias.items():
            if ziel in namen:
                aus[kennung] = namen[ziel]
        for k, s in docs.items():
            n = s.get("hostname_override") or s.get("hostname")
            if not n:
                continue
            for kennung in kern_geraete.alle_kennungen(s, key=k):
                aus[str(kennung).lower()] = str(n)
        return aus
    except Exception:
        return {}


def liste(familie="", regel="", limit=200):
    # limit begrenzen und typfest machen.

    try:
        limit = max(1, min(int(limit or 200), 1000))
    except (TypeError, ValueError):
        limit = 200
    katalog = _familien()
    flt = []
    if regel:
        flt.append({"term": {"rule_id": regel}})
    if familie:
        # Der Familienfilter gehoert in die Abfrage - sonst fehlen

        # Treffer ausserhalb der ersten Seite, und total ist ungefiltert.
        ids = [rid for rid, info in katalog.items()
               if info.get("familie") == familie]
        if not ids:
            return {"befunde": [], "total": 0, "katalog": katalog}
        flt.append({"terms": {"rule_id": ids}})
    body = {"size": limit, "sort": [{"ts": "desc"}],
            "_source": ["finding_id", "rule_id", "asset_id", "ts", "weight",
                        "indicator", "text", "mitre"]}
    if flt:
        body["query"] = {"bool": {"filter": flt}}
    try:
        r = client.search(index=INDEX, body=body)
        hits = [h["_source"] | {"_id": h["_id"]} for h in r["hits"]["hits"]]
        total = r["hits"]["total"]["value"]
    except Exception:
        return {"befunde": [], "total": 0, "katalog": katalog}
    namen = _asset_namen()
    out = []
    for f in hits:
        info = _regel_info(f.get("rule_id"), katalog)
        f["familie"] = info["familie"]
        f["zeit"] = _lokal(f.get("ts"))
        f["asset_name"] = (namen.get(str(f.get("asset_id") or "").lower())
                           or f.get("asset_id"))
        out.append(f)
    return {"befunde": out, "total": total, "katalog": katalog}


@router.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, familie: str = "", regel: str = ""):
    daten = liste(familie=familie, regel=regel)
    return templates.TemplateResponse("findings.html", {
        "request": request, "f": daten, "sel_familie": familie,
        "sel_regel": regel})


@router.get("/findings/{fid}", response_class=HTMLResponse)
def finding_detail(request: Request, fid: str):
    try:
        r = client.get(index=INDEX, id=fid)
        f = r["_source"] | {"_id": r["_id"]}
    except Exception:
        return HTMLResponse("<h1>Ereignis nicht gefunden</h1>", status_code=404)
    info = _regel_info(f.get("rule_id"), _familien())
    f["familie"] = info["familie"]
    f["zeit"] = _lokal(f.get("ts"))
    f["asset_name"] = (_asset_namen().get(str(f.get("asset_id") or "").lower())
                       or f.get("asset_id"))
    return templates.TemplateResponse("finding_detail.html", {
        "request": request, "f": f, "info": info})
