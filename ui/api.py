# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": HTTP-Endpunkte fuer Regeln, Findings, Risiko, Profile.


    GET  /api/rules                alle Regeln mit Status
    POST /api/rules/{id}/test      Testmodus - rechnet, schreibt nicht (A-205)
    GET  /api/findings             Ereignisse, filterbar
    GET  /api/profiles             Profile mit Punkten
    GET  /api/profiles/{asset}     ein Profil mit Abweichungen
    GET  /api/risk                 Assets ueber der Schwelle
    GET  /api/risk/{asset}         Punkte, Mitverursacher, Verlauf
"""
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

import deviation
import findings
import profiles
import risk
import rules

router = APIRouter()


def init(client: OpenSearch):
    profiles.client = client
    risk.client = client
    deviation.client = client
    findings.client = client
    rules.client = client


# ---------------------------------------------------------------- Regeln
@router.get("/api/rules")
def api_rules():
    """Alle Regeln mit Status, Gewicht und MITRE.

    : `unterdrueckt` kommt aus dem letzten Lauf - eine Ausnahme, die

    niemand zählt, lässt eine Regel unbemerkt verschwinden.
    """
    alle, probleme = rules.alle()
    letzter = findings.letzter_lauf()
    pro_regel = letzter.get("pro_regel") or {}
    return {
        "regeln": [
            {
                "id": r.get("id"),
                "title": r.get("title"),
                "level": r.get("level"),
                "weight": r.get("weight"),
                "type": r.get("type"),
                "source": r.get("source"),
                "window": r.get("window"),
                "mitre": r.get("mitre") or [],
                "status": r.get("status"),
                "datei": r.get("datei"),
                "unterdrueckt": (pro_regel.get(r.get("id")).get("unterdrueckt", 0)
                                 if isinstance(pro_regel.get(r.get("id")), dict)
                                 else int(pro_regel.get(r.get("id")) or 0)),
            }
            for r in alle
        ],
        "gesamt": len(alle),
        "aktiv": sum(1 for r in alle if r.get("status") == "aktiv"),
        "kaputt": sum(1 for r in alle if r.get("status") == "kaputt"),
        "unterdrueckt_gesamt": letzter.get("unterdrueckt", 0),
        "letzter_lauf": letzter.get("ts"),
        "probleme": probleme,
    }


@router.post("/api/rules/{rule_id}/test")
def api_rule_test(rule_id: str, hours: int = Query(24, ge=1, le=168)):
    """Testmodus: laeuft ueber echte Daten, schreibt aber nichts (A-205)."""
    try:
        regel = rules.finde(rule_id)
        if not regel:
            raise HTTPException(404, f"Regel {rule_id} nicht gefunden")

        ergebnis = findings.lauf(stunden=hours, schreiben=False, regel_id=rule_id)
        treffer = ergebnis["pro_regel"].get(rule_id, {})

        return {
            "rule_id": rule_id,
            "hours": hours,
            "hits": treffer.get("treffer", 0),
            # die Unterdrueckung selbst ist messbar.

            "unterdrueckt": treffer.get("unterdrueckt", 0),
            "would_write": ergebnis["befunde"],
            "written": 0,
            "examples": [
                {"text": b.get("text"), "asset_id": b.get("asset_id"),
                 "weight": b.get("weight")}
                for b in ergebnis["beispiele"][:10]
            ],
        }
    except HTTPException:
        raise
    except (OSConnError, TransportError):
        raise HTTPException(503, "OpenSearch nicht erreichbar")


# ---------------------------------------------------------------- Findings
@router.get("/api/findings")
def api_findings(asset: str = None, rule: str = None, limit: int = Query(200, le=1000)):
    """Ereignisse, optional nach Asset oder Regel gefiltert."""
    try:
        must = []
        if asset:
            must.append({"term": {"asset_id": asset}})
        if rule:
            must.append({"term": {"rule_id": rule}})
        body = {
            "size": limit,
            "query": {"bool": {"must": must}} if must else {"match_all": {}},
            "sort": [{"ts": "desc"}],
        }
        r = findings.client.search(index=findings.FINDING_INDEX, body=body)
        # `sammel_domains` ist Gedächtnis für den Deckel, keine

        # Befundangabe - nicht in die Antwort tragen (die Liste kann groß sein).
        treffer = [{k: v for k, v in h["_source"].items() if k != "sammel_domains"}
                   for h in r["hits"]["hits"]]
        return {"findings": treffer, "total": r["hits"]["total"]["value"]}
    except Exception as e:
        if "index_not_found" in str(e):
            return JSONResponse({"findings": [], "total": 0,
                                 "hinweis": "noch keine Ereignisse"}, 200)
        return JSONResponse({"findings": [], "total": 0}, 200)


# ---------------------------------------------------------------- Profile
@router.get("/api/profiles")
def api_profiles():
    """Alle Profile, die mit Punkten zuerst."""
    try:
        alle = profiles.liste()
        konten = {k["asset_id"]: k for k in risk.ueber_schwelle()}
        ergebnis = [
            {
                "asset_id": p.get("asset_id"),
                "role": p.get("role"),
                "flow_count": p.get("flow_count"),
                "history_days": p.get("history_days"),
                "maturity": p.get("maturity"),
                "points": konten.get(p.get("asset_id"), {}).get("points", 0),
                "level": konten.get(p.get("asset_id"), {}).get("level", "ruhig"),
                "dimensions": p.get("dimensions_available", []),
            }
            for p in alle
        ]
        ergebnis.sort(key=lambda x: -(x.get("points") or 0))
        return {"profiles": ergebnis, "total": len(ergebnis)}
    except (OSConnError, TransportError):
        return JSONResponse({"profiles": [], "total": 0}, 200)


@router.get("/api/profiles/{asset_id}")
def api_profile(asset_id: str):
    """Ein Profil mit Abweichungen und Reifegrad."""
    try:
        p = profiles.hole(asset_id)
        if not p:
            raise HTTPException(404, f"Kein Profil fuer {asset_id}")
        return {
            "asset_id": asset_id,
            "role": p.get("role"),
            "reifegrad": {
                "stufe": p.get("maturity"),
                "tage": p.get("history_days"),
                "von_tagen": p.get("window_days"),
            },
            "profil": p,
            "abweichungen": deviation.deviation(asset_id, profil=p),
            "risiko": risk.hole(asset_id),
        }
    except HTTPException:
        raise
    except (OSConnError, TransportError):
        raise HTTPException(503, "OpenSearch nicht erreichbar")


# ---------------------------------------------------------------- Risiko
@router.get("/api/risk")
def api_risk():
    """Alle Assets, deren Konto die Schwelle erreicht."""
    try:
        ueber = risk.ueber_schwelle()
        return {"assets": ueber, "total": len(ueber)}
    except (OSConnError, TransportError):
        return JSONResponse({"assets": [], "total": 0}, 200)


@router.post("/api/risk/recompute")
def api_risk_recompute():
    """Befund 5: Konto sofort rechnen, statt auf die naechste Stunde zu warten.

    Ohne diesen Weg ist jede Abnahme der Gewichtung ein Warten auf den
    Scheduler. Hier: einmal rechnen, Ergebnis zurueckgeben.
    """
    try:
        import profiles as prof_mod
        prof_by = {p["asset_id"]: p for p in prof_mod.liste()}
        res = risk.materialisiere(prof_by)
        return {"ok": True, "konten": res.get("accounts", 0),
                "findings": res.get("findings", 0)}
    except Exception as e:
        return JSONResponse({"ok": False, "fehler": str(e)[:200]}, 200)


@router.get("/api/risk/{asset_id}")
def api_risk_asset(asset_id: str):
    """Punkte, Mitverursacher und Verlauf."""
    try:
        konto = risk.hole(asset_id)
        profil = profiles.hole(asset_id)
        if not konto and not profil:
            raise HTTPException(404, f"Keine Daten fuer {asset_id}")

        funde = risk.lade_findings(asset_id=asset_id)
        gerechnet = None
        if funde:
            gerechnet = risk.rechne(
                asset_id, funde,
                role=(profil or {}).get("role"),
                profile=profil)

        return {
            "asset_id": asset_id,
            "konto": konto,
            "gerechnet": gerechnet,
            "verlauf": risk.verlauf(asset_id, tage=7),
            "finding_count": len(funde),
            "hinweis": ("keine Findings - das Konto ist leer"
                        if not funde else None),
        }
    except HTTPException:
        raise
    except (OSConnError, TransportError):
        raise HTTPException(503, "OpenSearch nicht erreichbar")
