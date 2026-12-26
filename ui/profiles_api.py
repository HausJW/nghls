# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": HTTP-Endpunkte fuer Profile und Risikokonto.


    GET /api/profiles              Liste, nach Punkten sortiert
    GET /api/profiles/{asset_id}   Profil + Abweichungen + Reifegrad
    GET /api/risk                  alle Assets ueber der Schwelle
    GET /api/risk/{asset_id}       Punkte, Mitverursacher, Verlauf 7 d

Leerer Index -> leere Liste, kein Fehler (A-171). Wer ein frisches System
aufruft, sieht "noch keine Daten", nicht "kaputt".
"""
from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

import deviation
import profiles
import risk

router = APIRouter()


def _init(client: OpenSearch):
    """Einmal beim Start aufrufen - setzt den Client in allen Modulen."""
    profiles.client = client
    risk.client = client
    deviation.client = client


@router.get("/api/profiles")
def api_profiles():
    """Alle Profile, die mit Risikopunkten zuerst."""
    try:
        alle = profiles.liste()
        konten = {k["asset_id"]: k for k in risk.ueber_schwelle()}

        ergebnis = []
        for p in alle:
            aid = p.get("asset_id")
            konto = konten.get(aid, {})
            ergebnis.append({
                "asset_id": aid,
                "role": p.get("role"),
                "flow_count": p.get("flow_count"),
                "history_days": p.get("history_days"),
                "window_days": p.get("window_days"),
                "maturity": p.get("maturity"),
                "points": konto.get("points", 0),
                "level": konto.get("level", "ruhig"),
                "dimensions": p.get("dimensions_available", []),
            })
        ergebnis.sort(key=lambda x: -(x.get("points") or 0))
        return {"profiles": ergebnis, "total": len(ergebnis)}
    except (OSConnError, TransportError):
        return JSONResponse({"profiles": [], "total": 0,
                             "hinweis": "OpenSearch nicht erreichbar"}, 200)


@router.get("/api/profiles/{asset_id}")
def api_profile(asset_id: str):
    """Ein Profil mit Abweichungen und Reifegrad."""
    try:
        p = profiles.hole(asset_id)
        if not p:
            raise HTTPException(404, f"Kein Profil fuer {asset_id}")
        abw = deviation.deviation(asset_id, profil=p)
        konto = risk.hole(asset_id)

        return {
            "asset_id": asset_id,
            "role": p.get("role"),
            "reifegrad": {
                "stufe": p.get("maturity"),
                "tage": p.get("history_days"),
                "von_tagen": p.get("window_days"),
                "satz": (f"Profil: {p.get('history_days', 0):.1f} von "
                         f"{p.get('window_days', 7):.0f} Tagen"),
            },
            "profil": p,
            "abweichungen": abw,
            "risiko": konto,
        }
    except HTTPException:
        raise
    except (OSConnError, TransportError):
        raise HTTPException(503, "OpenSearch nicht erreichbar")


@router.get("/api/risk")
def api_risk():
    """Alle Assets, deren Konto die Schwelle erreicht."""
    try:
        ueber = risk.ueber_schwelle()
        return {"assets": ueber, "total": len(ueber)}
    except (OSConnError, TransportError):
        return JSONResponse({"assets": [], "total": 0}, 200)


@router.get("/api/risk/{asset_id}")
def api_risk_asset(asset_id: str):
    """Punkte, Mitverursacher und Verlauf."""
    try:
        konto = risk.hole(asset_id)
        profil = profiles.hole(asset_id)
        if not konto and not profil:
            raise HTTPException(404, f"Keine Daten fuer {asset_id}")

        findings = risk.lade_findings(asset_id=asset_id)
        gerechnet = None
        if findings:
            gerechnet = risk.rechne(
                asset_id, findings,
                role=(profil or {}).get("role"),
                profile=profil)

        return {
            "asset_id": asset_id,
            "konto": konto,
            "gerechnet": gerechnet,
            "verlauf": risk.verlauf(asset_id, tage=7),
            "finding_count": len(findings),
            "hinweis": ("keine Findings - das Konto ist leer"
                        if not findings else None),
        }
    except HTTPException:
        raise
    except (OSConnError, TransportError):
        raise HTTPException(503, "OpenSearch nicht erreichbar")
