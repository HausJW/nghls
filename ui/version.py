# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Welche Version läuft hier?


Die Datei `VERSION` wird beim Bauen aus dem Git-Tag geschrieben
(`aktualisieren.sh`), `COMMIT` trägt die Kurzkennung. Beides steht im
Abbild, damit die Anzeige nicht von einem laufenden Git abhängt.
"""
import os

from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()
BASIS = os.path.dirname(os.path.abspath(__file__))


def _lies(name, vorgabe=""):
    try:
        with open(os.path.join(BASIS, name), encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return vorgabe


@router.get("/api/version")
def api_version():
    """Ohne Anmeldung: die Version ist kein Geheimnis und wird vor der
    Anmeldung gebraucht (Update-Prüfung, Support)."""
    return JSONResponse({
        "version": _lies("VERSION", "unbekannt"),
        "commit": _lies("COMMIT", "") or os.getenv("NGHLS_COMMIT", ""),
    })
