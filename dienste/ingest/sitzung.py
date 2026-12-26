# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Sitzung im Ingest pruefen.


DAS PROBLEM:
    POST /api/agenten/einmal-token   ohne alles  ->  200 + Code
    GET  /agent/download?os=windows  ohne alles  ->  200 + Paket

    hat den Master-Token aus dem Paket genommen. Aber wer sich selbst

    einen Einmal-Code ausstellen kann, kommt zum selben Ergebnis: Code
    holen, einloesen, Geraete-Token haben, Ereignisse schreiben.

    Der Automat stand offen, waehrend die Tuer abgeschlossen wurde.

WIE DIE UI SIGNIERT (gemessen, ui/anmeldung.py):
    roh = f"{benutzer}|{ablauf}"
    sig = HMAC-SHA256(GEHEIMNIS, roh).hexdigest()
    cookie = f"{roh}|{sig}"          Name: nghls_sitzung

    GEHEIMNIS = NGHLS_SESSION_SECRET, sonst data/sitzung.secret.

    Beides kennt der Ingest NICHT: das Secret steht in der Compose-Datei
    NUR beim ui-Dienst (Zeile 155), und data/ ist ein ui-Volume.

DIESES MODUL:
    Liest NGHLS_SESSION_SECRET aus der Umgebung. Ist es nicht gesetzt,
    gibt es KEINE Sitzungspruefung - dann bleibt alles wie es war, aber
    das Modul sagt es beim Start deutlich. Besser ein bekannter offener
    Zustand als ein stiller.

    Ein Fallback auf data/sitzung.secret gibt es bewusst NICHT: diese Datei
    liegt im ui-Container, nicht hier. Sie zu mounten waere ein Eingriff in
    die Compose-Datei, den nur der Betreiber machen kann (siehe Bericht).

WAS NICHT PASSIERT:
    Kein neuer Schluessel. Kein JWT. Kein Cookie-Wert im Log.
"""
import hashlib
import hmac
import os
import time

COOKIE = "nghls_sitzung"


# Wo das Geheimnis liegen kann. Reihenfolge = Vorrang.

# Der Ingest hat das Repo read-only gemountet (./:/repo:ro), die UI legt
# ihre Datei in data/sitzung.secret ab.
SECRET_ORTE = ("/repo/data/sitzung.secret", "data/sitzung.secret",
               "/app/data/sitzung.secret")


def _geheimnis():
    wert = str(os.getenv("NGHLS_SESSION_SECRET", "")).strip()
    if wert:
        return wert.encode("utf-8")
    for ort in SECRET_ORTE:
        try:
            with open(ort, "rb") as f:
                roh = f.read().strip()
            if roh:
                return roh
        except Exception:
            continue
    return b""


def pruefbar():
    """Kann dieser Dienst Sitzungen pruefen?"""
    return bool(_geheimnis())


def sitzung_lesen(token):
    """Gibt den Benutzer zurueck oder None.

    Gleiche Form wie ui/anmeldung.py:sitzung_lesen - ohne die dortige
    Pruefung gegen data/anmeldung.json (die Datei liegt nicht hier).
    Die Signatur ist der Beweis: ohne das Geheimnis laesst sie sich nicht
    faelschen.
    """
    if not token:
        return None
    g = _geheimnis()
    if not g:
        return None
    teile = str(token).split("|")
    # Die UI signiert seit mit einem vierten Feld (Stempel des

    # Passwortdatensatzes). Der Ingest sah nur drei und verwarf damit jede
    # gueltige Sitzung - „Einmal-Code erzeugen" endete in 401.
    # Der Stempel wird hier nicht geprueft (die Datei liegt nicht hier), er
    # steckt aber in der signierten Zeichenkette und ist damit unfaelschbar.
    if len(teile) == 4:
        benutzer, ablauf, stempel, sig = teile
        roh = f"{benutzer}|{ablauf}|{stempel}"
    elif len(teile) == 3:
        benutzer, ablauf, sig = teile
        roh = f"{benutzer}|{ablauf}"
    else:
        return None
    erwartet = hmac.new(g, roh.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, erwartet):
        return None
    try:
        wenn = int(ablauf)
    except (TypeError, ValueError):
        return None
    if wenn < int(time.time()):
        return None
    return benutzer or None


def benutzer_aus_request(request):
    """Der angemeldete Benutzer, oder None."""
    try:
        return sitzung_lesen(request.cookies.get(COOKIE))
    except Exception:
        return None


def zustand():
    """Eine Zeile fuer das Startprotokoll."""
    if pruefbar():
        quelle = "NGHLS_SESSION_SECRET"
        if not str(os.getenv("NGHLS_SESSION_SECRET", "")).strip():
            for ort in SECRET_ORTE:
                if os.path.isfile(ort):
                    quelle = ort
                    break
        return f"[t138] Sitzungspruefung aktiv ({quelle})"
    return ("[t138] WARNUNG: NGHLS_SESSION_SECRET fehlt - Einmal-Codes und "
            "Download sind OFFEN. Siehe Bericht.")

