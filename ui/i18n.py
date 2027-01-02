# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""nghls - Sprache: Deutsch und Englisch umschaltbar.


Zwei Kataloge, eine Funktion. Deutsch ist die Quelle (`i18n/de.json`),
Englisch liegt daneben (`i18n/en.json`). Fehlt ein Schlüssel auf Englisch,
kommt der deutsche Text - nie der Schlüssel und nie eine leere Zeile.

Die Sprache wird in dieser Reihenfolge bestimmt:

    1. ?lang=de | ?lang=en   (setzt zusätzlich den Cookie)
    2. Cookie nghls_lang
    3. Accept-Language des Browsers (beginnt mit "en" -> Englisch)
    4. Deutsch

Kein Framework, keine neue Abhängigkeit. Der aktive Wert steht in einer
ContextVar, damit `t()` auch aus Python-Routen heraus die richtige Sprache
sieht, ohne dass jede Funktion eine `request` durchreichen muss.
"""
from __future__ import annotations

import json
import logging
from contextvars import ContextVar
from pathlib import Path

LANGS = ("de", "en")
STANDARD = "de"
COOKIE = "nghls_lang"
COOKIE_MAX_AGE = 365 * 24 * 3600

_KATALOG = Path(__file__).parent / "i18n"
_log = logging.getLogger("nghls.i18n")

# Zwei Nachschlagetabellen, einmal geladen, nie je Anfrage neu.
DE = {}
EN = {}


def _lade(code):
    pfad = _KATALOG / f"{code}.json"
    try:
        with pfad.open(encoding="utf-8") as f:
            daten = json.load(f)
    except FileNotFoundError:
        _log.error("Sprachkatalog fehlt: %s", pfad)
        return {}
    except Exception as e:                     # kaputtes JSON darf nichts kippen
        _log.error("Sprachkatalog %s nicht lesbar: %s", pfad, e)
        return {}
    if not isinstance(daten, dict):
        _log.error("Sprachkatalog %s ist kein Objekt", pfad)
        return {}
    return {str(k): str(v) for k, v in daten.items()}


DE = _lade("de")
EN = _lade("en")

_aktuell = ContextVar("nghls_sprache", default=STANDARD)
_fehlend_gemeldet = set()


def _sauber(code):
    """'en-US', 'EN', 'en_GB' -> 'en'; unbekannt -> None (kein Fehler)."""
    code = str(code or "").strip().lower().replace("_", "-")
    if code.startswith("en"):
        return "en"
    if code.startswith("de"):
        return "de"
    return None


def sprache(request):
    """Die Sprache einer Anfrage - Adresse, Cookie, Browser, zuletzt Deutsch."""
    aus_adresse = _sauber(request.query_params.get("lang"))
    if aus_adresse:
        return aus_adresse
    aus_cookie = _sauber(request.cookies.get(COOKIE))
    if aus_cookie:
        return aus_cookie
    for teil in (request.headers.get("accept-language") or "").split(","):
        code = _sauber(teil.split(";")[0])
        if code:
            return code
    return STANDARD


def aus_adresse(request):
    """Die Sprache, die in der Adresse steht (dann muss der Cookie gesetzt werden)."""
    return _sauber(request.query_params.get("lang"))


def setze(code):
    """Sprache für die Dauer dieser Anfrage setzen. Gibt das Token zurück."""
    return _aktuell.set(code if code in LANGS else STANDARD)


def zuruecksetzen(token):
    _aktuell.reset(token)


def lang():
    """Die aktive Sprache ('de' oder 'en') - für Vorlagen und Python-Routen."""
    return _aktuell.get()


def ist_en():
    return _aktuell.get() == "en"


def t(key, default=None, **werte):
    """Text zu einem Schlüssel.

    Reihenfolge: aktive Sprache -> Deutsch -> `default` -> Schlüssel.
    `default` ist für Datenwerte gedacht (Rollen, Status): dort ist der
    Wert selbst der richtige Rückfall, nie 'rolle.accesspoint'.
    """
    text = (EN if ist_en() else DE).get(key)
    if text is None:
        text = DE.get(key)
    if text is None:
        if default is not None:
            return _format(default, werte)
        if key not in _fehlend_gemeldet:
            _fehlend_gemeldet.add(key)
            _log.warning("Sprachschlüssel fehlt: %s", key)
        return key
    return _format(text, werte)


def _format(text, werte):
    if not werte:
        return text
    try:
        return text.format(**werte)
    except (KeyError, IndexError, ValueError):
        # Ein Platzhalter im Katalog ist ein Fehler - aber kein Grund,
        # mitten in der Seite eine Ausnahme zu werfen.
        return text


def t_daten(prefix, wert, default=None):
    """Anzeigetabelle für Datenwerte: t_daten('rolle', 'accesspoint').

    Der Wert bleibt im Index, im Link und im Filter unverändert; nur das
    Etikett wechselt. Was die Tabelle nicht kennt, bleibt der Wert selbst.
    """
    roh = str(wert or "").strip()
    if not roh:
        return default if default is not None else "-"
    # Schluessel sind helvetisch - ß kommt in den Katalogen nicht vor.

    return t(f"{prefix}.{roh.lower().replace('ß', 'ss')}", default=roh)


def zahl(n, stellen=None):
    """1234.5 -> '1.234,5' (de) / '1,234.5' (en)."""
    if n is None:
        return "-"
    try:
        if stellen is None and isinstance(n, float) and not n.is_integer():
            stellen = 1
        text = f"{n:,.{stellen}f}" if stellen is not None else f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)
    if ist_en():
        return text
    # Zwei Schritte, nicht translate(): die ersetzten Zeichen dürfen im
    # selben Durchgang nicht noch einmal ersetzt werden.
    return text.replace(",", "\x00").replace(".", ",").replace("\x00", ".")


def js_locale():
    """Locale für JavaScript (toLocaleString/Intl) - 'de-DE' oder 'en-GB'."""
    return "en-GB" if ist_en() else "de-DE"
