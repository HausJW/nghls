# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": kurzer Cache für die teuren Übersichts-Abfragen.


Die Startseite fragte jede Zahl einzeln und brauchte dadurch Sekunden. Ein
paar Sekunden Alter sind für Kennzahlen unschädlich; ein Klick auf eine
Detailseite bleibt frisch.
"""
import os
import threading
import time
from collections import OrderedDict

# GEMESSEN - der Speicher war ein einfaches dict ohne Obergrenze.

# Jede neue Regel-Fassung ergab einen neuen Schluessel, alte Eintraege blieben
# liegen; der UI-Container wuchs von 187 MB (kalt) auf 987 MB. Jetzt eine
# feste Zahl Eintraege, aelteste fliegen raus.
MAX_EINTRAEGE = int(os.getenv("CACHE_MAX_EINTRAEGE", "120"))

_store = OrderedDict()
_lock = threading.Lock()
_baut = {}


def verwerfen(*schluessel):
    """: Eintraege sofort wegwerfen.


    Wird ein Alarm geschlossen, darf die Kachel nicht bis zu fuenf Minuten
    weiterzaehlen, was die Liste schon nicht mehr zeigt.
    """
    with _lock:
        if not schluessel:
            _store.clear()
            return
        for s in schluessel:
            _store.pop(s, None)


def verwerfen_praefix(*praefixe):
    """Alle Eintraege loeschen, deren Schluessel mit einem Praefix beginnt.

    Die Alarmliste liegt unter dynamischen Schluesseln
    (`alerts:<severity>:<sort>:<dir>:<hinweise>`). Ein exactes
    `verwerfen("latest_alerts")` liess diese Eintraege bis zu 60 s stehen,
    obwohl ein Alarm gerade geschlossen wurde.
    """
    with _lock:
        for s in list(_store):
            if any(s.startswith(p) for p in praefixe):
                _store.pop(s, None)
                _baut.pop(s, None)


def _im_hintergrund(schluessel, bauer, sperre):
    """Abgelaufenen Wert neu bauen, ohne den Seitenaufruf zu blockieren."""
    try:
        wert = bauer()
        if isinstance(wert, dict) and wert.get("_nicht_cachen"):
            return
        with _lock:
            _store[schluessel] = (time.time(), wert)
            _store.move_to_end(schluessel)
            while len(_store) > MAX_EINTRAEGE:
                alt, _ = _store.popitem(last=False)
                _baut.pop(alt, None)
    except Exception:
        # Der alte Wert bleibt stehen; der naechste Aufruf versucht es neu.
        pass
    finally:
        # Auch nach Erfolg austragen: sonst glaubt der Cache fuer immer,
        # dieser Schluessel werde gerade neu gebaut, und erneuert nie wieder.
        with _lock:
            _baut.pop(schluessel, None)
        try:
            sperre.release()
        except Exception:
            pass


def hole(schluessel, ttl, bauer):
    jetzt = time.time()
    with _lock:
        eintrag = _store.get(schluessel)
        if eintrag and jetzt - eintrag[0] < ttl:
            _store.move_to_end(schluessel)
            return eintrag[1]
        if eintrag:
            # Stale-while-revalidate: der Besucher bekommt sofort den alten
            # Wert, waehrend im Hintergrund neu gerechnet wird. Ohne das
            # wartete jeder Klick nach Ablauf der TTL wieder auf die Abfrage.
            sperre = _baut.get(schluessel)
            if sperre is None:
                sperre = threading.Lock()
                sperre.acquire()
                _baut[schluessel] = sperre
                threading.Thread(target=_im_hintergrund,
                                 args=(schluessel, bauer, sperre),
                                 daemon=True).start()
            _store.move_to_end(schluessel)
            return eintrag[1]
        # Kein Wert vorhanden: einmal synchron bauen.
        sperre = _baut.get(schluessel)
        if sperre is None:
            sperre = threading.Lock()
            _baut[schluessel] = sperre
    with sperre:
        with _lock:
            eintrag = _store.get(schluessel)
            if eintrag and time.time() - eintrag[0] < ttl:
                _store.move_to_end(schluessel)
                return eintrag[1]
        try:
            wert = bauer()
            if isinstance(wert, dict) and wert.get("_nicht_cachen"):
                return wert
            with _lock:
                _store[schluessel] = (time.time(), wert)
                _store.move_to_end(schluessel)
                while len(_store) > MAX_EINTRAEGE:
                    alt, _ = _store.popitem(last=False)
                    _baut.pop(alt, None)
            return wert
        finally:
            with _lock:
                _baut.pop(schluessel, None)


def leeren():
    with _lock:
        _store.clear()
        _baut.clear()
