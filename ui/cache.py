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


def hole(schluessel, ttl, bauer):
    jetzt = time.time()
    with _lock:
        eintrag = _store.get(schluessel)
        if eintrag and jetzt - eintrag[0] < ttl:
            _store.move_to_end(schluessel)
            return eintrag[1]
        # Ein Bau je Schluessel: ohne das bauen parallele Aufrufe denselben
        # Wert mehrfach (Vorwaermen und erster Seitenaufruf gleichzeitig).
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
        wert = bauer()
        with _lock:
            _store[schluessel] = (time.time(), wert)
            _store.move_to_end(schluessel)
            while len(_store) > MAX_EINTRAEGE:
                alt, _ = _store.popitem(last=False)
                _baut.pop(alt, None)
        return wert


def leeren():
    with _lock:
        _store.clear()
        _baut.clear()
