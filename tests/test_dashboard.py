# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Dashboard-Ansichten: Positionen normalisieren, speichern, laden.


Läuft ohne OpenSearch und ohne FastAPI-Server: der Client ist ein Speicher,
die Router-Dekoratoren sind Attrappen.
"""
import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

try:
    import opensearchpy  # noqa: F401
except Exception:
    _m = types.ModuleType("opensearchpy")
    _m.OpenSearch = object
    sys.modules["opensearchpy"] = _m

try:
    import fastapi  # noqa: F401
except Exception:
    _f = types.ModuleType("fastapi")
    class _Router:
        def get(self, *a, **k):
            return lambda fn: fn
        def put(self, *a, **k):
            return lambda fn: fn
        def delete(self, *a, **k):
            return lambda fn: fn
    _f.APIRouter = _Router
    _f.HTTPException = type("HTTPException", (Exception,), {})
    _f.Request = object
    sys.modules["fastapi"] = _f

import dashboard  # noqa: E402


class Indizes:
    def __init__(self):
        self.da = set()

    def exists(self, index):
        return index in self.da

    def create(self, index, body=None):
        self.da.add(index)


class Speicher:
    def __init__(self):
        self.docs = {}
        self.indices = Indizes()

    def get(self, index, id):
        if id not in self.docs:
            raise Exception("NotFoundError(404, 'document_missing_exception')")
        return {"_source": self.docs[id]}

    def index(self, index, id, body, refresh=False):
        self.docs[id] = body

    def delete(self, index, id, refresh=False):
        if id not in self.docs:
            raise Exception("NotFoundError(404, 'document_missing_exception')")
        del self.docs[id]

    def search(self, index, body):
        return {"hits": {"hits": [{"_id": k, "_source": v}
                                  for k, v in self.docs.items()]}}


def ueberlappt(a, b):
    return not (a["x"] + a["w"] <= b["x"] or b["x"] + b["w"] <= a["x"]
                or a["y"] + a["h"] <= b["y"] or b["y"] + b["h"] <= a["y"])


def im_raster(it):
    return 0 <= it["x"] <= 11 and it["x"] + it["w"] <= 12 and it["y"] >= 0


checks = []

# --- Vorgabe aus dem Code -------------------------------------------------
std = dashboard.standard()
kpi = next(w for w in std if w["id"] == "kpi")
risiko = next(w for w in std if w["id"] == "risiko")
paare = [(a, b) for i, a in enumerate(std) for b in std[i + 1:]]
checks += [
    ("acht Widgets in der Vorgabe", len(std) == 8),
    ("Reihenfolge beginnt mit Kennzahlen", std[0]["id"] == "kpi"),
    ("Kennzahlen liegen oben und sind voll",
     kpi["x"] == 0 and kpi["y"] == 0 and kpi["w"] == 12),
    ("Risiko ist halb breit", risiko["w"] == 6 and risiko["h"] == 8),
    ("alle Vorgaben liegen im Raster", all(im_raster(w) for w in std)),
    ("Vorgabe überlappt sich nicht",
     not any(ueberlappt(a, b) for a, b in paare)),
    ("nichts ist standardmäßig ausgeblendet",
     not any(w["hidden"] for w in std)),
    ("Höhe folgt standardmäßig dem Inhalt",
     all(w["auto"] is True for w in std)),
]

# --- Normalisieren -------------------------------------------------------
roh = [
    {"id": "ziele", "size": "x", "hidden": 1},   # Größe ungültig -> Vorgabe 6
    {"id": "ziele", "size": "s"},                # doppelt -> raus
    {"id": "gibtsnicht", "size": "l"},           # unbekannt -> raus
    "kaputt",                                    # kein Objekt -> raus
]
sauber = dashboard.normalisieren(roh)
ids = [w["id"] for w in sauber]
checks += [
    ("unbekannte und doppelte Widgets fliegen raus",
     "gibtsnicht" not in ids and ids.count("ziele") == 1),
    ("ungültige Breite fällt auf die Vorgabe zurück",
     sauber[0]["id"] == "ziele" and sauber[0]["w"] == 6),
    ("ohne Position wird gepackt",
     sauber[0]["x"] == 0 and sauber[0]["y"] == 0),
    ("hidden wird zu bool", sauber[0]["hidden"] is True),
    ("fehlende Widgets werden angehängt", len(sauber) == 8),
    ("normalisieren(None) ergibt die Vorgabe",
     dashboard.normalisieren(None) == std),
    ("alte Kurzform s wird zu 4",
     dashboard.normalisieren([{"id": "risiko", "size": "s"}])[0]["w"] == 4),
    ("Breite bleibt frei zwischen 1 und 12",
     dashboard.normalisieren([{"id": "risiko", "w": 7}])[0]["w"] == 7),
    ("x wird an den Rand geschoben statt über den Rand",
     dashboard.normalisieren([{"id": "risiko", "x": 11, "y": 3,
                               "w": 6, "h": 2}])[0]["x"] == 6),
    ("Breite 0 fällt zurück",
     dashboard.normalisieren([{"id": "risiko", "w": 0}])[0]["w"] == 6),
]

# --- Speichern und laden -------------------------------------------------
s = Speicher()
dashboard.init(s)
doc = dashboard.speichern("fehlersuche", "Fehlersuche", [
    {"id": "ziele", "x": 0, "y": 0, "w": 6, "h": 9, "hidden": True,
     "auto": False},
    {"id": "prio", "x": 6, "y": 0, "w": 6, "h": 3},
])
geladen = dashboard.laden("fehlersuche")
erste, zweite = geladen["widgets"][0], geladen["widgets"][1]
checks += [
    ("gespeichert unter dem Slug", doc["slug"] == "fehlersuche"),
    ("Name bleibt", geladen["name"] == "Fehlersuche"),
    ("Reihenfolge kommt zurück",
     [w["id"] for w in geladen["widgets"]][:2] == ["ziele", "prio"]),
    ("Position, Breite und Höhe kommen zurück",
     (erste["x"], erste["y"], erste["w"], erste["h"]) == (0, 0, 6, 9)),
    ("hidden kommt zurück", erste["hidden"] is True),
    ("feste Höhe kommt zurück", erste["auto"] is False),
    ("der ausgeblendete Punkt wird ausgewiesen",
     [a["id"] for a in geladen["ausgeblendet"]] == ["ziele"]),
    ("fehlende Widgets sind auch hier da", len(geladen["widgets"]) == 8),
]

# --- Ansichten ------------------------------------------------------------
liste = dashboard.ansichten()
slugs = [a["slug"] for a in liste]
checks += [
    ("Standard steht vorn", slugs[0] == "standard"),
    ("angelegte Ansicht wird gelistet", "fehlersuche" in slugs),
    ("Name in der Liste", any(a["slug"] == "fehlersuche"
                              and a["name"] == "Fehlersuche" for a in liste)),
]

# --- Ungültiger Slug ------------------------------------------------------
try:
    dashboard.speichern("Mit Leerzeichen", "x", std)
    checks.append(("ungültiger Slug wird abgelehnt", False))
except ValueError:
    checks.append(("ungültiger Slug wird abgelehnt", True))
checks.append(("laden mit ungültigem Slug fällt auf Standard zurück",
               dashboard.laden("../etc")["slug"] == "standard"))

# --- Löschen --------------------------------------------------------------
dashboard.api_loeschen("fehlersuche")
checks += [
    ("Ansicht wird gelöscht", "fehlersuche" not in s.docs),
    ("danach gilt wieder die Vorgabe",
     dashboard.laden("fehlersuche")["widgets"] == std),
]
try:
    dashboard.api_loeschen("standard")
    checks.append(("Standard lässt sich nicht löschen", False))
except Exception:
    checks.append(("Standard lässt sich nicht löschen", True))

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
