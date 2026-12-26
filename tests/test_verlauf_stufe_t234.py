# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - die Verlaufsgrafik zeichnet auch bei einem einzigen Tag.


Ein Punkt allein waere ein schwebender Punkt ohne Aussage. Der Pfad muss
deshalb als Stufe beginnen: senkrecht vom Boden auf den Wert, dann ein
halber Tagesschritt nach rechts. Reine Funktion, kein Index.
"""
import sys

sys.path.insert(0, "/app")

import schwachstellen_page as sp  # noqa: E402

checks = []

pfad, flaeche = sp._chart_pfad([(700.0, 20.0)], ob=12, h1=103, xw=740,
                               n=30, br=800, re=14)
checks += [
    ("Einzelpunkt beginnt am Boden",
     pfad.startswith("M 700.0,115.0 L 700.0,20.0")),
    ("Einzelpunkt endet als Stufe", pfad.endswith("L 712.8,20.0")),
    ("Flaeche schliesst unten", flaeche.endswith("L 712.8,115.0 Z")),
]

pfad2, flaeche2 = sp._chart_pfad([(10.0, 50.0), (20.0, 30.0), (30.0, 40.0)],
                                 ob=12, h1=103, xw=740, n=30, br=800, re=14)
checks += [
    ("Mehrpunkt bleibt eine Linie",
     pfad2 == "M 10.0,50.0 L 20.0,30.0 L 30.0,40.0"),
    ("Flaeche bis zur ersten x", flaeche2.endswith("L 10.0,115.0 Z")),
]

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
