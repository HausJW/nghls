# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Die Jinja-Umgebung der Anwendung - nicht eine eigene.


Mehrere Tests pruefen Vorlagen und bauten sich dafuer ein
`jinja2.Environment`. Damit fehlten ihnen die Globals und Filter der
Anwendung: `t` (Uebersetzung), `sprache`, `text_en`, `rule_en` usw. Die
Vorlage bricht dann mit "No filter named 'text_en'" oder "'t' is undefined"
ab - der Test scheitert an seiner Umgebung, nicht am Produkt.

Hier wird dieselbe Umgebung benutzt, die `main.py` fuer die Oberflaeche
baut: `main.templates.env`.

    sys.path.insert(0, HIER)
    from _anwendung import env
    html = env.get_template("alerts.html").render(...)

`main` erwartet `templates/` und `static/` relativ zum Arbeitsverzeichnis.
Darum wechselt dieses Modul nach `ui/`. Tests, die Dateien lesen, tun das
ueber absolute Pfade und merken davon nichts.
"""
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
# /app nur als Rueckfall. Sonst gewinnt die Kopie aus dem

# Image (26.11.) und der Test prueft das Image statt das Repo.
sys.path.insert(0, "/app")
sys.path.insert(0, UI)
if os.getcwd() != UI:
    os.chdir(UI)

import main  # noqa: E402

env = main.templates.env
