# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - 'Neuen Scan konfigurieren' oben als primärer Knopf, genau einmal."""

import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)
sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


req = types.SimpleNamespace(
    query_params={}, cookies={},
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None),
    url=types.SimpleNamespace(path="/scan", query="",
                              include_query_params=lambda **kw:
                              types.SimpleNamespace(path="/scan", query="")))

VERLAUF = {"scans": 0, "dienste": 0, "letzter": None, "letzter_status": None,
           "chart": [], "chart_breite": 100, "chart_hoehe": 100,
           "tage": [{"tag": "18.12."}, {"tag": "18.12."}],
           "von": "18.11.", "bis": "18.12.", "tage_gesehen": 0,
           "tage_ohne": 0, "letzter_status": None, "letzter": None}
S = {"fehler": None, "ziel_liste_warnung": None, "scanner_warnung": None,
     "verlauf": VERLAUF, "liste": {"allow": [], "deny": []},
     "laeufe": [{"job_id": "scan-a", "name": "Test", "zeitpunkt": "2026-12-18T10:00:00",
                 "status": "fertig", "ziele": ["10.0.0.1"], "dauer_s": 3,
                 "ergebnis": {}}]}

html = _anwendung.env.get_template("scan_uebersicht.html").render(request=req, s=S)
flach = " ".join(html.split())
KNOPF = 'class="btn btn-primary scan-neu"'
links = html.count(KNOPF)
check("genau ein sichtbarer Knopf auf /scan/konfigurieren", links == 1, links)
pos_btn = html.find(KNOPF)
pos_runs = html.find("Läufe</h2>")
check("Knopf oberhalb der LÄUFE-Tabelle", 0 <= pos_btn < pos_runs,
      (pos_btn, pos_runs))
check("primaerer Knopf mit btn-Klasse und Text",
      KNOPF in html and ">Neuen Scan konfigurieren<" in flach)
check("kein Link mehr am Seitenende",
      html.count(KNOPF) == 1
      and 'class="btn" href="/scan/konfigurieren"' not in html)
check("unter 480 px volle Breite",
      "max-width:480px" in html and "width:100%" in html)
check("Schwachstellen-Seite unberuehrt",
      "Neu" not in open(os.path.join(UI, "templates", "schwachstellen.html"), encoding="utf-8").read()[:100])

# Leerzustand: derselbe Knopf mittig als einziger Aufruf
S2 = dict(S, laeufe=[])
html2 = _anwendung.env.get_template("scan_uebersicht.html").render(request=req, s=S2)
check("Leerzustand: genau ein Knopf mittig",
      html2.count(KNOPF) == 1
      and 'class="scan-leer"' in html2
      and ">Neuen Scan konfigurieren<" in " ".join(html2.split()))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
