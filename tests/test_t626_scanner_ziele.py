# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Scanner liest ziele.yaml nicht: Rechte + Parser + Warnung.


Befund (.117): ./data:/app/data mit data 750 nghls:nghls war fuer uid 10001
nicht lesbar (Errno 13) -> "0 erlaubt" -> jede Freigabe abgelehnt.

Gegenprobe (Fix zurueckgenommen -> rot):
  scanner: _wahl_datei/TARGETS_LOCAL-Fallback entfernt und Kommentar nicht
  abgeschnitten: 1+ rot.
"""
import ast
import ipaddress
import os
import sys
import tempfile

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


SCN = open(os.path.join(HIER, "..", "dienste", "scanner", "scanner.py"), encoding="utf-8").read()
UI = open(os.path.join(HIER, "..", "ui", "scan_page.py"), encoding="utf-8").read()
DC = open(os.path.join(HIER, "..", "docker-compose.yml"), encoding="utf-8").read()

# 1) Compose: Datei-Mount :ro + lokales Volume
check("ziele.yaml als Datei :ro gemountet",
      "./data/ziele.yaml:/app/data/ziele.yaml:ro" in DC)
check("eigenes Volume fuer Erst-Anlage", "scanner-ziele:/app/ziele" in DC)
check("TARGETS_LOCAL gesetzt", "TARGETS_LOCAL=/app/ziele/ziele.yaml" in DC)
check("scanner-ziele deklariert", "scanner-ziele:" in DC)

# 2) Parser: Inline-Kommentar -> erlaubt (echte Funktion)
TREE = ast.parse(SCN)
NS = {"ipaddress": ipaddress, "os": os, "print": lambda *a, **k: None,
      "TARGETS_FILE": "", "TARGETS_LOCAL": "", "_ZIEL_UNGUELTIG": []}


def hole(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            exec(ast.get_source_segment(SCN, n), NS)
        elif isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == name:
            exec(ast.get_source_segment(SCN, n), NS)


hole("_wahl_datei")
hole("_lade_zieliste")
hole("_ZIEL_UNGUELTIG")

d = tempfile.mkdtemp()
pfad = os.path.join(d, "ziele.yaml")
open(pfad, "w", encoding="utf-8").write(
    'deny: []\n\nallow:\n'
    '  - 10.0.20.123        # openvas - 18.12.2026 08:39 (Oberfläche)\n')
NS["TARGETS_FILE"] = pfad
NS["TARGETS_LOCAL"] = os.path.join(d, "lokal.yaml")
a, dn = NS["_lade_zieliste"](pfad)
check("Inline-Kommentar -> erlaubt", [str(x) for x in a] == ["10.0.20.123/32"],
      [str(x) for x in a])

# kaputte Zeile -> Warnung, gueltige bleibt
pfad2 = os.path.join(d, "kaputt.yaml")
open(pfad2, "w", encoding="utf-8").write(
    "allow:\n  - 10.0.20.123\n  - kein-ip-mist\n  - 10.0.20.124  # ok\n")
a2, dn2 = NS["_lade_zielliste"] if False else (None, None)
NS["_ZIEL_UNGUELTIG"] = []
a2, dn2 = NS["_lade_zieliste"](pfad2)
check("gueltige bleiben", len(a2) == 2, [str(x) for x in a2])
check("kaputte Zeile gemeldet", NS["_ZIEL_UNGUELTIG"] == ["kein-ip-mist"],
      NS["_ZIEL_UNGUELTIG"])

# 3) Rechte/Pfad: Hauptdatei nicht da (z. B. Mount fehlgeschlagen) ->
# Fallback auf TARGETS_LOCAL (richtiger Pfad, Datei vorhanden)
lokal = os.path.join(d, "lokal.yaml")
open(lokal, "w", encoding="utf-8").write("allow:\n  - 10.0.20.99\n")
NS["TARGETS_FILE"] = os.path.join(d, "gibt-es-nicht.yaml")
NS["TARGETS_LOCAL"] = lokal
a3, _ = NS["_lade_zieliste"]()
check("Hauptdatei fehlt -> lokal genommen",
      [str(x) for x in a3] == ["10.0.20.99/32"], [str(x) for x in a3])

# unlesbar via os.access-Attrappe (root umgeht chmod)
_open = open


class _Deny:
    def __init__(self, pfad, *a, **kw): self.pfad = pfad
    def __enter__(self):
        if os.path.abspath(self.pfad) == os.path.abspath(os.path.join(d, "no-access.yaml")):
            raise PermissionError(13, "Permission denied", self.pfad)
        return _open(self.pfad, encoding="utf-8")
    def __exit__(self, *a): return False


import builtins
builtins.open = _Deny
pfad4 = os.path.join(d, "no-access.yaml")
_open(pfad4, "w", encoding="utf-8").write("allow:\n  - 10.0.20.123\n")
NS["TARGETS_FILE"] = pfad4
NS["TARGETS_LOCAL"] = lokal
NS["_ZIEL_UNGUELTIG"] = []
a4, _ = NS["_lade_zieliste"]()
builtins.open = _open
check("PermissionError -> lokal genommen",
      [str(x) for x in a4] == ["10.0.20.99/32"], [str(x) for x in a4])

# 4) Warnung in der Oberflaeche
check("scanner_liste_stand", "def scanner_liste_stand(" in UI)
check("Warnung 0 erlaubt", "liest 0 erlaubte Ziele" in UI)
check("ungueltige Zeilen in Warnung", "Ungültige Zeilen in der Zieldatei" in UI)
check("Template zeigt ziel_liste_warnung",
      "s.ziel_liste_warnung" in open(os.path.join(HIER, "..", "ui", "templates", "scan.html"), encoding="utf-8").read())
check("Scanner-Herzschlag traegt erlaubt", '"erlaubt": len(ALLOW)' in SCN)
check("Scanner meldet 0-Ziele laut", "0 erlaubte Ziele gelesen" in SCN)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
