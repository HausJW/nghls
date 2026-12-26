# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - LÄUFE-Tabelle weg von /scan/konfigurieren, Links zur Ergebnisseite."""

import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)
import scan_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


konf = open(os.path.join(UI, "templates", "scan.html"), encoding="utf-8").read()
ueb = open(os.path.join(UI, "templates", "scan_uebersicht.html"), encoding="utf-8").read()
check("scan.html ohne LÄUFE-Tabelle", "scan.runs" not in konf)
check("scan.html ohne Link auf /scan?job=", "/scan?job=" not in konf)
check("scan.html verlinkt auf die Übersicht", 'href="/scan"' in konf)
check("Übersicht verlinkt auf /scan/lauf/<id>",
      "/scan/lauf/{{ j.job_id }}" in ueb and "/scan?job=" not in ueb)

orig = sp.templates
sp.templates = types.SimpleNamespace(TemplateResponse=lambda *a, **k: None)
req = types.SimpleNamespace(query_params={"job": "scan-abc123"})
r = sp.scan_uebersicht(req)
sp.templates = orig
check("/scan?job= leitet auf /scan/lauf/<id> um",
      getattr(r, "status_code", None) == 303
      and getattr(r, "headers", {}).get("location") == "/scan/lauf/scan-abc123",
      getattr(r, "headers", None))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
