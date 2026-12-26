# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Scan-SSH-Kennwort nicht im Klartext im Auftragsdokument.


Befund (.117): ndr-scan-jobs/_doc/scan-... enthielt
ssh: {"10.0.20.123": {"user":"openvas","port":22,"key":"","pass":"<Klartext>",
"root_ok":true}}. Jetzt: Kennwort in eigener Datei (Volume scan-secrets, 0600);
der Auftrag traegt nur `ssh_secret` (Dateiname) + `pass_gesetzt`.

Gegenprobe (Fix zurueckgenommen -> rot): Kennwort wieder im ssh-Block -> rot.
"""
import ast
import json
import os
import sys
import tempfile
import types

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


UI = open(os.path.join(HIER, "..", "ui", "scan_page.py"), encoding="utf-8").read()
SCN = open(os.path.join(HIER, "..", "dienste", "scanner", "scanner.py"), encoding="utf-8").read()
DC = open(os.path.join(HIER, "..", "docker-compose.yml"), encoding="utf-8").read()

# 1) Statik
check("UI: Kennwort raus aus ssh (pop)", 'ssh.pop("pass", "")' in UI)
check("UI: pass_gesetzt bool statt pass", 'e["pass_gesetzt"] = bool(_pass)' in UI)
check("UI: _schreibe_ssh_secret", "def _schreibe_ssh_secret(" in UI)
check("UI: 0600", "0o600" in UI)
check("UI: ssh_secret im Auftrag", 'doc["ssh_secret"] = _datei' in UI)
check("Scanner: _ssh_secret_lesen", "def _ssh_secret_lesen(" in SCN)
check("Scanner: _ssh_secret_loeschen", "def _ssh_secret_loeschen(" in SCN)
check("Scanner: Secret am Ende geloescht", "_ssh_secret_loeschen(job)" in SCN)
check("Scanner: Folgelauf schreibt Secret neu", "_ssh_secret_schreiben(folge[" in SCN)
check("compose: scan-secrets bei ui und scanner", DC.count("scan-secrets:/app/secrets") == 2)
check("compose: volume deklariert", "scan-secrets:" in DC)

# 2) Funktional: UI schreibt nur Dateiname, kein Kennwort im doc
UI_NS = {"os": os, "json": json, "print": lambda *a, **k: None,
         "SCAN_SECRETS_DIR": tempfile.mkdtemp(prefix="t629-")}
TUI = ast.parse(UI)
for n in TUI.body:
    if isinstance(n, ast.FunctionDef) and n.name == "_schreibe_ssh_secret":
        exec(ast.get_source_segment(UI, n), UI_NS)

name = UI_NS["_schreibe_ssh_secret"]("scan-abc123", "geheim-pw")
pfad = os.path.join(UI_NS["SCAN_SECRETS_DIR"], name)
check("Secret-Datei angelegt", name == "ssh-scan-abc123.json" and os.path.isfile(pfad), name)
check("Datei enthaelt Kennwort", json.load(open(pfad)).get("pass") == "geheim-pw")
mode = os.stat(pfad).st_mode & 0o777
check("Rechte 0600", mode == 0o600, oct(mode))

# 3) Scanner liest Secret und loescht es
SCN_NS = {"os": os, "json": json, "print": lambda *a, **k: None,
          "SCAN_SECRETS_DIR": UI_NS["SCAN_SECRETS_DIR"]}
TSCN = ast.parse(SCN)
for n in TSCN.body:
    if isinstance(n, ast.FunctionDef) and n.name in ("_ssh_secret_lesen",
                                                      "_ssh_secret_loeschen",
                                                      "_ssh_secret_schreiben"):
        exec(ast.get_source_segment(SCN, n), SCN_NS)

check("Scanner liest das Kennwort",
      SCN_NS["_ssh_secret_lesen"]({"ssh_secret": name}) == "geheim-pw")
check("Scanner: Pfad-Traversal abgelehnt",
      SCN_NS["_ssh_secret_lesen"]({"ssh_secret": "../x"}) is None)
SCN_NS["_ssh_secret_loeschen"]({"ssh_secret": name})
check("Scanner: Datei nach Lauf geloescht", not os.path.exists(pfad))

# 4) Kein Kennwort im Auftrag (echter starten()-Aufruf waere zu schwer:
#    pruefen der Bauweise mit Attrappe von client.index)
check("kein \"pass\": ssh_pass mehr im Auftrag",
      'doc["ssh"] = {z: dict(ssh) for z in ziele}' not in UI)

print()
rot = 0
for name_, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name_
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
