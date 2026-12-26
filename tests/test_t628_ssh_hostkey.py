# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - SSH im Scan: Host-Schluessel holen, klare Fehlermeldungen.


Befund (.117): "No ED25519 host key is known for 10.0.20.123 and you have
requested strict checking" - niemand holte den Schluessel. Jetzt holt
host_schluessel_holen() ihn beim ersten Kontakt (ssh-keyscan), merkt ihn in
schreibbarer known_hosts; Abweichung = Abbruch. Fehlerklassen:
Host-Schluessel unbekannt / Benutzer-Kennwort abgelehnt / Zeitueberschreitung.

Gegenprobe (Fix zurueckgenommen -> rot):
  host_schluessel_holen ohne Schreiben/Abbruch: 3 rot.
"""
import ast
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


SRC = open(os.path.join(HIER, "..", "dienste", "scanner", "ssh_quelle.py"), encoding="utf-8").read()
TREE = ast.parse(SRC)

# 1) Statik
check("host_schluessel_holen da", "def host_schluessel_holen(" in SRC)
check("ssh-keyscan mit ed25519,ecdsa,rsa", "ed25519,ecdsa,rsa" in SRC)
check("known_hosts schreibbar (Volume /app/ziele)", "/app/ziele/known_hosts" in SRC)
check("Fehlerklasse Host-Schluessel unbekannt", "Host-Schluessel unbekannt" in SRC)
check("Fehlerklasse Zugang abgelehnt", "Benutzer/Kennwort abgelehnt" in SRC)
check("Fehlerklasse Zeitueberschreitung", "Zeitueberschreitung" in SRC)
check("Abweichung = Abbruch", "Host-Schluessel geaendert" in SRC)
check("hole holt den Schluessel vorher", "host_schluessel_holen(host, port)" in SRC)
check("LETZTER_FEHLER je Host", "LETZTER_FEHLER" in SRC and "def letzter_fehler(" in SRC)
SI = open(os.path.join(HIER, "..", "dienste", "scanner", "ssh_inventar.py"), encoding="utf-8").read()
check("ssh_inventar nennt den Grund", "sq.letzter_fehler(ip)" in SI)

# 2) Funktional mit Attrappen fuer subprocess
import subprocess
import types

NS = {"os": os, "subprocess": subprocess, "re": __import__("re"),
      "print": lambda *a, **k: None, "KNOWN_HOSTS": None,
      "_datei": None}


def hole_f(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            exec(ast.get_source_segment(SRC, n), NS)
        elif isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in (name,):
            exec(ast.get_source_segment(SRC, n), NS)


for f in ("_fp_zeilen", "host_schluessel_holen", "_klassifiziere", "_maskiere"):
    hole_f(f)

import tempfile
d = tempfile.mkdtemp()
kh = os.path.join(d, "known_hosts")
NS["KNOWN_HOSTS"] = kh
NS["_datei"] = lambda: kh

KEY1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEY1"
KEY2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEY2"


class FakeRun:
    def __init__(self, out, rc=0, err=""):
        self.out, self.rc, self.err = out, rc, err

    def __call__(self, argv, **kw):
        self.argv = argv
        return types.SimpleNamespace(stdout=self.out, stderr=self.err,
                                     returncode=self.rc)


aufrufe = []


def fake_run(argv, **kw):
    aufrufe.append(list(argv))
    return types.SimpleNamespace(
        stdout=f"10.0.20.123 {KEY1}\n", stderr="", returncode=0)


NS["subprocess"] = types.SimpleNamespace(run=fake_run,
                                         TimeoutExpired=subprocess.TimeoutExpired)

# leerer known_hosts -> erster Kontakt klappt, Schluessel gemerkt
ok, grund = NS["host_schluessel_holen"]("10.0.20.123", 22)
check("erster Kontakt: ok, neu", ok and grund == "neu", (ok, grund))
check("Schluessel in known_hosts geschrieben",
      os.path.isfile(kh) and "10.0.20.123:22 ssh-ed25519" in open(kh).read())
check("ssh-keyscan aufgerufen", any("ssh-keyscan" in a for a in aufrufe), aufrufe[:1])

# zweiter Kontakt, gleicher Schluessel -> bekannt
ok, grund = NS["host_schluessel_holen"]("10.0.20.123", 22)
check("zweiter Kontakt: bekannt", ok and grund == "bekannt", (ok, grund))

# geänderter Schluessel -> Abbruch
def fake_run2(argv, **kw):
    return types.SimpleNamespace(stdout=f"10.0.20.123 {KEY2}\n",
                                 stderr="", returncode=0)


NS["subprocess"] = types.SimpleNamespace(run=fake_run2,
                                         TimeoutExpired=subprocess.TimeoutExpired)
ok, grund = NS["host_schluessel_holen"]("10.0.20.123", 22)
check("geaenderter Schluessel: Abbruch", ok is False and "geaendert" in grund,
      (ok, grund))

# klassifiziere
k = NS["_klassifiziere"]
check("Host key -> unbekannt",
      k("No ED25519 host key is known for 10.0.20.123") == "Host-Schluessel unbekannt")
check("Permission denied -> abgelehnt",
      k("Permission denied (publickey,password).") == "Benutzer/Kennwort abgelehnt")
check("timed out -> Zeitueberschreitung",
      k("ssh: connect to host x: Connection timed out") == "Zeitueberschreitung")

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
