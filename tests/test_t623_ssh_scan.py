# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - SSH-Zugang am Scan (je Ziel), Inventar, Takt, globale Karte weg.


Gegenprobe (Fix zurueckgenommen -> rot):
  scanner/ssh_inventar.py ohne den Inventar-Write: 2 rot.
  _plane_folgelauf aus scanner.py entfernt / ohne Aufruf: 2 rot.
  ui/einrichtung.py ssh wieder in QUELLEN_KEYS: 1 rot.
"""
import ast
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


SCN = open(os.path.join(HIER, "..", "dienste", "scanner", "scanner.py"), encoding="utf-8").read()
SI = open(os.path.join(HIER, "..", "dienste", "scanner", "ssh_inventar.py"), encoding="utf-8").read()
SP = open(os.path.join(HIER, "..", "ui", "scan_page.py"), encoding="utf-8").read()
EIN = open(os.path.join(HIER, "..", "ui", "einrichtung.py"), encoding="utf-8").read()
SPG = open(os.path.join(HIER, "..", "ui", "sources_page.py"), encoding="utf-8").read()
JOB = open(os.path.join(HIER, "..", "dienste", "pakete", "job.py"), encoding="utf-8").read()

# 1) UI: Scan-Job traegt SSH, Takt
check("starten nimmt ssh/takt_s", "def starten(ziele, ports, tiefe, rate, timeout, iot_ok, von=\"ui\",\n            ssh=None, takt_s=0):" in SP)
check("SSH je Ziel im Job-Dokument", 'doc["ssh"] = _ziele' in SP and '_ziele[z] = e' in SP)
check("Takt im Job-Dokument", 'doc["takt_s"] = takt' in SP)
check("Formular: SSH-Benutzer", "name=\"ssh_user\"" in open(os.path.join(HIER, "..", "ui", "templates", "scan.html"), encoding="utf-8").read())
check("Formular: Takt", "name=\"takt_s\"" in open(os.path.join(HIER, "..", "ui", "templates", "scan.html"), encoding="utf-8").read())

# 2) Scanner: SSH-Inventar und Folgelauf
check("scanner nutzt ssh_inventar", "import ssh_inventar" in SCN)
check("hole_inventar je Ziel", "ssh_inventar.hole_inventar(" in SCN)
check("Folgelauf _plane_folgelauf", "def _plane_folgelauf(" in SCN)
check("Folgelauf wird aufgerufen", "_plane_folgelauf(job_id, job)" in SCN)
check("geplante Laeufe werden geweckt", "def wecke_geplante(" in SCN and "wecke_geplante()" in SCN)

# 3) hole_inventar funktional (Attrappe für ssh_quelle + Client)
SQ = types.ModuleType("ssh_quelle")


def _hole(ip, port, user, schluessel=None, kennwort=None, befehl="os_release",
          timeout=20, kennwort_versuche=1):
    if befehl == "os_release":
        return True, 'ID=debian\nVERSION_ID="13"\n'
    if befehl == "dpkg":
        return True, "openssl\t3.5.1-1\nlibldb2:amd64\t2:2.11.0+dfsg-0\n"
    if befehl == "kernel":
        return True, "6.14.11-4-pve\n"
    return False, ""


SQ.hole = _hole
SQ.os_aus = lambda roh: ("debian", "13")
SQ.pakete_aus = lambda roh: [
    {"name": l.split("\t")[0], "version": l.split("\t")[1], "quelle": "ssh"}
    for l in roh.splitlines() if "\t" in l]
SQ.mitigations_aus = lambda roh: {"meltdown": "Vulnerable: No microcode"}
SQ.mitigations_aufruf = lambda ip, port, schluessel, user: (None, "kein")
sys.modules["ssh_quelle"] = SQ

TREE = ast.parse(SI)
import datetime as _dt
import hashlib
NS = {"print": lambda *a, **k: None, "datetime": _dt.datetime,
      "timezone": _dt.timezone, "hashlib": hashlib, "os": os,
      "INVENTAR": "ndr-inventory", "ASSETS": "ndr-assets"}


def hole_f(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            exec(ast.get_source_segment(SI, n), NS)


for f in ("_asset_id", "hole_inventar"):
    hole_f(f)


class FakeClient:
    def __init__(self, assets):
        self.assets = assets
        self.indexed = []

    def search(self, index, size=1, body=None, **kw):
        q = (body or {}).get("query") or {}
        ip = (q.get("term") or {}).get("ip")
        for aid, a in self.assets.items():
            if a.get("ip") == ip:
                return {"hits": {"hits": [{"_id": aid, "_source": a}]}}
        return {"hits": {"hits": []}}

    def index(self, index, id=None, body=None, **kw):
        self.indexed.append((index, id, body))


fc = FakeClient({"10.0.20.19": {"ip": "10.0.20.19",
                                 "hostname": "pihole"}})
doc, meldung = NS["hole_inventar"](fc, "10.0.20.19",
                                   {"user": "root", "port": 22,
                                    "key": "/k", "root_ok": False})
check("Inventar geholt", doc is not None and doc.get("paket_count") == 2,
      doc.get("paket_count") if doc else meldung)
check("Inventar geschrieben (ndr-inventory)", len(fc.indexed) == 1 and
      fc.indexed[0][0] == "ndr-inventory")
check("asset_id = 10.0.20.19", doc and doc.get("asset_id") == "10.0.20.19")
check("ohne Root keine Mitigations", not doc.get("mitigations"), doc.get("mitigations"))
check("ohne Kennwort kein Aufruf von mitigations_aufruf",
      doc and doc.get("kernel") == "6.14.11-4-pve")

# ohne SSH-User -> None
doc2, m2 = NS["hole_inventar"](fc, "10.0.20.19", {})
check("ohne SSH-Benutzer kein Inventar", doc2 is None)

# 4) Globale SSH-Karte entfernt
check("ssh nicht mehr in QUELLEN_KEYS", '"ssh": {"url": "SSH_HOST"' not in EIN)
check("ssh nicht mehr im Quellen-Katalog", '{"kind": "ssh", "label": "SSH-Zugang"' not in SPG)
check("pakete/job.py ohne _ssh_pakete", "_ssh_pakete" not in JOB)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
