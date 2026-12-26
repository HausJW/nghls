# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - MacBook ohne Asset: Inventar legt an, auch ohne MAC/UUID.


Befund: 10.0.10.33 stand in Inventar/Schwachstellen mit hostname
"MacBook Pro von Alex" und asset_id unknown-10.0.10.33, aber ohne
ndr-assets-Dokument; die Geraeteseite zeigte UNKNOWN-10.0.10.33.

Gegenprobe (Fix zurueckgenommen -> rot):
  ingest/inventar.py: der Anlegen-Zweig liefert None und setzt keine
  unknown-Kennung mehr (falscher Rueckfall): 1 rot.
  agent/macos: IOPlatformUUID fehlt: 2 rot.
"""
import ast
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
ING = os.path.abspath(os.path.join(HIER, "..", "dienste", "ingest"))
sys.path.insert(0, "/app")
sys.path.insert(0, ING)

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


INV = open(os.path.join(HIER, "..", "dienste", "ingest", "inventar.py"), encoding="utf-8").read()
MACOS = open(os.path.join(HIER, "..", "agent", "macos", "nghls-host-agent.py"),
             encoding="utf-8").read()

# 1) Inventar: Anlegen oder unknown-Kennung
check("Anlegen liefert None -> unknown-<ip>",
      'asset_id = f"unknown-{ip}" if ip else f"unknown-{host}"' in INV)
check("Fehlschlag wird geloggt", "kein Asset und Anlegen" in INV)
check("Warnung wenn keine Kennung", "keine Kennung" in INV)

# 2) macOS-Agent: IOPlatformUUID
check("hole_uuid im macOS-Agent", "def hole_uuid(" in MACOS)
check("IOPlatformUUID gelesen", "IOPlatformUUID" in MACOS)
check("uuids in identitaet()", '"uuids": [hole_uuid()] if hole_uuid() else []' in MACOS)
check("uuids im Inventar-Dokument", '"uuids": ident.get("uuids") or []' in MACOS)

# 3) Reparatur wirklich aufrufen
TREE = ast.parse(INV)
NS = {"print": lambda *a, **k: None}
for n in TREE.body:
    if isinstance(n, ast.FunctionDef) and n.name == "reparatur_unknown_assets":
        exec(ast.get_source_segment(INV, n), NS)

check("reparatur_unknown_assets da", "reparatur_unknown_assets" in NS)


class FakeClient:
    def __init__(self, inv, assets):
        self.inv, self.assets, self.written = inv, assets, []

    def search(self, index, size=10, body=None, **kw):
        if index == "ndr-inventory":
            return {"hits": {"hits": [{"_id": k, "_source": v}
                                      for k, v in self.inv.items()]}}
        return {"hits": {"hits": []}}

    def exists(self, index, id, **kw):
        return id in self.assets

    def index(self, index, id, body=None, **kw):
        self.assets[id] = body
        self.written.append((index, id, body))


inv = {"a": {"asset_id": "unknown-10.0.10.33",
             "hostname": "MacBook Pro von Alex", "os": "macOS 15.8.3",
             "ip": "10.0.10.33"}}
fc = FakeClient(inv, {})
aus = NS["reparatur_unknown_assets"](fc, tun=True)
check("Reparatur legt Asset an", aus["angelegt"] == 1, aus)
check("Kennung unknown-10.0.10.33", "unknown-10.0.10.33" in fc.assets)
check("Hostname = Gerätename",
      fc.assets.get("unknown-10.0.10.33", {}).get("hostname") == "MacBook Pro von Alex")

# existiert schon -> nichts tun
fc2 = FakeClient(inv, {"unknown-10.0.10.33": {"hostname": "x"}})
aus2 = NS["reparatur_unknown_assets"](fc2, tun=True)
check("existierendes Asset bleibt", aus2["angelegt"] == 0, aus2)

# Trockenlauf
fc3 = FakeClient(inv, {})
aus3 = NS["reparatur_unknown_assets"](fc3, tun=False)
check("Trockenlauf schreibt nichts", aus3["angelegt"] == 1 and fc3.written == [])

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
