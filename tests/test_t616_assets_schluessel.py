# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Assets ohne IP und wechselnder Inventar-Schluessel.


Befund (10.0.20.117): vaultwarden/gitea standen als Asset mit `ohne_ip`
und Schluessel = MAC, das Inventar aber unter `asset_id = IP` (bis 13.12.)
bzw. MAC (seit 16.12.). Folge: derselbe Rechner unter zwei Schluesseln,
die IP fehlt am Asset.

Gegenprobe (Fix zurueckgenommen -> rot):
  ingest/inventar.py: `asset_id = _asset_id(...)` wieder als erster Weg
  (Schluessel aus IP statt aus finde_asset): 1 rot.
  bereinige_schluessel() ohne Umschreiben: 3 rot.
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


SRC = open(os.path.join(HIER, "..", "dienste", "ingest", "inventar.py"), encoding="utf-8").read()
TREE = ast.parse(SRC)

# 1) Schluessel-Logik im Handler
check("asset_id kommt aus finde_asset",
      'asset_id = asset.get("_id") if asset else None' in SRC)
check("Rueckfall _asset_id nur wenn kein Asset", "if not asset_id:" in SRC)
check("IP nachtragen am Asset", "IP {ip} am Asset nachgetragen" in SRC)
check("ohne_ip faellt weg", '"ohne_ip": False' in SRC)

# 2) Bereinigung wirklich aufrufen (Attrappe)
NS = {"print": lambda *a, **k: None}
for n in TREE.body:
    if isinstance(n, ast.FunctionDef) and n.name == "bereinige_schluessel":
        exec(ast.get_source_segment(SRC, n), NS)

check("bereinige_schluessel vorhanden", "bereinige_schluessel" in NS)
if "bereinige_schluessel" in NS:
    check("asset_id_alt als Bruecke", '"asset_id_alt": aid' in SRC)
    check("Trockenlauf moeglich", "tun=False" in SRC)

    class FakeClient:
        def __init__(self, inv, assets):
            self.inv, self.assets, self.updates = inv, assets, []

        def search(self, index, size=10, body=None, **kw):
            q = (body or {}).get("query") or {}
            if index == "ndr-inventory":
                return {"hits": {"hits": [{"_id": k, "_source": v}
                                          for k, v in self.inv.items()]}}
            term = q.get("term") or {}
            if term:
                k = list(term.values())[0]
                if isinstance(k, dict):
                    host = k["value"].lower()
                    for aid, a in self.assets.items():
                        if (a.get("hostname") or "").lower() == host:
                            return {"hits": {"hits": [{"_id": aid,
                                                       "_source": a}]}}
                    return {"hits": {"hits": []}}
                if k in self.assets:
                    return {"hits": {"hits": [{"_id": k,
                                               "_source": self.assets[k]}]}}
            return {"hits": {"hits": []}}

        def update(self, index, id, body=None, **kw):
            self.updates.append((index, id, (body or {}).get("doc")))

    inv = {"doc1": {"asset_id": "10.0.20.237", "hostname": "vaultwarden",
                    "tag": "2026-12-12"},
           "doc2": {"asset_id": "aa:bb:cc:dd:ee:ff", "hostname": "vaultwarden",
                    "tag": "2026-12-16"}}
    assets = {"aa:bb:cc:dd:ee:ff": {"asset_key": "aa:bb:cc:dd:ee:ff",
                                    "hostname": "vaultwarden"}}
    fc = FakeClient(inv, assets)
    aus = NS["bereinige_schluessel"](fc, tun=True)
    check("alte Zeile umgeschrieben", aus["umgeschrieben"] == 1, aus)
    upd = [u for u in fc.updates if u[0] == "ndr-inventory"]
    check("asset_id_alt gesetzt", upd and upd[0][2]["asset_id_alt"] == "10.0.20.237", upd)
    check("neuer Schluessel = MAC", upd and upd[0][2]["asset_id"] == "aa:bb:cc:dd:ee:ff")
    check("zweite Zeile nicht angefasst", all(u[1] != "doc2" for u in upd))

    fc2 = FakeClient(inv, assets)
    aus2 = NS["bereinige_schluessel"](fc2, tun=False)
    check("Trockenlauf: keine Updates", fc2.updates == [])
    check("Trockenlauf zaehlt", aus2["umgeschrieben"] == 1)

    inv3 = {"d": {"asset_id": "10.0.20.237", "hostname": "x", "tag": "t"}}
    fc3 = FakeClient(inv3, {"10.0.20.237": {"asset_key": "10.0.20.237",
                                              "hostname": "x"}})
    aus3 = NS["bereinige_schluessel"](fc3, tun=True)
    check("gueltige Kennung bleibt", aus3["umgeschrieben"] == 0, aus3)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
