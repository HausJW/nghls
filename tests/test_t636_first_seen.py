# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Glockenalarm fuer openvas: Asset ohne first_seen.


Befund (.117): ndr-alerts mit 10.0.20.123 = 0; new_asset-Funde 119, keiner
fuer diese IP. Asset 02:e5:72:f9:39:f7 (openvas, proxmox, ohne ip) hatte kein
first_seen -> `_regel_neues_asset`: `if not fs: continue` (vor dem not-ip-Zweig).

Gegenprobe (Fix zurueckgenommen -> rot):
  `_fruehestes_bekannt`-Fallback aus: 2 rot.
  geraete.uebernimm ohne first_seen/last_seen: 1 rot.
"""
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/src/ui")

import findings

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


class FakeClient:
    def __init__(self, docs):
        self.docs = docs

    def search(self, index=None, body=None):
        return {"hits": {"hits": [{"_source": dict(d)} for d in self.docs]}}


jetzt = datetime.now(timezone.utc)
frisch = (jetzt - timedelta(hours=1)).isoformat()
alt = (jetzt - timedelta(days=3)).isoformat()

DOK = [
    # der openvas-Fall: Asset ohne first_seen, nur updated_at/praesenz
    {"hostname": "Openvas", "asset_key": "02:e5:72:f9:39:f7",
     "mac": "02:e5:72:f9:39:f7", "updated_at": frisch,
     "praesenz": {"zuletzt": frisch}, "sources": ["proxmox"]},
    # mit first_seen (alt) -> kein Treffer
    {"ip": "192.0.2.20", "hostname": "pc-alt", "first_seen": alt},
    # mit first_seen (frisch) -> Treffer
    {"ip": "192.0.2.10", "hostname": "pc-frisch", "first_seen": frisch},
    # ohne first_seen, ohne jede Zeit -> trotzdem als neu

    {"hostname": "ohne-zeit", "asset_key": "33:44:55:66:77:88"},
]

findings.client = FakeClient(DOK)
regel = {"id": "new_asset", "when": {"max_age_days": 1},
         "text": "{asset} ({ip}) ist neu"}
treffer = findings._regel_neues_asset(regel)
nach = {t["indicator"]: t for t in treffer}

check("openvas (ohne first_seen) wird Treffer",
      "ohne-adresse:02:e5:72:f9:39:f7" in nach, list(nach))

ov = nach.get("ohne-adresse:02:e5:72:f9:39:f7")
check("Treffer nennt Hostname und ohne_adresse",
      ov and ov["daten"].get("hostname") == "Openvas"
      and ov["daten"].get("ohne_adresse") == "ja", (ov or {}).get("daten"))
check("Treffer nutzt den Asset-Schluessel als asset_id",
      ov and ov["asset_id"] == "02:e5:72:f9:39:f7")
check("first_seen im daten kommt aus dem Frueheste-Fallback",
      ov and ov["daten"].get("first_seen") == frisch[:19],
      (ov or {}).get("daten", {}).get("first_seen"))
check("frischer first_seen -> Treffer", "192.0.2.10" in nach)
check("alter first_seen -> kein Treffer", "192.0.2.20" not in nach)
check("ohne Zeit -> trotzdem als neu", "ohne-adresse:33:44:55:66:77:88" in nach)

# Mit IP und ohne first_seen: updated_at alt -> kein Treffer
findings.client = FakeClient([
    {"ip": "192.0.2.30", "hostname": "x", "updated_at": alt}])
tr2 = findings._regel_neues_asset(regel)
check("ohne first_seen, updated_at alt -> kein Treffer", tr2 == [], tr2)

# Mit IP und ohne first_seen, updated_at frisch -> Treffer mit IP
findings.client = FakeClient([
    {"ip": "192.0.2.31", "hostname": "y", "updated_at": frisch}])
tr3 = findings._regel_neues_asset(regel)
check("ohne first_seen, updated_at frisch -> Treffer mit IP",
      len(tr3) == 1 and tr3[0]["indicator"] == "192.0.2.31", tr3)

# Schreiber: geraete.uebernimm setzt first_seen/last_seen (Statik + Funktional)
import ast
G = open("/src/dienste/discovery/geraete.py", encoding="utf-8").read()
check("geraete.uebernimm setzt first_seen", '"first_seen": jetzt' in G)
check("geraete.uebernimm setzt last_seen", '"last_seen": jetzt' in G)
check("backfill_first_seen da", "def backfill_first_seen(" in G)
check("alt-Zweig: first_seen aus alt", 'doc["first_seen"] = alt_src["first_seen"]' in G)

U = open("/src/dienste/discovery/unifi_namen.py", encoding="utf-8").read()
check("unifi_namen setzt first_seen beim Anlegen", '"first_seen": _jetzt' in U)

D = open("/src/dienste/discovery/discovery.py", encoding="utf-8").read()
check("discovery main ruft backfill", "backfill_first_seen(client, tun=True)" in D)

# backfill funktional (Attrappe)
TREE = ast.parse(G)
NS = {"print": lambda *a, **k: None}
for n in TREE.body:
    if isinstance(n, ast.FunctionDef) and n.name == "backfill_first_seen":
        exec(ast.get_source_segment(G, n), NS)


class FakeB:
    def __init__(self, docs):
        self.docs = docs
        self.updates = []

    def search(self, index=None, size=None, body=None, **kw):
        return {"hits": {"hits": [{"_id": k, "_source": dict(v)}
                                  for k, v in self.docs.items()]}}

    def update(self, index=None, id=None, body=None, **kw):
        self.updates.append((id, (body or {}).get("doc")))


fb = FakeB({"a": {"updated_at": frisch, "hostname": "Openvas"},
            "b": {"first_seen": alt}})
z = NS["backfill_first_seen"](fb, tun=True)
check("backfill zaehlt 1 nachzutragen", z["nachgetragen"] == 1, z)
check("backfill schreibt first_seen", fb.updates
      and fb.updates[0][1].get("first_seen") == frisch, fb.updates)
check("Asset mit first_seen nicht angefasst",
      all(u[0] != "b" for u in fb.updates))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
