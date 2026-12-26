# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Gerätetitel aus Funden/Inventar, wenn Asset keinen Namen hat."""

import os
import sys
from datetime import timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import schwachstellen_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


INV = [
    {"asset_id": "unknown-10.0.10.33", "hostname": "MacBook alt",
     "erfasst_am": "2026-12-16T10:00:00+00:00", "os": "macOS 15"},
    {"asset_id": "unknown-10.0.10.44", "hostname": "Inventar-Name",
     "erfasst_am": "2026-12-17T09:00:00+00:00", "os": "Debian"},
    {"asset_id": "unknown-10.0.10.99", "hostname": "unknown-10.0.10.99",
     "erfasst_am": "2026-12-17T09:00:00+00:00", "os": ""},
]
SCHWACH = [
    {"asset_id": "unknown-10.0.10.33", "hostname": "MacBook Pro von Alex",
     "stand": "2026-12-17T08:00:00+00:00"},
    {"asset_id": "unknown-10.0.10.33", "hostname": "Alter Name",
     "stand": "2026-12-14T08:00:00+00:00"},
    {"asset_id": "unknown-10.0.10.44", "hostname": "Schwachstellen-Name",
     "stand": "2026-12-15T08:00:00+00:00"},
    {"asset_id": "unknown-10.0.10.99", "hostname": "UNKNOWN-10.0.10.99",
     "stand": "2026-12-17T08:00:00+00:00"},
]


class FakeClient:
    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            return {"hits": {"hits": []}}
        daten = INV if index == "ndr-inventory" else SCHWACH
        q = body.get("query") or {}
        ids = None
        if "terms" in q:
            ids = q["terms"].get("asset_id")
        if "term" in q:
            ids = [q["term"].get("asset_id")]
        treffer = [d for d in daten if ids is None or d.get("asset_id") in ids]
        return {"hits": {"hits": [{"_source": d} for d in treffer]}}


sp.init(FakeClient(), None, timezone.utc)

# MacBook: kein Asset, jüngster Name aus den Schwachstellen
namen = sp._namen(["unknown-10.0.10.33"])
check("Liste: unknown-10.0.10.33 heißt MacBook Pro von Alex",
      namen.get("unknown-10.0.10.33") == "MacBook Pro von Alex", namen)
check("Liste: kein UNKNOWN-... als Name",
      not any(str(v).upper().startswith("UNKNOWN-")
              for v in namen.values()), namen)

# Geräteseite: gleicher Rückfall
info = sp._geraet_info("unknown-10.0.10.33")
check("Geräteseite: Titel MacBook Pro von Alex",
      info.get("name") == "MacBook Pro von Alex", info)
check("Geräteseite: Betriebssystem aus Inventar",
      info.get("os") == "macOS 15", info)

# Jüngster Name über beide Quellen: Inventar gewinnt hier
namen2 = sp._namen(["unknown-10.0.10.44"])
check("jüngster hostname gewinnt (Inventar neuer)",
      namen2.get("unknown-10.0.10.44") == "Inventar-Name", namen2)

# Kein Name, nur unknown-Kennung -> IP, nie die Kennung
namen3 = sp._namen(["unknown-10.0.10.99"])
check("ohne Namen: IP statt unknown-Kennung",
      namen3.get("unknown-10.0.10.99") == "10.0.10.99", namen3)
info3 = sp._geraet_info("unknown-10.0.10.99")
check("Geräteseite ohne Namen: IP statt unknown-Kennung",
      info3.get("name") == "10.0.10.99", info3)

# Asset vorhanden -> Asset-Name schlägt Rückfall
class MitAsset(FakeClient):
    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            return {"hits": {"hits": [{"_source": {
                "ip": "unknown-10.0.10.33",
                "hostname": "Asset-Name"}}]}}
        return super().search(index, body)


sp.init(MitAsset(), None, timezone.utc)
check("Asset-Name hat Vorrang",
      sp._namen(["unknown-10.0.10.33"]).get("unknown-10.0.10.33")
      == "Asset-Name")
check("Geräteseite: Asset-Name hat Vorrang",
      sp._geraet_info("unknown-10.0.10.33").get("name") == "Asset-Name")

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
