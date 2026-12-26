# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - neue Geraete in der Glocke: Schluessel, ohne IP, nur_neu, lauf."""

import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import mitteilungen as M  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


class Fake:
    """Nur was lauf() und neue_assets_melden() anfassen."""

    def __init__(self, assets=None, vorhanden=()):
        self.assets = assets or []
        self.vorhanden = set(vorhanden)
        self.calls = []

    def search(self, index=None, body=None, **kw):
        self.calls.append(("search", index, body))
        if index == "ndr-assets":
            return {"hits": {"hits": [
                {"_id": a.get("asset_key") or a.get("ip") or "x",
                 "_source": a} for a in self.assets]}}
        return {"hits": {"hits": []}, "aggregations": {}}

    def exists(self, index=None, id=None, **kw):
        self.calls.append(("exists", index, id))
        return id in self.vorhanden

    def index(self, **kw):
        self.calls.append(("index", kw))
        return {}

    def update(self, **kw):
        self.calls.append(("update", kw))
        return {"get": {"_source": {"schluessel": kw.get("id"), "anzahl": 1}}}

    def count(self, index=None, body=None):
        return {"count": 0}

    def delete(self, **kw):
        return {}

    def delete_by_query(self, **kw):
        return {"deleted": 0}

    def get(self, **kw):
        raise Exception("NotFound")

    @property
    def indices(self):
        return types.SimpleNamespace(
            exists=lambda index: False,
            create=lambda index, body=None: None)


# --- 1: Asset mit IP -> Schluessel und Link an der IP ------------------
gesehen = []


def merke(schluessel, *a, **k):
    gesehen.append((schluessel, k))
    return ({"schluessel": schluessel}, "neu")


M.melde = merke
M.client = Fake(assets=[{"ip": "192.0.2.40", "hostname": "x"}])
M.neue_assets_melden(stunden=24)
check("Asset mit IP: Schluessel neues_geraet:<ip>",
      gesehen and gesehen[0][0] == "neues_geraet:192.0.2.40"
      and gesehen[0][1].get("ref") == "/assets/192.0.2.40",
      gesehen)

# --- 2: Asset ohne IP -> asset_key statt leerem Schluessel ------------
gesehen.clear()
M.client = Fake(assets=[{"asset_key": "bc:24:11:82:d7:34",
                         "hostname": "postgresql", "ip": None}])
M.neue_assets_melden(stunden=24)
k = gesehen[0] if gesehen else ("", {})
check("Asset ohne IP: Schluessel nennt asset_key",
      k[0] == "neues_geraet:bc:24:11:82:d7:34"
      and k[1].get("ref") == "/assets/bc:24:11:82:d7:34", k)
check("Text sagt: keine IP-Adresse",
      "keine IP-Adresse" in str(k[1].get("text")), k[1].get("text"))

# --- 3: zwei Assets ohne IP -> zwei verschiedene Schluessel -----------
gesehen.clear()
M.client = Fake(assets=[
    {"asset_key": "bc:24:11:00:00:01", "hostname": "a", "ip": None},
    {"asset_key": "bc:24:11:00:00:02", "hostname": "b", "ip": None}])
M.neue_assets_melden(stunden=24)
schluessel = [g[0] for g in gesehen]
check("zwei ohne IP: zwei Schluessel, keiner leer",
      len(set(schluessel)) == 2 and all(not s.endswith(":") for s in schluessel),
      schluessel)

# --- 4: nur_neu ueberspringt, was schon in der Glocke steht -----------
gesehen.clear()
schon = M._id_von("neues_geraet:192.0.2.40")
M.client = Fake(assets=[{"ip": "192.0.2.40", "hostname": "x"}],
                vorhanden={schon})
M.neue_assets_melden(stunden=24)
check("schon gemeldet -> kein zweiter Eintrag", gesehen == [], gesehen)

# --- 5: Sammel mit > BUENDEL_AB, nur_neu haelt auch hier --------------
gesehen.clear()
viele = [{"ip": f"192.0.2.{u}", "hostname": f"n{u}"}
         for u in range(1, M.BUENDEL_AB + 3)]
M.client = Fake(assets=viele)
M.neue_assets_melden(stunden=24)
check("> BUENDEL_AB -> genau eine Sammelmitteilung",
      len(gesehen) == 1 and gesehen[0][0].startswith("neue_geraete_sammel:"),
      gesehen and gesehen[0][0])
finger = M._id_von(gesehen[0][0]) if gesehen else ""
gesehen.clear()
M.client = Fake(assets=viele, vorhanden={finger})
M.neue_assets_melden(stunden=24)
check("Sammel schon da -> keine zweite", gesehen == [], gesehen)

# --- 6: lauf() legt den Index an und meldet ---------------------------
gesehen.clear()
M.client = Fake(assets=[{"ip": "192.0.2.40", "hostname": "x"}])
M.lebenszeichen = types.SimpleNamespace(alle=lambda c: {"map": {}})
res = M.lauf(stunden=24)
check("lauf() meldet ein neues Geraet", res.get("neu") == 1, res)
check("lauf() legt den Index an, wenn er fehlt", res.get("index") is True, res)

print((": OK" if ok else ": FEHLER"))
sys.exit(0 if ok else 1)
