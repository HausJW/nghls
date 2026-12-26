# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Mitteilungen, Inventar, Host-Ereignisse, Lebenszeichen."""

import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import host_events as H  # noqa: E402
import inventory as I  # noqa: E402
import lebenszeichen as LZ  # noqa: E402
import mitteilungen as M  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


class Fake:
    def __init__(self, fn):
        self.fn = fn
        self.calls = []

    def search(self, index=None, body=None, **kw):
        self.calls.append(("search", index, body))
        return self.fn(index, body)

    def update(self, **kw):
        self.calls.append(("update", kw))
        return {"get": {"_source": {"schluessel": kw.get("id"),
                                    "anzahl": 2, "ts": "t"}}}

    def index(self, **kw):
        self.calls.append(("index", kw))
        return {}

    def count(self, index=None, body=None):
        return {"count": 0}

    @property
    def indices(self):
        return types.SimpleNamespace(
            exists=lambda index: True,
            create=lambda index, body=None: None,
            get_mapping=lambda index: {},
            refresh=lambda index=None: None)


# --- 72: atomarer Zaehler ----------------------------------------------
M.client = Fake(lambda i, b: {})
doc, art = M.melde("k", "t", "x")
upd = [k for a, k in M.client.calls if a == "update"]
check("Zaehler atomar per Skript", bool(upd)
      and "anzahl" in upd[0]["body"]["script"]["source"]
      and art == "ergaenzt", (art, upd[:1]))

# --- 73: Sammel-Schluessel nennt die Menge -----------------------------
gesehen = []
M.melde = lambda schluessel, *a, **k: (gesehen.append(schluessel)
                                       or ({"schluessel": schluessel}, "neu"))
M.neue_geraete([{"ip": f"192.0.2.{u}"} for u in (1, 2, 3, 4)])
M.neue_geraete([{"ip": f"192.0.2.{u}"} for u in (5, 6, 7, 8)])
check("gleiche Anzahl, andere Geräte -> andere Mitteilung",
      gesehen[0] != gesehen[1], gesehen)

# --- 74/75: Schweigen aus dem Lebenszeichen ----------------------------
M.lebenszeichen = types.SimpleNamespace(alle=lambda c: {"map": {
    "alt": {"vorhanden": True, "alter_s": 30 * 3600},
    "neu": {"vorhanden": True, "alter_s": 60}}})
gesehen.clear()
M.pruefe_schweigende_agenten(24)
check("nur der stumme Agent meldet sich", gesehen == ["agent_schweigt:alt"],
      gesehen)

# --- 76: kaputtes JSON markiert nicht alles als gelesen ----------------
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

M.als_gelesen = lambda ids: 0
M.zaehle_ungelesen = lambda: 0
app = FastAPI()
M.registriere(app)
c = TestClient(app)
check("kaputtes JSON -> 400",
      c.post("/api/mitteilungen/gelesen", content=b"x").status_code == 400)
check("ids fehlt -> 400",
      c.post("/api/mitteilungen/gelesen", json={}).status_code == 400)
check("ids=alle -> 200",
      c.post("/api/mitteilungen/gelesen", json={"ids": "alle"}).status_code
      == 200)

# --- 77: Zeitfeld-Fallback sofort --------------------------------------
zustand = {"n": 0}


def he(index, body):
    zustand["n"] += 1
    if zustand["n"] == 1:
        raise Exception("field ts unknown")
    return {"hits": {"hits": [{"_source": {
        "@timestamp": "2026-12-04T09:00:00+00:00", "source": "agent",
        "action": "x"}}]}}


H.client = Fake(he)
H.vorhanden = lambda: True
H._zeitfeld = "ts"
H._feld = lambda: H._zeitfeld
d = H.letzte("192.0.2.10")
check("Fallback wird sofort wiederholt", zustand["n"] == 2
      and len(d.get("zeilen") or []) == 1, (zustand, d))

# --- 78: Asset-Namen paginieren ----------------------------------------
namen_zustand = {"n": 0}


def hn(index, body):
    namen_zustand["n"] += 1
    n, versatz = (1000, 0) if namen_zustand["n"] == 1 else (1, 1000)
    return {"hits": {"hits": [
        {"_source": {"ip": f"192.0.2.{versatz + u}",
                     "hostname": f"h{versatz + u}"}} for u in range(n)]}}


H.client = Fake(hn)
m = H._asset_namen_berechnen()
check("Asset-Namen ohne 1000er-Deckel", len(m) == 2002, len(m))

# --- 79/82: Versionen je Geraet, Feld ohne keyword ---------------------
def inv(index, body):
    if "get_mapping" in str(type(index)):
        pass
    return {"aggregations": {"g": {"buckets": [
        {"key": {"aid": "A"}, "v": {"buckets": [
            {"key": "0.9.2"}, {"key": "0.9.3"}]}}],
        "after_key": {"aid": "A"}}}}


I.client = types.SimpleNamespace(
    search=lambda index, body: inv(index, body),
    indices=types.SimpleNamespace(
        get_mapping=lambda index: {"ndr-host": {"mappings": {
            "properties": {"agent_version": {"type": "keyword"}}}}}))
fa = I.fassungen_je_geraet(1)
check("zwei Fassungen erkannt (ohne .keyword-Feld)", fa.get("A") == [
    "0.9.2", "0.9.3"], fa)

# --- 80: Versionsvergleich ---------------------------------------------
check("v0.9.5 == 0.9.5", I.natkey("v0.9.5") == I.natkey("0.9.5"),
      (I.natkey("v0.9.5"), I.natkey("0.9.5")))
check("Beta liegt hinter der Basis",
      I.natkey("0.9.5-beta1") > I.natkey("0.9.5"))

# --- 83/84: Lebenszeichen paginiert und zeitrichtig --------------------
lz = {"n": 0}


def lzfn(index, body):
    lz["n"] += 1
    if lz["n"] == 1:
        return {"hits": {"hits": [
            {"_source": {"asset_id": "A", "ts": "2026-12-01T00:00:00+00:00"},
             "sort": [1000 - u]} for u in range(1000)]}}
    return {"hits": {"hits": [{"_source": {
        "asset_id": "A", "@timestamp": "2026-12-04T09:00:00+00:00"},
        "sort": [0]}]}}


LZ.client = Fake(lzfn)
r = LZ.alle(LZ.client)
check("Lebenszeichen paginiert", lz["n"] == 2, lz)
check("neuestes zaehlt, auch mit @timestamp",
      r["map"]["A"]["alter_s"] is not None
      and r["map"]["A"]["zeit"].startswith("2026-12-04"),
      r["map"].get("A"))

sys.exit(0 if ok else 1)
