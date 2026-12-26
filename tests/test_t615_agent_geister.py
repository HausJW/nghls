# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Geisterkarten auf /agent: alter IP-Schluessel neben neuem MAC-Schluessel."""

import os
import sys
import types
from datetime import timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import inventory  # noqa: E402
import host_events  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


class Indizes:
    def exists(self, index):
        return True


class FakeClient:
    def __init__(self, docs, assets):
        self.docs = sorted(docs, key=lambda d: d.get("erfasst_am") or "",
                           reverse=True)
        self.assets = assets
        self.indices = Indizes()

    def count(self, index, body=None):
        if index == inventory.ASSET_INDEX:
            return {"count": len(self.assets)}
        return {"count": 0}

    def get(self, **kw):
        raise KeyError("nicht da")

    def search(self, index, body):
        if index == inventory.INDEX:
            start = int(body.get("from") or 0)
            size = int(body.get("size") or 1000)
            seite = self.docs[start:start + size]
            return {"hits": {"total": {"value": len(self.docs)},
                             "hits": [{"_source": d} for d in seite]}}
        if index == inventory.ASSET_INDEX:
            start = int(body.get("from") or 0)
            size = int(body.get("size") or 1000)
            seite = self.assets[start:start + size]
            return {"hits": {"hits": [{"_id": a["_id"], "_source": a}
                                      for a in seite]}}
        return {"hits": {"hits": []}}


def doc(asset_id, hostname, ip, erfasst, *, alt="", version="0.9.14"):
    return {"asset_id": asset_id, "asset_id_alt": alt, "hostname": hostname,
            "ip": ip, "erfasst_am": erfasst, "os": "Debian GNU/Linux 13",
            "paket_count": 42, "agent_version": version}


DOCS = [
    # Alt: IP-Schluessel mit MAC als Bruecke
    doc("10.0.20.237", "vaultwarden", "10.0.20.237",
        "2026-12-13T10:00:00+00:00", alt="bc:24:11:4d:80:46",
        version="0.9.13"),
    # Neu: MAC-Schluessel
    doc("bc:24:11:4d:80:46", "vaultwarden", "10.0.20.237",
        "2026-12-16T09:50:00+00:00"),
    doc("10.0.20.238", "influxdb", "10.0.20.238",
        "2026-12-13T11:00:00+00:00", alt="bc:24:11:aa:bb:cc",
        version="0.9.13"),
    doc("bc:24:11:aa:bb:cc", "influxdb", "10.0.20.238",
        "2026-12-16T09:51:00+00:00"),
    # Echter Altbestand: weder Asset noch frischer Kontakt
    doc("10.0.20.99", "altkiste", "10.0.20.99",
        "2026-12-10T10:00:00+00:00", version="0.9.10"),
]

ASSETS = [
    {"_id": "bc:24:11:4d:80:46", "ip": "10.0.20.237",
     "hostname": "vaultwarden", "asset_key": "bc:24:11:4d:80:46"},
    {"_id": "bc:24:11:aa:bb:cc", "ip": "10.0.20.238",
     "hostname": "influxdb", "asset_key": "bc:24:11:aa:bb:cc"},
]

STATUS = [
    {"ip": "bc:24:11:4d:80:46", "hostname": "vaultwarden",
     "events_24h": 12, "alter_s": 34 * 60, "agent_version": "0.9.14"},
    {"ip": "10.0.20.237", "hostname": "vaultwarden",
     "events_24h": 32, "alter_s": 2 * 86400, "agent_version": "0.9.13"},
    {"ip": "bc:24:11:aa:bb:cc", "hostname": "influxdb",
     "events_24h": 4, "alter_s": 20 * 60, "agent_version": "0.9.14"},
    {"ip": "10.0.20.238", "hostname": "influxdb",
     "events_24h": 5, "alter_s": 2 * 86400, "agent_version": "0.9.13"},
    {"ip": "10.0.20.99", "hostname": "altkiste",
     "events_24h": 0, "alter_s": 5 * 86400, "agent_version": "0.9.10"},
]

_orig_status = host_events.hosts_status
host_events.hosts_status = lambda limit=50: {"vorhanden": True,
                                             "zeilen": STATUS,
                                             "hinweis": None}
inventory._SPERRE_CACHE.update({"zeit": 0, "wert": None})
inventory.init(FakeClient(DOCS, ASSETS), timezone.utc)
u = inventory.uebersicht()
zeilen = u["zeilen"]
namen = [z["hostname"] for z in zeilen]

check("drei Hostnamen, keine Doppelkarte", len(zeilen) == 3
      and sorted(namen) == ["altkiste", "influxdb", "vaultwarden"], namen)
check("vaultwarden genau einmal mit neuem Schluessel",
      sum(1 for z in zeilen if z["hostname"] == "vaultwarden") == 1
      and next(z for z in zeilen if z["hostname"] == "vaultwarden")["asset"]
      == "bc:24:11:4d:80:46", [z for z in zeilen if z["hostname"] == "vaultwarden"])
vw = next(z for z in zeilen if z["hostname"] == "vaultwarden")
check("vaultwarden: Kontakt aus dem neuen Eintrag",
      vw["alter_s"] == 34 * 60 and vw["events_24h"] == 12
      and vw["agent_version"] == "0.9.14", vw)
check("kein Eintrag mit alter IP als Schluessel",
      all(z["asset"] != "10.0.20.237" for z in zeilen),
      [z["asset"] for z in zeilen])
inf = next(z for z in zeilen if z["hostname"] == "influxdb")
check("influxdb: einmal, neuer MAC-Schluessel, frischer Kontakt",
      inf["asset"] == "bc:24:11:aa:bb:cc" and inf["alter_s"] == 20 * 60, inf)
alt = next(z for z in zeilen if z["hostname"] == "altkiste")
check("Altbestand ohne Asset/Kontakt ist als veraltet markiert",
      alt.get("veraltet") is True, alt)
check("veraltet zaehlt nicht als Geraet mit Agent",
      u["mit"] == 2 and u["mit_inventar"] == 2
      and all(not z.get("veraltet") for z in zeilen
              if z["hostname"] != "altkiste"), (u["mit"], u["mit_inventar"]))

# Bruecke asset_id_alt / ip auch ohne gemeinsamen Hostnamen
DOCS2 = [
    doc("10.0.20.50", "", "10.0.20.50", "2026-12-13T10:00:00+00:00",
        alt="aa:bb:cc:dd:ee:ff", version="0.9.13"),
    doc("aa:bb:cc:dd:ee:ff", "neuername", "10.0.20.50",
        "2026-12-16T10:00:00+00:00"),
]
STATUS2 = [
    {"ip": "aa:bb:cc:dd:ee:ff", "hostname": "neuername",
     "events_24h": 3, "alter_s": 60, "agent_version": "0.9.14"},
    {"ip": "10.0.20.50", "hostname": "", "events_24h": 1,
     "alter_s": 3 * 86400, "agent_version": "0.9.13"},
]
host_events.hosts_status = lambda limit=50: {"vorhanden": True,
                                             "zeilen": STATUS2,
                                             "hinweis": None}
inventory._SPERRE_CACHE.update({"zeit": 0, "wert": None})
inventory.init(FakeClient(DOCS2, [
    {"_id": "aa:bb:cc:dd:ee:ff", "ip": "10.0.20.50",
     "hostname": "neuername"}]), timezone.utc)
u2 = inventory.uebersicht()
check("Bruecke ueber asset_id_alt/ip fuehrt zusammen",
      len(u2["zeilen"]) == 1 and u2["zeilen"][0]["asset"]
      == "aa:bb:cc:dd:ee:ff" and u2["zeilen"][0]["alter_s"] == 60,
      u2["zeilen"])

host_events.hosts_status = _orig_status

# Vorlage zeigt die Marke
sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

req = types.SimpleNamespace(
    query_params={}, cookies={},
    url=types.SimpleNamespace(path="/agent", query="",
                              include_query_params=lambda **kw:
                              types.SimpleNamespace(path="/agent", query="")),
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None))
html = _anwendung.env.get_template("agent.html").render(
    request=req, aufnahme={"vorhanden": False, "hinweis": ""}, hosts=[],
    uebersicht={"zeilen": [{**alt, "kontakt": "vor 5 Tagen",
                            "kontakt_hinweis": "", "auftrag":
                            {"offen": False, "text": ""}}],
                "mit": 0, "mit_inventar": 0, "mit_asset": 0, "ohne": 0,
                "gesamt": 1},
    agent_herz={}, token={}, geraetetoken={}, rotiert=False, test=0,
    fehler="", auftrag="", versionen={"grund": "keine", "rows": []},
    ingest_url="", oeffentlich="", einmal_code="", schritt="",
    freigegeben=None)
check("Vorlage zeigt Marke veraltet", "veraltet" in html, "")

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
