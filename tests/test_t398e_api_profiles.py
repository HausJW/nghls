# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Timeline, Trend, Profile-API, Overview und Profilbau."""

import os
import sys
import types
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

os.environ.setdefault("NGHLS_SCHEDULER", "0")
os.chdir(UI)
# Vor main importieren: main zieht spaeter /app in den Pfad, und dann
# kaeme die Kopie aus dem Image statt aus dem Repo.
import overview  # noqa: E402
import profiles  # noqa: E402
import main  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


class Fake:
    def __init__(self, fn):
        self.fn = fn
        self.bodies = []
        self.deleted = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append((index, body))
        return self.fn(index, body)

    def index(self, **kw):
        return {}

    def delete(self, **kw):
        self.deleted.append(kw)
        return {}

    def count(self, index=None, body=None):
        return {"count": 0}

    @property
    def indices(self):
        return types.SimpleNamespace(
            exists=lambda index: True,
            create=lambda index, body=None: None,
            refresh=lambda index=None: None)


def leer(index, body):
    return {"hits": {"total": {"value": 0}, "hits": []},
            "aggregations": {}}


# --- 43/44/45: Timeline ------------------------------------------------
def buckets(index, body):
    return {"hits": {"total": {"value": 0}},
            "aggregations": {"h": {"buckets": [
                {"key_as_string": "2026-12-04T00:00:00", "doc_count": 1}
                for _ in range(24)]}}}


fake = Fake(buckets)
main.client = fake
main.TZ = timezone.utc
main.TZ_NAME = "UTC"
t = main.timeline("ndr-flow", 24)
body = fake.bodies[-1][1]
q = body["query"]["range"]
feld = next(iter(q))
gte = datetime.fromisoformat(q[feld]["gte"])
lt = datetime.fromisoformat(q[feld]["lt"])
check("IPFIX-Timeline nutzt ingested_at", feld == "ingested_at", feld)
check("24 Stundenfenster, genau 24 Buckets",
      (lt - gte) == timedelta(hours=24) and len(t) == 24,
      (lt - gte, len(t)))
main.client = Fake(buckets)
antwort = main.api_timeline(999)
check("Stunden werden begrenzt", antwort["hours"] == 168,
      antwort.get("hours"))

# --- 46: Trend paginiert ------------------------------------------------
def trend(index, body):
    if index == "ndr-findings":
        return {"aggregations": {"h": {"buckets": []}}}
    if index == "ndr-alerts":
        n = 1000 if len([1 for i, _ in trendfake.bodies
                        if i == "ndr-alerts"]) == 1 else 1
        return {"hits": {"hits": [
            {"_source": {"@timestamp": "2026-12-04T00:00:00+00:00",
                         "asset_ip": "A", "domain": f"d{u}",
                         "evidence": {}},
             "sort": [u, "A", f"d{u}"]} for u in range(n)]}}
    return leer(index, body)


trendfake = Fake(trend)
main.client = trendfake
main.TZ = timezone.utc
main._trend(24)
check("Trend liest alle Alarm-Seiten",
      len([1 for i, b in trendfake.bodies if i == "ndr-alerts"]) == 2
      and any(b and "search_after" in b for i, b in trendfake.bodies
              if i == "ndr-alerts"))

# --- 47/63: Profile-API erreichbar -------------------------------------
pfade = {getattr(r, "path", "") for r in main.app.routes}
check("Profile-API registriert",
      "/api/profiles" in pfade and "/api/risk" in pfade)

# --- 49/52: Overview ---------------------------------------------------
o = Fake(lambda index, body: {"aggregations": {"assets": {
    "buckets": [], "after_key": None}},
    "hits": {"total": {"value": 0}, "hits": []}})
overview.client = o
overview.risiko()
check("Risikoaggregation ohne .keyword",
      all("asset_id.keyword" not in str(b) for _, b in o.bodies)
      and any("composite" in str(b) for _, b in o.bodies),
      (len(o.bodies), str(o.bodies[:1])[:120]))

overview._count = lambda index, body: 0
overview.inventory = types.SimpleNamespace(
    uebersicht=lambda: {"mit": 0, "ohne": 0, "gesamt": 0})
overview.schwere = lambda: {"critical": 0, "high": 0, "medium": 0,
                            "low": 0, "offen": 0}
k = overview.kennzahlen({"assets": 0}, {"assets": 0, "bestand": {}}, 0)
check("gemessene Null bleibt 0", k.get("events") == 0,
      (k.get("events"), type(k.get("events")).__name__))

# --- 58/62: Profilbau --------------------------------------------------
flows = [{"dst_ip": "8.8.8.8", "dst_port": 443, "src_port": 51000 + i,
          "bytes": 100, "ingested_at": "2026-12-03T10:00:00+00:00"}
         for i in range(3)]
p = profiles.baue_profil("192.0.2.10", flows, {}, 7)
check("ports_in enthaelt Quellports",
      bool(p["services"]["dst_ports_in"]), p["services"])


def ns(index, body):
    return {"aggregations": {
        "d": {"buckets": [{"key": "a.example"}, {"key": "b.example"}]},
        "u": {"value": 5000}}}


profiles.client = Fake(ns)
p2 = profiles.ergaenze_namespace({"window_days": 7}, "192.0.2.10")
check("unique ist die Kardinalitaet",
      p2["namespace"]["unique"] == 5000
      and p2["namespace"]["truncated"] is True, p2["namespace"])

# --- 60/61: Teilabruf und veraltete Profile ----------------------------
profiles._flows = lambda tage, min_flows=1: ({}, False)
profiles._rollen = lambda: {}
res = profiles.neu_berechnen(fenster_tage=7, min_flows=1)
check("Teilabruf schreibt keine Profile",
      res.get("unvollstaendig") is True and res.get("profiles_written") == 0,
      res)

profiles._flows = lambda tage, min_flows=1: (
    {"192.0.2.10": flows}, True)
profiles._rollen = lambda: {"192.0.2.10": {"role": "server"}}


def prof_fake(index, body):
    if index == profiles.PROFILE_INDEX:
        if "match_all" in str(body):
            return {"hits": {"hits": [
                {"_id": "192.0.2.10", "_source": {}},
                {"_id": "alt", "_source": {}}]}}
    return {"hits": {"hits": []}, "aggregations": {"d": {"buckets": []},
                                                   "u": {"value": 0}}}


pf = Fake(prof_fake)
profiles.client = pf
res = profiles.neu_berechnen(fenster_tage=7, min_flows=1)
check("veraltetes Profil wird entfernt",
      any(d.get("id") == "alt" for d in pf.deleted), pf.deleted)

# --- 64: Liste ohne Deckel ---------------------------------------------
def liste_fake(index, body):
    n = 1000 if len([1 for i, _ in lf.bodies
                    if i == profiles.PROFILE_INDEX]) == 1 else 1
    return {"hits": {"hits": [{"_source": {"asset_id": f"A{u}"}}
                              for u in range(n)]}}


lf = Fake(liste_fake)
profiles.client = lf
check("Profilliste paginiert", len(profiles.liste()) == 1001)

sys.exit(0 if ok else 1)
