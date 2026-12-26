# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Referenz: festes Fenster, Lücke an der Sichtung, Versionen, Pagination.


Ohne Datenbank: Suchkörper werden mitgeschnitten, ein Attrappen-Client
liefert Zähler und Aggregationen.
"""
import os
import sys
import types
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import baseline as B  # noqa: E402
import referenz as R  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:100]}]" if info else ""))


class Capture:
    def __init__(self):
        self.bodies = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append((index, body))
        if body and "aggs" in body and "mn" in body["aggs"]:
            return {"aggregations": {
                "mn": {"value_as_string": "2026-11-01T00:00:00+00:00"},
                "mx": {"value_as_string": "2026-11-08T00:00:00+00:00"},
                "cnt": {"value": 0}}}
        if index == B.DNS_INDEX:
            return {"hits": {"total": {"value": 0}},
                    "aggregations": {"doms": {"buckets": []},
                                     "card": {"value": 0},
                                     "blocked": {"doc_count": 0}}}
        if index == B.FLOW_INDEX:
            return {"hits": {"total": {"value": 0}},
                    "aggregations": {"b": {"value": 0},
                                     "peers": {"buckets": []}}}
        return {"hits": {"total": {"value": 0}, "hits": []}}


von = "2026-11-01T00:00:00+00:00"
bis = "2026-11-08T00:00:00+00:00"
cap = Capture()
B.client = cap
B.TZ = timezone.utc
B.compute_asset({"ip": "192.0.2.10", "hostname": "h", "role": "server"},
                {"hours": 168}, von=von, bis=bis)
kla = str([b for i, b in cap.bodies if i in (B.DNS_INDEX, B.FLOW_INDEX)])
check("DNS/Flow fragen den festen Zeitraum",
      von in kla and bis in kla and "'range'" in kla, kla[:200])
mess = str([b for i, b in cap.bodies
            if b and "aggs" in b and "mn" in b["aggs"]])
check("Fenster wird auch im Messlauf begrenzt", von in mess and bis in mess)

# --- referenz_rechnen gibt das Fenster weiter ---------------------------
_orig_ca = B.compute_asset
gesehen = {}


def fake_ca(asset, limits, **kw):
    gesehen.update(kw)
    return {"asset_ip": asset.get("ip"), "referenz_von": kw.get("von"),
            "referenz_bis": kw.get("bis")}


B.compute_asset = fake_ca
R.erste_vollstaendige_woche = lambda ip, hostname=None: (von, bis)
doc = R.referenz_rechnen({"ip": "192.0.2.10", "hostname": "h"})
B.compute_asset = _orig_ca
check("Referenz rechnet im historischen Fenster",
      doc and gesehen.get("von") == von and gesehen.get("bis") == bis,
      gesehen)

# --- Lücke an der letzten Sichtung --------------------------------------
jetzt = datetime.now(timezone.utc)
alt = {"identitaet": "aa:bb", "referenz_version": 1,
       "computed_at": (jetzt - timedelta(days=45)).isoformat(),
       "referenz_von": "2026-10-01T00:00:00+00:00",
       "referenz_bis": "2026-10-08T00:00:00+00:00"}


class FakeIndex:
    def __init__(self, alt_doc):
        self.alt = alt_doc
        self.geschrieben = []
        self.indices = types.SimpleNamespace(exists=lambda index: True)

    def get(self, index=None, id=None):
        if self.alt and id == self.alt.get("identitaet"):
            return {"_source": self.alt}
        raise Exception("nicht gefunden")

    def index(self, index=None, id=None, body=None, refresh=False):
        self.geschrieben.append((id, body))
        return {}


R.referenz_rechnen = lambda asset: {
    "asset_ip": asset.get("ip"),
    "referenz_von": "2026-12-01T00:00:00+00:00",
    "referenz_bis": "2026-12-08T00:00:00+00:00"}

fi = FakeIndex(alt)
R.client = fi
frisch = {"ip": "192.0.2.10", "mac": "aa:bb", "macs": ["aa:bb"],
          "last_seen": jetzt.isoformat()}
res, status = R.referenz_setzen(frisch)
check("aktives Gerät behält die Referenz", status == "vorhanden", status)
check("keine Version bei aktiver Sichtung", not fi.geschrieben)

fi = FakeIndex(alt)
R.client = fi
weg = {"ip": "192.0.2.10", "mac": "aa:bb", "macs": ["aa:bb"],
       "last_seen": (jetzt - timedelta(days=45)).isoformat()}
res, status = R.referenz_setzen(weg)
ids = [i for i, b in fi.geschrieben]
check("lange weg -> neue Version", status == "gesetzt"
      and res.get("referenz_version") == 2, (status, res))
check("alte Fassung bleibt archiviert",
      "aa:bb:v1" in ids and "aa:bb:v2" in ids and "aa:bb" in ids, ids)


class FakeUebersicht:
    def __init__(self):
        self.bodies = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append(body)
        if len(self.bodies) == 1:
            return {"hits": {"hits": [
                {"_source": {"referenz_von": "2026-11-01"},
                 "sort": [i, f"id{i}"]} for i in range(500)]}}
        return {"hits": {"hits": [
            {"_source": {"referenz_von": "2026-10-01"},
             "sort": [0, "letzte"]}]}}


fu = FakeUebersicht()
R.client = fu
liste = R.referenz_uebersicht()
check("Übersicht paginiert", len(fu.bodies) == 2 and len(liste) == 501,
      (len(fu.bodies), len(liste)))
check("zweite Seite nutzt search_after",
      "search_after" in fu.bodies[1]
      and fu.bodies[1]["search_after"] == [499, "id499"])
check("archivierte Fassungen sind ausgeschlossen",
      "archiviert" in str(fu.bodies[0].get("query")))

sys.exit(0 if ok else 1)
