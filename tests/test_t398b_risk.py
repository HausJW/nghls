# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Risiko: alle Assets, Nullstand, neuester Stand, Pagination.


Ohne Datenbank: Ladefunktionen werden ersetzt, der Suchclient beantwortet
Seiten und Aggregationen.
"""
import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import risk  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:100]}]" if info else ""))


class FakeClient:
    def __init__(self):
        self.aufrufe = []
        self.geschrieben = []
        self.indices = types.SimpleNamespace(
            exists=lambda index: True,
            create=lambda index, body=None: None,
            refresh=lambda index=None: None)

    def search(self, index=None, body=None, **kw):
        self.aufrufe.append((index, body))
        if index == risk.FINDING_INDEX:
            n = 1000 if len([1 for i, _ in self.aufrufe
                            if i == risk.FINDING_INDEX]) == 1 else 1
            return {"hits": {"hits": [
                {"_source": {"asset_id": "A", "ts": f"2026-12-0{1 + u % 3}",
                             "weight": 5, "rule_id": "r"},
                 "sort": [u, f"f{u}"]} for u in range(n)]}}
        if index == risk.ASSET_INDEX:
            erste = len([1 for i, _ in self.aufrufe
                         if i == risk.ASSET_INDEX]) == 1
            n, versatz = (1000, 0) if erste else (1, 1000)
            return {"hits": {"hits": [
                {"_source": {"asset_id": f"A{versatz + u}"}}
                for u in range(n)]}}
        if index == risk.SCHWACHSTELLEN_INDEX:
            erste = len([1 for i, b in self.aufrufe
                         if i == risk.SCHWACHSTELLEN_INDEX]) == 1
            n, versatz = (500, 0) if erste else (1, 500)
            return {"aggregations": {"assets": {
                "buckets": [
                    {"key": {"aid": f"S{versatz + u}"}, "doc_count": 1,
                     "offen": {"doc_count": 1,
                               "kev": {"namen": {"buckets": []}}}}
                    for u in range(n)],
                "after_key": {"aid": f"S{versatz + n - 1}"}}}}
        if index == risk.RISK_INDEX and body and "aggs" in body \
                and "a" in body["aggs"]:
            return {"aggregations": {"a": {
                "buckets": [
                    {"neu": {"hits": {"hits": [{"_source": {
                        "asset_id": "alt", "points": 90,
                        "level": "ruhig"}}]}}},
                    {"neu": {"hits": {"hits": [{"_source": {
                        "asset_id": "neu", "points": 60,
                        "level": "hoch"}}]}}},
                ], "after_key": {"aid": "neu"}}}}
        if index == risk.RISK_INDEX:
            erste = len([1 for i, b in self.aufrufe if i == risk.RISK_INDEX
                         and b and "query" in b]) == 1
            n = 1000 if erste else 1
            return {"hits": {"hits": [
                {"_source": {"ts": f"2026-12-01T00:{u:02d}:00+00:00",
                             "points": 1, "level": "ruhig"},
                 "sort": [u, "ruhig"]} for u in range(n)]}}
        return {"hits": {"hits": []}}

    def index(self, index=None, id=None, body=None, refresh=False):
        self.geschrieben.append((index, id, body))
        return {}


fake = FakeClient()
risk.client = fake
_orig = {n: getattr(risk, n) for n in
         ("lade_findings", "lade_exposition", "lade_befunde")}

# --- 16/17: alle Assets materialisieren, Nullstand schreiben ------------
risk.lade_findings = lambda asset_id=None, index=None: [
    {"asset_id": "A", "rule_id": "r", "ts": "2026-12-03T00:00:00+00:00",
     "weight": 5, "text": "x"}]
risk.lade_exposition = lambda: {
    "A": {"asset_id": "A", "role": "server"},
    "B": {"asset_id": "B", "role": "server", "exposition": [{
        "quelle": "cloudflare",
        "oeffentlich": [{"erreichbar": True, "hostname": "x"}]}]},
    "C": {"asset_id": "C", "role": "client"},
}
risk.lade_befunde = lambda index=None: {"D": {"anzahl": 5, "kev": [],
                                              "gesamt": 5}}
res = risk.materialisiere({})
ids = {b.get("asset_id") for i, _, b in fake.geschrieben
       if i == risk.RISK_INDEX}
punkte = {b.get("asset_id"): b.get("points") for i, _, b in fake.geschrieben
          if i == risk.RISK_INDEX}
check("alle Assets materialisiert", ids == {"A", "B", "C", "D"}, ids)
check("Nullstand fuer Asset ohne Befund", punkte.get("C") == 0.0, punkte)
check("Exposition zaehlt ohne Finding", punkte.get("B", 0) > 0, punkte)
check("CVE zaehlt ohne Finding", punkte.get("D", 0) > 0, punkte)

# --- 18: Findings paginieren -------------------------------------------
for _n, _f in _orig.items():
    setattr(risk, _n, _f)
alle = risk.lade_findings()
check("Findings paginiert", len(alle) == 1001, len(alle))
check("zweite Seite nutzt search_after",
      any(b and "search_after" in b for i, b in fake.aufrufe
          if i == risk.FINDING_INDEX))

# --- 19: Assets und Befunde paginieren ---------------------------------
assets = risk.lade_exposition()
check("Assets paginiert", len(assets) == 1001, len(assets))
befunde = risk.lade_befunde()
check("Befunde paginiert", len(befunde) == 501, len(befunde))
check("Befunde nutzen composite after",
      any(b and "after" in str(b.get("aggs")) for i, b in fake.aufrufe
          if i == risk.SCHWACHSTELLEN_INDEX))

# --- 20: neuester Stand statt hoechster alter Wert ---------------------
ueber = risk.ueber_schwelle()
check("nur der neueste Stand zaehlt",
      [u["asset_id"] for u in ueber] == ["neu"], ueber)

# --- 21: Verlauf paginiert ---------------------------------------------
verlauf = risk.verlauf("A", tage=7)
check("Verlauf paginiert", len(verlauf) == 1001, len(verlauf))

sys.exit(0 if ok else 1)
