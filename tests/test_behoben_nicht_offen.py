# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""behoben zaehlt nicht als offen.

`behoben` steht bewusst nicht in LIST_CLOSED, damit der Erfolgsfall in der
Fundliste sichtbar bleibt. Zaehlungen ("Was ist verwundbar", Risikokonto,
Berichte) duerfen solche Funde aber nicht als offen fuehren. Der Test baut
die Suchanfragen gegen einen Fake-Client, der `must_not: status` auswertet:
fehlt `behoben` dort, kommen die erledigten Dokumente als offen zurueck.
"""
import copy
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.abspath(os.path.join(HIER, "..", "ui")))

import risk  # noqa: E402
import schwachstellen  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


DOCS = [
    # Erledigt: behoben (Inventar hat die Fix-Version), gepatcht, entfernt
    {"asset_id": "192.0.2.19", "cve": "CVE-2026-0001", "status": "behoben",
     "ist_cve": True, "kev": True, "paket": "sudo", "punkte": 9},
    {"asset_id": "192.0.2.19", "cve": "CVE-2026-0002", "status": "behoben",
     "ist_cve": True, "kev": False, "paket": "sudo", "punkte": 5},
    {"asset_id": "192.0.2.19", "cve": "CVE-2026-0003", "status": "gepatcht",
     "ist_cve": True, "kev": False, "paket": "curl", "punkte": 5},
    {"asset_id": "192.0.2.19", "cve": "CVE-2026-0004", "status": "entfernt",
     "ist_cve": True, "kev": False, "paket": "alt", "punkte": 5},
    # Offen: ein echter Fund
    {"asset_id": "192.0.2.30", "cve": "CVE-2026-1001", "status": "offen",
     "ist_cve": True, "kev": True, "paket": "nginx", "punkte": 8},
]


def _statuslisten(wert, treffer):
    """Alle terms-status-Listen im Abfragebaum einsammeln."""
    if isinstance(wert, dict):
        for k, v in wert.items():
            if k == "terms" and isinstance(v, dict) and "status" in v:
                treffer.append(list(v["status"]))
            _statuslisten(v, treffer)
    elif isinstance(wert, list):
        for v in wert:
            _statuslisten(v, treffer)


class Fake:
    """Beantwortet die zwei Abfrageformen, die hier vorkommen."""

    def __init__(self, docs):
        self.docs = docs

    def _offen(self, body):
        listen = []
        _statuslisten(body.get("query", {}), listen)
        gesperrt = {s for l in listen for s in l}
        q = body.get("query", {})
        aid = None
        if isinstance(q.get("bool", {}).get("filter"), list):
            for f in q["bool"]["filter"]:
                if isinstance(f, dict) and "term" in f and "asset_id" in f["term"]:
                    aid = f["term"]["asset_id"]
        nur_cve = "prefix" in q
        treffer = []
        for d in self.docs:
            if aid and d["asset_id"] != aid:
                continue
            if nur_cve and not str(d.get("cve", "")).startswith("CVE-"):
                continue
            if d.get("status") in gesperrt:
                continue
            treffer.append(d)
        return treffer

    def search(self, index=None, body=None):
        body = body or {}
        aggs = body.get("aggs") or {}
        if "assets" in aggs and "composite" in aggs["assets"]:
            # composite: die Statusliste steht im Filter der Unzerlegung "offen"
            listen = []
            _statuslisten(aggs["assets"].get("aggs", {}).get("offen", {}), listen)
            gesperrt = {s for l in listen for s in l}
            alle, offen = {}, {}
            for d in self.docs:
                if not str(d.get("cve", "")).startswith("CVE-"):
                    continue
                aid = d["asset_id"]
                alle[aid] = alle.get(aid, 0) + 1
                if d.get("status") not in gesperrt:
                    offen[aid] = offen.get(aid, 0) + 1
            buckets = [{"key": {"aid": a}, "doc_count": n,
                        "offen": {"doc_count": offen.get(a, 0),
                                  "kev": {"doc_count": 0, "namen": {"buckets": []}}}}
                       for a, n in alle.items()]
            return {"aggregations": {"assets": {"buckets": buckets}}}
        treffer = self._offen(body)
        size = body.get("size", 10)
        return {"hits": {"total": {"value": len(treffer)},
                         "hits": [{"_source": d} for d in treffer[:size]]}}


def _frisch():
    c = Fake(copy.deepcopy(DOCS))
    schwachstellen.init(c)
    risk.client = c
    return c


c = _frisch()
top = schwachstellen.top("192.0.2.19")
check("Was ist verwundbar: nur erledigte Funde -> leer", top["gesamt"] == 0, top)

top30 = schwachstellen.top("192.0.2.30")
check("Was ist verwundbar: ein offener Fund bleibt", top30["gesamt"] == 1, top30)

c = _frisch()
bef = risk.lade_befunde()
check("Risikokonto: erledigte CVEs zaehlen nicht", bef.get("192.0.2.19", {}).get("anzahl") == 0,
      bef.get("192.0.2.19"))
check("Risikokonto: offener CVE zaehlt",
      bef.get("192.0.2.30", {}).get("anzahl") == 1, bef.get("192.0.2.30"))
check("Risikokonto: erledigtes KEV zaehlt nicht",
      not bef.get("192.0.2.19", {}).get("kev"),
      bef.get("192.0.2.19", {}).get("kev"))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{str(info)[:120]}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
