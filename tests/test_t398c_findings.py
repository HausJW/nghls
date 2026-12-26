# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Findings: Zeitzone, New-Domain-Fenster, Portstatus, Quelle/Ziel,

Laufstatus, Testmodus ohne Seiteneffekt, sequence abgelehnt."""
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import findings as F  # noqa: E402
import rules as R  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


class Fake:
    def __init__(self, antworten):
        self.antworten = antworten
        self.bodies = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append((index, body))
        if callable(self.antworten):
            return self.antworten(index, body)
        return self.antworten

    def index(self, **kw):
        return {}


# --- 1/10: syslog distinct mit naiver Zeit ------------------------------
regel = {"id": "t398c_sys", "type": "distinct", "source": "syslog",
         "window": "10m", "count_min": 2, "group_by": ["ap_name"],
         "when": {"field": "client_mac"}}
ereignisse = [
    {"@timestamp": "2026-12-03T10:00:00", "ap_name": "AP",
     "client_mac": "aa:01"},
    {"@timestamp": "2026-12-03T10:00:05", "ap_name": "AP",
     "client_mac": "aa:02"},
]
t = F._regel_syslog_distinct(regel, ereignisse, {})
check("naive Zeitstempel zaehlen (timezone.utc)", len(t) == 1, t)

# --- 2/3: New-Domain-Fenster und keine 2000er-Grenze -------------------
F._datenlage_tage = lambda: 30
F.client = Fake({"aggregations": {"p": {"buckets": [], "after_key": None}}})
viele = [{"@timestamp": "2026-12-03T10:00:00+00:00",
          "client_ip": f"192.0.2.{i % 250}", "domain": f"d{i}.example"}
         for i in range(2100)]
t = F._regel_neue_domain({"id": "new_domain"}, viele, {},
                         seit="2026-12-03T09:00:00+00:00")
check("alle Kandidaten, nicht nur 2000", len(t) == 2100, len(t))


def bekannt(index, body):
    return {"aggregations": {"p": {"buckets": [
        {"key": {"ip": "192.0.2.1", "d": "known.example"}}],
        "after_key": None}}}


F.client = Fake(bekannt)
t = F._regel_neue_domain({"id": "new_domain"}, [
    {"@timestamp": "2026-12-03T10:00:00+00:00",
     "client_ip": "192.0.2.1", "domain": "known.example"},
    {"@timestamp": "2026-12-03T10:00:00+00:00",
     "client_ip": "192.0.2.1", "domain": "neu.example"},
], {}, seit="2026-12-03T09:00:00+00:00")
check("bekannte Domain im 7-Tage-Fenster faellt raus",
      [x["indicator"] for x in t] == ["neu.example"], t)

# --- 4: Portstatus offen -------------------------------------------------
F.client = Fake({"hits": {"hits": [{"_source": {
    "asset_id": "A", "port": 22, "produkt": "x", "stand": ""}}]}})
F._regel_neuer_port({"id": "neuer_offener_port"}, schreiben=False)
body = str(F.client.bodies[-1][1])
check("Portstatus akzeptiert offen", "offen" in body and "open" in body,
      body[:160])

# --- 5/6: Block am Quellgeraet ------------------------------------------
aufrufe = {"n": 0}


def block(index, body):
    aufrufe["n"] += 1
    if aufrufe["n"] == 1:
        return {"aggregations": {"src": {"buckets": []}}}
    return {"aggregations": {"src": {"buckets": [
        {"key": "10.0.0.1", "dst": {"buckets": [
            {"key": "192.0.2.9",
             "p": {"buckets": [{"key": 443, "doc_count": 3}]}}]}}]}}}


F.client = Fake(block)
t = F._regel_block_neues_ziel({"id": "block_neues_ziel",
                               "when": {}},
                              "2026-12-03T09:00:00+00:00",
                              "2026-12-03T10:00:00+00:00")
check("Befund am Quellgeraet", t and t[0]["asset_id"] == "10.0.0.1", t)
check("Ziel und Port als Indikator",
      t and t[0]["indicator"] == "192.0.2.9:443", t)
koerper = str(F.client.bodies[-1][1])
check("Felder ohne .keyword",
      "source_kind.keyword" not in koerper
      and "dst_ip.keyword" not in koerper, koerper[:160])

# --- 7: Laufstatus bleibt ein Objekt ------------------------------------
F._LETZTER_LAUF.update({"ts": None, "unterdrueckt": 0, "pro_regel": {},
                        "befunde": 0})
F._letzten_lauf_mergen({"r1": {"status": "aktiv", "treffer": 2}},
                       {"r1": 1}, befunde=2)
e = F._LETZTER_LAUF["pro_regel"]["r1"]
check("pro_regel bleibt Statusobjekt",
      isinstance(e, dict) and e.get("status") == "aktiv"
      and e.get("unterdrueckt") == 1, e)
check("Summe der Unterdrueckungen", F._LETZTER_LAUF["unterdrueckt"] == 1)

# --- 8: Schreiben meldet Erfolg -----------------------------------------
class Kaputt:
    def index(self, **kw):
        raise Exception("nein")


F.client = Kaputt()
check("Schreibfehler wird gemeldet",
      F._schreibe_doc("x", {"a": 1}) is False)
F.client = Fake({})
check("Schreiberfolg wird gemeldet", F._schreibe_doc("x", {"a": 1}) is True)

# --- 9: Testmodus setzt keine Sperre ------------------------------------
gesetzt = []
F._sperre_setzen = lambda key, rid, min: gesetzt.append(key)
F._gesperrt = lambda key: False
regel_sperre = {"suppress": {"key": "{asset_id}", "minutes": 5}}
treffer = [{"asset_id": "A", "daten": {}}]
raus = F._gegen_sperre(regel_sperre, treffer, "r", schreiben=False)
check("Testmodus ohne Sperrzustand", not gesetzt and len(raus) == 1,
      gesetzt)
F._gegen_sperre(regel_sperre, treffer, "r", schreiben=True)
check("Echtlauf setzt die Sperre", len(gesetzt) == 1, gesetzt)

# --- 11: sequence wird abgelehnt ----------------------------------------
pr = R._pruefe({"id": "x", "type": "sequence", "weight": 5,
                "title": "t", "familie": "netz", "source": "host"},
               "x.yaml")
check("sequence gilt als unbekannter Typ",
      any("unbekannter Typ 'sequence'" in p for p in pr), pr)

sys.exit(0 if ok else 1)
