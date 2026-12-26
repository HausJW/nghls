# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Burst schaltet den Sammel still, beide Zahlen im selben Fenster.


Läuft ohne OpenSearch: `findings.client` wird durch einen Speicher ersetzt.
Im Container: `docker cp tests/test_t95a_sammel_burst.py ndr-ui:/tmp/` und
`docker exec ndr-ui python /tmp/test_t95a_sammel_burst.py`.
"""
import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

# Die Nachbarmodule ziehen fastapi/opensearch nach; hier brauchen wir sie nicht.
for _name in ("lifecycle", "profiles", "rules"):
    try:
        __import__(_name)
    except Exception:
        sys.modules[_name] = types.ModuleType(_name)
try:
    import opensearchpy  # noqa: F401
except Exception:
    _m = types.ModuleType("opensearchpy")
    _m.OpenSearch = object
    sys.modules["opensearchpy"] = _m

import findings  # noqa: E402

IP = "192.0.2.193"
NAMEN = {IP: "iPhone Neu"}


class Speicher:
    """Minimaler Ersatz für den OpenSearch-Client - nur was der Deckel nutzt."""

    def __init__(self):
        self.docs = {}

    def exists(self, index, id):
        return id in self.docs

    def index(self, index, id, body, refresh=False):
        self.docs[id] = body

    def get(self, index, id):
        if id not in self.docs:
            raise Exception("NotFoundError(404, 'document_missing_exception')")
        return {"_source": self.docs[id]}

    def delete(self, index, id, refresh=False):
        if id not in self.docs:
            raise Exception("NotFoundError(404, 'document_missing_exception')")
        del self.docs[id]

    def count(self, index, body):
        filter_ = body["query"]["bool"]["filter"]
        return {"count": sum(1 for d in self.docs.values()
                             if all(_passt(d, f) for f in filter_))}

    def nach_rule(self, rule_id):
        return [d for d in self.docs.values() if d.get("rule_id") == rule_id]


def _passt(doc, f):
    if "term" in f:
        (feld, wert), = f["term"].items()
        return doc.get(feld) == wert
    if "range" in f:
        (feld, regeln), = f["range"].items()
        wert = str(doc.get(feld) or "")
        for op, grenze in regeln.items():
            if op == "gte" and not wert >= str(grenze):
                return False
            if op == "lt" and not wert < str(grenze):
                return False
        return True
    return True


def treffer(domains, ip=IP):
    return [{"asset_id": ip, "indicator": d, "n": 1, "ereignisse": [],
             "daten": {"asset_id": ip, "domain": d}} for d in domains]


def schreibe_erlaubt(speicher, erlaubt):
    """Was der Aufrufer nach _deckel_neue_domain tut: die Einzelbefunde schreiben."""
    for t in erlaubt:
        fid = findings.finding_id("new_domain", t["asset_id"], t["indicator"])
        speicher.index("ndr-findings", fid, {
            "finding_id": fid, "rule_id": "new_domain",
            "asset_id": t["asset_id"],
            "ts": findings._jetzt().isoformat(),
            "indicator": t["indicator"], "evidence": {}, "status": "open"})


def lauf(speicher, domains):
    findings.client = speicher
    erlaubt = findings._deckel_neue_domain({}, treffer(domains), NAMEN)
    schreibe_erlaubt(speicher, erlaubt)
    return erlaubt


def sammel(speicher):
    gefunden = speicher.nach_rule("new_domain_sammel")
    return gefunden[0] if gefunden else None


def burst(speicher):
    gefunden = speicher.nach_rule("domain_burst")
    return gefunden[0] if gefunden else None


def seed_einzelbefunde(speicher, n, ip=IP, tag_domains=None):
    """n Einzelbefunde von heute, wie sie vorherige Läufe geschrieben hätten."""
    doms = tag_domains or [f"vor{i:02d}.example" for i in range(n)]
    for d in doms:
        fid = findings.finding_id("new_domain", ip, d)
        speicher.index("ndr-findings", fid, {
            "finding_id": fid, "rule_id": "new_domain", "asset_id": ip,
            "ts": findings._jetzt().isoformat(), "indicator": d,
            "evidence": {}, "status": "open"})


checks = []

# --- 1. 30 Domains: 15 einzeln + Sammel mit Gesamt/Rest -----------------
s = Speicher()
erlaubt = lauf(s, [f"d{i:02d}.example" for i in range(30)])
e = sammel(s)
checks += [
    ("30 Domains: 15 Einzelbefunde", len(erlaubt) == 15),
    ("30 Domains: genau ein Sammel", len(s.nach_rule("new_domain_sammel")) == 1),
    ("Sammel-Gesamt 30, Einzel 15, Rest 15",
     e and e["evidence"]["gesamtzahl"] == 30
     and e["evidence"]["einzel"] == 15 and e["evidence"]["n"] == 15),
    ("Sammeltext nennt Gesamtzahl und Rest",
     e and e["text"].startswith("30 neue Domains an diesem Tag - 15 oben "
                                "einzeln, hier die restlichen 15")),
    ("Sammel merkt sich die 15 verdrängten Domains",
     e and len(e["sammel_domains"]) == 15),
]

# --- 2. Drei Läufe mit derselben Menge: keine Inflation ----------------
for _ in range(2):
    lauf(s, [f"d{i:02d}.example" for i in range(30)])
e = sammel(s)
checks += [
    ("drei Läufe, gleiche 30 Domains: Gesamt bleibt 30",
     e and e["evidence"]["gesamtzahl"] == 30 and e["evidence"]["n"] == 15),
    ("drei Läufe: weiterhin 15 Einzelbefunde",
     len(s.nach_rule("new_domain")) == 15),
]

# --- 3. 25 neue dazu -> Burst ersetzt den Sammel -----------------------
lauf(s, [f"d{i:02d}.example" for i in range(55)])
b = burst(s)
checks += [
    ("55 Domains: Burst da, Sammel weg",
     b is not None and sammel(s) is None),
    ("Burst zählt 55 an diesem Tag",
     b and b["evidence"]["n"] == 55 and "an diesem Tag" in b["text"]
     and "24 Stunden" not in b["text"]),
    ("Deckel unverändert: 15 Einzelbefunde",
     len(s.nach_rule("new_domain")) == 15),
]

# --- 4. Drei Läufe nach dem Burst: kein Sammel kehrt zurück -----------
for _ in range(3):
    lauf(s, [f"d{i:02d}.example" for i in range(55)])
checks += [
    ("nach drei Läufen: genau ein Burst, kein Sammel",
     len(s.nach_rule("domain_burst")) == 1
     and len(s.nach_rule("new_domain_sammel")) == 0),
]

# --- 5. Bestand: Burst und Sammel parallel -----------------------------
s = Speicher()
seed_einzelbefunde(s, 15)
_, tag = findings._tag()
bid = findings.finding_id("domain_burst", IP, f"burst:{IP}:{tag}")
s.index("ndr-findings", bid, {
    "finding_id": bid, "rule_id": "domain_burst", "asset_id": IP,
    "ts": findings._jetzt().isoformat(), "indicator": f"burst:{IP}:{tag}",
    "text": "alt", "evidence": {"n": 74}, "status": "open"})
sid = findings.finding_id("new_domain_sammel", IP, f"sammel:{IP}:{tag}")
s.index("ndr-findings", sid, {
    "finding_id": sid, "rule_id": "new_domain_sammel", "asset_id": IP,
    "ts": findings._jetzt().isoformat(), "indicator": f"sammel:{IP}:{tag}",
    "text": "alt", "evidence": {"n": 5}, "status": "open"})
lauf(s, [f"neu{i}.example" for i in range(3)])
checks += [
    ("Burst existiert: alter Sammel wird entfernt",
     sammel(s) is None and burst(s) is not None),
]

# --- 6. Altes Sammel-Dokument (ohne Domänenliste) zählt nicht doppelt --
s = Speicher()
seed_einzelbefunde(s, 15)
sid = findings.finding_id("new_domain_sammel", IP, f"sammel:{IP}:{tag}")
s.index("ndr-findings", sid, {
    "finding_id": sid, "rule_id": "new_domain_sammel", "asset_id": IP,
    "ts": findings._jetzt().isoformat(), "indicator": f"sammel:{IP}:{tag}",
    "text": "alt", "evidence": {"n": 11}, "status": "open"})
lauf(s, [f"alt{i:02d}.example" for i in range(11)])
e = sammel(s)
checks += [
    ("altes Sammel-Dokument: 11 bleibt 11 statt 22",
     e and e["evidence"]["n"] == 11 and e["evidence"]["gesamtzahl"] == 26),
]

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
