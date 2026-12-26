# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Fälle, Regelseite, Befundseite, öffentliche URLs."""

import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import faelle as F  # noqa: E402
import findings_page as FP  # noqa: E402
import public_url as P  # noqa: E402
import rules_page as RP  # noqa: E402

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
        self.updates = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append(body)
        return self.fn(body)

    def update(self, **kw):
        self.updates.append(kw)
        return {}


req = types.SimpleNamespace(state=types.SimpleNamespace(benutzer="alice"))

# --- 69: leere Werte schreibbar ---------------------------------------
F.client = Fake(lambda body: {"hits": {"hits": []}})
F.status_setzen(req, "f1", status="offen", owner="", conclusion="")
doc = F.client.updates[-1]["body"]["doc"]
check("Bearbeiter/Schlussfolgerung loeschbar",
      doc.get("owner") == "" and doc.get("conclusion") == "", doc)

# --- 70: Fallliste paginiert ------------------------------------------
zustand = {"n": 0}


def fl(body):
    zustand["n"] += 1
    n = 1000 if zustand["n"] == 1 else 1
    return {"hits": {"hits": [{"_source": {"_id": f"f{u}"}}
                              for u in range(n)]}}


F.client = Fake(fl)
F.ensure_index = lambda: None
check("Fallliste ohne 500er-Deckel", len(F._liste()) == 1001)

# --- 71: Kuerzung sichtbar --------------------------------------------
F._hole = lambda fid: {"alert_ids": [f"a{u}" for u in range(250)]}
F._alarme = lambda ids: [{"_id": i} for i in ids[:200]]


class FakeT:
    def TemplateResponse(self, name, ctx):
        return ctx


F.templates = FakeT()
ctx = F.detail(None, "f1")
check("Kuerzung ist sichtbar",
      ctx.get("alarm_gesamt") == 250 and len(ctx.get("alarme")) == 200,
      (ctx.get("alarm_gesamt"), len(ctx.get("alarme") or [])))

# --- 55/57: Regelseite ------------------------------------------------
check("Sigma-match gilt als ausgewertet",
      RP._ausgewertet({"id": "sigma_x", "type": "match",
                       "source": "host"}) is True)
check("Sigma-threshold bleibt unausgewertet",
      RP._ausgewertet({"id": "sigma_y", "type": "threshold",
                       "source": "host"}) is False)
RP._set = lambda rid, aktiv: (False, "unbekannte Regel")
antwort = RP.rules_toggle("x", "1")
check("toggle-Fehler wird gemeldet",
      antwort.status_code == 303
      and "fehler=" in antwort.headers.get("location", ""),
      antwort.headers.get("location"))

# --- 53/54: Befundseite -----------------------------------------------
FP._familien = lambda: {"r1": {"familie": "netz"},
                        "r2": {"familie": "agent"}}


def fp(body):
    return {"hits": {"total": {"value": 1},
                     "hits": [{"_id": "x", "_source": {
                         "rule_id": "r1", "ts": "2026-12-04T00:00:00"}}]}}


FP.client = Fake(fp)
res = FP.liste(familie="netz", limit=9999)
body = FP.client.bodies[-1]
check("Familienfilter steht in der Abfrage",
      "terms" in str(body.get("query")) and "r1" in str(body.get("query")),
      body.get("query"))
check("limit wird begrenzt", body.get("size") == 1000, body.get("size"))
check("total ist gefiltert", res.get("total") == 1, res.get("total"))

# --- 91/92: Oeffentliche URLs -----------------------------------------
for wert in ("https://x.example?y=1", "https://x.example#f",
             "https://a@x.example"):
    check(f"PUBLIC_URL abgelehnt: {wert}", P.pruefe(wert)[0] is False)
umgebung = {"PUBLIC_INGEST_URL": "https://x.example?bad=1",
            "PUBLIC_URL": "https://nghls.example.com"}
check("ungueltige PUBLIC_INGEST_URL wird ignoriert",
      P.ingest_url(umgebung) == "https://nghls.example.com",
      P.ingest_url(umgebung))

sys.exit(0 if ok else 1)
