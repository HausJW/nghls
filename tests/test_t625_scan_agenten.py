# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - agent--Aufträge blockieren keinen Scan; alte Agentenaufträge = nicht abgeholt."""

import os
import sys
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import scan_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


def iso(seconds_ago):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


class FakeClient:
    def __init__(self, jobs, scanner_alive=False):
        self.jobs = {j["job_id"]: dict(j) for j in jobs}
        self.scanner_alive = scanner_alive

    def search(self, index, body):
        if index == sp.JOB_INDEX:
            jobs = sorted(self.jobs.values(), key=lambda j: j.get("zeitpunkt") or "",
                          reverse=True)
            return {"hits": {"hits": [{"_id": j["job_id"], "_source": dict(j)}
                                      for j in jobs]}}
        return {"hits": {"hits": []}}

    def get(self, index, id):
        if index == "ndr-system" and id == "scanner-status":
            if not self.scanner_alive:
                raise KeyError("fehlt")
            return {"_source": {"herzschlag": iso(5)}}
        if index == sp.JOB_INDEX and id in self.jobs:
            return {"_source": dict(self.jobs[id])}
        raise KeyError(id)

    def index(self, index, id, body, refresh=False):
        if index == sp.JOB_INDEX:
            self.jobs[id] = dict(body)
            self.jobs[id]["job_id"] = id
        return {"result": "created"}

    def update(self, index, id, body, refresh=False):
        if index == sp.JOB_INDEX and id in self.jobs:
            self.jobs[id].update((body or {}).get("doc") or {})
        return {"result": "updated"}


AGENTEN = [
    {"job_id": "agent-ea0b530d7f", "status": "wartend",
     "gestartet_von": "geraet:10.0.20.19", "weg": "agent",
     "zeitpunkt": iso(2 * 86400), "ziele": ["10.0.20.19"], "fortschritt": {}},
    {"job_id": "agent-51287ef536", "status": "wartend",
     "gestartet_von": "geraet:10.0.20.19", "weg": "agent",
     "zeitpunkt": iso(2 * 86400 + 10), "ziele": ["10.0.20.19"], "fortschritt": {}},
]

# 1) Zwei wartende agent--Auftraege, kein Scan -> aktiver_lauf leer
sp.init(FakeClient(AGENTEN), None, timezone.utc)
check("agent--Auftraege zaehlen nicht als aktiver Scan",
      sp.aktiver_lauf() is None, sp.aktiver_lauf())
check("fuer agent--Auftraege keine 'kein Scanner'-Warnung",
      sp.warnung_scanner(AGENTEN[0]) is None)

# Scan starten klappt trotz wartender Agentenauftraege
_orig_pruefen = sp.pruefen
sp.pruefen = lambda *a, **k: (True, [], [])
jid, fehler = sp.starten(["10.0.20.19"], [22], "leicht", 200, 120, False)
sp.pruefen = _orig_pruefen
check("Scan startet trotz agent--Auftraegen",
      bool(jid) and jid.startswith("scan-") and fehler is None,
      (jid, fehler))

# 2) Scan wartend > 45 s ohne Scanner -> Warnung
scan_alt = {"job_id": "scan-abc123", "status": "wartend",
            "zeitpunkt": iso(120), "ziele": ["10.0.20.19"], "fortschritt": {}}
sp.init(FakeClient([scan_alt], scanner_alive=False), None, timezone.utc)
w = sp.warnung_scanner(scan_alt)
check("Scan wartend > 45 s ohne Scanner: Warnung",
      bool(w) and "45 s" in w and "Scanner" in w, w)
check("aktiver_lauf erkennt den wartenden Scan", sp.aktiver_lauf() is not None)

# 3) Scanner lebt (Herzschlag) -> keine Warnung
sp.init(FakeClient([scan_alt], scanner_alive=True), None, timezone.utc)
check("Scanner-Herzschlag frisch: keine Warnung",
      sp.scanner_da() is True and sp.warnung_scanner(scan_alt) is None,
      sp.warnung_scanner(scan_alt))

# 4) Alter Agentenauftrag: sichtbar nicht abgeholt + Aufraeumen
sp.init(FakeClient(AGENTEN + [scan_alt]), None, timezone.utc)
lauf = sp.laeufe()
agent_laeufe = [j for j in lauf if j["job_id"].startswith("agent-")]
check("alte agent--Auftraege als nicht abgeholt markiert",
      len(agent_laeufe) == 2 and all(j.get("nicht_abgeholt") for j in agent_laeufe)
      and all(not j.get("verwaist") for j in agent_laeufe),
      [(j["job_id"], j.get("nicht_abgeholt"), j.get("verwaist"))
       for j in agent_laeufe])
n = sp.raeume_alte_agenten()
check("alte agent--Auftraege auf abgelaufen gesetzt",
      n == 2 and all(sp.client.jobs[j["job_id"]]["status"] == "abgelaufen"
                     and sp.client.jobs[j["job_id"]].get("nicht_abgeholt")
                     for j in AGENTEN),
      {k: v.get("status") for k, v in sp.client.jobs.items()})

# 5) Neuer Agentenauftrag (< 1 h) bleibt wartend, nicht als Scan
neu = {"job_id": "agent-neu", "status": "wartend", "weg": "agent",
       "zeitpunkt": iso(600), "ziele": ["10.0.20.19"]}
sp.init(FakeClient([neu]), None, timezone.utc)
j = sp.laeufe()[0]
check("junger Agentenauftrag nicht als nicht abgeholt/verwaist",
      not j.get("nicht_abgeholt") and not j.get("verwaist"), j)

# 6) Vorlage zeigt die Marke
tpl = open(os.path.join(UI, "templates", "scan_uebersicht.html"), encoding="utf-8").read()
check("scan_uebersicht.html zeigt 'nicht abgeholt'", "j.nicht_abgeholt" in tpl
      and "scan.not_picked_up" in tpl)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
