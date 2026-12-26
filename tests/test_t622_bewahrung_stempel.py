# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Aufbewahrung: Stempel-Fehlschlag wird nachgeholt, Fälligkeit an der Wanduhr.


Befund (.117, 0.11.215): plan-bewahrung stand 39 h alt, obwohl der Lauf
stattfand; `zeitplan.merke` scheiterte beim Start (OpenSearch noch nicht da),
`bewahrung_faellig()` rechnete 24 h ab Prozessstart → nächster Versuch
erst 24 h später.

Gegenprobe (Fix zurueckgenommen -> rot):
  zeitplan.wiederhole() entfernt und bewahrung_faellig auf
  _bewahrung_letzte umgestellt: 4 rot.
"""
import ast
import json
import os
import sys
import types
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
DISCO = os.path.abspath(os.path.join(HIER, "..", "dienste", "discovery"))
sys.path.insert(0, "/app")
sys.path.insert(0, DISCO)

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


DISCO_SRC = open(os.path.join(HIER, "..", "dienste", "discovery", "discovery.py"), encoding="utf-8").read()
ZP_SRC = open(os.path.join(HIER, "..", "dienste", "discovery", "zeitplan.py"), encoding="utf-8").read()

# 1) zeitplan: Wiederholung und Wanduhr
check("_OFFEN in zeitplan", "_OFFEN = {}" in ZP_SRC)
check("wiederhole()", "def wiederhole(" in ZP_SRC)
check("letzter_stempel()", "def letzter_stempel(" in ZP_SRC)
check("merke legt Fehlschlag in _OFFEN", "_OFFEN[job] = {" in ZP_SRC)
check("merke nimmt Erfolg aus _OFFEN", "_OFFEN.pop(job, None)" in ZP_SRC)

# 2) discovery: Faelligkeit aus dem Stempel
check("bewahrung_faellig nutzt letzter_stempel",
      "letzter = zeitplan.letzter_stempel(\"bewahrung\")" in DISCO_SRC)
check("bewahrung_faellig sagt faellig bei offenem Stempel",
      "\"bewahrung\" in getattr(zeitplan, \"_OFFEN\", {})" in DISCO_SRC)
check("bewahrung_runde setzt _bewahrung_letzte nicht mehr",
      "_bewahrung_letzte[0] = _t.time()" not in DISCO_SRC)
check("Schleife ruft zeitplan.wiederhole()", "zeitplan.wiederhole()" in DISCO_SRC)
check("Stempel offen wird geloggt", "Stempel offen" in DISCO_SRC)

# 3) Zeitplan-Modul funktional: merke scheitert -> _OFFEN -> wiederhole()
NS = {"os": os, "json": json, "urllib": urllib} if False else None
import urllib.request as _urllib_request  # noqa: E402

ZP = types.ModuleType("zeitplan_t")
ZP.__dict__.update({"os": os, "json": json, "urllib": __import__("urllib"),
                    "datetime": datetime, "timezone": timezone,
                    "OS_HOST": "127.0.0.1", "OS_PORT": "1",
                    "SYSTEM_INDEX": "ndr-system"})
os.environ["OS_HOST"] = "127.0.0.1"  # : nicht den Container-Wert erben

os.environ["OS_PORT"] = "1"
exec(ZP_SRC, ZP.__dict__)

# OpenSearch nicht erreichbar -> merke False, _OFFEN gefuellt
ok = ZP.merke("bewahrung", True, 1.0)
check("merke ohne OpenSearch: False", ok is False)
check("bewahrung steht in _OFFEN", "bewahrung" in ZP._OFFEN)

# wiederhole mit erreichbarem Ziel (Attrappe)
aufrufe = []


class FakeResp:
    def read(self):
        return b"{}"


def fake_urlopen(req, timeout=10):
    aufrufe.append(req)
    return FakeResp()


ZP.urllib.request.urlopen = fake_urlopen
rest = ZP.wiederhole()
check("wiederhole schreibt den offenen Stempel", len(aufrufe) == 1, len(aufrufe))
check("danach ist nichts mehr offen", rest == [], rest)

# letzter_stempel liest den Stempel
stamp = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()


class FakeResp2:
    def read(self):
        return json.dumps({"_source": {"@timestamp": stamp}}).encode()
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def fake_urlopen2(req, timeout=5):
    return FakeResp2()


ZP.urllib.request.urlopen = fake_urlopen2
st = ZP.letzter_stempel("bewahrung")
check("letzter_stempel parsed ISO-Zeit", st is not None and
      abs((datetime.now(timezone.utc) - st).total_seconds() - 7200) < 60, st)

print()
rot = 0
for name, okx, info in checks:
    if not okx:
        rot += 1
    print(("OK   " if okx else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
