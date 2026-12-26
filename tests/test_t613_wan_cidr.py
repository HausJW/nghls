# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - WAN-Kachel: INTERNAL_CIDR leer / ein Netz / drei Netze.


Ohne echten OpenSearch: der Fake-Client zeichnet die Abfragen auf und
liefert ein ruhiges Bild (DNS antwortet, externe Flows laufen). Vorher
landete bei leerem/ungueltigem INTERNAL_CIDR ein `term` mit None in der
Query und quick() gab still None zurueck.
"""
import os
import sys
import tempfile
from datetime import timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

TEMP = tempfile.mkdtemp(prefix="t613-")
os.environ["SETTINGS_FILE"] = os.path.join(TEMP, "settings.json")

import settings  # noqa: E402
import wan  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


class FakeClient:
    def __init__(self):
        self.bodies = []

    def search(self, index, body):
        self.bodies.append((index, body))
        if index == wan.SYSLOG_INDEX:
            return {"hits": {"hits": [], "total": {"value": 0}}}
        if index == wan.DNS_INDEX:
            if "aggs" in body:
                return {"hits": {"total": {"value": 100}},
                        "aggregations": {"sf": {"doc_count": 0}}}
            return {"hits": {"total": {"value": 100}}}
        if index == wan.FLOW_INDEX:
            if "aggs" in body:
                return {"hits": {"total": {"value": 300}},
                        "aggregations": {"b": {"buckets": [
                            {"key": 1, "doc_count": 100},
                            {"key": 2, "doc_count": 100},
                            {"key": 3, "doc_count": 100}]}}}
            return {"hits": {"total": {"value": 300}}}
        return {"hits": {"total": {"value": 0}}}


def lauf(wert):
    if wert is None:
        os.environ.pop("INTERNAL_CIDR", None)
    else:
        os.environ["INTERNAL_CIDR"] = wert
    c = FakeClient()
    wan.init(c, timezone.utc)
    r = wan.quick()
    musts = []
    for index, body in c.bodies:
        q = body.get("query") or {}
        if isinstance(q, dict):
            liste = (q.get("bool") or {}).get("must_not") or []
            if liste:
                musts.append(liste)
    return r, musts, c.bodies


# 1) leer -> eingebauter Bereich (drei CIDRs)
r, musts, _ = lauf("")
check("leer: quick() liefert ein Urteil", isinstance(r, dict)
      and r.get("status") == "ok", r)
check("leer: drei interne Netze als must_not",
      len(musts) >= 1 and all(
          len(lst) == 3 and all(m.get("term", {}).get("dst_ip") for m in lst)
          for lst in musts),
      musts[:4])
check("leer: kein None in der Query",
      all(all(m.get("term", {}).get("dst_ip") is not None for m in lst)
          for lst in musts))

# 2) ein CIDR -> genau eine Klausel
r, musts, _ = lauf("10.0.0.0/8")
check("ein CIDR: quick() liefert ein Urteil", isinstance(r, dict)
      and r.get("status") == "ok", r)
check("ein CIDR: eine term-Klausel",
      len(musts) >= 1 and all(
          len(lst) == 1 and lst[0]["term"]["dst_ip"] == "10.0.0.0/8"
          for lst in musts),
      musts[:3])

# 3) drei CIDRs -> drei Klauseln
r, musts, _ = lauf("10.0.0.0/8,172.16.0.0/12,192.0.2.0/24")
check("drei CIDRs: quick() liefert ein Urteil", isinstance(r, dict)
      and r.get("status") == "ok", r)
check("drei CIDRs: drei einzelne term-Klauseln",
      len(musts) >= 1 and all(
          len(lst) == 3
          and {m["term"]["dst_ip"] for m in lst}
          == {"10.0.0.0/8", "172.16.0.0/12", "192.0.2.0/24"}
          for lst in musts),
      musts[:4])

# 4) kaputter Standard im Export: gueltige Teile bleiben, kaputter weg
r, musts, _ = lauf("10.0.0.0/8,192.0.2.0.0/16")
check("kaputter Teil wird verworfen, gueltiger bleibt",
      settings.get("INTERNAL_CIDR") == "10.0.0.0/8", settings.get("INTERNAL_CIDR"))
check("kaputter Teil: quick() liefert ein Urteil", isinstance(r, dict)
      and r.get("status") == "ok", r)
check("kaputter Teil: eine term-Klausel",
      len(musts) >= 1 and all(len(lst) == 1 for lst in musts), musts[:3])

# 5) alles kaputt -> eingebauter Standard
r, musts, _ = lauf("kein-netz,192.0.2.0.0/16")
check("alles kaputt -> eingebauter Standard",
      settings.get("INTERNAL_CIDR") == "10.0.0.0/8,172.16.0.0/12,192.0.2.0/24",
      settings.get("INTERNAL_CIDR"))
check("alles kaputt: quick() liefert ein Urteil", isinstance(r, dict)
      and r.get("status") == "ok", r)
check("alles kaputt: drei term-Klauseln",
      len(musts) >= 1 and all(len(lst) == 3 for lst in musts), musts[:4])

# 6) Ausnahme wird nicht mehr verschluckt
class Kaputt(FakeClient):
    def search(self, index, body):
        raise RuntimeError("OpenSearch 400")


os.environ.pop("INTERNAL_CIDR", None)
wan.init(Kaputt(), timezone.utc)
r = wan.quick()
check("Ausnahme: quick() gibt dict mit Grund statt None",
      isinstance(r, dict) and r.get("status") == "unknown"
      and "WAN-Abfrage fehlgeschlagen" in str(r.get("cause"))
      and "RuntimeError" in str(r.get("cause")), r)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
