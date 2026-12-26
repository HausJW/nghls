# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""/ - Alarm = Regel über Geräte, Detail mit Verlauf.


Ohne Datenbank: `_query_alerts` liefert feste Dokumente. Geprüft werden
Gruppierung, Geräte, Verlauf (Fenster + Wiederholungen), Zusammenhang,
alter Link und die Aktions-Rückmeldung.
"""
import os
import sys
import types
from urllib.parse import unquote
from zoneinfo import ZoneInfo

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import actions  # noqa: E402
import cases  # noqa: E402
import detector  # noqa: E402

TZ = ZoneInfo("Europe/Berlin")
cases.TZ = TZ
detector.TZ = TZ


def alarm(aid, regel, ip, name, familie, bekannt, schwere, score, ts,
          text="Text"):
    return {
        "_id": aid, "rule": regel, "rule_name": regel.upper(),
        "rule_short": regel, "asset_ip": ip, "asset_name": name,
        "asset_role": "server", "domain": "x.example",
        "severity": schwere, "score": score, "text": text,
        "@timestamp": ts,
        "evidence": {"domain_family": familie, "family_known": bekannt,
                     "n": 1},
    }


ITEMS = [
    alarm("a1", "r1", "10.0.0.1", "PC1", "example.org", True, "high", 80,
          "2026-11-21T12:05:00+01:00", "erster"),
    alarm("a2", "r1", "10.0.0.2", "PC2", "example.org", True, "medium", 50,
          "2026-11-21T12:10:00+01:00", "zweiter"),
    alarm("a3", "r1", "10.0.0.1", "PC1", "example.org", True, "high", 80,
          "2026-11-21T12:55:00+01:00", "dritter"),
    alarm("a4", "r1", "10.0.0.3", "PC3", "", False, "low", 20,
          "2026-11-21T13:05:00+01:00", "ohne familie"),
    alarm("a5", "r2", "10.0.0.1", "PC1", "example.org", True, "medium", 60,
          "2026-11-21T12:30:00+01:00", "andere regel"),
]

_orig_query = detector._query_alerts
_orig_titel = cases._regel_titel
detector._query_alerts = lambda **kw: {"total": len(ITEMS), "items": ITEMS}
cases._regel_titel = lambda: {"r1": "Regel Eins", "r2": "Regel Zwei"}

checks = []

# --- Gruppierung: Regel + Familie, Geräte im Alarm ----------------------
r = cases.build_cases()
cases_list = r["cases"]
per_key = {c["key"]: c for c in cases_list}
checks += [
    ("drei Alarme (r1/Familie, r1/ohne, r2/Familie)", len(cases_list) == 3),
    ("Schwere ist die Vorgabe", cases_list[0]["severity_rank"] >=
     cases_list[-1]["severity_rank"]),
    ("r1 + example.org hat 3 Ereignisse und 2 Geräte",
     per_key["r1|example.org"]["count"] == 3
     and per_key["r1|example.org"]["asset_count"] == 2),
    ("Regelname in Klartext",
     per_key["r1|example.org"]["rule_name"] == "Regel Eins"),
    ("Geräte nach Ereignissen sortiert",
     [d["name"] for d in per_key["r1|example.org"]["devices"]]
     == ["PC1", "PC2"]),
    ("ohne Familie ist ein eigener Alarm mit einem Gerät",
     per_key["r1|"]["family_known"] is False
     and per_key["r1|"]["asset_count"] == 1),
    ("Summe der Ereignisse bleibt gleich", sum(c["count"] for c in cases_list)
     == len(ITEMS)),
]

# --- Alter Link ?gruppe= leitet weiter ----------------------------------
alt = cases._resolve_old_key(r, "10.0.0.1|example.org")
checks += [
    ("alter Gruppenlink findet den schwersten Alarm",
     alt and alt["key"] == "r1|example.org"),
    ("alter Domain-Link ohne Familie",
     (cases._resolve_old_key(r, "10.0.0.3|domain:x.example") or {}).get("key")
     == "r1|"),
    ("unbekannter Link findet nichts",
     cases._resolve_old_key(r, "10.9.9.9|example.org") is None),
]

# --- Verlauf: Fenster und Wiederholungen --------------------------------
verlauf = cases.verlauf(per_key["r1|example.org"])
erste = verlauf[0]
pc1 = next(e for e in erste["eintraege"] if e["geraet"] == "PC1")
checks += [
    ("Verlauf nach Stunde gruppiert", erste["fenster"] == "21.11., 12:00-13:00"),
    ("PC1-Wiederholung zusammengefasst", pc1["anzahl"] == 2
     and pc1["erst"] == "12:05" and pc1["letzt"] == "12:55"),
    ("PC2 steht als eigene Zeile", any(e["geraet"] == "PC2"
                                       for e in erste["eintraege"])),
    ("Beweis liegt an der Zeile", isinstance(pc1["evidence"], dict)),
]

# --- Zusammenhang --------------------------------------------------------
verwandt = cases.verwandt(per_key["r1|example.org"], cases_list)
checks += [
    ("gleiche Familie wird verwiesen",
     any(c["key"] == "r2|example.org" for c in verwandt["familie"])),
    ("gleiches Gerät wird verwiesen",
     any(c["key"] == "r2|example.org" for c in verwandt["geraet"])),
]

# --- Route: alter Link -> 302 auf den neuen Alarm -----------------------
_orig_build = cases.build_cases
cases.build_cases = lambda **kw: r
req = types.SimpleNamespace()
antwort = detector.alerts_page(req, gruppe="10.0.0.1|example.org")
checks += [
    ("?gruppe= -> 302", getattr(antwort, "status_code", None) == 302),
    ("?gruppe= zeigt auf ?alarm=",
     "alarm=" in antwort.headers.get("location", "")),
]
cases.build_cases = _orig_build

# --- Aktion meldet Ereignisse und Geräte ------------------------------
_orig_alert = actions._alert
_orig_close = actions.close_many
actions._alert = lambda aid: {"asset_ip": {"a1": "10.0.0.1",
                                           "a2": "10.0.0.2"}.get(aid)}
actions.close_many = lambda ids, note=None: (len(ids), 0)
antwort = actions.form_gruppe_aktion(
    ids="a1,a2", aktion="schliessen", grund="",
    zurueck="/alerts?alarm=r1%7Cexample.org")
ziel = unquote(antwort.headers.get("location", ""))
checks += [
    ("Rückmeldung nennt Ereignisse und Geräte",
     "2 Ereignisse auf 2 Geräten erledigt" in ziel),
    ("Rückweg bleibt beim Alarm", "alarm=" in ziel),
]
actions._alert = _orig_alert
actions.close_many = _orig_close
detector._query_alerts = _orig_query
cases._regel_titel = _orig_titel

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
