# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Urteils-Test für - prüft die Tabelle aus T17_WAN_Status.md ohne echte Störung."""

import sys
sys.path.insert(0, "/app")

import wan


def flow(external, recent, median=260):
    return {"window_min": 5, "external": external, "external_recent": recent,
            "baseline_median": median, "below_half": recent < median / 2}


def dns(share, queries=300):
    return {"window_min": 5, "queries": queries,
            "servfail": int(share * queries), "share": share, "enough": True}


CLOSED = {"known": True, "open": False, "since": None, "since_display": None}
OPEN = {"known": True, "open": True, "since": None, "since_display": "18:35:47"}

CASES = [
    ("ok - wenig SERVFAIL, Flows laufen", CLOSED, dns(0.01), flow(200, 100), "ok"),
    ("Auflöser gestört - 15 % bei laufenden Flows", CLOSED, dns(0.155), flow(619, 300),
     "degraded"),
    ("Auflöser ausgefallen - 45 % bei laufenden Flows", CLOSED, dns(0.45), flow(200, 100),
     "down"),
    ("Internet weg - 45 % und keine Flows", CLOSED, dns(0.45), flow(0, 0), "down"),
    ("Internet weg - keine Flows seit 3 min, DNS normal", CLOSED, dns(0.01), flow(0, 0),
     "down"),
    ("A-132: ein leerer Minutenbucket reißt nichts ein", CLOSED, dns(0.01), flow(12, 0),
     "ok"),
    ("UDM meldet offenes down", OPEN, dns(0.01), flow(200, 100), "down"),
    ("keine DNS-Daten, Flows laufen", CLOSED, dns(0.0, queries=0), flow(200, 100),
     "unknown"),
]

fail = 0
for name, state, d, f, expect in CASES:
    r = wan.verdict(state, d, f)
    ok = r["status"] == expect
    fail += 0 if ok else 1
    print(f"{'OK  ' if ok else 'FEHL'} {name:48} -> {r['status']:9} ({r['label']})")

print()
print("Beispiele für den Klartext:")
for label, state, d, f in [
        ("gestört", CLOSED, dns(0.155), flow(619, 300)),
        ("Internet weg", CLOSED, dns(0.45), flow(0, 0)),
        ("UDM down", OPEN, dns(0.01), flow(200, 100))]:
    print(f"  {label:14} {wan.verdict(state, d, f)['cause']}")

sys.exit(0 if fail == 0 else 1)
