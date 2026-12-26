# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Gruppierungs-Test für /alerts - ohne echte Alarme im Index.


Seit ist ein Alarm **eine Regel über Geräte hinweg**: gruppiert wird

nach `rule_id` + Domain-Familie, ohne Familie nur nach `rule_id`. Die
Gerätezahl steht im Alarm, die Ereignisse werden summiert.
"""
import sys
sys.path.insert(0, "/app")

import cases


def alert(ip, name, fam, known, domain, sev, score, ts,
          rule="neue_domain"):
    return {
        "_id": f"{ip}-{domain}-{ts}",
        "rule": rule, "asset_ip": ip, "asset_name": name,
        "asset_role": "hypervisor",
        "domain": domain, "severity": sev, "score": score,
        "@timestamp": ts, "first_seen": ts, "last_seen": ts,
        "rule_short": "Neue Domain",
        "evidence": {"domain_family": fam, "family_known": known},
    }


items = []
# 17 Alarme auf einem Gerät, eine Familie - dazu 3 auf einem zweiten Gerät.
for i in range(17):
    items.append(alert("192.0.2.237", "vaultwarden", "beispiel.test", True,
                       f"host{i}.beispiel.test", "low", 25,
                       f"2026-11-12T18:{i:02d}:00+01:00"))
for i in range(3):
    items.append(alert("192.0.2.248", "homarr", "beispiel.test", True,
                       f"x{i}.beispiel.test", "medium", 40,
                       f"2026-11-12T19:{i:02d}:00+01:00"))
# zwei ohne Familie, gleiche Regel (verschiedene Domains) -> ein Alarm
items.append(alert("192.0.2.88", "pc", "", False, "foo.example", "low", 25,
                   "2026-11-12T19:10:00+01:00", rule="regel_a"))
items.append(alert("192.0.2.88", "pc", "", False, "foo.example", "low", 30,
                   "2026-11-12T19:20:00+01:00", rule="regel_a"))
# ohne Familie, andere Regel -> eigener Alarm
items.append(alert("192.0.2.88", "pc", "", False, "bar.example", "high", 60,
                   "2026-11-12T19:30:00+01:00", rule="regel_b"))


class FakeDetector:
    def _query_alerts(self, **kw):
        return {"items": items, "total": len(items), "hidden_by_whitelist": 2}

    @staticmethod
    def _fmt(iso):
        return iso


cases.detector = FakeDetector()
r = cases.build_cases()

print(f"Alarme: {r['total_alerts']}  ->  Alarme: {r['case_count']}")
for c in r["cases"]:
    print(f"  {c['rule_id']:12} {c['family'] or '(ohne Familie)':14} "
          f"n={c['count']:2} geraete={c['asset_count']} "
          f"{c['severity']:6} score={c['score_max']:3} "
          f"{c['first_display']} .. {c['last_display']}")

fam = next(c for c in r["cases"] if c["family"] == "beispiel.test")
ohne_a = next(c for c in r["cases"] if c["rule_id"] == "regel_a")
ohne_b = next(c for c in r["cases"] if c["rule_id"] == "regel_b")

checks = [
    ("drei Alarme (Regel + Familie)", r["case_count"] == 3),
    ("Familie beispiel.test: 20 Ereignisse auf 2 Geräten",
     fam["count"] == 20 and fam["asset_count"] == 2),
    ("Geräte nach Ereignissen sortiert",
     [d["name"] for d in fam["devices"]] == ["vaultwarden", "homarr"]),
    ("Geräte tragen ihre Ereigniszahl",
     [d["count"] for d in fam["devices"]] == [17, 3]),
    ("ohne Familie: gleiche Regel = ein Alarm, Domains egal",
     ohne_a["count"] == 2 and ohne_a["asset_count"] == 1
     and ohne_a["domains"] == ["foo.example"]),
    ("ohne Familie: andere Regel = eigener Alarm",
     ohne_b["count"] == 1 and ohne_b["family_known"] is False),
    ("Schwere im Familienalarm ist die höchste (medium)",
     fam["severity"] == "medium"),
    ("first/last korrekt (18:00..19:02)",
     fam["first_display"] == "2026-11-12T18:00:00+01:00"
     and fam["last_display"] == "2026-11-12T19:02:00+01:00"),
    ("Summe der Ereignisse bleibt gleich",
     sum(c["count"] for c in r["cases"]) == len(items)),
    ("alter Gruppenlink findet den Alarm",
     (cases._resolve_old_key(r, "192.0.2.237|beispiel.test") or {}).get("key")
     == "neue_domain|beispiel.test"),
    ("Whitelist-Zähler durchgereicht", r["hidden_by_whitelist"] == 2),
    ("keine Kappung", r["truncated"] is False),
]
print()
ok = True
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
    ok = ok and val
sys.exit(0 if ok else 1)
