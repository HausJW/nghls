# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Alarmreife - erst nach dem Lernen, und nur was etwas bedeutet.


Ein Profil ist erst belastbar, wenn es sieben Tage gesehen hat und die
Baseline fast lueckenlos ist. Vorher entsteht kein Alarm aus dem Risikokonto;
die Ereignisse bleiben trotzdem erhalten.

Beide Zahlen sind gemessen, nicht geschaetzt:
- `profile_maturity_days` kommt aus `risk.rechne` (`profile.history_days`)
- `data_coverage` kommt aus dem Baseline-Dokument (`ui/baseline.py`)
"""

TAGE_MIN = 7.0
ABDECKUNG_MIN = 0.9


def _zahl(wert):
    try:
        return float(wert or 0)
    except (TypeError, ValueError):
        return 0.0


def ist_reif(tage, abdeckung):
    """Beide Bedingungen, keine Ausnahme.

    `risk.rechne` rundet `profile_maturity_days` auf eine Nachkommastelle
    (6,95 -> 7,0). Die Profile selbst tragen den ungerundeten Wert; hier
    wird genauso gerundet, damit Alarm und Befund dieselbe Grenze sehen.
    """
    return (round(_zahl(tage), 1) >= TAGE_MIN
            and _zahl(abdeckung) >= ABDECKUNG_MIN)


def zaehle(baselines, profile):
    """Zaehlt reife Geraete. `baselines` ist [(ip, coverage)], `profile` {ip: tage}."""
    reif = 0
    for ip, deckung in baselines:
        if ist_reif((profile or {}).get(ip), deckung):
            reif += 1
    gesamt = len(baselines)
    return {"gesamt": gesamt, "reif": reif,
            "lernend": max(0, gesamt - reif)}
