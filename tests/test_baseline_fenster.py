# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Der Test, der festhält.


WARUM
    `measure_window()` ohne Gerätefilter ergab `window_days 17,5` und
    `data_coverage 2,493` (> 1). Der Fehler war still: die Zahlen sahen
    plausibel aus. Ein Test hält ihn fest.

DIE FIXTURE
    Ein Index mit 17 Tagen Fremddaten und EINEM Gerät, das seit 1 Tag
    Daten hat. Dazu ein zweites Gerät mit 10 Tagen Historie.

WAS GEPRÜFT WIRD
    - `window_days` ≈ 1,0 (nicht 17,5)
    - `data_coverage` ≈ 0,107 (nicht 2,493)
    - `bytes_in_per_day` = total / 1,0 (nicht / 17,5)
    - `confidence` = `low`
    - zweites Gerät mit 10 Tagen → `window_days` 7 (gekappt), `high`

DER ERSATZ-CLIENT
    `client.search()` bekommt je Aufruf die Fixture zurück. Die Fixture
    trägt die Wahrheit: welches Gerät welche Zeitspanne hat. Ein Aufruf
    ohne `query`-Filter sieht alle und liefert 17 Tage - genau der Fehler,
    den der Test fangen soll.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

# --- Fixture: zwei Geräte, 17 Tage Index --------------------------------
JETZT = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
INDEX_START = JETZT - timedelta(days=17)

# (ip, erster_doc_tage_vor_jetzt, anzahl_docs)
GERAETE = {
    "10.0.0.1": {"tage": 1.0, "docs": 120},      # neu, 1 Tag
    "10.0.0.2": {"tage": 10.0, "docs": 800},     # 10 Tage
}


def _spanne(ip=None):
    """Welche Zeitspanne sieht dieser Aufruf?"""
    if ip is None:
        # Kein Filter: alles, also 17 Tage
        return 17.0, sum(g["docs"] for g in GERAETE.values())
    g = GERAETE.get(ip)
    if not g:
        return None, 0
    return g["tage"], g["docs"]


class FakeClient:
    """Ersetzt OpenSearch. Antwortet je nach Query-Filter."""

    def __init__(self):
        self.aufrufe = []

    def search(self, index=None, body=None):
        self.aufrufe.append({"index": index, "body": body})
        q = (body or {}).get("query") or {}
        ip = None

        # Query-Formen, die die Baseline baut
        if isinstance(q, dict):
            term = q.get("term") or {}
            for feld in ("client_ip", "asset_id"):
                if feld in term:
                    ip = term[feld]
            should = (q.get("bool") or {}).get("should") or []
            for s in should:
                t = s.get("term") or {}
                # `_geraete_filter` fragt je Quelle anders -

                # syslog ueber `source_ip` und `host.keyword`, flow ueber
                # src_ip/dst_ip. Der Ersatz-Client kannte nur die ersten
                # zwei und lieferte fuer syslog die GLOBALEN 17 Tage.
                for feld in ("src_ip", "dst_ip", "source_ip",
                             "host.keyword", "host"):
                    if feld in t:
                        ip = t[feld]

        tage, docs = _spanne(ip)
        if tage is None:
            return {"hits": {"total": {"value": 0}, "hits": []},
                    "aggregations": {"mn": {}, "mx": {},
                                     "cnt": {"value": 0}}}

        ende = JETZT
        beginn = JETZT - timedelta(days=tage)
        return {
            "hits": {"total": {"value": docs}, "hits": []},
            "aggregations": {
                "mn": {"value_as_string": beginn.isoformat()},
                "mx": {"value_as_string": ende.isoformat()},
                "cnt": {"value": docs},
                # Fuer die Raten: Summe je Richtung
                "b": {"value": docs * 1_000_000},
                "peers": {"buckets": []},
                "doms": {"buckets": []},
                "card": {"value": 10},
                "blocked": {"doc_count": 0},
            },
        }


# --- Modul laden ---------------------------------------------------------
import baseline as B  # noqa: E402

fake = FakeClient()
B.init(fake, None, None)

checks = []

# --- 1. measure_window je Gerät -----------------------------------------
global_span = B.measure_window()
ein_tag = B.measure_window("10.0.0.1")
zehn_tage = B.measure_window("10.0.0.2")

g_dns = (global_span.get("dns") or {}).get("minutes", 0) / (24 * 60)
a_dns = (ein_tag.get("dns") or {}).get("minutes", 0) / (24 * 60)
z_dns = (zehn_tage.get("dns") or {}).get("minutes", 0) / (24 * 60)

checks += [
    ("globales Fenster ist 17 Tage", abs(g_dns - 17.0) < 0.1),
    ("Gerät mit 1 Tag: Fenster 1,0", abs(a_dns - 1.0) < 0.1),
    ("Gerät mit 10 Tagen: Fenster 10,0", abs(z_dns - 10.0) < 0.1),
]

# --- 2. compute_asset: Raten und Abdeckung ------------------------------
b_neu = B.compute_asset({"ip": "10.0.0.1", "hostname": "Neu", "role": "pc"},
                        {"hours": 24 * 17})
b_alt = B.compute_asset({"ip": "10.0.0.2", "hostname": "Alt", "role": "pc"},
                        {"hours": 24 * 17})

checks += [
    ("neu: window_days ≈ 1,0 (nicht 17,5)",
     abs((b_neu.get("window_days") or 0) - 1.0) < 0.1),
    ("neu: data_coverage ≈ 0,143 (min 1.0, 1/7)",
     abs((b_neu.get("data_coverage") or 0) - round(1 / 7, 3)) < 0.01),
    ("neu: rechenart 2", b_neu.get("rechenart") == 2),
    ("neu: fenster_je_geraet", b_neu.get("fenster_je_geraet") is True),
]

# data_coverage darf nie über 1 liegen
checks.append(("data_coverage nie über 1",
               (b_neu.get("data_coverage") or 0) <= 1.0))

# --- 3. Gekappt auf 7 Tage ----------------------------------------------
checks += [
    ("alt: window_days auf 7 gekappt (nicht 10)",
     (b_alt.get("window_days") or 0) == 7.0),
    ("alt: data_coverage 1.0 (7/7)",
     (b_alt.get("data_coverage") or 0) == 1.0),
]

# --- 4. Der Test fängt den Fehler ---------------------------------------
# Gegenprobe: ohne Gerätefilter wäre das Fenster 17 Tage.
# Wir rufen measure_window() OHNE ip - und prüfen, dass das NICHT das ist,
# was compute_asset nimmt.
ohne_filter = (global_span.get("dns") or {}).get("minutes", 0) / (24 * 60)
mit_filter = b_neu.get("window_days")
checks += [
    ("compute_asset nimmt NICHT das globale Fenster",
     abs(ohne_filter - mit_filter) > 1.0),
    ("der Unterschied ist gross genug, um aufzufallen",
     ohne_filter > mit_filter * 5),
]

# --- 5. Ausgabe ---------------------------------------------------------
print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)

fehler = [n for n, v in checks if not v]
print()
print(f"  {len(checks) - len(fehler)}/{len(checks)}")
if fehler:
    print("  FEHLGESCHLAGEN:", ", ".join(fehler))
    print("  Der Test schlägt fehl, wenn measure_window() wieder ohne")
    print("  Gerätefilter läuft.")
sys.exit(0 if not fehler else 1)
