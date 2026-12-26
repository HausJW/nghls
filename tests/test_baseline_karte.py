# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Karte „Normalverhalten" auf der Geräteseite.


Rendert das Teil-Template mit Baseline-Dokumenten; keine Datenbank, kein Netz.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import assets  # noqa: E402

# die Umgebung der Anwendung (t, sprache, text_en usw.).

sys.path.insert(0, HIER)
from _anwendung import env  # noqa: E402

tpl = env.get_template("_baseline_karte.html")


def karte(b, rel="vor 12 Minuten", alt=False):
    return tpl.render(b=b, b_rel=rel, b_alt=alt)


checks = []

# --- Relative Zeit und „älter als 24 h" ----------------------------------
rel, alt = assets._baseline_kopf({"computed_at":
                                  (datetime.now(timezone.utc)
                                   - timedelta(minutes=5)).isoformat()})
checks += [
    ("fünf Minuten: relativ, nicht alt",
     "vor 5 Minuten" in rel and alt is False),
]
rel, alt = assets._baseline_kopf({"computed_at":
                                  (datetime.now(timezone.utc)
                                   - timedelta(hours=25)).isoformat()})
checks += [
    ("25 Stunden: vor 1 Tag und alt", "vor 1 Tag" in rel and alt is True),
    ("ohne Baseline: Strich", assets._baseline_kopf(None) == ("-", False)),
]

# --- Ohne Baseline --------------------------------------------------------
html = karte(None)
checks += [
    ("ohne Baseline: Handlungsanweisung",
     "Noch keine Baseline" in html and "nächsten" in html),
    ("ohne Baseline: kein leerer Kasten", 'class="baseline-stats"' not in html),
]

# --- Lernt noch -----------------------------------------------------------
b_none = {"confidence": "none", "data_coverage": 0.1, "sample_count": 3,
          "window_days": 7,
          "dns": {"unique_domains": 2, "blocked": 1},
          "computed_at": "2026-11-21T08:00:00+00:00"}
html = karte(b_none)
checks += [
    ("none: Marke lernt noch", "lernt noch" in html),
    ("none: Balken 10 %", "width:10%" in html),
    ("none: 0,7 von 7 Tagen", "0,7 von 7 Tagen" in html),
    ("none: Beobachtungen und Domains", ">3<" in html and ">2<" in html
     and "1 blockiert" in html),
    ("none: Warnsatz zu 7 Tagen", "Weniger als 7 Tage Daten" in html),
    ("none: Fenster deutsch mit Komma", ">7,0 Tage<" in html),
]

# --- Belastbar ------------------------------------------------------------
b_high = {"confidence": "high", "data_coverage": 1.0, "sample_count": 200,
          "window_days": 7,
          "dns": {"unique_domains": 50, "blocked": 0},
          "computed_at": "2026-11-21T08:00:00+00:00"}
html = karte(b_high)
checks += [
    ("high: Marke belastbar", "belastbar" in html
     and "belastbar, mit Lücken" not in html),
    ("high: Balken voll", "width:100%" in html),
    ("high: 7,0 von 7 Tagen", "7,0 von 7 Tagen" in html),
    ("high: kein Warnsatz", "Weniger als 7 Tage Daten" not in html),
]

# --- : eigenes Fenster, Anzeige nie über 7 --------------------------

# Alte Dokumente (globales Fenster) tragen data_coverage > 1. Die Karte
# darf daraus keine „17,5 von 7 Tagen" machen.
b_alt_gross = {"confidence": "high", "data_coverage": 2.493,
               "sample_count": 4270, "window_days": 17.453,
               "dns": {"unique_domains": 530, "blocked": 0},
               "computed_at": "2026-11-29T09:00:00+00:00"}
html = karte(b_alt_gross)
checks += [
    (": Balken gekappt", "width:100%" in html),
    (": nie über 7 Tagen", "7,0 von 7 Tagen" in html
     and "17,45 von 7 Tagen" not in html),
    (": Fenster mit Komma", ">17,5 Tage<" in html),
]

# --- : „vorläufig" statt „belastbar" --------------------------------

b_mac = {"confidence": "low", "data_coverage": 0.112, "sample_count": 4270,
         "window_minutes": 1127, "window_days": 0.78,
         "dns": {"unique_domains": 530, "blocked": 0},
         "computed_at": "2026-11-29T09:17:00+00:00"}
html = karte(b_mac)
checks += [
    (": vorläufig statt belastbar", "vorläufig" in html
     and "belastbar" not in html),
    (": echter Anteil im Balken", "width:11%" in html
     and "0,8 von 7 Tagen" in html),
]
b_zehn = {"confidence": "high", "data_coverage": 1.0, "sample_count": 5000,
          "window_minutes": 10080, "window_days": 7.0,
          "dns": {"unique_domains": 100, "blocked": 0},
          "computed_at": "2026-11-29T09:17:00+00:00"}
html = karte(b_zehn)
checks += [
    (": sieben Tage → belastbar",
     "belastbar" in html and "vorläufig" not in html),
    (": volle sieben Tage", "7,0 von 7 Tagen" in html),
]
b_leer = {"confidence": "none", "data_coverage": 0.0, "sample_count": 0,
          "window_minutes": 0, "window_days": 0.0,
          "dns": {"unique_domains": 0, "blocked": 0},
          "computed_at": "2026-11-29T09:17:00+00:00"}
html = karte(b_leer)
checks += [
    (": ohne eigene Daten ein Satz",
     "Noch keine eigene Messung" in html),
    (": keine 0-Werte, die wie Messungen aussehen",
     "0,0 von 7 Tagen" not in html and 'class="baseline-stats"' not in html),
]

# --- Fehlende Felder: „-", nicht 0 ---------------------------------------
html = karte({"confidence": "medium"}, rel="-")
checks += [
    ("leere Baseline: Striche statt Nullen",
     html.count("<strong>-") >= 3
     and "<strong>0</strong>" not in html),
    ("leere Baseline: Abdeckung als Strich",
     "Datenabdeckung -" in html),
]

# --- Älter als 24 h -------------------------------------------------------
html = karte(b_high, rel="vor 1 Tag (20.11.)", alt=True)
checks.append(("alt: Hinweis wird neu berechnet",
                "wird neu berechnet" in html))

# --- Die Karte gehört zum Gerät, nicht zum Tab ---------------------------
with open(os.path.join(HIER, "..", "ui", "templates", "asset_detail.html"),
          encoding="utf-8") as f:
    seite = f.read()
checks += [
    ("Karte steht vor der Tab-Leiste",
     seite.index('{% include "_baseline_karte.html" %}')
     < seite.index('<nav class="tabs">')),
    ("Karte liegt ausserhalb der Tab-Zweige",
     seite.index('{% include "_baseline_karte.html" %}')
     < seite.index("{% if not tab %}")),
]
with open(os.path.join(HIER, "..", "ui", "static", "style.css"),
          encoding="utf-8") as f:
    css = f.read()
checks.append(("schmales Layout bricht um", ".baseline-stats" in css
               and "max-width:600px" in css))

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
