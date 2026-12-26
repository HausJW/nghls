# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Alarmreife: erst nach dem Lernen, und nur was etwas bedeutet.


Ohne Datenbank: der Alarm-Schreiber und die Verhaeltnisregel werden mit
festen Profilen, Baseline-Abdeckungen und Tageswerten gefüttert.
"""
import os
import sys
import types
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
RULES = os.path.join(UI, "rules")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import alerts_from_risk  # noqa: E402
import baseline  # noqa: E402
import cases  # noqa: E402
import detector  # noqa: E402
import findings  # noqa: E402
import profiles  # noqa: E402
import reife  # noqa: E402
import rules  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


# --- 1. Reife: beide Bedingungen, keine Ausnahme -------------------------
check("7 Tage + 0,9 Abdeckung ist reif", reife.ist_reif(7, 0.9))
check("7,5 Tage + 0,95 ist reif", reife.ist_reif(7.5, 0.95))
check("6,9 Tage ist nicht reif", not reife.ist_reif(6.9, 1.0))
check("0,89 Abdeckung ist nicht reif", not reife.ist_reif(7.0, 0.89))
check("ohne Werte ist nicht reif", not reife.ist_reif(None, None))

zaehl = reife.zaehle([("a", 0.95), ("b", 0.95), ("c", None)],
                     {"a": 7.5, "b": 6.0})
check("Zähler: 1 von 3 reif", zaehl == {"gesamt": 3, "reif": 1,
                                        "lernend": 2}, zaehl)

# --- Profil: Median der abgeschlossenen Tage ----------------------------
_orig_intern = profiles._ist_intern
profiles._ist_intern = lambda ip: True
jetzt_p = datetime.now(timezone.utc)


def ts(tage):
    return (jetzt_p - timedelta(days=tage)).isoformat()


flows_p = [{"dst_ip": "10.0.0.2", "dst_port": 443, "bytes": b,
            "ingested_at": ts(d)}
           for d, b in [(1, 100), (2, 200), (3, 300), (0, 9999)]]
profil_p = profiles.baue_profil("10.0.0.1", flows_p, {}, 7)
profiles._ist_intern = _orig_intern
check("Profil: Median der abgeschlossenen Tage",
      profil_p["volume"]["bytes_per_day"]["median"] == 200,
      profil_p["volume"]["bytes_per_day"])
check("Profil: laufender Tag zählt nicht mit",
      profil_p["volume"]["bytes_per_day"]["samples"] == 3)

# --- 2. Regeln: genau eine nicht alarmrelevant ---------------------------
alle, probleme = rules.alle(RULES)
markiert = [r for r in alle if "alarmrelevant" in r]
npeer = next((r for r in alle if r.get("id") == "new_internal_peer"), {})
vol = next((r for r in alle if r.get("id") == "outbound_volume"), {})
check("Regeln geladen, keine kaputt", alle and not probleme, probleme[:1])
check("genau eine Regel markiert", len(markiert) == 1,
      [r.get("id") for r in markiert])
check("new_internal_peer ist die markierte Regel",
      npeer.get("alarmrelevant") is False)
check("new_internal_peer wiegt 0", npeer.get("weight") == 0)
check("Begründung steht im YAML", "kein Vorfall" in
      (npeer.get("begruendung") or ""))
check("outbound_volume vergleicht Tageswerte",
      (vol.get("when") or {}).get("metric") == "bytes_per_day")
check("outbound_volume hat keine absolute Schwelle",
      "min_bytes_per_hour" not in (vol.get("when") or {}))
check("Text nennt den Vergleich", "heute" in (vol.get("text") or "") and
      "üblichen" in (vol.get("text") or ""))

# --- 3. outbound_volume: 3x Median, nicht 1x -----------------------------
MB = 1024 * 1024
regel = {"text": vol.get("text"),
         "when": {"factor": 3}}
profil = {"asset_id": "10.0.0.1", "history_days": 7.5,
          "volume": {"bytes_per_day": {"median": 500 * MB, "samples": 7}}}
reif = {"10.0.0.1": profil}
deckung = {"10.0.0.1": 0.95}

einmal = findings._regel_ratio(regel, [], reif,
                               heute_bytes={"10.0.0.1": 500 * MB},
                               abdeckung=deckung)
dreimal = findings._regel_ratio(regel, [], reif,
                                heute_bytes={"10.0.0.1": 1500 * MB},
                                abdeckung=deckung)
check("1x Median -> kein Befund", einmal == [])
check("3x Median -> ein Befund", len(dreimal) == 1)
text = findings._text(regel, dreimal[0], {}) if dreimal else ""
check("Text nennt heute und üblich", "1,5 GB" in text and "500 MB" in text,
      text)
check("Text nennt das Dreifache", "3-fache" in text, text)
check("Befund ist eine Zeile je Tag",
      dreimal and dreimal[0]["indicator"].startswith("bytes_per_day="))

alt = {"10.0.0.1": {"asset_id": "10.0.0.1", "history_days": 6.9,
                    "volume": {"bytes_per_day": {"median": 500 * MB}}}}
unreif = findings._regel_ratio(regel, [], alt,
                               heute_bytes={"10.0.0.1": 5000 * MB},
                               abdeckung=deckung)
check("unreifes Profil -> kein Befund", unreif == [])
dunkel = findings._regel_ratio(regel, [], reif,
                               heute_bytes={"10.0.0.1": 5000 * MB},
                               abdeckung={"10.0.0.1": 0.89})
check("Abdeckung 0,89 -> kein Befund", dunkel == [])
ohne_profil = findings._regel_ratio(regel, [], {},
                                    heute_bytes={"10.0.0.1": 5000 * MB},
                                    abdeckung={})
check("ohne Profil -> kein Befund", ohne_profil == [])

# --- 4. Alarm-Schreiber wartet auf die Reife -----------------------------
class FakeClient:
    def __init__(self, abdeckung):
        self.abdeckung = abdeckung

    def search(self, index, body):
        if index == "ndr-baseline":
            return {"hits": {"hits": [
                {"_source": {"asset_ip": ip, "data_coverage": deckung}}
                for ip, deckung in self.abdeckung.items()]}}
        return {"hits": {"total": {"value": 0}, "hits": []}}


def konto(aid, tage, level="warn"):
    return {"asset_id": aid, "level": level, "points": 80.0,
            "threshold": 40, "top_contributors": [],
            "profile_maturity_days": tage}


geschrieben = []
_orig_schreib = alerts_from_risk._schreibe_alarm
_orig_letzter = alerts_from_risk._letzter_alarm
_orig_client = alerts_from_risk.client
alerts_from_risk._schreibe_alarm = lambda k, f, sofort=False: (
    geschrieben.append(k.get("asset_id")) or {"asset_id": k.get("asset_id")})
alerts_from_risk._letzter_alarm = lambda aid, stunden=24: None
alerts_from_risk.client = FakeClient({
    "10.0.0.1": 0.95,   # reif
    "10.0.0.2": 0.95,   # 6,9 Tage
    "10.0.0.3": 0.50,   # Abdeckung zu klein
})

ergebnis = alerts_from_risk.ableiten(konten=[
    konto("10.0.0.1", 7.5),
    konto("10.0.0.2", 6.9),
    konto("10.0.0.3", 8.0),
    konto("10.0.0.4", 9.0),   # keine Baseline
])
check("nur das reife Gerät bekommt einen Alarm",
      geschrieben == ["10.0.0.1"], geschrieben)
check("drei Geräte zählen als Lernphase", ergebnis.get("lernphase") == 3,
      ergebnis)

# --- 5. Alarmliste nennt die Lernphase ----------------------------------
class FakeListe:
    def search(self, index, body):
        if index == "ndr-baseline":
            return {"hits": {"hits": [
                {"_source": {"asset_ip": "10.0.0.1", "data_coverage": 0.95}},
                {"_source": {"asset_ip": "10.0.0.2", "data_coverage": 0.95}},
                {"_source": {"asset_ip": "10.0.0.3", "data_coverage": 0.99}},
            ]}}
        if index == "ndr-profiles":
            return {"hits": {"hits": [
                {"_source": {"asset_id": "10.0.0.1", "history_days": 7.5}},
                {"_source": {"asset_id": "10.0.0.2", "history_days": 6.0}},
            ]}}
        return {"hits": {"hits": []}}


_orig_query = detector._query_alerts
_orig_titel = cases._regel_titel
_orig_cases_client = cases.client
cases.client = FakeListe()
cases._REIFE_CACHE.update({"ts": 0.0, "wert": None})
detector._query_alerts = lambda **kw: {"total": 0, "items": []}
cases._regel_titel = lambda: {}
# Die Liste nimmt ihre Zahlen aus `baseline.lage()` - dieselbe

# Rechnung wie /api/baseline/lage, nicht mehr aus `reife.zaehle()`.
_orig_lage = baseline.lage
baseline.lage = lambda: {"bereit": 1, "lernt": 2, "ohne_zuordnung": 0,
                         "gesamt": 3}
r = cases.build_cases()
baseline.lage = _orig_lage
check("Alarmliste trägt bereit/lernt", r.get("reife") ==
      {"bereit": 1, "lernt": 2, "ohne_zuordnung": 0, "gesamt": 3},
      r.get("reife"))

# die Umgebung der Anwendung (t, sprache, text_en usw.).

sys.path.insert(0, HIER)
from _anwendung import env  # noqa: E402

html = env.get_template("alerts.html").render(
    request=types.SimpleNamespace(
        query_params={}, url=types.SimpleNamespace(
            path="/alerts", query="",
            include_query_params=lambda **kw: types.SimpleNamespace(
                path="/alerts", query="lang=" + str(kw.get("lang", "")))),
        state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None)),
    sel_alarm=None, alarm="", sel_severity="", sort="schwere", dir="desc",
    r=r, alarm_seiten={"liste": [], "gesamt": 0}, verlauf=[],
    verwandt={"familie": [], "geraet": []})
flach = " ".join(html.split())
check("Hinweis steht in der Liste", "in der Lernphase" in flach)
check("Hinweis nennt bereit und Lernphase",
      "1 bereit" in flach and "2 in der Lernphase" in flach)

# --- aufräumen -----------------------------------------------------------
alerts_from_risk._schreibe_alarm = _orig_schreib
alerts_from_risk._letzter_alarm = _orig_letzter
alerts_from_risk.client = _orig_client
detector._query_alerts = _orig_query
cases._regel_titel = _orig_titel
cases.client = _orig_cases_client
cases._REIFE_CACHE.update({"ts": 0.0, "wert": None})

print()
for name, ok, info in checks:
    print(("OK   " if ok else "FEHL ") + name + (f"  [{info}]" if info else ""))
sys.exit(0 if all(ok for _, ok, _ in checks) else 1)
