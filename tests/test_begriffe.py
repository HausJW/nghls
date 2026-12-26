# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""/ - ein Begriff, ein Navigationseinstieg, Ereignisse im Alarm.


Prüft die sichtbaren Texte, die Navigation, die Ereignis-Seiten und das
25er-Blättern. Kein Netz, keine Datenbank.
"""
import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import i18n  # noqa: E402

import detector  # noqa: E402

TPL = os.path.join(HIER, "..", "ui", "templates")

# die Umgebung der Anwendung (t, sprache, text_en usw.).

sys.path.insert(0, HIER)
from _anwendung import env  # noqa: E402


def lies(name):
    with open(os.path.join(TPL, name), encoding="utf-8") as f:
        return f.read()


checks = []

# --- Navigation: genau ein Einstieg --------------------------------------
nav = lies("_nav.html")
checks += [
    ("Navigation verlinkt /alerts", nav.count('href="/alerts"') == 1),
    ("Navigation verlinkt /findings nicht", 'href="/findings"' not in nav),
    ("kein Befunde in der Navigation", "Befunde" not in nav),
    ("kein Fälle in der Navigation", "Fälle" not in nav),
]

# --- Keine sichtbaren Fall-Texte in Vorlagen ---------------------------
vorlagen = " ".join(lies(n) for n in os.listdir(TPL) if n.endswith(".html"))
checks += [
    ("keine Fälle in Vorlagen", "Fälle" not in vorlagen),
    ("kein Fall erledigt in Vorlagen", "Fall erledigt" not in vorlagen),
    ("kein Fall nicht gefunden in Vorlagen",
     "Fall nicht gefunden" not in vorlagen),
]

# --- Seiten: Ereignisse statt Befunde ------------------------------------
findings = lies("findings.html")
detail = lies("finding_detail.html")
checks += [
    ("/findings heißt Ereignisse",
     "<h2>{{ t('findings.title'" in findings
     and i18n.DE.get("findings.title", "").startswith("Ereignisse")),
    ("/findings hat den Rückweg zu den Alarmen",
     'href="/alerts"' in findings
     and "← {{ t('nav.alerts') }}" in findings
     and i18n.DE.get("nav.alerts") == "Alarme"),
    ("Ereignis-Detail heißt Ereignis",
     "{{ t('common.event') }}" in detail
     and i18n.DE.get("common.event") == "Ereignis"
     and "← {{ t('nav.events') }}" in detail
     and i18n.DE.get("nav.events") == "Ereignisse"),
    ("kein Befunde auf der Rohliste", "Befunde" not in findings),
    ("kein Befund im Detail", "Befund" not in detail),
]

# --- Alarmliste: Link auf die Rohliste, geglättete Sprache --------------
alerts = lies("alerts.html")
checks += [
    ("Alarmliste verlinkt alle Ereignisse",
     'href="/findings"' in alerts
     and i18n.DE.get("alerts.all_events") == "alle Ereignisse"),
    ("Kopfzeile bündelt statt fasst zusammen",
     "aus" in i18n.DE.get("alerts.title", "")
     and "Ereignissen" in i18n.DE.get("alerts.title", "")),
    ("Alarm-Ereignisse kommen aus der Seitensicht",
     "alarm_seiten.liste" in alerts),
    ("Blättern ist vorhanden", "alarm_seiten.seite" in alerts
     and "alarm_seiten.seiten" in alerts),
]

# --- 25er-Blättern -------------------------------------------------------
seiten = detector._seiten(list(range(60)), 2)
checks += [
    ("60 Ereignisse = 3 Seiten", seiten["seiten"] == 3),
    ("Seite 2 hat 25 Einträge", len(seiten["liste"]) == 25
     and seiten["liste"][0] == 25 and seiten["liste"][-1] == 49),
    ("Bereich 26-50 von 60", (seiten["von"], seiten["bis"], seiten["gesamt"])
     == (26, 50, 60)),
    ("Seite 99 wird begrenzt", detector._seiten(list(range(60)), 99)["seite"] == 3),
    ("leere Liste bleibt Seite 1", detector._seiten([], 4)["seite"] == 1),
]

# --- Gruppen-Ansicht rendern: 25 Zeilen, Pager --------------------------
tpl = env.get_template("alerts.html")


# die Anwendungsumgebung rendert den Sprachumschalter, der

# `request.url.include_query_params()` aufruft. Der Fake muss das können.
def _url(pfad="/alerts"):
    return types.SimpleNamespace(
        path=pfad, query="",
        include_query_params=lambda **kw: types.SimpleNamespace(
            path=pfad, query="lang=" + str(kw.get("lang", ""))))


class Req:
    url = _url()
    state = types.SimpleNamespace()
    query_params = {}


evs = [{"_id": f"a{i}", "time_display": "21.11. 10:00", "rule_short": "r",
        "rule": "r", "familie": "netz", "severity": "high",
        "text": "Testtext", "asset_name": "PC", "asset_ip": "10.0.0.1"}
       for i in range(25)]
sel = {"rule_name": "Neue interne Verbindung", "rule_id": "r",
       "family_known": True, "family": "example.org", "count": 60,
       "asset_count": 2, "first_display": "14.11. 08:00",
       "last_display": "21.11. 11:00", "severity": "high", "score_max": 90,
       "severity_de": "hoch", "ereignis_titel": "PC: Testtext",
       "ereignis_kurz": "Neue interne Verbindung",
       "geraet_text": "2 Geräte",
       "zeit_text": "14.11. 08:00 - 21.11. 11:00",
       "count_text": "60 Ereignisse", "fremd_severity": "",
       "alerts": evs, "key": "r|example.org",
       "devices": [{"ip": "10.0.0.1", "name": "PC", "role": "server",
                    "count": 30, "first_display": "14.11. 08:00",
                    "last_display": "21.11. 11:00", "severity": "high",
                    "severity_de": "hoch", "alert_ids": ["a1", "a2"]}]}
alarm_seiten = {"liste": evs, "seite": 2, "seiten": 3, "gesamt": 60,
                "von": 26, "bis": 50}
verlauf = [{"fenster": "21.11., 14:00-15:00", "eintraege": [
    {"anzahl": 2, "erst": "14:02", "letzt": "14:57", "geraet": "PC",
     "asset_ip": "10.0.0.1", "regel": "Neue interne Verbindung",
     "text": "Testtext", "rechnung": "90 Punkte (Schwelle 40).",
     "severity": "high", "severity_de": "hoch",
     "evidence": {"a": 1}}]}]
verwandt = {"familie": [], "geraet": []}
html = tpl.render(request=Req(), r={"cases": [], "case_count": 0,
                                    "total_alerts": 0, "sort": "zeit",
                                    "dir": "desc"},
                  sel_severity="", sel_alarm=sel, alarm="r|example.org",
                  sort="zeit", dir="desc", alarm_seiten=alarm_seiten,
                  verlauf=verlauf, verwandt=verwandt)
checks += [
    ("Gruppe zeigt 25 Ereignis-Zeilen", html.count("öffnen →") == 25),
    ("Gruppe zeigt Textspalte", "Testtext" in html),
    ("Gruppe blättert 26-50 von 60",
     "26-50 von 60" in " ".join(html.split())
     and "Seite 2 von 3" in html),
    ("Kopf nennt Geräte und Ereignisse",
     "2 Geräte" in " ".join(html.split())
     and "60 Ereignisse" in " ".join(html.split())),
    ("Verlauf fasst Wiederholungen zusammen", "2×" in html
     and "erstmals 14:02" in html),
    ("Betroffene Geräte stehen da", "Betroffene Geräte" in html),
]

# --- Quelltexte: keine sichtbaren alten Begriffe in Antworten -----------
def py(name):
    with open(os.path.join(HIER, "..", "ui", name), encoding="utf-8") as f:
        return f.read()


checks += [
    ("api/findings spricht von Ereignissen",
     "Befunde" not in py("api.py").split("def api_findings")[1][:600]),
    ("Assistent zählt Ereignisse",
     "Befund(e)" not in py("assistant.py")),
    ("Bericht: Behobene Ereignisse, nicht Befunde",
     "Behobene Ereignisse" in py("berichte.py")
     and "Behobene Befunde" not in py("berichte.py")),
    ("Erledigen schreibt Alarm erledigt",
     'note="Alarm erledigt"' in py("actions.py")),
    ("API-Fehler heißt Alarm", "Fall nicht gefunden" not in py("cases.py")),
    ("Dashboard-KPI sagt Regel-Ereignisse",
     "Regel-Ereignisse" in i18n.DE.get("index.kpi.findings", "")),
    ("Trend zählt Ereignisse aus ndr-findings",
     'index="ndr-findings"' in py("main.py")),
]

# --- Schmale Ansicht bricht um -------------------------------------------
with open(os.path.join(HIER, "..", "ui", "static", "style.css"),
          encoding="utf-8") as f:
    css = f.read()
checks.append(("Kopfzeile bricht um", ".kopf-zeile" in css
               and "flex-wrap:wrap" in css))

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
