# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Alarmkopf zeigt das Ereignis, nicht nur die Regel.


Ohne Datenbank: ein Alarm mit Defender-Titel und Rechentext, ein Alarm ohne
Titel. Geprüft werden Kopf, Verlauf, deutsche Schwere und die gerenderte
Seite.
"""
import os
import sys
import types
from zoneinfo import ZoneInfo

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import cases  # noqa: E402
import detector  # noqa: E402

cases.TZ = ZoneInfo("Europe/Berlin")
detector.TZ = cases.TZ

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


def alarm(title, text, risk=914.8, sev="high"):
    return {
        "_id": "a1", "rule": "defender_treffer",
        "rule_name": "Defender hat angeschlagen",
        "title": title, "text": text,
        "severity": sev, "severity_de": cases._sev_de(sev),
        "risk_score": risk, "asset_ip": "192.0.2.67",
        "asset_name": "PC-01",
        "@timestamp": "2026-11-22T12:15:00+01:00",
        "evidence": {},
    }


def fall(alert):
    return {
        "key": "defender_treffer|", "rule_id": "defender_treffer",
        "rule_name": "Defender hat angeschlagen", "count": 1,
        "asset_count": 1, "severity": alert.get("severity", "high"),
        "severity_rank": 4, "score_max": cases._score_wert(alert),
        "first_display": "22.11.2026, 12:15",
        "last_display": "22.11.2026, 12:15",
        "first_seen": alert["@timestamp"], "last_seen": alert["@timestamp"],
        "family_known": False, "family": "", "domains": [],
        "alerts": [alert],
        "devices": [{"ip": "192.0.2.67", "name": "PC-01",
                     "role": "workstation", "count": 1,
                     "severity": "high", "severity_rank": 4,
                     "score_max": cases._score_wert(alert),
                     "first_display": "22.11.2026, 12:15",
                     "last_display": "22.11.2026, 12:15",
                     "alert_ids": ["a1"]}],
    }


# --- Ereignistitel und Kopfzeile ----------------------------------------
a = alarm("PC-01: malware_detected - Microsoft Defender Antivirus hat "
          "Schadsoftware gefunden",
          "914.8 Punkte (Schwelle 50.0 fuer hoch). Auslöser: new_domain.")
c = fall(a)
cases._kopf_daten(c)
check("Titel ist das Ereignis, nicht die Regel",
      c["ereignis_titel"].startswith("PC-01: Malware erkannt"), c)
check("Regel bleibt als Etikett", c["rule_name"] == "Defender hat angeschlagen")
check("Kurz sagt, was passiert ist", c["ereignis_kurz"] == "Malware erkannt",
      c["ereignis_kurz"])
check("Punkte kommen aus risk_score", c["score_max"] == 915, c["score_max"])
check("Ein Ereignis, richtiggebeugt", c["count_text"] == "1 Ereignis",
      c["count_text"])
check("Schwere ist deutsch", c["severity_de"] == "hoch", c["severity_de"])
check("Gerät und Zeit stehen im Kopf",
      c["geraet_text"] == "PC-01" and c["zeit_text"] == "22.11.2026, 12:15")

# --- Verlauf: Ereignis zuerst, Rechnung danach -------------------------
v = cases.verlauf(c)
e = v[0]["eintraege"][0]
check("Verlauf beginnt mit dem Ereignis",
      e["text"].startswith("PC-01: Malware erkannt"), e["text"])
check("Rechnung steht separat", "914.8 Punkte" in e["rechnung"], e["rechnung"])
check("Verlauf-Schwere deutsch", e["severity_de"] == "hoch")

# --- Fallback ohne Titel -------------------------------------------------
fallback = fall(alarm("", "", risk=50.0))
fallback["alerts"][0]["severity_de"] = "hoch"
cases._kopf_daten(fallback)
check("ohne Titel bleibt der Regelname im H2",
      fallback["ereignis_titel"] == "Defender hat angeschlagen",
      fallback["ereignis_titel"])

# --- Seite rendern -------------------------------------------------------
import jinja2  # noqa: E402

# GEMESSEN 03.12. - Die Vorlage nutzt text_en, system_en, title_en

# und rule_en. Diese Filter registriert die Anwendung in ui/main.py:
#     templates.env.filters["text_en"] = texte_en.alarm
#     ...
# Der Test baute sich eine EIGENE, nackte jinja2-Umgebung. Dort ist kein
# Filter bekannt, alerts.html bricht mit
#     TemplateAssertionError: No filter named 'text_en'
# und der ganze Test kommt nie zum Rechnen.
#
# Fix: dieselben Filter hier registrieren - aber die FUNKTIONEN aus der
# Anwendung nehmen, nicht nachgebaute. Sonst prueft der Test eine andere
# Uebersetzung als die, die der Nutzer liest.
import texte_en  # noqa: E402

class _Url:
    """: genug URL fuer die Sprachumschaltung.


    _sprache.html baut die Links mit include_query_params(lang=…). Die
    Attrappe braucht nur diese eine Methode und `path`.
    """

    def __init__(self, pfad, params=None):
        self.path = pfad
        self._params = dict(params or {})

    def include_query_params(self, **neu):
        return _Url(self.path, {**self._params, **neu})

    def __str__(self):
        if not self._params:
            return self.path
        return self.path + "?" + "&".join(f"{k}={v}"
                                          for k, v in self._params.items())


env = jinja2.Environment(loader=jinja2.FileSystemLoader(
    os.path.join(UI, "templates")), autoescape=True)
env.filters["text_en"] = texte_en.alarm
env.filters["system_en"] = texte_en.system_text
env.filters["title_en"] = texte_en.title
env.filters["wan_en"] = texte_en.wan_label
env.filters["wan_cause_en"] = texte_en.wan_cause
env.filters["rule_en"] = (
    lambda default, rid=None: texte_en.rule_title(rid, default))

# Nach den Filtern fehlten die GLOBALS. alerts.html ruft beim

# ERSTEN Zeichen `sprache()` (für <html lang=…>), danach t() an vielen
# Stellen. Ohne sie bricht das Rendern mit
#     UndefinedError: 'sprache' is undefined.
# Die Anwendung setzt sie in ui/main.py. Hier dieselben Funktionen aus i18n.
import i18n  # noqa: E402

env.globals.update(
    t=i18n.t,
    t_daten=i18n.t_daten,
    sprache=i18n.lang,
    ist_en=i18n.ist_en,
    zahl=i18n.zahl,
    js_locale=i18n.js_locale,
    nghls_version="test",
)

alarm_seiten = {"liste": [a], "seite": 1, "seiten": 1, "gesamt": 1,
                "von": 1, "bis": 1}
html = env.get_template("alerts.html").render(
    request=types.SimpleNamespace(
        query_params={}, url=_Url("/alerts"),
        state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None)),
    r={"cases": [], "case_count": 0, "total_alerts": 1, "sort": "zeit",
       "dir": "desc"},
    sel_severity="", sel_alarm=c, alarm="defender_treffer|",
    sort="zeit", dir="desc", alarm_seiten=alarm_seiten,
    verlauf=v, verwandt={"familie": [], "geraet": []})
flach = " ".join(html.split())
check("H2 nennt das Ereignis",
      "PC-01: Malware erkannt - Microsoft Defender Antivirus" in flach)
check("Regel steht darüber als Etikett", "alarm-regel" in flach
      and "Defender hat angeschlagen" in flach)
check("Kopf sagt 1 Ereignis, nicht 1 Ereignisse",
      "1 Ereignis" in flach and "1 Ereignisse" not in flach)
check("Badge ist deutsch", "hoch" in flach and ">high<" not in flach)
check("Begründung steht im Kopf", "915 Punkte" in flach)
check("Verlauf: Ereignis vor Rechnung",
      flach.find("Malware erkannt") < flach.find("914.8 Punkte"))

c_fallback = fall(alarm("", "", risk=50.0))
cases._kopf_daten(c_fallback)
html_f = env.get_template("alerts.html").render(
    request=types.SimpleNamespace(
        query_params={}, url=_Url("/alerts"),
        state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None)),
    r={"cases": [], "case_count": 0, "total_alerts": 1, "sort": "zeit",
       "dir": "desc"},
    sel_severity="", sel_alarm=c_fallback, alarm="defender_treffer|",
    sort="zeit", dir="desc", alarm_seiten=alarm_seiten,
    verlauf=[], verwandt={"familie": [], "geraet": []})
flach_f = " ".join(html_f.split())
check("Fallback zeigt den Regelnamen im H2",
      "Defender hat angeschlagen" in flach_f)

print()
for name, ok, info in checks:
    print(("OK   " if ok else "FEHL ") + name + (f"  [{info}]" if info else ""))
sys.exit(0 if all(ok for _, ok, _ in checks) else 1)
