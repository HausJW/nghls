""" - der Bericht ist ein Bericht: Urteil, Kacheln, Grafiken, Empfehlungen.


Ohne Datenbank: `_html` bekommt feste Daten. Geprueft wird, was im Kopf steht,
dass die Grafiken inline sind und dass eine fehlende Quelle nicht als Null
durchgeht.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/app")
os.environ.setdefault("SETTINGS_FILE", "/tmp/t341_settings.json")

import berichte  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


jetzt = datetime(2026, 12, 2, 14, 0, tzinfo=timezone.utc)
von, bis = jetzt - timedelta(hours=24), jetzt
quellen = [
    {"name": "Assets", "index": "ndr-assets", "feld": "last_seen",
     "zuletzt": jetzt, "alter_h": 0.1, "frisch": True},
    {"name": "Ereignisse", "index": "ndr-findings", "feld": "ts",
     "zuletzt": jetzt, "alter_h": 0.1, "frisch": True},
    {"name": "Alarme", "index": "ndr-alerts", "feld": "@timestamp",
     "zuletzt": jetzt, "alter_h": 0.1, "frisch": True},
    {"name": "Scan-Läufe", "index": "ndr-scan-jobs", "feld": "zeitpunkt",
     "zuletzt": jetzt - timedelta(hours=112), "alter_h": 112.0, "frisch": False},
]
geraete = {"gesamt": 170, "mit_paketen": 8, "mit_agent": 11, "mit_exposition": 7,
           "ohne_paketdaten": [{"ip": "10.0.0.5", "name": "nas", "rolle": "nas"}],
           "ohne_paketdaten_total": 162,
           "ohne_agent": [{"ip": "10.0.0.6", "name": "win11", "rolle": "laptop"}],
           "ohne_agent_total": 35}
neu = {"neu_geraete": [{"name": "neu", "ip": "10.0.0.9", "seit": jetzt}],
       "neu_total": 1, "kev": [], "kev_total": 0,
       "alarme": [{"zeit": jetzt, "asset": "10.0.0.5", "regel": "r",
                   "titel": "T", "schwere": "high", "status": "open"}],
       "alarm_total": 5,
       "nach_schwere": [("high", 1), ("medium", 4)],
       "assets_frisch": True, "alarme_frisch": True,
       "assets_alter": 0.1, "alarme_alter": 0.1}
risiken = [{"ip": "10.0.0.5", "name": "nas", "rolle": "nas", "punkte": 58.8,
            "stufe": "warn", "zeit": jetzt,
            "satz": "3 KEV-Treffer und 10 Auffälligkeiten",
            "belege": [{"teil": "schwachstellen", "text": "CVE-2026-1",
                        "punkte": 20}]}]
getan = {"freigaben": [], "behoben": [], "behoben_total": 0}
offen = [{"art": "kev", "geraet": "nas", "n": 3},
         {"art": "alarme", "n": 124, "geraet": "-"}]
kennzahlen = {"offene_alarme": {"gesamt": 124,
                                "schwere": {"high": 41, "medium": 81,
                                            "info": 1, "low": 1}},
              "neue_geraete": 1, "schwach_offen": 3175, "kev_offen": 103,
              "assets": 170, "mit_agent": 11, "mit_paketen": 8,
              "mit_exposition": 7}
verlauf = [{"tag": f"2026-11-{d:02d}", "gesamt": d % 5,
            "schwere": {"high": 1, "medium": d % 4}} for d in range(19, 31)]
verlauf += [{"tag": "2026-12-01", "gesamt": 58, "schwere": {"high": 23, "medium": 35}},
            {"tag": "2026-12-02", "gesamt": 51, "schwere": {"high": 17, "medium": 34}}]


def bauen(spr="de", k=None, n=None, q=None, u=None, g=None):
    return berichte._html(
        "bericht-test", jetzt, von, bis, "lückenhaft", q or quellen, geraete,
        n or neu, risiken, getan, offen, kennzahlen=k or kennzahlen,
        verlauf=verlauf, urteil=u, grund=g, empfaenger="ops@example.org", spr=spr)


doc = bauen(u="angespannt")
kopf = doc[:doc.index("Was ist passiert")]

check("Kopf trägt das Urteil", "Lage: angespannt" in kopf, kopf.count("Lage:"))
check("vier Kacheln", doc.count('class="kachel"') == 4, doc.count('class="kachel"'))
check("mindestens drei Grafiken", doc.count("<svg") >= 3, doc.count("<svg"))
check("Was ist passiert steht vor den Tabellen",
      doc.index("Was ist passiert") < doc.index("Was ist zu tun")
      < doc.index("Anhang A"), "Reihenfolge")
check("Empfehlungen mit Gerät und Priorität",
      'class="prio prio-hoch"' in doc and "nas" in doc)
check("Anhang mit Quellenlage und Geräten ohne Daten",
      "Anhang A" in doc and "Ohne Paketdaten" in doc)
check("keine Skripte", "<script" not in doc)
check("keine externen Adressen", "http://" not in doc and "https://" not in doc)
check("A4 und Seitenumbrüche", "@page" in doc and "break-before: page" in doc)
check("Sprache im html", '<html lang="de">' in doc)
check("Einzahl richtig", "1 neues Gerät" in kopf and "Ein Gerät kam neu hinzu." in doc)
check("keine Platzhalter-Pluralformen", "Gerät(e)" not in doc and "Quelle(n)" not in doc)

ohne = bauen(n={**neu, "alarme_frisch": False, "assets_frisch": False},
             k={**kennzahlen, "offene_alarme": None, "assets": None,
                "neue_geraete": None, "mit_agent": None, "mit_paketen": None,
                "mit_exposition": None})
kopf_ohne = ohne[:ohne.index("Was ist passiert")]
check("ohne frische Quelle steht es im Kopf",
      "Quelle" in kopf_ohne and "keine Daten" in kopf_ohne, kopf_ohne[-260:])
check("ohne Daten keine erfundene Null", "keine Daten" in ohne and
      "unbekannt, nicht null" in ohne)

en = bauen(spr="en")
kopf_en = en[:en.index("What happened")]
check("englischer Kopf", "State:" in kopf_en and "Open alerts" in kopf_en)
check("englische Abschnitte", "What to do" in en and "Appendix A" in en)

u_ruhig = berichte._urteil({"offene_alarme": {"gesamt": 0, "schwere": {}},
                            "neue_geraete": 0, "kev_offen": 0, "assets": 170},
                           quellen)
check("ruhig nur bei frischen Quellen", u_ruhig == "angespannt", u_ruhig)
u_krit = berichte._urteil(kennzahlen, quellen)
check("hohe offene Alarme sind kritisch", u_krit == "kritisch", u_krit)

sys.exit(0 if ok else 1)
