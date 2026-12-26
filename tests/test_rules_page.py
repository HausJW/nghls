"""Regelseite: Laden, Abschalten, Herkunft - ohne Neustart.


: Die Zahlen standen fest (12 Regeln, alle aktiv). Der Bestand ist

seitdem gewachsen und enthält absichtlich abgeschaltete Regeln. Geprüft wird
jetzt die Wirkung: eine Regel weniger, dann wieder eine mehr.
"""
import os
import sys

sys.path.insert(0, "/app")
os.environ["SETTINGS_FILE"] = "/tmp/rules_page_test.json"
try:
    os.remove("/tmp/rules_page_test.json")
except OSError:
    pass

import rules_page
import rules

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


data = rules_page.build()
gesamt = data["counts"]["gesamt"]
aktiv = data["counts"]["aktiv"]
check("Regeln geladen", gesamt > 0, data["counts"])
check("keine kaputte Regel", data["counts"]["kaputt"] == 0)
check("aktive Regeln vorhanden", aktiv > 0, data["counts"])
check("Summe der Zeilen passt", len(data["rows"]) == gesamt)

# Eine aktive Regel mit Standardherkunft nehmen - abgeschaltete Regeln
# stehen bereits in der Datei und ließen sich nicht sinnvoll umschalten.
erste = next(r for r in data["rows"]
             if r["aktiv"] and r["herkunft"] == "default")
check("Regel-ID ohne Dateinummer", not erste["id"][0].isdigit(), erste["id"])

ok_set, grund = rules_page._set(erste["id"], False)
check("Abschalten akzeptiert", ok_set, grund)
check("ist_aktiv respektiert die Datei", rules.ist_aktiv(erste["id"]) is False)

data2 = rules_page.build()
check("Seite zählt eine weniger", data2["counts"]["aktiv"] == aktiv - 1,
      data2["counts"])
zeile = [r for r in data2["rows"] if r["id"] == erste["id"]][0]
check("Herkunft jetzt file", zeile["herkunft"] == "file", zeile["herkunft"])

rules_page._set(erste["id"], True)
check("Einschalten wirkt", rules.ist_aktiv(erste["id"]) is True)

ok_set, grund = rules_page._set("gibt-es-nicht", False)
check("unbekannte Regel abgelehnt", ok_set is False, grund)

sys.exit(0 if ok else 1)
