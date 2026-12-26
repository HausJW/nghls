""" Oberflaeche - Zustand statt Behauptung.


Drei Zustaende: gespeichert -> wartet auf Daten -> liefert. "Eingerichtet"
erst, wenn Geraete oder Ereignisse da sind; eine Adresse in der Datei
allein ist noch kein Beweis.
"""
import sys
import time

sys.path.insert(0, "/src/ui")

import sources_page as sp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


JETZT = time.time()

# --- 1) Datei-Frische ---------------------------------------------------
sp._datei_zeit = lambda: JETZT
check("gerade geschrieben gilt als frisch", sp._frisch_gespeichert() is True)
sp._datei_zeit = lambda: JETZT - 3600
check("vor einer Stunde ist nicht frisch",
      sp._frisch_gespeichert() is False)
sp._datei_zeit = lambda: None
check("ohne Datei keine Frische", sp._frisch_gespeichert() is False)

# --- 2) Die drei Zustaende ---------------------------------------------
check("Ereignisse -> liefert", sp._zustand_quelle(12, 0, True) == "liefert")
check("Geraete -> liefert", sp._zustand_quelle(0, 3, True) == "liefert")
check("nichts eingetragen -> leer",
      sp._zustand_quelle(0, 0, False) == "leer")
sp._datei_zeit = lambda: JETZT
check("frisch gespeichert, keine Daten -> gespeichert",
      sp._zustand_quelle(0, 0, True) == "gespeichert")
sp._datei_zeit = lambda: JETZT - 3600
check("laenger gespeichert, keine Daten -> wartet",
      sp._zustand_quelle(0, 0, True) == "wartet")

# --- 3) Detailseite nutzt denselben Zustand ----------------------------
sp._geraete = lambda kind: []
sp.transporte_fuer = lambda kind, pfad=None: {"syslog"}
sp.load_sources = lambda: ({"udm": ["10.0.0.1"]}, {})
sp._datei_zeit = lambda: JETZT
d = sp.quelle_daten("udm")
check("Detail: gespeichert", d["zustand"] == "gespeichert", d["zustand"])
check("Detail: wartende Adresse steht in der Tabelle",
      d["geraete"] and d["geraete"][0].get("wartet") is True, d["geraete"])

sp._datei_zeit = lambda: JETZT - 3600
check("Detail: wartet", sp.quelle_daten("udm")["zustand"] == "wartet")

sp._geraete = lambda kind: [{"ip": "10.0.0.1", "events": 4, "alter_s": 5}]
check("Detail: liefert -> ok", sp.quelle_daten("udm")["zustand"] == "ok")

sp._geraete = lambda kind: []
sp.load_sources = lambda: ({}, {})
check("Detail: leer", sp.quelle_daten("udm")["zustand"] == "leer")

sys.exit(0 if ok else 1)
