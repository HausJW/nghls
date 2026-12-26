""" - Regelseite: Ordnung nach Datenquelle, Marke „nicht ausgewertet", MITRE-Suche."""

import os
import sys

sys.path.insert(0, "/app")
os.environ.setdefault("SETTINGS_FILE", "/tmp/t324_settings.json")

import rules_page as rp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


d = rp.build()
check("Kopfzahl ist die Zahl der Regeln", d["counts"]["gesamt"] == len(d["rows"]),
      d["counts"])
check("Summe der Gruppen = Gesamtzahl",
      sum(g["count"] for g in d["gruppen"]) == d["counts"]["gesamt"],
      [(g["key"], g["count"]) for g in d["gruppen"]])
check("Summe der Familienzähler = Gesamtzahl",
      sum(d["familien_count"].values()) == d["counts"]["gesamt"],
      d["familien_count"])
check("jede Gruppe hat eine Anzahl", all(g["count"] > 0 for g in d["gruppen"]))

sigma = [r for r in d["rows"] if str(r["id"]).startswith("sigma_")]
eigene = [r for r in d["rows"] if not str(r["id"]).startswith("sigma_")]
check("Sigma-Regeln vorhanden", bool(sigma), len(sigma))
check('Sigma-match gilt als ausgewertet',
      bool(sigma) and sigma[0]["ausgewertet"] is True)
check("Sigma mit unbekannter Quelle bleibt markiert",
      rp._ausgewertet({"id": "sigma_x", "type": "match",
                       "source": "assets"}) is False)
check("Sigma mit unbekanntem Typ bleibt markiert",
      rp._ausgewertet({"id": "sigma_x", "type": "threshold",
                       "source": "host"}) is False)
check("Kopfzahlen sind vollstaendig",
      d["counts"]["ausgewertet"] + d["counts"]["nicht_ausgewertet"]
      == d["counts"]["gesamt"], d["counts"])
check('eigene Regel trägt nicht „nicht ausgewertet“',
      all(r["ausgewertet"] for r in eigene
          if r["quelle"] in ("dns", "flow", "syslog", "host")
          and r["status"] != "kaputt"),
      [r["id"] for r in eigene if not r["ausgewertet"]
       and r["quelle"] in ("dns", "flow", "syslog", "host")])
check("Quelle ohne Auswertung ist markiert",
      all(not r["ausgewertet"] for r in d["rows"] if r["quelle"] == "system"))

t = rp.build(q="T1059")
check("Suche T1059 findet Regeln", t["counts_gefiltert"] > 0, t["counts_gefiltert"])
check("alle T1059-Treffer tragen die Technik",
      t["rows"] and all(any(str(m).upper().startswith("T1059")
                            for m in r["mitre"]) for r in t["rows"]))
check("Suche T1059 findet Sigma-Regeln",
      any(str(r["id"]).startswith("sigma_") for r in t["rows"]))

q = rp.build(q="new_domain")
check("Suche nach ID findet die Regel",
      any(r["id"] == "new_domain" for r in q["rows"]), q["counts_gefiltert"])

dns = rp.build(sel_familie="dns")
check("Filter dns zeigt nur dns",
      dns["counts_gefiltert"] > 0
      and all(r["quelle"] == "dns" for r in dns["rows"]), dns["counts_gefiltert"])
check("Filterzähler passt zur Familiensumme",
      dns["counts_gefiltert"] == dns["familien_count"].get("dns", 0),
      (dns["counts_gefiltert"], dns["familien_count"].get("dns")))

sys.exit(0 if ok else 1)
