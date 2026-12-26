"""Frische Installation: 404 ist kein Ausfall (Nacharbeit 13.11.)."""
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, HIER)

# main erwartet `static/` relativ zum Arbeitsverzeichnis - das Modul

# wechselt nach ui/ (siehe tests/_anwendung.py).
import _anwendung  # noqa: E402,F401

import main
import system
import wan
from opensearchpy.exceptions import TransportError

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


e404 = TransportError(404, "index_not_found_exception",
                      {"error": {"type": "index_not_found_exception"}})
e503 = TransportError(503, "unavailable", {})

check("main: 404 = fehlender Index", main._missing_index(e404) is True)
check("main: 503 = echter Fehler", main._missing_index(e503) is False)
check("system: 404 = fehlender Index", system.missing_index(e404) is True)
check("system: 503 = echter Fehler", system.missing_index(e503) is False)

leer = system.empty_coverage("noch keine Daten")
check("leere Abdeckung hat die richtigen Felder",
      leer["assets"] == 0 and leer["dns_only"]["count"] == 0 and leer["note"])

schliesse = {"known": False, "open": False}
bekannt = {"known": True, "open": False}
dns_leer = {"queries": 0, "servfail": 0, "share": None, "enough": False}
flow_leer = {"external": 0, "external_recent": 0, "baseline_median": None}

v1 = wan.verdict(schliesse, dns_leer, flow_leer)
check("ohne Daten und ohne UDM-Meldung -> unbekannt", v1["status"] == "unknown",
      v1["cause"])

v2 = wan.verdict(bekannt, dns_leer, flow_leer)
check("mit UDM-Meldung und ohne Daten -> ausgefallen", v2["status"] == "down",
      v2["cause"])

sys.exit(0 if ok else 1)
