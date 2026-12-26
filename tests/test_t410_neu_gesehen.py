"""/ - „Neu gesehen": Absender, Zahlen, zwei Knoepfe.


Die Zeile lautet wie im Auftrag:

  10.0.20.1   IPFIX 2055   4.812 Flows   Syslog erkannt als UniFi
              [ als UDM übernehmen ]   [ ignorieren ]

Konfigurierte und ignorierte Adressen tauchen nicht auf.
"""
import os
import sys
import tempfile

sys.path.insert(0, "/src/ui")

import sources_page as sp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


FLOW = [{"key": "10.0.20.1", "doc_count": 4812},
        {"key": "10.0.20.54", "doc_count": 99}]
SYS = [{"key": "10.0.20.1", "doc_count": 9,
        "letzter": {"value_as_string": "2026-12-05T14:22:33+00:00"}},
       {"key": "10.0.20.99", "doc_count": 3,
        "letzter": {"value_as_string": "2026-12-05T13:00:00+00:00"}}]


class FakeClient:
    def search(self, index=None, body=None):
        if index == "ndr-flow":
            return {"aggregations": {"g": {"buckets": FLOW}}}
        if (body or {}).get("size") == 0:
            return {"aggregations": {"g": {"buckets": SYS}}}
        ip = ""
        for f in ((body or {}).get("query", {}).get("bool", {})
                  .get("filter") or []):
            if "term" in f and "source_ip" in f["term"]:
                ip = f["term"]["source_ip"]
        msg = ("UniFi Dream Machine" if ip == "10.0.20.1"
               else "linux sshd session")
        return {"hits": {"hits": [{"_source": {"message": msg}}]}}


sp.sources_api.client = FakeClient()
sp.load_sources = lambda: ({"ipfix": ["10.0.20.54"]}, {})

# Ignorierdatei in ein temporaeres Verzeichnis legen.
tmp = tempfile.mkdtemp(prefix="nghls-neu-")
sp.YAML_PATH = os.path.join(tmp, "sources.yaml")

neu = sp._neu_gesehen()
nach = {n["ip"]: n for n in neu}
check("konfigurierte Adresse fehlt", "10.0.20.54" not in nach, list(nach))
check("unbekannter Exporteur erscheint", "10.0.20.1" in nach, list(nach))
check("Flows und Syslog gezaehlt",
      nach["10.0.20.1"]["flows"] == 4812
      and nach["10.0.20.1"]["syslog"] == 9, nach.get("10.0.20.1"))
check("UniFi wird erkannt", nach["10.0.20.1"]["unifi"] is True)
check("letzter Eingang dabei",
      nach["10.0.20.1"]["letzter"] == "2026-12-05T14:22",
      nach["10.0.20.1"].get("letzter"))
check("Nicht-UniFi bleibt ohne Marke",
      nach["10.0.20.99"]["unifi"] is False, nach.get("10.0.20.99"))
check("nach Volumen sortiert",
      neu[0]["ip"] == "10.0.20.1", [n["ip"] for n in neu])

# --- Ignorieren --------------------------------------------------------
sp._ignoriere("10.0.20.1")
neu = sp._neu_gesehen()
check("ignorierte Adresse verschwindet",
      all(n["ip"] != "10.0.20.1" for n in neu), [n["ip"] for n in neu])
check("Ignorierliste ist dauerhaft",
      "10.0.20.1" in sp._ignoriert())
sp._ignoriere("10.0.20.1")
check("doppeltes Ignorieren bleibt eindeutig",
      sorted(sp._ignoriert()).count("10.0.20.1") == 1)

r = sp.sources_ignorieren(ip="10.0.20.99")
check("Ignorieren leitet mit Anker zurueck",
      getattr(r, "status_code", None) == 303
      and "#neu-gesehen" in r.headers.get("location", ""),
      getattr(r, "headers", {}).get("location"))
check("auch 99 ist jetzt ignoriert", "10.0.20.99" in sp._ignoriert())
check("Liste ist leer", sp._neu_gesehen() == [])

# --- UniFi-Erkennung direkt -------------------------------------------
check("UniFi-Hinweis erkannt", sp._unifi_erkannt("10.0.20.1") is True)
check("kein UniFi-Hinweis bei anderem Absender",
      sp._unifi_erkannt("10.0.20.99") is False)

sys.exit(0 if ok else 1)
