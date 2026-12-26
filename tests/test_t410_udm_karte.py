""" - UDM-Karte: Adresse schreiben, Syslog und IPFIX getrennt messen.


Bisher hatte die Karte nur den AP-Filter; `udm:` landete nie in
sources.yaml, und der Test wartete nur auf eine Syslog-Zeile. Wer nur
NetFlow eingerichtet hatte, sah dauerhaft "wartet".
"""
import asyncio
import sys
import urllib.parse

sys.path.insert(0, "/src/ui")

import sources_page as sp
import system

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


class FakeClient:
    def __init__(self, sys_n=0, flow_n=0):
        self.sys_n, self.flow_n = sys_n, flow_n
        self.abfragen = []

    def count(self, index=None, body=None):
        self.abfragen.append((index, body))
        return {"count": self.sys_n if index == system.SYSLOG_INDEX
                else self.flow_n}


class Req:
    def __init__(self, form):
        self._form = form

    async def form(self):
        return self._form


# --- 1) Beide Wege getrennt messen --------------------------------------
fake = FakeClient(3, 128)
system.client = fake
sys_n, flow_n = sp._udm_test("10.0.0.1")
check("Syslog und IPFIX getrennt gezaehlt", (sys_n, flow_n) == (3, 128),
      (sys_n, flow_n))
indices = [i for i, _ in fake.abfragen]
check("zwei getrennte Abfragen", indices == [system.SYSLOG_INDEX,
                                             system.FLOW_INDEX], indices)
quelle = fake.abfragen[1][1]
import json
check("IPFIX fragt den Exporteur",
      '"exporter_ip": "10.0.0.1"' in json.dumps(quelle))
check("beide fragen 60 Sekunden",
      all("now-60s" in json.dumps(b) for _, b in fake.abfragen))

check("nur IPFIX: Syslog fehlt, IPFIX laeuft",
      sp._udm_test_satz(0, 128)
      == "Syslog: keine Zeile seit 60 s · IPFIX: 128 Flows seit 60 s",
      sp._udm_test_satz(0, 128))
check("beidewege gruen",
      sp._udm_test_satz(12, 1) == "Syslog: 12 Zeilen seit 60 s · IPFIX: 1 Flow seit 60 s",
      sp._udm_test_satz(12, 1))
check("nicht messbar wird gesagt",
      "nicht messbar" in sp._udm_test_satz(None, 5))

block = sp._udm_block(["10.0.20.1"], ["10.0.20.21"])
check("Block zeigt udm und unifi-ap",
      block == "udm:\n  - 10.0.20.1\nunifi-ap:\n  - 10.0.20.21", block)
check("leere Karte hat einen ehrlichen Block",
      sp._udm_block([], []) == "(kein Eintrag)")

# --- 2) Speichern schreibt udm: und laesst andere Quellen stehen --------
DATEN = {"ipfix": ["10.0.20.54"], "synology": ["10.0.20.215"]}
gespeichert = {}
sp.load_sources = lambda: (dict(DATEN), {})
sp.save_sources = lambda d, pfad=None, transporte=None: gespeichert.update(d)
gemerkt = {}
sp.einrichtung_mod.pruefung_merken = lambda n, o, s, zustand=None: gemerkt.update(
    {n: {"ok": o, "satz": s, "zustand": zustand}})

FORM = {"adresse": "10.0.20.1",
        "ap_filter": "10.0.20.21\n10.0.20.22", "aktion": "speichern"}
antwort = asyncio.run(sp.sources_karte(Req(FORM), "udm"))
ziel = urllib.parse.unquote(antwort.headers.get("location", ""))
check("udm: steht in sources.yaml",
      gespeichert.get("udm") == ["10.0.20.1"], gespeichert)
check("unifi-ap: steht daneben",
      gespeichert.get("unifi-ap") == ["10.0.20.21", "10.0.20.22"])
check("andere Quellen bleiben", gespeichert.get("ipfix") == ["10.0.20.54"]
      and gespeichert.get("synology") == ["10.0.20.215"])
check("Meldung zeigt den geschriebenen Block",
      "geschrieben: udm:" in ziel and "10.0.20.1" in ziel, ziel)
check("Meldung nennt beide Wege",
      "Syslog:" in ziel and "IPFIX:" in ziel, ziel)
check("Pruefung gemerkt", gemerkt.get("udm", {}).get("zustand") == "ok",
      gemerkt)

# --- 3) Nur IPFIX: die Meldung sagt, dass Syslog fehlt -------------------
system.client = FakeClient(0, 128)
gespeichert.clear()
antwort = asyncio.run(sp.sources_karte(
    Req({"adresse": "10.0.20.1", "ap_filter": "",
         "aktion": "speichern"}), "udm"))
ziel = urllib.parse.unquote(antwort.headers.get("location", ""))
check("nur IPFIX: Syslog fehlt, kein 'wartet'",
      "Syslog: keine Zeile seit 60 s" in ziel
      and "IPFIX: 128 Flows seit 60 s" in ziel, ziel)
check("Daten da: Pruefung ok, Meldung nennt die Luecke",
      gemerkt.get("udm", {}).get("ok") is True)
check("Block bleibt ohne APs", "unifi-ap" not in ziel, ziel)

# --- 4) Leeres Adressfeld loescht den Block nicht ungefragt -------------
sp.load_sources = lambda: ({"udm": ["10.9.9.9"]}, {})
gespeichert.clear()
asyncio.run(sp.sources_karte(Req({"adresse": "", "ap_filter": "",
                                  "aktion": "speichern"}), "udm"))
check("leeres Feld behaelt den vorhandenen Block",
      gespeichert.get("udm") == ["10.9.9.9"], gespeichert)

# --- 5) Erster Kontakt: unbekannter Exporteur wird vorlaeufig erkannt --
class FakeSearch:
    def __init__(self, sys_buckets, flow_buckets):
        self.sys_b = sys_buckets
        self.flow_b = flow_buckets
        self.abfragen = []

    def search(self, index=None, body=None):
        self.abfragen.append(index)
        buckets = (self.sys_b if index == "ndr-syslog" else self.flow_b)
        return {"aggregations": {"g": {"buckets": buckets}}}


sp.sources_api.client = FakeSearch(
    [{"key": "10.0.0.2", "doc_count": 9}],
    [{"key": "10.0.0.2", "doc_count": 4812},
     {"key": "10.0.0.1", "doc_count": 7}])
vor = sp._udm_unbekannt({"udm": ["10.0.0.1"]})
check("unbekannter Exporteur mit beiden Zahlen",
      len(vor) == 1 and vor[0]["ip"] == "10.0.0.2"
      and vor[0]["flows"] == 4812 and vor[0]["syslog"] == 9, vor)
check("konfigurierte Adresse ist keine vorlaeufige Quelle",
      all(v["ip"] != "10.0.0.1" for v in vor), vor)
check("beide Sendewege werden gefragt",
      sp.sources_api.client.abfragen == ["ndr-syslog", "ndr-flow"],
      sp.sources_api.client.abfragen)

sys.exit(0 if ok else 1)
