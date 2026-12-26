""" - Adresse, Geräteart und Transport sind drei Dinge.


Der Abschnitt `ipfix:` hiess "diese Adresse exportiert Flows" - der
Collector las daraus "jeder Verkehr dieser Adresse ist ipfix". Syslog der
UDM wurde so als `ipfix` beschriftet (9.533 Zeilen), und dieselbe
Tatsache hatte drei Antworten.
"""
import asyncio
import importlib.util
import os
import sys
import tempfile

sys.path.insert(0, "/src/ui")
sys.path.insert(0, "/src/dienste/collector")

import sources_page as sp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


class Req:
    def __init__(self, form):
        self._form = form

    async def form(self):
        return self._form


TMP = tempfile.mkdtemp(prefix="nghls-t416-")
P = os.path.join(TMP, "sources.yaml")
with open(P, "w", encoding="utf-8") as f:
    f.write("""udm:
  - 10.0.20.1
  transporte: syslog, ipfix

unifi-ap:
  - 10.0.1.241

ipfix:
  - 10.0.20.54
""")

# --- 1) Oberflaeche: lesen, Vorgabe, schreiben -------------------------
daten, _ = sp.load_sources(P)
check("Adressen unveraendert gelesen",
      daten.get("udm") == ["10.0.20.1"]
      and daten.get("unifi-ap") == ["10.0.1.241"], daten)
tr = sp.load_transporte(P)
check("udm spricht beide Transporte",
      tr.get("udm") == {"syslog", "ipfix"}, tr)
check("unifi-ap ohne Angabe: nur Syslog",
      sp.transporte_fuer("unifi-ap", P) == {"syslog"})
check("ipfix ohne Angabe: nur IPFIX",
      sp.transporte_fuer("ipfix", P) == {"ipfix"})

sp.save_sources(daten, P)
check("transporte bleiben beim Umschreiben",
      sp.load_transporte(P).get("udm") == {"syslog", "ipfix"},
      sp.load_transporte(P))

sp.save_sources(daten, P, transporte={"udm": {"syslog"}})
check("ausdruecklicher Transport ersetzt den alten",
      sp.load_transporte(P).get("udm") == {"syslog"},
      sp.load_transporte(P))

# Fuer die Collector-Pruefung wieder beide Transporte (wie oben angelegt).
sp.save_sources(daten, P, transporte={"udm": {"syslog", "ipfix"}})

# --- 2) UDM-Karte schreibt beide Transporte ----------------------------
daten_p, _ = sp.load_sources(P)
gespeichert = {}
sp.load_sources = lambda: (dict(daten_p), {})
sp.save_sources = lambda d, pfad=None, transporte=None: gespeichert.update(
    {"daten": d, "transporte": transporte})
sp.einrichtung_mod.pruefung_merken = lambda *a, **k: None

asyncio.run(sp.sources_karte(
    Req({"adresse": "10.0.20.1", "ap_filter": "10.0.1.241",
         "aktion": "speichern"}), "udm"))
check("UDM wird mit syslog+ipfix geschrieben",
      gespeichert.get("transporte", {}).get("udm") == {"syslog", "ipfix"},
      gespeichert.get("transporte"))
check("APs werden mit Syslog geschrieben",
      gespeichert.get("transporte", {}).get("unifi-ap") == {"syslog"},
      gespeichert.get("transporte"))

# --- 3) Collector: kind(ip, transport) ---------------------------------
spec = importlib.util.spec_from_file_location(
    "t416_sources", "/src/dienste/collector/sources.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

k = mod.SourceKind(pfad=P)
check("Syslog der UDM ist udm, nicht ipfix",
      k.kind("10.0.20.1", "syslog") == "udm",
      k.kind("10.0.20.1", "syslog"))
check("Flows der UDM sind IPFIX-Exporteur",
      k.kind("10.0.20.1", "ipfix") == "udm")
check("AP spricht nur Syslog",
      k.kind("10.0.1.241", "syslog") == "unifi-ap"
      and k.kind("10.0.1.241", "ipfix") == "unbekannt")
check("reine IPFIX-Adresse bleibt fuer Syslog unbekannt",
      k.kind("10.0.20.54", "syslog") == "unbekannt"
      and k.kind("10.0.20.54", "ipfix") == "ipfix")

# --- 4) Alte Datei ohne Transportangabe --------------------------------
P2 = os.path.join(TMP, "alt.yaml")
with open(P2, "w", encoding="utf-8") as f:
    f.write("""ipfix:
  - 10.0.20.54

udm:
  - 10.0.20.1
""")
k2 = mod.SourceKind(pfad=P2)
check("alte ipfix-Datei: Syslog wird nicht ipfix",
      k2.kind("10.0.20.54", "syslog") == "unbekannt"
      and k2.kind("10.0.20.54", "ipfix") == "ipfix")
check("alte udm-Datei: Syslog bleibt udm",
      k2.kind("10.0.20.1", "syslog") == "udm")

# --- 5) Adresse in zwei Abschnitten wird gemeldet ----------------------
P3 = os.path.join(TMP, "doppelt.yaml")
with open(P3, "w", encoding="utf-8") as f:
    f.write("""udm:
  - 10.0.20.9

ipfix:
  - 10.0.20.9
""")
k3 = mod.SourceKind(pfad=P3)
check("Doppelung wird gemeldet",
      "10.0.20.9" in getattr(k3, "doppelt", []), getattr(k3, "doppelt", []))

sys.exit(0 if ok else 1)
