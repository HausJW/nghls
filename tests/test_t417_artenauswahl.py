""" - „Neu gesehen": Art auswählen statt festem UDM-Knopf.


10.0.20.54 ist Proxmox mit softflowd, keine UDM. Der Vorschlag muss
begründet sein (Beleg) und das Übernehmen den richtigen Abschnitt
schreiben - mit den Transporten aus.

"""
import os
import sys
import tempfile
import urllib.parse

sys.path.insert(0, "/src/ui")

import sources_page as sp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


ARTEN = {a["kind"]: a for a in sp.SENDENDE_ARTEN}

# --- 1) Auswahl enthaelt nur sendende Arten ----------------------------
for art in ("udm", "proxmox", "synology", "unifi-ap", "ipfix", "agent",
            "syslog"):
    check(f"Art {art} ist waehlbar", art in ARTEN)
for fremd in ("adguard", "pihole", "fritzbox", "cloudflare"):
    check(f"Abfragequelle {fremd} fehlt (braucht Zugang)", fremd not in ARTEN)
check("Transporte je Art",
      ARTEN["udm"]["transporte"] == ["syslog", "ipfix"]
      and ARTEN["proxmox"]["transporte"] == ["ipfix"]
      and ARTEN["synology"]["transporte"] == ["syslog"])

# --- 2) Vorschlag mit Beleg -------------------------------------------
sp._port_offen = lambda ip, port=8006, timeout=0.8: False
check("CEF-Syslog -> UDM",
      sp._vorschlag("10.0.0.1", 0, 5, "cef:0|unifi|gateway|...")[0] == "udm")
check("DSM-Meldung -> Synology",
      sp._vorschlag("10.0.0.1", 0, 5,
                    "test message from synology syslog client")[0]
      == "synology")
check("UniFi-Syslog -> Access Point",
      sp._vorschlag("10.0.0.1", 0, 5, "unifi ap joined")[0] == "unifi-ap")
check("kein Merkmal, Port zu -> kein Vorschlag",
      sp._vorschlag("10.0.0.1", 500, 0, "") == (None, ""))
check("auch Syslog ohne Merkmal -> kein Vorschlag",
      sp._vorschlag("10.0.0.1", 0, 500, "sshd session") == (None, ""))

sp._port_offen = lambda ip, port=8006, timeout=0.8: True
check("Port 8006 offen -> Proxmox mit Beleg",
      sp._vorschlag("10.0.20.54", 265696, 0, "")
      == ("proxmox", "Port 8006 antwortet"))

# --- 3) Uebernehmen schreibt die gewaehlte Art -------------------------
TMP = tempfile.mkdtemp(prefix="nghls-t417-")
sp.YAML_PATH = os.path.join(TMP, "sources.yaml")
gespeichert = {}
sp.load_sources = lambda: ({"ipfix": ["10.9.9.9"]}, {})
sp.save_sources = lambda d, pfad=None, transporte=None: gespeichert.update(
    {"daten": d, "transporte": transporte})

antwort = sp.sources_uebernehmen_art(ip="10.0.20.54", kind="proxmox")
ziel = urllib.parse.unquote(antwort.headers.get("location", ""))
check("proxmox: steht im proxmox-Abschnitt",
      gespeichert.get("daten", {}).get("proxmox") == ["10.0.20.54"],
      gespeichert.get("daten"))
check("proxmox: NICHT im udm-Abschnitt",
      "udm" not in gespeichert.get("daten", {}), gespeichert.get("daten"))
check("proxmox: Transport IPFIX",
      gespeichert.get("transporte", {}).get("proxmox") == {"ipfix"},
      gespeichert.get("transporte"))
check("andere Quelle bleibt",
      gespeichert.get("daten", {}).get("ipfix") == ["10.9.9.9"])
check("Weiterleitung zur Quelle",
      "#quelle-proxmox" in ziel and "übernommen" in ziel, ziel)

gespeichert.clear()
r2 = sp.sources_uebernehmen_art(ip="10.0.20.54", kind="gibtsnicht")
check("unbekannte Art wird abgelehnt",
      "fehler=" in r2.headers.get("location", ""),
      r2.headers.get("location"))

# --- 4) Zeile verschwindet nach dem Uebernehmen ------------------------
class FakeClient:
    def search(self, index=None, body=None):
        if index == "ndr-flow":
            return {"aggregations": {"g": {"buckets": [
                {"key": "10.0.20.54", "doc_count": 265696}]}}}
        return {"aggregations": {"g": {"buckets": [
            {"key": "10.0.20.54", "doc_count": 0,
             "letzter": {"value_as_string": ""}}]}}}


sp.sources_api.client = FakeClient()
sp._syslog_text = lambda ip: ""
sp._port_offen = lambda ip, port=8006, timeout=0.8: True

sp.load_sources = lambda: ({}, {})
neu = sp._neu_gesehen()
check("Vorschlag Proxmox an der Zeile",
      len(neu) == 1 and neu[0]["vorschlag"] == "proxmox"
      and neu[0]["beleg"] == "Port 8006 antwortet", neu)
check("Flows-Zahl bleibt", neu[0]["flows"] == 265696, neu)

sp.load_sources = lambda: ({"proxmox": ["10.0.20.54"]}, {})
check("nach dem Uebernehmen ist die Zeile weg", sp._neu_gesehen() == [])

sys.exit(0 if ok else 1)
