# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Einrichtung: Escaping, Löschen, Schema, fritzbox, atomar,

Stationen, Werkzeugparameter, Wartezeiten, Schlüsselbindung."""
import asyncio
import io
import os
import sys
import tempfile

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import einrichtung as E  # noqa: E402
import einrichtung_assistent as A  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


TEMP = tempfile.mkdtemp(prefix="t398g-")
E.QUELLEN = os.path.join(TEMP, "config", "quellen.env")

# --- 33: Escaping -------------------------------------------------------
E.quellen_schreiben({"A": "eins\nzwei#drei", "B": "x\\y"})
with io.open(E.QUELLEN, encoding="utf-8") as f:
    zeilen = [z for z in f.read().splitlines() if z.startswith(("A=", "B="))]
check("eine Zeile je Wert", len(zeilen) == 2, zeilen)
gelesen = E.quellen_lesen()
check("Roundtrip mit Umbruch und Backslash",
      gelesen.get("A") == "eins\nzwei#drei" and gelesen.get("B") == "x\\y",
      gelesen)

# --- 34: Loeschen -------------------------------------------------------
E.quellen_schreiben({"WEG": "geheim", "BLEIBT": "da"})
E.quellen_loeschen(["WEG"])
gelesen = E.quellen_lesen()
check("Zugangsdaten loeschbar", "WEG" not in gelesen
      and gelesen.get("BLEIBT") == "da", gelesen)

# --- 36: fritzbox -------------------------------------------------------
check("fritzbox ist eine Quelle", "fritzbox" in E.QUELLEN_KEYS)
check("fritzbox in der Assistentenliste", "fritzbox" in A.QUELLEN)

# --- 35: Schema fuer alle Quellen --------------------------------------
class Req:
    def __init__(self, form):
        self._form = form

    async def form(self):
        return self._form


E.PRUEFUNGEN["ha"] = lambda w: (True, "ok")
geschrieben = []
E.quellen_schreiben = lambda w: geschrieben.append(w)
E._weiter = lambda *a, **k: "WEITER"
E.quellen_lesen = lambda: {}
E.pruefung_merken = lambda *a, **k: None
asyncio.run(E.quelle("ha", Req({"url": "192.0.2.5:8123", "token": "t"})))
check("Schema wird ergaenzt", geschrieben
      and geschrieben[0].get("HA_URL") == "http://192.0.2.5:8123",
      geschrieben)

# --- 34b: Loeschen ueber die Route -------------------------------------
geloescht = []
E.quellen_loeschen = lambda keys: geloescht.extend(keys)
r = asyncio.run(E.quelle("ha", Req({"loeschen": "token"})))
check("Loeschen ueber die Route", geloescht == ["HA_TOKEN"] and r == "WEITER",
      geloescht)

# --- 37: scan_targets atomar -------------------------------------------
E.TARGETS = os.path.join(TEMP, "scan_targets.yaml")
with io.open(E.TARGETS, "w", encoding="utf-8") as f:
    f.write("deny:\n  - 192.0.2.1\nallow:\n  - 192.0.2.80\n")
E.erlaubnis_hinzufuegen([E._netz("198.51.100.0/24")])
with io.open(E.TARGETS, encoding="utf-8") as f:
    text = f.read()
check("Scannerliste atomar geschrieben",
      "198.51.100.0/24" in text and not os.path.exists(E.TARGETS + ".tmp"))

# --- 38: erneut setzt zurueck ------------------------------------------
gespeichert = {}
E.speichern = lambda d: gespeichert.update(d)
E.erneut()
check("erneut beginnt bei Station 1",
      gespeichert.get("station") == 1 and gespeichert.get("frage") == ""
      and gespeichert.get("auswahl") == [], gespeichert)

# --- 39/40/41: Assistent ------------------------------------------------
check("Wartezeiten kurz", A.AGENT_WARTEN_S <= 10
      and A.DISCOVERY_WARTEN_S <= 5,
      (A.AGENT_WARTEN_S, A.DISCOVERY_WARTEN_S))

aufrufe = {}
A.WERKZEUGE = dict(A.WERKZEUGE)
A.WERKZEUGE["source_check"] = lambda **kw: aufrufe.update(kw) or {}
A.ERLAUBT = dict(A.ERLAUBT)
A.ERLAUBT[1] = {"source_check"}
gesehen_prompts = []


def rufe(*a, **k):
    gesehen_prompts.append(a)
    return {"calls": [{"tool": "source_check",
                       "parameter": {"name": "ha", "böse": "x"}}]}


A._rufe = rufe
A.setup_status = lambda: {}
A.prompt_lesen = lambda: "prompt"
A.modell_nutzbar = lambda: {"nutzbar": True}
E.station = lambda: 1
A.verarbeiten("weiter")
check("Werkzeug bekommt nur erlaubte Parameter",
      aufrufe.get("name") == "ha" and "böse" not in aufrufe, aufrufe)
check("Prompt nennt fuenf Stationen",
      any("von 5" in str(x) for x in gesehen_prompts), gesehen_prompts[:1])

# --- 42: Schluesselbindung ---------------------------------------------
A.einrichtung.quellen_lesen = lambda: {"VT_API_KEY": "neu"}
A.einrichtung.laden = lambda: {"schluessel": {"vt": {
    "gueltig": True, "grund": "ok", "wert_hash": A._wert_hash("alt")}}}
st = A.schluessel_status("vt")
check("geaenderter Schluessel gilt nicht mehr", st["gueltig"] is False,
      st)
gemerkt = {}
A.einrichtung.speichern = lambda d: gemerkt.update(d)
A.einrichtung.quellen_lesen = lambda: {"VT_API_KEY": "neu"}
A.schluessel_merken("vt", True, "ok", wert="neu")
check("Hash des geprueften Werts wird gespeichert",
      (gemerkt.get("schluessel") or {}).get("vt", {}).get("wert_hash")
      == A._wert_hash("neu"), gemerkt)

sys.exit(0 if ok else 1)
