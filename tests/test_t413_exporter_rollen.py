""" - Exporteur-Rolle aus der Quelle, Einstellungen nur als Überschreiben.


`sources.yaml` weiss schon, wer exportiert: `udm` ist extern, `ipfix`
intern. Die Einstellungen EXPORTER_* sind nur noch Überschreiben;
SOURCE_INTERNAL wird aus derselben Angabe gelesen.
"""
import sys

sys.path.insert(0, "/src/ui")

import assets
import exporter
import settings
import settings_page
import system

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


_orig_get = settings.get


def mit(werte):
    settings.get = lambda name, default=None: (
        werte[name] if name in werte else _orig_get(name, default))


def zurueck():
    settings.get = _orig_get


_orig_quellen = exporter.quellen
_orig_rollen = exporter.rollen
exporter.quellen = lambda: {"udm": ["10.0.20.1"],
                            "ipfix": ["10.0.20.54"]}

# --- 1) Ableiten aus den Quellen ---------------------------------------
mit({})
r = exporter.rollen()
check("UDM ist extern", r["extern"] == ["10.0.20.1"], r)
check("IPFIX ist intern", r["intern"] == ["10.0.20.54"], r)
check("Rolle kommt aus den Quellen", r["herkunft"] == "quellen", r)
check("nicht ueberschrieben", exporter.ueberschrieben() is False)

# --- 2) Einstellungen ueberschreiben -----------------------------------
mit({"EXPORTER_EXTERNAL": ["10.13.28.1"], "EXPORTER_INTERNAL": []})
r = exporter.rollen()
check("Einstellung gewinnt", r["extern"] == ["10.13.28.1"]
      and r["herkunft"] == "einstellungen", r)
check("ueberschrieben erkannt", exporter.ueberschrieben() is True)

# --- 3) assets liest dieselbe Rolle ------------------------------------
mit({})
exporter.rollen = lambda: {"extern": ["e"], "intern": ["i"]}
check("assets: extern aus der Rolle",
      assets._exporter_extern() == ["e"])
check("assets: intern aus der Rolle",
      assets._exporter_intern() == ["i"])
exporter.rollen = _orig_rollen

# --- 4) flow_exporters: UDM extern, softflowd intern -------------------
mit({"SOURCE_INTERNAL_LABEL": "softflowd"})
exporter.rollen = lambda: {"extern": ["10.0.20.1"],
                           "intern": ["10.0.20.54"],
                           "herkunft": "quellen"}
rows = system.flow_exporters()
scopes = {r["ip"]: r["scope"] for r in rows}
check("UDM ist im Flow-Exporteur extern",
      scopes.get("10.0.20.1") == "extern", scopes)
check("softflowd ist intern", scopes.get("10.0.20.54") == "intern", scopes)

exporter.rollen = lambda: {"extern": [], "intern": []}
mit({"SOURCE_EXTERNAL": "10.0.0.9", "SOURCE_INTERNAL": "10.0.0.8",
     "SOURCE_INTERNAL_LABEL": "softflowd"})
rows = system.flow_exporters()
scopes = {r["ip"]: r["scope"] for r in rows}
check("Rueckfall SOURCE_EXTERNAL extern",
      scopes.get("10.0.0.9") == "extern", scopes)
check("Rueckfall SOURCE_INTERNAL intern",
      scopes.get("10.0.0.8") == "intern", scopes)
exporter.rollen = _orig_rollen

# --- 5) Adresse ausserhalb der eigenen Netze ----------------------------
mit({"INTERNAL_CIDR": "10.0.0.0/16", "INTERNAL_PREFIXES": []})
check("ausserhalb erkannt",
      exporter.ausserhalb("10.13.28.1") == ["10.0.0.0/16"],
      exporter.ausserhalb("10.13.28.1"))
check("innerhalb unauffaellig",
      exporter.ausserhalb("10.0.5.5") is None)
mit({"INTERNAL_CIDR": "", "INTERNAL_PREFIXES": []})
check("ohne Netze keine Aussage",
      exporter.ausserhalb("10.13.28.1") is None)

# --- 6) Hinweis an der Einstellung -------------------------------------
mit({"INTERNAL_CIDR": "10.0.0.0/16", "INTERNAL_PREFIXES": []})
status, text = settings_page.check(
    {"name": "EXPORTER_EXTERNAL", "value": ["10.13.28.1"]},
    {"exporters": ["10.13.28.1"], "asset_ips": []})
check("Adresse ausserhalb ist sichtbar", "ausserhalb" in text, text)
check("Hinweis ist kein Fehler", status == "ok", (status, text))

zurueck()
exporter.quellen = _orig_quellen
sys.exit(0 if ok else 1)
