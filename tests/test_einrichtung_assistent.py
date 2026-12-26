# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - geführte Einrichtung: Werkzeuge, Faden, keine Geheimnisse.


Ohne echtes Modell: `_rufe` wird ersetzt, der OpenSearch-Client ist ein
Speicher. Die Formularseite bleibt unabhängig prüfbar.
"""
import json
import os
import shutil
import sys
import tempfile

TEMP = tempfile.mkdtemp(prefix="ngnhls-t101-")
os.environ["NGHLS_DATA_DIR"] = TEMP
os.environ["QUELLEN_ENV"] = os.path.join(TEMP, "config", "quellen.env")
os.environ["SCAN_TARGETS"] = os.path.join(TEMP, "scan_targets.yaml")

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import assistant  # noqa: E402
import einrichtung  # noqa: E402
import einrichtung_assistent as ea  # noqa: E402

# `unifi` ist keine eingebaute Quelle mehr - die Oberfläche führt sie

# unter sources_page. Der Test legt sie hier an, damit die Prüfungen ihre
# Form behalten.
einrichtung.QUELLEN_KEYS.setdefault("unifi", {
    "url": "UNIFI_URL", "user": "UNIFI_USER",
    "pass": "UNIFI_PASS", "site": "UNIFI_SITE"})


def _pruefe_unifi(url, benutzer, passwort):
    fehlt = [name for name, wert in (("Adresse", url), ("Benutzer", benutzer),
                                     ("Passwort", passwort))
             if not str(wert or "").strip()]
    if fehlt:
        return False, "UniFi: " + ", ".join(fehlt) + " fehlen"
    return True, "UniFi erreichbar"


einrichtung.PRUEFUNGEN.setdefault(
    "unifi", lambda w: _pruefe_unifi(w.get("url"), w.get("user"),
                                     w.get("pass")))
if "unifi" not in ea.QUELLEN:
    ea.QUELLEN = tuple(ea.QUELLEN) + ("unifi",)
# Auch die Worterkennung kennt unifi nicht mehr - hier an erster Stelle,
# damit die Reihenfolge der erkannten Quellen erhalten bleibt.
if "unifi" not in ea.WORTE:
    ea.WORTE = {"unifi": ("unifi", "ubiquiti", "unifi controller"),
                **ea.WORTE}


class Indizes:
    def exists(self, index):
        return True


class Cluster:
    def health(self, **kw):
        return {"status": "green"}


class FakeClient:
    def __init__(self):
        self.indices = Indizes()
        self.cluster = Cluster()

    def search(self, index, body):
        return {"hits": {"total": {"value": 5}, "hits": [
            {"_source": {"ip": "192.0.2.9", "hostname": "docker"}},
            {"_source": {"ip": "192.0.2.5", "hostname": "PC-01"}},
        ]}}


einrichtung.init(FakeClient(), None)

checks = []

# --- Prompt und Nutzbarkeit ----------------------------------------------
prompt = ea.prompt_lesen()
checks += [
    ("Prompt-Datei ist da", "Station" in prompt and "netz_vorschlag" in prompt),
    ("keine Geheimniswörter im Prompt",
     not any(w in prompt.lower() for w in ("passwort", "password", "token"))),
]

_orig_status = assistant.modell_status
assistant.modell_status = lambda: {"nutzbar": True, "base": "http://x",
                                   "modell": "m", "grund": None}
checks += [
    ("Modell nutzbar", ea.modell_nutzbar().get("nutzbar") is True),
    ("aktiv() folgt dem Modell", ea.aktiv() is True),
]
assistant.modell_status = lambda: {"nutzbar": False, "base": "",
                                   "modell": "", "grund": "Kein Modell eingestellt"}
checks += [
    ("ohne Modell nicht nutzbar", ea.modell_nutzbar().get("nutzbar") is False),
    ("Grund wird durchgereicht",
     "Kein Modell" in (ea.modell_nutzbar().get("grund") or "")),
]
_orig_prompt = ea.PROMPT
ea.PROMPT = os.path.join(TEMP, "gibtsnicht.md")
assistant.modell_status = _orig_status
checks.append(("fehlender Prompt -> nicht nutzbar",
               ea.modell_nutzbar().get("nutzbar") is False))
ea.PROMPT = _orig_prompt

# --- Quellen aus dem Text ------------------------------------------------
checks.append(("Quellen aus dem Text erkannt",
               ea.quellen_aus_text("Ich habe UniFi und einen Home Assistant")
               == ["unifi", "ha"]))
checks.append(("nur Syslog ist keine Quelle",
               ea.quellen_aus_text("erst mal nur Syslog") == []))
checks.append(("Pi-hole wird als Quelle erkannt",
               ea.quellen_aus_text("nur Pi-hole v6") == ["pihole"]))

# --- source_check ohne/mit gespeicherten Werten --------------------------
einrichtung.speichern({"station": 1, "pruefungen": {}})
r = ea.source_check("pihole")
checks.append(("Pi-hole ohne Zugangsdaten: fehlt", r["status"] == "fehlt"))
r = ea.source_check("unifi")
checks += [
    ("ohne Zugangsdaten: fehlt", r["status"] == "fehlt"),
    ("fehlt wird gemerkt",
     (einrichtung.laden().get("pruefungen") or {}).get("unifi", {}).get("ok")
     is False),
    ("kein Meldungstext im Ergebnis", "satz" not in r),
]
os.makedirs(os.path.dirname(einrichtung.QUELLEN), exist_ok=True)
with open(einrichtung.QUELLEN, "w", encoding="utf-8") as f:
    f.write("UNIFI_URL=https://10.0.0.1\nUNIFI_USER=admin\n"
            "UNIFI_PASS=geheim\n")
_orig_unifi = einrichtung.PRUEFUNGEN["unifi"]
einrichtung.PRUEFUNGEN["unifi"] = lambda w: (True, "42 Geräte")
r = ea.source_check("unifi")
checks += [
    ("fester Test: ok mit Gerätezahl",
     r["status"] == "ok" and r["anzahl"] == 42),
    ("Ergebnis enthält keinen Meldungstext", "satz" not in r),
]
einrichtung.PRUEFUNGEN["unifi"] = lambda w: (False, "Login abgelehnt (Passwort)")
r = ea.source_check("unifi")
checks += [
    ("fester Test: abgelehnt", r["status"] == "abgelehnt"),
    ("kein Passwort im Ergebnis",
     "Passwort" not in json.dumps(r, ensure_ascii=False)),
]
einrichtung.PRUEFUNGEN["unifi"] = lambda w: (True, "42 Geräte")

# --- setup_status und discovery_preview -----------------------------------
st = ea.setup_status()
checks += [
    ("setup_status zeigt Station und Quelle",
     st["station"] == 1 and st["quellen"]["unifi"] in ("ok", "abgelehnt")),
    ("setup_status enthält keine Geheimnisse",
     "geheim" not in json.dumps(st, ensure_ascii=False)),
]
vorschau = ea.discovery_preview()
checks += [
    ("discovery_preview zählt Assets", vorschau["assets"] == 5),
    ("discovery_preview nennt Geräte", "docker" in vorschau["geraete"]),
]

# --- Sauber für das Modell ------------------------------------------------
sauber = ea._sauber({"source_check:unifi": {
    "name": "unifi", "status": "abgelehnt",
    "satz": "Login abgelehnt (Passwort)", "anzahl": None}})
checks.append(("satz fällt vor dem Modell weg",
               "satz" not in json.dumps(sauber, ensure_ascii=False)
               and "Passwort" not in json.dumps(sauber, ensure_ascii=False)))

# --- Faden: Station 1 -----------------------------------------------------
_orig_rufe = ea._rufe


def rueck_plan_final(plan, final):
    antworten = [plan, final]

    def fake(st, system, frage):
        return antworten.pop(0)
    return fake


einrichtung.speichern({"station": 1, "frage": "", "vorschlag": None,
                       "antwort": "", "auswahl": [], "modell_fehler": ""})
ea._rufe = rueck_plan_final({"calls": []},
                            {"frage": "Welche Quelle möchtest du zuerst?",
                             "auswahl": ["unifi"]})
ok = ea.verarbeiten("Ich habe UniFi im Einsatz")
z = einrichtung.laden()
checks += [
    ("Zug verarbeitet", ok is True),
    ("Frage gespeichert", z.get("frage") == "Welche Quelle möchtest du zuerst?"),
    ("Auswahl gespeichert", z.get("auswahl") == ["unifi"]),
    ("Prüfung ist gelaufen",
     (z.get("pruefungen") or {}).get("unifi") is not None),
    ("kein Modellfehler", not z.get("modell_fehler")),
]

# --- Schlüssel (Station 2) ------------------------------------------------
checks.append(("Schlüssel ohne Wert: fehlt",
               ea.schluessel_check("otx")["gesetzt"] is False))
os.makedirs(os.path.dirname(einrichtung.QUELLEN), exist_ok=True)
_qu = einrichtung.quellen_lesen()
_qu["OTX_API_KEY"] = "otx-geheim"
einrichtung.quellen_schreiben(_qu)
_alt_otx = ea.schluessel_pruefen
ea.schluessel_pruefen = lambda name, wert: (True, "gültig")
r = ea.schluessel_check("otx")
checks += [
    ("Schlüssel gültig erkannt", r == {"gesetzt": True, "gueltig": True,
                                       "grund": "gültig"}),
    ("kein Wert im Werkzeugergebnis",
     "geheim" not in json.dumps(r, ensure_ascii=False)),
    ("Status ohne Wert gespeichert",
     "geheim" not in json.dumps(einrichtung.laden().get("schluessel"),
                                ensure_ascii=False)),
]
ea.schluessel_pruefen = lambda name, wert: (False, "401")
r = ea.schluessel_check("otx")
checks.append(("ungültig ist ein Ergebnis", r["gueltig"] is False
               and r["grund"] == "401"))
st = ea.setup_status()
checks += [
    ("setup_status kennt die Schlüssel", "schluessel" in st),
    ("setup_status ohne Werte",
     "geheim" not in json.dumps(st, ensure_ascii=False)),
]
ea.schluessel_pruefen = _alt_otx

# --- Faden: Station 3 mit Vorschlag --------------------------------------
einrichtung.speichern({"station": 3, "frage": "", "vorschlag": None,
                       "antwort": "", "modell_fehler": ""})
ea._rufe = rueck_plan_final(
    {"calls": [{"tool": "netz_vorschlag", "parameter": {}}]},
    {"frage": "Sind das deine Netze?",
     "vorschlag": {"feld": "netze",
                   "wert": ["192.0.2.0/24", "192.0.2.0/24"],
                   "begruendung": "Aus den bisherigen Geräte-IPs.",
                   "sicher": False}})
ok = ea.verarbeiten("Mein Haus hat 192.0.2.0/24 und 192.0.2.0/24")
z = einrichtung.laden()
checks += [
    ("Station 3: Vorschlag gespeichert", ok is True
     and (z.get("vorschlag") or {}).get("feld") == "netze"),
    ("Vorschlag ist als unsicher markiert",
     z["vorschlag"].get("sicher") is False),
    ("Vorschlag enthält beide Netze",
     z["vorschlag"].get("wert") == ["192.0.2.0/24", "192.0.2.0/24"]),
]

# --- Ohne Daten und ohne eigene Netze: kein Vorschlag --------------------
checks.append(("leere Datenlage -> kein Netz-Vorschlag",
               ea._vorschlag(3, {"feld": "netze", "wert": ["10.9.9.0/24"]},
                             {}, "keine Ahnung") is None))
checks.append(("genanntes Netz reicht als Grundlage",
               (ea._vorschlag(3, {}, {}, "mein Netz ist 192.0.2.0/24")
                or {}).get("wert") == ["192.0.2.0/24"]))

# --- Modellausfall: Station bleibt stehen --------------------------------
einrichtung.speichern({"station": 3, "frage": "Alte Frage", "vorschlag": None,
                       "modell_fehler": ""})


def kaputt(st, system, frage):
    raise RuntimeError("kein Modell")
ea._rufe = kaputt
ok = ea.verarbeiten("irgendwas")
z = einrichtung.laden()
checks += [
    ("Ausfall: kein Absturz, Zug false", ok is False),
    ("Ausfall: Station bleibt", z.get("station") == 3),
    ("Ausfall: alte Frage bleibt", z.get("frage") == "Alte Frage"),
    ("Ausfall: klare Meldung",
     "Modell antwortet nicht" in (z.get("modell_fehler") or "")),
]
ea._rufe = _orig_rufe

# --- Station weiter -------------------------------------------------------
einrichtung.speichern({"station": 1, "frage": "x", "vorschlag": {}, "antwort": "y"})
einrichtung.naechste_station()
checks += [
    ("Station rückt vor", einrichtung.station() == 2),
    ("Karte wird geleert", einrichtung.laden().get("frage") == ""
     and einrichtung.laden().get("vorschlag") is None),
]
for _ in range(6):
    einrichtung.naechste_station()
checks.append(("Station bleibt bei 5", einrichtung.station() == 5))

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
shutil.rmtree(TEMP, ignore_errors=True)
sys.exit(0 if all(v for _, v in checks) else 1)
