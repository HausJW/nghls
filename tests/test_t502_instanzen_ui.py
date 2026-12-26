# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Einrichtung: mehrere Instanzen je Quelle (Oberfläche).


Vertrag aus : Instanz 1 schreibt die alten Schlüssel, jede weitere

`PREFIX_N_FELD`. Der Test fährt die echte Route mit einem Formular; nur die
Verbindungsprüfung und die Seitendarstellung sind ersetzt (kein Netz, keine
Vorlagen).
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile

TEMP = tempfile.mkdtemp(prefix="ngnhls-t502-")
os.environ["NGHLS_DATA_DIR"] = TEMP
os.environ["QUELLEN_ENV"] = os.path.join(TEMP, "config", "quellen.env")
os.environ["SCAN_TARGETS"] = os.path.join(TEMP, "scan_targets.yaml")

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import einrichtung as E  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


class Req:
    def __init__(self, form):
        self._form = form

    async def form(self):
        return self._form


def seite_merken(request, **werte):
    return {"q": werte.get("q") or {}, "ok": werte.get("msg_ok") or "",
            "fehler": werte.get("msg_fehler") or ""}


def weiter_merken(anker, ok=None, fehler=None, formular=False):
    return {"anker": anker, "ok": ok or "", "fehler": fehler or ""}


E._seite = seite_merken
E._weiter = weiter_merken
E.pruefung_merken = lambda *a, **k: None
E.datenstand = lambda name: {"messbar": False}


def form(**felder):
    return dict(felder, formular="1")


def lauf(name, felder):
    return asyncio.run(E.quelle(name, Req(felder)))


# --- Vertrag: Schluesselnamen --------------------------------------------
check("Instanz 1 bleibt der alte Schluessel",
      E._instanz_key("ADGUARD_URL", 1) == "ADGUARD_URL")
check("Instanz 2 heisst _2_",
      E._instanz_key("ADGUARD_URL", 2) == "ADGUARD_2_URL")
check("Pi-hole Instanz 3",
      E._instanz_key("PIHOLE_PASS", 3) == "PIHOLE_3_PASS")
check("Proxmox Token Instanz 2",
      E._instanz_key("PROXMOX_TOKEN", 2) == "PROXMOX_2_TOKEN")
check("_1_ wird gelesen, nie geschrieben",
      E._instanz_lese_keys("ADGUARD_URL", 1) == ["ADGUARD_URL",
                                                 "ADGUARD_1_URL"])

# --- Lesen: zwei Instanzen ------------------------------------------------
E._env_schreiben({
    "ADGUARD_URL": "https://a1", "ADGUARD_USER": "u1",
    "ADGUARD_PASS": "p1",
    "ADGUARD_2_URL": "https://a2", "ADGUARD_2_USER": "u2",
    "ADGUARD_2_PASS": "p2",
})
z = E.quelle_zustand("adguard")
check("zwei Instanzen sichtbar", len(z["instanzen"]) == 2, z["instanzen"])
check("Instanz 2 Adresse", z["instanzen"][1]["url"] == "https://a2")
check("Geheimnis nur als Bool",
      z["instanzen"][1]["pass_gesetzt"] is True
      and "p2" not in json.dumps(z["instanzen"]))
check("Quelle gilt als eingerichtet", z["gesetzt"] is True)

# --- Abnahme 1: zwei AdGuards speichern ----------------------------------
E._env_schreiben({})

E.PRUEFUNGEN["adguard"] = lambda w: (True, "ok")
r = lauf("adguard", form(
    aktion="speichern",
    url_1="https://a1", user_1="u1", pass_1="p1",
    url_2="https://a2", user_2="u2", pass_2="p2"))
werte = E.quellen_lesen()
check("Abnahme 1: alte Schluessel geschrieben",
      werte.get("ADGUARD_URL") == "https://a1"
      and werte.get("ADGUARD_USER") == "u1"
      and werte.get("ADGUARD_PASS") == "p1", werte)
check("Abnahme 1: zweite Instanz _2_",
      werte.get("ADGUARD_2_URL") == "https://a2"
      and werte.get("ADGUARD_2_USER") == "u2"
      and werte.get("ADGUARD_2_PASS") == "p2", werte)
check("Abnahme 1: gespeichert gemeldet", "gespeichert" in r.get("ok", ""), r)
z = E.quelle_zustand("adguard")
check("Abnahme 1: Neuladen zeigt beide",
      [i["url"] for i in z["instanzen"]] == ["https://a1", "https://a2"])
check("DNS_QUELLEN kennt adguard", "adguard" in werte.get("DNS_QUELLEN", ""))

# --- Abnahme 2: Instanz 1 entfernen, 2 rueckt nach -----------------------
r = lauf("adguard", form(
    aktion="entfernen_1",
    url_1="https://a1", user_1="u1", pass_1="",
    url_2="https://a2", user_2="u2", pass_2=""))
werte = E.quellen_lesen()
check("Abnahme 2: Instanz 2 ist jetzt Instanz 1",
      werte.get("ADGUARD_URL") == "https://a2"
      and werte.get("ADGUARD_USER") == "u2"
      and werte.get("ADGUARD_PASS") == "p2", werte)
check("Abnahme 2: keine Luecke (_2_ weg)",
      not any(k.startswith("ADGUARD_2_") for k in werte), werte)
check("Abnahme 2: entfernt gemeldet", "entfernt" in r.get("ok", ""), r)

# --- Abnahme 3: ungueltige zweite Instanz --------------------------------
E._env_schreiben({
    "ADGUARD_URL": "https://a1", "ADGUARD_USER": "u1",
    "ADGUARD_PASS": "p1",
    "DNS_QUELLEN": "adguard",
})


def pruefe_adguard(w):
    if "bad" in str(w.get("url") or ""):
        return False, "nicht erreichbar (Test)"
    return True, "ok"


E.PRUEFUNGEN["adguard"] = pruefe_adguard
r = lauf("adguard", form(
    aktion="speichern",
    url_1="https://a1", user_1="u1", pass_1="",
    url_2="https://bad", user_2="u2", pass_2="p2"))
werte = E.quellen_lesen()
zeilen = (r.get("q") or {}).get("adguard", {}).get("instanzen") or []
check("Abnahme 3: Fehler steht an Zeile 2",
      len(zeilen) == 2 and "nicht erreichbar" in zeilen[1]["fehler"], zeilen)
check("Abnahme 3: Zeile 1 ohne Fehler",
      len(zeilen) == 2 and not zeilen[0]["fehler"])
check("Abnahme 3: nichts geschrieben",
      werte.get("ADGUARD_URL") == "https://a1"
      and not any(k.startswith("ADGUARD_2_") for k in werte), werte)

# --- Pruefen je Instanz ---------------------------------------------------
E._env_schreiben({
    "ADGUARD_URL": "https://a1", "ADGUARD_USER": "u1",
    "ADGUARD_PASS": "p1"})
E.PRUEFUNGEN["adguard"] = lambda w: (True, "zwei Clients")
r = lauf("adguard", form(
    aktion="pruefen_2",
    url_1="https://a1", user_1="u1", pass_1="",
    url_2="https://a2", user_2="u2", pass_2="p2"))
zeilen = (r.get("q") or {}).get("adguard", {}).get("instanzen") or []
check("Pruefen: Ergebnis an Zeile 2",
      len(zeilen) == 2 and zeilen[1]["ok_satz"] == "zwei Clients", zeilen)
check("Pruefen speichert nicht",
      "ADGUARD_2_URL" not in E.quellen_lesen())

# --- Hinzufuegen und Hoechstzahl -----------------------------------------
r = lauf("adguard", form(
    aktion="hinzufuegen",
    url_1="https://a1", user_1="u1", pass_1="",
    url_2="https://a2", user_2="u2", pass_2=""))
zeilen = (r.get("q") or {}).get("adguard", {}).get("instanzen") or []
check("Hinzufuegen haengt eine leere Zeile an",
      len(zeilen) == 3 and not zeilen[2]["url"], zeilen)

felder = {}
for nr in range(1, 10):
    felder[f"url_{nr}"] = f"https://a{nr}"
    felder[f"user_{nr}"] = f"u{nr}"
    felder[f"pass_{nr}"] = f"p{nr}"
felder["aktion"] = "hinzufuegen"
r = lauf("adguard", form(**felder))
z = (r.get("q") or {}).get("adguard", {})
check("Neun ist die Obergrenze",
      len(z.get("instanzen") or []) == 9
      and z.get("kann_hinzufuegen") is False, z)
check("Obergrenze wird gemeldet", "9" in r.get("fehler", ""), r)

# --- Abnahme 4: eine Instanz sieht aus wie vorher ------------------------
E._env_schreiben({
    "PIHOLE_URL": "https://p1", "PIHOLE_PASS": "geheim",
    "DNS_QUELLEN": "pihole"})
E.PRUEFUNGEN["pihole"] = lambda w: (True, "ok")
z = E.quelle_zustand("pihole")
check("Abnahme 4: genau eine Zeile", len(z["instanzen"]) == 1)
check("Abnahme 4: Instanz 1 mit Adresse",
      z["instanzen"][0]["url"] == "https://p1"
      and z["instanzen"][0]["gesetzt"] is True)

# --- Alter Einzeiler bleibt unveraendert ---------------------------------
E._env_schreiben({})
E.PRUEFUNGEN["adguard"] = lambda w: (True, "ok")
r = lauf("adguard", {
    "formular": "1", "aktion": "speichern", "url": "https://alt",
    "user": "u", "pass": "p"})
werte = E.quellen_lesen()
check("Einzeiler schreibt weiter die alten Schluessel",
      werte.get("ADGUARD_URL") == "https://alt"
      and werte.get("ADGUARD_USER") == "u"
      and werte.get("ADGUARD_PASS") == "p", werte)

print()
fehler = 0
for name, ok, info in checks:
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{str(info)[:120]}]" if (info and not ok) else ""))
    fehler += 0 if ok else 1
shutil.rmtree(TEMP, ignore_errors=True)
print(f"\n{len(checks) - fehler}/{len(checks)} gruen")
sys.exit(0 if fehler == 0 else 1)
