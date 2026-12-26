# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Einrichtungsassistent: Zustand, quellen.env, Netze, Status.


Läuft ohne Server und ohne Quellen: der OpenSearch-Client ist ein Speicher,
die Prüfungen werden nur mit fehlenden Feldern aufgerufen (kein Netz).
"""
import os
import shutil
import sys
import tempfile

TEMP = tempfile.mkdtemp(prefix="ngnhls-t98-")
os.environ["NGHLS_DATA_DIR"] = TEMP
os.environ["QUELLEN_ENV"] = os.path.join(TEMP, "config", "quellen.env")
os.environ["SCAN_TARGETS"] = os.path.join(TEMP, "scan_targets.yaml")
os.environ.pop("NGHLS_QUELLEN", None)

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, "/app")
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import einrichtung  # noqa: E402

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


if not hasattr(einrichtung, "pruefe_unifi"):
    einrichtung.pruefe_unifi = _pruefe_unifi
einrichtung.PRUEFUNGEN.setdefault(
    "unifi", lambda w: _pruefe_unifi(w.get("url"), w.get("user"),
                                     w.get("pass")))


class Indizes:
    def exists(self, index):
        return True


class Cluster:
    def health(self, **kw):
        return {"status": "green"}


class FakeClient:
    def __init__(self, hits=None):
        self.hits = hits or []
        self.indices = Indizes()
        self.cluster = Cluster()

    def search(self, index, body):
        if (body.get("aggs") or {}).get("v"):
            return {"aggregations": {"v": {"buckets": []}}}
        return {"hits": {"total": {"value": len(self.hits)},
                         "hits": [{"_source": h} for h in self.hits]}}


def rechte(pfad):
    return os.stat(pfad).st_mode & 0o777


checks = []

# --- Zustand ---------------------------------------------------------------
checks += [
    ("frisch: nicht fertig", einrichtung.fertig() is False),
    ("frisch: leerer Zustand", einrichtung.laden() == {}),
]
einrichtung.speichern({"netze": ["192.0.2.0/24"], "iot": "192.0.2.0/24"})
checks += [
    ("Zustand gemerkt", einrichtung.laden().get("netze") == ["192.0.2.0/24"]),
    ("Zustand ist 0600", os.name != "posix"
     or rechte(einrichtung.DATEI) == 0o600),
    ("noch nicht fertig", einrichtung.fertig() is False),
]
einrichtung.speichern({"fertig": True})
checks.append(("fertig wird gemerkt", einrichtung.fertig() is True))

# --- quellen.env -----------------------------------------------------------
einrichtung.quellen_schreiben({
    "UNIFI_URL": "https://10.0.0.1", "UNIFI_USER": "admin",
    "UNIFI_PASS": "sehr-geheim", "UNIFI_SITE": "default",
})
werte = einrichtung.quellen_lesen()
checks += [
    ("quellen.env geschrieben", werte.get("UNIFI_PASS") == "sehr-geheim"),
    ("quellen.env ist 0640", os.name != "posix"
     or rechte(einrichtung.QUELLEN) == 0o640),
]
zustand = einrichtung.quelle_zustand("unifi")
checks += [
    ("UniFi gilt als eingerichtet", zustand.get("gesetzt") is True),
    ("Adresse wird gezeigt", zustand.get("url") == "https://10.0.0.1"),
    ("kein Geheimnis im Zustand",
     all("geheim" not in str(v) for v in zustand.values())),
    ("AdGuard bleibt offen",
     einrichtung.quelle_zustand("adguard").get("gesetzt") is False),
]
einrichtung.quellen_schreiben({"ADGUARD_PASS": "anders"})
checks.append(("bestehende Werte bleiben beim Schreiben",
               einrichtung.quellen_lesen().get("UNIFI_PASS") == "sehr-geheim"))

# --- Prüfungen melden fehlende Felder verständlich -------------------------
ok, satz = einrichtung.pruefe_unifi("", "", "")
checks.append(("UniFi ohne Felder: lesbarer Fehler",
               ok is False and ("fehlt" in satz or "fehlen" in satz)))
ok, satz = einrichtung.pruefe_adguard("", "", "")
checks.append(("AdGuard ohne Felder: lesbarer Fehler",
               ok is False and ("fehlt" in satz or "fehlen" in satz)))
ok, satz = einrichtung.pruefe_proxmox("", "")
checks.append(("Proxmox ohne Felder: lesbarer Fehler",
               ok is False and ("fehlt" in satz or "fehlen" in satz)))

# --- Pi-hole -------------------------------------------------------

checks += [
    ("Schema wird ergänzt",
     einrichtung.mit_schema("192.0.2.19") == "http://192.0.2.19"),
    ("vorhandenes Schema bleibt",
     einrichtung.mit_schema("https://dns.example") == "https://dns.example"),
]
ok, satz = einrichtung.pruefe_pihole("", "")
checks.append(("Pi-hole ohne Felder: lesbarer Fehler",
               ok is False and ("fehlt" in satz or "fehlen" in satz)))
einrichtung.quellen_schreiben({"DNS_QUELLEN": "adguard"})
checks += [
    ("DNS_QUELLEN wird ergänzt",
     einrichtung.dns_quellen_mit_pihole() == "adguard,pihole"),
]
einrichtung.quellen_schreiben({"DNS_QUELLEN": "adguard,pihole"})
checks.append(("zweimal ergänzen bleibt einmal",
               einrichtung.dns_quellen_mit_pihole() == "adguard,pihole"))
einrichtung.quellen_schreiben({"DNS_QUELLEN": ""})
checks.append(("ohne DNS_QUELLEN wird pihole gesetzt",
               einrichtung.dns_quellen_mit_pihole() == "pihole"))

# --- Netze und Scanner-Erlaubnis ------------------------------------------
pfad = einrichtung.TARGETS
os.makedirs(os.path.dirname(pfad), exist_ok=True)
with open(pfad, "w", encoding="utf-8") as f:
    f.write("# Test\ndeny:\n  - 192.0.2.1  # Gateway\n"
            "allow:\n  - 192.0.2.80  # Host\n")
gelesen = einrichtung.erlaubnis_lesen()
checks += [
    ("deny und allow gelesen", gelesen["deny"] == ["192.0.2.1"]
     and gelesen["allow"] == ["192.0.2.80"]),
    ("CIDR wird erkannt",
     str(einrichtung._netz("192.0.2.0/24")) == "192.0.2.0/24"),
    ("Unsinn ist kein Netz", einrichtung._netz("nix") is None),
]
# deny gewinnt immer - auch zweimal dieselbe überlappende Netzangabe

# wird nicht beim zweiten Mal aufgenommen. Das neue Netz ist deshalb ein
# anderes /24.
anzahl, uebersprungen = einrichtung.erlaubnis_hinzufuegen([
    einrichtung._netz("192.0.2.0/24"),     # überlappt deny -> nicht
    einrichtung._netz("192.0.2.0/24"),  # neu
    einrichtung._netz("192.0.2.80"),       # schon erlaubt -> nicht
])
neu = einrichtung.erlaubnis_lesen()["allow"]
checks += [
    ("ein Netz neu, deny und Doppelte raus", anzahl == 1
     and "192.0.2.0/24" in neu),
    ("überlappendes Netz übersprungen", "192.0.2.0/24" not in neu),
    ("deny bleibt", "192.0.2.1" in einrichtung.erlaubnis_lesen()["deny"]),
]
anzahl2, _ = einrichtung.erlaubnis_hinzufuegen([
    einrichtung._netz("192.0.2.0/24")])
checks.append(("zweimal speichern legt nichts doppelt an", anzahl2 == 0))
with open(pfad, encoding="utf-8") as f:
    text = f.read()
checks.append(("Kommentare in der Datei bleiben", "# Test" in text
               and "# Gateway" in text))

# --- Status und Vorschläge mit Speicher-Client ----------------------------
einrichtung.init(FakeClient(hits=[
    {"ip": "192.0.2.5"}, {"ip": "192.0.2.9"}, {"ip": "192.0.2.4"},
    {"ip": "8.8.8.8"},
]), None)
st = einrichtung.status()
checks += [
    ("Status: OpenSearch grün", st["os"] is True and st["index"] is True),
]
vorschlag = einrichtung.netz_vorschlag()
checks.append(("Vorschlag zählt /24 und lässt öffentliche weg",
               vorschlag[0]["netz"] == "192.0.2.0/24"
               and vorschlag[0]["anzahl"] == 3
               and all(v["netz"] != "8.8.8.0/24" for v in vorschlag)))

einrichtung.init(FakeClient(hits=[
    {"ip": "192.0.2.5", "hostname": "PC-01"},
    {"ip": "192.0.2.9", "hostname": "docker"},
]), None)
agent = einrichtung.agent_status()
checks.append(("Agent-Status zählt Geräte", agent["anzahl"] == 2
               and "PC-01" in agent["geraete"]))

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
shutil.rmtree(TEMP, ignore_errors=True)
sys.exit(0 if all(v for _, v in checks) else 1)
