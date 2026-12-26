# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Quelle entfernen: env-Keys, Liste, Prüfzustand; fremde bleiben."""

import json
import os
import shutil
import sys
import tempfile

TEMP = tempfile.mkdtemp(prefix="t624-")
os.environ["NGHLS_DATA_DIR"] = TEMP
os.environ["QUELLEN_ENV"] = os.path.join(TEMP, "config", "quellen.env")
os.environ["SOURCES_YAML"] = os.path.join(TEMP, "sources.yaml")
os.environ["SCAN_TARGETS"] = os.path.join(TEMP, "scan_targets.yaml")
os.environ["SETTINGS_FILE"] = os.path.join(TEMP, "settings.json")

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import einrichtung as E  # noqa: E402
import sources_page as S  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


START_ENV = {
    "OTX_API_KEY": "otx-geheim",
    "PROXMOX_URL": "https://pve.example:8006",
    "PROXMOX_TOKEN": "pve-token",
    "HA_URL": "http://ha.example:8123",
    "HA_TOKEN": "ha-token",
    "UNIFI_URL": "https://unifi.example",
    "UNIFI_USER": "viewer",
    "UNIFI_PASS": "unifi-geheim",
    "SSH_HOST": "10.0.20.19",
    "SSH_USER": "scan",
    "SSH_PASS": "ssh-geheim",
    "SSH_ROOT": "nein",
    "VT_API_KEY": "vt-geheim",
}
E.quellen_schreiben(START_ENV)
with open(S.YAML_PATH, "w", encoding="utf-8") as fh:
    fh.write("udm:\n  - 10.0.0.1\nunifi-ap:\n  - 10.0.0.2\n"
             "ipfix:\n  - 10.0.0.3\nhomeassistant:\n  - 10.0.0.52\n"
             "proxmox:\n  - 10.0.0.54\n  transporte: ipfix\n")
E.speichern({"pruefungen": {
    "otx": {"ok": True, "satz": "ok"},
    "ha": {"ok": True, "satz": "ok"},
    "proxmox": {"ok": True, "satz": "ok"},
    "ssh": {"ok": True, "satz": "ok"},
}})

# 1) Env-Quelle OTX: nur OTX_API_KEY weg, fremde unberührt
r = S.quelle_entfernen("otx", kinds="otx")
werte = E.quellen_lesen()
check("OTX entfernen -> 303 auf /sources",
      getattr(r, "status_code", None) == 303
      and getattr(r, "headers", {}).get("location", "").startswith(
          "/sources?ok="), getattr(r, "headers", None))
check("OTX_API_KEY gelöscht", "OTX_API_KEY" not in werte, werte)
check("fremde env-Keys unberührt",
      werte.get("PROXMOX_TOKEN") == "pve-token"
      and werte.get("HA_TOKEN") == "ha-token"
      and werte.get("UNIFI_PASS") == "unifi-geheim"
      and werte.get("VT_API_KEY") == "vt-geheim", werte)
pruef = E.laden().get("pruefungen") or {}
check("Prüfzustand OTX zurückgesetzt",
      "otx" not in pruef and "ha" in pruef and "proxmox" in pruef,
      pruef)

# 2) SSH-Altbestand: SSH_* weg, andere bleiben
S.quelle_entfernen("ssh", kinds="ssh")
werte = E.quellen_lesen()
check("SSH_* gelöscht", not any(k.startswith("SSH_") for k in werte),
      [k for k in werte if k.startswith("SSH_")])
check("andere Quellen nach SSH unberührt",
      werte.get("HA_TOKEN") == "ha-token"
      and werte.get("PROXMOX_TOKEN") == "pve-token", werte)
check("Prüfzustand SSH zurückgesetzt",
      "ssh" not in (E.laden().get("pruefungen") or {}))

# 3) UniFi-Karte (udm + unifi): UNIFI_* und YAML udm/unifi-ap weg
S.quelle_entfernen("unifi", kinds="udm,unifi")
werte = E.quellen_lesen()
daten, _ = S.load_sources()
check("UniFi: UNIFI_* gelöscht",
      not any(k.startswith("UNIFI_") for k in werte), werte)
check("UniFi: udm und unifi-ap aus sources.yaml weg",
      "udm" not in daten and "unifi-ap" not in daten, daten)
check("UniFi: fremde env-Keys unberührt",
      werte.get("HA_TOKEN") == "ha-token"
      and werte.get("PROXMOX_TOKEN") == "pve-token", werte)

# 4) Home-Assistant-Karte (ha + homeassistant)
S.quelle_entfernen("ha", kinds="ha,homeassistant")
werte = E.quellen_lesen()
daten, _ = S.load_sources()
check("HA: HA_* gelöscht, YAML homeassistant weg",
      not any(k.startswith("HA_") for k in werte)
      and "homeassistant" not in daten, (werte, daten))
check("HA: Proxmox und VT unberührt",
      werte.get("PROXMOX_TOKEN") == "pve-token"
      and werte.get("VT_API_KEY") == "vt-geheim", werte)

# 5) Unbekannte Quelle: nichts löschen
vorher = E.quellen_lesen()
r = S.quelle_entfernen("quatsch", kinds="quatsch")
check("unbekannte Quelle wird abgelehnt",
      getattr(r, "status_code", None) == 303
      and "fehler=" in getattr(r, "headers", {}).get("location", "")
      and E.quellen_lesen() == vorher, getattr(r, "headers", None))

# 6) Listen-Quelle: Eintrag über sources_remove entfernbar
r2 = S.sources_remove("ipfix", "10.0.0.3")
daten, _ = S.load_sources()
check("IPFIX-Eintrag entfernt, andere Liste bleibt",
      getattr(r2, "status_code", None) == 303
      and daten.get("ipfix", []) == []
      and daten.get("proxmox") == ["10.0.0.54"], daten)

# 7) Karte eingerichtet-Flag
g = S.gruppiere([{"kind": "otx", "label": "OTX", "gesetzt": True}])
check("gruppiere markiert eingerichtete Karte", g[0].get("eingerichtet")
      is True)

# 8) Vorlage enthält Entfernen-Knopf mit Rückfrage
tpl = open(os.path.join(UI, "templates", "quellen.html"),
           encoding="utf-8").read()
check("quellen.html: Entfernen-Formular mit confirm",
      "/entfernen" in tpl and "confirm(" in tpl
      and "source.remove_source" in tpl)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
shutil.rmtree(TEMP, ignore_errors=True)
sys.exit(0 if rot == 0 else 1)
