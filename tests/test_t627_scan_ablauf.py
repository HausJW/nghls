# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Scan: ein Formular mit Profil/Name, Freigabe-Hinweis, lesbare Ergebnisse."""

import os
import sys
import tempfile
import types
from datetime import datetime, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import scan_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


class FakeClient:
    def __init__(self, jobs=None):
        self.jobs = jobs or {}
        self.namen = {"10.0.0.5": "pihole"}

    def get(self, index, id):
        if index == sp.JOB_INDEX and id in self.jobs:
            return {"_source": dict(self.jobs[id])}
        raise KeyError(id)

    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            return {"hits": {"hits": [
                {"_source": {"ip": ip, "hostname": hn}}
                for ip, hn in self.namen.items()]}}
        if index == "ndr-schwachstellen":
            return {"hits": {"hits": []}}
        return {"hits": {"hits": []}}


# 1) Profile setzen Ports/Tiefe; Name wird übernommen (max 80)
sp.init(FakeClient(), None, timezone.utc)
sp.liste_lesen = lambda: {"vorhanden": True,
                          "allow": [{"adresse": "10.0.0.5", "kommentar": ""}],
                          "deny": []}
gesehen = []
_orig_starten = sp.starten
sp.starten = lambda *a, **k: (gesehen.append((a, k, sp._NAECHSTER_LAUF_NAME)) or ("scan-test", None))
_orig_ports = sp._ports_aufloesen
sp._ports_aufloesen = lambda modus, eigene, ziele: [22]
_orig_ziele = sp._ziele_aufloesen
sp._ziele_aufloesen = lambda modus, ziele, bereich: ["10.0.0.5"]

for prof, erwartet in (("schnell", ("top100", "leicht")),
                       ("standard", ("profil", "normal")),
                       ("gruendlich", ("profil", "gruendlich"))):
    gesehen.clear()
    # ports_modus wird über _ports_aufloesen aufgerufen -> Aufruf protokollieren
    port_modi = []
    sp._ports_aufloesen = lambda modus, eigene, ziele, _pm=port_modi: (_pm.append(modus) or [22])
    sp.scan_start(ziele_modus="auswahl", ziele="10.0.0.5", profil=prof,
                  name="Mein Lauf", takt_s="0", iot_ok="0", manuell="0",
                  aktion="start", bestaetigt="0", ssh_user="",
                  ssh_port="22", ssh_key="", ssh_pass="", ssh_root="0")
    args, kwargs, name_gesehen = gesehen[0]
    tiefe = args[2] if len(args) > 2 else kwargs.get("tiefe")
    check(f"Profil {prof}: Ports {erwartet[0]}, Tiefe {erwartet[1]}",
          port_modi and port_modi[0] == erwartet[0] and tiefe == erwartet[1],
          (port_modi, tiefe))
    check(f"Profil {prof}: Name im Job", name_gesehen == "Mein Lauf",
          name_gesehen)

gesehen.clear()
sp.scan_start(ziele_modus="auswahl", ziele="10.0.0.5", profil="standard",
              name="x" * 100, takt_s="0", iot_ok="0", manuell="0",
              aktion="start", bestaetigt="0", ssh_user="",
              ssh_port="22", ssh_key="", ssh_pass="", ssh_root="0")
args, kwargs, name_job = gesehen[0]
check("Name auf 80 Zeichen begrenzt", len(name_job) == 80, len(name_job))

# 2) Nicht freigegebenes Ziel -> Hinweis, kein Start; Ein-Klick mit Bestätigung
sp._ports_aufloesen = _orig_ports
sp._ziele_aufloesen = _orig_ziele
sp.starten = _orig_starten
sp.liste_lesen = lambda: {"vorhanden": True, "allow": [], "deny": []}
captured = {}


class FakeTemplates:
    def TemplateResponse(self, name, context, **kw):
        captured.update(name=name, context=context)
        return types.SimpleNamespace(status_code=200, name=name, context=context)


sp.templates = FakeTemplates()
gesehen.clear()
sp.starten = lambda *a, **k: (gesehen.append((a, k)) or ("scan-neu", None))
sp._ports_aufloesen = lambda modus, eigene, ziele: [22]
gesehen.clear()
sp.scan_start(ziele_modus="auswahl", ziele="10.0.0.99", profil="standard",
              name="Frei", takt_s="0", iot_ok="0", manuell="0",
              aktion="start", bestaetigt="0", ssh_user="",
              ssh_port="22", ssh_key="", ssh_pass="", ssh_root="0")
sctx = captured["context"]["s"]
check("nicht freigegeben: kein Start, Hinweis mit Ziel",
      not gesehen and captured.get("name") == "scan.html"
      and sctx.get("freigabe_noetig") == ["10.0.0.99"], sctx.get("freigabe_noetig"))
check("Formularwerte bleiben erhalten",
      sctx.get("form", {}).get("name") == "Frei"
      and sctx.get("form", {}).get("profil") == "standard", sctx.get("form"))

freigegeben = []
sp.freigeben = lambda z, g: (freigegeben.append(z) or (True, ""))
gesehen.clear()
sp.scan_start(ziele_modus="auswahl", ziele="10.0.0.99", profil="standard",
              name="Frei", takt_s="0", iot_ok="0", manuell="0",
              aktion="freigeben", bestaetigt="1", ssh_user="",
              ssh_port="22", ssh_key="", ssh_pass="", ssh_root="0")
check("freigeben und scannen: freigegeben und gestartet",
      freigegeben == ["10.0.0.99"] and len(gesehen) == 1, (freigegeben, gesehen))

# 3) Vorlage speichern speichert Profil
sp.VORLAGEN_PATH = os.path.join(tempfile.mkdtemp(prefix="t627-"), "vorlagen.json")
sp.scan_vorlage(vorlage_name="Wochenlauf", profil="standard",
                ziele_modus="auswahl", ziele="10.0.0.5", manuell="0",
                ports_modus="profil", tiefe="normal")
v = sp.vorlagen().get("Wochenlauf") or {}
check("Vorlage trägt Profil und Ports/Tiefe",
      v.get("profil") == "standard" and v.get("ports_modus") == "profil"
      and v.get("tiefe") == "normal", v)

# 4) Vorlage: Formular
tpl = open(os.path.join(UI, "templates", "scan.html"), encoding="utf-8").read()
check("ein Formular mit Profilen",
      all(x in tpl for x in ('name="profil"', 'value="schnell"',
                             'value="standard"', 'value="gruendlich"',
                             'name="name"', 'maxlength="80"')),
      "Profil/Name fehlt")
check("Mehr Optionen eingeklappt",
      "<details" in tpl and "mehr-optionen" in tpl
      and all(x in tpl for x in ('name="ssh_user"', 'name="takt_s"',
                                 'name="rate"', 'name="timeout"')),
      "")
check("Freigabe-Link und ein Formular für Vorlage",
      'href="/scan/ziele"' in tpl and 'formaction="/scan/vorlage"' in tpl
      and "s.freigabe_noetig" in tpl and "freigeben und scannen" in tpl or "scan.release_and_scan" in tpl)
check("Freigabe-Liste nicht mehr über dem Formular",
      "scan.release_heading" not in tpl)

# 5) Ergebnisseite: lauf_detail + Vorlage
JOB = {
    "job_id": "scan-abc123", "name": "Wochenlauf", "status": "fertig",
    "zeitpunkt": "2026-12-18T09:30:00+00:00",
    "ziele": ["10.0.0.5"], "ports": [22, 80], "tiefe": "normal",
    "ergebnisse": {"10.0.0.5": [
        {"port": 22, "protocol": "tcp", "state": "open", "name": "ssh",
         "product": "OpenSSH", "version": "8.4",
         "cpe": "cpe:/a:openbsd:openssh:8.4", "extrainfo": "protocol 2.0"}]},
    "funde": {"10.0.0.5": [
        {"cve": "CVE-2026-1001", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 5.3},
        {"cve": "CVE-2026-1002", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": True, "cvss": 9.8},
        {"cve": "CVE-2026-1003", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 7.5},
        {"cve": "CVE-2026-1004", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 4.0},
        {"cve": "CVE-2026-1005", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 3.0},
    ]},
    "log": ["nmap -sV 10.0.0.5"],
}
sp.init(FakeClient({"scan-abc123": JOB}), None, timezone.utc)
j = sp.lauf_detail("scan-abc123")
z = j["zeilen"][0]
check("Ergebnis: Gerätename und lesbare Funde",
      z["name"] == "pihole" and z["funde_top"][0]["label"]
      == "OpenSSH 8.4 · 22/tcp", z.get("funde_top", [None])[0])
check("KEV zuerst, Rest zählt",
      z["funde_top"][0]["kev"] is True and len(z["funde_top"]) == 3
      and z["funde_weitere"] == 2, (z["funde_top"], z["funde_weitere"]))
check("Schwere gesetzt", z["funde_top"][0]["stufe"] == "kritisch",
      z["funde_top"][0])

sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

req = types.SimpleNamespace(
    query_params={}, cookies={},
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None),
    url=types.SimpleNamespace(path="/scan/lauf/scan-abc123", query="",
                              include_query_params=lambda **kw:
                              types.SimpleNamespace(path="/scan/lauf/scan-abc123",
                                                    query="")))
html = _anwendung.env.get_template("scan_lauf.html").render(request=req, j=j)
flach = " ".join(html.split())
check("Kopfzeile wie Schwachstellen-Seite",
      "Scan vom 18.12. 09:30 · 1 Ziel · 1 offener Dienst · 5 Schwachstellen · 1 ausnutzbar"
      in flach, flach[:300])
check("Titel ist der Name", "<title>Wochenlauf" in html and "<h2>Wochenlauf</h2>" in html)
check("keine KPI-Kacheln/Erklärsätze",
      'class="kpis"' not in html and "CVEs aus Scans" not in html)
check("Zeile: Gerät, Umfang, Fund, Schwere, Mehr Infos, weitere",
      all(x in flach for x in ("pihole", "1 Dienst · 5 Schwachstellen",
                               'href="/schwachstellen/CVE-2026-1002"',
                               "OpenSSH 8.4 · 22/tcp", "kritisch",
                               "Mehr Infos", "2 weitere")))
check("Technisch zugeklappt mit CPE/Extrainfo/Kennung",
      "Technisch" in flach and "cpe:/a:openbsd:openssh:8.4" in html
      and "protocol 2.0" in html and "CVE-2026-1002" in html)
check("CPE/Extrainfo nicht im sichtbaren Teil",
      "cpe:/a:openbsd" not in html.split('<details class="technisch"')[0]
      and "protocol 2.0" not in html.split('<details class="technisch"')[0])
check("Übersicht/Verlauf zeigen den Namen",
      "j.name or j.job_id" in open(os.path.join(UI, "templates", "scan_uebersicht.html"), encoding="utf-8").read())

_s = {"fehler": None, "scanner_warnung": None, "ziel_liste_warnung": None,
      "vorlage": None, "form": {}, "ziel": None, "vorlagen": [],
      "ziel_ist_iot": False, "iot_netz_hinweis": "", "freigabe_noetig": [],
      "job": None, "laeufe": [], "freigabe_pfad": "/x",
      "liste": {"deny": [], "allow": []}}
h_scan = _anwendung.env.get_template("scan.html").render(request=req, s=_s)
check("scan.html rendert mit Profil und Freigabe-Link",
      'name="profil"' in h_scan and 'href="/scan/ziele"' in h_scan
      and 'formaction="/scan/vorlage"' in h_scan)
h_frei = _anwendung.env.get_template("scan_freigaben.html").render(request=req, s=_s)
check("scan_freigaben.html rendert", "Freigabe" in h_frei
      and 'action="/scan/freigabe"' in h_frei)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
