# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Ergebnisseite mit Geräteblock, CVE-Seite neu geordnet."""

import os
import sys
import types
from datetime import timezone
from zoneinfo import ZoneInfo

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)
sys.path.insert(0, HIER)

import scan_page as sp  # noqa: E402
import schwachstellen_page as ssp  # noqa: E402
import _anwendung  # noqa: E402,F401

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


JOB = {
    "job_id": "scan-4cc5acd7b7", "name": "OpenSSH-Lauf", "status": "fertig",
    "zeitpunkt": "2026-12-18T09:30:00+00:00",
    "ziele": ["10.0.20.123"], "ports": [22], "tiefe": "normal",
    "ergebnisse": {"10.0.20.123": [
        {"port": 22, "protocol": "tcp", "state": "open", "name": "ssh",
         "product": "OpenSSH", "version": "8.4",
         "cpe": "cpe:/a:openbsd:openssh:8.4", "extrainfo": "protocol 2.0"}]},
    "funde": {"10.0.20.123": [
        {"cve": "CVE-2024-6387", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": True, "cvss": 8.1},
        {"cve": "CVE-2026-1001", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 7.5},
        {"cve": "CVE-2026-1002", "port": 22, "produkt": "OpenSSH",
         "version": "8.4", "kev": False, "cvss": 9.9},
        {"cve": "SSH-SCHWACH", "port": None, "produkt":
         "SSH schwache Algorithmen", "kev": False, "cvss": 4.6,
         "dienst": "haertung", "belegt_durch": "haertung"},
    ]},
    "log": ["nmap -sV 10.0.20.123"],
}
ASSET = {
    "ip": "10.0.20.123", "hostname": "testhost",
    "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Raspberry Pi",
    "model": "Model 4B", "last_seen": 1796916089,
}
INV = {"asset_id": "10.0.20.123", "hostname": "testhost",
       "os": "Debian GNU/Linux 13 (trixie)",
       "erfasst_am": "2026-12-18T08:00:00+00:00"}
CVE_DOC = {
    "cve": "CVE-2024-6387", "metasploit": True,
    "quelle_stand": "2026-12-18T14:26:36+00:00",
    "exploits": [
        {"name": "exploit/freebsd/ssh/regreSSHion", "quelle": "metasploit",
         "url": "https://github.com/rapid7/metasploit-framework/blob/master/modules/x",
         "beschreibung": "OpenSSH regreSSHion test."},
        {"name": "EDB-50001", "quelle": "exploitdb",
         "url": "https://www.exploit-db.com/exploits/50001",
         "beschreibung": "PoC."},
    ],
}


class FakeClient:
    def __init__(self, cve_da=True):
        self.cve_da = cve_da

    def get(self, index, id):
        if index == sp.JOB_INDEX and id == "scan-4cc5acd7b7":
            return {"_source": dict(JOB)}
        if index == "ndr-cve" and id == "CVE-2024-6387" and self.cve_da:
            return {"_source": dict(CVE_DOC)}
        raise KeyError(id)

    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            return {"hits": {"hits": [{"_source": dict(ASSET)}]}}
        if index == "ndr-inventory":
            return {"hits": {"hits": [{"_source": dict(INV)}]}}
        if index == "ndr-cve":
            if not self.cve_da:
                raise RuntimeError("index_not_found")
            return {"hits": {"hits": [{"_source": dict(CVE_DOC)}]}}
        return {"hits": {"hits": []}}


sp.init(FakeClient(), None, timezone.utc)
j = sp.lauf_detail("scan-4cc5acd7b7")
z = j["zeilen"][0]
g = z["geraet"]
check("lauf_detail: Geräteangaben je Ziel",
      g.get("name") == "testhost" and g.get("ip") == "10.0.20.123"
      and g.get("mac") == "aa:bb:cc:dd:ee:ff"
      and g.get("os") == "Debian GNU/Linux 13 (trixie)"
      and g.get("hersteller") == "Raspberry Pi"
      and g.get("modell") == "Model 4B" and g.get("zuletzt"), g)
check("Härtungsfund nicht in Schwachstellen",
      all("SSH-SCHWACH" not in f["cve"] for f in z["cve_liste"])
      and z["cves"] == 3, [f["cve"] for f in z["cve_liste"]])
check("Sortierung KEV zuerst, dann CVSS",
      [f["cve"] for f in z["cve_liste"]] == [
          "CVE-2024-6387", "CVE-2026-1002", "CVE-2026-1001"],
      [f["cve"] for f in z["cve_liste"]])

# Fehlende Gerätefelder werden weggelassen
FAKE_EMPTY = FakeClient()
FAKE_EMPTY.search = lambda index, body: (
    {"hits": {"hits": [{"_source": {"ip": "10.0.20.123"}}]}}
    if index == sp.ASSET_INDEX else {"hits": {"hits": []}})
sp.init(FAKE_EMPTY, None, timezone.utc)
g2 = sp.lauf_detail("scan-4cc5acd7b7")["zeilen"][0]["geraet"]
check("fehlende Geräteangaben weggelassen",
      "mac" not in g2 and "os" not in g2 and "modell" not in g2
      and "hersteller" not in g2 and "zuletzt" not in g2, g2)

sp.init(FakeClient(), None, timezone.utc)
j = sp.lauf_detail("scan-4cc5acd7b7")
req = types.SimpleNamespace(
    query_params={}, cookies={},
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None),
    url=types.SimpleNamespace(path="/scan/lauf/x", query="",
                              include_query_params=lambda **kw:
                              types.SimpleNamespace(path="/scan/lauf/x",
                                                    query="")))
html = _anwendung.env.get_template("scan_lauf.html").render(request=req, j=j)
flach = " ".join(html.split())
check("Ergebnisseite: Block Gerät mit Link und Feldern",
      'href="/schwachstellen/geraet/10.0.20.123"' in html
      and "aa:bb:cc:dd:ee:ff" in flach
      and "Debian GNU/Linux 13 (trixie)" in flach
      and "Raspberry Pi / Model 4B" in flach)
check("Ergebnisseite: Schwachstellen-Tabelle",
      all(x in flach for x in ("Kurzbeschreibung", "Mehr Infos",
                               "Bekannt ausgenutzt", "Metasploit",
                               'href="/schwachstellen/CVE-2024-6387"')))
check("kein Funde-Abschnitt, Technisch genau einmal",
      "Funde" not in flach and "SSH schwache Algorithmen" not in flach
      and html.count("<summary>Technisch</summary>") == 1)

# CVE-Seite: Reihenfolge Hintergrund -> Exploits -> Geräte -> Lösung
CVE_DOCS = [{
    "asset_id": "10.0.20.123", "cve": "CVE-2024-6387",
    "produkt": "OpenSSH", "version": "8.4", "beschreibung":
    "Race condition in OpenSSH signal handler.", "cvss": 8.1,
    "kev": True, "epss": 0.7,
    "kev_detail": {"name": "regreSSHion", "product": "OpenSSH",
                   "hinzugefuegt": "2024-07-01", "faellig": "2024-07-22"},
    "quelle": "scan", "quellen": ["scan"], "stand":
    "2026-12-18T08:00:00+00:00",
}]


class CveClient:
    def get(self, index, id):
        if index == "ndr-cve" and id == "CVE-2024-6387":
            return {"_source": dict(CVE_DOC)}
        raise KeyError(id)

    def search(self, index, body):
        if index == ssp.INDEX:
            return {"hits": {"hits": [{"_source": d} for d in CVE_DOCS]}}
        if index == ssp.ASSET_INDEX:
            return {"hits": {"hits": [{"_source": {
                "ip": "10.0.20.123", "hostname": "testhost",
                "inventar": {"os": "Debian GNU/Linux 13 (trixie)"}}}]}}
        return {"hits": {"hits": []}}


ssp.init(CveClient(), None, ZoneInfo("Europe/Berlin"))
c = ssp._detail("CVE-2024-6387")
check("CVE _detail: Exploits aus ndr-cve",
      c and c.get("metasploit") is True
      and len(c.get("exploits") or []) == 2
      and c.get("quelle_stand"), c.get("exploits") if c else None)
check("CVE _detail: Quellen und Stand",
      c.get("quellen") == ["scan"] and c.get("stand"), c.get("quellen"))

req2 = types.SimpleNamespace(
    query_params={}, cookies={},
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None),
    url=types.SimpleNamespace(path="/schwachstellen/CVE-2024-6387", query="",
                              include_query_params=lambda **kw:
                              types.SimpleNamespace(path="/x", query="")))
html2 = _anwendung.env.get_template("schwachstellen_cve.html").render(
    request=req2, c=c, zurueck="/schwachstellen", zurueck_text=None,
    filter_hinweis=None, filter_reset="/schwachstellen", tab_links=[])
pos = {k: html2.find('id="%s"' % k)
       for k in ("hintergrund", "exploits", "geraete", "loesung")}
check("CVE-Seite: Reihenfolge Hintergrund → Exploits → Geräte → Lösung",
      all(v > 0 for v in pos.values())
      and pos["hintergrund"] < pos["exploits"] < pos["geraete"] < pos["loesung"],
      pos)
flach2 = " ".join(html2.split())
check("CVE-Seite: kein Funde-Abschnitt und kein Wort Funde, kein #funde",
      'id="funde"' not in html2 and "Funde" not in flach2
      and "cve.findings_heading" not in html2)
check("CVE-Seite: Metasploit/Exploit-DB mit Link und Quellenstand",
      "Metasploit" in html2 and "Exploit-DB" in html2
      and "exploit/freebsd/ssh/regreSSHion" in html2
      and 'rel="noopener"' in html2 and "Quellenstand" in " ".join(html2.split()))

ssp.init(type("X", (), {"get": lambda *a, **k: (_ for _ in ()).throw(KeyError()),
                       "search": lambda *a, **k: (_ for _ in ()).throw(RuntimeError())})(),
         None, ZoneInfo("Europe/Berlin"))
c0 = ssp._detail("CVE-2024-6387")
check("CVE-Seite: fehlender ndr-cve-Index kein Fehler",
      c0 is None or (c0.get("exploits") == [] and c0.get("metasploit") is False))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
