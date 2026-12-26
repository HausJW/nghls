# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Kernel-ABI: Metapaket/Purge statt --only-upgrade auf alten Namen."""

import os
import sys
from datetime import timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import schwachstellen_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


OLD = ("linux-headers-6.12.57+deb13-amd64, "
       "linux-headers-6.12.57+deb13-common, linux-kbuild-6.12.57+deb13")
INFO = {"os": "Debian GNU/Linux 13 (trixie)"}


def doc(cve, paket=OLD, version="6.12.57-1", fix="6.12.85-1"):
    return {
        "asset_id": "10.0.20.19", "cve": cve, "paket": paket,
        "version": version, "fix": fix, "quelle_paket": "linux",
        "quelle": "paket", "quellen": ["paket"], "status": "offen",
        "kev": False, "epss": 0.1, "cvss": 7.0, "punkte": 0,
        "ist_cve": True, "cvss_vektor": "CVSS:3.1/AV:N",
        "beschreibung": "",
    }


def inventar(namen):
    return {"vorhanden": True,
            "pakete": {n: {"version": v, "quelle": "agent"}
                       for n, v in namen.items()}}


class FakeClient:
    def __init__(self, docs):
        self.docs = docs

    def search(self, index, body):
        return {"hits": {"total": {"value": len(self.docs)},
                         "hits": [{"_source": d} for d in self.docs]}}


# 1) Alt-ABI installiert, Fix 6.12.85: Metapaket nennen, kein --only-upgrade
inv_alt = inventar({"linux-headers-6.12.57+deb13-amd64": "6.12.57-1",
                    "linux-headers-6.12.57+deb13-common": "6.12.57-1",
                    "linux-kbuild-6.12.57+deb13": "6.12.57-1"})
b = sp._beheben(doc("CVE-2026-3001"), INFO, inv_alt)
alle_cmd = " ".join(c["text"] for c in b["befehle"])
alle_txt = alle_cmd + " " + b["hinweis"]
check("Alt-ABI: kein --only-upgrade auf alten Namen",
      "--only-upgrade" not in alle_txt, alle_txt)
check("Alt-ABI: neues ABI linux-headers-6.12.85+deb13-amd64 genannt",
      "linux-headers-6.12.85+deb13-amd64" in alle_txt, alle_txt)
check("Alt-ABI: Metapaket linux-image-amd64 linux-headers-amd64",
      "linux-image-amd64 linux-headers-amd64" in alle_txt, alle_txt)
check("Alt-ABI: full-upgrade und alten Namen entfernen",
      "full-upgrade" in alle_txt and "entfernen" in alle_txt, alle_txt)

# 2) Gleiche Fehlerart im CVE-Lösungsblock (_befehl)
lb = sp._befehl(
    {"os": "debian", "release": "trixie", "paket": "linux",
     "version": "6.12.85-1"},
    {"paket": OLD, "quelle_paket": "linux", "fix": "6.12.85-1",
     "version": "6.12.57-1"})
check("Lösungsblock: kein --only-upgrade für Kernel",
      "--only-upgrade" not in lb["befehl"])
check("Lösungsblock: Metapaket und neues ABI",
      "linux-image-amd64 linux-headers-amd64" in lb["befehl"]
      and "linux-headers-6.12.85+deb13-amd64" in lb["hinweis"],
      lb)

# 3) Altlast: alte + neue ABI installiert -> purge, nicht Upgrade
inv_beide = inventar({
    "linux-headers-6.12.57+deb13-amd64": "6.12.57-1",
    "linux-headers-6.12.57+deb13-common": "6.12.57-1",
    "linux-kbuild-6.12.57+deb13": "6.12.57-1",
    "linux-headers-6.12.122+deb13-amd64": "6.12.122-1",
    "linux-headers-6.12.122+deb13-common": "6.12.122-1",
})
b2 = sp._beheben(doc("CVE-2026-3002"), INFO, inv_beide)
cmd2 = " ".join(c["text"] for c in b2["befehle"])
check("Altlast mit neuer ABI: purge und kein --only-upgrade",
      b2.get("altlast") is True and "remove --purge" in cmd2
      and "--only-upgrade" not in cmd2, (b2.get("altlast"), cmd2))
check("Altlast: Text nennt Altlast entfernen",
      "Altlast" in b2["hinweis"] and "entfernen" in b2["hinweis"],
      b2["hinweis"])

# 4) Nur neue ABI installiert -> Altlast bleibt purge, Kopfzahl fällt
inv_nur_neu = inventar({
    "linux-headers-6.12.122+deb13-amd64": "6.12.122-1",
    "linux-headers-6.12.122+deb13-common": "6.12.122-1",
})
b3 = sp._beheben(doc("CVE-2026-3003"), INFO, inv_nur_neu)
check("nur neue ABI: Altlast entfernen statt --only-upgrade",
      b3.get("altlast") is True
      and "remove --purge" in " ".join(c["text"] for c in b3["befehle"])
      and "--only-upgrade" not in b3["hinweis"], b3)

sp.init(FakeClient([doc("CVE-2026-3010"), doc("CVE-2026-3011")]),
        None, timezone.utc)
g = sp._paket_gruppen("10.0.20.19", INFO, inv_nur_neu,
                      INFO["os"])
check("Gruppe zählt nicht mehr als offener Fixbedarf",
      g["offen"] == 0 and g["pakete"] == 0 and g["altlasten"] == 1,
      (g["offen"], g["pakete"], g["altlasten"]))
check("Altlast-Zeile trägt purge-Handlung",
      g["zeilen"] and g["zeilen"][0]["altlast"] is True
      and "remove --purge" in g["zeilen"][0]["handlung"]
      and "--only-upgrade" not in g["zeilen"][0]["handlung"],
      g["zeilen"][:1])

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
