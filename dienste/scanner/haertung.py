# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": CPU-Mitigations als Haertungsfund.


OpenVAS meldet fuer pihole 3 Funde "Missing Linux kernel mitigations"
(Meltdown, Spectre V1, SSB; 80 %). Wir haben diese Klasse nicht.

Quelle ist `/sys/devices/system/cpu/vulnerabilities/*` auf dem Linux-Host:
eine Datei je Klasse, Inhalt z. B.

    Mitigation: PTI
    Vulnerable: No microcode
    Not affected

Nur "Vulnerable..." wird ein Fund (neue Art `haertung`). "Not affected"
und "Mitigation:" sind Status auf der Geraeteseite, kein Fund.
"""
import os
import re

# Referenz-CVSS je Klasse (Auftrag ). Schlüssel: Dateiname im sysfs.

SCHWERE = {
    "meltdown": 7.5,
    "spectre_v1": 5.6,
    "spectre_v2": 5.6,
    "spec_store_bypass": 5.6,   # SSB
    "mds": 5.6,
    "l1tf": 5.6,
    "swapgs": 5.6,
    "retbleed": 5.6,
    "srbds": 5.6,
    "mmio_stale_data": 5.6,
    "downfall": 5.6,
    "reg_file_data_sampling": 5.6,
    "spec_rstack_overflow": 5.6,
    "gds": 5.6,
    "srso": 5.6,
}

# Anzeigename je Klasse
NAME = {
    "meltdown": "Meltdown",
    "spectre_v1": "Spectre V1",
    "spectre_v2": "Spectre V2",
    "spec_store_bypass": "SSB",
    "mds": "MDS",
    "l1tf": "L1TF",
    "swapgs": "SwapGS",
    "retbleed": "Retbleed",
    "srbds": "SRBDS",
    "mmio_stale_data": "MMIO Stale Data",
    "downfall": "Downfall",
    "reg_file_data_sampling": "Register File Data Sampling",
    "spec_rstack_overflow": "SRSO",
    "gds": "GDS",
    "srso": "SRSO",
}

SYSFS = "/sys/devices/system/cpu/vulnerabilities"


def lese(pfad=SYSFS):
    """Rohtext der sysfs-Dateien -> {klasse: text}. Fehlt der Ordner: {}."""
    aus = {}
    try:
        namen = sorted(os.listdir(pfad))
    except OSError:
        return aus
    for n in namen:
        p = os.path.join(pfad, n)
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                aus[n] = f.read().strip()
        except OSError:
            continue
    return aus


def bewerte(roh):
    """{klasse: text} -> (status, funde).

    status:  {klasse: "vulnerable" | "mitigation" | "not_affected" | "unklar"}
    funde:   [{"klasse", "name", "cvss", "text", "punkte"}]
    """
    status, funde = {}, []
    for klasse, text in (roh or {}).items():
        t = str(text or "").strip()
        tl = t.lower()
        if tl.startswith("vulnerable"):
            st = "vulnerable"
            funde.append({
                "klasse": klasse,
                "name": NAME.get(klasse, klasse),
                "cvss": SCHWERE.get(klasse, 5.6),
                "text": t[:200],
                "punkte": 0,
            })
        elif tl.startswith("not affected"):
            st = "not_affected"
        elif tl.startswith("mitigation"):
            st = "mitigation"
        else:
            st = "unklar"
        status[klasse] = st
    return status, funde


def als_funde(roh, asset_id):
    """Funde in der Form, die ndr-schwachstellen erwartet (Art haertung)."""
    _status, funde = bewerte(roh)
    aus = []
    for f in funde:
        aus.append({
            "asset_id": asset_id,
            "cve": f"HAERTUNG-{f['klasse'].upper()}",
            "cve_art": "haertung",
            "quelle": "haertung",
            "paket": f"CPU-Mitigation {f['name']}",
            "beschreibung": f["text"],
            "cvss": f["cvss"],
            "schwere": f["cvss"],
            "punkte": f["punkte"],
            "fix": "",
        })
    return aus
