# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Fixversion muss zur Versionsreihe des installierten Pakets passen.


GEMESSEN an 10.0.20.19: 181 offene Funde auf libldb2/libtalloc2/libtbd1/
libtevent0t64, Quelle samba, Fixversionen 2:4.3.7+dfsg-1 / 2:4.13.2+dfsg-2,
installiert 2:2.11.0+samba4.22.11+dfsg-0+deb13u2. libldb traegt ein eigenes
Versionsschema (2.x), Samba-Fix ist 4.x - der Vergleich 2.11 < 4.3 gilt
formal, ist aber bedeutungslos.

Gegenprobe (Fix zurueckgenommen -> rot):
  pakete/paketluecken.py ohne `_reihe_passt` (Commit 5d2c64f^):
  4 Pruefungen rot, u.a. "libldb 2.11 gegen Samba-Fix 4.3.7 -> 0 Funde [2]".
"""
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
PAKETE = os.path.abspath(os.path.join(HIER, "..", "dienste", "pakete"))
sys.path.insert(0, "/app")
sys.path.insert(0, PAKETE)

import paketluecken as P  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


TRACKER = {
    "samba": {
        "CVE-2017-7494": {"description": "Samba RCE",
                          "releases": {"trixie": {"status": "resolved",
                                                  "fixed_version": "2:4.3.7+dfsg-1"}}},
        "CVE-2020-1472": {"description": "Zerologon",
                          "releases": {"trixie": {"status": "resolved",
                                                  "fixed_version": "2:4.13.2+dfsg-2"}}},
    }
}

# 1) Reihen-Logik
check("_versionsreihe vorhanden", hasattr(P, "_versionsreihe"))
check("_reihe_passt vorhanden", hasattr(P, "_reihe_passt"))
if hasattr(P, "_versionsreihe"):
    check("2:4.3.7+dfsg-1 -> Reihe 4", P._versionsreihe("2:4.3.7+dfsg-1") == 4)
    check("2:2.11.0+... -> Reihe 2", P._versionsreihe("2:2.11.0+samba4.22.11+dfsg-0+deb13u2") == 2)
    check("leer -> None", P._versionsreihe("") is None)
if hasattr(P, "_reihe_passt"):
    check("libldb 2.11 gegen Samba-Fix 4.3.7 -> NICHT passend",
          P._reihe_passt("2:2.11.0+samba4.22.11+dfsg-0+deb13u2",
                         "2:4.3.7+dfsg-1") is False)
    check("Samba 4.22 gegen Samba-Fix 4.3.7 -> passend",
          P._reihe_passt("2:4.22.11+dfsg-0+deb13u2", "2:4.3.7+dfsg-1") is True)
    check("libtalloc 2.x gegen 4.x -> NICHT passend",
          P._reihe_passt("2:2.4.1-1", "2:4.13.2+dfsg-2") is False)
    check("libtdb 1.4 gegen 1.4.4 -> passend",
          P._reihe_passt("1:1.4.2-1", "1:1.4.4-1") is True)
    check("ohne Reihe -> nicht verwerfen", P._reihe_passt("", "2:4.3.7") is True)

# 2) pruefe_paket wirklich aufrufen
f_libldb = P.pruefe_paket(TRACKER, "samba",
                          "2:2.11.0+samba4.22.11+dfsg-0+deb13u2", "trixie")
check("libldb-Version gegen samba-Tracker -> 0 Funde", len(f_libldb) == 0,
      len(f_libldb))

f_samba_neu = P.pruefe_paket(TRACKER, "samba", "2:4.22.11+dfsg-0+deb13u2",
                             "trixie")
check("echtes samba 4.22 ist neuer als die Fixe -> 0 Funde",
      len(f_samba_neu) == 0, len(f_samba_neu))

f_samba_alt = P.pruefe_paket(TRACKER, "samba", "2:4.2.1+dfsg-1", "trixie")
check("altes samba 4.2 -> 2 Funde offen, Fixversion bleibt",
      len(f_samba_alt) == 2 and all(f.get("fix") for f in f_samba_alt),
      len(f_samba_alt))

# 3) echte Samba-Pakete behalten ihre Funde
# echte samba/samba-common auf Stand 4.2 (aelter als die Fixe 4.3.7/4.13.2)
pakete = [{"name": "samba", "version": "2:4.2.1+dfsg-1", "quelle_paket": "samba"},
          {"name": "samba-common", "version": "2:4.2.1+dfsg-1",
           "quelle_paket": "samba"}]
b, st = P.abgleich(pakete, "Debian 13 (trixie)", tracker=TRACKER)
check("echte samba/samba-common 4.2 behalten ihre Funde", len(b) > 0, len(b))

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
