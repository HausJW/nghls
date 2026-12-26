# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""PBS-Zertifikat: beglaubigte Zertifikate duerfen sich erneuern.

Ein oeffentliches Zertifikat (Let's Encrypt) wechselt bei jeder Erneuerung den
Fingerabdruck. Vorher galt das als Angriff und die Sicherungen wurden still
nicht mehr geholt; die Folge waren falsche "keine Sicherung"-Alarme.
"""
import os
import sys
import tempfile

sys.path.insert(0, "/app")
sys.path.insert(0, os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "dienste", "discovery")))

import pbs  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


def fall(beglaubigt, neu, gemerkt):
    pbs._fingerprint = lambda url, timeout=8: neu
    pbs._beglaubigt = lambda url, timeout=8: beglaubigt
    tmp = tempfile.mktemp(suffix=".json")
    pbs.FINGERPRINT_DATEI = tmp
    if gemerkt:
        pbs._merken(gemerkt)
    ok, befund = pbs.zertifikat_pruefen("https://pbs.example/")
    return ok, befund, pbs._gemerkt()


ALT, NEU = "a" * 64, "b" * 64

ok, befund, g = fall(True, NEU, ALT)
check("beglaubigt: neuer Fingerabdruck wird angenommen", ok, befund)
check("beglaubigt: neuer Fingerabdruck wird gemerkt", g == NEU, g[:8])

ok, befund, g = fall(False, NEU, ALT)
check("selbstsigniert: Wechsel bleibt abgelehnt", not ok, befund)
check("selbstsigniert: alter Fingerabdruck bleibt", g == ALT, g[:8])

ok, befund, g = fall(False, ALT, ALT)
check("selbstsigniert: gleicher Fingerabdruck gilt", ok, befund)

ok, befund, g = fall(False, NEU, "")
check("erstes Mal: Fingerabdruck wird gemerkt", ok and g == NEU, befund)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{str(info)[:120]}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
