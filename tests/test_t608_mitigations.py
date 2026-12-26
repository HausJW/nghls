# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - CPU-Mitigations als Haertungsfund.


Nur "Vulnerable…" wird Fund (Art haertung, Schwere aus Referenz-CVSS);
"Mitigation:" und "Not affected" sind Status auf der Geraeteseite.

Gegenprobe (Fix zurueckgenommen -> rot):
  scanner/haertung.py: die Bedingung "nur Vulnerable" abgeschaltet
  (if True): 5 rot - Status meltdown/mds, 2 Funde statt 4, cvss.
"""
import os
import sys
import tempfile

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

import haertung as H  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


# 1) Referenz-CVSS
check("Meltdown 7.5", H.SCHWERE.get("meltdown") == 7.5)
check("Spectre V1 5.6", H.SCHWERE.get("spectre_v1") == 5.6)
check("SSB 5.6", H.SCHWERE.get("spec_store_bypass") == 5.6)
check("MDS 5.6", H.SCHWERE.get("mds") == 5.6)

# 2) Dateien lesen und bewerten
d = tempfile.mkdtemp()
open(os.path.join(d, "meltdown"), "w").write("Mitigation: PTI\n")
open(os.path.join(d, "spectre_v1"), "w").write("Vulnerable: No microcode\n")
open(os.path.join(d, "spec_store_bypass"), "w").write("Vulnerable: MSR\n")
open(os.path.join(d, "mds"), "w").write("Not affected\n")
roh = H.lese(d)
check("4 Klassen gelesen", len(roh) == 4, len(roh))
check("meltdown Text", roh.get("meltdown") == "Mitigation: PTI")

status, funde = H.bewerte(roh)
check("status meltdown mitigation", status.get("meltdown") == "mitigation")
check("status mds not_affected", status.get("mds") == "not_affected")
check("vulnerable: spectre_v1 + ssb", status.get("spectre_v1") == "vulnerable"
      and status.get("spec_store_bypass") == "vulnerable")
check("2 Funde (nur Vulnerable)", len(funde) == 2, len(funde))
check("Funde haben cvss 5.6", all(f.get("cvss") == 5.6 for f in funde))

# 3) als_funde: Art haertung
af = H.als_funde(roh, "10.0.20.19")
check("2 Funde als_funde", len(af) == 2, len(af))
check("cve_art haertung", all(f.get("cve_art") == "haertung" for f in af))
check("quelle haertung", all(f.get("quelle") == "haertung" for f in af))
check("cve beginnt HAERTUNG-",
      all(str(f.get("cve", "")).startswith("HAERTUNG-") for f in af))

# 4) Host mit 3 bekannten Vulnerable
d2 = tempfile.mkdtemp()
for k in ("meltdown", "spectre_v1", "spec_store_bypass"):
    open(os.path.join(d2, k), "w").write("Vulnerable: No microcode\n")
_, f2 = H.bewerte(H.lese(d2))
check("3 Funde bei 3 Vulnerable", len(f2) == 3, len(f2))

# 5) Agent + Ingest + Job verdrahtet
AG = open(os.path.join(HIER, "..", "agent", "nghls-inventory.py"), encoding="utf-8").read()
check("hole_mitigations im Agent", "def hole_mitigations(" in AG)
check("mitigations im Agent-Dokument", '"mitigations": hole_mitigations()' in AG)
ING = open(os.path.join(HIER, "..", "dienste", "ingest", "inventar.py"), encoding="utf-8").read()
check("_mitigations_sauber im Ingest", "def _mitigations_sauber(" in ING)
JOB = open(os.path.join(HIER, "..", "dienste", "pakete", "job.py"), encoding="utf-8").read()
check("_inventare nimmt mitigations", '"mitigations"' in JOB)
check("haertung_funde im Job", "haertung_funde" in JOB)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
