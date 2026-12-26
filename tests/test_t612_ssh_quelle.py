# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - SSH-Quelle fuer Geraete ohne Agent.


Feste Befehlsliste, kein freies Shell-Kommando; Host-Schluessel merken,
Abweichung = Abbruch; Kennwort nur ueber die Umgebung und EIN Versuch je Lauf.

Gegenprobe (Fix zurueckgenommen -> rot):
  ohne scanner/ssh_quelle.py: 1 rot ("Datei fehlt");
  Allowlist-Pruefung aus + StrictHostKeyChecking=no + Kennwort-Schleife aus:
  4 rot (freies Kommando, StrictHostKeyChecking=yes, kein ...=no).
"""
import os
import sys
import tempfile

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

import ssh_quelle as sq  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


# 1) Feste Befehlsliste
for k in ("os_release", "kernel", "dpkg", "rpm", "mitigations", "sshd_config"):
    check(f"Befehl {k} in BEFEHLE", k in sq.BEFEHLE)
check("ROOT_BEFEHLE", hasattr(sq, "ROOT_BEFEHLE") and "mitigations" in sq.ROOT_BEFEHLE)

# 2) ssh_aufruf lehnt ab
try:
    argv, grund = sq.ssh_aufruf("10.0.20.19", 22, "rm -rf /", None, "root")
except Exception as e:
    argv, grund = None, f"Fehler: {str(e)[:40]}"
check("freies Kommando wird abgelehnt",
      argv is None and "unbekannter Befehl" in str(grund), str(grund)[:60])
argv, grund = sq.ssh_aufruf("10.0.20.19", 22, "dpkg", None, "root")
check("dpkg ist erlaubt", argv is not None, grund[:60])
check("StrictHostKeyChecking=yes im Aufruf",
      any("StrictHostKeyChecking=yes" in a for a in (argv or [])),
      [a for a in (argv or []) if "Strict" in a])
argv, grund = sq.ssh_aufruf("10.0.20.19", 22, "dpkg", None, "root; rm -rf /")
check("Benutzer mit Meta abgelehnt", argv is None, grund[:60])

# 3) Host-Schluessel merken
d = tempfile.mkdtemp()
alt = sq.KNOWN_HOSTS
sq.KNOWN_HOSTS = os.path.join(d, "known_hosts")
ok, grund = sq.host_schluessel_pruefen("10.0.20.19", 22)
check("erster Kontakt: neu", ok and grund == "neu", grund)
with open(sq.KNOWN_HOSTS, "w") as f:
    f.write("10.0.20.19:22 ssh-ed25519 AAAAC3Nza...\n")
ok, grund = sq.host_schluessel_pruefen("10.0.20.19", 22)
check("zweiter Kontakt: bekannt", ok and grund == "bekannt", grund)
sq.KNOWN_HOSTS = alt

# 4) Paketliste tolerant
p = sq.pakete_aus("libldb2:amd64\t2:2.11.0+dfsg-0\nopenssl\t3.5.1-1\n\nkaputt\n")
check("2 gueltige, 1 kaputte Zeile -> 2", len(p) == 2, len(p))
check("Quelle ssh", all(x["quelle"] == "ssh" for x in p))
check("Name mit Architektur bleibt",
      p[0]["name"] == "libldb2:amd64" and p[0]["version"] == "2:2.11.0+dfsg-0")

# 5) Kennwort: ein Versuch, nicht in argv
src = open(sq.__file__, encoding="utf-8").read()
check("SSHPASS ueber env statt argv", 'env["SSHPASS"] = str(kennwort)' in src)
check("mehr als 1 Versuch abgelehnt", "kennwort_versuche > 1" in src)
check("Maskierung der Meldung", "_maskiere(" in src)

# 6) OS-Erkennung
name, ver = sq.os_aus('ID=debian\nVERSION_ID="13"\nNAME="Debian GNU/Linux"\n')
check("Debian 13", name == "debian" and ver == "13", f"{name} {ver}")

# 7) mitigations-Datei wird gelesen

check("mitigations in BEFEHLE", "mitigations" in sq.BEFEHLE)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
