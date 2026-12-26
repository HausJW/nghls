# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - SSH- und TLS-Konfiguration von aussen pruefen.


Enge Allowlist: nur ssh2-enum-algos (22) und ssl-enum-ciphers (TLS-Ports),
kein pauschal --script, kein vuln/exploit. Ein Fund je Host und Art.

Gegenprobe (Fix zurueckgenommen -> rot):
  haertung_scan.py: Allowlist-Pruefung aus (if False) + Muster abgeschaltet:
  2 rot (Skript vuln abgelehnt, hmac-sha1 erkannt);
  scanner.py: haertung_scan liefert [] -> 1 rot (SSH-Befund).
"""
import os
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.abspath(os.path.join(HIER, "..", "dienste", "scanner"))
sys.path.insert(0, "/app")
sys.path.insert(0, SCANNER)

import haertung_scan as hs  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


# 1) Allowlist
check("nur zwei Skripte",
      set(hs.ERLAUBT) == {"ssh2-enum-algos", "ssl-enum-ciphers"})
argv, grund = hs.nmap_aufruf("10.0.20.19", 22, "ssh2-enum-algos")
check("ssh2-enum-algos auf 22 erlaubt", argv is not None, str(grund)[:40])
check("kein --script vuln", "vuln" not in (argv or []))
argv, grund = hs.nmap_aufruf("10.0.20.19", 22, "vuln")
check("Skript vuln abgelehnt", argv is None and "nicht erlaubt" in grund,
      str(grund)[:40])
argv, grund = hs.nmap_aufruf("10.0.20.19", 443, "ssh2-enum-algos")
check("ssh2-enum-algos nur 22", argv is None, str(grund)[:40])
argv, grund = hs.nmap_aufruf("10.0.20.19", 443, "ssl-enum-ciphers")
check("ssl-enum-ciphers auf 443 erlaubt", argv is not None)

# 2) ssh_schwach
xml = """<script id="ssh2-enum-algos"><table key="mac_algorithms">
<elem>umac-64-etm@openssh.com</elem><elem>hmac-sha2-256</elem>
<elem>hmac-sha1-etm@openssh.com</elem><elem>hmac-sha1</elem>
</table>
<table key="encryption_algorithms"><elem>aes128-ctr</elem><elem>3des-cbc</elem></table>
<table key="kex_algorithms"><elem>curve25519-sha256</elem><elem>diffie-hellman-group1-sha1</elem></table>
</script>"""
bef = hs.ssh_schwach(xml)
check("hmac-sha1 erkannt", any(b == "hmac-sha1" for b in bef), str(bef))
check("3des erkannt", any("3des" in b for b in bef), str(bef))
check("diffie-hellman-group1 erkannt", any("group1" in b for b in bef), str(bef))
check("aes128-ctr nicht als schwach", not any(b == "aes128-ctr" for b in bef))

xml_hart = """<script id="ssh2-enum-algos">
<elem>hmac-sha2-256-etm@openssh.com</elem><elem>aes256-gcm@openssh.com</elem>
<elem>curve25519-sha256</elem><elem>ssh-ed25519</elem></script>"""
check("gehaerteter sshd: 0", hs.ssh_schwach(xml_hart) == [], str(hs.ssh_schwach(xml_hart)))

# 3) tls_alt
t = hs.tls_alt("<elem>TLSv1.0</elem><elem>TLSv1.2</elem><elem>3DES</elem>")
check("TLSv1.0 erkannt", any("1.0" in x for x in t), str(t))
check("TLS 1.2+ = 0", hs.tls_alt("<elem>TLSv1.2</elem><elem>TLS_AES_256_GCM_SHA384</elem>") == [])

# 4) ein Fund je Host und Art
f = hs.als_funde("10.0.20.19", ["hmac-sha1", "hmac-sha1-etm", "3des"], ["TLSv1.0"])
check("2 Funde (ssh + tls)", len(f) == 2, len(f))
check("ssh-Fund heisst SSH-SCHWACH", any(x["cve"] == "SSH-SCHWACH" for x in f))
check("tls-Fund heisst TLS-ALT", any(x["cve"] == "TLS-ALT" for x in f))
f2 = hs.als_funde("10.0.20.19", ["hmac-sha1", "hmac-sha1-etm", "hmac-md5"], [])
check("3 Algorithmen -> 1 Fund", len(f2) == 1, len(f2))
check("kein Fund ohne Befund", hs.als_funde("x", [], []) == [])

# 5) Scanner-Bindung
SCN = open(os.path.join(HIER, "..", "dienste", "scanner", "scanner.py"), encoding="utf-8").read()
check("haertung_scan im Scanner", "def haertung_scan(" in SCN)
check("Aufruf je Ziel", "haertung_scan(ziel, dienste)" in SCN)
check("nur Port 22 fuer ssh", 'nmap_aufruf(ziel, 22, "ssh2-enum-algos")' in SCN)
check("haertung_funde in abschluss", "haertung_funde.items()" in SCN)

# 6) haertung_scan funktional (nmap-Attrappe)
aufrufe = []
XML = """<?xml version="1.0"?><nmaprun><host><ports><port portid="22">
<script id="ssh2-enum-algos"><table key="mac_algorithms">
<elem>hmac-sha1</elem><elem>hmac-sha2-256-etm@openssh.com</elem>
</table></script></port></ports></host></nmaprun>"""


class R:
    stdout = XML
    stderr = ""
    returncode = 0


SUB = types.SimpleNamespace(run=lambda argv, **kw: (aufrufe.append(argv), R())[1],
                            TimeoutExpired=Exception)
i = SCN.find("def haertung_scan(")
j = SCN.find("\ndef ", i + 10)
NS = {"subprocess": SUB, "print": lambda *a, **k: None}
exec(SCN[i:j], NS)
fh = NS["haertung_scan"]("10.0.20.19", [{"port": "22", "service": "ssh"}])
check("SSH-Befund erzeugt", len(fh) == 1 and fh[0]["cve"] == "SSH-SCHWACH",
      [x["cve"] for x in fh])
check("nmap mit ssh2-enum-algos aufgerufen",
      any("ssh2-enum-algos" in a for a in aufrufe), aufrufe[:1])

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
