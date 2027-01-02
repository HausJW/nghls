# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": SSH- und TLS-Konfiguration von aussen pruefen.


OpenVAS meldet "Weak MAC Algorithm(s) Supported (SSH)" auf 22/tcp. Unser nmap
laeuft bewusst ohne --script.

ENGE ALLOWLIST
    - nur zwei Skripte: ssh2-enum-algos (22) und ssl-enum-ciphers (TLS-Ports)
    - nur lesend, kein --script vuln, kein --script exploit, kein pauschal --script
    - Ein Fund je Host und Art, nicht je Algorithmus

BEWERTUNG GEGEN MINDESTSTAND
    SSH: MD5/SHA1/DH<2048/3DES/RC4/CBC  -> Fund ssh_schwach (2.6-5.3)
    TLS: < 1.2 oder RC4/3DES            -> Fund tls_alt
"""
import re

# Erlaubte Skripte. Name -> (Ports, Argumente).
ERLAUBT = {
    "ssh2-enum-algos": {"ports": (22,), "args": ""},
    "ssl-enum-ciphers": {"ports": None, "args": ""},   # Ports kommen vom Ziel
}

# Schwere-Gewicht je Befundart
PUNKTE = {"ssh_schwach": 4.6, "tls_alt": 4.6}

# Muster im nmap-Skript-Output
_SCHWACHE_MAC = re.compile(r"(hmac[-_]md5|hmac[-_]sha1|umac_64|md5|sha1)", re.I)
_SCHWACHE_KEX = re.compile(r"(diffie-hellman-group1|diffie-hellman-group14|"
                           r"diffie-hellman-group-\d+|1024|2048)", re.I)
_SCHWACHE_CIPHER = re.compile(r"(3des|\bcbc\b|arcfour|rc4)", re.I)


def nmap_aufruf(ziel, port, skript):
    """Der Aufruf. Hart begrenzt - nur Skripte aus ERLAUBT, ein Port, kein -p-."""
    if skript not in ERLAUBT:
        return None, f"Skript nicht erlaubt: {skript!r}"
    if not (1 <= int(port) <= 65535):
        return None, f"ungueltiger Port: {port}"
    if skript == "ssh2-enum-algos" and int(port) != 22:
        return None, "ssh2-enum-algos nur auf 22"
    argv = ["nmap", "-Pn", "--script", skript, "-p", str(int(port)),
            "-oX", "-", str(ziel)]
    return argv, ""


def ssh_schwach(xml_text):
    """nmap-XML von ssh2-enum-algos -> Liste der schwachen Algorithmen.

    Erkennt schwache MACs, KEX (DH<2048) und Chiffren. Gibt die Namen
    zurueck; eine leere Liste heisst: gehärteter sshd.
    """
    out = []
    # GEMESSEN - nmap schreibt `<elem>wert</elem>` ohne key-Attribut.

    # Der erste Entwurf erwartete `<elem key="...">` und fand 0 Treffer,
    # obwohl der echte Lauf umac-64-etm und hmac-sha1 enthielt.
    for m in re.finditer(r"<elem[^>]*>(.*?)</elem>", xml_text or ""):
        wert = m.group(1).strip()
        if not wert:
            continue
        if _SCHWACHE_MAC.search(wert) or _SCHWACHE_KEX.search(wert) \
                or _SCHWACHE_CIPHER.search(wert):
            out.append(wert)
    # Dedupe, Reihenfolge behalten
    gesehen, sauber = set(), []
    for x in out:
        if x not in gesehen:
            gesehen.add(x)
            sauber.append(x)
    return sauber


def tls_alt(xml_text):
    """nmap-XML von ssl-enum-ciphers -> Liste alter Protokolle/Chiffren."""
    out = []
    # GEMESSEN - nmap schreibt `TLSv1.0`/`TLSv1.1` (kein Bindestrich),

    # das erste Muster `tls-1\.0` fand 0 Treffer.
    for m in re.finditer(r"tlsv?1\.[01]|ssl-v?[23]|rc4|3des|cbc", xml_text or "", re.I):
        out.append(m.group(0))
    gesehen, sauber = set(), []
    for x in out:
        if x.lower() not in gesehen:
            gesehen.add(x.lower())
            sauber.append(x)
    return sauber


def als_funde(asset_id, ssh_befunde, tls_befunde):
    """Ein Fund je Host und Art (nicht je Algorithmus)."""
    aus = []
    if ssh_befunde:
        aus.append({
            "asset_id": asset_id, "cve": "SSH-SCHWACH", "cve_art": "haertung",
            "quelle": "haertung", "paket": "SSH schwache Algorithmen",
            "beschreibung": "Schwache SSH-Algorithmen: " + ", ".join(ssh_befunde)[:300],
            "cvss": PUNKTE["ssh_schwach"], "punkte": 0,
        })
    if tls_befunde:
        aus.append({
            "asset_id": asset_id, "cve": "TLS-ALT", "cve_art": "haertung",
            "quelle": "haertung", "paket": "TLS veraltet",
            "beschreibung": "Alte TLS-Protokolle/Chiffren: " + ", ".join(tls_befunde)[:300],
            "cvss": PUNKTE["tls_alt"], "punkte": 0,
        })
    return aus
