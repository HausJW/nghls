# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": macOS-Pakete ueber OSV (Homebrew).


Die API:  POST https://api.osv.dev/v1/query
          {"package": {"name": "curl", "ecosystem": "Homebrew"},
           "version": "8.4.0"}

Antwort:  {"vulns": [{"id": "GHSA-...", "summary": ..., "severity": ...}]}

Kein Schluessel, kein Konto. Rate-Limit: 1000 Abfragen/Tag ohne Auth -
bei 247 Paketen je Mac ist das eine Runde am Tag und bleibt darunter.

Was wir NICHT tun: die macOS-Version gegen CVEs raten. Eine Zuordnung
"15.8.3 -> CVE-2026-xxxx" braucht eine gepflegte Tabelle; ohne sie waere
jede Zahl erfunden.
"""
import json
import re
import urllib.error
import urllib.request

OSV = "https://api.osv.dev/v1/query"
MAX_ABFRAGEN = 300


def _name(paket):
    """Homebrew-Name aus dem Inventar-Eintrag.

    Der Mac-Agent schickt `name` (z. B. "openssl@3") und `quelle`
    ("brew", "pkgutil", "app", "mas"). OSV kennt nur Homebrew-Formeln.
    """
    n = str(paket.get("name") or "").strip()
    if not n:
        return None
    # Version weg, falls im Namen
    n = re.split(r"\s+", n)[0]
    # Fassungssuffix wie "1.2.3" abschneiden, wenn es ein Leerzeichen gab
    return n or None


def _version(paket):
    v = str(paket.get("version") or "").strip()
    if not v:
        return None
    # Homebrew schreibt "8.4.0" oder "8.4.0_1"
    return v.replace("_", ".") or None


def _abfrage(name, version, timeout=20):
    koerper = json.dumps({
        "package": {"name": name, "ecosystem": "Homebrew"},
        "version": version,
    }).encode()
    r = urllib.request.Request(OSV, data=koerper,
                               headers={"Content-Type": "application/json"},
                               method="POST")
    with urllib.request.urlopen(r, timeout=timeout) as a:
        return json.loads(a.read() or b"{}")


def pruefe(pakete, max_abfragen=MAX_ABFRAGEN):
    """Gibt (befunde, bericht).

    befunde:  [{"paket", "version", "cve", "id", "summary"}]
    bericht:  {"geprueft", "uebersprungen", "kein_name", "keine_version",
               "fehler", "quelle"}
    """
    befunde = []
    bericht = {"geprueft": 0, "uebersprungen": 0, "kein_name": 0,
               "keine_version": 0, "fehler": 0, "quelle": "osv-homebrew"}

    for p in (pakete or []):
        if bericht["geprueft"] >= max_abfragen:
            bericht["uebersprungen"] += 1
            continue
        quelle = str(p.get("quelle") or "").lower()
        # Nur Homebrew-Formeln. App-Store- und pkgutil-Pakete haben bei OSV
        # kein Ecosystem - sie werden gezaehlt, nicht geraten.
        if quelle not in ("brew", "homebrew", ""):
            bericht["uebersprungen"] += 1
            continue
        name = _name(p)
        version = _version(p)
        if not name:
            bericht["kein_name"] += 1
            continue
        if not version:
            bericht["keine_version"] += 1
            continue
        bericht["geprueft"] += 1
        try:
            antwort = _abfrage(name, version)
        except Exception:
            bericht["fehler"] += 1
            continue
        for v in (antwort.get("vulns") or []):
            befunde.append({
                "paket": name,
                "version": version,
                "cve": (v.get("aliases") or [v.get("id")])[0],
                "id": v.get("id"),
                "summary": str(v.get("summary") or "")[:200],
            })

    return befunde, bericht


def quelle_da():
    """Ist OSV erreichbar? Ein Aufruf, billig."""
    try:
        with urllib.request.urlopen("https://api.osv.dev/v1/query",
                                    data=b'{}', timeout=10) as a:
            return a.status in (200, 400)
    except Exception:
        return False
