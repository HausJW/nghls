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
import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote

OSV = "https://api.osv.dev/v1/query"
OSV_BASE = "https://api.osv.dev"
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


_TLS = threading.local()


def _http_json(method, pfad, daten=None, timeout=20):
    """HTTP/1.1-Verbindung je Thread wiederverwenden, 429 abwarten."""
    koerper = json.dumps(daten).encode() if daten is not None else None
    kopf = {"Content-Type": "application/json", "Connection": "keep-alive"}
    letzter = None
    for versuch in range(4):
        conn = getattr(_TLS, "conn", None)
        if conn is None:
            conn = http.client.HTTPSConnection("api.osv.dev", timeout=timeout)
            _TLS.conn = conn
        try:
            conn.request(method, pfad, body=koerper, headers=kopf)
            r = conn.getresponse()
            roh = r.read()
            if r.status == 429:
                wait = r.getheader("Retry-After")
                try:
                    wait = float(wait) if wait else 1.5 * (2 ** versuch)
                except ValueError:
                    wait = 1.5 * (2 ** versuch)
                try:
                    conn.close()
                except Exception:
                    pass
                _TLS.conn = None
                time.sleep(min(30.0, max(0.1, wait)))
                letzter = RuntimeError("OSV HTTP 429")
                continue
            if r.status >= 400:
                raise RuntimeError(f"OSV HTTP {r.status}")
            return json.loads(roh or b"{}")
        except (http.client.HTTPException, OSError) as e:
            letzter = e
            try:
                conn.close()
            except Exception:
                pass
            _TLS.conn = None
            if versuch < 3:
                time.sleep(0.2 * (2 ** versuch))
                continue
            raise
    if letzter:
        raise letzter
    return {}


def _abfrage(name, version, timeout=20, ecosystem="Homebrew"):
    return _http_json("POST", "/v1/query", {
        "package": {"name": name, "ecosystem": ecosystem},
        "version": version,
    }, timeout=timeout)


def querybatch(queries, timeout=20, page_token=None):
    """POST /v1/querybatch - viele (name, version) in einem Aufruf.

    `queries` ist eine Liste von {"package": {...}, "version": ...}.
    Die Antwort enthaelt je Eintrag `vulns` (mindestens die IDs).
    `page_token` holt die naechste Seite, wenn OSV `next_page_token`
    zurueckgibt.
    """
    daten = {"queries": list(queries or [])}
    if page_token:
        daten["page_token"] = str(page_token)
    return _http_json("POST", "/v1/querybatch", daten, timeout=timeout)


def vuln(vuln_id, timeout=20):
    """Details einer OSV-Kennung (querybatch liefert nur IDs)."""
    if not vuln_id:
        return {}
    return _http_json("GET", "/v1/vulns/" + quote(str(vuln_id), safe=""),
                      timeout=timeout)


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
