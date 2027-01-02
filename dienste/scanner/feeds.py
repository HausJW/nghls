# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: CVE-Zuordnung aus CISA KEV, EPSS und NVD.


Drei Quellen, alle frei:

  KEV    known_exploited_vulnerabilities.json  - wird nachweislich ausgenutzt
  EPSS   api.first.org/data/v1/epss            - Wahrscheinlichkeit in 30 Tagen
  NVD    services.nvd.nist.gov/rest/json/cves  - CVSS, Produkt, CPE

Gemessen am 13.11.:
  KEV    1,8 MB, 1.781 Eintraege, 1,8 s        -> laeuft
  EPSS   gebuendelt, 3 CVEs in 0,8 s           -> laeuft
  NVD    ohne Key: 17,9 s fuer eine Abfrage, dann 503 Service Unavailable

NVD ist ohne API-Key praktisch unbenutzbar. Deshalb:
  - Ohne Key: 6 Sekunden Abstand (NVD erlaubt 5/30s), Fehler werden gemerkt
  - Mit Key (NVD_API_KEY): 0,6 s Abstand
  - Faellt NVD aus, laufen KEV und EPSS weiter

Ohne Version keine Zuordnung. Raten ist verboten.
"""
import json
import os
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

CACHE_DB = os.getenv("VULN_CACHE", "/app/data/vuln-cache.db")
NVD_KEY = os.getenv("NVD_API_KEY", "").strip()

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD: 5 Anfragen/30 s ohne Key, 50/30 s mit Key
NVD_ABSTAND = 0.6 if NVD_KEY else 6.0
NVD_TTL_TAGE = 7          # CVEs aendern sich selten
KEV_TTL_STUNDEN = 12
EPSS_TTL_STUNDEN = 24

_letzte_nvd = 0.0


def jetzt():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- Cache
def _conn():
    os.makedirs(os.path.dirname(CACHE_DB), exist_ok=True)
    c = sqlite3.connect(CACHE_DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS cache (
        key TEXT PRIMARY KEY, value TEXT, geholt TEXT)""")
    return c


def cache_hol(key, max_alter_s):
    try:
        with _conn() as c:
            r = c.execute("SELECT value, geholt FROM cache WHERE key = ?",
                          (key,)).fetchone()
        if not r:
            return None
        alter = (jetzt() - datetime.fromisoformat(r[1])).total_seconds()
        if alter > max_alter_s:
            return None
        return json.loads(r[0])
    except Exception:
        return None


def cache_setz(key, wert):
    try:
        with _conn() as c:
            c.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                      (key, json.dumps(wert), jetzt().isoformat()))
    except Exception:
        pass


# ---------------------------------------------------------------- HTTP
def hole(url, timeout=45, kopf=None):
    h = {"User-Agent": "ndr-nextgen/1.0 (homelab)"}
    if NVD_KEY and "nvd.nist.gov" in url:
        h["apiKey"] = NVD_KEY
    if kopf:
        h.update(kopf)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


# ---------------------------------------------------------------- KEV
def lade_kev():
    """CISA KEV: welche CVEs werden nachweislich ausgenutzt."""
    zwischen = cache_hol("kev", KEV_TTL_STUNDEN * 3600)
    if zwischen:
        return zwischen
    try:
        d = hole(KEV_URL, timeout=60)
        katalog = {
            "stand": d.get("catalogVersion"),
            "freigegeben": d.get("dateReleased"),
            "cves": {},
        }
        for v in d.get("vulnerabilities", []):
            katalog["cves"][v.get("cveID")] = {
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "hinzugefuegt": v.get("dateAdded"),
                "faellig": v.get("dueDate"),
                "ransomware": v.get("knownRansomwareCampaignUse"),
            }
        cache_setz("kev", katalog)
        print(f"[kev] {len(katalog['cves'])} CVEs, Katalog {katalog['stand']}",
              flush=True)
        return katalog
    except Exception as e:
        print(f"[kev] nicht erreichbar: {str(e)[:100]}", flush=True)
        return {"stand": None, "cves": {}, "fehler": str(e)[:100]}


# ---------------------------------------------------------------- EPSS
def lade_epss(cves):
    """EPSS fuer eine Liste von CVEs. Gebuendelt, max 100 je Anfrage."""
    if not cves:
        return {}
    ergebnis = {}
    offen = []
    for c in cves:
        z = cache_hol(f"epss:{c}", EPSS_TTL_STUNDEN * 3600)
        if z is not None:
            ergebnis[c] = z
        else:
            offen.append(c)

    for i in range(0, len(offen), 100):
        block = offen[i:i + 100]
        try:
            url = f"{EPSS_URL}?cve={urllib.parse.quote(','.join(block))}"
            d = hole(url, timeout=30)
            for e in d.get("data", []):
                wert = {"epss": float(e.get("epss") or 0),
                        "percentile": float(e.get("percentile") or 0),
                        "datum": e.get("date")}
                ergebnis[e.get("cve")] = wert
                cache_setz(f"epss:{e.get('cve')}", wert)
            # CVEs ohne Antwort: als 0 merken, sonst fragen wir ewig
            for c in block:
                if c not in ergebnis:
                    # -35: GEMESSEN - eine fehlende Zeile

                    # wurde als 0.0 gespeichert. Damit sah "nicht
                    # bewertet" wie "harmlos" aus, und die
                    # Gewichtung rechnete damit. Jetzt None: der
                    # Unterschied zwischen 0 und unbekannt bleibt.
                    leer = {"epss": None, "percentile": None,
                            "datum": None}
                    ergebnis[c] = leer
                    cache_setz(f"epss:{c}", leer)
        except Exception as e:
            print(f"[epss] Block {i}: {str(e)[:80]}", flush=True)
        time.sleep(0.3)
    return ergebnis


# ---------------------------------------------------------------- NVD
def _nvd_warte():
    """Haltepunkt. NVD erlaubt 5/30 s ohne Key."""
    global _letzte_nvd
    warte = NVD_ABSTAND - (time.time() - _letzte_nvd)
    if warte > 0:
        time.sleep(warte)
    _letzte_nvd = time.time()


def nvd_cves_fuer_cpe(cpe, version):
    """CVEs zu einem CPE. Ohne Version keine Abfrage - dann gibt es nichts."""
    if not cpe or not version:
        return None, "keine Version"

    # cpe:/a:openbsd:openssh:9.6 -> cpe:2.3:a:openbsd:openssh:9.6
    teile = cpe.replace("cpe:/", "cpe:2.3:").split(":")
    if len(teile) < 5:
        return None, "CPE unbrauchbar"
    hersteller, produkt = teile[3], teile[4]
    if not hersteller or not produkt:
        return None, "CPE ohne Hersteller/Produkt"

    schluessel = f"nvd:{hersteller}:{produkt}:{version}"
    z = cache_hol(schluessel, NVD_TTL_TAGE * 86400)
    if z is not None:
        return z, "cache"

    virtual = f"cpe:2.3:a:{hersteller}:{produkt}:{version}:*:*:*:*:*:*:*"
    url = f"{NVD_URL}?virtualMatchString={urllib.parse.quote(virtual)}&resultsPerPage=100"

    _nvd_warte()
    try:
        d = hole(url, timeout=60)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429, 503):
            return None, f"NVD nicht verfuegbar (HTTP {e.code})"
        return None, f"NVD HTTP {e.code}"
    except Exception as e:
        return None, f"NVD: {str(e)[:80]}"

    treffer = []
    for v in d.get("vulnerabilities", []):
        cve = v.get("cve", {})
        cvss = None
        for quelle in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = cve.get("metrics", {}).get(quelle) or []
            if ms:
                cvss = ms[0].get("cvssData", {}).get("baseScore")
                break
        treffer.append({
            "cve": cve.get("id"),
            "cvss": cvss,
            "published": cve.get("published"),
            "beschreibung": (cve.get("descriptions") or [{}])[0].get("value", "")[:200],
        })
    cache_setz(schluessel, treffer)
    return treffer, "nvd"


def bestand():
    """Was ist im Cache, was fehlt?"""
    try:
        with _conn() as c:
            r = c.execute("SELECT key, geholt FROM cache ORDER BY key").fetchall()
        return [{"key": k, "geholt": g} for k, g in r]
    except Exception:
        return []


def zustand():
    """Status der drei Quellen - fuer das Job-Dokument."""
    kev = cache_hol("kev", 10 ** 9) or {}
    return {
        "kev_katalog": kev.get("stand"),
        "kev_cves": len(kev.get("cves", {})),
        "nvd_key": bool(NVD_KEY),
        "nvd_abstand_s": NVD_ABSTAND,
        "cache_eintraege": len(bestand()),
    }
