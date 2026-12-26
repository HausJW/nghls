""": CISA Vulnrichment als zweite Quelle fuer CVE-Daten.


DIE LUECKE (gemessen 22.11.): 2.866 Funde in `ndr-schwachstellen`, davon
nur **3** mit `cvss`. NVD hat fuer die meisten CVEs nichts oder nur halb
etwas - Vulnrichment fuellt genau das.

WAS ES LIEFERT (geprueft an CVE-2024-25522, ADP-Container "CISA ADP
Vulnrichment"):

    metrics      cvssV3_1 {baseScore, baseSeverity, vectorString}
                 other    {type: "ssvc", content: {options: [
                            {"Exploitation": "poc"},
                            {"Automatable": "yes"},
                            {"Technical Impact": "total"}]}}
    affected     [{cpes: [...], vendor, product, versions}]
    problemTypes [{descriptions: [{cweId: "CWE-89"}]}]

KEIN Schluessel, kein Konto. Zwei Wege, wir nehmen die CVE Services API
(ein Aufruf je CVE).

WAS NICHT PASSIERT:
  - NVD wird nicht ueberschrieben. CISA fuellt Luecken.
  - Kein Vollabzug: nur CVEs, denen CVSS oder CPE fehlt.
  - Max. 2 Anfragen je Sekunde; bei 429 warten.
"""
import json
import os
import time
import urllib.error
import urllib.request

# CVE Services API. Der GitHub-raw-Weg waere eine Alternative, braucht aber
# die Pfad-Zerlegung (2024/25xxx/) - hier nicht noetig.
VULNRICHMENT_URL = "https://cveawg.mitre.org/api/cve/{cve}"
CACHE_TAGE = 7
MAX_PRO_SEKUNDE = 2

# Drosselung: Zeitpunkt der letzten Anfrage.
_letzte = [0.0]
# Cache: {cve: (zeitpunkt, daten)}. Daten duerfen None sein - "nichts
# gefunden" ist auch ein Ergebnis und soll nicht jede Runde neu fragen.
_cache = {}


def _drosseln():
    """Max. MAX_PRO_SEKUNDE Anfragen je Sekunde."""
    jetzt = time.time()
    warte = (1.0 / MAX_PRO_SEKUNDE) - (jetzt - _letzte[0])
    if warte > 0:
        time.sleep(warte)
    _letzte[0] = time.time()


def _ssvc_aus(metriken):
    """SSVC aus den ADP-Metriken. {exploitation, automatable, impact}."""
    for m in (metriken or []):
        other = (m or {}).get("other") or {}
        if str(other.get("type") or "").lower() != "ssvc":
            continue
        optionen = (other.get("content") or {}).get("options") or []
        aus = {}
        for o in optionen:
            if not isinstance(o, dict):
                continue
            for k, v in o.items():
                kl = str(k).lower().replace(" ", "_")
                if kl == "exploitation":
                    aus["exploitation"] = str(v).lower()
                elif kl == "automatable":
                    aus["automatable"] = str(v).lower()
                elif kl == "technical_impact":
                    aus["technical_impact"] = str(v).lower()
        if aus:
            return aus
    return None


def _cvss_aus(metriken):
    """(score, severity, vektor) aus den ADP-Metriken, oder (None,)*3."""
    for m in (metriken or []):
        for schluessel in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            c = (m or {}).get(schluessel)
            if not c:
                continue
            try:
                return (float(c.get("baseScore")),
                        str(c.get("baseSeverity") or "").upper() or None,
                        str(c.get("vectorString") or "") or None)
            except (TypeError, ValueError):
                continue
    return None, None, None


def zerlege_vulnrichment(daten):
    """Die Antwort der CVE-API in unsere Felder.

    Gibt {} zurueck, wenn nichts Brauchbares drin ist. Kein Fehler - ein
    CVE ohne Anreicherung ist normal.
    """
    if not isinstance(daten, dict):
        return {}
    adp = (daten.get("containers") or {}).get("adp") or []
    cisa = [a for a in adp if "cisa" in str((a or {}).get("title") or "").lower()]
    if not cisa:
        return {}

    aus = {}
    for a in cisa:
        score, sev, vek = _cvss_aus(a.get("metrics"))
        if score is not None and "cvss" not in aus:
            aus["cvss"] = score
            if sev:
                aus["cvss_severity"] = sev
            if vek:
                aus["cvss_vektor"] = vek

        ssvc = _ssvc_aus(a.get("metrics"))
        if ssvc and "ssvc" not in aus:
            aus["ssvc"] = ssvc

        # CPE und betroffene Versionen
        cpes = []
        for af in (a.get("affected") or []):
            for c in (af.get("cpes") or []):
                c = str(c or "").strip()
                if c and c not in cpes:
                    cpes.append(c[:200])
        if cpes and "cpe_cisa" not in aus:
            aus["cpe_cisa"] = cpes[:10]

        # CWE
        cwes = []
        for pt in (a.get("problemTypes") or []):
            for d in (pt.get("descriptions") or []):
                cwe = str((d or {}).get("cweId") or "").strip().upper()
                if cwe.startswith("CWE-") and cwe not in cwes:
                    cwes.append(cwe)
        if cwes and "cwe" not in aus:
            aus["cwe"] = cwes[:10]
    return aus


def lade_vulnrichment(cve, url=None, timeout=15):
    """Ein CVE anreichern. Cache 7 Tage.

    Gibt {} zurueck bei:
      - ungueltiger CVE-Kennung
      - Netzfehler, 429, Timeout
      - kein CISA-Container

    Nie werfen: ein fehlender Treffer heisst "nichts angereichert", nicht
    "CVE kaputt".
    """
    kennung = str(cve or "").strip().upper()
    if not kennung.startswith("CVE-"):
        return {}

    jetzt = time.time()
    zwischen = _cache.get(kennung)
    if zwischen and jetzt - zwischen[0] < CACHE_TAGE * 86400:
        return zwischen[1] or {}

    _drosseln()
    ziel = (url or VULNRICHMENT_URL).format(cve=kennung)
    try:
        req = urllib.request.Request(
            ziel, headers={"User-Agent": "nghls/1.0 (CVE-Anreicherung)"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            daten = json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code == 429:
            # Zu schnell. Nicht cachen - beim naechsten Lauf erneut.
            time.sleep(1.0)
            return {}
        if e.code == 404:
            # CVE unbekannt: cachen, sonst fragen wir jede Runde neu.
            _cache[kennung] = (jetzt, None)
        return {}
    except Exception:
        return {}

    aus = zerlege_vulnrichment(daten)
    _cache[kennung] = (jetzt, aus or None)
    return aus


def cache_groesse():
    return len(_cache)
