# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Zurueckgezogene CVEs verschwinden aus der Liste.


ENTSCHEIDUNG (23.11.):
    "ja sie sollten dann aber nicht mehr da sein"

WAS HEUTE PASSIERT:
    Ein Fund bekommt `status: nicht_bestaetigt`, wenn das GERAET nicht mehr
    antwortet. Aber wenn der CVE selbst zurueckgezogen wird (REJECTED), bleibt
    der Fund fuer immer als offen stehen - mit cvss und ssvc drauf. Eine
    Schwachstellenliste, die einen zurueckgezogenen CVE fuehrt, ist falsch.

QUELLE: cveawg.mitre.org, `cveMetadata.state`
    PUBLISHED  gueltig
    REJECTED   zurueckgezogen - Grund steht in `cveMetadata.rejectReasons`

GEMESSEN (23.11.):
    CVE-2012-0039   -> PUBLISHED
    CVE-2021-44228  -> PUBLISHED
    CVE-2010-4756   -> PUBLISHED

WAS HIER NICHT PASSIERT:
    Kein Loeschen. Der Fund wird als `status: zurueckgezogen` markiert und
    verliert `cvss`/`ssvc` NICHT - das ist der Beleg, was er einmal war.
    Die Anzeige filtert ihn aus; die Daten bleiben nachvollziehbar.

    Loeschen waere auch falsch, weil derselbe CVE an mehreren Geraeten
    haengen kann und ein zweiter Lauf ihn sonst wieder anlegen wuerde.

HOEFLICHKEIT:
    2 Anfragen je Sekunde, hoechstens `MAX_JE_LAUF` CVEs, 429 -> Pause.
"""
import json
import time
import urllib.error
import urllib.request

MELDE_URL = "https://cveawg.mitre.org/api/cve/{cve}"
PAUSE_S = 0.5            # 2 Anfragen je Sekunde
MAX_JE_LAUF = 40         # ein Lauf, kein Massenabzug
TIMEOUT_S = 20

# Was als "weg" gilt
ZURUECKGEZOGEN = "zurueckgezogen"
GUELTIG = "gueltig"
UNBEKANNT = "unbekannt"


def frage_status(cve, timeout=TIMEOUT_S):
    """Den Status eines CVE bei MITRE erfragen.

    Rueckgabe: {status, grund, quelle} - bei Fehler status=UNBEKANNT.
    Ein Netzfehler ist NICHT "zurueckgezogen": nichts wird geraten.
    """
    cve = str(cve or "").strip().upper()
    if not cve.startswith("CVE-"):
        return {"status": UNBEKANNT, "grund": "keine CVE-Kennung"}

    url = MELDE_URL.format(cve=cve)
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as f:
            d = json.load(f)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            # Zu schnell: der Aufrufer soll eine Pause machen.
            raise
        if e.code == 404:
            # Nicht bekannt - das ist ein Hinweis, aber kein Beweis.
            return {"status": UNBEKANNT, "grund": f"MITRE kennt {cve} nicht"}
        return {"status": UNBEKANNT, "grund": f"HTTP {e.code}"}
    except Exception as e:
        return {"status": UNBEKANNT, "grund": str(e)[:80]}

    meta = d.get("cveMetadata") or {}
    roh = str(meta.get("state") or "").upper()
    if roh == "REJECTED":
        gruende = meta.get("rejectReasons") or []
        if isinstance(gruende, str):
            gruende = [gruende]
        return {"status": ZURUECKGEZOGEN,
                "grund": "; ".join(str(g) for g in gruende)[:200]
                          or "ohne Begruendung",
                "quelle": "mitre"}
    if roh == "PUBLISHED":
        return {"status": GUELTIG, "grund": "", "quelle": "mitre"}
    # RESERVED o. ae.: der CVE ist noch nicht veroeffentlicht.
    return {"status": UNBEKANNT, "grund": f"state={roh}", "quelle": "mitre"}


def kandidaten(client, index="ndr-schwachstellen", max_cves=MAX_JE_LAUF):
    """CVEs im Bestand, deren Status noch nie geprueft wurde."""
    try:
        r = client.search(index=index, size=max_cves * 5, body={
            "query": {"bool": {
                "must": [{"exists": {"field": "cve"}}],
                "must_not": [
                    {"exists": {"field": "cve_status"}},
                    {"term": {"status": "nicht_bestaetigt"}},
                ]}},
            "_source": ["cve"]})
    except Exception as e:
        print(f"[t125] Kandidaten: {str(e)[:90]}", flush=True)
        return []

    aus, gesehen = [], set()
    for h in r.get("hits", {}).get("hits", []):
        cve = str((h.get("_source") or {}).get("cve") or "").strip().upper()
        if not cve.startswith("CVE-") or cve in gesehen:
            continue
        if len(aus) >= max_cves:
            break
        gesehen.add(cve)
        aus.append(cve)
    return aus


def schreibe_status(client, cve, ergebnis, index="ndr-schwachstellen",
                    trockenlauf=False):
    """Den Status an ALLE Funde dieses CVE schreiben.

    Rueckgabe: Anzahl der Dokumente.
    """
    if not cve:
        return 0
    doc = {
        "cve_status": ergebnis["status"],
        "cve_status_grund": ergebnis.get("grund") or "",
        "cve_status_geprueft_am": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if ergebnis["status"] == ZURUECKGEZOGEN:
        # Aus der Liste nehmen, aber nicht loeschen: der Beleg bleibt.
        doc["status"] = ZURUECKGEZOGEN
        doc["zurueckgezogen_am"] = doc["cve_status_geprueft_am"]
    if trockenlauf:
        return -1
    try:
        r = client.update_by_query(index=index, body={
            "query": {"term": {"cve": cve}},
            "script": {"source":
                       "ctx._source.putAll(params.d)", "params": {"d": doc}}},
            refresh=False, conflicts="proceed")
        return int(r.get("updated") or 0)
    except Exception as e:
        print(f"[t125] {cve}: {str(e)[:90]}", flush=True)
        return 0


def prüfe_und_schreibe(client, index="ndr-schwachstellen",
                       max_cves=MAX_JE_LAUF, trockenlauf=False):
    """Ein Lauf: Kandidaten holen, Status erfragen, schreiben.

    Rueckgabe: {"geprueft", "zurueckgezogen", "gueltig", "unbekannt",
                "dokumente", "fehler"}
    """
    z = {"geprueft": 0, "zurueckgezogen": 0, "gueltig": 0,
         "unbekannt": 0, "dokumente": 0, "fehler": 0}

    cves = kandidaten(client, index, max_cves)
    for cve in cves:
        z["geprueft"] += 1
        try:
            erg = frage_status(cve)
        except urllib.error.HTTPError:
            # 429: Lauf abbrechen, beim naechsten Takt weiter.
            print("[t125] 429 - Lauf abgebrochen, spaeter weiter", flush=True)
            z["fehler"] += 1
            break
        except Exception as e:
            print(f"[t125] {cve}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
            time.sleep(PAUSE_S)
            continue

        st = erg["status"]
        if st == ZURUECKGEZOGEN:
            z["zurueckgezogen"] += 1
            print(f"[t125] {cve} zurueckgezogen: {erg.get('grund')}",
                  flush=True)
        elif st == GUELTIG:
            z["gueltig"] += 1
        else:
            z["unbekannt"] += 1

        n = schreibe_status(client, cve, erg, index, trockenlauf)
        if n and n > 0:
            z["dokumente"] += n
        time.sleep(PAUSE_S)
    return z
