# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2+3: Zuordnung in ndr-vulns und Gewicht im Risikokonto.


Ohne NVD-Key:
  - KEV liefert Hersteller/Produkt und die CVE-Beschreibung
  - aus der Beschreibung wird der Versionsbezug gelesen (versionsbezug.py)
  - EPSS liefert die Wahrscheinlichkeit

Gewicht (Auftrag Stufe 3):

  CVE in KEV        +25
  CVSS >= 9,0       +15   (entfaellt ohne NVD)
  EPSS > 0,1        +10
  > 1 betroffener Port +5
  Deckel            +30
"""
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

import feeds
import versionsbezug

try:
    import loesungen as _loesungen
except Exception:
    _loesungen = None

# eine Liste. Der Scanner schreibt nach ndr-schwachstellen; die

# Geraeteseite liest von dort. `ndr-vulns` wird nicht mehr beschrieben.
import os as _os
VULN = _os.environ.get("SCHWACH_INDEX", "ndr-schwachstellen")
FINDING_INDEX = "ndr-findings"

# Hersteller-Schreibweisen: CPE gegen KEV
HERSTELLER = {
    "openbsd": ["openbsd", "openssh"],
    "apache": ["apache"],
    "nginx": ["nginx", "f5"],
    "microsoft": ["microsoft"],
    "synology": ["synology"],
    "vmware": ["vmware"],
    "oracle": ["oracle"],
    "linux": ["linux", "kernel"],
}

# der NVD-Feed als zweite Quelle. Beide Importe optional - fehlt

# einer, laeuft die Zuordnung wie vorher und sagt das im Log. Eine fehlende
# Quelle darf keinen Scan abbrechen.
try:
    import feeds_nvd as _nvd
except Exception as _e:
    _nvd = None
    print("[t229] feeds_nvd nicht geladen: " + str(_e)[:80], flush=True)
try:
    import version as _ver
except Exception as _e:
    _ver = None
    print("[t229] version nicht geladen: " + str(_e)[:80], flush=True)

FEED_BEREIT = bool(_nvd and _ver)


def feed_cves(client, cpe, gesucht_version, groesse=2000, os_text=None):
    """CVEs aus dem NVD-Feed fuer ein CPE, versionsgeprueft.

    Rueckgabe (liste, geprueft):
      liste     [{"cve","cvss","beschreibung","produkte"}, ...]
      geprueft  True, wenn der Feed befragt werden konnte

    `geprueft=False` heisst NICHT "sauber" - es heisst "wir wissen es
    nicht". Der Aufrufer macht daraus "nicht_geprueft".
    """
    if not FEED_BEREIT:
        return [], False
    try:
        roh, erreichbar = _nvd.lade_cpe(client, cpe, groesse=groesse)
    except Exception as e:
        print(f"[t229] lade_cpe {cpe}: {str(e)[:80]}", flush=True)
        return [], False
    if not erreichbar:
        return [], False

    aus = []
    for h in roh:
        for p in (h.get("produkte") or []):
            if not p.get("product"):
                continue
            if _ver.passt_version(gesucht_version, p) is not True:
                continue
            # Betriebssystem-Bedingung aus Beschreibung/CPE beachten.
            os_ok = versionsbezug.os_aussage(
                h.get("beschreibung"), os_text=os_text, cve=h.get("cve"),
                cpes=[p.get("cpe")] if p.get("cpe") else None)
            if os_ok is False:
                continue
            aus.append(h)
            break
    return aus, True


GEWICHT_KEV = 25
GEWICHT_CVSS9 = 15
GEWICHT_EPSS = 10
GEWICHT_PORT = 5
DECKEL = 30


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def cpe_teile(cpe):
    t = (cpe or "").replace("cpe:/", "cpe:2.3:").split(":")
    if len(t) < 5:
        return None, None
    return t[3].lower(), t[4].lower()


def nackte_version(version):
    """'9.6p1 Ubuntu 3ubuntu13.20' -> '9.6p1'"""
    return (version or "").split()[0] if version else ""


_OS_CACHE = {}


def asset_os(client, asset_id):
    """Betriebssystem eines Assets, fuer OS-Bedingungen im CVE-Text."""
    aid = str(asset_id or "").strip()
    if not aid:
        return ""
    if aid in _OS_CACHE:
        return _OS_CACHE[aid]
    aus = ""
    try:
        d = client.get(index="ndr-assets", id=aid)
        aus = str((d.get("_source") or {}).get("os") or "")
    except Exception:
        aus = ""
    if not aus:
        try:
            r = client.search(index="ndr-assets", body={
                "size": 1, "query": {"bool": {"should": [
                    {"term": {"ip": aid}},
                    {"term": {"mac": aid}},
                    {"term": {"asset_key": aid}}],
                    "minimum_should_match": 1}},
                "_source": ["os"]})
            hits = (r.get("hits") or {}).get("hits") or []
            if hits:
                aus = str((hits[0].get("_source") or {}).get("os") or "")
        except Exception:
            pass
    _OS_CACHE[aid] = aus
    return aus


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def nvd_beschreibung(cve_id):
    """CVE-Beschreibung von NVD. Gecacht 30 Tage. Leerstring bei Fehler."""
    key = f"cvemeta:{cve_id}"
    z = feeds.cache_hol(key, 30 * 86400)
    if z is not None:
        return z.get("beschreibung", "")

    import time
    import urllib.request
    feeds._nvd_warte()
    req = urllib.request.Request(f"{NVD_URL}?cveId={cve_id}", headers={
        "User-Agent": "ndr-nextgen/1.0 (homelab)"})
    if feeds.NVD_KEY:
        req.add_header("apiKey", feeds.NVD_KEY)
    try:
        import json as _json
        with urllib.request.urlopen(req, timeout=45) as r:
            d = _json.loads(r.read())
        for v in d.get("vulnerabilities", []):
            cv = v.get("cve", {})
            if cv.get("id") != cve_id:
                continue
            cvss = None
            for q in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                ms = cv.get("metrics", {}).get(q) or []
                if ms:
                    cvss = ms[0].get("cvssData", {}).get("baseScore")
                    break
            wert = {
                "beschreibung": (cv.get("descriptions") or [{}])[0].get("value", ""),
                "cvss": cvss,
            }
            feeds.cache_setz(key, wert)
            return wert["beschreibung"]
    except Exception as e:
        print(f"[zuordnung] NVD {cve_id}: {str(e)[:70]}", flush=True)
    return ""


def dienste(client):
    r = client.search(index=VULN, body={
        "size": 300,
        "query": {"bool": {"must": [
            {"term": {"quelle": "scan"}},
            {"exists": {"field": "cpe"}},
        ]}},
        "_source": ["asset_id", "port", "cpe", "version", "product", "match"],
    })
    return [h["_source"] for h in r["hits"]["hits"]]


def dienste_aus_ergebnis(ergebnisse):
    """: die Dienste DIESES Laufs in der Form, die `zuordnen` braucht.


    `schreibe_dienste` schreibt seit nichts mehr in `ndr-vulns` - der

    Index enthaelt nur den Bestand von davor. Ein Dienst, der heute gescannt
    wurde, ist dort nicht. Also kommen sie direkt aus `ergebnisse`.
    """
    aus = []
    for ziel, liste in (ergebnisse or {}).items():
        for d in (liste or []):
            if str(d.get("state") or "open").lower() != "open":
                continue
            if not d.get("cpe"):
                continue
            aus.append({
                "asset_id": str(d.get("ip") or ziel),
                "port": d.get("port"),
                "protocol": d.get("protocol") or "tcp",
                "cpe": d.get("cpe"),
                "version": d.get("version"),
                "product": d.get("product"),
            })
    return aus


def zuordnen(client, mit_gewichten=True, dienste_liste=None):
    # -21: GEMESSEN - der Parameter hiess `dienste` und verdeckte

    # die gleichnamige FUNKTION. Im Rumpf stand `dienste(client)` -
    # damit rief Python den Parameter (None) auf:
    #     TypeError: 'NoneType' object is not callable
    # Jetzt `dienste_liste`; die Funktion bleibt erreichbar.
    """Findet CVEs zu den gescannten Diensten und schreibt sie.

    : `dienste` sind die Dienste des aktuellen Laufs. Fehlt der

    Parameter, wird der Index gelesen (alter Weg) - aber der ist seit 

    veraltet. Der Scanner reicht seine `ergebnisse` durch.
    """
    kev = feeds.lade_kev()
    if not kev.get("cves"):
        print("[zuordnung] KEV nicht verfuegbar - Abbruch", flush=True)
        return {"fehler": "KEV nicht erreichbar"}

    # die Dienste des Laufs, wenn uebergeben. Sonst der Index -

    # der aber nur den Bestand von vor enthaelt.

    ds = dienste_liste if dienste_liste is not None else dienste(client)
    treffer = defaultdict(list)
    ohne_treffer = []

    for d in ds:
        hersteller, produkt = cpe_teile(d.get("cpe"))
        if not hersteller:
            continue
        namen = HERSTELLER.get(hersteller, [hersteller])
        for cve_id, info in kev["cves"].items():
            kv = (info.get("vendor") or "").lower()
            kp = (info.get("product") or "").lower()
            if not kv or not kp:
                continue
            if not any(n in kv or kv in n for n in namen):
                continue
            if not (produkt in kp or kp in produkt):
                continue
            treffer[(d["asset_id"], d["port"])].append({
                "cve": cve_id, "kev": info,
                "cpe": d.get("cpe"), "version": d.get("version"),
                "produkt": d.get("product"),
            })

    # Der NVD-Feed, fuer alles, was KEV nicht gefunden hat. Der

    # KEV-Katalog ist klein (nur ausgenutzte CVEs); der Feed deckt alles ab,
    # wofuer es ein CPE gibt.
    #
    # `nicht_geprueft` merkt sich die Dienste, bei denen wir nichts fragen
    # konnten. Ohne diese Menge waere "kein Treffer" nicht von "nicht
    # gefragt" zu unterscheiden - und genau das ist der Punkt des Auftrags.
    nicht_geprueft = set()
    feed_gesamt = 0
    if FEED_BEREIT:
        for d in ds:
            schluessel = (d["asset_id"], d["port"])
            # KEIN `continue`, wenn KEV schon etwas gefunden hat.

            # Gemessen: KEV fand fuer (.122, 22) genau EIN CVE, der Feed 29.
            # Der erste Versuch uebersprang den Feed deshalb - und `1 CVE`
            # statt 29 war das Ergebnis. Beide Quellen ergaenzen sich; die
            # Dubletten faengt der Schreibweg ueber (cve, port).
            cpe = d.get("cpe")
            version = nackte_version(d.get("version"))
            if not cpe or not version:
                nicht_geprueft.add(schluessel)
                continue
            cves, geprueft = feed_cves(
                client, cpe, version,
                os_text=asset_os(client, d.get("asset_id")))
            if not geprueft:
                nicht_geprueft.add(schluessel)
                continue
            for h in cves:
                cv = h.get("cvss") or {}
                treffer[schluessel].append({
                    "cve": h.get("cve"),
                    "kev": None,
                    "cpe": cpe,
                    "version": version,
                    "produkt": d.get("product"),
                    # Der Feed liefert CVSS direkt - das erspart den
                    # NVD-Einzelabruf, den `nvd_beschreibung` sonst braucht.
                    "cvss": cv.get("score"),
                    "beschreibung": h.get("beschreibung"),
                    "quelle_detail": "nvd-feed",
                })
                feed_gesamt += 1
        print(f"[t229] Feed: {feed_gesamt} CVEs zugeordnet, "
              f"{len(nicht_geprueft)} Dienste nicht pruefbar", flush=True)

    # EPSS fuer alle gefundenen CVEs
    alle_cves = sorted({t["cve"] for l in treffer.values() for t in l})
    epss = feeds.lade_epss(alle_cves) if alle_cves else {}

    # Beschreibungen aus KEV (der Name ist oft sprechend genug)
    jetzt = _jetzt()
    n = 0
    ergebnisse = []
    for (asset, port), liste in treffer.items():
        for t in liste:
            info = t["kev"]
            _banner = str(t.get("version") or "").lower()
            if ("debian" in _banner or "debian" in str(
                    t.get("produkt") or "").lower()):
                if (_loesungen is not None
                        and _loesungen.debian_unwichtig(t.get("cve"))):
                    continue
            # EINE Fassung fuer Rechnung UND Ablage. Vorher wurde

            # mit der bereinigten gerechnet und die rohe geschrieben -
            # "9.6p1 Ubuntu 3ubuntu13.20" landete so im Feld `version` und
            # die Anzeige zeigte "installiert: 9.6p1 Ubuntu 3ubuntu13.20".
            version = nackte_version(t.get("version"))
            # Versionsbezug aus der NVD-Beschreibung, nicht aus dem KEV-Namen.
            # Der KEV-Name ist generisch ("Improper Neutralization ...") und
            # nennt nie eine Version - gemessen: 0 von 1781.
            # -24: GEMESSEN - die Beschreibung aus dem Feed

            # wurde verworfen; hier stand immer ein NVD-Abruf. Der Feed
            # hat den Text schon, und ein Abruf je CVE ist langsam.
            # Der NVD-Abruf bleibt als Rueckfall, wenn der Feed leer
            # ist.
            beschr = (str(t.get("beschreibung") or "").strip()
                      or nvd_beschreibung(t["cve"]))
            status, grund = versionsbezug.betroffen(
                beschr, version, os_text=asset_os(client, asset),
                cve=t.get("cve"))

            e = epss.get(t["cve"], {})
            doc = {
                "asset_id": asset, "port": port, "cve": t["cve"],
                # -23: GEMESSEN - der CVSS aus dem Feed wurde

                # verworfen, stattdessen jedes Mal neu geladen. Der
                # Feed hat ihn schon; zweimal fragen ist langsamer
                # und kann abweichen.
                "cvss": t.get("cvss") or _cvss(t["cve"]),
                "epss": e.get("epss"),
                # -22: GEMESSEN - hier stand hart `True`. Damit

                # wurde JEDER NVD-Treffer als KEV gefuehrt, auch die
                # 264.000 ohne Eintrag. `kev` kommt aus dem Treffer.
                "kev": bool(info),
                "kev_detail": info,
                "product": t.get("produkt"),
                "version": version,          # : bereinigt, nicht roh

                "cpe": t.get("cpe"),
                "match": ("KEV: Version betroffen" if status
                          else "KEV: Version nicht betroffen" if status is False
                          else "KEV: Produkt betroffen, Version ungeprueft"),
                "versionsbezug": grund,
                "versionsbezug_status": (
                    "betroffen" if status else
                    "nicht_betroffen" if status is False else "ungeprueft"),
                "quelle": "scan",
                "first_seen": jetzt, "last_seen": jetzt,
            }
            try:
                client.index(index=VULN, id=f"{asset}|{port}|{t['cve']}",
                             body=doc, refresh=False)
                # Befund 2: den Dienst-Eintrag ergaenzen, nicht verdoppeln.
                try:
                    client.update(
                        index=VULN,
                        id=f"{asset}|{port}|{t.get('protocol') or 'tcp'}",
                        body={"doc": {
                            "hat_schwachstelle": True,
                            "match": "zuordenbar",
                        }}, refresh=False)
                except Exception:
                    pass
                n += 1
                ergebnisse.append(doc)
            except Exception as ex:
                print(f"[zuordnung] {t['cve']}: {str(ex)[:70]}", flush=True)

    try:
        client.indices.refresh(index=VULN)
    except Exception:
        pass

    # Befund 4 / : Ein Dienst ohne Treffer bekommt ein Urteil, das

    # sagt, WIE geprueft wurde:
    #
    #   "kein_treffer"    Feed befragt, nichts gefunden -> darf als sauber
    #                     gelesen werden
    #   "nicht_geprueft"  Feed nicht erreichbar, kein CPE, keine Version
    #                     -> NICHT sauber, nur unbekannt
    #
    # Vorher stand hier immer "kein KEV-Treffer", auch wenn der Feed gar
    # nicht gefragt wurde.
    for d in ds:
        if (d["asset_id"], d["port"]) in treffer:
            continue
        schluessel = (d["asset_id"], d["port"])
        doc_id = f"{d['asset_id']}|{d['port']}|{d.get('protocol') or 'tcp'}"
        urteil = ("nicht_geprueft" if schluessel in nicht_geprueft
                  else "kein_treffer")
        try:
            client.update(index=VULN, id=doc_id, body={"doc": {
                "match": urteil,
                "geprueft_am": _jetzt(),
            }}, refresh=False)
            ohne_treffer.append((d["asset_id"], d["port"]))
        except Exception:
            pass


    print(f"[zuordnung] {n} CVE-Dokumente, {len(alle_cves)} CVEs, "
          f"{len(treffer)} Dienste betroffen", flush=True)

    # die Treffer je (asset, port) zurueckgeben. Der Aufrufer

    # braucht sie VOR dem Index - der Dedupe loescht die Einzel-Dokumente,
    # und `_cves_aus_dem_lauf()` faende danach nichts mehr.
    # Gemessen: 29 CVEs geschrieben, 29 als "behoben" ausgemustert.
    treffer_aus = {}
    for (aid, port), liste in (treffer or {}).items():
        if not liste:
            continue
        treffer_aus[(str(aid), port)] = [
            {"cve": t.get("cve"), "kev": t.get("kev"),
             "epss": t.get("epss"), "punkte": t.get("punkte"),
             "beschreibung": t.get("beschreibung") or t.get("cvss"),
             "cvss": t.get("cvss")}
            for t in liste if t.get("cve")]
    print(f"[t229d] {sum(len(v) for v in treffer_aus.values())} CVEs fuer "
          f"die Fundkette", flush=True)

    if mit_gewichten:
        schreibe_findings(client, ergebnisse)

    return {"dokumente": n, "cves": len(alle_cves),
            "treffer": treffer_aus, "dienste": len(treffer)}


def _cvss(cve_id):
    """CVSS aus dem Cache, falls die Beschreibung geholt wurde."""
    z = feeds.cache_hol(f"cvemeta:{cve_id}", 30 * 86400)
    return (z or {}).get("cvss")


def gewicht_fuer(doc, anzahl_ports=1):
    """Gewicht nach Auftrag Stufe 3.


    Befund 3: Ein KEV-Treffer OHNE belegten Versionsbezug gibt KEINE Punkte.
    Sonst markiert eine KEV-Meldung jedes OpenSSH im Netz als ausgenutzt -
    auf der Produktion mit 99 Assets ein Schwall aus 30-Punkte-Findings.
    """
    punkte = 0
    gruende = []

    belegt = doc.get("versionsbezug_status") == "betroffen"

    if doc.get("kev") and not belegt:
        # Verdacht: sichtbar am Asset, aber ohne Gewicht.
        gruende.append(("cve_verdacht", 0,
                        f"{doc.get('cve')} im KEV, Version nicht belegt"))
        return 0, gruende

    if doc.get("kev"):
        punkte += GEWICHT_KEV
        gruende.append(("cve_kev", GEWICHT_KEV,
                        f"{doc.get('cve')} wird nachweislich ausgenutzt"))

    cvss = doc.get("cvss")
    if cvss and float(cvss) >= 9.0:
        punkte += GEWICHT_CVSS9
        gruende.append(("cvss_kritisch", GEWICHT_CVSS9, f"CVSS {cvss}"))

    epss = doc.get("epss")
    if epss and float(epss) > 0.1:
        punkte += GEWICHT_EPSS
        gruende.append(("epss_hoch", GEWICHT_EPSS,
                        f"EPSS {float(epss):.3f} - {float(epss)*100:.1f} % in 30 Tagen"))

    if anzahl_ports > 1:
        punkte += GEWICHT_PORT
        gruende.append(("mehrere_ports", GEWICHT_PORT,
                        f"{anzahl_ports} Ports betroffen"))

    gedeckelt = min(punkte, DECKEL)
    if punkte > DECKEL:
        gruende.append(("deckel", DECKEL - punkte,
                        f"Deckel {DECKEL} Punkte je Asset"))
    return gedeckelt, gruende


def schreibe_findings(client, dokumente):
    """Ein Finding je Asset aus den CVE-Dokumenten - gedeckelt.

    Eine Schwachstelle allein loest KEINEN Alarm aus. Sie hebt das Asset.
    """
    pro_asset = defaultdict(list)
    for d in dokumente:
        if d.get("match") == "KEV: Version nicht betroffen":
            continue          # nicht betroffen -> kein Finding
        pro_asset[d["asset_id"]].append(d)

    jetzt = _jetzt()
    n = 0
    for asset, docs in pro_asset.items():
        ports = {d["port"] for d in docs}
        # -26: GEMESSEN - die Auswahl nahm nur EPSS und CVE.

        # KEV, CVSS und der Punktwert fehlten: ein KEV-Treffer mit
        # niedrigem EPSS verlor gegen einen NVD-Treffer mit hohem
        # EPSS, und das Finding nannte die falsche Luecke.
        # Der Punktwert zuerst - er ist die Zahl, die zaehlt.
        def _rang(d):
            _p, _g = gewicht_fuer(d, 1)
            return (_p,
                    1 if d.get("kev") is True else 0,
                    float(d.get("cvss") or 0),
                    float(d.get("epss") or 0),
                    d.get("cve", ""))

        schlimmstes = max(docs, key=_rang)
        punkte, gruende = gewicht_fuer(schlimmstes, len(ports))

        if punkte <= 0:
            continue

        cves = sorted({d["cve"] for d in docs})
        text = (f"{len(cves)} Schwachstelle{'n' if len(cves) > 1 else ''} auf "
                f"{len(ports)} Port{'s' if len(ports) > 1 else ''}: "
                f"{', '.join(cves[:3])}"
                f"{' u. a.' if len(cves) > 3 else ''}")
        if schlimmstes.get("versionsbezug"):
            text += f". {schlimmstes['versionsbezug']}"

        finding_id = f"vuln-{asset}"
        doc = {
            "finding_id": finding_id,
            "rule_id": "known_vulnerable",
            "asset_id": asset,
            "ts": jetzt,
            "weight": punkte,
            "mitre": [],
            "indicator": ", ".join(cves[:5]),
            "text": text,
            "evidence": {
                "cves": cves,
                "ports": sorted(ports),
                "score_reasons": [
                    {"factor": f, "points": p, "value": v} for f, p, v in gruende
                ],
                "quelle": "vuln-scan",
            },
            "status": "open",
        }
        try:
            client.index(index=FINDING_INDEX, id=finding_id, body=doc, refresh=False)
            n += 1
            print(f"[findings] {asset}: {punkte} Punkte - {text[:70]}", flush=True)
        except Exception as e:
            print(f"[findings] {asset}: {str(e)[:80]}", flush=True)

    try:
        client.indices.refresh(index=FINDING_INDEX)
    except Exception:
        pass
    print(f"[findings] {n} Schwachstellen-Findings geschrieben", flush=True)
    return n
