# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""
/ - Eine Liste für alle Schwachstellen, seitenweise


Scan (nmap → CPE → CVE) und Paketabgleich (Debian-Tracker/MSRC) beantworten
dieselbe Frage. Deshalb eine Tabelle, sortiert nach Gewicht - die Herkunft ist
ein Etikett, keine Trennung.

: Der Deckel ist weg. Harry schreibt alle Befunde; die Anzeige blättert

25 je Seite, sortiert **über alle Seiten** (KEV → EPSS → Punkte). `?seite=7`
ist verlinkbar, Filter (Quelle, nur KEV) bleiben beim Blättern erhalten.

Quelle ist `ndr-schwachstellen` (Alias `ndr-paketluecken`). Fehlt der Index,
werden die alten Indizes in der UI zusammengelegt und ebenfalls geblättert.
"""
import hashlib
import ipaddress
import math
import os
import sys
from urllib.parse import quote

from opensearchpy.exceptions import NotFoundError

import i18n

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

INDEX = "ndr-schwachstellen"


def kennung(s):
    """Eigene Kennung fuer einen Fund ohne CVE-ID.

    Ein Fund ohne CVE ist trotzdem ein Fund. Damit er anklickbar und
    wiederfindbar ist, bekommt er eine Kennung aus dem, was ihn
    ausmacht: Asset, Quelle, Paket, Fassung, Port, Produkt, CVE.
    Gleiche Angaben ergeben immer dieselbe Kennung - auch nach einem
    neuen Scan, ohne Zaehler und ohne Zusatzfeld in den Dokumenten.
    """
    roh = "|".join(str(s.get(k) or "") for k in (
        "asset_id", "quelle", "paket", "version", "port", "produkt", "cve"))
    return "NGHLS-" + hashlib.sha1(roh.encode("utf-8")).hexdigest()[:8].upper()
PAKET_INDEX = "ndr-paketluecken"
SCAN_INDEX = "ndr-vulns"
ASSET_INDEX = "ndr-assets"

# /: die eine Liste „zaehlt nicht als offen". `behoben` gehoert

# bewusst NICHT dazu - der Erfolgsfall bleibt sichtbar. Wer eine

# weitere Statusliste braucht, importiert diese, statt eine vierte zu bauen.
LIST_CLOSED = ("resolved", "false_positive", "zurueckgezogen",
               "gepatcht", "entfernt")


def paket_namen(wert):
    """: `paket` traegt oft mehrere Namen - „a, b (+2)".


    Ein Fund fuer eine Gruppe von Paketen muss bei jedem dieser Pakete
    zaehlen, nicht nur beim ersten. Rueckgabe: Liste einzelner Namen.
    """
    namen = []
    for teil in str(wert or "").split(","):
        name = teil.strip()
        if name.endswith(")"):
            name = name.rsplit("(", 1)[0].strip()
        if name:
            namen.append(name)
    return namen

PRO_SEITE = 25
MAX_FALLBACK = 5000

client = None

HINWEIS = ("Keine Schwachstellen erfasst - weder Scan noch Paketabgleich haben "
           "für dieses Asset etwas geschrieben.")

QUELLE_LABEL = {
    "debian-tracker": "Paket", "msrc": "Paket", "paket": "Paket",
    "scan": "Scan", "patch": "Patch", "manuell": "Manuell",
}
# Filter „Paket" muss auch die Roh-Etiketten der Quellen treffen.
QUELLE_ALIASES = {
    "paket": ["paket", "debian-tracker", "msrc"],
    "scan": ["scan"],
    "patch": ["patch"],
}


def init(os_client):
    global client
    client = os_client


def _exists(index):
    try:
        return bool(client.indices.exists(index=index))
    except Exception:
        return False


def _label(quelle):
    roh = str(quelle or "").lower()
    if roh in QUELLE_LABEL:
        return i18n.t(f"vuln.source.{roh}", default=QUELLE_LABEL[roh])
    return str(quelle or "-")


def _zahl(n):
    return i18n.zahl(n)


def kennungen(asset):
    """Alle Kennungen eines Assets (IP, MAC, UUID, asset_key).

    Die Geraeteseite kennt oft nur die IP, die Funde haengen aber unter
    der MAC oder UUID. `risk.kennungen` liefert die Bruecke; das Asset-
    Dokument ergaenzt `asset_key` und weitere Felder.
    """
    roh = str(asset or "").strip()
    if not roh:
        return []
    namen = []

    def merke(wert):
        wert = str(wert or "").strip()
        if not wert:
            return
        for w in (wert, wert.lower()):
            if w not in namen:
                namen.append(w)

    merke(roh)
    try:
        import risk as _risk
        assets = _risk.lade_exposition(client)
        schluessel, alle = kern_geraete.kennungen(roh, assets)
        merke(schluessel)
        for wert in (alle or []):
            merke(wert)
    except Exception:
        pass
    return namen


def _asset_query(asset):
    """Query ueber ALLE Kennungen eines Geraets.

    Scan-Funde liegen je nach Lauf unter der IP, der MAC oder
    `unknown-<ip>`; `asset_id_alt` traegt die zweite Kennung. Eine Abfrage
    nur auf `asset_id` laesst OpenVAS-Funde auf der Geraeteseite verschwinden,
    obwohl die Schwachstellenseite sie ueber die andere Kennung findet.
    """
    namen = kennungen(asset)
    werte = []
    for n in namen:
        w = str(n or "").strip()
        if w and w not in werte:
            werte.append(w)
        if w:
            try:
                ipaddress.ip_address(w)
            except ValueError:
                continue
            u = "unknown-" + w
            if u not in werte:
                werte.append(u)
    if not werte:
        return {"match_none": {}}
    return {"bool": {"should": [
        {"terms": {"asset_id": werte}},
        {"terms": {"asset_id_alt.keyword": werte}},
    ], "minimum_should_match": 1}}


def _ist_cve_doc(s):
    return bool((s or {}).get("ist_cve", str((s or {}).get("cve") or "").upper().startswith("CVE-")))


def erkannte_dienste(asset, limit=100):
    """Erkannte Dienste ohne CVE - getrennt fuehren, nicht als Luecke zaehlen."""
    if client is None or not asset:
        return []
    try:
        r = client.search(index=INDEX, body={
            "size": limit,
            "query": {"bool": {"filter": [
                _asset_query(asset),
                {"term": {"ist_cve": False}},
                {"bool": {"must_not": [
                    {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
            ]}},
            "_source": ["produkt", "product", "version", "port", "proto",
                        "cpe", "quelle", "stand", "last_seen", "geprueft_am",
                        "asset_id"]})
        hits = (r.get("hits") or {}).get("hits") or []
    except Exception:
        return []
    aus = []
    gesehen = set()
    for h in hits:
        s = h.get("_source") or {}
        if s.get("ist_cve") is not False:
            continue
        name = s.get("produkt") or s.get("product") or "-"
        version = s.get("version") or "-"
        port = s.get("port")
        key = (str(name), str(version), port, str(s.get("proto") or ""))
        if key in gesehen:
            continue
        gesehen.add(key)
        aus.append({"produkt": name, "version": version, "port": port,
                    "proto": s.get("proto") or "", "cpe": s.get("cpe") or "",
                    "quelle": s.get("quelle") or "scan"})
    return aus


def _asset_summary(ip):
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1, "query": {"term": {"ip": ip}},
            "_source": ["paketluecken", "schwachstellen"]})
        hits = r["hits"]["hits"]
        if not hits:
            return None, None
        s = hits[0]["_source"]
        return s.get("paketluecken"), s.get("schwachstellen")
    except Exception:
        return None, None


def _stufe(punkte):
    if punkte is None:
        return "-"
    return ("hoch" if punkte >= 60 else "mittel" if punkte >= 40
            else "niedrig" if punkte > 0 else "-")


def _sort_es():
    return [{"kev": {"order": "desc", "unmapped_type": "boolean"}},
            {"epss": {"order": "desc", "unmapped_type": "float"}},
            {"punkte": {"order": "desc", "unmapped_type": "long"}},
            {"cve": {"order": "asc", "unmapped_type": "keyword"}}]


def _row_neu(s):
    quellen = s.get("quellen") or [s.get("quelle")]
    labels = []
    for q in quellen:
        lab = _label(q)
        if lab not in labels:
            labels.append(lab)
    return {
        "cve": s.get("cve") or "-",
        "ist_cve": bool(s.get("ist_cve", True)),
        "kennung": kennung(s),
        "ist_eigen": not bool(s.get("ist_cve", True)),
        "paket": s.get("paket") or "-",
        "version": s.get("version") or "-",
        "punkte": s.get("punkte"),
        "kev": bool(s.get("kev")),
        "epss": s.get("epss"),
        "beleg": s.get("belegt_durch"),
        "quellen": labels or ["-"],
        "quelle": labels[0] if labels else "-",
        "status": s.get("status") or "open",
        "stand": s.get("stand"),
    }


def _summary_neu(ip, coverage):
    """Live: eine Zahl, die zur Liste passt - nicht der Stand von gestern."""
    try:
        r = client.search(index=INDEX, body={
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [_asset_query(ip)], "must_not": [
                {"term": {"ist_cve": False}}]}},
            "aggs": {
                # Nur echte CVEs zählen - TEMP-… sind Platzhalter, keine CVEs.
                "cves": {"filter": {"term": {"ist_cve": True}},
                         "aggs": {"n": {"cardinality": {"field": "cve"}}}},
                "kev": {"filter": {"bool": {"must": [
                            {"term": {"kev": True}},
                            {"term": {"ist_cve": True}}]}},
                        "aggs": {"cves": {"cardinality": {"field": "cve"}}}},
                "platzhalter": {"filter": {"term": {"ist_cve": False}}},
                "dienste": {"filter": {"term": {"ist_cve": False}}},
                "punkte": {"max": {"field": "punkte"}},
                "quellen": {"terms": {"field": "quelle", "size": 10}},
            }})
    except Exception as e:
        return {"gesamt": None, "cves": None, "kev": None, "platzhalter": None,
                "punkte": None, "hoechste_stufe": "-", "quellen": {},
                "fehler": str(e)[:80]}
    a = r["aggregations"]
    quellen = {}
    for b in a.get("quellen", {}).get("buckets", []):
        lab = _label(b["key"])
        quellen[lab] = quellen.get(lab, 0) + b["doc_count"]
    punkte = int(a.get("punkte", {}).get("value") or 0)
    return {
        "gesamt": r["hits"]["total"]["value"],
        "cves": int((a.get("cves", {}).get("n") or {}).get("value") or 0),
        "cve_docs": int((a.get("cves") or {}).get("doc_count") or 0),
        "kev": int((a.get("kev", {}).get("cves") or {}).get("value") or 0),
        "kev_docs": int((a.get("kev") or {}).get("doc_count") or 0),
        "platzhalter": int((a.get("platzhalter") or {}).get("doc_count") or 0),
        "dienste": int((a.get("dienste") or {}).get("doc_count") or 0),
        "punkte": punkte or None,
        "hoechste_stufe": _stufe(punkte or None),
        "quellen": quellen,
        "abdeckung": (coverage or {}).get("abdeckung"),
        "geprueft": (coverage or {}).get("geprueft"),
        "unbekannt": (coverage or {}).get("unbekannt"),
        "verworfen": (coverage or {}).get("verworfen"),
    }


def _summary_aus_zeilen(rows, coverage):
    cves = sum(1 for r in rows if r.get("ist_cve"))
    kev = sum(1 for r in rows if r.get("kev") and r.get("ist_cve"))
    quellen = {}
    for r in rows:
        for q in (r.get("quellen") or []):
            quellen[q] = quellen.get(q, 0) + 1
    punkte = max([int(r.get("punkte") or 0) for r in rows] or [0])
    return {
        "gesamt": len(rows), "cves": cves, "cve_docs": cves,
        "kev": kev, "kev_docs": kev,
        "platzhalter": 0, "dienste": 0,
        "punkte": punkte or None, "hoechste_stufe": _stufe(punkte or None),
        "quellen": quellen,
        "abdeckung": (coverage or {}).get("abdeckung"),
        "geprueft": (coverage or {}).get("geprueft"),
        "unbekannt": (coverage or {}).get("unbekannt"),
        "verworfen": (coverage or {}).get("verworfen"),
    }


def _ergebnis(zeilen, total, seite, seiten, pro, summary, quelle, nur_kev):
    von = (seite - 1) * pro + 1 if total else 0
    bis = min(seite * pro, total) if total else 0
    qs = ""
    if quelle:
        qs += "&quelle=" + quote(str(quelle))
    if nur_kev:
        qs += "&nur_kev=1"
    return {
        "vorhanden": bool(total) or bool(summary.get("gesamt")),
        "zeilen": zeilen, "gesamt": total, "seite": seite, "seiten": seiten,
        "von": von, "bis": bis, "pro_seite": pro, "summary": summary,
        "qs": qs,
        "filter": {"quelle": quelle or "", "nur_kev": bool(nur_kev)},
        "hinweis": None if (total or summary.get("gesamt")) else i18n.t("asset.no_vulns_recorded"),
    }


def _seite_neu(ip, seite, pro, quelle, nur_kev, coverage):
    must = [_asset_query(ip)]
    if quelle:
        aliases = QUELLE_ALIASES.get(quelle, [quelle])
        must.append({"bool": {
            "should": [{"terms": {"quelle": aliases}},
                       {"terms": {"quellen": aliases}}],
            "minimum_should_match": 1}})
    if nur_kev:
        must.append({"term": {"kev": True}})
    # GEMESSEN - diese Liste (Tab "Schwachstellen" der Assetseite)

    # hatte KEINEN Statusfilter. Sie zeigte 29 Funde, davon 23 laengst
    # behoben: Python 3.12 und Firefox 161 standen weiter als offen.
    must.append({"bool": {"must_not": [
        {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}},
        {"term": {"ist_cve": False}}]}})
    query = {"bool": {"filter": must}}

    total = int(client.count(index=INDEX, body={"query": query})["count"])
    seiten = max(1, math.ceil(total / pro))
    seite = max(1, min(int(seite or 1), seiten))

    r = client.search(index=INDEX, body={
        "from": (seite - 1) * pro, "size": pro,
        "query": query, "track_total_hits": True, "sort": _sort_es()})
    zeilen = [_row_neu(h["_source"]) for h in r["hits"]["hits"]]
    ergebnis = _ergebnis(zeilen, total, seite, seiten, pro,
                         _summary_neu(ip, coverage), quelle, nur_kev)
    ergebnis["erkannte_dienste"] = erkannte_dienste(ip)
    if ergebnis["erkannte_dienste"]:
        ergebnis["vorhanden"] = True
        ergebnis["hinweis"] = None
    return ergebnis


def _seite_fallback(ip, seite, pro, quelle, nur_kev, coverage):
    rows = _merge(_paket_rows(ip, MAX_FALLBACK) + _scan_rows(ip, MAX_FALLBACK))
    dienste = [r for r in rows if not r.get("ist_cve")]
    rows = [r for r in rows if r.get("ist_cve")]
    rows.sort(key=lambda r: (not r.get("kev"), -(r.get("epss") or 0),
                             -(int(r.get("punkte") or 0)),
                             str(r.get("cve") or "")))
    summary = _summary_aus_zeilen(rows, coverage)
    if quelle:
        rows = [r for r in rows
                if quelle.lower() in [q.lower() for q in (r.get("quellen") or [])]]
    if nur_kev:
        rows = [r for r in rows if r.get("kev")]

    total = len(rows)
    seiten = max(1, math.ceil(total / pro))
    seite = max(1, min(int(seite or 1), seiten))
    start = (seite - 1) * pro
    ergebnis = _ergebnis(rows[start:start + pro], total, seite, seiten, pro,
                         summary, quelle, nur_kev)
    ergebnis["erkannte_dienste"] = dienste
    if dienste:
        ergebnis["vorhanden"] = True
        ergebnis["hinweis"] = None
    return ergebnis


def top(ip, limit=5):
    """: die wichtigsten offenen Schwachstellen eines Assets.


    KEV zuerst, dann EPSS, dann Punkte - dieselbe Reihenfolge wie die Liste.
    Nur echte CVEs: ein Platzhalter ohne CVE-ID beantwortet die Frage „was ist
    verwundbar" nicht. `gesamt` ist die Zahl der offenen CVEs für „[alle]".
    """
    if client is None or not ip:
        return {"zeilen": [], "gesamt": 0}
    query = {"bool": {
        "filter": [_asset_query(ip), {"term": {"ist_cve": True}}],
        # dieselbe Liste wie Liste und Kopf - nicht nur `resolved`.

        # "Was ist verwundbar" listet nur Offenes. `behoben` steht nicht
        # in LIST_CLOSED (bleibt in der Fundliste sichtbar) und zaehlt hier
        # sonst 9.800+ erledigte CVEs als verwundbar.
        "must_not": [{"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}],
    }}
    try:
        r = client.search(index=INDEX, body={
            "size": limit, "track_total_hits": True,
            "query": query, "sort": _sort_es()})
        # Fakes, die bool.should nicht auswerten, liefern sonst fremde
        # Dokumente; echte Suche hat hier schon gefiltert.
        namen = set(kennungen(ip))
        hits = []
        for h in r["hits"]["hits"]:
            d = h.get("_source") or {}
            if namen and not (str(d.get("asset_id") or "") in namen
                              or str(d.get("asset_id_alt") or "") in namen):
                continue
            hits.append(h)
        return {"zeilen": [_row_neu(h["_source"]) for h in hits],
                "gesamt": len(hits) if namen else r["hits"]["total"]["value"]}
    except NotFoundError:
        return {"zeilen": [], "gesamt": 0}
    except Exception as e:
        return {"zeilen": [], "gesamt": 0, "fehler": str(e)[:80]}


def letzte(ip, seite=1, pro_seite=PRO_SEITE, quelle="", nur_kev=False):
    """Eine Seite der Liste. `seite` zählt ab 1."""
    if not ip:
        return {"vorhanden": False, "zeilen": [], "gesamt": 0, "seite": 1,
                "seiten": 1, "von": 0, "bis": 0, "summary": {},
                "filter": {"quelle": "", "nur_kev": False},
                "hinweis": "keine IP"}
    coverage, _ = _asset_summary(ip)
    if _exists(INDEX):
        return _seite_neu(ip, seite, pro_seite, quelle, nur_kev, coverage)
    return _seite_fallback(ip, seite, pro_seite, quelle, nur_kev, coverage)


# ---------------------------------------------------------------- Fallback
def _merge(rows):
    """Ein Befund je CVE; `quellen` sammelt die Herkünfte."""
    zusammengefasst = {}
    for r in rows:
        key = str(r["cve"]).upper()
        alt = zusammengefasst.get(key)
        if alt is None:
            zusammengefasst[key] = r
            continue
        alt["quellen"] = sorted(set(alt.get("quellen") or []) |
                                set(r.get("quellen") or []))
        alt["punkte"] = max(int(alt.get("punkte") or 0),
                            int(r.get("punkte") or 0)) or None
        alt["kev"] = bool(alt.get("kev") or r.get("kev"))
        alt["epss"] = max(alt.get("epss") or 0, r.get("epss") or 0) or None
        if not alt.get("beleg") and r.get("beleg"):
            alt["beleg"] = r["beleg"]
        if not alt.get("paket") and r.get("paket"):
            alt["paket"] = r["paket"]
    return list(zusammengefasst.values())


def _paket_rows(ip, limit):
    try:
        r = client.search(index=PAKET_INDEX, body={
            "size": limit, "query": _asset_query(ip)})
    except NotFoundError:
        return []
    rows = []
    for h in r["hits"]["hits"]:
        s = h["_source"]
        cve = s.get("cve") or "-"
        rows.append({
            "cve": cve,
            "ist_cve": bool(s.get("ist_cve", not str(cve).startswith("TEMP-"))),
            "paket": s.get("paket") or "-",
            "version": s.get("version") or "-",
            "punkte": s.get("punkte"),
            "kev": bool(s.get("kev")),
            "epss": s.get("epss"),
            "beleg": s.get("belegt_durch"),
            "quellen": ["Paket"], "quelle": "Paket",
            "status": s.get("status") or "open",
            "stand": s.get("stand"),
        })
    return rows


def _scan_rows(ip, limit):
    try:
        r = client.search(index=SCAN_INDEX, body={
            "size": limit, "query": _asset_query(ip)})
    except NotFoundError:
        return []
    rows = []
    for h in r["hits"]["hits"]:
        s = h["_source"]
        port = s.get("port")
        cves = s.get("cves") or []
        if not cves and s.get("cve"):
            cves = [{"cve": s.get("cve"), "kev": s.get("kev"),
                     "epss": s.get("epss"), "punkte": s.get("punkte")}]
        for c in cves:
            rows.append({
                "cve": c.get("cve") or "-", "ist_cve": True,
                "paket": s.get("product") or "-",
                "version": s.get("version") or c.get("version") or "-",
                "punkte": c.get("punkte") or s.get("punkte"),
                "kev": bool(c.get("kev") or s.get("kev")),
                "epss": c.get("epss") if c.get("epss") is not None
                        else s.get("epss_max"),
                "beleg": s.get("belegt_durch") or (
                    f"Scan, Port {port}" if port else "Scan"),
                "quellen": ["Scan"], "quelle": "Scan",
                "status": s.get("status") or "open",
                "stand": s.get("last_seen") or s.get("first_seen"),
            })
    return rows


# ---------------------------------------------------------------- 

# "Zuletzt geschlossen (30 Tage)" - was erledigt ist, bevor es aus der
# Anzeige verschwindet.
#
# WARUM NICHT `nicht_bestaetigt`:
#     Das heisst "Geraet antwortet nicht", nicht "Luecke geschlossen".
#     Fuer den Heimbereich zaehlt nur, was wirklich erledigt ist:
#     gepatcht (Paket/Monat aktualisiert) oder zurueckgezogen (CVE weg).
#
# WARUM 30 TAGE:
#     Danach ist der Fund kein Thema mehr. Die DATEN bleiben im Index -
#     geloescht wird nichts. Nur die Anzeige fragt kuerzer ab.
GESCHLOSSEN_STATI = ("gepatcht", "zurueckgezogen", "behoben")
GESCHLOSSEN_TAGE = 30


def geschlossen(ip, tage=GESCHLOSSEN_TAGE, limit=25):
    """Funde dieses Assets, die in den letzten `tage` Tagen zugingen.

    Rueckgabe: {"zeilen": [...], "gesamt": n, "tage": tage}
    """
    if client is None or not ip:
        return {"zeilen": [], "gesamt": 0, "tage": tage}
    from datetime import datetime, timedelta, timezone
    grenze = (datetime.now(timezone.utc) - timedelta(days=tage)).isoformat()
    # In einem `bool` mit `filter` und `should` zaehlt

    # `minimum_should_match` gegen die SHOULD-Klauseln - auch wenn `filter`
    # Treffer liefert. Das ist die Falle: 0 Treffer, obwohl die Dokumente
    # da sind. Deshalb die Zeitfenster als eigenes `bool` mit `should` und
    # `minimum_should_match: 1` INNEN, nicht aussen.
    query = {"bool": {"filter": [
        _asset_query(ip),
        {"terms": {"status": list(GESCHLOSSEN_STATI)}},
        {"bool": {"should": [
            {"range": {"gepatcht_am": {"gte": grenze}}},
            {"range": {"zurueckgezogen_am": {"gte": grenze}}},
            {"range": {"behoben_am": {"gte": grenze}}},
        ], "minimum_should_match": 1}},
    ]}}
    try:
        r = client.search(index=INDEX, body={
            "size": limit, "track_total_hits": True, "query": query,
            "sort": [{"_score": "desc"}]})
        zeilen = []
        for h in r["hits"]["hits"]:
            s = h["_source"]
            zeilen.append({
                "cve": s.get("cve"),
                "titel": s.get("titel") or s.get("beschreibung") or "",
                "status": s.get("status"),
                "wann": (s.get("gepatcht_am") or s.get("zurueckgezogen_am")
                         or s.get("behoben_am")),
                "paket": s.get("paket"),
                "grund": s.get("cve_status_grund") or s.get("loesung_quelle") or "",
            })
        return {"zeilen": zeilen,
                "gesamt": r["hits"]["total"]["value"], "tage": tage}
    except Exception as e:
        print(f"[t144] geschlossen: {str(e)[:100]}", flush=True)
        return {"zeilen": [], "gesamt": 0, "tage": tage, "fehler": str(e)[:100]}
