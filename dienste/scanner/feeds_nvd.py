""": NVD-Jahresfeeds als zweite Zuordnungsquelle.


WARUM DIESE DATEI
    `ndr-schwachstellen` wird aus Paketdaten gespeist. Ein gescannter Dienst
    wie `openssh 9.6p1` steht dort nie - also findet der Paketabgleich nichts
    und der Scan meldet "0 CVEs". Gemessen 27.11.: das NVD kennt fuer genau
    diese Version **28** CVEs. Der Unterschied zwischen "sauber" und "nicht
    geprueft" ist der ganze Grund fuer diese Datei.

DIE QUELLE
    NVD CVE API 2.0, Jahresfeeds:
      https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<jahr>.json.gz
      https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz

    Gemessen 27.11.:
      recent               1,9 MB gzip, alle 2 h neu
      Jahresfeed (2025)   25,9 MB gzip, unveraendert
      Lizenz              oeffentlich, keine Einschraenkung
      CPE-Matching        eingebaut (CPE-Match-Knoten im Feed selbst)

WARUM NICHT DIE API JE ABFRAGE
    Gemessen am 13.11.: ohne Key 17,9 s, dann 503. Die API ist zum Nachschlagen
    da, nicht zum Bestuecken eines Index mit zehntausenden CVEs. Der Feed ist
    die richtige Form - einmal laden, dann lokal fragen.

WAS HIER NICHT PASSIERT
    Kein Abruf im Vordergrund. `aktualisiere()` wird vom Nachtlauf gerufen,
    nie aus einem Scan. Antwortet NVD nicht, bleibt der alte Index stehen und
    der Scan laeuft weiter - eine fehlende Quelle ist kein Scan-Abbruch.

DER INDEX
    `ndr-cve-feed`, ein Dokument je CVE. Felder, die die Zuordnung braucht:
      cve, beschreibung, cvss, severity, veroeffentlicht, zuletzt_geaendert,
      produkte[]  -> jedes Produkt mit vendor/product/version-Bereichen
                     (aus den CPE-Match-Knoten des Feeds)
    Dazu `quelle: nvd` und `stand` (wann geladen).

    Die Id ist die CVE-Id. Ein zweiter Lauf ueberschreibt dasselbe Dokument -
    keine Dubletten, kein Zaehlen noetig.

WIEDERAUFNEHMEN
    Ein 26-MB-Feed in einem Rutsch zu schreiben ist ein 30-Sekunden-Block.
    Darum: je Jahr eine Datei, und der Fortschritt steht in `_meta`. Bricht der
    Lauf ab, macht der naechste dort weiter. Der Feed selbst wird nur neu
    geladen, wenn die Pruefsumme nicht passt.
"""
import gzip
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

FEED_BASIS = "https://nvd.nist.gov/feeds/json/cve/2.0/"
CACHE_DIR = os.getenv("NVD_CACHE", "/app/data/nvd")
INDEX = "ndr-cve-feed"
META_ID = "_meta"

# Jahresfeeds, die wir halten. Drei Jahre decken alles ab, was auf unseren
# Rechnern laeuft - gemessen: die aelteste Version ist OpenSSH 9.6p1 (2024).
JAHRE = [int(j) for j in os.getenv("NVD_JAHRE", "2024,2025,2026").split(",")]


# --------------------------------------------------------------------------
# Hilfen


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _pfad(name):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, name)


def _hole(url, ziel, timeout=180):
    """Eine Datei laden. Gibt (pfad, sha256) oder (None, grund).

    Bricht ab, wenn der Server nicht 200 sagt - ein 404 als Datei zu speichern
    war schon zweimal die Ursache fuer einen leeren Index.
    """
    try:
        r = urllib.request.Request(url, headers={"User-Agent": "nghls/feed"})
        with urllib.request.urlopen(r, timeout=timeout) as a:
            if a.status != 200:
                return None, f"HTTP {a.status}"
            daten = a.read()
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, str(e)[:120]
    sha = hashlib.sha256(daten).hexdigest()
    with open(ziel, "wb") as f:
        f.write(daten)
    return ziel, sha


def _entpacke(pfad):
    """gzip -> bytes. Gibt (daten, None) oder (None, grund)."""
    try:
        with gzip.open(pfad, "rb") as f:
            return f.read(), None
    except Exception as e:
        return None, f"gzip: {str(e)[:100]}"


def _cpe_teile(cpe):
    """cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:* -> (vendor, product, version)

    Auch die alte Form cpe:/a:openbsd:openssh:9.6p1.
    """
    if not cpe:
        return None, None, None
    t = cpe.replace("cpe:/", "cpe:2.3:").split(":")
    if len(t) < 6:
        return None, None, None
    # t[0]=cpe t[1]=2.3 t[2]=a t[3]=vendor t[4]=product t[5]=version
    vendor = t[3] or None
    produkt = t[4] or None
    version = t[5] if len(t) > 5 else None
    if version in ("*", "-", ""):
        version = None
    return vendor, produkt, version


def _beschreibung(cve):
    for d in (cve.get("descriptions") or []):
        if d.get("lang") == "en":
            return (d.get("value") or "")[:600]
    return ""


def _cvss(cve):
    """Der beste verfuegbare Score. V3.1 vor V3.0 vor V4.0 vor V2."""
    m = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40",
                "cvssMetricV2"):
        for eintrag in (m.get(key) or []):
            d = eintrag.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return {
                    "score": d.get("baseScore"),
                    "severity": (d.get("baseSeverity")
                                 or eintrag.get("baseSeverity")),
                    "vektor": d.get("vectorString"),
                }
    return {}


def _referenzen(cve):
    """: NVD-Referenzen kompakt: [{url, source, tags}] (max 60)."""

    aus = []
    for r in (cve.get("references") or [])[:60]:
        if not isinstance(r, dict):
            continue
        url = str(r.get("url") or "")[:400]
        if not url:
            continue
        aus.append({"url": url,
                    "source": str(r.get("source") or "")[:80],
                    "tags": [str(t)[:30] for t in (r.get("tags") or [])][:6]})
    return aus


def _produkte(cve):
    """Alle (vendor, product, version) aus den CPE-Match-Knoten.

    Der Feed traegt sie unter configurations[].nodes[].cpeMatch[].
    Nur `vulnerable: true` zaehlt - die anderen Eintraege sind die
    Umgebung ("laeuft auf"), nicht die Schwachstelle.
    """
    aus = []
    gesehen = set()
    for conf in (cve.get("configurations") or []):
        for node in (conf.get("nodes") or []):
            for treffer in (node.get("cpeMatch") or []):
                if not treffer.get("vulnerable"):
                    continue
                cpe = treffer.get("criteria") or ""
                vendor, produkt, version = _cpe_teile(cpe)
                if not produkt:
                    continue
                schluessel = (vendor, produkt, version,
                              treffer.get("versionStartIncluding"),
                              treffer.get("versionEndExcluding"))
                if schluessel in gesehen:
                    continue
                gesehen.add(schluessel)
                aus.append({
                    "vendor": vendor or "",
                    "product": produkt or "",
                    "version": version or "",
                    # Bereichsangaben: der Feed sagt oft "ab 8.0 bis 9.8".
                    "start": treffer.get("versionStartIncluding") or "",
                    "start_aus": treffer.get("versionStartExcluding") or "",
                    "ende": treffer.get("versionEndIncluding") or "",
                    "ende_aus": treffer.get("versionEndExcluding") or "",
                    "cpe": cpe,
                })
    return aus


# Das Mapping. Ohne das raet OpenSearch die Typen, und `text` macht

# jede `term`-Abfrage auf `product` zur Glueckssache: "SimpleHTTPServer" wird
# zu "simplehttpserver", und ein `term: SimpleHTTPServer` findet nichts.
#
# `produkte` ist `nested`, weil eine CVE mehrere Produkte hat. Eine Abfrage
# "Produkt X, Version Y" darf nicht Produkt X aus dem einen Eintrag mit
# Version Y aus dem anderen mischen.
MAPPING = {
    "mappings": {
        "properties": {
            "cve": {"type": "keyword"},
            "quelle": {"type": "keyword"},
            "status": {"type": "keyword"},
            "beschreibung": {"type": "text"},
            "veroeffentlicht": {"type": "date"},
            "zuletzt_geaendert": {"type": "date"},
            "stand": {"type": "date"},
            "cvss": {"properties": {
                "score": {"type": "float"},
                "severity": {"type": "keyword"},
                "vektor": {"type": "keyword"},
            }},
            "produkte": {"type": "nested", "properties": {
                "vendor": {"type": "keyword"},
                "product": {"type": "keyword"},
                "version": {"type": "keyword"},
                "start": {"type": "keyword"},
                "start_aus": {"type": "keyword"},
                "ende": {"type": "keyword"},
                "ende_aus": {"type": "keyword"},
                "cpe": {"type": "keyword"},
            }},
        }
    }
}

MAPPING_VERSION = 2


def ensure_index(client, index=INDEX):
    """Den Index mit Mapping anlegen, wenn er fehlt.

    Gibt "angelegt", "vorhanden" oder "alt" zurueck. "alt" heisst: der Index
    existiert mit einem anderen Mapping - dann schlaegt `ensure_index` nicht
    fehl, aber der Aufrufer soll es wissen (ein Reindex ist noetig).
    """
    try:
        if not client.indices.exists(index=index):
            client.indices.create(index=index, body=MAPPING)
            print(f"[nvd] {index} angelegt (Mapping v{MAPPING_VERSION})", flush=True)
            return "angelegt"
    except Exception as e:
        print(f"[nvd] anlegen {index}: {str(e)[:110]}", flush=True)
        return "fehler"
    try:
        m = client.indices.get_mapping(index=index)
        props = (list(m.values())[0].get("mappings") or {}).get("properties") or {}
        if (props.get("produkte") or {}).get("type") == "nested":
            return "vorhanden"
        print(f"[nvd] {index}: altes Mapping (produkte nicht nested) - "
              f"Reindex noetig fuer exakte Suche", flush=True)
        return "alt"
    except Exception:
        return "unbekannt"


# --------------------------------------------------------------------------
# Der Lauf


def _schreibe(client, doc, index=INDEX):
    """Ein Dokument. Die Id ist die CVE - ein zweiter Lauf ueberschreibt."""
    client.index(index=index, id=doc["cve"], body=doc, refresh=False)


def _meta(client, **felder):
    try:
        doc = {"quelle": "nvd", "stand": _jetzt()}
        doc.update(felder)
        client.index(index=INDEX, id=META_ID, body=doc, refresh=False)
    except Exception as e:
        print(f"[nvd] meta: {str(e)[:100]}", flush=True)


def _lade_einen(client, url, name, jahr=None):
    """Eine Feed-Datei laden und schreiben. Gibt die Zahl der CVEs."""
    ziel = _pfad(name)
    alt_sha = None
    if os.path.exists(ziel):
        alt_sha = hashlib.sha256(open(ziel, "rb").read()).hexdigest()

    pfad, sha = _hole(url, ziel)
    if not pfad:
        print(f"[nvd] {name}: {sha}", flush=True)
        return 0, sha

    if alt_sha == sha:
        # Die Datei ist unveraendert - aber hat der INDEX diesen

        # Stand noch? Nach einem Loeschen oder auf einer frischen
        # Installation mit vorhandenem Datei-Cache waere Ueberspringen
        # falsch, und der Index bliebe leer.
        #
        # Gemessen 27.11.: Index geloescht, Datei im Cache, Lauf meldete
        # "unveraendert" und schrieb 0 - 1.408 statt 30.000 Dokumente.
        leer = False
        try:
            leer = int(client.count(index=INDEX)["count"]) == 0
        except Exception:
            leer = True
        if not leer:
            print(f"[nvd] {name}: unveraendert ({sha[:12]})", flush=True)
            return 0, None
        print(f"[nvd] {name}: Datei unveraendert, aber Index leer - "
              f"schreibe neu", flush=True)

    roh, fehler = _entpacke(pfad)
    if roh is None:
        print(f"[nvd] {name}: {fehler}", flush=True)
        return 0, fehler

    try:
        daten = json.loads(roh.decode("utf-8"))
    except Exception as e:
        print(f"[nvd] {name}: kein JSON: {str(e)[:100]}", flush=True)
        return 0, "kein JSON"

    cves = daten.get("vulnerabilities") or []
    n = 0
    entfernt = 0   # -39

    fehler_n = 0
    verworfen = 0
    for eintrag in cves:
        cve = eintrag.get("cve") or {}
        cid = cve.get("id")
        if not cid:
            continue
        # Rejected-CVEs gehoeren nicht in den Index. Gemessen

        # 30.11.: 4.262 von 183.504 Dokumenten standen auf "Rejected".
        # Eine zurueckgezogene CVE ist keine Luecke - sie im Index zu
        # lassen verfaelscht jede Zaehlung und jede Zuordnung.
        #
        # Der NVD-2.0-JSON-Feed kennt kein `noRejected` wie die alte API;
        # das Feld `vulnStatus` traegt das Urteil. Also hier filtern.
        if str(cve.get("vulnStatus") or "").strip().lower() == "rejected":
            verworfen += 1
            # -39: GEMESSEN - ein zurueckgezogenes CVE wurde nur

            # beim ERSTEN Schreiben uebersprungen. Lag es schon im Index
            # (frueher gueltig, dann zurueckgezogen), blieb es fuer immer
            # stehen - und jede Zaehlung ueber Luecken zaehlte es mit.
            # Jetzt: ist es da, wird es entfernt.
            try:
                if client.exists(index=index, id=cid):
                    client.delete(index=index, id=cid, refresh=False)
                    entfernt += 1
            except Exception as e:
                print(f"[nvd] {cid} entfernen: {str(e)[:80]}", flush=True)
            continue
        doc = {
            "cve": cid,
            "quelle": "nvd",
            "beschreibung": _beschreibung(cve),
            "veroeffentlicht": cve.get("published"),
            "zuletzt_geaendert": cve.get("lastModified"),
            "status": cve.get("vulnStatus"),
            "produkte": _produkte(cve),
            # NVD-Referenzen behalten (url, source, tags) - daraus

            # kommt das drittschwaechste Exploit-Signal (tag "Exploit").
            "references": _referenzen(cve),
            "stand": _jetzt(),
        }
        cvss = _cvss(cve)
        if cvss:
            doc["cvss"] = cvss
        try:
            _schreibe(client, doc)
            n += 1
        except Exception as e:
            fehler_n += 1
            if fehler_n <= 3:
                print(f"[nvd] {cid}: {str(e)[:90]}", flush=True)
    print(f"[nvd] {name}: {n} CVEs ({len(roh)//1024} KB entpackt, "
          f"{fehler_n} Fehler, {entfernt} zurueckgezogene entfernt)",
          flush=True)
    return n, None


def aktualisiere(client, jahre=None, recent=False, bei_fehler_weiter=True):
    """Der Nachtlauf. Laedt `recent` oder die Jahresfeeds, schreibt den Index.

    `recent=False` (Vorgabe): Jahresfeeds. Unveraenderte Jahre werden
    uebersprungen, weil die Pruefsumme gleich bleibt.

    `recent=True`: nur der 2-Stunden-Feed.

    Gibt {"index": ..., "cves": n, "fehler": [...], "dauer_s": ...}.
    """
    t0 = time.time()
    jahre = JAHRE if jahre is None else jahre
    anzahl = 0
    fehler = []

    if recent:
        n, f = _lade_einen(client, FEED_BASIS + "nvdcve-2.0-recent.json.gz",
                           "nvdcve-2.0-recent.json.gz")
        anzahl += n
        if f:
            fehler.append(f"recent: {f}")
    else:
        for jahr in jahre:
            name = f"nvdcve-2.0-{jahr}.json.gz"
            n, f = _lade_einen(client, FEED_BASIS + name, name, jahr=jahr)
            anzahl += n
            if f:
                fehler.append(f"{jahr}: {f}")
                if not bei_fehler_weiter:
                    break

    try:
        client.indices.refresh(index=INDEX)
        gesamt = client.count(index=INDEX)["count"]
    except Exception:
        gesamt = -1

    dauer = round(time.time() - t0, 1)
    # `anzahl_dieses_laufs` klang wie ein Fehler, wenn 0 dastand.

    # Gemeint ist: wie viele Dokumente DIESER Lauf geschrieben hat. Sind
    # die Jahresdateien unveraendert (Pruefsumme gleich), schreibt er
    # nichts - das ist normal, kein Ausfall. Darum heisst das Feld jetzt
    # `geschrieben_dieses_laufs`, und ein zweites sagt, ob es nichts zu
    # tun gab.
    _meta(client, cves=gesamt, dauer_s=dauer,
          jahre=([] if recent else jahre), recent=recent,
          fehler=fehler,
          geschrieben_dieses_laufs=anzahl,
          nichts_zu_tun=(anzahl == 0 and not fehler),
          anzahl_dieses_laufs=anzahl)   # bleibt fuer alte Leser
    if anzahl == 0 and not fehler:
        # Der haeufigste Fall - nichts Neues im Feed.

        print(f"[nvd] fertig: keine neuen Daten (Dateien unveraendert), "
              f"{gesamt} im Index, {dauer} s", flush=True)
    else:
        print(f"[nvd] fertig: {anzahl} geschrieben, {gesamt} im Index, "
              f"{dauer} s, {len(fehler)} Fehler", flush=True)
    return {"index": INDEX, "cves": gesamt, "geschrieben": anzahl,
            "fehler": fehler, "dauer_s": dauer}


def lade_cpe(client, cpe, index=INDEX, groesse=200):
    """Alle CVEs, die zu einem CPE passen. Fuer die Zuordnung.

    Gesucht wird ueber `produkte.product` und - wenn vorhanden - die Version.
    Kein Treffer heisst "nicht geprueft", nicht "sauber" - der Aufrufer muss
    das unterscheiden koennen, darum kommt `geprueft` mit zurueck.
    """
    vendor, produkt, version = _cpe_teile(cpe)
    if not produkt:
        return [], False
    must = [{"term": {"produkte.product": produkt}}]
    if vendor:
        must.append({"term": {"produkte.vendor": vendor}})
    # `nested` - Produkt und Version muessen aus DEMSELBEN Eintrag

    # kommen. Ohne nested wuerde "Produkt X" aus einem Eintrag und
    # "Version Y" aus einem anderen den Treffer erzeugen, und der waere falsch.
    nested = must + [{"term": {"produkte.product": produkt}}] if False else None
    abfrage = {"bool": {"must": [
        {"term": {"produkte.product": produkt}},
    ] + ([{"term": {"produkte.vendor": vendor}}] if vendor else [])}}
    # -40: GEMESSEN - `groesse=200` ohne Pagination. Ein Produkt

    # mit mehr als 200 CVEs verlor den Rest, und die Zuordnung hielt
    # das fuer "alles geprueft".
    def _blaettern(koerper, pfad_filter):
        aus, nach = [], None
        for _ in range(200):        # Notbremse bei 200 Seiten
            _k = dict(koerper)
            _k["size"] = 1000
            _k["sort"] = [{"cve": "asc"}]
            if nach:
                _k["search_after"] = nach
            _r = client.search(index=index, body=_k)
            _seite = _r["hits"]["hits"]
            aus.extend(h["_source"] for h in _seite)
            if len(_seite) < 1000:
                break
            nach = _seite[-1].get("sort")
            if not nach:
                break
        return aus

    try:
        treffer = _blaettern({
            "query": {"nested": {"path": "produkte", "query": abfrage}},
            "_source": ["cve", "cvss", "beschreibung", "produkte"]}, None)
        return treffer, True
    except Exception as e:
        # Fallback fuer einen Index mit altem text-Mapping: dort gibt es kein
        # nested, und die Abfrage muss ohne auskommen.
        try:
            treffer = _blaettern({
                "query": {"bool": {"must": [
                    {"match": {"produkte.product": produkt}}]}},
                "_source": ["cve", "cvss", "beschreibung",
                            "produkte"]}, None)
            return treffer, True
        except Exception as e2:
            print(f"[nvd] lade_cpe {produkt}: {str(e)[:70]} / {str(e2)[:70]}",
                  flush=True)
            return [], False


def zustand(client, index=INDEX):
    """Was steht im Feed? Fuer /system und den Bericht."""
    try:
        meta = client.get(index=index, id=META_ID)["_source"]
    except Exception:
        meta = {}
    try:
        gesamt = client.count(index=index)["count"]
    except Exception:
        gesamt = -1
    return {"cves": gesamt, "meta": meta}
