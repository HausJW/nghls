# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: Paketabgleich als Dienst.


    python3 -m pakete.job            ein Lauf
    python3 -m pakete.job --daemon   alle 24 h

Was der Lauf tut:
    1. Inventar aus ndr-inventory lesen (je Host ein Dokument)
    2. Linux  -> Debian-Tracker
       Windows -> MSRC (KB-Monate)
    3. KEV + EPSS + Urgency zu Punkten
    4. je Asset sortiert und geschrieben (Notbremse 5000, siehe unten -
       kein Deckel: ein Rechner mit 60 Luecken soll sie zeigen)
    5. ndr-paketluecken schreiben, ein Dokument je (asset, paket, cve)
    6. Abschnitt `paketluecken` ins Asset-Dokument

Warum eigener Index und nicht ndr-vulns: ndr-vulns gehoert dem Scanner
(offene Ports). Zwei Quellen, zwei Indizes. Wer sie mischt, kann spaeter
nicht mehr sagen, woher eine Zahl kam.
"""
import json
import os
import re
import zeitplan
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import paketluecken as pl
import gewichte as gw
import msrc
import seiten
import macos
import office_mac
import app_cpe

# Windows-Software gegen NVD. Nur Programme, die in der CPE-Tabelle

# stehen; je Lauf hoechstens _WIN_GRENZE Abfragen, damit ein Rechner mit 200
# Registry-Eintraegen die Runde nicht minutenlang blockiert. Die Antworten
# liegen im NVD-Zwischenspeicher, der zweite Lauf ist damit billig.
_WIN_GRENZE = 20
_WIN_GEPRUEFT = 0


def _windows_fassung(name, anzeige):
    """Die Fassung, die ein CPE-Vergleich braucht.

    Die Registry nennt bei Installer-Paketen eine Build-Nummer
    ("3.12.10150.0"), waehrend im Namen die Produktfassung steht
    ("Python 3.12.10 (64-bit)"). Fuer den Abgleich zaehlt die Produktfassung;
    fehlt sie im Namen, bleibt die Anzeigefassung.
    """
    n = str(name or "")
    m = re.search(r"\b(\d+(?:\.\d+){1,3})\b", n)
    if m:
        teile = m.group(1).split(".")
        if 2 <= len(teile) <= 4:
            return m.group(1)
    return str(anzeige or "").strip()


def _windows_software(pakete, asset_id):
    global _WIN_GEPRUEFT
    _WIN_GEPRUEFT = 0
    aus = []
    for p in pakete:
        if str(p.get("quelle")) != "registry":
            continue
        if _WIN_GEPRUEFT >= _WIN_GRENZE:
            break
        ver = _windows_fassung(p.get("name"), p.get("version"))
        if not ver:
            continue
        cpe = app_cpe.cpe_fuer_windows(p.get("name"))
        if not cpe:
            continue
        _WIN_GEPRUEFT += 1
        try:
            erg = app_cpe.pruefe_app(cpe, ver)
        except Exception:
            continue
        teil = app_cpe.als_befunde(erg, asset_id, p.get("name"))
        if len(teil) > 100:
            teil = teil[:100]
        aus += teil
    return aus

OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = int(os.getenv("OS_PORT", "9200"))
# GEMESSEN - 24 h Takt. Ein frisch installierter Agent stand

# bis zu einem Tag ohne Schwachstellen da ("laeuft seit 2 h, nichts
# gefunden"). Jetzt 10 Minuten; ein Lauf ohne neues Inventar ist
# billig, weil er nichts zu rechnen hat.
TAKT = int(os.getenv("PAKETE_TAKT", "600"))
DECKEL = 50
# ein Index fuer alle Schwachstellen. Der Alias

# ndr-paketluecken zeigt weiter hierher.
BEFUNDE = "ndr-schwachstellen"
INVENTAR = "ndr-inventory"
ASSETS = "ndr-assets"


def _client():
    from opensearchpy import OpenSearch
    return OpenSearch([{"host": OS_HOST, "port": OS_PORT}])


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _index_anlegen(client):
    mapping = {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
        "mappings": {"properties": {
            "asset_id": {"type": "keyword"},
            "hostname": {"type": "keyword"},
            "paket": {"type": "keyword"},
            "version": {"type": "keyword"},
            "cve": {"type": "keyword"},
            "ist_cve": {"type": "boolean"},
            "status": {"type": "keyword"},
            "fix": {"type": "keyword"},
            "urgency": {"type": "keyword"},
            "scope": {"type": "keyword"},
            "belegt_durch": {"type": "keyword"},
            "kev": {"type": "boolean"},
            "epss": {"type": "float"},
            "punkte": {"type": "integer"},
            "beschreibung": {"type": "text"},
            "begruendung": {"type": "object", "enabled": False},
            "quelle": {"type": "keyword"},
            "stand": {"type": "date"},
            "tag": {"type": "keyword"},
        }},
    }
    try:
        if not client.indices.exists(index=BEFUNDE):
            client.indices.create(index=BEFUNDE, body=mapping)
            print(f"[pakete] {BEFUNDE} angelegt", flush=True)
    except Exception as e:
        print(f"[pakete] Index: {str(e)[:100]}", flush=True)


def _inventare(client):
    """Alle Inventar-Dokumente. Das neueste je ASSET gewinnt.

    -2/3: GEMESSEN - zwei Fehler in einer Stelle:

      size 200 ohne Pagination: bei mehreren Tagen je Host fehlte der
      neueste Stand fuer viele Hosts.
      Dedupe nach `hostname`: ein umbenanntes Geraet ergab zwei
      Inventare, gleicher Hostname bei zwei Assets unterschlug eines.
    Jetzt: Blaetterweise, und der Schluessel ist `asset_id` (Rueckfall
    Hostname).
    """
    try:
        _hits = seiten.blaettern_hits(client, INVENTAR, {
            "sort": [{"ts": "desc"}],
            "_source": ["hostname", "asset_id", "os", "pakete",
                        "paket_count", "tag", "mitigations"],
        }, sort=[{"ts": "desc"}, {"_id": "asc"}])
    except Exception as e:
        print(f"[pakete] Inventar: {str(e)[:100]}", flush=True)
        return []
    out = {}
    for h in _hits:
        s = h.get("_source") or {}
        schluessel = s.get("asset_id") or s.get("hostname")
        if schluessel and schluessel not in out:
            out[schluessel] = s
    return list(out.values())


def _ist_windows(os_text):
    return str(os_text or "").lower().find("windows") >= 0


def _ist_macos(os_text):
    """: macOS erkennen, bevor der Debian-Zweig es schluckt."""

    t = str(os_text or "").lower()
    return "macos" in t or "mac os" in t or "darwin" in t


NOTBREMSE = 0  # : keine Notbremse. 5000 traf den Pi-hole bei 8851 Funden;

# die Zahl in der Anzeige war dann eine Luege. 0 = alles schreiben.


def gruppiere_je_cve(befunde):
    """Mehrere Befunde mit demselben CVE werden einer.

    Warum: `CVE-2026-123158` trifft auf nginx vier Binärpakete
    (openssh-client, -server, -sftp-server, ssh). Vier Zeilen mit
    identischem CVE, identischer Version, identischem Text sind fuer den
    Leser eine Zeile mit vier Paketen.

    Was zusammengeht:
        gleicher CVE, gleiches Asset (kommt von aussen)
    Was bleibt:
        pakete als Liste, punkte als Maximum, belegt_durch die erste
        Quelle (Tracker vor Banner)
    """
    gruppen = {}
    reihenfolge = []
    for b in befunde:
        cve = b.get("cve")
        if not cve:
            continue
        if cve not in gruppen:
            gruppen[cve] = dict(b)
            gruppen[cve]["pakete"] = []
            gruppen[cve]["versionen"] = []
            gruppen[cve]["_punkte_max"] = b.get("punkte") or 0
            reihenfolge.append(cve)
            continue
        g = gruppen[cve]
        # Punkte: das Maximum gewinnt. Ein CVE ist so schwer wie sein
        # schwerster Treffer, nicht wie die Summe.
        if (b.get("punkte") or 0) > (g.get("_punkte_max") or 0):
            g["_punkte_max"] = b.get("punkte") or 0
            g["punkte"] = b.get("punkte") or 0
            g["kev"] = b.get("kev") or g.get("kev")
            g["epss"] = b.get("epss") if b.get("epss") is not None \
                else g.get("epss")
            if b.get("belegt_durch"):
                g["belegt_durch"] = b["belegt_durch"]

    for b in befunde:
        cve = b.get("cve")
        if not cve or cve not in gruppen:
            continue
        g = gruppen[cve]
        paket = b.get("paket")
        if paket and paket not in g["pakete"]:
            g["pakete"].append(paket)
        version = b.get("version")
        if version and version not in g["versionen"]:
            g["versionen"].append(version)

    out = []
    for cve in reihenfolge:
        g = gruppen[cve]
        g.pop("_punkte_max", None)
        if len(g["pakete"]) > 1:
            g["paket"] = ", ".join(g["pakete"][:5])
            if len(g["pakete"]) > 5:
                g["paket"] += f" (+{len(g['pakete']) - 5})"
        if not g["pakete"]:
            g["pakete"] = [g.get("paket") or "-"]
        out.append(g)
    return out


_ERKANNT_CACHE = {}


def _erkannt_am(doc_id, jetzt, client=None):
    """Wann wurde dieser Fund ZUERST gesehen?

    : Der erste Wert gewinnt. `client.index` mit fester `_id`

    ersetzt das ganze Dokument - ohne diesen Blick zurueck waere
    `erkannt_am` bei jedem Lauf neu, und "neueste zuerst" wieder
    unmoeglich.

    Der Cache spart den Abruf, wenn derselbe Fund in einem Lauf zweimal
    vorkommt (kommt vor: ein CVE fuer mehrere Pakete desselben Geraets).
    """
    if doc_id in _ERKANNT_CACHE:
        return _ERKANNT_CACHE[doc_id]
    wert = jetzt
    if client is None:
        # ohne Client nicht raten - dann ist `jetzt` das Beste,

        # was wir wissen. Der Aufrufer hat ihn aber immer.
        _ERKANNT_CACHE[doc_id] = wert
        return wert
    try:
        r = client.get(index=BEFUNDE, id=doc_id, _source=["erkannt_am"])
        alt = (r.get("_source") or {}).get("erkannt_am")
        if alt:
            wert = alt
    except Exception:
        # Nicht gefunden (erster Lauf) oder Index weg: jetzt.
        pass
    _ERKANNT_CACHE[doc_id] = wert
    return wert


def _scan_id_von(doc_id, jetzt_scan_id, client=None):
    """: Die Kennung des ERSTEN Laufs. Bestehender Wert gewinnt.


    Wie `_erkannt_am`: `client.update` mit `doc` schreibt nur die genannten
    Felder - ohne diesen Blick zurueck wuerde `scan_id` bei jedem Lauf
    ueberschrieben, und "in welchem Lauf gefunden" waere wieder unbelegt.
    """
    if client is None:
        return jetzt_scan_id or ""
    try:
        r = client.get(index=BEFUNDE, id=doc_id, _source=["scan_id"])
        alt = (r.get("_source") or {}).get("scan_id")
        if alt:
            return alt
    except Exception:
        pass
    return jetzt_scan_id or ""


def _wieder_offen_von(doc_id, jetzt, client=None):
    """: War der Fund `behoben`? Dann diesen Zeitpunkt merken.


    Sonst None - ein Fund, der nie weg war, hat kein `wieder_offen_am`.
    """
    if client is None:
        return None
    try:
        r = client.get(index=BEFUNDE, id=doc_id,
                       _source=["status", "wieder_offen_am"])
        alt = r.get("_source") or {}
        if alt.get("status") == "behoben":
            return jetzt
        return alt.get("wieder_offen_am")
    except Exception:
        pass
    return None


# Zaehler je Lauf. Liste, weil in einer Schleife geschrieben.

_z_weg = [0]


def _schreibe(client, asset_id, hostname, befunde, stand, quelle,
              scan_id=None):
    """Befunde schreiben. Vorher die alten dieses Assets weg - sonst
    häufen sich gepatchte Lücken."""
    tag = stand[:10]
    # MARKIEREN statt LOESCHEN. Vorher stand hier ein

    # `delete_by_query` - gepatchte Funde verschwanden hart, mit ihrer
    # Historie und ihrem `erkannt_am`. Ein Rueckfall (alte Fassung wieder
    # installiert) legte sie als NEU an.
    #
    # Jetzt: alles, was im neuen Satz nicht mehr vorkommt, wird
    # `status: gepatcht`. Die Anzeige filtert es; der Beleg bleibt.
    #
    # Die Liste der noch gueltigen IDs wird unten gefuellt - deshalb steht
    # die Markierung NACH der Schleife.
    alte_ids = []
    # -9: GEMESSEN - size 1000 ohne Pagination. Bei einem Rechner

    # mit vielen Befunden blieben die restlichen unberuehrt und damit
    # fuer immer offen.
    try:
        _hits = seiten.blaettern_hits(client, BEFUNDE, {
            "query": {"bool": {"must": [
                {"term": {"asset_id": asset_id}},
                {"term": {"quelle": quelle}},
            ], "must_not": [{"term": {"status": "gepatcht"}}]}},
            "_source": False})
        alte_ids = [h["_id"] for h in _hits]
    except Exception as e:
        print(f"[pakete] Alte Befunde {asset_id}: {str(e)[:80]}", flush=True)

    n = 0
    for b in befunde:
        # Block 1: ein Dokument je (asset, cve). Die Pakete stehen als
        # Liste drin - sonst ergibt ein CVE vier Zeilen.
        #
        # -8: GEMESSEN - die ID war `asset|cve` ohne die Quelle.

        # SOFA, Office und NVD schrieben auf DASSELBE Dokument und
        # ueberschrieben sich gegenseitig.
        _q = str(b.get("quelle") or quelle or "?")[:20]
        doc_id = f"{asset_id}|{_q}|{b['cve']}".replace("/", "_")
        # Etikett je Herkunft, quellen als Liste fuer den Dedupe.

        etikett = {"paket": "Paket", "patch": "Patch",
                   "scan": "Scan"}.get(quelle, quelle)
        # -6: GEMESSEN - `quelle: quelle` ueberschrieb die Quelle

        # des Befunds. SOFA, Office und NVD-App wurden mit EINER Quelle
        # geschrieben, und `quelle` war immer "sofa" - man konnte nicht
        # mehr sagen, woher ein Fund stammt.
        _q_befund = str(b.get("quelle") or quelle)
        doc = {**b, "asset_id": asset_id, "hostname": hostname,
               "stand": stand, "tag": tag,
               "quelle": _q_befund,
               "quellen": [_q_befund], "etiketten": [etikett],
               # "zuerst gesehen". Bestehender Wert gewinnt,

               # sonst jetzt. Siehe _erkannt_am() oben.
               "erkannt_am": _erkannt_am(doc_id, stand, client=client),
               # welcher LAUF hat ihn zuerst gesehen. `erkannt_am`

               # sagt wann, `scan_id` sagt in welchem Durchgang.
               "scan_id": _scan_id_von(doc_id, scan_id, client=client),
               # fortgeschrieben bei jedem Lauf, in dem er wieder

               # auftaucht. Nicht zu verwechseln mit `erkannt_am`.
               "zuletzt_gesehen_am": stand,
               # taucht der Fund wieder auf, ist er wieder offen.

               # `gepatcht` gehoert der Paketquelle, nicht dem

               # Wiedersehen. Ein wiedergefundener Fund ist schlicht offen.
               "status": "offen", "gepatcht_am": None,
               "behoben_am": None, "behoben_durch": None,
               "wieder_offen_am": _wieder_offen_von(doc_id, stand,
                                                     client=client)}
        try:
            # PARTIELL schreiben, nicht ersetzen.

            #
            # `client.index` mit fester `_id` ist ein VOLL-ERSATZ: was im
            # `doc` fehlt, ist weg. Damit radierte jeder Paket-Lauf die
            # Anreicherung aus (loesungen, cvss, ssvc, cve_status) -
            # gemessen: 302 Dokumente mit `loesungen` fielen auf 8.
            #
            # `update` mit `doc` schreibt nur die genannten Felder. Beim
            # ersten Anlegen gibt es kein Dokument -> `doc_as_upsert`.
            client.update(index=BEFUNDE, id=doc_id,
                          body={"doc": doc, "doc_as_upsert": True},
                          refresh=False, retry_on_conflict=3)
            n += 1
        except Exception as e:
            print(f"[pakete] {doc_id}: {str(e)[:80]}", flush=True)

    # was im neuen Satz nicht mehr vorkommt, ist erledigt.

    geschrieben = set()
    for b in befunde:
        # GEMESSEN - hier fehlte die Quelle in der Kennung, die

        # Dokumente heissen aber `asset|quelle|cve`. Damit galt JEDER
        # Befund als "nicht mehr im Satz" und wurde sofort als behoben
        # markiert: 21 geschrieben, 20 davon im selben Lauf geschlossen.
        _q2 = str(b.get("quelle") or quelle or "?")[:20]
        geschrieben.add(f"{asset_id}|{_q2}|{b['cve']}".replace("/", "_"))
    # "nicht mehr im Satz" heisst BEHOBEN, nicht GEPATCHT.

    # `gepatcht` gehoert der Paketquelle; hier ist die Aussage

    # "der Fund wurde in diesem Lauf nicht mehr gefunden".
    weg = [i for i in alte_ids if i not in geschrieben]
    if weg:
        try:
            _erg = client.update_by_query(index=BEFUNDE, body={
                "query": {"ids": {"values": weg}},
                "script": {"source":
                           "ctx._source.status = 'behoben'; "
                           "ctx._source.behoben_am = params.w; "
                           "ctx._source.behoben_durch = params.k; "
                           # WARUM geschlossen. Ohne den Grund

                           # sieht niemand, ob ein Paket oder ein Scan
                           # den Fund weggenommen hat.
                           "ctx._source.behoben_grund = 'paket'",
                           "params": {"w": stand, "k": scan_id or stand}}},
                refresh=False, conflicts="proceed")
            print(f"[pakete] {len(weg)} Fund(e) als behoben markiert "
                  f"({asset_id}, {quelle})", flush=True)
            # -7b: GEMESSEN - der Zaehler stand zuerst im

            # except-Zweig, also nur bei Fehler. Er gehoert in den
            # Erfolgsfall: was OpenSearch WIRKLICH geaendert hat.
            _z_weg[0] += int(_erg.get("updated") or 0)
        except Exception as e:
            print(f"[pakete] Schliessen {asset_id}: {str(e)[:80]}", flush=True)

    # GEMESSEN - ein Windows-Lauf schreibt zwei Quellen: `patch` fuer

    # die KBs und `nvd` fuer die Registry-Software. Aufgeraeumt wurde nur die
    # Quelle des Zweigs. Folge: Firefox 161 blieb nach dem Update auf 162
    # offen, weil der alte Fund unter `nvd` lag und niemand ihn schloss.
    _andere = sorted({str(b.get("quelle") or "")[:20] for b in befunde
                      if str(b.get("quelle") or "")[:20]
                      and str(b.get("quelle") or "")[:20] != quelle})
    for _q in _andere:
        try:
            _alt = seiten.blaettern_hits(client, BEFUNDE, {
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                    {"term": {"quelle": _q}},
                ], "must_not": [{"term": {"status": "gepatcht"}}]}},
                "_source": False})
            _ids = [h["_id"] for h in _alt]
        except Exception:
            continue
        _geschr = set()
        for b in befunde:
            if str(b.get("quelle") or "")[:20] != _q:
                continue
            _geschr.add(f"{asset_id}|{_q}|{b['cve']}".replace("/", "_"))
        _weg = [i for i in _ids if i not in _geschr]
        if not _weg:
            continue
        try:
            _erg = client.update_by_query(index=BEFUNDE, body={
                "query": {"ids": {"values": _weg}},
                "script": {"source":
                           "ctx._source.status = 'behoben'; "
                           "ctx._source.behoben_am = params.w; "
                           "ctx._source.behoben_durch = params.k; "
                           "ctx._source.behoben_grund = 'paket'",
                           "params": {"w": stand, "k": scan_id or stand}}},
                refresh=False, conflicts="proceed")
            print(f"[pakete] {len(_weg)} Fund(e) als behoben markiert "
                  f"({asset_id}, {_q})", flush=True)
            _z_weg[0] += int(_erg.get("updated") or 0)
        except Exception as e:
            print(f"[pakete] Schliessen {asset_id}/{_q}: {str(e)[:80]}",
                  flush=True)

    return n


def _anreicherung_waechter(client, vorher=None):
    """ Pkt. 2: Merkt es, wenn die Anreicherung schrumpft.


    Nach jedem Paket-Lauf zaehlen, wie viele Funde `loesungen` tragen.
    Faellt die Zahl gegenueber dem Lauf davor, ist das ein Fehler - und
    gehoert ins Log, nicht in einen Bericht als Erfolg.

    `vorher` kommt aus dem Aufrufer (er kennt den Wert von vor dem Lauf).
    """
    try:
        jetzt = int(client.count(index=BEFUNDE, body={"query": {
            "exists": {"field": "loesungen"}}})["count"])
    except Exception as e:
        print(f"[pakete] Waechter: {str(e)[:80]}", flush=True)
        return None
    if vorher is not None and jetzt < vorher:
        print(f"[pakete] WARNUNG: Anreicherung geschrumpft - "
              f"{vorher} -> {jetzt} Dokumente mit `loesungen`. "
              f"Das ist ein Fehler im Schreibpfad, kein Messfehler.",
              flush=True)
    return jetzt


def _stufe(punkte):
    """Punkte -> Stufe. Dieselbe Grenze wie im Risiko-Konto."""
    if punkte >= 60:
        return "hoch"
    if punkte >= 30:
        return "erhoeht"
    if punkte > 0:
        return "niedrig"
    return "keine"


def _abschnitt(client, asset_id, befunde, stand, quelle, info=None):
    """Zusammenfassung ins Asset. Eigener Abschnitt, fremde bleiben."""
    # Block 1: cves und kev zaehlen VERSCHIEDENE CVEs, nicht Zeilen.
    # Nach gruppiere_je_cve ist das dasselbe - aber wer die Funktion
    # spaeter aendert, soll hier nicht zwei Zahlen bekommen, die
    # auseinanderlaufen.
    # B: nur echte CVEs. TEMP-... sind Debian-Platzhalter ohne

    # CVE-Nummer - sie zaehlen als Platzhalter, nicht als Schwachstelle
    # mit Kennung. Sonst steht in der Anzeige eine Zahl, die niemand
    # nachschlagen kann.
    alle_cves = {b.get("cve") for b in befunde
                 if b.get("cve") and b.get("ist_cve")}
    verschiedene_cves = len(alle_cves)
    mit = sum(1 for b in befunde if b.get("punkte", 0) > 0)
    kev = len({b.get("cve") for b in befunde if b.get("kev")})
    cves = verschiedene_cves
    # Auflage 4: TEMP-... sind Platzhalter ohne CVE. Eigene Zahl, damit
    # niemand sie fuer eine Luecke mit CVE haelt.
    temps = sum(1 for b in befunde if not b.get("ist_cve"))
    info = info or {}
    try:
        client.update(index=ASSETS, id=asset_id, body={
            "script": {
                "source": """
                    // : ein Abschnitt "schwachstellen" fuer alle

                    // Quellen. "paketluecken" bleibt als alter Name
                    // stehen, wird aber nicht mehr gefuellt.
                    if (ctx._source.schwachstellen == null) { ctx._source.schwachstellen = [:]; }
                    ctx._source.schwachstellen.gesamt = params.p;
                    ctx._source.schwachstellen.kev = params.k;
                    ctx._source.schwachstellen.cves = params.c;
                    ctx._source.schwachstellen.punkte = params.pm;
                    ctx._source.schwachstellen.hoechste_stufe = params.hs;
                    ctx._source.schwachstellen.quellen = params.qs;
                    ctx._source.schwachstellen.gesamt_mit_gewicht = params.m;
                    ctx._source.schwachstellen.platzhalter = params.ph;
                    ctx._source.schwachstellen.notbremse = params.v;
                    ctx._source.schwachstellen.geprueft = params.g;
                    ctx._source.schwachstellen.unbekannt = params.u;
                    ctx._source.schwachstellen.abdeckung = params.abd;
                    ctx._source.schwachstellen.stand = params.t;
                    if (ctx._source.quellen == null) { ctx._source.quellen = [:]; }
                    ctx._source.quellen.pakete = params.t;
                """,
                "lang": "painless",
                "params": {"p": len(befunde), "m": mit, "k": kev,
                           "c": cves, "ph": temps,
                           "v": bool(info.get("notbremse")),
                           "g": info.get("geprueft", 0),
                           "u": info.get("unbekannt", 0),
                           "abd": info.get("abdeckung", ""),
                           "t": stand,
                           "pm": max((b.get("punkte", 0) for b in befunde),
                                     default=0),
                           "hs": _stufe(max((b.get("punkte", 0)
                                             for b in befunde), default=0)),
                           "qs": {quelle: len(befunde)}},
            },
        }, refresh=False)
    except Exception as e:
        print(f"[pakete] Abschnitt {asset_id}: {str(e)[:90]}", flush=True)


def lauf(einmal=True):
    client = _client()
    _index_anlegen(client)
    # Vor dem Lauf den Stand der Anreicherung merken. Am Ende wird

    # verglichen - faellt die Zahl, ist der Schreibpfad kaputt.
    try:
        _vorher_loesungen = int(client.count(index=BEFUNDE, body={"query": {
            "exists": {"field": "loesungen"}}})["count"])
    except Exception:
        _vorher_loesungen = None
    stand = _jetzt()
    # Kennung dieses Laufs. Im Log und am Fund dieselbe Form wie

    # beim Scanner (`scan-…`), damit man beides nebeneinander lesen kann.
    import uuid as _uuid
    lauf_id = "pack-" + _uuid.uuid4().hex[:8]
    _z_weg[0] = 0
    print(f"[pakete] Lauf {lauf_id}", flush=True)
    t0 = time.time()

    inventare = _inventare(client)
    print(f"[pakete] {len(inventare)} Hosts im Inventar", flush=True)

    tracker, tracker_herkunft = None, None
    msrc_daten, msrc_herkunft = None, None

    gesamt = 0
    info = {}
    # Rechner ohne Paketquelle - am Ende im Bericht genannt.

    ohne_quelle = []

    for inv in inventare:
        host = inv.get("hostname")
        asset_id = inv.get("asset_id")
        os_text = inv.get("os") or ""
        pakete = inv.get("pakete") or []

        # -4: GEMESSEN - `info = {}` stand AUSSERHALB der Schleife.

        # Der macOS-Zweig setzt es nicht neu und nahm damit die Werte
        # des vorherigen Hosts mit in den Bericht.
        info = {}

        # CPU-Mitigations sind ein eigener Fund (Art haertung) und

        # haengen nicht am Paketabgleich. Sie kommen aus dem Inventar
        # (`mitigations`, geschrieben vom Agent oder aus der SSH-Quelle).
        haertung_funde = []
        try:
            import haertung as _ht
            _mroh = inv.get("mitigations")
            if _mroh:
                haertung_funde = _ht.als_funde(_mroh, asset_id)
        except Exception as _e:
            print(f"[pakete] {host}: Haertung: {str(_e)[:60]}", flush=True)

        if not asset_id or not pakete:
            if haertung_funde:
                print(f"[pakete] {host}: {len(haertung_funde)} "
                      f"Haertungsfund(e) ohne Paketliste", flush=True)
            else:
                print(f"[pakete] {host}: kein Asset oder keine Pakete - "
                      f"uebersprungen", flush=True)
            continue

        befunde = []
        quelle = ""

        # macOS ueber den Apple-Release-Feed (SOFA).

        #
        # Warum nicht NVD: `cpe:2.3:o:apple:macos:15.8.3` liefert 268 CVEs,
        # darunter CVE-2021-21300 (Git, 2021). `excel_for_mac` liefert 25
        # CVEs ohne jede Versionsgrenze - die "passen" auch auf einen Build
        # von 2026. NVD taugt fuer Windows-KBs, fuer macOS nicht.
        #
        # SOFA fuehrt je Release die tatsaechlich geschlossenen CVEs,
        # inklusive "aktiv ausgenutzt". Damit ist die Aussage moeglich:
        # installiert 15.8.2, offen seit 15.8.3: 8 CVEs, 1 aktiv ausgenutzt.
        if _ist_macos(os_text):
            os_ergebnis = macos.pruefe_os(os_text)
            befunde = macos.als_befunde(os_ergebnis, asset_id, os_text)
            quelle = "sofa"

            # Office fuer Mac. Die Release Notes nennen je Update

            # Version, Build und die geschlossenen CVEs. NVD taugt hier
            # nicht (25 CVEs ohne Versionsgrenze, alle von 2015).
            rel = office_mac.lade_releases()[0]
            gesehen = set()
            for p in pakete:
                name = str(p.get("name") or "")
                if str(p.get("hersteller") or "").lower() != "microsoft":
                    continue
                ver = str(p.get("version") or "")
                if not ver.startswith("16.") or name in gesehen:
                    continue
                gesehen.add(name)
                e = office_mac.pruefe_app(ver, rel)
                befunde += office_mac.als_befunde(e, asset_id, name, ver)

            # Drittanbieter-Apps gegen NVD, mit fester CPE-Zuordnung.

            # Nur Apps mit belastbarer Endgrenze; alles andere wird nicht
            # geraten. Deckel bei 300 Befunden je App, damit ein alter
            # Browser die Datenbank nicht flutet.
            for p in pakete:
                if str(p.get("quelle")) not in ("app", "app_ohne_id"):
                    continue
                cpe = app_cpe.cpe_fuer(p.get("bundle_id"))
                if not cpe:
                    continue
                ver = str(p.get("version") or "")
                if not ver or not ver[0].isdigit():
                    continue
                try:
                    ergebnis = app_cpe.pruefe_app(cpe, ver)
                except Exception as ex:
                    print(f"[pakete] {host}: {p.get('name')} - NVD-Fehler "
                          f"{str(ex)[:60]}", flush=True)
                    continue
                teil = app_cpe.als_befunde(ergebnis, asset_id,
                                           str(p.get("name") or ""))
                if len(teil) > 300:
                    print(f"[pakete] {host}: {p.get('name')} {ver} - "
                          f"{len(teil)} CVEs, gekappt auf 300", flush=True)
                    teil = teil[:300]
                befunde += teil

            if befunde:
                print(f"[pakete] {host}: macOS {os_ergebnis.get('version')} - "
                      f"{len(befunde)} Befund(e), neueste "
                      f"{os_ergebnis.get('neueste')}", flush=True)
            else:
                print(f"[pakete] {host}: macOS {os_ergebnis.get('version')} "
                      f"und Office aktuell (neueste "
                      f"{os_ergebnis.get('neueste')}) - keine offenen CVEs",
                      flush=True)
                ohne_quelle.append({"asset_id": asset_id, "host": host,
                                    "os": os_text})
                # -5: GEMESSEN - hier stand ein `continue` OHNE

                # _schreibe(). Die alten macOS-, Office- und App-Befunde
                # blieben damit fuer immer offen, obwohl der Rechner
                # aktuell ist.
                # Jetzt: mit leerer Liste schreiben - das markiert die
                # alten als gepatcht.

        elif _ist_windows(os_text):
            # Windows: Get-HotFix-Liste steckt in den "Paketen" als
            # KB-Nummern (quelle windows-update).
            kbs = [p["name"] for p in pakete
                   if str(p.get("quelle")) == "windows-update"]
            befunde = []
            if kbs:
                if msrc_daten is None:
                    msrc_daten, msrc_herkunft = msrc.lade_msrc()
                    print(f"[pakete] MSRC: {msrc_herkunft}", flush=True)
                ergebnis = msrc.pruefe_rechner(
                    kbs, os_text, daten=msrc_daten,
                    installierte_monate=msrc.monate_aus_paketen(pakete))
                befunde = msrc.als_befunde(ergebnis, asset_id, os_text)
                quelle = "patch"
                info = {"geprueft": len(kbs),
                        "unbekannt": 0,
                        "roh": len(befunde),
                        "ueber_quelle": 0}
                print(f"[pakete] {host}: {len(kbs)} KBs, "
                      f"{len(ergebnis['fehlende_monate'])} fehlende Monate",
                      flush=True)
            else:
                # GEMESSEN - hier stand ein `continue`. Damit war

                # ein Windows-Rechner ohne KB-Liste komplett ungeprueft,
                # obwohl seine Registry 150 Programme mit Fassungen nennt.
                # Jetzt laeuft der Software-Abgleich trotzdem.
                print(f"[pakete] {host}: keine KB-Liste - Software aus der "
                      f"Registry wird trotzdem geprueft", flush=True)
                # GEMESSEN - hier stand "software", die Befunde

                # tragen aber "nvd" (aus als_befunde). Damit suchte das
                # Aufraeumen nach der falschen Quelle und alte, nicht mehr
                # zutreffende Funde blieben fuer immer offen.
                quelle = "nvd"
                info = {"geprueft": 0, "unbekannt": 0, "roh": 0,
                        "ueber_quelle": 0}

            software = _windows_software(pakete, asset_id)
            if software:
                print(f"[pakete] {host}: {len(software)} Software-Befund(e) "
                      f"ueber CPE/NVD", flush=True)
                befunde = befunde + software
            info["geprueft"] = int(info.get("geprueft") or 0) + _WIN_GEPRUEFT
        else:
            # Linux: Debian-Tracker
            if not pl.release_name(os_text):
                print(f"[pakete] {host}: System '{os_text}' nicht zuordenbar "
                      f"- kein Abgleich", flush=True)
                continue
            if tracker is None:
                tracker, tracker_herkunft = pl.lade_tracker()
                print(f"[pakete] Tracker: {tracker_herkunft}", flush=True)
            roh, stats = pl.abgleich(pakete, os_text, tracker=tracker)
            befunde = roh
            # Haertungsfunde gehoeren zum selben Host - sie laufen

            # mit, aber mit eigener Quelle (`haertung`).
            befunde = befunde + haertung_funde
            quelle = "paket"
            info = {"geprueft": stats["geprueft"],
                    "unbekannt": stats["nicht_im_tracker"],
                    "roh": len(roh),
                    "ueber_quelle": stats.get("ueber_quelle", 0)}
            print(f"[pakete] {host}: {stats['geprueft']} geprueft, "
                  f"{stats['nicht_im_tracker']} unbekannt, "
                  f"{stats.get('ueber_quelle', 0)} ueber Quellpaket, "
                  f"{len(roh)} Rohbefunde", flush=True)

        if not befunde:
            print(f"[pakete] {host}: keine Befunde", flush=True)
            _abschnitt(client, asset_id, [], stand, quelle, info)
            continue

        befunde = gw.anreichern(befunde)
        # Block 1: erst gruppieren, dann sortieren. Die Gruppierung
        # verkleinert die Liste (ein CVE je Zeile), nicht die Anzeige.
        roh_vorher = len(befunde)
        befunde = gruppiere_je_cve(befunde)
        befunde.sort(key=lambda b: (-b.get("punkte", 0), b.get("cve", "")))
        roh_n = len(befunde)

        # Notbremse 5000, nicht Deckel 50. Sie greift nur, wenn ein Asset
        # wirklich aus dem Ruder laeuft - und dann steht es im Log.
        notbremse = False
        if NOTBREMSE and len(befunde) > NOTBREMSE:
            befunde = befunde[:NOTBREMSE]
            notbremse = True
            print(f"[pakete] {host}: NOTBREMSE - {roh_n} Befunde, "
                  f"{NOTBREMSE} geschrieben", flush=True)
        print(f"[pakete] {host}: {roh_vorher} Rohbefunde -> {roh_n} "
              f"je CVE", flush=True)
        # Auflage 2: was der Deckel wegwirft, muss dastehen. Sonst liest
        # sich "50 geschrieben" wie "50 Luecken".
        info["notbremse"] = notbremse
        info["roh"] = roh_n
        if info.get("geprueft"):
            ges = info["geprueft"] + info.get("unbekannt", 0)
            info["abdeckung"] = f"{info['geprueft']} von {ges}"

        n = _schreibe(client, asset_id, host, befunde, stand, quelle,
                      scan_id=lauf_id)
        _abschnitt(client, asset_id, befunde, stand, quelle, info)
        gesamt += n
        # B: kein Deckel mehr (Notbremse 5000), deshalb kein

        # "verworfen". Die Zeile nennt, was geschrieben wurde.
        print(f"[pakete] {host}: {n} geschrieben (von {roh_n}), "
              f"Abdeckung {info.get('abdeckung', '?')}", flush=True)

    try:
        client.indices.refresh(index=BEFUNDE)
        client.indices.refresh(index=ASSETS)
    except Exception:
        pass

    dauer = time.time() - t0

    # Der Waechter. Faellt die Zahl der angereicherten Dokumente,

    # ist der Schreibpfad kaputt - das gehoert ins Log, nicht in einen
    # Bericht als Erfolg.
    _nachher = _anreicherung_waechter(client, _vorher_loesungen)
    if _vorher_loesungen is not None and _nachher is not None:
        print(f"[pakete] Anreicherung: {_vorher_loesungen} -> "
              f"{_nachher} Dokumente mit Loesungen", flush=True)

    print(f"[pakete] fertig: {gesamt} Befunde, {dauer:.1f}s", flush=True)
    # der Lauf nennt, was er geschlossen hat. Ohne diese Zahl ist

    # "dieser Lauf hat 12 behoben" nicht belegbar.
    print(f"[pakete] {lauf_id}: {gesamt} geschrieben, "
          f"{_z_weg[0]} als behoben markiert", flush=True)
    return {"befunde": gesamt, "hosts": len(inventare),
            "dauer_s": round(dauer, 1),
            "lauf_id": lauf_id,
            "behoben": _z_weg[0],
            "loesungen_vorher": _vorher_loesungen,
            "loesungen_nachher": _nachher}


def daemon():
    while True:
        _t0 = time.time()
        try:
            ergebnis = lauf()
            zeitplan.merke("pakete", True, time.time() - _t0,
                           f"{ergebnis.get('befunde', 0)} Befunde")
        except Exception as e:
            print(f"[pakete] Runde: {str(e)[:140]}", flush=True)
            zeitplan.merke("pakete", False, time.time() - _t0, str(e))
        time.sleep(TAKT)


if __name__ == "__main__":
    if "--daemon" in sys.argv:
        daemon()
    else:
        lauf()
