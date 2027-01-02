# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: Paketabgleich als Dienst.


    python3 -m pakete.job            ein Lauf
    python3 -m pakete.job --daemon   alle 24 h

Was der Lauf tut:
    1. Inventar aus ndr-inventory lesen (je Host ein Dokument)
    2. Linux  -> Debian-Tracker (Debian), OSV (Ubuntu, Alpine)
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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from kern import geraete as kern_geraete
except Exception:
    kern_geraete = None

import paketluecken as pl
import gewichte as gw
import msrc
import seiten
import macos
import office_mac
import app_cpe
import linux_osv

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


def _nvd_unvollstaendig(ergebnis):
    """War die NVD-Abfrage nicht belastbar? Dann darf nichts geschlossen
    werden: ein leeres Ergebnis heisst nicht 'keine Luecken'."""
    h = str((ergebnis or {}).get("herkunft") or "").lower()
    return "nicht erreichbar" in h or "unvollstaendig" in h


def _windows_software(pakete, asset_id, unvollstaendig=None):
    global _WIN_GEPRUEFT
    _WIN_GEPRUEFT = 0
    aus = []
    for p in pakete:
        if str(p.get("quelle")) != "registry":
            continue
        if _WIN_GEPRUEFT >= _WIN_GRENZE:
            if unvollstaendig is not None:
                unvollstaendig.add("nvd")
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
            if unvollstaendig is not None:
                unvollstaendig.add("nvd")
            continue
        if _nvd_unvollstaendig(erg):
            if unvollstaendig is not None:
                unvollstaendig.add("nvd")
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


def _merker_pfad():
    return os.getenv("NGHLS_PAKETE_MERKER", "/app/data/pakete-lauf.json")


def _merker_laden():
    try:
        with open(_merker_pfad(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _merker_speichern(d):
    try:
        pfad = _merker_pfad()
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        tmp = pfad + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, separators=(",", ":"))
        os.replace(tmp, pfad)
    except Exception as e:
        print(f"[pakete] Lauf-Merker: {str(e)[:80]}", flush=True)


def _markiere_unvollstaendig(client, asset_id, an=True):
    if not asset_id:
        return
    try:
        client.update(index=ASSETS, id=str(asset_id), body={
            "script": {
                "source": ("if (ctx._source.schwachstellen == null) {"
                           "ctx._source.schwachstellen = [:]; } "
                           "ctx._source.schwachstellen.unvollstaendig = params.u;"),
                "lang": "painless",
                "params": {"u": ["paket"] if an else []}}}, refresh=False)
    except Exception as e:
        print(f"[pakete] unvollstaendig {asset_id}: {str(e)[:80]}", flush=True)


def _speicher_mb():
    try:
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    except Exception:
        return 0.0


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


def _assets_fuer_alias(client):
    """Assets fuer die Auflösung alter IP-IDs auf das heutige Gerät."""
    if kern_geraete is None:
        return {}
    try:
        # Direkte Probe: blaettern_hits verschluckt Lesefehler und liefert [].
        client.search(index=ASSETS, body={"size": 1, "_source": ["asset_key"]})
        hits = seiten.blaettern_hits(client, ASSETS, {
            "_source": ["asset_key", "asset_id", "ip", "ip_alt", "mac",
                        "macs", "macs_kw", "uuid", "uuid_liste", "uuid_kw",
                        "asset_id_alt", "hostname", "role", "schwachstellen",
                        "quellen"]})
    except Exception as e:
        print(f"[pakete] Assets nicht lesbar: {str(e)[:100]} - Lauf ausgelassen",
              flush=True)
        return None
    out = {}
    for h in hits or []:
        src = h.get("_source") or {}
        key = (src.get("asset_key") or h.get("_id")
               or src.get("asset_id") or src.get("ip"))
        if key:
            out[str(key)] = src
    return out


def _inventare(client):
    """Neuestes Inventar je Gerät, höchstens 7 Tage alt.

    Alte Inventardokumente standen unter der früheren IP-ID. Sie werden
    über `kern/geraete.py` auf die heutige MAC-/Asset-ID aufgelöst, bevor
    dedupliziert wird. So bleibt pro Gerät nur der neueste Stand.
    """
    try:
        _hits = seiten.blaettern_hits(client, INVENTAR, {
            "sort": [{"ts": "desc"}],
            "_source": ["hostname", "asset_id", "os", "pakete",
                        "paket_count", "tag", "mitigations", "ts",
                        "kernel", "container", "container_typ", "lxc"],
        }, sort=[{"ts": "desc"}, {"_id": "asc"}])
    except Exception as e:
        print(f"[pakete] Inventar: {str(e)[:100]}", flush=True)
        return []
    assets = _assets_fuer_alias(client)
    if assets is None:
        return []
    alias = kern_geraete.asset_alias(assets) if kern_geraete else {}
    grenze = datetime.now(timezone.utc).timestamp() - 7 * 86400
    out = {}
    for h in _hits:
        s = h.get("_source") or {}
        schluessel = s.get("asset_id") or s.get("hostname")
        if not schluessel:
            continue
        kanon = (kern_geraete.kanonisch(str(schluessel), alias)
                 if kern_geraete else str(schluessel))
        ts = s.get("ts") or s.get("erfasst_am")
        if ts:
            try:
                _d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                if _d.tzinfo is None:
                    _d = _d.replace(tzinfo=timezone.utc)
                if _d.timestamp() < grenze:
                    continue
            except Exception:
                pass
        if kanon not in out:
            s = dict(s)
            s["asset_id"] = kanon
            s["_inventar_id"] = str(schluessel)
            out[kanon] = s
    return list(out.values())


def _funde_zusammenfuehren(client, alias=None, trocken=True,
                           snapshot_pfad=None):
    """Alte Befunde unter IP-IDs auf die heutige Asset-ID umziehen.

    Das älteste `erkannt_am` gewinnt; doppelte Alt-Dokumente werden als
    `behoben` geschlossen. `trocken=True` liefert nur die Liste.
    """
    if kern_geraete is None:
        return []
    if alias is None:
        alias = kern_geraete.asset_alias(_assets_fuer_alias(client))
    try:
        _hits = seiten.blaettern_hits(client, BEFUNDE, {"_source": True})
    except Exception as e:
        print(f"[pakete] Funde lesen: {str(e)[:100]}", flush=True)
        return []
    docs = {}
    for h in _hits or []:
        src = h.get("_source") or {}
        if h.get("_id"):
            docs[h["_id"]] = src
    plan = []
    for alt_id, doc in list(docs.items()):
        if str(doc.get("behoben_grund") or "").lower() == "zusammengefuehrt":
            continue
        a_alt = str(doc.get("asset_id") or "")
        kanon = kern_geraete.kanonisch(a_alt, alias)
        if not kanon or kanon == a_alt:
            continue
        rest = alt_id.split("|", 1)[1] if "|" in alt_id else (
            f"{str(doc.get('quelle') or '?')[:20]}|{doc.get('cve') or ''}")
        neu_id = f"{kanon}|{rest}"
        plan.append({"alt_id": alt_id, "neu_id": neu_id,
                     "alt_asset": a_alt, "neu_asset": kanon,
                     "erkannt_am": doc.get("erkannt_am") or doc.get("stand"),
                     "cve": doc.get("cve")})
    if trocken or not plan:
        return plan
    if snapshot_pfad:
        try:
            with open(snapshot_pfad, "w", encoding="utf-8") as f:
                json.dump([{"_id": x["alt_id"], "doc": docs[x["alt_id"]]}
                           for x in plan], f, ensure_ascii=False)
        except Exception as e:
            print(f"[pakete] Snapshot: {str(e)[:80]} - Abbruch", flush=True)
            return []
    for x in plan:
        alt_id, neu_id = x["alt_id"], x["neu_id"]
        if alt_id not in docs:
            continue
        alt = docs[alt_id]
        ziel = docs.get(neu_id)
        if ziel is None:
            neu_doc = dict(alt)
            neu_doc["asset_id"] = x["neu_asset"]
            neu_doc["id"] = neu_id
            docs[neu_id] = neu_doc
        else:
            alt_old = str(alt.get("erkannt_am") or "")
            ziel_old = str(ziel.get("erkannt_am") or "")
            if alt_old and (not ziel_old or alt_old < ziel_old):
                ziel["erkannt_am"] = alt.get("erkannt_am")
            ziel["asset_id"] = x["neu_asset"]
        try:
            client.update(index=BEFUNDE, id=neu_id, body={
                "doc": docs[neu_id], "doc_as_upsert": True}, refresh=False)
        except Exception as e:
            print(f"[pakete] zusammenfuehren {alt_id}: {str(e)[:80]}",
                  flush=True)
            continue
        try:
            client.update(index=BEFUNDE, id=alt_id, body={
                "doc": {"status": "behoben", "behoben_grund": "zusammengefuehrt",
                        "behoben_am": alt.get("stand")}}, refresh=False)
        except Exception:
            pass
        docs.pop(alt_id, None)
    return plan

def _ist_windows(os_text):
    return str(os_text or "").lower().find("windows") >= 0


def _ist_macos(os_text):
    """: macOS erkennen, bevor der Debian-Zweig es schluckt."""

    t = str(os_text or "").lower()
    return "macos" in t or "mac os" in t or "darwin" in t


SCAN_GRUND = "laut Paketliste nicht betroffen"


def _norm_produkt(wert):
    return re.sub(r"[^a-z0-9]+", "", str(wert or "").lower())


def _produkt_pakete(produkt, pakete):
    """Installierte Pakete, die zu einem Scan-Produkt gehoeren.

    Kein Teilwort-Raten (git darf nicht gitweb treffen): der Produktname
    muss am Paketnamen beginnen oder dessen Basis sein.
    """
    p = _norm_produkt(produkt)
    if not p:
        return []
    aus = []
    for pkg in (pakete or []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        n = _norm_produkt(name.split(":")[0])
        if not n:
            continue
        passt = (n == p or n.startswith(p + "-") or p.startswith(n + "-")
                 or (p == "openssh" and n.startswith("openssh"))
                 or (p in ("apachehttpd", "httpd", "apache2")
                     and (n.startswith("apache2") or n.startswith("httpd")))
                 or (p == "nginx" and n.startswith("nginx")))
        if passt:
            aus.append(pkg)
    return aus


def _tracker_cve_aussage(tracker, release, pkg, cve):
    """Aussage des Debian-Trackers zu genau diesem Paket und CVE.

    Rueckgabe: 'nicht betroffen', 'behoben' oder None (keine Aussage).
    """
    if not tracker or not release:
        return None
    kandidaten = []
    for feld in ("quelle_paket", "name"):
        w = str(pkg.get(feld) or "").strip().lower().split(":", 1)[0]
        if w and w not in kandidaten:
            kandidaten.append(w)
    version = str(pkg.get("version") or "").strip()
    for name in kandidaten:
        eintrag = tracker.get(name)
        if not eintrag:
            continue
        info = eintrag.get(cve)
        if not info:
            continue
        rel = (info.get("releases") or {}).get(release) or {}
        status = rel.get("status")
        if not status:
            continue
        art = pl._status_wert(status)
        if art == "not_affected":
            return "nicht betroffen"
        if art == "resolved":
            fix = str(rel.get("fixed_version") or "").strip()
            if not fix:
                return "behoben"
            if version:
                try:
                    if pl.version_vergleiche(version, fix) >= 0:
                        return "behoben"
                except Exception:
                    pass
    return None


def _dienst_im_container(scan_doc, inv):
    """Laeuft der erkannte Dienst in einem Container?"""
    produkt = _norm_produkt(scan_doc.get("produkt") or scan_doc.get("product"))
    port = str(scan_doc.get("port") or "").strip()
    conts = (inv or {}).get("container") or []
    if not isinstance(conts, list):
        return False
    for c in conts:
        if not isinstance(c, dict):
            continue
        if str(c.get("state") or "").lower() not in ("running", "laufend", ""):
            continue
        text = _norm_produkt(" ".join(str(c.get(k) or "") for k in (
            "name", "image", "dienst", "service", "produkt", "ports", "port")))
        if produkt and produkt in text:
            return True
        if port and port in str(c.get("ports") or c.get("port") or ""):
            return True
    return False


def _scan_hit_kennungen(asset_id, assets=None):
    """Alle Kennungen fuer die Suche nach Scan-Funden dieses Assets."""
    werte = [str(asset_id or "")]
    try:
        if kern_geraete is not None:
            _k, namen = kern_geraete.kennungen(str(asset_id or ""), assets or {})
            for x in namen:
                if x and str(x) not in werte:
                    werte.append(str(x))
    except Exception:
        pass
    for x in list(werte):
        t = str(x)
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", t):
            u = "unknown-" + t
            if u not in werte:
                werte.append(u)
    return [w for w in werte if w]


def scan_funde_abgleichen(client, asset_id, pakete, os_text, inv, befunde,
                          tracker, release, stand, lauf_id="",
                          assets=None, container_dienste=None, tun=True,
                          geprueft_q=None):
    """0.11.311: Paketliste entscheidet ueber Scan-Funde desselben Produkts.

    Sind Agent + vollstaendige Paketliste da und meldet Debian/Ubuntu fuer
    das installierte Paket "nicht betroffen" oder "behoben", wird der
    Scan-Fund geschlossen. Ohne Aussage oder bei einem Dienst im Container
    bleibt er offen und bekommt einen Hinweis.
    """
    if not client or not asset_id or not pakete:
        return {"geschlossen": 0, "offen": 0, "hinweise": 0}
    if inv and inv.get("gekuerzt"):
        return {"geschlossen": 0, "offen": 0, "hinweise": 0}
    kennungen = _scan_hit_kennungen(asset_id, assets)
    query = {"bool": {
        "filter": [
            {"bool": {"should": [
                {"terms": {"asset_id": kennungen}},
                {"terms": {"asset_id_alt.keyword": kennungen}}],
                "minimum_should_match": 1}},
            {"term": {"quelle": "scan"}},
            {"bool": {"must_not": [
                {"terms": {"status": ["gepatcht", "behoben", "resolved",
                                      "false_positive", "entfernt",
                                      "zurueckgezogen"]}}]}},
        ]}}
    try:
        r = client.search(index=BEFUNDE, body={
            "size": 1000, "query": query,
            "_source": ["cve", "produkt", "product", "version", "port",
                        "asset_id", "asset_id_alt", "status"]})
        hits = (r.get("hits") or {}).get("hits") or []
    except Exception as e:
        print(f"[pakete] Scan-Abgleich {asset_id}: {str(e)[:80]}", flush=True)
        return {"geschlossen": 0, "offen": 0, "hinweise": 0}
    ergebnis = {"geschlossen": 0, "offen": 0, "hinweise": 0}
    for h in hits:
        d = h.get("_source") or {}
        cve = str(d.get("cve") or "").strip().upper()
        produkt = d.get("produkt") or d.get("product") or ""
        if not cve or not produkt:
            continue
        kandidaten = _produkt_pakete(produkt, pakete)
        aenderung = {}
        if _dienst_im_container(d, inv):
            aenderung = {"paket_hinweis": "Dienst läuft im Container",
                         "scan_abgleich": "offen"}
            ergebnis["hinweise"] += 1
        else:
            aussage = None
            for pkg in kandidaten:
                aussage = _tracker_cve_aussage(tracker, release, pkg, cve)
                if aussage:
                    break
            if (not aussage and os_text
                    and "ubuntu" in str(os_text).lower()
                    and any(str(q).startswith("osv-")
                            for q in (geprueft_q or []))
                    and kandidaten
                    and not any(str(b.get("cve") or "").upper() == cve
                                and _produkt_pakete(produkt, [b])
                                for b in (befunde or []))):
                # Ubuntu/OSV: erfolgreiche Abfrage ohne Treffer fuer genau
                # dieses Paket und CVE = nicht betroffen bzw. behoben.
                aussage = "behoben"
            if aussage:
                aenderung = {
                    "status": "behoben",
                    "behoben_am": stand,
                    "behoben_durch": lauf_id or "paket",
                    "behoben_grund": SCAN_GRUND,
                    "scan_abgleich": "laut Paketliste nicht betroffen",
                    "paket_hinweis": SCAN_GRUND,
                }
                ergebnis["geschlossen"] += 1
            else:
                if not kandidaten:
                    hinweis = "keine Aussage möglich - kein passendes Paket installiert"
                else:
                    hinweis = "keine Aussage möglich - Paketliste ohne Bewertung"
                aenderung = {"paket_hinweis": hinweis,
                             "scan_abgleich": "offen"}
                ergebnis["hinweise"] += 1
        if tun and aenderung:
            try:
                client.update(index=BEFUNDE, id=h.get("_id"),
                              body={"doc": aenderung}, refresh=False)
            except Exception as e:
                print(f"[pakete] Scan-Abgleich Update {h.get('_id')}: "
                      f"{str(e)[:70]}", flush=True)
        ergebnis["offen"] += 1
    return ergebnis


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
              scan_id=None, unvollstaendig=None, geprueft=None):
    """Befunde schreiben. Vorher die alten dieses Assets weg - sonst
    häufen sich gepatchte Lücken.

    `unvollstaendig`: Quellen, deren Pruefung diesmal nicht belastbar war
    (z. B. NVD-Ausfall). Dort wird nichts geschlossen.
    `geprueft`: Quellen, die in diesem Lauf vollstaendig geprueft wurden
    (auch wenn sie keine Befunde geliefert haben). Fehlt der Wert, gilt
    die bisherige Ableitung aus `quelle` und den Befunden.
    """
    tag = stand[:10]
    _unv = {str(x)[:20] for x in (unvollstaendig or [])}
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
            ], "must_not": [{"terms": {"status": ["gepatcht", "behoben"]}}]}},
            "_source": False})
        alte_ids = [h["_id"] for h in _hits]
    except Exception as e:
        print(f"[pakete] Alte Befunde {asset_id}: {str(e)[:80]}", flush=True)

    # Alle bestehenden Dokumente auf einmal holen, statt je Fund einzeln
    # nach `erkannt_am`, `scan_id` und `status` zu fragen.
    ids = []
    for b in befunde:
        _q = str(b.get("quelle") or quelle or "?")[:20]
        ids.append(f"{asset_id}|{_q}|{b['cve']}".replace("/", "_"))
    alt = {}
    if ids:
        try:
            _r = client.mget(
                index=BEFUNDE,
                body={"ids": list(dict.fromkeys(ids))},
                _source=["erkannt_am", "scan_id", "status",
                         "wieder_offen_am"])
            for _d in (_r.get("docs") or []):
                if _d.get("found"):
                    alt[_d.get("_id")] = _d.get("_source") or {}
        except Exception as e:
            # Nicht raten: ohne die alten Werte wuerden erkannt_am und
            # scan_id ueberschrieben und alte Funde faelschlich geschlossen.
            print(f"[pakete] mget {asset_id}: {str(e)[:120]} - "
                  f"nichts geschrieben, nichts geschlossen", flush=True)
            return None

    aktionen = []
    for b, doc_id in zip(befunde, ids):
        _q = str(b.get("quelle") or quelle or "?")[:20]
        etikett = {"paket": "Paket", "patch": "Patch",
                   "scan": "Scan"}.get(quelle, quelle)
        _q_befund = str(b.get("quelle") or quelle)
        alt_s = alt.get(doc_id) or {}
        erkannt = (_ERKANNT_CACHE.get(doc_id) or alt_s.get("erkannt_am")
                   or stand)
        _ERKANNT_CACHE[doc_id] = erkannt
        scan_id_alt = (str(b.get("quelle") or quelle or "?")[:20]
                       and alt_s.get("scan_id"))
        wieder = (stand if alt_s.get("status") == "behoben"
                  else alt_s.get("wieder_offen_am"))
        doc = {**b, "asset_id": asset_id, "hostname": hostname,
               "stand": stand, "tag": tag,
               "quelle": _q_befund,
               "quellen": [_q_befund], "etiketten": [etikett],
               "erkannt_am": erkannt,
               "scan_id": scan_id_alt or scan_id or "",
               "zuletzt_gesehen_am": stand,
               "status": "offen", "gepatcht_am": None,
               "behoben_am": None, "behoben_durch": None,
               "wieder_offen_am": wieder}
        aktionen.append({"update": {
            "_index": BEFUNDE, "_id": doc_id,
            "retry_on_conflict": 3}})
        aktionen.append({"doc": doc, "doc_as_upsert": True})

    n = 0
    for i in range(0, len(aktionen), 1000):
        block = aktionen[i:i + 1000]
        try:
            antwort = client.bulk(body=block, refresh=False)
            for item in (antwort.get("items") or []):
                upd = item.get("update") or {}
                if upd.get("error"):
                    print(f"[pakete] {upd.get('_id')}: "
                          f"{str(upd.get('error'))[:80]}", flush=True)
                else:
                    n += 1
        except Exception as e:
            # Nur wenn der Sammelaufruf scheitert, bleibt der alte Weg.
            print(f"[pakete] _bulk: {str(e)[:80]} - einzeln", flush=True)
            for _a, _body in zip(block[0::2], block[1::2]):
                try:
                    client.update(
                        index=BEFUNDE, id=_a["update"]["_id"],
                        body={"doc": _body["doc"], "doc_as_upsert": True},
                        refresh=False, retry_on_conflict=3)
                    n += 1
                except Exception as ex:
                    print(f"[pakete] {_a['update']['_id']}: "
                          f"{str(ex)[:80]}", flush=True)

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
    # Bei unvollstaendiger Quelle (NVD-Ausfall) ist "nicht mehr im Satz"
    # kein Beweis fuer behoben - die alten Funde bleiben offen.
    if weg and str(quelle or "")[:20] not in _unv:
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
    #
    # Geschlossen wird nur, was in diesem Lauf als vollstaendig geprueft
    # gilt. Ein NVD-Ausfall darf keine Funde als behoben markieren; und
    # ein Host ohne Befunde muss seine alten (verifiziert behobenen)
    # Funde ebenfalls schliessen.
    if geprueft is None:
        _quellen = {str(b.get("quelle") or "")[:20] for b in befunde
                    if str(b.get("quelle") or "")[:20]}
        _quellen.add(str(quelle or "")[:20])
    else:
        _quellen = {str(x)[:20] for x in geprueft if str(x)[:20]}
        _quellen.add(str(quelle or "")[:20])
    _andere = sorted(_quellen - {str(quelle or "")[:20]} - _unv)
    for _q in _andere:
        try:
            _alt = seiten.blaettern_hits(client, BEFUNDE, {
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                    {"term": {"quelle": _q}},
                ], "must_not": [{"terms": {"status": ["gepatcht", "behoben"]}}]}},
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
                    ctx._source.schwachstellen.pakete = params.pak;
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
                    ctx._source.schwachstellen.unvollstaendig = params.unv;
                    if (ctx._source.quellen == null) { ctx._source.quellen = [:]; }
                    ctx._source.quellen.pakete = params.t;
                    if (ctx._source.schwachstellen.containsKey('plausibilitaet')) {
                        ctx._source.schwachstellen.remove('plausibilitaet');
                    }
                    if (ctx._source.schwachstellen.containsKey('plausibilitaet_freigabe')) {
                        ctx._source.schwachstellen.remove('plausibilitaet_freigabe');
                    }
                """,
                "lang": "painless",
                "params": {"p": len(befunde), "m": mit, "k": kev,
                           "c": cves, "ph": temps,
                           "pak": _paket_anzahl(befunde),
                           "v": bool(info.get("notbremse")),
                           "g": info.get("geprueft", 0),
                           "u": info.get("unbekannt", 0),
                           "abd": info.get("abdeckung", ""),
                           "t": stand,
                           "unv": list(info.get("unvollstaendig") or []),
                           "pm": max((b.get("punkte", 0) for b in befunde),
                                     default=0),
                           "hs": _stufe(max((b.get("punkte", 0)
                                             for b in befunde), default=0)),
                           "qs": {quelle: len(befunde)}},
            },
        }, refresh=False)
    except Exception as e:
        print(f"[pakete] Abschnitt {asset_id}: {str(e)[:90]}", flush=True)


_KERNEL_PAKET_PREFIXE = ("linux-image-", "linux-modules-", "linux-headers-",
                         "linux-tools-", "linux-kbuild-", "linux-cloud-tools-",
                         "linux-doc", "linux-libc-dev")
_KERNEL_VERBOTEN_PREFIXE = ("linux-headers-", "linux-tools-", "linux-libc-dev",
                            "linux-doc", "linux-kbuild-")


def _kernel_abi(name):
    import re as _re
    s = str(name or "").strip().lower().split(":", 1)[0]
    for pref in _KERNEL_PAKET_PREFIXE:
        if s.startswith(pref):
            s = s[len(pref):]
            break
    m = _re.match(r"^(\d+\.\d+(?:\.\d+)*(?:-\d+)?(?:\+[a-z0-9.]+)?)", s)
    return m.group(1) if m else ""


def _ist_lxc_inv(inv):
    if not isinstance(inv, dict):
        return False
    for k in ("lxc", "is_lxc", "container_lxc"):
        if inv.get(k):
            return True
    for k in ("container_typ", "virtualisierung", "virt", "typ", "art"):
        if str(inv.get(k) or "").strip().lower() == "lxc":
            return True
    c = inv.get("container")
    if isinstance(c, dict) and str(c.get("typ") or c.get("art") or "").lower() == "lxc":
        return True
    if isinstance(c, list) and any(isinstance(x, dict)
                                   and str(x.get("typ") or x.get("art") or "").lower() == "lxc"
                                   for x in c):
        return True
    return False


def _kernel_befunde_filtern(befunde, inv):
    """Nur laufender Kernel zaehlt; Header/Werkzeuge und alte Kernel raus."""
    if not isinstance(befunde, list):
        return befunde
    laufend = _kernel_abi((inv or {}).get("kernel") or
                          (inv or {}).get("running_kernel") or
                          (inv or {}).get("kernel_version") or "")
    if not laufend:
        return befunde
    lxc = _ist_lxc_inv(inv or {})
    raus = []
    for b in befunde:
        namen = []
        for feld in ("paket", "pakete"):
            w = (b or {}).get(feld)
            if isinstance(w, (list, tuple)):
                namen += [str(x) for x in w if x]
            elif w:
                namen += [x.strip() for x in str(w).split(",") if x.strip()]
        kern = [n for n in namen if str(n).strip().lower().split(":", 1)[0]
                .startswith(_KERNEL_PAKET_PREFIXE)]
        if not kern:
            continue
        if lxc:
            raus.append(b); continue
        if any(str(n).strip().lower().startswith(_KERNEL_VERBOTEN_PREFIXE)
               for n in kern):
            raus.append(b); continue
        if laufend and all(_kernel_abi(n) != laufend for n in kern):
            raus.append(b); continue
    if not raus:
        return befunde
    ids = {id(x) for x in raus}
    return [b for b in befunde if id(b) not in ids]


def _offene_funde(client, asset_id):
    """Offene Funde zaehlen. Lesefehler sind None, nicht 0."""
    try:
        r = client.count(index=BEFUNDE, body={"query": {"bool": {
            "filter": [{"term": {"asset_id": asset_id}}],
            "must_not": [{"terms": {"status": [
                "behoben", "resolved", "false_positive", "zurueckgezogen",
                "gepatcht", "entfernt"]}}]}}})
        return int(r.get("count") or 0)
    except Exception as e:
        print(f"[pakete] offene Funde {asset_id}: {str(e)[:90]}", flush=True)
        return None


def _asset_doc(client, asset_id):
    """Asset lesen; {} = kein Dokument, None = Lesefehler."""
    try:
        r = client.get(index=ASSETS, id=asset_id)
        return r.get("_source") or {}
    except Exception as e:
        code = getattr(e, "status_code", None)
        if code == 404 or type(e).__name__ == "NotFoundError":
            return {}
        print(f"[pakete] Asset {asset_id}: {str(e)[:90]}", flush=True)
        return None


def _paket_name(wert):
    w = str(wert or "").strip()
    w = re.sub(r"\s*\(\+\d+\)\s*$", "", w)
    w = w.split(":", 1)[0].strip().lower()
    return w


def _paket_anzahl(befunde):
    """Betroffene Pakete, nicht CVEs. Ein Paket mit 1342 CVEs zaehlt eins."""
    namen = set()
    for b in (befunde or []):
        if not isinstance(b, dict):
            continue
        pak = b.get("pakete")
        if isinstance(pak, (list, tuple, set)):
            for x in pak:
                n = _paket_name(x)
                if n:
                    namen.add(n)
        else:
            for x in str(b.get("paket") or "").split(","):
                n = _paket_name(x)
                if n:
                    namen.add(n)
    return len(namen)


def _offene_pakete(client, asset_id, ass):
    sch = (ass or {}).get("schwachstellen") or {}
    if isinstance(sch.get("pakete"), int):
        return int(sch["pakete"])
    try:
        r = client.search(index=BEFUNDE, body={
            "size": 0, "track_total_hits": False,
            "query": {"bool": {
                "filter": [{"term": {"asset_id": asset_id}}],
                "must_not": [{"terms": {"status": [
                    "behoben", "resolved", "false_positive",
                    "zurueckgezogen", "gepatcht", "entfernt"]}}]}},
            "aggs": {"p": {"terms": {"field": "paket", "size": 10000}}}})
        b = ((r.get("aggregations") or {}).get("p") or {}).get("buckets") or []
        return len(b)
    except Exception as e:
        print(f"[pakete] offene Pakete {asset_id}: {str(e)[:90]}", flush=True)
        return None


def _plausibilitaet_hinweis(client, asset_id, host, alt, neu):
    try:
        client.update(index=ASSETS, id=asset_id, body={"script": {
            "source": ("if (ctx._source.schwachstellen == null) { "
                       "ctx._source.schwachstellen = new HashMap(); } "
                       "ctx._source.schwachstellen.plausibilitaet = params.p;"),
            "params": {"p": {"alt": alt, "neu": neu, "host": host}}}},
            refresh=False)
    except Exception as e:
        print(f"[pakete] {host}: Plausibilitaet-Hinweis: {str(e)[:70]}",
              flush=True)


def _plausibilitaet_blockiert(client, asset_id, host, befunde):
    """Paketflut-Schutz: >10x und >50 zusaetzliche Pakete nicht schreiben.

    Rueckgabe: True = blockiert, False = schreiben, None = Lesefehler.
    """
    ass = _asset_doc(client, asset_id)
    if ass is None:
        return None
    sch = ass.get("schwachstellen") or {}
    # Rechner ohne fruehere Pruefung nie blockieren.
    if not str(sch.get("stand") or "").strip():
        return False
    pl = sch.get("plausibilitaet") or {}
    if pl.get("freigabe") is True or sch.get("plausibilitaet_freigabe") is True:
        return False
    alt = _offene_pakete(client, asset_id, ass)
    if alt is None:
        return None
    neu = _paket_anzahl(befunde)
    if neu > 10 * alt and (neu - alt) > 50:
        print(f"[pakete] {host}: Plausibilitaet - {neu} betroffene Pakete "
              f"statt {alt} (>10x und +50), nicht geschrieben; Freigabe "
              f"je Rechner in der Oberflaeche", flush=True)
        _plausibilitaet_hinweis(client, asset_id, host, alt, neu)
        return True
    return False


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
    t0 = time.time()
    print(f"[pakete] Lauf {lauf_id} Start "
          + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
          flush=True)

    inventare = _inventare(client)
    print(f"[pakete] {len(inventare)} Hosts im Inventar", flush=True)
    _assets = _assets_fuer_alias(client)
    if _assets is None:
        print("[pakete] Assets nicht lesbar - Zusammenfuehren ausgelassen",
              flush=True)
        _assets = {}
    _alias = (kern_geraete.asset_alias(_assets) if kern_geraete else {})
    _merker = _merker_laden()
    _unfertig = {str(x) for x in (_merker.get("unfertig") or []) if x}
    _merker = {"lauf_id": lauf_id, "start": stand,
               "unfertig": sorted(_unfertig), "aktuell": ""}
    _merker_speichern(_merker)
    for _aid in _unfertig:
        _markiere_unvollstaendig(client, _aid, True)

    def _osv_stand(x):
        a = _assets.get(str(x.get("asset_id") or "")) or {}
        sch = a.get("schwachstellen") or {}
        return str(sch.get("stand") or sch.get("letzter_scan") or "")

    # Nicht-OSV zuerst; OSV-Rechner nach aeltester Pruefung; zuletzt die,
    # die im vorigen Lauf begonnen und nicht beendet wurden.
    inventare.sort(key=lambda x: (
        1 if linux_osv.os_info(x.get("os") or "") else 0,
        1 if str(x.get("asset_id") or "") in _unfertig else 0,
        _osv_stand(x)))

    def _host_fertig(_aid):
        _aid = str(_aid or "")
        if not _aid:
            return
        _unfertig.discard(_aid)
        _merker["unfertig"] = sorted(_unfertig)
        _merker["aktuell"] = ""
        _merker_speichern(_merker)

    # Alte Funde unter IP-IDs auf die heutige Asset-ID zusammenführen.
    # Erst Trockenlauf-Liste, dann Snapshot und Ausführung.
    try:
        _plan = _funde_zusammenfuehren(client, alias=_alias, trocken=True)
        if _plan:
            print(f"[pakete] Trockenlauf zusammenfuehren: {len(_plan)} alte Funde "
                  f"unter IP-IDs (Anwendung nur mit NGHLS_FUNDE_ZUSAMMENFUEHREN=1 nach OK)", flush=True)
            for _x in _plan[:20]:
                print(f"[pakete]   {_x['alt_id']} -> {_x['neu_id']} "
                      f"({_x.get('erkannt_am')})", flush=True)
            if os.getenv("NGHLS_FUNDE_ZUSAMMENFUEHREN", "0") == "1":
                _snap = os.path.join("/app/data",
                                     f"funde-snapshot-{int(time.time())}.json")
                try:
                    os.makedirs("/app/data", exist_ok=True)
                except Exception:
                    _snap = f"/tmp/funde-snapshot-{int(time.time())}.json"
                _funde_zusammenfuehren(client, alias=_alias, trocken=False,
                                       snapshot_pfad=_snap)
                print(f"[pakete] Snapshot: {_snap}", flush=True)
    except Exception as _e:
        print(f"[pakete] zusammenfuehren: {str(_e)[:100]}", flush=True)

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
                      f"kein Abgleich", flush=True)
            print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
                  flush=True)
            continue

        _mid = str(asset_id)
        _unfertig.add(_mid)
        _merker["aktuell"] = _mid
        _merker["unfertig"] = sorted(_unfertig)
        _merker_speichern(_merker)
        _markiere_unvollstaendig(client, _mid, True)

        befunde = []
        quelle = ""
        # Welche Quellen waren in diesem Lauf belastbar? Nur fuer die
        # duerfen alte Funde geschlossen werden.
        unvollstaendig = set()
        geprueft_q = set()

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
            # Ohne SOFA-Feed (und ohne Cache), ohne verwertbare Version
            # oder ohne bekannte Familie ist nichts verifiziert geprueft:
            # alte Funde bleiben offen.
            _sofa_ok = not str(os_ergebnis.get("grund") or "").strip()
            if _sofa_ok:
                geprueft_q.add("sofa")
            else:
                unvollstaendig.add("sofa")
                print(f"[pakete] {host}: SOFA nicht verifiziert "
                      f"({os_ergebnis.get('grund') or 'keine Familie'}) "
                      f"- alte Befunde bleiben offen", flush=True)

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
            geprueft_q.add("office-mac")

            # Drittanbieter-Apps gegen NVD, mit fester CPE-Zuordnung.

            # Nur Apps mit belastbarer Endgrenze; alles andere wird nicht
            # geraten. Deckel bei 300 Befunden je App, damit ein alter
            # Browser die Datenbank nicht flutet.
            _nvd_fehler = False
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
                    _nvd_fehler = True
                    continue
                if _nvd_unvollstaendig(ergebnis):
                    # NVD-Ausfall oder unvollstaendige Antwort: alte
                    # Funde dieser Quelle duerfen nicht als behoben
                    # gelten.
                    _nvd_fehler = True
                teil = app_cpe.als_befunde(ergebnis, asset_id,
                                           str(p.get("name") or ""))
                if len(teil) > 300:
                    print(f"[pakete] {host}: {p.get('name')} {ver} - "
                          f"{len(teil)} CVEs, gekappt auf 300", flush=True)
                    teil = teil[:300]
                befunde += teil
            if _nvd_fehler:
                unvollstaendig.add("nvd")
            else:
                geprueft_q.add("nvd")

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
                geprueft_q.add("patch")
                # MSRC-Funde tragen `quelle: msrc`. Nur ein

                # VOLLSTAENDIG geladener MSRC-Lauf belegt, dass ein alter
                # Fund behoben ist; bei unvollstaendigen Daten bleibt er
                # offen wie bei NVD.
                if (msrc_daten
                        and "unvollstaendig" not in str(msrc_herkunft or "").lower()):
                    geprueft_q.add("msrc")
                else:
                    unvollstaendig.add("msrc")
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

            software = _windows_software(pakete, asset_id,
                                         unvollstaendig=unvollstaendig)
            if software:
                print(f"[pakete] {host}: {len(software)} Software-Befund(e) "
                      f"ueber CPE/NVD", flush=True)
                befunde = befunde + software
            if "nvd" not in unvollstaendig:
                geprueft_q.add("nvd")
            info["geprueft"] = int(info.get("geprueft") or 0) + _WIN_GEPRUEFT
        else:
            # Linux: Ubuntu/Alpine ueber OSV, Debian ueber den Tracker.
            _osv_info = linux_osv.os_info(os_text)
            if _osv_info:
                roh, osv_bericht = linux_osv.pruefe(
                    pakete, os_text, asset_id=asset_id, rechner=host,
                    kernel=inv.get("kernel") or "")
                quelle = osv_bericht.get("quelle") or \
                    f"osv-{_osv_info['familie']}"
                if (osv_bericht.get("fehler") or osv_bericht.get("limit")
                        or osv_bericht.get("grund")):
                    unvollstaendig.add(quelle)
                    print(f"[pakete] {host}: OSV {_osv_info['ecosystem']} "
                          f"unvollstaendig ({osv_bericht.get('fehler', 0)} "
                          f"Fehler) - alte Befunde bleiben offen",
                          flush=True)
                else:
                    geprueft_q.add(quelle)
                if inv.get("mitigations"):
                    geprueft_q.add("haertung")
                befunde = roh + haertung_funde
                info = {"geprueft": osv_bericht.get("geprueft", 0),
                        "unbekannt": osv_bericht.get("uebersprungen", 0),
                        "roh": len(roh),
                        "ueber_quelle": osv_bericht.get("doppelt", 0)}
                print(f"[pakete] {host}: OSV {_osv_info['ecosystem']} - "
                      f"{osv_bericht.get('geprueft', 0)} geprueft, "
                      f"{osv_bericht.get('doppelt', 0)} Doppel, "
                      f"{len(roh)} Rohbefunde", flush=True)
            else:
                # Debian: Security-Tracker
                if not pl.release_name(os_text):
                    print(f"[pakete] {host}: System '{os_text}' nicht "
                          f"unterstuetzt (Debian, Ubuntu, Alpine) - kein "
                          f"Paketabgleich", flush=True)
                    continue
                if tracker is None:
                    tracker, tracker_herkunft = pl.lade_tracker()
                    print(f"[pakete] Tracker: {tracker_herkunft}", flush=True)
                _tracker_ok = (bool(tracker)
                               and "nicht ladbar" not in str(tracker_herkunft or ""))
                roh, stats = pl.abgleich(pakete, os_text, tracker=tracker,
                                         kernel=inv.get("kernel") or "")
                befunde = roh
                # Haertungsfunde gehoeren zum selben Host - sie laufen

                # mit, aber mit eigener Quelle (`haertung`).
                befunde = befunde + haertung_funde
                quelle = "paket"
                if _tracker_ok:
                    geprueft_q.add("paket")
                else:
                    # Kein Tracker (und kein Cache): ein leeres Ergebnis ist
                    # kein Nachweis, dass alte Paketfunde behoben sind.
                    unvollstaendig.add("paket")
                    print(f"[pakete] {host}: Tracker nicht verfuegbar "
                          f"({tracker_herkunft}) - alte Befunde bleiben offen",
                          flush=True)
                if inv.get("mitigations"):
                    geprueft_q.add("haertung")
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
            # 0.11.311: auch ohne Paketbefund entscheidet die Paketliste
            # ueber Scan-Funde desselben Produkts (nicht betroffen/behoben).
            if (pakete and not _ist_windows(os_text) and not _ist_macos(os_text)
                    and not unvollstaendig):
                try:
                    _sa = scan_funde_abgleichen(
                        client, asset_id, pakete, os_text, inv, [],
                        tracker, pl.release_name(os_text) or "", stand, lauf_id,
                        assets=_assets, tun=True, geprueft_q=geprueft_q)
                    if _sa.get("geschlossen") or _sa.get("hinweise"):
                        print(f"[pakete] Scan-Abgleich {host}: "
                              f"{_sa.get('geschlossen', 0)} geschlossen, "
                              f"{_sa.get('hinweise', 0)} mit Hinweis", flush=True)
                except Exception as _e:
                    print(f"[pakete] Scan-Abgleich {host}: {str(_e)[:90]}",
                          flush=True)
            # -5: auch leer schreiben - nur so werden alte Funde

            # verifiziert behobener Quellen geschlossen. Quellen mit
            # NVD-Ausfall stehen in `unvollstaendig` und bleiben offen.
            _n = _schreibe(client, asset_id, host, [], stand, quelle,
                           scan_id=lauf_id, unvollstaendig=unvollstaendig,
                           geprueft=geprueft_q)
            if _n is not None:
                info["unvollstaendig"] = sorted(unvollstaendig)
                _abschnitt(client, asset_id, [], stand, quelle, info)
                _host_fertig(asset_id)
            print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
                  flush=True)
            continue

        if not str((inv or {}).get("kernel") or "").strip():
            unvollstaendig.add(str(quelle or "paket"))
            print(f"[pakete] {host}: laufender Kernel unbekannt - "
                  f"Kernel-Funde bleiben offen", flush=True)
        befunde = _kernel_befunde_filtern(befunde, inv)
        befunde = gw.anreichern(befunde)
        # OSV meldet auch Luecken ohne Fix. Die Flut bleibt draussen -
        # ausgenommen, was in KEV steht: dort ist die Ausnutzung belegt,
        # auch wenn die Distribution (noch) keinen Fix nennt.
        if str(quelle).startswith("osv-") \
                and os.environ.get("NGHLS_AUCH_OHNE_FIX", "") != "1":
            _vorher = len(befunde)
            befunde = [b for b in befunde
                       if b.get("fix") or b.get("kev")]
            if len(befunde) < _vorher:
                info["ohne_fix"] = _vorher - len(befunde)
                print(f"[pakete] {host}: {info['ohne_fix']} OSV-Fund(e) "
                      f"ohne Fix verworfen (nicht in KEV)", flush=True)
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

        _plaus = _plausibilitaet_blockiert(client, asset_id, host, befunde)
        if _plaus is None:
            unvollstaendig.add(str(quelle or "paket"))
            print(f"[pakete] {host}: Plausibilitaet unvollstaendig - "
                  f"Packungszahl nicht lesbar, nichts geschrieben",
                  flush=True)
            print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
                  flush=True)
            continue
        if _plaus:
            print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
                  flush=True)
            continue
        # 0.11.311: Agent + vollstaendige Paketliste entscheidet ueber
        # Scan-Funde desselben Produkts (Debian/Ubuntu).
        if (pakete and not _ist_windows(os_text) and not _ist_macos(os_text)
                and not unvollstaendig):
            try:
                _sa = scan_funde_abgleichen(
                    client, asset_id, pakete, os_text, inv, befunde,
                    tracker, pl.release_name(os_text) or "", stand, lauf_id,
                    assets=_assets, tun=True, geprueft_q=geprueft_q)
                if _sa.get("geschlossen") or _sa.get("hinweise"):
                    print(f"[pakete] Scan-Abgleich {host}: "
                          f"{_sa.get('geschlossen', 0)} geschlossen, "
                          f"{_sa.get('hinweise', 0)} mit Hinweis", flush=True)
            except Exception as _e:
                print(f"[pakete] Scan-Abgleich {host}: {str(_e)[:90]}",
                      flush=True)
        n = _schreibe(client, asset_id, host, befunde, stand, quelle,
                      scan_id=lauf_id, unvollstaendig=unvollstaendig,
                      geprueft=geprueft_q)
        if n is None:
            print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
                  flush=True)
            continue
        info["unvollstaendig"] = sorted(unvollstaendig)
        _abschnitt(client, asset_id, befunde, stand, quelle, info)
        _host_fertig(asset_id)
        print(f"[pakete] Speicherspitze {host}: {_speicher_mb():.1f} MB",
              flush=True)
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

    print(f"[pakete] Lauf {lauf_id} Ende "
          + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0 + dauer))
          + f" Dauer {dauer:.1f}s", flush=True)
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
