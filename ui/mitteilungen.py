# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Mitteilungen: Speicher, Quellen, Dedupe.


WAS EINE MITTEILUNG IST
    Ein Alarm sagt: jemand muss JETZT handeln.
    Eine Mitteilung sagt: etwas hat sich geaendert - hinsehen ja, sofort
    handeln nein.

    Darum: Link auf den Ort, an dem es weitergeht, und sie bleibt liegen,
    bis sie gelesen wurde.

DER DEDUPE-SCHLUESSEL
    Nicht der Text entscheidet, ob es dieselbe Mitteilung ist, sondern der
    Schluessel:

        neues_geraet:192.0.2.40
        agent_schweigt:192.0.2.33
        scan_ziel_unerreichbar:192.0.2.55
        cve_feed_alt

    Tritt er erneut auf: `anzahl + 1`, `ts` neu - aber **kein** zweites
    Dokument, und **nicht** wieder auf ungelesen. Das ist der Unterschied
    zwischen einer Mitteilung und einem Protokoll.

WARUM NICHT UEBER DEN TEXT
    Zwei Laeufe mit gleichem Inhalt erzeugen denselben Text. Aber "neues
    Geraet X" und "neues Geraet Y" haben denselben Bauplan und verschiedene
    Texte. Der Schluessel macht beides richtig, der Text keines.
"""
import hashlib
import os
import sys

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete
from datetime import datetime, timedelta, timezone

# /: /app haengt hinten. Das Repo (/src) muss gewinnen, sonst

# laufen Aenderungen in die Image-Kopie (gemessen: sources_page aus /app).
if "/app" not in sys.path:
    sys.path.append("/app")

import lebenszeichen  # noqa: E402

INDEX = "ndr-mitteilungen"

# Punkt 5: 30 Tage behalten, hoechstens 500 Dokumente.

BEHALTEN_TAGE = 30
MAX_DOKUMENTE = 500

# Punkt 3: ab so vielen neuen Geraeten eine Sammelmitteilung.

BUENDEL_AB = 3

client = None
TZ = None


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def _jetzt():
    return datetime.now(timezone.utc)


def _iso(dt=None):
    return (dt or _jetzt()).isoformat()


def ensure_index():
    """Der Index. Wird nur angelegt, nicht geaendert."""
    if client is None:
        return False
    try:
        if client.indices.exists(index=INDEX):
            return False
        client.indices.create(index=INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {
                "ts": {"type": "date"},
                "art": {"type": "keyword"},
                "titel": {"type": "keyword"},
                "text": {"type": "text"},
                "ref": {"type": "keyword"},
                "schwere": {"type": "keyword"},
                "quelle": {"type": "keyword"},
                "schluessel": {"type": "keyword"},
                "gelesen": {"type": "boolean"},
                "gelesen_am": {"type": "date"},
                "anzahl": {"type": "integer"},
            }}})
        return True
    except Exception as e:
        print(f"[mitteilung] Index: {str(e)[:100]}", flush=True)
        return False


def _id_von(schluessel):
    """Die Id aus dem Schluessel. Dieselbe Sache, dieselbe Id."""
    return hashlib.sha1(str(schluessel).encode("utf-8")).hexdigest()[:32]


def melde(schluessel, titel, text, art="hinweis", schwere="info",
          ref="", quelle="system"):
    """Eine Mitteilung schreiben oder eine vorhandene fortschreiben.

    Punkt 2: Tritt der Schluessel erneut auf, wird `anzahl + 1` und

    `ts` aktualisiert - kein neues Dokument, und **nicht** wieder auf
    ungelesen. Wer eine Mitteilung gelesen hat, hat sie gelesen; dass sie
    sich wiederholt, macht sie nicht neu.

    Rueckgabe: (dokument, "neu"|"ergaenzt"|"fehler")
    """
    if client is None or not schluessel:
        return None, "fehler"

    did = _id_von(schluessel)
    jetzt = _iso()

    # atomar hochzaehlen. Read-Modify-Write verliert bei zwei

    # gleichzeitigen Meldungen einen Zaehlerstand.
    try:
        r = client.update(index=INDEX, id=did, body={
            "script": {
                "source": ("ctx._source.anzahl = "
                           "(ctx._source.anzahl == null ? 0 "
                           ": ctx._source.anzahl) + 1; "
                           "ctx._source.ts = params.t; "
                           "if (params.ref != null && params.ref != '') "
                           "{ ctx._source.ref = params.ref; }"),
                "params": {"t": jetzt, "ref": str(ref or "").strip()[:300]}},
            "_source": True}, refresh=True)
        doc = (r.get("get") or {}).get("_source")
        if doc:
            return doc, "ergaenzt"
        return {"ts": jetzt}, "ergaenzt"
    except Exception as e:
        if "404" not in str(e) and "NotFound" not in type(e).__name__:
            print(f"[mitteilung] update {schluessel}: {str(e)[:80]}",
                  flush=True)
            return None, "fehler"
        # noch nicht vorhanden -> unten anlegen

    doc = {
        "ts": jetzt,
        "art": str(art)[:40],
        "titel": str(titel)[:120],
        "text": str(text)[:600],
        "ref": str(ref)[:300],
        "schwere": str(schwere)[:20],
        "quelle": str(quelle)[:40],
        "schluessel": str(schluessel)[:200],
        "gelesen": False,
        "gelesen_am": None,
        "anzahl": 1,
    }
    try:
        client.index(index=INDEX, id=did, body=doc, refresh=True)
        return doc, "neu"
    except Exception as e:
        print(f"[mitteilung] schreiben {schluessel}: {str(e)[:80]}", flush=True)
        return None, "fehler"


def _kennung(g):
    """Stabile Kennung fuer Schluessel und Link: MAC/Asset-ID vor IP."""
    return str(g.get("asset_key") or g.get("mac")
               or g.get("ip") or g.get("hostname") or "?").strip()


def _existiert(schluessel):
    """: steht diese Mitteilung schon?


    Ein Takt, der alle 15 Minuten laeuft, darf nicht zaehlen: `melde()`
    erhoeht `anzahl` bei jedem Aufruf. Fuer die Quellen im Takt heisst
    eine vorhandene Mitteilung: schon gemeldet, nichts zu tun.
    """
    if client is None:
        return False
    try:
        return bool(client.exists(index=INDEX, id=_id_von(schluessel)))
    except Exception:
        return False


def _norm_name(s):
    return " ".join(str(s or "").strip().lower().split())


def _lokal_mac(mac):
    """Lokal verwaltete MAC (Bit 2 im ersten Oktett) - z. B. Telefon."""
    m = str(mac or "").strip().lower().replace("-", ":")
    try:
        return bool(int(m.split(":")[0], 16) & 2)
    except (ValueError, IndexError):
        return False


def neue_geraete(geraete, lauf="discovery", nur_neu=False):
    """Jedes neue Geraet wird EINMAL gemeldet - je MAC/Asset-ID.

    Keine Sammelmeldung mehr: deren Schluessel hing an der Zusammensetzung
    der Liste und erzeugte bei jedem Lauf mit anderer Liste eine neue
    Glockenzeile.
    """
    liste = [g for g in (geraete or []) if g]
    if not liste:
        return []
    aus = []
    for g in liste:
        name = g.get("hostname") or g.get("ip") or "?"
        ip = str(g.get("ip") or "")
        kennung = _kennung(g)
        if g.get("bekannt_neue_mac"):
            schluessel = f"bekanntes_geraet_neue_mac:{kennung}"
            if nur_neu and _existiert(schluessel):
                continue
            alt = str(g.get("alte_mac") or "")
            text = (f"{name} ({ip}) ist ein bekanntes Gerät mit neuer MAC "
                    f"- die alte MAC {alt} ist nicht mehr online. "
                    f"Nicht automatisch zusammengelegt.")
            d, _ = melde(
                schluessel=schluessel,
                titel=f"Bekanntes Gerät mit neuer MAC: {name}",
                text=text,
                art="bekanntes_geraet_neue_mac", schwere="info",
                ref=f"/assets/{kennung}", quelle=lauf)
            if d:
                aus.append(d)
            continue
        schluessel = f"neues_geraet:{kennung}"
        if nur_neu and _existiert(schluessel):
            continue
        if ip:
            text = (f"{name} ({ip}) ist neu im Netz - zum ersten Mal "
                    f"gesehen.")
        else:
            text = (f"{name} ist dem NDR bekannt, hat aber keine "
                    f"IP-Adresse - das Geraet laesst sich keinem "
                    f"Netzplatz zuordnen.")
        d, _ = melde(
            schluessel=schluessel,
            titel=f"Neues Gerät: {name}",
            text=text,
            art="neues_geraet", schwere="info",
            ref=f"/assets/{kennung}", quelle=lauf)
        if d:
            aus.append(d)
    return aus

def neue_assets_melden(stunden=24, hoechstens=200):
    """: Assets mit frischem `first_seen` in die Glocke.


    Nimmt die letzten `stunden`, nicht nur die letzte Runde: beim ersten
    Lauf nach dem Einschalten waere sonst alles weg, was der Scheduler
    noch nicht gesehen hat. Der letzte gemeldete Stand liegt in
    `ndr-system`, damit ein 24-h-Fenster nicht bei jedem Lauf dieselben
    Geraete samt einem neuen erneut als Sammelmeldung ausspuckt.
    """
    if client is None:
        return []
    seit = ""
    try:
        zustand = client.get(index="ndr-system", id="mitteilungen_neue_assets")
        seit = str(((zustand or {}).get("_source") or {}).get("letzter") or "")
    except Exception:
        seit = ""
    if seit:
        erste = {"gt": seit}
    else:
        seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
        erste = {"gte": seit}
    try:
        r = client.search(index="ndr-assets", body={
            "size": hoechstens,
            "sort": [{"first_seen": "desc"}],
            "query": {"range": {"first_seen": erste}},
            "_source": ["ip", "hostname", "hostname_override",
                        "asset_key", "first_seen", "mac", "macs",
                        "mac_randomisiert", "praesenz", "sources",
                        "vmid", "proxmox_vmid"]})
    except Exception as e:
        print(f"[mitteilung] Assets nicht lesbar: {str(e)[:80]}", flush=True)
        return []
    geraete = []
    letzter = ""
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        key = s.get("asset_key") or h.get("_id")
        geraete.append({
            "ip": s.get("ip") or "",
            "hostname": (s.get("hostname_override") or s.get("hostname")
                         or s.get("ip") or key),
            "asset_key": key,
            "first_seen": s.get("first_seen") or "",
            "mac": s.get("mac") or "",
            "mac_randomisiert": s.get("mac_randomisiert"),
            "praesenz": s.get("praesenz") or {},
            "sources": s.get("sources") or [],
            "vmid": s.get("vmid") or s.get("proxmox_vmid"),
        })
        fs = str(s.get("first_seen") or "")
        if fs and fs > letzter:
            letzter = fs
    if not geraete:
        return []
    # Vor der Meldung: aeltere Belege pruefen (UniFi/Praesenz, Funde,
    # Inventar). Wer schon vor dem first_seen-Datum belegt ist, ist kein
    # neues Geraet.
    from datetime import datetime, timezone

    def _zf(w):
        try:
            d = datetime.fromisoformat(str(w).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d
        except Exception:
            return None

    def _beleg(g):
        """True = aelterer Beleg vorhanden, (False, True) = Lesefehler.

        Hat das Geraet eine MAC, zaehlen nur Belege zu dieser MAC/Asset-ID.
        Die IP zaehlt nur, wenn es keine MAC gibt. Ein fehlender Index
        (404) ist "kein Beleg", kein Lesefehler.
        """
        fs = _zf(g.get("first_seen"))
        if not fs:
            return False, False
        mac = str(g.get("mac") or "").strip().lower()
        key = str(g.get("asset_key") or "").strip().lower()
        if mac:
            ids = sorted({x for x in (mac, key) if x})
        else:
            ids = sorted({x for x in (key, str(g.get("ip") or "").strip().lower())
                          if x})
        if not ids:
            return False, False
        pz = g.get("praesenz") or {}
        if isinstance(pz, dict):
            d = _zf(pz.get("erste_verbindung"))
            if d and d < fs:
                return True, False

        def _404(e):
            if getattr(e, "status_code", None) == 404:
                return True
            if getattr(e, "status", None) == 404:
                return True
            text = str(e).lower()
            return ("404" in text or "index_not_found" in text
                    or "not found" in text)

        for idx in ("ndr-findings", "ndr-inventory"):
            try:
                r = client.search(index=idx, body={
                    "size": 1, "sort": [{"ts": "asc"}],
                    "query": {"bool": {"should": [
                        {"terms": {"asset_id": ids}},
                        {"terms": {"ip": ids}},
                        {"terms": {"asset_key": ids}},
                    ], "minimum_should_match": 1}},
                    "_source": ["ts", "erkannt_am"]})
                for h in (r.get("hits") or {}).get("hits") or []:
                    s = h.get("_source") or {}
                    d = _zf(s.get("ts") or s.get("erkannt_am"))
                    if d and d < fs:
                        return True, False
            except Exception as e:
                if _404(e):
                    continue
                print(f"[mitteilung] Belege {idx} nicht lesbar: {str(e)[:70]}"
                      f" - Meldung wird spaeter erneut geprueft", flush=True)
                return False, True
        return False, False

    bleibt = []
    beleg_fehler = False
    for g in geraete:
        beleg, fehler = _beleg(g)
        if fehler:
            beleg_fehler = True
            continue
        if beleg:
            print(f"[mitteilung] {g.get('hostname') or g.get('asset_key')}: "
                  f"aelterer Beleg vorhanden - nicht als neu gemeldet",
                  flush=True)
            continue
        bleibt.append(g)
    geraete = bleibt
    if not geraete:
        return []
    # Handys mit zufaelliger MAC: gleicher Name wie ein bekanntes Asset,
    # dessen alte MAC nicht mehr online ist -> "bekanntes Geraet mit
    # neuer MAC" statt "neues Geraet". Nicht zusammenlegen.
    if any(_lokal_mac(g.get("mac")) or g.get("mac_randomisiert")
           for g in geraete):
        try:
            alle_r = client.search(index="ndr-assets", body={
                "size": 2000,
                "_source": ["asset_key", "ip", "hostname",
                            "hostname_override", "mac", "macs",
                            "praesenz", "sources"]})
            alle = [h.get("_source") or {} for h in
                    (alle_r.get("hits") or {}).get("hits") or []]
        except Exception as e:
            print(f"[mitteilung] Bestand fuer MAC-Abgleich nicht lesbar: "
                  f"{str(e)[:80]}", flush=True)
            alle = []
        for g in geraete:
            mac = str(g.get("mac") or "").strip().lower()
            zufall = g.get("mac_randomisiert") or _lokal_mac(mac)
            quellen = {str(x).lower() for x in (g.get("sources") or [])}
            ist_vm = bool(g.get("vmid") or "proxmox" in quellen)
            if not zufall or ist_vm or not mac:
                continue
            name = _norm_name(g.get("hostname"))
            if not name:
                continue
            for alt in alle:
                alt_key = str(alt.get("asset_key") or
                              alt.get("ip") or "").strip()
                if alt_key == str(g.get("asset_key") or ""):
                    continue
                alt_name = _norm_name(alt.get("hostname_override") or
                                      alt.get("hostname"))
                if alt_name != name:
                    continue
                alt_mac = str(alt.get("mac") or "").strip().lower()
                if not alt_mac or alt_mac == mac:
                    continue
                pz = alt.get("praesenz") or {}
                if isinstance(pz, dict) and pz.get("online") is True:
                    continue
                g["bekannt_neue_mac"] = True
                g["alte_mac"] = alt_mac
                break
    aus = neue_geraete(geraete, lauf="assets", nur_neu=True)
    if letzter and not beleg_fehler:
        try:
            client.index(index="ndr-system", id="mitteilungen_neue_assets",
                         body={"letzter": letzter, "ts": _iso()},
                         refresh=True)
        except Exception:
            pass
    elif beleg_fehler:
        print("[mitteilung] Lesefehler bei Belegen - letzter Stand "
              "nicht weitergesetzt", flush=True)
    return aus



TAGESMELDUNG_STUNDE = int(os.getenv("TAGESMELDUNG_STUNDE", "8") or "8")


def _ist_404(e):
    if getattr(e, "status_code", None) == 404 or getattr(e, "status", None) == 404:
        return True
    text = str(e).lower()
    return "404" in text or "not found" in text or "index_not_found" in text


def _tagesmeldung_zustand():
    """(zustand, ok) aus ndr-system; ok=False ist ein Lesefehler."""
    try:
        r = client.get(index="ndr-system", id="tagesmeldung_letzter")
        return dict((r or {}).get("_source") or {}), True
    except Exception as e:
        if _ist_404(e):
            return {}, True
        print(f"[mitteilung] Tagesmeldung Zustand nicht lesbar: {str(e)[:90]}", flush=True)
        return None, False


def _tagesmeldung_zustand_schreiben(bis, tag):
    try:
        client.index(index="ndr-system", id="tagesmeldung_letzter", body={
            "bis": bis, "tag": tag, "ts": _iso(),
        }, refresh=True)
        return True
    except Exception as e:
        print(f"[mitteilung] Tagesmeldung Zustand nicht schreibbar: {str(e)[:90]}", flush=True)
        return False


def _agg_terms(c, index, body, feld):
    """Terms-Aggregation mit Rueckfall auf .keyword; Fehler nicht verschlucken."""
    for f in (feld, feld + ".keyword"):
        b = dict(body)
        b["aggs"] = {"werte": {"terms": {"field": f, "size": 10000}}}
        try:
            r = c.search(index=index, body=b)
            return [(str(x.get("key")), int(x.get("doc_count") or 0))
                    for x in (r.get("aggregations", {}).get("werte", {}).get("buckets") or [])]
        except Exception as e:
            if f == feld:
                letzter = e
                continue
            raise
    raise letzter


def _tagesmeldung_zaehlen(c, seit, bis):
    """(anzahl, regeln, ok). Alarm und zugehoeriger Befund = EIN Fund.

    Gezaehlt wird per Aggregation, nie ueber size 200. Ein Lesefehler ist
    kein "keine Funde" - der naechste Lauf versucht es erneut.
    """
    try:
        qa = {"bool": {"filter": [
            {"match": {"alarm_stufe": "tagesmeldung"}},
            {"range": {"@timestamp": {"gte": seit, "lte": bis}}},
        ], "must_not": [{"terms": {"status": ["closed", "false_positive"]}}]}}
        base_a = {"size": 0, "track_total_hits": True, "query": qa}
        ra = c.search(index="ndr-alerts", body=dict(base_a, aggs={
            "ids": {"terms": {"field": "finding_ids.keyword", "size": 10000}},
            "regeln": {"terms": {"field": "rule", "size": 10000}},
        }))
        alert_total = int((ra.get("hits", {}).get("total", {}) or {}).get("value") or 0)
        linked = set()
        for b in (ra.get("aggregations", {}).get("ids", {}).get("buckets") or []):
            linked.add(str(b.get("key") or ""))
        regeln = {str(b.get("key") or "?"): int(b.get("doc_count") or 0)
                  for b in (ra.get("aggregations", {}).get("regeln", {}).get("buckets") or [])}

        qf = {"bool": {"filter": [
            {"match": {"alarm_stufe": "tagesmeldung"}},
            {"range": {"ts": {"gte": seit, "lte": bis}}},
        ], "must_not": [{"terms": {"status": ["closed", "false_positive"]}}]}}
        rf = c.search(index="ndr-findings", body={
            "size": 0, "track_total_hits": True, "query": qf,
            "aggs": {"ids": {"terms": {"field": "finding_id", "size": 10000}},
                     "regeln": {"terms": {"field": "rule_id", "size": 10000}}},
        })
        finding_buckets = {str(b.get("key") or ""): int(b.get("doc_count") or 0)
                           for b in (rf.get("aggregations", {}).get("ids", {}).get("buckets") or [])}
        finding_regeln = {str(b.get("key") or "?"): int(b.get("doc_count") or 0)
                          for b in (rf.get("aggregations", {}).get("regeln", {}).get("buckets") or [])}
        # Collector-Alarme tragen keine finding_ids; ihr Befund traegt alert_id.
        # Solche Befunde sind ueber den Alarm abgedeckt und zaehlen nicht doppelt.
        qf_ohne_alert = {"bool": {"filter": [
            {"match": {"alarm_stufe": "tagesmeldung"}},
            {"range": {"ts": {"gte": seit, "lte": bis}}},
        ], "must_not": [
            {"terms": {"status": ["closed", "false_positive"]}},
            {"exists": {"field": "alert_id"}},
        ]}}
        rfo = c.search(index="ndr-findings", body={
            "size": 0, "track_total_hits": False, "query": qf_ohne_alert,
            "aggs": {"ids": {"terms": {"field": "finding_id", "size": 10000}}},
        })
        ohne_alert = {str(b.get("key") or ""): int(b.get("doc_count") or 0)
                      for b in (rfo.get("aggregations", {}).get("ids", {}).get("buckets") or [])}
    except Exception as e:
        if _ist_404(e):
            # Fehlender Index ist leer, kein Lesefehler; andere Fehler nicht.
            pass
        else:
            print(f"[mitteilung] Tagesmeldung nicht lesbar: {str(e)[:100]}", flush=True)
            return 0, {}, False
    # Die Variablen koennen nach einem 404 fehlen.
    try:
        alert_total
    except UnboundLocalError:
        alert_total = 0
    try:
        linked
    except UnboundLocalError:
        linked = set()
    try:
        regeln
    except UnboundLocalError:
        regeln = {}
    try:
        finding_buckets
    except UnboundLocalError:
        finding_buckets = {}
    try:
        finding_regeln
    except UnboundLocalError:
        finding_regeln = {}
    try:
        ohne_alert
    except UnboundLocalError:
        ohne_alert = finding_buckets
    orphan = {k: v for k, v in ohne_alert.items() if k and k not in linked}
    anzahl = alert_total + len(orphan)
    for rid, n in finding_regeln.items():
        # Regelstatistik nur fuer nicht verknuepfte Findings: naeherungsweise
        # ueber alle Findings, wenn keine Zuordnung vorliegt.
        if not linked:
            regeln[rid] = regeln.get(rid, 0) + int(n)
    return anzahl, regeln, True


def tagesmeldungen_sammeln(client=None, jetzt=None):
    """Einmal taeglich um 08:00, lueckenlos seit der letzten Meldung.

    Nicht beim ersten Fund nach Mitternacht. Einmal je Tag. Alarm und
    zugehoeriger Befund zaehlen als EIN Fund (Aggregation). Lesefehler
    erzeugen keine "0 Funde"-Meldung; der naechste Lauf versucht es erneut.
    """
    c = client or globals().get("client")
    if c is None:
        return []
    tz = TZ or timezone.utc
    now = jetzt or datetime.now(tz)
    if now.tzinfo is None:
        now = now.replace(tzinfo=tz)
    if now.hour != TAGESMELDUNG_STUNDE:
        return []
    tag = now.strftime("%Y-%m-%d")
    zustand, ok = _tagesmeldung_zustand()
    if not ok:
        return []
    if str((zustand or {}).get("tag") or "") == tag:
        return []
    seit = str((zustand or {}).get("bis") or "")
    bis = now.astimezone(timezone.utc).isoformat()
    if not seit:
        seit = (now - timedelta(hours=24)).astimezone(timezone.utc).isoformat()
    anzahl, regeln, ok = _tagesmeldung_zaehlen(c, seit, bis)
    if not ok:
        return []
    if anzahl <= 0:
        return []
    schluessel = f"tagesmeldung:{tag}"
    if _existiert(schluessel):
        _tagesmeldung_zustand_schreiben(bis, tag)
        return []
    from urllib.parse import quote
    ref = (f"/alerts?stufe=tagesmeldung&von={quote(seit, safe='')}"
           f"&bis={quote(bis, safe='')}")
    namen = ", ".join(f"{k} ({v})" for k, v in sorted(regeln.items()))
    text = f"{anzahl} Funde der Stufe Tagesmeldung"
    if namen:
        text += f": {namen}"
    d, _ = melde(schluessel=schluessel,
                 titel=f"Tagesmeldung: {anzahl} Fund(e)",
                 text=text, art="tagesmeldung", schwere="info",
                 ref=ref, quelle="alerts")
    if d:
        _tagesmeldung_zustand_schreiben(bis, tag)
        return [d]
    return []

def lauf(stunden=24):
    """: der Takt fuer die Glocke - vom Scheduler aufgerufen.


    Ohne diesen Aufruf existieren die Mitteilungen nur als Code: `melde`
    hatte keinen Aufrufer, `ndr-mitteilungen` wurde nie angelegt.
    """
    if client is None:
        return {"neu": 0, "weg": 0, "index": False}
    angelegt = ensure_index()
    neu = []
    try:
        neu = neue_assets_melden(stunden=stunden)
    except Exception as e:
        print(f"[mitteilung] neue Geraete: {str(e)[:90]}", flush=True)
    try:
        tagesmeldungen_sammeln()
    except Exception as e:
        print(f"[mitteilung] Tagesmeldung: {str(e)[:90]}", flush=True)
    for pruefung in (pruefe_cve_feed, pruefe_schweigende_agenten):
        try:
            pruefung()
        except Exception as e:
            print(f"[mitteilung] {pruefung.__name__}: {str(e)[:90]}",
                  flush=True)
    try:
        alte_neue_geraete_lesen()
    except Exception as e:
        print(f"[mitteilung] alte neue Geraete: {str(e)[:90]}", flush=True)
    weg = 0
    try:
        weg = aufraeumen()
    except Exception:
        pass
    if neu or angelegt:
        print(f"[mitteilung] {len(neu)} neue Geraete, Index neu: {angelegt}",
              flush=True)
    return {"neu": len(neu), "weg": weg, "index": bool(angelegt)}


def als_gelesen(ids=None):
    """ Punkt 6: IDs oder `alle`."""

    if client is None:
        return 0
    jetzt = _iso()
    n = 0
    if ids == "alle" or ids is None:
        try:
            r = client.update_by_query(index=INDEX, body={
                "query": {"term": {"gelesen": False}},
                "script": {"source": ("ctx._source.gelesen = true; "
                                     "ctx._source.gelesen_am = params.t"),
                           "params": {"t": jetzt}}}, refresh=True)
            return int(r.get("updated") or 0)
        except Exception as e:
            print(f"[mitteilung] alle gelesen: {str(e)[:90]}", flush=True)
            return 0
    for i in ids:
        try:
            client.update(index=INDEX, id=_id_von(i) if ":" in str(i) else i,
                          body={"doc": {"gelesen": True,
                                        "gelesen_am": jetzt}}, refresh=True)
            n += 1
        except Exception:
            pass
    return n


def liste(ungelesen=False, limit=20):
    """Die letzten Mitteilungen, neueste zuerst."""
    if client is None:
        return []
    koerper = {
        "size": max(1, min(int(limit or 20), 100)),
        "sort": [{"ts": "desc"}],
        "_source": ["ts", "art", "titel", "text", "ref", "schwere",
                    "quelle", "schluessel", "gelesen", "gelesen_am",
                    "anzahl"],
    }
    if ungelesen:
        koerper["query"] = {"term": {"gelesen": False}}
    try:
        r = client.search(index=INDEX, body=koerper)
        aus = []
        for h in r["hits"]["hits"]:
            d = dict(h["_source"])
            d["_id"] = h["_id"]
            aus.append(d)
        return aus
    except Exception:
        return []


def zaehle_ungelesen():
    if client is None:
        return 0
    try:
        return int(client.count(index=INDEX, body={
            "query": {"term": {"gelesen": False}}})["count"])
    except Exception:
        return 0


def alte_neue_geraete_lesen(tage=7):
    """Alte "Neues Gerät"-Meldungen nach 7 Tagen als gelesen setzen."""
    if client is None:
        return 0
    grenze = (_jetzt() - timedelta(days=tage)).isoformat()
    try:
        r = client.update_by_query(index=INDEX, body={
            "query": {"bool": {
                "filter": [
                    {"terms": {"art": ["neues_geraet", "neue_geraete"]}},
                    {"term": {"gelesen": False}},
                    {"range": {"ts": {"lt": grenze}}},
                ]}},
            "script": {"source": ("ctx._source.gelesen = true; "
                                  "ctx._source.gelesen_am = params.t"),
                       "params": {"t": _iso()}}},
            refresh=True)
        return int(r.get("updated") or 0)
    except Exception as e:
        print(f"[mitteilung] alte neue Geraete lesen: {str(e)[:90]}",
              flush=True)
        return 0


def aufraeumen():
    """ Punkt 5: 30 Tage behalten, hoechstens 500 Dokumente.


    Ungelesenes wird nicht vor 30 Tagen geloescht - auch wenn das mehr als
    500 Dokumente bedeutet. Eine Mitteilung, die niemand gesehen hat, ist
    nicht alt, nur weil sie alt ist.
    """
    if client is None:
        return 0
    grenze = (_jetzt() - timedelta(days=BEHALTEN_TAGE)).isoformat()
    weg = 0
    try:
        r = client.delete_by_query(index=INDEX, body={
            "query": {"bool": {"must": [
                {"range": {"ts": {"lt": grenze}}},
                {"term": {"gelesen": True}},
            ]}}}, refresh=True)
        weg += int(r.get("deleted") or 0)
    except Exception as e:
        print(f"[mitteilung] aufraeumen alt: {str(e)[:80]}", flush=True)

    # Ueber 500: die aeltesten GELESENEN entfernen.
    try:
        gesamt = int(client.count(index=INDEX)["count"])
        if gesamt > MAX_DOKUMENTE:
            zuviel = gesamt - MAX_DOKUMENTE
            r2 = client.search(index=INDEX, size=zuviel, body={
                "query": {"term": {"gelesen": True}},
                "sort": [{"ts": "asc"}], "_source": ["ts"]})
            for h in r2["hits"]["hits"]:
                try:
                    client.delete(index=INDEX, id=h["_id"])
                    weg += 1
                except Exception:
                    pass
    except Exception as e:
        print(f"[mitteilung] aufraeumen menge: {str(e)[:80]}", flush=True)
    return weg


# ---------------------------------------------------------------- Quellen

def pruefe_cve_feed():
    """ Punkt 4: CVE-Feed aelter als 24 h."""

    if client is None:
        return None
    try:
        r = client.get(index="ndr-cve-feed", id="_meta")["_source"]
        stand = str(r.get("stand") or "")
        if not stand:
            return None
        t = datetime.fromisoformat(stand.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        alter_h = (_jetzt() - t).total_seconds() / 3600
        if alter_h > 24:
            return melde(
                schluessel="cve_feed_alt",
                titel="CVE-Feed ist veraltet",
                text=(f"Der NVD-Feed wurde zuletzt vor {int(alter_h)} Stunden "
                      f"geladen. Neue Schwachstellen werden nicht erkannt."),
                art="cve_feed", schwere="warnung",
                # auf die Box zeigen, nicht auf die nackte Seite.

                ref="/sources/quelle/cve-feed/fenster", quelle="feed")[0]
    except Exception:
        pass
    return None


def _asset_zuordnung():
    """Kennung (IP, MAC, Hostname, asset_key) -> (asset_key, Name, Rolle)."""
    aus = {}
    try:
        r = client.search(index="ndr-assets", body={
            "size": 2000,
            "_source": ["asset_id", "ip", "mac", "macs", "uuid", "ips",
                        "asset_key", "hostname", "hostname_override", "role"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            key = str(s.get("asset_key") or h.get("_id") or "").strip()
            if not key:
                continue
            name = str(s.get("hostname_override") or s.get("hostname")
                       or key).strip()
            role = str(s.get("role") or "").strip().lower()
            for k in kern_geraete.alle_kennungen(s, key=key):
                if k:
                    aus[str(k).lower()] = (key, name, role)
    except Exception:
        pass
    return aus


def _ereignis_alter():
    """Jüngstes Ereignis je IP/Hostname aus ndr-host (nicht nur Herzschlag)."""
    aus = {}
    try:
        import host_events
        for z in host_events.hosts_status().get("zeilen", []):
            alter = z.get("alter_s")
            if alter is None:
                continue
            for k in (z.get("ip"), z.get("hostname"), z.get("name"),
                      z.get("asset_id"), z.get("anzeige")):
                if not k:
                    continue
                kk = str(k).lower()
                if kk not in aus or float(alter) < aus[kk]:
                    aus[kk] = float(alter)
    except Exception:
        pass
    return aus


def pruefe_schweigende_agenten(stunden=24):
    """ Punkt 4: Agent schweigt.


    Ein Geraet, das vorher meldete und jetzt laenger als `stunden` nichts
    mehr geschickt hat. IP-, MAC- und Hostnamen-Schluessel desselben
    Assets zaehlen zusammen; laufende Ereignisse gelten als Lebenszeichen.
    Eine vorhandene Mitteilung wird nicht jede Runde neu hochgezaehlt und
    verschwindet, sobald der Agent wieder meldet.
    """
    if client is None:
        return []
    grenze = float(stunden * 3600)
    try:
        karte = lebenszeichen.alle(client)["map"]
    except Exception:
        return []
    zuordnung = _asset_zuordnung()
    ereignisse = _ereignis_alter()
    gruppen = {}
    for aid, info in karte.items():
        if not info.get("vorhanden"):
            continue
        roh = str(aid)
        basis = roh[8:] if roh.startswith("unknown-") else roh
        eintrag = (zuordnung.get(roh.lower())
                   or zuordnung.get(basis.lower()) or (roh, roh, ""))
        kan, name = eintrag[0], eintrag[1]
        rolle = eintrag[2] if len(eintrag) > 2 else ""
        # Ein alter Hostname aus ndr-host, zu dem es kein Asset mehr gibt,
        # ist kein schweigender Agent: er taucht auch auf /agent nicht auf.
        if roh.lower() not in zuordnung and basis.lower() not in zuordnung:
            continue
        alter = info.get("alter_s")
        g = gruppen.get(kan)
        if g is None:
            g = gruppen[kan] = {"name": name, "alter_s": alter,
                                "kennungen": [roh], "rolle": rolle}
        else:
            g["kennungen"].append(roh)
            if rolle and not g.get("rolle"):
                g["rolle"] = rolle
            if alter is not None and (g["alter_s"] is None
                                      or float(alter) < float(g["alter_s"])):
                g["alter_s"] = float(alter)
    aus = []
    aktuell = set()
    for kan, g in gruppen.items():
        alter = g.get("alter_s")
        for k in list(g["kennungen"]) + [kan, g["name"]]:
            kk = str(k or "").lower()
            for probe in (kk, kk[8:] if kk.startswith("unknown-") else kk):
                ev = ereignisse.get(probe)
                if ev is not None and (alter is None or ev < float(alter)):
                    alter = ev
        # Laptops duerfen laenger schweigen: 7 Tage statt 24 Stunden.
        laptop = (str(g.get("rolle") or "") == "laptop"
                  or any(w in str(g.get("name") or "").lower()
                         for w in ("macbook", "laptop", "notebook", "thinkpad")))
        wirksam = (7.0 * 24 * 3600) if laptop else grenze
        if alter is None or float(alter) <= wirksam:
            continue
        schluessel = f"agent_schweigt:{kan}"
        aktuell.add(schluessel)
        name = g["name"] or kan
        titel = f"Agent schweigt: {name}"
        text = (f"{name} hat seit über "
                f"{168 if laptop else stunden} Stunden nichts "
                f"mehr gemeldet.")
        did = _id_von(schluessel)
        try:
            alt = client.get(index=INDEX, id=did)
            adoc = (alt or {}).get("_source") or {}
            if adoc:
                # Nur wieder ungelesen, wenn der Agent sich dazwischen
                # gemeldet hat (behoben_am). Ohne behoben_am bleibt gelesen.
                _beh = str(adoc.get("behoben_am") or "")
                # behoben_am vorhanden -> beim naechsten Ausfall ungelesen.
                # Die Uhrzeit wird beim Naechsten geloescht (siehe unten).
                if adoc.get("gelesen") and _beh:
                    try:
                        nr = client.update(index=INDEX, id=did, body={
                            "doc": {"gelesen": False, "gelesen_am": None,
                                    "behoben_am": None,
                                    "ts": _iso(), "titel": titel, "text": text,
                                    "anzahl": int(adoc.get("anzahl") or 1) + 1}},
                            refresh=True)
                        neu_doc = ((nr or {}).get("get") or {}).get("_source")
                        aus.append(neu_doc or dict(adoc, gelesen=False, titel=titel, text=text))
                    except Exception:
                        pass
                continue
        except Exception as e:
            if not _ist_404(e):
                print(f"[mitteilung] agent_schweigt {kan} nicht lesbar: {str(e)[:80]}", flush=True)
                continue
        name = g["name"] or kan
        d, _ = melde(
            schluessel=schluessel,
            titel=titel, text=text,
            art="agent_schweigt", schwere="warnung",
            ref="/agent", quelle="lebenszeichen")
        aus.append(d)
    # Meldet sich der Agent wieder, ist die Warnung erledigt - gelesen
    # setzen, nicht loeschen (gleiche Quelle wie die Agentenseite).
    try:
        r = client.search(index=INDEX, body={
            "size": 500, "query": {"term": {"art": "agent_schweigt"}},
            "_source": ["schluessel", "gelesen"]})
        for h in r.get("hits", {}).get("hits", []):
            sch = str((h.get("_source") or {}).get("schluessel") or "")
            if sch and sch not in aktuell:
                jetzt_iso = _iso()
                try:
                    client.update(index=INDEX, id=h["_id"],
                                  body={"doc": {"gelesen": True,
                                                "gelesen_am": jetzt_iso,
                                                "behoben_am": jetzt_iso}},
                                  refresh=True)
                except Exception:
                    pass
    except Exception:
        pass
    return aus


# ---------------------------------------------------------------- API
# -api: die zwei Endpunkte. Eigene Kennzeichnung, weil der Docstring

# oben " Punkt 6" schon enthaelt und ein Guard darauf nicht greift.



def registriere(app):
    """Die zwei Endpunkte an die App haengen."""
    from fastapi import Request
    from fastapi.responses import JSONResponse

    @app.get("/api/mitteilungen")
    def api_mitteilungen(ungelesen: int = 0, limit: int = 20):
        docs = liste(ungelesen=bool(ungelesen), limit=limit)
        return {"mitteilungen": docs,
                "ungelesen": zaehle_ungelesen(),
                "anzahl": len(docs)}

    @app.post("/api/mitteilungen/gelesen")
    async def api_gelesen(request: Request):
        # kaputtes JSON oder fehlende ids markierte bisher ALLES

        # als gelesen. Jetzt 400.
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"error": "kein JSON"}, status_code=400)
        if not isinstance(daten, dict):
            return JSONResponse({"error": "JSON muss ein Objekt sein"},
                                status_code=400)
        ids = daten.get("ids")
        if ids is None:
            return JSONResponse(
                {"error": "ids fehlt: Liste von IDs oder 'alle'"},
                status_code=400)
        if ids != "alle" and not isinstance(ids, list):
            return JSONResponse(
                {"error": "ids muss eine Liste oder 'alle' sein"},
                status_code=400)
        n = als_gelesen(ids)
        return {"ok": True, "gesetzt": n,
                "ungelesen": zaehle_ungelesen()}
