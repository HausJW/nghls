# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""
Übersichtsseite - Kennzahlen, Assets nach Risiko, Top-Ziele (`/`)

Die Idee kommt aus einer fremden Konsole („Users"-Übersicht): oben sieben
Kennzahlen, darunter eine Zeile nach Schwere, links eine Rangliste, rechts ein
großes Bild. Bei uns sind die Subjekte **Assets**, nicht Benutzer.

Zwei Regeln wie überall:
  * Fehlt eine Zahl, steht dort „-", nicht 0.
  * Keine Bewertung in der Anzeige: Punkte und Level kommen aus `ndr-risk`,
    die Anzeige rechnet nichts nach.
"""
import ipaddress

import inventory

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

RISK_INDEX = "ndr-risk"
DNS_INDEX = "ndr-dns"
ALERT_INDEX = "ndr-alerts"
FINDING_INDEX = "ndr-findings"
ASSET_INDEX = "ndr-assets"
VULN_INDEX = "ndr-vulns"

# 24-h-Zählung je Quelle. `ingested_at` beim Flow (F-1), `ts` bei den Hosts.
EVENT_QUELLEN = (
    ("ndr-syslog", "@timestamp"),
    ("ndr-flow", "ingested_at"),
    ("ndr-dns", "@timestamp"),
    ("ndr-host", "ts"),
)

client = None
TZ = None


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def _count(index, body):
    try:
        return int(client.count(index=index, body=body)["count"])
    except Exception:
        return None


def _alle(index, body, size=1000):
    """: alle Treffer über from/size."""

    out = []
    start = 0
    while True:
        koerper = dict(body)
        koerper["size"] = size
        koerper["from"] = start
        r = client.search(index=index, body=koerper)
        hits = r["hits"]["hits"]
        out.extend(hits)
        if len(hits) < size:
            break
        start += size
    return out


def _zahl(n):
    return "-" if n is None else f"{n:,}".replace(",", ".")


def schwere():
    """Offene Alarme je Schwere - dieselbe Zählweise wie /alerts.

    : Vorher wurde hier über `severity` aggregiert. Das Feld ist ein

    Textfeld (Analyzer), Elasticsearch verweigert die Aggregation darauf -
    der Fehler wurde verschluckt, und die Kachel zeigte "0 hoch", während
    die Liste darunter offene Alarme hatte. Jetzt werden dieselben
    Alarm-Gruppen (Fälle) gezählt wie auf /alerts, damit die Zahl zur Liste
    passt, wenn man auf die Kachel klickt.
    """
    leer = {"critical": 0, "high": 0, "medium": 0, "low": 0, "offen": None}
    try:
        import cache as _cache
        import cases as cases_mod
        ergebnis = _cache.hole(
            "uebersicht:cases:offen", 60,
            lambda: cases_mod.build_cases(status="open"))
        faelle = ergebnis.get("cases") or []
    except Exception as e:
        print(f"[overview] Schwere: {type(e).__name__}: {str(e)[:120]}",
              flush=True)
        return leer
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for c in faelle:
        s = str(c.get("severity") or "")
        if s in out:
            out[s] += 1
    out["offen"] = len(faelle)
    return out


def kennzahlen(status, kpi, case_count):
    """Die sieben Zahlen oben. Jede einzeln abgesichert."""
    teile = {}
    gesamt = 0
    messbar = True
    if kpi.get("assets") is None:
        kpi["assets"] = _count(ASSET_INDEX, {"query": {"match_all": {}}})
    for index, feld in EVENT_QUELLEN:
        c = _count(index, {"query": {"range": {feld: {"gte": "now-24h"}}}})
        teile[index] = c
        if c is None:
            messbar = False
        else:
            gesamt += c

    findings_24h = _count(FINDING_INDEX, {"query": {"range": {"ts": {"gte": "now-24h"}}}})
    findings_offen = _count(FINDING_INDEX, {"query": {"term": {"status": "open"}}})
    findings_gesamt = _count(FINDING_INDEX, {"query": {"match_all": {}}})
    vulns = _count(VULN_INDEX, {"query": {"match_all": {}}})
    kev = _count(VULN_INDEX, {"query": {"term": {"kev": True}}})

    # GEMESSEN auf.117 - die Kachel "Rechner mit Agent" stand auf

    # "-", obwohl /agent zwei meldende Rechner zeigte. Ursache: die
    # Uebersicht griff auf `inventory.uebersicht()` zu, ohne den Modul-
    # Client zu setzen; der Fehler wurde still verschluckt. Jetzt wird
    # der Client bei Bedarf gesetzt, der Fehler protokolliert und - falls
    # das Inventar-Modul trotzdem scheitert - direkt in ndr-host gezaehlt.
    try:
        if getattr(inventory, "client", None) is None:
            inventory.init(client, TZ)
        u = inventory.uebersicht()
        agenten = {"mit": u["mit"], "ohne": u["ohne"], "gesamt": u["gesamt"]}
    except Exception as e:
        print(f"[overview] Agentenzahl: {type(e).__name__}: {str(e)[:120]}",
              flush=True)
        try:
            r = client.search(index="ndr-host", body={
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": "now-7d"}}},
                "aggs": {"h": {"cardinality": {"field": "host"}}}})
            mit = int(r["aggregations"]["h"]["value"] or 0)
            gesamt = int(client.count(index="ndr-assets")["count"] or 0)
            agenten = {"mit": mit, "ohne": max(0, gesamt - mit),
                       "gesamt": gesamt}
        except Exception:
            agenten = {"mit": None, "ohne": None, "gesamt": None}

    sev = schwere()

    # neue Geräte der letzten 24 h - dieselbe Auswahl wie

    # /assets?neu=24 (nicht archiviert, nicht schlafend).
    neue_geraete = _count(ASSET_INDEX, {"query": {"bool": {
        "must": [{"range": {"first_seen": {"gte": "now-24h"}}}],
        "must_not": [{"term": {"archiviert": True}},
                     {"term": {"praesenz.zustand.keyword": "schlaeft"}}]}}})

    bestand = kpi.get("bestand") or {}
    return {
        "assets": bestand.get("aktiv", kpi.get("assets")),
        "assets_text": _zahl(bestand.get("aktiv", kpi.get("assets"))),
        "assets_archiv_text": _zahl(bestand.get("archiv")),
        "assets_schlaeft_text": _zahl(bestand.get("schlaeft")),
        "assets_gesamt_text": _zahl(bestand.get("gesamt")),
        "assets_zusammengefuehrt_text": _zahl(bestand.get("zusammengefuehrt")),
        "assets_ohne_adresse_text": _zahl(bestand.get("ohne_adresse")),
        # gemessene Null ist 0, nicht "unbekannt".

        "events": gesamt if messbar else None,
        "events_text": _zahl(gesamt if messbar else None),
        "events_teile": [{"index": i, "count": c, "text": _zahl(c)}
                         for i, c in teile.items()],
        "neue_geraete": neue_geraete,
        "neue_geraete_text": _zahl(neue_geraete),
        "findings_24h": findings_24h,
        "findings_24h_text": _zahl(findings_24h),
        "findings_offen": findings_offen,
        "findings_offen_text": _zahl(findings_offen),
        "findings_gesamt_text": _zahl(findings_gesamt),
        "cases": case_count,
        "cases_text": _zahl(case_count),
        "case_sev": kpi.get("case_sev") or {"critical": 0, "high": 0,
                                            "medium": 0, "low": 0,
                                            "info": 0},
        "agents": agenten,
        # GEMESSEN - die Standardansicht (uebersicht.html) liest

        # `ueberblick.agenten.mit`, die Kachelvorlage `agents_mit_text`.
        # Der Schluessel hiess nur `agents`, deshalb stand auf der
        # Startseite "-", waehrend /?ansicht=uebersicht die Zahl zeigte.
        "agenten": agenten,
        "agents_mit_text": _zahl(agenten["mit"]),
        "agents_ohne_text": _zahl(agenten["ohne"]),
        "alerts": sev,
        "alerts_offen_text": _zahl(sev["offen"]),
        "alerts_high_mehr": sev["high"] > 1,
        "sources": {"healthy": status.get("healthy"),
                    "total": status.get("total")},
        "sources_gestoert": ((status.get("total") or 0) -
                             (status.get("healthy") or 0)),
        "vulns": {"gesamt": vulns, "kev": kev},
        "vulns_text": _zahl(vulns),
        "kev_text": _zahl(kev),
    }


LEVEL_KLASSE = {"hoch": "sev-high", "warn": "sev-medium",
                "achtung": "sev-low", "ruhig": "muted"}
LEVEL_TEXT = {"hoch": "hoch", "warn": "mittel", "achtung": "niedrig",
              "ruhig": "ruhig"}


def _ap_name(name):
    n = str(name or "").strip().lower()
    return (n.startswith("u7") or n.startswith("ap ")
            or "accesspoint" in n or "access point" in n
            or "unifi" in n)


def ist_ap_wlan(rolle, grund=None, name=None):
    """: Ein Accesspoint ist Ort, nicht Subjekt.


    Die Rolle allein reicht im Altbestand nicht: manche APs tragen
    `unknown` oder eine andere Rolle. Deshalb zusätzlich der Name
    (U7…, AP …, Unifi). Ihre echten Risiken stehen auf der Geräteseite.
    """
    if str(rolle or "").lower() in ("accesspoint", "ap", "wlan"):
        return True
    return _ap_name(name)


def risiko(limit=12):
    """Die Assets mit den meisten Punkten (neuester Stand je Asset)."""
    # asset_id ist bereits keyword (kein.keyword) und die

    # Aggregation läuft über alle Assets (composite statt terms 300).
    body = {"size": 0, "aggs": {"assets": {
        "composite": {"size": 500, "sources": [
            {"aid": {"terms": {"field": "asset_id"}}}]},
        "aggs": {"neu": {"top_hits": {
            "size": 1, "sort": [{"ts": "desc"}],
            "_source": ["asset_id", "points", "level", "threshold",
                        "finding_count", "ts", "top_contributors"]}}}}}}
    zeilen = []

    def _zeile(s):
        grund = ""
        if s.get("top_contributors"):
            grund = str(s["top_contributors"][0].get("text") or "")
        niveau = str(s.get("level") or "")
        punkte = s.get("points")
        zeilen.append({
            "asset": s.get("asset_id"),
            "hostname": None,
            "punkte": punkte,
            "punkte_text": ("-" if punkte is None
                            else f"{punkte:.1f}".replace(".", ",")),
            "level": niveau,
            "level_text": LEVEL_TEXT.get(niveau, niveau or "-"),
            "klasse": LEVEL_KLASSE.get(niveau, "muted"),
            "grund": grund,
            "findings": s.get("finding_count"),
        })

    try:
        after = None
        while True:
            if after:
                body["aggs"]["assets"]["composite"]["after"] = after
            r = client.search(index=RISK_INDEX, body=body)
            agg = r["aggregations"]["assets"]
            for b in agg["buckets"]:
                hits = b["neu"]["hits"]["hits"]
                if hits:
                    _zeile(hits[0]["_source"])
            after = agg.get("after_key")
            if len(agg["buckets"]) < 500 or not after:
                break
    except Exception:
        return []
    zeilen.sort(key=lambda z: (z["punkte"] is None, -(z["punkte"] or 0)))

    # Namen statt Adressen: Ein Gerät kann seine IP wechseln (PC-01 .90 -> .88).
    # Jede Risiko-Zeile wird über ihre IP im Asset-Index aufgelöst; die Anzeige
    # nimmt den Hostnamen, sonst die IP.
    #
    # Achtung: `terms` auf dem ip-Feld scheitert, sobald EIN Wert keine IP ist -
    # und risse die ganze Abfrage mit (dann standen dort nur IPs, ohne Link).
    # `ndr-risk` hat auch Einträge wie „system", „nghls", „U7Keller".
    def _ist_ip(w):
        try:
            ipaddress.ip_address(str(w))
            return True
        except Exception:
            return False

    ips = [z["asset"] for z in zeilen if z["asset"] and _ist_ip(z["asset"])]
    namen = [z["asset"] for z in zeilen
             if z["asset"] and not _ist_ip(z["asset"])]

    # „U7Keller" (Name aus den AP-Logs) und „U7 Keller" (Asset) sind dasselbe
    # Gerät. Der Vergleich läuft deshalb zusätzlich über eine normalisierte
    # Form: nur Kleinbuchstaben und Ziffern, ohne Umlaute - die AP-Logs
    # schreiben „U7Bro"/„U7Gstezimmer", das Asset heisst „U7 Büro"/„U7 Gästezimmer".
    def _norm(w):
        return "".join(c for c in str(w or "").lower()
                       if c.isalnum() and c.isascii())

    felder = ["asset_id", "asset_key", "ip", "ip_alt", "hostname",
              "hostname_override", "uuid", "uuid_liste", "mac", "macs",
              "ips", "wan_ip", "role", "role_override"]
    # Die Risikokonten tragen als asset_id oft die MAC, die Namenssuche
    # fand bisher nur IP und Hostname. Deshalb EINE Alias-Tabelle ueber
    # alle Assets: sie loest asset_key, ip, mac, macs, uuid und ips auf.
    alle_assets = {}
    try:
        for h in _alle(ASSET_INDEX, {"_source": felder}):
            s = h.get("_source") or {}
            key = kern_geraete.asset_schluessel(s, h.get("_id"))
            if key:
                alle_assets[str(key)] = s
    except Exception:
        pass
    alias, _kennungen = kern_geraete.alias_tabelle(alle_assets)

    for z in zeilen:
        aid = str(z.get("asset") or "")
        k = kern_geraete.kanonisch(aid, alias)
        a = alle_assets.get(k) or alle_assets.get(aid) or {}
        if not a and aid:
            # Rueckfall fuer aeltere Dokumente ohne Alias-Eintrag.
            for key, s in alle_assets.items():
                if kern_geraete.enthaelt_kennung(s, aid):
                    a = s
                    break
        z["hostname"] = a.get("hostname_override") or a.get("hostname")
        z["ip"] = (a.get("ip") if _ist_ip(a.get("ip"))
                   else (aid if _ist_ip(aid) else None))
        # Name, darunter die IP; die MAC nur, wenn nichts anderes bekannt ist.
        z["anzeige"] = z["hostname"] or z["ip"] or aid
        z["bekannt"] = bool(a)
        z["rolle"] = str(a.get("role") or "").lower()
        # Identität: kanonischer Schluessel gruppiert dieselbe Maschine
        # ueber IP- und MAC-Wechsel hinweg.
        z["ident"] = k or a.get("uuid") or a.get("mac") or z["ip"] or aid
        z["weitere"] = 0

    # /: Ein Accesspoint erbt keine WLAN-Client-Punkte. Alte

    # Konten können noch so aussehen; sie gehören nicht in die Risikoliste.
    zeilen = [z for z in zeilen
              if not ist_ap_wlan(z.get("rolle"), z.get("grund"),
                                 z.get("anzeige") or z.get("asset"))]

    # Eine Zeile je Gerät. Bei mehreren Konten zählt das höchste; wie viele
    # Adressen dazugehören, steht daneben - keine stille Addition.
    gruppen = {}
    for z in zeilen:
        alt = gruppen.get(z["ident"])
        if alt is None:
            gruppen[z["ident"]] = z
        elif (z["punkte"] or 0) > (alt["punkte"] or 0):
            z["weitere"] = (alt.get("weitere") or 0) + 1
            gruppen[z["ident"]] = z
        else:
            alt["weitere"] = (alt.get("weitere") or 0) + 1

    zeilen = list(gruppen.values())
    zeilen.sort(key=lambda z: (z["punkte"] is None, -(z["punkte"] or 0)))
    return zeilen[:limit]


def top_ziele(limit=8):
    """Häufigste DNS-Namen der letzten 24 h - das „große Bild" statt einer Karte."""
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {"ziele": {
                "terms": {"field": "domain", "size": limit},
                "aggs": {"blockiert": {"filter": {"term": {"blocked": True}}}}}}})
    except Exception:
        return []
    buckets = r["aggregations"]["ziele"]["buckets"]
    if not buckets:
        return []
    maximum = max(b["doc_count"] for b in buckets) or 1
    return [{"domain": b["key"], "count": b["doc_count"],
             "count_text": _zahl(b["doc_count"]),
             "blockiert": b["blockiert"]["doc_count"],
             "anteil": max(2, round(b["doc_count"] / maximum * 100))}
            for b in buckets]
