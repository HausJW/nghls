# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""
- Inventar: installierte Software und lauschende Ports (`ndr-inventory`)


Der Agent schickt einmal beim Start und dann alle 24 h ein Bild seines
Zustands: Pakete und Ports. Harrys Aufnahme legt je `(host, tag)` ein Dokument
ab; die Anzeige liest den neuesten Stand.

Zwei Ausgaben:
  * `letzte(ip, hostname)` - der Stand eines Assets (Asset-Seite)
  * `uebersicht()` - welche Rechner einen Agenten haben und welche Assets nicht
    (Seite `/agent`)

Wichtig ist `nur_lokal`: ein Port auf 127.0.0.1 ist nicht erreichbar, einer auf
0.0.0.0 schon. Ohne diese Unterscheidung sähe jeder Rechner wie ein offenes
Scheunentor aus.
"""
import ipaddress
import re
import time
from datetime import datetime, timezone

from opensearchpy.exceptions import NotFoundError

import host_events
import cache

INDEX = "ndr-inventory"
ASSET_INDEX = "ndr-assets"

client = None
TZ = None

HINWEIS_FEHLT = ("Noch kein Inventar - der Agent schickt es beim Start und alle "
                 "24 h.")


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def verfuegbar():
    try:
        return bool(client.indices.exists(index=INDEX))
    except Exception:
        return False


def _ist_ip(wert):
    try:
        ipaddress.ip_address(str(wert))
        return True
    except ValueError:
        return False


_SPERRE_CACHE = {"zeit": 0, "wert": None}


def _gesperrt(*werte):
    """: Rechner, die keinen Agenten haben sollen.


    Gemessen 02.12.: Der Release-Rechner `nghls` (192.0.2.117) stand mit
    Agent 0.9.5 in der Liste - ein Rest aus einem Test. Loeschen allein
    hilft nicht: der Agent meldet im Takt wieder, und der Eintrag waere
    eine Stunde spaeter zurueck.

    Die Sperre steht in `ndr-system/_doc/agent-sperre`:
        {"asset_ids": ["192.0.2.117"], "hostnames": ["nghls"]}
    Damit laesst sie sich ohne neuen Bau aendern.
    """
    jetzt = time.time()
    if jetzt - _SPERRE_CACHE["zeit"] > 60:
        wert = {}
        try:
            wert = client.get(index="ndr-system", id="agent-sperre")["_source"]
        except Exception:
            wert = {}
        _SPERRE_CACHE.update({"zeit": jetzt, "wert": wert})
    sperre = _SPERRE_CACHE["wert"] or {}
    ids = {str(x).strip() for x in (sperre.get("asset_ids") or [])}
    namen = {str(x).strip().lower() for x in (sperre.get("hostnames") or [])}
    for w in werte:
        if not w:
            continue
        if str(w).strip() in ids or str(w).strip().lower() in namen:
            return True
    return False


def _bruecke(ip):
    """: Brueckennetze und Loopback tragen keinen Agenten.


    172.16.0.0/12 deckt 172.17 (Docker) und 172.18 (Compose) mit ab;
    127.0.0.0/8 ist der Rechner selbst. Beides erscheint nicht in
    „Assets mit Agent".
    """
    try:
        a = ipaddress.ip_address(str(ip))
    except Exception:
        return False
    return a.is_loopback or a in ipaddress.ip_network("172.16.0.0/12")


def fassungen_je_geraet(tage=1):
    """: {asset_id: [fassung,...]} - mehr als eine ist ein Befund.


    Ein Geraet, das mit zwei Fassungen meldet, hat zwei Agenten oder einen
    alten Puffer. Beides gehoert sichtbar.
    """
    try:
        from datetime import datetime, timedelta, timezone
        seit = (datetime.now(timezone.utc)
                - timedelta(days=tage)).isoformat()
        # composite statt terms 500; das Versionsfeld einmal

        # bestimmen (keyword nur, wenn es das Feld wirklich gibt).
        feld = "agent_version.keyword"
        try:
            m = client.indices.get_mapping(index="ndr-host")
            props = list(m.values())[0]["mappings"]["properties"]
            av = props.get("agent_version") or {}
            if "keyword" not in (av.get("fields") or {}):
                feld = "agent_version"
        except Exception:
            pass
        body = {"size": 0,
                "query": {"range": {"@timestamp": {"gte": seit}}},
                "aggs": {"g": {
                    "composite": {"size": 500, "sources": [
                        {"aid": {"terms": {"field": "asset_id"}}}]},
                    "aggs": {"v": {"terms": {"field": feld, "size": 10}}}}}}
        aus = {}
        after = None
        while True:
            if after:
                body["aggs"]["g"]["composite"]["after"] = after
            r = client.search(index="ndr-host", body=body)
            agg = r["aggregations"]["g"]
            for b in agg["buckets"]:
                fa = [x["key"] for x in b["v"]["buckets"] if x["key"]]
                if len(fa) > 1:
                    aus[b["key"]["aid"]] = fa
            after = agg.get("after_key")
            if len(agg["buckets"]) < 500 or not after:
                break
        return aus
    except Exception:
        return {}


def _lokal(iso):
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ or timezone.utc).strftime("%d.%m. %H:%M")
    except Exception:
        return str(iso)[:16]


def _nur_lokal(p):
    """Der Sammler setzt das Feld; ältere Dokumente haben es nicht."""
    if "nur_lokal" in p:
        return bool(p["nur_lokal"])
    a = str(p.get("adresse") or "")
    return a.startswith("127.") or a.startswith("::1") or a in ("localhost", "::1")


def _leer(hinweis):
    return {"vorhanden": False, "pakete": [], "ports": [], "container": [],
            "container_count": 0, "container_laufend": 0, "hinweis": hinweis}


def natkey(text):
    """: Sortierschluessel mit Zahlen als Zahlen.


    `3.9` kommt vor `3.15`, `1.2.10` nach `1.2.9` - mit `str`-Vergleich
    waere es genau umgekehrt.
    """
    roh = str(text or "").strip().lower()
    # "v0.9.5" und "0.9.5" sind dieselbe Fassung; "-beta1" bleibt

    # als Nachsatz hinter der Basisversion.
    roh = re.sub(r"^v(?=\d)", "", roh)
    teile = re.split(r"(\d+)", roh)
    return [(0, int(t)) if t.isdigit() else (1, t.casefold())
            for t in teile if t and t not in (".", "-", "+")]


def letzte(ip, hostname=None):
    """Der neueste Inventarstand eines Assets, mit Paketen und Ports."""
    if not verfuegbar():
        return _leer(HINWEIS_FEHLT)
    should = []
    if ip:
        should.append({"term": {"asset_id": ip}})
    if hostname and hostname != ip:
        should.append({"term": {"hostname": hostname}})
    if not should:
        return _leer("kein Asset angegeben")
    try:
        r = client.search(index=INDEX, body={
            "size": 1,
            "query": {"bool": {"should": should, "minimum_should_match": 1}},
            "sort": [{"erfasst_am": "desc"}]})
    except NotFoundError:
        return _leer(HINWEIS_FEHLT)

    hits = r["hits"]["hits"]
    if not hits:
        return _leer(HINWEIS_FEHLT)
    s = hits[0]["_source"]

    ports = []
    for p in s.get("ports") or []:
        nur_lokal = _nur_lokal(p)
        ports.append({
            "proto": p.get("proto") or "-",
            "port": p.get("port"),
            "adresse": p.get("adresse") or "-",
            "prozess": p.get("prozess") or "-",
            "nur_lokal": nur_lokal,
            # `ephemer` = vom System vergebener Kurzzeit-Port (Windows-Client).
            # Kein Dienst; sonst sähe jeder Arbeitsplatz wie ein Scheunentor aus.
            "klasse": p.get("klasse") or ("lokal" if nur_lokal else "offen"),
        })
    # Feste Dienste zuerst; kurzlebige Ports ans Ende.
    ports.sort(key=lambda p: (p["klasse"] == "ephemer", p["nur_lokal"],
                              p["port"] or 0, p["proto"]))
    ports_dienst = [p for p in ports if p["klasse"] != "ephemer"]
    ports_ephemer = [p for p in ports if p["klasse"] == "ephemer"]

    pakete = [{"name": str(p.get("name") or "-"),
               "version": str(p.get("version") or ""),
               "version_unbekannt": not str(p.get("version") or "").strip(),
               "quelle": str(p.get("quelle") or "-"),
               "hersteller": str(p.get("hersteller") or ""),
               "bundle_id": str(p.get("bundle_id") or "")}
              for p in (s.get("pakete") or [])]
    # natuerliche Ordnung - 3.9 vor 3.15, 1.2.10 nach 1.2.9.

    # Alphabetisch waere genau verkehrt herum.
    pakete.sort(key=lambda p: (natkey(p["name"]), natkey(p["version"])))
    ohne_version = sum(1 for p in pakete if p["version_unbekannt"])

    container = []
    for c in (s.get("container") or []):
        container.append({
            "name": str(c.get("name") or "-"),
            "image": str(c.get("image") or "-"),
            "state": str(c.get("state") or "-"),
            "status": str(c.get("status") or ""),
            "compose": str(c.get("compose") or ""),
            "service": str(c.get("service") or ""),
            "restarts": c.get("restarts"),
            "started_at": str(c.get("started_at") or "")[:19],
            "ports": [str(p) for p in (c.get("ports") or [])],
        })
    container.sort(key=lambda c: (c["state"] != "running", c["name"].casefold()))

    alter = host_events.alter_sekunden(s.get("erfasst_am"))
    return {
        "vorhanden": True,
        "hinweis": None,
        "os": s.get("os") or "-",
        "kernel": s.get("kernel") or "-",
        "agent_version": s.get("agent_version") or "-",
        "erfasst_am": s.get("erfasst_am"),
        "erfasst_lokal": _lokal(s.get("erfasst_am")),
        "alter_s": alter,
        "alter_text": ("vor " + host_events.dauer_text(alter)
                       if alter is not None else "Zeit unbekannt"),
        "paket_count": s.get("paket_count", len(pakete)),
        "ohne_version": ohne_version,
        "port_count": s.get("port_count", len(ports)),
        "port_offen_count": s.get("port_offen_count",
                                  sum(1 for p in ports
                                      if not p["nur_lokal"] and p["klasse"] != "ephemer")),
        "port_ephemer_count": s.get("port_ephemer_count", len(ports_ephemer)),
        "gekuerzt": bool(s.get("gekuerzt")),
        "pakete": pakete,
        "ports": ports,
        "container": container,
        "container_count": s.get("container_count", len(container)),
        "container_laufend": s.get("container_laufend",
                                   sum(1 for c in container
                                       if c["state"] == "running")),
        "ports_dienst": ports_dienst,
        "ports_ephemer": ports_ephemer,
    }


FRISCH_S = 86400       # : so alt darf ein Host-Kontakt fuer "frisch" sein



def _alias_norm(wert):
    """: Vergleichsform fuer Schluessel (IP, MAC, Hostname)."""

    if isinstance(wert, (list, tuple, set)):
        return [v for v in (_alias_norm(x) for x in wert) if v]
    s = str(wert or "").strip().lower()
    if not s or s in ("-", "-", "unbekannt"):
        return ""
    return s


def _alias_liste(wert):
    if isinstance(wert, (list, tuple, set)):
        out = []
        for x in wert:
            out.extend(_alias_liste(x))
        return out
    v = _alias_norm(wert)
    return [v] if v else []


def _doc_aliase(s, mit_hostname=True):
    """Alle Kennungen eines Inventar-Dokuments - fuer die Bruecke."""
    aus = []
    felder = ["asset_id", "asset_id_alt", "ip"]
    if mit_hostname:
        felder.append("hostname")
    for feld in felder:
        for v in _alias_liste((s or {}).get(feld)):
            if v not in aus:
                aus.append(v)
    return aus


def _status_aliase(z):
    aus = []
    for feld in ("ip", "hostname", "anzeige", "asset_id"):
        for v in _alias_liste((z or {}).get(feld)):
            if v not in aus:
                aus.append(v)
    return aus


def _inv_ts(s):
    roh = str((s or {}).get("erfasst_am") or (s or {}).get("ts") or "")
    try:
        d = datetime.fromisoformat(roh.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except Exception:
        return 0.0


def _asset_aliase():
    """Aktuelle Schluessel aus ndr-assets."""

    aus = set()
    try:
        start = 0
        while True:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1000, "from": start,
                "_source": ["asset_key"]})
            hits = r["hits"]["hits"]
            for h in hits:
                s = h.get("_source") or {}
                for w in (h.get("_id"), s.get("asset_key")):
                    for v in _alias_liste(w):
                        aus.add(v)
            if len(hits) < 1000:
                break
            start += 1000
    except Exception:
        pass
    return aus


def uebersicht():
    return cache.hole("inventar_uebersicht", 30, _uebersicht_berechnen)


def _uebersicht_berechnen():
    """Welche Rechner haben einen Agenten? (Seite `/agent`)"""
    gesamt = 0
    try:
        gesamt = int(client.count(index=ASSET_INDEX)["count"])
    except Exception:
        pass

    docs = []
    if verfuegbar():
        try:
            # "mit Agent" heisst: hat in den letzten 30 Tagen Inventar

            # geschickt. Ein Host, der nur einmal eine Zeile geschickt hat (Test,
            # Spoof, Fehlkonfiguration), ist kein Rechner mit Agent.
            # alle Dokumente lesen, erst danach deduplizieren.

            # 500 waren eine Seite, keine Gesamtzahl.
            hits = []
            start = 0
            while True:
                r = client.search(index=INDEX, body={
                    "size": 1000, "from": start,
                    "sort": [{"erfasst_am": "desc"}],
                    "query": {"range": {"erfasst_am": {"gte": "now-30d"}}},
                    "_source": {"excludes": ["pakete", "ports"]}})
                seite = r["hits"]["hits"]
                hits.extend(seite)
                if len(seite) < 1000:
                    break
                start += 1000
            for h in hits:
                s = h["_source"]
                schluessel = s.get("asset_id") or s.get("hostname")
                if schluessel and _bruecke(s.get("asset_id")):
                    continue
                if _gesperrt(s.get("asset_id"), s.get("hostname")):
                    continue
                if schluessel:
                    docs.append(s)
        except NotFoundError:
            pass

    status = host_events.hosts_status()
    status_zeilen = status.get("zeilen", [])
    status_by_alias = {}
    for idx, z in enumerate(status_zeilen):
        for a in _status_aliase(z):
            status_by_alias.setdefault(a, set()).add(idx)

    asset_keys = _asset_aliase()

    def letzter_text(z):
        if not z or z.get("alter_s") is None:
            return "-"
        return "vor " + host_events.dauer_text(z["alter_s"])

    def status_ids(aliase):
        ids = set()
        for a in aliase:
            ids |= status_by_alias.get(a, set())
        return ids

    def bester_status(ids):
        if not ids:
            return None
        def _key(i):
            a = status_zeilen[i].get("alter_s")
            return (a is None, a if a is not None else 0, i)
        return status_zeilen[min(ids, key=_key)]

    # Dokumente mit gleichem Hostnamen oder ueber asset_id_alt / ip

    # verbunden gehoeren zu EINEM Rechner. Union-Find ueber alle Kennungen.
    n = len(docs)
    parent = list(range(n))

    def _find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def _union(a, b):
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    erste = {}
    for i, s in enumerate(docs):
        for a in _doc_aliase(s):
            if a in erste:
                _union(i, erste[a])
            else:
                erste[a] = i
    gruppen = {}
    for i in range(n):
        gruppen.setdefault(_find(i), []).append(i)

    zeilen = []
    used_status = set()
    gesehene_aliase = set()

    def _doc_status_ids(i):
        return status_ids(_doc_aliase(docs[i]))

    for indizes in gruppen.values():
        grup_aliase = []
        for i in indizes:
            for a in _doc_aliase(docs[i]):
                if a not in grup_aliase:
                    grup_aliase.append(a)
        grup_status = status_ids(grup_aliase)
        used_status |= grup_status
        gesehene_aliase.update(grup_aliase)

        # Neuester: frischer Kontakt zuerst, sonst juengstes Inventar.
        def _doc_rank(i):
            s = docs[i]
            alt = [status_zeilen[k].get("alter_s")
                   for k in _doc_status_ids(i)
                   if status_zeilen[k].get("alter_s") is not None]
            frisch = bool(alt) and min(alt) <= FRISCH_S
            if frisch:
                return (0, min(alt), -_inv_ts(s))
            return (1, 0.0, -_inv_ts(s))
        s = docs[min(indizes, key=_doc_rank)]
        z = bester_status(grup_status)
        hat_frisch = bool(z and z.get("alter_s") is not None
                          and z["alter_s"] <= FRISCH_S)
        # "Schluessel" ist die asset_id des Dokuments, nicht die Bruecke:
        # ein alter IP-Schluessel, waehrend das Asset laengst unter MAC
        # steht, ist kein aktuelles Asset.
        hat_asset = any(_alias_norm(docs[i].get("asset_id")) in asset_keys
                        for i in indizes)
        veraltet = not (hat_asset or hat_frisch)
        ip = s.get("asset_id")
        hn = s.get("hostname")
        ip_wert = str(s.get("ip") or "").strip()
        if not ip_wert and _ist_ip(s.get("asset_id")):
            ip_wert = str(s.get("asset_id"))
        zeilen.append({
            "asset": ip,
            "ip": ip_wert or None,
            "hostname": hn or "-",
            "os": s.get("os") or "-",
            "letzter": letzter_text(z),
            "events_24h": z.get("events_24h", 0) if z else 0,
            "inventar": _lokal(s.get("erfasst_am")),
            # Was der Agent gerade meldet, ist neuer als das Inventar von
            # heute frueh. Die Spalte soll den laufenden Stand zeigen.
            "agent_version": ((z or {}).get("agent_version")
                              or s.get("agent_version") or "-"),
            "inventar_grund": s.get("inventar_grund") or "",
            "alter_s": z.get("alter_s") if z else None,
            "hat_inventar": True,
            # Eine Meldung ohne System oder ohne Pakete ist leer -

            # nicht „noch nie". Datum und Zahlen stehen dabei.
            "paket_count": int(s.get("paket_count") or 0),
            "leer": (not str(s.get("os") or "").strip()
                     or int(s.get("paket_count") or 0) == 0),
            "inventar_tag": (_lokal(s.get("erfasst_am")) or "")[:6],
            "veraltet": veraltet,
            "aliase": sorted(grup_aliase),
            "asset_id_alt": ",".join(
                v for i in indizes
                for v in _alias_liste(docs[i].get("asset_id_alt"))),
        })

    # Rechner, die Ereignisse schicken, aber (noch) kein Inventar haben.
    for idx, z in enumerate(status_zeilen):
        if idx in used_status:
            continue
        aliase = _status_aliase(z)
        if set(aliase) & gesehene_aliase:
            continue
        ip = z.get("ip")
        if _bruecke(ip):
            continue
        if _gesperrt(ip, z.get("hostname")):
            continue
        gesehene_aliase.update(aliase)
        ip_fuer_link = (ip if _ist_ip(ip) else None) \
            or (z.get("asset_id") if _ist_ip(z.get("asset_id")) else None)
        zeilen.append({
            # ohne ip-Feld (alter Agent) zaehlt die Kennung.

            "asset": (ip if _ist_ip(ip) else None)
                      or (z.get("asset_id") if _ist_ip(z.get("asset_id")) else None),
            "ip": ip_fuer_link,
            "hostname": z.get("hostname") or (ip if not _ist_ip(ip) else "-"),
            "os": "-",
            "letzter": letzter_text(z),
            "events_24h": z.get("events_24h", 0),
            "inventar": None,
            "agent_version": z.get("agent_version") or "-",
            "inventar_grund": z.get("inventar_grund") or "",
            "alter_s": z.get("alter_s"),
            "hat_inventar": False,
            "paket_count": None,
            "leer": False,
            "inventar_tag": "",
            "veraltet": False,
            "aliase": aliase,
        })

    # brauchbare Meldungen oben, leere darunter, ohne Inventar zuletzt.

    def _rang(r):
        if r.get("veraltet"):
            return 3
        if r.get("hat_inventar") and not r.get("leer"):
            return 0
        if r.get("hat_inventar"):
            return 1
        return 2

    zeilen.sort(key=lambda r: (_rang(r), r["alter_s"] is None,
                               r["alter_s"] or 0))
    # GEMESSEN - gezaehlt wurde nur, wer Inventar geschickt hat. Ein

    # Agent, der Lebenszeichen sendet, aber (noch) kein Inventar, stand als
    # "kein Agent" in der Karte - bei 0 Hosts mit Agent. Jetzt zwei Zahlen:
    # `meldet` (Lebenszeichen mit Versionsnummer) und `mit_inventar`.
    def _meldet(r):
        if r.get("veraltet"):
            return False
        return str(r.get("agent_version") or "-").strip() not in ("", "-")

    meldet = len({(r["asset"] or r["hostname"]) for r in zeilen if _meldet(r)})
    meldet_asset = len({r["asset"] for r in zeilen
                        if r["asset"] and _meldet(r)})
    mit_inventar = len({(r["asset"] or r["hostname"]) for r in zeilen
                        if r["hat_inventar"] and not r.get("veraltet")})
    return {"zeilen": zeilen, "mit": meldet, "mit_inventar": mit_inventar,
            "gesamt": gesamt, "mit_asset": meldet_asset,
            "ohne": max(gesamt - meldet_asset, 0),
            "hinweis": None if verfuegbar() else HINWEIS_FEHLT}
