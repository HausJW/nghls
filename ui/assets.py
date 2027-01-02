# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Assets-Seite (Schritt 2)
Liste + Detail, read-only. DNS-Aktivität live aus ndr-dns.

Berücksichtigt Hermes' Vorab-Prüfung:
- network/vlan lückenhaft -> kein harter Filter, Option "ohne Netz"
- hostname/vendor sind keyword -> wildcard case_insensitive für Suche
- dns.unique_domains ist 0 -> nicht anzeigen
- DNS-Fenster ausweisen, nicht "24h" versprechen
- 6 Assets ohne Hostname -> Fallback auf IP
"""
import ipaddress
import os
import re
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import quote, urlencode

import requests
from fastapi import APIRouter, Request, Query, Form
import i18n
import cache
import host_events
import inventory
import lebenszeichen
import bestand
import schwachstellen
import overrides
import rollen as _rollen
import settings
import profiles
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

import intern

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

# Quellen-Partition (siehe Quellen_Partition.md):
#   intern  -> softflowd auf dem Proxmox-Host
#   extern  -> UDM
# Beide Indizes sind "ndr-flow"; getrennt wird ueber exporter_ip.
# aus der Umgebung statt aus dem Code.

# Zur Aufrufzeit lesen, damit A-148 ohne Neustart pruefbar ist.
def _exporter_intern():
    # aus den Quellen abgeleitet; die Einstellungen ueberschreiben nur.

    import exporter
    return exporter.rollen()["intern"]


def _exporter_extern():
    import exporter
    return exporter.rollen()["extern"]


router = APIRouter()

ASSET_INDEX = "ndr-assets"
DNS_INDEX = "ndr-dns"

# Woher kommen die Daten eines Assets? Eine Marke je Quelle, die

# wirklich Dokumente für diese IP hat.
QUELLEN_LABEL = {"agent": "Agent", "syslog": "Syslog", "proxmox": "Proxmox",
                 "adguard": "AdGuard", "unifi": "UniFi",
                 "fritzbox": "FRITZ!Box", "dns": "DNS"}


def _syslog_ips_berechnen():
    """IPs mit Syslog-Dokumenten der letzten 24 h."""
    ips = set()
    for feld in ("client_ip", "src_ip", "from_ip"):
        try:
            r = client.search(index="ndr-syslog", body={
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
                "aggs": {"i": {"terms": {"field": feld, "size": 1000}}}})
            ips |= {b["key"] for b in r["aggregations"]["i"]["buckets"]}
        except Exception:
            pass
    return ips


def _syslog_ips():
    """IPs, für die es Syslog-Dokumente gibt - 24 h, 60 s zwischengespeichert."""
    return cache.hole("assets_syslog_ips", 60, _syslog_ips_berechnen)


def _quelle_marks(sources, ip, syslog_ips):
    keys = [k for k in (sources or []) if k in QUELLEN_LABEL]
    if ip and ip in syslog_ips and "syslog" not in keys:
        keys.append("syslog")
    return [{"key": k, "label": QUELLEN_LABEL[k]} for k in keys]


def datenherkunft(ip, sources=None):
    """: je Quelle Dokumente und letzter Zeitstempel für diese IP."""

    if not ip or client is None:
        return []
    ziele = (
        ("agent", "ndr-host", ("asset_id", "ip")),
        ("syslog", "ndr-syslog", ("client_ip", "src_ip", "from_ip")),
        ("dns", "ndr-dns", ("client_ip",)),
        ("proxmox", "ndr-proxmox", ("ip",)),
    )
    out = []
    for key, index, felder in ziele:
        should = [{"term": {f: ip}} for f in felder]
        try:
            r = client.search(index=index, body={
                "size": 0, "track_total_hits": True,
                "query": {"bool": {"should": should,
                                   "minimum_should_match": 1}},
                "aggs": {"letzte": {"max": {"field": "@timestamp"}}}})
            n = int(r["hits"]["total"]["value"])
        except Exception:
            continue
        if not n:
            continue
        wert = ((r.get("aggregations") or {}).get("letzte") or {}).get(
            "value_as_string")
        out.append({"key": key, "label": QUELLEN_LABEL[key], "dokumente": n,
                    "zuletzt": _rel(wert) if wert else "-"})
    vorhanden = {x["key"] for x in out}
    # Proxmox-Gäste stehen im Inventar, ihr Index führt aber oft keine IP.
    for key in (sources or []):
        if key == "proxmox" and "proxmox" not in vorhanden:
            out.append({"key": "proxmox", "label": "Proxmox",
                        "dokumente": None, "zuletzt": "-"})
    return out

# Wird von main.py gesetzt
client: OpenSearch = None
templates = None
TZ = None


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _tz_name():
    try:
        return getattr(TZ, "key", str(TZ))
    except Exception:
        return None


def _to_local(iso_utc):
    """F-5: Alle Zeiten mit Offset ausweisen, konsistent zu Schritt 1."""
    if not iso_utc:
        return None
    try:
        dt = datetime.fromisoformat(iso_utc.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ).isoformat()
    except Exception:
        return iso_utc


def _hostev(ip, hostname):
    """ C: Host-Ereignisse. Das Zeitfeld kommt als UTC aus OpenSearch -

    die Seite zeigt sonst überall Ortszeit mit Offset."""
    h = host_events.letzte(ip, hostname)
    for z in h.get("zeilen", []):
        z["zeit"] = _to_local(z["zeit"])
    return h


def _zeit_kurz(iso):
    """2026-11-18T14:14:56+01:00 -> 18.11. 14:14 - die Zeile ist ein Block,
    keine Rohdatenansicht."""
    s = _to_local(iso)
    if not s:
        return ""
    try:
        return f"{s[8:10]}.{s[5:7]}. {s[11:16]}"
    except Exception:
        return s


def _bytes_h(n):
    """Bytes lesbar machen - 100114293 sagt niemandem etwas."""
    wert = float(n or 0)
    for einheit in ("B", "KB", "MB", "GB", "TB"):
        if wert < 1024 or einheit == "TB":
            return (f"{wert:.0f} {einheit}" if einheit == "B"
                    else f"{wert:.1f} {einheit}")
        wert /= 1024
    return f"{wert:.1f} TB"


def _ereignisse(ip, stunden=24, limit=5):
    """: was in den letzten 24 h auffiel - Zeit, Regel, Kurztext.


    Aus ndr-findings, nicht aus ndr-alerts: die Befunde sind das Ereignis,
    die Alarme die Zusammenfassung. Eine leere Liste heisst "nichts passiert"
    und wird als graue Zeile gezeigt, nicht als leerer Rahmen.
    """
    try:
        seit = (datetime.now(timezone.utc) - timedelta(hours=stunden)).isoformat()
        r = client.search(index="ndr-findings", body={
            "size": limit, "track_total_hits": True,
            "query": {"bool": {"filter": [
                schwachstellen._asset_query(ip),
                {"range": {"ts": {"gte": seit}}}]}},
            "sort": [{"ts": "desc"}],
            "_source": ["ts", "rule_id", "text", "weight"]})
        try:
            from cases import _klar_text, _regel_titel
            titel = _regel_titel()
        except Exception:
            titel = {}
            _klar_text = lambda t: t
        zeilen = [{
            "zeit": _zeit_kurz(h["_source"].get("ts")),
            "regel": titel.get(h["_source"].get("rule_id"))
                     or h["_source"].get("rule_id") or "-",
            "text": _klar_text(h["_source"].get("text") or ""),
        } for h in r["hits"]["hits"]]
        return {"zeilen": zeilen, "gesamt": r["hits"]["total"]["value"]}
    except Exception:
        return {"zeilen": [], "gesamt": 0, "fehler": True}


def _dns_window_berechnen():
    """Tatsächliches DNS-Fenster der letzten 24 h (lokal mit Offset)."""
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {"min": {"min": {"field": "@timestamp"}},
                     "max": {"max": {"field": "@timestamp"}}}})
        a = r["aggregations"]
        return {"from": _to_local(a["min"].get("value_as_string")),
                "to":   _to_local(a["max"].get("value_as_string")),
                "tz": _tz_name()}
    except Exception:
        return {"from": None, "to": None, "tz": _tz_name()}


def dns_window():
    """DNS-Fenster der letzten 24 h, 60 s zwischengespeichert."""
    return cache.hole("assets_dns_window", 60, _dns_window_berechnen)


def _dns_counts_berechnen():
    """DNS-Anfragen pro client_ip der letzten 24 h + blockierte."""
    out = {}
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {
                "by_client": {
                    "terms": {"field": "client_ip", "size": 500},
                    "aggs": {
                        "blocked": {"filter": {"term": {"blocked": True}}},
                    },
                }
            },
        })
        for b in r["aggregations"]["by_client"]["buckets"]:
            out[b["key"]] = {"queries": b["doc_count"],
                             "blocked": b["blocked"]["doc_count"]}
    except Exception:
        pass
    return out


def dns_counts():
    """DNS-Zaehler der letzten 24 h, 60 s zwischengespeichert."""
    return cache.hole("assets_dns_counts", 60, _dns_counts_berechnen)


def _risiko_map():
    """Neuestes Risikokonto je Asset - Grundlage fuer die Spalte und Sortierung.

    Eine Abfrage fuer die ganze Seite; die Konten sind schon berechnet
    (`ndr-risk`), hier wird nichts nachgerechnet.

    3.000 Dokumente zu lesen kostet 0,2 s. Zehn Sekunden Alter aendern an
    einer Risikospalte nichts, ersparen aber jeden Seitenwechsel.
    """
    return cache.hole("risiko_map", 300, _risiko_map_berechnen)


def _letztes_risiko(kennungen):
    """Neuestes Risikokonto fuer eine oder mehrere Kennungen (IP/MAC).

    `risk.hole()` fragt nur EINE Kennung ab. Fuer die Geraeteseite sind
    Konto, Profil und Findings aber unter verschiedenen Kennungen abgelegt;
    hier wird ueber alle gefragt und nach `ts` absteigend sortiert. Sonst
    konnte ein altes Konto mit hoeheren Punkten das aktuelle verdecken.
    """
    namen = sorted({str(k).strip() for k in (kennungen or [])
                    if str(k).strip()})
    if not namen:
        return None
    try:
        body = {
            "size": 1,
            "sort": [{"ts": "desc"}],
            "query": ({"term": {"asset_id": namen[0]}} if len(namen) == 1
                      else {"terms": {"asset_id": namen}}),
        }
        r = client.search(index="ndr-risk", body=body)
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def _risiko_map_berechnen():
    out = {}
    try:
        r = client.search(index="ndr-risk", body={
            "size": 3000, "sort": [{"ts": "desc"}],
            "_source": ["asset_id", "ts", "points", "level", "gedeckelt"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            aid = s.get("asset_id")
            if aid and aid not in out:
                stufe = s.get("level") or "-"
                out[aid] = {
                    "punkte": s.get("points"),
                    "gedeckelt": bool(s.get("gedeckelt")),
                    "stufe": {"hoch": "hoch", "warn": "mittel",
                              "achtung": "niedrig",
                              "ruhig": "ruhig"}.get(
                                  str(stufe).lower(), stufe)}
    except Exception:
        pass
    return out


def _looks_like_ip(value):
    """Wichtig: term auf ein ip-Feld mit ungültigem Wert lässt die ganze Query scheitern."""
    import ipaddress
    try:
        ipaddress.ip_address(value.strip())
        return True
    except Exception:
        return False


def _ist_oeffentlich(wert):
    """Öffentliche IP aus der Adresse selbst bestimmen, nicht aus einem Flag."""
    try:
        ia = ipaddress.ip_address(str(wert).strip())
        return bool(ia.is_global and not ia.is_private)
    except Exception:
        return False


def _tage_seit_sichtung(asset):
    """Zahl aus `praesenz.tage_seit_sichtung` - alte Dokumente können Text tragen."""
    try:
        return int((asset.get("praesenz") or {}).get("tage_seit_sichtung") or 0)
    except (TypeError, ValueError):
        return 0


OFFEN_WERTE = ["", "unknown", "unbekannt"]


def _offen_query():
    """: Rolle fehlt oder ist unbekannt - ein Zustand, kein Rollenwert."""

    return {"bool": {"should": [
        {"bool": {"must_not": [{"exists": {"field": "role"}}]}},
        {"terms": {"role": OFFEN_WERTE}}], "minimum_should_match": 1}}


def _dekorieren(hits):
    """Rolle und Netz fuer die Anzeige - mit Grund statt 'keine Angabe'."""
    try:
        import rollen as _r
    except Exception:
        return hits
    for a in hits:
        g = _r.gruppe(a.get("role"))
        a["rolle_offen"] = (g == "unbekannt")
        a["rolle_text"] = "" if a["rolle_offen"] else _r.beschriftung(
            a.get("role"))
        if not (str(a.get("netz") or "").strip()
                or str(a.get("network") or "").strip()):
            if not str(a.get("ip") or "").strip():
                a["netz_grund"] = i18n.t("assets.net.no_address")
            elif "unifi" not in (a.get("sources") or []):
                a["netz_grund"] = i18n.t("assets.net.no_unifi")
            else:
                a["netz_grund"] = i18n.t("assets.net.vlan_unknown")
    return hits


def _fritz_pc_info(a):
    """FRITZ!Box-Rest: Name PC-<MAC> wird lesbar, MAC bleibt darunter."""
    if (a or {}).get("hostname_override"):
        return None
    name = str((a or {}).get("hostname") or "").strip()
    mac = str((a or {}).get("mac") or "").strip().lower()
    if not mac or not re.fullmatch(r"PC(?:[-:_][0-9A-Fa-f]{2}){6}", name):
        return None
    teile = re.findall(r"([0-9A-Fa-f]{2})", name)
    if ":".join(x.lower() for x in teile) != mac:
        return None
    return {"mac": mac,
            "name": i18n.t("assets.fritz_pc_name"),
            "hinweis": i18n.t("assets.fritz_pc_hint")}


def load_assets(role=None, network=None, q=None, sort="dns", limit=200,
                zustand="aktiv", richtung="", neu=None, quelle=None):
    body = {"size": limit, "query": {"bool": {"must": []}}}
    must = body["query"]["bool"]["must"]
    # Teil-IP ("20.28") lässt sich auf einem ip-Feld nicht suchen: term braucht
    # die ganze Adresse, wildcard gibt es dort nicht. Deshalb wird der Begriff
    # unten in Python gegen ip/ip_alt geprüft - die Menge ist klein genug.
    teil_ip = bool(q) and re.fullmatch(r"[0-9.]{2,}", str(q).strip()) is not None
    if teil_ip:
        body["size"] = 1000

    if role and str(role).strip().lower() == "offen":
        # "offen" ist ein Zustand - Rolle fehlt oder ist unbekannt.

        # Ein Override mit Rolle nimmt das Geraet aus der Liste.
        must.append(_offen_query())
        ov = overrides.get_all()
        gesetzt = [ip for ip, v in ov.items() if v.get("role")]
        if gesetzt:
            must.append({"bool": {"must_not": {"terms": {"ip": gesetzt}}}})
        role = None
    if role:
        # `role` ist jetzt eine GRUPPE. Die Abfrage fragt weiter die

        # Feinrolle, aber mit der Liste der Feinrollen dieser Gruppe.
        try:
            import rollen as _rollen
            _fein = _rollen.feinrollen_je_gruppe().get(role)
            if _fein:
                role = _fein[0] if len(_fein) == 1 else _fein
        except Exception:
            pass
        # Rollen-Override gilt auch beim Filtern. Ein Gerät, dessen

        # angezeigte Rolle „server" ist, muss unter „server" erscheinen - auch
        # wenn die Discovery noch „hypervisor" im Index stehen hat.
        ov = overrides.get_all()
        ov_ips = [ip for ip, v in ov.items() if v.get("role") == role]
        weg = [ip for ip, v in ov.items() if v.get("role") != role]
        # eine oder mehrere Feinrollen (Gruppe -> Liste).

        if isinstance(role, list):
            sollte = [{"terms": {"role": role}}]
        else:
            sollte = [{"term": {"role": role}}]
        if ov_ips:
            sollte.append({"terms": {"ip": ov_ips}})
        must.append({"bool": {"should": sollte, "minimum_should_match": 1}})
        if weg:
            must.append({"bool": {"must_not": {"terms": {"ip": weg}}}})
    if network:
        if network == "__none__":
            must.append({"bool": {"must_not": {"exists": {"field": "network"}}}})
        else:
            must.append({"term": {"network": network}})

    # „nur Assets von Quelle X". Die Quellen stehen im Asset-Dokument;

    # Syslog und die DNS-Sicht werden nachgeladen und in Python gefiltert.
    if quelle in ("agent", "proxmox", "adguard", "unifi", "fritzbox"):
        must.append({"term": {"sources": quelle}})

    # nur Geräte, die in den letzten `neu` Stunden zum ersten Mal

    # gesehen wurden (Link von der Übersicht).
    if neu:
        try:
            stunden = max(1, min(168, int(neu)))
            must.append({"range": {"first_seen": {"gte": f"now-{stunden}h"}}})
        except (TypeError, ValueError):
            pass

    # Präsenz. Standard „aktiv" blendet Archiv und Schlaf aus - sonst

    # wirkt der Bestand größer, als er ist. Archiv gewinnt gegen alles.
    if zustand == "alle":
        pass
    elif zustand == "archiv":
        must.append({"term": {"archiviert": True}})
    elif zustand in ("schlaeft", "schläft", "schlaf"):
        must.append({"bool": {"must_not": {"term": {"archiviert": True}}}})
        must.append({"term": {"praesenz.zustand.keyword": "schlaeft"}})
    else:
        must.append({"bool": {"must_not": [
            {"term": {"archiviert": True}},
            {"term": {"praesenz.zustand.keyword": "schlaeft"}}]}})

    # Hermes-Fund 3: keyword-Felder brauchen wildcard, nicht match.
    # Zusatzfund: `term` auf ein `ip`-Feld wirft einen Fehler, wenn der Wert keine
    # gültige IP ist ("'Heimdall' is not an IP string literal") - und reißt dann die
    # GANZE Query mit. Deshalb: IP nur suchen, wenn der Begriff wie eine IP aussieht.
    if q and not teil_ip:
        should = [
            {"wildcard": {"hostname": {"value": f"*{q}*", "case_insensitive": True}}},
            {"wildcard": {"hostname_override": {"value": f"*{q}*", "case_insensitive": True}}},
            {"wildcard": {"vendor": {"value": f"*{q}*", "case_insensitive": True}}},
            {"wildcard": {"network": {"value": f"*{q}*", "case_insensitive": True}}},
        ]
        if _looks_like_ip(q):
            should.append({"term": {"ip": q}})
            # Befund IP-Wechsel: die alte Adresse steht in `ip_alt`. Ohne diese
            # Klausel findet die Suche ein Gerät nach seinem Umzug nicht mehr.
            should.append({"term": {"ip_alt": q}})
            # Die öffentliche Adresse der UDM ist ein eigenes Merkmal.
            should.append({"term": {"wan_ip": q}})
            should.append({"term": {"wan_ips": q}})
            should.append({"match": {"wan_ip": q}})
        must.append({"bool": {"should": should, "minimum_should_match": 1}})

    if not must:
        body["query"] = {"match_all": {}}

    try:
        r = client.search(index=ASSET_INDEX, body=body)
        hits = [h["_source"] for h in r["hits"]["hits"]]
        total = r["hits"]["total"]["value"]
    except Exception:
        return [], 0

    syslog_ips = _syslog_ips()
    if quelle == "syslog":
        hits = [a for a in hits if a.get("ip") in syslog_ips]
        total = len(hits)
    elif quelle == "nur_dns":
        hits = [a for a in hits
                if set(a.get("sources") or []) <= {"adguard"}
                and a.get("ip") not in syslog_ips]
        total = len(hits)

    dns = dns_counts()
    risiko = _risiko_map()
    try:
        import risk as _risk_alias
        _alias, _ = _risk_alias._alias_tabelle()
    except Exception:
        _alias = {}
    for a in hits:
        d = dns.get(a.get("ip"), {})
        a["dns_queries"] = d.get("queries", 0)
        a["dns_blocked"] = d.get("blocked", 0)
        # Das Konto steht unter dem Asset-Schluessel (bei MAC-Geraeten die
        # MAC), nicht unter der IP. Die IP bleibt als Rueckfall fuer alte
        # Konten.
        _rk = kern_geraete.kanonisch(a.get("asset_key") or a.get("ip"), _alias)
        a["risiko"] = (risiko.get(_rk)
                       or risiko.get(a.get("asset_key") or a.get("ip"))
                       or risiko.get(a.get("ip")))
        # Fallback wenn kein Hostname. : `hostname_override` gewinnt.

        if not (a.get("hostname_override") or a.get("hostname")):
            a["display_name"] = a.get("ip", "?")
        else:
            a["display_name"] = a.get("hostname_override") or a["hostname"]
        _fpi = _fritz_pc_info(a)
        if _fpi:
            a["display_name"] = _fpi["name"]
            a["fritz_pc_mac"] = _fpi["mac"]
            a["fritz_pc_hinweis"] = _fpi["hinweis"]
        # Öffentliche Adresse(n) getrennt von den internen Adressen.
        _wans = []
        if a.get("wan_ip"):
            _wans.append(str(a.get("wan_ip")))
        for _w in (a.get("wan_ips") or []):
            if _w and str(_w) not in _wans:
                _wans.append(str(_w))
        a["wan_ips_liste"] = _wans
        a["wan_ip_text"] = ", ".join(_wans)
        a["wan_ip_label"] = ("Öffentliche IP" if any(_ist_oeffentlich(w)
                                                       for w in _wans)
                             else "WAN-Adresse") if _wans else ""
        # Agent-Ampel auch in der Liste (gleiche Regel wie im Kopf).

        a["agent"] = agent_status(a)
        # Quellenmarken und die Kennzeichnung „nur DNS-Sicht".

        a["quellen_liste"] = _quelle_marks(a.get("sources"), a.get("ip"),
                                           syslog_ips)
        a["nur_dns"] = (set(a.get("sources") or []) <= {"adguard"}
                        and a.get("ip") not in syslog_ips)
        # wann und von wem archiviert - in der Zeile sichtbar.

        a["archiv_text"] = _datum(a.get("archiviert_am")) if a.get("archiviert") else None
        # Schlüssel für Links - Geräte ohne IP gibt es nur unter

        # diesem Wert (MAC).
        a["key"] = kern_geraete.asset_schluessel(a)
        # Marke „neu" für Geräte der letzten sieben Tage.

        try:
            _fs = datetime.fromisoformat(
                str(a.get("first_seen") or "").replace("Z", "+00:00"))
            if _fs.tzinfo is None:
                _fs = _fs.replace(tzinfo=timezone.utc)
            a["ist_neu"] = (datetime.now(timezone.utc) - _fs).days < 7
        except (TypeError, ValueError):
            a["ist_neu"] = False

    # Rolle wie auf der Detailseite - Override gewinnt gegen Discovery.

    overrides.apply_to(hits)

    if teil_ip:
        begriff = str(q).strip()
        gefiltert = []
        for a in hits:
            alt = kern_geraete.alias_werte(a, "ip_alt")
            if (begriff in str(a.get("ip") or "")
                    or begriff in str(a.get("display_name") or "")
                    or any(begriff in str(x) for x in alt)):
                gefiltert.append(a)
        hits = gefiltert
        total = len(hits)

    richtung = str(richtung or "").strip().lower()
    if richtung not in ("asc", "desc"):
        richtung = {"dns": "desc", "risiko": "desc"}.get(sort, "asc")
    ab = richtung == "desc"

    if sort == "dns":
        hits.sort(key=lambda x: x.get("dns_queries", 0), reverse=ab)
    elif sort == "name":
        hits.sort(key=lambda x: str(x.get("display_name", "")).lower(),
                  reverse=ab)
    elif sort == "ip":
        import ipaddress
        def ipkey(x):
            # GEMESSEN - `ipaddress` vergleicht IPv4 nicht mit IPv6

            # ("are not of the same version"), die Seite antwortete mit 500,
            # sobald eine `fe80::`-Zeile in der Liste stand. Erst die Familie,
            # dann die Zahl: (4, ...) vor (6, ...), Unlesbares ans Ende.
            try:
                a = ipaddress.ip_address(x.get("ip"))
            except Exception:
                return (9, 0)
            return (a.version, int(a))
        hits.sort(key=ipkey, reverse=ab)
    elif sort == "role":
        # Geraete ohne Rolle stehen am Ende, nicht unter "U".

        import rollen as _rollen
        mit = [x for x in hits
               if _rollen.gruppe(x.get("role")) != "unbekannt"]
        ohne = [x for x in hits
                if _rollen.gruppe(x.get("role")) == "unbekannt"]
        mit.sort(key=lambda x: (_rollen.gruppe(x.get("role")),
                                str(x.get("role", ""))), reverse=ab)
        hits = mit + ohne
    elif sort == "risiko":
        # „alle Assets" soll dort anfangen, wo es weh tut. Ohne Konto

        # (noch nicht bewertet) ans Ende, in beide Richtungen.
        mit, ohne = [], []
        for x in hits:
            r = x.get("risiko") or {}
            (mit if r.get("punkte") is not None else ohne).append(x)
        mit.sort(key=lambda x: float((x.get("risiko") or {}).get("punkte") or 0),
                 reverse=ab)
        hits = mit + ohne
    elif sort == "praesenz":
        # online zuerst, dann die, die lange nicht gesehen wurden.

        # Ohne Präsenzdaten und Archivierte stehen am Ende - in beide Richtungen.
        mit, ohne = [], []
        for x in hits:
            p = x.get("praesenz") or {}
            if x.get("archiviert") or p.get("tage_seit_sichtung") is None:
                ohne.append(x)
            else:
                mit.append(x)
        mit.sort(key=lambda x: (
            0 if (x.get("praesenz") or {}).get("online") else 1,
            _tage_seit_sichtung(x)), reverse=ab)
        hits = mit + ohne
    elif sort == "netz":
        # Netzname alphabetisch. Ohne Netz ans Ende - in beide Richtungen.

        mit = [x for x in hits if str(x.get("network") or "").strip()]
        ohne = [x for x in hits if not str(x.get("network") or "").strip()]
        mit.sort(key=lambda x: str(x.get("network")).lower(), reverse=ab)
        hits = mit + ohne

    hits = hits[:limit]
    # Anzeigetext je Asset. `role` bleibt die Feinrolle -

    # risk.py, berichte.py und detector.py lesen sie unveraendert.
    _dekorieren(hits)

    return hits, total


def facet_gruppen():
    """: die sechs Gruppen mit Anzahl, statt 23 Feinrollen.


    Zaehlt jedes Asset genau einmal - ueber `rollen.gruppe()`, nicht ueber
    eine Aggregation auf `role` (sonst haette man 23 Eintraege).
    """
    try:
        import rollen as _rollen
        r = client.search(index=ASSET_INDEX, body={
            "size": 3000, "_source": ["role", "ip"]})
        assets = [h["_source"] for h in r["hits"]["hits"]]
        z = _rollen.zaehle(assets)
        ov = overrides.get_all()
        gesetzt = {ip for ip, v in ov.items() if v.get("role")}
        offen = sum(1 for a in assets
                    if _rollen.gruppe(a.get("role")) == "unbekannt"
                    and str(a.get("ip") or "") not in gesetzt)
        aus = [(g, _rollen.anzeige(g), n) for g, n in
               ((g, z.get(g, 0)) for g in _rollen.GRUPPEN) if n]
        if offen:
            aus.append(("offen", i18n.t("assets.role_open"), offen))
        return aus
    except Exception:
        return []


def facet_values(field):
    """Verfügbare Werte für ein Feld, inkl. Anzahl."""
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 0,
            "aggs": {"v": {"terms": {"field": field, "size": 30},
                           "aggs": {"__missing": {"missing": {"field": field}}}}}})
        buckets = [(b["key"], b["doc_count"]) for b in r["aggregations"]["v"]["buckets"]]
        return buckets
    except Exception:
        return []


def missing_count(field):
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 0, "query": {"bool": {"must_not": {"exists": {"field": field}}}}})
        return r["hits"]["total"]["value"]
    except Exception:
        return 0


def _neu_7():
    """: Geräte der letzten sieben Tage, ohne archivierte."""

    try:
        r = client.count(index=ASSET_INDEX, body={
            "query": {"bool": {
                "filter": [{"range": {"first_seen": {"gte": "now-7d"}}}],
                "must_not": [{"term": {"archiviert": True}}]}}})
        return int(r["count"])
    except Exception:
        return 0


@router.get("/assets", response_class=HTMLResponse)
def assets_page(request: Request,
                 role: Optional[str] = None,
                 network: Optional[str] = None,
                 q: Optional[str] = None,
                 sort: str = "dns",
                 dir: str = "",
                 zustand: str = "aktiv",
                 neu: int = 0,
                 quelle: Optional[str] = None,
                 entfernt_text: str = "",
                 hinweis: str = ""):
    try:
        assets, total = load_assets(role=role, network=network, q=q, sort=sort,
                                    zustand=zustand, richtung=dir, neu=neu,
                                    quelle=quelle)
        # sechs Gruppen statt 23 Feinrollen. `facet_gruppen()`

        # zaehlt ueber rollen.gruppe(), jedes Asset genau einmal.
        roles = facet_gruppen()
        ohne_rolle = next((n for k, _a, n in roles if k == "offen"), 0)
        networks = facet_values("network")
        win = dns_window()
        no_net = missing_count("network")
        bestand_zahlen = bestand.zahlen()
        if (not any((role, network, q, neu, quelle))
                and str(zustand or "aktiv") == "aktiv"
                and bestand_zahlen.get("aktiv") is not None):
            total = bestand_zahlen["aktiv"]
        # archivierte Geräte, die noch senden + Herkunft je Archiv.

        archiv_aktiv = _archiv_aktiv()
        try:
            herk = _archiv_audit()
        except Exception:
            herk = {}
        for a in assets:
            if a.get("archiviert"):
                a["archiv_herkunft"] = herk.get(a.get("ip"))
        richtung = str(dir or "").strip().lower()
        if richtung not in ("asc", "desc"):
            richtung = {"dns": "desc", "risiko": "desc"}.get(sort, "asc")
        basis = {k: v for k, v in (("q", q), ("role", role),
                                   ("network", network), ("zustand", zustand),
                                   ("neu", neu or ""), ("quelle", quelle))
                 if v}
        return templates.TemplateResponse("assets.html", {
            "request": request,
            "assets": assets,
            "total": total,
            "shown": len(assets),
            "bestand": bestand_zahlen,
            "roles": roles,
            "networks": networks,
            "no_net": no_net,
            "sel_role": role or "",
            "ohne_rolle": ohne_rolle,
            "sel_network": network or "",
            "q": q or "",
            "sort": sort,
            "dir": richtung,
            "qs_basis": urlencode(basis),
            "sel_zustand": zustand or "aktiv",
            "sel_neu": neu or 0,
            # Filter nach Datenquelle.

            "sel_quelle": quelle or "",
            "quellen_auswahl": [
                ("agent", "Agent"), ("syslog", "Syslog"),
                ("proxmox", "Proxmox"), ("adguard", "AdGuard/DNS"),
                ("nur_dns", "nur DNS-Sicht")],
            # Zahl der neuen Geräte (7 Tage) für die Zeile über der Liste.

            "neu7": _neu_7(),
            "hinweis": hinweis,
            # "entfernt: <name> (<ip>), n Dokumente"

            "entfernt_text": entfernt_text,
            "archiv_aktiv": archiv_aktiv,
            "dns_window": win,
        })
    except (OSConnError, TransportError):
        return HTMLResponse(
            "<h1>OpenSearch nicht erreichbar</h1><p>Assets können nicht geladen werden.</p>",
            status_code=503)


@router.get("/api/assets")
def api_assets(role: Optional[str] = None, network: Optional[str] = None,
               q: Optional[str] = None, sort: str = "dns", limit: int = 200,
               zustand: str = "aktiv", dir: str = ""):
    """F-4/A-32: Vertrag wie im Auftrag - items + window."""
    items, total = load_assets(role=role, network=network, q=q, sort=sort,
                               limit=limit, zustand=zustand, richtung=dir)
    return {"total": total, "shown": len(items),
            "window": dns_window(), "items": items}


def _dauer(h):
    if h < 1:
        return i18n.t("agent.just_now")
    if h < 48:
        return i18n.t("agent.hours_ago", n=int(h))
    return i18n.t("agent.days_ago", n=int(h // 24))


def agent_status(asset, jetzt=None):
    """/Nachtrag: Agent meldet sich? Und ist das Geraet ueberhaupt da?


    gruen   Agent juenger als 26 h
    grau    Agent schweigt UND Geraet ist offline   -> "Geraet aus"
    rot     Agent schweigt UND Geraet ist online    -> "Agent pruefen"
    None    kein Agent bekannt (dann keine Ampel: die meisten Geraete haben keinen)

    Ohne diese Unterscheidung sieht "PC aus" wie "Agent kaputt" aus - daran
    waere der 401-Fehler fast unbemerkt geblieben.
    """
    roh = ((asset or {}).get("quellen") or {}).get("agent")
    if not roh:
        return None
    try:
        t = datetime.fromisoformat(str(roh).replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    jetzt = jetzt or datetime.now(timezone.utc)
    h = max(0.0, (jetzt - t).total_seconds() / 3600)
    dauer = _dauer(h)
    if h < 26:
        return {"zustand": "gruen", "stunden": round(h, 1),
                "text": i18n.t("agent.text", dauer=dauer),
                "kurz": i18n.t("agent.short", dauer=dauer)}
    online = ((asset or {}).get("praesenz") or {}).get("online")
    if online is False:
        return {"zustand": "grau", "stunden": round(h, 1),
                "text": i18n.t("agent.text_off", dauer=dauer),
                "kurz": i18n.t("agent.short_off")}
    if online is True:
        return {"zustand": "rot", "stunden": round(h, 1),
                "text": i18n.t("agent.text_online", dauer=dauer),
                "kurz": i18n.t("agent.short_check")}
    return {"zustand": "rot", "stunden": round(h, 1),
            "text": i18n.t("agent.text_unknown", dauer=dauer),
            "kurz": i18n.t("agent.short_check")}


def _datum(iso):
    """: „19.11. 19:45" in der Zeitzone des Hauses."""

    if not iso:
        return None
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(TZ).strftime("%d.%m. %H:%M") if TZ else d.strftime("%d.%m. %H:%M")
    except (TypeError, ValueError):
        return str(iso)[:16]


# Ab wann gilt ein Geraet als veraltet?

#
# GEMESSEN: Ein Asset ohne Meldung verschwand nicht aus der Liste - es
# stand mit seinem alten last_seen weiter da, als waere nichts. Wer nach
# einem ausgefallenen AP oder einem abgeschalteten DNS-Host sucht, sieht
# dann genau das nicht.
#
# Die Schwelle ist an der Quelle orientiert, nicht an einer runden Zahl:
# der laengste Sammeltakt ist 6 Stunden (T124_TAKT_S), der Discovery-Lauf
# 5 Minuten. 24 Stunden sind die Grenze, ab der ein Geraet mit Sicherheit
# ueber mehrere volle Takte nichts gemeldet hat. Dieselbe Zahl nutzt
# system.py fuer den CVE-Feed.
VERALTET_S = 24 * 3600


def _veraltet(iso):
    """True, wenn der Beleg aelter als VERALTET_S ist. None ohne Beleg."""
    if not iso:
        return None
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - d).total_seconds() > VERALTET_S


def _rel(iso):
    """: aus einem Zeitstempel eine Aussage machen - „vor 3 Tagen (13.11.)"."""

    if not iso:
        return "-"
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return str(iso)[:19]
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    s = max(0, int((datetime.now(timezone.utc) - d).total_seconds()))
    if s < 90:
        rel = i18n.t("rel.just_now")
    elif s < 3600:
        n = s // 60
        rel = i18n.t("rel.minute", n=n) if n == 1 else i18n.t("rel.minutes", n=n)
    elif s < 86400:
        n = s // 3600
        rel = i18n.t("rel.hour", n=n) if n == 1 else i18n.t("rel.hours", n=n)
    else:
        n = s // 86400
        rel = i18n.t("rel.day", n=n) if n == 1 else i18n.t("rel.days", n=n)
    tag = d.astimezone(TZ).strftime("%d.%m.") if TZ else d.strftime("%d.%m.")
    return i18n.t("rel.with_tag", rel=rel, tag=tag)


def _baseline_kopf(b):
    """: relative Zeit und „älter als 24 h" für die Baseline-Karte."""

    if not b:
        return "-", False
    rel = _rel(b.get("computed_at"))
    alt = False
    try:
        t = datetime.fromisoformat(str(b.get("computed_at")).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        alt = (datetime.now(timezone.utc) - t).total_seconds() > 86400
    except ValueError:
        pass
    return rel, alt


def build_asset_detail(ip):
    """F-4/A-31: Eine Quelle für HTML und API - was die Seite zeigt, liefert die API.
    Gibt None zurück, wenn das Asset nicht existiert."""
    try:
        schluessel = str(ip or "").strip()
        sollte = []
        if _looks_like_ip(schluessel):
            sollte.append({"term": {"ip": schluessel}})
        # Auch die oeffentliche Adresse der UDM oeffnet die Geraeteseite.
        sollte += [
            {"term": {"wan_ip": schluessel}},
            {"term": {"wan_ips": schluessel}},
            {"term": {"asset_key": schluessel}},
            {"ids": {"values": [schluessel]}},
            {"term": {"mac": schluessel.lower()}},
        ]
        r = client.search(index=ASSET_INDEX, body={"size": 1, "query": {
            "bool": {"should": sollte, "minimum_should_match": 1}}})
        hits = r["hits"]["hits"]
        if not hits:
            return None
        asset = hits[0]["_source"]
        ip = asset.get("ip") or ip
    except Exception:
        return None

    # DNS: Aggregation, nicht das (oft leere) Objekt aus dem Asset-Dokument
    dns = {"total": 0, "blocked": 0, "unique": 0, "top": []}
    try:
        d = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"term": {"client_ip": ip}},
            "aggs": {
                "blocked": {"filter": {"term": {"blocked": True}}},
                "doms": {"terms": {"field": "domain", "size": 50}},
                # F-55: "verschiedene Domains" ist die KARDINALITÄT, nicht die
                # Länge der auf 50 gekappten Anzeigeliste. Dieselbe Falle wie
                # A-43 in baseline.py - hier stand bei 13 von 90 Assets "50",
                # tatsächlich bis zu 720.
                "uniq": {"cardinality": {"field": "domain"}},
            },
        })
        dns["total"] = d["hits"]["total"]["value"]
        dns["blocked"] = d["aggregations"]["blocked"]["doc_count"]
        dns["top"] = [{"domain": b["key"], "queries": b["doc_count"]}
                      for b in d["aggregations"]["doms"]["buckets"][:15]]
        dns["unique"] = int(d["aggregations"]["uniq"]["value"] or 0)
    except Exception:
        pass

    # Flow-Partner mit Bytes, intern/extern getrennt und nach Bytes sortiert
    partners = {"internal": [], "external": []}
    flow_bytes_total = 0
    flow_conn_total = 0
    try:
        int_exp = _exporter_intern()
        ext_exp = _exporter_extern()
        for field_self, field_peer, field_port, richtung in [
                ("src_ip", "dst_ip", "dst_port", "send"),
                ("dst_ip", "src_ip", "src_port", "recv")]:
            # Ein Ziel im Internet nur einmal, und zwar als "aussen":
            # interne Ziele nur vom internen Exporter, externe nur vom
            # externen Exporter. Senden/Empfangen getrennt halten.
            peer_int = [{"term": {field_peer: c}}
                        for c in profiles._interne_cidrs()]
            int_filter = ({"bool": {
                "filter": [{"terms": {"exporter_ip": int_exp}}],
                "should": peer_int, "minimum_should_match": 1}}
                if int_exp and peer_int else {"match_none": {}})
            ext_filter = ({"bool": {
                "filter": [{"terms": {"exporter_ip": ext_exp}}],
                "must_not": peer_int}} if ext_exp else {"match_none": {}})
            f = client.search(index="ndr-flow", body={
                "size": 0,
                "query": {"bool": {"must": [
                    {"term": {field_self: ip}},
                    {"terms": {"exporter_ip": int_exp + ext_exp}},
                ]}},
                "aggs": {
                    "intern": {
                        "filter": int_filter,
                        "aggs": {"peers": {
                            "terms": {"field": field_peer, "size": 40},
                            "aggs": {"bytes": {"sum": {"field": "bytes"}},
                                     "ports": {"terms": {"field": field_port, "size": 1}}},
                        }},
                    },
                    "extern": {
                        "filter": ext_filter,
                        "aggs": {"peers": {
                            "terms": {"field": field_peer, "size": 40},
                            "aggs": {"bytes": {"sum": {"field": "bytes"}},
                                     "ports": {"terms": {"field": field_port, "size": 1}}},
                        }},
                    },
                },
            })
            def _port(b):
                treffer = b["ports"]["buckets"]
                return treffer[0]["key"] if treffer else None

            for b in f["aggregations"]["intern"]["peers"]["buckets"]:
                peer = b["key"]
                if peer == ip:
                    continue
                partners["internal"].append({
                    "ip": peer, "connections": b["doc_count"],
                    "bytes": int(b["bytes"]["value"] or 0), "port": _port(b),
                    "richtung": richtung})
            for b in f["aggregations"]["extern"]["peers"]["buckets"]:
                peer = b["key"]
                if peer == ip:
                    continue
                partners["external"].append({
                    "ip": peer, "connections": b["doc_count"],
                    "bytes": int(b["bytes"]["value"] or 0), "port": _port(b),
                    "richtung": richtung})
    except Exception:
        pass

    for key in partners:
        merged = {}
        for e in partners[key]:
            m = merged.setdefault(e["ip"], {
                "ip": e["ip"], "bytes": 0, "connections": 0,
                "send_bytes": 0, "recv_bytes": 0,
                "send_connections": 0, "recv_connections": 0,
                "port": None, "_port_bytes": -1})
            if e.get("richtung") == "send":
                m["send_bytes"] += e["bytes"]
                m["send_connections"] += e["connections"]
            else:
                m["recv_bytes"] += e["bytes"]
                m["recv_connections"] += e["connections"]
            m["bytes"] += e["bytes"]
            m["connections"] += e["connections"]
            # Der Port des groessten Teilflusses ist der, den ein Mensch meint.
            if e.get("port") is not None and e["bytes"] > m["_port_bytes"]:
                m["port"] = e["port"]
                m["_port_bytes"] = e["bytes"]
        for m in merged.values():
            m.pop("_port_bytes", None)
            m["bytes_out"] = m["send_bytes"]
            m["bytes_in"] = m["recv_bytes"]
        partners[key] = sorted(merged.values(), key=lambda x: x["bytes"], reverse=True)[:15]
        flow_bytes_total += sum(x["bytes"] for x in partners[key])
        flow_conn_total += sum(x["connections"] for x in partners[key])

    # die fuenf staerksten Gegenstellen fuer den Block "Mit wem spricht es".
    # Ein Internetziel erscheint genau einmal, als "aussen".
    partner_top = []
    gesehen = set()
    for key, richtung in (("external", "außen"), ("internal", "innen")):
        for p in partners[key]:
            if p["ip"] in gesehen:
                continue
            gesehen.add(p["ip"])
            partner_top.append({**p, "richtung": richtung,
                                "bytes_h": _bytes_h(p["bytes"]),
                                "send_bytes_h": _bytes_h(p["send_bytes"]),
                                "recv_bytes_h": _bytes_h(p["recv_bytes"])})
    partner_top.sort(key=lambda x: x["bytes"], reverse=True)
    partner_top = partner_top[:5]

    # Letzte Ereignisse für dieses Asset (F-4: `recent`)
    recent = {"dns": [], "syslog": []}
    try:
        # F-7: 20 statt 5 Einträge, plus status/reason/answer
        rr = client.search(index=DNS_INDEX, body={
            "size": 20, "query": {"term": {"client_ip": ip}},
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "domain", "qtype", "blocked",
                        "status", "reason", "answer", "upstream"],
        })
        recent["dns"] = [{
            "t": _to_local(h["_source"].get("@timestamp")),
            "domain": h["_source"].get("domain"),
            "qtype": h["_source"].get("qtype"),
            "blocked": h["_source"].get("blocked"),
            "status": h["_source"].get("status"),
            "reason": h["_source"].get("reason"),
            "answer": h["_source"].get("answer"),
            "upstream": h["_source"].get("upstream"),
        } for h in rr["hits"]["hits"]]
    except Exception:
        pass

    # Rollen-Override anwenden (erster Schreibzugriff, siehe overrides.py)
    ov = overrides.get(asset.get("ip"))
    if ov:
        asset["role_auto"] = asset.get("role")
        asset["role"] = ov["role"]
        asset["role_overridden"] = True
        asset["role_changed_at"] = ov["changed_at"]
        asset["role_note"] = ov.get("note")

    # Anzeigename mit Fallback. : ein eigener Name schlägt jede Quelle.

    display = (asset.get("hostname_override") or asset.get("hostname")
               or asset.get("ip"))
    _fpi = _fritz_pc_info(asset)
    if _fpi:
        display = _fpi["name"]
    _wan = []
    if asset.get("wan_ip"):
        _wan.append(str(asset.get("wan_ip")))
    for _w in (asset.get("wan_ips") or []):
        if _w and str(_w) not in _wan:
            _wan.append(str(_w))

    return {
        "asset": asset,
        "display_name": display,
        "fritz_pc_mac": (_fpi or {}).get("mac") or "",
        "fritz_pc_hinweis": (_fpi or {}).get("hinweis") or "",
        "wan_ips_liste": _wan,
        "wan_ip_text": ", ".join(_wan),
        "wan_ip_label": ("Öffentliche IP" if any(_ist_oeffentlich(w)
                                                   for w in _wan)
                         else "WAN-Adresse") if _wan else "",
        "wan_ip_verlauf": asset.get("wan_ip_verlauf") or [],
        "wan_ip_hinweis": asset.get("wan_ip_hinweis") or "",
        "dns": dns,
        "flow": {"partners": partners, "bytes": flow_bytes_total,
                 "connections": flow_conn_total},
        "recent": recent,
        "window": dns_window(),
        # die drei Bloecke - je hoechstens fuenf Zeilen.

        "partner_top": partner_top,
        "ereignisse": _ereignisse(ip),
        "verwundbar": schwachstellen.top(ip),
        # was in den letzten 30 Tagen zuging - bevor es aus der

        # Anzeige verschwindet.
        "geschlossen": schwachstellen.geschlossen(ip),
        "agent": agent_status(asset),
        # „Daten von" - Quellen mit Dokumenten und letztem Eingang.

        "daten_von": datenherkunft(ip, asset.get("sources")),
    }


def _software_funde(ip, inventar):
    """: offene Funde je Paket UND Fassung für den Software-Tab.


    Nur offene Funde (`schwachstellen.LIST_CLOSED` zählt nicht), und nur die
    Fassung, die im Fund steht - der Paketname allein wäre falsch. Kein
    Fund heißt: kein Eintrag; die Vorlage lässt die Zelle leer, „0" sähe
    wie „geprüft" aus.
    """
    if not ip or not inventar or not inventar.get("vorhanden"):
        return
    try:
        r = client.search(index="ndr-schwachstellen", body={
            "size": 5000, "_source": ["paket", "version"],
            "query": {"bool": {"filter": [
                schwachstellen._asset_query(ip),
                {"bool": {"must_not": [{"terms": {
                    "status": list(schwachstellen.LIST_CLOSED) + ["behoben"]}}]}}]}}})
    except Exception:
        return
    zaehler = {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        version = str(s.get("version") or "")
        # ein Fund kann mehrere Pakete nennen („a, b (+2)").

        for name in schwachstellen.paket_namen(s.get("paket")):
            k = (name, version)
            zaehler[k] = zaehler.get(k, 0) + 1
    for p in inventar.get("pakete") or []:
        p["funde"] = zaehler.get((str(p.get("name") or ""),
                                  str(p.get("version") or "")), 0)


@router.get("/assets/{ip}", response_class=HTMLResponse)
def asset_detail(request: Request, ip: str, seite: int = 1,
                 quelle: str = "", nur_kev: int = 0, tab: str = ""):
    try:
        d = build_asset_detail(ip)
        if d is None:
            # Links aus der Agentenseite nennen den Asset-Schluessel (MAC);
            # die Seite sucht ueber die IP. Deshalb einmal aufloesen und
            # auf die IP-Adresse umleiten.
            ziel = ""
            try:
                rr = client.search(index=ASSET_INDEX, body={
                    "size": 1, "query": {"bool": {"should": [
                        {"ids": {"values": [ip]}},
                        {"term": {"asset_key": ip}},
                        {"term": {"mac": ip}}],
                        "minimum_should_match": 1}}})
                hh = rr["hits"]["hits"]
                if hh:
                    ziel = str((hh[0]["_source"] or {}).get("ip") or "")
            except Exception:
                ziel = ""
            if ziel and ziel != ip:
                return RedirectResponse(f"/assets/{quote(ziel)}",
                                        status_code=302)
            return HTMLResponse("<h1>Asset nicht gefunden</h1>", status_code=404)
        # Baseline mitladen (Schritt 4)
        b = None
        try:
            br = client.search(index="ndr-baseline", body={
                "size": 1, "query": {"term": {"asset_ip": ip}}})
            if br["hits"]["hits"]:
                b = br["hits"]["hits"][0]["_source"]
        except Exception:
            pass
        b_rel, b_alt = _baseline_kopf(b)

        # /: Risikokonto mit Exposition (ein Wert, eine Begruendung).

        risk_key = ip
        try:
            import risk as _risk
            # Das Konto steht unter dem Asset-Schluessel (bei MAC-Geraeten
            # die MAC), die Seite kennt nur die IP. Alle Kennungen fragen
            # und das NEUESTE Konto nach `ts` nehmen - nicht irgendeines.
            kennungen = [ip]
            try:
                _, namen = _risk.kennungen(ip, client)
                kennungen = sorted({str(n).strip() for n in (namen or [])
                                    if str(n).strip()}) or kennungen
            except Exception:
                pass
            risk_key = _risk.schluessel(ip) or ip
            kennungen = sorted(set(kennungen) | {risk_key, ip})
            risiko = _letztes_risiko(kennungen) or _risk.hole(risk_key)
            if isinstance(risiko, dict):
                risiko["level_de"] = {
                    "hoch": "hoch", "warn": "mittel",
                    "achtung": "niedrig", "ruhig": "ruhig",
                }.get(str(risiko.get("level") or "").lower(),
                      str(risiko.get("level") or ""))
            # der eine Satz, deterministisch aus den Belegen.

            satz = _risk.satz(risiko)
        except Exception:
            risiko, satz = None, ""

        # der Reiter "Verlauf" braucht die Punktekurve, sonst kostet

        # jede Seite eine unnoetige Abfrage.
        verlauf = []
        if tab == "verlauf":
            try:
                import risk as _riskmod
                verlauf = list(reversed(_riskmod.verlauf(risk_key, tage=7)))[:12]
            except Exception:
                verlauf = []

        herz_map = lebenszeichen.alle(client)["map"]
        herz = (herz_map.get(ip) or herz_map.get(d["asset"].get("hostname"))
                or lebenszeichen._leer())
        # Funde je Paket und Fassung für den Software-Tab.

        inventar = inventory.letzte(ip, d["asset"].get("hostname"))
        _software_funde(ip, inventar)
        return templates.TemplateResponse("asset_detail.html", {
            "request": request, "ip": ip, "tab": tab, "herz": herz,
            "a": d["asset"], "display_name": d["display_name"],
            "fritz_pc_mac": d.get("fritz_pc_mac"),
            "fritz_pc_hinweis": d.get("fritz_pc_hinweis"),
            "wan_ips_liste": d.get("wan_ips_liste"),
            "wan_ip_text": d.get("wan_ip_text"),
            "wan_ip_label": d.get("wan_ip_label"),
            "wan_ip_verlauf": d.get("wan_ip_verlauf"),
            "wan_ip_hinweis": d.get("wan_ip_hinweis"),
            "risiko": risiko, "satz": satz, "verlauf": verlauf,
            # offene Ports stehen laengst im Inventar, wurden aber

            # nie angezeigt. Ein Agent auf dem Host sieht sie ohne Portscan.
            "ports": (inventar or {}).get("ports") or [],
            # Datum UND Quelle daneben. "zuletzt gesehen: UniFi,

            # 09:41" sagt, wem man glaubt - "vor 5 Minuten" allein nicht.
            "zuletzt_rel": _rel(d["asset"].get("last_seen") or d["asset"].get("updated_at")),
            "zuletzt_quelle": d["asset"].get("last_seen_quelle"),
            # Alter UND ein ausdrueckliches "veraltet". Die relative

            # Angabe allein ("vor 3 Tagen") wird ueberlesen.
            "asset_veraltet": _veraltet(d["asset"].get("last_seen")
                                        or d["asset"].get("updated_at")),
            "dns": d["dns"], "flow": d["flow"], "recent": d["recent"],
            "window": d["window"], "b": b, "b_rel": b_rel, "b_alt": b_alt,
            # die drei Bloecke

            "ereignisse": d["ereignisse"], "verwundbar": d["verwundbar"],
            "partner_top": d["partner_top"], "agent": d["agent"],
            # „Daten von" - welche Quelle liefert Dokumente?

            "daten_von": d["daten_von"],
            # Ohne Sitzung keinen Entfernen-Knopf anbieten.

            "darf_entfernen": bool(getattr(request.state, "benutzer", None)),
            "known_roles": _rollen.auswahl(),
            "aktuelle_gruppe": _rollen.gruppe(d["asset"].get("role")),
            "role_text": _rollen.beschriftung(d["asset"].get("role")),
            # /: eine Liste für Scan, Paket und Patch, seitenweise.

            "schwachstellen": schwachstellen.letzte(
                ip, seite=seite, quelle=quelle, nur_kev=bool(nur_kev)),
            # C: Host-Ereignisse. Ohne Aufnahme (A) sagt der Abschnitt das.

            "hostev": _hostev(ip, d["asset"].get("hostname")),
            # Inventar (Pakete, lauschende Ports) aus ndr-inventory.

            "inventar": inventar,
            "saved": request.query_params.get("saved") == "1",
            "cleared": request.query_params.get("cleared") == "1",
            "name_saved": request.query_params.get("name_saved") == "1",
            "merged": request.query_params.get("merged") == "1",
            "split": request.query_params.get("split") == "1",
            "error": request.query_params.get("error") or None,
        })
    except (OSConnError, TransportError):
        return HTMLResponse("<h1>OpenSearch nicht erreichbar</h1>", status_code=503)


def _rolle_setzen(ip, role, note=""):
    """Der eine Schreibweg fuer Rollen - Detailseite und Sammelaktion."""
    def _exists(check_ip):
        try:
            r = client.search(index="ndr-assets", body={
                "size": 0, "query": {"term": {"ip": check_ip}}})
            return r["hits"]["total"]["value"] > 0
        except Exception:
            return True  # im Zweifel nicht blockieren

    try:
        # das Auswahlfeld schickt eine GRUPPE. Bleibt die Gruppe die

        # bisherige, bleibt die Feinrolle stehen - ein Accesspoint verliert
        # sein `accesspoint` nicht, nur weil jemand "Netzwerk" bestaetigt.
        aktuell = None
        try:
            # Ohne size: die ersten Treffer genuegen (Einzelabfrage je
            # Asset) - kein Bestand, keine Pagination noetig.
            r0 = client.search(index="ndr-assets", body={
                "query": {"term": {"ip": ip}}, "_source": ["role"]})
            treffer = r0["hits"]["hits"]
            if treffer:
                aktuell = treffer[0]["_source"].get("role")
        except Exception:
            aktuell = None
        ziel = _rollen.aufloesen(role, aktuell) or role
        overrides.set_role(ip, ziel, note=note, asset_exists=_exists)
        return True, None
    except overrides.OverrideError as e:
        return False, str(e)


@router.post("/assets/{ip}/role")
def set_asset_role(request: Request, ip: str,
                   role: str = Form(...),
                   note: str = Form("")):
    """Regeln: nur role_override, bekannte Rollen, existierende IPs."""
    try:
        ok, fehler = _rolle_setzen(ip, role, note)
    except Exception as e:
        fehler = str(e)
        ok = False
    if not ok:
        # zurueck auf die Detailseite, Grund als Parameter.

        from fastapi.responses import RedirectResponse
        return RedirectResponse(
            url=f"/assets/{ip}?error={quote(str(fehler))}", status_code=303)

    # Redirect zurueck auf die Detailseite (PRG-Muster, kein Doppel-Submit)
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url=f"/assets/{ip}?saved=1", status_code=303)


@router.post("/assets/rollen")
def rollen_sammel(request: Request, role: str = Form(...),
                  ziel: list[str] = Form([])):
    """: Rollen fuer die gefilterte Liste setzen - ueber denselben Weg."""

    ok_n = fehler_n = 0
    for ip in ziel:
        ok, _fehler = _rolle_setzen(ip, role)
        if ok:
            ok_n += 1
        else:
            fehler_n += 1
    from fastapi.responses import RedirectResponse
    return RedirectResponse(
        url=f"/assets?rolle=offen&gesetzt={ok_n}&fehler={fehler_n}",
        status_code=303)


@router.post("/assets/{ip}/role/clear")
def clear_asset_role(ip: str):
    """Override entfernen - Rolle faellt auf den Discovery-Wert zurueck."""
    from fastapi.responses import RedirectResponse
    overrides.clear(ip)
    return RedirectResponse(url=f"/assets/{ip}?cleared=1", status_code=303)


# ---------- : Overrides aus der Oberfläche ----------

# Die Speicherung gehört der API (`/api/assets/{key}/override`, Harry). Die UI
# fragt sie über den eigenen Server; doppelt implementieren wäre eine zweite
# Wahrheit.

# Die Overrides gehören dem Aufnahme-Dienst (ingest, Port 8090).

INGEST_URL = os.getenv("INGEST_URL", "http://ndr-ingest:8090").rstrip("/")


def _asset_key(ip):
    """Der Dokument-Schlüssel für die Override-API (meist die IP, sonst MAC/UUID)."""
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1, "query": {"term": {"ip": ip}},
            "_source": ["asset_key", "ip"]})
        hits = r["hits"]["hits"]
        if hits:
            s = hits[0]["_source"]
            return s.get("asset_key") or s.get("ip") or ip
    except Exception:
        pass
    return ip


def _override(ip, payload=None, methode="POST"):
    """Gibt (ok, fehler) zurück. 404 heißt: Harrys Endpunkt fehlt noch.

    : GEMESSEN - Name, Merge, Split und Loeschen antworteten mit 401

    ("API antwortet 401"). Die Ursache stand nicht da: `_override` schickte
    den internen Kopf NICHT, den `ui/intern.py` bereitstellt und den die
    Aufnahme fuer alles ausser den offenen Pfaden verlangt
    (`X-NGHLS-Intern == INGEST_INTERN`, ingest.py:310).

    Ein Weg fuer alle vier: alle gehen durch diese eine Funktion.
    """
    import intern as _intern
    url = f"{INGEST_URL}/api/assets/{quote(str(ip), safe='')}/override"
    kopf = dict(_intern.kopf())
    if not kopf:
        # ohne INGEST_INTERN antwortet die Aufnahme 401, und niemand

        # wuesste warum. Hier steht der Grund, bevor der Aufruf rausgeht.
        return False, ("Schreibweg ohne Schluessel - INGEST_INTERN fehlt "
                       "(Einstellungen > System, oder .env)")
    try:
        r = requests.request(methode, url, json=payload, headers=kopf,
                             timeout=4)
    except requests.RequestException:
        return False, "Aufnahme nicht erreichbar (ndr-ingest laeuft?)"
    if r.status_code == 404:
        return False, "Override-Endpunkt fehlt"
    if r.status_code in (401, 403):
        # 401 heisst hier: der Schluessel passt nicht. Nicht raten.

        return False, ("Schreibweg verweigert (401) - der interne Schluessel "
                       "passt nicht zur Aufnahme. INGEST_INTERN muss in "
                       "ndr-ui und ndr-ingest derselbe sein.")
    if r.status_code >= 400:
        grund = ""
        try:
            grund = str((r.json() or {}).get("grund") or "")
        except Exception:
            grund = ""
        return False, f"Aufnahme antwortet {r.status_code}" + (
            f": {grund[:120]}" if grund else "")
    return True, None


@router.post("/assets/{ip}/name")
def set_asset_name(ip: str, name: str = Form("")):
    """Eigener Name (`hostname_override`) - gilt für alle Quellen."""
    from fastapi.responses import RedirectResponse
    name = name.strip()
    key = _asset_key(ip)
    if name:
        ok, fehler = _override(key, {"hostname": name})
    else:
        ok, fehler = _override(key, methode="DELETE")
    if not ok:
        return RedirectResponse(url=f"/assets/{ip}?error={quote(fehler)}",
                                status_code=303)
    return RedirectResponse(url=f"/assets/{ip}?name_saved=1", status_code=303)


@router.post("/assets/{ip}/merge")
def merge_asset(ip: str, ziel: str = Form("")):
    """Zwei Assets von Hand zusammenlegen - der nächste Lauf trennt sie nicht."""
    from fastapi.responses import RedirectResponse
    ziel = ziel.strip()
    if not ziel:
        return RedirectResponse(url=f"/assets/{ip}?error=Ziel+fehlt", status_code=303)
    treffer = None
    hits, _ = load_assets(q=ziel, limit=50, zustand="alle")
    for a in hits:
        if a.get("ip") == ziel or \
                str(a.get("hostname") or "").lower() == ziel.lower():
            treffer = a
            break
    if treffer is None and hits:
        treffer = hits[0]
    if treffer is None:
        return RedirectResponse(
            url=f"/assets/{ip}?error={quote('kein Asset zu ' + ziel)}",
            status_code=303)
    if treffer.get("ip") == ip:
        return RedirectResponse(
            url=f"/assets/{ip}?error={quote('das ist dasselbe Asset')}",
            status_code=303)
    ziel_key = treffer.get("asset_key") or treffer.get("ip")
    ok, fehler = _override(_asset_key(ip), {"merge_mit": ziel_key})
    if not ok:
        return RedirectResponse(url=f"/assets/{ip}?error={quote(fehler)}",
                                status_code=303)
    return RedirectResponse(url=f"/assets/{ip}?merged=1", status_code=303)


@router.post("/assets/{ip}/split")
def split_asset(ip: str):
    """Eine von Hand gesetzte Zusammenlegung trennen."""
    from fastapi.responses import RedirectResponse
    ok, fehler = _override(_asset_key(ip), {"split": True})
    if not ok:
        return RedirectResponse(url=f"/assets/{ip}?error={quote(fehler)}",
                                status_code=303)
    return RedirectResponse(url=f"/assets/{ip}?split=1", status_code=303)


@router.get("/api/assets/{ip}")
def api_asset(ip: str):
    """F-4/A-31: dieselben Werte wie die HTML-Seite."""
    try:
        d = build_asset_detail(ip)
        if d is None:
            return JSONResponse({"error": "nicht gefunden"}, status_code=404)
        return d
    except (OSConnError, TransportError):
        return JSONResponse({"error": "OpenSearch nicht erreichbar"}, status_code=503)


# ---------------------------------------------------------------- 

# Archivierte Geräte, die noch senden - und der Audit-Nachtrag für
# Archivierungen, die nicht über die Oberfläche liefen.

def _archiv_aktiv():
    """(n, namen) - archiviert und in den letzten 24 h noch gesehen."""
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 5, "_source": ["ip", "hostname", "last_seen"],
            "query": {"bool": {"filter": [
                {"term": {"archiviert": True}},
                {"range": {"last_seen": {"gte": "now-24h"}}}]}},
            "sort": [{"last_seen": "desc"}]})
        hits = [h["_source"] for h in r["hits"]["hits"]]
        return {"n": int(r["hits"]["total"]["value"]),
                "namen": [h.get("hostname") or h.get("ip") for h in hits]}
    except Exception:
        return {"n": 0, "namen": []}


def _archiv_audit():
    """: Herkunft je archiviertem Gerät - und fehlende Einträge nachtragen.


    Grundlage ist der Audit-Index, nicht das Asset-Dokument: `archiviert_am`
    kann geschrieben sein, ohne dass jemand den Weg protokolliert hat (so
    war es am 19.11.). Fehlt der Eintrag, gilt die Archivierung als
    „unbekannt" und der Nachtrag wird einmalig geschrieben (feste `_id`).
    Rückgabe: {ip: herkunft}.
    """
    karte = {}
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 500, "_source": ["ip", "hostname"],
            "query": {"term": {"archiviert": True}}})
        ips = [h["_source"].get("ip") for h in r["hits"]["hits"]
               if h["_source"].get("ip")]
    except Exception:
        return karte
    if not ips:
        return karte
    try:
        r = client.search(index=AUDIT_INDEX, body={
            "size": 2000, "_source": ["asset", "herkunft"],
            "query": {"bool": {"filter": [
                {"terms": {"asset": ips}},
                {"term": {"weg": "archiviert"}}]}},
            "sort": [{"@timestamp": "desc"}]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            karte.setdefault(s.get("asset"), s.get("herkunft") or "unbekannt")
    except Exception:
        pass
    for ip in ips:
        if ip in karte:
            continue
        doc = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "asset": ip,
            "hostname": ip,
            "weg": "archiviert",
            "herkunft": "unbekannt",
            "benutzer": "unbekannt",
            "zahlen": {},
            "geloescht": {},
            "erfolg": True,
        }
        try:
            client.index(index=AUDIT_INDEX, id=f"archivierung-{ip}",
                         body=doc, op_type="create", refresh=False)
        except Exception:
            pass
        karte[ip] = "unbekannt"
    return karte


# ---------------------------------------------------------------- 

# Gerät entfernen: erst zeigen, was dazugehört; dann archivieren oder
# endgültig löschen. Jede Löschung hinterlässt ein Audit-Dokument.
AUDIT_INDEX = "ndr-system"

# Je Index die Felder, in denen dieses Geraet stehen kann.

_ENTFERN = (
    # Token zuerst - sonst legt der Agent das Geraet neu an.
    ("tokens", "ndr-tokens", ("asset_id", "asset_ip")),
    ("einmal_tokens", "ndr-einmal-tokens", ("asset_id",)),
    ("findings", "ndr-findings", ("asset_id",)),
    ("alerts", "ndr-alerts", ("asset_ip", "asset_id")),
    ("risk", "ndr-risk", ("asset_id",)),
    ("baseline", "ndr-baseline", ("asset_ip",)),
    ("baseline_referenz", "ndr-baseline-referenz",
     ("asset_ip", "identitaet")),
    ("profiles", "ndr-profiles", ("asset_id",)),
    ("verlauf", "ndr-verlauf", ("asset_id",)),
    ("schwachstellen", "ndr-schwachstellen", ("asset_id",)),
    ("host", "ndr-host", ("asset_id", "ip")),
    ("inventory", "ndr-inventory", ("asset_id",)),
    ("mitteilungen", "ndr-mitteilungen", ("schluessel",)),
    ("whitelist", "ndr-whitelist", ("asset_ip",)),
    ("software", "ndr-software", ("asset_id",)),
)


def _ist_ipwert(wert):
    try:
        ipaddress.ip_address(str(wert))
        return True
    except ValueError:
        return False


def _entfern_query(name, werte, felder):
    """: `ip` und `asset_ip` sind Felder vom Typ `ip`.


    Ein `terms` mit einem MAC- oder Hostnamen laesst die GANZE Abfrage
    scheitern ("not an IP string literal"). Gemessen 04.12.: Ein Geraet,
    das ueber seinen `asset_key` gefuehrt wird, haette seine Alerts,
    Baseline und Whitelist nie verloren - der Zaehler zeigte 0, das
    Loeschen meldete keinen Fehler, weil der Fehler je Index verschluckt
    wurde. Darum hier nur echte Adressen in IP-Felder.
    """
    if not werte:
        return {"match_none": {}}
    if name == "mitteilungen":
        # Schluessel wie "neues_geraet:<ip>" - Teilstring, kein exakter Wert.
        return {"bool": {"should": [
            {"wildcard": {"schluessel": {"value": f"*{w}*"}}}
            for w in sorted(werte)], "minimum_should_match": 1}}
    sollte = []
    for f in felder:
        if f == "ip" or f.endswith("_ip"):
            werte_feld = [w for w in sorted(werte) if _ist_ipwert(w)]
        else:
            werte_feld = sorted(werte)
        if werte_feld:
            sollte.append({"terms": {f: werte_feld}})
    if not sollte:
        return {"match_none": {}}
    return {"bool": {"should": sollte, "minimum_should_match": 1}}


def _token_aktiv(werte):
    """: Ein gültiger Gerätetoken verhindert das Entfernen."""

    jetzt = datetime.now(timezone.utc).isoformat()
    try:
        r = client.search(index="ndr-tokens", body={
            "size": 1, "query": {"bool": {
                "filter": [{"terms": {"asset_id": sorted(werte)}},
                           {"terms": {"asset_ip": sorted(werte)}}],
                "minimum_should_match": 1,
                "must_not": [{"term": {"gesperrt": True}}]}}})
        if r["hits"]["hits"]:
            return True
    except Exception:
        pass
    try:
        r = client.search(index="ndr-einmal-tokens", body={
            "size": 1, "query": {"bool": {
                "filter": [{"terms": {"asset_id": sorted(werte)}},
                           {"range": {"gueltig_bis": {"gte": jetzt}}}],
                "must_not": [{"exists": {"field": "benutzt_am"}}]}}})
        if r["hits"]["hits"]:
            return True
    except Exception:
        pass
    return False


def _spur_kennungen(key):
    """: Kennungen aus den Hostspuren, wenn es kein Asset-Dokument gibt.


    Eine Zeile der Agententabelle kann nur aus `ndr-host` stammen (Hostname
    im Feld `host`, kein Eintrag in `ndr-assets`). Ohne diese Auflösung
    lieferte der Entfernen-Dialog 404 - der Knopf tat nichts.
    """
    try:
        from host_events import _hostfeld
        feld = _hostfeld()
    except Exception:
        return set()
    werte = set()
    try:
        r = client.search(index="ndr-host", body={
            "size": 100, "query": {"term": {feld: key}},
            "_source": ["asset_id", "ip"]})
    except Exception:
        return werte
    for h in r["hits"]["hits"]:
        s = h.get("_source") or {}
        for f in ("asset_id", "ip"):
            v = str(s.get(f) or "").strip()
            if v:
                werte.add(v)
    return werte


def _asset_werte(key):
    """(Dokument, Kennungen, Dokument-Id) - `key` ist der Dokumentschlüssel.

    : Ein Gerät ohne IP steht nur unter seiner `_id` (MAC-Schlüssel).

    `term ip` findet es nicht - die alten Routen fragten aber genau so.
    Reihenfolge: `_id`, dann `term asset_key`, dann `term ip` (alte Links).
    """
    key = str(key or "").strip()
    werte = {key} if key else set()
    doc, doc_id = {}, None
    try:
        r = client.get(index=ASSET_INDEX, id=key)
        doc = r["_source"] or {}
        doc_id = str(r["_id"])
    except Exception:
        doc, doc_id = {}, None
    if not doc:
        # Die Tabelle „Assets mit Agent" kennt oft nur den

        # Hostnamen. Ohne diesen Fall landete der Entfernen-Dialog im 404.
        for feld in ("asset_key", "ip", "hostname", "hostname_norm"):
            # `term ip` mit einem Nicht-IP-Wert scheitert (400) - nicht fragen.
            if feld == "ip" and not _ist_ipwert(key):
                continue
            try:
                r = client.search(index=ASSET_INDEX, body={
                    "size": 1, "query": {"term": {feld: key}},
                    "_source": ["ip", "asset_key", "hostname", "archiviert",
                                "ip_alt"]})
                hits = r["hits"]["hits"]
                if hits:
                    doc = hits[0]["_source"] or {}
                    doc_id = str(hits[0]["_id"])
                    break
            except Exception:
                pass
    # nur eine Hostspur, kein Dokument unter diesem Schluessel.

    spur = _spur_kennungen(key)
    if not doc_id:
        for k in sorted(spur):
            try:
                r = client.get(index=ASSET_INDEX, id=k)
                doc = r["_source"] or {}
                doc_id = str(r["_id"])
                break
            except Exception:
                continue
    werte |= spur
    if doc_id:
        werte.add(doc_id)
    werte |= set(kern_geraete.alle_kennungen(doc, key=doc_id or key))
    return doc, werte, doc_id


def _zahl(index, felder, werte, name=""):
    try:
        return int(client.count(index=index, body={
            "query": _entfern_query(name, werte, felder)})["count"])
    except Exception:
        return 0


def _zahlen(key):
    doc, werte, doc_id = _asset_werte(key)
    z = {"asset": 0, "hostname": str(doc.get("hostname") or key),
         "archiviert": bool(doc.get("archiviert")), "werte": sorted(werte),
         "id": doc_id}
    if doc_id:
        # das Asset zählt über seine _id, nicht über `term ip`.

        try:
            z["asset"] = int(client.count(
                index=ASSET_INDEX,
                body={"query": {"ids": {"values": [doc_id]}}})["count"])
        except Exception:
            pass
    for name, idx, felder in _ENTFERN:
        z[name] = _zahl(idx, felder, werte, name)
    # Zweite Bestätigung nur, wenn offene Befunde existieren.

    try:
        z["findings_offen"] = int(client.count(
            index="ndr-findings", body={"query": {"bool": {"filter": [
                {"terms": {"asset_id": sorted(werte)}},
                {"terms": {"status": ["open", "offen"]}}]}}})["count"])
    except Exception:
        z["findings_offen"] = 0
    return z


def _audit(request, ip, hostname, weg, zahlen, geloescht=None, erfolg=True,
           herkunft="oberflaeche"):
    """: Ein Sicherheitswerkzeug löscht nicht spurlos.

    : `herkunft` trennt Oberfläche, Server-Route und unbekannte Wege."""

    jetzt = datetime.now(timezone.utc)
    doc = {
        "@timestamp": jetzt.isoformat(),
        "asset": ip,
        "hostname": hostname,
        "weg": weg,
        "herkunft": herkunft,
        "zahlen": zahlen,
        "geloescht": geloescht or {},
        "benutzer": (getattr(request.state, "benutzer", "") or "unbekannt"),
        "erfolg": bool(erfolg),
    }
    try:
        client.index(index=AUDIT_INDEX,
                     id=f"loeschung-{ip}-{int(jetzt.timestamp() * 1000)}",
                     body=doc, refresh=True)
    except Exception as e:
        print(f"[assets] Audit {ip}: {str(e)[:100]}", flush=True)


@router.get("/assets/{ip}/entfernen", response_class=HTMLResponse)
def entfernen_seite(request: Request, ip: str, fehler: str = "", von: str = ""):
    doc, werte, doc_id = _asset_werte(ip)
    z = _zahlen(ip)
    # Eine Zeile aus der Agententabelle muss kein Asset-Dokument

    # haben - Host-Ereignisse und Inventar koennen trotzdem dastehen.
    # Erst wenn beides fehlt, gibt es wirklich nichts zu entfernen.
    if not doc_id and not (z.get("asset") or
                           sum(int(z.get(k) or 0)
                               for k, _idx, _f in _ENTFERN)):
        return HTMLResponse("<h1>Asset nicht gefunden</h1>", status_code=404)
    seite = [("asset", z["asset"])]
    seite += [(name, z.get(name) or 0) for name, _idx, _f in _ENTFERN
              if z.get(name)]
    return templates.TemplateResponse("asset_entfernen.html", {
        "request": request, "ip": ip, "hostname": z["hostname"],
        "archiviert": z["archiviert"], "zahlen": seite,
        "findings_offen": z.get("findings_offen") or 0,
        # GEMESSEN - die Bestaetigung verlangte den Hostnamen. Ein

        # Geraet OHNE Namen (die Zeilen aus ) ergab eine leere

        # Erwartung, und das Feld ist `required` - die Seite liess sich
        # nicht absenden. Loeschen war fuer diese Zeilen unmoeglich.
        #
        # Jetzt: Name, sonst die IP. Die IP kennt jeder, den Namen nicht.
        "erwartung": str(z.get("hostname") or ip), "fehler": fehler,
        # Ohne Hostnamen ist der Schlüssel die Bestätigung - das

        # muss auf dem Formular stehen, nicht nur im Code.
        "name_fehlt": not str(doc.get("hostname") or "").strip(),
        # Wer von der Agentenseite kam, will dorthin zurueck.

        "von": "agent" if str(von) == "agent" else "",
    })


@router.post("/assets/{ip}/archivieren")
def archivieren(request: Request, ip: str, von: str = ""):
    von = str(request.query_params.get("von") or von)
    from urllib.parse import quote as _q
    z = _zahlen(ip)
    doc_id = z.get("id")
    if not doc_id:
        return HTMLResponse("<h1>Asset nicht gefunden</h1>", status_code=404)
    # Zeitpunkt und Herkunft mitschreiben - sonst weiss später

    # niemand, wer wann archiviert hat.
    jetzt = datetime.now(timezone.utc).isoformat()
    von = getattr(request.state, "benutzer", "") or "oberflaeche"
    try:
        # per Dokument, nicht per `term ip` - ein Gerät ohne IP

        # hat keinen ip-Wert, den eine Query treffen könnte.
        client.update(index=ASSET_INDEX, id=doc_id, body={"doc": {
            "archiviert": True, "archiviert_am": jetzt,
            "archiviert_von": von}}, refresh=True)
    except Exception as e:
        print(f"[assets] archivieren {ip}: {str(e)[:100]}", flush=True)
        return RedirectResponse(
            f"/assets/{_q(ip, safe='')}/entfernen?fehler=fehler" + ("&von=agent" if von == "agent" else ""), 303)
    _audit(request, ip, z["hostname"], "archiviert", {
        "asset": z["asset"], "host": z["host"], "inventory": z["inventory"],
        "findings": z["findings"], "alerts": z["alerts"],
        "tokens": z["tokens"]})
    return RedirectResponse(
        "/agent?hinweis=archiviert" if von == "agent"
        else "/assets?hinweis=archiviert", 303)


@router.post("/assets/{ip}/wiederherstellen")
def wiederherstellen(request: Request, ip: str):
    z = _zahlen(ip)
    doc_id = z.get("id")
    if not doc_id:
        return HTMLResponse("<h1>Asset nicht gefunden</h1>", status_code=404)
    try:
        client.update(index=ASSET_INDEX, id=doc_id, body={"script": {
            "source": ("ctx._source.archiviert = false; "
                       "ctx._source.remove('archiviert_am'); "
                       "ctx._source.remove('archiviert_von')"),
            "lang": "painless"}}, refresh=True)
    except Exception:
        pass
    _audit(request, ip, z["hostname"], "wiederhergestellt", {
        "asset": z["asset"]})
    return RedirectResponse("/assets?hinweis=hergestellt", 303)


@router.post("/assets/{ip}/loeschen")
def loeschen(request: Request, ip: str, bestaetigung: str = Form(""),
             von: str = Form("")):
    von = str(request.query_params.get("von") or von)
    from urllib.parse import quote as _q
    doc, werte, doc_id = _asset_werte(ip)
    name = str(doc.get("hostname") or ip)
    z = _zahlen(ip)

    # Solange ein gültiger Gerätetoken existiert, legt der Agent das

    # Gerät beim nächsten Takt neu an.
    if _token_aktiv(werte):
        return RedirectResponse(
            f"/assets/{_q(ip, safe='')}/entfernen?fehler=agent" + ("&von=agent" if von == "agent" else ""), 303)

    # Zweite Bestätigung nur bei offenen Befunden.
    if z.get("findings_offen") and \
            str(bestaetigung or "").strip().lower() != name.strip().lower():
        return RedirectResponse(
            f"/assets/{_q(ip, safe='')}/entfernen?fehler=bestaetigung" + ("&von=agent" if von == "agent" else ""), 303)

    geloescht, fehler = {}, {}
    # Teilt sich ein anderes aktives Gerät eine Kennung, dessen Daten
    # nicht anfassen. Dann werden nur die Daten dieses Dokuments gelöscht.
    geteilt = False
    if doc_id:
        try:
            _soll = [{"terms": {"asset_key": sorted(werte)}},
                     {"terms": {"mac": sorted(werte)}}]
            _ips = [w for w in sorted(werte) if _ist_ipwert(w)]
            if _ips:
                _soll.append({"terms": {"ip": _ips}})
            _r = client.search(index=ASSET_INDEX, body={
                "size": 20, "query": {"bool": {
                    "should": _soll, "minimum_should_match": 1,
                    "must_not": [{"term": {"archiviert": True}}]}}})
            for _h in (_r.get("hits", {}).get("hits", []) or []):
                if str(_h.get("_id")) != str(doc_id):
                    geteilt = True
                    break
        except Exception:
            geteilt = False
    if not geteilt:
        # Token zuerst, dann Abhängiges; die Asset-Dokumente zuletzt.
        for key, idx, felder in _ENTFERN:
            try:
                r = client.delete_by_query(
                    index=idx, body={"query": _entfern_query(key, werte, felder)},
                    refresh=True, conflicts="proceed")
                geloescht[key] = int(r.get("deleted", 0))
            except Exception as e:
                geloescht[key] = 0
                fehler[key] = str(e)[:80]
    else:
        fehler["geteilt"] = "andere Kennung gehoert einem aktiven Geraet"

    # Nur über die Dokument-ID löschen - nie per Query über eine geteilte
    # Kennung. Ein Konto eines anderen Geräts bleibt unberührt.
    if not doc_id:
        return HTMLResponse("<h1>Asset nicht gefunden</h1>", status_code=404)
    try:
        r = client.delete(index=ASSET_INDEX, id=doc_id, refresh=True)
        geloescht["asset"] = int((r or {}).get("deleted", 1) or 1)
    except Exception as e:
        geloescht["asset"] = 0
        fehler["asset"] = str(e)[:80]

    _audit(request, ip, name, "endgueltig", z, geloescht,
           erfolg=not fehler)
    n = sum(geloescht.values())
    if n:
        text = f"entfernt: {name} ({ip}), {n} Dokumente"
    else:
        text = f"bereits entfernt: {name} ({ip})"
    if fehler:
        text += " - Fehler in: " + ", ".join(sorted(fehler))
    ziel = "/agent" if von == "agent" else "/assets"
    return RedirectResponse(ziel + "?entfernt_text=" + _q(text), 303)
