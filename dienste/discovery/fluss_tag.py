# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Tageszusammenfassung der Flows (0.11.324).

Eine Zeile je Geraet + Ziel + Port + Tag. Gelesen werden nur Flows des
externen Exporteurs (udm). Die Geraetezuordnung laeuft ueber die stabile
asset_id aus ndr-assets, nicht ueber die IP. Die feste _id macht den Lauf
wiederholbar: derselbe Tag zweimal liefert dieselben Zeilen und Zahlen.
"""
import hashlib
import ipaddress
import os
import re
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

TAG_INDEX = os.getenv("FLOW_TAG_INDEX", "ndr-flow-tag")
FLOW_INDEX = os.getenv("FLOW_INDEX", "ndr-flow")
ASSET_INDEX = os.getenv("ASSET_INDEX", "ndr-assets")
DNS_INDEX = os.getenv("DNS_INDEX", "ndr-dns")
SYSTEM_INDEX = "ndr-system"
STANDARD_TAGE = 60
MAPPING = {"properties": {
    "tag": {"type": "keyword"},
    "asset_id": {"type": "keyword"},
    "asset_name": {"type": "keyword"},
    "ziel": {"type": "keyword"},
    "ziel_art": {"type": "keyword"},
    "port": {"type": "integer"},
    "anzahl": {"type": "long"},
    "bytes_raus": {"type": "long"},
    "bytes_rein": {"type": "long"},
    "abstand_mittel_s": {"type": "float"},
    "abstand_streuung_s": {"type": "float"},
    "erste_uhrzeit": {"type": "date"},
    "letzte_uhrzeit": {"type": "date"},
    "luecken": {"type": "integer"},
    "unvollstaendig": {"type": "boolean"},
    "quellen": {"type": "keyword"},
    "aktualisiert": {"type": "date"},
}}


def tag_tage(wert=None):
    """Aufbewahrung der Tageszusammenfassung in Tagen (Standard 60)."""
    if wert is None:
        wert = os.getenv("FLOW_ZUSAMMENFASSUNG_TAGE", STANDARD_TAGE)
    try:
        t = int(str(wert).strip())
    except (TypeError, ValueError):
        return STANDARD_TAGE
    return t if 1 <= t <= 3650 else STANDARD_TAGE


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _zone(name=None):
    try:
        if not name:
            try:
                import settings
                name = settings.get("DISPLAY_TZ")
            except Exception:
                name = None
            name = name or os.getenv("DISPLAY_TZ") or "UTC"
        return ZoneInfo(str(name))
    except Exception:
        return timezone.utc


def _tag_grenzen(tag, zone):
    d = date.fromisoformat(str(tag)[:10]) if not isinstance(tag, date) else tag
    a = datetime.combine(d, time.min, tzinfo=zone)
    b = a + timedelta(days=1)
    return a, b


def _tag_heute(zone):
    return datetime.now(timezone.utc).astimezone(zone).date()


def ensure_index(client, index=None):
    index = index or TAG_INDEX
    try:
        if client.indices.exists(index=index):
            try:
                client.indices.put_mapping(index=index, body=MAPPING)
            except Exception:
                pass
            return False
        client.indices.create(index=index, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": MAPPING})
        return True
    except Exception as e:
        print("[flow-tag] Index nicht anlegbar: %s" % str(e)[:100], flush=True)
        return False


def _externe_exporter(pfad=None):
    """Externe Exporteure aus exporter.rollen(), nicht aus einem YAML-Abschnitt."""
    try:
        import exporter
        rollen = exporter.rollen() or {}
        aus = [str(x) for x in (rollen.get("extern") or []) if x]
        if aus:
            return aus
    except Exception as e:
        print("[flow-tag] exporter.rollen nicht lesbar: %s" % str(e)[:100], flush=True)
    return []

def _interne_netze():
    roh = os.getenv("INTERNAL_CIDR", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
    aus = []
    for teil in re.split(r"[,\s]+", roh):
        try:
            aus.append(ipaddress.ip_network(teil, strict=False))
        except Exception:
            pass
    return aus


def _ist_intern(ip, netze):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a in n for n in netze)


def _asset_karte(client, index=None):
    """IP -> (asset_id, Anzeigename). asset_id ist die stabile Dokument-ID."""
    index = index or ASSET_INDEX
    aus = {}
    try:
        r = client.search(index=index, body={
            "size": 10000, "_source": ["asset_key", "ip", "hostname", "macs",
                                       "ohne_ip"]})
    except Exception as e:
        print("[flow-tag] Assets nicht lesbar: %s" % str(e)[:100], flush=True)
        return aus
    for h in (r.get("hits") or {}).get("hits") or []:
        s = h.get("_source") or {}
        aid = str(h.get("_id") or s.get("asset_key") or s.get("mac") or "")
        if not aid:
            continue
        ips = []
        if s.get("ip"):
            ips.append(str(s.get("ip")))
        for ip in list(s.get("ips") or []) + list(s.get("ip_alt") or []):
            if ip:
                ips.append(str(ip))
        for ip in ips:
            if ip not in aus:
                aus[ip] = (aid, str(s.get("hostname") or ""))
    return aus


def _dns_domains(client, start, end, index=None):
    """Ziel-IP -> Domain aus DNS-Antworten des Tages."""
    index = index or DNS_INDEX
    treffer = defaultdict(lambda: defaultdict(int))
    ip_re = re.compile(r"(?<![0-9a-fA-F:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9a-fA-F:.])")
    try:
        r = client.search(index=index, body={
            "size": 5000, "query": {"range": {
                "@timestamp": {"gte": _iso(start), "lt": _iso(end)}}},
            "_source": ["domain", "answer", "antwort", "blocked"]})
    except Exception:
        return {}
    for h in (r.get("hits") or {}).get("hits") or []:
        s = h.get("_source") or {}
        dom = str(s.get("domain") or "").strip().lower().rstrip(".")
        if not dom or s.get("blocked"):
            continue
        a = s.get("answer") or s.get("antwort") or []
        if isinstance(a, dict):
            a = list(a.values())
        if isinstance(a, str):
            a = [a]
        for x in a:
            for ip in ip_re.findall(str(x)):
                treffer[ip][dom] += 1
    return {ip: sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            for ip, d in treffer.items()}


def _scroll(client, body, index, batch=10000):
    """Alle Treffer lesen; bei kleinem Fake ohne Scroll-ID die eine Seite."""
    r = client.search(index=index, body=body, scroll="2m", size=batch)
    sid = r.get("_scroll_id")
    try:
        while True:
            hits = (r.get("hits") or {}).get("hits") or []
            for h in hits:
                yield h
            if not sid or not hits or len(hits) < batch:
                break
            r = client.scroll(scroll_id=sid, scroll="2m")
            sid = r.get("_scroll_id")
    finally:
        if sid:
            try:
                client.clear_scroll(scroll_id=sid)
            except Exception:
                pass


def _doc_id(tag, asset_id, ziel, port):
    roh = "%s|%s|%s|%s" % (tag, asset_id, ziel, port)
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()


def _status(client, tag, wert=None):
    did = "flow-tag:" + str(tag)
    if wert is None:
        try:
            r = client.get(index=SYSTEM_INDEX, id=did)
            return (r or {}).get("_source") or {}
        except Exception:
            return {}
    try:
        client.index(index=SYSTEM_INDEX, id=did, body=wert, refresh=True)
    except Exception:
        pass
    return wert


def zusammenfassen_tag(client, tag, zone=None, exporter_ips=None,
                       flow_index=None, asset_index=None, dns_index=None,
                       tag_index=None, jetzt=None, schreibe_status=True):
    """Einen Tag zusammenfassen und festschreiben.

    Rueckgabe: {"tag", "vollstaendig", "luecken", "dokumente", "gesehen"}.
    Wirft bei Lesefehlern, damit der Aufrufer den Flow-Tag nicht loescht.
    """
    zone = zone or _zone()
    flow_index = flow_index or FLOW_INDEX
    asset_index = asset_index or ASSET_INDEX
    dns_index = dns_index or DNS_INDEX
    tag_index = tag_index or TAG_INDEX
    a, b = _tag_grenzen(tag, zone)
    tag_s = (tag if isinstance(tag, str) else tag.isoformat())[:10]
    heute = _tag_heute(zone) if jetzt is None else \
        (jetzt if isinstance(jetzt, datetime) else datetime.now(timezone.utc))
    if isinstance(heute, datetime):
        heute = heute.astimezone(zone).date()
    ext = list(exporter_ips) if exporter_ips is not None else _externe_exporter()
    if not ext:
        hinweis = "kein externer Exporter bekannt - nicht messbar"
        print("[flow-tag] " + hinweis, flush=True)
        return {"tag": tag_s, "vollstaendig": False, "luecken": 24,
                "dokumente": 0, "gesehen": 0, "hinweis": hinweis}
    netze = _interne_netze()
    assets = _asset_karte(client, asset_index)
    dom_map = _dns_domains(client, a, b, dns_index)
    ensure_index(client, tag_index)

    query = {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": _iso(a), "lt": _iso(b)}}}]}}
    if ext:
        query["bool"]["filter"].append({"terms": {"exporter_ip": ext}})
    body = {"query": query, "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp", "src_ip", "dst_ip", "dst_port", "src_port",
                        "bytes", "exporter_ip", "dst_domain", "domain",
                        "dst_asn", "asn", "anbieter", "asset_id"]}

    gruppen = {}
    stunden = set()
    gesehen = 0
    for h in _scroll(client, body, flow_index, batch=10000):
        s = h.get("_source") or {}
        ts_s = s.get("@timestamp")
        if not ts_s:
            continue
        try:
            ts = datetime.fromisoformat(str(ts_s).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if not (a <= ts < b):
            continue
        src, dst = str(s.get("src_ip") or ""), str(s.get("dst_ip") or "")
        if not src or not dst:
            continue
        si, di = _ist_intern(src, netze), _ist_intern(dst, netze)
        if si == di:
            continue
        if si:
            dev_ip, ziel_ip = src, dst
            port = int(s.get("dst_port") or 0)
            raus, rein = int(s.get("bytes") or 0), 0
        else:
            dev_ip, ziel_ip = dst, src
            port = int(s.get("src_port") or 0)
            raus, rein = 0, int(s.get("bytes") or 0)
        aid, name = assets.get(dev_ip, ("", ""))
        if s.get("asset_id"):
            aid = str(s.get("asset_id"))
        unbekannt = not bool(aid)
        if not aid:
            aid = dev_ip
        dom = str(s.get("dst_domain") or s.get("domain") or "").strip().lower().rstrip(".")
        asn = str(s.get("dst_asn") or s.get("asn") or s.get("anbieter") or "").strip()
        if not dom:
            dom = dom_map.get(ziel_ip, "")
        if dom:
            ziel, zart = dom, "domain"
        elif asn:
            ziel, zart = asn, "asn"
        else:
            ziel, zart = ziel_ip, "ip"
        key = (aid, ziel, zart, port)
        g = gruppen.get(key)
        if g is None:
            g = gruppen[key] = {"asset_id": aid, "asset_name": name,
                                "ziel": ziel, "ziel_art": zart, "port": port,
                                "anzahl": 0, "bytes_raus": 0, "bytes_rein": 0,
                                "erste": ts, "letzte": ts, "letzte_gap": None,
                                "gap_sum": 0.0, "gap_sq": 0.0, "gap_n": 0,
                                "unbekannt": unbekannt}
        g["anzahl"] += 1
        g["bytes_raus"] += raus
        g["bytes_rein"] += rein
        if ts < g["erste"]:
            g["erste"] = ts
        if ts >= g["letzte"]:
            if g["letzte"] is not None:
                gap = max(0.0, (ts - g["letzte"]).total_seconds())
                g["gap_sum"] += gap
                g["gap_sq"] += gap * gap
                g["gap_n"] += 1
            g["letzte"] = ts
        stunden.add(ts.astimezone(zone).hour)
        gesehen += 1

    # Tage mit Luecken: fehlende Stunden des Tages. Der laufende Tag ist
    # immer unvollstaendig; ein Tag ohne Flow ist ebenfalls nicht vollstaendig.
    luecken = max(0, 24 - len(stunden))
    unvoll = (tag_s >= heute.isoformat()) or luecken > 0 or not gruppen
    jetzt_s = _iso(datetime.now(timezone.utc))
    for (aid, ziel, zart, port), g in gruppen.items():
        mean = (g["gap_sum"] / g["gap_n"]) if g["gap_n"] else 0.0
        var = max(0.0, (g["gap_sq"] / g["gap_n"]) - mean * mean) if g["gap_n"] else 0.0
        doc = {
            "tag": tag_s, "asset_id": aid, "asset_name": g["asset_name"],
            "ziel": ziel, "ziel_art": zart, "port": int(port),
            "anzahl": int(g["anzahl"]),
            "bytes_raus": int(g["bytes_raus"]),
            "bytes_rein": int(g["bytes_rein"]),
            "abstand_mittel_s": round(mean, 3),
            "abstand_streuung_s": round(var ** 0.5, 3),
            "erste_uhrzeit": _iso(g["erste"]),
            "letzte_uhrzeit": _iso(g["letzte"]),
            "luecken": int(luecken),
            "unvollstaendig": bool(unvoll or g["unbekannt"]),
            "quellen": "flow", "aktualisiert": jetzt_s,
        }
        client.index(index=tag_index, id=_doc_id(tag_s, aid, ziel, port),
                     body=doc, refresh=True)
    status = {"tag": tag_s, "vollstaendig": not unvoll, "luecken": luecken,
              "dokumente": len(gruppen), "gesehen": gesehen,
              "aktualisiert": jetzt_s}
    if schreibe_status:
        _status(client, tag_s, status)
    return status


def nachholen(client, tage=None, jetzt=None, zone=None, force=False,
              exporter_ips=None, **kw):
    """Alle noch vorhandenen Flow-Tage nachtragen (B).

    Bereits vollstaendige Tage werden ohne `force` uebersprungen. Ein
    Lesefehler bricht den Tag ab; der Aufrufer loescht ihn dann nicht.
    """
    zone = zone or _zone()
    tage = int(tage) if tage is not None else 3650
    if jetzt is None:
        jetzt = datetime.now(timezone.utc)
    elif isinstance(jetzt, datetime) and jetzt.tzinfo is None:
        jetzt = jetzt.replace(tzinfo=timezone.utc)
    bis = jetzt - timedelta(days=tage)
    flow_index = kw.get("flow_index") or FLOW_INDEX
    bericht = []
    try:
        r = client.search(index=flow_index, body={
            "size": 0, "track_total_hits": False,
            "query": {"range": {"@timestamp": {"gte": _iso(bis)}}},
            "aggs": {"tage": {"date_histogram": {
                "field": "@timestamp", "calendar_interval": "day",
                "time_zone": str(zone), "min_doc_count": 1}}}})
        buckets = ((r.get("aggregations") or {}).get("tage") or {}).get("buckets") or []
    except Exception as e:
        print("[flow-tag] Tage nicht lesbar: %s" % str(e)[:100], flush=True)
        raise
    for b in buckets:
        tag = str(b.get("key_as_string") or "")[:10]
        if not tag:
            continue
        alt = _status(client, tag) if not force else {}
        if not force and alt.get("vollstaendig") is True:
            bericht.append(alt)
            continue
        try:
            st = zusammenfassen_tag(client, tag, zone=zone, jetzt=jetzt,
                                    exporter_ips=exporter_ips, **kw)
        except Exception as e:
            print("[flow-tag] %s fehlgeschlagen: %s" % (tag, str(e)[:100]), flush=True)
            st = {"tag": tag, "vollstaendig": False, "fehler": str(e)[:120]}
        bericht.append(st)
    return bericht


def zusammenfassungen_aufraeumen(client, tage=None, jetzt=None, index=None):
    """Tageszusammenfassungen aelter als `tage` entfernen (Standard 60)."""
    index = index or TAG_INDEX
    tage = tag_tage(tage)
    jetzt = jetzt or datetime.now(timezone.utc)
    grenze = (jetzt - timedelta(days=tage)).date().isoformat()
    try:
        r = client.delete_by_query(
            index=index,
            body={"query": {"range": {"tag": {"lt": grenze}}}},
            conflicts="proceed", refresh=True)
        return int(r.get("deleted", 0))
    except Exception as e:
        if "index_not_found" not in str(e):
            print("[flow-tag] Aufraeumen: %s" % str(e)[:100], flush=True)
        return 0


def tag_statistik(client, index=None):
    index = index or TAG_INDEX
    try:
        r = client.search(index=index, body={
            "size": 0, "track_total_hits": True,
            "aggs": {"tage": {"cardinality": {"field": "tag"}},
                     "unvoll": {"filter": {"term": {"unvollstaendig": True}}}}})
        a = r.get("aggregations") or {}
        return {"dokumente": int((r.get("hits") or {}).get("total", {}).get("value", 0)),
                "tage": int((a.get("tage") or {}).get("value", 0)),
                "unvollstaendig": int((a.get("unvoll") or {}).get("doc_count", 0))}
    except Exception:
        return {"dokumente": 0, "tage": 0, "unvollstaendig": 0}
