"""
nghls - Systemstatus und Quellenabdeckung


Read-only. Beantwortet zwei Fragen, die die Übersicht nicht beantworten konnte:

1. Wie viele Ereignisse kommen wirklich? (exakt, nicht gedeckelt)
2. Welche Assets sieht welche Quelle nicht? (blinde Flecken benennen)

Grundsatz: Eine Quelle, die "ok" meldet, während sie 40 % der Hosts nicht sieht,
ist schlimmer als eine, die schweigt. Deshalb ist die Abdeckung kein Zusatz,
sondern der Kern dieser Seite.

Die Quellen-Partition (intern/extern) folgt Quellen_Partition.md:
  UDM       -> externe Flows
  softflowd -> interne Flows (Proxmox vmbr0)
Eine gemeinsame IPFIX-Zahl würde verschweigen, welche der beiden ausgefallen ist.
"""
import os
import time
from datetime import datetime, timezone, timedelta

import requests
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

import bestand
import cache
import wan as wan_module
import settings
import sources_meta
import host_events

import intern

router = APIRouter()

# Von main.py gesetzt
client = None
templates = None
TZ = None
STREAM_OK = 60
STREAM_WARN = 300

# Die UI fragt die eigene API (Harrys `/api/assets/konsistenz`), statt

# die Prüfung ein zweites Mal zu implementieren. Fehlt sie, sagt der Abschnitt das.
INGEST_URL = os.getenv("INGEST_URL", "http://ndr-ingest:8090").rstrip("/")

KONSISTENZ_LABELS = {
    "ip_alt_fremd": "Alte IP gehört einem anderen Asset",
    "mac_mehrfach": "MAC mehrfach vergeben",
    "name_leer": "Name fehlt",
    "name_rand_leerzeichen": "Leerzeichen am Namensrand",
    "ohne_mac_und_uuid": "ohne MAC und UUID",
    "first_after_last": "first_seen nach last_seen",
    "randomisiert_ohne_flag": "randomisierte MAC ohne Flag",
}


def konsistenz():
    """Live aus der API - Zahlen von gestern wären hier wertlos."""
    try:
        r = requests.get(INGEST_URL + "/api/assets/konsistenz", timeout=4,
                        headers=intern.kopf())
    except requests.RequestException:
        return {"verfuegbar": False,
                "grund": "Konsistenz-API nicht erreichbar"}
    if r.status_code == 404:
        return {"verfuegbar": False,
                "grund": "Konsistenz-Endpunkt fehlt"}
    if r.status_code >= 400:
        return {"verfuegbar": False,
                "grund": f"Konsistenz-API antwortet {r.status_code}"}
    try:
        daten = r.json()
    except ValueError:
        return {"verfuegbar": False, "grund": "keine JSON-Antwort"}
    verstoesse = daten.get("verstoesse") or {}
    return {"verfuegbar": True,
            "geprueft": daten.get("geprueft"),
            "verstoesse": verstoesse,
            "beispiele": daten.get("beispiele") or {},
            "labels": KONSISTENZ_LABELS,
            "summe": sum(int(v or 0) for v in verstoesse.values())}

ASSET_INDEX = "ndr-assets"
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"
SYSLOG_INDEX = "ndr-syslog"

# Eine Zeile pro Feed.
def flow_exporters():
    """Pro Aufruf gebaut. : Rolle aus der Quelle.


    `udm` in sources.yaml ist extern, `ipfix` intern. Die Einstellungen
    EXPORTER_* ersetzen das nur, wenn sie gesetzt sind; SOURCE_* ist der
    Rueckfall fuer alte Installationen ohne Quellen.
    """
    label_intern = "IPFIX - " + str(settings.get("SOURCE_INTERNAL_LABEL"))
    try:
        import exporter
        rollen = exporter.rollen()
    except Exception:
        rollen = {"extern": [], "intern": []}
    rows = []
    for ip in rollen.get("extern") or []:
        rows.append({"ip": ip, "label": "IPFIX - UDM", "scope": "extern",
                     "note": "gerouteter Traffic"})
    for ip in rollen.get("intern") or []:
        rows.append({"ip": ip, "label": label_intern, "scope": "intern",
                     "note": "Proxmox prod, vmbr0"})
    if not rows:
        rows = [
            {"ip": settings.get("SOURCE_EXTERNAL"), "label": "IPFIX - UDM",
             "scope": "extern", "note": "gerouteter Traffic"},
            {"ip": settings.get("SOURCE_INTERNAL"), "label": label_intern,
             "scope": "intern", "note": "Proxmox prod, vmbr0"}]
    # Ohne IP gibt es keine Zeile; gleiche Adresse nicht doppelt.
    gesehen, sauber = set(), []
    for r in rows:
        if r["ip"] and r["ip"] not in gesehen:
            gesehen.add(r["ip"])
            sauber.append(r)
    return sauber


def init(app_client, app_templates, tz, stream_ok=60, stream_warn=300):
    global client, templates, TZ, STREAM_OK, STREAM_WARN
    client, templates, TZ = app_client, app_templates, tz
    STREAM_OK, STREAM_WARN = stream_ok, stream_warn
    wan_module.init(app_client, tz)


# ---------- Formatierung (deutsch, damit HTML und API nicht auseinanderlaufen) ----------

def _num(v):
    return f"{v:,}".replace(",", ".")


def _disp(value, relation):
    """A-102: Ein gedeckelter Zähler heißt '≥ 10.000', nicht '10.000'."""
    if value is None:
        return "-"
    return ("≥ " if relation == "gte" else "") + _num(value)


def _ago(seconds):
    if seconds is None:
        return "-"
    if seconds < 90:
        return f"vor {int(seconds)} s"
    if seconds < 5400:
        return f"vor {int(seconds / 60)} min"
    return f"vor {seconds / 3600:.1f} h".replace(".", ",")


def _local(dt):
    return dt.astimezone(TZ).isoformat(timespec="seconds")


def cve_feed():
    """: Stand des NVD-Feeds aus `ndr-cve-feed/_meta`.


    Die Glocke zeigt mit ihrer Mitteilung auf diese Box. Also muss die
    Seite dieselbe Zahl fuehren - sonst behauptet die Mitteilung etwas,
    das am Zielort nirgends steht.
    """
    try:
        s = client.get(index="ndr-cve-feed", id="_meta")["_source"]
    except Exception:
        return None
    stand = str(s.get("stand") or "")
    if not stand:
        return None
    try:
        t = datetime.fromisoformat(stand.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        alter_h = (datetime.now(timezone.utc) - t).total_seconds() / 3600
    except Exception:
        return None
    return {
        "stand_text": t.astimezone(TZ).strftime("%d.%m.%Y %H:%M"),
        "alter_h": round(alter_h, 1),
        "alter_text": (f"{int(alter_h)} h" if alter_h < 48
                       else f"{alter_h / 24:.1f} d".replace(".", ",")),
        "cves": int(s.get("cves") or 0),
        "neu": int(s.get("anzahl_dieses_laufs") or 0),
        "jahre": s.get("jahre") or [],
        "recent": bool(s.get("recent")),
        "fehler": s.get("fehler") or [],
        "veraltet": alter_h > 24,
    }


def _iso(value):
    """Index-Zeitstempel -> lokale Zeit mit Offset (A-104)."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _local(dt)
    except Exception:
        return str(value)


# ---------- Abfragen ----------

def _hour_window(now):
    """Fester, abgeschlossener Stundenbucket - kein bewegliches 'now-1h'."""
    end = now.replace(minute=0, second=0, microsecond=0)
    return end - timedelta(hours=1), end


def _range(field, start, end=None):
    r = {"range": {field: {"gte": start.astimezone(timezone.utc).isoformat()}}}
    if end is not None:
        r["range"][field]["lt"] = end.astimezone(timezone.utc).isoformat()
    return r


def count_exact(index, query=None):
    """A-101/A-102: `track_total_hits` abschalten wäre ein Deckel bei 10.000."""
    body = {"size": 0, "track_total_hits": True}
    if query is not None:
        body["query"] = query
    r = client.search(index=index, body=body)
    total = r["hits"]["total"]
    if isinstance(total, dict):
        return total["value"], total.get("relation", "eq")
    return total, "eq"


def last_seen(index, field, query=None):
    """Sekunden seit dem jüngsten Dokument - gemessen am Feld, das die
    Ankunft beschreibt (Flow: ingested_at, siehe F-1).

    `query` ist Pflicht, sobald mehrere Quellen denselben Index teilen: ohne
    Filter kommt der Zeitstempel aus dem ganzen Index und gilt dann für jede
    Zeile. Genau daran zeigte der gestoppte Lab-Exporteur „vor 4 s", obwohl
    sein jüngstes Dokument vier Stunden alt war.
    """
    body = {"size": 1, "sort": [{field: {"order": "desc"}}], "_source": [field]}
    if query is not None:
        body["query"] = query
    r = client.search(index=index, body=body)
    hits = r["hits"]["hits"]
    if not hits:
        return None
    ts = hits[0]["_source"].get(field)
    if not ts:
        return None
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - dt).total_seconds()


def assess(seconds):
    if seconds is None:
        return "down"
    if seconds < STREAM_OK:
        return "ok"
    if seconds < STREAM_WARN:
        return "warn"
    return "down"


def _source(key, label, sub, index, field, query, start, end, note=None):
    """Ein Feed. Fehler werden zur Anzeige 'down', nicht zum Stacktrace (A-14)."""
    entry = {
        "key": key, "label": label, "sub": sub, "note": note,
        "status": "down",
        "count": None, "count_display": "-", "count_relation": "eq",
        "count_current": None, "current_display": "-",
        "last_seen_s": None, "last_seen_display": "-",
        "status_display": "down",
        "window": {"from": _local(start), "to": _local(end), "tz": getattr(TZ, "key", str(TZ))},
    }
    try:
        q = {"bool": {"must": [query, _range(field, start, end)]}} if query else _range(field, start, end)
        value, relation = count_exact(index, q)

        q_now = {"bool": {"must": [query, _range(field, start)]}} if query else _range(field, start)
        current, _ = count_exact(index, q_now)

        entry["count"] = value
        entry["count_relation"] = relation
        entry["count_display"] = _disp(value, relation)
        entry["count_current"] = current
        entry["current_display"] = _num(current)
        # Pro Quelle, nicht indexweit.

        entry["last_seen_s"] = last_seen(index, field, query)
        entry["last_seen_display"] = _ago(entry["last_seen_s"])
        entry["status"] = assess(entry["last_seen_s"])
        entry["status_display"] = entry["status"]
    except (OSConnError, TransportError):
        entry["note"] = "nicht erreichbar"
    except Exception as e:
        entry["note"] = f"Fehler: {str(e)[:80]}"
    return entry


# Eine Zeile je Quelle, nicht je Pipeline. Die Namen entsprechen dem

# Katalog in sources_page; unbekannte Arten fallen auf ihren Schlüssel zurück.
SYSLOG_LABELS = {
    "udm": "UniFi Dream Machine",
    "unifi-ap": "UniFi Access Points",
    "synology": "Synology DSM",
    "homeassistant": "Home Assistant",
    "nginx": "nginx",
    "fritzbox": "FRITZ!Box",
}
# Teilstücke derselben Quelle: eigener Parser, aber eine Zeile auf dem Schirm.
SYSLOG_GRUPPEN = {"udm": ("udm", "udm-client", "udm-firewall")}
SYSLOG_REIHENFOLGE = ("udm", "unifi-ap", "synology", "homeassistant",
                      "nginx", "fritzbox")
DNS_LABELS = {"adguard": "AdGuard Home", "pihole": "Pi-hole (v6)"}


def _konfigurierte_kinds():
    """Arten aus data/sources.yaml - dieselbe Datei, die der Collector liest.

    Bewusst über sources_page: dort steht der Parser für das Format. Ein
    zweiter Parser hier würde beim nächsten Formatwechsel auseinanderlaufen.
    """
    try:
        from sources_page import load_sources
        daten, _ = load_sources()
        return set(daten.keys())
    except Exception:
        return set()


_FELD_CACHE = {}


def _feld(index, name):
    """: GEMESSEN auf.117 - der neue Index hat `source_kind` als

    `keyword`, der alte als `text` mit `.keyword`-Unterfeld. Stand hier fest
    `source_kind.keyword`, warf jede Abfrage auf dem neuen Index; `_hat_daten`
    fing die Ausnahme ab und meldete fuer JEDE Quelle "keine Daten in
    7 Tagen", obwohl 14.441 Syslog-Zeilen vorlagen. Also einmal das Mapping
    lesen und den richtigen Namen nehmen."""
    schluessel = (index, name)
    if schluessel in _FELD_CACHE:
        return _FELD_CACHE[schluessel]
    ziel = name
    try:
        m = client.indices.get_mapping(index=index)
        props = next(iter(m.values()))["mappings"].get("properties", {})
        art = props.get(name) or {}
        if art.get("type") == "text" and "keyword" in (art.get("fields") or {}):
            ziel = name + ".keyword"
    except Exception:
        pass
    _FELD_CACHE[schluessel] = ziel
    return ziel


def _kind_query(kind):
    feld = _feld(SYSLOG_INDEX, "source_kind")
    gruppe = SYSLOG_GRUPPEN.get(kind)
    werte = list(gruppe) if gruppe else [kind]
    return {"terms": {feld: werte}}


def _woche_nach_kind(week_start):
    """Syslog-Volumen je source_kind in 7 Tagen - eine Aggregation, keine N Abfragen."""
    r = client.search(index=SYSLOG_INDEX, body={
        "size": 0, "query": _range("@timestamp", week_start),
        "aggs": {"k": {"terms": {"field": _feld(SYSLOG_INDEX, "source_kind"),
                                 "size": 100}}}})
    return {b["key"]: b["doc_count"]
            for b in r["aggregations"]["k"]["buckets"]}


def _woche_nach_resolver(week_start):
    """DNS-Volumen je Auflöser in 7 Tagen."""
    r = client.search(index=DNS_INDEX, body={
        "size": 0, "query": _range("@timestamp", week_start),
        "aggs": {"r": {"terms": {"field": "resolver", "size": 20}}}})
    return {b["key"]: b["doc_count"]
            for b in r["aggregations"]["r"]["buckets"]}


# Arten, die ueber die API abgefragt werden oder deren Daten als

# Flows/DNS zaehlen. Sie gehoeren nicht in die Syslog-Zaehlung.
POLLER_KINDS = {"ha", "proxmox", "pbs", "fritzbox", "cloudflare", "unifi",
                "otx", "virustotal", "cve-feed", "ipfix"}


def build_sources():
    """Eine Zeile je Quelle - nicht je Pipeline.


    Syslog wird nach `source_kind` aufgeteilt; `udm-client` und `udm-firewall`
    gehören zur UDM-Zeile. DNS wird nach `resolver` aufgeteilt, IPFIX bleibt
    je Exporteur. Der Nenner ist „konfiguriert oder liefert in 7 Tagen"; was
    konfiguriert ist und schweigt, bleibt als Zeile mit „keine Daten" stehen.
    `unbekannt` ist keine Quelle, wird aber als Zahl zurückgegeben, damit ein
    Drittel der Ereignisse nicht stumm verschwindet.

    Vierundzwanzig Zählabfragen je Aufruf. Der Abdruck der beiden
    Konfigurationsdateien macht den Zwischenspeicher ungültig, sobald eine
    Quelle angelegt oder entfernt wird.
    """
    return cache.hole(f"build_sources:{_quellen_abdruck()}", 8,
                      _build_sources_berechnen)


def _quellen_abdruck():
    """mtime von sources.yaml und quellen.env - klein und schnell."""
    teile = []
    for p in (os.getenv("SOURCES_YAML", "/app/data/sources.yaml"),
              os.getenv("QUELLEN_ENV", "/app/config/quellen.env")):
        try:
            teile.append(int(os.path.getmtime(p)))
        except Exception:
            teile.append(0)
    return tuple(teile)


def _build_sources_berechnen():
    now = datetime.now(TZ)
    start, end = _hour_window(now)
    week_start = now - timedelta(days=7)
    konfiguriert = _konfigurierte_kinds()

    def _hat_daten(index, field, query=None):
        """Daten im 7-Tage-Fenster - unabhängig vom Stundenstatus."""
        try:
            q = ({"bool": {"must": [query, _range(field, week_start)]}}
                 if query else _range(field, week_start))
            return count_exact(index, q)[0] > 0
        except Exception:
            # Nicht messbar heißt nicht „vorhanden": lieber nicht zählen.
            return False

    def _ampel(kind, s, gesehen):
        """Status nach Erwartungswert, nicht nach festen 60/300 s.

        Ein NAS, das stündlich sendet, ist nach 80 s nicht „warn"; Home
        Assistant ist ereignisgetrieben und darf tagelang ruhig sein. Die
        Erwartung steht in sources_meta - dieselbe Quelle wie die Quellenseite.
        """
        if not gesehen:
            return "down"
        try:
            meta = sources_meta.fuer(kind)
            z = sources_meta.zustand(s["last_seen_s"], meta.get("erwartet_s"),
                                     meta.get("modus"), True)
        except Exception:
            return "down"
        return {"ok": "ok", "warn": "warn"}.get(z, "down")

    def _fehlend(sources):
        out = []
        for s in sources:
            if not s.get("present"):
                continue
            if not s.get("hat_daten"):
                out.append({"label": s["label"], "reason": "no_data_7d"})
            elif s["status"] != "ok":
                out.append({"label": s["label"], "reason": "silent"})
        return out

    sources = []

    # ---- Syslog: je source_kind eine Zeile --------------------------------
    try:
        woche = _woche_nach_kind(week_start)
    except Exception:
        woche = {}
    kinds = set(woche) | konfiguriert
    kinds -= {"unbekannt", "adguard", "udm-client", "udm-firewall", "zonen"}
    # Poller und API-Quellen schreiben nie Syslog. Ihre Zeile in dieser

    # Liste war immer "keine Daten" - und damit stand die Uebersicht auf
    # "Quellen gestoert", obwohl die Quellenseite gruen war.
    kinds -= POLLER_KINDS
    if any(k in woche for k in SYSLOG_GRUPPEN["udm"]) or "udm" in konfiguriert:
        kinds.add("udm")

    def _reihenfolge(kind):
        pos = (SYSLOG_REIHENFOLGE.index(kind)
               if kind in SYSLOG_REIHENFOLGE else len(SYSLOG_REIHENFOLGE))
        return (pos, kind)

    for kind in sorted(kinds, key=_reihenfolge):
        q = _kind_query(kind)
        s = _source(f"syslog:{kind}", SYSLOG_LABELS.get(kind, kind), "Syslog",
                    SYSLOG_INDEX, "@timestamp", q, start, end)
        s["hat_daten"] = _hat_daten(SYSLOG_INDEX, "@timestamp", q)
        s["konfiguriert"] = kind in konfiguriert
        s["present"] = s["hat_daten"] or s["konfiguriert"]
        s["status"] = _ampel(kind, s, s["last_seen_s"] is not None)
        s["status_display"] = s["status"]
        if s["konfiguriert"] and not s["hat_daten"] and not s.get("note"):
            s["note"] = "keine Daten in 7 Tagen"
        sources.append(s)

    # ---- IPFIX: je Exporteur ----------------------------------------------
    for exp in flow_exporters():
        q = {"term": {"exporter_ip": exp["ip"]}}
        # Bewusst ingested_at: @timestamp ist die Flow-Zeit (bis 5 min älter).
        s = _source(
            f"ipfix:{exp['ip']}",
            exp["label"],
            f"{exp['scope']} · {exp['ip']}",
            FLOW_INDEX, "ingested_at", q, start, end,
            note=exp["note"])
        s["hat_daten"] = _hat_daten(FLOW_INDEX, "ingested_at", q)
        s["konfiguriert"] = True
        s["present"] = True
        s["status"] = _ampel("ipfix", s, s["last_seen_s"] is not None)
        s["status_display"] = s["status"]
        sources.append(s)

    # ---- DNS: je Auflöser -------------------------------------------------
    try:
        resolver = _woche_nach_resolver(week_start)
    except Exception:
        resolver = {}
    dns_arten = set(resolver) | (konfiguriert & set(DNS_LABELS))
    for name in sorted(dns_arten):
        q = {"term": {"resolver": name}}
        s = _source(f"dns:{name}", "DNS - " + DNS_LABELS.get(name, name),
                    "DNS", DNS_INDEX, "@timestamp", q, start, end)
        s["hat_daten"] = _hat_daten(DNS_INDEX, "@timestamp", q)
        s["konfiguriert"] = name in konfiguriert
        s["present"] = s["hat_daten"] or s["konfiguriert"]
        s["status"] = _ampel(name, s, s["last_seen_s"] is not None)
        s["status_display"] = s["status"]
        if s["konfiguriert"] and not s["hat_daten"] and not s.get("note"):
            s["note"] = "keine Daten in 7 Tagen"
        sources.append(s)

    vorhanden = [s for s in sources if s.get("present")]
    # "gestoert" heisst rot, nicht gelb: warn (Takt ueberschritten, aber noch
    # im Toleranzfenster) ist weiter "liefert" und kein Ausfall.
    healthy = sum(1 for s in vorhanden if s["status"] in ("ok", "warn"))
    return sources, {
        "healthy": healthy,
        "total": len(vorhanden),
        "fehlend": _fehlend(sources),
        "unbekannt": {"count": int(woche.get("unbekannt") or 0)},
        "generated_at": _local(now),
        "window": {"from": _local(start), "to": _local(end),
                   "tz": getattr(TZ, "key", str(TZ))}}


def _term_ips(index, field, size=10000):
    """Alle vorkommenden IPs eines Feldes. Gibt zusätzlich zurück, ob die
    Aggregation abgeschnitten wurde - eine stille Kappung wäre wieder eine Lüge."""
    r = client.search(index=index, body={
        "size": 0, "aggs": {"v": {"terms": {"field": field, "size": size}}}})
    agg = r["aggregations"]["v"]
    return ({b["key"] for b in agg["buckets"]},
            (agg.get("sum_other_doc_count") or 0) > 0)


def _is_internal(ip):
    """Nur interne Adressen: externe Flow-Partner sind erwartet, nicht unbekannt.
    Ohne diesen Filter zählt die Seite das halbe Internet als 'Asset fehlt'."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return False
    return a.is_private and not a.is_multicast and not a.is_link_local


def build_coverage():
    """A-105/A-106: Wer wird gesehen, wer nicht - und wer gar nicht."""
    r = client.search(index=ASSET_INDEX, body={
        "size": 1000, "_source": ["ip", "hostname", "role", "network"]})
    assets = [h["_source"] for h in r["hits"]["hits"]]
    assets = [a for a in assets if a.get("ip")]
    asset_ips = {a["ip"] for a in assets}

    dns_ips, dns_cut = _term_ips(DNS_INDEX, "client_ip")
    flow_src, src_cut = _term_ips(FLOW_INDEX, "src_ip")
    flow_dst, dst_cut = _term_ips(FLOW_INDEX, "dst_ip")
    flow_ips = flow_src | flow_dst

    def _brief(a):
        return {
            "ip": a["ip"],
            "name": a.get("hostname") or a["ip"],
            "role": a.get("role") or "",
            "network": a.get("network") or "",
        }

    def _sorted(items):
        return sorted(items, key=lambda a: str(a.get("hostname") or a["ip"]).lower())

    dns_only = _sorted([a for a in assets if a["ip"] in dns_ips and a["ip"] not in flow_ips])
    flow_only = _sorted([a for a in assets if a["ip"] in flow_ips and a["ip"] not in dns_ips])
    no_data = _sorted([a for a in assets if a["ip"] not in dns_ips and a["ip"] not in flow_ips])

    # Interne Adressen, die in den Daten auftauchen, aber kein Asset sind.
    # Externe Gegenstellen (das halbe Internet) sind erwartet und werden nicht gezählt.
    unknown = sorted(ip for ip in (dns_ips | flow_ips) - asset_ips if _is_internal(ip))

    return {
        "assets": len(assets),
        "with_dns": len(asset_ips & dns_ips),
        "with_flow": len(asset_ips & flow_ips),
        "with_both": len(asset_ips & dns_ips & flow_ips),
        "dns_only": {"count": len(dns_only), "examples": [_brief(a) for a in dns_only[:5]]},
        "flow_only": {"count": len(flow_only), "examples": [_brief(a) for a in flow_only[:5]]},
        "no_data": {"count": len(no_data), "examples": [_brief(a) for a in no_data[:5]]},
        "unknown_ips": {"count": len(unknown), "examples": unknown[:5]},
        "truncated": bool(dns_cut or src_cut or dst_cut),
    }


def missing_index(exc):
    """404 „index_not_found" heißt: noch keine Daten. Nicht: Speicher weg.
    Ein frisch installiertes System hat keine Indizes - das ist kein Ausfall."""
    status = getattr(exc, "status_code", None)
    if status is None:
        info = getattr(exc, "info", None)
        if isinstance(info, dict):
            status = info.get("status")
    return status == 404 or "index_not_found" in str(exc)


def empty_coverage(note):
    leer = {"count": 0, "examples": []}
    return {"assets": 0, "with_dns": 0, "with_flow": 0, "with_both": 0,
            "dns_only": dict(leer), "flow_only": dict(leer), "no_data": dict(leer),
            "unknown_ips": dict(leer), "truncated": False, "note": note}


BERICHT_ALTER_S = int(os.getenv("AUFRAEUM_BERICHT_ALTER_S", "3600"))


def _bericht_alter_s(b, pfad):
    from datetime import datetime as _dt, timezone as _tz
    alter = []
    if b:
        roh = b.get("ts")
        if roh:
            try:
                d = _dt.fromisoformat(str(roh).replace("Z", "+00:00"))
                if d.tzinfo is None:
                    d = d.replace(tzinfo=_tz.utc)
                alter.append((_dt.now(_tz.utc) - d).total_seconds())
            except Exception:
                pass
    try:
        alter.append(time.time() - os.path.getmtime(pfad))
    except Exception:
        pass
    return max(alter) if alter else None


def _bericht_neu_anfordern():
    """Discovery soll sofort einen neuen Bericht erstellen."""
    try:
        if client is None:
            return
        client.index(index="ndr-system", id="aufraeumen_bericht_auftrag", body={
            "status": "angefordert",
            "am": datetime.now(timezone.utc).isoformat()}, refresh=True)
    except Exception as e:
        print(f"[system] Bericht anfordern: {str(e)[:90]}", flush=True)


def _aufraeum_bericht():
    import json
    import os
    pfad = os.getenv("AUFRAEUM_BERICHT", "/app/data/aufraeumen-bericht.json")
    try:
        with open(pfad, encoding="utf-8") as f:
            b = json.load(f) or None
    except Exception:
        _bericht_neu_anfordern()
        return None
    if b and not b.get("pruefsumme"):
        try:
            import bereinigen as _b
            b["pruefsumme"] = _b._aufraeum_pruefsumme(b)
        except Exception:
            b["pruefsumme"] = ""
    alter = _bericht_alter_s(b, pfad)
    veraltet = bool(alter is None or alter > BERICHT_ALTER_S)
    if b:
        b["veraltet"] = veraltet
        b["alter_s"] = alter
    if veraltet:
        _bericht_neu_anfordern()
    return b


AUFRAEUM_ANTWORT_S = int(os.getenv("AUFRAEUM_ANTWORT_S", "600"))


def _lese_auftrag():
    try:
        if client is None:
            return None
        r = client.get(index="ndr-system", id="aufraeumen_auftrag")
        return (r or {}).get("_source") or None
    except Exception:
        return None


def _auftrag_zeit(job):
    from datetime import datetime as _dt, timezone as _tz
    for feld in ("start", "am", "zeit"):
        roh = (job or {}).get(feld)
        if not roh:
            continue
        try:
            d = _dt.fromisoformat(str(roh).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=_tz.utc)
            return ( _dt.now(_tz.utc) - d ).total_seconds()
        except Exception:
            continue
    return None


def _auftrag_anzeige(job):
    if not job:
        return {"status": "", "anzeige": "", "offen": False, "gesperrt": False,
                "text": "", "details": "", "art": "", "fehler": []}
    st = str(job.get("status") or "")
    if st in ("angefordert", "laeuft"):
        alter = _auftrag_zeit(job)
        if alter is not None and alter > AUFRAEUM_ANTWORT_S:
            return {"status": st, "anzeige": "keine_antwort", "offen": False,
                    "gesperrt": False,
                    "text": "Geräteerkennung antwortet nicht",
                    "details": "Der Auftrag liegt seit mehr als 10 Minuten ohne Antwort.",
                    "art": "warn", "fehler": []}
        text = ("Auftrag angenommen, läuft beim nächsten Lauf"
                if st == "angefordert" else "Auftrag läuft")
        return {"status": st, "anzeige": st, "offen": True, "gesperrt": True,
                "text": text, "details": "", "art": "warn", "fehler": []}
    z = job.get("zahlen") or {}
    try:
        a = int(z.get("A", job.get("A", 0)) or 0)
        b = int(z.get("B", job.get("B", 0)) or 0)
        c = int(z.get("C", job.get("C", 0)) or 0)
        f = int(z.get("F", job.get("F", 0)) or 0)
    except Exception:
        a = b = c = f = 0
    fehler = list(job.get("fehler") or [])
    if st == "erledigt":
        from datetime import datetime as _dt, timezone as _tz
        hhmm = ""
        roh = job.get("erledigt_am") or job.get("fertig_am") or job.get("zeit")
        try:
            d = _dt.fromisoformat(str(roh).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=_tz.utc)
            tz = TZ
            if tz is None:
                try:
                    from zoneinfo import ZoneInfo
                    tz = ZoneInfo(str(settings.get("DISPLAY_TZ") or "UTC"))
                except Exception:
                    tz = _tz.utc
            hhmm = d.astimezone(tz).strftime("%H:%M")
        except Exception:
            pass
        text = "Erledigt"
        if hhmm:
            text += " um " + hhmm
        text += ": %d entfernt, %d zusammengeführt" % (c + f, a)
        if b:
            text += ", %d repariert" % b
        details = "A %d · B %d · C %d · F %d" % (a, b, c, f)
        if fehler:
            details += " · Fehler: " + "; ".join(str(x) for x in fehler[:3])
        return {"status": st, "anzeige": st, "offen": False, "gesperrt": False,
                "text": text, "details": details, "art": "ok",
                "fehler": fehler}
    if st == "abbruch":
        grund = str(job.get("grund") or "unbekannter Grund")
        details = "A %d · B %d · C %d · F %d" % (a, b, c, f)
        return {"status": st, "anzeige": st, "offen": False, "gesperrt": False,
                "text": "Abgebrochen: " + grund, "details": details,
                "art": "fehler", "fehler": fehler}
    return {"status": st, "anzeige": st, "offen": False, "gesperrt": False,
            "text": "", "details": "", "art": "", "fehler": fehler}


def _aufraeum_zu_tun(bericht):
    if not bericht:
        return False
    for k in ("A", "B", "C"):
        if bericht.get(k):
            return True
    for x in (bericht.get("F") or []):
        if isinstance(x, dict) and x.get("entfernen"):
            return True
    return False


def _weiter(hinweis, art="ok", anker="#waechter"):
    from urllib.parse import quote
    return RedirectResponse(
        "/system?hinweis=%s&hinweis_art=%s%s" % (quote(str(hinweis or "")),
                                                quote(str(art or "ok")), anker),
        status_code=303)


def _waechter(bericht=None):
    """0.11.310 Punkt 10: UniFi x, nghls y, leere z, doppelte IPs n."""
    bericht = bericht if bericht is not None else _aufraeum_bericht()
    b = bericht or {}
    aus = {"unifi": b.get("unifi_anzahl") or 0,
           "unifi_online": b.get("unifi_online"),
           "unifi_offline": b.get("unifi_offline"),
           "unifi_netzgeraete": b.get("unifi_netzgeraete"),
           "unifi_aufgeschluesselt": ("unifi_online" in b
                                      and "unifi_offline" in b
                                      and "unifi_netzgeraete" in b),
           "nghls": 0, "leer": 0, "doppelte_ips": 0, "warnung": False}
    try:
        r = client.search(index="ndr-assets", body={
            "size": 3000,
            "_source": ["asset_key", "ip", "mac", "macs", "hostname",
                        "hostname_override", "archiviert",
                        "zusammengefuehrt_in", "praesenz"]})
        ips = {}
        for h in r.get("hits", {}).get("hits", []) or []:
            s = h.get("_source") or {}
            if s.get("archiviert") or s.get("zusammengefuehrt_in"):
                continue
            if not any(str(s.get(f) or "").strip() for f in
                       ("ip", "mac", "hostname", "hostname_override")):
                aus["leer"] += 1
            ip = str(s.get("ip") or "").strip()
            if ip:
                ips[ip] = ips.get(ip, 0) + 1
        aus["nghls"] = sum(ips.values()) + sum(
            1 for h in r.get("hits", {}).get("hits", []) or []
            if not str(((h.get("_source") or {}).get("ip") or "")).strip()
            and not (h.get("_source") or {}).get("archiviert")
            and not (h.get("_source") or {}).get("zusammengefuehrt_in"))
        aus["doppelte_ips"] = sum(v - 1 for v in ips.values() if v > 1)
    except Exception:
        pass
    aus["warnung"] = bool(aus["leer"] or aus["doppelte_ips"])
    return aus


def _gateway_plan():
    """Der gespeicherte Trockenlauf-Plan (falls vorhanden)."""
    try:
        r = client.get(index="ndr-system", id="unifi_gateway_plan")
        return r.get("_source") or None
    except Exception:
        return None


def build_system():
    t0 = time.perf_counter()
    try:
        sources, summary = build_sources()
    except (OSConnError, TransportError) as e:
        if not missing_index(e):
            return None
        sources, summary = [], {"healthy": 0, "total": 0,
                                "generated_at": _local(datetime.now(TZ)),
                                "window": None}
    try:
        coverage = build_coverage()
    except (OSConnError, TransportError) as e:
        coverage = empty_coverage("noch keine Daten" if missing_index(e)
                                  else "Speicher nicht erreichbar")
    summary["sources"] = sources
    summary["coverage"] = coverage
    # WAN und Auflöser - primär aus dem Syslog der UDM, sonst aus DNS+Flow

    summary["wan"] = wan_module.build_wan()
    # C: eine Zeile Host-Aufnahme (Index ndr-host, Aufnahme macht Harry)

    try:
        summary["host"] = host_events.aufnahme()
    except Exception:
        summary["host"] = {"vorhanden": False, "text": "nicht abfragbar",
                           "hinweis": None}
    # Konsistenz der Asset-Dokumente (live aus der API)

    summary["konsistenz"] = konsistenz()
    summary["bestand"] = bestand.zahlen()
    summary["elapsed_ms"] = round((time.perf_counter() - t0) * 1000)
    summary["thresholds"] = {"stream_ok_s": STREAM_OK, "stream_warn_s": STREAM_WARN}
    summary["degraded"] = [s["label"] for s in sources
                           if s.get("present") and s["status"] != "ok"]
    return summary


# ---------- Routen ----------

@router.get("/system", response_class=HTMLResponse)
def system_page(request: Request):
    try:
        data = cache.hole("system", 300, build_system)
    except Exception:
        data = None
    if data is None:
        return HTMLResponse(
            """<!doctype html><html lang="de"><head><meta charset="utf-8">
            <title>System - nghls</title><link rel="stylesheet" href="/static/style.css">
            </head><body><main class="card">
            <h1>OpenSearch nicht erreichbar</h1>
            <p>Ohne Speicher gibt es keinen Systemstatus. Der Status der Collector
            lässt sich in diesem Fall nicht von hier aus beurteilen.</p>
            <p><a class="back" href="/">← Übersicht</a></p></main></body></html>""",
            status_code=503)
    bericht = _aufraeum_bericht()
    auftrag = _auftrag_anzeige(_lese_auftrag())
    return templates.TemplateResponse("system.html", {
        "request": request, "s": data,
        # der Stand, auf den die Glocke zeigt.

        # die Update-Knöpfe nur für Angemeldete - die Endpunkte

        # antworten ohne Sitzung mit 401.
        "ist_admin": bool(getattr(request.state, "benutzer", None)),
        # Schwellen aus dem Lauf, nicht aus dem Template - sonst behauptet die
        # Seite 60 s, während der Code mit etwas anderem arbeitet.

        # Repo gegen Image - wird bei jedem Aufruf gelesen, nicht

        # beim Import; ein Pull waehrend der Laufzeit soll sichtbar sein.
        "staende": __import__("nghls_version").staende(),
        # warum hier keine neuere Fassung steht (kein Repo, kein

        # Abholer) - sonst stehen zwei gleiche Zahlen ohne Erklaerung da.
        "update_hinweis": __import__("updates").hinweis(),
        # fuer die Anzeige der neuesten Fassung (nur Lesetoken).

        "update_quelle": __import__("updates").quelle_anzeige(),
        # "Neueste Fassung" gehoert in die Karte, nicht nur in das

        # Ergebnis des Knopfs.
        "update_neueste": __import__("updates").lage_kurz(),
        "gateway_plan": _gateway_plan(),
        "aufraeum_bericht": bericht,
        "aufraeum_pruefsumme": (bericht or {}).get("pruefsumme") or "",
        "aufraeum_bericht_veraltet": bool(bericht is None
                                          or bericht.get("veraltet")),
        "aufraeum_auftrag": auftrag,
        "aufraeum_zu_tun": _aufraeum_zu_tun(bericht),
        "hinweis": str(request.query_params.get("hinweis") or ""),
        "hinweis_art": str(request.query_params.get("hinweis_art") or "ok"),
        "waechter": _waechter(bericht),
        # letzte Passwort-Aenderung (Zeit, Weg, Ergebnis).

        "anmeldung_letzte": __import__("anmeldung").letzte_aenderung(),
        "th": {"ok": STREAM_OK, "warn": STREAM_WARN}})


@router.post("/system/gateway-plan/bestaetigen")
def gateway_plan_bestaetigen_route(pruefsumme: str = Form("")):
    """Nur genau den angezeigten Plan bestaetigen (Pruefsumme)."""
    try:
        import unifi_namen as _un
        ok = bool(_un.gateway_plan_bestaetigen(client, pruefsumme or None))
        if not ok:
            print("[system] Gateway-Plan nicht bestaetigt (Pruefsumme)",
                  flush=True)
            return _weiter("Nicht bestätigt: Prüfsumme passt nicht oder der "
                           "Plan ist nicht mehr aktuell.", "fehler",
                           "#gateway-plan")
        try:
            import einrichtung
            einrichtung.anstossen("gateway")
        except Exception:
            pass
        cache.verwerfen("system")
        return _weiter("Bestätigt - wird beim nächsten Lauf ausgeführt.",
                       "ok", "#gateway-plan")
    except Exception as e:
        print(f"[system] Gateway-Plan bestaetigen: {str(e)[:90]}", flush=True)
        return _weiter("Nicht bestätigt: " + str(e)[:120], "fehler",
                       "#gateway-plan")


@router.post("/system/aufraeumen/starten")
def aufraeumen_starten_route(pruefsumme: str = Form("")):
    """Knopf „Aufraeumen starten": Pruefsumme des Berichts bestaetigen."""
    vorher = _auftrag_anzeige(_lese_auftrag())
    if vorher.get("gesperrt"):
        return _weiter("Auftrag läuft bereits - es wird kein zweiter "
                       "angelegt.", "warn", "#waechter")
    b = _aufraeum_bericht() or {}
    if b.get("veraltet"):
        return _weiter("Nicht gestartet: Der Bericht ist veraltet. "
                       "Ein neuer Bericht wird sofort erstellt.",
                       "fehler", "#waechter")
    ps = b.get("pruefsumme") or ""
    if not ps or not pruefsumme or str(pruefsumme) != str(ps):
        print("[system] Aufraeumen nicht gestartet (Pruefsumme)", flush=True)
        if b.get("veraltet"):
            return _weiter("Nicht gestartet: Der Bericht ist veraltet. "
                           "Ein neuer Bericht wird sofort erstellt.",
                           "fehler", "#waechter")
        return _weiter("Nicht gestartet: Prüfsumme passt nicht - bitte "
                       "Bericht neu laden.", "fehler", "#waechter")
    try:
        from datetime import datetime, timezone
        jetzt = datetime.now(timezone.utc).isoformat()
        client.index(index="ndr-system", id="aufraeumen_auftrag", body={
            "status": "angefordert", "pruefsumme": ps,
            "am": jetzt, "zeit": jetzt, "zahlen": {}, "fehler": []},
            refresh=True)
        cache.verwerfen("system")
        try:
            import einrichtung
            einrichtung.anstossen("aufraeumen")
        except Exception:
            pass
        return _weiter("Auftrag angenommen, läuft beim nächsten Lauf.",
                       "ok", "#waechter")
    except Exception as e:
        print(f"[system] Aufraeumen starten: {str(e)[:90]}", flush=True)
        return _weiter("Nicht gestartet: " + str(e)[:120], "fehler",
                       "#waechter")


@router.get("/system/aufraeumen/status")
def aufraeumen_status_route():
    return JSONResponse(_auftrag_anzeige(_lese_auftrag()))


@router.post("/system/update-quelle")
def update_quelle(repo: str = Form(""), token: str = Form("")):
    """: Repo und Lesetoken fuer die Anzeige der neuesten Fassung.


    Der Token wird nur zum Lesen der Tag-Liste benutzt (GitHub-API). Er
    wird nie angezeigt, nur „hinterlegt" - und er landet in
    `config/quellen.env`, nicht im Repo.
    """
    import einrichtung

    werte = {}
    if repo.strip():
        werte["GITHUB_REPO"] = repo.strip()
    if token.strip():
        werte["GITHUB_TOKEN"] = token.strip()
    if werte:
        einrichtung.quellen_schreiben(werte)
    return RedirectResponse(url="/system#version", status_code=303)


@router.get("/api/system")
def api_system():
    """Dieselben Zahlen wie /system - eine Quelle, zwei Ausgaben."""
    data = build_system()
    if data is None:
        return JSONResponse({"error": "OpenSearch nicht erreichbar"}, status_code=503)
    return data
