# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Berichte als eigenstaendige HTML-Dateien.


Ein Bericht ist eine Datei, kein Bildschirm: er wird einmal erzeugt, liegt in
`ndr-berichte` und aendert sich nie wieder. Wer in vier Wochen nachschaut,
sieht den Stand von damals.

Kein PDF (der Browser druckt), kein Modell (der Bericht wird aus Daten
gebaut), keine zweite Risikorechnung (die Konten kommen aus `ndr-risk`, der
Satz aus `risk.satz` - dieselbe Quelle wie die Oberflaeche).
"""
import html
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import risk
from schwachstellen import LIST_CLOSED
import settings
import versand

router = APIRouter()
client = None
templates = None
TZ = timezone.utc

INDEX = "ndr-berichte"
ASSETS = "ndr-assets"
FINDINGS = "ndr-findings"
ALERTS = "ndr-alerts"
SCANS = "ndr-scan-jobs"
SCHWACH = "ndr-schwachstellen"
FREIGABEN = "ndr-freigaben"
RISK = "ndr-risk"

FRIST_H = 24.0          # laenger still = lueckenhaft
ZEITRAUM_H = 24.0       # Momentaufnahme: die letzten 24 Stunden

MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "id": {"type": "keyword"},
        "typ": {"type": "keyword"},
        "von": {"type": "date"},
        "bis": {"type": "date"},
        "erzeugt_am": {"type": "date"},
        "groesse": {"type": "long"},
        "datenlage": {"type": "keyword"},
        "kanal": {"type": "keyword"},
        # Versand. Nur diese vier Felder werden je Bericht ergaenzt; der

        # Inhalt selbst wird nie mehr angefasst.
        "gesendet_am": {"type": "date"},
        "gesendet_kanal": {"type": "keyword"},
        "gesendet_an": {"type": "keyword"},
        "gesendet_fehler": {"type": "text", "index": False},
        # -Abnahme: Erfolg und Versuch sind zwei Dinge. `versucht_am` wird

        # bei JEDEM Versuch gesetzt, `gesendet_am` nur beim Erfolg.
        "versucht_am": {"type": "date"},
        # Jeder erfolgreiche Versand haengt einen Eintrag an; gesendet_am bleibt
        # der letzte. So hat ein zweimal gesendeter Bericht zwei Zeitstempel
        # und trotzdem einen Inhalt.
        "gesendet_verlauf": {"type": "object", "enabled": False},
        # Die Datei liegt im Dokument; sie wird nie neu geschrieben.
        "inhalt": {"type": "text", "index": False},
    }},
}

QUELLEN = (
    ("Assets", ASSETS, ("updated_at", "last_seen")),
    ("Ereignisse", FINDINGS, ("ts",)),
    ("Alarme", ALERTS, ("@timestamp",)),
    ("Scan-Läufe", SCANS, ("zeitpunkt", "beendet")),
)


def init(os_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = os_client, app_templates, tz
    ensure_index()


def ensure_index():
    try:
        if not client.indices.exists(index=INDEX):
            client.indices.create(index=INDEX, body=MAPPING)
            print(f"[berichte] {INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[berichte] Index: {str(e)[:100]}", flush=True)


# ---------------------------------------------------------------- Helfer
def _jetzt():
    return datetime.now(timezone.utc)


def _parse(ts):
    if not ts:
        return None
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d


def _lokal(dt, spr="de"):
    if not dt:
        return "-"
    d = dt.astimezone(TZ)
    if spr == "en":
        return f"{d.day:02d} {MONATS_EN[d.month - 1]} {d.year} {d:%H:%M}"
    return d.strftime("%d.%m.%Y %H:%M")


def _dauer(h, spr="de"):
    if h is None:
        return "-"
    if h < 1:
        return "just now" if spr == "en" else "gerade eben"
    if h < 48:
        return f"{int(h)} h ago" if spr == "en" else f"vor {int(h)} h"
    tage = int(h // 24)
    if spr == "en":
        return f"{tage} day ago" if tage == 1 else f"{tage} days ago"
    return "vor 1 Tag" if tage == 1 else f"vor {tage} Tagen"


def _esc(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def _zahl(n, spr="de"):
    if n is None:
        return "-"
    try:
        text = f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)
    return text if spr == "en" else text.replace(",", ".")


def _count(index, query):
    try:
        r = client.count(index=index, body={"query": query})
        return int(r["count"])
    except Exception:
        return None


def _search(index, body):
    try:
        return client.search(index=index, body=body)
    except Exception:
        return None


def _quellen(jetzt):
    """Welche Quelle hat zuletzt geliefert?"""

    aus = []
    for name, index, felder in QUELLEN:
        zuletzt, feld = None, None
        for f in felder:
            r = _search(index, {"size": 0, "aggs": {"m": {"max": {"field": f}}}})
            if not r:
                continue
            wert = (r.get("aggregations", {}).get("m") or {}).get("value_as_string")
            d = _parse(wert)
            if d:
                zuletzt, feld = d, f
                break
        alter = None
        if zuletzt:
            alter = round(max(0.0, (jetzt - zuletzt).total_seconds() / 3600), 1)
        aus.append({"name": name, "index": index, "feld": feld,
                    "zuletzt": zuletzt, "alter_h": alter,
                    "frisch": bool(alter is not None and alter < FRIST_H)})
    return aus


def _datenlage(quellen):
    frisch = sum(1 for q in quellen if q["frisch"])
    if frisch == len(quellen):
        return "vollständig"
    if frisch == 0:
        return "keine Daten"
    return "lückenhaft"


ROLLEN_MIT_AGENT = ["server", "hypervisor", "nas", "firewall", "resolver",
                    "switch", "workstation", "laptop", "client"]


def _geraete_ohne_daten():
    gesamt = _count(ASSETS, {"match_all": {}})
    mit_paketen = _count(ASSETS, {"exists": {"field": "quellen.pakete"}})
    mit_agent = _count(ASSETS, {"exists": {"field": "quellen.agent"}})
    mit_exposition = _count(ASSETS, {"exists": {"field": "exposition"}})

    ohne_paket_query = {"bool": {"must_not": [
        {"exists": {"field": "quellen.pakete"}}]}}
    ohne_paket_total = _count(ASSETS, ohne_paket_query)
    r = _search(ASSETS, {
        "size": 80, "query": ohne_paket_query, "sort": [{"ip": "asc"}],
        "_source": ["ip", "hostname", "hostname_override", "role"]})
    ohne_paket = []
    for h in (r["hits"]["hits"] if r else []):
        s = h["_source"]
        ohne_paket.append({"ip": s.get("ip"), "name": s.get("hostname_override")
                           or s.get("hostname") or s.get("ip"),
                           "rolle": s.get("role") or "-"})

    # Ein Agent ist nur dort zu erwarten, wo jemand ihn installieren kann -
    # ein Bewegungsmelder ohne Agent ist keine Luecke.
    ohne_agent_query = {"bool": {
        "must_not": [{"exists": {"field": "quellen.agent"}}],
        "filter": [{"terms": {"role": ROLLEN_MIT_AGENT}}]}}
    ohne_agent_total = _count(ASSETS, ohne_agent_query)
    r = _search(ASSETS, {
        "size": 40, "query": ohne_agent_query, "sort": [{"ip": "asc"}],
        "_source": ["ip", "hostname", "hostname_override", "role"]})
    ohne_agent = []
    for h in (r["hits"]["hits"] if r else []):
        s = h["_source"]
        ohne_agent.append({"ip": s.get("ip"), "name": s.get("hostname_override")
                            or s.get("hostname") or s.get("ip"),
                            "rolle": s.get("role") or "-"})

    return {"gesamt": gesamt, "mit_paketen": mit_paketen, "mit_agent": mit_agent,
            "mit_exposition": mit_exposition,
            "ohne_paketdaten": ohne_paket,
            "ohne_paketdaten_total": ohne_paket_total,
            "ohne_agent": ohne_agent, "ohne_agent_total": ohne_agent_total}


# ---------------------------------------------------------------- Inhalte
def _neu(von, bis, quellen):
    """Abschnitt 2: Geraete, KEV-Funde, Alarme im Zeitraum."""
    q = {x["index"]: x for x in quellen}

    neu_geraete, neu_total = [], None
    r = _search(ASSETS, {
        "size": 20, "track_total_hits": True,
        "query": {"range": {"first_seen": {"gte": von.isoformat(),
                                           "lte": bis.isoformat()}}},
        "sort": [{"first_seen": "desc"}],
        "_source": ["ip", "hostname", "hostname_override", "first_seen"]})
    if r:
        neu_total = r["hits"]["total"]["value"]
        for h in r["hits"]["hits"]:
            s = h["_source"]
            neu_geraete.append({
                "name": s.get("hostname_override") or s.get("hostname") or s.get("ip"),
                "ip": s.get("ip"), "seit": _parse(s.get("first_seen"))})

    kev, kev_total = [], None
    r = _search(SCHWACH, {
        "size": 20, "track_total_hits": True,
        "query": {"bool": {
            "must": [{"term": {"kev": True}},
                     {"range": {"stand": {"gte": von.isoformat(),
                                          "lte": bis.isoformat()}}}],
            # dieselbe Liste wie Liste und Kopf - nicht nur resolved.

            "must_not": [{"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
        "sort": [{"punkte": "desc"}],
        "_source": ["cve", "asset_id", "hostname", "paket", "punkte", "stand"]})
    if r:
        kev_total = r["hits"]["total"]["value"]
        for h in r["hits"]["hits"]:
            s = h["_source"]
            kev.append({"cve": s.get("cve"), "asset": s.get("hostname")
                        or s.get("asset_id"), "paket": s.get("paket"),
                        "punkte": s.get("punkte")})

    alarme, alarm_total, nach_schwere = [], None, []
    r = _search(ALERTS, {
        "size": 20, "track_total_hits": True,
        "query": {"range": {"@timestamp": {"gte": von.isoformat(),
                                            "lte": bis.isoformat()}}},
        "sort": [{"@timestamp": "desc"}],
        "_source": ["@timestamp", "asset_id", "asset_ip", "rule", "title",
                    "severity", "status"]})
    if r:
        alarm_total = r["hits"]["total"]["value"]
        for h in r["hits"]["hits"]:
            s = h["_source"]
            alarme.append({"zeit": _parse(s.get("@timestamp")),
                           "asset": s.get("asset_id") or s.get("asset_ip"),
                           "regel": s.get("rule"), "titel": s.get("title"),
                           "schwere": s.get("severity"), "status": s.get("status")})
    a = _search(ALERTS, {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": von.isoformat(),
                                            "lte": bis.isoformat()}}},
        "aggs": {"s": {"terms": {"field": "severity", "size": 10}}}})
    if a:
        nach_schwere = [(b["key"], b["doc_count"])
                        for b in a["aggregations"]["s"]["buckets"]]

    return {"neu_geraete": neu_geraete, "neu_total": neu_total,
            "kev": kev, "kev_total": kev_total,
            "alarme": alarme, "alarm_total": alarm_total,
            "nach_schwere": nach_schwere,
            "assets_frisch": q.get(ASSETS, {}).get("frisch", False),
            "alarme_frisch": q.get(ALERTS, {}).get("frisch", False),
            "assets_alter": q.get(ASSETS, {}).get("alter_h"),
            "alarme_alter": q.get(ALERTS, {}).get("alter_h")}


def _top_risiken(limit=3):
    """Abschnitt 3: die hoechsten Konten, neuestes je Asset, Belege inklusive."""
    r = _search(RISK, {
        "size": 3000, "sort": [{"ts": "desc"}],
        "_source": ["asset_id", "ts", "points", "level", "belege",
                    "top_contributors"]})
    neueste = {}
    for h in (r["hits"]["hits"] if r else []):
        s = h["_source"]
        aid = s.get("asset_id")
        if aid and aid not in neueste:
            neueste[aid] = s
    top = sorted(neueste.values(), key=lambda s: -float(s.get("points") or 0))
    top = top[:limit]

    ips = [s["asset_id"] for s in top if s.get("asset_id")]
    namen = {}
    if ips:
        a = _search(ASSETS, {"size": len(ips), "query": {"terms": {"ip": ips}},
                             "_source": ["ip", "hostname", "hostname_override",
                                         "role"]})
        for h in (a["hits"]["hits"] if a else []):
            s = h["_source"]
            namen[s.get("ip")] = {
                "name": s.get("hostname_override") or s.get("hostname")
                        or s.get("ip"),
                "rolle": s.get("role") or "-"}

    aus = []
    for s in top:
        aid = s.get("asset_id")
        info = namen.get(aid, {"name": aid, "rolle": "-"})
        belege = (s.get("belege") or [])[:10]
        aus.append({
            "ip": aid, "name": info["name"], "rolle": info["rolle"],
            "punkte": s.get("points"), "stufe": s.get("level"),
            "zeit": _parse(s.get("ts")),
            "satz": risk.satz(s),
            "belege": belege,
        })
    return aus


def _getan(von, bis):
    """Abschnitt 4: Freigaben und behobene Befunde im Zeitraum."""
    freigaben = []
    r = _search(FREIGABEN, {
        "size": 30, "track_total_hits": True,
        "query": {"bool": {"should": [
            {"range": {"erledigt_am": {"gte": von.isoformat(),
                                       "lte": bis.isoformat()}}},
            {"bool": {"must_not": [{"exists": {"field": "erledigt_am"}}],
                      "filter": [{"range": {"erstellt": {"gte": von.isoformat(),
                                                         "lte": bis.isoformat()}}}]}}],
            "minimum_should_match": 1}},
        "sort": [{"erstellt": "desc"}],
        "_source": ["asset_id", "art", "pakete", "status", "erstellt",
                    "erledigt_am"]})
    if r:
        for h in r["hits"]["hits"]:
            s = h["_source"]
            freigaben.append({
                "asset": s.get("asset_id"), "art": s.get("art"),
                "pakete": ", ".join(s.get("pakete") or []) or "-",
                "status": s.get("status") or "-",
                "zeit": _parse(s.get("erledigt_am") or s.get("erstellt"))})

    behoben = []
    r = _search(SCHWACH, {
        "size": 30, "track_total_hits": True,
        "query": {"bool": {"must": [
            {"term": {"status": "resolved"}},
            {"range": {"stand": {"gte": von.isoformat(),
                                 "lte": bis.isoformat()}}}]}},
        "sort": [{"stand": "desc"}],
        "_source": ["cve", "asset_id", "hostname", "paket", "stand"]})
    behoben_total = r["hits"]["total"]["value"] if r else None
    if r:
        for h in r["hits"]["hits"]:
            s = h["_source"]
            behoben.append({"cve": s.get("cve"),
                            "asset": s.get("hostname") or s.get("asset_id"),
                            "paket": s.get("paket"), "zeit": _parse(s.get("stand"))})
    return {"freigaben": freigaben, "behoben": behoben,
            "behoben_total": behoben_total}


def _offen(jetzt):
    """Abschnitt 5: was offen ist, mit Zustaendigkeit."""
    punkte = []

    r = _search(SCHWACH, {
        "size": 0,
        "query": {"bool": {"must": [{"term": {"kev": True}}],
                           "must_not": [{"terms": {"status":
                                                   list(LIST_CLOSED) + ["behoben"]}}]}},
        "aggs": {"a": {"terms": {"field": "asset_id", "size": 30}}}})
    if r:
        buckets = r["aggregations"]["a"]["buckets"]
        ips = [b["key"] for b in buckets]
        namen = {}
        if ips:
            a = _search(ASSETS, {
                "size": len(ips), "query": {"terms": {"ip": ips}},
                "_source": ["ip", "hostname", "hostname_override"]})
            for h in (a["hits"]["hits"] if a else []):
                s = h["_source"]
                namen[s.get("ip")] = (s.get("hostname_override")
                                      or s.get("hostname") or s.get("ip"))
        for b in buckets[:3]:
            name = namen.get(b["key"]) or b["key"]
            punkte.append({"art": "kev", "geraet": name, "n": b["doc_count"]})

    offene_alarme = _count(ALERTS, {"term": {"status": "open"}})
    if offene_alarme:
        punkte.append({"art": "alarme", "n": offene_alarme, "geraet": "-"})

    r = _search(ASSETS, {
        "size": 500, "query": {"exists": {"field": "quellen.agent"}},
        "_source": ["ip", "hostname", "hostname_override", "quellen.agent",
                    "praesenz.online"]})
    still = []
    for h in (r["hits"]["hits"] if r else []):
        s = h["_source"]
        d = _parse((s.get("quellen") or {}).get("agent"))
        if not d:
            continue
        h_alt = (jetzt - d).total_seconds() / 3600
        if h_alt >= 26:
            online = (s.get("praesenz") or {}).get("online")
            name = s.get("hostname_override") or s.get("hostname") or s.get("ip")
            zustand = ("aus" if online is False
                       else "online" if online is True else "unbekannt")
            still.append((h_alt, name, zustand))
    for h_alt, name, zustand in sorted(still, reverse=True)[:3]:
        punkte.append({"art": "agent", "geraet": name, "alter_h": h_alt,
                       "zustand": zustand})
    return punkte


# ---------------------------------------------------------------- Verlauf, Empfänger, Sprache
def _verlauf(jetzt, tage=14):
    """Alarme je Tag: eine Zahl ist ein Balken, keine Luecke."""

    start = (jetzt - timedelta(days=tage - 1)).replace(
        hour=0, minute=0, second=0, microsecond=0)
    r = _search(ALERTS, {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": start.isoformat(),
                                           "lte": jetzt.isoformat()}}},
        "aggs": {"tage": {
            "date_histogram": {
                "field": "@timestamp", "calendar_interval": "day",
                "time_zone": settings.get("DISPLAY_TZ") or "UTC", "min_doc_count": 0,
                "extended_bounds": {"min": start.isoformat(),
                                    "max": jetzt.isoformat()}},
            "aggs": {"s": {"terms": {"field": "severity", "size": 10}}}}}})
    if not r:
        return []
    aus = []
    for b in r["aggregations"]["tage"]["buckets"]:
        aus.append({
            "tag": (b.get("key_as_string") or "")[:10],
            "gesamt": b["doc_count"],
            "schwere": {x["key"]: x["doc_count"] for x in b["s"]["buckets"]},
        })
    return aus


def _empfaenger_text():
    """An wen geht der Bericht? Nur der konfigurierte Kanal, nie ein Geheimnis."""
    kanal = str(settings.get("BERICHT_KANAL") or "kein").strip().lower()
    if kanal == "smtp":
        roh = str(settings.get("SMTP_TO") or "")
        return ", ".join(t.strip() for t in roh.split(",") if t.strip()) or "-"
    if kanal == "telegram":
        chat = str(settings.get("TELEGRAM_CHAT_ID") or "").strip()
        return f"Telegram {chat}".strip()
    return ""


def _sprache(wahl=None):
    s = str(wahl or settings.get("BERICHT_SPRACHE") or "de").strip().lower()
    return s if s in ("de", "en") else "de"


# ---------------------------------------------------------------- HTML
# ---------------------------------------------------------------- Texte

# Der Bericht ist eine eigenstaendige Datei und wird verschickt. Darum liegen
# seine Texte hier und nicht im UI-Katalog: eine Sprache, die zum Empfaenger
# passt, keine Abhaengigkeit von einer Anfrage.
TEXTE = {
    "de": {
        "title": "nghls Bericht",
        "snapshot": "Momentaufnahme",
        "generated": "erzeugt {zeit}",
        "period": "Zeitraum {von} bis {bis}",
        "recipient": "Empfänger {an}",
        "recipient.none": "nicht eingerichtet",
        "state": "Lage",
        "state.ruhig": "ruhig",
        "state.angespannt": "angespannt",
        "state.kritisch": "kritisch",
        "reason.critical": "{n} kritische offene Alarme",
        "reason.critical_one": "1 kritischer offener Alarm",
        "reason.high": "{n} offene Alarme mit Schwere hoch",
        "reason.high_one": "1 offener Alarm mit Schwere hoch",
        "reason.kev": "{n} KEV-Funde offen",
        "reason.new": "{n} neue Geräte",
        "reason.new_one": "1 neues Gerät",
        "reason.sources": "{n} Quellen ohne Daten",
        "reason.sources_one": "1 Quelle ohne Daten",
        "reason.alerts_unknown": "Alarmlage unbekannt",
        "reason.quiet": "keine offenen Alarme mit hoher Schwere, alle Quellen frisch",
        "tile.alerts": "Alarme offen",
        "tile.alerts_sub": "{n} hoch · {m} mittel",
        "tile.new": "Neue Geräte",
        "tile.new_sub": "in den letzten 24 h",
        "tile.vulns": "Schwachstellen offen",
        "tile.vulns_sub": "{n} mit bekannter Ausnutzung (KEV)",
        "tile.coverage": "Abdeckung",
        "tile.coverage_sub": "Agent {a}/{g} · Paketdaten {p}/{g}",
        "tile.no_data": "keine Daten",
        "sec.happened": "Was ist passiert",
        "sec.pictures": "Die Lage in Bildern",
        "sec.actions": "Was ist zu tun",
        "app.sources": "Anhang A - Quellenlage und Geräte ohne Daten",
        "app.risks": "Anhang B - Die grössten Risiken",
        "app.done": "Anhang C - Was getan wurde",
        "p.alarms": "Im Zeitraum {von} bis {bis} wurden {n} Alarme ausgelöst ({v}).",
        "p.alarms_zero": "Im Zeitraum wurde kein Alarm ausgelöst.",
        "p.alarms_none": "Die Alarmquelle liefert seit {dauer} keine Daten - die Zahl der Alarme ist unbekannt, nicht null.",
        "p.alarms_unknown": "Die Alarmquelle ist nicht lesbar - die Zahl der Alarme ist unbekannt, nicht null.",
        "p.new": "{n} Geräte kamen neu hinzu.",
        "p.new_one": "Ein Gerät kam neu hinzu.",
        "p.new_zero": "Kein Gerät kam neu hinzu.",
        "p.assets_none": "Die Asset-Quelle liefert seit {dauer} keine Daten - neue Geräte sind unbekannt, nicht null.",
        "p.assets_unknown": "Die Asset-Quelle ist nicht lesbar - neue Geräte sind unbekannt, nicht null.",
        "p.vulns": "{n} Schwachstellen sind offen, {kev} davon mit bekannter Ausnutzung (KEV).",
        "p.vulns_one": "Eine Schwachstelle ist offen, {kev} mit bekannter Ausnutzung (KEV).",
        "p.vulns_unknown": "Die Schwachstellendaten sind nicht lesbar - die Zahl ist unbekannt, nicht null.",
        "p.top": "Das grösste Risiko trägt {name} mit {punkte} Punkten: {satz}",
        "p.top_none": "Kein Gerät ist derzeit bewertet.",
        "p.sources": "{f} von {g} Quellen liefern frische Daten.",
        "p.sources_gap": " Ohne Daten: {namen}.",
        "chart.alarms": "Alarme je Tag (14 Tage)",
        "chart.severity": "Offene Alarme nach Schwere",
        "chart.coverage": "Abdeckung",
        "chart.sources": "Quellen",
        "chart.no_data": "keine Daten",
        "chart.none": "keine offenen Alarme",
        "chart.open": "offen",
        "chart.agent": "Agent",
        "chart.pakete": "Paketdaten",
        "chart.exposition": "Exposition",
        "chart.of": "von {n}",
        "act.kev": "KEV-Patch freigeben: {geraet} ({n} Treffer)",
        "act.alerts": "{n} offene Alarme prüfen oder stummschalten",
        "act.alerts_one": "1 offenen Alarm prüfen oder stummschalten",
        "act.agent": "Agent prüfen: {geraet} - schweigt seit {dauer} ({zustand})",
        "act.source": "Quelle {name} prüfen - seit {dauer} keine Daten",
        "act.new": "{n} neue Geräte einordnen",
        "act.new_one": "Ein neues Gerät einordnen",
        "act.none": "Keine Massnahmen nötig.",
        "prio.hoch": "hoch",
        "prio.mittel": "mittel",
        "prio.niedrig": "niedrig",
        "col.prio": "Priorität",
        "col.what": "Massnahme",
        "col.who": "Zuständig",
        "wer.betreiber": "Betreiber",
        "wer.agent": "Agent prüfen",
        "agent.state.aus": "Gerät aus",
        "agent.state.online": "Gerät online",
        "agent.state.unbekannt": "Präsenz unbekannt",
        "sev.critical": "kritisch",
        "sev.high": "hoch",
        "sev.medium": "mittel",
        "sev.low": "niedrig",
        "sev.info": "info",
        "col.source": "Quelle",
        "col.last": "Zuletzt geliefert",
        "col.age": "Alter",
        "col.state": "Zustand",
        "state.fresh": "frisch",
        "state.stale": "keine Daten",
        "note.nozero": "Eine Quelle ohne frische Daten ist keine Null: In den Abschnitten steht dann „keine Daten“, nicht „0“.",
        "devices.total": "{n} Geräte im Bestand · {p} mit Paketdaten · {a} mit Agent · {x} mit Exposition.",
        "devices.nopaket": "Ohne Paketdaten ({shown} von {total})",
        "devices.noagent": "Server und Arbeitsplätze ohne Agent ({shown} von {total})",
        "devices.agent_note": "Ein Agent ist nur dort zu erwarten, wo jemand ihn installieren kann - ein Bewegungsmelder ohne Agent ist keine Lücke.",
        "more": "… und {n} weitere",
        "none": "keine",
        "sec.freigaben": "Freigaben",
        "sec.fixed": "Behobene Ereignisse",
        "col.time": "Zeit",
        "col.asset": "Gerät",
        "col.kind": "Art",
        "col.packages": "Pakete",
        "col.status": "Status",
        "col.cve": "CVE",
        "col.package": "Paket",
        "col.points": "Punkte",
        "col.part": "Teil",
        "col.evidence": "Beleg",
        "no.freigaben": "Im Zeitraum keine Freigaben.",
        "no.fixed": "Im Zeitraum keine behobenen Ereignisse.",
        "fixed_note": "{n} im Zeitraum als behoben geführt (Stand der letzten Messung; eine eigene „behoben am“-Zeit schreibt der Paketabgleich nicht).",
        "risk.unevaluated": "Noch nicht bewertet.",
        "risk.no_evidence": "keine Belege im Konto",
        "risk.none": "Keine bewerteten Geräte.",
        "footer": "Diese Datei ist eigenständig: keine Skripte, keine externen Schriften, keine Bilder von aussen. Sie ändert sich nicht mehr.",
    },
    "en": {
        "title": "nghls report",
        "snapshot": "Snapshot",
        "generated": "generated {zeit}",
        "period": "Period {von} to {bis}",
        "recipient": "Recipient {an}",
        "recipient.none": "not configured",
        "state": "State",
        "state.ruhig": "calm",
        "state.angespannt": "tense",
        "state.kritisch": "critical",
        "reason.critical": "{n} critical open alerts",
        "reason.critical_one": "1 critical open alert",
        "reason.high": "{n} open alerts of severity high",
        "reason.high_one": "1 open alert of severity high",
        "reason.kev": "{n} open KEV findings",
        "reason.new": "{n} new devices",
        "reason.new_one": "1 new device",
        "reason.sources": "{n} sources without data",
        "reason.sources_one": "1 source without data",
        "reason.alerts_unknown": "alert situation unknown",
        "reason.quiet": "no open alerts of high severity, all sources fresh",
        "tile.alerts": "Open alerts",
        "tile.alerts_sub": "{n} high · {m} medium",
        "tile.new": "New devices",
        "tile.new_sub": "in the last 24 h",
        "tile.vulns": "Open vulnerabilities",
        "tile.vulns_sub": "{n} with known exploitation (KEV)",
        "tile.coverage": "Coverage",
        "tile.coverage_sub": "agent {a}/{g} · package data {p}/{g}",
        "tile.no_data": "no data",
        "sec.happened": "What happened",
        "sec.pictures": "The situation in pictures",
        "sec.actions": "What to do",
        "app.sources": "Appendix A - Sources and devices without data",
        "app.risks": "Appendix B - The biggest risks",
        "app.done": "Appendix C - What was done",
        "p.alarms": "Between {von} and {bis}, {n} alerts were raised ({v}).",
        "p.alarms_zero": "No alert was raised in the period.",
        "p.alarms_none": "The alert source has delivered nothing for {dauer} - the number of alerts is unknown, not zero.",
        "p.alarms_unknown": "The alert source cannot be read - the number of alerts is unknown, not zero.",
        "p.new": "{n} devices appeared.",
        "p.new_one": "One device appeared.",
        "p.new_zero": "No device appeared.",
        "p.assets_none": "The asset source has delivered nothing for {dauer} - new devices are unknown, not zero.",
        "p.assets_unknown": "The asset source cannot be read - new devices are unknown, not zero.",
        "p.vulns": "{n} vulnerabilities are open, {kev} of them with known exploitation (KEV).",
        "p.vulns_one": "One vulnerability is open, {kev} with known exploitation (KEV).",
        "p.vulns_unknown": "The vulnerability data cannot be read - the number is unknown, not zero.",
        "p.top": "The biggest risk is {name} with {punkte} points: {satz}",
        "p.top_none": "No device is assessed at the moment.",
        "p.sources": "{f} of {g} sources deliver fresh data.",
        "p.sources_gap": " Without data: {namen}.",
        "chart.alarms": "Alerts per day (14 days)",
        "chart.severity": "Open alerts by severity",
        "chart.coverage": "Coverage",
        "chart.sources": "Sources",
        "chart.no_data": "no data",
        "chart.none": "no open alerts",
        "chart.open": "open",
        "chart.agent": "Agent",
        "chart.pakete": "Package data",
        "chart.exposition": "Exposure",
        "chart.of": "of {n}",
        "act.kev": "Approve KEV patch: {geraet} ({n} hits)",
        "act.alerts": "Review or mute {n} open alerts",
        "act.alerts_one": "Review or mute 1 open alert",
        "act.agent": "Check agent: {geraet} - silent for {dauer} ({zustand})",
        "act.source": "Check source {name} - no data for {dauer}",
        "act.new": "Classify {n} new devices",
        "act.new_one": "Classify one new device",
        "act.none": "No action required.",
        "prio.hoch": "high",
        "prio.mittel": "medium",
        "prio.niedrig": "low",
        "col.prio": "Priority",
        "col.what": "Action",
        "col.who": "Owner",
        "wer.betreiber": "Operator",
        "wer.agent": "Check agent",
        "agent.state.aus": "device off",
        "agent.state.online": "device online",
        "agent.state.unbekannt": "presence unknown",
        "sev.critical": "critical",
        "sev.high": "high",
        "sev.medium": "medium",
        "sev.low": "low",
        "sev.info": "info",
        "col.source": "Source",
        "col.last": "Last delivery",
        "col.age": "Age",
        "col.state": "State",
        "state.fresh": "fresh",
        "state.stale": "no data",
        "note.nozero": "A source without fresh data is not zero: the report says “no data”, not “0”.",
        "devices.total": "{n} devices in inventory · {p} with package data · {a} with agent · {x} with exposure.",
        "devices.nopaket": "Without package data ({shown} of {total})",
        "devices.noagent": "Servers and workstations without agent ({shown} of {total})",
        "devices.agent_note": "An agent is only expected where someone can install it - a motion sensor without an agent is no gap.",
        "more": "… and {n} more",
        "none": "none",
        "sec.freigaben": "Approvals",
        "sec.fixed": "Fixed events",
        "col.time": "Time",
        "col.asset": "Device",
        "col.kind": "Kind",
        "col.packages": "Packages",
        "col.status": "Status",
        "col.cve": "CVE",
        "col.package": "Package",
        "col.points": "Points",
        "col.part": "Part",
        "col.evidence": "Evidence",
        "no.freigaben": "No approvals in the period.",
        "no.fixed": "No fixed events in the period.",
        "fixed_note": "{n} marked as fixed in the period (state of the last measurement; the package comparison does not record its own “fixed at” time).",
        "risk.unevaluated": "Not assessed yet.",
        "risk.no_evidence": "no evidence in the account",
        "risk.none": "No assessed devices.",
        "footer": "This file is self-contained: no scripts, no external fonts, no images from outside. It will not change again.",
    },
}

SEV_ORDER = ("critical", "high", "medium", "low", "info")
# Schwärzbar: die Helligkeit trennt die Stufen auch in Graustufen.
SEV_FARBE = {"critical": "#6d1b12", "high": "#a8501f",
             "medium": "#c9a227", "low": "#7f8c9b", "info": "#c3cad3"}
MONATS_EN = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def T(spr, key, **werte):
    """Text aus dem Berichtskatalog; fehlt er, bleibt der Schluessel sichtbar."""
    text = (TEXTE.get(spr) or TEXTE["de"]).get(key)
    if text is None:
        text = TEXTE["de"].get(key, key)
    if werte:
        try:
            return text.format(**werte)
        except (KeyError, IndexError, ValueError):
            return text
    return text


def _aufzaehlung(teile, spr):
    """['a','b','c'] -> 'a, b und c.' (de) / 'a, b and c.' (en)."""
    teile = [t for t in teile if t]
    if not teile:
        return ""
    if len(teile) == 1:
        return teile[0] + "."
    return ", ".join(teile[:-1]) + (" und " if spr == "de" else " and ") + teile[-1] + "."


def _dauer_seit(h, spr):
    """Wie `_dauer`, aber ohne „vor“: „seit 6 Tagen“, „for 6 days“."""
    d = _dauer(h, spr)
    if spr == "de":
        return d[3:] if d.startswith("vor ") else d
    return d[:-4] if d.endswith(" ago") else d


def _kurzdatum(tag, spr):
    """'2026-12-02' -> '02.12.' (de) / '02 Dec' (en)."""
    s = str(tag or "")
    try:
        d = datetime.fromisoformat(s[:10])
    except ValueError:
        return s
    if spr == "en":
        return f"{d.day:02d} {MONATS_EN[d.month - 1]}"
    return f"{d.day:02d}.{d.month:02d}."


def _risk_satz(satz, spr):
    """Risikosatz aus `risk.satz` fuer Englisch uebersetzen (bekannte Muster)."""
    if spr == "de" or not satz:
        return satz
    import i18n
    import texte_en
    token = i18n.setze("en")
    try:
        return texte_en.alarm(satz)
    finally:
        i18n.zuruecksetzen(token)


# ---------------------------------------------------------------- Grafiken
def _svg_kopf(titel, b, h):
    return (f'<svg viewBox="0 0 {b} {h}" width="100%" role="img" '
            f'aria-label="{_esc(titel)}"><title>{_esc(titel)}</title>')


def _svg_platzhalter(b, h, text, titel):
    return (_svg_kopf(titel, b, h)
            + f'<rect x="1" y="1" width="{b - 2}" height="{h - 2}" rx="6" '
              f'fill="none" stroke="#c3cad3" stroke-dasharray="6 5"/>'
            + f'<text x="{b / 2}" y="{h / 2 + 5}" text-anchor="middle" '
              f'font-size="14" fill="#5b6472">{_esc(text)}</text></svg>')


def _svg_alarme(verlauf, spr, frisch=True):
    b, h = 860, 250
    l, r, o, u = 44, 16, 16, 44
    fw, fh = b - l - r, h - o - u
    titel = T(spr, "chart.alarms")
    if not frisch:
        return _svg_platzhalter(b, h, T(spr, "chart.no_data"), titel)
    tage = verlauf or []
    if not tage:
        return _svg_platzhalter(b, h, T(spr, "chart.no_data"), titel)
    max_n = max([int(d.get("gesamt") or 0) for d in tage] or [0])
    achse = max(1, max_n)
    teile = [_svg_kopf(titel, b, h)]
    for wert in (achse, achse // 2, 0):
        y = o + fh - (wert / achse) * fh
        teile.append(f'<line x1="{l}" y1="{y:.1f}" x2="{l + fw}" y2="{y:.1f}" '
                     f'stroke="#e3e7ee" stroke-width="1"/>')
        teile.append(f'<text x="{l - 8}" y="{y + 4:.1f}" text-anchor="end" '
                     f'font-size="11" fill="#5b6472">{_zahl(wert, spr)}</text>')
    n = len(tage)
    slot = fw / n
    bw = max(4.0, min(34.0, slot * 0.62))
    schritt = max(1, (n + 6) // 7)
    for idx, d in enumerate(tage):
        x = l + idx * slot + (slot - bw) / 2
        unten = o + fh
        for sev in SEV_ORDER:
            anzahl = int((d.get("schwere") or {}).get(sev) or 0)
            if anzahl <= 0:
                continue
            hh = anzahl / achse * fh
            unten -= hh
            teile.append(f'<rect x="{x:.1f}" y="{unten:.1f}" width="{bw:.1f}" '
                         f'height="{hh:.1f}" fill="{SEV_FARBE[sev]}"/>')
        if idx % schritt == 0 or idx == n - 1:
            teile.append(f'<text x="{x + bw / 2:.1f}" y="{o + fh + 16}" '
                         f'text-anchor="middle" font-size="10" '
                         f'fill="#5b6472">{_esc(_kurzdatum(d.get("tag"), spr))}</text>')
    teile.append(f'<line x1="{l}" y1="{o + fh}" x2="{l + fw}" y2="{o + fh}" '
                 f'stroke="#9aa3ad" stroke-width="1"/></svg>')
    return "".join(teile)


def _svg_schwere(k, spr):
    b, h = 430, 230
    titel = T(spr, "chart.severity")
    alarme = k.get("offene_alarme")
    if alarme is None:
        return _svg_platzhalter(b, h, T(spr, "chart.no_data"), titel)
    gesamt = int(alarme.get("gesamt") or 0)
    sev = alarme.get("schwere") or {}
    cx, cy, rad, sw = 118, 112, 60, 24
    umfang = 2 * 3.141592653589793 * rad
    teile = [_svg_kopf(titel, b, h),
             f'<circle cx="{cx}" cy="{cy}" r="{rad}" fill="none" '
             f'stroke="#e3e7ee" stroke-width="{sw}"/>']
    if gesamt:
        offset = 0.0
        for name in SEV_ORDER:
            anzahl = int(sev.get(name) or 0)
            if anzahl <= 0:
                continue
            laenge = umfang * anzahl / gesamt
            teile.append(
                f'<circle cx="{cx}" cy="{cy}" r="{rad}" fill="none" '
                f'stroke="{SEV_FARBE[name]}" stroke-width="{sw}" '
                f'stroke-dasharray="{laenge:.2f} {umfang - laenge:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" '
                f'transform="rotate(-90 {cx} {cy})"/>')
            offset += laenge
    teile.append(f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" '
                 f'font-size="28" font-weight="600" fill="#151a21">{_zahl(gesamt, spr)}</text>')
    teile.append(f'<text x="{cx}" y="{cy + 18}" text-anchor="middle" '
                 f'font-size="11" fill="#5b6472">{_esc(T(spr, "chart.open"))}</text>')
    if gesamt == 0:
        teile.append(f'<text x="230" y="116" font-size="13" fill="#5b6472">'
                     f'{_esc(T(spr, "chart.none"))}</text>')
    else:
        y = 42
        for name in SEV_ORDER:
            anzahl = int(sev.get(name) or 0)
            if anzahl <= 0:
                continue
            pct = round(100 * anzahl / gesamt)
            teile.append(f'<rect x="230" y="{y - 9}" width="11" height="11" '
                         f'fill="{SEV_FARBE[name]}"/>')
            teile.append(f'<text x="248" y="{y}" font-size="12" fill="#151a21">'
                         f'{_esc(T(spr, "sev." + name))} · {_zahl(anzahl, spr)} '
                         f'({pct} %)</text>')
            y += 22
    teile.append('</svg>')
    return "".join(teile)


def _svg_abdeckung(k, spr):
    b, h = 860, 170
    titel = T(spr, "chart.coverage")
    gesamt = k.get("assets")
    if gesamt is None:
        return _svg_platzhalter(b, h, T(spr, "chart.no_data"), titel)
    zeilen = ((T(spr, "chart.agent"), k.get("mit_agent")),
              (T(spr, "chart.pakete"), k.get("mit_paketen")),
              (T(spr, "chart.exposition"), k.get("mit_exposition")))
    teile = [_svg_kopf(titel, b, h)]
    x0, x1 = 170.0, 740.0
    breite = x1 - x0
    y = 34.0
    for name, wert in zeilen:
        teile.append(f'<text x="{x0 - 12}" y="{y + 12}" text-anchor="end" '
                     f'font-size="12" fill="#151a21">{_esc(name)}</text>')
        teile.append(f'<rect x="{x0}" y="{y}" width="{breite}" height="18" '
                     f'rx="3" fill="#eef1f6"/>')
        if wert is None:
            teile.append(f'<rect x="{x0}" y="{y}" width="{breite}" height="18" '
                         f'rx="3" fill="none" stroke="#c3cad3" '
                         f'stroke-dasharray="5 4"/>')
            wert_txt = T(spr, "chart.no_data")
        else:
            anteil = 0.0 if not gesamt else min(1.0, float(wert) / gesamt)
            if anteil > 0:
                teile.append(f'<rect x="{x0}" y="{y}" width="{breite * anteil:.1f}" '
                             f'height="18" rx="3" fill="#3a4250"/>')
            wert_txt = (f"{_zahl(wert, spr)} {T(spr, 'chart.of', n=_zahl(gesamt, spr))}"
                        f" · {round(100 * anteil)} %")
        teile.append(f'<text x="{x1 + 12}" y="{y + 13}" font-size="12" '
                     f'fill="#151a21">{_esc(wert_txt)}</text>')
        y += 40
    teile.append('</svg>')
    return "".join(teile)


def _svg_quellen(quellen, spr):
    b, h = 860, 92
    titel = T(spr, "chart.sources")
    if not quellen:
        return _svg_platzhalter(b, h, T(spr, "chart.no_data"), titel)
    n = len(quellen)
    rand = 10.0
    luecke = 10.0
    breite = (b - 2 * rand - (n - 1) * luecke) / n
    muster = "t341-quellen-schraffur"
    teile = [_svg_kopf(titel, b, h),
             f'<defs><pattern id="{muster}" width="6" height="6" '
             f'patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
             f'<line x1="0" y1="0" x2="0" y2="6" stroke="#9aa3ad" '
             f'stroke-width="2"/></pattern></defs>']
    x = rand
    for q in quellen:
        frisch = bool(q.get("frisch"))
        teile.append(f'<text x="{x:.1f}" y="20" font-size="12" fill="#151a21">'
                     f'{_esc(q.get("name") or "")}</text>')
        if frisch:
            teile.append(f'<rect x="{x:.1f}" y="30" width="{breite:.1f}" height="16" '
                         f'rx="3" fill="#3a4250"/>')
        else:
            teile.append(f'<rect x="{x:.1f}" y="30" width="{breite:.1f}" height="16" '
                         f'rx="3" fill="url(#{muster})" stroke="#9aa3ad"/>')
        zustand = T(spr, "state.fresh") if frisch else T(spr, "state.stale")
        teile.append(f'<text x="{x:.1f}" y="64" font-size="11" fill="#5b6472">'
                     f'{_esc(zustand)} · {_esc(_dauer(q.get("alter_h"), spr))}</text>')
        x += breite + luecke
    teile.append('</svg>')
    return "".join(teile)


# ---------------------------------------------------------------- Urteil und Masse
def _kennzahlen(neu, geraete):
    """Vier Kacheln und das Urteil - jeweils mit `None` statt einer erfundenen 0."""
    alarme = None
    if neu.get("alarme_frisch"):
        r = _search(ALERTS, {
            "size": 0, "query": {"term": {"status": "open"}},
            "aggs": {"s": {"terms": {"field": "severity", "size": 10}}}})
        if r:
            sev = {b["key"]: b["doc_count"]
                   for b in r["aggregations"]["s"]["buckets"]}
            alarme = {"gesamt": sum(sev.values()), "schwere": sev}

    schwach = _count(SCHWACH, {"bool": {
        "must_not": [{"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}})
    kev = _count(SCHWACH, {"bool": {
        "must": [{"term": {"kev": True}}],
        "must_not": [{"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}})

    frisch = bool(neu.get("assets_frisch"))
    return {
        "offene_alarme": alarme,
        "neue_geraete": neu.get("neu_total") if frisch else None,
        "schwach_offen": schwach,
        "kev_offen": kev,
        "assets": geraete.get("gesamt") if frisch else None,
        "mit_agent": geraete.get("mit_agent") if frisch else None,
        "mit_paketen": geraete.get("mit_paketen") if frisch else None,
        "mit_exposition": geraete.get("mit_exposition") if frisch else None,
    }


def _urteil(k, quellen):
    """Grad der Lage aus offenen Alarmen, KEV, neuen Geräten und Quellenlage."""
    alarme = k.get("offene_alarme")
    sev = (alarme or {}).get("schwere") or {}
    crit = int(sev.get("critical") or 0)
    high = int(sev.get("high") or 0)
    kev = int(k.get("kev_offen") or 0)
    neu = int(k.get("neue_geraete") or 0)
    fehlt = sum(1 for q in quellen if not q.get("frisch"))
    frisch = len(quellen) - fehlt

    if crit > 0 or high >= 10:
        grad = "kritisch"
    elif high >= 1 or kev >= 1 or neu >= 3 or fehlt > 0 \
            or alarme is None or k.get("assets") is None:
        grad = "angespannt"
    else:
        grad = "ruhig"
    if frisch == 0 and grad == "ruhig":
        grad = "angespannt"
    return grad


def _grund(k, quellen, spr):
    """Warum das Urteil so lautet - die Zahlen, aus denen es folgt."""
    teile = []
    alarme = k.get("offene_alarme")
    if alarme is None:
        teile.append(T(spr, "reason.alerts_unknown"))
    else:
        sev = alarme.get("schwere") or {}
        crit = int(sev.get("critical") or 0)
        if crit:
            teile.append(T(spr, "reason.critical_one" if crit == 1
                           else "reason.critical",
                           n="1" if crit == 1 else _zahl(crit, spr)))
        high = int(sev.get("high") or 0)
        if high:
            teile.append(T(spr, "reason.high_one" if high == 1
                           else "reason.high",
                           n="1" if high == 1 else _zahl(high, spr)))
    kev = int(k.get("kev_offen") or 0)
    if kev:
        teile.append(T(spr, "reason.kev", n=_zahl(kev, spr)))
    neu = int(k.get("neue_geraete") or 0)
    if neu:
        teile.append(T(spr, "reason.new_one" if neu == 1 else "reason.new",
                       n="1" if neu == 1 else _zahl(neu, spr)))
    fehlt = sum(1 for q in quellen if not q.get("frisch"))
    if fehlt:
        teile.append(T(spr, "reason.sources_one" if fehlt == 1
                       else "reason.sources",
                       n="1" if fehlt == 1 else _zahl(fehlt, spr)))
    if not teile:
        teile.append(T(spr, "reason.quiet"))
    return _aufzaehlung(teile, spr)


def _verteilung(nach_schwere, spr):
    """[('high', 41), …] -> '41 hoch, 81 mittel'."""
    rang = {k: i for i, k in enumerate(SEV_ORDER)}
    geordnet = sorted(((k, n) for k, n in (nach_schwere or []) if n),
                      key=lambda x: rang.get(x[0], 9))
    return ", ".join(f"{_zahl(n, spr)} {T(spr, 'sev.' + k)}"
                     for k, n in geordnet) or "-"


def _prosa(neu, k, risiken, quellen, spr, von, bis):
    """Drei bis fünf Saetze: das Wichtigste in Fliesstext, vor allen Tabellen."""
    saetze = []
    if not neu.get("alarme_frisch"):
        saetze.append(T(spr, "p.alarms_none",
                        dauer=_dauer(neu.get("alarme_alter"), spr)))
    elif neu.get("alarm_total") is None:
        saetze.append(T(spr, "p.alarms_unknown"))
    elif not neu.get("alarm_total"):
        saetze.append(T(spr, "p.alarms_zero"))
    else:
        saetze.append(T(spr, "p.alarms", von=_lokal(von, spr),
                        bis=_lokal(bis, spr), n=_zahl(neu["alarm_total"], spr),
                        v=_verteilung(neu.get("nach_schwere"), spr)))

    if not neu.get("assets_frisch"):
        saetze.append(T(spr, "p.assets_none",
                        dauer=_dauer(neu.get("assets_alter"), spr)))
    elif neu.get("neu_total") is None:
        saetze.append(T(spr, "p.assets_unknown"))
    elif not neu.get("neu_total"):
        saetze.append(T(spr, "p.new_zero"))
    elif int(neu["neu_total"]) == 1:
        saetze.append(T(spr, "p.new_one"))
    else:
        saetze.append(T(spr, "p.new", n=_zahl(neu["neu_total"], spr)))

    if k.get("schwach_offen") is None:
        saetze.append(T(spr, "p.vulns_unknown"))
    elif int(k["schwach_offen"]) == 1:
        saetze.append(T(spr, "p.vulns_one",
                        kev=_zahl(k.get("kev_offen") or 0, spr)))
    else:
        saetze.append(T(spr, "p.vulns", n=_zahl(k["schwach_offen"], spr),
                        kev=_zahl(k.get("kev_offen") or 0, spr)))

    if risiken:
        r = risiken[0]
        saetze.append(T(spr, "p.top", name=r.get("name") or "-",
                        punkte=_zahl(r.get("punkte"), spr),
                        satz=_risk_satz(r.get("satz") or "", spr)
                        or T(spr, "risk.unevaluated")))
    else:
        saetze.append(T(spr, "p.top_none"))

    frisch = sum(1 for q in quellen if q.get("frisch"))
    luecken = [q.get("name") for q in quellen if not q.get("frisch")]
    saetze.append(T(spr, "p.sources", f=_zahl(frisch, spr), g=_zahl(len(quellen), spr))
                  + (T(spr, "p.sources_gap", namen=", ".join(luecken)) if luecken else ""))
    return " ".join(saetze)


def _massnahmen(offen, quellen, k, spr):
    """Nummerierte Empfehlungen mit Gerät und Priorität - vor den Tabellen."""
    punkte = []
    for p in offen or []:
        art = p.get("art")
        if art == "kev":
            punkte.append({
                "prio": "hoch", "geraet": p.get("geraet") or "-",
                "was": T(spr, "act.kev", geraet=p.get("geraet") or "-",
                         n=_zahl(p.get("n"), spr)),
                "wer": T(spr, "wer.betreiber")})
        elif art == "alarme":
            n_alarm = int(p.get("n") or 0)
            punkte.append({
                "prio": "hoch", "geraet": "-",
                "was": T(spr, "act.alerts_one" if n_alarm == 1
                         else "act.alerts", n=_zahl(n_alarm, spr)),
                "wer": T(spr, "wer.betreiber")})
        elif art == "agent":
            punkte.append({
                "prio": "mittel", "geraet": p.get("geraet") or "-",
                "was": T(spr, "act.agent", geraet=p.get("geraet") or "-",
                         dauer=_dauer_seit(p.get("alter_h"), spr),
                         zustand=T(spr, "agent.state."
                                   + str(p.get("zustand") or "unbekannt"))),
                "wer": T(spr, "wer.agent")})
    alle_frisch = any(q.get("frisch") for q in quellen)
    for q in quellen:
        if q.get("frisch"):
            continue
        punkte.append({
            "prio": "mittel" if alle_frisch else "hoch",
            "geraet": q.get("name") or "-",
            "was": T(spr, "act.source", name=q.get("name") or "-",
                     dauer=_dauer_seit(q.get("alter_h"), spr)),
            "wer": T(spr, "wer.betreiber")})
    neu = int(k.get("neue_geraete") or 0)
    if neu:
        punkte.append({
            "prio": "niedrig", "geraet": "-",
            "was": T(spr, "act.new_one" if neu == 1 else "act.new",
                     n=_zahl(neu, spr)),
            "wer": T(spr, "wer.betreiber")})
    rang = {"hoch": 0, "mittel": 1, "niedrig": 2}
    punkte.sort(key=lambda x: rang.get(x["prio"], 9))
    return punkte


# ---------------------------------------------------------------- HTML
CSS = """
:root { --fg:#151a21; --muted:#5b6472; --line:#dfe3ea; --soft:#f5f6f8;
        --amber:#b7791f; --red:#a03a2a; --green:#0f7d54; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem 1.25rem 3rem; background: #fff; color: var(--fg);
       font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       font-size: 15px; line-height: 1.5; }
main { max-width: 900px; margin: 0 auto; }
.kopf { border-bottom: 2px solid var(--fg); padding-bottom: .9rem; margin-bottom: 1.2rem; }
.kopf-oben { display: flex; justify-content: space-between; gap: 1rem;
             align-items: baseline; flex-wrap: wrap; }
.marke { font-weight: 700; letter-spacing: .04em; text-transform: uppercase;
         font-size: 12px; color: var(--muted); }
h1 { font-size: 30px; margin: .35rem 0 .2rem; letter-spacing: -.01em; }
h1.lage-ruhig { color: var(--green); }
h1.lage-angespannt { color: var(--amber); }
h1.lage-kritisch { color: var(--red); }
.urteil-satz { font-size: 16px; margin: 0 0 .5rem; max-width: 46em; }
.meta { color: var(--muted); font-size: 13px; margin: .15rem 0; }
h2 { font-size: 18px; margin: 0 0 .8rem; padding-bottom: .3rem;
     border-bottom: 1px solid var(--line); }
h3 { font-size: 14px; margin: 1rem 0 .35rem; }
.abschnitt { margin: 0 0 2rem; }
.fliesstext { font-size: 16px; margin: 0; max-width: 48em; }
.kacheln { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px;
           margin: 1rem 0 1.6rem; }
.kachel { border: 1px solid var(--line); border-radius: 6px; padding: .7rem .8rem;
          background: var(--soft); break-inside: avoid; }
.k-lab { font-size: 11px; text-transform: uppercase; letter-spacing: .05em;
         color: var(--muted); }
.k-wert { font-size: 26px; font-weight: 700; line-height: 1.15; margin: .15rem 0; }
.k-sub { font-size: 12px; color: var(--muted); }
.k-wert.bad { color: var(--red); }
.k-wert.warn { color: var(--amber); }
.k-wert.keine { color: var(--muted); }
.grafik { margin: 0 0 1.2rem; break-inside: avoid; }
.grafik h3 { margin-top: 0; }
.grafik-zwei { display: grid; grid-template-columns: 1fr 1fr; gap: 18px;
               break-inside: avoid; }
.grafik-zwei svg { width: 100%; height: auto; }
.legende { font-size: 12px; color: var(--muted); margin: .1rem 0 0; }
.legende .p { display: inline-block; width: 10px; height: 10px; margin: 0 4px 0 10px;
              vertical-align: -1px; }
ol.massnahmen { margin: .2rem 0 0; padding-left: 1.3rem; }
ol.massnahmen li { margin: .45rem 0; break-inside: avoid; }
.prio { display: inline-block; font-size: 10px; text-transform: uppercase;
        letter-spacing: .05em; border-radius: 3px; padding: 1px 6px;
        border: 1px solid var(--line); margin-right: 6px; }
.prio-hoch { color: #fff; background: var(--red); border-color: var(--red); }
.prio-mittel { color: #4a3a12; background: #f2d58a; border-color: #d9b955; }
.prio-niedrig { color: var(--muted); }
table { width: 100%; border-collapse: collapse; margin: .4rem 0 .8rem; font-size: 13px; }
th, td { text-align: left; padding: .3rem .45rem; border-bottom: 1px solid var(--line);
         vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.warn { color: var(--amber); }
.bad { color: var(--red); }
.ok { color: var(--green); }
.karte { border: 1px solid var(--line); border-radius: 6px; padding: .7rem .9rem;
         margin: .6rem 0; break-inside: avoid; }
.karte .satz { font-weight: 600; margin: .15rem 0 .5rem; }
.karte .kopf { display: flex; gap: .6rem; align-items: baseline; flex-wrap: wrap;
               border: none; padding: 0; margin: 0; }
.badge { display: inline-block; font-size: 11px; padding: 1px 6px; border-radius: 3px;
         border: 1px solid var(--line); color: var(--muted); }
.hinweis { color: var(--muted); font-size: 13px; }
ul { margin: .3rem 0 .8rem; padding-left: 1.2rem; }
li { margin: .15rem 0; }
footer { margin-top: 2.5rem; padding-top: .8rem; border-top: 1px solid var(--line);
         color: var(--muted); font-size: 12px; }
@page { size: A4; margin: 16mm 14mm; }
@media (max-width: 720px) {
  .kacheln { grid-template-columns: repeat(2, 1fr); }
  .grafik-zwei { grid-template-columns: 1fr; }
}
@media print {
  body { padding: 0; font-size: 10.5pt; -webkit-print-color-adjust: exact;
         print-color-adjust: exact; }
  .abschnitt.seite { break-before: page; }
  .kopf, .kacheln, .grafik, .karte, table, ol.massnahmen li { break-inside: avoid; }
  a { color: #000; text-decoration: none; }
  svg { max-width: 100%; height: auto; }
}
"""


def _html(rid, jetzt, von, bis, lage, quellen, geraete, neu, risiken, getan,
          offen, kennzahlen=None, verlauf=None, urteil=None, grund=None,
          empfaenger=None, spr="de"):
    e = _esc
    k = kennzahlen if kennzahlen is not None else _kennzahlen(neu, geraete)
    grad = urteil or _urteil(k, quellen)
    grund = grund or _grund(k, quellen, spr)
    verlauf = verlauf or []

    alarme = k.get("offene_alarme")
    sev = (alarme or {}).get("schwere") or {}

    def kachel(label, wert, sub, klasse=""):
        return (f'<div class="kachel"><div class="k-lab">{e(label)}</div>'
                f'<div class="k-wert {klasse}">{e(wert)}</div>'
                f'<div class="k-sub">{e(sub)}</div></div>')

    if alarme is None:
        k1 = kachel(T(spr, "tile.alerts"), "-", T(spr, "tile.no_data"), "keine")
    else:
        k1 = kachel(T(spr, "tile.alerts"), _zahl(alarme.get("gesamt"), spr),
                    T(spr, "tile.alerts_sub",
                      n=_zahl(int(sev.get("high") or 0), spr),
                      m=_zahl(int(sev.get("medium") or 0), spr)),
                    "bad" if int(sev.get("critical") or 0) or
                    int(sev.get("high") or 0) >= 10 else "warn")
    if k.get("neue_geraete") is None:
        k2 = kachel(T(spr, "tile.new"), "-", T(spr, "tile.no_data"), "keine")
    else:
        k2 = kachel(T(spr, "tile.new"), _zahl(k["neue_geraete"], spr),
                    T(spr, "tile.new_sub"))
    if k.get("schwach_offen") is None:
        k3 = kachel(T(spr, "tile.vulns"), "-", T(spr, "tile.no_data"), "keine")
    else:
        k3 = kachel(T(spr, "tile.vulns"), _zahl(k["schwach_offen"], spr),
                    T(spr, "tile.vulns_sub",
                      n=_zahl(k.get("kev_offen") or 0, spr)),
                    "warn" if int(k.get("kev_offen") or 0) else "")
    if k.get("assets") is None:
        k4 = kachel(T(spr, "tile.coverage"), "-", T(spr, "tile.no_data"), "keine")
    else:
        k4 = kachel(T(spr, "tile.coverage"),
                    f"{_zahl(k.get('mit_agent'), spr)} / {_zahl(k['assets'], spr)}",
                    T(spr, "tile.coverage_sub",
                      a=_zahl(k.get("mit_agent"), spr),
                      p=_zahl(k.get("mit_paketen"), spr),
                      g=_zahl(k["assets"], spr)))

    # Grafik-Legende fuer die gestapelten Balken
    legende = "".join(
        f'<span class="p" style="background:{SEV_FARBE[name]}"></span>'
        f'{e(T(spr, "sev." + name))}' for name in SEV_ORDER)

    # Anhang A - Quellenlage
    q_zeilen = "".join(
        f"<tr><td>{e(q['name'])}</td><td>{e(_lokal(q['zuletzt'], spr))}</td>"
        f"<td>{e(_dauer(q['alter_h'], spr))}</td>"
        f"<td class=\"{'ok' if q['frisch'] else 'bad'}\">"
        f"{e(T(spr, 'state.fresh') if q['frisch'] else T(spr, 'state.stale'))}"
        f"</td></tr>" for q in quellen)
    def _geraeteliste(liste, total):
        """Anhang bleibt lesbar: acht Namen in einer Zeile, der Rest als Zahl."""
        shown = (liste or [])[:8]
        teile = [f"{e(g['name'])} <span class=\"hinweis\">"
                 f"({e(g['ip'])}, {e(g['rolle'])})</span>" for g in shown]
        rest = max(0, int(total or 0) - len(shown))
        if rest:
            teile.append(e(T(spr, "more", n=_zahl(rest, spr))))
        inhalt = " · ".join(teile) or e(T(spr, "none"))
        return f'<p class="hinweis">{inhalt}</p>'

    ohne_paket = _geraeteliste(geraete["ohne_paketdaten"],
                               geraete["ohne_paketdaten_total"])
    ohne_agent = _geraeteliste(geraete["ohne_agent"],
                               geraete["ohne_agent_total"])

    # Anhang B - Risiken
    karten = []
    for r in risiken:
        belege = "".join(
            f"<tr><td>{e(b.get('teil'))}</td><td>{e(b.get('text'))}</td>"
            f"<td class=\"num\">{e(b.get('punkte'))}</td></tr>"
            for b in r["belege"])
        karten.append(f"""
  <div class="karte">
    <div class="kopf"><strong>{e(r['name'])}</strong>
      <span class="hinweis">{e(r['ip'])} · {e(r['rolle'])}</span>
      <span class="badge">{e(r['punkte'])} {e(T(spr, 'col.points'))} · {e(r['stufe'])}</span>
      <span class="hinweis">{e(_lokal(r['zeit'], spr))}</span></div>
    <p class="satz">{e(_risk_satz(r['satz'], spr) or T(spr, 'risk.unevaluated'))}</p>
    {'<table><thead><tr><th>' + e(T(spr, 'col.part')) + '</th><th>'
     + e(T(spr, 'col.evidence')) + '</th><th class="num">'
     + e(T(spr, 'col.points')) + '</th></tr></thead><tbody>' + belege
     + '</tbody></table>' if belege else '<p class="hinweis">'
     + e(T(spr, 'risk.no_evidence')) + '</p>'}
  </div>""")

    # Anhang C - getan
    freig = "".join(
        f"<tr><td>{e(f['zeit'] and _lokal(f['zeit'], spr))}</td>"
        f"<td>{e(f['asset'])}</td><td>{e(f['art'])}</td>"
        f"<td>{e(f['pakete'])}</td><td>{e(f['status'])}</td></tr>"
        for f in getan["freigaben"])
    behoben = "".join(
        f"<tr><td>{e(b['zeit'] and _lokal(b['zeit'], spr))}</td>"
        f"<td>{e(b['cve'])}</td><td>{e(b['asset'])}</td>"
        f"<td>{e(b['paket'])}</td></tr>"
        for b in getan["behoben"])

    massnahmen = _massnahmen(offen, quellen, k, spr)
    if massnahmen:
        massnahmen_html = "<ol class=\"massnahmen\">" + "".join(
            f"<li><span class=\"prio prio-{m['prio']}\">"
            f"{e(T(spr, 'prio.' + m['prio']))}</span>"
            f"<strong>{e(m['was'])}</strong> "
            f"<span class=\"hinweis\">· {e(m['wer'])}</span></li>"
            for m in massnahmen) + "</ol>"
    else:
        massnahmen_html = f"<p class=\"hinweis\">{e(T(spr, 'act.none'))}</p>"

    doc = f"""<!doctype html>
<html lang="{e(spr)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(T(spr, 'title'))} - {e(_lokal(bis, spr))}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<header class="kopf">
  <div class="kopf-oben">
    <span class="marke">{e(T(spr, 'title'))}</span>
    <span class="meta">{e(T(spr, 'snapshot'))} · {e(rid)}</span>
  </div>
  <h1 class="lage lage-{e(grad)}">{e(T(spr, 'state'))}: {e(T(spr, 'state.' + grad))}</h1>
  <p class="urteil-satz">{e(grund)}</p>
  <p class="meta">{e(T(spr, 'period', von=_lokal(von, spr), bis=_lokal(bis, spr)))} ·
     {e(T(spr, 'generated', zeit=_lokal(jetzt, spr)))} ·
     {e(T(spr, 'recipient', an=empfaenger or T(spr, 'recipient.none')))}</p>
</header>

<div class="kacheln">{k1}{k2}{k3}{k4}</div>

<section class="abschnitt">
  <h2>{e(T(spr, 'sec.happened'))}</h2>
  <p class="fliesstext">{e(_prosa(neu, k, risiken, quellen, spr, von, bis))}</p>
</section>

<section class="abschnitt seite">
  <h2>{e(T(spr, 'sec.pictures'))}</h2>
  <div class="grafik">
    <h3>{e(T(spr, 'chart.alarms'))}</h3>
    {_svg_alarme(verlauf, spr, bool(neu.get('alarme_frisch')))}
    <p class="legende">{legende}</p>
  </div>
  <div class="grafik-zwei">
    <div class="grafik">
      <h3>{e(T(spr, 'chart.severity'))}</h3>
      {_svg_schwere(k, spr)}
    </div>
    <div class="grafik">
      <h3>{e(T(spr, 'chart.sources'))}</h3>
      {_svg_quellen(quellen, spr)}
    </div>
  </div>
  <div class="grafik">
    <h3>{e(T(spr, 'chart.coverage'))}</h3>
    {_svg_abdeckung(k, spr)}
  </div>
</section>

<section class="abschnitt seite">
  <h2>{e(T(spr, 'sec.actions'))}</h2>
  {massnahmen_html}
</section>

<section class="abschnitt seite">
  <h2>{e(T(spr, 'app.sources'))}</h2>
  <table>
    <thead><tr><th>{e(T(spr, 'col.source'))}</th><th>{e(T(spr, 'col.last'))}</th>
      <th>{e(T(spr, 'col.age'))}</th><th>{e(T(spr, 'col.state'))}</th></tr></thead>
    <tbody>{q_zeilen}</tbody>
  </table>
  <p class="hinweis">{e(T(spr, 'note.nozero'))}</p>
  <p class="hinweis">{e(T(spr, 'devices.total', n=_zahl(geraete['gesamt'], spr),
                            p=_zahl(geraete['mit_paketen'], spr),
                            a=_zahl(geraete['mit_agent'], spr),
                            x=_zahl(geraete['mit_exposition'], spr)))}</p>

  <h3>{e(T(spr, 'devices.nopaket',
           shown=min(8, len(geraete['ohne_paketdaten'])),
           total=_zahl(geraete['ohne_paketdaten_total'], spr)))}</h3>
  {ohne_paket}

  <h3>{e(T(spr, 'devices.noagent',
           shown=min(8, len(geraete['ohne_agent'])),
           total=_zahl(geraete['ohne_agent_total'], spr)))}</h3>
  <p class="hinweis">{e(T(spr, 'devices.agent_note'))}</p>
  {ohne_agent}
</section>

<section class="abschnitt seite">
  <h2>{e(T(spr, 'app.risks'))}</h2>
  {''.join(karten) or '<p class="hinweis">' + e(T(spr, 'risk.none')) + '</p>'}
</section>

<section class="abschnitt seite">
  <h2>{e(T(spr, 'app.done'))}</h2>
  <h3>{e(T(spr, 'sec.freigaben'))}</h3>
  {'<table><thead><tr><th>' + e(T(spr, 'col.time')) + '</th><th>'
   + e(T(spr, 'col.asset')) + '</th><th>' + e(T(spr, 'col.kind')) + '</th><th>'
   + e(T(spr, 'col.packages')) + '</th><th>' + e(T(spr, 'col.status'))
   + '</th></tr></thead><tbody>' + freig + '</tbody></table>'
   if freig else '<p class="hinweis">' + e(T(spr, 'no.freigaben')) + '</p>'}
  <h3>{e(T(spr, 'sec.fixed'))}</h3>
  <p class="hinweis">{e(T(spr, 'fixed_note', n=_zahl(getan['behoben_total'], spr)))}</p>
  {'<table><thead><tr><th>' + e(T(spr, 'col.time')) + '</th><th>'
   + e(T(spr, 'col.cve')) + '</th><th>' + e(T(spr, 'col.asset')) + '</th><th>'
   + e(T(spr, 'col.package')) + '</th></tr></thead><tbody>' + behoben
   + '</tbody></table>'
   if behoben else '<p class="hinweis">' + e(T(spr, 'no.fixed')) + '</p>'}
</section>

<footer>{e(T(spr, 'footer'))}</footer>
</main>
</body>
</html>
"""
    #, Abnahme 3: keine URLs und keine Skripte in der Datei.

    return doc.replace("http://", "").replace("https://", "")


# ---------------------------------------------------------------- Erzeugen
def erzeuge(sprache=None):
    spr = _sprache(sprache)
    jetzt = _jetzt()
    bis = jetzt
    von = jetzt - timedelta(hours=ZEITRAUM_H)

    quellen = _quellen(jetzt)
    lage = _datenlage(quellen)
    geraete = _geraete_ohne_daten()
    neu = _neu(von, bis, quellen)
    risiken = _top_risiken(3)
    getan = _getan(von, bis)
    offen = _offen(jetzt)
    kennzahlen = _kennzahlen(neu, geraete)
    verlauf = _verlauf(jetzt)

    rid = ("bericht-" + jetzt.astimezone(TZ).strftime("%Y%m%d-%H%M")
           + "-" + secrets.token_hex(2))
    inhalt = _html(rid, jetzt, von, bis, lage, quellen, geraete, neu, risiken,
                   getan, offen, kennzahlen=kennzahlen, verlauf=verlauf,
                   urteil=_urteil(kennzahlen, quellen),
                   grund=_grund(kennzahlen, quellen, spr),
                   empfaenger=_empfaenger_text(), spr=spr)

    dokument = {
        "id": rid, "typ": "momentaufnahme",
        "von": von.isoformat(), "bis": bis.isoformat(),
        "erzeugt_am": jetzt.isoformat(),
        "groesse": len(inhalt.encode("utf-8")),
        "datenlage": lage, "kanal": settings.get("BERICHT_KANAL") or "kein",
        "inhalt": inhalt,
    }
    try:
        client.index(index=INDEX, id=rid, body=dokument, refresh="wait_for")
    except Exception as e:
        print(f"[berichte] schreiben: {str(e)[:120]}", flush=True)
        raise
    print(f"[berichte] {rid}: {dokument['groesse']} Bytes, {lage}", flush=True)
    return dokument


def liste(limit=100):
    r = _search(INDEX, {
        "size": limit, "sort": [{"erzeugt_am": "desc"}],
        "_source": ["id", "typ", "von", "bis", "erzeugt_am", "groesse",
                    "datenlage", "kanal", "gesendet_am", "gesendet_kanal",
                    "gesendet_an", "gesendet_fehler", "gesendet_verlauf",
                    "versucht_am"]})
    aus = []
    for h in (r["hits"]["hits"] if r else []):
        s = h["_source"]
        s["erzeugt_lokal"] = _lokal(_parse(s.get("erzeugt_am")))
        s["von_lokal"] = _lokal(_parse(s.get("von")))
        s["bis_lokal"] = _lokal(_parse(s.get("bis")))
        s["gesendet_lokal"] = _lokal(_parse(s.get("gesendet_am")))
        s["versucht_lokal"] = _lokal(_parse(s.get("versucht_am")))
        aus.append(s)
    return aus


def hole(rid):
    try:
        r = client.get(index=INDEX, id=rid)
        return r["_source"]
    except Exception:
        return None


# ---------------------------------------------------------------- Versand

def _markiere(rid, felder):
    """Ergaenzt nur die Versandfelder; der Inhalt bleibt unberuehrt."""
    try:
        client.update(index=INDEX, id=rid, body={"doc": felder},
                      refresh="wait_for")
        return True
    except Exception as e:
        print(f"[berichte] Versandvermerk {rid}: {str(e)[:120]}", flush=True)
        return False


def _kanal_waehlen(kanal=None):
    if kanal is not None and str(kanal).strip():
        return str(kanal).strip().lower()
    return str(settings.get("BERICHT_KANAL") or "kein").strip().lower()


def sende(rid, kanal=None):
    """Verschickt einen vorhandenen Bericht.

    Gibt (ok, kanal, an, grund, http_status) zurueck. Ein Fehlschlag ist kein
    Erfolg mit leerem Feld: er kommt als 502 mit Grund.
    """
    d = hole(rid)
    if not d:
        return False, _kanal_waehlen(kanal), "", "Bericht nicht gefunden", 404
    kanal = _kanal_waehlen(kanal)
    if kanal in ("", "kein"):
        return False, kanal, "", ("Kein Kanal eingerichtet - auf /settings in "
                                  "der Gruppe Berichte smtp oder telegram "
                                  "waehlen."), 400
    if kanal not in ("smtp", "telegram"):
        return False, kanal, "", f"unbekannter Kanal {kanal}", 400
    ok, an, grund = versand.senden(kanal, rid, d.get("inhalt") or "",
                                   d.get("datenlage") or "")
    if ok:
        jetzt = _jetzt().isoformat()
        verlauf = list(d.get("gesendet_verlauf") or [])
        verlauf.append({"am": jetzt, "kanal": kanal, "an": an})
        _markiere(rid, {"gesendet_am": jetzt, "versucht_am": jetzt,
                        "gesendet_kanal": kanal,
                        "gesendet_an": an, "gesendet_fehler": None,
                        "gesendet_verlauf": verlauf})
        print(f"[berichte] {rid} gesendet per {kanal}", flush=True)
        return True, kanal, an, "", 200
    # Fehlschlag: der letzte Erfolg bleibt stehen, aber der Versuch bekommt
    # eine eigene Zeit - sonst stehen "✓ 12:05" und "zuletzt fehlgeschlagen"
    # ununterscheidbar nebeneinander.

    _markiere(rid, {"gesendet_kanal": kanal, "gesendet_fehler": grund,
                    "versucht_am": _jetzt().isoformat()})
    print(f"[berichte] {rid} Versand per {kanal} fehlgeschlagen: {grund[:120]}",
          flush=True)
    return False, kanal, "", grund, 502


@router.post("/api/berichte/{rid}/senden")
def api_senden(rid: str, payload: dict | None = None):
    ok, kanal, an, grund, status = sende(rid, (payload or {}).get("kanal"))
    if ok:
        return {"gesendet": True, "kanal": kanal, "an": an}
    return JSONResponse({"gesendet": False, "kanal": kanal, "grund": grund},
                        status_code=status)


@router.post("/api/berichte/test")
def api_test(payload: dict | None = None):
    kanal = _kanal_waehlen((payload or {}).get("kanal"))
    if kanal in ("", "kein"):
        return JSONResponse({"gesendet": False,
                             "grund": "kein Kanal eingerichtet"}, 400)
    ok, an, grund = versand.test(kanal)
    if ok:
        return {"gesendet": True, "kanal": kanal, "an": an}
    return JSONResponse({"gesendet": False, "kanal": kanal, "grund": grund},
                        status_code=502)


# ---------------------------------------------------------------- Endpunkte
@router.post("/api/berichte")
def api_erzeuge(sprache: str = ""):
    try:
        d = erzeuge(sprache)
    except Exception as e:
        return JSONResponse({"ok": False, "fehler": str(e)[:200]}, 500)
    return {"id": d["id"], "url": f"/api/berichte/{d['id']}/html"}


@router.get("/api/berichte")
def api_liste():
    return {"berichte": liste()}


@router.get("/api/berichte/{rid}")
def api_datei(rid: str):
    d = hole(rid)
    if not d:
        return JSONResponse({"ok": False, "fehler": "nicht gefunden"}, 404)
    return HTMLResponse(content=d.get("inhalt") or "",
                        media_type="text/html",
                        headers={"Content-Disposition":
                                 f'attachment; filename="{rid}.html"'})


@router.get("/api/berichte/{rid}/html")
def api_datei_browser(rid: str):
    d = hole(rid)
    if not d:
        return HTMLResponse("<h1>Bericht nicht gefunden</h1>", status_code=404)
    return HTMLResponse(content=d.get("inhalt") or "", media_type="text/html")


@router.get("/berichte", response_class=HTMLResponse)
def berichte_page(request: Request, neu: str = "", gesendet: str = "",
                  kanal: str = "", versandfehler: str = "",
                  testergebnis: str = ""):
    # Feste Liste; erzeugt wird nur auf Knopfdruck (kein Cron).
    return templates.TemplateResponse("berichte.html", {
        "request": request, "berichte": liste(), "neu": neu,
        "versand": versand.status(),
        "gesendet": gesendet, "gesendet_kanal": kanal,
        "versandfehler": versandfehler, "testergebnis": testergebnis})


@router.post("/berichte/erzeugen")
def berichte_erzeugen(senden: str = Form(""), sprache: str = Form("de")):
    try:
        d = erzeuge(sprache)
    except Exception as e:
        from urllib.parse import quote
        return RedirectResponse("/berichte?fehler=" + quote(str(e)[:120]),
                                status_code=303)
    if str(senden).strip():
        ok, kanal, an, grund, _status = sende(d["id"], None)
        if ok:
            return RedirectResponse(f"/berichte?neu={d['id']}&gesendet={d['id']}"
                                    f"&kanal={kanal}", status_code=303)
        from urllib.parse import quote
        return RedirectResponse(f"/berichte?neu={d['id']}&versandfehler="
                                + quote(grund[:160]), status_code=303)
    return RedirectResponse(f"/berichte?neu={d['id']}", status_code=303)


@router.post("/berichte/{rid}/senden")
def berichte_senden(rid: str, kanal: str = Form("")):
    ok, gewaehlt, _an, grund, _status = sende(rid, kanal)
    if ok:
        return RedirectResponse(f"/berichte?gesendet={rid}&kanal={gewaehlt}",
                                status_code=303)
    from urllib.parse import quote
    return RedirectResponse("/berichte?versandfehler=" + quote(grund[:160]),
                            status_code=303)


@router.post("/berichte/test")
def berichte_test(kanal: str = Form("")):
    gewaehlt = _kanal_waehlen(kanal)
    if gewaehlt in ("", "kein"):
        return RedirectResponse("/berichte?testergebnis=kein+Kanal+eingerichtet",
                                status_code=303)
    ok, _an, grund = versand.test(gewaehlt)
    from urllib.parse import quote
    if ok:
        return RedirectResponse("/berichte?testergebnis=" + quote(
            f"Testnachricht per {gewaehlt} ist raus"), status_code=303)
    return RedirectResponse("/berichte?versandfehler=" + quote(
        f"Test {gewaehlt}: {grund[:140]}"), status_code=303)
