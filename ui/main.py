"""
nghls - UI (Schritt 1: Grundgerüst, read-only)
Zeigt Quellen-Status, Event-Zähler und ein 24h-Histogramm.
Keine Schreibzugriffe. Kein State.
"""
import os
import threading
import time
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

import settings
import bestand
import cache
import i18n
import texte_en
from nghls_version import FASSUNG, VERSION

from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from opensearchpy import OpenSearch
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError

# ---- Konfiguration ----
OS_HOST   = settings.get("OS_HOST")
OS_PORT   = settings.get("OS_PORT")
TZ_NAME   = settings.get("DISPLAY_TZ")

# ---- Schwellen (N-1 aus dem Review) ----
# Streams: Syslog, IPFIX, DNS
STREAM_OK   = settings.get("STREAM_OK")      # Sekunden
STREAM_WARN = settings.get("STREAM_WARN")   # 5 Minuten
# Assets werden seltener aktualisiert
ASSET_OK    = 600     # 10 Minuten
ASSET_WARN  = 1800    # 30 Minuten

SOURCES = [
    {"key": "syslog", "index": "ndr-syslog", "label": "Syslog",  "type": "stream",
     "ts_field": "@timestamp"},
    # F-1: Für Flow gegen ingested_at rechnen - @timestamp ist flow_start, also
    # 15-20 s vor dem Ingest. Bei 5-Minuten-Timeout der UDM entstehen sonst
    # Pausen bis 300 s, die wie ein Ausfall aussehen.
    {"key": "ipfix",  "index": "ndr-flow",   "label": "IPFIX",   "type": "stream",
     "ts_field": "ingested_at"},
    {"key": "dns",    "index": "ndr-dns",    "label": "DNS",     "type": "stream",
     "ts_field": "@timestamp"},
    {"key": "assets", "index": "ndr-assets", "label": "Assets",  "type": "assets",
     "ts_field": "updated_at"},
]

try:
    TZ = ZoneInfo(TZ_NAME)
except Exception:
    # Eine unbekannte Zone darf den Start nicht verhindern - sonst kann /settings
    # den Fehler nie zeigen. Stattdessen UTC benutzen und laut werden.
    print(f"[main] DISPLAY_TZ={TZ_NAME!r} unbekannt, benutze UTC", flush=True)
    TZ = ZoneInfo("UTC")

client = OpenSearch(hosts=[{"host": OS_HOST, "port": OS_PORT}],
                    use_ssl=False, verify_certs=False,
                    timeout=5, max_retries=0, retry_on_timeout=False)

app = FastAPI(title="nghls", version=VERSION)
# 118 KB HTML je Asset-Seite unkomprimiert; ueber WLAN ist das der groesste
# Anteil am Seitenwechsel. Kleine Antworten (JSON, 304) bleiben unberuehrt.
app.add_middleware(GZipMiddleware, minimum_size=1024)
bestand.init(client)
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.middleware("http")
async def _static_no_cache(request, call_next):
    """Nach einem Deploy muss der Browser das CSS neu holen.

    Ohne diesen Kopf behielt er die alte style.css und die neuen Klassen
    (.sidebar, .kpis, .feed) fehlten - die Seite sah dann kaputt aus, obwohl
    der Container das richtige CSS lieferte.
    """
    response = await call_next(request)
    if request.url.path.startswith("/static/"):
        # 60 s Browser-Cache: nach einem Deploy ist das CSS spaetestens eine
        # Minute spaeter neu. Vorher lud jeder Seitenwechsel die 47 KB erneut
        # (mit ETag nur ein 304, aber trotzdem eine Runde zum Server).
        response.headers["Cache-Control"] = "public, max-age=60, must-revalidate"
    return response
templates = Jinja2Templates(directory="templates")
templates.env.globals["nghls_version"] = FASSUNG
# vollstaendiger Pfad im Passwort-Hinweis - nicht "./werkzeuge/...".

templates.env.globals["passwort_befehl"] = __import__("anmeldung").passwort_befehl
# AGPL §13 - Quellcode-Angebot. Ein Fork kann sein eigenes Repo

# setzen; ohne Variable zeigt der Footer auf das oeffentliche Repo.
templates.env.globals["quellcode_url"] = (
    os.getenv("NGHLS_QUELLCODE_URL")
    or "https://github.com/HausJW/nghls")

# eine Funktion, zwei Kataloge. Die Vorlagen rufen t("schluessel"),

# Python-Routen dürfen dasselbe tun - die Sprache steht in einer ContextVar
# und gilt für die Dauer der Anfrage.
templates.env.globals.update(
    t=i18n.t,
    t_daten=i18n.t_daten,
    sprache=i18n.lang,
    ist_en=i18n.ist_en,
    zahl=i18n.zahl,
    js_locale=i18n.js_locale,
)
# Runde 3: erzeugte deutsche Sätze beim Anzeigen übersetzen.

templates.env.filters["text_en"] = texte_en.alarm
templates.env.filters["system_en"] = texte_en.system_text
templates.env.filters["title_en"] = texte_en.title
templates.env.filters["wan_en"] = texte_en.wan_label
templates.env.filters["wan_cause_en"] = texte_en.wan_cause
templates.env.filters["rule_en"] = (
    lambda default, rid=None: texte_en.rule_title(rid, default))


@app.middleware("http")
async def _sprache(request, call_next):
    """: Adresse > Cookie > Accept-Language > Deutsch.


    Steht ?lang= in der Adresse, wird der Cookie gesetzt. Der Wechsel bleibt
    damit auf derselben Seite - der Link ist die aktuelle URL mit ?lang=xx.
    """
    jetzt = i18n.sprache(request)
    token = i18n.setze(jetzt)
    try:
        response = await call_next(request)
        if i18n.aus_adresse(request):
            response.set_cookie(i18n.COOKIE, jetzt,
                                max_age=i18n.COOKIE_MAX_AGE,
                                samesite="lax", path="/")
        return response
    finally:
        i18n.zuruecksetzen(token)

# Anmeldung. Die Wache liegt vor allen Seiten und vor /api.

import anmeldung as anmeldung_module
anmeldung_module.init(templates)
app.include_router(anmeldung_module.router)
app.middleware("http")(anmeldung_module.wache)

# Einrichtungsassistent

import einrichtung as einrichtung_module
einrichtung_module.init(client, templates)
app.include_router(einrichtung_module.router)

# geführte Betriebsart des Assistenten

import einrichtung_assistent as einrichtung_assistent_module
app.include_router(einrichtung_assistent_module.router)

# Assets-Seite (Schritt 2)
import assets as assets_module
assets_module.init(client, templates, TZ)
app.include_router(assets_module.router)

import baseline as baseline_module
baseline_module.init(client, templates, TZ)
app.include_router(baseline_module.router)

# Scheduler starten - ohne ihn läuft die Baseline nur auf Zuruf
import detector as detector_module
detector_module.init(client, templates, TZ)
app.include_router(detector_module.router)

import lifecycle as lifecycle_module
lifecycle_module.init(client, templates, TZ)
app.include_router(lifecycle_module.router)

# Systemstatus und Quellenabdeckung

import version as version_module
app.include_router(version_module.router)

import system as system_module
system_module.init(client, templates, TZ, STREAM_OK, STREAM_WARN)
app.include_router(system_module.router)

# Einstellungen (lesend)

import settings_page as settings_module
settings_module.init(client, templates, TZ)
app.include_router(settings_module.router)

# Fälle statt Einzelalarme

import cases as cases_module
cases_module.init(client, templates, TZ)
app.include_router(cases_module.router)

# Faelle, die bleiben - mit Bearbeiter und Notizen

import faelle as faelle_module
faelle_module.init(client, templates, TZ)
app.include_router(faelle_module.router)

# Eine Suche ueber DNS, Flows, Befunde und Alarme




# Profile- und Risiko-Endpunkte aus der eigenen Datei registrieren.

# Vor api_module, damit /api/profiles und /api/risk erreichbar sind.
import profiles_api as profiles_api_module

profiles_api_module._init(client)
app.include_router(profiles_api_module.router)

# Regeln, Findings, Profile, Risiko

import api as api_module

# findings/profiles/risk/deviation brauchen den Client. Ohne init()

# lief /api/rules/<id>/test gegen client=None und meldete immer 0 Treffer.
api_module.init(client)
app.include_router(api_module.router)

# Regelseite

import rules_page as rules_page_module
rules_page_module.init(templates, TZ)
app.include_router(rules_page_module.router)

# Stufe B: Aktionen am Alarm

import actions as actions_module
actions_module.init(client, templates, TZ)
app.include_router(actions_module.router)

# Scan-Seite

import scan_page as scan_page_module
scan_page_module.init(client, templates, TZ)
app.include_router(scan_page_module.router)

# Updates aus der Oberflaeche. Drei POST-Endpunkte, keine

# Eingaben aus dem Request - das Skript bekommt nichts.
import updates as updates_modul
updates_modul.init(client, TZ)
updates_modul.registriere(app)

# Release aus dem Dashboard. Version, Tag, Push nach beiden Remotes.

import release as release_modul
release_modul.init(client, TZ)
release_modul.registriere(app)

# Mitteilungen. Eigene Datei - Speicher, Dedupe und die zwei

# Endpunkte gehoeren zusammen und in keine Seite.
import mitteilungen as mitteilungen_modul
mitteilungen_modul.init(client, TZ)
mitteilungen_modul.registriere(app)

# Pruefung je Geraet (POST/GET /scan/geraet/...). Eigene Datei, weil

# die Scan-Seite die Uebersicht ist und dieser Endpunkt nur eine Adresse
# kennt - zwei Aufgaben, zwei Router.
import scan_geraet as scan_geraet_module
scan_geraet_module.init(client, TZ)
app.include_router(scan_geraet_module.router)

# Quellen-Seite (Katalog + Status)
import sources_page as sources_page_module
sources_page_module.init(templates)
app.include_router(sources_page_module.router)

import cloudflare_page as cloudflare_module
app.include_router(cloudflare_module.router)

# Sicherung herunterladen und wieder einspielen.

import sicherung as sicherung_module
app.include_router(sicherung_module.router)

# Quellen-API (Modul existierte, war aber nicht eingebunden)

import sources_api as sources_module
sources_module.init(client)
app.include_router(sources_module.router)

# C: Host-Ereignisse (Index ndr-host, Aufnahme ist Harrys Dienst)

import host_events as host_events_module
host_events_module.init(client)

# Inventar (installierte Software, lauschende Ports) aus ndr-inventory

import inventory as inventory_module
inventory_module.init(client, TZ)

# eine Schwachstellenliste (Scan, Paket, Patch) - Harry führt die Indizes

import schwachstellen as schwachstellen_module
schwachstellen_module.init(client)

# Schwachstellen-Übersicht - ein Thema je CVE

import schwachstellen_page as schwachstellen_page_module
schwachstellen_page_module.init(client, templates, TZ)
app.include_router(schwachstellen_page_module.router)

# Übersicht: Kennzahlen, Assets nach Risiko, Top-Ziele
import overview as overview_module
overview_module.init(client, TZ)

# Übersicht als Kacheln: Reihenfolge, Größe, an/aus - je Ansicht gespeichert
import dashboard as dashboard_module
dashboard_module.init(client)
app.include_router(dashboard_module.router)

# Agentenseite. Token, Download und Testereignis fragt sie beim Dienst

# ndr-ingest; die UI kennt den Token absichtlich nicht.

import agent_page as agent_page_module
agent_page_module.init(client, templates, TZ)
app.include_router(agent_page_module.router)

# Assistent

import assistant as assistant_module
assistant_module.init(client, templates, TZ)
app.include_router(assistant_module.router)

# Berichte als eigenstaendige HTML-Dateien (Index legt der Code an)

import berichte as berichte_module
berichte_module.init(client, templates, TZ)
app.include_router(berichte_module.router)

# /: Befunde als eigene Seite (Marke, Autor bei importierten Regeln)

import findings_page as findings_page_module
findings_page_module.init(client, templates, TZ)
app.include_router(findings_page_module.router)


@app.on_event("startup")
def _ziele_vorbereiten():
    """: Zieldatei des Scanners anlegen, falls sie fehlt."""

    try:
        scan_page_module.zieldatei_sicherstellen()
    except Exception as e:
        print(f"[t525] {str(e)[:120]}", flush=True)


@app.on_event("startup")
def _start_scheduler():
    import os

    # Im Testbetrieb darf kein Hintergrundlauf die Anzeige

    # ueberschreiben (findings.lauf laeuft sonst alle 10 Minuten).
    if str(os.getenv("NGHLS_SCHEDULER", "1")).strip().lower() in (
            "0", "false", "no", "off"):
        return
    import scheduler
    scheduler.start()
    # -Auflage 2: der alte Detektor schreibt ein zweites Alarmformat.

    # Standard ist aus; einschalten nur für Vergleichsmessungen.
    if str(settings.get("LEGACY_DETECTOR", "false")).strip().lower() in (
            "1", "true", "yes", "on"):
        import detector
        detector.start()
        print("[main] LEGACY_DETECTOR aktiv - alter Detektor läuft zusätzlich",
              flush=True)


def assess(kind, seconds):
    if seconds is None:
        return "down"
    if kind == "assets":
        if seconds < ASSET_OK:   return "ok"
        if seconds < ASSET_WARN: return "warn"
        return "down"
    if seconds < STREAM_OK:   return "ok"
    if seconds < STREAM_WARN: return "warn"
    return "down"


def _missing_index(exc):
    """404 index_not_found = noch keine Daten (frische Installation), kein Ausfall."""
    status = getattr(exc, "status_code", None)
    if status is None:
        info = getattr(exc, "info", None)
        if isinstance(info, dict):
            status = info.get("status")
    return status == 404 or "index_not_found" in str(exc)


def count_closed_hour(index, field="@timestamp"):
    """
    Zählt Dokumente im LETZTEN ABGESCHLOSSENEN Stundenbucket.
    Wichtig: nicht now-1h (bewegliches Ziel), sondern ein fester Bucket.

    : `track_total_hits` ist Pflicht. Ohne den Parameter deckelt OpenSearch

    bei 10.000 - und zwei verschiedene Quellen mit demselben runden Wert sehen
    dann wie eine Messung aus. `field` kommt aus SOURCES, damit Flow gegen
    ingested_at zählt (F-1) und nicht gegen die Flow-Zeit.
    """
    now_local = datetime.now(TZ)
    hour_start = now_local.replace(minute=0, second=0, microsecond=0)
    prev_start = hour_start - timedelta(hours=1)
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {"range": {field: {
            "gte": prev_start.astimezone(timezone.utc).isoformat(),
            "lt":  hour_start.astimezone(timezone.utc).isoformat(),
        }}},
    }
    r = client.search(index=index, body=body)
    total = r["hits"]["total"]
    if isinstance(total, dict):
        return total["value"], total.get("relation", "eq"), \
               prev_start.isoformat(), hour_start.isoformat()
    return total, "eq", prev_start.isoformat(), hour_start.isoformat()


def last_seen(index, field="@timestamp"):
    """Assets haben kein @timestamp - dort heißt das Feld updated_at."""
    body = {"size": 1, "sort": [{field: {"order": "desc"}}], "_source": [field]}
    r = client.search(index=index, body=body)
    hits = r["hits"]["hits"]
    if not hits:
        return None
    ts = hits[0]["_source"].get(field)
    if not ts:
        return None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - dt).total_seconds()


def count_current_hour(index, field="@timestamp"):
    """Dokumente in der LAUFENDEN Stunde - für die Anzeige 'aktuell'."""
    now_local = datetime.now(TZ)
    hour_start = now_local.replace(minute=0, second=0, microsecond=0)
    body = {"size": 0, "track_total_hits": True,
            "query": {"range": {field: {
                "gte": hour_start.astimezone(timezone.utc).isoformat()}}}}
    r = client.search(index=index, body=body)
    total = r["hits"]["total"]
    if isinstance(total, dict):
        return total["value"], total.get("relation", "eq")
    return total, "eq"


def total_count(index):
    r = client.count(index=index)
    return r["count"]


def timeline(index, hours=24):
    # sinnvoll begrenzen und genau `hours` Buckets liefern.

    hours = max(1, min(168, int(hours or 24)))
    # F-1: Bei Flows zaehlt ingested_at, nicht flow_start in @timestamp.
    ts_feld = "ingested_at" if index == "ndr-flow" else "@timestamp"
    now_local = datetime.now(TZ)
    end   = now_local.replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=hours - 1)
    body = {
        "size": 0,
        "query": {"range": {ts_feld: {
            "gte": start.astimezone(timezone.utc).isoformat(),
            "lt":  (end + timedelta(hours=1)).astimezone(timezone.utc).isoformat(),
        }}},
        "aggs": {"h": {"date_histogram": {
            "field": ts_feld,
            "fixed_interval": "1h",
            "time_zone": TZ_NAME,          # B-1: sonst UTC-Buckets als Ortszeit beschriftet
            "min_doc_count": 0,
            "extended_bounds": {
                "min": start.astimezone(timezone.utc).isoformat(),
                "max": end.astimezone(timezone.utc).isoformat(),
            },
        }}},
    }
    try:
        r = client.search(index=index, body=body)
    except (OSConnError, TransportError) as e:
        if _missing_index(e):
            return []          # Index gibt es noch nicht: leer, nicht kaputt
        raise
    out = []
    for b in r["aggregations"]["h"]["buckets"]:
        ts = b["key_as_string"] if isinstance(b["key_as_string"], str) else b["key"]
        out.append({"t": ts, "count": b["doc_count"]})
    return out


def build_status():
    """Sammelt den Zustand aller Quellen. Robust gegen fehlende Indizes."""
    now = datetime.now(TZ).isoformat(timespec="seconds")
    result = {"sources": [], "generated_at": now, "version": VERSION}

    for src in SOURCES:
        entry = {
            "key": src["key"], "label": src["label"], "type": src["type"],
            "status": "down", "count_1h": None, "count_1h_relation": "eq",
            "last_seen_s": None, "window": None, "note": None,
        }
        try:
            ts_field = src.get("ts_field", "@timestamp")
            if src["type"] == "observations":
                try:
                    c = client.count(index="ndr-observations")
                    entry["total"] = c["count"]
                    r2 = client.search(index="ndr-observations", body={
                        "size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["@timestamp"]})
                    hits = r2["hits"]["hits"]
                    if hits:
                        from datetime import datetime as _dt, timezone as _tz
                        ts = hits[0]["_source"].get("@timestamp")
                        d = _dt.fromisoformat(ts.replace("Z", "+00:00"))
                        entry["last_seen_s"] = (_dt.now(_tz.utc) - d).total_seconds()
                    entry["status"] = "ok"
                except Exception:
                    entry["status"] = "down"
            elif src["type"] == "assets":
                entry["total"] = total_count(src["index"])
                entry["last_seen_s"] = last_seen(src["index"], ts_field)
                # Assets sind kein Strom, sondern ein Bestand. Die

                # Spalte heisst "je 1 h" - also zaehlen wir, wie viele
                # Geraete in der letzten vollen Stunde neu geschrieben
                # wurden. Vorher blieb der Wert leer ("-"), obwohl die
                # Quelle liefert.
                try:
                    cnt, rel = count_current_hour(
                        src["index"], "updated_at")
                    entry["count_1h"] = cnt
                    entry["count_1h_relation"] = rel
                except Exception:
                    pass
                entry["status"] = assess("assets", entry["last_seen_s"])
            else:
                cnt, rel, w_from, w_to = count_closed_hour(src["index"], ts_field)
                entry["count_1h"] = cnt          # letzte VOLLE Stunde
                entry["count_1h_relation"] = rel
                now_cnt, now_rel = count_current_hour(src["index"], ts_field)
                entry["count_now"] = now_cnt
                entry["count_now_relation"] = now_rel
                entry["window"] = {"from": w_from, "to": w_to}
                entry["last_seen_s"] = last_seen(src["index"], ts_field)
                entry["status"] = assess("stream", entry["last_seen_s"])
        except (OSConnError, TransportError) as e:
            entry["note"] = "nicht erreichbar"
            entry["error"] = str(e)[:120]
        except Exception as e:
            entry["note"] = "Fehler"
            entry["error"] = str(e)[:120]
        result["sources"].append(entry)

    healthy = sum(1 for s in result["sources"] if s["status"] == "ok")
    result["healthy"] = healthy
    result["total"] = len(result["sources"])
    # Die Navigation zählt die echte Anlage, nicht die feste

    # SOURCES-Liste dieses Moduls. build_status bleibt für die Quellenleiste
    # zuständig; nur die Zahl wird überschrieben.
    try:
        _sources, _summary = system_module.build_sources()
        result["healthy"] = _summary["healthy"]
        result["total"] = _summary["total"]
        result["fehlend"] = _summary.get("fehlend", [])
    except Exception:
        pass
    return result


@app.get("/manifest.webmanifest")
def manifest_datei():
    return FileResponse("static/manifest.webmanifest",
                        media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    return FileResponse("static/sw.js", media_type="application/javascript",
                        headers={"Service-Worker-Allowed": "/",
                                 "Cache-Control": "no-cache"})


@app.get("/health")
def health(deep: int = 0):
    """A-07: muss 200 + {"status":"ok"} liefern, ohne SSH prüfbar.

    deep=1 prüft zusätzlich einen echten Datenzugriff (Aggregation), nicht nur
    die Cluster-Erreichbarkeit. Grund: Beim TZ_NAME-Bug war der Container
    'healthy', während jede API-Route 500 warf - ein Healthcheck, der nur
    'Prozess läuft' testet, ist zu schwach.
    """
    # Die Testumgebung fragt ueber die Lauf-ID, ob sie wirklich mit

    # DEM Server spricht, den sie gerade gestartet hat. Ohne die Kennung
    # konnte ein alter Prozess auf Port 8080 antworten.
    run_id = os.getenv("NGHLS_RUN_ID", "")
    try:
        client.cluster.health(request_timeout=2)
    except Exception as e:
        return JSONResponse({"status": "degraded",
                             "detail": str(e)[:80]}, status_code=503)

    if deep:
        try:
            client.search(index="ndr-assets", body={"size": 0,
                          "aggs": {"x": {"terms": {"field": "role", "size": 1}}}})
        except (OSConnError, TransportError) as e:
            if _missing_index(e):
                # Frische Installation: kein Index, aber gesund. Sonst hinge der
                # Healthcheck an einer datenabhängigen Seite.
                return JSONResponse({"status": "ok", "deep": True,
                                     "empty": True, "run_id": run_id},
                                    status_code=200)
            return JSONResponse({"status": "degraded",
                                 "detail": str(e)[:80]}, status_code=503)
        except Exception as e:
            return JSONResponse({"status": "degraded",
                                 "detail": str(e)[:80]}, status_code=503)
    return JSONResponse({"status": "ok", "deep": bool(deep),
                         "run_id": run_id}, status_code=200)


@app.get("/api/status")
def api_status():
    """A-06: dieselben Zahlen wie die UI. Fenster wird mitgeliefert (S-2)."""
    try:
        return build_status()
    except OSConnError:
        return JSONResponse({"error": "OpenSearch nicht erreichbar"}, status_code=503)


def _letzte_findings(limit=5):
    try:
        r = client.search(index="ndr-findings", body={
            "size": limit, "sort": [{"ts": "desc"}],
            "_source": ["finding_id", "rule_id", "asset_id", "indicator",
                        "text", "ts", "weight", "severity"]})
        return [h.get("_source") or {} for h in r["hits"]["hits"]]
    except Exception:
        return []


@app.get("/api/events/timeline")
def api_timeline(hours: int = 24):
    hours = max(1, min(168, int(hours or 24)))
    try:
        return {"hours": hours, "series": {
            "syslog": timeline("ndr-syslog", hours),
            "ipfix":  timeline("ndr-flow", hours),
            "dns":    timeline("ndr-dns", hours),
        }, "generated_at": datetime.now(TZ).isoformat(timespec="seconds")}
    except OSConnError:
        return JSONResponse({"error": "OpenSearch nicht erreichbar"}, status_code=503)


def _sicherungen():
    """: die Kachel "Sicherungen" aus den drei PBS-Indizes.


    Kein Index, keine Daten -> None. Die Seite zeigt dann "keine Daten",
    nicht vier Nullen - die saehen aus wie "alles in Ordnung".
    """
    try:
        import importlib.util as _ilu
        # GEMESSEN - im UI-Image liegt nur /app; der alte Pfad zeigte

        # auf /collector/pbs_alarme.py und warf FileNotFoundError. Die
        # Ausnahme wurde verschluckt, die Kachel stand dauerhaft auf
        # "Nicht eingerichtet", obwohl Daten da waren.
        _kandidaten = [os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "pbs_alarme.py"),
                       os.path.join(os.path.dirname(os.path.dirname(
                           os.path.abspath(__file__))), "collector",
                           "pbs_alarme.py")]
        p = next((k for k in _kandidaten if os.path.exists(k)), _kandidaten[-1])
        sp = _ilu.spec_from_file_location("coll_pbs_alarme_kachel", p)
        m = _ilu.module_from_spec(sp)
        sp.loader.exec_module(m)
        return m.lauf(client, schreiben=False).get("kachel")
    except Exception:
        return None


def _trend(hours=24):
    """Ereignisse (ndr-findings) je Stunde und Alarme (Gruppen) mit Aktivität.

    /: Die erste Reihe sind die einzelnen Ereignisse aus

    `ndr-findings`; die zweite sind die Alarme (Asset + Familie), die in der
    Stunde Aktivität hatten. Die Alarmzahl ist abgeleitet, nicht gespeichert.
    """
    now = datetime.now(TZ)
    end = now.replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=hours - 1)
    labels = [(start + timedelta(hours=i)).strftime("%H:%M") for i in range(hours)]
    ereignisse = [0] * hours
    alarme = [0] * hours

    try:
        fr = client.search(index="ndr-findings", body={
            "size": 0,
            "query": {"range": {"ts": {
                "gte": start.astimezone(timezone.utc).isoformat(),
                "lte": end.astimezone(timezone.utc).isoformat()}}},
            "aggs": {"h": {"date_histogram": {
                "field": "ts", "fixed_interval": "1h",
                "time_zone": str(TZ),
                "min_doc_count": 0,
                "extended_bounds": {
                    "min": start.astimezone(timezone.utc).isoformat(),
                    "max": end.astimezone(timezone.utc).isoformat()}}}}})
        for b in fr["aggregations"]["h"]["buckets"]:
            dt = datetime.fromtimestamp(b["key"] / 1000, tz=timezone.utc)
            idx = int((dt.astimezone(TZ) - start).total_seconds() // 3600)
            if 0 <= idx < hours:
                ereignisse[idx] = b["doc_count"]
    except Exception:
        pass

    per_hour = [set() for _ in range(hours)]
    # alle Alarme des Fensters, nicht die ersten 2000.

    hits = []
    after = None
    try:
        while True:
            body = {
                "size": 1000,
                "sort": [{"@timestamp": "asc"}, {"asset_ip": "asc"},
                         {"domain": "asc"}],
                "query": {"range": {"@timestamp": {
                    "gte": start.astimezone(timezone.utc).isoformat(),
                    "lte": end.astimezone(timezone.utc).isoformat()}}},
                "_source": ["@timestamp", "asset_ip", "domain",
                            "evidence.domain_family",
                            "evidence.family_known"]}
            if after:
                body["search_after"] = after
            r = client.search(index="ndr-alerts", body=body)
            seite = r["hits"]["hits"]
            hits.extend(seite)
            if len(seite) < 1000:
                break
            after = seite[-1].get("sort")
            if not after:
                break
    except Exception:
        return {"hours": labels, "alerts": ereignisse, "cases": alarme}

    for h in hits:
        s = h["_source"]
        try:
            dt = datetime.fromisoformat(str(s.get("@timestamp")).replace("Z", "+00:00"))
        except Exception:
            continue
        idx = int((dt.astimezone(TZ) - start).total_seconds() // 3600)
        if not 0 <= idx < hours:
            continue
        fam = (s.get("evidence", {}).get("domain_family") or "").strip()
        known = s.get("evidence", {}).get("family_known")
        per_hour[idx].add((s.get("asset_ip"),
                           fam if (known and fam) else "domain:" + str(s.get("domain"))))
    # Alarme mit Aktivität in der Stunde - nicht "neu aufgetreten": sonst sind
    # beide Reihen identisch, solange jeder Alarm eine eigene Domain hat.
    alarme = [len(x) for x in per_hour]
    return {"hours": labels, "alerts": ereignisse, "cases": alarme}

def _kpis():
    """Vier Zahlen für die Übersicht. Fehlt eine, steht dort ein Strich - nicht 0."""
    out = {"assets": None, "alerts": None, "cases": None,
           "bestand": bestand.zahlen()}
    try:
        out["assets"] = out["bestand"].get("aktiv")
    except Exception:
        pass
    # GEMESSEN auf.117 - die Kachel "Alarme" zaehlte offene

    # Dokumente (263), /alerts aber Gruppen ab medium (2). Zwei Zahlen
    # fuer dieselbe Sache. Jetzt zaehlt die Kachel dasselbe wie die Liste:
    # Hinweise (info/low) sind keine Alarme.
    try:
        out["cases"] = cases_module.build_cases()["case_count"]
        out["alerts"] = out["cases"]
    except Exception:
        pass
    return out


@app.get("/", response_class=HTMLResponse)
def index(request: Request, ansicht: str = "standard", bearbeiten: int = 0):
    """A-14: bei OpenSearch-Ausfall 503 mit lesbarer Meldung, kein Stacktrace."""
    try:
        st = cache.hole("status", 300, build_status)
        tl = cache.hole("timeline", 300, lambda: timeline("ndr-syslog", 24))
        # Letzte Ereignisse für die zwei Listen unter dem Diagramm
        latest_alerts, latest_cases, case_count = [], [], None
        try:
            latest_events = cache.hole(
                "latest_events", 60, lambda: _letzte_findings(5))
        except Exception:
            latest_events = []
        try:
            latest_alerts = cache.hole(
                "latest_alerts", 300,
                lambda: detector_module._query_alerts(limit=5).get("items", []))
        except Exception:
            pass
        # Familie je Ereignis für die Marke auf der Lage.

        try:
            fam_map = cases_module._regel_familien()
            for a in latest_alerts:
                rid = a.get("rule") or ((a.get("rule_ids") or [None])[0])
                a["familie"] = fam_map.get(rid) if rid else None
        except Exception:
            pass
        try:
            c = cache.hole("cases", 120, cases_module.build_cases)
            case_count = c["case_count"]
            latest_cases = c["cases"][:5]
        except Exception:
            pass
        kpi = cache.hole("kpi", 120, _kpis)
        if case_count is not None:
            kpi["cases"] = case_count
            # Die Kachel liest kpi.alerts, das Diagramm schwere.*.

            # Beide muessen aus derselben Fallliste kommen.
            kpi["alerts"] = case_count
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0,
                   "info": 0}
            for fall in c["cases"]:
                sev[fall.get("severity") or "info"] = (
                    sev.get(fall.get("severity") or "info", 0) + 1)
            kpi["case_sev"] = sev
        try:
            import wan as wan_module
            wan_status = cache.hole("wan", 15, wan_module.quick)
        except Exception:
            wan_status = None
        # Übersicht (Idee aus einer „Users"-Konsole, bei uns Assets):
        # jede Zahl einzeln abgesichert, damit ein fehlender Index nicht die
        # ganze Seite kostet.
        try:
            ueberblick = cache.hole(
                "ueberblick", 30,
                lambda: overview_module.kennzahlen(st, kpi, case_count))
        except Exception:
            ueberblick = {}
        try:
            risiko = cache.hole("risiko", 300, overview_module.risiko)
        except Exception:
            risiko = []
        try:
            ziele = cache.hole("ziele", 300, overview_module.top_ziele)
        except Exception:
            ziele = []
        # Dieselbe Grundmenge wie die Kachel. GEMESSEN auf.117:

        # "ALARME 0 offen" oben, im Balkendiagramm weiter "1 hoch". Die Kachel
        # zaehlte offene FAELLE, das Diagramm offene ALARM-Dokumente - nach dem
        # Schliessen eines Falls blieb der Balken stehen. Jetzt kommt beides
        # aus der Fallliste.
        schwere = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
                   "offen": case_count if case_count is not None else None}
        if case_count is not None:
            # Nur echte Faelle zaehlen - dieselbe Menge wie case_count.
            # Hinweise (meldung) haben keine Stufe und wuerden die Summe
            # ueber "offen" heben.
            for fall in c["cases"]:
                if fall.get("meldung"):
                    continue
                stufe = fall.get("severity") or "info"
                schwere[stufe] = schwere.get(stufe, 0) + 1
        else:
            try:
                schwere.update(cache.hole("schwere", 120, overview_module.schwere))
            except Exception:
                pass
        # Kachel-Layout der gewählten Ansicht. Fehlt der Index oder ist

        # OpenSearch gerade zickig, gilt die Standard-Reihenfolge aus dem Code.
        try:
            layout = dashboard_module.laden(ansicht)
            ansichten = dashboard_module.ansichten()
        except Exception:
            layout = {"slug": "standard", "name": "Standard",
                      "widgets": dashboard_module.standard()}
            ansichten = [{"slug": "standard", "name": "Standard"}]
        dashboard = dict(layout, edit=bool(bearbeiten), ansichten=ansichten,
                         standard=dashboard_module.standard())
        _vorlage = ("uebersicht.html"
                    if (ansicht == "standard" and not bearbeiten)
                    else "index.html")
        return templates.TemplateResponse(_vorlage,
            {"request": request, "s": st, "timeline": tl, "kpi": kpi,
             "schwere": schwere,
             "ueberblick": ueberblick, "risiko": risiko, "ziele": ziele,
             "latest_alerts": latest_alerts, "latest_cases": latest_cases,
             "latest_events": latest_events,
             "trend": cache.hole("trend", 300, _trend), "wan": wan_status,
             "dashboard": dashboard,
             # Kachel "Sicherungen".

             "sicherungen": cache.hole("sicherungen", 300, _sicherungen)})
    except (OSConnError, TransportError) as e:
        return HTMLResponse(
            """<!doctype html><html lang="de"><head><meta charset="utf-8">
            <title>nghls - nicht verfügbar</title>
            <style>body{font-family:system-ui;background:#111;color:#ddd;
            display:flex;align-items:center;justify-content:center;height:100vh;
            margin:0}div{text-align:center}h1{color:#dc2626;font-size:1.2rem}</style>
            </head><body><div>
            <h1>● OpenSearch nicht erreichbar</h1>
            <p>Die Datenquelle antwortet nicht. Der Collector läuft möglicherweise,
            aber ohne Speicher kann nichts angezeigt werden.</p>
            <p style="color:#888;font-size:.85rem">Erneut versuchen: Seite neu laden</p>
            </div></body></html>""",
            status_code=503)


@app.on_event("startup")
def _waermen():
    """/: teure Übersichts-Abfragen warm halten.


    Früher wurde nur beim Start einmal gefüllt - nach einer Minute war der
    Zwischenspeicher leer und der nächste Besucher zahlte die vollen
    Sekunden. Jetzt läuft dieselbe Runde alle 55 s im Hintergrund weiter.
    """
    import threading

    def runde():
        t0 = time.perf_counter()
        try:
            st = cache.hole("status", 300, build_status)
            cache.hole("timeline", 300, lambda: timeline("ndr-syslog", 24))
            kpi = cache.hole("kpi", 120, _kpis)
            c = cache.hole("cases", 120, cases_module.build_cases)
            kpi["cases"] = c["case_count"]
            cache.hole("ueberblick", 300, lambda: overview_module.kennzahlen(
                st, kpi, c["case_count"]))
            cache.hole("risiko", 300, overview_module.risiko)
            cache.hole("ziele", 300, overview_module.top_ziele)
            cache.hole("trend", 300, _trend)
            cache.hole("system", 300, system_module.build_system)
            # Versionsabfrage beim Wirt vorholen, damit die erste

            # /system-Seite nicht auf die GitHub-API wartet.
            try:
                __import__("updates").lage_kurz()
            except Exception:
                pass
            print(f"[main] Vorwärmen: {round((time.perf_counter() - t0) * 1000)} ms",
                  flush=True)
        except Exception as e:
            print(f"[main] Vorwärmen: {str(e)[:100]}", flush=True)

    def schleife():
        """: GEMESSEN - `runde` lief im Startup-Event und brauchte

        6-7 s. So lange antwortete die Oberflaeche nach einem Neustart
        nicht ("kalt bis /login: 7388 ms"). Jetzt laeuft die erste Runde
        im Hintergrund-Thread; die Seite ist sofort da, der Zwischenspeicher
        fuellt sich parallel.
        """
        try:
            runde()
        except Exception:
            pass
        while True:
            time.sleep(240)
            try:
                runde()
            except Exception:
                pass

    threading.Thread(target=schleife, daemon=True, name="waermen").start()
