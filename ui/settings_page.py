"""
nghls - Einstellungsseite


Zeigt, was das System glaubt, woher der Wert kommt und ob er zu dieser Installation
passt. **Die Seite schreibt nichts** - kein POST, kein Neustart (A-146).

Der eigentliche Wert sind die Prüfungen: nicht "ist die Zeichenkette gültig", sondern
"passt der Wert zu dem, was hier tatsächlich läuft". Eine INTERNAL_CIDR, in der keine
einzige Asset-IP liegt, ist rot - sonst zählt das System den halben Heimverkehr als
extern und meldet dauerhaft "Internet weg".
"""
import ipaddress
import os
from urllib.parse import quote
import signal
import threading
import time as _time
from datetime import datetime
from zoneinfo import ZoneInfo

import requests
from fastapi import APIRouter, Form, Request
from fastapi.responses import (HTMLResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse)

import assistant
import bestand
import i18n
import settings
import public_url
import serverinfo

router = APIRouter()

client = None
templates = None
TZ = None

MASK = "••••••"
GROUP_ORDER = ["Netz", "Flows", "Quellen", "Speicher", "Erkennung", "Risiko",
               "Schwachstellen", "Baseline", "System", "Threat Intel",
               "Assistent"]

# Offen stehen nur Dienste, die der Betreiber selbst anschliessen muss

# (Threat Intel). Alles andere - Netze, Flows, Schwellen, Speicher - ist
# abgeleitete Technik mit brauchbarem Standard und liegt zugeklappt.
OFFEN = ()

_key_probe_cache = {}      # (Name, Sprache) -> (ts, level, text)
PROBE_TTL = 300


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


# ---------- Anzeige ----------

def mask(value):
    """Secrets erscheinen nie vollständig - nur die letzten vier Zeichen."""
    if not value:
        return "-"
    s = str(value)
    return MASK if len(s) <= 4 else f"{MASK} {s[-4:]}"


def _fmt(value):
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) or "-"
    if value in (None, ""):
        return "-"
    return str(value)


# ---------- Prüfungen gegen die Installation ----------

def _seen_exporters(hours=24):
    """Gibt die Menge der Exporteure zurück - oder None, wenn die Abfrage scheitert.

    Der Unterschied ist wichtig: eine leere Menge heißt "noch keine Flows"
    (frische Installation), None heißt "nicht prüfbar". Beides darf nicht als
    "dieser Exporter existiert nicht" gelesen werden.
    """
    try:
        r = client.search(index="ndr-flow", body={
            "size": 0,
            "query": {"range": {"ingested_at": {"gte": f"now-{hours}h"}}},
            "aggs": {"e": {"terms": {"field": "exporter_ip", "size": 20}}}})
        if r["hits"]["total"]["value"] == 0:
            return set()
        return {b["key"] for b in r["aggregations"]["e"]["buckets"]}
    except Exception:
        return None


def _asset_ips(limit=500):
    try:
        r = client.search(index="ndr-assets", body={
            "size": limit, "_source": ["ip"]})
        return [h["_source"].get("ip") for h in r["hits"]["hits"]
                if h["_source"].get("ip")]
    except Exception:
        return []


def _probe_key(name, key):
    """Ein Testaufruf, gecacht. Scheitert er, ist das gelb, nicht rot: der Schlüssel
    kann richtig sein und der Dienst gerade nicht erreichbar."""
    now = _time.time()
    # Der Text wird in der Sprache des Aufrufs gebaut. Der Hintergrund-Thread
    # erbt die ContextVar nicht - deshalb Sprache mitgeben und im Cache
    # trennen, sonst zeigt die englische Seite das deutsche Ergebnis.
    lang = i18n.lang()
    schluessel = (name, lang)
    hit = _key_probe_cache.get(schluessel)
    if hit and now - hit[0] < PROBE_TTL:
        return hit[1], hit[2]
    # Nicht im Seitenaufruf warten: zwei TLS-Handshakes kosten ~700 ms und
    # A-146 verlangt unter 300 ms. Also im Hintergrund prüfen und beim nächsten
    # Aufruf das Ergebnis zeigen.
    if not hit or now - hit[0] > 60:
        _key_probe_cache[schluessel] = (now, "ok", i18n.t("check.probe_running"))
        import threading
        threading.Thread(target=_probe_worker,
                         args=(name, key, lang, schluessel),
                         daemon=True).start()
    cur = _key_probe_cache.get(schluessel,
                               (now, "ok", i18n.t("check.probe_running")))
    return cur[1], cur[2]


def _probe_worker(name, key, lang=None, schluessel=None):
    token = i18n.setze(lang) if lang else None
    try:
        try:
            import requests
            if name == "OTX_API_KEY":
                r = requests.get("https://otx.alienvault.com/api/v1/user/me",
                                 headers={"X-OTX-API-KEY": key}, timeout=3)
            else:
                r = requests.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                                 headers={"x-apikey": key}, timeout=3)
            if r.status_code == 200:
                out = ("ok", i18n.t("check.probe_ok", code=r.status_code))
            elif r.status_code in (401, 403):
                out = ("warn", i18n.t("check.probe_denied", code=r.status_code))
            else:
                out = ("warn", i18n.t("check.probe_unexpected", code=r.status_code))
        except Exception as e:
            out = ("warn", i18n.t("check.probe_failed", error=str(e)[:60]))
    finally:
        if token is not None:
            i18n.zuruecksetzen(token)
    _key_probe_cache[schluessel or name] = (_time.time(), out[0], out[1])


def check(entry, ctx):
    """Gibt (level, text) zurück. level: ok / warn / bad."""
    name = entry["name"]
    value = entry["value"]

    if name == "INTERNAL_CIDR":
        roh = value if isinstance(value, (list, tuple)) else str(value or "").replace(";", ",").split(",")
        teile = [str(x).strip() for x in roh if str(x).strip()]
        netze = []
        try:
            for teil in teile:
                netze.append(ipaddress.ip_network(teil, strict=False))
        except Exception:
            return "bad", i18n.t("check.invalid_net")
        if not netze:
            return "bad", i18n.t("check.invalid_net")
        ips = ctx["asset_ips"]
        if not ips:
            return "warn", i18n.t("check.no_asset_ips")
        inside = [ip for ip in ips
                  if _safe_ip(ip) is not None
                  and any(_safe_ip(ip) in net for net in netze)]
        if not inside:
            return "bad", i18n.t("check.no_ip_inside", n=len(ips), net=value)
        gesamt = (ctx.get("bestand") or {}).get("gesamt")
        zusatz = i18n.t("check.assets_total", n=gesamt) if gesamt else ""
        return "ok", i18n.t("check.ip_inside", inside=len(inside),
                            total=len(ips), extra=zusatz)

    if name in ("EXPORTER_INTERNAL", "EXPORTER_EXTERNAL", "SOURCE_INTERNAL",
                "SOURCE_EXTERNAL"):
        if not value:
            return "ok", i18n.t("check.not_set")
        wanted = value if isinstance(value, list) else [value]
        # Adressen ausserhalb der eigenen Netze sind ein Hinweis,

        # kein Fehler - unsichtbar waeren sie der eigentliche Fehler.
        zusatz = ""
        try:
            import exporter
            aussen = [ip for ip in wanted if exporter.ausserhalb(ip)]
            if aussen:
                zusatz = i18n.t("check.outside_nets",
                                nets=", ".join(aussen))
        except Exception:
            pass
        if ctx["exporters"] is None:
            return "warn", i18n.t("check.flow_unreachable") + zusatz
        if not ctx["exporters"]:
            # Auflage aus der -Abnahme: eine frische Installation hat keine

            # Flows. Drei rote Zeilen für richtige Werte wären ein Fehlstart.
            return "warn", i18n.t("check.no_flows") + zusatz
        missing = [ip for ip in wanted if ip not in ctx["exporters"]]
        if not missing:
            return "ok", i18n.t("check.all_seen", list=", ".join(wanted)) + zusatz
        return "bad", i18n.t("check.not_in_flows", list=", ".join(missing)) + zusatz

    if name == "DISPLAY_TZ":
        try:
            ZoneInfo(str(value))
            return "ok", i18n.t("check.tz_known")
        except Exception:
            return "bad", i18n.t("check.tz_unknown", value=repr(value))

    if name == "OBS_RETENTION_DAYS":
        try:
            d = int(value)
        except Exception:
            return "bad", i18n.t("check.not_integer")
        if d < 1 or d > 90:
            return "bad", i18n.t("check.out_of_range_1_90", n=d)
        return "ok", i18n.t("check.days_n", n=d)

    if name == "ALERT_MIN_SCORE":
        try:
            s = int(value)
        except Exception:
            return "bad", i18n.t("check.not_integer")
        if s > 60:
            return "bad", i18n.t("check.score_too_high", n=s)
        return "ok", i18n.t("check.threshold_n", n=s)

    if name == "NX_THRESHOLD":
        try:
            hi = int(settings.get("NX_HIGH"))
            if int(value) >= hi:
                return "bad", i18n.t("check.nx_not_below", value=value, high=hi)
            return "ok", i18n.t("check.nx_ok", value=value, high=hi)
        except Exception:
            return "bad", i18n.t("check.not_comparable")

    if name == "BERICHT_KANAL":
        kanal = str(value or "kein")
        if kanal not in ("kein", "smtp", "telegram"):
            return "bad", i18n.t("check.channel_invalid")
        if kanal == "kein":
            return "ok", i18n.t("check.nothing_sent")
        if kanal == "smtp":
            fehlt = [n for n in ("SMTP_HOST", "SMTP_TO") if not settings.get(n)]
            if fehlt:
                return "bad", i18n.t("check.smtp_missing", list=", ".join(fehlt))
            return "ok", i18n.t("check.smtp_complete")
        fehlt = [n for n in ("TELEGRAM_TOKEN", "TELEGRAM_CHAT_ID")
                 if not settings.get(n)]
        if fehlt:
            return "bad", i18n.t("check.telegram_missing", list=", ".join(fehlt))
        return "ok", i18n.t("check.telegram_complete")

    if name == "SMTP_PORT":
        try:
            port = int(value)
        except Exception:
            return "bad", i18n.t("check.not_integer")
        if not 1 <= port <= 65535:
            return "bad", i18n.t("check.out_of_range_1_65535", n=port)
        return "ok", i18n.t("check.port_n", n=port)

    if name == "SMTP_TLS":
        if str(value).strip().lower() not in ("true", "false", "1", "0", "ja", "nein"):
            return "bad", i18n.t("check.true_false")
        return "ok", i18n.t("check.encrypted") if str(value).strip().lower() in (
            "true", "1", "ja") else i18n.t("check.unencrypted")

    if name == "SMTP_HOST":
        if not value:
            return "ok", i18n.t("check.not_set")
        if " " in str(value) or "://" in str(value):
            return "bad", i18n.t("check.host_only")
        return "ok", i18n.t("check.server_n", n=value)

    if name in ("SMTP_TO", "TELEGRAM_CHAT_ID"):
        if not value:
            return "ok", i18n.t("check.not_set")
        if name == "SMTP_TO" and any(
                "@" not in t.strip()
                for t in str(value).split(",") if t.strip()):
            return "bad", i18n.t("check.no_at")
        return "ok", i18n.t("check.set")

    if name == "NVD_API_KEY":
        if not value:
            return "warn", i18n.t("check.no_key_5")
        return "ok", i18n.t("check.set")

    if name in ("OTX_API_KEY", "VT_API_KEY"):
        if not value:
            return "warn", i18n.t("check.no_key_enrichment")
        level, text = _probe_key(name, value)
        return level, text

    return "ok", ""


def _safe_ip(value):
    try:
        return ipaddress.ip_address(str(value))
    except Exception:
        return None


# ---------- : Assistent ----------


ANBIETER = [
    {"key": "ollama", "label": "Ollama (eigenes Netz)",
     "url": "http://localhost:11434/v1",
     "link": "https://ollama.com/download",
     "link_text": "Ollama holen"},
    {"key": "openai", "label": "OpenAI", "url": "https://api.openai.com/v1",
     "link": "https://platform.openai.com/api-keys",
     "link_text": "Schlüssel verwalten"},
    {"key": "anthropic", "label": "Anthropic", "url": "https://api.anthropic.com/v1",
     "link": "https://console.anthropic.com/settings/keys",
     "link_text": "Schlüssel verwalten"},
    {"key": "eigener", "label": "Eigener / kompatibler Server", "url": "",
     "link": "", "link_text": ""},
]


def _provider(basis):
    b = str(basis or "").strip().rstrip("/")
    if not b:
        return ""
    if b == "https://api.openai.com/v1":
        return "openai"
    if b == "https://api.anthropic.com/v1":
        return "anthropic"
    if ":11434" in b:
        return "ollama"
    return "eigener"


def _modelle_laden(basis, erlaubt, key=None):
    """GET {base}/models - vom Server, mit dem gesetzten Schlüssel.

    : Eine öffentliche Adresse ohne Cloud-Freigabe wird nicht einmal

    angefragt. : `key` erlaubt dem Assistenten, einen gerade getippten

    Schlüssel für diese Prüfung zu benutzen (er wird nicht gespeichert).
    Gibt (liste, fehler) zurück.
    """
    basis = str(basis or "").strip().rstrip("/")
    if not basis:
        return None, "keine Basis-URL"
    if assistant.ist_cloud(basis) and not erlaubt:
        return None, "öffentliche Adresse - Cloud-Freigabe fehlt"
    kopf = assistant.kopf()
    if key is not None and str(key).strip():
        kopf = {"Authorization": f"Bearer {str(key).strip()}"}
    try:
        r = requests.get(basis + "/models", headers=kopf, timeout=8)
    except Exception as e:
        return None, f"nicht erreichbar ({type(e).__name__})"
    if r.status_code in (401, 403):
        return None, "401 - Schlüssel fehlt oder falsch"
    if not r.ok:
        return None, f"HTTP {r.status_code}"
    try:
        ids = [m.get("id") for m in (r.json().get("data") or []) if m.get("id")]
    except Exception:
        return None, "Antwort ohne Modellliste"
    if not ids:
        return None, "keine Modelle"
    return ids, None


def _assistent_daten(form=None):
    form = form or {}
    basis = form["basis"] if "basis" in form else (settings.get("ASSISTANT_BASE_URL") or "")
    modell = form["modell"] if "modell" in form else (settings.get("ASSISTANT_MODEL") or "")
    if "erlaubt" in form:
        erlaubt = bool(form["erlaubt"])
    else:
        erlaubt = str(settings.get("ASSISTANT_ALLOW_CLOUD", "false")).lower() in (
            "1", "true", "yes", "on")
    provider = _provider(basis)
    gewaehlt = next((x for x in ANBIETER if x["key"] == provider), {})
    return {
        "basis": basis, "modell": modell, "erlaubt": erlaubt,
        "key_set": bool(settings.get("ASSISTANT_API_KEY")),
        "provider": provider,
        "anbieter_link": gewaehlt.get("link") or "",
        "anbieter_link_text": gewaehlt.get("link_text") or "",
        "cloud": assistant.ist_cloud(basis),
        "status": assistant.modell_status(),
        "modelle": form.get("modelle"),
        "fehler": form.get("fehler") or "",
        "aktion": form.get("aktion") or "",
        "anbieter": ANBIETER,
    }


_ANKER = {"VT": "virustotal", "OTX": "otx", "SHODAN": "shodan",
          "ABUSEIPDB": "abuseipdb"}


def _anker(name):
    """: Sprungziel je Einstellung.


    VT_API_KEY -> virustotal, SHODAN_API_KEY -> shodan. Der erste
    Namensteil reicht nicht (VT heißt nicht virustotal).
    """
    erst = (str(name or "").split("_")[0] or "einstellungen").upper()
    return _ANKER.get(erst, erst.lower())


def build():
    ctx = {"exporters": _seen_exporters(), "asset_ips": _asset_ips(),
           "bestand": bestand.zahlen()}
    entries = settings.all()
    for e in entries:
        e["anker"] = _anker(e.get("name"))
        level, text = check(e, ctx)
        e["level"] = level
        e["check"] = text
        e["origin"] = "env" if e["source"] == "env" else "default"
        e["secret_set"] = bool(e["value"]) if e["secret"] else False
        # Der Hilfetext kommt aus dem Katalog; fehlt er auf Englisch,

        # bleibt der deutsche Text aus settings.py stehen.
        e["help"] = i18n.t(f"settings.help.{e['name']}", default=e["help"])
        # Ein Schluesselname ist keine Bezeichnung. `NVD_API_KEY`

        # sagt niemandem, dass es um Schwachstellen-Daten von NIST geht.
        # Der sprechende Name steht ueber dem Code-Namen, wenn es einen gibt.
        e["label"] = i18n.t(f"settings.label.{e['name']}", default="")
        if e.get("status_only"):
            # Zugangsdaten erscheinen nur als Zustand, nie als Wert -

            # auch nicht die letzten vier Zeichen.
            e["display"] = i18n.t("common.set") if e["value"] else i18n.t("common.missing")
            e["value"] = None
        elif e["secret"]:
            # A-147/A-19: der Rohwert verlässt die Funktion nicht. Die Anzeige bekommt
            # nur die Maske, die API gar keinen Wert.
            e["display"] = mask(e["value"])
            e["value"] = None
        else:
            e["display"] = _fmt(e["value"])
        e["needs_restart"] = settings.needs_restart(e["name"])
        e["wichtig"] = e.get("group") in OFFEN

    # CVE-Feed und VirusTotal werden bei den Quellen eingerichtet.

    # Sie bleiben im Register (Rückweg, Export), erscheinen aber nicht mehr
    # als Karte unter Allgemein.
    quellen_entries = [e for e in entries if e.get("quelle")]
    entries = [e for e in entries if not e.get("quelle")]

    groups = []
    for g in GROUP_ORDER + sorted({e["group"] for e in entries} - set(GROUP_ORDER)):
        if g == "Assistent":
            continue          # : eigene Karte oben

        rows = [e for e in entries if e["group"] == g]
        if rows:
            # Die Seite war eine einzige lange Tabelle. Jetzt ist

            # jede Gruppe aufklappbar; aufgeklappt startet nur, was etwas
            # zu sagen hat (Warnung oder Fehler). Sonst sieht man beim
            # Oeffnen der Seite nur Ueberschriften und findet die Gruppe
            # ueber die Sprungliste.
            offen = sum(1 for e in rows if e["level"] in ("warn", "bad"))
            groups.append({"name": g, "entries": rows,
                           "offen": offen,
                           "auf": offen > 0})

    counts = {"ok": 0, "warn": 0, "bad": 0}
    for e in entries:
        counts[e["level"]] = counts.get(e["level"], 0) + 1

    # Ein aus der Datei gesetzter Wert, der beim Import gelesen wird, braucht
    # einen Neustart - das steht sichtbar oben auf der Seite (A-162).
    restart_pending = any(e["source"] == "file" and e["needs_restart"]
                          for e in entries)

    return {
        "entries": entries,
        "groups": groups,
        "count": len(entries),
        # Der Assistent hat eine eigene Karte und fehlte in der

        # Sprungliste - die Summe der Chips ergab dadurch 50 statt 54.
        "assistent_count": sum(1 for e in entries
                               if e["group"] == "Assistent"),
        # Nur für den Verweis „wird bei den Quellen eingerichtet“.

        "quellen_count": len(quellen_entries),
        "counts": counts,
        "restart_pending": restart_pending,
        "bericht_kanal": settings.get("BERICHT_KANAL") or "kein",
        "bericht_bereit": {
            "smtp": bool(settings.get("SMTP_HOST") and settings.get("SMTP_TO")),
            "telegram": bool(settings.get("TELEGRAM_TOKEN")
                             and settings.get("TELEGRAM_CHAT_ID")),
        },
        "generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
    }


# ---------- Export ----------

def env_text():
    """Die Datei, auf die Installation.md verweisen wird. Secrets nur, wenn gesetzt.

    Liest bewusst frisch aus dem Register: `build()` hat die Rohwerte der Secrets
    bereits entfernt, damit sie nie in HTML oder JSON landen.
    """
    entries = settings.all()
    lines = [
        "# nghls - Konfiguration",
        f"# Erzeugt am {datetime.now(TZ).strftime('%d.%m.%Y %H:%M')} "
        f"({getattr(TZ, 'key', 'UTC')})",
        "#",
        "# Werte ohne Kommentar sind Standard und können entfallen.",
    ]
    seen = set()
    for g in GROUP_ORDER:
        rows = [e for e in entries if e["group"] == g]
        if not rows:
            continue
        seen.add(g)
        lines += ["", f"# {g}"]
        for e in rows:
            lines.append(f"# {e['help']}")
            if e.get("env_only"):
                # Zugangsdaten kommen aus der Umgebung und werden auch

                # hier nicht ausgegeben - der Download ist eine Antwort wie
                # jede andere. Die Zeile bleibt leer und ist nur zum Fuellen.
                lines.append(f"# nur in der .env setzen - Status hier: "
                             f"{'gesetzt' if e['value'] else 'fehlt'}")
                lines.append(f"{e['name']}=")
            elif e["secret"]:
                # Auch ein gesetzter Schlüssel steht nie im Export.

                # Die Zeile bleibt zum Fuellen, der Zustand steht im Kommentar.
                lines.append(f"# Status: "
                             f"{'gesetzt' if e['value'] else 'nicht gesetzt'} "
                             f"- Wert nicht im Export")
                lines.append(f"{e['name']}=")
            else:
                lines.append(f"{e['name']}={_fmt(e['value'])}")
    for g in sorted({e["group"] for e in entries} - seen):
        lines += ["", f"# {g}"]
        for e in (x for x in entries if x["group"] == g):
            lines.append(f"# {e['help']}")
            lines.append(f"{e['name']}={_fmt(e['value'])}")
    return "\n".join(lines) + "\n"


# ---------- Routen ----------

def _render_settings(request, assistent_form=None):
    data = build()
    # drei Zeilen Auskunft, keine Einstellung - public_url.py ist die

    # eine Stelle, die auch die Agenten-Anleitung benutzt.
    erreichbar = public_url.stand(request=request)
    # Hinter einem Proxy sieht uvicorn http; für die Warnung zählt, wie der
    # Aufruf wirklich ankam.
    proto = (request.headers.get("x-forwarded-proto")
             or request.url.scheme)
    erreichbar["unverschluesselt"] = public_url.unverschluesselt(
        request_schema=proto)
    # Zustand des Sitzungsschluessels - NUR "gesetzt / nicht

    # gesetzt", nie der Wert. Ohne ihn enden Sitzungen beim Neustart.
    try:
        import anmeldung as _anm
        _schluessel_gesetzt, _schluessel_quelle = _anm.sitzungsschluessel_zustand()
    except Exception:
        _schluessel_gesetzt, _schluessel_quelle = False, ""
    return templates.TemplateResponse("settings.html", {
        "request": request, "s": data, "erreichbar": erreichbar,
        "server": serverinfo.sammeln(),
        "a": _assistent_daten(assistent_form),
        "sitzungsschluessel": {
            "gesetzt": _schluessel_gesetzt,
            "quelle": _schluessel_quelle}})


# GEMESSEN - kein Weg, das Passwort zu aendern. Wer es vergass,

# kam nur wieder hinein, indem er data/anmeldung.json von Hand loeschte.
# Hier der Weg fuer den Angemeldeten: alt, neu, neu.
@router.post("/settings/passwort")
async def passwort_aendern_route(request: Request):
    import anmeldung as _anm
    form = await request.form()
    alt = str(form.get("alt") or "")
    neu = str(form.get("neu") or "")
    neu2 = str(form.get("neu2") or "")
    ok, fehler = _anm.passwort_aendern(alt, neu, neu2)
    if ok:
        return RedirectResponse("/settings?ok=passwort", status_code=303)
    return RedirectResponse("/settings?fehler=" + quote(str(fehler or "")),
                            status_code=303)


@router.get("/settings/passwort/fenster", response_class=HTMLResponse)
def passwort_fenster(request: Request):
    """: Passwort aendern im Fenster, damit es oben erreichbar ist."""

    return templates.TemplateResponse("passwort_fenster.html", {
        "request": request,
        "fehler": request.query_params.get("fehler") or ""})


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    try:
        return _render_settings(request)
    except Exception as e:
        return HTMLResponse("<h1>Einstellungen nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


@router.get("/api/settings")
def api_settings():
    try:
        return build()
    except Exception as e:
        return JSONResponse({"error": str(e)[:120]}, status_code=503)


# ---------- : ändern ----------


def _entry_meta(name):
    for s in settings.SETTINGS:
        if s["name"] == name:
            return s
    return None


def validate_value(name, raw):
    """Typprüfung und Installationsprüfung gegen den NEUEN Wert (A-163).

    Gibt (ok, grund) zurück. Rot heißt: wird nicht gespeichert.
    """
    meta = _entry_meta(name)
    if meta is None:
        return False, "unbekannte Einstellung"
    if meta.get("env_only"):
        return False, ("kommt aus der Umgebung (.env) - hier nicht änderbar, "
                       "damit der Wert nicht in settings.json landet")
    if raw is None or str(raw).strip() == "":
        # Bei Secrets ist leer eine gültige Aussage: "kein Schlüssel".
        if meta["secret"]:
            return True, "leer - kein Schlüssel gesetzt"
        return False, "leerer Wert - zum Zurücksetzen den Knopf benutzen"
    wert = settings._convert(meta, str(raw))
    if wert is None:
        return False, f"kein gültiger Wert vom Typ {meta['type']}"

    ctx = {"exporters": _seen_exporters(), "asset_ips": _asset_ips(),
           "bestand": bestand.zahlen()}
    level, text = check({"name": name, "value": wert, "secret": meta["secret"]}, ctx)
    if level == "bad":
        return False, text
    return True, text


@router.put("/api/settings")
def api_set(payload: dict):
    name = payload.get("name")
    ok, grund = validate_value(name, payload.get("value"))
    if not ok:
        return JSONResponse({"ok": False, "error": grund}, status_code=400)
    raw = str(payload.get("value"))
    if raw.strip() == "":
        # Leerer Secret-Wert heißt "keinen Schlüssel": Eintrag entfernen, damit
        # die Datei nicht mit einem leeren String die Umgebung überdeckt.
        settings.file_clear(name)
    else:
        settings.file_set(name, raw)
    entry = next((e for e in build()["entries"] if e["name"] == name), None)
    return {"ok": True, "entry": entry,
            "restart_required": settings.needs_restart(name),
            "check": grund}


@router.delete("/api/settings/{name}")
def api_clear(name: str):
    meta = _entry_meta(name)
    if meta is None:
        return JSONResponse({"ok": False, "error": "unbekannte Einstellung"},
                            status_code=404)
    settings.file_clear(name)
    entry = next((e for e in build()["entries"] if e["name"] == name), None)
    return {"ok": True, "entry": entry,
            "restart_required": settings.needs_restart(name)}


@router.post("/api/settings/restart")
def api_restart():
    """A-162/A-170: beendet nur den eigenen Prozess; Docker startet ihn neu.
    Kein Docker-Socket, kein Zugriff auf andere Container."""
    def _die():
        _time.sleep(0.7)
        os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=_die, daemon=True).start()
    return {"ok": True, "message": "UI startet neu"}


# Dieselben Aktionen als Formular, damit die Seite ohne JavaScript auskommt.

def _render_assistent(request, assistent_form=None):
    """: eigene Seite fuer die Assistent-Konfiguration."""

    vorlage = ("assistent_fenster.html"
               if request.query_params.get("fenster") else
               "settings_assistent.html")
    return templates.TemplateResponse(vorlage, {
        "request": request, "a": _assistent_daten(assistent_form)})


@router.post("/settings/assistent/modelle")
async def form_assistent_modelle(request: Request):
    """: Modellliste holen, ohne die Seite neu aufzubauen."""

    from fastapi.responses import JSONResponse
    form = await request.form()
    basis = str(form.get("basis") or "").strip()
    erlaubt = str(form.get("erlauben") or "false") == "true"
    if not basis:
        return JSONResponse({"modelle": [], "fehler": "Adresse fehlt"}, status_code=400)
    modelle, fehler = _modelle_laden(basis, erlaubt)
    return JSONResponse({"modelle": modelle or [], "fehler": fehler or ""})


@router.get("/settings/assistent", response_class=HTMLResponse)
def settings_assistent(request: Request):
    try:
        return _render_assistent(request)
    except Exception as e:
        return HTMLResponse("<h1>Assistent nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


@router.post("/settings/assistent")
async def form_assistent(request: Request):
    """: Anbieter, URL, Modell, Schlüssel und Cloud-Freigabe in einem."""

    from fastapi.responses import RedirectResponse
    form = await request.form()
    aktion = str(form.get("aktion") or "speichern")
    basis = str(form.get("basis") or "").strip()
    # Die Liste gewinnt, wenn eine Wahl getroffen wurde. Vorher stand

    # das Freitextfeld vorn - es enthaelt aber immer den bisherigen Namen,
    # also wurde jede Auswahl aus der Liste still verworfen und der alte
    # Wert zurueckgeschrieben ("Modell aendern, speichern, nichts passiert").
    modell = (str(form.get("modell_auswahl") or "").strip()
              or str(form.get("modell_frei") or "").strip())
    erlaubt = str(form.get("erlauben") or "false") == "true"
    key = str(form.get("api_key") or "").strip()
    loeschen = str(form.get("key_loeschen") or "") == "1"

    if aktion in ("modelle", "pruefen"):
        modelle, fehler = _modelle_laden(basis, erlaubt)
        return _render_assistent(request, {
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "modelle": modelle, "fehler": fehler, "aktion": aktion})

    if basis and not (basis.startswith("http://")
                      or basis.startswith("https://")):
        return _render_assistent(request, {
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "fehler": "die Basis-URL muss mit http:// oder https:// beginnen"})
    try:
        if basis:
            settings.file_set("ASSISTANT_BASE_URL", basis)
        else:
            settings.file_clear("ASSISTANT_BASE_URL")
        if modell:
            settings.file_set("ASSISTANT_MODEL", modell)
        else:
            settings.file_clear("ASSISTANT_MODEL")
        settings.file_set("ASSISTANT_ALLOW_CLOUD",
                          "true" if erlaubt else "false")
        if loeschen:
            settings.file_clear("ASSISTANT_API_KEY")
        elif key:
            settings.file_set("ASSISTANT_API_KEY", key)
    except Exception as e:
        return _render_assistent(request, {
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "fehler": f"nicht gespeichert ({type(e).__name__})"})
    return RedirectResponse("/settings/assistent?saved=1",
                            status_code=303)


@router.post("/settings/save")
def form_save(name: str = Form(...), value: str = Form(...)):
    from fastapi.responses import RedirectResponse
    ok, grund = validate_value(name, value)
    if not ok:
        return RedirectResponse(
            url=f"/settings?error={name}&why={grund[:80]}#{_anker(name)}",
            status_code=303)
    settings.file_set(name, value)
    return RedirectResponse(url=f"/settings?saved={name}#{_anker(name)}",
                            status_code=303)


@router.post("/settings/reset")
def form_reset(name: str = Form(...)):
    from fastapi.responses import RedirectResponse
    settings.file_clear(name)
    return RedirectResponse(url=f"/settings?reset={name}#{_anker(name)}",
                            status_code=303)


@router.post("/settings/restart")
def form_restart():
    from fastapi.responses import RedirectResponse
    api_restart()
    return RedirectResponse(url="/settings?restart=1#restart", status_code=303)


@router.get("/settings.env")
def settings_env():
    return PlainTextResponse(env_text(), headers={
        "Content-Disposition": 'attachment; filename="ndr-nextgen.env"',
        "Content-Type": "text/plain; charset=utf-8"})
