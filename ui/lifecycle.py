# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Alarm-Lifecycle und Whitelist


Status-Modell: open -> acknowledged -> closed / false_positive
Whitelist: zwei Ebenen (Hermes-Einwand c), Pflicht-Begruendung und Ablaufdatum,
Archivierung statt Loeschen (Einwand 2), Pruefung NACH dem Detektor.
"""
import os
import re
import settings
import ipaddress
import uuid
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from opensearchpy import OpenSearch, helpers
from opensearchpy.exceptions import (ConnectionError as OSConnError,
                                     NotFoundError, TransportError)

router = APIRouter()

ALERT_INDEX = "ndr-alerts"
WL_INDEX = "ndr-whitelist"

VALID_STATUS = {"open", "acknowledged", "closed", "false_positive"}
# Status, die eine Begruendung brauchen (Hermes: status_note ist Pflicht)
NOTE_REQUIRED = {"closed", "false_positive"}

client: OpenSearch = None
templates = None
TZ = None
_WL_CACHE = {}
_WL_FEHLER = None

WL_MAPPING = {"properties": {
    "id":             {"type": "keyword"},
    "created_at":     {"type": "date"},
    "created_by":     {"type": "keyword"},
    "expires_at":     {"type": "date"},
    "rule":           {"type": "keyword"},
    "asset_ip":       {"type": "ip"},
    "domain_pattern": {"type": "keyword"},
    "scope":          {"type": "keyword"},   # "asset_domain" | "rule_asset_domain"
    "reason":         {"type": "keyword"},
    "source":         {"type": "keyword"},   # "ui" | "code"
    "deleted_at":     {"type": "date"},
    "deleted_by":     {"type": "keyword"},
    "expired":        {"type": "boolean"},
}}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _zone():
    if TZ:
        return TZ
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")
    except Exception:
        return timezone.utc


def _fmt(iso):
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        z = _zone()
        return dt.astimezone(z).strftime("%d.%m.%Y %H:%M") + " (" + getattr(z, "key", "UTC") + ")"
    except Exception:
        return str(iso)[:19]


def ensure_index():
    if client.indices.exists(index=WL_INDEX):
        client.indices.put_mapping(index=WL_INDEX, body=WL_MAPPING)
        return
    client.indices.create(index=WL_INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": WL_MAPPING})


def _pattern_matches(pattern, domain):
    """Einfacher Glob: *.example.com passt auf a.example.com und example.com"""
    if not pattern or not domain:
        return False
    p = pattern.lower().strip()
    d = domain.lower().strip()
    if p == d:
        return True
    if p.startswith("*."):
        base = p[2:]
        return d == base or d.endswith("." + base)
    return False


def _alle(index, body, size=1000, max_docs=200000):
    """: alle Treffer über from/size - 500 ist eine Seitengröße."""

    out = []
    start = 0
    while start < max_docs:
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


def _wl_key(rule, asset_ip, domain_pattern):
    return (str(rule or "").strip().lower(),
            str(asset_ip or "").strip().lower(),
            str(domain_pattern or "").strip().lower())


def find_whitelist_duplicate(rule, asset_ip, domain_pattern, entries=None):
    key = _wl_key(rule, asset_ip, domain_pattern)
    for e in (entries if entries is not None else whitelist_entries()):
        if e.get("deleted_at") or e.get("is_expired"):
            continue
        if _wl_key(e.get("rule"), e.get("asset_ip"),
                   e.get("domain_pattern")) == key:
            return e
    return None


def archive_duplicates(entries=None):
    """Doppelte aktive Whitelist-Eintraege archivieren, nie loeschen."""
    alle = list(entries if entries is not None else whitelist_entries())
    gruppen = {}
    for e in alle:
        if e.get("deleted_at") or e.get("is_expired"):
            continue
        gruppen.setdefault(_wl_key(e.get("rule"), e.get("asset_ip"),
                                   e.get("domain_pattern")), []).append(e)
    archiviert = []
    for _k, liste in gruppen.items():
        if len(liste) < 2:
            continue
        liste.sort(key=lambda x: str(x.get("created_at") or ""))
        for e in liste[1:]:
            wid = e.get("id") or e.get("_id")
            if not wid:
                continue
            try:
                client.update(index=WL_INDEX, id=wid, body={"doc": {
                    "deleted_at": datetime.now(_zone()).isoformat(),
                    "deleted_by": "dedupe",
                    "archived_reason": "duplicate"}}, refresh=True)
                archiviert.append(wid)
            except Exception:
                pass
    return archiviert


def whitelist_entries(include_deleted=False):
    global _WL_FEHLER
    key = bool(include_deleted)
    try:
        ensure_index()
        must = []
        if not include_deleted:
            must.append({"bool": {"must_not": {"exists": {"field": "deleted_at"}}}})
        body = {"sort": [{"created_at": "desc"}]}
        body["query"] = {"bool": {"must": must}} if must else {"match_all": {}}
        out = []
        now = datetime.now(timezone.utc)
        for h in _alle(WL_INDEX, body):
            src = dict(h["_source"])
            exp = src.get("expires_at")
            src["is_expired"] = False
            if exp:
                try:
                    e = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
                    # naive Angabe ist UTC, nicht "unparsebar".

                    if e.tzinfo is None:
                        e = e.replace(tzinfo=timezone.utc)
                    src["is_expired"] = e < now
                except Exception:
                    pass
            src["created_fmt"] = _fmt(src.get("created_at"))
            src["expires_fmt"] = _fmt(src.get("expires_at"))
            out.append(src)
        _WL_CACHE[key] = out
        _WL_FEHLER = None
        return out
    except Exception as e:
        # Lesefehler ist kein leeres Ergebnis: die zuletzt erfolgreich
        # gelesene Liste behalten, sonst entfernt apply_whitelist alle Marken.
        _WL_FEHLER = str(e)[:120]
        vorher = _WL_CACHE.get(key)
        return list(vorher) if vorher is not None else []


def is_whitelisted(alert, entries=None):
    """Prueft einen Alarm gegen die Whitelist. Wird NACH dem Detektor aufgerufen."""
    if entries is None:
        entries = whitelist_entries()
    rule = alert.get("rule")
    ip = alert.get("asset_ip")
    dom = alert.get("domain")
    # Kennungen des Assets: Alarm haengt am Schluessel (seit dem MAC-Umbau
    # die MAC), die Ausnahme von Hand steht an der IP von damals. Beide
    # muessen zusammenfinden, sonst lebt ein freigegebener Fehlalarm nach
    # jeder Umbenennung wieder auf.
    ids = {str(x).strip().lower() for x in (ip, alert.get("asset_id")) if x}
    aid = alert.get("asset_id")
    if client is not None and aid:
        try:
            d = (client.get(index="ndr-assets", id=aid) or {}).get("_source") or {}
            for f in ("ip", "mac"):
                if d.get(f):
                    ids.add(str(d[f]).strip().lower())
            for f in ("ip_alt", "macs"):
                v = d.get(f) or []
                if isinstance(v, str):
                    v = [v]
                for x in v:
                    ids.add(str(x).strip().lower())
        except Exception:
            pass

    for e in entries:
        if e.get("deleted_at") or e.get("is_expired"):
            continue
        e_rule = e.get("rule")
        e_ip = e.get("asset_ip")
        e_dom = e.get("domain_pattern")

        # Ebene "rule_asset_domain": alles muss passen
        if e_rule and e_rule != "*" and e_rule != rule:
            continue
        if e_ip and str(e_ip).strip().lower() not in ids:
            continue
        if e_dom and not _pattern_matches(e_dom, dom):
            continue
        return e
    return None


def apply_whitelist():
    """Markiert passende Alarme und nimmt erloschene Markierungen zurueck.

    : Wird eine Ausnahme geloescht oder laeuft sie ab, muss die

    Markierung am Alarm verschwinden - sonst bleibt er dauerhaft
    ausgeblendet. Ausserdem ohne 2000er-Grenze.
    """
    global _WL_FEHLER
    _WL_FEHLER = None
    entries = whitelist_entries()
    if _WL_FEHLER:
        # Kein gueltiger Whitelist-Stand: nichts anfassen, sonst wuerden
        # bei einem Lesefehler alle Markierungen als verwaist geloescht.
        return {"error": _WL_FEHLER}
    aktiv = {e.get("id") for e in entries
             if not e.get("deleted_at") and not e.get("is_expired")}

    try:
        hits = _alle(ALERT_INDEX, {"query": {"bool": {"must": [
            {"term": {"status": "open"}},
            {"bool": {"must_not": {"exists": {"field": "whitelisted_by"}}}},
        ]}}})
        marked = 0
        for h in hits:
            e = is_whitelisted(h["_source"], entries)
            if e:
                client.update(index=ALERT_INDEX, id=h["_id"], body={
                    "doc": {"whitelisted_by": e.get("id"),
                            "whitelisted_at": datetime.now(_zone()).isoformat(),
                            "whitelist_reason": e.get("reason")}})
                marked += 1

        # Markierungen ohne aktive Ausnahme zuruecknehmen.

        alt = _alle(ALERT_INDEX, {"query": {"bool": {"must": {
            "exists": {"field": "whitelisted_by"}}}}})
        unmarked = 0
        for h in alt:
            if h["_source"].get("whitelisted_by") in aktiv:
                continue
            try:
                client.update(index=ALERT_INDEX, id=h["_id"], body={
                    "script": {"source": (
                        "ctx._source.remove('whitelisted_by');"
                        "ctx._source.remove('whitelisted_at');"
                        "ctx._source.remove('whitelist_reason');")}})
                unmarked += 1
            except Exception:
                pass
        return {"checked": len(hits), "marked": marked,
                "unmarked": unmarked, "whitelist_entries": len(entries)}
    except Exception as e:
        return {"error": str(e)[:120]}


# ---------- API ----------

def _wer(request):
    """: Auditname aus der Sitzung, nicht aus dem Request-Body."""

    try:
        b = getattr(request.state, "benutzer", None)
    except Exception:
        b = None
    return (str(b)[:60] if b else "system")

@router.patch("/api/alerts/{alert_id}")
async def api_alert_status(alert_id: str, request: Request):
    """A-80/A-81: Status aendern, Begruendung Pflicht bei closed/false_positive."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "kein JSON"}, status_code=400)

    status = body.get("status")
    note = (body.get("note") or "").strip()
    by = _wer(request)

    if status not in VALID_STATUS:
        return JSONResponse({"error": f"status muss einer von {sorted(VALID_STATUS)} sein"},
                            status_code=400)
    if status in NOTE_REQUIRED and not note:
        return JSONResponse({"error": f"note ist Pflicht bei status={status}"},
                            status_code=400)

    try:
        client.update(index=ALERT_INDEX, id=alert_id, body={"doc": {
            "status": status,
            "status_changed_at": datetime.now(_zone()).isoformat(),
            "status_changed_by": by,
            "status_note": note or None,
        }})
        return {"ok": True, "status": status}
    except Exception as e:
        return JSONResponse({"error": str(e)[:120]}, status_code=404)


@router.get("/api/whitelist")
def api_whitelist(include_deleted: int = 0):
    entries = whitelist_entries(include_deleted=bool(include_deleted))
    active = [e for e in entries if not e.get("deleted_at") and not e.get("is_expired")]
    return {"total": len(entries), "active": len(active), "items": entries}


@router.post("/api/whitelist")
async def api_whitelist_create(request: Request):
    """A-83/A-84: reason und expires_at sind Pflicht. Zwei Ebenen (Hermes-Einwand c)."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "kein JSON"}, status_code=400)

    reason = (body.get("reason") or "").strip()
    expires = (body.get("expires_at") or "").strip()
    rule = (body.get("rule") or "").strip()
    ip = (body.get("asset_ip") or "").strip()
    dom = (body.get("domain_pattern") or "").strip()

    errors = []
    if not reason:
        errors.append("reason ist Pflicht")
    if not expires:
        errors.append("expires_at ist Pflicht")
    # Hermes-Einwand c: "Domain global" gestrichen -> mindestens Asset ODER Regel+Domain
    if not ip and not dom:
        errors.append("asset_ip oder domain_pattern erforderlich")
    if dom and not rule and not ip:
        errors.append("domain ohne asset oder regel ist nicht erlaubt (global gestrichen)")
    if ip:
        try:
            # das Feld ist als `ip` gemappt - Unsinn bricht sonst

            # erst beim Schreiben.
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append("asset_ip ist keine gültige IP")
    if errors:
        return JSONResponse({"error": "; ".join(errors)}, status_code=400)

    try:
        dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if dt <= datetime.now(timezone.utc):
            return JSONResponse({"error": "expires_at liegt in der Vergangenheit"},
                                status_code=400)
    except Exception:
        return JSONResponse({"error": "expires_at nicht parsebar (ISO 8601 erwartet)"},
                            status_code=400)

    try:
        archive_duplicates()
        dup = find_whitelist_duplicate(rule, ip, dom)
        if dup:
            return {"ok": True, "id": dup.get("id"), "scope": dup.get("scope"),
                    "existing": True}
    except Exception:
        pass
    wid = "wl-" + uuid.uuid4().hex[:12]
    scope = "rule_asset_domain" if (rule and ip and dom) else "asset_domain"
    doc = {
        "id": wid,
        "created_at": datetime.now(_zone()).isoformat(),
        "created_by": _wer(request),
        "expires_at": expires,
        "rule": rule or None,
        "asset_ip": ip or None,
        "domain_pattern": dom or None,
        "scope": scope,
        "reason": reason,
        "source": "ui",
        "expired": False,
    }
    try:
        ensure_index()
        client.index(index=WL_INDEX, id=wid, body=doc, refresh=True)
        return {"ok": True, "id": wid, "scope": scope}
    except Exception as e:
        return JSONResponse({"error": str(e)[:120]}, status_code=500)


@router.delete("/api/whitelist/{wl_id}")
def api_whitelist_delete(request: Request, wl_id: str):
    """Hermes-Einwand 2: archivieren, nie loeschen.

    : 404 heisst "gibt es nicht" - und nur das. Ein Lesefehler oder

    ein Schreibfehler ist ein Fehler, kein fehlender Eintrag (I2: Fehler
    ist nicht 'leeres Ergebnis'). Darum steht der Grund im Koerper, und
    der Code ist 500.
    """
    by = _wer(request)
    try:
        regel = (client.get(index=WL_INDEX, id=wl_id)["_source"]
                 or {}).get("rule")
    except NotFoundError:
        return JSONResponse({"error": f"Eintrag {wl_id} nicht gefunden"},
                            status_code=404)
    except Exception as e:
        return JSONResponse(
            {"error": f"Pruefung fehlgeschlagen: {str(e)[:100]}"},
            status_code=500)
    try:
        client.update(index=WL_INDEX, id=wl_id, body={"doc": {
            "deleted_at": datetime.now(_zone()).isoformat(),
            "deleted_by": by,
        }}, refresh=True)
    except NotFoundError:
        return JSONResponse({"error": f"Eintrag {wl_id} nicht gefunden"},
                            status_code=404)
    except Exception as e:
        return JSONResponse({"error": str(e)[:120]}, status_code=500)
    # der alte Zaehler darf ohne die Ausnahme nicht weiterstehen.

    try:
        import findings as findings_mod
        findings_mod.unterdrueckung_vergessen(regel)
    except Exception:
        pass
    return {"ok": True, "archived": wl_id}


@router.post("/api/whitelist/apply")
def api_apply_whitelist():
    return apply_whitelist()


@router.get("/whitelist", response_class=HTMLResponse)
def whitelist_page(request: Request):
    entries = whitelist_entries(include_deleted=True)
    active = [e for e in entries if not e.get("deleted_at") and not e.get("is_expired")]
    return templates.TemplateResponse("whitelist.html", {
        "request": request, "entries": entries, "active": len(active),
        "total": len(entries)})
