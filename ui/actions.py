"""
nghls - Aktionen am Alarm


Drei Handlungen, die ein Mensch an einem Alarm ausüben kann:
  Gesehen      - quittieren, der Alarm bleibt offen
  Fehlalarm    - mit Pflichtgrund, wird als Regel-Ausnahme gespeichert
  Unterdrücken - Regel + Asset + Indikator, mit Ablaufdatum

Alle drei schreiben in `ndr-whitelist` (Ausnahmen) bzw. setzen `status` am Alarm.
**Der Status eines Falls bleibt unberührt** - ein Fall ist eine Sicht, kein Objekt
.


Keine Testdaten in produktiven Indizes: hier wird nur der Alarm aktualisiert und
eine Ausnahme angelegt.
"""
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse

import cache
import lifecycle

router = APIRouter()

client = None
templates = None
TZ = None

ALERT_INDEX = "ndr-alerts"
MAX_TAGE = 365


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _jetzt():
    return datetime.now(timezone.utc)


def _alert(alert_id):
    try:
        r = client.get(index=ALERT_INDEX, id=alert_id)
        return r["_source"]
    except Exception:
        return None


def _regel_alarm(a):
    """Beide Alarmformate: `rule` (alt) oder `rule_ids` (aus dem Risiko)."""
    if a.get("rule"):
        return a["rule"]
    ids = a.get("rule_ids") or []
    return ids[0] if ids else None


def _indikator(a):
    return (a.get("domain") or a.get("indicator")
            or (a.get("evidence") or {}).get("domain") or "")


def _status_setzen(alert_id, status, note=None):
    body = {"doc": {"status": status, "status_changed_at": _jetzt().isoformat(),
                    "status_changed_by": "ui"}}
    if note:
        body["doc"]["status_note"] = note[:200]
    try:
        alarm = _alert(alert_id) or {}
        if status in ("closed", "false_positive"):
            try:
                import alerts_from_risk as _afr
                _konto = {
                    "points": alarm.get("aktuell_punkte",
                                         alarm.get("risk_score")),
                    "level": alarm.get("aktuell_stufe",
                                       alarm.get("level"))}
                _fp = _afr._alarm_fingerabdruck(alarm.get("asset_id"), _konto)
                if _fp is not None:
                    body["doc"]["erledigt_fingerabdruck"] = _fp
                    body["doc"]["erledigt_punkte"] = _fp.get("punkte")
                    body["doc"]["erledigt_stufe"] = _fp.get("stufe")
            except Exception:
                pass
        client.update(index=ALERT_INDEX, id=alert_id, body=body, refresh=True)
        # Ein geschlossener Alarm darf nicht am naechsten Lauf aus demselben
        # alten Finding wieder entstehen. Deshalb die Findings mitnehmen.
        if status in ("closed", "false_positive"):
            ids = [x for x in (alarm.get("finding_ids") or []) if x]
            if ids:
                try:
                    client.update_by_query(index="ndr-findings", body={
                        "query": {"terms": {"finding_id": ids}},
                        "script": {"source": "ctx._source.status = params.s "
                                             "+ (params.n ? (' - ' + params.n) : '')",
                                   "lang": "painless",
                                   "params": {"s": status, "n": (note or "")[:160]}},
                    }, refresh=True, conflicts="proceed")
                except Exception as e:
                    print(f"[actions] Findings: {str(e)[:100]}", flush=True)
        try:
            cache.verwerfen("cases", "kpi", "ueberblick", "schwere",
                            "latest_alerts")
            # T-xxx: Die Alarmliste liegt unter `alerts:<filter>...` und
            # hat 60 s TTL. Ohne Praefix-Loeschung blieb ein geschlossener
            # Alarm bis zu eine Minute in der sichtbaren Liste stehen.
            cache.verwerfen_praefix("alerts:")
        except Exception:
            pass
        return True
    except Exception:
        return False


def _ausnahme(alert, kind, reason, tage=None, alle_ziele=False):
    """Regel-Ausnahme in ndr-whitelist. `kind` unterscheidet Fehlalarm von Unterdrückung."""
    a = alert
    rule = _regel_alarm(a)
    ip = a.get("asset_ip")
    ind = _indikator(a)
    if not ind and not alle_ziele:
        return None
    now = _jetzt()
    try:
        dup = lifecycle.find_whitelist_duplicate(rule, ip, ind or None)
        if dup:
            return dup
    except Exception:
        pass
    doc = {
        "id": "wl-" + uuid.uuid4().hex[:12],
        "created_at": now.isoformat(),
        "created_by": "ui",
        "kind": kind,
        "rule": rule,
        "asset_ip": ip,
        "domain_pattern": ind or None,
        "scope": "rule_asset_domain" if (rule and ip and ind) else "asset_domain",
        "reason": reason,
        "source": "ui",
        "expired": False,
        "expires_at": (now + timedelta(days=int(tage))).isoformat() if tage else None,
    }
    lifecycle.ensure_index()
    # id=doc["id"]: sonst vergibt OpenSearch eine eigene _id, und das Löschen
    # über /api/whitelist/{id} findet den Eintrag nicht.

    client.index(index="ndr-whitelist", id=doc["id"], body=doc, refresh=True)
    return doc


# ---------- Aktionen ----------

def acknowledge(alert_id):
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    _status_setzen(alert_id, "acknowledged")
    return True, "quittiert"


def close(alert_id, note=None):
    """Erledigt heisst erledigt: der Alarm verlaesst die offene Liste.

    Gesehen (acknowledged) laesst ihn offen - das ist der Unterschied zwischen
    "ich weiss davon" und "es ist durch". Ohne diesen Zustand waechst die Liste
    und niemand raeumt sie je ab.
    """
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    _status_setzen(alert_id, "closed", note=note or "erledigt")
    return True, "erledigt"


def _geraete(ids):
    """Geräte eines Alarms - eine Abfrage (`mget`), nicht eine je Ereignis."""
    if not ids:
        return set()
    ips = set()
    try:
        antwort = client.mget(index=ALERT_INDEX, body={"ids": list(ids)})
        for d in antwort.get("docs", []):
            if d.get("found"):
                ip = (d.get("_source") or {}).get("asset_ip")
                if ip:
                    ips.add(ip)
        return ips
    except Exception:
        pass
    # Ohne mget (oder bei einem Fehler) bleibt der Einzelweg.
    for aid in ids:
        ip = (_alert(aid) or {}).get("asset_ip")
        if ip:
            ips.add(ip)
    return ips


def close_many(ids, note=None):
    """Alle Alarme eines Falls auf einmal. Gibt (ok, gesamt, fehlgeschlagen) zurueck."""
    ok = fehler = 0
    for aid in ids:
        gut, _ = close(aid, note=note)
        ok += 1 if gut else 0
        fehler += 0 if gut else 1
    return ok, fehler


def false_positive(alert_id, reason, alle_ziele=False):
    reason = (reason or "").strip()
    if not reason:
        return False, "Grund ist Pflicht"
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    # Beim Schliessen wird eine Ausnahme mit Ablauf in 90 Tagen vorgeschlagen.
    doc = _ausnahme(a, "false_positive", reason, tage=90,
                    alle_ziele=alle_ziele)
    if doc is None:
        return False, "Ziel unbekannt, Ausnahme bitte von Hand anlegen"
    _status_setzen(alert_id, "false_positive", note=reason)
    return True, f"Ausnahme {doc['id']} gespeichert (Regel {doc['rule'] or '*'} · {doc['asset_ip']})"


def suppress(alert_id, reason, tage=7, alle_ziele=False):
    reason = (reason or "").strip()
    if not reason:
        return False, "Grund ist Pflicht"
    try:
        tage = int(tage)
    except Exception:
        return False, "Dauer ist keine Zahl"
    if not 1 <= tage <= MAX_TAGE:
        return False, f"Dauer muss zwischen 1 und {MAX_TAGE} Tagen liegen"
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    doc = _ausnahme(a, "suppress", reason, tage=tage,
                    alle_ziele=alle_ziele)
    if doc is None:
        return False, "Ziel unbekannt, Ausnahme bitte von Hand anlegen"
    return True, (f"Unterdrückt bis {doc['expires_at'][:16]} "
                  f"(Regel {doc['rule'] or '*'} · {doc['asset_ip']})")


# ---------- Routen ----------

@router.post("/alerts/{alert_id}/ack")
def form_ack(alert_id: str):
    acknowledge(alert_id)
    return RedirectResponse(url=f"/alerts/{alert_id}", status_code=303)


@router.post("/alerts/{alert_id}/false-positive")
def form_false_positive(alert_id: str, reason: str = Form(""),
                        alle_ziele: str = Form("")):
    ok, msg = false_positive(alert_id, reason,
                             alle_ziele=alle_ziele.lower() in ("1", "true", "ja", "on"))
    return RedirectResponse(url=f"/alerts/{alert_id}?action={'ok' if ok else 'err'}&note={msg[:80]}",
                            status_code=303)


@router.post("/alerts/{alert_id}/close")
def form_close(alert_id: str):
    ok, msg = close(alert_id)
    return RedirectResponse(url=f"/alerts/{alert_id}?action={'ok' if ok else 'err'}&note={msg[:80]}",
                            status_code=303)


@router.post("/alerts/{alert_id}/aktion")
def form_aktion(alert_id: str, aktion: str = Form(""), grund: str = Form(""),
                zurueck: str = Form("/alerts"), alle_ziele: str = Form("")):
    """: dieselben Aktionen aus der Liste, ohne Umweg über die Detailseite.


    `zurueck` ist die Listenadresse mit Filtern und Sortierung; alles ausser
    einem lokalen /alerts-Pfad wird verworfen.
    """
    aktion = (aktion or "").strip()
    if aktion == "fehlalarm":
        ok, msg = false_positive(alert_id, grund,
                                 alle_ziele=alle_ziele.lower() in ("1", "true", "ja", "on"))
    elif aktion == "schliessen":
        ok, msg = close(alert_id, note=(grund or None))
    elif aktion == "gesehen":
        ok, msg = acknowledge(alert_id)
    else:
        ok, msg = False, "unbekannte Aktion"
    ziel = (zurueck if zurueck.startswith("/alerts")
            and not zurueck.startswith("//") else "/alerts")
    trenner = "&" if "?" in ziel else "?"
    return RedirectResponse(
        url=f"{ziel}{trenner}action={'ok' if ok else 'err'}"
            f"&note={quote(str(msg)[:80])}", status_code=303)


@router.post("/alerts/gruppe-aktion")
def form_gruppe_aktion(ids: str = Form(""), aktion: str = Form(""),
                       grund: str = Form(""), zurueck: str = Form("/alerts"),
                       alle_ziele: str = Form("")):
    """: eine Aktion auf einen ganzen Alarm (alle seine Ereignisse)."""

    liste = [x.strip() for x in (ids or "").split(",") if x.strip()]
    geraete = _geraete(liste)
    if not liste:
        ok, msg = False, "keine Ereignisse übergeben"
    elif aktion == "schliessen":
        erledigt, fehler = close_many(liste, note=(grund.strip() or None))
        ok = fehler == 0
        # Alarme ohne Geraet (PBS: "kein Lauf fuer 113") zeigten

        # "1 Ereignisse auf 0 Geraeten erledigt" - richtig, aber bloed zu lesen.
        if geraete:
            msg = (f"{erledigt} Ereignisse auf {len(geraete)} "
                   f"Gerät{'en' if len(geraete) != 1 else ''} erledigt")
        else:
            msg = f"{erledigt} Ereignis{'se' if erledigt != 1 else ''} erledigt"
        if fehler:
            msg += f", {fehler} nicht gefunden"
    elif aktion == "fehlalarm":
        grund = (grund or "").strip()
        if not grund:
            ok, msg = False, "Grund ist Pflicht"
        else:
            gesehen, okz = set(), 0
            for aid in liste:
                a = _alert(aid)
                if a is None:
                    continue
                k = (_regel_alarm(a), a.get("asset_ip"), _indikator(a))
                if k in gesehen:
                    # Dieselbe Regel-Ausnahme deckt schon ein anderes Ereignis ab.
                    _status_setzen(aid, "false_positive", note=grund)
                    okz += 1
                else:
                    gesehen.add(k)
                    gut, _ = false_positive(
                        aid, grund,
                        alle_ziele=alle_ziele.lower() in ("1", "true", "ja", "on"))
                    okz += 1 if gut else 0
            ok = okz > 0
            msg = (f"{okz} von {len(liste)} Ereignissen auf "
                   f"{len(geraete)} Gerät{'en' if len(geraete) != 1 else ''} "
                   f"als Fehlalarm markiert")
    else:
        ok, msg = False, "unbekannte Aktion"
    ziel = (zurueck if zurueck.startswith("/alerts")
            and not zurueck.startswith("//") else "/alerts")
    trenner = "&" if "?" in ziel else "?"
    return RedirectResponse(
        url=f"{ziel}{trenner}action={'ok' if ok else 'err'}"
            f"&note={quote(str(msg)[:100])}", status_code=303)


@router.post("/cases/close")
def form_close_case(ids: str = Form("")):
    """Ein Fall ist eine Sicht auf Alarme - erledigt wird er, indem seine Alarme
    erledigt werden. Es gibt kein Fall-Objekt, das man schliessen koennte."""
    liste = [x.strip() for x in ids.split(",") if x.strip()]
    ok, fehler = close_many(liste, note="Alarm erledigt")
    text = f"{ok} Alarm(e) erledigt" + (f", {fehler} nicht gefunden" if fehler else "")
    return RedirectResponse(url=f"/cases?action=ok&note={text[:80]}", status_code=303)


@router.post("/alerts/{alert_id}/suppress")
def form_suppress(alert_id: str, reason: str = Form(""), tage: str = Form("7"),
                  alle_ziele: str = Form("")):
    ok, msg = suppress(alert_id, reason, tage,
                       alle_ziele=alle_ziele.lower() in ("1", "true", "ja", "on"))
    return RedirectResponse(url=f"/alerts/{alert_id}?action={'ok' if ok else 'err'}&note={msg[:80]}",
                            status_code=303)


@router.post("/api/alerts/{alert_id}/actions")
async def api_action(alert_id: str, request: Request):
    """Dieselben drei Aktionen als JSON für Skripte."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    kind = (body.get("action") or "").strip()
    if kind == "ack":
        ok, msg = acknowledge(alert_id)
    elif kind == "false_positive":
        ok, msg = false_positive(alert_id, body.get("reason"))
    elif kind == "close":
        ok, msg = close(alert_id)
    elif kind == "suppress":
        ok, msg = suppress(alert_id, body.get("reason"), body.get("days", 7))
    else:
        return JSONResponse({"ok": False, "error": "action: ack | close | false_positive | suppress"},
                            status_code=400)
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)


# ---------- : Bearbeiter und Notizen ----------


def assign(alert_id, wer):
    """Wer arbeitet daran? Leer heisst: niemand."""
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    wer = (wer or "").strip()[:80]
    try:
        client.update(index=ALERT_INDEX, id=alert_id, body={"doc": {
            "assignee": wer, "assigned_at": _jetzt().isoformat()}},
            refresh=True)
        return True, (f"zugewiesen an {wer}" if wer else "Zuweisung entfernt")
    except Exception as e:
        return False, str(e)[:80]


def add_note(alert_id, text, wer=""):
    """Eine Notiz bleibt beim Alarm - auch nach dem Schliessen."""
    a = _alert(alert_id)
    if a is None:
        return False, "Alarm nicht gefunden"
    text = (text or "").strip()
    if not text:
        return False, "leere Notiz"
    # Zeitstempel in der Zeitzone der Anwendung, nicht in UTC - sonst steht
    # in der Liste eine andere Uhrzeit als im Rest der Seite.
    try:
        von_zeit = datetime.now(TZ) if TZ else _jetzt()
    except Exception:
        von_zeit = _jetzt()
    eintrag = {"ts": von_zeit.isoformat(timespec="minutes"), "von": wer or "ui",
               "text": text[:2000]}
    try:
        client.update(index=ALERT_INDEX, id=alert_id, body={"script": {
            "source": ("ctx._source.notes = ctx._source.notes ?: [];"
                       "ctx._source.notes.add(params.e)"),
            "params": {"e": eintrag}}}, refresh=True)
        return True, "Notiz gespeichert"
    except Exception as e:
        return False, str(e)[:80]


@router.post("/pbs/ausnehmen")
def pbs_ausnehmen(vmid: str = Form(...), name: str = Form(""),
                  zurueck: str = Form("")):
    """: einen Gast dauerhaft von der Sicherungsmahnung ausnehmen.


    Der Sammler liest `PBS_AUSGENOMMEN` aus `config/quellen.env` bei jedem
    Lauf neu - ein Eintrag hier wirkt also sofort und bleibt. Bisher gab
    es das Feld nur im Formular der PBS-Quelle; wer den Alarm vor sich
    hatte, musste wissen, dass es das gibt.

    Aufgenommen werden VMID UND Name: der Sammler vergleicht beides, und
    welche Kennung in den Sicherungen steht, ist von aussen nicht sicher
    zu sagen.
    """
    import einrichtung

    werte = einrichtung.quellen_lesen()
    roh = str(werte.get("PBS_AUSGENOMMEN") or "")
    liste = [t.strip() for t in roh.replace(";", ",").split(",") if t.strip()]
    vmid = str(vmid or "").strip()
    name = str(name or "").strip()
    neu = f"{vmid}:{name}" if (vmid and name) else (vmid or name)
    # Alte Einzeleintraege derselben VMID/Name entfernen, sonst wuerde die
    # VMID allein weiter gelten, auch wenn sie spaeter neu vergeben wird.
    liste = [t for t in liste
             if not (t == vmid or t == name
                     or t.lower() == (vmid + ":" + name).lower())]
    if neu and neu.lower() not in {t.lower() for t in liste}:
        liste.append(neu)
    einrichtung.quellen_schreiben({"PBS_AUSGENOMMEN": ",".join(liste)})

    # Offene Mahnungen dieses Gasts sofort schliessen - sonst steht die
    # Zeile noch da, obwohl der Sammler sie nicht mehr erzeugt.
    try:
        r = client.search(index=ALERT_INDEX, body={
            "size": 100,
            "query": {"bool": {"must": [
                # pbs_gast ist im Mapping `text` - nur `.keyword` trifft.
                {"term": {"pbs_gast.keyword": vmid}},
                {"term": {"status": "open"}}]}}})
        for h in ((r.get("hits") or {}).get("hits") or []):
            _status_setzen(h["_id"], "closed",
                           "Gast dauerhaft von der Sicherungsmahnung ausgenommen")
    except Exception:
        pass

    ziel = f"/alerts/{zurueck}" if zurueck else "/alerts"
    return RedirectResponse(url=ziel + "?ausgenommen=1", status_code=303)


@router.post("/alerts/{alert_id}/assign")
def form_assign(request: Request, alert_id: str, wer: str = Form("")):
    assign(alert_id, wer)
    return RedirectResponse(url=f"/alerts/{alert_id}", status_code=303)


@router.post("/alerts/{alert_id}/note")
def form_note(request: Request, alert_id: str, text: str = Form("")):
    wer = getattr(request.state, "benutzer", "") or "ui"
    ok, msg = add_note(alert_id, text, wer)
    return RedirectResponse(
        url=f"/alerts/{alert_id}?action={'ok' if ok else 'err'}&note={msg[:80]}",
        status_code=303)
