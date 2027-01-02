# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""
- Agentenseite: Betriebssystem wählen, Token, Download, Status, Test.


Die Seite ist der ruhige Teil: sie erklärt, welches Skript wohin gehört und
welcher Host gerade sendet. Alles, was den Token anfasst, gehört dem Dienst
`ndr-ingest` - die UI fragt ihn, sie kennt den Token nicht.


Fehlt ein Endpunkt, sagt die Seite das. Ein Knopf, der in ein 404 läuft, ist
schlechter als ein Satz, der erklärt, was noch fehlt.
"""
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests
from fastapi import APIRouter, Form, Request
from fastapi.responses import (HTMLResponse, JSONResponse, RedirectResponse,
                               Response)

import host_events
import i18n
import inventory
import lebenszeichen

import intern

router = APIRouter()

client = None
templates = None
TZ = None

# Die Aufnahme ist ein eigener Dienst im selben Compose-Netz. Kein Wert im
# Code: wer einen anderen Server hat, setzt INGEST_URL.
INGEST_URL = os.getenv("INGEST_URL", "http://ndr-ingest:8090").rstrip("/")
TIMEOUT = 4
DOWNLOAD_TIMEOUT = 20

OS_WERTE = ("windows", "linux", "macos")


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _ingest(pfad, methode="GET", **kwargs):
    """Ein Aufruf an die Aufnahme. Gibt (ok, json, grund).

    404 heißt hier fast immer „Endpunkt noch nicht gebaut", nicht „falsche
    Adresse" - deshalb ein eigener Satz statt einer nackten Statuszahl.
    """
    kopf = dict(kwargs.pop("headers", {}) or {})
    kopf.update(intern.kopf())
    try:
        r = requests.request(methode, INGEST_URL + pfad, timeout=TIMEOUT,
                             headers=kopf, **kwargs)
    except requests.RequestException as e:
        return False, None, "Aufnahme nicht erreichbar - der Dienst antwortet nicht"
    if r.status_code == 404:
        return False, None, "Endpunkt noch nicht gebaut"
    if r.status_code >= 400:
        # die Aufnahme sagt im Rumpf, was nicht passt. Das ist

        # brauchbarer als die nackte Statuszahl.
        grund = ""
        try:
            grund = str((r.json() or {}).get("grund") or "").strip()
        except ValueError:
            grund = ""
        if not grund:
            grund = (r.text or "").strip()[:160]
        return False, None, grund or f"Aufnahme antwortet {r.status_code}"
    try:
        return True, r.json(), None
    except ValueError:
        return True, None, None


def token_info():
    ok, data, grund = _ingest("/api/agent/token")
    if not ok:
        return {"verfuegbar": False, "grund": grund, "token": None}
    data = data or {}
    token = data.get("token") or data.get("wert")
    return {"verfuegbar": True,
            "vorhanden": bool(token or data.get("vorhanden")),
            "token": token}


def _geraete_tokens():
    """Ausgegebene Geräte-Token, ohne Klartext: {asset_id: eintrag}."""
    ok, data, _ = _ingest("/api/agenten/token")
    if not ok or not data:
        return {}
    # Je Geraet gibt es mehrere Token (alte werden gesperrt). Gezeigt wird
    # das gueltige, und davon das neueste - vorher gewann schlicht das
    # letzte in der Liste, also oft das gesperrte von gestern.
    karte = {}
    for e in (data.get("tokens") or []):
        aid = e.get("asset_id")
        if not aid:
            continue
        alt = karte.get(aid)
        if alt is None:
            karte[aid] = e
            continue
        if bool(alt.get("gesperrt")) and not bool(e.get("gesperrt")):
            karte[aid] = e
        elif bool(alt.get("gesperrt")) == bool(e.get("gesperrt")):
            if str(e.get("erstellt") or "") > str(alt.get("erstellt") or ""):
                karte[aid] = e
    return karte


def _fehler(text, status=503, knopf=None):
    """Fehlerseite im UI-Stil. : nie eine Umleitung - wer einen

    Download anklickt, soll nicht auf einer anderen Seite landen.
    `knopf` ist (Text, Ziel), etwa ("Zur Anmeldung", "/login")."""
    import html as _html
    k = ""
    if knopf:
        k = (f"<p><a class='btn-primary' href='{_html.escape(knopf[1])}'>"
             f"{_html.escape(knopf[0])}</a></p>")
    return HTMLResponse(
        "<!doctype html><html lang='de'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Agent-Download</title>"
        "<link rel='stylesheet' href='/static/style.css'></head><body>"
        "<main><section class='card'>"
        "<h2>Kein Download</h2>"
        f"<p>{_html.escape(str(text))}</p>{k}"
        "<p class='small muted'><a href='/agent'>Zur Agentenseite</a></p>"
        "</section></main></body></html>", status_code=status)


# ---------- Routen ----------

def _oeffentlich(request):
    """Die Adresse, die ein fremder Rechner benutzen kann.

    INGEST_URL zeigt im Container auf "ndr-ingest:8090" - das loest auf einem
    Zielrechner niemand auf. Darum: fester Wert aus PUBLIC_INGEST_URL, sonst
    derselbe Host wie die Seite mit dem Ingest-Port.
    """
    # die Reihenfolge steht in `public_url.ingest_url` - eine Stelle,

    # damit die Agenten-Anleitung und /settings nie auseinanderlaufen.
    #   1. PUBLIC_INGEST_URL (am genauesten)
    #   2. PUBLIC_URL + /ingest/host
    #   3. derselbe Host wie die Anfrage, mit dem Ingest-Port
    try:
        import public_url as _pu
        return _pu.ingest_url(request=request)
    except Exception:
        fest = os.getenv("PUBLIC_INGEST_URL", "").strip()
        if fest:
            return fest.rstrip("/")
        host = request.url.hostname or "127.0.0.1"
        return f"http://{host}:8090"


def _ist_ip_wert(wert):
    import ipaddress
    try:
        ipaddress.ip_address(str(wert))
        return True
    except ValueError:
        return False


def _entfern_schluessel(zeilen):
    """: Welcher Dokumentschluessel steht hinter einer Zeile?


    Die Tabelle zeigt als „Asset" eine IP, einen Hostnamen oder gar nichts.
    Fuer den Entfernen-Dialog brauchen wir die `_id` des Asset-Dokuments -
    bei einem Geraet ohne IP ist das sein `asset_key`. Eine Abfrage fuer
    alle Zeilen, nicht eine je Zeile.
    """
    namen = set()
    for z in zeilen:
        for wert in (z.get("asset"), z.get("hostname")):
            wert = str(wert or "").strip()
            if wert and wert != "-":
                namen.add(wert)
    if not namen:
        return {}
    should = [{"terms": {"asset_key": sorted(namen)}}]
    ips = [n for n in namen if _ist_ip_wert(n)]
    if ips:
        should.append({"terms": {"ip": sorted(ips)}})
    should += [{"match_phrase": {"hostname": n}} for n in sorted(namen)]
    treffer = {}
    start = 0
    while True:
        # I3: seitenweise lesen (from/size), nicht "size=2000" fuer "alle".
        # Wer hier abschneidet, wuerde genau die letzte Zeile nicht
        # entfernen koennen.
        try:
            r = client.search(index="ndr-assets", body={
                "size": 500, "from": start,
                "sort": [{"asset_key": "asc"}],
                "query": {"bool": {"should": should,
                                   "minimum_should_match": 1}},
                "_source": ["ip", "asset_key", "hostname"]})
        except Exception:
            return {}
        seite = r["hits"]["hits"]
        for h in seite:
            s = h.get("_source") or {}
            schluessel = str(s.get("asset_key") or h.get("_id") or "").strip()
            if not schluessel:
                continue
            for wert in (s.get("ip"), s.get("asset_key"), s.get("hostname")):
                wert = str(wert or "").strip()
                if wert:
                    treffer.setdefault(wert.lower(), schluessel)
        if len(seite) < 500:
            break
        start += 500
    return treffer


def _zeile_verwaist(z):
    """: kein Agent und seit ueber 30 Tagen keine Meldung.


    Der Name traegt zeile, weil scan_page._verwaist eine andere Frage
    beantwortet (veralteter Scanbefund). Zwei Module, zwei Bedeutungen.
    """
    ohne_agent = not (z.get("meldet") or {}).get("vorhanden")
    alter = z.get("alter_s")
    ohne_kontakt = alter is None or int(alter or 0) > 30 * 86400
    return bool(ohne_agent and ohne_kontakt and z.get("entfernen"))


@router.get("/agent", response_class=HTMLResponse)
def seite(request: Request, rotiert: int = 0, test: int = -1,
          fehler: str = "", auftrag: str = "", code: int = 0,
          system: str = "", schublade: int = 0, freigegeben: str = ""):
    aufnahme = host_events.aufnahme()
    status = host_events.hosts_status()
    for z in status.get("zeilen", []):
        if z["alter_s"] is not None:
            z["zeit"] = _lokal(z["alter_s"])
    uebersicht = inventory.uebersicht()
    herz = lebenszeichen.alle(client)
    gtokens = _geraete_tokens()
    herz_map = herz["map"]
    herz_lower = {str(k).lower(): v for k, v in herz_map.items()}
    # Laufende Ereignisse sind auch ein Lebenszeichen: der Windows-Agent
    # 0.11.6 sendet Sysmon weiter, sein stuendliches Lebenszeichen fehlt
    # aber. Die Karte zeigte deshalb "vor 2 Tagen - kein Lebenszeichen",
    # obwohl 11.000 Ereignisse in 24 h ankamen.
    status_nach = {}
    for hz in status.get("zeilen", []):
        for k in (hz.get("ip"), hz.get("hostname"), hz.get("name")):
            if k:
                status_nach[str(k).lower()] = hz
    for z in uebersicht.get("zeilen", []):
        # nach dem Zusammenfuehren kann das Lebenszeichen unter dem

        # neuen Schluessel, dem Hostnamen oder einer Bruecke stehen.
        kandidaten = [z.get("asset"), z.get("hostname")]
        kandidaten += list(z.get("aliase") or [])
        z["meldet"] = lebenszeichen._leer()
        for k in kandidaten:
            if not k:
                continue
            treffer = herz_map.get(k) or herz_lower.get(str(k).lower())
            if treffer:
                z["meldet"] = treffer
                break
        # Ereignisse juenger als das Lebenszeichen: dann ist der Rechner
        # erreichbar, auch wenn der Herzschlag fehlt.
        alter_meldung = z["meldet"].get("alter_s")
        if alter_meldung is None or float(alter_meldung) > 7200:
            for k in (z.get("ip"), z.get("hostname"), z.get("asset")):
                hz = status_nach.get(str(k or "").lower())
                if not hz:
                    continue
                ev_alter = hz.get("alter_s")
                if ev_alter is None:
                    continue
                if alter_meldung is not None and float(ev_alter) >= float(alter_meldung):
                    continue
                z["meldet"] = lebenszeichen._info({"@timestamp": (
                    datetime.now(timezone.utc)
                    - timedelta(seconds=float(ev_alter))).isoformat()})
                z["kontakt_quelle"] = "ereignis"
                break
        gt = gtokens.get(z.get("asset")) or {}
        token_text = str(gt.get("zustand") or "").strip()
        if z["meldet"].get("vorhanden"):
            z["kontakt"] = z["meldet"].get("kurz") or z["meldet"].get("text")
            z["kontakt_hinweis"] = (i18n.t("agent.contact_stale")
                                    if (z["meldet"].get("alter_s") or 0) >= 7200
                                    else "")
        elif z.get("leer"):
            # Es gibt eine Meldung, sie ist aber leer. Das ist

            # etwas anderes als „noch nie" - mit Datum und Zahlen sagen.
            os_text = str(z.get("os") or "").strip()
            z["kontakt"] = i18n.t(
                "agent.contact_empty",
                tag=z.get("inventar_tag") or "-",
                system=(os_text if os_text and os_text != "-"
                        else i18n.t("agent.no_system")),
                pakete=z.get("paket_count") or 0)
            z["kontakt_hinweis"] = ""
        elif token_text and token_text not in ("nie benutzt", "unbekannt"):
            z["kontakt"] = token_text
            z["kontakt_hinweis"] = i18n.t("agent.heartbeat_none")
        else:
            z["kontakt"] = i18n.t("agent.contact_never")
            z["kontakt_hinweis"] = ""
    # Auch Zeilen ohne IP und ohne Inventar brauchen den Weg zum

    # Entfernen - dort steht die Leiche, nicht auf der Detailseite.
    zeilen = uebersicht.get("zeilen", [])
    schluessel = _entfern_schluessel(zeilen)
    for z in zeilen:
        kandidat = (str(z.get("asset") or "").strip()
                    or str(z.get("hostname") or "").strip())
        if kandidat == "-":
            kandidat = ""
        z["entfernen"] = schluessel.get(kandidat.lower()) or kandidat
        z["verwaist"] = _zeile_verwaist(z)
    _auftraege(uebersicht.get("zeilen") or [])
    # Grund fuer "kein Lebenszeichen" mitgeben. Bisher stand auf der

    # Karte nur, DASS ein Rechner schweigt; dass sein Token gesperrt ist und
    # er bei jedem Lauf 401 bekommt, stand nur im Journal des Rechners.
    for _z in (uebersicht.get("zeilen") or []):
        _e = gtokens.get(_z.get("asset")) or {}
        _z["token_gesperrt"] = bool(_e.get("gesperrt"))
        _z["token_versuch"] = str(_e.get("letzter_versuch") or "")
        # 0.11.328: Windows-Agenten vor 0.11.7 stoppen nach 3 Tagen Laufzeit.
        _v = str(_z.get("agent_version") or "").strip().lstrip("v")
        _os = str(_z.get("os") or "").lower()
        try:
            _teile = tuple(int(x) for x in _v.split(".")[:3] if x.isdigit())
            _zu_alt = bool(_os and "windows" in _os and _teile and _teile < (0, 11, 7))
        except Exception:
            _zu_alt = False
        _z["windows_alt"] = _zu_alt
        _z["start_befehl"] = 'schtasks /Run /TN "nghls Host Agent"'
    # Code UND Grund in einem Aufruf - vor dem Dict berechnet.

    _ec = (_einmal_code_fuer_einzeiler(request, mit_grund=True)
           if code == 1 else ("", ""))
    return templates.TemplateResponse("agent.html", {
        "request": request,
        "aufnahme": aufnahme,
        "hosts": status,
        "uebersicht": uebersicht,
        "agent_herz": herz["neueste"],
        "token": token_info(),
        "geraetetoken": gtokens,
        "rotiert": rotiert == 1,
        "test": test,
        "fehler": fehler,
        "auftrag": auftrag,
        "versionen": _versionen(uebersicht),
        "ingest_url": INGEST_URL,
        "oeffentlich": _oeffentlich(request),
        # der Einzeiler braucht einen Einmal-Code - ohne ihn

        # gibt der Download 401. Er wird aber nur auf Klick erzeugt
        # (?code=1): bei jedem Seitenaufruf einen neuen anzulegen fuellt
        # die Token-Ablage mit Leichen.
        "einmal_code": _ec[0],
        # warum kein Code kam - im Klartext, nicht als Schweigen.

        "einmal_code_grund": _ec[1],
        # der Reiter bleibt stehen. Ohne das springt die Seite nach

        # «Code erzeugen» zurueck auf Windows, und der Befehl ist weg.
        "system": (system or "").strip().lower(),
        # nur diese beiden halten die Schublade offen. Vorher tat es

        # auch `test`, und damit sprang sie beim Freigeben auf.
        "schublade": schublade == 1,
        "freigegeben": (freigegeben or "").strip(),
    })


def _einmal_code_fuer_einzeiler(request=None, mit_grund=False):
    """: Ein Einmal-Code fuer den Befehl auf der Seite.


    Leer, wenn die Aufnahme nicht antwortet - dann zeigt das Template den
    Platzhalter mit einem Satz, statt einen Befehl, der scheitert.

    : mit `mit_grund=True` kommt (code, grund) zurueck. Ein Knopf,

    der nichts tut, ist keine Antwort.
    """
    cookie = ""
    try:
        if request is not None:
            cookie = request.cookies.get("nghls_sitzung") or ""
    except Exception:
        cookie = ""
    try:
        r = requests.post(INGEST_URL + "/api/agenten/einmal-token",
                          headers=intern.kopf(),
                          json={"hostname": "install-einzeiler"},
                          timeout=TIMEOUT,
                          cookies={"nghls_sitzung": cookie} if cookie else None)
        if r.status_code == 200:
            tok = str((r.json() or {}).get("token") or "")
            return (tok, "") if mit_grund else tok
        # GEMESSEN - jede Antwort ausser 200 wurde verworfen und die

        # Seite sah danach aus wie vorher. Der Ingest sagt aber genau, was
        # fehlt: 503 "Server ohne Sitzungsgeheimnis - Einmal-Codes aus
        # Sperre." Jetzt kommt der Grund beim Aufrufer an.
        grund = ""
        try:
            grund = str((r.json() or {}).get("grund") or "")
        except Exception:
            grund = ""
        if not grund:
            grund = f"Aufnahme antwortet {r.status_code}"
        return ("", grund) if mit_grund else ""
    except requests.RequestException as e:
        grund = f"Aufnahme nicht erreichbar ({type(e).__name__})"
        return ("", grund) if mit_grund else ""
    return ("", "kein Code erhalten") if mit_grund else ""


def _lokal(alter_s):
    """Nur die Uhrzeit des letzten Ereignisses, in Anzeigezeitzone."""
    from datetime import datetime, timedelta, timezone
    dt = datetime.now(timezone.utc) - timedelta(seconds=alter_s)
    return dt.astimezone(TZ).strftime("%d.%m. %H:%M:%S")


@router.get("/agent/token")
def token_anzeigen():
    """Der Klartext-Token, erst auf Klick. Nicht im HTML der Seite."""
    t = token_info()
    if not t["verfuegbar"] or not t["token"]:
        return JSONResponse({"ok": False,
                             "grund": t.get("grund") or "Token nicht abrufbar"},
                            status_code=503)
    return JSONResponse({"ok": True, "token": t["token"]})


@router.post("/agent/token/neu")
def token_neu():
    ok, _, grund = _ingest("/api/agent/token/neu", "POST")
    if not ok:
        return RedirectResponse("/agent?fehler=" + quote(grund or "Fehler"),
                                status_code=303)
    return RedirectResponse("/agent?rotiert=1", status_code=303)


@router.post("/agent/einmalcode")
def einmalcode_neu(request: Request):
    """: Knopf "Neuen Einmal-Code" - stellt frisch aus, ohne Neuladen.


    Der Code gilt 15 Minuten und genau einmal; fuer jede weitere
    Installation braucht es einen neuen. Vorher entstand er nur beim
    Aufbau der Seite, also musste man die Seite neu laden.
    """
    # Die Aufnahme verlangt eine Sitzung; das Cookie des Aufrufers muss
    # mit, sonst antwortet sie mit 401 (gemessen).
    code, grund = _einmal_code_fuer_einzeiler(request, mit_grund=True)
    if not code:
        return JSONResponse({"ok": False,
                             "grund": grund or "Kein Code erhalten"},
                            status_code=503)
    return JSONResponse({"ok": True, "code": code})


@router.post("/agent/token/geraet", response_class=HTMLResponse)
async def token_geraet(request: Request):
    """ A: ein Token für genau dieses Gerät, einmal sichtbar."""

    form = await request.form()
    asset_id = str(form.get("asset_id") or "").strip()
    hostname = str(form.get("hostname") or "").strip()
    if not asset_id:
        return RedirectResponse("/agent?fehler=Kein+Asset+angegeben",
                                status_code=303)
    ok, data, grund = _ingest("/api/agenten/token", "POST",
                              json={"asset_id": asset_id, "hostname": hostname})
    if not ok or not (data or {}).get("token"):
        return RedirectResponse("/agent?fehler=" + quote(grund or "Kein Token erhalten"),
                                status_code=303)
    return templates.TemplateResponse("agent_token.html", {
        "request": request,
        "asset_id": asset_id,
        "hostname": hostname,
        "token": data["token"],
        "ingest_url": INGEST_URL,
        "oeffentlich": _oeffentlich(request),
    })


def _vor(sekunden):
    if sekunden is None:
        return "-"
    s = max(0, int(sekunden))
    if s < 90:
        return f"vor {s} s"
    if s < 5400:
        return f"vor {int(s // 60)} min"
    if s < 172800:
        return f"vor {s / 3600:.1f} h".replace(".", ",")
    return f"vor {int(s // 86400)} Tagen"


def _auftraege(zeilen):
    """: offene Inventar-Auftraege je Asset aus ndr-system."""

    ids = [f"auftrag-{z['asset']}" for z in zeilen if z.get("asset")]
    if not ids:
        return
    docs = {}
    try:
        antwort = client.mget(index="ndr-system", body={"ids": ids})
        for d in antwort.get("docs", []):
            if d.get("found"):
                docs[d.get("_id")] = d.get("_source") or {}
    except Exception:
        return
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc)

    def _zeit(dt):
        # fester Zeitpunkt statt einer Dauer, die weiter altert.

        return dt.astimezone(TZ).strftime("%d.%m. %H:%M")

    for z in zeilen:
        aid = z.get("asset")
        doc = docs.get(f"auftrag-{aid}") if aid else None
        if not doc:
            z["auftrag"] = {"offen": False, "gesperrt": False,
                            "text": "kein Auftrag"}
            continue
        try:
            g = datetime.fromisoformat(
                str(doc.get("gesetzt") or "").replace("Z", "+00:00"))
            f = datetime.fromisoformat(
                str(doc.get("faellig_bis") or "").replace("Z", "+00:00"))
        except Exception:
            z["auftrag"] = {"offen": False, "gesperrt": False,
                            "text": "Auftrag ohne Zeitangabe"}
            continue
        if g.tzinfo is None:
            g = g.replace(tzinfo=timezone.utc)
        if f.tzinfo is None:
            f = f.replace(tzinfo=timezone.utc)
        if f > jetzt:
            # „läuft, bis …" - der Ablauf steht im Text, nicht das

            # Alter des Auftrags.
            z["auftrag"] = {
                "offen": True, "gesperrt": True,
                "text": f"Auftrag läuft - bis {_zeit(f)}"}
        else:
            # Ein verfallener Auftrag ist kein offener. Der Agent

            # liefert ihn absichtlich nicht mehr aus.
            z["auftrag"] = {
                "offen": False, "gesperrt": False,
                "text": (f"Auftrag abgelaufen (gesetzt {_zeit(g)}, "
                         f"nicht ausgeführt)")}


def _versionen(uebersicht=None):
    """: Paket und Freigabe je Betriebssystem, nicht eine Linux-Zahl."""

    ok, daten, grund = _ingest("/api/agenten/paketversion")
    if not ok:
        return {"rows": [], "grund": grund, "linux_paket": None,
                "windows_paket": None}
    daten = daten or {}
    paket = dict(daten.get("paket_je_os") or {})
    frei = dict(daten.get("freigegeben_je_os") or {})
    # Ältere Aufnahme: nur die Linux-Felder.
    if not paket:
        paket = {"linux": daten.get("paket")}
    if not frei:
        frei = {"linux": daten.get("freigegeben")}
    if not frei.get("linux"):
        frei["linux"] = daten.get("freigegeben")

    zeilen = (uebersicht or {}).get("zeilen") or []
    rows = []
    for key, label in (("windows", "Windows"), ("linux", "Linux"),
                       ("macos", "macOS")):
        laufend = {}
        for z in zeilen:
            # Dieselbe Bedingung wie der Zaehler im Kopf der Seite.

            # "Rechner" heisst: hat Inventar geschickt. Eine Zeile, die nur
            # einen Herzschlag mit Versionsnummer geschickt hat, ist kein
            # Rechner - sonst sagt der Kopf 6 und der Text darunter 7.
            # veralteter Altbestand zaehlt nicht als Agent.

            if not z.get("hat_inventar") or z.get("veraltet"):
                continue
            os_wert = str(z.get("os") or "").strip().lower()
            if not (os_wert == key or key in os_wert):
                continue
            v = str(z.get("agent_version") or "").strip()
            if v and v != "-":
                laufend[v] = laufend.get(v, 0) + 1
        teile = []
        for v, n in sorted(laufend.items(), key=lambda kv: (-kv[1], kv[0])):
            teile.append(f"{n} Rechner melde{'n' if n != 1 else 't'} {v}")
        # GEMESSEN auf.117 - der Linux-Agent 0.9.12 meldet brav

        # seine Fassung, schickt aber kein Inventar und damit kein
        # Betriebssystem. Die Zeile "Linux" stand auf "Laufend: -",
        # obwohl ein Rechner lief. Ein Agent ohne Inventar zaehlt jetzt
        # dort, wo seine Fassung genau das Paket dieses Systems ist -
        # und wird als "ohne Inventar" benannt, nicht als Rechner.
        if not laufend:
            paketwert = str(paket.get(key) or "").strip()
            ohne = 0
            for z in zeilen:
                if z.get("hat_inventar") or z.get("veraltet"):
                    continue
                v = str(z.get("agent_version") or "").strip()
                if v and paketwert and v == paketwert:
                    ohne += 1
            if ohne:
                teile.append(f"{ohne} Rechner meldet {paketwert} (ohne Inventar)")
        rows.append({
            "key": key, "label": label,
            "paket": paket.get(key), "freigegeben": frei.get(key),
            # im Paket liegt eine andere Fassung als freigegeben -

            # das muss man sehen, ohne zwei Zellen zu vergleichen.
            "neu": bool(paket.get(key) and frei.get(key)
                        and str(paket.get(key)) != str(frei.get(key))),
            "gebaut": bool(paket.get(key)),
            "laufend": laufend, "laufend_text": ", ".join(teile),
        })
    return {"rows": rows, "grund": None,
            "linux_paket": paket.get("linux"),
            "windows_paket": paket.get("windows"),
            "macos_paket": paket.get("macos"),
            "freigegeben": {"linux": frei.get("linux"),
                            "windows": frei.get("windows"),
                            "macos": frei.get("macos")}}


@router.post("/agent/version")
def version_freigeben(version: str = Form(""), os_name: str = Form("", alias="os"),
                      windows: str = Form(""), macos: str = Form("")):
    """/: eine Fassung je Betriebssystem freigeben.


    Jede Zeile schickt ihren Wert und die beiden anderen als hidden -
    Linux als `version` (alte Form), Windows als `windows`, macOS als
    `macos`. Der Endpunkt prüft jeden Wert gegen das Paket.
    """
    if os_name.strip().lower() in ("linux", "windows", "macos"):
        # nur diese Zeile freigeben - die anderen bleiben, wie sie sind.

        ok, daten, grund = _ingest(
            "/api/agenten/version", "POST",
            json={"os": os_name.strip().lower(), "version": version.strip(),
                  "von": "ui"})
        if not ok:
            return RedirectResponse(
                "/agent?fehler=" + quote(grund or "nicht gesetzt"), 303)
        return RedirectResponse(
            "/agent?freigegeben=" + quote(f"{os_name.strip().lower()}:"
                                          f"{version.strip()}"), 303)
    nutzlast = {"version": version.strip(), "von": "ui"}
    if windows.strip():
        nutzlast["windows"] = windows.strip()
    if macos.strip():
        nutzlast["macos"] = macos.strip()
    ok, daten, grund = _ingest("/api/agenten/version", "POST",
                                json=nutzlast)
    if not ok:
        return RedirectResponse(
            "/agent?fehler=" + quote(grund or "nicht gesetzt"), 303)
    return RedirectResponse(
        "/agent?freigegeben=" + quote(f"linux:{version.strip()}"), 303)


@router.post("/agent/freigeben")
def token_freigeben(asset_id: str = Form("")):
    """: gesperrtes Geraetetoken wieder zulassen.


    Kein Zugriff auf den Rechner noetig - das Token liegt hier, nur das
    `gesperrt`-Flag steht falsch. Genau der Fall vom 13.12.
    """
    aid = asset_id.strip()
    if not aid:
        return RedirectResponse("/agent?fehler=kein+Asset+angegeben", 303)
    ok, daten, grund = _ingest(
        "/api/agenten/token/" + quote(aid, safe="") + "/freigeben", "POST")
    if not ok:
        return RedirectResponse(
            "/agent?fehler=" + quote(grund or "nicht freigegeben"), 303)
    n = int((daten or {}).get("freigegeben") or 0)
    return RedirectResponse(
        "/agent?freigegeben=" + quote(f"{aid}:{n}"), 303)


@router.post("/agent/auftrag")
def auftrag_anfordern(asset_id: str = Form("")):
    """: einen Rechner jetzt nach Inventar fragen."""

    aid = asset_id.strip()
    if not aid:
        return RedirectResponse("/agent?fehler=kein+Asset+angegeben", 303)
    ok, daten, grund = _ingest("/api/agenten/auftrag", "POST",
                                json={"asset_id": aid})
    if not ok:
        if grund and "noch nicht gebaut" in grund:
            grund = "Auftrags-Endpunkt fehlt"
        return RedirectResponse(
            "/agent?fehler=" + quote(grund or "Auftrag nicht angenommen"), 303)
    auftrag_id = str((daten or {}).get("auftrag_id") or "")
    return RedirectResponse(
        "/agent?auftrag=" + quote(auftrag_id or "gesetzt"), 303)


@router.post("/agent/test")
def testereignis():
    ok, data, grund = _ingest("/api/agent/test", "POST")
    if not ok:
        return RedirectResponse("/agent?fehler=" + quote(grund or "Fehler"),
                                status_code=303)
    angenommen = 1 if (data or {}).get("angenommen", True) else 0
    # die Schublade bleibt offen - der Test gehoert zu Schritt 3.

    return RedirectResponse(f"/agent?test={angenommen}&schublade=1",
                            status_code=303)


@router.get("/agent/download")
def download(request: Request, os: str = "", datei: str = ""):
    """Die Datei kommt von der Aufnahme - sie hat Endpunkt und Code.

    : Die Aufnahme verlangt seit eine Sitzung. Die UI hat sie

    (der Nutzer ist angemeldet) und reicht sie weiter - sonst bekommt der
    Nutzer ein 401 fuer etwas, das er gerade angeklickt hat.

    Die UI stellt den Einmal-Code selbst aus und gibt ihn mit. Damit liegt
    `nghls-einmalcode.txt` im Paket, und der Installer braucht keine
    Handarbeit.
    """
    os_name = (os or datei or "").lower()
    if os_name not in OS_WERTE:
        return _fehler("Unbekanntes Betriebssystem - erlaubt: windows, linux, "
                       "macos.", status=400)

    # Ist die Anmeldung aus, gibt es kein Cookie - dann darf der

    # Download keines verlangen (die Aufnahme entscheidet). Ist sie an,
    # wird die Sitzung hier geprueft, nicht per Umleitung: ein Download
    # springt nie auf eine Seite.
    import anmeldung as _anmeldung
    aus = (not _anmeldung.pflicht()) or bool(
        getattr(request.state, "anmeldung_aus", False))
    cookie = request.cookies.get("nghls_sitzung") or ""
    ck = {"nghls_sitzung": cookie} if cookie else {}
    if not aus and not _anmeldung.benutzer_aus_cookie(request):
        return _fehler(i18n.t("agent.session_expired"), status=401,
                       knopf=(i18n.t("agent.login_again"), "/login"))

    # Einmal-Code ausstellen (gleiche Sitzung, gleicher Weg).

    einmal = ""
    try:
        ac = requests.post(INGEST_URL + "/api/agenten/einmal-token",
                          headers=intern.kopf(),
                           json={}, timeout=TIMEOUT,
                           cookies=ck)
        if ac.status_code == 200:
            einmal = str((ac.json() or {}).get("token") or "")
    except requests.RequestException:
        # Ohne Code geht es weiter - das Paket ist dann ohne Geheimnis.
        einmal = ""

    params = {"os": os_name}
    if einmal:
        params["einmal"] = einmal
    try:
        # Die Aufnahme sieht sonst nur "ndr-ingest:8090" und kann

        # die Paketadresse nicht bestimmen. Der Name des Browsers muss
        # mit - sonst antwortet sie mit 503.
        kopf = {"X-Forwarded-Host": request.headers.get("host", ""),
                "X-Forwarded-Proto": request.url.scheme}
        # Der Download ist ein interner Aufruf - ohne diesen Kopf

        # antwortet die Aufnahme 401 ("nicht berechtigt"), auch mit Sitzung.
        kopf.update(intern.kopf())
        r = requests.get(INGEST_URL + "/agent/download", params=params,
                         timeout=DOWNLOAD_TIMEOUT, stream=True,
                         headers=kopf,
                         cookies=ck)
    except requests.RequestException as e:
        return _fehler("Aufnahme nicht erreichbar - der Dienst antwortet nicht.")
    if r.status_code == 401:
        # Sitzung zwischen UI und Aufnahme abgelaufen - Meldung

        # hier, kein Sprung auf / oder /login.
        return _fehler(i18n.t("agent.session_expired"), status=401,
                       knopf=(i18n.t("agent.login_again"), "/login"))
    if r.status_code == 404:
        return _fehler("Der Download ist für dieses System noch nicht gebaut "
                       ".")
    if r.status_code >= 400:
        return _fehler(f"Die Aufnahme antwortet {r.status_code}.")
    kopf = {"Content-Disposition":
            r.headers.get("Content-Disposition",
                          f'attachment; filename="ndr-agent-{os_name}.zip"')}
    return Response(content=r.content,
                    media_type=r.headers.get("Content-Type",
                                             "application/octet-stream"),
                    headers=kopf)
