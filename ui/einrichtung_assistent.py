# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Assistent führt durch die Einrichtung.


Zweite Betriebsart von `/einrichtung`: ein Faden mit fünf Stationen, eine
Frage pro Nachricht, Werkzeuge zum Prüfen. Das Modell sieht **keine**
Zugangsdaten - nur `fehlt`/`gesetzt`/`ok`/`abgelehnt`. Gespeichert wird erst
beim Klick auf „Übernehmen", über die Endpunkte aus.


Ohne nutzbares Modell bleibt das Formular (Rückfall).

"""
import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import requests
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import assistant
import einrichtung

router = APIRouter()

PROMPT = os.path.join(os.path.dirname(__file__), "prompts", "einrichtung.md")
MAX_AUFRUFE = 2
ZEITLIMIT_S = 30
# Der Request-Worker soll nicht eine Minute lang blockieren.

AGENT_WARTEN_S = 10
DISCOVERY_WARTEN_S = 5

QUELLEN = ("adguard", "pihole", "proxmox", "ha", "fritzbox")
SCHLUESSEL = {
    "otx": ("OTX_API_KEY", "AlienVault OTX"),
    "vt": ("VT_API_KEY", "VirusTotal"),
    "nvd": ("NVD_API_KEY", "NVD"),
}
WORTE = {
    "adguard": ("adguard",),
    "pihole": ("pihole", "pi-hole", "pi hole", "pihole v6"),
    "proxmox": ("proxmox", "pve"),
    "ha": ("home assistant", "home-assistant", "hass"),
    # FRITZ!Box ist eine unterstuetzte Quelle - ohne diesen Eintrag

    # konnte der Assistent sie nicht auswaehlen, obwohl die Frage sie
    # anbietet.
    "fritzbox": ("fritzbox", "fritz!box", "fritz box", "avm"),
}
DEFAULT_FRAGEN = {
    1: "Fangen wir bei den Quellen an. Welche Quellen hast du - UniFi, "
       "AdGuard, Pi-hole, FRITZ!Box, Proxmox, Home Assistant, oder erst "
       "mal nur Syslog? Wenige reichen: auch eine FRITZ!Box mit einem "
       "Resolver trägt.",
    2: "Sollen die Treffer angereichert werden? AlienVault OTX, VirusTotal "
       "und NVD sind optional - du kannst sie eintragen oder überspringen.",
    3: "Welche Netze hat dein Haus? Ich schlage dir die Netze vor, die ich in "
       "den bisherigen Daten sehe.",
    4: "Welches dieser Netze ist dein IoT-Netz - Kameras, Drucker, "
       "Steuerungen?",
    5: "Sollen wir ein erstes Gerät anbinden? Der Befehl steht darunter. "
       "Danach starte ich auf Wunsch die Discovery.",
}
ERLAUBTE_SCHLUESSEL = {"station", "fertig", "quellen", "netze", "iot", "agent",
                       "assets", "geraete", "status", "anzahl", "name",
                       "netz", "ok"}


# ---------------------------------------------------------------- Modell
def prompt_lesen():
    try:
        with open(PROMPT, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def modell_nutzbar():
    st = assistant.modell_status()
    prompt = prompt_lesen()
    nutzbar = bool(st.get("nutzbar")) and bool(prompt)
    grund = st.get("grund")
    if not prompt:
        grund = "Prompt für die Führung fehlt (ui/prompts/einrichtung.md)"
    return dict(st, nutzbar=nutzbar, grund=grund)


def aktiv():
    """Assistent, wenn ein Modell da ist ODER eine Führung offen stehen bleibt.

    Fällt das Modell mitten in der Führung aus, bleibt die Station stehen und
    die letzte Karte wird weiter gezeigt - statt auf das Formular zu springen.
    Nach „Fertig" öffnet `?erneut=1` ohne Modell wieder das Formular.
    """
    if modell_nutzbar().get("nutzbar"):
        return True
    z = einrichtung.laden()
    if z.get("fertig"):
        return False
    return bool(z.get("station") and int(z.get("station") or 1) > 1
                or z.get("modell_fehler") or z.get("frage")
                or z.get("vorschlag") or z.get("auswahl") or z.get("antwort"))


def _rufe(st, system, frage):
    if not st.get("nutzbar"):
        raise RuntimeError(st.get("grund") or "Modell nicht nutzbar")
    r = requests.post(st["base"].rstrip("/") + "/chat/completions",
                      headers=assistant.kopf(), json={
        "model": st["modell"],
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": frage}],
        "temperature": 0,
    }, timeout=ZEITLIMIT_S)
    r.raise_for_status()
    text = r.json()["choices"][0]["message"]["content"]
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else {}


# ---------------------------------------------------------------- Werkzeuge
def schluessel_pruefen(name, wert):
    """Prüft einen Schlüssel bei der jeweiligen Quelle. Keine Werte in Meldungen."""
    name = str(name or "")
    if name not in SCHLUESSEL:
        return False, "unbekannt"
    try:
        if name == "otx":
            r = requests.get("https://otx.alienvault.com/api/v1/user/me",
                             headers={"X-OTX-API-KEY": wert}, timeout=12)
            if r.status_code == 200:
                return True, "gültig"
            return False, str(r.status_code)
        if name == "vt":
            r = requests.get("https://www.virustotal.com/api/v3/users/current",
                             headers={"x-apikey": wert}, timeout=12)
            if r.status_code == 200:
                return True, "gültig"
            return False, str(r.status_code)
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0"
            "?cveId=CVE-2024-0001",
            headers={"apiKey": wert}, timeout=15)
        if r.status_code == 200:
            return True, "gültig"
        return False, str(r.status_code)
    except Exception as e:
        return False, f"nicht erreichbar ({type(e).__name__})"


def _wert_hash(wert):
    return hashlib.sha256(str(wert).encode("utf-8")).hexdigest()[:16]


def schluessel_status(name):
    env, _titel = SCHLUESSEL[name]
    wert = einrichtung.quellen_lesen().get(env, "")
    z = (einrichtung.laden().get("schluessel") or {}).get(name) or {}
    # Die Gueltigkeit gilt nur fuer den GEPRUEFTEN Wert.

    if wert and z.get("wert_hash") and z["wert_hash"] != _wert_hash(wert):
        return {"gesetzt": True, "gueltig": False,
                "grund": "Schlüssel geändert, noch nicht geprüft"}
    return {"gesetzt": bool(wert), "gueltig": bool(z.get("gueltig")),
            "grund": z.get("grund") or
                     ("gesetzt, noch nicht geprüft" if wert else "fehlt")}


def schluessel_merken(name, ok, grund, wert=None):
    z = dict(einrichtung.laden().get("schluessel") or {})
    eintrag = {"gueltig": bool(ok), "grund": str(grund or "")[:120]}
    if wert is not None:
        eintrag["wert_hash"] = _wert_hash(wert)
        eintrag["geprueft_am"] = datetime.now(timezone.utc).isoformat()
    else:
        alt = z.get(name) or {}
        if alt.get("wert_hash"):
            eintrag["wert_hash"] = alt["wert_hash"]
    z[name] = eintrag
    einrichtung.speichern({"schluessel": z})


def schluessel_check(name):
    """Werkzeug: prüft den gespeicherten Schlüssel, gibt nie den Wert zurück."""
    name = str(name or "")
    if name not in SCHLUESSEL:
        return {"gesetzt": False, "gueltig": False, "grund": "unbekannt"}
    z = schluessel_status(name)
    if not z["gesetzt"]:
        return {"gesetzt": False, "gueltig": False, "grund": "fehlt"}
    env, _titel = SCHLUESSEL[name]
    wert = einrichtung.quellen_lesen().get(env, "")
    ok, grund = schluessel_pruefen(name, wert)
    schluessel_merken(name, ok, grund, wert=wert)
    return {"gesetzt": True, "gueltig": ok, "grund": grund}


def setup_status():
    z = einrichtung.laden()
    quellen = {}
    for name in QUELLEN:
        p = (z.get("pruefungen") or {}).get(name) or {}
        if p.get("zustand") == "keine_daten":
            quellen[name] = "keine_daten"
        elif p.get("ok"):
            quellen[name] = "ok"
        elif p.get("satz"):
            quellen[name] = "abgelehnt"
        elif einrichtung.quelle_zustand(name).get("gesetzt"):
            quellen[name] = "gesetzt"
        else:
            quellen[name] = "fehlt"
    try:
        agent = einrichtung.agent_status()["anzahl"]
    except Exception:
        agent = 0
    schluessel = {}
    for name in SCHLUESSEL:
        sz = schluessel_status(name)
        schluessel[name] = ("gueltig" if sz["gesetzt"] and sz["gueltig"]
                            else "gesetzt" if sz["gesetzt"] else "fehlt")
    return {"station": einrichtung.station(), "fertig": einrichtung.fertig(),
            "quellen": quellen, "schluessel": schluessel,
            "netze": z.get("netze") or [],
            "iot": z.get("iot") or "", "agent": agent}


def source_check(name):
    """Verbindung UND Daten - dieselbe Messung wie die Quellenleiste.

    : Der Verbindungstest allein sagte "ok", waehrend die Quellenleiste

    "down" zeigte. Jetzt gilt nur beides: erreichbar und Dokumente in den
    letzten 10 Minuten. Sonst steht der naechste Schritt im Satz.
    """
    name = str(name or "")
    if name not in einrichtung.QUELLEN_KEYS:
        return {"name": name, "status": "unbekannt"}
    werte = einrichtung.quellen_lesen()
    keys = einrichtung.QUELLEN_KEYS[name]
    w = {feld: werte.get(key, "") for feld, key in keys.items()}
    geheim = keys.get("pass") or keys.get("token")
    if not w.get("url") or not werte.get(geheim):
        # Ein gescheiterter Test im Formular hat bereits „abgelehnt" gemerkt;
        # das nicht mit „fehlt" überschreiben.
        p = (einrichtung.laden().get("pruefungen") or {}).get(name) or {}
        if p.get("satz") and not p.get("ok"):
            return {"name": name, "status": "abgelehnt"}
        einrichtung.pruefung_merken(name, False, "nicht eingerichtet",
                                    zustand="fehlt")
        return {"name": name, "status": "fehlt"}
    try:
        ok, satz = einrichtung.PRUEFUNGEN[name](w)
    except Exception:
        ok, satz = False, "nicht erreichbar"
    if not ok:
        einrichtung.pruefung_merken(name, False, satz, zustand="abgelehnt")
        return {"name": name, "status": "abgelehnt", "anzahl": None}

    stand = einrichtung.datenstand(name)
    if stand.get("messbar") and not stand.get("fehlt") \
            and stand.get("frisch"):
        # Dieselbe Zahl wie die Quellenleiste: Dokumente dieser Stunde.
        zahl = stand.get("count")
        satz = (f"{satz} - {stand.get('count_display')} Zeilen in dieser "
                f"Stunde, letzte vor {int(stand.get('last_seen_s') or 0)} s")
        einrichtung.pruefung_merken(name, True, satz, zustand="ok")
        return {"name": name, "status": "ok", "anzahl": zahl}
    if stand.get("messbar") and not stand.get("fehlt"):
        satz = (f"verbunden, aber keine Daten in den letzten 10 Minuten. "
                f"Nächster Schritt: Port und "
                f"Firewall prüfen, Abfrageintervall der Quelle kontrollieren "
                f"- oder der Dienst antwortet, liefert aber keine Abfragen.")
        einrichtung.pruefung_merken(name, False, satz, zustand="keine_daten")
        return {"name": name, "status": "keine_daten", "anzahl": None}
    # Ohne Messzeile (z. B. Poller-Quelle): ehrlich sagen, was fehlt.
    satz = f"{satz} - Datenmessung für diese Quelle nicht verfügbar"
    einrichtung.pruefung_merken(name, True, satz, zustand="ok")
    zahl = None
    m = re.search(r"\d+", satz or "")
    if m:
        zahl = int(m.group(0))
    return {"name": name, "status": "ok", "anzahl": zahl}


def discovery_preview():
    anzahl, geraete = 0, []
    try:
        r = einrichtung.client.search(index=einrichtung.ASSETS, body={
            "size": 10, "track_total_hits": True,
            "_source": ["ip", "hostname", "hostname_override"],
            "sort": [{"updated_at": {"order": "desc",
                                     "unmapped_type": "date"}}]})
        anzahl = int((r.get("hits") or {}).get("total", {}).get("value", 0))
        for h in r["hits"]["hits"]:
            s = h.get("_source") or {}
            geraete.append(s.get("hostname_override") or s.get("hostname")
                           or s.get("ip") or "?")
    except Exception:
        pass
    try:
        agent = einrichtung.agent_status()["anzahl"]
    except Exception:
        agent = 0
    return {"assets": anzahl, "agent": agent, "geraete": geraete[:5]}


def netz_vorschlag():
    return einrichtung.netz_vorschlag()


WERKZEUGE = {
    "setup_status": setup_status,
    "source_check": source_check,
    "schluessel_check": schluessel_check,
    "discovery_preview": discovery_preview,
    "netz_vorschlag": netz_vorschlag,
}
# Werkzeugparameter aus dem Modell werden auf diese Schluessel

# reduziert - nichts anderes erreicht die Funktion.
PARAMETER = {
    "setup_status": set(),
    "source_check": {"name"},
    "schluessel_check": {"name"},
    "discovery_preview": set(),
    "netz_vorschlag": set(),
}
ERLAUBT = {
    1: {"setup_status", "source_check"},
    2: {"setup_status", "schluessel_check"},
    3: {"netz_vorschlag", "setup_status"},
    4: {"setup_status"},
    5: {"setup_status", "discovery_preview"},
}


# ---------------------------------------------------------------- Faden
def quellen_aus_text(text):
    low = str(text or "").lower()
    return [name for name, worte in WORTE.items()
            if any(w in low for w in worte)]


def _sauber(wert):
    if isinstance(wert, dict):
        return {k: _sauber(v) for k, v in wert.items()
                if k in ERLAUBTE_SCHLUESSEL}
    if isinstance(wert, list):
        return [_sauber(v) for v in wert]
    return wert


def _vorschlag(st, roh, ergebnisse, text=""):
    if st == 3:
        # Vorschlag erst, wenn Daten da sind - oder der Nutzer selbst

        # Netze genannt hat. Sonst wäre es geraten.
        aus_text = [m for m in re.findall(
            r"[0-9]{1,3}(?:[.][0-9]{1,3}){3}/[0-9]{1,2}", str(text or ""))
            if einrichtung._netz(m)]
        if not (ergebnisse.get("netz_vorschlag") or aus_text):
            return None
        werte = roh.get("wert") if isinstance(roh, dict) else None
        netze = []
        if isinstance(werte, list):
            for w in werte:
                n = einrichtung._netz(w)
                if n:
                    netze.append(str(n))
        if not netze:
            netze = [v["netz"] for v in (ergebnisse.get("netz_vorschlag") or [])
                     if isinstance(v, dict) and v.get("netz")]
        if not netze:
            netze = aus_text
        if not netze:
            return None
        return {"feld": "netze", "wert": netze,
                "begruendung": str((roh or {}).get("begruendung")
                                   or "Aus den bisherigen Daten.")[:300],
                "sicher": bool((roh or {}).get("sicher", False))}
    if st == 5:
        wert = str((roh or {}).get("wert") or "").strip() \
            if isinstance(roh, dict) else ""
        if not wert:
            g = (ergebnisse.get("discovery_preview") or {}).get("geraete") or []
            if g:
                wert = g[0]
        if not wert:
            return None
        return {"feld": "geraet", "wert": wert,
                "begruendung": str((roh or {}).get("begruendung")
                                   or "Aus den zuletzt gesehenen Geräten.")[:300],
                "sicher": False}
    return None


def verarbeiten(text):
    """Ein Zug der Führung: planen, prüfen, fragen. Nichts wird gespeichert."""
    text = str(text or "").strip()[:600]
    st = einrichtung.station()
    status = setup_status()
    system = prompt_lesen()
    try:
        plan = _rufe(
            modell_nutzbar(), system,
            f"Station {st} von 5.\nZustand: "
            f"{json.dumps(status, ensure_ascii=False)}\n"
            f"Antwort des Nutzers: {text}\n"
            "Antworte NUR mit JSON: {\"calls\":[{\"tool\":\"...\","
            "\"parameter\":{...}}]} - höchstens zwei Aufrufe, nur wenn nötig.")
    except Exception:
        einrichtung.speichern({"modell_fehler":
            "Das Modell antwortet nicht. Du kannst hier weitermachen oder ins "
            "Formular wechseln."})
        return False

    ergebnisse = {}
    calls = [c for c in (plan.get("calls") or []) if isinstance(c, dict)]
    for c in calls[:MAX_AUFRUFE]:
        name = str(c.get("tool") or "")
        roh = c.get("parameter") if isinstance(c.get("parameter"), dict) else {}
        if name not in ERLAUBT[st] or name not in WERKZEUGE:
            continue
        erlaubt = PARAMETER.get(name, set())
        parameter = {k: v for k, v in roh.items() if k in erlaubt}
        if "name" in erlaubt:
            parameter["name"] = str(parameter.get("name") or "")[:80]
        try:
            ergebnisse[name] = WERKZEUGE[name](**parameter)
        except TypeError:
            ergebnisse[name] = {"fehler": "Parameter"}
        except Exception:
            ergebnisse[name] = {"fehler": "Ausführung"}

    # Die Station prüft selbst - unabhängig davon, was das Modell gewählt hat.
    if st == 1:
        for name in quellen_aus_text(text):
            ergebnisse["source_check:" + name] = source_check(name)
        ergebnisse.setdefault("setup_status", status)
    elif st == 2:
        ergebnisse.setdefault("setup_status", status)
    elif st == 3:
        ergebnisse.setdefault("netz_vorschlag", netz_vorschlag())
    elif st == 4:
        ergebnisse.setdefault("setup_status", status)
    else:
        ergebnisse.setdefault("setup_status", status)
        ergebnisse.setdefault("discovery_preview", discovery_preview())

    schlank = _sauber(ergebnisse)
    try:
        final = _rufe(
            modell_nutzbar(), system,
            f"Station {st}.\nErgebnisse: "
            f"{json.dumps(schlank, ensure_ascii=False)}\n"
            f"Antwort des Nutzers: {text}\n"
            "Formuliere GENAU EINE Frage und mache einen Vorschlag. "
            "Antworte NUR mit JSON: {\"frage\":\"...\",\"vorschlag\":null oder "
            "{\"feld\":\"netze|geraet\",\"wert\":...,\"begruendung\":\"...\","
            "\"sicher\":false},\"auswahl\":[\"unifi\"]}. Keine Zugangsdaten.")
    except Exception:
        einrichtung.speichern({"modell_fehler":
            "Das Modell antwortet nicht. Du kannst hier weitermachen oder ins "
            "Formular wechseln."})
        return False

    frage = str(final.get("frage") or DEFAULT_FRAGEN[st])[:600]
    auswahl = []
    if st == 1:
        roh = final.get("auswahl")
        if isinstance(roh, list):
            auswahl = [n for n in roh if n in QUELLEN]
        if not auswahl:
            auswahl = quellen_aus_text(text)
    einrichtung.speichern({
        "station": st, "frage": frage, "antwort": text,
        "vorschlag": _vorschlag(st, final.get("vorschlag"), ergebnisse,
                                   text),
        "auswahl": auswahl, "modell_fehler": "",
    })
    return True


# ---------------------------------------------------------------- Seite
def _seite_daten(request):
    z = einrichtung.laden()
    st = einrichtung.station()
    auswahl = [n for n in (z.get("auswahl") or []) if n in QUELLEN]
    vorschlag = z.get("vorschlag") if isinstance(z.get("vorschlag"), dict) else None
    netze_vorschlag = []
    if st == 3:
        if vorschlag and vorschlag.get("feld") == "netze":
            netze_vorschlag = vorschlag.get("wert") or []
        if not netze_vorschlag:
            netze_vorschlag = [v["netz"] for v in einrichtung.netz_vorschlag()]
    netze_bestand = chr(10).join(z.get("netze") or [])
    daten = {
        "request": request,
        "st": st,
        "frage": z.get("frage") or DEFAULT_FRAGEN[st],
        "antwort": z.get("antwort") or "",
        "auswahl": auswahl,
        "vorschlag": vorschlag,
        "netze_text": "\n".join(netze_vorschlag),
        "iot_auswahl": sorted(set(netze_vorschlag)
                              | set((z.get("netze") or []))),
        "iot": z.get("iot") or "",
        "netze_bestand": netze_bestand,
        "schluessel": {n: schluessel_status(n) for n in SCHLUESSEL},
        "schluessel_titel": {n: t for n, (_e, t) in SCHLUESSEL.items()},
        "pruefungen": z.get("pruefungen") or {},
        "modell_fehler": z.get("modell_fehler") or "",
        "q": {n: einrichtung.quelle_zustand(n) for n in auswahl},
        "status": einrichtung.status(),
        "agent": einrichtung.agent_status(),
        "befehl": einrichtung.agent_befehl(request),
        "erlaubnis": einrichtung.erlaubnis_lesen(),
        "zusammenfassung": einrichtung.zusammenfassung(),
        "vorschau": discovery_preview(),
        "assistent": modell_nutzbar(),
        "msg_ok": request.query_params.get("ok", ""),
        "msg_fehler": request.query_params.get("fehler", ""),
    }
    return daten


def seite(request):
    return einrichtung.templates.TemplateResponse(
        "einrichtung_assistent.html", _seite_daten(request))


@router.get("/einrichtung/assistent", response_class=HTMLResponse)
def seite(request: Request):
    """: Assistent stillgelegt - Einstieg sind die Quellen.


    Die Datei bleibt liegen: der Assistent wird spaeter fuer andere
    Aufgaben gebraucht, aber nicht fuer die Ersteinrichtung.
    """
    return RedirectResponse("/sources", status_code=303)


# ---------------------------------------------------------------- Routen
def _zurueck(satz, fehler=False, anker=""):
    key = "fehler" if fehler else "ok"
    ziel = "/einrichtung/assistent?" + key + "=" + urllib.parse.quote(satz[:240])
    if anker:
        ziel += "#" + anker
    return RedirectResponse(ziel, status_code=303)


@router.post("/einrichtung/assistent")
def antwort(text: str = Form("")):
    verarbeiten(text)
    return RedirectResponse("/einrichtung/assistent", status_code=303)


@router.post("/einrichtung/assistent/schluessel")
async def schluessel_speichern(request: Request):
    form = await request.form()
    name = str(form.get("name") or "").strip()
    if name not in SCHLUESSEL:
        return _zurueck("Unbekannter Schlüssel.", fehler=True, anker="schluessel")
    env, titel = SCHLUESSEL[name]
    wert = str(form.get("wert") or "").strip()         or einrichtung.quellen_lesen().get(env, "")
    if not wert:
        return _zurueck(f"{titel}: kein Schlüssel angegeben.", fehler=True,
                        anker="schluessel")
    ok, grund = schluessel_pruefen(name, wert)
    if ok:
        einrichtung.quellen_schreiben({env: wert})
        schluessel_merken(name, True, "gültig")
        return _zurueck(f"{titel}: gültig - gespeichert.", anker="schluessel")
    schluessel_merken(name, False, grund)
    return _zurueck(f"{titel}: {grund} - nichts gespeichert.", fehler=True,
                    anker="schluessel")


@router.post("/einrichtung/assistent/weiter")
def weiter():
    if einrichtung.station() >= 5:
        return RedirectResponse("/", status_code=303)
    einrichtung.naechste_station()
    return RedirectResponse("/einrichtung/assistent", status_code=303)


@router.post("/einrichtung/assistent/agent")
def agent_warten():
    vorher = einrichtung.agent_status()["anzahl"]
    if vorher:
        satz = f"{vorher} Geräte melden sich mit Agent."
        return RedirectResponse("/einrichtung/assistent?ok="
                                + urllib.parse.quote(satz), status_code=303)
    ende = time.time() + AGENT_WARTEN_S
    while time.time() < ende:
        if einrichtung.agent_status()["anzahl"] > vorher:
            break
        time.sleep(5)
    st = einrichtung.agent_status()
    if st["anzahl"]:
        satz = f"{st['anzahl']} Geräte melden sich mit Agent."
        return RedirectResponse("/einrichtung/assistent?ok="
                                + urllib.parse.quote(satz), status_code=303)
    return RedirectResponse("/einrichtung/assistent?fehler=" + urllib.parse.quote(
        f"In {AGENT_WARTEN_S} Sekunden hat sich kein neues Gerät gemeldet."),
        status_code=303)


@router.post("/einrichtung/assistent/discovery")
def discovery_starten():
    vorher = discovery_preview()["assets"]
    if not einrichtung.discovery_anfordern():
        return RedirectResponse("/einrichtung/assistent?fehler=" + urllib.parse.quote(
            "Discovery-Start war nicht möglich."), status_code=303)
    ende = time.time() + DISCOVERY_WARTEN_S
    nachher = vorher
    while time.time() < ende:
        nachher = discovery_preview()["assets"]
        if nachher != vorher:
            break
        time.sleep(4)
    satz = (f"Discovery gestartet - {nachher} Geräte erkannt."
            if nachher else "Discovery gestartet - noch keine Geräte.")
    return RedirectResponse("/einrichtung/assistent?ok="
                            + urllib.parse.quote(satz), status_code=303)
