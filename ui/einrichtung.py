# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Einrichtungsassistent.


Fünf Schritte auf einer Seite, jeder überspringbar. Zustand in
`data/einrichtung.json` (0600). Zugangsdaten der Quellen landen in
`config/quellen.env` (0640, Eigentümer 10001) - dieselbe Datei, die die
Connector lesen. Die Oberfläche zeigt davon nur „gesetzt"; Prüfungen laufen
serverseitig, Meldungen enthalten nie einen Wert.

Kein neues Paket: `requests` ist bereits Laufzeitabhängigkeit.

"""
import ipaddress
import json
import os
import re
import secrets
import time
import urllib.parse
from datetime import date

import requests
import urllib3
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

urllib3.disable_warnings()

import assistant
import i18n
import settings

router = APIRouter()
client = None
templates = None

DATA_DIR = os.getenv("NGHLS_DATA_DIR", "data")
DATEI = os.path.join(DATA_DIR, "einrichtung.json")
QUELLEN = os.getenv("QUELLEN_ENV", "/app/config/quellen.env")
TARGETS = os.getenv("SCAN_TARGETS", "/app/scan_targets.yaml")
EIGENTUEMER = int(os.getenv("QUELLEN_UID", "10001"))
ASSETS = "ndr-assets"

QUELLEN_KEYS = {
    "adguard": {"url": "ADGUARD_URL", "user": "ADGUARD_USER",
                "pass": "ADGUARD_PASS"},
    "proxmox": {"url": "PROXMOX_URL", "token": "PROXMOX_TOKEN"},
    "ha": {"url": "HA_URL", "token": "HA_TOKEN"},
    "pihole": {"url": "PIHOLE_URL", "pass": "PIHOLE_PASS"},
    # die Prüfung gab es, der Eintrag fehlte - die Route antwortete

    # „Unbekannte Quelle".
    "fritzbox": {"url": "FRITZBOX_URL", "user": "FRITZBOX_USER",
                 "pass": "FRITZBOX_PASS"},
    # UniFi als eigene Quelle. Die API liefert Namen, Flow und

    # Syslog kommen weiter aus den vorhandenen Wegen - ein Geraet, drei
    # Transporte.
    "unifi": {"url": "UNIFI_URL", "user": "UNIFI_USER",
              "pass": "UNIFI_PASS", "site": "UNIFI_SITE"},
    # Proxmox Backup Server. Token-ID und Secret getrennt, weil der

    # Nutzer sie in der UI einzeln sieht.
    # -Nachtrag: ein Token in quellen.env (`PBS_TOKEN`), beim Lesen

    # zerlegt. Die alten Einzelfelder gelten als Rueckfall.
    "pbs": {"url": "PBS_URL", "token": "PBS_TOKEN",
            "ausnahmen": "PBS_AUSGENOMMEN"},
    # Cloudflare und Vault hatten eine Anleitung, aber kein Formular.

    "cloudflare": {"token": "CLOUDFLARE_TOKEN",
                   "account": "CLOUDFLARE_ACCOUNT",
                   "zone": "CLOUDFLARE_ZONE"},
    "otx": {"key": "OTX_API_KEY"},
    # Synology DSM. Eigenes Konto mit Leserechten, keine 2FA -

    # die DSM-API kann keinen zweiten Faktor.
    "synology": {"url": "SYNOLOGY_URL", "user": "SYNOLOGY_USER",
                 "pass": "SYNOLOGY_PASS"},
    # SSH-Zugang gehoert an den Scan (je Ziel), nicht an eine

    # globale Einstellungskarte. Eintrag entfernt.
}

# Quellen mit mehreren Instanzen - Vertrag aus. Instanz 1

# schreibt die alten Schluessel, jede weitere `PREFIX_N_FELD`.
INSTANZEN = ("adguard", "pihole", "proxmox")
INSTANZEN_MAX = 9
GEHEIM_FELDER = ("pass", "token", "key")
# SSH-Kennwort und Schluessel-Datei werden nie im Klartext gezeigt.

# Der Schluessel ist ein Pfad - der Pfad darf sichtbar sein, der Inhalt nicht.
SSH_GEHEIM_PATHE = ("SSH_KEY_DATEI", "SSH_PASS")


def init(app_client, app_templates):
    global client, templates
    client, templates = app_client, app_templates


# ---------------------------------------------------------------- Zustand
def laden():
    try:
        with open(DATEI, encoding="utf-8") as f:
            daten = json.load(f)
        return daten if isinstance(daten, dict) else {}
    except Exception:
        return {}


def speichern(neu):
    """Mischen und atomar schreiben, Rechte 0600."""
    daten = laden()
    daten.update(neu)
    daten["updated"] = date.today().isoformat()
    os.makedirs(DATA_DIR, exist_ok=True)
    temp = DATEI + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        json.dump(daten, f, ensure_ascii=False, indent=2)
    os.chmod(temp, 0o600)
    os.replace(temp, DATEI)
    return daten


def fertig():
    """Ist die Einrichtung durch?

    Nicht nur der Zustand in `data/einrichtung.json` zaehlt: die Datei kann
    bei einem neuen Volume oder einem Abbruch verschwinden, waehrend die
    Installation laengst laeuft. Wer schon Bestand hat, ist keine
    Neuinstallation und darf nach der Anmeldung nicht wieder im Assistenten
    landen.
    """
    daten = laden()
    if daten.get("fertig"):
        return True
    if daten.get("erneut"):
        # bewusst zurueckgesetzt (Knopf im Assistenten) - Bestand zaehlt nicht
        return False
    try:
        if client is not None and client.count(index=ASSETS)["count"] > 0:
            return True
    except Exception:
        pass
    return False


def station():
    try:
        return max(1, min(5, int(laden().get("station") or 1)))
    except (TypeError, ValueError):
        return 1


def naechste_station():
    """: eine Station weiter, Antwortkarte leeren. Bei 5 bleibt es."""

    neu = min(5, station() + 1)
    speichern({"station": neu, "frage": "", "vorschlag": None, "antwort": ""})
    return neu


def pruefung_merken(name, ok, satz, zustand=None):
    pruefungen = dict(laden().get("pruefungen") or {})
    eintrag = {"ok": bool(ok), "satz": str(satz or "")[:200]}
    # "verbunden, aber keine Daten" ist weder "ok" noch "abgelehnt".

    if zustand:
        eintrag["zustand"] = str(zustand)[:20]
    pruefungen[name] = eintrag
    speichern({"pruefungen": pruefungen})


def pruefung_vergessen(name):
    """: Pruefzustand einer entfernten Quelle loeschen."""

    pruefungen = dict(laden().get("pruefungen") or {})
    if name in pruefungen:
        pruefungen.pop(name, None)
        speichern({"pruefungen": pruefungen})
        return True
    return False


# EINE Messung fuer Assistent und Quellenleiste. Die Leiste zaehlt

# ueber `system.build_sources()`; der Assistent fragt dieselbe Funktion,
# statt eine API-Antwort als "Daten kommen an" zu verkaufen.
MESSQUELLE = {
    "adguard": "dns:adguard",
    "pihole": "dns:pihole",
    "ha": "syslog:homeassistant",
    "fritzbox": "syslog:fritzbox",
    "proxmox": "syslog:proxmox",
    # der DSM-Sammler setzt je Lauf eine Zeile ins Syslog.

    "synology-dsm": "syslog:synology",
}
FRISCH_S = 600          # 10 Minuten


def datenstand(name):
    """Dokumente der Quelle im Index - {messbar, frisch, count, ...}."""
    key = MESSQUELLE.get(str(name or ""))
    if not key:
        return {"messbar": False, "key": None}
    try:
        import system
        quellen, _ = system.build_sources()
    except Exception as e:
        return {"messbar": True, "frisch": False, "key": key,
                "fehler": str(e)[:80]}
    for s in quellen or []:
        if s.get("key") != key:
            continue
        ls = s.get("last_seen_s")
        try:
            frisch = ls is not None and int(ls) <= FRISCH_S
        except (TypeError, ValueError):
            frisch = False
        return {"messbar": True, "frisch": frisch, "key": key,
                "last_seen_s": ls,
                "count": s.get("count_current"),
                "count_display": s.get("current_display"),
                "status": s.get("status")}
    return {"messbar": True, "frisch": False, "key": key, "fehlt": True}


# ---------------------------------------------------------------- quellen.env
def _env_escape(wert):
    """: eine Zeile je Wert. Zeilenumbrueche wuerden sonst neue

    Konfigurationszeilen erzeugen."""
    return (str(wert).replace("\\", "\\\\")
            .replace("\n", "\\n").replace("\r", "\\r"))


def _env_unescape(wert):
    return (str(wert).replace("\\n", "\n").replace("\\r", "\r")
            .replace("\\\\", "\\"))


def quellen_lesen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                werte[k.strip()] = _env_unescape(
                    v.strip().strip('"').strip("'"))
    except OSError:
        pass
    return werte


def quellen_loeschen(schluessel):
    """: Zugangsdaten wirklich entfernen (leeres Feld hiess bisher

    „unveraendert")."""
    bestand = quellen_lesen()
    for k in schluessel or []:
        bestand.pop(k, None)
    _env_schreiben(bestand)
    return len(schluessel or [])


def _env_schreiben(bestand):
    ordner = os.path.dirname(QUELLEN) or "."
    os.makedirs(ordner, exist_ok=True)
    temp = QUELLEN + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        f.write("# Von der Oberfläche geschrieben. Nicht ins Repository.\n")
        for k in sorted(bestand):
            f.write(f"{k}={_env_escape(bestand[k])}\n")
    os.chmod(temp, 0o640)
    os.replace(temp, QUELLEN)
    try:
        os.chown(QUELLEN, EIGENTUEMER, EIGENTUEMER)
    except (PermissionError, AttributeError):
        pass
    try:
        os.chmod(ordner, 0o750)
    except OSError:
        pass


def quellen_schreiben(werte):
    """Atomar, 0640, Eigentümer 10001 - wie es für Cloudflare macht.


    : Nach jedem Schreiben wird der Sammler geweckt. Das gilt für ALLE

    Wege (Einrichtung, Quellenseite, Assistent), weil sie alle hier
    vorbeikommen - nicht nur für die Quelle, an die jemand gedacht hat.
    """
    bestand = quellen_lesen()
    bestand.update({k: v for k, v in werte.items() if v is not None})
    _env_schreiben(bestand)
    anstossen("quellen")


# ------------------------------------------------- : mehrere Instanzen

def _instanz_key(key, nr):
    """ADGUARD_URL (nr=1) oder ADGUARD_2_URL (nr=2) - Vertrag aus."""

    if nr <= 1:
        return key
    prefix, _, rest = key.partition("_")
    if not rest:
        return f"{key}_{nr}"
    return f"{prefix}_{nr}_{rest}"


def _instanz_lese_keys(key, nr):
    """Gelesen wird auch `_1_`; geschrieben wird es nie."""

    if nr == 1:
        prefix, _, rest = key.partition("_")
        return [key, f"{prefix}_1_{rest}"] if rest else [key]
    return [_instanz_key(key, nr)]


def _rohwert(werte, key):
    return str(werte.get(key) or os.getenv(key, "") or "").strip()


def _instanz_wert(werte, key, nr):
    for k in _instanz_lese_keys(key, nr):
        wert = _rohwert(werte, k)
        if wert:
            return wert
    return ""


def _geheim_feld(keys):
    return next((f for f in GEHEIM_FELDER if f in keys), None)


def _instanzen_zustand(name):
    """Vorhandene Instanzen als Zeilen - Instanz 1 gibt es immer.

    Eine Luecke bleibt sichtbar (leere Zeile), damit niemand eine Instanz
    verliert, die der Sammler noch liest. Beim naechsten Speichern ruecken
    die Zeilen zusammen.
    """
    keys = QUELLEN_KEYS[name]
    werte = quellen_lesen()
    gfeld = _geheim_feld(keys)
    hoechste = 1
    for nr in range(1, INSTANZEN_MAX + 1):
        sichtbar = any(_instanz_wert(werte, keys[f], nr)
                       for f in ("url", "user", "site") if f in keys)
        geheim = _instanz_wert(werte, keys[gfeld], nr) if gfeld else ""
        if nr == 1 or sichtbar or geheim:
            hoechste = nr
    zeilen = []
    for nr in range(1, hoechste + 1):
        zeile = {"nr": nr, "fehler": "", "ok_satz": "",
                 "pass_gesetzt": False, "key_gesetzt": False,
                 "gesetzt": False}
        for feld, key in keys.items():
            if feld != gfeld:
                zeile[feld] = _instanz_wert(werte, key, nr)
        geheim = _instanz_wert(werte, keys[gfeld], nr) if gfeld else ""
        zeile["pass_gesetzt"] = bool(gfeld == "pass" and geheim)
        zeile["key_gesetzt"] = bool(gfeld in ("token", "key") and geheim)
        zeile["gesetzt"] = bool(zeile.get("url") and geheim)
        zeilen.append(zeile)
    return zeilen


def _instanzen_schreiben(name, zeilen):
    """Zeilen neu nummerieren und atomar schreiben.

    Instanz 1 schreibt die alten Schluessel; jede weitere `PREFIX_N_FELD`.
    Alte `_N_`-Schluessel dieser Quelle werden vorher entfernt, damit nach
    dem Entfernen keine Luecke bleibt.
    """
    keys = QUELLEN_KEYS[name]
    bestand = quellen_lesen()
    for key in keys.values():
        for nr in range(1, INSTANZEN_MAX + 1):
            for k in _instanz_lese_keys(key, nr):
                bestand.pop(k, None)
    for nr, zeile in enumerate(zeilen, start=1):
        for feld, key in keys.items():
            wert = zeile.get(feld)
            if wert:
                bestand[_instanz_key(key, nr)] = wert
    if name in ("adguard", "pihole"):
        roh = str(bestand.get("DNS_QUELLEN") or "").strip()
        teile = [t.strip() for t in roh.split(",") if t.strip()]
        unten = [t.lower() for t in teile]
        if zeilen and name not in unten:
            teile.append(name)
        elif not zeilen:
            teile = [t for t in teile if t.lower() != name]
        if teile:
            bestand["DNS_QUELLEN"] = ",".join(teile)
        else:
            bestand.pop("DNS_QUELLEN", None)
    _env_schreiben(bestand)


def quelle_zustand(name):
    """Was die Seite zeigen darf: Adresse/Benutzer ja, Geheimnis nur als Bool.

    : Zwei Korrekturen. Ein Schluessel, der schon in der Umgebung steht

    (docker-compose/.env), gilt als gesetzt - sonst verlangt die Seite ihn
    erneut, obwohl der Sammler laengst damit arbeitet. Und Quellen ohne
    Adressfeld (OTX, VirusTotal) brauchen keine Adresse, um als eingerichtet
    zu gelten.
    """
    werte = quellen_lesen()
    keys = QUELLEN_KEYS[name]
    for key in keys.values():
        if not werte.get(key):
            werte[key] = os.getenv(key, "") or ""
    zustand = {feld: werte.get(key, "") for feld, key in keys.items()
               if feld in ("url", "user", "site", "port", "root")}
    geheim = [keys[f] for f in ("pass", "token", "key") if keys.get(f)]
    zustand["pass_gesetzt"] = bool(keys.get("pass") and werte.get(keys["pass"]))
    zustand["key_gesetzt"] = bool(keys.get("key") and werte.get(keys["key"]))
    zustand["gesetzt"] = bool((zustand.get("url") or "url" not in keys)
                              and any(werte.get(g) for g in geheim))
    # die Oberfläche braucht je Quellenart alle Instanzen, nicht nur

    # die erste. `url`/`user` bleiben fuer die bestehenden Aufrufer stehen.
    if name in INSTANZEN:
        zustand["instanzen"] = _instanzen_zustand(name)
        zustand["kann_hinzufuegen"] = (
            len(zustand["instanzen"]) < INSTANZEN_MAX)
        zustand["gesetzt"] = any(z.get("gesetzt")
                                 for z in zustand["instanzen"])
    return zustand


# ---------------------------------------------------------------- Prüfungen
def _fehlertext(e):
    """Nur die Art - keine URLs mit Zugangsdaten, keine Antwortinhalte."""
    return f"nicht erreichbar ({type(e).__name__})"


_SITZUNG = {"obj": None, "url": ""}


def pruefe_adguard(url, benutzer, passwort):
    if not (url and benutzer and passwort):
        return False, "Adresse, Benutzer und Passwort fehlen"
    try:
        r = requests.get(f"{url.rstrip('/')}/control/clients",
                         auth=(benutzer, passwort), verify=False, timeout=12)
        if r.status_code in (401, 403):
            return False, "Login abgelehnt (Benutzer oder Passwort)"
        if not r.ok:
            return False, f"AdGuard antwortet {r.status_code}"
        clients = (r.json() or {}).get("clients") or []
        return True, f"{len(clients)} Clients"
    except Exception as e:
        return False, _fehlertext(e)


def mit_schema(url):
    """: „192.0.2.19" wird zu „http://192.0.2.19"."""

    url = str(url or "").strip()
    if url and "://" not in url:
        return "http://" + url
    return url


def pruefe_pihole(url, passwort):
    """Pi-hole v6: /api/auth, dann eine Abfrage mit der Sitzung."""
    if not (url and passwort):
        return False, "Adresse und Passwort fehlen"
    url = mit_schema(url).rstrip("/")
    try:
        # GEMESSEN - `verify=False` fehlte hier, waehrend der Abruf

        # in dns/dns.py das Zertifikat nicht prueft. Pi-hole mit
        # selbstsigniertem Zertifikat galt deshalb als "nicht erreichbar
        # (SSLError)", lieferte aber 5.142 Abfragen. Pruefung und Abruf
        # muessen denselben Weg gehen, sonst ist die Pruefung kein Beleg.
        r = requests.post(f"{url}/api/auth", json={"password": passwort},
                          verify=False, timeout=12)
        if r.status_code == 401:
            return False, "Anmeldung abgelehnt"
        if r.status_code == 404:
            return False, "das ist Pi-hole v5; bitte v6 verwenden"
        if not r.ok:
            return False, f"Pi-hole antwortet {r.status_code}"
        sid = ((r.json() or {}).get("session") or {}).get("sid")
        if not sid:
            return False, "keine Sitzung erhalten"
        q = requests.get(f"{url}/api/queries", params={"length": 1},
                         headers={"sid": sid}, verify=False, timeout=12)
        if not q.ok:
            return False, f"Abfragen antworten {q.status_code}"
        return True, "Pi-hole antwortet"
    except Exception as e:
        return False, _fehlertext(e)


def dns_quellen_mit(name):
    """: DNS_QUELLEN fortschreiben - die gespeicherte Quelle ergaenzen.


    GEMESSEN - diese Funktion hiess `dns_quellen_mit_pihole()` und haengte
    IMMER `pihole` an, gleich welche Quelle gespeichert wurde. Wer AdGuard
    eintrug, schrieb sich `pihole` in die Liste; `adguard` kam nie hinein
    und wurde nie abgefragt. Die Karte zeigte "LIEFFERT" (aus dem
    Verbindungstest) und "nicht abgefragt" (aus DNS_QUELLEN) zugleich.

    Jetzt: der Name der gespeicherten Quelle wird ergaenzt, der andere
    bleibt. Pi-hole und AdGuard duerfen gleichzeitig laufen.
    """
    wert = str(name or "").strip().lower()
    roh = str(quellen_lesen().get("DNS_QUELLEN") or "").strip()
    teile = [t.strip() for t in roh.split(",") if t.strip()]
    unten = [t.lower() for t in teile]
    if wert and wert not in unten:
        teile.append(wert)
    return ",".join(teile)


def dns_quellen_ohne(name):
    """: eine Quelle aus DNS_QUELLEN entfernen, die andere bleibt."""

    wert = str(name or "").strip().lower()
    roh = str(quellen_lesen().get("DNS_QUELLEN") or "").strip()
    teile = [t.strip() for t in roh.split(",") if t.strip()]
    behalten = [t for t in teile if t.lower() != wert]
    return ",".join(behalten)


def dns_quellen_aus_zugang():
    """: welche DNS-Quellen sind eingerichtet? Eine Wahrheit.


    Adresse UND Zugang gesetzt heisst eingerichtet. Damit braucht niemand
    eine zweite Liste zu pflegen - `DNS_QUELLEN` wird daraus abgeleitet.
    """
    q = quellen_lesen()
    aus = []
    if str(q.get("ADGUARD_URL") or "").strip():
        aus.append("adguard")
    if str(q.get("PIHOLE_URL") or "").strip():
        aus.append("pihole")
    return aus


# der alte Name bleibt als duenne Huelle, damit nichts bricht -

# aber er schreibt jetzt die RICHTIGE Quelle.
def dns_quellen_mit_pihole():
    return dns_quellen_mit("pihole")


def pruefe_proxmox(url, token):
    if not (url and token):
        return False, "Adresse und Token fehlen"
    try:
        r = requests.get(f"{url.rstrip('/')}/api2/json/version",
                         headers={"Authorization": f"PVEAPIToken={token}"},
                         verify=False, timeout=12)
        if r.status_code in (401, 403):
            return False, "Token abgelehnt"
        if not r.ok:
            return False, f"Proxmox antwortet {r.status_code}"
        version = ((r.json() or {}).get("data") or {}).get("version", "?")
        return True, f"Proxmox {version}"
    except Exception as e:
        return False, _fehlertext(e)


def pruefe_ha(url, token):
    """: verbunden, Version und Anzahl Entitaeten - sonst der Grund.


    Der Test fordert KEINE echten Zustandsdaten an: `/api/` ist der
    Verbindungstest, die Entitaetenzahl kommt aus einem `size: 0`-Count.
    Ein Token, das nur lesen darf, genuegt.
    """
    if not (url and token):
        return False, "Adresse und Token fehlen"
    basis = url.rstrip("/")
    kopf = {"Authorization": f"Bearer {token}"}
    try:
        r = requests.get(basis + "/api/", headers=kopf, verify=False,
                         timeout=12)
        if r.status_code in (401, 403):
            return False, "Token abgelehnt"
        if not r.ok:
            return False, f"Home Assistant antwortet {r.status_code}"
    except Exception as e:
        return False, _fehlertext(e)

    # Version aus /api/config, Anzahl aus /api/states?size=...

    # `GET /api/states` liefert ALLE Zustaende; das waere mehr, als der
    # Test braucht. Die Anzahl kommt hier aus der Liste - sie ist der
    # einzige Weg, den HA anbietet -, aber ohne Auswertung der Werte.
    version = ""
    anzahl = None
    try:
        c = requests.get(basis + "/api/config", headers=kopf, verify=False,
                         timeout=12)
        if c.ok:
            version = str((c.json() or {}).get("version") or "")
    except Exception:
        pass
    try:
        st = requests.get(basis + "/api/states", headers=kopf, verify=False,
                          timeout=20)
        if st.ok:
            daten = st.json()
            if isinstance(daten, list):
                anzahl = len(daten)
    except Exception:
        anzahl = None

    if anzahl == 0:
        return False, ("verbunden, aber 0 Entitaeten - Home Assistant "
                       "liefert keine Daten")
    teile = [p for p in (
        "verbunden",
        f"Version {version}" if version else "",
        f"{anzahl} Entitaeten" if anzahl is not None else "",
    ) if p]
    return True, ", ".join(teile)


def _host_name(g):
    """Name eines Geraets - Tupel aus hosts() oder Woerterbuch."""
    if isinstance(g, dict):
        return (g.get("name") or "").strip()
    try:
        return (g[3] or "").strip()
    except (IndexError, TypeError):
        return ""


def pruefe_fritzbox(url, benutzer, passwort):
    """: ECHTE Daten prüfen, nicht die Startseite.


    GEMESSEN - die Prüfung holte nur die Startseite. Antwort 200 hiess
    "erreichbar", und die Einrichtung meldete "ok". Der Sammler konnte
    danach 0 Geraete liefern, weil die TR-064-Anmeldung scheiterte oder der
    Dienst im Repeater-Modus nichts rausgibt. Wer nur eine FRITZ!Box hat,
    bekam ein "ok" ohne eine einzige Zeile dahinter.

    Jetzt: Login per TR-064 und die Geraeteliste abrufen, dann die Zahl
    nennen. "0 Geraete" ist ein eigener Satz, kein "ok".
    """
    if not url:
        return False, "Adresse fehlt"
    if not benutzer or not passwort:
        # Ohne Zugangsdaten kommt man an die Geraeteliste nicht heran -
        # das ist der Fall, den im Sammler repariert.

        return False, ("Adresse gesetzt, aber Benutzer/Kennwort fehlen - "
                       "ohne TR-064-Login gibt es keine Geraeteliste")
    try:
        import sys as _sys
        _pfad = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "discovery")
        if _pfad not in _sys.path:
            _sys.path.insert(0, _pfad)
        import fritzbox as _fb
    except Exception as e:
        return False, f"FRITZ!Box-Modul nicht ladbar: {str(e)[:80]}"

    try:
        box = _fb.Fritzbox(url, benutzer, passwort)
        box.erkenne()
    except Exception as e:
        return False, _fehlertext(e)

    if box.letzter_fehler:
        _f = str(box.letzter_fehler)
        # GEMESSEN - eine Antwort von der Weboberflaeche wurde als

        # "Repeater- oder Client-Modus" gedeutet. TR-064 war freigegeben,
        # es wurde nur Port 80 statt 49000 gefragt.
        if "Weboberflaeche" in _f or "49000" in _f:
            return False, _f[:160]
        return False, _f[:120]

    modus = (box.modus or "").lower()
    if modus not in ("router", "bridge"):
        return False, (f"Modus unbekannt ({box.modus_text()}) - Geraeteliste "
                       f"nicht abrufbar. Repeater/Client-Modus oder "
                       f"TR-064-Rechte fehlen")

    try:
        geraete = box.hosts() or []
    except Exception as e:
        return False, _fehlertext(e)

    anzahl = len(geraete)
    if anzahl == 0:
        # ein eigener Satz, kein "ok". Antwort 200 und 0 Zeilen ist

        # der Fall, der wie Erfolg aussah.
        return False, (f"erreichbar ({box.modus_text()}), aber die "
                       f"Geraeteliste ist LEER - 0 Geraete. Der Sammler "
                       f"haette nichts zu schreiben")
    # hosts() liefert Tupel (mac, ip, aktiv, name), keine Woerterbuecher.

    # GEMESSEN: /sources/karte/fritzbox endete mit 500, sobald die Box Geraete
    # lieferte - AttributeError: 'tuple' object has no attribute 'get'.
    namen = sum(1 for g in geraete if (_host_name(g) or "").strip())
    return True, (f"erreichbar ({box.modus_text()}), {anzahl} Geraet(e) "
                  f"mit Namen: {namen}")


def pruefe_unifi(url, benutzer, passwort, site="default"):
    """: drei unterscheidbare Antworten.


    GEMESSEN - bisher fragte nur der Sammler; die Oberflaeche hatte keine
    Pruefung. Wer falsche Zugangsdaten eintrug, erfuhr es erst im Log.

    Rueckgabe (ok, satz). Der Satz ist eine der drei Formen:
      erreichbar, N Clients, davon M mit Namen
      Anmeldung abgelehnt (Benutzer/Passwort)
      erreichbar, aber 0 Clients - falsche Site?
    """
    # „admin" ist der Standard-Lokalbenutzer einer UDM. Wer das Feld

    # leer laesst, meint ihn - nicht „kein Benutzer".
    benutzer = str(benutzer or "").strip() or "admin"
    if not url:
        return False, "Adresse fehlt"
    if not (benutzer and passwort):
        return False, "Benutzer oder Kennwort fehlt"
    try:
        import sys as _sys
        _p = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "discovery")
        if _p not in _sys.path:
            _sys.path.insert(0, _p)
        import unifi_namen as _un
    except Exception as e:
        return False, f"UniFi-Modul nicht ladbar: {str(e)[:70]}"

    ct = _un.Controller(url, benutzer, passwort, site or "default")
    if not ct.anmelden():
        return False, str(ct.fehler or "Anmeldung fehlgeschlagen")
    eintraege = ct.clients()
    if ct.fehler:
        return False, str(ct.fehler)
    if not eintraege:
        return False, (f"erreichbar, aber 0 Clients - falsche Site? "
                       f"(Site: {site or 'default'})")
    mit = sum(1 for c in eintraege if _un.name_aus_client(c)[0])
    return True, (f"erreichbar, {len(eintraege)} Clients, davon {mit} "
                  f"mit Namen")


def pruefe_pbs(url, token=None, token_id="", token_secret=""):
    """: drei unterscheidbare Antworten.


      erreichbar, PBS 3.2.1, 3 Datastore(s), Zertifikat gemerkt
      Token abgelehnt (401) - Rechte: Audit auf /
      nicht erreichbar (...)
    """
    if not url:
        return False, "Adresse fehlt"
    try:
        import sys as _sys
        _p = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "discovery")
        if _p not in _sys.path:
            _sys.path.insert(0, _p)
        import pbs as _pbs
    except Exception as e:
        return False, f"PBS-Modul nicht ladbar: {str(e)[:70]}"

    # -Nachtrag: ein Token, hier zerlegt.

    if token:
        tok_id, tok_secret = _pbs.zerlege_token(token)
    else:
        tok_id, tok_secret = token_id, token_secret
    if not (tok_id and tok_secret):
        return False, ("Token fehlt oder ohne Trenner - erwartet "
                       "benutzer@pbs!tokenname:geheim")

    c = _pbs.Client(url, tok_id, tok_secret)
    if not c.pruefe():
        return False, str(c.fehler or "nicht erreichbar")
    ds, f = _pbs.datastores(c)
    if f:
        return False, str(f)
    version = (c.version or {}).get("version") or "?"
    return True, (f"erreichbar, PBS {version}, {len(ds)} Datastore(s), "
                  f"Zertifikat geprueft")


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def pruefe_cve_feed(werte):
    """: Der Feed ist NVD. Einstellbar ist nur der Schlüssel."""

    key = str(werte.get("key") or werte.get("apikey") or "").strip()
    kopf = {"Accept": "application/json"}
    if key:
        kopf["apiKey"] = key
    try:
        r = requests.get(NVD_URL, params={"resultsPerPage": 1},
                         headers=kopf, timeout=15)
    except Exception as e:
        return False, _fehlertext(e)
    # NVD antwortet auf einen ungueltigen apiKey mit 404, nicht mit 401.
    if r.status_code in (401, 403, 404) and key:
        return False, (f"Schlüssel abgelehnt (HTTP {r.status_code}) - "
                       "prüfen oder Feld leer lassen")
    if r.status_code in (401, 403):
        return False, f"Zugriff verweigert (HTTP {r.status_code})"
    if r.status_code == 429:
        return False, "NVD-Kontingent erschöpft (HTTP 429) - später erneut"
    if r.status_code >= 400:
        return False, f"NVD antwortet mit HTTP {r.status_code}"
    try:
        n = int((r.json() or {}).get("totalResults") or 0)
    except Exception:
        n = 0
    return True, (("NVD erreichbar mit Schlüssel" if key
                   else "NVD erreichbar ohne Schlüssel (langsamer)")
                  + f" · {n} CVEs")


def pruefe_otx(werte):
    """AlienVault OTX: fester Endpunkt, nur der Schluessel entscheidet."""
    key = str(werte.get("key") or werte.get("token") or "").strip()
    if not key:
        return False, "API-Schlüssel fehlt"
    try:
        r = requests.get("https://otx.alienvault.com/api/v1/user/me",
                         headers={"X-OTX-API-KEY": key}, timeout=12)
    except Exception as e:
        return False, _fehlertext(e)
    if r.status_code == 200:
        return True, "Schlüssel gültig"
    if r.status_code in (401, 403):
        return False, f"Schlüssel abgelehnt (HTTP {r.status_code})"
    return False, f"unerwartete Antwort (HTTP {r.status_code})"


def pruefe_virustotal(werte):
    """: Ein ungültiger Schlüssel ist ein Befund, kein Warten."""

    key = str(werte.get("apikey") or "").strip()
    if not key:
        return False, "API-Schlüssel fehlt"
    try:
        r = requests.get("https://www.virustotal.com/api/v3/users/current",
                         headers={"x-apikey": key}, timeout=12)
    except Exception as e:
        return False, _fehlertext(e)
    if r.status_code == 200:
        return True, "Schlüssel gültig"
    if r.status_code in (401, 403):
        return False, f"Schlüssel abgelehnt (HTTP {r.status_code})"
    return False, f"unerwartete Antwort (HTTP {r.status_code})"


def pruefe_cloudflare(werte):
    """: Cloudflare-Token pruefen (dieselbe Pruefung wie die Karte).


    Die Zone ist **optional**: der Token sieht alle Zonen, die er darf. Das
    Feld grenzt nur ein, wenn ein Token mehrere Zonen sieht - sonst waere
    eine Pflichtangabe eine Huerde ohne Nutzen.
    """
    token = str((werte or {}).get("token") or "").strip()
    account = str((werte or {}).get("account") or "").strip()
    zone = str((werte or {}).get("zone") or "").strip()
    if not token:
        return False, "Kein Token eingegeben"
    try:
        import cloudflare_page as cf
        erg = cf.pruefe(token, account, zone)
    except Exception as e:
        return False, f"Prüfung fehlgeschlagen ({type(e).__name__})"
    return bool(erg.get("ok")), str(erg.get("satz") or "")


def pruefe_synology(url, benutzer, passwort):
    """: DSM-Anmeldung pruefen und dabei Modell und Version holen.


    Die DSM-API kann keine Zwei-Faktor-Anmeldung. Ein Konto mit 2FA wird
    hier mit einem klaren Satz abgelehnt, statt spaeter im Sammler zu
    scheitern.
    """
    if not url:
        return False, "Adresse fehlt"
    if not (benutzer and passwort):
        return False, "Benutzer und Passwort fehlen"
    basis = url.strip().rstrip("/")
    if not basis.startswith(("http://", "https://")):
        basis = "https://" + basis
    if basis.count(":") == 1 and "://" in basis:
        pass
    elif "://" in basis and basis.split("://", 1)[1].count(":") == 0:
        basis += ":5001"
    try:
        import requests
        from urllib3.exceptions import InsecureRequestWarning
        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    except Exception:
        return False, "requests fehlt im Container"
    try:
        r = requests.get(basis + "/webapi/query.cgi", timeout=10, verify=False,
                         params={"api": "SYNO.API.Info", "version": "1",
                                 "method": "query",
                                 "query": "SYNO.API.Auth,SYNO.Core.System"})
        info = (r.json() or {}).get("data") or {}
    except Exception as e:
        return False, f"nicht erreichbar ({str(e)[:60]})"
    if "SYNO.API.Auth" not in info:
        return False, "keine DSM-API unter dieser Adresse (Port 5001?)"

    pfad = info["SYNO.API.Auth"].get("path", "auth.cgi")
    try:
        a = requests.get(f"{basis}/webapi/{pfad}", timeout=10, verify=False,
                         params={"api": "SYNO.API.Auth", "version": "6",
                                 "method": "login", "account": benutzer,
                                 "passwd": passwort, "session": "Core",
                                 "format": "sid"}).json()
    except Exception as e:
        return False, f"Anmeldung nicht ausfuehrbar ({str(e)[:60]})"
    if not a.get("success"):
        code = (a.get("error") or {}).get("code")
        if code == 403:
            return False, "Konto gesperrt oder 2FA aktiv - Konto ohne Zwei-Faktor nutzen"
        if code == 400:
            return False, "Benutzer oder Passwort falsch"
        return False, f"Anmeldung abgelehnt (Code {code})"
    sid = (a.get("data") or {}).get("sid")
    if not sid:
        return False, "Anmeldung ohne Sitzung - 2FA aktiv?"

    modell, version = "", ""
    try:
        syspfad = (info.get("SYNO.Core.System") or {}).get("path", "entry.cgi")
        sy = requests.get(f"{basis}/webapi/{syspfad}", timeout=10, verify=False,
                          params={"api": "SYNO.Core.System", "version": "1",
                                  "method": "info", "_sid": sid}).json()
        d = (sy.get("data") or {})
        modell = d.get("model") or ""
        version = d.get("firmware_ver") or d.get("version") or ""
    except Exception:
        pass
    try:
        requests.get(f"{basis}/webapi/{pfad}", timeout=5, verify=False,
                     params={"api": "SYNO.API.Auth", "version": "6",
                             "method": "logout", "session": "Core"})
    except Exception:
        pass
    # DSM liefert die Fassung schon als "DSM 7.4.1-..." - nicht doppeln.
    v = version if str(version).upper().startswith("DSM") else ("DSM " + version if version else "")
    teile = [x for x in (modell, v) if x]
    text = ("angemeldet: " + ", ".join(teile)) if teile else "angemeldet"

    # Container Manager gleich mitpruefen. Wer Adminrechte hat, soll

    # hier lesen koennen, ob die Container der NAS ankommen - und wenn nicht,
    # warum (102 = Paket fehlt, 105 = Rechte).
    try:
        import synology_quelle as _syn
        dsm = _syn.Dsm(basis, benutzer, passwort, timeout=10)
        if dsm.anmelden():
            try:
                container, _f, gesamt = _syn._container(dsm)
                text += f", {len(container)} Container"
                if gesamt and gesamt != len(container):
                    text += f" (laut API {gesamt})"
            finally:
                dsm.abmelden()
    except Exception:
        pass
    return True, text


def anstossen(quelle=""):
    """: den Sammler wecken, statt bis zu 300 s zu warten.


    Der Discovery-Container schlaeft zwischen zwei Laeufen und prueft dabei
    alle 5 s auf `/app/data/discovery.jetzt` (TRIGGER, ). Die

    Oberflaeche hatte diesen Weg nie benutzt - wer eine Quelle speicherte,
    wartete auf den Takt.

    Gibt zurueck, ob der Anstoss geschrieben werden konnte. Der Sammler
    loescht die Datei selbst.
    """
    try:
        ziel = os.getenv("DISCOVERY_TRIGGER", "/app/data/discovery.jetzt")
        ordner = os.path.dirname(ziel)
        if ordner:
            os.makedirs(ordner, exist_ok=True)
        with open(ziel, "w", encoding="utf-8") as f:
            f.write(str(quelle or "quelle"))
        return True
    except OSError:
        return False


def unifi_uebernehmen(url, benutzer, passwort, site="default"):
    """: Speichern heisst uebernehmen, nicht „bis zu 300 s warten".


    GEMESSEN: nach dem Hinterlegen der Zugangsdaten stand der Bestand leer,
    weil das Anlegen im Discovery-Container laeuft und der seinen eigenen
    Takt hat (Poll 300 s). Wer gerade Zugang eingegeben hat, hält ein
    leeres Inventar fuer einen Fehler.

    Die UI hat das Modul im Bild (`COPY discovery/unifi_namen.py`) und
    Zugriff auf OpenSearch. Also wird hier einmal sofort geschrieben -
    idempotent ueber die Kennung, der Poller ergaenzt spaeter nur.
    """
    aus = {"angelegt": 0, "getroffen": 0, "fehler": ""}
    benutzer = str(benutzer or "").strip() or "admin"
    try:
        import unifi_namen as _un
    except Exception as e:
        aus["fehler"] = f"UniFi-Modul nicht ladbar ({type(e).__name__})"
        return aus
    if not (url and benutzer and passwort):
        aus["fehler"] = "Adresse, Benutzer oder Passwort fehlt"
        return aus
    try:
        ct = _un.Controller(url, benutzer, passwort, site or "default")
        if not ct.anmelden():
            aus["fehler"] = ct.fehler or "Anmeldung fehlgeschlagen"
            return aus
        clients = list(ct.clients() or [])
        geraete = list(ct.geraete() or [])
        netze = list(ct.netze() or [])
        if not clients and not geraete:
            aus["fehler"] = ct.fehler or "keine Geraete geliefert"
            return aus
        from opensearchpy import OpenSearch
        client = OpenSearch(hosts=[{"host": os.getenv("OS_HOST", "opensearch"),
                                    "port": int(os.getenv("OS_PORT", "9200"))}],
                            timeout=60)
        z = _un.anreichern(client, clients + geraete, schreiben=True,
                           netze=netze, anlegen=True)
        aus["angelegt"] = int(z.get("angelegt") or 0)
        aus["getroffen"] = int(z.get("getroffen") or 0)
    except Exception as e:
        aus["fehler"] = f"{type(e).__name__}: {str(e)[:80]}"
    return aus


def pruefe_ssh(werte):
    """: SSH-Zugang pruefen (Form, ohne Netzverbindung).


    Die UI kann keinen SSH-Login fahren (weder ssh noch sshpass im Bild);
    auf ein Kennwort wird hier nur ein Versuch je Lauf gemacht, nicht beim
    Speichern. Geprueft wird deshalb, ob der Zugang vollstaendig und
   wohlgeformt ist; das Kennwort selbst wird nie zurueckgegeben.
    """
    host = str(werte.get("url") or "").strip()
    user = str(werte.get("user") or "").strip()
    key = str(werte.get("key") or "").strip()
    passwort = str(werte.get("pass") or "").strip()
    port_roh = str(werte.get("port") or "22").strip() or "22"
    root_roh = str(werte.get("root") or "nein").strip().lower()
    if not host:
        return False, "Host fehlt"
    if "://" in host or "/" in host or re.search(r"\s", host):
        return False, "Host ohne Schema und ohne Leerzeichen eintragen"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host) \
                or ".." in host:
            return False, "Host ist keine IP und kein gültiger Name"
    if not user:
        return False, "Benutzer fehlt"
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user):
        return False, "Benutzer enthält ungültige Zeichen"
    try:
        port = int(port_roh)
    except ValueError:
        return False, "Port ist keine Zahl"
    if not 1 <= port <= 65535:
        return False, "Port muss zwischen 1 und 65535 liegen"
    if not key and not passwort:
        return False, "Schlüsseldatei oder Kennwort angeben"
    if key and (len(key) > 500 or "\n" in key or "\r" in key):
        return False, "Schlüsseldatei ist kein gültiger Pfad"
    root = "ja" if root_roh in ("ja", "1", "true", "on", "yes") else "nein"
    werte["port"] = str(port)
    werte["root"] = root
    if key:
        werte["key"] = key
    art = "Schlüsseldatei" if key else "Kennwort"
    return True, (f"SSH-Zugang {host}:{port} für {user} ({art}); "
                  f"Root-Freigabe: {root}")


PRUEFUNGEN = {
    "fritzbox": lambda w: pruefe_fritzbox(w.get("url"), w.get("user"),
                                          w.get("pass")),
    "unifi": lambda w: pruefe_unifi(w.get("url"), w.get("user"),
                                    w.get("pass"), w.get("site")),
    "pbs": lambda w: pruefe_pbs(w.get("url"), w.get("token")),
    "adguard": lambda w: pruefe_adguard(w.get("url"), w.get("user"),
                                        w.get("pass")),
    "proxmox": lambda w: pruefe_proxmox(w.get("url"), w.get("token")),
    "ha": lambda w: pruefe_ha(w.get("url"), w.get("token")),
    "pihole": lambda w: pruefe_pihole(w.get("url"), w.get("pass")),
    # CVE-Feed, Vault und VirusTotal werden bei den Quellen geprüft.

    "cve-feed": lambda w: pruefe_cve_feed(w),
    "otx": lambda w: pruefe_otx(w),
    "virustotal": lambda w: pruefe_virustotal(w),
    "synology": lambda w: pruefe_synology(w.get("url"), w.get("user"),
                                          w.get("pass")),
    # Cloudflare hatte ein Formular, aber keine Pruefung -

    # jeder Klick auf "Einrichten" endete im KeyError.
    "cloudflare": lambda w: pruefe_cloudflare(w),
}


# ---------------------------------------------------------------- Status
def status():
    os_ok = False
    try:
        h = client.cluster.health(request_timeout=2)
        os_ok = h.get("status") in ("green", "yellow")
    except Exception:
        pass
    index = False
    try:
        index = bool(client.indices.exists(index=ASSETS))
    except Exception:
        pass
    return {"ui": True, "os": os_ok, "index": index}


def netz_vorschlag():
    """/24-Netze aus den bekannten privaten Geräte-IPs, häufigste zuerst."""
    zaehler = {}
    try:
        r = client.search(index=ASSETS, body={
            "size": 3000, "_source": ["ip"]})
        for h in r["hits"]["hits"]:
            ip = (h.get("_source") or {}).get("ip")
            try:
                adresse = ipaddress.ip_address(str(ip))
            except ValueError:
                continue
            if not adresse.is_private:
                continue
            netz = ipaddress.ip_network(f"{adresse}/24", strict=False)
            zaehler[str(netz)] = zaehler.get(str(netz), 0) + 1
    except Exception:
        pass
    return [{"netz": n, "anzahl": k}
            for n, k in sorted(zaehler.items(), key=lambda x: (-x[1], x[0]))[:12]]


def _erlaubnis_zeilen():
    try:
        with open(TARGETS, encoding="utf-8") as f:
            return f.readlines()
    except Exception:
        return []


def erlaubnis_lesen():
    deny, allow, abschnitt = [], [], None
    for roh in _erlaubnis_zeilen():
        z = roh.rstrip()
        if z.startswith("deny:"):
            abschnitt = deny
            continue
        if z.startswith("allow:"):
            abschnitt = allow
            continue
        if abschnitt is not None and z.strip().startswith("-"):
            addr = z.strip()[1:].split("#", 1)[0].strip()
            if addr:
                abschnitt.append(addr)
    return {"deny": deny, "allow": allow}


def _netz(wert):
    try:
        return ipaddress.ip_network(str(wert).strip(), strict=False)
    except ValueError:
        return None


def erlaubnis_hinzufuegen(netze):
    """Netze in den allow-Abschnitt schreiben. deny gewinnt, Doppelte raus."""
    liste = erlaubnis_lesen()
    vorhanden = {str(_netz(a)) for a in liste["allow"] if _netz(a)}
    deny = [n for n in (_netz(a) for a in liste["deny"]) if n]
    neu, uebersprungen = [], []
    for n in netze:
        if str(n) in vorhanden:
            continue
        if any(n.overlaps(d) for d in deny):
            uebersprungen.append(str(n))
            continue
        neu.append(str(n))
        vorhanden.add(str(n))
    if not neu:
        return 0, uebersprungen
    zeilen = _erlaubnis_zeilen()
    idx = next((i for i, z in enumerate(zeilen)
                if z.strip().startswith("allow:")), None)
    if idx is None:
        return 0, uebersprungen
    # GEMESSEN - die ausgelieferte Datei hat "allow: []" in einer

    # Zeile. Ein Eintrag dahinter ergibt keine Liste, sondern Mischmasch:
    # der Scanner las 0 erlaubte Ziele und lehnte JEDEN Scan ab
    # ("steht nicht auf der Erlaubnisliste"). Erst die Zeile leeren.
    if "[]" in zeilen[idx]:
        zeilen[idx] = "allow:\n"
    einzug = [f"  - {n}  # Einrichtung {date.today().isoformat()}\n"
              for n in neu]
    zeilen[idx + 1:idx + 1] = einzug
    # atomar ersetzen wie quellen.env.

    temp = TARGETS + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        f.writelines(zeilen)
    os.replace(temp, TARGETS)
    return len(neu), uebersprungen


def agent_status():
    anzahl, geraete = 0, []
    try:
        r = client.search(index=ASSETS, body={
            "size": 5, "track_total_hits": True,
            "_source": ["ip", "hostname", "hostname_override"],
            "query": {"exists": {"field": "quellen.agent"}},
            "sort": [{"quellen.agent": {"order": "desc",
                                        "unmapped_type": "date"}}]})
        anzahl = int((r.get("hits") or {}).get("total", {}).get("value", 0))
        for h in r["hits"]["hits"]:
            s = h.get("_source") or {}
            geraete.append(s.get("hostname_override") or s.get("hostname")
                           or s.get("ip") or "?")
    except Exception:
        pass
    return {"anzahl": anzahl, "geraete": geraete}


def agent_befehl(request):
    try:
        import agent_page
        info = agent_page.token_info()
        oeffentlich = agent_page._oeffentlich(request)
    except Exception:
        return {"verfuegbar": False,
                "grund": "Aufnahme nicht erreichbar oder Token-Endpunkt fehlt"}
    token = (info or {}).get("token")
    if not (info or {}).get("verfuegbar") or not token:
        return {"verfuegbar": False,
                "grund": (info or {}).get("grund")
                         or "Kein Geräte-Token verfügbar"}
    endpunkt = f"{oeffentlich}/ingest/host"
    return {
        "verfuegbar": True,
        "endpunkt": endpunkt,
        "token": token,
        "linux": (f"sudo sh -c 'umask 077; printf \"NGHLS_ENDPUNKT=%s\\n"
                  f"NGHLS_INGEST_TOKEN=%s\\nNGHLS_TAKT=60\\n\" \"{endpunkt}\" "
                  f"\"{token}\" > /etc/nghls-ingest-env'"),
        "linux_install": f"curl -fsSL {oeffentlich}/agent/install.sh | sudo bash",
        "windows": token,
        "download": f"{oeffentlich}/agent/download?os=windows",
        # dritter Zweig. Das tar.gz enthaelt Agent, Installer und

        # den Einmalcode; install.sh braucht deshalb keine Angaben.
        "macos_install": "tar xzf nghls-agent-macos.tar.gz\nsudo ./install.sh",
        "macos_download": f"{oeffentlich}/agent/download?os=macos",
    }


def zusammenfassung():
    q = {name: quelle_zustand(name) for name in QUELLEN_KEYS}
    return {
        "quellen": [name for name, z in q.items() if z.get("gesetzt")],
        "netze": laden().get("netze") or [],
        "iot": laden().get("iot") or "",
        "geraete": agent_status()["anzahl"],
    }


# ---------------------------------------------------------------- Seiten
def _assistent_info():
    """Nutzbar? Grund? - ohne Absturz, wenn das Modul noch fehlt."""
    try:
        import einrichtung_assistent as ea
        return ea.modell_nutzbar()
    except Exception as e:
        return {"nutzbar": False, "grund": f"Assistent nicht verfügbar "
                                            f"({type(e).__name__})"}


# ---------------------------------------------------------------- : Modell

_MODELL_MERK = {}          # token -> (key, ts); nur im Speicher, nie im HTML
MERK_TTL = 600
ANBIETER_LABEL = {"ollama": "Ollama (eigenes Netz)", "openai": "OpenAI",
                  "anthropic": "Anthropic",
                  "eigener": "Eigener / kompatibler Server", "": "-"}


def _merk_key(token, key):
    jetzt = time.time()
    for t, (_k, ts) in list(_MODELL_MERK.items()):
        if jetzt - ts > MERK_TTL:
            _MODELL_MERK.pop(t, None)
    _MODELL_MERK[token] = (key, jetzt)


def _gemerkt(token):
    eintrag = _MODELL_MERK.get(token or "")
    if not eintrag:
        return ""
    key, ts = eintrag
    if time.time() - ts > MERK_TTL:
        _MODELL_MERK.pop(token, None)
        return ""
    return key


def _modell_block(form=None):
    form = form or {}
    basis = form["basis"] if "basis" in form else (settings.get("ASSISTANT_BASE_URL") or "")
    modell = form["modell"] if "modell" in form else (settings.get("ASSISTANT_MODEL") or "")
    if "erlaubt" in form:
        erlaubt = bool(form["erlaubt"])
    else:
        erlaubt = str(settings.get("ASSISTANT_ALLOW_CLOUD", "false")).lower() in (
            "1", "true", "yes", "on")
    try:
        import settings_page as sp
        provider = sp._provider(basis)
    except Exception:
        provider = ""
    token = form.get("token") or secrets.token_hex(8)
    status = assistant.modell_status()
    return {
        "basis": basis, "modell": modell, "erlaubt": erlaubt,
        "provider": provider, "provider_label": ANBIETER_LABEL.get(provider, "-"),
        "cloud": assistant.ist_cloud(basis),
        "status": status,
        "bereit": bool(status.get("nutzbar")),
        "modelle": form.get("modelle"),
        "fehler": form.get("fehler") or "",
        "aktion": form.get("aktion") or "",
        "token": token,
        "key_gesetzt": bool(settings.get("ASSISTANT_API_KEY")),
        "key_gemerkt": bool(form.get("key_gemerkt")) or bool(_gemerkt(token)),
    }


@router.post("/einrichtung/modell")
async def modell_verknuepfen(request: Request):
    """: Modell im Willkommen-Schritt verknüpfen, dann in die Führung."""

    form = await request.form()
    aktion = str(form.get("aktion") or "verknuepfen")
    basis = str(form.get("basis") or "").strip()
    modell = (str(form.get("modell_frei") or "").strip()
              or str(form.get("modell_auswahl") or "").strip())
    erlaubt = str(form.get("erlauben") or "") == "1"
    key = str(form.get("api_key") or "").strip()
    token = str(form.get("token") or "") or secrets.token_hex(8)
    if key:
        _merk_key(token, key)
    effektiv = key or _gemerkt(token)
    try:
        import settings_page as sp
        modelle, fehler = sp._modelle_laden(basis, erlaubt, effektiv or None)
    except Exception as e:
        modelle, fehler = None, f"Modellprüfung fehlgeschlagen ({type(e).__name__})"

    if aktion == "modelle":
        return _seite(request, modell_block=_modell_block({
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "modelle": modelle, "fehler": fehler or "",
            "token": token, "key_gemerkt": bool(effektiv),
            "aktion": "modelle"}))
    if not modelle:
        return _seite(request, modell_block=_modell_block({
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "modelle": None, "fehler": fehler or "erst Verbindung prüfen",
            "token": token, "key_gemerkt": bool(effektiv),
            "aktion": "verknuepfen"}))
    if not modell or modell not in modelle:
        return _seite(request, modell_block=_modell_block({
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "modelle": modelle,
            "fehler": "Modell aus der Liste wählen (oder einen Namen, der in "
                      "der Liste steht).",
            "token": token, "key_gemerkt": bool(effektiv),
            "aktion": "verknuepfen"}))
    try:
        settings.file_set("ASSISTANT_BASE_URL", basis)
        settings.file_set("ASSISTANT_MODEL", modell)
        settings.file_set("ASSISTANT_ALLOW_CLOUD",
                          "true" if erlaubt else "false")
        if effektiv:
            settings.file_set("ASSISTANT_API_KEY", effektiv)
    except Exception as e:
        return _seite(request, modell_block=_modell_block({
            "basis": basis, "modell": modell, "erlaubt": erlaubt,
            "modelle": modelle,
            "fehler": f"nicht gespeichert ({type(e).__name__})",
            "token": token, "key_gemerkt": bool(effektiv)}))
    _MODELL_MERK.pop(token, None)
    return RedirectResponse("/einrichtung", status_code=303)


def _seite(request, **werte):
    daten = {
        "request": request,
        "msg_ok": request.query_params.get("ok", ""),
        "msg_fehler": request.query_params.get("fehler", ""),
        "e": laden(),
        "status": status(),
        "q": {n: quelle_zustand(n) for n in QUELLEN_KEYS},
        "quellen": [{"name": n, "gesetzt": quelle_zustand(n).get("gesetzt")}
                    for n in QUELLEN_KEYS],
        "vorschlag": netz_vorschlag(),
        "erlaubnis": erlaubnis_lesen(),
        "agent": agent_status(),
        "befehl": agent_befehl(request),
        "zusammenfassung": zusammenfassung(),
        "assistent": _assistent_info(),
        "modell_block": _modell_block(),
    }
    daten["e"]["netze_text"] = "\n".join(daten["e"].get("netze") or []) \
        or "\n".join(v["netz"] for v in daten["vorschlag"])
    daten.update(werte)
    return templates.TemplateResponse("einrichtung.html", daten)


def _quelle_formular(request, name, werte, ok=None, fehler=None):
    """Formular mit den eingegebenen Werten erneut zeigen (B2/B4).

    Ein Redirect kennt nur die gespeicherten Werte - bei einem Fehler oder
    einem Test sind die aber noch nicht geschrieben. Deshalb hier direkt
    rendern und die Karte mit den eingegebenen Adressen/Benutzern füllen.
    Passwörter werden bewusst nicht zurückgeschrieben.
    """
    q = {n: quelle_zustand(n) for n in QUELLEN_KEYS}
    for feld in ("url", "user", "site", "port", "root", "key"):
        if feld in werte and feld not in ("pass", "token"):
            q[name][feld] = werte[feld]
    return _seite(request, q=q, msg_ok=ok or "", msg_fehler=fehler or "")


def _hat_instanzfelder(form):
    """Kommt der Beitrag aus einer mehrzeiligen Quellenkarte?"""

    return any(re.fullmatch(r"(?:url|user|pass|token|site)_[1-9]", str(k))
               for k in form.keys())


def _multi_zeilen(form, name):
    """Die Zeilen eines mehrzeiligen Formulars, in Reihenfolge."""
    keys = QUELLEN_KEYS[name]
    zeilen = []
    nr = 1
    while nr <= INSTANZEN_MAX and any(f"{feld}_{nr}" in form
                                     for feld in keys):
        zeile = {feld: str(form.get(f"{feld}_{nr}") or "").strip()
                 for feld in keys}
        # Die urspruengliche Nummer bleibt an der Zeile: nach dem Entfernen
        # einer Zeile muss der gespeicherte Wert DIESER Zeile als Rueckfall
        # gelesen werden, nicht der von Instanz 1.

        zeile["__nr"] = nr
        zeilen.append(zeile)
        nr += 1
    return zeilen


def _zeilen_effektiv(name, roh):
    """(Werte, gefuellt) je Zeile - leeres Feld heisst „gespeichert lassen"."""
    keys = QUELLEN_KEYS[name]
    bestand = quellen_lesen()
    aus = []
    for pos, zeile in enumerate(roh, start=1):
        nr = zeile.get("__nr") or pos
        werte = {}
        for feld in keys:
            wert = zeile.get(feld) or _instanz_wert(bestand, keys[feld], nr)
            if feld == "url":
                wert = mit_schema(wert)
            werte[feld] = wert
        aus.append((werte, any(werte.get(f) for f in keys)))
    return aus


def _zeile_pruefen(name, werte):
    try:
        ok, satz = PRUEFUNGEN[name](werte)
    except Exception as e:
        return False, f"Prüfung fehlgeschlagen ({type(e).__name__})"
    return bool(ok), str(satz or "")


def _seite_instanzen(request, name, roh, fehler=None, ergebnis=None,
                     msg_ok="", msg_fehler=""):
    """Karte mit den eingegebenen Zeilen erneut zeigen (nicht speichern)."""
    q = {n: quelle_zustand(n) for n in QUELLEN_KEYS}
    keys = QUELLEN_KEYS[name]
    gfeld = _geheim_feld(keys)
    bestand = quellen_lesen()
    zeilen = []
    for nr, eingabe in enumerate(roh, start=1):
        quelle_nr = eingabe.get("__nr") or nr
        zeile = {"nr": nr, "fehler": "", "ok_satz": "",
                 "pass_gesetzt": False, "key_gesetzt": False,
                 "gesetzt": False}
        for feld in keys:
            if feld == gfeld:
                zeile[feld] = ""
            else:
                zeile[feld] = (eingabe.get(feld)
                               or _instanz_wert(bestand, keys[feld], quelle_nr))
        geheim = ""
        if gfeld:
            geheim = (eingabe.get(gfeld)
                      or _instanz_wert(bestand, keys[gfeld], quelle_nr))
        zeile["pass_gesetzt"] = bool(gfeld == "pass" and geheim)
        zeile["key_gesetzt"] = bool(gfeld in ("token", "key") and geheim)
        zeile["gesetzt"] = bool(zeile.get("url") and geheim)
        if fehler and nr in fehler:
            zeile["fehler"] = fehler[nr]
        if ergebnis and ergebnis[0] == nr:
            if ergebnis[1]:
                zeile["ok_satz"] = ergebnis[2]
            else:
                zeile["fehler"] = ergebnis[2]
        zeilen.append(zeile)
    if not zeilen:
        zeilen = _instanzen_zustand(name)
    q[name]["instanzen"] = zeilen
    q[name]["kann_hinzufuegen"] = len(zeilen) < INSTANZEN_MAX
    q[name]["gesetzt"] = any(z.get("gesetzt") for z in zeilen)
    return _seite(request, q=q, msg_ok=msg_ok, msg_fehler=msg_fehler)


def _quelle_instanzen(name, form, request):
    """: Zeilen einer Quellenkarte - hinzufügen, prüfen, entfernen, speichern."""

    keys = QUELLEN_KEYS[name]
    roh = _multi_zeilen(form, name)
    aktion = str(form.get("aktion") or "speichern")
    im_formular = str(form.get("formular") or "") == "1"

    # „Instanz hinzufügen" haengt nur eine leere Zeile an - kein Schreiben.
    if aktion == "hinzufuegen":
        if len(roh) < INSTANZEN_MAX:
            neu_nr = max([z.get("__nr") or 0 for z in roh] + [0]) + 1
            roh.append(dict({feld: "" for feld in keys}, __nr=neu_nr))
        else:
            return _seite_instanzen(
                request, name, roh,
                msg_fehler=i18n.t("einrichtung.instanz_max",
                                  n=INSTANZEN_MAX))
        return _seite_instanzen(request, name, roh)

    zeilen = _zeilen_effektiv(name, roh)

    # Entfernen: Zeile weg, Rest rueckt nach, sofort schreiben.
    if aktion.startswith("entfernen_"):
        try:
            weg = int(aktion.split("_", 1)[1])
        except ValueError:
            weg = 0
        if 1 <= weg <= len(roh):
            roh.pop(weg - 1)
        rest = [werte for werte, gefuellt in _zeilen_effektiv(name, roh)
                if gefuellt]
        try:
            _instanzen_schreiben(name, rest)
        except Exception as e:
            return _seite_instanzen(
                request, name, roh,
                msg_fehler=f"nicht gespeichert ({type(e).__name__})")
        schritte = dict(laden().get("schritte") or {})
        schritte["quellen"] = True
        speichern({"schritte": schritte})
        return _weiter("quelle-" + name,
                       ok=i18n.t("einrichtung.instanz_entfernt", n=len(rest)),
                       formular=im_formular)

    # Prüfen: nur die eine Zeile, Ergebnis an der Zeile, nichts speichern.
    if aktion.startswith("pruefen_"):
        try:
            nr = int(aktion.split("_", 1)[1])
        except ValueError:
            nr = 0
        if 1 <= nr <= len(zeilen) and zeilen[nr - 1][1]:
            ok, satz = _zeile_pruefen(name, zeilen[nr - 1][0])
            return _seite_instanzen(request, name, roh,
                                    ergebnis=(nr, ok, satz))
        return _seite_instanzen(
            request, name, roh,
            msg_fehler=i18n.t("einrichtung.instanz_leer"))

    # Speichern: alle gefuellten Zeilen pruefen. Ein Fehler haelt alles
    # zurueck - der bisherige Stand bleibt unangetastet.
    belegt = [(nr, werte) for nr, (werte, gefuellt) in enumerate(zeilen, 1)
              if gefuellt]
    fehler = {}
    for nr, werte in belegt:
        ok, satz = _zeile_pruefen(name, werte)
        if not ok:
            fehler[nr] = satz
    if fehler:
        return _seite_instanzen(
            request, name, roh, fehler=fehler,
            msg_fehler=i18n.t("einrichtung.instanz_fehler", n=len(fehler)))
    try:
        _instanzen_schreiben(name, [werte for _nr, werte in belegt])
    except Exception as e:
        return _seite_instanzen(
            request, name, roh,
            msg_fehler=f"nicht gespeichert ({type(e).__name__})")
    schritte = dict(laden().get("schritte") or {})
    schritte["quellen"] = True
    speichern({"schritte": schritte})
    return _weiter("quelle-" + name,
                   ok=i18n.t("einrichtung.instanz_gespeichert", n=len(belegt)),
                   formular=im_formular)


def _weiter(anker, ok=None, fehler=None, formular=False):
    fragen = []
    if ok:
        fragen.append("ok=" + urllib.parse.quote(ok[:200]))
    elif fehler:
        fragen.append("fehler=" + urllib.parse.quote(fehler[:200]))
    if formular:
        fragen.append("formular=1")
    ziel = "/einrichtung"
    if fragen:
        ziel += "?" + "&".join(fragen)
    return RedirectResponse(ziel + "#" + anker, status_code=303)


@router.get("/einrichtung", response_class=HTMLResponse)
def seite(request: Request, erneut: int = 0, formular: int = 0):
    """: mit Modell ist der Assistent der Einstieg - per 303.


    Kein Zwischenschirm, kein Link. `?formular=1` bleibt das Formular.
    """
    if not formular:
        # Der Assistent ist kein Einstieg mehr. Nach der Installation

        # werden die Quellen auf /sources eingerichtet; das Formular bleibt
        # unter ?formular=1 erreichbar (Mehrfach-Instanzen, Netze, Scanner).
        return RedirectResponse("/sources", status_code=303)
    return _seite(request)


@router.post("/einrichtung/schritt/willkommen")
def schritt_willkommen():
    st = status()
    if not st["os"]:
        return _weiter("willkommen", fehler="OpenSearch antwortet nicht - "
                       "ohne Speicher geht es nicht weiter.")
    schritte = dict(laden().get("schritte") or {})
    schritte["willkommen"] = True
    speichern({"schritte": schritte})
    return _weiter("quellen", ok="Willkommen erledigt.")


@router.post("/einrichtung/schritt/quellen")
def schritt_quellen_skip():
    schritte = dict(laden().get("schritte") or {})
    schritte["quellen"] = "uebersprungen"
    speichern({"schritte": schritte})
    return _weiter("netze", ok="Ohne Quellen weiter - du kannst sie später "
                               "nachholen.")


@router.post("/einrichtung/quelle/{name}")
async def quelle(name: str, request: Request):
    if name not in QUELLEN_KEYS:
        return _weiter("quellen", fehler="Unbekannte Quelle.")
    form = await request.form()
    im_formular = str(form.get("formular") or "") == "1"
    # „Quelle hinzufuegen" im Fenster heisst ANHAENGEN, nicht

    # ueberschreiben. Sonst ersetzt die zweite AdGuard-Instanz die erste.
    als_neu = str(form.get("als_neu") or "") == "1"
    gespeichert = quellen_lesen()
    keys = QUELLEN_KEYS[name]

    # mehrzeilige Karten (AdGuard, Pi-hole, Proxmox) haben eigene

    # Feldnamen (`url_1`, `pass_2`, ...). Einzeiler bleiben unveraendert.
    if name in INSTANZEN and _hat_instanzfelder(form):
        return _quelle_instanzen(name, form, request)

    # Zugangsdaten loeschen - leere Felder bedeuten sonst

    # weiterhin „unveraendert".
    loeschen = [x.strip() for x in
                str(form.get("loeschen") or "").split(",") if x.strip()]
    if loeschen:
        quellen_loeschen([keys[f] for f in loeschen if f in keys])
        return _weiter("quellen", ok="Zugangsdaten gelöscht.")

    def wert(feld):
        roh = str(form.get(feld) or "").strip()
        if roh:
            return roh
        return gespeichert.get(keys.get(feld), "")

    werte = {}
    for feld, key in keys.items():
        werte[feld] = wert(feld)
    # Schema fuer ALLE Quellen mit URL, nicht nur Pi-hole.

    if "url" in keys and name != "ssh":
        werte["url"] = mit_schema(werte.get("url"))
    # Ein Eintrag in QUELLEN_KEYS ohne Pruefung darf kein 500 geben.

    # Vorher: KeyError 'cloudflare' -> "Internal Server Error" im Formular.
    pruefung = PRUEFUNGEN.get(name)
    if pruefung is None:
        return _quelle_formular(
            request, name, werte,
            fehler=f"Für {name} gibt es noch keine Prüfung - gespeichert "
                   f"wurde nichts.")
    ok, satz = pruefung(werte)
    # Aus dem Anlege-Fenster kommt ein Rueckweg mit. Dann nie die

    # grosse Einrichtungsseite zeigen, sondern im Fenster bleiben.
    zurueck = str(form.get("zurueck") or "").strip()
    if not zurueck.startswith("/sources"):
        zurueck = ""
    if zurueck:
        ziel = f"/sources/neu/fenster?name={name}"
        if not ok:
            return RedirectResponse(
                ziel + "&fehler=" + urllib.parse.quote(satz[:200]),
                status_code=303)
        if str(form.get("aktion") or "") == "pruefen":
            return RedirectResponse(
                ziel + "&ok=" + urllib.parse.quote(satz[:200]),
                status_code=303)
    # Verbindung ist die halbe Pruefung. Ob Daten ankommen, fragt

    # dieselbe Messung wie die Quellenleiste.
    stand = datenstand(name)
    zustand = "ok"
    if ok and stand.get("messbar") and not stand.get("fehlt") \
            and not stand.get("frisch"):
        zustand = "keine_daten"
        satz = (f"{satz} - gespeichert, aber noch keine Daten in den "
                f"letzten 10 Minuten. Nach einer Minute erneut prüfen.")
    pruefung_merken(name, ok, satz, zustand=zustand if ok else "abgelehnt")
    if not ok:
        return _quelle_formular(request, name, werte, fehler=satz)
    if str(form.get("aktion") or "") == "pruefen":
        return _quelle_formular(
            request, name, werte,
            ok=(f"Verbindung steht: {satz}" if zustand == "ok" else satz))
    if als_neu and name in INSTANZEN:
        vorhanden = []
        for z in _instanzen_zustand(name):
            zeile = {f: _instanz_wert(gespeichert, k, z["nr"])
                     for f, k in keys.items()}
            if any(zeile.values()):
                vorhanden.append(zeile)
        vorhanden.append(werte)
        if len(vorhanden) > INSTANZEN_MAX:
            return _quelle_formular(
                request, name, werte,
                fehler=f"Mehr als {INSTANZEN_MAX} Instanzen gehen nicht.")
        try:
            _instanzen_schreiben(name, vorhanden)
        except Exception as e:
            return _quelle_formular(
                request, name, werte,
                fehler=f"nicht gespeichert ({type(e).__name__})")
        schritte = dict(laden().get("schritte") or {})
        schritte["quellen"] = True
        speichern({"schritte": schritte})
        if zurueck:
            trenner = "&" if "?" in zurueck else "?"
            return RedirectResponse(
                zurueck + trenner + "ok=" + urllib.parse.quote(
                    f"{name} als Instanz {len(vorhanden)} gespeichert - {satz}"[:200]),
                status_code=303)

    schreiben = {keys[f]: werte[f] for f in keys if werte.get(f)}
    # leerer Benutzer heisst „admin" - auch in der Datei, sonst

    # meldet sich der Sammler ohne Benutzer an.
    if name == "unifi" and "user" in keys and not schreiben.get(keys["user"]):
        schreiben[keys["user"]] = "admin"
        werte["user"] = "admin"
    # GEMESSEN - hier stand `if name == "pihole":...mit_pihole()`.

    # Wer AdGuard speicherte, schrieb sich also NICHT `adguard`; und der
    # alte Helfer haette immer `pihole` eingetragen. Die Liste kannte nur
    # eine Quelle, und AdGuard wurde nie abgefragt.
    #
    # Jetzt ergaenzt sich die gespeicherte Quelle selbst.
    if name in ("pihole", "adguard"):
        schreiben["DNS_QUELLEN"] = dns_quellen_mit(name)
    try:
        quellen_schreiben(schreiben)
    except Exception as e:
        return _quelle_formular(
            request, name, werte,
            fehler=f"nicht gespeichert ({type(e).__name__})")
    schritte = dict(laden().get("schritte") or {})
    schritte["quellen"] = True
    speichern({"schritte": schritte})
    hinweis = ""
    # der Anstoss steckt in quellen_schreiben, damit er auch auf

    # der Quellenseite und im Assistenten wirkt.
    hinweis += (" Sammler angestossen - der erste Lauf braucht ein bis "
                "drei Minuten, dann stehen die Assets im Bestand.")
    # Speichern heisst uebernehmen - der Poller laeuft im

    # Discovery-Container im 300-s-Takt; hier wird sofort geschrieben.
    if name == "unifi" and ok:
        ueber = unifi_uebernehmen(werte.get("url"), werte.get("user"),
                                  werte.get("pass"), werte.get("site"))
        if ueber.get("fehler"):
            hinweis += (" Übernahme in den Bestand: "
                        + ueber["fehler"] + ".")
        else:
            hinweis += (f" {ueber['angelegt']} Asset(s) angelegt, "
                        f"{ueber['getroffen']} vorhandene ergänzt.")
    if name == "pihole":
        hinweis = (" DNS-Abfragen laufen ab jetzt über die Quelle pihole - "
                   "die ersten Zeilen erscheinen nach etwa einer Minute.")
    # Aus dem Fenster auf der Quellenseite kommt ein Ziel mit.

    # Nur eigene Quellenseiten, nie eine fremde Adresse.
    if zurueck:
        trenner = "&" if "?" in zurueck else "?"
        return RedirectResponse(
            zurueck + trenner + "ok=" + urllib.parse.quote(
                f"{name} gespeichert - {satz}"[:200]), status_code=303)
    weiter = str(form.get("weiter") or "")
    if weiter.startswith("/sources/quelle/"):
        trenner = "&" if "?" in weiter else "?"
        return RedirectResponse(
            weiter + trenner + "ok=" + urllib.parse.quote(
                f"Zugangsdaten gespeichert - {satz}") + "#zugang",
            status_code=303)
    return _weiter("quelle-" + name,
                   ok=f"gespeichert - {satz}{hinweis}", formular=im_formular)


@router.post("/einrichtung/netze")
async def netze(request: Request):
    form = await request.form()
    im_formular = str(form.get("formular") or "") == "1"
    roh = str(form.get("netze") or "")
    teile = re.split(r"[\s,;]+", roh.strip())
    sauber, falsch = [], []
    for t in teile:
        if not t:
            continue
        n = _netz(t)
        if n is None:
            falsch.append(t)
        else:
            sauber.append(n)
    if falsch:
        return _weiter("netze", fehler="Kein gültiges Netz: "
                       + ", ".join(falsch[:5]), formular=im_formular)
    iot = str(form.get("iot") or "").strip()
    if iot:
        n = _netz(iot)
        if n is None:
            return _weiter("netze", fehler="IoT-Netz ist kein gültiges Netz.",
                           formular=im_formular)
        iot = str(n)
    speichern({"netze": [str(n) for n in sauber], "iot": iot})
    try:
        anzahl, uebersprungen = erlaubnis_hinzufuegen(sauber)
        quellen_schreiben({"IOT_NETZ": iot} if iot else {})
    except Exception as e:
        return _weiter("netze",
                       fehler=f"Netze gemerkt, Scanner-Liste nicht "
                              f"geschrieben ({type(e).__name__})",
                       formular=im_formular)
    if str(form.get("station_weiter") or "") == "1":
        naechste_station()
    satz = f"{len(sauber)} Netze gemerkt, {anzahl} neu für den Scanner."
    if uebersprungen:
        satz += " Gesperrt (deny): " + ", ".join(uebersprungen[:4])
    return _weiter("netze", ok=satz, formular=im_formular)


@router.post("/einrichtung/geraet")
def geraet():
    st = agent_status()
    if st["anzahl"]:
        return _weiter("geraet", ok=f"{st['anzahl']} Geräte melden sich "
                                    f"mit Agent.")
    return _weiter("geraet", fehler="Noch kein Gerät gemeldet - Befehl auf "
                                    "einem Rechner ausführen und erneut prüfen.")


def discovery_anfordern():
    """Flagge für ndr-discovery: die Schleife nimmt sie innerhalb von 5 s an."""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(os.path.join(DATA_DIR, "discovery.jetzt"), "w",
                  encoding="utf-8") as f:
            f.write(str(int(time.time())))
        return True
    except OSError:
        return False


@router.post("/einrichtung/discovery")
def discovery_start():
    if not discovery_anfordern():
        return _weiter("fertig", fehler="Discovery-Start war nicht möglich.")
    return _weiter("fertig", ok="Discovery wird angestoßen - die Zahlen "
                               "aktualisieren sich in ein paar Sekunden.")


@router.post("/einrichtung/fertig")
def fertig_setzen():
    schritte = dict(laden().get("schritte") or {})
    schritte["fertig"] = True
    speichern({"fertig": True, "erneut": False, "station": 5, "schritte": schritte})
    return RedirectResponse("/", status_code=303)


@router.post("/einrichtung/erneut")
def erneut():
    # wirklich von vorn beginnen, nicht mitten im alten Zustand.

    speichern({"fertig": False, "erneut": True, "station": 1,
               "frage": "", "antwort": "", "auswahl": [], "vorschlag": None,
               "modell_fehler": "", "schritte": {}})
    return RedirectResponse("/einrichtung", status_code=303)
