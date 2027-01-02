# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Anmeldung - ein Konto, Sitzung im Cookie, kein Paket.


Passwort: `hashlib.scrypt` (Standardbibliothek), Datei `data/anmeldung.json`,
Rechte 0600. Sitzung: `benutzer|ablauf|signatur`, HMAC-SHA256 mit einem
Geheimnis aus `NGHLS_SESSION_SECRET` oder `data/sitzung.secret` (beim ersten
Start erzeugt). Kein Standardpasswort im Code.

Geschützt wird alles ausser `/login`, `/setup` (nur solange nichts
eingerichtet ist), `/static/*` und `/healthz`.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import i18n

COOKIE = "nghls_sitzung"
router = APIRouter()
templates = None

DATA_DIR = os.getenv("NGHLS_DATA_DIR", "data")
ANMELDUNG_DATEI = os.path.join(DATA_DIR, "anmeldung.json")
SECRET_DATEI = os.path.join(DATA_DIR, "sitzung.secret")

FENSTER_S = 15 * 60      # Messfenster für Fehlversuche
MAX_VERSUCHE = 5
SCRYPT = {"n": 16384, "r": 8, "p": 1}

_fehler = {}             # Quell-IP -> [Zeitpunkte] - Absicht: nur im Speicher


def init(tpl):
    global templates
    templates = tpl


# ---------------------------------------------------------------- Konfiguration
def pflicht():
    """True = ohne Anmeldung geht nichts. Nur `false` schaltet sie bewusst ab."""
    roh = str(os.getenv("NGHLS_ANMELDUNG_PFLICHT", "true")).strip().lower()
    return roh not in ("0", "false", "nein", "off", "no")


def sitzung_stunden():
    try:
        return max(1, int(os.getenv("NGHLS_SITZUNG_STUNDEN", "12")))
    except (TypeError, ValueError):
        return 12


def eingerichtet():
    return os.path.isfile(ANMELDUNG_DATEI)


# ---------------------------------------------------------------- Passwort
def _scrypt(passwort, salz, n, r, p, laenge):
    return hashlib.scrypt(passwort.encode("utf-8"), salt=salz, n=n, r=r, p=p,
                          dklen=laenge, maxmem=64 * 1024 * 1024)


def passwort_satz(passwort):
    salz = secrets.token_bytes(16)
    h = _scrypt(passwort, salz, SCRYPT["n"], SCRYPT["r"], SCRYPT["p"], 64)
    return salz.hex(), h.hex()


def pruefe_passwort(passwort, daten):
    """Vergleich in konstanter Zeit. Kaputte Datei -> False, nie Absturz."""
    try:
        salz = bytes.fromhex(daten["salz"])
        erwartet = bytes.fromhex(daten["hash"])
        h = _scrypt(passwort, salz, int(daten.get("n", SCRYPT["n"])),
                    int(daten.get("r", SCRYPT["r"])),
                    int(daten.get("p", SCRYPT["p"])), len(erwartet))
    except (KeyError, TypeError, ValueError, MemoryError):
        return False
    return hmac.compare_digest(h, erwartet)


def lade_anmeldung():
    try:
        with open(ANMELDUNG_DATEI, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def einrichten(passwort):
    """Datei anlegen - nur einmal. Rueckgabe (ok, fehlertext)."""
    if eingerichtet():
        return False, i18n.t("setup.err_exists")
    if len(passwort) < 6:
        return False, i18n.t("setup.err_short")
    salz, h = passwort_satz(passwort)
    doc = {"benutzer": "admin", "salz": salz, "hash": h,
           "n": SCRYPT["n"], "r": SCRYPT["r"], "p": SCRYPT["p"],
           "angelegt": datetime.now(timezone.utc).isoformat()}
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        fd = os.open(ANMELDUNG_DATEI,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False, i18n.t("setup.err_exists")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    return True, None


def passwort_aendern(alt, neu, neu2):
    """: Passwort des angemeldeten Benutzers aendern.


    GEMESSEN - es gab keinen Weg, ein Passwort zu aendern. Wer es vergass,
    kam nur wieder hinein, indem er data/anmeldung.json von Hand loeschte.

    Rueckgabe (ok, fehlertext). Kein Wert wird geloggt oder ausgegeben.
    """
    daten = lade_anmeldung() or {}
    if not daten:
        return False, "noch nicht eingerichtet"
    if not pruefe_passwort(alt, daten):
        return False, "das alte Passwort stimmt nicht"
    if len(neu or "") < 6:
        return False, "das neue Passwort braucht mindestens 6 Zeichen"
    if neu != neu2:
        return False, "die neuen Eingaben stimmen nicht ueberein"
    if neu == alt:
        return False, "das neue Passwort ist das alte"

    salz, h = passwort_satz(neu)
    doc = dict(daten)
    doc.update({"salz": salz, "hash": h,
                "n": SCRYPT["n"], "r": SCRYPT["r"], "p": SCRYPT["p"],
                "geaendert": datetime.now(timezone.utc).isoformat()})
    ordner = os.path.dirname(ANMELDUNG_DATEI) or "."
    os.makedirs(ordner, exist_ok=True)
    # Sicherung daneben - wer das alte Passwort wieder braucht.

    stempel = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    try:
        import shutil as _sh
        _sh.copy2(ANMELDUNG_DATEI, ANMELDUNG_DATEI + ".alt-" + stempel)
    except OSError:
        pass
    tmp = ANMELDUNG_DATEI + ".neu"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        os.replace(tmp, ANMELDUNG_DATEI)
        os.chmod(ANMELDUNG_DATEI, 0o600)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False, f"nicht schreibbar ({type(e).__name__})"
    return True, None


# ---------------------------------------------------------------- Sitzung
# GEMESSEN - `.117` hatte `NGHLS_SESSION_SECRET` mit Laenge 0. Der

# Dienst signiert dann mit `data/sitzung.secret` - und wenn die Datei im
# Container nicht erreichbar ist, mit einem bei JEDEM START neuen Wert.
# Folge: nach jedem Neustart (also nach jedem Update) ist jede Sitzung
# ungueltig. Der Nutzer sieht "ich bin wieder rausgeflogen" und sucht den
# Fehler beim Passwort.
#
# Einmal gesagt, nicht bei jedem Aufruf.
_SITZUNG_GEMELDET = {"fehlt": False}


def sitzungsschluessel_zustand():
    """: (gesetzt, quelle) - nie den Wert.


    Quelle ist "Umgebung" (NGHLS_SESSION_SECRET) oder "Datei"
    (data/sitzung.secret). Fuer die Systemseite: "gesetzt / nicht gesetzt".
    """
    wert = str(os.getenv("NGHLS_SESSION_SECRET", "")).strip()
    if len(wert) >= 32:
        return True, "Umgebung"
    try:
        if os.path.isfile(SECRET_DATEI):
            with open(SECRET_DATEI, "rb") as f:
                if len(f.read().strip()) >= 32:
                    return True, "Datei"
    except OSError:
        pass
    return False, ""


def _geheimnis():
    """NGHLS_SESSION_SECRET, sonst data/sitzung.secret (einmal erzeugt)."""
    wert = str(os.getenv("NGHLS_SESSION_SECRET", "")).strip()
    if len(wert) >= 32:
        return wert.encode("utf-8")
    if wert and not _SITZUNG_GEMELDET["fehlt"]:
        # kuerzer als 32 Zeichen ist kein brauchbarer Schluessel.

        print("[sitzung] WARNUNG: NGHLS_SESSION_SECRET ist zu kurz "
              f"({len(wert)} Zeichen) - Sitzungen enden beim Neustart. "
              "Behebung: ./werkzeuge/... bzw. install.sh erzeugt ihn.",
              flush=True)
        _SITZUNG_GEMELDET["fehlt"] = True
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.isfile(SECRET_DATEI):
        with open(SECRET_DATEI, "rb") as f:
            return f.read().strip()
    # hier entsteht ein NEUER Wert - also ist der Schluessel nicht

    # gesetzt, und Sitzungen enden beim Neustart. Einmal sagen.
    if not _SITZUNG_GEMELDET["fehlt"]:
        print("[sitzung] WARNUNG: kein Sitzungsschluessel - Sitzungen enden "
              "beim Neustart. install.sh erzeugt NGHLS_SESSION_SECRET in "
              ".env.", flush=True)
        _SITZUNG_GEMELDET["fehlt"] = True
    neu = secrets.token_hex(32).encode("utf-8")
    try:
        fd = os.open(SECRET_DATEI, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(SECRET_DATEI, "rb") as f:
            return f.read().strip()
    with os.fdopen(fd, "wb") as f:
        f.write(neu)
    return neu


def _stempel():
    """: Fingerabdruck des Passwortdatensatzes.


    Aendert sich Salz oder Hash, werden ALLE Sitzungen ungueltig - auch
    nach einem Zuruecksetzen ohne alte Anmeldung.
    """
    daten = lade_anmeldung() or {}
    if not daten:
        return ""
    roh = f"{daten.get('salz')}|{daten.get('hash')}"
    return hashlib.sha256(roh.encode("utf-8")).hexdigest()[:16]


def sitzung_token(benutzer, ablauf=None):
    if ablauf is None:
        ablauf = int(time.time()) + sitzung_stunden() * 3600
    roh = f"{benutzer}|{int(ablauf)}|{_stempel()}"
    sig = hmac.new(_geheimnis(), roh.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{roh}|{sig}"


def sitzung_lesen(token):
    """Gibt den Benutzer zurueck oder None. Abgelaufen/verfaelscht -> None."""
    if not token:
        return None
    teile = str(token).split("|")
    if len(teile) != 4:
        return None
    benutzer, ablauf, stempel, sig = teile
    if stempel != _stempel():
        return None
    roh = f"{benutzer}|{ablauf}|{stempel}"
    erwartet = hmac.new(_geheimnis(), roh.encode("utf-8"),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, erwartet):
        return None
    try:
        wenn = int(ablauf)
    except (TypeError, ValueError):
        return None
    if wenn < int(time.time()):
        return None
    daten = lade_anmeldung()
    if not daten or daten.get("benutzer") != benutzer:
        return None
    return benutzer


def benutzer_aus_cookie(request):
    return sitzung_lesen(request.cookies.get(COOKIE))


def _ueber_https(request):
    return (str(request.headers.get("x-forwarded-proto", "")).lower() == "https"
            or request.url.scheme == "https")


def cookie_setzen(antwort, request, benutzer):
    """Gleitende Sitzung: jede Anfrage bekommt ein frisches Ablaufdatum."""
    antwort.set_cookie(COOKIE, sitzung_token(benutzer),
                       max_age=sitzung_stunden() * 3600,
                       httponly=True, samesite="lax", path="/",
                       secure=_ueber_https(request))


# ---------------------------------------------------------------- Fehlversuche
def _norm_ip(wert):
    """Gueltige Adresse (IPv4-mapped IPv6 -> IPv4) oder ""."""
    try:
        a = ipaddress.ip_address(str(wert or "").strip())
        if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
            a = a.ipv4_mapped
        return str(a)
    except ValueError:
        return ""


def _vertrauensproxy(ip):
    """Nur konfigurierte Proxys (Vorgabe: lokaler Proxy) duerfen XFF setzen."""
    roh = os.getenv("NGHLS_TRUSTED_PROXIES", "127.0.0.1,::1")
    netze = ["127.0.0.0/8", "::1/128"]       # lokal immer vertrauenswuerdig
    for teil in str(roh or "").split(","):
        teil = teil.strip()
        if not teil:
            continue
        try:
            netze.append(str(ipaddress.ip_network(teil, strict=False)))
        except ValueError:
            continue
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n, strict=False) for n in netze)


def quell_ip(request):
    """Echte Gegenstelle - XFF nur, wenn sie von einem vertrauten Proxy kommt.

    Ohne diese Pruefung konnte jeder mit einem gefaelschten
    X-Forwarded-For die Fehlversuchssperre umgehen (jede Anfrage eine neue
    "Quell-IP"). Von rechts lesen: der erste nicht vertraute Eintrag ist der
    Client, alles links davon kann der Angreifer selbst geschickt haben.
    """
    peer = _norm_ip(getattr(getattr(request, "client", None), "host", ""))
    if not peer:
        return "?"
    if not _vertrauensproxy(peer):
        return peer
    for teil in reversed(str(request.headers.get("x-forwarded-for", "")).split(",")):
        kandidat = _norm_ip(teil)
        if not kandidat:
            continue
        if not _vertrauensproxy(kandidat):
            return kandidat
    return peer


def gesperrt(ip):
    jetzt = time.time()
    liste = [t for t in _fehler.get(ip, []) if jetzt - t < FENSTER_S]
    if liste:
        _fehler[ip] = liste
    else:
        _fehler.pop(ip, None)
    return len(liste) >= MAX_VERSUCHE


def fehlversuch(ip):
    _fehler.setdefault(ip, []).append(time.time())


def erfolg(ip):
    _fehler.pop(ip, None)


# ---------------------------------------------------------------- Wächter
# Der Download prueft selbst und antwortet mit einer Fehlerseite

# statt mit einem Sprung auf /login.
# Die Rücksetzseite muss ohne Sitzung erreichbar sein - sonst

# schickt die Wache genau die Leute auf /login, die ihr Passwort
# vergessen haben. GEMESSEN: /passwort-vergessen -> 302 /login.
FREI = ("/login", "/setup", "/passwort-vergessen", "/healthz",
        "/api/version", "/agent/download", "/manifest.webmanifest", "/sw.js")


async def wache(request: Request, call_next):
    """Ohne Sitzung: Seiten 302 auf /login, /api/* 401 mit JSON."""
    if not pflicht():
        request.state.anmeldung_aus = True
        return await call_next(request)
    pfad = request.url.path
    if pfad in FREI or pfad.startswith("/static/"):
        return await call_next(request)
    benutzer = benutzer_aus_cookie(request)
    if not benutzer:
        if pfad.startswith("/api/"):
            return JSONResponse({"fehler": "nicht angemeldet"},
                                status_code=401)
        # Die Sprache aus ?lang= nicht verschlucken - sonst landet ein

        # geteilter Link immer auf der deutschen Anmeldung.
        ziel = "/login"
        if request.query_params.get("lang"):
            ziel += "?" + urlencode({"lang": request.query_params.get("lang")})
        return RedirectResponse(ziel, status_code=302)
    request.state.benutzer = benutzer
    antwort = await call_next(request)
    # Beim Abmelden nicht wieder setzen - sonst überlebt die Sitzung.
    if pfad != "/logout":
        cookie_setzen(antwort, request, benutzer)
    return antwort


# ---------------------------------------------------------------- Seiten
def _seite(name, request, status_code=200, **werte):
    daten = {"request": request}
    daten.update(werte)
    return templates.TemplateResponse(name, daten, status_code=status_code)


@router.get("/healthz")
def healthz():
    """Oeffentlich und billig: nur „Prozess antwortet"."""
    return JSONResponse({"ok": True})


CODE_DATEI = os.path.join(DATA_DIR, "passwortcode.json")
PROTOKOLL_DATEI = os.path.join(DATA_DIR, "anmeldung-protokoll.json")


def _lies_json(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _schreibe_json(pfad, doc):
    os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
    tmp = pfad + ".neu"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    os.replace(tmp, pfad)


def _code_hash(code):
    return hashlib.sha256(str(code).encode("utf-8")).hexdigest()


def protokoll(weg, ergebnis, ip=""):
    """: jeder Ruecksetzvorgang - Zeit, Weg, Ergebnis. Nie der Code."""

    eintrag = {"ts": datetime.now(timezone.utc).isoformat(),
               "weg": str(weg)[:40], "ergebnis": str(ergebnis)[:120],
               "ip": str(ip)[:60]}
    liste = _lies_json(PROTOKOLL_DATEI).get("eintraege") or []
    liste.append(eintrag)
    _schreibe_json(PROTOKOLL_DATEI, {"eintraege": liste[-100:]})
    return eintrag


def letzte_aenderung():
    liste = _lies_json(PROTOKOLL_DATEI).get("eintraege") or []
    return liste[-1] if liste else None


def code_erzeugen(benutzer="admin"):
    """8-stelliger Einmalcode, 15 Minuten, einmal gueltig. Gibt den Code aus."""
    code = f"{secrets.randbelow(90000000) + 10000000:08d}"
    jetzt = datetime.now(timezone.utc)
    _schreibe_json(CODE_DATEI, {
        "benutzer": str(benutzer or "admin")[:40],
        "hash": _code_hash(code),
        "erzeugt": jetzt.isoformat(),
        "bis": (jetzt + timedelta(minutes=15)).isoformat(),
        "benutzt": False,
    })
    protokoll("einmalcode", "Code erzeugt")
    return code


def code_pruefen(code):
    d = _lies_json(CODE_DATEI)
    if not d or d.get("benutzt"):
        return False
    try:
        bis = datetime.fromisoformat(str(d.get("bis")))
    except ValueError:
        return False
    if datetime.now(timezone.utc) > bis:
        return False
    return hmac.compare_digest(str(d.get("hash") or ""), _code_hash(code))


def code_verbrauchen():
    d = _lies_json(CODE_DATEI)
    if not d:
        return
    d["benutzt"] = True
    d["benutzt_am"] = datetime.now(timezone.utc).isoformat()
    _schreibe_json(CODE_DATEI, d)


def passwort_zuruecksetzen(neu, neu2, weg="lokal", ip=""):
    """Neues Passwort ohne alte Anmeldung - nur nach lokaler Herkunft oder Code."""
    daten = lade_anmeldung() or {}
    if not daten:
        protokoll(weg, "nicht eingerichtet", ip)
        return False, "noch nicht eingerichtet"
    if len(neu or "") < 6:
        protokoll(weg, "zu kurz", ip)
        return False, "das neue Passwort braucht mindestens 6 Zeichen"
    if neu != neu2:
        protokoll(weg, "Eingaben ungleich", ip)
        return False, "die neuen Eingaben stimmen nicht ueberein"
    salz, h = passwort_satz(neu)
    doc = dict(daten)
    doc.update({"salz": salz, "hash": h,
                "n": SCRYPT["n"], "r": SCRYPT["r"], "p": SCRYPT["p"],
                "zurueckgesetzt": datetime.now(timezone.utc).isoformat()})
    _schreibe_json(ANMELDUNG_DATEI, doc)
    protokoll(weg, "geaendert", ip)
    return True, None


def _ist_lokal(request):
    """Nur die Gegenstelle zaehlt - nicht der Host-Kopf (der ist faelschbar)."""
    try:
        host = str(getattr(request.client, "host", "") or "")
    except Exception:
        return False
    return host in ("127.0.0.1", "::1")


@router.get("/login", response_class=HTMLResponse)
def login_seite(request: Request):
    if not pflicht():
        return RedirectResponse("/", status_code=302)
    if not eingerichtet():
        return RedirectResponse("/setup", status_code=302)
    if benutzer_aus_cookie(request):
        return RedirectResponse("/", status_code=302)
    return _seite("login.html", request, fehler="")


@router.post("/login")
async def login(request: Request):
    if not pflicht():
        return RedirectResponse("/", status_code=303)
    if not eingerichtet():
        return RedirectResponse("/setup", status_code=303)
    ip = quell_ip(request)
    if gesperrt(ip):
        return _seite("login.html", request,
                      fehler=i18n.t("login.too_many"),
                      status_code=429)
    form = await request.form()
    benutzer = str(form.get("benutzer") or "").strip()
    passwort = str(form.get("passwort") or "")
    daten = lade_anmeldung() or {}
    if benutzer != daten.get("benutzer") or not pruefe_passwort(passwort, daten):
        fehlversuch(ip)
        return _seite("login.html", request,
                      fehler=i18n.t("login.bad"),
                      status_code=401)
    erfolg(ip)
    try:
        import einrichtung as _e
        ziel = "/" if _e.fertig() else "/sources"
    except Exception:
        ziel = "/"
    antwort = RedirectResponse(ziel, status_code=303)
    cookie_setzen(antwort, request, benutzer)
    return antwort


@router.get("/passwort-vergessen", response_class=HTMLResponse)
def vergessen_seite(request: Request, fehler: str = ""):
    """: zwei Wege - am Geraet selbst oder per Einmalcode."""

    if not pflicht():
        return RedirectResponse("/", status_code=302)
    if not eingerichtet():
        return RedirectResponse("/setup", status_code=302)
    d = _lies_json(CODE_DATEI)
    return _seite("passwort_vergessen.html", request, lokal=_ist_lokal(request),
                  code_da=bool(d.get("bis")) and not d.get("benutzt"),
                  fehler=fehler)


@router.post("/passwort-vergessen")
async def vergessen(request: Request):
    if not pflicht():
        return RedirectResponse("/", status_code=302)
    if not eingerichtet():
        return RedirectResponse("/setup", status_code=302)
    form = await request.form()
    neu = str(form.get("passwort") or "")
    neu2 = str(form.get("passwort2") or "")
    ip = quell_ip(request)
    lokal = _ist_lokal(request)
    if lokal:
        ok, fehler = passwort_zuruecksetzen(neu, neu2, weg="lokal", ip=ip)
        if ok:
            return RedirectResponse("/login?reset=1", status_code=303)
        return _seite("passwort_vergessen.html", request, lokal=True,
                      code_da=False, fehler=fehler)
    code = str(form.get("code") or "").strip()
    if not code_pruefen(code):
        protokoll("einmalcode", "Code ungueltig", ip)
        return _seite("passwort_vergessen.html", request, lokal=False,
                      code_da=True, fehler=i18n.t("reset.err_code"),
                      status_code=400)
    ok, fehler = passwort_zuruecksetzen(neu, neu2, weg="einmalcode", ip=ip)
    if ok:
        code_verbrauchen()
        return RedirectResponse("/login?reset=1", status_code=303)
    return _seite("passwort_vergessen.html", request, lokal=False,
                  code_da=True, fehler=fehler)


@router.post("/logout")
def logout():
    antwort = RedirectResponse("/login", status_code=303)
    antwort.delete_cookie(COOKIE, path="/")
    return antwort


def install_dir():
    """: Wo liegt die Installation auf dem Rechner des Nutzers?


    Die Oberflaeche laeuft im Container und kennt den Host-Pfad nicht.
    NGHLS_INSTALL_DIR setzen, wenn er abweicht; sonst der uebliche Ort.
    """
    wert = str(os.getenv("NGHLS_INSTALL_DIR") or "").strip()
    return wert or "~/nghls"


def passwort_befehl():
    return f"sudo {install_dir()}/werkzeuge/passwort_neu.sh"


@router.get("/setup", response_class=HTMLResponse)
def setup_seite(request: Request):
    if not pflicht():
        return RedirectResponse("/", status_code=302)
    if eingerichtet():
        # GEMESSEN - hier stand "nicht gefunden" (404), und zwar

        # genau dann, wenn man die Seite braucht: das Passwort ist
        # vergessen, aber der Datensatz existiert. Der Nutzer kam nicht
        # mehr hinein und erfuhr nicht, dass es einen Weg gibt.
        #
        # Jetzt: die Seite nennt das Werkzeug. Kein stiller 404.
        return HTMLResponse(
            "<!doctype html><meta charset='utf-8'>"
            "<title>Anmeldung ist eingerichtet</title>"
            "<h1>Die Anmeldung ist bereits eingerichtet</h1>"
            "<p>Ein neues Passwort setzt du auf dem Rechner, auf dem NGHLS "
            "laeuft:</p>"
            f"<pre>{passwort_befehl()}</pre>"
            "<p>Das Werkzeug fragt zweimal, sichert den alten Datensatz "
            "und prueft das neue Passwort, bevor es fertig meldet.</p>"
            "<p><a href='/login'>Zur Anmeldung</a></p>",
            status_code=409)
    return _seite("setup.html", request, fehler="")


@router.post("/setup")
async def setup(request: Request):
    if not pflicht():
        return RedirectResponse("/", status_code=303)
    if eingerichtet():
        # GEMESSEN - der zweite stille 404. Auch der POST sagte

        # "nicht gefunden", wenn die Anmeldung schon eingerichtet war.
        # Jetzt derselbe Weg wie bei der Seite: das Werkzeug nennen.
        return RedirectResponse("/setup", status_code=303)
    form = await request.form()
    p1 = str(form.get("passwort") or "")
    p2 = str(form.get("wiederholen") or "")
    if len(p1) < 6:
        fehler = i18n.t("setup.err_short")
    elif p1 != p2:
        fehler = i18n.t("setup.err_mismatch")
    else:
        ok, fehler = einrichten(p1)
        if ok:
            # gleich angemeldet weiter in den Einrichtungsassistenten.

            antwort = RedirectResponse("/sources", status_code=303)
            cookie_setzen(antwort, request, "admin")
            return antwort
    return _seite("setup.html", request, fehler=fehler, status_code=400)
