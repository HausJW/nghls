# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cloudflare als externe Quelle - Token eintragen, pruefen, speichern.


Der Token wird **nie** zurueckgegeben. Was die Seite zeigt, ist nur: eingerichtet
oder nicht, Konto, Zone, Zeitpunkt der letzten Aenderung.

Geschrieben wird `config/quellen.env` (0600/0640, Eigentuemer 10001), dieselbe
Datei, die der Connector liest. Nach dem Speichern ist die Quelle ohne Neustart
aktiv - der Dienst sieht alle zwei Minuten nach.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, Form
from fastapi.responses import RedirectResponse

router = APIRouter()

CONFIG = os.getenv("QUELLEN_ENV", "/app/config/quellen.env")
EIGENTUEMER = int(os.getenv("QUELLEN_UID", "10001"))
API = "https://api.cloudflare.com/client/v4"


def _lies():
    werte = {}
    try:
        with open(CONFIG, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    except OSError:
        pass
    return werte


# Damit ein fehlgeschlagener Versuch nicht zum Neutippen zwingt: der zuletzt
# eingetippte Wert bleibt zehn Minuten im Speicher und wird nur in das Formular
# zurueckgeschrieben. Nach Erfolg oder Ablauf ist er weg. Nie im Protokoll.
_LETZTER = {"ts": 0.0, "token": "", "satz": "", "ok": False}
GEDULD = 600


def _merke(token, ergebnis):
    _LETZTER.update({"ts": time.time(), "token": token,
                     "satz": ergebnis.get("satz", ""), "ok": bool(ergebnis.get("ok"))})


def zustand():
    """Was die Seite anzeigen darf - ohne den gespeicherten Token."""
    werte = _lies()
    stand = None
    try:
        stand = time.strftime("%d.%m. %H:%M", time.localtime(os.path.getmtime(CONFIG)))
    except OSError:
        pass
    frisch = (time.time() - _LETZTER["ts"]) < GEDULD and _LETZTER["token"]
    return {"eingerichtet": bool(werte.get("CLOUDFLARE_TOKEN")),
            "account": werte.get("CLOUDFLARE_ACCOUNT", ""),
            "zone": werte.get("CLOUDFLARE_ZONE", ""),
            "stand": stand,
            "token": _LETZTER["token"] if frisch else "",
            "hinweis": _LETZTER["satz"] if frisch else "",
            "hinweis_ok": bool(_LETZTER["ok"])}


def _api(pfad, token, koerper=None):
    daten = json.dumps(koerper).encode() if koerper is not None else None
    anfrage = urllib.request.Request(
        API + pfad, data=daten,
        method="POST" if koerper is not None else "GET",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(anfrage, timeout=25) as antwort:
            return antwort.status, json.loads(antwort.read().decode() or "{}")
    except urllib.error.HTTPError as fehler:
        try:
            return fehler.code, json.loads(fehler.read().decode() or "{}")
        except Exception:
            return fehler.code, {}
    except Exception as fehler:
        return 0, {"fehler": str(fehler)}


def _fehler(status, daten):
    codes = {e.get("code") for e in (daten.get("errors") or []) if isinstance(e, dict)}
    if status in (400, 401) and (codes & {6003, 6103, 9106, 9109, 10000}):
        return "Token ungueltig oder abgelaufen - neu kopieren?"
    if status == 401:
        return "Token abgelehnt (401) - neu erzeugen?"
    if status == 403:
        return "Es fehlt ein Recht - Zone/DNS/Read, Analytics/Read oder Tunnel/Read"
    if status == 429:
        return "Zu viele Anfragen - bitte eine Minute warten"
    if status == 0:
        return "Cloudflare nicht erreichbar: " + str(daten.get("fehler", ""))[:100]
    return f"Cloudflare antwortet {status}"


def pruefe(token, account="", zone=""):
    """Ein Aufruf, ein Ergebnis. Gibt dict zurueck:

    {"gueltig": bool,  Token selbst angenommen?
     "ok": bool,       alle Teile da?
     "satz": str,      ein Satz fuer den Menschen
     "teile": {...}}   dns/tunnel/analytics je True/False
    """
    if not token:
        return {"gueltig": False, "ok": False, "satz": "Kein Token eingegeben", "teile": {}}
    # Der Global API Key (cfk_... oder 37 Hex-Zeichen) geht nicht als Bearer-Token.
    if token.startswith("cfk_") or (len(token) == 37 and all(c in "0123456789abcdef" for c in token.lower())):
        return {"gueltig": False, "ok": False, "teile": {},
                "satz": ("Das ist der Global API Key - der funktioniert hier nicht. "
                         "Bitte einen API Token anlegen (My Profile -> API Tokens -> Create Token).")}

    status, daten = _api("/user/tokens/verify", token)
    if status != 200 or not daten.get("success"):
        return {"gueltig": False, "ok": False, "teile": {}, "satz": _fehler(status, daten)}

    status, zonen = _api("/zones?per_page=50", token)
    if status != 200:
        return {"gueltig": True, "ok": False, "teile": {}, "satz": _fehler(status, zonen)}
    zonen = zonen.get("result") or []
    if not zonen:
        return {"gueltig": True, "ok": False, "teile": {},
                "satz": "Der Token sieht keine Zone - ist er auf 'alle Zonen' gesetzt?"}
    if zone:
        passend = [z for z in zonen if z.get("name") == zone]
        if not passend:
            return {"gueltig": True, "ok": False, "teile": {},
                    "satz": f"Zone {zone} ist mit diesem Token nicht sichtbar"}
        zonen = passend

    # Konto-ID aus der Zone ableiten, wenn sie nicht eingetragen wurde.
    if not account:
        account = str((zonen[0].get("account") or {}).get("id") or "")

    teile = {"dns": False, "tunnel": None, "analytics": False}
    probleme = []
    records = 0
    for z in zonen:
        st, d = _api(f"/zones/{z['id']}/dns_records?per_page=100", token)
        if st == 200:
            teile["dns"] = True
            records += len(d.get("result") or [])
        else:
            probleme.append("DNS: " + _fehler(st, d))

    tunnel_satz = "kein Konto angegeben"
    if account:
        st, d = _api(f"/accounts/{account}/cfd_tunnel?is_deleted=false", token)
        if st == 200:
            tunnels = d.get("result") or []
            ingress = 0
            for t in tunnels:
                st2, d2 = _api(f"/accounts/{account}/cfd_tunnel/{t['id']}/configurations", token)
                if st2 == 200:
                    ingress += len(((d2.get("result") or {}).get("config") or {}).get("ingress") or [])
            teile["tunnel"] = True
            if tunnels:
                tunnel_satz = f"{len(tunnels)} Tunnel mit {ingress} Diensten"
            else:
                tunnel_satz = ("0 Tunnel sichtbar (0 kann auch 'kein Recht' bedeuten - "
                               "Account/Cloudflare Tunnel/Read pruefen)")
        else:
            teile["tunnel"] = False
            probleme.append("Tunnel: " + _fehler(st, d))

    frage = ('{ viewer { zones(filter:{zoneTag:"%s"}) { httpRequests1dGroups(limit:1) '
             '{ sum { requests } } } } }' % zonen[0]["id"])
    st, _d = _api("/graphql", token, {"query": frage})
    teile["analytics"] = (st == 200)

    satz = (f"Verbunden: {len(zonen)} Zone(n) ({', '.join(z['name'] for z in zonen[:3])}), "
            f"{records} DNS-Records, {tunnel_satz}, Analytics "
            f"{'verfuegbar' if teile['analytics'] else 'fehlt das Recht Analytics/Read'}")
    if probleme:
        satz += ". Teilfehler: " + " | ".join(probleme)
    return {"gueltig": True, "ok": not probleme, "satz": satz, "teile": teile}


def _schreibe(werte):
    """Atomar schreiben: temp + rename. Rechte 0640, Eigentuemer 10001."""
    bestand = _lies()
    bestand.update(werte)
    ordner = os.path.dirname(CONFIG)
    os.makedirs(ordner, exist_ok=True)
    temp = CONFIG + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        f.write("# Von der Oberflaeche geschrieben. Nicht ins Repository.\n")
        for k in sorted(bestand):
            f.write(f"{k}={bestand[k]}\n")
    os.chmod(temp, 0o640)
    os.replace(temp, CONFIG)
    try:
        os.chown(CONFIG, EIGENTUEMER, EIGENTUEMER)
    except (PermissionError, AttributeError):
        pass
    try:
        os.chmod(ordner, 0o750)
    except OSError:
        pass
    # Der Connector laeuft als uid 10001. Gehoert das Verzeichnis dem
    # Host-Benutzer (0750), kommt er nicht hinein und meldet nur
    # "Konfiguration nicht lesbar: Permission denied" - die Pruefung hier
    # (als root) war aber erfolgreich. Deshalb den Ordner mit uebergeben.
    try:
        os.chown(ordner, EIGENTUEMER, EIGENTUEMER)
    except (PermissionError, AttributeError, OSError):
        pass


def _weiter(ziel, ok, satz):
    schluessel = "ok" if ok else "fehler"
    return RedirectResponse(f"{ziel}?{schluessel}=" + urllib.parse.quote(satz[:400]) + "#cloudflare",
                            status_code=303)


@router.post("/sources/cloudflare/pruefen")
def cf_pruefen(token: str = Form(""), account: str = Form(""), zone: str = Form("")):
    """Nur pruefen, nichts speichern."""
    token = (token or "").strip() or _lies().get("CLOUDFLARE_TOKEN", "")
    erg = pruefe(token, (account or "").strip(), (zone or "").strip())
    _merke(token, erg)
    print(f"[cloudflare] pruefen gueltig={erg['gueltig']} ok={erg['ok']} {erg['satz'][:160]}", flush=True)
    return _weiter("/sources", erg["ok"], erg["satz"])


@router.post("/sources/cloudflare/speichern")
def cf_speichern(token: str = Form(""), account: str = Form(""), zone: str = Form("")):
    """Pruefen, dann schreiben.

    Ein Token, den Cloudflare nicht annimmt, wird nicht gespeichert. Fehlt nur ein
    Recht (z. B. DNS), wird gespeichert und der fehlende Teil benannt - sonst
    blockiert eine vergessene Berechtigung die ganze Quelle.
    """
    token = (token or "").strip() or _lies().get("CLOUDFLARE_TOKEN", "")
    account = (account or "").strip()
    zone = (zone or "").strip()
    erg = pruefe(token, account, zone)
    if not erg["gueltig"]:
        _merke(token, erg)
        print(f"[cloudflare] speichern abgelehnt {erg['satz'][:160]}", flush=True)
        return _weiter("/sources", False, "Nicht gespeichert: " + erg["satz"])
    werte = {"CLOUDFLARE_TOKEN": token}
    if account:
        werte["CLOUDFLARE_ACCOUNT"] = account
    if zone:
        werte["CLOUDFLARE_ZONE"] = zone
    try:
        _schreibe(werte)
    except OSError as fehler:
        _merke(token, erg)
        return _weiter("/sources", False, f"Nicht gespeichert: {fehler.strerror or fehler}")
    _LETZTER.update({"ts": 0.0, "token": ""})
    print(f"[cloudflare] gespeichert ok={erg['ok']} {erg['satz'][:160]}", flush=True)
    if not erg["ok"]:
        return _weiter("/sources", True, "Gespeichert, aber eingeschraenkt: " + erg["satz"])
    return _weiter("/sources", True, "Gespeichert. " + erg["satz"])
