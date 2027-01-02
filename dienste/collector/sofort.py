# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Alarme beim Eintreffen der Zeile.


Bisher entstand ein Alarm erst beim naechsten Detektor-Lauf. Das ist fuer
einen Brute-Force-Versuch zu spaet: bis der Lauf kommt, ist der Angreifer
durch. Hier wird die Zeile geprueft, sobald sie da ist.

**Kein Hintergrund-Thread.** Der Collector ist eine einfache Schleife ueber
`recvfrom`. Ein Thread wuerde Sperren brauchen; hier genuegt ein dict mit
einer deque je (Regel, Gruppe) und ein Vergleich der Zeitstempel.

Regeln stehen in `sofortregeln.yaml`, nicht im Code - damit die Tabelle
waechst, ohne dass jemand diese Datei anfassen muss.
"""
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone

REGELN_DATEI = os.environ.get(
    "SOFORTREGELN_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "sofortregeln.yaml"))
# selbst angelegte Regeln. Liegen im gemounteten data-Verzeichnis,

# damit sie ein Update ueberleben - die mitgelieferten liegen im Abbild.
EIGENE_DATEI = os.environ.get("EIGENE_REGELN", "/app/data/eigene-regeln.yaml")
VORGABE_DATEI = os.environ.get("EIGENE_VORGABE", "/app/eigene-regeln-vorgabe.yaml")
# Lokale Netznamen (z. B. fuer firewall_out_blocked). Liegt in data/ und
# wird nie exportiert; Platzhalter in den Regeln werden daraus gefuellt.
NETZNAMEN_DATEI = os.environ.get("NETZNAMEN", "/app/data/netznamen.yaml")
ALERT_INDEX = os.environ.get("ALERT_INDEX", "ndr-alerts")

# Ein Alarm schreibt auch einen Befund. Grund: die Geraeteseite liest

# `ndr-findings` (das Ereignis), nicht `ndr-alerts` (die Zusammenfassung).
# Ohne Befund feuert die Regel und die Seite zeigt trotzdem "nichts".
try:
    import findings as _findings
except Exception as _e:
    _findings = None
    print("[t76] findings nicht geladen: " + str(_e)[:100], flush=True)

# der Alarmtext ist ein Satz, kein Platzhalter. Eigene Datei, damit

# Regelnamen und Satzmuster nicht im Motor verstreut sind.
try:
    import alarmtext as _alarmtext
except Exception as _e:
    _alarmtext = None
    print("[t109] alarmtext nicht geladen: " + str(_e)[:100], flush=True)

try:
    import alarmstufen as _alarmstufen
except Exception as _e:
    _alarmstufen = None
    print("[alarmstufen] nicht geladen: " + str(_e)[:100], flush=True)
MAX_GRUPPEN = 20000       # Notbremse gegen unbegrenztes Wachstum

# Zaehler: (regel_id, gruppe) -> deque[float]
_zaehler = {}
# Gedaechtnis fuer vorgaenger-Regeln: (regel_id, gruppe) -> (anzahl, zeitpunkt)
_gedaechtnis = {}
# Ruhezeit je (Regel, Gruppe). Eine Dauerbaustelle wie die

# Reconnect-Schleife soll EINMAL melden, nicht alle 10 Minuten. Sonst
# ist der Alarm nach einem Tag Rauschen und niemand sieht ihn mehr.
_ruhe = {}
# Letzte Meldung je (Regel, Gruppe) - verhindert doppelte Alarme im
# selben Fenster, waehrend die Fehlversuchskette weiterzaehlt.
_gemeldet = {}
# T-xxx: zuletzt gemeldeter Zeit-Eimer je Ereignisregel+Gruppe. Ein
# einzelnes Ereignis soll EINMAL melden, nicht bei jeder Zeile erneut -
# auch wenn die Kennung fuer den Zeitraum sonst gleich bleibt.
_ereignis_gemeldet = {}
# T-xxx: Fehlversuchskette je (Regel, Gruppe) -> (anzahl, letzter).
# Getrennt vom kurzen Zaehlfenster: nach 5 Fehlversuchen darf ein
# einzelner Versuch 70 s spaeter die Kette nicht auf 1 zuruecksetzen,
# sonst fehlt dem Login danach der `vorgaenger`-Beleg.
_kette = {}
KETTE_S = 900.0
_sperre = threading.Lock()
_regeln = None
_regeln_mtime = 0.0


def _lies_regeln(pfad):
    """Eine Regeldatei lesen. Fehlt sie, ist das kein Fehler."""
    try:
        import yaml
        with open(pfad, encoding="utf-8") as f:
            roh = yaml.safe_load(f) or []
        if isinstance(roh, dict):
            roh = roh.get("regeln") or []
        return [r for r in roh if isinstance(r, dict) and r.get("id")]
    except FileNotFoundError:
        return []
    except Exception as e:
        print(f"[sofort] {os.path.basename(pfad)} nicht lesbar: "
              f"{str(e)[:100]}", flush=True)
        return []


def _netznamen():
    """Lokale Netznamen aus data/netznamen.yaml (nie Teil des Exports)."""
    try:
        import yaml
        with open(NETZNAMEN_DATEI, encoding="utf-8") as f:
            d = yaml.safe_load(f) or {}
        if not isinstance(d, dict):
            return {}
        return {str(k): str(v) for k, v in d.items()}
    except Exception:
        return {}


def _mit_netznamen(regeln):
    namen = _netznamen()
    if not namen:
        return regeln
    for r in regeln:
        b = r.get("bedingung")
        if isinstance(b, str):
            for k, v in namen.items():
                b = b.replace("{" + k + "}", v)
            r["bedingung"] = b
    return regeln


def _lade_regeln():
    """Regeln aus YAML: mitgelieferte + eigene. Collector laeuft weiter."""
    global _regeln, _regeln_mtime
    _nm = os.path.getmtime(NETZNAMEN_DATEI) \
        if os.path.exists(NETZNAMEN_DATEI) else 0.0
    try:
        mtimes = (os.path.getmtime(REGELN_DATEI),
                  os.path.getmtime(EIGENE_DATEI),
                  os.path.getmtime(VORGABE_DATEI)
                  if os.path.exists(VORGABE_DATEI) else 0.0,
                  _nm)
    except OSError:
        # Eine der beiden fehlt - trotzdem laden, sonst bliebe eine neu
        # angelegte Regel bis zum Neustart unsichtbar.
        mtimes = (os.path.getmtime(REGELN_DATEI)
                  if os.path.exists(REGELN_DATEI) else 0.0,
                  os.path.getmtime(EIGENE_DATEI)
                  if os.path.exists(EIGENE_DATEI) else 0.0,
                  os.path.getmtime(VORGABE_DATEI)
                  if os.path.exists(VORGABE_DATEI) else 0.0,
                  _nm)
    if _regeln is not None and mtimes == _regeln_mtime:
        return _regeln
    mitgeliefert = _mit_netznamen(_lies_regeln(REGELN_DATEI))
    vorgabe = _mit_netznamen(_lies_regeln(VORGABE_DATEI))
    eigene = _mit_netznamen(_lies_regeln(EIGENE_DATEI))
    # Eine gleichnamige eigene Regel gewinnt gegen die Vorgabe.
    eigene_ids = {r.get("id") for r in eigene}
    vorgabe = [r for r in vorgabe if r.get("id") not in eigene_ids]
    _alle = mitgeliefert + vorgabe + eigene
    _regeln, _netzfehler = [], []
    for _r in _alle:
        _b = str(_r.get("bedingung") or "")
        if re.search(r"\{[A-Za-z0-9_]+\}", _b):
            _netzfehler.append(str(_r.get("id") or "?"))
            continue
        _regeln.append(_r)
    if _netzfehler:
        if os.path.exists(NETZNAMEN_DATEI):
            print("[sofort] data/netznamen.yaml unvollstaendig - Regel(n) "
                  + ", ".join(_netzfehler) + " werden NICHT ausgewertet "
                  "(fehlender Name / unersetzter {PLATZHALTER})", flush=True)
        else:
            print("[sofort] data/netznamen.yaml fehlt - Regel(n) "
                  + ", ".join(_netzfehler) + " werden NICHT ausgewertet; "
                  "Beispiel siehe README", flush=True)
    _regeln_mtime = mtimes
    print(f"[sofort] {len(_regeln)} Regeln geladen "
          f"({len(mitgeliefert)} mitgeliefert, {len(eigene)} eigene)",
          flush=True)
    return _regeln


def _gruppe(doc, regel):
    """Der Wert, nach dem gezaehlt wird.

    Fehlt die IP, wird auf user/account/host ausgewichen. Proxmox schreibt
    beim erfolgreichen Login oft keine Adresse ("successful auth for user
    'root@pam'"); ohne Rueckfall landete jede solche Zeile im Topf "-" und
    die Regel `login_after_fail` fand den Fehlversuch nie.
    """
    feld = regel.get("gruppe") or "from_ip"
    if feld == "from_ip":
        for k in ("from_ip", "src_ip", "client_ip",
                  "user", "account", "host", "device", "asset_name",
                  "asset_id"):
            w = doc.get(k)
            if w not in (None, "", "-"):
                return str(w)
        return "-"
    return str(doc.get(feld) or "-")


def _alias_gruppen(doc, gruppe):
    """Alle Schluessel, unter denen diese Zeile einen Fehlversuch findet.

    Der Fehlversuch wird unter IP, Nutzer und Host gemerkt. Der erfolgreiche
    Login traegt oft nur einen davon - die Kette wird ueber jeden Treffer
    gefunden, nicht nur ueber die IP.
    """
    werte = []
    if gruppe not in (None, "", "-"):
        werte.append(str(gruppe))
    for feld in ("from_ip", "src_ip", "client_ip",
                 "user", "account", "host", "asset_name", "asset_id"):
        w = doc.get(feld)
        if w in (None, "", "-"):
            continue
        w = str(w)
        if w not in werte:
            werte.append(w)
    return werte or ["-"]


def _such_gruppen(doc, gruppe):
    """Schluessel, unter denen ein Fehlversuch zu DIESER Zeile passt.

    Traegt die Zeile eine IP, zaehlt nur die IP: ein Erfolg von woanders
    darf nicht die Fehlversuche eines Angreifers erben. Fehlt sie (Proxmox),
    wird ueber Nutzer/Host gesucht.
    """
    ips = []
    for feld in ("from_ip", "src_ip", "client_ip"):
        w = doc.get(feld)
        if w not in (None, "", "-"):
            w = str(w)
            if w not in ips:
                ips.append(w)
    if ips:
        if gruppe not in (None, "", "-") and str(gruppe) not in ips:
            ips.insert(0, str(gruppe))
        return ips
    return _alias_gruppen(doc, gruppe)


# Interne Netze wie in INTERNAL_CIDR (Discovery). Nur dort soll ein
# IoT-Geraet eine Admin-Schnittstelle erreichen - ein Ziel im Internet ist
# ein anderes Thema und nicht diese Regel.
_INTERN_NETZE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                 "127.0.0.0/8", "fc00::/7", "fe80::/10")


def _ist_intern(adresse):
    """Ist die Adresse ein internes Ziel?"""
    a = str(adresse or "").strip()
    if not a:
        return False
    try:
        import ipaddress
        ip = ipaddress.ip_address(a)
        return any(ip in ipaddress.ip_network(n) for n in _INTERN_NETZE)
    except ValueError:
        return False


def _ist_oeffentlich(adresse):
    """Nur oeffentliche Unicast-Ziele sind 'nach draussen'."""
    a = str(adresse or "").strip()
    if not a:
        return False
    try:
        import ipaddress
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    if ip.is_multicast or ip.is_loopback or ip.is_link_local:
        return False
    if ip.is_unspecified:
        return False
    # ipaddress.is_private deckt 10/8, 172.16/12, 192.168/16 und fc00::/7
    # ab; so muss keine private Netzadresse im Code stehen, die der Export
    # versehentlich zu 192.0.2.0/24 macht. Dokumentationsbereiche gelten
    # fuer die Pruefung als oeffentlich (Testdaten 203.0.113.x).
    doc_netze = [ipaddress.ip_network(n) for n in (
        "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
        "2001:db8::/32")]
    if ip.is_private and not any(ip.version == n.version and ip in n
                                  for n in doc_netze):
        return False
    # Broadcast und Multicast sind nie oeffentliche Ziele.
    if str(ip) in ("255.255.255.255", "ff02::1"):
        return False
    return True


def _ereignis_ident(doc, regel):
    """Was unterscheidet dieses Ereignis von einem anderen derselben Gruppe?

    Ein zweites neues Konto auf demselben Host ist ein anderes Ereignis als
    das erste, und ein anderer Benutzer ein anderes als der vorige.

    `pfad` und `command_line` gehoeren NICHT hierher: 120 Pfade desselben
    Angriffs sind EIN Alarm, nicht 120. Und 30 sudo-Shells desselben
    Benutzers sind eine Feststellung, nicht 30. Die einzelnen Zeilen
    bleiben im Befund/der Evidenz, der Alarm zaehlt sie zusammen.
    """
    teile = []
    for feld in ("action", "event_type", "user", "account"):
        wert = doc.get(feld)
        if wert in (None, ""):
            continue
        teile.append(f"{feld}={str(wert)[:200]}")
    if not teile:
        return "-"
    roh = "|".join(teile)
    sauber = re.sub(r"[^A-Za-z0-9._-]+", "_", roh).strip("_")
    return sauber[:120] or "-"


def _ist_erfolgreicher_login(doc):
    """War diese Zeile ein erfolgreicher ssh- oder allgemeiner Login?"""
    action = str(doc.get("action") or "").lower()
    if action == "login_ok":
        return True
    if action != "ssh_login":
        return False
    return str(doc.get("outcome") or "").lower() in (
        "success", "erfolg", "erfolgreich", "ok")


def _gruppe_doc(doc, regel):
    """Der Wert fuer den Titel (ohne '-').

    Der Auftrag nennt das Feld `from_ip`. Die Parser setzen je nach Quelle
    `src_ip` (UDM), `client_ip` (nginx, DSM) oder `from_ip` (Agent).
    """
    return _gruppe(doc, regel)


def _passt(doc, regel):
    """Trifft die Zeile diese Regel?"""
    # Art der Zeile
    art = regel.get("art") or "ereignis"

    if regel.get("quelle"):
        q = (doc.get("quelle") or doc.get("source_kind") or "").lower()
        if q != str(regel["quelle"]).lower():
            return False

    # nur bestimmte Ereignisarten zaehlen. Bei WLAN ist das

    # `wifi_join` - sonst zaehlt "Verbindungsqualitaet" Treibermeldungen
    # mit (Easee: 4.594 Zeilen, davon nur 1.506 Anmeldungen).
    if regel.get("ereignis_typen"):
        erlaubt = {str(x).lower() for x in regel["ereignis_typen"]}
        if str(doc.get("event_type") or "").lower() not in erlaubt:
            return False

    if regel.get("action"):
        if str(doc.get("action") or "").lower() != str(regel["action"]).lower():
            return False

    if regel.get("rolle_klasse"):
        if _rolle_klasse(doc) != str(regel["rolle_klasse"]).lower():
            return False

    if regel.get("dst_ip_oeffentlich"):
        ziel = (doc.get("dst_ip") or doc.get("destination_ip")
                or doc.get("remote_ip") or doc.get("dst"))
        if not _ist_oeffentlich(ziel):
            return False

    if regel.get("status") is not None:
        try:
            if int(doc.get("status")) != int(regel["status"]):
                return False
        except (TypeError, ValueError):
            return False

    # freie Bedingung aus dem Regel-Bauer (Feld/Wert).

    if regel.get("feld") and str(regel.get("wert") or "").strip():
        ist = str(doc.get(regel["feld"]) or "").lower()
        soll = str(regel.get("wert")).strip().lower()
        if str(regel.get("op") or "gleich") == "enthaelt":
            if soll not in ist:
                return False
        elif ist != soll:
            return False

    if regel.get("enthaelt"):
        text = " ".join(str(doc.get(k) or "") for k in
                        ("command_line", "message", "raw", "pfad"))
        if not any(str(t) in text for t in regel["enthaelt"]):
            return False

    if regel.get("command_regex"):
        try:
            if not re.search(str(regel["command_regex"]),
                             str(doc.get("command_line") or ""), re.I):
                return False
        except re.error:
            return False

    # Eine Regel, die nach einem Feld gruppiert, darf Zeilen ohne

    # dieses Feld NICHT zaehlen. Sonst landet alles im Topf "-" und die
    # Regel feuert auf Betriebsrauschen. Gemessen: 69 von 76 Alarmen
    # hatten indicator "-".
    gruppe_feld = regel.get("gruppe")
    if gruppe_feld and gruppe_feld not in ("from_ip", "-"):
        wert = doc.get(gruppe_feld)
        if wert in (None, "", "-"):
            return False

    if regel.get("pfad_regex"):
        pfad = str(doc.get("pfad") or doc.get("message") or "")
        try:
            if not re.search(regel["pfad_regex"], pfad, re.I):
                return False
        except re.error:
            return False

    # Regeln auf Netzwerkfelder statt auf Text. `pfad_regex` auf eine
    # Syslog-Zeile traf auch Zeitstempel (14:22:05 -> ":22") und war damit
    # kein Beleg fuer einen Zugriff auf Port 22. Hier zaehlt der geparste
    # Zielport und das Zielnetz.
    if regel.get("dst_port_in"):
        try:
            port = int(doc.get("dst_port"))
            erlaubt = {int(p) for p in regel["dst_port_in"]}
        except (TypeError, ValueError):
            return False
        if port not in erlaubt:
            return False

    if regel.get("dst_ip_intern"):
        if not _ist_intern(doc.get("dst_ip")):
            return False

    if regel.get("bedingung"):
        # Bewusst eng: nur ein Feld, ein Vergleich. Mehr braucht eine
        # eigene Regelsprache, und die gehoert nicht hierher.
        m = re.match(r"\s*(\w+)\s*(nicht|!=|==)\s*'([^']*)'\s*(?:und\s+"
                     r"(\w+)\s*(nicht|!=|==)\s*'([^']*)')?\s*$",
                     str(regel["bedingung"]))
        if not m:
            return False
        for i in (0, 3):
            if not m.group(i + 1):
                continue
            feld, op, wert = m.group(i + 1), m.group(i + 2), m.group(i + 3)
            ist = str(doc.get(feld) or "")
            if op == "nicht" and ist == wert:
                return False
            if op == "==" and ist != wert:
                return False
            if op == "!=" and ist == wert:
                return False
    return art in ("fenster", "ereignis")


def _fenster_worte(sekunden):
    """86400 -> "24 Stunden", 600 -> "10 Minuten", 90 -> "90 s".

    : "klopft 30-mal in 86400 s an" liest niemand. Geht es glatt auf,

    steht die Einheit da; sonst bleibt die Zahl.
    """
    try:
        s_ = int(sekunden)
    except (TypeError, ValueError):
        return str(sekunden)
    if s_ <= 0:
        return str(sekunden)
    if s_ % 3600 == 0:
        h = s_ // 3600
        return f"{h} Stunde" + ("n" if h > 1 else "")
    if s_ % 60 == 0:
        m = s_ // 60
        return f"{m} Minute" + ("n" if m > 1 else "")
    return f"{s_} s"


def _titel(regel, anzahl, gruppe, fenster_s):
    t = regel.get("titel") or regel.get("id")
    return (str(t).replace("{anzahl}", str(anzahl))
            .replace("{gruppe}", str(gruppe))
            # das Fenster in Worten, nicht in Sekunden.

            .replace("{fenster_s}", _fenster_worte(fenster_s))
            .replace("{schwelle}", str(regel.get("schwelle", "-"))))


def _zeit(doc):
    """Zeit der Zeile als datetime - nicht die Uhr des Collectors.

    Ein Alarm soll den Zeitpunkt des Ereignisses tragen, nicht den des
    Schreibens. Faellt der Parser auf eine kaputte Zeit, gilt jetzt.
    """
    roh = doc.get("@timestamp")
    if roh:
        try:
            s = str(roh).replace("Z", "+00:00")
            d = datetime.fromisoformat(s)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d
        except Exception:
            pass
    return datetime.now(timezone.utc)


def pruefe(doc, client=None):
    """Pruefe eine Zeile gegen alle Regeln. Gibt fertige Alarme zurueck.

    Nie werfen - der Collector darf nicht sterben, weil eine Regel kaputt ist.

    : `client` wird hier gesetzt, nicht erst in `schreibe`. Der

    Alarm wird in DIESER Funktion gebaut, und die Namensauflösung
    (`_schoner_name`) braucht den Client. Ohne ihn trägt der erste Alarm
    nach dem Start den Roh-Namen.
    """
    if client is not None:
        _CLIENT[0] = client
    _lade_namen(_CLIENT[0])
    out = []
    try:
        regeln = _lade_regeln()
        if not regeln:
            return out
        jetzt = time.time()
        ts = _zeit(doc)
        with _sperre:
            if len(_zaehler) > MAX_GRUPPEN:
                _zaehler.clear()
                _gedaechtnis.clear()
                _gemeldet.clear()
                _ereignis_gemeldet.clear()
                _kette.clear()
            for regel in regeln:
                try:
                    if not _passt(doc, regel):
                        continue
                    rid = regel["id"]
                    art = regel.get("art") or "ereignis"

                    if art == "ereignis":
                        # /B: die Gruppe mitgeben, nicht None - sonst

                        # steht im Titel "-" statt des Geraetenamens.
                        # Ereignisse brauchen einen Zeit-Eimer in der
                        # Kennung: sonst bleibt ein einmal geschlossenes
                        # Ereignis (z.B. neues Konto auf Host X) fuer immer
                        # stumm.
                        #
                        # T-xxx: Ohne eigenes Fenster galt 60 s - ein
                        # Angriffspfad derselben IP erzeugte so 60 Alarme
                        # je Stunde. Vorgabe fuer Ereignisse ist deshalb
                        # eine Stunde; eine Regel kann mit fenster_s /
                        # gruppe_fenster_s kuerzer oder laenger bitten.
                        # Innerhalb desselben Eimers wird nur EINMAL
                        # gemeldet, nicht bei jeder Zeile.
                        gruppe = _gruppe(doc, regel)
                        zeitraum = int(ts.timestamp()
                                       // max(_ereignis_fenster(regel), 1))
                        ident = _ereignis_ident(doc, regel)
                        ekey = (rid, gruppe, ident)
                        if _ereignis_gemeldet.get(ekey) == zeitraum:
                            continue
                        _ereignis_gemeldet[ekey] = zeitraum
                        out.append(_alarm(doc, regel, ts, 1, gruppe,
                                          zeitraum=zeitraum, ident=ident))
                        continue

                    gruppe = _gruppe(doc, regel)
                    fenster = float(regel.get("fenster_s") or 60)

                    # Ruhezeit. Dieselbe Regel fuer dieselbe Gruppe

                    # meldet innerhalb von  nur einmal.
                    ruhe = float(regel.get("ruhe_s") or 0)
                    if ruhe:
                        letzte = _ruhe.get((rid, gruppe))
                        if letzte and jetzt - letzte < ruhe:
                            continue
                    schwelle = int(regel.get("schwelle") or 1)

                    # vorgaenger: erst nach Fehlversuchen interessant.
                    # /A: `schwelle` zaehlt hier die FEHLVERSUCHE, nicht

                    # die Erfolge. Ein einzelner Login nach drei Fehlversuchen
                    # ist der Alarm - nicht der dritte Login.
                    if regel.get("vorgaenger"):
                        vorg = str(regel.get("vorgaenger"))
                        geda = float(regel.get("gedaechtnis_s") or 900)
                        # Proxmox & Co.: der Erfolg traegt oft keine IP.
                        # Deshalb ueber jeden Schluessel (IP, Nutzer, Host)
                        # suchen und den staerksten frischen Treffer nehmen.
                        ged = None
                        for k in _such_gruppen(doc, gruppe):
                            cand = _gedaechtnis.get((vorg, k))
                            if not cand or jetzt - cand[1] > geda:
                                continue
                            if ged is None or cand[0] > ged[0]:
                                ged = cand
                        if ged is None:
                            continue
                        vorher = ged[0]
                        if vorher < schwelle:
                            continue
                        # Kein eigener Zaehler: der Ausloeser ist der Login.
                        zeitraum = (None if regel.get("dauerhaft")
                                    else int(ts.timestamp()
                                             // max(_meldefenster(regel), 1)))
                        out.append(_alarm(doc, regel, ts, vorher, gruppe,
                                          fenster, zeitraum, vorher))
                        # Gedaechtnis verbrauchen: der naechste Login nach
                        # denselben Fehlversuchen ist ein zweiter Alarm.
                        for k in _alias_gruppen(doc, gruppe):
                            if (vorg, k) in _gedaechtnis:
                                _gedaechtnis[(vorg, k)] = (0, jetzt)
                        continue
                    vorher = None

                    schluessel = (rid, gruppe)
                    dq = _zaehler.setdefault(schluessel, deque())
                    dq.append(jetzt)
                    while dq and jetzt - dq[0] > fenster:
                        dq.popleft()

                    anzahl = len(dq)

                    # T-xxx: Die Fehlversuchskette laeuft laenger als das
                    # Zaehlfenster (hier 60 s, beim Login-Gedaechtnis 900 s).
                    # Vorher fiel `anzahl` nach dem Fenster auf 1 zurueck und
                    # ueberschrieb das Gedaechtnis - ein Login nach 5
                    # Fehlversuchen + 70 s Pause sah nur noch einen Versuch.
                    try:
                        kette_s = float(regel.get("gedaechtnis_s") or 0)
                    except (TypeError, ValueError):
                        kette_s = 0.0
                    if kette_s < KETTE_S:
                        kette_s = KETTE_S
                    kschluessel = (rid, gruppe)
                    kvor = _kette.get(kschluessel)
                    if kvor and jetzt - kvor[1] <= kette_s:
                        kette = kvor[0] + 1
                    else:
                        kette = 1
                    _kette[kschluessel] = (kette, jetzt)
                    kette_anzahl = max(kette, anzahl)

                    # Eskalation nur mit reifer Baseline.

                    # Ohne Median feuert die Regel nicht - kein
                    # Ersatzalarm, kein Raten. `anzahl` steht jetzt fest;
                    # vorher wurde sie hier vor der Zuweisung gelesen.
                    if str(regel.get("baseline") or "") == "wlan_join_median":
                        _med = _wlan_median().get(str(gruppe or "").lower())
                        if not _med:
                            continue
                        if anzahl < 3 * int(_med):
                            continue
                        # Der Vergleich kommt in den Text.
                        doc = dict(doc)
                        doc["vergleich"] = {
                            "median": int(_med),
                            "anzahl": int(anzahl),
                            "faktor": round(anzahl / max(_med, 1), 1),
                        }

                    # /A: Das Gedaechtnis wird unter dem ACTION-Namen

                    # gefuehrt, nicht unter der regel_id - die nachfolgende
                    # Regel schreibt `vorgaenger: invalid_user` und meint
                    # die Aktion, nicht die Regel.
                    aktion = str(regel.get("action") or "")
                    # Unter jedem Schluessel merken (IP, Nutzer, Host).
                    # Nur unter der IP reichte nicht: der erfolgreiche
                    # Proxmox-Login nennt oft nur den Nutzer.
                    merker = _alias_gruppen(doc, gruppe)
                    if anzahl < schwelle:
                        for k in merker:
                            _gedaechtnis[(rid, k)] = (kette_anzahl, jetzt)
                            if aktion:
                                _gedaechtnis[(aktion, k)] = (kette_anzahl,
                                                              jetzt)
                        continue

                    # /A: Die Fehlversuchskette bleibt stehen. Vorher

                    # leerte `dq.clear()` das Fenster nach dem Alarm, und
                    # Fehlversuch 6/7 begannen wieder bei 1 - `vorgaenger`
                    # sah die Schwelle nicht mehr. Stattdessen meldet die
                    # Regel nur einmal je Fenster, waehrend `anzahl` und
                    # Gedaechtnis weiter hochzaehlen.
                    for k in merker:
                        _gedaechtnis[(rid, k)] = (kette_anzahl, jetzt)
                        if aktion:
                            _gedaechtnis[(aktion, k)] = (kette_anzahl, jetzt)
                    letzte_meldung = _gemeldet.get(schluessel)
                    if (letzte_meldung is not None
                            and jetzt - letzte_meldung < fenster):
                        continue
                    _gemeldet[schluessel] = jetzt

                    zeitraum = (None if regel.get("dauerhaft")
                                else int(ts.timestamp()
                                         // max(_meldefenster(regel), 1)))
                    if ruhe:
                        _ruhe[(rid, gruppe)] = jetzt
                    out.append(_alarm(doc, regel, ts, anzahl, gruppe,
                                      fenster, zeitraum, vorher))
                except Exception as e:
                    print(f"[sofort] Regel {regel.get('id')}: {str(e)[:100]}",
                          flush=True)
            # Ein erfolgreicher Login setzt die Fehlversuchskette fuer
            # Nutzer/Gruppe zurueck. Sonst triggert ein einzelner Tippfehler
            # nach einem Erfolg beim naechsten Login mit der alten Kette.
            if _ist_erfolgreicher_login(doc):
                gruppen = set()
                for feld in ("from_ip", "src_ip", "client_ip",
                             "user", "account", "host",
                             "asset_name", "asset_id"):
                    wert = doc.get(feld)
                    if wert not in (None, "", "-"):
                        gruppen.add(str(wert))
                fehler_ids = set()
                for r in regeln:
                    if str(r.get("action") or "").lower() in (
                            "invalid_user", "login_fail"):
                        fehler_ids.add(r.get("id"))
                if gruppen:
                    for k in list(_zaehler):
                        if k[1] in gruppen and k[0] in fehler_ids:
                            _zaehler.pop(k, None)
                    for k in list(_kette):
                        if k[1] in gruppen and (k[0] in fehler_ids
                                                 or k[0] == "invalid_user"):
                            _kette.pop(k, None)
                    for k in list(_gedaechtnis):
                        if k[1] in gruppen and (k[0] in fehler_ids
                                                 or k[0] == "invalid_user"):
                            _gedaechtnis.pop(k, None)
    except Exception as e:
        print(f"[sofort] pruefe: {str(e)[:120]}", flush=True)
    return out



# AP-Name -> IP. Einmal je Prozess geladen, dann gemerkt: die

# Aufloesung darf nicht bei jeder Zeile eine Abfrage kosten (die
# WLAN-Schleifen erzeugen tausende Zeilen).
_name_zu_ip = {}
# der ANZEIGENAME je normalisiertem Namen. „u7keller" -> „U7 Keller".

# Getrennt vom IP-Cache, weil ein Aufruf nur den Namen braucht.
_name_anzeige = {}
# MAC -> gepflegter Name. `_name_anzeige` ist mit NAMEN gefuellt,

# eine MAC findet darin nie etwas. Getrennte Karte, gleicher Takt.
_mac_zu_name = {}
# Rolle je IP/MAC aus ndr-assets - fuer Regeln, die nur IoT-Geraete meinen.
_ip_zu_rolle = {}
_mac_zu_rolle = {}
# Rollenklasse wie in ui/risk.py; nur was eine Regel braucht.
_ROLLENKLASSE = {
    "server": "server", "hypervisor": "server", "nas": "server",
    "firewall": "server", "resolver": "server", "switch": "server",
    "accesspoint": "netzwerk", "ap": "netzwerk", "router": "netzwerk",
    "gateway": "netzwerk", "udm": "netzwerk",
    "client": "client", "workstation": "client", "laptop": "client",
    "mobile": "client", "phone": "client", "tablet": "client",
    "iot": "iot", "speaker": "iot", "appliance": "iot", "camera": "iot",
    "printer": "iot", "wallbox": "iot", "light": "iot", "sensor": "iot",
    "meter": "iot", "tv": "iot", "display": "iot", "scanner": "iot",
    "shutter": "iot", "heating": "iot", "solar": "iot",
    "netzwerk": "server", "kamera": "iot", "konsole": "iot",
}
# der Client, den bekommt. kann nicht selbst

# nach OpenSearch fragen - es kennt den Client nicht.
_CLIENT = [None]
_name_zu_ip_stand = [0.0]
NAME_CACHE_S = 300


def _lade_namen(client):
    """{hostname_klein: ip} aus ndr-assets. Mit Zeitstempel, 5 Min gueltig."""
    import time as _t
    # der Cache traegt beide Karten. Die Gueltigkeit haengt NUR am

    # Zeitstempel - frueher mussten _name_zu_ip UND _mac_zu_name gefuellt
    # sein. Eine Anlage ohne MAC (oder ohne Namen) hielt den Cache damit
    # fuer immer ungueltig, und jede Zeile fragte OpenSearch neu (200
    # Zeilen = 200 Abfragen).
    if _t.time() - _name_zu_ip_stand[0] < NAME_CACHE_S:
        return _name_zu_ip
    if client is None:
        return _name_zu_ip
    try:
        r = client.search(index="ndr-assets", size=2000, body={
            "query": {"match_all": {}},
            "_source": ["hostname", "ip", "hostname_override", "mac",
                        "role", "role_override", "unifi", "geraetetyp"]})
    except Exception:
        # Auch ein Fehlschlag ist ein Versuch: den Stempel setzen, sonst
        # laeuft die Abfrage bei jeder Zeile erneut (30 s je Zeile).
        _name_zu_ip_stand[0] = _t.time()
        return _name_zu_ip
    _hits = r.get("hits", {}).get("hits", [])
    if not _hits:
        # Leere Antwort (Index kurz weg, Discovery startet) ist kein Beweis,
        # dass es keine Geraete gibt. Alten Rollenstand behalten, sonst
        # werden echte IoT-Alarme still geschlossen.
        _name_zu_ip_stand[0] = _t.time()
        return _name_zu_ip
    neu = {}
    anzeige = {}
    mac_karte = {}
    ip_rollen = {}
    mac_rollen = {}
    for h in _hits:
        s = h.get("_source") or {}
        ip = s.get("ip")
        if not ip:
            continue
        rolle = str(s.get("role") or "").strip().lower()
        # Rolle aus dem UniFi-Controller hat Vorrang: Switches und Access
        # Points sind Netzwerkgeraete, kein IoT. Cloud-IPs und Geraete-IDs
        # wechseln dort, der Controller-Typ bleibt.
        _u = s.get("unifi") if isinstance(s.get("unifi"), dict) else {}
        _typ = str(_u.get("type") or _u.get("device_type")
                   or s.get("geraetetyp") or "").strip().lower()
        _mod = str(_u.get("model") or "").strip().lower()
        if _typ in ("uap", "ap", "accesspoint", "access-point") or _mod.startswith(("u6", "u7", "u5", "uap", "ap-")):
            rolle = "accesspoint"
        elif _typ in ("usw", "switch", "switching"):
            rolle = "switch"
        elif _typ in ("udm", "usg", "ugw", "uxg", "gateway", "router"):
            rolle = "firewall"
        # Von Hand gesetzte Rolle gewinnt immer gegen UniFi.
        _ro = s.get("role_override")
        if isinstance(_ro, str) and _ro.strip():
            rolle = _ro.strip().lower()
        if rolle:
            ip_rollen[str(ip).strip()] = rolle
        for feld in ("hostname", "hostname_override"):
            n = str(s.get(feld) or "").strip()
            if n:
                neu[n.lower()] = ip
                # den gepflegten Namen merken. `hostname_override`

                # gewinnt - das ist der Name von Hand.
                anzeige[_norm_name(n)] = n
        # MAC -> Name. `hostname_override` gewinnt, das ist der

        # Name von Hand.
        _m = str(s.get("mac") or "").strip().lower()
        if _m:
            if rolle:
                mac_rollen[_m] = rolle
            _n = (str(s.get("hostname_override") or "").strip()
                  or str(s.get("hostname") or "").strip())
            if _n:
                mac_karte[_m] = _n
    if neu:
        _name_zu_ip.clear()
        _name_zu_ip.update(neu)
        _name_anzeige.clear()
        _name_anzeige.update(anzeige)
        _mac_zu_name.clear()
        _mac_zu_name.update(mac_karte)
    # Auch eine leere Antwort ist ein gueltiger Stand (frische Anlage ohne
    # Geraete). Ohne Stempel fragte jede Zeile erneut.
    _name_zu_ip_stand[0] = _t.time()
    # Immer ersetzen, auch wenn eine Rolle wegfaellt - sonst bleibt ein
    # veralteter Zwischenspeicher-Eintrag fuer immer stehen.
    _alte_rollen = dict(_ip_zu_rolle)
    _ip_zu_rolle.clear()
    _ip_zu_rolle.update(ip_rollen)
    _mac_zu_rolle.clear()
    _mac_zu_rolle.update(mac_rollen)
    _geaendert = [ip for ip in set(_alte_rollen) | set(ip_rollen)
                  if _alte_rollen.get(ip) != ip_rollen.get(ip)]
    if _geaendert:
        try:
            _rollenwechsel_schliessen(client, _geaendert)
        except Exception:
            pass
    return _name_zu_ip


def _rolle_raw(doc):
    """Die Rolle des Geraets zum Zeitpunkt des Treffers (fuer den Beleg)."""
    for feld in ("client_ip", "src_ip", "from_ip", "ip", "source_ip"):
        ip = doc.get(feld)
        if not ip:
            continue
        r = _ip_zu_rolle.get(str(ip).strip())
        if r:
            return r
    for feld in ("client_mac", "asset_id", "mac"):
        m = str(doc.get(feld) or "").strip().lower()
        if not m:
            continue
        r = _mac_zu_rolle.get(m)
        if r:
            return r
    return ""


def _rollenwechsel_schliessen(client, ips):
    """Offene Treffer rollenabhaengiger Regeln nach Rollenwechsel pruefen."""
    if client is None or not ips:
        return 0
    # Regeln mit rollen_klasse aus der Regeldatei; Treffer ohne passende
    # Rolle werden geschlossen, statt bis zum naechsten Lauf stehenzubleiben.
    rollenregeln = set()
    try:
        _lade_regeln()
    except Exception:
        pass
    for r in (_regeln or []):
        if isinstance(r, dict) and r.get("rolle_klasse") and r.get("id"):
            rollenregeln.add(str(r["id"]))
    if not rollenregeln:
        return 0
    try:
        q = {"size": 200, "query": {"bool": {"must": [
            {"term": {"status": "open"}},
            {"terms": {"rule_id.keyword": sorted(rollenregeln)}},
            {"terms": {"asset_id.keyword": sorted(ips)}},
        ]}}}
        rr = client.search(index=ALERT_INDEX, body=q)
    except Exception:
        return 0
    geschlossen = 0
    for h in (rr.get("hits") or {}).get("hits") or []:
        s = h.get("_source") or {}
        rid = str(s.get("rule_id") or s.get("rule") or "")
        regel = next((x for x in (_regeln or []) if x.get("id") == rid), None)
        if not regel:
            continue
        ip = str(s.get("asset_id") or s.get("asset_ip") or "")
        klasse = _ROLLENKLASSE.get(_ip_zu_rolle.get(ip, ""), "")
        if klasse == str(regel.get("rolle_klasse") or "").lower():
            continue
        try:
            client.update(index=ALERT_INDEX, id=h.get("_id"), body={"doc": {
                "status": "closed",
                "closed_reason": "rolle_geaendert",
                "status_changed_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc).isoformat(),
            }}, refresh=False)
            geschlossen += 1
        except Exception:
            pass
    try:
        client.update_by_query(index="ndr-findings", body={
            "query": {"bool": {"must": [
                {"term": {"status": "open"}},
                {"terms": {"rule_id": sorted(rollenregeln)}},
                {"terms": {"asset_id": sorted(ips)}},
            ]}},
            "script": {"source": (
                "ctx._source.status = 'closed'; "
                "ctx._source.closed_reason = 'rolle_geaendert'"),
                "lang": "painless"}}, refresh=False, conflicts="proceed")
    except Exception:
        pass
    return geschlossen


def _rolle_klasse(doc):
    """Rollenklasse (server/client/iot) des Absenders/Subjekts eines Dokuments."""
    for feld in ("client_ip", "src_ip", "from_ip", "ip", "source_ip"):
        ip = doc.get(feld)
        if not ip:
            continue
        r = _ip_zu_rolle.get(str(ip).strip())
        if r:
            return _ROLLENKLASSE.get(r, "")
    for feld in ("client_mac", "asset_id", "mac"):
        m = str(doc.get(feld) or "").strip().lower()
        if not m:
            continue
        r = _mac_zu_rolle.get(m)
        if r:
            return _ROLLENKLASSE.get(r, "")
    return ""


def _norm_name(wert):
    """Nur ASCII-Buchstaben und Ziffern, klein.

    "U7 Büro" -> "u7bro", "U7Bro" -> "u7bro". Dieselbe Norm wie in
    ui/overview.py, damit Collector und Anzeige dasselbe als ein Geraet
    sehen.
    """
    return "".join(c for c in str(wert or "").lower()
                    if c.isalnum() and c.isascii())


def _name_zu_mac(mac, client=None):
    """: der Name zu einer MAC. None, wenn nichts hinterlegt ist.


    Getrennt von `_schoner_name`, weil die ueber NAMEN sucht - eine MAC
    findet dort nie etwas.
    """
    if client is None:
        client = _CLIENT[0]
    m = str(mac or "").strip().lower()
    if not m:
        return None
    _lade_namen(client)
    return _mac_zu_name.get(m)


def _schoner_name(name, client=None):
    """Der gepflegte Anzeigename zu einem Roh-Namen, oder None.

    „U7Keller" -> „U7 Keller", mit derselben Norm wie ui/overview.py.
    Ist nichts hinterlegt, None - der Aufrufer nimmt dann den Roh-Namen.
    """
    if client is None:
        client = _CLIENT[0]
    n = str(name or "").strip()
    if not n:
        return None
    karte = _lade_namen(client)
    if not karte:
        return None
    return _name_anzeige.get(_norm_name(n))


def _ip_fuer_name(name, client=None):
    """Die IP zu einem Geraetenamen, oder None. Normalisiert verglichen."""
    if client is None:
        client = _CLIENT[0]
    n = str(name or "").strip().lower()
    if not n:
        return None
    karte = _lade_namen(client)
    if not karte:
        return None
    if n in karte:
        return karte[n]
    # Zweite Chance: normalisiert vergleichen. Die AP-Logs schreiben
    # "U7Bro"/"U7Gstezimmer", das Asset heisst "U7 Büro"/"U7 Gästezimmer".
    # Dieselbe Norm wie in ui/overview.py: nur ASCII-Buchstaben und Ziffern.
    gesucht = _norm_name(n)
    for k, v in karte.items():
        if _norm_name(k) == gesucht:
            return v
    return None



# der Median der Anmeldungen je MAC ueber 7 Tage. Aus `ndr-syslog`

# direkt, nicht aus `ndr-baseline` - dort gibt es keinen wlan-Abschnitt.
# Einmal je Stunde gerechnet, dann gemerkt.
_median_cache = {}
_median_stand = [0.0]
MEDIAN_TAKT_S = 3600
BASELINE_TAGE = 7
BASELINE_MINDEST_TAGE = 7


def _wlan_median(client=None):
    """{mac: median_pro_tag}. Leer, wenn die Historie zu kurz ist.

    Ohne Client oder ohne Daten: {} - dann feuert die Eskalationsregel
    nicht. "Keine Baseline, kein Alarm" ist die Auflage.
    """
    import time as _t
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz

    if client is None:
        client = _CLIENT[0]
    if client is None:
        return {}
    if (_t.time() - _median_stand[0] < MEDIAN_TAKT_S) and _median_cache:
        return _median_cache

    jetzt = _dt.now(_tz.utc)
    seit = (jetzt - _td(days=BASELINE_TAGE)).isoformat()
    try:
        r = client.search(index="ndr-syslog", size=0, body={
            "query": {"bool": {"filter": [
                {"term": {"source_kind": "unifi-ap"}},
                {"term": {"event_type": "wifi_join"}},
                {"range": {"@timestamp": {"gte": seit}}}]}},
            "aggs": {"m": {"terms": {"field": "client_mac", "size": 500},
                           "aggs": {"t": {"date_histogram": {
                               "field": "@timestamp",
                               "calendar_interval": "day"}}}}}})
        buckets = r["aggregations"]["m"]["buckets"]
    except Exception:
        return {}

    aus = {}
    for b in buckets:
        tage = [x["doc_count"] for x in b["t"]["buckets"] if x["doc_count"]]
        # Erst ab 7 Tagen mit Daten ist der Median belastbar. Weniger ->
        # kein Urteil fuer dieses Geraet.
        if len(tage) < BASELINE_MINDEST_TAGE:
            continue
        tage.sort()
        mitte = len(tage) // 2
        if len(tage) % 2:
            aus[b["key"].lower()] = tage[mitte]
        else:
            aus[b["key"].lower()] = (tage[mitte - 1] + tage[mitte]) // 2
    _median_cache.clear()
    _median_cache.update(aus)
    _median_stand[0] = _t.time()
    return _median_cache


def _ereignis_fenster(regel):
    """T-xxx: Zeit-Eimer fuer Einzelereignisse.

    Eine Regel ohne eigenes Fenster bekommt eine Stunde statt 60 s. Sonst
    erzeugte derselbe Angriffspfad derselben IP 60 Alarme je Stunde; die
    Kennung wechselte jede Minute. Mit fenster_s / gruppe_fenster_s kann
    eine Regel bewusst kuerzer oder laenger takten.
    """
    for feld in ("gruppe_fenster_s", "fenster_s"):
        try:
            w = float((regel or {}).get(feld) or 0)
            if w > 0:
                return w
        except (TypeError, ValueError):
            pass
    return 3600.0


def _meldefenster(regel):
    """: das Fenster fuer den Dokument-Schluessel.


    `gruppe_fenster_s` wenn gesetzt, sonst `fenster_s`. Damit kann eine
    Regel in 10 Minuten zaehlen (Erkennung) und trotzdem nur ein Dokument
    pro Tag erzeugen (Zusammenfassung).
    """
    for feld in ("gruppe_fenster_s", "fenster_s"):
        try:
            w = float((regel or {}).get(feld) or 0)
            if w > 0:
                return w
        except (TypeError, ValueError):
            pass
    return 60.0


def _alarm(doc, regel, ts, anzahl, gruppe, fenster=None, zeitraum=None,
           vorher=None, ident=None):
    """Alarm-Dokument in der Form, die ui/alerts_from_risk.py schreibt."""
    quell_ip = (doc.get("src_ip") or doc.get("from_ip")
                or doc.get("client_ip") or doc.get("source_ip") or "-")
    # Die Kennung ist die Adresse des betroffenen Geraets, nicht sein Name.
    # Vorher gewann `host` - bei WLAN-Ereignissen ist das der AP-Name
    # ("U7Keller"), und der Befund landete damit an einer Kennung, die keine
    # Geräteseite kennt. Der Name gehoert nach `asset_name`.
    # eine IP gewinnt immer. Fehlt sie, wird der NAME gegen

    # ndr-assets aufgeloest - sonst landet der Befund an "U7Keller", und
    # keine Geraeteseite kennt diese Kennung. Ist der Name unbekannt, ist
    # "-" ehrlicher als eine erfundene Kennung.
    asset_name = doc.get("host") or doc.get("device")
    asset = doc.get("source_ip") or doc.get("asset_ip")
    if not asset and asset_name:
        asset = _ip_fuer_name(asset_name)
    # den gepflegten Namen anzeigen, wenn es einen gibt. „U7Keller"

    # ist der Rohname aus der UniFi-Zeile, das Asset heisst „U7 Keller".
    # Kein Raten: ohne Treffer bleibt der Rohname.
    if asset_name:
        _schon = _schoner_name(asset_name)
        if _schon:
            asset_name = _schon
    # /: Bei WLAN-Ereignissen ist der Client das Subjekt, der AP

    # der Ort. Die Punkte dürfen nicht am AP hängen. Wenn die MAC zu einem
    # Asset führt, wird dieses zum betroffenen Gerät; der AP bleibt als Ort
    # in `ap_name`/`evidence` stehen.
    ist_wlan = str(regel.get("id") or "").startswith("wlan_")
    client_ip = doc.get("client_ip") if ist_wlan else None
    client_mac = str(doc.get("client_mac") or "").lower() if ist_wlan else ""
    client_name = _name_zu_mac(client_mac) if client_mac else None
    if ist_wlan and not client_ip and client_name:
        client_ip = _ip_fuer_name(client_name)
    if ist_wlan and client_ip:
        asset = client_ip
        asset_name = client_name or client_mac or asset_name
    gruppe = gruppe or quell_ip
    if str(regel.get("id") or "") == "firewall_out_blocked":
        # Die Firewall ist der Melder, nicht das betroffene Geraet.
        # Nur wenn sie selbst der Absender ist, bleibt sie das Subjekt.
        absender = str(doc.get("src_ip") or doc.get("from_ip")
                       or doc.get("client_ip") or "").strip()
        if absender and absender != "-":
            asset = absender
    if regel.get("asset_feld"):
        feld = str(regel.get("asset_feld") or "")
        wert = gruppe if feld == "gruppe" else doc.get(feld)
        if wert not in (None, "", "-"):
            asset = wert
    if not asset:
        asset = "-"
    if not asset_name and regel.get("asset_feld") and asset != "-":
        asset_name = asset

    titel = _titel(regel, anzahl, gruppe, fenster or 0)
    if vorher:
        titel = f"{titel} (vorher {vorher} Fehlversuche)"

    d = {
        "@timestamp": ts.isoformat(),
        "rule": regel["id"],
        "rule_id": regel["id"],
        # Das angegriffene Geraet, nicht der Angreifer.
        "asset_id": asset,
        "asset_ip": (asset if (ist_wlan and client_ip) or
                     (regel.get("asset_feld") and asset != "-")
                     else (doc.get("source_ip") or doc.get("asset_ip"))),
        "asset_name": asset_name,
        "indicator": gruppe,
        "domain": gruppe,
        "severity": regel.get("severity") or "medium",
        "title": titel,
        # ein Satz, der dasselbe sagt wie der Titel - ohne

        # Technik-Id, ohne MAC (die steht als `indicator` daneben), ohne
        # "Ereignis -". Fehlt eine Angabe, wird der Satz kuerzer.
        "text": (_alarmtext.alarmtext(
            regel,
            {"asset_name": asset_name, "host": doc.get("host"),
             # bei WLAN-Zeilen ist der Client das Subjekt und der AP

             # der Ort. `client_mac` kommt aus der Zeile, `device` ist der
             # Name des Accesspoints.
             "device": doc.get("device") or doc.get("ap_name"),
             "ap_name": doc.get("device") or doc.get("ap_name"),
             "client_mac": doc.get("client_mac"),
             # ueber die MAC suchen, nicht ueber den Namen.

             # _schoner_name vergleicht Namen - eine MAC findet dort nie
             # etwas, und der Satz zeigte nur die MAC.
             "client_name": _name_zu_mac(doc.get("client_mac")),
             "seit_tage": doc.get("seit_tage"),
             "from_ip": doc.get("from_ip") or doc.get("src_ip") or doc.get("client_ip"),
             "user": doc.get("user") or doc.get("account"),
             "gesamt": doc.get("gesamt")},
            anzahl=anzahl, fenster=fenster, gruppe=gruppe)
            if _alarmtext is not None else titel),
        "status": "open",
        "source": "collector",
        # ist das ein Alarm oder nur ein Zustand? Bei bekannten

        # WLAN-Geraeten ist es ein Zustand - er soll auf der Geraeteseite
        # stehen, nicht in der Alarmliste.
        "alarmrelevant": bool(regel.get("alarmrelevant", True)),
        "sofortalarm": bool(regel.get("sofortalarm")),
        "ziel_ip": doc.get("dst_ip") or doc.get("destination_ip")
                    or doc.get("remote_ip") or "",
        "ziel_port": doc.get("dst_port") or doc.get("destination_port")
                      or doc.get("port") or "",
        "rolle_zur_zeit": _rolle_raw(doc),
        "rolle_zum_treffer": _rolle_raw(doc),
        "originalzeile": str(doc.get("raw") or doc.get("message") or "")[:500],
        "evidence": {
            "ausloeser": str(doc.get("raw") or doc.get("message") or "")[:500],
            "ziel_ip": doc.get("dst_ip") or doc.get("destination_ip")
                        or doc.get("remote_ip") or doc.get("dst") or "",
            "ziel_port": doc.get("dst_port") or doc.get("destination_port")
                          or doc.get("port") or "",
            "rolle_zur_zeit": _rolle_raw(doc),
            "rolle_zum_treffer": _rolle_raw(doc),
            "rolle": _rolle_raw(doc),
            "rolle_klasse": _rolle_klasse(doc),
            "originalzeile": str(doc.get("raw") or doc.get("message") or "")[:500],
            "anzahl": anzahl,
            "fenster_s": int(fenster) if fenster else None,
            "aktion": doc.get("action"),
            "quelle": doc.get("quelle") or doc.get("source_kind"),
            "ap_name": (doc.get("device") or doc.get("ap_name")
                        if ist_wlan else None),
            "sofortalarm": bool(regel.get("sofortalarm")),
        },
    }
    # EINE Kennung je Regel + Gruppe. Vorher stand hier

    # `zeitraum if ... else int(ts.timestamp())` - ohne Meldefenster wurde
    # die SEKUNDE zur Kennung, und ein Zustand, der stundenlang gleich war,
    # hinterliess hunderte Dokumente. Gemessen 01.12.: 429 Dokumente fuer
    # `wlan_anmelde_sturm`, alle mit occurrences/gesamt = None.
    #
    # Jetzt: ohne Zeitraum keine Zeit in der Kennung. `schreibe()` zaehlt
    # `gesamt` am vorhandenen Dokument hoch - genau wie es fuer den

    # Tagesfall schon tat.
    if zeitraum is not None:
        if ident:
            d["_id"] = f"{regel['id']}:{gruppe}:{ident}:{zeitraum}"
        else:
            d["_id"] = f"{regel['id']}:{gruppe}:{zeitraum}"
    else:
        d["_id"] = f"{regel['id']}:{gruppe}"
    d["dedup_raw"] = d["_id"]
    if _alarmstufen is not None:
        _st = _alarmstufen.stufe(
            regel["id"],
            ip=doc.get("from_ip") or doc.get("src_ip") or doc.get("client_ip"),
            ti=(doc.get("evidence") or {}).get("ti") if isinstance(doc.get("evidence"), dict) else None,
            alarmrelevant=regel.get("alarmrelevant"),
        )
        d["alarm_stufe"] = _st
        d["alarmrelevant"] = bool(_alarmstufen.alarmrelevant(_st))
    return d


def _nicht_gefunden(e):
    return (getattr(e, "status_code", None) == 404
            or "404" in str(e) or "NotFound" in type(e).__name__)


def schreibe(alarme, client=None):
    """Alarme nach ndr-alerts. Fehler nur loggen, nie werfen."""
    if client is not None:
        _CLIENT[0] = client
    if not alarme:
        return 0
    if client is None:
        return 0
    geschrieben = 0
    for a in alarme:
        doc = dict(a)
        did = doc.pop("_id", None)

        # `gesamt` und `seit_tage` fortschreiben. Derselbe Client am

        # selben Tag landet unter derselben `_id` - also gibt es ein
        # vorhandenes Dokument, und die Zahl waechst, statt bei jedem Alarm
        # neu zu beginnen.
        if did:
            try:
                alt = client.get(index=ALERT_INDEX, id=did,
                                 _source=["evidence", "gesamt", "seit_tage",
                                          "@timestamp", "status",
                                          "whitelisted_by", "occurrences",
                                          "first_seen", "erster_auftritt",
                                          "status_changed_at",
                                          "status_changed_by",
                                          "status_note"])
                alt_src = alt.get("_source") or {}
            except Exception as e:
                if not _nicht_gefunden(e):
                    print(f"[sofort] Alarm {did} nicht lesbar: {str(e)[:100]}",
                          flush=True)
                    continue
                alt_src = {}
            if alt_src:
                # Was ein Mensch geschlossen oder ausgeblendet hat,

                # holt kein Sammler-Lauf zurueck. Vorher setzte jeder Lauf
                # `status: open` und machte das Schliessen wirkungslos.
                if (alt_src.get("whitelisted_by")
                        or str(alt_src.get("status") or "open")
                        not in ("open", "acknowledged")):
                    continue
                # `status` eines "Gesehen" (acknowledged) bleibt

                # stehen; `open` bleibt offen. Nur geschlossene/ausgeblendete
                # Dokumente sperren oben. Menschen-Felder mitschreiben.
                doc["status"] = alt_src.get("status") or "open"
                for feld in ("status_changed_at", "status_changed_by",
                             "status_note"):
                    if alt_src.get(feld) is not None:
                        doc[feld] = alt_src[feld]
                vorher_gesamt = int(alt_src.get("gesamt") or 0)
                anzahl = int((doc.get("evidence") or {}).get("anzahl") or 0)
                doc["gesamt"] = vorher_gesamt + anzahl
                # `occurrences` mitzaehlen - wie viele Auswertungen

                # diesen Alarm gesehen haben. Ohne die Zahl weiss niemand,
                # ob ein Zustand einmal oder hundertmal gemeldet wurde.
                doc["occurrences"] = int(alt_src.get("occurrences") or 0) + 1
                # `first_seen` bleibt stehen; `last_seen` ist der Lauf.
                doc["first_seen"] = (alt_src.get("first_seen")
                                     or alt_src.get("@timestamp")
                                     or doc.get("@timestamp"))
                doc["last_seen"] = doc.get("@timestamp")
                # `seit_tage`: seit dem ERSTEN Auftreten dieses Alarms.
                erster = alt_src.get("erster_auftritt") or alt_src.get("@timestamp")
                doc["erster_auftritt"] = erster
                try:
                    from datetime import datetime as _dt, timezone as _tz
                    t0 = _dt.fromisoformat(str(erster).replace("Z", "+00:00"))
                    if t0.tzinfo is None:
                        t0 = t0.replace(tzinfo=_tz.utc)
                    doc["seit_tage"] = max(0, (_dt.now(_tz.utc) - t0).days)
                except Exception:
                    doc["seit_tage"] = None
            else:
                doc["gesamt"] = int((doc.get("evidence") or {}).get("anzahl") or 0)
                doc["erster_auftritt"] = doc.get("@timestamp")
                doc["seit_tage"] = 0

            # den TEXT neu bauen, jetzt wo gesamt und seit_tage

            # stehen. In _alarm() waren sie noch nicht bekannt - der
            # Nebensatz "seit 5 Tagen, 117 Mal" erschien deshalb nie.
            if _alarmtext is not None:
                try:
                    doc["text"] = _alarmtext.alarmtext(
                        {"id": doc.get("rule_id")},
                        {**(a.get("evidence") or {}),
                         "device": a.get("asset_name"),
                         "ap_name": a.get("asset_name"),
                         "client_mac": a.get("indicator"),
                         "client_name": _name_zu_mac(a.get("indicator")),
                         "seit_tage": doc.get("seit_tage"),
                         "gesamt": doc.get("gesamt")},
                        anzahl=(doc.get("evidence") or {}).get("anzahl"),
                        fenster=(doc.get("evidence") or {}).get("fenster_s"),
                        gruppe=a.get("indicator"))
                except Exception as e:
                    print(f"[t111a] Text: {str(e)[:80]}", flush=True)
        try:
            if did:
                client.index(index=ALERT_INDEX, id=did, body=doc,
                             refresh=False)
            else:
                client.index(index=ALERT_INDEX, body=doc, refresh=False)
            geschrieben += 1
        except Exception as e:
            print(f"[sofort] schreiben {did}: {str(e)[:120]}", flush=True)
            continue

    # Befunde je Alarm. Derselbe Alarm traegt seine `_id` - der Befund

    # bekommt `sofort-<id>`, damit er nicht doppelt entsteht (Regel 4).
    if _findings is not None:
        try:
            n = _findings.schreibe(alarme, client)
            if n:
                print("[t76] " + str(n) + " Befund(e) geschrieben", flush=True)
        except Exception as e:
            print(f"[t76] Befunde: {str(e)[:110]}", flush=True)
    return geschrieben


def statistik():
    """Zaehler fuer das Log."""
    with _sperre:
        return {"gruppen": len(_zaehler), "regeln": len(_regeln or [])}
