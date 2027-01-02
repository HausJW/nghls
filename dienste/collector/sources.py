# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": source_kind und DSM-Parser fuer den Collector.


Prinzip: Erst die Daten verstehen, dann parsen. Der Auftrag war eindeutig -
nur Formate parsen, die wirklich vorkommen. Gemessen am 13.11.:

    38 Synology-Events, ALLE identisch:
    "User [NasAdmin] from [PVE(192.0.2.54)] via [CIFS(SMB3)] accessed
     shared folder [Software]."

Also gibt es genau einen Parser. Alles andere bekommt dsm_action "unbekannt"
und wird gezaehlt - nicht geraten.
"""
import ipaddress
import json
import os
import re

from sources_bootstrap import sicherstellen as _sources_sicherstellen

SOURCES_FILE = os.getenv("SOURCES_FILE", "/app/sources.yaml")


def _parse_sources_datei(pfad):
    """sources.yaml lesen: kind -> [adressen oder bereiche].

    Eigener Mini-Parser, damit der Collector keine neue Abhaengigkeit braucht.
    Format: 'kind:' auf Spalte 0, darunter '  - 10.0.0.1' oder
    '  - 10.0.0.1-10.0.0.5' und optional '  transporte: syslog, ipfix'.

    : Die Datei vermischte Adresse, Geraeteart und Transport. Der

    Abschnitt `ipfix:` heisst "diese Adresse exportiert Flows", nicht
    "jeder Verkehr dieser Adresse ist ipfix". Darum liefert der Parser
    jetzt auch die Transporte je Art.
    """
    ergebnis = {}
    transporte = {}
    try:
        with open(pfad, encoding="utf-8") as f:
            aktuell = None
            for roh in f:
                zeile = roh.split("#", 1)[0].rstrip()
                if not zeile.strip():
                    continue
                if not zeile.startswith(" ") and zeile.rstrip().endswith(":"):
                    aktuell = zeile.rstrip()[:-1].strip()
                    ergebnis.setdefault(aktuell, [])
                    continue
                if not aktuell:
                    continue
                inhalt = zeile.strip()
                if inhalt.startswith("- "):
                    ergebnis[aktuell].append(inhalt[2:].strip())
                elif inhalt.lower().startswith("transporte:"):
                    roh_werte = inhalt.split(":", 1)[1]
                    werte = {w.strip().lower()
                             for w in re.split(r"[,\s]+", roh_werte)
                             if w.strip()}
                    if werte:
                        transporte[aktuell] = werte
    except FileNotFoundError:
        print(f"[sources] {pfad} fehlt - alles wird 'unbekannt'", flush=True)
    except Exception as e:
        print(f"[sources] {pfad} nicht lesbar: {str(e)[:80]}", flush=True)
    return ergebnis, transporte


def _transport_vorgabe(kind):
    """Alte Datei ohne `transporte:`: ipfix kann nur IPFIX, Rest nur Syslog.

    -3: `ipfix:` bleibt damit "IPFIX only"; Syslog derselben Adresse

    ist `unbekannt` statt falsch beschriftet (I2: Fehler != erfunden).
    """
    return {"ipfix"} if kind == "ipfix" else {"syslog"}


# die Zone des Sammlers. Gesetzt in der Einrichtung; ohne Wert

# bleibt es bei UTC - dann steht es wenigstens im `tz_used`.
# Die Installation setzt DISPLAY_TZ (compose,.env.example) -

# das ist die Zone des Betreibers. Sie ist die Vorgabe fuer Quellen
# ohne eigenen Eintrag. NGHLS_ZEITZONE/NDR_ZEITZONE bleiben als
# gezieltes Einzelsetzen moeglich.
STANDARD_ZONE = (os.getenv("NGHLS_ZEITZONE")
                 or os.getenv("NDR_ZEITZONE")
                 or os.getenv("DISPLAY_TZ")
                 or os.getenv("TZ")
                 or "")


def _parse_zonen_datei(pfad):
    """Zonen je Art lesen.

    Format in sources.yaml:
        zonen:
          unifi-ap: Europe/Berlin
          udm: Europe/Berlin
          synology: Europe/Berlin
          adguard: utc

    Fehlt eine Art, gilt UTC - nicht die lokale Zone. Eine falsche Stunde ist
    schlimmer als eine ehrliche Null.
    """
    zonen = {}
    try:
        with open(pfad, encoding="utf-8") as f:
            aktuell = None
            for roh in f:
                zeile = roh.split("#", 1)[0].rstrip()
                if not zeile.strip():
                    continue
                tiefe = len(zeile) - len(zeile.lstrip())
                if not zeile.startswith(" "):
                    aktuell = zeile.rstrip(":").strip()
                    continue
                if aktuell == "zonen" and tiefe >= 2 and ":" in zeile:
                    art, _, zone = zeile.strip().partition(":")
                    zonen[art.strip()] = zone.strip()
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[sources] Zonen nicht lesbar: {str(e)[:60]}", flush=True)
    return zonen


_NAME_CACHE = {}
_NAME_TTL = 300.0


def _loese_name(eintrag):
    """'ndr-dns' -> '172.18.0.5'. Eine IP bleibt, wie sie ist.

    Rueckgabe: (adresse, fehler). `fehler` ist ein Satz oder "".

    Nur EIN Label ohne Punkt gilt als Container-Name - 'fritz.box' waere
    ein DNS-Name und wird nicht aufgeloest, das ist Absicht: eine Quelle
    soll eine feste Adresse haben, kein wechselndes DNS-Ergebnis.
    """
    e = str(eintrag or "").strip()
    if not e:
        return "", "leer"
    # IP oder Bereich? Dann nichts tun.
    if re.match(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}(-[0-9]{1,3}(\.[0-9]{1,3}){3})?$", e):
        return e, ""
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]*$", e):
        return e, f"'{e}' ist weder IP noch Container-Name"
    import time as _time
    jetzt = _time.time()
    _alt = _NAME_CACHE.get(e)
    if _alt and jetzt - _alt[0] < _NAME_TTL:
        return _alt[1], _alt[2]
    try:
        import socket
        ip = socket.gethostbyname(e)
        _NAME_CACHE[e] = (jetzt, ip, "")
        return ip, ""
    except Exception as ex:
        fehler = (f"'{e}' laesst sich nicht aufloesen ({str(ex)[:50]}). "
                  f"Diese Quelle bekommt keine Ereignisse zugeordnet.")
        _NAME_CACHE[e] = (jetzt, e, fehler)
        return e, fehler


class SourceKind:
    """IP -> source_kind. Liest bei mtime-Aenderung neu.

    : Das Formular schreibt in dieselbe Datei. Ohne Neuladen wirkt eine

    neue Quelle erst nach einem Neustart des Collectors.
    """

    def __init__(self, pfad=None):
        self.pfad = pfad or SOURCES_FILE
        # -Auflage: fehlende Datei anlegen, statt still "alles unbekannt".

        _sources_sicherstellen(self.pfad)
        self.netze = []
        self._mtime = None
        self.zonen = {}
        self._lade()

    def _lade(self):
        """Datei lesen und Netze aufbauen."""
        self.netze = []
        roh, transporte = _parse_sources_datei(self.pfad)
        # Container-Namen vor dem Bau der Netze aufloesen.

        aufgeloest = {}
        for kind, eintraege in roh.items():
            liste = []
            for e in eintraege:
                a, fehler = _loese_name(e)
                if fehler:
                    print(f"[sources] {kind}: {fehler}", flush=True)
                if a:
                    liste.append(a)
            aufgeloest[kind] = liste
        roh = aufgeloest
        # -4: eine Adresse in zwei Abschnitten ist ein Fehler in der

        # Quelle der Wahrheit - melden, nicht still die letzte nehmen.
        gesehen = {}
        for kind, eintraege in roh.items():
            for e in eintraege:
                gesehen.setdefault(str(e).strip(), []).append(kind)
        self.doppelt = sorted(
            e for e, kinds in gesehen.items() if len(set(kinds)) > 1)
        for e in self.doppelt:
            print(f"[sources] {e} steht in mehreren Abschnitten: "
                  f"{', '.join(sorted(set(gesehen[e])))}", flush=True)

        for kind, eintraege in roh.items():
            tr = set(transporte.get(kind) or _transport_vorgabe(kind))
            for e in eintraege:
                try:
                    if "-" in e and not e.startswith("-"):
                        a, b = e.split("-", 1)
                        # Bereich: alle Adressen dazwischen als /32-Netze waeren
                        # teuer. Statt dessen als Netz behandeln, wenn moeglich.
                        start = ipaddress.ip_address(a.strip())
                        ende = ipaddress.ip_address(b.strip())
                        for netz in ipaddress.summarize_address_range(start, ende):
                            self.netze.append((netz, kind, tr))
                    elif "/" in e:
                        # Die Oberflaeche erlaubt CIDR (bis /24).

                        # Ohne diesen Zweig wurde "10.0.0.0/24/32" gebaut,
                        # verworfen und die Quelle still ignoriert.
                        self.netze.append(
                            (ipaddress.ip_network(e, strict=False), kind, tr))
                    else:
                        self.netze.append(
                            (ipaddress.ip_network(e + "/32", strict=False), kind, tr))
                except Exception as ex:
                    print(f"[sources] {kind}: '{e}' ungueltig ({str(ex)[:40]})",
                          flush=True)
        self.zonen = _parse_zonen_datei(self.pfad)
        try:
            import os
            self._mtime = os.path.getmtime(self.pfad)
        except OSError:
            self._mtime = None
        print(f"[sources] {len(self.netze)} Netze fuer "
              f"{len({k for _, k, _tr in self.netze})} Arten geladen", flush=True)

    def _neu_laden_wenn_geaendert(self):
        """Neu lesen, wenn die Datei sich geaendert hat."""
        import os
        try:
            m = os.path.getmtime(self.pfad)
        except OSError:
            return False
        if m != self._mtime:
            print(f"[sources] Datei geaendert - neu geladen", flush=True)
            self._lade()
            return True
        return False

    def zone(self, ip):
        """Zeitzone fuer diese Quelle.

        : GEMESSEN - fuer eine NICHT eingetragene Quelle gab es

        "utc", und die Ortszeit (14:19 CET) wurde als 14:19 UTC gespeichert
        - eine Stunde in der Zukunft. `ingested_at` zeigte 13:19 UTC.

        Jetzt: fehlt die Quelle in `zonen:`, gilt die Zone des SAMMLERS
        (`STANDARD_ZONE`), nicht UTC. Im Zweifel die Zone, die in der
        Einrichtung gesetzt wurde.
        """
        art = self.kind(ip)
        z = self.zonen.get(art, "")
        if z and z.strip().lower() != "utc":
            return z.strip()
        # Unbekannt: die Zone des Sammlers. Ist auch die nicht gesetzt,
        # bleibt es bei UTC - aber dann ist es ehrlich UTC und nicht
        # "eigentlich Ortszeit".
        return STANDARD_ZONE or None

    def zone_unbekannt(self, ip):
        """: kommt die Zone aus der Vorgabe statt aus der Quelle?


        Der Aufrufer meldet das EINMAL je Adresse, nicht je Satz.
        """
        art = self.kind(ip)
        z = self.zonen.get(art, "")
        return not (z and z.strip().lower() != "utc")

    def kind(self, ip, transport=None):
        """Art der Adresse - nur fuer einen Transport, den die Art spricht.

        : `kind(ip, "syslog")` fuer Syslog, `kind(ip, "ipfix")` fuer

        Flows. Ohne Transport (Zone, Anzeige) gilt der erste Treffer.
        """
        self._neu_laden_wenn_geaendert()
        try:
            a = ipaddress.ip_address(ip)
        except Exception:
            return "unbekannt"
        for netz, kind, transporte in self.netze:
            if a not in netz:
                continue
            if transport is None or not transporte or transport in transporte:
                return kind
        return "unbekannt"


# ---------------------------------------------------------------- DSM
# Gemessen (13.11.): eine Form. Regex bewusst eng - was nicht passt, wird
# nicht geraten, sondern als unbekannt gezaehlt.
RE_DSM_SHARE = re.compile(
    r"User\s+\[(?P<user>[^\]]+)\]\s+"
    r"from\s+\[(?P<from_host>[^\(\]]+)\((?P<from_ip>[0-9a-fA-F\.:]+)\)\]\s+"
    r"via\s+\[(?P<protocol>[^\]]+)\]\s+"
    r"accessed\s+shared\s+folder\s+\[(?P<share>[^\]]+)\]",
    re.IGNORECASE,
)

# Weitere Formen, die im Auftrag genannt sind, aber noch NICHT gesehen wurden.
# Sie sind hier vorbereitet, tragen aber den Vermerk "nicht gemessen".
RE_DSM_TESTMSG = re.compile(
    r"Test\s+message\s+from\s+Synology\s+Syslog\s+Client\s+from\s+\((?P<ip>[0-9a-fA-F\.:]+)\)",
    re.IGNORECASE,
)


# Die drei uebrigen DSM-Formen. Gemessen am 16.11. im Bestand.

#
#   User [NasAdmin] from [192.0.2.90] failed to log in via [DSM] due to
#       authorization failure.
#   User [NasAdmin] from [192.0.2.90] logged in via [DSM].
#   System SYSTEM:\tSystem successfully registered [203.0.113.159] to
#       [nas.example.test] in DDNS server [Synology].
#   SYSTEM:\t[WebDAV][WebDAV 1] Backup task started.
RE_DSM_LOGIN_FAIL = re.compile(
    r"User\s+\[(?P<user>[^\]]+)\]\s+from\s+\[(?P<from_ip>[0-9a-fA-F\.:]+)\]"
    r"(?:\((?P<from_host>[^)]*)\))?\s+failed\s+to\s+log\s+in",
    re.IGNORECASE)
RE_DSM_LOGIN_OK = re.compile(
    r"User\s+\[(?P<user>[^\]]+)\]\s+from\s+\[(?P<from_ip>[0-9a-fA-F\.:]+)\]"
    r"(?:\((?P<from_host>[^)]*)\))?\s+logged\s+in",
    re.IGNORECASE)
# DSM 7 schreibt den Erfolg nicht als "logged in", sondern:
#   User [NasAdmin] from [192.0.2.90] signed in to [DSM] successfully via [password].
RE_DSM_SIGNED_IN = re.compile(
    r"User\s+\[(?P<user>[^\]]+)\]\s+from\s+\[(?P<from_ip>[0-9a-fA-F\.:]+)\]"
    r"(?:\((?P<from_host>[^)]*)\))?\s+signed\s+in\s+to\s+\[DSM\]\s+"
    r"successfully",
    re.IGNORECASE)
RE_DSM_DDNS = re.compile(
    r"registered\s+\[(?P<ip>[0-9a-fA-F\.:]+)\]\s+to\s+\[(?P<name>[^\]]+)\]",
    re.IGNORECASE)
# /2 gemessen: ein ODER zwei Klammern vor "Backup task", und mehr

# Verben als im Auftrag genannt. "Backup task finished successfully."
# traegt kein zweites Klammerpaar.
RE_DSM_BACKUP = re.compile(
    r"\[(?P<dienst>[^\]]+)\](?:\[(?P<aufgabe>[^\]]+)\])?\s*"
    r"[Bb]ackup\s+task\s+(?P<was>started|stopped|finished|failed|"
    r"completed|cancelled)",
    re.IGNORECASE)

# "Rotate version", "Version rotation started|completed", "Trigger version
# rotation" - dieselbe Aufgabe in vier Schritten. Ohne das bleiben sie
# unbekannt und die Rotation faellt in keiner Anzeige auf.
RE_DSM_ROTATION = re.compile(
    r"\[(?P<dienst>[^\]]+)\]\s*(?:\[(?P<aufgabe>[^\]]+)\])?\s*"
    r"(?:(?P<was>Trigger version rotation)"
    r"|(?P<was2>Version rotation (?:started|completed))"
    r"|(?P<was3>Rotate version))",
    re.IGNORECASE)

# "System successfully started [Central Management System]."
RE_DSM_SYSTEM = re.compile(
    r"System\s+successfully\s+(?P<was>started|stopped)\s+"
    r"\[(?P<was_was>[^\]]+)\]",
    re.IGNORECASE)
RE_DSM_IP_KLAMMER = re.compile(
    r"(?P<host>[\w\.\-]+)\((?P<ip>[0-9a-fA-F\.:]+)\)")


RE_HA_LOGIN = re.compile(
    r"Login attempt or request with invalid authentication from\s+"
    # HA schickt oft den Hostnamen und die IP in Klammern dahinter:
    # "from 203.0.113.4.bc.googleusercontent.com (192.0.2.34)."
    r"(?P<von>[^\s(]+)(?:\s*\((?P<ip>[0-9a-fA-F:.]+)\))?"
    r"\.?\s*Requested URL:\s*'(?P<url>[^']*)'\.?"
    r"(?:\s*\((?P<ua>.+)\))?\s*$", re.S)
RE_HA_ZAEHLER = re.compile(r"\((?P<n>\d+)x\)")


def parse_ha(message):
    """Felder aus einer Home-Assistant-Meldung.

    HA schickt keinen RFC-3164-Kopf, sondern "<84> homeassistant <Text>".
    Der Login-Fehlversuch ist die Meldung, die uns interessiert:

        Login attempt or request with invalid authentication from 192.0.2.90
        (192.0.2.90). Requested URL: '/auth/login_flow/...' (Mozilla/5.0 ...)

    `from_ip` ist der Client, `source_ip` bleibt der Absender (192.0.2.52).
    """
    aus = {"action": None, "outcome": None, "from_ip": None,
           "url": None, "user_agent": None, "attempt_count": None}
    msg = message or ""

    z = RE_HA_ZAEHLER.search(msg)
    if z:
        try:
            aus["attempt_count"] = int(z.group("n"))
        except ValueError:
            pass

    m = RE_HA_LOGIN.search(msg)
    if m:
        aus.update({
            "action": "login_fail",
            "outcome": "fail",
            "from_ip": m.group("ip") or m.group("von"),
            "url": (m.group("url") or "")[:300] or None,
            "user_agent": (m.group("ua") or "")[:200] or None,
        })
    return aus


# ---------------------------------------------------------------- Login allgemein
# Dieselben Felder wie HA/DSM, damit eine Regel alle Dienste zusammen lesen
# kann: action=login_fail|login_ok, outcome=fail|success, from_ip, user.
# Gemessene/uebliche Formen:
#   Proxmox:  pveum[...]: authentication failure; rhost=[192.0.2.54] user=root@pam
#             pvedaemon[...]: <root@pam> successful auth for user 'root@pam'
#             pveum[...]: successful auth for user 'root@pam' from '192.0.2.54'
#   SSH/UDM:  sshd[...]: Failed password for root from 192.0.2.90 port 22 ssh2
#             sshd[...]: Accepted password for root from 192.0.2.90 port ...
RE_LOGIN_FAIL = re.compile(
    r"(?:authentication\s+failure\s*;\s*rhost=\[?(?P<ip1>[0-9a-fA-F:.]+)\]?"
    r"[\s\S]*?user=(?P<user1>\S+)"
    r"|Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<user2>\S+)\s+from\s+(?P<ip2>[0-9a-fA-F:.]+)"
    r"|Invalid\s+user\s+(?P<user3>\S+)\s+from\s+(?P<ip3>[0-9a-fA-F:.]+))",
    re.IGNORECASE)
RE_LOGIN_OK = re.compile(
    r"(?:successful\s+auth\s+for\s+user\s+['\"]?(?P<user1>[^'\"\s]+)['\"]?"
    r"(?:\s+from\s+['\"]?(?P<ip1>[0-9a-fA-F:.]+)['\"]?)?"
    r"|Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+"
    r"for\s+(?P<user2>\S+)\s+from\s+(?P<ip2>[0-9a-fA-F:.]+))",
    re.IGNORECASE)


def parse_login(message):
    """Login-Fehlversuch/-Erfolg aus Proxmox-, UniFi-/SSH- und DSM-Zeilen."""
    aus = {"action": None, "outcome": None, "from_ip": None, "user": None}
    msg = message or ""

    m = RE_LOGIN_OK.search(msg)
    if m:
        aus.update({
            "action": "login_ok",
            "outcome": "success",
            "user": m.group("user1") or m.group("user2"),
            "from_ip": m.group("ip1") or m.group("ip2"),
        })
        return aus

    m = RE_LOGIN_FAIL.search(msg)
    if m:
        aus.update({
            "action": "login_fail",
            "outcome": "fail",
            "user": m.group("user1") or m.group("user2") or m.group("user3"),
            "from_ip": m.group("ip1") or m.group("ip2") or m.group("ip3"),
        })
    return aus


def parse_dsm(message):
    """Felder aus einer DSM-Nachricht. Gibt immer ein Dict zurueck.

    `dsm_action` ist 'unbekannt', wenn keine Form passt. Der Aufrufer zaehlt das.
    """
    aus = {
        "dsm_action": "unbekannt",
        "user": None,
        "from_host": None,
        "from_ip": None,
        "protocol": None,
        "share": None,
    }
    msg = message or ""

    m = RE_DSM_SHARE.search(msg)
    if m:
        aus.update({
            "dsm_action": "share_access",
            "user": m.group("user"),
            "from_host": m.group("from_host"),
            "from_ip": m.group("from_ip"),
            "protocol": m.group("protocol"),
            "share": m.group("share"),
            # der Auftrag will client_ip und aktion auch bei SMB.

            "client_ip": m.group("from_ip"),
            "aktion": "access",
            "dienst": "smb",
        })
        return aus

    t = RE_DSM_TESTMSG.search(msg)
    if t:
        aus.update({"dsm_action": "test", "from_ip": t.group("ip")})
        return aus

    # Tabs und doppelte Leerzeichen weg - die DSM-Zeilen sind

    # tab-getrennt und mit Einrueckung. Die Originalzeile bleibt in
    # `message` (der Aufrufer setzt sie), hier zaehlt nur das Zerlegen.
    flach = " ".join(str(msg).replace("\t", " ").split())

    m = RE_DSM_LOGIN_FAIL.search(flach)
    if m:
        aus.update({
            "dsm_action": "login_fail",
            "aktion": "login_fail",
            "user": m.group("user"),
            "from_ip": m.group("from_ip"),
            "from_host": m.group("from_host"),
            "dienst": "login",
        })
        return aus

    m = (RE_DSM_LOGIN_OK.search(flach)
         or RE_DSM_SIGNED_IN.search(flach))
    if m:
        aus.update({
            "dsm_action": "login_ok",
            "aktion": "login_ok",
            "user": m.group("user"),
            "from_ip": m.group("from_ip"),
            "from_host": m.group("from_host"),
            "dienst": "login",
        })
        return aus

    m = RE_DSM_BACKUP.search(flach)
    if m:
        aus.update({
            "dsm_action": "backup",
            "aktion": "system",
            "dienst": m.group("dienst"),
            "aufgabe": m.group("aufgabe"),
            "stand": m.group("was").lower(),
        })
        return aus

    m = RE_DSM_ROTATION.search(flach)
    if m:
        was = m.group("was") or m.group("was2") or m.group("was3")
        aus.update({
            "dsm_action": "backup",
            "aktion": "system",
            "dienst": (m.group("dienst") or "").strip(),
            "aufgabe": (m.group("aufgabe") or "").strip() or None,
            "stand": was.lower().replace(" ", "_"),
        })
        return aus

    m = RE_DSM_SYSTEM.search(flach)
    if m:
        aus.update({
            "dsm_action": "system",
            "aktion": "system",
            "dienst": "cms",
            "aufgabe": m.group("was_was"),
            "stand": m.group("was").lower(),
        })
        return aus

    m = RE_DSM_DDNS.search(flach)
    if m:
        aus.update({
            "dsm_action": "system",
            "aktion": "system",
            "dienst": "ddns",
            "from_ip": m.group("ip"),
            "domain": m.group("name"),
        })
        return aus

    return aus


def ist_test(doc):
    """A-244: Testnachrichten sind erkennbar und werden ausgewertet ausgeschlossen."""
    return (doc or {}).get("dsm_action") == "test"


# ---------------------------------------------------------------- nginx
# nginx-Zeilen kommen ueber journald, nicht ueber eine Datei.

#
# access:  192.0.2.50 - - [16/Nov/2026:13:00:00 +0100] "GET /api HTTP/1.1" 200 1234 "-" "curl/8.0"
# error:   2026/11/16 13:00:00 [error] 42#42: *7 open() "/x" failed (2: No such file)
#
# Die access-Zeile kann in einer journald-Nachricht mit Zeitstempel davor
# stehen ("2026-11-16T13:00:00+01:00 host nginx[42]: ..."). Der Parser sucht
# die Anführungszeichen und den Status - nicht den Anfang der Zeile.

# CEF-Zeilen der UDM-Firewall.

# Nov 16 16:30:16 Dream-Machine ... CEF:0|Ubiquiti|UniFi Network|11.0.99|203|
# Blocked by Firewall|4|UNIFIcategory=Security UNIFIhost=... proto=TCP ...
# Der Syslog-Kopf steht davor und wird hier abgeschnitten: alles bis zum
# letzten "CEF:" ist Kopf (dasselbe Muster wie H-6 bei Home Assistant).
RE_CEF = re.compile(r"CEF:(?P<ver>\d+)\|(?P<her>[^|]*)\|(?P<prod>[^|]*)\|"
                    r"(?P<pver>[^|]*)\|(?P<sign>[^|]*)\|(?P<name>[^|]*)\|"
                    r"(?P<schw>[^|]*)\|(?P<ext>.*)$")

# Die Erweiterungen sind "schluessel=wert"-Paare, durch Leerzeichen getrennt.
# Werte duerfen Leerzeichen enthalten ("IOT block Rule") - deshalb nicht
# stumpf splitten, sondern an den naechsten "wort=" grenzen.
RE_CEF_KV = re.compile(r"(?:^|\s)(?P<k>[A-Za-z][\w.\-]*)=(?P<v>.*?)"
                       r"(?=\s+[A-Za-z][\w.\-]*=|$)", re.S)


def parse_udm_firewall(meldung):
    """Zerlegt eine CEF-Zeile der UDM-Firewall.

    Liefert {} wenn es keine CEF-Zeile ist - dann laeuft die Zeile als
    normales udm weiter.
    """
    text = str(meldung or "").strip()
    if "CEF:" not in text:
        return {}
    # Kopf abschneiden: alles bis zum LETZTEN "CEF:" am Anfang.
    idx = text.rfind("CEF:")
    if idx < 0:
        return {}
    m = RE_CEF.search(text[idx:])
    if not m:
        return {}

    ext = {}
    for kv in RE_CEF_KV.finditer(m.group("ext")):
        ext[kv.group("k")] = kv.group("v").strip()

    # Die UDM schickt ueber diesen Kanal nicht nur Firewall-Ereignisse:
    # 400-404 sind Client-Geraete (verbunden, getrennt, Roaming). Alle als
    # "firewall" zu zaehlen waere eine Luege in der Anzeige.
    try:
        sig_int = int(m.group("sign").strip())
    except ValueError:
        sig_int = 0
    if 400 <= sig_int < 500:
        art, dienst = "udm-client", "client"
    else:
        art, dienst = "udm-firewall", "firewall"

    doc = {
        "quelle": art, "source_kind": art,
        "dienst": dienst,
        "cef_hersteller": m.group("her").strip()[:60],
        "cef_produkt": m.group("prod").strip()[:60],
        "cef_version": m.group("pver").strip()[:20],
        "signatur": m.group("sign").strip()[:20],
        "signatur_name": m.group("name").strip()[:120],
    }
    # Die CEF-Zahl ist NICHT unser Schweregrad. Deshalb eigener Feldname.
    try:
        doc["schwere"] = int(m.group("schw"))
    except ValueError:
        pass

    if ext.get("act"):
        doc["action"] = ext["act"].lower()[:20]
    if ext.get("app"):
        doc["app"] = ext["app"][:60]
    if ext.get("proto"):
        doc["proto"] = ext["proto"].upper()[:10]
    for feld, quelle in (("src_port", "spt"), ("dst_port", "dpt")):
        roh = ext.get(quelle)
        if roh and roh.isdigit():
            doc[feld] = int(roh)
    for feld, quelle in (("src_ip", "src"), ("dst_ip", "dst")):
        roh = (ext.get(quelle) or "").strip()
        if roh and re.match(r"^[0-9a-fA-F:.]+$", roh):
            doc[feld] = roh[:45]
    # Die Regel loggt oft nur das Ziel. Dann NICHT raten: das Feld weg
    # lassen und ehrlich vermerken, dass es fehlt. Die Regel drauf

    # zaehlt dann je Ziel.
    if "src_ip" not in doc:
        doc["src_fehlt"] = True
    if ext.get("UNIFIpolicyName"):
        doc["policy"] = ext["UNIFIpolicyName"][:120]
    if ext.get("UNIFIdirection"):
        doc["richtung"] = ext["UNIFIdirection"].lower()[:20]
    if ext.get("deviceInboundInterface"):
        doc["vlan_von"] = ext["deviceInboundInterface"][:60]
    if ext.get("deviceOutboundInterface"):
        doc["vlan_nach"] = ext["deviceOutboundInterface"][:60]
    if ext.get("UNIFIrisk"):
        doc["risiko"] = ext["UNIFIrisk"].lower()[:20]

    # Blockiert ist ein Ereignis, kein Alarm. Gruppieren bleibt erlaubt:
    # 500 gleiche Blocks sind EIN Befund, nicht 500.
    if dienst == "client":
        # Ein einzelner Verbindungsaufbau ist eine Beobachtung. Gruppiert
        # wird er nicht - sonst verschwindet, WANN ein Geraet kam.
        doc["event_type"] = "observation"
    elif doc.get("action") == "blocked":
        doc["event_type"] = "observation"
    else:
        doc["event_type"] = "firewall"
    return doc


RE_NGX_ACCESS = re.compile(
    r'(?P<ip>[\d.:a-fA-F]+)\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<zeit>[^\]]+)\]\s+'
    r'"(?P<methode>[A-Z]+)\s+(?P<pfad>[^\s"]+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)')

RE_NGX_UA = re.compile(r'"([^"]*)"\s*$')

RE_NGX_ERROR = re.compile(
    r'(?P<zeit>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<stufe>\w+)\]\s+(?P<pid>\d+)#(?P<tid>\d+):\s+'
    r'(?:\*(?P<n>\d+)\s+)?(?P<meldung>.+)$')


# Schwere aus dem HTTP-Status. Dieselbe Skala wie im Rest des

# Projekts (info/warn/error) - nicht die CEF-Zahl der Firewall.
def _severity_aus_status(status):
    """4xx -> warn, 5xx -> error, sonst info."""
    try:
        st = int(status)
    except (TypeError, ValueError):
        return "info"
    if 500 <= st < 600:
        return "error"
    if 400 <= st < 500:
        return "warn"
    return "info"


def _ist_privat(adresse):
    """Ist die Adresse aus einem privaten Netz? Ohne ipaddress-Modul-Risiko."""
    import ipaddress
    a = str(adresse or "").strip()
    if not a:
        return False
    # upstream_addr kann "172.18.0.5:8080" sein - Port abschneiden.
    if ":" in a and not a.count(":") > 2:
        a = a.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(a).is_private
    except ValueError:
        return False


def _pfad_aus_request(request):
    """'GET /nghls?x=1 HTTP/2.0' -> '/nghls'.

    Methode vorn, Protokoll hinten, Query weg (: die Query enthaelt oft

    Tokens und gehoert nicht in ein Feld, das nach Pfaden gruppiert).
    """
    teile = str(request or "").split()
    pfad = teile[1] if len(teile) >= 2 else (teile[0] if teile else "")
    return pfad.split("?", 1)[0][:300]


def _offset_aus_zeit(wert):
    """'24/Nov/2026:21:04:11 +0100' -> '+0100'. Sonst ''."""
    teile = str(wert or "").rsplit(" ", 1)
    if len(teile) == 2 and re.fullmatch(r"[+-]\d{4}", teile[1]):
        return teile[1]
    return ""


def parse_nginx(meldung):
    """Eine nginx-Zeile auswerten. Gibt {} wenn es keine ist.

    Beide Formen in einer Funktion: der Aufrufer weiss nicht, ob nginx
    access oder error geschrieben hat.
    """
    text = str(meldung or "").strip()
    if not text:
        return {}

    # Nginx Proxy Manager schreibt JSON je Zeile. VOR den Regexen -

    # ein JSON-Objekt kann Zeichen enthalten, die eine Regex verwirren.
    if text.startswith("{"):
        try:
            d = json.loads(text)
        except Exception:
            d = None
        if isinstance(d, dict) and ("remote_addr" in d or "request" in d):
            doc = {"quelle": "nginx", "source_kind": "nginx",
                   "dienst": "access"}
            if d.get("remote_addr"):
                doc["client_ip"] = str(d["remote_addr"])[:64]
            if d.get("request"):
                doc["pfad"] = _pfad_aus_request(d["request"])
                methode = str(d["request"]).split(" ")[0].upper()
                if methode in ("GET", "POST", "PUT", "DELETE", "HEAD",
                               "OPTIONS", "PATCH"):
                    doc["methode"] = methode
            if d.get("status") is not None:
                try:
                    doc["status"] = int(d["status"])
                except (TypeError, ValueError):
                    pass
            if d.get("body_bytes_sent") is not None:
                try:
                    doc["bytes"] = int(d["body_bytes_sent"])
                except (TypeError, ValueError):
                    doc["bytes"] = 0
            if d.get("request_time") is not None:
                try:
                    doc["dauer_ms"] = round(float(d["request_time"]) * 1000, 1)
                except (TypeError, ValueError):
                    pass
            if d.get("host"):
                doc["host"] = str(d["host"])[:120]
            if d.get("http_user_agent") and d["http_user_agent"] != "-":
                doc["user_agent"] = str(d["http_user_agent"])[:200]
            # upstream_addr nur, wenn privat - dieselbe Vorsicht wie sonst
            # im Collector: eine oeffentliche Adresse gehoert nicht in ein
            # Feld, das nach internen Diensten gruppiert.
            if d.get("upstream_addr") and _ist_privat(d["upstream_addr"]):
                doc["upstream"] = str(d["upstream_addr"])[:64]
            # das Offset aus `time` gilt, nicht die Zone aus

            # sources.yaml. Sonst steht die Zeit im Sommer eine Stunde falsch.
            off = _offset_aus_zeit(d.get("time"))
            if off:
                doc["tz_offset"] = off
                doc["tz_used"] = "offset " + off
            doc["severity"] = _severity_aus_status(doc.get("status"))
            st = doc.get("status")
            if st in (401, 403) or (st and 500 <= st < 600):
                doc["event_type"] = "observation"
            else:
                doc["event_type"] = "http_access"
            return doc

    m = RE_NGX_ACCESS.search(text)
    if m:
        doc = {
            # source_kind ist das Feld, das die Gruppierung liest und das
            # /api/sources zaehlt. quelle ist derselbe Wert fuer die Anzeige.
            "quelle": "nginx", "source_kind": "nginx",
            "dienst": "access",
            "client_ip": m.group("ip"),
            "methode": m.group("methode"),
            # der Pfad ohne Query. "/suche?q=test&x=1" -> "/suche".

            # Die Query enthaelt oft Tokens; sie gehoert nicht in ein Feld,
            # das die Anzeige nach Pfaden gruppiert.
            "pfad": m.group("pfad").split("?", 1)[0][:300],
        }
        try:
            doc["status"] = int(m.group("status"))
        except ValueError:
            pass
        # "-" heisst "keine Bytes" (304, HEAD) - das ist eine 0,

        # nicht ein fehlender Wert. Sonst fehlt die Zahl in der Anzeige.
        roh_bytes = m.group("bytes")
        if roh_bytes in (None, "-"):
            doc["bytes"] = 0
        else:
            try:
                doc["bytes"] = int(roh_bytes)
            except ValueError:
                doc["bytes"] = 0
        ua = RE_NGX_UA.search(text)
        if ua and ua.group(1) not in ("", "-"):
            doc["user_agent"] = ua.group(1)[:200]
        # Schwere aus dem Status. Ohne dieses Feld sieht eine Regel,

        # die nach Schwere filtert, bei nginx nichts.
        doc["severity"] = _severity_aus_status(doc.get("status"))
        # 401/403/5xx sind Beobachtungen, keine Wiederholungen. Die
        # Gruppierung laesst sie deshalb einzeln durch.
        st = doc.get("status")
        if st in (401, 403) or (st and 500 <= st < 600):
            doc["event_type"] = "observation"
        else:
            doc["event_type"] = "http_access"
        return doc

    m = RE_NGX_ERROR.search(text)
    if m:
        return {
            "quelle": "nginx", "source_kind": "nginx",
            "dienst": "error",
            "stufe": m.group("stufe").lower()[:10],
            "pid": m.group("pid"),
            "meldung": m.group("meldung")[:400],
            # die Logstufe IST die Schwere. `warn` bleibt warn,

            # alles ab error wird error.
            "severity": ("error" if m.group("stufe").lower()
                         in ("error", "crit", "alert", "emerg") else "warn"),
            "event_type": "observation" if m.group("stufe").lower()
            in ("error", "crit", "alert", "emerg") else "http_error",
        }

    return {}
