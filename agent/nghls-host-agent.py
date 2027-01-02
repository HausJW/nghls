# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Bauauftrag B: Linux-Sammler fuer Host-Ereignisse.


Laeuft auf dem Host, weil er die Anmelde-Ereignisse liest.

    sudo python3 nghls-host-agent.py            Dauerbetrieb, 60 s Takt
    sudo python3 nghls-host-agent.py --probe    nur lesen, nichts senden
    sudo python3 nghls-host-agent.py --einmal   eine Runde, senden

Gemessen auf einem Testrechner (Debian 13, 14.11.2026):
    /var/log/auth.log   gibt es NICHT
    rsyslog             inactive
    journald            hat alles: "Accepted publickey for nghls from ..."

Also liest der Agent das Journal, nicht eine Datei. Ein Byte-Offset gaebe es
in einer Datei - im Journal merkt er sich den Cursor
(/var/lib/ndr-host-agent/cursor). Das ist derselbe Gedanke: nach einem
Neustart nicht doppelt senden.

Was er sammelt:
    ssh           Anmeldungen, Fehlversuche, ungueltige Benutzer
    sudo          Befehle
    systemd       Starts und Stopps von ssh/sshd
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from maskierung import maskiere as _maskiere, maskiere_felder as _maskiere_felder

# der Inventar-Sammler laeuft im selben Dienst mit - ein Dienst,

# zwei Takte. Ein zweiter systemd-Dienst war der erste Entwurf; er laeuft,
# aber zwei Dienste zu pflegen, die dasselbe Token brauchen, ist unnoetig.
try:
    import importlib.util as _ilu
    _inv_pfad = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "nghls-inventory.py")
    _inv_spec = _ilu.spec_from_file_location("ndr_inventory", _inv_pfad)
    _inv = _ilu.module_from_spec(_inv_spec)
    _inv_spec.loader.exec_module(_inv)
    INVENTAR_DA = True
except Exception as _e:
    INVENTAR_DA = False
    print(f"[agent] Inventar nicht ladbar: {str(_e)[:80]}", flush=True)

def _um(name, standard=""):
    """Umgebungsvariable lesen - NGHLS_* gewinnt, NDR_* bleibt gueltig.

    Der Umbau auf nghls darf keine Installation stilllegen: bestehende
    /etc/*-env-Dateien mit NDR_*-Schluesseln funktionieren weiter.
    """
    for p in ("NGHLS_" + name, "NDR_" + name):
        wert = os.getenv(p)
        if wert:
            return wert
    return standard


INVENTAR_JEDE_S = int(_um("INVENTAR_JEDE_S", str(8 * 3600)))

# Kein Standard-Endpunkt: das Installationsskript schreibt die Adresse des
# Servers in die Umgebungsdatei. Ein fest verdrahteter Labor-Endpunkt hat
# dazu gefuehrt, dass Agenten ihre Daten an die Entwicklungsmaschine
# schickten.

STANDARD_ENDPUNKT = ""


def _endpunkt():
    """Umgebung, dann Datei. Ohne beides bleibt der Endpunkt leer."""
    aus_umgebung = _um("ENDPUNKT").strip()
    if aus_umgebung:
        return aus_umgebung, "Umgebung"
    for pfad_ in ("/etc/nghls-endpunkt", "/opt/nghls/nghls-endpunkt.txt",
                  "/etc/ndr-endpunkt", "/opt/ndr/ndr-endpunkt.txt"):
        try:
            with open(pfad_) as f:
                wert = f.read().strip()
            if wert:
                return wert, pfad_
        except Exception:
            continue
    return STANDARD_ENDPUNKT, "nicht gesetzt"


def _state_dir():
    """Neuer Pfad, aber ein alter Bestand wird weiterbenutzt.

    Sonst liest der Agent nach dem Update die Logs noch einmal von vorn -
    harmlos, aber unnoetig.
    """
    gesetzt = _um("STATE_DIR")
    if gesetzt:
        return gesetzt
    neu_ = "/var/lib/nghls-host-agent"
    alt = "/var/lib/ndr-host-agent"
    if os.path.isdir(alt) and not os.path.isdir(neu_):
        return alt
    return neu_


ENDPUNKT, ENDPUNKT_HERKUNFT = _endpunkt()
TOKEN = _um("INGEST_TOKEN")
# Das eigene Geraetetoken. Beim ersten Kontakt geholt, danach hier abgelegt.
# Es ersetzt das Sammel-Token nur fuer diesen Rechner - deshalb kann ein
# verlorenes Laptop einzeln gesperrt werden, ohne alle anderen anzufassen.
GERAETETOKEN_DATEI = _um("GERAETETOKEN") or "/etc/nghls-geraetetoken"
HOST = _um("HOST") or socket.gethostname()
VERSION = "0.9.17"  # Inventar alle 8 h, Server-Takt wird uebernommen

# Logdateien lesen statt rsyslog. Der Leser steht in einer eigenen

# Datei, damit diese hier nicht weiter waechst (schon ueber 1100 Zeilen).
import logdatei as _logdatei
LOGDATEIEN_DATEI = _um("LOGDATEIEN") or "/etc/nghls-logdateien"
# -10: GEMESSEN - hier stand ein eigener Rueckfall

# `/var/lib/ndr-host-agent`, waehrend STATE_DIR aus _state_dir()
# (`/var/lib/nghls-host-agent`) kommt. Zwei Orte fuer denselben Zustand:
# wer den einen setzt, sieht die Logdatei im anderen nicht.
# Jetzt _state_dir() als einzige Quelle - sie steht direkt darunter,
# darum die Auswertung nach der Zuweisung.
STATE_DIR = _state_dir()
LOGDATEIEN_ZUSTAND = _um("LOGDATEIEN_ZUSTAND") or (
    STATE_DIR + "/logdateien.json")
TAKT = int(_um("TAKT", "60"))
MAX_EREIGNISSE = int(_um("MAX_EREIGNISSE", "500"))
MAX_PUFFER = 10 * 1024 * 1024

RE_FAIL = re.compile(
    r"Failed\s+(?:password|publickey|none)\s+for\s+(?:invalid\s+user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[\d.a-fA-F:]+)\s+port\s+(?P<port>\d+)", re.I)
RE_OK = re.compile(
    r"Accepted\s+(?P<meth>\S+)\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[\d.a-fA-F:]+)\s+port\s+(?P<port>\d+)", re.I)
RE_INVALID = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[\d.a-fA-F:]+)", re.I)
RE_SUDO = re.compile(r"(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)$")


def jetzt():
    return datetime.now(timezone.utc).isoformat()


def pfad(name):
    return os.path.join(STATE_DIR, name)


def mkdirs():
    os.makedirs(STATE_DIR, exist_ok=True)


def lade_cursor():
    """Wo haben wir zuletzt gelesen?"""
    try:
        with open(pfad("cursor")) as f:
            return f.read().strip() or None
    except Exception:
        return None


def speichere_cursor(cursor):
    try:
        tmp = pfad("cursor.tmp")
        with open(tmp, "w") as f:
            f.write(cursor or "")
        os.replace(tmp, pfad("cursor"))
    except Exception as e:
        print(f"[agent] Cursor nicht speicherbar: {str(e)[:60]}", flush=True)


# Dienst-Einheiten, deren Start/Stop-Rauschen nichts ueber Sicherheit sagt.
# Gemessen: serial-getty@ttyS0.service restarted im 10-Sekunden-Takt.
RAUSCHEN = (
    # pam_unix meldet jede Sitzung doppelt (opened/closed). Bei Prio 5
    # kaeme das jetzt durch - es sagt aber nichts ueber einen Befehl.
    "pam_unix(sudo:session): session opened",
    "pam_unix(sudo:session): session closed",
    "pam_unix(sshd:session): session opened",
    "pam_unix(sshd:session): session closed",
    "serial-getty@",
    "getty@tty",
    "systemd-journald.service: Sent signal",
    "systemd-journald.service: Received",
    "Reached target",
    "Starting Cleanup of",
    "Finished Cleanup of",
    "Created slice",
    "Removed slice",
)


def _ist_rauschen(nachricht):
    for muster in RAUSCHEN:
        if muster in nachricht:
            return True
    return False


# Auflage 1: `systemd` fehlt bewusst. 147 service_start in zwei

# Stunden sind Grundrauschen, kein Sicherheitssignal. Wer Units
# braucht, traegt sie in /etc/nghls-journal-tags ein.
# nginx dazu. Auf.167 laeuft nginx mit Zugriffsprotokoll -

# das ist der einzige Host mit echtem Web-Traffic.
# Stand vorher nur sshd/sshd-session/sudo/systemd-logind/nginx.

# Auf heimdall, pihole, adguard und docker gibt es keine SSH-Anmeldung und
# kein sudo - also NULL Ereignisse. Gemessen 24 h: sechs Linux-Hosts,
# zusammen 17 Zeilen gegen 511.225 von Windows.
#
# Neu dazu:
#   kernel        Netzwerk, USB, OOM, Segfaults
#   CRON          geplante Aufgaben - und was sie tun
#   useradd/groupadd/userdel/groupdel   Konten-Aenderungen
#   polkit        Rechteausweitung
#   docker        Daemon: Container-Start/-Stop/Fehler
#
# NICHT dabei: `systemd` allgemein. 147 service_start in zwei Stunden sind
# Grundrauschen. Wer es braucht, traegt es in die Tag-Datei ein.

STANDARD_TAGS = ["sshd", "sshd-session", "sudo", "systemd-logind",
                 "nginx",
                 # 

                 "kernel", "CRON", "cron", "useradd", "groupadd",
                 "userdel", "groupdel", "polkit", "docker"]
TAG_DATEI = _um("JOURNAL_TAGS") or "/etc/nghls-journal-tags"
MAX_JE_LAUF = 200


def hole_tags():
    """Journal-Tags aus einer Datei, Rueckfall auf die alte Liste.

    Warum eine Datei: neue Tags (kernel, CRON, useradd) sollen ohne
    Code-Aenderung dazukommen. Fehlt die Datei, laeuft der Agent wie
    bisher - der Rueckwaertsgang ist wichtiger als die neue Liste.
    """
    try:
        with open(TAG_DATEI, encoding="utf-8") as f:
            tags = [z.split("#", 1)[0].strip() for z in f]
        tags = [t for t in tags if t]
        if tags:
            return tags, TAG_DATEI
    except FileNotFoundError:
        return STANDARD_TAGS, "Standard (keine Datei)"
    except Exception as e:
        print(f"[agent] Tag-Datei: {str(e)[:60]}", flush=True)
        return STANDARD_TAGS, "Standard (Fehler)"
    return STANDARD_TAGS, "Standard (leer)"


# eine zweite Runde fuer alles ab `warning`.

WARNUNG_TAK = 300          # 5 Minuten - die letzte Runde, nicht mehr
WARNUNG_MAX = 80           # je Lauf. Ein lauter Dienst soll nicht fluten.


def journal_warnungen(sekunden=None):
    """journalctl mit -p warning, ohne Tag-Filter.

    Warum eine eigene Runde: die Tag-Liste ist eine Auswahl. Was nicht
    darin steht, ist unsichtbar - und niemand weiss, was er nicht
    eingetragen hat. `-p warning` findet es unabhaengig vom Namen.

    Rueckgabe: eine Liste von Zeilen (roh), leer bei Fehlern.
    """
    sek = int(sekunden or WARNUNG_TAK)
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q",
           "-p", "warning", "--since", "%d seconds ago" % sek]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    except Exception as e:
        print(f"[warnung] journalctl: {str(e)[:80]}", flush=True)
        return []
    aus = []
    for zeile in (r.stdout or "").splitlines():
        zeile = zeile.strip()
        if not zeile:
            continue
        aus.append(zeile)
        if len(aus) >= WARNUNG_MAX:
            break
    return aus


# Docker-Container-Logs.

DOCKER_MAX = 40            # je Container und Lauf
DOCKER_SEKUNDEN = 900      # die letzten 15 Minuten


# -2: letzter gesehener Log-Zeitpunkt je Container. Ohne ihn las

# jeder Takt dieselben 15 Minuten erneut und schickte sie noch einmal.
_CONTAINER_CURSOR = [{}]
CONTAINER_ZUSTAND = None      # wird beim ersten Aufruf gesetzt


def _container_zustand_pfad():
    global CONTAINER_ZUSTAND
    if CONTAINER_ZUSTAND is None:
        CONTAINER_ZUSTAND = STATE_DIR + "/container-log-cursor.json"
    return CONTAINER_ZUSTAND


def _container_cursor_lesen():
    try:
        import json as _j
        with open(_container_zustand_pfad(), encoding="utf-8") as f:
            d = _j.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _container_cursor_schreiben(d):
    try:
        import json as _j
        import os as _os
        p = _container_zustand_pfad()
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            _j.dump(d, f)
        _os.replace(tmp, p)
    except Exception:
        pass


def container_logs(sekunden=None):
    """`docker logs --since` fuer jeden laufenden Container.

    -2: GEMESSEN - jeder Takt las `--since 900s`, ohne sich den

    letzten erfolgreichen Zeitpunkt zu merken. Dieselben Zeilen gingen
    mehrfach raus.
    Jetzt: je Container der Zeitpunkt des letzten Abrufs; nur Neues.
    Beim ersten Mal das volle Fenster.

    Rueckgabe: [(container, zeile)]
    """
    sek = int(sekunden or DOCKER_SEKUNDEN)
    try:
        r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        return []
    except Exception as e:
        print(f"[docker] ps: {str(e)[:80]}", flush=True)
        return []
    namen = [z.strip() for z in (r.stdout or "").splitlines() if z.strip()]
    aus = []
    _cur = _container_cursor_lesen()
    import time as _t
    _neu = dict(_cur)
    for name in namen[:20]:
        # -2: seit dem letzten Abruf, mindestens 1 s (docker kann

        # "0s" nicht zuverlaessig lesen).
        _letzter = _cur.get(name) or 0
        _seit = int(max(1, min(sek, _t.time() - _letzter))) if _letzter else sek
        try:
            l = subprocess.run(
                ["docker", "logs", "--since", "%ds" % _seit,
                 "--tail", str(DOCKER_MAX), name],
                capture_output=True, text=True, timeout=25)
        except Exception:
            continue
        # Docker schreibt Container-Logs nach stderr - beide lesen.
        _hat = False
        for zeile in ((l.stdout or "") + (l.stderr or "")).splitlines():
            zeile = zeile.strip()
            if zeile:
                aus.append((name, zeile))
                _hat = True
        # -2: Zeitpunkt erst nach ERFOLGREICHEM Abruf fortschreiben.

        if l.returncode == 0:
            _neu[name] = _t.time()
    if _neu != _cur:
        _container_cursor_schreiben(_neu)
    return aus


def journal(cursor=None, sekunden=None):
    """journalctl als root, JSON je Zeile.

    Gemessen auf .117: der Eintrag hat _COMM=sshd-session, _COMM=sudo.
    Die "+"-Verkettung im journalctl-Filter hat nicht gegriffen (0 Treffer),
    "-t" schon - also "-t", nicht Disjunkion ueber _COMM.
    """
    tags, herkunft = hole_tags()
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q"]
    for t in tags:
        cmd += ["-t", t]
    if cursor:
        cmd += ["--after-cursor", cursor]
    elif sekunden:
        cmd += ["--since", sekunden]
    else:
        cmd += ["-n", "300"]

    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    except Exception as e:
        print(f"[agent] journalctl: {str(e)[:70]}", flush=True)
        return [], cursor

    if r.returncode != 0 and r.stderr.strip():
        print(f"[agent] journalctl: {r.stderr.strip()[:90]}", flush=True)

    ereignisse = []
    letzter = cursor
    rauschen = 0
    rauschen_je_tag = {}
    for zeile in r.stdout.splitlines():
        zeile = zeile.strip()
        if not zeile:
            continue
        try:
            eintrag = json.loads(zeile)
        except Exception:
            continue
        letzter = eintrag.get("__CURSOR") or letzter
        nachricht = eintrag.get("MESSAGE")
        if isinstance(nachricht, list):
            nachricht = "".join(
                chr(b) if isinstance(b, int) else str(b) for b in nachricht)
        nachricht = str(nachricht or "")
        ts = _ts(eintrag)
        if not ts:
            continue
        ev = _parse(nachricht, ts, eintrag)
        if ev is None and _ist_rauschen(nachricht):
            rauschen += 1
            continue
        if not ev:
            # Auflage 1: der Rueckfall ist eng. Gemessen: 62 % aller

            # Ereignisse waren action:journal, davon fast alles systemd.
            # Regel: nur Prioritaet <= 4 (warning und schlimmer) kommt
            # durch. Alles andere wird je Tag gezaehlt und nicht gesendet.
            tag = str(eintrag.get("SYSLOG_IDENTIFIER")
                      or eintrag.get("_COMM") or "")
            prio = eintrag.get("PRIORITY")
            try:
                prio = int(prio) if prio is not None else None
            except (TypeError, ValueError):
                prio = None

            # Schwelle 5, nicht 4: `sudo ... COMMAND=` hat PRIORITY=5
            # (notice) und ist die wichtigste Zeile ueberhaupt. Gemessen
            # am 15.11. - mit "> 4" waere sie verschwunden.
            if prio is not None and prio > 5:
                rauschen_je_tag[tag] = rauschen_je_tag.get(tag, 0) + 1
                continue

            ev = {"ts": ts, "source": "journal", "action": "journal",
                  "message": nachricht[:500], "quelle_tag": tag[:40]}
            if prio is not None:
                ev["prioritaet"] = prio
            # -1: der Cursor dieses Ereignisses, damit der Deckel

            # genau bis hierher zuruecksetzen kann.
            ev["_cursor"] = eintrag.get("__CURSOR")
        ereignisse.append(ev)

    # Deckel: 200 je Lauf.
    #
    # -1: GEMESSEN - `letzter` wurde beim Lesen bis zum LETZTEN

    # gelesenen Eintrag gesetzt, auch wenn nur 200 davon gesendet wurden.
    # Der Rest war uebersprungen, nicht "aufgeschoben".
    #
    # Jetzt: Cursor nur bis zum letzten MITGESENDETEN Eintrag. Dafuer
    # traegt jedes Ereignis seinen eigenen Cursor, und beim Deckel wird der
    # Cursor auf den letzten behaltenen Eintrag zurueckgesetzt.
    if len(ereignisse) > MAX_JE_LAUF:
        rest = len(ereignisse) - MAX_JE_LAUF
        ereignisse = ereignisse[:MAX_JE_LAUF]
        letzter = ereignisse[-1].get("_cursor") or letzter
        print(f"[agent] Journal-Deckel: {rest} Zeilen bleiben fuer den "
              f"naechsten Takt", flush=True)
    if rauschen:
        print(f"[agent] Journal: {rauschen} Rauschzeilen uebersprungen "
              f"(getty, Slice, Cleanup)", flush=True)
    if rauschen_je_tag:
        # Auflage 1: zaehlen statt verschweigen. Wer sieht, dass 300
        # systemd-Zeilen weggefiltert wurden, kann die Tag-Liste anpassen.
        top = sorted(rauschen_je_tag.items(), key=lambda x: -x[1])[:5]
        print("[agent] Journal: unterdrueckt je Tag "
              + ", ".join(f"{k}={v}" for k, v in top), flush=True)
    return ereignisse, letzter


def _ts(eintrag):
    """__REALTIME_TIMESTAMP ist Mikrosekunden seit Epoche."""
    try:
        us = int(eintrag.get("__REALTIME_TIMESTAMP"))
        return datetime.fromtimestamp(us / 1e6, timezone.utc).isoformat()
    except Exception:
        return None


# Vier Schreibweisen, alle gemessen:
#   new user: name=testuser, UID=1001
#   name=testuser, UID=1001
#   delete user 'testuser'
#   userdel[1234]: testuser
RE_KONTO = re.compile(
    r"new user:\s*name=(?P<n1>[\w.-]+)"
    r"|\bname=(?P<n2>[\w.-]+),\s*UID"
    r"|delete user\s+'(?P<n3>[\w.-]+)'"
    r"|userdel\[\d+\]:\s*(?P<n4>[\w.-]+)\s*$", re.I)
RE_CRON = re.compile(
    r"\((?P<user>[\w.-]+)\)\s+CMD\s+\((?P<cmd>.+)\)", re.I)
RE_KERNEL = re.compile(
    r"(Out of memory|nf_conntrack: table full|DROPPED|blocked for more than)",
    re.I)


def _konto_art(nachricht):
    return "new" if "useradd" in nachricht.lower() or "new user" in nachricht.lower() else "add"


def _parse(nachricht, ts, eintrag):
    """Eine Journal-Nachricht -> Ereignis oder None."""
    m = RE_FAIL.search(nachricht)
    if m:
        return {"ts": ts, "source": "auth", "action": "ssh_login",
                "outcome": "failure", "user": m.group("user"),
                "src_ip": m.group("ip"), "message": nachricht[:500]}

    m = RE_OK.search(nachricht)
    if m:
        return {"ts": ts, "source": "auth", "action": "ssh_login",
                "outcome": "success", "user": m.group("user"),
                "src_ip": m.group("ip"), "message": nachricht[:500]}

    m = RE_INVALID.search(nachricht)
    if m:
        return {"ts": ts, "source": "auth", "action": "invalid_user",
                "outcome": "failure", "user": m.group("user"),
                "src_ip": m.group("ip"), "message": nachricht[:500]}

    if "COMMAND=" in nachricht:
        m = RE_SUDO.search(nachricht)
        if m:
            return {"ts": ts, "source": "sudo", "action": "sudo_command",
                    "outcome": "success", "user": m.group("user"),
                    "command_line": m.group("cmd").strip()[:500],
                    "message": nachricht[:500]}

    # Konten anlegen und loeschen

    m = RE_KONTO.search(nachricht)
    if m:
        g = m.groupdict()
        name = g.get("n1") or g.get("n2") or g.get("n3") or g.get("n4") or ""
        unter_n = nachricht.lower()
        art = "konto_weg" if "userdel" in unter_n or "delete" in unter_n else "konto_neu"
        return {"ts": ts, "source": "konto", "action": art,
                "user": name, "message": nachricht[:500]}

    # cron

    tag = str(eintrag.get("SYSLOG_IDENTIFIER") or eintrag.get("_COMM") or "")
    if tag.upper() in ("CRON", "CROND") or "CMD (" in nachricht:
        m = RE_CRON.search(nachricht)
        if m:
            return {"ts": ts, "source": "cron", "action": "cron_lauf",
                    "user": m.group("user"),
                    "command_line": m.group("cmd").strip()[:500],
                    "message": nachricht[:500]}

    # Kernel - OOM, conntrack voll, verworfenes Paket

    if tag.lower() == "kernel" or "kernel:" in nachricht:
        m = RE_KERNEL.search(nachricht)
        if m:
            return {"ts": ts, "source": "kernel", "action": "kernel",
                    "outcome": m.group(1).lower().replace(" ", "_")[:40],
                    "message": nachricht[:500]}

    # jeder Dienst, nicht nur ssh. "Started Session 42" ist keine

    # Dienst-Aenderung - das Muster verlangt ein .service.
    unter = nachricht.lower()
    if "started " in unter and ".service" in unter:
        return {"ts": ts, "source": "systemd", "action": "service_start",
                "message": nachricht[:500]}
    if "stopped " in unter and ".service" in unter:
        return {"ts": ts, "source": "systemd", "action": "service_stop",
                "message": nachricht[:500]}
    return None


def hole_uuid():
    """Die BIOS-/Mainboard-UUID.


    Quelle Linux: /sys/class/dmi/id/product_uuid
    Sie aendert sich nur beim Mainboard-Tausch - staerker als die MAC,
    die bei WLAN-Randomisierung wackelt.

    Warum trotzdem nur als ERSTER Schluessel und nicht als einziger:
    in VMs ist sie oft ein Platzhalter (VMware 03000200-0400-...).
    """
    for pfad in ("/sys/class/dmi/id/product_uuid",
                 "/sys/class/dmi/id/board_serial"):
        try:
            with open(pfad) as f:
                roh = f.read().strip()
        except Exception:
            continue
        if not roh or roh in ("None", "To Be Filled By O.E.M.",
                              "Default string", "Not Specified"):
            continue
        u = roh.lower().replace("{", "").replace("}", "")
        roh_hex = u.replace("-", "")
        if len(roh_hex) != 32:
            continue
        try:
            int(roh_hex, 16)
        except ValueError:
            continue
        if roh_hex in ("0" * 32, "f" * 32,
                       "03000200040005000006000700080009"):
            continue
        return roh_hex
    return None


def hole_macs():
    """MAC-Adressen dieses Rechners.


    Quelle: /sys/class/net/*/address. Kein ioctl, kein Paket, keine
    Zusatzabhaengigkeit.

    Raus, weil sie keine Geraeteidentitaet tragen:
      lo            die Schleife
      docker* veth* br-* virbr* vnet*   Container und Bridges
      tun* tap* wg* die VPN-Schnittstellen
      00:00:00:00:00:00   ungesetzt
      ff:ff:ff:ff:ff:ff   Broadcast

    Gemessen auf .117: eth0 plus fuenf Docker-Bridges. Ohne Filter waere
    die MAC der Bridge als Geraetemac durchgegangen.
    """
    RAUS = ("lo", "docker", "veth", "br-", "virbr", "vnet", "tun", "tap",
            "wg", "dummy", "bond", "vlan", "macvlan", "ip6tnl", "zt", "tailscale")
    macs = []
    basis = "/sys/class/net"
    try:
        namen = sorted(os.listdir(basis))
    except Exception:
        return []
    for name in namen:
        if any(name == r or name.startswith(r) for r in RAUS):
            continue
        try:
            with open(os.path.join(basis, name, "address")) as f:
                roh = f.read().strip().lower()
        except Exception:
            continue
        if not roh or roh in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        # Nur echte MACs (keine 20-Byte-InfiniBand-Adressen)
        teile = roh.split(":")
        if len(teile) != 6:
            continue
        try:
            [int(t, 16) for t in teile]
        except ValueError:
            continue
        if roh not in macs:
            macs.append(roh)
    return macs[:8]


def _eigene_ip():
    """Die Quelle des Pakets, die der Empfaenger als Absender sieht.

    Ohne das nimmt der Aufnahmedienst den Hostnamen und findet kein Asset -
    gemessen: hostname und Asset-Schluessel des Testrechners.

    Die Adresse kommt aus dem Endpunkt, nicht fest verdrahtet: sonst zeigt
    der Agent im Zweifel auf einen Rechner, zu dem er gar nicht spricht.
    """
    try:
        from urllib.parse import urlparse
        teile = urlparse(ENDPUNKT)
        ziel = teile.hostname or "127.0.0.1"
        port = teile.port or (443 if teile.scheme == "https" else 80)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((ziel, port))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return None


# auch EINSTELLIGE Zahlen ersetzen. Gemessen: "counter is at 0"

# bis "at 9" blieben stehen und ergaben 10 eigene Gruppen, obwohl
# dieselbe Meldung. Ports und PIDs werden dadurch ebenfalls zu #,
# aber die Action unterscheidet sie ohnehin (ssh_login, sudo_command
# gehen nie durch die Zusammenfassung).
_ZAHL = re.compile(r"\b\d+\b")


def _normalisiere(nachricht):
    """Zahlen raus, damit 19021 und 19022 derselbe Schluessel sind.

    Nur Zahlen ab zwei Stellen: eine Portnummer oder ein Zaehler ist
    Rauschen. "Ereignis 1" und "Ereignis 2" koennten verschiedene sein,
    "counter is at 19021" und "... 19022" sind dieselbe Meldung.
    """
    return _ZAHL.sub("#", str(nachricht or "")[:300])


def fasse_zusammen(ereignisse, max_fenster=200):
    """Gleiche Meldung im Lauf zusammenfassen.

    Gemessen 15.11.: serial-getty@ttyS0 startet im Sekundentakt neu,
    19.021 mal. Jeder Start war ein eigenes Dokument - 312 je Stunde.

    Zusammengefasst wird nur, was dieselbe Aussage hat: gleiche action,
    gleicher quelle_tag, gleiche Nachricht ohne Zahlen.

    NICHT zusammengefasst: ssh_login, sudo_command, konto_neu/weg -
    jeder Vorgang zaehlt einzeln.
    """
    if not ereignisse:
        return ereignisse, 0

    EINZELN = ("ssh_login", "sudo_command", "konto_neu", "konto_weg",
               "invalid_user", "cron_lauf")

    gruppen = {}
    reihenfolge = []
    reste = 0

    for ev in ereignisse:
        akt = ev.get("action")
        msg = ev.get("message")
        if akt in EINZELN or not msg:
            reihenfolge.append(("einzel", ev))
            continue

        schluessel = (akt, ev.get("quelle_tag"), _normalisiere(msg))
        if schluessel not in gruppen:
            if len(gruppen) >= max_fenster:
                reste += 1
                continue
            gruppen[schluessel] = {"ev": dict(ev), "n": 0,
                                   "erste": ev.get("ts"),
                                   "letzte": ev.get("ts")}
            reihenfolge.append(("gruppe", schluessel))
        g = gruppen[schluessel]
        g["n"] += 1
        g["letzte"] = ev.get("ts")

    out = []
    for art, wert in reihenfolge:
        if art == "einzel":
            out.append(wert)
            continue
        g = gruppen[wert]
        if g["n"] == 1:
            out.append(g["ev"])
            continue
        ev = g["ev"]
        ev["wiederholungen"] = g["n"]
        ev["erste"] = g["erste"]
        ev["letzte"] = g["letzte"]
        ev["ts"] = g["erste"]
        anzahl = g["n"]
        von = str(g["erste"])[:19]
        bis = str(g["letzte"])[:19]
        kurz = _normalisiere(str(ev.get("message"))[:120])
        ev["message"] = kurz + " (" + str(anzahl) + "x zwischen " + von + " und " + bis + ")"
        out.append(ev)

    return out, reste


def puffere(ereignisse):
    """Lokal ablegen, wenn der Endpunkt nicht erreichbar ist."""
    datei = pfad("queue.jsonl")
    try:
        for ev in ereignisse:
            zeile = json.dumps(ev, ensure_ascii=False)
            groesse = os.path.getsize(datei) if os.path.exists(datei) else 0
            if groesse + len(zeile) + 1 > MAX_PUFFER:
                print("[agent] Puffer voll, verwerfe Aeltestes", flush=True)
                _kippe(datei)
            with open(datei, "a", encoding="utf-8") as f:
                f.write(zeile + "\n")
    except Exception as e:
        print(f"[agent] Puffer: {str(e)[:60]}", flush=True)


def _kippe(datei):
    try:
        with open(datei, encoding="utf-8") as f:
            zeilen = f.readlines()
        mitte = len(zeilen) // 4
        with open(datei, "w", encoding="utf-8") as f:
            f.writelines(zeilen[mitte:])
    except Exception:
        pass


def _geraetetoken_lesen():
    try:
        with open(GERAETETOKEN_DATEI, "r", encoding="utf-8") as f:
            t = f.read().strip()
        return t or None
    except Exception:
        return None


def _geraetetoken_schreiben(token):
    try:
        ordner = os.path.dirname(GERAETETOKEN_DATEI)
        if ordner and not os.path.isdir(ordner):
            os.makedirs(ordner, exist_ok=True)
        fd = os.open(GERAETETOKEN_DATEI,
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        return True
    except Exception as e:
        print(f"[agent] Geraetetoken nicht speicherbar: {str(e)[:80]}",
              flush=True)
        return False


def token_holen():
    """Beim ersten Kontakt ein eigenes Token holen.

    Der Agent sagt, wer er ist; der Dienst sucht das Geraet und gibt ein
    Token aus, das nur dafuer gilt. Damit muss niemand mehr in der
    Oberflaeche klicken und eine Zeile von Hand eintragen.
    """
    if not TOKEN:
        return None
    url = _freigabe_basis() + "/api/agenten/token/claim"
    koerper = json.dumps({"host": HOST, "ip": _eigene_ip()}).encode()
    # Ohne Endpunkt baut urllib eine unbrauchbare URL und wirft

    # "unknown url type". Der Agent starb dann, statt auf das Sammel-Token
    # zurueckzufallen. Erst pruefen, dann bauen.
    if not url or not url.startswith(("http://", "https://")):
        print("[agent] Token holen: kein Endpunkt gesetzt", flush=True)
        return None
    req = urllib.request.Request(url, data=koerper, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            daten = json.loads(r.read())
        neu = (daten or {}).get("token")
        if neu:
            print(f"[agent] eigenes Token fuer {daten.get('asset_id')} "
                  f"geholt", flush=True)
            return neu
    except urllib.error.HTTPError as e:
        print(f"[agent] Token holen: HTTP {e.code}", flush=True)
    except Exception as e:
        print(f"[agent] Token holen: {str(e)[:80]}", flush=True)
    return None


# Wie lange nach einem Fehlversuch Ruhe ist.

_token_fehler = {"zeit": 0.0, "grund": "", "versuche": 0}
TOKEN_RUHE_S = int(_um("TOKEN_RUHE_S") or 1800)


def token_verwerfen(warum=""):
    """: Die gespeicherte Datei wegwerfen.


    Sie kann veraltet sein: der Dienst hat sie geloescht, das Geraet wurde
    neu angelegt, oder ein Backup hat eine alte zurueckgebracht. Solange
    sie da ist, sendet der Agent mit einem Token, das der Dienst nicht
    kennt - jede Runde ein 401, und niemand merkt, dass es die Datei ist.
    """
    global TOKEN
    try:
        os.unlink(GERAETETOKEN_DATEI)
        print(f"[agent] Geraetetoken verworfen{': ' + warum if warum else ''}",
              flush=True)
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[agent] Token verwerfen: {str(e)[:80]}", flush=True)
    TOKEN = _um("INGEST_TOKEN")


def token_einrichten(neu_holen=True):
    """. Reihenfolge: vorhandenes Geraetetoken nutzen, sonst holen.


    Ein Neustart darf ein gueltiges Geraetetoken nicht wegwerfen. Bisher
    wurde die Datei bei JEDEM Start geloescht und neu geholt; dafuer
    brauchte der Agent das Sammel-Token aus /etc/nghls-ingest-env. Stand
    dort ein altes Token, blieben alle Geraete nach einem Neustart stumm
    (401), obwohl ihr eigenes Token noch gueltig war. Erst bei einem 401
    wird die Datei verworfen und neu geholt.
    """
    global TOKEN
    if not neu_holen:
        vorhanden = _geraetetoken_lesen()
        if vorhanden:
            TOKEN = vorhanden
            return True
    if neu_holen:
        token_verwerfen("beim Einrichten neu holen")
    neu = token_holen()
    if neu and _geraetetoken_schreiben(neu):
        TOKEN = neu
        _token_fehler.update({"zeit": 0.0, "grund": "", "versuche": 0})
        return True
    TOKEN = _um("INGEST_TOKEN")
    if TOKEN:
        print("[agent] kein eigenes Token - Sammel-Token aus der Umgebung",
              flush=True)
        return True
    return False


def _token_fehler_merken(grund):
    """: Ein Fehlversuch ist kein Dauerzustand.


    Ohne Pause fragt der Agent jede Minute erneut - beim Dienst steht dann
    jede Minute ein 401 im Log, und die Ursache (falsches oder fehlendes
    Token) geht im Rauschen unter. Nach einem Fehlversuch ist deshalb
    TOKEN_RUHE_S Ruhe.
    """
    _token_fehler["zeit"] = time.time()
    _token_fehler["grund"] = grund
    _token_fehler["versuche"] += 1
    print(f"[agent] Token abgelehnt ({grund}) - {TOKEN_RUHE_S // 60} min "
          f"Ruhe, Versuch {_token_fehler['versuche']}", flush=True)


def _token_ruhe_aktiv():
    return (time.time() - _token_fehler["zeit"]) < TOKEN_RUHE_S


def sende(ereignisse):
    """Ein Batch. Der Aufnahmedienst schreibt einzeln - hier trotzdem ein
    Aufruf, nicht N.

    : Vor dem Senden maskieren. Das ist das erste Netz - der Dienst hat

    ein zweites, aber ein verlorenes Token laesst sich nicht zurueckholen.

    : Nach einem abgelehnten Token ist TOKEN_RUHE_S Ruhe. Geprueft wird

    HIER, damit es fuer jeden Aufrufer gilt - sonst wiederholt der eine
    Weg die Pause und der andere nicht.
    """
    ereignisse = [_maskiere_felder(einzel) for einzel in ereignisse]
    if not ereignisse:
        return True
    # Ruhe nach einem Fehlversuch. Die Ereignisse bleiben im Puffer

    # (der Aufrufer behaelt sie); sie gehen nach der Pause raus.
    if _token_ruhe_aktiv():
        rest = int(TOKEN_RUHE_S - (time.time() - _token_fehler["zeit"]))
        print(f"[agent] Token-Ruhe noch {rest}s "
              f"({_token_fehler['grund']}) - sammle weiter", flush=True)
        return False
    koerper = json.dumps({"host": HOST, "ip": _eigene_ip(),
                          "macs": hole_macs(),
                          "uuids": [hole_uuid()] if hole_uuid() else [],
                          "agent_version": VERSION,
                          "events": ereignisse}).encode()
    req = urllib.request.Request(ENDPUNKT, data=koerper, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            a = json.loads(r.read())
            print(f"[agent] {len(ereignisse)} gelesen -> "
                  f"angenommen {a.get('angenommen')}, "
                  f"vorhanden {a.get('bereits_vorhanden')}, "
                  f"verworfen {len(a.get('verworfen', []))}", flush=True)
            return True
    except urllib.error.HTTPError as e:
        # 401 heisst: der Dienst kennt dieses Token nicht. Einmal

        # auf das Sammel-Token aus der Umgebung zurueckfallen - das ist
        # der Rueckweg, den eine Installation hat, wenn das Geraetetoken
        # noch nicht ausgegeben wurde oder der Dienst neu aufgesetzt ist.
        if e.code == 401:
            return _nach_401(ereignisse)
        print(f"[agent] HTTP {e.code}: {e.read()[:140]}", flush=True)
        return e.code in (400, 413)
    except Exception as e:
        print(f"[agent] nicht erreichbar: {str(e)[:80]}", flush=True)
        return False


def _nach_401(ereignisse):
    """: Was tun, wenn der Dienst das Token ablehnt?


    Reihenfolge, jede Stufe genau EINMAL je Lauf:
      1. Datei verwerfen und neues Geraetetoken holen
      2. mit dem Sammel-Token aus der Umgebung senden
      3. sonst: Fehlversuch merken, Ruhe halten

    Ohne diese Kette blieb der Agent bei einem ungueltigen Token stehen
    und meldete jede Minute weiter 401 - die Ursache war nicht zu sehen.
    """
    global TOKEN
    vorher = TOKEN
    token_verwerfen("401 vom Dienst")
    neu = token_holen()
    if neu and _geraetetoken_schreiben(neu):
        TOKEN = neu
        ok = _sende_einmal(ereignisse, "neues Geraetetoken")
        if ok:
            _token_fehler.update({"zeit": 0.0, "grund": "", "versuche": 0})
        return ok

    sammel = _um("INGEST_TOKEN")
    if sammel and sammel != vorher:
        TOKEN = sammel
        print("[agent] 401 - versuche das Sammel-Token aus der Umgebung",
              flush=True)
        ok = _sende_einmal(ereignisse, "Sammel-Token")
        if ok:
            _token_fehler.update({"zeit": 0.0, "grund": "", "versuche": 0})
            return True
        TOKEN = vorher

    _token_fehler_merken("401")
    return False


def _sende_einmal(ereignisse, was):
    """Ein Sendeversuch mit dem aktuellen TOKEN. Fuer den Rueckfall."""
    ziel = endpunkt()
    if not ziel:
        return False
    koerper = json.dumps({"host": HOST, "ip": _eigene_ip(),
                          "macs": hole_macs(),
                          "uuids": [hole_uuid()] if hole_uuid() else [],
                          "agent_version": VERSION,
                          "events": ereignisse}).encode("utf-8")
    req = urllib.request.Request(ziel, data=koerper, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            a = json.loads(r.read())
            print(f"[agent] {len(ereignisse)} gelesen -> angenommen "
                  f"{a.get('angenommen')} (mit {was})", flush=True)
            return True
    except Exception as e:
        print(f"[agent] {was}: {str(e)[:80]}", flush=True)
        return False


CONTAINER_ZUSTAND = os.path.join(STATE_DIR, "container.json")


def container_runde():
    """Was seit dem letzten Takt mit Containern passiert ist.

    Docker fuehrt selbst ein Protokoll ueber start/die/stop. Wir lesen es
    ueber den Socket - kein `docker events` als Unterprozess, keine
    Ausgabe, die sich aendert.
    """
    try:
        import container as _container
    except Exception as e:
        print(f"[container] Modul fehlt: {str(e)[:80]}", flush=True)
        return
    if not _container.vorhanden():
        return

    jetzt = int(time.time())
    seit = jetzt - 300
    try:
        with open(CONTAINER_ZUSTAND, "r", encoding="utf-8") as f:
            seit = int(json.load(f).get("seit") or seit)
    except Exception:
        pass
    if seit >= jetzt:
        seit = jetzt - 60

    ereignisse = _container.ereignisse(seit, jetzt)
    if ereignisse:
        gebaut = []
        for e in ereignisse:
            art = e.get("action") or ""
            name = e.get("name") or "?"
            text = f"Container {name} ({e.get('image') or '?'}): {art}"
            if e.get("exit"):
                text += f", Exit {e['exit']}"
            try:
                ts = datetime.fromtimestamp(int(e.get("time") or jetzt),
                                            timezone.utc).isoformat()
            except Exception:
                ts = datetime.now(timezone.utc).isoformat()
            gebaut.append({
                "ts": ts,
                "source": "docker",
                "action": "container_" + art.replace(" ", "_"),
                "outcome": "ok" if art == "start" else "error",
                "process": name,
                "message": text,
            })
        # -3: GEMESSEN - `seit` wurde UNBEDINGT auf `jetzt` gesetzt,

        # auch wenn `sende()` False lieferte. Die Events waren damit weg:
        # der naechste Lauf fragte ab einem Zeitpunkt, zu dem sie schon
        # passiert waren.
        # Jetzt: Zustand nur bei bestaetigtem Erfolg.
        if sende(gebaut):
            print(f"[container] {len(gebaut)} Ereignis(se) gesendet", flush=True)
            _seit_schreiben(jetzt)
        else:
            print("[container] Senden fehlgeschlagen - Zustand bleibt, "
                  "naechster Lauf holt dieselben Ereignisse", flush=True)
    else:
        # Keine Ereignisse: der Zeitpunkt darf vorruecken, sonst fragt der
        # Agent fuer immer dasselbe leere Fenster.
        _seit_schreiben(jetzt)


def _seit_schreiben(wann):
    try:
        with open(CONTAINER_ZUSTAND, "w", encoding="utf-8") as f:
            json.dump({"seit": int(wann)}, f)
    except Exception:
        pass


def leere_puffer():
    datei = pfad("queue.jsonl")
    if not os.path.exists(datei):
        return
    try:
        with open(datei, encoding="utf-8") as f:
            zeilen = [z for z in f if z.strip()]
    except Exception:
        return
    if not zeilen:
        return
    ev = []
    for z in zeilen[:MAX_EREIGNISSE]:
        try:
            ev.append(json.loads(z))
        except Exception:
            continue
    if not ev:
        return
    if sende(ev):
        try:
            with open(datei, "w", encoding="utf-8") as f:
                f.writelines(zeilen[MAX_EREIGNISSE:])
        except Exception:
            pass


def _inventar_stand():
    """Wann lief das Inventar zuletzt? Eigene Datei, eigener Zeiger."""
    try:
        with open(pfad("ndr-inventory.json")) as f:
            return float(json.load(f).get("zuletzt", 0))
    except Exception:
        return 0.0


def _inventar_version():
    """Mit welcher Agent-Version wurde das letzte Inventar gebaut?"""
    try:
        with open(pfad("ndr-inventory.json")) as f:
            return str(json.load(f).get("agent_version") or "")
    except Exception:
        return ""


def _inventar_merke():
    try:
        zeile = json.dumps({"zuletzt": time.time(), "version": 1,
                            "agent_version": VERSION})
        tmp = pfad("ndr-inventory.json.tmp")
        with open(tmp, "w") as f:
            f.write(zeile)
        os.replace(tmp, pfad("ndr-inventory.json"))
    except Exception as e:
        print(f"[agent] Inventar-Zeiger: {str(e)[:60]}", flush=True)


# Der Dienst muss selbst fragen. Das Inventar-Skript laeuft hier

# nur alle 24 h - ein Auftrag aus der Oberflaeche liegt bis dahin ungesehen.
INVENTAR_TAKT_S = None   # : vom Server, falls geschickt

AUFTRAG_TAKT_S = 60
_letzte_auftragsfrage = [0.0]
_auftrag_jetzt = [False]


def auftrag_holen():
    """: Liegt ein Auftrag fuer uns vor? Setzt `_auftrag_jetzt`.


    Bei jedem Fehler: nichts tun. Eine unerreichbare Aufnahme ist kein
    Grund, den Dienst anzuhalten.
    """
    import time as _t
    global AUFTRAG_TAKT_S, INVENTAR_TAKT_S
    jetzt_s = _t.time()
    if (jetzt_s - _letzte_auftragsfrage[0]) < AUFTRAG_TAKT_S:
        return
    _letzte_auftragsfrage[0] = jetzt_s
    if not TOKEN:
        return

    basis = _freigabe_basis()
    url = basis.rstrip("/") + "/api/agenten/auftrag"
    try:
        import urllib.request
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", "Bearer " + TOKEN)
        with urllib.request.urlopen(req, timeout=15) as r:
            daten = json.loads(r.read().decode() or "{}")
    except Exception as e:
        print(f"[auftrag] nicht abholbar: {str(e)[:80]}", flush=True)
        return

    if daten.get("inventar_jetzt"):
        _auftrag_jetzt[0] = True
        print(f"[auftrag] {daten.get('auftrag_id')}: Inventar sofort",
              flush=True)
    # Der Inventar-Takt steuert NUR, wann Inventar faellig ist -

    # nicht, wann nach Auftraegen gefragt wird.
    #
    # GEMESSEN 02.12. auf unbound: Server sagt inventar_takt_s = 28.800
    # (8 h). Der Agent uebernahm das als Frage-Takt, und der Knopf
    # "Jetzt suchen" lief ins Leere: der Auftrag gilt 30 min, gefragt
    # wurde nach 8 h -> "Auftrag abgelaufen, nicht ausgefuehrt".
    #
    # Die Zeile hier setzte genau das. Sie ist entfernt. Ein `get` auf ein
    # Dokument alle 60 s ist billig; das war nie das Problem.
    #
    # Wenn der Server einen Inventar-Takt schickt, merken wir uns den -
    # fuer das Inventar, nicht fuer die Frage.
    try:
        takt = int(daten.get("inventar_takt_s") or 0)
    except (TypeError, ValueError):
        takt = 0
    if 600 <= takt <= 604800:
        INVENTAR_TAKT_S = takt


def _paket_fingerabdruck():
    """: Aendert sich die Paketliste?


    Anzahl plus Pruefsumme der "name version"-Zeilen. Billig zu rechnen,
    empfindlich genug: ein aktualisiertes Paket aendert die Fassung und
    damit die Summe.
    """
    import hashlib
    import subprocess as _sp
    try:
        # `lauf()` ist in dieser Datei die Hauptschleife, kein

        # Kommando-Runner. Der Aufruf warf TypeError, der Fehler fiel in
        # `except` und der Fingerabdruck blieb leer.
        r = _sp.run(["dpkg-query", "-W",
                     "-f=${Package}\t${Version}\n"],
                    capture_output=True, text=True, timeout=30)
        aus = r.stdout or ""
        if not aus.strip():
            return ""
        zeilen = []
        for z in aus.splitlines():
            z = z.strip()
            if z:
                zeilen.append(z)
        zeilen.sort()
        roh = "\n".join(zeilen)
        return f"{len(zeilen)}:{hashlib.sha256(roh.encode()).hexdigest()[:16]}"
    except Exception:
        return ""


def _fingerabdruck_stand():
    try:
        with open(os.path.join(STATE_DIR, "paket-fingerabdruck.txt"),
                  encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def _fingerabdruck_merke(wert):
    try:
        with open(os.path.join(STATE_DIR, "paket-fingerabdruck.txt"), "w",
                  encoding="utf-8") as f:
            f.write(wert)
    except Exception:
        pass


def inventar_faellig():
    """Beim ersten Lauf sofort, dann alle 8 h (oder den Takt des Servers).

    Nach einer Aktualisierung sofort ein frisches Bild: das Inventar wird
    aus dem Paket gebaut, seine Felder aendern sich mit der Version. Ohne
    diese Zeile stand ein neuer Feldsatz erst einen Tag spaeter in der
    Oberflaeche.
    """
    # Ein Auftrag aus der Oberflaeche schlaegt den 24-Stunden-Takt.

    if _auftrag_jetzt[0]:
        _auftrag_jetzt[0] = False
        return True

    # Hat sich die Paketliste geaendert? Dann sofort melden - ein

    # Update um 10 Uhr soll nicht erst am naechsten Morgen erkannt werden.
    if time.time() - _letzte_fingerabdruckfrage[0] >= FINGERABDRUCK_TAKT_S:
        _letzte_fingerabdruckfrage[0] = time.time()
        jetzt_fp = _paket_fingerabdruck()
        if jetzt_fp:
            alt_fp = _fingerabdruck_stand()
            if alt_fp and jetzt_fp != alt_fp:
                print(f"[inventar] Paketliste geaendert ({alt_fp} -> {jetzt_fp})"
                      f" - melde", flush=True)
                return True
            if not alt_fp:
                _fingerabdruck_merke(jetzt_fp)
    if (time.time() - _inventar_stand()) >= (INVENTAR_TAKT_S or INVENTAR_JEDE_S):
        return True
    return _inventar_version() != VERSION


# So oft fragen, ob sich die Paketliste geaendert hat. Fuenf

# Minuten sind ein guter Kompromiss: `dpkg-query` ueber 800 Pakete kostet
# ~50 ms, und ein Update soll nicht stundenlang unbemerkt bleiben.
FINGERABDRUCK_TAKT_S = 300
_letzte_fingerabdruckfrage = [0.0]


def inventar_runde():
    """Pakete und Ports erfassen und senden.

    Fehler hier duerfen den Ereignis-Lauf nicht anhalten: ein fehlendes
    dpkg ist kein Grund, keine Anmeldungen mehr zu schicken.
    """
    if not INVENTAR_DA:
        return False
    try:
        # die Version kommt jetzt aus dem Aufruf. Die alte Zeile, die

        # sie danach noch einmal setzte, ist weg - eine Zuweisung genuegt,
        # sonst sieht es aus, als koennte das Modul eine eigene liefern.
        # GEMESSEN auf 10.0.20.18 - der Inventar-Upload kam mit

        # HTTP 401 zurueck ("Token fehlt oder falsch"), waehrend die
        # Ereignisse desselben Agenten ankamen. Ursache: das Inventar-Modul
        # liest sein Token beim Import aus /etc/nghls-geraetetoken; fehlt
        # die Datei, nimmt es den Sammelschluessel. Der Agent hat sein
        # Geraetetoken aber im Speicher. Also bekommt das Modul vor jedem
        # Senden genau das Token, mit dem auch die Ereignisse zaehlen.
        _inv.TOKEN = TOKEN
        _inv.TOKEN_ART = "geraet"
        doc, quelle = _inv.baue_dokument(VERSION)
        # Das Inventar geht an einen anderen Endpunkt als die Ereignisse.
        doc["ip"] = _eigene_ip()
        ok = _inv.sende(doc)
        if ok:
            _inventar_merke()
            # den Fingerabdruck mitziehen. Sonst sieht der Agent

            # beim naechsten Takt dieselbe "Aenderung" und meldet wieder.
            _fp = _paket_fingerabdruck()
            if _fp:
                _fingerabdruck_merke(_fp)
            print(f"[agent] Inventar: {len(doc['pakete'])} Pakete, "
                  f"{len(doc['ports'])} Ports, "
                  f"{len(doc.get('container') or [])} Container ({quelle})",
                  flush=True)
        return ok
    except Exception as e:
        print(f"[agent] Inventar-Runde: {str(e)[:100]}", flush=True)
        return False


FREIGABE_URL = os.getenv("NGHLS_FREIGABE_URL", "")


def _freigabe_basis():
    """Die Freigabe liegt am selben Host wie die Aufnahme."""
    if FREIGABE_URL:
        return FREIGABE_URL.rstrip("/")
    if ENDPUNKT.endswith("/ingest/host"):
        return ENDPUNKT[:-len("/ingest/host")]
    return ENDPUNKT.rstrip("/")


def _ist_installiert(paket):
    """Nur vorhandene Pakete anfassen. dpkg -s sagt es."""
    try:
        r = subprocess.run(["dpkg", "-s", paket], capture_output=True,
                           text=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _neustart_noetig():
    """Debian legt /var/run/reboot-required an, wenn eins faellig ist."""
    return os.path.exists("/var/run/reboot-required")


def freigabe_holen():
    """Offene Freigabe holen. Gibt das dict oder None."""
    import urllib.error
    import urllib.request
    url = _freigabe_basis() + "/api/agenten/freigabe"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            if r.status == 204:
                return None
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 204:
            return None
        if e.code in (401, 404):
            return None
        print(f"[freigabe] HTTP {e.code}", flush=True)
        return None
    except Exception as e:
        print(f"[freigabe] nicht erreichbar: {str(e)[:80]}", flush=True)
        return None


def _reboot_pakete():
    """ C: WARUM ein Neustart faellig ist, nicht nur ob."""

    try:
        with open("/var/run/reboot-required.pkgs") as f:
            pakete = sorted({z.strip() for z in f if z.strip()})
        return pakete[:20]
    except Exception:
        return []


def freigabe_melden(fid, installiert, fehler, neustart, neue_version=None,
                    hinweis=None):
    import urllib.error
    import urllib.request
    url = _freigabe_basis() + f"/api/agenten/freigabe/{fid}/ergebnis"
    nutzlast = {
        "installiert": installiert,
        "fehler": fehler or "",
        "neustart_noetig": bool(neustart),
        "neustart_pakete": _reboot_pakete() if neustart else [],
    }
    if neue_version:
        nutzlast["neue_version"] = neue_version
    if hinweis:
        nutzlast["hinweis"] = hinweis
    koerper = json.dumps(nutzlast).encode()
    req = urllib.request.Request(url, data=koerper, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            print(f"[freigabe] gemeldet: {json.loads(r.read()).get('status')}",
                  flush=True)
        return True
    except Exception as e:
        print(f"[freigabe] Meldung fehlgeschlagen: {str(e)[:80]}", flush=True)
        return False


def _version_tuple(v):
    """'0.6.0' -> (0, 6, 0). Fuer den Vergleich."""
    teile = []
    for t in str(v or "0").split("."):
        try:
            teile.append(int("".join(c for c in t if c.isdigit()) or 0))
        except Exception:
            teile.append(0)
    while len(teile) < 3:
        teile.append(0)
    return tuple(teile[:3])


def _agent_datei():
    """Der laufende Agent. Nicht hart kodiert - das Skript kennt sich."""
    return os.path.abspath(__file__)


def hole_agent_datei():
    """Die neue Agent-Datei holen und pruefen. Gibt (inhalt, fehler)."""
    import urllib.error
    import urllib.request
    url = _freigabe_basis() + "/agent/download?os=linux"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            roh = r.read()
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code} beim Download"
    except Exception as e:
        return None, f"nicht geladen: {str(e)[:80]}"

    if len(roh) < 10 * 1024:
        return None, f"zu klein ({len(roh)} Bytes) - halber Download?"

    # `roh` ist ein ZIP, keine Python-Datei. Gemessen: der Agent

    # hat das Zip als UTF-8 dekodiert und an Byte 0xf0 gescheitert (Teil
    # der Kompression). Erst entpacken, dann pruefen.
    import io as _io
    import zipfile as _zip
    try:
        with _zip.ZipFile(_io.BytesIO(roh)) as z:
            # `nghls-inventory.py` endet NICHT auf "host-agent.py",

            # aber im Paket liegen beide. Der Kandidat muss der Agent sein.
            kandidaten = [n for n in z.namelist()
                          if n.endswith("host-agent.py")]
            if not kandidaten:
                return None, ("kein host-agent.py im Zip: "
                              + ", ".join(z.namelist()[:5]))
            inhalt = z.read(kandidaten[0])
            # Das Paket besteht aus sieben Dateien, nicht aus einer.

            # Vorher wurde nur der Agent ersetzt - jede Aenderung an
            # maskierung.py, logdatei.py, sicherheit.py oder am Inventar
            # erreichte den Rechner nie. Genau deshalb meldeten vier Rechner
            # weiter 0.3.1, obwohl der Agent laengst 0.7.4 sagte.
            # Seit liegen die Dateien im Paket unter einem

            # Ordner ("nghls-agent-linux/"). Der Filter `"/" not in name`
            # schloss sie damit ALLE aus - `dateien` blieb leer, der
            # Fallback schrieb an einen falschen Pfad, und der Agent
            # loeschte sich beim Update selbst.
            #
            # Gemessen 02.12. auf unbound: /opt/nghls/ war danach leer,
            # das Log sagte "No such file: /opt/nghls/nghls-agent-linux/
            # nghls-host-agent.py".
            #
            # Jetzt: den Ordner abstreifen, nicht die Datei verwerfen.
            dateien = {}
            for name in z.namelist():
                if not name.endswith(".py"):
                    continue
                # "nghls-agent-linux/foo.py" -> "foo.py"
                basis = name.rsplit("/", 1)[-1]
                if not basis:
                    continue
                dateien[basis] = z.read(name)
    except Exception as e:
        return None, f"kein Zip: {str(e)[:60]}"

    if len(inhalt) < 10 * 1024:
        return None, f"Agent-Datei zu klein ({len(inhalt)} Bytes)"

    try:
        text = inhalt.decode("utf-8")
    except Exception as e:
        return None, f"nicht UTF-8: {str(e)[:60]}"

    # kein Shebang verlangen. Gemessen beginnt das Skript mit

    # "# SPDX-License-Identifier" - es wird als `python3 datei.py`
    # gestartet, ein Shebang ist nicht noetig. Die Pruefung hat damit
    # jede Aktualisierung abgelehnt.
    #
    # Besser: die Datei muss sich als Python parsen lassen. Das ist der
    # Test, der wirklich zaehlt - er faengt auch einen halben Download.
    try:
        import ast as _ast
        _ast.parse(text)
    except SyntaxError as e:
        return None, f"kein Python: {str(e)[:70]}"

    import re as _re
    m = _re.search(r'^VERSION\s*=\s*"([^"]+)"', text, _re.M)
    if not m:
        return None, 'keine VERSION-Zeile'

    # Jede mitgelieferte Datei muss Python sein. Ein halber Download oder
    # eine verwechselte Datei wuerde den Agenten beim naechsten Start
    # umbringen - und niemand waere mehr da, der es meldet.
    for name, inhalt_x in dateien.items():
        try:
            _ast.parse(inhalt_x.decode("utf-8"))
        except Exception as e:
            return None, f"{name} ist kein Python: {str(e)[:60]}"

    return {"inhalt": inhalt, "version": m.group(1),
            "dateien": dateien}, None


def agent_update_ausfuehren(auftrag):
    """Version pruefen, holen, atomar ersetzen. Gibt (ergebnis, neustart).

    Kein Rollback: bleibt der Agent weg, sieht man das am fehlenden
    letzte_nutzung. Ein automatischer Rueckfall waere ein zweiter
    Fehlerpfad, den niemand testet.
    """
    ziel_version = str(auftrag.get("version") or "").strip()
    if not ziel_version:
        # Aus den Paketen: die Freigabe kann die Version dort tragen
        v = (auftrag.get("versionen") or {})
        ziel_version = str(v.get("agent") or v.get("nghls-agent") or "").strip()

    if not ziel_version:
        return {"fehler": "keine Zielversion in der Freigabe",
                "installiert": []}, False

    # Regel 1: nur nach oben.
    if _version_tuple(ziel_version) <= _version_tuple(VERSION):
        print(f"[update] {ziel_version} ist nicht neuer als {VERSION} "
              f"- nichts zu tun", flush=True)
        return {"installiert": [], "neue_version": VERSION,
                "hinweis": f"{ziel_version} ist nicht neuer als {VERSION}"}, False

    print(f"[update] {VERSION} -> {ziel_version}", flush=True)
    datei, fehler = hole_agent_datei()
    if fehler:
        return {"installiert": [], "fehler": f"Download: {fehler}"}, False

    # Regel 2: Version in der Datei muss die freigegebene sein.
    if _version_tuple(datei["version"]) != _version_tuple(ziel_version):
        return {"installiert": [],
                "fehler": f"Datei hat {datei['version']}, freigegeben war "
                          f"{ziel_version}"}, False

    ziel = _agent_datei()
    ordner = os.path.dirname(ziel)
    geschrieben = []
    for name, bytes_x in (datei.get("dateien") or {}).items():
        pfad = os.path.join(ordner, name)
        neu = pfad + ".neu"
        try:
            with open(neu, "wb") as f:
                f.write(bytes_x)
            os.chmod(neu, 0o755 if name.endswith("host-agent.py") else 0o644)
            # Atomar: os.replace ist auf derselben Partition ein Umbenennen.
            os.replace(neu, pfad)
            geschrieben.append(name)
        except Exception as e:
            try:
                os.unlink(neu)
            except Exception:
                pass
            return ({"installiert": geschrieben,
                     "fehler": f"{name}: {str(e)[:90]}"}, False)

    if not geschrieben:            # aeltere Pakete ohne Dateiliste
        neu = ziel + ".neu"
        try:
            with open(neu, "wb") as f:
                f.write(datei["inhalt"])
            os.chmod(neu, 0o755)
            os.replace(neu, ziel)
            geschrieben = [os.path.basename(ziel)]
        except Exception as e:
            return {"installiert": [], "fehler": f"Schreiben: {str(e)[:100]}"}, False

    print(f"[update] {len(geschrieben)} Datei(en) ersetzt: "
          f"{', '.join(geschrieben)}", flush=True)
    return {"installiert": geschrieben, "neue_version": datei["version"]}, True


def freigabe_ausfuehren(auftrag):
    """Die Pakete installieren. Nur --only-upgrade, nur vorhandene."""
    pakete = [p for p in (auftrag.get("pakete") or []) if p]
    if not pakete:
        return [], "keine Pakete in der Freigabe", False

    # Regel 2: nur vorhandene Pakete. Ein neues Paket waere ein Einbau,
    # kein Update - das ist nicht freigegeben.
    fehlend = [p for p in pakete if not _ist_installiert(p)]
    if fehlend:
        return [], (f"nicht installiert, nicht freigegeben: "
                    f"{', '.join(fehlend[:5])}"), False

    # Regel 1: apt-get install --only-upgrade. Kein full-upgrade.
    befehl = (["apt-get", "install", "--only-upgrade", "-y",
               "--no-install-recommends"] + pakete)
    print(f"[freigabe] {' '.join(befehl)}", flush=True)
    try:
        r = subprocess.run(befehl, capture_output=True, text=True,
                           timeout=600)
    except Exception as e:
        return [], f"apt nicht ausfuehrbar: {str(e)[:100]}", False

    installiert = []
    for zeile in (r.stdout or "").splitlines():
        z = zeile.strip()
        if z.startswith("Setting up ") or z.startswith("Unpacking "):
            teil = z.split(None, 2)
            if len(teil) >= 3:
                name = teil[2].split("(")[0].strip()
                # nur die freigegebenen Pakete melden
                for p in pakete:
                    if name == p or name.startswith(p + ":"):
                        if p not in installiert:
                            installiert.append(p)

    fehler = ""
    if r.returncode != 0:
        fehler = (r.stderr or r.stdout or "")[:400]

    return installiert, fehler, _neustart_noetig()


LETZTE_VERSIONSFRAGE = 0.0


def freigegebene_version():
    """Welche Agent-Version hat der Server freigegeben? None = keine."""
    if not TOKEN:
        return None
    import urllib.request
    url = _freigabe_basis() + "/api/agenten/version"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            if r.status == 204:
                return None
            daten = json.loads(r.read() or b"{}")
        return str(daten.get("version") or "").strip() or None
    except Exception:
        return None


def selbst_update_runde():
    """Alle fuenf Minuten fragen, ob eine neue Fassung freigegeben ist.

    Das ist der Unterschied zwischen "der Agent kann sich aktualisieren"
    und "der Agent holt sich das Update selbst". Ohne diese Runde musste
    fuer jeden Rechner eine Freigabe von Hand ausgestellt werden.
    """
    global LETZTE_VERSIONSFRAGE
    if not TOKEN:
        return
    if time.time() - LETZTE_VERSIONSFRAGE < 300:
        return
    LETZTE_VERSIONSFRAGE = time.time()

    ziel = freigegebene_version()
    if not ziel:
        return
    if _version_tuple(ziel) <= _version_tuple(VERSION):
        return

    print(f"[update] Server hat {ziel} freigegeben, hier laeuft {VERSION} "
          f"- hole", flush=True)
    ergebnis, neustart = agent_update_ausfuehren({"version": ziel})
    if ergebnis.get("fehler"):
        print(f"[update] fehlgeschlagen: {ergebnis['fehler']}", flush=True)
        return
    print(f"[update] {len(ergebnis.get('installiert') or [])} Datei(en) "
          f"ersetzt", flush=True)
    if neustart:
        print("[update] Neustart in 2 s", flush=True)
        time.sleep(2)
        try:
            subprocess.run(["systemctl", "restart", "nghls-host-agent"],
                           timeout=30)
        except Exception as e:
            print(f"[update] Neustart: {str(e)[:80]}", flush=True)


def freigabe_runde():
    """Einmal holen, ausfuehren, melden. Fehler duerfen den Takt nicht
    anhalten - ein Paketjob ist kein Grund, keine Anmeldungen zu schicken."""
    if not TOKEN:
        return
    auftrag = freigabe_holen()
    if not auftrag:
        return
    fid = auftrag.get("id")
    print(f"[freigabe] Auftrag {fid}: {auftrag.get('pakete')}", flush=True)
    # agent_update ist ein eigener Weg, nicht apt.

    if str(auftrag.get("art")) == "agent_update":
        ergebnis, neustart = agent_update_ausfuehren(auftrag)
        if fid:
            freigabe_melden(fid, ergebnis.get("installiert") or [],
                            ergebnis.get("fehler") or "", neustart,
                            neue_version=ergebnis.get("neue_version"),
                            hinweis=ergebnis.get("hinweis"))
        # Erst melden, dann neu starten - sonst geht das Ergebnis verloren.
        if neustart:
            print("[update] Neustart in 2 s", flush=True)
            import time as _t
            _t.sleep(2)
            try:
                subprocess.run(["systemctl", "restart", "nghls-host-agent"],
                               timeout=30)
            except Exception as e:
                print(f"[update] Neustart: {str(e)[:80]}", flush=True)
        return

    try:
        installiert, fehler, neustart = freigabe_ausfuehren(auftrag)
        print(f"[freigabe] {len(installiert)} Pakete, "
              f"{'Neustart noetig' if neustart else 'kein Neustart'}",
              flush=True)
        if fehler:
            print(f"[freigabe] Fehler: {fehler[:160]}", flush=True)
        if fid:
            freigabe_melden(fid, installiert, fehler, neustart)
    except Exception as e:
        print(f"[freigabe] Runde: {str(e)[:120]}", flush=True)
        if fid:
            freigabe_melden(fid, [], str(e)[:200], False)


def lauf(einmal=False):
    mkdirs()
    print(f"[agent] Host={HOST} Endpunkt={ENDPUNKT} ({ENDPUNKT_HERKUNFT}) "
          f"Takt={TAKT}s Token={'gesetzt' if TOKEN else 'FEHLT'}", flush=True)
    # Der Endpunkt wird im __main__-Zweig geprueft, bevor lauf()

    # gerufen wird. Hier waere die Pruefung unerreichbar.
    if not TOKEN:
        print("[agent] Ohne Token antwortet der Dienst 401. Abbruch.",
              flush=True)
        sys.exit(2)
    token_einrichten(neu_holen=False)
    # Beim Start sofort ein Lebenszeichen. Ein Neustart soll

    # sichtbar sein, nicht erst nach einer Stunde.
    try:
        lebenszeichen(erzwingen=True)
    except Exception as e:
        print(f"[leben] Start: {str(e)[:90]}", flush=True)
    cursor = lade_cursor()
    if not cursor:
        cursor = None
    while True:
        try:
            leere_puffer()
            ev, neuer_cursor = journal(cursor, sekunden="2 min ago" if not cursor
                                       else None)

            # zweite Runde - alles ab `warning`, ohne Tag-Filter.

            # Ohne sie bleibt jede Anwendung unsichtbar, die in keiner
            # Tag-Liste steht.
            try:
                _warn = journal_warnungen()
                if _warn:
                    _wev = []
                    for _z in _warn:
                        try:
                            _e = json.loads(_z)
                            # -5: GEMESSEN - hier stand `_parse(_z,...)`,

                            # also die KOMPLETTE JSON-Zeile. _parse() erwartet
                            # die Meldung; der Parser sah `{"MESSAGE":"..."...}`
                            # und fand darin kein Muster. Jede Warnzeile
                            # verlor damit ihren Text.
                            _msg = _e.get("MESSAGE")
                            if isinstance(_msg, list):
                                _msg = "".join(
                                    chr(b) if isinstance(b, int) else str(b)
                                    for b in _msg)
                            _msg = str(_msg or "")
                            _b = _parse(_msg, _ts(_e) or jetzt(), _e)
                            if _b:
                                _wev.append(_b)
                        except Exception:
                            continue
                    if _wev:
                        sende(_wev)
                        print(f"[warnung] {len(_wev)} Zeile(n) ab warning",
                              flush=True)
            except Exception as _e:
                print(f"[warnung] {str(_e)[:90]}", flush=True)

            # Docker-Container-Logs. Das Daemon-Journal zeigt nur

            # Start und Stop - was IM Container passiert, steht dort nicht.
            try:
                _dl = container_logs()
                if _dl:
                    _dev = []
                    for _name, _zeile in _dl:
                        _dev.append({
                            "ts": jetzt(),
                            "source": "agent",
                            "action": "container_log",
                            "container": _name,
                            "message": _zeile[:500],
                        })
                    sende(_dev)
                    _nc = len(set(n for n, _ in _dl))
                    print(f"[docker] {len(_dev)} Zeile(n) aus "
                          f"{_nc} Container(n)", flush=True)
            except Exception as _e:
                print(f"[docker] {str(_e)[:90]}", flush=True)

            # Auflage 1: gleiche Meldung zusammenfassen, bevor sie

            # zu Dokumenten wird. serial-getty startet im Sekundentakt.
            if ev:
                ev, reste = fasse_zusammen(ev)
                if reste:
                    print(f"[agent] {reste} weitere Meldungen nicht "
                          f"gesendet (Fenster voll)", flush=True)
            if ev:
                if sende(ev):
                    cursor = neuer_cursor
                    speichere_cursor(cursor)
                else:
                    puffere(ev)
                    # Cursor NICHT vorziehen - sonst ist das Ereignis weg.
            elif neuer_cursor and neuer_cursor != cursor:
                cursor = neuer_cursor
                speichere_cursor(cursor)
        except Exception as e:
            print(f"[agent] Runde: {str(e)[:100]}", flush=True)

        # Container-Ereignisse aus dem Docker-Socket.

        try:
            container_runde()
        except Exception as e:
            print(f"[container] Runde: {str(e)[:100]}", flush=True)

        # hat der Server eine neue Fassung freigegeben?

        try:
            selbst_update_runde()
        except Exception as e:
            print(f"[update] Runde: {str(e)[:100]}", flush=True)

        # offene Freigabe holen (jeder Takt, billig: 204 ohne Auftrag).

        try:
            freigabe_runde()
        except Exception as e:
            print(f"[freigabe] {str(e)[:90]}", flush=True)

        # stuendliches Lebenszeichen. `lebenszeichen()` prueft

        # selbst, ob die Stunde um ist - der Aufruf kostet einen Vergleich.
        try:
            lebenszeichen()
        except Exception as e:
            print(f"[leben] Runde: {str(e)[:90]}", flush=True)

        # Auftrag aus der Oberflaeche abholen (60 s Takt). Muss VOR

        # der Faelligkeitspruefung stehen - er setzt das Kennzeichen.
        try:
            auftrag_holen()
        except Exception as e:
            print(f"[auftrag] Runde: {str(e)[:90]}", flush=True)

        # Inventar im selben Dienst, eigener Takt (24 h).

        if inventar_faellig():
            inventar_runde()

        # Logdateien, jeder Takt. Ist die Liste leer, kostet es

        # einen fehlgeschlagenen Datei-Zugriff und sonst nichts.
        try:
            logdateien_runde()
        except Exception as e:
            print(f"[logdatei] Runde: {str(e)[:100]}", flush=True)

        if einmal:
            return
        time.sleep(TAKT)



# eine Runde ueber alle eingetragenen Logdateien.

# stuendliches Lebenszeichen. Ohne es sieht ein stiller Rechner

# genauso aus wie ein toter Agent.
LEBENSZEICHEN_TAKT = int(_um("LEBENSZEICHEN_TAKT", "3600"))
_letztes_lebenszeichen = [0.0]


def lebenszeichen(erzwingen=False):
    """Ein Ereignis `source: agent`, `action: lebenszeichen`.

    Kein Inhalt ausser Version und Hostname - es sagt nur "ich laufe".
    Fehler hier duerfen den Ereignis-Lauf nicht anhalten: ein
    Lebenszeichen, das den Agenten stoert, waere schlimmer als keines.
    """
    import time as _t
    # `jetzt_s`, nicht `jetzt`. Eine lokale Variable mit dem Namen

    # der Modulfunktion `jetzt()` verdeckt sie - und `jetzt()` wurde dann
    # zum Aufruf auf eine Float. Gemessen: "'float' object is not callable".
    jetzt_s = _t.time()
    if not erzwingen and (jetzt_s - _letztes_lebenszeichen[0]) < LEBENSZEICHEN_TAKT:
        return False
    _letztes_lebenszeichen[0] = jetzt_s
    ev = {
        "ts": jetzt(),
        "source": "agent",
        "action": "lebenszeichen",
        "agent_version": VERSION,
        "host": _hostname(),
    }
    try:
        sende([ev])
        return True
    except Exception as e:
        print(f"[leben] {str(e)[:100]}", flush=True)
        return False


def _hostname():
    import socket as _s
    try:
        return _s.gethostname()
    except Exception:
        return ""


def _offset_nach_zeilen(pfad, alt_offset, neuer_offset, anzahl):
    """-4b: Byte-Offset nach genau `anzahl` gelesenen Zeilen.


    Der Leser liefert Zeilen ohne Umbruch, der Offset zaehlt Bytes. Also
    aus der Datei ab dem alten Offset so viele Zeilen (mit Umbruch) lesen,
    wie angenommen wurden, und deren Laenge addieren.

    Laeesst sich das nicht messen, wird der ALTE Offset zurueckgegeben -
    lieber ein paar Zeilen doppelt als eine verloren.
    """
    if anzahl <= 0:
        return alt_offset
    try:
        with open(pfad, "rb") as f:
            f.seek(alt_offset)
            gelesen = f.read(max(0, neuer_offset - alt_offset))
        stueck = b""
        zaehler = 0
        for zeile_b in gelesen.splitlines(keepends=True):
            stueck += zeile_b
            zaehler += 1
            if zaehler >= anzahl:
                break
        return alt_offset + len(stueck)
    except Exception:
        return alt_offset


def logdateien_runde(ziel_host=None, ziel_port=5514):
    """Liest neue Zeilen aus allen eingetragenen Dateien und schickt sie.

    Der Zustand (Offset je Datei) wird NACH dem Senden geschrieben. Geht
    das Senden schief, bleibt der Offset stehen und die Zeilen kommen beim
    naechsten Takt erneut - lieber doppelt als verloren.
    """
    try:
        with open(LOGDATEIEN_DATEI, encoding="utf-8") as f:
            roh = f.read()
    except FileNotFoundError:
        return 0, 0
    except Exception as e:
        print(f"[logdatei] Liste nicht lesbar: {str(e)[:90]}", flush=True)
        return 0, 0

    dateien = _logdatei.dateien_aus_text(roh)
    if not dateien:
        return 0, 0

    zustand = _logdatei._lies_zustand(LOGDATEIEN_ZUSTAND)
    gesamt = 0
    pakete = 0
    geaendert = False
    for pfad in dateien:
        alt = zustand.get(pfad) or {}
        zeilen, off, ino, grund = _logdatei.neue_zeilen(
            pfad, alt.get("offset", 0), alt.get("inode"))
        if grund in ("weg", "leer"):
            continue
        if grund == "rotiert":
            print(f"[logdatei] {pfad}: rotiert, von vorn", flush=True)
        if zeilen:
            ziel = ziel_host or _endpunkt_host()
            # -4b: drei Werte. `n` ist die Zahl der Zeilen in

            # erfolgreich abgesetzten Paketen - genau so weit rueckt der
            # Offset. Scheitert Paket 4 von 10, bleibt der Offset nach
            # Zeile 3, und 4..10 kommen beim naechsten Lauf.
            n, pk, fehler = _logdatei.sende_udp(
                zeilen, ziel, ziel_port, hostname=socket.gethostname())
            if n:
                gesamt += n
                pakete += pk
                if n >= len(zeilen):
                    zustand[pfad] = {"offset": off, "inode": ino}
                else:
                    neuer_off = _offset_nach_zeilen(
                        pfad, alt.get("offset", 0), off, n)
                    zustand[pfad] = {"offset": neuer_off, "inode": ino}
                    print(f"[logdatei] {pfad}: {n} von {len(zeilen)} Zeilen "
                          f"angenommen - Offset nach Zeile {n}", flush=True)
                geaendert = True
            elif fehler:
                print(f"[logdatei] {pfad}: nicht gesendet ({fehler[:80]}) - "
                      f"Offset bleibt, naechster Lauf holt erneut", flush=True)
        elif grund in ("neu", "rotiert"):
            # Leere neue Datei: Offset trotzdem merken, sonst gilt sie
            # beim naechsten Mal wieder als neu.
            zustand[pfad] = {"offset": off, "inode": ino}
            geaendert = True

    if geaendert:
        _logdatei._schreib_zustand(LOGDATEIEN_ZUSTAND, zustand)
    if gesamt:
        print(f"[logdatei] {gesamt} Zeilen in {pakete} Paketen gesendet",
              flush=True)
    return gesamt, pakete


def _endpunkt_host():
    """Wohin die Logzeilen gehen.

    Derselbe Host wie beim Ereignis-Versand, nur ohne Port - die Zeilen
    gehen per UDP an den Collector, nicht an den HTTP-Dienst.
    """
    try:
        p = str(ENDPUNKT)
        p = p.split("//", 1)[-1]
        return p.split("/", 1)[0].split(":", 1)[0]
    except Exception:
        return "127.0.0.1"


if __name__ == "__main__" and not ENDPUNKT:
    # EINE Pruefung, eine Meldung, ein Code. Vorher gab es zwei

    # (hier exit 2, in lauf() exit 3) - die hier gewann, die andere war tot.
    print("[agent] KEIN Endpunkt gesetzt. Abbruch.", file=sys.stderr)
    print("[agent] Der Installer schreibt ihn nach /etc/nghls-endpunkt.",
          file=sys.stderr)
    print("[agent] Von Hand:  echo 'http://<server>:8090/ingest/host' "
          "| sudo tee /etc/nghls-endpunkt", file=sys.stderr)
    sys.exit(3)

if __name__ == "__main__":
    if "--probe" in sys.argv:
        mkdirs()
        ev, cur = journal(None, sekunden="10 min ago")
        print(f"{len(ev)} Ereignisse in 10 min, Cursor={'ja' if cur else 'nein'}")
        for e in ev[-10:]:
            print(f"  {e['ts'][:19]} {e['action']:<12} "
                  f"{e.get('outcome',''):<8} {e.get('user','')} "
                  f"{e.get('src_ip','')}")
    elif "--einmal" in sys.argv:
        lauf(einmal=True)
    else:
        lauf()
