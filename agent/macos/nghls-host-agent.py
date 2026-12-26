#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": macOS-Sammler fuer Host-Ereignisse und Inventar.


WAS ANDERS IST ALS AUF LINUX:
    Kein /proc, kein dpkg, kein systemd, kein journald im
    Linux-Sinne. Der Mac hat seine eigenen Werkzeuge - und die
    liefern andere Formen:

    Pakete   system_profiler SPApplicationsDataType -json   (Apps)
             pkgutil --pkgs + --pkg-info                  (Pakete)
             brew list --versions                         (Homebrew)
    Ports    lsof -nP -iTCP -sTCP:LISTEN                   (kein ss)
    Ident    scutil --get ComputerName
             sysctl -n machdep.cpu.brand_string
             sw_vers                                        (OS-Fassung)
             ifconfig                                       (MAC)

    Ereignisse kommen nicht aus dem Journal, sondern aus dem Unified Log:
        log show --style syslog --predicate ... --last 2m

WARUM EIN EIGENES SKRIPT UND KEIN ZWEIG IM LINUX-AGENTEN:
    Der Linux-Agent liest `journalctl -o json`. Ein Zweig dafuer muesste
    an jeder Stelle pruefen, welches System laeuft - bei jeder Aenderung.
    Zwei Skripte, die dasselbe Protokoll sprechen, sind ehrlicher.

WAS GLEICH IST (und bleiben muss):
    Token, Endpunkt, Umschlag, Inventar-Format, Auftrags-Poll.

    Der Server sieht keinen Unterschied.

    python3 nghls-host-agent.py --probe     nur lesen, nichts senden
    python3 nghls-host-agent.py --einmal    eine Runde
    python3 nghls-host-agent.py             Dauerbetrieb, 60 s
    python3 nghls-host-agent.py --inventar  nur Inventar
"""
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "0.3.9"

# Standard-Endpunkt: derselbe wie beim Linux-Agenten.
# Kein Standard-Endpunkt: install.sh schreibt ihn nach

# /var/lib/nghls/endpunkt.txt. Fehlt er, sendet der Agent nicht.
DEFAULT_ENDPUNKT = ""
TAKT_SEKUNDEN = 60
INVENTAR_TAKT = 8 * 3600          # Rueckfall, wenn der Server nichts sagt
AUFTRAG_TAKT = 60

# systemweit, weil der LaunchDaemon als root laeuft. Ein Pfad unter

# ~/Library ist als Daemon /var/root/Library/... - ein anderer Ort als
# /var/lib/nghls beim Linux-Agenten, und beim Upgrade nicht auffindbar.
STATUS_DIR = "/Library/Application Support/nghls"
_ALT_STATUS_DIR = os.path.expanduser("~/Library/Application Support/nghls")
CURSOR = os.path.join(STATUS_DIR, "cursor.json")
PUFFER = os.path.join(STATUS_DIR, "puffer.jsonl")
TOKEN_DATEI = os.path.join(STATUS_DIR, "geraetetoken.txt")
TAKT_DATEI = os.path.join(STATUS_DIR, "inventar-takt.json")


# --------------------------------------------------------------- Helfer
def jetzt():
    return datetime.now(timezone.utc).isoformat()


def mkdirs():
    try:
        os.makedirs(STATUS_DIR, exist_ok=True)
    except Exception:
        return
    # den alten Pfad uebernehmen, wenn es ihn gibt und der neue

    # leer ist. Nur Dateien, keine Unterordner - es sind drei Dateien.
    try:
        import shutil
        if (os.path.isdir(_ALT_STATUS_DIR)
                and os.path.abspath(_ALT_STATUS_DIR) != os.path.abspath(STATUS_DIR)):
            for name in ("geraetetoken.txt", "inventar-stand.json",
                         "inventar-takt.json", "endpunkt.txt"):
                alt = os.path.join(_ALT_STATUS_DIR, name)
                neu = os.path.join(STATUS_DIR, name)
                if os.path.isfile(alt) and not os.path.exists(neu):
                    shutil.copy2(alt, neu)
                    print(f"[start] {name} aus dem alten Pfad uebernommen",
                          flush=True)
    except Exception as e:
        print(f"[start] Migration: {str(e)[:80]}", flush=True)


def pfad_env(name):
    for p in ("NGHLS_" + name, "NDR_" + name):
        v = os.getenv(p)
        if v:
            return v
    return ""


def endpunkt():
    e = pfad_env("ENDPUNKT")
    if e:
        return e.rstrip("/")
    try:
        with open(os.path.join(STATUS_DIR, "endpunkt.txt"), encoding="utf-8") as f:
            w = f.read().strip()
        if w:
            return w.rstrip("/")
    except Exception:
        pass
    return DEFAULT_ENDPUNKT


def lauf(befehl, timeout=30):
    """Ein Kommando ausfuehren. Gibt (stdout, fehler) - wirft nie."""
    try:
        r = subprocess.run(befehl, capture_output=True, text=True,
                           timeout=timeout)
        if r.returncode != 0:
            return "", (r.stderr or "").strip()[:200]
        return r.stdout or "", ""
    except FileNotFoundError:
        return "", "befehl fehlt"
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except Exception as e:
        return "", str(e)[:120]


# -------------------------------------------------------------- Identitaet
def _eigene_ip():
    """: ueber die Standardroute, nicht ueber einen Broadcast-Connect.


    Gemessen auf dem Mac: `s.connect(("10.255.255.255", 1))` liefert "" -
    die Adresse ist keine Route, also waehlt das System nichts. Der Weg
    ueber die Standardroute funktioniert:
        route -n get default   -> interface: en0
        ipconfig getifaddr en0 -> 192.0.2.16

    Leer bleibt erlaubt: die Aufnahme kennt die Quell-IP der Verbindung und
    setzt sie ein.

    """
    # 1. Standardroute
    try:
        aus, _ = lauf(["route", "-n", "get", "default"])
        iface = ""
        for zeile in (aus or "").splitlines():
            if "interface:" in zeile:
                iface = zeile.split("interface:")[-1].strip()
                break
        if iface:
            ip, _ = lauf(["ipconfig", "getifaddr", iface])
            ip = (ip or "").strip()
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass

    # 2. Rueckfall: Route zu einem oeffentlichen Ziel (nicht Broadcast).
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.settimeout(2)
            so.connect(("192.0.2.1", 53))
            ip = so.getsockname()[0]
        return "" if ip.startswith("127.") else ip
    except Exception:
        return ""


def hole_uuid():
    """: Hardware-UUID des Macs (IOPlatformUUID).


    GEMESSEN - der macOS-Agent schickte nur `macs`, keine UUID. Der Ingest
    sucht zuerst per UUID (aendert sich nur beim Mainboard-Tausch), dann per
    MAC. Ohne die UUID bleibt ein Mac mit wechselnder WLAN-MAC namenlos.
    """
    aus, fehler = lauf(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    if fehler or not aus:
        return ""
    m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', aus)
    return m.group(1).strip() if m else ""


def hole_macs():
    """Alle MAC-Adressen ohne Loopback und ohne Platzhalter."""
    out, _ = lauf(["ifconfig"])
    aus = []
    for zeile in out.splitlines():
        m = re.search(r"\bether\s+([0-9a-fA-F:]{17})\b", zeile)
        if not m:
            continue
        mac = m.group(1).lower()
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        if mac not in aus:
            aus.append(mac)
    return aus


# `_dz` wurde in identitaet() benutzt, aber erst in baue_inventar()

# gesetzt - Scope-Fehler, der Agent starb beim Start mit NameError und
# meldete sich nie wieder (gemessen 30.11. auf einem Mac, 0.2.7).
# Einmal je 10 Minuten reicht: `mdatp health` kostet bis zu 20 s.
_DZ_CACHE = {"wert": None, "zeit": 0.0}


def _defender_cache():
    """Defender-Zustand, hoechstens alle 10 Minuten neu geholt."""
    jetzt_s = time.time()
    if jetzt_s - _DZ_CACHE["zeit"] > 600:
        _DZ_CACHE["wert"] = _defender_zustand()
        _DZ_CACHE["zeit"] = jetzt_s
    return _DZ_CACHE["wert"]


def identitaet():
    name, _ = lauf(["scutil", "--get", "ComputerName"])
    cpu, _ = lauf(["sysctl", "-n", "machdep.cpu.brand_string"])
    sw, _ = lauf(["sw_vers", "-productVersion"])
    produkt, _ = lauf(["sw_vers", "-productName"])
    arch = platform.machine()
    # `sw_vers` gibt je eine Zeile MIT Zeilenumbruch aus. Wer nur

    # das Ergebnis strippt, behaelt den Umbruch zwischen Name und Version:
    # "macOS\n 15.8.3" (gemessen im Inventar eines Macs).
    produkt = (produkt or "macOS").strip()
    sw = (sw or "").strip()
    _dz = _defender_cache()
    return {
        "hostname": (name or platform.node() or "").strip(),
        "os": f"{produkt} {sw}".strip(),
        "kernel": platform.release(),
        "arch": arch,
        "cpu": cpu.strip(),
        "ip": _eigene_ip(),
        # der Zustand ist das, was ein Ausfall zeigt, bevor es

        # Ereignisse gibt. Fehlt mdatp, bleibt das Feld weg.
        # EIN Aufruf, nicht zwei - `_defender_zustand()` startet

        # mdatp und kostet 20 s Zeitlimit.
        **({"defender": _dz} if _dz else {}),
        "macs": hole_macs(),
        "uuids": [hole_uuid()] if hole_uuid() else [],
    }


# ---------------------------------------------------------------- Pakete
def _mdls(pfad):
    """: Bundle-ID und Version einer App, ueber den Spotlight-Index.


    Gemessen: system_profiler liefert KEINE Bundle-ID. Der Weg ist `mdls`:
        mdls -name kMDItemCFBundleIdentifier -name kMDItemVersion /Applications/Safari.app
          kMDItemCFBundleIdentifier = "com.apple.Safari"
          kMDItemVersion            = "27.2"

    Ein Aufruf, zwei Werte. Gibt (bundle_id, version) - leer, wenn keine.
    """
    aus, fehler = lauf(
        ["mdls", "-name", "kMDItemCFBundleIdentifier",
         "-name", "kMDItemVersion", "-raw", pfad], timeout=10)
    if fehler or not aus:
        # Ohne -raw ist das Format "kMDItemX = "wert"" - dann selbst lesen.
        aus, fehler = lauf(
            ["mdls", "-name", "kMDItemCFBundleIdentifier",
             "-name", "kMDItemVersion", pfad], timeout=10)
        if fehler or not aus:
            return "", ""
        bid = ver = ""
        for zeile in aus.splitlines():
            if "kMDItemCFBundleIdentifier" in zeile:
                bid = zeile.split("=", 1)[-1].strip().strip('"')
            elif "kMDItemVersion" in zeile:
                ver = zeile.split("=", 1)[-1].strip().strip('"')
        return ("" if bid in ("(null)", "null") else bid,
                "" if ver in ("(null)", "null") else ver)

    # `mdls -raw` mit ZWEI `-name`-Argumenten liefert EINE Zeile

    # mit einem NUL dazwischen, nicht zwei Zeilen:
    #     com.apple.keychainaccess\x0011.0
    # Gemessen im Inventar eines Macs. Darum zuerst an NUL trennen.
    roh = aus
    if "\x00" in roh:
        teile = [t.strip() for t in roh.split("\x00")]
    else:
        teile = [t.strip() for t in roh.splitlines() if t.strip()]

    bid = teile[0] if len(teile) > 0 else ""
    ver = teile[1] if len(teile) > 1 else ""

    # Gegenprobe: ein NUL darf danach nirgends mehr stehen.
    bid = bid.replace("\x00", "").strip()
    ver = ver.replace("\x00", "").strip()

    # Kommt nur EIN Wert und er sieht wie eine Bundle-ID aus, ist es die
    # Bundle-ID - die Version bleibt dann leer (nicht raten).
    if bid and not ver and "." not in bid:
        bid, ver = "", bid
    if bid in ("(null)", "null"):
        bid = ""
    if ver in ("(null)", "null"):
        ver = ""
    return bid, ver


def _hersteller(bundle_id):
    """Der Hersteller aus dem Bundle-Praefix.

    com.apple.Safari        -> apple
    org.mozilla.firefox     -> mozilla
    de.beispiel.agent       -> beispiel
    """
    if not bundle_id or "." not in bundle_id:
        return ""
    teile = bundle_id.split(".")
    if len(teile) >= 2:
        # Bei "com.apple.X" ist apple der Hersteller, nicht com.
        return teile[1] if teile[0] in ("com", "org", "de", "net", "io",
                                        "at", "ch", "eu") else teile[0]
    return ""


# Wo liegt eine App? Alles andere ist keiner, auch wenn der Name

# auf .app endet (etwa ~/Library/Application Scripts/group.is.workflow.my.app).
_APP_ORTE = (
    "/applications/",
    "/system/applications/",
    "/system/library/coreservices/",
    "/system/volumes/preboot/",   # macOS 11+: CryptoTokenKit, Recovery
)


def _ist_app_pfad(pfad):
    """: Ist das eine App?


    Der `.app`-Suffix genuegt nicht: `…/Application Scripts/…my.app` endet
    auch darauf und ist ein Skriptordner. Zusaetzlich muss der Pfad unter
    einem bekannten App-Ort liegen.
    """
    p = (pfad or "").strip().lower()
    if not p.endswith(".app"):
        return False
    # Ein Benutzer-Skriptordner ist keine App.
    if "/application scripts/" in p:
        return False
    return any(ort in p for ort in _APP_ORTE)


def _apps():
    """: Apps mit Bundle-ID, Version und Pfad.


    Zwei Filter, beide noetig:
      - `path` endet auf `.app`. Sonst kommen Eintraege wie
        /Users/…/Application Scripts/group.is.workflow.my.app mit
        `arch_kind: arch_other` - das ist keine App.
      - Bundle-ID ueber `mdls`. Ohne sie laesst sich kein CPE bilden, und
        ohne CPE findet der CVE-Abgleich nichts.
    """
    roh, fehler = lauf(["system_profiler", "SPApplicationsDataType", "-json"],
                       timeout=180)
    if fehler or not roh:
        return []
    try:
        d = json.loads(roh)
    except Exception:
        return []

    aus = []
    ohne_id = 0
    for eintrag in d.get("SPApplicationsDataType") or []:
        name = eintrag.get("_name")
        pfad = eintrag.get("path") or ""
        if not name:
            continue
        # drei Bedingungen.

        #   - endet auf .app
        #   - liegt unter einem App-Ort
        #   - der Eintrag ist nicht als Benutzer-Skript markiert
        if not _ist_app_pfad(pfad):
            continue
        bundle_id, version = _mdls(pfad)
        if not bundle_id:
            ohne_id += 1
        doc = {
            "name": name,
            "bundle_id": bundle_id,
            # Die Version aus mdls, nicht aus system_profiler: dort steht
            # eine andere Zahl (Safari 27.2 gegen 18.5).
            "version": version or str(eintrag.get("version") or ""),
            "kurz_version": str(eintrag.get("short_version") or ""),
            "hersteller": _hersteller(bundle_id),
            "pfad": pfad,
            # ohne Bundle-ID KEIN CPE - darum ein eigener Wert,

            # nicht stillschweigend als "app" mischen.
            "quelle": "app" if bundle_id else "app_ohne_id",
        }
        aus.append(doc)

    if ohne_id:
        print(f"[inventar] {len(aus)} Apps, davon {ohne_id} ohne Bundle-ID",
              flush=True)
    return aus


def _pkgutil():
    """Installierte Pakete ueber pkgutil. Aufruf je Paket ist teuer -
    bei vielen Paketen wird nach 400 abgebrochen und das gesagt."""
    ids, fehler = lauf(["pkgutil", "--pkgs"], timeout=60)
    if fehler:
        return []
    aus = []
    for pid in ids.splitlines():
        pid = pid.strip()
        if not pid:
            continue
        if len(aus) >= 400:
            break
        info, f2 = lauf(["pkgutil", "--pkg-info", pid], timeout=10)
        if f2:
            continue
        v = ""
        for zeile in info.splitlines():
            if zeile.startswith("version:"):
                v = zeile.split(":", 1)[1].strip()
                break
        aus.append({"name": pid, "version": v, "quelle": "pkgutil"})
    return aus


def _mas():
    """: Apps aus dem App Store.


    `mas list` -> "497799835 Xcode (15.0)"
    Die erste Zahl ist die Store-ID, der Name davor, die Version in
    Klammern. Kein Fehler, wenn `mas` fehlt - dann ist es eben nicht
    installiert.
    """
    roh, fehler = lauf(["mas", "list"], timeout=30)
    if fehler or not roh:
        return []
    aus = []
    for zeile in roh.splitlines():
        zeile = zeile.strip()
        if not zeile:
            continue
        teile = zeile.split(None, 1)
        if len(teile) < 2 or not teile[0].isdigit():
            continue
        rest = teile[1]
        ver = ""
        if rest.endswith(")") and "(" in rest:
            i = rest.rfind("(")
            ver = rest[i + 1:-1].strip()
            rest = rest[:i].strip()
        aus.append({"name": rest, "store_id": teile[0], "version": ver,
                    "quelle": "mas"})
    return aus


def _brew():
    roh, fehler = lauf(["brew", "list", "--versions"], timeout=60)
    if fehler or not roh:
        return []
    aus = []
    for zeile in roh.splitlines():
        teile = zeile.split()
        if len(teile) < 2:
            continue
        aus.append({"name": teile[0], "version": " ".join(teile[1:]),
                    "quelle": "brew"})
    return aus


# ----------------------------------------------------------------- Ports
def _ports():
    """Lauschende TCP-Ports aus lsof."""
    roh, fehler = lauf(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=60)
    if fehler and not roh:
        # Hier stand faelschlich die Log-Meldung (mein sed-Fehler

        # aus ). `_ports` ist nicht `_unified_log`. Jetzt neutral.

        print(f"[ports] lsof lieferte nichts: {fehler}", flush=True)
        return []
    aus = []
    gesehen = set()
    for zeile in roh.splitlines()[1:]:
        teile = zeile.split()
        if len(teile) < 9:
            continue
        name = teile[0]
        try:
            port = int(teile[8].rsplit(":", 1)[-1])
        except (ValueError, IndexError):
            continue
        schluessel = (port, name)
        if schluessel in gesehen:
            continue
        gesehen.add(schluessel)
        aus.append({"port": port, "prozess": name, "protokoll": "tcp"})
    return aus


# /: Defender-Zustand beim Inventarlauf. `mdatp health --output json`

# liefert ein dokumentiertes JSON. Fehlt `mdatp` (kein Defender), bleibt
# das Feld weg - kein Fehler, keine Annahme.
def _defender_zustand():
    """Was Defender ueber sich sagt. Gibt dict oder None.

    : Unter launchd ist PATH nur /usr/bin:/bin:/usr/sbin:/sbin -

    `mdatp` liegt aber in /usr/local/bin. Der Aufruf scheiterte darum
    still, und das Feld fehlte (gemessen 30.11., Inventar 0.2.8).
    Also die bekannten Orte der Reihe nach probieren.
    """
    aus, fehler = "", "mdatp nicht gefunden"
    for _weg in ("mdatp",
                 "/usr/local/bin/mdatp",
                 "/opt/homebrew/bin/mdatp",
                 "/Applications/Microsoft Defender.app/Contents/MacOS/mdatp"):
        aus, fehler = lauf([_weg, "health", "--output", "json"], timeout=20)
        if aus and not fehler:
            break
    if fehler or not aus:
        return None
    try:
        d = json.loads(aus)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    # Nur die Felder, die dokumentiert sind. Kein Raten ueber weitere.
    return {
        "laeuft": bool(d.get("healthy")) if "healthy" in d else None,
        "version": str(d.get("app_version") or "")[:40],
        "echtzeitschutz": (bool(d.get("real_time_protection_enabled"))
                           if "real_time_protection_enabled" in d else None),
        "signatur_alter_tage": d.get("definitions_status") or None,
        "organisation": str(d.get("org_id") or "")[:40],
    }


def baue_inventar():
    ident = identitaet()
    # vier Quellen, getrennt. `quelle` sagt, woher der Eintrag

    # kommt - und ob er eine Bundle-ID hat.
    pakete = _apps() + _pkgutil() + _brew() + _mas()
    ports = _ports()
    _dz = _defender_cache()
    return {
        "ts": jetzt(),
        "erfasst_am": jetzt(),
        "tag": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "agent_version": VERSION,
        "hostname": ident["hostname"],
        # Der Ingest verlangt ; hermes allein ergab 400 "host fehlt".
        "host": ident["hostname"],
        "os": ident["os"],
        "kernel": ident["kernel"],
        "arch": ident["arch"],
        "cpu": ident["cpu"],
        # -9: GEMESSEN - hier stand ZWEI MAL "ip". Der erste Wert

        # (`_eigene_ip()`) wurde still vom zweiten (`ident["ip"]`)
        # ueberschrieben. Beide kommen aus derselben Quelle, aber zwei
        # Zeilen fuer denselben Schluessel sind eine Falle: wer eine
        # davon aendert, wundert sich.
        # Eine Quelle: ident["ip"], das ist die verbindliche.
        "ip": ident["ip"],
        "macs": ident["macs"],
        "uuids": ident.get("uuids") or [],
        # -8: GEMESSEN - `_dz` wurde berechnet und nie benutzt.

        # Das Dokument hatte kein `defender`-Feld; die Oberflaeche
        # zeigte auf jedem Mac "unbekannt".
        "defender": _dz,
        "paket_count": len(pakete),
        "port_count": len(ports),
        "port_offen_count": len(ports),
        "pakete": pakete,
        "ports": ports,
    }


# -------------------------------------------------------------- Ereignisse
# Was ist Rauschen? Zeilen, die wie Ereignisse aussehen, aber

# keinen Inhalt tragen. `process_is_plugin_host` ist der haeufigste Fall:
# das System meldet, dass ein Binary im "keys-off mode" laeuft.
_RAUSCHEN = (
    "process_is_plugin_host",
    "running binary",
    "keys-off mode",
    "service only ran for",
    "com.apple.",
)

# Quell-IP aus einer sshd-Zeile: "Accepted publickey for benutzer from 192.0.2.5"
_SSH_OK = re.compile(
    r"Accepted\s+(?P<methode>\w+)\s+for\s+(?P<benutzer>[^\s]+)\s+from\s+"
    r"(?P<ip>[0-9a-fA-F.:]+)")
_SSH_FAIL = re.compile(
    r"Failed\s+(?P<methode>\w+)\s+for\s+(?P<benutzer>\S+)\s+from\s+"
    r"(?P<ip>[0-9a-fA-F.:]+)")
# "benutzer : TTY=ttys001 ; PWD=/Users/benutzer ; USER=root ; COMMAND=/bin/ls"
# PWD ist OPTIONAL. Gemessen 02.12.: sudo-Zeilen ohne PWD

# (etwa "benutzer : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls") fielen durch
# und wurden nie gesendet. Die Kette TTY -> PWD -> USER ist keine
# feste Form, sondern was sudo gerade mitschreibt.
_SUDO = re.compile(
    r"(?P<benutzer>\S+)\s*:\s*TTY=\S*\s*;\s*(?:PWD=\S*\s*;\s*)?"
    r"USER=(?P<ziel>\S*)\s*;\s*COMMAND=(?P<kommando>.+?)(?:\s*$)")
_SUDO_FAIL = re.compile(
    r"(?P<benutzer>\S+)\s*:\s*(?P<grund>\d+ incorrect password)"
    r"|sudo:\s*(?P<benutzer2>\S+)")


def _rauschen(zeile):
    z = zeile.lower()
    return any(m in z for m in _RAUSCHEN)


def _ssh_login(zeile, ts):
    """Ein sshd-Ereignis mit Benutzer, Quell-IP und Erfolg."""
    m = _SSH_OK.search(zeile)
    erfolg = True
    if not m:
        m = _SSH_FAIL.search(zeile)
        erfolg = False
    if not m:
        return None
    d = m.groupdict()
    if not d.get("benutzer") or not d.get("ip"):
        return None
    return {"ts": ts, "source": "agent", "action": "ssh_login",
            "host": _hostname(), "ip": _eigene_ip(),
            "benutzer": d["benutzer"], "quelle_ip": d["ip"],
            "erfolg": erfolg, "methode": d.get("methode") or ""}


def _sudo(zeile, ts):
    """Ein sudo-Ereignis mit Zielbenutzer und Kommando."""
    m = _SUDO.search(zeile)
    if m:
        d = m.groupdict()
        if not d.get("benutzer") or not d.get("kommando"):
            return None
        return {"ts": ts, "source": "agent", "action": "sudo",
                "host": _hostname(), "ip": _eigene_ip(),
                "benutzer": d["benutzer"],
                "ziel_benutzer": d.get("ziel") or "root",
                "kommando": d["kommando"].strip()[:300],
                "erfolg": True}
    m = re.search(r"sudo:\s*(\S+)\s*:\s*(.*)", zeile)
    if m:
        return {"ts": ts, "source": "agent", "action": "sudo",
                "host": _hostname(), "ip": _eigene_ip(),
                "benutzer": m.group(1),
                "ziel_benutzer": "root",
                "kommando": m.group(2).strip()[:300],
                "erfolg": False}
    return None


def _zeit_aus(roh):
    """`2026-12-02 09:15:31.123456+0100` -> ISO in UTC."""
    s = str(roh or "").strip()
    if not s:
        return jetzt()
    try:
        from datetime import datetime, timezone
        # Variante 1: mit Microsekunden und Offset
        for fmt in ("%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z"):
            try:
                d = datetime.strptime(s, fmt)
                return d.astimezone(timezone.utc).isoformat()
            except ValueError:
                continue
    except Exception:
        pass
    return jetzt()


def _ereignis_aus_feldern(d, ts):
    """: aus den ndjson-Feldern ein Ereignis bauen.


    Die Quelle liefert:
        process, eventMessage, timestamp, subsystem, category,
        processImagePath, senderImagePath
    Damit braucht es keinen Zeilenparser. Was sich nicht zuordnen laesst,
    gibt None - und wird gezaehlt, nicht gesendet.
    """
    # `process` ist ein PREDICATE-Name, kein Ausgabefeld.

    # In `--style ndjson` heisst es `processName`. Gemessen 02.12.:
    # 16 Log-Runden, jede mit 1-12 Zeilen - alle verworfen, weil hier
    # `d["process"]` leer blieb und kein Zweig griff.
    #
    # Beide lesen: processName ist richtig, process schadet nicht (aeltere
    # macOS-Fassungen und die Testfixture).
    # GEMESSEN 02.12. an einer echten Zeile aus log show --style

    # ndjson --info. Die Felder sind:
    #   activityIdentifier, backtrace, bootUUID, category, eventMessage,
    #   eventType, formatString, machTimestamp, messageType,
    #   parentActivityIdentifier, processID, processImagePath
    # "processName" ist NICHT dabei. Deshalb blieb `prozess` leer, kein
    # Zweig griff, und JEDE Zeile wurde verworfen (gemessen: 21 Zeilen,
    # 21 verworfen, 0 Ereignisse).
    #
    # Der Name steckt in processImagePath: "/usr/sbin/sshd" -> "sshd".
    prozess = str(d.get("processName") or d.get("process") or "").strip()
    if not prozess:
        pfad = str(d.get("processImagePath") or "").strip()
        if pfad:
            prozess = pfad.rsplit("/", 1)[-1]
    text = str(d.get("eventMessage") or d.get("message") or "").strip()
    if not text:
        return None
    p = prozess.lower()
    # Der Prozessname kann einen Pfad tragen ("/usr/sbin/sshd").
    if "/" in p:
        p = p.rsplit("/", 1)[-1]
    t = _zeit_aus(d.get("timestamp")) or ts
    bild = str(d.get("processImagePath") or "").strip()

    if p == "sshd":
        e = _ssh_login(text, t)
        if e:
            e["process"] = bild or "sshd"
            return e
        return None
    if p == "sudo":
        e = _sudo(text, t)
        if e:
            e["process"] = bild or "sudo"
            return e
        return None
    if p in ("launchd", "kernel", "execd"):
        e = _prozess_start_felder(text, t, bild)
        return e
    # Unbekannter Prozess: nur wenn der Text wirklich ein exec ist.
    if "exec " in text and "/" in text:
        return _prozess_start_felder(text, t, bild)
    return None


def _prozess_start_felder(text, ts, bild):
    """: `process_start` mit Windows-Feldnamen.


    Windows schickt `process`, `parent_process`, `command_line`. Der Mac
    schickte `pfad`, `elternprozess`, `signatur` - kein Sigma-Regelwerk
    kennt die. Jetzt dieselben Namen.
    """
    m = re.search(r"(?:exec|spawned|started)\s+(?P<pfad>/[^\s,;]+)", text)
    pfad = m.group("pfad") if m else (bild or "")
    if not pfad or _rauschen(pfad):
        return None
    eltern = ""
    em = re.search(r"(?:parent|ppid|by)\s*[=:]?\s*(?P<e>[A-Za-z0-9_.-]{2,})",
                   text)
    if em:
        eltern = em.group("e")
    sign = ""
    sm = re.search(r"signature\s*[=:]?\s*(?P<s>[A-Za-z0-9_.-]{3,})", text)
    if sm:
        sign = sm.group("s")
    return {"ts": ts, "source": "agent", "action": "process_start",
            "host": _hostname(), "ip": _eigene_ip(),
            "process": pfad[:300],
            "parent_process": eltern or None,
            "command_line": text[:400],
            "signatur": sign or "unbekannt"}


def _prozess_start(zeile, ts):
    """Ein exec/launchd mit Pfad. Signatur und Elternprozess, wenn lesbar."""
    m = re.search(r"(?:exec|spawned|started)\s+(?P<pfad>/[^\s,;]+)", zeile)
    if not m:
        return None
    pfad = m.group("pfad")
    if _rauschen(pfad):
        return None
    eltern = ""
    em = re.search(r"(?:parent|ppid|by)\s*[=:]?\s*(?P<e>[A-Za-z0-9_.-]{2,})",
                   zeile)
    if em:
        eltern = em.group("e")
    sign = ""
    sm = re.search(r"signature\s*[=:]?\s*(?P<s>[A-Za-z0-9_.-]{3,})", zeile)
    if sm:
        sign = sm.group("s")
    return {"ts": ts, "source": "agent", "action": "prozess_start",
            "host": _hostname(), "ip": _eigene_ip(),
            "pfad": pfad[:300],
            "signatur": sign or "unbekannt",
            "elternprozess": eltern or "unbekannt"}


_PROZESS_PRAEFIX = re.compile(r"^(?P<prozess>[A-Za-z0-9_.-]+)\[\d+\]:")


def _ereignis_aus_zeile(zeile, ts):
    """: Welcher Typ ist das?


    Nicht "enthaelt das Wort" - der Unified Log schreibt den Prozess vor
    der eckigen Klammer:
        sshd[4711]: Accepted ...
        sudo[5001]: benutzer : TTY=...
        launchd[1]: exec /usr/libexec/sshd-keygen-wrapper, ...

    Ein Praefix-Match ist eindeutig. Ohne Praefix (Testfall, andere
    Quellen) entscheidet der Inhalt - aber nur, wenn ein Parser wirklich
    Felder findet.
    """
    m = _PROZESS_PRAEFIX.match(zeile)
    prozess = (m.group("prozess").lower() if m else "")

    if prozess == "sshd":
        return _ssh_login(zeile, ts)
    if prozess == "sudo":
        return _sudo(zeile, ts)
    if prozess in ("launchd", "kernel", "execd"):
        return _prozess_start(zeile, ts)

    # Kein Praefix: der Inhalt entscheidet - aber nur der Erfolg zaehlt.
    # sshd- und sudo-Muster zuerst, weil sie spezifischer sind als ein Pfad.
    for versuch in (_ssh_login, _sudo, _prozess_start):
        e = versuch(zeile, ts)
        if e:
            return e
    return None


# Die Zuordnung der Defender-Ereignisse, wie auf Windows.

# Die Tabelle ist fertig - der Parser fehlt, weil die echten Log-Zeilen
# noch nicht gemessen sind. Ohne Messung waere jeder Feldname geraten.
DEFENDER_ARTEN = (
    # (Schluesselwort in der Zeile, art, schwere)
    ("erkannt", "malware_detected", "hoch"),
    ("detected", "malware_detected", "hoch"),
    ("massnahme", "malware_action", "hoch"),
    ("action taken", "malware_action", "hoch"),
    ("echtzeitschutz aus", "realtime_disabled", "hoch"),
    ("real-time protection", "realtime_disabled", "hoch"),
    ("konfiguration", "config_changed", "mittel"),
    ("configuration", "config_changed", "mittel"),
    ("scan gestartet", "scan", "niedrig"),
    ("scan gestartet/beendet", "scan", "niedrig"),
    ("scan started", "scan", "niedrig"),
    ("scan finished", "scan", "niedrig"),
)


def defender_art(zeile):
    """Welche Art ist das? None, wenn keine Zuordnung passt.

    Punkt 3: Was nur Fliesstext ist, wird nicht gesendet - der

    Aufrufer zaehlt es als verworfen.
    """
    z = str(zeile or "").lower()
    for wort, art, schwere in DEFENDER_ARTEN:
        if wort in z:
            return {"art": art, "schwere": schwere}
    return None


# Die Meldungen aus 0.3.6 gehen nach stdout - auf dem Mac also in

# /var/log/nghls-agent.log. Niemand liest das. Gemessen 02.12.: drei
# Lebenszeichen in drei Stunden, kein Ereignis, und keine einzige der neuen
# Meldungen im Server. Sie WAREN da, nur nicht dort, wo man nachsieht.
#
# Deshalb: eine Zeile je Runde, die WIRKLICH gesendet wird. Sie kommt als
# eigenes Ereignis an und ist damit im Index ablesbar.
_DIAGNOSE = {"runden": 0, "zeilen": 0, "ereignisse": 0, "verworfen": 0,
             "erster_fehler": "", "beispiel": "", "quelle": ""}


def _diagnose_senden(zusatz=None):
    """Eine Diagnose-Zeile zum Server. Darf nie den Lauf stoeren."""
    _DIAGNOSE["runden"] += 1
    daten = dict(_DIAGNOSE)
    if zusatz:
        daten.update(zusatz)
    try:
        sende([{
            "ts": jetzt(),
            "source": "agent",
            "action": "log_diagnose",
            "host": _hostname(),
            "ip": _eigene_ip(),
            "message": json.dumps(daten, ensure_ascii=False)[:900],
        }])
    except Exception as e:
        print(f"[diag] {str(e)[:80]}", flush=True)


# -7: GEMESSEN - der Agent laeuft alle 60 s und las

# `log show --last 2m`. Jede Runde las also die Haelfte der vorigen mit.
# Dieselben SSH-, sudo- und Prozessereignisse kamen in mehreren Runden.
#
# Jetzt: letzter erfolgreicher Zeitstempel JE QUELLE in cursor.json.
# Neue Runde liest ab dort mit einer Ueberlappung (Sicherheitsnetz fuer
# Uhrungenauigkeit), und sendet nur Ereignisse, deren Zeitstempel NEUER
# als der Cursor ist oder deren Kennung in dieser Sitzung noch nicht
# vorkam.
UEBERLAPPUNG_S = 15
GESEHEN = {}


def _iso_sekunden(ts):
    """ISO-Zeitstempel -> Unix-Sekunden (int) oder None."""
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        return int(ts)
    roh = str(ts).strip()
    if not roh:
        return None
    try:
        from datetime import datetime, timezone
        d = datetime.fromisoformat(roh.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return int(d.timestamp())
    except Exception:
        return None


def _cursor_lesen():
    try:
        with open(CURSOR, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    return {}


def _cursor_schreiben(d):
    try:
        tmp = CURSOR + ".neu"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, CURSOR)
    except Exception:
        pass


def _kennung(e):
    """Stabile Kennung fuer die Dedupe innerhalb einer Sitzung."""
    return "%s|%s|%s|%s" % (e.get("source"), e.get("action"),
                            e.get("ts"), e.get("host"))


def _unified_log(sekunden=120):
    """: Ereignisse mit Feldern, kein Fliesstext.


    Drei Typen, ein Predicate. Was kein Feld ergibt, wird nicht gesendet -
    ein halbes Ereignis sieht aus wie ein Fund und ist eine Zeile ohne
    Aussage.
    """
    pruefung = ("process == 'sshd' OR process == 'sudo' OR "
                "(process == 'launchd' AND eventMessage CONTAINS[c] 'exec')")
    # `--info` mitgeben. Ohne das fehlen sshd- und sudo-Meldungen

    # komplett - sie liegen auf info/notice-Ebene. Das Predicate war
    # richtig, die Quelle blieb leer.
    #
    # `--style ndjson` statt `syslog`: Felder statt Textzeilen. Dann muss
    # niemand mit Regexen raten, welcher Teil der Zeile was ist.
    # ZWEI VERSUCHE. GEMESSEN 02.12.: 0.3.4 laeuft, aber es kommt

    # weder ein Ereignis noch die Meldung "Quelle liefert nichts" - also
    # war `fehler` leer UND `roh` leer. Das entsteht, wenn `log show`
    # zwar startet, aber nichts ausgibt.
    #
    # Verdacht: `--info` verlangt mehr als ein LaunchDaemon ohne
    # Sitzungskontext bekommt. Dann liefert log show still nichts.
    #
    # Also: erst mit --info (die besseren Daten), und wenn dabei nichts
    # herauskommt, ohne --info noch einmal. Was am Ende zaehlt, ist
    # Messbarkeit: lieber die Default-Ebene als gar nichts.
    # -7: Fenster aus dem Cursor. Erster Lauf: das volle Fenster.

    # Danach: seit dem letzten guten Abruf plus Ueberlappung, hoechstens
    # aber das Standardfenster.
    _cur = _cursor_lesen().get("_unified_log") or 0
    if _cur:
        seit = max(30, min(int(time.time() - _cur) + UEBERLAPPUNG_S,
                           int(sekunden)))
    else:
        seit = int(sekunden)

    roh, fehler = lauf(
        ["log", "show", "--style", "ndjson", "--info",
         "--last", f"{seit}s", "--predicate", pruefung],
        # Das Zeitlimit war gleich der Fenstergroesse (120s fuer

        # 120s). Ein volles Protokoll braucht laenger - dann kam
        # "timeout", und der Agent schwieg. Gemessen 02.12.: 16 Runden
        # ohne ein einziges Ereignis.
        #
        # Jetzt: 45 s Wartezeit fuer ein 120-s-Fenster. Reicht bei jedem
        # normalen Protokoll; laeuft es doch ueber, steht es im Log.
        timeout=45)
    if not roh:
        # kein Fehler, aber auch nichts. Ohne --info noch einmal.

        roh2, fehler2 = lauf(
            ["log", "show", "--style", "ndjson",
             "--last", f"{seit}s", "--predicate", pruefung],
            timeout=45)
        if roh2:
            print("[log] mit info nichts, ohne info Daten - "
                  "Rechte oder Default-Ebene", flush=True)
            roh, fehler = roh2, fehler2
        else:
            print("[log] auch ohne info nichts (%s)"
                  % (fehler2 or "kein Fehler, kein Inhalt"), flush=True)
            if fehler2:
                fehler = fehler2

    if fehler and not roh:
        # Hierhin gehoert die Meldung. `log show` kann scheitern

        # (kein --style ndjson, Rechte, kaputtes Predicate) - ohne diese
        # Zeile sieht das aus wie "laeuft und findet nichts".
        print(f"[log] Quelle liefert nichts: {fehler}", flush=True)
        return []

    # GEMESSEN 02.12. - 0.3.5 laeuft, es kommen weiter nur

    # lebenszeichen und inventory_run. Kein einziges Log-Ereignis, und
    # auch keine der neuen Meldungen. Das heisst: `roh` war NICHT leer
    # (sonst kaeme "auch ohne info nichts") und `fehler` war leer
    # (sonst kaeme "Quelle liefert nichts").
    #
    # Also kommen Zeilen an, die alle verworfen werden. Und weil der
    # Zaehler `verworfen` nur bei `verworfen` groesser 0 spricht, bei
    # `aus` leer und `verworfen` 0 aber GAR NICHT, sieht das aus wie
    # Stille. Genau das ist der blinde Fleck.
    #
    # Hier: immer eine Zeile, mit Zeilenzahl, verworfener Zahl und einem
    # Beispiel. Dann ist beim naechsten Mal ablesbar, wo es haengt.
    if not roh.strip():
        print("[log] log show lieferte 0 Zeilen", flush=True)
        _DIAGNOSE["quelle"] = "0 Zeilen von log show"
        _DIAGNOSE["zeilen"] = 0

    aus = []
    verworfen = 0
    # -7: nur Neues. Der Cursor ist der Zeitstempel des letzten

    # guten Abrufs; die Ueberlappung ist Sicherheitsnetz, also wird
    # zusaetzlich ueber die Kennung entdoppelt.
    _cursor_zeit = _cursor_lesen().get("_unified_log") or 0
    _neueste = _cursor_zeit
    _doppelt = 0
    for zeile in (roh or "").splitlines():
        zeile = zeile.strip()
        if not zeile:
            continue
        try:
            d = json.loads(zeile)
        except Exception:
            verworfen += 1
            continue
        ereignis = _ereignis_aus_feldern(d, jetzt())
        if not ereignis:
            verworfen += 1
            continue
        # -7b: GEMESSEN - `ts` ist ein ISO-String

        # (jetzt() = datetime.isoformat()), kein Unix-Zahlwert. Der erste
        # Versuch mit int(ts) griff darum NIE, und der Filter tat nichts.
        # ISO-Strings in UTC kann man als Text vergleichen; das ist hier
        # ausreichend, weil jetzt() und _zeit_aus() beide UTC liefern.
        _ts = _iso_sekunden(ereignis.get("ts"))
        if _ts is not None:
            if _ts < _cursor_zeit:
                # aus dem Ueberlappungsfenster - schon gesendet
                _doppelt += 1
                continue
            if _ts > _neueste:
                _neueste = _ts
        _k = _kennung(ereignis)
        if _k in GESEHEN:
            _doppelt += 1
            continue
        aus.append(ereignis)
        if len(aus) >= 200:
            break

    if verworfen:
        print(f"[log] {len(aus)} Ereignisse, {verworfen} Zeilen ohne "
              f"Feldinhalt verworfen", flush=True)
        # EIN Beispiel mit den Feldnamen. Ohne das raet man,

        # welches Feld fehlt.
        for zeile in (roh or "").splitlines():
            zeile = zeile.strip()
            if not zeile:
                continue
            try:
                d = json.loads(zeile)
            except Exception:
                print(f"[log] Beispiel (kein JSON): {zeile[:160]}", flush=True)
                break
            if _ereignis_aus_feldern(d, jetzt()) is None:
                print("[log] Beispiel verworfen: prozess=%r felder=%s"
                      % (str(d.get("processName") or d.get("process") or "")[:40],
                         sorted(d.keys())[:12]), flush=True)
                _DIAGNOSE["beispiel"] = json.dumps(
                    {"prozess": str(d.get("processName") or d.get("process") or "")[:40],
                     "felder": sorted(d.keys())[:12]}, ensure_ascii=False)[:300]
                break
    elif aus:
        # Auch der Erfolgsfall gehoert ins Log. Ohne diese Zeile

        # sieht "laeuft und findet nichts" genauso aus wie "laeuft nicht".
        print(f"[log] {len(aus)} Ereignisse", flush=True)
    else:
        # der stille Fall. roh hatte Inhalt, aber nichts wurde

        # verwertet und nichts gezaehlt - also waren es Leerzeilen.
        print("[log] Zeilen vorhanden, aber keine Ereignisse", flush=True)

    # -7: Cursor nur fortschreiben, wenn wirklich gelesen wurde.

    # Bei fehler und leerem roh waere der Cursor der falsche Zeitpunkt -
    # dann gingen Ereignisse verloren.
    if roh and not fehler:
        _c = _cursor_lesen()
        _c["_unified_log"] = _neueste or int(time.time())
        _cursor_schreiben(_c)
    for e in aus:
        GESEHEN[_kennung(e)] = True
    if _doppelt:
        print(f"[log] {_doppelt} Ereignisse aus Ueberlappung verworfen",
              flush=True)

    # Die Zahlen gehen jetzt AUCH zum Server.

    _DIAGNOSE["zeilen"] = len((roh or "").splitlines())
    _DIAGNOSE["ereignisse"] = len(aus)
    _DIAGNOSE["verworfen"] = verworfen
    if fehler:
        _DIAGNOSE["erster_fehler"] = str(fehler)[:200]
    _diagnose_senden()
    return aus


# ------------------------------------------------------------------ Senden
def _token_lesen():
    try:
        with open(TOKEN_DATEI, encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return pfad_env("TOKEN")


def sende(ereignisse):
    if not ereignisse:
        return 0
    t = _token_lesen()
    if not t:
        print("[agent] kein Token - nichts gesendet", flush=True)
        return 0
    # Der Ingest erwartet  (wie Linux).  wurde mit 400
    # "events fehlt oder ist keine Liste" abgelehnt - der Mac kam nie an.
    ziel = endpunkt()
    if not ziel:
        print("[agent] kein Endpunkt gesetzt - install.sh mit Serveradresse "
              "aufrufen", flush=True)
        return 0
    rumpf = json.dumps({"events": ereignisse}).encode("utf-8")
    req = urllib.request.Request(ziel, data=rumpf, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=60) as a:
            daten = json.loads(a.read().decode())
            print(f"[agent] {daten.get('angenommen', 0)} angenommen", flush=True)
            return int(daten.get("angenommen") or 0)
    except urllib.error.HTTPError as e:
        print(f"[agent] HTTP {e.code}: {str(e)[:100]}", flush=True)
        return 0
    except Exception as e:
        print(f"[agent] Senden: {str(e)[:100]}", flush=True)
        return 0


def sende_inventar(grund=""):
    t = _token_lesen()
    if not t:
        return False
    basis = endpunkt()
    if not basis:
        print("[inventar] kein Endpunkt gesetzt - install.sh mit Serveradresse "
              "aufrufen", flush=True)
        return False
    # Der Ingest bietet /ingest/inventory. Ohne das "/ingest" landet

    # die Meldung auf einem 404, und der Mac taucht nie in ndr-inventory auf.
    ziel = basis.replace("/ingest/host", "/ingest/inventory")
    doc = baue_inventar()
    req = urllib.request.Request(
        ziel, data=json.dumps(doc).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=180) as a:
            a.read()
        print(f"[inventar] {doc['paket_count']} Pakete, "
              f"{doc['port_count']} Ports (grund={grund or 'takt'})",
              flush=True)
        _merke_inventar()
        # /: Die eigene Fassung mitschreiben. Ohne diese Zeile bleibt

        # `_inventar_version_gemerkt()` leer, `_inventar_faellig()` ist
        # immer wahr - und der Agent sendet Inventar im Takt der
        # Hauptschleife (gemessen: 295 Laeufe, alle ~70 s).
        _inventar_version_merken(VERSION)
        # dieselbe Form wie bei `lebenszeichen` - `host` und `ip`

        # gehoeren in jedes Ereignis. Ohne `host` legte die Aufnahme ein
        # Asset `unknown-` an: ein Geraet ohne Namen.
        sende([{"ts": jetzt(), "source": "agent", "action": "inventory_run",
                "host": _hostname(),
                "ip": _eigene_ip(),
                "inventar_grund": grund or "takt",
                "pakete": doc["paket_count"], "ports": doc["port_count"]}])
        return True
    except urllib.error.HTTPError as e:
        print(f"[inventar] HTTP {e.code}: {str(e)[:120]}", flush=True)
    except Exception as e:
        print(f"[inventar] {str(e)[:120]}", flush=True)
    return False


# ------------------------------------------------------- Inventar-Takt
def _merke_inventar():
    try:
        with open(os.path.join(STATUS_DIR, "inventar-stand.json"), "w") as f:
            json.dump({"zuletzt": int(time.time())}, f)
    except Exception:
        pass


# /: Die eigene Fassung, mit der zuletzt Inventar gesendet wurde.

# Ein Agenten-Update aendert die Paketliste NICHT - ohne diese Zeile bleibt
# das alte Inventar stehen, und der Server rechnet mit Daten eines
# aelteren Agenten (0.2.2 im Inventar, 0.2.4 im Lebenszeichen).
_VERSION_DATEI = os.path.join(STATUS_DIR, "inventar-agent-version.txt")


# Punkt 2: Die harte Bremse. Auch wenn "faellig" meldet - nicht

# oefter als 10 Minuten. Ein Fehler im Merker darf nicht wieder
# durchhauen; die Grenze ist unabhaengig von allem anderen.
INVENTAR_MIN_ABSTAND_S = 600


def _inventar_zuletzt_gesendet():
    """Wann ging das letzte Inventar raus? 0 = unbekannt."""
    try:
        with open(os.path.join(STATUS_DIR, "inventar-stand.json")) as f:
            return int(json.load(f).get("zuletzt") or 0)
    except Exception:
        return 0


def _inventar_version_gemerkt():
    try:
        with open(_VERSION_DATEI, encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def _inventar_version_merken(wert):
    try:
        with open(_VERSION_DATEI, "w", encoding="utf-8") as f:
            f.write(str(wert))
    except Exception:
        pass


def _inventar_faellig():
    # Punkt 2: Die harte Bremse zuerst. Sie gilt fuer JEDEN Grund -

    # auch "Fassung neu" oder "Auftrag" - und haengt an nichts, was
    # kaputtgehen kann.
    zuletzt = _inventar_zuletzt_gesendet()
    if zuletzt and (time.time() - zuletzt) < INVENTAR_MIN_ABSTAND_S:
        return False

    # Neue eigene Fassung -> sofort ein frisches Inventar.

    # Der Fingerabdruck der Paketliste aendert sich dabei nicht.
    if _inventar_version_gemerkt() != VERSION:
        print(f"[inventar] Agent-Fassung neu ({VERSION}) - melde", flush=True)
        return True
    try:
        with open(os.path.join(STATUS_DIR, "inventar-stand.json")) as f:
            zuletzt = int(json.load(f).get("zuletzt") or 0)
    except Exception:
        return True
    return (time.time() - zuletzt) >= _inventar_takt()


def _inventar_takt():
    try:
        with open(TAKT_DATEI) as f:
            w = int(json.load(f).get("takt") or 0)
        if 600 <= w <= 604800:
            return w
    except Exception:
        pass
    return INVENTAR_TAKT


def _setze_takt(wert):
    if not wert or not (600 <= int(wert) <= 604800):
        return
    wert = int(wert)
    if wert == _inventar_takt():
        return
    try:
        with open(TAKT_DATEI, "w") as f:
            json.dump({"takt": wert, "von": "server"}, f)
        print(f"[takt] Inventar alle {wert} s", flush=True)
    except Exception:
        pass


# ------------------------------------------------------------ Auftrag

def hole_auftrag():
    t = _token_lesen()
    if not t:
        return None
    basis = endpunkt().replace("/ingest/host", "")
    req = urllib.request.Request(basis + "/api/agenten/auftrag", method="GET")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            return json.loads(a.read().decode())
    except Exception:
        return None


def quittiere(auftrag_id):
    if not auftrag_id:
        return
    t = _token_lesen()
    if not t:
        return
    basis = endpunkt().replace("/ingest/host", "")
    req = urllib.request.Request(
        basis + "/api/agenten/auftrag/quittung",
        data=json.dumps({"auftrag_id": auftrag_id}).encode(),
        method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            a.read()
    except Exception:
        pass


# ------------------------------------------------------------------- Lauf
# ---------------------------------------------------- : Lebenszeichen

LEBENSZEICHEN_TAKT = int(os.getenv("LEBENSZEICHEN_TAKT", "3600"))
_letztes_lebenszeichen = [0.0]


def _hostname():
    """: EINE Kennung, ueberall dieselbe.


    `socket.gethostname()` liefert "MacBook-Pro-von-Linda.local",
    `scutil` "MacBook Pro von Linda". Zwei Schreibweisen fuer ein Geraet -
    die Aufnahme legt daraus zwei Zeilen an.

    Also: derselbe Weg wie `identitaet()` (scutil), mit gethostname als
    Rueckfall fuer Rechner ohne scutil.
    """
    try:
        aus, _ = lauf(["scutil", "--get", "ComputerName"])
        name = (aus or "").strip()
        if name:
            return name
    except Exception:
        pass
    import socket as _s
    try:
        return _s.gethostname()
    except Exception:
        return ""


def lebenszeichen(erzwingen=False):
    """Ein Ereignis `source: agent`, `action: lebenszeichen`.

    Dieselbe Form wie Linux. Ohne es ist der Mac in der Liste ein

    Rechner ohne Kontakt.
    """
    jetzt_s = time.time()
    if not erzwingen and (jetzt_s - _letztes_lebenszeichen[0]) < LEBENSZEICHEN_TAKT:
        return False
    ev = {
        "ts": jetzt(),
        "source": "agent",
        "action": "lebenszeichen",
        "agent_version": VERSION,
        "host": _hostname(),
    }
    # -13: GEMESSEN - der Zeitstempel wurde VOR dem Senden gesetzt

    # und der Rueckgabewert von sende() ignoriert: die Funktion gab
    # immer True. Nach einem Fehlschlag wartete sie trotzdem eine volle
    # Stunde bis zum naechsten Versuch, und die Oberflaeche glaubte,
    # der Rechner habe sich gemeldet.
    try:
        erfolg = sende([ev])
    except Exception as e:
        print(f"[leben] {str(e)[:100]}", flush=True)
        return False
    if not erfolg:
        print("[leben] Senden gemeldet als Fehlschlag", flush=True)
        return False
    _letztes_lebenszeichen[0] = jetzt_s
    return True


# ------------------------------------------------- : Selbst-Update

UPDATE_TAKT = int(os.getenv("UPDATE_TAKT", "300"))
_letzte_versionsfrage = [0.0]
ZIEL = "/usr/local/lib/nghls"
DIENST = "de.nghls.host"


def _version_tuple(wert):
    try:
        return tuple(int(x) for x in str(wert).split("."))
    except Exception:
        return (0,)


def freigegebene_version():
    """Welche Fassung gilt fuer macOS? None, wenn keine gesetzt ist.

    : `?os=macos` liefert die Mac-Fassung - kein Rueckfall auf Linux.

    Eine Linux-Nummer hier waere schlimmer als keine.
    """
    t = _token_lesen()
    if not t:
        return None
    basis = endpunkt().replace("/ingest/host", "")
    req = urllib.request.Request(basis + "/api/agenten/version?os=macos",
                                 method="GET")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            d = json.loads(a.read().decode())
        w = str(d.get("version") or "").strip()
        return w or None
    except Exception:
        return None


def hole_paket():
    """Das macOS-Paket holen. Gibt (bytes, fehler)."""
    t = _token_lesen()
    if not t:
        return None, "kein Token"
    basis = endpunkt().replace("/ingest/host", "")
    req = urllib.request.Request(basis + "/agent/download?os=macos",
                                 method="GET")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=120) as a:
            return a.read(), ""
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, str(e)[:80]


def selbst_update():
    """Alle fuenf Minuten fragen, ob eine neue Fassung da ist.

    Reihenfolge: erst pruefen, ob die Datei im Paket die freigegebene
    Fassung ist. Stimmt sie nicht, wird NICHT ersetzt - sonst zieht eine
    falsche Zahl den Rechner auf eine fremde Fassung.
    """
    jetzt_s = time.time()
    if (jetzt_s - _letzte_versionsfrage[0]) < UPDATE_TAKT:
        return False
    _letzte_versionsfrage[0] = jetzt_s

    ziel = freigegebene_version()
    if not ziel:
        return False
    if _version_tuple(ziel) <= _version_tuple(VERSION):
        return False

    print(f"[update] {ziel} freigegeben, hier {VERSION} - hole", flush=True)
    roh, fehler = hole_paket()
    if not roh:
        print(f"[update] Download: {fehler}", flush=True)
        return False

    import io
    import tarfile
    try:
        with tarfile.open(fileobj=io.BytesIO(roh), mode="r:gz") as tar:
            datei = None
            for m in tar.getmembers():
                # Das Paket legt seit alles unter einen

                # Ordner ("nghls-agent-macos/"). Ein Gleichheitsvergleich
                # auf den nackten Namen trifft nie - der Agent lud das
                # Paket und brach dann mit "Agent-Datei fehlt" ab.
                # Suffix statt Gleichheit, wie im Linux-Agenten.
                if (m.name.endswith("/nghls-host-agent.py")
                        or m.name == "nghls-host-agent.py"):
                    datei = tar.extractfile(m).read()
                    break

            # Das Paket enthaelt mehr als den Agenten. Linux

            # ersetzt seit alle.py-Dateien; der Mac nur diese eine.

            # Eine Aenderung an maskierung.py oder logdatei.py erreichte
            # den Mac darum nie.
            weitere = {}
            for m in tar.getmembers():
                if not m.isfile() or not m.name.endswith(".py"):
                    continue
                basis = m.name.rsplit("/", 1)[-1]
                if not basis or basis == "nghls-host-agent.py":
                    continue
                try:
                    weitere[basis] = tar.extractfile(m).read()
                except Exception:
                    continue
            if not datei:
                print("[update] Agent-Datei fehlt im Paket", flush=True)
                return False
    except Exception as e:
        print(f"[update] Paket: {str(e)[:80]}", flush=True)
        return False

    # Schutz: die Fassung in der Datei muss die freigegebene sein.
    import re as _re
    m2 = _re.search(rb'^VERSION\s*=\s*"([^"]+)"', datei, _re.M)
    if not m2 or m2.group(1).decode() != ziel:
        ist = m2.group(1).decode() if m2 else "?"
        print(f"[update] Datei hat {ist}, freigegeben war {ziel} - "
              f"abgebrochen", flush=True)
        return False

    # -10: GEMESSEN - die Hauptdatei wurde NUR anhand der

    # VERSION-Zeile geprueft, weitere .py-Dateien mit ast.parse(). Eine
    # syntaktisch kaputte Hauptdatei mit richtiger Version ersetzte den
    # Agenten und brachte ihn beim naechsten Start um.
    #
    # -11: GEMESSEN - danach wurde die Hauptdatei SOFORT ersetzt und

    # die Module einzeln hinterher, Fehler nur uebersprungen. Ergebnis:
    # neue Hauptdatei mit alten Modulen.
    #
    # Jetzt: ALLES zuerst pruefen (Syntax UND Schreibbarkeit), dann in
    # EINEM Zug ersetzen. Scheitert irgendetwas, ist keine Datei
    # angefasst.
    import ast as _ast

    paket = [("nghls-host-agent.py", datei, 0o755)]
    for name, inhalt_x in (weitere or {}).items():
        paket.append((name, inhalt_x, 0o644))

    # 1) Syntax aller Dateien
    for name, inhalt_x, _mode in paket:
        try:
            _ast.parse(inhalt_x.decode("utf-8"))
        except Exception as e:
            print(f"[update] {name} syntaktisch kaputt: {str(e)[:60]} - "
                  f"nichts ersetzt", flush=True)
            return False

    # 2) Schreibbarkeit aller Zieldateien
    for name, _inhalt, _mode in paket:
        pfad = os.path.join(ZIEL, name)
        try:
            if os.path.exists(pfad):
                if not os.access(pfad, os.W_OK):
                    raise OSError("nicht schreibbar")
            elif not os.access(ZIEL, os.W_OK):
                raise OSError("Zielverzeichnis nicht schreibbar")
        except Exception as e:
            print(f"[update] {name}: {str(e)[:60]} - nichts ersetzt",
                  flush=True)
            return False

    # 3) Alle als .neu schreiben
    neue = []
    try:
        for name, inhalt_x, mode in paket:
            pfad = os.path.join(ZIEL, name)
            tmp = pfad + ".neu"
            with open(tmp, "wb") as f:
                f.write(inhalt_x)
            os.chmod(tmp, mode)
            neue.append((tmp, pfad))
    except Exception as e:
        print(f"[update] Schreiben: {str(e)[:80]} - nichts ersetzt",
              flush=True)
        for tmp, _pfad in neue:
            try:
                os.unlink(tmp)
            except Exception:
                pass
        return False

    # 4) In einem Zug umbenennen (os.replace ist atomar je Datei, keine
    # Datei ist halb geschrieben).
    ersetzt = 0
    for tmp, pfad in neue:
        try:
            os.replace(tmp, pfad)
            ersetzt += 1
        except Exception as e:
            print(f"[update] {os.path.basename(pfad)}: {str(e)[:60]}",
                  flush=True)
            try:
                os.unlink(tmp)
            except Exception:
                pass
    if ersetzt != len(neue):
        print(f"[update] nur {ersetzt} von {len(neue)} Dateien ersetzt",
              flush=True)
        return False

    print(f"[update] {VERSION} -> {ziel} ({ersetzt} Dateien), "
          f"starte Dienst neu", flush=True)
    # -12: GEMESSEN - der Rueckgabecode von launchctl wurde nicht

    # geprueft, nur Python-Ausnahmen. Ein Exit 5 hiess trotzdem "Erfolg".
    try:
        r = subprocess.run(["launchctl", "kickstart", "-k",
                            "system/" + DIENST],
                           capture_output=True, timeout=30)
    except Exception as e:
        print(f"[update] kickstart: {str(e)[:80]} - Dateien ersetzt, "
              f"Dienst laeuft mit alter Fassung", flush=True)
        return False
    if r.returncode != 0:
        fehler = (r.stderr or r.stdout or b"").decode("utf-8", "replace")
        print(f"[update] kickstart meldet {r.returncode}: "
              f"{fehler.strip()[:120]}", flush=True)
        return False
    return True


def freigabe_runde():
    """: Paketauftraege abholen. Nur brew."""

    t = _token_lesen()
    if not t:
        return False
    basis = endpunkt().replace("/ingest/host", "")
    req = urllib.request.Request(basis + "/api/agenten/freigabe", method="GET")
    req.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            if a.status == 204:
                return False
            d = json.loads(a.read().decode() or "{}")
    except Exception:
        return False
    pakete = d.get("pakete") or []
    if not pakete:
        return False

    installiert, fehler = [], ""
    for name in pakete[:20]:
        try:
            r = subprocess.run(["brew", "upgrade", str(name)],
                               capture_output=True, text=True, timeout=600)
            if r.returncode == 0:
                installiert.append(str(name))
            else:
                fehler = (r.stderr or r.stdout or "")[:200]
        except Exception as e:
            fehler = str(e)[:120]

    fid = str(d.get("fid") or d.get("id") or "")
    if fid:
        try:
            rumpf = json.dumps({"installiert": installiert,
                                "fehler": fehler}).encode()
            q = urllib.request.Request(
                basis + "/api/agenten/freigabe/" + fid + "/ergebnis",
                data=rumpf, method="POST")
            q.add_header("Content-Type", "application/json")
            q.add_header("Authorization", "Bearer " + t)
            urllib.request.urlopen(q, timeout=20).read()
        except Exception as e:
            print(f"[freigabe] Quittung: {str(e)[:80]}", flush=True)
    print(f"[freigabe] {len(installiert)} Paket(e) aktualisiert"
          + (f", Fehler: {fehler[:60]}" if fehler else ""), flush=True)
    return True


def eine_runde(auftrag=None):
    if auftrag and auftrag.get("inventar_takt_s"):
        _setze_takt(auftrag["inventar_takt_s"])

    if auftrag and auftrag.get("inventar_jetzt"):
        ok = sende_inventar("auftrag")
        if ok:
            quittiere(auftrag.get("auftrag_id"))
        return

    if _inventar_faellig():
        sende_inventar("takt")

    sende(_unified_log(TAKT_SEKUNDEN * 2))


def main():
    mkdirs()
    print(f"[start] nghls macOS-Agent {VERSION}", flush=True)
    ident = identitaet()
    print(f"[start] {ident['hostname']} · {ident['os']} · {ident['arch']}",
          flush=True)
    # ohne Endpunkt kein Lauf. Sonst schickt der Agent ins Nichts

    # und meldet HTTP 400, ohne zu sagen warum.
    if not endpunkt():
        print("[start] KEIN Endpunkt gesetzt. Abbruch.", flush=True)
        print("[start] Der Installer schreibt ihn nach "
              "/Library/Application Support/nghls/endpunkt.txt.", flush=True)
        print("[start] Von Hand:  sudo sh -c 'echo "
              "http://<server>:8090/ingest/host > \"/Library/Application "
              "Support/nghls/endpunkt.txt\"'", flush=True)
        sys.exit(3)
    if not _token_lesen():
        print("[start] WARNUNG: kein Geraetetoken - sendet nichts", flush=True)
        # bei --probe ist ein fehlendes Token ein Fehler, kein

        # Hinweis. Der Installer prueft damit, ob der Agent senden KANN -
        # und ohne Token kann er es nicht.
        if "--probe" in sys.argv:
            print("[probe] KEIN Geraetetoken in "
                  "/Library/Application Support/nghls/geraetetoken.txt",
                  flush=True)
            sys.exit(4)
    else:
        # beim Start sofort ein Lebenszeichen.

        try:
            lebenszeichen(erzwingen=True)
        except Exception as e:
            print(f"[leben] Start: {str(e)[:90]}", flush=True)

    if "--probe" in sys.argv:
        inv = baue_inventar()
        print(json.dumps({k: v for k, v in inv.items()
                          if k not in ("pakete", "ports")},
                         ensure_ascii=False, indent=1))
        print(f"  pakete: {inv['paket_count']}  ports: {inv['port_count']}")
        return

    if "--inventar" in sys.argv:
        sende_inventar("auftrag")
        return

    if "--einmal" in sys.argv:
        eine_runde()
        return

    naechster_auftrag = 0
    while True:
        try:
            auftrag = None
            if time.time() >= naechster_auftrag:
                naechster_auftrag = time.time() + AUFTRAG_TAKT
                auftrag = hole_auftrag()

            # Takt und Update. Beide pruefen selbst, ob ihre Zeit

            # um ist - der Aufruf kostet einen Vergleich.
            try:
                lebenszeichen()
            except Exception as e:
                print(f"[leben] Runde: {str(e)[:90]}", flush=True)
            try:
                selbst_update()
            except Exception as e:
                print(f"[update] Runde: {str(e)[:90]}", flush=True)
            try:
                freigabe_runde()
            except Exception as e:
                print(f"[freigabe] Runde: {str(e)[:90]}", flush=True)

            eine_runde(auftrag)
        except KeyboardInterrupt:
            print("[stop] beendet", flush=True)
            return
        except Exception as e:
            print(f"[fehler] {str(e)[:200]}", flush=True)
        time.sleep(TAKT_SEKUNDEN)


if __name__ == "__main__":
    main()
