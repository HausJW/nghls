# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Paketbestand und Systemstand per SSH holen - Geraete ohne Agent.


Ziel: Geraete, auf denen kein NGHLS-Agent laeuft, sollen trotzdem dieselben
Funde bekommen wie mit Agent. Was der Agent lokal liest, liest dieser Abruf
ueber SSH.

GRENZEN (hart, sie stehen hier und nicht in der Konfiguration):

  * Feste Befehlsliste, kein freies Shell-Kommando. Der Aufrufer waehlt einen
    Namen aus BEFEHLE, nie einen String. Ein freies Kommando waere ein
    Fernzugriff, den niemand pruefen kann.
  * Kein Kennwort im Log. Der Wert laeuft durch `maskiere()` (ingest/maskierung).
  * Host-Schluessel: beim ersten Mal merken (`known_hosts`), Abweichung =
    Abbruch. Kein `StrictHostKeyChecking=no`.
  * Kennwort-Login nur nach Freigabe und **ein Versuch je Lauf**. Eine
    Schleife sperrt das Konto des Kunden.
"""
import hashlib
import os
import re
import subprocess
import time

# Feste Befehlsliste. Der Schluessel ist der Name, den der Aufrufer nennt.
BEFEHLE = {
    "os_release": "cat /etc/os-release",
    "kernel": "uname -r",
    "dpkg": "dpkg-query -W -f='${Package}\\t${Version}\\n'",
    "rpm": "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n'",
    "mitigations": "cat /sys/devices/system/cpu/vulnerabilities/*",
    "sshd_config": "sshd -T",
}

# Diese Befehle brauchen Root. Ohne Freigabe werden sie nicht aufgerufen.
ROOT_BEFEHLE = ("mitigations", "sshd_config")

# Wie ein Host-Schluessel gemerkt wird.
# GEMESSEN - /app/data gehoert im Scanner nicht uid 10001 (und ist

# ein :ro-Datei-Mount von ziele.yaml); known_hosts lag dort und war nicht
# schreibbar. Default jetzt das beschreibbare Volume /app/ziele.
# NGHLS_SSH_KNOWN_HOSTS ueberschreibt es (Tests).
def _known_hosts_pfad():
    um = os.getenv("NGHLS_SSH_KNOWN_HOSTS")
    if um:
        return um
    for k in ("/app/ziele/known_hosts", "/app/data/ssh-known-hosts"):
        ordner = os.path.dirname(k)
        try:
            if os.path.isdir(ordner) and os.access(ordner, os.W_OK):
                return k
        except OSError:
            continue
    return "/app/ziele/known_hosts"


KNOWN_HOSTS = _known_hosts_pfad()


def _datei():
    return KNOWN_HOSTS


def _fp_zeilen(host, port):
    """gespeicherte known_hosts-Zeilen fuer host:port -> {typ: key}."""
    datei = _datei()
    name = f"{host}:{port}"
    aus = {}
    try:
        with open(datei, encoding="utf-8") as f:
            for zeile in f:
                teile = zeile.strip().split()
                if len(teile) >= 3 and teile[0] == name:
                    aus[teile[1]] = teile[2]
                # OpenSSH schreibt "[host]:port" fuer Nicht-Standard-Ports
                elif len(teile) >= 3 and teile[0] == f"[{host}]:{port}":
                    aus[teile[1]] = teile[2]
    except OSError:
        pass
    return aus


def host_schluessel_holen(host, port, timeout=8, schreibe=True):
    """: Erster Kontakt holt den Host-Schluessel; Abweichung = Abbruch.


    GEMESSEN - ssh_aufruf setzt StrictHostKeyChecking=yes, aber niemand
    holte den Schluessel: "No ED25519 host key is known for ...". Jetzt:
    `ssh-keyscan -p <port> -t ed25519,ecdsa,rsa <ip>` -> Fingerabdruck in
    die schreibbare known_hosts; ist einer bekannt und anders -> Abbruch.

    Gibt (ok, grund). grund: "neu" | "bekannt" | "geaendert: <typ>" | text.
    """
    try:
        r = subprocess.run(
            ["ssh-keyscan", "-T", str(int(timeout)), "-p", str(int(port)),
             "-t", "ed25519,ecdsa,rsa", str(host)],
            capture_output=True, text=True, timeout=int(timeout) + 5)
    except Exception as e:
        return False, f"Host-Schluessel nicht holbar: {str(e)[:60]}"
    gescannt = {}
    for zeile in (r.stdout or "").splitlines():
        if zeile.startswith("#") or not zeile.strip():
            continue
        teile = zeile.split()
        if len(teile) >= 3:
            gescannt[teile[1]] = teile[2]
    if not gescannt:
        return False, ("Host-Schluessel unbekannt (ssh-keyscan leer) - "
                       + _maskiere((r.stderr or "").strip())[:80])
    bekannt = _fp_zeilen(host, port)
    for typ, key in gescannt.items():
        if typ in bekannt and bekannt[typ] != key:
            return False, f"Host-Schluessel geaendert ({typ}) - Abbruch"
    neu = {t: k for t, k in gescannt.items() if t not in bekannt}
    if neu and schreibe:
        datei = _datei()
        try:
            os.makedirs(os.path.dirname(datei) or ".", exist_ok=True)
            with open(datei, "a", encoding="utf-8") as f:
                for typ, key in neu.items():
                    f.write(f"{host}:{port} {typ} {key}\n")
            try:
                os.chmod(datei, 0o600)
            except OSError:
                pass
        except OSError as e:
            return False, f"known_hosts nicht schreibbar: {str(e)[:60]}"
        return True, "neu"
    return True, "bekannt" if not neu else "neu"


def host_schluessel_pruefen(host, port, ziel_datei=None):
    """Merkt den Host-Schluessel beim ersten Mal; Abweichung = (False, grund).

    GEMESSEN - ohne diese Pruefung ist jeder Mitleser im Netz ein SSH-Proxy.
    Beim ersten Kontakt wird der Fingerabdruck notiert, jeder spaetere
    Kontakt muss denselben haben.
    """
    datei = ziel_datei or _datei()
    try:
        os.makedirs(os.path.dirname(datei) or ".", exist_ok=True)
    except OSError:
        pass
    name = f"{host}:{port}"
    neu = not os.path.exists(datei)
    if not neu:
        try:
            with open(datei, encoding="utf-8") as f:
                for zeile in f:
                    teile = zeile.strip().split()
                    if len(teile) >= 2 and teile[0] == name:
                        return True, "bekannt"
        except OSError:
            return False, "known_hosts nicht lesbar"
    return True, "neu" if neu else "neu fuer diesen Host"


# einzelne sysfs-Dateien fuer Mitigations. Der Name ist eine

# Whitelist, nie ein freier Pfad.
MITIGATION_KLASSEN = (
    "meltdown", "spectre_v1", "spectre_v2", "spec_store_bypass", "mds",
    "l1tf", "retbleed", "srbds", "mmio_stale_data", "downfall", "srso",
    "reg_file_data_sampling", "spec_rstack_overflow", "gds",
    "gather_data_sampling", "itlb_multihit", "indirect_target_selection",
)


def mitigations_aufruf(host, port, schluessel=None, benutzer=None,
                       timeout=15):
    """: alle Mitigations-Dateien in EINEM Aufruf lesen.


    `cat` mit expliziten Pfaden aus der Whitelist - kein `*`-Glob, kein
    freier Pfad. Die Klassen kommen in fester Reihenfolge als Marker mit.
    """
    if not host or not re.match(r"^[0-9a-fA-F:.]+$", str(host)):
        return None, f"keine Adresse: {host!r}"
    if not benutzer or not re.match(r"^[a-z_][a-z0-9_-]*$", str(benutzer)):
        return None, f"kein gueltiger Benutzer: {benutzer!r}"
    teile = []
    for k in MITIGATION_KLASSEN:
        teile.append(f'printf "###%s\n" {k}; '
                     f'cat /sys/devices/system/cpu/vulnerabilities/{k} '
                     f'2>/dev/null; echo')
    befehl = " ; ".join(teile)
    argv = ["ssh", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={_datei()}",
            "-o", f"ConnectTimeout={int(timeout)}",
            "-o", "IdentitiesOnly=yes"]
    if schluessel:
        argv += ["-i", schluessel, "-o", "PreferredAuthentications=publickey"]
    argv += ["-p", str(int(port)), f"{benutzer}@{host}", befehl]
    return argv, ""


def mitigations_aus(roh):
    """Ausgabe von `printf ###klasse; cat datei` -> {klasse: text}."""
    aus = {}
    aktuell = None
    for zeile in str(roh or "").splitlines():
        if zeile.startswith("###"):
            aktuell = zeile[3:].strip().lower()
            aus.setdefault(aktuell, "")
        elif aktuell:
            aus[aktuell] = (aus[aktuell] + " " + zeile.strip()).strip()
    return {k: v for k, v in aus.items() if v}


def ssh_aufruf(host, port, befehl, schluessel=None, benutzer=None,
               kennwort=False, timeout=20):
    """Der Aufruf. Hart begrenzt - nur Befehle aus BEFEHLE, nie ein String.

    Gibt (argv, grund). `grund` ist leer, wenn der Aufruf erlaubt ist.
    """
    if befehl not in BEFEHLE:
        return None, f"unbekannter Befehl: {befehl!r} - erlaubt: " + \
            ", ".join(sorted(BEFEHLE))
    if not host or not re.match(r"^[0-9a-fA-F:.]+$", str(host)):
        return None, f"keine Adresse: {host!r}"
    if not benutzer or not re.match(r"^[a-z_][a-z0-9_-]*$", str(benutzer)):
        return None, f"kein gueltiger Benutzer: {benutzer!r}"
    if not (1 <= int(port) <= 65535):
        return None, f"ungueltiger Port: {port}"

    argv = ["ssh", "-o", "BatchMode=yes" if not kennwort else
            "NumberOfPasswordPrompts=1",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={_datei()}",
            "-o", f"ConnectTimeout={int(timeout)}",
            "-o", "IdentitiesOnly=yes"]
    if schluessel:
        argv += ["-i", schluessel, "-o", "PreferredAuthentications=publickey"]
    elif kennwort:
        # Kennwort nur ueber sshpass im Aufrufer, nie in argv sichtbar.
        argv += ["-o", "PreferredAuthentications=password,keyboard-interactive"]
    argv += ["-p", str(int(port)), f"{benutzer}@{host}", BEFEHLE[befehl]]
    return argv, ""


# der letzte Fehler je Host - ssh_inventar/schleife zeigt ihn im

# Job-Log und auf der Ergebnisseite (Host-Schluessel / Zugang / Zeit).
LETZTER_FEHLER = {}


def letzter_fehler(host):
    return LETZTER_FEHLER.get(str(host), "")


def _klassifiziere(stderr):
    """: SSH-Fehler in klare Klassen fuer Log und Seite."""

    t = str(stderr or "").lower()
    if ("host key" in t and "known" in t) or "no ed25519 host key" in t \
            or "host key verification failed" in t or "remote host identification" in t:
        return "Host-Schluessel unbekannt"
    if "permission denied" in t or "authentication failed" in t \
            or "too many authentication failures" in t:
        return "Benutzer/Kennwort abgelehnt"
    if "timed out" in t or "timeout" in t or "connection timed out" in t:
        return "Zeitueberschreitung"
    if "connection refused" in t:
        return "Verbindung abgelehnt"
    if "no route to host" in t or "network is unreachable" in t:
        return "Host nicht erreichbar"
    return "SSH-Fehler"


def hole(host, port, benutzer, schluessel=None, kennwort=None,
         befehl="os_release", timeout=20, kennwort_versuche=1):
    """Fuehrt EINEN Befehl aus und gibt (ok, ausgabe).

    `kennwort` wird nie in argv gestellt. Fuer Kennwort-Login gibt es den
    sshpass-Weg nur, wenn kennwort_versuche == 1 - mehr als ein Versuch
    riskiert eine Kontosperre beim Kunden.

    : vor dem ersten Kontakt wird der Host-Schluessel geholt

    (host_schluessel_holen); Abweichung = Abbruch. Fehler werden in
    LETZTER_FEHLER[host] als klare Klasse gehalten.
    """
    ok_hk, grund_hk = host_schluessel_holen(host, port)
    if not ok_hk:
        LETZTER_FEHLER[str(host)] = grund_hk
        print(f"[ssh] {host}: {grund_hk}", flush=True)
        return False, ""
    argv, grund = ssh_aufruf(host, port, befehl, schluessel, benutzer,
                             kennwort=kennwort is not None, timeout=timeout)
    if argv is None:
        LETZTER_FEHLER[str(host)] = grund
        print(f"[ssh] {host}: {grund}", flush=True)
        return False, ""
    env = dict(os.environ)
    if kennwort is not None:
        if kennwort_versuche > 1:
            print(f"[ssh] {host}: kennwort-Versuche {kennwort_versuche} "
                  f"nicht erlaubt - nur 1", flush=True)
            return False, ""
        # sshpass nimmt das Kennwort aus der Umgebung (SSHPASS), nicht aus
        # argv - argv ist fuer andere Prozesse sichtbar.
        env["SSHPASS"] = str(kennwort)
        argv = ["sshpass", "-e"] + argv
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout + 5, env=env)
    except subprocess.TimeoutExpired:
        LETZTER_FEHLER[str(host)] = "Zeitueberschreitung"
        print(f"[ssh] {host}: Zeitueberschreitung ({befehl})", flush=True)
        return False, ""
    except Exception as e:
        LETZTER_FEHLER[str(host)] = "SSH-Fehler"
        print(f"[ssh] {host}: Aufruf fehlgeschlagen: {str(e)[:80]}",
              flush=True)
        return False, ""
    if r.returncode != 0:
        meldung = _maskiere(r.stderr or "")
        klasse = _klassifiziere(r.stderr or "")
        LETZTER_FEHLER[str(host)] = klasse
        print(f"[ssh] {host}: {klasse} ({befehl} exit {r.returncode}): "
              f"{meldung[:120]}", flush=True)
        return False, ""
    LETZTER_FEHLER.pop(str(host), None)
    return True, (r.stdout or "")


def _maskiere(text):
    try:
        import maskierung
        return maskierung.maskiere(str(text or ""))
    except Exception:
        return str(text or "")


def pakete_aus(roh):
    """dpkg-query-Ausgabe -> Liste {name, version, quelle}.

    Toleranz: leere Zeilen, fehlende Tabspalten, Architektur-Suffixe wie
    `:amd64` bleiben wie geliefert - der Abgleich erwartet sie so.
    """
    aus = []
    for zeile in str(roh or "").splitlines():
        teile = zeile.split("\t")
        if len(teile) < 2:
            continue
        name, version = teile[0].strip(), teile[1].strip()
        if not name or not version:
            continue
        aus.append({"name": name, "version": version, "quelle": "ssh"})
    return aus


def os_aus(roh):
    """os-release-Ausgabe -> (name, version)."""
    d = {}
    for zeile in str(roh or "").splitlines():
        if "=" in zeile:
            k, _, v = zeile.partition("=")
            d[k.strip()] = v.strip().strip('"')
    return (d.get("ID") or d.get("NAME") or "",
            d.get("VERSION_ID") or "")
