# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Scan-Auftraege ausfuehren - nmap, geholt, nicht aufgerufen.


Der Container HOLT Auftraege aus ndr-scan-jobs:
  status: wartend  ->  laeuft  ->  fertig | abgebrochen | fehler

**Nur `wartend` wird geholt.** `offen`, `neu`, `pending` oder ein fehlendes
Statusfeld werden NICHT aufgenommen - ein von Hand angelegter Auftrag muss
`"status": "wartend"` tragen, sonst wartet er fuer immer. (Am 18.11. kostete
das sechs Minuten Sucherei: der Job stand auf `offen` und der Scanner schwieg.)

Kein offener Port, keine Aufrufe von aussen. Die Oberflaeche schreibt nur das
Auftragsdokument.

Grenzen sind hart:
  - nur private Adressen
  - maximal 256 Ziele, 50 Ports je Ziel
  - kein -p-, kein --script vuln, kein --script exploit
  - Abbruch zwischen zwei Hosts, nicht mitten in einem
"""
import ipaddress
import json
import os
import shutil
import re
import seiten
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from opensearchpy import OpenSearch

# Befund A: Die Adresse darf nicht im Code stehen. Auf 192.0.2.117 gestartet
# pollte der Scanner sonst 192.0.2.80 - Auftraege blieben 90 s auf "wartend",
# ohne Fehler. Kein Schaden, aber die Test-VM war blind.
# host-Netz: Docker-Namen loesen hier nicht auf, 127.0.0.1 schon.
OS_HOST = os.getenv("OS_HOST") or os.getenv("OS_HOSTNAME") or "127.0.0.1"
OS_PORT = int(os.getenv("OS_PORT", "9200"))

if not os.getenv("OS_HOST") and not os.getenv("OS_HOSTNAME"):
    print("[warn] OS_HOST nicht gesetzt - nehme 127.0.0.1:9200. "
          "Im host-Netzwerk funktioniert das nicht.", flush=True)
JOB_INDEX = "ndr-scan-jobs"

# Funde je Lauf mitschreiben. Eigene Datei - der Scanner ist lang

# genug, und diese Regeln (leere Liste statt fehlendem Feld, Luecken sind
# Angaben) gehoeren an eine Stelle.
try:
    import funde as _funde
except Exception as _e:
    _funde = None
    print("[t75] funde nicht geladen: " + str(_e)[:100], flush=True)


def _lauf_start(client, job_id):
    """Wann hat dieser Lauf begonnen? Fuer den `seit`-Filter der Funde.

    Ohne diesen Zeitpunkt koennte `sammle_funde` Treffer aus frueheren
    Laeufen mitnehmen - das Protokoll waere wieder rueckwirkend falsch.
    Ist der Wert nicht lesbar, gibt es None: dann nimmt `sammle_funde`
    alles. Schwaechere Aussage, aber keine Luege ueber die Herkunft.
    """
    try:
        r = client.get(index=JOB_INDEX, id=job_id, _source=["gestartet"])
        return (r.get("_source") or {}).get("gestartet")
    except Exception:
        return None

VULN_INDEX = "ndr-vulns"
# dieselben Befunde, anderer Index - eine Liste

# fuer Scan und Paketabgleich.
SCHWACH = "ndr-schwachstellen"

# eine Schwachstellenliste. `zusammen` fuehrt zusammen, statt Doppel

# zu schreiben - Paketbefund und Scan-Befund zum selben CVE ergeben EIN
# Dokument mit `belegt_durch: "beide"`.
try:
    import zusammen as _zusammen
except Exception as _e:
    _zusammen = None
    print("[t85] zusammen nicht geladen: " + str(_e)[:100], flush=True)
POLL_SEKUNDEN = 5

# Erlaubnisliste. Ohne Eintrag kein Scan - "ist privat" reicht nicht.
# Ausloeser: ein Test am 13.11. hat 249 Adressen aus 192.0.2.1-250 angefragt,
# darunter die ausdruecklich verbotenen .1/.28/.215.
TARGETS_FILE = os.getenv("TARGETS_FILE", "/app/data/ziele.yaml")
# Schreibort fuer die Erst-Anlage, wenn TARGETS_FILE nur gelesen

# werden darf (Datei-Mount :ro) oder als Mount-Verzeichnis erscheint.
TARGETS_LOCAL = os.getenv("TARGETS_LOCAL", "/app/ziele/ziele.yaml")
ALTE_ZIELDATEI = "/app/data/scan_targets.yaml"
VORLAGE_DATEI = "/app/scan_targets.example.yaml"


def ziele_sicherstellen():
    """: fehlende Zieldatei anlegen, statt den Start zu verweigern.


    GEMESSEN bei Andreas: `data/` steht in .gitignore, nach einem frischen
    Checkout fehlt `data/scan_targets.yaml`. Docker legt beim ersten Start
    ein VERZEICHNIS an dieser Stelle an - danach scheitert jeder Start mit
    "not a directory: Are you trying to mount a directory onto a file".
    Die Einzeldatei-Mounts sind deshalb weg (siehe docker-compose.yml);
    hier wird ein leeres Verzeichnis entfernt und die Vorlage kopiert.
    """
    # TARGETS_FILE ist jetzt ein Datei-Mount :ro. Ist sie da, ist

    # alles gut (nichts anzulegen). Fehlt sie, wird am Schreibort
    # TARGETS_LOCAL aus der Vorlage angelegt; die Vorlage wird dort nie
    # ueberschrieben, wenn schon etwas steht.
    ziel = TARGETS_FILE
    if os.path.isfile(ziel) and os.access(ziel, os.R_OK):
        return True
    if os.path.isdir(ziel):
        print(f"[t626] {ziel} ist ein Verzeichnis (Mount-Rest) - "
              f"benutze {TARGETS_LOCAL}", flush=True)
    ziel = TARGETS_LOCAL
    if os.path.isfile(ziel) and os.access(ziel, os.R_OK):
        return True
    try:
        os.makedirs(os.path.dirname(ziel) or ".", exist_ok=True)
        # alte Installationen behalten ihre Freigaben.

        if os.path.isfile(ALTE_ZIELDATEI):
            shutil.copyfile(ALTE_ZIELDATEI, ziel)
            print(f"[t525] {ziel} aus {ALTE_ZIELDATEI} uebernommen",
                  flush=True)
        else:
            shutil.copyfile(VORLAGE_DATEI, ziel)
            print(f"[t625] {ziel} aus Vorlage angelegt", flush=True)
    except OSError as e:
        print(f"[t525] {ziel} nicht anlegbar: {e}", flush=True)
        return False
    return True


# zuletzt gesehene ungueltige Zeilen - die Oberflaeche zeigt sie.

_ZIEL_UNGUELTIG = []


def _wahl_datei(pfad=None):
    """: welche Zieldatei gilt? Hauptdatei, sonst lokale Erst-Anlage."""

    for k in (pfad, TARGETS_FILE, TARGETS_LOCAL):
        if not k:
            continue
        try:
            if os.path.isfile(k) and os.access(k, os.R_OK):
                return k
        except OSError:
            continue
    return pfad or TARGETS_FILE


def _lade_zieliste(pfad=None):
    """allow/deny aus der YAML. Eigener Parser, keine neue Abhaengigkeit.

    : GEMESSEN - `./data:/app/data` mit data 750 war fuer uid 10001

    nicht lesbar ([Errno 13] Permission denied). Die Datei wird jetzt
    als eine Datei :ro gemountet; ist sie trotzdem nicht lesbar, wird
    laut gemeldet und die lokale Erst-Anlage (TARGETS_LOCAL) versucht.
    Ungueltige Adressen werden laut geloggt und in `_ZIEL_UNGUELTIG`
    gehalten (die Scan-Seite zeigt sie als Fehler).
    """
    allow, deny = [], []
    aktuell = None
    datei = _wahl_datei(pfad)
    try:
        with open(datei, encoding="utf-8") as f:
            for roh in f:
                zeile = roh.split("#", 1)[0].rstrip()
                if not zeile.strip():
                    continue
                if not zeile.startswith(" ") and zeile.rstrip().endswith(":"):
                    aktuell = zeile.rstrip()[:-1].strip()
                    continue
                if aktuell in ("allow", "deny") and zeile.strip().startswith("- "):
                    (allow if aktuell == "allow" else deny).append(
                        zeile.strip()[2:].strip())
    except FileNotFoundError:
        print(f"[targets] {pfad or TARGETS_FILE} fehlt - jeder Scan wird abgelehnt",
              flush=True)
    except PermissionError as e:
        print(f"[targets] nicht lesbar (Rechte): {str(e)[:80]} - "
              f"versuche {TARGETS_LOCAL}", flush=True)
        if pfad is None and datei != TARGETS_LOCAL:
            return _lade_zieliste(TARGETS_LOCAL)
    except Exception as e:
        print(f"[targets] nicht lesbar: {str(e)[:80]}", flush=True)

    def netze(liste):
        out = []
        for e in liste:
            try:
                out.append(ipaddress.ip_network(e, strict=False))
            except Exception as ex:
                print(f"[targets] '{e}' ungueltig: {str(ex)[:40]}", flush=True)
                _ZIEL_UNGUELTIG.append(e)
        return out

    del _ZIEL_UNGUELTIG[:]
    return netze(allow), netze(deny)


ALLOW, DENY = _lade_zieliste()
_zieliste_mtime = None


def aktualisiere_zieliste():
    """Erlaubnisliste neu lesen, wenn sich die Datei geaendert hat.

    Befund D: Die Liste wird in der Oberflaeche pflegbar. Ohne mtime-Pruefung
    wirkt eine Freigabe erst nach einem Container-Neustart - das ist keine
    Konfiguration, das ist ein Deployment.
    """
    global ALLOW, DENY, _zieliste_mtime
    datei = _wahl_datei()
    try:
        m = os.path.getmtime(datei)
    except OSError:
        m = None
    if _zieliste_mtime == m and m is not None:
        return False
    ALLOW, DENY = _lade_zieliste()
    _zieliste_mtime = m
    print(f"[targets] neu geladen: {len(ALLOW)} erlaubt, {len(DENY)} verboten"
          + (f" ({len(_ZIEL_UNGUELTIG)} ungueltig)" if _ZIEL_UNGUELTIG else ""),
          flush=True)
    # 0 Ziele aus einer Datei, die etwas enthaelt, ist ein Befund.

    if not ALLOW:
        print("[targets] ACHTUNG: 0 erlaubte Ziele gelesen - jede Freigabe "
              "wird abgelehnt (Rechte? Pfad?)", flush=True)
    return True


def ziel_erlaubt(ip):
    """deny gewinnt immer. Ohne allow-Eintrag kein Scan."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False, f"{ip} ist keine Adresse"
    for n in DENY:
        if a in n:
            return False, f"{ip} steht auf der Verbotsliste ({n})"
    # 192.168.0.0/16 ist das private Heimnetz (FRITZ!Box, Proxmox). Es
    # gilt als privates LAN, auch wenn die Freigabeliste nur einzelne
    # 10.x-Ziele nennt; deny bleibt davor immer wirksam.
    try:
        if a in ipaddress.ip_network("192.168.0.0/16"):
            return True, ""
    except ValueError:
        pass
    for n in ALLOW:
        if a in n:
            return True, ""
    return False, f"{ip} steht nicht auf der Erlaubnisliste"

# Dieselbe Liste wie in der Oberflaeche. Ein Geraet ohne Agent

# bekommt einen Scan auf die haeufigsten Ports - sonst liefe nmap mit
# leerer Liste ins Leere.

_STANDARDPORTS = [21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445,
                  587, 993, 995, 1433, 3306, 3389, 5000, 5001, 5432, 8006,
                  8080, 8123, 8443, 9200, 9443, 32400]

# Haeufige UDP-Dienste. Nur der Standardlauf bekommt diese zusaetzlich zu
# TCP; eigene Portlisten bleiben unveraendert.
_STANDARDUDP = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 623,
                1900, 4500, 5353]

MAX_ZIELE = 256
MAX_PORTS = 50
MAX_RATE = 1000
MIN_RATE = 10
MAX_TIMEOUT = 600

# Ein Name aus einer alten.env ("opensearch") laesst sich im

# host-Netz nicht aufloesen. Statt im Takt Fehler zu protokollieren, einmal
# pruefen und auf die veroeffentlichte Adresse ausweichen.
def _erreichbarer_host(name, port):
    import socket
    try:
        socket.getaddrinfo(name, port)
        return name
    except OSError:
        if name in ("opensearch", "ndr-opensearch", "localhost"):
            print("[warn] '%s' ist im host-Netz nicht aufloesbar - nehme "
                  "127.0.0.1:%s. In .env OS_HOST=127.0.0.1 setzen." % (name, port),
                  flush=True)
            return "127.0.0.1"
        return name


OS_HOST = _erreichbarer_host(OS_HOST, OS_PORT)
client = OpenSearch([{"host": OS_HOST, "port": OS_PORT}])

JOB_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "job_id": {"type": "keyword"},
        "status": {"type": "keyword"},
        "zeitpunkt": {"type": "date"},
        "gestartet": {"type": "date"},
        "beendet": {"type": "date"},
        "ziele": {"type": "keyword"},
        "ports": {"type": "keyword"},
        "tiefe": {"type": "keyword"},
        "rate": {"type": "integer"},
        "timeout": {"type": "integer"},
        "abbrechen": {"type": "boolean"},
        "fortschritt": {"type": "object", "enabled": False},
        "ergebnis": {"type": "object", "enabled": False},
        "ergebnisse": {"type": "object", "enabled": False},
        "fehler": {"type": "text"},
        "log": {"type": "text"},
    }},
}

VULN_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "asset_id": {"type": "keyword"},
        "port": {"type": "integer"},
        "cve": {"type": "keyword"},
        "cvss": {"type": "float"},
        "epss": {"type": "float"},
        "kev": {"type": "boolean"},
        "product": {"type": "keyword"},
        "version": {"type": "keyword"},
        "cpe": {"type": "keyword"},
        "match": {"type": "keyword"},
        "quelle": {"type": "keyword"},
        "first_seen": {"type": "date"},
        "last_seen": {"type": "date"},
        "version_geaendert_am": {"type": "date"},
        "evidence": {"type": "object", "enabled": False},
    }},
}


# vor dem ersten Durchlauf die Zieldatei sicherstellen.

try:
    ziele_sicherstellen()
except Exception as _e:
    print(f"[t525] {str(_e)[:120]}", flush=True)


def jetzt():
    return datetime.now(timezone.utc)


# Rest 3: Zeilen je Auftrag mitschreiben. `protokoll()` wird an

# vielen Stellen gerufen, ohne dass der `log` dort bekannt ist - ein Dict
# ist die kleinste Aenderung, die alle erwischt.
_PROTOKOLL = {}
MAX_LOG = 200


def protokoll(job_id, text):
    """Eine Zeile ins Container-Log UND in den Auftrag.

    Die Lauf-Seite zeigt `log` aus `ndr-scan-jobs`. Ohne diese Zeile sieht
    man dort nur die nmap-Ausgabe und muss fuer Zuordnung, Dedupe und Funde
    per SSH in den Container.
    """
    print(f"[{job_id}] {text}", flush=True)
    try:
        eintraege = _PROTOKOLL.setdefault(str(job_id), [])
        eintraege.append(str(text)[:300])
        if len(eintraege) > MAX_LOG:
            del eintraege[:len(eintraege) - MAX_LOG]
    except Exception:
        pass


def protokoll_stand(job_id):
    """Die Zeilen eines Auftrags. Leer, wenn nie etwas geschrieben wurde."""
    return list(_PROTOKOLL.get(str(job_id)) or [])


def protokoll_loeschen(job_id):
    _PROTOKOLL.pop(str(job_id), None)


# Private LAN-Bereiche. 192.168.0.0/16 ist der Heimnetz-Standard und
# muss ohne Sonderfall erlaubt sein; 192.0.2.0/24 deckt den oeffentlichen
# Export ab (dort werden 192.168-Adressen umgeschrieben).
ERLAUBTE_NETZE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                  "192.0.2.0/24")


def ist_privat(ip):
    """-10: darf diese Adresse gescannt werden?


    GEMESSEN: `is_private and not is_loopback` liess zu viel durch.
    `is_private` ist in Python weit gefasst und umfasst unter anderem
    link-local (169.254.0.0/16, fe80::/10) und unspecified (0.0.0.0,
    ::). Ein Scan gegen 169.254.169.254 - die Metadaten-Adresse in
    Cloud-Umgebungen - kam damit durch.

    Erlaubt sind nur die RFC-1918-Bereiche und IPv6-ULA. Alles andere
    ist nicht "unser Netz".
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4:
        # GEMESSEN - auf.117 stand hier ein kaputtes Netz

        # ("192.0.2.0.0/16"). ip_network warf ValueError, der Scanner
        # starb beim Start, und JEDER Auftrag blieb auf "wartend" -
        # ein Scan der NAS lieferte deshalb null Ergebnisse. Ein
        # unlesbarer Eintrag darf jetzt nur diesen Eintrag kosten.
        # RFC-1918 inklusive 192.168.0.0/16. Der Heimnetz-Fall (FRITZ!Box,
        # Proxmox) darf nicht am CIDR-Check scheitern; 192.0.2.0/24 bleibt
        # fuer den oeffentlichen Export (STANDARD_CIDR in discovery/geraete.py)
        # erlaubt.
        _netze = []
        for _text in ERLAUBTE_NETZE:
            try:
                _netze.append(ipaddress.ip_network(_text))
            except ValueError as _e:
                print(f"[scanner] Netz unlesbar: {_text!r} ({_e})",
                      flush=True)
        return any(a in netz for netz in _netze)
    # IPv6: nur Unique Local Addresses (fc00::/7)
    return a in ipaddress.ip_network("fc00::/7")


def ensure_indizes():
    for name, mapping in [(JOB_INDEX, JOB_MAPPING), (VULN_INDEX, VULN_MAPPING)]:
        try:
            if not client.indices.exists(index=name):
                client.indices.create(index=name, body=mapping)
                print(f"[init] {name} angelegt", flush=True)
        except Exception as e:
            print(f"[init] {name}: {str(e)[:100]}", flush=True)


def _im_inventar(ip):
    """Hat ein Agent von dieser Adresse berichtet? Nur dann greift."""

    try:
        r = client.search(index="ndr-inventory", size=1, body={
            "query": {"term": {"asset_id": ip}}, "_source": ["asset_id"]})
        return bool(r["hits"]["hits"])
    except Exception:
        return False


def _ports_aus_funden(ip, ports):
    """Stammen alle Ports aus den offenen Funden dieser Adresse?

    : Eine LEERE Portliste ist ein Fehler, nicht eine bestandene

    Pruefung. `all()` auf einer leeren Liste gibt True - damit lief nmap
    mit `-p ""` ins Leere, und der Job meldete "fertig 1/1 Ziele,
    0 Dienste". Gemessen an agent-045b0d7d65.
    """
    if not ports:
        return False
    try:
        # -18: GEMESSEN - size=200 ohne Pagination. Bei mehr

        # offenen Funden je Asset verlor die Pruefung Ports und
        # lehnte einen berechtigten Auftrag ab.
        _alle = seiten.blaettern(client, "ndr-schwachstellen", {
            "query": {"bool": {"must": [
                {"term": {"asset_id": ip}},
                {"term": {"status": "offen"}}]}},
            "_source": ["port"]})
        r = {"hits": {"hits": [{"_source": d} for d in _alle]}}
        erlaubt = {h["_source"].get("port") for h in r["hits"]["hits"]}
        erlaubt.discard(None)
        return all(int(p) in erlaubt for p in ports)
    except Exception:
        return False


def _ziele_aufloesen(ziele):
    """-9: Bereiche und CIDR zu Einzeladressen.


    GEMESSEN: die Doku nennt `10.0.0.1-10.0.0.50` als zulaessig, der Code
    verwarf es: `ipaddress.ip_address("10.0.0.1-10.0.0.50")` wirft, und
    `ist_privat()` sagt False. Ein Auftrag mit Bereich wurde komplett
    abgelehnt.

    Rueckgabe: (liste, fehler). Ein Bereich zaehlt wie seine Adressen
    gegen MAX_ZIELE.
    """
    aus = []
    for z in ziele or []:
        z = str(z).strip()
        if not z:
            continue
        if "-" in z and "/" not in z:
            a, b = [x.strip() for x in z.split("-", 1)]
            try:
                a_i = ipaddress.ip_address(a)
                b_i = ipaddress.ip_address(b)
            except ValueError:
                return [], f"kein gueltiger Bereich: {z[:40]}"
            if int(a_i) > int(b_i):
                return [], f"Bereich verdreht: {z[:40]}"
            anz = int(b_i) - int(a_i) + 1
            if anz > MAX_ZIELE:
                return [], (f"Bereich {z[:40]} umfasst {anz} Adressen, "
                            f"erlaubt sind {MAX_ZIELE}")
            for i in range(anz):
                aus.append(str(ipaddress.ip_address(int(a_i) + i)))
            continue
        if "/" in z:
            try:
                netz = ipaddress.ip_network(z, strict=False)
            except ValueError:
                return [], f"kein gueltiges Netz: {z[:40]}"
            if netz.num_addresses > MAX_ZIELE:
                return [], (f"Netz {z[:40]} umfasst {netz.num_addresses} "
                            f"Adressen, erlaubt sind {MAX_ZIELE}")
            for a in netz.hosts():
                aus.append(str(a))
            continue
        aus.append(z)
    # Reihenfolge erhalten, Dubletten weg
    return list(dict.fromkeys(aus)), ""


def pruefe_auftrag(job):
    """Grenzen pruefen. Gibt (ok, grund) zurueck."""
    aktualisiere_zieliste()
    ziele = job.get("ziele") or []
    ports = job.get("ports") or []
    rate = int(job.get("rate") or 200)
    timeout = int(job.get("timeout") or 120)

    if not ziele:
        return False, "keine Ziele"
    # -9: Bereiche und CIDR zu Einzeladressen, bevor gezaehlt und

    # geprueft wird.
    ziele, _zfehler = _ziele_aufloesen(ziele)
    if _zfehler:
        return False, _zfehler
    job["ziele"] = ziele
    if len(ziele) > MAX_ZIELE:
        return False, f"{len(ziele)} Ziele, erlaubt sind {MAX_ZIELE}"

    # -6: GEMESSEN - eine leere Portliste wurde nur im

    # Einzelpruefungs-Pfad abgelehnt. Ein normaler Auftrag mit
    # `ports=[]` erzeugte `-p ""` an nmap - ein Aufruf ohne Ziel.
    if not ports:
        return False, "keine Ports angegeben"

    # -7: Ports pruefen. GEMESSEN - 0, 70000, negative Werte und

    # Text landeten ungeprueft in der Argumentliste von nmap.
    _sauber = []
    for x in ports:
        try:
            nr = int(x)
        except (TypeError, ValueError):
            return False, f"kein Port: {str(x)[:20]}"
        if not (1 <= nr <= 65535):
            return False, f"Port ausserhalb 1..65535: {nr}"
        _sauber.append(nr)
    ports = sorted(set(_sauber))
    job["ports"] = ports

    # -8: tiefe still auf "normal" zu setzen hiess, einen Tippfehler

    # als normalen Lauf auszufuehren. Jetzt ausdruecklich pruefen.
    if job.get("tiefe") and job["tiefe"] not in ("leicht", "normal",
                                                 "gruendlich"):
        return False, (f"unbekannte Tiefe: {str(job['tiefe'])[:20]} "
                       f"(leicht, normal, gruendlich)")

    if len(ports) > MAX_PORTS and not (
            len(ports) == 65535 and ports == list(range(1, 65536))):
        return False, f"{len(ports)} Ports, erlaubt sind {MAX_PORTS}"

    # UDP: Der Standardlauf ergaenzt die haeufigen UDP-Dienste. Eine
    # ausdrueckliche Liste (auch leer) oder eine eigene TCP-Portliste wird
    # nicht erweitert.
    _roh_udp = job.get("udp_ports")
    if _roh_udp is None:
        _roh_udp = _STANDARDUDP if list(ports) == _STANDARDPORTS else []
    _udp_sauber = []
    for x in _roh_udp:
        try:
            nr = int(x)
        except (TypeError, ValueError):
            return False, f"kein UDP-Port: {str(x)[:20]}"
        if not (1 <= nr <= 65535):
            return False, f"UDP-Port ausserhalb 1..65535: {nr}"
        _udp_sauber.append(nr)
    udp_ports = sorted(set(_udp_sauber))
    if len(udp_ports) > MAX_PORTS:
        return False, f"{len(udp_ports)} UDP-Ports, erlaubt sind {MAX_PORTS}"
    job["udp_ports"] = udp_ports

    # Einzelpruefung aus der Geraeteseite. Die Ausnahme gilt NUR fuer

    # einen Auftrag mit genau einem Ziel und dem Kennzeichen "geraet:<ip>".
    einzeln = (str(job.get("gestartet_von") or "").startswith("geraet:")
               and len(ziele) == 1)
    if einzeln:
        z = ziele[0]
        if not ist_privat(z):
            return False, (f"{z} ist keine private Adresse - "
                           f"wir scannen nicht das Internet")
        import ipaddress as _ip
        a = _ip.ip_address(z)
        for n in DENY:
            if a in n:
                return False, f"{z} steht auf der Verbotsliste ({n})"
        # Zwei Wege.

        #
        #   im Inventar  -> Agentenweg: die Ports muessen aus den Funden
        #                   kommen (ein Port-Scan schliesst Ports, keine
        #                   Pakete)
        #   kein Agent   -> Scannerweg: die Erlaubnisliste gilt, und die
        #                   Ports duerfen die Standardliste sein
        #
        # Vorher galt nur der Agentenweg. Ein Rechner ohne Agent kam nie
        # bis nmap - gemessen an 192.0.2.55.
        if len(ports) > MAX_PORTS and not (
                len(ports) == 65535 and ports == list(range(1, 65536))):
            return False, f"{len(ports)} Ports, erlaubt sind {MAX_PORTS}"

        if _im_inventar(z):
            if not _ports_aus_funden(z, ports):
                return False, (f"Ports {ports} stammen nicht aus den offenen "
                               f"Funden von {z}")
            print(f"[t228] Einzelpruefung erlaubt: {z} (Inventar)", flush=True)
        else:
            erlaubt_liste, grund_liste = ziel_erlaubt(z)
            if not erlaubt_liste:
                return False, (f"{z} meldet keinen Agenten und steht nicht "
                               f"auf der Erlaubnisliste ({grund_liste})")
            # Ports: aus den Funden ODER die Standardliste.
            if not _ports_aus_funden(z, ports) and list(ports) != _STANDARDPORTS:
                return False, (f"Ports {ports} stammen weder aus den Funden "
                               f"von {z} noch sind es die Standardports")
            print(f"[t228] Einzelpruefung erlaubt: {z} (Erlaubnisliste, "
                  f"kein Agent)", flush=True)
    else:
        for z in ziele:
            if not ist_privat(z):
                return False, f"{z} ist keine private Adresse - wir scannen nicht das Internet"
            erlaubt, grund = ziel_erlaubt(z)
            if not erlaubt:
                return False, grund

    if rate < MIN_RATE or rate > MAX_RATE:
        return False, f"Rate {rate}, erlaubt {MIN_RATE}-{MAX_RATE}"
    if timeout < 1 or timeout > MAX_TIMEOUT:
        return False, f"Timeout {timeout}s, erlaubt 1-{MAX_TIMEOUT}"

    return True, ""


def nmap_aufruf(ziel, ports, tiefe, rate, timeout, udp=False):
    """Der Aufruf. Hart begrenzt - kein -p-, kein --script."""
    args = ["nmap", "-sU", "-sV"] if udp else ["nmap", "-sV"]
    if tiefe == "leicht":
        args.append("--version-light")
    elif tiefe == "gruendlich":
        args.append("--version-all")
        # OS-Erkennung nur bei "gruendlich". `-O` braucht root

        # (geteuid 0), nicht nur CAP_NET_RAW: als Benutzer bricht nmap mit
        # "OS detection (-O) requires root privileges" ab und der ganze
        # gruendliche Lauf scheitert. Der Scanner laeuft im Container als
        # eigener Benutzer -> dann ohne -O, der Rest bleibt.
        if not udp and getattr(os, "geteuid", lambda: 1)() == 0:
            args += ["-O", "--osscan-limit"]
    if len(ports) == 65535 and sorted(set(int(p) for p in ports)) == list(range(1, 65536)):
        port_arg = ["-p", "1-65535"]
    else:
        port_arg = ["-p", ",".join(str(p) for p in ports)]
    args += ["-T3", f"--max-rate", str(rate),
             "--host-timeout", f"{timeout}s"] + port_arg + ["-oX", "-", ziel]
    return args


def setze_job(job_id, doc):
    """Job-Dokument aktualisieren. Fehlt es (Aufraeumen, Loeschung), nicht sterben.

    A-2: Waehrend der Pruefung hat ein Aufraeumskript alle Jobs geloescht; der
    Scanner lief in einen NotFoundError und der Prozess endete (RestartCount 1).
    Ein geloeschter Auftrag ist kein Grund, den Dienst zu beenden.
    """
    try:
        client.update(index=JOB_INDEX, id=job_id, body={"doc": doc})
        return True
    except Exception as e:
        text = str(e)
        if "NotFoundError" in text or "document_missing" in text or "not_found" in text:
            protokoll(job_id, "Auftrag wurde geloescht - uebersprungen")
        else:
            protokoll(job_id, f"update fehlgeschlagen: {text[:100]}")
        return False


def setze_job_status(job_id, status, **felder):
    doc = {"status": status}
    doc.update(felder)
    return setze_job(job_id, doc)


def laeuft_bereits(job_id):
    """Ein Lauf zur Zeit. Zwei gleichzeitige nmap verfaelschen beide Ergebnisse."""
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 5,
            "query": {"bool": {"must": [
                {"term": {"status": "laeuft"}},
                {"bool": {"must_not": [{"term": {"job_id": job_id}}]}},
            ]}},
            "sort": [{"gestartet": "asc"}],
            "_source": ["job_id", "gestartet", "fortschritt"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def starte_job(job_id, job, seq=None, ter=None):
    # Ein-Lauf-Regel zuerst: nicht einreihen, sondern ablehnen.
    laufend = laeuft_bereits(job_id)
    if laufend:
        fortschritt = laufend.get("fortschritt") or {}
        seit = str(laufend.get("gestartet") or "?")[:19]
        text = (f"Es läuft bereits ein Scan ({laufend.get('job_id')}, "
                f"seit {seit}, {fortschritt.get('fertig', 0)}"
                f"/{fortschritt.get('gesamt', 0)} Zielen)")
        if _wiederkehrend(job):
            _verlege_wiederkehrend(job_id, job, text)
            protokoll(job_id, f"abgelehnt (wiederkehrend, neu geplant): {text}")
            return
        setze_job(job_id, {
            "status": "fehler", "fehler": text,
            # Ein Fehler ist kein Fortschritt.

            "fortschritt": {"fertig": 0,
                            "gesamt": len(job.get("ziele") or [1]),
                            "aktuell": None},
            "beendet": jetzt().isoformat()})
        protokoll(job_id, f"abgelehnt: {text}")
        return

    ok, grund = pruefe_auftrag(job)
    if not ok:
        setze_job(job_id, {
            "status": "fehler", "fehler": grund,
            "fortschritt": {"fertig": 0,
                            "gesamt": len(job.get("ziele") or [1]),
                            "aktuell": None},
            "beendet": jetzt().isoformat()})
        protokoll(job_id, f"abgelehnt: {grund}")
        return

    ziele = job["ziele"]
    ports = job["ports"]
    udp_ports = list(job.get("udp_ports") or [])
    udp_moeglich = bool(udp_ports)
    tiefe = job.get("tiefe") or "normal"
    rate = int(job.get("rate") or 200)
    timeout = int(job.get("timeout") or 120)

    # -12/13: UEBERNAHME BEDINGT. GEMESSEN - der Status wurde

    # ungeprueft auf "laeuft" gesetzt. Zwei Scanner (zwei Timer, ein
    # Neustart) konnten denselben Auftrag beide starten und sich die
    # Ergebnisse gegenseitig ueberschreiben.
    # Mit _seq_no/_primary_term gewinnt genau einer; der zweite bekommt
    # 409 und laesst ihn.
    _koerper = {"doc": {
        "status": "laeuft", "gestartet": jetzt().isoformat(),
        "fortschritt": {"fertig": 0, "gesamt": len(ziele), "aktuell": None},
        "log": [],
    }}
    try:
        if seq is not None:
            client.update(index=JOB_INDEX, id=job_id, body=_koerper,
                          if_seq_no=seq, if_primary_term=ter,
                          refresh=True)
        else:
            client.update(index=JOB_INDEX, id=job_id, body=_koerper)
    except Exception as e:
        txt = str(e)
        if "409" in txt or "Conflict" in txt:
            protokoll(job_id, "bereits von einem anderen Scanner "
                      "uebernommen (409) - uebersprungen")
            return
        raise

    ergebnisse = {}
    haertung_funde = {}
    log = []
    auffaellig = []
    # SSH-Abruf je Ziel (OS, Pakete, Mitigations -> Inventar).

    # Der Auftrag kann je Ziel einen `ssh`-Block tragen:
    #   job["ssh"] = {"10.0.20.19": {"user": "root", "port": 22,
    #                                 "key": "...", "root_ok": true}}
    # oder eine gemeinsame Angabe `ssh` fuer alle Ziele.
    ssh_ziele = job.get("ssh") or {}
    if isinstance(ssh_ziele, dict) and ssh_ziele.get("user"):
        ssh_ziele = {z: ssh_ziele for z in ziele}
    # das Kennwort steht NICHT im Auftrag, sondern in einer Datei

    # (Volume scan-secrets, 0600). Hier lesen und je Ziel einsetzen.
    ssh_secret_name = _ssh_secret_lesen(job)
    if ssh_secret_name:
        for _z, _cfg in list(ssh_ziele.items()):
            if isinstance(_cfg, dict) and not _cfg.get("pass"):
                _cfg["pass"] = ssh_secret_name
    ssh_docs = []
    # Ziel-IP -> Asset-Schluessel (IP -> MAC -> vorhandenes Asset

    # oder neu anlegen). Die Funde tragen den Asset-Schluessel, nicht die IP.
    asset_map = {}
    cves_aus_zuordnung = {}   # 
    abgebrochen = False
    # Ziele, deren nmap-Lauf im Timeout endete. Fuer die gibt es

    # keinen Beweis - weder fuer "offen" noch fuer "zu".
    ziele_mit_timeout = set()

    for i, ziel in enumerate(ziele):
        # Abbruch zwischen zwei Hosts pruefen - nmap wird nicht gekillt
        try:
            d = client.get(index=JOB_INDEX, id=job_id)["_source"]
            if d.get("abbrechen"):
                abgebrochen = True
                log.append(f"abgebrochen vor {ziel}")
                break
        except Exception as e:
            # Auftrag geloescht -> sauber beenden, nicht weiter scannen
            if "NotFoundError" in str(e) or "not_found" in str(e):
                protokoll(job_id, "Auftrag waehrend des Laufs geloescht - Ende")
                return
            pass

        client.update(index=JOB_INDEX, id=job_id, body={"doc": {
            "fortschritt": {"fertig": i, "gesamt": len(ziele), "aktuell": ziel}}})

        # SSH-Abruf vor dem nmap-Lauf? Nein: nach dem Scan, damit

        # ein SSH-Fehler den Scan nicht stoert. Der Block steht hinter
        # dem Erfolg-Zweig unten.
        args = nmap_aufruf(ziel, ports, tiefe, rate, timeout)
        protokoll(job_id, " ".join(args))
        try:
            r = subprocess.run(args, capture_output=True, text=True,
                               timeout=timeout + 60)
            # -3: GEMESSEN - returncode und stderr wurden nicht

            # angesehen. Ein nmap, das mit 1 endet oder dessen XML
            # leer bleibt, lieferte eine LEERE Liste - und der Auftrag
            # galt als "erfolgreich". Ein Lauf ohne Befund sah aus wie
            # ein sauberer Rechner.
            if r.returncode not in (0,) and not (r.stdout or "").strip():
                log.append(f"{ziel}: nmap Exit {r.returncode} ohne "
                           f"Ausgabe - kein Beweis, nicht ausmustern")
                ziele_mit_timeout.add(ziel)
                ergebnisse[ziel] = []
                continue
            timeouts = []
            _os_aus = []
            dienste = parse_nmap(r.stdout, ziel, melde_timeout=timeouts,
                                 os_aus=_os_aus)
            # -3: Leeres/kaputtes XML oder ein Lauf ohne <host>

            # (Geraet aus, "Host seems down") ist kein Ergebnis. parse_nmap
            # meldet dann nichts, und ohne diese Zeile waere das ein
            # "sauber" - ein ausgeschaltetes Geraet gaelte als geprueft
            # und seine Funde wuerden faelschlich geschlossen.
            if r.returncode != 0 or not nmap_ergebnis_gueltig(r.stdout):
                log.append(f"{ziel}: nmap lieferte kein gueltiges Ergebnis "
                           f"(Exit {r.returncode}, kein Host/XML) - kein "
                           f"Beweis, nicht ausmustern")
                ziele_mit_timeout.add(ziel)
                ergebnisse[ziel] = []
                continue
            # UDP nur beim Standardlauf und nur, wenn nmap -sU darf.
            # Scheitert der UDP-Teil (Rechte, Timeout), bleibt die
            # TCP-Aussage gueltig und der Lauf geht weiter.
            if udp_moeglich and not timeouts:
                try:
                    uargs = nmap_aufruf(ziel, udp_ports, tiefe, rate,
                                        timeout, udp=True)
                    protokoll(job_id, " ".join(uargs))
                    ur = subprocess.run(uargs, capture_output=True, text=True,
                                        timeout=timeout + 60)
                    if ur.returncode == 0 and nmap_ergebnis_gueltig(ur.stdout):
                        dienste.extend(parse_nmap(ur.stdout, ziel))
                    else:
                        _txt = ((ur.stderr or "") + " "
                                + (ur.stdout or "")).lower()
                        if any(w in _txt for w in ("root", "privileg",
                                                   "permitted", "cap_net_raw")):
                            udp_moeglich = False
                            log.append(f"{ziel}: UDP-Scan nicht erlaubt - "
                                       f"nur TCP geprueft")
                        else:
                            log.append(f"{ziel}: UDP-Scan ohne Ergebnis "
                                       f"(Exit {ur.returncode}) - nur TCP")
                except Exception as _ue:
                    udp_moeglich = False
                    log.append(f"{ziel}: UDP-Scan fehlgeschlagen "
                               f"({str(_ue)[:60]}) - nur TCP")
            ergebnisse[ziel] = dienste
            if not dienste and _hatte_vorher_dienste(ziel, job_id):
                # Das Geraet antwortet, liefert aber keinen Dienst mehr, obwohl
                # es zuletzt welche hatte. Kein Beweis fuer "alles zu": alte
                # Funde bleiben offen.
                auffaellig.append({"ziel": str(ziel),
                                   "hinweis": "Scanner evtl. blockiert"})
                ziele_mit_timeout.add(ziel)
                log.append(f"{ziel}: 0 Dienste, zuletzt welche - Scanner evtl. blockiert")
            # Asset fuer das Ziel aufloesen/anlegen (IP -> MAC ->

            # vorhandenes Asset; sonst neu mit ip/exposition/quellen.scanner).
            try:
                import asset_join
                asset_map[str(ziel)] = asset_join.asset_fuer_scan(
                    client, ziel, dienste=dienste,
                    os_text=(_os_aus[0] if _os_aus else ""))
            except Exception as _e:
                print(f"[t635] {ziel}: Asset-Join: {str(_e)[:80]}",
                      flush=True)
            # SSH-Inventar dieses Ziels (wenn der Auftrag SSH traegt).

            if ziel in ssh_ziele:
                try:
                    import ssh_inventar
                    _doc, _meldung = ssh_inventar.hole_inventar(
                        client, ziel, ssh_ziele[ziel])
                    if _doc:
                        ssh_docs.append(_doc)
                        protokoll(job_id,
                                  f"SSH {ziel}: {_meldung}")
                    else:
                        protokoll(job_id,
                                  f"SSH {ziel}: {_meldung}")
                except Exception as _e:
                    print(f"[ssh] {ziel}: {str(_e)[:80]}", flush=True)
                    protokoll(job_id, f"SSH {ziel}: Fehler {str(_e)[:60]}")
            # SSH/TLS-Algorithmen dieses Ziels pruefen (eng).

            try:
                _hscan = haertung_scan(ziel, dienste)
                if _hscan:
                    haertung_funde.setdefault(ziel, []).extend(_hscan)
            except Exception as _e:
                print(f"[haertung] {ziel}: {str(_e)[:60]}", flush=True)
            if timeouts:
                # der Host wurde im Timeout verworfen. Dann kann man

                # aus den Ports nichts schliessen - auch nicht "zu".
                log.append(f"{ziel}: TIMEOUT - kein Beweis, nicht ausmustern")
                ziele_mit_timeout.add(ziel)
            else:
                log.append(f"{ziel}: {len(dienste)} Dienste")
        except subprocess.TimeoutExpired:
            # -4: GEMESSEN - das Ziel wurde verworfen, aber NICHT

            # in `ziele_mit_timeout` aufgenommen. Spaeter stand die
            # volle Portliste in ports_je_ziel, und ein alter Befund
            # galt als behoben - obwohl niemand etwas geprueft hatte.
            log.append(f"{ziel}: TIMEOUT - kein Beweis, nicht ausmustern")
            ziele_mit_timeout.add(ziel)
            ergebnisse[ziel] = []
        except Exception as e:
            # -5: dasselbe fuer jeden anderen Fehler. Ein Nmap,

            # das abbricht, ist kein Beleg fuer "Port zu".
            log.append(f"{ziel}: {str(e)[:80]} - kein Beweis, "
                       f"nicht ausmustern")
            ziele_mit_timeout.add(ziel)
            ergebnisse[ziel] = []

    alle_dienste = [d for liste in ergebnisse.values() for d in liste]

    # Der Abschluss wandert NACH die CVE-Zuordnung. Vorher gibt es

    # keine Funde, und `funde: []` waere eine Luege fuer einen Lauf, der
    # spaeter Treffer hat. Merken, was hineingehoert - geschrieben wird
    # unten, wenn die Zuordnung durch ist.
    _ende = jetzt()
    try:
        _start = datetime.fromisoformat(
            str(job.get("gestartet") or job.get("zeitpunkt")).replace("Z", "+00:00"))
        _dauer = max(0, int(round((_ende - _start).total_seconds())))
    except Exception:
        _dauer = None
    abschluss = {
        "status": ("abgebrochen" if abgebrochen
                   else ("auffaellig" if auffaellig else "fertig")),
        "beendet": _ende.isoformat(),
        "dauer_s": _dauer,
        "auffaellig": auffaellig,
        "hinweise": (["Scanner evtl. blockiert"] if auffaellig else []),
        "fortschritt": {"fertig": len(ergebnisse), "gesamt": len(ziele),
                        "aktuell": None},
        "ergebnis": {"dienste": len(alle_dienste), "cves": 0, "kev": 0},
        "ergebnisse": ergebnisse,
        # Rest 3: nur die nmap-Zeilen. Die `protokoll()`-Zeilen kommen

        # beim Schreiben dazu - sie entstehen zum Teil erst danach
        # (Zuordnung, Dedupe, t39, Funde).
        "log": list(log),
    }

    # Dienste in ndr-vulns ablegen (noch ohne CVE - das ist Stufe 2)
    schreibe_dienste(ergebnisse)

    # Nach dem Scan die CVE-Zuordnung anstossen.

    # Ohne diesen Aufruf ist die Zuordnung ein Werkzeug im Regal: Sie rechnet
    # richtig, aber niemand ruft sie. Ein NVD-Ausfall darf den Scan nicht
    # scheitern lassen - Fehler werden protokolliert, der Scan gilt als fertig.
    if os.getenv("VULN_AUTO", "true").strip().lower() not in ("0", "false", "no"):
        try:
            import zuordnung
            zuordnung.client = client
            # die Dienste dieses Laufs durchreichen. Ohne das liest

            # `zuordnen()` den Index, in den seit niemand mehr schreibt.

            # GEMESSEN - die Zuordnung fragt NVD je Dienst ab und

            # braucht Minuten. Der Waechter sah nur "gestartet" und
            # erklaerte einen laufenden Auftrag nach 420 s fuer verwaist
            # ("422s > 420s erwartet"). Lebenszeichen setzen.
            setze_job(job_id, {"herzschlag": jetzt().isoformat()})
            res_z = zuordnung.zuordnen(
                client, dienste_liste=zuordnung.dienste_aus_ergebnis(ergebnisse))
            setze_job(job_id, {"herzschlag": jetzt().isoformat()})
            # die Treffer merken. `_t39_scan_befunde()` braucht sie

            # VOR dem Index - der Dedupe loescht die Einzel-Dokumente aus
            # `ndr-vulns`, und `_cves_aus_dem_lauf()` faende danach nichts.
            cves_aus_zuordnung = res_z.get("treffer") or {}
            protokoll(job_id,
                      f"Zuordnung: {res_z.get('dokumente', 0)} CVE-Dokumente, "
                      f"{res_z.get('cves', 0)} CVEs")
        except Exception as e:
            protokoll(job_id, f"Zuordnung fehlgeschlagen: {str(e)[:120]}")

        # Befund 2: die Zuordnung legt ein CVE-Einzeldokument je

        # (Dienst, CVE) an. Der Dedupe fasst sie zu EINEM Dienst-Dokument
        # zusammen. Ohne diesen Aufruf steht der Dienst zweimal in der
        # Tabelle: einmal als Inventar, einmal als Schwachstelle.
        # Gemessen 14.11.: 192.0.2.80|22|tcp UND 192.0.2.80|22|CVE-...
        # Fehler hier duerfen den Scan nicht scheitern lassen.
        if os.getenv("DEDUPE_AUTO", "true").strip().lower() not in ("0", "false", "no"):
            try:
                import dedupe
                dedupe.client = client
                n_dienste, n_weg = dedupe.konsolidiere(client)
                protokoll(job_id, f"Dedupe: {n_dienste} Dienst-Dokumente, "
                                  f"{n_weg} CVE-Einzeldokumente entfernt")
            except Exception as e:
                protokoll(job_id, f"Dedupe fehlgeschlagen: {str(e)[:120]}")

    # Funde je Ziel aus diesem Lauf. Nach der Zuordnung, damit die

    # CVEs schon in ndr-vulns stehen. `seit` ist der Lauf-Start - aeltere
    # Treffer gehoeren nicht in diesen Lauf.
    if _funde is not None:
        try:
            _ids_funde = list(ergebnisse.keys())
            for _z in ergebnisse:
                _aid = str((asset_map or {}).get(str(_z)) or "")
                if _aid and _aid not in _ids_funde:
                    _ids_funde.append(_aid)
            gesammelt = _funde.sammle_funde(
                client, _ids_funde,
                seit=_lauf_start(client, job_id))
            abschluss["funde"] = gesammelt
            # Reste 2+3: `t39` gibt seine Befunde zurueck. Sie gehoeren

            # in `funde` - sonst sagt die Lauf-Seite 0, waehrend der Index
            # drei hat. Und die Zeile gehoert ins Protokoll, damit die Seite
            # zeigt, was passiert ist.
            # die Portliste des Laufs je Ziel mitgeben. Aus dem Job,

            # nicht aus `ergebnisse` - dort stehen nur die offenen Dienste.
            ports_je_ziel = {}
            for z in (ziele or []):
                if z in ziele_mit_timeout:
                    # kein Beweis -> keine Portliste -> keine

                    # Ausmusterung fuer dieses Ziel.
                    continue
                ports_je_ziel[str(z)] = list(ports or [])
            t39_befunde, t39_zeile = _t39_scan_befunde(
                ergebnisse, abschluss.get("beendet") or jetzt().isoformat(),
                ports_je_ziel=ports_je_ziel, scan_id=str(job_id),
                cves_aus_lauf=cves_aus_zuordnung, asset_map=asset_map)
            if t39_zeile:
                protokoll(job_id, t39_zeile.replace("[t39] ", ""))
            # Haertungsfunde (SSH/TLS) in dieselbe Liste.

            if haertung_funde:
                for _z, _hs in haertung_funde.items():
                    for _b in _hs:
                        _eintrag = {
                            "cve": _b.get("cve"), "cvss": _b.get("cvss"),
                            "kev": False, "port": None,
                            "produkt": _b.get("paket"),
                            "version": "",
                            "dienst": "haertung",
                            "belegt_durch": "haertung",
                        }
                        _liste = abschluss["funde"].setdefault(str(_z), [])
                        if not any(f.get("cve") == _eintrag["cve"]
                                   for f in _liste):
                            _liste.append(_eintrag)
                protokoll(job_id, "haertung: "
                          + str(sum(len(v) for v in haertung_funde.values()))
                          + " Fund(e)")
            if t39_befunde:
                for b in t39_befunde:
                    ip = str(b.get("asset_id") or "")
                    eintrag = {
                        "cve": b.get("cve"),
                        # -14: GEMESSEN - hier stand EPSS im CVSS-Feld.

                        # Jeder Laufbefund hatte damit einen CVSS-Wert von
                        # 0.0x statt 0..10, und die Anzeige log.
                        "cvss": b.get("cvss"),
                        "kev": b.get("kev"),
                        "port": b.get("port"),
                        "produkt": b.get("produkt"),
                        "version": b.get("version"),
                        "dienst": b.get("dienst"),
                        "belegt_durch": b.get("belegt_durch"),
                    }
                    funde_liste = abschluss["funde"].setdefault(ip, [])
                    # Kein Doppel: derselbe Port + dieselbe CVE nur einmal.
                    schluessel = (eintrag.get("cve"), eintrag.get("port"))
                    if not any((f.get("cve"), f.get("port")) == schluessel
                               for f in funde_liste):
                        funde_liste.append(eintrag)
                neu_gesamt = sum(len(v) for v in abschluss["funde"].values())
                abschluss["ergebnis"] = {
                    "dienste": len(alle_dienste),
                    "cves": sum(1 for v in abschluss["funde"].values()
                                for f in v if f.get("cve")),
                    "kev": sum(1 for v in abschluss["funde"].values()
                               for f in v if f.get("kev") is True),
                    "befunde": neu_gesamt,
                }
                protokoll(job_id, "funde: " + str(neu_gesamt) + " Eintraege "
                                 "in " + str(len(abschluss["funde"])) +
                                 " Ziel(en)")
            _funde_vereinheitlichen(abschluss, ergebnisse, asset_map)
            # -16: Die Protokollzeile zaehlte nur, was VOR t39 da

            # war. Sie nennt jetzt die Summe des Laufs.
            n_funde = sum(len(v) for v in abschluss["funde"].values())
            mit = sum(1 for v in abschluss["funde"].values() if v)
            protokoll(job_id, "Funde: " + str(n_funde) + " in " + str(mit) +
                      " von " + str(len(abschluss["funde"])) + " Zielen")
            # Die Zahl im Kopf ehrlich nachziehen - vorher stand dort 0,
            # weil sie vor der Zuordnung berechnet wurde.
            # `cves` zaehlt nur Eintraege MIT CVE. Ein Dienst ohne

            # CVE ist ein Befund (`befunde`), aber keine CVE - sonst steht
            # im Kopf "1 CVE", und die Tabelle zeigt drei Striche.
            # -15: GEMESSEN - dieser Block ueberschrieb das

            # `ergebnis`, das eben mit den t39-Befunden gebaut wurde.
            # `n_funde` kommt aus `gesammelt` OHNE t39: die Scanbefunde
            # fielen aus den Zaehlern, und der Kopf zeigte zu wenig.
            # Jetzt aus `abschluss["funde"]` - dort stehen beide.
            abschluss["ergebnis"] = {
                "dienste": len(alle_dienste),
                "cves": sum(1 for v in abschluss["funde"].values()
                            for f in v if f.get("cve")),
                "befunde": sum(len(v) for v in
                               abschluss["funde"].values()),
                "kev": sum(1 for v in abschluss["funde"].values()
                           for f in v if f.get("kev") is True),
            }
        except Exception as e:
            protokoll(job_id, "Funde nicht ermittelt: " + str(e)[:110])
            # Regel 3: lieber leere Listen als ein fehlendes Feld.
            abschluss["funde"] = _funde.leere_funde(list(ergebnisse.keys()))

    try:
        # Rest 3: erst hier alles zusammenbauen - jetzt ist der Lauf

        # durch und `protokoll()` hat alle Zeilen gesammelt.
        abschluss["log"] = (list(abschluss.get("log") or [])
                            + protokoll_stand(job_id))[-MAX_LOG:]
        client.update(index=JOB_INDEX, id=job_id, body={"doc": abschluss})
    except Exception as e:
        protokoll(job_id, "Abschluss: " + str(e)[:100])

    # Schwachstellen-Zusammenfassung ins Asset-Dokument.

    # Nur Zahlen - die CVE-Liste bleibt in ndr-vulns.
    try:
        _t32_schwachstellen()
    except Exception as e:
        protokoll(job_id, f"Asset-Abschnitt fehlgeschlagen: {str(e)[:100]}")

    protokoll(job_id, f"{'abgebrochen' if abgebrochen else 'fertig'}: "
                      f"{len(ergebnisse)}/{len(ziele)} Ziele, "
                      f"{len(alle_dienste)} Dienste")

    # taktende Laeufe. Traegt der Auftrag `takt_s` (z. B. 86400

    # fuer taeglich), legt der Scanner hier den Folgelauf an. Der neue
    # Auftrag traegt dieselben Ziele/Ports/SSH-Daten und `naechstes` ist
    # die faellige Zeit. Ein abgebrochener Lauf erzeugt keinen Folgelauf.
    if not abgebrochen:
        try:
            _plane_folgelauf(job_id, job)
        except Exception as e:
            protokoll(job_id, f"Folgelauf: {str(e)[:100]}")
    # das Kennwort lebt nur fuer diesen Lauf (und den Folgelauf).

    _ssh_secret_loeschen(job)


SCAN_SECRETS_DIR = os.getenv("SCAN_SECRETS_DIR", "/app/secrets")


def _ssh_secret_lesen(job):
    """: `ssh_secret` aus dem Auftrag lesen -> Kennwort oder None."""

    name = str(job.get("ssh_secret") or "").strip()
    if not name or "/" in name or ".." in name:
        return None
    pfad = os.path.join(SCAN_SECRETS_DIR, name)
    try:
        with open(pfad, encoding="utf-8") as f:
            return (json.load(f) or {}).get("pass") or None
    except (OSError, ValueError) as e:
        print(f"[ssh] Secret {name}: {str(e)[:60]}", flush=True)
        return None


def _ssh_secret_schreiben(jid, kennwort):
    """: Kennwort fuer einen Folgelauf wieder ablegen (0600)."""

    name = f"ssh-{jid}.json"
    pfad = os.path.join(SCAN_SECRETS_DIR, name)
    try:
        os.makedirs(SCAN_SECRETS_DIR, mode=0o700, exist_ok=True)
        fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"pass": kennwort}, f)
        return name
    except OSError as e:
        print(f"[t629] {pfad}: {str(e)[:60]}", flush=True)
        return None


def _ssh_secret_loeschen(job):
    """: Secret-Datei nach dem Lauf entfernen."""

    name = str(job.get("ssh_secret") or "").strip()
    if not name or "/" in name or ".." in name:
        return
    try:
        os.remove(os.path.join(SCAN_SECRETS_DIR, name))
        print(f"[t629] Secret {name} geloescht", flush=True)
    except OSError:
        pass


def _geplante_zeit(job):
    """T-xxx: der wirksame Takt-Anker eines Auftrags als datetime.

    Ein verschobener Auftrag traegt `takt_anker` (seinen urspruenglichen
    Termin), damit ein kurzes Warten den Rhythmus nicht verschiebt. Sonst
    gilt `naechstes` (der Termin dieses Laufs), danach die Anlagezeit.
    """
    for feld in ("takt_anker", "naechstes", "zeitpunkt", "gestartet"):
        roh = (job or {}).get(feld)
        if not roh:
            continue
        try:
            d = datetime.fromisoformat(str(roh).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d
        except (TypeError, ValueError):
            continue
    return None


def _naechster_takt(job, takt, ref):
    """T-xxx: naechster Takttermin ab dem Anker, nicht ab Lauf-Ende.

    Ein taeglicher Scan, der 20 Minuten laeuft, ist morgen wieder zur
    selben Uhrzeit faellig - nicht 20 Minuten spaeter. Liegt der berechnete
    Termin schon in der Vergangenheit (langer Ausfall), wird in ganzen
    Takten weitergesprungen.
    """
    from datetime import timedelta
    anker = _geplante_zeit(job)
    if anker is None:
        return ref + timedelta(seconds=takt)
    naechstes = anker + timedelta(seconds=takt)
    if naechstes <= ref:
        fehlt = (ref - naechstes).total_seconds()
        schritte = int(fehlt // takt) + 1
        naechstes += timedelta(seconds=schritte * takt)
    return naechstes


def _plane_folgelauf(job_id, job):
    """: Folgelauf nach `takt_s` anlegen (wiederkehrender Scan).


    GEMESSEN - ein Scan war ein einmaliges Dokument in ndr-scan-jobs;
    niemand hat ihn wiederholt. Mit `takt_s` > 0 erzeugt der Scanner nach
    dem Lauf einen neuen Auftrag, faellig `naechstes` = naechster Takt.
    Die Oberflaeche zeigt „zuletzt / naechstes Mal".
    """
    try:
        takt = int(job.get("takt_s") or 0)
    except (TypeError, ValueError):
        takt = 0
    if takt <= 0:
        return
    from datetime import timedelta
    _jetzt = jetzt()
    naechstes = _naechster_takt(job, takt, _jetzt)
    folge = {
        "job_id": "scan-" + __import__("uuid").uuid4().hex[:10],
        "gestartet_von": job.get("gestartet_von") or "takt",
        "zeitpunkt": _jetzt.isoformat(),
        "naechstes": naechstes.isoformat(),
        "takt_s": takt,
        "ziele": list(job.get("ziele") or []),
        "ports": list(job.get("ports") or []),
        "ports_alle": bool(job.get("ports_alle")),
        "tiefe": job.get("tiefe") or "leicht",
        "rate": job.get("rate") or 200,
        "timeout": job.get("timeout") or 120,
        "iot_ok": bool(job.get("iot_ok")),
        "ssh": job.get("ssh") or {},
        "status": "geplant",
        "fortschritt": {"fertig": 0, "gesamt": len(job.get("ziele") or []),
                        "aktuell": None},
        "dauer_s": None, "fehler": [], "ergebnis": {},
        "abbrechen": False,
        "folge_von": job_id,
    }
    # Kennwort fuer den Folgelauf wieder als eigene Datei ablegen

    # (der Auftrag selbst traegt es nie).
    _pw = _ssh_secret_lesen(job)
    if _pw:
        _sn = _ssh_secret_schreiben(folge["job_id"], _pw)
        if _sn:
            folge["ssh_secret"] = _sn
    client.index(index=JOB_INDEX, id=folge["job_id"], body=folge, refresh=True)
    print(f"[t623] Folgelauf {folge['job_id']} in {takt}s "
          f"(nach {job_id})", flush=True)


def _wiederkehrend(job):
    """Traegt der Auftrag einen Takt?"""
    try:
        return int((job or {}).get("takt_s") or 0) > 0
    except (TypeError, ValueError):
        return False


def _verlege_wiederkehrend(job_id, job, grund):
    """Wiederkehrenden Auftrag nach Ablehnung neu planen statt zu beenden.

    Zwei gleichzeitig faellige Takte: Der erste laeuft, der zweite wuerde
    abgelehnt. Ohne neuen Termin waere seine Kette zu Ende; mit `+takt`
    verpasste er einen ganzen Tag (zwei taegliche Scans liefen nur noch
    jeden zweiten Tag). Jetzt wartet er kurz und behaelt in `takt_anker`
    seinen urspruenglichen Termin - der Folgelauf setzt den Rhythmus fort.
    """
    from datetime import timedelta
    try:
        takt = int(job.get("takt_s") or 0)
    except (TypeError, ValueError):
        takt = 0
    if takt <= 0:
        return False
    _jetzt = jetzt()
    anker = job.get("takt_anker") or job.get("naechstes")
    if not anker:
        # Ohne urspruenglichen Termin: den naechsten Takt ab jetzt nehmen.
        anker_n = _jetzt + timedelta(seconds=takt)
    else:
        anker_n = anker
    warte = min(int(takt), 60)
    if warte < 1:
        warte = 1
    doc = {
        "status": "geplant",
        "naechstes": (_jetzt + timedelta(seconds=warte)).isoformat(),
        "zeitpunkt": _jetzt.isoformat(),
    }
    if anker_n:
        doc["takt_anker"] = (anker_n.isoformat()
                             if hasattr(anker_n, "isoformat") else anker_n)
    if grund:
        doc["fehler"] = grund
    return setze_job(job_id, doc)


def nmap_ergebnis_gueltig(xml_text):
    """Nur lesbares XML mit einem wirklich geprueften Host ist ein Beweis.

    Kein XML / Parse-Fehler / kein <host> / nur status=down oder timedout
    heisst: nicht geprueft. Ein solches Ziel darf keine Funde schliessen.
    Ein Host mit status=up und 0 offenen Ports ist dagegen ein gueltiges
    Ergebnis (dann ist wirklich nichts offen).
    """
    if not (xml_text or "").strip():
        return False
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return False
    hosts = root.findall("host")
    if not hosts:
        return False
    for host in hosts:
        if str(host.get("timedout") or "").lower() == "true":
            continue
        st = host.find("status")
        if st is None:
            # Minimales/selbstgebautes XML ohne Status: nur mit Ports/OS
            # ist ueberhaupt ein Ergebnis vorhanden.
            if (host.find("ports") is not None
                    or host.find("os") is not None):
                return True
            continue
        if str(st.get("state") or "").lower() == "up":
            return True
    return False


def parse_nmap(xml_text, ziel, melde_timeout=None, os_aus=None):
    """nmap-XML -> Liste von Diensten.

    `melde_timeout` ist eine Liste: wird der Host im Timeout abgebrochen,
    bekommt sie einen Eintrag. Ein Timeout ist KEIN Beweis, dass ein Port
    zu ist - nmap hat ihn womoeglich nie fertig geprueft. Gemessen 19.11.:
    Port 9200 (OpenSearch) laesst `-sV` haengen, dann wirft
    `--host-timeout` den ganzen Host weg, und alle anderen Ports sind auch
    verschwunden.
    """
    out = []
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return out
    for host in root.findall("host"):
        # Die naheliegende Pruefung (Liste nicht leer) waere falsch:
        # eine LEERE Liste ist falsy, also
        # wuerde nie etwas angehaengt. Der Aufrufer uebergibt immer eine
        # frische Liste - geprueft wird nur, ob er ueberhaupt eine wollte.
        if (str(host.get("timedout")).lower() == "true"
                and melde_timeout is not None):
            melde_timeout.append(ziel)
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else ziel
        # OS aus der nmap-OS-Erkennung (-O, nur Tiefe gruendlich).

        if os_aus is not None:
            os_el = host.find("os")
            if os_el is not None:
                om = os_el.find("osmatch")
                if om is not None and om.get("name"):
                    os_aus.append(str(om.get("name"))[:120])
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            dienst = {
                "ip": ip,
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": "open",
                "name": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                # T-xxx: nmap meldet HTTPS auf Port 443 oft als name=http
                # mit tunnel=ssl. Fuer die TLS-Pruefung zaehlt der Tunnel.
                "tunnel": svc.get("tunnel") if svc is not None else None,
                # nmap-XML sagt, ob der Dienst wirklich geantwortet hat
                # (probed) oder nur aus der Porttabelle geraten wurde (table).
                "method": svc.get("method") if svc is not None else None,
                "cpe": None,
            }
            if svc is not None:
                cpe = svc.find("cpe")
                if cpe is not None:
                    dienst["cpe"] = cpe.text
            out.append(dienst)
    return out


def _match_text(d):
    """Was wissen wir ueber diesen Dienst - und was noch nicht?

    Hermes' Befund 4: "zuordenbar" hiess hier nur "CPE und Version da".
    Das klingt nach "der Abgleich hat etwas gefunden" - dabei hat er noch
    gar nicht gelaufen. Nach dem Scan heisst es deshalb:

      keine Version   -> "keine Version"      (Abgleich unmoeglich)
      keine CPE       -> "kein CPE"           (Produkt nicht erkannt)
      CPE + Version   -> "Abgleich offen"     (laeuft in der Zuordnung)

    Danach setzt die Zuordnung "N CVEs" oder "kein KEV-Treffer". Nur wenn
    sie gar nicht laeuft, bleibt "Abgleich offen" stehen - und dann sieht
    man wenigstens, dass hier noch etwas fehlt.
    """
    cpe = d.get("cpe")
    version = d.get("version")
    if not version:
        return "keine Version"
    if not cpe:
        return "kein CPE"
    return "Abgleich offen"


def _t32_schwachstellen():
    """: Zahlen je Asset in ndr-assets.


    Gemessen: die Oberflaeche baute diese Zahlen bei jedem Aufruf aus vier
    Indizes zusammen - vier Abfragen, vier Zeitpunkte, vier Moeglichkeiten,
    dass es nicht zusammenpasst.

    Ein Dokument je Dienst (nach dem Dedupe), also je Asset zusammenfassen.
    """
    from datetime import datetime, timezone
    from collections import defaultdict

    # -17: GEMESSEN - size 500 ohne Pagination. Bei mehr Diensten

    # fehlten Assets im Abschnitt, und sie bekamen kein offen=0.
    _alle = seiten.blaettern(client, VULN_INDEX, {
        "query": {"term": {"quelle": "scan"}},
        "_source": ["asset_id", "cves", "kev_count", "punkte"],
    })
    r = {"hits": {"hits": [{"_source": d} for d in _alle]}}
    je_asset = defaultdict(lambda: {"offen": 0, "kritisch": 0, "kev": 0})
    for h in r["hits"]["hits"]:
        s = h["_source"]
        a = s.get("asset_id")
        if not a:
            continue
        for c in (s.get("cves") or []):
            je_asset[a]["offen"] += 1
            if c.get("kev"):
                je_asset[a]["kev"] += 1
            cvss = c.get("cvss") or 0
            if cvss >= 9.0:
                je_asset[a]["kritisch"] += 1

    jetzt = datetime.now(timezone.utc).isoformat()
    # GEMESSEN - ein Update auf ein fehlendes ndr-assets-Dokument

    # lief ins Leere (except schluckte es): keine Anlage, keine Meldung.
    # Jetzt: fehlt das Dokument, wird das Asset angelegt (IP -> MAC ->
    # vorhandenes Asset oder neu) und das Update wiederholt; scheitert
    # auch das, gibt es eine laute Logzeile.
    import asset_join as _aj
    for asset, z in je_asset.items():
        try:
            _da = client.exists(index="ndr-assets", id=asset)
        except Exception:
            _da = True
        if not _da:
            _neu = None
            try:
                _neu = _aj.asset_fuer_scan(client, str(asset))
            except Exception as e:
                print(f"[t635] {asset}: Asset-Anlage: {str(e)[:80]}",
                      flush=True)
            if _neu and _neu != asset:
                # MAC-Asset gefunden: die Funde auf dessen Schluessel
                # umschreiben, statt ein zweites Geraet zu erzeugen.
                try:
                    client.update_by_query(index=SCHWACH, body={
                        "query": {"term": {"asset_id": str(asset)}},
                        "script": {"source": "ctx._source.asset_id = params.n; "
                                             "ctx._source.asset_id_alt = params.a;",
                                   "lang": "painless",
                                   "params": {"n": _neu, "a": str(asset)}}},
                        refresh=False)
                    print(f"[t635] {asset} -> {_neu}: Funde umgeschrieben",
                          flush=True)
                    for k in list(je_asset):
                        if str(k) == str(asset):
                            je_asset[_neu] = je_asset.pop(k)
                    asset = _neu
                except Exception as e:
                    print(f"[t635] {asset} umschreiben: {str(e)[:80]}",
                          flush=True)
            elif not _neu:
                print(f"[t635] {asset}: kein Asset und keine Anlage - "
                      f"Schwachstellen-Abschnitt verworfen", flush=True)
                continue
        try:
            client.update(index="ndr-assets", id=asset, body={
                "script": {
                    "source": """
                        if (ctx._source.schwachstellen == null) {
                          ctx._source.schwachstellen = [:];
                        }
                        ctx._source.schwachstellen.offen = params.o;
                        ctx._source.schwachstellen.kritisch = params.k;
                        ctx._source.schwachstellen.kev = params.v;
                        ctx._source.schwachstellen.letzter_scan = params.t;
                        if (ctx._source.quellen == null) { ctx._source.quellen = [:]; }
                        ctx._source.quellen.scanner = params.t;
                    """,
                    "lang": "painless",
                    "params": {"o": z["offen"], "k": z["kritisch"],
                               "v": z["kev"], "t": jetzt},
                },
            }, refresh=False)
        except Exception as e:
            # laute Logzeile - ein stilles except hiess: kein

            # Abschnitt am Asset und niemand wusste es.
            print(f"[t635] schwachstellen {asset}: {str(e)[:90]}", flush=True)
    print(f"[t32] schwachstellen an {len(je_asset)} Assets", flush=True)



def _cves_aus_dem_lauf(ergebnisse, asset_map=None):
    """{(ziel, port): [cve, ...]} aus den Zuordnungsdokumenten dieses Laufs.

    Filter ist das Ziel und der Port - beides kommt aus `ergebnisse`, also
    aus dem, was nmap gerade gesehen hat. Ein Dokument von gestern mit
    derselben CVE am selben Port gehoert dazu; eines von einem anderen
    Geraet nicht. `asset_map` ergaenzt die aufgeloesten MAC/UUID-Schluessel.
    """
    aus = {}
    if not ergebnisse:
        return aus
    ziele = [str(z) for z in ergebnisse]
    if asset_map:
        for z in ergebnisse:
            aid = str(asset_map.get(str(z)) or "")
            if aid and aid not in ziele:
                ziele.append(aid)
    try:
        # -20: GEMESSEN - size 2000 ohne Pagination. Bei vielen

        # Zielen fehlten CVEs im Laufbefund.
        _alle = seiten.blaettern(client, VULN_INDEX, {
            "query": {"bool": {"must": [
                {"terms": {"asset_id": ziele}},
                {"exists": {"field": "cve"}}]}},
            "_source": ["asset_id", "port", "cve", "kev", "epss",
                        "punkte", "beschreibung"]})
        r = {"hits": {"hits": [{"_source": d} for d in _alle]}}
    except Exception as e:
        print("[t39] CVE-Abruf: " + str(e)[:90], flush=True)
        return aus
    for h in r.get("hits", {}).get("hits", []):
        d = h.get("_source") or {}
        if not d.get("cve"):
            continue
        schluessel = (str(d.get("asset_id")), d.get("port"))
        aus.setdefault(schluessel, []).append({
            "cve": d["cve"], "kev": d.get("kev"), "epss": d.get("epss"),
            "punkte": d.get("punkte"),
            "beschreibung": d.get("beschreibung")})
    return aus


def haertung_scan(ziel, dienste):
    """: SSH- und TLS-Algorithmen EINES Ziels pruefen.


    Nur bei offenem Port 22 (ssh2-enum-algos) und bei Ports, die nmap als
    ssl/https erkannt hat (ssl-enum-ciphers). Eng begrenzt: ein Skript je
    Port, nur die Allowlist aus haertung_scan.ERLAUBT.
    Gibt Liste von Funden (Art haertung) zurueck.
    """
    try:
        import haertung_scan as hs
    except Exception as e:
        print(f"[haertung] Modul fehlt: {str(e)[:60]}", flush=True)
        return []
    ssh_ports = [d for d in (dienste or [])
                 if str(d.get("port")) == "22" or
                 str(d.get("name") or d.get("service") or "").lower() == "ssh"]
    tls_ports = [d for d in (dienste or [])
                 if str(d.get("tunnel") or "").lower() == "ssl"
                 or str(d.get("name") or d.get("service") or "").lower() in
                 ("https", "ssl", "https-alt", "ssl/http", "tls")]
    ssh_bef, tls_bef = [], []
    for d in ssh_ports[:1]:
        argv, grund = hs.nmap_aufruf(ziel, 22, "ssh2-enum-algos")
        if argv:
            try:
                r = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=60)
                ssh_bef += hs.ssh_schwach(r.stdout or "")
            except Exception as e:
                print(f"[haertung] {ziel}: ssh2-enum-algos: {str(e)[:60]}",
                      flush=True)
    for d in tls_ports[:3]:
        port = int(d.get("port") or 0)
        if not port:
            continue
        argv, grund = hs.nmap_aufruf(ziel, port, "ssl-enum-ciphers")
        if argv:
            try:
                r = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=60)
                tls_bef += hs.tls_alt(r.stdout or "")
            except Exception as e:
                print(f"[haertung] {ziel}: ssl-enum-ciphers: {str(e)[:60]}",
                      flush=True)
    if not (ssh_bef or tls_bef):
        return []
    return hs.als_funde(ziel, ssh_bef, tls_bef)


def _hatte_vorher_dienste(ziel, job_id):
    """Hatte dieses Ziel in einem frueheren Lauf bereits offene Dienste?"""
    try:
        r = client.search(index="ndr-assets", body={
            "size": 100,
            "query": {"bool": {"should": [
                {"term": {"ip": str(ziel)}},
                {"term": {"asset_key": str(ziel)}},
                {"term": {"mac": str(ziel)}},
            ], "minimum_should_match": 1}},
            "_source": ["exposition", "ip", "mac"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            if ((s.get("exposition") or {}).get("dienste")):
                return True
    except Exception:
        pass
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 20, "sort": [{"zeitpunkt": "desc"}],
            "query": {"term": {"ziele": str(ziel)}},
            "_source": ["job_id", "ziele", "ergebnisse"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            if str(h.get("_id") or s.get("job_id") or "") == str(job_id):
                continue
            for liste in (s.get("ergebnisse") or {}).values():
                if any(str(d.get("state") or "open").lower() == "open"
                       for d in (liste or [])):
                    return True
    except Exception:
        pass
    return False


def _funde_vereinheitlichen(abschluss, ergebnisse, asset_map):
    """Nur EINE Kennung je Ziel im `funde`-Feld.

    Der Scanner schreibt Funde teilweise unter der IP, teilweise unter
    dem Asset-Schluessel (MAC). Fuer die Anzeige werden alle bekannten
    Kennungen eines Ziels auf genau einen Schluessel (Asset-ID, sonst IP)
    abgebildet und doppelte Eintraege entfernt.
    """
    tabelle = abschluss.get("funde")
    if not isinstance(tabelle, dict):
        return
    canon = {}
    for z in (ergebnisse or {}):
        canon[str(z)] = str((asset_map or {}).get(str(z)) or z)
    # Rueckweg: jeder Schluessel zeigt auf die kanonische Kennung.
    ziel_von = {}
    for z, aid in canon.items():
        ziel_von[str(z)] = aid
        ziel_von[str(aid)] = aid
    neu = {}
    for k, liste in tabelle.items():
        k = str(k)
        ziel = ziel_von.get(k, k)
        if ziel in ziel_von:
            ziel = ziel_von[ziel]
        bucket = neu.setdefault(ziel, [])
        for f in (liste or []):
            if not isinstance(f, dict):
                continue
            schluessel = (str(f.get("cve") or ""), str(f.get("port") or ""),
                          str(f.get("dienst") or ""), str(f.get("produkt") or ""),
                          str(f.get("version") or ""))
            if any((str(x.get("cve") or ""), str(x.get("port") or ""),
                    str(x.get("dienst") or ""), str(x.get("produkt") or ""),
                    str(x.get("version") or "")) == schluessel
                   for x in bucket):
                continue
            bucket.append(f)
    for z, aid in canon.items():
        neu.setdefault(aid, [])
    abschluss["funde"] = neu


def _t39_scan_befunde(ergebnisse, jetzt, ports_je_ziel=None,
                      scan_id=None, cves_aus_lauf=None, asset_map=None):
    """: die Befunde DIESES Laufs in die gemeinsame Liste.


    Liest `ergebnisse` (was nmap gerade gesehen hat), nicht alte
    Zuordnungsdokumente. Ein Dienst ohne CVE ist ein Fund mit `cve: null` -
    nicht ein Nichts. Sonst steht im Lauf "1 Dienst gefunden" und im Index
    nichts, und die Geraeteseite zeigt weiter den alten Bestand.
    """
    n = 0
    befunde = []
    try:
        cves_je_ziel = _cves_aus_dem_lauf(ergebnisse, asset_map=asset_map)
        # /e: die Treffer der Zuordnung DIESES Laufs dazunehmen. Der

        # Dedupe loescht die CVE-Einzel-Dokumente aus ndr-vulns, deshalb
        # ist der Index danach leer - gemessen: 29 CVEs geschrieben,
        # 29 als "behoben" ausgemustert, 0 im Index.
        for (aid, port), liste in (cves_aus_lauf or {}).items():
            k = (str(aid), port)
            vorhanden = {c.get("cve") for c in cves_je_ziel.get(k, [])}
            for c in liste:
                if c.get("cve") and c["cve"] not in vorhanden:
                    cves_je_ziel.setdefault(k, []).append(c)
        for ziel, dienste in (ergebnisse or {}).items():
            # der Befund traegt den Asset-Schluessel (MAC-Asset),

            # wenn der Join einen kennt - sonst die IP.
            ziel_aid = str((asset_map or {}).get(str(ziel)) or ziel)
            for d in (dienste or []):
                if str(d.get("state") or "open").lower() != "open":
                    continue
                port = d.get("port")
                cves = (cves_je_ziel.get((str(ziel), port))
                        or cves_je_ziel.get((ziel_aid, port)) or [])
                if cves:
                    for c in cves:
                        befunde.append(_zusammen.scan_befund(
                            ziel_aid, c.get("cve"), port=port,
                            proto=d.get("protocol") or "tcp",
                            produkt=d.get("product"),
                            version=d.get("version"),
                            kev=bool(c.get("kev")), epss=c.get("epss"),
                            beschreibung=c.get("beschreibung"),
                            punkte=c.get("punkte") or 0,
                            geprueft_am=jetzt, stand=jetzt))
                        n += 1
                else:
                    b = _zusammen.scan_befund(
                        ziel_aid, None, port=port,
                        proto=d.get("protocol") or "tcp",
                        produkt=d.get("product"), version=d.get("version"),
                        geprueft_am=jetzt, stand=jetzt,
                        etiketten=["Scan", "Dienst"])
                    b["dienst"] = d.get("name")
                    if d.get("cpe"):
                        b["cpe"] = d["cpe"]
                    befunde.append(b)
                    n += 1
        z = _zusammen.schreibe(client, befunde, index=SCHWACH,
                               scan_id=scan_id)
        # Ausmusterung. Nur Ports, die in diesem Lauf geprueft

        # wurden, koennen einen Befund widerlegen.
        geprueft = []
        for ziel in (ergebnisse or {}):
            # Die Funde stehen unter dem Asset-Schluessel (MAC/UUID),

            # nicht unter der IP. Beide pruefen - sonst findet mustere_aus
            # die Befunde am MAC-Asset nie und sie bleiben fuer immer offen.
            ziel_aid = str((asset_map or {}).get(str(ziel)) or ziel)
            for p in (ports_je_ziel or {}).get(str(ziel), []):
                geprueft.append((ziel_aid, p))
                if ziel_aid != str(ziel):
                    geprueft.append((str(ziel), p))
        a = {"geprueft": 0, "nicht_bestaetigt": 0, "wieder_offen": 0,
             "unberuehrt": 0, "fehler": 0}
        if geprueft:
            # SCHLIESSEN - aber nur, wenn das Asset in diesem Lauf

            # wirklich vollstaendig geprueft wurde.
            #
            # `ports_je_ziel` enthaelt nur Ziele, die nicht in
            # `ziele_mit_timeout` stehen (siehe oben). Ein Ziel ohne
            # Ergebnis wurde nicht gescannt - dort wird nichts geschlossen,
            # und der Fund bleibt offen.
            #
            # Ohne diese Bedingung wuerde ein Geraet, das im WLAN war und
            # jetzt aus ist, alle seine Funde verlieren. Das waere stiller
            # Datenverlust, kein Patch.
            vollstaendig = [str(z) for z in (ergebnisse or {})
                            if str(z) in (ports_je_ziel or {})]
            a = _zusammen.mustere_aus(
                client, geprueft, geschrieben=z.get("geschrieben"),
                index=SCHWACH, jetzt=jetzt,
                schliessen=bool(vollstaendig), scan_id=str(scan_id))
            # Was nicht geprueft wurde, wird gezaehlt - nicht still gelassen.
            a["nicht_geprueft"] = max(0, len(ergebnisse or {}) - len(vollstaendig))
        zeile = ("[t39] " + str(n) + " Befunde aus " +
                 str(len(ergebnisse or {})) + " Ziel(en) -> " + SCHWACH +
                 ": " + str(z["neu"]) + " neu, " + str(z["ergaenzt"]) +
                 " ergaenzt; Ausmusterung: " +
                 str(a["nicht_bestaetigt"]) + " neu weg, " +
                 str(a.get("behoben", 0)) + " behoben, " +
                 str(a["wieder_offen"]) + " wieder offen, " +
                 str(a.get("nicht_geprueft", 0)) + " nicht geprueft, " +
                 str(a["unberuehrt"]) + " unberuehrt")
        print(zeile, flush=True)
        return befunde, zeile
    except Exception as e:
        fehler = "[t39] " + str(e)[:120]
        print(fehler, flush=True)
        return [], fehler


def schreibe_dienste(ergebnisse):
    """: schreibt NICHT mehr.


    Frueher landeten Dienste als Platzhalter in `ndr-vulns` ("kein
    KEV-Treffer"). Das war der Grund fuer den zweiten Schwachstellen-Index:
    ein Dienst ohne CVE ist aber keine Schwachstelle, sondern ein Dienst.

    Die Dienste stehen ohnehin in `ndr-assets` (exposition.dienste, ).

    Wer sie braucht, liest dort. Was hier frueher geschrieben wurde, bleibt
    in `ndr-vulns` liegen - nicht geloescht.
    """
    if os.getenv("SCHREIBE_DIENSTE", "0").strip() in ("1", "true", "ja"):
        return _schreibe_dienste_alt(ergebnisse)
    return 0


def _schreibe_dienste_alt(ergebnisse):
    """Der alte Weg - nur noch auf ausdrueckliche Anforderung."""
    n = 0
    for ziel, dienste in ergebnisse.items():
        for d in dienste:
            doc_id = f"{d['ip']}|{d['port']}|{d.get('protocol') or 'tcp'}"
            doc = {
                "asset_id": d["ip"],
                "port": d["port"],
                "protocol": d.get("protocol"),
                # Keine None-Felder: cve/cvss/epss kommen erst mit dem
                # Abgleich. Ein None im Dokument sieht in der Anzeige aus wie
                # "nichts gefunden" - dabei hat noch nichts gesucht.
                # Gemessen 14.11.: vier Dienste, vier "cve": null.
                "kev": False,
                "product": d.get("product"),
                "version": d.get("version"),
                "cpe": d.get("cpe"),
                # A-4: Ohne Version gibt es keine belastbare Zuordnung. "cpe
                # vorhanden" behauptet sonst etwas, das der Abgleich nicht weiss.
                "match": _match_text(d),
                "quelle": "scan",
                "last_seen": jetzt().isoformat(),
                "first_seen": jetzt().isoformat(),
                "evidence": {
                    "service_name": d.get("name"),
                    "extrainfo": d.get("extrainfo"),
                },
            }
            try:
                if not client.exists(index=VULN_INDEX, id=doc_id):
                    client.index(index=VULN_INDEX, id=doc_id, body=doc, refresh=False)
                    n += 1
                else:
                    # Befund B: Beim Wiedersehen NUR last_seen zu setzen hiess,
                    # dass eine geaenderte Version nie erkannt wird. Wer OpenSSH
                    # von 9.6 auf 10.0 hebt, behaelt im NDR die 9.6 - und in
                    # Stufe 2 die CVEs der 9.6.
                    alt = client.get(index=VULN_INDEX, id=doc_id)["_source"]
                    erste = alt.get("first_seen") or doc["first_seen"]
                    doc["first_seen"] = erste
                    if alt.get("version") != doc.get("version"):
                        doc["version_geaendert_am"] = doc["last_seen"]
                        print(f"[vulns] {doc_id}: Version {alt.get('version')} "
                              f"-> {doc.get('version')}", flush=True)
                    else:
                        doc.pop("version_geaendert_am", None)
                    doc["evidence"] = {**(alt.get("evidence") or {}),
                                       **(doc.get("evidence") or {})}
                    client.index(index=VULN_INDEX, id=doc_id, body=doc,
                                 refresh=False)
                    n += 1
            except Exception as e:
                print(f"[vulns] {doc_id}: {str(e)[:80]}", flush=True)
    if n:
        print(f"[vulns] {n} neue Dienste", flush=True)
    try:
        client.indices.refresh(index=VULN_INDEX)
    except Exception:
        pass


def lehne_restliche_ab(ausser_job_id):
    """Alle anderen wartenden Auftraege ablehnen - einer zur Zeit.

    Der Auftrag sagt ausdruecklich: nicht einreihen, sondern ablehnen. Wer
    zweimal klickt, soll das sehen, nicht warten.
    """
    # -25: GEMESSEN - size 20. Bei mehr wartenden Auftraegen

    # blieben die restlichen stehen, obwohl die Regel "einer zur Zeit"
    # gilt.
    try:
        _hits = seiten.blaettern_hits(client, JOB_INDEX, {
            "query": {"bool": {"must": [
                {"term": {"status": "wartend"}},
                {"bool": {"must_not": [
                    {"term": {"job_id": ausser_job_id}}]}},
            ]}},
            "_source": ["job_id", "takt_s"]})
        r = {"hits": {"hits": _hits}}
        n = 0
        n_takt = 0
        for h in r["hits"]["hits"]:
            _d = h.get("_source") or {}
            if _wiederkehrend(_d):
                # Ein wartender Takt-Lauf darf nicht mit `fehler` enden:
                # er bekommt seinen naechsten Termin.
                if _verlege_wiederkehrend(
                        h["_id"], _d,
                        "Es laeuft bereits ein Scan - naechster Lauf geplant"):
                    n_takt += 1
                continue
            client.update(index=JOB_INDEX, id=h["_id"], body={"doc": {
                "status": "fehler",
                "fehler": "Es laeuft bereits ein Scan - bitte warten",
                "beendet": jetzt().isoformat()}})
            n += 1
        if n:
            protokoll(ausser_job_id, f"{n} weitere Auftraege abgelehnt")
        if n_takt:
            protokoll(ausser_job_id,
                      f"{n_takt} wiederkehrende Auftraege neu geplant")
    except Exception as e:
        print(f"[lock] {str(e)[:100]}", flush=True)


def raeume_verwaiste():
    """Ein Auftrag, der zu lange auf `laeuft` steht, gilt als verwaist.

    Erwartete Dauer: timeout x Ziele + 5 Minuten Puffer. Ein abgestuerzter
    Scanner blockiert sonst jeden neuen Start - Hermes musste waehrend der
    Pruefung ein Dokument von Hand loeschen.
    """
    # -19: GEMESSEN - size 20 ohne Pagination. Bei mehr haengenden

    # Auftraegen blieben die restlichen fuer immer auf "laeuft" und
    # blockierten jeden neuen Start.
    try:
        _hits = seiten.blaettern_hits(client, JOB_INDEX, {
            "query": {"term": {"status": "laeuft"}},
            "_source": ["job_id", "gestartet", "timeout", "ziele",
                            "herzschlag"]})
        r = {"hits": {"hits": _hits}}
    except Exception:
        return 0

    jetzt_ts = jetzt()
    aufgeraeumt = 0
    for h in r["hits"]["hits"]:
        d = h["_source"]
        try:
            start = datetime.fromisoformat(
                str(d.get("herzschlag") or d.get("gestartet")).replace("Z", "+00:00"))
        except Exception:
            continue
        timeout = int(d.get("timeout") or 120)
        ziele = len(d.get("ziele") or [1])
        grenze = timeout * ziele + 600          # +10 Minuten Puffer
        alter = (jetzt_ts - start).total_seconds()
        if alter > grenze:
            setze_job(h["_id"], {
                "status": "fehler",
                "fehler": (f"Scanner hat den Auftrag nicht abgeschlossen "
                           f"({int(alter)}s > {grenze}s erwartet)"),
                "beendet": jetzt_ts.isoformat(),
            })
            aufgeraeumt += 1
            protokoll(h["_id"], f"verwaist nach {int(alter)}s - auf fehler gesetzt")
    return aufgeraeumt


# Status, die der Scanner NIE holt. Wer von Hand einen Auftrag anlegt, muss
# "wartend" schreiben - sonst wartet er fuer immer.
FALSCHER_STATUS = ("offen", "neu", "pending", "created")
_letzte_warnung = [0.0]


def warne_falscher_status():
    """Meldet Auftraege, die nie geholt werden. Hoechstens einmal pro Stunde.

    Am 18.11. stand ein Job auf `offen`, der Scanner schwieg sechs Minuten,
    und niemand wusste warum. Diese Zeile haette es gesagt.
    """
    import time as _t
    if _t.time() - _letzte_warnung[0] < 3600:
        return 0
    _letzte_warnung[0] = _t.time()
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 10,
            "query": {"terms": {"status": list(FALSCHER_STATUS)}},
            "_source": ["job_id", "status", "ziele"]})
    except Exception:
        return 0
    hits = r["hits"]["hits"]
    for h in hits:
        d = h["_source"]
        print("[warn] Auftrag " + str(h["_id"]) + " steht auf '" +
              str(d.get("status")) + "', wird nie geholt (erwartet: "
              "'wartend'). Ziele: " + str(d.get("ziele"))[:80], flush=True)
    return len(hits)


# Status, die der Scanner NIE holt. Wer von Hand einen Auftrag anlegt, muss
# "wartend" schreiben - sonst wartet er fuer immer.
def wecke_geplante():
    """: geplante Folgelaeufe (`status: geplant`, `naechstes` faellig)

    auf `wartend` setzen, damit `hole_auftraege()` sie holt."""
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 20,
            "query": {"bool": {"must": [
                {"term": {"status": "geplant"}},
                {"range": {"naechstes": {"lte": jetzt().isoformat()}}},
            ]}},
            "_source": ["naechstes", "job_id"]})
    except Exception as e:
        if "index_not_found" not in str(e):
            print(f"[t623] wecke_geplante: {str(e)[:80]}", flush=True)
        return 0
    n = 0
    for h in r["hits"]["hits"]:
        try:
            client.update(index=JOB_INDEX, id=h["_id"],
                          body={"doc": {"status": "wartend",
                                        "zeitpunkt": jetzt().isoformat()}},
                          refresh=True)
            print(f"[t623] geplanter Lauf {h['_id']} ist faellig -> wartend",
                  flush=True)
            n += 1
        except Exception as e:
            print(f"[t623] {h['_id']}: {str(e)[:60]}", flush=True)
    return n


def hole_auftraege():
    """Nur der aelteste wartende Auftrag."""




    try:
        # PRO ZYKLUS NUR EINEN: der Scanner arbeitet sequenziell. Holt er
        # mehrere, ist der erste fertig bevor der zweite geprueft wird - dann
        # greift die Ein-Lauf-Regel nie. size: 1 erzwingt die Pruefung.
        r = client.search(index=JOB_INDEX, body={
            "size": 1,
            # Agenten-Jobs gehoeren nicht dem Scanner. Sie warten

            # auf die Inventarmeldung und werden von GET /scan/geraet/
            # {job_id} verglichen. Holt der Scanner sie, lehnt

            # `pruefe_auftrag()` sie wegen leerer Ports ab - und der
            # Agentenweg ist verloren. Gemessen: agent-19ca91ea73.
            "query": {"bool": {
                "must": [{"term": {"status": "wartend"}}],
                "must_not": [{"term": {"weg": "agent"}}],
            }},
            # -12: MIT Versionsnummer. Ohne _seq_no laesst sich

            # der Auftrag nicht bedingt uebernehmen, und zwei Scanner
            # (zwei Timer, ein Neustart) starten denselben Job.
            "seq_no_primary_term": True,
            "sort": [{"zeitpunkt": "asc"}]})
        return [(h["_id"], h["_source"], h.get("_seq_no"),
                 h.get("_primary_term")) for h in r["hits"]["hits"]]
    except Exception as e:
        if "index_not_found" in str(e):
            return []
        print(f"[poll] {str(e)[:100]}", flush=True)
        return []


# ---------------------------------------------------------------- 

# Die Anreicherung laeuft von selbst. Eigener Thread, damit ein Lauf mit
# 60 CVEs keinen Scan verzoegert.
# 120 s statt 600 - gemessen: 60 CVEs = 32 s, Rueckstand

# 1.045 CVEs. Der Auftrag nennt 600 s im Dauerbetrieb; im
# Dauerbetrieb ist der Rueckstand 0, dann kostet der Takt nichts.
T118_TAKT_S = int(os.getenv("T118_TAKT_S", "120"))   # 2 Minuten
# 120 je Lauf: die Rate bleibt ~2 Anfragen/s (gemessen), nur der
# Lauf wird laenger. Kein Massenabzug gegen eine fremde API.
T118_MAX_CVES = int(os.getenv("T118_MAX_CVES", "120"))
T118_AN = os.getenv("T118_AN", "1") not in ("0", "false", "False")

_t118_laeuft = threading.Lock()


def t118_rueckstand(client):
    """Wie viele Funde haben eine CVE, aber kein CVSS? Eine Zaehlabfrage."""
    try:
        r = client.count(index="ndr-schwachstellen", body={"query": {"bool": {
            "must": [{"exists": {"field": "cve"}}],
            "must_not": [{"exists": {"field": "cvss"}}]}}})
        return int(r.get("count") or 0)
    except Exception:
        return None


def t118_takt(client):
    """Der Takt selbst. Laeuft bis der Prozess endet."""
    try:
        import anreichern as t114_modul
    except Exception as e:
        print(f"[t114] Modul fehlt: {str(e)[:80]}", flush=True)
        return

    rueck = t118_rueckstand(client)
    if rueck is not None:
        print(f"[t114] Rueckstand: {rueck} CVEs ohne CVSS", flush=True)

    while True:
        try:
            # Sperre: wenn ein Lauf noch arbeitet, warten wir.
            if not _t118_laeuft.acquire(blocking=False):
                print("[t114] Lauf noch aktiv - Takt uebersprungen", flush=True)
                time.sleep(T118_TAKT_S)
                continue
            try:
                rest = t118_rueckstand(client)
                if rest == 0:
                    # Nichts zu tun: eine Zaehlabfrage, kein HTTP.
                    print("[t114] Rueckstand 0 - nichts zu tun", flush=True)
                else:
                    z = t114_modul.reichere_an(client, max_cves=T118_MAX_CVES)
                    print(f"[t114] {z['geprueft']} geprueft, "
                          f"{z['angereichert']} angereichert, "
                          f"{z['ohne_treffer']} ohne Treffer, "
                          f"{z['fehler']} Fehler", flush=True)
            finally:
                _t118_laeuft.release()
        except Exception as e:
            # Ein Fehler in der Anreicherung darf den Scanner nicht anhalten.
            print(f"[t114] Takt: {str(e)[:120]}", flush=True)
        time.sleep(T118_TAKT_S)


def t118_start(client):
    """Thread beim Start anwerfen, sofort ein Lauf."""
    if not T118_AN:
        print("[t114] abgeschaltet (T118_AN=0)", flush=True)
        return None
    t = threading.Thread(target=t118_takt, args=(client,),
                         name="t118", daemon=True)
    t.start()
    print(f"[t114] Takt gestartet: alle {T118_TAKT_S} s, "
          f"max {T118_MAX_CVES} CVEs je Lauf", flush=True)
    return t


# ---------------------------------------------------------------- 

# Zurueckgezogene CVEs verschwinden aus der Liste.
T125_TAKT_S = int(os.getenv("T125_TAKT_S", "900"))    # 15 Minuten
T125_MAX_CVES = int(os.getenv("T125_MAX_CVES", "40"))
T125_AN = os.getenv("T125_AN", "1") not in ("0", "false", "False")

_t125_laeuft = threading.Lock()


def t125_takt(client):
    """Prueft CVE-Status bei MITRE. Laeuft bis der Prozess endet."""
    try:
        import cve_status as t125_modul
    except Exception as e:
        print(f"[t125] Modul fehlt: {str(e)[:80]}", flush=True)
        return

    while True:
        try:
            if not _t125_laeuft.acquire(blocking=False):
                print("[t125] Lauf noch aktiv - Takt uebersprungen", flush=True)
                time.sleep(T125_TAKT_S)
                continue
            try:
                z = t125_modul.prüfe_und_schreibe(
                    client, max_cves=T125_MAX_CVES)
                if z["geprueft"] == 0:
                    print("[t125] alle CVEs geprueft - nichts zu tun",
                          flush=True)
                else:
                    print(f"[t125] {z['geprueft']} geprueft, "
                          f"{z['zurueckgezogen']} zurueckgezogen, "
                          f"{z['gueltig']} gueltig, "
                          f"{z['unbekannt']} unbekannt, "
                          f"{z['dokumente']} Dokument(e) markiert",
                          flush=True)
            finally:
                _t125_laeuft.release()
        except Exception as e:
            print(f"[t125] Takt: {str(e)[:120]}", flush=True)
        time.sleep(T125_TAKT_S)


def t125_start(client):
    if not T125_AN:
        print("[t125] abgeschaltet (T125_AN=0)", flush=True)
        return None
    t = threading.Thread(target=t125_takt, args=(client,),
                         name="t125", daemon=True)
    t.start()
    print(f"[t125] Takt gestartet: alle {T125_TAKT_S} s, "
          f"max {T125_MAX_CVES} CVEs je Lauf", flush=True)
    return t


# ---------------------------------------------------------------- 

# Loesung je Betriebssystem: Debian, Ubuntu, Windows-KB.
# 8 h - drei Laeufe am Tag. Entscheidung: "2-3 mal am

# tag reicht vollkommen aus". Der Rueckstand ist kein Notfall; bei 900
# CVEs und 60 je Lauf sind das ~10 Tage. Die RATE bleibt unveraendert
# (60 CVEs, 2 Anfragen/s). Ist der Rueckstand 0, kostet der Takt nur
# eine count-Abfrage.
T125B_TAKT_S = int(os.getenv("T125B_TAKT_S", "28800"))   # 8 Stunden
T125B_MAX_CVES = int(os.getenv("T125B_MAX_CVES", "60"))
T125B_AN = os.getenv("T125B_AN", "1") not in ("0", "false", "False")

_t125b_laeuft = threading.Lock()


def t125b_takt(client):
    try:
        import loesungen as t125b_modul
    except Exception as e:
        print(f"[t125b] Modul fehlt: {str(e)[:80]}", flush=True)
        return

    while True:
        try:
            if not _t125b_laeuft.acquire(blocking=False):
                print("[t125b] Lauf noch aktiv - Takt uebersprungen",
                      flush=True)
                time.sleep(T125B_TAKT_S)
                continue
            try:
                z = t125b_modul.schreibe_loesungen(
                    client, max_cves=T125B_MAX_CVES)
                if z["geprueft"] == 0:
                    # die Zahl nennen, statt nur "nichts zu tun".

                    offen = z.get("offen_vorher")
                    if offen == 0:
                        print("[t125b] alle Funde haben Loesungen - "
                              "nichts zu tun", flush=True)
                    else:
                        print(f"[t125b] nichts geholt "
                              f"(Kandidaten leer, {offen} offen)", flush=True)
                else:
                    # Rueckstand vorher/nachher - sonst sieht der

                    # Verlauf wie Stillstand aus.
                    vorher = z.get("offen_vorher")
                    nachher = z.get("offen_nachher")
                    rest = ""
                    if vorher is not None and nachher is not None:
                        rest = f" - {nachher} offen (vorher {vorher})"
                    print(f"[t125b] {z['geprueft']} geprueft, "
                          f"{z['mit_loesung']} mit Loesung, "
                          f"{z['ohne']} ohne, "
                          f"{z['dokumente']} Dokument(e){rest}", flush=True)
            finally:
                _t125b_laeuft.release()
        except Exception as e:
            print(f"[t125b] Takt: {str(e)[:120]}", flush=True)
        time.sleep(T125B_TAKT_S)


def t125b_start(client):
    if not T125B_AN:
        print("[t125b] abgeschaltet (T125B_AN=0)", flush=True)
        return None
    t = threading.Thread(target=t125b_takt, args=(client,),
                         name="t125b", daemon=True)
    t.start()
    print(f"[t125b] Takt gestartet: alle {T125B_TAKT_S} s, "
          f"max {T125B_MAX_CVES} CVEs je Lauf", flush=True)
    return t


HERZSCHLAG_TAKT_S = 15


def herzschlag_takt():
    """: Lebenszeichen des Scanners in ndr-system/scanner-status.


    Die UI unterscheidet damit „Scanner fehlt" von „Scanner ist beschaeftigt".
    Eigener Thread - ein langer nmap-Lauf darf den Herzschlag nicht aussetzen.
    """
    while True:
        try:
            client.index(index="ndr-system", id="scanner-status", body={
                "dienst": "ndr-scanner",
                "herzschlag": jetzt().isoformat(),
                "poll_s": POLL_SEKUNDEN,
                # was der Scanner aus der Erlaubnisliste gelesen hat.

                # Die Scan-Seite warnt, wenn hier 0 steht und die Oberfläche
                # Einträge zeigt (Rechte- oder Pfad-Problem).
                "erlaubt": len(ALLOW),
                "verboten": len(DENY),
                "ungueltig": list(_ZIEL_UNGUELTIG),
                "ziel_datei": _wahl_datei(),
            }, refresh=False)
        except Exception as e:
            if "index_not_found" not in str(e):
                print(f"[herzschlag] {str(e)[:80]}", flush=True)
        time.sleep(HERZSCHLAG_TAKT_S)


def herzschlag_start():
    t = threading.Thread(target=herzschlag_takt, name="scanner-herzschlag",
                         daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------- 

# Exploit-Angaben (Metasploit/Exploit-DB/NVD-Tag) je CVE in ndr-cve.
# Woechentlich neu laden; die Quellen werden im exploits-Modul gecacht.
T630_TAKT_S = int(os.getenv("T630_TAKT_S", str(7 * 24 * 3600)))
T630_MAX_CVES = int(os.getenv("T630_MAX_CVES", "200"))
T630_AN = os.getenv("T630_AN", "1") not in ("0", "false", "False")
_t630_laeuft = threading.Lock()


def t630_takt(client):
    try:
        import exploits as t630_modul
    except Exception as e:
        print(f"[t630] Modul fehlt: {str(e)[:80]}", flush=True)
        return
    while True:
        try:
            if not _t630_laeuft.acquire(blocking=False):
                time.sleep(T630_TAKT_S)
                continue
            try:
                t630_modul.lade(erneut=True)
                z = t630_modul.reich_an(client, max_cves=T630_MAX_CVES)
                print(f"[t630] {z['geprueft']} geprueft, {z['geschrieben']} "
                      f"geschrieben, {z['mit_exploits']} mit Exploit(s), "
                      f"{z['mit_metasploit']} mit Metasploit", flush=True)
            finally:
                _t630_laeuft.release()
        except Exception as e:
            print(f"[t630] Takt: {str(e)[:120]}", flush=True)
        time.sleep(T630_TAKT_S)


def t630_start(client):
    if not T630_AN:
        print("[t630] abgeschaltet (T630_AN=0)", flush=True)
        return None
    t = threading.Thread(target=t630_takt, args=(client,), name="t630",
                         daemon=True)
    t.start()
    print(f"[t630] Takt gestartet: alle {T630_TAKT_S} s, "
          f"max {T630_MAX_CVES} CVEs je Lauf", flush=True)
    return t


def main():
    print(f"[start] Scanner bereit, pollt alle {POLL_SEKUNDEN}s "
          f"{JOB_INDEX} auf {OS_HOST}:{OS_PORT}", flush=True)
    print(f"[start] Erlaubnisliste: {len(ALLOW)} erlaubt, "
          f"{len(DENY)} verboten", flush=True)
    for n in ALLOW:
        print(f"[start]   erlaubt: {n}", flush=True)
    for n in DENY:
        print(f"[start]   verboten: {n}", flush=True)
    ensure_indizes()

    # nmap vorhanden?
    try:
        v = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
        print("[start] " + v.stdout.split("\n")[0], flush=True)
    except Exception as e:
        print(f"[start] nmap fehlt: {e}", flush=True)
        sys.exit(1)

    # Anreicherung laeuft parallel, ohne Scans zu verzoegern.

    t118_start(client)
    # Zurueckgezogene CVEs aus der Liste nehmen.

    t125_start(client)
    # Loesung je Betriebssystem (Debian, Ubuntu, Windows-KB).

    t125b_start(client)
    # Exploit-Angaben je CVE (Metasploit/Exploit-DB/NVD-Tag).

    t630_start(client)
    # einmal beim Start Waisen in ndr-schwachstellen auf den

    # Asset-Schluessel bringen (IP -> MAC -> MAC-Asset) oder das Asset
    # anlegen. Laeuft nur, wenn es welche gibt (Aggregation, keine Kosten).
    try:
        import asset_join as _aj
        _r = _aj.reparatur_waisen(client, tun=True)
        if _r.get("geprueft"):
            print(f"[t635] Waisen: {_r['geprueft']} geprueft, "
                  f"{_r.get('umgeschrieben', 0)} umgeschrieben, "
                  f"{_r.get('angelegt', 0)} angelegt", flush=True)
        _rest = _aj.waisen_liste(client)
        if _rest:
            print(f"[t635] ACHTUNG: {len(_rest)} asset_id(s) in "
                  f"ndr-schwachstellen ohne ndr-assets-Dokument: "
                  f"{_rest[:6]}", flush=True)
    except Exception as e:
        print(f"[t635] Waisen-Reparatur: {str(e)[:100]}", flush=True)
    # Lebenszeichen fuer die UI ("Scanner fehlt" vs. "beschaeftigt").

    herzschlag_start()

    while True:
        aktualisiere_zieliste()
        raeume_verwaiste()
        warne_falscher_status()
        wecke_geplante()
        for _eintrag in hole_auftraege():
            # -12: hole_auftraege liefert jetzt vier Werte -

            # Kennung, Dokument, _seq_no, _primary_term.
            job_id, job, _seq, _ter = _eintrag
            try:
                starte_job(job_id, job, seq=_seq, ter=_ter)
            except Exception as e:
                msg = f"{type(e).__name__}: {str(e)[:240]}"
                print(f"[{job_id}] abgestuerzt: {msg}", flush=True)
                try:
                    setze_job(job_id, {"status": "fehler", "fehler": msg,
                                       "beendet": jetzt().isoformat()})
                    protokoll(job_id, "abgestuerzt: " + msg)
                except Exception:
                    pass
            lehne_restliche_ab(job_id)
        time.sleep(POLL_SEKUNDEN)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("[stop] beendet", flush=True)
