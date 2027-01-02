# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Container aus dem Docker-Socket lesen - lesend, ohne Zusatzpaket.

Der Agent laeuft auf dem Host, Docker hoert auf einem Unix-Socket. Damit
gibt es keinen Grund, die Docker-CLI aufzurufen oder ein SDK zu
installieren: ein HTTP-Gespraech ueber den Socket genuegt.

    GET /containers/json?all=1     Zustand aller Container
    GET /events?since=...&until=..  was seit dem letzten Takt passiert ist

Warum nicht `docker ps`: die Ausgabe ist eine Tabelle fuer Menschen. Die
API liefert Felder, und ein Fehlschlag ist ein Statuscode statt einer
Meldung auf stderr.

Gelesen wird nur. Geschrieben wird nichts - der Agent hat am Socket
nichts zu bestellen.
"""
import json
import os
import socket
import time

SOCKET = os.environ.get("NGHLS_DOCKER_SOCKET", "/var/run/docker.sock")
MAX_CONTAINER = 60


def vorhanden():
    return os.path.exists(SOCKET)


def _entpacke(koerper, kopf):
    """Chunked-Encoding aufloesen. Docker antwortet so, wenn es streamt."""
    if b"transfer-encoding: chunked" not in kopf.lower():
        return koerper
    teile = []
    rest = koerper
    while True:
        zeile, _, rest = rest.partition(b"\r\n")
        try:
            groesse = int(zeile.strip().split(b";")[0] or b"0", 16)
        except Exception:
            break
        if groesse == 0:
            break
        teile.append(rest[:groesse])
        rest = rest[groesse + 2:]
    return b"".join(teile)


def _hole(pfad, timeout=5.0):
    """Ein GET ueber den Unix-Socket. Gibt (status, koerper) zurueck."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCKET)
        s.sendall((f"GET {pfad} HTTP/1.1\r\n"
                   "Host: docker\r\n"
                   "Accept: application/json\r\n"
                   "Connection: close\r\n\r\n").encode())
        daten = b""
        while True:
            stueck = s.recv(65536)
            if not stueck:
                break
            daten += stueck
            if len(daten) > 8 * 1024 * 1024:
                break
    finally:
        s.close()

    kopf, _, koerper = daten.partition(b"\r\n\r\n")
    kopftext = kopf.decode("latin-1")
    try:
        status = int(kopftext.split(" ")[1])
    except Exception:
        status = 0
    return status, _entpacke(koerper, kopf)


def liste():
    """Alle Container als schlichte Woerter - fuer das Inventar.

    Kein `docker inspect` je Container: die Liste bringt Name, Image,
    Zustand, Ports und Labels. Was fehlt (Neustarts, Startzeit), holen
    wir nur fuer laufende Container - und nie mehr als MAX_CONTAINER.
    """
    if not vorhanden():
        return []
    status, roh = _hole("/containers/json?all=1")
    if status != 200:
        return []
    try:
        eintraege = json.loads(roh or b"[]")
    except Exception:
        return []

    ergebnis = []
    for c in eintraege[:MAX_CONTAINER]:
        labels = c.get("Labels") or {}
        name = (c.get("Names") or ["?"])[0].lstrip("/")
        ports = []
        for p in (c.get("Ports") or []):
            if p.get("PublicPort"):
                ports.append(f"{p.get('PublicPort')}->{p.get('PrivatePort')}/{p.get('Type')}")
            elif p.get("PrivatePort"):
                ports.append(f"{p.get('PrivatePort')}/{p.get('Type')}")
        e = {
            "name": str(name)[:80],
            "image": str(c.get("Image") or "")[:120],
            "state": str(c.get("State") or "")[:20],
            "status": str(c.get("Status") or "")[:80],
            "ports": sorted(set(ports))[:20],
            "compose": str(labels.get("com.docker.compose.project") or "")[:60],
            "service": str(labels.get("com.docker.compose.service") or "")[:60],
            "restarts": None,
            "started_at": None,
        }
        if c.get("State") == "running":
            st, r2 = _hole(f"/containers/{c.get('Id')}/json")
            if st == 200:
                try:
                    d = json.loads(r2 or b"{}")
                    zustand = d.get("State") or {}
                    # RestartCount steht oben im Dokument, StartedAt im State.
                    e["restarts"] = d.get("RestartCount")
                    e["started_at"] = zustand.get("StartedAt")
                except Exception:
                    pass
        ergebnis.append(e)
    ergebnis.sort(key=lambda x: (x.get("state") != "running", x.get("name") or ""))
    return ergebnis


def ereignisse(seit, bis=None):
    """Was seit `seit` (Unix-Sekunden) mit Containern passiert ist."""
    if not vorhanden():
        return []
    # Ohne `until` laesst Docker die Verbindung offen und schickt weiter,
    # was passiert - der Aufruf laeuft dann in die Zeitgrenze. Wir wollen
    # einen Ausschnitt, keinen Strom.
    if not bis:
        bis = int(time.time())
    pfad = (f"/events?since={int(seit)}&until={int(bis)}"
            "&filters=%7B%22type%22%3A%5B%22container%22%5D%7D")
    st, roh = _hole(pfad, timeout=8.0)
    if st != 200:
        return []
    raus = []
    for zeile in (roh or b"").split(b"\n"):
        zeile = zeile.strip()
        if not zeile:
            continue
        try:
            e = json.loads(zeile)
        except Exception:
            continue
        art = str(e.get("Action") or e.get("status") or "")
        if art not in ("start", "die", "stop", "kill", "restart",
                       "health_status: unhealthy", "oom"):
            continue
        a = e.get("Actor") or {}
        attrs = a.get("Attributes") or {}
        raus.append({
            "action": art,
            "name": str(attrs.get("name") or "")[:80],
            "image": str(attrs.get("image") or "")[:120],
            "exit": str(attrs.get("exitCode") or ""),
            "time": e.get("time"),
        })
    return raus[:200]
