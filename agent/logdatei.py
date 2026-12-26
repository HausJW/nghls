# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Logdateien lesen, ohne rsyslog.


Warum: heute liest der Agent das Journal. Das geht nur, wo journald die
Zeilen hat. Ein Host mit rsyslog schreibt sie in Dateien - dort braucht es
bisher einen zweiten Dienst, der sie weiterleitet. Mit diesem Modul liest
der Agent die Datei selbst und schickt neue Zeilen per UDP an den
Collector. Kein rsyslog, kein zusaetzlicher Port, keine zweite Wahrheit.

**Position merken.** Je Datei ein Byte-Offset in einer Zustandsdatei. Nach
einem Neustart liest der Agent dort weiter, wo er war - sonst schickt er
beim naechsten Start das ganze Log erneut.

**Rotation erkennen.** Wird die Datei kleiner als der gemerkte Offset, ist
sie rotiert (logrotate). Dann von vorn lesen und den Offset neu setzen.
Ohne diese Pruefung liest er nach einer Rotation ins Leere und verliert
alles bis zum Erreichen des alten Offsets.

**Nur ganze Zeilen.** Endet die Datei mitten in einer Zeile, wird der Rest
nicht gesendet - der Offset bleibt davor. Sonst zerlegt der Leser eine
Zeile in zwei Haelften, und der Parser sieht Unsinn.

Zustandsdatei:
    {"/var/log/nginx/access.log": {"offset": 12345, "inode": 67890}}
"""
import json
import os
import re
import socket

MAX_ZEILEN_JE_LAUF = 2000      # Notbremse: ein riesiges Log darf nicht alles schicken
MAX_BYTES_JE_LAUF = 2 * 1024 * 1024


def _lies_zustand(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _schreib_zustand(pfad, zustand):
    """Atomar: eine halb geschriebene Datei waere ein verlorener Offset."""
    tmp = pfad + ".tmp"
    try:
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(zustand, f)
        os.replace(tmp, pfad)
        return True
    except Exception as e:
        print(f"[logdatei] Zustand nicht schreibbar: {str(e)[:90]}",
              flush=True)
        return False


def _inode(pfad):
    try:
        return os.stat(pfad).st_ino
    except OSError:
        return None


def neue_zeilen(pfad, offset=0, inode=None, max_zeilen=MAX_ZEILEN_JE_LAUF,
                max_bytes=MAX_BYTES_JE_LAUF):
    """Liest neue, VOLLSTAENDIGE Zeilen ab `offset`.

    Rueckgabe: (zeilen, neuer_offset, neuer_inode, grund)

    `grund` ist:
        "neu"        Datei war unbekannt, ab 0 gelesen
        "weiter"     normal weitergelesen
        "rotiert"    Datei ist kleiner geworden oder hat eine neue Inode
        "weg"        Datei existiert nicht
        "leer"      nichts Neues
        "gekuerzt"   Obergrenze erreicht, Rest kommt beim naechsten Lauf
    """
    if not os.path.exists(pfad):
        return [], offset, inode, "weg"

    try:
        groesse = os.path.getsize(pfad)
        jetzt_inode = _inode(pfad)
    except OSError as e:
        print(f"[logdatei] {pfad}: {str(e)[:70]}", flush=True)
        return [], offset, inode, "weg"

    grund = "weiter"
    # Rotation: entweder kleiner geworden oder eine andere Datei unter
    # demselben Namen (logrotate ersetzt sie).
    if inode is not None and jetzt_inode is not None and jetzt_inode != inode:
        offset = 0
        grund = "rotiert"
    elif offset > groesse:
        offset = 0
        grund = "rotiert"

    if offset == 0 and grund == "weiter":
        grund = "neu"

    if groesse <= offset:
        return [], offset, jetzt_inode, "leer"

    zeilen = []
    gelesen = 0
    neuer_offset = offset
    try:
        with open(pfad, "rb") as f:
            f.seek(offset)
            while True:
                roh = f.readline()
                if not roh:
                    break
                # Kein Zeilenende -> letzte Zeile ist unvollstaendig.
                # Offset NICHT hinter sie setzen.
                if not roh.endswith(b"\n"):
                    break
                gelesen += len(roh)
                text = roh.decode("utf-8", errors="replace").rstrip("\r\n")
                if text.strip():
                    zeilen.append(text)
                neuer_offset = offset + gelesen
                if (len(zeilen) >= max_zeilen or gelesen >= max_bytes):
                    grund = "gekuerzt"
                    break
    except Exception as e:
        print(f"[logdatei] {pfad}: {str(e)[:70]}", flush=True)
        return [], offset, jetzt_inode, "weg"

    if not zeilen and grund in ("weiter", "neu", "rotiert"):
        grund = "leer"
    return zeilen, neuer_offset, jetzt_inode, grund


def sende_udp(zeilen, ziel, port=5514, hostname=None, max_bytes=48000):
    """Schickt Zeilen als Syslog an den Collector.

    Vorangestellt wird ein RFC-3164-Kopf mit dem eigenen Hostnamen, damit
    der Collector die Quelle richtig einordnet. Ohne Kopf muesste er raten.

    Gebuendelt: ein UDP-Paket je ~48 kB (unter der MTU-Grenze), nicht eine
    Nachricht je Zeile - 2000 Pakete in einer Sekunde verwirft der
    Empfaenger.
    """
    if not zeilen:
        return 0, 0, None
    import time
    from datetime import datetime

    kopf = datetime.now().strftime("%b %d %H:%M:%S")
    name = hostname or socket.gethostname()
    gesendet = 0
    pakete = 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    puffer = []
    groesse = 0
    try:
        for z in zeilen:
            satz = f"<14>{kopf} {name} {z}"
            laenge = len(satz.encode("utf-8")) + 1
            if groesse + laenge > max_bytes and puffer:
                sock.sendto("\n".join(puffer).encode("utf-8"), (ziel, port))
                pakete += 1
                gesendet += len(puffer)
                puffer, groesse = [], 0
            puffer.append(satz)
            groesse += laenge
        if puffer:
            sock.sendto("\n".join(puffer).encode("utf-8"), (ziel, port))
            pakete += 1
            gesendet += len(puffer)
    except Exception as e:
        # -4: GEMESSEN - `gesendet` zaehlte nur die VOR dem Fehler

        # bestaetigten Zeilen, aber der Aufrufer pruefte nur `n > 0` und
        # rueckte den Offset ueber ALLE gelesenen Zeilen vor. Bei einem
        # Fehler nach Paket 3 waren Zeilen 4..n fuer immer weg.
        #
        # Jetzt drei Werte: (angenommen, pakete, fehler). `angenommen`
        # ist die Zahl der Zeilen in erfolgreich abgesetzten Paketen -
        # genau so weit darf der Offset ruecken.
        print(f"[logdatei] senden {ziel}:{port}: {str(e)[:90]}", flush=True)
        fehler = str(e)[:120]
        try:
            sock.close()
        except Exception:
            pass
        return gesendet, pakete, fehler
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return gesendet, pakete, None


def dateien_aus_text(text):
    """Liest die Liste aus /etc/nghls-logdateien.

    Eine Zeile je Pfad, `#` ist Kommentar, Leerzeilen zaehlen nicht.
    """
    aus = []
    for roh in str(text or "").splitlines():
        z = roh.strip()
        if not z or z.startswith("#"):
            continue
        if z not in aus:
            aus.append(z)
    return aus


def _ist_rotation(alt_inode, neu_inode, alt_offset, neue_groesse):
    """Kleine Hilfe fuer Tests: ist das eine Rotation?"""
    if alt_inode is not None and neu_inode is not None:
        return alt_inode != neu_inode
    return alt_offset > neue_groesse
