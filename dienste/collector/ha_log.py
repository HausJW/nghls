# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Home-Assistant-Protokoll (system_log) ueber den Token holen.

Der Syslog-Weg braucht ein HAOS-Add-on und einen UDP-Port. Fuer die
Regel `ha_login_fail` reicht das HA eigene Protokoll: HA sammelt es
(`system_log/list` per WebSocket, nur mit dem Long-Lived Token) und
wir holen die neuen Zeilen im Takt von 60 s ab.

Nur Anmeldeversuche mit ungueltigen Zugangsdaten werden uebernommen -
sonst landen alle HA-Warnungen im Syslog-Index. Die Dokumente haben
dieselbe Form wie die Syslog-Zeilen des Collectors (`parse_ha`), damit
`sofort.pruefe` die vorhandene Regel `ha_login_fail` auswertet.
"""
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import sources
import sofort

try:
    import yaml
except Exception:
    yaml = None

QUELLEN = os.environ.get("NGHLS_QUELLEN", "/app/config/quellen.env")
SOURCES_YAML = os.environ.get("SOURCES_FILE", "/app/data/sources.yaml")
STATE_DATEI = os.environ.get("HA_LOG_STATE", "/app/data/ha-log-state.json")
SYSLOG_INDEX = os.environ.get("INDEX_NAME", "ndr-syslog")
TAKT = int(os.environ.get("HA_LOG_TAKT", "60"))

RE_LOGIN = re.compile(r"Login attempt or request with invalid authentication",
                      re.I)


def _cfg():
    d = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                if "=" in zeile and not zeile.lstrip().startswith("#"):
                    k, v = zeile.strip().split("=", 1)
                    d[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return d


def _ha_ip():
    """Die LAN-Adresse der HA aus sources.yaml - der Absender im Syslog."""
    if not yaml:
        return ""
    try:
        with open(SOURCES_YAML, encoding="utf-8") as f:
            d = yaml.safe_load(f) or {}
        for g in d.get("ha") or []:
            if str(g).strip():
                return str(g).strip()
    except Exception:
        pass
    return ""


_HA_IP = {"wert": ""}


def _ip_aus_config(url, token, timeout=10):
    """Fallback: die LAN-Adresse aus HA's eigener Konfiguration."""
    try:
        import urllib.request
        req = urllib.request.Request(url + "/api/config",
                                     headers={"Authorization": "Bearer " + token})
        cfg = json.load(urllib.request.urlopen(req, timeout=timeout))
        for feld in ("internal_url", "external_url"):
            h = urlparse(str(cfg.get(feld) or "")).hostname or ""
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h):
                return h
    except Exception:
        pass
    return ""


def _ws_messages(url, token, timeout=15):
    """system_log/list ueber WebSocket holen. Wirft bei Fehlern."""
    u = urlparse(url)
    host = u.hostname
    if u.scheme not in ("http", "https"):
        raise ValueError(f"HA_URL muss http:// oder https:// sein: {url[:80]}")
    port = u.port or (443 if u.scheme == "https" else 80)
    s = socket.create_connection((host, port), timeout=timeout)
    if u.scheme == "https":
        c = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    else:
        c = s
    key = base64.b64encode(os.urandom(16)).decode()
    pfad = (u.path or "") + "/api/websocket"
    host_kopf = host if port in (80, 443) else f"{host}:{port}"
    c.sendall((f"GET {pfad} HTTP/1.1\r\nHost: {host_kopf}\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        teil = c.recv(4096)
        if not teil:
            raise ConnectionError("Handshake abgebrochen")
        buf += teil

    def senden(obj):
        data = json.dumps(obj).encode()
        maske = os.urandom(4)
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        c.sendall(bytes(hdr) + maske
                  + bytes(b ^ maske[i % 4] for i, b in enumerate(data)))

    def lesen(n):
        d = b""
        while len(d) < n:
            t = c.recv(n - len(d))
            if not t:
                raise ConnectionError("Verbindung zu")
            d += t
        return d

    def empfangen():
        while True:
            h = lesen(2)
            op = h[0] & 0x0F
            ln = h[1] & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", lesen(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", lesen(8))[0]
            payload = lesen(ln)
            if op == 1:
                return json.loads(payload.decode("utf-8", "replace"))
            if op == 8:
                raise EOFError("WebSocket geschlossen")

    try:
        empfangen()
        senden({"type": "auth", "access_token": token})
        antwort = empfangen()
        if antwort.get("type") != "auth_ok":
            raise PermissionError("HA lehnt den Token ab")
        senden({"id": 1, "type": "system_log/list"})
        while True:
            m = empfangen()
            if m.get("id") == 1:
                return m.get("result") or []
    finally:
        try:
            c.close()
        except Exception:
            pass


def _state_lesen():
    try:
        with open(STATE_DATEI, encoding="utf-8") as f:
            return list(json.load(f) or [])
    except (OSError, ValueError):
        return []


def _state_schreiben(ids):
    try:
        tmp = STATE_DATEI + ".neu"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(ids[-500:], f)
        os.replace(tmp, STATE_DATEI)
    except OSError:
        pass


def dokument(e, ha_ip):
    """Ein HA-Protokolleintrag -> Syslog-Dokument (oder None)."""
    text = str(e.get("message") or "")
    if isinstance(e.get("message"), list):
        text = " ".join(str(x) for x in e["message"])
    if not RE_LOGIN.search(text):
        return None
    try:
        ts = float(e.get("timestamp"))
    except (TypeError, ValueError):
        ts = time.time()
    iso = datetime.fromtimestamp(ts, timezone.utc).isoformat()
    felder = sources.parse_ha(text)
    if not felder.get("action"):
        return None
    doc = {
        "@timestamp": iso,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "source_ip": ha_ip or None,
        "source_kind": "ha",
        "quelle": "homeassistant",
        "app": "homeassistant",
        "host": "homeassistant",
        "severity": str(e.get("level") or "warning").lower(),
        "name": str(e.get("name") or ""),
        "message": text[:1000],
        "raw": text[:1000],
        "event_type": "auth",
    }
    for k, v in felder.items():
        if v is not None:
            doc[k] = v
    doc["_id"] = "halog-" + hashlib.sha1(
        (iso + "|" + text).encode("utf-8")).hexdigest()[:24]
    return doc


def runde(client, cfg=None, jetzt=None):
    """Einmal holen, neue Anmeldeversuche schreiben, Regeln laufen lassen."""
    cfg = cfg or _cfg()
    url = str(cfg.get("HA_URL") or "").rstrip("/")
    token = str(cfg.get("HA_TOKEN") or "")
    if not (url and token):
        return 0
    versuche = _ws_messages(url, token)
    bekannt = set(_state_lesen())
    ha_ip = _ha_ip() or _HA_IP["wert"] or \
        _ip_aus_config(url, token) or ""
    if ha_ip:
        _HA_IP["wert"] = ha_ip
    neu = 0
    for e in reversed(versuche):
        doc = dokument(e, ha_ip)
        if not doc:
            continue
        did = doc.pop("_id")
        if did in bekannt:
            continue
        try:
            client.index(index=SYSLOG_INDEX, id=did, body=doc, refresh=False)
        except Exception as ex:
            print(f"[ha-log] schreiben: {str(ex)[:100]}", flush=True)
            continue
        bekannt.add(did)
        neu += 1
        try:
            for a in sofort.pruefe(doc, client):
                sofort.schreibe([a], client)
        except Exception as ex:
            print(f"[ha-log] sofort: {str(ex)[:100]}", flush=True)
    if neu:
        try:
            client.indices.refresh(index=SYSLOG_INDEX)
        except Exception:
            pass
        _state_schreiben(sorted(bekannt))
        print(f"[ha-log] {neu} Anmeldeversuch(e) uebernommen", flush=True)
    return neu


def main():
    from opensearchpy import OpenSearch
    client = OpenSearch(hosts=[{
        "host": os.environ.get("OS_HOST", "opensearch"),
        "port": int(os.environ.get("OS_PORT", "9200"))}])
    try:
        sofort._lade_namen(client)
    except Exception:
        pass
    print("[ha-log] start, Takt", TAKT, flush=True)
    while True:
        try:
            runde(client)
        except Exception as e:
            print(f"[ha-log] {type(e).__name__}: {str(e)[:120]}", flush=True)
        time.sleep(TAKT)


if __name__ == "__main__":
    main()
