# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Scan-Ziel -> Asset. IP -> MAC aufloesen, vorhandenes Asset nehmen.


GEMESSEN (.117): der Scanner schrieb asset_id = IP (bzw. unknown-<ip>),
das Asset hing aber an der MAC (openvas: aa:bb:cc:dd:ee:f7, ohne ip).
Kein Join -> zwei "Geraete" fuer eine Maschine; gescannte Ziele ohne
Agent/SSH bekamen gar kein Asset.

Weg:
  1. ndr-assets per ip suchen -> da.
  2. IP -> MAC aufloesen (ARP/neighbour, dann DHCP-Syslog) und per MAC
     suchen -> da, `ip` am Asset nachtragen (ohne_ip weg).
  3. sonst anlegen: asset_key = IP, ip, zuletzt_gesehen, quellen.scanner,
     exposition.dienste; hostname nur aus PTR (nie unknown-<ip>).

Was der Scan sehen kann (und was nicht):
  hostname   Reverse-DNS (PTR) - leer, wenn es keinen gibt.
  os         nmap-OS-Erkennung nur bei Tiefe "gruendlich" (`-O
             --osscan-limit`, braucht CAP_NET_RAW) oder aus SSH-Inventar
             (/etc/os-release) - sonst leer. Kein Raten.
  mac        nur aus ARP/neighbour (gleiches L2) oder DHCP-Syslog; kein
             Raten aus der OUI.
"""
import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone

ASSET_INDEX = "ndr-assets"


class AssetLesefehler(RuntimeError):
    """Bestand nicht lesbar - niemals als 'kein Asset' werten."""
SYSLOG_INDEX = os.getenv("SYSLOG_INDEX", "ndr-syslog")
INVENTAR_INDEX = "ndr-inventory"

# dnsmasq: "DHCPREQUEST(br10) 10.0.20.123 aa:bb:cc:dd:ee:f7" (auch DHCPACK)
_DHCP = re.compile(
    r"DHCP(?:REQUEST|ACK|OFFER)\([^)]*\)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
    r"(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_IP_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def ist_ip(wert):
    return bool(_IP_RE.match(str(wert or "")))


def ptr_name(ip, timeout=2.0):
    """Reverse-DNS. Leer, wenn kein PTR - niemals raten."""
    if not ist_ip(ip):
        return ""
    try:
        alt = socket.setdefaulttimeout(timeout)
        try:
            name = socket.gethostbyaddr(str(ip))[0]
            return str(name or "").strip()[:120]
        finally:
            socket.setdefaulttimeout(alt)
    except Exception:
        return ""


def mac_aus_arp(ip):
    """MAC aus der neighbour-Tabelle (nur gleiches L2). Leer, wenn none."""
    if not ist_ip(ip):
        return ""
    for argv in (["ip", "neigh", "show", str(ip)],
                 ["cat", "/proc/net/arp"]):
        try:
            r = subprocess.run(argv, capture_output=True, text=True,
                               timeout=5)
            out = r.stdout or ""
        except Exception:
            continue
        if argv[0] == "ip":
            m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", out)
            if m and _MAC_RE.match(m.group(1).lower()):
                return m.group(1).lower()
        else:
            for zeile in out.splitlines()[1:]:
                teile = zeile.split()
                if len(teile) >= 4 and teile[0] == str(ip):
                    mac = teile[3].lower()
                    if _MAC_RE.match(mac) and mac != "00:00:00:00:00:00":
                        return mac
    return ""


def mac_aus_syslog(client, ip, tage=30):
    """IP -> MAC aus dnsmasq-DHCP im Syslog (ndr-syslog). Leer, wenn nicht."""
    if not ist_ip(ip) or client is None:
        return ""
    try:
        r = client.search(index=SYSLOG_INDEX, size=50, body={
            "query": {"bool": {"must": [
                {"match_phrase": {"message": str(ip)}},
                {"match_phrase": {"message": "DHCP"}}]}},
            "sort": [{"@timestamp": "desc"}],
            "_source": ["message", "@timestamp"]})
    except Exception as e:
        raise AssetLesefehler(f"DHCP-Syslog nicht lesbar: {str(e)[:80]}")
    for h in r.get("hits", {}).get("hits", []):
        m = _DHCP.search(str((h.get("_source") or {}).get("message") or ""))
        if m and m.group("ip") == str(ip):
            mac = m.group("mac").lower()
            if _MAC_RE.match(mac):
                return mac
    return ""


def mac_fuer_ip(client, ip):
    """IP -> MAC: ARP zuerst (gleiches L2), dann DHCP-Syslog."""
    mac = mac_aus_arp(ip)
    if mac:
        return mac
    return mac_aus_syslog(client, ip)


def _suche_ip(client, ip):
    try:
        r = client.search(index=ASSET_INDEX, size=1, body={
            "query": {"term": {"ip": str(ip)}},
            "_source": ["ip", "hostname", "hostname_override", "mac",
                        "ohne_ip", "exposition", "quellen"]})
        h = r.get("hits", {}).get("hits", [])
        return (h[0]["_id"], h[0].get("_source") or {}) if h else (None, {})
    except Exception as e:
        print(f"[t635] Asset per IP: {str(e)[:80]}", flush=True)
        raise AssetLesefehler("Asset per IP nicht lesbar")


def _suche_mac(client, mac):
    try:
        r = client.search(index=ASSET_INDEX, size=1, body={
            "query": {"bool": {"should": [
                {"term": {"mac": mac}}, {"terms": {"macs_kw": [mac]}}],
                "minimum_should_match": 1}},
            "_source": ["ip", "hostname", "hostname_override", "mac",
                        "ohne_ip", "exposition", "quellen"]})
        h = r.get("hits", {}).get("hits", [])
        return (h[0]["_id"], h[0].get("_source") or {}) if h else (None, {})
    except Exception as e:
        print(f"[t635] Asset per MAC: {str(e)[:80]}", flush=True)
        raise AssetLesefehler("Asset per MAC nicht lesbar")


def _dienste_doc(dienste):
    """exposition.dienste-Dokumente aus den Scan-Diensten."""

    ADMIN = (22, 3389, 5900, 445, 5001, 21, 23)
    aus = []
    for d in (dienste or []):
        if not isinstance(d, dict):
            continue
        if str(d.get("state") or "open").lower() != "open":
            continue
        try:
            nr = int(d.get("port"))
        except (TypeError, ValueError):
            continue
        e = {"port": nr}
        if d.get("name"):
            e["name"] = str(d["name"])[:60]
        if d.get("product"):
            e["product"] = str(d["product"])[:80]
        if d.get("version"):
            e["version"] = str(d["version"])[:80]
        if d.get("cpe"):
            e["cpe"] = str(d["cpe"])[:160]
        if d.get("protocol"):
            e["proto"] = str(d["protocol"]).lower()[:6]
        aus.append(e)
    aus.sort(key=lambda x: x["port"])
    return aus


def _exposition(dienste, jetzt):
    ds = _dienste_doc(dienste)
    ADMIN = (22, 3389, 5900, 445, 5001, 21, 23)
    return {"dienste": ds[:200],
            "admin_offen": [d["port"] for d in ds if d["port"] in ADMIN],
            "anzahl": len(ds), "quelle": "scan",
            "stand": str(jetzt)[:10]}


def os_aus_inventar(client, asset_id, ip=None):
    """OS aus dem SSH-Inventar (ndr-inventory), sonst leer."""
    if client is None:
        return ""
    for feld, wert in (("asset_id", asset_id), ("ip", ip)):
        if not wert:
            continue
        try:
            r = client.search(index=INVENTAR_INDEX, size=1, body={
                "query": {"term": {feld: str(wert)}},
                "sort": [{"ts": "desc"}], "_source": ["os"]})
            h = r.get("hits", {}).get("hits", [])
            if h and (h[0].get("_source") or {}).get("os"):
                return str(h[0]["_source"]["os"])[:120]
        except Exception:
            continue
    return ""


def asset_fuer_scan(client, ip, dienste=None, os_text=None, jetzt=None):
    """: Asset fuer ein gescanntes Ziel - suchen (IP -> MAC), sonst anlegen.


    Gibt die asset_id (Asset-Schluessel). Aendert nie einen vorhandenen
    Schluessel; ein MAC-Asset behaelt seinen MAC-Schluessel und bekommt die
    IP nachgetragen.
    """
    jetzt = jetzt or _jetzt()
    ip = str(ip or "").strip()
    if ip == "0.0.0.0":
        return ""
    if not ist_ip(ip):
        return ip
    expo = _exposition(dienste, jetzt) if dienste else None
    try:
        aid, doc = _suche_ip(client, ip)
    except AssetLesefehler as e:
        print(f"[t635] {ip}: {e} - kein Anlegen", flush=True)
        return ip
    if aid:
        upd = {"ip": ip, "zuletzt_gesehen": jetzt, "last_seen": jetzt}
        if doc.get("ohne_ip"):
            upd["ohne_ip"] = False
        if expo:
            upd["exposition"] = expo
        if os_text and not (doc.get("os") or (doc.get("inventar") or {}).get("os")):
            upd["os"] = str(os_text)[:120]
        upd["quellen.scanner"] = jetzt
        _update(client, aid, upd)
        return aid

    try:
        mac = mac_fuer_ip(client, ip)
        if mac:
            aid_m, doc_m = _suche_mac(client, mac)
        else:
            aid_m, doc_m = None, {}
    except AssetLesefehler as e:
        print(f"[t635] {ip}: {e} - kein Anlegen", flush=True)
        return ip
    if mac:
        if aid_m:
            upd = {"ip": ip, "ohne_ip": False, "zuletzt_gesehen": jetzt,
                   "last_seen": jetzt}
            # first_seen wird an bestehenden Assets nie angefasst.
            if expo:
                upd["exposition"] = expo
            if os_text:
                upd["os"] = str(os_text)[:120]
            upd["quellen.scanner"] = jetzt
            _update(client, aid_m, upd)
            return aid_m

    # Nichts vorhanden: anlegen. asset_key = IP (kein unknown-<ip> als Name).
    name = ptr_name(ip)
    if not os_text:
        os_text = os_aus_inventar(client, ip, ip)
    doc_new = {
        "asset_key": ip,
        "ip": ip,
        "hostname": name or "",
        "hostname_quelle": "ptr" if name else "",
        "zuletzt_gesehen": jetzt,
        "first_seen": jetzt, "last_seen": jetzt, "updated_at": jetzt,
        "sources": ["scanner"],
        "quellen": {"scanner": jetzt},
        "status": "unknown",
        "role": "unknown",
    }
    if mac:
        doc_new["mac"] = mac
    if os_text:
        doc_new["os"] = str(os_text)[:120]
    if expo:
        doc_new["exposition"] = expo
    try:
        client.index(index=ASSET_INDEX, id=ip, body=doc_new,
                     op_type="create", refresh=True)
        print(f"[t635] Asset angelegt: {ip} (hostname={name or '-'}, "
              f"mac={mac or '-'}; Herkunft: scanner)", flush=True)
    except Exception as e:
        print(f"[t635] Asset {ip} anlegen: {str(e)[:80]}", flush=True)
    return ip


def _update(client, aid, felder):
    """Teil-Update; `quellen.scanner` per Skript, damit nichts geloescht wird."""
    try:
        doc = dict(felder)
        scan = doc.pop("quellen.scanner", None)
        if scan:
            client.update(index=ASSET_INDEX, id=aid, body={
                "script": {
                    "source": "if (ctx._source.quellen == null) "
                              "{ ctx._source.quellen = [:]; } "
                              "ctx._source.quellen.scanner = params.t;",
                    "lang": "painless", "params": {"t": scan}},
                "upsert": {"quellen": {"scanner": scan}},
            }, refresh=False)
        if doc:
            client.update(index=ASSET_INDEX, id=aid,
                          body={"doc": doc}, refresh=False)
    except Exception as e:
        print(f"[t635] {aid} update: {str(e)[:80]}", flush=True)


def reparatur_waisen(client, tun=False):
    """: asset_ids in ndr-schwachstellen ohne ndr-assets-Dokument.


    Einmalige Bereinigung: IP -> MAC aufloesen; existiert ein MAC-Asset,
    werden die Funde auf dessen Schluessel umgeschrieben (asset_id). Sonst
    wird das Asset aus dem Scan angelegt (IP-Schluessel).
    Gibt {"geprueft", "umgeschrieben", "angelegt", "ohne_mac"}.
    """
    aus = {"geprueft": 0, "umgeschrieben": 0, "angelegt": 0, "ohne_mac": 0}
    try:
        r = client.search(index="ndr-schwachstellen", size=0, body={
            "aggs": {"a": {"terms": {"field": "asset_id", "size": 2000}}}})
        ids = [b["key"] for b in
               (r.get("aggregations", {}).get("a", {}) or {}).get("buckets", [])
               if b.get("key")]
    except Exception as e:
        print(f"[t635] Waisen lesen: {str(e)[:80]}", flush=True)
        return aus
    for aid in ids:
        if not str(aid).startswith(("unknown-", "10.", "192.0.2.", "172.")):
            continue
        try:
            if client.exists(index=ASSET_INDEX, id=aid):
                continue
        except Exception:
            pass
        aus["geprueft"] += 1
        ip = str(aid).replace("unknown-", "", 1)
        if not ist_ip(ip):
            continue
        mac = mac_fuer_ip(client, ip)
        ziel = None
        if mac:
            ziel, _d = _suche_mac(client, mac)
        if ziel and ziel != aid:
            aus["umgeschrieben"] += 1
            if tun:
                _schreibe_um(client, aid, ziel, ip, mac)
            continue
        if mac:
            aus["ohne_mac"] += 1
            continue
        aus["angelegt"] += 1
        if tun:
            asset_fuer_scan(client, ip)
        # ohne MAC: die Funde bleiben auf der IP-Kennung (jetzt mit Asset)
        if tun:
            _schreibe_um(client, aid, ip, ip, "")
    return aus


def _schreibe_um(client, alt, neu, ip, mac):
    """Funde von alt auf neu umschreiben (ndr-schwachstellen/_update_by_query)."""
    try:
        client.update_by_query(index="ndr-schwachstellen", body={
            "query": {"term": {"asset_id": alt}},
            "script": {
                "source": "ctx._source.asset_id = params.neu; "
                          "ctx._source.asset_id_alt = params.alt;",
                "lang": "painless", "params": {"neu": neu, "alt": alt}}},
            refresh=False)
    except Exception as e:
        print(f"[t635] umschreiben {alt}: {str(e)[:70]}", flush=True)


def waisen_liste(client):
    """: asset_ids in ndr-schwachstellen ohne ndr-assets-Dokument.


    Der Waechter fuer die Regel "kein asset_id ohne Asset-Dokument" (die
    6 Waisen vom 19.12. als Fixture im Test).
    """
    aus = []
    try:
        r = client.search(index="ndr-schwachstellen", size=0, body={
            "aggs": {"a": {"terms": {"field": "asset_id", "size": 2000}}}})
        ids = [b["key"] for b in
               (r.get("aggregations", {}).get("a", {}) or {}).get("buckets", [])
               if b.get("key")]
    except Exception:
        return aus
    for aid in ids:
        try:
            if not client.exists(index=ASSET_INDEX, id=str(aid)):
                aus.append(str(aid))
        except Exception:
            continue
    return aus
