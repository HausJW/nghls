# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Proxmox VE als Quelle - Gäste und ihr Zustand.

Die API liefert Knoten, QEMU-VMs und LXC-Container. Je Gast entsteht ein
Dokument in `ndr-proxmox`; die Kennung ist die VMID, damit ein zweiter Lauf
dasselbe Dokument aktualisiert statt ein neues anzulegen.

Der Verkehr der Gäste kommt nicht von hier, sondern per IPFIX von
softflowd auf dem Proxmox-Host.
"""
import os
import time

import requests
import urllib3

urllib3.disable_warnings()

INDEX = "ndr-proxmox"
QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
TAKT = 300

_stand = {"letzte": 0.0, "gemeldet": False}


def _quellen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return werte


def _hole(sitzung, pfad, timeout=15):
    r = sitzung.get(pfad, timeout=timeout, verify=False)
    r.raise_for_status()
    return r.json().get("data")


def _macs_aus(cfg):
    """MACs aus net0..net9 - QEMU: `virtio=…`, LXC: `hwaddr=…`."""
    import re as _re
    aus = []
    for i in range(10):
        wert = str(cfg.get(f"net{i}") or "")
        for m in _re.findall(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", wert):
            if m.lower() not in aus:
                aus.append(m.lower())
    return aus


def _ip_aus(text):
    """`ip=192.0.2.5/32` oder `gw=…,ip=192.0.2.5/32` -> 192.0.2.5"""
    for teil in str(text or "").split(","):
        teil = teil.strip()
        if teil.startswith("ip="):
            wert = teil[3:].split("/")[0].strip()
            if wert and wert.lower() not in ("dhcp", "manual", "auto"):
                return wert
    return None


def _gaeste(sitzung, basis, knoten):
    aus = []
    vollstaendig = True
    for art, pfad in (("qemu", "qemu"), ("lxc", "lxc")):
        try:
            liste = _hole(sitzung, f"{basis}/nodes/{knoten}/{pfad}") or []
        except Exception as e:
            print(f"[proxmox] {knoten}/{pfad}: {str(e)[:90]}", flush=True)
            vollstaendig = False
            continue
        for gast in liste:
            vmid = gast.get("vmid")
            if not vmid:
                continue
            doc = {
                "quelle": "proxmox",
                "art": "guest",
                "typ": art,
                "node": knoten,
                "vmid": vmid,
                "name": gast.get("name") or f"{art}-{vmid}",
                "status": gast.get("status") or "unbekannt",
                "cpus": gast.get("cpus"),
                "maxmem": gast.get("maxmem"),
                "maxdisk": gast.get("maxdisk"),
                "uptime": gast.get("uptime"),
            }
            try:
                cfg = _hole(sitzung, f"{basis}/nodes/{knoten}/{pfad}/{vmid}/config") or {}
                if art == "qemu":
                    doc["ip"] = _ip_aus(cfg.get("ipconfig0"))
                else:
                    doc["ip"] = _ip_aus(cfg.get("net0"))
                macs = _macs_aus(cfg)
                if macs:
                    doc["mac"] = macs[0]
                    doc["macs"] = macs
            except Exception:
                pass
            aus.append(doc)
    return aus, vollstaendig


MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "quelle": {"type": "keyword"},
        "art": {"type": "keyword"},
        "typ": {"type": "keyword"},
        "node": {"type": "keyword"},
        "name": {"type": "keyword"},
        "status": {"type": "keyword"},
        "ip": {"type": "ip"},
        "mac": {"type": "keyword"},
        "macs": {"type": "keyword"},
        "vmid": {"type": "integer"},
        "cpus": {"type": "integer"},
        "maxmem": {"type": "long"},
        "maxdisk": {"type": "long"},
        "uptime": {"type": "long"},
    }
}


def _sicherstellen(client):
    """Index mit festen Typen anlegen.

    Ohne das legt OpenSearch alle Felder als `text` an, und eine Zaehlung
    nach `name` scheitert an fehlendem fielddata - die Quelle zeigt dann
    null Geraete, obwohl Dokumente da sind.
    """
    try:
        if not client.indices.exists(index=INDEX):
            client.indices.create(index=INDEX, body={"mappings": MAPPING})
    except Exception as e:
        print(f"[proxmox] Mapping: {str(e)[:110]}", flush=True)


def runde(client, jetzt=None):
    """Eine Runde gegen die PVE-API. Wirft nie, meldet einmal."""
    jetzt = jetzt if jetzt is not None else time.time()
    if jetzt - _stand["letzte"] < TAKT:
        return 0
    _stand["letzte"] = jetzt

    # mehrere Cluster. `PROXMOX_URL` ist Instanz 1, `PROXMOX_2_URL`

    # die zweite. Ein Durchlauf je Instanz; die VMIDs zweier Cluster
    # kollidieren (beide haben eine 107), darum weiter unten die
    # Dokument-ID je Instanz.
    env = _quellen()
    instanzen = _proxmox_instanzen(env)
    if not instanzen:
        if not _stand["gemeldet"]:
            print("[proxmox] kein Zugang gesetzt", flush=True)
            _stand["gemeldet"] = True
        return 0

    _sicherstellen(client)

    gesamt = 0
    for nr, basis, token in instanzen:
        gesamt += _runde_eine(client, nr, basis, token, jetzt)
    return gesamt


def _proxmox_instanzen(env):
    """: [(nr, basis, token)] - nur Instanzen mit Adresse UND Token.


    Eine halb eingetragene Instanz wird uebersprungen und genannt, nicht
    mit leerem Token abgefragt (das waere ein 401 und niemand wuesste,
    welche Instanz gemeint ist).
    """
    aus = []
    for nr in range(1, 10):
        if nr == 1:
            url_key, tok_key = "PROXMOX_URL", "PROXMOX_TOKEN"
            alt_url, alt_tok = "PROXMOX_1_URL", "PROXMOX_1_TOKEN"
        else:
            url_key, tok_key = f"PROXMOX_{nr}_URL", f"PROXMOX_{nr}_TOKEN"
            alt_url, alt_tok = url_key, tok_key
        basis = ""
        for k in (url_key, alt_url):
            basis = (env.get(k) or os.getenv(k) or "").strip().rstrip("/")
            if basis:
                break
        token = ""
        for k in (tok_key, alt_tok):
            token = (env.get(k) or os.getenv(k) or "").strip()
            if token:
                break
        if not basis:
            continue
        if not token:
            print(f"[proxmox {nr}] uebersprungen: Adresse gesetzt, "
                  f"Token fehlt", flush=True)
            continue
        aus.append((nr, basis, token))
    return aus


def _runde_eine(client, nr, basis, token, jetzt):
    """Eine Runde gegen EINEN Cluster. Wirft nie."""
    _sicherstellen(client)

    sitzung = requests.Session()
    sitzung.verify = False
    sitzung.headers.update({"Authorization": f"PVEAPIToken={token}"})

    try:
        roh = _hole(sitzung, f"{basis}/api2/json/nodes") or []
        knoten = [k.get("node") for k in roh if k.get("node")]
    except Exception as e:
        print(f"[proxmox] Knoten: {str(e)[:110]}", flush=True)
        return 0

    gaeste = []
    knoten_voll = {}
    for k in knoten:
        _g, _ok = _gaeste(sitzung, f"{basis}/api2/json", k)
        gaeste += _g
        knoten_voll[k] = bool(_ok)

    # die Instanz steht im Dokument - sonst kann niemand

    # hinterher sagen, welcher Cluster eine VM gemeldet hat.
    for g in gaeste:
        g["instanz"] = nr
    knoten = list(knoten)

    # Die MACs sind der Schluessel zum Bestand: UniFi kennt die IP zu genau
    # dieser Adresse, also traegt der Bestand sie zusammen.
    try:
        import geraete as gmod
        cidr = os.getenv("INTERNAL_CIDR", "") or gmod.STANDARD_CIDR
        eintraege = [(g.get("mac"), g.get("ip"), g.get("status") == "running",
                      g.get("name")) for g in gaeste if g.get("mac")]
        if eintraege:
            z = gmod.uebernimm(client, eintraege, "", cidr, quelle="proxmox")
            print(f"[proxmox] Bestand: {z}", flush=True)
    except Exception as e:
        print(f"[proxmox] Bestand: {str(e)[:110]}", flush=True)

    # Auch der Knoten selbst ist eine Zeile: sonst steht die Quelle ohne
    # Gäste (reiner Docker-Host) fuer immer auf "keine Daten".
    zustand = {k.get("node"): k.get("status") for k in roh}
    knoten_docs = [{"quelle": "proxmox", "art": "node", "typ": "node",
                    "node": k, "name": k, "status": zustand.get(k) or "unbekannt",
                    "vollstaendig": bool(knoten_voll.get(k))}
                   for k in knoten]

    if not (gaeste or knoten_docs):
        print("[proxmox] weder Knoten noch Gäste", flush=True)
        return 0

    zeit = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(jetzt))
    zeilen = []
    for g in gaeste:
        g["@timestamp"] = zeit
        # GEMESSEN - die ID war `guest-{vmid}`. Zwei Cluster haben

        # beide eine VMID 107; die zweite Runde ueberschrieb die erste, aus
        # zwei Gaesten wurde einer. Instanz 1 behaelt ihre alte ID, damit
        # bestehende Dokumente keine Dubletten bekommen - ab Instanz 2
        # kommt die Nummer in die ID.
        kennung = (f"guest-{g['vmid']}" if nr == 1
                   else f"guest-{nr}-{g['vmid']}")
        zeilen.append({"_index": INDEX, "_id": kennung, "_source": g})
    for n in knoten_docs:
        n["@timestamp"] = zeit
        # derselbe Grund fuer Knoten. `pve` heisst in jedem

        # Cluster `pve`.
        kennung = (f"node-{n['node']}" if nr == 1
                   else f"node-{nr}-{n['node']}")
        zeilen.append({"_index": INDEX, "_id": kennung, "_source": n})
    ok, fehler = 0, 0
    try:
        from opensearchpy import helpers
        erfolg, fehl = helpers.bulk(client, zeilen, raise_on_error=False)
        ok, fehler = erfolg, len(fehl or [])
        if fehler:
            # Schreibfehler heisst: die Liste ist nicht vollstaendig
            # angekommen. Am Knoten sichtbar machen, damit pbs_alarme
            # daraus keine geloeschten Gaeste ableitet.
            for n in knoten_docs:
                n["vollstaendig"] = False
            _nach = [{"_index": INDEX,
                      "_id": (f"node-{n['node']}" if nr == 1
                              else f"node-{nr}-{n['node']}"),
                      "_source": n} for n in knoten_docs]
            try:
                helpers.bulk(client, _nach, raise_on_error=False)
            except Exception:
                pass
            print(f"[proxmox] {fehler} Dokument(e) abgelehnt - Knoten als "
                  f"unvollstaendig markiert", flush=True)
    except Exception as e:
        print(f"[proxmox] Schreiben: {str(e)[:110]}", flush=True)
        for n in knoten_docs:
            n["vollstaendig"] = False
        return 0

    laufend = sum(1 for g in gaeste if g.get("status") == "running")
    marke = "" if nr == 1 else f" {nr}"
    print(f"[proxmox{marke}] {len(knoten)} Knoten, {len(gaeste)} Gäste "
          f"({laufend} laufen), {ok} geschrieben, {fehler} abgelehnt",
          flush=True)
    return len(gaeste) + len(knoten_docs)


def erreichbar(timeout=8):
    """Sind die konfigurierten Proxmox-Instanzen erreichbar?"""
    instanzen = _proxmox_instanzen(_quellen())
    if not instanzen:
        return False
    for _nr, basis, token in instanzen:
        try:
            r = requests.get(f"{basis}/api2/json/nodes", timeout=timeout,
                             verify=False,
                             headers={"Authorization": f"PVEAPIToken={token}"})
            r.raise_for_status()
        except Exception:
            return False
    return True
