# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Inventar-Aufnahme - installierte Pakete und lauschende Ports.


    POST /ingest/inventory     ein Bild des Zustands, einmal pro Tag

Der Agent weiss mehr ueber seinen Rechner als jeder Scan: er sieht die
Paketliste und die lauschenden Ports, ohne zu scannen.

Regeln aus dem Auftrag:
    800 Pakete, 300 Ports, 512 KB       -> kuerzen, nicht ablehnen
    _id = sha1(asset|tag)               -> ein Dokument je Tag
    Index ndr-inventory                 -> getrennt von ndr-host

Warum die Adresse zaehlt: ein Port auf 127.0.0.1 ist nicht erreichbar,
einer auf 0.0.0.0 schon. Ohne diese Unterscheidung sieht jeder Rechner
nach einem offenen Scheunentor aus.
"""
import hashlib
import ipaddress
import re
import json
import os
from datetime import datetime, timezone

import mac as t31_mac
import tokens as _tokens
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

# siehe Agent - ein Deckel schneidet Beweise ab und laesst

# Pakete verschwinden, die es auf dem Host gibt (libvpx, libssl, ...).
MAX_PAKETE = 0
MAX_PORTS = 300
MAX_BYTES = 512 * 1024
INDEX = "ndr-inventory"

# Ports, die nur lokal lauschen. Das ist keine Schwaeche - das ist der
# Unterschied zwischen "erreichbar" und "nicht erreichbar".
LOKAL = ("127.", "::1", "localhost")

MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "asset_id": {"type": "keyword"},
        "hostname": {"type": "keyword"},
        "tag": {"type": "keyword"},              # TT.MM.JJJJ
        "ts": {"type": "date"},
        "erfasst_am": {"type": "date"},
        "os": {"type": "text", "fields": {"kw": {"type": "keyword"}}},
        "kernel": {"type": "keyword"},
        "agent_version": {"type": "keyword"},
        "paket_count": {"type": "integer"},
        "port_count": {"type": "integer"},
        "port_offen_count": {"type": "integer"},  # nicht nur lokal
        "port_ephemer_count": {"type": "integer"},  # Windows-RPC, Firewall
        "gekuerzt": {"type": "boolean"},
        "pakete": {"type": "object", "enabled": True, "properties": {
            "name": {"type": "keyword"},
            "version": {"type": "keyword"},
            "quelle": {"type": "keyword"},
            "quelle_paket": {"type": "keyword"},
            "quelle_version": {"type": "keyword"},
            # Kandidatenfassung aus apt (Agent) - nicht die installierte.
            "kandidat": {"type": "keyword"},
            "kandidat_quelle": {"type": "keyword"},
            "prioritaet": {"type": "keyword"},
            "essentiell": {"type": "boolean"},
        }},
        "apt_paketlisten": {"type": "boolean"},
        # Container. startzeit als keyword - Docker liefert

        # Nanosekunden, die kein Datumsfeld annimmt.
        "container_count": {"type": "integer"},
        "container_laufend": {"type": "integer"},
        "container": {"type": "object", "enabled": True, "properties": {
            "name": {"type": "keyword"},
            "image": {"type": "keyword"},
            "state": {"type": "keyword"},
            "status": {"type": "text"},
            "compose": {"type": "keyword"},
            "service": {"type": "keyword"},
            "restarts": {"type": "integer"},
            "started_at": {"type": "keyword"},
            "ports": {"type": "keyword"},
        }},
        "ports": {"type": "object", "properties": {
            "proto": {"type": "keyword"},
            "port": {"type": "integer"},
            "adresse": {"type": "keyword"},
            "prozess": {"type": "keyword"},
            "nur_lokal": {"type": "boolean"},
        }},
        "empfangen_von": {"type": "ip"},
    }},
}


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _tag(erfasst_am):
    """Der Tag im Dokument. Nicht UTC, sondern der Tag, den der Host meldet -
    sonst landet ein Lauf um 23:30 UTC am falschen Tag."""
    if erfasst_am:
        try:
            d = datetime.fromisoformat(str(erfasst_am).replace("Z", "+00:00"))
            return d.strftime("%Y-%m-%d")
        except Exception:
            pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _klasse(adresse, port):
    """lokal (nur dieser Rechner), ephemer (Windows-RPC/Firewall), offen.

    Ein Port auf 127.0.0.1 ist nicht erreichbar. Ein Port ueber 49152 ist ein
    Windows-Dienst, den die Firewall blockt - ihn "offen" zu nennen waere eine
    Behauptung, die wir nicht geprueft haben. Darum eine eigene Klasse.
    """
    a = str(adresse or "").strip("[]")
    if _nur_lokal(a):
        return "lokal"
    if a.lower().startswith("fe80") or a.startswith("::1"):
        return "lokal"
    if port >= 49152:
        return "ephemer"
    return "offen"


def _nur_lokal(adresse):
    """Lauscht der Port nur fuer den eigenen Rechner?"""
    if not adresse:
        return False
    a = str(adresse).strip("[]")
    for muster in LOKAL:
        if a.startswith(muster):
            return True
    try:
        return ipaddress.ip_address(a).is_loopback
    except ValueError:
        return False


def reparatur_unknown_assets(client, tun=False):
    """: Assets fuer vorhandene `unknown-<ip>`-Kennungen nachlegen.


    GEMESSEN - 10.0.10.33 hatte in Inventar und Schwachstellen die
    Kennung `unknown-10.0.10.33` mit hostname "MacBook Pro von Alex",
    aber in ndr-assets kein Dokument. Die Geraeteseite nannte das Geraet
    UNKNOWN-10.0.10.33.

    Quelle: ndr-inventory (hostname, os, ip) je asset_id `unknown-*`,
    neuester Eintrag gewinnt. Gibt {"geprueft", "angelegt"}.
    """
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    aus = {"geprueft": 0, "angelegt": 0}
    try:
        r = client.search(index="ndr-inventory", size=5000, body={
            "query": {"prefix": {"asset_id": "unknown-"}},
            "sort": [{"ts": "desc"}],
            "_source": ["asset_id", "hostname", "os", "ip"]})
        hits = r.get("hits", {}).get("hits", [])
    except Exception as e:
        print(f"[t620] Reparatur: {str(e)[:80]}", flush=True)
        return aus
    gesehen = {}
    for h in hits:
        a = h.get("_source") or {}
        aid = str(a.get("asset_id") or "")
        if aid and aid not in gesehen:
            gesehen[aid] = a
    for aid, a in gesehen.items():
        aus["geprueft"] += 1
        try:
            if client.exists(index="ndr-assets", id=aid):
                continue
            import re as _re
            ip = str(a.get("ip") or "")
            _hat_id = bool(a.get("mac") or a.get("macs") or a.get("uuid")
                           or a.get("uuid_liste")
                           or _re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", aid.lower())
                           or _re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                                        r"[0-9a-f]{4}-[0-9a-f]{12}$", aid.lower()))
            if ip.strip() == "0.0.0.0":
                if not _hat_id:
                    continue
                ip = ""
            host = str(a.get("hostname") or ip or aid)
            doc = {
                "asset_key": aid,
                "hostname": host,
                "hostname_norm": host.lower(),
                "hostname_quelle": "inventar",
                "status": "unknown",
                "quellen": {"inventar": jetzt},
                "first_seen": jetzt, "last_seen": jetzt,
                "updated_at": jetzt,
                "sources": ["inventar"],
            }
            if ip:
                doc["ip"] = ip
            if tun:
                client.index(index="ndr-assets", id=aid, body=doc,
                             op_type="create", refresh=True)
            aus["angelegt"] += 1
        except Exception as e:
            print(f"[t620] {aid}: {str(e)[:60]}", flush=True)
    return aus


def bereinige_schluessel(client, tun=False):
    """: Inventar-Dokumente auf den Asset-Schluessel umschreiben.


    GEMESSEN - vaultwarden lag bis 13.12. unter asset_id = 10.0.20.237
    (Asset-Schluessel ist die MAC), seit 16.12. unter der MAC. Derselbe
    Rechner, zwei Schluessel, Geisterzeilen in jedem Bericht.

    Regel: hat das Asset den IP-Schluessel nicht, aber ein anderes
    Dokument mit demselben hostname den MAC-Schluessel, wird die alte
    Zeile auf den MAC umgeschrieben und `asset_id_alt` traegt die alte
    Kennung als Bruecke.

    Ohne `tun=True` wird nur gezaehlt (Trockenlauf).
    Gibt {"geprueft", "umgeschrieben", "ohne_asset"}.
    """
    aus = {"geprueft": 0, "umgeschrieben": 0, "ohne_asset": 0}
    try:
        r = client.search(index="ndr-inventory", size=2000, body={
            "query": {"exists": {"field": "asset_id"}},
            "_source": ["asset_id", "hostname", "tag"]})
        hits = r.get("hits", {}).get("hits", [])
    except Exception as e:
        print(f"[t616] Bereinigung: {str(e)[:80]}", flush=True)
        return aus
    for h in hits:
        s_ = h.get("_source") or {}
        aid = str(s_.get("asset_id") or "")
        host = str(s_.get("hostname") or "")
        if not aid or not host:
            continue
        aus["geprueft"] += 1
        try:
            a = client.search(index="ndr-assets", size=1, body={
                "query": {"term": {"_id": aid}}, "_source": False})
            if a["hits"]["hits"]:
                continue
            # asset_id ist keine Asset-Kennung (mehr). Gibt es das Asset
            # unter dem Hostnamen mit einem anderen Schluessel?
            a2 = client.search(index="ndr-assets", size=1, body={
                "query": {"term": {"hostname": {"value": host,
                                                "case_insensitive": True}}},
                "_source": ["asset_key", "hostname"]})
            hits2 = a2["hits"]["hits"]
            if not hits2:
                aus["ohne_asset"] += 1
                continue
            neuer = hits2[0]["_id"]
            if neuer == aid:
                continue
            if tun:
                client.update(index="ndr-inventory", id=h["_id"], body={
                    "doc": {"asset_id": neuer, "asset_id_alt": aid}})
            aus["umgeschrieben"] += 1
        except Exception as e:
            print(f"[t616] {aid}: {str(e)[:60]}", flush=True)
    return aus


def _asset_id(host, ip, client):
    """Dieselbe Regel wie bei den Ereignissen: ip, hostname, asset_key."""
    kandidaten = [str(k) for k in (host, ip) if k]
    if not kandidaten:
        return None
    should = []
    for k in kandidaten:
        try:
            ipaddress.ip_address(k)
            should.append({"term": {"ip": k}})
        except ValueError:
            pass
        # Der Agent schickt "PC-01", das Asset heisst anders - ein
        # term-Vergleich auf keyword ist exakt und findet dann nichts.
        should.append({"term": {"hostname": {"value": k, "case_insensitive": True}}})
        should.append({"term": {"asset_key": k}})
    try:
        r = client.search(index="ndr-assets", body={
            "size": 1,
            "query": {"bool": {"should": should, "minimum_should_match": 1}},
            "_source": ["ip", "hostname", "asset_key"],
        })
        hits = r["hits"]["hits"]
        if hits:
            s = hits[0]["_source"]
            return (s.get("asset_key") or s.get("ip") or s.get("hostname"))
    except Exception as e:
        print(f"[inventory] Asset-Suche: {str(e)[:120]}", flush=True)
    return None


def _paket_sauber(p):
    """Ein Paket aus dem Agenten-Dokument pruefen und begrenzen.

    Gibt None fuer unbrauchbare Eintraege (kein dict, kein Name).
    `kandidat`/`kandidat_quelle` sind die apt-Fassung und ihr Repository;
    beide werden immer gesetzt, damit der Leser sie nicht erraten muss.
    """
    if not isinstance(p, dict) or not p.get("name"):
        return None
    eintrag = {
        "name": str(p.get("name"))[:120],
        "version": str(p.get("version") or "")[:80],
        "quelle": str(p.get("quelle") or "unbekannt")[:20],
    }
    # Die Bundle-ID ist der einzige Weg vom Mac-App-Namen zu

    # einem CPE. Ohne sie bleibt "Wetter" ein Wort ohne Bedeutung.
    # Nur setzen, wenn da - ein Linux-Paket hat keine.
    for feld, grenze in (("bundle_id", 200), ("hersteller", 80),
                         ("kurz_version", 40), ("pfad", 300),
                         ("store_id", 20)):
        wert = p.get(feld)
        if wert:
            eintrag[feld] = str(wert)[:grenze]
    # Auflage 6: der Debian-Tracker schluesselt nach

    # Quellpaketen. `libssl3t64` steht dort nicht, `openssl` schon.
    # Ohne dieses Feld faellt die Abdeckung auf 15 % zurueck.
    qp = p.get("quelle_paket")
    if qp:
        eintrag["quelle_paket"] = str(qp)[:120]
    qv = p.get("quelle_version")
    if qv:
        eintrag["quelle_version"] = str(qv)[:120]
    prio = p.get("prioritaet")
    if prio:
        eintrag["prioritaet"] = str(prio)[:30]
    if "essentiell" in p:
        eintrag["essentiell"] = bool(p.get("essentiell"))
    # apt-Kandidat: Fassung aus dem Repository und dessen Quelle.
    # `null`/"" heisst: kein Kandidat oder kein altes Agentenfeld -
    # in beiden Faellen darf NGHLS keinen Nachfolger raten.
    kd = p.get("kandidat")
    if kd is not None and str(kd).strip():
        eintrag["kandidat"] = str(kd).strip()[:120]
        if p.get("kandidat_quelle") is not None and str(
                p.get("kandidat_quelle")).strip():
            eintrag["kandidat_quelle"] = str(p.get("kandidat_quelle"))[:200]
    return eintrag


def _registriere(app, ensure_index, client):
    """Haengt /ingest/inventory an die App."""

    def _ensure():
        try:
            if not client.indices.exists(index=INDEX):
                client.indices.create(index=INDEX, body=MAPPING)
                print(f"[inventory] {INDEX} angelegt", flush=True)
        except Exception as e:
            print(f"[inventory] Index: {str(e)[:120]}", flush=True)

    @app.post("/ingest/inventory")
    async def inventory(request: Request, authorization: str = Header(default="")):
        if not os.getenv("INGEST_TOKEN", "").strip():
            return JSONResponse({"fehler": "INGEST_TOKEN nicht gesetzt"}, 503)
        token = authorization.replace("Bearer", "").strip()
        # Geraetetoken zaehlen (wie /ingest/host). Vorher wurde hier

        # nur das globale INGEST_TOKEN verglichen - jeder Agent mit eigenem
        # Token bekam 401 und schickte nie wieder Inventar.
        _ok, _art, _asset = _tokens.pruefe_token(
            client, token, os.getenv("INGEST_TOKEN", "").strip())
        if not _ok:
            return JSONResponse({"fehler": "Token fehlt oder falsch"}, 401)

        roh = await request.body()
        if len(roh) > MAX_BYTES:
            return JSONResponse(
                {"fehler": f"zu gross: {len(roh)} Bytes, erlaubt {MAX_BYTES}. "
                           f"Pakete und Ports vorher kuerzen."}, 413)
        try:
            daten = json.loads(roh)
        except Exception as e:
            return JSONResponse({"fehler": f"kein JSON: {str(e)[:80]}"}, 400)

        host = str(daten.get("host") or "").strip()
        if not host:
            return JSONResponse({"fehler": "host fehlt"}, 400)

        # fehlt die eigene Adresse im Rumpf, gewinnt die Quell-IP

        # der Verbindung. Dieselbe Regel wie bei den Ereignissen.

        ip = daten.get("ip")
        erfasst = daten.get("erfasst_am") or _jetzt()
        tag = _tag(erfasst)

        # Grenzen: kuerzen, nicht ablehnen. Ein Rechner mit vielen Paketen
        # ist kein Fehler - aber ein Dokument mit 40.000 Eintraegen ist
        # nutzlos.
        pakete = daten.get("pakete") or []
        ports = daten.get("ports") or []
        if not isinstance(pakete, list):
            pakete = []
        if not isinstance(ports, list):
            ports = []

        gekuerzt = False
        if MAX_PAKETE and len(pakete) > MAX_PAKETE:
            pakete = pakete[:MAX_PAKETE]
            gekuerzt = True
        if len(ports) > MAX_PORTS:
            ports = ports[:MAX_PORTS]
            gekuerzt = True

        sauber_pakete = []
        for p in pakete:
            eintrag = _paket_sauber(p)
            if eintrag:
                sauber_pakete.append(eintrag)

        # Reste der Vorgaenger-Reihe gehoeren nicht in `pakete`.

        # Sie werden getrennt gefuehrt, damit nachvollziehbar bleibt, was
        # der Agent geschickt hat - aber sie zaehlen nicht als installiert.
        os_text = str(daten.get("os") or "")[:120]
        reste = [p for p in sauber_pakete
                 if _alte_fassung(os_text, p.get("version"))]
        if reste:
            sauber_pakete = [p for p in sauber_pakete
                             if not _alte_fassung(os_text, p.get("version"))]

        # GEMESSEN auf.117 - der Windows-Agent schickt die

        # installierten KBs als eigenes Feld `updates`. Uebernommen wurde
        # nur `pakete` (Registry-Software), die KB-Liste fiel weg. Der
        # Patchabgleich meldete dann "keine KB-Liste" und fand nie eine
        # Luecke - obwohl der Rechner 152 Programme und Dutzende Patches
        # meldete. KBs zaehlen jetzt als Pakete mit eigener Quelle.
        for u in (daten.get("updates") or []):
            if not isinstance(u, dict):
                continue
            kb = str(u.get("kb") or "").strip().upper()
            if not kb:
                continue
            sauber_pakete.append({
                "name": kb[:40],
                "version": str(u.get("installiert_am") or "")[:10],
                "quelle": "windows-update",
            })

        sauber_ports = []
        port_verworfen = [0]   # -23

        for p in ports:
            if not isinstance(p, dict):
                continue
            try:
                nr = int(p.get("port"))
            except Exception:
                continue
            # -23: GEMESSEN - negative Werte und alles ueber 65535

            # wurde gespeichert. Ein "Port -1" ist keine Beobachtung,
            # und 70000 ist ein Fehler des Agenten. Beides zaehlen und
            # verwerfen, statt es in den Bestand zu schreiben.
            if not (1 <= nr <= 65535):
                port_verworfen[0] += 1
                continue
            adresse = str(p.get("adresse") or "")[:60]
            sauber_ports.append({
                "proto": str(p.get("proto") or "tcp")[:6],
                "port": nr,
                "adresse": adresse,
                "prozess": str(p.get("prozess") or "")[:80],
                "nur_lokal": _nur_lokal(adresse),
                "klasse": _klasse(adresse, nr),
            })

        # Dieselbe Portnummer auf 0.0.0.0 und :: ist unter Windows derselbe
        # Listener (dual stack). Fuer die Zaehlung einmal, nicht zweimal.
        eindeutig = {(p["proto"], p["port"]) for p in sauber_ports}
        offen = len({(p["proto"], p["port"]) for p in sauber_ports
                     if p["klasse"] == "offen"})
        ephemer = len({(p["proto"], p["port"]) for p in sauber_ports
                       if p["klasse"] == "ephemer"})

        # Container. Obergrenze, damit ein Host mit 200 Containern

        # das Dokument nicht sprengt.
        sauber_container = []
        for c in (daten.get("container") or [])[:60]:
            if not isinstance(c, dict):
                continue
            try:
                neustarts = int(c.get("restarts") or 0)
            except Exception:
                neustarts = 0
            sauber_container.append({
                "name": str(c.get("name") or "")[:80],
                "image": str(c.get("image") or "")[:120],
                "state": str(c.get("state") or "")[:20],
                "status": str(c.get("status") or "")[:80],
                "compose": str(c.get("compose") or "")[:60],
                "service": str(c.get("service") or "")[:60],
                "restarts": neustarts,
                "started_at": str(c.get("started_at") or "")[:19],
                "ports": [str(p)[:40] for p in (c.get("ports") or [])][:20],
            })

        _ensure()
        # MAC zuerst - sie ist die stabile Kennung.

        macs = t31_mac.normalisiere_macs(daten.get("macs") or [])
        if not macs and daten.get("mac"):
            macs = t31_mac.normalisiere_macs([daten.get("mac")])
        uuids = daten.get("uuids") or []
        if not uuids and daten.get("uuid"):
            uuids = [daten.get("uuid")]
        # -21: GEMESSEN - `empfangen_von` wurde erst NACH

        # finde_asset gesetzt. Ein Agent ohne `ip` im Rumpf wurde also
        # ohne Adresse gesucht und als neues Asset angelegt, obwohl das
        # Geraet unter seiner Quell-IP laengst im Bestand stand.
        # Reihenfolge jetzt: Quell-IP bestimmen, als Rueckfall nehmen,
        # DANN suchen.
        empfangen_von = request.client.host if request.client else None
        if not ip and empfangen_von:
            ip = empfangen_von
        try:
            asset, _zuordnung, _abweichung = t31_mac.finde_asset(
                client, "ndr-assets", host=host, ip=ip, macs=macs,
                uuid_liste=uuids)
        except Exception as e:
            print(f"[t31] {host}: Asset-Suche: {str(e)[:100]}", flush=True)
            asset, _zuordnung = None, "fehler"
        if _zuordnung == "fehler":
            print(f"[t31] {host}: Asset-Bestand nicht lesbar - Lauf "
                  f"abgebrochen, kein Anlegen", flush=True)
            return JSONResponse({"fehler": "Asset-Bestand nicht lesbar"}, 503)
        # GEMESSEN - vaultwarden/gitea standen als Asset mit

        # `ohne_ip` und Schluessel = MAC, das Inventar aber unter
        # `asset_id = IP` (vaultwarden bis 13.12.) bzw. MAC (seit 16.12.).
        # `_asset_id()` sucht per IP UND Hostname UND asset_key und nimmt
        # den ersten Treffer - bei `ip` also das andere Dokument.
        # Jetzt gilt: der Treffer aus finde_asset (MAC/UUID zuerst) ist der
        # Schluessel; `_asset_id` nur, wenn gar kein Asset gefunden wurde.
        asset_id = asset.get("_id") if asset else None
        if not asset_id:
            asset_id = _asset_id(host, ip, client)
        if not asset_id:
            neu_a = t31_mac.asset_anlegen(client, "ndr-assets", host, ip, macs,
                                          uuid_liste=uuids)
            if neu_a:
                asset_id = neu_a.get("_id")
            else:
                # GEMESSEN - der MacBook-Report kam mit

                # asset_id unknown-10.0.10.33, aber es gab kein
                # Asset-Dokument. `asset_anlegen` lieferte None und
                # niemand sagte es. Jetzt: laut loggen und die Kennung
                # `unknown-<ip>` benutzen, damit das Geraet in
                # Inventar UND Geraeteseite dieselbe Kennung traegt.
                print(f"[t620] {host}: kein Asset und Anlegen "
                      f"fehlgeschlagen - Kennung unknown-{ip}", flush=True)
                asset_id = f"unknown-{ip}" if ip else f"unknown-{host}"
        if not asset_id:
            print(f"[t620] {host}: kein Asset und keine Kennung "
                  f"(ip/hostname fehlen)", flush=True)

        # Die IP aus dem Bericht am Asset nachtragen, wenn sie

        # fehlt (ohne_ip) - ohne den Schluessel zu aendern. Der Agent
        # meldet sie, das Asset hatte sie nie bekommen.
        if asset is not None and ip and not asset.get("ip"):
            try:
                client.update(index="ndr-assets", id=asset_id,
                              body={"doc": {"ip": ip, "ohne_ip": False,
                                            "ip_quelle": "agent_inventar"}})
                print(f"[t616] {asset_id}: IP {ip} am Asset nachgetragen",
                      flush=True)
            except Exception as e:
                print(f"[t616] {asset_id}: IP nachtragen: {str(e)[:80]}",
                      flush=True)

        doc = {
            "asset_id": asset_id,
            "hostname": host,
            "ip": ip,
            "tag": tag,
            "ts": _jetzt(),
            "erfasst_am": erfasst,
            "os": os_text,
            "kernel": str(daten.get("kernel") or "")[:120],
            "agent_version": str(daten.get("agent_version") or "")[:20],
            "paket_count": len(sauber_pakete),
            "port_count": len(eindeutig),
            "port_offen_count": offen,
            "port_ephemer_count": ephemer,
            "gekuerzt": gekuerzt,
            "pakete": sauber_pakete,
            "reste": reste[:100],
            "reste_count": len(reste),
            "ports": sauber_ports,
            "container": sauber_container,
            "container_count": len(sauber_container),
            "container_laufend": sum(1 for c in sauber_container
                                     if c.get("state") == "running"),
            # Sicherheitsbild. Zusammenfassung, keine Dateiinhalte.

            # -24: GEMESSEN - `sicherheit` wurde ungeprueft

            # uebernommen: ein Agent (oder wer sein Token hat) konnte
            # beliebige Strukturen und Groessen hineinschreiben.
            # Jetzt Whitelist: bekannte Felder, einfache Typen, Grenzen.
            "sicherheit": _sicherheit_sauber(daten.get("sicherheit")),
            # CPU-Mitigations. Whitelist-Form: Klasse -> Text (200).

            "mitigations": _mitigations_sauber(daten.get("mitigations")),
            "apt_paketlisten": (bool(daten.get("apt_paketlisten"))
                                if "apt_paketlisten" in daten else None),
            "empfangen_von": empfangen_von,
        }

        # Ein Dokument je (Asset, Tag). Ein zweiter Lauf ueberschreibt.
        #
        # -22: GEMESSEN - die Kennung kam aus `host|tag`. Wechselt

        # der Hostname (Umbenennung, DNS, anderer Name im Agenten), gab
        # es am selben Tag ZWEI Dokumente fuer dasselbe Geraet.
        # Jetzt asset_id, Hostname nur als Rueckfall.
        doc_id = hashlib.sha1(
            f"{asset_id or host}|{tag}".encode("utf-8")).hexdigest()
        try:
            if client.exists(index=INDEX, id=doc_id):
                alt = client.get(index=INDEX, id=doc_id)["_source"]
                doc["first_seen"] = alt.get("first_seen") or doc["ts"]
            else:
                doc["first_seen"] = doc["ts"]
            client.index(index=INDEX, id=doc_id, body=doc, refresh=True)
        except Exception as e:
            return JSONResponse({"fehler": f"nicht gespeichert: {str(e)[:150]}"}, 500)

        # Zusammenfassung ins Asset. Die Paketzeilen bleiben hier.

        if asset_id:
            try:
                t31_mac.schreibe_abschnitt(
                    client, "ndr-assets", asset_id, "inventar",
                    quellen={"agent": _jetzt()},
                    extra={
                        "stand": erfasst,
                        "os": doc["os"],
                        "kernel": doc["kernel"],
                        "pakete": doc["paket_count"],
                        "ports": doc["port_count"],
                        "ports_offen": doc["port_offen_count"],
                    })
            except Exception as e:
                print(f"[t32] inventar-Abschnitt: {str(e)[:120]}", flush=True)

        # Die Fundliste ist ein Standbild vom letzten Scan. Beim

        # Eingang eines Inventars gleichen wir sie ab - ein gepatchtes
        # Paket soll nicht als offen stehen bleiben, bis jemand scannt.
        abgleich = {}
        if asset_id:
            try:
                abgleich = paket_abgleich(client, asset_id, doc)
                print(f"[t255] {asset_id}: {abgleich.get('geprueft', 0)} "
                      f"Treffer geprueft, {abgleich.get('gepatcht', 0)} "
                      f"gepatcht, {abgleich.get('entfernt', 0)} entfernt, "
                      f"{abgleich.get('offen', 0)} offen", flush=True)
            except Exception as e:
                print(f"[t255] Abgleich: {str(e)[:120]}", flush=True)
                abgleich = {"fehler": str(e)[:120]}

        return {"ok": True, "gespeichert": True, "dokument": doc_id,
                "tag": tag, "asset_id": asset_id,
                "pakete": len(sauber_pakete), "ports": len(sauber_ports),
                "ports_offen": offen, "gekuerzt": gekuerzt,
                "abgleich": abgleich}

    @app.get("/api/inventory/{host}")
    def inventory_holen(host: str):
        """Was liegt fuer diesen Host? Fuer die Anzeige und fuer die Abnahme."""
        try:
            r = client.search(index=INDEX, body={
                "size": 1, "sort": [{"ts": "desc"}],
                "query": {"term": {"hostname": host}},
            })
            hits = r["hits"]["hits"]
            if not hits:
                return JSONResponse(
                    {"ok": False, "grund": f"kein Inventar fuer {host}"}, 404)
            s = hits[0]["_source"]
            return {"ok": True, "asset_id": s.get("asset_id"),
                    "hostname": s.get("hostname"), "tag": s.get("tag"),
                    "erfasst_am": s.get("erfasst_am"),
                    "os": s.get("os"), "kernel": s.get("kernel"),
                    "pakete": s.get("paket_count"),
                    "ports": s.get("port_count"),
                    "ports_offen": s.get("port_offen_count"),
                    "gekuerzt": s.get("gekuerzt")}
        except Exception as e:
            return JSONResponse({"ok": False, "grund": str(e)[:150]}, 500)

# --------------------------------------------------------------------------
# Paket-Treffer beim Inventar abgleichen



def _debian_teile(version):
    """'153.8.0esr-1~deb13u1' -> Liste von (art, wert).

    dpkg-Regel, so weit sie hier zaehlt:
      - Ziffernfolgen numerisch
      - Buchstaben lexikalisch (klein)
      - '~' sortiert VOR allem (auch vor dem Ende)
      - '+' und '.' trennen nur
    """
    aus = []
    i = 0
    v = (version or "").strip().lower()
    while i < len(v):
        c = v[i]
        if c.isdigit():
            j = i
            while j < len(v) and v[j].isdigit():
                j += 1
            aus.append((1, int(v[i:j])))
            i = j
        elif c.isalpha():
            j = i
            while j < len(v) and v[j].isalpha():
                j += 1
            aus.append((2, v[i:j]))
            i = j
        elif c == "~":
            aus.append((-1, ""))
            i += 1
        else:
            i += 1
    # dpkg: '~' < Ende < Buchstabe < Ziffer. Das Ende steht VOR den
    # Buchstaben - sonst gilt "1.0" > "1.0a" und "1-1" > "1-1+deb12u1".
    aus.append((0, ""))
    return aus


def _vergleich(ist, soll):
    """-1 wenn ist < soll, 0 wenn gleich, 1 wenn ist > soll."""
    a, b = _debian_teile(ist), _debian_teile(soll)
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else (0, "")
        y = b[i] if i < len(b) else (0, "")
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1
        if x[1] != y[1]:
            return -1 if x[1] < y[1] else 1
    return 0



# `dpkg-query -W` kennt auch Pakete im Zustand `rc` (entfernt,

# Konfiguration liegt noch) und `un`. Der Agent schickt sie mit, und damit
# behauptet das Inventar "installiert", was laengst weg ist. Erkennbar an
# der Fassung: ein Paket aus der Vorgaenger-Reihe (deb12) auf einem System
# der naechsten (trixie) ist ein Rest, kein Bestand.
_SUITE_RE = re.compile(r"[+~.](deb|ubuntu)(\d+)")


def _os_reihe(os_text):
    """(Familie, Reihennummer) des laufenden Systems, sonst None."""
    t = str(os_text or "").lower()
    for name, nummer in (("forky", 14), ("trixie", 13), ("bookworm", 12),
                         ("bullseye", 11), ("buster", 10)):
        if name in t:
            return ("deb", nummer)
    m = re.search(r"debian[^0-9]{0,12}(\d+)", t)
    if m:
        return ("deb", int(m.group(1)))
    m = re.search(r"ubuntu\s+(\d+)\.(\d+)", t)
    if m:
        return ("ubuntu", int(m.group(1)) * 100 + int(m.group(2)))
    return None


def _alte_fassung(os_text, version):
    """Fassung aus einer aelteren Reihe als das laufende System?"""
    reihe = _os_reihe(os_text)
    if not reihe:
        return False
    m = _SUITE_RE.search(str(version or ""))
    if not m:
        return False
    if m.group(1) != reihe[0]:
        return False
    try:
        return int(m.group(2)) < reihe[1]
    except ValueError:
        return False

def _inventar_vollstaendig(installiert, doc):
    """-25: Kann dieses Inventar "das Paket ist weg" belegen?


    GEMESSEN: die alte Pruefung verglich len(installiert) mit len(namen) -
    der Zahl der vom Fund betroffenen Namen. Bei 800 installierten Paketen
    und 3 Namen war die Bedingung nie wahr. Ergebnis: die Pruefung war
    wirkungslos.

    Was zaehlt, ist der BERICHT:
      - meldet der Agent, dass er gekuerzt hat (pakete_gekuerzt), ist er
        unvollstaendig;
      - meldet er eine Gesamtzahl (paket_count_gesamt), muss die
        gelieferte Zahl dazu passen;
      - ohne beides bleibt es vorsichtig: ein sehr kurzer Bericht traegt
        kein "entfernt".
    """
    if not isinstance(doc, dict):
        return False
    if doc.get("pakete_gekuerzt"):
        return False
    gesamt = doc.get("paket_count_gesamt")
    try:
        gesamt = int(gesamt)
    except (TypeError, ValueError):
        gesamt = None
    if gesamt is not None:
        return len(installiert) >= 0.5 * max(gesamt, 1)
    return len(installiert) >= 50


# -24: Was darf im Sicherheitsbild stehen?

# Nur diese Felder, nur einfache Typen. Alles andere wird verworfen - der
# Block kommt vom Agenten und ist damit fremde Eingabe.
_SICHERHEIT_FELDER = {
    "firewall": "text", "defender": "text", "antivirus": "text",
    "updates": "text", "updates_offen": "int", "verschluesselung": "text",
    "uac": "text", "secureboot": "text", "letzte_pruefung": "text",
}
_SICHERHEIT_MAX = 300


def _mitigations_sauber(roh):
    """: /sys/devices/system/cpu/vulnerabilities/* - Klasse -> Text.


    GEMESSEN wie bei `sicherheit`: ein Agent kann beliebiges

    schicken. Nur bekannte Klassenformen, Text begrenzt, max 64 Eintraege.
    """
    if not isinstance(roh, dict):
        return None
    aus = {}
    for i, (klasse, text) in enumerate(roh.items()):
        if i >= 64:
            break
        k = str(klasse or "").strip().lower()
        if not k or len(k) > 60 or not k.replace("_", "").isalnum():
            continue
        aus[k] = str(text or "").strip()[:200]
    return aus or None


def _sicherheit_sauber(roh):
    """-24: das Sicherheitsbild pruefen und begrenzen.


    GEMESSEN: `daten.get("sicherheit")` ging ungeprueft ins Dokument. Ein
    Agent konnte dort beliebige Tiefe und Groesse abliefern; das Mapping
    legt dann dynamisch Felder an, die niemand kennt.
    """
    if not isinstance(roh, dict):
        return None
    aus = {}
    for feld, art in _SICHERHEIT_FELDER.items():
        wert = roh.get(feld)
        if wert is None:
            continue
        if art == "int":
            try:
                aus[feld] = int(wert)
            except (TypeError, ValueError):
                continue
        else:
            text = str(wert).strip()
            if text:
                aus[feld] = text[:_SICHERHEIT_MAX]
    return aus or None


def _pakete_von(doc):
    """{name: version} aus einem Inventar-Dokument."""
    aus = {}
    for p in (doc.get("pakete") or []):
        if not isinstance(p, dict):
            continue
        name = p.get("name")
        if name:
            aus[str(name)] = str(p.get("version") or "")
    return aus


def _namen_eines_treffers(t):
    """Welche Paketnamen gehoeren zu diesem Treffer?"""
    namen = []
    for feld in ("pakete", "paket"):
        wert = t.get(feld)
        if isinstance(wert, list):
            namen += [str(x).strip() for x in wert if str(x).strip()]
        elif isinstance(wert, str):
            namen += [x.strip() for x in wert.split(",") if x.strip()]
    # Namen ohne Architektur-Suffix: "libegl-mesa0:amd64" -> "libegl-mesa0"
    ohne = []
    for n in namen:
        ohne.append(n)
        if ":" in n:
            ohne.append(n.split(":", 1)[0])
    gesehen = []
    for n in ohne:
        if n and n not in gesehen:
            gesehen.append(n)
    return gesehen


# Monatsnamen aus "Windows-Update 2026-Nov". Deutsch und englisch.

_MONATE = {
    "jan": 1, "feb": 2, "mar": 3, "mrz": 3, "apr": 4, "may": 5, "mai": 5,
    "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "okt": 10,
    "nov": 11, "dec": 12, "dez": 12,
}


def _monat_aus(text):
    """"Windows-Update 2026-Nov" -> "2026-11". Leer, wenn nicht lesbar."""
    import re as _re
    if not text:
        return ""
    m = _re.search(r"(20\d{2})[-\s/]([A-Za-zä]{3,9})", str(text))
    if not m:
        return ""
    jahr = int(m.group(1))
    monat = _MONATE.get(m.group(2)[:3].lower())
    if not monat:
        return ""
    return f"{jahr}-{monat:02d}"


def _hoechster_monat(doc):
    """Der hoechste Monat aus den windows-update-Eintraegen."""
    hoechster = ""
    for p in ((doc or {}).get("pakete") or []):
        if not isinstance(p, dict):
            continue
        if p.get("quelle") != "windows-update":
            continue
        v = str(p.get("version") or "").strip()
        if len(v) == 7 and v[4] == "-":
            if v > hoechster:
                hoechster = v
    return hoechster


def paket_abgleich(client, asset_id, inventar_doc, schwach_index="ndr-schwachstellen"):
    """: offene Paket-Treffer gegen das frisch gemeldete Inventar pruefen.


    Rueckgabe:
        {"geprueft": n, "gepatcht": n, "entfernt": n, "offen": n,
         "ohne_fix": n, "fehler": n}
    """
    from datetime import datetime, timezone

    z = {"geprueft": 0, "gepatcht": 0, "entfernt": 0, "offen": 0,
         "ohne_fix": 0, "fehler": 0}
    if not asset_id or not isinstance(inventar_doc, dict):
        return z

    installiert = _pakete_von(inventar_doc)
    jetzt = datetime.now(timezone.utc).isoformat()

    # Ist das Inventar vollstaendig genug, um "entfernt" zu sagen?

    # Ein Bericht ueber 3 Pakete auf einem Rechner mit 800 ist keine
    # Messung. Wir vergleichen spaeter: betroffene Namen gegen installierte.
    vollstaendig_genug = True

    try:
        r = client.search(index=schwach_index, size=500, body={
            "query": {"bool": {"must": [
                {"term": {"asset_id": str(asset_id)}},
                # auch die Windows-Treffer. Vorher blieben sie

                # fuer immer offen, weil nur "paket" gelesen wurde.
                {"terms": {"quelle": ["paket", "patch"]}},
                {"term": {"status": "offen"}},
            ]}},
            # -26: GEMESSEN - quelle fehlte hier, wurde aber

            # weiter unten geprueft (t.get("quelle") == "patch").
            # Damit lief JEDER Treffer in den falschen Zweig.
            "_source": ["paket", "pakete", "version", "fix", "cve",
                        "quelle"]})
        # die _id gehoert zum Treffer. Sie hat kein festes Format -

        # Paket-Treffer "asset|cve", Port-Treffer "asset|port|cve".
        treffer = []
        for h in r["hits"]["hits"]:
            d = dict(h["_source"])
            d["_id"] = h["_id"]
            treffer.append(d)
    except Exception:
        return z

    # Windows-Updates laufen ueber den Monat, nicht ueber den Namen.

    hoechster_monat = _hoechster_monat(inventar_doc)

    for t in treffer:
        z["geprueft"] += 1

        if str(t.get("quelle") or "") == "patch":
            fix_monat = (_monat_aus(t.get("paket"))
                         or _monat_aus(" ".join(t.get("pakete") or []))
                         or _monat_aus(t.get("fix")))
            if not fix_monat or not hoechster_monat:
                _setze(client, schwach_index, t, asset_id, {
                    "status": "offen",
                    "zuletzt_gesehen_am": jetzt,
                    "geprueft_am": jetzt,
                    "geprueft_gegen": hoechster_monat or "",
                    "geprueft_hinweis": ("Patchstand nicht vergleichbar ("
                                         f"Fix-Monat {fix_monat or '?'}, "
                                         f"installiert {hoechster_monat or '?'})"),
                }, z)
                z["offen"] += 1
                continue
            if hoechster_monat >= fix_monat:
                _setze(client, schwach_index, t, asset_id, {
                    "status": "gepatcht",
                    "behoben_grund": (f"Update {hoechster_monat} \u2265 "
                                      f"{fix_monat}"),
                    "behoben_am": jetzt, "behoben_durch": "inventar",
                    "geprueft_am": jetzt,
                    "geprueft_gegen": hoechster_monat,
                }, z)
            else:
                _setze(client, schwach_index, t, asset_id, {
                    "status": "offen",
                    "zuletzt_gesehen_am": jetzt,
                    "geprueft_am": jetzt,
                    "geprueft_gegen": hoechster_monat,
                }, z)
                z["offen"] += 1
            continue

        namen = _namen_eines_treffers(t)
        if not namen:
            z["ohne_fix"] += 1
            continue

        # 1. Ist eines der Pakete ueberhaupt noch installiert?
        vorhanden = [(n, installiert[n]) for n in namen if n in installiert]
        if not vorhanden:
            # Ein gekuerztes Inventar ist kein Beweis. Wer die Liste

            # bei 800 abschneidet, weiss nicht, ob das Paket dahinter steht.
            if inventar_doc.get("gekuerzt"):
                _setze(client, schwach_index, t, asset_id, {
                    "status": "offen",
                    "zuletzt_gesehen_am": jetzt,
                    "geprueft_am": jetzt,
                    "geprueft_gegen": "",
                    "geprueft_hinweis": ("Inventar gekuerzt - Paket nicht "
                                         "beurteilbar"),
                }, z)
                z["offen"] += 1
                continue
            # "nicht da" heisst nur dann "entfernt", wenn das

            # Inventar die Namen ueberhaupt kennen KANN. Sonst ist es ein
            # unvollstaendiger Bericht, kein entfernter Fund.
            # -25: GEMESSEN - die Bedingung verglich die GESAMTZAHL

            # installierter Pakete mit den Namen EINES Treffers. Bei 800
            # installierten und 3 Namen ist 800 < 1.5 nie wahr: die
            # Pruefung war wirkungslos, und ein gekuerzter Bericht hat
            # Funde als "entfernt" abgehakt, die es nicht waren.
            #
            # Was zaehlt, ist die Vollstaendigkeit des BERICHTs, nicht
            # die Zahl der Namen. Der Agent meldet dafuer
            # `paket_count_gesamt` und `pakete_gekuerzt`.
            if not _inventar_vollstaendig(installiert, inventar_doc):
                _setze(client, schwach_index, t, asset_id, {
                    "status": "offen",
                    "zuletzt_gesehen_am": jetzt,
                    "geprueft_am": jetzt,
                    "geprueft_gegen": "",
                    "geprueft_hinweis": ("Inventar unvollstaendig - Paket "
                                         "nicht beurteilbar"),
                }, z)
                z["offen"] += 1
                continue
            _setze(client, schwach_index, t, asset_id, {
                "status": "entfernt",
                "behoben_grund": ("Paket nicht mehr installiert ("
                                  + ", ".join(namen[:3]) + ")"),
                "behoben_am": jetzt, "behoben_durch": "inventar",
                "geprueft_am": jetzt, "geprueft_gegen": "",
            }, z)
            continue

        fix = str(t.get("fix") or "").strip()
        if not fix:
            # Kein Fix bekannt: bleibt offen, aber wir haben nachgesehen.
            # mit Hinweis, damit die Oberflaeche "Patchstand nicht

            # pruefbar" zeigen kann statt einer offenen Zeile ohne Grund.
            _setze(client, schwach_index, t, asset_id, {
                "status": "offen",
                "zuletzt_gesehen_am": jetzt,
                "geprueft_am": jetzt,
                "geprueft_gegen": ", ".join(f"{n} {v}" for n, v in vorhanden),
                "geprueft_hinweis": ("Patchstand nicht pruefbar - im Datensatz "
                                     "steht keine Fixversion"),
            }, z)
            z["ohne_fix"] += 1
            continue

        # 2. Erfuellt die installierte Fassung den Fix?
        erfuellt = [(n, v) for n, v in vorhanden if _vergleich(v, fix) >= 0]
        if erfuellt:
            n, v = erfuellt[0]
            _setze(client, schwach_index, t, asset_id, {
                "status": "gepatcht",
                "behoben_grund": f"{v} ≥ {fix}",
                "behoben_am": jetzt, "behoben_durch": "inventar",
                "geprueft_am": jetzt,
                "geprueft_gegen": f"{n} {v}",
            }, z)
        else:
            n, v = vorhanden[0]
            _setze(client, schwach_index, t, asset_id, {
                "status": "offen",
                "zuletzt_gesehen_am": jetzt,
                "geprueft_am": jetzt,
                "geprueft_gegen": f"{n} {v}",
            }, z)
            z["offen"] += 1

    try:
        client.indices.refresh(index=schwach_index)
    except Exception:
        pass
    return z


def _setze(client, index, treffer, asset_id, felder, zaehler):
    """Ein Treffer-Dokument aktualisieren.

    : Die Id kommt aus dem Treffer. Sie hat kein festes Format -

    Paket-Treffer sind "asset|cve", Port-Treffer "asset|port|cve". Eine
    Formel traefe nur eine von beiden.
    """
    doc_id = treffer.get("_id")
    if not doc_id:
        zaehler["fehler"] += 1
        return
    try:
        client.update(index=index, id=doc_id, body={"doc": felder},
                      refresh=False)
        if felder.get("status") == "gepatcht":
            zaehler["gepatcht"] += 1
        elif felder.get("status") == "entfernt":
            zaehler["entfernt"] += 1
    except Exception as e:
        text = str(e)
        if "document_missing" in text or "not_found" in text:
            # Id passt nicht (Port im Schluessel?) - ueber eine Abfrage
            # nachziehen waere ein zweiter Weg. Erst einmal zaehlen.
            zaehler["fehler"] += 1
        else:
            zaehler["fehler"] += 1
