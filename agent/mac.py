# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Identitaet ueber die MAC-Adresse.


Die IP ist ein Lease, der Hostname aendert sich beim Umbenennen. Die MAC
bleibt - solange keine Randomisierung laeuft.

    Reihenfolge:  MAC  ->  IP  ->  Hostname  ->  nichts

Was hier ausserdem passiert: die Aufnahme schreibt ihren Abschnitt

in das Asset-Dokument. Teil-Update, nie das ganze Dokument - sonst loescht
ein Dienst die Arbeit des anderen.

Gemessen am 14.11.: PC-01 hatte asset_id null, obwohl die MAC
74:56:3c:63:fc:2d laengst als Asset 192.0.2.88 existierte.
"""
import ipaddress
import re

# Was keine MAC eines Geraets ist
_KEINE_MAC = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

# Schnittstellen, die keine Geraeteidentitaet tragen
_KEINE_IF = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "wg",
             "vnet", "dummy", "bond", "vlan", "macvlan", "ip6tnl")


def normalisiere_mac(wert):
    """Klein, Doppelpunkte, keine Leerzeichen. None, wenn es keine MAC ist."""
    if not wert:
        return None
    s = str(wert).strip().lower()
    s = s.replace("-", ":").replace(".", ":").replace(" ", "")
    # aabbccddeeff -> aa:bb:cc:dd:ee:ff
    if ":" not in s and len(s) == 12:
        s = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", s):
        return None
    if s in _KEINE_MAC:
        return None
    return s


def normalisiere_macs(liste):
    """Liste von MACs saeubern, Dubletten raus, Reihenfolge erhalten."""
    out = []
    gesehen = set()
    for wert in (liste or []):
        m = normalisiere_mac(wert)
        if m and m not in gesehen:
            gesehen.add(m)
            out.append(m)
    return out[:8]          # mehr als 8 ist kein Rechner


def ist_ip(wert):
    try:
        ipaddress.ip_address(str(wert))
        return True
    except ValueError:
        return False


def finde_asset(client, index, host=None, ip=None, macs=None):
    """Das Asset zu diesem Geraet. Gibt (asset, zuordnung, abweichung).

    asset: das _source des Treffers oder None
    zuordnung: "mac" | "ip" | "hostname" | None
    abweichung: True, wenn die MAC traf und die IP eine andere ist
    """
    macs = normalisiere_macs(macs)

    # 1. MAC - die stabilste Kennung
    if macs:
        try:
            r = client.search(index=index, body={
                "size": 1,
                "query": {"terms": {"mac": macs}},
                "_source": ["asset_key", "ip", "ip_alt", "mac", "hostname",
                            "hostname_alt", "hostname_quelle", "role",
                            "status", "first_seen", "quellen"],
            })
            hits = r["hits"]["hits"]
            if hits:
                a = hits[0]["_source"]
                a["_id"] = hits[0]["_id"]
                gesehen = a.get("ip")
                abweichung = bool(ip and gesehen and str(ip) != str(gesehen))
                return a, "mac", abweichung
        except Exception as e:
            print(f"[t31] MAC-Suche: {str(e)[:100]}", flush=True)

    # 2. IP
    if ip and ist_ip(ip):
        try:
            r = client.search(index=index, body={
                "size": 1, "query": {"term": {"ip": str(ip)}},
                "_source": ["asset_key", "ip", "ip_alt", "mac", "hostname",
                            "hostname_alt", "hostname_quelle", "role",
                            "status", "first_seen", "quellen"],
            })
            hits = r["hits"]["hits"]
            if hits:
                a = hits[0]["_source"]
                a["_id"] = hits[0]["_id"]
                return a, "ip", False
        except Exception:
            pass

    # 3. Hostname - ohne Ruecksicht auf Gross-/Kleinschreibung
    if host:
        try:
            r = client.search(index=index, body={
                "size": 1,
                "query": {"bool": {"should": [
                    {"term": {"hostname": str(host).lower()}},
                    {"term": {"hostname": str(host)}},
                ], "minimum_should_match": 1}},
                "_source": ["asset_key", "ip", "ip_alt", "mac", "hostname",
                            "hostname_alt", "hostname_quelle", "role",
                            "status", "first_seen", "quellen"],
            })
            hits = r["hits"]["hits"]
            if hits:
                a = hits[0]["_source"]
                a["_id"] = hits[0]["_id"]
                return a, "hostname", False
        except Exception:
            pass

    return None, None, False


def asset_anlegen(client, index, host, ip, macs):
    """Ein Geraet, das noch kein Asset hat.

    Schluessel: die MAC, wenn es eine gibt - sonst "unknown-<ip>".
    status: "unknown", bis Name UND MAC bekannt sind.
    """
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    macs = normalisiere_macs(macs)
    key = macs[0] if macs else (f"unknown-{ip}" if ip else f"unknown-{host}")
    doc = {
        "asset_key": key,
        "ip": ip,
        "mac": macs[0] if macs else None,
        "macs": macs,
        "hostname": host,
        "hostname_quelle": "agent" if host else None,
        "status": "unknown",
        "quellen": {"agent": jetzt},
        "first_seen": jetzt,
        "last_seen": jetzt,
        "updated_at": jetzt,
        "sources": ["agent"],
    }
    try:
        client.index(index=index, id=key, body=doc, refresh=True)
        print(f"[assets] angelegt: {key} ({host}, {ip})", flush=True)
        return {"_id": key, **doc}
    except Exception as e:
        print(f"[t31] Anlegen {key}: {str(e)[:100]}", flush=True)
        return None


def schreibe_abschnitt(client, index, asset_id, abschnitt, quellen=None,
                       hostname=None, extra=None):
    """Teil-Update am Asset. Nie das ganze Dokument.

    Warum: die Discovery schreibt ihren Teil alle fuenf Minuten. Wer hier
    das ganze Dokument schreibt, loescht deren Arbeit - und umgekehrt.
    """
    body = {"doc": {abschnitt: extra or {}}, "doc_as_upsert": True}
    if quellen:
        body["doc"].setdefault("quellen", {})
        body["doc"]["quellen"] = quellen
    if hostname:
        body["doc"]["hostname"] = hostname
    try:
        client.update(index=index, id=asset_id, body=body, refresh=False)
        return True
    except Exception as e:
        print(f"[t31] Abschnitt {abschnitt} an {asset_id}: {str(e)[:120]}",
              flush=True)
        return False


def nachtrag(client, host_index, asset_index, asset_id, host, ip, hostname,
             max_dokumente=5000):
    """Ereignisse ohne asset_id nachziehen.

    Gemessen am 14.11.: 2019 Ereignisse von PC-01 lagen mit
    asset_id: null im Index. Sie sollen nicht verloren gehen.

    Sucht Dokumente, deren host der Hostname oder eine bekannte IP ist und
    die noch keine asset_id haben.
    """
    should = []
    for wert in (host, hostname, ip):
        if wert:
            should.append({"term": {"host": str(wert)}})
            should.append({"term": {"host": str(wert).lower()}})
    if not should:
        return {"geprueft": 0, "gesetzt": 0}

    query = {"bool": {
        "should": should,
        "minimum_should_match": 1,
        "must_not": [{"exists": {"field": "asset_id"}}],
    }}
    try:
        r = client.search(index=host_index, body={
            "size": 0, "query": query, "track_total_hits": True})
        geprueft = r["hits"]["total"]["value"]
    except Exception as e:
        return {"geprueft": 0, "gesetzt": 0, "fehler": str(e)[:100]}

    if geprueft == 0:
        return {"geprueft": 0, "gesetzt": 0}

    # Gedeckelt: ein Aufruf soll nicht 200.000 Dokumente umschreiben.
    query_gedeckelt = dict(query)
    query_gedeckelt = {"bool": {**query["bool"],
                                "must_not": query["bool"]["must_not"]}}
    try:
        r = client.update_by_query(index=host_index, body={
            "query": query_gedeckelt,
            "max_docs": min(geprueft, max_dokumente),
            "script": {
                "source": ("ctx._source.asset_id = params.a; "
                           "ctx._source.asset_zugeordnet = true; "
                           "ctx._source.zuordnung = params.z"),
                "lang": "painless",
                "params": {"a": asset_id, "z": "nachtrag"},
            },
        }, refresh=False, conflicts="proceed", request_timeout=120)
        gesetzt = r.get("updated", 0)
        print(f"[nachtrag] {gesetzt} von {geprueft} Ereignissen auf "
              f"{asset_id} gesetzt", flush=True)
        return {"geprueft": geprueft, "gesetzt": gesetzt}
    except Exception as e:
        print(f"[nachtrag] {str(e)[:120]}", flush=True)
        return {"geprueft": geprueft, "gesetzt": 0,
                "fehler": str(e)[:120]}


def agent_name_gewinnt(client, index, asset, host):
    """Der Rechner kennt seinen Namen besser als jede DNS-Aufloesung.

    Gemessen 14.11.: 192.0.2.88 hiess "Alexa Badezimmer", ist aber PC-01
    (MAC 74:56:3c:63:fc:2d, Domains api.anthropic.com / ase.autodesk.com).
    AdGuard hatte den Namen an der IP festgehalten.
    """
    if not host or not asset:
        return None
    alt = asset.get("hostname")
    if alt and alt.lower() == str(host).lower():
        return None            # nichts zu tun
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    body = {"doc": {
        "hostname": host,
        "hostname_quelle": "agent",
        "hostname_geaendert_am": jetzt,
    }, "doc_as_upsert": True}
    if alt:
        body["doc"]["hostname_alt"] = alt
    try:
        client.update(index=index, id=asset["_id"], body=body, refresh=True)
        print(f"[assets] Name: {asset['_id']} '{alt}' -> '{host}' "
              f"(Agent)", flush=True)
        return {"alt": alt, "neu": host}
    except Exception as e:
        print(f"[t31] Name setzen: {str(e)[:100]}", flush=True)
        return None
