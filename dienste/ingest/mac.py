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
aa:bb:cc:dd:ee:2d laengst als Asset 192.0.2.88 existierte.
"""
import ipaddress
import re

# Was keine MAC eines Geraets ist
_KEINE_MAC = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

# Schnittstellen, die keine Geraeteidentitaet tragen
_KEINE_IF = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "wg",
             "vnet", "dummy", "bond", "vlan", "macvlan", "ip6tnl")


# UUIDs, die keine Geraeteidentitaet sind (VM-Platzhalter, leere)
_KEINE_UUID = (
    "00000000-0000-0000-0000-000000000000",
    "03000200-0400-0500-0006-000700080009",   # VMware-Default
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
)


def normalisiere_uuid(wert):
    """Klein, mit Bindestrichen, nur Hex. None, wenn es keine UUID ist.

    Warum klein: BIOS-Hersteller schreiben mal gross, mal klein, und
    Windows liefert in einem anderen Fall als Linux. Ohne Normalisierung
    sind es zwei Geraete.
    """
    if not wert:
        return None
    s = str(wert).strip().lower().replace("{", "").replace("}", "")
    s = s.replace(" ", "").replace("_", "-")
    # 32 Hex-Zeichen ohne Trenner -> mit
    roh = s.replace("-", "")
    if len(roh) != 32:
        return None
    try:
        int(roh, 16)
    except ValueError:
        return None
    if roh == "0" * 32 or roh == "f" * 32:
        return None
    if roh == "03000200040005000006000700080009":
        return None
    mit = "-".join([roh[:8], roh[8:12], roh[12:16], roh[16:20], roh[20:]])
    if mit in _KEINE_UUID:
        return None
    return mit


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


def normal_host(name):
    """: Hostnamen vergleichbar machen.


    Dieselbe Regel wie `_normal_host` in ingest.py - hier, weil `finde_asset`
    sie braucht und mac.py nicht von ingest.py importieren soll (Zirkel).

    "MacBook Pro von Alex"       -> macbook-pro-von-alex
    "MacBook-Pro-von-Alex.local" -> macbook-pro-von-alex
    """
    n = (name or "").strip().lower()
    for endung in (".local", ".lan", ".home", ".localdomain"):
        if n.endswith(endung):
            n = n[: -len(endung)]
    for trenner in (" ", "_", "."):
        n = n.replace(trenner, "-")
    while "--" in n:
        n = n.replace("--", "-")
    return n.strip("-")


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


def bevorzuge_mit_ip(hits):
    """Aus mehreren Treffern den echten waehlen.

    Ein Asset mit ip ist das aktive. Eines ohne ip ist ein Rest aus einem
    Test oder einer Quelle, die nur den Namen kannte. Gemessen 14.11.:
    zwei Assets mit derselben UUID, eines davon "voellig-falsch" ohne ip.
    """
    if not hits:
        return None
    if len(hits) == 1:
        return hits[0]
    mit = [h for h in hits if h["_source"].get("ip")]
    if mit:
        return mit[0]
    return hits[0]


def finde_asset(client, index, host=None, ip=None, macs=None,
                uuid_liste=None):
    """Das Asset zu diesem Geraet. Gibt (asset, zuordnung, abweichung).

    asset: das _source des Treffers oder None
    zuordnung: "uuid" | "mac" | "ip" | "hostname" | None
    abweichung: True, wenn die MAC traf und die IP eine andere ist
    """
    macs = normalisiere_macs(macs)
    uuids = [normalisiere_uuid(u) for u in (uuid_liste or [])]
    uuids = [u for u in uuids if u]

    # 1. UUID - aendert sich nur beim Mainboard-Tausch
    if uuids:
        try:
            r = client.search(index=index, body={
                "size": 5,
                "query": {"bool": {"should": [
                    {"terms": {"uuid_kw": uuids}},
                    {"terms": {"uuid.keyword": uuids}},
                ], "minimum_should_match": 1}},
                "_source": ["asset_key", "ip", "ip_alt", "mac", "macs", "uuid",
                            "hostname", "hostname_alt", "hostname_quelle",
                            "role", "status", "first_seen", "quellen"],
            })
            gewaehlt = bevorzuge_mit_ip(r["hits"]["hits"])
            if gewaehlt:
                a = dict(gewaehlt["_source"])
                a["_id"] = gewaehlt["_id"]
                gesehen = a.get("ip")
                abweichung = bool(ip and gesehen and str(ip) != str(gesehen))
                return a, "uuid", abweichung
        except Exception as e:
            print(f"[t31] UUID-Suche: {str(e)[:100]}", flush=True)
            # Lesefehler ist nicht "Geraet unbekannt": kein Anlegen.
            return None, "fehler", False

    # 2. MAC
    if macs:
        try:
            r = client.search(index=index, body={
                "size": 5,
                "query": {"bool": {"should": [
                    {"terms": {"mac": macs}},
                    {"terms": {"macs_kw": macs}},
                    {"terms": {"mac.keyword": macs}},
                ], "minimum_should_match": 1}},
                "_source": ["asset_key", "ip", "ip_alt", "mac", "hostname",
                            "hostname_alt", "hostname_quelle", "role",
                            "status", "first_seen", "quellen"],
            })
            gewaehlt = bevorzuge_mit_ip(r["hits"]["hits"])
            if gewaehlt:
                a = dict(gewaehlt["_source"])
                a["_id"] = gewaehlt["_id"]
                gesehen = a.get("ip")
                abweichung = bool(ip and gesehen and str(ip) != str(gesehen))
                return a, "mac", abweichung
        except Exception as e:
            print(f"[t31] MAC-Suche: {str(e)[:100]}", flush=True)
            return None, "fehler", False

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
        except Exception as e:
            print(f"[t31] IP-Suche: {str(e)[:100]}", flush=True)
            return None, "fehler", False

    # 3. Hostname
    # erst normalisiert (ohne.local, Trenner vereinheitlicht),

    #    dann exakt. Zwei Schreibweisen eines Geraets ("MacBook Pro von
    #    Alex" / "MacBook-Pro-von-Alex.local") treffen sich hier.
    if host:
        norm = normal_host(host)
        try:
            r = client.search(index=index, body={
                "size": 1,
                "query": {"bool": {"should": [
                    {"term": {"hostname_norm": norm}},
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
        except Exception as e:
            print(f"[t31] Hostname-Suche: {str(e)[:100]}", flush=True)
            return None, "fehler", False

    return None, None, False


def asset_anlegen(client, index, host, ip, macs, uuid_liste=None):
    """Ein Geraet, das noch kein Asset hat.

    Schluessel: die MAC, wenn es eine gibt - sonst "unknown-<ip>".
    status: "unknown", bis Name UND MAC bekannt sind.
    """
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    _war_null = str(ip or "").strip() == "0.0.0.0"
    if _war_null:
        ip = ""
    macs = normalisiere_macs(macs)
    uuids = [u for u in (normalisiere_uuid(x) for x in (uuid_liste or [])) if u]
    if _war_null and not macs and not uuids:
        return None
    if uuids:
        key = uuids[0]
    elif macs:
        key = macs[0]
    else:
        key = f"unknown-{ip}" if ip else f"unknown-{host}"
    doc = {
        "asset_key": key,
        "mac": macs[0] if macs else None,
        "macs": macs,
        "macs_kw": macs,
        "uuid_liste": uuids,
        "uuid_kw": uuids,
        "uuid": uuids[0] if uuids else None,
        "hostname": host,
        # die vergleichbare Form. Ohne sie findet Schritt 3 die

        # zweite Schreibweise nicht.
        "hostname_norm": normal_host(host) if host else None,
        "hostname_quelle": "agent" if host else None,
        "status": "unknown",
        "quellen": {"agent": jetzt},
        "first_seen": jetzt,
        "last_seen": jetzt,
        "updated_at": jetzt,
        "sources": ["agent"],
    }
    if ip:
        doc["ip"] = ip
    try:
        client.index(index=index, id=key, body=doc, op_type="create",
                     refresh=True)
        print(f"[assets] angelegt: {key} ({host}, {ip}) "
              f"(Herkunft: agent)", flush=True)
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
    doc = {abschnitt: extra or {}}
    if hostname:
        doc["hostname"] = hostname

    # Ein Teil-Update mit "quellen": {...} ERSETZT das ganze Objekt und
    # loescht die Eintraege der anderen Dienste. Punkt-Notation in "doc"
    # hat gemessen nicht gegriffen (host.letztes kam an, quellen.agent nicht).
    # Also: das Skript setzt genau einen Schluessel, alles andere bleibt.
    # Beim ersten Mal legt es "quellen" an, wenn es fehlt.
    params = {"a": abschnitt, "v": extra or {}}
    if quellen:
        params["q"] = quellen

    script = {
        "source": """
            if (ctx._source[params.a] == null) { ctx._source[params.a] = params.v; }
            else {
              for (def k : params.v.entrySet()) {
                ctx._source[params.a][k.getKey()] = k.getValue();
              }
            }
            if (params.q != null) {
              if (ctx._source.quellen == null) { ctx._source.quellen = [:]; }
              for (def k : params.q.entrySet()) {
                ctx._source.quellen[k.getKey()] = k.getValue();
              }
            }
            if (params.h != null) { ctx._source.hostname = params.h; }
        """,
        "lang": "painless",
        "params": params,
    }
    if hostname:
        params["h"] = hostname

    try:
        existiert = bool(client.exists(index=index, id=asset_id))
    except Exception as e:
        # Lesefehler != Dokument fehlt. Vorher wurde existiert=False und
        # darunter ein Skelett-Dokument geschrieben, das das vorhandene
        # Asset ueberschrieb. Bei unklarer Lage nichts anfassen.
        print(f"[t31] Pruefe {asset_id}: {str(e)[:100]}", flush=True)
        return False
    if not existiert:
        voll = dict(doc)
        if quellen:
            voll["quellen"] = dict(quellen)
        voll.setdefault("asset_key", asset_id)
        try:
            client.index(index=index, id=asset_id, body=voll,
                         op_type="create", refresh=False)
            return True
        except Exception as e:
            print(f"[t31] Anlegen {asset_id}: {str(e)[:100]}", flush=True)
            return False

    body = {"script": script}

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
    (MAC aa:bb:cc:dd:ee:2d, Domains api.anthropic.com / ase.autodesk.com).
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


def merke_kennungen(client, index, asset_id, macs=None, uuids=None):
    """UUID und MACs am Asset nachtragen, wenn sie fehlen.

    Warum das noetig ist: ein Asset, das vor entstanden ist, hat weder

    uuid noch macs. Die Aufloesung findet es ueber die MAC - aber die UUID
    landet nie im Dokument, und beim naechsten Mal sucht sie wieder ins
    Leere. Gemessen am 14.11.: product_uuid f0925d19-... kam an, das Asset
    hatte uuid: null.
    """
    macs = normalisiere_macs(macs)
    uuids = [u for u in (normalisiere_uuid(x) for x in (uuids or [])) if u]
    if not macs and not uuids:
        return False
    params = {}
    if macs:
        params["m"] = macs
    if uuids:
        params["u"] = uuids
    try:
        client.update(index=index, id=asset_id, body={
            "script": {
                "source": """
                    if (params.u != null && params.u.size() > 0) {
                      if (ctx._source.uuid_liste == null) { ctx._source.uuid_liste = []; }
                      for (def u : params.u) {
                        if (!ctx._source.uuid_liste.contains(u)) {
                          ctx._source.uuid_liste.add(u);
                        }
                      }
                      ctx._source.uuid = ctx._source.uuid_liste[0];
                      ctx._source.uuid_kw = ctx._source.uuid_liste;
                    }
                    if (params.m != null && params.m.size() > 0) {
                      if (ctx._source.macs == null) { ctx._source.macs = []; }
                      for (def m : params.m) {
                        if (!ctx._source.macs.contains(m)) {
                          ctx._source.macs.add(m);
                        }
                      }
                      if (ctx._source.mac == null) { ctx._source.mac = ctx._source.macs[0]; }
                      ctx._source.macs_kw = ctx._source.macs;
                    }
                """,
                "lang": "painless",
                "params": params,
            },
        }, refresh=False)
        return True
    except Exception as e:
        print(f"[t31] Kennungen an {asset_id}: {str(e)[:110]}", flush=True)
        return False
