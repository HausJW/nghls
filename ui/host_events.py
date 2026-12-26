# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""
Stufe 1 - Bauauftrag C: Host-Ereignisse anzeigen (`ndr-host`)


Die Aufnahme (`POST /ingest/host`, Bauauftrag A) und der Agent (B) gehören
Harry. Bis der Dienst läuft, existiert der Index nicht - und das ist kein Fehler
des Assets. Die Seite sagt dann, was fehlt, statt eine leere Tabelle zu zeigen,
die wie „nichts passiert" aussieht.

Zwei Ausgaben aus einer Quelle:
  * `letzte()` - die letzten Ereignisse eines Assets (Seite `/assets/<ip>`)
  * `aufnahme()` - eine Zeile für `/system`: Hosts, Ereignisse, letzter Eingang
  * `hosts_status` - je Host Ereignisse und letzter Eingang (Seite `/agent`, )


Felder je Ereignis (Auftrag A): ts, source, action, outcome, user, src_ip,
process, command_line, message.
"""
from datetime import datetime, timezone

import cache

INDEX = "ndr-host"
ASSET_INDEX = "ndr-assets"

client = None

# Zeitfeld: der Auftrag schreibt `ts`, ältere Fassungen `@timestamp`. Beim
# ersten Treffer gemerkt, damit nicht jede Anfrage das Mapping liest.
_zeitfeld = None

HINWEIS_FEHLT = ("Host-Aufnahme noch nicht gebaut - der Index ndr-host fehlt "
                 "")


def init(os_client):
    global client
    client = os_client


def _feld():
    """Welches Zeitfeld trägt der Index? (`ts` laut Auftrag, sonst `@timestamp`)"""
    global _zeitfeld
    if _zeitfeld:
        return _zeitfeld
    try:
        m = client.indices.get_mapping(index=INDEX)
        props = list(m.values())[0].get("mappings", {}).get("properties", {})
        for f in ("ts", "@timestamp"):
            if props.get(f, {}).get("type") == "date":
                _zeitfeld = f
                return f
    except Exception:
        pass
    return "ts"          # Annahme aus dem Auftrag; bei Fehler wird neu gefragt


def vorhanden():
    try:
        return bool(client.indices.exists(index=INDEX))
    except Exception:
        return False


def _dauer(s):
    if s is None:
        return "-"
    s = abs(s)          # das Vorzeichen ist Sache des Aufrufers
    if s < 90:
        return f"{int(s)} s"
    if s < 5400:
        return f"{int(s / 60)} min"
    if s < 172800:
        return f"{s / 3600:.1f} h".replace(".", ",")
    return f"{int(s / 86400)} Tagen"


def _alter(s):
    if not s:
        return None
    try:
        a = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return round((datetime.now(timezone.utc) - a).total_seconds())
    except Exception:
        return None


def letzte(asset_id, hostname=None, limit=20):
    """Die letzten Host-Ereignisse eines Assets.

    Zuordnung wie überall: `asset_id` aus der Aufnahme, sonst `host` gegen die
    IP oder den Hostnamen des Assets.
    """
    if not vorhanden():
        return {"zeilen": [], "hinweis": HINWEIS_FEHLT, "vorhanden": False}
    kandidaten = [asset_id] + ([hostname] if hostname else [])
    sollte = [{"term": {"asset_id": k}} for k in kandidaten]
    sollte += [{"term": {"host": k}} for k in kandidaten]
    feld = _feld()
    try:
        r = client.search(index=INDEX, body={
            "size": limit,
            "query": {"bool": {"should": sollte, "minimum_should_match": 1}},
            "sort": [{feld: {"order": "desc"}}]})
        zeilen = []
        for h in r["hits"]["hits"]:
            q = h["_source"]
            zeilen.append({
                "zeit": q.get("ts") or q.get("@timestamp"),
                "alter_s": _alter(q.get("ts") or q.get("@timestamp")),
                "source": q.get("source"),
                "action": q.get("action"),
                "outcome": q.get("outcome"),
                "user": q.get("user"),
                "src_ip": q.get("src_ip"),
                "process": q.get("process"),
                "command_line": q.get("command_line"),
                "message": q.get("message"),
            })
        letzte_s = zeilen[0].get("alter_s") if zeilen else None
        stand = None
        if letzte_s is not None:
            still = letzte_s > 600
            stand = {"alter_s": letzte_s, "still": still,
                     "text": (("still seit " if still else "empfängt - letzte vor ")
                              + _dauer(letzte_s))}
        return {"zeilen": zeilen, "hinweis": None, "vorhanden": True,
                "gesucht": kandidaten, "stand": stand}
    except Exception as e:
        # `ts` ist nur eine Annahme. Beim Wechsel sofort erneut

        # fragen, nicht erst beim naechsten Seitenaufbau.
        global _zeitfeld
        if feld != "@timestamp":
            _zeitfeld = "@timestamp"
            return letzte(asset_id, hostname, limit)
        return {"zeilen": [], "vorhanden": True,
                "hinweis": f"ndr-host nicht lesbar: {str(e)[:80]}"}


def _hostfeld():
    """`host` oder `host.keyword`? Ein `cardinality` auf ein fehlendes Feld
    liefert **0 statt Fehler** - deshalb wird das Feld bestimmt, nicht geraten."""
    try:
        m = client.indices.get_mapping(index=INDEX)
        props = list(m.values())[0].get("mappings", {}).get("properties", {})
        typ = props.get("host", {}).get("type")
        if typ == "text":
            return "host.keyword"
        if typ == "keyword":
            return "host"
    except Exception:
        pass
    return "host.keyword"


def _asset_namen():
    """host-Wert -> (ip, hostname) aus `ndr-assets`.

    Ein Rechner meldet sich je nach Quelle als IP oder als Hostname - ohne
    diese Zuordnung zählt `/system` denselben Host zweimal.
    """
    return cache.hole("asset_namen", 30, _asset_namen_berechnen)


def _asset_namen_berechnen():
    try:
        m = {}
        start = 0
        while True:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1000, "from": start,
                "_source": ["ip", "hostname"]})
            hits = r["hits"]["hits"]
            for h in hits:
                s = h.get("_source", {})
                ip, hn = s.get("ip"), s.get("hostname")
                if not ip:
                    continue
                m[ip] = (ip, hn)
                if hn:
                    m[hn] = (ip, hn)
            if len(hits) < 1000:
                break
            start += 1000
        return m
    except Exception:
        return {}


def aufnahme():
    """Eine Zeile für /system: Hosts, Ereignisse in 24 h, letzter Eingang."""
    return cache.hole("aufnahme", 5, _aufnahme_berechnen)


def _aufnahme_berechnen():
    if not vorhanden():
        return {"vorhanden": False, "text": "noch keine Aufnahme",
                "hinweis": HINWEIS_FEHLT}
    feld = _feld()

    def zahlen(hostfeld="host.keyword", frist=True):
        q = ({"range": {feld: {"gte": "now-24h", "lte": "now"}}}
             if frist else {"match_all": {}})
        r = client.search(index=INDEX, body={
            "size": 0, "track_total_hits": True, "query": q,
            "aggs": {"namen": {"terms": {"field": hostfeld, "size": 200}},
                     "letzter": {"max": {"field": feld}},
                     # Ein Zeitstempel in der Zukunft ist kein "letzte vor -25426 s":
                     # falsche Uhr auf dem Host oder falsch angehängte Zone.
                     # `global`, weil Aggregationen sonst nur den 24-h-Treffer sehen.
                     "zukunft": {"global": {}, "aggs": {"treffer": {
                         "filter": {"range": {feld: {"gt": "now"}}}}}}}})
        a = r["aggregations"]
        return (r["hits"]["total"]["value"],
                a["letzter"].get("value_as_string"),
                [b["key"] for b in a.get("namen", {}).get("buckets", [])],
                a.get("zukunft", {}).get("treffer", {}).get("doc_count", 0))

    try:
        gesamt, letzter, namen, zukunft = zahlen(_hostfeld())
    except Exception:
        try:
            gesamt, letzter, namen, zukunft = zahlen("host.keyword", False)
        except Exception:
            return {"vorhanden": True, "text": "nicht lesbar", "hinweis": None}

    if gesamt == 0 and not zukunft:
        return {"vorhanden": True, "hosts": 0, "events": 0, "zukunft": 0,
                "text": "Index da, noch keine Ereignisse", "hinweis": None}

    # IP und Hostname desselben Assets sind ein Host.
    amap = _asset_namen()
    geraete = {}
    for n in namen:
        ip, hn = amap.get(n, (n, None))
        geraete[ip] = hn
    hosts = len(geraete)
    namen_text = []
    for ip, hn in geraete.items():
        if hn and hn != ip:
            namen_text.append(f"{hn} ({ip})")
        else:
            namen_text.append(str(ip))
    if not hosts:
        host_text = "Hosts: -"
    elif hosts <= 3:
        host_text = (f"{hosts} Host" + ("" if hosts == 1 else "s") + ": " +
                     ", ".join(namen_text))
    else:
        host_text = f"{hosts} Hosts"

    letzte_s = _alter(letzter)
    if letzte_s is None:
        letzter_text = "noch keine Zeile"
    else:
        letzter_text = "letzte vor " + _dauer(max(letzte_s, 0))
    teile = [host_text,
             f"{gesamt:,}".replace(",", ".") + " Ereignisse in 24 h",
             letzter_text]
    if zukunft:
        teile.append(f"{zukunft} Zeitstempel in der Zukunft")
    return {"vorhanden": True, "hosts": hosts, "events": gesamt,
            "namen": namen_text, "letzter": letzter, "zukunft": zukunft,
            "text": " · ".join(teile), "hinweis": None}


def hosts_status(limit=50):
    """: je Host die letzten Spuren - Grundlage für „empfängt/still".


    Ein Rechner, der als IP und als Hostname meldet, ist eine Zeile. Sortiert
    nach dem jüngsten Ereignis; ein Host ohne abgeschlossene Zeile ist „wartet".

    Die Abfrage läuft über den ganzen Index und braucht einen halben
    Sekunden; /agent fragte sie doppelt (selbst und über die Übersicht).
    Fünf Sekunden Alter sind für eine Kontaktspalte unschädlich.
    """
    return cache.hole(f"hosts_status:{limit}", 5,
                      lambda: _hosts_status_berechnen(limit))


def _hosts_status_berechnen(limit=50):
    if not vorhanden():
        return {"vorhanden": False, "zeilen": [], "hinweis": HINWEIS_FEHLT}
    feld = _feld()
    hostfeld = _hostfeld()
    try:
        r = client.search(index=INDEX, body={
            "size": 0,
            "query": {"range": {feld: {"lte": "now"}}},
            "aggs": {"hosts": {"terms": {"field": hostfeld, "size": limit},
                               "aggs": {
                                   "letzter": {"max": {"field": feld}},
                                   "frist": {"filter": {"range": {
                                       feld: {"gte": "now-24h", "lte": "now"}}}},
                                   # Die Version steht in jeder Sendung. Das
                                   # Inventar laeuft nur taeglich - die Spalte
                                   # zeigte deshalb den Stand von gestern.
                                   "fassung": {"top_hits": {
                                       "size": 1,
                                       "sort": [{feld: "desc"}],
                                       "_source": ["agent_version"]}},
                                   # GEMESSEN - der Agent 0.9.12

                                   # schickt kein `ip`-Feld. Die Zeile fiel
                                   # auf den Hostnamen zurueck, der nicht zur
                                   # Asset-Schreibweise passte ("docker" vs
                                   # "Docker01"), und die Karte stand ohne
                                   # Adresse da. Das Dokument kennt aber
                                   # `asset_id`.
                                   "kennung": {"top_hits": {
                                       "size": 1,
                                       "sort": [{feld: "desc"}],
                                       "_source": ["asset_id", "ip"]}}}}}})
    except Exception as e:
        return {"vorhanden": True, "zeilen": [],
                "hinweis": f"ndr-host nicht lesbar: {str(e)[:80]}"}

    amap = _asset_namen()
    geraete = {}
    for b in r["aggregations"]["hosts"]["buckets"]:
        name = str(b["key"])
        ip, hn = amap.get(name, (name, None))
        # die gemeldete Kennung schlaegt den Namensabgleich.

        try:
            kh = b["kennung"]["hits"]["hits"]
            if kh:
                kennung = str((kh[0]["_source"] or {}).get("asset_id") or "").strip()
                if kennung and "." in kennung:
                    ip = kennung
                    hn = hn or name
        except Exception:
            pass
        e = geraete.setdefault(ip, {"ip": ip, "hostname": hn, "events": 0,
                                    "events_24h": 0, "alter_s": None, "name": name,
                                    "agent_version": None})
        try:
            fh = b["fassung"]["hits"]["hits"]
            if fh:
                v = fh[0]["_source"].get("agent_version")
                if v:
                    e["agent_version"] = v
        except Exception:
            pass
        e["events"] += b["doc_count"]
        e["events_24h"] += b.get("frist", {}).get("doc_count", 0)
        a = _alter(b["letzter"].get("value_as_string"))
        if a is not None and (e["alter_s"] is None or a < e["alter_s"]):
            e["alter_s"] = a

    # Die Fassung auf der Platte schlaegt die letzte Sendung. Ein

    # Rechner, der selten Ereignisse schickt (der Docker-Host: eines), zeigte
    # sonst monatelang die Version von damals - obwohl laengst aktualisiert.
    fassungen = {}
    try:
        ri = client.search(index="ndr-inventory", body={
            "size": 500, "sort": [{"erfasst_am": "desc"}],
            "query": {"range": {"erfasst_am": {"gte": "now-30d"}}},
            "_source": ["asset_id", "agent_version"]})
        for h in ri["hits"]["hits"]:
            q = h["_source"]
            k = q.get("asset_id")
            if k and k not in fassungen and q.get("agent_version"):
                fassungen[k] = q["agent_version"]
    except Exception:
        fassungen = {}

    def _hoeher(a, b):
        """Welche der beiden Fassungen ist die neuere? Unbekannt verliert."""
        if not a:
            return b
        if not b:
            return a
        try:
            return a if _version_tuple(a) >= _version_tuple(b) else b
        except Exception:
            return a

    zeilen = []
    for e in geraete.values():
        a = e["alter_s"]
        if a is None:
            zustand, klasse, text = "wartet", "muted", "wartet auf erste Ereignisse"
        elif a <= 300:
            zustand, klasse, text = "empfaengt", "ok", "empfängt - letzte vor " + _dauer(a)
        elif a <= 3600:
            zustand, klasse, text = "still", "warn", "still seit " + _dauer(a)
        else:
            zustand, klasse, text = "lange", "down", "lange still - letzte vor " + _dauer(a)
        zeilen.append({"ip": e["ip"], "hostname": e["hostname"],
                       "anzeige": e["hostname"] or e["ip"],
                       "agent_version": _hoeher(e.get("agent_version"),
                                                fassungen.get(e["ip"])),
                       "events": e["events"], "events_24h": e["events_24h"],
                       "alter_s": a, "zustand": zustand, "klasse": klasse, "text": text})
    zeilen.sort(key=lambda z: (z["alter_s"] is None, z["alter_s"] or 0))
    return {"vorhanden": True, "zeilen": zeilen, "hinweis": None}


def _version_tuple(text):
    """0.8.10 ist neuer als 0.8.9 - als Text waere es umgekehrt."""
    return tuple(int(z) for z in str(text).split(".") if z.isdigit())


def alter_sekunden(iso):
    """Öffentlicher Name für die Zeitrechnung - braucht dieselbe."""

    return _alter(iso)


def dauer_text(s):
    return _dauer(s)
