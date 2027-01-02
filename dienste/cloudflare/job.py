# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cloudflare als Quelle.


Liest DNS-Zone, Tunnel-Konfiguration und Tageswerte ueber die Cloudflare-API
und schreibt sie nach `ndr-cloudflare`. Daraus abgeleitet: welche Dienste von
aussen erreichbar sind (`exposition.oeffentlich` am Asset) - die Zahl, die der
Risikobewertung bisher fehlt.

    python job.py pruefen     einmalige Pruefung, gibt einen Satz aus
    python job.py             Dauerlauf: DNS+Tunnel stuendlich, Analytics alle 15 Min

Der Token liegt in config/quellen.env (0600), nie in der Umgebung und nie im Log.
"""
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.cloudflare.com/client/v4"
QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
OS_URL = os.getenv("OS_URL", "http://opensearch:9200")
INDEX = "ndr-cloudflare"
ASSETS = "ndr-assets"
Takt_config = int(os.getenv("CLOUDFLARE_TAKT_CONFIG", "3600"))
# -9: GEMESSEN - die Variable steht in docker-compose, wurde aber

# nie gelesen. Analytics liefen im vollen Lauf mit, ihr Takt war
# wirkungslos. Jetzt eigener Zeiger und eigener Takt.
Takt_analytics = int(os.getenv("CLOUDFLARE_TAKT_ANALYTICS", "0"))
_letzte_analytics = [0.0]

# Ports, die nicht ins Internet gehoeren.

ADMIN_PORTS = {22, 23, 3389, 5900, 5901, 5000, 5001, 9000, 9090, 8080, 8443, 32400}


def protokoll(art, **felder):
    """Eine Zeile je Vorgang. Keine Geheimnisse, keine Nachrichteninhalte."""

    zeile = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "art": art}
    zeile.update(felder)
    print(json.dumps(zeile, ensure_ascii=False), flush=True)


def lies_quellen():
    """config/quellen.env lesen. Fehlt sie, ist die Quelle einfach nicht eingerichtet."""
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                schluessel, wert = zeile.split("=", 1)
                werte[schluessel.strip()] = wert.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    except OSError as fehler:
        # Rechte: der Token liegt 0600/0640 und der Container laeuft als eigener Nutzer.
        werte["_fehler"] = f"Konfiguration nicht lesbar ({QUELLEN}): {fehler.strerror or fehler}"

    # -8: GEMESSEN - der Dateikopf sagt "nie in der Umgebung", hier

    # stand aber ein Fallback auf CLOUDFLARE_TOKEN/ACCOUNT/ZONE. Zwei
    # Wahrheiten fuer ein Geheimnis.
    # Entscheidung: nur die Datei. Der Token ist ein Secret; die Umgebung
    # landet in `docker inspect` und in jedem Absturzbericht.
    # Fehlt er in der Datei, sagt der Aufrufer das - stiller Rueckfall
    # ist bei einem Geheimnis die schlechtere Wahl.
    return werte


def api(pfad, methode="GET", koerper=None, token=None):
    """Ein Aufruf gegen die Cloudflare-API. Gibt (status, daten) zurueck, wirft nicht."""
    url = API + pfad
    daten = None
    kopf = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if koerper is not None:
        daten = json.dumps(koerper).encode()
    anfrage = urllib.request.Request(url, data=daten, method=methode, headers=kopf)
    try:
        with urllib.request.urlopen(anfrage, timeout=30) as antwort:
            return antwort.status, json.loads(antwort.read().decode() or "{}")
    except urllib.error.HTTPError as fehler:
        try:
            return fehler.code, json.loads(fehler.read().decode() or "{}")
        except Exception:
            return fehler.code, {}
    except Exception as fehler:
        return 0, {"fehler": str(fehler)}


def fehlertext(status, daten):
    """Was der Nutzer lesen soll - nicht der Code, sondern der Grund."""
    # Gemessen 17.11.: ein unbrauchbarer Token kommt als 400 mit Code 6003
    # ("Invalid request headers"), nicht als 401.
    codes = {e.get("code") for e in (daten.get("errors") or []) if isinstance(e, dict)}
    if status in (400, 401) and (codes & {6003, 6103, 9106, 9109, 10000}):
        return "Token ungueltig oder abgelaufen (400/6003) - neu kopieren?"
    if status == 401:
        return "Token abgelehnt (401) - neu erzeugen?"
    if status == 403:
        fehlt = daten.get("errors") or []
        if fehlt:
            return "Es fehlt ein Recht: " + str(fehlt[0].get("message", ""))[:120]
        return "Es fehlt ein Recht (403) - Zone/DNS/Read, Analytics/Read, Tunnel/Read"
    if status == 429:
        return "Zu viele Anfragen (429) - naechster Versuch beim naechsten Takt"
    if status == 0:
        return "Cloudflare nicht erreichbar: " + str(daten.get("fehler", ""))[:120]
    return f"Cloudflare antwortet {status}: {str(daten)[:120]}"


def pruefen():
    """Der Test-Knopf. Ein Aufruf, ein Satz, der etwas aussagt."""
    q = lies_quellen()
    token = q.get("CLOUDFLARE_TOKEN", "")
    if not token:
        return {"ok": False, "satz": q.get("_fehler") or "Kein Token hinterlegt."}

    status, daten = api("/user/tokens/verify", token=token)
    if status != 200 or not daten.get("success"):
        return {"ok": False, "satz": fehlertext(status, daten)}

    status, zonen = api("/zones?per_page=50", token=token)
    if status != 200:
        return {"ok": False, "satz": fehlertext(status, zonen)}
    zonen = (zonen.get("result") or [])
    if not zonen:
        return {"ok": False, "satz": "Der Token sieht keine Zone - ist er auf 'alle Zonen' gesetzt?"}

    gesucht = q.get("CLOUDFLARE_ZONE", "")
    if gesucht:
        # -4: GEMESSEN - bei einem Tippfehler in CLOUDFLARE_ZONE

        # fiel der Code auf `zonen[:1]` zurueck und arbeitete mit einer
        # FREMDEN Zone weiter. Jetzt: Abbruch. Nur ohne gesetzte Zone
        # darf die erste genommen werden.
        _treffer = [z for z in zonen if z.get("name") == gesucht]
        if not _treffer:
            return {"ok": False,
                    "satz": f"Zone {gesucht!r} nicht sichtbar - "
                            f"CLOUDFLARE_ZONE pruefen"}
        zonen = _treffer

    teile, probleme = [], []
    records = 0
    for zone in zonen:
        s, d = api(f"/zones/{zone['id']}/dns_records?per_page=100", token=token)
        if s == 200:
            records += len(d.get("result") or [])
        else:
            probleme.append("DNS: " + fehlertext(s, d))

    account = q.get("CLOUDFLARE_ACCOUNT", "")
    tunnel_satz = "kein Account angegeben"
    if account:
        s, d = api(f"/accounts/{account}/cfd_tunnel?is_deleted=false", token=token)
        if s == 200:
            tunnels = d.get("result") or []
            ingress = 0
            for t in tunnels:
                s2, d2 = api(f"/accounts/{account}/cfd_tunnel/{t['id']}/configurations", token=token)
                if s2 == 200:
                    ingress += len(((d2.get("result") or {}).get("config") or {}).get("ingress") or [])
            tunnel_satz = f"{len(tunnels)} Tunnel mit {ingress} Diensten"
        else:
            probleme.append("Tunnel: " + fehlertext(s, d))

    von = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 7 * 86400))
    bis = time.strftime("%Y-%m-%d", time.gmtime())
    frage = ('{ viewer { zones(filter:{zoneTag:"%s"}) { httpRequests1dGroups(limit:1, '
             'filter:{date_geq:"%s", date_leq:"%s"}) { sum { requests } } } } }'
             % (zonen[0]["id"], von, bis))
    s, d = api("/graphql", "POST", {"query": frage}, token=token)
    if s != 200:
        analytics = "fehlt das Recht Analytics/Read"
    elif not (d.get("data") or {}).get("viewer"):
        analytics = "antwortet, aber ohne Daten (Filter?)"
    else:
        analytics = "verfuegbar"

    satz = (f"Verbunden. {len(zonen)} Zone(n) ({', '.join(z['name'] for z in zonen[:3])}), "
            f"{records} DNS-Records, {tunnel_satz}, Analytics: {analytics}.")
    if probleme:
        satz += " Teilfehler: " + " | ".join(probleme)
    return {"ok": not probleme, "satz": satz, "zonen": [z["name"] for z in zonen]}


def os_call(pfad, methode="GET", koerper=None):
    url = OS_URL + pfad
    daten = json.dumps(koerper).encode() if koerper is not None else None
    anfrage = urllib.request.Request(url, data=daten, method=methode,
                                    headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(anfrage, timeout=30) as antwort:
        return json.loads(antwort.read().decode() or "{}")


def index_anlegen():
    """Jeder neue Index wird vom Code angelegt, nicht von Hand."""
    try:
        os_call(f"/{INDEX}", "HEAD")
        return
    except urllib.error.HTTPError as fehler:
        if fehler.code != 404:
            raise
    os_call(f"/{INDEX}", "PUT", {"mappings": {"properties": {
        "art": {"type": "keyword"}, "zone": {"type": "keyword"},
        "name": {"type": "keyword"}, "typ": {"type": "keyword"},
        "inhalt": {"type": "keyword"}, "proxied": {"type": "boolean"},
        "tunnel": {"type": "keyword"}, "status": {"type": "keyword"},
        "tag": {"type": "keyword"}, "datum": {"type": "keyword"},
        "anfragen": {"type": "long"}, "threats": {"type": "long"},
        "bytes": {"type": "long"}, "uniques": {"type": "long"},
        "gesehen": {"type": "date"}, "erstlauf": {"type": "boolean"},
        "schwere": {"type": "integer"}, "text": {"type": "text"},
        "quelle": {"type": "keyword"}}}})


def doc_id(*teile):
    return hashlib.sha1("|".join(str(t) for t in teile).encode()).hexdigest()[:40]


def schreibe(art, docs):
    """Bulk-Schreibung, 500er Schritte.

    -2/3: GEMESSEN - zwei Fehler an einer Stelle:

      `d.pop("_id")` entfernte die Kennung aus dem uebergebenen Dict; die
      Aufrufer benutzten es danach weiter und hatten kein `_id` mehr.
      Die Bulk-Antwort wurde nie gelesen: OpenSearch liefert HTTP 200
      auch bei einzelnen Fehlern, der Connector meldete alles als
      geschrieben.
    Jetzt: `d["_id"]` lesen (nichts entfernen), items auswerten.
    Rueckgabe: (geschrieben, fehlgeschlagen, fehlertexte).
    """
    if not docs:
        return 0, 0, []
    _ok, _fehler, _texte = 0, 0, []
    for i in range(0, len(docs), 500):
        block = docs[i:i + 500]
        zeilen = []
        for d in block:
            kopf = {"_index": INDEX}
            if d.get("_id"):
                kopf["_id"] = d["_id"]
            zeilen.append(json.dumps({"index": kopf}))
            # `_id` ist ein Metadatenfeld und darf nicht im Dokument stehen -
            # OpenSearch lehnt sonst JEDEN Schreibvorgang ab
            # ("failed to parse field [_id] of type [_id]").
            zeilen.append(json.dumps({k: v for k, v in d.items() if k != "_id"},
                                     ensure_ascii=False))
        koerper = ("\n".join(zeilen) + "\n").encode()
        anfrage = urllib.request.Request(
            OS_URL + "/_bulk?refresh=false", data=koerper, method="POST",
            headers={"Content-Type": "application/x-ndjson"})
        try:
            with urllib.request.urlopen(anfrage, timeout=60) as antwort:
                roh = antwort.read() or b"{}"
            daten = json.loads(roh)
        except Exception as e:
            _fehler += len(block)
            _texte.append("bulk: " + str(e)[:80])
            continue
        for item in (daten.get("items") or []):
            eintrag = list(item.values())[0] if item else {}
            if eintrag.get("error"):
                _fehler += 1
                if len(_texte) < 5:
                    _texte.append(str(eintrag["error"].get("reason") or
                                   eintrag["error"])[:110])
            else:
                _ok += 1
    return _ok, _fehler, _texte


def hole_dns(token, zonen):
    docs = []
    for zone in zonen:
        seite = 1
        while True:
            s, d = api(f"/zones/{zone['id']}/dns_records?per_page=100&page={seite}", token=token)
            if s != 200:
                protokoll("fehler", quelle="cloudflare", teil="dns", text=fehlertext(s, d))
                break
            ergebnis = d.get("result") or []
            for r in ergebnis:
                docs.append({
                    "_id": doc_id("dns", zone["name"], r.get("name"), r.get("type"), r.get("content")),
                    "art": "dns", "zone": zone["name"], "name": r.get("name"),
                    "typ": r.get("type"), "inhalt": r.get("content"),
                    "proxied": bool(r.get("proxied")), "ttl": r.get("ttl"),
                    "geaendert": r.get("modified_on"), "gesehen": zeit(),
                    "quelle": "cloudflare"})
            info = d.get("result_info") or {}
            if seite >= int(info.get("total_pages") or 1):
                break
            seite += 1
    return docs


def hole_tunnel(token, account):
    docs, ingress_liste = [], []
    s, d = api(f"/accounts/{account}/cfd_tunnel?is_deleted=false", token=token)
    if s != 200:
        protokoll("fehler", quelle="cloudflare", teil="tunnel", text=fehlertext(s, d))
        return docs, ingress_liste
    if not (d.get("result") or []):
        # Gemessen 17.11.: ohne das Konto-Recht antwortet Cloudflare mit 200 und
        # einer LEEREN Liste, nicht mit 403. "Keine Tunnel" und "darf nicht schauen"
        # sehen also gleich aus - das muss im Protokoll stehen, sonst liest es
        # jemand als "nichts ist oeffentlich".
        protokoll("hinweis", quelle="cloudflare", teil="tunnel",
                  text=("keine Tunnel sichtbar - falls einer laeuft, fehlt das Recht "
                        "Account/Cloudflare Tunnel/Read"))
    for t in d.get("result") or []:
        s2, d2 = api(f"/accounts/{account}/cfd_tunnel/{t['id']}/configurations", token=token)
        # -5: GEMESSEN - bei einem Fehler von /configurations blieb

        # `ingress = []`. "Nicht lesbar" sah damit aus wie "keine
        # Ingress-Regeln" - und die Oberflaeche zeigte "0 Regeln", wo in
        # Wahrheit niemand nachgesehen hat.
        # Jetzt: None heisst nicht ermittelbar, und der Fehler steht im
        # Dokument.
        ingress, _fehler = [], None
        if s2 == 200:
            ingress = ((d2.get("result") or {}).get("config") or {}).get("ingress") or []
        else:
            ingress, _fehler = None, fehlertext(s2, d2)
            protokoll("fehler", quelle="cloudflare", teil="tunnel",
                      text="Konfiguration nicht lesbar: " + str(_fehler)[:90])
        eintraege = ([{"hostname": i.get("hostname"), "dienst": i.get("service")}
                      for i in ingress if i.get("hostname")]
                     if ingress is not None else [])
        ingress_liste.extend(eintraege)
        docs.append({"_id": doc_id("tunnel", t["id"]), "art": "tunnel",
                     "tunnel": t.get("name"), "status": t.get("status"),
                     "ingress": eintraege,
                     "ingress_nicht_ermittelbar": _fehler,
                     "gesehen": zeit(), "quelle": "cloudflare"})
    return docs, ingress_liste


def hole_analytics(token, zonen):
    docs = []
    for zone in zonen:
        von = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 30 * 86400))
        bis = time.strftime("%Y-%m-%d", time.gmtime())
        frage = ('{ viewer { zones(filter:{zoneTag:"%s"}) { '
                 'httpRequests1dGroups(limit:30, filter:{date_geq:"%s", date_leq:"%s"}) '
                 '{ dimensions { date } sum { requests threats bytes } '
                 'uniq { uniques } } } } }' % (zone["id"], von, bis))
        s, d = api("/graphql", "POST", {"query": frage}, token=token)
        if s != 200:
            protokoll("fehler", quelle="cloudflare", teil="analytics", text=fehlertext(s, d))
            continue
        gruppen = (((d.get("data") or {}).get("viewer") or {}).get("zones") or [{}])[0]
        for g in gruppen.get("httpRequests1dGroups") or []:
            tag = (g.get("dimensions") or {}).get("date")
            summe = g.get("sum") or {}
            docs.append({"_id": doc_id("analytics", zone["name"], tag), "art": "analytics",
                         "zone": zone["name"], "datum": tag,
                         "anfragen": summe.get("requests"), "threats": summe.get("threats"),
                         "bytes": summe.get("bytes"),
                         "uniques": (g.get("uniq") or {}).get("uniques"),
                         "gesehen": zeit(), "quelle": "cloudflare"})
    return docs


def zeit():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def ziel_aus_dienst(dienst):
    """'http://192.0.2.52:8123' -> ('192.0.2.52', 8123). Auch localhost/relative Formen."""
    if not dienst:
        return None, None
    treffer = re.search(r"(?:https?|tcp|ssh)://([^:/]+)(?::(\d+))?", dienst)
    if not treffer:
        return None, None
    host = treffer.group(1)
    port = int(treffer.group(2) or (443 if dienst.startswith("https") else 80))
    return host, port


def erreichbarkeit(hostname):
    """Antwortet der oeffentliche Name wirklich?

    Gemessen 17.11. an beispiel.test: die Tunnel-Konfiguration enthielt den Namen,
    der Dienst lief intern (Kestrel, Port 8096), aber es gab keinen DNS-Eintrag.
    Der erste Entwurf fragte zusaetzlich http:// und bekam dort 200 - ein falsches
    "erreichbar". Deshalb: nur https, und ein fehlendes Zertifikat ist ein Befund,
    kein Ausnahmefall.
    """
    try:
        anfrage = urllib.request.Request(f"https://{hostname}/", method="GET",
                                         headers={"User-Agent": "nghls-exposition"})
        with urllib.request.urlopen(anfrage, timeout=8) as antwort:
            return {"erreichbar": True, "code": antwort.status,
                    "weg": "cloudflare" if antwort.headers.get("cf-ray") else "direkt"}
    except urllib.error.HTTPError as fehler:
        if fehler.code in (502, 503, 504, 1033):
            return {"erreichbar": False, "code": fehler.code, "grund": "Dienst antwortet nicht"}
        return {"erreichbar": True, "code": fehler.code,
                "weg": "cloudflare" if fehler.headers.get("cf-ray") else "direkt"}
    except Exception as fehler:
        text = str(fehler)
        if "UNRECOGNIZED_NAME" in text or "CERTIFICATE" in text.upper():
            return {"erreichbar": False, "code": None, "grund": "kein Zertifikat fuer diesen Namen"}
        return {"erreichbar": False, "code": None, "grund": text[:60]}


def exposition_setzen(ingress_liste, dns_namen=None, zugaenge=None, zugaenge_24=None):
    """Schreibt je Asset, was von aussen erreichbar ist. Gibt (assets, befunde) zurueck."""
    je_ip = {}
    befunde = []
    for e in ingress_liste:
        host, port = ziel_aus_dienst(e.get("dienst"))
        if not host or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            continue
        probe = erreichbarkeit(e["hostname"])
        eintrag = {"hostname": e["hostname"], "port": port, "weg": "tunnel",
                   "erreichbar": probe["erreichbar"], "code": probe.get("code")}
        if probe.get("grund"):
            eintrag["grund"] = probe["grund"]
        if dns_namen is not None and e["hostname"] not in dns_namen:
            # Im Tunnel eingetragen, aber niemand findet den Namen.
            eintrag["erreichbar"] = False
            eintrag["grund"] = "kein DNS-Eintrag fuer diesen Namen"
        eintrag["anfragen_7t"] = (zugaenge or {}).get(e["hostname"], 0)
        eintrag["anfragen_24h"] = (zugaenge_24 or {}).get(e["hostname"], 0)
        je_ip.setdefault(host, []).append(eintrag)
        if port in ADMIN_PORTS:
            befunde.append({"art": "befund", "regel": "C3", "schwere": 4,
                            "text": f"{e['hostname']} veroeffentlicht einen Verwaltungsport ({port})",
                            "asset_hinweis": host, "gesehen": zeit(), "quelle": "cloudflare"})
    if not je_ip:
        return 0, befunde, []

    # -6: GEMESSEN - gesucht wurden nur Assets, deren IP in `je_ip`

    # steht. Eine ENTFERNTE Freigabe erreichte ihr Asset damit nie:
    # `exposition.oeffentlich` blieb `true`, und die Oberflaeche zeigte
    # weiter eine Freigabe, die laengst weg ist.
    # Jetzt: auch Assets mit GESETZTER Exposition, die diesmal nicht mehr
    # freigegeben sind, werden zurueckgesetzt.
    anfrage = {"query": {"bool": {"should": [
        {"terms": {"ip": list(je_ip.keys())}},
        {"exists": {"field": "exposition.oeffentlich"}},
    ], "minimum_should_match": 1}}, "size": 500,
        "_source": ["ip", "exposition"]}
    treffer = os_call(f"/{ASSETS}/_search", "POST", anfrage).get("hits", {}).get("hits", [])
    zahl = 0
    for h in treffer:
        ip = h["_source"].get("ip")
        _alt = (h["_source"].get("exposition") or {}).get("oeffentlich")
        if ip in je_ip:
            _neu = je_ip[ip]
        elif _alt:
            # Nicht mehr freigegeben - ausdruecklich zuruecksetzen.
            _neu = []
        else:
            continue
        os_call(f"/{ASSETS}/_update/{h['_id']}", "POST",
                {"doc": {"exposition": {"oeffentlich": _neu,
                                        "quelle": "cloudflare",
                                        "stand": zeit()}}})
        zahl += 1
    return zahl, befunde, [e for liste in je_ip.values() for e in liste]


def _sekunden(ts):
    try:
        return time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except Exception:
        return None


def exposition_befunde(eintraege):
    """P2: im Tunnel eingetragen, aber von aussen nicht erreichbar."""
    return [{"art": "befund", "regel": "P2", "schwere": 1,
             "text": (f"{e['hostname']} steht im Tunnel, ist aber von aussen nicht erreichbar"
                      + (f" ({e['grund']})" if e.get("grund") else "")),
             "gesehen": zeit(), "quelle": "cloudflare"}
            for e in eintraege if e.get("hostname") and not e.get("erreichbar")]


def zustand_fortschreiben(eintraege):
    """Seit wann ist ein Name von aussen erreichbar?

    Der Nutzer oeffnet nur, wenn er es braucht (Reise). Genau dafuer ist die Dauer
    die wichtige Zahl: "seit 6 Stunden offen" ist die Frage, die niemand stellt,
    wenn er muede von der Reise kommt. Beim ersten Sehen wird kein Alarm erzeugt.
    """
    bisher = {}
    try:
        r = os_call(f"/{INDEX}/_search", "POST", {"size": 200, "query": {"term": {"art": "zustand"}}})
        for h in r.get("hits", {}).get("hits", []):
            q = h["_source"]
            bisher[q.get("hostname")] = q
    except Exception:
        pass

    jetzt_ts = zeit()
    docs, befunde = [], []
    for e in eintraege:
        hn = e.get("hostname")
        if not hn:
            continue
        offen = bool(e.get("erreichbar"))
        vorher = bisher.get(hn) or {}
        gleich = (vorher.get("erreichbar") == offen)
        seit = vorher.get("seit") if gleich and vorher.get("seit") else jetzt_ts
        dauer = 0.0
        start = _sekunden(seit)
        if start:
            dauer = max(0.0, (time.time() - start) / 3600.0)
        docs.append({"_id": doc_id("zustand", hn), "art": "zustand", "hostname": hn,
                     "erreichbar": offen, "seit": seit, "stunden": round(dauer, 1),
                     "gesehen": jetzt_ts, "quelle": "cloudflare"})
        if offen and vorher and not vorher.get("erreichbar"):
            befunde.append({"art": "befund", "regel": "P0", "schwere": 1,
                            "text": f"{hn} ist jetzt von aussen erreichbar",
                            "gesehen": jetzt_ts, "quelle": "cloudflare"})
        if (not offen) and vorher.get("erreichbar"):
            befunde.append({"art": "befund", "regel": "P3", "schwere": 1,
                            "text": f"{hn} ist wieder geschlossen",
                            "gesehen": jetzt_ts, "quelle": "cloudflare"})

    # -7: GEMESSEN - geschrieben wurde nur fuer aktuelle `eintraege`.

    # Ein Hostname, der aus der Tunnel-Konfiguration VERSCHWINDET, bekam
    # nie ein "geschlossen" und stand fuer immer auf "erreichbar".
    # Jetzt: was in diesem Lauf nicht mehr vorkommt, wird geschlossen.
    _aktuell = {str(e.get("hostname")) for e in eintraege
                if e.get("hostname")}
    for hn, vorher in bisher.items():
        if not hn or hn in _aktuell:
            continue
        if not vorher.get("erreichbar"):
            continue
        docs.append({"_id": doc_id("zustand", hn), "art": "zustand",
                     "hostname": hn, "erreichbar": False,
                     "seit": jetzt_ts, "stunden": 0.0,
                     "gesehen": jetzt_ts, "quelle": "cloudflare",
                     "geschlossen_grund": "nicht mehr in der "
                                          "Tunnel-Konfiguration"})
        befunde.append({"art": "befund", "regel": "P3", "schwere": 1,
                        "text": f"{hn} ist nicht mehr im Tunnel - "
                                f"geschlossen",
                        "gesehen": jetzt_ts, "quelle": "cloudflare"})
    return docs, befunde


def hole_analytics_host(token, zone, stunden=168):
    """Zugriffe je Hostname - nur ueber Cloudflare, also nur von aussen.

    Die Tagesgruppen (httpRequests1dGroups) kennen keinen Host; die adaptiven
    Gruppen schon (gemessen 17.11.). Ohne diese Zahl weiss man nur, dass etwas
    erreichbar ist - nicht, ob jemand hinsieht.
    """
    bis = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    von = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - stunden * 3600))
    frage = ('{ viewer { zones(filter:{zoneTag:"%s"}) { httpRequestsAdaptiveGroups('
             'limit:100, filter:{datetime_geq:"%s", datetime_leq:"%s"}, orderBy:[count_DESC]) '
             '{ count dimensions { clientRequestHTTPHost } } } } }' % (zone, von, bis))
    s, d = api("/graphql", "POST", {"query": frage}, token=token)
    if s != 200 or not (d.get("data") or {}).get("viewer"):
        return {}
    zonen = (d["data"]["viewer"] or {}).get("zones") or []
    if not zonen:
        return {}
    return {g["dimensions"]["clientRequestHTTPHost"]: int(g["count"])
            for g in (zonen[0].get("httpRequestsAdaptiveGroups") or [])
            if g.get("dimensions", {}).get("clientRequestHTTPHost")}


def befund_dns(dns_docs):
    """C4: Namenseintrag ohne Proxy.

    Zwei verschiedene Dinge, die nicht denselben Satz bekommen duerfen:
      oeffentliche IP  -> der Dienst ist wirklich von aussen erreichbar
      private IP       -> die Adresse ist weltweit abfragbar und verraet das
                          interne Netz; erreichbar ist sie von aussen nicht
    """
    befunde = []
    for d in dns_docs:
        if d.get("proxied") or d.get("typ") not in ("A", "AAAA"):
            continue
        ziel = str(d.get("inhalt") or "")
        try:
            intern = ipaddress.ip_address(ziel).is_private
        except ValueError:
            intern = False
        if intern:
            befunde.append({"art": "befund", "regel": "C4", "schwere": 2,
                            "text": (f"{d.get('name')} ist oeffentlich abfragbar und zeigt auf die interne "
                                     f"Adresse {ziel} - verraet das eigene Netz, ist von aussen aber nicht erreichbar"),
                            "gesehen": zeit(), "quelle": "cloudflare"})
        else:
            befunde.append({"art": "befund", "regel": "C4", "schwere": 3,
                            "text": (f"{d.get('name')} zeigt ohne Cloudflare-Proxy direkt auf {ziel} "
                                     f"- die oeffentliche Adresse ist bekannt"),
                            "gesehen": zeit(), "quelle": "cloudflare"})
    return befunde


def lauf():
    q = lies_quellen()
    token = q.get("CLOUDFLARE_TOKEN", "")
    account = q.get("CLOUDFLARE_ACCOUNT", "")
    if not token:
        return {"ok": False, "hinweis": q.get("_fehler") or "kein Token - Quelle nicht eingerichtet"}
    s, d = api("/zones?per_page=50", token=token)
    if s != 200:
        return {"ok": False, "fehler": fehlertext(s, d)}
    zonen = d.get("result") or []
    gesucht = q.get("CLOUDFLARE_ZONE", "")
    if gesucht:
        if not [x for x in zonen if x.get("name") == gesucht]:
            return {"ok": False, "satz": "Zone nicht sichtbar - CLOUDFLARE_ZONE pruefen"}
        zonen = [x for x in zonen if x.get("name") == gesucht]

    # Die Konto-ID steht in der Zone - niemand muss sie abtippen.

    if not account and zonen:
        account = str((zonen[0].get("account") or {}).get("id") or "")

    dns = hole_dns(token, zonen)
    tunnel, ingress = ([], [])
    if account:
        tunnel, ingress = hole_tunnel(token, account)
    # -9b: Takt anwenden. Ist CLOUDFLARE_TAKT_ANALYTICS gesetzt

    # (z. B. 900), laufen die Analytics hoechstens so oft - der
    # Konfigurationslauf selbst bleibt bei seinem Takt.
    _jetzt_s = time.time()
    if Takt_analytics > 0 and _letzte_analytics[0] and \
            (_jetzt_s - _letzte_analytics[0]) < Takt_analytics:
        analytics = {"hosts": {}, "hinweis": "Takt noch nicht um",
                     "naechste_in_s": int(Takt_analytics -
                                          (_jetzt_s - _letzte_analytics[0]))}
        print("[cloudflare] Analytics: Takt noch nicht um", flush=True)
    else:
        analytics = hole_analytics(token, zonen)
        _letzte_analytics[0] = _jetzt_s

    index_anlegen()
    # Zugriffe je Hostname: 7 Tage und 24 Stunden
    zugaenge_7 = {}
    zugaenge_24 = {}
    for z in zonen:
        zugaenge_7.update(hole_analytics_host(token, z["id"], 168))
        zugaenge_24.update(hole_analytics_host(token, z["id"], 24))
    if zugaenge_7:
        protokoll("zugriffe", quellen=len(zugaenge_7),
                  summe_7t=sum(zugaenge_7.values()), summe_24h=sum(zugaenge_24.values()))

    anzahl_assets, befunde, eintraege = exposition_setzen(
        ingress, {d.get("name") for d in dns}, zugaenge_7, zugaenge_24)
    for e in eintraege:
        if e["anfragen_24h"]:
            befunde.append({"art": "befund", "regel": "Z1", "schwere": 2,
                            "text": (f"{e['hostname']} hatte in 24 Stunden {e['anfragen_24h']} "
                                     f"Zugriffe von aussen"),
                            "gesehen": zeit(), "quelle": "cloudflare"})
    zustaende, zustand_befunde = zustand_fortschreiben(eintraege)
    befunde += zustand_befunde
    befunde += befund_dns(dns)
    for b in befunde:
        b["_id"] = doc_id("befund", b["regel"], b.get("text", ""))
    # -3b: schreibe() gibt jetzt (ok, fehler, texte) zurueck.

    # Die Zahlen werden gesammelt, die Fehler durchgereicht.
    _ok = _fehlt = 0
    _texte = []
    for _art, _docs in (
            ("dns", dns), ("tunnel", tunnel), ("analytics", analytics),
            ("zustand", zustaende),
            ("zugriff", [{"_id": doc_id("zugriff", h), "art": "zugriff",
                          "hostname": h, "anfragen_7t": n,
                          "anfragen_24h": zugaenge_24.get(h, 0),
                          "gesehen": zeit(), "quelle": "cloudflare"}
                         for h, n in zugaenge_7.items()]),
            ("befund", befunde)):
        _o, _f, _t = schreibe(_art, _docs)
        _ok += _o
        _fehlt += _f
        _texte.extend(_t[:2])
    gesamt = _ok
    # -3b: `ok` ist nur wahr, wenn ALLES geschrieben wurde.

    return {"ok": _fehlt == 0, "zonen": len(zonen), "dns": len(dns),
            "tunnel": len(tunnel), "ingress": len(ingress),
            "analytics": len(analytics),
            "assets_oeffentlich": anzahl_assets, "befunde": len(befunde),
            "docs": gesamt, "nicht_geschrieben": _fehlt,
            "fehler": _texte[:5]}


def _status_schreiben(ergebnis):
    """T-Lauf: was der letzte Lauf zuletzt getan hat - fuer die Oberflaeche.

    Ohne diesen Eintrag weiss die Seite nicht, ob der Connector laeuft und
    woran er scheitert (z. B. 'Konfiguration nicht lesbar: Permission denied').
    """
    try:
        doc = {"_id": "cloudflare-lauf", "art": "lauf", "gesehen": zeit(),
               "quelle": "cloudflare"}
        for k, v in (ergebnis or {}).items():
            # Zaehler mit n_ davor: `ingress`/`tunnel` sind im Index
            # Objektfelder (Ingress-Regeln) - eine Zahl dort wird abgelehnt
            # ("object mapping for [ingress] ... found a concrete value").
            if k in ("zonen", "dns", "tunnel", "ingress", "analytics"):
                k = "n_" + k
            if k in ("fehler", "texte"):
                v = str(v)[:300]
            doc[k] = v
        if not doc.get("text"):
            teile = []
            for k in ("hinweis", "fehler", "satz"):
                if ergebnis.get(k):
                    teile.append(str(ergebnis[k]))
            if ergebnis.get("nicht_geschrieben"):
                teile.append(f"{ergebnis['nicht_geschrieben']} Dokumente nicht geschrieben")
            if teile:
                doc["text"] = "; ".join(teile)[:300]
        _o, _f, _t = schreibe("lauf", [doc])
        if _f:
            protokoll("fehler", teil="status", text="; ".join(str(x) for x in _t)[:120])
    except Exception as f:
        protokoll("fehler", teil="status", text=str(f)[:120])


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("pruefen", "test"):
        print(json.dumps(pruefen(), ensure_ascii=False))
        return 0
    protokoll("start", dienst="cloudflare", takt=Takt_config,
              analytics=Takt_analytics or "im selben Lauf")
    naechster = 0.0
    while True:
        jetzt = time.time()
        if jetzt >= naechster:
            try:
                ergebnis = lauf()
                _status_schreiben(ergebnis)
                protokoll("lauf", **ergebnis)
                # Kein oder ungueltiger Token: nach zwei Minuten nochmal, damit ein
                # frisch eingetragener Token nicht eine Stunde auf sich warten laesst.
                naechster = jetzt + (120 if not ergebnis.get("ok") else Takt_config)
            except Exception as fehler:  # der Dienst darf nie sterben
                protokoll("fehler", quelle="cloudflare", text=str(fehler)[:200])
                _status_schreiben({"ok": False, "text": str(fehler)[:200]})
                naechster = jetzt + 300
        time.sleep(20)


if __name__ == "__main__":
    sys.exit(main())
