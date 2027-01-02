# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Aufnahme von Host-Ereignissen.


Ein schmaler Dienst: HTTP/JSON, Token, ein Index. Kein Streaming, kein
Sammelbecken - ein Aufruf, ein Batch.

    POST /ingest/host     Ereignisse annehmen
    GET  /health          Zustand

Regeln aus dem Auftrag:
    max. 1000 Ereignisse je Aufruf          -> 413 darueber
    max. 1 MB                               -> 413 darueber
    Token PFLICHT aus INGEST_TOKEN           -> 401 ohne
    Pflichtfelder ts, source, action         -> sonst in "verworfen"
    Unbekannte Felder verwerfen, nicht speichern
    command_line auf 500 Zeichen
    _id = sha1(host|ts|source|action|message)[:32]   -> idempotent
"""
import threading
import time
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone

from maskierung import maskiere as _maskiere
import mac as t31_mac
import risiko as t32_risiko
import overrides as t38b
import tokens as b2
import einloesen as t43
from agent_endpunkte import _registriere
from inventar import _registriere as _registriere_inventar

# Regeln, die beim Eintreffen pruefen. Der Motor liegt im Collector-

# Verzeichnis; ingest laeuft im eigenen Container. Ist er nicht da, bleibt
# der Sofortalarm aus, die Aufnahme laeuft weiter (kein harter Import).
try:
    import sys as _sys
    # Der Motor liegt im Collector-Ordner. Im ingest-Image ist der nicht
    # enthalten, aber das Repo haengt unter /repo (read-only).
    for _p in ("/app/collector", "/repo/collector"):
        if _p not in _sys.path:
            _sys.path.insert(0, _p)
    import sofort as _sofort
except Exception as _e:
    _sofort = None
    print(f"[sofort] nicht geladen: {str(_e)[:120]}", flush=True)
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from opensearchpy import OpenSearch

INGEST_TOKEN = os.getenv("INGEST_TOKEN", "").strip()
PORT = int(os.getenv("INGEST_PORT", "8090"))
OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = int(os.getenv("OS_PORT", "9200"))
INDEX = os.getenv("INDEX_NAME", "ndr-host")

MAX_EVENTS = 1000

# Ereignisse je Geraet und Minute. Ein gesunder Rechner bleibt weit

# darunter; wer mehr schickt, hat einen Fehler oder wird missbraucht.
EREIGNISSE_JE_MINUTE = 1200
_zaehler = {}          # geraet -> [minute, anzahl]
_zaehler_sperre = threading.Lock()


def _bremse(geraet, anzahl):
    """True, wenn dieses Geraet sein Budget fuer diese Minute ueberschreitet."""
    minute = int(time.time() // 60)
    with _zaehler_sperre:
        stand = _zaehler.get(geraet)
        if not stand or stand[0] != minute:
            _zaehler[geraet] = [minute, anzahl]
            if len(_zaehler) > 5000:      # Speicher nicht volllaufen lassen
                _zaehler.clear()
                _zaehler[geraet] = [minute, anzahl]
            return False
        stand[1] += anzahl
        return stand[1] > EREIGNISSE_JE_MINUTE


def _rest_sekunden():
    """Wann ist die naechste Minute?"""
    return max(1, 60 - int(time.time() % 60))
MAX_BYTES = 1024 * 1024          # 1 MB
MAX_CMD = 500

PFLICHT = ("ts", "source", "action")
OPTIONAL = ("outcome", "user", "src_ip", "dst_ip", "process",
            "command_line", "message", "pid", "host", "dst_port",
            "severity", "threat", "path",
            # Der Windows-Agent baut diese Felder seit

            # 0.11.4, aber der Ingest hat sie verworfen. Gemessen 02.12.:
            # 10.000 network_connect von 0.11.4, KEINES mit `initiated`.
            # Damit konnten 37 Netz- und 163 Datei-Regeln nie greifen.
            "initiated", "dst_hostname", "src_port", "protocol",
            "target_filename", "signatur",
            # Journal-Ereignisse tragen ihre Herkunft. Ohne diese

            # beiden Felder war nicht erkennbar, aus welchem Kanal eine
            # Zeile kam und wie dringend sie war.
            "quelle_tag", "prioritaet",
            # was der Windows-Agent seit 0.9.0 mitschickt. Alle

            # optional - ein Agent 0.8.3 liefert sie nicht, und das ist
            # kein Fehler.
            "parent_process", "parent_command_line", "file_name_original",
            "integrity", "hashes", "ppid",
            # die zwei Ereignisarten, die bisher nicht ankamen.

            "file_path", "dns_query",
            # "aktuell" | "veraltet" | "unbekannt". Der Agent meldet

            # es im Umschlag; ohne dieses Feld landet es nirgends.
            "sysmon_profil",
            # A: der Agent meldet seine Version im Umschlag. Ohne

            # dieses Feld landet sie nicht im Dokument - und
            # host.agent_version bleibt leer, obwohl der Agent sie schickt.
            "agent_version",
            # warum lief das Inventar? "takt" oder "auftrag".

            # Ohne dieses Feld kann die Geraeteseite nicht unterscheiden,
            # ob ein Lauf auf Anforderung kam - und der Abnahmepunkt
            # "inventar_grund: auftrag" ist nicht pruefbar.
            "inventar_grund", "auftrag_id",
            # die Update-Meldung des Agenten (action=update_check).

            # Ohne diese drei Felder kommt sie an, ist aber leer - gemessen
            # an 138 Meldungen von Testrechner, alle ohne version/freigegeben.
            "version", "freigegeben", "ergebnis", "grund",
            # die eigene Adresse. Sie wird in Zeile 497 gelesen und

            # bei fehlendem Wert aus der Verbindung ersetzt - landete aber
            # nie im Dokument, weil sie hier fehlte.
            "ip")

client = OpenSearch([{"host": OS_HOST, "port": OS_PORT}])

MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "@timestamp": {"type": "date"},
        "ts": {"type": "date"},
        "ingested_at": {"type": "date"},
        "host": {"type": "keyword"},
        "asset_id": {"type": "keyword"},
        "asset_zugeordnet": {"type": "boolean"},
        "source": {"type": "keyword"},
        "action": {"type": "keyword"},
        "outcome": {"type": "keyword"},
        "user": {"type": "keyword"},
        "src_ip": {"type": "ip"},
        "dst_ip": {"type": "ip"},
        "dst_port": {"type": "integer"},
        # Felder fuer die Netz- und Dateiregeln.

        "src_port": {"type": "integer"},
        "initiated": {"type": "boolean"},
        "dst_hostname": {"type": "keyword"},
        "protocol": {"type": "keyword"},
        "target_filename": {"type": "keyword"},
        # -9: parent_process stand hier UND weiter unten noch

        # einmal. Ein Feld zweimal im Mapping ist mindestens
        # unnoetig, und beim Zusammenfuehren zweier Fassungen
        # entsteht daraus leicht ein Widerspruch.
        "signatur": {"type": "keyword"},
        "process": {"type": "keyword"},
        "command_line": {"type": "text"},
        "message": {"type": "text"},
        "pid": {"type": "long"},
        "severity": {"type": "keyword"},
        "threat": {"type": "keyword"},
        "path": {"type": "text"},
        "quelle_tag": {"type": "keyword"},
        "agent_version": {"type": "keyword"},
        # beide `keyword` - eine Regel und die Anzeige fragen auf

        # den genauen Wert.
        "inventar_grund": {"type": "keyword"},
        "auftrag_id": {"type": "keyword"},
        "prioritaet": {"type": "integer"},
        "empfangen_von": {"type": "ip"},
        # die Felder des Windows-Agenten ab 0.9.0. Alle `keyword`,

        # nicht `text`: eine Regel fragt auf den genauen Wert, nicht auf
        # eine Wortliste. `hashes` traegt nur den SHA256-Hexwert.
        "parent_process": {"type": "keyword"},
        "parent_command_line": {"type": "text"},
        "file_name_original": {"type": "keyword"},
        "integrity": {"type": "keyword"},
        "hashes": {"type": "keyword"},
        "ppid": {"type": "long"},
        "file_path": {"type": "text"},
        "dns_query": {"type": "keyword"},
        "sysmon_profil": {"type": "keyword"},
        # -8: GEMESSEN - diese Felder schreibt _bereinige(),

        # standen aber nicht im Mapping. OpenSearch legt sie beim
        # ersten Schreiben dynamisch an: ein Feld, das zuerst als
        # Zahl kommt, ist danach fuer Text gesperrt - und die naechste
        # Zeile mit Text scheitert.
        "ip": {"type": "ip"},
        "zuordnung": {"type": "keyword"},
        "ip_abweichung": {"type": "boolean"},
        "token_art": {"type": "keyword"},
        "version": {"type": "keyword"},
        "freigegeben": {"type": "keyword"},
        "ergebnis": {"type": "keyword"},
        "grund": {"type": "text"},
    }},
}

app = FastAPI(title="NDR Ingest", version="1.0")
# Die Verwaltungsendpunkte der Aufnahme sind nicht mehr offen.

# Die UI ruft sie ueber das Docker-Netz und schickt einen gemeinsamen
# Schluessel mit; Agenten brauchen nur die unten gelisteten Pfade.
INTERN = os.getenv("INGEST_INTERN", "")

AGENT_OFFEN = [
    ("POST", "/ingest/host"),
    ("POST", "/ingest/inventory"),
    ("GET", "/api/agenten/einloesen"),
    ("POST", "/api/agenten/einloesen"),
    ("GET", "/api/agenten/version"),
    ("POST", "/api/agenten/token/claim"),
    ("GET", "/api/agenten/auftrag"),
    ("POST", "/api/agenten/auftrag/quittung"),
    ("GET", "/api/agenten/freigabe"),
    # Sysmon-Paket fuer den Installer. Ein Microsoft-Binary ohne

    # Geheimnis; der Rechner hat beim Installieren noch kein Token.
    ("GET", "/agent/sysmon.zip"),
    # Der Einzeiler selbst. Gemessen 02.12.: `curl.../agent/install.sh`

    # lief in 401 - die Wache griff, bevor das Skript ueberhaupt ankam.
    # Das Skript enthaelt kein Geheimnis; der Einloese-Code kommt als
    # Argument ($1) oder ?key= und wird erst beim Ausfuehren geprueft.
    ("GET", "/agent/install.sh"),
    # Der Selbst-Update-Weg. Der Handler prueft selbst - Sitzung,

    # Geraete-Token, interner Kopf, Einmal-Code, Installationsschluessel.
    # Ohne diesen Eintrag kommt der Agent nie bis zu dieser Pruefung und
    # bekommt seit immer 401. Gemessen: Freigabe 0.9.4 stand, keiner

    # holte sie.
    ("GET", "/agent/download"),
]
# -15: GEMESSEN - der ganze Praefix "/api/agenten/freigabe/" war von

# der Wache ausgenommen. Damit lag auch POST /api/agenten/freigabe
# (Freigabe ANLEGEN) und GET /api/agenten/freigaben offen.
#
# Frei sind nur die zwei Endpunkte, die ein Agent wirklich braucht:
#   GET  /api/agenten/freigabe/holen          (seine Freigabe abholen)
#   POST /api/agenten/freigabe/<fid>/ergebnis (Ergebnis melden)
# Die pruefen selbst (Geräte-Token). Alles andere geht durch die Wache.
FREI_PRAEFIX = ("/ingest/", "/static/")
FREI_MUSTER = (
    __import__("re").compile(r"^/api/agenten/freigabe/holen$"),
    __import__("re").compile(r"^/api/agenten/freigabe/[^/]+/ergebnis$"),
)


def _offen(methode, pfad):
    # /healthz als Alias fuer aeltere Pakete, die noch den

    # falschen Pfad fragen. Ohne das bekommen sie 401 und halten
    # den Dienst fuer tot.
    if pfad in ("/health", "/healthz") or pfad in ("/docs", "/openapi.json", "/redoc"):
        return True
    if pfad.startswith(FREI_PRAEFIX):
        return True
    # -15: enge Muster statt Praefix.

    if any(m.match(pfad) for m in FREI_MUSTER):
        return True
    return (methode, pfad) in AGENT_OFFEN


# -16: Welche Pfade sind VERWALTUNG und brauchen den internen Kopf

# auch dann, wenn INGEST_INTERN leer ist?
#
# GEMESSEN: `if not INTERN: return await call_next(request)` - ohne
# gesetzte Variable war JEDER Endpunkt offen, auch die Verwaltung
# (Freigabe anlegen, Version freigeben, Token erzeugen und sperren,
# Risiko, Overrides). Ein Agent, der nur Ereignisse schicken darf, konnte
# damit alles.
#
# Standard ist jetzt ZU: fehlt INGEST_INTERN, antwortet die Verwaltung
# 401. Ereignisaufnahme und Agentenpfade bleiben offen - sonst waere die
# Erstinstallation blockiert.
VERWALTUNG_MUSTER = (
    __import__("re").compile(r"^/api/agenten/freigabe/?$"),
    __import__("re").compile(r"^/api/agenten/freigabe$"),
    __import__("re").compile(r"^/api/agenten/freigaben$"),
    __import__("re").compile(r"^/api/agenten/auftrag"),
    __import__("re").compile(r"^/api/agenten/version"),
    __import__("re").compile(r"^/api/agenten/token"),
    __import__("re").compile(r"^/api/agent/token"),
    __import__("re").compile(r"^/api/risiko"),
    __import__("re").compile(r"^/api/overrides"),
    __import__("re").compile(r"^/api/agenten/sperre"),
)


def _ist_verwaltung(pfad):
    return any(m.match(pfad) for m in VERWALTUNG_MUSTER)


@app.middleware("http")
async def _intern_wache(request, call_next):
    pfad = request.url.path
    if not INTERN:
        # -16: Ohne Schluessel ist die VERWALTUNG zu, nicht alles auf.

        if _offen(request.method, pfad) or not _ist_verwaltung(pfad):
            return await call_next(request)
        return JSONResponse(
            {"fehler": "nicht berechtigt",
             "grund": "Verwaltung ohne INGEST_INTERN gesperrt",
             "hinweis": "INGEST_INTERN in der .env setzen."},
            status_code=401)
    if _offen(request.method, pfad):
        return await call_next(request)
    if request.headers.get("X-NGHLS-Intern") == INTERN:
        return await call_next(request)
    # Der Installer liest `grund`, nicht `fehler`. Zwei Namen fuer

    # dieselbe Sache sind einer zu viel - hier steht beides.
    return JSONResponse(
        {"fehler": "nicht berechtigt", "grund": "nicht berechtigt",
         "hinweis": "Diese Adresse verlangt eine Anmeldung oder den "
                    "internen Kopf X-NGHLS-Intern."},
        status_code=401)



def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def ensure_index():
    try:
        if not client.indices.exists(index=INDEX):
            client.indices.create(index=INDEX, body=MAPPING)
            print(f"[ingest] {INDEX} angelegt", flush=True)
            return True
        return False
    except Exception as e:
        print(f"[ingest] Index: {str(e)[:120]}", flush=True)
        return False


def _pruefe_ts(wert):
    """Zeitstempel lesbar? Gibt (iso, fehler)."""
    if not wert:
        return None, "ts fehlt"
    if isinstance(wert, (int, float)):
        v = float(wert)
        if v > 1e12:
            v = v / 1000
        try:
            return datetime.fromtimestamp(v, timezone.utc).isoformat(), None
        except Exception:
            return None, "ts unlesbar"
    s = str(wert).strip()
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).isoformat(), None
    except Exception:
        return None, f"ts unlesbar: {s[:30]}"


def _asset_id(host, ip=None):
    """Asset suchen: ueber IP, Hostname und Schluessel.

    Gemessen am 14.11.:
      - Agent auf .117 schickt host="nghls", Asset hat hostname="nghls"
        und asset_key des Testrechners
      - {"term": {"ip": "nghls"}} wirft 400 ("not an IP string literal")
        und reisst die GANZE Query mit -> asset_id war stumm null
    Also: ip-Klausel nur mit echter IP, und Fehler nicht verschlucken.
    """
    kandidaten = [str(k) for k in (host, ip) if k]
    if not kandidaten:
        return None, False
    should = []
    for k in kandidaten:
        try:
            ipaddress.ip_address(k)
            should.append({"term": {"ip": k}})
        except ValueError:
            pass          # kein Fehler, nur keine ip-Klausel
        should.append({"term": {"hostname": k.lower()}})
        should.append({"term": {"asset_key": k}})
    try:
        r = client.search(index="ndr-assets", body={
            "size": 1,
            "query": {"bool": {"should": should,
                               "minimum_should_match": 1}},
            "_source": ["ip", "hostname", "asset_key"],
        })
        hits = r["hits"]["hits"]
        if hits:
            src = hits[0]["_source"]
            return (src.get("asset_key") or src.get("ip")
                    or src.get("hostname")), True
    except Exception as e:
        print(f"[ingest] Asset-Suche {kandidaten}: {str(e)[:160]}", flush=True)
    return None, False


def _fingerprint(host, ev):
    """Feste Id: derselbe Batch zweimal erzeugt keine Dubletten."""
    roh = "|".join([
        str(host or ""),
        str(ev.get("ts") or ""),
        str(ev.get("source") or ""),
        str(ev.get("action") or ""),
        str(ev.get("message") or "")[:200],
    ])
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()[:32]


def _ip_oder_leer(wert):
    """-6: eine IP oder ein leerer Wert.


    GEMESSEN: src_ip/dst_ip/ip wurden nur auf 45 Zeichen gekuerzt.
    "999.1.1.1" ging durch, das Feld ist im Mapping aber "ip" - der
    Schreibvorgang scheitert und das ganze Ereignis ist weg. Besser:
    das Feld leeren und das Ereignis behalten.
    """
    text = str(wert or "").strip()
    if not text:
        return ""
    try:
        import ipaddress
        return str(ipaddress.ip_address(text))
    except Exception:
        return ""


def _bereinige(ev, host, asset_id, zugeordnet, empfangen_von, zuordnung=None, ip_abweichung=False, token_art=None, agent_version=None):
    """Pflichtfelder pruefen, Unbekanntes verwerfen."""
    for feld in PFLICHT:
        if not ev.get(feld):
            return None, f"{feld} fehlt"

    ts, fehler = _pruefe_ts(ev.get("ts"))
    if fehler:
        return None, fehler

    doc = {
        "@timestamp": ts,
        "ts": ts,
        "ingested_at": _jetzt(),
        "source": str(ev["source"])[:60],
        "action": str(ev["action"])[:60],
        "host": str(ev.get("host") or host or "")[:120],
        "asset_id": asset_id,
        "asset_zugeordnet": zugeordnet,
        "zuordnung": zuordnung,
        "empfangen_von": empfangen_von,
        "token_art": token_art,
    }
    # A: die Version des Absenders, einmal je Batch aus dem Umschlag.

    if agent_version:
        doc["agent_version"] = agent_version
    if ip_abweichung:
        doc["ip_abweichung"] = True
    for feld in OPTIONAL:
        if feld in ("host",) or feld not in ev or ev[feld] in (None, ""):
            continue
        wert = ev[feld]
        if feld == "command_line":
            # zweites Netz. Ein fremder Sammler kann ungefiltert

            # einschleusen - hier wird es trotzdem maskiert.
            doc[feld] = _maskiere(str(wert))[:MAX_CMD]
        elif feld in ("dst_port", "src_port"):
            # -7: src_port lief vorher in den String-Zweig, obwohl

            # das Mapping integer verlangt. Dieselbe Behandlung wie
            # dst_port.
            try:
                doc[feld] = int(wert)
            except Exception:
                pass
        elif feld == "initiated":
            # -7: initiated fiel in den String-Zweig ("true"), das

            # Mapping sagt boolean. Ausdruecklich umwandeln.
            if isinstance(wert, bool):
                doc[feld] = wert
            else:
                doc[feld] = str(wert).strip().lower() in (
                    "1", "true", "ja", "yes", "an")
        elif feld in ("version", "freigegeben", "ergebnis", "grund"):
            # Text, immer. "0.10.1" darf nicht zur Zahl werden.

            doc[feld] = str(wert)[:120]
        elif feld == "ip":
            # Text, immer - auch wenn sie leer ankommt.

            # -6: aber PRUEFEN. Ein "999.1.1.1" wurde bisher nur

            # gekuerzt und dann in ein Feld vom Typ "ip" geschrieben -
            # das ergibt einen Mapping-Fehler und verwirft das ganze
            # Dokument.
            _w = _ip_oder_leer(wert)
            if _w:
                doc[feld] = _w
        elif feld in ("src_ip", "dst_ip"):
            # -6b: ein leeres Feld vom Typ "ip" ist ein FEHLER

            # ("'' is not an IP string literal"), kein leerer Wert -
            # das ganze Ereignis fiel weg. Ungueltig heisst hier:
            # das Feld kommt nicht ins Dokument.
            _w = _ip_oder_leer(wert)
            if _w:
                doc[feld] = _w
        elif feld == "prioritaet":
            try:
                doc[feld] = int(wert)
            except Exception:
                pass
        elif feld == "pid":
            try:
                doc[feld] = int(wert)
            except Exception:
                pass
        else:
            doc[feld] = _maskiere(str(wert))[:500]
    return doc, None


_nachtrag_gemacht = set()


def _schreibe_host_abschnitt(client, asset_id, host, docs):
    """: der Abschnitt "host" im Asset-Dokument.


    EIN Update je Batch, nicht je Ereignis.
    """
    # Nicht die letzte Zeile im Stapel, sondern das juengste Ereignis: der
    # Agent schickt Sysmon-Rueckstand und Neues gemischt, dann stand hier
    # 14:21 waehrend das juengste Ereignis von 20:43 war.
    letzte = max(docs, key=lambda d: d.get("ts") or "") if docs else {}
    abschnitt = {
        "letztes": letzte.get("ts"),
        "letzte_art": f"{letzte.get('source')}/{letzte.get('action')}",
        "agent_version": letzte.get("agent_version"),
    }
    # ereignisse_24h zaehlt der Dienst selbst - die Oberflaeche soll bei
    # jedem Seitenaufruf nicht vier Abfragen machen.
    try:
        r = client.count(index=INDEX, body={"query": {"bool": {"must": [
            {"term": {"asset_id": asset_id}},
        ], "filter": [{"range": {"ts": {"gte": "now-24h"}}}]}}})
        abschnitt["ereignisse_24h"] = r.get("count", 0)
    except Exception:
        pass

    jetzt = _jetzt()
    t31_mac.schreibe_abschnitt(
        client, "ndr-assets", asset_id, "host",
        quellen={"agent": jetzt}, extra=abschnitt)


def _nachtrag_einmal(client, asset_id, host, ip):
    """: Ereignisse ohne asset_id einmalig nachziehen."""

    from datetime import datetime, timezone
    tag = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    schluessel = f"{asset_id}|{tag}"
    if schluessel in _nachtrag_gemacht:
        return None
    _nachtrag_gemacht.add(schluessel)
    try:
        return t31_mac.nachtrag(client, INDEX, "ndr-assets", asset_id,
                                host=host, ip=ip, hostname=host)
    except Exception as e:
        print(f"[nachtrag] {str(e)[:120]}", flush=True)
        return None


def _normal_host(name):
    """: Hostnamen vergleichbar machen.


    Der Mac schickt zwei Schreibweisen fuer dasselbe Geraet:
        "MacBook Pro von Alex"          (scutil)
        "MacBook-Pro-von-Alex.local"    (gethostname)
    Ein Vergleich auf der Zeichenkette findet sie nicht zusammen. Also:
    Endung weg, Trenner vereinheitlichen, klein.
    """
    n = (name or "").strip().lower()
    for endung in (".local", ".lan", ".home", ".localdomain"):
        if n.endswith(endung):
            n = n[: -len(endung)]
    for trenner in (" ", "-", "_", "."):
        n = n.replace(trenner, "-")
    return n.strip("-")


def _asset_aus_token(request):
    """: Welches Geraet schickt? Ueber den Geraete-Token, wenn einer da ist.


    Gibt den Asset-Namen (hostname) oder None. Kein Fehler, wenn das Modul
    fehlt - dann gibt es auch keinen Token-Bezug, und der Aufrufer lehnt ab.
    """
    try:
        kopf = request.headers.get("authorization") or ""
        token = kopf.replace("Bearer", "").strip()
        if not token:
            return None
        import einloesen as _e
        asset = _e._geraet(client, token)
        if not asset:
            return None
        # Der Name steht im Inventar, nicht im Token-Dokument.
        try:
            r = client.search(index="ndr-inventory", size=1, body={
                "query": {"term": {"asset_id": str(asset)}},
                "sort": [{"erfasst_am": "desc"}],
                "_source": ["hostname"]})
            hits = r["hits"]["hits"]
            if hits:
                return (hits[0]["_source"].get("hostname") or "").strip() or None
        except Exception:
            pass
        # Kein Inventar: dann ist die asset_id der Name, wenn sie keine IP ist.
        import ipaddress as _ip
        try:
            _ip.ip_address(str(asset))
            return None          # eine IP ist kein Name
        except ValueError:
            return str(asset)
    except Exception:
        return None


@app.post("/ingest/host")
async def ingest(request: Request, authorization: str = Header(default="")):
    # 1. Token zuerst - keine Ausnahme
    if not INGEST_TOKEN:
        return JSONResponse({"fehler": "INGEST_TOKEN nicht gesetzt"}, 503)
    token = authorization.replace("Bearer", "").strip()
    # Block 2: Geräte-Token zuerst, Sammel-Token uebergangsweise weiter.
    ok, art, _asset = b2.pruefe_token(client, token, INGEST_TOKEN)
    if not ok:
        return JSONResponse({"fehler": "Token fehlt oder falsch"}, 401)

    # 2. Groesse
    roh = await request.body()
    if len(roh) > MAX_BYTES:
        return JSONResponse(
            {"fehler": f"zu gross: {len(roh)} Bytes, erlaubt {MAX_BYTES}"}, 413)

    try:
        daten = json.loads(roh)
    except Exception as e:
        return JSONResponse({"fehler": f"kein JSON: {str(e)[:80]}"}, 400)

    # Leerzeichen am Ende ("Alexa Badezimmer ") kommen aus Syslog und
    # DNS. Gemessen 15.11.: zwei Assets, die sich nur darin unterschieden.
    host = str(daten.get("host") or "").strip()
    # Ein Ereignis ohne `host` legte bisher ein Asset `unknown-` an -

    # ein Geraet ohne Namen. Jetzt: den Namen aus dem Geraete-Token holen,
    # wenn einer mitkommt; sonst ablehnen.
    if not host:
        aus_token = _asset_aus_token(request)
        if aus_token:
            host = aus_token
        else:
            return JSONResponse(
                {"fehler": "host fehlt - ein Ereignis ohne Geraetenamen "
                           "kann keinem Rechner zugeordnet werden",
                 "feld": "host"}, 400)
    ereignisse = daten.get("events")
    if not isinstance(ereignisse, list):
        return JSONResponse({"fehler": "events fehlt oder ist keine Liste"}, 400)
    # -3: REIHENFOLGE. GEMESSEN - _bremse lief VOR der

    # Groessenpruefung. Ein Batch mit 1.001 Ereignissen wurde also erst
    # gegen das Minutenbudget gerechnet und DANN verworfen: der Agent
    # verlor sein Budget fuer einen Batch, der nie angenommen wurde.
    # Erst die harte Grenze (413, kein Budget), dann die Bremse (429).
    if len(ereignisse) > MAX_EVENTS:
        return JSONResponse(
            {"fehler": f"zu viele: {len(ereignisse)}, erlaubt {MAX_EVENTS}"}, 413)

    # -4: Die Bremse haengt am GERAET, nicht an einem Feld aus dem

    # Payload. `host` und `asset_id` sind frei waehlbar - ein Agent konnte
    # mit wechselndem host beliebig viele Zaehler anlegen und die Bremse
    # umgehen. Bei einem Geraetetoken zaehlt die asset_id aus der
    # Tokenpruefung.
    _geraet = (_asset_aus_token(request) or
               str(daten.get("host") or daten.get("asset_id") or "?"))[:120]
    if _bremse(_geraet, len(ereignisse)):
        return JSONResponse(
            {"fehler": "zu viele Ereignisse in dieser Minute",
             "erlaubt": EREIGNISSE_JE_MINUTE,
             "warte_sekunden": _rest_sekunden()},
            status_code=429,
            headers={"Retry-After": str(_rest_sekunden())})

    ensure_index()

    # Die Aufnahme kennt die Quell-IP der Verbindung - sie ist

    # verlaesslicher als alles, was im Rumpf steht (der Agent kann sie
    # nicht ermitteln, ein Angreifer kann sie faelschen; die Verbindung
    # nicht). Fehlt `ip`, gewinnt sie.
    ip = daten.get("ip")
    # MAC zuerst. Sie ist die stabilste Kennung - die IP ist ein

    # Lease, der Hostname aendert sich beim Umbenennen.
    macs = t31_mac.normalisiere_macs(daten.get("macs") or [])
    if not macs and daten.get("mac"):
        macs = t31_mac.normalisiere_macs([daten.get("mac")])
    uuids = daten.get("uuids") or []
    if not uuids and daten.get("uuid"):
        uuids = [daten.get("uuid")]
    empfangen_von = request.client.host if request.client else None
    # kein `ip` im Rumpf -> die Quell-IP der Verbindung.

    if not ip and empfangen_von:
        ip = empfangen_von

    asset_suchfehler = False
    try:
        asset, zuordnung, ip_abweichung = t31_mac.finde_asset(
            client, "ndr-assets", host=host, ip=ip, macs=macs,
            uuid_liste=uuids)
    except Exception as e:
        print(f"[t31] Asset-Suche: {str(e)[:100]}", flush=True)
        asset, zuordnung, ip_abweichung = None, "fehler", False
    if zuordnung == "fehler":
        asset_suchfehler = True
    asset_id = asset.get("_id") if asset else None
    zugeordnet = asset_id is not None

    # ein Geraet, das noch kein Asset hat, wird angelegt - sonst

    # taucht ein Rechner in einem VLAN nie auf, das die Discovery nicht sieht.
    # Lesefehler sind KEIN "Geraet unbekannt" und legen nie etwas an.
    if asset is None and not asset_suchfehler:
        neu = t31_mac.asset_anlegen(client, "ndr-assets", host, ip, macs, uuid_liste=uuids)
        if neu:
            asset_id = neu.get("_id")
            zugeordnet = True
            zuordnung = "neu"

    # UUID und MACs am gefundenen Asset nachtragen, wenn sie fehlen.

    # Sonst bleibt der staerkste Schluessel ungenutzt.
    if asset is not None and asset_id and (macs or uuids):
        t31_mac.merke_kennungen(client, "ndr-assets", asset_id,
                                macs=macs, uuids=uuids)

    # der Agent-Name gewinnt gegen AdGuard/UniFi - auf JEDEM Pfad.

    # Vorher stand hier `zuordnung == "mac"`. Beim UUID-Treffer ist die
    # Zuordnung "uuid", und der alte Name blieb stehen (gemessen:
    # uuidtest-a statt uuidtest-b, hostname_alt leer).
    # Der Rechner kennt seinen Namen besser als jede DNS-Aufloesung - das
    # gilt unabhaengig davon, ueber welchen Schluessel wir ihn gefunden haben.
    if asset is not None and host and zuordnung in ("uuid", "mac", "ip"):
        t31_mac.agent_name_gewinnt(client, "ndr-assets", asset, host)

    docs = []
    verworfen = []
    for i, ev in enumerate(ereignisse):
        if not isinstance(ev, dict):
            verworfen.append({"index": i, "grund": "kein Objekt"})
            continue
        doc, fehler = _bereinige(ev, host, asset_id, zugeordnet,
                                 empfangen_von, zuordnung, ip_abweichung,
                                 art, daten.get("agent_version"))
        if fehler:
            verworfen.append({"index": i, "grund": fehler})
            continue
        doc["_id"] = _fingerprint(host, ev)
        docs.append(doc)

    # 3. Schreiben - idempotent ueber _id
    #
    # -5/10: GEMESSEN - die Liste `geschrieben` fehlte. Danach lief

    # der Sofortregel-Lauf ueber ALLE `docs`, also auch ueber die
    # bereits vorhandenen (jeder wiederholte Batch haette einen zweiten
    # Alarm erzeugt), und der Host-Abschnitt bekam Dokumente, die gar
    # nicht gespeichert wurden (ein Index-Fehler hinterliess einen
    # Zeitstempel, den es nicht gibt).
    neu = 0
    vorhanden = 0
    geschrieben = []
    for doc in docs:
        doc_id = doc.pop("_id")
        try:
            if client.exists(index=INDEX, id=doc_id):
                vorhanden += 1
                continue
            client.index(index=INDEX, id=doc_id, body=doc, refresh=False)
            neu += 1
            geschrieben.append(doc)
        except Exception as e:
            verworfen.append({"index": -1, "grund": f"{doc_id}: {str(e)[:60]}"})

    try:
        client.indices.refresh(index=INDEX)
    except Exception:
        pass

    # Alarme beim Eintreffen, nicht beim naechsten Detektor-Lauf.

    # Nur die NEUEN Dokumente - ein wiederholter Batch (Idempotenz) darf
    # keinen zweiten Alarm erzeugen.
    if _sofort is not None and neu:
        try:
            for doc in geschrieben:
                for a in _sofort.pruefe(doc, client):
                    _sofort.schreibe([a], client)
        except Exception as e:
            print(f"[sofort] {str(e)[:120]}", flush=True)

    # EIN Update, nicht je Ereignis. Der Abschnitt "host" gehoert

    # der Aufnahme, "quellen.agent" sagt, wann sie zuletzt etwas sah.
    if asset_id and geschrieben:
        try:
            _schreibe_host_abschnitt(client, asset_id, host,
                                     geschrieben)
        except Exception as e:
            print(f"[t32] host-Abschnitt: {str(e)[:120]}", flush=True)

    # beim ersten Mal pruefen, ob alte Ereignisse ohne asset_id

    # herumliegen. Einmal je (Asset, Tag), nicht bei jedem Batch.
    nachtrag_ergebnis = None
    if asset_id and neu:
        nachtrag_ergebnis = _nachtrag_einmal(client, asset_id, host, ip)

    return {
        "angenommen": neu,
        "bereits_vorhanden": vorhanden,
        "verworfen": verworfen,
        "asset_id": asset_id,
        "zugeordnet": zugeordnet,
        "zugeordnet_ueber": zuordnung,
        "ip_abweichung": ip_abweichung,
        "nachtrag": nachtrag_ergebnis,
    }




# --- : Endpunkte fuer die Agentenseite ---

# In einer eigenen Datei (agent_endpunkte.py), weil ingest.py sonst weiter
# waechst und die Zip-Erzeugung nichts mit der Aufnahme zu tun hat.
_registriere(app, ensure_index, client, INDEX, _fingerprint, _jetzt)

# Inventar (Pakete, lauschende Ports) - eigener Index, eigener Weg.

_registriere_inventar(app, ensure_index, client)

# Risiko-Abschnitt. Liest ndr-risk, schreibt ins Asset.

t32_risiko._registriere(app, client)

# Konsistenzbericht und Overrides.

t38b._registriere(app, client)

# Block 2: Token je Geraet.
b2._registriere(app, client)

# Mit dem Update retten, was eine Rotation ausgesperrt hat.

# Laeuft beim Start des Ingests, ist idempotent und braucht keinen Zugriff
# auf die Rechner - deshalb heilt es auch fremde Installationen.
try:
    b2.rettung_nach_update(client)
except Exception as e:
    print(f"[tokens] Rettung uebersprungen: {str(e)[:90]}", flush=True)

# Einloesen und Freigaben.

t43._registriere(app, client)


@app.get("/health")
@app.get("/healthz")
def health():
    """-2: /health sagte IMMER "ok".


    GEMESSEN: jeder OpenSearch-Fehler wurde zu n=0, die Antwort blieb 200
    mit "ok": true. Ein Dienst, der nicht schreiben kann, meldete sich
    gesund - uptime-Waechter und Loadbalancer haben das geglaubt.

    Jetzt: 503, wenn OpenSearch nicht antwortet oder INGEST_TOKEN fehlt.
    Der Befund nennt, was fehlt.
    """
    befunde = []
    n = 0
    try:
        n = client.count(index=INDEX)["count"]
    except Exception as e:
        befunde.append("OpenSearch: %s" % str(e)[:80])
    if not INGEST_TOKEN:
        befunde.append("INGEST_TOKEN fehlt")

    koerper = {"ok": not befunde, "index": INDEX, "dokumente": n,
               "token_gesetzt": bool(INGEST_TOKEN)}
    if befunde:
        koerper["befunde"] = befunde
        from starlette.responses import JSONResponse
        return JSONResponse(koerper, status_code=503)
    return koerper


if __name__ == "__main__":
    import uvicorn
    ensure_index()
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
