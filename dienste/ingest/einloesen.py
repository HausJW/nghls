# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" B und C: Token einloesen und Update-Freigaben.


Zwei Dinge, ein Weg:

B - Einloesen
    Ein Einmal-Token (24 h, genau einmal) wird gegen ein Geraete-Token
    getauscht. Das Geraete-Token wird nur als Hash gespeichert.

C - Freigaben
    Der Server schreibt nur "diese Pakete sind fuer dieses Geraet
    freigegeben bis dann". Der Agent holt sie bei seinem Takt und fuehrt
    sie selbst aus. Kein eingehender Port, kein Dauerkanal.

Die Regeln aus dem Auftrag, die hier im Code stehen:
    nur vorhandene Pakete, nur die freigegebenen Versionen
    apt-get install --only-upgrade, kein full-upgrade (kein Aufruf im Code)
    Gueltigkeit 48 h, danach "abgelaufen" und nichts passiert
    eine Freigabe je Geraet und Art, neue ersetzt die alte
    idempotent: zweimal holen ergibt dasselbe
"""
import hashlib
import json
import os
import time
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, Response

TOKENS = "ndr-tokens"
EINMAL = "ndr-einmal-tokens"
FREIGABEN = "ndr-freigaben"

# Ein Installationscode wird im selben Zug benutzt. 24 h war ein

# Tag offene Tuer pro Code.
EINMAL_GUELTIG_S = 15 * 60

# Sitzungspruefung. Liegt neben dieser Datei.

try:
    import sitzung as _sitzung
except Exception as _e:      # pragma: no cover
    _sitzung = None
    print(f"[t138] sitzung.py fehlt: {str(_e)[:80]}", flush=True)
FREIGABE_GUELTIG_S = 48 * 3600


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _nicht_gefunden(e):
    return (getattr(e, "status_code", None) == 404
            or "404" in str(e) or "NotFound" in type(e).__name__)


def _ohne_anmeldung_erlaubt():
    """: Darf ohne Sitzung ausgestellt werden?


    Nur, wenn der Betreiber die Anmeldung ausdruecklich abgeschaltet hat
    (NGHLS_ANMELDUNG_PFLICHT=false, etwa fuer die Entwicklung) ODER wenn
    er es fuer die Codeausgabe ausdruecklich erlaubt. Vorgabe: nein.
    """
    if str(os.getenv("NGHLS_ANMELDUNG_PFLICHT", "true")).lower() in (
            "0", "false", "nein"):
        return True
    return str(os.getenv("NGHLS_TOKEN_OHNE_SITZUNG", "")).lower() in (
        "1", "true", "ja")


# Fristen fuer Einmal-Codes.

EINMAL_NACH_BENUTZUNG_S = 7 * 86400      # benutzte Codes 7 Tage aufheben


def _raeume_einmal_auf(client):
    """Abgelaufene und unbenutzte Codes loeschen.

    Laeuft beim Ausstellen eines neuen Codes. Gibt zurueck, wie viele weg
    sind - fuer das Log.

    ZWEI FRISTEN:
        gueltig_bis < jetzt  UND  benutzt_am fehlt   -> weg
        benutzt_am < jetzt - 7 Tage                  -> weg

    Ein noch gueltiger Code wird NIE angefasst, auch nicht wenn er
    unbenutzt ist.
    """
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz
    jetzt = _dt.now(_tz.utc)
    kurz = (jetzt + _td(seconds=1)).isoformat()          # 1 s Luft
    alt = (jetzt - _td(seconds=EINMAL_NACH_BENUTZUNG_S)).isoformat()
    weg = 0
    for query, was in (
            ({"bool": {"must": [
                {"range": {"gueltig_bis": {"lte": kurz}}},
            ], "must_not": [{"exists": {"field": "benutzt_am"}}]}},
             "abgelaufen"),
            ({"range": {"benutzt_am": {"lte": alt}}}, "benutzt"),
    ):
        try:
            r = client.delete_by_query(
                index=EINMAL, body={"query": query},
                refresh=False, conflicts="proceed")
            n = int(r.get("deleted") or 0)
            weg += n
            if n:
                print(f"[t164] {n} Einmal-Code(s) {was} entfernt",
                      flush=True)
        except Exception as e:
            print(f"[t164] Aufraeumen ({was}): {str(e)[:80]}", flush=True)
    return weg


def _hash(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _zeit(wert):
    try:
        return datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
    except Exception:
        return None


EINMAL_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "token_hash": {"type": "keyword"},
        "hostname": {"type": "keyword"},
        "erstellt": {"type": "date"},
        "gueltig_bis": {"type": "date"},
        "benutzt_am": {"type": "date"},
        "benutzt_von": {"type": "keyword"},
        "asset_id": {"type": "keyword"},
    }},
}

FREIGABE_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "asset_id": {"type": "keyword"},
        "art": {"type": "keyword"},
        "pakete": {"type": "keyword"},
        "versionen": {"type": "object", "enabled": False},
        "bis": {"type": "date"},
        "von": {"type": "keyword"},
        "erstellt": {"type": "date"},
        "status": {"type": "keyword"},
        "ergebnis": {"type": "object", "enabled": False},
        "geholt_am": {"type": "date"},
        "erledigt_am": {"type": "date"},
    }},
}


def _t138_melde():
    """: Beim ersten Aufruf sagen, ob geprueft wird."""

    if getattr(_t138_melde, "_getan", False):
        return
    _t138_melde._getan = True
    if _sitzung is None:
        print("[t138] WARNUNG: sitzung.py fehlt - KEINE Pruefung", flush=True)
    else:
        print(_sitzung.zustand(), flush=True)


def _ensure(client):
    for idx, mapping in ((EINMAL, EINMAL_MAPPING),
                         (FREIGABEN, FREIGABE_MAPPING)):
        try:
            if not client.indices.exists(index=idx):
                client.indices.create(index=idx, body=mapping)
                print(f"[t43] {idx} angelegt", flush=True)
        except Exception as e:
            print(f"[t43] {idx}: {str(e)[:80]}", flush=True)


def _geraet(client, token):
    """Welches Geraet schickt? Nur Geraete-Token, kein Sammel-Token."""
    if not token:
        return None
    try:
        r = client.search(index=TOKENS, body={
            "size": 1,
            "query": {"bool": {"must": [
                {"term": {"token_hash": _hash(token)}},
            ], "must_not": [{"term": {"gesperrt": True}}]}},
            "_source": ["asset_id"],
        })
        hits = r["hits"]["hits"]
        if hits:
            return hits[0]["_source"].get("asset_id")
    except Exception:
        pass
    return None


# je Plattform eine Datei und ein Muster. Der Linux-Agent schreibt

# `VERSION = "..."`, der Windows-Agent `$VERSION = "..."`. Vorher wurde nur
# die Linux-Datei gelesen - die UI zeigte als "freigegeben" immer die
# Linux-Fassung, und ein Windows-Rechner bekam eine Nummer, die er nie hatte.
AGENT_DATEIEN = {
    "linux": ("agent/nghls-host-agent.py",
              r'^VERSION\s*=\s*"([^"]+)"'),
    "windows": ("agent/windows/nghls-host-agent.ps1",
                r'^\$VERSION\s*=\s*"([^"]+)"'),
    # der Mac. Dieselbe Form wie Linux (Python, kein `$`).

    "macos": ("agent/macos/nghls-host-agent.py",
              r'^VERSION\s*=\s*"([^"]+)"'),
}

_BASIS_ORTE = ("/repo", "/app",
               __import__("os").path.dirname(__import__("os").path.abspath(
                   __file__)))


def _version_aus(datei, muster):
    """Eine Version aus einer Datei lesen. None, wenn nicht gefunden."""
    import os
    import re
    for basis in _BASIS_ORTE:
        pfad = os.path.join(basis, datei)
        try:
            with open(pfad, encoding="utf-8-sig") as f:
                m = re.search(muster, f.read(), re.M)
            if m:
                return m.group(1)
        except Exception:
            continue
    return None


def paket_versionen():
    """{"linux": "0.9.0", "windows": "0.9.0"} - je Plattform.

    Fehlt eine Datei, ist der Wert None. Nicht geraten, nicht aus der
    anderen Plattform geliehen: eine falsche Nummer ist schlimmer als eine
    fehlende.
    """
    aus = {}
    for plattform, (datei, muster) in AGENT_DATEIEN.items():
        aus[plattform] = _version_aus(datei, muster)
    return aus


def _paket_version():
    """Die Linux-Version - fuer alte Aufrufer, die nur eine Zahl wollen.

    : bleibt bestehen, gibt aber jetzt `linux` zurueck. Was vorher

    implizit galt (nur Linux wurde gelesen), steht damit ausdruecklich da.
    """
    return paket_versionen().get("linux")


def _registriere(app, client):

    # ------------------------------------------------------------ B
    @app.post("/api/agenten/einmal-token")
    async def einmal_token(request: Request):
        """Ein Einmal-Token ausstellen - 15 min gueltig, genau einmal.

        : NUR fuer Angemeldete. Vorher konnte jeder, der :8090

        erreicht, sich Codes ausstellen, einloesen und Ereignisse
        schreiben - der Master-Token war weg, aber der Automat stand offen.
        """
        # Sitzung pruefen. Ist kein Geheimnis gesetzt, gibt es

        # keine Pruefung - das wird beim Start laut gesagt, nicht still.
        # Ist die Anmeldung abgeschaltet, gilt das auch hier -

        # sonst holt die UI ohne Cookie keinen Code, und der Download
        # scheitert bei „Anmeldung aus". Der Betreiber hat sie bewusst
        # abgeschaltet.
        if not _ohne_anmeldung_erlaubt():
            if _sitzung is not None and _sitzung.pruefbar():
                w = _sitzung.benutzer_aus_request(request)
                if not w:
                    return JSONResponse(
                        {"ok": False, "fehler": "Anmeldung erforderlich",
                         "grund": "Anmeldung erforderlich - im Browser "
                                  "anmelden, dann auf /agent den Einmal-Code "
                                  "holen. Ohne Sitzung gibt es keinen Code.",
                         }, 401)
            else:
                return JSONResponse(
                    {"ok": False,
                     "grund": "Server ohne Sitzungsgeheimnis - Einmal-Codes "
                              "aus Sperre. NGHLS_SESSION_SECRET setzen."}, 503)
        try:
            daten = await request.json()
        except Exception:
            daten = {}
        hostname = str(daten.get("hostname") or "").strip()[:120] or None

        _ensure(client)
        # erst aufraeumen, dann ausstellen. So ist der neue Code

        # nie im Aufraeum-Fenster.
        try:
            _raeume_einmal_auf(client)
        except Exception as e:
            print(f"[t164] Aufraeumen: {str(e)[:80]}", flush=True)
        token = secrets.token_urlsafe(24)
        doc = {
            "token_hash": _hash(token),
            "hostname": hostname,
            "erstellt": _jetzt(),
            "gueltig_bis": (datetime.now(timezone.utc)
                            + timedelta(seconds=EINMAL_GUELTIG_S)).isoformat(),
            "benutzt_am": None,
            "benutzt_von": None,
            "asset_id": None,
        }
        try:
            client.index(index=EINMAL, id=_hash(token)[:32], body=doc,
                         refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:120]}, 500)

        return {"ok": True, "token": token, "gueltig_s": EINMAL_GUELTIG_S,
                "hinweis": "Einmal-Token. Wird beim Einloesen verbraucht."}

    @app.post("/api/agenten/einloesen")
    async def einloesen(request: Request):
        """Einmal-Token gegen Geraete-Token tauschen."""
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)

        einmal = str(daten.get("token") or "").strip()
        if not einmal:
            return JSONResponse(
                {"ok": False, "grund": "kein Token"}, 400)

        _ensure(client)
        h = _hash(einmal)
        try:
            # -11: MIT _seq_no/_primary_term lesen - sonst laesst

            # sich der Verbrauch nicht bedingt schreiben.
            _ganz = client.get(index=EINMAL, id=h[:32])
            doc = dict(_ganz["_source"])
            doc["_seq_no"] = _ganz.get("_seq_no")
            doc["_primary_term"] = _ganz.get("_primary_term")
        except Exception:
            return JSONResponse(
                {"ok": False, "grund": "Token unbekannt oder abgelaufen"},
                404)

        # 1. schon benutzt?
        if doc.get("benutzt_am"):
            return JSONResponse(
                {"ok": False, "grund": "Token schon eingeloest",
                 "am": doc["benutzt_am"]}, 409)

        # 2. abgelaufen?
        bis = _zeit(doc.get("gueltig_bis"))
        if not bis or bis < datetime.now(timezone.utc):
            return JSONResponse(
                {"ok": False, "grund": "Token abgelaufen"}, 410)

        # -11/12: ZUERST atomar verbrauchen, DANN ausgeben.

        #
        # GEMESSEN: vorher wurde das Geraetetoken gespeichert und der
        # Einmal-Code danach markiert - zwei parallele Anfragen ergaben
        # zwei gueltige Token. Ein Fehler beim Markieren war mit
        # `except Exception: pass` verschluckt, der Endpunkt meldete
        # trotzdem Erfolg.
        _hostname = str(daten.get("hostname") or doc.get("hostname")
                        or "")[:120]
        seq = doc.get("_seq_no")
        ter = doc.get("_primary_term")
        if seq is None:
            return JSONResponse(
                {"ok": False, "grund": "Tokenzustand nicht pruefbar"},
                500)
        try:
            client.update(index=EINMAL, id=h[:32],
                          body={"doc": {"benutzt_am": _jetzt(),
                                        "benutzt_von": _hostname
                                                       or "[offen]"}},
                          if_seq_no=seq, if_primary_term=ter,
                          refresh=True)
        except Exception as e:
            txt = str(e)
            if "409" in txt or "Conflict" in txt:
                return JSONResponse(
                    {"ok": False, "grund": "Token schon eingeloest"}, 409)
            return JSONResponse(
                {"ok": False,
                 "grund": "Token nicht verbraucht: " + txt[:100]}, 500)

        # 3. Geraete-Token erzeugen
        geraete_token = secrets.token_urlsafe(32)
        hostname = _hostname
        asset_id = str(daten.get("asset_id") or "").strip() or None

        gdoc = {
            "token_hash": _hash(geraete_token),
            "asset_id": asset_id or hostname or "unbekannt",
            "hostname": hostname or None,
            "erstellt": _jetzt(),
            "letzte_nutzung": None,
            "nutzungen": 0,
            "gesperrt": False,
            "notiz": f"ueber Einmal-Token, agent {str(daten.get('agent_version') or '?')[:20]}",
        }
        try:
            client.index(index=TOKENS, id=_hash(geraete_token)[:32],
                         body=gdoc, refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"nicht gespeichert: {str(e)[:100]}"},
                500)

        # 4. Verbrauch nachtragen (asset_id, hostname). Der Code IST
        # bereits verbraucht - hier wird nur ergaenzt, nicht mehr
        # entschieden. Kein stilles Schlucken: was schiefgeht, steht
        # im Log.
        try:
            client.update(index=EINMAL, id=h[:32], body={"doc": {
                "benutzt_von": hostname or gdoc["asset_id"],
                "asset_id": gdoc["asset_id"],
            }}, refresh=True)
        except Exception as e:
            print("[einloesen] Nachtrag: " + str(e)[:100],
                  flush=True)

        return {"ok": True, "geraete_token": geraete_token,
                "asset_id": gdoc["asset_id"],
                "hinweis": "Dieses Token wird nur jetzt gezeigt."}

    # ------------------------------------------------------------ C
    @app.post("/api/agenten/freigabe")
    async def freigabe_anlegen(request: Request):
        """Eine Freigabe ausstellen. Nur vorhandene Pakete, nur Versionen."""
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)

        asset_id = str(daten.get("asset_id") or "").strip()
        art = str(daten.get("art") or "apt_upgrade").strip()
        pakete = [str(p) for p in (daten.get("pakete") or []) if p]
        versionen = daten.get("versionen") or {}

        if not asset_id:
            return JSONResponse({"ok": False, "grund": "asset_id fehlt"}, 400)
        if art not in ("apt_upgrade", "agent_update"):
            return JSONResponse(
                {"ok": False, "grund": f"unbekannte Art: {art}"}, 400)
        if not pakete:
            return JSONResponse(
                {"ok": False, "grund": "keine Pakete"}, 400)

        # Regel 2: nur vorhandene Pakete. Wir pruefen gegen den letzten
        # Paketbefund - ein Paket, das dort nicht steht, wird abgelehnt.
        #
        # NICHT fuer agent_update. "agent" ist kein Paket, sondern

        # der Agent selbst. Eine Pruefung gegen ndr-schwachstellen wuerde
        # jede Agent-Freigabe ablehnen.
        keine_paketpruefung = (art == "agent_update")
        fehlend = []
        for p in ([] if keine_paketpruefung else pakete):
            r = client.search(index="ndr-schwachstellen", body={
                "size": 1,
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                    # pakete ist als text gemappt (mehrere Namen je
                # Dokument). Ein term auf das Feld trifft nichts -
                # gemessen: 0 Treffer, mit .keyword 20.
                {"term": {"pakete.keyword": p}},
                ]}},
                "_source": ["paket"],
            })
            if not r["hits"]["hits"]:
                fehlend.append(p)
        if fehlend:
            return JSONResponse(
                {"ok": False,
                 "grund": f"nicht als Luecke gefuehrt: {', '.join(fehlend[:5])}",
                 "hinweis": "Nur Pakete mit Befund koennen freigegeben "
                            "werden - sonst waere es ein blanket upgrade."},
                400)

        _ensure(client)
        # Regel 5: eine Freigabe je Geraet und Art. Die alte wird abgelaufen.
        try:
            client.update_by_query(index=FREIGABEN, body={
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                    {"term": {"art": art}},
                    {"term": {"status": "offen"}},
                ]}},
                "script": {"source": "ctx._source.status = 'abgelaufen'; "
                                     "ctx._source.ersetzt_am = params.t",
                           "lang": "painless",
                           "params": {"t": _jetzt()}},
            }, refresh=False, conflicts="proceed")
        except Exception:
            pass

        jetzt = datetime.now(timezone.utc)
        # Sekundenaufloesung reicht nicht: zwei Freigaben in derselben
        # Sekunde ueberschreiben sich. Gemessen beim Test - die zweite
        # Freigabe bekam dieselbe ID wie die erste.
        doc_id = (f"{asset_id}|{art}|{int(jetzt.timestamp())}|"
                  f"{secrets.token_hex(3)}")
        doc = {
            "asset_id": asset_id, "art": art,
            "pakete": pakete, "versionen": versionen,
            "bis": (jetzt + timedelta(seconds=FREIGABE_GUELTIG_S)).isoformat(),
            "von": str(daten.get("von") or "ui")[:60],
            "erstellt": jetzt.isoformat(),
            "status": "offen",
            "ergebnis": None,
        }
        try:
            client.index(index=FREIGABEN, id=doc_id, body=doc, refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:120]}, 500)

        return {"ok": True, "freigabe_id": doc_id, "id": doc_id,
                "gueltig_s": FREIGABE_GUELTIG_S, "pakete": pakete}

    @app.get("/api/agenten/freigabe")
    def freigabe_holen(authorization: str = Header(default="")):
        """Der Agent holt seine offene Freigabe. 204, wenn keine."""
        token = authorization.replace("Bearer", "").strip()
        asset_id = _geraet(client, token)
        if not asset_id:
            return JSONResponse(
                {"ok": False, "grund": "kein gueltiges Geraete-Token"}, 401)

        try:
            r = client.search(index=FREIGABEN, body={
                "size": 1, "sort": [{"erstellt": "desc"}],
                # -13: GEMESSEN - diese Suche fragte nur nach

                # "offen". Der erste Abruf setzte den Status auf
                # "geholt", und der zweite bekam 204 - entgegen dem
                # eigenen Kommentar ("idempotent"). Wer die Antwort
                # verlor (Neustart, Netz), kam nie wieder dran.
                # Jetzt: offen UND geholt, bis erledigt/abgelaufen.
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                ], "should": [
                    {"term": {"status": "offen"}},
                    {"term": {"status": "geholt"}},
                ], "minimum_should_match": 1}},
            })
        except Exception:
            return Response(status_code=204)

        hits = r["hits"]["hits"]
        if not hits:
            return Response(status_code=204)

        h = hits[0]
        doc = h["_source"]

        # Regel 3: Gueltigkeit 48 h. Danach abgelaufen und nichts passiert.
        bis = _zeit(doc.get("bis"))
        if not bis or bis < datetime.now(timezone.utc):
            try:
                client.update(index=FREIGABEN, id=h["_id"], body={
                    "doc": {"status": "abgelaufen"}}, refresh=False)
            except Exception:
                pass
            return Response(status_code=204)

        # Regel 6: idempotent. Wer zweimal holt, bekommt denselben Auftrag -
        # der Status bleibt "geholt", nicht "laeuft zweimal".
        if doc.get("status") == "offen":
            try:
                client.update(index=FREIGABEN, id=h["_id"], body={
                    "doc": {"status": "geholt", "geholt_am": _jetzt()}},
                    refresh=False)
            except Exception:
                pass

        return {"id": h["_id"], "asset_id": asset_id,
                "art": doc.get("art"), "pakete": doc.get("pakete") or [],
                "versionen": doc.get("versionen") or {},
                "bis": doc.get("bis"), "von": doc.get("von")}

    # eine Version fuer alle. Der Server sagt, was gilt - jeder

    # Agent vergleicht selbst und holt sich das Paket, wenn es neuer ist.
    # Kein Knopf je Rechner, keine sieben Freigaben.

    # ------------------------------------------------------------ 

    # Takt vom Server, Auftrag aus der Oberflaeche.
    AUFTRAG_TAKT_DOC = "agent-auftrag"
    TAKT_VORGABE_S = 28800          # 8 Stunden
    # 30 Minuten waren kuerzer als der Frage-Takt der Agenten.

    # Gemessen 02.12.: `inventar_takt_s` steht auf 28.800 (8 h), der
    # Linux-Agent uebernimmt diesen Wert als Frage-Takt
    # (`agent/nghls-host-agent.py:991`). Ein Auftrag mit 30 Minuten
    # Lebensdauer ist damit fast immer abgelaufen, bevor der Rechner
    # ueberhaupt fragt - genau das zeigte „Auftrag abgelaufen
    # (nicht ausgefuehrt)".
    # Bis der Agent Frage-Takt und Inventar-Takt trennt,

    # bleibt der Auftrag einen Tag liegen.
    # zurueck auf 30 min. Die 24 h waren eine Kruecke, solange der

    # Agent nur alle 8 h fragte. Jetzt fragt er alle 60 s - ein Auftrag,
    # der 30 min nicht abgeholt wurde, ist wirklich verwaist.
    AUFTRAG_GUELTIG_S = 1800        # 30 Minuten

    def _takt_lesen(client):
        """Der Inventar-Takt aus dem Index. Vorgabe 8 h."""
        try:
            r = client.get(index="ndr-system", id=AUFTRAG_TAKT_DOC)
            wert = int((r.get("_source") or {}).get("inventar_takt_s") or 0)
            if 600 <= wert <= 604800:
                return wert
        except Exception:
            pass
        return TAKT_VORGABE_S

    @app.get("/api/agenten/auftrag")
    def agent_auftrag_holen(authorization: str = Header(default="")):
        """Takt und offener Auftrag fuer diesen Rechner.

        Ein Aufruf, zwei Antworten: der Takt kommt immer, der Auftrag nur,
        wenn einer anliegt. Der Agent fragt alle 60 s - deshalb muss die
        Antwort klein und die Abfrage billig sein (ein `get`, kein search).
        """
        token = authorization.replace("Bearer", "").strip()
        # _geraet() gibt die asset_id zurueck (str), kein Dokument.
        geraet = _geraet(client, token)
        if not geraet:
            return JSONResponse(
                {"ok": False, "grund": "kein gueltiges Geraete-Token"}, 401)
        asset = str(geraet)
        takt = _takt_lesen(client)

        jetzt = time.time()
        auftrag_id = None
        jetzt_suchen = False
        try:
            r = client.get(index="ndr-system", id=f"auftrag-{asset}")
            d = r.get("_source") or {}
            # Beide Formen: `faellig_ts` (Sekunden, neu) oder
            # `faellig_bis` (ISO, neu) - alte Eintraege gibt es nicht.
            faellig = float(d.get("faellig_ts") or 0)
            if not faellig and d.get("faellig_bis"):
                try:
                    from datetime import datetime as _dt
                    faellig = _dt.strptime(
                        str(d["faellig_bis"])[:19],
                        "%Y-%m-%dT%H:%M:%S").replace(
                            tzinfo=timezone.utc).timestamp()
                except Exception:
                    faellig = 0
            if faellig and jetzt <= faellig and d.get("auftrag_id"):
                auftrag_id = str(d["auftrag_id"])
                jetzt_suchen = True
            elif faellig:
                # Verfallen: weg damit, nicht ausliefern. Ein Rechner, der
                # zwei Stunden aus war, soll nicht sofort losrennen.
                client.delete(index="ndr-system", id=f"auftrag-{asset}",
                              ignore=[404])
        except Exception:
            pass

        return {"inventar_takt_s": takt,
                "inventar_jetzt": jetzt_suchen,
                "auftrag_id": auftrag_id}

    @app.post("/api/agenten/auftrag")
    async def agent_auftrag_setzen(request: Request):
        """"Jetzt suchen" fuer ein Geraet anlegen.

        Die Oberflaeche schickt die asset_id; der Aufruf ist intern
        (kein Geraete-Token). Ein zweiter Klick waehrend eines Laufs legt
        KEINEN zweiten Auftrag an - derselbe Auftrag bleibt gueltig.
        """
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)
        asset = str(daten.get("asset_id") or "").strip()
        if not asset:
            return JSONResponse({"ok": False, "grund": "asset_id fehlt"}, 400)

        jetzt = time.time()
        doc_id = f"auftrag-{asset}"
        # Laeuft schon einer? Dann denselben zurueckgeben, keinen zweiten
        # anlegen (Abnahme: "ein zweiter Klick erzeugt keinen zweiten Lauf").
        try:
            r = client.get(index="ndr-system", id=doc_id)
            d = r.get("_source") or {}
            _f = float(d.get("faellig_ts") or 0)
            if not _f and d.get("faellig_bis"):
                try:
                    from datetime import datetime as _dt2
                    _f = _dt2.strptime(
                        str(d["faellig_bis"])[:19],
                        "%Y-%m-%dT%H:%M:%S").replace(
                            tzinfo=timezone.utc).timestamp()
                except Exception:
                    _f = 0
            if _f > jetzt and d.get("auftrag_id"):
                return {"ok": True, "auftrag_id": d["auftrag_id"],
                        "neu": False}
        except Exception:
            pass

        auftrag_id = __import__("uuid").uuid4().hex[:16]
        # `gesetzt` ist im Mapping ein `date` ( nutzt es fuer die

        # Versionsfreigabe). Ein Unix-Zeitstempel in Sekunden wird als
        # Millisekunden gelesen -> 1970. Deshalb ISO-8601.
        def _iso(ts):
            return time.strftime("%Y-%m-%dT%H:%M:%S.000Z",
                                  time.gmtime(ts))
        try:
            client.index(index="ndr-system", id=doc_id, refresh=True, body={
                "asset_id": asset,
                "auftrag_id": auftrag_id,
                "gesetzt": _iso(jetzt),
                "von": "ui",
                "faellig_bis": _iso(jetzt + AUFTRAG_GUELTIG_S),
                "faellig_ts": jetzt + AUFTRAG_GUELTIG_S,
            })
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:120]}, 503)
        return {"ok": True, "auftrag_id": auftrag_id, "neu": True,
                "gueltig_bis_s": AUFTRAG_GUELTIG_S}

    @app.post("/api/agenten/auftrag/quittung")
    async def agent_auftrag_quittung(request: Request,
                                     authorization: str = Header(default="")):
        """Der Agent meldet: erledigt. Der Auftrag wird geloescht."""
        token = authorization.replace("Bearer", "").strip()
        geraet = _geraet(client, token)
        if not geraet:
            return JSONResponse(
                {"ok": False, "grund": "kein gueltiges Geraete-Token"}, 401)
        try:
            daten = await request.json()
        except Exception:
            daten = {}
        erwartet = str(daten.get("auftrag_id") or "")
        asset = str(geraet)
        doc_id = f"auftrag-{asset}"
        try:
            r = client.get(index="ndr-system", id=doc_id)
            d = r.get("_source") or {}
        except Exception:
            return {"ok": True, "grund": "kein Auftrag offen"}
        # Nur den eigenen Auftrag quittieren. Sonst koennte eine spaete
        # Quittung einen neuen Auftrag loeschen.
        if erwartet and str(d.get("auftrag_id") or "") != erwartet:
            return {"ok": True, "grund": "Auftrag schon ersetzt"}
        try:
            client.delete(index="ndr-system", id=doc_id, refresh=True,
                          ignore=[404])
        except Exception:
            pass
        return {"ok": True}

    @app.get("/api/agenten/version")
    def agent_version_lesen(authorization: str = Header(default=""),
                            os: str = ""):
        """Welche Fassung gilt fuer diesen Agenten?

        : `?os=windows` liefert die Windows-Fassung. Ohne Parameter

        kommt `version` - genau die Form, die ein 0.8.3-Agent kennt. Er
        darf nicht brechen (Punkt 1, Abwaertskompatibilitaet).

        Der Parameter heisst `os`, nicht `plattform`, weil ein Agent ihn
        selbst setzen muss - kurz und ohne Umlaut.
        """
        token = authorization.replace("Bearer", "").strip()
        if not _geraet(client, token):
            return JSONResponse(
                {"ok": False, "grund": "kein gueltiges Geraete-Token"}, 401)
        daten = {}
        try:
            r = client.get(index="ndr-system", id="agent-version")
            daten = r.get("_source") or {}
        except Exception:
            daten = {}

        gewuenscht = str(os or "").strip().lower()
        if gewuenscht == "windows":
            # Reihenfolge: das Feld `windows`, sonst `version` (aeltere
            # Freigaben haben nur das). Kein Raten aus der Linux-Fassung.
            wert = daten.get("windows") or daten.get("version")
            return {"version": wert, "os": "windows"}

        if gewuenscht == "macos":
            # KEIN Rueckfall auf `version`. Das ist die Linux-Fassung

            # - ein Mac verglich 0.1.0 mit 0.9.2 und zoege ein Linux-Paket.
            # Lieber null als die falsche Nummer.
            return {"version": daten.get("macos"), "os": "macos"}

        # Ohne Parameter: die alte Form. `version` bleibt der Linux-Wert.
        return {"version": daten.get("version")}

    @app.get("/api/agenten/paketversion")
    def agent_paketversion():
        """Welche Fassung liegt im Paket, welche ist freigegeben?

        : je Plattform. Die alten Felder `paket`/`freigegeben` bleiben,

        damit eine bestehende Anzeige nicht bricht - sie tragen die
        Linux-Fassung, wie vorher.
        """
        freigegeben = {}
        try:
            r = client.get(index="ndr-system", id="agent-version")
            freigegeben = r.get("_source") or {}
        except Exception as e:
            if not _nicht_gefunden(e):
                print(f"[agent] agent-version nicht lesbar: {str(e)[:100]}",
                      flush=True)
            freigegeben = {}
        paket = paket_versionen()
        return {
            # alt (unveraendert in der Bedeutung)
            "paket": paket.get("linux"),
            "freigegeben": freigegeben.get("version"),
            # neu

            "paket_je_os": paket,
            "freigegeben_je_os": {
                "linux": freigegeben.get("linux") or freigegeben.get("version"),
                "windows": freigegeben.get("windows"),
                # der Mac. Kein Rueckfall auf die Linux-Fassung -

                # dieselbe Regel wie bei GET ?os=macos.
                "macos": freigegeben.get("macos"),
            },
        }

    @app.post("/api/agenten/version")
    async def agent_version_setzen(request: Request):
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)
        # Freigabe je Betriebssystem. Die Zeile schickt `os` mit;

        # dann wird nur dieser Wert geprueft und gesetzt. Ohne `os` gilt
        # die alte Form (Linux in `version`).
        nur = str(daten.get("os") or "").strip().lower()
        version = str(daten.get("version") or "").strip()
        if nur in ("linux", "windows", "macos"):
            pakete0 = paket_versionen()
            if not __import__("re").fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                return JSONResponse(
                    {"ok": False, "grund": "Version sieht nicht wie x.y.z aus"},
                    400)
            if version != pakete0.get(nur):
                return JSONResponse(
                    {"ok": False,
                     "grund": f"im Paket liegt {pakete0.get(nur)}, "
                              f"nicht {version}"}, 400)
            alt0 = {}
            try:
                alt0 = (client.get(index="ndr-system", id="agent-version")
                        .get("_source") or {})
            except Exception as e:
                if not _nicht_gefunden(e):
                    print(f"[agent] agent-version nicht lesbar: {str(e)[:100]}",
                          flush=True)
                    return JSONResponse(
                        {"ok": False, "grund": "agent-version nicht lesbar"}, 503)
                alt0 = {}
            doc0 = dict(alt0)
            doc0[nur] = version
            if nur == "linux":
                doc0["version"] = version
            doc0.setdefault("version", doc0.get("linux") or version)
            doc0["gesetzt"] = _jetzt()
            doc0["von"] = str(daten.get("von") or "ui")[:40]
            client.index(index="ndr-system", id="agent-version", body=doc0,
                         refresh=True)
            return JSONResponse({"ok": True, "gesetzt": doc0})

        # Nur Ziffern und Punkte: eine freigegebene Version ist eine
        # Versionsnummer, kein Pfad und kein Kommando.
        if not __import__("re").fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            return JSONResponse(
                {"ok": False, "grund": "Version sieht nicht wie x.y.z aus"}, 400)
        # die Freigabe prueft jetzt gegen die Linux-Fassung, wie

        # vorher - ein Aufruf mit einer Zahl soll weiter funktionieren.
        # Wird `windows` mitgeschickt, wird es gegen die Windows-Fassung
        # geprueft.
        pakete = paket_versionen()
        win = str(daten.get("windows") or "").strip()
        if win and not __import__("re").fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+", win):
            return JSONResponse(
                {"ok": False, "grund": "windows-Version sieht nicht wie "
                                       "x.y.z aus"}, 400)
        if win and win != pakete.get("windows"):
            return JSONResponse(
                {"ok": False,
                 "grund": f"im Windows-Paket liegt {pakete.get('windows')}, "
                          f"nicht {win}"}, 400)
        # dieselbe Pruefung fuer den Mac.

        mac = str(daten.get("macos") or "").strip()
        if mac and not __import__("re").fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+", mac):
            return JSONResponse(
                {"ok": False, "grund": "macos-Version sieht nicht wie "
                                       "x.y.z aus"}, 400)
        if mac and mac != pakete.get("macos"):
            return JSONResponse(
                {"ok": False,
                 "grund": f"im macOS-Paket liegt {pakete.get('macos')}, "
                          f"nicht {mac}"}, 400)
        if version != pakete.get("linux"):
            return JSONResponse(
                {"ok": False,
                 "grund": f"im Paket liegt {pakete.get('linux')}, "
                          f"nicht {version}"}, 400)
        # `version` bleibt die Linux-Fassung (alte Agenten fragen

        # nur die). `windows` kommt dazu, wenn mitgeschickt - sonst wird
        # ein vorhandener Windows-Wert NICHT ueberschrieben, sondern
        # stehen gelassen. Eine Freigabe ohne `windows` darf die
        # Windows-Freigabe nicht loeschen.
        alt = {}
        try:
            alt = (client.get(index="ndr-system", id="agent-version")
                   .get("_source") or {})
        except Exception as e:
            if not _nicht_gefunden(e):
                print(f"[agent] agent-version nicht lesbar: {str(e)[:100]}",
                      flush=True)
                return JSONResponse(
                    {"ok": False, "grund": "agent-version nicht lesbar"}, 503)
            alt = {}
        doc = {
            "version": version,
            "linux": version,
            "gesetzt": _jetzt(),
            "von": str(daten.get("von") or "ui")[:40],
        }
        if win:
            doc["windows"] = win
        elif alt.get("windows"):
            doc["windows"] = alt["windows"]
        # `macos` genauso. Eine Linux-Freigabe darf die

        # macOS-Freigabe nicht loeschen - `index` ist ein Voll-Ersatz.
        if mac:
            doc["macos"] = mac
        elif alt.get("macos"):
            doc["macos"] = alt["macos"]
        try:
            client.index(index="ndr-system", id="agent-version",
                         body=doc, refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"nicht gespeichert: {str(e)[:80]}"}, 500)
        print(f"[agent] Version {version} freigegeben"
              + (f", Windows {win}" if win else ""), flush=True)
        return {"ok": True, "version": version,
                "windows": doc.get("windows"),
                "macos": doc.get("macos")}

    @app.post("/api/agenten/freigabe/{fid}/ergebnis")
    async def freigabe_ergebnis(fid: str, request: Request,
                                authorization: str = Header(default="")):
        """Der Agent meldet, was passiert ist.

        -14: GEMESSEN - dieser Endpunkt hatte KEINEN

        authorization-Parameter und prueft keine Zugehoerigkeit. Wer die
        Kennung kannte (oder errät), konnte JEDE Freigabe auf "erledigt"
        setzen - auch eine fremde.
        Jetzt: Geräte-Token, und die asset_id der Freigabe muss zum Token
        passen; sonst 403.
        """
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)

        # -14: Token pruefen. _geraet liefert die asset_id zum Token

        # (kein Sammel-Token).
        token = authorization.replace("Bearer", "").strip()
        token_asset = _geraet(client, token)
        if not token_asset:
            return JSONResponse(
                {"ok": False, "grund": "kein gueltiges Geraete-Token"}, 401)

        # -14: Zugehoerigkeit. Die Freigabe muss zu DIESEM Geraet gehoeren.

        try:
            frei = client.get(index=FREIGABEN, id=fid)["_source"]
        except Exception:
            return JSONResponse(
                {"ok": False, "grund": f"Freigabe {fid} unbekannt"}, 404)
        if str(frei.get("asset_id") or "") != str(token_asset):
            return JSONResponse(
                {"ok": False, "grund": "Freigabe gehoert zu einem anderen "
                                       "Geraet"}, 403)

        installiert = daten.get("installiert") or []
        fehler = str(daten.get("fehler") or "")[:500]
        neustart = bool(daten.get("neustart_noetig"))

        status = "erledigt"
        if fehler:
            status = "fehlgeschlagen"
        elif not installiert:
            status = "erledigt"      # nichts zu tun war auch ein Ergebnis

        try:
            client.update(index=FREIGABEN, id=fid, body={"doc": {
                "status": status,
                "erledigt_am": _jetzt(),
                "ergebnis": {"installiert": installiert,
                             "fehler": fehler or None,
                             "neustart_noetig": neustart},
            }}, refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"Freigabe {fid}: {str(e)[:100]}"},
                404)

        return {"ok": True, "status": status}

    @app.get("/api/agenten/freigaben")
    def freigaben_liste(asset_id: str = ""):
        """Alle Freigaben, optional je Asset. Fuer die Anzeige."""
        _ensure(client)
        query = {"match_all": {}}
        if asset_id:
            query = {"term": {"asset_id": asset_id}}
        try:
            r = client.search(index=FREIGABEN, body={
                "size": 100, "sort": [{"erstellt": "desc"}], "query": query,
            })
        except Exception as e:
            return JSONResponse({"ok": False, "grund": str(e)[:120]}, 500)
        return {"ok": True,
                "freigaben": [{"id": h["_id"], **h["_source"]}
                              for h in r["hits"]["hits"]]}


# ---------------------------------------------------------------- B1

# Ohne INGEST_TOKEN nimmt der Dienst keine Ereignisse an. Das ist ein
# Betriebszustand, kein Absturz: die Oberflaeche startet, Anmeldung geht,
# nur Agenten und Syslog kommen nicht durch.
#
# Die Meldung muss den WEG nennen, nicht nur den Namen.
def _token_warnung():
    if os.getenv("INGEST_TOKEN", "").strip():
        return
    print("", flush=True)
    print("[start] KEIN INGEST_TOKEN gesetzt - es werden KEINE Ereignisse "
          "angenommen.", flush=True)
    print("[start] Die Oberflaeche laeuft, Agenten und Syslog nicht.",
          flush=True)
    print("[start] Beheben:", flush=True)
    print("[start]   a) ./install.sh          (erzeugt es und startet neu)",
          flush=True)
    print("[start]   b) oder von Hand:", flush=True)
    print("[start]      echo INGEST_TOKEN=$(openssl rand -hex 24) >> .env",
          flush=True)
    print("[start]      docker compose up -d ndr-ingest", flush=True)
    print("", flush=True)


_token_warnung()
