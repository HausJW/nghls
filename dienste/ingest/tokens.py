# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Block 2: Token je Gerät, Stufe 1.

Das globale `INGEST_TOKEN` gilt für alle. Ein verlorenes Laptop heisst:
alle Sammler neu ausrollen. Stufe 1 legt die Grundlage fuer den
Update-Knopf - mehr nicht.

    Index ndr-tokens: token_hash, asset_id, erstellt, letzte_nutzung, gesperrt
    Ingest: prueft Geräte-Token einzeln, akzeptiert uebergangsweise das
            globale Token und markiert solche Sendungen als token_art "sammel"
    POST /api/agenten/token  erzeugt, zeigt EINMAL, speichert nur den Hash
    GET  /api/agenten/token  listet mit letzte_nutzung, ohne Klartext

Warum nur der Hash: wer den Index liest, soll keine Token bekommen. Der
Hash reicht zum Pruefen, das Token selbst wird nie wieder gebraucht.
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

TOKENS = "ndr-tokens"
# Das Sammel-Token aus der Umgebung. Der Aufrufer reicht es nicht durch;
# gelesen wird es hier, wie in agent_endpunkte.py auch.
SAMMEL = os.getenv("INGEST_TOKEN", "").strip()

MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "token_hash": {"type": "keyword"},
        "asset_id": {"type": "keyword"},
        "hostname": {"type": "keyword"},
        "erstellt": {"type": "date"},
        "letzte_nutzung": {"type": "date"},
        "nutzungen": {"type": "long"},
        "gesperrt": {"type": "boolean"},
        "notiz": {"type": "text"},
    }},
}


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _hash(token):
    """SHA-256, hex. Kein Salt: das Token ist 43 Zeichen Zufall, ein
    Regenbogenangriff darauf ist keine Gefahr."""
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _ensure(client):
    try:
        if not client.indices.exists(index=TOKENS):
            client.indices.create(index=TOKENS, body=MAPPING)
            print(f"[tokens] {TOKENS} angelegt", flush=True)
    except Exception as e:
        print(f"[tokens] Index: {str(e)[:90]}", flush=True)


def _gleich(a, b):
    """-30: zwei Zeichenketten zeitkonstant vergleichen.


    `a == b` bricht beim ersten abweichenden Byte ab. Damit ist die
    Laufzeit ein Stueck Information ueber das Geheimnis. compare_digest
    vergleicht immer gleich lang.
    """
    import hmac
    try:
        return hmac.compare_digest(str(a).encode("utf-8"),
                                   str(b).encode("utf-8"))
    except Exception:
        return False


def _merke_versuch(client, doc_id):
    """: letzter abgelehnter Versuch am Token-Dokument."""

    try:
        client.update(index=TOKENS, id=doc_id, body={
            "script": {"source": "ctx._source.letzter_versuch = params.t; "
                                 "ctx._source.letzter_fehler = 'gesperrt'",
                       "lang": "painless", "params": {"t": _jetzt()}},
        }, refresh=False)
    except Exception:
        pass


def _wirklich_benutzt(s, stunden=1):
    """: Ein Token gilt erst als Ersatz, wenn es benutzt wurde.


    Beim Ausstellen steht `nutzungen` auf 0 und die erste Anfrage kann
    denselben Zeitstempel tragen wie `erstellt`. Ein Token, das nur diese
    eine Beruehrung hat, liegt auf keinem Rechner - es ist kein Ersatz.
    """
    try:
        if int(s.get("nutzungen") or 0) >= 2:
            return True
        a = datetime.fromisoformat(str(s.get("erstellt") or "")
                                   .replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(s.get("letzte_nutzung") or "")
                                   .replace("Z", "+00:00"))
        return (b - a).total_seconds() > stunden * 3600
    except Exception:
        return False


def rettung_nach_update(client, stumm_stunden=12):
    """: gesperrte Token retten, wenn ein Geraet sonst ausgesperrt ist.


    GEMESSEN am 13.12.: Eine Rotation sperrte die alten Geraetetoken und
    erzeugte neue, die nie auf die Rechner kamen. Zwoelf Rechner waren
    43 h stumm, der Grund stand nur im Journal. Diese Rettung laeuft beim
    Start des Ingests (also mit dem Update) und gibt je Geraet das zuletzt
    benutzte Token frei, wenn KEIN freies Token mehr existiert und das
    Geraet laenger als `stumm_stunden` nichts geschickt hat.

    Damit heilt eine fremde Installation ihre Flotte mit dem Update, ohne
    dass jemand an die Rechner muss.
    """
    _ensure(client)
    try:
        r = client.search(index=TOKENS, body={
            "size": 500, "query": {"match_all": {}},
            "sort": [{"letzte_nutzung": "desc"}],
            "_source": ["asset_id", "letzte_nutzung", "gesperrt", "erstellt",
                        # noetig, um bewusste Sperren zu erkennen.

                        "gesperrt_von",
                        # nur ein Token, das auch benutzt wurde, ist

                        # ein Ersatz. Am 13.12. lagen neue Token bereit, die
                        # genau einmal beim Ausstellen angefasst wurden -
                        # auf keinem Rechner. Die Rettung hielt sie fuers
                        # Ersatz und liess die Flotte gesperrt.
                        "nutzungen"],
        })
    except Exception as e:
        print(f"[tokens] Rettung: Suche fehlgeschlagen: {str(e)[:90]}",
              flush=True)
        return {"freigegeben": 0, "geraete": []}

    jetzt = datetime.now(timezone.utc)
    je_geraet = {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        aid = s.get("asset_id")
        if not aid:
            continue
        je_geraet.setdefault(aid, []).append((h["_id"], s))

    freigegeben = []
    for aid, liste in je_geraet.items():
        frei = [x for x in liste if not x[1].get("gesperrt")
                and _wirklich_benutzt(x[1])]
        if frei:
            continue                      # Geraet hat ein gueltiges Token
        # nur gesperrte Token sind Kandidaten. Vorher lief der

        # Neufund durch den Filter: das frische Ersatz-Token hatte die
        # juengste `letzte_nutzung`, galt damit als "meldet sich noch"
        # und der alte, benutzte Token wurde nie freigegeben.
        benutzt = [(i, s) for i, s in liste
                   if s.get("gesperrt") and s.get("letzte_nutzung")]
        if not benutzt:
            continue                      # nie benutzt: nichts zu retten
        benutzt = [(i, s) for i, s in benutzt
                   if s.get("gesperrt_von") != "admin"]
        if not benutzt:
            continue                      # bewusst gesperrt: Finger weg
        benutzt.sort(key=lambda x: str(x[1].get("letzte_nutzung")),
                     reverse=True)
        doc_id, s = benutzt[0]
        try:
            d = datetime.fromisoformat(
                str(s["letzte_nutzung"]).replace("Z", "+00:00"))
            if (jetzt - d).total_seconds() < stumm_stunden * 3600:
                continue                  # meldet sich noch: kein Notfall
        except Exception:
            pass
        try:
            client.update(index=TOKENS, id=doc_id, body={
                "script": {"source": "ctx._source.gesperrt = false; "
                                     "ctx._source.rettung = params.t",
                           "lang": "painless", "params": {"t": _jetzt()}},
            }, refresh=True)
            freigegeben.append(aid)
        except Exception as e:
            print(f"[tokens] Rettung {aid}: {str(e)[:80]}", flush=True)

    if freigegeben:
        print(f"[tokens] Rettung: {len(freigegeben)} Geraet(e) wieder "
              f"zugelassen: {', '.join(sorted(freigegeben))}", flush=True)
    return {"freigegeben": len(freigegeben), "geraete": sorted(freigegeben)}


def pruefe_token(client, token, sammel_token):
    """Wer schickt da? Gibt (ok, art, asset_id).

    art:
        "geraet"  ein Token aus ndr-tokens
        "sammel"  das globale INGEST_TOKEN (uebergangsweise)
        None      unbekannt
    """
    if not token:
        return False, None, None

    # 1. Geräte-Token
    try:
        r = client.search(index=TOKENS, body={
            "size": 1,
            "query": {"term": {"token_hash": _hash(token)}},
            "_source": ["asset_id", "gesperrt"],
        })
        hits = r["hits"]["hits"]
        if hits:
            s = hits[0]["_source"]
            if s.get("gesperrt"):
                # den Fehlversuch festhalten. Bisher stand der Grund

                # (401) nur im Journal des Rechners; die Agentenseite zeigte
                # nur "kein Lebenszeichen" und niemand wusste warum.
                _merke_versuch(client, hits[0]["_id"])
                return False, "gesperrt", s.get("asset_id")
            try:
                client.update(index=TOKENS, id=hits[0]["_id"], body={
                    "script": {
                        "source": (
                            "ctx._source.letzte_nutzung = params.t; "
                            "ctx._source.nutzungen = "
                            "(ctx._source.nutzungen ?: 0) + 1"),
                        "lang": "painless",
                        "params": {"t": _jetzt()},
                    },
                }, refresh=False)
            except Exception:
                pass
            return True, "geraet", s.get("asset_id")
    except Exception as e:
        msg = str(e)
        if "index_not_found" not in msg:
            print(f"[tokens] Suche: {msg[:90]}", flush=True)

    # 2. Sammel-Token
    # -30: zeitkonstanter Vergleich. `token == sammel_token` bricht

    # beim ersten abweichenden Byte ab - messbar unterschiedlich schnell
    # je nach Praefix. hmac.compare_digest vergleicht in konstanter Zeit.
    if sammel_token and _gleich(token, sammel_token):
        return True, "sammel", None

    return False, None, None


def _registriere(app, client):

    @app.post("/api/agenten/token")
    async def token_erzeugen(request: Request):
        """Erzeugt ein Token, zeigt es EINMAL, speichert nur den Hash."""
        try:
            daten = await request.json()
        except Exception:
            daten = {}

        asset_id = str(daten.get("asset_id") or "").strip()
        if not asset_id:
            return JSONResponse(
                {"ok": False, "grund": "asset_id fehlt"}, 400)

        _ensure(client)
        token = secrets.token_urlsafe(32)
        doc = {
            "token_hash": _hash(token),
            "asset_id": asset_id,
            "hostname": str(daten.get("hostname") or "")[:120] or None,
            "erstellt": _jetzt(),
            "letzte_nutzung": None,
            "nutzungen": 0,
            "gesperrt": False,
            "notiz": str(daten.get("notiz") or "")[:200] or None,
        }
        try:
            client.index(index=TOKENS, id=_hash(token)[:32], body=doc,
                         refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"nicht gespeichert: {str(e)[:120]}"},
                500)

        return {"ok": True, "asset_id": asset_id, "token": token,
                "hinweis": "Dieses Token wird nur jetzt gezeigt. Gespeichert "
                           "ist nur der Hash."}

    @app.post("/api/agenten/token/claim")
    async def token_claim(request: Request, authorization: str = Header(default="")):
        """Das Geraet holt sich sein eigenes Token beim ersten Kontakt.

        Bis hierher musste jemand in der Oberflaeche ein Token erzeugen und
        es von Hand auf dem Rechner eintragen. Das ist der Schritt, den
        niemand machen will - und ohne ihn gibt es keine Updates.

        Der Agent meldet sich mit dem Sammel-Token und sagt, wer er ist.
        Wir suchen das Geraet, sperren alte Token dieses Geraets und geben
        ein neues aus. Nur der Hash wird gespeichert.
        """
        token = authorization.replace("Bearer", "").strip()
        ok, art, asset_id_token = pruefe_token(client, token, SAMMEL)
        if not ok:
            return JSONResponse(
                {"ok": False, "grund": "Token ungueltig"}, 401)

        try:
            daten = await request.json()
        except Exception:
            daten = {}

        host = str(daten.get("host") or "").strip()[:120]
        ip = str(daten.get("ip") or "").strip()[:60]

        asset_id = asset_id_token
        if not asset_id:
            # Sammel-Token: das Geraet ueber Name oder Adresse suchen.
            # Nur nicht-leere Bedingungen aufnehmen. Ein leerer Wert baut
            # eine ungueltige Abfrage - der Windows-Agent schickt keinen
            # Adressteil, und die Suche scheiterte dann komplett.
            bedingungen = []
            if ip:
                bedingungen.append({"term": {"ip": ip}})
            if host:
                bedingungen.append({"match_phrase": {"hostname": host}})
            if bedingungen:
                try:
                    r = client.search(index="ndr-assets", body={
                        "size": 1,
                        "query": {"bool": {"should": bedingungen,
                                           "minimum_should_match": 1}},
                        # -28: GEMESSEN - hier wurde nur `ip`

                        # geladen und als asset_id genommen. Ein Asset,
                        # das ueber seine MAC gefuehrt wird, bekam damit
                        # ein Token an der IP - und beim naechsten
                        # Adresswechsel ein zweites.
                        # asset_key ist der stabile Schluessel; die IP
                        # bleibt Rueckfall.
                        "_source": ["ip", "asset_key"],
                    })
                    treffer = r["hits"]["hits"]
                    if treffer:
                        _treffer = treffer[0]["_source"]
                        asset_id = (_treffer.get("asset_key")
                                    or _treffer.get("ip"))
                except Exception as e:
                    print(f"[tokens] Asset-Suche: {str(e)[:90]}", flush=True)

        if not asset_id:
            # Noch nie gesehen: die Adresse ist die Kennung, die zaehlt.
            asset_id = ip
        if not asset_id:
            return JSONResponse(
                {"ok": False, "grund": "weder Host noch Adresse bekannt"}, 400)

        # -29: GEMESSEN - die alten Token wurden VOR dem neuen

        # gesperrt. Schlug das Speichern danach fehl, war das Geraet
        # ohne jedes gueltige Token: alt gesperrt, neu nicht da.
        # Jetzt: neues zuerst schreiben, dann die alten sperren.
        neu = secrets.token_urlsafe(32)
        doc = {
            "token_hash": _hash(neu),
            "asset_id": asset_id,
            "hostname": host or None,
            "erstellt": _jetzt(),
            "letzte_nutzung": None,
            "nutzungen": 0,
            "gesperrt": False,
            "notiz": "beim ersten Kontakt selbst geholt",
            "herkunft": art,
        }
        try:
            client.index(index=TOKENS, id=_hash(neu)[:32], body=doc,
                         refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"nicht gespeichert: {str(e)[:120]}"},
                500)

        # -29: JETZT die alten sperren - das neue ist sicher

        # gespeichert. Vorher stand das Sperren davor: schlug das
        # Speichern fehl, war das Geraet ohne jedes gueltige Token.
        try:
            client.update_by_query(index=TOKENS, body={
                "query": {"bool": {"must": [
                    {"term": {"asset_id": asset_id}},
                    {"term": {"gesperrt": False}},
                ], "must_not": [
                    {"term": {"token_hash": _hash(neu)}},
                ]}},
                "script": {"source": "ctx._source.gesperrt = true",
                           "lang": "painless"},
            }, refresh=False, conflicts="proceed")
        except Exception as e:
            print("[tokens] alte sperren: " + str(e)[:90], flush=True)

        return {"ok": True, "asset_id": asset_id, "token": neu}

    @app.get("/api/agenten/token")
    def token_liste():
        """Alle ausgegebenen Token, ohne Klartext."""
        _ensure(client)
        try:
            r = client.search(index=TOKENS, body={
                "size": 200, "sort": [{"erstellt": "desc"}],
                "_source": ["asset_id", "hostname", "erstellt",
                            "letzte_nutzung", "nutzungen", "gesperrt",
                            # Grund fuer "kein Lebenszeichen"

                            "letzter_versuch", "letzter_fehler"],
            })
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:120]}, 500)

        eintraege = [h["_source"] for h in r["hits"]["hits"]]
        jetzt = datetime.now(timezone.utc)
        for e in eintraege:
            ln = e.get("letzte_nutzung")
            if not ln:
                e["zustand"] = "nie benutzt"
                continue
            try:
                d = datetime.fromisoformat(str(ln).replace("Z", "+00:00"))
                # «heute» war falsch. (jetzt - d).days ist 0 bei

                # allem unter 24 Stunden, also stand bei einer Nutzung von
                # gestern 18:22 «heute». Jetzt zaehlt die Uhrzeit, und die
                # Einheiten sind die, die texte_en._age schon uebersetzt.
                sekunden = max(0, int((jetzt - d).total_seconds()))
                if sekunden < 3600:
                    e["zustand"] = f"vor {max(1, sekunden // 60)} min"
                elif sekunden < 86400:
                    e["zustand"] = f"vor {sekunden // 3600} h"
                else:
                    tage = sekunden // 86400
                    e["zustand"] = f"vor {tage} Tag" if tage == 1 else f"vor {tage} Tagen"
            except Exception:
                e["zustand"] = "unbekannt"

        return {"ok": True, "anzahl": len(eintraege),
                "tokens": eintraege}

    @app.post("/api/agenten/token/{asset_id}/freigeben")
    def token_freigeben(asset_id: str):
        """: ein Geraet wieder zulassen, ohne an den Rechner zu gehen."""

        _ensure(client)
        try:
            r = client.update_by_query(index=TOKENS, body={
                "query": {"term": {"asset_id": asset_id}},
                "script": {"source": "ctx._source.gesperrt = false",
                           "lang": "painless"},
            }, refresh=True)
            return {"ok": True, "freigegeben": r.get("updated", 0)}
        except Exception as e:
            return JSONResponse({"ok": False, "grund": str(e)[:120]}, 500)

    @app.post("/api/agenten/token/{asset_id}/sperren")
    def token_sperren(asset_id: str, force: bool = False):
        _ensure(client)  # 
        # Sperren darf ein Geraet nicht aussperren. Gesperrt wird nur,

        # wenn ein anderes, freies Token fuer dieses Geraet schon benutzt
        # wurde - sonst wiederholt sich der 13.12. (alte Token gesperrt,
        # neue nie beim Geraet, Flotte stumm).
        ersatz = []
        try:
            r = client.search(index=TOKENS, body={
                "size": 50, "query": {"term": {"asset_id": asset_id}},
                "_source": ["gesperrt", "letzte_nutzung", "token_hash"]})
            liste = [h["_source"] for h in r["hits"]["hits"]]
            ersatz = [e.get("token_hash") for e in liste
                      if not e.get("gesperrt") and e.get("letzte_nutzung")
                      and e.get("token_hash")]
        except Exception as e:
            if not force:
                return JSONResponse({"ok": False, "grund":
                    f"Token-Suche fehlgeschlagen: {str(e)[:120]}"}, 503)
        if not force and not ersatz:
            return JSONResponse({"ok": False, "grund":
                "Kein freies, benutztes Token fuer dieses Geraet - "
                "Sperren wuerde es aussperren. Erst neues Token "
                "ausstellen und einmal benutzen lassen, oder force."},
                409)
        abfrage = {"bool": {"must": [
            {"term": {"asset_id": asset_id}},
            {"term": {"gesperrt": False}},
        ]}}
        # Das freie, benutzte Ersatztoken bleibt gueltig - sonst sperrt
        # die Sperre genau das Token, das das Geraet am Leben haelt.
        # Bei force wird bewusst ALLES gesperrt, auch das benutzte Token
        # (das kompromittierte), sonst meldet die Sperre "ok, 0 gesperrt".
        if not force and ersatz:
            abfrage["bool"]["must_not"] = [
                {"terms": {"token_hash": ersatz}}]
        try:
            r = client.update_by_query(index=TOKENS, body={
                "query": abfrage,
                # Absicht vermerken. Die Rettung laesst bewusst

                # gesperrte Geraete in Ruhe und holt nur Unfaelle zurueck.
                "script": {"source": "ctx._source.gesperrt = true; "
                                     "ctx._source.gesperrt_von = 'admin'",
                           "lang": "painless"},
            }, refresh=True)
            gesperrt = int(r.get("updated") or 0)
            if gesperrt == 0:
                return JSONResponse({"ok": False, "gesperrt": 0,
                    "grund": "0 Token gesperrt - die Sperre traf kein freies "
                              "Token (ohne force bleibt ein benutztes "
                              "Ersatztoken gueltig)."}, 409)
            return {"ok": True, "gesperrt": gesperrt}
        except Exception as e:
            return JSONResponse({"ok": False, "grund": str(e)[:120]}, 500)
