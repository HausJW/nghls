# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" B und C: Konsistenzbericht und Overrides.


B rechnet **live** ueber `ndr-assets`, nicht aus gespeicherten Zahlen -
sonst zeigt er den Stand von gestern.

C sind die drei Eingriffe, die jeden Abgleich ueberleben muessen:

    hostname_override   schlaegt Agent, UniFi und AdGuard
    merge_override      zwei Assets zusammenlegen, dauerhaft
    split_override      eine falsche Zusammenlegung aufloesen

Warum sie ins Dokument gehoeren und nicht in eine eigene Datei: ein
Override, der beim naechsten Discovery-Lauf nicht gelesen wird, ist in
fuenf Minuten weg. Das war der Anlass fuer den Auftrag.
"""
import json
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

ASSETS = "ndr-assets"

# B: die sieben Verstossarten mit ihrer Pruefung.

PRUEFUNGEN = {
    "ip_alt_fremd": "ip_alt-Adresse gehoert einem anderen Asset",
    "mac_mehrfach": "dieselbe MAC auf mehreren Assets",
    "name_leer": "kein Name bekannt",
    "name_rand_leerzeichen": "Name mit Leerzeichen am Rand",
    "ohne_mac_und_uuid": "weder MAC noch UUID - nicht sicher identifizierbar",
    "first_after_last": "first_seen liegt nach last_seen",
    "randomisiert_ohne_flag": "randomisierte MAC ohne mac_randomisiert",
}


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def _zeit(v):
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        try:
            return float(s)
        except Exception:
            return None


def rechne_konsistenz(client, max_beispiele=10):
    """Alle Assets holen und die sieben Regeln pruefen.

    Wirft keine Ausnahme, wenn der Index fehlt - ein leerer Bestand ist
    ein gueltiger Zustand, kein Fehler.
    """
    # -31: GEMESSEN - eine Abfrage mit size 2000 ohne Pagination.

    # Bei mehr als 2000 Assets meldete die Pruefung "geprueft" fuer
    # eine Auswahl, die sie nie gesehen hat. Jetzt Blaetterweise über
    # search_after, bis der Bestand leer ist.
    docs = []
    nach = None
    try:
        while True:
            _koerper = {
                "size": 2000,
                "sort": [{"asset_key": "asc"}, {"_id": "asc"}],
                "_source": ["ip", "mac", "uuid", "uuid_liste",
                            "hostname", "ip_alt", "identifikation",
                            "first_seen", "last_seen",
                            "mac_randomisiert", "asset_key"],
            }
            if nach:
                _koerper["search_after"] = nach
            r = client.search(index=ASSETS, body=_koerper)
            treffer = r["hits"]["hits"]
            docs.extend(h["_source"] for h in treffer)
            if len(treffer) < 2000:
                break
            nach = treffer[-1].get("sort")
            if not nach:
                break
            if len(docs) > 500000:
                # Notbremse: ein Index dieser Groesse ist ein Fehler,
                # kein Bestand. Lieber melden als endlos blaettern.
                print("[overrides] Konsistenz: Notbremse bei "
                      + str(len(docs)) + " Assets", flush=True)
                break
    except Exception:
        return {"geprueft": 0, "verstoesse": {k: 0 for k in PRUEFUNGEN},
                "beispiele": {}, "hinweis": "ndr-assets nicht lesbar"}

    zahlen = {k: 0 for k in PRUEFUNGEN}
    beispiele = {k: [] for k in PRUEFUNGEN}

    ips = {}
    macs = {}
    for d in docs:
        if d.get("ip"):
            ips[d["ip"]] = d.get("asset_key") or d.get("ip")
        if d.get("mac"):
            m = str(d["mac"]).lower()
            macs.setdefault(m, []).append(d.get("asset_key") or d.get("ip"))

    def merke(art, kennung):
        zahlen[art] += 1
        if len(beispiele[art]) < max_beispiele:
            beispiele[art].append(kennung)

    for d in docs:
        key = d.get("asset_key") or d.get("ip") or "?"

        # ip_alt_fremd
        for alt in (d.get("ip_alt") or []):
            besitzer = ips.get(alt)
            if besitzer and besitzer != key:
                merke("ip_alt_fremd", key)
                break

        # mac_mehrfach
        m = str(d.get("mac") or "").lower()
        if m and len(macs.get(m, [])) > 1:
            merke("mac_mehrfach", key)

        # name_leer
        if not d.get("hostname"):
            merke("name_leer", key)

        # name_rand_leerzeichen
        n = d.get("hostname") or ""
        if n and n != " ".join(n.split()):
            merke("name_rand_leerzeichen", key)

        # ohne_mac_und_uuid
        uu = d.get("uuid_liste") or ([d["uuid"]] if d.get("uuid") else [])
        if not m and not uu:
            merke("ohne_mac_und_uuid", key)

        # first_after_last
        # GEMESSEN - hier stand ein Textvergleich. "2026-12-08..."

        # ist als Text groesser als "1796802548", also galt jeder Rechner
        # mit Sekunden-Zeitstempel als Verstoss (97 von 131). Jetzt werden
        # beide Formen in einen Zeitpunkt umgerechnet.
        fs = _zeit(d.get("first_seen"))
        ls_ = _zeit(d.get("last_seen"))
        if fs is not None and ls_ is not None and fs > ls_ + 1:
            merke("first_after_last", key)

        # randomisiert_ohne_flag
        if m and "mac_randomisiert" not in d:
            erstes = m.split(":")[0]
            try:
                if int(erstes, 16) & 0x02:
                    merke("randomisiert_ohne_flag", key)
            except ValueError:
                pass

    return {"geprueft": len(docs), "verstoesse": zahlen,
            "beispiele": {k: v for k, v in beispiele.items() if v},
            "geprueft_am": _jetzt()}


def _registriere(app, client):
    """Die Endpunkte an die Aufnahme haengen."""

    @app.get("/api/assets/konsistenz")
    def konsistenz():
        return rechne_konsistenz(client)

    @app.post("/api/assets/{key}/override")
    async def override_setzen(key: str, request: Request):
        try:
            daten = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "grund": "kein JSON"}, 400)

        doc = {}
        art = None

        if daten.get("hostname"):
            doc["hostname_override"] = str(daten["hostname"]).strip()
            art = "hostname"
        if daten.get("merge_mit"):
            doc["merge_override"] = [str(daten["merge_mit"])]
            art = "merge"
        if daten.get("split"):
            doc["split_override"] = True
            art = "split"

        if not doc:
            return JSONResponse(
                {"ok": False, "grund": "Kein Override angegeben. Erlaubt: "
                                       "hostname, merge_mit, split"}, 400)

        doc["override_gesetzt_von"] = str(daten.get("von") or "ui")[:60]
        doc["override_gesetzt_am"] = _jetzt()

        try:
            client.update(index=ASSETS, id=key,
                          body={"doc": doc, "doc_as_upsert": False},
                          refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"Asset {key}: {str(e)[:120]}"}, 404)

        return {"ok": True, "asset": key, "art": art, "gesetzt": doc}

    @app.delete("/api/assets/{key}/override")
    def override_loeschen(key: str, art: str = ""):
        felder = ["hostname_override", "merge_override", "split_override",
                  "override_gesetzt_von", "override_gesetzt_am"]
        if art == "hostname":
            felder = ["hostname_override", "override_gesetzt_am"]
        try:
            von = client.get(index=ASSETS, id=key)["_source"]
        except Exception:
            return JSONResponse({"ok": False, "grund": "Asset fehlt"}, 404)

        doc = {f: None for f in felder if f in von}
        if not doc:
            return {"ok": True, "asset": key, "geaendert": 0,
                    "hinweis": "kein Override gesetzt"}

        # None loescht das Feld in OpenSearch nicht - ein Skript schon.
        quelle = ""
        params = {}
        for i, f in enumerate(doc):
            quelle += f'ctx._source.remove("{f}"); '
            params[f"p{i}"] = None
        try:
            client.update(index=ASSETS, id=key, body={
                "script": {"source": quelle, "lang": "painless"}},
                refresh=True)
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:120]}, 500)
        return {"ok": True, "asset": key, "entfernt": list(doc)}

    @app.get("/api/assets/{key}/override")
    def override_lesen(key: str):
        try:
            s = client.get(index=ASSETS, id=key)["_source"]
        except Exception:
            return JSONResponse({"ok": False, "grund": "Asset fehlt"}, 404)
        return {
            "ok": True, "asset": key,
            "hostname_override": s.get("hostname_override"),
            "merge_override": s.get("merge_override"),
            "split_override": s.get("split_override"),
            "gesetzt_von": s.get("override_gesetzt_von"),
            "gesetzt_am": s.get("override_gesetzt_am"),
        }
