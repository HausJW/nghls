# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": risiko-Abschnitt ins Asset-Dokument.


Das Konto rechnet `ui/risk.py` (Claudes Datei). Ich fasse sie nicht an.
Statt dessen liest dieser Endpunkt `ndr-risk` und schreibt die
Zusammenfassung dorthin, wo sie hingehoert: ins Asset.

Aufruf aus der UI nach `risk.materialisiere()`:
    POST /api/assets/risiko-abschnitte
"""
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


def _registriere(app, client):
    RISK = "ndr-risk"
    ASSETS = "ndr-assets"

    @app.post("/api/assets/risiko-abschnitte")
    def risiko_abschnitte(request: Request):
        """Alle Konten lesen, Abschnitt je Asset schreiben.

        Absichtlich kein Zeitplan hier: wer anstoesst, entscheidet die UI.
        Ein zweiter Scheduler waere eine zweite Wahrheit.
        """
        # -32: GEMESSEN - size 1000 ohne Pagination, waehrend der

        # Kommentar weiter unten von 7649 Konten spricht. Die
        # Uebertragung auf die Assets betraf also nur die ersten 1000.
        hits = []
        _nach = None
        try:
            while True:
                _koerper = {
                    "size": 1000,
                    "sort": [{"asset_id": "asc"}, {"_id": "asc"}],
                    "_source": ["asset_id", "points", "level", "ts"],
                }
                if _nach:
                    _koerper["search_after"] = _nach
                r = client.search(index=RISK, body=_koerper)
                _seite = r["hits"]["hits"]
                hits.extend(_seite)
                if len(_seite) < 1000:
                    break
                _nach = _seite[-1].get("sort")
                if not _nach:
                    break
                if len(hits) > 500000:
                    print("[risiko] Notbremse bei " + str(len(hits)) +
                          " Konten", flush=True)
                    break
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"ndr-risk nicht lesbar: {str(e)[:120]}"},
                500)
        geschrieben = 0
        fehler = []
        # Gemessen 14.11.: ndr-risk hat 7649 Konten, ndr-assets 161. Die
        # Differenz sind Konten ohne Asset-Dokument. Wer die trotzdem
        # schreibt, bekommt 404 - und ein Skript, das zu 99 % scheitert,
        # verdeckt die echten Fehler.
        nur_echte = 0
        for h in hits:
            s = h["_source"]
            asset = s.get("asset_id")
            if not asset:
                continue
            try:
                if not client.exists(index=ASSETS, id=asset):
                    nur_echte += 1
                    continue
            except Exception:
                continue
            # Punkt-Schreibweise greift bei "doc" nicht - deshalb Skript.
            try:
                client.update(index=ASSETS, id=asset, body={
                    "script": {
                        "source": """
                            if (ctx._source.risiko == null) { ctx._source.risiko = [:]; }
                            ctx._source.risiko.punkte = params.p;
                            ctx._source.risiko.stufe = params.s;
                            ctx._source.risiko.berechnet = params.t;
                        """,
                        "lang": "painless",
                        "params": {"p": s.get("points"), "s": s.get("level"),
                                   "t": s.get("ts") or
                                        datetime.now(timezone.utc).isoformat()},
                    },
                }, refresh=False)
                geschrieben += 1
            except Exception as e:
                fehler.append(f"{asset}: {str(e)[:60]}")

        return {"ok": True, "konten": len(hits),
                "ohne_asset": nur_echte,
                "geschrieben": geschrieben, "fehler": fehler[:5]}
