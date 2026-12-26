# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Blaettern statt fester Groesse.


GEMESSEN: An sieben Stellen im Scanner stand ein festes `size` (200, 500,
2000) ohne Pagination. Sobald der Bestand groesser war, arbeitete der Code
auf einer Auswahl und meldete das Ergebnis als vollstaendig.

Alle betroffenen Stellen brauchen dasselbe: eine Schleife mit
`search_after` und einer Notbremse. Hier einmal, statt siebenmal.
"""


def blaettern(client, index, koerper, seite=1000, grenze=200000,
              sort=None):
    """Alle Treffer holen, Blaetter fuer Blaetter.

    `koerper` ist der Abfrageteil ohne size/sort/search_after.
    Rueckgabe: Liste der Quell-Dokumente.
    """
    aus = []
    nach = None
    while True:
        k = dict(koerper)
        k["size"] = seite
        k["sort"] = sort or [{"_id": "asc"}]
        if nach:
            k["search_after"] = nach
        try:
            r = client.search(index=index, body=k)
        except Exception as e:
            print(f"[seiten] {index}: {str(e)[:90]}", flush=True)
            break
        treffer = r.get("hits", {}).get("hits", [])
        aus.extend(h.get("_source") or {} for h in treffer)
        if len(treffer) < seite:
            break
        nach = treffer[-1].get("sort")
        if not nach:
            break
        if len(aus) >= grenze:
            print(f"[seiten] {index}: Notbremse bei {len(aus)}", flush=True)
            break
    return aus


def blaettern_hits(client, index, koerper, seite=1000, grenze=200000,
                   sort=None):
    """Wie blaettern, aber mit _id und _source je Treffer."""
    aus = []
    nach = None
    while True:
        k = dict(koerper)
        k["size"] = seite
        k["sort"] = sort or [{"_id": "asc"}]
        if nach:
            k["search_after"] = nach
        try:
            r = client.search(index=index, body=k)
        except Exception as e:
            print(f"[seiten] {index}: {str(e)[:90]}", flush=True)
            break
        treffer = r.get("hits", {}).get("hits", [])
        aus.extend(treffer)
        if len(treffer) < seite:
            break
        nach = treffer[-1].get("sort")
        if not nach:
            break
        if len(aus) >= grenze:
            print(f"[seiten] {index}: Notbremse bei {len(aus)}", flush=True)
            break
    return aus
