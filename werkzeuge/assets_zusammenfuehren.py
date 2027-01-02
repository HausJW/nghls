#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Dubletten im Asset-Bestand einmalig zusammenfuehren.


    python3 werkzeuge/assets_zusammenfuehren.py            # Trockenlauf
    python3 werkzeuge/assets_zusammenfuehren.py --schreiben

WARUM ES DAS GIBT

Auf .117 stand dieselbe Maschine zweimal: einmal als Proxmox-Gast
(`guest-111`, Name "docker"), einmal als Discovery-Asset derselben IP
(`sources: ['flow']`, ohne Namen). Der Weg fuer NEUE Laeufe ist in
`discovery/geraete.py` repariert.

Bestehende Dubletten bleiben aber, bis jemand sie anfasst - und ein Nutzer
kann das nicht.

WAS ES TUT

1. Alle Assets lesen.
2. Gruppen bilden: gleiche IP, sonst gleiche MAC.
3. Je Gruppe ein Sieger - das Dokument mit der MAC (die Identitaet),
   sonst das aeltere `first_seen`, sonst die erste ID.
4. Herkuenfte (`sources`) vereinigen, Feld fuer Feld das reichere Dokument
   gewinnt, `first_seen` bleibt das aeltere, der Name folgt der Rangfolge
   aus `geraete.py`.
5. Verlierer loeschen, nachdem der Sieger geschrieben ist.

Nur ueber `--schreiben` wird etwas geaendert. Ohne den Schalter sagt es,
was es taete.
"""
import argparse
import os
import sys

from opensearchpy import OpenSearch

HIER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HIER, "discovery"))

INDEX = os.getenv("ASSET_INDEX", "ndr-assets")


def client():
    return OpenSearch(hosts=[{"host": os.getenv("OS_HOST", "127.0.0.1"),
                              "port": int(os.getenv("OS_PORT", "9200"))}],
                      use_ssl=False, verify_certs=False, timeout=30)


def alle_assets(c):
    aus = []
    nach = None
    while True:
        body = {"size": 1000, "sort": [{"_id": "asc"}], "query": {"match_all": {}}}
        if nach:
            body["search_after"] = nach
        r = c.search(index=INDEX, body=body)
        seite = r["hits"]["hits"]
        for h in seite:
            d = dict(h.get("_source") or {})
            d["_id"] = h["_id"]
            aus.append(d)
        if len(seite) < 1000:
            break
        nach = seite[-1].get("sort")
        if not nach:
            break
    return aus


def gruppen(assets):
    """Gleiche IP oder gleiche MAC -> eine Gruppe. Union-Find, weil eine
    Kette entstehen kann (A-MAC==B-MAC, B-IP==C-IP)."""
    eltern = {a["_id"]: a["_id"] for a in assets}

    def wurzel(x):
        while eltern[x] != x:
            eltern[x] = eltern[eltern[x]]
            x = eltern[x]
        return x

    def vereine(a, b):
        ra, rb = wurzel(a), wurzel(b)
        if ra != rb:
            eltern[rb] = ra

    nach_ip, nach_mac = {}, {}
    for a in assets:
        ip = str(a.get("ip") or "").strip()
        mac = str(a.get("mac") or "").strip().lower()
        if ip and ip in nach_ip:
            vereine(nach_ip[ip], a["_id"])
        elif ip:
            nach_ip[ip] = a["_id"]
        if mac and mac in nach_mac:
            vereine(nach_mac[mac], a["_id"])
        elif mac:
            nach_mac[mac] = a["_id"]

    raus = {}
    for a in assets:
        raus.setdefault(wurzel(a["_id"]), []).append(a)
    return [g for g in raus.values() if len(g) > 1]


def sieger(gruppe):
    """Das Dokument, das bleibt: MAC schlaegt alles, dann first_seen."""
    def schluessel(a):
        hat_mac = 0 if str(a.get("mac") or "").strip() else 1
        fs = str(a.get("first_seen") or "9999")
        return (hat_mac, fs, str(a["_id"]))
    return sorted(gruppe, key=schluessel)[0]


def zusammenfuehren(gruppe):
    """(sieger_doc, verlierer_ids, meldung)."""
    s = sieger(gruppe)
    neu = dict(s)
    quellen = []
    first = s.get("first_seen")
    name, name_q = s.get("hostname"), s.get("hostname_quelle")
    for a in gruppe:
        if a["_id"] == s["_id"]:
            pass
        for x in (a.get("sources") or []):
            if x not in quellen:
                quellen.append(x)
        fs = a.get("first_seen")
        if fs and (not first or fs < first):
            first = fs
        try:
            from geraete import _besserer_name
            name, name_q = _besserer_name(name, name_q,
                                          a.get("hostname"),
                                          a.get("hostname_quelle"))
        except Exception:
            pass
        # Felder, die nur der Verlierer hat
        for k, v in a.items():
            if k in ("_id", "sources", "hostname", "hostname_quelle",
                     "first_seen"):
                continue
            if k not in neu and v not in (None, "", [], {}):
                neu[k] = v
    for x in (s.get("sources") or []):
        if x not in quellen:
            quellen.insert(0, x)
    neu["sources"] = sorted(set(quellen))
    if first:
        neu["first_seen"] = first
    if name:
        neu["hostname"] = name
        neu["hostname_quelle"] = name_q
    verlierer = [a["_id"] for a in gruppe if a["_id"] != s["_id"]]
    return neu, verlierer


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--schreiben", action="store_true",
                   help="wirklich schreiben; ohne diesen Schalter nur zeigen")
    a = p.parse_args(argv)

    c = client()
    assets = alle_assets(c)
    g = gruppen(assets)
    print("Assets: %d · %d Gruppe(n) mit Dubletten" % (len(assets), len(g)))
    if not g:
        print("Nichts zusammenzufuehren.")
        return 0

    geschrieben = geloescht = 0
    for gruppe in g:
        neu, verlierer = zusammenfuehren(gruppe)
        print("\n  %s" % neu["_id"])
        print("    bleibt: %s  name=%r  sources=%s"
              % (neu["_id"], neu.get("hostname"), neu.get("sources")))
        for v in verlierer:
            print("    geht:   %s" % v)
        if not a.schreiben:
            continue
        try:
            c.index(index=INDEX, id=neu["_id"], body=neu, refresh=True)
            geschrieben += 1
            for v in verlierer:
                c.delete(index=INDEX, id=v, refresh=False, ignore=[404])
                geloescht += 1
        except Exception as e:
            print("    FEHLER: %s" % str(e)[:100], file=sys.stderr)

    print()
    if a.schreiben:
        print("geschrieben: %d · geloescht: %d" % (geschrieben, geloescht))
    else:
        print("Trockenlauf. Mit --schreiben wird es ausgefuehrt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
