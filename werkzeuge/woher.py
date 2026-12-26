#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Woher kommt diese Adresse?

Sucht eine IP in allen Indizes und sagt je Index: wie viele Dokumente, wann
zuletzt, mit welcher Quelle und welchem Namen. Damit beantwortet sich
"woher kommt 192.0.2.40?" ohne Raten.

    ./werkzeuge/woher.py 192.0.2.40
    ./werkzeuge/woher.py 192.0.2.40 --beispiel      # ein Dokument zeigen
    ./werkzeuge/woher.py 192.0.2.40 --index ndr-host

Im Container:
    docker exec ndr-ui python /app/werkzeuge/woher.py 192.0.2.40
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import urllib.request

BASIS = "http://%s:%s" % (os.getenv("OS_HOST", "127.0.0.1"),
                          os.getenv("OS_PORT", "9200"))
# Felder, in denen eine Adresse stehen kann. Nicht jede Quelle nutzt dieselben.
# -25: GEMESSEN - fuer ALLE Felder stand `match_phrase`. Das ist

# fuer analysierte Textfelder richtig, aber nicht fuer `keyword`-Felder
# (Adressen) und nicht fuer ein Feld, das eine exakte Kennung ist.
#
# -26: Listenfelder (asset_ids) und verschachtelte Felder (peer)

# brauchen `term` auf dem .keyword-Unterfeld bzw. `nested`.
#
# Ein Eintrag ist (feld, art):
#   keyword      -> term auf <feld>.keyword
#   text         -> match_phrase auf <feld>
#   nested:<pfad> -> nested Query auf <pfad>.<feld>.keyword
FELDER = [
    ("ip", "keyword"),
    ("client_ip", "keyword"),
    ("source_ip", "keyword"),
    ("src_ip", "keyword"),
    ("dest_ip", "keyword"),
    ("dst_ip", "keyword"),
    ("ziel", "keyword"),
    ("adresse", "keyword"),
    ("host", "text"),
    ("hostname", "text"),
    ("asset_ids", "keyword"),
    ("peer", "nested:peer"),
]

# -27: GEMESSEN - "zuletzt" kam immer aus @timestamp. ndr-host

# schreibt `ts`, das Inventar `erfasst_am`, andere `updated_at`, `zeit`,
# `ingested_at`. Wo @timestamp fehlt, stand dort nichts.
ZEITFELDER = ["@timestamp", "ts", "erfasst_am", "updated_at", "zeit",
              "ingested_at"]


def _zeitfeld(index):
    """Welches Zeitfeld hat dieser Index wirklich?"""
    for f in ZEITFELDER:
        try:
            a = hole("/%s/_field_caps?fields=%s" % (index, f))
        except Exception:
            continue
        felder = a.get("fields") or {}
        if f in felder:
            return f
    return "@timestamp"


def hole(pfad, daten=None):
    url = BASIS + pfad
    r = urllib.request.Request(url, method="POST" if daten else "GET")
    r.add_header("Content-Type", "application/json")
    koerper = json.dumps(daten).encode() if daten else None
    with urllib.request.urlopen(r, koerper, timeout=20) as a:
        return json.load(a)


def indizes():
    try:
        kat = hole("/_cat/indices?format=json&h=index")
        return sorted(i["index"] for i in kat
                      if i["index"].startswith("ndr-")
                      and not i["index"].startswith("."))
    except Exception as e:
        print(f"OpenSearch nicht erreichbar: {e}")
        sys.exit(2)


def _bedingung(feld, art, ip):
    """-25/26: die passende Query je Feldtyp."""

    if art == "keyword":
        return {"term": {feld + ".keyword": ip}}
    if art.startswith("nested:"):
        pfad = art.split(":", 1)[1]
        return {"nested": {"path": pfad,
                           "query": {"term": {pfad + "." + feld + ".keyword": ip}}}}
    return {"match_phrase": {feld: ip}}


def suche(index, ip, beispiel=False):
    zeit = _zeitfeld(index)
    sollte = [_bedingung(feld, art, ip) for feld, art in FELDER]
    koerper = {
        "size": 1 if not beispiel else 2,
        "track_total_hits": True,
        "query": {"bool": {"should": sollte, "minimum_should_match": 1}},
        "sort": [{zeit: {"order": "desc", "unmapped_type": "date"}}],
        "_source": [zeit, "quelle", "name", "hostname", "ip",
                    "client_ip", "source_ip", "art", "grund"],
    }
    try:
        a = hole(f"/{index}/_search", koerper)
    except Exception as e:
        return None, str(e)[:80], zeit
    treffer = a.get("hits", {})
    gesamt = (treffer.get("total") or {}).get("value", 0)
    docs = [h.get("_source", {}) for h in treffer.get("hits", [])]
    return (gesamt, docs), None, zeit


def main() -> int:
    p = argparse.ArgumentParser(description="Herkunft einer IP zeigen.")
    p.add_argument("ip")
    p.add_argument("--index", help="nur diesen Index fragen")
    p.add_argument("--beispiel", action="store_true", help="Dokument zeigen")
    a = p.parse_args()

    # -24: GEMESSEN - der Parameter ging ungeprueft in die Abfrage.

    # Eine Tippfehler-Adresse suchte dann nach einem Text, der nie passt,
    # und meldete "nirgends gefunden" statt "das ist keine Adresse".
    try:
        ipaddress.ip_address(a.ip)
    except ValueError:
        print(f"Keine gueltige IP-Adresse: {a.ip!r}", file=sys.stderr)
        return 2

    liste = [a.index] if a.index else indizes()
    gefunden = 0
    # -28: GEMESSEN - ein fehlgeschlagener Index wurde still

    # uebersprungen. "In keinem Index gefunden" konnte heissen: drei
    # antworteten, sieben waren nicht erreichbar.
    nicht_durchsucht = []
    print(f"Suche {a.ip} in {len(liste)} Indizes\n")
    print(f"{'Index':<28} {'Dokumente':>9}  {'zuletzt':<20} Quelle / Name")
    for idx in liste:
        ergebnis, fehler, zeit = suche(idx, a.ip, a.beispiel)
        if fehler or ergebnis is None:
            nicht_durchsucht.append((idx, fehler or "kein Ergebnis"))
            continue
        gesamt, docs = ergebnis
        if not gesamt:
            continue
        gefunden += 1
        d = docs[0] if docs else {}
        wann = str(d.get(zeit, ""))[:19].replace("T", " ")
        quelle = d.get("quelle") or d.get("art") or ""
        name = d.get("name") or d.get("hostname") or ""
        print(f"{idx:<28} {gesamt:>9}  {wann:<20} {quelle} {name}".rstrip())
        if a.beispiel:
            print("   " + json.dumps(d, ensure_ascii=False)[:400])

    # -28c: was nicht durchsucht wurde, wird genannt.

    if nicht_durchsucht:
        print()
        print("nicht durchsucht: " + ", ".join(i for i, _ in nicht_durchsucht))
        for i, g in nicht_durchsucht[:5]:
            print(f"   {i}: {g}")

    if not gefunden:
        if nicht_durchsucht:
            print("Nicht gefunden - aber %d von %d Indizes konnten nicht "
                  "befragt werden." % (len(nicht_durchsucht), len(liste)))
            return 1
        print("In keinem Index gefunden - die Adresse steht nirgends.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
