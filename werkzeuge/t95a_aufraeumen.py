# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Bestand aufräumen: Sammel löschen, wo für denselben Tag ein Burst steht.


Die Regel gilt im Code ab (ein Burst deckt den Tag ab, kein Sammel

daneben). Dokumente von vorher bleiben, bis jemand sie anfasst - dieses
Skript fasst sie an. Ohne `--schreiben` wird nur gezeigt, nichts geändert.

Im Container:

    docker cp werkzeuge/t95a_aufraeumen.py ndr-ui:/tmp/
    docker exec ndr-ui env PYTHONPATH=/app python /tmp/t95a_aufraeumen.py
    docker exec ndr-ui env PYTHONPATH=/app python /tmp/t95a_aufraeumen.py --schreiben
"""
import argparse
import sys

from opensearchpy import OpenSearch

import findings
import settings


def _client():
    return OpenSearch(hosts=[{"host": settings.get("OS_HOST"),
                              "port": int(settings.get("OS_PORT") or 9200)}],
                      use_ssl=False, verify_certs=False, timeout=10)


def _sammel_docs(client):
    """Alle Sammelbefunde, seitenweise - der Index kann groß sein."""
    r = client.search(
        index=findings.FINDING_INDEX,
        # -8: GEMESSEN - geladen wurde nur `_source`, geloescht dann

        # ueber `finding_id`. Fehlt das Feld, geht der Loeschaufruf ins
        # Leere; weicht es von `_id` ab, trifft er das FALSCHE Dokument.
        # `_id` ist der Schluessel, mit dem OpenSearch das Dokument kennt -
        # also mitladen und nur damit loeschen.
        body={"size": 500, "query": {"term": {"rule_id": "new_domain_sammel"}},
              "_source": ["finding_id", "indicator", "asset_id"]},
        scroll="2m")
    scroll_id = r.get("_scroll_id")
    try:
        while r["hits"]["hits"]:
            for h in r["hits"]["hits"]:
                d = dict(h["_source"])
                d["_id"] = h.get("_id")
                yield d
            r = client.scroll(scroll_id=scroll_id, scroll="2m")
            scroll_id = r.get("_scroll_id")
    finally:
        if scroll_id:
            try:
                client.clear_scroll(scroll_id=scroll_id)
            except Exception:
                pass


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--schreiben", action="store_true",
                   help="wirklich löschen; ohne diesen Schalter nur zeigen")
    args = p.parse_args()

    client = _client()
    findings.client = client

    gesamt = mit_burst = geloescht = 0
    for doc in _sammel_docs(client):
        gesamt += 1
        ind = str(doc.get("indicator") or "")
        # -7: GEMESSEN - `split(":", 2)` zerlegte sammel:<asset>:<tag>

        # von LINKS. Ein IPv6-Asset wie 2001:db8::1 landete damit als
        # "2001" plus Müll.
        # Jetzt von rechts: letzter Doppelpunkt trennt den Tag ab, alles
        # davor ist das Asset.
        if not ind.startswith("sammel:"):
            print(f"[uebersprungen] {doc.get('_id')}: indicator {ind!r} "
                  f"passt nicht auf sammel:<asset>:<tag>", flush=True)
            continue
        rest = ind[len("sammel:"):]
        if ":" not in rest:
            print(f"[uebersprungen] {doc.get('_id')}: indicator {ind!r} "
                  f"passt nicht auf sammel:<asset>:<tag>", flush=True)
            continue
        ip, tag = rest.rsplit(":", 1)
        if not ip or not tag:
            print(f"[uebersprungen] {doc.get('_id')}: indicator {ind!r} "
                  f"ohne Asset oder Tag", flush=True)
            continue
        bid = findings.finding_id("domain_burst", ip, f"burst:{ip}:{tag}")
        if not findings._existiert(bid):
            continue
        mit_burst += 1
        # -8/9: geloescht wird `_id`, nie `finding_id`. Eine fehlende

        # `_id` bricht den einzelnen Fall ab - `_loesche_doc("")` waere ein
        # Loeschversuch auf ein Dokument ohne Namen.
        sid = str(doc.get("_id") or "")
        if not sid:
            print(f"[uebersprungen] Dokument ohne _id: finding_id="
                  f"{doc.get('finding_id')!r}, indicator {ind!r}", flush=True)
            continue
        if not args.schreiben:
            print(f"[trocken] {sid}  {ip}  {tag}  - Burst {bid} deckt den Tag ab",
                  flush=True)
            continue
        if not sid:
            print("[uebersprungen] kein _id - nichts geloescht", flush=True)
            continue
        if findings._loesche_doc(sid, f"Burst deckt den Tag ab ( Aufräumen, "
                                      f"{ip} {tag})"):
            geloescht += 1

    print()
    print(f"Sammel insgesamt: {gesamt}")
    print(f"davon mit Burst am selben Tag: {mit_burst}")
    print(f"gelöscht: {geloescht}" + ("" if args.schreiben else "  (Trockenlauf, --schreiben fehlt)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
