"""Dedupe richtig: EIN Dokument je Dienst, CVEs darin als Liste.

Hermes' Auflage: "ein Dokument je Dienst. cve, kev, epss, match gehoeren an den
Dienst-Eintrag; das zweite Dokument entfaellt."

Gemessener Zustand davor:
    192.0.2.122:22 -> 29 Dokumente (1 Dienst + 28 CVEs)

Nachher:
    192.0.2.122:22 -> 1 Dokument, mit cves: [...]

Der Deckel rechnet weiter je CVE, aber die Speicherung ist ein Dokument.
"""
import sys
import seiten
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch
import feeds
import versionsbezug
import zuordnung

VULN = "ndr-vulns"
FINDING = "ndr-findings"

# Gewichte wie im Auftrag
G_KEV, G_CVSS9, G_EPSS, G_PORT, DECKEL = 25, 15, 10, 5, 30


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def sammle(client):
    """Alle CVE-Dokumente einsammeln und je Dienst gruppieren."""
    # -41: GEMESSEN - size 500 ohne Pagination. Bei mehr

    # Scanbefunden blieben die restlichen Einzeldokumente stehen und
    # wurden nie zusammengefuehrt.
    _hits = []
    _nach = None
    while True:
        _koerper = {
            "size": 500,
            "sort": [{"_id": "asc"}],
            "query": {"bool": {"must": [
                {"term": {"quelle": "scan"}},
                {"exists": {"field": "cve"}}]}},
            "_source": ["asset_id", "port", "cve", "cvss", "epss",
                        "kev", "kev_detail", "versionsbezug_status",
                        "versionsbezug", "product", "version", "cpe",
                        "published", "beschreibung"],
        }
        if _nach:
            _koerper["search_after"] = _nach
        r = client.search(index=VULN, body=_koerper)
        _seite = r["hits"]["hits"]
        _hits.extend(_seite)
        if len(_seite) < 500:
            break
        _nach = _seite[-1].get("sort")
        if not _nach:
            break
        if len(_hits) > 200000:
            print("[dedupe] Notbremse", flush=True)
            break
    r = {"hits": {"hits": _hits}}
    pro_dienst = defaultdict(list)
    for h in r["hits"]["hits"]:
        s = h["_source"]
        pro_dienst[(s["asset_id"], s["port"])].append(s)
    return pro_dienst


def gewicht_je_cve(eintrag):
    """Einzelgewicht einer CVE. Verdacht ohne Versionsbezug = 0."""
    belegt = eintrag.get("versionsbezug_status") == "betroffen"
    if eintrag.get("kev") and not belegt:
        return 0, [("cve_verdacht", 0,
                    f"{eintrag.get('cve')} im KEV, Version nicht belegt")]
    p = 0
    g = []
    if eintrag.get("kev"):
        p += G_KEV
        g.append(("cve_kev", G_KEV,
                  f"{eintrag.get('cve')} wird nachweislich ausgenutzt"))
    cvss = eintrag.get("cvss")
    if cvss and float(cvss) >= 9.0:
        p += G_CVSS9
        g.append(("cvss_kritisch", G_CVSS9, f"CVSS {cvss}"))
    epss = eintrag.get("epss")
    if epss and float(epss) > 0.1:
        p += G_EPSS
        g.append(("epss_hoch", G_EPSS,
                  f"EPSS {float(epss):.3f} - {float(epss)*100:.1f} % in 30 Tagen"))
    return p, g


def konsolidiere(client, schreiben=True):
    """Alle CVE-Dokumente zu einem Dienst-Dokument zusammenfassen."""
    pro_dienst = sammle(client)
    jetzt = _jetzt()
    zusammen = 0
    geloescht = 0

    for (asset, port), eintraege in pro_dienst.items():
        eintraege.sort(key=lambda e: (
            -(1 if e.get("kev") else 0),
            -(float(e.get("epss") or 0)),
            -(float(e.get("cvss") or 0))))
        erster = eintraege[0]

        cves = []
        punkte = 0
        gruende = []
        for e in eintraege:
            p, g = gewicht_je_cve(e)
            punkte += p
            gruende.extend(g)
            cves.append({
                "cve": e.get("cve"),
                "cvss": e.get("cvss"),
                "epss": e.get("epss"),
                "kev": bool(e.get("kev")),
                "versionsbezug_status": e.get("versionsbezug_status"),
                "versionsbezug": e.get("versionsbezug"),
                "published": e.get("published"),
                "beschreibung": (e.get("beschreibung") or "")[:300],
                "punkte": p,
            })

        gedeckelt = min(punkte, DECKEL)
        if punkte > DECKEL:
            gruende.append(("deckel", DECKEL - punkte,
                            f"Deckel {DECKEL} Punkte je Asset"))

        doc = {
            "asset_id": asset,
            "port": port,
            "protocol": "tcp",
            # Kein "cve"-Feld: die Liste "cves" traegt sie.
            # Ein None hier erzeugt in der Anzeige eine leere Zeile und
            # im Index ein Feld ohne Bedeutung. Gemessen 14.11.: vier
            # Dienste, vier Dokumente - und vier "cve": null.
            "cves": cves,
            "cve_count": len(cves),
            "kev_count": sum(1 for c in cves if c["kev"]),
            "cvss_max": max((c["cvss"] or 0) for c in cves),
            "epss_max": max((c["epss"] or 0) for c in cves),
            "kev": any(c["kev"] for c in cves),
            "product": erster.get("product"),
            "version": erster.get("version"),
            "cpe": erster.get("cpe"),
            "match": (f"{len(cves)} CVEs" if cves else "kein KEV-Treffer"),
            "punkte": gedeckelt,
            "punkte_roh": punkte,
            "score_reasons": [{"factor": f, "points": p, "value": v[:120]}
                              for f, p, v in gruende],
            "quelle": "scan",
            "first_seen": erster.get("first_seen") or jetzt,
            "last_seen": jetzt,
        }

        if not schreiben:
            zusammen += 1
            continue

        doc_id = f"{asset}|{port}|tcp"
        # -42: GEMESSEN - nach einem Fehler lief die

        # Loeschschleife trotzdem weiter. Die Einzeldokumente waren
        # weg, das konsolidierte nicht da: der Befund verschwand
        # spurlos.
        geschrieben = False
        try:
            client.index(index=VULN, id=doc_id, body=doc, refresh=False)
            zusammen += 1
            geschrieben = True
        except Exception as e:
            print(f"  {doc_id}: {str(e)[:70]}")

        # Die CVE-Einzeldokumente NUR entfernen, wenn das
        # konsolidierte Dokument wirklich geschrieben wurde.
        if not geschrieben:
            continue
        for e in eintraege:
            alt_id = f"{asset}|{port}|{e.get('cve')}"
            if alt_id == doc_id:
                continue
            try:
                client.delete(index=VULN, id=alt_id, refresh=False)
                geloescht += 1
            except Exception:
                pass

    try:
        client.indices.refresh(index=VULN)
    except Exception:
        pass

    print(f"[dedupe] {zusammen} Dienst-Dokumente, {geloescht} CVE-Einzeldokumente entfernt")
    return zusammen, geloescht


def _schliesse_ohne_punkte(client, gesetzt):
    """-44: Findings schliessen, die dieser Lauf nicht mehr erzeugt.


    GEMESSEN: das Modul schrieb nur, es schloss nie. Ein Asset, dessen
    Punkte auf 0 fielen (Luecke gepatcht, Dienst weg), behielt sein
    `vuln-{asset}` mit status=open - die Anzeige meldete weiter einen
    Befund fuer einen Rechner, der keinen hat.
    """
    offen = seiten.blaettern_hits(client, FINDING, {
        "query": {"bool": {"must": [
            {"term": {"rule_id": "known_vulnerable"}},
            {"term": {"status": "open"}}]}},
        "_source": ["asset_id", "ts"]})
    jetzt = _jetzt()
    for h in offen:
        if h.get("_id") in gesetzt:
            continue
        try:
            client.update(index=FINDING, id=h["_id"], body={"doc": {
                "status": "closed",
                "geschlossen_am": jetzt,
                "geschlossen_grund": "keine offenen Luecken mehr"}})
        except Exception as e:
            print(f"[findings] schliessen {h.get('_id')}: {str(e)[:70]}")


def findings_neu(client):
    """Ein Finding je Asset aus den Dienst-Dokumenten.

    -43: GEMESSEN - `size: 200` ohne Pagination. Bei mehr

    Diensten blieben die restlichen Assets ohne Finding.
    """
    _seiten = seiten.blaettern_hits(client, VULN, {
        "query": {"bool": {"must": [
            {"term": {"quelle": "scan"}},
            {"range": {"punkte": {"gt": 0}}}]}},
        "_source": ["asset_id", "port", "cves", "kev_count",
                    "cvss_max", "epss_max", "score_reasons",
                    "product"],
    })
    r = {"hits": {"hits": _seiten}}
    pro_asset = defaultdict(list)
    for h in r["hits"]["hits"]:
        s = h["_source"]
        pro_asset[s["asset_id"]].append(s)

    jetzt = _jetzt()
    n = 0
    gesetzt = set()   # -44: welche Findings es noch gibt

    for asset, docs in pro_asset.items():
        punkte = min(sum(d.get("punkte", 0) for d in docs), DECKEL)
        ports = sorted({d["port"] for d in docs})
        cves = []
        for d in docs:
            for c in d.get("cves") or []:
                if c.get("cve"):
                    cves.append(c["cve"])
        alle_gruende = []
        for d in docs:
            alle_gruende.extend(d.get("score_reasons") or [])

        text = (f"{len(set(cves))} Schwachstelle"
                f"{'n' if len(set(cves)) > 1 else ''} auf "
                f"{len(ports)} Port{'s' if len(ports) > 1 else ''}: "
                f"{', '.join(sorted(set(cves))[:3])}"
                f"{' u. a.' if len(set(cves)) > 3 else ''}")
        # Die beste Versionsbegruendung mitnehmen
        for d in docs:
            for c in d.get("cves") or []:
                if c.get("versionsbezug_status") == "betroffen":
                    text += f". {c.get('versionsbezug', '')}"
                    break
            else:
                continue
            break

        doc = {
            "finding_id": f"vuln-{asset}",
            "rule_id": "known_vulnerable",
            "asset_id": asset,
            "ts": jetzt,
            "weight": punkte,
            "mitre": [],
            "indicator": ", ".join(sorted(set(cves))[:5]),
            "text": text[:400],
            "evidence": {
                "cves": sorted(set(cves)),
                "ports": ports,
                "score_reasons": alle_gruende[:10],
                "quelle": "vuln-scan",
            },
            "status": "open",
        }
        try:
            client.index(index=FINDING, id=f"vuln-{asset}", body=doc, refresh=False)
            gesetzt.add(f"vuln-{asset}")
            n += 1
            print(f"[findings] {asset}: {punkte} Punkte - {text[:80]}")
        except Exception as e:
            print(f"[findings] {asset}: {str(e)[:70]}")

    # -44: GEMESSEN - hier wurde nur geschrieben, nie geschlossen.

    # Ein Asset, dessen Punkte auf 0 sanken (Luecke gepatcht, Dienst
    # weg), behielt sein `vuln-{asset}` mit status=open. Die Anzeige
    # meldete weiter einen Befund fuer einen Rechner, der keinen hat.
    _schliesse_ohne_punkte(client, gesetzt)

    try:
        client.indices.refresh(index=FINDING)
    except Exception:
        pass
    print(f"[findings] {n} Assets mit Schwachstellen-Finding")
    return n


if __name__ == "__main__":
    c = OpenSearch([{"host": "opensearch", "port": 9200}])
    konsolidiere(c)
    findings_neu(c)
