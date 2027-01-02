"""Findings aus den konsolidierten Dienst-Dokumenten schreiben - mit den Punkten,
die dort stehen."""
import sys
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

VULN = "ndr-vulns"
FINDING = "ndr-findings"
DECKEL = 30

c = OpenSearch([{"host": "opensearch", "port": 9200}])
jetzt = datetime.now(timezone.utc).isoformat()

r = c.search(index=VULN, body={
    "size": 200,
    "query": {"bool": {"must": [{"term": {"quelle": "scan"}}]}},
    "_source": ["asset_id", "port", "punkte", "punkte_roh", "cves",
                "kev_count", "score_reasons", "match", "product"],
})
print(f"Dienste: {r['hits']['total']['value']}")

pro_asset = defaultdict(list)
for h in r["hits"]["hits"]:
    s = h["_source"]
    if (s.get("punkte") or 0) > 0:
        pro_asset[s["asset_id"]].append(s)

print(f"Assets mit Punkten: {len(pro_asset)}")
print()

n = 0
for asset, docs in pro_asset.items():
    roh = sum(d.get("punkte", 0) for d in docs)
    punkte = min(roh, DECKEL)
    ports = sorted({d["port"] for d in docs})
    cves = []
    gruende = []
    for d in docs:
        for cv in (d.get("cves") or []):
            if cv.get("cve"):
                cves.append(cv["cve"])
        gruende.extend(d.get("score_reasons") or [])

    text = (f"{len(set(cves))} Schwachstelle"
            f"{'n' if len(set(cves)) > 1 else ''} auf "
            f"{len(ports)} Port{'s' if len(ports) > 1 else ''}: "
            f"{', '.join(sorted(set(cves))[:3])}"
            f"{' u. a.' if len(set(cves)) > 3 else ''}")
    for d in docs:
        for cv in (d.get("cves") or []):
            if cv.get("versionsbezug_status") == "betroffen":
                text += f". {cv.get('versionsbezug', '')}"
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
            "score_reasons": gruende[:10],
            "quelle": "vuln-scan",
        },
        "status": "open",
    }
    try:
        c.index(index=FINDING, id=f"vuln-{asset}", body=doc, refresh=False)
        n += 1
        print(f"[findings] {asset}: {punkte} Punkte (roh {roh}) - {text[:70]}")
    except Exception as e:
        print(f"[findings] {asset}: {str(e)[:70]}")

c.indices.refresh(index=FINDING)
print(f"\n{n} Findings geschrieben")

print()
print("=== Kontrolle ===")
r2 = c.search(index=FINDING, body={
    "size": 5, "query": {"term": {"rule_id": "known_vulnerable"}},
    "_source": ["asset_id", "weight", "text"]})
for h in r2["hits"]["hits"]:
    s = h["_source"]
    print(f"  {s.get('asset_id')}: {s.get('weight')} Punkte")
    print(f"    {s.get('text', '')[:110]}")
