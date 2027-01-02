""" Punkt 3: Bestandstreffer nachziehen.


WAS DA IST (gemessen)
    ndr-schwachstellen: 2156 offene Treffer mit `quelle: paket` und
    leerem `fix`. Dazu eine Handvoll mit gesetztem `fix`, aber ohne
    `fix_stand`.

WAS HIER PASSIERT
    Fuer jeden betroffenen Treffer wird im Tracker nachgesehen:
      - gibt es jetzt eine `fixed_version` fuer die Host-Suite?
        -> `fix` setzen, `fix_stand: fix_bekannt`
      - nein -> `fix_stand: kein_fix`

    Zusaetzlich: ist die installierte Version schon >= einem jetzt
    bekannten Fix, wird der Treffer `gepatcht` (dieselbe Regel wie ).


    Die installierte Version kommt aus dem jeweils neuesten Inventar des
    Assets. Fehlt sie, wird nur `fix_stand` gesetzt - kein Urteil ohne
    Grundlage.

WARUM UEBER DEN TRACKER UND NICHT AUS DEM DOKUMENT
    Das Dokument traegt einen leeren `fix` - mehr weiss es nicht. Der
    Tracker ist die Quelle. Ihn fuer 2156 Treffer zu befragen heisst:
    ein Ladevorgang, dann viele Nachschlagevorgaenge im Speicher.
"""
import json
import sys
sys.path.insert(0, "/app")

from opensearchpy import OpenSearch
import paketluecken as P

import os as _os
# 9200 hoert nur auf 127.0.0.1. Im Docker-Netz heisst der Dienst

# "opensearch" - der Name, den die anderen Container auch benutzen.
OS = _os.getenv("NDR_OS_URL", "http://opensearch:9200").rstrip("/")
IDX = "ndr-schwachstellen"
INV = "ndr-inventory"
TROCKEN = "--dry" in sys.argv  # 


def http(meth, pfad, body=None):
    import urllib.request
    d = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(OS + pfad, data=d, method=meth,
                               headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=600) as a:
        return json.loads(a.read().decode() or "{}")


tracker, herkunft = P.lade_tracker()
print(f"  Tracker: {len(tracker)} Pakete ({herkunft})")

# Neuestes Inventar je Asset -> {asset: {paket: version}}
inv = {}
res = http("POST", f"/{INV}/_search?size=500", {
    "size": 500,
    "sort": [{"erfasst_am": "desc"}],
    "_source": ["asset_id", "pakete", "os"]})
for h in res["hits"]["hits"]:
    s = h["_source"]
    a = s.get("asset_id")
    if a and a not in inv:
        # T-267final: Liste je Name (mehrere Fassungen moeglich) und
        # quelle_paket (der Tracker fuehrt Quellpakete).
        pakete = {}
        quellen = {}
        for p in (s.get("pakete") or []):
            if not isinstance(p, dict) or not p.get("name"):
                continue
            name = str(p.get("name"))
            pakete.setdefault(name, []).append(str(p.get("version") or ""))
            qp = p.get("quelle_paket")
            if qp:
                quellen[name] = str(qp)
        inv[str(a)] = {"os": s.get("os"), "pakete": pakete,
                       "quellen": quellen}
print(f"  Inventar: {len(inv)} Assets")

# Alle offenen paket-Treffer
res = http("POST", f"/{IDX}/_search?scroll=2m&size=500", {
    "size": 500,
    "query": {"bool": {"must": [
        {"term": {"quelle": "paket"}},
        {"term": {"status": "offen"}},
    ]}},
    "sort": ["_doc"],
    "_source": ["asset_id", "cve", "paket", "pakete", "version", "fix",
                "fix_stand"]})

sid = res.get("_scroll_id")
hits = res["hits"]["hits"]
gesamt = res["hits"]["total"]["value"]
print(f"  offene paket-Treffer: {gesamt}")

zaehler = {"fix_gesetzt": 0, "kein_fix": 0, "gepatcht": 0,
           "unveraendert": 0, "ohne_asset": 0}
aktionen = []

while hits:
    for h in hits:
        t = h["_source"]
        aid = str(t.get("asset_id") or "")
        cve = t.get("cve")
        if not aid or not cve:
            zaehler["ohne_asset"] += 1
            continue

        infos = inv.get(aid) or {}
        os_text = infos.get("os") or ""
        release = P.release_name(os_text) or "trixie"
        pakete = infos.get("pakete") or {}

        namen = []
        for feld in ("pakete", "paket"):
            w = t.get(feld)
            if isinstance(w, list):
                namen += [str(x) for x in w]
            elif isinstance(w, str):
                namen += [x.strip() for x in w.split(",")]
        namen = [x for x in namen if x]

        # T-267final: Der Tracker fuehrt QUELLpakete - "libc-bin" steht
        # dort als "glibc". Drei Formen je Name: quelle_paket, ohne
        # Suffix, roh.
        quellen = infos.get("quellen") or {}
        kandidaten = []
        for name in namen:
            qp = quellen.get(name)
            if qp:
                kandidaten.append(qp)
            kandidaten.append(name.split(":")[0])
            kandidaten.append(name)
        gesehen = []
        for k in kandidaten:
            if k and k not in gesehen:
                gesehen.append(k)

        fix = ""
        fix_stand = "kein_fix"
        quelle_hit = ""
        for name in gesehen:
            e = tracker.get(name) or {}
            rel = (e.get(cve) or {}).get("releases") or {}
            r = rel.get(release) or {}
            f = r.get("fixed_version") or ""
            if f:
                fix = f
                fix_stand = "fix_bekannt"
                quelle_hit = name
                break

        felder = {"fix": fix, "fix_stand": fix_stand}
        if not fix:
            zaehler["kein_fix"] += 1
        else:
            zaehler["fix_gesetzt"] += 1
            # Ist die installierte Version schon drueber?
            # T-267final: die hoechste installierte Fassung aller Namen.
            # zusaetzlich alle Geschwister derselben QUELLE -

            # der Treffer nennt oft nur das Rest-Paket (libperl5.36),
            # waehrend perl 5.40 laengst laeuft.
            alle = []
            for name in namen:
                alle += (infos.get("pakete") or {}).get(name, [])
            if quelle_hit:
                for name, qp in (infos.get("quellen") or {}).items():
                    if qp == quelle_hit:
                        alle += (infos.get("pakete") or {}).get(name, [])
            inst = None
            for v in alle:
                if not v:
                    continue
                if inst is None:
                    inst = v
                    continue
                try:
                    if P.version_vergleiche(v, inst) > 0:
                        inst = v
                except Exception:
                    pass
            if inst:
                try:
                    if P.version_vergleiche(inst, fix) >= 0:
                        felder.update({
                            "status": "gepatcht",
                            "behoben_grund": f"{inst} >= {fix}",
                            "behoben_durch": "inventar",
                        })
                        zaehler["gepatcht"] += 1
                except Exception:
                    pass

        if felder.get("status") is None:
            zaehler["unveraendert"] += 1
        aktionen.append((h["_id"], felder))

    if sid:
        res = http("POST", f"/_search/scroll?scroll=2m&scroll_id={sid}", {})
        sid = res.get("_scroll_id")
        hits = res["hits"]["hits"]
    else:
        hits = []

print(f"  vorbereitet: {len(aktionen)} Dokumente {zaehler}")

if TROCKEN:
    print("  TROCKENLAUF - nichts geschrieben")
    for did, f in aktionen[:3]:
        print("   ", did[:44], f)
    raise SystemExit(0)

# Schreiben in Bloecken
geschrieben = 0
fehler = 0
for i in range(0, len(aktionen), 500):
    block = aktionen[i:i + 500]
    zeilen = []
    for did, f in block:
        zeilen.append(json.dumps({"update": {"_index": IDX, "_id": did}}))
        zeilen.append(json.dumps({"doc": f}))
    rumpf = "\n".join(zeilen) + "\n"
    r = http("POST", "/_bulk?refresh=false",
             json.loads("{}")) if False else None
    import urllib.request
    req = urllib.request.Request(OS + "/_bulk", data=rumpf.encode(),
                                 method="POST")
    req.add_header("Content-Type", "application/x-ndjson")
    with urllib.request.urlopen(req, timeout=300) as a:
        d = json.loads(a.read().decode())
    geschrieben += sum(1 for i2 in d.get("items", [])
                       if i2.get("update", {}).get("result") in
                       ("updated", "noop"))
    fehler += sum(1 for i2 in d.get("items", [])
                  if i2.get("update", {}).get("error"))

http("POST", f"/{IDX}/_refresh", {})
print(f"  geschrieben: {geschrieben}, Fehler: {fehler}")

r = http("GET", f"/{IDX}/_count", {
    "query": {"bool": {"must": [
        {"term": {"quelle": "paket"}},
        {"term": {"status": "offen"}},
    ]}}})
print(f"  offen danach: {r['count']}")
r2 = http("GET", f"/{IDX}/_count", {
    "query": {"bool": {"must": [
        {"term": {"fix_stand": "kein_fix"}},
    ]}}})
print(f"  kein_fix markiert: {r2['count']}")
