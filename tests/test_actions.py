""" Stufe B: die drei Aktionen an einem echten Alarm - mit Aufräumen danach."""

import json
import sys
import urllib.request

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

UI = "http://localhost:8080"
c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=10)

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


def post(path, body):
    req = urllib.request.Request(UI + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


# --- einen echten, offenen Alarm nehmen ---
r = c.search(index="ndr-alerts", body={"size": 1,
             "query": {"term": {"status": "open"}},
             "sort": [{"@timestamp": "desc"}]})
hits = r["hits"]["hits"]
if not hits:
    print("kein offener Alarm zum Testen")
    sys.exit(2)
aid = hits[0]["_id"]
alt = hits[0]["_source"]
print("Testalarm:", aid, "|", alt.get("domain") or alt.get("indicator"),
      "|", alt.get("rule"))

erstellt = []

# 1) Gesehen
st, body = post(f"/api/alerts/{aid}/actions", {"action": "ack"})
check("Gesehen", st == 200 and body.get("ok"), body.get("message"))
nach = c.get(index="ndr-alerts", id=aid)["_source"]
check("Status acknowledged", nach.get("status") == "acknowledged", nach.get("status"))

# 2) Fehlalarm ohne Grund
st, body = post(f"/api/alerts/{aid}/actions", {"action": "false_positive"})
check("Fehlalarm ohne Grund abgelehnt", st == 400, body.get("error"))

# 3) Fehlalarm mit Grund
st, body = post(f"/api/alerts/{aid}/actions",
                {"action": "false_positive", "reason": "Test: bekannter Dienst"})
check("Fehlalarm mit Grund", st == 200 and body.get("ok"), body.get("message"))
nach = c.get(index="ndr-alerts", id=aid)["_source"]
check("Status false_positive", nach.get("status") == "false_positive")

# 4) Unterdrückung mit Ablauf
st, body = post(f"/api/alerts/{aid}/actions",
                {"action": "suppress", "reason": "Test: Wartung", "days": 3})
check("Unterdrückung", st == 200 and body.get("ok"), body.get("message"))

# 5) Ausnahmen prüfen
r = c.search(index="ndr-whitelist", body={"size": 10,
             "query": {"term": {"created_by": "ui"}},
             "sort": [{"created_at": "desc"}]})
docs = [h["_source"] for h in r["hits"]["hits"]]
erstellt = [h["_id"] for h in r["hits"]["hits"]]
check("zwei Ausnahmen angelegt", len(docs) >= 2, len(docs))
fp = next((d for d in docs if d.get("kind") == "false_positive"), None)
su = next((d for d in docs if d.get("kind") == "suppress"), None)
check("Fehlalarm hat Grund", bool(fp and fp.get("reason")), fp.get("reason") if fp else None)
check("Fehlalarm ohne Ablauf", fp is not None and not fp.get("expires_at"))
check("Unterdrückung hat Ablauf", bool(su and su.get("expires_at")),
      su.get("expires_at") if su else None)
check("Unterdrückung nennt Regel+Asset+Indikator",
      bool(su and su.get("rule") and su.get("asset_ip")),
      f"{su.get('rule')} · {su.get('asset_ip')} · {su.get('domain_pattern')}" if su else None)

# 6) Aufräumen: Ausnahmen weg, Status zurück
for i in erstellt:
    c.delete(index="ndr-whitelist", id=i, refresh=True)
c.update(index="ndr-alerts", id=aid, body={"doc": {"status": "open"}}, refresh=True)
rest = c.count(index="ndr-whitelist", body={"query": {"term": {"created_by": "ui"}}})["count"]
check("Testdaten wieder entfernt", rest == 0, rest)

sys.exit(0 if ok else 1)
