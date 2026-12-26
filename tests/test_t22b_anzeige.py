""": Punkte beim Auslösen und aktuelles Risiko getrennt anzeigen.


: Der synthetische Alarm hatte kein Risikokonto - dann zeigt die Seite

zu Recht nur den Stand beim Auslösen. Für „beide Stände" wird jetzt ein
Risikokonto zum selben Asset angelegt und wieder entfernt.
"""
import json
import sys
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=15)
UI = "http://localhost:8080"


def page(aid):
    try:
        with urllib.request.urlopen(f"{UI}/alerts/{aid}", timeout=30) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        check("Alarmseite erreichbar", False, f"HTTP {e.code}")
        return ""


ok = True


def check(n, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + n + (f"  [{info}]" if info else ""))


# synthetischer Alarm im neuen Format - wird am Ende gelöscht
aid = "testui-" + uuid.uuid4().hex[:10]
doc = {"@timestamp": "2026-11-13T10:00:00+01:00", "asset_id": "192.0.2.28",
       "asset_ip": "192.0.2.28", "asset_name": "NDR", "asset_role": "server",
       "rule": "nxdomain_loop", "rule_ids": ["nxdomain_loop"],
       "indicator": "demo-r9", "domain": "demo-r9", "risk_score": 55,
       "severity": "medium", "status": "open", "title": "Test", "text": "Test",
       "evidence": {}}
# aktuelles Risikokonto, damit beide Stände sichtbar werden

risk_id = "risk-testui-" + uuid.uuid4().hex[:8]
c.index(index="ndr-alerts", id=aid, body=doc, refresh=True)
c.index(index="ndr-risk", id=risk_id, body={
    "asset_id": "192.0.2.28", "points": 42, "level": "hoch",
    "top_contributors": []}, refresh=True)
try:
    html = page(aid)
    check("kein '×' ohne Zahl", "×</strong>" not in html)
    check("Satz nennt die Punkte beim Auslösen", "Punkte beim Auslösen" in html)
    check("Risiko zeigt beide Stände",
          "beim Auslösen" in html and "aktuell" in html)
finally:
    c.delete(index="ndr-alerts", id=aid, refresh=True)
    c.delete(index="ndr-risk", id=risk_id, refresh=True)
    print("Testalarm entfernt:", c.exists(index="ndr-alerts", id=aid) is False)
    print("Risikokonto entfernt:",
          c.exists(index="ndr-risk", id=risk_id) is False)
sys.exit(0 if ok else 1)
