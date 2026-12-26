""" Auflage: eine Unterdrückung muss den Regel-Lauf wirklich verhindern.


: Der Test nahm an, `nxdomain_loop` habe im Fenster Treffer. Hatte er

nicht - dann ist `0 -> 0` keine Unterdrückung, sondern ein leerer Lauf.
Jetzt wird eine aktive Regel mit echten Treffern gesucht und die Ausnahme
aus einem ihrer Ereignisse gebaut.
"""
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

import actions
import findings
import lifecycle

UI = "http://localhost:8080"
c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=20)
actions.client = c
lifecycle.client = c

# Reste abgebrochener Laeufe entfernen. Der Test zaehlt am Ende alle

# Ausnahmen mit diesem Grund; ein Rest von gestern macht ihn dauerhaft rot.
try:
    alt = c.search(index="ndr-whitelist", body={
        "size": 100,
        "query": {"match_phrase": {"reason": "Test: Sperre"}}})
    for h in alt["hits"]["hits"]:
        c.delete(index="ndr-whitelist", id=h["_id"], refresh=True)
except Exception:
    pass

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


def get(path):
    try:
        with urllib.request.urlopen(UI + path, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        check(f"Aufruf {path}", False, f"HTTP {e.code}")
        return {}


def post(path):
    req = urllib.request.Request(UI + path, data=b"{}",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        check(f"Aufruf {path}", False, f"HTTP {e.code}")
        return {}


# 1) Ereignisse und aktive Regeln zusammentragen.
seit = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
r = c.search(index="ndr-findings", body={
    "size": 200, "sort": [{"ts": "desc"}],
    "query": {"range": {"ts": {"gte": seit}}},
    "_source": ["rule_id", "asset_id", "indicator", "ts"]})
ereignisse = [h["_source"] for h in r["hits"]["hits"]]
aktiv = {x["id"] for x in (get("/api/rules").get("regeln") or [])}
kandidaten = []
for e in ereignisse:
    if (e.get("rule_id") in aktiv and e.get("asset_id")
            and e.get("indicator") and e["rule_id"] not in kandidaten):
        kandidaten.append(e["rule_id"])

# 2) Eine Regel nehmen, die im Testlauf wirklich Treffer hat.
vor, ziel, rid = {}, None, None
for k in kandidaten[:6]:
    v = post(f"/api/rules/{k}/test?hours=24")
    if v.get("hits", 0) > 0:
        # Das Asset aus dem LAUF nehmen - ein Ereignis aus dem Index

        # kann älter sein als das Fenster des Testlaufs.
        ex = (v.get("examples") or [{}])[0]
        asset = ex.get("asset_id")
        if asset:
            rid, vor, ziel = k, v, {"asset_id": asset}
            break
        e = next((x for x in ereignisse
                  if x.get("rule_id") == k and x.get("asset_id")
                  and x.get("indicator")), None)
        if e:
            rid, vor, ziel = k, v, e
            break
check("aktive Regel mit Treffern gefunden", ziel is not None,
      (rid, len(kandidaten)))
if ziel is None:
    print("ohne Treffer lässt sich keine Unterdrückung messen")
    sys.exit(1)
print("vorher:", rid, "hits", vor.get("hits"), "would_write",
      vor.get("would_write"))
vor_unter = int(vor.get("unterdrueckt") or 0)

# 3) Ausnahme für Regel + Asset. Der Indikator wird bewusst weggelassen:
# der rohe Treffer trägt ein anderes Indiz als der geschriebene Befund
# (Pfad statt Pfad|Datum), und die Sperre soll hier das Gerät meinen.
doc = actions._ausnahme({"rule": rid, "asset_ip": ziel["asset_id"]},
                        "suppress", "Test: Sperre", tage=1)
print("Ausnahme:", doc["id"], doc["rule"], doc["asset_ip"],
      doc["domain_pattern"])

# 4) Lauf im Server-Prozess (Testmodus, schreibt nichts). : Nicht die

# absolute Trefferzahl zweier Läufe vergleichen (rollierendes Fenster,
# Tagesdeckel) - die Unterdrückung selbst wird gezählt.
nach = post(f"/api/rules/{rid}/test?hours=24")
check("Unterdrueckung wird im Lauf gezaehlt",
      int(nach.get("unterdrueckt") or 0) > vor_unter,
      f"{vor_unter} -> {nach.get('unterdrueckt')}")

# 4b) Ohne Zeitbezug: die Ausnahme trifft einen konstruierten Treffer.
findings.client = c
probe = {"asset_id": ziel["asset_id"], "indicator": "probe"}
check("Ausnahme greift direkt",
      findings._unterdrueckt(rid, probe, findings._ausnahmen()) is True)

# 5) Andere Regel unberührt (erste aktive Regel, die nicht die getestete ist).
andere_id = next((x["id"] for x in get("/api/rules").get("regeln") or []
                  if x["id"] != rid and x.get("status") == "aktiv"), None)
andere = post(f"/api/rules/{andere_id}/test?hours=24") if andere_id else {}
check("andere Regel läuft weiter", "hits" in andere, andere.get("hits"))

# 6) Sichtbar in /api/rules - die Zahlen kommen aus dem letzten Lauf.
r = get("/api/rules")
zeile = next((x for x in r.get("regeln") or [] if x["id"] == rid), {})
check("unterdrueckt je Regel sichtbar", zeile.get("unterdrueckt", 0) >= 1,
      zeile.get("unterdrueckt"))
check("Summe sichtbar", r.get("unterdrueckt_gesamt", 0) >= 1,
      r.get("unterdrueckt_gesamt"))

# 6b) Entfernen über die API setzt den Zähler zurück.

# Erst nachsehen, dann archivieren. Fehlt der Eintrag schon hier,

# steht das im Befund - nicht als HTTP 404, das auch ein Schreibfehler sein
# kann. Kein Retry: ein Fehler ist ein Fehler.
try:
    existiert = bool(c.exists(index="ndr-whitelist", id=doc["id"]))
except Exception as e:
    existiert = False
    print("Existenz-Pruefung:", str(e)[:100])
if not existiert:
    check("Ausnahme entfernen (API)", False, "Eintrag fehlt vor dem DELETE")
else:
    req = urllib.request.Request(UI + "/api/whitelist/" + doc["id"],
                                 method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            json.load(resp)
        check("Ausnahme entfernen (API)", True)
    except urllib.error.HTTPError as e:
        try:
            koerper = e.read().decode("utf-8", "replace")[:160]
        except Exception:
            koerper = ""
        check("Ausnahme entfernen (API)", False,
              f"HTTP {e.code} {koerper}".strip())
r2 = get("/api/rules")
zeile2 = next((x for x in r2.get("regeln") or [] if x["id"] == rid), {})
check("Entfernen setzt den Zaehler zurueck",
      zeile2.get("unterdrueckt", 0) == 0
      and r2.get("unterdrueckt_gesamt", 0) == 0,
      (zeile2.get("unterdrueckt"), r2.get("unterdrueckt_gesamt")))
check("nach dem Entfernen greift sie nicht mehr",
      findings._unterdrueckt(rid, probe, findings._ausnahmen()) is False)

# 7) Aufräumen
c.delete(index="ndr-whitelist", id=doc["id"], refresh=True)
rest = c.count(index="ndr-whitelist",
               body={"query": {"match_phrase": {
                   "reason": "Test: Sperre"}}})["count"]
check("Testausnahme entfernt",
      rest == 0 and not c.exists(index="ndr-whitelist", id=doc["id"]),
      rest)

sys.exit(0 if ok else 1)
