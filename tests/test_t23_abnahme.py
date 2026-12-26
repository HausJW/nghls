""": Abnahmefälle - Zahlen gegen den Index nachrechnen, Cloud-Sperre prüfen.


: vom Bestand ausgehen. Fehlen Alarm oder Gerät, wird die jeweilige

Prüfung „übersprungen" gemeldet; geschriebene Einstellungen (ASSISTANT_MODEL)
werden in jedem Fall zurückgenommen.
"""
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

UI = "http://localhost:8080"
c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=20)
ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:70]}]" if info else ""))


def skip(name, grund):
    print(f"OK   {name}  [übersprungen: {grund}]")


def ruf(name, req, timeout=90):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        check(name, False, f"HTTP {e.code}")
        return {}


def ask(frage):
    req = urllib.request.Request(UI + "/api/assistant",
                                 data=json.dumps({"frage": frage}).encode(),
                                 headers={"Content-Type": "application/json"})
    return ruf(f"Frage: {frage[:40]}", req)


def put(name, value):
    req = urllib.request.Request(
        UI + "/api/settings",
        data=json.dumps({"name": name, "value": value}).encode(),
        headers={"Content-Type": "application/json"}, method="PUT")
    return ruf(f"Einstellung setzen: {name}", req, timeout=30)


def delete(name):
    req = urllib.request.Request(UI + "/api/settings/" + name, method="DELETE")
    return ruf(f"Einstellung löschen: {name}", req, timeout=30)


def zahl(text):
    m = re.search(r"([\d\.]+)\s+(Alarme|DNS)", text)
    return int(m.group(1).replace(".", "")) if m else None


# --- 1) "Was ist heute neu?" -------------------------------------------
d = ask("Was ist heute neu?")
antwort = d.get("antwort") or ""
n_ui = zahl(antwort)
start = datetime.now(ZoneInfo("Europe/Berlin")).replace(
    hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
n_idx = c.count(index="ndr-alerts", body={"query": {"range": {"@timestamp": {
    "gte": start.isoformat()}}}})["count"]
check("Neufrage: Antwort vorhanden", bool(antwort))
check("Neufrage: Alarmzahl stimmt mit dem Index", n_ui == n_idx,
      f"{n_ui} vs {n_idx}")
check("Neufrage: Belege", len(d.get("belege") or []) >= 2,
      [b.get("werkzeug") for b in d.get("belege") or []])
check("Neufrage: Datenlage", len(d.get("datenlage") or []) == 3,
      d.get("datenlage"))

# --- 2) "Warum dieser Alarm?" - nur mit Alarm --------------------------
r = c.search(index="ndr-alerts", body={
    "size": 20, "sort": [{"@timestamp": "desc"}],
    "_source": ["domain", "indicator", "asset_ip"]})
# nicht der neueste Alarm, sondern der neueste mit einem Ziel, das

# der Assistent aufloesen kann. Ein Indikator wie "bytes_per_hour=..."
# ist kein Ziel; mit ihm war der Test rot, ohne dass der Code falsch war.
ziel = None
for h in r["hits"]["hits"]:
    s = h["_source"]
    for feld in ("domain", "indicator", "asset_ip"):
        wert = str(s.get(feld) or "").strip()
        if wert and "=" not in wert:
            ziel = wert
            break
    if ziel:
        break
if ziel:
    d = ask(f"Warum dieser Alarm? {ziel}")
    antwort = d.get("antwort") or ""
    check("Alarmfrage: Regel genannt", "Regel" in antwort, antwort[:70])
    check("Alarmfrage: explain_rule im Beleg",
          any(b.get("werkzeug") == "explain_rule"
              for b in d.get("belege") or []),
          [b.get("werkzeug") for b in d.get("belege") or []])
else:
    skip("Alarmfrage", "kein Alarm mit Ziel im Index")

# --- 3) Gerät nachts - Zahl gegenrechnen --------------------------------
ra = c.search(index="ndr-assets", body={
    "size": 1,
    "query": {"bool": {"must": [{"exists": {"field": "ip"}},
                                {"exists": {"field": "hostname"}}]}},
    "_source": ["ip", "hostname"]})
if ra["hits"]["hits"]:
    ip = ra["hits"]["hits"][0]["_source"]["ip"]
    d = ask(f"Was macht {ip} nachts?")
    antwort = d.get("antwort") or ""
    m = re.search(r"([\d\.]+)\s+DNS-Abfragen", antwort)
    n_ui = int(m.group(1).replace(".", "")) if m else 0
    seit = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    n_idx = c.count(index="ndr-dns", body={"query": {"bool": {"filter": [
        {"term": {"client_ip": ip}},
        {"range": {"@timestamp": {"gte": seit}}}]}}})["count"]
    check("Gerätefrage: DNS-Zahl stimmt", n_ui == n_idx, f"{n_ui} vs {n_idx}")
    check("Gerätefrage: domains_of_asset im Beleg",
          any(b.get("werkzeug") == "domains_of_asset"
              for b in d.get("belege") or []),
          [b.get("werkzeug") for b in d.get("belege") or []])
    check("Gerätefrage: flows_of_asset im Beleg",
          any(b.get("werkzeug") == "flows_of_asset"
              for b in d.get("belege") or []))
else:
    skip("Gerätefrage", "kein Gerät mit IP und Hostname im Inventar")

# --- 4) Cloud-Sperre: Modell mit :cloud, Freigabe aus ------------------
try:
    put("ASSISTANT_MODEL", "gemma4:31b-cloud")
    with urllib.request.urlopen(UI + "/assistant", timeout=20) as resp:
        html = resp.read().decode()
    check("Cloud-Modell ohne Freigabe: Seite sagt es",
          "Cloud-Modell" in html or "Freigabe" in html)
    d = ask("Was ist heute neu?")
    check("Cloud-Modell ohne Freigabe: Antwort aus Werkzeugen",
          d.get("modus") == "regeln" and d.get("modell") is None,
          d.get("grund"))
    check("Cloud-Modell ohne Freigabe: kein Cloud-Aufruf",
          d.get("cloud") is False)
finally:
    delete("ASSISTANT_MODEL")

# --- 5) Keine Regression -----------------------------------------------
with urllib.request.urlopen(UI + "/openapi.json", timeout=20) as resp:
    pfade = json.load(resp)["paths"]
check("openapi hat mindestens 40 Pfade", len(pfade) >= 40, len(pfade))
for p in ("/", "/alerts", "/rules", "/settings", "/assistant",
          "/api/rules", "/api/findings", "/api/risk", "/api/profiles",
          "/api/sources"):
    try:
        code = urllib.request.urlopen(UI + p, timeout=30).status
    except urllib.error.HTTPError as e:
        code = e.code
    check(f"Route {p}", code == 200, code)

sys.exit(0 if ok else 1)
