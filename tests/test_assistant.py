""": drei typische Fragen - jede mit Beleg, ohne Modell.


: Der Test geht vom Bestand aus, nicht vom neuesten Verkehr. Fehlen

Gerät oder Alarm, wird die Prüfung als „übersprungen" gemeldet, nicht als
Fehlschlag. Zwei Läufe hintereinander liefern damit dasselbe Ergebnis.
"""
import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

UI = "http://localhost:8080"
c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=15)
ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:80]}]" if info else ""))


def skip(name, grund):
    print(f"OK   {name}  [übersprungen: {grund}]")


def ask(frage):
    req = urllib.request.Request(UI + "/api/assistant",
                                 data=json.dumps({"frage": frage}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        check(f"Frage: {frage[:40]}", False, f"HTTP {e.code}")
        return {}


# --- 1) Neufrage: geht ohne Geräte- und Alarmbestand ---------------------
d = ask("Was ist heute neu?")
antwort = d.get("antwort") or ""
belege = d.get("belege") or []
check("Neufrage: Antwort vorhanden", bool(antwort))
check("Neufrage: Belege vorhanden", len(belege) >= 1, len(belege))
check("Neufrage: Abfrage im Beleg", all("abfrage" in b for b in belege))
check("keine Cloud", d.get("modus") == "regeln" and d.get("modell") is None)

# --- 2) Alarmfrage: nur wenn es einen Alarm gibt ------------------------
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
    check("Alarmfrage nennt eine Regel", "Regel" in antwort, antwort[:80])
    check("Alarmfrage: explain_rule im Beleg",
          any(b.get("werkzeug") == "explain_rule"
              for b in d.get("belege") or []),
          [b.get("werkzeug") for b in d.get("belege") or []])
else:
    skip("Alarmfrage", "kein Alarm mit Ziel im Index")

# --- 3) Gerätefrage: ein Gerät aus dem Inventar, ohne DNS-Zwang ---------
r = c.search(index="ndr-assets", body={
    "size": 1,
    "query": {"bool": {"must": [{"exists": {"field": "ip"}},
                                {"exists": {"field": "hostname"}}]}},
    "_source": ["ip", "hostname"]})
geraete = r["hits"]["hits"]
if geraete:
    geraet_ip = geraete[0]["_source"]["ip"]
    d = ask(f"Was macht {geraet_ip} nachts?")
    antwort = d.get("antwort") or ""
    check("Gerätefrage nennt DNS oder Flüsse",
          ("DNS-Abfragen" in antwort or "Flüsse" in antwort), antwort[:60])
    d = ask(f"Welche Domains hat {geraet_ip} in den letzten 6 stunden?")
    antwort = d.get("antwort") or ""
    check("Domainfrage beantwortet", bool(antwort) and "Kein Asset" not in antwort,
          antwort[:60])
else:
    skip("Gerätefrage", "kein Gerät mit IP und Hostname im Inventar")

# --- 4) Seite und API ---------------------------------------------------
try:
    with urllib.request.urlopen(UI + "/assistant", timeout=20) as resp:
        html = resp.read().decode()
except urllib.error.HTTPError as e:
    check("Seite /assistant erreichbar", False, f"HTTP {e.code}")
    html = ""
check("Seite hat Eingabefeld", 'name="frage"' in html)
check("Seite nennt den Modus", "Regelmodus" in html)

sys.exit(0 if ok else 1)
