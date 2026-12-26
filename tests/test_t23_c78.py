""" C-7/C-8: Datum, Standardfenster, News-Kontext."""

import json
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch

import assistant
import settings

UI = "http://localhost:8080"
c = OpenSearch(hosts=[{"host": "opensearch", "port": 9200}], timeout=20)
assistant.client = c
assistant.TZ = ZoneInfo("Europe/Berlin")

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{str(info)[:80]}]" if info else ""))


# --- C-7b: Standardfenster ohne Datum ---
a, be = assistant.alerts_between()
check("ohne Zeitraum: letzte 24 h", "kein Zeitraum angegeben" in be["ergebnis"],
      be["ergebnis"])

# --- C-7a: erfundenes Datum wird ersetzt ---
a, be = assistant.alerts_between("2026-05-07", "2026-05-07")
check("falsches Datum ersetzt", "ausserhalb der Datenlage" in be["ergebnis"], be["ergebnis"])
check("und liefert die echten Alarme", a["gesamt"] > 0, a["gesamt"])

# --- C-8: News-Kontext ---
treffer, be = assistant.news_context("suricata")
check("news_context antwortet", isinstance(treffer, list), be["ergebnis"])
check("Beleg nennt keine Überschrift",
      not any((t.get("titel") or "") in json.dumps(be) for t in treffer))

# --- C-7 mit echtem Modell: dieselbe Frage wie in Brunhildes Bericht ---
req = urllib.request.Request(UI + "/api/assistant",
                             data=json.dumps({"frage": "Was ist heute neu?"}).encode(),
                             headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=120) as r:
    d = json.load(r)

print("Antwort:", d["antwort"][:160])
print("Belege:", [(b["werkzeug"], b["parameter"], b["ergebnis"]) for b in d["belege"]])

# Zeitfenster im Beleg prüfen
fenster = None
for b in d["belege"]:
    if b["werkzeug"] == "alerts_between":
        fenster = b
p = fenster["parameter"] if fenster else {}
check("alerts_between wurde gerufen", fenster is not None)
if p.get("von"):
    von = datetime.fromisoformat(str(p["von"]).replace("Z", "+00:00"))
    jetzt = datetime.now(timezone.utc)
    mitternacht = datetime.now(ZoneInfo("Europe/Berlin")).replace(
        hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    erlaubt = (abs((jetzt - von) - timedelta(hours=24)) < timedelta(minutes=5)
               or abs((jetzt - von) - (jetzt - mitternacht)) < timedelta(minutes=5))
    check("Fenster ist heute ab 0 Uhr oder letzte 24 h", erlaubt, f"von={p.get('von')}")

# Zahl gegen den Index
import re
m = re.search(r"([\d\.]+)\s+Alarme", d["antwort"])
if m:
    n = int(m.group(1).replace(".", ""))
    start = datetime.now(ZoneInfo("Europe/Berlin")).replace(
        hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    n_idx = c.count(index="ndr-alerts", body={"query": {"range": {"@timestamp": {
        "gte": start.isoformat()}}}})["count"]
    check("Zahl passt zu heute (oder 24 h)", n in (n_idx,), f"{n} vs heute {n_idx}")

# --- Cloud-Sperre: nur LESEND prüfen (C-9: Tests schreiben nicht in die Produktion) ---
st = assistant.modell_status()
if st["cloud_erlaubt"]:
    check("Cloud ist auf dieser Instanz freigegeben (Betriebsentscheidung)", True)
else:
    d2 = assistant.ask("Was ist heute neu?")
    check("Cloud gesperrt -> Regelmodus", d2["modus"] == "regeln", d2.get("grund"))

sys.exit(0 if ok else 1)
