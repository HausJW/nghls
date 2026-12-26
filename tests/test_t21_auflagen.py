"""Die vier Auflagen aus T21_Pruefbericht.md - Nachweis ohne echte Störung.

Schreibt in ein eigenes SETTINGS_FILE: ein Test darf die Produktions-Einstellungen
nicht anfassen (C-9)."""
import os
import sys
sys.path.insert(0, "/app")
os.environ["SETTINGS_FILE"] = "/tmp/t21_auflagen_settings.json"

from opensearchpy import OpenSearch

import settings
import risk
import findings
import alerts_from_risk

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


c = OpenSearch(hosts=[{"host": settings.get("OS_HOST"),
                       "port": settings.get("OS_PORT")}], timeout=10)

# --- Auflage 3: Schwellen aus der Registry ---
check("Server-Rolle = 40", risk.schwelle("hypervisor") == 40.0, risk.schwelle("hypervisor"))
check("Client-Rolle = 50", risk.schwelle("workstation") == 50.0, risk.schwelle("workstation"))
check("IoT-Rolle = 45", risk.schwelle("camera") == 45.0, risk.schwelle("camera"))
check("unbekannt = 60", risk.schwelle("") == 60.0, risk.schwelle(""))

settings.file_set("RISK_THRESHOLD_CLIENT", "10")
check("geänderte Schwelle wirkt sofort", risk.schwelle("laptop") == 10.0,
      risk.schwelle("laptop"))
settings.file_clear("RISK_THRESHOLD_CLIENT")
check("zurück auf Standard", risk.schwelle("laptop") == 50.0)

# --- Auflage 4: Gewicht skaliert mit der Anzahl ---
regel = {"weight": 5, "weight_per": 5, "weight_per_each": 100, "weight_cap": 30}
check("480 Vorkommen -> 25 Punkte", findings._gewicht(regel, {"n": 480}) == 25,
      findings._gewicht(regel, {"n": 480}))
check("50 Vorkommen -> 5 Punkte", findings._gewicht(regel, {"n": 50}) == 5)
check("5000 Vorkommen -> Deckel 30", findings._gewicht(regel, {"n": 5000}) == 30)
check("Regel ohne Skalierung unverändert",
      findings._gewicht({"weight": 20}, {"n": 999}) == 20)

# --- Auflage 1: asset_ip und finding_ids im Alarm ---
alerts_from_risk.client = c
check("IP bleibt IP", alerts_from_risk._asset_ip("192.0.2.122") == "192.0.2.122")
# Nicht „testhost" fest verdrahten: der Bestand ändert sich, dann ist die
# Prüfung ohne Codeänderung rot. Ein vorhandenes Gerät mit Hostname nehmen.
_a = c.search(index="ndr-assets", body={
    "size": 1, "query": {"exists": {"field": "hostname"}},
    "_source": ["hostname", "ip"]})["hits"]["hits"]
_a = _a[0]["_source"] if _a else {}
check("Name wird zur IP",
      bool(_a.get("hostname"))
      and alerts_from_risk._asset_ip(_a["hostname"]) == _a.get("ip"),
      (_a.get("hostname"), _a.get("ip"),
       alerts_from_risk._asset_ip(_a.get("hostname"))))
check("finding_ids ist eine Liste",
      isinstance(alerts_from_risk._finding_ids("192.0.2.122"), list))

captured = {}


class Capture:
    def search(self, **kw):
        return c.search(**kw)

    def index(self, index, body, refresh=False):
        captured.update(body)
        return {"result": "created"}


alerts_from_risk.client = Capture()
konto = {"asset_id": "192.0.2.122", "points": 55.0, "level": "warn",
         "threshold": 40, "top_contributors": [{"rule_id": "nxdomain_loop",
                                                "points": 55.0, "text": "x"}]}
doc = alerts_from_risk._schreibe_alarm(konto, {}, sofort=False)
check("Alarm enthält asset_ip", doc and doc.get("asset_ip") == "192.0.2.122",
      doc.get("asset_ip") if doc else None)
check("Alarm enthält finding_ids", doc is not None and isinstance(doc.get("finding_ids"), list),
      len(doc.get("finding_ids") or []) if doc else None)

sys.exit(0 if ok else 1)
