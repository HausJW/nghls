""" Punkt 3 - ein Geraet ohne IP ist ein Befund, kein Schweigen.


Bisher brach `_regel_neues_asset` bei `not ip or not fs` ab. Das Agent-Asset
entsteht aber, bevor die IP bekannt ist: ein Geraet, das nur der Agent kennt,
loeste deshalb nie einen Fund und nie eine Glocke aus.

Der Test prueft das Verhalten ohne OpenSearch: ein Fake-Client liefert die
Dokumente, `_regel_neues_asset` entscheidet.
"""
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/src/ui")

import findings

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


class FakeClient:
    def __init__(self, docs):
        self.docs = docs
        self.aufrufe = 0

    def search(self, index=None, body=None):
        self.aufrufe += 1
        return {"hits": {"hits": [{"_source": dict(d)} for d in self.docs]}}


jetzt = datetime.now(timezone.utc)
frisch = (jetzt - timedelta(hours=1)).isoformat()
alt = (jetzt - timedelta(days=3)).isoformat()

DOKUMENTE = [
    # 1: normales neues Geraet mit IP
    {"ip": "192.0.2.10", "hostname": "pc-frisch", "first_seen": frisch},
    # 2: Agent-Asset: Name + Schluessel, keine IP
    {"hostname": "homarr", "hostname_override": "homarr",
     "asset_key": "aa:bb:cc:dd:ee:ff", "first_seen": frisch},
    # 3: ohne IP, aber zu alt
    {"hostname": "alt-ohne-ip", "asset_key": "11:22:33:44:55:66",
     "first_seen": alt},
    # 4: ohne IP und ohne first_seen - "neu" ist nicht entscheidbar
    {"hostname": "ohne-zeit", "asset_key": "33:44:55:66:77:88"},
    # 5: ohne IP und ohne jeden Namen - nichts, was man melden koennte
    {"first_seen": frisch},
    # 6: mit IP, aber zu alt
    {"ip": "192.0.2.20", "hostname": "pc-alt", "first_seen": alt},
    # 7: ohne IP, nur Hostname, kein Schluessel
    {"hostname": "nur-name", "first_seen": frisch},
]

findings.client = FakeClient(DOKUMENTE)
regel = {"id": "new_asset", "when": {"max_age_days": 1},
         "text": "{asset} ({ip}) ist neu"}

treffer = findings._regel_neues_asset(regel)
nach_ind = {t["indicator"]: t for t in treffer}

# ein Asset ohne first_seen UND ohne jede Zeit gilt als neu (nicht

# mehr still uebersprungen) -> hier kommen die ohne-Adresse Eintraege
# 33:44:55:66:77:88 hinzu (ohne Zeit).
check("vier Funde (frisch mit IP, drei ohne Adresse)",
      len(treffer) == 4, [t["indicator"] for t in treffer])
check("neues Geraet mit IP bleibt wie bisher",
      "192.0.2.10" in nach_ind and nach_ind["192.0.2.10"]["asset_id"]
      == "192.0.2.10")
check("veraltete Geraete loesen nichts aus",
      "192.0.2.20" not in nach_ind and "alt-ohne-ip" not in str(treffer))
check(": Dokument ohne first_seen und ohne Zeit wird als neu gemeldet",
      "ohne-adresse:33:44:55:66:77:88" in nach_ind)
check("Dokument ohne Namen und ohne IP wird nicht gemeldet",
      all(t["asset_id"] for t in treffer))

ohne = nach_ind.get("ohne-adresse:aa:bb:cc:dd:ee:ff")
check("Agent-Asset ohne IP wird gemeldet", ohne is not None)
check("Kennung ist der stabile Schluessel, nicht die IP",
      ohne and ohne["asset_id"] == "aa:bb:cc:dd:ee:ff")
check("Befund nennt die fehlende Adresse",
      ohne and "ohne IP-Adresse" in ohne.get("text", ""),
      (ohne or {}).get("text"))
check("Befund traegt Hostname und Marke",
      ohne and ohne["daten"].get("hostname") == "homarr"
      and ohne["daten"].get("ohne_adresse") == "ja")

nur_name = nach_ind.get("ohne-adresse:nur-name")
check("ohne Schluessel dient der Hostname als Kennung",
      nur_name is not None and nur_name["asset_id"] == "nur-name")

# Der Satz: eigener Text schlaegt die Regel-Vorlage, sonst bleibt sie.
check("eigener Satz des Fundes hat Vorrang",
      findings._fundtext(regel, ohne, {}) == ohne["text"])
satz = findings._fundtext(regel, nach_ind["192.0.2.10"], {})
check("ohne eigenen Satz greift die Regel-Vorlage",
      satz == "192.0.2.10 (192.0.2.10) ist neu", satz)

# Zweiter Lauf: gleiche Kennungen, gleiche finding_id -> keine Dubletten.
treffer2 = findings._regel_neues_asset(regel)
check("zweiter Lauf liefert dieselben Kennungen",
      sorted(t["indicator"] for t in treffer2)
      == sorted(t["indicator"] for t in treffer))
fid1 = findings.finding_id("new_asset", ohne["asset_id"], ohne["indicator"])
fid2 = findings.finding_id("new_asset", ohne["asset_id"], ohne["indicator"])
check("finding_id ist stabil", fid1 == fid2, fid1)

sys.exit(0 if ok else 1)
