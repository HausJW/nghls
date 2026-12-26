""" - der Assistent verliert keine MAC-Adressen mehr.


Der neueste Alarm war ein WLAN-Alarm mit MAC als Ziel. `assistant` schnitt
das Ziel am Doppelpunkt ab ("0c" statt "0c:db:ea:c2:49:1b"), die Alarmsuche
fand nichts, und die Antwort behauptete "keinen Alarm".

Der Test baut einen Alarm im Fixture - kein Schreiben in die Indizes.
"""
import sys

sys.path.insert(0, "/src/ui")

import assistant

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


def ziel(text):
    return assistant._alarm_ziel(text)


MAC = "0c:db:ea:c2:49:1b"
ALARM = {
    "indicator": MAC,
    "domain": MAC,
    "asset_ip": "10.0.10.199",
    "asset_name": "v585",
    "rule": "wlan_reconnect_schleife",
    "rule_ids": ["wlan_reconnect_schleife"],
}


class FakeClient:
    def __init__(self, alarm=None):
        self.alarm = alarm
        self.abfragen = []

    def search(self, index=None, body=None):
        self.abfragen.append((index, body))
        if index == assistant.ALERT_INDEX:
            treffer = ([{"_source": dict(self.alarm)}] if self.alarm else [])
            return {"hits": {"hits": treffer, "total": {"value": len(treffer)}}}
        if index in (assistant.DNS_INDEX, assistant.FLOW_INDEX,
                     assistant.SYSLOG_INDEX):
            return {"hits": {"total": {"value": 0}},
                    "aggregations": {"von": {"value_as_string": None},
                                     "bis": {"value_as_string": None}}}
        return {"hits": {"hits": [], "total": {"value": 0}}}


def frage(text, alarm=ALARM):
    c = FakeClient(alarm)
    assistant.client = c
    antwort, belege, _ = assistant._antwort_regeln(text)
    return antwort, belege, c


def such_body(c):
    for index, body in c.abfragen:
        if index == assistant.ALERT_INDEX:
            return body
    return {}


# --- 1) Ziel erkennen ---------------------------------------------------
check("MAC bleibt vollstaendig", ziel("Warum dieser Alarm? " + MAC) == MAC)
check("MAC mit Bindestrichen wird erkannt",
      assistant._MAC_RE.search("Warum dieser Alarm? 0c-db-ea-c2-49-1b"))
check("MAC mit Punkten wird erkannt",
      assistant._MAC_RE.search("Warum dieser Alarm? 0cdb.eac2.491b"))
check("MAC wird zur gespeicherten Form",
      assistant._mac_normal("0C-DB-EA-C2-49-1B") == MAC,
      assistant._mac_normal("0C-DB-EA-C2-49-1B"))
check("Punktform wird normalisiert",
      assistant._mac_normal("0cdb.eac2.491b") == MAC,
      assistant._mac_normal("0cdb.eac2.491b"))
check("IPv4 bleibt vollstaendig",
      ziel("Warum dieser Alarm? 192.0.2.55") == "192.0.2.55")
check("Domain bleibt vollstaendig",
      ziel("warum dieser alarm? example.com") == "example.com")
check("kein Ziel ergibt None", ziel("Warum dieser Alarm?") is None)
check("Frage ohne Alarm ergibt None", ziel("Was ist heute neu?") is None)

# --- 2) Die Alarmfrage mit MAC nennt die Regel und belegt sie ----------
antwort, belege, c = frage("Warum dieser Alarm? " + MAC)
check("Antwort nennt die Regel", "wlan_reconnect_schleife" in antwort, antwort)
check("explain_rule steht im Beleg",
      any(b.get("werkzeug") == "explain_rule" for b in belege),
      [b.get("werkzeug") for b in belege])
should = such_body(c).get("query", {}).get("bool", {}).get("should") or []
check("Suche fragt die volle MAC",
      any((s.get("match") or {}).get("domain") == MAC for s in should),
      should)
check("keine Behauptung ohne Kennung", "keinen Alarm" not in antwort)

# --- 3) Bindestrich- und Punktform fragen dieselbe Kennung --------------
antwort2, _, c2 = frage("Warum dieser Alarm? 0C-DB-EA-C2-49-1B")
should2 = such_body(c2).get("query", {}).get("bool", {}).get("should") or []
check("Bindestrich-MAC wird als Doppelpunktform gesucht",
      any((s.get("match") or {}).get("domain") == MAC for s in should2))
check("Bindestrich-MAC nennt die Regel",
      "wlan_reconnect_schleife" in antwort2, antwort2)

# --- 4) Unbekannte Kennung: ehrlich, mit voller Kennung ------------------
leer = "aa:bb:cc:dd:ee:ff"
antwort3, _, _ = frage("Warum dieser Alarm? " + leer, alarm=None)
check("unbekannte MAC: kein Fund, Kennung vollstaendig",
      f"Zur Kennung {leer} habe ich keinen Alarm im Fenster." in antwort3,
      antwort3)
check("unbekannte MAC: kein abgeschnittenes Fragment",
      "Zur Kennung aa " not in antwort3 and " Zur Kennung aa." not in antwort3)

# --- 5) IPv4, Hostname und CVE unveraendert ------------------------------
for text, feld, wert in (
        ("Warum dieser Alarm? 192.0.2.55", "asset_ip", "192.0.2.55"),
        ("Warum dieser Alarm? example.com", "domain", "example.com"),
        ("Warum dieser Alarm? CVE-2024-6387", "domain", "CVE-2024-6387")):
    antwort4, _, c4 = frage(text)
    soll = such_body(c4).get("query", {}).get("bool", {}).get("should") or []
    if feld == "asset_ip":
        passt = any((s.get("term") or {}).get("asset_ip") == wert for s in soll)
    else:
        passt = any((s.get("match") or {}).get(feld) == wert for s in soll)
    check(f"Ziel {wert} wird gesucht", passt, soll)
    check(f"Ziel {wert} nennt die Regel",
          "wlan_reconnect_schleife" in antwort4, antwort4)

sys.exit(0 if ok else 1)
