"""Waechter: das System prueft sich selbst.

WARUM: Am 18.11. fehlten `ndr-scanner` und `ndr-collector` als Container -
nicht gestoppt, sondern gar nicht vorhanden. Neue Scan-Auftraege blieben auf
"wartend", die Oberflaeche zeigte das an, ohne zu warnen. Gemerkt hat es
niemand, bis jemand einen Scan startete.

WAS ER PRUEFT:
  1. Laufen die erwarteten Container? (Docker-Socket, nur lesend)
  2. Kommen noch Daten an? (letzter Eintrag je Quelle, nicht "irgendwann")
  3. Schreibt er selbst noch? (Herzschlag in `ndr-system`)

WAS ER TUT: Schreibt einen Alarm nach `ndr-alerts` und einen Befund nach
`ndr-findings` - dieselbe Form wie die Sofortregeln, damit die Geräte- und
Alarmseite ihn ohne Sonderfall anzeigen.

WAS ER NICHT TUT: nichts reparieren. Ein Waechter, der startet und stoppt,
versteckt den Fehler, statt ihn zu zeigen.
"""
import http.client
import json
import os
import socket
import sys
import time
import urllib.request
from urllib.parse import quote
from datetime import datetime, timedelta, timezone

DOCKER = os.getenv("DOCKER_SOCKET", "/var/run/docker.sock")
OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = os.getenv("OS_PORT", "9200")
TAKT = int(os.getenv("CHECK_SECONDS", "300"))
ALERT_INDEX = os.getenv("ALERT_INDEX", "ndr-alerts")
FINDING_INDEX = os.getenv("FINDING_INDEX", "ndr-findings")
SYSTEM_INDEX = os.getenv("SYSTEM_INDEX", "ndr-system")

# Erwartete Container. Fehlt einer, ist das ein Ausfall - nicht "vielleicht".
ERWARTET = [c.strip() for c in os.getenv(
    "ERWARTETE_CONTAINER",
    "ndr-opensearch,ndr-collector,ndr-ingest,ndr-ui,ndr-discovery,"
    "ndr-scanner,ndr-cloudflare").split(",") if c.strip()]

# Quelle -> (Index, Zeitfeld, erlaubte Stille in Minuten)
FRISCHE = [
    ("syslog", "ndr-syslog", "@timestamp", 30),
    ("host", "ndr-host", "@timestamp", 60),
    ("dns", "ndr-dns", "@timestamp", 180),
]

# Taegliche oder stuendliche Runden: Name -> erlaubte Pause in Minuten.
# "Container laeuft" heisst nicht "Runde hat stattgefunden".
PLAN = [
    ("discovery", 15, "alle 5 Minuten"),
    ("bewahrung", 30 * 60, "taeglich"),
    ("pakete", 30 * 60, "taeglich"),
]


class UnixHTTP(http.client.HTTPConnection):
    """HTTP ueber den Docker-Socket. Kein Docker-SDK, keine Abhaengigkeit."""

    def __init__(self, pfad):
        super().__init__("localhost", timeout=10)
        self.pfad = pfad

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(self.pfad)
        self.sock = s


def jetzt():
    return datetime.now(timezone.utc)


def container_stand():
    """{name: status} aus dem Docker-Socket. Fehler sind ein Befund, kein Absturz."""
    try:
        v = UnixHTTP(DOCKER)
        v.request("GET", "/containers/json?all=1")
        antwort = v.getresponse()
        roh = antwort.read()
        v.close()
        if antwort.status != 200:
            return None, f"Docker antwortet {antwort.status}"
        stand = {}
        for c in json.loads(roh or b"[]"):
            for name in c.get("Names") or []:
                stand[name.lstrip("/")] = c.get("State") or "?"
        return stand, None
    except Exception as e:
        return None, f"Docker nicht erreichbar: {str(e)[:80]}"


def es(pfad, koerper=None, methode=None):
    daten = json.dumps(koerper).encode() if koerper is not None else None
    r = urllib.request.Request(
        f"http://{OS_HOST}:{OS_PORT}{pfad}", data=daten, method=methode or ("POST" if daten else "GET"),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=15) as a:
        return json.loads(a.read() or b"{}")


def letzter_eintrag(index, feld):
    """Wann kam der letzte Eintrag? None heisst: gar keiner."""
    try:
        r = es(f"/{index}/_search", {"size": 0, "aggs": {"max": {"max": {"field": feld}}}})
        wert = (r.get("aggregations", {}).get("max") or {}).get("value_as_string")
        if not wert:
            return None
        return datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
    except Exception:
        return "fehlt"


def schreibe(index, doc_id, doc):
    try:
        es(f"/{index}/_doc/{quote(doc_id, safe='')}", doc, "PUT")
        return True
    except Exception as e:
        print(f"[waechter] {index} nicht beschreibbar: {str(e)[:100]}", flush=True)
        return False


def alarm(komponente, text, schwere="high"):
    """Ein Alarm je Komponente und Tag - kein Sekundentakt, keine Flut.

    Die Felder sind absichtlich dieselben wie bei den anderen Alarmen: die
    Alarmseite liest `rule`, `asset_ip`, `domain` und `evidence`. Ein Alarm
    mit nur `rule_id` erschien dort als leere Zeile - sichtbar, aber ohne
    Inhalt, und damit nutzlos.
    """
    tid = jetzt().strftime("%Y%m%d")
    aid = f"system_ausfall:{komponente}:{tid}"
    stamp = jetzt().isoformat()
    wirt = os.getenv("NGHLS_HOST_IP", "").strip()
    doc = {
        "@timestamp": stamp,
        "rule": "system_ausfall", "rule_short": "Systemausfall",
        "rule_ids": ["system_ausfall"], "rule_id": "system_ausfall",
        "title": text, "text": text, "domain": komponente,
        "indicator": komponente, "severity": schwere, "level": "hoch",
        "status": "open", "source": "waechter", "source_kind": "system",
        "score": 0, "risk_score": 0,
        "asset_name": "NGHLS-Host" if wirt else "NGHLS",
        "asset_role": "server",
        "evidence": {"occurrences_in_window": 1,
                     "occurrences_before_window": 0,
                     "asset_bekannt": bool(wirt),
                     "komponente": komponente},
    }
    # `asset_ip` ist im Index als `ip` abgebildet - ein leerer String ist dort
    # kein Wert, sondern ein Fehler (400, Alarm landet nirgends). Ohne Adresse
    # bleibt das Feld weg; die Seite zeigt dann den Namen.
    if wirt:
        doc["asset_id"] = wirt
        doc["asset_ip"] = wirt
    schreibe(ALERT_INDEX, aid, doc)
    # Gewicht 0: ein Systemausfall ist kein Risiko eines Geraets. Mit Gewicht 60
    # stand er als "achtung, 60 Punkte" in der Asset-Liste - an einem Eintrag
    # ohne Namen, direkt neben echten Geraeten. Ein Befund ohne Punkte bleibt
    # sichtbar (Befundliste, Alarmseite), verfaelscht aber kein Risikokonto.
    schreibe(FINDING_INDEX, f"sofort-{aid}", {
        "ts": stamp, "asset_id": "system", "rule_id": "system_ausfall",
        "text": text, "weight": 0,
        "source": "waechter", "alert_id": aid,
    })


def schliesse(komponente):
    """Offene Alarme dieser Komponente auf `closed` setzen, wenn alles laeuft."""
    try:
        r = es(f"/{ALERT_INDEX}/_search",
               {"size": 50, "query": {"bool": {"must": [
                   {"term": {"rule_id": "system_ausfall"}},
                   {"term": {"status": "open"}}]}}})
        for h in r.get("hits", {}).get("hits", []):
            quelle = h.get("_source") or {}
            if str(quelle.get("indicator") or "") != komponente:
                continue
            es(f"/{ALERT_INDEX}/_update/{urllib.request.quote(h['_id'], safe='')}",
               {"doc": {"status": "closed",
                        "status_changed_at": jetzt().isoformat(),
                        "status_changed_by": "waechter",
                        "status_note": "wieder ok"}}, "POST")
            print(f"[waechter] {komponente}: wieder ok, Alarm geschlossen", flush=True)
    except Exception as e:
        print(f"[waechter] schliessen {komponente}: {str(e)[:90]}", flush=True)


def pruefe():
    fehler = []

    stand, docker_fehler = container_stand()
    if docker_fehler:
        fehler.append(("docker", docker_fehler))
    else:
        for name in ERWARTET:
            zustand = stand.get(name)
            if zustand is None:
                fehler.append((name, f"Container {name} fehlt - er ist nicht da, "
                                     f"auch nicht gestoppt"))
            elif zustand != "running":
                fehler.append((name, f"Container {name} steht auf '{zustand}'"))

    for name, index, feld, minuten in FRISCHE:
        letzter = letzter_eintrag(index, feld)
        if letzter == "fehlt":
            fehler.append((f"daten-{name}", f"Index {index} nicht lesbar"))
            continue
        if letzter is None:
            fehler.append((f"daten-{name}", f"{index}: kein einziger Eintrag"))
            continue
        stille = (jetzt() - letzter).total_seconds() / 60
        if stille > minuten * 2:
            fehler.append((f"daten-{name}",
                           f"{index}: seit {int(stille)} Minuten kein Eintrag "
                           f"(erlaubt {minuten})"))

    for job, minuten, takt in PLAN:
        try:
            r = es(f"/{SYSTEM_INDEX}/_doc/plan-{job}", None, "GET")
            quelle = r.get("_source") or {}
            stamp = quelle.get("@timestamp")
            if not stamp:
                fehler.append((f"plan-{job}", f"{job} hat noch nie eine Runde "
                                                f"vermerkt (erwartet {takt})"))
                continue
            letzter = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
            pause = (jetzt() - letzter).total_seconds() / 60
            if pause > minuten:
                fehler.append((f"plan-{job}",
                               f"{job} lief zuletzt vor {int(pause / 60)} Stunden "
                               f"(erwartet {takt})"))
            elif not quelle.get("ok", True):
                fehler.append((f"plan-{job}",
                               f"{job}: letzte Runde fehlgeschlagen - "
                               f"{quelle.get('meldung', 'ohne Meldung')}"))
        except Exception:
            # Dokument gibt es noch nicht: das ist ein Befund, kein Absturz.
            fehler.append((f"plan-{job}", f"{job} hat noch nie eine Runde "
                                            f"vermerkt (erwartet {takt})"))

    # Was wieder laeuft, wird auch wieder gut: offene Systemalarme zu
    # Komponenten ohne Befund schliessen. Sonst bleibt nach jedem Ausfall
    # eine Leiche in der Liste und die naechste Stoerung faellt darin nicht auf.
    kaputt = {k for k, _ in fehler}
    for komponente in list(ERWARTET) + [f"plan-{j}" for j, _, _ in PLAN] + ["docker"]:
        if komponente not in kaputt:
            schliesse(komponente)

    for komponente, text in fehler:
        alarm(komponente, text)

    schreibe(SYSTEM_INDEX, "herzschlag", {
        "@timestamp": jetzt().isoformat(), "ok": not fehler,
        "fehler": [{"komponente": k, "text": t} for k, t in fehler],
        "geprueft": len(ERWARTET) + len(FRISCHE) + len(PLAN),
    })
    return fehler


def main():
    einmal = "--einmal" in sys.argv
    while True:
        try:
            fehler = pruefe()
            print(f"[waechter] {jetzt().strftime('%H:%M:%S')} "
                  f"{'ok' if not fehler else str(len(fehler)) + ' Befund(e)'}",
                  flush=True)
            for k, t in fehler:
                print(f"  - {k}: {t}", flush=True)
        except Exception as e:
            print(f"[waechter] Fehler bei der Pruefung: {str(e)[:200]}", flush=True)
        if einmal:
            return
        time.sleep(TAKT)


if __name__ == "__main__":
    main()
