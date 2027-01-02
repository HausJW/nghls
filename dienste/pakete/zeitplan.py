"""Zeitplan: wer hat wann gearbeitet?

WARUM: Discovery, Aufbewahrung und Paketabgleich laufen in Endlosschleifen
innerhalb ihrer Container. Von aussen sieht man nur "Container laeuft" - nicht,
ob die taegliche Runde wirklich stattgefunden hat. Am 18.11. fehlten zwei
Container ganz; gemerkt hat es niemand.

WAS: Jeder Lauf schreibt einen Stempel nach `ndr-system/_doc/plan-<job>`.
Der Waechter liest ihn und meldet, wenn ein Job zu lange nicht lief.

Die Datei liegt absichtlich in jedem Dienst noch einmal: die Dienste haben
getrennte Baukontexte, ein gemeinsames Modul muesste in jedes Image kopiert
werden - dann kann es auch gleich dort liegen.
"""
import json
import os
import urllib.request
from datetime import datetime, timezone

OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = os.getenv("OS_PORT", "9200")
SYSTEM_INDEX = os.getenv("SYSTEM_INDEX", "ndr-system")


# Laeufe, deren Stempel beim ersten Versuch nicht geschrieben

# werden konnte. `wiederhole()` versucht genau diese in der naechsten
# Runde erneut - statt 24 h zu warten.
_OFFEN = {}


def wiederhole():
    """: offene Stempel erneut schreiben. Gibt die noch offenen zurueck."""

    for job, daten in list(_OFFEN.items()):
        if merke(job, daten.get("ok", True), daten.get("dauer_s"),
                 daten.get("meldung", "")):
            print(f"[plan] {job} im zweiten Versuch vermerkt", flush=True)
    return list(_OFFEN)


def letzter_stempel(job):
    """: wann lief `job` zuletzt? Liest `_doc/plan-<job>` aus OpenSearch.


    None, wenn es keinen Stempel gibt oder OpenSearch nicht antwortet.
    Die Wanduhr zaehlt, nicht die Prozesslaufzeit - ein Neustart setzt die
    Uhr damit nicht zurueck.
    """
    url = f"http://{OS_HOST}:{OS_PORT}/{SYSTEM_INDEX}/_doc/plan-{job}"
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            daten = json.loads(r.read().decode())
        stamp = (daten.get("_source") or {}).get("@timestamp")
        if not stamp:
            return None
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except Exception:
        return None


def merke(job, ok=True, dauer_s=None, meldung=""):
    """Letzten Lauf festhalten. Fehler hier duerfen den Job nicht stoppen.

    : Gibt True/False zurueck. Der Aufrufer merkt sich einen

    Fehlschlag in `_offen` und versucht es in der naechsten Runde erneut -
    vorher lief der Job, der Stempel scheiterte (OpenSearch beim Start noch
    nicht da) und der naechste Versuch stand 24 h spaeter.
    """
    doc = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "job": job, "ok": bool(ok),
        "dauer_s": round(dauer_s, 1) if dauer_s is not None else None,
        "meldung": str(meldung)[:400],
    }
    url = f"http://{OS_HOST}:{OS_PORT}/{SYSTEM_INDEX}/_doc/plan-{job}"
    try:
        r = urllib.request.Request(url, data=json.dumps(doc).encode(), method="PUT",
                                   headers={"Content-Type": "application/json"})
        urllib.request.urlopen(r, timeout=10).read()
        _OFFEN.pop(job, None)
        return True
    except Exception as e:
        print(f"[plan] {job} nicht vermerkt: {str(e)[:80]}", flush=True)
        _OFFEN[job] = {"ok": bool(ok), "dauer_s": dauer_s,
                       "meldung": str(meldung)[:400],
                       "zeit": datetime.now(timezone.utc).isoformat()}
        return False
