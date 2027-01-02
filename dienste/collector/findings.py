""": Sofortregeln schreiben auch einen Befund.


DER BEFUND: Ein Alarm, den die Geraeteseite nicht kennt, ist nur halb da.
`ui/assets.py::_ereignisse()` liest `ndr-findings`; `sofort.py` schrieb nur
`ndr-alerts`. Fuer `192.0.2.52` lagen 9 Befunde in 7 Tagen - kein einziger
Login-Befund, obwohl `ha_login_fail` gefeuert hatte.

Warum die Geraeteseite Befunde liest und nicht Alarme: Alarme sind die
Zusammenfassung (ein Konto, eine Stunde), Befunde sind das Ereignis. Eine
Seite, die „was ist passiert" zeigt, braucht die Ereignisse.

REGELN AUS DEM AUFTRAG:
  1. Ein Befund je Alarm, nicht je Zeile. Die Gruppierung bleibt.
  2. `alert_id` verweist auf den Alarm - hin und zurueck ohne Raten.
  3. `asset_id` ist das BETROFFENE Geraet (`source_ip`), nicht der Angreifer
     (`from_ip`). Bei ha_login_fail: 192.0.2.52, nicht 203.0.113.18.
  4. Kein Doppel: derselbe Alarm (gleiche `_id`) erzeugt keinen zweiten Befund.

DIE ID DES BEFUNDS ist deshalb vom Alarm abgeleitet:
`sofort-<alarm_id>`. Damit ist Regel 4 ohne eigene Buchfuehrung erfuellt -
OpenSearch ueberschreibt denselben Id, statt einen zweiten anzulegen.
"""
import hashlib
import os

FINDINGS_INDEX = os.environ.get("FINDINGS_INDEX", "ndr-findings")

# Schwere als Zahl. Dieselbe Skala wie in den Findings der Regelwerke:
# low 30, medium 50, high 80. Kein Alarm heisst 0 - ein Befund ist immer
# etwas, aber ein low-Befund wiegt weniger als ein high.
GEWICHT = {"low": 30, "medium": 50, "high": 80, "critical": 95}


def gewicht_fuer(severity):
    """Zahl zur Schwere. Unbekannt -> medium (50), nicht 0.

    0 waere die Aussage "wiegt nichts" - das ist nie gemeint.
    """
    return GEWICHT.get(str(severity or "").strip().lower(), 50)


def _asset_id(alarm):
    """Das betroffene Geraet, nicht der Angreifer.

    Der Alarm traegt beides:
      asset_id   das Geraet (source_ip)   <- das hier
      indicator  der Absender (from_ip)
    Fehlt `asset_id`, wird NICHT auf `indicator` ausgewichen: lieber kein
    Befund als einer, der den Angreifer als betroffenes Geraet ausgibt.
    """
    return alarm.get("asset_id")


def _finding_id(rule_id, asset_id, indicator):
    """: dieselbe Formel wie `ui/findings.py:finding_id`.


    Dieselbe Regel, dasselbe Asset, derselbe Indikator -> ein Dokument.
    Zwei Formeln fuer dieselbe Sache waeren zwei Kennungen fuer denselben
    Vorfall.
    """
    roh = f"{rule_id}|{asset_id}|{indicator}"
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()


def befund_aus(alarm):
    """Ein Befund-Dokument aus einem Alarm. Gibt None, wenn die Angaben fehlen."""
    if not isinstance(alarm, dict):
        return None
    aid = _asset_id(alarm)
    if not aid or str(aid) in ("-", ""):
        return None
    alert_id = alarm.get("_id") or alarm.get("alert_id")
    if not alert_id:
        return None
    regel = alarm.get("rule_id") or alarm.get("rule")
    indikator = alarm.get("indicator")
    # Ein Befund ohne `finding_id` verknuepft nichts. Die Id wird

    # hier gesetzt, nicht erst in der Oberflaeche - sonst traegt jedes
    # Dokument aus dem Collector zwei fehlende Pflichtfelder.
    #
    # Fehlt der Indikator, tritt die Alarm-Id an seine Stelle: sie ist
    # stabil und unterscheidet zwei Alarme derselben Regel auf demselben
    # Geraet, die kein Indikator trennt.
    return {
        "ts": alarm.get("@timestamp"),
        "asset_id": str(aid),
        "rule_id": regel,
        "text": alarm.get("title") or "",
        "weight": gewicht_fuer(alarm.get("severity")),
        "source": "sofort",
        "alert_id": str(alert_id),
        "severity": alarm.get("severity"),
        "indicator": indikator,
        "finding_id": _finding_id(regel, str(aid), indikator or str(alert_id)),
        # `open` ist der Wert, den ui/findings.py schreibt UND liest

        # (Zeile 1365). "neu" waere eine zweite Schreibweise fuer denselben
        # Zustand - und der Befund fiele aus jeder Abfrage heraus.
        "status": "open",
        "alarm_stufe": alarm.get("alarm_stufe"),
        "alarmrelevant": alarm.get("alarmrelevant"),
    }


# GEMESSEN - auf einer frischen Installation legte der erste

# Schreibvorgang `ndr-findings` dynamisch an. Alle Zeichenketten wurden
# `text`, auch `finding_id` und `rule_id`. Danach scheiterte jede
# Sortierung und jede Zaehlung mit
#     400 "Text fields are not optimised for operations ..."
# Die Risikoseite stand stillschweigend auf 0 Konten.
#
# Dieselbe Form wie `ui/findings.py::FINDING_MAPPING`. Zwei Mappings fuer
# denselben Index waeren zwei Wahrheiten - hier steht die kleinere Fassung
# nur deshalb, weil der Collector ein eigenes Image hat und das

# UI-Modul dort nicht liegt.
MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "finding_id": {"type": "keyword"},
        "rule_id":    {"type": "keyword"},
        "asset_id":   {"type": "keyword"},
        "ts":         {"type": "date"},
        "weight":     {"type": "integer"},
        "mitre":      {"type": "keyword"},
        "indicator":  {"type": "keyword"},
        "text":       {"type": "text"},
        "status":     {"type": "keyword"},
        "source":     {"type": "keyword"},
        "severity":   {"type": "keyword"},
        "alert_id":   {"type": "keyword"},
    }},
}

_ANGELGT = set()


def ensure_index(client, index=FINDINGS_INDEX):
    """Legt den Index mit Mapping an, bevor der erste Befund geschrieben wird.

    Einmal je Prozess; `exists` kostet einen Aufruf, das ist billiger als
    ein Index in der falschen Form.
    """
    if client is None or index in _ANGELGT:
        return
    try:
        if not client.indices.exists(index=index):
            client.indices.create(index=index, body=MAPPING)
            print(f"[t76] {index} mit Mapping angelegt", flush=True)
    except Exception as e:
        print(f"[t76] Index {index}: {str(e)[:100]}", flush=True)
    finally:
        _ANGELGT.add(index)


def befunde_aus(alarme):
    """[(befund, id)] fuer eine Liste Alarme. Alarme ohne Geraet fallen raus."""
    aus = []
    for a in (alarme or []):
        b = befund_aus(a)
        if not b:
            continue
        # Regel 4: die Befund-Id kommt aus der Alarm-Id. Derselbe Alarm
        # ueberschreibt denselben Befund, statt einen zweiten anzulegen.
        aus.append((b, "sofort-" + b["alert_id"]))
    return aus


def schreibe(alarme, client, index=FINDINGS_INDEX):
    """Schreibt die Befunde. Fehler nur loggen - nie werfen.

    Laeuft NACH `sofort.schreibe()`, damit die Alarm-Id vergeben ist und
    im Befund stehen kann.
    """
    if client is None:
        return 0
    ensure_index(client, index)
    geschrieben = 0
    for b, bid in befunde_aus(alarme):
        try:
            client.index(index=index, id=bid, body=b, refresh=False)
            geschrieben += 1
        except Exception as e:
            print(f"[t76] Befund {bid}: {str(e)[:100]}", flush=True)
    return geschrieben
