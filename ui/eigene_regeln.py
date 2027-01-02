# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": eigene Alarmregeln aus der Oberflaeche.


Der Motor dafuer steht seit im Collector (`collector/sofort.py`) und

liest Regeln aus YAML. Hier kommt der Bauer: Name, Ausloeser aus echten
Daten, Schwelle, Fenster - und ein Trockenlauf, der gegen die letzten
sieben Tage zaehlt, bevor gespeichert wird.

Eigene Regeln liegen in `data/eigene-regeln.yaml` (beide Container mounten
`./data`). Damit ueberleben sie ein Update, anders als die mitgelieferten
Regeln im Abbild.
"""
import os
import re
import time
import unicodedata

import json

import sources_api

EIGENE_DATEI = os.environ.get("EIGENE_REGELN", "/app/data/eigene-regeln.yaml")
SYSLOG = "ndr-syslog"

# Die Stroeme, die der Alarm-Motor heute liest. Bewusst nur dieser Index:
# `ndr-host` und `ndr-dns` wertet der Motor nicht aus - eine Regel dort
# waere ein Knopf, der nie feuert.
STROEME = [
    {"wert": "udm", "label": "UniFi Gateway (udm)"},
    {"wert": "udm-firewall", "label": "UniFi Firewall (udm-firewall)"},
    {"wert": "unifi-ap", "label": "UniFi Access Point (unifi-ap)"},
    {"wert": "synology", "label": "Synology NAS (synology)"},
]

# Felder, die in ndr-syslog tatsaechlich vorkommen (gemessen am Bestand).
FELDER = [
    {"wert": "event_type", "label": "Ereignisart", "beispiel": "wifi_join"},
    {"wert": "action", "label": "Aktion", "beispiel": "blocked"},
    {"wert": "severity", "label": "Stufe (severity)", "beispiel": "warning"},
    {"wert": "app", "label": "Programm (app)", "beispiel": "hostapd"},
    {"wert": "dst_port", "label": "Zielport", "beispiel": "55443"},
    {"wert": "domain", "label": "Domain", "beispiel": "nas.example.test"},
]

GRUPPEN = [
    {"wert": "client_mac", "label": "je Client (MAC)"},
    {"wert": "device", "label": "je Geraet"},
    {"wert": "client_ip", "label": "je Client-IP"},
    {"wert": "dst_ip", "label": "je Ziel-IP"},
    {"wert": "domain", "label": "je Domain"},
]

STUFEN = ["low", "medium", "high", "critical"]

_OPT_CACHE = {"zeit": 0.0, "wert": None}


def _feld_agg(feld, groesse=25):
    """Werte eines Feldes aus dem Bestand - mit `.keyword`, wenn noetig."""
    for name in (feld, feld + ".keyword"):
        try:
            r = sources_api.client.search(index=SYSLOG, body={
                "size": 0, "query": {"range": {"@timestamp": {"gte": "now-30d"}}},
                "aggs": {"w": {"terms": {"field": name, "size": groesse}}}})
            buckets = ((r.get("aggregations") or {}).get("w") or {}).get(
                "buckets") or []
            if buckets:
                return [str(b["key"]) for b in buckets if str(b["key"])]
        except Exception:
            continue
    return []


def optionen(ttl=300):
    """Was im Formular zur Auswahl steht - aus dem, was wirklich da ist."""
    jetzt = time.monotonic()
    if _OPT_CACHE["wert"] and jetzt - _OPT_CACHE["zeit"] < ttl:
        return _OPT_CACHE["wert"]
    werte = {f["wert"]: _feld_agg(f["wert"]) for f in FELDER}
    wert = {"stroeme": STROEME, "felder": FELDER, "gruppen": GRUPPEN,
            "stufen": STUFEN, "werte": werte}
    _OPT_CACHE.update({"zeit": jetzt, "wert": wert})
    return wert


def _filter(quelle, feld, wert, op):
    f: list = [{"range": {"@timestamp": {"gte": "now-7d"}}}]
    if quelle:
        f.append({"match_phrase": {"source_kind": quelle}})
    if feld and wert:
        if op == "enthaelt":
            f.append({"match_phrase": {feld: str(wert)}})
        else:
            f.append({"term": {feld: str(wert)}})
    return f


def trockenlauf(quelle, feld, wert, op="gleich", gruppe="client_mac",
                fenster_s=600):
    """Trockenlauf: wie oft haette die Regel in sieben Tagen ausgeloest?

    Zaehlt Treffer und - wichtiger - die hoechste Dichte in einem Fenster
    je Gruppe. Eine Regel mit Schwelle 30 ist sinnlos, wenn nie mehr als
    zwei Zeilen in zehn Minuten kommen.
    """
    basis = {"size": 0, "query": {"bool": {"filter": _filter(
        quelle, feld, wert, op)}}}

    def mit_agg(gruppenfeld):
        koerper = dict(basis)
        # Kein `max_bucket` - dieser OpenSearch lehnt die Pipeline

        # mit 500 ab (gemessen). Die Dichte rechnen wir aus den Balken;
        # leere Fenster liefert date_histogram ohnehin nicht mit.
        koerper["aggs"] = {
            "g": {"terms": {"field": gruppenfeld, "size": 25},
                  "aggs": {"w": {"date_histogram": {
                      "field": "@timestamp",
                      "fixed_interval": f"{max(int(fenster_s), 60)}s"}}}}}
        return sources_api.client.search(index=SYSLOG, body=koerper)

    # Welcher Feldname traegt? Textfelder brauchen `.keyword`.

    # Deshalb: erst wie angegeben, dann mit `.keyword`, zuletzt ohne
    # Gruppierung - ein Trockenlauf darf nie an einer Aggregation scheitern.
    r, letzter = None, ""
    if gruppe:
        for name in (gruppe, gruppe + ".keyword"):
            try:
                r = mit_agg(name)
                break
            except Exception as e:
                letzter = str(e)[:140]
    if r is None:
        try:
            r = sources_api.client.search(index=SYSLOG, body=basis)
        except Exception as e:
            return {"ok": False, "fehler": str(e)[:140] or letzter}
        if gruppe:
            letzter = letzter or "Gruppierung nicht möglich"
    gesamt = int(((r.get("hits") or {}).get("total") or {}).get("value") or 0)
    # "0 Treffer" kann auch heissen, dass gar keine Logs kommen.

    # Ohne Daten ist ein Trockenlauf kein Beleg, sondern ein Trugschluss.
    daten = None
    try:
        daten = int(sources_api.client.count(index=SYSLOG, body={"query": {
            "range": {"@timestamp": {"gte": "now-7d"}}}})["count"])
    except Exception:
        daten = None
    buckets = ((r.get("aggregations") or {}).get("g") or {}).get(
        "buckets") or []
    gruppen = len(buckets)
    dichte = 0
    for b in buckets:
        for w in ((b.get("w") or {}).get("buckets") or []):
            dichte = max(dichte, int(w.get("doc_count") or 0))
    return {"ok": True, "treffer": gesamt, "gruppen": gruppen,
            "dichte": dichte, "tage": 7, "datenlage": daten,
            # Ein einzelner Resteintrag ist keine Datenlage.

            "ohne_daten": (daten is not None and daten < 100),
            "hinweis": ("" if r.get("aggregations") else letzter)}


def _kennung(name):
    roh = unicodedata.normalize("NFKD", str(name or "")).encode(
        "ascii", "ignore").decode()
    roh = re.sub(r"[^a-zA-Z0-9]+", "_", roh).strip("_").lower()
    return (roh or "regel")[:40]


def _wert(roh):
    """Skalar lesen: "abc" -> abc, 10 -> 10, true -> True."""
    roh = roh.strip()
    if not roh:
        return ""
    if roh[0] in "\"'[":
        try:
            return json.loads(roh)
        except Exception:
            return roh.strip("\"'")
    if roh in ("true", "True"):
        return True
    if roh in ("false", "False"):
        return False
    try:
        return int(roh)
    except ValueError:
        return roh


VORGABE_DATEI = os.environ.get("EIGENE_VORGABE", "/app/eigene-regeln-vorgabe.yaml")


def _lies(pfad=None):
    """Die eigene Regeldatei lesen.

    Bewusst ohne PyYAML: das UI-Abbild hat es nicht (die Regel-Seite hat
    einen eigenen Parser). Das Format schreiben nur wir - flache Schluessel,
    ein Block je `- id:` - also reicht ein kleiner Leser.
    """
    try:
        with open(pfad or EIGENE_DATEI, encoding="utf-8") as f:
            zeilen = f.read().splitlines()
    except (FileNotFoundError, IsADirectoryError):
        return []
    regeln, aktuell = [], None
    for z in zeilen:
        s = z.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("- "):
            aktuell = {}
            regeln.append(aktuell)
            s = s[2:].strip()
            if not s:
                continue
        if aktuell is None or ":" not in s:
            continue
        k, v = s.split(":", 1)
        aktuell[k.strip()] = _wert(v)
    return [r for r in regeln if isinstance(r, dict) and r.get("id")]


def _schreibe(regeln):
    """Dieselbe Form, die `_lies` erwartet - von Hand lesbar."""
    zeilen = ["# Eigene Regeln (NGHLS). Angelegt ueber die Regelseite.",
              "# Diese Datei ueberlebt Updates (data/). Von Hand editierbar,", 
              "# der Sammler liest sie bei jeder Aenderung neu.", ""]
    for r in regeln:
        erster = True
        for k, v in r.items():
            if isinstance(v, str):
                w = json.dumps(v, ensure_ascii=False)
            elif isinstance(v, bool):
                w = "true" if v else "false"
            elif v is None:
                w = ""
            else:
                w = str(v)
            zeilen.append(("- " if erster else "  ") + f"{k}: {w}")
            erster = False
        zeilen.append("")
    return "\n".join(zeilen) + "\n"


def speichern(name, quelle, feld, wert, op, gruppe, schwelle, fenster_min,
              ruhe_min, severity, sofortalarm=True):
    """Regel anlegen. Gibt (ok, kennung_oder_fehler) zurueck."""
    name = str(name or "").strip()
    if len(name) < 3:
        return False, "Name fehlt (mindestens 3 Zeichen)"
    if not quelle:
        return False, "Quelle fehlt"
    if not (feld and str(wert).strip()):
        return False, "Bedingung fehlt (Feld und Wert)"
    try:
        schwelle = int(schwelle)
        fenster_s = int(fenster_min) * 60
        ruhe_s = int(ruhe_min) * 60
    except (TypeError, ValueError):
        return False, "Schwelle, Fenster und Ruhe müssen Zahlen sein"
    if schwelle < 1 or fenster_s < 60 or ruhe_s < 0:
        return False, "Schwelle mindestens 1, Fenster mindestens eine Minute"

    regeln = _lies()
    kennung = "eigen_" + _kennung(name)
    if any(str(r.get("id")) == kennung for r in regeln):
        return False, f"Eine Regel „{name}“ gibt es schon"
    regel = {
        "id": kennung,
        "art": "fenster",
        "quelle": quelle,
        "feld": feld,
        "wert": str(wert).strip(),
        "op": op if op in ("gleich", "enthaelt") else "gleich",
        "gruppe": gruppe or "client_mac",
        "fenster_s": fenster_s,
        "schwelle": schwelle,
        "ruhe_s": ruhe_s,
        "severity": severity if severity in STUFEN else "medium",
        "sofortalarm": bool(sofortalarm),
        "eigene": True,
        "titel": "{gruppe}: " + name + " ({anzahl} in {fenster_s})",
    }
    regeln.append(regel)
    try:
        os.makedirs(os.path.dirname(EIGENE_DATEI), exist_ok=True)
        with open(EIGENE_DATEI, "w", encoding="utf-8") as f:
            f.write(_schreibe(regeln))
    except Exception as e:
        return False, f"Speichern fehlgeschlagen: {str(e)[:100]}"
    return True, kennung


def eigene():
    """Die selbst angelegten Regeln (fuer die Liste auf der Regelseite)."""
    eigene = _lies()
    ids = {r.get("id") for r in eigene}
    vorgabe = [r for r in _lies(VORGABE_DATEI) if r.get("id") not in ids]
    return vorgabe + eigene
