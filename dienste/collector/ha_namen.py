# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Home Assistant ueber die API anbinden - Zustand statt nur Syslog.


Home Assistant ist heute nur Syslog-Quelle: ausgewertet wird, was HA ins Log
schreibt. Der Geraetezustand bleibt unsichtbar.

Dieses Modul holt ihn:
    GET /api/            Verbindungstest ("API running")
    GET /api/states      alle Entitaeten
    GET /api/config      Fassung, Ort, Zeitzone

READ-ONLY. Es wird ausschliesslich gelesen (GET). Keine Dienste aufrufen,
nichts schalten, nichts schreiben. Ein Token, das mehr darf, ist das falsche.

Die Regeln sind reine Funktionen ueber Listen - testbar ohne HA.
"""
import json
import os
import urllib.error

try:
    import alarmstufen as _alarmstufen
except Exception:
    _alarmstufen = None
import urllib.request
from datetime import datetime, timedelta, timezone

QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
INDEX_ENTITIES = os.getenv("HA_ENTITY_INDEX", "ndr-ha-entities")
INDEX_META = os.getenv("HA_META_INDEX", "ndr-ha-meta")
ALERT_INDEX = os.getenv("ALERT_INDEX", "ndr-alerts")


# Regeln, die es nicht mehr gibt. Ihre offenen Alarme werden beim

# naechsten Lauf geschlossen, damit sie nicht ewig in der Liste stehen.
STILLGELEGT = ("ha_entitaet_stumm",)


def schliesse_stillgelegt(client):
    """Schliesst offene Alarme abgeschaffter Regeln (idempotent)."""
    for rid in STILLGELEGT:
        try:
            client.update_by_query(index=ALERT_INDEX, body={
                # match statt term: das Feld kann je nach Anlage Text
                # (mit .keyword) oder schon keyword sein.
                "query": {"bool": {"filter": [
                    {"match": {"rule": rid}},
                    {"match": {"status": "open"}}]}},
                "script": {"source": ("ctx._source.status = 'closed'; "
                                     "ctx._source.status_note = 'automatisch: Regel stillgelegt'; "
                                     "ctx._source.closed_reason = 'automatisch: Regel stillgelegt'; "
                                     "ctx._source.status_changed_by = 'homeassistant';")}},
                conflicts="proceed", refresh=True)
        except Exception as e:
            print(f"[ha] stillgelegt {rid}: {type(e).__name__}: {str(e)[:120]}",
                  flush=True)
TAKT = int(os.getenv("HA_TAKT", "300"))

# GEMESSEN - 1 h war zu kurz. Ein Geraet, das beim Sync kurz

# unavailable ist, loest Alarm aus; bei 3343 Entitaeten ist das eine Flut.
# Der Auftrag nennt 1 h, die Messung sagt 24 h. Die Zahl steht hier,
# damit man sie an einer Stelle aendern kann.
STUMM = timedelta(hours=float(os.getenv("HA_STUMM_H", "24")))
# hoechstens so viele neue Alarme je Lauf. Darueber ein

# Sammelalarm - sonst schreibt ein kaputter Sensor 3000 Zeilen.
MAX_PRO_LAUF = int(os.getenv("HA_MAX_ALARME", "20"))
# Batterieregel: 0 = aus (Standard), 1 = an.
BATTERIE = os.getenv("HA_BATTERIE", "0").strip() == "1"
# Updates sind kein Alarm: sie kosten nichts und sind erwartbar.
# Wer sie sehen will, schaltet sie bewusst ein.
UPDATES = os.getenv("HA_UPDATES", "") == "1"
# Rauschklassen. Displayhelligkeit, Lautstaerke, Mediaplayer -

# ein Handy im Laden meldet sie im Minutentakt.
RAUSCH = (
    "number.", "input_number.", "media_player.", "light.",
)
RAUSCH_KLASSEN = ("brightness", "volume")
BATTERIE_WARN = 20.0
BATTERIE_HOCH = 10.0
AUTOMATIK_TAGE = 14
INTEGRATION_MIN = 5
RUHE_H = 24

# Ausnahmen. Eine Liste "erwartet stumm" muss moeglich sein - sonst

# wird der Alarm nach zwei Tagen ignoriert.
ERWARTET_STUMM = set(
    x.strip() for x in os.getenv("HA_ERWARTET_STUMM", "").split(",")
    if x.strip())
# Nur diese Automatisierungen werden auf "still" geprueft.
ERWARTETE_AUTOMATIK = set(
    x.strip() for x in os.getenv("HA_AUTOMATIK_ERWARTET", "").split(",")
    if x.strip())


def _jetzt():
    return datetime.now(timezone.utc)


def _ts(wert):
    if not wert:
        return None
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _quellen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for z in f:
                z = z.strip()
                if not z or z.startswith("#") or "=" not in z:
                    continue
                k, v = z.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return werte


def zugang():
    q = _quellen()

    def w(name):
        return str(q.get(name) or os.getenv(name) or "").strip()

    return w("HA_URL").rstrip("/"), w("HA_TOKEN")


# ------------------------------------------------------------- API
class Client:
    """Lesender HA-Client. Wirft nie, nennt den Grund."""

    def __init__(self, url, token):
        self.url = url
        self.token = token
        self.fehler = None
        self.zustand = ""
        self.config = None

    def _get(self, pfad, timeout=20):
        if not (self.url and self.token):
            return None, "Zugang fehlt (HA_URL, HA_TOKEN)"
        req = urllib.request.Request(
            self.url + pfad,
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as a:
                return json.loads(a.read() or b"null"), None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return None, "Token abgelehnt (401) - falscher oder abgelaufener Token"
            if e.code == 403:
                return None, "403: Rechte fehlen (Token braucht nur Lesen)"
            return None, f"HA antwortet {e.code}"
        except urllib.error.URLError as e:
            return None, f"nicht erreichbar ({getattr(e, 'reason', e)})"
        except Exception as e:
            return None, f"{type(e).__name__}: {str(e)[:80]}"

    def pruefe(self):
        d, f = self._get("/api/")
        if f:
            self.fehler = f
            self.zustand = "down"
            return False
        self.zustand = "ok"
        self.fehler = None
        return True

    def zustaende(self):
        d, f = self._get("/api/states")
        if f:
            return [], f
        return d or [], None

    def konfiguration(self):
        d, f = self._get("/api/config")
        self.config = d
        return d, f


# ------------------------------------------------------------- Abbilden
def entitaets_dokumente(states, jetzt=None):
    """: ein Dokument je Entitaet.


    `area` und `device_id` kommen aus der Registry. Ohne Registry-Weg
    bleiben sie leer - nicht geraten.
    """
    jetzt = jetzt or _jetzt()
    zeit = jetzt.isoformat()
    aus = []
    for s in states or []:
        eid = str(s.get("entity_id") or "").strip()
        if not eid:
            continue
        a = s.get("attributes") or {}
        aus.append({
            "entity_id": eid,
            "domain": eid.split(".", 1)[0] if "." in eid else "",
            "state": str(s.get("state") or ""),
            "unit": a.get("unit_of_measurement"),
            "device_class": a.get("device_class"),
            "name": a.get("friendly_name"),
            "last_changed": s.get("last_changed"),
            "last_updated": s.get("last_updated"),
            "zeit": zeit,
        })
    return aus


# ------------------------------------------------------------- Regeln
def _ist_rauschen(eid, attrs):
    """: zaehlt diese Entitaet als Rauschen?"""

    if any(eid.startswith(r) for r in RAUSCH):
        return True
    dc = str((attrs or {}).get("device_class") or "").lower()
    if dc in RAUSCH_KLASSEN:
        return True
    return False


def _geraet_aus(attrs):
    """: welches Gerät? Fuer "ein Alarm je Gerät"."""

    return str((attrs or {}).get("device_id")
               or (attrs or {}).get("friendly_name") or "")


def regel_entitaet_stumm(states, jetzt=None, erwartet=None):
    """state unavailable/unknown laenger als STUMM -> mittel.

    : EIN Alarm je GERAET, nicht je Entitaet. Ein Kuehlschrank mit

    zwoelf Entitaeten erzeugte zwoelf Alarme. Rauschklassen fliegen raus.
    """
    jetzt = jetzt or _jetzt()
    erwartet = ERWARTET_STUMM if erwartet is None else erwartet
    je_geraet = {}
    for s in states or []:
        eid = str(s.get("entity_id") or "")
        attrs = s.get("attributes") or {}
        if not eid or eid in erwartet:
            continue
        if str(s.get("state") or "") not in ("unavailable", "unknown"):
            continue
        if _ist_rauschen(eid, attrs):
            continue
        geaendert = _ts(s.get("last_changed") or s.get("last_updated"))
        if not geaendert or (jetzt - geaendert) < STUMM:
            continue
        geraet = _geraet_aus(attrs) or eid
        stunden = (jetzt - geaendert).total_seconds() / 3600
        vorher = je_geraet.get(geraet)
        if vorher is None or stunden > vorher[0]:
            je_geraet[geraet] = (stunden, eid, attrs)
    aus = []
    for geraet, (stunden, eid, attrs) in je_geraet.items():
        aus.append({
            "regel_id": "ha_entitaet_stumm",
            "schwere": "mittel",
            "gast": geraet,
            "zeit": None,
            "text": (f"Geraet stumm: {attrs.get('friendly_name') or geraet} "
                     f"seit {stunden / 24:.0f} Tag(en) nicht erreichbar"),
        })
    return aus


def regel_batterie_schwach(states):
    """device_class battery, < 20 % niedrig, < 10 % mittel."""
    aus = []
    for s in states or []:
        a = s.get("attributes") or {}
        if str(a.get("device_class") or "").lower() != "battery":
            continue
        try:
            wert = float(s.get("state"))
        except (TypeError, ValueError):
            continue
        schwere = ""
        if wert < BATTERIE_HOCH:
            schwere = "mittel"
        elif wert < BATTERIE_WARN:
            schwere = "niedrig"
        if not schwere:
            continue
        name = a.get("friendly_name") or s.get("entity_id")
        aus.append({
            "regel_id": "ha_batterie_schwach",
            "schwere": schwere,
            "gast": str(s.get("entity_id")),
            "zeit": s.get("last_changed"),
            "text": (f"Batterie schwach: {name} bei {wert:.0f} %"),
        })
    return aus


def regel_update_offen(states):
    """update.* mit state on - EIN Sammelalarm je Geraet, nicht je Entitaet."""
    je_geraet = {}
    for s in states or []:
        eid = str(s.get("entity_id") or "")
        if not eid.startswith("update."):
            continue
        if str(s.get("state") or "").lower() != "on":
            continue
        a = s.get("attributes") or {}
        geraet = (str(a.get("friendly_name") or "").replace(" update", "")
                  or eid)
        je_geraet.setdefault(geraet, []).append(eid)
    aus = []
    for geraet, ids in je_geraet.items():
        aus.append({
            "regel_id": "ha_update_offen",
            "schwere": "niedrig",
            "gast": geraet,
            "zeit": None,
            "text": (f"Update offen: {geraet}"
                     + (f" ({len(ids)} Eintraege)" if len(ids) > 1 else "")),
        })
    return aus


def regel_sensor_alarm(states):
    """binary_sensor mit moisture/smoke/gas/co und state on -> hoch."""
    KLASSEN = ("moisture", "smoke", "gas", "carbon_monoxide")
    aus = []
    for s in states or []:
        eid = str(s.get("entity_id") or "")
        if not eid.startswith("binary_sensor."):
            continue
        a = s.get("attributes") or {}
        if str(a.get("device_class") or "").lower() not in KLASSEN:
            continue
        if str(s.get("state") or "").lower() != "on":
            continue
        aus.append({
            "regel_id": "ha_sensor_alarm",
            "schwere": "hoch",
            "gast": eid,
            "zeit": s.get("last_changed"),
            "text": (f"{(a.get('friendly_name') or eid)} meldet "
                     f"{a.get('device_class')} AUSGELOEST"),
        })
    return aus


def regel_automatik_still(states, jetzt=None, erwartet=None):
    """automation.* ohne Ausloesung seit 14 Tagen - nur aus der Erwartungsliste."""
    jetzt = jetzt or _jetzt()
    erwartet = ERWARTETE_AUTOMATIK if erwartet is None else erwartet
    aus = []
    for s in states or []:
        eid = str(s.get("entity_id") or "")
        if not eid.startswith("automation."):
            continue
        if erwartet and eid not in erwartet:
            continue
        if not erwartet:
            # Ohne Liste wird nichts geprueft - sonst meldet jede
            # absichtlich abgeschaltete Automatisierung.
            continue
        a = s.get("attributes") or {}
        lt = _ts(a.get("last_triggered"))
        if not lt:
            continue
        if (jetzt - lt) < timedelta(days=AUTOMATIK_TAGE):
            continue
        aus.append({
            "regel_id": "ha_automatik_still",
            "schwere": "niedrig",
            "gast": eid,
            "zeit": a.get("last_triggered"),
            "text": (f"Automatisierung still: {(a.get('friendly_name') or eid)} "
                     f"seit {(jetzt - lt).days} Tagen nicht ausgeloest"),
        })
    return aus


def regel_integration_ausfall(states, schwelle=None):
    """: ab SCHWELLE stummen Entitaeten einer Integration EIN Alarm.


    Die Einzelalarme derselben Integration entfallen dann - sonst stehen
    fuenf Meldungen und der Sammelalarm nebeneinander.
    """
    schwelle = schwelle or INTEGRATION_MIN
    je_int = {}
    for s in states or []:
        if str(s.get("state") or "") != "unavailable":
            continue
        intg = str((s.get("attributes") or {}).get("integration") or "").strip()
        if not intg:
            # ohne Integrationsnamen nicht raten. Der Domainname ist

            # NICHT die Integration ("sensor" ist keine).
            continue
        je_int.setdefault(intg, []).append(s.get("entity_id"))
    aus = []
    for intg, ids in je_int.items():
        if len(ids) <= schwelle:
            continue
        aus.append({
            "regel_id": "ha_integration_ausfall",
            "schwere": "mittel",
            "gast": intg,
            "zeit": None,
            "text": (f"Integration {intg}: {len(ids)} Entitaeten gleichzeitig "
                     f"nicht verfuegbar"),
        })
    return aus


BACKUP_STUNDEN = float(os.getenv("HA_BACKUP_STUNDEN", "36"))


def regel_backup_alt(states, jetzt=None, stunden=None):
    """Home-Assistant-Backup: letzter erfolgreicher Lauf zu alt.

    Nur echte Signale: ein `binary_sensor.*backup*`, der an ist, oder ein
    Zeitstempel-Sensor `sensor.*backup*last*`, der älter als die Schwelle
    ist. Alles andere (Update-Hinweise, Zahlen ohne Datum) wird ignoriert.
    """
    jetzt = jetzt or _jetzt()
    grenze = jetzt - timedelta(hours=stunden or BACKUP_STUNDEN)
    aus = []
    for s in states or []:
        eid = str(s.get("entity_id") or "")
        if "backup" not in eid:
            continue
        a = s.get("attributes") or {}
        name = a.get("friendly_name") or eid
        wert = str(s.get("state") or "")
        if wert.lower() in ("unknown", "unavailable", "", "none"):
            continue
        if eid.startswith("binary_sensor.") and wert.lower() == "on":
            aus.append({
                "regel_id": "ha_backup_problem",
                "schwere": "mittel",
                "gast": eid,
                "zeit": s.get("last_changed"),
                "text": f"Backup meldet ein Problem: {name}",
            })
            continue
        if eid.startswith("sensor.") and "last" in eid:
            zeit = _ts(wert)
            if zeit and zeit < grenze:
                tage = (jetzt - zeit).total_seconds() / 86400
                aus.append({
                    "regel_id": "ha_backup_alt",
                    "schwere": "mittel",
                    "gast": eid,
                    "zeit": wert,
                    "text": (f"Letztes Backup vor {tage:.0f} Tagen: {name}"),
                })
    return aus


def alle_alarme(states, jetzt=None, erwartet_stumm=None, automatik=None):
    jetzt = jetzt or _jetzt()
    a = []
    a += regel_sensor_alarm(states)
    # Batteriestand ist für den Betrieb nicht relevant - die Regel ist
    # standardmässig aus und lässt sich mit HA_BATTERIE=1 einschalten.
    if BATTERIE:
        a += regel_batterie_schwach(states)
    # "Geraet stumm" ist abgeschaltet. Ein Kuehlschrank, der sich

    # tagelang nicht meldet, ist kein Alarm, den jemand sehen will.
    # offene Updates sind kein Alarm (Standard aus, HA_UPDATES=1 schaltet ein).

    if UPDATES:
        a += regel_update_offen(states)
    a += regel_backup_alt(states, jetzt)
    a += regel_automatik_still(states, jetzt, automatik)
    a += regel_integration_ausfall(states)
    return a


# ------------------------------------------------------------- Kennzahlen
def kachel(states, config=None, jetzt=None):
    """Die Kachel "Zuhause". Keine Daten -> None."""
    jetzt = jetzt or _jetzt()
    if not states:
        return None
    verfuegbar = sum(1 for s in states
                     if str(s.get("state") or "") not in ("unavailable", "unknown"))
    batterien = sum(1 for s in states
                    if str((s.get("attributes") or {}).get("device_class") or
                           "").lower() == "battery"
                    and _zahl(s.get("state")) is not None
                    and _zahl(s.get("state")) < BATTERIE_WARN)
    updates = sum(1 for s in states
                  if str(s.get("entity_id") or "").startswith("update.")
                  and str(s.get("state") or "").lower() == "on")
    return {
        "entitaeten": len(states),
        "verfuegbar": verfuegbar,
        "batterien_schwach": batterien,
        "updates_offen": updates,
        "version": (config or {}).get("version"),
        "zeit": jetzt.isoformat(),
    }


def _zahl(wert):
    try:
        return float(wert)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------- Zuordnung
def asset_fuer_entitaet(entitaet, assets):
    """: Entitaet -> Asset. Reihenfolge wie im Auftrag.


    1. `connections` der Registry (MAC, IP) gegen asset.mac / asset.ip
    2. `area` gegen asset.raum
    3. normalisierter `name` gegen asset.hostname
    Ohne Zuordnung bleibt die Entitaet im Index - kein Alarm am Geraet.
    """
    verbindungen = entitaet.get("connections") or []
    for paar in verbindungen:
        try:
            art, wert = str(paar[0]).lower(), str(paar[1]).strip().lower()
        except (IndexError, TypeError):
            continue
        for a in assets or []:
            if art == "mac" and str(a.get("mac") or "").lower() == wert:
                return a
            if art == "ip" and str(a.get("ip") or "").strip() == wert:
                return a
    flaeche = str(entitaet.get("area") or "").strip().lower()
    if flaeche:
        for a in assets or []:
            if str(a.get("raum") or "").strip().lower() == flaeche:
                return a
    name = str(entitaet.get("name") or "").strip().lower()
    if name:
        for a in assets or []:
            if str(a.get("hostname") or "").strip().lower() == name:
                return a
    return None


def _bereits_gemeldet(client, regel_id, gast, stunden=RUHE_H):
    """: dieselbe Regel fuer dieselbe Entitaet innerhalb 24 h einmal."""

    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        # Ohne size: der erste Treffer genuegt fuer die Entdopplung.
        r = client.search(index=ALERT_INDEX, body={
            "query": {"bool": {"must": [
                {"term": {"rule_id": regel_id}},
                {"term": {"ha_gast": str(gast)}},
                {"range": {"@timestamp": {"gte": seit}}},
            ]}},
        })
        return r["hits"]["total"]["value"] > 0
    except Exception:
        return False


# GEMESSEN - `_schreibe` legte nur `rule_id`, `severity`, `title`

# ab. Die Alarmliste liest aber `rule`, `rule_short`, `rule_ids`, `domain`,
# `level`, `status` - sonst sieht sie nichts. Schema wie.

SCHWERE_EN = {"hoch": "high", "mittel": "medium", "niedrig": "low",
              "info": "info"}
RULE_SHORT = {
    "ha_sensor_alarm": "Sensor ausgeloest",
    "ha_batterie_schwach": "Batterie schwach",
    "ha_entitaet_stumm": "Geraet stumm",
    "ha_update_offen": "Update offen",
    "ha_automatik_still": "Automatisierung still",
    "ha_integration_ausfall": "Integration ausgefallen",
    "ha_alarmflut": "Alarmflut",
}


def _schreibe(client, alarm, asset):
    rid = alarm["regel_id"]
    sev = SCHWERE_EN.get(alarm["schwere"], "low")
    gast = alarm.get("gast")
    anzeige = ""
    if asset:
        anzeige = str(asset.get("hostname") or asset.get("ip") or "")
    if not anzeige:
        anzeige = str(gast or "")
    doc = {
        "@timestamp": _jetzt().isoformat(),
        "rule": rid,
        "rule_id": rid,
        "rule_short": RULE_SHORT.get(rid, rid),
        "rule_ids": [rid],
        "severity": sev,
        "level": sev,
        "status": "open",
        "domain": gast,
        "asset_name": anzeige or None,
        "title": alarm["text"][:200],
        "text": alarm["text"][:500],
        "source": "homeassistant",
        "risk_score": 0,
        "role": None,
        "ha_gast": gast,
        "ha_zeit": alarm.get("zeit"),
        "hinweis": alarm["schwere"] == "info",
    }
    if _alarmstufen is not None:
        _st = _alarmstufen.stufe(rid)
        doc["alarm_stufe"] = _st
        doc["alarmrelevant"] = bool(_alarmstufen.alarmrelevant(_st))
    if asset:
        doc["asset_id"] = asset.get("asset_key") or asset.get("_id")
        doc["asset_ip"] = asset.get("ip")
        doc["asset_name"] = str(asset.get("hostname") or anzeige)
    client.index(index=ALERT_INDEX, body=doc, refresh=False)


def assets_laden(client):
    aus = []
    nach = None
    while True:
        body = {"size": 1000, "sort": [{"_id": "asc"}],
                "query": {"match_all": {}},
                "_source": ["hostname", "ip", "mac", "raum", "asset_key"]}
        if nach:
            body["search_after"] = nach
        r = client.search(index=os.getenv("ASSET_INDEX", "ndr-assets"),
                          body=body)
        seite = r["hits"]["hits"]
        for h in seite:
            d = dict(h.get("_source") or {})
            d["_id"] = h["_id"]
            d.setdefault("asset_key", h["_id"])
            aus.append(d)
        if len(seite) < 1000:
            break
        nach = seite[-1].get("sort")
        if not nach:
            break
    return aus


def lauf(client, jetzt=None, schreiben=True):
    """: holen, ableiten, schreiben. Ein leerer Bestand ist kein Fehler."""

    jetzt = jetzt or _jetzt()
    url, token = zugang()
    c = Client(url, token)
    if not c.pruefe():
        # Pruefpunkt 2: Quellenstatus, KEINE Alarme.
        print(f"[ha] {c.zustand}: {c.fehler}", flush=True)
        return {"alarme": 0, "hinweise": 0, "doppelt": 0, "kachel": None,
                "zustand": c.zustand, "fehler": c.fehler}

    states, f = c.zustaende()
    if f:
        print(f"[ha] {f}", flush=True)
        return {"alarme": 0, "hinweise": 0, "doppelt": 0, "kachel": None,
                "zustand": "down", "fehler": f}
    if not states:
        # Pruefpunkt 3: HA antwortet, liefert aber nichts.
        print("[ha] antwortet, liefert keine Entitaeten", flush=True)
        return {"alarme": 0, "hinweise": 0, "doppelt": 0, "kachel": None,
                "zustand": "leer", "fehler": None}

    cfg, _f = c.konfiguration()
    entitaeten = entitaets_dokumente(states, jetzt)
    alarme = alle_alarme(states, jetzt)
    if schreiben:
        schliesse_stillgelegt(client)
    k = kachel(states, cfg, jetzt)

    assets = assets_laden(client)
    je_gast = {}
    for e in entitaeten:
        je_gast[e["entity_id"]] = e

    # /c: Obergrenze. Jeder Alarm, der die Pruefung besteht, zaehlt

    # mit. Ist die Grenze erreicht, wird EIN Sammelalarm geschrieben -
    # sonst schreibt ein kaputter Sensor 3000 Zeilen.
    neu_zu_schreiben = []
    for a in alarme:
        if _bereits_gemeldet(client, a["regel_id"], a.get("gast")):
            continue
        neu_zu_schreiben.append(a)

    if len(neu_zu_schreiben) > MAX_PRO_LAUF:
        rest = len(neu_zu_schreiben) - MAX_PRO_LAUF
        neu_zu_schreiben = neu_zu_schreiben[:MAX_PRO_LAUF]
        if not _bereits_gemeldet(client, "ha_alarmflut", "gesamt"):
            if schreiben:
                try:
                    _schreibe(client, {
                        "regel_id": "ha_alarmflut",
                        "schwere": "mittel",
                        "gast": "gesamt",
                        "zeit": jetzt.isoformat(),
                        "text": (f"Alarmflut: {rest} weitere Alarme im Lauf "
                                 f"unterdrueckt (Grenze {MAX_PRO_LAUF}). "
                                 f"Erst die Ursache pruefen - ein Sensor, "
                                 f"der 3000 Entitaeten mitreisst."),
                    }, None)
                except Exception as e:
                    print(f"[ha] alarmflut: {str(e)[:70]}", flush=True)
            else:
                neu_zu_schreiben.append({
                    "regel_id": "ha_alarmflut", "schwere": "mittel",
                    "gast": "gesamt", "zeit": None,
                    "text": f"Alarmflut: {rest} unterdrueckt"})
        print(f"[ha] Alarmflut: {rest} unterdrueckt (Grenze {MAX_PRO_LAUF})",
              flush=True)

    geschrieben = hinweise = doppelt = 0
    for a in neu_zu_schreiben:
        if _bereits_gemeldet(client, a["regel_id"], a.get("gast")):
            doppelt += 1
            continue
        if not schreiben:
            continue
        try:
            ent = je_gast.get(a.get("gast")) or {}
            _schreibe(client, a, asset_fuer_entitaet(ent, assets))
            if a["schwere"] == "info":
                hinweise += 1
            else:
                geschrieben += 1
        except Exception as e:
            print(f"[ha] {a['regel_id']}: {str(e)[:70]}", flush=True)

    if schreiben:
        for e in entitaeten:
            try:
                client.index(index=INDEX_ENTITIES, id=e["entity_id"], body=e)
            except Exception:
                pass
        try:
            client.index(index=INDEX_META, id="lauf", body={
                "zeit": jetzt.isoformat(),
                "version": (cfg or {}).get("version"),
                "entitaeten": len(entitaeten),
                "alarme": geschrieben,
                "fehler": None,
            })
        except Exception:
            pass
        try:
            client.indices.refresh(index=INDEX_ENTITIES)
        except Exception:
            pass

    print(f"[ha] {len(entitaeten)} Entitaet(en), {geschrieben} Alarm(e), "
          f"{hinweise} Hinweis(e), {doppelt} schon gemeldet", flush=True)
    return {"alarme": geschrieben, "hinweise": hinweise,
            "doppelt": doppelt, "kachel": k, "zustand": "ok", "fehler": None}
