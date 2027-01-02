# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Fälle statt Einzelalarme


Ein Fall = Asset + Domain-Familie. Alles, was dasselbe Gerät über dieselbe
registrierbare Domain gemeldet hat, ist ein Vorfall, nicht siebzehn.

Grundlage ist `detector._query_alerts` (gleiche Filter wie /alerts: offen, nicht
whitelisted) - es gibt bewusst nur eine Wahrheit darüber, was ein offener Alarm ist.

Alarme ohne Familienzuordnung werden **nicht** verschluckt: sie bekommen einen
eigenen Fall, markiert mit „ohne Familie".
"""
from datetime import datetime, timedelta
import os
import sys
import time

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

import baseline
import detector

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

router = APIRouter()

client = None
templates = None
TZ = None

# Deckel für die Gruppierung. Darüber wird die Seite unvollständig und sagt das auch.
CASE_FETCH_LIMIT = 2000

SEV_RANK = {"high": 4, "medium": 3, "low": 2, "info": 1}
SEV_DE = {"critical": "kritisch", "high": "hoch", "medium": "mittel",
          "low": "niedrig", "info": "info"}

# Regeln ohne YAML-Titel (Collector, Risiko) bekommen einen Namen.

REGEL_NAMEN = {
    "known_vulnerable": "Bekannte Schwachstelle",
    "kev_ausgenutzt": "Bekannt ausgenutzt (KEV)",
    "sudo_shell": "Sudo-Shell",
    "system_ausfall": "Systemausfall",
    "wlan_anmelde_sturm": "WLAN: Anmelde-Sturm",
    "wlan_reconnect_schleife": "WLAN: Reconnect-Schleife",
    "wlan_unbekannte_mac": "WLAN: Unbekannte MAC",
}

# bekannte Aktionen für die Zeile „was ist passiert“.

AKTION_KURZ = {
    "malware_detected": "Malware erkannt",
    "malware_action": "Malware-Aktion",
    "realtime_disabled": "Echtzeitschutz aus",
}
TEXT_ERSATZ = {
    "malware_detected": "Malware erkannt",
    "malware_action": "Malware-Aktion",
    "realtime_disabled": "Echtzeitschutz aus",
}


def _klar_text(text):
    """Technische Aktions-IDs im sichtbaren Text übersetzen."""
    t = str(text or "")
    for alt, neu in TEXT_ERSATZ.items():
        t = t.replace(alt, neu)
    return t


def _sev_de(wert):
    return SEV_DE.get(str(wert or "").lower(), str(wert or "-"))


def _score_wert(alert):
    """Punkte eines Alarms: `score` (Detektor) oder `risk_score` (Risiko)."""
    wert = alert.get("score")
    if wert is None:
        wert = alert.get("risk_score")
    try:
        return int(round(float(wert or 0)))
    except (TypeError, ValueError):
        return 0


def _saeubere_titel(text, asset):
    """„PC-01: PC-01: …“ -> „PC-01: …“ - nur eine Doppelung lösen."""
    t = str(text or "").strip()
    prefix = f"{asset}:" if asset else ""
    if prefix and t.startswith(prefix):
        rest = t[len(prefix):].strip()
        if rest.startswith(prefix):
            return rest
    return t


def _ereignis_titel(c):
    """Der konkrete Ereignistitel. Sonst der Regelname - nie ein leeres H2."""
    for a in c.get("alerts") or []:
        t = _klar_text(_saeubere_titel(
            a.get("title"), a.get("asset_name") or a.get("asset_ip")))
        if t and t != c.get("rule_name"):
            return t
    return c.get("rule_name") or "Alarm"


def _ereignis_kurz(titel, regelname):
    text = f"{titel or ''} {regelname or ''}".lower()
    for token, label in AKTION_KURZ.items():
        if token in text:
            return label
    if "malware erkannt" in text:
        return "Malware erkannt"
    return regelname or titel or "Ereignis"


def _kopf_daten(c):
    """: alles, was die Kopfzeile braucht - aus den Daten, nicht geraten."""

    c["severity_de"] = _sev_de(c.get("severity"))
    c["ereignis_titel"] = _ereignis_titel(c)
    c["ereignis_kurz"] = _ereignis_kurz(c["ereignis_titel"], c.get("rule_name"))
    if c.get("asset_count") == 1 and c.get("devices"):
        c["geraet_text"] = c["devices"][0].get("name") or "1 Gerät"
    else:
        c["geraet_text"] = f"{c.get('asset_count') or 0} Geräte"
    if (not c.get("last_display")
            or c.get("first_display") == c.get("last_display")):
        c["zeit_text"] = c.get("first_display") or "-"
    else:
        c["zeit_text"] = f"{c.get('first_display')} - {c.get('last_display')}"
    c["count_text"] = f"{c.get('count') or 0} Ereignis" + (
        "se" if (c.get("count") or 0) != 1 else "")
    neu = (c.get("alerts") or [{}])[0]
    fremd = (neu.get("severity_original") or neu.get("event_severity")
             or neu.get("defender_severity") or "")
    if isinstance(fremd, dict):
        fremd = fremd.get("label") or fremd.get("value") or ""
    c["fremd_severity"] = str(fremd or "")


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _family(alert):
    """Familie aus dem Alarm-Dokument. `family_known` ist die Aussage des Detektors,
    nicht unsere Vermutung."""
    ev = alert.get("evidence") or {}
    fam = (ev.get("domain_family") or "").strip()
    return fam, bool(ev.get("family_known") and fam)


def _case_key(ip, fam, known, domain):
    if known:
        return f"{ip}|{fam}"
    return f"{ip}|domain:{domain}"


def _new_case(alert, fam, known):
    ip = alert.get("asset_ip")
    return {
        "key": _case_key(ip, fam, known, alert.get("domain")),
        "asset_ip": ip,
        # Alarme ohne Gerät (Systemmeldungen) bekommen einen Namen, der kein
        # Python-Wert ist: „None" in der Tabelle hilft niemandem.
        "asset_name": alert.get("asset_name") or ip or "System",
        "asset_role": alert.get("asset_role") or "",
        "family": fam,
        "family_known": known,
        "anchor_domain": alert.get("domain"),
        "count": 0,
        "alerts": [],
        "first_seen": None,
        "last_seen": None,
        "severity": "info",
        "severity_rank": 0,
        "score_max": 0,
        "rules": [],
        "domains": [],
    }


def _asset_lookup(ips):
    """IP (auch alte `ip_alt`) -> aktuelles Asset mit Namen.

    Alarme tragen Name und IP vom Zeitpunkt ihres Entstehens. Nach einem
    IP-Wechsel oder einer Umbenennung ist beides veraltet - die Fälle sollen
    den Namen zeigen, den das Asset **jetzt** hat, und auf die aktuelle Seite
    verlinken.
    """
    ips = {str(i) for i in ips if i}
    if not ips or client is None:
        return {}
    try:
        import ipaddress
        werte = list(ips)
        gueltige_ips = []
        for w in werte:
            try:
                ipaddress.ip_address(str(w))
                gueltige_ips.append(str(w))
            except Exception:
                pass
        sollte = [{"terms": {"asset_key": werte}},
                  {"terms": {"asset_id": werte}},
                  {"terms": {"mac": werte}},
                  {"terms": {"macs": werte}},
                  {"terms": {"uuid": werte}},
                  {"terms": {"hostname": werte}},
                  {"terms": {"hostname_override": werte}}]
        if gueltige_ips:
            sollte.extend([{"terms": {"ip": gueltige_ips}},
                           {"terms": {"ip_alt": gueltige_ips}},
                           {"terms": {"ips": gueltige_ips}}])
        r = client.search(index="ndr-assets", body={
            "size": 500,
            "query": {"bool": {"should": sollte,
                                "minimum_should_match": 1}},
            "_source": ["asset_id", "asset_key", "ip", "ip_alt", "ips",
                        "mac", "macs", "uuid", "hostname",
                        "hostname_override"]})
    except Exception:
        return {}
    out = {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        # der Name den das Asset JETZT hat - der Override gewinnt, sonst

        # zeigt eine Umbenennung in der Oberfläche keine Wirkung in den Alarmen.
        aktuell = {"ip": s.get("ip"),
                   "hostname": (s.get("hostname_override")
                                or s.get("hostname"))}
        for kennung in kern_geraete.alle_kennungen(s):
            out[str(kennung)] = aktuell
            out[str(kennung).lower()] = aktuell
    return out


SORT_GRUPPEN = {
    "schwere":  ("desc", lambda c: (c["severity_rank"],
                                    str(c["last_seen"] or ""))),
    "zeit":     ("desc", lambda c: str(c["last_seen"] or "")),
    "erster":   ("asc",  lambda c: str(c["first_seen"] or "")),
    "anzahl":   ("desc", lambda c: c["count"]),
    "geraete":  ("desc", lambda c: c["asset_count"]),
    "regel":    ("asc",  lambda c: str(c["rule_name"] or "").lower()),
    "familie":  ("asc",  lambda c: str(c["family"] or "").lower()),
    "score":    ("desc", lambda c: c["score_max"]),
}


def richtung_effektiv(sort, richtung):
    r = str(richtung or "").lower()
    if r in ("asc", "desc"):
        return r
    return SORT_GRUPPEN.get(sort or "schwere", ("desc", None))[0]


def _sortiere(cases, sort, richtung):
    """: Vorgabe ist die Schwere, dann der letzte Treffer."""

    feld = sort if sort in SORT_GRUPPEN else "schwere"
    r = richtung_effektiv(feld, richtung)
    cases.sort(key=SORT_GRUPPEN[feld][1], reverse=(r == "desc"))
    return feld, r


def _regel_id(alert):
    return str(alert.get("rule")
               or (alert.get("rule_ids") or [None])[0] or "unbekannt")


_REGEL_TITEL_CACHE = {"ts": 0.0, "wert": {}}
_FAMILIE_CACHE = {"ts": 0.0, "wert": {}}


def _regel_titel():
    """Regel-ID -> Klartextname wie auf der Regelseite. 60 s im Cache."""
    import time as _t
    jetzt = _t.time()
    if (jetzt - _REGEL_TITEL_CACHE["ts"] < 60
            and _REGEL_TITEL_CACHE["wert"]):
        return _REGEL_TITEL_CACHE["wert"]
    try:
        import rules as rules_mod
        titel = {str(r.get("id")): (r.get("title") or str(r.get("id")))
                 for r in rules_mod.alle()[0]}
    except Exception:
        titel = {}
    for rid, name in REGEL_NAMEN.items():
        titel.setdefault(rid, name)
    _REGEL_TITEL_CACHE.update({"ts": jetzt, "wert": titel})
    return titel


def _regel_familien():
    """Regel-ID -> Familie, 60 s im Cache (für die Marke auf der Lage)."""
    import time as _t
    jetzt = _t.time()
    if (jetzt - _FAMILIE_CACHE["ts"] < 60
            and _FAMILIE_CACHE["wert"]):
        return _FAMILIE_CACHE["wert"]
    try:
        import rules as rules_mod
        wert = {str(r.get("id")): (r.get("familie") or "unbekannt")
                for r in rules_mod.alle()[0]}
    except Exception:
        wert = {}
    _FAMILIE_CACHE.update({"ts": jetzt, "wert": wert})
    return wert


def _alarm_key(regel_id, fam, known):
    """: rule_id + Familie; ohne Familie nur rule_id.


    : `new_domain` ist ein Thema („diese Domain ist neu“), nicht eine

    Familienaufspaltung. Es bleibt eine Zeile, auch wenn Familien bekannt sind.
    """
    if regel_id == "new_domain":
        return "new_domain|"
    return f"{regel_id}|{fam}" if known else f"{regel_id}|"


# Zähler nur alle 60 s neu - die Liste wird oft sortiert/geblättert.

_REIFE_CACHE = {"ts": 0.0, "wert": None}
REIFE_CACHE_S = 60


def _reife_zaehler():
    """: drei Zahlen statt „x von y" - bereit, lernt, ohne Zuordnung.


    Eine Quelle: `baseline.lage()` (dieselbe Rechnung wie
    `GET /api/baseline/lage`). `reife.zaehle()` kannte nur reif/lernend und
    machte aus unbekannten Sendern „Lernende".
    """
    jetzt = time.time()
    if (_REIFE_CACHE["wert"] is not None
            and jetzt - _REIFE_CACHE["ts"] < REIFE_CACHE_S):
        return _REIFE_CACHE["wert"]
    wert = {"bereit": 0, "lernt": 0, "ohne_zuordnung": 0, "gesamt": 0}
    if client is not None:
        # die drei Zahlen aus derselben Funktion wie die API.

        baseline.client = client
        wert = baseline.lage()
    _REIFE_CACHE.update({"ts": jetzt, "wert": wert})
    return wert


def _zeit_minmax(ziel, alert):
    for feld, pick in (("first_seen", min), ("last_seen", max)):
        v = alert.get(feld) or alert.get("@timestamp")
        if not v:
            continue
        cur = ziel[feld]
        if cur is None:
            ziel[feld] = v
            continue
        try:
            dv = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
            dc = datetime.fromisoformat(str(cur).replace("Z", "+00:00"))
            ziel[feld] = v if pick(dv, dc) is dv else cur
        except Exception:
            pass


def _neu(alert, fam, known, rid, titel):
    return {
        "key": _alarm_key(rid, fam, known),
        "rule_id": rid, "rule_name": titel,
        "rule_short": alert.get("rule_short") or "",
        "family": fam, "family_known": known,
        "anchor_domain": "" if known else (alert.get("domain") or ""),
        "count": 0, "asset_count": 0, "devices": {}, "alerts": [],
        "first_seen": None, "last_seen": None,
        "severity": "info", "severity_rank": 0, "score_max": 0,
        "domains": [], "rules": [titel],
    }


def _findings_als_alerts(items, von=None, bis=None):
    """Tagesmeldungs-Findings ohne zugehoerigen Alarm als Eintraege zeigen."""
    if client is None:
        return items
    linked = set()
    alert_ids = set()
    for a in items:
        if a.get("_id"):
            alert_ids.add(str(a.get("_id")))
        for fid in (a.get("finding_ids") or []):
            if fid:
                linked.add(str(fid))
    q = {"bool": {"filter": [
        {"match": {"alarm_stufe": "tagesmeldung"}},
        {"term": {"status": "open"}},
    ], "must_not": [{"terms": {"status": ["closed", "false_positive"]}}]}}
    if von or bis:
        rng = {}
        if von:
            rng["gte"] = str(von)
        if bis:
            rng["lte"] = str(bis)
        q["bool"]["filter"].append({"range": {"ts": rng}})
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1000, "sort": [{"ts": "desc"}], "query": q,
            "_source": ["finding_id", "rule_id", "asset_id", "asset_name",
                        "ts", "text", "indicator", "weight", "evidence",
                        "severity", "alert_id"]})
    except Exception:
        return items
    aus = list(items)
    for h in (r.get("hits", {}).get("hits") or []):
        d = h.get("_source") or {}
        fid = str(d.get("finding_id") or h.get("_id") or "")
        if not fid or fid in linked:
            continue
        if d.get("alert_id") and str(d.get("alert_id")) in alert_ids:
            continue
        rid = str(d.get("rule_id") or "unbekannt")
        aus.append({
            "_id": h.get("_id") or fid,
            "@timestamp": d.get("ts") or "",
            "rule": rid, "rule_id": rid, "rule_ids": [rid],
            "severity": d.get("severity") or "medium",
            "status": "open", "source": "findings",
            "asset_id": d.get("asset_id"), "asset_ip": d.get("asset_id"),
            "asset_name": d.get("asset_name") or d.get("asset_id") or "",
            "title": str(d.get("text") or "")[:180],
            "text": d.get("text") or "",
            "indicator": d.get("indicator"), "domain": d.get("indicator"),
            "score": d.get("weight") or 0, "risk_score": d.get("weight") or 0,
            "evidence": d.get("evidence") if isinstance(d.get("evidence"), dict) else {},
            "alarm_stufe": "tagesmeldung", "alarmrelevant": False,
        })
    return aus


def build_cases(severity=None, status="open", sort="", richtung="",
                hinweise=False, stufe=None, von=None, bis=None):
    """: Ein Alarm ist eine Regel über Geräte hinweg.


    Gruppierung: `rule_id` + Domain-Familie; ohne Familie nur `rule_id`.
    Die Geräte stehen im Alarm (Anzahl und je Gerät eine Zeile), nicht mehr
    als eigene Zeile in der Liste. Kein Datenumbau - alles gerechnet.
    """
    # Erst gruppieren, dann filtern. Vorher wurde die Schwere schon

    # in die Suche gegeben - dadurch zerfielen die Gruppen und die Liste
    # zeigte bei ?severity=high mehr Alarme als insgesamt offen waren.
    data = detector._query_alerts(severity=None, status=status,
                                  limit=CASE_FETCH_LIMIT, stufe=stufe,
                                  von=von, bis=bis)
    items = data.get("items", [])
    if str(stufe or "").lower() == "tagesmeldung":
        items = _findings_als_alerts(items, von=von, bis=bis)

    # Namen und Adressen live aus dem Asset - nicht aus dem Alarm von gestern.
    lookup = _asset_lookup({x for a in items
                            for x in (a.get("asset_ip"), a.get("asset_id")) if x})
    frisch = []
    for a in items:
        treffer = (lookup.get(str(a.get("asset_ip")))
                   or lookup.get(str(a.get("asset_ip") or "").lower())
                   or lookup.get(str(a.get("asset_id")))
                   or lookup.get(str(a.get("asset_id") or "").lower()))
        if treffer:
            a = dict(a)
            a["asset_ip"] = treffer.get("ip") or a.get("asset_ip")
            a["asset_name"] = (treffer.get("hostname")
                               or a.get("asset_name") or a["asset_ip"])
        frisch.append(a)
    items = frisch

    titel = _regel_titel()
    gruppen = {}
    for a in items:
        fam, known = _family(a)
        rid = _regel_id(a)
        if rid == "new_domain":
            fam, known = "", False
        name = (titel.get(rid) or a.get("rule_name")
                or a.get("rule_short") or rid)
        key = _alarm_key(rid, fam, known)
        c = gruppen.get(key)
        if c is None:
            c = _neu(a, fam, known, rid, name)
            gruppen[key] = c
        # „neues Gerät" ist eine Meldung - sie steht in „Alarme",

        # zählt aber nicht als Fall und geht nicht in die Fälle-Ablage.
        if rid == "new_asset":
            c["meldung"] = True

        c["count"] += 1
        a["severity_de"] = _sev_de(a.get("severity"))
        c["alerts"].append(a)
        _zeit_minmax(c, a)
        rank = SEV_RANK.get(a.get("severity"), 0)
        if rank > c["severity_rank"]:
            c["severity_rank"] = rank
            c["severity"] = a.get("severity")
        c["score_max"] = max(c["score_max"], _score_wert(a))
        dom = a.get("domain")
        if dom and dom not in c["domains"]:
            c["domains"].append(dom)

        dev_key = str(a.get("asset_ip") or "system")
        d = c["devices"].get(dev_key)
        if d is None:
            d = {"ip": a.get("asset_ip") or "",
                 "name": (a.get("asset_name") or a.get("asset_ip")
                          or "System"),
                 "role": a.get("asset_role") or "", "count": 0,
                 "first_seen": None, "last_seen": None,
                 "severity": "info", "severity_rank": 0, "score_max": 0,
                 "alert_ids": []}
            c["devices"][dev_key] = d
        d["count"] += 1
        d["alert_ids"].append(a.get("_id"))
        _zeit_minmax(d, a)
        if rank > d["severity_rank"]:
            d["severity_rank"] = rank
            d["severity"] = a.get("severity")
        d["score_max"] = max(d["score_max"], _score_wert(a))

    cases = list(gruppen.values())
    for c in cases:
        c["asset_count"] = len(c["devices"])
        c["devices"] = sorted(c["devices"].values(),
                              key=lambda d: (-d["count"],
                                             str(d["name"]).lower()))
        for d in c["devices"]:
            d["first_display"] = detector._fmt(d["first_seen"])
            d["last_display"] = detector._fmt(d["last_seen"])
            d["severity_de"] = _sev_de(d.get("severity"))
        c["alerts"].sort(key=lambda x: str(x.get("@timestamp") or ""),
                         reverse=True)
        c["domains"] = sorted(set(c["domains"]))
        c["first_display"] = detector._fmt(c["first_seen"])
        c["last_display"] = detector._fmt(c["last_seen"])
        _kopf_daten(c)

    # Ein Alarm ist medium und darueber. "info"/"low" sind Hinweise

    # (Updates, neue Geraete, WLAN-Anmeldungen) - sie stehen im Bestand,
    # aber nicht in der Alarmliste und nicht in der Kachel. Sonst stehen
    # 250 Zeilen da, von denen keine einzige eine Entscheidung verlangt.
    if not hinweise and not stufe:
        cases = [c for c in cases if int(c.get("severity_rank") or 0) >= 2]

    if severity:
        cases = [c for c in cases if str(c.get("severity") or "") == str(severity)]

    feld, r = _sortiere(cases, sort, richtung)
    return {
        "cases": cases,
        "total_alerts": data.get("total", len(items)),
        "fetched": len(items),
        # Meldungen sind keine Fälle.

        "case_count": sum(1 for c in cases if not c.get("meldung")),
        "meldung_count": sum(1 for c in cases if c.get("meldung")),
        "truncated": data.get("total", 0) > len(items),
        "hidden_by_whitelist": data.get("hidden_by_whitelist", 0),
        "sort": feld, "dir": r,
        # „Lernphase - x von y Geräten reif“ auf der Alarmliste.

        "reife": _reife_zaehler(),
    }


def _find_case(result, key):
    for c in result["cases"]:
        if c["key"] == key:
            return c
    return None


def _resolve_old_key(result, gruppe):
    """: alte Links `?gruppe=<asset|familie>` auf den neuen Alarm.


    Eine alte Gruppe (Gerät + Familie) kann jetzt mehrere Regeln enthalten.
    Genommen wird der Alarm mit der höchsten Schwere, dann der jüngste.
    """
    roh = str(gruppe or "").strip()
    if not roh:
        return None
    for c in result["cases"]:
        if c["key"] == roh:
            return c
    if "|" not in roh:
        return None
    asset, rest = roh.split("|", 1)
    treffer = []
    for c in result["cases"]:
        ips = {str(d.get("ip") or "") for d in c["devices"]}
        if asset not in ips:
            continue
        if rest.startswith("domain:"):
            if not c["family_known"] and rest.split(":", 1)[1] in c["domains"]:
                treffer.append(c)
        elif c["family_known"] and c["family"] == rest:
            treffer.append(c)
    if not treffer:
        return None
    return max(treffer, key=lambda c: (c["severity_rank"],
                                       str(c["last_seen"] or "")))


def verlauf(case):
    """: Verlauf nach lokalem Stundfenster und Gerät gruppiert.


    Wiederholungen desselben Geräts in einem Fenster werden zu einer Zeile
    (Zahl, erster/letzter Zeitpunkt, ein Beweis). Neueste Fenster zuerst.
    """
    gruppen = {}
    for a in case["alerts"]:
        try:
            dt = datetime.fromisoformat(
                str(a.get("@timestamp")).replace("Z", "+00:00"))
        except Exception:
            continue
        lokal = dt.astimezone(TZ) if TZ else dt
        start = lokal.replace(minute=0, second=0, microsecond=0)
        ende = start + timedelta(hours=1)
        fenster = f"{start:%d.%m., %H:%M}-{ende:%H:%M}"
        dev = str(a.get("asset_ip") or "system")
        k = (start.isoformat(), dev)
        e = gruppen.get(k)
        if e is None:
            e = {"fenster": fenster, "start": start, "anzahl": 0,
                 "geraet": (a.get("asset_name") or a.get("asset_ip")
                            or "System"),
                 "asset_ip": a.get("asset_ip") or "",
                 "erst": None, "letzt": None, "severity": "info",
                 "severity_rank": 0, "severity_de": "info", "text": "",
                 "rechnung": "", "evidence": None,
                 "alert_id": a.get("_id"), "regel": case["rule_name"],
                 "_neu": None}
            gruppen[k] = e
        e["anzahl"] += 1
        hhmm = lokal.strftime("%H:%M")
        e["erst"] = hhmm if e["erst"] is None else min(e["erst"], hhmm)
        e["letzt"] = hhmm if e["letzt"] is None else max(e["letzt"], hhmm)
        rank = SEV_RANK.get(a.get("severity"), 0)
        if rank > e["severity_rank"]:
            e["severity_rank"] = rank
            e["severity"] = a.get("severity")
            e["severity_de"] = _sev_de(a.get("severity"))
        if e["_neu"] is None or lokal >= e["_neu"]:
            e["_neu"] = lokal
            # erst das Ereignis, dann die Rechnung.

            e["text"] = (a.get("title") or a.get("domain")
                         or case["rule_name"] or "")
            e["text"] = _klar_text(_saeubere_titel(
                e["text"], a.get("asset_name") or a.get("asset_ip")))
            e["rechnung"] = a.get("text") or ""
            e["evidence"] = a.get("evidence") if isinstance(
                a.get("evidence"), dict) else None
            e["alert_id"] = a.get("_id")

    fenster = {}
    for e in sorted(gruppen.values(), key=lambda x: x["start"], reverse=True):
        fenster.setdefault(e["fenster"], []).append(e)
    return [{"fenster": f, "eintraege": eintraege}
            for f, eintraege in fenster.items()]


def verwandt(case, cases):
    """: Verweise - gleiche Familie, gleiches Gerät im selben Zeitraum."""

    if not case:
        return {"familie": [], "geraet": []}

    def ts(wert):
        try:
            return datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        except Exception:
            return None

    c0, c1 = ts(case["first_seen"]), ts(case["last_seen"])
    meine = {str(d.get("ip") or "") for d in case["devices"]}
    familie, geraet = [], []
    for c in cases:
        if c["key"] == case["key"]:
            continue
        if (case["family_known"] and c["family_known"]
                and c["family"] == case["family"]):
            familie.append(c)
        andere = {str(d.get("ip") or "") for d in c["devices"]}
        if meine & andere:
            d0, d1 = ts(c["first_seen"]), ts(c["last_seen"])
            if not (c0 and c1 and d0 and d1) or (d0 <= c1 and d1 >= c0):
                geraet.append(c)

    def ordne(liste):
        return sorted(liste, key=lambda c: (-c["severity_rank"],
                                            str(c["last_seen"] or "")))[:5]

    return {"familie": ordne(familie), "geraet": ordne(geraet)}


@router.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request, severity: str = None, case: str = None):
    """: „Fälle" ist kein eigener Begriff mehr. Die Gruppierung heisst jetzt

    Alarm und steht auf /alerts; alte Links landen dort."""
    ziel = "/alerts"
    if severity:
        ziel += f"?severity={severity}"
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url=ziel, status_code=303)


@router.get("/api/cases")
def api_cases(severity: str = None, case: str = None):
    try:
        result = build_cases(severity=severity)
        if case:
            c = _find_case(result, case)
            if c is None:
                return JSONResponse({"error": "Alarm nicht gefunden"}, status_code=404)
            return c
        return {k: v for k, v in result.items() if k != "cases"} | {
            "items": [{kk: vv for kk, vv in c.items() if kk != "alerts"}
                      | {"alert_ids": [a.get("_id") for a in c["alerts"]]}
                      for c in result["cases"]]}
    except Exception as e:
        return JSONResponse({"error": str(e)[:120]}, status_code=503)
