# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Alarme aus dem Risikokonto - Datenmodell §3.

Ein Alarm entsteht NICHT aus einem Finding, sondern aus dem Konto.
Ein einzelnes Finding ist billig; erst die Summe ueber Zeit ist ein Fall
fuer einen Menschen.

    Alert, wenn risk(asset) >= Schwelle(role)
    Ruhezeit 6 h nach einem Alarm fuer dasselbe Asset
    Sofortalarm bei einem einzelnen Finding mit weight >= 35
"""
import hashlib
import re
import os
import time
from datetime import datetime, timedelta, timezone

from opensearchpy import OpenSearch

import reife
import risk

try:
    import alarmstufen as _alarmstufen
except Exception:
    _alarmstufen = None

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

client: OpenSearch = None
ALERT_INDEX = "ndr-alerts"
BASELINE_INDEX = "ndr-baseline"

SOFORT_GEWICHT = 35
RUHEZEIT_H = 6
KEV_RULE = "kev_ausgenutzt"


def _jetzt():
    return datetime.now(timezone.utc)


def _finding_tage():
    try:
        return max(1, int(os.environ.get("RISK_FINDING_TAGE") or 2))
    except (TypeError, ValueError):
        return 2


def _finding_seit():
    return (_jetzt() - timedelta(days=_finding_tage())).isoformat()


_KENNUNGEN_CACHE = {"ts": 0.0, "alias": {}, "kennungen": {}}


def _kennungen_tabelle():
    """Kennungstabelle der Assets, fuenf Minuten zwischengespeichert.

    Die Ableitung fragt fuer jedes Konto mehrfach nach Findings; ohne
    Cache waere jede einzelne Frage ein Vollzug ueber alle Assets.
    """
    jetzt = time.time()
    if (_KENNUNGEN_CACHE["kennungen"]
            and _KENNUNGEN_CACHE["ts"] + 300 > jetzt):
        return _KENNUNGEN_CACHE["alias"], _KENNUNGEN_CACHE["kennungen"]
    if client is None:
        return {}, {}
    try:
        import risk as _risk
        alias, kenn = _risk._alias_tabelle(_risk.lade_exposition(client))
    except Exception:
        return {}, {}
    if alias:
        _KENNUNGEN_CACHE.update({"ts": jetzt, "alias": alias,
                                 "kennungen": kenn})
    return alias, kenn


def _findings_kennungen(asset):
    """Unter welchen Kennungen liegen die Findings dieses Assets?

    Ein Geraet mit MAC-Schluessel steht im Konto unter der MAC, seine
    Findings aber unter der IP. Nur die MAC zu fragen fand nichts - und
    damit gab es weder Alarm noch Ausloeser.
    """
    if not asset:
        return []
    k = str(asset).strip()
    alias, kenn = _kennungen_tabelle()
    _, namen = kern_geraete.kennungen_aus_tabelle(k, alias, kenn)
    return namen


def _finding_query(asset=None, must=None, must_not=None):
    """Findings fuer Alarme: offen, jung, keine Fehlalarme/Geschlossenen."""
    q = {
        "filter": [
            {"term": {"status": "open"}},
            {"range": {"ts": {"gte": _finding_seit()}}},
        ],
        "must_not": [
            {"terms": {"status": ["closed", "false_positive"]}},
        ],
    }
    if asset is not None:
        if isinstance(asset, (list, tuple, set)):
            namen = sorted({str(a).strip() for a in asset if a})
        else:
            namen = _findings_kennungen(asset)
        if len(namen) == 1:
            q["filter"].insert(0, {"term": {"asset_id": namen[0]}})
        elif namen:
            q["filter"].insert(0, {"terms": {"asset_id": namen}})
    if must:
        q["must"] = list(must)
    if must_not:
        q["must_not"].extend(must_not)
    return {"bool": q}


_ALARM_LESEFEHLER = object()


def _letzter_alarm_doc(asset_id, stunden=24 * 30):
    """(id, doc) des letzten Alarms; bei Lesefehler eigener Fehlerstand."""
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        r = client.search(index=ALERT_INDEX, body={
            "size": 1,
            "query": {"bool": {"must": [
                {"term": {"asset_id.keyword": asset_id}},
                {"range": {"@timestamp": {"gte": seit}}},
            ]}},
            "sort": [{"@timestamp": "desc"}],
        })
        hits = r["hits"]["hits"]
        if not hits:
            return None, None
        return hits[0].get("_id"), dict(hits[0].get("_source") or {})
    except Exception:
        # Nicht "noch nie ein Alarm": der Lauf wird uebersprungen, sonst
        # entstehen bei jedem OpenSearch-Schluckauf neue Alarme.
        return None, _ALARM_LESEFEHLER


def _letzter_alarm(asset_id, stunden=24 * 30):
    """Wann gab es zuletzt einen Alarm fuer dieses Asset?"""
    _id, doc = _letzter_alarm_doc(asset_id, stunden)
    if not isinstance(doc, dict) or not doc:
        return None
    ts = doc.get("@timestamp")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


_STUFE_RANG = {"ruhig": 0, "info": 0, "achtung": 1, "low": 1,
               "warn": 2, "medium": 2, "hoch": 3, "high": 3,
               "critical": 4}


def _alarm_regeln(doc):
    aus = set(str(x) for x in (doc.get("rule_ids") or []) if x)
    if doc.get("rule"):
        aus.add(str(doc.get("rule")))
    for c in ((doc.get("evidence") or {}).get("contributors") or []):
        if isinstance(c, dict) and c.get("rule_id"):
            aus.add(str(c["rule_id"]))
    return aus


def _alarm_ziele(doc, asset=None):
    aus = set()
    for feld in ("indicator", "domain"):
        if doc.get(feld):
            aus.add(str(doc[feld]).strip())
    for x in ((doc.get("evidence") or {}).get("ziele") or []):
        if x:
            aus.add(str(x).strip())
    for c in ((doc.get("evidence") or {}).get("contributors") or []):
        if isinstance(c, dict):
            for feld in ("indicator", "domain", "from_ip", "ziel"):
                if c.get(feld):
                    aus.add(str(c[feld]).strip())
    if asset:
        for feld in ("indicator", "domain"):
            if doc.get(feld) and str(doc[feld]).strip() == str(asset):
                aus.discard(str(doc[feld]).strip())
    return {x for x in aus if x and x != "-"}


def _konto_ziele(konto, asset):
    aus = set()
    for feld in ("indicator", "domain"):
        if konto.get(feld):
            aus.add(str(konto[feld]).strip())
    for c in (konto.get("top_contributors") or []):
        if not isinstance(c, dict):
            continue
        for feld in ("indicator", "domain", "from_ip", "ziel"):
            if c.get(feld):
                aus.add(str(c[feld]).strip())
        rid = str(c.get("rule_id") or "")
        if rid:
            for x in _ziele_fuer_regel(asset, rid) or []:
                aus.add(str(x).strip())
            # Risk-Contributors tragen keinen Indicator; notfalls aus dem
            # Satz die Ziel-IP lesen.
            for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                                 str(c.get("text") or "")):
                if m.group(0) != str(_asset_ip(asset) or ""):
                    aus.add(m.group(0))
    return {x for x in aus if x and x != "-"}


def _offene_paare(asset):
    """Alle offenen Paare (Regel, Ziel) eines Assets, oder None bei Lesefehler."""
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1000,
            "query": _finding_query(asset),
            "_source": ["rule_id", "indicator", "domain", "status"]})
        paare = set()
        for h in (r.get("hits") or {}).get("hits") or []:
            s = h.get("_source") or {}
            rid = str(s.get("rule_id") or "").strip()
            ziel = str(s.get("indicator") or s.get("domain") or "").strip()
            if rid:
                paare.add(rid + "|" + (ziel or "-"))
        return sorted(paare)
    except Exception:
        return None


def _alarm_fingerabdruck(asset, konto=None, punkte=None, stufe=None):
    """Fingerabdruck: offene Paare (Regel, Ziel) und Punktzahl/Stufe.

    Wird beim Schreiben und beim Vergleich aus DERSELBEN Funktion gebildet.
    """
    paare = _offene_paare(asset)
    if paare is None:
        return None
    if konto is not None:
        if punkte is None:
            punkte = konto.get("points")
        if stufe is None:
            stufe = konto.get("level")
    try:
        punkte = float(punkte or 0)
    except (TypeError, ValueError):
        punkte = 0.0
    return {"paare": paare, "punkte": punkte, "stufe": str(stufe or "")}


def _alarm_neu_verdient(konto, letzter, asset):
    """Vergleich exakt gegen den gespeicherten Fingerabdruck.

    Nach "Erledigt" zaehlt der Stand beim Erledigen (erledigt_*), sonst
    der Stand beim Alarm. Nur neues Paar, hoehere Stufe oder +20 Punkte.
    """
    ist_erledigt = str(letzter.get("status") or "open").lower() not in (
        "open", "acknowledged")
    if ist_erledigt:
        alt = (letzter.get("erledigt_fingerabdruck")
               or letzter.get("fingerabdruck"))
        alt_pts = letzter.get("erledigt_punkte")
        if alt_pts is None:
            alt_pts = letzter.get("punkte_bei_alarm", letzter.get("risk_score"))
        alt_stufe = letzter.get("erledigt_stufe")
        if alt_stufe is None:
            alt_stufe = letzter.get("stufe_bei_alarm", letzter.get("level"))
    else:
        alt = letzter.get("fingerabdruck")
        alt_pts = letzter.get("punkte_bei_alarm", letzter.get("risk_score"))
        alt_stufe = letzter.get("stufe_bei_alarm", letzter.get("level"))
    neu = _alarm_fingerabdruck(asset, konto)
    if neu is None:
        return False, "lesefehler"
    alt_paare = set()
    if isinstance(alt, dict):
        alt_paare = set(str(x) for x in (alt.get("paare") or []))
    else:
        # Altbestand ohne Fingerabdruck: nur die belegten Paare, nie pauschal
        # "neues Ziel".
        for rid in _alarm_regeln(letzter):
            for z in _alarm_ziele(letzter, asset):
                alt_paare.add(str(rid) + "|" + str(z))
    neu_paare = set(neu.get("paare") or [])
    if neu_paare - alt_paare:
        return True, "neues_paar"
    alt_r = _STUFE_RANG.get(str(alt_stufe or "").lower(), 0)
    neu_r = _STUFE_RANG.get(str(konto.get("level") or "").lower(), 0)
    if neu_r > alt_r:
        return True, "stufe"
    try:
        if float(konto.get("points") or 0) - float(alt_pts or 0) >= 20:
            return True, "punkte"
    except (TypeError, ValueError):
        pass
    return False, ""


def _neue_findings_seit(asset, seit):
    if not seit:
        return False
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1, "sort": [{"ts": "desc"}],
            "query": _finding_query(asset, must=[
                {"range": {"ts": {"gte": str(seit)}}}])})
        return (r.get("hits", {}).get("total", {}).get("value") or 0) > 0
    except Exception:
        return False


def _alarm_aktualisieren(doc_id, konto, letzter):
    """Offenen Alarm aktualisieren: Zaehler und letzte Zeit."""
    if not doc_id:
        return False
    jetzt = _jetzt().isoformat()
    alt_occ = int(letzter.get("occurrences") or letzter.get("anzahl") or 1)
    try:
        client.update(index=ALERT_INDEX, id=doc_id, body={"doc": {
            "occurrences": alt_occ + 1,
            "anzahl": alt_occ + 1,
            "last_seen": jetzt,
            # Vergleichswerte (risk_score, level, severity, fingerabdruck)
            # bleiben unangetastet. Der aktuelle Stand steht daneben.
            "aktuell_punkte": konto.get("points"),
            "aktuell_stufe": konto.get("level"),
            "aktuell_stand": jetzt,
        }}, refresh=True)
        return True
    except Exception:
        return False


def _asset_query(asset):
    """Query ueber alle Kennungen eines Assets (IP, MAC, UUID, ips)."""
    namen = _findings_kennungen(asset) or [str(asset or "").strip()]
    namen = sorted({str(n).strip() for n in namen if str(n or "").strip()})
    should = [{"terms": {feld: namen}} for feld in
              ("asset_id", "asset_key", "mac", "macs", "uuid", "uuid_liste",
               "hostname", "hostname_override")]
    ips = []
    for n in namen:
        try:
            import ipaddress
            ipaddress.ip_address(n)
            ips.append(n)
        except Exception:
            pass
    if ips:
        should.extend([{"terms": {"ip": ips}},
                       {"terms": {"ip_alt": ips}},
                       {"terms": {"ips": ips}}])
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _asset_ip(asset):
    """IP des Geraets fuer die Liste; MAC/Namen ueber die Alias-Tabelle."""
    import ipaddress
    try:
        if ipaddress.ip_address(str(asset)):
            return str(asset)
    except Exception:
        pass
    try:
        r = client.search(index="ndr-assets", body={
            "size": 1, "query": _asset_query(asset),
            "_source": ["ip", "ips", "asset_key"]})
        hits = (r.get("hits") or {}).get("hits") or []
        if hits:
            s = hits[0].get("_source") or {}
            for wert in [s.get("ip")] + list(s.get("ips") or []):
                try:
                    ipaddress.ip_address(str(wert))
                    return str(wert)
                except Exception:
                    pass
    except Exception:
        pass
    return None


def _asset_name(asset):
    """Geraetename fuer Alarmtitel; MAC nur, wenn nichts anderes bekannt ist."""
    try:
        r = client.search(index="ndr-assets", body={
            "size": 1, "query": _asset_query(asset),
            "_source": ["hostname", "hostname_override", "name",
                        "ip", "mac"]})
        hits = (r.get("hits") or {}).get("hits") or []
        if hits:
            s = hits[0].get("_source") or {}
            name = (s.get("hostname_override") or s.get("hostname")
                    or s.get("name") or "")
            if str(name).strip():
                return str(name).strip()
            try:
                import ipaddress
                if s.get("ip"):
                    ipaddress.ip_address(str(s.get("ip")))
                    return str(s.get("ip"))
            except Exception:
                pass
    except Exception:
        pass
    return str(asset or "")


def _baseline_karte():
    """: `data_coverage` je IP - eine Abfrage für den ganzen Lauf.


    Der Index haelt Verlauf, nicht nur den letzten Stand: rund 40 Dokumente je
    Geraet. Ohne Sortierung gewann das zuletzt gelesene - und das war oft ein
    alter Lauf mit duenner Abdeckung. Folge: fast jedes Geraet galt als
    "Lernphase", und aus dem Risikokonto kam kein Alarm mehr. Deshalb: neueste
    zuerst, erster Treffer je IP gewinnt.
    """
    try:
        r = client.search(index=BASELINE_INDEX, body={
            "size": 3000, "sort": [{"computed_at": "desc"}],
            "_source": ["asset_ip", "computed_at", "data_coverage"]})
        karte = {}
        for h in r["hits"]["hits"]:
            s = h["_source"]
            ip = s.get("asset_ip")
            if ip and ip not in karte:
                karte[ip] = float(s.get("data_coverage") or 0)
        return karte
    except Exception:
        return {}


def _finding_ids(asset):
    """-Auflage 1: welcher Befund hat den Alarm ausgelöst.


    Nur offene und junge Findings: alte, laengst geschlossene Befunde
    gehoeren nicht in einen neuen Alarm und wuerden beim Schliessen
    nur die falschen 50 IDs treffen.
    """
    try:
        r = client.search(index="ndr-findings", body={
            "size": 500,
            "sort": [{"ts": "desc"}],
            "query": _finding_query(
                asset,
                must_not=[{"terms": {"rule_id": [
                    "wlan_anmelde_sturm", "wlan_reconnect_schleife"]}}]),
            "_source": ["finding_id"]})
        return [h["_source"].get("finding_id") for h in r["hits"]["hits"]
                if h["_source"].get("finding_id")]
    except Exception:
        return []


def _top_finding(asset):
    """Das schwerste Finding - liefert Regel und Indikator für den Alarm.

    Ohne Indikator kann eine Unterdrückung nicht „Regel + Asset + Indikator"
    treffen, sondern nur das ganze Asset (A-188).
    """
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1, "sort": [{"weight": "desc"}, {"ts": "desc"}],
            "query": _finding_query(
                asset,
                must_not=[{"terms": {"rule_id": [
                    "wlan_anmelde_sturm", "wlan_reconnect_schleife"]}}]),
            "_source": ["rule_id", "indicator", "weight", "text", "evidence"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


_SOFORT_CACHE = {"ts": 0.0}


def _sofort_regeln():
    """: Regeln, die ohne Reifepruefung und ohne Ruhezeit alarmieren.


    Nur Regeln mit `sofort: true` UND Gewicht ab SOFORT_GEWICHT. Die
    Liste wird 60 s zwischengespeichert, damit eine geaenderte YAML nicht
    erst nach einem Neustart wirkt.
    """
    jetzt = time.time()
    if ("ids" in _SOFORT_CACHE
            and jetzt - float(_SOFORT_CACHE.get("ts") or 0) < 60):
        return _SOFORT_CACHE["ids"]
    ids = set()
    try:
        import rules as _rules
        ergebnis = _rules.alle()
        regeln = ergebnis[0] if isinstance(ergebnis, tuple) else ergebnis
        for regel in regeln or []:
            if not isinstance(regel, dict):
                continue
            wert = regel.get("sofort")
            if not (wert is True
                    or str(wert).strip().lower() in ("true", "ja", "1")):
                continue
            try:
                gewicht = float(regel.get("weight") or 0)
            except (TypeError, ValueError):
                gewicht = 0.0
            if gewicht >= SOFORT_GEWICHT and regel.get("id"):
                ids.add(regel.get("id"))
    except Exception as e:
        print(f"[sofort] Regeln nicht lesbar: {str(e)[:80]}", flush=True)
    _SOFORT_CACHE.update({"ids": ids, "ts": jetzt})
    return ids


def _sofort_fund(asset):
    """: ein einzelnes Ereignis, das sofort alarmieren muss.


    Nur Regeln mit `sofort: true` und Gewicht ab SOFORT_GEWICHT. So kann
    weder eine laute Nachbarschaft (Ruhezeit) noch ein frisches Profil
    (Alarmreife) eine Malware-Erkennung verschlucken.
    """
    ids = _sofort_regeln()
    if not ids:
        return None
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1, "sort": [{"weight": "desc"}, {"ts": "desc"}],
            "query": _finding_query(
                asset, must=[
                    {"terms": {"rule_id": sorted(ids)}},
                    {"range": {"weight": {"gte": SOFORT_GEWICHT}}}]),
            "_source": ["finding_id", "rule_id", "indicator", "weight",
                        "text", "evidence", "ts"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def _alarm_zu_regel(asset, regel, stunden=24):
    """Gibt es zu diesem Thema schon einen Alarm?

    Ohne diese Pruefung schriebe der Takt alle zehn Minuten denselben
    Sofortalarm neu, weil das Ereignis offen bleibt. Gesucht wird nach
    Asset + Regel im Zeitfenster, nicht nach finding_id: die Alarmliste
    traegt nur die ersten 50 Ereignisse eines Geraets.
    """
    if not asset or not regel:
        return False
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        r = client.search(index=ALERT_INDEX, body={
            "size": 1, "query": {"bool": {"must": [
                {"term": {"asset_id.keyword": asset}},
                {"term": {"rule": regel}},
                {"range": {"@timestamp": {"gte": seit}}},
            ]}}})
        return r["hits"]["total"]["value"] > 0
    except Exception:
        return False


def _ha_login_fund(asset):
    """Neuester ha_login_fail-Fund mit Quell-IP und Benutzer."""
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1, "sort": [{"ts": "desc"}],
            "query": _finding_query(
                asset, must=[{"term": {"rule_id": "ha_login_fail"}}]),
            "_source": ["rule_id", "indicator", "text", "evidence", "ts"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else {}
    except Exception:
        return {}


def _finding_fuer_regel(asset, rule_id):
    """Schwerstes offenes Finding der Regel: weight, dann ts."""
    try:
        r = client.search(index="ndr-findings", body={
            "size": 1, "sort": [{"weight": {"order": "desc"}},
                                {"ts": {"order": "desc"}}],
            "query": _finding_query(
                asset, must=[{"term": {"rule_id": rule_id}}]),
            "_source": ["rule_id", "indicator", "text", "evidence", "ts",
                        "weight"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else {}
    except Exception:
        return {}


def _ziele_fuer_regel(asset, rule_id, limit=20):
    """Alle Ziele (Indicators) offener Findings dieser Regel."""
    try:
        r = client.search(index="ndr-findings", body={
            "size": 200,
            "query": _finding_query(
                asset, must=[{"term": {"rule_id": rule_id}}]),
            "_source": ["indicator"]})
        aus = []
        for h in (r.get("hits", {}).get("hits") or []):
            ind = str((h.get("_source") or {}).get("indicator") or "").strip()
            if ind and ind not in aus:
                aus.append(ind)
            if len(aus) >= limit:
                break
        return aus
    except Exception:
        return []


def _beitrag_satz(c, asset):
    rid = str((c or {}).get("rule_id") or "")
    if rid == "ha_login_fail":
        fund = _finding_fuer_regel(asset, "ha_login_fail") or {}
        ev = c.get("evidence") or fund.get("evidence") or {}
        ip = str(c.get("indicator") or c.get("from_ip") or
                 c.get("source_ip") or ev.get("from_ip") or
                 ev.get("source_ip") or fund.get("indicator") or "").strip()
        if not ip:
            import re as _re
            m = _re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(c.get("text") or ""))
            _eigen = str(_asset_ip(asset) or "").strip()
            ip = (m.group(0) if m and m.group(0) != _eigen else "unbekannt")
        user = str(c.get("user") or c.get("account") or
                   ev.get("user") or ev.get("account") or "").strip() or "unbekannt"
        return (f"Fehlanmeldung an Home Assistant: Quell-IP {ip}, "
                f"Benutzer {user}.")
    return str(c.get("text") or c.get("satz") or rid or "").strip()


def _regel_level(rid):
    """Stufe (level) der Regeldatei, z. B. medium/high."""
    try:
        import rules as _rules
        r = _rules.finde(str(rid or ""))
        if isinstance(r, dict) and r.get("level"):
            return str(r.get("level"))
    except Exception:
        pass
    return ""


def _ctx_fuer_regel(asset, rid, beitrag=None, Hauptfund=None, Haupt_ind="", konto=None, neben=False):
    """Kontext einer Regel mit IHREN eigenen Werten (Indicator, Evidence, TI)."""
    f = Hauptfund if rid == (str((beitrag or {}).get("rule_id") or "")) and Hauptfund is not None else None
    if f is None:
        f = _finding_fuer_regel(asset, rid) or {}
    ev = dict(f.get("evidence") or {}) if isinstance(f.get("evidence"), dict) else {}
    bev = (beitrag or {}).get("evidence")
    if isinstance(bev, dict):
        ev.update(bev)
    for k in ("ti", "bedrohungsziel", "ziel_bedrohung", "threat"):
        if f.get(k) and k not in ev:
            ev[k] = f.get(k)
    ind = str((beitrag or {}).get("indicator") or (beitrag or {}).get("from_ip") or
              f.get("indicator") or "").strip()
    if rid == str((beitrag or {}).get("rule_id") or "") and Haupt_ind:
        ind = str(Haupt_ind)
    lvl = (beitrag or {}).get("level") or (beitrag or {}).get("severity")
    if konto is not None and (not neben or rid in MENGEN_REGELN):
        # Hauptregel und die beiden Mengenregeln als Nebenregel: Konto-Stufe.
        lvl = (konto.get("level") or konto.get("stufe")) or lvl
    elif not lvl:
        lvl = f.get("severity") or f.get("level")
    if not lvl and (konto is None or (neben and rid not in MENGEN_REGELN)):
        # Sonstige Nebenregel: eigene Stufe aus der Regeldatei.
        lvl = _regel_level(rid)
    return dict(ip=ind, ziel=ind, indicator=ind, ti=ev.get("ti"), evidence=ev,
                bedrohungsziel=ev.get("bedrohungsziel") or ev.get("ziel_bedrohung"),
                threat=ev.get("threat"), level=lvl)


def _schreibe_alarm(konto, findings_texte, sofort=False):
    """Ein Alarm-Dokument nach Datenmodell §3."""
    asset = konto.get("asset_id")
    jetzt = _jetzt()
    contributors = list(konto.get("top_contributors") or [])
    rules_ids = [c.get("rule_id") for c in contributors if c.get("rule_id")]

    # a) Sofort-Fund bestimmt alles, unabhaengig von den Punkten.
    # b) sonst der Ausloeser mit den meisten Punkten.
    sofort_quelle = None
    if findings_texte:
        erstes = findings_texte[0] or {}
        if erstes.get("rule_id"):
            sofort_quelle = erstes
    primary = {}
    p_rid = ""
    if sofort_quelle is not None:
        p_rid = str(sofort_quelle.get("rule_id") or "")
        primary = dict(sofort_quelle)
    elif contributors:
        primary = max(contributors, key=lambda c: float(c.get("points") or 0))
        p_rid = str(primary.get("rule_id") or "")
    else:
        top = _top_finding(asset) or {}
        p_rid = str(top.get("rule_id") or (rules_ids[0] if rules_ids else ""))
        primary = {"rule_id": p_rid, "text": top.get("text") or "",
                   "indicator": top.get("indicator"), "points": 0}

    # Kein Sammelalarm ohne Regel oder mit 0 Punkten (z. B. iPhone-Fall
    # "0.0 Punkte ... Sofortalarm"). Ein solcher Alarm hat keinen Ausloeser.
    try:
        _punkte = float(konto.get("points") or 0)
    except (TypeError, ValueError):
        _punkte = 0.0
    if not p_rid or (_punkte <= 0 and not (sofort or sofort_quelle is not None)):
        print(f"[alerts] uebersprungen ohne Regel/Punkte: {asset} rule={p_rid!r} points={_punkte}", flush=True)
        return None

    fund = _finding_fuer_regel(asset, p_rid) if p_rid else {}
    p_satz = str((sofort_quelle or {}).get("text") or "").strip()
    if not p_satz:
        p_satz = str(fund.get("text") or "").strip()
    if not p_satz:
        p_satz = _beitrag_satz(primary, asset)
    if not p_satz:
        p_satz = str(primary.get("text") or p_rid or "Auffaelligkeiten")

    p_ind = str((sofort_quelle or {}).get("indicator") or
                fund.get("indicator") or
                primary.get("indicator") or primary.get("from_ip") or "").strip()
    if not p_ind:
        import re as _re
        m = _re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", p_satz)
        _eigen = str(_asset_ip(asset) or "").strip()
        p_ind = m.group(0) if (m and m.group(0) != _eigen) else ""
    anzeige = _asset_name(asset)
    if p_rid == "ha_login_fail":
        ev = fund.get("evidence") or primary.get("evidence") or {}
        user = str(ev.get("user") or ev.get("account") or "").strip() or "unbekannt"
        if p_rid == "ha_login_fail" and sofort_quelle is not None:
            # Sofort-Fund: Quell-IP aus dem Fund, Benutzer aus dem Fund.
            p_ind = p_ind or str(primary.get("indicator") or "").strip()
        titel = f"{anzeige}: Fehlanmeldung von {p_ind}".strip()[:180]
        if "Benutzer" not in p_satz:
            p_satz = (f"Fehlanmeldung an Home Assistant: Quell-IP "
                      f"{p_ind or 'unbekannt'}, Benutzer {user}.")
    else:
        titel = f"{anzeige}: {p_satz}"[:180]
        if p_rid == "ha_login_fail":
            titel = f"{anzeige}: Fehlanmeldung von {p_ind}".strip()[:180]

    # Alle Ziele der Hauptregel fuer die Anzeige nennen.
    ziele = _ziele_fuer_regel(asset, p_rid) if p_rid else []
    if p_ind and p_ind not in ziele:
        ziele.insert(0, p_ind)
    text = (f"{konto.get('points')} Punkte (Schwelle {konto.get('threshold')} "
            f"fuer {konto.get('level')}). {p_satz}")
    if len(ziele) > 1:
        text += " Alle Ziele: " + ", ".join(ziele[:8])
        if len(ziele) > 8:
            text += f" (+{len(ziele) - 8} weitere)"

    weitere = []
    for c in contributors:
        if c is primary:
            continue
        satz = _beitrag_satz(c, asset)
        if satz and satz != p_satz and satz not in text:
            weitere.append(satz)
    if weitere:
        text += " Weitere Ausloeser: " + " ".join(weitere[:5])
    if sofort:
        text += " Sofortalarm wegen eines einzelnen Ereignisses mit hohem Gewicht."

    ha_ip = ""
    ha_user = ""
    if any(str(c.get("rule_id") or "") == "ha_login_fail" for c in contributors) or p_rid == "ha_login_fail":
        hf = fund if p_rid == "ha_login_fail" else (_finding_fuer_regel(asset, "ha_login_fail") or {})
        hev = hf.get("evidence") or {}
        ha_ip = str(hf.get("indicator") or "").strip()
        ha_user = str(hev.get("user") or hev.get("account") or "").strip()

    # ha_ip nur, wenn die Hauptregel die Anmeldung ist; sonst gehoert die
    # Adresse eines anderen Befunds nicht an diesen Alarm.
    ip = p_ind or (ha_ip if p_rid == "ha_login_fail" else "")
    fp = _alarm_fingerabdruck(asset, konto)
    doc = {
        "@timestamp": jetzt.isoformat(),
        "asset_id": asset,
        "asset_ip": _asset_ip(asset),
        "asset_name": anzeige,
        "finding_ids": _finding_ids(asset),
        "rule": p_rid or None,
        "indicator": ip or None,
        "domain": ip or None,
        "risk_score": konto.get("points"),
        "punkte_bei_alarm": konto.get("points"),
        "stufe_bei_alarm": konto.get("level"),
        "fingerabdruck": fp,
        "aktuell_punkte": konto.get("points"),
        "aktuell_stufe": konto.get("level"),
        "aktuell_stand": jetzt.isoformat(),
        "severity": ("high" if konto.get("level") == "hoch" else "medium"),
        "level": konto.get("level"),
        "role": None,
        "rule_ids": rules_ids,
        "title": titel,
        "text": text,
        "status": "open",
        "source": "risk",
        "evidence": {
            "contributors": contributors,
            "profile_maturity_days": konto.get("profile_maturity_days"),
            "sofortalarm": sofort,
            "ziele": ziele,
        },
    }
    if ha_ip or ha_user:
        ev = dict(doc.get("evidence") or {})
        ev["ha_login"] = {"from_ip": ha_ip, "user": ha_user}
        doc["evidence"] = ev
    if _alarmstufen is not None:
        # TI-/Bedrohungstreffer aus dem Fund in den Alarm-Beleg holen.
        fev = fund.get("evidence") if isinstance(fund.get("evidence"), dict) else {}
        ev_doc = dict(doc.get("evidence") or {})
        for _k in ("ti", "bedrohungsziel", "ziel_bedrohung", "threat"):
            if fev.get(_k) and not ev_doc.get(_k):
                ev_doc[_k] = fev.get(_k)
        doc["evidence"] = ev_doc
        _ctx_main = _ctx_fuer_regel(asset, p_rid, primary, fund, p_ind, konto)
        _st = _alarmstufen.stufe(p_rid, **_ctx_main)
        # Ein Alarm mit Alarm-Beitrag bleibt Alarm, auch wenn die Hauptregel
        # nur Tagesmeldung/Anzeige ist. Jede Nebenregel wird mit ihren EIGENEN
        # Werten bewertet; die vier Beobachtungsregeln eskalieren nicht.
        for _c in contributors:
            _cr = _c.get("rule_id")
            if not _cr or _cr in _alarmstufen.NEBENREGELN_OHNE_ESKALATION:
                continue
            _cctx = _ctx_fuer_regel(asset, _cr, _c, konto=konto, neben=True)
            if _alarmstufen.stufe(_cr, **_cctx) == "alarm":
                _st = "alarm"
                break
        doc["alarm_stufe"] = _st
        doc["alarmrelevant"] = bool(_alarmstufen.alarmrelevant(_st))
    try:
        client.index(index=ALERT_INDEX, body=doc, refresh=True)
        return doc
    except Exception as e:
        print(f"[alerts] {asset}: {str(e)[:100]}", flush=True)
        return None


def _neue_geraete():
    """Neue Geraete gehen nur noch in die Glocke, nicht zusaetzlich als Alarm."""
    return 0


def _kev_doc_id(asset, cve):
    roh = f"{asset}|{cve}".encode("utf-8")
    return "kev-" + hashlib.sha1(roh).hexdigest()[:20]


def _kev_alarm_finden(asset, cve, doc_id=None):
    """(id, quelle, lesefehler) fuer den bestehenden KEV-Alarm.

    Ein Lesefehler darf NICHT als "kein Alarm vorhanden" gelten - sonst
    wuerde bei einem OpenSearch-Ausfall ein zweiter Alarm angelegt.
    """
    doc_id = doc_id or _kev_doc_id(asset, cve)
    fehler = False
    try:
        exists = (client.exists(index=ALERT_INDEX, id=doc_id)
                  if hasattr(client, "exists") else False)
    except Exception:
        exists = False
        fehler = True
    if exists:
        try:
            r = client.get(index=ALERT_INDEX, id=doc_id)
            if isinstance(r, dict) and r.get("found", True):
                return doc_id, r.get("_source") or {}, False
        except AttributeError:
            pass
        except Exception as e:
            if "not_found" not in str(e).lower() and "not found" not in str(
                    e).lower() and "404" not in str(e):
                return None, None, True
    try:
        r = client.search(index=ALERT_INDEX, body={
            "size": 1,
            "query": {"bool": {"must": [
                {"term": {"asset_id.keyword": asset}},
                {"term": {"rule": KEV_RULE}},
                {"bool": {"should": [
                    {"term": {"indicator.keyword": cve}},
                    {"term": {"indicator": cve}},
                    {"match_phrase": {"indicator": cve}},
                ], "minimum_should_match": 1}},
            ]}}})
        hits = (r.get("hits") or {}).get("hits") or []
        if hits:
            return (hits[0].get("_id") or doc_id), \
                hits[0].get("_source") or {}, False
    except Exception:
        return None, None, True
    return None, None, fehler


def _kev_alarm_vorhanden(asset, cve, doc_id=None):
    """Kompatibilitaet: gibt es einen Alarm (offen oder geschlossen)?"""
    return _kev_alarm_finden(asset, cve, doc_id)[0] is not None


def kev_alarme():
    """Sofortalarm fuer jeden offenen KEV-Treffer - ein Alarm je Asset/CVE.

    KEV-Funde stehen in `ndr-schwachstellen`, nicht in `ndr-findings`; die
    Regelalarm-Pruefung sieht sie deshalb nicht. Ein aktiver KEV-Treffer
    ist aber keine Frage von Alarmreife oder Risikoschwelle: er bekommt
    sofort einen Alarm der Stufe `high` (`level: hoch`, `sofortalarm`).
    Die Suche ist unabhaengig vom Risikokonto, damit auch ein Geraet ohne
    Konto oder in der Lernphase den Alarm nicht verliert.
    """
    if client is None:
        return 0
    idx = getattr(risk, "SCHWACHSTELLEN_INDEX", "ndr-schwachstellen")
    try:
        r = client.search(index=idx, body={
            "size": 2000,
            "query": {"bool": {
                "must": [
                    {"term": {"kev": True}},
                    {"prefix": {"cve": "CVE-"}},
                ],
                "must_not": [
                    {"terms": {"status": list(risk.LIST_CLOSED)
                               + ["behoben"]}},
                ],
            }},
            "_source": [
                "asset_id", "hostname", "cve", "paket", "version", "fix",
                "fix_stand", "punkte", "kev", "kev_name", "kev_seit",
                "epss", "quelle", "erkannt_am",
            ],
        })
    except Exception as e:
        if "index_not_found" not in str(e):
            print(f"[alerts] KEV-Funde nicht lesbar: {str(e)[:100]}",
                  flush=True)
        return 0

    treffer = {}
    for h in (r.get("hits") or {}).get("hits") or []:
        s = h.get("_source") or {}
        aid = s.get("asset_id")
        cve = s.get("cve")
        if not aid or not cve:
            continue
        key = (str(aid), str(cve))
        if key not in treffer:
            treffer[key] = dict(s)
            treffer[key]["pakete"] = [s.get("paket")] if s.get("paket") else []
            continue
        t = treffer[key]
        if s.get("paket") and s["paket"] not in t["pakete"]:
            t["pakete"].append(s["paket"])
        if s.get("erkannt_am") and (not t.get("erkannt_am")
                or str(s["erkannt_am"]) < str(t["erkannt_am"])):
            t["erkannt_am"] = s["erkannt_am"]
        if (s.get("punkte") or 0) > (t.get("punkte") or 0):
            t["punkte"] = s.get("punkte")

    geschrieben = 0
    jetzt = _jetzt()
    for (asset, cve), s in sorted(treffer.items()):
        doc_id = _kev_doc_id(asset, cve)
        vorhanden_id, vorhanden, lesefehler = _kev_alarm_finden(
            asset, cve, doc_id)
        if lesefehler:
            # Lesefehler: lieber diesen Kandidaten ueberspringen als
            # einen doppelten Alarm anzulegen.
            continue
        if vorhanden_id:
            if (str(vorhanden.get("status") or "") == "closed"
                    and str(vorhanden.get("status_changed_by") or "") == "kev"):
                # Nur vom collector selbst geschlossene Alarme wieder
                # oeffnen. Vom Nutzer geschlossene bleiben zu.
                try:
                    client.update(index=ALERT_INDEX, id=vorhanden_id, body={
                        "doc": {
                            "status": "open",
                            "status_changed_at": jetzt.isoformat(),
                            "status_changed_by": "kev",
                            "status_note": "KEV-Fund wieder offen",
                            "last_seen": jetzt.isoformat(),
                        }}, refresh=True)
                    geschrieben += 1
                except Exception as e:
                    print(f"[alerts] KEV oeffnen {asset} {cve}: "
                          f"{str(e)[:100]}", flush=True)
            continue
        pakete = ", ".join([p for p in (s.get("pakete") or []) if p][:5])
        if not pakete:
            pakete = str(s.get("paket") or "-")
        fix = str(s.get("fix") or "").strip()
        name = str(s.get("kev_name") or "").strip()
        seit = str(s.get("kev_seit") or "").strip()
        teile = [f"{cve} wird auf {asset} aktiv ausgenutzt (CISA KEV).",
                 f"Paket: {pakete} {s.get('version') or ''}".strip() + ".",
                 ("Fix verfuegbar: " + fix + ".") if fix
                 else "Kein Fix bekannt."]
        if name:
            teile.append(f"Bekannt als: {name}.")
        if seit:
            teile.append(f"In KEV seit: {seit}.")
        text = " ".join(teile)
        geraet = _asset_name(asset)
        titel = f"{geraet}: {cve} wird aktiv ausgenutzt ({pakete})"
        doc = {
            "@timestamp": jetzt.isoformat(),
            "asset_id": asset,
            "asset_ip": _asset_ip(asset),
            "finding_ids": [],
            "rule": KEV_RULE,
            "rule_ids": [KEV_RULE],
            "indicator": cve,
            "domain": cve,
            "cve": cve,
            "risk_score": int(getattr(risk, "KEV_PUNKTE", 25) or 25),
            "severity": "high",
            "level": "hoch",
            "role": None,
            "title": titel[:180],
            "text": text,
            "status": "open",
            "source": "kev",
            "alarm_stufe": "alarm",
            "alarmrelevant": True,
            "first_seen": s.get("erkannt_am") or jetzt.isoformat(),
            "last_seen": jetzt.isoformat(),
            "evidence": {
                "kev": True,
                "kev_cve": cve,
                "kev_name": name or None,
                "kev_seit": seit or None,
                "paket": pakete,
                "version": s.get("version"),
                "fix": fix or None,
                "fix_stand": s.get("fix_stand"),
                "punkte": s.get("punkte"),
                "sofortalarm": True,
            },
        }
        try:
            client.index(index=ALERT_INDEX, id=doc_id, body=doc, refresh=True)
            geschrieben += 1
        except Exception as e:
            print(f"[alerts] KEV {asset} {cve}: {str(e)[:100]}", flush=True)

    # Erledigte KEV-Funde schliessen ihren Alarm. Der Fund ist nicht mehr
    # offen (behoben/zurueckgezogen/entfernt) oder der Alarm haengt an
    # einem Geraet/CVE-Paar, das die offene Abfrage nicht mehr kennt.
    try:
        ra = client.search(index=ALERT_INDEX, body={
            "size": 2000,
            "query": {"bool": {"filter": [
                {"term": {"rule": KEV_RULE}},
                {"term": {"status": "open"}}]}},
            "_source": ["asset_id", "cve", "indicator", "evidence"]})
        for h in ((ra.get("hits") or {}).get("hits") or []):
            a = h.get("_source") or {}
            aid = a.get("asset_id")
            cve_a = (a.get("cve") or a.get("indicator")
                     or (a.get("evidence") or {}).get("kev_cve"))
            if not aid or not cve_a or (str(aid), str(cve_a)) in treffer:
                continue
            client.update(index=ALERT_INDEX, id=h.get("_id"), body={"doc": {
                "status": "closed",
                "status_changed_at": jetzt.isoformat(),
                "status_changed_by": "kev",
                "status_note": "automatisch: KEV-Fund behoben oder nicht mehr offen",
                "closed_reason": "automatisch: KEV-Fund behoben oder nicht mehr offen",
            }}, refresh=True)
    except Exception as e:
        if "index_not_found" not in str(e):
            print(f"[alerts] KEV schliessen: {str(e)[:100]}", flush=True)
    return geschrieben


def ableiten(konten=None):
    """Aus Konten und Findings Alarme ableiten.

    Gibt zurueck: {"alarme": n, "ruhezeit": n, "sofort": n}
    """
    from datetime import datetime as _dt

    if _alarmstufen is not None and not getattr(_alarmstufen, "_NEU_BEWERTET", False):
        try:
            n_nb = _alarmstufen.neu_bewerten(client)
            if n_nb:
                print(f"[alerts] {n_nb} offene Alarme neu bewertet", flush=True)
            _alarmstufen._NEU_BEWERTET = True
        except Exception:
            pass

    try:
        schliesse_alte_mengenalarme()
    except Exception:
        pass
    if konten is None:
        konten = []
        try:
            r = client.search(index=risk.RISK_INDEX, body={
                "size": 500, "query": {"match_all": {}},
                "sort": [{"ts": "desc"}]})
            neueste = {}
            for h in r["hits"]["hits"]:
                s = h["_source"]
                aid = s.get("asset_id")
                if aid and aid not in neueste:
                    neueste[aid] = s
            konten = list(neueste.values())
        except Exception:
            konten = []

    geschrieben = 0
    ruhe = 0
    fehler = 0
    sofort = 0
    lernphase = 0
    karte = _baseline_karte()

    for konto in konten:
        aid = konto.get("asset_id")
        if not aid:
            continue

        # Alarmreife als harte Bedingung. Die Ereignisse bleiben in

        # ndr-findings und auf der Geräteseite; nur der Alarm wartet.
        # Eine Malware-Erkennung ist keine Frage der Baseline.

        sofort_fund = _sofort_fund(aid)
        if sofort_fund and _alarm_zu_regel(aid, sofort_fund.get("rule_id")):
            ruhe += 1
            continue

        if not sofort_fund and not reife.ist_reif(
                konto.get("profile_maturity_days"),
                karte.get(_asset_ip(aid))):
            lernphase += 1
            continue

        schwelle_erreicht = konto.get("level") in ("warn", "hoch")

        # Ein einzelnes sehr schweres Finding loest sofort aus
        schwer = False
        try:
            r = client.search(index="ndr-findings", body={
                "size": 1,
                "query": _finding_query(
                    aid,
                    must=[{"range": {"weight": {"gte": SOFORT_GEWICHT}}}]),
            })
            schwer = r["hits"]["total"]["value"] > 0
        except Exception:
            pass

        if not (schwelle_erreicht or schwer):
            continue

        letzter_id, letzter_doc = _letzter_alarm_doc(aid)
        if letzter_doc is _ALARM_LESEFEHLER:
            # Lesefehler: Lauf ueberspringen, nicht als "noch nie" werten.
            fehler += 1
            continue
        letzter = None
        if letzter_doc and letzter_doc.get("@timestamp"):
            try:
                letzter = datetime.fromisoformat(
                    str(letzter_doc["@timestamp"]).replace("Z", "+00:00"))
            except Exception:
                letzter = None
        if letzter_doc and not sofort_fund:
            status = str(letzter_doc.get("status") or "open").lower()
            ist_offen = status in ("open", "acknowledged")
            bezug = letzter
            if not ist_offen:
                ts2 = (letzter_doc.get("status_changed_at")
                       or letzter_doc.get("last_seen")
                       or letzter_doc.get("@timestamp"))
                if ts2:
                    try:
                        bezug = datetime.fromisoformat(
                            str(ts2).replace("Z", "+00:00"))
                    except Exception:
                        bezug = letzter
            # Alte Funde allein duerfen keinen neuen Alarm ausloesen. Nur
            # Findings/Events seit dem letzten Alarm (oder seit dem Erledigen)
            # zaehlen fuer einen neuen oder hoeheren Alarm.
            if bezug and not _neue_findings_seit(aid, bezug.isoformat()):
                if ist_offen:
                    _alarm_aktualisieren(letzter_id, konto, letzter_doc)
                ruhe += 1
                continue
            neu, grund = _alarm_neu_verdient(konto, letzter_doc, aid)
            if grund == "lesefehler":
                fehler += 1
                continue
            in_ruhe = bool(bezug and
                           (_jetzt() - bezug) < timedelta(hours=RUHEZEIT_H))
            if grund == "stufe":
                # Stufenanstieg (z. B. warn -> hoch) alarmiert auch in der
                # Ruhezeit.
                pass
            elif in_ruhe:
                if ist_offen:
                    _alarm_aktualisieren(letzter_id, konto, letzter_doc)
                ruhe += 1
                continue
            elif not neu:
                if ist_offen:
                    _alarm_aktualisieren(letzter_id, konto, letzter_doc)
                ruhe += 1
                continue

        if _schreibe_alarm(konto, [sofort_fund] if sofort_fund else [],
                           sofort=bool(sofort_fund)
                           or (schwer and not schwelle_erreicht)):
            geschrieben += 1
            if schwer or sofort_fund:
                sofort += 1

    # neue Geräte melden - unabhängig von Reife und Ruhezeit.

    neu_geraete = _neue_geraete()

    # KEV: ein nachweislich ausgenutzter Treffer alarmiert sofort, ohne
    # Reife, Schwelle oder Ruhezeit. Dedupe je Asset/CVE in kev_alarme().
    try:
        kev_neu = kev_alarme()
    except Exception as e:
        print(f"[alerts] KEV: {str(e)[:100]}", flush=True)
        kev_neu = 0

    print(f"[alerts] {geschrieben + kev_neu} Alarme abgeleitet "
          f"({ruhe} in Ruhezeit, {fehler} Lesefehler uebersprungen, "
          f"{sofort + kev_neu} Sofortalarm, "
          f"{lernphase} Geräte in der Lernphase, "
          f"{neu_geraete} neue Geräte, {kev_neu} KEV-Alarme)", flush=True)
    return {"alarme": geschrieben + kev_neu, "ruhezeit": ruhe,
            "sofort": sofort + kev_neu, "lernphase": lernphase,
            "neue_geraete": neu_geraete, "kev": kev_neu}


MENGEN_REGELN = ("outbound_volume", "upload_ziel")
_MENGEN_MIGRATION = "mengenregeln_berechnung_korrigiert"
_ALARM_OFFEN = "open"


def schliesse_alte_mengenalarme(regeln=None):
    """0.11.312: Alte offene Alarme der Mengenregeln einmalig schliessen.

    Grund: die Berechnung zaehlte interne Ziele und beide Exporter doppelt.
    Bestehende Alarme aus dieser falschen Rechnung sind keine Aussage mehr.
    """
    if client is None:
        return 0
    regeln = list(regeln or MENGEN_REGELN)
    try:
        r = client.get(index="ndr-rule-state", id=_MENGEN_MIGRATION)
        if isinstance(r, dict) and (r.get("found") or r.get("_source")):
            return 0
    except Exception:
        pass
    getroffen = 0
    jetzt = _jetzt().isoformat()
    try:
        r = client.search(index=ALERT_INDEX, body={
            "from": 0,
            "size": 2000,
            "query": {"bool": {"filter": [
                {"term": {"status": _ALARM_OFFEN}},
                {"bool": {"should": [
                    {"terms": {"rule": regeln}},
                    {"terms": {"rule_ids": regeln}}],
                    "minimum_should_match": 1}}]}},
            "_source": ["rule", "rule_ids", "status", "asset_id", "indicator"]})
        hits = ((r or {}).get("hits") or {}).get("hits") or []
    except Exception as e:
        print(f"[alerts] Mengenalarme nicht lesbar: {str(e)[:100]}", flush=True)
        return 0
    for h in hits:
        s = h.get("_source") or {}
        namen = {str(s.get("rule") or "")}
        namen |= {str(x) for x in (s.get("rule_ids") or [])}
        if not (namen & set(regeln)):
            continue
        if str(s.get("status") or "") != "open":
            continue
        doc = {
            "status": "closed",
            "status_changed_at": jetzt,
            "status_changed_by": "migration",
            "status_note": "Berechnung korrigiert",
            "close_reason": "Berechnung korrigiert",
            "grund": "Berechnung korrigiert",
            "reason": "Berechnung korrigiert",
        }
        try:
            client.update(index=ALERT_INDEX, id=h.get("_id"), body={"doc": doc},
                          refresh=True)
            getroffen += 1
        except Exception:
            try:
                neu = dict(s); neu.update(doc)
                client.index(index=ALERT_INDEX, id=h.get("_id"), body=neu,
                             refresh=True)
                getroffen += 1
            except Exception as e:
                print(f"[alerts] Mengenalarm {h.get('_id')} nicht geschlossen: "
                      f"{str(e)[:80]}", flush=True)
    try:
        client.index(index="ndr-rule-state", id=_MENGEN_MIGRATION,
                     body={"erledigt": True, "anzahl": getroffen,
                           "am": jetzt}, refresh=True)
    except Exception:
        pass
    if getroffen:
        print(f"[alerts] {getroffen} alte Mengenalarme geschlossen: "
              f"Berechnung korrigiert", flush=True)
    return getroffen
