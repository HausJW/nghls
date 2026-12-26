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
from datetime import datetime, timedelta, timezone

from opensearchpy import OpenSearch

import reife
import risk

client: OpenSearch = None
ALERT_INDEX = "ndr-alerts"
BASELINE_INDEX = "ndr-baseline"

SOFORT_GEWICHT = 35
RUHEZEIT_H = 6


def _jetzt():
    return datetime.now(timezone.utc)


def _letzter_alarm(asset_id, stunden=24):
    """Wann gab es zuletzt einen Alarm fuer dieses Asset?"""
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        r = client.search(index=ALERT_INDEX, body={
            "size": 1,
            "query": {"bool": {"must": [
                {"term": {"asset_id.keyword": asset_id}},
                {"range": {"@timestamp": {"gte": seit}}},
            ]}},
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "risk_score"],
        })
        hits = r["hits"]["hits"]
        if not hits:
            return None
        ts = hits[0]["_source"].get("@timestamp")
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def _asset_ip(asset):
    """-Auflage 1: die Liste braucht eine IP, sonst findet sie den Alarm nicht.


    `asset_id` ist meistens schon die IP; bei Gerätenamen wird im Asset-Index
    nachgesehen.
    """
    import ipaddress
    try:
        ipaddress.ip_address(str(asset))
        return str(asset)
    except Exception:
        pass
    # `term` auf das ip-Feld mit einem Nicht-IP-Wert lässt die GANZE Query
    # scheitern ("not an IP string literal") - deshalb ohne ip-Klausel suchen.
    try:
        r = client.search(index="ndr-assets", body={
            "size": 1,
            "query": {"bool": {
                "should": [{"term": {"asset_key": asset}},
                           {"term": {"hostname": asset}},
                           {"term": {"hostname": str(asset).lower()}}],
                "minimum_should_match": 1}},
            "_source": ["ip"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"].get("ip") if hits else None
    except Exception:
        return None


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
    """-Auflage 1: welcher Befund hat den Alarm ausgelöst."""

    try:
        r = client.search(index="ndr-findings", body={
            "size": 50, "query": {"term": {"asset_id": asset}},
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
            "size": 1, "sort": [{"weight": "desc"}],
            "query": {"term": {"asset_id": asset}},
            "_source": ["rule_id", "indicator", "weight"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


_SOFORT_CACHE = {}


def _sofort_regeln():
    """: Regeln, die ohne Reifepruefung und ohne Ruhezeit alarmieren."""

    if "ids" in _SOFORT_CACHE:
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
            if wert is True or str(wert).strip().lower() in ("true", "ja", "1"):
                if regel.get("id"):
                    ids.add(regel.get("id"))
    except Exception as e:
        print(f"[sofort] Regeln nicht lesbar: {str(e)[:80]}", flush=True)
    _SOFORT_CACHE["ids"] = ids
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
            "size": 1, "sort": [{"weight": "desc"}],
            "query": {"bool": {"must": [
                {"term": {"asset_id": asset}},
                {"terms": {"rule_id": sorted(ids)}},
            ]}},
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


def _schreibe_alarm(konto, findings_texte, sofort=False):
    """Ein Alarm-Dokument nach Datenmodell §3."""
    asset = konto.get("asset_id")
    jetzt = _jetzt()
    contributors = konto.get("top_contributors") or []
    rules_ids = [c.get("rule_id") for c in contributors if c.get("rule_id")]

    # Regel und Titel muessen aus DERSELBEN Quelle stammen. Vorher kam der
    # Titel aus `findings_texte[0]`, die Regel aber aus dem schwersten Befund -
    # dadurch stand bei `known_vulnerable` der Satz von `new_internal_peer`.
    top = _top_finding(asset) or {}
    quelle = None
    if findings_texte:
        erstes = findings_texte[0] or {}
        if erstes.get("rule_id"):
            quelle = erstes
    if quelle is None and top.get("rule_id"):
        quelle = top

    satz = (quelle or {}).get("text")
    if not satz and contributors:
        satz = contributors[0].get("text")
    titel = f"{asset}: {satz or 'Auffaelligkeiten'}"[:180]

    text = (f"{konto.get('points')} Punkte (Schwelle {konto.get('threshold')} "
            f"fuer {konto.get('level')}). ")
    if rules_ids:
        text += "Auslöser: " + ", ".join(rules_ids[:5]) + "."
    if sofort:
        text += " Sofortalarm wegen eines einzelnen Ereignisses mit hohem Gewicht."

    doc = {
        "@timestamp": jetzt.isoformat(),
        "asset_id": asset,
        "asset_ip": _asset_ip(asset),
        "finding_ids": _finding_ids(asset),
        # Regel und Indikator zusätzlich ins Alarm-Dokument: nur damit trifft
        # eine Unterdrückung „Regel + Asset + Indikator" (A-188) und die
        # Whitelist-Pflege aus erkennt den Alarm.

        "rule": ((quelle or {}).get("rule_id")
                 or (rules_ids[0] if rules_ids else None)),
        "indicator": ((quelle or {}).get("indicator")
                      or top.get("indicator")),
        "domain": ((quelle or {}).get("indicator")
                   or top.get("indicator")),
        "risk_score": konto.get("points"),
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
        },
    }
    try:
        client.index(index=ALERT_INDEX, body=doc, refresh=True)
        return doc
    except Exception as e:
        print(f"[alerts] {asset}: {str(e)[:100]}", flush=True)
        return None


def _neue_geraete(stunden=24):
    """: Ein neues Gerät ist eine Meldung, kein Fall.


    Die Regel `new_asset` schreibt Funde; daraus wird hier ein Alarm der
    Stufe `info` - einer je Gerät und 24 h. Er geht NICHT in die
    Risikosumme ein (`risk.py` lässt die Regel aus) und öffnet keinen Fall
    (`cases.py` filtert ihn).
    """
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        r = client.search(index="ndr-findings", body={
            "size": 500, "sort": [{"ts": "desc"}],
            "query": {"bool": {"must": [
                {"term": {"rule_id": "new_asset"}},
                {"range": {"ts": {"gte": seit}}},
            ]}},
            "_source": ["finding_id", "asset_id", "text", "indicator", "ts"]})
    except Exception:
        return 0

    neueste = {}
    for h in r["hits"]["hits"]:
        q = h["_source"]
        aid = q.get("asset_id")
        if aid and aid not in neueste:
            neueste[aid] = q

    geschrieben = 0
    for aid, f in neueste.items():
        if _alarm_zu_regel(aid, "new_asset"):
            continue
        satz = str(f.get("text") or f"{aid}: neues Gerät")
        doc = {
            "@timestamp": _jetzt().isoformat(),
            "asset_id": aid,
            "asset_ip": _asset_ip(aid),
            "finding_ids": [f.get("finding_id")],
            "rule": "new_asset",
            "rule_ids": ["new_asset"],
            "indicator": f.get("indicator"),
            "domain": None,
            # Kein Risikobeitrag: der Alarm ist eine Meldung, keine Wertung.
            "risk_score": 0,
            "severity": "info",
            "level": "info",
            "role": None,
            "title": satz[:180],
            "text": satz,
            "status": "open",
            "source": "new_asset",
            # die Alarmlisten sortieren nach `last_seen`. Ohne die

            # beiden Felder stand der neue Alarm nirgends oben.
            "first_seen": f.get("ts") or _jetzt().isoformat(),
            "last_seen": _jetzt().isoformat(),
            "evidence": {"finding_id": f.get("finding_id"),
                         "text": satz},
        }
        try:
            client.index(index=ALERT_INDEX, body=doc, refresh=True)
            geschrieben += 1
        except Exception as e:
            print(f"[alerts] new_asset {aid}: {str(e)[:100]}", flush=True)
    return geschrieben


def ableiten(konten=None):
    """Aus Konten und Findings Alarme ableiten.

    Gibt zurueck: {"alarme": n, "ruhezeit": n, "sofort": n}
    """
    from datetime import datetime as _dt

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
                "query": {"bool": {"must": [
                    {"term": {"asset_id": aid}},
                    {"range": {"weight": {"gte": SOFORT_GEWICHT}}},
                ]}},
            })
            schwer = r["hits"]["total"]["value"] > 0
        except Exception:
            pass

        if not (schwelle_erreicht or schwer):
            continue

        letzter = _letzter_alarm(aid)
        if (letzter and not sofort_fund
                and (_jetzt() - letzter) < timedelta(hours=RUHEZEIT_H)):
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

    print(f"[alerts] {geschrieben} Alarme abgeleitet "
          f"({ruhe} in Ruhezeit, {sofort} Sofortalarm, "
          f"{lernphase} Geräte in der Lernphase, "
          f"{neu_geraete} neue Geräte)", flush=True)
    return {"alarme": geschrieben, "ruhezeit": ruhe, "sofort": sofort,
            "lernphase": lernphase, "neue_geraete": neu_geraete}
