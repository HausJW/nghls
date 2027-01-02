"""
nghls - Assistent


Ein Feld für Fragen wie „Was hat 192.0.2.199 heute Nacht gemacht?" - beantwortet
aus den Daten dieses Systems, **mit Beleg**. Der Assistent liest nur.

Zwei Wege, ein Antwortformat:

  * **Modell** (Ollama, `ASSISTANT_BASE_URL`): das Modell wählt Werkzeug und
    Parameter aus den acht festen Werkzeugen, niemals eine Abfrage. Höchstens drei
    Aufrufe je Frage, 60 Sekunden Zeitlimit. Ein Cloud-Modell (`:cloud`) wird
    abgelehnt, solange `ASSISTANT_ALLOW_CLOUD` nicht `true` ist.
  * **Regelmodus**: ohne Modell werden dieselben Werkzeuge fest zugeordnet. Das
    ist der Standard, solange auf dem Ollama-Host kein lokales Chat-Modell liegt -
    und der Weg, auf dem das Abnahmekriterium „ohne Cloud" erfüllt wird.

Jede Antwort endet mit **Belegen** und **Datenlage**. Fehlt eine Quelle, steht das
dort - nicht als Vermutung im Text.
"""
import ipaddress
import json
import re
import socket
import time
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

import settings
import profiles
import i18n

router = APIRouter()

client = None
templates = None
TZ = None

ASSET_INDEX = "ndr-assets"
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"
SYSLOG_INDEX = "ndr-syslog"
ALERT_INDEX = "ndr-alerts"
FINDING_INDEX = "ndr-findings"
HOST_INDEX = "ndr-host"

MAX_AUFRUFE = 3
ZEITLIMIT_S = 60
MAX_ERGEBNISSE = 10

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_STUNDEN_RE = re.compile(r"letzte[n]?\s+(\d{1,3})\s*(stunden|h|tage|d)\b", re.I)

# MAC-Adressen zuerst erkennen - Doppelpunkt, Bindestrich oder

# Punkt. Ohne eigenen Ausdruck blieb von "aa:bb:cc:dd:ee:1b" nur "0c".
_MAC_RE = re.compile(
    r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"
    r"|[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}"
    r"|[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2})\b")

# Ziel aus "Warum dieser Alarm? <ziel>". MAC-Adressen tragen Doppelpunkte -
# ohne sie im Zeichensatz blieb von "aa:bb:cc:dd:ee:1b" nur "0c" uebrig, und
# der Assistent fand keinen Alarm, obwohl er der neueste war.
_ALARM_ZIEL_RE = re.compile(
    r"alarm[^A-Za-z0-9]+([A-Za-z0-9][A-Za-z0-9._:-]*)", re.I)


def _alarm_ziel(frage):
    m = _ALARM_ZIEL_RE.search(str(frage or ""))
    return m.group(1) if m else None


def _mac_normal(wert):
    """MAC in die gespeicherte Form: klein, sechs Paare mit Doppelpunkt."""
    roh = re.sub(r"[^0-9A-Fa-f]", "", str(wert or ""))
    if len(roh) == 12:
        return ":".join(roh[i:i + 2] for i in range(0, 12, 2)).lower()
    return str(wert or "").strip().lower()

_VERLAUF = {}          # sitzung -> [ {frage, antwort, ts, modus} ]
VERLAUF_MAX = 10


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


# ---------- Zeit ----------

def _jetzt():
    return datetime.now(TZ)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def fenster(frage):
    jetzt = _jetzt()
    f = (frage or "").lower()
    m = _STUNDEN_RE.search(f)
    if m:
        n = int(m.group(1))
        delta = timedelta(hours=n) if m.group(2).lower() in ("stunden", "h") else timedelta(days=n)
        return jetzt - delta, jetzt, f"letzte {n} {m.group(2)}"
    if "gestern" in f:
        start = (jetzt - timedelta(days=1)).replace(hour=0, minute=0, second=0,
                                                    microsecond=0)
        return start, start + timedelta(days=1), "gestern"
    if "heute" in f:
        return jetzt.replace(hour=0, minute=0, second=0, microsecond=0), jetzt, "heute"
    if "nacht" in f:
        return jetzt - timedelta(hours=24), jetzt, "letzte Nacht"
    return jetzt - timedelta(hours=24), jetzt, "letzte 24 Stunden"


def _stunden(frage, standard=24):
    start, ende, _ = fenster(frage)
    return max(1, int((ende - start).total_seconds() // 3600))


def _zahl(n):
    return f"{int(n):,}".replace(",", ".")


def _suche(index, body):
    return client.search(index=index, body=body)


# ---------- Die acht Werkzeuge ----------
# Jedes gibt (daten, beleg) zurück. Der Beleg entsteht hier, nicht im Modell.

def _beleg(werkzeug, parameter, abfrage, ergebnis):
    return {"werkzeug": werkzeug, "parameter": parameter,
            "abfrage": abfrage, "ergebnis": ergebnis}


def asset_overview(ip):
    body = {"size": 1, "query": {"term": {"ip": ip}},
            "_source": ["ip", "hostname", "role", "network", "vendor", "mac"]}
    be = _beleg("asset_overview", {"ip": ip},
                f"GET /{ASSET_INDEX}/_search term ip={ip}", "")
    try:
        hits = _suche(ASSET_INDEX, body)["hits"]["hits"]
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return None, be
    if not hits:
        be["ergebnis"] = "kein Asset"
        return None, be
    a = hits[0]["_source"]
    daten = dict(a)
    try:
        import risk
        daten["risk"] = risk.hole(ip)
    except Exception:
        daten["risk"] = None
    be["ergebnis"] = f"{a.get('hostname') or ip} ({a.get('role') or '?'})"
    return daten, be


def domains_of_asset(ip, stunden=24):
    start, ende = _jetzt() - timedelta(hours=stunden), _jetzt()
    body = {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [
                {"term": {"client_ip": ip}},
                {"range": {"@timestamp": {"gte": _iso(start), "lte": _iso(ende)}}}]}},
            "aggs": {"d": {"terms": {"field": "domain", "size": MAX_ERGEBNISSE}},
                     "blockiert": {"filter": {"term": {"blocked": True}}},
                     "von": {"min": {"field": "@timestamp"}},
                     "bis": {"max": {"field": "@timestamp"}}}}
    be = _beleg("domains_of_asset", {"ip": ip, "stunden": stunden},
                f"POST /{DNS_INDEX}/_search terms domain, client_ip={ip}", "")
    try:
        r = _suche(DNS_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gesamt": 0, "domains": [], "blockiert": 0}, be
    a = r["aggregations"]
    out = {"gesamt": r["hits"]["total"]["value"],
           "blockiert": a["blockiert"]["doc_count"],
           "domains": [{"domain": b["key"], "count": b["doc_count"]}
                       for b in a["d"]["buckets"]],
           "von": a["von"].get("value_as_string"), "bis": a["bis"].get("value_as_string")}
    be["ergebnis"] = f"{_zahl(out['gesamt'])} Abfragen, {len(out['domains'])} Domains"
    return out, be


def flows_of_asset(ip, stunden=24, peer=None):
    start, ende = _jetzt() - timedelta(hours=stunden), _jetzt()
    must = [{"range": {"@timestamp": {"gte": _iso(start), "lte": _iso(ende)}}}]
    if peer:
        must.append({"bool": {"should": [
            {"bool": {"must": [{"term": {"src_ip": ip}}, {"term": {"dst_ip": peer}}]}},
            {"bool": {"must": [{"term": {"src_ip": peer}}, {"term": {"dst_ip": ip}}]}}],
            "minimum_should_match": 1}})
    else:
        must.append({"bool": {"should": [{"term": {"src_ip": ip}},
                                         {"term": {"dst_ip": ip}}],
                              "minimum_should_match": 1}})
    must.append(profiles._flow_dedup_filter())
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": must}},
            "aggs": {"peers": {"terms": {"field": "dst_ip", "size": MAX_ERGEBNISSE},
                               "aggs": {"bytes": {"sum": {"field": "bytes"}}}},
                     "ports": {"terms": {"field": "dst_port", "size": MAX_ERGEBNISSE}},
                     "bytes": {"sum": {"field": "bytes"}}}}
    be = _beleg("flows_of_asset", {"ip": ip, "stunden": stunden, "peer": peer},
                f"POST /{FLOW_INDEX}/_search src/dst_ip={ip}", "")
    try:
        r = _suche(FLOW_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gesamt": 0, "peers": [], "ports": [], "bytes": 0}, be
    a = r["aggregations"]
    out = {"gesamt": r["hits"]["total"]["value"],
           "bytes": int(a["bytes"]["value"] or 0),
           "peers": [{"ip": b["key"], "count": b["doc_count"],
                      "bytes": int(b["bytes"]["value"] or 0)} for b in a["peers"]["buckets"]],
           "ports": [{"port": b["key"], "count": b["doc_count"]} for b in a["ports"]["buckets"]]}
    be["ergebnis"] = f"{_zahl(out['gesamt'])} Flüsse, {_zahl(out['bytes'])} Bytes"
    return out, be


def findings_of_asset(ip, regel=None):
    must = [{"term": {"asset_id": ip}}]
    if regel:
        must.append({"term": {"rule_id": regel}})
    body = {"size": MAX_ERGEBNISSE, "sort": [{"ts": "desc"}],
            "query": {"bool": {"filter": must}},
            "_source": ["rule_id", "weight", "indicator", "text", "ts", "mitre"]}
    be = _beleg("findings_of_asset", {"ip": ip, "regel": regel},
                f"POST /{FINDING_INDEX}/_search asset_id={ip}", "")
    try:
        r = _suche(FINDING_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return [], be
    out = [h["_source"] for h in r["hits"]["hits"]]
    be["ergebnis"] = f"{len(out)} Ereignisse"
    return out, be


def _parse_dt(wert):
    """ISO-Datum oder -Zeit; ein Tagesdatum wird auf 00:00 Ortszeit gelegt."""
    if isinstance(wert, datetime):
        return wert if wert.tzinfo else wert.replace(tzinfo=TZ)
    t = str(wert).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(t)
    except Exception:
        dt = datetime.strptime(t[:10], "%Y-%m-%d")
    return dt if dt.tzinfo else dt.replace(tzinfo=TZ)


def alerts_between(von=None, bis=None):
    """C-7: Ohne Zeitraum gelten die letzten 24 Stunden - nicht das Modell.

    Ein unlesbares oder unplausibles Datum (Zukunft, älter als 30 Tage) wird
    ersetzt; der Grund steht im Beleg.
    """
    jetzt = _jetzt()
    start, ende = jetzt - timedelta(hours=24), jetzt
    korrigiert = None
    if von is None or bis is None:
        korrigiert = "kein Zeitraum angegeben - letzte 24 Stunden"
    else:
        try:
            start, ende = _parse_dt(von), _parse_dt(bis)
            if ende < start:
                start, ende = ende, start
        except Exception:
            start, ende = jetzt - timedelta(hours=24), jetzt
            korrigiert = "unlesbares Datum - letzte 24 Stunden"
    if start < jetzt - timedelta(days=30) or ende > jetzt + timedelta(minutes=5):
        start, ende = jetzt - timedelta(hours=24), jetzt
        korrigiert = "Zeitraum ausserhalb der Datenlage - letzte 24 Stunden"
    body = {"size": MAX_ERGEBNISSE, "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}],
            "query": {"range": {"@timestamp": {"gte": _iso(start), "lte": _iso(ende)}}},
            "_source": ["@timestamp", "asset_ip", "asset_name", "domain", "indicator",
                        "rule", "rule_ids", "risk_score", "score", "severity", "status"]}
    be = _beleg("alerts_between", {"von": _iso(start), "bis": _iso(ende)},
                f"POST /{ALERT_INDEX}/_search range @timestamp", "")
    try:
        r = _suche(ALERT_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gesamt": 0, "alarme": []}, be
    out = {"gesamt": r["hits"]["total"]["value"],
           "alarme": [h["_source"] for h in r["hits"]["hits"]]}
    be["ergebnis"] = f"{_zahl(out['gesamt'])} Alarme"
    if korrigiert:
        be["ergebnis"] += f" ({korrigiert})"
    return out, be
def _bewerte(flach, ereignisse):
    """Einschaetzung aus dem Beleg rechnen, nicht erraten lassen.

    : Das Modell hat wiederholt "keine abschliessende Bewertung"

    geantwortet, obwohl der Beleg die Antwort enthielt. Deshalb wird das
    Urteil hier aus harten Merkmalen gebildet und mitgeliefert.
    """
    gruende, gut, schlecht = [], 0, 0
    schreibbar = ("\\appdata\\", "\\temp\\", "\\downloads\\",
                  "\\programdata\\", "\\users\\public\\")
    dienste = ("svchost.exe", "services.exe", "wininit.exe", "lsass.exe")
    buero = ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe",
             "acrord32.exe", "chrome.exe", "firefox.exe", "msedge.exe")
    for e in ereignisse:
        beleg = e.get("beleg") if isinstance(e.get("beleg"), dict) else {}
        prozess = str(beleg.get("process") or beleg.get("prozess") or "").lower()
        cmd = str(beleg.get("command_line") or "").lower()
        eltern = str(e.get("elternprozess") or "").lower()
        nutzer = str(beleg.get("user") or "").lower()
        if any(t in prozess for t in schreibbar):
            gut += 1
            schlecht += 3
            gruende.append("Programm liegt in einem beschreibbaren Ordner (%s)."
                           % (prozess.split("\\")[-1] or prozess))
        if eltern.endswith(dienste):
            gut += 3
            gruende.append("Elternprozess ist ein Windows-Dienst (%s)."
                           % (eltern.split("\\")[-1] or eltern))
        if eltern.endswith(buero):
            schlecht += 2
            gruende.append("Elternprozess ist ein Buero-/Browserprogramm (%s)"
                           " - typisches Muster fuer Ausnutzung."
                           % (eltern.split("\\")[-1] or eltern))
        if nutzer.endswith("$"):
            gut += 2
            gruende.append("Laeuft unter einem Maschinenkonto, also als Dienst.")
        if any(t in cmd for t in ("-enc", "frombase64string", "downloadstring",
                                  "invoke-expression", " -w hidden", "iex ")):
            schlecht += 2
            gruende.append("Kommandozeile enthaelt verschleierte Bestandteile"
                           " (Base64/Download/verstecktes Fenster).")
        if "rundll32" in prozess and ".dll" in cmd and any(t in cmd for t in schreibbar):
            schlecht += 3
            gruende.append("rundll32 laedt eine DLL aus einem beschreibbaren Ordner.")
    if not ereignisse:
        return {"urteil": "Unklar",
                "begruendung": ["Kein Ereignis im Alarm hinterlegt."],
                "schritt": "Alarm von Hand oeffnen und Beleg pruefen."}
    if schlecht >= 3:
        return {"urteil": "Wahrscheinlich echt",
                "begruendung": gruende,
                "schritt": "Rechner pruefen: Prozessbaum, Autostart, "
                           "Netzverbindungen; Probe entnehmen."}
    if schlecht >= 2:
        return {"urteil": "Pruefen", "begruendung": gruende,
                "schritt": "Elternprozess und Dateiherkunft ansehen, dann entscheiden."}
    if gut >= 3:
        return {"urteil": "Fehlalarm", "begruendung": gruende,
                "schritt": "Als Fehlalarm schliessen - Windows-Systemtask "
                           "unter Dienstkonto."}
    return {"urteil": "Pruefen", "begruendung": gruende or ["Keine Auffaelligkeiten im Beleg."],
            "schritt": "Beleg gegen die Regel pruefen; bei erwartetem Verhalten schliessen."}


def _roh_ereignis(asset, ts, process, tz=None):
    """Rohereignis zum Alarm nachschlagen (Elternprozess, PID, Benutzer).

    : Der Alarm-Beleg enthaelt keinen Elternprozess. Genau der steht im

    Rohereignis (ndr-host) und entscheidet zwischen Windows-Wartung und
    Missbrauch. Ohne diese Anreicherung kann der Assistent nicht bewerten.
    """
    if not asset or not ts or client is None:
        return None
    try:
        from datetime import datetime, timedelta
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        von = (t - timedelta(minutes=10)).isoformat()
        bis = (t + timedelta(minutes=10)).isoformat()
        pfad = str(process or "")
        filter_ = [{"term": {"asset_id": str(asset)}},
                   {"range": {"@timestamp": {"gte": von, "lte": bis}}}]
        if "\\" in pfad:
            filter_.append({"term": {"process": pfad}})
        elif pfad:
            filter_.append({"match_phrase": {"command_line": pfad}})
        koerper = {"size": 5, "sort": [{"@timestamp": "desc"}],
                   "_source": ["@timestamp", "user", "process", "command_line",
                               "parent_process", "ppid", "pid", "action"],
                   "query": {"bool": {"filter": filter_}}}
        r = client.search(index=HOST_INDEX, body=koerper)
        for h in r["hits"]["hits"]:
            s = h["_source"]
            if s.get("parent_process"):
                return {k: s.get(k) for k in
                        ("@timestamp", "parent_process", "ppid", "pid",
                         "user", "process", "command_line") if s.get(k)}
        return None
    except Exception:
        return None


def alarm_by_key(key):
    """Ein Alarm aus der Alarmliste, mit Ereignissen und Geraeten.

    : Alarme entstehen live aus den Regel-Treffern; sie liegen nicht als

    Dokument mit dieser ID im Index. Deshalb wird hier dieselbe Liste gebaut,
    die der Nutzer auf dem Schirm hat, und der Alarm darin gesucht.
    """
    schluessel = str(key or "").strip()
    be = _beleg("alarm_by_key", {"key": schluessel},
                "cases.build_cases() -> Alarm per key", "")
    if not schluessel:
        be["ergebnis"] = "kein Schluessel"
        return {"gefunden": False, "grund": "kein Schluessel uebergeben"}, be
    try:
        import cases
        daten = cases.build_cases()
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gefunden": False, "grund": str(e)[:120]}, be
    liste = daten.get("cases") or []
    treffer = None
    for a in liste:
        if a.get("key") == schluessel or a.get("rule_id") == schluessel.strip("|"):
            treffer = a
            break
    if treffer is None:
        be["ergebnis"] = f"kein Alarm {schluessel} in {len(liste)} Alarmen"
        return {"gefunden": False,
                "grund": f"Kein offener Alarm mit dieser Kennung (geprueft: {len(liste)}).",
                "vorhanden": [a.get("key") for a in liste[:15]]}, be
    ereignisse = []
    for e in (treffer.get("alerts") or [])[:20]:
        zeile = {k: e.get(k) for k in
                 ("@timestamp", "asset_ip", "asset_name", "rule", "severity",
                  "score", "first_seen", "last_seen", "time_display",
                  "occurrences", "gesamt") if e.get(k) not in (None, "")}
        # Der Beleg steckt als JSON-String im Feld "evidence" - genau

        # das braucht der Assistent, um "warum" zu beantworten.
        roh = e.get("evidence")
        if isinstance(roh, str) and roh.strip().startswith("{"):
            try:
                import ast as _ast
                zeile["beleg"] = _ast.literal_eval(roh)
            except Exception:
                zeile["beleg"] = roh[:400]
        elif roh:
            zeile["beleg"] = roh
        beleg_dict = zeile.get("beleg") if isinstance(zeile.get("beleg"), dict) else {}
        roh = _roh_ereignis(zeile.get("asset_ip") or treffer.get("asset_ip"),
                            zeile.get("@timestamp") or zeile.get("last_seen")
                            or zeile.get("first_seen"),
                            beleg_dict.get("process") or beleg_dict.get("prozess")
                            or zeile.get("process"))
        if roh:
            zeile["elternprozess"] = roh.get("parent_process")
            zeile["ppid"] = roh.get("ppid")
            zeile["pid"] = roh.get("pid")
        ereignisse.append(zeile)
    flach = {k: treffer.get(k) for k in
             ("key", "rule_id", "rule_name", "ereignis_titel", "ereignis_kurz",
              "family", "severity", "score_max", "count", "asset_count",
              "first_display", "last_display", "geraet_text", "zeit_text",
              "anchor_domain") if treffer.get(k) not in (None, "")}
    if treffer.get("devices"):
        flach["geraete"] = treffer["devices"][:10]
    flach["ereignisse"] = ereignisse
    # Muster aus dem Beleg benennen, damit die Bewertung nicht im

    # "keine abschliessende Aussage" endet. Es ist ein Hinweis, kein Urteil.
    eltern = [str(e.get("elternprozess") or "").lower() for e in ereignisse]
    nutzer = [str((e.get("beleg") or {}).get("user") or "").lower()
              for e in ereignisse if isinstance(e.get("beleg"), dict)]
    hinweise = []
    if any(p.endswith("\\svchost.exe") for p in eltern):
        hinweise.append("Elternprozess ist svchost.exe (Windows-Dienst) - "
                        "spricht fuer einen Systemtask, nicht fuer einen Angriff.")
    if any(p.endswith(("\\winword.exe", "\\excel.exe", "\\outlook.exe",
                       "\\powerpnt.exe")) for p in eltern):
        hinweise.append("Elternprozess ist ein Office-Programm - das ist das "
                        "typische Muster fuer Ausnutzung, genauer pruefen.")
    if nutzer and all(u.endswith("$") for u in nutzer):
        hinweise.append("Ausfuehrender ist ein Maschinenkonto (endet auf $), "
                        "also ein Dienst - kein angemeldeter Benutzer.")
    if hinweise:
        flach["hinweise"] = hinweise
    flach["bewertung"] = _bewerte(flach, ereignisse)
    # alles, was zur Einordnung noetig ist, in EINEM Ergebnis - sonst

    # fragt das Modell nach oder laesst weg, was es nicht selbst geholt hat.
    try:
        regel, _ = explain_rule(str(treffer.get("rule") or treffer.get("rule_id") or ""))
        if regel:
            flach["regel"] = {k: regel.get(k) for k in
                              ("title", "level", "text", "mitre", "query")
                              if regel.get(k) and str(regel.get(k)).strip() not in ("", ">-", "|")}
    except Exception:
        pass
    try:
        ip = treffer.get("asset_ip") or (ereignisse[0].get("asset_ip") if ereignisse else "")
        if ip:
            andere, be2 = alarms_of_asset(ip, 168)
            if isinstance(andere, dict) and andere.get("gesamt") is not None:
                flach["weitere_alarme_7d"] = andere.get("gesamt")
    except Exception:
        pass
    be["ergebnis"] = (f"Alarm {treffer.get('rule_name')} auf "
                      f"{treffer.get('geraet_text')} mit {len(ereignisse)} Ereignissen")
    return {"gefunden": True, "alarm": flach}, be


def alarm_detail(alarm_id):
    """Ein einzelner Alarm mit Belegen - der Weg, einen konkreten Alarm zu erklaeren.

    : alerts_between liefert nur die letzten N Alarme ohne Belege; damit

    laesst sich ein alter Alarm nicht beurteilen. Hier kommt der gespeicherte
    Alarm samt Zeitraum, Regel und Rohbelegen.
    """
    if not alarm_id:
        return {"gefunden": False, "grund": "keine Alarm-ID uebergeben"}, \
            _beleg("alarm_detail", {}, "detector.build_alert_detail", "")
    be = _beleg("alarm_detail", {"alarm_id": alarm_id},
                "GET /ndr-alerts/_doc/<id> + Belege", "")
    try:
        import detector
        d = detector.build_alert_detail(str(alarm_id))
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gefunden": False, "grund": str(e)[:120]}, be
    if not d:
        be["ergebnis"] = "nicht gefunden"
        return {"gefunden": False,
                "grund": "Die Alarm-ID existiert nicht (mehr)."}, be
    d = dict(d)
    a = d.get("alert") if isinstance(d.get("alert"), dict) else d
    flach = {k: a.get(k) for k in ("rule", "rule_ids", "asset_ip", "asset_name",
                                   "severity", "score", "status", "domain",
                                   "first_seen", "last_seen", "count",
                                   "mitre", "tags") if a.get(k) not in (None, "")}
    for k in ("evidence", "occurrences", "warum", "other_domains", "timeline"):
        if d.get(k):
            flach[k] = d[k]
    be["ergebnis"] = "Alarm geladen: " + str(flach.get("rule") or alarm_id)
    return {"gefunden": True, "alarm": flach}, be


def alarms_of_asset(ip, stunden=24):
    """Alarme eines Geraets - Grundlage fuer die Frage "warum dieser Alarm".

    : Der Assistent soll einen Alarm beurteilen koennen, ohne dass der

    Nutzer die Felder abtippt. Liefert Regel, Stufe, Score und Zeit.
    """
    jetzt = _jetzt()
    try:
        stunden = max(1, min(int(stunden), 720))
    except (TypeError, ValueError):
        stunden = 24
    start = jetzt - timedelta(hours=stunden)
    body = {"size": 25, "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": [
                {"term": {"asset_ip": str(ip)}},
                {"range": {"@timestamp": {"gte": _iso(start)}}}]}},
            "_source": ["@timestamp", "asset_ip", "asset_name", "rule",
                        "rule_ids", "severity", "score", "risk_score",
                        "status", "domain", "indicator"]}
    be = _beleg("alarms_of_asset", {"ip": ip, "stunden": stunden},
                f"POST /{ALERT_INDEX}/_search term asset_ip", "")
    try:
        r = _suche(ALERT_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gesamt": 0, "alarme": []}, be
    out = {"gesamt": r["hits"]["total"]["value"],
           "alarme": [h["_source"] for h in r["hits"]["hits"]]}
    be["ergebnis"] = f"{_zahl(out['gesamt'])} Alarme fuer {ip}"
    return out, be


def syslog_search(text, stunden=24, source_kind=None):
    start, ende = _jetzt() - timedelta(hours=stunden), _jetzt()
    must = [{"range": {"@timestamp": {"gte": _iso(start), "lte": _iso(ende)}}},
            {"match_phrase": {"message": text}}]
    if source_kind:
        must.append({"term": {"source_kind": source_kind}})
    body = {"size": MAX_ERGEBNISSE, "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": must}},
            "_source": ["@timestamp", "device", "source_ip", "message", "source_kind"]}
    be = _beleg("syslog_search", {"text": text, "stunden": stunden},
                f"POST /{SYSLOG_INDEX}/_search match_phrase message={text}", "")
    try:
        r = _suche(SYSLOG_INDEX, body)
    except Exception as e:
        be["ergebnis"] = f"Fehler: {str(e)[:60]}"
        return {"gesamt": 0, "zeilen": []}, be
    out = {"gesamt": r["hits"]["total"]["value"],
           "zeilen": [h["_source"] for h in r["hits"]["hits"]]}
    be["ergebnis"] = f"{_zahl(out['gesamt'])} Zeilen"
    return out, be


def news_context(thema, hits=5):
    """Hacker News als Einordnung - nie als Beleg (C-8).

    Überschriften dürfen im Antworttext stehen, nicht im Belegblock. Fällt die
    Schnittstelle aus, antwortet der Assistent ohne sie.
    """
    be = _beleg("news_context", {"thema": thema, "hits": hits},
                "GET https://hn.algolia.com/api/v1/search?tags=story", "")
    try:
        import requests
        r = requests.get("https://hn.algolia.com/api/v1/search",
                         params={"query": thema, "tags": "story", "hitsPerPage": hits},
                         timeout=5)
        if r.status_code != 200:
            be["ergebnis"] = f"nicht erreichbar (HTTP {r.status_code})"
            return [], be
        treffer = [{"titel": h.get("title"), "punkte": h.get("points"),
                    "url": h.get("url")} for h in r.json().get("hits", [])]
        be["ergebnis"] = f"{len(treffer)} Überschriften (Kontext, kein Beleg)"
        return treffer, be
    except Exception as e:
        be["ergebnis"] = f"nicht erreichbar ({str(e)[:40]})"
        return [], be


def explain_rule(regel_id):
    import rules
    r = rules.finde(regel_id)
    be = _beleg("explain_rule", {"regel_id": regel_id},
                f"rules/*.yaml id={regel_id}", "")
    if not r:
        be["ergebnis"] = "nicht gefunden"
        return None, be
    be["ergebnis"] = f"{r.get('title')} (Gewicht {r.get('weight')})"
    return r, be


def sources_overview():
    be = _beleg("sources_overview", {}, "GET /<index>/_search aggs min/max @timestamp", "")
    out = {}
    for key, index in (("dns", DNS_INDEX), ("flow", FLOW_INDEX), ("syslog", SYSLOG_INDEX)):
        try:
            r = _suche(index, {"size": 0, "track_total_hits": True,
                               "aggs": {"von": {"min": {"field": "@timestamp"}},
                                        "bis": {"max": {"field": "@timestamp"}}}})
            out[key] = {"gesamt": r["hits"]["total"]["value"],
                        "von": r["aggregations"]["von"].get("value_as_string"),
                        "bis": r["aggregations"]["bis"].get("value_as_string")}
        except Exception:
            out[key] = {"gesamt": 0, "von": None, "bis": None}
    be["ergebnis"] = ", ".join(f"{k}: {_zahl(v['gesamt'])}" for k, v in out.items())
    return out, be




# ---------- : Regeln aus dem Gespraech ----------


_VORSCHLAEGE = {}
VORSCHLAG_TTL = 1800


def regel_vorschlagen(name, quelle, feld, wert, op="gleich",
                      gruppe="client_mac", schwelle=1, fenster_min=10,
                      ruhe_min=60, severity="medium"):
    """Regel bauen, aber nicht speichern: erst Trockenlauf ueber 7 Tage.

    Der Assistent bekommt nur eine Vorschlag-ID zurueck. Gespeichert wird
    ausschliesslich ueber `regel_anlegen(id)` - und diese ID steht im Chat,
    also vor dem Nutzer. Kein Schreiben ohne sichtbaren Trockenlauf.
    """
    import time as _t
    import uuid
    import eigene_regeln as R
    parameter = {"name": name, "quelle": quelle, "feld": feld, "wert": wert,
                 "op": op, "gruppe": gruppe, "schwelle": schwelle,
                 "fenster_min": fenster_min, "ruhe_min": ruhe_min,
                 "severity": severity}
    be = _beleg("regel_vorschlagen", parameter,
                "eigene_regeln.trockenlauf(quelle, feld, wert, op, gruppe, fenster)",
                "")
    try:
        lauf = R.trockenlauf(quelle, feld, wert, op, gruppe,
                             max(int(fenster_min) * 60, 60))
    except Exception as e:
        be["ergebnis"] = "Trockenlauf nicht moeglich"
        return {"ok": False, "fehler": str(e)[:140]}, be
    if not lauf.get("ok"):
        be["ergebnis"] = "Trockenlauf nicht moeglich"
        return {"ok": False, "fehler": lauf.get("fehler")}, be
    if lauf.get("ohne_daten"):
        be["ergebnis"] = "Keine Logdaten in 7 Tagen"
        return {"ok": False,
                "fehler": (f"Nur {lauf.get('datenlage')} Logzeilen in 7 Tagen - "
                           "dieser Trockenlauf sagt nichts aus. Erst Datenzufuhr "
                           "pruefen, dann Regel bauen.")}, be
    vid = uuid.uuid4().hex[:8]
    _VORSCHLAEGE[vid] = {"zeit": _t.time(), "parameter": parameter}
    be["ergebnis"] = (f"{lauf.get('treffer')} Treffer, {lauf.get('gruppen')} "
                      f"Gruppen, Dichte {lauf.get('dichte')} in 7 Tagen")
    return {"ok": True, "vorschlag_id": vid,
            "treffer": lauf.get("treffer"), "gruppen": lauf.get("gruppen"),
            "dichte": lauf.get("dichte"), "fenster_min": fenster_min,
            "schwelle": schwelle,
            "hinweis": "Speichern nur ueber regel_anlegen(vorschlag_id) "
                       "und erst nach Zustimmung des Nutzers."}, be


def regel_anlegen(vorschlag_id):
    """Speichert genau den Vorschlag, den der Nutzer gesehen hat."""
    import time as _t
    import eigene_regeln as R
    v = _VORSCHLAEGE.pop(str(vorschlag_id or ""), None)
    be = _beleg("regel_anlegen", {"vorschlag_id": vorschlag_id},
                "eigene_regeln.speichern(...)", "")
    if not v:
        be["ergebnis"] = "Vorschlag unbekannt oder schon benutzt"
        return {"ok": False, "fehler": "Vorschlag unbekannt oder schon benutzt"}, be
    if _t.time() - v["zeit"] > VORSCHLAG_TTL:
        be["ergebnis"] = "Vorschlag abgelaufen"
        return {"ok": False, "fehler": "Vorschlag abgelaufen (30 Minuten)"}, be
    ok, info = R.speichern(**v["parameter"])
    be["ergebnis"] = info
    return {"ok": ok, "regel": info if ok else None,
            "fehler": None if ok else info}, be



WERKZEUGE = {
    "asset_overview": asset_overview,
    "domains_of_asset": domains_of_asset,
    "flows_of_asset": flows_of_asset,
    "findings_of_asset": findings_of_asset,
    "alerts_between": alerts_between,
    "syslog_search": syslog_search,
    "news_context": news_context,
    "explain_rule": explain_rule,
    "sources_overview": sources_overview,
    "alarms_of_asset": alarms_of_asset,
    "alarm_detail": alarm_detail,
    "alarm_by_key": alarm_by_key,
    "regel_vorschlagen": regel_vorschlagen,
    "regel_anlegen": regel_anlegen,
}


# ---------- Modell ----------

_PRIVAT_CACHE = {}
_PRIVAT_TTL = 300.0


def _privat(base):
    """Liegt die Basis-URL im eigenen Netz? Host wird notfalls aufgelöst."""
    try:
        host = urllib.parse.urlparse(str(base or "")).hostname
    except Exception:
        return False
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        pass
    import time as _time
    jetzt = _time.time()
    _alt = _PRIVAT_CACHE.get(host)
    if _alt and jetzt - _alt[0] < _PRIVAT_TTL:
        return _alt[1]
    try:
        adressen = {i[4][0] for i in socket.getaddrinfo(host, None)}
        if not adressen:
            wert = False
        else:
            wert = all(ipaddress.ip_address(a).is_private
                       or ipaddress.ip_address(a).is_loopback for a in adressen)
    except Exception:
        wert = False
    _PRIVAT_CACHE[host] = (jetzt, wert)
    return wert


def ist_cloud(base):
    """: alles, was nicht im eigenen Netz liegt, gilt als Cloud."""

    if not str(base or "").strip():
        return False
    return not _privat(base)


def kopf():
    """Authorization nur, wenn ein Schlüssel gesetzt ist."""
    key = str(settings.get("ASSISTANT_API_KEY") or "").strip()
    return {"Authorization": f"Bearer {key}"} if key else {}


def modell_status():
    """Was ist eingestellt, was ist da, ist Cloud erlaubt?

    : Eine öffentliche Basis-URL gilt als Cloud - ohne Freigabe wird

    **nicht einmal die Modellliste** geholt.
    """
    base = settings.get("ASSISTANT_BASE_URL") or ""
    name = settings.get("ASSISTANT_MODEL") or ""
    erlaubt = str(settings.get("ASSISTANT_ALLOW_CLOUD", "false")).lower() in (
        "1", "true", "yes", "on")
    cloud = ist_cloud(base)
    verfuegbar = []
    geholt = False
    status_code = None
    if base and not (cloud and not erlaubt):
        try:
            import requests
            r = requests.get(base.rstrip("/") + "/models", timeout=4,
                             headers=kopf())
            geholt = True
            status_code = r.status_code
            if r.status_code == 200:
                verfuegbar = [m.get("id") for m in r.json().get("data", [])]
        except Exception:
            pass
    low = name.lower()
    cloud_modell = cloud or (bool(name) and (":cloud" in low or "-cloud" in low))
    nutzbar = bool(name) and name in verfuegbar and (erlaubt or not cloud_modell)
    grund = None
    if not name:
        grund = i18n.t("assistant.reason.no_model")
    elif status_code in (401, 403):
        grund = i18n.t("assistant.reason.bad_auth")
    elif cloud_modell and not erlaubt:
        # Ein Cloud-Modell ohne Freigabe muss das sagen - auch wenn

        # die Basis-Adresse privat ist ("gemma4:31b-cloud", "-cloud").
        grund = i18n.t("assistant.reason.cloud_missing", name=name)
    elif cloud and not erlaubt:
        grund = i18n.t("assistant.reason.outside")
    elif not geholt:
        grund = i18n.t("assistant.reason.unreachable")
    elif not verfuegbar:
        grund = i18n.t("assistant.reason.no_models")
    elif name not in verfuegbar:
        grund = i18n.t("assistant.reason.not_installed", name=name)
    elif cloud_modell and not erlaubt:
        grund = i18n.t("assistant.reason.cloud_missing", name=name)
    return {"base": base, "modell": name, "cloud_erlaubt": erlaubt,
            "cloud": cloud, "verfuegbar": verfuegbar,
            "nutzbar": nutzbar, "grund": grund}


def _signatur(name):
    return {
        "asset_overview": ["ip"],
        "domains_of_asset": ["ip", "stunden"],
        "flows_of_asset": ["ip", "stunden", "peer?"],
        "findings_of_asset": ["ip", "regel?"],
        "alerts_between": ["von", "bis"],
        "syslog_search": ["text", "stunden", "source_kind?"],
        "news_context": ["thema", "hits?"],
        "explain_rule": ["regel_id"],
        "sources_overview": [],
    }.get(name, [])


def _modell_plan(frage, status):
    """Erster Modellaufruf: welche Werkzeuge mit welchen Parametern?"""
    import requests
    schema = "\n".join(f"- {n}: " + ", ".join(_signatur(n)) for n in WERKZEUGE)
    quellen, _ = sources_overview()
    dl = "; ".join(_datenlage(quellen))
    prompt = (
        f"Heute ist {_jetzt().strftime('%Y-%m-%d')} "
        f"({getattr(TZ, 'key', settings.get("DISPLAY_TZ") or "UTC")}).\n"
        f"Datenlage: {dl}\n"
        "Du planst Werkzeugaufrufe für ein Netzwerk-Monitoring. Antworte NUR mit JSON:\n"
        '{"calls":[{"tool":"...","parameter":{...}}]}\n'
        f"Erlaubte Werkzeuge (höchstens {MAX_AUFRUFE}):\n{schema}\n"
        "Regeln: Erfinde kein Datum. Nennt die Frage keinen Zeitraum, lass von/bis weg. "
        "news_context liefert fremde Überschriften - nur zur Einordnung, nie als Beleg.\n"
        "Regeln: Eine Regel NIEMALS mit regel_anlegen bauen. Erst regel_vorschlagen "
        "(das rechnet den Trockenlauf), Zahlen nennen, Zustimmung abwarten, dann "
        "regel_anlegen mit der Vorschlag-ID. Ohne Zustimmung kein regel_anlegen.\n"
        "Bei Fragen zu EINEM Alarm steht dessen Kennung in der Frage: damit "
        "alarm_by_key aufrufen - das liefert Regel, Geraete, Zeitraum und die "
        "Ereignisse. Nicht auf alerts_between ausweichen, das kennt keine "
        "Ereignisse und keine alten Alarme.\n"
        "Der Regelname ist KEIN Befund. Wenn ein Beleg vorliegt (command_line, "
        "process, user), bewerte den Beleg und sage ausdruecklich, ob er zum "
        "Regelnamen passt. Widerspricht der Beleg dem Namen (z.B. Regel sagt "
        "'ohne Parameter', die Zeile hat aber Parameter), ist genau das die "
        "Antwort - nicht der Name. Keine Rueckfragen an den Nutzer, solange "
        "Daten abrufbar sind.\n"
        "Die Werkzeuge liefern den Beleg - die Bewertung ist DEINE Aufgabe. "
        "Antworte bei Alarmen immer in drei Teilen: (1) Einschaetzung: "
        "Fehlalarm, pruefen oder echt. (2) Begruendung aus dem Beleg: Prozess, "
        "Kommandozeile, Benutzer, Elternprozess, Zeitpunkt. (3) Naechster "
        "Schritt: eine konkrete Handlung. 'Die Daten sagen nichts' ist keine "
        "Antwort, solange ein Beleg vorliegt. Bekannte Windows-Systemprozesse "
        "und Systemkonten (SYSTEM, Rechnername$, Dienste unter System32) sind "
        "normal - benennen, nicht dramatisieren, aber die Restpruefung nennen. "
        "Wenn das Werkzeug 'hinweise' liefert, sind das Fakten aus dem Beleg: "
        "nenne sie und leite daraus die Einschaetzung ab. Eine begruendete "
        "Wahrscheinlichkeit (z.B. 'Fehlalarm, weil ...') ist erlaubt und "
        "erwuenscht; fehlende letzte Gewissheit ist kein Grund, gar nichts zu "
        "sagen. Wenn das Werkzeug 'bewertung' liefert (urteil, begruendung, "
        "schritt), uebernimm sie woertlich als Einschaetzung - sie ist aus dem "
        "Beleg gerechnet - und nenne die Gruende.\n"
        f"Frage: {frage}\n")
    r = requests.post(status["base"].rstrip("/") + "/chat/completions",
                      headers=kopf(), json={
        "model": status["modell"],
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0}, timeout=ZEITLIMIT_S)
    text = r.json()["choices"][0]["message"]["content"]
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else {"calls": []}


def _rufe(name, parameter):
    fn = WERKZEUGE.get(name)
    if fn is None:
        return None, _beleg(name, parameter, "-", "unbekanntes Werkzeug")
    try:
        return fn(**(parameter or {}))
    except TypeError as e:
        return None, _beleg(name, parameter, "-", f"Parameter: {str(e)[:60]}")


# ---------- Antwort bauen ----------

def _datenlage(quellen):
    zeilen = []
    for key, label in (("dns", "DNS"), ("flow", "Flow"), ("syslog", "Syslog")):
        q = quellen.get(key) or {}
        if q.get("gesamt"):
            zeilen.append(f"{label}: {_zahl(q['gesamt'])} Ereignisse, "
                          f"{str(q.get('von'))[:16]} bis {str(q.get('bis'))[:16]}")
        else:
            zeilen.append(f"{label}: keine Daten im Index")
    return zeilen


def _antwort_regeln(frage):
    """Ohne Modell: Absicht erkennen, Werkzeuge rufen, Satz formen."""
    f = (frage or "").strip()
    low = f.lower()
    ip = _IP_RE.search(f)
    ziel = ip.group(1) if ip else None
    belege, saetze = [], []
    start, ende, bez = fenster(f)

    quellen, bq = sources_overview()
    belege.append(bq)

    if "warum" in low and "alarm" in low:
        # Das Ziel kann eine Domain oder ein Hostname sein - `_IP_RE`

        # findet nur Adressen. Ohne Ziel stand `null` im Term-Filter, und
        # OpenSearch antwortete mit 400 ("failed to parse field [should]").
        # MAC zuerst - sie ist eine eigene Kennung und darf nicht

        # als abgeschnittenes Fragment enden. Danach IP, dann der allgemeine
        # Ausdruck (Domain, CVE, Hostname).
        mac = _MAC_RE.search(f)
        bezug = (mac.group(1) if mac
                 else ziel if ziel is not None
                 else _alarm_ziel(f))
        such = _mac_normal(bezug) if mac else bezug
        # `domain` ist keyword (auch Komma-Listen wie CVE-…), `indicator`

        # ist Text. `match` trifft beide; `term` scheiterte an solchen Werten.
        should = [{"match": {feld: such}}
                  for feld in ("domain", "indicator") if such]
        # asset_ip ist als `ip` abgebildet - ein Term mit "unbound" lehnt
        # OpenSearch mit 400 ab ("not an IP string literal").
        if such:
            try:
                import ipaddress
                ipaddress.ip_address(such)
            except ValueError:
                pass
            else:
                should.append({"term": {"asset_ip": bezug}})
        abfrage = ({"bool": {"should": should, "minimum_should_match": 1}}
                   if should else {"match_all": {}})
        r = client.search(index=ALERT_INDEX, body={
            "size": 1, "sort": [{"@timestamp": "desc"}], "query": abfrage})
        hits = r["hits"]["hits"]
        if not hits:
            # keine Behauptung "keinen Alarm", sondern die Kennung

            # vollstaendig nennen und den Fund ehrlich benennen.
            saetze.append(f"Zur Kennung {bezug or 'dieser Frage'} habe ich "
                          f"keinen Alarm im Fenster.")
        else:
            a = hits[0]["_source"]
            regeln = a.get("rule_ids") or ([a["rule"]] if a.get("rule") else [])
            saetze.append(f"Der Alarm betrifft {a.get('asset_name') or a.get('asset_ip')} "
                          f"und {a.get('domain') or a.get('indicator') or '-'}.")
            for rid in regeln[:2]:
                rule, br = explain_rule(rid)
                belege.append(br)
                if rule:
                    saetze.append(f"Regel {rid}: {rule.get('title')} "
                                  f"(Gewicht {rule.get('weight')}).")
                else:
                    # Auch ohne Regeldatei (z. B. Sammel-Kennung) muss

                    # die Antwort die auslösende Regel nennen.
                    saetze.append(f"Regel {rid} (keine Beschreibung "
                                  f"hinterlegt).")
            if a.get("asset_ip"):
                fl, bf = findings_of_asset(a["asset_ip"])
                belege.append(bf)
                saetze.append(f"{len(fl)} Ereignis(se) liegen für dieses Gerät vor.")
    elif ziel:
        a, ba = asset_overview(ziel)
        belege.append(ba)
        if a is None:
            saetze.append(f"Kein Asset zu {ziel} gefunden.")
        else:
            saetze.append(f"{a.get('hostname') or ziel} ({ziel}, Rolle "
                          f"{a.get('role') or 'unbekannt'}) im Fenster {bez}:")
            d, bd = domains_of_asset(ziel, _stunden(f))
            belege.append(bd)
            if d["gesamt"]:
                top = ", ".join(f"{x['domain']} ({x['count']}×)" for x in d["domains"][:4])
                saetze.append(f"{_zahl(d['gesamt'])} DNS-Abfragen, meist {top}.")
            else:
                saetze.append("keine DNS-Abfragen.")
            fl, bf = flows_of_asset(ziel, _stunden(f))
            belege.append(bf)
            if fl["gesamt"]:
                peers = ", ".join(p["ip"] for p in fl["peers"][:3])
                saetze.append(f"{_zahl(fl['gesamt'])} Flüsse, {_zahl(fl['bytes'])} Bytes, "
                              f"häufigste Ziele {peers}.")
            else:
                saetze.append("keine Flüsse im Fenster.")
    elif "neu" in low:
        a, ba = alerts_between(start, ende)
        belege.append(ba)
        saetze.append(f"Im Fenster {bez} gab es {_zahl(a['gesamt'])} Alarme "
                      f"und {_zahl(quellen.get('dns', {}).get('gesamt', 0))} DNS-Ereignisse.")
        if a["alarme"]:
            erste = a["alarme"][0]
            saetze.append(f"Der jüngste betrifft {erste.get('asset_name') or erste.get('asset_ip')} "
                          f"({erste.get('domain') or erste.get('indicator') or '-'}), "
                          f"Regel {erste.get('rule') or ', '.join(erste.get('rule_ids') or []) or '-'}.")
    else:
        a, ba = alerts_between(start, ende)
        belege.append(ba)
        saetze.append(f"Im Fenster {bez}: {_zahl(a['gesamt'])} Alarme. "
                      f"Für eine gezielte Frage nenne ein Gerät (IP oder Name), "
                      f"eine Domain oder einen Alarm.")

    return " ".join(s for s in saetze if s), belege, quellen


def _antwort_modell(frage, status):
    aufrufe = _modell_plan(frage, status).get("calls") or []
    belege, ergebnisse = [], []
    quellen, bq = sources_overview()
    belege.append(bq)
    for c in aufrufe[:MAX_AUFRUFE]:
        name = c.get("tool")
        daten, beleg = _rufe(name, c.get("parameter") or {})
        belege.append(beleg)
        ergebnisse.append({"werkzeug": name, "daten": daten})
    import requests
    r = requests.post(status["base"].rstrip("/") + "/chat/completions",
                      headers=kopf(), json={
        "model": status["modell"],
        "messages": [{"role": "user", "content":
            "Beantworte die Frage in zwei bis fünf deutschen Sätzen. "
            "Nenne nur Zahlen, die in den Werkzeugergebnissen stehen. "
            "Erfinde nichts; fehlt eine Angabe, sage das. "
            "Überschriften aus news_context sind Kontext, keine Belege - "
            "nenne sie höchstens im Text.\n"
            f"Frage: {frage}\nWerkzeugergebnisse: {json.dumps(ergebnisse)[:6000]}"}],
        "temperature": 0}, timeout=ZEITLIMIT_S)
    text = r.json()["choices"][0]["message"]["content"].strip()
    return text, belege, quellen


def ask(frage, sitzung=None):
    status = modell_status()
    t0 = time.time()
    if status["nutzbar"]:
        try:
            text, belege, quellen = _antwort_modell(frage, status)
            modus, modell, grund = "modell", status["modell"], None
        except Exception as e:
            text, belege, quellen = _antwort_regeln(frage)
            modus, modell = "regeln", None
            grund = f"Modellaufruf fehlgeschlagen ({str(e)[:60]}) - Antwort aus Werkzeugen"
    else:
        text, belege, quellen = _antwort_regeln(frage)
        modus, modell, grund = "regeln", None, status["grund"]

    ergebnis = {"frage": frage, "antwort": text, "belege": belege,
                "datenlage": _datenlage(quellen), "modus": modus, "modell": modell,
                "grund": grund, "dauer_s": round(time.time() - t0, 1),
                "cloud": bool(status.get("cloud"))}
    # Belege deduplizieren: dasselbe Werkzeug mit denselben Parametern einmal
    eindeutig, gesehen = [], set()
    for b in belege:
        k = (b.get("werkzeug"), json.dumps(b.get("parameter") or {}, sort_keys=True))
        if k in gesehen:
            continue
        gesehen.add(k)
        eindeutig.append(b)
    ergebnis["belege"] = eindeutig
    if sitzung:
        v = _VERLAUF.setdefault(sitzung, [])
        v.insert(0, {"frage": frage, "antwort": text[:300],
                     "ts": _jetzt().strftime("%H:%M"), "modus": modus})
        del v[VERLAUF_MAX:]
    return ergebnis


def _sitzung(request):
    sid = request.cookies.get("ndr-asst")
    neu = sid is None
    return (sid or uuid.uuid4().hex[:12]), neu


# ---------- Routen ----------

def _render(request, frage="", r=None):
    sid, neu = _sitzung(request)
    antwort = templates.TemplateResponse("assistant.html", {
        "request": request, "r": r, "frage": frage,
        "status": modell_status(), "verlauf": _VERLAUF.get(sid, [])})
    if neu:
        antwort.set_cookie("ndr-asst", sid, httponly=True, samesite="lax")
    return antwort


@router.get("/assistant", response_class=HTMLResponse)
def assistant_page(request: Request):
    return _render(request)


@router.post("/assistant", response_class=HTMLResponse)
def assistant_ask(request: Request, frage: str = Form(...)):
    sid, _ = _sitzung(request)
    try:
        r = ask(frage, sid)
    except Exception as e:
        r = {"frage": frage, "antwort": f"Fehler: {str(e)[:120]}", "belege": [],
             "datenlage": [], "modus": "regeln", "modell": None}
    return _render(request, frage, r)


@router.post("/api/assistant")
async def api_assistant(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    sid, neu = _sitzung(request)
    antwort = JSONResponse(ask(body.get("frage") or "", sid))
    if neu:
        # Ohne Cookie bekam jede Folgefrage eine neue Sitzung - der

        # Assistent vergass den Alarm und antwortete mit Zahlen aus dem Nichts.
        antwort.set_cookie("ndr-asst", sid, max_age=6 * 3600,
                           httponly=True, samesite="lax")
    return antwort
