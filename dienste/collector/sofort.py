# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Alarme beim Eintreffen der Zeile.


Bisher entstand ein Alarm erst beim naechsten Detektor-Lauf. Das ist fuer
einen Brute-Force-Versuch zu spaet: bis der Lauf kommt, ist der Angreifer
durch. Hier wird die Zeile geprueft, sobald sie da ist.

**Kein Hintergrund-Thread.** Der Collector ist eine einfache Schleife ueber
`recvfrom`. Ein Thread wuerde Sperren brauchen; hier genuegt ein dict mit
einer deque je (Regel, Gruppe) und ein Vergleich der Zeitstempel.

Regeln stehen in `sofortregeln.yaml`, nicht im Code - damit die Tabelle
waechst, ohne dass jemand diese Datei anfassen muss.
"""
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone

REGELN_DATEI = os.environ.get(
    "SOFORTREGELN_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "sofortregeln.yaml"))
# selbst angelegte Regeln. Liegen im gemounteten data-Verzeichnis,

# damit sie ein Update ueberleben - die mitgelieferten liegen im Abbild.
EIGENE_DATEI = os.environ.get("EIGENE_REGELN", "/app/data/eigene-regeln.yaml")
ALERT_INDEX = os.environ.get("ALERT_INDEX", "ndr-alerts")

# Ein Alarm schreibt auch einen Befund. Grund: die Geraeteseite liest

# `ndr-findings` (das Ereignis), nicht `ndr-alerts` (die Zusammenfassung).
# Ohne Befund feuert die Regel und die Seite zeigt trotzdem "nichts".
try:
    import findings as _findings
except Exception as _e:
    _findings = None
    print("[t76] findings nicht geladen: " + str(_e)[:100], flush=True)

# der Alarmtext ist ein Satz, kein Platzhalter. Eigene Datei, damit

# Regelnamen und Satzmuster nicht im Motor verstreut sind.
try:
    import alarmtext as _alarmtext
except Exception as _e:
    _alarmtext = None
    print("[t109] alarmtext nicht geladen: " + str(_e)[:100], flush=True)
MAX_GRUPPEN = 20000       # Notbremse gegen unbegrenztes Wachstum

# Zaehler: (regel_id, gruppe) -> deque[float]
_zaehler = {}
# Gedaechtnis fuer vorgaenger-Regeln: (regel_id, gruppe) -> (anzahl, zeitpunkt)
_gedaechtnis = {}
# Ruhezeit je (Regel, Gruppe). Eine Dauerbaustelle wie die

# Reconnect-Schleife soll EINMAL melden, nicht alle 10 Minuten. Sonst
# ist der Alarm nach einem Tag Rauschen und niemand sieht ihn mehr.
_ruhe = {}
_sperre = threading.Lock()
_regeln = None
_regeln_mtime = 0.0


def _lies_regeln(pfad):
    """Eine Regeldatei lesen. Fehlt sie, ist das kein Fehler."""
    try:
        import yaml
        with open(pfad, encoding="utf-8") as f:
            roh = yaml.safe_load(f) or []
        if isinstance(roh, dict):
            roh = roh.get("regeln") or []
        return [r for r in roh if isinstance(r, dict) and r.get("id")]
    except FileNotFoundError:
        return []
    except Exception as e:
        print(f"[sofort] {os.path.basename(pfad)} nicht lesbar: "
              f"{str(e)[:100]}", flush=True)
        return []


def _lade_regeln():
    """Regeln aus YAML: mitgelieferte + eigene. Collector laeuft weiter."""
    global _regeln, _regeln_mtime
    try:
        mtimes = (os.path.getmtime(REGELN_DATEI),
                  os.path.getmtime(EIGENE_DATEI))
    except OSError:
        # Eine der beiden fehlt - trotzdem laden, sonst bliebe eine neu
        # angelegte Regel bis zum Neustart unsichtbar.
        mtimes = (os.path.getmtime(REGELN_DATEI)
                  if os.path.exists(REGELN_DATEI) else 0.0,
                  os.path.getmtime(EIGENE_DATEI)
                  if os.path.exists(EIGENE_DATEI) else 0.0)
    if _regeln is not None and mtimes == _regeln_mtime:
        return _regeln
    mitgeliefert = _lies_regeln(REGELN_DATEI)
    eigene = _lies_regeln(EIGENE_DATEI)
    _regeln = mitgeliefert + eigene
    _regeln_mtime = mtimes
    print(f"[sofort] {len(_regeln)} Regeln geladen "
          f"({len(mitgeliefert)} mitgeliefert, {len(eigene)} eigene)",
          flush=True)
    return _regeln


def _gruppe(doc, regel):
    """Der Wert, nach dem gezaehlt wird."""
    feld = regel.get("gruppe") or "from_ip"
    if feld == "from_ip":
        return (doc.get("from_ip") or doc.get("src_ip")
                or doc.get("client_ip") or doc.get("source_ip") or "-")
    return str(doc.get(feld) or "-")


def _gruppe_doc(doc, regel):
    """Der Wert fuer den Titel (ohne '-').

    Der Auftrag nennt das Feld `from_ip`. Die Parser setzen je nach Quelle
    `src_ip` (UDM), `client_ip` (nginx, DSM) oder `from_ip` (Agent).
    """
    return _gruppe(doc, regel)


def _passt(doc, regel):
    """Trifft die Zeile diese Regel?"""
    # Art der Zeile
    art = regel.get("art") or "ereignis"

    if regel.get("quelle"):
        q = (doc.get("quelle") or doc.get("source_kind") or "").lower()
        if q != str(regel["quelle"]).lower():
            return False

    # nur bestimmte Ereignisarten zaehlen. Bei WLAN ist das

    # `wifi_join` - sonst zaehlt "Verbindungsqualitaet" Treibermeldungen
    # mit (Easee: 4.594 Zeilen, davon nur 1.506 Anmeldungen).
    if regel.get("ereignis_typen"):
        erlaubt = {str(x).lower() for x in regel["ereignis_typen"]}
        if str(doc.get("event_type") or "").lower() not in erlaubt:
            return False

    if regel.get("action"):
        if str(doc.get("action") or "").lower() != str(regel["action"]).lower():
            return False

    if regel.get("status") is not None:
        try:
            if int(doc.get("status")) != int(regel["status"]):
                return False
        except (TypeError, ValueError):
            return False

    # freie Bedingung aus dem Regel-Bauer (Feld/Wert).

    if regel.get("feld") and str(regel.get("wert") or "").strip():
        ist = str(doc.get(regel["feld"]) or "").lower()
        soll = str(regel.get("wert")).strip().lower()
        if str(regel.get("op") or "gleich") == "enthaelt":
            if soll not in ist:
                return False
        elif ist != soll:
            return False

    if regel.get("enthaelt"):
        text = " ".join(str(doc.get(k) or "") for k in
                        ("command_line", "message", "raw", "pfad"))
        if not any(str(t) in text for t in regel["enthaelt"]):
            return False

    # Eine Regel, die nach einem Feld gruppiert, darf Zeilen ohne

    # dieses Feld NICHT zaehlen. Sonst landet alles im Topf "-" und die
    # Regel feuert auf Betriebsrauschen. Gemessen: 69 von 76 Alarmen
    # hatten indicator "-".
    gruppe_feld = regel.get("gruppe")
    if gruppe_feld and gruppe_feld not in ("from_ip", "-"):
        wert = doc.get(gruppe_feld)
        if wert in (None, "", "-"):
            return False

    if regel.get("pfad_regex"):
        pfad = str(doc.get("pfad") or doc.get("message") or "")
        try:
            if not re.search(regel["pfad_regex"], pfad, re.I):
                return False
        except re.error:
            return False

    if regel.get("bedingung"):
        # Bewusst eng: nur ein Feld, ein Vergleich. Mehr braucht eine
        # eigene Regelsprache, und die gehoert nicht hierher.
        m = re.match(r"\s*(\w+)\s*(nicht|!=|==)\s*'([^']*)'\s*(?:und\s+"
                     r"(\w+)\s*(nicht|!=|==)\s*'([^']*)')?\s*$",
                     str(regel["bedingung"]))
        if not m:
            return False
        for i in (0, 3):
            if not m.group(i + 1):
                continue
            feld, op, wert = m.group(i + 1), m.group(i + 2), m.group(i + 3)
            ist = str(doc.get(feld) or "")
            if op == "nicht" and ist == wert:
                return False
            if op == "==" and ist != wert:
                return False
            if op == "!=" and ist == wert:
                return False
    return art in ("fenster", "ereignis")


def _fenster_worte(sekunden):
    """86400 -> "24 Stunden", 600 -> "10 Minuten", 90 -> "90 s".

    : "klopft 30-mal in 86400 s an" liest niemand. Geht es glatt auf,

    steht die Einheit da; sonst bleibt die Zahl.
    """
    try:
        s_ = int(sekunden)
    except (TypeError, ValueError):
        return str(sekunden)
    if s_ <= 0:
        return str(sekunden)
    if s_ % 3600 == 0:
        h = s_ // 3600
        return f"{h} Stunde" + ("n" if h > 1 else "")
    if s_ % 60 == 0:
        m = s_ // 60
        return f"{m} Minute" + ("n" if m > 1 else "")
    return f"{s_} s"


def _titel(regel, anzahl, gruppe, fenster_s):
    t = regel.get("titel") or regel.get("id")
    return (str(t).replace("{anzahl}", str(anzahl))
            .replace("{gruppe}", str(gruppe))
            # das Fenster in Worten, nicht in Sekunden.

            .replace("{fenster_s}", _fenster_worte(fenster_s))
            .replace("{schwelle}", str(regel.get("schwelle", "-"))))


def _zeit(doc):
    """Zeit der Zeile als datetime - nicht die Uhr des Collectors.

    Ein Alarm soll den Zeitpunkt des Ereignisses tragen, nicht den des
    Schreibens. Faellt der Parser auf eine kaputte Zeit, gilt jetzt.
    """
    roh = doc.get("@timestamp")
    if roh:
        try:
            s = str(roh).replace("Z", "+00:00")
            d = datetime.fromisoformat(s)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d
        except Exception:
            pass
    return datetime.now(timezone.utc)


def pruefe(doc, client=None):
    """Pruefe eine Zeile gegen alle Regeln. Gibt fertige Alarme zurueck.

    Nie werfen - der Collector darf nicht sterben, weil eine Regel kaputt ist.

    : `client` wird hier gesetzt, nicht erst in `schreibe`. Der

    Alarm wird in DIESER Funktion gebaut, und die Namensauflösung
    (`_schoner_name`) braucht den Client. Ohne ihn trägt der erste Alarm
    nach dem Start den Roh-Namen.
    """
    if client is not None:
        _CLIENT[0] = client
    out = []
    try:
        regeln = _lade_regeln()
        if not regeln:
            return out
        jetzt = time.time()
        ts = _zeit(doc)
        with _sperre:
            if len(_zaehler) > MAX_GRUPPEN:
                _zaehler.clear()
                _gedaechtnis.clear()
            for regel in regeln:
                try:
                    if not _passt(doc, regel):
                        continue
                    rid = regel["id"]
                    art = regel.get("art") or "ereignis"

                    if art == "ereignis":
                        # /B: die Gruppe mitgeben, nicht None - sonst

                        # steht im Titel "-" statt des Geraetenamens.
                        out.append(_alarm(doc, regel, ts, 1,
                                          _gruppe(doc, regel)))
                        continue

                    gruppe = _gruppe(doc, regel)
                    fenster = float(regel.get("fenster_s") or 60)

                    # Ruhezeit. Dieselbe Regel fuer dieselbe Gruppe

                    # meldet innerhalb von  nur einmal.
                    ruhe = float(regel.get("ruhe_s") or 0)
                    if ruhe:
                        letzte = _ruhe.get((rid, gruppe))
                        if letzte and jetzt - letzte < ruhe:
                            continue
                    schwelle = int(regel.get("schwelle") or 1)

                    # vorgaenger: erst nach Fehlversuchen interessant.
                    # /A: `schwelle` zaehlt hier die FEHLVERSUCHE, nicht

                    # die Erfolge. Ein einzelner Login nach drei Fehlversuchen
                    # ist der Alarm - nicht der dritte Login.
                    if regel.get("vorgaenger"):
                        ged = _gedaechtnis.get((regel.get("vorgaenger"),
                                                gruppe))
                        geda = float(regel.get("gedaechtnis_s") or 900)
                        if not ged or jetzt - ged[1] > geda:
                            continue
                        vorher = ged[0]
                        if vorher < schwelle:
                            continue
                        # Kein eigener Zaehler: der Ausloeser ist der Login.
                        zeitraum = (None if regel.get("dauerhaft")
                                    else int(ts.timestamp()
                                             // max(_meldefenster(regel), 1)))
                        out.append(_alarm(doc, regel, ts, vorher, gruppe,
                                          fenster, zeitraum, vorher))
                        # Gedaechtnis verbrauchen: der naechste Login nach
                        # denselben Fehlversuchen ist ein zweiter Alarm.
                        _gedaechtnis[(regel.get("vorgaenger"), gruppe)] = (
                            0, jetzt)
                        continue
                    vorher = None

                    # Eskalation nur mit reifer Baseline.

                    # Ohne Median feuert die Regel nicht - kein
                    # Ersatzalarm, kein Raten.
                    if str(regel.get("baseline") or "") == "wlan_join_median":
                        _med = _wlan_median().get(str(gruppe or "").lower())
                        if not _med:
                            continue
                        if anzahl < 3 * int(_med):
                            continue
                        # Der Vergleich kommt in den Text.
                        doc = dict(doc)
                        doc["vergleich"] = {
                            "median": int(_med),
                            "anzahl": int(anzahl),
                            "faktor": round(anzahl / max(_med, 1), 1),
                        }

                    schluessel = (rid, gruppe)
                    dq = _zaehler.setdefault(schluessel, deque())
                    dq.append(jetzt)
                    while dq and jetzt - dq[0] > fenster:
                        dq.popleft()

                    anzahl = len(dq)
                    # /A: Das Gedaechtnis wird unter dem ACTION-Namen

                    # gefuehrt, nicht unter der regel_id - die nachfolgende
                    # Regel schreibt `vorgaenger: invalid_user` und meint
                    # die Aktion, nicht die Regel.
                    aktion = str(regel.get("action") or "")
                    if anzahl < schwelle:
                        _gedaechtnis[(rid, gruppe)] = (anzahl, jetzt)
                        if aktion:
                            _gedaechtnis[(aktion, gruppe)] = (anzahl, jetzt)
                        continue

                    zeitraum = (None if regel.get("dauerhaft")
                                else int(ts.timestamp()
                                         // max(_meldefenster(regel), 1)))
                    if ruhe:
                        _ruhe[(rid, gruppe)] = jetzt
                    out.append(_alarm(doc, regel, ts, anzahl, gruppe,
                                      fenster, zeitraum, vorher))
                    # Fenster ist verbraucht: sonst feuert jede weitere
                    # Zeile im selben Fenster erneut.
                    dq.clear()
                    # /A: NICHT auf 0 setzen. Die Fehlversuche sind

                    # gerade passiert; ein Login JETZT ist genau der Fall,
                    # den ssh_login_after_fail fangen soll. Sie altern
                    # ueber gedaechtnis_s von selbst weg.
                    _gedaechtnis[(rid, gruppe)] = (anzahl, jetzt)
                    if aktion:
                        _gedaechtnis[(aktion, gruppe)] = (anzahl, jetzt)
                except Exception as e:
                    print(f"[sofort] Regel {regel.get('id')}: {str(e)[:100]}",
                          flush=True)
    except Exception as e:
        print(f"[sofort] pruefe: {str(e)[:120]}", flush=True)
    return out



# AP-Name -> IP. Einmal je Prozess geladen, dann gemerkt: die

# Aufloesung darf nicht bei jeder Zeile eine Abfrage kosten (die
# WLAN-Schleifen erzeugen tausende Zeilen).
_name_zu_ip = {}
# der ANZEIGENAME je normalisiertem Namen. „u7keller" -> „U7 Keller".

# Getrennt vom IP-Cache, weil ein Aufruf nur den Namen braucht.
_name_anzeige = {}
# MAC -> gepflegter Name. `_name_anzeige` ist mit NAMEN gefuellt,

# eine MAC findet darin nie etwas. Getrennte Karte, gleicher Takt.
_mac_zu_name = {}
# der Client, den bekommt. kann nicht selbst

# nach OpenSearch fragen - es kennt den Client nicht.
_CLIENT = [None]
_name_zu_ip_stand = [0.0]
NAME_CACHE_S = 300


def _lade_namen(client):
    """{hostname_klein: ip} aus ndr-assets. Mit Zeitstempel, 5 Min gueltig."""
    import time as _t
    # der Cache muss BEIDE Karten tragen. Vorher kehrte die

    # Funktion zurueck, sobald die IP-Karte voll war - die MAC-Karte blieb
    # dann leer, und _name_zu_mac fand nie etwas.
    if (_t.time() - _name_zu_ip_stand[0] < NAME_CACHE_S
            and _name_zu_ip and _mac_zu_name):
        return _name_zu_ip
    if client is None:
        return _name_zu_ip
    try:
        r = client.search(index="ndr-assets", size=2000, body={
            "query": {"match_all": {}},
            "_source": ["hostname", "ip", "hostname_override", "mac"]})
    except Exception:
        return _name_zu_ip
    neu = {}
    anzeige = {}
    mac_karte = {}
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        ip = s.get("ip")
        if not ip:
            continue
        for feld in ("hostname", "hostname_override"):
            n = str(s.get(feld) or "").strip()
            if n:
                neu[n.lower()] = ip
                # den gepflegten Namen merken. `hostname_override`

                # gewinnt - das ist der Name von Hand.
                anzeige[_norm_name(n)] = n
        # MAC -> Name. `hostname_override` gewinnt, das ist der

        # Name von Hand.
        _m = str(s.get("mac") or "").strip().lower()
        if _m:
            _n = (str(s.get("hostname_override") or "").strip()
                  or str(s.get("hostname") or "").strip())
            if _n:
                mac_karte[_m] = _n
    if neu:
        _name_zu_ip.clear()
        _name_zu_ip.update(neu)
        _name_zu_ip_stand[0] = _t.time()
        _name_anzeige.clear()
        _name_anzeige.update(anzeige)
        _mac_zu_name.clear()
        _mac_zu_name.update(mac_karte)
    return _name_zu_ip


def _norm_name(wert):
    """Nur ASCII-Buchstaben und Ziffern, klein.

    "U7 Büro" -> "u7bro", "U7Bro" -> "u7bro". Dieselbe Norm wie in
    ui/overview.py, damit Collector und Anzeige dasselbe als ein Geraet
    sehen.
    """
    return "".join(c for c in str(wert or "").lower()
                    if c.isalnum() and c.isascii())


def _name_zu_mac(mac, client=None):
    """: der Name zu einer MAC. None, wenn nichts hinterlegt ist.


    Getrennt von `_schoner_name`, weil die ueber NAMEN sucht - eine MAC
    findet dort nie etwas.
    """
    if client is None:
        client = _CLIENT[0]
    m = str(mac or "").strip().lower()
    if not m:
        return None
    _lade_namen(client)
    return _mac_zu_name.get(m)


def _schoner_name(name, client=None):
    """Der gepflegte Anzeigename zu einem Roh-Namen, oder None.

    „U7Keller" -> „U7 Keller", mit derselben Norm wie ui/overview.py.
    Ist nichts hinterlegt, None - der Aufrufer nimmt dann den Roh-Namen.
    """
    if client is None:
        client = _CLIENT[0]
    n = str(name or "").strip()
    if not n:
        return None
    karte = _lade_namen(client)
    if not karte:
        return None
    return _name_anzeige.get(_norm_name(n))


def _ip_fuer_name(name, client=None):
    """Die IP zu einem Geraetenamen, oder None. Normalisiert verglichen."""
    if client is None:
        client = _CLIENT[0]
    n = str(name or "").strip().lower()
    if not n:
        return None
    karte = _lade_namen(client)
    if not karte:
        return None
    if n in karte:
        return karte[n]
    # Zweite Chance: normalisiert vergleichen. Die AP-Logs schreiben
    # "U7Bro"/"U7Gstezimmer", das Asset heisst "U7 Büro"/"U7 Gästezimmer".
    # Dieselbe Norm wie in ui/overview.py: nur ASCII-Buchstaben und Ziffern.
    gesucht = _norm_name(n)
    for k, v in karte.items():
        if _norm_name(k) == gesucht:
            return v
    return None



# der Median der Anmeldungen je MAC ueber 7 Tage. Aus `ndr-syslog`

# direkt, nicht aus `ndr-baseline` - dort gibt es keinen wlan-Abschnitt.
# Einmal je Stunde gerechnet, dann gemerkt.
_median_cache = {}
_median_stand = [0.0]
MEDIAN_TAKT_S = 3600
BASELINE_TAGE = 7
BASELINE_MINDEST_TAGE = 7


def _wlan_median(client=None):
    """{mac: median_pro_tag}. Leer, wenn die Historie zu kurz ist.

    Ohne Client oder ohne Daten: {} - dann feuert die Eskalationsregel
    nicht. "Keine Baseline, kein Alarm" ist die Auflage.
    """
    import time as _t
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz

    if client is None:
        client = _CLIENT[0]
    if client is None:
        return {}
    if (_t.time() - _median_stand[0] < MEDIAN_TAKT_S) and _median_cache:
        return _median_cache

    jetzt = _dt.now(_tz.utc)
    seit = (jetzt - _td(days=BASELINE_TAGE)).isoformat()
    try:
        r = client.search(index="ndr-syslog", size=0, body={
            "query": {"bool": {"filter": [
                {"term": {"source_kind": "unifi-ap"}},
                {"term": {"event_type": "wifi_join"}},
                {"range": {"@timestamp": {"gte": seit}}}]}},
            "aggs": {"m": {"terms": {"field": "client_mac", "size": 500},
                           "aggs": {"t": {"date_histogram": {
                               "field": "@timestamp",
                               "calendar_interval": "day"}}}}}})
        buckets = r["aggregations"]["m"]["buckets"]
    except Exception:
        return {}

    aus = {}
    for b in buckets:
        tage = [x["doc_count"] for x in b["t"]["buckets"] if x["doc_count"]]
        # Erst ab 7 Tagen mit Daten ist der Median belastbar. Weniger ->
        # kein Urteil fuer dieses Geraet.
        if len(tage) < BASELINE_MINDEST_TAGE:
            continue
        tage.sort()
        mitte = len(tage) // 2
        if len(tage) % 2:
            aus[b["key"].lower()] = tage[mitte]
        else:
            aus[b["key"].lower()] = (tage[mitte - 1] + tage[mitte]) // 2
    _median_cache.clear()
    _median_cache.update(aus)
    _median_stand[0] = _t.time()
    return _median_cache


def _meldefenster(regel):
    """: das Fenster fuer den Dokument-Schluessel.


    `gruppe_fenster_s` wenn gesetzt, sonst `fenster_s`. Damit kann eine
    Regel in 10 Minuten zaehlen (Erkennung) und trotzdem nur ein Dokument
    pro Tag erzeugen (Zusammenfassung).
    """
    for feld in ("gruppe_fenster_s", "fenster_s"):
        try:
            w = float((regel or {}).get(feld) or 0)
            if w > 0:
                return w
        except (TypeError, ValueError):
            pass
    return 60.0


def _alarm(doc, regel, ts, anzahl, gruppe, fenster=None, zeitraum=None,
           vorher=None):
    """Alarm-Dokument in der Form, die ui/alerts_from_risk.py schreibt."""
    quell_ip = (doc.get("src_ip") or doc.get("from_ip")
                or doc.get("client_ip") or doc.get("source_ip") or "-")
    # Die Kennung ist die Adresse des betroffenen Geraets, nicht sein Name.
    # Vorher gewann `host` - bei WLAN-Ereignissen ist das der AP-Name
    # ("U7Keller"), und der Befund landete damit an einer Kennung, die keine
    # Geräteseite kennt. Der Name gehoert nach `asset_name`.
    # eine IP gewinnt immer. Fehlt sie, wird der NAME gegen

    # ndr-assets aufgeloest - sonst landet der Befund an "U7Keller", und
    # keine Geraeteseite kennt diese Kennung. Ist der Name unbekannt, ist
    # "-" ehrlicher als eine erfundene Kennung.
    asset_name = doc.get("host") or doc.get("device")
    asset = doc.get("source_ip") or doc.get("asset_ip")
    if not asset and asset_name:
        asset = _ip_fuer_name(asset_name)
    # den gepflegten Namen anzeigen, wenn es einen gibt. „U7Keller"

    # ist der Rohname aus der UniFi-Zeile, das Asset heisst „U7 Keller".
    # Kein Raten: ohne Treffer bleibt der Rohname.
    if asset_name:
        _schon = _schoner_name(asset_name)
        if _schon:
            asset_name = _schon
    # /: Bei WLAN-Ereignissen ist der Client das Subjekt, der AP

    # der Ort. Die Punkte dürfen nicht am AP hängen. Wenn die MAC zu einem
    # Asset führt, wird dieses zum betroffenen Gerät; der AP bleibt als Ort
    # in `ap_name`/`evidence` stehen.
    ist_wlan = str(regel.get("id") or "").startswith("wlan_")
    client_ip = doc.get("client_ip") if ist_wlan else None
    client_mac = str(doc.get("client_mac") or "").lower() if ist_wlan else ""
    client_name = _name_zu_mac(client_mac) if client_mac else None
    if ist_wlan and not client_ip and client_name:
        client_ip = _ip_fuer_name(client_name)
    if ist_wlan and client_ip:
        asset = client_ip
        asset_name = client_name or client_mac or asset_name
    if not asset:
        asset = "-"
    gruppe = gruppe or quell_ip

    titel = _titel(regel, anzahl, gruppe, fenster or 0)
    if vorher:
        titel = f"{titel} (vorher {vorher} Fehlversuche)"

    d = {
        "@timestamp": ts.isoformat(),
        "rule": regel["id"],
        "rule_id": regel["id"],
        # Das angegriffene Geraet, nicht der Angreifer.
        "asset_id": asset,
        "asset_ip": (asset if ist_wlan and client_ip
                     else (doc.get("source_ip") or doc.get("asset_ip"))),
        "asset_name": asset_name,
        "indicator": gruppe,
        "domain": gruppe,
        "severity": regel.get("severity") or "medium",
        "title": titel,
        # ein Satz, der dasselbe sagt wie der Titel - ohne

        # Technik-Id, ohne MAC (die steht als `indicator` daneben), ohne
        # "Ereignis -". Fehlt eine Angabe, wird der Satz kuerzer.
        "text": (_alarmtext.alarmtext(
            regel,
            {"asset_name": asset_name, "host": doc.get("host"),
             # bei WLAN-Zeilen ist der Client das Subjekt und der AP

             # der Ort. `client_mac` kommt aus der Zeile, `device` ist der
             # Name des Accesspoints.
             "device": doc.get("device") or doc.get("ap_name"),
             "ap_name": doc.get("device") or doc.get("ap_name"),
             "client_mac": doc.get("client_mac"),
             # ueber die MAC suchen, nicht ueber den Namen.

             # _schoner_name vergleicht Namen - eine MAC findet dort nie
             # etwas, und der Satz zeigte nur die MAC.
             "client_name": _name_zu_mac(doc.get("client_mac")),
             "seit_tage": doc.get("seit_tage"),
             "gesamt": doc.get("gesamt")},
            anzahl=anzahl, fenster=fenster, gruppe=gruppe)
            if _alarmtext is not None else titel),
        "status": "open",
        "source": "collector",
        # ist das ein Alarm oder nur ein Zustand? Bei bekannten

        # WLAN-Geraeten ist es ein Zustand - er soll auf der Geraeteseite
        # stehen, nicht in der Alarmliste.
        "alarmrelevant": bool(regel.get("alarmrelevant", True)),
        "sofortalarm": bool(regel.get("sofortalarm")),
        "evidence": {
            "ausloeser": str(doc.get("raw") or doc.get("message") or "")[:500],
            "anzahl": anzahl,
            "fenster_s": int(fenster) if fenster else None,
            "aktion": doc.get("action"),
            "quelle": doc.get("quelle") or doc.get("source_kind"),
            "ap_name": (doc.get("device") or doc.get("ap_name")
                        if ist_wlan else None),
            "sofortalarm": bool(regel.get("sofortalarm")),
        },
    }
    # EINE Kennung je Regel + Gruppe. Vorher stand hier

    # `zeitraum if ... else int(ts.timestamp())` - ohne Meldefenster wurde
    # die SEKUNDE zur Kennung, und ein Zustand, der stundenlang gleich war,
    # hinterliess hunderte Dokumente. Gemessen 01.12.: 429 Dokumente fuer
    # `wlan_anmelde_sturm`, alle mit occurrences/gesamt = None.
    #
    # Jetzt: ohne Zeitraum keine Zeit in der Kennung. `schreibe()` zaehlt
    # `gesamt` am vorhandenen Dokument hoch - genau wie es fuer den

    # Tagesfall schon tat.
    if zeitraum is not None:
        d["_id"] = f"{regel['id']}:{gruppe}:{zeitraum}"
    else:
        d["_id"] = f"{regel['id']}:{gruppe}"
    d["dedup_raw"] = d["_id"]
    return d


def schreibe(alarme, client=None):
    """Alarme nach ndr-alerts. Fehler nur loggen, nie werfen."""
    if client is not None:
        _CLIENT[0] = client
    if not alarme:
        return 0
    if client is None:
        return 0
    geschrieben = 0
    for a in alarme:
        doc = dict(a)
        did = doc.pop("_id", None)

        # `gesamt` und `seit_tage` fortschreiben. Derselbe Client am

        # selben Tag landet unter derselben `_id` - also gibt es ein
        # vorhandenes Dokument, und die Zahl waechst, statt bei jedem Alarm
        # neu zu beginnen.
        if did:
            try:
                alt = client.get(index=ALERT_INDEX, id=did,
                                 _source=["evidence", "gesamt", "seit_tage",
                                          "@timestamp", "status",
                                          "whitelisted_by"])
                alt_src = alt.get("_source") or {}
            except Exception:
                alt_src = {}
            if alt_src:
                # Was ein Mensch geschlossen oder ausgeblendet hat,

                # holt kein Sammler-Lauf zurueck. Vorher setzte jeder Lauf
                # `status: open` und machte das Schliessen wirkungslos.
                if (alt_src.get("whitelisted_by")
                        or str(alt_src.get("status") or "open")
                        not in ("open", "acknowledged")):
                    continue
                vorher_gesamt = int(alt_src.get("gesamt") or 0)
                anzahl = int((doc.get("evidence") or {}).get("anzahl") or 0)
                doc["gesamt"] = vorher_gesamt + anzahl
                # `occurrences` mitzaehlen - wie viele Auswertungen

                # diesen Alarm gesehen haben. Ohne die Zahl weiss niemand,
                # ob ein Zustand einmal oder hundertmal gemeldet wurde.
                doc["occurrences"] = int(alt_src.get("occurrences") or 0) + 1
                # `first_seen` bleibt stehen; `last_seen` ist der Lauf.
                doc["first_seen"] = alt_src.get("first_seen") or doc.get("@timestamp")
                doc["last_seen"] = doc.get("@timestamp")
                # `seit_tage`: seit dem ERSTEN Auftreten dieses Alarms.
                erster = alt_src.get("erster_auftritt") or alt_src.get("@timestamp")
                doc["erster_auftritt"] = erster
                try:
                    from datetime import datetime as _dt, timezone as _tz
                    t0 = _dt.fromisoformat(str(erster).replace("Z", "+00:00"))
                    if t0.tzinfo is None:
                        t0 = t0.replace(tzinfo=_tz.utc)
                    doc["seit_tage"] = max(0, (_dt.now(_tz.utc) - t0).days)
                except Exception:
                    doc["seit_tage"] = None
            else:
                doc["gesamt"] = int((doc.get("evidence") or {}).get("anzahl") or 0)
                doc["erster_auftritt"] = doc.get("@timestamp")
                doc["seit_tage"] = 0

            # den TEXT neu bauen, jetzt wo gesamt und seit_tage

            # stehen. In _alarm() waren sie noch nicht bekannt - der
            # Nebensatz "seit 5 Tagen, 117 Mal" erschien deshalb nie.
            if _alarmtext is not None:
                try:
                    doc["text"] = _alarmtext.alarmtext(
                        {"id": doc.get("rule_id")},
                        {**(a.get("evidence") or {}),
                         "device": a.get("asset_name"),
                         "ap_name": a.get("asset_name"),
                         "client_mac": a.get("indicator"),
                         "client_name": _name_zu_mac(a.get("indicator")),
                         "seit_tage": doc.get("seit_tage"),
                         "gesamt": doc.get("gesamt")},
                        anzahl=(doc.get("evidence") or {}).get("anzahl"),
                        fenster=(doc.get("evidence") or {}).get("fenster_s"),
                        gruppe=a.get("indicator"))
                except Exception as e:
                    print(f"[t111a] Text: {str(e)[:80]}", flush=True)
        try:
            if did:
                client.index(index=ALERT_INDEX, id=did, body=doc,
                             refresh=False)
            else:
                client.index(index=ALERT_INDEX, body=doc, refresh=False)
            geschrieben += 1
        except Exception as e:
            print(f"[sofort] schreiben {did}: {str(e)[:120]}", flush=True)
            continue

    # Befunde je Alarm. Derselbe Alarm traegt seine `_id` - der Befund

    # bekommt `sofort-<id>`, damit er nicht doppelt entsteht (Regel 4).
    if _findings is not None:
        try:
            n = _findings.schreibe(alarme, client)
            if n:
                print("[t76] " + str(n) + " Befund(e) geschrieben", flush=True)
        except Exception as e:
            print(f"[t76] Befunde: {str(e)[:110]}", flush=True)
    return geschrieben


def statistik():
    """Zaehler fuer das Log."""
    with _sperre:
        return {"gruppen": len(_zaehler), "regeln": len(_regeln or [])}
