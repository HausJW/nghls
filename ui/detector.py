"""
nghls - Erste Anomalie-Erkennung (Schritt 5)

Eine Regel: "Ein Asset fragt eine Domain, die es noch nie zuvor gefragt hat."

Nach A-43 Weg 2 wird gegen den ROHINDEX geprueft, nicht gegen die Baseline-Liste.
Nach A-52 wird ein Asset ohne Beobachtung (confidence: none) nicht bewertet.
"""
import hashlib

try:
    import alarmstufen as _alarmstufen
except Exception:
    _alarmstufen = None
import os
import re
import threading
import time
from urllib.parse import quote
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from opensearchpy import OpenSearch, helpers
from opensearchpy.exceptions import ConnectionError as OSConnError, TransportError
from domain_utils import registrable_domain, is_meaningful_family
import settings

router = APIRouter()

ALERT_INDEX = "ndr-alerts"
BASELINE_INDEX = "ndr-baseline"
DNS_INDEX = "ndr-dns"

# Pi-hole und AdGuard sehen dieselbe Abfrage, wenn einer den anderen

# als Upstream hat. Ein Dokument traegt dann `dublette: true` und darf nicht
# doppelt zaehlen. In ALTBESTAND fehlt das Feld - solche Dokumente sind
# eigenstaendig und sollen mitzaehlen, deshalb `must_not term true`.
def _nicht_dublette():
    return {"bool": {"must_not": [{"term": {"dublette": True}}]}}
SYSLOG_INDEX = "ndr-syslog"
ASSET_INDEX = "ndr-assets"

# Fehlanmeldungen an Home Assistant.

# Ab dem ERSTEN Versuch sichtbar - wer wissen will, ob seine Automation greift,
# will nicht drei Fehlgriffe abwarten. Die Stufe waechst mit der Anzahl:
#   1-2  low   (8-12 Punkte)   ein Tippfehler
#   3-9  medium (16-30)        ein Muster
#   ab 10 high                 jemand raet systematisch
# Gezaehlt werden EREIGNISSE, nicht `attempt_count` - HA fasst gleiche
# Meldungen selbst zusammen.
HA_FENSTER_MIN = 10
HA_MIN_TREFFER = 1
HA_GEWICHT = 8
HA_GEWICHT_SCHRITT = 4
HA_GEWICHT_DECKEL = 30
HA_STUFE_AB_MEDIUM = 3
HA_STUFE_AB_HIGH = 10

LOOKBACK_MIN = settings.get("DETECT_LOOKBACK_MIN")
INTERVAL_MIN = settings.get("DETECT_INTERVAL_MIN")

client: OpenSearch = None
templates = None
TZ = None
_lock = threading.Lock()
_stop = threading.Event()

# Regel-Katalog: technische ID + lesbarer Name fuer die Oberflaeche
RULES = {
    "new_domain": {
        "name": "Neue Domain für dieses Gerät",
        "short": "Neue Domain",
        "description": "Das Gerät hat eine Domain angefragt, die es zuvor noch nie "
                       "aufgelöst hat.",
        "why": "Normalerweise spricht ein Gerät immer dieselben Ziele an. Eine neue "
               "Domain kann ein Update, ein neuer Dienst - oder ein Verbindungsaufbau "
               "zu etwas Unbekanntem sein.",
    },
    "nxdomain_loop": {
        "name": "Namensauflösung schlägt dauerhaft fehl",
        "short": "NXDOMAIN-Schleife",
        "description": "Ein Gerät fragt wiederholt denselben Namen, der nicht existiert.",
        "why": "Meist eine Fehlkonfiguration (fehlende Suchdomain, alter Hostname). "
               "Kann aber auch ein C2-Client sein, der einen toten Namen abklopft.",
    },
    "ha_login_fail": {
        "name": "Wiederholte Fehlanmeldung an Home Assistant",
        "short": "HA-Fehlanmeldung",
        "description": "Jemand meldet sich falsch am Home Assistant an. Der Alarm "
                       "haengt am Server, der Absender steht als Indikator daneben.",
        "why": "Ein einzelner Fehlgriff ist meist ein Tippfehler, aber er soll zu "
               "sehen sein. Hartnäckiges Raten gegen die "
               "Hausautomation ist entweder ein vergessenes Passwort auf einem "
               "Gerät - oder jemand, der es versucht. Kein Brute-Force-Urteil, "
               "nur „mehrfach falsch“.",
    },
}

MAPPING = {"properties": {
    "@timestamp":     {"type": "date"},
    "rule":           {"type": "keyword"},
    "rule_name":      {"type": "keyword"},
    "rule_short":     {"type": "keyword"},
    "asset_ip":       {"type": "ip"},
    "asset_name":     {"type": "keyword"},
    "asset_role":     {"type": "keyword"},
    "domain":         {"type": "keyword"},
    "qtype":          {"type": "keyword"},
    "client_name":    {"type": "keyword"},
    "first_seen_by":  {"type": "keyword"},
    "baseline_conf":  {"type": "keyword"},
    "role_class":     {"type": "keyword"},
    "threshold_used": {"type": "integer"},
    "severity":       {"type": "keyword"},
    "score":          {"type": "integer"},
    "evidence":       {"type": "object", "properties": {
        "occurrences_in_window":   {"type": "integer"},
        "occurrences_before_window":{"type": "integer"},
        "window_minutes":          {"type": "integer"},
        "domain_family":           {"type": "keyword"},
        "family_known":            {"type": "boolean"},
        "family_examples":         {"type": "keyword"},
        "config_hint":             {"type": "boolean"},
        "ti": {"type": "object", "properties": {
            "otx": {"type": "object", "properties": {
                "pulses":   {"type": "integer"},
                "families": {"type": "keyword"},
                "pulse_names": {"type": "keyword"},
            }},
            "virustotal": {"type": "object", "properties": {
                "detections":    {"type": "integer"},
                "malicious":     {"type": "integer"},
                "total_engines": {"type": "integer"},
                "reputation":    {"type": "integer"},
                "as_owner":      {"type": "keyword"},
                "country":       {"type": "keyword"},
            }},
        }},
        "score_reasons": {"type": "object", "properties": {
            "factor": {"type": "keyword"},
            "value":  {"type": "keyword"},
            "points": {"type": "integer"},
        }},
    }},
    "status":         {"type": "keyword"},
    "status_note":    {"type": "keyword"},
    "status_changed_at": {"type": "date"},
    "status_changed_by": {"type": "keyword"},
    "dedup_key":      {"type": "keyword"},
    "dedup_raw":      {"type": "keyword"},
    "first_seen":     {"type": "date"},
    "occurrences":    {"type": "integer"},
    "last_seen":      {"type": "date"},
    "whitelisted_by": {"type": "keyword"},
    "whitelisted_at": {"type": "date"},
    "whitelist_reason": {"type": "keyword"},
    "stale":          {"type": "boolean"},
}}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _fmt(iso):
    """Anzeige-Format mit Zone: 12.11.2026 11:14 (Europe/Berlin).

    Fällt auf UTC+Europe/Berlin zurück, falls TZ noch nicht gesetzt ist -
    sonst kommt beim ersten Aufruf der Rohwert heraus (Bug 12.11.).
    """
    if not iso:
        return None
    zone = TZ
    if zone is None:
        try:
            from zoneinfo import ZoneInfo
            zone = ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")
        except Exception:
            zone = timezone.utc
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(zone)
        name = getattr(zone, "key", "UTC")
        return dt.strftime("%d.%m.%Y %H:%M") + " (" + name + ")"
    except Exception:
        return iso


def _local(iso):
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ).isoformat()
    except Exception:
        return iso


def ensure_index():
    if client.indices.exists(index=ALERT_INDEX):
        client.indices.put_mapping(index=ALERT_INDEX, body=MAPPING)
    else:
        client.indices.create(index=ALERT_INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": MAPPING})
        print(f"[detect] Index {ALERT_INDEX} angelegt", flush=True)

    # eigener Index fuer Beobachtungen, mit Retention

    if not client.indices.exists(index=OBS_INDEX):
        client.indices.create(index=OBS_INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": MAPPING})
        print(f"[detect] Index {OBS_INDEX} angelegt", flush=True)


def _split_alert_observation(rows):
    """: Schwellen je Rollenklasse (Hermes).

    fest ab 20, mobil und stabil ab 40."""
    alerts, observations = [], []
    for r in rows:
        cls = role_class(r.get("asset_role"))
        need = CLASS_MIN_SCORE.get(cls, ALERT_MIN_SCORE)
        r["role_class"] = cls
        r["threshold_used"] = need
        if int(r.get("score") or 0) < need:
            observations.append(r)
        else:
            alerts.append(r)
    return alerts, observations


def _write_rows(rows):
    """Schreibt Alarm- oder Beobachtungs-Dokumente mit Dedup und Zaehler."""
    if not rows:
        return 0
    # Index pro Dokument bestimmen - Zeilen koennen verschiedene Klassen haben
    def _is_alert(r):
        need = r.get("threshold_used") or ALERT_MIN_SCORE
        return int(r.get("score") or 0) >= need

    # alle Zeilen einer Gruppe landen gemeinsam, weil der Aufrufer schon trennt

    existing = {}
    try:
        keys = [hashlib.sha1(("%s|%s|%s" % (r["rule"], r["asset_ip"],
                 r.get("domain") or "")).encode()).hexdigest() for r in rows]
        if keys:
            er = client.search(index="%s,%s" % (ALERT_INDEX, OBS_INDEX), body={
                "size": min(1000, len(keys)),
                "query": {"terms": {"dedup_key": keys}},
                "_source": ["dedup_key", "first_seen", "occurrences", "status"],
            })
            for h in er["hits"]["hits"]:
                existing[h["_source"].get("dedup_key")] = h["_source"]
    except Exception:
        pass

    body = []
    for r in rows:
        # interne Felder nicht in _source schreiben
        r.pop("_id", None)
        r.pop("_is_update", None)
        raw_key = "%s|%s|%s" % (r["rule"], r["asset_ip"], r.get("domain") or "")
        key = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()
        r["dedup_key"] = key
        r["dedup_raw"] = raw_key
        r["last_seen"] = r["@timestamp"]
        prev = existing.get(key)
        if prev:
            r["first_seen"] = prev.get("first_seen") or r["@timestamp"]
            r["occurrences"] = int(prev.get("occurrences") or 1) + 1
            if prev.get("status"):
                r["status"] = prev["status"]
        else:
            r["first_seen"] = r["@timestamp"]
            r["occurrences"] = 1
        if _alarmstufen is not None:
            ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
            st = _alarmstufen.stufe(
                r.get("rule"),
                ip=(r.get("client_ip") or r.get("domain")
                    or ev.get("from_ip") or r.get("asset_ip")),
                ti=ev.get("ti"), evidence=ev,
                bedrohungsziel=ev.get("bedrohungsziel") or ev.get("ziel_bedrohung"),
                alarmrelevant=r.get("alarmrelevant"),
            )
            r["alarm_stufe"] = st
            r["alarmrelevant"] = bool(_alarmstufen.alarmrelevant(st))
        idx = ALERT_INDEX if _is_alert(r) else OBS_INDEX
        body.append({"_index": idx, "_id": key, "_source": r})

    try:
        ok, errs = helpers.bulk(client, body, refresh=True,
                                raise_on_error=False, stats_only=False)
        if errs:
            print(f"[detect] BULK-FEHLER: {errs[0]}", flush=True)
        if any(d.get("_index") == ALERT_INDEX for d in body):
            try:
                import cache as _cache
                _cache.verwerfen_praefix("alerts:")
                _cache.verwerfen("latest_alerts", "cases", "kpi")
            except Exception:
                pass
        return ok
    except Exception as e:
        print(f"[detect] BULK-EXCEPTION: {str(e)[:120]}", flush=True)
        return 0


def prune_observations():
    """: Beobachtungen nach OBS_RETENTION_DAYS loeschen. Rohdaten bleiben in ndr-dns."""

    cutoff = (datetime.now(timezone.utc) - timedelta(days=OBS_RETENTION_DAYS)).isoformat()
    try:
        r = client.delete_by_query(index=OBS_INDEX, body={
            "query": {"range": {"last_seen": {"lt": cutoff}}}})
        n = r.get("deleted", 0)
        if n:
            print(f"[detect] {n} Beobachtungen aelter {OBS_RETENTION_DAYS} Tage entfernt", flush=True)
        return n
    except Exception:
        return 0


def domain_family(domain):
    """: Registrierbare Domain als Dienst-Familie.


    Vorher: letzte DREI Labels. Bei 'cdn3.signal.org' ergab das die Domain selbst,
    also nie eine Familie - 99 von 102 Alarmen hatten family_known: false.

    Jetzt: eTLD+1 (letzte zwei Labels, Ausnahmen wie co.uk beachten).
      cdn3.signal.org                      -> signal.org
      1d.tlu.dl.delivery.mp.microsoft.com  -> microsoft.com
    """
    return registrable_domain(domain)


def family_known_before(ip, domain, before_ts):
    """: Hat dieses Asset VOR dem Zeitfenster schon etwas aus derselben

    Dienst-Familie gefragt? Wenn ja, ist "neue Domain" nur ein neuer Subdomain-Name."""
    fam = domain_family(domain)
    # Nur eine echte Gruppierung zaehlt: die Familie muss sich von der Domain
    # unterscheiden. 'beispiel.test' hat die Familie 'beispiel.test' - das ist keine
    # Familie, sondern die Domain selbst.
    if not is_meaningful_family(domain, fam):
        return {"family": fam, "known": False, "examples": []}

    # /A-116: Direkte Abfrage statt Liste mit size:500.

    # Die alte Variante holte alle Domains des Assets als Aggregation und filterte
    # in Python - bei 720 Domains (192.0.2.193) war die Liste abgeschnitten und
    # eine bekannte Familie konnte in den fehlenden Eintraegen liegen.
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 5,
            "query": {"bool": {
                "filter": [
                    {"term": {"client_ip": ip}},
                    {"range": {"@timestamp": {"lt": before_ts}}},
                    _nicht_dublette(),
                ],
                "should": [
                    {"term": {"domain": fam}},
                    {"wildcard": {"domain": {"value": "*." + fam.lower()}}},
                ],
                "minimum_should_match": 1,
            }},
            "_source": ["domain"],
        })
        hits = [h["_source"].get("domain") for h in r["hits"]["hits"]
                if h["_source"].get("domain") and h["_source"].get("domain") != domain]
        return {"family": fam, "known": len(hits) > 0, "examples": hits[:5]}
    except Exception as e:
        # Hermes/Eigener Vorschlag: Der stille except sah wie ein korrektes
        # Ergebnis aus ("keine Familie"), war aber ein Abfragefehler. Genau
        # das hat beim Test von zu falschen Erfolgsmeldungen gefuehrt.

        print(f"[family] Abfrage fehlgeschlagen fuer {ip}/{domain}: {str(e)[:120]}",
              flush=True)
        return {"family": fam, "known": False, "examples": [], "error": str(e)[:120]}


def _severity_and_score(role, baseline_conf, domain_count):
    """Score aus nachvollziehbaren Beitraegen - kein ML, jede Zahl begruendet."""
    score = 0
    reasons = []

    # Rolle: Server sind kritischer als ein IoT-Stecker
    role_score = {"server": 25, "hypervisor": 25, "nas": 20, "firewall": 25,
                  "resolver": 20, "workstation": 15, "laptop": 12,
                  "scanner": 10, "phone": 8}.get(role or "", 5)
    score += role_score
    reasons.append({"factor": "role", "value": str(role or ""), "points": role_score})

    # Domain-Haeufigkeit: eine Domain, die 3x auftaucht, ist harmloser als eine Einzelne
    if domain_count <= 1:
        freq = 15
    elif domain_count <= 3:
        freq = 10
    else:
        freq = 5
    score += freq
    reasons.append({"factor": "rarity", "value": str(domain_count), "points": freq})

    # Konfidenz: gegen eine schwache Baseline ist der Alarm schwacher
    conf_score = {"high": 15, "medium": 10, "low": 5, "none": 0}.get(baseline_conf or "none", 0)
    score += conf_score
    reasons.append({"factor": "baseline_confidence", "value": str(baseline_conf or ""), "points": conf_score})

    if score >= 60:
        sev = "high"
    elif score >= 40:
        sev = "medium"
    elif score >= 20:
        sev = "low"
    else:
        sev = "info"
    return sev, score, reasons


def _resolve_domain_ip(domain):
    """Ziel-IP aus der gespeicherten DNS-Antwort. Kein Live-Lookup."""
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 1,
            "query": {"bool": {"filter": [{"term": {"domain": domain}},
                                          _nicht_dublette()]}},
            "sort": [{"@timestamp": "desc"}],
            "_source": ["answer"],
        })
        hits = r["hits"]["hits"]
        if not hits:
            return None
        ans = hits[0]["_source"].get("answer") or ""
        import re as _re
        m = _re.search(r"(?:A|answer)[]=]?\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})", ans)
        if m:
            return m.group(1)
        m = _re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", ans)
        return m.group(1) if m else None
    except Exception:
        return None


def _pair_has_other_rule(ip, domain, rule):
    """: Hat eine andere Regel fuer dasselbe (asset, domain) schon geschrieben?

    Ein Ereignis soll einen Alarm ergeben, nicht zwei."""
    try:
        r = client.count(index=ALERT_INDEX, body={"query": {"bool": {"must": [
            {"term": {"asset_ip": ip}},
            {"term": {"domain": domain}},
            {"bool": {"must_not": {"term": {"rule": rule}}}},
        ]}}})
        return r["count"] > 0
    except Exception:
        return False


def detect_new_domains():
    """Kernregel: Domain in den letzten LOOKBACK_MIN Minuten, die dieses Asset
    im gesamten Rohindex noch nie zuvor angefragt hat."""
    if not _lock.acquire(blocking=False):
        return None, "Lauf aktiv"
    try:
        ensure_index()
        now = datetime.now(timezone.utc)
        since = (now - timedelta(minutes=LOOKBACK_MIN)).isoformat()

        # 1. Neue DNS-Ereignisse im Zeitfenster
        r = client.search(index=DNS_INDEX, body={
            "size": 2000,
            "query": {"range": {"@timestamp": {"gte": since}}},
            "_source": ["@timestamp", "client_ip", "domain", "qtype", "client_name"],
        })
        events = [h["_source"] for h in r["hits"]["hits"]]
        if not events:
            return {"checked": 0, "alerts": 0}, None

        # 2. Assets + Baseline (confidence) laden
        assets = {}
        try:
            ar = client.search(index=ASSET_INDEX, body={"size": 500,
                              "query": {"match_all": {}}})
            for h in ar["hits"]["hits"]:
                assets[h["_source"].get("ip")] = h["_source"]
        except Exception:
            pass

        conf = {}
        try:
            br = client.search(index=BASELINE_INDEX, body={"size": 500,
                              "query": {"match_all": {}}})
            for h in br["hits"]["hits"]:
                s = h["_source"]
                conf[s.get("asset_ip")] = s.get("confidence", "none")
        except Exception:
            pass

        # 3. Pro (Asset, Domain): kam die Domain in den letzten N Minuten,
        #    aber nie davor?
        pairs = {}
        for e in events:
            ip, dom = e.get("client_ip"), e.get("domain")
            if not ip or not dom:
                continue
            pairs.setdefault((ip, dom), []).append(e)

        # A-120: Domains nach (Asset, Familie) gruppieren. 17 Subdomains von
        # beispiel.test im selben Fenster sind EIN Fall, nicht 17. Ohne diese
        # Gruppierung hing die Reduktion allein an der Historie - und die gibt
        # es beim ersten Auftreten nicht.
        fam_groups = {}
        for (ip, dom), evs in pairs.items():
            fam = domain_family(dom)
            key = (ip, fam if is_meaningful_family(dom, fam) else dom)
            fam_groups.setdefault(key, []).append((dom, evs))

        alerts = []
        checked = 0
        # A-120: pro (Asset, Familie) genau eine Bewertung.
        # Repraesentant ist die Domain mit den meisten Ereignissen.
        bewertungen = []
        for (ip, fam_key), gruppe in fam_groups.items():
            gruppe.sort(key=lambda x: len(x[1]), reverse=True)
            rep_dom, rep_evs = gruppe[0]
            bewertungen.append((ip, fam_key, rep_dom, rep_evs, len(gruppe)))

        for (ip, fam_key, dom, evs, n_subdomains) in bewertungen:
            # A-52: Assets ohne Baseline-Beobachtung nicht bewerten
            bconf = conf.get(ip, "none")
            if bconf == "none":
                continue
            checked += 1

            # A-43 Weg 2: gab es die Domain VOR dem Zeitfenster?
            try:
                chk = client.count(index=DNS_INDEX, body={
                    "query": {"bool": {"filter": [
                        {"term": {"client_ip": ip}},
                        {"term": {"domain": dom}},
                        {"range": {"@timestamp": {"lt": since}}},
                        _nicht_dublette(),
                    ]}}})
                earlier = chk["count"]
            except Exception:
                continue

            if earlier > 0:
                continue   # Domain war dem Asset schon bekannt

            # Cross-Rule-Dedup: nxdomain_loop hat dasselbe Paar schon bewertet

            if _pair_has_other_rule(ip, dom, "new_domain"):
                continue

            # Familien-Prüfung - neuer Subdomain-Name oder echtes Novum?

            fam = family_known_before(ip, dom, since)

            asset = assets.get(ip, {})
            role = asset.get("role")
            sev, score, reasons = _severity_and_score(role, bconf, len(evs))

            # TI-Anreicherung: Ziel-IP aus der DNS-Antwort, dann OTX/VT
            ti = {}
            try:
                import ti as ti_mod
                target_ip = _resolve_domain_ip(dom)
                if target_ip:
                    ti, ti_delta = ti_mod.enrich(target_ip, score)
                    if ti_delta:
                        score += ti_delta
                        reasons.append({"factor": "threat_intel",
                                        "value": str(target_ip), "points": ti_delta})
                        if score >= 60:
                            sev = "high"
                        elif score >= 40:
                            sev = "medium"
            except Exception as e:
                print(f"[detect] ti: {str(e)[:60]}", flush=True)

            # Bekannte Familie -> deutlich weniger Punkte
            deducted = False
            if fam["known"]:
                score = max(0, score - 20)
                reasons.append({"factor": "known_family", "value": fam["family"],
                                "points": -20})
                deducted = True
            elif n_subdomains > 1:
                # A-120: mehrere Subdomains derselben Familie im selben Fenster
                # sind ein Muster, kein Novum. 17 beispiel.test-Namen an einem
                # Asset sind EIN Befund, nicht 17.
                score = max(0, score - 20)
                reasons.append({"factor": "family_burst", "value": fam["family"],
                                "points": -20})
                deducted = True

            # A-115: Nach BEIDEN Zweigen neu berechnen - vorher stand das im elif
            # und lief nur bei unbekannter Familie. Ein Alarm mit bekannten
            # Subdomains behielt so seine alte Severity (medium bei Score 25).
            # Nur bei `deducted`, sonst wuerde die rollenabhaengige Schwelle aus
            # _severity_and_score ueberschrieben.
            if deducted:
                sev = ("high" if score >= 60 else
                       "medium" if score >= 40 else
                       "low" if score >= 20 else "info")

            meta = RULES["new_domain"]
            alerts.append({
                # F-8: Zeiten lokal speichern, konsistent zu allen anderen Indizes
                "@timestamp": _local(evs[0].get("@timestamp")),
                "rule": "new_domain",
                "rule_name": meta["name"],
                "rule_short": meta["short"],
                "asset_ip": ip,
                "asset_name": asset.get("hostname_override") or asset.get("hostname") or ip,
                "asset_role": role,
                "domain": dom,
                "qtype": evs[0].get("qtype"),
                "client_name": evs[0].get("client_name"),
                "first_seen_by": "dns",
                "baseline_conf": bconf,
                "severity": sev,
                "score": score,
                "status": "open",
                "evidence": {
                    "occurrences_in_window": len(evs),
                    "occurrences_before_window": earlier,
                    "window_minutes": LOOKBACK_MIN,
                    "domain_family": fam["family"],
                    "family_known": fam["known"],
                    "family_subdomains": n_subdomains,
                    "family_hint": fam["known"],   # A-118
                    "family_examples": fam["examples"],
                    "ti": ti,
                    "score_reasons": reasons,
                },
            })

        if alerts:
            # Score < 20 -> Beobachtung, sonst Alarm. Eigener Index.

            real, obs = _split_alert_observation(alerts)
            if real:
                _write_rows(real)
            if obs:
                n = _write_rows(obs)
                print(f"[detect] {n} Beobachtungen (Score < {ALERT_MIN_SCORE})", flush=True)
            if real:
                print(f"[detect] {len(real)} Alarme (Score >= {ALERT_MIN_SCORE})", flush=True)


        return {"checked": checked, "alerts": len(alerts)}, None
    except Exception as e:
        return None, str(e)[:160]
    finally:
        _lock.release()


# Rollenklassen (Hermes, 12.11.): Schwellen je Klasse
# "fest"     - Infrastruktur mit stabiler Kommunikation, neue Ziele sind auffaellig
# "mobil"    - Endgeraete mit Browser, wechseln staendig CDN-Hosts
# "stabil"   - Geraete ohne Browser, feste Hersteller-Endpunkte
FIXED_ROLES = {"server", "hypervisor", "firewall", "resolver", "nas",
               "switch"}                      # switch dazu, scanner raus (Hermes)
MOBILE_ROLES = {"phone", "laptop", "tablet", "workstation"}
STABLE_ROLES = {"iot", "light", "sensor", "tv", "appliance", "heating",
                "meter", "wallbox", "display", "shutter", "solar",
                "scanner", "speaker", "camera", "printer", "unknown"}

# Mindest-Schwelle je Klasse: "fest" meldet frueher
CLASS_MIN_SCORE = {
    "fixed":  20,
    "mobile": 40,
    "stable": 40,
}


def role_class(role):
    r = (role or "").lower()
    if r in FIXED_ROLES:
        return "fixed"
    if r in MOBILE_ROLES:
        return "mobile"
    return "stable"

# Bekannte, akzeptierte Faelle - erzeugen keinen Alarm mehr.
# Format: (client_ip, domain) oder (client_ip, "*")
# Die IP kommt aus der Umgebung, der Kurzname bleibt als Beiwerk.

# Als Funktion, damit eine Aenderung der Variablen ohne Neustart wirkt (A-148).
def suppress_rules():
    ips = settings.get("SUPPRESS_ASSETS") or []
    return {
        (ip, "*") for ip in ips
    }


class _SuppressView:
    """Mengen-Ersatz, der bei jedem Zugriff neu liest."""

    def __contains__(self, item):
        return item in suppress_rules()

    def __iter__(self):
        return iter(suppress_rules())

    def __len__(self):
        return len(suppress_rules())


SUPPRESS = _SuppressView()

# Grenze Alarm vs. Beobachtung (Hermes: "20, nicht 11")

ALERT_MIN_SCORE = settings.get("ALERT_MIN_SCORE")
OBS_INDEX = "ndr-observations"
OBS_RETENTION_DAYS = settings.get("OBS_RETENTION_DAYS")

NX_THRESHOLD = settings.get("NX_THRESHOLD")
NX_HIGH = settings.get("NX_HIGH")
NX_WINDOW_MIN = settings.get("NX_WINDOW_MIN")


def detect_nxdomain_loop():
    """Regel 2 (Hermes ): Ein Geraet fragt wiederholt denselben Namen,

    der nicht existiert. Schwelle: >=50 Treffer im Fenster."""
    if not _lock.acquire(blocking=False):
        return None, "Lauf aktiv"
    try:
        ensure_index()
        now = datetime.now(timezone.utc)
        since = (now - timedelta(minutes=NX_WINDOW_MIN)).isoformat()

        r = client.search(index=DNS_INDEX, body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": since}}},
                # im neuen Schema heisst es `status` mit den Werten

                # blockiert|erlaubt|cache; NXDOMAIN steht in `status_roh`.
                {"bool": {"should": [
                    {"term": {"status_roh": "NXDOMAIN"}},
                    {"term": {"status": "NXDOMAIN"}},
                    # Seit der DNS-Quellen-Erweiterung traegt der Index den
                    # rohen Rcode (AdGuard: "NXDOMAIN" bzw. "3").
                    {"terms": {"rcode": ["NXDOMAIN", "NXDomain", "NX", "3"]}}],
                    "minimum_should_match": 1}},
                _nicht_dublette(),
            ]}},
            "aggs": {"pairs": {
                "composite": {"size": 500, "sources": [
                    {"client": {"terms": {"field": "client_ip"}}},
                    {"dom": {"terms": {"field": "domain"}}},
                ]},
            }},
        })
        buckets = r["aggregations"]["pairs"]["buckets"]

        assets = {}
        try:
            ar = client.search(index=ASSET_INDEX, body={"size": 500,
                              "query": {"match_all": {}}})
            for h in ar["hits"]["hits"]:
                assets[h["_source"].get("ip")] = h["_source"]
        except Exception:
            pass

        alerts = []
        checked = 0
        for b in buckets:
            cnt = b["doc_count"]
            if cnt < NX_THRESHOLD:
                continue
            checked += 1
            ip = b["key"]["client"]
            dom = b["key"]["dom"]
            if (ip, dom) in SUPPRESS or (ip, "*") in SUPPRESS:
                continue
            asset = assets.get(ip, {})
            role = asset.get("role")

            # config_hint: Name ohne Punkt -> meist fehlende Suchdomain
            config_hint = "." not in dom

            reasons = []
            if role in FIXED_ROLES:
                reasons.append({"factor": "role_fixed", "value": str(role), "points": 30})
            else:
                reasons.append({"factor": "role_other", "value": str(role or ""), "points": 10})
            if cnt >= 200:
                reasons.append({"factor": "rate_high", "value": str(cnt), "points": 20})
            if config_hint:
                reasons.append({"factor": "config_hint", "value": "no_dot", "points": -10})

            score = max(0, sum(x["points"] for x in reasons))
            sev = "high" if cnt >= NX_HIGH else ("medium" if score >= 40 else "low")

            # Dedup wie in new_domain: SHA1-Hash
            meta = RULES["nxdomain_loop"]
            raw_key = "%s|%s|%s" % ("nxdomain_loop", ip, dom)
            key = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()
            alerts.append({
                "_dedup_key": key,
                "_dedup_raw": raw_key,
                "@timestamp": now.astimezone(TZ).isoformat(),
                "rule": "nxdomain_loop",
                "rule_name": meta["name"],
                "rule_short": meta["short"],
                "asset_ip": ip,
                "asset_name": asset.get("hostname_override") or asset.get("hostname") or ip,
                "asset_role": role,
                "domain": dom,
                "qtype": None,
                "client_name": None,
                "first_seen_by": "dns",
                "baseline_conf": None,
                "severity": sev,
                "score": score,
                "status": "open",
                "evidence": {
                    "occurrences_in_window": cnt,
                    "window_minutes": NX_WINDOW_MIN,
                    "config_hint": config_hint,
                    "score_reasons": reasons,
                },
            })

        if alerts:
            real, obs = _split_alert_observation(alerts)
            if real:
                _write_rows(real)
                print(f"[detect] nxdomain: {len(real)} Alarme", flush=True)
            if obs:
                _write_rows(obs)
                print(f"[detect] nxdomain: {len(obs)} Beobachtungen", flush=True)


        return {"checked": checked, "alerts": len(alerts)}, None
    except Exception as e:
        return None, str(e)[:160]
    finally:
        _lock.release()


def _asset_zu(ip):
    """Asset zu einer IP, falls bekannt. Für „fremde Adresse" im Alarm."""
    try:
        import ipaddress
        ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1, "query": {"term": {"ip": ip}},
            "_source": ["ip", "hostname", "role"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def detect_ha_login_fail():
    """: wiederholte Fehlanmeldungen an Home Assistant.


    Ab HA_MIN_TREFFER Ereignissen im Fenster entsteht EIN Alarm je Absender-IP.
    `attempt_count` wird mitgeschrieben, aber nicht aufsummiert: der Parser
    liefert je Meldung eine Zeile, HA fasst gleiche Meldungen selbst zusammen.
    """
    if not _lock.acquire(blocking=False):
        return None, "Lauf aktiv"
    try:
        ensure_index()
        seit = (datetime.now(timezone.utc) -
                timedelta(minutes=HA_FENSTER_MIN)).isoformat()
        try:
            r = client.search(index=SYSLOG_INDEX, body={
                "size": 1000,
                "query": {"bool": {"filter": [
                    {"range": {"@timestamp": {"gte": seit}}},
                    {"terms": {"source_kind": ["homeassistant", "ha"]}},
                    {"term": {"action": "login_fail"}},
                    {"term": {"outcome": "fail"}},
                ]}},
                "sort": [{"@timestamp": "desc"}],
                "_source": ["@timestamp", "source_ip", "from_ip", "user",
                            "attempt_count", "message", "app", "event_type"],
            })
        except Exception as e:
            return None, f"ndr-syslog nicht lesbar: {str(e)[:100]}"
        events = [h["_source"] for h in r["hits"]["hits"]]
        if not events:
            return {"checked": 0, "alerts": 0}, None

        gruppen = {}
        for e in events:
            ip = e.get("from_ip")
            # HA selbst ist nicht der Absender, der es versucht.
            if not ip or ip == e.get("source_ip"):
                continue
            gruppen.setdefault(ip, []).append(e)

        rows = []
        for ip, evs in gruppen.items():
            if len(evs) < HA_MIN_TREFFER:
                continue
            n = len(evs)
            punkte = min(HA_GEWICHT_DECKEL,
                         HA_GEWICHT + HA_GEWICHT_SCHRITT * (n - 1))
            stufe = ("low" if n < HA_STUFE_AB_MEDIUM
                     else "medium" if n < HA_STUFE_AB_HIGH else "high")
            # Angegriffen wird der Server, nicht der Absender: der Alarm haengt
            # am HA-Asset, der Client steht als Indikator daneben. Ein Alarm je
            # Client (dedup ueber `domain`), sonst fallen fuenf Angreifer zu einem
            # Eintrag zusammen.
            neueste = max(evs, key=lambda x: str(x.get("@timestamp") or ""))
            ziel_ip = neueste.get("source_ip") or ip
            asset = _asset_zu(ziel_ip) or {}
            client_asset = _asset_zu(ip) or {}
            user = next((x.get("user") for x in evs if x.get("user")), None)
            rows.append({
                "@timestamp": _local(neueste.get("@timestamp")),
                "rule": "ha_login_fail",
                "rule_name": RULES["ha_login_fail"]["name"],
                "rule_short": RULES["ha_login_fail"]["short"],
                # Das Ziel ist der HA-Server; der Absender ist der Indikator.
                "asset_ip": ziel_ip,
                "asset_name": asset.get("hostname_override") or asset.get("hostname") or ziel_ip,
                "asset_role": asset.get("role") or "server",
                "domain": ip,
                "client_ip": ip,
                "client_name": client_asset.get("hostname"),
                "source": "syslog",
                "first_seen_by": "syslog",
                "severity": stufe,
                "score": punkte,
                # Eigene Schwelle der Regel: 16 Punkte sind ein Alarm, auch
                # wenn sie das Risikokonto (40-60) nicht über die Schwelle heben.
                "threshold_used": HA_MIN_TREFFER,
                "role_class": "auth",
                "status": "open",
                "title": f"Fehlanmeldung von {ip}",
                "text": (f"Fehlanmeldung an Home Assistant: Quell-IP {ip}, "
                         f"Benutzer {user or 'unbekannt'}."),
                "evidence": {
                    "occurrences_in_window": len(evs),
                    "occurrences_before_window": 0,
                    "window_minutes": HA_FENSTER_MIN,
                    "from_ip": ip,
                    "source_ip": neueste.get("source_ip"),
                    "client_name": client_asset.get("hostname"),
                    "user": user,
                    "attempt_count": sum(int(x.get("attempt_count") or 1)
                                         for x in evs),
                    "asset_bekannt": bool(asset),
                },
            })

        if rows:
            n = _write_rows(rows)
            print(f"[detect] ha_login_fail: {len(rows)} Alarm(e), "
                  f"{n} geschrieben", flush=True)
        return {"checked": len(events), "alerts": len(rows)}, None
    except Exception as e:
        return None, str(e)[:160]
    finally:
        _lock.release()


# Agent stumm, obwohl das Geraet da ist.

#
# WARUM: am 13.12. waren zwoelf Geraete 43 h stumm und niemand hat es
# gemerkt. Eine reine 6-h-Regel waere aber falsch: ein PC, der nachts aus
# ist, meldet sich morgens wieder und wuerde jeden Abend Alarm ausloesen.
#
# DESHALB zwei Bedingungen:
#   1. Agent meldet sich seit mehr als STUMM_STUNDEN nicht, UND
#   2. das Geraet ist im Netz sichtbar (last_seen frisch, Quelle nicht der
#      Agent selbst - UniFi, DNS oder Beleg aus dem Sammellauf).
# Ist der PC einfach aus, fehlt Bedingung 2 und es kommt kein Alarm.
STUMM_STUNDEN = int(settings.get("AGENT_STUMM_STUNDEN") or 6)
STUMM_NETZ_MIN = int(settings.get("AGENT_STUMM_NETZ_MIN") or 30)
AGENT_STUMM_RULE = "agent_stumm"


def _als_dt(v):
    """Zeitstempel tolerant lesen: Epoch-Sekunden oder ISO.

    ndr-assets speichert last_seen als Epoch (1796880781), Alarme als ISO.
    Ohne diese Unterscheidung hielt die Regel jedes Geraet fuer "aus".
    """
    if v is None:
        return None
    if isinstance(v, (int, float)):
        try:
            return datetime.fromtimestamp(float(v), timezone.utc)
        except Exception:
            return None
    s = str(v).strip()
    if s.isdigit():
        try:
            return datetime.fromtimestamp(float(s), timezone.utc)
        except Exception:
            return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def _leise_zeit(sekunden):
    h = sekunden / 3600.0
    if h < 48:
        return f"{h:.0f} h"
    return f"{h / 24:.0f} Tage"


def detect_agent_stumm():
    """: Alarm nur, wenn der Agent schweigt und das Geraet da ist."""

    _lock.acquire()
    try:
        jetzt_dt = datetime.now(timezone.utc)
        # 1. letzte Agentenmeldung je Geraet
        try:
            hb = client.search(index="ndr-host", body={
                "size": 0,
                "query": {"term": {"source": "agent"}},
                "aggs": {"a": {"terms": {"field": "asset_id", "size": 2000},
                               "aggs": {"l": {"max": {"field": "ts"}}}}},
            })
        except Exception as e:
            return None, str(e)[:150]
        letzte = {}
        for b in hb["aggregations"]["a"]["buckets"]:
            w = b["l"].get("value_as_string")
            if w:
                letzte[str(b["key"])] = w
        if not letzte:
            return {"checked": 0, "alerts": 0}, None

        # 2. Geraete mit Netzbeleg
        try:
            ar = client.search(index=ASSET_INDEX, body={
                "size": 2000,
                "_source": ["asset_key", "hostname", "last_seen",
                            "last_seen_quelle", "rolle",
                            # Online-Flag des Controllers ist der

                            # beste Beleg, dass der Rechner laeuft.
                            "praesenz", "ip", "host"],
            })
        except Exception as e:
            return None, str(e)[:150]
        geraete = {}
        for h in ar["hits"]["hits"]:
            s = h["_source"]
            for k in (s.get("asset_key"), s.get("hostname")):
                if k:
                    geraete[str(k)] = s

        rows, offen, frisch = [], [], []
        for aid, ts in letzte.items():
            d = _als_dt(ts)
            if d is None:
                continue
            stumm_s = (jetzt_dt - d).total_seconds()
            stumm_h = stumm_s / 3600.0
            if stumm_h < STUMM_STUNDEN:
                frisch.append(aid)
                continue
            g = geraete.get(aid) or {}
            ls = g.get("last_seen")
            quelle = g.get("last_seen_quelle") or ""
            pz = (g.get("praesenz") or {})
            online_flag = pz.get("online") is True
            dl = _als_dt(ls)
            netz_min = ((jetzt_dt - dl).total_seconds() / 60.0
                        if dl else None)
            # Netzbeleg: Controller sagt "online" ODER ein fremder Beleg
            # (UniFi/DNS) ist frisch. Der eigene Heartbeat zaehlt NICHT -
            # sonst beweist der stumme Agent seine eigene Anwesenheit.
            beleg = online_flag or (
                netz_min is not None and netz_min <= STUMM_NETZ_MIN
                and quelle != "agent")
            # Geraet ist aus: kein Netzbeleg -> kein Alarm.
            if not beleg:
                offen.append(aid)
                continue
            if netz_min is None:
                netz_min = 0.0
            hostname = g.get("hostname") or aid
            # Wenn der Grund bekannt ist, gleich hinschreiben. Am

            # 13.12. war es ein gesperrtes Token - dann hilft der Knopf auf
            # der Agentenseite, nicht die Suche im Journal.
            hinweis = ""
            try:
                tr = client.search(index="ndr-tokens", body={
                    "size": 5, "query": {"term": {"asset_id": aid}},
                    "_source": ["gesperrt", "gesperrt_von"]})
                if any(h["_source"].get("gesperrt") for h in tr["hits"]["hits"]):
                    hinweis = (" Ursache: Geraetetoken gesperrt - auf der "
                               "Agentenseite \"Zugang freigeben\".")
            except Exception:
                pass
            rows.append({
                "rule": AGENT_STUMM_RULE,
                "title": (f"Agent stumm seit {_leise_zeit(stumm_s)}, "
                          f"Geraet aber im Netz"),
                "text": (f"{hostname}: seit {_leise_zeit(stumm_s)} keine "
                         f"Agentenmeldung, im Netz zuletzt vor "
                         f"{netz_min:.0f} min gesehen ({quelle or 'unbekannt'}). "
                         f"Der Rechner laeuft, der Agent nicht." + hinweis),
                "severity": "medium",
                "score": 50,
                "threshold_used": 50,
                "asset_ip": aid,
                "asset_name": hostname,
                "role_class": "agent",
                "status": "open",
                "@timestamp": jetzt_dt.isoformat(),
                "first_seen_by": "detector",
                "evidence": {
                    "occurrences_in_window": 1,
                    "occurrences_before_window": 0,
                    "stumm_stunden": round(stumm_h, 1),
                    "letzte_meldung": ts,
                    "netz_gesehen_vor_min": round(netz_min),
                    "netz_quelle": quelle,
                    "asset_bekannt": bool(g),
                },
            })

        if rows:
            n = _write_rows(rows)
            print(f"[detect] agent_stumm: {len(rows)} Alarm(e), {n} geschrieben",
                  flush=True)

        # 3. Alarm schliessen, sobald der Agent wieder meldet.
        if frisch:
            try:
                client.update_by_query(index=ALERT_INDEX, body={
                    "query": {"bool": {"must": [
                        {"term": {"rule": AGENT_STUMM_RULE}},
                        {"term": {"status": "open"}},
                        {"terms": {"asset_ip": frisch}},
                    ]}},
                    "script": {"source":
                        "ctx._source.status = 'closed'; "
                        "ctx._source.closed_reason = 'automatisch: Agent meldet wieder'; "
                        "ctx._source.closed_at = params.t",
                        "params": {"t": jetzt_dt.isoformat()}},
                }, refresh=True)
                try:
                    import cache as _cache
                    _cache.verwerfen_praefix("alerts:")
                except Exception:
                    pass
            except Exception:
                pass

        return {"checked": len(letzte), "alerts": len(rows),
                "aus": len(offen)}, None
    except Exception as e:
        return None, str(e)[:160]
    finally:
        _lock.release()


def _loop():
    print(f"[detect] gestartet - alle {INTERVAL_MIN} min, Fenster {LOOKBACK_MIN} min", flush=True)
    while not _stop.is_set():
        try:
            res, err = detect_new_domains()
            if err:
                print(f"[detect] new_domain Fehler: {err}", flush=True)
            elif res:
                print(f"[detect] new_domain: {res['checked']} geprueft, {res['alerts']} Alarme", flush=True)

            time.sleep(2)
            res2, err2 = detect_nxdomain_loop()
            if err2:
                print(f"[detect] nxdomain_loop Fehler: {err2}", flush=True)
            elif res2 and res2.get("alerts"):
                print(f"[detect] nxdomain_loop: {res2['alerts']} Alarme", flush=True)

            time.sleep(2)
            res3, err3 = detect_ha_login_fail()
            if err3:
                print(f"[detect] ha_login_fail Fehler: {err3}", flush=True)
            elif res3 and res3.get("alerts"):
                print(f"[detect] ha_login_fail: {res3['alerts']} Alarm(e)",
                      flush=True)

            time.sleep(2)
            res4, err4 = detect_agent_stumm()
            if err4:
                print(f"[detect] agent_stumm Fehler: {err4}", flush=True)
            elif res4:
                print(f"[detect] agent_stumm: {res4['checked']} Geraete, "
                      f"{res4['alerts']} Alarm(e), {res4.get('aus', 0)} aus",
                      flush=True)

            prune_observations()

            # Whitelist NACH dem Detektor anwenden

            try:
                import lifecycle
                wl = lifecycle.apply_whitelist()
                if wl.get("marked"):
                    print(f"[detect] {wl['marked']} Alarme per Whitelist ausgeblendet", flush=True)
            except Exception as e:
                print(f"[detect] whitelist: {str(e)[:80]}", flush=True)
        except Exception as e:
            print(f"[detect] {e}", flush=True)
        _stop.wait(INTERVAL_MIN * 60)


def start():
    threading.Thread(target=_loop, name="detector", daemon=True).start()


@router.post("/api/alerts/detect")
def api_detect():
    if _lock.locked():
        return JSONResponse({"error": "Lauf aktiv"}, status_code=409)
    r1, e1 = detect_new_domains()
    time.sleep(1)
    r2, e2 = detect_nxdomain_loop()
    time.sleep(1)
    r3, e3 = detect_ha_login_fail()
    return {"new_domain": r1 or {"error": e1},
            "nxdomain_loop": r2 or {"error": e2},
            "ha_login_fail": r3 or {"error": e3}}


# Spalten der Alarmliste. Reihenfolge: ES-Feld, Typ für unmapped_type,

# Vorgabe-Richtung (Zeit und Score absteigend, Text aufsteigend).
SORT_ALARME = {
    "zeit":      ("@timestamp", "date", "desc"),
    "score":     ("risk_score", "long", "desc"),
    "schwere":   ("severity", "keyword", "asc"),
    "regel":     ("rule", "keyword", "asc"),
    # asset_id und indicator sind text mit keyword-Unterfeld - auf dem
    # text-Feld verweigert OpenSearch das Sortieren.
    "asset":     ("asset_id.keyword", "keyword", "asc"),
    "indikator": ("indicator.keyword", "keyword", "asc"),
}


def _query_alerts(severity=None, status="open", limit=200, include_whitelisted=False,
                  sort="", richtung="", stufe=None, von=None, bis=None):
    must = []
    if severity:
        must.append({"term": {"severity": severity}})
    if status and status != "all":
        must.append({"term": {"status": status}})
    # Whitelisted standardmäßig ausblenden (A-86: bestehende bleiben, nur Markierung)
    if not include_whitelisted:
        must.append({"bool": {"must_not": {"exists": {"field": "whitelisted_by"}}}})
    # Zustaende gehoeren auf die Geraeteseite, nicht in die Alarmliste.

    # Der Collector setzt `alarmrelevant: false` seit - gelesen hat es

    # bisher niemand, deshalb standen WLAN-Dauerzustaende (iPhone meldet sich
    # 400-mal am Tag an, das ist normales Verhalten) weiter in der Liste.
    st = str(stufe or "").strip().lower()
    if st == "tagesmeldung":
        must.append({"match": {"alarm_stufe": "tagesmeldung"}})
    elif st == "anzeige":
        must.append({"bool": {"should": [
            {"match": {"alarm_stufe": "anzeige"}},
            {"bool": {"must": [
                {"term": {"alarmrelevant": False}},
                {"bool": {"must_not": {"match": {"alarm_stufe": "tagesmeldung"}}}},
            ]}},
        ], "minimum_should_match": 1}})
    elif st == "alarm":
        must.append({"bool": {"should": [
            {"term": {"alarmrelevant": True}},
            {"bool": {"must_not": {"exists": {"field": "alarmrelevant"}}}},
        ], "minimum_should_match": 1}})
        must.append({"bool": {"must_not": [
            {"match": {"alarm_stufe": "tagesmeldung"}},
            {"match": {"alarm_stufe": "anzeige"}},
        ]}})
    else:
        must.append({"bool": {"should": [
            {"term": {"alarmrelevant": True}},
            {"bool": {"must_not": {"exists": {"field": "alarmrelevant"}}}},
        ], "minimum_should_match": 1}})
    if von or bis:
        bereich = {}
        if von:
            bereich["gte"] = str(von)
        if bis:
            bereich["lte"] = str(bis)
        must.append({"range": {"@timestamp": bereich}})
    # sortierbare Spalten. Feld, Typ (für fehlende Werte) und Vorgabe.

    feld, typ, vorgabe = SORT_ALARME.get(sort, SORT_ALARME["zeit"])
    r = str(richtung or "").lower()
    if r not in ("asc", "desc"):
        r = vorgabe
    if sort == "schwere":
        # Alphabetisch wäre „high, low, medium" - die Stufe braucht eine
        # Rangfolge. Index 0 = kritisch.
        sortierung = [{"_script": {
            "type": "number", "order": r,
            "script": {"lang": "painless",
                       "source": "def m=['critical','high','medium','low','info'];"
                                 " if (doc['severity'].size()==0) { return 9 }"
                                 " return m.indexOf(doc['severity'].value)"}}}]
    else:
        sortierung = [{feld: {"order": r, "unmapped_type": typ}}]
    if feld != "@timestamp":
        sortierung.append({"@timestamp": {"order": "desc",
                                          "unmapped_type": "date"}})
    body = {"size": limit, "sort": sortierung}
    body["query"] = {"bool": {"must": must}} if must else {"match_all": {}}
    try:
        r = client.search(index=ALERT_INDEX, body=body)
        items = []
        for h in r["hits"]["hits"]:
            src = dict(h["_source"])
            # F-8: einheitlich lokal anzeigen
            src["@timestamp"] = _local(src.get("@timestamp"))
            src["time_display"] = _fmt(src.get("@timestamp"))
            src["_id"] = h["_id"]
            # Alarme ohne `evidence` liessen die Seite mit 503 stehen:
            # die Vorlage liest `a.evidence.occurrences_in_window` und laeuft
            # bei fehlendem Feld in eine UndefinedError. Ein Systemalarm hat
            # keine Evidenz - er hat einen Grund im Text.
            if not isinstance(src.get("evidence"), dict):
                src["evidence"] = {}
            src.setdefault("score", src.get("risk_score") or 0)
            items.append(src)
        # Hermes-Einwand 1: ausgeblendete separat zaehlen
        hidden = 0
        try:
            hr = client.count(index=ALERT_INDEX, body={
                "query": {"bool": {"must": [
                    {"exists": {"field": "whitelisted_by"}}]}}})
            hidden = hr["count"]
        except Exception:
            pass
        return {"total": r["hits"]["total"]["value"],
                "hidden_by_whitelist": hidden, "items": items}
    except Exception:
        return {"total": 0, "items": []}


@router.get("/api/observations")
def api_observations(limit: int = 200):
    """: Beobachtungen - Score unter der Alarm-Schwelle, kein Status."""

    try:
        r = client.search(index=OBS_INDEX, body={
            "size": limit, "sort": [{"@timestamp": "desc"}]})
        items = []
        for h in r["hits"]["hits"]:
            src = dict(h["_source"])
            src["time_display"] = _fmt(src.get("@timestamp"))
            src["_id"] = h["_id"]
            items.append(src)
        return {"total": r["hits"]["total"]["value"],
                "threshold": ALERT_MIN_SCORE, "items": items}
    except Exception:
        return {"total": 0, "threshold": ALERT_MIN_SCORE, "items": []}


@router.get("/api/alerts")
def api_alerts(severity: str = None, status: str = "open", limit: int = 200):
    return _query_alerts(severity=severity, status=status, limit=limit)


def _alert_by_id(alert_id):
    try:
        r = client.get(index=ALERT_INDEX, id=alert_id)
        return r["_source"], alert_id
    except Exception:
        return None, None


def _asset_fuer_alarm(a):
    """Asset zum Alarm: asset_ip, sonst asset_id (oft MAC) ueber Kennungen."""
    import ipaddress
    kenn = [str(x).strip() for x in (a.get("asset_ip"), a.get("asset_id"))
            if str(x or "").strip()]
    if not kenn:
        return None
    should = []
    for feld in ("asset_id", "asset_key", "mac", "macs", "uuid"):
        should.append({"terms": {feld: kenn}})
    ips = []
    for k in kenn:
        try:
            ipaddress.ip_address(k)
            ips.append(k)
        except Exception:
            pass
    if ips:
        should.extend([{"terms": {"ip": ips}},
                       {"terms": {"ip_alt": ips}},
                       {"terms": {"ips": ips}}])
    try:
        ar = client.search(index=ASSET_INDEX, body={
            "size": 1, "query": {"bool": {"should": should,
                                           "minimum_should_match": 1}}})
        hits = (ar.get("hits") or {}).get("hits") or []
        return hits[0].get("_source") if hits else None
    except Exception:
        return None


def build_alert_detail(alert_id):
    """Alles, was zum Verstehen eines Alarms noetig ist - inklusive der Frage,
    warum die Domain als neu gilt und was das Asset sonst so tut."""
    a, aid = _alert_by_id(alert_id)
    if not a:
        return None

    asset = _asset_fuer_alarm(a)
    if asset:
        a["asset_name"] = (asset.get("hostname_override")
                           or asset.get("hostname") or a.get("asset_name")
                           or a.get("asset_ip") or a.get("asset_id"))
        if asset.get("ip"):
            a["asset_ip"] = asset.get("ip")
    ip = a.get("asset_ip") or a.get("asset_id")
    dom = a.get("domain")
    ev = a.get("evidence") or {}

    # Roh-Belege: die konkreten DNS-Eintraege im Zeitfenster
    occurrences = []
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 50,
            "query": {"bool": {"filter": [
                {"term": {"client_ip": ip}}, {"term": {"domain": dom}},
                _nicht_dublette()]}},
            "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp", "qtype", "status", "reason",
                        "answer", "upstream", "blocked"],
        })
        occurrences = [{"t": _local(h["_source"].get("@timestamp")),
                        **{k: h["_source"].get(k) for k in
                           ("qtype", "status", "reason", "answer", "upstream", "blocked")}}
                       for h in r["hits"]["hits"]]
    except Exception:
        pass

    # Was fragt dieses Asset sonst? (Top-Domains zum Vergleich)
    other_domains = []
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0, "query": {"term": {"client_ip": ip}},
            "aggs": {"d": {"terms": {"field": "domain", "size": 15}}}})
        other_domains = [{"domain": b["key"], "count": b["doc_count"]}
                         for b in r["aggregations"]["d"]["buckets"]]
    except Exception:
        pass

    # Baseline-Kontext
    base = None
    try:
        br = client.search(index=BASELINE_INDEX, body={
            "size": 1, "query": {"term": {"asset_ip": ip}}})
        if br["hits"]["hits"]:
            base = br["hits"]["hits"][0]["_source"]
    except Exception:
        pass

    # Asset-Kontext
    # Der Name kommt aus dem Asset von JETZT, auch wenn der Alarm

    # unter einer MAC laeuft. `hostname_override` gewinnt.
    if asset:
        a["asset_name"] = (asset.get("hostname_override")
                           or asset.get("hostname") or a.get("asset_name")
                           or a.get("asset_ip") or a.get("asset_id"))

    # Risiko-Alarme führen den Score als `risk_score`; die Seite liest `score`.
    a.setdefault("score", a.get("risk_score") or 0)
    a["severity_de"] = {
        "critical": "kritisch", "high": "hoch", "medium": "mittel",
        "low": "niedrig", "info": "info",
    }.get(str(a.get("severity") or "").lower(), str(a.get("severity") or "-"))

    # „Was ist passiert" und „Was zu tun ist" in Klartext - eine Stelle

    # (erklaerung.py), dieselbe für jeden Alarm.
    try:
        import erklaerung
        a["hilfe"] = erklaerung.fuer_alarm(a)
    except Exception:
        a["hilfe"] = {"regeln": [], "was": [], "tun": []}

    # /: Herkunft der Regel - Netz, Agent, System oder importiert.

    try:
        import rules as rules_mod
        rid = a.get("rule") or ((a.get("rule_ids") or [None])[0])
        reg = rules_mod.finde(rid) if rid else None
        a["familie"] = rules_mod.familie(reg) if reg else ""
        if reg:
            a["regel_autor"] = reg.get("author") or ""
            a["regel_sigma"] = reg.get("sigma_id") or ""
            a["regel_lizenz"] = reg.get("license") or ""
    except Exception:
        a["familie"] = ""

    # F-8: Falls der Alarm noch einen UTC-Zeitstempel traegt, fuer die Anzeige wandeln.
    # Idempotent: bereits lokale Werte mit +01:00 bleiben unveraendert.
    a = dict(a)
    a["@timestamp_display"] = _local(a.get("@timestamp"))
    a["time_display"] = _fmt(a.get("@timestamp"))

    # Stufe A: Zeitachse ±30 min, DNS→Flow-Verknüpfung, Rohbelege

    av = {"events": [], "links": [], "raw_flows": [], "raw_dns": [],
          "counts": {}, "window": None, "note": None, "truncated": False}
    ctx = {"profile": None, "findings": [], "risk": None}
    try:
        import alert_view
        av = alert_view.build(client, TZ, ip, (asset or {}).get("mac"),
                              a.get("@timestamp"), from_ip=(ev or {}).get("from_ip"))
        ctx = alert_view.context(client, ip)
    except Exception as e:
        av["note"] = f"Zeitachse nicht verfügbar: {str(e)[:60]}"

    return {"alert": a, "alert_id": aid,
            "rule_meta": RULES.get(a.get("rule")),
            "occurrences": occurrences,
            "other_domains": other_domains,
            "baseline": base, "asset": asset,
            "timeline": av["events"], "links": av["links"],
            "raw_flows": av["raw_flows"], "raw_dns": av["raw_dns"],
            "av_counts": av["counts"], "window": av["window"],
            "av_note": av["note"], "av_truncated": av["truncated"],
            "ctx_profile": ctx["profile"], "ctx_findings": ctx["findings"],
            "ctx_risk": ctx["risk"]}


@router.get("/api/alerts/{alert_id}")
def api_alert_detail(alert_id: str):
    d = build_alert_detail(alert_id)
    if d is None:
        return JSONResponse({"error": "nicht gefunden"}, status_code=404)
    return d


@router.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail_page(request: Request, alert_id: str):
    d = build_alert_detail(alert_id)
    if d is None:
        return HTMLResponse("<h1>Alarm nicht gefunden</h1>", status_code=404)
    return templates.TemplateResponse("alert_detail.html", {"request": request, **d})


EVENTS_PER_PAGE = 25


def _seiten(alerts, seite):
    """: Ereignisse im Alarm, 25 je Seite - blättern statt abschneiden."""

    gesamt = len(alerts or [])
    seiten = max(1, (gesamt + EVENTS_PER_PAGE - 1) // EVENTS_PER_PAGE)
    try:
        seite = int(seite)
    except (TypeError, ValueError):
        seite = 1
    seite = max(1, min(seite, seiten))
    von = (seite - 1) * EVENTS_PER_PAGE
    bis = min(von + EVENTS_PER_PAGE, gesamt)
    return {"liste": (alerts or [])[von:bis], "seite": seite,
            "seiten": seiten, "gesamt": gesamt, "von": von + 1,
            "bis": bis}


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, severity: str = None, sort: str = "schwere",
                dir: str = "", gruppe: str = "", alarm: str = "",
                seite: int = 1, hinweise: int = 0, stufe: str = "",
                von: str = "", bis: str = ""):
    """: Ein Alarm ist eine Regel über Geräte hinweg.


    Alte Links `?gruppe=<asset|familie>` werden auf den passenden Alarm
    umgeleitet. Die Detailseite folgt (Kopf, Verlauf, Betroffene,

    Zusammenhang, Ereignisse).
    """
    try:
        import cases as cases_mod
        import cache as _cache
        result = _cache.hole(
            f"alerts:{severity or ''}:{sort or 'schwere'}:{dir or ''}:{int(bool(hinweise))}:{stufe or ''}:{von or ''}:{bis or ''}", 60,
            lambda: cases_mod.build_cases(severity=severity,
                                          sort=sort or "schwere",
                                          richtung=dir,
                                          hinweise=bool(hinweise),
                                          stufe=stufe or None,
                                          von=von or None, bis=bis or None))

        if gruppe and not alarm:
            alt = cases_mod._resolve_old_key(result, gruppe)
            if alt:
                ziel = "/alerts?alarm=" + quote(alt["key"], safe="")
                if severity:
                    ziel += "&severity=" + quote(severity)
                return RedirectResponse(ziel, status_code=302)
            ziel = "/alerts" + (f"?severity={quote(severity)}" if severity else "")
            return RedirectResponse(ziel, status_code=302)

        ausgewaehlt = cases_mod._find_case(result, alarm) if alarm else None
        if alarm and ausgewaehlt is None:
            return RedirectResponse("/alerts", status_code=302)

        alarm_seiten = _seiten(
            ausgewaehlt.get("alerts") if ausgewaehlt else [], seite)
        verlauf = cases_mod.verlauf(ausgewaehlt) if ausgewaehlt else []
        verwandt = (cases_mod.verwandt(ausgewaehlt, result["cases"])
                    if ausgewaehlt else {"familie": [], "geraet": []})

        # Regel-Familie je Ereignis - dieselbe Marke wie auf /rules.

        try:
            import rules as rules_mod
            fam_map = {x.get("id"): x.get("familie") or "unbekannt"
                       for x in rules_mod.alle()[0]}
            for c in result["cases"]:
                for a in c["alerts"]:
                    rid = a.get("rule") or ((a.get("rule_ids") or [None])[0])
                    a["familie"] = fam_map.get(rid) if rid else None
        except Exception:
            pass

        return templates.TemplateResponse("alerts.html", {
            "request": request, "r": result, "sel_severity": severity or "",
            "sel_alarm": ausgewaehlt, "alarm": alarm or "",
            "sort": result["sort"], "dir": result["dir"],
            "alarm_seiten": alarm_seiten, "verlauf": verlauf,
            "verwandt": verwandt, "hinweise": bool(hinweise),
            "sel_stufe": stufe or "", "sel_von": von or "", "sel_bis": bis or "",
        })
    except Exception:
        # Ein 503 ohne Spur ist eine Sackgasse. Der Fehler gehoert ins Log.
        import traceback
        traceback.print_exc()
        return HTMLResponse("<h1>Alarme nicht verfügbar</h1>", status_code=503)
