# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Findings erzeugen - aus Regeln, aus echten Daten.


Ein Finding ist das, was eine Regel produziert. Kein Alarm: billig, haeufig,
wird niemandem vorgelegt. Es zahlt ins Risikokonto ein (Datenmodell §2).

Was dieses Modul NICHT macht: Alarme. Alarme entstehen aus dem Konto.
"""
import hashlib

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    import sys as _sys
    import os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from kern import geraete as kern_geraete
import math
import os
import re
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from opensearchpy import OpenSearch

import lifecycle
import profiles
import reife
import rules
import settings

client: OpenSearch = None
FINDING_INDEX = "ndr-findings"
DNS_INDEX = "ndr-dns"
FLOW_INDEX = "ndr-flow"
BASELINE_INDEX = "ndr-baseline"
SYSLOG_INDEX = "ndr-syslog"
ASSET_INDEX = "ndr-assets"
SCHWACH_INDEX = "ndr-schwachstellen"
HOST_INDEX = "ndr-host"
# Regeln mit Gedächtnis (neuer offener Port) merken sich ihren Stand hier.

STATE_INDEX = "ndr-rule-state"

# evidence_mapping
def _dummy():
    pass


FINDING_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "finding_id": {"type": "keyword"},
        "rule_id": {"type": "keyword"},
        "asset_id": {"type": "keyword"},
        "ts": {"type": "date"},
        "weight": {"type": "integer"},
        "mitre": {"type": "keyword"},
        "indicator": {"type": "keyword"},
        "text": {"type": "text"},
                # evidence dynamisch mappen: die Schluessel stehen fest, nur die
        # Werte unterscheiden sich (Texte, Zahlen, Listen).
        "evidence": {"properties": {
            "n": {"type": "long"},
            "window": {"type": "keyword"},
            "streuung": {"type": "float"},
            "abstand_s": {"type": "long"},
            "werte": {"type": "long"},
            "daten": {"type": "object", "enabled": False},
        }},
        "status": {"type": "keyword"},
        # verdrängte Domains des Tages, nur zum Nachzählen - nicht

        # durchsuchbar und nicht auf der Befundseite (die zeigt nur `evidence`).
        "sammel_domains": {"type": "keyword", "index": False},
    }},
}


def _parse_ts(value):
    """: ISO mit oder ohne Zeitzone - immer bewusst UTC."""

    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _jetzt():
    return datetime.now(timezone.utc)


def _fenster_minuten(text, standard=15):
    """'5m' -> 5, '60m' -> 60, '1h' -> 60. Unbekannt -> Standard."""
    if not text:
        return standard
    m = re.fullmatch(r"(\d+)\s*([mh])", str(text).strip().lower())
    if not m:
        return standard
    n = int(m.group(1))
    return n * 60 if m.group(2) == "h" else n


def _entropie(s):
    """Shannon-Entropie eines Strings in Bit pro Zeichen."""
    if not s:
        return 0.0
    zaehler = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in zaehler.values())


def _gewicht(regel, treffer):
    """Grundgewicht plus Zuschlag je angefangener Vorkommen-Gruppe.

    -Auflage 4: 480 NXDOMAIN-Anfragen waren 5 Punkte wert - dasselbe Gewicht

    wie ein einzelner Tippfehler. Im YAML stehen dafür optional:
        weight: 5           Grundpunkte
        weight_per: 5       Punkte je Gruppe
        weight_per_each: 100  Größe der Gruppe
        weight_cap: 30      Deckel
    Regeln ohne diese Felder verhalten sich wie bisher.
    """
    basis = int(regel.get("weight") or 0)
    schritt = regel.get("weight_per")
    n = (treffer or {}).get("n")
    if not schritt or not n:
        return basis
    je = max(1, int(regel.get("weight_per_each") or 100))
    deckel = int(regel.get("weight_cap") or 10 ** 6)
    # `weight_per` zählt Vorkommen JENSEITS des ersten Ereignisses.

    # 3 Fehlversuche mit 8/4/1 -> 8 + 4*2 = 16; nxdomain 480 mit 5/5/100
    # bleibt bei 5 + 5*4 = 25 (der dokumentierte Beispielwert).
    gruppen = max(0, int(n) - 1) // je
    return min(basis + int(schritt) * gruppen, deckel)


def finding_id(rule_id, asset_id, indicator):
    """A-203: Dieselbe Regel, dasselbe Asset, derselbe Indikator -> ein Dokument."""
    roh = f"{rule_id}|{asset_id}|{indicator}"
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()


def ensure_index():
    try:
        if not client.indices.exists(index=FINDING_INDEX):
            client.indices.create(index=FINDING_INDEX, body=FINDING_MAPPING)
            print(f"[findings] {FINDING_INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[findings] Index: {str(e)[:100]}", flush=True)


def _alle_scroll(index, body, name):
    """Alle Treffer eines Zeitfensters per Scroll lesen.

    Kein `sort` nach `_id`: das laedt Fielddata fuer die ganze Indexgroesse
    (gemessen 823 MB auf ndr-flow) und reisst den Circuit Breaker. Scroll
    braucht keine Sortierung und liefert die Momentaufnahme seitenweise.
    """
    out = []
    koerper = dict(body)
    koerper["size"] = 5000
    sid = None
    try:
        r = client.search(index=index, body=koerper, scroll="2m")
        sid = r.get("_scroll_id")
        while r.get("hits", {}).get("hits"):
            out.extend(h.get("_source", {}) for h in r["hits"]["hits"])
            if not sid:
                break
            r = client.scroll(scroll_id=sid, scroll="2m")
            sid = r.get("_scroll_id") or sid
    except Exception as e:
        print(f"[findings] {name} nicht lesbar: {str(e)[:100]}", flush=True)
    finally:
        if sid:
            try:
                client.clear_scroll(scroll_id=sid)
            except Exception:
                pass
    return out


def _dns_ereignisse(seit, bis):
    """DNS-Ereignisse im Fenster, ohne Sortierung nach _id."""
    return _alle_scroll(DNS_INDEX, {
        "query": {"range": {"@timestamp": {"gte": seit, "lte": bis}}},
        "_source": ["@timestamp", "client_ip", "domain", "qtype",
                    "status", "status_roh", "rcode", "blocked", "answer",
                    "antwort"]}, "DNS")


def _flow_ereignisse(seit, bis):
    return _alle_scroll(FLOW_INDEX, {
        "query": {"bool": {
            "filter": [{"range": {"ingested_at": {"gte": seit, "lte": bis}}},
                       profiles._flow_dedup_filter()]}},
        "_source": ["ingested_at", "src_ip", "dst_ip", "dst_port",
                    "src_port", "protocol", "bytes", "packets",
                    "exporter_ip"]}, "Flows")


def _syslog_ereignisse(seit, bis, regel):
    """Nur die Syslog-Zeilen, die die Regel braucht.

    Ohne Filter wäre ein Lauf über Hunderttausende Zeilen pro Stunde. Die
    Bedingungen der Regel (`when`) sind der Filter - der Rest des Index geht
    die Regel nichts an.
    """
    when = regel.get("when") or {}
    filter_klauseln = [{"range": {"@timestamp": {"gte": seit, "lte": bis}}}]
    for feld in ("source_kind", "app", "event_type", "action", "outcome"):
        if when.get(feld) is not None:
            filter_klauseln.append({"term": {feld: when[feld]}})

    # Textmuster (case-insensitiv) - sonst müsste jede Log-Regel eigenen

    # Code bekommen. Der ES-Filter ist die Vorauswahl, die Python-Prüfung in
    # `_regel_threshold` entscheidet.
    muster = regel.get("patterns") or []
    if muster:
        filter_klauseln.append({"bool": {
            "should": [{"match_phrase": {"message": m}} for m in muster],
            "minimum_should_match": 1}})
    # `auth_fehlschlaege` darf die Home-Assistant-Zeilen nicht ein

    # zweites Mal melden - die haben ihre eigene Regel.
    for k in (regel.get("exclude_source_kind") or []):
        filter_klauseln.append({"bool": {"must_not": [{"term": {"source_kind": k}}]}})

    return _alle_scroll(SYSLOG_INDEX, {
        "query": {"bool": {"filter": filter_klauseln}},
        "_source": ["@timestamp", "source_kind", "app", "event_type",
                    "action", "outcome", "from_ip", "source_ip", "user",
                    "attempt_count", "message",
                    "client_mac", "client_ip", "client_name",
                    "device", "ap_name", "ap_mac", "ssid", "event_type"]},
        "Syslog")


def _ist_nxdomain_rcode(wert):
    """DNS-Rcode pruefen. AdGuard/Pi-hole liefern je nach Quelle
    "NXDOMAIN", "NXDomain", 3 oder "3" - alles meint dasselbe."""
    if isinstance(wert, dict):
        for feld in ("rcode", "code", "wert", "value", "name"):
            if feld in wert and _ist_nxdomain_rcode(wert.get(feld)):
                return True
        return False
    if isinstance(wert, bool) or wert is None:
        return False
    if isinstance(wert, (int, float)):
        return int(wert) == 3
    text = str(wert).strip().upper()
    if not text:
        return False
    if text in ("NXDOMAIN", "NX"):
        return True
    if re.fullmatch(r"(?:RCODE\s*)?3", text):
        return True
    return text.startswith("NXDOMAIN")


def _ist_nxdomain(e):
    """NXDOMAIN erkennen - nur ein echtes NXDOMAIN, keine leere Antwort.

    : `status` ist normalisiert (blockiert|erlaubt|cache); der

    Originalwert des Resolvers steht in `status_roh`, die Antwort in
    `antwort`. AdGuard schreibt fuer eine normale AAAA-Abfrage ohne
    Adresse `NotFilteredNotFound` und eine leere Antwort - das ist NODATA,
    kein NXDOMAIN. Pi-hole schreibt den echten NXDOMAIN als reply.type
    nach `antwort`/`answer` (z. B. "NXDOMAIN"). Seit der Erweiterung der
    DNS-Quellen traegt der Index zusaetzlich den rohen `rcode` (AdGuard:
    "NXDOMAIN" bzw. 3) - er ist die verlaesslichste Aussage.
    """
    if _ist_nxdomain_rcode(e.get("rcode")):
        return True
    roh = str(e.get("status_roh") or "").strip().upper()
    if roh in ("NXDOMAIN", "NX", "3") or roh.startswith("NXDOMAIN"):
        return True
    st = str(e.get("status") or "").strip().upper()
    if st in ("NXDOMAIN", "NX") or st.startswith("NXDOMAIN"):
        return True
    antwort = e.get("antwort")
    if antwort is None:
        antwort = e.get("answer")
    if str(antwort or "").strip().upper() in ("NXDOMAIN", "NX"):
        return True
    # Eine leere Antwort ist NODATA (z. B. AAAA ohne Adresse), kein NXDOMAIN.
    return False


def _ereignis_ts(e):
    """Zeitstempel eines Ereignisses - Flow-Dokumente tragen `ingested_at`,
    DNS/Syslog/Host `@timestamp` oder `ts`."""
    for feld in ("@timestamp", "ts", "ingested_at"):
        if e.get(feld):
            return e.get(feld)
    return None


# ---------------------------------------------------------------- Regeltypen
def _regel_threshold(regel, ereignisse, asset_profile):
    """Zaehle Ereignisse je Gruppe, vergleiche mit count_min."""
    when = regel.get("when") or {}
    gruppen = regel.get("group_by") or ["asset_id"]
    minimum = int(when.get("count_min") or regel.get("count_min") or 1)

    gefiltert = []
    for e in ereignisse:
        if (str(regel.get("id") or "") == "nxdomain_loop"
                and _ist_eigener_adguard_name(e.get("domain"))):
            continue
        if when.get("nxdomain") and not _ist_nxdomain(e):
            continue
        if when.get("qtype") and str(e.get("qtype", "")).upper() != str(when["qtype"]).upper():
            continue
        if when.get("label_length_min"):
            labels = (e.get("domain") or "").split(".")
            if not any(len(l) >= int(when["label_length_min"]) for l in labels):
                continue
        if when.get("entropy_min"):
            # Zufallsmuster heisst: das LABEL selbst ist zufaellig, nicht die
            # Domain mit Bindestrichen. 'app-analytics-services' hat hohe
            # Entropie, ist aber ein normaler Name.
            dom = e.get("domain") or ""
            label = dom.split(".")[0] if dom else ""
            if "-" in label or len(label) < int(when.get("label_length_min") or 12):
                continue
            if _entropie(label) < float(when["entropy_min"]):
                continue
            # Zufallsnamen haben kaum Vokale
            vokale = sum(1 for c in label.lower() if c in "aeiou")
            if vokale > len(label) * 0.4:
                continue

        # Textmuster der Regel (schon in der Abfrage vorausgewählt).

        muster = regel.get("patterns") or []
        if muster:
            text = str(e.get("message") or "").lower()
            if not any(m.lower() in text for m in muster):
                continue

        # Bedingungen auf Prozess, Kommandozeile und Meldung.

        proz = str(e.get("process") or "")
        pl = proz.lower()
        if when.get("skip_unknown_process") and pl in ("", "<unknown process>",
                                                       "unknown", "-"):
            continue
        if when.get("process_suffix") and not any(
                pl.endswith(str(s).lower()) for s in when["process_suffix"]):
            continue
        if when.get("process_contains") and not any(
                str(s).lower() in pl for s in when["process_contains"]):
            continue
        if when.get("process_not_contains") and any(
                str(s).lower() in pl for s in when["process_not_contains"]):
            continue
        cmd = str(e.get("command_line") or "")
        if when.get("command_regex"):
            try:
                if not re.search(str(when["command_regex"]), cmd):
                    continue
            except re.error:
                continue
        msg = str(e.get("message") or "")
        if when.get("message_contains") and not any(
                str(s).lower() in msg.lower() for s in when["message_contains"]):
            continue
        if when.get("message_regex"):
            try:
                if not re.search(str(when["message_regex"]), msg):
                    continue
            except re.error:
                continue
        if when.get("actions") and str(e.get("action") or "")                 not in [str(x) for x in when["actions"]]:
            continue
        ausnahmen = regel.get("ausnahmen") or []
        if ausnahmen:
            gesamt = (proz + " " + cmd + " " + msg).lower()
            if any(str(a).lower() in gesamt for a in ausnahmen):
                continue
        # GEMESSEN 02.12. - `message_not_contains` stand im YAML,

        # wurde aber von NIEMANDEM gelesen. Der Roaming-Filter griff also
        # nie; dass die Gegenprobe trotzdem bestand, war Zufall: die
        # Schwelle (4 in 10 min) lag ueber dem Tagesmaximum von 3.
        # Jetzt geprueft, und zwar vor den Feldbedingungen.
        weg = when.get("message_not_contains") or []
        if weg and any(str(w).lower() in msg.lower() for w in weg):
            continue

        # lokal verwaltete MAC (zweites Bit gesetzt) = Randomisierung.

        if when.get("mac_lokal"):
            mac = str(e.get("client_mac") or "").strip().lower()
            if not mac:
                continue
            try:
                if not (int(mac.split(":")[0], 16) & 0x02):
                    continue
            except ValueError:
                continue

        # Absender aus der Meldung ziehen (ssh_bruteforce).

        if regel.get("from_message_regex"):
            m = re.search(str(regel["from_message_regex"]), msg)
            if not m:
                continue
            e = dict(e)
            e["from_ip"] = m.group(1)

        # einfache Feldbedingungen (`action: login_fail`, `outcome: fail`,

        # `app: homeassistant`). Die Sonderfälle oben bleiben, alles andere wird
        # als Gleichheit geprüft - sonst müsste jede neue Quelle eigenen Code
        # bekommen.
        _SONDER = {"nxdomain", "qtype", "label_length_min", "entropy_min",
                   "count_min", "factor", "steps", "zscore", "not_in_profile",
                   "not_in_role_list", "first_seen_days", "known_family",
                   # 

                   "message_not_contains", "mac_lokal",
                   # 

                   "skip_unknown_process", "process_suffix", "process_contains",
                   "process_not_contains", "command_regex", "message_contains",
                   "message_regex"}
        passt = True
        for feld, wert in when.items():
            if feld in _SONDER or not isinstance(wert, (str, int, float, bool)):
                continue
            if str(e.get(feld, "")).lower() != str(wert).lower():
                passt = False
                break
        if not passt:
            continue
        gefiltert.append(e)

    zaehler = defaultdict(list)
    for e in gefiltert:
        schluessel = []
        for g in gruppen:
            if g == "asset_id":
                schluessel.append(e.get("client_ip") or e.get("src_ip")
                                  or e.get("asset_id") or "?")
            elif g == "client_ip":
                # GEMESSEN 02.12. - mit group_by: [client_ip] lief

                # es in den else-Zweig. Der Wert kam an, aber die asset_id
                # wurde NIE daraus gebaut: "asset_id" kam nur aus
                # asset_id/from_ip/src_ip, und client_ip stand in keiner
                # dieser Listen. Der Befund landete als '?' im Index -
                # keinem Gerät zuzuordnen, also praktisch unbrauchbar.
                schluessel.append(e.get("client_ip") or "")
            elif g == "domain":
                schluessel.append(e.get("domain") or "")
            elif g == "dst_ip":
                schluessel.append(e.get("dst_ip") or "")
            elif g == "dst_port":
                schluessel.append(str(e.get("dst_port") or ""))
            elif g == "from_ip":
                # manche Quellen schreiben den Absender nach `source_ip`.

                schluessel.append(e.get("from_ip") or e.get("source_ip") or "")
            else:
                schluessel.append(str(e.get(g) or ""))
        zaehler[tuple(schluessel)].append(e)

    treffer = []
    fenster_min = _fenster_minuten(regel.get("window"), standard=0) or 0
    for schluessel, evs in zaehler.items():
        if fenster_min:
            n = _max_im_fenster(evs, fenster_min)
        else:
            n = len(evs)
        if n < minimum:
            continue
        daten = dict(zip(gruppen, schluessel))
        # Felder, die der Text braucht, aus dem ersten Ereignis mitnehmen.

        for feld in (regel.get("daten_felder") or []):
            daten.setdefault(feld, str(evs[0].get(feld) or "")[:200])
        treffer.append({
            # Syslog-Regeln gruppieren nach `from_ip`; das Subjekt ist

            # dann der Absender, nicht das Ziel (HA).
            # client_ip gehoert in dieselbe Kette. Ohne sie blieb

            # asset_id '?' und der Befund war keinem Asset zugeordnet.
            "asset_id": (daten.get("asset_id") or daten.get("client_ip")
                         or daten.get("from_ip") or daten.get("src_ip")
                         or "?"),
            # GEMESSEN 02.12. - der Indikator stand als

            # "('aa:bb:cc:dd:ee:01',)" im Index. `str(schluessel)` ist der
            # Tupel-Darstellungstext, kein Wert. Jetzt das erste Element.
            "indicator": (daten.get("domain") or daten.get("dst_ip")
                          or daten.get("dst_port") or daten.get("client_ip")
                          or daten.get("from_ip") or daten.get("asset_id")
                          or (schluessel[0] if schluessel else "?")),
            "n": n,
            "ereignisse": evs,
            "daten": daten,
        })
    return treffer


def _max_im_fenster(ereignisse, minuten):
    """Höchste Ereigniszahl in einem gleitenden Fenster von `minuten`."""
    ts = []
    for e in ereignisse:
        t = _ereignis_ts(e)
        if not t:
            continue
        try:
            d = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
        except Exception:
            continue
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        ts.append(d)
    if not ts:
        return len(ereignisse)
    ts.sort()
    best, j = 0, 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > timedelta(minutes=minuten):
            j += 1
        best = max(best, i - j + 1)
    return best


RESOLVER_ROLLEN = {"resolver", "dns", "nameserver"}


def _ist_resolver(asset_id, asset_profile):
    """Ein Resolver spricht mit vielen Zielen - das ist seine Aufgabe, kein Befund."""
    prof = (asset_profile or {}).get(asset_id) or {}
    rolle = (prof.get("role") or "").lower()
    if rolle in RESOLVER_ROLLEN:
        return True
    # Port 53 im Profil ist ein starker Hinweis, auch ohne saubere Rolle
    ports = (prof.get("services") or {}).get("dst_ports_out", {})
    if "53" in ports and ports.get("53", 0) > 100:
        return True
    return False


def _eigene_ip(ip):
    """Ist das eine Adresse aus dem eigenen Netz? Nur die kann ein Scan sein."""
    return profiles._ist_intern(ip)


def _ist_dienst_port(port, rollen_portliste=None):
    """Kurzlebige Ports sind keine Dienste - weder als Ziel noch als Befund."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    return 32768 <= p <= 65535


def _asset_zu_ip(name, asset_profile=None):
    """: AP-Name -> Asset-IP.


    Das Inventar fuehrt Assets ueber ihre IP; Syslog liefert Namen
    ("U7 Keller"). Ohne diese Zuordnung landet der Befund mit asset_id
    "U7 Keller" im Index, und keine Ansicht findet ihn - dort wird nach
    IP gesucht.

    Ist der Name schon eine IP, bleibt er. Ist er unbekannt, bleibt er
    ebenfalls stehen: ein Befund mit falschem Schluessel ist besser als
    gar keiner, und der Name sagt wenigstens, wo man suchen muss.
    """
    n = str(name or "").strip()
    if not n:
        return "?"
    teile = n.split(".")
    if len(teile) == 4 and all(t.isdigit() and 0 <= int(t) <= 255
                               for t in teile):
        return n
    for ip, prof in (asset_profile or {}).items():
        if str(prof.get("hostname") or "").strip().lower() == n.lower():
            return ip
    # Zweiter Versuch ohne Leerzeichen: "U7 Keller" == "U7Keller".
    schlank = n.replace(" ", "").lower()
    for ip, prof in (asset_profile or {}).items():
        if str(prof.get("hostname") or "").replace(" ", "").lower() == schlank:
            return ip
    return n


def _regel_syslog_distinct(regel, ereignisse, asset_profile):
    """: VERSCHIEDENE Werte eines Feldes je Gruppe - fuer Syslog.


    `_regel_distinct` ist fuer Flow-Daten gebaut und filtert auf eigene
    IPs (`_eigene_ip`) und Resolver. Bei Syslog sind die Absender die
    Access Points und die Clients - keine davon ist ein Asset im
    IP-Sinne, also fiel JEDES Ereignis weg.

    GEMESSEN 02.12.: 7 Clients brachen an einem AP ab, distinct lieferte 0.
    """
    when = regel.get("when") or {}
    feld = when.get("field") or "client_mac"
    gruppen = regel.get("group_by") or ["device"]
    minimum = int(regel.get("count_min") or when.get("count_min") or 2)
    fenster_min = _fenster_minuten(regel.get("window"), standard=0) or 0

    zaehler = defaultdict(list)
    for e in ereignisse:
        wert = e.get(feld)
        if not wert:
            continue
        schluessel = tuple(str(e.get(g) or "") for g in gruppen)
        zaehler[schluessel].append(e)

    treffer = []
    for schluessel, evs in zaehler.items():
        # Nur Ereignisse im Fenster betrachten: je Startpunkt die Werte
        # innerhalb von `fenster_min` sammeln und den besten Lauf nehmen.
        if fenster_min:
            zeiten = []
            for e in evs:
                t = _ereignis_ts(e)
                try:
                    d = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
                    if d.tzinfo is None:
                        d = d.replace(tzinfo=timezone.utc)
                    zeiten.append((d, e))
                except Exception:
                    continue
            zeiten.sort(key=lambda x: x[0])
            beste, beste_werte, beste_evs = 0, set(), []
            j = 0
            for i in range(len(zeiten)):
                while j < len(zeiten) and \
                        (zeiten[j][0] - zeiten[i][0]).total_seconds() <= fenster_min * 60:
                    j += 1
                werte = {str(zeiten[k][1].get(feld)) for k in range(i, j)}
                if len(werte) > beste:
                    beste = len(werte)
                    beste_werte = werte
                    beste_evs = [zeiten[k][1] for k in range(i, j)]
            n, werte, genutzt = beste, beste_werte, beste_evs
        else:
            werte = {str(e.get(feld)) for e in evs}
            n, genutzt = len(werte), evs
        if n < minimum:
            continue
        daten = dict(zip(gruppen, schluessel))
        daten[feld] = ", ".join(sorted(werte)[:5])
        # GEMESSEN 02.12. - device heisst "U7Keller" (ohne

        # Leerzeichen), das Asset-Inventar kennt nur "U7 Keller" (mit).
        # ap_name traegt die richtige Schreibweise. Und weil asset_id eine
        # IP sein muss, wird der Name ueber das Inventar aufgeloest.
        roh = (daten.get("ap_name") or daten.get("device")
               or daten.get("asset_id") or "?")
        treffer.append({
            "asset_id": _asset_zu_ip(roh, asset_profile),
            "indicator": roh,
            "n": n,
            "ereignisse": genutzt,
            "daten": daten,
        })
    return treffer


def _regel_distinct(regel, ereignisse, asset_profile):
    """Zaehle VERSCHIEDENE Werte eines Feldes je Gruppe."""
    when = regel.get("when") or {}
    feld = when.get("field") or "dst_port"
    gruppen = regel.get("group_by") or ["asset_id"]
    minimum = int(when.get("count_min") or regel.get("count_min") or 20)
    fenster_min = _fenster_minuten(regel.get("window"), standard=0) or 0
    rid = str(regel.get("id") or "")

    zaehler = defaultdict(list)
    beispiele = defaultdict(list)
    for e in ereignisse:
        # Ein Scan auf ephemere Ports ist keiner - die gibt es nicht als Dienst.
        if feld == "dst_port" and _ist_dienst_port(e.get("dst_port")):
            continue
        if not e.get(feld):
            continue
        # Ein Scan geht von einem GERAET im eigenen Netz aus. Antwortpakete
        # kommen von wechselnden Quellports externer Server - das ist kein Scan.
        quelle = e.get("src_ip") or "?"
        if not _eigene_ip(quelle):
            continue
        # Ein Resolver fragt viele Ziele - das ist kein Rundlauf.
        if _ist_resolver(quelle, asset_profile):
            continue
        # horizontal_scan zaehlt nur interne Ziele: ein Rundlauf ueber
        # externe Adressen ist ein Abruf vieler Server, kein LAN-Scan.
        if rid == "horizontal_scan" and not _eigene_ip(e.get("dst_ip")):
            continue
        schluessel = []
        for g in gruppen:
            if g == "asset_id":
                schluessel.append(quelle)
            elif g == "dst_ip":
                schluessel.append(e.get("dst_ip") or "")
            elif g == "dst_port":
                schluessel.append(str(e.get("dst_port") or ""))
            else:
                schluessel.append(str(e.get(g) or ""))
        zaehler[tuple(schluessel)].append(e)
        if len(beispiele[tuple(schluessel)]) < 10:
            beispiele[tuple(schluessel)].append(e.get(feld))

    treffer = []
    for schluessel, evs in zaehler.items():
        if fenster_min:
            werte = _werte_im_fenster(evs, feld, fenster_min)
        else:
            werte = {e.get(feld) for e in evs}
        if len(werte) < minimum:
            continue
        # Ein Rundlauf braucht einen Port. 33 Ziele ohne Zielport sind ICMP
        # oder unvollstaendige Flows - kein Scan.
        if "dst_port" in gruppen and not schluessel[gruppen.index("dst_port")]:
            continue
        daten = dict(zip(gruppen, schluessel))
        treffer.append({
            "asset_id": daten.get("asset_id", "?"),
            "indicator": str(daten.get("dst_ip") or daten.get("dst_port")
                          or "|".join(str(x) for x in schluessel)),
            "n": len(werte),
            "ereignisse": [],
            "daten": daten,
            "werte": sorted(werte)[:20],
        })
    return treffer


def _werte_im_fenster(ereignisse, feld, minuten):
    """Verschiedene Feldwerte im besten gleitenden Fenster von `minuten`."""
    zeiten = []
    for e in ereignisse:
        t = _ereignis_ts(e)
        try:
            d = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            zeiten.append((d, e))
        except Exception:
            continue
    if not zeiten:
        return {e.get(feld) for e in ereignisse}
    zeiten.sort(key=lambda x: x[0])
    beste, j = set(), 0
    for i in range(len(zeiten)):
        while j < len(zeiten) and \
                (zeiten[j][0] - zeiten[i][0]).total_seconds() <= minuten * 60:
            j += 1
        werte = {zeiten[k][1].get(feld) for k in range(i, j)}
        if len(werte) > len(beste):
            beste = werte
    return beste


def _datenlage_tage():
    """Wie viele Tage Daten hat der DNS-Index?"""
    try:
        r = client.search(index=DNS_INDEX, body={
            "size": 0, "aggs": {"min": {"min": {"field": "@timestamp"}}}})
        wert = r["aggregations"]["min"].get("value_as_string")
        if not wert:
            return 0.0
        a = datetime.fromisoformat(wert.replace("Z", "+00:00"))
        return (_jetzt() - a).total_seconds() / 86400
    except Exception:
        return 0.0


# Grosse Anbieter und CDNs: deren Domains wechseln taeglich, ohne dass das
# eine Aussage ueber das Geraet ist. Gemessen: 6.625 new_domain-Befunde in
# 14 Tagen, die Spitze waren Apple-Push- und CloudFront-Namen.
_ERLAUBTE_ENDUNGEN = (
    "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net",
    "aaplimg.com", "apple-cloudkit.com",
    "google.com", "gstatic.com", "googleapis.com", "googleusercontent.com",
    "googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com",
    "msftncsi.com", "live.com", "office.com", "azure.com", "azureedge.net",
    "cloudflare.com", "cloudflare.net", "fastly.net", "akamai.net",
    "akamaiedge.net", "akamaihd.net", "amazonaws.com", "cloudfront.net",
    "netflix.com", "nflxvideo.net", "nflximg.net", "spotify.com", "scdn.co",
    "whatsapp.net", "whatsapp.com", "facebook.com", "fbcdn.net", "instagram.com",
    "tiktokcdn.com", "tiktokv.com", "telegram.org", "tdesktop.com",
    "discord.com", "discordapp.com", "mozilla.org", "mozilla.net",
    "ubuntu.com", "canonical.com", "debian.org", "fedoraproject.org",
    "pypi.org", "pythonhosted.org", "github.com", "githubusercontent.com",
    "docker.com", "docker.io", "npmjs.org", "unifi.ui.com", "ubnt.com",
    "office365.com", "office.net", "microsoftonline.com",
)


_MIETBARE_CLOUDS = (
    "amazonaws.com", "cloudfront.net", "azureedge.net",
    "googleusercontent.com", "fastly.net", "cloudflare.net",
    "akamai.net", "akamaiedge.net", "akamaihd.net",
)


def _beacon_bekannt(dom):
    d = str(dom or "").strip().lower().rstrip(".")
    if not d:
        return False
    if any(d == x or d.endswith("." + x) for x in _MIETBARE_CLOUDS):
        return False
    return _domain_erlaubt(d)


def _domain_erlaubt(dom):
    """Grosse Anbieter: Domain rotation ist normal, kein Befund."""
    d = str(dom or "").strip().lower().rstrip(".")
    if not d:
        return True
    for endung in _ERLAUBTE_ENDUNGEN:
        if d == endung or d.endswith("." + endung):
            return True
    return False



# ---------------------------------------------------------------------------
# DNS-Tunneling ueber Namensvielfalt

# ---------------------------------------------------------------------------
_ZWEITEILER = ("co.uk", "com.au", "co.jp", "com.br", "co.nz", "org.uk")


def _eltern_domain(dom):
    """Letzte zwei Namensteile - die Domain, unter der die Labels haengen."""
    d = str(dom or "").lower().strip().rstrip(".")
    if not d or d.endswith(".arpa") or "." not in d:
        return ""
    teile = d.split(".")
    if len(teile) < 3:
        return d
    zwei = ".".join(teile[-2:])
    if zwei in _ZWEITEILER:
        return ".".join(teile[-3:])
    return zwei


def _regel_dns_tunnel(regel, ereignisse, asset_profile):
    """Viele einzigartige Namen unter einer Domain in einer Stunde.

    Tunneling braucht Antworten: der Client fragt A, AAAA oder TXT fuer
    tausende erfundene Namen, die alle unter derselben Domain haengen. Das
    Volumen allein verraet es nicht - die Vielfalt schon.

    Gemessen wird je Client, Eltern-Domain und Stunde. Grosse Anbieter sind
    ausgenommen, sonst meldet die Regel jeden CDN.
    """
    when = regel.get("when") or {}
    min_labels = int(when.get("min_labels") or 40)
    min_anteil = float(when.get("min_share") or 0.6)

    gruppen = {}
    for e in ereignisse:
        ip = e.get("client_ip")
        dom = str(e.get("domain") or "").lower().strip().rstrip(".")
        if not ip or not dom or "." not in dom:
            continue
        # Escaped Octets (\240\163...) und Dienstnamen (_udp, _tcp) sind
        # Reverse-Lookups und SRV-Eintraege, kein Tunnel.
        if "\\" in dom or dom.startswith("_"):
            continue
        eltern = _eltern_domain(dom)
        if not eltern or eltern == dom or _domain_erlaubt(eltern):
            continue
        zeit = str(e.get("ingested_at") or e.get("@timestamp") or "")
        stunde = zeit[:13]
        if not stunde:
            continue
        g = gruppen.setdefault((ip, eltern, stunde),
                               {"labels": set(), "gesamt": 0})
        label = dom[:-len(eltern) - 1] if dom.endswith("." + eltern) else dom
        g["labels"].add(label)
        g["gesamt"] += 1

    treffer = []
    for (ip, eltern, stunde), g in gruppen.items():
        n = len(g["labels"])
        if n < min_labels:
            continue
        if g["gesamt"] and (n / g["gesamt"]) < min_anteil:
            continue
        treffer.append({
            "asset_id": ip,
            "indicator": f"{eltern}|{stunde}",
            "n": n,
            "daten": {"domain": eltern, "stunde": stunde,
                      "gesamt": g["gesamt"]},
            "werte": [],
            "beispiele": sorted(g["labels"], key=len, reverse=True)[:5],
        })
    return treffer


# ---------------------------------------------------------------------------
# Neues Geraet, das sofort nach draussen spricht

# ---------------------------------------------------------------------------
_DHCPACK = re.compile(
    r"DHCPACK\([^)]*\)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
    r"(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?:\s+(?P<name>\S+))?")


def _regel_neues_geraet_aussen(regel, seit, bis):
    """Erste Adresse fuer eine unbekannte MAC, und kurz darauf Verkehr nach aussen.

    Die Reihenfolge ist der Punkt: erst der Lease, dann ein Ziel ausserhalb,
    das im Netz noch nie gesehen wurde. Ein neues Telefon, das mit Apple
    spricht, faellt damit nicht auf - Apple ist bekannt. Ein neues Geraet, das
    einen unbekannten Host anspricht, schon.
    """
    when = regel.get("when") or {}
    minuten = int(when.get("within_minutes") or 30)

    # Ohne mindestens zwei Tage Verkehrshistorie ist jedes Ziel "neu" - dann
    # sagt die Regel nichts. Gemessen: im ersten Datenfenster traf sie NTP,
    # DNS und den eigenen Dienst.
    try:
        alt_min = client.search(index=FLOW_INDEX, body={
            "size": 0, "aggs": {"m": {"min": {"field": "@timestamp"}}}})
        wert = alt_min["aggregations"]["m"].get("value_as_string")
        if not wert:
            return []
        von = datetime.fromisoformat(wert.replace("Z", "+00:00"))
        if (_jetzt() - von).days < 2:
            return []
    except Exception:
        return []

    try:
        r = client.search(index=SYSLOG_INDEX, body={
            "size": 2000,
            "query": {"bool": {"must": [
                {"match_phrase": {"message": "DHCPACK"}},
                {"range": {"@timestamp": {"gte": seit, "lte": bis}}}]}},
            "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp", "message"],
        })
    except Exception:
        return []

    leases = []
    for h in r["hits"]["hits"]:
        m = _DHCPACK.search(h["_source"].get("message") or "")
        if not m:
            continue
        leases.append({
            "ts": h["_source"].get("@timestamp"),
            "ip": m.group("ip"),
            "mac": m.group("mac").lower(),
            "name": m.group("name") or "",
        })
    if not leases:
        return []

    # MAC schon einmal gesehen? Kandidaten sind selten: nur die, deren MAC im
    # Fenster zum ersten Mal auftaucht.
    einmalig = {}
    for l in leases:
        einmalig.setdefault(l["mac"], l)

    dienst = {53, 123, 67, 68, 5353, 5355, 1900}
    treffer = []
    for mac, l in einmalig.items():
        try:
            alt = client.count(index=SYSLOG_INDEX, body={"query": {"bool": {"must": [
                {"match_phrase": {"message": mac}},
                {"range": {"@timestamp": {"lt": seit}}}]}}})["count"]
        except Exception:
            continue
        if alt:
            continue

        ende = (datetime.fromisoformat(l["ts"].replace("Z", "+00:00"))
                + timedelta(minutes=minuten)).isoformat()
        try:
            f = client.search(index=FLOW_INDEX, body={
                "size": 0,
                "query": {"bool": {
                    "must": [
                        {"term": {"src_ip": l["ip"]}},
                        {"range": {"@timestamp": {"gte": l["ts"], "lte": ende}}}],
                    "filter": [profiles._flow_dedup_filter()]}},
                "aggs": {"z": {"terms": {"field": "dst_ip", "size": 20},
                               "aggs": {"b": {"sum": {"field": "bytes"}},
                                        "p": {"terms": {"field": "dst_port",
                                                        "size": 8}}}}},
            })
        except Exception:
            continue
        if not f["hits"]["total"]["value"]:
            continue

        neu_ziel = None
        for b in f["aggregations"]["z"]["buckets"]:
            ziel = b["key"]
            if profiles._ist_intern(ziel):
                continue
            ports = {int(x["key"]) for x in b["p"]["buckets"]}
            # Nur Grundrauschen (DNS, NTP, DHCP, mDNS)? Dann kein Befund.
            if ports and ports <= dienst:
                continue
            try:
                vorher = client.count(index=FLOW_INDEX, body={
                    "query": {"bool": {
                        "must": [
                            {"term": {"dst_ip": ziel}},
                            {"range": {"@timestamp": {"lt": l["ts"]}}}],
                        "filter": [profiles._flow_dedup_filter()]}}})["count"]
            except Exception:
                continue
            if vorher == 0:
                neu_ziel = (ziel, int(b["b"]["value"] or 0), b["doc_count"],
                            sorted(ports)[0] if ports else "")
                break
        if not neu_ziel:
            continue

        treffer.append({
            "asset_id": l["ip"],
            "indicator": mac,
            "n": neu_ziel[2],
            "daten": {"dst_ip": neu_ziel[0], "domain": l["name"] or mac,
                      "dst_port": neu_ziel[3], "bytes": neu_ziel[1]},
            "werte": [],
        })
    return treffer


# ---------------------------------------------------------------------------
# Upload je Ziel, nicht als Summe

# ---------------------------------------------------------------------------
def _regel_upload_ziel(regel, asset_profile, dns_ev=None):
    """Datenmenge zu EINEM Ziel gegen den eigenen Schnitt dieses Ziels."""
    ip_dom = _dns_ip_domains(dns_ev)
    when = regel.get("when") or {}
    faktor = float(regel.get("factor") or when.get("factor") or 2.5)
    untergrenze = int(when.get("min_bytes_per_day") or 200 * 1024 * 1024)
    ext = _exporter_extern()
    if not ext:
        print("[findings] upload_ziel nicht messbar: externer Exporter fehlt "
              "- kein Alarm", flush=True)
        return []

    def paare(seit, bis):
        r = client.search(index=FLOW_INDEX, body={
            "size": 0,
            "query": {"bool": {
                "filter": [{"range": {"@timestamp": {"gte": seit, "lte": bis}}},
                           {"terms": {"exporter_ip": ext}}],
                "must_not": profiles._interne_clauseln()}},
            "aggs": {"s": {"terms": {"field": "src_ip", "size": 500},
                           "aggs": {"d": {"terms": {
                               "field": "dst_ip", "size": 200,
                               "order": {"b": "desc"}},
                               "aggs": {"b": {"sum": {"field": "bytes"}}}}}}},
        })
        out = {}
        for sb in r["aggregations"]["s"]["buckets"]:
            for db in sb["d"]["buckets"]:
                out[(str(sb["key"]), str(db["key"]))] = int(
                    db["b"]["value"] or 0)
        return out

    def baseline_bytes(src, dst, seit, bis):
        r = client.search(index=FLOW_INDEX, body={
            "size": 0,
            "query": {"bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": seit, "lte": bis}}},
                    {"term": {"src_ip": src}},
                    {"term": {"dst_ip": dst}},
                ],
                "filter": [{"terms": {"exporter_ip": ext}}],
                "must_not": profiles._interne_clauseln()}},
            "aggs": {"b": {"sum": {"field": "bytes"}}},
        })
        return int((r.get("aggregations") or {}).get("b", {}).get(
            "value") or 0)

    def basistage(seit, bis):
        r = client.search(index=FLOW_INDEX, body={
            "size": 0,
            "query": {"bool": {
                "filter": [{"range": {"@timestamp": {"gte": seit, "lte": bis}}},
                           {"terms": {"exporter_ip": ext}}],
                "must_not": profiles._interne_clauseln()}},
            "aggs": {"min": {"min": {"field": "@timestamp"}}},
        })
        wert = (r.get("aggregations") or {}).get("min", {}).get(
            "value_as_string")
        if not wert:
            return 0.0
        von = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        return max(1.0, min(7.0, (_jetzt() - von).total_seconds() / 86400.0))

    def ziel_meta(dst, seit, bis):
        """Anbieter/Domain eines Zieles - nur aus echten Daten, sonst leer."""
        asn = dom = ""
        try:
            r = client.search(index=FLOW_INDEX, body={
                "size": 20,
                "query": {"bool": {"must": [
                    {"range": {"@timestamp": {"gte": seit, "lte": bis}}},
                    {"term": {"dst_ip": dst}},
                ]}},
                "_source": ["dst_asn", "asn", "anbieter", "dst_domain",
                            "domain"]})
            for h in (r.get("hits") or {}).get("hits") or []:
                s = h.get("_source") or {}
                asn = asn or str(s.get("dst_asn") or s.get("asn")
                                 or s.get("anbieter") or "").strip().lower()
                dom = dom or str(s.get("dst_domain") or s.get("domain")
                                 or "").strip().lower().rstrip(".")
        except Exception as e:
            print(f"[findings] upload_ziel Ziel-Metadaten {dst}: "
                  f"{str(e)[:100]}", flush=True)
        if not dom:
            doms = sorted(ip_dom.get(str(dst)) or [])
            if doms:
                dom = doms[0]
        return asn, dom

    def meta_gleich(a, b):
        if a[0] and b[0] and a[0] == b[0]:
            return True
        if a[1] and b[1]:
            return a[1] == b[1] or a[1].endswith("." + b[1]) or b[1].endswith("." + a[1])
        return False

    def baseline_ziele(src, seit, bis):
        r = client.search(index=FLOW_INDEX, body={
            "size": 0,
            "query": {"bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": seit, "lte": bis}}},
                    {"term": {"src_ip": src}},
                ],
                "filter": [{"terms": {"exporter_ip": ext}}],
                "must_not": profiles._interne_clauseln()}},
            "aggs": {"d": {"terms": {"field": "dst_ip", "size": 100,
                                      "order": {"b": "desc"}},
                           "aggs": {"b": {"sum": {"field": "bytes"}}}}},
        })
        return {str(b.get("key")): int((b.get("b") or {}).get("value") or 0)
                for b in ((r.get("aggregations") or {}).get("d") or {}).get(
                    "buckets") or []}

    def nachtmuster(src, dst, bytes_heute, basis_seit, basis_bis, tage):
        """Nur unterdruecken bei gleichem Anbieter/Domain wie ein grosses Ziel."""
        if profiles._ist_intern(dst):
            return False
        neu_meta = ziel_meta(dst, basis_seit, basis_bis)
        if not (neu_meta[0] or neu_meta[1]):
            return False
        try:
            alte = baseline_ziele(src, basis_seit, basis_bis)
        except Exception:
            return False
        for alt_dst, alt_bytes in alte.items():
            if alt_dst == dst or profiles._ist_intern(alt_dst):
                continue
            alt_tag = alt_bytes / tage if tage else 0
            if alt_tag < untergrenze:
                continue
            if not (0.5 * alt_tag <= bytes_heute <= 2.5 * alt_tag):
                continue
            if meta_gleich(neu_meta, ziel_meta(alt_dst, basis_seit, basis_bis)):
                return True
        return False

    jetzt = _jetzt()
    tag_start = profiles._tagesbeginn(jetzt)
    try:
        heute = paare(tag_start.isoformat(), jetzt.isoformat())
    except Exception as e:
        print(f"[findings] upload_ziel: Baseline/Heute nicht lesbar: "
              f"{str(e)[:100]} - Regel ausgelassen", flush=True)
        return []
    basis_bis = tag_start
    basis_seit = (tag_start - timedelta(days=8)).isoformat()
    basis_bis = basis_bis.isoformat()
    try:
        tage = basistage(basis_seit, basis_bis)
        if tage <= 0:
            raise RuntimeError("keine Datenlage")
    except Exception as e:
        print(f"[findings] upload_ziel uebersprungen: Baseline nicht lesbar "
              f"({str(e)[:100]})", flush=True)
        return []

    treffer = []
    for (src, dst), bytes_heute in heute.items():
        if bytes_heute < untergrenze:
            continue
        if profiles._ist_intern(dst):
            continue
        try:
            basis_bytes = baseline_bytes(src, dst, basis_seit, basis_bis)
        except Exception as e:
            print(f"[findings] upload_ziel uebersprungen: Baseline nicht lesbar "
                  f"({str(e)[:100]})", flush=True)
            return []
        schnitt = basis_bytes / tage if tage else 0
        if schnitt > 0:
            if bytes_heute < faktor * schnitt:
                continue
        else:
            if nachtmuster(src, dst, bytes_heute, basis_seit, basis_bis, tage):
                print(f"[findings] upload_ziel Beobachtung: {src} -> {dst} "
                      f"({bytes_heute} Bytes, neues Ziel gleicher Anbieter)",
                      flush=True)
                continue
            if bytes_heute < untergrenze * 5:
                continue
        prof = asset_profile.get(src) or {}
        treffer.append({
            "asset_id": src,
            "indicator": f"{src}|{dst}",
            "n": 1,
            "factor": round(bytes_heute / schnitt, 1) if schnitt else 0,
            "median": _menge(schnitt) if schnitt > 0 else "",
            "current": _menge(bytes_heute),
            "vergleich": ("neues Ziel, bisher kein Verkehr" if schnitt <= 0
                          else f"das {round(bytes_heute / schnitt, 1)}-fache "
                               f"des eigenen Schnitts von {_menge(schnitt)}"),
            "daten": {"dst_ip": dst, "domain": dst,
                      "bytes": bytes_heute, "schnitt": int(schnitt),
                      "rolle": prof.get("role") or ""},
            "werte": [],
        })
    return treffer

def _regel_neue_domain(regel, ereignisse, asset_profile, seit=None):
    """Domain, die dieses Asset in den letzten N Tagen nie angefragt hat.

    Der Lauf sieht nur 1-2 Stunden. "Neu" heisst aber das Lernfenster aus der Regel - deshalb wird
    pro Kandidat einmal in den DNS-Index geschaut. Gemessen ohne diesen Check:
    1199 Treffer, davon die meisten seit Wochen bekannt.
    """
    when = regel.get("when") or {}
    tage = int(when.get("first_seen_days") or 365)
    grenze = (_jetzt() - timedelta(days=tage)).isoformat()

    # Wie alt sind die Daten ueberhaupt? Wenn der Index juenger ist als das
    # Fenster, war "vor 7 Tagen" nichts da - dann ist JEDE Domain neu und die
    # Regel sagt nichts aus. Gemessen: 1197 Befunde bei 25 Stunden Datenlage.
    datenlage_tage = _datenlage_tage()
    if datenlage_tage < tage * 0.7:
        print(f"[findings] new_domain uebersprungen: Datenlage {datenlage_tage:.1f} "
              f"von {tage} Tagen - jede Domain waere 'neu'", flush=True)
        return []

    kandidaten = {}
    for e in ereignisse:
        ip = e.get("client_ip")
        dom = (e.get("domain") or "").lower()
        if ip and dom and not _domain_erlaubt(dom):
            kandidaten.setdefault((ip, dom), []).append(e)

    if not kandidaten:
        return []

    # „in den letzten N Tagen schon bekannt" heisst: im Zeitraum

    # [grenze, seit) - also vor dem aktuellen Auswertungsfenster, aber
    # innerhalb der N Tage. Ein composite-Lauf sammelt alle Paare; damit
    # entfaellt die 2000er-Grenze und die Einzelabfrage je Kandidat.
    if seit is None:
        zeiten = []
        for e in ereignisse:
            t = _parse_ts(_ereignis_ts(e))
            if t:
                zeiten.append(t)
        seit = min(zeiten).isoformat() if zeiten else grenze
    bekannt = set()
    ips = sorted({e.get("client_ip") for e in ereignisse
                  if e.get("client_ip")})
    if ips:
        body = {
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": grenze, "lt": seit}}},
                {"terms": {"client_ip": ips}}]}},
            "aggs": {"p": {"composite": {
                "size": 1000,
                "sources": [{"ip": {"terms": {"field": "client_ip"}}},
                            {"d": {"terms": {"field": "domain"}}}]}}},
        }
        after = None
        while True:
            if after:
                body["aggs"]["p"]["composite"]["after"] = after
            try:
                r = client.search(index=DNS_INDEX, body=body)
            except Exception:
                break
            agg = r["aggregations"]["p"]
            for b in agg["buckets"]:
                bekannt.add((str(b["key"]["ip"]),
                             str(b["key"]["d"]).lower()))
            after = agg.get("after_key")
            if len(agg["buckets"]) < 1000 or not after:
                break

    treffer = []
    for (ip, dom), evs in kandidaten.items():
        if (ip, dom) in bekannt:
            continue          # war in den letzten N Tagen schon da
        treffer.append({
            "asset_id": ip,
            "indicator": dom,
            "n": len(evs),
            "ereignisse": evs,
            "daten": {"asset_id": ip, "domain": dom},
        })
    return treffer


def _regel_neues_ziel(regel, ereignisse, asset_profile):
    """Ein Ziel, das im Profil des Assets nicht vorkommt.

    Ohne Profil-Pruefung meldet diese Regel jede Verbindung - gemessen 4786
    Treffer in zwei Stunden. Ein "neues Ziel" ist nur neu, wenn es im Profil
    fehlt.
    """
    when = regel.get("when") or {}
    nur_intern = bool(when.get("internal"))

    pro_ziel = {}
    for e in ereignisse:
        ip = e.get("src_ip")
        ziel = e.get("dst_ip")
        port = e.get("dst_port")
        if not ip or not ziel:
            continue
        # Ein Zielport ab 32768 ist ein Quellport: das ist Rueckverkehr, kein
        # neuer Peer. Gemessen: "nginx spricht 192.0.2.248:58470 an".
        try:
            if port and int(port) >= 32768:
                continue
        except (TypeError, ValueError):
            pass
        if nur_intern and not profiles._ist_intern(ziel):
            continue
        prof = asset_profile.get(ip)
        if not prof:
            continue

        # Profil-Schluessel sind Anzeigenamen. Wir vergleichen ueber die IP:
        # steht die IP in einem der beiden Peer-Bloecke, ist sie bekannt.
        bekannt = set()
        for block in ("internal", "external"):
            for name in (prof.get("peers") or {}).get(block, {}):
                bekannt.add(name)

        if ziel in bekannt:
            continue
        # Und die Gesamtzahlen sagen, ob das Profil vollstaendig ist
        gesamt = (prof.get("peers_internal_total", 0)
                  + prof.get("peers_external_total", 0))
        begrenzt = gesamt > (prof.get("peer_limit") or 150)
        if begrenzt:
            # Bei begrenzten Profilen ist "nicht in der Liste" kein Beweis.
            continue

        schluessel = (ip, ziel, port)
        if schluessel not in pro_ziel:
            pro_ziel[schluessel] = {
                "asset_id": ip,
                "indicator": f"{ziel}:{port}" if port else ziel,
                "n": 1,
                "ereignisse": [e],
                "daten": {"asset_id": ip, "dst_ip": ziel, "dst_port": port or ""},
            }

    return list(pro_ziel.values())


def _regel_unueblicher_port(regel, ereignisse, asset_profile):
    """Ein Zielport, den weder das Asset noch seine Rolle sonst nutzt."""
    pro_port = {}
    rollen = {}
    for ip, prof in asset_profile.items():
        rollen[ip] = prof.get("role") or "unknown"

    # Was nutzt die Rolle insgesamt?
    port_pro_rolle = {}
    for ip, prof in asset_profile.items():
        rolle = rollen.get(ip, "unknown")
        ports = set((prof.get("services") or {}).get("dst_ports_out", {}))
        port_pro_rolle.setdefault(rolle, set()).update(ports)

    for e in ereignisse:
        ip = e.get("src_ip")
        port = e.get("dst_port")
        ziel = e.get("dst_ip")
        if not ip or not port:
            continue
        # Nur interne Quellen. Ein externer Server, der auf einem hohen Port
        # antwortet, ist kein "unueblicher Zielport".
        if not _eigene_ip(ip):
            continue
        if _ist_resolver(ip, asset_profile):
            continue
        prof = asset_profile.get(ip)
        if not prof:
            continue
        eigen = set((prof.get("services") or {}).get("dst_ports_out", {}))
        if str(port) in eigen:
            continue
        rolle = rollen.get(ip, "unknown")
        if str(port) in port_pro_rolle.get(rolle, set()):
            continue
        # Kurzlebige Ports sind keine Dienste
        if 32768 <= int(port) <= 65535:
            continue
        schluessel = (ip, port)
        if schluessel not in pro_port:
            pro_port[schluessel] = {
                "asset_id": ip,
                "indicator": str(port),
                "n": 1,
                "ereignisse": [e],
                "daten": {"asset_id": ip, "dst_port": str(port),
                          "dst_ip": ziel or ""},
            }
    return list(pro_port.values())


def _menge(n):
    """Bytes lesbar: 1800000000 -> '1,8 GB'. Deutsche Zahl, keine Einheit doppelt."""
    n = float(n or 0)
    for einheit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or einheit == "TB":
            if einheit == "B":
                return f"{int(n)} B"
            text = f"{n:.1f}".rstrip("0").rstrip(".")
            return text.replace(".", ",") + f" {einheit}"
        n /= 1024


def _kompakt(n):
    """3.0 -> '3', 3.5 -> '3,5'."""
    return f"{float(n):.1f}".rstrip("0").rstrip(".").replace(".", ",")


def _lokale_zone():
    try:
        return ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")
    except Exception:
        return timezone.utc


def _exporter_extern():
    return profiles._exporter_extern()


def _interne_clauseln():
    return profiles._interne_clauseln()


def _heute_bytes():
    """Bytes je Quelle seit dem lokalen Tagesbeginn."""

    jetzt = _jetzt()
    start = jetzt.astimezone(_lokale_zone()).replace(
        hour=0, minute=0, second=0, microsecond=0)
    ext = _exporter_extern()
    if not ext:
        print("[findings] outbound_volume nicht messbar: externer Exporter "
              "fehlt - kein Alarm", flush=True)
        return {}
    try:
        r = client.search(index=FLOW_INDEX, body={
            "size": 0,
            "query": {"bool": {
                "filter": [{"range": {"ingested_at": {
                    "gte": start.isoformat(), "lte": jetzt.isoformat()}}},
                           {"terms": {"exporter_ip": ext}}],
                "must_not": _interne_clauseln()}},
            "aggs": {"assets": {
                "terms": {"field": "src_ip", "size": 2000},
                "aggs": {"b": {"sum": {"field": "bytes"}}},
            }},
        })
        return {b["key"]: int(b["b"]["value"] or 0)
                for b in r["aggregations"]["assets"]["buckets"]}
    except Exception as e:
        print(f"[findings] Tagesvolumen nicht lesbar: {str(e)[:100]}",
              flush=True)
        return {}


def _abdeckung():
    """`data_coverage` je Asset aus der Baseline."""

    try:
        r = client.search(index=BASELINE_INDEX, body={
            "size": 3000,
            "_source": ["asset_ip", "data_coverage"]})
        return {h["_source"].get("asset_ip"): h["_source"].get("data_coverage")
                for h in r["hits"]["hits"]}
    except Exception:
        return {}


def _regel_ratio(regel, ereignisse, asset_profile, heute_bytes=None,
                 abdeckung=None):
    """: Tagesvolumen gegen den Median der eigenen Tageswerte.


    Keine absolute Schwelle und kein Vergleich mit dem Stunden-p95: der
    heutige Tag wird gegen das übliche Tagesvolumen desselben Geräts aus den
    letzten sieben Tagen gestellt. Ohne reifes Profil (>= 7 Tage,
    data_coverage >= 0.9) gibt es keinen Befund.
    """
    when = regel.get("when") or {}
    faktor = float(when.get("factor") or regel.get("factor") or 3)
    heute_bytes = heute_bytes or {}
    abdeckung = abdeckung or {}
    if not _exporter_extern():
        print("[findings] outbound_volume nicht messbar: externer Exporter "
              "fehlt - kein Alarm", flush=True)
        return []
    tag = _jetzt().astimezone(_lokale_zone()).date().isoformat()
    treffer = []
    for ip, prof in asset_profile.items():
        if not reife.ist_reif((prof or {}).get("history_days"),
                              abdeckung.get(ip)):
            continue
        werte = ((prof.get("volume") or {}).get("bytes_per_day_extern")
                 or {})
        if int(werte.get("samples") or 0) < 7:
            continue
        median_tag = int(werte.get("median") or 0)
        if median_tag <= 0:
            continue
        heute = int(heute_bytes.get(ip) or 0)
        if heute < faktor * median_tag:
            continue
        # Ein Verhaeltnis ohne Masse ist keine Aussage: 353-faches von 240 KB
        # sind 85 MB. Erst ab einer Untergrenze ist der Befund relevant.
        untergrenze = int(when.get("min_bytes_per_day") or 200 * 1024 * 1024)
        if heute < untergrenze:
            continue
        treffer.append({
            "asset_id": ip,
            # Eine Zeile je Tag und Geraet, nicht je Stunde.
            "indicator": f"bytes_per_day={tag}",
            "n": 1,
            "ereignisse": [],
            "daten": {"asset_id": ip, "bytes": heute, "median": median_tag},
            "factor": _kompakt(heute / median_tag),
            "median": _menge(median_tag),
            "current": _menge(heute),
        })
    return treffer


def _regel_typosquat(regel, ereignisse, asset_profile):
    """Domain mit Abstand 1 zu einer Familie, die viele Assets nutzen.

    Gemessen ohne Filter: 1192 Treffer - jede Domain hat irgendeinen Nachbarn.
    Mit Filter: nur Familien, die mindestens N Assets anfragen, und die neue
    Domain darf selbst nicht dazugehoeren.
    """
    when = regel.get("when") or {}
    min_assets = int(when.get("family_min_assets") or 5)

    # Familien zaehlen: wie viele Assets fragen sie?
    fam_assets = {}
    for e in ereignisse:
        dom = e.get("domain") or ""
        ip = e.get("client_ip") or ""
        fam = profiles.registrierbare_domain(dom)
        if fam and fam != dom and ip:
            fam_assets.setdefault(fam, set()).add(ip)

    # Schwelle MUSS greifen: gemessen wurde "mi.com, die 1 Geräte nutzen".
    verbreitet = {f for f, ips in fam_assets.items() if len(ips) >= min_assets}
    # Nur Familien mit einem Punkt - eine TLD-Vergleichsebene ist sinnlos.
    verbreitet = {f for f in verbreitet if "." in f and len(f) >= 6}
    if not verbreitet:
        return []

    treffer = {}
    for e in ereignisse:
        dom = (e.get("domain") or "").lower()
        ip = e.get("client_ip")
        if not dom or not ip:
            continue
        fam = profiles.registrierbare_domain(dom)
        if not fam or fam == dom:
            continue        # Basisdomain, kein Nachahmer
        # Kurze Familien ("light", "mi.com") sind keine Marken, mit denen man
        # verwechselt wird. Unter 8 Zeichen ist der Abstand 1 zu wahrscheinlich
        # zufaellig (gemessen: Philips-Hue-Lampen gegen "light").
        if len(fam.split(".")[0]) < 8:
            continue
        # Abstand 1 zum Namen einer verbreiteten Familie?
        for bekannt in verbreitet:
            if bekannt == fam:
                continue
            if _abstand1(fam, bekannt):
                schluessel = (ip, dom)
                if schluessel not in treffer:
                    treffer[schluessel] = {
                        "asset_id": ip,
                        "indicator": dom,
                        "n": 1,
                        "ereignisse": [e],
                        "daten": {"asset_id": ip, "domain": dom,
                                  "known_family": bekannt},
                    }
                break
    return list(treffer.values())


def _abstand1(a, b):
    """Editierabstand 1 (ein Zeichen ersetzt, eingefuegt oder geloescht)."""
    if a == b:
        return False
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    kurz, lang = (a, b) if len(a) < len(b) else (b, a)
    for i in range(len(lang)):
        if lang[:i] + lang[i + 1:] == kurz:
            return True
    return False


def _dns_ip_domains(dns_ev):
    """Ziel-IP -> Domain aus DNS-Antworten (answer/antwort)."""
    out = {}
    for e in dns_ev or []:
        dom = str(e.get("domain") or "").strip().lower().rstrip(".")
        if not dom:
            continue
        a = e.get("answer") or e.get("antwort") or []
        if isinstance(a, dict):
            a = list(a.values())
        if isinstance(a, str):
            a = [a]
        for x in a:
            txt = str(x)
            for ip in re.findall(
                    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", txt):
                out.setdefault(ip, set()).add(dom)
    return out


# Rollen, bei denen ein gleichmaessiger Verbindungstakt Alltag ist.
BEACON_IOT_ROLLEN = {
    "iot", "tv", "speaker", "phone", "mobile", "tablet", "camera",
    "appliance", "printer", "wallbox", "light", "sensor", "meter",
    "display", "shutter", "heating", "solar", "handy", "smartphone",
    "fernseher", "lautsprecher",
}
BEACON_BEKANNTE_DIENSTE = (
    # Alexa / Spotify / Home Assistant und Hersteller-Clouds: bei Geraeten
    # wie Lautsprecher, TV, Handy und IoT ist das normaler Betrieb.
    "alexa.com", "alexa.amazon.com", "a2z.com",
    "spotify.com", "spotifycdn.com", "scdn.co", "pscdn.co",
    "home-assistant.io", "nabu.casa", "ui.nabu.casa",
    "tuya.com", "tuyaapi.com", "smartthings.com", "smartthingscloud.com",
    "philips-hue.com", "meethue.com", "signify.com", "sonos.com",
    "ring.com", "nest.com", "eufy.com", "wyze.com", "shelly.cloud",
    "tplinkcloud.com", "tapo.com", "kasa.com", "bosch-smarthome.com",
    "home-connect.com", "miele.com", "daikin.com", "daikin-cloud.com",
    "smarthq.com", "whirlpool.com", "viessmann.com", "wemportal.com",
    "fronius.com", "sma.de", "solarwatt.com",
    # TV und Musik
    "netflix.com", "nflxvideo.net", "youtube.com", "googlevideo.com",
    "disneyplus.com", "primevideo.com", "plex.tv",
)


BEACON_BEKANNTE_ROLLEN = {
    "iot", "tv", "speaker", "phone", "mobile", "tablet", "handy",
    "smartphone", "fernseher", "lautsprecher",
}


def _beacon_rolle_bekannt(dom, rolle):
    """Bekannte Dienste nur fuer IoT, TV, Lautsprecher und Handy."""
    d = str(dom or "").strip().lower().rstrip(".")
    r = str(rolle or "").strip().lower()
    if not d or r not in BEACON_BEKANNTE_ROLLEN:
        return False
    for endung in BEACON_BEKANNTE_DIENSTE:
        if d == endung or d.endswith("." + endung):
            return True
    return False


def _beacon_bedroht(ziel, events=()):
    """Bedrohungsliste/TI gewinnt immer, auch bei bekannten Diensten."""
    try:
        import alarmstufen as _as
        for e in events or []:
            if _as._bedrohung({
                "ziel": str(ziel or ""), "indicator": str(ziel or ""),
                "ti": e.get("ti") or e.get("threat_intel"),
                "bedrohungsziel": e.get("bedrohungsziel") or e.get("ziel_bedrohung"),
                "threat": e.get("threat") or e.get("bedroht"),
                "evidence": e,
            }):
                return True
        return bool(_as._bedrohung({"ziel": str(ziel or ""),
                                    "indicator": str(ziel or "")}))
    except Exception:
        return False

BEACON_STANDARDPORTS = {
    80, 443, 53, 123, 1883, 8883, 5222, 5223, 5228, 8008, 8009,
    8080, 8443, 1900, 5353, 32400, 5000, 5001,
}


def _beacon_adresse_verboten(ziel, port=None):
    """NTP (UDP 123), Broadcast und Multicast sind nie Beaconing."""
    if str(port) == "123":
        return True
    z = str(ziel or "").strip()
    if z == "255.255.255.255" or z == "ff02::1":
        return True
    try:
        ip = ipaddress.ip_address(z)
        if ip.is_multicast or str(ip) == "255.255.255.255":
            return True
    except ValueError:
        pass
    return False


def _beacon_hinweis(ip, events, prof):
    """Zusaetzlicher Hinweis fuer IoT: Land, Ruf, Port oder Upload."""
    hinweise = []
    prof = prof or {}
    # Nur Laender, die fuer DIESES Geraet neu sind. Ohne Geraetehistorie
    # (laender/countries am Profil) wird kein Land gemeldet; kein Dienst
    # setzt derzeit dst_country, die Pruefung waere sonst wirkungslos.
    bekannt_land = {str(x).upper() for x in
                    (prof.get("laender") or prof.get("countries") or
                     prof.get("dst_laender") or []) if x}
    if bekannt_land:
        for e in events or []:
            land = str(e.get("dst_country") or e.get("dst_land")
                       or e.get("country") or e.get("land") or "").upper()
            if land and land not in bekannt_land:
                hinweise.append(f"neues Land {land}")
                break
    # Ruf-Hinweis entfernt: kein Dienst liefert dst_reputation.
    for e in events or []:
        try:
            prt = int(e.get("dst_port") or e.get("dport")
                      or e.get("dstport") or 0)
            if prt <= 0:
                continue
        except (TypeError, ValueError):
            continue
        if prt not in BEACON_STANDARDPORTS:
            hinweise.append(f"ungewöhnlicher Port {prt}")
            break
    bytes_sum = 0
    for e in events or []:
        for feld in ("bytes", "out_bytes", "upload_bytes", "upload",
                     "bytes_up"):
            try:
                bytes_sum += int(e.get(feld) or 0)
            except (TypeError, ValueError):
                pass
    if bytes_sum >= 50 * 1024 * 1024:
        hinweise.append("großer Upload")
    return ", ".join(dict.fromkeys(hinweise))


def _ist_eigener_adguard_name(domain):
    """Der eigene AdGuard-Name ist kein Angriff gegen sich selbst."""
    d = str(domain or "").strip().lower().rstrip(".")
    if not d:
        return False
    for env in ("ADGUARD_HOSTNAME", "ADGUARD_NAME"):
        eigen = os.getenv(env, "").strip().lower().rstrip(".")
        if eigen and (d == eigen or d.endswith("." + eigen)):
            return True
    # Konfigurierte AdGuard-Adresse (falls sie einen Namen statt IP traegt).
    for env in ("ADGUARD_URL", "ADGUARD_2_URL"):
        wert = os.getenv(env, "")
        if "://" in wert:
            host = wert.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            if host and host.lower() == d:
                return True
    # AdGuard-eigener Name, z. B. adguard.<domaene>.
    return d == "adguard" or d.startswith("adguard.")


def _regel_interval(regel, ereignisse, asset_profile, dns_ev=None):
    """Gleichmaessige Abstaende zwischen Verbindungen zu einem Ziel.

    Ziel-IPs werden ueber DNS-Antworten (oder vorhandene ASN-Felder) zu
    einer Domain/einem Anbieter zusammengefasst. Bekannte Anbieter allein
    bleiben Beobachtung; unbekannte Ziele werden weiter gemeldet.
    """
    when = regel.get("when") or {}
    minimum = int(when.get("count_min") or regel.get("count_min") or 10)
    max_abw = float(when.get("max_deviation") or 0.2)
    ip_dom = _dns_ip_domains(dns_ev)

    pro_ziel = defaultdict(list)
    ziel_ips = defaultdict(set)
    pro_events = defaultdict(list)
    for e in ereignisse:
        ip, ziel = e.get("src_ip"), e.get("dst_ip")
        ts = e.get("ingested_at")
        if not (ip and ziel and ts):
            continue
        if _beacon_adresse_verboten(ziel, e.get("dst_port")):
            continue
        if profiles._ist_intern(ziel):
            continue
        anbieter = str(e.get("dst_asn") or e.get("asn")
                        or e.get("anbieter") or "").strip()
        doms = sorted(ip_dom.get(ziel) or [])
        dom = doms[0] if doms else ""
        if dom:
            key = (ip, "domain:" + dom)
        elif anbieter:
            key = (ip, "anbieter:" + anbieter.lower())
        else:
            key = (ip, "ip:" + ziel)
        pro_ziel[key].append(ts)
        pro_events[key].append(e)
        ziel_ips[key].add(ziel)

    treffer = []
    for (ip, ziel_key), zeiten in pro_ziel.items():
        if len(zeiten) < minimum:
            continue
        zeiten.sort()
        try:
            punkte = [datetime.fromisoformat(t.replace("Z", "+00:00")) for t in zeiten]
        except Exception:
            continue
        abst = [(punkte[i + 1] - punkte[i]).total_seconds() for i in range(len(punkte) - 1)]
        if len(abst) < minimum - 1:
            continue
        mittel = sum(abst) / len(abst)
        if mittel <= 0:
            continue
        varianz = sum((a - mittel) ** 2 for a in abst) / len(abst)
        streuung = math.sqrt(varianz) / mittel
        if streuung <= max_abw:
            prof = (asset_profile or {}).get(ip) or {}
            rolle = str(prof.get("role") or "").lower()
            ist_iot = rolle in BEACON_IOT_ROLLEN
            ziel_dom = (ziel_key.split(":", 1)[1]
                        if ziel_key.startswith("domain:") else "")
            bedroht = _beacon_bedroht(ziel_dom or ziel_key, pro_events.get((ip, ziel_key)))
            if ziel_dom and _beacon_rolle_bekannt(ziel_dom, rolle) and not bedroht:
                print(f"[findings] beaconing Beobachtung: {ip} -> {ziel_dom} "
                      f"(bekannter Dienst der Geräteart {rolle or 'unbekannt'})",
                      flush=True)
                continue
            if ist_iot:
                # Regelmaessiger Takt ist bei IoT/TV/Lautsprecher/Handy
                # normal. Erst ein weiterer Hinweis macht daraus einen Fund;
                # ein Bedrohungsziel gewinnt immer.
                hinweis = _beacon_hinweis(ip, pro_events.get((ip, ziel_key)), prof)
                if not hinweis and not bedroht:
                    print(f"[findings] beaconing Beobachtung: {ip} -> "
                          f"{ziel_dom or ziel_key} (IoT, kein Zusatzhinweis)",
                          flush=True)
                    continue
            elif ziel_dom and _beacon_bekannt(ziel_dom) and not bedroht:
                print(f"[findings] beaconing Beobachtung: {ip} -> {ziel_dom} "
                      f"(bekannter Anbieter)", flush=True)
                continue
            if ziel_key.startswith("domain:"):
                dom = ziel_key.split(":", 1)[1]
                indicator = dom
                daten = {"asset_id": ip, "domain": dom, "dst_ip": dom,
                         "dst_ips": sorted(ziel_ips.get((ip, ziel_key), []))}
                if bedroht:
                    daten["bedrohungsziel"] = dom
            elif ziel_key.startswith("anbieter:"):
                anb = ziel_key.split(":", 1)[1]
                indicator = "asn:" + anb
                daten = {"asset_id": ip, "anbieter": anb, "domain": "",
                         "dst_ips": sorted(ziel_ips.get((ip, ziel_key), []))}
                if bedroht:
                    daten["bedrohungsziel"] = "asn:" + anb
            else:
                indicator = ziel_key.split(":", 1)[1]
                daten = {"asset_id": ip, "dst_ip": indicator,
                         "dst_ips": sorted(ziel_ips.get((ip, ziel_key), []))}
                if bedroht:
                    daten["bedrohungsziel"] = indicator
            if ist_iot:
                daten["hinweis"] = hinweis
                daten["rolle"] = rolle
            treffer.append({
                "asset_id": ip,
                "indicator": indicator,
                "n": len(zeiten),
                "ereignisse": [],
                "daten": daten,
                "streuung": round(streuung, 3),
                "abstand_s": int(mittel),
            })
    return treffer


# ---------------------------------------------------------------- Text
# ---------------------------------------------------------------- : neue Quellen

def ensure_state_index():
    """Regeln mit Gedächtnis (neuer Port) legen ihren Stand hier ab."""
    try:
        if not client.indices.exists(index=STATE_INDEX):
            client.indices.create(index=STATE_INDEX, body={
                "settings": {"number_of_shards": 1, "number_of_replicas": 0}})
            print(f"[findings] {STATE_INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[findings] Zustandsindex: {str(e)[:100]}", flush=True)


def _host_ereignisse(seit, bis, regel):
    """Host-Ereignisse (Agent) im Fenster, gefiltert nach `when`."""
    when = regel.get("when") or {}
    filter_klauseln = [{"range": {"@timestamp": {"gte": seit, "lte": bis}}}]
    for feld in ("source", "action", "host"):
        if when.get(feld):
            filter_klauseln.append({"term": {feld: when[feld]}})
    if when.get("actions"):
        filter_klauseln.append({"terms": {"action": when["actions"]}})
    return _alle_scroll(HOST_INDEX, {
        "query": {"bool": {"filter": filter_klauseln}},
        "_source": ["@timestamp", "source", "action", "host",
                    "asset_id", "message", "process", "command_line",
                    "user", "dst_ip", "dst_port", "src_ip", "src_port",
                    "dst_hostname", "protocol", "initiated",
                    "target_filename", "signatur", "hashes",
                    "parent_process", "parent_command_line",
                    "file_name_original", "integrity", "file_path",
                    "pid", "ppid", "dns_query", "os"]}, "Host-Index")


def _fruehestes_bekannt(s):
    """: frueheste bekannte Zeit fuer ein Asset ohne first_seen.


    GEMESSEN - das openvas-Asset (vom Proxmox-Poller ueber geraete.uebernimm
    angelegt) hatte kein first_seen, nur updated_at, zuletzt_aktiv und
    praesenz.zuletzt. Ohne diesen Rueckfall fiel es VOR dem not-ip-Zweig
    raus (_regel_neues_asset: `if not fs: continue`) -> kein new_asset-Fund,
    kein Glockenalarm.
    """
    for feld in ("first_seen", "updated_at", "zuletzt_aktiv", "last_seen"):
        w = s.get(feld)
        if w:
            try:
                d = datetime.fromisoformat(str(w).replace("Z", "+00:00"))
                if d.tzinfo is None:
                    d = d.replace(tzinfo=timezone.utc)
                return d, feld
            except Exception:
                continue
    p = s.get("praesenz") or {}
    w = p.get("zuletzt") if isinstance(p, dict) else None
    if w:
        try:
            d = datetime.fromisoformat(str(w).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d, "praesenz.zuletzt"
        except Exception:
            pass
    return None, ""


def _ist_fe80(wert):
    """Link-Local (fe80::/10) ist kein neues Geraet."""
    try:
        return ipaddress.ip_address(str(wert)) in ipaddress.ip_network("fe80::/10")
    except (ValueError, TypeError):
        return False


def _regel_neues_asset(regel):
    """source: assets - `first_seen` jünger als `max_age_days`.

    : fehlt first_seen (Proxmox/Fritzbox/Poller legen Assets ohne an),

    gilt der fruehste bekannte Zeitpunkt (updated_at/zuletzt_aktiv/praesenz)
    - und das Asset wird als neu gewertet, nie still uebersprungen.
    """
    when = regel.get("when") or {}
    tage = float(when.get("max_age_days") or 1)
    grenze = _jetzt() - timedelta(days=tage)
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 2000,
            "_source": ["ip", "hostname", "hostname_override", "first_seen",
                        "updated_at", "zuletzt_aktiv", "praesenz", "last_seen",
                        "asset_key", "mac", "sources", "vmid",
                        "proxmox_vmid"]})
    except Exception as e:
        print(f"[findings] Assets nicht lesbar: {str(e)[:100]}", flush=True)
        return []
    treffer = []
    for h in r["hits"]["hits"]:
        s = h["_source"]
        # MAC-Randomisierung: dieselbe iPhone-Familie wechselt die Adresse und
        # ist kein neues Geraet. Lokal verwaltete MAC (Bit 1 im ersten Oktett)
        # wird auch ohne gesetztes Flag erkannt.
        #
        # ABER: VMs (Proxmox/openvas) tragen ebenfalls eine lokal verwaltete
        # MAC (02:...). Das ist eine feste Gast-Kennung, kein Zufall der
        # WLAN-Randomisierung. VMs duerfen deshalb als neue Geraete gemeldet
        # werden.
        mac = str(s.get("mac") or "").strip().lower()
        quellen = {str(q).lower() for q in (s.get("sources") or [])}
        ist_vm = (bool(s.get("vmid") or s.get("proxmox_vmid"))
                  or "proxmox" in quellen)
        zufall = s.get("mac_randomisiert")
        if zufall is None and mac and not ist_vm:
            try:
                zufall = bool(int(mac.split(":")[0], 16) & 2)
            except Exception:
                zufall = False
        if zufall and not ist_vm:
            continue
        ip = s.get("ip")
        name = str(s.get("hostname_override")
                   or s.get("hostname") or "").strip()
        key = str(s.get("asset_key") or "").strip()
        if _ist_fe80(ip) or _ist_fe80(key):
            continue
        d, _feld = _fruehestes_bekannt(s)
        if d is None:
            # gar keine Zeit - nicht still verschwinden; der

            # not-ip-Zweig soll es trotzdem melden.

            d = _jetzt()
        fs = s.get("first_seen") or (d.isoformat() if d else "")
        if d < grenze:
            continue
        if not ip:
            # Ein Geraet ohne Adresse darf nicht still verschwinden.

            # Der Agent legt sein Geraet an, bevor die IP bekannt ist.
            # Bisher fiel genau das hier durch `not ip` heraus - kein Fund,
            # keine Glocke. Jetzt ist es ein eigener Befund.
            kennung = key or name
            if not kennung:
                continue
            treffer.append({
                "asset_id": kennung,
                "indicator": f"ohne-adresse:{kennung}",
                "n": 1,
                "text": (f"{name or kennung} ist dem NDR bekannt, aber ohne "
                         f"IP-Adresse - das Geraet laesst sich keinem "
                         f"Netzplatz zuordnen."),
                "daten": {"hostname": name, "asset_key": key,
                          "first_seen": str(fs)[:19],
                          "ohne_adresse": "ja"},
            })
            continue
        treffer.append({
            "asset_id": ip, "indicator": ip, "n": 1,
            "daten": {"ip": ip,
                      "hostname": (s.get("hostname_override")
                                   or s.get("hostname") or ""),
                      "first_seen": str(fs)[:19]},
        })
    return treffer


DEFENDER_AKTIONEN = ("malware_detected", "malware_action", "realtime_disabled")


def _regel_defender(regel, seit, bis):
    """source: host - Defender-Treffer, kein Signatur-Rauschen."""
    when = regel.get("when") or {}
    aktionen = when.get("actions") or list(DEFENDER_AKTIONEN)
    evs = _host_ereignisse(seit, bis, {"when": {
        "source": when.get("source") or "defender",
        "actions": aktionen}})
    gruppen = {}
    for e in evs:
        akt = str(e.get("action") or "")
        if akt not in aktionen:
            continue
        aid = e.get("asset_id") or e.get("host") or "?"
        msg = str(e.get("message") or "")[:200]
        key = (aid, akt, msg[:120])
        g = gruppen.get(key)
        if g is None:
            g = {"asset_id": aid, "indicator": f"{akt}:{msg[:80]}", "n": 0,
                 # 1116/1117 sind schwerer als ein abgeschalteter Echtzeitschutz.
                 "weight": 25 if akt == "realtime_disabled" else 30,
                 "daten": {"action": akt, "message": msg,
                           "hostname": e.get("host") or ""}}
            gruppen[key] = g
        g["n"] += 1
    return list(gruppen.values())


def _regel_neuer_port(regel, schreiben=True):
    """source: schwachstellen - ein offener Port, den das Asset nie hatte.

    Der Stand je Asset liegt in `ndr-rule-state`. Der erste Lauf merkt sich die
    Ports und meldet nicht; erst ein später dazugekommener Port ist ein Befund.
    (Der Auftrag nennt das Feld `erstmals_gesehen`; als Zustand je Asset ist es
    genau das, ohne in fremde Dokumente zu schreiben.)
    """
    jetzt = _jetzt()
    try:
        r = client.search(index=SCHWACH_INDEX, body={
            "size": 5000,
            "query": {"bool": {"filter": [
                {"term": {"quelle": "scan"}},
                # Die Scans schreiben "offen", aeltere "open".

                {"terms": {"status": ["open", "offen"]}},
                {"exists": {"field": "port"}}]}},
            "_source": ["asset_id", "port", "produkt", "stand"]})
    except Exception as e:
        print(f"[findings] Schwachstellen nicht lesbar: {str(e)[:100]}", flush=True)
        return []
    aktuell = {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        aid, port = s.get("asset_id"), s.get("port")
        if not aid or port is None:
            continue
        aktuell.setdefault(aid, {})[int(port)] = s.get("produkt") or ""

    if not schreiben:
        return []

    ensure_state_index()
    treffer = []
    for aid, ports in aktuell.items():
        key = f"{regel.get('id')}|{aid}"
        alt = None
        try:
            alt = client.get(index=STATE_INDEX, id=key)["_source"].get("ports")
        except Exception:
            alt = None
        if alt is None:
            # Erster Lauf für dieses Asset: nur merken, nichts melden.
            try:
                client.index(index=STATE_INDEX, id=key, refresh=True, body={
                    "rule_id": regel.get("id"), "asset_id": aid,
                    "ports": sorted(ports), "updated_at": jetzt.isoformat()})
            except Exception as e:
                print(f"[findings] Zustand {key}: {str(e)[:80]}", flush=True)
            continue
        alt_set = {int(p) for p in alt}
        for port in sorted(set(ports) - alt_set):
            treffer.append({
                "asset_id": aid, "indicator": f"port {port}", "n": 1,
                "daten": {"port": port, "product": ports.get(port, "")}})
        try:
            client.index(index=STATE_INDEX, id=key, refresh=True, body={
                "rule_id": regel.get("id"), "asset_id": aid,
                "ports": sorted(set(ports) | alt_set),
                "updated_at": jetzt.isoformat()})
        except Exception:
            pass
    return treffer


def _regel_block_neues_ziel(regel, seit, bis):
    """Firewall-Block zählt nur, wenn das Ziel für dieses Asset neu ist."""
    when = regel.get("when") or {}
    kind = when.get("source_kind") or "udm-firewall"
    signatur = when.get("signatur_name") or "Blocked by Firewall"
    tage = int(when.get("novelty_days") or 30)
    grenze = (_jetzt() - timedelta(days=tage)).isoformat()

    def zaehle(von, bis_ts):
        def _abfrage(felder):
            """Eine Abfrage mit den gegebenen Feldnamen."""

            src_f, dst_f, prt_f = felder
            return client.search(index=SYSLOG_INDEX, body={
                "size": 0,
                "query": {"bool": {"filter": [
                    {"term": {"source_kind": kind}},
                    {"term": {"signatur_name": signatur}},
                    {"range": {"@timestamp": {"gte": von, "lte": bis_ts}}}]}},
                "aggs": {"src": {
                    "terms": {"field": src_f, "size": 1000},
                    "aggs": {"dst": {
                        "terms": {"field": dst_f, "size": 200},
                        "aggs": {"p": {
                            "terms": {"field": prt_f, "size": 50,
                                      "missing": -1}}}}}}}})

        # GEMESSEN - auf einer frischen Installation legte der

        # Collector `ndr-syslog` ohne `src_ip`/`dst_ip` an. Beide wurden
        # dynamisch `text`, und jede Gruppierung darauf scheiterte mit
        #     400 "Text fields are not optimised for operations ..."
        # Die Zaehlung fiel still aus, die Regel fand nichts.
        # Neue Indizes bekommen jetzt das richtige Mapping (collector.py).
        # Fuer bestehende: einmal mit `.keyword` nachfassen, dann aufgeben.
        try:
            r = _abfrage(("src_ip", "dst_ip", "dst_port"))
        except Exception as e:
            if "text fields are not optimised" not in str(e).lower():
                print(f"[findings] Block-Zählung: {str(e)[:100]}", flush=True)
                return {}
            try:
                r = _abfrage(("src_ip.keyword", "dst_ip.keyword", "dst_port"))
            except Exception as e2:
                print(f"[findings] Block-Zählung: {str(e2)[:100]}", flush=True)
                return {}
        out = {}
        for b in r["aggregations"]["src"]["buckets"]:
            src = b["key"]
            for db in b["dst"]["buckets"]:
                for pb in db["p"]["buckets"]:
                    out[(src, db["key"], str(pb["key"]))] = pb["doc_count"]
        return out

    gesamt = zaehle(grenze, bis)
    fenster = zaehle(seit, bis)
    treffer = []
    for (src, dst, port), n in fenster.items():
        if gesamt.get((src, dst, port), 0) - n > 0:
            continue
        ziel = (dst if str(port) in ("", "-1", "-", "None")
                else f"{dst}:{port}")
        treffer.append({
            "asset_id": src, "indicator": ziel, "n": n,
            "daten": {"src_ip": src, "dst_ip": dst, "dst_port": port,
                      "target": ziel}})
    return treffer


# ---------------------------------------------------------------- : match

_TERM = re.compile(r"(?P<not>NOT\s+)?(?P<feld>[a-z_]+):"
                   r"(?P<wert>\(.*\)|/[^/]+/)")


def _term_passt(e, feld, wert):
    text = str(e.get(feld) or "")
    if wert.startswith("/"):                      # /regex/
        try:
            return re.search(wert[1:-1], text, re.I) is not None
        except re.error:
            return False
    w = wert[1:-1]                                # (muster)
    if w.startswith("*") and w.endswith("*"):
        return w.strip("*").lower() in text.lower()
    if w.startswith("*"):
        return text.lower().endswith(w[1:].lower())
    if w.endswith("*"):
        return text.lower().startswith(w[:-1].lower())
    return text.lower() == w.lower()


def _split_top(expr, op):
    """Oberste Ebene nach ` op ` trennen (Klammern zählen)."""
    teile, tiefe, start, i = [], 0, 0, 0
    while i < len(expr):
        c = expr[i]
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
        elif tiefe == 0 and expr.startswith(f" {op} ", i):
            teile.append(expr[start:i])
            start = i + len(op) + 2
            i = start
            continue
        i += 1
    teile.append(expr[start:])
    return teile


def _eine_klammer(expr):
    if not (expr.startswith("(") and expr.endswith(")")):
        return False
    tiefe = 0
    for i, c in enumerate(expr):
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
            if tiefe == 0 and i != len(expr) - 1:
                return False
    return True


def _parse_ausdruck(expr):
    """Ausdruck EINMAL in einen Baum wandeln (nicht je Ereignis)."""
    expr = expr.strip()
    if not expr:
        return ("NEVER",)
    if _eine_klammer(expr):
        return _parse_ausdruck(expr[1:-1])
    ors = _split_top(expr, "OR")
    if len(ors) > 1:
        return ("OR", [_parse_ausdruck(x) for x in ors])
    ands = _split_top(expr, "AND")
    if len(ands) > 1:
        return ("AND", [_parse_ausdruck(x) for x in ands])
    if expr.upper().startswith("NOT "):
        return ("NOT", _parse_ausdruck(expr[4:]))
    m = _TERM.fullmatch(expr)
    if not m:
        return ("NEVER",)
    wert = m.group("wert")
    rx = None
    if wert.startswith("/"):
        try:
            rx = re.compile(wert[1:-1], re.I)
        except re.error:
            return ("NEVER",)
    return ("TERM", m.group("feld"), wert, rx)


def _ast_passt(ast, e):
    art = ast[0]
    if art == "OR":
        return any(_ast_passt(x, e) for x in ast[1])
    if art == "AND":
        return all(_ast_passt(x, e) for x in ast[1])
    if art == "NOT":
        return not _ast_passt(ast[1], e)
    if art == "NEVER":
        return False
    _, feld, wert, rx = ast
    text = str(e.get(feld) or "")
    if rx is not None:
        return rx.search(text) is not None
    w = wert[1:-1]
    if w.startswith("*") and w.endswith("*"):
        return w.strip("*").lower() in text.lower()
    if w.startswith("*"):
        return text.lower().endswith(w[1:].lower())
    if w.endswith("*"):
        return text.lower().startswith(w[:-1].lower())
    return text.lower() == w.lower()


def _event_os(e):
    """Betriebssystem eines Ereignisses bestimmen.

    Der Host-Index traegt kein `os` (der Agent schickt es nicht je Ereignis).
    Also zuerst ein ausdrueckliches Feld, sonst der Pfad: der Windows-Agent
    liefert absolute Pfade mit Laufwerk/Backslash, Linux und macOS beginnen
    mit `/`. Ein blosser Prozessname ohne Pfad gilt als Unix - Windows
    schreibt nie nur `cat`.
    """
    w = str(e.get("os") or "").strip().lower()
    if w:
        if "win" in w:
            return "windows"
        if "mac" in w or "darwin" in w or "osx" in w:
            return "macos"
        if "linux" in w:
            return "linux"
    pfade = [str(e.get(k) or "").strip() for k in
             ("process", "parent_process", "target_filename",
              "file_path", "path")]
    pfade = [p for p in pfade if p]
    if not pfade:
        return ""
    if any(re.match(r"^[A-Za-z]:[\\/]", p) or "\\" in p for p in pfade):
        return "windows"
    if any(p.startswith("/") for p in pfade):
        return "linux"
    return "linux"


def _os_passt(regel, e):
    """Gilt die `os`-Bedingung der Regel fuer dieses Ereignis?"""
    soll = str(regel.get("os") or "").strip().lower()
    if not soll:
        return True
    ist = _event_os(e)
    if not ist:
        return True
    if soll == "windows":
        return ist == "windows"
    if soll == "linux":
        return ist == "linux"
    if soll == "macos":
        # Ein Unix-Pfad ohne ausdrueckliches os ist nicht von macOS zu
        # unterscheiden; der fruehere OpenSearch-Filter tat dasselbe.
        if "linux" in str(e.get("os") or "").lower():
            return False
        return ist in ("macos", "linux")
    return True


def _regel_match(regel, ereignisse):
    """Importierte Regel: `query` aus Feld:(Muster), verbunden mit AND/OR/NOT."""
    q = str(regel.get("query") or "").strip()
    if not q:
        return []
    ast = _parse_ausdruck(q)
    gruppen_name = regel.get("group_by") or ["asset_id"]
    gruppen = defaultdict(list)

    for e in ereignisse:
        if not _os_passt(regel, e):
            continue
        if not _ast_passt(ast, e):
            continue

        def _wert(g):
            if g == "asset_id":
                return (e.get("asset_id") or e.get("client_ip")
                        or e.get("src_ip"))
            return e.get(g)
        gruppen[tuple(_wert(g) for g in gruppen_name)].append(e)

    treffer = []
    for schluessel, evs in gruppen.items():
        daten = dict(zip(gruppen_name, schluessel))
        indicator = (daten.get("asset_id") or evs[0].get("process")
                     or evs[0].get("message") or "?")
        treffer.append({
            "asset_id": str(daten.get("asset_id") or evs[0].get("asset_id")
                            or evs[0].get("host") or "?"),
            "indicator": str(indicator)[:120],
            "n": len(evs),
            "ereignisse": evs[:20],
            "daten": {k: str(v) for k, v in daten.items()},
        })
    return treffer


# ---------------------------------------------------------------- : Deckel

DECKEL_NEUE_DOMAIN = 15
BURST_SCHWELLE = 50


def _tag():
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")
    jetzt = datetime.now(tz)
    start = jetzt.replace(hour=0, minute=0, second=0, microsecond=0)
    return start.astimezone(timezone.utc).isoformat(), jetzt.strftime("%Y-%m-%d")


def _zaehle_heute(rule_id, asset_id, seit):
    try:
        return client.count(index=FINDING_INDEX, body={"query": {"bool": {"filter": [
            {"term": {"rule_id": rule_id}},
            {"term": {"asset_id": asset_id}},
            {"range": {"ts": {"gte": seit}}}]}}})["count"]
    except Exception:
        return 0


def _existiert(doc_id):
    try:
        return client.exists(index=FINDING_INDEX, id=doc_id)
    except Exception:
        return False


def _hole_doc(doc_id):
    try:
        return client.get(index=FINDING_INDEX, id=doc_id)["_source"]
    except Exception:
        return None


def _schreibe_doc(doc_id, body):
    """: meldet Erfolg - sonst darf ein Aufrufer nicht aufräumen."""

    try:
        client.index(index=FINDING_INDEX, id=doc_id, body=body, refresh=True)
        return True
    except Exception as e:
        print(f"[findings] {doc_id}: {str(e)[:100]}", flush=True)
        return False


def _loesche_doc(doc_id, grund):
    """Entfernen mit Spur: kein stilles Löschen.


    Jeder wirklich entfernte Befund wird mit Grund geloggt. Ein Dokument, das
    schon fehlt (404), ist kein Fehler und wird nicht gemeldet.
    """
    try:
        client.delete(index=FINDING_INDEX, id=doc_id, refresh=True)
        print(f"[findings] {doc_id} entfernt - {grund}", flush=True)
        return True
    except Exception as e:
        if "404" not in str(e) and "NotFound" not in type(e).__name__:
            print(f"[findings] {doc_id} nicht entfernt: {str(e)[:100]}", flush=True)
        return False


def _deckel_neue_domain(regel, treffer, asset_namen, schreiben=True):
    """Höchstens 15 Einzelbefunde je Gerät und Tag; der Rest wird ein Sammelbefund.

    Die verdrängten Domains stehen als Beispiele im Sammeltext und sind nicht
    einzeln im Index - sonst bliebe die Liste, was sie heute ist. Über 50 neue
    Domains am Tag ersetzt `domain_burst` den Sammelbefund; solange der Burst
    für den Tag existiert, entsteht oder bleibt kein Sammel. Beide

    Zahlen zählen den lokalen Kalendertag, nicht 24 rollierende Stunden.
    """
    if not treffer:
        return treffer
    seit, tag = _tag()
    nach_asset = defaultdict(list)
    for t in treffer:
        nach_asset[str(t.get("asset_id") or "?")].append(t)

    erlaubt = []
    for ip, liste in nach_asset.items():
        # Schon vorhandene Domains verbrauchen kein Kontingent und zählen nicht
        # als "weitere" - sonst überzählt der Sammelbefund bei jedem Lauf.
        liste = [t for t in liste
                 if not _existiert(finding_id("new_domain", ip,
                                              t.get("indicator")))]
        if not liste:
            continue
        liste.sort(key=lambda t: str(t.get("indicator") or ""))
        da = _zaehle_heute("new_domain", ip, seit)
        platz = max(0, DECKEL_NEUE_DOMAIN - da)
        behalten, rest = liste[:platz], liste[platz:]
        erlaubt.extend(behalten)

        ind = f"sammel:{ip}:{tag}"
        sid = finding_id("new_domain_sammel", ip, ind)
        bid = finding_id("domain_burst", ip, f"burst:{ip}:{tag}")

        # Ein Burst deckt den Tag ab - auch wenn er erst mitten am Tag

        # entsteht. Spätere Läufe dürfen dann keinen Sammel anlegen oder
        # fortschreiben; ein Sammel aus einem früheren Lauf wird entfernt
        # (mit Spur, siehe _loesche_doc). Die Einzelbefunde bleiben:
        # `erlaubt` ist oben schon gefüllt, der Deckel gilt weiter.
        if schreiben and _existiert(bid):
            if _existiert(sid):
                _loesche_doc(sid, f"Burst deckt den Tag ab")
            continue

        if not rest or not schreiben:
            continue

        alt = _hole_doc(sid) or {}
        alt_ev = alt.get("evidence") or {}
        alt_n = int(alt_ev.get("n") or 0)
        beispiele = list(alt_ev.get("beispiele") or [])
        rest_domains = [str(t.get("indicator") or "") for t in rest]
        rest_domains = [d for d in rest_domains if d]
        for d in rest_domains:
            if d not in beispiele and len(beispiele) < 3:
                beispiele.append(d)

        # Der Lauf sieht 15 Minuten, dieselbe Domain steht also in

        # mehreren Läufen. `sammel_domains` merkt sich die verdrängten Domains
        # des Tages - auf oberster Ebene, nicht in `evidence`: die Befundseite
        # gibt `evidence` als JSON aus, die ganze Liste gehört nicht dorthin.
        # Gezählt wird die Vereinigung, nie die Summe der Läufe.
        alt_domains = alt.get("sammel_domains")
        if alt_domains is None:
            # Dokument von vor : nur die Zahl und drei Beispiele. Die

            # aktuelle Fenstermenge ist die beste Näherung; die alte Zahl
            # nicht dazuzählen, genau das war der Fehler.
            bekannt = set()
        else:
            bekannt = {str(d) for d in alt_domains}
        vereinigt = bekannt | set(rest_domains)
        n = max(alt_n, len(vereinigt))
        sammel_domains = sorted(vereinigt)

        # beide Zahlen im selben Fenster (lokaler Kalendertag) und auf

        # derselben Grundmenge - Einzelbefunde + Rest = Gesamt = Burst-Zahl.
        einzel = da + len(behalten)
        gesamt = einzel + n
        name = asset_namen.get(ip) or ip

        if gesamt > BURST_SCHWELLE:
            # erst schreiben, dann loeschen - nur bei Erfolg.

            if _schreibe_doc(bid, {
                    "finding_id": bid, "rule_id": "domain_burst",
                    "asset_id": ip, "ts": _jetzt().isoformat(),
                    "weight": 12, "mitre": ["T1008"],
                    "indicator": f"burst:{ip}:{tag}",
                    "text": (f"{name}: {gesamt} neue Domains an diesem Tag - "
                             f"das ist kein Surfen"),
                    "evidence": {"n": gesamt, "window": "Tag", "datum": tag},
                    "status": "open"}):
                _loesche_doc(sid, f"Burst ersetzt den Sammel")
            continue

        text = (f"{gesamt} neue Domains an diesem Tag - {einzel} oben einzeln, "
                f"hier die restlichen {n}")
        if beispiele:
            text += ". Beispiele: " + ", ".join(beispiele)
        _schreibe_doc(sid, {
            "finding_id": sid, "rule_id": "new_domain_sammel", "asset_id": ip,
            "ts": _jetzt().isoformat(), "weight": 2, "mitre": [],
            "indicator": ind, "text": text,
            "evidence": {"n": n, "window": "Tag", "datum": tag,
                         "gesamtzahl": gesamt, "einzel": einzel,
                         "beispiele": beispiele},
            "sammel_domains": sammel_domains,
            "status": "open"})
    return erlaubt


def _text(regel, treffer, asset_namen):
    """Deutschen Satz bauen. Platzhalter aus dem Treffer fuellen."""
    vorlage = regel.get("text") or "{n} Treffer"
    asset = treffer.get("asset_id", "?")
    anzeige = (asset_namen.get(asset) or asset_namen.get(str(asset).lower())
               or asset)
    daten = treffer.get("daten") or {}

    werte = {
        "n": treffer.get("n", 0),
        "asset": anzeige,
        "ip": asset,
        "window": regel.get("window") or "?",
        "domain": daten.get("domain") or treffer.get("indicator"),
        "dst_ip": daten.get("dst_ip") or daten.get("domain") or "ein Ziel",
        "dst_port": daten.get("dst_port") or "unbekannt",
        "from_ip": daten.get("from_ip") or "?",
        "factor": treffer.get("factor", "?"),
        "median": treffer.get("median", 0),
        "current": treffer.get("current", 0),
        "vergleich": treffer.get("vergleich") or "",
        "known_family": daten.get("known_family", "?"),
        # Platzhalter der neuen Regeln

        "action": {"malware_detected": "Malware erkannt",
                   "malware_action": "Malware-Aktion",
                   "realtime_disabled": "Echtzeitschutz aus"}.get(
                       str(daten.get("action") or ""),
                       daten.get("action") or ""),
        "message": daten.get("message") or "",
        "port": daten.get("port") or "",
        "hostname": daten.get("hostname") or "",
        "target": daten.get("target") or "",
        "first_seen": daten.get("first_seen") or "",
        "command": daten.get("command_line") or "",
        "user": daten.get("user") or "",
        # GEMESSEN 02.12. - die drei WLAN-Regeln schreiben

        # "{n} ... für {client_ip} in {window}" und "... an {ap_name} ...".
        # Beide Schluessel fehlten in dieser Map. `format(**werte)` warf
        # KeyError, der except-Zweig gab die VORLAGE unveraendert zurueck -
        # im Befund stand dann woertlich "{n} Deauth/Disassoc für
        # {client_ip} in {window}". Der Befund war damit unlesbar, und die
        # Zahl fehlte genau dort, wo sie zaehlt.
        "client_ip": daten.get("client_ip") or "",
        "client_mac": daten.get("client_mac") or "",
        "ap_name": daten.get("ap_name") or daten.get("device") or "",
        "device": daten.get("device") or "",
    }
    if treffer.get("ereignisse"):
        werte["example"] = (treffer["ereignisse"][0].get("domain") or "?")

    try:
        return vorlage.format(**werte)
    except (KeyError, IndexError):
        # Die Vorlage unveraendert zurueckzugeben hiess, dass im

        # Befund "{n} ..." stand - lesbar wie ein Programmfehler, und ohne
        # die Zahl. Besser: was sich fuellen laesst, wird gefuellt; der
        # Rest bleibt als "?" stehen und ist damit als Luecke erkennbar.
        import re as _r6

        class _Rest(dict):
            def __missing__(self, k):
                return "?"

        try:
            return _r6.sub(r"\{(\w+)\}",
                           lambda m: str(_Rest(werte).get(m.group(1), "?")),
                           vorlage)
        except Exception:
            return vorlage


def _eigene_wan_text(text, eigene_wan):
    """Eigene öffentliche UDM-Adresse nie als fremdes Ziel ausgeben."""
    text = str(text or "")
    for _w in sorted(eigene_wan or [], key=len, reverse=True):
        if _w and _w in text:
            text = text.replace(_w, "eigene öffentliche IP (UDM)")
    return text


def _fundtext(regel, treffer, asset_namen):
    """: Ein Treffer darf seinen Satz selbst mitbringen.


    Der Fund "Geraet ohne Adresse" braucht einen anderen Satz als das
    Regel-Template ("{asset} ({ip}) ist neu"). Ohne Adresse waere die
    Vorlage irrefuehrend.
    """
    return treffer.get("text") or _text(regel, treffer, asset_namen)


# ---------------------------------------------------------------- Lauf
_LETZTER_LAUF = {"ts": None, "unterdrueckt": 0, "pro_regel": {}, "befunde": 0}


def _letzten_lauf_mergen(pro_regel, unterdrueckt_pro_regel, befunde=0):
    """: je Regel bleibt einSTATUSOBJEKT stehen, keine nackte Zahl.


    Ein Testlauf für eine Regel darf die Einträge der anderen nicht wischen;
    `unterdrueckt` wird je Regel fortgeschrieben und die Summe neu gebildet.
    """
    zusammen = dict(_LETZTER_LAUF.get("pro_regel") or {})
    for rid, info in pro_regel.items():
        eintrag = dict(info or {})
        eintrag["unterdrueckt"] = unterdrueckt_pro_regel.get(rid, 0)
        zusammen[rid] = eintrag

    def _wert(v):
        return (v.get("unterdrueckt", 0) if isinstance(v, dict)
                else int(v or 0))

    _LETZTER_LAUF.update({
        "ts": _jetzt().isoformat(), "befunde": befunde,
        "unterdrueckt": sum(_wert(v) for v in zusammen.values()),
        "pro_regel": zusammen})
    return _LETZTER_LAUF


def letzter_lauf():
    """Was der letzte Lauf gefunden und was er unterdrückt hat.

    Die Zahl muss sichtbar bleiben: eine unterdrückte Regel, die niemand zählt,
    verschwindet unbemerkt (Hermes' Auflage zu ).

    """
    return dict(_LETZTER_LAUF)


def unterdrueckung_vergessen(rule_id=None):
    """: Eine entfernte Ausnahme darf nicht weiterzaehlen.


    Der Zaehler kommt aus dem letzten Lauf. Wird die Ausnahme archiviert,
    bleibt die alte Zahl stehen, bis der naechste Lauf sie neu berechnet.
    Ohne Regel (oder bei ``*``) werden alle Zaehler zurueckgesetzt.
    """
    pro = dict(_LETZTER_LAUF.get("pro_regel") or {})
    ziele = ([rule_id] if rule_id and rule_id != "*" else list(pro))
    for rid in ziele:
        if rid not in pro:
            continue
        # je Regel steht ein Statusobjekt; die Zahl sitzt darin.

        if isinstance(pro[rid], dict):
            pro[rid] = {**pro[rid], "unterdrueckt": 0}
        else:
            pro[rid] = 0
    _LETZTER_LAUF.update({
        "pro_regel": pro,
        "unterdrueckt": sum(int((v or {}).get("unterdrueckt") or 0)
                            if isinstance(v, dict) else int(v or 0)
                            for v in pro.values())})


def _ausnahmen():
    try:
        return lifecycle.whitelist_entries()
    except Exception:
        return []


# ---------------------------------------------------------------- Punkt 22: Asset-IDs
_ASSET_IDENT_CACHE = None


def _asset_identitaeten():
    """Einmal je Lauf: IP/MAC/ip_alt/macs je Geraet zusammenfuehren."""
    global _ASSET_IDENT_CACHE
    if _ASSET_IDENT_CACHE is not None:
        return _ASSET_IDENT_CACHE
    out = {}
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 5000,
            "_source": ["asset_key", "asset_id", "ip", "ip_alt", "mac",
                        "macs", "macs_kw"]})
        for h in (r.get("hits") or {}).get("hits") or []:
            s = h.get("_source") or {}
            ids = set()
            for f in ("asset_key", "asset_id", "ip", "mac"):
                if s.get(f):
                    ids.add(str(s[f]).strip().lower())
            for f in ("ip_alt", "macs", "macs_kw"):
                v = s.get(f) or []
                if isinstance(v, str):
                    v = [v]
                for x in v:
                    if x:
                        ids.add(str(x).strip().lower())
            for x in ids:
                out[x] = ids
    except Exception:
        out = {}
    _ASSET_IDENT_CACHE = out
    return out


def _identitaeten_fuer(asset_id, identitaeten=None):
    ident = identitaeten if identitaeten is not None else _asset_identitaeten()
    key = str(asset_id or "").strip().lower()
    return set(ident.get(key) or {key}) if key else set()


# ---------------------------------------------------------------- : Sperren

def _suppress_key(regel, treffer):
    """Schlüssel für eine regelübergreifende Sperre, z. B. `auth:10.0.0.1`."""
    vorlage = (regel.get("suppress") or {}).get("key")
    if not vorlage:
        return None
    werte = {k: str(v) for k, v in (treffer.get("daten") or {}).items()}
    werte["asset_id"] = str(treffer.get("asset_id") or "")
    try:
        return vorlage.format(**werte)
    except (KeyError, IndexError):
        return None


def _gesperrt(key):
    try:
        s = client.get(index=STATE_INDEX, id="suppress|" + key)["_source"]
        return str(s.get("until") or "") > _jetzt().isoformat()
    except Exception:
        return False


def _sperre_setzen(key, rule_id, minuten):
    ensure_state_index()
    try:
        client.index(index=STATE_INDEX, id="suppress|" + key, refresh=True,
                     body={"key": key, "rule_id": rule_id,
                           "until": (_jetzt() + timedelta(
                               minutes=int(minuten))).isoformat()})
    except Exception:
        pass


def _gegen_sperre(regel, treffer, rid, schreiben=True):
    """Meldet eine Regel, schweigt die andere mit demselben Schlüssel.

    : Im Testmodus (`schreiben=False`) wird kein Sperrzustand gesetzt -

    ein Testlauf darf den naechsten Lauf nicht verändern.
    """
    minuten = int((regel.get("suppress") or {}).get("minutes") or 60)
    raus = []
    for t in treffer:
        key = _suppress_key(regel, t)
        if key and _gesperrt(key):
            continue
        if key and schreiben:
            _sperre_setzen(key, rid, minuten)
        raus.append(t)
    return raus


def _unterdrueckt(rule_id, treffer, ausnahmen, identitaeten=None):
    """Passt eine gueltige Ausnahme auf (Regel, Asset, Indikator)?

    Wie lifecycle.is_whitelisted ueber IP, MAC, ip_alt und macs abgleichen.
    `identitaeten` wird einmal je Lauf geladen, nicht je Treffer.
    """
    if not ausnahmen:
        return False
    ip = str(treffer.get("asset_id") or "").strip().lower()
    ind = str(treffer.get("indicator") or "")
    ids = _identitaeten_fuer(ip, identitaeten)
    for f in ("ip", "mac", "macs", "ip_alt"):
        v = treffer.get(f)
        if isinstance(v, str):
            v = [v]
        for x in (v or []):
            if x:
                ids.add(str(x).strip().lower())
    _daten = treffer.get("daten") or {}
    dom = str(_daten.get("domain") or "")
    anb = str(_daten.get("anbieter") or "")
    dst_ips = [str(x) for x in (_daten.get("dst_ips") or []) if x]
    ip_muster = []
    for e in ausnahmen:
        if e.get("deleted_at") or e.get("is_expired"):
            continue
        r = e.get("rule")
        if r and r != "*" and r != rule_id:
            continue
        if e.get("asset_ip") and str(e["asset_ip"]).strip().lower() not in ids:
            continue
        pat = e.get("domain_pattern")
        if not pat:
            return True
        # Eine Ausnahme aus einem Befund traegt das fertige

        # Indiz (`pfad|datum`), der rohe Treffer nur `pfad`. Beides
        # vergleichen, sonst greift die Sperre nie.
        if (lifecycle._pattern_matches(pat, ind)
                or lifecycle._pattern_matches(
                    str(pat).split("|", 1)[0], ind.split("|", 1)[0])
                or (dom and lifecycle._pattern_matches(pat, dom))
                or (anb and lifecycle._pattern_matches(pat, anb))
                or (anb and lifecycle._pattern_matches(pat, "asn:" + anb))):
            return True
        ip_muster.append(pat)
    if dst_ips and ip_muster:
        # Jede Ziel-IP darf von einer ANDEREN gueltigen Ausnahme gedeckt sein.
        if all(any(lifecycle._pattern_matches(p, x) for p in ip_muster)
               for x in dst_ips):
            return True
    return False


def lauf(stunden=None, schreiben=True, regel_id=None, verzeichnis=None):
    """Alle (oder eine) Regeln gegen echte Daten laufen lassen.

    schreiben=False ist der Testmodus (A-205): rechnen, nichts schreiben.
    """
    if stunden is None:
        stunden = int(os.getenv("FINDING_LOOKBACK_H") or 1)

    jetzt = _jetzt()
    seit = (jetzt - timedelta(hours=stunden)).isoformat()
    bis = jetzt.isoformat()

    alle_regeln, probleme = rules.alle(verzeichnis)
    if regel_id:
        alle_regeln = [r for r in alle_regeln if r.get("id") == regel_id]

    # nur laden, wenn eine Verhaeltnisregel dabei ist - die

    # Aggregationen sind teuer und fuer alle anderen Regeln unnoetig.
    braucht_ratio = any(r.get("type") == "ratio" for r in alle_regeln)
    heute_bytes = _heute_bytes() if braucht_ratio else {}
    abdeckung = _abdeckung() if braucht_ratio else {}

    asset_profile = {p["asset_id"]: p for p in profiles.liste()}
    asset_namen = {}
    try:
        ar = client.search(index=ASSET_INDEX, body={
            "size": 1000,
            "_source": ["asset_id", "asset_key", "ip", "ip_alt", "hostname",
                        "hostname_override", "mac", "macs", "uuid", "ips",
                        "wan_ip", "wan_ips"]})
        docs = {}
        for h in ar["hits"]["hits"]:
            s = h.get("_source") or {}
            k = kern_geraete.asset_schluessel(s, h.get("_id"))
            if k:
                docs[str(k)] = s
        namen_je_key = {}
        for k, s in docs.items():
            n = s.get("hostname_override") or s.get("hostname")
            if n:
                namen_je_key[k] = str(n)
        alias, _kennungen = kern_geraete.alias_tabelle(docs)
        for kennung in alias:
            ziel = alias[kennung]
            if ziel in namen_je_key:
                asset_namen[kennung] = namen_je_key[ziel]
                asset_namen[kennung.lower()] = namen_je_key[ziel]
        for k, s in docs.items():
            n = s.get("hostname_override") or s.get("hostname")
            if not n:
                continue
            for kennung in kern_geraete.alle_kennungen(s, key=k):
                asset_namen[str(kennung)] = str(n)
                asset_namen[str(kennung).lower()] = str(n)
    except Exception:
        pass

    eigene_wan = set()
    for _s in (locals().get("docs") or {}).values():
        for _w in ([_s.get("wan_ip")] + list(_s.get("wan_ips") or [])):
            if _w and str(_w).strip():
                eigene_wan.add(str(_w).strip())
    dns_ev = _dns_ereignisse(seit, bis)
    flow_ev = _flow_ereignisse(seit, bis)
    # Host-Ereignisse je Aktion einmal laden, nicht je Regel.

    host_cache = {}

    erzeugt = []
    pro_regel = {}
    ausnahmen = _ausnahmen()
    global _ASSET_IDENT_CACHE
    _ASSET_IDENT_CACHE = None
    asset_identitaeten = _asset_identitaeten()
    unterdrueckt_pro_regel = {}
    unterdrueckt_gesamt = 0

    for regel in alle_regeln:
        rid = regel.get("id")
        if regel.get("status") == "kaputt":
            pro_regel[rid] = {"status": "kaputt", "treffer": 0}
            continue
        if not rules.ist_aktiv(rid, regel):
            pro_regel[rid] = {"status": "aus", "treffer": 0}
            continue

        quelle = (regel.get("source") or "").lower()
        if quelle == "dns":
            ereignisse = dns_ev
        elif quelle == "flow":
            ereignisse = flow_ev
        elif quelle == "syslog":
            ereignisse = _syslog_ereignisse(seit, bis, regel)
        elif quelle == "host":
            akt = str((regel.get("when") or {}).get("action") or "")
            if akt not in host_cache:
                host_cache[akt] = _host_ereignisse(
                    seit, bis, {"when": {"action": akt}} if akt else {})
            ereignisse = host_cache[akt]
        else:
            # assets / schwachstellen: die Regeln fragen selbst (eigene Logik).
            ereignisse = []
        typ = regel.get("type")

        # Ein nicht implementierter Typ darf nicht still leer laufen.

        if typ == "sequence":
            pro_regel[rid] = {"status": "nicht unterstuetzt", "treffer": 0}
            continue

        try:
            # Regeln, die eine eigene Logik brauchen, egal welcher Typ im YAML steht
            if rid == "new_asset":
                treffer = _regel_neues_asset(regel)
            elif rid == "neuer_offener_port":
                treffer = _regel_neuer_port(regel, schreiben=schreiben)
            elif rid == "block_neues_ziel":
                treffer = _regel_block_neues_ziel(regel, seit, bis)
            elif rid == "defender_treffer":
                treffer = _regel_defender(regel, seit, bis)
            elif rid == "new_domain":
                treffer = _regel_neue_domain(regel, ereignisse, asset_profile,
                                             seit=seit)
            elif rid == "new_internal_peer":
                treffer = _regel_neues_ziel(regel, ereignisse, asset_profile)
            elif rid == "unusual_port":
                treffer = _regel_unueblicher_port(regel, ereignisse, asset_profile)
            elif rid == "typosquatting":
                treffer = _regel_typosquat(regel, ereignisse, asset_profile)
            elif rid == "dns_tunnel":
                treffer = _regel_dns_tunnel(regel, ereignisse, asset_profile)
            elif rid == "neues_geraet_aussen":
                treffer = _regel_neues_geraet_aussen(regel, seit, bis)
            elif rid == "upload_ziel":
                treffer = _regel_upload_ziel(regel, asset_profile,
                                             dns_ev=dns_ev)
            elif typ == "threshold":
                treffer = _regel_threshold(regel, ereignisse, asset_profile)
            elif typ == "distinct":
                # Syslog gruppiert nach AP/Client, nicht nach

                # Flow-Endpunkten. Eigene Funktion, eigene Filter.
                if (regel.get("source") or "").lower() == "syslog":
                    treffer = _regel_syslog_distinct(regel, ereignisse,
                                                    asset_profile)
                else:
                    treffer = _regel_distinct(regel, ereignisse, asset_profile)
            elif typ == "ratio":
                treffer = _regel_ratio(regel, ereignisse, asset_profile,
                                       heute_bytes=heute_bytes,
                                       abdeckung=abdeckung)
            elif typ == "interval":
                treffer = _regel_interval(regel, ereignisse, asset_profile,
                                          dns_ev=dns_ev)
            elif typ == "match":
                treffer = _regel_match(regel, ereignisse)
            else:
                treffer = []
        except Exception as e:
            print(f"[findings] {rid}: {str(e)[:120]}", flush=True)
            pro_regel[rid] = {"status": "fehler", "treffer": 0}
            continue

        # Ausnahmen wirken VOR dem Schreiben. Unterdrückte Treffer werden

        # gezählt, nicht stillschweigend verworfen.
        if ausnahmen and treffer:
            gefiltert = [t for t in treffer
                         if not _unterdrueckt(rid, t, ausnahmen,
                                              asset_identitaeten)]
            n = len(treffer) - len(gefiltert)
            if n:
                unterdrueckt_pro_regel[rid] = n
                unterdrueckt_gesamt += n
            treffer = gefiltert

        # regelübergreifende Sperre - meldet die eine, schweigt die andere.

        if regel.get("suppress") and treffer:
            treffer = _gegen_sperre(regel, treffer, rid,
                                    schreiben=schreiben)

        # new_domain deckeln (15 je Gerät und Tag, Rest als Sammelbefund).

        if rid == "new_domain" and treffer:
            treffer = _deckel_neue_domain(regel, treffer, asset_namen,
                                          schreiben=schreiben)

        for t in treffer:
            ind = t["indicator"]
            vorlage = regel.get("indicator")
            if vorlage:
                werte = {k: str(v) for k, v in (t.get("daten") or {}).items()}
                werte.update({
                    "asset_id": str(t.get("asset_id") or ""),
                    "hour": jetzt.strftime("%Y-%m-%dT%H"),
                    "day": jetzt.strftime("%Y-%m-%d"),
                })
                try:
                    ind = vorlage.format(**werte)
                except (KeyError, IndexError):
                    pass
                t["indicator"] = ind
            elif regel.get("max_per_day"):
                # „höchstens einmal je Tag" über die Kennung.

                ind = f"{ind}|{jetzt.strftime('%Y-%m-%d')}"
                t["indicator"] = ind
            fid = finding_id(rid, t["asset_id"], ind)
            ev_f = {
                "n": t.get("n"),
                "window": regel.get("window"),
                "daten": {k: str(v) for k, v in (t.get("daten") or {}).items()},
                "werte": [w for w in (t.get("werte") or []) if isinstance(w, (int, float))],
                "streuung": t.get("streuung"),
            }
            for _k in ("bedrohungsziel", "ti", "threat"):
                if (t.get("daten") or {}).get(_k):
                    ev_f[_k] = (t.get("daten") or {}).get(_k)
            erzeugt.append({
                "finding_id": fid,
                "rule_id": rid,
                "asset_id": t["asset_id"],
                "ts": jetzt.isoformat(),
                "weight": t.get("weight") or _gewicht(regel, t),
                "mitre": regel.get("mitre") or [],
                "indicator": str(t["indicator"])[:200],
                "text": _eigene_wan_text(_fundtext(regel, t, asset_namen), eigene_wan),
                "asset_name": (asset_namen.get(str(t.get("asset_id") or ""))
                               or asset_namen.get(str(t.get("asset_id") or "").lower())),
                "evidence": ev_f,
                "status": "open",
            })

        pro_regel[rid] = {"status": "aktiv", "treffer": len(treffer),
                          "unterdrueckt": unterdrueckt_pro_regel.get(rid, 0)}

    # A-203: Dedup ueber finding_id
    eindeutig = {}
    for f in erzeugt:
        eindeutig[f["finding_id"]] = f

    geschrieben = 0
    if schreiben and eindeutig:
        ensure_index()
        for f in eindeutig.values():
            try:
                # Nicht ueberschreiben, wenn es das Finding schon gibt
                if client.exists(index=FINDING_INDEX, id=f["finding_id"]):
                    continue
                client.index(index=FINDING_INDEX, id=f["finding_id"], body=f,
                             refresh=False)
                geschrieben += 1
            except Exception as e:
                print(f"[findings] {f['finding_id']}: {str(e)[:80]}", flush=True)
        try:
            client.indices.refresh(index=FINDING_INDEX)
        except Exception:
            pass

    dauer = (_jetzt() - jetzt).total_seconds()
    print(f"[findings] {len(eindeutig)} Befunde aus {len(alle_regeln)} Regeln "
          f"in {dauer:.1f}s ({geschrieben} geschrieben,"
          f" {len(erzeugt)-len(eindeutig)} Dubletten,"
          f" {unterdrueckt_gesamt} unterdrueckt,"
          f" {len(dns_ev)} DNS- und {len(flow_ev)} Flow-Ereignisse)",
          flush=True)

    _letzten_lauf_mergen(pro_regel, unterdrueckt_pro_regel,
                         befunde=len(eindeutig))

    return {
        "regeln": len(alle_regeln),
        "befunde": len(eindeutig),
        "geschrieben": geschrieben,
        "unterdrueckt": unterdrueckt_gesamt,
        "dubletten": len(erzeugt) - len(eindeutig),
        "dns_ereignisse": len(dns_ev),
        "flow_ereignisse": len(flow_ev),
        "dauer_s": round(dauer, 1),
        "pro_regel": pro_regel,
        "probleme": probleme,
        "beispiele": list(eindeutig.values())[:10],
    }
