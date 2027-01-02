# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
NDR Next Gen - AdGuard DNS Forwarder
Pollt das AdGuard-Query-Log und schreibt:
  1. strukturiert nach OpenSearch (ndr-dns)
  2. optional als RFC5424 an einen Syslog-Collector
"""
import os, json, time, signal, sys, socket, re, hashlib
from datetime import datetime, timezone
import urllib3
import requests
from opensearchpy import OpenSearch, helpers

# Pi-hole und AdGuard gleichberechtigt. Das Modul normalisiert das

# Schema und entdoppelt - die Schleife unten kennt nur noch "Quellen".
try:
    import dns_quellen as DQ
except Exception as _e:
    DQ = None
    print(f"[t100] dns_quellen nicht geladen: {str(_e)[:100]}", flush=True)

urllib3.disable_warnings()

QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")


def _quellen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return werte


_QU = _quellen()


def _pruefe_quelle():
    """: beim Start melden, ob die Ablage lesbar ist - kein stiller

    Rueckfall auf die Umgebung. Dieselbe Pruefung wie in discovery.py."""
    if not os.path.exists(QUELLEN):
        print(f"[quellen] {QUELLEN} fehlt - noch keine Quelle eingerichtet",
              flush=True)
        return False
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            anzahl = sum(1 for z in f if "=" in z and not z.startswith("#"))
    except OSError as e:
        print(f"[quellen] FEHLER: {QUELLEN} nicht lesbar: {e}", flush=True)
        print("[quellen] Der Sammler laeuft ohne Zugangsdaten.", flush=True)
        return False
    print(f"[quellen] {QUELLEN}: {anzahl} Eintraege gelesen", flush=True)
    return True


_pruefe_quelle()


def _w(name, standard=""):
    return str(_QU.get(name) or os.getenv(name, standard) or "")


# GEMESSEN - AdGuard und Pi-hole waren je Sorte EIN Wert

# (ADGUARD_URL/PIHOLE_URL). Zwei AdGuards oder zwei Pi-holes liessen sich
# speichern, aber nicht abfragen; die zweite Instanz ueberschrieb die erste.
# Jetzt eine Liste von Quellen mit eigener id, eigenem Zugang und eigenem
# Wasserstand. Die Datei `config/dns_quellen.json` ist die Wahrheit; fehlt
# sie, wird aus quellen.env migriert (eine Quelle je Sorte, ids `adguard`
# und `pihole`, damit bestehende Wasserstaende weiter passen).
QUELLEN_JSON = os.getenv("NGHLS_DNS_QUELLEN", "/app/config/dns_quellen.json")

_PIHOLES = {}
_GEMELDET = set()


def _quelle_aus_env(name, art, url, user="", pw=""):
    return {"id": name, "art": art, "name": name, "url": url,
            "user": user, "pass": pw, "aktiv": True, "aus_env": True}


def _quellen_aus_env_liste():
    q = _quellen()

    def w(name):
        return str(q.get(name) or os.getenv(name, "") or "").strip()

    # mehrere Instanzen je Sorte. `ADGUARD_URL` ist Instanz 1 (id

    # `adguard`, damit alte Wasserstaende weiter passen), die zweite heisst
    # `ADGUARD_2_URL` (id `adguard-2`). `_1_` wird gelesen, nie geschrieben.
    aus = []
    for nr in range(1, 10):
        kennung = "adguard" if nr == 1 else f"adguard-{nr}"
        url = _instanz(w, "ADGUARD_URL", nr)
        if url:
            aus.append(_quelle_aus_env(kennung, "adguard", url,
                                       _instanz(w, "ADGUARD_USER", nr),
                                       _instanz(w, "ADGUARD_PASS", nr)))
        kennung = "pihole" if nr == 1 else f"pihole-{nr}"
        url = _instanz(w, "PIHOLE_URL", nr)
        if url:
            aus.append(_quelle_aus_env(kennung, "pihole", url, "",
                                       _instanz(w, "PIHOLE_PASS", nr)))
    return aus


def _instanz(w, feld, nr):
    """: erster gesetzter Schluessel gewinnt - kurz vor laut.


    `ADGUARD_URL` (Instanz 1) oder `ADGUARD_2_URL` (Instanz 2). Fuer
    Instanz 1 wird auch `ADGUARD_1_URL` gelesen, damit niemand raten muss.
    """
    if nr == 1:
        kopf, rest = feld.split("_", 1)
        for k in (feld, f"{kopf}_1_{rest}"):
            if str(w(k) or "").strip():
                return str(w(k)).strip()
        return ""
    kopf, rest = feld.split("_", 1)
    return str(w(f"{kopf}_{nr}_{rest}") or "").strip()


def _registry():
    """Alle DNS-Quellen als Liste von Objekten.

    Reihenfolge zaehlt: die erste Quelle gewinnt bei der Entdopplung.
    Eintraege mit `aus_env` werden bei jeder Runde mit quellen.env
    abgeglichen, damit die alte Oberflaeche (ein Wert je Sorte) weiter
    wirkt, bis sie mehrere Quellen schreiben kann.
    """
    aus = []
    try:
        with open(QUELLEN_JSON, encoding="utf-8") as fh:
            roh = json.load(fh)
        liste = roh.get("quellen") if isinstance(roh, dict) else roh
        if not isinstance(liste, list):
            raise ValueError("keine Liste")
        for e in liste:
            if not isinstance(e, dict) or not str(e.get("url") or "").strip():
                continue
            art = str(e.get("art") or e.get("resolver") or "").strip().lower()
            if art not in ("adguard", "pihole"):
                print(f"[quellen] unbekannte Art {art!r} - uebersprungen", flush=True)
                continue
            kennung = str(e.get("id") or f"{art}-{len(aus) + 1}").strip()
            aus.append({"id": kennung, "art": art,
                        "name": str(e.get("name") or kennung),
                        "url": str(e["url"]).strip().rstrip("/"),
                        "user": str(e.get("user") or ""),
                        "pass": str(e.get("pass") or e.get("passwort") or ""),
                        "aktiv": bool(e.get("aktiv", True)),
                        "aus_env": bool(e.get("aus_env"))})
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[quellen] {QUELLEN_JSON}: {str(e)[:90]} - nehme quellen.env",
              flush=True)
    if not aus:
        aus = _quellen_aus_env_liste()
    else:
        # eine handgeschriebene Datei soll nicht still eine Quelle

        # verschlucken, die in quellen.env steht. Einmal je Lauf melden.
        bekannt = {q["id"] for q in aus}
        for kennung in sorted({q["id"] for q in _quellen_aus_env_liste()}
                              - bekannt):
            if kennung not in _GEMELDET:
                print(f"[quellen] {kennung} steht in quellen.env, fehlt in "
                      f"{QUELLEN_JSON} - wird ignoriert", flush=True)
                _GEMELDET.add(kennung)
    # Abgleich fuer migrierte Eintraege (eine je Sorte).
    frisch = {q["id"]: q for q in _quellen_aus_env_liste()}
    for q in aus:
        if q.get("aus_env") and q["id"] in frisch:
            for feld in ("url", "user", "pass"):
                q[feld] = frisch[q["id"]][feld]
            q["aktiv"] = True
    return aus


def _quelle(name):
    for q in _registry():
        if q["id"] == name:
            return q
    return None


def _quellen_liste():
    """Welche Quellen laufen? Ids in Registry-Reihenfolge."""
    if DQ is None:
        return []
    return [q["id"] for q in _registry() if q["aktiv"]]


def _pihole(q):
    """Ein Pihole-Objekt je Quelle. Zugangsdaten je Poll neu."""
    if DQ is None:
        return None
    alt = _PIHOLES.get(q["id"])
    if alt is None or alt.url != q["url"]:
        alt = DQ.Pihole(q["url"], q["pass"])
        _PIHOLES[q["id"]] = alt
    else:
        alt._pass = q["pass"]
    return alt


def _neu_laden():
    """/-6: Zugangsdaten je Poll neu lesen.


    : die Quelle ist jetzt eine Liste (config/dns_quellen.json,

    Rueckfall quellen.env). `_QU` wird weiter je Runde neu aufgebaut;
    die Registry liest sich selbst und sieht Aenderungen ohne Neustart.
    """
    global _QU
    _QU = _quellen()

OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = int(os.getenv("OS_PORT", "9200"))
INDEX   = os.getenv("INDEX_NAME", "ndr-dns")

SYSLOG_DEST = os.getenv("SYSLOG_DEST", "")      # z.B. "ndr-collector:5514"
SYSLOG_HOST = os.getenv("SYSLOG_HOSTNAME", "adguard")
POLL = int(os.getenv("POLL_SECONDS", "10"))
BATCH = int(os.getenv("QUERY_LIMIT", "1000"))

client = OpenSearch(hosts=[{"host": OS_HOST, "port": OS_PORT}],
                    use_ssl=False, verify_certs=False, timeout=30)

MAPPING = {"properties": {
    "@timestamp": {"type": "date"},
    "client_ip":  {"type": "ip"},
    "client_name":{"type": "keyword"},
    "domain":     {"type": "keyword"},
    "qtype":      {"type": "keyword"},
    "answer":     {"type": "text", "index": False},
    "status":     {"type": "keyword"},
    "reason":     {"type": "keyword"},
    "blocked":    {"type": "boolean"},
    "rule":       {"type": "keyword"},
    "upstream":   {"type": "keyword"},
    "cached":     {"type": "boolean"},
    "elapsed_ms": {"type": "float"},
    "category":   {"type": "keyword"},
    # das gemeinsame Schema. `resolver` sagt, wer geantwortet hat,

    # `status` ist normalisiert (blockiert|erlaubt|cache), `status_roh` ist
    # das Original (GRAVITY, CACHE_STALE, FilteredBlackList ...).
    "resolver":   {"type": "keyword"},
    # welche Instanz (nicht nur welche Sorte) geantwortet hat.

    "quelle":      {"type": "keyword"},
    "quelle_name": {"type": "keyword"},
    "status_roh": {"type": "keyword"},
    # AdGuard-Rcode (NXDOMAIN) fuer die NXDOMAIN-Regel; als keyword, damit
    # eine spaetere Umstellung des bestehenden Index nicht noetig wird.
    "rcode":      {"type": "keyword"},
    "antwort":    {"type": "keyword"},
    "dublette":   {"type": "boolean"},
}}

BLOCK_REASONS = {
    "FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental",
    "FilteredSafeSearch", "FilteredBlockedService",
}

def ensure_index():
    if client.indices.exists(index=INDEX):
        try:
            client.indices.put_mapping(index=INDEX, body=MAPPING)
        except Exception as e:
            # Ein bestehender Index kann ein Feld schon mit einem anderen
            # Typ tragen (z. B. rcode als text aus einer Vorgaengerfassung).
            # Das darf den Collector nicht in eine Neustartschleife werfen.
            print(f"[init] Mapping nicht verschaerfbar: {str(e)[:140]}",
                  flush=True)
        return
    client.indices.create(index=INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": MAPPING})
    print(f"[init] Index {INDEX}", flush=True)

_ag_fehler = {}
_ag_fehlerzahl = {}


def melde_zustand(name, ok, text=""):
    """Zustand fuer die Quelle in der Oberflaeche sichtbar machen."""
    try:
        client.index(index="ndr-quellen-zustand", id=str(name), body={
            "quelle": name, "ok": bool(ok), "text": text,
            "@timestamp": datetime.now(timezone.utc).isoformat()},
            refresh=True)
    except Exception:
        pass


def ag_querylog(base, user, pw):
    """AdGuard-Abfragen EINER Quelle. : Adresse und Zugang kommen

    aus der Registry, nicht mehr aus globalen Einzelwerten."""
    try:
        r = requests.get(f"{base}/control/querylog", params={"limit": BATCH},
                         auth=(user, pw), verify=False, timeout=25,
                         headers={"User-Agent": "ndr-nextgen/0.1"})
        if r.ok:
            _ag_fehler.pop(base, None)
            return r.json().get("data", [])
        _ag_fehler[base] = f"HTTP {r.status_code}"
        print(f"[adguard] {base}: HTTP {r.status_code}", flush=True)
    except Exception as e:
        _ag_fehler[base] = str(e)[:120]
        print(f"[adguard] {base}: {str(e)[:60]}", flush=True)
    return []

def to_doc(e):
    q = e.get("question") or {}
    ci = e.get("client_info") or {}
    reason = e.get("reason") or ""
    rules = e.get("rules") or []
    rule_text = None
    if rules and isinstance(rules, list):
        r0 = rules[0]
        rule_text = r0.get("text") if isinstance(r0, dict) else str(r0)

    ans = e.get("answer") or []
    ans_str = ", ".join(f"{a.get('type')}={a.get('value')}" for a in ans[:5] if isinstance(a, dict))

    try:
        ts = datetime.fromisoformat(e.get("time", "").replace("Z", "+00:00"))
    except Exception:
        ts = datetime.now(timezone.utc)

    return {
        "@timestamp": ts.astimezone(timezone.utc).isoformat(),
        "client_ip": e.get("client"),
        "client_name": ci.get("name") or None,
        "domain": (q.get("name") or "").rstrip("."),
        "qtype": q.get("type"),
        "answer": ans_str,
        "status": e.get("status"),
        "reason": reason or None,
        "blocked": reason in BLOCK_REASONS,
        "rule": rule_text,
        "upstream": e.get("upstream") or None,
        "cached": bool(e.get("cached")),
        "elapsed_ms": float(e.get("elapsedMs") or 0),
    }

def hol_eine_quelle(name):
    """Die Abfragen EINER Quelle, im gemeinsamen Schema. Nie werfen.

    -9b: ohne `quelle` konnte die Entdopplung nicht unterscheiden,

    WELCHER Resolver geantwortet hat. : die Kennung ist jetzt die

    Instanz (`adguard`, `adguard-keller`, `pihole-1`), `resolver` bleibt
    die Sorte - damit bestehende Auswertungen weiterlaufen.
    """
    if DQ is None:
        return []
    q = _quelle(name)
    if not q:
        return []
    docs = []
    try:
        if q["art"] == "pihole":
            ph = _pihole(q)
            if ph:
                roh = ph.queries(laenge=BATCH)
                if not roh and ph.letzter_fehler:
                    print(f"[{name}] {ph.letzter_fehler}", flush=True)
                docs = [DQ.pihole_doc(e) for e in roh if e.get("domain")]
        else:
            roh = ag_querylog(q["url"], q.get("user", ""), q.get("pass", ""))
            docs = [DQ.adguard_doc(e) for e in roh
                    if (e.get("question") or {}).get("name")]
    except Exception as e:
        print(f"[{name}] {str(e)[:100]}", flush=True)
        docs = []
    for d in docs:
        d["quelle"] = q["id"]
        d["source"] = q["id"]
        d["resolver"] = q["art"]
        d["quelle_name"] = q.get("name") or q["id"]
    return docs

def send_syslog(docs, sock):
    if not sock: return
    for d in docs:
        pri = 134  # local0.info
        # das gemeinsame Schema. `blocked` gibt es nicht mehr -

        # es heisst `status` und ist normalisiert. `status_roh` kommt
        # mit, damit man den Originalwert des Resolvers sieht.
        msg = json.dumps({
            "client": d.get("client_ip"),
            "client_name": d.get("client_name"),
            "q": d.get("domain"),
            "type": d.get("qtype"),
            "status": d.get("status"),
            "status_roh": d.get("status_roh"),
            "resolver": d.get("resolver"),
            "blocked": d.get("status") == "blockiert",
            "upstream": d.get("upstream"),
            "antwort": d.get("antwort"),
            "dublette": d.get("dublette"),
        }, ensure_ascii=False)
        line = f'<{pri}>1 {d["@timestamp"]} {SYSLOG_HOST} adguard - dns - {msg}'
        try:
            sock.sendto(line.encode("utf-8"), SYSLOG_DEST_TUPLE)
        except Exception:
            pass

def shutdown(sig, frame):
    print("[stop]", flush=True); sys.exit(0)
signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)

SYSLOG_DEST_TUPLE = None
sock = None
if SYSLOG_DEST and ":" in SYSLOG_DEST:
    h, p = SYSLOG_DEST.rsplit(":", 1)
    SYSLOG_DEST_TUPLE = (h, int(p))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"[syslog] weiterleitung an {SYSLOG_DEST_TUPLE}", flush=True)

ensure_index()
# null, eine oder mehrere Quellen.

_q = _quellen_liste()
print(f"[start] DNS-Quellen: {', '.join(_q) if _q else 'keine eingerichtet'}"
      f" · Poll {POLL}s · Limit {BATCH}", flush=True)

# Je Quelle ein eigener Wasserstand. Ein gemeinsamer Stand war der
# Grund, warum Pi-hole nach dem ersten Schwung nichts mehr beitrug:
# AdGuard liefert im Sekundentakt, Pi-hole mit ein paar Sekunden
# Verzug - alles von Pi-hole lag dann unter dem AdGuard-Stand.
def _nach_wasserstand(doc, wasserstand):
    """-7: liegt dieses Dokument hinter dem Wasserstand?


    GEMESSEN: der Vergleich war `ts > letzte` - bei gleichem Zeitstempel
    und begrenztem Antwortfenster gingen die restlichen verloren. Jetzt
    gilt `>=`: was genau auf dem Wasserstand liegt, wird erneut geholt.
    Die Entdopplung ueber Fenster und ID verhindert Dubletten.
    """
    ts = str(doc.get("@timestamp", ""))
    if not ts:
        return True
    return ts >= wasserstand


def _dokument_id(d):
    """Stabile Id eines DNS-Eintrags.

    Der Wasserstand vergleicht mit `>=`, deshalb holt jede Runde den
    letzten Eintrag absichtlich noch einmal. Gleiche Quelle und gleicher
    Zeitstempel sind dasselbe Dokument - die feste Id verhindert eine
    Dublette im Index.
    """
    roh = "|".join([
        str(d.get("quelle") or d.get("resolver") or "-"),
        str(d.get("@timestamp") or ""),
        str(d.get("client_ip") or "-"),
        str(d.get("domain") or "").lower(),
        str(d.get("qtype") or "").upper(),
    ])
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()[:24]


def _wasserstaende(quellen):
    """Beim Start den letzten Stand je QUELLE aus dem Index holen.

    : der Stand hing an der Sorte. Mit zwei AdGuards haette die

    zweite nie etwas geliefert, weil die erste den Stand schon
    hochgezogen hat. Jetzt je Instanz; fuer migrierte Quellen (id ==
    Sorte) zusaetzlich der alte Weg ueber `resolver`, damit vorhandene
    Daten nicht erneut geschrieben werden.
    """
    aus = {}
    for q in quellen:
        paare = [("quelle", q["id"])]
        if q["id"] == q["art"]:
            paare.append(("resolver", q["art"]))
        for feld, wert in paare:
            try:
                r = client.search(index=INDEX, body={
                    "size": 0, "query": {"term": {feld: wert}},
                    "aggs": {"m": {"max": {"field": "@timestamp"}}}})
                stand = r["aggregations"]["m"].get("value_as_string")
                if stand:
                    aus[q["id"]] = stand
                    break
            except Exception:
                continue
    return aus


letzte = _wasserstaende(_registry())
total = 0

# Entdopplung ueber Runden. Zwei Resolver sehen dieselbe Abfrage,

# oft Millisekunden auseinander - ohne diesen Puffer zaehlt eine Stunde
# spaeter `new_domain` doppelt.
gesehen = {}
# Nach einem API-Fehler (z. B. HTTP 429 Rate-Limit) pausiert nur diese
# Quelle. AdGuard pollt weiter; Pi-hole wird nicht alle 10 s erneut
# angestossen und blockiert so das Limit nicht dauerhaft.
_pause_bis = {}
# Bereits bestaetigt geschriebene Ids - der letzte Eintrag einer Runde
# kommt wegen `>=` erneut aus der API und soll nicht wieder geschrieben
# (und nicht erneut ans Syslog) gehen.
geschrieben = set()

while True:
    _neu_laden()
    try:
        quellen = _quellen_liste()
        if not quellen:
            # Keine DNS-Quelle eingerichtet: kein Fehler, nur nichts zu tun.
            if total == 0:
                print("[start] keine DNS-Quelle eingerichtet - warte", flush=True)
            time.sleep(POLL)
            continue

        alle = []
        je_quelle = {}
        # -1/7: GEMESSEN - der Wasserstand wurde VOR dem Schreiben

        # gesetzt. Abgelehnte Dokumente lagen danach hinter dem
        # Wasserstand und wurden beim naechsten Poll gefiltert: sie waren
        # fuer immer weg.
        # Ausserdem verglich `>` nur den Zeitstempel; bei gleichem Wert
        # und begrenztem Antwortfenster gingen die restlichen verloren.
        #
        # Jetzt: je Quelle die Kandidaten sammeln, nach dem Schreiben den
        # Wasserstand auf den letzten BESTAETIGTEN setzen, und als
        # Tiebreaker die _id mitnehmen.
        kandidaten = {}
        for name in quellen:
            if _pause_bis.get(name, 0) > time.time():
                continue
            docs = hol_eine_quelle(name)
            if name.startswith("adguard"):
                q = _quelle(name) or {}
                base = str(q.get("url") or "").rstrip("/")
                if base in _ag_fehler and not docs:
                    # Nach mehreren Fehlversuchen (NXDOMAIN/Timeout) nicht
                    # im Sekundentakt weiterklopfen, sondern seltener
                    # versuchen und "AdGuard nicht erreichbar" melden.
                    _ag_fehlerzahl[name] = _ag_fehlerzahl.get(name, 0) + 1
                    n = _ag_fehlerzahl[name]
                    if n >= 3:
                        pause = min(600, 30 * (2 ** min(n - 3, 4)))
                        _pause_bis[name] = time.time() + pause
                        print(f"[{name}] AdGuard nicht erreichbar - "
                              f"Pause {pause}s", flush=True)
                        melde_zustand(name, False, "AdGuard nicht erreichbar")
                elif docs:
                    _ag_fehlerzahl[name] = 0
                    melde_zustand(name, True, "")
            if not docs and name.startswith("pihole"):
                q = _quelle(name)
                ph = _PIHOLES.get(name)
                if q and ph and ph.letzter_fehler:
                    print(f"[{name}] {ph.letzter_fehler} - Pause 120s", flush=True)
                    _pause_bis[name] = time.time() + 120
            if letzte.get(name):
                docs = [d for d in docs
                        if _nach_wasserstand(d, letzte[name])]
            if docs:
                je_quelle[name] = len(docs)
                kandidaten[name] = docs
                alle.extend(docs)

        if alle:
            # je Dokument die Quelle merken, damit der

            # Wasserstand nur bis zum bestaetigten fortschreitet.
            _quelle_von = {}
            for name, docs in kandidaten.items():
                for d in docs:
                    _quelle_von[id(d)] = name

            # -8: GEMESSEN - sortiert wurde nur nach Zeitstempel.

            # `dns_quellen` sagt: die erste Quelle in DNS_QUELLEN
            # gewinnt den Eintrag. Mit reiner Zeitsortierung entschied
            # die Reihenfolge der Antwort, welche Quelle gewinnt -
            # also der Zufall.
            # Jetzt: erst der Quellenrang, dann die Zeit.
            _rang = {n: i for i, n in enumerate(quellen)}
            alle.sort(key=lambda d: (_rang.get(_quelle_von.get(id(d)),
                                               len(_rang)),
                                     d.get("@timestamp", "")))
            alle, gesehen = DQ.entdopple(alle, gesehen)
            neu = [d for d in alle if not d.get("dublette")]
            # Vor dem Schreiben entdoppeln: derselbe Eintrag hat immer
            # dieselbe Id und wird nach dem ersten Erfolg nicht erneut
            # geschrieben.
            _zu_schreiben, _ids, _schon_da = [], [], []
            _im_batch = set()
            for d in alle:
                did = _dokument_id(d)
                if did in geschrieben:
                    _schon_da.append(d)
                    continue
                if did in _im_batch:
                    continue
                _im_batch.add(did)
                _ids.append(did)
                _zu_schreiben.append(d)
            erfolg, abgelehnt = 0, []
            if _zu_schreiben:
                erfolg, abgelehnt = helpers.bulk(
                    client, [{"_index": INDEX, "_id": did, "_source": d}
                             for did, d in zip(_ids, _zu_schreiben)],
                    refresh=False, raise_on_error=False)
            if abgelehnt:
                # Stumm verschluckte Dokumente sind der schlimmste Fehler:
                # die Zählung oben stimmt, im Index fehlt die Quelle.
                grund = ""
                try:
                    grund = str(abgelehnt[0].get("index", {}).get("error", {})
                                .get("reason", ""))[:140]
                except Exception:
                    grund = str(abgelehnt[0])[:140]
                print(f"[bulk] {len(abgelehnt)} abgelehnt: {grund}", flush=True)
            # -1/2: abgelehnte Dokumente blockieren den Wasserstand.

            # Die Fehlerliste traegt die feste `_id` des Eintrags.
            _abgelehnt_ids = set()
            for a in (abgelehnt or []):
                try:
                    _daten = a.get("index")
                    if not isinstance(_daten, dict):
                        _daten = next(iter(a.values()), {})
                    _abgelehnt_ids.add(str(_daten.get("_id")))
                except Exception:
                    continue
            bestaetigt_neu = [d for did, d in zip(_ids, _zu_schreiben)
                              if did not in _abgelehnt_ids]
            for did, d in zip(_ids, _zu_schreiben):
                if did not in _abgelehnt_ids:
                    geschrieben.add(did)
            if len(geschrieben) > 100000:
                geschrieben.clear()
            bestaetigt = bestaetigt_neu + _schon_da

            # -1/7: Wasserstand je Quelle aus den BESTAETIGTEN.

            for d in bestaetigt:
                name = _quelle_von.get(id(d))
                if not name:
                    continue
                ts = str(d.get("@timestamp", ""))
                if ts and (not letzte.get(name) or ts > letzte[name]):
                    letzte[name] = ts

            # -3: nur bestaetigte Dokumente ans Syslog.

            send_syslog(bestaetigt_neu, sock)
            # -4: Erfolgszaehler zaehlt Schreibvorgaenge, nicht

            # Versuche.
            total += int(erfolg or 0)
            blockiert = sum(1 for d in alle if d.get("status") == "blockiert")
            doppelt = len(alle) - len(neu)
            teile = ", ".join(f"{k}:{v}" for k, v in je_quelle.items())
            print(f"[poll] +{len(alle)} Einträge ({blockiert} blockiert, "
                  f"{doppelt} Dubletten) [{teile}], gesamt {total}", flush=True)
        time.sleep(POLL)
    except Exception as e:
        print(f"[err] {str(e)[:120]}", flush=True)
        time.sleep(POLL)
