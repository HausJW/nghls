# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Asset Discovery (AdGuard-first)
Assets aus AdGuard-Clients + Query-Log. UniFi optional als Ergänzung.
"""
# `ipaddress` fehlte. `_ist_intern()` fing den NameError im

# `except` und lieferte fuer JEDE Adresse False - jedes Flow-Geraet
# fiel auf `flow_extern`, und der ganze -Fix war wirkungslos.

import ipaddress
import os, json, time, signal, sys, re, csv, copy
import settings
from datetime import datetime, timezone
import invarianten as t38


def _zeit_iso(v):
    """: GEMESSEN - UniFi liefert `last_seen` als Sekunden seit 1970,

    andere Quellen als ISO-Text. Im Bestand steht ein Datumsfeld; ein
    Zahlenwert wird von OpenSearch als Millisekunden gelesen und landet
    damit im Januar 1970. Deshalb hier einmal umrechnen.
    """
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        try:
            return datetime.fromtimestamp(float(v), timezone.utc).isoformat()
        except Exception:
            return None
    return str(v).strip() or None
import exposition as t57
import aufbewahrung as t62
import aufnahme as t95
import zeitplan
import pbs
import w2
from collections import defaultdict
import urllib3
import requests
from opensearchpy import OpenSearch, helpers

urllib3.disable_warnings()

QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")


def _quellen():
    """config/quellen.env - die Datei, die der Einrichtungsassistent schreibt."""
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
    """: Beim Start sagen, ob die Ablage lesbar ist.


    GEMESSEN 03.12.: Die Sammler wirkten je nach Dienst unterschiedlich,
    weil die eine Haelfte aus der Datei las und die andere aus der
    Umgebung. Statt stillschweigend zurueckzufallen, sagt der Start jetzt,
    was gilt:

      - Datei lesbar und nicht leer  -> ok
      - Datei fehlt                  -> Hinweis (normale Erstinstallation,
                                        der Assistent schreibt sie spaeter)
      - Datei da, aber nicht lesbar  -> FEHLER ins Log. Das ist ein
                                        Rechte- oder Mount-Fehler, und
                                        ohne Meldung sucht man ihn lange.

    Kein Rueckfall auf die Umgebung fuer Zugangsdaten: eine zweite
    Wahrheit ist schlimmer als eine fehlende.
    """
    if not os.path.exists(QUELLEN):
        print(f"[quellen] {QUELLEN} fehlt - noch keine Quelle eingerichtet "
              f"(der Assistent legt sie an)", flush=True)
        return False
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            anzahl = sum(1 for z in f if "=" in z and not z.startswith("#"))
    except OSError as e:
        print(f"[quellen] FEHLER: {QUELLEN} nicht lesbar: {e}", flush=True)
        print("[quellen] Der Sammler laeuft, aber ohne Zugangsdaten. "
              "Mount und Rechte pruefen.", flush=True)
        return False
    print(f"[quellen] {QUELLEN}: {anzahl} Eintraege gelesen", flush=True)
    return True


_pruefe_quelle()


def _w(name, standard=""):
    """Datei gewinnt (der Assistent schreibt sie), Umgebung ist der Rückfall.

    : GEMESSEN - `_w` las aus `_QU`, und `_QU` wurde EINMAL beim

    Import gefuellt. Wer `_w()` im laufenden Betrieb ruft (AdGuard,
    UniFi, FRITZ!Box), bekam den Stand vom Start - der Neustart-Zwang
    war also nur verschoben, nicht behoben.

    Jetzt liest `_w()` die Datei selbst, mit einem mtime-Cache: ein
    `os.stat` je Aufruf ist billig, ein `open` je Aufruf waere es auch -
    aber nur bei Aenderung noetig. Wer die Datei schreibt, sieht die
    neuen Werte in der naechsten Runde.
    """
    werte = _quellen_aktuell()
    return str(werte.get(name) or os.getenv(name, standard) or "")


# der mtime-Cache. (mtime_ns, groesse) -> Werte.

_QU_CACHE = {"sig": None, "werte": {}}


def _quellen_aktuell():
    """quellen.env neu lesen, wenn sie sich geaendert hat."""
    try:
        st = os.stat(QUELLEN)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    if _QU_CACHE["sig"] == sig:
        return _QU_CACHE["werte"]
    werte = _quellen()
    _QU_CACHE["sig"] = sig
    _QU_CACHE["werte"] = werte
    return werte


ADGUARD_URL   = _w("ADGUARD_URL")
ADGUARD_USER  = _w("ADGUARD_USER")
ADGUARD_PASS  = _w("ADGUARD_PASS")
ADGUARD_LOCAL = _w("ADGUARD_LOCAL")   # optional: http://192.0.2.20

# auch UniFi zur Laufzeit lesen, nicht beim Import. Die alten

# Namen bleiben fuer Leser, die sie noch erwarten - aber sie sind nur
# noch ein Schnappschuss vom Start und NICHT die Wahrheit im Betrieb.
def _uni_werte():
    return (_w("UNIFI_URL"), _w("UNIFI_USER"), _w("UNIFI_PASS"),
            _w("UNIFI_SITE", "default") or "default")


UNIFI_URL  = _w("UNIFI_URL")
UNIFI_USER = _w("UNIFI_USER")
UNIFI_PASS = _w("UNIFI_PASS")
UNIFI_SITE = _w("UNIFI_SITE", "default") or "default"
# Bei der ersten Einrichtung sollen keine Leichen in der Uebersicht

# landen. UniFi kennt zwei Listen: stat/sta (jetzt verbunden) und
# stat/alluser (die letzten 30 Tage, auch was laengst aus ist). Nur die
# erste ist ein Asset. Wer beides will, setzt UNIFI_NUR_ONLINE=false.
UNIFI_NUR_ONLINE = os.getenv("UNIFI_NUR_ONLINE", "true").strip().lower() \
    not in ("0", "false", "nein", "no")
# rest/networkconf der UniFi: eigene Netze fuer 0.11.309 d.
UNIFI_NETZE = []
FRITZ_NETZE = []


def _neu_laden():
    """config/quellen.env neu lesen.

    Der Einrichtungsassistent schreibt die Datei im Betrieb. Ohne dieses
    Nachlesen wirkt eine neue Quelle erst nach einem Neustart - obwohl der
    Assistent "geprueft und gespeichert" meldet.
    """
    global _QU, ADGUARD_URL, ADGUARD_USER, ADGUARD_PASS, ADGUARD_LOCAL
    global UNIFI_URL, UNIFI_USER, UNIFI_PASS, UNIFI_SITE
    global UNIFI_NUR_ONLINE
    try:
        neu = _quellen()
    except Exception as e:
        print(f"[quellen] nicht lesbar: {e}", flush=True)
        return
    if neu == _QU:
        return
    _QU = neu
    ADGUARD_URL = _w("ADGUARD_URL")
    ADGUARD_USER = _w("ADGUARD_USER")
    ADGUARD_PASS = _w("ADGUARD_PASS")
    ADGUARD_LOCAL = _w("ADGUARD_LOCAL")
    UNIFI_URL = _w("UNIFI_URL")
    UNIFI_USER = _w("UNIFI_USER")
    UNIFI_PASS = _w("UNIFI_PASS")
    UNIFI_SITE = _w("UNIFI_SITE", "default") or "default"
    # -9: GEMESSEN - UNIFI_NUR_ONLINE wurde beim Neuladen nicht

    # uebernommen. Eine Aenderung wirkte erst nach einem Neustart.
    UNIFI_NUR_ONLINE = _w("UNIFI_NUR_ONLINE", "true").strip().lower() \
        not in ("0", "false", "nein", "no")
    print(f"[quellen] neu geladen ({len(neu)} Werte)", flush=True)

OS_HOST = os.getenv("OS_HOST", "opensearch")
OS_PORT = int(os.getenv("OS_PORT", "9200"))
INDEX   = os.getenv("INDEX_NAME", "ndr-assets")
# der Syslog-Index, den die Aufbewahrung aufraeumt. Nicht der

# Asset-Index - der waechst nicht mit jedem Ereignis.
SYSLOG_INDEX = os.getenv("SYSLOG_INDEX", "ndr-syslog")
POLL    = int(os.getenv("POLL_SECONDS", "300"))
TRIGGER = os.getenv("DISCOVERY_TRIGGER", "/app/data/discovery.jetzt")
OUI_PATH = "/app/oui.csv"

client = OpenSearch(hosts=[{"host": OS_HOST, "port": OS_PORT}],
                    use_ssl=False, verify_certs=False, timeout=30)

MAPPING = {"properties": {
    "asset_key":      {"type": "keyword"},
    "ip":             {"type": "ip"},
    "mac":            {"type": "keyword"},
    "hostname":       {"type": "keyword"},
    "vendor":         {"type": "keyword"},
    "role":           {"type": "keyword"},
    "vlan":           {"type": "integer"},
    "network":        {"type": "keyword"},
    "sources":        {"type": "keyword"},
    "adguard":        {"type": "object"},
    "unifi":          {"type": "object"},
    "dns":            {"type": "object"},
    "top_domains":    {"type": "keyword"},
    "first_seen":     {"type": "date"},
    "last_seen":      {"type": "date"},
    "updated_at":     {"type": "date"},
}}

# ---------- OUI ----------
_oui = {}

def load_oui():
    if not os.path.exists(OUI_PATH):
        print("[oui] Datei fehlt", flush=True); return
    try:
        with open(OUI_PATH, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                prefix = (row.get("Assignment") or "").strip().upper()
                name = (row.get("Organization Name") or "").strip()
                if len(prefix) == 6 and name:
                    _oui[prefix] = name
        print(f"[oui] {len(_oui)} Hersteller", flush=True)
    except Exception as e:
        print(f"[oui] Fehler: {e}", flush=True)

def vendor_for_mac(mac):
    if not mac: return None
    return _oui.get(re.sub(r"[^0-9A-Fa-f]", "", mac).upper()[:6])

# ---------- AdGuard ----------
# GEMESSEN - ADGUARD_URL/USER/PASS wurden beim IMPORT in

# Modulvariablen gelesen (Zeile 87-89). Der Container laeuft aber schon,
# wenn der Assistent die Daten eintraegt. Bis zum Neustart blieb die
# Runde bei leeren Werten und schrieb "0 Assets":
#     [adguard] 0 benannte Clients
#     [build] 0 Assets
# Nach `docker restart`: 47 Clients, 61 Assets - dieselbe Datei.
#
# Jetzt werden die Werte bei JEDEM Aufruf aus quellen.env gelesen
# (`_w()`), nicht einmal beim Start. Dasselbe Muster wie fuer die

# FRITZ!Box: wer speichert, erwartet, dass es ab dann gilt - ohne
# Hinweis "bitte Dienst neu starten".
# mehrere Instanzen je Quelle. `ADGUARD_URL` ist Instanz 1; die

# zweite heisst `ADGUARD_2_URL`, die dritte `ADGUARD_3_URL`. Ein leeres
# Suffix ist Instanz 1 - `_1_` wird nie geschrieben, aber gelesen, damit
# niemand zwischen beiden Schreibweisen raten muss.
INSTANZEN_MAX = 9


def _instanz_schluessel(feld, nr):
    """ADGUARD_URL (nr=1) oder ADGUARD_2_URL (nr=2). `_1_` wird mitgelesen."""
    if nr == 1:
        return [feld, f"{feld.split('_', 1)[0]}_1_{feld.split('_', 1)[1]}"]
    teil = feld.split("_", 1)
    return [f"{teil[0]}_{nr}_{teil[1]}"]


def _instanz_wert(feld, nr):
    """Erster gesetzter Schluessel gewinnt: kurz vor laut, nichts doppelt."""
    for k in _instanz_schluessel(feld, nr):
        w = _w(k)
        if w.strip():
            return w
    return ""


def _ag_werte(nr=1):
    """(url, user, pass, local) einer Instanz - frisch aus der Datei.

    : `nr` ist die Instanznummer. Ohne `nr` bleibt Instanz 1

    gemeint, damit der alte Aufruf unveraendert weiterlaeuft.
    """
    return (_instanz_wert("ADGUARD_URL", nr),
            _instanz_wert("ADGUARD_USER", nr),
            _instanz_wert("ADGUARD_PASS", nr),
            _instanz_wert("ADGUARD_LOCAL", nr))


def _ag_instanzen():
    """: alle konfigurierten AdGuard-Instanzen, in Reihenfolge.


    Eine Instanz existiert nur, wenn Adresse UND Zugang stehen. Eine
    halb eingetragene Instanz wird uebersprungen und laut genannt - nicht
    mit leeren Zugangsdaten abgefragt (das waere ein 401 im Log und
    niemand wuesste warum).
    """
    aus = []
    for nr in range(1, INSTANZEN_MAX + 1):
        url, user, pw, local = _ag_werte(nr)
        if not (url or local):
            continue
        if not (user or pw):
            print(f"[adguard {nr}] uebersprungen: Adresse gesetzt, "
                  f"Zugang fehlt", flush=True)
            continue
        aus.append(nr)
    return aus


def _adguard_konfiguriert(nr=1):
    """: hat die Datei ueberhaupt Zugangsdaten?


    Damit die Meldung sagen kann "Datei hat Eintraege, der Dienst kennt
    sie noch nicht" statt stumm "0 Assets".
    """
    url, user, pw, local = _ag_werte(nr)
    return bool(url or local), bool(user or pw)


def ag_get(path, params=None, nr=1):
    """: `nr` ist die Instanz. Ohne Angabe Instanz 1 (altes Verhalten).


    GEMESSEN - vorher las `ag_get` immer `ADGUARD_URL`. Eine zweite
    Instanz war gespeichert, aber nie gefragt.
    """
    _url, _user, _pw, _local = _ag_werte(nr)
    marke = "" if nr == 1 else f" {nr}"
    if not (_url or _local):
        # kein stilles Nichts. Wenn die Datei Eintraege HAT, der

        # Dienst sie aber nicht sieht, ist das ein Befund.
        if not _adguard_konfiguriert(nr)[0]:
            print(f"[adguard{marke}] keine Adresse gesetzt "
                  f"(ADGUARD_URL/ADGUARD_LOCAL in {QUELLEN})", flush=True)
        return None
    for base in [b for b in [_url, _local] if b]:
        try:
            r = requests.get(f"{base}{path}", params=params,
                             auth=(_user, _pw),
                             verify=False, timeout=30,
                             headers={"User-Agent": "ndr-nextgen/0.1"})
            if r.ok:
                return r.json()
        except Exception as e:
            print(f"[adguard{marke}] {base}{path}: {str(e)[:60]}", flush=True)
    return None

def fetch_adguard(nr=1):
    """Clients (mit Namen), Query-Log-Aktivität, Statistik EINER Instanz.

    : `nr` ist die Instanznummer. Die Zusammenfuehrung macht

    `fetch_adguard_alle()`, nicht diese Funktion - so sieht man beim
    Lesen, welche Zahl von wo kommt.
    """
    marke = "" if nr == 1 else f" {nr}"
    out = {"clients": {}, "named": {}, "stats": {}, "ip_domains": defaultdict(set),
           "ip_queries": defaultdict(int), "ip_blocked": defaultdict(int),
           # die Zeitpunkte. Ohne sie laesst sich "aktive DNS-Abfrage"

           # nicht von "stand mal in der named-Liste" unterscheiden.
           "ip_zeiten": defaultdict(list)}

    cl = ag_get("/control/clients", nr=nr)
    if cl:
        for c in cl.get("clients", []):
            name = c.get("name")
            for ident in c.get("ids", []) or []:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", ident):
                    out["named"][ident] = name
    print(f"[adguard{marke}] {len(out['named'])} benannte Clients", flush=True)

    stats = ag_get("/control/stats", nr=nr)
    if stats:
        out["stats"] = {"total_queries": stats.get("num_dns_queries"),
                        "blocked": stats.get("num_blocked_filtering")}
        for entry in stats.get("top_clients") or []:
            if isinstance(entry, dict):
                for ip, cnt in entry.items():
                    out["clients"][ip] = cnt

        # 10000 statt 2000. Bei 2000 sind es wenige Minuten - ein AP,

    # der alle 30 Minuten fragt, ist darin nie zu sehen. Das Limit kostet
    # ein paar Sekunden pro Lauf, dafuer ist "aktive DNS-Abfrage"
    # ueberhaupt messbar.
    ql = ag_get("/control/querylog", {"limit": 10000}, nr=nr)
    entries = (ql or {}).get("data", []) if isinstance(ql, dict) else (ql or [])
    for e in entries:
        ip = e.get("client")
        if not ip: continue
        out["ip_queries"][ip] += 1
        # Zeitstempel je Abfrage. AdGuard liefert `time` als ISO mit

        # Offset und Mikrosekunden.
        t = e.get("time")
        if t:
            out["ip_zeiten"][ip].append(str(t))
        blocked = bool((e.get("client_info") or {}).get("disallowed")) or \
                  e.get("reason") in ("FilteredBlackList", "FilteredSafeBrowsing",
                                      "FilteredParental", "FilteredSafeSearch")
        if blocked: out["ip_blocked"][ip] += 1
        q = (e.get("question") or {}).get("name")
        if q:
            out["ip_domains"][ip].add(q)
    print(f"[adguard{marke}] {len(entries)} Query-Log-Einträge, "
          f"{len(out['ip_queries'])} aktive Clients", flush=True)
    return out


def fetch_adguard_alle():
    """: alle AdGuard-Instanzen holen und zusammenfuehren.


    GEMESSEN - zwei Instanzen waren konfigurierbar, aber `fetch_adguard()`
    las immer `ADGUARD_URL`. Die zweite wurde nie gefragt.

    Zusammengefuehrt wird, was die Auswertung braucht:
      named       Vereinigung, Instanz 1 gewinnt bei gleicher IP
      clients     Summe je IP (dieselbe IP bei zwei Resolvern = 2 Zahlen,
                  das ist gewollt: es sind zwei Abfragen)
      ip_queries  Summe je IP
      ip_blocked  Summe je IP
      ip_domains  Vereinigung
      ip_zeiten   zusammengelegt, je Instanz sortiert
      stats       total_queries und blocked addiert

    Eine Instanz, die nichts liefert (`None`), geht nicht als 0 in die
    Summe ein - sie wird uebersprungen und genannt.
    """
    instanzen = _ag_instanzen()
    if not instanzen:
        # Kein AdGuard eingerichtet: alte Meldung unveraendert lassen.
        if not _adguard_konfiguriert()[0]:
            print(f"[adguard] keine Adresse gesetzt (ADGUARD_URL/"
                  f"ADGUARD_LOCAL in {QUELLEN})", flush=True)
        return None

    gesamt = {"clients": defaultdict(int), "named": {}, "stats": {},
              "ip_domains": defaultdict(set),
              "ip_queries": defaultdict(int),
              "ip_blocked": defaultdict(int),
              "ip_zeiten": defaultdict(list)}
    liefernd = 0
    for nr in instanzen:
        teil = fetch_adguard(nr)
        if not teil:
            print(f"[adguard {nr}] keine Antwort - uebersprungen",
                  flush=True)
            continue
        liefernd += 1
        for ip, name in (teil.get("named") or {}).items():
            gesamt["named"].setdefault(ip, name)
        for ip, n in (teil.get("clients") or {}).items():
            gesamt["clients"][ip] += int(n or 0)
        for ip, n in (teil.get("ip_queries") or {}).items():
            gesamt["ip_queries"][ip] += int(n or 0)
        for ip, n in (teil.get("ip_blocked") or {}).items():
            gesamt["ip_blocked"][ip] += int(n or 0)
        for ip, ds in (teil.get("ip_domains") or {}).items():
            gesamt["ip_domains"][ip] |= set(ds or ())
        for ip, zeiten in (teil.get("ip_zeiten") or {}).items():
            gesamt["ip_zeiten"][ip].extend(zeiten or ())
        st = teil.get("stats") or {}
        for feld in ("total_queries", "blocked"):
            if st.get(feld) is not None:
                gesamt["stats"][feld] = (int(gesamt["stats"].get(feld) or 0)
                                         + int(st[feld]))

    for ip, zeiten in gesamt["ip_zeiten"].items():
        try:
            gesamt["ip_zeiten"][ip] = sorted(zeiten)
        except TypeError:
            pass

    if not liefernd:
        return None
    print(f"[adguard] {liefernd} Instanz(en) zusammengefuehrt: "
          f"{len(gesamt['named'])} benannte Clients, "
          f"{len(gesamt['ip_queries'])} aktive Clients", flush=True)
    return gesamt

# ---------- UniFi (optional) ----------
def _ist_oeffentlich(wert):
    try:
        import ipaddress
        ia = ipaddress.ip_address(str(wert).strip())
        return bool(ia.is_global and not ia.is_private)
    except Exception:
        return False


UNIFI_LETZTE_CLIENTS = 0
UNIFI_STATUS = {}
_UNIFI_LAUF_CACHE = {"da": False, "wert": {}}
_UNIFI_NORMAL_ID = "unifi_letzte_clients"


def unifi_lauf_start():
    """Ein UniFi-Ergebnis je Lauf: build, t309 und t310 teilen es."""
    _UNIFI_LAUF_CACHE["da"] = False
    _UNIFI_LAUF_CACHE["wert"] = {}


def _unifi_normal_lesen():
    """Letzten guten Clientstand aus OpenSearch, ueberlebt Neustart."""
    global UNIFI_LETZTE_CLIENTS
    try:
        r = client.get(index="ndr-system", id=_UNIFI_NORMAL_ID)
        src = (r or {}).get("_source") or {}
        n = int(src.get("clients") or 0)
        _ts = src.get("ts")
        if isinstance(_ts, (int, float)):
            ts = float(_ts)
        elif _ts:
            try:
                _d = datetime.fromisoformat(str(_ts).replace("Z", "+00:00"))
                if _d.tzinfo is None:
                    _d = _d.replace(tzinfo=timezone.utc)
                ts = _d.timestamp()
            except Exception:
                ts = 0.0
        else:
            ts = 0.0
        if n:
            UNIFI_LETZTE_CLIENTS = n
        return n, ts
    except Exception as e:
        if not _nicht_gefunden(e):
            print(f"[unifi] Normalwert nicht lesbar: {str(e)[:80]}",
                  flush=True)
        if UNIFI_LETZTE_CLIENTS:
            return int(UNIFI_LETZTE_CLIENTS), time.time()
        return 0, 0.0


def _unifi_normal_schreiben(n):
    global UNIFI_LETZTE_CLIENTS
    UNIFI_LETZTE_CLIENTS = int(n)
    try:
        _iso = datetime.now(timezone.utc).isoformat()
        client.index(index="ndr-system", id=_UNIFI_NORMAL_ID,
                     body={"clients": int(n), "ts": _iso, "zeit": _iso},
                     refresh=True)
    except Exception as e:
        print(f"[unifi] Normalwert nicht schreibbar: {str(e)[:80]}",
              flush=True)


def fetch_unifi():
    if _UNIFI_LAUF_CACHE["da"]:
        return _UNIFI_LAUF_CACHE["wert"]
    wert = _fetch_unifi_berechnen()
    _UNIFI_LAUF_CACHE["wert"] = wert
    _UNIFI_LAUF_CACHE["da"] = True
    return wert


def _fetch_unifi_berechnen():
    global UNIFI_NETZE, UNIFI_LETZTE_CLIENTS, UNIFI_STATUS
    out = {}
    if not UNIFI_URL or not UNIFI_PASS:
        UNIFI_STATUS = {"teilausfall": False, "konfiguriert": False}
        return out
    try:
        import unifi_namen as _un
        ct = _un.gemeinsame_sitzung(UNIFI_URL, UNIFI_USER, UNIFI_PASS,
                                    UNIFI_SITE)
        if not ct.angemeldet and not ct.anmelden():
            print(f"[unifi] Anmeldung fehlgeschlagen: {ct.fehler}", flush=True)
            UNIFI_STATUS = {"teilausfall": True, "fehler": ct.fehler}
            return out
        s = ct.s
        basis = ct._basis()
        kopf = {"X-CSRF-Token": ct.token} if ct.token else {}
        basis_pfad = f"/api/s/{UNIFI_SITE}"

        def _hole(pfad, name, timeout=40):
            """GET mit einer erneuten Anmeldung nach 401; Status ins Log."""
            for versuch in (1, 2):
                if not ct.angemeldet:
                    if not ct.anmelden():
                        print(f"[unifi] {name}: Anmeldung fehlgeschlagen: "
                              f"{ct.fehler}", flush=True)
                        return None, False
                hk = {"X-CSRF-Token": ct.token} if ct.token else {}
                try:
                    rr = s.get(basis + basis_pfad + pfad, headers=hk,
                               timeout=timeout)
                except requests.RequestException as e:
                    print(f"[unifi] {name}: {type(e).__name__}", flush=True)
                    return None, False
                if rr.status_code == 401 and versuch == 1:
                    ct.angemeldet = False
                    continue
                print(f"[unifi] {name}: {rr.status_code}", flush=True)
                return rr, bool(rr.ok)
            return None, False

        # F: online und bekannt sind zwei verschiedene Dinge.
        #   stat/sta       -> der Client ist JETZT verbunden
        #   stat/alluser   -> bekannt aus den letzten 30 Tagen
        quellen = [
            ("/stat/sta", True, "stat/sta"),
            ("/stat/alluser?within=720", False, "alluser"),
        ]
        teilausfall = False
        status = {}
        for pfad, ist_online, name in quellen:
            rr, ok = _hole(pfad, name)
            status[name] = getattr(rr, "status_code", None) if rr is not None else None
            if not ok:
                teilausfall = True
                continue
            try:
                daten = rr.json().get("data", [])
            except ValueError:
                print(f"[unifi] {name}: kein JSON", flush=True)
                teilausfall = True
                continue
            for c in daten:
                ip = c.get("ip") or c.get("last_ip")
                mac = (c.get("mac") or "").lower()
                k = mac or ip
                if not k:
                    continue
                # Der erste Treffer gewinnt (stat/sta zuerst), aber
                # "online" wird gemerkt, wenn irgendeine Quelle ihn kennt.
                bekannt = out.get(k)
                neu_online = ist_online or (bekannt or {}).get("online", False)
                if k in out and not ist_online:
                    # Nie online ueberschreiben, nur ergaenzen.
                    out[k]["online"] = bool(neu_online)
                    if c.get("last_seen"):
                        out[k]["last_seen"] = (out[k].get("last_seen")
                                               or _zeit_iso(c.get("last_seen")))
                    continue
                out[k] = {
                    "ip": ip, "mac": mac,
                    "hostname": c.get("name") or c.get("hostname"),
                    "oui": c.get("oui"), "vlan": c.get("vlan"),
                    "network": c.get("network"),
                    "tx_bytes": c.get("tx_bytes"),
                    "rx_bytes": c.get("rx_bytes"),
                    "is_wired": c.get("is_wired"),
                    "last_seen": _zeit_iso(c.get("last_seen")),
                    "first_seen": _zeit_iso(c.get("first_seen")),
                    "online": bool(neu_online),
                    # kam nur aus alluser, ist also JETZT nicht verbunden.
                    "nur_bekannt": not ist_online,
                }
        UNIFI_STATUS = dict(status, teilausfall=teilausfall)
        if teilausfall:
            print(f"[unifi] Teilausfall: {status} - kein neuer Stand",
                  flush=True)
            return {}
        if not out:
            return out
        _n_alt, _ts_alt = _unifi_normal_lesen()
        if _n_alt and len(out) < 0.9 * _n_alt:
            _alter = (time.time() - _ts_alt) if _ts_alt else 0.0
            if _alter <= 3600:
                print(f"[unifi] Abbruch: {len(out)} Clients, letzter guter Lauf "
                      f"{_n_alt} vor {int(_alter)} s (mehr als 10 % "
                      f"weniger; Neustart ueberlebt)", flush=True)
                UNIFI_STATUS = dict(status, teilausfall=True,
                                    abbruch="10%-Grenze")
                return {}
            print(f"[unifi] {len(out)} Clients statt {_n_alt} - seit "
                  f"{int(_alter)} s niedriger, beide Abfragen 200: "
                  f"gilt als neuer Normalwert", flush=True)
        _unifi_normal_schreiben(len(out))
        print(f"[unifi] {len(out)} Clients"
              + (" (nur aktive werden neu angelegt)"
                 if UNIFI_NUR_ONLINE else " (auch bekannte)"), flush=True)
    except Exception as e:
        print(f"[unifi] Fehler: {str(e)[:80]}", flush=True)
        UNIFI_STATUS = {"teilausfall": True, "fehler": str(e)[:80]}
        return out

    # die GERAETE. Accesspoints sind keine Clients - sie stehen in
    # `/stat/device`. Ohne diesen Abruf fehlen sie in `uni_by_ip`, und die
    # Aufnahmeregel hielte sie fuer "keine Quelle".
    try:
        rg, ok = _hole("/stat/device", "stat/device")
        if not ok:
            return out
        # Die Adresstabelle fuer die Gateway-Erkennung; ohne sie wird
        # keinem Netz ein Gateway zugeordnet.
        netze = list(UNIFI_NETZE or [])
        try:
            rn, rn_ok = _hole("/rest/networkconf", "networkconf")
            if rn_ok:
                daten = rn.json().get("data")
                if isinstance(daten, list):
                    netze = daten
                    UNIFI_NETZE = list(netze)
                else:
                    netze = list(UNIFI_NETZE or [])
            else:
                netze = list(UNIFI_NETZE or [])
                print(f"[unifi] networkconf {getattr(rn, 'status_code', '?')}: "
                      "letzten Netzstand behalten", flush=True)
        except Exception:
            netze = list(UNIFI_NETZE or [])
        n_geraet = 0
        for g in rg.json().get("data", []):
            typ = str(g.get("type") or "").strip().lower()
            ip_roh = g.get("ip")
            mac = (g.get("mac") or "").lower()
            ip = ip_roh
            ips, wan_ip, wan_ips = [], "", []
            if typ in ("udm", "ugw", "usg", "uxg") or "udm" in str(g.get("model") or "").lower():
                try:
                    import unifi_namen as _un
                    _g, _paare = _un.gateway_netze(netze, [g])
                    ips = sorted({a for a, _n in _paare if a})
                    _wl = _un._wan_adressen(g)
                    public = [x for x in _wl if _un._ist_oeffentlich_ip(x)]
                    wan_ip = public[0] if public else (_wl[0] if _wl else "")
                    wan_ips = sorted({x for x in _wl if x})
                    lan = _un._ip_sauber(g.get("lan_ip"))
                    if lan and lan in ips:
                        ip = lan
                    elif ips:
                        ip = ips[0]
                    else:
                        ip = lan or ""
                    if _un._ist_oeffentlich_ip(ip):
                        ip = ""
                except Exception as e:
                    print(f"[unifi] Gateway-Adressen: {str(e)[:80]}", flush=True)
                    if _ist_oeffentlich(ip_roh):
                        ip = ""
            if not ip and not mac:
                continue
            k = mac or ip
            # Ein Geraet kann denselben Namen tragen wie ein Client -
            # die MAC entscheidet. Ein vorhandener Client-Eintrag
            # bleibt; ein Geraet ergaenzt nur, was fehlt.
            alt = out.get(k) or {}
            eintrag = {
                "ip": ip or alt.get("ip"),
                "mac": mac or alt.get("mac"),
                "name": g.get("name") or alt.get("name"),
                "hostname": g.get("name") or alt.get("hostname"),
                "online": bool(g.get("state")) or alt.get("online", False),
                "last_seen": alt.get("last_seen"),
                "first_seen": alt.get("first_seen"),
                "nur_bekannt": False,
                # als Geraet erkannt - fuer die Anzeige und
                # weil ein AP keine MAC-Randomisierung hat.
                "geraetetyp": g.get("type"),
            }
            if ips:
                eintrag["ips"] = ips
            if wan_ip:
                eintrag["wan_ip"] = wan_ip
            if wan_ips:
                eintrag["wan_ips"] = wan_ips
            out[k] = eintrag
            n_geraet += 1
        print(f"[unifi] {n_geraet} Geraet(e) aus stat/device", flush=True)
    except Exception as e:
        print(f"[unifi] Geraete: {str(e)[:80]}", flush=True)
    return out

# ---------- Rollen ----------
ROLE_HINTS = [
    # spezifisch vor allgemein.
    # Konsolen sind eine eigene Rolle, nicht `appliance`. Vorher

    # stand hier ("appliance", ["nintendo", "xbox", ...]) - Xbox und
    # Nintendo Switch standen damit neben Waschmaschine und Kaffeemaschine.
    # `switch lite` gehoert hierher, nicht zum Netzwerk-Switch.

    ("console",    ["nintendo", "xbox", "playstation", "switch lite"]),
    # UniFi-Accesspoints heissen „U7 Büro" oder „AP Garten" - ohne diese

    # Regel landeten sie über die VLAN-Heuristik als „iot".
    ("accesspoint", ["u7 ", "u6 ", "u5 ", "ap ", "access point", "accesspoint",
                     "wlan-ap", "uap-"]),
    ("firewall",   ["firewall", "unifi", "dream-machine", "udm", "fritzbox",
                    "gateway", "router"]),
    ("resolver",   ["adguard", "pihole", "unbound"]),
    ("hypervisor", ["proxmox", "pve", "esxi"]),
    ("nas",        ["synology", "qnap", "truenas", "nas-", "fileserver"]),
    ("printer",    ["printer", "drucker", "brother", "canon", "epson", "laserjet"]),
    # Kameras tragen „Cam …", „GrowCam", „IPC…" oder heissen „Klingel".

    ("camera",     ["camera", "kamera", "cam ", "reolink", "hikvision", "dahua",
                    "ring", "klingel", "doorbell", "growcam", "webcam", "ipc"]),
    ("speaker",    ["alexa", "echo", "sonos", "homepod", "tonibox", "lautsprecher"]),
    ("tv",         ["fernseher", "apple tv", "fire tv", "chromecast", "roku",
                    "shield", "nvidia", "samsung tv", "lg tv", "firetv"]),
    ("tablet",     ["ipad", "tablet"]),
    ("phone",      ["iphone", "android", "pixel", "galaxy", "handy",
                    "s22", "s23", "s24", "a17", "sm-s", "sm-a",
                    "watch", "smartwatch"]),
    ("laptop",     ["macbook", "laptop", "notebook", "thinkpad", "xps"]),
    ("light",      ["yeelink", "lampe", "licht", "light", "hue", "tradfri",
                    "lichterkette", "stehlampe", "deckenlampe"]),
    ("shutter",    ["rollo", "rollladen", "jalousie", "shutter", "vorhang"]),
    ("heating",    ["heizung", "thermostat", "bad 1", "bad 2", "heizkoerper"]),
    ("meter",      ["water meter", "watermeter", "gasmeter", "stromzähler",
                    "stromzaehler", "zähler", "zaehler", "energy meter"]),
    ("solar",      ["sma-", "solar", "inverter", "wechselrichter", "pv-"]),
    ("sensor",     ["sensor", "melder", "temp ", "tempwerkzeug", "klimamonitor",
                    "wetter", "trockenbox", "feucht", "co2", "luftqual"]),
    ("appliance",  ["saugroboter", "kaffeemaschine", "kühlschrank", "waschmaschine",
                    "trockner", "geschirrspüler", "washer", "dryer", "bosch-washer",
                    "dishwasher"]),
    ("scanner",    ["nexpose", "rapid7", "ivm", "scanner", "openvas",
                    "nessus", "qualys", "acunetix"]),
    ("wallbox",    ["easee", "wallbox", "ladesäule", "ladesaeule", "go-e"]),
    ("display",    ["control panel", "whiteboard", "display", "monitor",
                    "bildschirm", "walldisplay"]),
    ("switch",     ["switch", "sw01", "sw-", "psw01", "vdc01"]),
    ("ot",         ["plc", "scada", "hmi", "sps", "s7-", "modbus"]),
    ("iot",        ["shelly", "tasmota", "esphome", "sonoff", "tuya", "aqara",
                    "steckdose", "gardena", "bridge"]),
    ("server",     ["server", "srv", "elastic", "influx", "homarr", "gitea",
                    "vaultwarden", "paperless", "nextcloud", "ueba",
                    "heimdall", "netbox", "affine", "infisical", "collector",
                    "grafana", "whoogle", "nginx", "proxy", "traefik",
                    "portainer", "adguard", "pihole",
                    # Dienste, die vorher durchs Raster fielen

                    "suricata", "wazuh", "ollama",
                    "dashy", "homepage", "postgres", "guacamole",
                    "apache", "networkopti"]),
    ("workstation",["pc", "arbeit", "workstation", "desktop"]),
]

def _vlan_rolle(vlan):
    """VLAN-Bedeutung aus Einstellung VLAN_ROLLEN (z.B. 30=iot,40=guest)."""
    if vlan is None:
        return ""
    try:
        roh = settings.get("VLAN_ROLLEN") or os.getenv("VLAN_ROLLEN") or ""
    except Exception:
        roh = os.getenv("VLAN_ROLLEN") or ""
    for teil in re.split(r"[,;\s]+", str(roh)):
        if not teil:
            continue
        m = re.match(r"^([0-9]+)\s*[:=\-]\s*([A-Za-z_]+)$", teil)
        if m and str(m.group(1)) == str(vlan):
            return m.group(2).strip().lower()
    return ""


def derive_role(asset, queries):
    # Manuell gesetzte Rolle gewinnt immer.
    if asset.get("role_override"):
        return str(asset.get("role_override"))
    # UniFi-Geraeteliste: AP/Netzgeraete sind keine IoT-Clients.
    _gt = str(asset.get("geraetetyp") or "").strip().lower()
    if _gt in ("uap", "ap", "accesspoint"):
        return "accesspoint"
    if _gt in ("udm", "usg", "ugw", "uxg", "gateway"):
        return "firewall"
    if _gt in ("usw", "switch"):
        return "switch"
    # Nur Hostname und MAC tragen Namenshinweise. Vorher stand auch der

    # Hersteller im Text - „Proxmox Server Solutions GmbH" ist aber die MAC
    # jedes Proxmox-Gasts, nicht nur der Hosts. Ergebnis: 28 Hypervisoren,
    # davon über 20 VMs.
    text = " ".join(str(x).lower() for x in [
        asset.get("hostname"), asset.get("mac")
    ] if x)
    # /-7: GEMESSEN - hier stand "appliance". ROLE_HINTS sagt

    # aber ausdruecklich "console" fuer Nintendo, Xbox und PlayStation,
    # und diese Zeile ueberschrieb das wieder. Eine Switch stand damit
    # neben Waschmaschine und Kaffeemaschine.
    _vendor = str(asset.get("vendor") or "").lower()
    if any(k in _vendor for k in ("nintendo", "xbox", "playstation",
                                  "sony interactive")):
        return "console"
    # 1. Namens-/Hersteller-Hinweise. Kurze Kuerzel nur als ganzes Wort.
    _kurz = {"s22", "s23", "s24", "a17"}
    for role, keys in ROLE_HINTS:
        for k in keys:
            if k in _kurz:
                if re.search(r"(?<![a-z0-9])" + re.escape(k)
                             + r"(?![a-z0-9])", text):
                    return role
            elif k in text:
                return role
    # 2. Hersteller-Hinweise (wenn Name nichts sagt)
    v = str(asset.get("vendor") or "").lower()
    VENDOR_ROLES = [
        # Proxmox-OUI = virtuelle NIC eines Gasts. Der Host erkennt sich

        # am Namen („Proxmox", „Proxmox Backup Server") - siehe ROLE_HINTS.
        ("server",     ["proxmox"]),
        # NAS-Hersteller, damit „NAS" nicht als Server endet

        ("nas",        ["synology", "qnap", "truenas"]),
        ("light",      ["xiaomi", "signify", "philips"]),
        ("solar",      ["sma solar", "sma "]),
        ("camera",     ["reolink", "hikvision", "dahua", "ring"]),
        ("speaker",    ["amazon", "sonos"]),
        ("appliance",  ["husqvarna", "irobot"]),
        ("iot",        ["espressif", "wistron neweb"]),
    ]
    for role, keys in VENDOR_ROLES:
        if any(k in v for k in keys):
            return role

    # 3. Netzwerk-Kontext - vor dem Verhalten, weil ein stiller Server im
    # Server-VLAN sonst als „iot" oder „unknown" endet.

    net = str(asset.get("network") or "").lower()
    vlan = asset.get("vlan")
    if "server" in net:
        return "server"
    if "iot" in net:
        # im IoT-Netz ist fast alles ein Gerät, kein Rechner
        return "iot"
    _vr = _vlan_rolle(vlan)
    if _vr:
        return _vr
    # 3. Verhalten: viele eindeutige Domains = echter Rechner
    udom = (asset.get("dns") or {}).get("unique_domains", 0)
    if udom >= 10: return "workstation"
    if queries >= 5000: return "server"
    if queries >= 500:  return "workstation"
    if queries > 0:     return "iot"
    return "unknown"

# ---------- Agenten-Namen ----------
def agent_namen(days=7):
    """Der Agent kennt seinen Rechnernamen besser als AdGuard oder UniFi.

    Wir lesen aus den Host-Ereignissen, welcher Rechner sich von welcher IP
    gemeldet hat. Das ist die einzige Quelle, die den Namen vom Geraet selbst
    bekommt - kein DNS-Rueckfall, keine geratene Zuordnung.
    """
    try:
        r = client.search(index="ndr-host", size=0, body={
            "query": {"range": {"ts": {"gte": f"now-{days}d"}}},
            "aggs": {"je_ip": {"terms": {"field": "empfangen_von", "size": 500},
                               "aggs": {"name": {"terms": {"field": "host", "size": 3}}}}}})
    except Exception as e:
        print(f"[agent] ndr-host nicht lesbar: {str(e)[:60]}", flush=True)
        return {}
    namen = {}
    for b in r["aggregations"]["je_ip"]["buckets"]:
        for n in b["name"]["buckets"]:
            k = str(n["key"])
            if k and not re.match(r"^\d+\.\d+\.\d+\.\d+$", k):
                namen[b["key"]] = k
                break
    if namen:
        print(f"[agent] {len(namen)} Namen aus Host-Ereignissen", flush=True)
    return namen


def _norm_name(s):
    return re.sub(r"\s+", " ", (s or "").strip()).lower()


def _uuid_schluessel(key, doc):
    """Traegt `key` die UUID des Geraets?

    Die UUID bleibt die stabilste Kennung, auch wenn UniFi oder der Agent
    spaeter MAC und IP nachliefern. Solche Assets duerfen nicht auf einen
    MAC-Schluessel umziehen - sonst schreibt der Lauf ein neues Dokument
    und loescht das alte samt Inventar und first_seen.
    """
    uu = [str(x) for x in ((doc or {}).get("uuid_liste") or [])]
    if (doc or {}).get("uuid"):
        uu.append(str(doc["uuid"]))
    return str(key or "") in uu


def _identitaet_uebernehmen(docs, alte):
    """Bestehende Kennung eines Assets behalten, bevor gemergt wird.

    Ein Geraet, das der Agent unter seiner UUID angelegt hat, und das
    UniFi jetzt ueber die MAC kennt, ist DASSELBE Asset. Ohne diesen
    Schritt legte merge_duplikate den MAC-Schluessel an, der spaetere
    t95-Umzug zog das Dokument auf die UUID zurueck und der Loeschlauf
    entfernte genau dieses Ziel: Inventar und first_seen waren weg.

    Reihenfolge: MAC (bei mehreren alten Dokumenten die UUID-Kennung,
    sonst das aelteste), danach eine UUID ohne MAC ueber die IP.
    Gibt die Zahl der uebernommenen Dokumente zurueck.
    """
    nach_mac_alt = {}
    uuid_nach_ip = {}
    for k, a in (alte or {}).items():
        m = str(a.get("mac") or "").strip().lower()
        if m:
            nach_mac_alt.setdefault(m, []).append(k)
        elif _uuid_schluessel(k, a):
            dip = str(a.get("ip") or "").strip()
            if dip:
                uuid_nach_ip.setdefault(dip, k)

    vergeben = {str(d.get("asset_key")) for d in docs}
    umgezogen = 0
    for asset in docs:
        key = str(asset.get("asset_key"))
        m = str(asset.get("mac") or "").strip().lower()
        ziel = None
        if m:
            kandidaten = nach_mac_alt.get(m) or []
            if len(kandidaten) == 1:
                ziel = kandidaten[0]
            elif kandidaten:
                ziel = sorted(kandidaten, key=lambda k: (
                    0 if _uuid_schluessel(k, alte.get(k)) else 1,
                    str((alte.get(k) or {}).get("first_seen")
                        or "9999")))[0]
        if not ziel:
            dip = str(asset.get("ip") or "").strip()
            ziel = uuid_nach_ip.get(dip)
        if not ziel or str(ziel) == key or str(ziel) in vergeben:
            continue
        alt_doc = alte.get(ziel) or {}
        alt_ip = str(alt_doc.get("ip") or "").strip()
        neu_ip = str(asset.get("ip") or "").strip()
        vergeben.discard(key)
        vergeben.add(str(ziel))
        asset["asset_key"] = ziel
        if alt_ip and alt_ip != neu_ip:
            ip_alt = {str(x) for x in (asset.get("ip_alt") or []) if x}
            ip_alt.add(alt_ip)
            ip_alt.discard(neu_ip)
            if ip_alt:
                asset["ip_alt"] = sorted(ip_alt)
        umgezogen += 1
    return umgezogen


# Indizes, in denen eine asset_id steht. Wer hier etwas aendert, muss die
# Liste erweitern - sonst bleiben Daten an einer geloeschten ID haengen.
DATEN_INDIZES = ("ndr-host", "ndr-flow", "ndr-alerts", "ndr-observations",
                 "ndr-inventory", "ndr-paketluecken", "ndr-vulns",
                 "ndr-profiles", "ndr-risk",
                 # -12: GEMESSEN - ndr-findings fehlte. Nach einem

                 # Merge zeigten die Befunde weiter auf die alte
                 # asset_id, und die Anzeige fand sie nicht mehr.
                 "ndr-findings", "ndr-schwachstellen", "ndr-baseline")


def ziehe_daten_um(client, zuordnung, max_dokumente=500000):
    """Nach einem Merge: alle Dokumente auf die neue asset_id umschreiben.

    Warum das noetig ist: `merge_duplikate` loescht das alte Asset-Dokument
    und schreibt ip_alt ins neue. Die Ereignisse, Alarme, Profile zeigen
    aber weiter auf die alte ID. Gemessen am 15.11.: 11.258 Ereignisse von
    PC-01 hingen an 192.0.2.88, waehrend das Asset schon 192.0.2.90
    hiess. Am Asset waren sie unsichtbar, in der Statistik fehlten sie -
    und ein neues Geraet auf .88 haette sie geerbt.

    Gibt zurueck: {index: umgeschrieben}
    """
    if not zuordnung:
        return {}

    ergebnis = {}
    for idx in DATEN_INDIZES:
        gesamt = 0
        for alt_id, neu_id in zuordnung.items():
            if alt_id == neu_id:
                continue
            try:
                r = client.update_by_query(index=idx, body={
                    "query": {"term": {"asset_id": alt_id}},
                    "script": {
                        "source": ("ctx._source.asset_id = params.neu; "
                                   "ctx._source.asset_id_alt = params.alt"),
                        "lang": "painless",
                        "params": {"neu": neu_id, "alt": alt_id},
                    },
                }, refresh=False, conflicts="proceed")
                n = r.get("updated", 0)
                if n:
                    print(f"[merge] {idx}: {n} Dokumente {alt_id} -> {neu_id}",
                          flush=True)
                gesamt += n
            except Exception as e:
                # Ein fehlender Index ist kein Fehler - nicht jedes Setup
                # hat ndr-observations.
                msg = str(e)
                if "index_not_found" not in msg:
                    print(f"[merge] {idx} {alt_id}: {msg[:90]}", flush=True)
        if gesamt:
            ergebnis[idx] = gesamt
            try:
                client.indices.refresh(index=idx)
            except Exception:
                pass
    return ergebnis


def _verschmelze_ziel(ziel, alt):
    """Daten des Verlierers in den Sieger uebernehmen - nichts verlieren."""
    if not isinstance(ziel, dict) or not isinstance(alt, dict):
        return
    fz, fa = ziel.get("first_seen"), alt.get("first_seen")
    if fa and (not fz or str(fa) < str(fz)):
        ziel["first_seen"] = fa
    for feld in ("sources", "macs", "macs_kw", "ip_alt", "uuid_liste",
                 "uuid_kw", "findings", "alarme", "risikokonto", "profil",
                 "baseline"):
        if isinstance(alt.get(feld), list):
            werte = list(ziel.get(feld) or [])
            for x in alt[feld]:
                if x and x not in werte:
                    werte.append(x)
            if werte:
                ziel[feld] = werte
    dict_felder = ("quellen", "unifi", "adguard", "dns", "host", "inventar",
                   "exposition", "praesenz", "schwachstellen", "risiko",
                   "risikokonto", "findings", "alarme", "profil", "baseline")
    for feld in dict_felder:
        a = alt.get(feld)
        if not isinstance(a, dict):
            continue
        if not isinstance(ziel.get(feld), dict):
            ziel[feld] = dict(a)
        else:
            for k, v in a.items():
                if k not in ziel[feld] or ziel[feld][k] in (None, "", [], {}):
                    ziel[feld][k] = v
    for k, v in alt.items():
        if k.startswith("_") or k in ("asset_key", "_id") or k in dict_felder:
            continue
        if k in ("archiviert", "archiviert_am"):
            continue
        if k in ("first_seen", "sources", "macs", "macs_kw", "ip_alt",
                 "uuid_liste", "uuid_kw"):
            continue
        if v in (None, "", [], {}):
            continue
        cur = ziel.get(k)
        if cur in (None, "", [], {}) or (k == "role" and cur == "unknown"):
            ziel[k] = v


def _eigene_identitaet(d):
    s = d or {}
    if (s.get("mac") or s.get("macs") or s.get("uuid")
            or s.get("uuid_liste") or s.get("uuid_kw")):
        return True
    if s.get("agent") or s.get("vmid") or s.get("proxmox_vmid"):
        return True
    if "agent" in (s.get("sources") or []) or "proxmox" in (s.get("sources") or []):
        return True
    q = s.get("quellen")
    if isinstance(q, dict) and (q.get("agent") or q.get("proxmox")):
        return True
    return False


def _macs_von(d):
    s = d or {}
    aus = set()
    for f in ("mac", "macs", "macs_kw"):
        w = s.get(f)
        if isinstance(w, str):
            if w.strip():
                aus.add(w.strip().lower())
        elif isinstance(w, (list, tuple, set)):
            for x in w:
                if str(x or "").strip():
                    aus.add(str(x).strip().lower())
    return aus


def _zwei_eigene_macs(a, b):
    ma, mb = _macs_von(a), _macs_von(b)
    return bool(ma and mb and not (ma & mb))


def merge_duplikate(docs, alte):
    """Ein Geraet, ein Dokument. Die IP ist ein Lease, die MAC bleibt.

    - gleiche MAC unter einer anderen _id: altes Dokument geht unter, first_seen
      und die alte IP wandern ins neue
    - Dokument ohne MAC, dessen Name zu einem Geraet mit MAC gehoert: weg

    : zusaetzlich gleiche IP. GEMESSEN - `172.18.0.1` stand doppelt

    (Docker-Bridge). Zwei Dokumente mit derselben Adresse sind fuer den
    Nutzer eine Zeile, unabhaengig davon, welche Quelle sie angelegt hat.
    """
    nach_mac = {}
    for _id, s in alte.items():
        m = str(s.get("mac") or "").lower()
        if m:
            nach_mac.setdefault(m, []).append(_id)

    neu_ids = {d["asset_key"] for d in docs}

    # Zwei Dokumente mit derselben MAC, die BEIDE in diesem Lauf vorkommen:
    # nicht loeschen. Eine MAC auf zwei aktuellen IPs heisst, dass eine Quelle
    # eine alte Zuordnung mitschleppt - welche, wissen wir nicht. Also stehen
    # lassen und melden, statt zu raten.
    doppelt = []
    for m, ids in nach_mac.items():
        aktuell = [i for i in ids if i in neu_ids]
        if len(aktuell) > 1:
            doppelt.append(f"MAC {m} auf {', '.join(sorted(aktuell))} - nicht zusammengelegt")
    for d in doppelt:
        print(f"[merge] {d}", flush=True)

    weg, meldung, zuordnung, ip_leeren = [], [], {}, {}
    for d in docs:
        m = str(d.get("mac") or "").lower()
        if not m:
            continue
        for alt_id in nach_mac.get(m, []):
            if alt_id == d["asset_key"] or alt_id in neu_ids:
                continue
            alt = alte[alt_id]
            fs = alt.get("first_seen")
            if fs and (not d.get("first_seen") or fs < d["first_seen"]):
                d["first_seen"] = fs
            ip_alt = set(alt.get("ip_alt") or [])
            if alt.get("ip"):
                ip_alt.add(alt["ip"])
            ip_alt.discard(d.get("ip"))
            # Der Agent kennt die Adresse, UniFi und Proxmox nicht. Beim
            # Zusammenfuehren ueber die MAC darf sie nicht verloren gehen.
            if not d.get("ip") and alt.get("ip"):
                d["ip"] = alt["ip"]
                ip_alt.discard(d["ip"])
            if ip_alt:
                d["ip_alt"] = sorted(ip_alt)
            if alt.get("hostname_quelle") == "agent" and d.get("hostname_quelle") != "agent":
                if alt.get("hostname") and alt["hostname"] != d.get("hostname"):
                    d["hostname_alt"] = d.get("hostname")
                d["hostname"] = alt["hostname"]
                d["hostname_quelle"] = "agent"
            _verschmelze_ziel(d, alt)
            weg.append(alt_id)
            zuordnung[alt_id] = d["asset_key"]
            meldung.append(f"{alt_id} in {d['asset_key']} aufgegangen (MAC {m})")

    # GEMESSEN - die Regel "Dokument ohne MAC, dessen Name zu einem

    # Geraet MIT MAC gehoert" galt nur fuer Geraete AUS DIESEM LAUF. Die
    # Proxmox-Eintraege entstehen in einem anderen Lauf (Praesenz,
    # ui/assets.py), die AdGuard-Eintraege ebenfalls. Keiner sieht den
    # anderen - also blieb jedes Paar dauerhaft stehen:
    #     adguard, docker, nginxproxymanager, open-archiver, Beispiel
    #
    # Jetzt: der Vergleich laeuft gegen den GANZEN Bestand (`alte`), nicht
    # nur gegen `docs`. Ein Name, der zu einem Geraet mit MAC gehoert,
    # wird zusammengefuehrt - egal, in welchem Lauf es entstand.
    # gleiche IP in `alte` - ein Dokument. Das mit der MAC gewinnt,

    # sonst das aeltere first_seen. Die Quellen werden vereinigt.
    #
    # ABER: ein Dokument, das in DIESEM Lauf aktiv ist (`neu_ids`), wird
    # nie geloescht. Traegt ein aktives Geraet die Adresse jetzt, ist die
    # gespeicherte IP eines anderen Dokuments veraltet (DHCP-Wechsel): sie
    # wird geleert, das Dokument bleibt mit MAC/Name/Inventar stehen.
    # Vorher wanderte der aktive Verlierer in `weg`, wurde nach dem
    # Schreiben geloescht und im naechsten Lauf neu angelegt.
    ip_aktiv = {}
    for d in docs:
        dip = str(d.get("ip") or "").strip()
        if dip:
            ip_aktiv.setdefault(dip, []).append(str(d.get("asset_key")))
    nach_ip = {}
    for _id, s in alte.items():
        if _id in weg:
            continue
        ip = str(s.get("ip") or "").strip()
        if not ip:
            continue
        nach_ip.setdefault(ip, []).append(_id)
    for ip, ids in nach_ip.items():
        if len(ids) < 2:
            continue
        besitzer = ip_aktiv.get(ip) or []
        if besitzer:
            aktiv_id = str(besitzer[0])
            aktiv_doc = next((d for d in docs
                              if str(d.get("asset_key")) == aktiv_id), None)
            aktiv_src = aktiv_doc if aktiv_doc is not None else (alte.get(aktiv_id) or {})
            if _eigene_identitaet(aktiv_src):
                # Das aktive Geraet hat eine eigene Identitaet. Alte Eintraege,
                # die NUR die IP haben, werden hineingefuehrt; Eintraege mit
                # eigener Identitaet verlieren nur die IP.
                for _id in ids:
                    if str(_id) == aktiv_id or _id in neu_ids or _id in weg:
                        continue
                    alt = alte.get(_id) or {}
                    if _eigene_identitaet(alt):
                        ip_leeren[_id] = {"ip": ip, "besitzer": list(besitzer)}
                        meldung.append(f"{_id}: alte IP {ip} geleert "
                                       f"({aktiv_id} traegt sie)")
                        continue
                    if aktiv_doc is None and aktiv_id in alte:
                        aktiv_doc = dict(alte[aktiv_id]); aktiv_doc["asset_key"] = aktiv_id
                        docs.append(aktiv_doc); neu_ids.add(aktiv_id)
                    if aktiv_doc is not None:
                        _verschmelze_ziel(aktiv_doc, alt)
                        if alt.get("first_seen") and (
                                not aktiv_doc.get("first_seen")
                                or str(alt["first_seen"]) < str(aktiv_doc["first_seen"])):
                            aktiv_doc["first_seen"] = alt["first_seen"]
                    weg.append(_id)
                    zuordnung[_id] = aktiv_id
                    meldung.append(f"{_id} in {aktiv_id} aufgegangen "
                                   f"(IP {ip}, anderer Eintrag nur IP)")
                continue
            # Das aktive Geraet hat nur die IP: in das Geraet mit MAC
            # zusammenfuehren (nicht die IP leeren).
            _mac_ids = [i for i in ids
                        if _eigene_identitaet(alte.get(i))
                        and str((alte.get(i) or {}).get("mac") or "").strip()]
            if _mac_ids:
                _ziel = _mac_ids[0]
                if aktiv_doc is not None:
                    _verschmelze_ziel(alte.get(_ziel) or {}, aktiv_doc)
                for _id in ids:
                    if _id == _ziel or _id in weg:
                        continue
                    alt = alte.get(_id) or {}
                    if _zwei_eigene_macs(alte.get(_ziel), alt):
                        meldung.append(f"{_id} und {_ziel}: zwei eigene "
                                       f"MACs - nicht zusammengefuehrt")
                        continue
                    _verschmelze_ziel(alte.get(_ziel) or {}, alt)
                    weg.append(_id)
                    zuordnung[_id] = _ziel
                    meldung.append(f"{_id} in {_ziel} aufgegangen "
                                   f"(IP {ip}, aktiver Eintrag nur IP)")
                if _ziel not in neu_ids:
                    _sieg = dict(alte.get(_ziel) or {})
                    _sieg.pop("archiviert", None)
                    _sieg.pop("archiviert_am", None)
                    _sieg["asset_key"] = _ziel
                    docs.append(_sieg)
                    neu_ids.add(_ziel)
                if aktiv_doc is not None:
                    try:
                        docs.remove(aktiv_doc)
                    except ValueError:
                        pass
                continue
            for _id in ids:
                if str(_id) in besitzer or _id in neu_ids or _id in weg:
                    continue
                ip_leeren[_id] = {"ip": ip, "besitzer": list(besitzer)}
                meldung.append(f"{_id}: alte IP {ip} geleert "
                               f"({', '.join(sorted(besitzer))} traegt sie)")
            continue
        # Kein aktives Geraet traegt die Adresse: doppelte Altlasten
        # zusammenlegen. Zwei verschiedene eigene MACs: nie.
        _m = {}
        for i in ids:
            for x in _macs_von(alte.get(i)):
                _m.setdefault(x, []).append(i)
        if len(_m) > 1:
            meldung.append(f"IP {ip}: mehrere eigene MACs - nicht zusammengefuehrt")
            continue
        # Sieger: MAC zuerst, dann first_seen
        ids.sort(key=lambda i: (0 if str(alte[i].get("mac") or "").strip()
                                else 1,
                                str(alte[i].get("first_seen") or "9999")))
        sieger = ids[0]
        for _id in ids[1:]:
            if _id in weg or _id in neu_ids:
                continue
            quellen = sorted(set(alte[sieger].get("sources") or [])
                             | set(alte[_id].get("sources") or []))
            alte[sieger]["sources"] = quellen
            _verschmelze_ziel(alte[sieger], alte[_id])
            if sieger not in neu_ids:
                _sieg = dict(alte[sieger])
                _sieg.pop("archiviert", None)
                _sieg.pop("archiviert_am", None)
                _sieg["asset_key"] = sieger
                docs.append(_sieg)
                neu_ids.add(sieger)
            weg.append(_id)
            meldung.append(f"{_id} in {sieger} aufgegangen (IP {ip})")

    namen_mit_mac = {_norm_name(d.get("hostname")) for d in docs
                     if d.get("mac") and d.get("hostname")
                     and not (d.get("mac_randomisiert")
                              or _ist_zufaellige_mac(d.get("mac")))}
    # Auch die vorhandenen Geraete mit MAC zaehlen als Ziel.
    for _id, s in alte.items():
        if _id in weg:
            continue
        if (s.get("mac") and s.get("hostname")
                and not (s.get("mac_randomisiert")
                         or _ist_zufaellige_mac(s.get("mac")))):
            namen_mit_mac.add(_norm_name(s.get("hostname")))

    # MAC <-> IP. Proxmox kennt die MAC des Gasts, die DNS-Seite die

    # IP. Der Name verbindet beide - und die IP darf das auch, wenn ein
    # Geraet mit MAC genau diese Adresse traegt.
    ip_mit_mac = {}
    for d in docs:
        if d.get("mac") and d.get("ip"):
            ip_mit_mac[str(d["ip"])] = d["asset_key"]
    for _id, s in alte.items():
        if _id in weg:
            continue
        if s.get("mac") and s.get("ip"):
            ip_mit_mac.setdefault(str(s["ip"]), _id)

    for _id, s in alte.items():
        if _id in neu_ids or _id in weg or (s.get("mac") or ""):
            continue
        n = _norm_name(s.get("hostname"))
        if n and n in namen_mit_mac:
            # 0.11.309 e: zufaellige MAC - gleicher Name allein reicht nicht.
            _z = next((d for d in docs
                       if d.get("mac") and _norm_name(d.get("hostname")) == n), None)
            if _z is None:
                _z = next((a for i, a in alte.items()
                           if a.get("mac") and _norm_name(a.get("hostname")) == n
                           and i not in weg), None)
            _zsrc = _z or {}
            _zmac = str(_zsrc.get("mac") or "")
            if _zwei_eigene_macs(s, _zsrc):
                print(f"[merge] {_id}: zwei verschiedene eigene MACs - "
                      f"nicht zusammengefuehrt", flush=True)
                continue
            if (_zsrc.get("mac_randomisiert")
                    or _ist_zufaellige_mac(_zmac)):
                _uu = set(s.get("uuid_liste") or [])
                if s.get("uuid"):
                    _uu.add(s.get("uuid"))
                _zu = set(_zsrc.get("uuid_liste") or [])
                if _zsrc.get("uuid"):
                    _zu.add(_zsrc.get("uuid"))
                _beleg = bool((s.get("ip") and str(s.get("ip"))
                               == str(_zsrc.get("ip") or ""))
                              or (_uu & _zu))
                if not _beleg:
                    print(f"[merge] {_id}: Name {n} allein reicht bei "
                          f"zufaelliger MAC nicht - nicht zusammengefuehrt",
                          flush=True)
                    continue
            weg.append(_id)
            # Ziel: das Dokument mit dieser MAC und diesem Namen - im
            # laufenden Satz oder im Bestand.
            ziel = next((d["asset_key"] for d in docs
                         if d.get("mac") and _norm_name(d.get("hostname")) == n),
                        None)
            if not ziel:
                ziel = next((i for i, a in alte.items()
                             if a.get("mac") and _norm_name(a.get("hostname")) == n
                             and i not in weg), None)
            if ziel:
                zuordnung[_id] = ziel
                # Das Duplikat ohne MAC bringt die Adresse mit, das Geraet
                # mit MAC hat oft keine (UniFi/Proxmox liefern nur die MAC).
                ziel_doc = next((d for d in docs if d.get("asset_key") == ziel), None)
                if ziel_doc is None and ziel in alte:
                    ziel_doc = dict(alte[ziel]); ziel_doc["asset_key"] = ziel
                    docs.append(ziel_doc)
                if ziel_doc is not None and not ziel_doc.get("ip") and s.get("ip"):
                    ziel_doc["ip"] = s["ip"]
            meldung.append(f"{_id} ({s.get('hostname')}) war ein Duplikat ohne MAC")
            continue
        # gleiche Adresse wie ein Geraet mit MAC -> Duplikat.
        # Ausnahme: die IP wurde oben schon als veraltet geleert (aktives
        # Geraet traegt sie jetzt) - dann ist das Dokument kein Duplikat
        # und bleibt mit seiner MAC/Historie stehen.
        if _id in ip_leeren:
            continue
        if s.get("ip") and str(s["ip"]) in ip_mit_mac:
            ziel = ip_mit_mac[str(s["ip"])]
            if ziel != _id and ziel not in weg:
                # Das Geraet mit MAC bleibt - aber es erbt die Adresse des
                # Duplikats. Sonst steht ein Geraet ohne IP da, obwohl die
                # Adresse bekannt war (Heimdall: Agent meldet 10.0.20.5,
                # UniFi und Proxmox nur die MAC).
                ziel_doc = next((d for d in docs if d.get("asset_key") == ziel), None)
                if ziel_doc is None and ziel in alte:
                    ziel_doc = dict(alte[ziel])
                    ziel_doc["asset_key"] = ziel
                    docs.append(ziel_doc)
                if ziel_doc is not None and not ziel_doc.get("ip"):
                    ziel_doc["ip"] = s["ip"]
                weg.append(_id)
                zuordnung[_id] = ziel
                meldung.append(f"{_id} ({s['ip']}) war ein Duplikat: "
                               f"Adresse gehoert zu {ziel} mit MAC")

    return weg, meldung, zuordnung, ip_leeren


# ---------- Aufbau ----------
def ensure_index():
    if client.indices.exists(index=INDEX):
        client.indices.put_mapping(index=INDEX, body=MAPPING); return
    client.indices.create(index=INDEX, body={
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": MAPPING})
    print(f"[init] Index {INDEX}", flush=True)

def _ohne_none(doc, geschuetzt=("hostname", "mac", "vendor", "vlan",
                               "network", "ip", "hostname_quelle")):
    """None-Werte raus, aber leere Felder nicht neu setzen.

    Warum je Feld und nicht pauschal: `top_domains: []` ist eine Aussage
    ("keine Domains gesehen"). `hostname: None` ist keine - es heisst nur,
    dass diese Quelle den Namen nicht kennt. Ein Teil-Update mit None
    loescht den Namen, den eine andere Quelle geliefert hat.
    """
    out = {}
    for k, v in doc.items():
        # Felder mit Unterstrich sind Zwischenwerte, nicht fuer den Index.
        if k.startswith("_"):
            continue
        if v is None:
            if k in geschuetzt:
                # Identitaetsfelder: gar nicht schreiben, statt null.
                continue
            continue
        out[k] = v
    return out


OVERRIDE_FELDER = ("hostname_override", "merge_override",
                  "split_override", "archiviert", "archiviert_am")


def _nicht_gefunden(e):
    return (getattr(e, "status_code", None) == 404
            or "404" in str(e) or "NotFound" in type(e).__name__)


def _first_seen_niemals_spaeter(alt_fs, ev, updated_at):
    """first_seen nie spaeter als die erste Verbindung aus UniFi."""
    fs = alt_fs
    if ev:
        try:
            if not fs or str(ev) < str(fs):
                fs = str(ev)
        except Exception:
            pass
    return fs or updated_at


def lade_overrides(client, index):
    """Alle Overrides aus dem Index. Ein Lauf, nicht ein Abruf je Asset.

    Warum alle: 166 Dokumente mit `size: 2000` sind billiger als 166
    Einzelabrufe, und der Lauf braucht sie ohnehin fuer `alte`.
    """
    out = {}
    # -11: GEMESSEN - size 3000 ohne Pagination. Bei mehr Overrides

    # fehlten die restlichen, und die betroffenen Assets wurden ohne ihre
    # Ueberschreibung verarbeitet.
    try:
        _nach = None
        while True:
            _k = {
                "size": 1000,
                "sort": [{"_id": "asc"}],
                "_source": list(OVERRIDE_FELDER),
                "query": {"bool": {"should": [
                    {"exists": {"field": "hostname_override"}},
                    {"exists": {"field": "merge_override"}},
                    {"exists": {"field": "split_override"}},
                ]}},
            }
            if _nach:
                _k["search_after"] = _nach
            r = client.search(index=index, body=_k)
            _seite = r["hits"]["hits"]
            for h in _seite:
                out[h["_id"]] = h["_source"]
            if len(_seite) < 1000:
                break
            _nach = _seite[-1].get("sort")
            if not _nach:
                raise RuntimeError("Bestand unvollstaendig (sort fehlt)")
    except Exception as e:
        if _nicht_gefunden(e):
            return {}
        print(f"[override] nicht lesbar: {str(e)[:80]}", flush=True)
        raise
    return out


def wende_override_an(asset, ov):
    """Regel 1: der Name von Hand gewinnt. Regel 4: archiviert bleibt.

    Gibt eine Liste von Aenderungen zurueck (fuer das Log).
    """
    if not ov:
        return []
    aenderungen = []

    if ov.get("hostname_override"):
        alt = asset.get("hostname")
        asset["hostname"] = ov["hostname_override"]
        asset["hostname_quelle"] = "override"
        if alt and alt != ov["hostname_override"]:
            aenderungen.append(f"name {alt!r} -> {ov['hostname_override']!r}")

    if ov.get("split_override"):
        # Ein getrenntes Asset behaelt seinen Namen, verliert aber ip_alt.
        if asset.get("ip_alt"):
            asset["ip_alt"] = []
            aenderungen.append("ip_alt aufgeloest (split_override)")
        asset["split_override"] = True

    if ov.get("archiviert"):
        # Regel 4: ein archiviertes Asset taucht nicht als "neu" auf.
        asset["archiviert"] = True
        if ov.get("archiviert_am"):
            asset["archiviert_am"] = ov["archiviert_am"]
        aenderungen.append("archiviert (override)")

    return aenderungen


# GEMESSEN - 13.879 Flows in 15 Minuten, 0 Assets. Der Collector

# schreibt Flows nach ndr-flow, und `darf_auftauchen()` kannte nur UniFi,
# den Agenten und AdGuard. Ein interner Absender mit Verkehr fiel auf
# "keine_quelle" - er war nie ein Asset.
#
# Hier die Absender aus den Flows holen: interne Adressen, die in den
# letzten 24 h Verkehr erzeugt haben, mit Volumen. Keine neue Ablage -
# dieselben Dokumente, ein anderer Leser.
FLOW_INDEX = os.getenv("FLOW_INDEX", "ndr-flow")


# Die Terms-Aggregation hat einen Deckel (size). Ohne Paging ist

# "2000 Absender" nicht von "genau 2000" zu unterscheiden - die Zahl war
# verdaechtig, und niemand konnte sagen, ob mehr da sind.
FLOW_ABSENDER_MAX = int(os.getenv("NGHLS_FLOW_ABSENDER_MAX", "2000"))


def flow_absender(stunden=24):
    """{ip: bytes} - interne Absender mit Verkehr. Niemals eine Ausnahme.

    : paginiert ueber eine composite-Aggregation. Gibt zurueck, ob

    der Deckel erreicht wurde, damit die Meldung "mindestens N" sagen
    kann statt einer Zahl, die nach "genau" aussieht.
    """
    aus = {}
    nach = None
    erreicht = False
    versuche = 0
    try:
        while versuche < 20:
            versuche += 1
            body = {
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": f"now-{stunden}h"}}},
                "aggs": {"src": {
                    # composite statt terms - damit laesst sich

                    # nach dem letzten Bucket weiterblaettern.
                    "composite": {
                        "size": min(1000, FLOW_ABSENDER_MAX),
                        "sources": [{"ip": {"terms": {"field": "src_ip"}}}],
                    },
                    "aggs": {"bytes": {"sum": {"field": "bytes"}}},
                }},
            }
            if nach:
                body["aggs"]["src"]["composite"]["after"] = nach
            r = client.search(index=FLOW_INDEX, body=body)
            agg = r.get("aggregations", {}).get("src", {})
            buckets = agg.get("buckets", [])
            if not buckets:
                break
            for b in buckets:
                ip = str((b.get("key") or {}).get("ip") or "")
                if ip:
                    aus[ip] = int(float(b.get("bytes", {}).get("value") or 0))
            nach = agg.get("after_key")
            if len(aus) >= FLOW_ABSENDER_MAX:
                erreicht = True
                break
            if not nach:
                break
    except Exception as e:
        # Kein Flow-Index (frische Installation ohne Collector): das ist
        # kein Fehler, aber es darf nicht wie "keine Daten" aussehen.
        print(f"[flow] Absender nicht lesbar: {str(e)[:80]}", flush=True)
    _FLOW_ZUSTAND["gedeckelt"] = erreicht
    return aus


# war die Zahl gedeckelt? Die Meldung im build() liest das.

_FLOW_ZUSTAND = {"gedeckelt": False}


def _quellen_fuer(ip, gruende, hat_unifi):
    """: welche Quelle hat dieses Asset wirklich geliefert?


    `darf_auftauchen` nennt den Grund: "unifi", "agent", "adguard_aktiv"
    oder "flow". Daraus wird die Quellenliste - nicht aus einer festen
    Annahme. Ein reines Flow-Geraet ist `flow`, kein `adguard`.
    """
    aus = set()
    g = gruende.get(ip) or ""
    if g == "unifi":
        aus.add("unifi")
    elif g == "agent":
        aus.add("agent")
    elif g == "adguard_aktiv":
        aus.add("adguard")
    elif g == "flow":
        # Ein Flow-Absender ist ein Geraet im Netz - die Quelle ist der
        # Flow-Sammler. `udm` waere die Geraetebezeichnung; `flow` ist
        # ehrlicher, weil es auch softflowd sein kann.
        aus.add("flow")
    # Was der Bestand schon wusste, bleibt: hat UniFi das Geraet, ist es
    # ein UniFi-Geraet, auch wenn der Grund "agent" war.
    if hat_unifi:
        aus.add("unifi")
    if not aus:
        # Unbekannter Grund: nicht raten. AdGuard war die alte Annahme -
        # hier steht lieber "unbekannt" als eine Luege.
        aus.add("unbekannt")
    return aus


def _settings_wert(name, standard=""):
    """Ein Wert aus settings.json (Fallback Umgebung), nur lesen."""
    try:
        import json as _json
        pfad = os.getenv("SETTINGS_FILE", "/app/data/settings.json")
        with open(pfad, encoding="utf-8") as f:
            d = _json.load(f) or {}
        if name in d and d[name] is not None:
            return d[name]
    except Exception:
        pass
    return os.getenv(name, standard)


def _eigene_cidrs():
    """Eigene Netze aus rest/networkconf und Einstellungen (INTERNAL_CIDR)."""
    aus = []
    for n in (UNIFI_NETZE or []):
        for f in ("ip_subnet", "subnet", "ipSubnet"):
            w = str((n or {}).get(f) or "").strip()
            if "/" in w:
                aus.append(w)
                break
    for t in str(os.getenv("INTERNAL_CIDR", "") or "").split(","):
        t = t.strip()
        if "/" in t:
            aus.append(t)
    return aus


def _ist_platzhalter(wert):
    try:
        import bereinigen as _b
        return _b.ist_platzhalter(wert)
    except Exception:
        return str(wert or "").strip().lower() in ("0.0.0.0", "::")


def _ist_zufaellige_mac(mac):
    try:
        import bereinigen as _b
        return _b.ist_zufaellige_mac(mac)
    except Exception:
        return False


def _ist_intern(ip):
    """: private Adresse? Ein Fehler ist ein FEHLER, kein "extern".


    GEMESSEN - `ipaddress` war nicht importiert. Der `except` schluckte
    den NameError, die Funktion gab fuer jede Adresse False zurueck und
    jedes Flow-Geraet galt als extern. Der Befund sah wie "keine
    internen Absender" aus.

    Jetzt: `ipaddress` ist importiert, und ein NameError wird NICHT mehr
    als "extern" verkauft - er wird gemeldet und zaehlt als unbekannt
    (die Adresse wird dann nicht aufgenommen, aber man sieht warum).
    """
    try:
        return ipaddress.ip_address(str(ip)).is_private
    except ValueError:
        # keine gueltige Adresse - das ist ein echter "nein"-Fall
        return False
    except Exception as e:
        print(f"[flow] _ist_intern({ip!r}) nicht beurteilbar: "
              f"{str(e)[:80]}", flush=True)
        return False


def build():
    now = datetime.now(timezone.utc).isoformat()
    # alle AdGuard-Instanzen, nicht nur die erste.

    ag = fetch_adguard_alle()
    if not ag:
        # Ohne AdGuard (nicht eingerichtet oder keine Instanz antwortet)
        # liefert fetch_adguard_alle() None. Danach brach `ag["clients"]`
        # den ganzen Lauf ab, bevor ein einziges Asset entstand. Ein leeres
        # AdGuard-Ergebnis ist kein Fehler: UniFi, Agent und Flow genuegen.
        ag = {"clients": {}, "named": {}, "ip_queries": {},
              "ip_blocked": {}, "ip_domains": {}, "ip_zeiten": {},
              "stats": {}}
    uni = fetch_unifi()
    vom_agent = agent_namen()
    flows = flow_absender()

    uni_by_ip = {u["ip"]: u for u in uni.values() if u.get("ip")}
    uni_by_mac = {u["mac"]: u for u in uni.values() if u.get("mac")}
    # Adressen, die zum Gateway gehoeren, sind keine eigenen Geraete.
    reserviert = set()
    for _u in uni.values():
        for _w in list(_u.get("ips") or []) + list(_u.get("wan_ips") or []):
            if _w and str(_w) != str(_u.get("ip") or ""):
                reserviert.add(str(_w))
        if _u.get("wan_ip") and str(_u.get("wan_ip")) != str(_u.get("ip") or ""):
            reserviert.add(str(_u.get("wan_ip")))

    # UDM ist die Wahrheit, AdGuard ergaenzt nur mit AKTIVER Abfrage.

    # Vorher kam jede IP aus AdGuards `named`-Liste herein - auch ein
    # handgepflegter Name ohne Geraet. Das waren die 30 Leichen.
    # drei Quellen - UDM zuerst, AdGuard ergaenzt, der Agent auch.

    # `vom_agent` ist seit langem da (agent_namen) und wurde bisher nur
    # fuer Namen benutzt, nicht fuer die Aufnahme.
    agent_ips = set((vom_agent or {}).keys())
    # Absender aus den Flows zaehlen mit - sie haben Verkehr

    # erzeugt, das ist eine Quelle.
    kandidaten = (set(ag["clients"]) | set(ag["named"])
                  | set(ag["ip_queries"]) | set(uni_by_ip) | agent_ips
                  | set(flows))
    all_ips = set()
    # GEMESSEN - `sources` stand fest auf {"adguard"} | {"unifi"},

    # und der Grund der Aufnahme (`darf_auftauchen` liefert ihn) wurde
    # verworfen. Ein Asset, das NUR aus einem Flow entstand, stand danach
    # als AdGuard-Geraet da, obwohl es nie eine DNS-Abfrage gab.
    # Jetzt: Grund je IP merken und daraus die Quelle bilden.
    aufnahme_grund = {}
    abgelehnt = {"nur_name": [], "keine_quelle": []}
    for _ip in kandidaten:
        _ok, _grund = t95.darf_auftauchen(_ip, uni_by_ip, ag,
                                          agent_ips=agent_ips,
                                          flow_ips=set(flows),
                                          intern=_ist_intern)
        if _ok:
            if str(_ip) in reserviert:
                continue
            all_ips.add(_ip)
            aufnahme_grund[_ip] = _grund
        else:
            abgelehnt.setdefault(_grund, []).append(_ip)
    if flows:
        # "2000" sah nach "genau 2000" aus. Wenn der Deckel

        # erreicht ist, sagen wir es.
        _zusatz = (f" (Deckel {FLOW_ABSENDER_MAX} erreicht - es koennen "
                   f"mehr sein)" if _FLOW_ZUSTAND.get("gedeckelt") else "")
        print(f"[flow] {len(flows)} interne(r) Absender mit Verkehr"
              f"{_zusatz}", flush=True)
    # die Zaehlung, die der Auftrag verlangt - vorher/nachher.

    if abgelehnt.get("link_local"):
        print(f"[t462] {len(abgelehnt['link_local'])} Link-Local-Adresse(n) "
              f"verworfen (fe80::/10 ist kein Geraet)", flush=True)
    if abgelehnt.get("nur_name"):
        print(f"[t95] {len(abgelehnt['nur_name'])} IP(s) nur als AdGuard-Name "
              f"ohne DNS-Abfrage - kein Asset", flush=True)
        for _ip in sorted(abgelehnt["nur_name"])[:5]:
            print(f"[t95]   {_ip}: "
                  f"{(ag.get('named') or {}).get(_ip, '?')}", flush=True)

    # Befund 15.11.: UniFi liefert Geraete OHNE aktuelle IP ("Alexa
    # Badezimmer  ip: None  mac: 4c:53:..."). Sie fielen aus `all_ips`
    # heraus, und ihr AdGuard-Dokument (ohne MAC, ohne Namen) blieb
    # uebrig. Ergebnis: Identitaet weg.
    #
    # Diese Geraete bekommen einen eigenen Schluessel: `mac:<mac>`.
    # Die MAC ist die Identitaet, die IP nur die aktuelle Adresse.
    ohne_ip = []
    for mac, u in uni_by_mac.items():
        if u.get("ip"):
            continue
        ohne_ip.append((mac, u))

    docs = []

    for ip in sorted(all_ips):
        u = uni_by_ip.get(ip)
        mac = (u or {}).get("mac")
        u2 = uni_by_mac.get(mac) if mac else None
        base = u or u2 or {}

        # Reihenfolge nach Verlaesslichkeit: der Rechner selbst, dann der
        # Controller (Name kommt vom Geraet/DHCP), dann AdGuard. AdGuard haelt
        # Client-Namen ueber IPs fest und schleppt sie durch IP-Wechsel weiter -
        # so wurde ein PC zu "Alexa Badezimmer" und ein Lautsprecher zu "Kamera
        # Flur".
        if vom_agent.get(ip):
            name, quelle = t38.saeubere_name(vom_agent[ip]), "agent"
        elif base.get("hostname"):
            name, quelle = t38.saeubere_name(base["hostname"]), "unifi"
        elif ag["named"].get(ip):
            name, quelle = t38.saeubere_name(ag["named"][ip]), "adguard"
        else:
            name, quelle = None, None
        vendor = base.get("oui") or vendor_for_mac(mac)
        q = ag["ip_queries"].get(ip) or ag["clients"].get(ip, 0)
        blocked = ag["ip_blocked"].get(ip, 0)
        domains = sorted(ag["ip_domains"].get(ip, set()))

        asset = {
            # MAC gewinnt: die IP ist ein Lease. Ohne MAC bleibt die IP.
            "asset_key": str(mac or "").strip().lower() or ip,
            "ip": ip, "mac": mac,
            "hostname": name,
            "hostname_quelle": quelle,
            "vendor": vendor,
            "geraetetyp": base.get("geraetetyp"),
            "vlan": base.get("vlan"),
            "network": base.get("network"),
            # die Quelle folgt dem Grund der Aufnahme, nicht

            # einer festen Annahme. Mehrfachgruende werden gesammelt,
            # vorhandene Quellen nicht ueberschrieben.
            "sources": sorted(_quellen_fuer(ip, aufnahme_grund,
                                            bool(base))),
            "adguard": {"queries": q, "blocked": blocked,
                        "named": ag["named"].get(ip)},
            "dns": {"unique_domains": len(domains),
                    "blocked": blocked},
            "top_domains": domains[:20],
            "first_seen": now, "updated_at": now,
        }
        if base.get("ips"):
            asset["ips"] = list(base.get("ips") or [])
        if base.get("wan_ip"):
            asset["wan_ip"] = base.get("wan_ip")
        if base.get("wan_ips"):
            asset["wan_ips"] = list(base.get("wan_ips") or [])
        # `last_seen` kommt aus dem BELEG, der das Geraet gesehen

        # hat - nicht aus der Uhrzeit des Sammellaufs. Ein Lauf, der ein
        # Geraet nicht sieht, darf `last_seen` nicht anfassen.
        #
        # Was ein Geraet sichtbar macht, in dieser Reihenfolge:
        #   Agent meldet       -> jetzt (er hat gerade berichtet)
        #   UniFi kennt es     -> Unifis eigener Zeitstempel
        #   AdGuard sah es     -> jetzt (die Abfrage kam in diesem Lauf)
        #   sonst              -> kein neuer Beleg, alter Wert bleibt
        if vom_agent.get(ip):
            asset["last_seen"] = now
            asset["last_seen_quelle"] = "agent"
        elif base.get("last_seen"):
            asset["last_seen"] = base["last_seen"]
            asset["last_seen_quelle"] = "unifi"
        elif q:
            asset["last_seen"] = now
            asset["last_seen_quelle"] = "adguard"
        else:
            # Kein Beleg in diesem Lauf. Der alte Wert bleibt stehen.
            asset["last_seen_quelle"] = None

        if base:
            asset["unifi"] = {k: base.get(k) for k in
                              ["tx_bytes", "rx_bytes", "is_wired",
                               "network"] if base.get(k)}
            # unifi.last_seen ist im Mapping long (Epoch). base liefert
            # inzwischen eine ISO-Zeit - ohne Umrechnung wird jedes
            # UniFi-Asset beim Bulk-Update abgelehnt.
            _ul = base.get("last_seen")
            if _ul not in (None, ""):
                if isinstance(_ul, str):
                    try:
                        _ul = int(datetime.fromisoformat(
                            _ul.replace("Z", "+00:00")).timestamp())
                    except ValueError:
                        _ul = None
                if _ul:
                    asset["unifi"]["last_seen"] = int(_ul)
            # F: die Praesenz braucht diese Werte, aber nicht im

            # Dokument. Deshalb mit Unterstrich - `_ohne_none` und der
            # Bulk-Schreiber sehen sie, der Index nicht.
            asset["_online"] = base.get("online")
            asset["_unifi_last_seen"] = base.get("last_seen")
            asset["_unifi_first_seen"] = base.get("first_seen")
            asset["_nur_bekannt"] = base.get("nur_bekannt")
        asset["role"] = derive_role(asset, q)
        docs.append(asset)

    # Geraete ohne IP: Schluessel `mac:<mac>`. Eigener Zweig, damit die
    # Schleife oben (je IP) unveraendert bleibt.
    for mac, u in ohne_ip:
        schluessel = (mac if str(u.get("geraetetyp") or "").lower() in
                      ("udm", "ugw", "usg", "uxg") else f"mac:{mac}")
        name = u.get("hostname") or u.get("name") or None
        quelle = "unifi" if name else None
        asset = {
            "asset_key": schluessel,
            "ip": None,
            "mac": mac,
            "hostname": t38.saeubere_name(name) if name else None,
            "hostname_quelle": quelle,
            "vendor": u.get("oui") or vendor_for_mac(mac),
            "vlan": u.get("vlan"),
            "network": u.get("network"),
            "sources": ["unifi"],
            "ip_alt": [],
            "adguard": {"queries": 0, "blocked": 0, "named": None},
            "dns": {"unique_domains": 0, "blocked": 0},
            "top_domains": [],
            "first_seen": now, "last_seen": now, "updated_at": now,
            "ips": list(u.get("ips") or []) or None,
            "wan_ip": u.get("wan_ip") or None,
            "wan_ips": list(u.get("wan_ips") or []) or None,
            "unifi": {k: u.get(k) for k in
                      ["tx_bytes", "rx_bytes", "is_wired", "last_seen",
                       "network"] if u.get(k)},
            "_online": u.get("online"),
            "_unifi_last_seen": u.get("last_seen"),
            "_unifi_first_seen": u.get("first_seen"),
            "_nur_bekannt": not u.get("online"),
        }
        asset["role"] = derive_role(asset, 0)
        asset["_nur_mac"] = True
        docs.append(asset)

    # F: Praesenz und Archiv. Ein Archiv ist kein Loeschen.

    for asset in docs:
        roh = {
            "online": asset.get("_online"),
            "last_seen": asset.get("_unifi_last_seen"),
            "first_seen": asset.get("_unifi_first_seen"),
        }
        if roh.get("last_seen") or roh.get("online") is not None:
            asset["praesenz"] = t38.baue_praesenz(roh)
        # der Archiv-Check nur, wenn es ein praesenz gibt. Ein

        # Eintrag ohne Quelle hat keins - er bekommt seine Frist im
        # Nachzug weiter unten (quelle="keine").
        if asset.get("praesenz"):
            arch, wann, zurueck = t38.archiv_entscheidung(asset["praesenz"])
            if arch:
                asset["archiviert"] = True
                asset["archiviert_am"] = wann
            elif zurueck:
                asset["_archiv_aufheben"] = True
        # D: randomisierte MAC erkennen. Das iPhone wuerfelt pro

        # WLAN eine neue - wer darauf zusammenlegt, verschmilzt Fremdes.
        if asset.get("mac"):
            asset["mac_randomisiert"] = t38.mac_randomisiert(asset["mac"])

        uu = asset.get("uuid_liste") or ([] if not asset.get("uuid")
                                         else [asset.get("uuid")])
        if not uu and (not asset.get("mac")
                       or asset.get("mac_randomisiert")):
            asset["identifikation"] = "schwach"
        elif asset.get("mac") or uu:
            asset["identifikation"] = "sicher"


    # Ein Name ohne MAC, den es auch mit MAC gibt, ist ein Duplikat (alte IP,
    # AdGuard-Client ohne Geraet). Er wird gar nicht erst geschrieben.
    namen_mit_mac = {_norm_name(d.get("hostname")) for d in docs
                     if d.get("mac") and d.get("hostname")
                     and not (d.get("mac_randomisiert")
                              or _ist_zufaellige_mac(d.get("mac")))}
    vorher = len(docs)
    docs = [d for d in docs
            if d.get("mac") or _norm_name(d.get("hostname")) not in namen_mit_mac]
    if len(docs) != vorher:
        print(f"[merge] {vorher - len(docs)} Duplikat(e) ohne MAC verworfen", flush=True)

    return docs


# Aufbewahrung. Einmal am Tag, nicht bei jedem Poll.

BEWAHRUNG_TAKT = 24 * 3600
_bewahrung_letzte = [0.0]
# Flows haben einen eigenen Takt (10 Minuten), weil `ndr-flow` um

# Groessenordnungen schneller waechst als `ndr-syslog` und ein Lauf am Tag
# nicht hinterherkaeme.
_flow_bewahrung_letzte = [0.0]



# W2: unbekannte MAC im WLAN. Eigener Takt - die Aggregation ueber 7 Tage
# ist nicht teuer, aber sie muss nicht jede Minute laufen.
W2_TAKT = 3600
_w2_letzte = [0.0]


def _menschlich_geschlossen(client, did, index="ndr-alerts"):
    """: wurde dieser Alarm schon von Hand geschlossen?"""

    try:
        d = client.get(index=index, id=did)
        s = d.get("_source") or {}
    except Exception:
        return False
    if s.get("whitelisted_by"):
        return True
    return str(s.get("status") or "open") not in ("open", "acknowledged")


def w2_runde(client):
    """Meldet neue MACs, die in keinem Asset stehen."""
    import time as _t
    if _t.time() - _w2_letzte[0] < W2_TAKT:
        return 0
    _w2_letzte[0] = _t.time()
    try:
        alarme = w2.alarme(client, index_syslog=SYSLOG_INDEX, index_assets=INDEX)
    except Exception as e:
        print(f"[w2] Runde: {str(e)[:110]}", flush=True)
        return 0
    if not alarme:
        return 0
    for a in alarme:
        doc = dict(a)
        did = doc.pop("_id", None)
        # ein geschlossener Alarm bleibt geschlossen. Sonst setzte

        # jeder Lauf `status: open` und der Nutzer konnte die WLAN-Meldung
        # nie loswerden.
        if did and _menschlich_geschlossen(client, did):
            continue
        try:
            if did:
                client.index(index="ndr-alerts", id=did, body=doc,
                             refresh=False)
            else:
                client.index(index="ndr-alerts", body=doc, refresh=False)
        except Exception as e:
            print(f"[w2] schreiben {did}: {str(e)[:90]}", flush=True)
    print(f"[w2] {len(alarme)} unbekannte MAC(s) im WLAN gemeldet", flush=True)
    try:
        alt = w2.ziehe_zurueck(client, w2.lade_bekannte(client, INDEX))
        if alt:
            print(f"[w2] {alt} Alarm(e) zurueckgezogen, MAC inzwischen Asset",
                  flush=True)
    except Exception as e:
        print(f"[w2] Zurueckziehen: {str(e)[:100]}", flush=True)
    return len(alarme)


# ---------------------------------------------------------------- ----

# Fritzbox: Link jede Runde, Geraete alle 15 Minuten. Harrys Module
# (discovery/fritzbox.py, discovery/geraete.py) waren fertig, aber niemand
# rief sie auf - hier haengen sie in der Schleife.
_FB = {"box": None, "letzte_liste": 0.0, "letzter_link": None,
       "gemeldet": False}


def _fb_host(box):
    """Die Adresse der Box ohne Schema und Port - fuer source_ip."""
    from urllib.parse import urlparse
    return (urlparse(box.url).hostname or "").strip()


def _fritzbox_ereignis(client, box, art, wert, text):
    """Ein Zustandswechsel als Ereignis, im Format der Syslog-Zeilen."""
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    doc = {
        "@timestamp": jetzt,
        "source_ip": _fb_host(box),
        "source_kind": "fritzbox",
        "event_type": art,
        "severity": "info" if wert in ("Up", "Connected") else "warning",
        "device": box.modell or "FRITZ!Box",
        "message": text,
        "raw": text,
        "wert": wert,
    }
    try:
        client.index(index="ndr-syslog", body=doc, refresh=False)
        print(f"[fritzbox] {art}: {text}", flush=True)
    except Exception as e:
        print(f"[fritzbox] Ereignis nicht schreibbar: {str(e)[:90]}", flush=True)


def fritzbox_runde(client):
    """: Die Fritzbox lesen. Wirft nie, meldet einmal."""

    global FRITZ_NETZE
    import fritzbox as fbmod
    import geraete as gmod

    box = _FB["box"]
    # GEMESSEN - `Fritzbox()` wurde OHNE Argumente gebaut, und die

    # Klasse liest nur os.getenv. Die Werte stehen aber in
    # config/quellen.env (`_QU`), im Container ist die Umgebung LEER:
    #     aus Datei: http://10.0.50.254 | user: homer | pass: True
    #     in Umgebung: LEER
    # Ergebnis: box.user und box.passwort blieben leer, die Runde endete
    # bei "kein Zugang gesetzt" - und das wurde nur EINMAL gemeldet.
    #
    # Jetzt: die Werte aus derselben Ablage wie alles andere. Kein neuer
    # Mechanismus, keine zweite Quelle.
    _fb_url = _w("FRITZBOX_URL")
    _fb_user = _w("FRITZBOX_USER")
    _fb_pass = _w("FRITZBOX_PASS")
    _fb_signatur = (_fb_url, _fb_user, _fb_pass)
    if box is not None and _FB.get("signatur") != _fb_signatur:
        # Die Zugangsdaten haben sich geaendert (Assistent schreibt die
        # Datei): neuen Client bauen statt den alten mit leeren Werten
        # weiterlaufen zu lassen.
        box = None
        _FB["box"] = None
        _FB["gemeldet"] = False
    if box is None:
        box = fbmod.Fritzbox(_fb_url or None, _fb_user or None,
                             _fb_pass or None)
        _FB["box"] = box
        _FB["signatur"] = _fb_signatur
        if not (box.user and box.passwort):
            # den Grund nennen, und was gelesen wurde - ohne das

            # Passwort. "kein Zugang gesetzt" half niemandem.
            print(f"[fritzbox] kein Zugang gesetzt "
                  f"(URL {'gesetzt' if _fb_url else 'fehlt'}, "
                  f"Benutzer {'gesetzt' if _fb_user else 'fehlt'}, "
                  f"Kennwort {'gesetzt' if _fb_pass else 'fehlt'} in "
                  f"{QUELLEN})", flush=True)
            _FB["gemeldet"] = True
            return
        box.erkenne()
        print(f"[fritzbox] {box.modus_text()} ({_fb_host(box)})", flush=True)
        if box.letzter_fehler:
            print(f"[fritzbox] {box.letzter_fehler}", flush=True)

    if not (box.user and box.passwort):
        return

    # 1. Leitungszustand
    link = box.link() or {}
    zustand = (link.get("status") or "").strip()
    if zustand:
        if _FB["letzter_link"] and zustand != _FB["letzter_link"]:
            _fritzbox_ereignis(
                client, box, "fritzbox_link", zustand,
                f"Leitung {_FB['letzter_link']} -> {zustand}"
                f" ({link.get('typ') or 'unbekannt'})")
        _FB["letzter_link"] = zustand

    # 2. WAN-IP, nur im Router-Modus
    ip = box.wan_ip() if box.modus == "router" else None
    if ip and ip != _FB.get("wan_ip"):
        if _FB.get("wan_ip"):
            _fritzbox_ereignis(client, box, "fritzbox_wan_ip", ip,
                               f"Neue externe Adresse: {ip}")
        _FB["wan_ip"] = ip

    # 3. Geraeteliste alle 15 Minuten
    jetzt = time.time()
    if jetzt - _FB["letzte_liste"] < 900:
        return
    _FB["letzte_liste"] = jetzt
    try:
        hosts = box.hosts()
        try:
            FRITZ_NETZE = list(box.netze() or [])
        except Exception as e:
            print(f"[fritzbox] Netze: {str(e)[:90]}", flush=True)
        cidr = os.getenv("INTERNAL_CIDR", "") or gmod.STANDARD_CIDR
        z = gmod.uebernimm(client, hosts, _fb_host(box), cidr)
        print(f"[fritzbox] {len(hosts)} Geraete aus der Box: {z}", flush=True)
    except Exception as e:
        print(f"[fritzbox] Geraeteliste: {str(e)[:110]}", flush=True)


def bewahrung_faellig(jetzt=None):
    """: faellig, wenn der letzte ERFOLGREICHE Lauf (Wanduhr) 24 h her ist.


    GEMESSEN - Bewahrung lief 17.12. um 08:03 (Log), der Stempel scheiterte
    an OpenSearch (Container-Start schneller als die Datenbank). Der
    naechste Versuch stand 24 h spaeter nur, weil `_bewahrung_letzte[0]`
    beim Lauf gesetzt wurde - ohne Rücksicht auf den Stempel. Ein Neustart
    setzte die Uhr ausserdem zurueck.

    Jetzt zaehlt der Stempel `ndr-system/_doc/plan-bewahrung` (@timestamp).
    Fehlt er, ist die Bewahrung faellig. Ein Lauf, dessen Stempel offen
    ist (merke scheiterte), bleibt faellig - er wird in der naechsten
    Runde wiederholt.
    """
    import time as _t
    jetzt_ts = jetzt if jetzt is not None else _t.time()
    if "bewahrung" in getattr(zeitplan, "_OFFEN", {}):
        return True
    letzter = zeitplan.letzter_stempel("bewahrung")
    if letzter is None:
        return True
    try:
        return (jetzt_ts - letzter.timestamp()) >= BEWAHRUNG_TAKT
    except Exception:
        return True


def bewahrung_runde(trockenlauf=None):
    """Raeumt auf, wenn es faellig ist. Schreibt eine Zeile je Quelle.

    `trockenlauf` kommt aus der Umgebung: `BEWAHRUNG_TROCKENLAUF=1` rechnet
    nur. Standard ist der echte Lauf - sonst waechst der Syslog-Index
    unbegrenzt weiter. Wer die Zahlen vorher sehen will, setzt die Variable
    ausdruecklich auf 1.
    """
    import os as _os
    import time as _t
    global _bewahrung_letzte
    if trockenlauf is None:
        trockenlauf = str(_os.getenv("BEWAHRUNG_TROCKENLAUF", "0")) == "1"
    try:
        bericht = t62.raeume_auf(client, index=SYSLOG_INDEX,
                                 trockenlauf=trockenlauf)
    except Exception as e:
        print(f"[t62] Aufbewahrung: {str(e)[:120]}", flush=True)
        return None
    for z in bericht["bericht"]:
        if z.get("dokumente"):
            print("[t62] " + t62.protokoll_zeile(z), flush=True)
    print(f"[t62] {'Trockenlauf' if trockenlauf else 'Lauf'}: "
          f"{bericht['geloescht']} Dokumente entfernt, "
          f"{len(bericht['bericht'])} Quellen geprueft", flush=True)
    # _bewahrung_letzte wird hier NICHT mehr gesetzt - der Stempel

    # in ndr-system entscheidet (bewahrung_faellig). Scheitert der Stempel,
    # bleibt der Lauf offen und wird in der naechsten Runde wiederholt.
    return bericht


def flow_bewahrung_runde():
    """: Flows aelter als `flow_tage` entfernen (Standard 7).


    Laeuft ohne Trockenlauf, weil der Nutzer am 16.12. ausdruecklich
    7 Tage freigegeben hat. `FLOW_TROCKENLAUF=1` schaltet aufs Zaehlen um.
    """
    import os as _os
    global _flow_bewahrung_letzte
    tage = t62.flow_tage(_w("FLOW_TAGE") or None)
    trocken = str(_os.getenv("FLOW_TROCKENLAUF", "0")) == "1"
    bericht = t62.raeume_flow_auf(client, tage=tage, trockenlauf=trocken)
    for z in bericht["bericht"]:
        print("[t605] " + t62.flow_protokoll(z), flush=True)
    _flow_bewahrung_letzte[0] = time.time()
    return bericht


def _ip_schluessel(key):
    try:
        ipaddress.ip_address(str(key or "").strip())
        return True
    except ValueError:
        return False


def _sicht_zeit(doc):
    """Letzter Beleg fuer dieses Asset (nicht updated_at)."""
    doc = doc or {}
    pz = doc.get("praesenz") or {}
    for w in (doc.get("last_seen"), pz.get("zuletzt"), pz.get("last_seen"),
              (doc.get("unifi") or {}).get("last_seen")):
        if w in (None, ""):
            continue
        try:
            if isinstance(w, (int, float)):
                ts = float(w)
                if ts > 1e12:
                    ts /= 1000.0
                return datetime.fromtimestamp(ts, timezone.utc)
            d = datetime.fromisoformat(str(w).strip().replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d
        except Exception:
            continue
    return None


def _ip_eintraege_uebernehmen(docs, alte):
    """IP-Eintraege dem bestehenden MAC-Asset zuordnen statt zu verdoppeln.

    Regeln (0.11.319):
    - nur Eintraege mit IP-Schluessel und ohne MAC
    - genau ein Bestands-Asset mit MAC an dieser IP, nicht aelter als 24 h
    - ist das Ziel schon in docs: IP-Eintrag verwerfen
    - mehrere Kandidaten oder aelter als 24 h: nicht zuordnen
    - waehrend eines UniFi-Ausfalls nichts Neues nur mit IP anlegen
    """
    nach_ip = {}
    for k, v in (alte or {}).items():
        if not isinstance(v, dict) or v.get("archiviert"):
            continue
        m = str(v.get("mac") or "").strip().lower()
        if not m and isinstance(v.get("macs"), list):
            m = next((str(x).strip().lower() for x in v["macs"] if x), "")
        if not m:
            continue
        ip = str(v.get("ip") or "").strip()
        if not ip or _ip_schluessel(k):
            continue
        nach_ip.setdefault(ip, []).append((str(k), v, m))

    jetzt = datetime.now(timezone.utc)
    vor_neu = set(str(d.get("asset_key") or "") for d in docs)
    neu = []
    verworfen = 0
    uebernommen = 0
    ausfall = bool((UNIFI_STATUS or {}).get("teilausfall"))
    for d in docs:
        key = str(d.get("asset_key") or "")
        if (not _ip_schluessel(key) or str(d.get("mac") or "").strip()):
            neu.append(d)
            continue
        ip = str(d.get("ip") or key).strip()
        kands = nach_ip.get(ip) or []
        ziel = kands[0] if len(kands) == 1 else None
        if ziel is not None:
            zk, zalt, zmac = ziel
            sz = _sicht_zeit(zalt)
            if sz is not None and (jetzt - sz).total_seconds() <= 86400:
                if zk in vor_neu:
                    print(f"[t319] {key}: {ip} gehoert zu {zk} - "
                          f"IP-Eintrag verworfen statt verdoppelt",
                          flush=True)
                    verworfen += 1
                    continue
                d["asset_key"] = zk
                if not d.get("mac"):
                    d["mac"] = zmac
                vor_neu.add(zk)
                vor_neu.discard(key)
                uebernommen += 1
                print(f"[t319] {key}: Kennung {zk} uebernommen "
                      f"(Bestands-Asset mit MAC, {ip})", flush=True)
                neu.append(d)
                continue
        if ausfall and key not in (alte or {}):
            print(f"[t319] {key}: UniFi-Ausfall - neues Asset nur mit IP "
                  f"nicht angelegt ({ip})", flush=True)
            verworfen += 1
            continue
        neu.append(d)
    return neu, {"uebernommen": uebernommen, "verworfen": verworfen}


def run_once():
    unifi_lauf_start()
    ensure_index()
    docs = build()
    print(f"[build] {len(docs)} Assets", flush=True)
    if not docs:
        # GEMESSEN - die Runde schrieb "0 Assets" und ging weiter,

        # ohne dass jemand erfuhr, warum. Der Nutzer hatte gerade "AdGuard
        # eingerichtet" gelesen.
        #
        # Jetzt sagen, ob die Ablage Eintraege HAT und welche Quelle
        # fehlt. Das ist der Unterschied zwischen "nichts eingerichtet"
        # und "eingerichtet, aber der Dienst kennt es noch nicht".
        _ag_da, _ag_zugang = _adguard_konfiguriert()
        _teile = []
        if _ag_da:
            _teile.append("AdGuard-Adresse gesetzt, "
                          + ("Zugang gesetzt" if _ag_zugang
                             else "aber kein Benutzer/Kennwort"))
        else:
            _teile.append("AdGuard-Adresse fehlt")
        _uni_da = bool(_w("UNIFI_URL"))
        _teile.append("UniFi " + ("gesetzt" if _uni_da else "fehlt"))
        print("[build] keine Assets - " + "; ".join(_teile)
              + f" (gelesen aus {QUELLEN})", flush=True)
        return
    # -10: GEMESSEN - size 2000 ohne Pagination. Bei mehr Assets

    # fehlte der Rest in `alte`, und die Pruefung "bekannt oder neu"
    # entschied auf einer halben Grundlage.
    try:
        _nach, alte = None, {}
        while True:
            _k = {"size": 1000, "sort": [{"_id": "asc"}],
                  "query": {"match_all": {}}}
            if _nach:
                _k["search_after"] = _nach
            ex = client.search(index=INDEX, body=_k)
            _seite = ex["hits"]["hits"]
            for h in _seite:
                _s = h.get("_source") or {}
                if isinstance(_s.get("doc"), dict):
                    _innen = dict(_s["doc"])
                    for _k, _v in _s.items():
                        if _k != "doc":
                            _innen[_k] = _v
                    _s = _innen
                else:
                    _s = dict(_s)
                if not str(_s.get("ip") or "").strip():
                    _k = str(h.get("_id") or _s.get("asset_key") or "").strip()
                    try:
                        import ipaddress as _ipm
                        _ipm.ip_address(_k)
                        _s["ip"] = _k
                    except Exception:
                        pass
                alte[h["_id"]] = _s
            if len(_seite) < 1000:
                break
            _nach = _seite[-1].get("sort")
            if not _nach:
                break
    except Exception as e:
        # Lesefehler ist kein leerer Bestand. Ohne `alte` wuerde
        # first_seen aller Geraete auf jetzt gesetzt und die Glocke
        # meldete den halben Haushalt als neu.
        print(f"[build] Bestand nicht lesbar: {str(e)[:100]} - Lauf "
              f"abgebrochen", flush=True)
        return
    # Ein Client, den UniFi nur noch kennt (alluser), aber der JETZT

    # nicht verbunden ist, wird kein neues Asset. Sonst fuellt die erste
    # Einrichtung die Uebersicht mit Leichen. Bekannte Assets bleiben und
    # bekommen ihre Praesenz aktualisiert.
    if UNIFI_NUR_ONLINE:
        vorher = len(docs)
        docs = [d for d in docs
                if not (d.get("_nur_bekannt") and str(d.get("asset_key")) not in alte)]
        if len(docs) != vorher:
            print(f"[unifi] {vorher - len(docs)} bekannte, nicht aktive Clients "
                  f"nicht als neues Asset angelegt", flush=True)

    # 0.0.0.0 ist kein Gerät. Nur Dokumente ohne MAC/UUID/Agent und mit
    # Schluessel 0.0.0.0 werden archiviert; Geräte mit MAC/UUID bleiben und
    # verlieren nur die gemeldete Null-Adresse.
    def _hat_mac_uuid(d):
        d = d or {}
        if (d.get("mac") or d.get("macs") or d.get("uuid")
                or d.get("uuids") or d.get("uuid_liste")):
            return True
        k = str(d.get("asset_key") or "").strip().lower()
        return bool(re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", k)
                    or re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                                r"[0-9a-f]{4}-[0-9a-f]{12}$", k))

    def _hat_agent(d):
        d = d or {}
        q = d.get("quellen") or {}
        return bool((isinstance(q, dict) and q.get("agent"))
                    or d.get("agent")
                    or "agent" in (d.get("sources") or []))

    _neu_docs = []
    for _d in docs:
        _ipn = str(_d.get("ip") or "").strip()
        _keyn = str(_d.get("asset_key") or "").strip()
        if _ipn == "0.0.0.0":
            if _hat_mac_uuid(_d) or _hat_agent(_d):
                _d.pop("ip", None)
                _neu_docs.append(_d)
            continue
        if _keyn == "0.0.0.0" and not (_hat_mac_uuid(_d) or _hat_agent(_d)):
            continue
        _neu_docs.append(_d)
    docs = _neu_docs

    # 0.11.309 c/d: Platzhalter nie als Asset; private Adressen ausserhalb
    # der eigenen Netze (rest/networkconf + Einstellungen) nicht anlegen.
    try:
        import bereinigen as _ber
        _eig = _ber.eigene_netze(_eigene_cidrs())
        _neu_docs = []
        for _d in docs:
            _ip = str(_d.get("ip") or "").strip()
            _key = str(_d.get("asset_key") or "").strip()
            if _ber.ist_platzhalter(_key):
                continue
            if _ber.ist_platzhalter(_ip):
                _d.pop("ip", None)
                _ip = ""
            if _ip and _eig and _ber._privat_ausserhalb(_ip, _eig):
                print(f"[assets] {_ip}: privates Netz ausserhalb der eigenen "
                      f"Netze - kein neues Asset (Quelle: "
                      f"{_ber._quelle(_d) or '?'})", flush=True)
                continue
            _neu_docs.append(_d)
        docs = _neu_docs
    except Exception as e:
        print(f"[assets] Platzhalter/Netzfilter: {str(e)[:90]}", flush=True)

    # Durch 291 archivierte MAC/UUID-Geraete einmalig zurueckholen.
    for _k, _v in (alte or {}).items():
        if not isinstance(_v, dict):
            continue
        if (_v.get("archiviert")
                and _v.get("archiviert_von") == "discovery"
                and str(_v.get("ip") or "").strip() == "0.0.0.0"
                and _hat_mac_uuid(_v)):
            try:
                client.update(index=INDEX, id=_k, body={"doc": {
                    "archiviert": False, "archiviert_am": None,
                    "archiviert_von": None}}, refresh=False)
                print(f"[assets] {_k} (0.0.0.0, MAC/UUID) zurueckgeholt",
                      flush=True)
            except Exception as e:
                print(f"[assets] {_k} zurueckholen: {str(e)[:70]}", flush=True)

    # Nur echte 0.0.0.0-Dokumente ohne Identitaet archivieren; nicht erneut.
    for _k, _v in sorted((alte or {}).items()):
        if str(_k) != "0.0.0.0" or not isinstance(_v, dict):
            continue
        if _v.get("archiviert"):
            continue
        if _hat_mac_uuid(_v) or _hat_agent(_v):
            continue
        try:
            client.update(index=INDEX, id=_k, body={"doc": {
                "archiviert": True,
                "archiviert_am": datetime.now(timezone.utc).isoformat(),
                "archiviert_von": "discovery"}}, refresh=False)
            print(f"[assets] {_k} (0.0.0.0) archiviert", flush=True)
        except Exception as e:
            print(f"[assets] {_k} archivieren: {str(e)[:70]}", flush=True)

    # 0.11.319: IP-Eintraege ohne MAC einem eindeutigen Bestands-Asset
    # mit MAC zuordnen; waehrend eines UniFi-Ausfalls nichts Neues nur
    # mit IP anlegen. Muss nach dem Laden von `alte` und vor dem
    # Identitaetsumzug laufen.
    try:
        _vor_ip = len(docs)
        docs, _ipzu = _ip_eintraege_uebernehmen(docs, alte)
        if _ipzu.get("uebernommen") or _ipzu.get("verworfen"):
            print(f"[t319] IP-Eintraege: {_ipzu.get('uebernommen', 0)} "
                  f"Kennung(en) uebernommen, {_ipzu.get('verworfen', 0)} "
                  f"verworfen ({_vor_ip} -> {len(docs)} Dokumente)",
                  flush=True)
    except Exception as e:
        print(f"[t319] IP-Eintraege: {str(e)[:110]}", flush=True)

    # Identitaet aus dem Bestand uebernehmen, BEVOR zusammengefuehrt wird.
    # Sonst legte merge_duplikate den MAC-Schluessel an, der fruehere
    # t95-Block zog das Dokument auf die UUID zurueck und der Loeschlauf
    # entfernte genau dieses Ziel (Inventar und first_seen weg).
    try:
        umgezogen = _identitaet_uebernehmen(docs, alte)
        if umgezogen:
            print(f"[t95] {umgezogen} Asset(s) ueber die Kennung dem Bestand "
                  f"zugeordnet", flush=True)
    except Exception as e:
        print(f"[t95] Zuordnung: {str(e)[:110]}", flush=True)

    for d in docs:
        _alt_fs = (alte.get(d["asset_key"]) or {}).get("first_seen")
        _ev = (d.get("praesenz") or {}).get("erste_verbindung")
        d["first_seen"] = _first_seen_niemals_spaeter(_alt_fs, _ev,
                                                       d["updated_at"])

    # Vergleichsstand vor jedem Merge: merge_duplikate veraendert `alte`.
    alte_vorher = copy.deepcopy(alte) if isinstance(alte, dict) else {}
    weg, meldung, zuordnung, ip_leeren = merge_duplikate(docs, alte)
    for m in meldung:
        print(f"[merge] {m}", flush=True)

    # Teil-Update statt Ersetzen: das Asset-Dokument ist die Drehscheibe und
    # traegt Abschnitte, die andere Dienste schreiben (host, inventar,
    # schwachstellen, risiko). Ein volles _source wuerde sie alle fuenf Minuten
    # loeschen.
    # C: Overrides anwenden, BEVOR geschrieben wird.

    # Ein Name von Hand muss jeden Abgleich ueberleben - sonst ist er in
    # fuenf Minuten weg. Das war der Anlass fuer den Auftrag.
    _ov_fehler = False
    try:
        alle_ov = lade_overrides(client, INDEX)
    except Exception as e:
        _ov_fehler = True
        alle_ov = {}
        print(f"[override] Lesefehler - Name und Rolle werden nicht geschrieben: "
              f"{str(e)[:80]}", flush=True)
    if alle_ov:
        gesetzt = 0
        for asset in docs:
            k = asset.get("asset_key")
            ov = alle_ov.get(k)
            if not ov:
                continue
            aend = wende_override_an(asset, ov)
            if aend:
                gesetzt += 1
                print("[override] " + str(k) + ": " +
                      ", ".join(aend), flush=True)
        print(f"[override] {gesetzt} Asset(s) mit Override", flush=True)

    # D Regel 4: gleicher Name, verschiedene randomisierte MACs,

    # verschiedene VLANs -> Verdacht, kein Merge.
    nach_name = {}
    for asset in docs:
        n = (asset.get("hostname") or "").strip().lower()
        if n:
            nach_name.setdefault(n, []).append(asset)
    for n, gruppe in nach_name.items():
        if len(gruppe) < 2:
            continue
        macs = {str(a.get("mac") or "") for a in gruppe}
        vlans = {a.get("vlan") for a in gruppe}
        alle_random = all(a.get("mac_randomisiert") for a in gruppe
                          if a.get("mac"))
        if len(macs) > 1 and alle_random and len(vlans) > 1:
            for a in gruppe:
                a["verdacht_doppelt"] = [str(b.get("asset_key"))
                                         for b in gruppe if b is not a]

    # A: I2 herstellen, bevor geschrieben wird.

    entfernt = t38.ip_alt_bereinigen(docs)
    for k, addr in entfernt.items():
        print("[inv] " + k + ": ip_alt " + ", ".join(addr) +
              " entfernt (gehoert einem anderen Asset)", flush=True)
    
    ergebnis = t38.pruefe_invarianten(docs)
    zahlen = ergebnis["zahlen"]
    if any(zahlen.values()):
        print("[inv] Verstoesse: " + str(zahlen), flush=True)
        for v in ergebnis["verstoesse"][:5]:
            print("[inv]   " + v["regel"] + " " + v["id"] +
                  ": " + v["text"], flush=True)
    else:
        print("[inv] alle Invarianten bei null (" +
              str(len(docs)) + " Assets)", flush=True)
    
    # Exposition je Asset aus den Scan-Ergebnissen. Muss VOR dem

    # Bulk laufen, damit es im selben Update landet.
    try:
        exp = t57.lade_exposition(client)
        getroffen = 0
        for d in docs:
            e = exp.get(str(d.get("ip") or ""))
            if e:
                d["exposition"] = e
                getroffen += 1
        print(f"[t57] Exposition: {getroffen}/{len(docs)} Assets mit Scan "
              f"(Rest nicht gemessen, kein Feld)", flush=True)
        for k in list(exp)[:3]:
            print(f"[t57]   {k}: {t57.kurz(exp[k])}", flush=True)
    except Exception as e:
        print(f"[t57] Exposition nicht ermittelt: {str(e)[:120]}", flush=True)

    # Die Identitaet (MAC/UUID) wird bereits VOR merge_duplikate uebernommen.
    # Der fruehere Umzug hier kam zu spaet: merge_duplikate hatte das alte
    # Dokument schon in `weg` gelegt, dieser Block zog das neue Dokument
    # zurueck auf die alte Kennung und der Loeschlauf entfernte es danach.

    # Assets, die keine Quelle mehr liefert, bekommen ein praesenz

    # mit `quelle: "keine"` - sonst haben sie keine Altersstufe und bleiben
    # fuer immer (K0VDC01 stand seit einem Jahr drin). Sie sind NICHT in
    # `docs` (build() erzeugt sie nicht mehr), deshalb aus dem Index.
    try:
        aktuelle_keys = {str(d.get("asset_key")) for d in docs}
        verwaist = 0
        for key, alt_doc in (alte or {}).items():
            if str(key) in aktuelle_keys:
                continue
            pz = alt_doc.get("praesenz")
            if pz and pz.get("quelle") == "keine":
                continue          # schon markiert, nicht zweimal
            zuletzt = (alt_doc.get("last_seen")
                       or (pz or {}).get("zuletzt")
                       or (pz or {}).get("last_seen"))
            if not zuletzt:
                continue          # ohne Datum kein Urteil
            docs.append({
                "asset_key": key,
                # was der restliche Lauf erwartet. `role` liest der

                # Rollenzaehler am Ende (`roles[d["role"]]`), ein fehlendes
                # Feld kippt den Lauf mit "'role'".
                "role": (alt_doc.get("role") or "unknown"),
                "hostname": alt_doc.get("hostname"),
                "ip": alt_doc.get("ip"),
                "mac": alt_doc.get("mac"),
                "vendor": alt_doc.get("vendor"),
                "praesenz": {
                    "online": False,
                    "zuletzt": zuletzt,
                    "last_seen": zuletzt,
                    "quelle": "keine",
                    "zustand": t38.zustand_aus_alter(zuletzt)[0],
                },
                "_nur_verwaist": True,
            })
            verwaist += 1
        if verwaist:
            print(f"[t95] {verwaist} Asset(s) ohne Quelle markiert "
                  f"(quelle=keine, Archiv nach 30 Tagen)", flush=True)
    except Exception as e:
        print(f"[t95] verwaist: {str(e)[:110]}", flush=True)

    # Assets, die aus den Quellen verschwunden sind, muessen trotzdem

    # betrachtet werden - sonst kann die Archivstufe nie greifen. Genau die
    # sind archivierbar: niemand sieht sie mehr.
    #
    # Sie werden NICHT neu aufgebaut (keine Quelle liefert sie), nur auf
    # Alter geprueft. Ein Asset, das eine Quelle noch kennt, ist in `docs`
    # und wird hier uebersprungen.
    try:
        vorhandene = set()
        for d in docs:
            vorhandene.add(str(d.get("asset_key")))
        nachzuegler = 0
        for key, alt_doc in (alte or {}).items():
            if str(key) in vorhandene:
                continue
            pz = alt_doc.get("praesenz") or {}
            # 0.11.310: Auch Eintraege ohne Praesenz erfassen (Alter aus
            # first_seen/updated_at), nicht mehr ueberspringen.
            if alt_doc.get("archiviert"):
                continue          # schon erledigt, kein zweiter Eintrag
            arch, wann, _ = t38.archiv_entscheidung(pz)
            if arch:
                docs.append({
                    "asset_key": key,
                    "archiviert": True,
                    "archiviert_am": wann,
                    "_nur_archiv": True,
                })
                nachzuegler += 1
        if nachzuegler:
            print(f"[t62] {nachzuegler} Asset(s) aus frueheren Laeufen "
                  f"archiviert (in keiner Quelle mehr)", flush=True)
    except Exception as e:
        print(f"[t62] Archiv-Nachzug: {str(e)[:110]}", flush=True)

    # Punkt 2: None-Werte fallen raus. Ein Feld, das nicht im doc steht,
    # bleibt unveraendert - sonst loescht eine Quelle ohne MAC die MAC,
    # die eine andere geliefert hat.
    if _ov_fehler:
        for d in docs:
            for f in ("hostname", "hostname_override", "hostname_quelle",
                      "role", "role_override"):
                d.pop(f, None)
    body = []
    for d in docs:
        key = str(d.get("asset_key"))
        doc = _ohne_none(d)
        alt_orig = (alte_vorher or {}).get(key)
        if alt_orig is not None:
            alt_d = alt_orig
            # first_seen nur schreiben, wenn das neue Datum AELTER ist
            # (Vergleich gegen den Stand VOR dem Zusammenlegen).
            f_alt = alt_d.get("first_seen")
            f_neu = doc.get("first_seen")
            if f_neu and (not f_alt or str(f_neu) < str(f_alt)):
                doc["first_seen"] = f_neu
            else:
                doc.pop("first_seen", None)
            # Automatische Rolle darf aktualisieren, ausser Override.
            # "unknown"/leer wird gefuellt, aber nicht mit "unknown"
            # ueberschrieben.
            if alt_d.get("role_override"):
                doc.pop("role", None)
            else:
                r_neu = doc.get("role")
                r_alt = alt_d.get("role")
                _netz_alt = str(alt_d.get("network") or "").strip()
                _netz_neu = str(doc.get("network") or "").strip()
                _vlan_alt = alt_d.get("vlan")
                _vlan_neu = doc.get("vlan")
                # 0.11.327: Nur neu ableiten, wenn das NEUE Netz bzw. VLAN
                # einen Wert hat und anders ist. Fehlt der neue Wert, ist das
                # keine Aenderung. Eine bekannte Rolle nie mit unknown ersetzen.
                _netz_wechsel = bool(_netz_neu and _netz_neu != _netz_alt)
                _vlan_wechsel = bool(_vlan_neu not in (None, "") and
                                     _vlan_neu != _vlan_alt)
                if _netz_wechsel or _vlan_wechsel:
                    _neu = derive_role(doc, 0)
                    if _neu and _neu != "unknown":
                        doc["role"] = _neu
                    elif not r_alt or r_alt == "unknown":
                        doc["role"] = _neu or "unknown"
                    else:
                        doc.pop("role", None)
                elif not r_neu or r_neu == "unknown":
                    doc.pop("role", None)
                elif r_alt and r_alt != "unknown" and r_alt != r_neu:
                    pass
            # Overrides: vorhandene nie ueberschreiben; waren sie im
            # Ziel leer, die aus dem Merge (z. B. vom alten Eintrag)
            # schreiben.
            for f in ("hostname_override", "role_override"):
                if alt_d.get(f):
                    doc.pop(f, None)
                elif not doc.get(f):
                    doc.pop(f, None)
            body.append({"_op_type": "update", "_index": INDEX, "_id": key,
                         "doc": doc})
        else:
            # Neu: nur create. Gibt es die Kennung doch schon, lehnt
            # OpenSearch ab, statt sie zu ueberschreiben.
            body.append({"_op_type": "create", "_index": INDEX, "_id": key,
                         "_source": doc})
    ok, err = helpers.bulk(client, body, refresh=True, raise_on_error=False)
    print(f"[bulk] {ok} geschrieben", flush=True)

    # -3: GEMESSEN - `err` wurde nie ausgewertet. Ein Lauf mit

    # abgelehnten Dokumenten meldete "geschrieben" und galt als fertig.
    abgelehnt = []
    gruende = {}
    for e in (err or []):
        try:
            for teil in ("update", "index", "create"):
                if teil in e:
                    abgelehnt.append(str(e[teil].get("_id")))
                    grund = str((e[teil].get("error") or {}).get("reason")
                                or (e[teil].get("error") or {}).get("type")
                                or e[teil].get("status"))
                    gruende[grund] = gruende.get(grund, 0) + 1
                    break
        except Exception:
            continue
    if abgelehnt:
        print(f"[bulk] {len(abgelehnt)} abgelehnt: {abgelehnt[:5]}",
              flush=True)
        for g, n in sorted(gruende.items(), key=lambda x: -x[1])[:3]:
            print(f"[bulk]   {n}x: {g[:160]}", flush=True)
    _abgelehnt_set = set(abgelehnt)

    # -4: nur loeschen, wenn das ZIEL geschrieben wurde.
    # Ein Schluessel, der in diesem Lauf geschrieben wurde, ist aktiv und
    # wird nie geloescht - auch wenn ein Merge ihn als Verlierer fuehrt.
    _geschriebene = {str(d.get("asset_key")) for d in docs}
    _weg_ok = [w for w in weg if str(w) not in _abgelehnt_set
               and str(w) not in _geschriebene]
    for _id in _weg_ok:
        try:
            client.delete(index=INDEX, id=_id, refresh=False)
        except Exception as e:
            print(f"[merge] {_id} nicht geloescht: {str(e)[:60]}", flush=True)
    if _weg_ok:
        print(f"[merge] {len(_weg_ok)} Duplikat(e) entfernt", flush=True)

    # Veraltete IPs, die jetzt ein aktives Geraet traegt, aus den alten
    # Dokumenten entfernen. Nur wenn das Ziel geschrieben wurde und die
    # gespeicherte Adresse noch die alte ist (kein fremder Schreiber).
    _geloescht = {str(w) for w in _weg_ok}
    for _id, eintrag in (ip_leeren or {}).items():
        if str(_id) in _abgelehnt_set or str(_id) in _geloescht:
            continue
        if any(str(b) in _abgelehnt_set
               for b in (eintrag.get("besitzer") or [])):
            continue
        try:
            client.update(index=INDEX, id=_id, body={"script": {
                "source": ("if (ctx._source.ip == params.alt) { "
                           "ctx._source.remove('ip'); }"),
                "lang": "painless",
                "params": {"alt": eintrag.get("ip")}}}, refresh=False)
        except Exception as e:
            print(f"[merge] {_id}: alte IP {eintrag.get('ip')} nicht geleert: "
                  f"{str(e)[:80]}", flush=True)

    # Punkt 7: die Daten ziehen mit. Nach dem Bulk und nach dem

    # Loeschen - das Ziel-Asset existiert dann sicher.
    # -5: GEMESSEN - der Umzug lief unabhaengig vom Bulkergebnis.

    # Ein abgelehntes Ziel gibt es nicht; die Daten zeigten danach auf
    # eine asset_id, die nicht existiert.
    if _abgelehnt_set:
        zuordnung = {a: n for a, n in (zuordnung or {}).items()
                     if str(n) not in _abgelehnt_set}
    if zuordnung:
        umgezogen = ziehe_daten_um(client, zuordnung)
        if umgezogen:
            summe = sum(umgezogen.values())
            print(f"[merge] {summe} Dokumente mitgezogen "
                  f"({', '.join(f'{k}:{v}' for k, v in umgezogen.items())})",
                  flush=True)
        else:
            print("[merge] keine Dokumente mitzuziehen", flush=True)

    # -6: GEMESSEN - ein Archiv-Nachzuegler hat kein `role`.

    # `d["role"]` warf KeyError, und der ganze Lauf brach ab.
    roles = defaultdict(int)
    for d in docs:
        roles[d.get("role") or "unknown"] += 1
    print("[roles] " + ", ".join(f"{k}={v}" for k,v in sorted(roles.items(), key=lambda x:-x[1])), flush=True)
    named = sum(1 for d in docs if d.get("hostname"))
    print(f"[stats] {named}/{len(docs)} mit Namen", flush=True)

    # Reste im Bestand, direkt nach dem Schreiben.

    try:
        t124_bereinigen(client)
    except Exception as e:
        print(f"[t124] Bereinigung: {str(e)[:110]}", flush=True)
    try:
        t309_aufraeumen(client)
    except Exception as e:
        print(f"[t309] Aufraeumen: {str(e)[:110]}", flush=True)
    try:
        t310_aufraeumen(client)
    except Exception as e:
        print(f"[t310] Aufraeumen: {str(e)[:110]}", flush=True)

# ---------------------------------------------------------------- 

# Reste im Bestand: Testgeraete, eigene WAN-Adresse, Geraete ohne IP.
# Laeuft nach dem Bulk, damit sie den frischen Bestand sieht.
T124_TAKT_S = int(os.getenv("T124_TAKT_S", "21600"))   # 6 Stunden
_t124_letzter = [0.0]


def t124_bereinigen(client):
    """Reste im Bestand bereinigen. Gibt zurueck, was passiert ist."""
    import time as _t
    jetzt = _t.time()
    if jetzt - _t124_letzter[0] < T124_TAKT_S:
        return None
    _t124_letzter[0] = jetzt

    try:
        import bereinigen as b
    except Exception as e:
        print(f"[t124] Modul fehlt: {str(e)[:80]}", flush=True)
        return None

    # Die Netze, in denen wir Geraete erwarten. Alles private ausserhalb
    # ist ein Testrest. Die Liste kommt aus den Quellen (settings), nicht
    # aus einer zweiten Ablage - deshalb hier nur die bekannten.
    # Ohne gepflegte Liste wird nichts entfernt: eine geratene Netznamen-
    # liste hat schon einmal Geraete eines fremden Hausnetzes als Testrest
    # eingestuft. Die Netze kommen aus der Einrichtung, nicht aus dem Code.
    eigene = os.getenv("T124_EIGENE_NETZE", "").split(",")
    eigene = [n.strip() for n in eigene if n.strip()]

    if not eigene:
        print("[t124] T124_EIGENE_NETZE nicht gesetzt - Testrest-Suche "
              "uebersprungen (keine geratenen Netze).", flush=True)
    else:
        try:
            rest = b.teste_geraete(client, eigene)
            for doc_id, ip, name, role in rest:
                print(f"[t124] Testgeraet {doc_id} ({ip}, {name}) entfernt",
                      flush=True)
                b.entferne_testgeraet(client, doc_id, tun=True)
        except Exception as e:
            print(f"[t124] Testgeraete: {str(e)[:100]}", flush=True)

    # Die eigene WAN-Adresse kommt aus den Einstellungen. Ohne Wert
    # wird nichts gekennzeichnet - nicht raten.
    wan = os.getenv("T124_WAN_IP", "").strip()
    if wan:
        try:
            doc_id = b.finde_wan(client, wan)
            if doc_id:
                r = b.kennzeichne_wan(client, doc_id, wan, tun=True)
                print(f"[t124] WAN-Adresse {wan} -> {r}", flush=True)
        except Exception as e:
            print(f"[t124] WAN: {str(e)[:100]}", flush=True)

    try:
        n = b.ohne_ip_markieren(client, tun=True)
        if n:
            print(f"[t124] {n} Geraet(e) ohne IP markiert", flush=True)
    except Exception as e:
        print(f"[t124] ohne_ip: {str(e)[:100]}", flush=True)
    return True


AUFRAEUM_TAKT_S = int(os.getenv("AUFRAEUM_TAKT_S", "21600"))
AUFRAEUM_BERICHT_ALTER_S = int(os.getenv("AUFRAEUM_BERICHT_ALTER_S", "3600"))
_aufraeum_letzter = [0.0]


def _bericht_alter_s():
    import json
    import os as _os
    from datetime import datetime as _dt, timezone as _tz
    pfad = _os.getenv("AUFRAEUM_BERICHT", "/app/data/aufraeumen-bericht.json")
    alter = []
    try:
        with open(pfad, encoding="utf-8") as f:
            b = json.load(f) or {}
        roh = b.get("ts")
        if roh:
            d = _dt.fromisoformat(str(roh).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=_tz.utc)
            alter.append((_dt.now(_tz.utc) - d).total_seconds())
    except Exception:
        pass
    try:
        alter.append(_dt.now(_tz.utc).timestamp() - _os.path.getmtime(pfad))
    except Exception:
        pass
    return max(alter) if alter else None


def _bericht_auftrag(client):
    try:
        r = client.get(index="ndr-system", id="aufraeumen_bericht_auftrag")
        return bool((r or {}).get("_source") or (r or {}).get("found"))
    except Exception:
        return False


def t309_aufraeumen(client):
    """0.11.309 Punkt 2: Bestand aufraeumen (archivieren, nie loeschen)."""
    import time as _t
    jetzt = _t.time()
    auftrag = _bericht_auftrag(client)
    alter = _bericht_alter_s()
    veraltet = alter is not None and alter > AUFRAEUM_BERICHT_ALTER_S
    if not auftrag and not veraltet and jetzt - _aufraeum_letzter[0] < AUFRAEUM_TAKT_S:
        return None
    _aufraeum_letzter[0] = jetzt
    try:
        import bereinigen as b
        # 0.11.309: nur Bericht (Trockenlauf), keine Aenderung am Bestand.
        try:
            uni = fetch_unifi() or {}
        except Exception as e:
            print(f"[t309] UniFi nicht lesbar: {str(e)[:100]}", flush=True)
            return None
        if not uni:
            print("[t309] UniFi-Antwort leer - kein Bericht, kein Loeschen",
                  flush=True)
            return None
        res = b.bericht_abgleich_datei(
            client, uni, proxmox_aktiv=_proxmox_aktiv(client),
            unifi_netze=UNIFI_NETZE, fritz_netze=FRITZ_NETZE,
            internal_prefixes=_settings_wert("INTERNAL_PREFIXES"),
            internal_cidr=_settings_wert("INTERNAL_CIDR"))
        if auftrag:
            try:
                client.delete(index="ndr-system",
                              id="aufraeumen_bericht_auftrag", refresh=True)
            except Exception:
                pass
        return res
    except Exception as e:
        print(f"[t309] Aufraeumen: {str(e)[:110]}", flush=True)
        return None


def _proxmox_aktiv(client):
    """Frische, vollstaendige Proxmox-Gaeste (VMID/MAC).

    Leer oder unvollstaendig -> None: dann wird kein Gast als geloescht
    gewertet. Alte Dokumente in ndr-proxmox zaehlen nicht als aktiv.
    """
    from datetime import datetime, timezone, timedelta
    try:
        r = client.search(index="ndr-proxmox", body={
            "from": 0, "size": 2000, "query": {"match_all": {}},
            "_source": ["vmid", "mac", "macs", "name", "status", "art", "typ",
                        "vollstaendig", "@timestamp"]})
        hits = (r.get("hits") or {}).get("hits") or []
    except Exception as e:
        print(f"[proxmox] Aktivliste nicht lesbar: {str(e)[:100]}", flush=True)
        return None
    if not hits:
        return None
    grenze = datetime.now(timezone.utc) - timedelta(seconds=1800)
    aktiv = set()
    knoten_frisch = False
    gast_frisch = False
    for h in hits:
        s = h.get("_source") or {}
        ts = s.get("@timestamp")
        try:
            d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if d < grenze:
            continue
        if s.get("art") == "node" or s.get("typ") == "node":
            if s.get("vollstaendig") is False:
                print("[proxmox] Liste unvollstaendig - kein Gast gilt als geloescht",
                      flush=True)
                return None
            knoten_frisch = True
            continue
        gast_frisch = True
        if s.get("vmid"):
            aktiv.add(str(s.get("vmid")))
        for k in ("mac", "macs"):
            w = s.get(k)
            if isinstance(w, list):
                aktiv |= {str(x).lower() for x in w if x}
            elif w:
                aktiv.add(str(w).lower())
    if not knoten_frisch or not gast_frisch or not aktiv:
        return None
    return sorted(aktiv)


def _job_schreiben(client, job, **felder):
    """Auftragsstand fortschreiben - das Ergebnis bleibt bis zum naechsten Auftrag."""
    neu = dict(job or {})
    neu.update(felder)
    try:
        client.index(index="ndr-system", id="aufraeumen_auftrag",
                     body=neu, refresh=True)
    except Exception as e:
        print(f"[t310] Auftrag nicht schreibbar: {str(e)[:90]}", flush=True)
    return neu


def t310_aufraeumen(client):
    """0.11.311: Knopf-Auftrag ausfuehren und danach taeglich dauerhaft."""
    import time as _t
    from datetime import datetime, timezone
    job = {}
    status = {}
    try:
        job = (client.get(index="ndr-system", id="aufraeumen_auftrag") or {}).get("_source") or {}
    except Exception as e:
        if not _nicht_gefunden(e):
            print(f"[t310] Auftrag nicht lesbar: {str(e)[:100]} - Abbruch", flush=True)
            return None
        job = {}
    try:
        status = (client.get(index="ndr-system", id="aufraeumen_status") or {}).get("_source") or {}
    except Exception as e:
        if not _nicht_gefunden(e):
            print(f"[t310] Status nicht lesbar: {str(e)[:100]} - Abbruch", flush=True)
            return None
        status = {}
    jetzt = _t.time()
    auftrag = str(job.get("status") or "") in ("angefordert", "freigegeben")
    if auftrag:
        _iso = datetime.now(timezone.utc).isoformat()
        job = _job_schreiben(client, job, status="laeuft",
                             start=_iso, zeit=_iso)
    dauer_aktiv = bool(status.get("dauerhaft_aktiv"))
    letzte = float(status.get("dauerhaft_letzte") or 0)
    taeglich = dauer_aktiv and (jetzt - letzte >= 86400)
    if not auftrag and not taeglich:
        return None
    try:
        uni = fetch_unifi() or {}
    except Exception:
        uni = {}
    try:
        import proxmox as _px
        px_ok = bool(_px.erreichbar())
    except Exception:
        px_ok = False
    if not uni or not px_ok:
        print(f"[t310] Abbruch: UniFi {'ok' if uni else 'nicht erreichbar'}, "
              f"Proxmox {'ok' if px_ok else 'nicht erreichbar'}", flush=True)
        if auftrag:
            _job_schreiben(client, job, status="abbruch",
                           grund="Quelle nicht erreichbar",
                           abbruch_am=datetime.now(timezone.utc).isoformat(),
                           fehler=["Quelle nicht erreichbar"])
        return {"fehler": "Quelle nicht erreichbar"}
    try:
        import bereinigen as b
        aktiv = _proxmox_aktiv(client)
        if auftrag:
            res = b.fuehre_bericht_aus(
                client, uni, proxmox_ok=px_ok, proxmox_aktiv=aktiv,
                pruefsumme=job.get("pruefsumme"),
                unifi_netze=UNIFI_NETZE, fritz_netze=FRITZ_NETZE,
                internal_prefixes=_settings_wert("INTERNAL_PREFIXES"),
                internal_cidr=_settings_wert("INTERNAL_CIDR"))
            if res.get("fehler"):
                print(f"[t310] {res['fehler']}", flush=True)
                _job_schreiben(client, job, status="abbruch",
                               grund=str(res["fehler"]),
                               abbruch_am=datetime.now(timezone.utc).isoformat(),
                               fehler=[str(res["fehler"])])
                return res
            b.bericht_abgleich_datei(
                client, uni, proxmox_aktiv=aktiv, unifi_netze=UNIFI_NETZE,
                fritz_netze=FRITZ_NETZE,
                internal_prefixes=_settings_wert("INTERNAL_PREFIXES"),
                internal_cidr=_settings_wert("INTERNAL_CIDR"))
            status = dict(status, dauerhaft_aktiv=True,
                          dauerhaft_letzte=jetzt,
                          letzte_aufraeumen=datetime.now(timezone.utc).isoformat())
            client.index(index="ndr-system", id="aufraeumen_status", body=status,
                         refresh=True)
            aus = res.get("ausgefuehrt") or {}
            zahlen = {k: int(aus.get(k) or 0) for k in ("A", "B", "C", "F")}
            fehler = list(aus.get("fehler") or [])
            job = _job_schreiben(
                client, job, status="erledigt",
                erledigt_am=datetime.now(timezone.utc).isoformat(),
                zeit=datetime.now(timezone.utc).isoformat(),
                zahlen=zahlen, fehler=fehler)
            print(f"[t310] Aufraeumen ausgefuehrt: {zahlen}",
                  flush=True)
            return res
        if taeglich:
            dau = b.aufraeumen_dauerhaft(client, tun=True, unifi=uni,
                                         proxmox_ok=px_ok)
            if not dau.get("fehler"):
                status["dauerhaft_letzte"] = jetzt
                status["letzte_dauerhaft"] = datetime.now(timezone.utc).isoformat()
                client.index(index="ndr-system", id="aufraeumen_status",
                             body=status, refresh=True)
                print(f"[t310] dauerhaft: { {k: len(v) for k, v in dau.items() if isinstance(v, list)} }",
                      flush=True)
            return dau
    except Exception as e:
        print(f"[t310] Aufraeumen: {str(e)[:120]}", flush=True)
        if auftrag:
            _job_schreiben(client, job, status="abbruch",
                           grund=str(e)[:120],
                           abbruch_am=datetime.now(timezone.utc).isoformat(),
                           fehler=[str(e)[:120]])
        return {"fehler": str(e)[:120]}
    return None


def shutdown(sig, frame):
    print("[stop]", flush=True); sys.exit(0)
signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)

def _warten(sekunden):
    """Schlafen, aber einen manuellen Start aus der Oberfläche annehmen."""
    ende = time.time() + sekunden
    while time.time() < ende:
        try:
            if os.path.isfile(TRIGGER):
                os.remove(TRIGGER)
                print("[start] manuell angestossen", flush=True)
                return
        except OSError:
            pass
        time.sleep(5)


# Takt fuer die Namensanreicherung. Namen aendern sich selten,

# das ist kein Verkehrsdatenstrom - 300 s reichen.
UNIFI_TAKT = int(os.getenv("UNIFI_TAKT", "300"))
_UNIFI = {"zuletzt": 0.0, "gemeldet": False, "fehlt": False}


# Takt fuer den PBS. Ein Aufruf je Intervall, drei Abfragen plus je

# Datastore der Status - kein Polling je Gast. Die Aufgabenliste enthaelt
# den Gast im Feld `id` (vm/101, ct/104).
_PBS = {"zuletzt": 90.0 * 60, "gemeldet": False, "fehlt": False}


# /: eigene Takte. Die Module liegen in collector/ - dort, wo

# die Auswerter sitzen, nicht in der Oberflaeche.
_ALARME = {"zuletzt": 0.0}
_HA = {"zuletzt": 0.0, "gemeldet": False}


def _collector_modul(name):
    """: das Modul laden, ohne den Pfad zu raten.


    GEMESSEN - `os.path.dirname(os.path.dirname(__file__))` ergibt im
    Container `/`, also `/collector/…`. Die Datei liegt aber neben
    discovery.py im Image. Erst neben dem Modul suchen, dann im Repo.
    """
    import importlib.util
    hier = os.path.dirname(os.path.abspath(__file__))
    kandidaten = [
        os.path.join(hier, name + ".py"),
        os.path.join(hier, "..", "dienste", "collector", name + ".py"),
        os.path.join(os.path.dirname(hier), "collector", name + ".py"),
    ]
    _p = next((k for k in kandidaten if os.path.isfile(k)), "")
    if not _p:
        raise FileNotFoundError(
            "collector/%s.py nicht gefunden (gesucht: %s %s)"
            % (name, kandidaten[0], kandidaten[2]))
    spez = importlib.util.spec_from_file_location("coll_" + name, _p)
    m = importlib.util.module_from_spec(spez)
    spez.loader.exec_module(m)
    return m


def alarme_runde(client):
    """: pbs_alarme.lauf alle 300 s."""

    import time as _t
    jetzt = _t.time()
    if jetzt - _ALARME["zuletzt"] < 300:
        return 0
    _ALARME["zuletzt"] = jetzt
    m = _collector_modul("pbs_alarme")
    r = m.lauf(client, schreiben=True)
    return r.get("alarme", 0)


def ha_runde(client):
    """: ha_namen.lauf alle HA_TAKT (300 s)."""

    import time as _t
    jetzt = _t.time()
    m = _collector_modul("ha_namen")
    if jetzt - _HA["zuletzt"] < m.TAKT:
        return 0
    _HA["zuletzt"] = jetzt
    url, token = m.zugang()
    if not (url and token):
        if not _HA["gemeldet"]:
            print("[ha] nicht eingerichtet (HA_URL, HA_TOKEN fehlen)",
                  flush=True)
            _HA["gemeldet"] = True
        return 0
    _HA["gemeldet"] = False
    r = m.lauf(client, schreiben=True)
    if r.get("zustand") and r["zustand"] != "ok":
        print(f"[ha] {r['zustand']}: {r.get('fehler') or ''}", flush=True)
    return r.get("alarme", 0)


def pbs_runde(client):
    """: PBS lesen, drei Indizes schreiben, Assets anreichern.


    Kein Schreibzugriff auf den PBS. Ein 401 ist ein Befund, nicht
    "keine Daten".
    """
    import time as _t
    jetzt = _t.time()
    if jetzt - _PBS["zuletzt"] < pbs.TAKT:
        return 0
    _PBS["zuletzt"] = jetzt

    url, tok_id, tok_secret, node = pbs.zugang()
    if not (url and tok_id and tok_secret):
        if not _PBS["fehlt"]:
            print("[pbs] nicht eingerichtet (PBS_URL und PBS_TOKEN fehlen)",
                  flush=True)
            _PBS["fehlt"] = True
        return 0
    _PBS["fehlt"] = False

    # -Nachtrag: der Knoten kommt aus der API, nicht aus der Maske.

    c = pbs.Client(url, tok_id, tok_secret, node)
    daten, fehler = pbs.rueckgabe(c, c.node or "pbs")
    if daten is None:
        # Grund nennen, nicht "keine Daten".

        print(f"[pbs] {c.zustand or 'down'}: {fehler}", flush=True)
        return 0
    if fehler:
        print(f"[pbs] warn: {fehler}", flush=True)

    # Sicherungen je Datastore holen - ein Aufruf je Typ.
    back = []
    for u in daten["usage"]:
        store = str(u.get("store") or "")
        if not store:
            continue
        for typ in ("vm", "ct", "host"):
            snaps, _f = pbs.snapshots(c, store, typ)
            back += pbs.backup_dokumente(snaps, store)

    jobs = pbs.job_dokumente(daten["aufgaben"], daten["details"])
    stores = pbs.datastore_dokumente(daten["usage"], daten["datastores"])

    n = 0
    for idx, docs in ((pbs.INDEX_BACKUPS, back),
                      (pbs.INDEX_JOBS, jobs),
                      (pbs.INDEX_DATASTORES, stores)):
        for d in docs:
            did = d.pop("_id")
            try:
                client.index(index=idx, id=did, body=d, refresh=False)
                n += 1
            except Exception as e:
                print(f"[pbs] {idx}/{did}: {str(e)[:70]}", flush=True)
    try:
        client.indices.refresh(index=",".join(
            (pbs.INDEX_BACKUPS, pbs.INDEX_JOBS, pbs.INDEX_DATASTORES)))
    except Exception:
        pass

    # die letzte Sicherung am Asset vermerken - kein neues Asset.

    angereichert = _pbs_assets(client, back)
    fehl = sum(1 for j in jobs if j.get("fehler"))
    print(f"[pbs] {len(back)} Sicherung(en), {len(jobs)} Aufgabe(n) "
          f"({fehl} fehlgeschlagen), {len(stores)} Datastore(s), "
          f"{angereichert} Asset(s) angereichert", flush=True)
    return n


def _pbs_assets(client, back):
    """: letzte Sicherung je Gast am Asset vermerken."""

    if not back:
        return 0
    letzte = {}
    for b in back:
        gast = str(b.get("gast") or "")
        if not gast:
            continue
        alt = letzte.get(gast)
        if not alt or str(b.get("zeit") or "") > str(alt.get("zeit") or ""):
            letzte[gast] = b
    n = 0
    for gast, b in letzte.items():
        treffer = []
        for feld, wert in (("asset_key", gast), ("hostname", gast)):
            try:
                # Ohne size: je Geraet sind es wenige Treffer - kein
                # Bestand, keine Pagination noetig.
                r = client.search(index="ndr-assets", body={
                    "query": {"term": {feld: wert}}})
                treffer += r.get("hits", {}).get("hits", [])
            except Exception:
                pass
        for h in treffer:
            try:
                client.update(index="ndr-assets", id=h["_id"], body={"doc": {
                    "backup": {"letzte": b.get("zeit"),
                               "status": (b.get("verify_state") or "unbekannt"),
                               "groesse": b.get("groesse")}}})
                n += 1
            except Exception:
                pass
    return n


_DHCP_TAKT = int(os.getenv("DHCP_JOIN_TAKT", "300"))
_DHCP = {"zuletzt": 0.0}
_DHCP_RE = re.compile(
    r"DHCP(?:REQUEST|ACK|OFFER)\([^)]*\)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
    r"(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")


def dhcp_join_runde(client):
    """: Adresse aus dem DHCP-Syslog an das MAC-Asset tragen.

    Proxmox liefert bei Gaesten mit DHCP keine IP, der Controller oft schon;
    fehlt beides, bleibt das MAC-Asset ohne Adresse und das Flow-Asset auf
    der IP ohne Namen stehen. dnsmasq im UDM-Syslog nennt beides:
    "DHCPREQUEST(br20) 10.0.20.123 aa:bb:cc:dd:ee:f7".
    """
    jetzt = time.time()
    if jetzt - _DHCP["zuletzt"] < _DHCP_TAKT:
        return 0
    _DHCP["zuletzt"] = jetzt
    idx = os.getenv("SYSLOG_INDEX", "ndr-syslog")
    ip_je_mac = {}
    try:
        r = client.search(index=idx, body={
            "size": 1000,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["message", "raw", "@timestamp"],
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": "now-2d"}}},
                {"match_phrase": {"message": "DHCP"}}]}}})
    except Exception as e:
        print(f"[dhcp] Syslog nicht lesbar: {str(e)[:90]}", flush=True)
        return 0
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        text = str(s.get("message") or s.get("raw") or "")
        for m in _DHCP_RE.finditer(text):
            ip_je_mac.setdefault(m.group("mac").lower(), m.group("ip"))
    if not ip_je_mac:
        return 0
    getan = 0
    for mac, ip in ip_je_mac.items():
        try:
            a = client.search(index="ndr-assets", body={
                "size": 5, "query": {"term": {"mac": mac}}})
        except Exception:
            continue
        for h in a.get("hits", {}).get("hits", []):
            d = h.get("_source") or {}
            alt_ip = str(d.get("ip") or "").strip()
            if alt_ip == ip:
                continue
            doc = {"ip": ip}
            if alt_ip:
                ia = set(d.get("ip_alt") or [])
                ia.add(alt_ip)
                ia.discard(ip)
                doc["ip_alt"] = sorted(ia)
            try:
                client.update(index="ndr-assets", id=h["_id"], body={"doc": doc})
                getan += 1
            except Exception as e:
                print(f"[dhcp] {h['_id']}: {str(e)[:70]}", flush=True)
    if getan:
        print(f"[dhcp] {getan} Asset(s) mit Adresse aus DHCP nachgetragen",
              flush=True)
    return getan


def unifi_runde(client):
    """: Namen aus dem UniFi-Controller in die Assets schreiben.


    hat das Modul gebaut; hier kommt der Aufruf. Ohne Zugang wird

    still uebersprungen (die Quelle ist dann nicht eingerichtet) - aber
    EINMAL gesagt, nicht bei jedem Takt.
    """
    import time as _t
    jetzt = _t.time()
    if jetzt - _UNIFI["zuletzt"] < UNIFI_TAKT:
        return 0
    _UNIFI["zuletzt"] = jetzt
    try:
        import unifi_namen as unm
    except Exception as e:
        if not _UNIFI["gemeldet"]:
            print(f"[unifi] Modul fehlt: {str(e)[:80]}", flush=True)
            _UNIFI["gemeldet"] = True
        return 0

    url, user, pw, site = unm._zugang()
    if not (url and user and pw):
        if not _UNIFI["fehlt"]:
            print("[unifi] nicht eingerichtet (UNIFI_URL/USER/PASS fehlen)",
                  flush=True)
            _UNIFI["fehlt"] = True
        return 0
    _UNIFI["fehlt"] = False

    ct = unm.gemeinsame_sitzung(url, user, pw, site)
    # rest/user und stat/sta zusammen - sonst verschwindet ein

    # Geraet, das gerade nicht sendet.
    eintraege = unm.alle_clients(ct)
    if ct.fehler:
        print(f"[unifi] {ct.fehler}", flush=True)
        return 0
    # Netze fuer netz/vlan je Asset.

    netze = ct.netze()
    geraete = ct.geraete()
    z = unm.anreichern(client, eintraege, netze=netze, geraete=geraete,
                       bestaetigt=unm._gateway_bestaetigt(client))
    mit = sum(1 for c in eintraege if unm.name_aus_client(c)[0])
    print(f"[unifi] {len(eintraege)} Clients, {mit} mit Namen -> "
          f"{z['umbenannt']} umbenannt, {z['ergaenzt']} ergaenzt, "
          f"{z.get('angelegt', 0)} angelegt", flush=True)
    _gw = z.get("gateway") or {}
    if _gw.get("geraet"):
        print("[unifi] Gateway %s: %s Adresse(n) %s, Einzelgeraete %d" % (
            _gw.get("geraet"), len(_gw.get("adressen") or []),
            ", ".join(_gw.get("adressen") or []),
            len(_gw.get("einfuehren") or [])), flush=True)
    # Netzgeraete (Modell, Firmware) in einen eigenen Index.
    g = unm.geraete_schreiben(client, geraete)
    print(f"[unifi] {g['zeilen']} Netzgeraet(e) geschrieben, "
          f"{g['fehler']} abgelehnt", flush=True)
    return z["umbenannt"]


def main():
    load_oui()
    print(f"[start] AdGuard-first Discovery, Poll {POLL}s", flush=True)
    # einmal beim Start Assets ohne first_seen nachtragen

    # (openvas & Co. - Proxmox/Poller legten sie ohne an).
    try:
        import geraete as _gmod
        _bf = _gmod.backfill_first_seen(client, tun=True)
        if _bf.get("geprueft"):
            print(f"[t636] first_seen nachgetragen: {_bf['nachgetragen']} "
                  f"von {_bf['geprueft']} ({_bf.get('ohne_zeit', 0)} ohne "
                  f"Zeit)", flush=True)
    except Exception as e:
        print(f"[t636] backfill: {str(e)[:100]}", flush=True)
    while True:
        _neu_laden()
        _t0 = time.time()
        try:
            run_once()
            zeitplan.merke("discovery", True, time.time() - _t0)
        except Exception as e:
            print(f"[err] {e}", flush=True)
            zeitplan.merke("discovery", False, time.time() - _t0, str(e))

        # Aufbewahrung, einmal am Tag. VOR dem Schlafen, damit ein

        # Neustart die Faelligkeit nicht zuruecksetzt.
        # W2: unbekannte MAC im WLAN. Nach run_once, damit die Assets in
        # diesem Lauf schon geschrieben sind.
        try:
            w2_runde(client)
        except Exception as e:
            print(f"[w2] {str(e)[:110]}", flush=True)

        try:
            fritzbox_runde(client)
            try:
                import proxmox as pmod
                pmod.runde(client)
            except Exception as e:
                print(f"[proxmox] Runde: {str(e)[:110]}", flush=True)
            # UniFi-Namen aus der Controller-API. Reichert nur an,

            # legt nie an. Ohne Zugang still uebersprungen - die
            # Quellenliste zeigt dann "nicht eingerichtet".
            try:
                unifi_runde(client)
            except Exception as e:
                print(f"[unifi] Runde: {str(e)[:110]}", flush=True)
            try:
                dhcp_join_runde(client)
            except Exception as e:
                print(f"[dhcp] Runde: {str(e)[:110]}", flush=True)
            # Proxmox Backup Server - Bestand, Sicherungen, Aufgaben.

            # Nur GET. Ohne Zugang still uebersprungen.
            try:
                pbs_runde(client)
            except Exception as e:
                print(f"[pbs] Runde: {str(e)[:110]}", flush=True)
            # aus den PBS-Indizes Alarme ableiten. Eigener Takt.

            try:
                alarme_runde(client)
            except Exception as e:
                print(f"[pbs-alarme] Runde: {str(e)[:110]}", flush=True)
            # Home Assistant - Geraetezustand ueber die API.

            try:
                ha_runde(client)
            except Exception as e:
                print(f"[ha] Runde: {str(e)[:110]}", flush=True)
        except Exception as e:
            print(f"[t119] {str(e)[:110]}", flush=True)

        if time.time() - _flow_bewahrung_letzte[0] >= t62.FLOW_TAKT:
            _f0 = time.time()
            try:
                flow_bewahrung_runde()
                zeitplan.merke("flow_bewahrung", True, time.time() - _f0)
            except Exception as e:
                print(f"[t605] Runde: {str(e)[:120]}", flush=True)
                zeitplan.merke("flow_bewahrung", False, time.time() - _f0, str(e))

        # offene Stempel (merke scheiterte) in dieser Runde

        # nachholen - nicht 24 h auf den naechsten Lauf warten.
        try:
            zeitplan.wiederhole()
        except Exception as e:
            print(f"[plan] Wiederholung: {str(e)[:100]}", flush=True)

        if bewahrung_faellig():
            _b0 = time.time()
            try:
                bewahrung_runde()
                if not zeitplan.merke("bewahrung", True, time.time() - _b0):
                    print("[t62] Stempel offen - naechste Runde holt es "
                          "nach", flush=True)
            except Exception as e:
                print(f"[t62] Runde: {str(e)[:120]}", flush=True)
                zeitplan.merke("bewahrung", False, time.time() - _b0, str(e))

        _warten(POLL)


# Befund 15.11.: die Schleife lief beim IMPORT. Wer das Modul fuer einen
# Test lud, startete einen Discovery-Lauf. Jetzt nur noch als Programm.
if __name__ == "__main__":
    main()
