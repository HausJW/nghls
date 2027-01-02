"""
nghls - Scan-Seite


Der Scan ist ein Werkzeug in der Hand des Bedieners: Ziele, Ports und Tiefe werden
hier eingestellt, der Lauf von Hand gestartet, der Fortschritt ist sichtbar.

Die Seite **schreibt nur ein Auftragsdokument** in `ndr-scan-jobs`; der Scanner
(`ndr-scanner`) holt es ab. Kein Aufruf von aussen, kein offener Port am Scanner.

Grenzen (aus dem Auftrag, hart):
  * nur private Adressen - wir scannen nicht das Internet
  * höchstens 256 Ziele und 50 Ports je Lauf
  * ein Lauf zur Zeit
  * VLAN 30 (internes Netz) nur mit ausdrücklichem Haken

Wenn kein Scanner läuft, bleibt der Auftrag auf „wartend". Das steht dann auf der
Seite - ein Formular, das in eine Datei schreibt, die niemand liest, ist der Fehler,
den gekostet hat.

"""
import ipaddress
import json
import os
import re
import urllib.parse
import types
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from opensearchpy.exceptions import NotFoundError

router = APIRouter()

client = None
templates = None
import scan_ansicht as ansicht
import profiles

TZ = None

JOB_INDEX = "ndr-scan-jobs"
TARGETS_PATH = os.getenv("SCAN_TARGETS", "/app/data/ziele.yaml")
ALTE_ZIELDATEI = "/app/data/scan_targets.yaml"
NL = chr(10)
VULN_INDEX = "ndr-vulns"
ASSET_INDEX = "ndr-assets"
FLOW_INDEX = "ndr-flow"

MAX_ZIELE = 256
MAX_PORTS = 50
MAX_RATE = 1000
MAX_TIMEOUT = 600
# Profile fuer das eine Formular. Schnell/Standard/Gruendlich.

PROFILE = {
    "schnell": ("schnell", "leicht"),
    "standard": ("standard", "normal"),
    "gruendlich": ("standard", "gruendlich"),
}


def _fstr(wert):
    """Formularwert als String - auch bei direktem Aufruf ohne FastAPI."""
    if isinstance(wert, str):
        return wert
    return str(getattr(wert, "default", "") or "")
IOT_NETZ = ipaddress.ip_network("192.0.2.0/24")
QUELLEN = os.getenv("QUELLEN_ENV", "/app/config/quellen.env")


def iot_netz_text():
    """: der konfigurierte IoT-Bereich als Text - leer, wenn keiner da ist.


    Dieselbe Quelle wie `iot_netz()` (Umgebung, dann quellen.env), aber
    ohne den Platzhalter-Default: `192.0.2.0/24` ist ein Beispiel, kein
    Netz, das man in einer Warnung behaupten darf.
    """
    wert = os.getenv("IOT_NETZ", "").strip()
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                if zeile.strip().startswith("IOT_NETZ="):
                    wert = zeile.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return wert


def iot_netz():
    """: das im Assistenten gewählte IoT-Netz, sonst die Vorgabe."""

    wert = iot_netz_text()
    try:
        return ipaddress.ip_network(wert, strict=False) if wert else IOT_NETZ
    except ValueError:
        return IOT_NETZ


def _ist_iot(ziel):
    """: liegt das Ziel im konfigurierten IoT-Netz? Ohne festes Präfix."""

    if not iot_netz_text():
        return False
    try:
        return ipaddress.ip_address(str(ziel or "").strip()) in iot_netz()
    except ValueError:
        return False

# Ohne Backslashes geschrieben, damit die Datei überall gleich aussieht.
_IP = "[0-9]{1,3}(?:[.][0-9]{1,3}){3}"
_ADDR_RE = re.compile("^" + _IP + "(?:-" + _IP + ")?$")

_STANDARDPORTS = [21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445,
                  587, 993, 995, 1433, 3306, 3389, 5000, 5001, 5432, 8006,
                  8080, 8123, 8443, 9200, 9443, 32400]

TOP100 = [21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
          143, 161, 162, 179, 389, 443, 445, 465, 500, 514, 515, 548, 554, 587,
          623, 636, 646, 873, 990, 993, 995, 1080, 1433, 1521, 1723, 1883, 1900,
          2049, 2082, 2083, 2222, 3000, 3128, 3260, 3268, 3306, 3389, 4443, 4505,
          4506, 5000, 5001, 5060, 5201, 5222, 5353, 5432, 5555, 5601, 5672, 5900,
          5985, 5986, 6379, 6443, 7001, 7002, 8000, 8006, 8008, 8080, 8081, 8082,
          8088, 8090, 8123, 8443, 8554, 8888, 9000, 9090, 9100, 9200, 9300, 9443,
          9583, 10000, 11211, 15672, 27017, 28017, 32400, 49152, 50000]

TIEFE = {
    "leicht": "leicht",
    "normal": "normal",
    "gruendlich": "gruendlich",
}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _jetzt():
    return datetime.now(TZ)


# ---------- Ziele ----------

def _adresse_passt(wert, muster):
    """Exakt, Bereich a-b oder CIDR. Kein Präfix-Raten."""
    try:
        if "/" in muster:
            return ipaddress.ip_address(wert) in ipaddress.ip_network(muster, strict=False)
        if "-" in muster:
            a, b = [x.strip() for x in muster.split("-", 1)]
            return int(ipaddress.ip_address(a)) <= int(ipaddress.ip_address(wert))                 <= int(ipaddress.ip_address(b))
        return wert == muster
    except Exception:
        return False


VORLAGE = """# Welche Ziele darf der Scanner anfassen?

# OHNE EINTRAG HIER KEIN SCAN. Der Scanner prueft jeden Auftrag gegen diese
# Liste, bevor er nmap startet.
#
# deny wird ZUERST geprueft und gewinnt immer.
# Format: Adressen oder Bereiche (10.0.0.5, 10.0.0.0/24, 10.0.0.1-10.0.0.50)
#
# Diese Datei ist bewusst LEER ausgeliefert. Sie enthaelt keine Adresse des
# Herstellers - was hier steht, gehoert zu deinem Netz.
#
# Erste Schritte:
#   1. Unter /scan "Neues Ziel" eintragen, oder
#   2. hier eine Zeile ergaenzen und speichern (wird sofort gelesen, kein
#      Neustart).

deny: []

allow:
"""


def zieldatei_sicherstellen():
    """: Zieldatei anlegen, bevor jemand sie vermisst.


    GEMESSEN bei Andreas: `data/` ist in .gitignore, nach frischem Checkout
    fehlt die Datei. Docker legte beim Einzeldatei-Mount ein VERZEICHNIS an,
    danach startete kein Container mehr. Die UI laeuft als root und schreibt
    hier; der Scanner (eigener Benutzer) liest nur.
    """
    if os.path.isdir(TARGETS_PATH):
        # Alter Docker-Rest: nicht loeschen (evtl. Rechte), nur melden.
        print(f"[t525] {TARGETS_PATH} ist ein Verzeichnis - alter Mount-Rest",
              flush=True)
        return False
    if os.path.exists(TARGETS_PATH):
        return True
    try:
        os.makedirs(os.path.dirname(TARGETS_PATH) or ".", exist_ok=True)
        if os.path.isfile(ALTE_ZIELDATEI):
            with open(ALTE_ZIELDATEI, encoding="utf-8") as alt:
                inhalt = alt.read()
        else:
            inhalt = VORLAGE
        with open(TARGETS_PATH, "w", encoding="utf-8") as neu:
            neu.write(inhalt)
        print(f"[t525] {TARGETS_PATH} angelegt", flush=True)
        return True
    except OSError as e:
        print(f"[t525] {TARGETS_PATH} nicht anlegbar: {e}", flush=True)
        return False


def liste_lesen():
    """scan_targets.yaml bei JEDER Anfrage neu lesen - nicht cachen.

    Hermes hat es gemessen: ein Modul-Cache hätte eine Änderung an der Datei erst
    nach einem Neustart sichtbar gemacht.
    """
    deny, allow = [], []
    # alte Datei uebernehmen, falls die neue noch fehlt.

    if not os.path.exists(TARGETS_PATH) and os.path.isfile(ALTE_ZIELDATEI):
        try:
            with open(ALTE_ZIELDATEI, encoding="utf-8") as alt:
                inhalt = alt.read()
            with open(TARGETS_PATH, "w", encoding="utf-8") as neu:
                neu.write(inhalt)
        except OSError:
            pass
    try:
        with open(TARGETS_PATH, encoding="utf-8") as fh:
            zeilen = fh.readlines()
    except Exception:
        return {"deny": deny, "allow": allow, "vorhanden": False}
    abschnitt = None
    for roh in zeilen:
        z = roh.rstrip()
        if z.startswith("deny:"):
            abschnitt = deny
            continue
        if z.startswith("allow:"):
            abschnitt = allow
            continue
        if abschnitt is not None and z.strip().startswith("-"):
            rest = z.strip()[1:].strip()
            addr, _, kommentar = rest.partition("#")
            addr = addr.strip()
            if addr:
                abschnitt.append({"adresse": addr, "kommentar": kommentar.strip()})
    return {"deny": deny, "allow": allow, "vorhanden": True}


def _gesperrt(ip, liste):
    """Wer sperrt diese Adresse? deny vor allow. Gibt (art, eintrag) zurück."""
    for e in liste["deny"]:
        if _adresse_passt(ip, e["adresse"]):
            return "deny", e
    # 192.168.0.0/16 ist das private Heimnetz und ohne eigenen Eintrag
    # freigegeben; deny bleibt davor wirksam.
    if _adresse_passt(ip, "192.168.0.0/16"):
        return "allow", {"adresse": "192.168.0.0/16",
                         "kommentar": "privates Heimnetz"}
    for e in liste["allow"]:
        if _adresse_passt(ip, e["adresse"]):
            return "allow", e
    return "unbekannt", None


def freigeben(adresse, grund):
    """Neue Adresse in die Erlaubnisliste schreiben, mit Grund und Datum."""
    adresse = (adresse or "").strip()
    grund = (grund or "").strip()
    if not grund:
        return False, "Grund ist Pflicht"
    if not re.match("^" + _IP + "(?:-" + _IP + "|/[0-9]{1,2})?$", adresse):
        return False, "kein gültiges Format (IP, Bereich oder CIDR)"
    liste = liste_lesen()
    if any(e["adresse"] == adresse for e in liste["allow"]):
        return False, "steht bereits in der Erlaubnisliste"
    try:
        with open(TARGETS_PATH, encoding="utf-8") as fh:
            zeilen = fh.readlines()
    except Exception:
        zeilen = ["deny:" + NL, "allow:" + NL]
    # in den allow-Abschnitt einsortieren (am Ende des Abschnitts)
    idx = next((i for i, z in enumerate(zeilen) if z.startswith("allow:")), None)
    neu = ("  - " + adresse + "        # " + grund + " - "
           + datetime.now().strftime("%d.%m.%Y %H:%M") + " (Oberfläche)" + NL)
    if idx is None:
        zeilen += [NL, "allow:" + NL, neu]
    else:
        ende = len(zeilen)
        for i in range(idx + 1, len(zeilen)):
            if zeilen[i].strip() and not zeilen[i][0].isspace() \
                    and not zeilen[i].startswith("#"):
                ende = i
                break
        while ende > idx + 1 and not zeilen[ende - 1].strip():
            ende -= 1
        zeilen.insert(ende, neu)
    # In-place schreiben: die Datei ist ein Bind-Mount (eine Datei), os.replace
    # scheitert dort mit EBUSY. Kein atomisches Ersetzen möglich, also direkt.
    with open(TARGETS_PATH, "w", encoding="utf-8") as fh:
        fh.writelines(zeilen)
    return True, ""


def entziehen(adresse):
    try:
        with open(TARGETS_PATH, encoding="utf-8") as fh:
            zeilen = fh.readlines()
    except Exception:
        return False, "Liste nicht lesbar"
    raus, in_allow = [], False
    for z in zeilen:
        if z.startswith("allow:"):
            in_allow = True
            raus.append(z)
            continue
        if in_allow and z.strip().startswith("-"):
            wert = z.strip()[1:].split("#")[0].strip()
            if wert == adresse:
                continue
        raus.append(z)
    with open(TARGETS_PATH, "w", encoding="utf-8") as fh:
        fh.writelines(raus)
    return True, ""


def _privat(ip):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return False
    return a.is_private and not a.is_multicast and not a.is_loopback


def _expand(text):
    """'192.0.2.1, 192.0.2.10-192.0.2.12' -> Liste. Doppelte werden entfernt."""
    out = []
    for teil in re.split(r"[\s,;]+", text or ""):
        teil = teil.strip()
        if not teil:
            continue
        if "-" in teil and teil.count("-") == 1:
            von, bis = [x.strip() for x in teil.split("-")]
            try:
                a, b = ipaddress.ip_address(von), ipaddress.ip_address(bis)
            except Exception:
                out.append(teil)          # ungültig - wird später abgelehnt
                continue
            if int(b) < int(a):
                a, b = b, a
            n = int(b) - int(a) + 1
            if n > MAX_ZIELE:
                # Nicht als Adresse weiterreichen - sonst kommt "keine private
                # Adresse" heraus, obwohl das Problem die Größe ist.
                out.append(f"!zu-gross:{von}-{bis}:{n}")
                continue
            out.extend(str(ipaddress.ip_address(int(a) + i)) for i in range(n))
        else:
            out.append(teil)
    gesehen, eindeutig = set(), []
    for x in out:
        if x not in gesehen:
            gesehen.add(x)
            eindeutig.append(x)
    return eindeutig


def _ziele_aufloesen(modus, auswahl, bereich):
    if modus == "alle":
        try:
            r = client.search(index=ASSET_INDEX, body={"size": 1000, "_source": ["ip"]})
            return [h["_source"]["ip"] for h in r["hits"]["hits"] if h["_source"].get("ip")]
        except Exception:
            return []
    if modus == "bereich":
        return _expand(bereich)
    return _expand(auswahl)


def _frueher_offene_ports(ziele):
    """Ports, die bei diesen Zielen schon einmal offen waren."""
    aus = set()
    if not ziele or client is None:
        return aus
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1000,
            "query": {"bool": {"should": [
                {"terms": {"ip": ziele[:100]}},
                {"terms": {"asset_key": ziele[:100]}},
            ], "minimum_should_match": 1}},
            "_source": ["exposition", "ip", "mac", "asset_key"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            for d in ((s.get("exposition") or {}).get("dienste") or []):
                p = d.get("port")
                if str(p).isdigit():
                    aus.add(int(p))
    except Exception:
        pass
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 30,
            "sort": [{"zeitpunkt": "desc"}],
            "query": {"bool": {"filter": [
                {"terms": {"status": ["fertig", "ok"]}},
            ]}},
            "_source": ["ziele", "ergebnisse"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            if not (set(str(z) for z in (s.get("ziele") or [])) & set(ziele)):
                continue
            for liste in (s.get("ergebnisse") or {}).values():
                for d in (liste or []):
                    if str(d.get("state") or "open").lower() == "open" and str(d.get("port")).isdigit():
                        aus.add(int(d["port"]))
            if aus and len(aus) > 200:
                break
    except Exception:
        pass
    return aus


def _ports_aufloesen(modus, eigene, ziele):
    modus = str(modus or "").strip().lower()
    if modus == "alle":
        return list(range(1, 65536))
    if modus == "top100":
        rest = [p for p in TOP100 if p not in _STANDARDPORTS]
        return (_STANDARDPORTS + rest)[:MAX_PORTS]
    if modus == "eigene":
        try:
            return sorted({int(p) for p in re.split(r"[\s,;]+", eigene or "") if p.strip()})
        except Exception:
            return []
    if modus == "schnell":
        return list(_STANDARDPORTS)
    # Standard/Profil: Standardports, Serverports aus dem Netflow und alle
    # frueher offenen Ports.  Kurzlebige Ports (>=32768) nur, wenn sie
    # mehrfach als Ziel beobachtet wurden; ein einzelner Client-Port ist
    # keine Dienstantwort.
    ports = set(_STANDARDPORTS)
    ports |= _frueher_offene_ports(ziele)
    if ziele:
        try:
            r = client.search(index=FLOW_INDEX, body={
                "size": 0,
                "query": {"bool": {"filter": [
                    {"range": {"@timestamp": {"gte": "now-7d"}}},
                    {"terms": {"dst_ip": ziele[:100]}},
                    {"term": {"protocol": "tcp"}},
                    profiles._flow_dedup_filter(),
                ]}},
                "aggs": {"p": {"terms": {"field": "dst_port", "size": 500}}}})
            for b in r.get("aggregations", {}).get("p", {}).get("buckets", []):
                p = b.get("key")
                if not isinstance(p, int) or p < 1 or p > 65535:
                    continue
                if p >= 32768 and int(b.get("doc_count") or 0) < 2:
                    continue
                ports.add(p)
        except Exception:
            pass
    return sorted(ports)


def pruefen(ziele, ports, rate, timeout, iot_ok, alle_ports=False):
    """Grenzen prüfen. Gibt (ok, fehler, warnungen) zurück."""
    fehler, warnungen = [], []
    if not ziele:
        fehler.append("keine Ziele")
    if len(ziele) > MAX_ZIELE:
        fehler.append(f"{len(ziele)} Ziele, erlaubt sind {MAX_ZIELE}")
    zu_gross = [z for z in ziele if z.startswith("!zu-gross:")]
    if zu_gross:
        _, wert, n = zu_gross[0].split(":")
        fehler.append(f"Bereich {wert} hat {n} Adressen - erlaubt sind {MAX_ZIELE}")
        ziele = [z for z in ziele if not z.startswith("!zu-gross:")]
    oeffentlich = [z for z in ziele if not _privat(z)]
    if oeffentlich:
        fehler.append(f"{oeffentlich[0]} ist keine private Adresse - wir scannen nicht "
                      f"das Internet")

    # Erlaubnisliste: deny gewinnt immer, sonst muss die Adresse in allow stehen.
    # Geprüft VOR dem Anlegen des Auftrags - der Scanner lehnt sonst erst später ab.
    liste = liste_lesen()
    if liste["vorhanden"]:
        for z in ziele:
            art, eintrag = _gesperrt(z, liste)
            if art == "deny":
                grund = eintrag.get("kommentar") if eintrag else ""
                fehler.append(f"{z} steht auf der Verbotsliste" + (f" ({grund})" if grund else ""))
                break
            if art == "unbekannt":
                fehler.append(f"{z} ist nicht freigegeben (nicht in der Erlaubnisliste)")
                break
    if not ports:
        fehler.append("keine Ports")
    if len(ports) > MAX_PORTS and not (
            len(ports) == 65535 and sorted(set(int(p) for p in ports)) == list(range(1, 65536))):
        fehler.append(f"{len(ports)} Ports, erlaubt sind {MAX_PORTS}")
    if not 1 <= int(rate or 0) <= MAX_RATE:
        fehler.append(f"Rate muss zwischen 1 und {MAX_RATE} liegen")
    if not 1 <= int(timeout or 0) <= MAX_TIMEOUT:
        fehler.append(f"Timeout muss zwischen 1 und {MAX_TIMEOUT} Sekunden liegen")

    iot = [z for z in ziele if _privat(z) and ipaddress.ip_address(z) in iot_netz()]
    if iot and not iot_ok:
        # kein festes Netz behaupten - nur das konfigurierte nennen,

        # sonst den Satz ohne Adresse.
        konfiguriert = iot_netz_text()
        wo = f" ({konfiguriert})" if konfiguriert else ""
        warnungen.append(f"{len(iot)} Ziel(e) im IoT-Netz{wo} - Kameras, Drucker "
                         f"und Steuerungen können neu starten")
    return not fehler, fehler, warnungen


def schaetzung(ziele, ports, rate):
    """Grobe Laufzeit in Sekunden - als Schätzung gekennzeichnet, nicht als Messung."""
    try:
        rate = int(rate or 200)
    except Exception:
        rate = 200
    if not ziele or not ports:
        return 0
    grund = 2 + len(ports) * 0.15          # Sonden je Host
    last = max(0.2, 200 / max(1, rate))    # Rate wirkt auf die Sendezeit
    return int(len(ziele) * grund * last)


# ---------- Lauf ----------

# ---------- Vorlagen ----------

VORLAGEN_PATH = "/app/data/scan_templates.json"


def vorlagen():
    try:
        with open(VORLAGEN_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def vorlage(name):
    return vorlagen().get(name)


def vorlage_speichern(name, daten):
    name = (name or "").strip()
    if not name:
        return False, "Name fehlt"
    alle = vorlagen()
    alle[name] = daten
    os.makedirs(os.path.dirname(VORLAGEN_PATH), exist_ok=True)
    tmp = VORLAGEN_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(alle, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, VORLAGEN_PATH)
    return True, ""


# ---------- Schwachstellen eines Assets ----------


def vulns_fuer_asset(ip):
    """Liest ndr-vulns. Fehlt der Index, gibt es eine leere Liste mit Hinweis.

    : Sortierfelder brauchen `unmapped_type`. Ein Feld, das nur in alten

    Dokumenten fehlt, ist kein fehlender Index - ohne die Angabe antwortet
    OpenSearch mit „No mapping found for [kev_count]" und die Tabelle ist weg.
    Gefangen wird nur `NotFoundError` (Index fehlt); alles andere ist ein echter
    Fehler und darf nicht als „noch kein Scan" getarnt werden.
    """
    if not ip:
        return {"vorhanden": False, "zeilen": [], "hinweis": "keine IP"}
    try:
        r = client.search(index=VULN_INDEX, body={
            "size": 50,
            "query": {"term": {"asset_id": ip}},
            "sort": [{"kev": {"order": "desc", "unmapped_type": "boolean"}},
                     {"kev_count": {"order": "desc", "unmapped_type": "long"}},
                     # §136: KEV -> EPSS -> CVSS. Ohne EPSS versprach der

                     # Hinweis ueber der Tabelle mehr, als die Sortierung hielt.
                     {"epss_max": {"order": "desc", "unmapped_type": "float"}},
                     {"cvss_max": {"order": "desc", "unmapped_type": "float"}},
                     {"port": {"order": "asc", "unmapped_type": "integer"}}],
            "_source": ["cve", "cves", "cvss", "cvss_max", "epss", "epss_max",
                        "kev", "kev_count", "product", "version", "port",
                        "first_seen", "last_seen", "match", "status",
                        "punkte"]})
    except NotFoundError:
        return {"vorhanden": False, "zeilen": [],
                "hinweis": "noch kein Scan - ndr-vulns existiert nicht"}

    # Ein Dokument je Dienst mit cves als Liste. Die Tabelle zeigt

    # eine Zeile JE CVE - sonst steht dort eine leere <code>-Zelle.
    # Aeltere Dokumente (vor dem Dedupe) haben nur "cve"; beide Formen
    # werden gelesen, damit nichts verschwindet.
    zeilen = []
    for h in r["hits"]["hits"]:
        s_doc = h["_source"]
        liste = s_doc.get("cves") or []
        if liste:
            for c in liste:
                zeilen.append({
                    "cve": c.get("cve"),
                    "cvss": c.get("cvss"),
                    "epss": c.get("epss"),
                    "kev": c.get("kev"),
                    "product": c.get("product") or s_doc.get("product"),
                    "version": c.get("version") or s_doc.get("version"),
                    "port": c.get("port") or s_doc.get("port"),
                    "first_seen": s_doc.get("first_seen"),
                    "last_seen": s_doc.get("last_seen"),
                    "verdacht": c.get("verdacht", False),
                    "match": c.get("match") or s_doc.get("match"),
                })
        elif s_doc.get("cve"):
            zeilen.append(s_doc)
    return {"vorhanden": True, "zeilen": zeilen,
            "hinweis": None if zeilen else "noch keine Zuordnung für dieses Asset"}


# ---------------------------------------------------------------- 

AGENT_WARTE_GRENZE_S = 3600       # > 1 h wartender Agentenauftrag = nicht abgeholt
SCANNER_HERZSCHLAG_S = 120        # so frisch muss der Scanner-Herzschlag sein


def _ist_agent_job(j):
    """: Agenten-Auftrag (agent-...) - nie ein laufender Scan."""

    if not isinstance(j, dict):
        return False
    jid = str(j.get("job_id") or j.get("_id") or "")
    return jid.startswith("agent-") or str(j.get("weg") or "").lower() == "agent"


def _ist_scan_job(j):
    """: Scan-Auftrag: job_id beginnt mit scan- oder art == scan."""

    if not isinstance(j, dict) or _ist_agent_job(j):
        return False
    jid = str(j.get("job_id") or j.get("_id") or "")
    if jid.startswith("scan-"):
        return True
    return str(j.get("art") or "").lower() == "scan"


def _job_alter_s(j):
    try:
        d = datetime.fromisoformat(str(j.get("zeitpunkt")).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - d.astimezone(timezone.utc)).total_seconds())
    except Exception:
        return None


def scanner_liste_stand():
    """: was der Scanner aus der Erlaubnisliste gelesen hat.


    Gibt {"erlaubt", "verboten", "ungueltig", "ziel_datei"} oder None.
    """
    if client is None:
        return None
    try:
        doc = client.get(index="ndr-system", id="scanner-status")["_source"]
    except Exception:
        return None
    if "erlaubt" not in doc:
        return None
    return {"erlaubt": int(doc.get("erlaubt") or 0),
            "verboten": int(doc.get("verboten") or 0),
            "ungueltig": list(doc.get("ungueltig") or []),
            "ziel_datei": doc.get("ziel_datei") or ""}


def scanner_da():
    """: Herzschlag des ndr-scanner aus ndr-system/scanner-status."""

    if client is None:
        return False
    try:
        doc = client.get(index="ndr-system", id="scanner-status")["_source"]
    except Exception:
        return False
    ts = doc.get("herzschlag") or doc.get("@timestamp")
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        alter = (datetime.now(timezone.utc) - d.astimezone(timezone.utc)).total_seconds()
        return alter <= SCANNER_HERZSCHLAG_S
    except Exception:
        return False


def aktiver_lauf():
    """: nur Scan-Auftraege zaehlen, nie agent--Auftraege."""

    if client is None:
        return None
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 20, "sort": [{"zeitpunkt": "desc"}],
            "query": {"bool": {
                "filter": [{"terms": {"status": ["wartend", "laeuft"]}}],
                "should": [
                    {"prefix": {"job_id": "scan-"}},
                    {"term": {"art": "scan"}},
                ],
                "minimum_should_match": 1,
            }},
            "_source": ["job_id", "art", "weg", "status", "zeitpunkt",
                        "fortschritt", "ziele"]})
        for h in r.get("hits", {}).get("hits", []):
            d = dict(h.get("_source") or {})
            d.setdefault("job_id", h.get("_id"))
            if _ist_scan_job(d) and d.get("status") in ("wartend", "laeuft"):
                return d
        return None
    except Exception:
        return None


def raeume_alte_agenten():
    """: wartende agent--Auftraege nach > 1 h als abgelaufen markieren."""

    if client is None:
        return 0
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 500,
            "query": {"bool": {
                "must": [{"term": {"status": "wartend"}}],
                "should": [{"prefix": {"job_id": "agent-"}},
                           {"term": {"weg": "agent"}}],
                "minimum_should_match": 1}},
            "_source": ["job_id", "status", "zeitpunkt", "weg"]})
        hits = r.get("hits", {}).get("hits", [])
    except Exception:
        return 0
    n = 0
    for h in hits:
        d = dict(h.get("_source") or {})
        d.setdefault("job_id", h.get("_id"))
        if not _ist_agent_job(d) or str(d.get("status") or "") != "wartend":
            continue
        alter = _job_alter_s(d)
        if alter is None or alter <= AGENT_WARTE_GRENZE_S:
            continue
        try:
            client.update(index=JOB_INDEX, id=h.get("_id") or d.get("job_id"),
                          body={"doc": {
                              "status": "abgelaufen",
                              "nicht_abgeholt": True,
                              "abgelaufen_am": datetime.now(timezone.utc).isoformat(),
                              "fehler": "nicht abgeholt"}},
                          refresh=False)
            n += 1
        except Exception:
            pass
    return n


def job(job_id):
    try:
        return client.get(index=JOB_INDEX, id=job_id)["_source"]
    except Exception:
        return None



def _vuln_kurz(ip):
    """Zaehlt CVEs und KEV eines Ziels in einer Abfrage."""
    try:
        r = client.search(index=VULN_INDEX, body={
            "size": 0, "query": {"term": {"asset_id": ip}},
            "aggs": {"cves": {"sum": {"field": "cve_count"}},
                     "kev": {"sum": {"field": "kev_count"}},
                     "cvss": {"max": {"field": "cvss_max"}},
                     "dienste": {"cardinality": {"field": "port"}}}})
        a = r["aggregations"]
        kurz = {"cves": int(a["cves"].get("value") or 0),
                "kev": int(a["kev"].get("value") or 0),
                "cvss": a["cvss"].get("value"), "dienste": a["dienste"].get("value") or 0}
    except Exception:
        kurz = {"cves": 0, "kev": 0, "cvss": None, "dienste": 0}

    # Die Nummern selbst -- eine Zahl ohne Namen hilft niemandem.
    ids = []
    try:
        r = client.search(index=VULN_INDEX, body={
            "size": 100, "query": {"term": {"asset_id": ip}},
            "_source": ["cves", "port", "product"]})
        for h in r["hits"]["hits"]:
            q = h["_source"]
            for c in (q.get("cves") or []):
                if c.get("cve"):
                    ids.append({"cve": c["cve"], "cvss": c.get("cvss"),
                                "kev": bool(c.get("kev")), "port": q.get("port"),
                                "produkt": q.get("product") or ""})
    except Exception:
        pass
    gesehen, eindeutig = set(), []
    for e in sorted(ids, key=lambda x: (-(x["cvss"] or 0), x["cve"])):
        if e["cve"] not in gesehen:
            gesehen.add(e["cve"])
            eindeutig.append(e)
    kurz["cve_liste"] = eindeutig
    return kurz


TOP_FUNDE = 3


def _stufe_cvss(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return "-"
    if v >= 9:
        return "kritisch"
    if v >= 7:
        return "hoch"
    if v >= 4:
        return "mittel"
    return "niedrig"


def _komma_zahl(v, stellen=1):
    if v is None:
        return "-"
    try:
        return (f"{float(v):.{stellen}f}").replace(".", ",")
    except (TypeError, ValueError):
        return "-"


def _zeit_kurz(wert):
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(TZ or timezone.utc).strftime("%d.%m. %H:%M")
    except Exception:
        return str(wert or "")[:16].replace("T", " ")


def _geraet_zeitpunkt(wert):
    if wert is None or wert == "":
        return None
    try:
        if isinstance(wert, (int, float)) or (
                isinstance(wert, str) and re.fullmatch(r"\d+(?:\.\d+)?", wert.strip())):
            v = float(wert)
            if v > 1e12:
                v /= 1000.0
            return datetime.fromtimestamp(v, timezone.utc)
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        return None


def _geraet_daten(ips):
    """: Geräteangaben je Ziel aus ndr-assets und ndr-inventory.


    Nur vorhandene Werte kommen in den Block; fehlende Felder fehlen.
    """
    ips = [str(x) for x in dict.fromkeys(ips or []) if x]
    aus = {}
    if not ips or client is None:
        return {ip: {"name": ip, "ip": ip} for ip in ips}
    assets, inventar = {}, {}
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1000, "query": {"terms": {"ip": ips}},
            "_source": ["ip", "hostname", "hostname_override", "mac", "macs",
                        "vendor", "hersteller", "manufacturer", "model",
                        "modell", "os", "inventar", "unifi", "last_seen",
                        "zuletzt_aktiv", "updated_at"]})
        for h in r.get("hits", {}).get("hits", []):
            q = h.get("_source") or {}
            key = str(q.get("ip") or h.get("_id") or "")
            if key and key not in assets:
                assets[key] = q
    except Exception:
        pass
    try:
        r = client.search(index="ndr-inventory", body={
            "size": 1000, "query": {"terms": {"asset_id": ips}},
            "sort": [{"erfasst_am": {"order": "desc",
                                     "unmapped_type": "date"}}],
            "_source": ["asset_id", "ip", "hostname", "os", "kernel",
                        "hersteller", "manufacturer", "vendor", "modell",
                        "model", "erfasst_am", "ts"]})
        for h in r.get("hits", {}).get("hits", []):
            q = h.get("_source") or {}
            key = str(q.get("asset_id") or q.get("ip") or "")
            if key and key not in inventar:
                inventar[key] = q
    except Exception:
        pass
    for ip in ips:
        a = assets.get(ip) or {}
        i = inventar.get(ip) or {}
        info = {}
        name = a.get("hostname_override") or a.get("hostname") \
            or i.get("hostname") or ip
        info["name"] = str(name)
        info["ip"] = str(a.get("ip") or i.get("ip") or ip)
        mac = a.get("mac")
        if not mac:
            macs = a.get("macs")
            if isinstance(macs, (list, tuple)):
                mac = ", ".join(str(x) for x in macs if x)
            elif macs:
                mac = str(macs)
        if not mac:
            mac = i.get("mac")
        if mac:
            info["mac"] = str(mac)
        os_ = i.get("os") or a.get("os")
        if not os_ and isinstance(a.get("inventar"), dict):
            os_ = a["inventar"].get("os")
        if os_:
            info["os"] = str(os_)
        hersteller = (a.get("hersteller") or a.get("manufacturer")
                      or a.get("vendor") or i.get("hersteller")
                      or i.get("manufacturer") or i.get("vendor"))
        if hersteller:
            info["hersteller"] = str(hersteller)
        modell = (a.get("modell") or a.get("model")
                  or (a.get("unifi") or {}).get("model") if isinstance(a.get("unifi"), dict) else None)
        if not modell:
            modell = (a.get("modell") or a.get("model")
                      or i.get("modell") or i.get("model"))
        if modell:
            info["modell"] = str(modell)
        kandidaten = [a.get("zuletzt_aktiv"), a.get("last_seen"),
                      a.get("updated_at"), i.get("erfasst_am"), i.get("ts")]
        zeiten = [d for d in (_geraet_zeitpunkt(x) for x in kandidaten) if d]
        if zeiten:
            letzte = max(zeiten)
            info["zuletzt"] = letzte.astimezone(
                TZ or timezone.utc).strftime("%d.%m.%Y %H:%M")
        aus[ip] = info
    return aus


def _ist_haertung_fund(f):
    cve = str((f or {}).get("cve") or "").strip().upper()
    if cve.startswith("HAERTUNG-") or cve in ("SSH-SCHWACH", "TLS-ALT"):
        return True
    return str((f or {}).get("dienst") or "").lower() == "haertung" \
        or str((f or {}).get("belegt_durch") or "").lower() == "haertung"


def _kurztext(text, maxlen=160):
    s = " ".join(str(text or "").split())
    if len(s) > maxlen:
        s = s[:maxlen - 1].rstrip() + "…"
    return s

def _fund_doku(ip, cves):
    """Schwachstellen-Doku zu Dienst-CVEs (CVSS, Handlung) nachschlagen."""
    cves = [c for c in cves if c]
    if not cves or client is None:
        return {}
    try:
        r = client.search(index="ndr-schwachstellen", body={
            "size": max(100, len(cves) * 2),
            "query": {"bool": {"filter": [
                {"term": {"asset_id": ip}},
                {"terms": {"cve": cves}}]}},
            "_source": ["cve", "cvss", "schwere", "fix", "versionsbezug",
                        "versionsbezug_status", "loesungen", "produkt",
                        "version", "kev"]})
        aus = {}
        for h in r.get("hits", {}).get("hits", []):
            d = h.get("_source") or {}
            if d.get("cve") and d["cve"] not in aus:
                aus[d["cve"]] = d
        return aus
    except Exception:
        return {}


def _cve_exploit_doku(cves):
    """: Exploit-Angaben aus ndr-cve. Fehlt der Index, leere Liste."""

    cves = [str(c) for c in dict.fromkeys(cves or []) if c]
    if not cves or client is None:
        return {}
    try:
        r = client.search(index="ndr-cve", body={
            "size": max(100, len(cves) * 2),
            "query": {"terms": {"cve": cves}},
            "_source": ["cve", "exploits", "metasploit", "quelle_stand",
                        "quellen"]})
    except Exception:
        return {}
    aus = {}
    for h in r.get("hits", {}).get("hits", []):
        d = h.get("_source") or {}
        c = d.get("cve")
        if c in cves:
            aus[c] = d
    return aus


def _handlung(doc):
    if not doc:
        return ""
    try:
        import schwachstellen_page as _sp
        return _sp._loesung(doc) or ""
    except Exception:
        pass
    return ""


def _fund_lesbar(c, dienste, doc=None, exploit_doc=None):
    doc = doc or {}
    exploit_doc = exploit_doc or {}
    port = c.get("port")
    proto = c.get("proto") or c.get("protocol") or "tcp"
    dienst = None
    for d in (dienste or []):
        if str(d.get("port")) == str(port):
            dienst = d
            proto = d.get("protocol") or proto
            break
    produkt = (c.get("produkt") or c.get("product") or doc.get("produkt")
               or (dienst or {}).get("product") or (dienst or {}).get("name")
               or "")
    version = (c.get("version") or doc.get("version")
               or (dienst or {}).get("version") or "")
    label = " ".join(x for x in (str(produkt).strip(),
                                 str(version).strip()) if x).strip()
    if port:
        label = (label + " · " if label else "") + f"{port}/{proto}"
    cvss = c.get("cvss")
    if cvss is None:
        cvss = doc.get("cvss") if doc.get("cvss") is not None else doc.get("schwere")
    try:
        cvss = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss = None
    exploits = list(exploit_doc.get("exploits") or [])
    msf_name = ""
    has_edb = False
    for e in exploits:
        if not isinstance(e, dict):
            continue
        q = str(e.get("quelle") or "").strip().lower()
        if q == "metasploit" and not msf_name:
            msf_name = str(e.get("name") or "")
        if q == "exploitdb":
            has_edb = True
    metasploit = bool(exploit_doc.get("metasploit") or msf_name
                      or c.get("metasploit"))
    return {
        "cve": c.get("cve") or "",
        "label": label or "-",
        "kurzbeschreibung": _kurztext(doc.get("beschreibung")) or (label or "-"),
        "titel": str(doc.get("titel") or "").strip() or (label or "-"),
        "produkt": str(produkt or "").strip(),
        "port": port, "proto": proto,
        "kev": bool(c.get("kev") or doc.get("kev")),
        "cvss": cvss,
        "cvss_text": _komma_zahl(cvss, 1),
        "stufe": _stufe_cvss(cvss),
        "handlung": _handlung(doc),
        "metasploit": metasploit,
        "metasploit_modul": msf_name if metasploit else "",
        "exploitdb": bool(has_edb),
        "exploits": exploits,
    }


def _funde_holen(j, target, aliases):
    """Funde des Laufs ueber alle Kennungen, mit Dienst-Feldern ergaenzt."""
    return ansicht.funde_fuer(j, aliases)


def _dienst_fuer_port(dienste, port):
    for d in (dienste or []):
        if str(d.get("port")) == str(port):
            return d
    return {}


def _funde_normalisieren(funde, dienste):
    aus = []
    for f in (funde or []):
        if not isinstance(f, dict):
            continue
        e = dict(f)
        d = _dienst_fuer_port(dienste, e.get("port"))
        if d:
            if not e.get("produkt"):
                e["produkt"] = d.get("product") or d.get("produkt") or ""
            if not e.get("version"):
                e["version"] = d.get("version") or ""
            if not e.get("dienst"):
                e["dienst"] = d.get("name") or ""
            if not e.get("cpe"):
                e["cpe"] = d.get("cpe") or ""
            if not e.get("methode"):
                e["methode"] = d.get("method") or ""
        e["kev"] = bool(e.get("kev") is True or str(e.get("kev")).lower() in ("true", "1", "ja"))
        try:
            e["port"] = int(e["port"]) if e.get("port") not in (None, "") else None
        except Exception:
            e["port"] = None
        aus.append(e)
    return aus


def _fund_doku_aliases(aliases, cves):
    cves = [str(c) for c in (cves or []) if c]
    if not cves or client is None:
        return {}
    try:
        r = client.search(index="ndr-schwachstellen", body={
            "size": max(100, len(cves) * 3),
            "query": {"bool": {"filter": [
                {"terms": {"asset_id": list(aliases or [])}},
                {"terms": {"cve": cves}}]}},
            "_source": ["cve", "cvss", "schwere", "fix", "versionsbezug",
                        "versionsbezug_status", "loesungen", "produkt",
                        "version", "kev"]})
        aus = {}
        for h in r.get("hits", {}).get("hits", []):
            d = h.get("_source") or {}
            if d.get("cve") and d["cve"] not in aus:
                aus[d["cve"]] = d
        return aus
    except Exception:
        return {}


def _bewertung_text(cves):
    if not cves:
        return ""
    return "möglich: " + ", ".join(cves[:4])


def lauf_detail(job_id):
    """Ein Lauf, aufgeschluesselt nach Ziel: Dienste, Funde, Vergleich."""
    j = job(job_id)
    if not j:
        return None
    ergebnisse = j.get("ergebnisse") or {}
    ziele = list(dict.fromkeys(list(j.get("ziele") or []) + list(ergebnisse)))
    # Ein Lauf kann Funde unter der MAC fuehren, waehrend das Ziel die IP ist.
    if not ziele:
        ziele = list((j.get("funde") or {}).keys())
    info_map, alias_map = ansicht.lade_geraete(client, ziele)
    geraete_alt = _geraet_daten(ziele)
    roh_zeilen = []
    for ip in ziele:
        info = dict(info_map.get(ip) or geraete_alt.get(ip) or {"name": ip, "ip": ip})
        aliase = set(alias_map.get(ip) or {ip})
        aliase.add(ip)
        dienste = ansicht.dienste_fuer(j, aliase)
        roh_funde = _funde_holen(j, ip, aliase)
        if not roh_funde and len(ziele) == 1 and isinstance(j.get("funde"), dict):
            # Aeltere Laeufe tragen die Funde unter der MAC, ohne dass das
            # Asset-Dokument hier alle Kennungen liefert. Bei genau einem
            # Ziel ist die Zuordnung eindeutig.
            roh_funde = [f for liste in (j.get("funde") or {}).values()
                         for f in (liste or []) if isinstance(f, dict)]
        eigene = roh_funde is not None
        if roh_funde is None:
            # Sehr alter Lauf ohne `funde`: Bestand aus ndr-vulns als Rueckfall.
            try:
                kurz = _vuln_kurz(ip)
            except Exception:
                kurz = {"cve_liste": []}
            roh_funde = [f for f in (kurz.get("cve_liste") or [])
                         if not _ist_haertung_fund(f)]
        funde = _funde_normalisieren(
            [f for f in roh_funde if not _ist_haertung_fund(f)], dienste)
        roh_zeilen.append((ip, dienste, funde, eigene, info, aliase))

    alle_cves = []
    for _ip, _d, funde, _e, _i, _a in roh_zeilen:
        alle_cves += [f.get("cve") for f in funde if f.get("cve")]
    exploit_doku = _cve_exploit_doku(alle_cves)
    zeilen = []
    for ip, dienste, funde, eigene, info, aliase in roh_zeilen:
        doku = _fund_doku_aliases(aliase, [f.get("cve") for f in funde])
        # Jede Dienstzeile bekommt ihre Funde und eine Bewertung.
        dienst_zeilen = []
        for d in dienste:
            port = int(d.get("port") or 0)
            p_funde = [f for f in funde if str(f.get("port")) == str(port)]
            for f in p_funde:
                f.setdefault("produkt", d.get("product") or "")
                f.setdefault("version", d.get("version") or "")
                f.setdefault("dienst", d.get("name") or "")
            cves = [str(f.get("cve")) for f in p_funde if f.get("cve")]
            syn = None
            syns = []
            if cves:
                for f in p_funde:
                    if f.get("cve"):
                        s_ein = ansicht.synology_bewertung(info, d, f)
                        if s_ein:
                            syns.append(s_ein)
                # Schlechtester Fall gewinnt: ein offener oder unbewerteter
                # CVE darf nicht von einem erledigten verdeckt werden.
                syn = (next((x for x in syns if not x.get("vermutlich_nicht_zutreffend")
                             and x.get("status") == "offen"), None)
                       or next((x for x in syns if x.get("status") == "nicht bewertet"), None)
                       or (syns[0] if syns else None))
            doc = doku.get(cves[0]) if cves else None
            was_tun = ""
            if syn:
                was_tun = syn.get("was_tun") or ""
            if not was_tun:
                was_tun = _handlung(doc) if len(cves) == 1 else ""
            if not was_tun:
                if cves:
                    was_tun = ("Aktualisieren oder Hersteller-Hinweis prüfen"
                               if not info.get("ist_synology")
                               else "DSM-Update prüfen (Synology-Hinweis)")
                else:
                    was_tun = "nichts zu tun"
            bewertung = _bewertung_text(cves)
            if not bewertung:
                bewertung = "keine bekannte Lücke"
            elif syn and syn.get("vermutlich_nicht_zutreffend"):
                bewertung += " (vermutlich nicht zutreffend)"
            elif syn and syn.get("status") == "nicht bewertet":
                bewertung += " (nicht bewertet)"
            zusatz = " ".join(x for x in (str(d.get("extrainfo") or ""),
                                          "ssl" if d.get("tunnel") == "ssl" else "") if x)
            if str(d.get("method") or "").lower() == "table":
                zusatz = (zusatz + " " if zusatz else "") + "geraten"
            dienst_zeilen.append({
                "port": port,
                "protocol": d.get("protocol") or "tcp",
                "dienst": ansicht.dienst_klartext(d),
                "produkt": d.get("product") or "",
                "version": ansicht.version_text(d),
                "zusatz": zusatz or "-",
                "cpe": d.get("cpe") or "-",
                "methode": d.get("method") or "",
                "funde": p_funde,
                "funde_text": [str(f.get("cve")) if f.get("cve") else "Dienst" for f in p_funde],
                "bewertung": bewertung,
                "was_tun": was_tun,
                "hinweis": (syn or {}).get("hinweis", ""),
                "vermutlich_nicht_zutreffend": bool((syn or {}).get("vermutlich_nicht_zutreffend")),
            })
        # Funde, die keinem Dienst zugeordnet sind, trotzdem zeigen.
        ohne_port = [f for f in funde if not f.get("port")]
        zahl = ansicht.zaehle_funde(funde)
        zahl["dienste"] = len(dienste)
        # "vermutlich nicht zutreffend" nur, wenn JEDER CVE-Fund diesen
        # Hinweis traegt (nicht schon beim ersten).
        cve_zeilen = [z for z in dienst_zeilen if z["funde"] and any(f.get("cve") for f in z["funde"])]
        zahl["vermutlich_nicht_zutreffend"] = bool(cve_zeilen) and all(
            z.get("vermutlich_nicht_zutreffend") for z in cve_zeilen)
        auffaellig = False
        hinweis = ""
        if info.get("dsm") and info.get("exposition_dienste") and not dienste:
            auffaellig, hinweis = True, "Scanner evtl. blockiert"
        # Gespeicherte Plausibilitaetsmeldung des Scanners uebernehmen.
        for a in (j.get("auffaellig") or []):
            if isinstance(a, dict) and str(a.get("ziel")) == str(ip):
                auffaellig = True
                hinweis = a.get("hinweis") or "Scanner evtl. blockiert"
        vergleich, frueher = ansicht.vergleich_und_frueher(client, j, aliase, dienste)
        if auffaellig:
            zahl["vermutlich_nicht_zutreffend"] = False
        satz = ansicht.ergebnis_satz(info.get("name") or ip, zahl, info,
                                     auffaellig=auffaellig, hinweis=hinweis)
        # CVE-Liste fuer die Rueckwaertskompatibilitaet / Detailansicht.
        cve_liste = []
        for f in funde:
            if not f.get("cve"):
                continue
            c = _fund_lesbar(f, dienste, doku.get(f.get("cve")),
                             exploit_doku.get(f.get("cve")))
            cve_liste.append(c)
        cve_liste.sort(key=lambda x: (0 if x["kev"] else 1,
                                      -(x["cvss"] or 0), str(x["cve"])))
        zeile = {
            "ip": ip,
            "name": info.get("name") or ip,
            "geraet": info,
            "aliases": sorted(aliase),
            "dienste": dienste,
            "dienste_tabelle": dienst_zeilen,
            "anzahl": len(dienste),
            "cves": zahl["cves"],
            "kev": zahl["kev"],
            "ausnutzbar": zahl["kev"],
            "befunde": zahl["befunde"],
            "luecken": zahl["luecken"],
            "cvss": max([c["cvss"] or 0 for c in cve_liste] or [0]) or None,
            "vuln_dienste": len({z["port"] for z in dienst_zeilen
                                 if any(f.get("cve") for f in z["funde"])}),
            "cve_liste": cve_liste,
            "funde_top": cve_liste,
            "funde_weitere": 0,
            "funde_ohne_port": ohne_port,
            "nur_dienst": not zahl["cves"],
            "cve_herkunft": "lauf" if eigene else "bestand",
            "zahlen": zahl,
            "vergleich": vergleich,
            "frueher_offen": frueher,
            "umfang": ansicht.umfang(j, frueher),
            "auffaellig": auffaellig,
            "hinweis": hinweis,
            "satz": satz,
        }
        zeilen.append(zeile)

    j["zeilen"] = zeilen
    j["summe_ziele"] = len(zeilen)
    j["summe_dienste"] = sum(z["anzahl"] for z in zeilen)
    j["summe_funde"] = sum(z["befunde"] for z in zeilen)
    j["summe_cves"] = sum(z["cves"] for z in zeilen)
    j["summe_kev"] = sum(z["kev"] for z in zeilen)
    j["ausnutzbar"] = j["summe_kev"]
    j["zahlen"] = {"dienste": j["summe_dienste"], "befunde": j["summe_funde"],
                   "luecken": j["summe_funde"], "cves": j["summe_cves"],
                   "kev": j["summe_kev"]}
    # Die gespeicherten ergebnis-Zahlen fuer die Liste angleichen, ohne das
    # Dokument zu veraendern (die Laufseite ist eine Sicht).
    j["ergebnis"] = dict(j.get("ergebnis") or {})
    j["ergebnis"].update({"dienste": j["summe_dienste"],
                          "befunde": j["summe_funde"],
                          "cves": j["summe_cves"],
                          "kev": j["summe_kev"]})
    j["satz"] = zeilen[0]["satz"] if zeilen else "Keine Ziele geprüft."
    j["umfang"] = (zeilen[0]["umfang"] if zeilen
                   else ansicht.umfang(j))
    j["vergleich"] = (zeilen[0]["vergleich"] if zeilen
                       else {"vorhanden": False, "neu": [], "geschlossen": [],
                             "unveraendert": [], "zeitpunkt": ""})
    j["frueher_offen"] = (zeilen[0]["frueher_offen"] if zeilen else [])
    j["nmap_befehle"] = [str(x) for x in (j.get("log") or [])
                         if str(x).lstrip().lower().startswith("nmap ")]
    j["status_auffaellig"] = bool(
        str(j.get("status") or "") == "auffaellig"
        or any(z.get("auffaellig") for z in zeilen))
    j["auffaellig"] = list(j.get("auffaellig") or [])
    j["zeit_kurz"] = _zeit_kurz(j.get("zeitpunkt"))
    j["verwaist"] = _verwaist(j)
    return j


SCAN_SECRETS_DIR = os.getenv("SCAN_SECRETS_DIR", "/app/secrets")
_NAECHSTER_LAUF_NAME = ""


def _schreibe_ssh_secret(jid, kennwort):
    """: Kennwort in eine eigene Datei (0600) ausserhalb des Index.


    Liegt im Volume scan-secrets (UI schreibt, Scanner liest und loescht).
    Gibt den Dateinamen zurueck oder None.
    """
    name = f"ssh-{jid}.json"
    pfad = os.path.join(SCAN_SECRETS_DIR, name)
    try:
        os.makedirs(SCAN_SECRETS_DIR, mode=0o700, exist_ok=True)
        fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"pass": kennwort}, f)
        return name
    except OSError as e:
        print(f"[t629] {pfad}: {str(e)[:80]}", flush=True)
        return None


def starten(ziele, ports, tiefe, rate, timeout, iot_ok, von="ui",
            ssh=None, takt_s=0, alle_ports=False):
    lauf = aktiver_lauf()
    if lauf:
        seit = lauf.get("zeitpunkt") or ""
        return None, f"Es läuft bereits ein Scan (seit {str(seit)[:16]}) - bitte warten"
    ok, fehler, warnungen = pruefen(ziele, ports, rate, timeout, iot_ok,
                                    alle_ports=alle_ports)
    if not ok:
        return None, "; ".join(fehler)
    jid = "scan-" + uuid.uuid4().hex[:10]
    doc = {
        "job_id": jid,
        "gestartet_von": von,
        "zeitpunkt": _jetzt().isoformat(),
        "ziele": ziele,
        "ports": ports,
        "ports_alle": bool(alle_ports),
        "tiefe": tiefe,
        "rate": int(rate),
        "timeout": int(timeout),
        "status": "wartend",
        "fortschritt": {"fertig": 0, "gesamt": len(ziele), "aktuell": None},
        "dauer_s": None, "fehler": [], "ergebnis": {},
        "abbrechen": False,
    }
    # /: SSH-Abruf je Ziel (Benutzer, Port, Schluessel, Root).

    # GEMESSEN - das Kennwort stand im Klartext im Auftragsdokument
    # (ndr-scan-jobs/_doc/scan-...), also in jedem _search und jeder
    # Sicherung. Jetzt: das Kennwort geht in eine eigene Datei (Volume
    # scan-secrets, 0600); der Auftrag traegt nur `ssh_secret` (Dateiname)
    # und je Ziel `pass_gesetzt: true` - nie das Kennwort.
    if ssh and ssh.get("user"):
        _pass = ssh.pop("pass", "") or ""
        _ziele = {}
        for z in ziele:
            e = dict(ssh)
            e["pass_gesetzt"] = bool(_pass)
            _ziele[z] = e
        doc["ssh"] = _ziele
        if _pass:
            _datei = _schreibe_ssh_secret(jid, _pass)
            if _datei:
                doc["ssh_secret"] = _datei
            else:
                print(f"[t629] {jid}: SSH-Kennwort nicht ablegbar - "
                      f"SSH wird ohne Kennwort scheitern", flush=True)
    # optionaler Name aus dem Formular (ohne alte Signatur zu brechen).

    _nm = str(globals().get("_NAECHSTER_LAUF_NAME") or "").strip()[:80]
    globals()["_NAECHSTER_LAUF_NAME"] = ""
    if _nm:
        doc["name"] = _nm
    try:
        takt = int(takt_s or 0)
    except (TypeError, ValueError):
        takt = 0
    if takt > 0:
        doc["takt_s"] = takt
    client.index(index=JOB_INDEX, id=jid, body=doc, refresh=True)
    return jid, None


def abbrechen(job_id):
    try:
        client.update(index=JOB_INDEX, id=job_id,
                      body={"doc": {"abbrechen": True}}, refresh=True)
        return True
    except Exception:
        return False


def _verwaist(j):
    """Ein Auftrag, den kein Scanner mehr anfasst (Vorgabe: 10 Minuten)."""
    if _ist_agent_job(j):
        return False
    if j.get("status") not in ("wartend", "laeuft"):
        return False
    try:
        seit = datetime.fromisoformat(str(j.get("zeitpunkt")))
        return (datetime.now(timezone.utc) - seit.astimezone(timezone.utc)
                ) > timedelta(minutes=10)
    except Exception:
        return False



def verlauf(tage=30):
    """Scans je Tag -- Grundlage fuer die Verlaufsgrafik oben auf der Seite.

    Gezaehlt wird, was wirklich passiert ist: Auftraege je Tag und die Zahl der
    dabei gefundenen offenen Dienste. Kein Schaetzwert, keine Hochrechnung.
    """
    grenze = (datetime.now(timezone.utc) - timedelta(days=tage))
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": 500,
            "query": {"range": {"zeitpunkt": {"gte": grenze.isoformat()}}},
            "sort": [{"zeitpunkt": "asc"}],
            "_source": ["zeitpunkt", "status", "ergebnisse", "ziele"]})
        treffer = [h["_source"] for h in r["hits"]["hits"]]
    except Exception:
        treffer = []

    pro_tag = {}
    for j in treffer:
        try:
            tag = datetime.fromisoformat(str(j["zeitpunkt"])).astimezone(timezone.utc).date()
        except Exception:
            continue
        e = pro_tag.setdefault(tag, {"scans": 0, "dienste": 0, "ziele": 0})
        e["scans"] += 1
        e["ziele"] += len(j.get("ziele") or [])
        for liste in (j.get("ergebnisse") or {}).values():
            e["dienste"] += sum(1 for d in (liste or []) if d.get("state") == "open")

    # Jeden Tag der Spanne zeigen, auch leere -- aber die Spanne beginnt beim
    # ersten Lauf, nicht 30 Tage vor heute. 24 von 30 Saeulen mit "0 Scans"
    # sind kein Verlauf, sondern Rauschen (UI-Runde 19.11.).
    heute = datetime.now(timezone.utc).date()
    erste = min(pro_tag) if pro_tag else heute
    von_tag = max(erste, heute - timedelta(days=tage - 1))
    anzahl = (heute - von_tag).days + 1
    tage_liste = []
    for i in range(anzahl - 1, -1, -1):
        d = heute - timedelta(days=i)
        e = pro_tag.get(d, {"scans": 0, "dienste": 0, "ziele": 0})
        tage_liste.append({"tag": d.strftime("%d.%m."), "datum": d.isoformat(),
                           "scans": e["scans"], "dienste": e["dienste"],
                           "ziele": e["ziele"]})

    # Geometrie fuer das SVG: eine Saeule je Tag, hoechstens 24 px breit.
    # Wenige Tage sollen nicht zu drei Balken ueber die ganze Breite werden.
    hoehe, luecke = 110, 3
    saeule = max(4, min(24, int((720 - 2 - (len(tage_liste) - 1) * luecke)
                                / max(len(tage_liste), 1))))
    breite = 1 + len(tage_liste) * (saeule + luecke)
    max_scans = max([t["scans"] for t in tage_liste] or [0]) or 1
    max_dienste = max([t["dienste"] for t in tage_liste] or [0]) or 1
    chart = []
    for i, t in enumerate(tage_liste):
        chart.append({
            "x": 1 + i * (saeule + luecke),
            "breite": saeule,
            "h_scans": max(2, round((hoehe - 4) * t["scans"] / max_scans)),
            "h_dienste": max(2, round((hoehe - 4) * t["dienste"] / max_dienste)),
            "leer": t["scans"] == 0,
            "tag": t["tag"], "scans": t["scans"], "dienste": t["dienste"],
        })

    summe_dienste = sum(t["dienste"] for t in tage_liste)
    summe_scans = sum(t["scans"] for t in tage_liste)
    letzter = treffer[-1] if treffer else None
    return {
        "tage": tage_liste,
        "scans": summe_scans,
        "dienste": summe_dienste,
        "hoechster": max([t["scans"] for t in tage_liste] or [0]),
        "letzter": (datetime.fromisoformat(str(letzter.get("zeitpunkt")))
                    .strftime("%d.%m.%Y %H:%M") if letzter else None),
        "letzter_status": (letzter or {}).get("status"),
        "von": von_tag.strftime("%d.%m."), "bis": heute.strftime("%d.%m."),
        "tage_gesehen": len(tage_liste),
        "tage_ohne": sum(1 for t in tage_liste if t["scans"] == 0),
        "chart": chart, "chart_breite": breite, "chart_hoehe": hoehe,
    }


def _ergebnis_worte(j):
    z = j.get("zahlen") or {}
    if not z:
        e = j.get("ergebnis") or {}
        z = {"dienste": e.get("dienste") or 0,
             "befunde": e.get("befunde") or 0,
             "cves": e.get("cves") or 0, "kev": e.get("kev") or 0}
    d, f, c, k = int(z.get("dienste") or 0), int(z.get("befunde") or 0), int(z.get("cves") or 0), int(z.get("kev") or 0)
    if j.get("status") == "auffaellig":
        return f"{d} Dienste · Status auffällig (Scanner evtl. blockiert)"
    if not d and not f:
        return "keine Dienste erreichbar" if j.get("status") in ("fertig", "ok") else "noch kein Ergebnis"
    teile = [f"{d} Dienste", f"{f} Funde"]
    if c:
        teile.append(f"{c} CVE" + ("s" if c != 1 else ""))
    if k:
        teile.append(f"{k} KEV")
    return " · ".join(teile)


def laeufe(limit=10):
    try:
        r = client.search(index=JOB_INDEX, body={
            "size": limit, "sort": [{"zeitpunkt": "desc"}],
            "_source": ["job_id", "name", "zeitpunkt", "status", "ziele",
                        "fehler", "fortschritt", "dauer_s", "ergebnis", "tiefe",
                        "takt_s", "naechstes", "folge_von", "ergebnisse",
                        "funde", "auffaellig", "ports", "udp_ports",
                        "gestartet", "beendet"]})
        out = []
        for h in r["hits"]["hits"]:
            j = h["_source"]
            j.setdefault("job_id", h.get("_id"))
            alter = _job_alter_s(j)
            j["nicht_abgeholt"] = bool(
                _ist_agent_job(j)
                and (j.get("nicht_abgeholt") or j.get("status") == "abgelaufen"
                     or (j.get("status") == "wartend" and alter is not None
                         and alter > AGENT_WARTE_GRENZE_S)))
            j["verwaist"] = False if j["nicht_abgeholt"] else _verwaist(j)
            j["naechstes_text"] = ""
            if j.get("naechstes"):
                try:
                    j["naechstes_text"] = datetime.fromisoformat(
                        str(j["naechstes"]).replace("Z", "+00:00")
                    ).astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M")
                except Exception:
                    pass
            # Gerätename statt Auftrags-ID und Ergebnis in Worten.
            name = str(j.get("name") or "").strip()
            if not name:
                ziele = list(j.get("ziele") or [])
                try:
                    info_map, _ = ansicht.lade_geraete(client, ziele)
                    namen = [str((info_map.get(z) or {}).get("name") or z)
                             for z in ziele]
                    name = ", ".join(dict.fromkeys(namen)) or j["job_id"]
                except Exception:
                    name = ", ".join(str(z) for z in ziele) or j["job_id"]
            j["anzeige_name"] = name
            try:
                zahlen = ansicht.zaehle_funde(ansicht.funde_fuer(j, set(
                    list(j.get("ziele") or []) + list((j.get("ergebnisse") or {}).keys())
                    + list((j.get("funde") or {}).keys()))) or [])
                d = 0
                for liste in (j.get("ergebnisse") or {}).values():
                    d += sum(1 for x in (liste or []) if str(x.get("state") or "open").lower() == "open")
                zahlen["dienste"] = d
                j["zahlen"] = zahlen
            except Exception:
                j["zahlen"] = {}
            j["ergebnis_text"] = _ergebnis_worte(j)
            j["dauer_text"] = ansicht.dauer_text(j)
            out.append(j)
        return out
    except Exception:
        return []


def warnung_scanner(akt):
    """: nur ein wartender SCAN-Auftrag > 45 s und fehlender Scanner."""

    if not akt or akt.get("status") != "wartend":
        return None
    if not _ist_scan_job(akt):
        return None
    try:
        seit = datetime.fromisoformat(str(akt["zeitpunkt"]).replace("Z", "+00:00"))
        if seit.tzinfo is None:
            seit = seit.replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc) - seit.astimezone(timezone.utc)) > timedelta(seconds=45):
            if scanner_da():
                return None
            return ("Der Auftrag steht seit über 45 s auf 'wartend' - es scheint kein "
                    "Scanner zu laufen. Auf dieser Instanz fehlt der Container "
                    "ndr-scanner.")
    except Exception:
        pass
    return None


# ---------- Routen ----------

def _seitendaten(request: Request, form=None, freigabe_noetig=None):
    """Alles, was beide Scan-Seiten brauchen - einmal gebaut, zweimal benutzt."""
    try:
        raeume_alte_agenten()
    except Exception:
        pass
    daten = {
        "form": dict(form or {}),
        "freigabe_noetig": list(freigabe_noetig or []),
        "akt": aktiver_lauf(),
        "laeufe": laeufe(),
        "jetzt": _jetzt().isoformat(timespec="seconds"),
        "fehler": request.query_params.get("fehler"),
        "verlauf": verlauf(),
    }
    daten["scanner_warnung"] = warnung_scanner(daten["akt"])
    # Freigabeliste bei JEDER Anfrage neu lesen (kein Cache - Hermes hat es gemessen)
    daten["liste"] = liste_lesen()
    # Scanner liest 0 Ziele, obwohl die Oberfläche Einträge zeigt.

    _sl = scanner_liste_stand()
    daten["scanner_liste"] = _sl
    daten["ziel_liste_warnung"] = None
    if _sl and _sl.get("erlaubt") == 0 and (daten["liste"].get("allow") or []):
        daten["ziel_liste_warnung"] = (
            f"Der Scanner liest 0 erlaubte Ziele, die Oberfläche zeigt "
            f"{len(daten['liste']['allow'])} - Rechte oder Pfad der Zieldatei prüfen "
            f"({_sl.get('ziel_datei') or '?'}). Jede Freigabe wird sonst abgelehnt.")
    if _sl and _sl.get("ungueltig"):
        daten["ziel_liste_warnung"] = (
            (daten["ziel_liste_warnung"] + " " if daten["ziel_liste_warnung"] else "")
            + "Ungültige Zeilen in der Zieldatei: "
            + ", ".join(str(x) for x in _sl["ungueltig"][:10]))
    daten["freigabe_pfad"] = TARGETS_PATH
    daten["vorlagen"] = sorted(vorlagen().keys())
    daten["vorlage"] = vorlage(request.query_params.get("vorlage") or "")
    daten["vorlage_name"] = request.query_params.get("vorlage")
    daten["ziel"] = request.query_params.get("ziel")
    # der konfigurierte IoT-Bereich - die Vorlage bekommt den Text

    # und den Treffer, nicht ein festes Präfix.
    _iot_text = iot_netz_text()
    daten["iot_netz_text"] = _iot_text
    daten["iot_netz_hinweis"] = f" ({_iot_text})" if _iot_text else ""
    daten["ziel_ist_iot"] = _ist_iot(daten["ziel"])
    if request.query_params.get("job"):
        daten["job"] = job(request.query_params.get("job"))
        if daten["job"]:
            daten["job"]["verwaist"] = _verwaist(daten["job"])
    return daten


@router.get("/scan/lauf/{job_id}", response_class=HTMLResponse)
def scan_lauf(job_id: str, request: Request):
    """Das Ergebnis eines Laufs: je Ziel die offenen Dienste und die Funde."""
    j = lauf_detail(job_id)
    if not j:
        return RedirectResponse("/scan?fehler=Lauf+nicht+gefunden", status_code=303)
    return templates.TemplateResponse("scan_lauf.html",
                                      {"request": request, "j": j})


@router.get("/scan", response_class=HTMLResponse)
def scan_uebersicht(request: Request):
    """Was bisher passiert ist: Verlauf, Kennzahlen und die letzten Laeufe."""
    # alte Links /scan?job=<id> fuehren zur Ergebnisseite.

    _jid = str(request.query_params.get("job") or "").strip()
    if _jid:
        return RedirectResponse("/scan/lauf/" + urllib.parse.quote(_jid, safe=""),
                                status_code=303)
    return templates.TemplateResponse("scan_uebersicht.html",
                                      {"request": request, "s": _seitendaten(request)})


@router.get("/scan/konfigurieren", response_class=HTMLResponse)
def scan_konfigurieren(request: Request):
    """Der Ort, an dem ein Scan vorbereitet wird: Freigabe, Ziele, Ports."""
    return templates.TemplateResponse("scan.html",
                                      {"request": request, "s": _seitendaten(request)})


@router.post("/scan/start")
def scan_start(request: Request = None, ziele_modus: str = Form("auswahl"), ziele: str = Form(""),
               bereich: str = Form(""), name: str = Form(""),
               profil: str = Form("standard"), manuell: str = Form("0"),
               ports_modus: str = Form("profil"), ports_eigen: str = Form(""),
               tiefe: str = Form("leicht"), rate: str = Form("200"),
               timeout: str = Form("120"), ssh_user: str = Form(""),
               ssh_port: str = Form("22"), ssh_key: str = Form(""),
               ssh_pass: str = Form(""), ssh_root: str = Form("0"),
               takt_s: str = Form("0"), iot_ok: str = Form("0"),
               bestaetigt: str = Form("0"), aktion: str = Form("start")):
    if request is None:
        request = types.SimpleNamespace(query_params={})
    (ziele_modus, ziele, bereich, name, profil, manuell, ports_modus,
     ports_eigen, tiefe, rate, timeout, ssh_user, ssh_port, ssh_key,
     ssh_pass, ssh_root, takt_s, iot_ok, bestaetigt, aktion) = [
        _fstr(x) for x in (ziele_modus, ziele, bereich, name, profil,
                           manuell, ports_modus, ports_eigen, tiefe, rate,
                           timeout, ssh_user, ssh_port, ssh_key, ssh_pass,
                           ssh_root, takt_s, iot_ok, bestaetigt, aktion)]
    form = {
        "ziele_modus": ziele_modus, "ziele": ziele, "bereich": bereich,
        "name": name, "profil": profil, "ports_modus": ports_modus,
        "ports_eigen": ports_eigen, "tiefe": tiefe, "rate": rate,
        "timeout": timeout, "ssh_user": ssh_user, "ssh_port": ssh_port,
        "ssh_key": ssh_key, "ssh_root": ssh_root, "takt_s": takt_s,
        "iot_ok": iot_ok,
    }
    name = str(name or "").strip()[:80]
    prof = str(profil or "").strip().lower()
    if (prof in PROFILE and str(manuell or "") not in ("1", "on", "true")
            and ports_modus not in ("alle", "eigene")):
        ports_modus, tiefe = PROFILE[prof]
    ziel_liste = _ziele_aufloesen(ziele_modus, ziele, bereich)

    liste = liste_lesen()
    unbekannt = []
    if liste.get("vorhanden"):
        for z in ziel_liste:
            art, _e = _gesperrt(z, liste)
            if art == "unbekannt":
                unbekannt.append(z)
    bestaetigt_ok = str(bestaetigt or "").strip().lower() in (
        "1", "on", "true", "ja")
    will_freigeben = str(aktion or "").strip().lower() in (
        "freigeben", "freigeben_und_scannen")
    if unbekannt and not (will_freigeben and bestaetigt_ok):
        daten = _seitendaten(request, form=form, freigabe_noetig=unbekannt)
        if will_freigeben:
            daten["fehler"] = ("Freigabe nur mit Bestätigung: das Ziel ist "
                               "kein Produktivsystem.")
        return templates.TemplateResponse("scan.html",
                                          {"request": request, "s": daten})
    if unbekannt and will_freigeben and bestaetigt_ok:
        for z in unbekannt:
            ok_f, fehler_f = freigeben(z, "Scan")
            if not ok_f:
                return RedirectResponse(
                    "/scan/konfigurieren?fehler="
                    + urllib.parse.quote(str(fehler_f))[:200], status_code=303)

    port_liste = _ports_aufloesen(ports_modus, ports_eigen, ziel_liste)
    _ssh = None
    if ssh_user.strip():
        _ssh = {"user": ssh_user.strip(),
                "port": int(ssh_port) if str(ssh_port).strip().isdigit() else 22,
                "key": ssh_key.strip(),
                "pass": ssh_pass,
                "root_ok": ssh_root in ("1", "on", "true")}
    global _NAECHSTER_LAUF_NAME
    _NAECHSTER_LAUF_NAME = name
    try:
        jid, fehler = starten(ziel_liste, port_liste,
                              TIEFE.get(tiefe, "leicht"),
                              rate, timeout, iot_ok in ("1", "on", "true"),
                              ssh=_ssh, takt_s=takt_s,
                              alle_ports=(ports_modus == "alle"))
    finally:
        _NAECHSTER_LAUF_NAME = ""
    if fehler:
        # B3: Die Meldung gehoert auf die Seite mit dem Formular.

        # `/scan` ist die Uebersicht und zeigte sie nicht - der Nutzer
        # klickte "Scan starten" und sah nichts.
        return RedirectResponse(
            "/scan/konfigurieren?fehler=" + fehler.replace(" ", "+")[:200],
            status_code=303)
    return RedirectResponse(f"/scan?job={jid}", status_code=303)


@router.get("/scan/ziele", response_class=HTMLResponse)
def scan_ziele(request: Request):
    """: die Freigabeliste hat ihren eigenen Bereich."""

    return templates.TemplateResponse("scan_freigaben.html",
                                      {"request": request, "s": _seitendaten(request)})


@router.post("/scan/freigabe")
def scan_freigabe(adresse: str = Form(""), grund: str = Form(""),
                  bestaetigt: str = Form("0"), zurueck: str = Form("")):
    # B9b: gleiche Falle wie beim Entziehen - die Rueckmeldung

    # gehoert auf die Seite mit dem Formular, nicht auf die Uebersicht.
    basis = {"/scan/ziele": "/scan/ziele"}.get(zurueck, "/scan/konfigurieren")
    if bestaetigt not in ("1", "on", "true"):
        return RedirectResponse(basis + "?fehler=Freigabe+nur+mit+Best%C3%A4tigung",
                                status_code=303)
    ok, fehler = freigeben(adresse, grund)
    ziel = basis + "?ok=Freigabe+gespeichert" if ok else \
        basis + "?fehler=" + urllib.parse.quote(fehler)
    return RedirectResponse(ziel, status_code=303)


@router.post("/scan/entziehen")
def scan_entziehen(adresse: str = Form(""), zurueck: str = Form("")):
    # B9: Zurueck auf die Seite, auf der das Formular stand.

    # Vorher ging es immer auf `/scan` (Uebersicht) - der Nutzer stand aber
    # auf `/scan/konfigurieren` und sah seine Freigabeliste nicht mehr.
    #
    # Nur zwei Ziele sind erlaubt; alles andere faellt auf die
    # Konfigurationsseite. Kein offener Redirect.
    basis = {"/scan/ziele": "/scan/ziele"}.get(zurueck, "/scan/konfigurieren")
    entziehen(adresse)
    return RedirectResponse(basis + "?ok=Freigabe+entzogen", status_code=303)


@router.post("/scan/vorlage")
def scan_vorlage(name: str = Form(""), vorlage_name: str = Form(""),
                 ziele_modus: str = Form("auswahl"), ziele: str = Form(""),
                 bereich: str = Form(""), profil: str = Form("standard"),
                 manuell: str = Form("0"), ports_modus: str = Form("profil"),
                 ports_eigen: str = Form(""), tiefe: str = Form("leicht"),
                 rate: str = Form("200"), timeout: str = Form("120")):
    (name, vorlage_name, ziele_modus, ziele, bereich, profil, manuell,
     ports_modus, ports_eigen, tiefe, rate, timeout) = [
        _fstr(x) for x in (name, vorlage_name, ziele_modus, ziele,
                           bereich, profil, manuell, ports_modus,
                           ports_eigen, tiefe, rate, timeout)]
    tname = str(vorlage_name or name or "").strip()[:80]
    if str(profil or "").strip().lower() in PROFILE and str(manuell or "") not in ("1", "on", "true"):
        ports_modus, tiefe = PROFILE[str(profil).strip().lower()]
    ok, fehler = vorlage_speichern(tname, {
        "ziele_modus": ziele_modus, "ziele": ziele, "bereich": bereich,
        "profil": profil or "standard", "ports_modus": ports_modus,
        "ports_eigen": ports_eigen, "tiefe": tiefe, "rate": rate,
        "timeout": timeout})
    if not ok:
        return RedirectResponse("/scan/konfigurieren?fehler=" + urllib.parse.quote(fehler),
                                status_code=303)
    return RedirectResponse("/scan/konfigurieren?vorlage="
                            + urllib.parse.quote(tname) + "#scanform",
                            status_code=303)


@router.post("/scan/{job_id}/abbrechen")
def scan_abbrechen(job_id: str):
    abbrechen(job_id)
    return RedirectResponse(f"/scan?job={job_id}", status_code=303)


@router.get("/api/scan/status")
def api_scan_status(job_id: str = ""):
    if job_id:
        j = job(job_id)
        if not j:
            return JSONResponse({"error": "nicht gefunden"}, status_code=404)
        return j
    return {"akt": aktiver_lauf(), "laeufe": laeufe()}


@router.get("/api/scan/vorschau")
def api_scan_vorschau(ziele_modus: str = "auswahl", ziele: str = "", bereich: str = "",
                      ports_modus: str = "profil", ports_eigen: str = "",
                      rate: str = "200", profil: str = "standard",
                      manuell: str = "0"):
    if str(profil or "").strip().lower() in PROFILE and str(manuell or "") not in ("1", "on", "true"):
        ports_modus, _tiefe = PROFILE[str(profil).strip().lower()]
    z = _ziele_aufloesen(ziele_modus, ziele, bereich)
    p = _ports_aufloesen(ports_modus, ports_eigen, z)
    return {"ziele": len(z), "ports": len(p),
            "schaetzung_s": schaetzung(z, p, rate)}
