"""
nghls - Quellen: Status, Sammelfehler, Katalog und Anlegen

Drei Ebenen an einer Stelle:
  1. **Sammelfehler** - welche Quelle stört gerade? (Rapid7: „Collection Errors")
  2. **Status** - je source_kind Volumen, letzter Eingang, Parse-Qualität
  3. **Katalog** - welche Arten kennt das Produkt, welche liefern, welche Adressen

**Anlegen:** die Seite schreibt `data/sources.yaml` - dasselbe Format, das
`collector/sources.py` liest (`kind:` + `- adresse`). Kein privates JSON, das
später jemand übersetzen muss.

Der Collector liest heute `/app/sources.yaml` aus dem Image. Damit er diese Datei
benutzt, braucht sein Container das data-Verzeichnis und `SOURCES_FILE` - das ist
ein Compose-Eintrag (Harrys Datei) und steht als Hinweis auf der Seite.
"""
import ipaddress
import json
import os
import re
import time
import settings
from urllib.parse import quote, urlparse
from datetime import datetime, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import cloudflare_page
import einrichtung as einrichtung_mod
import lebenszeichen
import sources_api
import sources_meta
import system as system_mod

router = APIRouter()

def _cf_zustand():
    """Zustand der Cloudflare-Quelle - ohne Token."""

    try:
        return cloudflare_page.zustand()
    except Exception:
        return {"eingerichtet": False, "account": "", "zone": "", "stand": None}


templates = None

YAML_PATH = os.getenv("SOURCES_YAML", "/app/data/sources.yaml")

# Startinhalt, falls die Datei fehlt: leer.
#
# Frueher standen hier Beispieladressen. Die wurden beim ersten Aufruf in
# data/sources.yaml geschrieben - und weil sie nicht zum Netz des Nutzers
# passten, landeten fast alle Ereignisse unter "unbekannt". Eine Zuordnung
# muss aus dem echten Netz kommen, nie aus dem Quelltext.
DEFAULT = {}

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_ADDR_RE = re.compile(rf"^{_IP}(?:-{_IP})?$")
_CIDR_RE = re.compile(rf"^{_IP}/[0-9]{{1,2}}$")


def init(app_templates):
    global templates
    templates = app_templates
    # Werte aus data/settings.json einmalig in quellen.env holen.

    # Ohne diesen Aufruf war die Übernahme toter Code - nach dem Entfernen
    # der Karten unter Allgemein wäre der Schlüssel nirgends mehr zu sehen.
    try:
        _uebernimm_settings()
    except Exception:
        pass


# ---------- Die Datei ----------

def load_sources(pfad=None):
    """YAML lesen: kind -> [adressen]. Kommentare und Leerzeilen ignorieren."""
    pfad = pfad or YAML_PATH
    try:
        with open(pfad, encoding="utf-8") as fh:
            zeilen = fh.readlines()
    except FileNotFoundError:
        return dict(DEFAULT), False
    out, kind = {}, None
    for roh in zeilen:
        z = roh.rstrip("\r\n")
        if not z.strip() or z.lstrip().startswith("#"):
            continue
        if not z.startswith((" ", "\t")) and z.rstrip().endswith(":"):
            kind = z.strip()[:-1]
            if kind == "zonen":
                # Der Zonenblock gehört nicht zu den Quellen (Harrys Reader, 707538a)
                kind = None
                continue
            out.setdefault(kind, [])
        elif kind and z.strip().startswith("-"):
            wert = z.strip()[1:].strip()
            if wert:
                out[kind].append(wert)
    return out or dict(DEFAULT), True


def load_zonen(pfad=None):
    """Der `zonen:`-Block aus sources.yaml - dort liest ihn der Collector (707538a).

    Fehlt er, gilt im Collector UTC. Die Oberfläche muss ihn deshalb mitschreiben.
    """
    pfad = pfad or YAML_PATH
    out, im_block = {}, False
    try:
        with open(pfad, encoding="utf-8") as fh:
            for roh in fh:
                z = roh.split("#", 1)[0].rstrip()
                if not z.strip():
                    continue
                if not z.startswith((" ", "\t")):
                    im_block = z.rstrip().endswith(":") and z.strip()[:-1] == "zonen"
                    continue
                if im_block and ":" in z:
                    art, _, zone = z.strip().partition(":")
                    if art.strip() and zone.strip():
                        out[art.strip()] = zone.strip()
    except FileNotFoundError:
        return {}
    except Exception:
        return {}
    return out


def load_transporte(pfad=None):
    """: ` transporte: syslog, ipfix` je Art.


    Fehlt die Zeile, gilt die Vorgabe: `ipfix` kann nur IPFIX, jede andere
    Art nur Syslog. Alte Dateien bleiben damit lesbar - und Syslog einer
    reinen IPFIX-Adresse wird nicht mehr falsch als "ipfix" beschriftet.
    """
    pfad = pfad or YAML_PATH
    out, kind = {}, None
    try:
        with open(pfad, encoding="utf-8") as fh:
            for roh in fh:
                z = roh.split("#", 1)[0].rstrip()
                if not z.strip():
                    continue
                if not z.startswith((" ", "\t")):
                    kind = (z.strip()[:-1] if z.strip().endswith(":")
                            else None)
                    if kind == "zonen":
                        kind = None
                    continue
                if kind and z.strip().lower().startswith("transporte:"):
                    roh_werte = z.strip().split(":", 1)[1]
                    werte = {w.strip().lower()
                             for w in re.split(r"[,\s]+", roh_werte)
                             if w.strip()}
                    if werte:
                        out[kind] = werte
    except FileNotFoundError:
        return {}
    except Exception:
        return {}
    return out


# Diese Quellen werden per API abgefragt (dns-Dienst bzw. eigener

# Poller). Sie schicken von sich aus nichts - ein Syslog-Schalter waere dort
# eine Behauptung ohne Deckung.
ABFRAGE_QUELLEN = {"pihole", "adguard", "ha", "proxmox", "pbs", "unifi",
                  "cloudflare", "fritzbox", "cve-feed", "otx", "virustotal",
                  "synology-dsm"}

def transporte_vorgabe(kind):
    if str(kind) in ABFRAGE_QUELLEN:
        return {"api"}
    return {"ipfix"} if str(kind) == "ipfix" else {"syslog"}


def transporte_fuer(kind, pfad=None):
    # gespeicherte Syslog-Wege fuer API-Quellen sind Altlast.

    if str(kind) in ABFRAGE_QUELLEN:
        return {"api"}
    return load_transporte(pfad).get(kind) or transporte_vorgabe(kind)


def _transporte_mit(kind, werte, transporte=None):
    tr = dict(load_transporte() if transporte is None else transporte)
    tr[kind] = set(werte)
    return tr


def save_sources(daten, pfad=None, transporte=None):
    pfad = pfad or YAML_PATH
    if transporte is None:
        transporte = load_transporte(pfad)
    os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
    zeilen = [
        "# Quellen-Zuordnung - geschrieben von der Oberfläche\n",
        f"# Stand: {datetime.now().strftime('%d.%m.%Y %H:%M')}\n",
        "# Format wie collector/sources.yaml: Bereiche als start-ende.\n",
        "\n",
    ]
    for kind in sorted(daten):
        if not daten[kind]:
            continue
        zeilen.append(f"{kind}:\n")
        for a in daten[kind]:
            zeilen.append(f"  - {a}\n")
        if transporte.get(kind):
            zeilen.append("  transporte: "
                          + ", ".join(sorted(transporte[kind])) + "\n")
        zeilen.append("\n")
    # /Harry 707538a: die Zeitzone je Art liest der Collector aus DIESER

    # Datei (`zonen:`), nicht aus source_meta.json. Also hier mitschreiben -
    # sonst gilt im Collector UTC und jede Zeit im Kopf ist um eine Stunde falsch.
    # Vorrang: bewusst gesetzte Zone (Oberfläche) > vorhandener Block in der
    # Datei (von Hand gemessen) > Vorgabe.
    alt = load_zonen(pfad)
    zonen = []
    for kind in sorted(daten):
        if not daten[kind]:
            continue
        zone = (sources_meta.gesetzt_tz(kind) or alt.get(kind)
                or sources_meta.fuer(kind).get("tz") or settings.get("DISPLAY_TZ") or "UTC")
        zonen.append(f"  {kind}: {zone}\n")
    if zonen:
        zeilen.append("zonen:\n")
        zeilen.extend(zonen)
        zeilen.append("\n")
    tmp = pfad + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("".join(zeilen))
    os.replace(tmp, pfad)


def _netze(eintrag):
    """Ein Eintrag als Liste von ipaddress-Netzen - für die Überschneidungsprüfung."""
    try:
        if "-" in eintrag:
            a, b = [x.strip() for x in eintrag.split("-", 1)]
            return list(ipaddress.summarize_address_range(
                ipaddress.ip_address(a), ipaddress.ip_address(b)))
        if "/" in eintrag:
            return [ipaddress.ip_network(eintrag, strict=False)]
        return [ipaddress.ip_network(eintrag + "/32")]
    except Exception:
        return []


def _schon_woanders(neu, daten, eigener_kind):
    """Steckt eine der neuen Adressen schon bei einer anderen Art? (Auftrag §4)

    Eine IP gehört genau einer Quelle - sonst landet dieselbe Zeile je nach
    Ladereihenfolge in wechselnden Arten, und „welche Quelle liefert nicht?" ist
    nicht mehr beantwortbar.
    """
    for e in neu:
        for n in _netze(e):
            for kind, liste in daten.items():
                if kind == eigener_kind:
                    continue
                for alt in liste:
                    for m in _netze(alt):
                        if n.overlaps(m):
                            return kind, alt
    return None, None


def _schon_enthalten(neu, liste):
    """Überschneidet sich eine neue Adresse mit einem Eintrag derselben Art?

    Hermes' Auflage zu `d3bbc47`: `192.0.2.90` ging zusätzlich durch, obwohl
    `192.0.2.90-192.0.2.94` schon eingetragen war. Der Zeichenketten-Vergleich
    sieht das nicht - hier wird die Abdeckung verglichen.
    """
    for e in neu:
        for n in _netze(e):
            for alt in liste:
                if alt == e:
                    continue
                for m in _netze(alt):
                    if n.overlaps(m):
                        return alt
    return None


def _anzahl(adresse):
    """Wie viele Adressen stecken in einem Eintrag? Bereich und CIDR zählen."""
    try:
        if "/" in adresse:
            return ipaddress.ip_network(adresse, strict=False).num_addresses
        if "-" in adresse:
            a, b = [x.strip() for x in adresse.split("-", 1)]
            return int(ipaddress.ip_address(b)) - int(ipaddress.ip_address(a)) + 1
        return 1
    except Exception:
        return 0


def _adressen_pruefen(text, leer_ok=False):
    """Eine Adresse oder ein Bereich je Zeile (Komma erlaubt).

    : nur private Adressen, höchstens 256 Adressen je Eintrag - sonst hätte

    ein einzelner Eintrag den ganzen Bestand gescannt.

    : `leer_ok` fehlte in der Signatur (NameError bei leerem Feld), und

    bei Bereich/CIDR wurde nur die erste Adresse auf "privat" geprüft. Beides
    ist hier geradegezogen; doppelte Einträge fallen weg.
    """
    teile = list(dict.fromkeys(
        t.strip() for t in re.split(r"[\n,]", text or "") if t.strip()))
    if not teile:
        return (True, []) if leer_ok else (False, "keine Adresse angegeben")
    schlecht = [t for t in teile
                if not _ADDR_RE.match(t) and not _CIDR_RE.match(t)]
    if schlecht:
        return False, "keine gültige IP: " + ", ".join(schlecht[:3])
    for t in teile:
        if _anzahl(t) == 0:
            return False, f"{t} ist kein gültiger Bereich"
        try:
            if "/" in t:
                netz = ipaddress.ip_network(t, strict=False)
                privat = (netz.network_address.is_private
                          and netz.broadcast_address.is_private)
            elif "-" in t:
                a, b = (x.strip() for x in t.split("-", 1))
                privat = (ipaddress.ip_address(a).is_private
                          and ipaddress.ip_address(b).is_private)
            else:
                privat = ipaddress.ip_address(t).is_private
        except Exception:
            return False, f"{t} ist keine gültige Adresse"
        if not privat:
            return False, f"{t} ist keine private Adresse"
        if _anzahl(t) > 256:
            return False, f"{t} umfasst {_anzahl(t)} Adressen - erlaubt sind 256"
    return True, teile


# Jede Quelle, die der Code kennt, steht hier - mit den Feldern, die

# sie wirklich braucht. `modus` sagt, wohin gespeichert wird:
#   yaml       -> data/sources.yaml (Adressen)
#   env        -> config/quellen.env (URL/Zugang)
#   cloudflare -> config/quellen.env (Token/Zone)
#   agent      -> kein Feld, nur der Verweis auf /agent
_ADRESSE = {"name": "adresse", "label": "source.field.address",
            "placeholder": "192.0.2.10"}

KATALOG = [
    {"kind": "udm", "label": "UniFi (UDM + APs)", "art_key": "syslog_ipfix",
     "help": "Firewall-Ereignisse, Admin-Aktivität und gerouteter Verkehr.",
     "modus": "udm", "syslog": True,
     "felder": [
         # Die UDM selbst braucht ein Feld - vorher gab es nur den

         # AP-Filter, und `udm:` landete nie in sources.yaml.
         {"name": "adresse", "label": "source.field.address_optional",
          "placeholder": "192.0.2.1"},
         {"name": "ap_filter", "label": "source.field.address_optional",
          "placeholder": "192.0.2.20"}]},
    {"kind": "synology", "label": "Synology DSM", "art_key": "syslog",
     "help": "NAS: Anmeldungen, Freigaben, Dateizugriffe.",
     "modus": "yaml", "syslog": True,
     "felder": [{"name": "adresse", "label": "source.field.address_optional",
                 "placeholder": "192.0.2.10"}]},
    # Synology mit Anmeldung. Der Syslog-Eintrag oben bleibt fuer

    # Ereignisse; hier kommt die DSM-API dazu (Version, Pakete, Volumes).
    # Bewusst ein eigener Eintrag, damit eine vorhandene Syslog-Quelle
    # nicht umgestellt werden muss.
    {"kind": "synology-dsm", "label": "Synology DSM (Anmeldung)",
     "art_key": "poller",
     "help": "DSM-Version, Pakete und Volumes ueber die API. Konto mit "
             "Leserechten, ohne Zwei-Faktor.",
     "modus": "env", "check": "synology",
     "env": {"url": "SYNOLOGY_URL", "user": "SYNOLOGY_USER",
             "pass": "SYNOLOGY_PASS"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "https://192.0.2.10:5001"},
         {"name": "user", "label": "source.field.user"},
         {"name": "pass", "label": "source.field.pass", "secret": True}]},
    # GEMESSEN - HA war nur als Syslog-Quelle eingetragen. Ausgewertet

    # wurde, was HA ins Log schreibt; der Geraetezustand blieb unsichtbar.
    # Jetzt eine echte Quelle: Adresse und Long-Lived Token.
    {"kind": "ha", "label": "Home Assistant", "art_key": "poller",
     "help": "Geraetezustand ueber die API. Read-only - es wird nur gelesen.",
     "modus": "env", "check": "ha",
     "env": {"url": "HA_URL", "token": "HA_TOKEN"},
     "felder": [
         {"name": "token", "label": "source.field.token", "secret": True,
          "placeholder": "Long-Lived Access Token"}]},
    {"kind": "adguard", "label": "AdGuard Home", "art_key": "dns",
     "help": "DNS-Abfragen und geblockte Domains.",
     "modus": "env", "check": "adguard",
     "env": {"url": "ADGUARD_URL", "user": "ADGUARD_USER",
             "pass": "ADGUARD_PASS"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "https://192.0.2.10:443"},
         {"name": "user", "label": "source.field.user", "placeholder": "admin"},
         {"name": "pass", "label": "source.field.pass", "secret": True}]},
    {"kind": "pihole", "label": "Pi-hole (v6)", "art_key": "dns",
     "help": "DNS-Abfragen; App-Passwort statt Login.",
     "modus": "env", "check": "pihole",
     "env": {"url": "PIHOLE_URL", "pass": "PIHOLE_PASS"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "http://192.0.2.10"},
         {"name": "pass", "label": "source.field.app_pass", "secret": True}]},
    {"kind": "fritzbox", "label": "FRITZ!Box", "art_key": "poller",
     "help": "Geräte, Anschlüsse und WLAN.",
     "modus": "env", "check": "fritzbox",
     "env": {"url": "FRITZBOX_URL", "user": "FRITZBOX_USER",
             "pass": "FRITZBOX_PASS"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "http://192.0.2.1"},
         {"name": "user", "label": "source.field.user"},
         {"name": "pass", "label": "source.field.pass", "secret": True}]},
    {"kind": "proxmox", "label": "Proxmox VE", "art_key": "poller",
     "help": "Gäste und deren Netzverkehr.",
     "modus": "env", "check": "proxmox",
     "env": {"url": "PROXMOX_URL", "token": "PROXMOX_TOKEN"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "https://192.0.2.10:8006"},
         {"name": "token", "label": "source.field.token", "secret": True}]},
    # Proxmox Backup Server. Zwei Wege - Syslog (PBS ist Debian)

    # und die API. Die API liefert Bestand, Sicherungen und Job-Ergebnisse;
    # das Syslog liefert Aufgaben und Fehler im Klartext.
    {"kind": "pbs", "label": "Proxmox Backup Server", "art_key": "poller",
     "help": "Sicherungen, Datastores und Aufgabe-Ergebnisse. Token mit "
             "Audit auf / - kein Schreibzugriff.",
     "modus": "env", "check": "pbs",
     # -Nachtrag: GEMESSEN - vier Felder waren zu viel. Der Nutzer

     # traegt ein wie bei Proxmox VE: Adresse und Token. Der Token wird beim
     # Speichern an `:` oder `=` zerlegt, den Knoten holt die API aus
     # GET /api2/json/nodes.
     "env": {"url": "PBS_URL", "token": "PBS_TOKEN"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "https://10.0.20.30:8007"},
         {"name": "token", "label": "source.field.token", "secret": True,
          "placeholder": "nghls@pbs!audit:geheim"}]},
    # UniFi als eigene Quelle. Die API liefert Namen; Flow und

    # Syslog bleiben eigene Transporte - ein Geraet, drei Wege.
    {"kind": "unifi", "label": "UniFi (Controller)", "art_key": "poller",
     "help": "Geraetenamen aus dem Controller. Verkehr und Ereignisse "
             "kommen weiter ueber IPFIX und Syslog.",
     "modus": "env", "check": "unifi",
     "env": {"url": "UNIFI_URL", "user": "UNIFI_USER",
             "pass": "UNIFI_PASS", "site": "UNIFI_SITE"},
     "felder": [
         {"name": "url", "label": "source.field.url",
          "placeholder": "https://192.0.2.1"},
         {"name": "user", "label": "source.field.user",
          "placeholder": "nghls (lokal, View Only)"},
         {"name": "pass", "label": "source.field.pass", "secret": True},
         {"name": "site", "label": "source.field.site",
          "placeholder": "default"}]},

    {"kind": "ipfix", "label": "softflowd / IPFIX", "art_key": "flow",
     "help": "Interner Verkehr, den die Firewall nicht sieht.",
     "modus": "yaml", "felder": [dict(_ADRESSE)]},
    {"kind": "cloudflare", "label": "Cloudflare", "art_key": "dns_tunnel",
     "help": "DNS-Antworten und Tunnel.",
     "modus": "cloudflare",
     "felder": [
         {"name": "token", "label": "source.field.token", "secret": True},
         {"name": "account", "label": "source.field.account"},
         {"name": "zone", "label": "source.field.zone"}]},
    {"kind": "agent", "label": "NGHLS-Agent", "art_key": "agent",
     "help": "Host-Ereignisse und Prozesse.",
     "modus": "agent", "felder": []},
    # CVE-Feed, Vault und VirusTotal sind Quellen wie jede andere.

    # Sie hatten ihre Einstellungen unter Allgemein -> Zugang, ohne Zustand
    # und ohne Menge. Hier tragen sie beides.
    {"kind": "cve-feed", "label": "CVE-Feed", "art_key": "abfrage",
     "help": "NVD-Feed. Adresse und Takt stehen im Sammler - einstellbar ist "
             "nur der Schlüssel: mit ihm fragt NVD alle 0,6 s statt alle 6 s.",
     "modus": "env", "check": "cve-feed",
     # Nur der Schlüssel. Adresse und Takt waren hier falsch: sie

     # liessen sich verstellen, ohne dass der Sammler etwas davon wusste.
     "env": {"key": "NVD_API_KEY"},
     "felder": [
         {"name": "key", "label": "NVD-API-Schlüssel", "secret": True,
          "placeholder": "optional - ohne Schlüssel 5 Anfragen je 30 s"}]},
    {"kind": "otx", "label": "AlienVault OTX", "art_key": "abfrage",
     "help": "Reputationsdaten zu IPs, Domains und Hashes. Nur ein "
             "API-Schlüssel, keine Adresse - der Dienst hat eine feste.",
     "modus": "env", "check": "otx",
     "env": {"key": "OTX_API_KEY"},
     "felder": [
         {"name": "key", "label": "OTX-API-Schlüssel", "secret": True,
          "placeholder": "Schlüssel aus dem OTX-Konto"}]},
    {"kind": "virustotal", "label": "VirusTotal", "art_key": "abfrage",
     "help": "Reputationsabfragen. Free Tier: 4/min, 500/Tag - kein "
             "kommerzielles Produkt.",
     "modus": "env", "check": "virustotal",
     "env": {"apikey": "VT_API_KEY"},
     "felder": [
         {"name": "apikey", "label": "API-Schlüssel", "secret": True}]},
]


def _quellen():
    try:
        roh = sources_api.api_sources()
        if hasattr(roh, "body"):          # JSONResponse im Fehlerfall
            return json.loads(roh.body.decode()).get("quellen", [])
        return roh.get("quellen", [])
    except Exception:
        return []


def _flow_24h():
    try:
        r = sources_api.client.count(index="ndr-flow", body={"query": {"range": {
            "ingested_at": {"gte": "now-24h"}}}})
        return r["count"]
    except Exception:
        return 0


# AdGuard schreibt in `ndr-dns`, nicht in `ndr-syslog`.

#
# Der Collector verwirft die AdGuard-Syslog-Kopie absichtlich
# (collector/collector.py:parse, Zeilen 109-113): die Zeilen liegen schon
# sauber im Poller-Index, per Syslog waeren sie Dubletten mit falschem
# Absender (der Container).
#
# Folge: `_je_gesehen()` - das nur `ndr-syslog` liest - findet fuer
# AdGuard nie etwas und meldet "still", obwohl 4.000+ Abfragen je Stunde
# ankommen. Deshalb hier je Art die richtige Quelle.
QUELLEN_INDEX = {
    "adguard": ("ndr-dns", "resolver", "@timestamp"),
    "pihole": ("ndr-dns", "resolver", "@timestamp"),
    "agent": ("ndr-host", "source", "@timestamp"),
    "cloudflare": ("ndr-cloudflare", "quelle", "gesehen"),
    "fritzbox": ("ndr-assets", "sources", "updated_at"),
    "proxmox": ("ndr-proxmox", "quelle", "@timestamp"),
}


def _letzter_aus(index, feld, wert, zeit="@timestamp"):
    """Juengstes `zeit` in `index`, gefiltert auf feld=wert."""
    try:
        r = sources_api.client.search(index=index, body={
            "size": 0,
            "query": {"term": {feld: wert}},
            "aggs": {"letzter": {"max": {"field": zeit}}}})
        return r["aggregations"]["letzter"].get("value_as_string")
    except Exception:
        return None


def _je_gesehen():
    """Alter des letzten Ereignisses je Art - ohne Frist.

    Teil 2: „noch nie Daten" und „in 24 h keine Daten" sind zwei verschiedene

    Dinge. Home Assistant hatte drei Zeilen, die letzte 26 h alt; die 24-h-Sicht
    hätte daraus fälschlich „wartet auf erste Zeile" gemacht.

    : Arten aus QUELLEN_INDEX werden aus ihrem eigenen Index gelesen.

    """
    jetzt = datetime.now(timezone.utc)
    out = {}
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "size": 0,
            # dasselbe falsche Unterfeld. Die Aggregation sah

            # nur den leeren Bucket.
            "aggs": {"kinds": {"terms": {"field": system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"), "size": 50},
                               "aggs": {"letzter": {"max": {"field": "@timestamp"}}}}}})
        for b in r["aggregations"]["kinds"]["buckets"]:
            letzter = b["letzter"].get("value_as_string")
            if not letzter:
                continue
            try:
                a = datetime.fromisoformat(letzter.replace("Z", "+00:00"))
                out[b["key"]] = round((jetzt - a).total_seconds())
            except Exception:
                continue
    except Exception:
        pass

    # die Ausnahmen. Der Wert gewinnt, wenn er juenger ist - eine

    # Art koennte in beiden Indizes stehen.
    for art, (index, feld, zeit) in QUELLEN_INDEX.items():
        letzter = _letzter_aus(index, feld, art, zeit)
        if not letzter:
            continue
        try:
            a = datetime.fromisoformat(str(letzter).replace("Z", "+00:00"))
            alter = round((jetzt - a).total_seconds())
        except Exception:
            continue
        if art not in out or alter < out[art]:
            out[art] = alter

    return out


def _datei_zeit():
    """Wann wurde sources.yaml zuletzt geschrieben? (für „Altbestand vs. aktuell")"""
    try:
        return os.path.getmtime(YAML_PATH)
    except Exception:
        return None


def _unbekannt_herkunft():
    """Woher kommen die unzugeordneten Zeilen? (Absender + letzter Zeitpunkt)"""
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "size": 0,
            "query": {"term": {"source_kind": "unbekannt"}},
            "aggs": {"ip": {"terms": {"field": "source_ip", "size": 5},
                            "aggs": {"letzter": {"max": {"field": "@timestamp"}}}}}})
        return [{"ip": b["key"], "events": b["doc_count"],
                 "letzter": b["letzter"].get("value_as_string")}
                for b in r["aggregations"]["ip"]["buckets"]]
    except Exception:
        return []


def _zeit_deutsch(iso):
    """ISO-Zeitstempel als „14.11.2026 12:39" (Berlin), sonst Rohwert gekürzt."""
    if not iso:
        return "-"
    try:
        from zoneinfo import ZoneInfo
        a = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return a.astimezone(ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(iso)[:16].replace("T", " ")


_DNS_AKTIV = {"wert": None, "zeit": 0.0}


def _dns_aktiv():
    """: die tatsaechlich abgefragten DNS-Quellen.


    `config/quellen.env` sagt in `DNS_QUELLEN`, wen `ndr-dns` abfragt.
    Steht eine DNS-Quelle dort nicht, wird sie nicht abgefragt - das ist
    kein Ausfall. Ergebnis 60 s gecacht, damit die Seite nicht bei jeder
    Zeile die Datei liest.
    """
    jetzt = time.monotonic()
    if _DNS_AKTIV["wert"] is not None and jetzt - _DNS_AKTIV["zeit"] < 60:
        return _DNS_AKTIV["wert"]
    try:
        roh = str(einrichtung_mod.quellen_lesen().get("DNS_QUELLEN") or "")
    except Exception:
        roh = ""
    wert = {t.strip().lower() for t in roh.split(",") if t.strip()}
    _DNS_AKTIV.update(wert=wert, zeit=jetzt)
    return wert


def _adressen(netz):
    """: einzelne Adresse ODER Bereich `a-b` -> Suchbereich."""

    n = str(netz or "").strip()
    if not n:
        return None
    if "-" in n:
        a, _, b = n.partition("-")
        a, b = a.strip(), b.strip()
        if a and b:
            return (a, b)
    return (n, n)


def _bestand_umhaengen(netze, neuer_kind, transport="syslog"):
    """: alte Zeilen mit `unbekannt` auf die neue Quelle umhaengen.


    Gesucht wird ueber den Absender (source_ip) im Bereich UND
    `source_kind` = unbekannt. Ein zweiter Lauf aendert nichts mehr -
    `_update_by_query` trifft dann null Dokumente.
    """
    from opensearchpy.helpers import bulk as _bulk  # noqa: F401  (nur Import-Pruefung)
    index = "ndr-syslog" if transport == "syslog" else "ndr-flow"
    feld = "source_ip" if transport == "syslog" else "src_ip"
    bereiche = [b for b in (_adressen(n) for n in netze or []) if b]
    if not bereiche:
        return 0

    sollte = []
    for von, bis in bereiche:
        if von == bis:
            sollte.append({"term": {feld: von}})
        else:
            # IP-Bereich als Range (OpenSearch kann ip-Ranges vergleichen).
            sollte.append({"range": {feld: {"gte": von, "lte": bis}}})
    if not sollte:
        return 0

    try:
        r = client.update_by_query(index=index, body={
            "query": {"bool": {
                "must": [{"bool": {"should": sollte, "minimum_should_match": 1}}],
                "must_not": [{"term": {"source_kind": neuer_kind}}],
            }},
            "script": {
                "source": ("if (ctx._source.source_kind == null || "
                           "ctx._source.source_kind == 'unbekannt' || "
                           "ctx._source.source_kind == '') { "
                           "ctx._source.source_kind = params.k; }"),
                "params": {"k": neuer_kind},
            },
        }, conflicts="proceed", refresh=True)
        return int(r.get("updated") or 0)
    except Exception as e:
        print(f"[t438] umhaengen {index}: {str(e)[:90]}", flush=True)
        raise


def _geraete(kind):
    """Absender je Art: einzelne IPs mit Volumen und letztem Eingang (24 h).

    DNS-Quellen kennen keinen Absender im Syslog - ihre Clients stehen als
    `client_ip` im DNS-Index. Ohne diesen Zweig zeigt die Zeile „0 Geräte",
    obwohl ein ganzes Netz fragt.
    """
    if kind in QUELLEN_INDEX:
        index, feld, zeit = QUELLEN_INDEX[kind]
        ip_feld = {"agent": "host", "cloudflare": "zone",
                   "fritzbox": "mac", "proxmox": "name"}.get(kind, "client_ip")
    else:
        # GEMESSEN - `source_kind` ist im Mapping schon `keyword`

        # (collector/collector.py:37). Ein `.keyword`-Unterfeld gibt es
        # nicht:
        #     source_kind        -> 1 Treffer
        #     source_kind.keyword -> 0 Treffer
        # Also stand jede Syslog-Quelle dauerhaft auf "0 Geraete".
        index, feld, zeit, ip_feld = (system_mod.SYSLOG_INDEX,
                                       system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"),
                                      "@timestamp", "source_ip")
    try:
        r = sources_api.client.search(index=index, body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {zeit: {"gte": "now-24h"}}}],
                "must": [{"term": {feld: kind}}]}},
            "aggs": {"ip": {"terms": {"field": ip_feld, "size": 100},
                            "aggs": {"letzter": {"max": {"field": zeit}}}}}})
        out = []
        for b in r["aggregations"]["ip"]["buckets"]:
            letzter = b["letzter"].get("value_as_string")
            alter = None
            if letzter:
                try:
                    a = datetime.fromisoformat(letzter.replace("Z", "+00:00"))
                    alter = round((datetime.now(timezone.utc) - a).total_seconds())
                except Exception:
                    pass
            out.append({"ip": b["key"], "events": b["doc_count"], "alter_s": alter})
        return out
    except Exception:
        return []


def _frisch_gespeichert(sekunden=600):
    """: Wurde die Quellen-Datei gerade geschrieben?


    Dann ist "noch keine Daten" normal und heisst "gespeichert" - nicht
    "still" und nicht "eingerichtet".
    """
    t = _datei_zeit()
    if t is None:
        return False
    return (datetime.now(timezone.utc).timestamp() - t) <= sekunden



def _quellen_zustand(kind):
    """Zuletzt gemeldeter Laufzustand einer Poller-Quelle."""
    try:
        r = sources_api.client.search(index="ndr-quellen-zustand", body={
            "size": 1, "query": {"term": {"_id": str(kind)}}})
        hits = (r.get("hits") or {}).get("hits") or []
        return dict(hits[0].get("_source") or {}) if hits else None
    except Exception:
        return None


def _namen_aus_assets(ips):
    """IP -> Geraetename (Asset oder UniFi-Controller)."""
    ips = [str(x) for x in (ips or []) if x]
    if not ips:
        return {}
    out = {}
    try:
        r = sources_api.client.search(index="ndr-assets", body={
            "size": 500,
            "query": {"terms": {"ip": ips}},
            "_source": ["ip", "hostname", "hostname_override", "mac"]})
        mac_zu_ip = {}
        for h in (r.get("hits") or {}).get("hits") or []:
            s = h.get("_source") or {}
            ip = str(s.get("ip") or "")
            name = (str(s.get("hostname_override") or "").strip()
                    or str(s.get("hostname") or "").strip())
            if ip and name:
                out[ip] = name
            if ip and s.get("mac"):
                mac_zu_ip[str(s["mac"]).strip().lower()] = ip
        # UniFi-Controller kennt die Geraetenamen (U7 Keller, AP-Garten).
        if mac_zu_ip and any(ip not in out for ip in ips):
            rr = sources_api.client.search(index="ndr-netzgeraete", body={
                "size": 200, "query": {"match_all": {}},
                "_source": ["mac", "name"]})
            for h in (rr.get("hits") or {}).get("hits") or []:
                s = h.get("_source") or {}
                mac = str(s.get("mac") or "").strip().lower()
                name = str(s.get("name") or "").strip()
                if mac and name and mac in mac_zu_ip:
                    out.setdefault(mac_zu_ip[mac], name)
    except Exception:
        pass
    return out


def _abruf_gut(kind):
    """: Poller-Quellen liefern keine Syslog-Zeilen. Ob sie arbeiten,

    sagt die letzte Pruefung - nicht die Zahl eingegangener Nachrichten."""
    try:
        p = (einrichtung_mod.laden().get("pruefungen") or {}).get(kind) or {}
    except Exception:
        return False
    if not p.get("ok"):
        return False
    return str(p.get("zustand") or "ok") not in ("keine_daten", "problem")

def _cf_gesehen():
    """Was die Cloudflare-Quelle zuletzt geliefert hat.

    Liest den Lauf-Status (art=lauf), die DNS-Eintraege und die Tunnel aus
    `ndr-cloudflare`. Fehlt der Index oder der Status, bleibt `da` False -
    die Seite sagt dann, dass noch nichts angekommen ist.
    """
    erg = {"da": False, "dns": [], "tunnel": [], "lauf": None}
    try:
        r = sources_api.client.search(index="ndr-cloudflare", body={
            "size": 1, "query": {"term": {"art": "lauf"}}})
        hits = (r.get("hits") or {}).get("hits") or []
        if hits:
            erg["lauf"] = hits[0]["_source"]
            erg["da"] = True
    except Exception:
        pass
    for art, key, groesse in (("dns", "dns", 200), ("tunnel", "tunnel", 50)):
        try:
            r = sources_api.client.search(index="ndr-cloudflare", body={
                "size": groesse, "query": {"term": {"art": art}}})
            erg[key] = [h["_source"] for h in ((r.get("hits") or {}).get("hits") or [])]
        except Exception:
            pass
    return erg


def _zustand_quelle(events, geraete, konfiguriert, token=False):
    """/: Zustaende statt einer Behauptung.


    - liefert            - Geraete oder Ereignisse sind da
    - token              - Zugang gespeichert, Gegenseite liefert nichts
                           (Cloudflare: der Nutzer ist fertig, der Tunnel nicht)
    - gespeichert        - gerade geschrieben, Daten noch nicht da
    - wartet             - laenger gespeichert, weiter keine Daten
    - leer               - nichts eingetragen
    """
    if int(events or 0) > 0 or int(geraete or 0) > 0:
        return "liefert"
    if not konfiguriert:
        return "leer"
    if token:
        return "token"
    return "gespeichert" if _frisch_gespeichert() else "wartet"


# GEMESSEN - der Status wurde aus `events_24h` und `alter_s` der

# SYSLOG-Art gebildet. Proxmox, PBS und HA liefern ueber die API und
# schreiben nie eine Syslog-Zeile; sie standen deshalb fuer immer auf
# "keine Daten", auch wenn der Sammler lief.
#
# Drei Zustaende, die man unterscheiden MUSS:
#   nicht_eingerichtet - keine Adresse/Zugang in quellen.env
#   keine_daten         - eingerichtet, aber der Sammler hat noch nichts
#                         geschrieben (oder ist stehengeblieben)
#   ok                  - Daten da und frisch
API_QUELLEN = {
    "proxmox": {"index": "ndr-proxmox", "feld": "@timestamp",
                "erwartet_s": 600},
    # `ndr-backups` haelt je Sicherung ein Dokument - der neueste

    # Eintrag ist so alt wie die letzte Sicherung, nicht wie der letzte
    # Abruf. Mit `erwartet_s: 900` war der Sammler jeden Vormittag rot,
    # obwohl er lief. Die Frische kommt deshalb aus dem Datastore-Index,
    # den der Sammler bei jedem Lauf schreibt; die Zahl bleibt die der
    # Sicherungen.
    "pbs": {"index": "ndr-backups", "feld": "zeit", "erwartet_s": 900,
            "frisch_index": "ndr-datastores",
            "frisch_text": "neueste Sicherung"},
    "ha": {"index": "ndr-ha-entities", "feld": "zeit", "erwartet_s": 900},
}
_API_ZUSTAND = {}


def _api_stand(kind):
    """: hat die API-Quelle geschrieben, und wann zuletzt?"""

    cfg = API_QUELLEN.get(kind)
    if not cfg:
        return None
    jetzt = time.monotonic()
    zwischen = _API_ZUSTAND.get(kind)
    if zwischen and jetzt - zwischen[0] < 60:
        return zwischen[1]
    wert = None
    try:
        # Ohne size: der neueste Treffer genuegt (Sortierung absteigend).
        r = sources_api.client.search(index=cfg["index"], body={
            "sort": [{cfg["feld"]: "desc"}],
            "_source": [cfg["feld"]]})
        gesamt = int(((r.get("hits") or {}).get("total") or {}).get("value") or 0)
        hits = ((r.get("hits") or {}).get("hits") or [])
        letzte = ""
        if hits:
            letzte = str((hits[0].get("_source") or {}).get(cfg["feld"]) or "")
        # Frische aus einem zweiten Index lesen, wenn die Quelle

        # selbst nur fortgeschriebene Daten haelt (Sicherungen).
        frisch = letzte
        if cfg.get("frisch_index"):
            try:
                r2 = sources_api.client.search(index=cfg["frisch_index"], body={
                    "sort": [{cfg["feld"]: "desc"}],
                    "_source": [cfg["feld"]]})
                h2 = ((r2.get("hits") or {}).get("hits") or [])
                if h2:
                    frisch = str((h2[0].get("_source") or {}).get(cfg["feld"]) or "")
            except Exception:
                pass
        wert = {"gesamt": gesamt, "letzte": letzte, "frisch": frisch,
                "alter_s": _alter_s(frisch), "erwartet_s": cfg["erwartet_s"]}
    except Exception as e:
        # Auf einer frischen Installation gibt es den Index noch

        # nicht. OpenSearch antwortet mit 404/index_not_found - das ist kein
        # Defekt, sondern der Zustand vor dem ersten Schreibvorgang. Vorher
        # stand hier rot "Sammler-Index nicht lesbar", und der Nutzer suchte
        # einen Fehler, den es nicht gab.
        text = str(e)
        if ("index_not_found" in text or "404" in text
                or "NotFoundError" in text):
            wert = {"gesamt": 0, "letzte": "", "alter_s": None,
                    "erwartet_s": cfg["erwartet_s"], "index_fehlt": True}
        else:
            wert = None
    _API_ZUSTAND[kind] = (jetzt, wert)
    return wert


def _api_zustand(kind, konfiguriert):
    """: drei Zustaende, nie "alles gleich"."""

    if not konfiguriert:
        return "nicht_eingerichtet", "keine Adresse/kein Zugang eingetragen"
    st = _api_stand(kind)
    if st is None:
        # Echter Ausfall: OpenSearch antwortet gar nicht.
        return "problem", "Sammler nicht erreichbar (OpenSearch antwortet nicht)"
    if not st.get("gesamt"):
        # leerer oder noch fehlender Index ist "warten", nicht

        # "Problem" - und deshalb ohne Grund, also ohne roten Balken.
        return "keine_daten", ""
    alter = st.get("alter_s")
    if alter is not None and int(alter) > 2 * int(st.get("erwartet_s") or 900):
        # "Schreibvorgang" war bei Sicherungen irrefuehrend - dort

        # zaehlt der letzte Abruf des Sammlers.
        if (API_QUELLEN.get(kind) or {}).get("frisch_index"):
            return "problem", f"Sammler schreibt seit {_dauer(alter)} nichts"
        return "problem", f"letzter Schreibvorgang vor {_dauer(alter)}"
    return "ok", ""


def _eingerichtet_api():
    """: welche API-Quelle hat Adresse UND Zugang in quellen.env?


    Eine Wahrheit: die Datei, die der Assistent schreibt. Kein zweiter Weg.
    """
    try:
        import einrichtung as _e
        q = _e.quellen_lesen()
    except Exception:
        return set()
    aus = set()
    if str(q.get("PROXMOX_URL") or "").strip() and \
            str(q.get("PROXMOX_TOKEN") or "").strip():
        aus.add("proxmox")
    if str(q.get("PBS_URL") or "").strip() and \
            str(q.get("PBS_TOKEN") or "").strip():
        aus.add("pbs")
    if str(q.get("HA_URL") or "").strip() and \
            str(q.get("HA_TOKEN") or "").strip():
        aus.add("ha")
    return aus


# Synology reichert an (DSM-Abruf stündlich), es schreibt keine

# Ereignisse. Ohne diesen Eintrag stand die Karte dauerhaft auf "keine Daten".
ANREICHERND = {"unifi", "fritzbox", "proxmox", "synology-dsm"}
_ANR_CACHE = {}
_DSM_CACHE = {}

# Diese drei Arten senden keinen Ereignisstrom. Ihre Menge bleibt

# leer; ihr Zustand kommt aus der letzten Prüfung, nicht aus einer Anzahl.
OHNE_EREIGNISSE = {"cve-feed", "otx", "virustotal"}

# Technik einer Abfrage-Quelle gehoert dorthin, wo die Quelle steht -

# nicht unter Allgemein. Die Werte bleiben dieselben Einstellungen.
QUELLEN_KONFIG = {
    "otx": [
        {"name": "OTX_TTL_HOURS", "label": "Ergebnis im Cache (Stunden)",
         "placeholder": "24"},
    ],
    "virustotal": [
        {"name": "VT_TTL_HOURS", "label": "Ergebnis im Cache (Stunden)",
         "placeholder": "24"},
        {"name": "VT_MIN_SCORE", "label": "Erst ab Punktzahl melden",
         "placeholder": "20"},
    ],
}


def _alter_s(iso):
    try:
        a = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if a.tzinfo is None:
            a = a.replace(tzinfo=timezone.utc)
        return max(int((datetime.now(timezone.utc) - a).total_seconds()), 0)
    except Exception:
        return None


def _dsm_geholt():
    """Was der stündliche DSM-Abruf tatsächlich geholt hat."""
    jetzt = time.monotonic()
    zwischen = _DSM_CACHE.get("wert")
    if zwischen and jetzt - zwischen[0] < 60:
        return zwischen[1]
    wert = None
    try:
        r = sources_api.client.search(index="ndr-assets", body={
            "size": 1,
            "query": {"exists": {"field": "synology.stand"}},
            "sort": [{"synology.stand": "desc"}],
            "_source": ["ip", "hostname", "synology"]})
        treffer = ((r.get("hits") or {}).get("hits") or [])
        if treffer:
            a = treffer[0].get("_source") or {}
            d = a.get("synology") or {}
            volumina = []
            for v in d.get("volumes") or []:
                used = float(v.get("used") or 0) / 1e12
                total = float(v.get("total") or 0) / 1e12
                volumina.append({
                    "id": v.get("id") or "-",
                    "text": f"{used:.1f} / {total:.1f} TB",
                    "prozent": v.get("prozent"),
                    "status": v.get("status") or ""})
            platten = []
            for pl in d.get("platten") or []:
                platten.append({
                    "id": pl.get("id") or "-",
                    "modell": pl.get("modell") or "",
                    "status": pl.get("status") or "",
                    "smart": pl.get("smart") or "",
                    "temperatur": pl.get("temperatur")})
            pakete = sorted(
                ({"name": p.get("name") or p.get("id") or "",
                  "version": p.get("version") or ""}
                 for p in (d.get("pakete") or [])),
                key=lambda x: x["name"].lower())
            container = sorted(
                ({"name": c.get("name") or "",
                  "image": c.get("image") or "",
                  "status": c.get("status") or ""}
                 for c in (d.get("container") or [])),
                key=lambda x: x["name"].lower())
            wert = {
                "hostname": a.get("hostname") or "",
                "ip": a.get("ip") or "",
                "modell": d.get("modell") or "",
                "dsm": d.get("dsm") or "",
                "stand": str(d.get("stand") or "")[:16].replace("T", " "),
                "volumes": volumina,
                "platten": platten,
                "pakete": pakete,
                "container": container,
                "container_gesamt": d.get("container_gesamt") or len(container),
                "container_running": sum(
                    1 for c in container if c["status"] == "running"),
                "speicher_lesbar": bool(d.get("speicher_lesbar")),
            }
    except Exception:
        wert = None
    _DSM_CACHE["wert"] = (jetzt, wert)
    return wert


def _anreicherung(kind):
    """: Bestand statt Ereignisstrom - wie viele Geraete mit Namen?


    UniFi, Proxmox und FRITZ!Box schreiben keine Syslog-Zeilen; sie
    reichern Assets an. Ein Ereigniszaehler bleibt dort fuer immer 0 und
    die Karte koennte nie "liefert" zeigen.
    """
    jetzt = time.monotonic()
    zwischen = _ANR_CACHE.get(kind)
    if zwischen and jetzt - zwischen[0] < 60:
        return zwischen[1]
    # Der DSM-Abruf legt seinen Block als `synology` ins Asset -

    # unabhaengig davon, welcher Weg das Geraet zuerst gesehen hat.
    quelle = "synology" if kind == "synology-dsm" else kind
    sollte = [{"term": {"hostname_quelle": quelle}},
              {"term": {"sources": quelle}},
              {"term": {"praesenz.quelle": quelle}}]
    if kind in ("unifi", "proxmox"):
        sollte.append({"exists": {"field": kind}})
    if kind == "synology-dsm":
        sollte = [{"exists": {"field": "synology.stand"}}]
    try:
        r = sources_api.client.search(index="ndr-assets", body={
            "size": 0,
            "query": {"bool": {
                "filter": [{"range": {"updated_at": {"gte": "now-7d"}}}],
                "should": sollte, "minimum_should_match": 1}},
            "aggs": {"letzte": {"max": {"field": "updated_at"}}}})
        gesamt = int(((r.get("hits") or {}).get("total") or {})
                     .get("value") or 0)
        letzte = str(((r.get("aggregations") or {}).get("letzte") or {})
                     .get("value_as_string") or "")
        if kind == "synology-dsm":
            # Angereichert heisst hier: der DSM-Block steht im Asset.
            benannt = int(sources_api.client.count(index="ndr-assets", body={
                "query": {"bool": {"filter": [
                    {"exists": {"field": "synology.stand"}}]}}})["count"])
        else:
            benannt = int(sources_api.client.count(index="ndr-assets", body={
                "query": {"bool": {"filter": [
                    {"term": {"hostname_quelle": kind}},
                    {"exists": {"field": "hostname"}}]}}})["count"])
        wert = {"gesamt": gesamt, "benannt": benannt,
                "alter_s": _alter_s(letzte), "letzte": letzte,
                "dsm": kind == "synology-dsm",
                # Der DSM-Abruf laeuft stuendlich, nicht alle 5 Min.

                "grenze_s": 4500 if kind == "synology-dsm" else 900}
    except Exception:
        wert = None
    _ANR_CACHE[kind] = (jetzt, wert)
    return wert


def _zustand_anreicherung(a, konfiguriert):
    """namen (frisch) / namen_alt (ueber 15 Min) / gespeichert / leer."""
    if not konfiguriert:
        return "leer"
    if not a or not a.get("benannt"):
        return "gespeichert"
    if a.get("alter_s") is not None and int(a["alter_s"]) > int(
            a.get("grenze_s") or 900):
        return "namen_alt"
    return "namen"


def _anreicherung_text(a):
    if not a:
        return ""
    if a.get("alter_s") is not None and int(a["alter_s"]) > int(
            a.get("grenze_s") or 900):
        return f"seit {max(round(a['alter_s'] / 60), 1)} Min keine Namen"
    if a.get("dsm"):
        # Bei der NAS ist "benannt" die Anzahl der Geraete mit

        # DSM-Block - nicht eine Quote.
        return (f"DSM-Abruf vor {max(round(a['alter_s'] / 60), 1)} Min"
                if a.get("alter_s") is not None else "DSM-Abruf da")
    teile = [f"{a.get('benannt', 0)} von {a.get('gesamt', 0)} benannt"]
    if a.get("alter_s") is not None:
        teile.append(f"vor {max(round(a['alter_s'] / 60), 1)} Min")
    return " · ".join(teile)


# Quellen zu Systemen buendeln (Anzeige), Konfiguration bleibt je Kanal.

GRUPPEN = {
    "udm": ("unifi", "UniFi", "Netzwerk · UDM, APs und Controller"),
    "unifi": ("unifi", "UniFi", "Netzwerk · UDM, APs und Controller"),
    "ha": ("ha", "Home Assistant", "Smart Home · API und Syslog"),
    "homeassistant": ("ha", "Home Assistant", "Smart Home · API und Syslog"),
    "proxmox": ("proxmox", "Proxmox VE", "Virtualisierung · Hosts und Gäste"),
}

_AKTIV, _WARTEN, _PROBLEM, _LEER = "aktiv", "warten", "problem", "einrichten"


def kanal_zustand(k):
    """Zustand eines Lieferwegs. Eine Quelle ohne Daten ist nicht automatisch
    ein Fehler: erst ein gemeldeter Grund oder 24 h Stille machen daraus eins."""
    # Der Katalog traegt seinen Zustand unter `zustand` - bisher wurde

    # nur `zustand_quelle` gelesen, deshalb stand jede Kachel auf "wartet".
    _z = k.get("zustand")
    if _z in ("aktiv", "ok", "liefert", "namen", "namen_alt"):
        return _AKTIV
    if _z in ("problem", "still"):
        return _PROBLEM
    if _z in ("einrichten", "nicht_eingerichtet", "leer"):
        return _LEER
    if k.get("zustand_quelle") == "liefert":
        return _AKTIV
    # eine gescheiterte Prüfung ist ein Befund, kein Warten.

    if k.get("zustand_quelle") == "problem" or k.get("grund"):
        return _PROBLEM
    if k.get("zustand_quelle") == "leer":
        return _LEER
    if (k.get("alter") or 0) > 86400:
        return _PROBLEM
    return _WARTEN


def gruppiere(katalog):
    """Fasst Kanaele zu Systemen zusammen. Status eines Systems ist nicht der
    beste Kanal, sondern der schlechteste sichtbare: liefert ein Weg nicht,
    steht das System auf 'teilweise', nicht auf 'liefert'."""
    systeme, reihenfolge = {}, []
    for k in katalog:
        key, label, kurz = GRUPPEN.get(
            k["kind"], (k["kind"], k["label"], k.get("help") or ""))
        zustand = kanal_zustand(k)
        if key not in systeme:
            systeme[key] = {"key": key, "label": label, "kurz": kurz,
                            "kanaele": [], "aktiv": 0, "problem": 0,
                            "warten": 0, "leer": 0}
            reihenfolge.append(key)
        g = systeme[key]
        # Kanalname ohne Wiederholung des Systemnamens: "Home Assistant
        # (Syslog)" heisst unter "Home Assistant" nur noch "Syslog".
        name = k["label"]
        if name.lower().startswith(label.lower()):
            name = name[len(label):].strip()
            if name.startswith("(") and name.endswith(")"):
                name = name[1:-1]
        g["kanaele"].append({**k, "zustand": zustand, "kurz": name})
        g[zustand] = g.get(zustand, 0) + 1

    for g in systeme.values():
        n = len(g["kanaele"])
        # `_LEER` heißt "einrichten" - der Zähler wurde unter genau

        # diesem Namen geführt, die Bedingung las aber den Schlüssel "leer".
        if g.get(_LEER, 0) == n:
            g["zustand"] = _LEER
        elif g["problem"] and not g["aktiv"]:
            g["zustand"] = _PROBLEM
        elif g["aktiv"] == n:
            g["zustand"] = _AKTIV
        elif g["aktiv"]:
            g["zustand"] = "teilweise"
        else:
            g["zustand"] = _WARTEN
        g["ziel"] = "/sources/quelle/" + g["kanaele"][0]["kind"]
        g["note"] = ("%d Weg%s" % (n, "" if n == 1 else "e")
                     + (" · %d liefert" % g["aktiv"] if 0 < g["aktiv"] < n else ""))
        # Entfernen nur an eingerichteten Karten anbieten.

        g["eingerichtet"] = any(k.get("gesetzt") for k in g["kanaele"])
    return [systeme[k] for k in reihenfolge]


# Was kann angebunden werden, was braucht es dafuer, wohin fuehrt

# das Einrichten. Die Ziele sind die vorhandenen Formulare - kein zweiter
# Weg an der Konfiguration vorbei.
AUSWAHL = [
    {"kind": "unifi", "label": "UniFi", "kurz": "UDM, Access Points und Controller",
     "braucht": "Adresse, Benutzer, Passwort",
     "ziel": "/einrichtung?formular=1#quelle-unifi"},
    {"kind": "ha", "label": "Home Assistant", "kurz": "Smart Home, Geräte und Ereignisse",
     "braucht": "Adresse, Long-Lived Token",
     "ziel": "/einrichtung?formular=1#quelle-ha"},
    {"kind": "proxmox", "label": "Proxmox VE", "kurz": "Virtualisierung, Gäste und Hosts",
     "braucht": "Adresse, API-Token",
     "ziel": "/einrichtung?formular=1#quelle-proxmox"},
    {"kind": "pbs", "label": "Proxmox Backup Server", "kurz": "Sicherungen und Jobs",
     "braucht": "Adresse, API-Token",
     "ziel": "/einrichtung?formular=1#quelle-pbs"},
    {"kind": "fritzbox", "label": "FRITZ!Box", "kurz": "Netzwerk und Geräte",
     "braucht": "Adresse, Benutzer, Passwort",
     "ziel": "/einrichtung?formular=1#quelle-fritzbox"},
    {"kind": "adguard", "label": "AdGuard Home", "kurz": "DNS-Abfragen",
     "braucht": "Adresse, Benutzer, Passwort",
     "ziel": "/einrichtung?formular=1#quelle-adguard"},
    {"kind": "pihole", "label": "Pi-hole", "kurz": "DNS-Abfragen",
     "braucht": "Adresse, App-Passwort",
     "ziel": "/einrichtung?formular=1#quelle-pihole"},
    {"kind": "cloudflare", "label": "Cloudflare", "kurz": "DNS und Tunnel",
     "braucht": "API-Token (optional Zone)",
     "ziel": "#neu-cloudflare"},
    {"kind": "synology", "label": "Synology DSM (Syslog)", "kurz": "NAS, Systemereignisse",
     "braucht": "nur die Adresse (Syslog)",
     "ziel": "/sources/quelle/synology"},
    {"kind": "synology-dsm", "label": "Synology DSM (Anmeldung)",
     "kurz": "Version, Pakete, Volumes",
     "braucht": "Adresse, Benutzer, Passwort",
     "ziel": "/sources/quelle/synology-dsm"},
    {"kind": "udm", "label": "UniFi UDM (Syslog)", "kurz": "Firewall- und Admin-Ereignisse",
     "braucht": "nur die Adresse",
     "ziel": "/sources/quelle/udm"},
    {"kind": "ipfix", "label": "IPFIX / softflowd", "kurz": "Netzwerk-Flows",
     "braucht": "keine - der Sender schickt an den Sammler",
     "ziel": "/sources/quelle/ipfix"},

    {"kind": "agent", "label": "NGHLS-Agent", "kurz": "Hosts und Endpunkte",
     "braucht": "Agent-Token",
     "ziel": "/agent"},
]


def auswahl(katalog):
    """Auswahlseite: Zustand aus dem Katalog, Ziel aus AUSWAHL."""
    stand = {k["kind"]: k.get("zustand_quelle") for k in katalog}
    raus = []
    for e in AUSWAHL:
        eintrag = dict(e)
        eintrag["eingerichtet"] = stand.get(e["kind"]) not in (None, "leer")
        eintrag["detail"] = ("/agent" if e["kind"] == "agent"
                             else "/sources/quelle/" + e["kind"])
        raus.append(eintrag)
    return raus


def build(meldung=None, fehler=None, form_werte=None, meldung_hinweis=False):
    """: Die Quellenseite rechnet 15 Kacheln und Abfragen - 60 s merken.


    Formulareingaben (Meldung, Fehler, Werte) gehen nie in den Zwischenspeicher,
    sonst sähe der nächste Besucher die Eingabe des vorigen.
    """
    import cache
    if not meldung and not fehler and not form_werte:
        return cache.hole("sources_page", 300,
                          lambda: _build_berechnen(None, None, None,
                                                   meldung_hinweis))
    return _build_berechnen(meldung, fehler, form_werte, meldung_hinweis)


def _build_berechnen(meldung=None, fehler=None, form_werte=None,
                    meldung_hinweis=False):
    quellen = _quellen()
    nach_kind = {q.get("source_kind"): q for q in quellen}
    adressen, vorhanden = load_sources()
    je_gesehen = _je_gesehen()
    zonen = load_zonen()

    gesamt_events = sum(q.get("events_24h") or 0 for q in quellen)
    unbekannt = nach_kind.get("unbekannt")

    katalog, fehlerliste = [], []
    historisch = None
    for k in KATALOG:
        m = sources_meta.fuer(k["kind"])
        # Was in sources.yaml steht, ist die Wahrheit für den Collector - das
        # Formular soll nicht Europe/Berlin zeigen, während dort utc steht.
        if not sources_meta.gesetzt_tz(k["kind"]) and k["kind"] in zonen:
            m["tz"] = "UTC" if zonen[k["kind"]].lower() in ("utc", "gmt") else zonen[k["kind"]]
        if k["kind"] == "ipfix":
            n = _flow_24h()
            katalog.append({**k, "meta": m, "events": n, "alter": None,
                            "adressen": adressen.get("ipfix", []),
                            "geraete": [],
                            "zustand": "ok" if n else "grau"})
            continue
        q = nach_kind.get(k["kind"])
        if k["kind"] == "udm":
            # udm-client und udm-firewall kommen vom selben Geraet und in
            # eigenen Formaten. Sie gehoeren in die udm-Zeile, nicht als
            # eigene Zeile mit "keine Art im Katalog".
            q = dict(q or {})
            for unter in ("udm-client", "udm-firewall", "unifi-ap"):
                uq = nach_kind.get(unter) or {}
                q["events_24h"] = (q.get("events_24h") or 0) + (uq.get("events_24h") or 0)
                if uq.get("alter_s") is not None:
                    if q.get("alter_s") is None or uq["alter_s"] < q["alter_s"]:
                        q["alter_s"] = uq["alter_s"]
        alter = (q or {}).get("alter_s")
        gesehen = k["kind"] in je_gesehen
        if alter is None:
            alter = je_gesehen.get(k["kind"])     # ausserhalb 24 h, aber vorhanden
        # GEMESSEN - AdGuard hatte 1.005 Abfragen (aus dem

        # Einrichtungstest), wurde aber nie wieder abgefragt, weil
        # `DNS_QUELLEN=pihole` in `config/quellen.env` stand. Nach zehn
        # Minuten zeigte die Seite "down" - der Nutzer schaut nach, alles
        # laeuft, und traut der Anzeige nicht mehr.
        # "nicht abgefragt" ist kein Ausfall und muss anders heissen.
        if k.get("art_key") == "dns" and k["kind"].lower() not in _dns_aktiv():
            katalog.append({**k, "meta": m, "zustand": "grau",
                            "events": (q or {}).get("events_24h"),
                            "alter": alter, "nicht_abgefragt": True,
                            "adressen": adressen.get(k["kind"], []),
                            "geraete": _geraete(k["kind"])})
            continue
        # API-Quellen werden anders gemessen - sie schreiben nie

        # Syslog. `nicht_eingerichtet` / `keine_daten` / `ok`.
        if k["kind"] in API_QUELLEN:
            _konf = k["kind"] in _eingerichtet_api()
            stufe, grunde_api = _api_zustand(k["kind"], _konf)
            katalog.append({**k, "meta": m, "zustand": stufe,
                            "events": (_api_stand(k["kind"]) or {}).get("gesamt"),
                            "alter": (_api_stand(k["kind"]) or {}).get("alter_s"),
                            "grund": grunde_api,
                            "adressen": adressen.get(k["kind"], []),
                            "geraete": _geraete(k["kind"])})
            if grunde_api and stufe == "problem":
                fehlerliste.append({"source_kind": k["kind"],
                                    "events_24h": 0, "alter_s": None,
                                    "gruende": [grunde_api]})
            continue
        # Anreichernde Quellen haben keinen Ereignisstrom. Ihr

        # "Alter" ist der letzte Abruf, nicht die letzte Syslog-Zeile -
        # sonst blieb die Zeile fuer immer auf "keine Daten" stehen.
        if k["kind"] in ANREICHERND and k["kind"] not in API_QUELLEN:
            _a = _anreicherung(k["kind"]) or {}
            katalog.append({**k, "meta": m,
                            "zustand": ("aktiv" if _a.get("benannt")
                                        else "warten"),
                            "events": _a.get("benannt"),
                            "alter": _a.get("alter_s"),
                            "grund": "",
                            "adressen": adressen.get(k["kind"], []),
                            "geraete": _geraete(k["kind"])})
            continue
        if k["kind"] in ABFRAGE_QUELLEN and _abruf_gut(k["kind"]):
            katalog.append({**k, "meta": m, "zustand": "aktiv",
                            "events": (q or {}).get("events_24h"), "alter": alter,
                            "adressen": adressen.get(k["kind"], []),
                            "geraete": _geraete(k["kind"])})
            continue
        stufe = sources_meta.zustand(alter, m.get("erwartet_s"), m.get("modus"), gesehen)
        katalog.append({**k, "meta": m, "zustand": stufe,
                        "events": (q or {}).get("events_24h"), "alter": alter,
                        "adressen": adressen.get(k["kind"], []),
                        "geraete": (_geraete(k["kind"])
                                    + (_geraete("unifi-ap")
                                       if k["kind"] == "udm" else []))})

        gruende = []
        if stufe == "still":
            gruende.append(f"keine Daten seit {_dauer(alter)} "
                           f"(erwartet alle {_dauer(m.get('erwartet_s'))})")
        elif stufe == "warn" and m.get("modus") == "ereignisgetrieben" and alter and alter >= 30 * 86400:
            gruende.append(f"seit {_dauer(alter)} kein Ereignis - Automation prüfen")
        elif stufe == "warn":
            gruende.append(f"letzter Eingang {_dauer(alter)}, erwartet alle "
                           f"{_dauer(m.get('erwartet_s'))}")
        if (q or {}).get("unbekannt_prozent") and q["unbekannt_prozent"] > 1:
            gruende.append(f"{q['unbekannt_prozent']} % nicht zugeordnet")
        if gruende:
            fehlerliste.append({"source_kind": k["kind"],
                                "events_24h": (q or {}).get("events_24h") or 0,
                                "alter_s": alter, "gruende": gruende})

    if unbekannt:
        # Altbestand ist kein Fehler: stammt die letzte unzugeordnete Zeile von
        # VOR dem letzten Schreiben der Datei, war die Adresse damals einfach noch
        # nicht eingetragen. Nur Zeilen nach dem Schreiben sind ein echter Befund.
        alter_u = unbekannt.get("alter_s")
        datei = _datei_zeit()
        letzter_u = (datetime.now(timezone.utc).timestamp() - alter_u
                     if alter_u is not None else None)
        if datei and letzter_u is not None and letzter_u < datei:
            herkunft = _unbekannt_herkunft()
            historisch = {
                "events": unbekannt.get("events_24h") or 0,
                "letzter": _zeit_deutsch(unbekannt.get("letzter_eingang")),
                "datei_zeit": _zeit_deutsch(
                    datetime.fromtimestamp(datei, timezone.utc).isoformat()),
                "herkunft": herkunft}
        else:
            fehlerliste.append({
                "source_kind": "unbekannt",
                "events_24h": unbekannt.get("events_24h") or 0,
                "alter_s": alter_u,
                "gruende": ["keine Zuordnung in data/sources.yaml"]})

    # Arten, die in der Datei stehen, aber nicht im Katalog (z. B. neue Parser).
    zusatz = [{"kind": k, "adressen": v} for k, v in sorted(adressen.items())
              if k not in {x["kind"] for x in KATALOG}
              and k != "unifi-ap"]

    # Die Rohliste der API mit den Anzeigefeldern anreichern (Geräte, Modus, Zustand).
    nach_katalog = {k["kind"]: k for k in katalog}
    for q in quellen:
        k = nach_katalog.get(q.get("source_kind"))
        if k:
            q["geraete"] = k["geraete"]
            q["meta"] = k["meta"]
            q["zustand"] = k["zustand"]

    # Statuszeilen aus dem Katalog, nicht aus dem 24-h-Ergebnis: eine ruhige,
    # ereignisgetriebene Quelle muss sichtbar bleiben, sonst verschwindet sie
    # genau dann aus der Tabelle, wenn man sie prüfen will.
    status = []
    for k in katalog:
        if k["kind"] == "ipfix":
            continue
        q = nach_kind.get(k["kind"]) or {}
        status.append({"source_kind": k["kind"],
                       "geraete": k["geraete"], "meta": k["meta"],
                       "zustand": k["zustand"],
                       # Der Katalogwert enthaelt bei udm auch die
                       # Unterarten (client/firewall).
                       "events_24h": (k["events"] if k.get("events") is not None
                                      else (q.get("events_24h") or 0)),
                       "unbekannt_prozent": q.get("unbekannt_prozent"),
                       "auswertung": q.get("auswertung"),
                       "alter_s": k["alter"],
                       # Hat die Art ueberhaupt eine Adresse oder einen
                       # Poller? Ohne das las sich "nie Daten" wie "wartet",
                       # obwohl die Quelle gar nicht angelegt ist.
                       "eingerichtet": bool(k.get("adressen"))
                       or k["kind"] in QUELLEN_INDEX})
    bekannte = {x["kind"] for x in KATALOG}
    for q in quellen:                       # z. B. „unbekannt": steht in keiner Art
        if (q.get("source_kind") in bekannte
                or q.get("source_kind") in ("unifi-ap", "udm-client",
                                            "udm-firewall")):
            continue
        status.append({**q, "geraete": [], "meta": None, "zustand": None})

    still = [x for x in katalog if x["zustand"] == "still"]
    # dieselbe Zahl wie in der Navigation. build_sources() zählt die

    # echte Anlage (7 Tage/konfiguriert), nicht die feste Liste.
    try:
        _src, _sum = system_mod.build_sources()
        gesund, gesamt_q = _sum["healthy"], _sum["total"]
        fehlend = _sum.get("fehlend", [])
    except Exception:
        gesund, gesamt_q, fehlend = None, 0, []
    # Felder und gespeicherte Werte je Karte. `form_werte` überschreibt

    # sie nach einem Prüf- oder Speicherversuch - dann bleibt die Eingabe stehen.
    env = {}
    try:
        import einrichtung as _einr
        env = _einr.quellen_lesen()
    except Exception:
        pass
    cf = _cf_zustand()
    for k in katalog:
        k["werte"] = {}
        k["gesetzt"] = False
        modus = k.get("modus")
        if modus == "yaml":
            liste = adressen.get(k["kind"], [])
            k["werte"]["adresse"] = "\n".join(liste)
            k["gesetzt"] = bool(liste)
            if k["kind"] == "ipfix":
                try:
                    rows, _ = system_mod.build_sources()
                except Exception:
                    rows = []
                k["tote"] = _tote_ipfix(liste, rows)
        elif modus == "env":
            mapping = k.get("env") or {}
            for feld, key in mapping.items():
                k["werte"][feld] = "" if feld in ("pass", "token") else env.get(key, "")
            # "eingerichtet" heißt: die Werte stehen in quellen.env -

            # nicht: die Prüfung war erfolgreich. Beides wird getrennt gezeigt.
            k["gesetzt"] = bool(env.get(mapping.get("url"))
                                or any(env.get(key) for key in mapping.values()))
            k["geheim"] = {feld: bool(env.get(key))
                           for feld, key in mapping.items()
                           if feld in ("pass", "token")}
            try:
                k["pruefung"] = ((einrichtung_mod.laden().get("pruefungen")
                                  or {}).get(k["kind"]))
            except Exception:
                k["pruefung"] = None
        elif modus == "cloudflare":
            k["werte"] = {"token": "", "account": cf.get("account", ""),
                          "zone": cf.get("zone", "")}
            k["gesetzt"] = bool(cf.get("eingerichtet"))
        if k["kind"] in QUELLEN_INDEX and not k.get("geraete"):
            # Poller-Quellen (Fritzbox, Proxmox) haben keine Syslog-Absender;
            # ihre Geraete stehen im jeweiligen Index.
            k["geraete"] = _geraete(k["kind"])
        if k["kind"] == "udm":
            # kein Login auf der UDM mehr. Die Daten kommen ueber

            # IPFIX und Syslog; die Karte zeigt nur noch, was ankommt.
            # die Adresse ist ein eigenes Feld und wird als `udm:`

            # geschrieben; der Block steht sichtbar an der Karte.
            k["werte"]["adresse"] = "\n".join(adressen.get("udm", []))
            k["werte"]["ap_filter"] = "\n".join(adressen.get("unifi-ap", []))
            k["unifi"] = {"geraete": len(k.get("geraete") or []),
                          "aps": len(_geraete("unifi-ap"))}
            k["gesetzt"] = bool(adressen.get("udm")
                                or k.get("geraete") or k["unifi"]["aps"])
            k["block"] = _udm_block(adressen.get("udm", []),
                                    adressen.get("unifi-ap", []))
            try:
                k["vorlaeufig"] = _udm_unbekannt(adressen)
            except Exception:
                k["vorlaeufig"] = []
            if k["vorlaeufig"] and not adressen.get("udm"):
                k["erkannt"] = k["vorlaeufig"][0]["ip"]
            try:
                k["pruefung"] = ((einrichtung_mod.laden().get("pruefungen")
                                  or {}).get("udm"))
            except Exception:
                k["pruefung"] = None
        # Ein Zugang ohne Daten ist ein eigener Zustand - der Nutzer

        # hat seinen Teil erledigt, die Gegenseite fehlt noch.
        k["zustand_quelle"] = _zustand_quelle(
            k.get("events"), len(k.get("geraete") or []), k.get("gesetzt"),
            token=(k.get("modus") == "cloudflare" and k.get("gesetzt")))
        # eine Regel fuer die Knopf-Beschriftung, nicht je Karte neu.

        k["knopf_modus"] = ("pruefen_speichern"
                            if k.get("modus") == "cloudflare"
                            else "speichern")
        if k["kind"] in ANREICHERND:
            a = _anreicherung(k["kind"])
            k["anreicherung"] = a
            k["anreicherung_text"] = _anreicherung_text(a)
            k["zustand_quelle"] = _zustand_anreicherung(a, k.get("gesetzt"))
        if k["kind"] in OHNE_EREIGNISSE:
            # CVE-Feed, Vault und VirusTotal senden keinen

            # Ereignisstrom. Ohne diese Ausnahme stünden sie für immer auf
            # "keine Daten" - auch mit gültigem Schlüssel.
            # Beim CVE-Feed ist der Feed-Stand die Wahrheit. Er läuft

            # ohne Schlüssel - "nicht eingerichtet" wäre falsch.
            if k["kind"] == "cve-feed":
                k["gesetzt"] = True
                _f = _cve_feed_stand()
                if not _f:
                    k["zustand_quelle"] = "gespeichert"
                    k["grund"] = "Noch kein Feed-Stand - Sammler holt ihn noch."
                elif _f["veraltet"] or _f["fehler"]:
                    k["zustand_quelle"] = "problem"
                    k["grund"] = (f"Feed ist {_f['alter_text']} alt"
                                   if _f["veraltet"] else
                                   f"{len(_f['fehler'])} Fehler im letzten Lauf")
                else:
                    k["zustand_quelle"] = "liefert"
                    k["grund"] = ""
                k["feed"] = _f
                continue
            p = k.get("pruefung") or {}
            if not k.get("gesetzt"):
                k["zustand_quelle"] = "leer"
            elif p.get("ok"):
                k["zustand_quelle"] = "liefert"
            elif p:
                k["zustand_quelle"] = "problem"
                k["grund"] = p.get("satz") or "letzte Prüfung fehlgeschlagen"
            else:
                k["zustand_quelle"] = "gespeichert"
        if k.get("syslog") and not adressen.get(k["kind"]):
            geraete = k.get("geraete") or []
            k["erkannt"] = (geraete[0] or {}).get("ip", "") if geraete else ""
        if k["kind"] in ("udm", "ipfix"):
            # "ueberschrieben" an der Quelle sichtbar machen.

            try:
                import exporter
                k["ueberschrieben"] = exporter.ueberschrieben()
            except Exception:
                k["ueberschrieben"] = False
        if form_werte and k["kind"] in form_werte:
            k["werte"].update(form_werte[k["kind"]])

    # Die Anzeige oben an der Karte und die Zeile in der Tabelle muessen
    # dasselbe sagen. `gesetzt` kennt auch die Zugaenge aus der Datei
    # (Fritzbox, Proxmox) - ohne diesen Abgleich stand oben
    # "eingerichtet" und unten "nicht eingerichtet".
    _gesetzt = {k["kind"]: k.get("gesetzt") for k in katalog}
    for _z in status:
        if _z["source_kind"] in _gesetzt:
            _z["eingerichtet"] = bool(_gesetzt[_z["source_kind"]])
            # derselbe Zustand wie an der Karte.

            _z["zustand_quelle"] = _zustand_quelle(
                _z.get("events_24h"), len(_z.get("geraete") or []),
                _z["eingerichtet"],
                token=(_z["source_kind"] == "cloudflare"
                       and _z["eingerichtet"]))
            if _z["source_kind"] in ABFRAGE_QUELLEN and _abruf_gut(
                    _z["source_kind"]):
                _z["zustand_quelle"] = "liefert"
            if _z["source_kind"] in ANREICHERND:
                a = _anreicherung(_z["source_kind"])
                _z["anreicherung"] = a
                _z["anreicherung_text"] = _anreicherung_text(a)
                _z["zustand_quelle"] = _zustand_anreicherung(
                    a, _z["eingerichtet"])

    for _k in katalog:
        _k["api"] = _k["kind"] in ABFRAGE_QUELLEN

    return {
        "quellen": quellen, "status": status,
        "unbekannt_sender": _unbekannt_sender(),
        "neu_gesehen": _neu_gesehen(),
        "sende_arten": SENDENDE_ARTEN,
        "agent_herz": lebenszeichen.alle(sources_api.client)["neueste"],
        "fehler": fehlerliste, "katalog": katalog, "historisch": historisch,
        "zusatz": zusatz,
        "summe_events": gesamt_events, "still": len(still),
        "unbekannt_events": (unbekannt or {}).get("events_24h"),
        "yaml_pfad": YAML_PATH, "yaml_vorhanden": vorhanden,
        "meldung": meldung, "meldung_hinweis": meldung_hinweis,
        "fehler_meldung": fehler,
        "cf": cf,
        "healthy": gesund, "total": gesamt_q, "fehlend": fehlend,
    }


def _dauer(s):
    try:
        s = int(s)
    except Exception:
        return "-"
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{int(s / 60)} min"
    if s < 172800:
        return f"{s / 3600:.1f} h".replace(".", ",")
    return f"{int(s / 86400)} Tagen"


@router.post("/sources/meta")
def sources_meta_setzen(kind: str = Form(...), name: str = Form(""),
                        modus: str = Form("periodisch"),
                        erwartet_s: str = Form("300"),
                        tz: str = Form(settings.get("DISPLAY_TZ") or "UTC"),
                        format: str = Form("unbekannt")):
    """Name, Modus, Erwartung, Zeitzone je Quelle - Teil 2."""

    ok, fehler = sources_meta.setzen(kind, {
        "name": name.strip(), "modus": modus, "erwartet_s": erwartet_s,
        "tz": tz, "format": format})
    if ok:
        # Zeitzone in sources.yaml nachziehen - dort liest der Collector sie.
        daten, _ = load_sources()
        save_sources(daten)
    ziel = (f"/sources?ok={kind}:+gespeichert" if ok
            else "/sources?fehler=" + fehler.replace(" ", "+"))
    return RedirectResponse(ziel + f"#quelle-{kind}", status_code=303)


@router.get("/api/sources/status")
def sources_status_json():
    """Was die Seite anzeigt, auch als JSON - für die Abnahme von aussen.

    `/api/sources` (Harry) liefert nur die Rohwerte aus Syslog. Hier stehen die
    Auslegung (zustand), der Modus und die Geräte je Art - damit „grün" nicht nur
    auf der Seite steht, sondern messbar ist.
    """
    s = build()
    return {"quellen": [
        {"source_kind": k["kind"], "label": k["label"],
         "events_24h": k.get("events"),
         "alter_s": k.get("alter"),
         "modus": k["meta"].get("modus"),
         "erwartet_s": k["meta"].get("erwartet_s"),
         "tz": k["meta"].get("tz"),
         "format": k["meta"].get("format"),
         "zustand": k["zustand"],
         "geraete": k.get("geraete") or []}
        for k in s["katalog"]],
        "fehler": s["fehler"],
        "historisch": s.get("historisch"),
        "still": s["still"]}


def _server(request):
    """Rechnername fuer die Anleitungen - ohne Port, ohne Pfad."""
    host = str(request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    if not host:
        host = request.url.hostname or "127.0.0.1"
    return host.split(":")[0]


def _ingest(request):
    try:
        import public_url
        return public_url.ingest_url(request=request)
    except Exception:
        return f"http://{_server(request)}:8090"


def nichts_eingerichtet():
    """True, solange weder eine Adresse noch ein Zugang hinterlegt ist."""
    daten, _ = load_sources()
    if any(v for v in daten.values() if v):
        return False
    try:
        env = einrichtung_mod.quellen_lesen()
    except Exception:
        return True
    keys = ("ADGUARD_URL", "PIHOLE_URL", "FRITZBOX_URL",
            "PROXMOX_URL", "HA_URL", "CLOUDFLARE_TOKEN")
    return not any(str(env.get(k) or "").strip() for k in keys)


def _eintrag(kind):
    return next((k for k in KATALOG if k["kind"] == kind), None)


def _karten_adressen(text, leer_ok=False):
    """Eine Karte, eine Liste einzelner IPs - keine Bereiche, kein Freitextfeld."""
    teile = [t.strip() for t in re.split(r"[\n,]", text or "") if t.strip()]
    if not teile:
        return (True, []) if leer_ok else (False, "keine Adresse angegeben")
    schlecht = [t for t in teile if not _ADDR_RE.match(t)]
    if schlecht:
        return False, "keine gültige IP: " + ", ".join(schlecht[:3])
    for t in teile:
        try:
            if not ipaddress.ip_address(t).is_private:
                return False, f"{t} ist keine private Adresse"
        except Exception:
            return False, f"{t} ist keine gültige Adresse"
    return True, list(dict.fromkeys(teile))


def _render(request, meldung=None, fehler=None, form_werte=None, hinweis=False):
    try:
        _st = build(meldung=meldung, fehler=fehler,
                    form_werte=form_werte, meldung_hinweis=hinweis)
        return templates.TemplateResponse("quellen.html", {
            "request": request,
            "s": _st,
            "gruppen": gruppiere(_st["katalog"]),
            "server": _server(request),
            "ingest": _ingest(request)},
            headers={"Cache-Control": "no-store"})
    except Exception as e:
        return HTMLResponse("<h1>Quellen nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


@router.get("/sources/neu/fenster", response_class=HTMLResponse)
def quelle_neu_fenster(request: Request):
    """: Anlegen im Fenster - Auswahl oben, Felder darunter."""

    return templates.TemplateResponse("quelle_neu_fenster.html",
                                      {"request": request},
                                      headers={"Cache-Control": "no-store"})


@router.get("/sources/neu", response_class=HTMLResponse)
def quelle_neu(request: Request):
    """: Auswahl beim Anlegen - erst das System, dann die Zugangsdaten."""

    try:
        _st = build()
        return templates.TemplateResponse("quelle_neu.html", {
            "request": request,
            "auswahl": auswahl(_st["katalog"]),
        }, headers={"Cache-Control": "no-store"})
    except Exception as e:
        return HTMLResponse("<h1>Auswahl nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


@router.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request):
    # "als Quelle anlegen" oeffnet die UDM-Karte mit der Adresse.

    neu = str(request.query_params.get("neu") or "").strip()
    form = {"udm": {"adresse": neu}} if neu else None
    return _render(request,
                   meldung=request.query_params.get("ok"),
                   fehler=request.query_params.get("fehler"),
                   form_werte=form,
                   hinweis=bool(request.query_params.get("hinweis")))


def _udm_block(udm, aps):
    """Der Block, der wirklich in sources.yaml steht (Soll 4)."""
    zeilen = []
    if udm:
        zeilen.append("udm:")
        zeilen += [f"  - {x}" for x in udm]
    if aps:
        zeilen.append("unifi-ap:")
        zeilen += [f"  - {x}" for x in aps]
    return "\n".join(zeilen) or "(kein Eintrag)"


def _udm_test(ip, sekunden=60):
    """Syslog und IPFIX getrennt messen - zwei Wege, zwei Antworten.

    Die alte Prüfung wartete auf eine Syslog-Zeile; wer nur NetFlow
    eingerichtet hatte, sah dauerhaft "wartet", obwohl Flows ankamen.
    """
    sys_n = flow_n = None
    if not ip:
        return sys_n, flow_n
    try:
        r = system_mod.client.count(index=system_mod.SYSLOG_INDEX, body={
            "query": {"bool": {"filter": [
                {"terms": {system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"): ["udm", "udm-client",
                                           "udm-firewall"]}},
                {"range": {"@timestamp": {"gte": f"now-{sekunden}s"}}}]}}})
        sys_n = int(r.get("count") or 0)
    except Exception:
        sys_n = None
    try:
        r = system_mod.client.count(index=system_mod.FLOW_INDEX, body={
            "query": {"bool": {"filter": [
                {"term": {"exporter_ip": ip}},
                {"range": {"ingested_at": {"gte": f"now-{sekunden}s"}}}]}}})
        flow_n = int(r.get("count") or 0)
    except Exception:
        flow_n = None
    return sys_n, flow_n


def _udm_test_satz(sys_n, flow_n, sekunden=60):
    def teil(n, was, eins, mehr):
        if n is None:
            return f"{was}: nicht messbar"
        if n == 0:
            return f"{was}: keine {eins} seit {sekunden} s"
        return f"{was}: {n} {eins if n == 1 else mehr} seit {sekunden} s"

    return (teil(sys_n, "Syslog", "Zeile", "Zeilen") + " · "
            + teil(flow_n, "IPFIX", "Flow", "Flows"))


def _udm_unbekannt(adressen):
    """Absender, die schon senden, aber in sources.yaml fehlen (24 h).

    Soll 0: Der erste Kontakt IST die vorlaeufige Quelle. Syslog

    (source_kind unbekannt) und IPFIX werden je Absender gezaehlt; wer
    schon bei einer Quelle steht, faellt raus.
    """
    bekannt = {str(a) for liste in (adressen or {}).values()
               for a in (liste or [])}
    gesamt = {}
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": "now-24h"}}},
                {"term": {system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"): "unbekannt"}}]}},
            # Top-Kandidaten (Terms-Standard 10) - eine Vorschlagsliste,
            # kein Anspruch auf Vollstaendigkeit.
            "aggs": {"g": {"terms": {"field": "source_ip"}}}})
        for b in r["aggregations"]["g"]["buckets"]:
            e = gesamt.setdefault(b["key"], {"ip": b["key"], "syslog": 0,
                                             "flows": 0})
            e["syslog"] = int(b["doc_count"])
    except Exception:
        pass
    try:
        r = sources_api.client.search(index="ndr-flow", body={
            "size": 0,
            "query": {"range": {"ingested_at": {"gte": "now-24h"}}},
            "aggs": {"g": {"terms": {"field": "exporter_ip"}}}})
        for b in r["aggregations"]["g"]["buckets"]:
            e = gesamt.setdefault(b["key"], {"ip": b["key"], "syslog": 0,
                                            "flows": 0})
            e["flows"] = int(b["doc_count"])
    except Exception:
        pass
    return [e for e in gesamt.values()
            if e["ip"] and e["ip"] not in bekannt
            and (e["flows"] or e["syslog"])]


def _unbekannt_sender():
    """: Wer steckt hinter "unbekannt"? Top 10 + Summe des Rests.


    Grundlage ist `source_ip` in ndr-syslog, Zeilen mit source_kind
    "unbekannt" der letzten 24 h. Ohne diese Liste ist `unbekannt: 344`
    eine Zahl ohne Namen - und der Nutzer weiss nicht, welche Quelle fehlt.
    """
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": "now-24h"}}},
                {"term": {system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"): "unbekannt"}}]}},
            "aggs": {"sender": {
                "terms": {"field": "source_ip"},
                "aggs": {"letzter": {"max": {"field": "@timestamp"}}}}}})
    except Exception:
        return {"liste": [], "rest_summe": 0, "gesamt": 0}
    buckets = ((r.get("aggregations") or {}).get("sender") or {}).get(
        "buckets") or []
    gesamt = int(((r.get("hits") or {}).get("total") or {}).get("value")
                 or 0)
    liste = []
    for b in buckets[:10]:
        liste.append({
            "ip": str(b.get("key") or ""),
            "anzahl": int(b.get("doc_count") or 0),
            "letzter": str(((b.get("letzter") or {}).get("value_as_string")
                            or ""))[:16],
        })
    return {"liste": liste, "gesamt": gesamt,
            "rest_summe": max(gesamt - sum(x["anzahl"] for x in liste), 0)}


def _tote_ipfix(adressen, rows):
    """: konfigurierte Adresse mit Zeile, aber ohne jede Meldung."""

    aus = []
    for ip in adressen or []:
        zeile = next((s for s in rows or []
                      if s.get("key") == f"ipfix:{ip}"), None)
        if zeile is not None and zeile.get("last_seen_s") is None:
            aus.append({"ip": ip})
    return aus


def _ignorier_pfad():
    basis = os.path.dirname(YAML_PATH or "sources.yaml")
    return os.path.join(basis or ".", "quellen_ignoriert.json")


def _ignoriert():
    try:
        with open(_ignorier_pfad(), encoding="utf-8") as f:
            return {str(x) for x in (json.load(f) or [])}
    except Exception:
        return set()


def _ignoriere(ip):
    liste = sorted(_ignoriert() | {str(ip)})
    os.makedirs(os.path.dirname(_ignorier_pfad()) or ".", exist_ok=True)
    with open(_ignorier_pfad(), "w", encoding="utf-8") as f:
        json.dump(liste, f, ensure_ascii=False)


# Nur Arten, die selbst senden. AdGuard, Pi-hole, FRITZ!Box und

# Cloudflare werden abgefragt und brauchen Zugangsdaten - die gehoeren
# in den Katalog, nicht in "Neu gesehen".
SENDENDE_ARTEN = [
    {"kind": "udm", "label": "UDM / Gateway",
     "transporte": ["syslog", "ipfix"]},
    {"kind": "proxmox", "label": "Proxmox VE", "transporte": ["ipfix"]},
    {"kind": "synology", "label": "Synology DSM", "transporte": ["syslog"]},
    {"kind": "unifi-ap", "label": "UniFi Access Point",
     "transporte": ["syslog"]},
    {"kind": "ipfix", "label": "allgemeiner IPFIX-Exporteur",
     "transporte": ["ipfix"]},
    {"kind": "agent", "label": "Host / Agent", "transporte": ["syslog"]},
    {"kind": "syslog", "label": "allgemeines Syslog-Gerät",
     "transporte": ["syslog"]},
]


def _syslog_text(ip):
    """Die ersten Syslog-Zeilen dieses Absenders, klein und als Text."""
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "query": {"bool": {"filter": [
                {"term": {"source_ip": ip}},
                {"range": {"@timestamp": {"gte": "now-24h"}}}]}},
            "_source": ["message", "device", "source_kind"]})
        return json.dumps(r, ensure_ascii=False).lower()
    except Exception:
        return ""


def _port_offen(ip, port=8006, timeout=0.8):
    """Antwortet dort ein Dienst? Ein Beleg, geraten wird nichts."""
    def _probe():
        import socket
        try:
            s = socket.create_connection((str(ip), int(port)), timeout=timeout)
            s.close()
            return True
        except Exception:
            return False
    try:
        import cache
        return cache.hole(f"port:{ip}:{port}", 60, _probe)
    except Exception:
        return _probe()


def _unifi_erkannt(ip):
    """Rueckwaertskompatibel: enthaelt die Syslog-Probe einen UniFi-Hinweis?"""
    return any(w in _syslog_text(ip) for w in ("unifi", "ubiquiti", "ubnt"))


def _vorschlag(ip, flows, syslog, text=""):
    """Begruendeter Vorschlag - (Art, Beleg) oder (None, "")."""
    if text and "cef:" in text:
        return "udm", "CEF-Syslog"
    if text and ("synology" in text or "dsm" in text):
        return "synology", "DSM-Meldung"
    if text and any(w in text for w in ("unifi", "ubiquiti", "ubnt")):
        return "unifi-ap", "UniFi-Syslog"
    if flows and _port_offen(ip, 8006):
        return "proxmox", "Port 8006 antwortet"
    return None, ""


def _neu_gesehen():
    """/: was sendet, aber keiner Quelle gehoert - im Klartext.


    Eine Zeile je Absender: IPFIX-Port 2055, Flows, Syslog-Hinweis. Die
    Zahlen kommen aus denselben Indizes wie die Quellenleiste; wer schon
    einer Quelle gehoert oder ignoriert wurde, faellt raus.
    """
    daten, _ = load_sources()
    bekannt = {str(a) for liste in daten.values() for a in (liste or [])}
    ignoriert = _ignoriert()
    aus = {}
    try:
        r = sources_api.client.search(index="ndr-flow", body={
            "size": 0, "track_total_hits": True,
            "query": {"range": {"ingested_at": {"gte": "now-24h"}}},
            "aggs": {"g": {"terms": {"field": "exporter_ip"}}}})
        for b in ((r.get("aggregations") or {}).get("g") or {}).get(
                "buckets", []):
            e = aus.setdefault(str(b.get("key")), {
                "ip": str(b.get("key")), "flows": 0, "syslog": 0,
                "letzter": ""})
            e["flows"] = int(b.get("doc_count") or 0)
    except Exception:
        pass
    try:
        r = sources_api.client.search(index="ndr-syslog", body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": "now-24h"}}},
                {"term": {system_mod._feld(system_mod.SYSLOG_INDEX, "source_kind"): "unbekannt"}}]}},
            "aggs": {"g": {"terms": {"field": "source_ip"},
                           "aggs": {"letzter": {
                               "max": {"field": "@timestamp"}}}}}})
        for b in ((r.get("aggregations") or {}).get("g") or {}).get(
                "buckets", []):
            e = aus.setdefault(str(b.get("key")), {
                "ip": str(b.get("key")), "flows": 0, "syslog": 0,
                "letzter": ""})
            e["syslog"] = int(b.get("doc_count") or 0)
            e["letzter"] = str(((b.get("letzter") or {}).get(
                "value_as_string") or ""))[:16]
    except Exception:
        pass
    # auch Bereiche/CIDR in sources.yaml verdecken die Adresse.

    bekannt_netze = [n for liste in daten.values() for a in (liste or [])
                     for n in _netze(a)]
    liste = []
    for e in aus.values():
        if e["ip"] in ignoriert:
            continue
        try:
            a = ipaddress.ip_address(e["ip"])
        except ValueError:
            a = None
        if e["ip"] in bekannt or (a is not None
                                  and any(a in n for n in bekannt_netze)):
            continue
        if not (e["flows"] or e["syslog"]):
            continue
        text = _syslog_text(e["ip"]) if e["syslog"] else ""
        e["unifi"] = any(w in text for w in ("unifi", "ubiquiti", "ubnt"))
        e["vorschlag"], e["beleg"] = _vorschlag(
            e["ip"], e["flows"], e["syslog"], text)
        liste.append(e)
    liste.sort(key=lambda x: -(x["flows"] + x["syslog"]))
    return liste


@router.post("/sources/karte/{kind}")
async def sources_karte(request: Request, kind: str):
    """Prüfen/Speichern je Karte. Die Eingaben bleiben bei Fehler stehen."""
    eintrag = _eintrag(kind)
    if not eintrag:
        return _render(request, fehler="Unbekannte Quelle.")
    form = await request.form()
    aktion = str(form.get("aktion") or "speichern")
    werte = {f["name"]: str(form.get(f["name"]) or "").strip()
             for f in eintrag.get("felder", [])}

    if eintrag.get("modus") == "udm":
        ok_a, udm = _karten_adressen(werte.get("adresse"), leer_ok=True)
        if not ok_a:
            return _render(request, fehler=udm, form_werte={kind: werte})
        ok_ap, aps = _karten_adressen(werte.get("ap_filter"), leer_ok=True)
        if not ok_ap:
            return _render(request, fehler=aps, form_werte={kind: werte})
        daten, _ = load_sources()
        if udm:
            kollision, alt = _schon_woanders(udm, daten, kind)
            if kollision:
                return _render(
                    request,
                    fehler=(f"{alt} ist schon bei {kollision} eingetragen - "
                            "eine Adresse gehört genau einer Quelle"),
                    form_werte={kind: werte})
            daten["udm"] = udm
        if aps:
            daten["unifi-ap"] = aps
        tr = _transporte_mit("udm", {"syslog", "ipfix"})
        if aps:
            tr["unifi-ap"] = {"syslog"}
        save_sources(daten, transporte=tr)
        ip = (udm or daten.get("udm") or [""])[0]
        sys_n, flow_n = _udm_test(ip)
        satz = (_udm_test_satz(sys_n, flow_n) if ip
                else "keine Adresse - der Test misst nichts")
        block = _udm_block(udm or daten.get("udm") or [],
                           aps or daten.get("unifi-ap") or [])
        zustand = "ok" if (sys_n or flow_n) else "keine_daten"
        try:
            einrichtung_mod.pruefung_merken(kind, zustand == "ok", satz,
                                            zustand=zustand)
        except Exception:
            pass
        return RedirectResponse(
            f"/sources?ok={quote('gespeichert · ' + satz + ' · geschrieben: ' + block)}"
            f"&hinweis=1#quelle-{kind}", status_code=303)

    if eintrag.get("modus") == "yaml":
        ok, ergebnis = _karten_adressen(werte.get("adresse"),
                                        leer_ok=bool(eintrag.get("syslog")))
        if not ok:
            return _render(request, fehler=ergebnis, form_werte={kind: werte})
        if aktion == "pruefen":
            satz = ("Kein Filter - der Absender wird aus dem Paket erkannt."
                    if not ergebnis else f"{len(ergebnis)} Adresse(n) gültig")
            return _render(request, meldung=satz,
                           form_werte={kind: werte}, hinweis=True)
        daten, _ = load_sources()
        enthalten = _schon_enthalten(ergebnis, daten.get(kind, []))
        if enthalten:
            return _render(
                request,
                fehler=(f"{ergebnis[0]} überschneidet sich mit {enthalten} - "
                        "die Adresse deckt sich mit einem Eintrag derselben Quelle"),
                form_werte={kind: werte})
        kollision, alt = _schon_woanders(ergebnis, daten, kind)
        if kollision:
            return _render(
                request,
                fehler=(f"{alt} ist schon bei {kollision} eingetragen - "
                        "eine Adresse gehört genau einer Quelle"),
                form_werte={kind: werte})
        daten[kind] = ergebnis
        tr = _transporte_mit(
            kind, {"ipfix"} if kind == "ipfix" else {"syslog"})
        save_sources(daten, transporte=tr)
        return RedirectResponse(
            f"/sources?ok={quote(eintrag['label'] + ': gespeichert')}"
            f"#quelle-{kind}", status_code=303)

    if eintrag.get("modus") == "env":
        if kind == "adguard":
            # Der Port ist Pflicht, nicht optional.

            try:
                if not urlparse(werte.get("url", "")).port:
                    return _render(
                        request,
                        fehler=("Die Adresse braucht einen Port, z. B. "
                                "https://adguard.example:443."),
                        form_werte={kind: werte})
            except ValueError:
                return _render(request, fehler="Das ist keine gültige URL.",
                               form_werte={kind: werte})
        ap_list = None
        if kind == "udm":
            ok_ap, ap_list = _karten_adressen(werte.get("ap_filter"),
                                              leer_ok=True)
            if not ok_ap:
                return _render(request, fehler=ap_list,
                               form_werte={kind: werte})
        gespeichert = einrichtung_mod.quellen_lesen()
        mapping = eintrag.get("env") or {}
        # Leeres Geheimnisfeld heißt "unverändert", nicht "löschen".
        for f in eintrag.get("felder", []):
            if f.get("secret") and not werte.get(f["name"]):
                werte[f["name"]] = gespeichert.get(mapping.get(f["name"]), "")
        # erst speichern, dann prüfen. Eine gescheiterte Prüfung

        # verhindert das Speichern nicht - sonst sind die Eingaben weg.
        schreiben = {key: werte[name] for name, key in mapping.items()
                     if werte.get(name)}
        # GEMESSEN - nur `pihole` schrieb die Liste fort, und dann

        # immer `pihole` - auch wenn AdGuard gespeichert wurde.
        # Jetzt ergaenzt sich die gespeicherte Quelle selbst.
        if kind in ("pihole", "adguard"):
            schreiben["DNS_QUELLEN"] = einrichtung_mod.dns_quellen_mit(kind)
        try:
            einrichtung_mod.quellen_schreiben(schreiben)
            if kind == "udm":
                daten, _ = load_sources()
                daten["unifi-ap"] = ap_list or []
                # GEMESSEN - die vier APs wurden eingetragen, neue

                # Zeilen kamen richtig an, aber die 2187 Zeilen davor
                # behielten ihr Etikett "unbekannt" fuer immer. Ein Nutzer
                # konnte das nicht aufloesen - es gab keinen Knopf dafuer.
                #
                # Jetzt: beim Speichern einer Quelle die vorhandenen Zeilen
                # derselben Absender umhaengen. Nur umhaengen, nie loeschen;
                # Zeilen mit der richtigen Quelle bleiben unberuehrt.
                try:
                    _umgehaengt = _bestand_umhaengen(
                        [a for a in (ap_list or []) if a], "unifi-ap", "syslog")
                    if _umgehaengt:
                        satz += f" · {_umgehaengt} alte Zeile(n) umgehaengt"
                except Exception as e:
                    satz += f" · Umhaengen fehlgeschlagen ({str(e)[:60]})"
                save_sources(daten)
        except Exception as e:
            return _render(request,
                           fehler=f"nicht gespeichert ({type(e).__name__})",
                           form_werte={kind: werte})
        check = einrichtung_mod.PRUEFUNGEN.get(eintrag.get("check"))
        ok, satz = check(werte) if check else (True, "keine Prüfung")
        if kind == "udm" and ap_list:
            satz += f" · {len(ap_list)} AP(s)"
        try:
            einrichtung_mod.pruefung_merken(kind, ok, satz)
        except Exception:
            pass
        if ok:
            status = "erreichbar"
        elif str(satz).lower().startswith("nicht erreichbar"):
            status = satz
        else:
            status = f"nicht erreichbar: {satz}"
        # Aus dem Quellen-Detail kommt ein Rückweg mit - sonst

        # landet der Nutzer beim Speichern auf der Liste statt am Detail.
        weiter = str(form.get("weiter") or "").strip()
        if weiter.startswith("/sources/quelle/"):
            trenner = "&" if "?" in weiter else "?"
            return RedirectResponse(
                weiter + trenner + "ok="
                + quote(f"gespeichert · {status}") + "#zugang",
                status_code=303)
        # 303 mit Anker - die Seite bleibt an der Karte, F5 sendet

        # nicht erneut ab.
        ziel = (f"/sources?ok={quote('gespeichert · ' + status)}"
                f"&hinweis=1#quelle-{kind}")
        return RedirectResponse(ziel, status_code=303)

    if eintrag.get("modus") == "cloudflare":
        gespeichert = einrichtung_mod.quellen_lesen()
        token = werte.get("token") or gespeichert.get("CLOUDFLARE_TOKEN", "")
        account = werte.get("account") or gespeichert.get("CLOUDFLARE_ACCOUNT", "")
        zone = werte.get("zone") or gespeichert.get("CLOUDFLARE_ZONE", "")
        erg = cloudflare_page.pruefe(token, account, zone)
        if not erg.get("gueltig"):
            return RedirectResponse(
                f"/sources?fehler={quote(str(erg.get('satz') or 'nicht geprüft'))}"
                f"#quelle-{kind}", status_code=303)
        einrichtung_mod.quellen_schreiben({
            "CLOUDFLARE_TOKEN": token,
            "CLOUDFLARE_ACCOUNT": account,
            "CLOUDFLARE_ZONE": zone})
        weiter = str(form.get("weiter") or "").strip()
        if weiter.startswith("/sources/quelle/"):
            trenner = "&" if "?" in weiter else "?"
            return RedirectResponse(
                weiter + trenner + "ok=" + quote("Cloudflare: gespeichert") + "#zugang",
                status_code=303)
        return RedirectResponse(
            f"/sources?ok={quote('Cloudflare: gespeichert')}"
            f"#quelle-{kind}", status_code=303)

    return _render(request, fehler="Diese Quelle hat kein Formular.")


@router.post("/sources/uebernehmen/{kind}")
def sources_uebernehmen(request: Request, kind: str, ip: str = Form(...)):
    """: erkannte Syslog-Absender als Filter übernehmen."""

    eintrag = _eintrag(kind)
    if not eintrag or not eintrag.get("syslog"):
        return _render(request, fehler="Diese Quelle kennt keinen Absender.")
    # Das Format in sources.yaml erlaubt Bereiche

    # ("10.0.0.10-10.0.0.20"). _karten_adressen() kann nur einzelne IPs
    # und lehnte einen privaten Bereich als "keine gültige Adresse" ab,
    # obwohl _adressen_pruefen() genau dafuer da ist (Bereich, CIDR,
    # Privatheit, 256er-Grenze) und von keiner Route aufgerufen wurde.
    ok, ergebnis = _adressen_pruefen(ip)
    if not ok:
        return _render(request, fehler=ergebnis)
    daten, _ = load_sources()
    daten[kind] = ergebnis
    tr = _transporte_mit(
        kind, {"syslog", "ipfix"} if kind == "udm" else {"syslog"})
    save_sources(daten, transporte=tr)
    return RedirectResponse(
        f"/sources?ok={quote(ergebnis[0] + ' als ' + eintrag['label'] + ' übernommen')}"
        f"#quelle-{kind}", status_code=303)


_TYPEN = {"udm": "Gateway / UDM", "unifi-ap": "Access Point",
          "synology": "NAS", "proxmox": "Proxmox-Host",
          "agent": "Host", "ipfix": "Flow-Exporteur",
          "syslog": "Syslog-Gerät"}


def _alter_text(alter_s):
    if alter_s is None:
        return "-"
    alter_s = int(alter_s)
    if alter_s < 90:
        return f"vor {alter_s} s"
    if alter_s < 3600:
        n = max(round(alter_s / 60), 1)
        return f"vor {n} Minute{'n' if n != 1 else ''}"
    if alter_s < 86400:
        n = max(round(alter_s / 3600), 1)
        return f"vor {n} Stunde{'n' if n != 1 else ''}"
    return f"vor {max(round(alter_s / 86400), 1)} Tag(en)"


def _geraete_typisiert(kind):
    """Geraete mit Typ. Die UDM-Seite zeigt auch ihre Access Points."""
    def mit(rows, typ):
        return [dict(g, typ=typ) for g in (rows or [])]

    if kind == "udm":
        rows = (mit(_geraete("udm"), _TYPEN["udm"])
                + mit(_geraete("unifi-ap"), _TYPEN["unifi-ap"]))
    elif kind == "unifi-ap":
        rows = mit(_geraete("unifi-ap"), _TYPEN["unifi-ap"])
    else:
        rows = mit(_geraete(kind), _TYPEN.get(kind, "Gerät"))
    # Statt viermal "Access Point": den Geraetenamen zeigen. Ohne Namen
    # bleibt die IP, nie der generische Typ.
    namen = _namen_aus_assets([g.get("ip") for g in rows])
    for g in rows:
        if not str(g.get("name") or "").strip():
            g["name"] = namen.get(str(g.get("ip") or ""), str(g.get("ip") or ""))
    return rows


# Woher die Schlüssel heute kommen - und wohin sie gehoeren.

# Nicht loeschen: der alte Ort bleibt lesbar, der Rueckweg ist offen.
UEBERNAHME = {
    "virustotal": {"VT_API_KEY": "VT_API_KEY"},
    "otx": {"OTX_API_KEY": "OTX_API_KEY"},
    "cve-feed": {"CVE_FEED_URL": "CVE_FEED_URL"},
}


def _uebernahme_merker():
    return os.path.join(os.getenv("DATA_DIR", "/app/data"),
                        "quellen-uebernahme.json")


def _uebernimm_settings():
    """: bestehende Werte aus data/settings.json in quellen.env holen.


    GEMESSEN - VT_API_KEY, VAULT_TOKEN und CVE_FEED_URL standen unter
    Allgemein -> Zugang in settings.json. Die neue Quelle liest quellen.env.
    Ohne diesen Schritt waere eine bestehende Installation nach dem Umbau
    "nicht eingerichtet", obwohl der Schluessel da ist.

    Nichts wird geloescht - die settings.json bleibt unveraendert. Ein
    Merker verhindert, dass ein spaeter geleerter Wert wieder auftaucht.
    """
    try:
        import settings as _s
        import einrichtung as _e
    except Exception:
        return 0
    merker = _uebernahme_merker()
    if os.path.isfile(merker):
        return 0
    bestand = _e.quellen_lesen()
    neu = {}
    for _kind, paare in UEBERNAHME.items():
        for alt_key, ziel_key in paare.items():
            if str(bestand.get(ziel_key) or "").strip():
                continue
            try:
                wert = str(_s.file_value(alt_key) or
                           _s.get(alt_key) or "").strip()
            except Exception:
                wert = ""
            if wert:
                neu[ziel_key] = wert
    if neu:
        try:
            _e.quellen_schreiben(neu)
            print("[quellen] aus settings.json uebernommen: "
                  + ", ".join(sorted(neu)), flush=True)
        except Exception as e:
            print(f"[quellen] Uebernahme fehlgeschlagen: {str(e)[:80]}",
                  flush=True)
            return 0
    try:
        os.makedirs(os.path.dirname(merker) or ".", exist_ok=True)
        with open(merker, "w", encoding="utf-8") as f:
            json.dump({"uebernommen": sorted(neu),
                       "zeit": datetime.now(timezone.utc).isoformat()}, f)
    except OSError:
        pass
    return len(neu)


def _arten_fuer(kind):
    """Die Arten in `ndr-syslog`, die zu einer Quelle gehören."""
    if kind == "udm":
        return ["udm", "udm-client", "udm-firewall"]
    return [kind]


def _menge(kind, tage=7):
    """: Ereignisse der Quelle im Zeitraum - dieselbe Quelle wie _geraete.


    Die 24-h-Zahl der Karte kommt aus den Geräte-Buckets (bis 100 Absender,
    aber alle Treffer). Für „7 Tage" zählt eine eigene Abfrage, damit die
    Zahl nicht an der Bucket-Grenze hängt.
    """
    if kind in OHNE_EREIGNISSE:
        return None
    try:
        if kind == "ipfix":
            index, zeit, must = "ndr-flow", "ingested_at", []
        elif kind in QUELLEN_INDEX:
            index, feld, zeit = QUELLEN_INDEX[kind]
            must = [{"term": {feld: kind}}]
        elif kind in API_QUELLEN:
            index, zeit = API_QUELLEN[kind]["index"], API_QUELLEN[kind]["feld"]
            must = []
        else:
            index, zeit = system_mod.SYSLOG_INDEX, "@timestamp"
            feld = system_mod._feld(index, "source_kind")
            must = [{"terms": {feld: _arten_fuer(kind)}}]
        filter_ = [{"range": {zeit: {"gte": f"now-{int(tage)}d"}}}]
        filter_.extend(must)
        r = sources_api.client.count(
            index=index, body={"query": {"bool": {"filter": filter_}}})
        return int(r.get("count") or 0)
    except Exception:
        return None


def _lage_quelle(eingerichtet, angekommen):
    """: nicht_eingerichtet / keine_daten / ok.


    GEMESSEN - heute hiess alles "keine Daten", und man wusste nicht, ob
    Zugangsdaten fehlen oder der Sammler steht.
    """
    if not eingerichtet:
        return "nicht_eingerichtet"
    if not angekommen:
        return "keine_daten"
    return "ok"



def _cve_feed_stand():
    """: Stand des NVD-Feeds aus `ndr-cve-feed/_meta`."""

    try:
        s = sources_api.client.get(index="ndr-cve-feed", id="_meta")["_source"]
    except Exception:
        return None
    stand = str(s.get("stand") or "")
    if not stand:
        return None
    try:
        t = datetime.fromisoformat(stand.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        alter_h = (datetime.now(timezone.utc) - t).total_seconds() / 3600
    except Exception:
        return None
    from zoneinfo import ZoneInfo
    return {
        "stand_text": t.astimezone(ZoneInfo(settings.get("DISPLAY_TZ") or "UTC")).strftime("%d.%m.%Y %H:%M"),
        "alter_h": round(alter_h, 1),
        "alter_text": (f"{int(alter_h)} h" if alter_h < 48
                       else f"{alter_h / 24:.1f} d".replace(".", ",")),
        "cves": int(s.get("cves") or 0),
        "neu": int(s.get("anzahl_dieses_laufs") or 0),
        "jahre": s.get("jahre") or [],
        "fehler": s.get("fehler") or [],
        "veraltet": alter_h > 24,
    }


def quelle_daten(kind):
    """Alles, was die Detailseite braucht (Bildvorgabe 05.12.)."""
    eintrag = _eintrag(kind)
    if not eintrag:
        return None
    daten, _ = load_sources()
    adressen = list(daten.get(kind) or [])
    geraete = _geraete_typisiert(kind)
    gesehen = {str(g.get("ip")) for g in geraete}
    for a in adressen:
        if a not in gesehen:
            geraete.append({"ip": a, "events": 0, "alter_s": None,
                            "typ": _TYPEN.get(kind, "Gerät"), "wartet": True})
    for g in geraete:
        g["alter_text"] = _alter_text(g.get("alter_s"))
    transport = transporte_fuer(kind)
    gesamt = sum(int(g.get("events") or 0) for g in geraete)
    zeiten = [g["alter_s"] for g in geraete
              if g.get("alter_s") is not None]
    neueste = min(zeiten) if zeiten else None
    # gespeichert -> wartet auf Daten -> liefert.

    # Wartende Zeilen sind gerade kein Beweis - nur gesehene Geraete zaehlen.
    _gesehen_n = sum(1 for g in geraete if not g.get("wartet"))
    token = False
    if kind == "cloudflare":
        try:
            token = bool(cloudflare_page.zustand().get("eingerichtet"))
        except Exception:
            token = False
    # Für env-Quellen ist quellen.env die Wahrheit, nicht sources.yaml.

    mapping = eintrag.get("env") or {}
    env_werte, env_geheim, env_gesetzt = {}, {}, False
    if eintrag.get("modus") == "env" and mapping:
        try:
            q = einrichtung_mod.quellen_lesen()
        except Exception:
            q = {}
        for f in eintrag.get("felder") or []:
            key = mapping.get(f["name"])
            wert = str(q.get(key) or "") if key else ""
            if f.get("secret"):
                env_geheim[f["name"]] = bool(wert)
            else:
                env_werte[f["name"]] = wert
        env_gesetzt = any(str(q.get(k) or "").strip()
                          for k in mapping.values())
    eingerichtet = (env_gesetzt if eintrag.get("modus") == "env"
                    else bool(adressen))
    # Der NVD-Feed laeuft ohne Schlüssel. "Nicht eingerichtet" waere

    # hier falsch - der Sammler holt ihn ohnehin, nur langsamer.
    if kind == "cve-feed":
        eingerichtet = True
    _roh = _zustand_quelle(gesamt, _gesehen_n, eingerichtet, token=token)
    # Cloudflare liefert ueber den Connector - nicht ueber die Pruefung.
    # Der Lauf-Status sagt, ob er zuletzt durchgekommen ist.
    cf = _cf_gesehen() if kind == "cloudflare" else None
    if cf and cf.get("da"):
        _roh = "liefert" if (cf.get("lauf") or {}).get("ok") else "problem"
    if kind in ABFRAGE_QUELLEN and kind not in ANREICHERND and _abruf_gut(kind):
        _roh = "liefert"
    _verbunden = _roh == "liefert"
    anr = None
    if kind in ANREICHERND:
        anr = _anreicherung(kind)
        _roh = _zustand_anreicherung(anr, eingerichtet or token)
        # Eine anreichernde Quelle hat keinen Ereignisstrom. Wenn

        # keine Ereignisse gezaehlt wurden, zaehlt die Karte das, was
        # wirklich da ist - sonst blieb sie trotz laufendem Abruf auf
        # "keine Daten" stehen (Synology: stuendlich, 39 Pakete).
        if anr and anr.get("benannt") and not gesamt:
            gesamt = int(anr["benannt"])
    zustand = "ok" if _roh == "liefert" else _roh
    # Abgefragte Quellen zeigen ihren Weg als api - nicht als Syslog.

    if kind in ABFRAGE_QUELLEN:
        transport = {"api"}
    pruefung = None
    try:
        pruefung = (einrichtung_mod.laden().get("pruefungen") or {}).get(kind)
    except Exception:
        pruefung = None
    # drei Lagen statt einer. : Ohne Adresse ist es NICHT

    # eingerichtet, auch wenn alte Zahlen im Index stehen; die drei Arten
    # ohne Ereignisstrom lesen ihren Zustand aus der letzten Prüfung.
    if kind in OHNE_EREIGNISSE:
        if not eingerichtet:
            lage, zustand = "nicht_eingerichtet", "leer"
        elif (pruefung or {}).get("ok"):
            lage, zustand = "ok", "ok"
        elif pruefung:
            lage, zustand = "problem", "problem"
        else:
            lage, zustand = "keine_daten", "wartet"
    else:
        lage = _lage_quelle(eingerichtet or token, gesamt)
    # Beim CVE-Feed ist der Feed-Stand die Wahrheit - nicht die

    # letzte Prüfung des Schlüssels.
    feed = _cve_feed_stand() if kind == "cve-feed" else None
    grund = ""
    if kind == "cve-feed":
        if not feed:
            lage, zustand = "keine_daten", "wartet"
            grund = ("Noch kein Feed-Stand - der Sammler hat den NVD-Feed "
                     "noch nicht geholt.")
        else:
            gesamt = feed["cves"]
            neueste = int(feed["alter_h"] * 3600)
            if feed["veraltet"]:
                lage, zustand = "problem", "problem"
                grund = f"Feed ist {feed['alter_text']} alt - Sammler prüfen."
            elif feed["fehler"]:
                lage, zustand = "problem", "problem"
                grund = (f"{len(feed['fehler'])} Fehler beim letzten Lauf: "
                         + "; ".join(str(f) for f in feed["fehler"][:2]))
            else:
                lage, zustand = "ok", "ok"
                grund = ""
    elif kind in OHNE_EREIGNISSE:
        if lage == "nicht_eingerichtet":
            grund = "Nicht eingerichtet - Adresse oder Schlüssel fehlt."
        elif lage == "problem":
            grund = ((pruefung or {}).get("satz")
                     or "Die letzte Prüfung ist fehlgeschlagen.")
        elif lage == "keine_daten":
            grund = ("Eingerichtet, aber noch nicht geprüft. "
                     "Speichern prüft den Zugang.")
    elif lage == "nicht_eingerichtet":
        grund = "Nicht eingerichtet - Adresse oder Zugang fehlt."
    elif not gesamt:
        erwartet = sources_meta.fuer(kind).get("erwartet_s")
        grund = ("Eingerichtet, aber in den letzten 24 Stunden nichts "
                 "angekommen"
                 + (f" (erwartet alle {_dauer(erwartet)})."
                    if erwartet else "."))
    elif neueste is not None and neueste > 86400:
        grund = (f"Letzter Eingang {_alter_text(neueste)} - Verbindung "
                 "und Adresse prüfen.")
    if kind == "cloudflare" and cf and cf.get("da"):
        _lf = cf.get("lauf") or {}
        if not _lf.get("ok"):
            grund = ("Der Sammler kommt nicht an die Daten: "
                     + str(_lf.get("text") or _lf.get("hinweis") or _lf.get("fehler")
                           or "unbekannter Fehler"))
    _adg = _quellen_zustand(kind) if kind == "adguard" else None
    if _adg and not _adg.get("ok"):
        lage, zustand = "problem", "problem"
        grund = str(_adg.get("text") or "AdGuard nicht erreichbar")
    return {"cf": cf, "kind": kind, "label": eintrag["label"],
            "adguard_nicht_erreichbar": bool(_adg and not _adg.get("ok")),
            "dsm": _dsm_geholt() if kind == "synology-dsm" else None,
            "help": eintrag.get("help") or "",
            "anreicherung": anr,
            "anreicherung_text": _anreicherung_text(anr),
            "adressen": adressen, "geraete": geraete,
            "transport": sorted(transport),
            "syslog": "syslog" in transport,
            "ipfix": "ipfix" in transport,
            "gesamt": gesamt, "letzte": _alter_text(neueste),
            # die Zahlen, die die Karte und das Detail lesen.

            "angekommen": gesamt,
            "letzte_meldung_s": neueste,
            # 7-Tage-Menge, Grund und der Reiter „Einrichtung“.

            "gesamt_7d": _menge(kind, 7),
            "verbunden": _verbunden,
            "grund": grund,
            "pruefung": pruefung,
            "gesetzt": eingerichtet,
            "werte": env_werte,
            "geheim": env_geheim,
            "felder": eintrag.get("felder") or [],
            "modus": eintrag.get("modus") or "",
            "lage": lage,
            "feed": feed,
            "zustand": zustand}


def _zugang(kind):
    """: gespeicherte Zugangsdaten einer Quelle, ohne Geheimnisse.


    Nur was im Formular wieder auftauchen darf (Adresse, Benutzer, Site) und
    ob ein Geheimnis gesetzt ist. Passwoerter und Token bleiben im Speicher.
    """
    # udm ist der Lieferweg, unifi die Quelle mit den Zugangsdaten.
    # derselbe Fall bei Synology - der DSM-Eintrag nutzt die

    # Schluessel des Syslog-Eintrags (SYNOLOGY_URL/USER/PASS).
    kind = {"udm": "unifi", "synology-dsm": "synology"}.get(kind, kind)
    try:
        import einrichtung as ei
        werte = ei.quellen_lesen()
        keys = ei.QUELLEN_KEYS.get(kind) or {}
    except Exception:
        return {"gesetzt": False, "werte": {}, "geheim": ""}
    felder = {}
    for feld, key in keys.items():
        wert = str(werte.get(key) or "")
        if feld in ("pass", "token"):
            continue
        felder[feld] = wert
    geheim = "token" if "token" in keys else ("pass" if "pass" in keys else "")
    gesetzt = any(str(werte.get(k) or "") for k in keys.values())
    return {"gesetzt": gesetzt, "werte": felder, "geheim": geheim,
            "pass_gesetzt": bool(keys.get("pass") and werte.get(keys["pass"])),
            "key_gesetzt": bool(keys.get("key") and werte.get(keys["key"]))}


@router.get("/sources/quelle/{kind}/fenster", response_class=HTMLResponse)
def quelle_fenster(request: Request, kind: str, tab: str = "uebersicht"):
    """: dieselbe Detailseite, aber ohne Rahmen - fuer das Fenster.


    Eigene Adresse statt ?fenster=1: der Zustand steckt im Pfad und geht
    beim Klick auf einen Reiter nicht verloren.
    """
    return _detail(request, kind, tab, im_fenster=True)


@router.get("/sources/quelle/{kind}", response_class=HTMLResponse)
def quelle_seite(request: Request, kind: str, tab: str = "uebersicht"):
    return _detail(request, kind, tab, im_fenster=False)


def _detail(request: Request, kind: str, tab: str, im_fenster: bool):
    d = quelle_daten(kind)
    if d is None:
        return RedirectResponse("/sources", status_code=303)
    if tab not in ("uebersicht", "geraete", "einrichtung", "status"):
        tab = "uebersicht"
    return templates.TemplateResponse("quelle_detail.html", {
        "request": request, "q": d, "tab": tab,
        "abfrage": kind in ABFRAGE_QUELLEN,
        "server": _server(request), "ingest": _ingest(request),
        "zugang": _zugang(kind),
        "konfig": [{**f, "wert": _einstellung(f["name"])}
                   for f in QUELLEN_KONFIG.get(kind, [])],
        "fenster": im_fenster,
        "meldung": request.query_params.get("ok"),
        "fehler": request.query_params.get("fehler")})


def _einstellung(name, standard=""):
    try:
        import settings as settings_mod
        return settings_mod.get(name, standard)
    except Exception:
        return standard


@router.post("/sources/quelle/{kind}/konfig")
async def quelle_konfig(request: Request, kind: str):
    """: Technik der Quelle an der Quelle setzen."""

    felder = QUELLEN_KONFIG.get(kind) or []
    if not felder:
        return RedirectResponse("/sources", status_code=303)
    form = await request.form()
    import settings as settings_mod
    for f in felder:
        wert = str(form.get(f["name"]) or "").strip()
        if wert:
            settings_mod.file_set(f["name"], wert)
    return RedirectResponse(
        f"/sources/quelle/{kind}?tab=einrichtung&ok=konfig#konfig",
        status_code=303)


@router.post("/sources/quelle/{kind}/geraet")
def quelle_geraet(kind: str, adresse: str = Form(...), typ: str = Form(""),
                  zurueck: str = Form("")):
    if not _eintrag(kind):
        return RedirectResponse("/sources", status_code=303)
    ok, ergebnis = _karten_adressen(adresse)
    if not ok:
        return RedirectResponse(
            f"/sources/quelle/{kind}?fehler={quote(str(ergebnis))}#geraete",
            status_code=303)
    ziel = "unifi-ap" if kind == "udm" and typ == "ap" else kind
    daten, _ = load_sources()
    daten.setdefault(ziel, [])
    if ergebnis[0] not in daten[ziel]:
        daten[ziel].append(ergebnis[0])
    tr = _transporte_mit(
        ziel, {"syslog", "ipfix"} if ziel == "udm"
        else transporte_vorgabe(ziel))
    save_sources(daten, transporte=tr)
    # Nach dem Hinzufuegen dort bleiben, wo das Formular stand -

    # sonst landet man auf der Statusseite statt bei der Geraeteliste.
    ziel = zurueck if zurueck.startswith("/sources/quelle/") else f"/sources/quelle/{kind}"
    return RedirectResponse(
        f"{ziel}?tab=einrichtung&ok=geraet#geraete", status_code=303)


def _quelle_env_schluessel(kind):
    """: alle quellen.env-Schluessel, die zu dieser Quelle gehoeren."""

    keys = set()
    try:
        import einrichtung as _e
        keys |= {v for v in (_e.QUELLEN_KEYS.get(kind) or {}).values() if v}
    except Exception:
        pass
    eintrag = _eintrag(kind) or {}
    env = eintrag.get("env") or {}
    if isinstance(env, dict):
        keys |= {v for v in env.values() if v}
    # hat die globale SSH-Karte entfernt; alte Schluessel koennen

    # noch in quellen.env liegen und sollen entfernt werden koennen.
    if kind == "ssh":
        keys |= {"SSH_HOST", "SSH_USER", "SSH_KEY_DATEI", "SSH_PASS",
                 "SSH_PORT", "SSH_ROOT"}
    try:
        import einrichtung as _e
        if kind in getattr(_e, "INSTANZEN", ()):
            basis = list(keys)
            for key in basis:
                for nr in range(1, int(getattr(_e, "INSTANZEN_MAX", 9)) + 1):
                    for k in _e._instanz_lese_keys(key, nr):
                        keys.add(k)
    except Exception:
        pass
    return sorted(keys)


def _quelle_entfernen(kinds):
    """: env-Schluessel, sources.yaml-Eintraege und Pruefzustand

    genau dieser Quelle(n) entfernen. Fremde Quellen bleiben unberuehrt."""
    erlaubt = {k["kind"] for k in KATALOG} | {"ssh", "syslog", "unifi-ap"}
    liste = []
    for k in kinds or []:
        k = str(k or "").strip()
        if k and k in erlaubt and k not in liste:
            liste.append(k)
    if not liste:
        return False, "unbekannte Quelle"
    # 1) Zugangsdaten aus quellen.env - nur die Schluessel dieser Quelle.
    keys = set()
    for k in liste:
        keys |= set(_quelle_env_schluessel(k))
    if keys:
        try:
            einrichtung_mod.quellen_loeschen(sorted(keys))
        except Exception as e:
            return False, str(e)[:120]
        try:
            einrichtung_mod.anstossen("quellen")
        except Exception:
            pass
    # 2) Adressen aus sources.yaml (Liste: ipfix, syslog, udm; env-Quellen
    # koennen ebenfalls alte Zuordnungen tragen).
    yaml_kinds = list(liste)
    if "unifi" in liste or "udm" in liste:
        if "unifi-ap" not in yaml_kinds:
            yaml_kinds.append("unifi-ap")
    try:
        daten, _ = load_sources()
        geaendert = False
        for k in yaml_kinds:
            if k in daten:
                daten.pop(k, None)
                geaendert = True
        if geaendert:
            save_sources(daten)
    except Exception as e:
        return False, str(e)[:120]
    # 3) Pruefzustand zuruecksetzen -> Karte wieder "Nicht eingerichtet".
    for k in liste:
        try:
            einrichtung_mod.pruefung_vergessen(k)
        except Exception:
            pass
    # 4) Anzeige-Cache leeren, damit die Karte sofort leer ist.
    try:
        import cache
        cache.verwerfen("sources_page")
    except Exception:
        pass
    try:
        _ANR_CACHE.clear()
    except Exception:
        pass
    return True, ""


@router.post("/sources/quelle/{kind}/entfernen")
def quelle_entfernen(kind: str, kinds: str = Form(""), zurueck: str = Form("")):
    """: Quelle entfernen (Knopf an der Karte, mit Rueckfrage)."""

    liste = [k.strip() for k in str(kinds or "").split(",") if k.strip()]
    if not liste:
        liste = [kind]
    ok, fehler = _quelle_entfernen(liste)
    if not ok:
        return RedirectResponse(
            f"/sources?fehler={quote(fehler)}", status_code=303)
    return RedirectResponse(
        f"/sources?ok={quote('entfernt')}", status_code=303)


@router.post("/sources/quelle/{kind}/geraet/entfernen")
def quelle_geraet_entfernen(kind: str, adresse: str = Form(...),
                            zurueck: str = Form("")):
    if not _eintrag(kind):
        return RedirectResponse("/sources", status_code=303)
    for k in ({kind} | ({"unifi-ap"} if kind == "udm" else set())):
        daten, _ = load_sources()
        if adresse in (daten.get(k) or []):
            daten[k].remove(adresse)
            save_sources(daten)
    ziel = zurueck if zurueck.startswith("/sources/quelle/") else f"/sources/quelle/{kind}"
    return RedirectResponse(
        f"{ziel}?tab=einrichtung&ok=entfernt#geraete", status_code=303)


@router.post("/sources/ignorieren")
def sources_ignorieren(ip: str = Form(...)):
    """/: einen Absender nicht anlegen - aber nicht vergessen."""

    if str(ip or "").strip():
        _ignoriere(str(ip).strip())
    return RedirectResponse(
        f"/sources?ok={quote(str(ip) + ': ignoriert')}#neu-gesehen",
        status_code=303)


@router.post("/sources/uebernehmen_art")
def sources_uebernehmen_art(ip: str = Form(...), kind: str = Form(...)):
    """: Uebernehmen als die gewaehlte Art (nicht fest UDM)."""

    art = next((a for a in SENDENDE_ARTEN if a["kind"] == kind), None)
    if art is None:
        return RedirectResponse(
            f"/sources?fehler={quote('unbekannte Art')}#neu-gesehen",
            status_code=303)
    ok, ergebnis = _adressen_pruefen(ip)
    if not ok:
        return RedirectResponse(
            f"/sources?fehler={quote(str(ergebnis))}#neu-gesehen",
            status_code=303)
    daten, _ = load_sources()
    daten.setdefault(kind, [])
    if ergebnis[0] not in daten[kind]:
        daten[kind].append(ergebnis[0])
    tr = _transporte_mit(kind, set(art["transporte"]))
    save_sources(daten, transporte=tr)
    return RedirectResponse(
        f"/sources?ok={quote(ergebnis[0] + ' als ' + art['label'] + ' übernommen')}"
        f"#quelle-{kind}", status_code=303)


@router.post("/sources/remove")
def sources_remove(kind: str = Form(...), adresse: str = Form(...)):
    daten, _ = load_sources()
    if adresse in daten.get(kind, []):
        daten[kind].remove(adresse)
        save_sources(daten)
    try:
        import cache
        cache.verwerfen("sources_page")
    except Exception:
        pass
    return RedirectResponse(f"/sources?ok={kind}:+entfernt#quelle-{kind}",
                            status_code=303)
