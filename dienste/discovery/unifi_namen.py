#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": UniFi-Controller als Namensquelle.


    python3 discovery/unifi_namen.py --probe
    python3 discovery/unifi_namen.py

Die UDM liefert im Syslog KEINE Namen ("Wired Client Connected -->-:-").
Namen liegen im Controller unter `stat/sta`. Dieses Modul holt sie und
reichert die VORHANDENEN Assets an - es legt nie eine Zeile an.

Drei Wege, drei Aufgaben (bleiben getrennt):
  API   (`stat/sta`)  Bestand und Namen
  IPFIX (Flow)        wer mit wem spricht
  Syslog              Firewall, Anmeldungen, AP-Ereignisse

Zugang aus `config/quellen.env`: UNIFI_URL, UNIFI_USER, UNIFI_PASS,
UNIFI_SITE. Lokaler Administrator, View Only, kein 2FA.
"""
import argparse
import os
import sys
import time

import requests

try:
    from opensearchpy import OpenSearch
except ImportError:
    OpenSearch = None

HIER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
INDEX = os.getenv("ASSET_INDEX", "ndr-assets")
TAKT = 300

_zustand = {"zuletzt": 0.0, "gemeldet": False, "zertifikat": False}


def _quellen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for z in f:
                z = z.strip()
                if not z or z.startswith("#") or "=" not in z:
                    continue
                k, v = z.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return werte


def _zugang():
    q = _quellen()
    return (str(q.get("UNIFI_URL") or os.getenv("UNIFI_URL") or "").rstrip("/"),
            str(q.get("UNIFI_USER") or os.getenv("UNIFI_USER") or ""),
            str(q.get("UNIFI_PASS") or os.getenv("UNIFI_PASS") or ""),
            str(q.get("UNIFI_SITE") or "default") or "default")


class Controller:
    """Eine Sitzung je Lauf. Wirft nie, sagt was nicht geht."""

    def __init__(self, url, user, passwort, site="default"):
        self.url = url
        self.user = user
        self.passwort = passwort
        self.site = site
        self.s = requests.Session()
        self.s.verify = False
        self.token = ""
        self.angemeldet = False
        self.modus = ""      # "unifi_os" | "alt"
        self.fehler = None

    def _basis(self):
        # UniFi OS stellt die Controller-API unter /proxy/network,

        # der alte Software-Controller direkt unter /api.
        return self.url + "/proxy/network" if self.modus == "unifi_os" else self.url

    def _adressen(self):
        """: die Adresse wie eingetragen - und ihre Schwester.


        GEMESSEN: wer eine Adresse einträgt, die auf einen Reverse Proxy
        zeigt, bekommt 404 auf beiden Login-Pfaden, obwohl der Controller
        erreichbar ist. Der UniFi-OS-Controller hört auf 443, der alte
        Software-Controller auf 8443. Statt raten zu lassen: beide
        probieren und die genutzte Adresse behalten.
        """
        roh = str(self.url or "").strip().rstrip("/")
        if not roh:
            return []
        ohne_schema = roh.split("//", 1)[1] if "//" in roh else roh
        kandidaten = [roh]
        if ":8443" in ohne_schema:
            kandidaten.append(roh.replace(":8443", ""))
        elif ohne_schema.count(":") == 0:
            kandidaten.append(roh + ":8443")
        raus = []
        for k in kandidaten:
            if k and k not in raus:
                raus.append(k)
        return raus

    def anmelden(self):
        """/: Pfade und Adressvarianten durchgehen, klar melden.


        401 = Zugangsdaten falsch (Schluss). 404/405 = andere
        Controller-Generation oder falsche Adresse. 403 mit
        AUTHENTICATION_FAILED_LIMIT_REACHED = der Controller sperrt nach zu
        vielen Versuchen - das ist keine falsche Eingabe, sondern Warten.
        """
        if not (self.url and self.user and self.passwort):
            self.fehler = "kein Zugang gesetzt (UNIFI_URL/USER/PASS)"
            return False

        antworten = []
        gesperrt = False
        for basis in self._adressen():
            for pfad, modus in (("/api/auth/login", "unifi_os"),
                                ("/api/login", "alt")):
                try:
                    r = self.s.post(basis + pfad,
                                    json={"username": self.user,
                                          "password": self.passwort},
                                    timeout=15)
                except requests.RequestException as e:
                    antworten.append(f"{basis}{pfad}: nicht erreichbar "
                                     f"({type(e).__name__})")
                    self.fehler = f"nicht erreichbar ({type(e).__name__})"
                    continue

                if r.status_code == 401:
                    self.fehler = "Anmeldung abgelehnt (Benutzer/Passwort)"
                    return False
                if r.ok:
                    self.modus = modus
                    self.url = basis
                    self.token = r.headers.get("X-CSRF-Token") or ""
                    self.angemeldet = True
                    self.fehler = None
                    if not self.s.verify:
                        _zustand["zertifikat"] = True
                    return True

                text = (r.text or "")[:300]
                if "LIMIT_REACHED" in text or "attempt limit" in text.lower():
                    # Sofort aufhoeren: jeder weitere Versuch verlaengert
                    # die Sperre.
                    self.fehler = ("Zu viele Anmeldeversuche - der "
                                   "Controller sperrt gerade. Ein paar "
                                   "Minuten warten, dann erneut.")
                    return False

                antworten.append(f"{basis}{pfad}: {r.status_code}")
                if os.getenv("DEBUG"):
                    print(f"[unifi] {basis}{pfad} antwortet {r.status_code}",
                          flush=True)

        if gesperrt:
            self.fehler = ("Zu viele Anmeldeversuche - der Controller sperrt "
                           "gerade. Ein paar Minuten warten, dann erneut.")
        elif antworten and all(("404" in a or "405" in a) for a in antworten):
            self.fehler = ("Adresse ist erreichbar, kennt aber keinen "
                           "UniFi-Login. UDM/Cloud Key: https://<ip> (443), "
                           "alter Controller: https://<ip>:8443.")
        elif antworten:
            self.fehler = ("Anmeldung an keinem Pfad: "
                           + " · ".join(antworten[:4]))
        else:
            self.fehler = "Anmeldung fehlgeschlagen (unbekannte Antwort)"
        return False

    def sitzung_gueltig(self):
        """: ist die vorhandene Sitzung noch brauchbar?


        GEMESSEN - im Betrieb wurde mitten drin neu angemeldet, und dabei
        fiel der erste Pfad einmal aus (405 im Protokoll). Eine Sitzung,
        die noch 200 liefert, muss man nicht ersetzen.

        Rueckgabe True = die Sitzung traegt, kein Login noetig.
        """
        if not self.angemeldet:
            return False
        # Ohne Modus ist noch nie angemeldet worden - die Basis waere falsch.
        if not self.modus:
            return False
        kopf = {"X-CSRF-Token": self.token} if self.token else {}
        pfad = f"{self._basis()}/api/s/{self.site}/stat/sta"
        try:
            r = self.s.get(pfad, headers=kopf, timeout=15)
        except requests.RequestException:
            return False
        if r.ok:
            return True
        # 401 = abgelaufen, 403 = Rechte weg - beides neu anmelden.
        return False

    def hole(self, pfad):
        """: ein GET auf die Controller-API. Gibt (daten, fehler)."""

        if not self.sitzung_gueltig():
            self.angemeldet = False
            if not self.anmelden():
                return None, self.fehler
        url = f"{self._basis()}{pfad}"
        kopf = {"X-CSRF-Token": self.token} if self.token else {}
        for versuch in (1, 2):
            try:
                r = self.s.get(url, headers=kopf, timeout=25)
            except requests.RequestException as e:
                return None, f"Abfrage {pfad}: {type(e).__name__}"
            if r.status_code == 401 and versuch == 1:
                self.angemeldet = False
                if not self.anmelden():
                    return None, self.fehler
                kopf = {"X-CSRF-Token": self.token} if self.token else {}
                continue
            if not r.ok:
                return None, f"{pfad} antwortet {r.status_code}"
            try:
                d = r.json() or {}
            except ValueError:
                return None, f"{pfad} liefert kein JSON"
            return d.get("data"), None
        return None, f"{pfad}: Sitzung nach Neuanmeldung ungueltig"

    def netze(self):
        """: rest/networkconf -> [{name, vlan, subnet, ip_subnet}]."""

        d, _f = self.hole(f"/api/s/{self.site}/rest/networkconf")
        return d or []

    def benutzer(self):
        """: rest/user -> bekannte Clients (auch gerade inaktive)."""

        d, _f = self.hole(f"/api/s/{self.site}/rest/user")
        return d or []

    def geraete(self):
        """: stat/device -> Netzgeraete mit Modell und Firmware."""

        d, _f = self.hole(f"/api/s/{self.site}/stat/device")
        return d or []

    def clients(self):
        # erst die Sitzung pruefen, dann anmelden. Ohne diese

        # Pruefung wurde bei jedem neuen Controller-Objekt neu angemeldet -
        # und dabei der Alternativpfad probiert, der 405 gibt.
        if not self.sitzung_gueltig():
            self.angemeldet = False
            if not self.anmelden():
                return []
        kopf = {"X-CSRF-Token": self.token} if self.token else {}
        pfad = f"{self._basis()}/api/s/{self.site}/stat/sta"
        for versuch in (1, 2):
            try:
                r = self.s.get(pfad, headers=kopf, timeout=20)
            except requests.RequestException as e:
                self.fehler = f"Abfrage: {type(e).__name__}"
                return []
            if r.status_code == 401 and versuch == 1:
                # GENAU EINE erneute Anmeldung nach 401 - dann

                # aufgeben und den Grund nennen. Ein Controller-Neustart
                # faellt hier hinein: der naechste Takt meldet sich neu an
                # und findet wieder Clients.
                self.angemeldet = False
                if not self.anmelden():
                    self.fehler = (f"Sitzung abgelaufen, Neuanmeldung "
                                   f"gescheitert: {self.fehler or '?'}")
                    return []
                kopf = {"X-CSRF-Token": self.token} if self.token else {}
                continue
            if r.status_code in (401, 403):
                self.fehler = (f"stat/sta verweigert ({r.status_code}) - "
                               f"Sitzung nach Neuanmeldung noch ungueltig")
                return []
            if not r.ok:
                self.fehler = f"stat/sta antwortet {r.status_code}"
                return []
            try:
                return (r.json() or {}).get("data") or []
            except ValueError:
                self.fehler = "stat/sta liefert kein JSON"
                return []
        return []


# Subnetz -> Netznamen. Aus rest/networkconf abgeleitet, nicht

# geraten. Ein Client traegt `vlan` und `network_id`; das Netz liefert
# Name, VLAN-Nummer und Subnetz.
def netze_cidr(netze):
    """: die Subnetze des UniFi-Standorts als CIDR-Liste.


    `netz_karte` behaelt nur VLAN und Name - fuer die Entscheidung "darf
    dieses Geraet ein Asset werden" braucht es die Adressbereiche. Sie
    kommen aus der Netzwerk-Konfiguration des Controllers, nicht aus einer
    geratenen Umgebungsvariable.
    """
    raus = []
    for n in netze or []:
        for feld in ("ip_subnet", "subnet", "ipSubnet"):
            wert = str(n.get(feld) or "").strip()
            if "/" in wert:
                raus.append(wert)
                break
    return raus


def _privat(ip):
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _im_netz(ip, cidrs):
    if not cidrs:
        return True                    # keine Angabe: nicht blockieren
    try:
        import ipaddress
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(c, strict=False) for c in cidrs)
    except ValueError:
        return False


def netz_karte(netze):
    """{(vlan, subnetz) -> name} und {network_id -> name}."""
    nach_vlan, nach_id = {}, {}
    for n in netze or []:
        name = str(n.get("name") or "").strip()
        if not name:
            continue
        try:
            vlan = int(n.get("vlan") or 0)
        except (TypeError, ValueError):
            vlan = 0
        if vlan:
            nach_vlan[vlan] = name
        nid = str(n.get("_id") or "")
        if nid:
            nach_id[nid] = name
    return nach_vlan, nach_id


def netz_aus_client(c, nach_vlan, nach_id):
    """(netz, vlan) - leer heisst 'keine Angabe', nicht 0.

    : GEMESSEN - fehlt `vlan` in der Antwort, bleibt das Feld LEER.

    Eine 0 waere die Aussage "VLAN 0", und die stimmt nicht.
    """
    vlan = c.get("vlan")
    vlan_zahl = None
    if vlan not in (None, "", []):
        try:
            vlan_zahl = int(vlan)
        except (TypeError, ValueError):
            vlan_zahl = None
    name = ""
    if vlan_zahl is not None and vlan_zahl in nach_vlan:
        name = nach_vlan[vlan_zahl]
    if not name:
        nid = str(c.get("network_id") or "")
        if nid and nid in nach_id:
            name = nach_id[nid]
    return name, vlan_zahl


def name_aus_client(c):
    """: name (Alias) -> hostname (DHCP) -> keiner.


    : die QUELLE kommt mit - der Alias ist Rang 0, der DHCP-Name

    Rang 4. Ohne die Unterscheidung konnte `_besserer_name()` nicht
    entscheiden, welcher der beiden gewinnt.
    Rueckgabe: (name, quelle) mit quelle aus ("unifi:name",
    "unifi:hostname"). Leer heisst: kein Name.
    """
    for feld, quelle in (("name", "unifi:name"),
                         ("hostname", "unifi:hostname")):
        v = str(c.get(feld) or "").strip()
        if v:
            return v, quelle
    return "", ""


def _ohne_leer(doc):
    """: fehlt ein Wert, bleibt das Feld WEG - nicht 0, nicht "unbekannt"."""

    return {k: v for k, v in doc.items() if v not in (None, "", [], {})}


def anreichern(client, eintraege, schreiben=True, netze=None,
               anlegen=True):
    """Vorhandene Assets anreichern - und fehlende anlegen.


    hatte "nie anlegen" als Regel: die API reichert an, das Inventar

    kommt aus Syslog, DNS und Flows. GEMESSEN bei Andreas: UniFi ist die
    EINZIGE Quelle, 203 Clients, 183 Umbenennungen - und `ndr-assets` blieb
    bei einem Dokument, weil es nichts anzureichern gab. Wer nur den
    Controller hat, sah ein leeres Inventar.

    Angelegt wird deshalb nur, was nach einem Geraet im eigenen Netz
    aussieht: private Adresse, im Subnetz des Standorts, nicht der
    Controller selbst. Alles andere bleibt draussen.

    : nicht mehr nur der Name. Dazu Netz/VLAN (aus rest/networkconf),

    Hersteller (oui) und zuletzt_aktiv (aus last_seen). Was die Antwort
    nicht hergibt, bleibt weg.

    Rueckgabe: {"getroffen", "umbenannt", "ergaenzt"}.
    """
    from geraete import _besserer_name
    nach_vlan, nach_id = netz_karte(netze or [])
    cidrs = netze_cidr(netze)
    z = {"getroffen": 0, "umbenannt": 0, "ergaenzt": 0, "angelegt": 0}
    for c in eintraege:
        mac = str(c.get("mac") or "").strip().lower()
        ip = str(c.get("ip") or "").strip()
        name, name_quelle = name_aus_client(c)
        treffer = []
        if mac:
            r = client.search(index=INDEX, body={
                "size": 5, "query": {"term": {"mac": mac}}})
            treffer = r.get("hits", {}).get("hits", [])
        if not treffer and ip:
            r = client.search(index=INDEX, body={
                "size": 5, "query": {"term": {"ip": ip}}})
            treffer = r.get("hits", {}).get("hits", [])
        if not treffer:
            # anlegen, wenn es ein Geraet im eigenen Netz ist.

            if not (anlegen and schreiben):
                continue
            if not ip or not _privat(ip) or not _im_netz(ip, cidrs):
                continue
            netz, vlan = netz_aus_client(c, nach_vlan, nach_id)
            oui = str(c.get("oui") or "").strip()
            zuletzt = c.get("last_seen")
            zuletzt_aktiv = None
            if zuletzt not in (None, "", 0):
                try:
                    from datetime import datetime, timezone
                    zuletzt_aktiv = datetime.fromtimestamp(
                        int(zuletzt), timezone.utc).isoformat()
                except (TypeError, ValueError, OSError):
                    zuletzt_aktiv = None
            kennung = mac or ip
            from datetime import datetime, timezone
            _jetzt = datetime.now(timezone.utc).isoformat()
            doc = _ohne_leer({
                "asset_key": kennung, "ip": ip, "mac": mac,
                "hostname": name or "",
                "hostname_quelle": name_quelle if name else "",
                "netz": netz, "vlan": vlan, "oui": oui,
                "zuletzt_aktiv": zuletzt_aktiv,
                # wer ein Asset anlegt, setzt first_seen (einmal)

                # und last_seen - sonst fehlt der Glocke das Datum.
                "first_seen": _jetzt, "last_seen": _jetzt,
                "updated_at": _jetzt,
                "sources": ["unifi"],
                "quelle": "unifi"})
            try:
                client.index(index=INDEX, id=kennung, body=doc, refresh=False)
                z["angelegt"] += 1
            except Exception as e:
                print("[unifi] anlegen %s: %s" % (kennung, str(e)[:70]),
                      flush=True)
            continue
        z["getroffen"] += 1

        # was die Antwort zusaetzlich hergibt.

        netz, vlan = netz_aus_client(c, nach_vlan, nach_id)
        oui = str(c.get("oui") or "").strip()
        zuletzt = c.get("last_seen")
        zuletzt_aktiv = None
        if zuletzt not in (None, "", 0):
            try:
                from datetime import datetime, timezone
                zuletzt_aktiv = datetime.fromtimestamp(
                    int(zuletzt), timezone.utc).isoformat()
            except (TypeError, ValueError, OSError):
                zuletzt_aktiv = None

        for h in treffer:
            alt = h.get("_source") or {}
            doc = {}
            neu_name, neu_q = _besserer_name(alt.get("hostname"),
                                             alt.get("hostname_quelle"),
                                             name, name_quelle)
            if neu_name and neu_name != alt.get("hostname"):
                doc["hostname"] = neu_name
                doc["hostname_quelle"] = neu_q
                z["umbenannt"] += 1
            if netz and alt.get("netz") != netz:
                doc["netz"] = netz
                z["ergaenzt"] += 1
            if vlan is not None and alt.get("vlan") != vlan:
                doc["vlan"] = vlan
                z["ergaenzt"] += 1
            if oui and alt.get("oui") != oui:
                doc["oui"] = oui
                z["ergaenzt"] += 1
            if zuletzt_aktiv and alt.get("zuletzt_aktiv") != zuletzt_aktiv:
                doc["zuletzt_aktiv"] = zuletzt_aktiv
                z["ergaenzt"] += 1
            # Die Adresse nachtragen: Proxmox kennt bei DHCP-Gaesten keine
            # IP, der Controller schon. Ohne ip gibt es keine Bruecke von
            # der MAC zum Flow-Asset, das auf der Adresse sitzt.
            if ip and _privat(ip):
                alt_ip = str(alt.get("ip") or "").strip()
                if alt_ip != ip:
                    doc["ip"] = ip
                    if alt_ip:
                        ia = set(alt.get("ip_alt") or [])
                        ia.add(alt_ip)
                        ia.discard(ip)
                        doc["ip_alt"] = sorted(ia)
                    z["ergaenzt"] += 1
            if not doc:
                continue
            if not schreiben:
                continue
            try:
                client.update(index=INDEX, id=h["_id"], body={"doc": doc})
            except Exception as e:
                print("[unifi] %s: %s" % (h["_id"], str(e)[:70]), flush=True)
    return z


# eigene Ablage fuer die Netzgeraete - sie sind selbst Angriffsflaeche

# und gehoeren in die Schwachstellenbewertung, nicht in den Client-Bestand.
NETZGERAETE = os.getenv("NETZGERAETE_INDEX", "ndr-netzgeraete")


def geraete_schreiben(client, geraete, schreiben=True):
    """stat/device -> ndr-netzgeraete. Je Geraet eine Zeile, Schluessel MAC.

    : GEMESSEN - Modell und Firmware standen nirgends. Ein UAP mit

    8.8.14 ist eine Aussage ueber die Angriffsflaeche; ohne Index sieht
    sie niemand.
    """
    wenn_weg = ("_id", "mac", "model", "version", "serial", "name",
                "type", "site_id", "adopted", "state")
    z = {"zeilen": 0, "fehler": 0}
    for g in geraete or []:
        mac = str(g.get("mac") or "").strip().lower()
        if not mac:
            # Ohne MAC keine Kennung - nicht raten.
            continue
        doc = {
            "mac": mac,
            "name": str(g.get("name") or "").strip(),
            "model": str(g.get("model") or "").strip(),
            "version": str(g.get("version") or "").strip(),
            "serial": str(g.get("serial") or "").strip(),
            "type": str(g.get("type") or "").strip(),
            "state": str(g.get("state") or "").strip(),
            "adopted": bool(g.get("adopted")),
        }
        if g.get("last_seen") not in (None, "", 0):
            try:
                from datetime import datetime, timezone
                doc["zuletzt_gesehen"] = datetime.fromtimestamp(
                    int(g["last_seen"]), timezone.utc).isoformat()
            except (TypeError, ValueError, OSError):
                pass
        doc = _ohne_leer(doc)
        if not schreiben:
            z["zeilen"] += 1
            continue
        try:
            client.index(index=NETZGERAETE, id=mac, body=doc, refresh=True)
            z["zeilen"] += 1
        except Exception as e:
            print("[unifi] geraet %s: %s" % (mac, str(e)[:70]), flush=True)
            z["fehler"] += 1
    return z


def alle_clients(ct):
    """: stat/sta (jetzt aktiv) UND rest/user (bekannt).


    GEMESSEN - nur `stat/sta` liefert die GERADE sichtbaren Clients. Ein
    Geraet, das zwei Tage aus ist, verschwand damit aus der Liste, obwohl
    der Controller es kennt: `rest/user` hatte 176 Clients, davon 87 aktiv.

    Verschmolzen wird ueber die MAC; `stat/sta` gewinnt (es traegt die
    aktuellen Werte wie vlan, oui, last_seen).
    """
    aktiv = ct.clients() or []
    bekannt = ct.benutzer() or []
    aus = {}
    for c in bekannt:
        mac = str(c.get("mac") or "").strip().lower()
        if mac:
            aus[mac] = dict(c)
    for c in aktiv:
        mac = str(c.get("mac") or "").strip().lower()
        if not mac:
            continue
        d = dict(aus.get(mac) or {})
        d.update({k: v for k, v in c.items() if v not in (None, "", [])})
        aus[mac] = d
    return list(aus.values())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--probe", action="store_true",
                   help="Zugang und Clients pruefen, nichts schreiben")
    a = p.parse_args(argv)

    url, user, pw, site = _zugang()
    ct = Controller(url, user, pw, site)
    # erst anmelden, dann beide Quellen.

    if not ct.anmelden():
        print(f"[unifi] {ct.fehler}", flush=True)
        return 1
    eintraege = alle_clients(ct)
    if ct.fehler:
        print(f"[unifi] {ct.fehler}", flush=True)
        if "--json" in (argv or []):
            pass
        return 1
    mit_namen = sum(1 for c in eintraege if name_aus_client(c)[0])
    print(f"[unifi] {len(eintraege)} Clients, davon {mit_namen} mit Namen "
          f"(Modus {ct.modus or '?'}, Site {site})", flush=True)
    if _zustand["zertifikat"]:
        print("[unifi] Zertifikat nicht geprueft (selbstsigniert)", flush=True)
    if a.probe:
        return 0
    if OpenSearch is None:
        print("[unifi] opensearch-py fehlt", flush=True)
        return 2
    c = OpenSearch(hosts=[{"host": os.getenv("OS_HOST", "127.0.0.1"),
                           "port": int(os.getenv("OS_PORT", "9200"))}],
                   use_ssl=False, verify_certs=False, timeout=30)
    # Netze zuerst - daraus kommt netz/vlan je Asset.

    netze = ct.netze()
    if not netze:
        print("[unifi] Netze nicht lesbar - netz/vlan bleiben leer",
              flush=True)
    z = anreichern(c, eintraege, netze=netze)
    print(f"[unifi] {z['getroffen']} Asset(s) gefunden, "
          f"{z['umbenannt']} umbenannt, {z['ergaenzt']} ergaenzt", flush=True)

    # Netzgeraete in einen eigenen Index - eigene Angriffsflaeche.

    geraete = ct.geraete()
    g = geraete_schreiben(c, geraete)
    print(f"[unifi] {len(geraete)} Netzgeraet(e), {g['zeilen']} geschrieben, "
          f"{g['fehler']} abgelehnt", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
