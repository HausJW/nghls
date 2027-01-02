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
_SITZUNGEN = {}
_LOGIN_ZEITEN = []
_ERSTER_403 = None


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


def gemeinsame_sitzung(url, user, passwort, site="default"):
    """Eine Sitzung fuer alle Module im Prozess; bis sie ablaeuft."""
    schluessel = (str(url or ""), str(user or ""), str(site or "default"))
    c = _SITZUNGEN.get(schluessel)
    if c is None:
        c = Controller(url, user, passwort, site)
        _SITZUNGEN[schluessel] = c
    else:
        c.passwort = passwort
    return c


def _login_pro_stunde():
    jetzt = time.time()
    while _LOGIN_ZEITEN and jetzt - _LOGIN_ZEITEN[0] > 3600:
        _LOGIN_ZEITEN.pop(0)
    return len(_LOGIN_ZEITEN)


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
        self.sperre_bis = 0.0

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
        global _ERSTER_403
        if not (self.url and self.user and self.passwort):
            self.fehler = "kein Zugang gesetzt (UNIFI_URL/USER/PASS)"
            return False
        jetzt = time.time()
        if jetzt < self.sperre_bis:
            self.fehler = (f"Anmeldung bis {int(self.sperre_bis - jetzt)} s "
                           f"gesperrt (403/429)")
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
                if r.status_code in (403, 429):
                    if _ERSTER_403 is None:
                        _ERSTER_403 = time.time()
                    self.sperre_bis = time.time() + 300
                    self.fehler = (f"Anmeldung {r.status_code} - "
                                   "5 Minuten warten")
                    print(f"[unifi] Login {r.status_code}: 5 Minuten warten "
                          f"(403 seit {time.strftime('%Y-%m-%d %H:%M', time.localtime(_ERSTER_403))})",
                          flush=True)
                    return False
                if r.ok:
                    self.modus = modus
                    self.url = basis
                    self.token = r.headers.get("X-CSRF-Token") or ""
                    self.angemeldet = True
                    self.fehler = None
                    self.sperre_bis = 0.0
                    _LOGIN_ZEITEN.append(time.time())
                    print(f"[unifi] Anmeldung ok ({_login_pro_stunde()} in 1 h, "
                          f"403 seit "
                          f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(_ERSTER_403)) if _ERSTER_403 else '-'})",
                          flush=True)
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

    def rohe(self, pfad, timeout=40):
        """GET auf die Controller-API, mit derselben Sitzung; (Antwort, Fehler)."""
        if not self.angemeldet:
            if not self.anmelden():
                return None, self.fehler
        kopf = {"X-CSRF-Token": self.token} if self.token else {}
        url = f"{self._basis()}{pfad}"
        try:
            return self.s.get(url, headers=kopf, timeout=timeout), None
        except requests.RequestException as e:
            return None, f"Abfrage {pfad}: {type(e).__name__}"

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


GATEWAY_TYPEN = ("udm", "ugw", "usg", "uxg")


def _gateway_geraet(geraete):
    """Das eine UniFi-Gateway (UDM/UGW/USG/UXG) aus stat/device."""
    treffer = []
    for g in geraete or []:
        typ = str(g.get("type") or "").strip().lower()
        modell = str(g.get("model") or "").strip().lower()
        if typ in GATEWAY_TYPEN or "udm" in modell:
            treffer.append(g)
    if not treffer:
        return None
    for g in treffer:
        if str(g.get("type") or "").strip().lower() == "udm":
            return g
    return treffer[0]


def _ip_sauber(wert):
    try:
        import ipaddress
        return str(ipaddress.ip_address(str(wert).strip()))
    except Exception:
        return ""


def _netz_gateway(n):
    """Gateway-Adresse eines Netzes aus rest/networkconf.

    `ip_subnet` ist die Adresse des Gateways mit Praefix
    (10.0.20.1/32 -> 10.0.20.1), nicht die Netzwerkadresse.
    """
    for feld in ("gateway", "gateway_ip", "ip_subnet", "subnet", "ipSubnet"):
        wert = str((n or {}).get(feld) or "").strip()
        if not wert:
            continue
        if "/" in wert:
            try:
                import ipaddress
                return str(ipaddress.ip_interface(wert).ip)
            except Exception:
                continue
        ip = _ip_sauber(wert)
        if ip:
            return ip
    return ""


def _udm_eigene_adressen(g):
    """Welche Adressen gehoeren wirklich zu diesem Gateway?

    Nur belegte eigene Adressen (ips, Schnittstellentabelle, gemeldete
    Netze, LAN-Ports) duerfen fremde Gateways ausschliessen. Fehlt jeder
    Beleg, ist keine Auswahl moeglich und der Aufrufer nimmt alle Netze.
    """
    if not g:
        return set()
    aus = set()
    if isinstance(g.get("ips"), dict):
        for v in g.get("ips").values():
            ip = _ip_sauber(v)
            if ip:
                aus.add(ip)
    elif isinstance(g.get("ips"), (list, tuple, set)):
        for v in g.get("ips"):
            ip = _ip_sauber(v)
            if ip:
                aus.add(ip)
    for feld in ("reported_networks", "network_table"):
        for eintrag in (g.get(feld) or []):
            if not isinstance(eintrag, dict):
                continue
            for w in (eintrag.get("ip"), eintrag.get("address")):
                if not w:
                    continue
                wert = str(w).strip()
                if "/" in wert:
                    try:
                        import ipaddress
                        ip = str(ipaddress.ip_interface(wert).ip)
                    except Exception:
                        ip = ""
                else:
                    ip = _ip_sauber(wert)
                if ip:
                    aus.add(ip)
    # LAN-Ports tragen oft die Adresse des Gateways; WAN nicht.
    for p in (g.get("port_table") or []):
        if not isinstance(p, dict):
            continue
        if str(p.get("network_name") or "").lower() in ("wan", "wan2"):
            continue
        ip = _ip_sauber(p.get("ip"))
        if ip:
            aus.add(ip)
    if not aus:
        return set()
    for feld in ("ip", "lan_ip"):
        ip = _ip_sauber(g.get(feld))
        if ip:
            aus.add(ip)
    return aus


def gateway_netze(netze, geraete):
    """(Gateway-Geraet, [(gateway_ip, netz), ...]) fuer eigene Netze.

    Ein Netz, dessen Gateway nicht zum UDM-Geraet gehoert (nur VLAN,
    fremder Router), bleibt aussen vor. Hat das Geraet keine Angaben zu
    seinen Adressen, ist keine Auswahl moeglich und alle Gateways zaehlen.
    """
    g = _gateway_geraet(geraete)
    if not g:
        return None, []
    eigene = _udm_eigene_adressen(g)
    aus = []
    gesehen = set()
    for n in netze or []:
        if not isinstance(n, dict):
            continue
        if str(n.get("purpose") or "").strip().lower() == "wan":
            continue
        gw = _netz_gateway(n)
        if not gw or gw in gesehen:
            continue
        if not eigene:
            # Ohne belegte Adressen des UDM ist keine Auswahl moeglich.
            # Frueher wurden hier alle Netze angenommen - ein fremdes
            # Gateway wurde dadurch zum UDM. Jetzt: nichts zuordnen.
            continue
        if gw not in eigene:
            continue
        gesehen.add(gw)
        aus.append((gw, n))
    aus.sort(key=lambda x: x[0])
    return g, aus


ASSET_DOC_FELDER = ["asset_id", "asset_key", "ip", "ip_alt", "ips",
                    "wan_ip", "wan_ips", "wan_ip_oeffentlich",
                    "wan_ip_verlauf", "wan_ip_hinweis", "wan_ip_hinweis_am",
                    "hostname", "hostname_override", "hostname_quelle",
                    "role", "role_override", "mac", "macs", "uuid",
                    "uuid_liste", "vmid", "proxmox_vmid", "agent", "quellen",
                    "sources", "geraetetyp", "archiviert", "archiviert_von",
                    "archiviert_am", "zusammengefuehrt_in"]


def _alle_asset_docs(client, index=INDEX):
    """Alle Asset-Dokumente lesen; None heisst Lesefehler, nicht leer."""
    if client is None:
        return None
    aus = []
    offset = 0
    size = 2000
    while True:
        try:
            r = client.search(index=index, body={
                "size": size, "from": offset, "query": {"match_all": {}},
                "_source": list(ASSET_DOC_FELDER)})
        except Exception as e:
            print("[unifi] Bestand nicht lesbar: %s - Lauf abgebrochen"
                  % str(e)[:100], flush=True)
            return None
        try:
            hits = r.get("hits", {}).get("hits", []) or []
        except Exception:
            return None
        if not isinstance(hits, list):
            return None
        aus.extend(h for h in hits if isinstance(h, dict))
        if len(hits) < size:
            break
        offset += size
        if offset > 200000:
            break
    return aus


def _udm_macs(g):
    """Alle MACs, die nachweislich zur UDM gehoeren (Schnittstellentabelle)."""
    aus = set()
    if not g:
        return aus
    for feld in ("mac",):
        m = str(g.get(feld) or "").strip().lower()
        if m:
            aus.add(m)
    for tab in ("ethernet_table", "network_table", "port_table",
                "interface_table"):
        for eintrag in (g.get(tab) or []):
            if not isinstance(eintrag, dict):
                continue
            for feld in ("mac", "macs"):
                w = eintrag.get(feld)
                if isinstance(w, (list, tuple, set)):
                    aus |= {str(x).strip().lower() for x in w
                            if str(x or "").strip()}
                elif str(w or "").strip():
                    aus.add(str(w).strip().lower())
    return aus


def _ist_platzhalter_ip(wert):
    try:
        import bereinigen as _b
        return _b.ist_platzhalter(wert)
    except Exception:
        return str(wert or "").strip().lower() in ("0.0.0.0", "::")


def _ist_oeffentlich_ip(wert):
    try:
        import ipaddress
        ia = ipaddress.ip_address(str(wert).strip())
        return bool(ia.is_global and not ia.is_private)
    except Exception:
        return False


def _wan_adressen(g, alt=None):
    aus = []
    def nimm(w):
        ip = _ip_sauber(w)
        if ip and ip not in aus:
            aus.append(ip)
    if not g:
        return aus
    lwi = g.get("last_wan_interfaces")
    if isinstance(lwi, dict):
        for v in lwi.values():
            if isinstance(v, dict):
                nimm(v.get("ip"))
    elif isinstance(lwi, (list, tuple)):
        for v in lwi:
            if isinstance(v, dict):
                nimm(v.get("ip"))
    for feld in ("last_wan_ip", "wan_ip"):
        nimm(g.get(feld))
    if _ist_oeffentlich_ip(g.get("ip")):
        nimm(g.get("ip"))
    if alt:
        nimm(alt)
    return aus


def _gateway_einzel_pruefen(h, adressen, udm_macs):
    """Regel 1: darf dieses Einzelgeraet in die UDM hinein?"""
    s = h.get("_source") or {}
    hid = str(h.get("_id") or "")
    werte = [str(s.get(feld) or "").strip() for feld in
             ("ip", "asset_key")]
    if hid:
        werte.append(hid)
    macs = list(kern_alias(s, "mac")) + list(kern_alias(s, "macs"))
    mac_udm = bool(macs) and all(
        str(m).strip().lower() in udm_macs for m in macs)
    addr_ok = any(w and w in adressen for w in werte[:2])
    # Aktuelle Adresse (ip/asset_key) oder eine MAC aus der
    # Schnittstellentabelle der UDM - keine ip_alt/ips.
    if not addr_ok and not mac_udm:
        return False, "aktuelle Adresse ist keine Gateway-Adresse"
    fremd = [m for m in macs if str(m).strip().lower() not in udm_macs]
    if fremd:
        return False, "fremde MAC " + str(fremd[0])
    uuids = list(kern_alias(s, "uuid")) + list(kern_alias(s, "uuid_liste"))
    if uuids:
        return False, "UUID vorhanden"
    quellen = s.get("sources") or []
    if "agent" in quellen or s.get("agent") or (
            isinstance(s.get("quellen"), dict) and s.get("quellen").get("agent")):
        return False, "Agent vorhanden"
    if ("proxmox" in quellen or s.get("vmid") or s.get("proxmox_vmid")
            or str(s.get("geraetetyp") or "").lower() in ("lxc", "qemu", "vm")):
        return False, "Proxmox-Gast"
    return True, ""


def kern_alias(doc, feld):
    wert = (doc or {}).get(feld)
    if isinstance(wert, str):
        return [wert.strip()] if wert.strip() else []
    if isinstance(wert, (list, tuple, set)):
        return [str(w).strip() for w in wert if str(w or "").strip()]
    return []


def _plan_pruefsumme(plan):
    """Pruefsumme genau des angezeigten Plans (Bestätigung gilt nur dafuer).

    Archivieren/Uebersprungen nur nach id sortiert und nur id + ip: die
    Reihenfolge der OpenSearch-Treffer oder ein Name/Grund darf die
    Bestaetigung nicht ungueltig machen.
    """
    import hashlib
    import json
    kern = {k: (plan or {}).get(k) for k in
            ("geraet", "adressen", "ip", "wan_ip", "wan_ips")}
    for k in ("archivieren", "uebersprungen"):
        eintraege = []
        for x in (plan or {}).get(k) or []:
            if not isinstance(x, dict):
                continue
            eintraege.append({"id": str(x.get("id") or ""),
                              "ip": str(x.get("ip") or "")})
        eintraege.sort(key=lambda y: (y["id"], y["ip"]))
        kern[k] = eintraege
    roh = json.dumps(kern, sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"))
    return hashlib.sha256(roh.encode("utf-8")).hexdigest()


def _gateway_plan_speichern(client, plan, bestaetigt=False, erledigt=None):
    if client is None:
        return
    try:
        from datetime import datetime, timezone
        jetzt = datetime.now(timezone.utc).isoformat()
        ps = _plan_pruefsumme(plan)
        alt = gateway_plan_lesen(client) or {}
        done = bool(plan.get("erledigt") if erledigt is None else erledigt)
        doc = {"plan": plan, "pruefsumme": ps, "ts": jetzt,
               "bestaetigt": bool(bestaetigt), "erledigt": done}
        # Ein laufender Lauf darf eine gerade gegebene Bestaetigung nicht
        # ueberschreiben: gleiche Pruefsumme -> Bestaetigung uebernehmen.
        if not done and alt.get("bestaetigt"):
            alt_ps = alt.get("bestaetigt_pruefsumme") or alt.get("pruefsumme")
            if alt_ps == ps:
                doc["bestaetigt"] = True
                doc["bestaetigt_am"] = alt.get("bestaetigt_am")
                doc["bestaetigt_pruefsumme"] = ps
        elif doc.get("bestaetigt") and not alt.get("bestaetigt_am"):
            doc["bestaetigt_pruefsumme"] = ps
        elif doc.get("bestaetigt"):
            doc["bestaetigt_pruefsumme"] = ps
            doc["bestaetigt_am"] = alt.get("bestaetigt_am") or jetzt
        client.index(index="ndr-system", id="unifi_gateway_plan",
                     body=doc, refresh=True)
    except Exception as e:
        print("[unifi] Gateway-Plan nicht gespeichert: %s" % str(e)[:90], flush=True)


def gateway_plan_bestaetigen(client, pruefsumme=None):
    """Oberflaeche: genau den angezeigten Plan bestaetigen."""
    if client is None:
        return False
    try:
        doc = gateway_plan_lesen(client) or {}
        if doc.get("erledigt"):
            return False
        plan = doc.get("plan") or {}
        if not plan.get("archivieren"):
            return False
        ps = _plan_pruefsumme(plan)
        if doc.get("pruefsumme") and doc.get("pruefsumme") != ps:
            return False
        if pruefsumme is not None and str(pruefsumme) != ps:
            return False
        from datetime import datetime, timezone
        doc["bestaetigt"] = True
        doc["bestaetigt_pruefsumme"] = ps
        doc["bestaetigt_am"] = datetime.now(timezone.utc).isoformat()
        client.index(index="ndr-system", id="unifi_gateway_plan", body=doc,
                     refresh=True)
        return True
    except Exception as e:
        print("[unifi] Gateway-Plan bestaetigen: %s" % str(e)[:90], flush=True)
        return False


def gateway_plan_lesen(client):
    if client is None:
        return None
    try:
        r = client.get(index="ndr-system", id="unifi_gateway_plan")
        return r.get("_source") or None
    except Exception:
        return None


def _gateway_bestaetigt(client, plan=None):
    doc = gateway_plan_lesen(client) or {}
    if not doc.get("bestaetigt") or doc.get("erledigt"):
        return False
    if plan is not None:
        ps = _plan_pruefsumme(plan)
        alt_ps = doc.get("bestaetigt_pruefsumme") or doc.get("pruefsumme")
        return alt_ps == ps
    return True


def _mac_praefix(mac):
    return ":".join(str(mac or "").strip().lower().split(":")[:5])


def _name_norm(wert):
    import re
    w = str(wert or "").strip().lower()
    w = w.replace("maschine", "machine")
    return re.sub(r"[^a-z0-9]+", "", w)


def _name_passt(a, b):
    na, nb = _name_norm(a), _name_norm(b)
    if not na or not nb:
        return False
    return na == nb or na in nb or nb in na


def _gateway_vorschlag_pruefen(h, g, udm_macs):
    """Vorschlag nur nach MAC-Praefix und Namen - nie automatisch."""
    s = (h or {}).get("_source") or {}
    if (s.get("uuid") or s.get("uuid_liste") or s.get("uuid_kw")
            or s.get("agent") or s.get("agent_id") or s.get("vmid")
            or s.get("proxmox_vmid")):
        return False
    if "agent" in (s.get("sources") or []) or "proxmox" in (s.get("sources") or []):
        return False
    macs = list(kern_alias(s, "mac")) + list(kern_alias(s, "macs"))
    if not macs:
        return False
    ziel_macs = [str(g.get("mac") or "").strip().lower()] + list(udm_macs or [])
    praefixe = {_mac_praefix(m) for m in ziel_macs if m}
    if not praefixe or not all(_mac_praefix(m) in praefixe for m in macs):
        return False
    zielname = str((g or {}).get("name") or "").strip()
    if not zielname:
        return False
    for feld in ("hostname", "hostname_override", "name"):
        if _name_passt(s.get(feld), zielname):
            return True
    return False


def gateways_zuordnen(client, netze, geraete, schreiben=True, index=INDEX,
                      bestaetigt=False):
    """UDM/Gateway und seine LAN-Gateways als EIN Asset fuehren.

    Regel 1: Hineinfuehren nur, wenn die aktuelle ip/asset_key die
    Gateway-Adresse ist, keine eigene fremde MAC/UUID, kein Agent und kein
    Proxmox-Gast vorliegt - oder die MAC nachweislich zur UDM gehoert.
    Regel 2: Nicht loeschen, sondern archivieren mit zusammengefuehrt_in.
    Regel 3: Hand-Override nur von einem nach Regel 1 zulaessigen Geraet.
    Regel 7: Ohne Bestaetigung nur Trockenlauf; Plan in ndr-system und Log.
    """
    import ipaddress
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    g, paare = gateway_netze(netze, geraete)
    plan = {"geraet": "", "name": "", "adressen": [], "ip": None,
            "wan_ip": None, "wan_ips": [], "einfuehren": [],
            "archivieren": [], "vorschlaege": [],
            "uebersprungen": [], "angelegt": False,
            "geschrieben": False, "wartet": False, "hinweis": "",
            "bestaetigt": bool(bestaetigt)}
    if not g:
        return plan
    mac = str(g.get("mac") or "").strip().lower()
    if not mac:
        return plan
    adressen = {a for a, _n in paare if a}
    if not adressen:
        if not _udm_eigene_adressen(g):
            plan["hinweis"] = ("stat/device liefert keine Adresstabelle - "
                               "keine Netze zugeordnet")
            print("[unifi] Gateway " + mac + ": " + plan["hinweis"], flush=True)
            if schreiben:
                _gateway_plan_speichern(client, plan, bestaetigt=False,
                                        erledigt=False)
        return plan
    lan_ip = _ip_sauber(g.get("lan_ip"))
    if lan_ip not in adressen:
        lan_ip = sorted(adressen)[0]
    name = str(g.get("name") or "").strip()
    plan.update({"geraet": mac, "name": name,
                 "adressen": sorted(adressen), "ip": lan_ip})
    docs = _alle_asset_docs(client, index)
    if docs is None:
        plan["fehler"] = "Bestand nicht lesbar"
        plan["hinweis"] = "Bestand nicht lesbar - Lauf abgebrochen"
        print("[unifi] Gateway " + mac + ": " + plan["hinweis"], flush=True)
        return plan
    ziel = None
    for h in docs:
        s = h.get("_source") or {}
        kennungen = {str(x).strip().lower() for x in
                     (h.get("_id"), s.get("asset_key"), s.get("mac")) if x}
        if mac in kennungen:
            ziel = h
            break
    ziel_src = (ziel or {}).get("_source") or {}
    ziel_id = (ziel or {}).get("_id") or mac
    udm_macs = _udm_macs(g)
    adressen_set = set(adressen)

    einzel = []
    for h in docs:
        if h is ziel or str(h.get("_id") or "") == str(ziel_id):
            continue
        s = h.get("_source") or {}
        if s.get("archiviert") or s.get("archiviert_von") == "gateway":
            continue
        # Aktuelle Adresse oder MAC aus der Schnittstellentabelle der UDM.
        macs_h = list(kern_alias(s, "mac")) + list(kern_alias(s, "macs"))
        mac_udm = bool(macs_h) and all(
            str(m).strip().lower() in udm_macs for m in macs_h)
        ist_vorschlag = False
        if not (str(s.get("ip") or "").strip() in adressen_set
                or str(s.get("asset_key") or "").strip() in adressen_set
                or mac_udm):
            if not _gateway_vorschlag_pruefen(h, g, udm_macs):
                continue
            ist_vorschlag = True
            ok, grund = True, ""
        else:
            ok, grund = _gateway_einzel_pruefen(h, adressen_set, udm_macs)
        if not ok:
            plan["uebersprungen"].append({"id": h.get("_id"),
                                           "ip": s.get("ip") or s.get("asset_key"),
                                           "grund": grund})
            print("[unifi] Gateway %s: Einzelgeraet %s nicht eingefuehrt: %s"
                  % (mac, h.get("_id"), grund), flush=True)
            continue
        einzel.append((h, sorted({str(s.get("ip") or "").strip(),
                                  str(s.get("asset_key") or "").strip()} & adressen_set)))
        eintrag = {"id": h.get("_id"), "ip": s.get("ip") or s.get("asset_key"),
                   "name": s.get("hostname_override") or s.get("hostname")}
        if ist_vorschlag:
            eintrag["vorschlag"] = True
            plan["vorschlaege"].append(dict(eintrag))
            print("[unifi] Gateway %s: Vorschlag %s (%s) - wartet auf Bestaetigung"
                  % (mac, h.get("_id"), eintrag.get("name") or ""), flush=True)
        plan["einfuehren"].append(eintrag)
        plan["archivieren"].append(dict(eintrag, zusammengefuehrt_in=str(ziel_id)))

    alt_ip = str(ziel_src.get("ip") or "").strip()
    alt_wan = str(ziel_src.get("wan_ip") or "").strip()
    alt_ist_oeffentlich = _ist_oeffentlich_ip(alt_ip)
    wan_liste = _wan_adressen(g)
    if not wan_liste:
        wan_liste = _wan_adressen(g, alt_wan or (alt_ip if alt_ist_oeffentlich else None))
    wan_ip = next((x for x in wan_liste if _ist_oeffentlich_ip(x)), "")
    if not wan_ip:
        wan_ip = next((x for x in wan_liste if x), "")
    if wan_ip and wan_ip not in wan_liste:
        wan_liste.insert(0, wan_ip)
    wan_oeffentlich = any(_ist_oeffentlich_ip(x) for x in wan_liste)
    if not wan_ip and alt_ist_oeffentlich:
        wan_ip = alt_ip
    primary = alt_ip if alt_ip in adressen_set else lan_ip
    plan["ip"] = primary
    plan["wan_ip"] = wan_ip or None
    plan["wan_ips"] = sorted({str(x) for x in wan_liste if x})

    # Hand-Overrides: nur Ziel oder ein nach Regel 1 zulaessiges Einzelgeraet.
    host_override = ziel_src.get("hostname_override") or ""
    role_override = ziel_src.get("role_override") or ""
    for h, _t in einzel:
        s = h.get("_source") or {}
        if not host_override and s.get("hostname_override"):
            host_override = s.get("hostname_override")
        if not role_override and s.get("role_override"):
            role_override = s.get("role_override")

    # Verlauf der öffentlichen Adresse: gegen den OFFENEN Eintrag pruefen.
    # discovery.build schreibt wan_ip schon vorher; der alte Wert steht
    # deshalb im offenen Verlauf, nicht in ziel_src["wan_ip"].
    verlauf = [dict(x) for x in (ziel_src.get("wan_ip_verlauf") or [])
               if isinstance(x, dict)]
    offen = [e for e in verlauf if not e.get("bis")]
    offen_ip = str(offen[-1].get("ip") or "").strip() if offen else ""
    hinweis = ""
    geaendert = False
    if wan_ip and offen_ip and offen_ip != wan_ip:
        for e in offen:
            e["bis"] = now
        if not any(str(e.get("ip")) == str(wan_ip) and not e.get("bis")
                   for e in verlauf):
            verlauf.append({"ip": wan_ip, "von": now, "bis": None})
        geaendert = True
    elif wan_ip and not offen_ip and alt_wan and alt_wan != wan_ip:
        if not any(str(e.get("ip")) == str(alt_wan) for e in verlauf):
            verlauf.append({"ip": alt_wan, "bis": now})
        if not any(str(e.get("ip")) == str(wan_ip) and not e.get("bis")
                   for e in verlauf):
            verlauf.append({"ip": wan_ip, "von": now, "bis": None})
        geaendert = True
    elif wan_ip and not any(str(e.get("ip")) == str(wan_ip) and not e.get("bis")
                            for e in verlauf):
        verlauf.append({"ip": wan_ip, "von": now, "bis": None})
    if geaendert:
        hinweis = "Öffentliche IP hat sich geändert"
        plan["hinweis"] = hinweis
    plan["wan_label"] = ("Öffentliche IP" if any(_ist_oeffentlich_ip(x)
                                                for x in wan_liste)
                         else ("WAN-Adresse" if wan_liste else ""))

    # Alten Hinweis nach 7 Tagen entfernen.
    hinweis_weg = False
    if not hinweis and ziel_src.get("wan_ip_hinweis"):
        alt_am = str(ziel_src.get("wan_ip_hinweis_am") or "").strip()
        if alt_am:
            try:
                from datetime import timedelta
                t = datetime.fromisoformat(alt_am.replace("Z", "+00:00"))
                if now_dt := datetime.now(timezone.utc):
                    if now_dt - t > timedelta(days=7):
                        hinweis_weg = True
            except Exception:
                pass
        elif not alt_am:
            hinweis_weg = False

    doc = {}
    if ziel is None:
        plan["angelegt"] = True
        doc = {"asset_key": mac, "mac": mac, "sources": ["unifi"],
               "first_seen": now,
               "geraetetyp": str(g.get("type") or "udm")}
    else:
        doc = {"asset_key": ziel_src.get("asset_key") or mac}
    doc.update({"mac": mac, "ip": primary, "ips": sorted(adressen),
                "geraetetyp": str(g.get("type") or "udm").lower(),
                "archiviert": False})
    if wan_ip:
        doc["wan_ip"] = str(wan_ip)
        doc["wan_ips"] = plan["wan_ips"]
        doc["wan_ip_oeffentlich"] = bool(wan_oeffentlich)
        doc["wan_ip_verlauf"] = verlauf
        if hinweis:
            doc["wan_ip_hinweis"] = hinweis
            doc["wan_ip_hinweis_am"] = now
        elif hinweis_weg:
            doc["wan_ip_hinweis"] = None
            doc["wan_ip_hinweis_am"] = None
    if host_override:
        doc["hostname_override"] = host_override
    elif name:
        doc["hostname"] = name
        doc["hostname_quelle"] = "unifi"
    if role_override:
        doc["role_override"] = role_override
    else:
        doc["role"] = "firewall"

    # Kennungen der zulaessigen Einzelgeraete mitnehmen.
    macs = set(ziel_src.get("macs") or [])
    macs |= {str(m).lower() for m in udm_macs if str(m).lower() != mac}
    uuids = set(ziel_src.get("uuid_liste") or [])
    for h, _t in einzel:
        s = h.get("_source") or {}
        for feld, sammel in (("mac", macs), ("macs", macs),
                             ("uuid", uuids), ("uuid_liste", uuids)):
            wert = s.get(feld)
            if isinstance(wert, str):
                werte = [wert]
            elif isinstance(wert, (list, tuple, set)):
                werte = list(wert)
            else:
                werte = []
            for w in werte:
                w = str(w).strip()
                if not w:
                    continue
                if feld.startswith("mac") and w.lower() in (mac, str(ziel_src.get("mac") or "").lower()):
                    continue
                sammel.add(w)
    if macs:
        doc["macs"] = sorted(x for x in macs if str(x).lower() != mac)
    if uuids:
        doc["uuid_liste"] = sorted(uuids)
    quellen = set(ziel_src.get("sources") or [])
    quellen.add("unifi")
    doc["sources"] = sorted(quellen)
    aenderungen = {}
    if ziel is not None:
        aenderungen = {k: v for k, v in doc.items()
                       if k != "updated_at" and ziel_src.get(k) != v}
    else:
        aenderungen = dict(doc)
    if ziel is not None and not aenderungen:
        plan["unveraendert"] = True
        print("[unifi] Gateway " + mac + ": unveraendert (kein Schreibbedarf)",
              flush=True)
    else:
        doc["updated_at"] = now
    plan["pruefsumme"] = _plan_pruefsumme(plan)
    plan["erledigt"] = False
    # Bestaetigung nur fuer genau diesen Plan (Pruefsumme). Adressen,
    # oeffentliche IP und Verlauf brauchen keine Bestaetigung.
    best = bool(bestaetigt)
    doc_plan = gateway_plan_lesen(client) or {}
    if doc_plan.get("bestaetigt") and not doc_plan.get("erledigt"):
        best = _gateway_bestaetigt(client, plan)
        if bestaetigt and not (doc_plan.get("bestaetigt_pruefsumme")
                               or doc_plan.get("pruefsumme")):
            best = True
    plan["bestaetigt"] = bool(best)
    plan["schreiben"] = bool(schreiben)
    if not schreiben:
        return plan
    if not einzel and not aenderungen:
        plan["erledigt"] = True
        if not doc_plan.get("erledigt") and (doc_plan.get("bestaetigt")
                                             or doc_plan.get("plan")):
            _gateway_plan_speichern(client, plan, bestaetigt=bool(best),
                                    erledigt=True)
        return plan
    try:
        if aenderungen:
            if ziel is None:
                client.index(index=index, id=mac, body=doc, refresh=False)
            else:
                client.update(index=index, id=ziel_id, body={"doc": doc},
                              refresh=False)
        plan["geschrieben"] = True
        if einzel and not best:
            plan["wartet"] = True
            plan["erledigt"] = False
            _gateway_plan_speichern(client, plan, bestaetigt=False,
                                    erledigt=False)
            print("[unifi] Gateway " + mac + ": Trockenlauf, %d Archivierung(en), "
                  "%d uebersprungen - wartet auf Bestaetigung"
                  % (len(plan["archivieren"]), len(plan["uebersprungen"])),
                  flush=True)
            return plan
        # Regel 2: archivieren, nicht loeschen (nur mit Bestaetigung).
        for h, _t in einzel:
            try:
                client.update(index=index, id=h.get("_id"), body={"doc": {
                    "archiviert": True,
                    "archiviert_am": now,
                    "archiviert_von": "gateway",
                    "zusammengefuehrt_in": str(ziel_id),
                    "zusammengefuehrt_am": now,
                }}, refresh=False)
            except Exception as e:
                print("[unifi] Gateway-Einzelgeraet %s nicht archiviert: %s"
                      % (h.get("_id"), str(e)[:80]), flush=True)
        plan["erledigt"] = True
        _gateway_plan_speichern(client, plan, bestaetigt=bool(best), erledigt=True)
    except Exception as e:
        print("[unifi] Gateway %s nicht geschrieben: %s"
              % (mac, str(e)[:90]), flush=True)
        plan["geschrieben"] = False
    return plan


def _rolle_aus_geraet(g):
    typ = str((g or {}).get("type") or "").strip().lower()
    modell = str((g or {}).get("model") or "").strip().lower()
    if typ == "uap" or modell.startswith(("u7", "u6", "u5", "uap")):
        return "accesspoint"
    if typ in ("udm", "usg", "ugw", "uxg") or "udm" in modell:
        return "firewall"
    if typ == "usw":
        return "switch"
    return ""


def anreichern(client, eintraege, schreiben=True, netze=None,
               anlegen=True, geraete=None, bestaetigt=False):
    """Vorhandene Assets anreichern - und fehlende anlegen.

    Erst den GESAMTEN Bestand lesen. Schlaegt eine Suche fehl, ist das
    kein "Geraet unbekannt": der Lauf bricht ab, bevor irgendetwas
    angelegt oder ueberschrieben wird.
    """
    from geraete import _besserer_name
    nach_vlan, nach_id = netz_karte(netze or [])
    cidrs = netze_cidr(netze)
    z = {"getroffen": 0, "umbenannt": 0, "ergaenzt": 0, "angelegt": 0}
    geraete = geraete or []

    # 1. Lesephase: alle Suchanfragen, noch keine Schreiboperation.
    vorab = []
    for c in eintraege:
        mac = str(c.get("mac") or "").strip().lower()
        ip = str(c.get("ip") or "").strip()
        name, name_quelle = name_aus_client(c)
        treffer = []
        try:
            if mac:
                r = client.search(index=INDEX, body={
                    "size": 5, "query": {"term": {"mac": mac}}})
                treffer = r.get("hits", {}).get("hits", [])
            if not treffer and ip:
                r = client.search(index=INDEX, body={
                    "size": 5, "query": {"term": {"ip": ip}}})
                treffer = r.get("hits", {}).get("hits", [])
        except Exception as e:
            print("[unifi] Bestand nicht lesbar: %s - Lauf abgebrochen"
                  % str(e)[:90], flush=True)
            z["fehler"] = "Bestand nicht lesbar"
            return z
        vorab.append((c, mac, ip, name, name_quelle, treffer))

    for c, mac, ip, name, name_quelle, treffer in vorab:
        if not treffer:
            # anlegen, wenn es ein Geraet im eigenen Netz ist.
            if not (anlegen and schreiben):
                continue
            if (not ip or _ist_platzhalter_ip(ip) or not _privat(ip)
                    or not _im_netz(ip, cidrs)):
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
            if str(ip or "").strip() == "0.0.0.0":
                if not mac:
                    continue
                ip = ""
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
                client.index(index=INDEX, id=kennung, body=doc,
                             op_type="create", refresh=False)
                z["angelegt"] += 1
                print("[unifi] %s angelegt (Herkunft: unifi)" % kennung,
                      flush=True)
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
            if not alt.get("role_override"):
                _g = next((x for x in geraete
                           if str(x.get("mac") or "").lower() == mac
                           or (ip and str(x.get("ip") or "") == ip)), None)
                _rolle = _rolle_aus_geraet(_g) if _g else ""
                if _rolle and alt.get("role") != _rolle:
                    doc["role"] = _rolle
                    z["ergaenzt"] += 1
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
            # IP, der Controller schon.
            if ip and _privat(ip) and not _ist_platzhalter_ip(ip):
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
    try:
        z["gateway"] = gateways_zuordnen(client, netze, geraete,
                                         schreiben=schreiben,
                                         bestaetigt=bestaetigt)
    except Exception as e:
        z["gateway"] = {}
        print("[unifi] Gateway-Zuordnung: %s" % str(e)[:90], flush=True)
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
    p.add_argument("--trocken", action="store_true",
                   help="Gateway-Zuordnung nur zeigen, nichts schreiben")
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
    geraete = ct.geraete()
    z = anreichern(c, eintraege, netze=netze, geraete=geraete,
                   schreiben=not a.trocken,
                   bestaetigt=_gateway_bestaetigt(c))
    print(f"[unifi] {z['getroffen']} Asset(s) gefunden, "
          f"{z['umbenannt']} umbenannt, {z['ergaenzt']} ergaenzt", flush=True)
    gw = z.get("gateway") or {}
    if gw.get("geraet"):
        print("[unifi] Gateway %s: %s Adresse(n) %s, Einzelgeraete %d%s" % (
            gw.get("geraet"), len(gw.get("adressen") or []),
            ", ".join(gw.get("adressen") or []),
            len(gw.get("einfuehren") or []),
            " (Trockenlauf)" if a.trocken else ""), flush=True)

    # Netzgeraete in einen eigenen Index - eigene Angriffsflaeche.

    g = geraete_schreiben(c, geraete)
    print(f"[unifi] {len(geraete)} Netzgeraet(e), {g['zeilen']} geschrieben, "
          f"{g['fehler']} abgelehnt", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
