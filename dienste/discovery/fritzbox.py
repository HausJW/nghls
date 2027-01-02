# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Die Fritzbox als Quelle - Router und Bridge.


PRODUKTREGEL: Der Collector muss bei jedem laufen, der eine Fritzbox hat.
Die meisten betreiben sie als Router - dann ist sie die interessanteste
Quelle im Netz. Unser Labor ist der Sonderfall (Bridge), nicht der Massstab.

ZWEI BETRIEBSARTEN, EINE QUELLE:
    Router  WANIPPConnection/PPPoE, Geräte mit IP, Portfreigaben
    Bridge  kein WAN-Dienst (500), Geräte teils ohne IP, keine Freigaben

Deshalb: ERKENNUNG statt Annahme. `DeviceInfo#GetInfo` sagt Modell und
Firmware; dann wird getestet, welcher WAN-Dienst antwortet.

PROTOKOLL (am 22.11. gegen 192.0.2.254 gemessen):
    POST http://<box>:49000/upnp/control/<service>
    HTTP Digest, SOAPAction: urn:dslforum-org:service:<Service>:1#<Aktion>

WAS OHNE ANMELDUNG GEHT (gemessen):
    Hosts#GetHostNumberOfEntries          200, 16 Geräte
    Hosts#GetGenericHostEntry             200: MAC, Name, NewActive, teils IP
    DeviceInfo#GetInfo                    401 - braucht Anmeldung
    WANCommonInterfaceConfig              500 (Bridge)

NUR LESEN. Keine Set*-Aktion, keine Konfiguration an der Box.
"""
import os
import re
import urllib.error
import urllib.request

STANDARD_URL = "http://192.0.2.1:49000"
TIMEOUT = 12

# Dienste, die wir brauchen
DIENSTE = {
    "deviceinfo": ("DeviceInfo", "GetInfo"),
    "hosts_anzahl": ("Hosts", "GetHostNumberOfEntries"),
    "hosts_eintrag": ("Hosts", "GetGenericHostEntry"),
    "link": ("WANCommonInterfaceConfig", "GetCommonLinkProperties"),
    "ppp_info": ("WANPPPConnection", "GetInfo"),
    "ppp_status": ("WANPPPConnection", "GetStatusInfo"),
    "ip_extern": ("WANIPConnection", "GetExternalIPAddress"),
    "ip_status": ("WANIPConnection", "GetStatusInfo"),
    "mapping_anzahl": ("WANIPConnection", "GetPortMappingNumberOfEntries"),
    "mapping": ("WANIPConnection", "GetGenericPortMappingEntry"),
    "wlan": ("WLANConfiguration{n}", "GetInfo"),
}


def _feld(text, name):
    """Ein XML-Feld aus der SOAP-Antwort. None, wenn es fehlt."""
    m = re.search(rf"<{name}[^>]*>([^<]*)</{name}>", text or "")
    return m.group(1) if m else None


def _hat_port(url):
    """Hat diese URL einen eigenen Port? IPv6 in [..] beachten."""
    rest = url.split("://", 1)[-1]
    # Pfad abschneiden
    rest = rest.split("/", 1)[0]
    if rest.startswith("["):
        # [::1]:49000
        i = rest.find("]")
        return i >= 0 and rest[i + 1:i + 2] == ":"
    return rest.count(":") == 1 and rest.rsplit(":", 1)[-1].isdigit()


class Fritzbox:
    """Ein Client. Haelt Modus und Anmeldestand, damit nicht jede Runde
    dieselbe Frage stellt."""

    def __init__(self, url=None, user=None, passwort=None):
        # GEMESSEN - `http://10.0.50.254` ohne Port landete auf

        # Port 80 (Weboberflaeche). TR-064 lauscht auf 49000; jeder
        # SOAP-Aufruf bekam dort 404 mit einer HTML-Seite.
        #     ohne Port   -> Modus unbekannt, 0 Hosts
        #     :49000      -> Modus bridge, 14 Hosts
        # Die Oberflaeche uebersetzte das in "Repeater- oder
        # Client-Modus" - beides falsch.
        #
        # Jetzt: fehlt der Port, wird 49000 angenommen. Ein ausdruecklich
        # genannter Port bleibt.
        roh = str(url or os.getenv("FRITZBOX_URL") or STANDARD_URL).strip().rstrip("/")
        if roh and "://" in roh and not _hat_port(roh):
            roh = roh + ":49000"
        self.url = roh
        self.user = str(user or os.getenv("FRITZBOX_USER") or "")
        self.passwort = str(passwort or os.getenv("FRITZBOX_PASS") or "")
        self.modus = None        # "router" | "bridge" | None
        self.modell = None
        self.firmware = None
        self.letzter_fehler = None
        self.angemeldet = False

    # ------------------------------------------------------------- SOAP
    def ruf(self, service, aktion, argumente=None, mit_anmeldung=False,
            index=None):
        """Ein SOAP-Aufruf. Gibt (code, text) zurueck, wirft nie.

        `index` setzt {n} im Dienstnamen (WLANConfiguration1..3).
        """
        svc = service.format(n=index) if index is not None else service
        innen = "".join(f"<{k}>{v}</{k}>" for k, v in (argumente or {}).items())
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
            'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
            f'<s:Body><u:{aktion} xmlns:u="urn:dslforum-org:service:{svc}:1">'
            f'{innen}</u:{aktion}></s:Body></s:Envelope>').encode("utf-8")

        req = urllib.request.Request(
            f"{self.url}/upnp/control/{svc.lower()}", data=body, method="POST",
            headers={"Content-Type": 'text/xml; charset="utf-8"',
                     "SOAPAction":
                         f'"urn:dslforum-org:service:{svc}:1#{aktion}"'})
        if mit_anmeldung and self.user:
            # HTTP Digest: urllib kann das über einen Passwort-Manager.
            mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            mgr.add_password(None, self.url, self.user, self.passwort)
            op = urllib.request.build_opener(
                urllib.request.HTTPDigestAuthHandler(mgr))
        else:
            op = urllib.request.build_opener()

        try:
            with op.open(req, timeout=TIMEOUT) as r:
                return r.status, r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            text = ""
            try:
                text = e.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            if e.code == 401:
                self.angemeldet = False
            return e.code, text
        except Exception as e:
            self.letzter_fehler = str(e)[:80]
            return 0, ""

    # ------------------------------------------------------- Erkennung
    def erkenne(self):
        """Modell, Firmware und Modus. Einmal beim Start, dann gemerkt.

        Reihenfolge wie im Auftrag: DeviceInfo, dann WANPPPConnection,
        dann WANIPConnection. Was 200 liefert, ist der WAN-Dienst.
        Beides 500 -> Bridge.
        """
        code, text = self.ruf("DeviceInfo", "GetInfo", mit_anmeldung=True)
        if code == 200:
            self.modell = _feld(text, "NewModelName") or "FRITZ!Box"
            self.firmware = _feld(text, "NewSoftwareVersion")
            self.angemeldet = True
        elif code == 401:
            self.letzter_fehler = "Anmeldung abgelehnt"
        elif code in (404, 411) or (text and "<!DOCTYPE" in text[:200].upper()):
            # GEMESSEN - eine Antwort von der WEBOBERFLAECHE (HTML,

            # 404, 411) heisst "hier ist kein TR-064", nicht "Modus
            # unbekannt". Die Oberflaeche uebersetzte das in
            # "Repeater- oder Client-Modus" - beides falsch, TR-064 war
            # freigegeben und lauschte nur auf einem anderen Port.
            self.letzter_fehler = (
                "Antwort kam von der Weboberflaeche - TR-064 laeuft auf "
                "Port 49000. Adresse ohne Port wird dorthin gerichtet.")
            self._hat_html = True
        else:
            self._hat_html = False

        # WAN-Dienst testen. Ohne Anmeldung geht das oft nicht - dann
        # bleibt der Modus "unbekannt" und wir sagen das.
        c_ppp, _ = self.ruf("WANPPPConnection", "GetInfo",
                            mit_anmeldung=True)
        if c_ppp == 200:
            self.modus = "router"
            return self.modus
        c_ip, _ = self.ruf("WANIPConnection", "GetExternalIPAddress",
                           mit_anmeldung=True)
        if c_ip == 200:
            self.modus = "router"
            return self.modus
        if c_ppp == 500 and c_ip == 500:
            # Beide 500: Bridge. Kein Fehler - eine Betriebsart.
            self.modus = "bridge"
            return self.modus
        self.modus = "unbekannt"
        return self.modus

    def modus_text(self):
        """Eine Zeile fuers Log."""
        teile = [self.modell or "FRITZ!Box"]
        if self.firmware:
            teile.append(f"Release {self.firmware}")
        m = {"router": "Router (PPPoE)", "bridge": "Bridge",
             "unbekannt": "Modus unbekannt"}.get(self.modus or "", "?")
        return ", ".join(teile) + f" - Modus: {m}"

    def status(self):
        """'ok' | 'anmeldung abgelehnt' | 'kein Zugang' | 'weg'."""
        if not self.url:
            return "kein Zugang gesetzt"
        if self.letzter_fehler == "Anmeldung abgelehnt" or not self.angemeldet:
            return "anmeldung abgelehnt"
        return "ok"

    # --------------------------------------------------------- Geraete
    def netze(self):
        """Eigene Netze der FRITZ!Box als CIDR-Liste.

        LANHostConfigManagement:GetIPInterfaceEntry (IP + Maske). Aeltere
        Boxen kennen nur GetSubnetMask; dann wird die Adresse der Box
        herself zur Netzbildung genutzt.
        """
        import ipaddress
        from urllib.parse import urlparse
        aus = []

        def _c(ip, maske):
            ip = str(ip or "").strip()
            maske = str(maske or "").strip()
            if not ip or not maske:
                return
            try:
                if "/" in ip:
                    netz = ipaddress.ip_network(ip, strict=False)
                elif maske.isdigit():
                    netz = ipaddress.ip_network(f"{ip}/{maske}", strict=False)
                else:
                    netz = ipaddress.ip_network(f"{ip}/{maske}", strict=False)
                if str(netz) not in aus:
                    aus.append(str(netz))
            except ValueError:
                pass

        c, t = self.ruf("LANHostConfigManagement",
                        "GetIPInterfaceNumberOfEntries", mit_anmeldung=True)
        if c != 200:
            c, t = self.ruf("LANHostConfigManagement",
                            "GetIPInterfaceNumberOfEntries",
                            mit_anmeldung=False)
        if c == 200:
            try:
                n = int(_feld(t, "NewIPInterfaceNumberOfEntries") or 0)
            except ValueError:
                n = 0
            for i in range(min(n, 32)):
                ci, ti = self.ruf(
                    "LANHostConfigManagement", "GetIPInterfaceEntry",
                    {"NewIPInterfaceIndex": i}, mit_anmeldung=True)
                if ci == 200:
                    _c(_feld(ti, "NewIPInterfaceIPAddress"),
                       _feld(ti, "NewIPInterfaceSubnetMask"))
        if not aus:
            c, t = self.ruf("LANHostConfigManagement", "GetSubnetMask",
                            mit_anmeldung=True)
            if c != 200:
                c, t = self.ruf("LANHostConfigManagement", "GetSubnetMask",
                                mit_anmeldung=False)
            if c == 200:
                host = urlparse(self.url).hostname or ""
                try:
                    ipaddress.ip_address(host)
                    _c(host, _feld(t, "NewSubnetMask"))
                except ValueError:
                    pass
        return aus

    def hosts(self):
        """[(mac, ip, aktiv, name)] - die Geraeteliste.

        Ohne Anmeldung verfuegbar (gemessen 200). Nur Geräte mit MAC.
        """
        code, text = self.ruf("Hosts", "GetHostNumberOfEntries")
        if code != 200:
            return []
        try:
            anzahl = int(_feld(text, "NewHostNumberOfEntries") or 0)
        except ValueError:
            return []
        aus = []
        for i in range(min(anzahl, 200)):
            c, t = self.ruf("Hosts", "GetGenericHostEntry",
                            {"NewIndex": i})
            if c != 200:
                continue
            mac = _feld(t, "NewMACAddress")
            if not mac:
                continue
            aus.append((
                mac.strip().lower(),
                (_feld(t, "NewIPAddress") or "").strip() or None,
                str(_feld(t, "NewActive") or "0") in ("1", "true", "True"),
                (_feld(t, "NewHostName") or "").strip() or None,
            ))
        return aus

    # --------------------------------------------------- Leitungszustand
    def link(self):
        """{status, typ, up_stream, down_stream} oder None."""
        code, text = self.ruf("WANCommonInterfaceConfig",
                              "GetCommonLinkProperties", mit_anmeldung=True)
        if code != 200:
            return None
        return {
            "status": _feld(text, "NewPhysicalLinkStatus"),
            "typ": _feld(text, "NewWANAccessType"),
            "up_stream": _feld(text, "NewLayer1UpstreamMaxBitRate"),
            "down_stream": _feld(text, "NewLayer1DownstreamMaxBitRate"),
        }

    def wan_status(self):
        """Nur im Router-Modus: Status, Uptime, letzter Fehler."""
        if self.modus != "router":
            return None
        code, text = self.ruf("WANPPPConnection", "GetStatusInfo",
                              mit_anmeldung=True)
        if code != 200:
            code, text = self.ruf("WANIPConnection", "GetStatusInfo",
                                  mit_anmeldung=True)
        if code != 200:
            return None
        return {
            "status": _feld(text, "NewConnectionStatus"),
            "uptime": _feld(text, "NewUptime"),
            "letzter_fehler": _feld(text, "NewLastConnectionError"),
        }

    def wan_ip(self):
        """Die externe Adresse. Nur Router-Modus."""
        if self.modus != "router":
            return None
        code, text = self.ruf("WANIPConnection", "GetExternalIPAddress",
                              mit_anmeldung=True)
        if code != 200:
            return None
        ip = _feld(text, "NewExternalIPAddress")
        if not ip or ip in ("0.0.0.0", ""):
            return None
        return ip

    # -------------------------------------------------- Portfreigaben
    def portfreigaben(self):
        """[{extern_port, intern_ip, intern_port, protokoll, beschreibung,
             aktiv}] - nur Router-Modus, sonst []."""
        if self.modus != "router":
            return []
        code, text = self.ruf("WANIPConnection",
                              "GetPortMappingNumberOfEntries",
                              mit_anmeldung=True)
        if code != 200:
            return []
        try:
            anzahl = int(_feld(text, "NewPortMappingNumberOfEntries") or 0)
        except ValueError:
            return []
        aus = []
        for i in range(min(anzahl, 100)):
            c, t = self.ruf("WANIPConnection", "GetGenericPortMappingEntry",
                            {"NewPortMappingIndex": i}, mit_anmeldung=True)
            if c != 200:
                continue
            aus.append({
                "extern_port": _feld(t, "NewExternalPort"),
                "intern_ip": _feld(t, "NewInternalClient"),
                "intern_port": _feld(t, "NewInternalPort"),
                "protokoll": _feld(t, "NewProtocol"),
                "beschreibung": _feld(t, "NewPortMappingDescription"),
                "aktiv": str(_feld(t, "NewEnabled") or "0") in ("1", "true"),
            })
        return aus

    # ----------------------------------------------------------- WLAN
    def wlan(self):
        """[{nr, an, ssid, clients}] - was die Box sagt. Leer, wenn aus."""
        aus = []
        for i in (1, 2, 3):
            c, t = self.ruf("WLANConfiguration{n}", "GetInfo", index=i,
                            mit_anmeldung=True)
            if c != 200:
                continue
            an = str(_feld(t, "NewEnable") or "0") in ("1", "true")
            aus.append({
                "nr": i,
                "an": an,
                "ssid": _feld(t, "NewSSID"),
                "clients": _feld(t, "NewAssociatedDeviceNumberOfEntries"),
            })
        return aus


def im_prefix(ip, cidr):
    """: mehrere Bereiche durch Komma getrennt."""

    if not ip or not cidr:
        return False
    if "," in str(cidr):
        return any(im_prefix(ip, t.strip()) for t in str(cidr).split(","))

    """Liegt die IP im eigenen LAN-Prefix? Kein ipaddress-Modul noetig."""
    if not ip or not cidr or "/" not in cidr:
        return False
    netz, bits = cidr.split("/", 1)
    try:
        bits = int(bits)
        a = [int(x) for x in ip.split(".")]
        b = [int(x) for x in netz.split(".")]
    except ValueError:
        return False
    if len(a) != 4 or len(b) != 4:
        return False
    if any(x < 0 or x > 255 for x in a + b):
        return False
    if bits <= 0:
        return True
    if bits > 32:
        return False
    maske = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    ia = (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]
    ib = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    return (ia & maske) == (ib & maske)
