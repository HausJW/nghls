# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Aufnahmeregel - UDM entscheidet, AdGuard ergaenzt.


DIE REGEL (20.11.):
  "UDM ist die Quelle der Wahrheit. Und wenn es dann in AdGuard eine
   DNS-Abfrage aktiv gibt, dann darf das Asset hier auftauchen. Und dann
   muss geprueft werden, ob es zu einem das schon da ist passt - wenn ja
   wird es zusammengefuehrt."

DIE PRUEFKETTE:
  1. UniFi-Client?              -> Asset anlegen/aktualisieren
  2. AdGuard mit AKTIVER Query? -> weiter zu 3
     sonst                      -> KEIN neues Asset
  3. Passt es zu einem bestehenden (gleiche MAC)? -> zusammenfuehren

WAS "AKTIV" HEISST: eine DNS-Abfrage in den letzten 7 Tagen. Nicht: der
Name steht in AdGuards `named`-Liste. Ein handgepflegter Name ohne
Abfrage ist kein Geraet - er hat keine MAC und fragt nichts.

WARUM DAS DER FIX IST: 30 Eintraege im Bestand kommen nur aus einem
AdGuard-Namen. Keine MAC, keine Query. Sie werden bei jedem Lauf neu
angelegt - fuer immer. `K0VDC01` ist seit einem Jahr weg und stand
trotzdem als Asset drin.
"""
import ipaddress
import os
import re
from datetime import datetime, timedelta, timezone

# Wie lange eine DNS-Abfrage "aktiv" macht.
AKTIV_TAGE = int(os.environ.get("ASSET_AKTIV_TAGE", "7"))

_IP = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _zeit(wert):
    """ISO-Zeitstempel oder None. AdGuard liefert Mikrosekunden mit Offset."""
    if not wert:
        return None
    try:
        s = str(wert).replace("Z", "+00:00")
        d = datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except Exception:
        return None


def letzte_abfrage(ag, jetzt=None):
    """{ip: datetime} - die letzte DNS-Abfrage je IP.

    `ag` ist das Ergebnis von fetch_adguard(). Dort liegen die Query-Zeiten
    nicht bei (nur Zaehler), deshalb rechnet das hier aus `ip_zeiten` -
    das legt fetch_adguard an, siehe unten.
    """
    jetzt = jetzt or datetime.now(timezone.utc)
    aus = {}
    for ip, zeiten in (ag.get("ip_zeiten") or {}).items():
        beste = None
        for z in zeiten:
            d = _zeit(z)
            if d and (beste is None or d > beste):
                beste = d
        if beste:
            aus[ip] = beste
    return aus


def hat_aktive_abfrage(ip, ag, jetzt=None):
    """Hat diese IP in den letzten AKTIV_TAGE Tagen DNS gefragt?"""
    jetzt = jetzt or datetime.now(timezone.utc)
    grenze = jetzt - timedelta(days=AKTIV_TAGE)
    letzte = letzte_abfrage(ag, jetzt).get(str(ip))
    if letzte is None:
        # Ohne Zeitangabe: nur die Zaehlung. Ein Zaehler > 0 heisst, es gab
        # im geladenen Fenster (2000 Eintraege) eine Abfrage - das ist
        # strenger als "irgendwann", also vorsichtig.
        return int((ag.get("ip_queries") or {}).get(str(ip), 0)) > 0
    return letzte >= grenze


# GEMESSEN - 29 `fe80::…`-Zeilen standen als eigene Assets in der

# Liste. Das sind keine Geraete, sondern Adressen EINES Geraets: der
# Sammler legte jede gesehene Absenderadresse an, auch link-lokal, obwohl
# daneben dieselbe MAC mit einer echten IPv4 stand. Sie blaehen die Liste
# um 15 % auf und machen die Rollenauswertung kaputt (40 der 54
# "Unbekannt" kamen aus diesen Gruppen).
LINK_LOCAL = ipaddress.ip_network("fe80::/10")


def ist_link_local(ip):
    """: ist diese Adresse link-lokal (fe80::/10)? Sonst False."""

    try:
        a = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    return a.version == 6 and a in LINK_LOCAL


def darf_auftauchen(ip, uni, ag, agent_ips=None, jetzt=None,
                    flow_ips=None, intern=None):
    """(darf, grund) - die ganze Pruefkette bis Schritt 2.

    Schritt 3 (zusammenfuehren) macht der Aufrufer, weil er den Bestand
    kennt, nicht diese Funktion.

    : GEMESSEN - 13.879 Flows in 15 Minuten von der UDM, 0 Assets.

    Eine Adresse, die in `ndr-flow` als Absender auftaucht (also wirklich
    Verkehr erzeugt hat), war in dieser Kette gar nicht vorgesehen - sie
    fiel auf "keine_quelle". Der Collector schreibt Flows, niemand macht
    daraus ein Asset.

    Jetzt ist ein interner Absender mit Verkehr eine Quelle wie jede
    andere: IP, first_seen, Volumen, Rolle unknown. `intern` ist ein
    Praedikat (ip -> bool); ohne es gilt jeder Flow-Absender.
    """
    ip = str(ip or "").strip()
    agent_ips = agent_ips or set()
    flow_ips = flow_ips or set()

    # Link-lokal ist keine Geraeteadresse. Auch wenn UniFi sie

    # kennt: das Geraet traegt eine echte IPv4 oder MAC daneben.
    if ist_link_local(ip):
        return False, "link_local"
    try:
        _a = ipaddress.ip_address(ip)
        if _a.is_unspecified:
            return False, "unspecified"
    except ValueError:
        pass
    _eigene = {
        os.getenv("T124_WAN_IP", "").strip(),
        os.getenv("NGHLS_WAN_IP", "").strip(),
        os.getenv("NGHLS_PUBLIC_IP", "").strip(),
    }
    if ip in _eigene:
        return False, "eigene_wan"

    # 1. UniFi kennt es -> ja. UDM ist die Wahrheit.
    if ip in (uni or {}):
        return True, "unifi"
    if ip in agent_ips:
        return True, "agent"

    # 2. AdGuard mit aktiver Abfrage -> ja
    if hat_aktive_abfrage(ip, ag, jetzt):
        return True, "adguard_aktiv"

    # 3. hat es Verkehr erzeugt? Ein Flow-Absender ist ein Geraet.

    # Nur interne Adressen - eine externe Gegenstelle ist kein Asset.
    if ip in flow_ips:
        if intern is None or intern(ip):
            return True, "flow"
        return False, "flow_extern"

    # Sonst: kein Geraet. Ein Name allein reicht nicht.
    if ip in ((ag or {}).get("named") or {}):
        return False, "nur_name"
    return False, "keine_quelle"


def darf_ohne_adresse(mac, name):
    """: ein Geraet ohne jede Adresse braucht MAC UND Namen.


    GEMESSEN - 11 Zeilen wie "Dream-Machine-Special-Edition" oder
    "PC-Beispiel" standen ohne Adresse in der Liste. Ein Name
    allein ist kein Geraet; eine MAC allein auch nicht.
    """
    return bool(str(mac or "").strip()) and bool(str(name or "").strip())


def finde_bestehendes(ip, mac, bestand):
    """Gibt den asset_key eines bestehenden Assets zurueck, oder None.

    Reihenfolge: MAC gewinnt (die Identitaet), dann die IP.
    `bestand` ist {asset_key: doc}.
    """
    ip = str(ip or "").strip()
    mac = str(mac or "").strip().lower()

    if mac:
        for k, d in (bestand or {}).items():
            if str(d.get("mac") or "").strip().lower() == mac:
                return k
    if ip:
        for k, d in (bestand or {}).items():
            if str(d.get("ip") or "").strip() == ip:
                return k
    return None
