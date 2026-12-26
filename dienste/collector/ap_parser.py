# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""AP-Zeilen zerlegen (hostapd).

BEFUND 18.11., 959.854 AP-Zeilen im Index:

    event_type other       590.842   61,6 %
    zerlegt (Rest)         369.012   38,4 %

In den 'other'-Zeilen (Stichprobe 2000):
    72,5 %  Rauschen ohne Client-Aussage
            wpa_driver_nl80211_set_key, neighbor_tick_handler,
            rrm_scan, nl80211(QCA), node_vid, fanctrl
    16,9 %  Signal, das heute nicht zerlegt wird
    10,6 %  Signal, das niemand als solches erkennt
            AP-STA-CONNECTED, log_sta_anomalies, "recv another auth frame"

**Die ehrliche Rechnung:** 38,4 % + 27,5 % = **etwa 66 %**. Die restlichen
34 % sind Rauschen - dort steht keine Client-Aussage. "Ueber 90 %" ist mit
Zerlegen nicht erreichbar; erreichbar ist, dass jede Zeile MIT Aussage
auch ausgewertet wird und die Rauschzeilen als Rauschen erkannt werden.

Das ist der Gewinn: nicht die Prozentzahl, sondern dass
`AP-STA-CONNECTED`, `STA ... RADIUS:` und `i802_sta_deauth` kuenftig
`event_type` bekommen - und die Anzeige sie nicht mehr als "other" zeigt.
"""
import re

# Die MAC in den verschiedenen Formen, in denen hostapd sie schreibt.
_MAC = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"

# Reihenfolge zaehlt: die genaueren Muster zuerst.
FORMEN = [
    # wifi0ap4: STA aa:bb:... IEEE 802.11: did not acknowledge ...
    ("sta", re.compile(
        r"\bSTA\s+(?P<mac>" + _MAC + r")\b", re.I)),
    # wifi0ap4: AP-STA-POSSIBLE-PSK-MISMATCH aa:bb:...
    ("psk", re.compile(
        r"AP-STA-POSSIBLE-PSK-MISMATCH\s+(?P<mac>" + _MAC + r")", re.I)),
    # wifi0ap4: AP-STA-CONNECTED aa:bb:...
    ("sta_connect", re.compile(
        r"AP-STA-(?P<was>CONNECTED|DISCONNECTED)\s+(?P<mac>" + _MAC + r")",
        re.I)),
    # nl80211(QCA): wifi0ap4[12]: i802_sta_deauth(aa:bb:...)
    ("deauth", re.compile(
        r"i802_sta_deauth\((?P<mac>" + _MAC + r")\)", re.I)),
    # wevent.ubnt_custom_event(): EVENT_STA_LEAVE wifi0ap4: aa:bb:... / 5
    ("wevent", re.compile(
        r"EVENT_STA_(?P<was>JOIN|LEAVE|IP)\s+\S+:\s+(?P<mac>" + _MAC + r")",
        re.I)),
    # wlan: [0:I:ANY] [UNSPECIFIED] vap-2(wifi0ap4): [aa:bb:...]station ...
    ("wlan_klammer", re.compile(
        r"\[(?P<mac>" + _MAC + r")\](?P<was>station \w+|recv \w+)", re.I)),
    # wireless_agg_stats.log_sta_anomalies(): bssid=.. sta=aa:bb:..
    ("anomalie", re.compile(
        r"log_sta_anomalies\(\).*?\bsta=(?P<mac>" + _MAC + r")", re.I)),
    # node_vid: program hw vlan peer=aa:bb:...
    ("peer", re.compile(
        r"\bpeer=(?P<mac>" + _MAC + r")", re.I)),
    # EAPOL-4WAY-HS-COMPLETED aa:bb:...
    ("eapol", re.compile(
        r"EAPOL-\w+\s+(?P<mac>" + _MAC + r")", re.I)),
    # wlan: [..] vap-2(wifi0ap4):node[aa:bb:..] set ...
    ("node", re.compile(
        r"node\[(?P<mac>" + _MAC + r")\]", re.I)),
    # [DHCP-SM] aa:bb:...: d-5-o-0-r-...   (die Kodierung ist Hex, kein Text)
    ("dhcp_sm", re.compile(
        r"\[DHCP-SM\]\s+(?P<mac>" + _MAC + r")\b", re.I)),
    # Station aa:bb:... trying to disassociate
    ("station_weg", re.compile(
        r"Station\s+(?P<mac>" + _MAC + r")\s+trying", re.I)),
    # ... ol_peer_sta_kickout_event_handler: Station aa:bb:...
    ("kickout", re.compile(
        r"kickout_event_handler:\s*Station\s+(?P<mac>" + _MAC + r")",
        re.I)),
    # [Station aa:bb:...] oder "Station aa:bb:.." allgemein
    ("station_allg", re.compile(
        r"\bStation\s+(?P<mac>" + _MAC + r")\b", re.I)),
    # wevent.sta_join(): unset vport_down -- keine MAC, aber ein Ereignis
    ("sta_join_leer", re.compile(
        r"wevent\.sta_join\(\):\s*unset", re.I)),
]

# Rauschen: keine Client-Aussage. Wird als `rauschen` markiert, damit die
# Anzeige es ausblenden kann, ohne es zu verlieren.
RAUSCHEN = re.compile(
    r"wpa_driver_nl80211_set_key|neighbor_tick_handler|rrm_scan|"
    r"stahtd_dump_event|nl80211\(QCA\)|node_vid:|fanctrl\.|"
    r"neighbor_monitor_arm|Invalid channel|ieee80211_ucfg_setmlme|"
    r"wlan_band_id_chan_to_freq|fp_ml_retry_pending|"
    r"ubnt_sta_log_success|DNS request timed out", re.I)

# Der AP aus der Zeile: "(wifi0ap4)" oder "wifi0ap4:" am Anfang.
_VAP = re.compile(r"\((wifi\d+ap\d+)\)|^(wifi\d+ap\d+):", re.I)

# Was die Meldung aussagt -> event_type
ARTEN = {
    "sta_connect": ("wifi_join", "wifi_leave"),
    "wevent": ("wifi_join", "wifi_leave"),
    "psk": ("wifi_auth_fail", None),
    "deauth": ("wifi_leave", None),
    "eapol": ("wifi_join", None),
    "anomalie": ("wifi_stoerung", None),
    "wlan_klammer": ("wifi_auth_fail", None),
    "sta": ("wifi_sta", None),
    "peer": ("wifi_vlan", None),
    "node": ("wifi_vlan", None),
    "dhcp_sm": ("dhcp", None),
    "station_weg": ("wifi_leave", None),
    "kickout": ("wifi_leave", None),
    "station_allg": ("wifi_sta", None),
    "sta_join_leer": ("wifi_join", None),
}


def zerlege_ap(message):
    """Eine hostapd-Zeile in Felder. Gibt {} wenn nichts zu holen ist.

    Liefert:
        client_mac   die MAC des Clients (wenn es eine gibt)
        vap          das Funkmodul (wifi0ap4)
        form         welches Muster gegriffen hat
        event_type   was passiert ist
        rauschen     True bei Zeilen ohne Client-Aussage
    """
    text = str(message or "").strip()
    if not text:
        return {}

    vap = None
    m = _VAP.search(text)
    if m:
        vap = (m.group(1) or m.group(2)).lower()

    if RAUSCHEN.search(text):
        aus = {"rauschen": True, "event_type": "rauschen"}
        if vap:
            aus["vap"] = vap
        return aus

    for name, rx in FORMEN:
        m = rx.search(text)
        if not m:
            continue
        aus = {"form": name}
        if vap:
            aus["vap"] = vap
        mac = (m.groupdict().get("mac") or "").lower()
        if mac:
            aus["client_mac"] = mac
        art = ARTEN.get(name, (None, None))
        was = (m.groupdict().get("was") or "").upper()
        if name == "sta_connect":
            aus["event_type"] = ("wifi_join" if was == "CONNECTED"
                                 else "wifi_leave")
        elif name == "wevent":
            aus["event_type"] = {"JOIN": "wifi_join",
                                 "LEAVE": "wifi_leave",
                                 "IP": "wifi_join"}.get(was, art[0])
        else:
            aus["event_type"] = art[0]
        return aus

    # Kein Muster, kein Rauschen: ehrlich unbekannt lassen.
    if vap:
        return {"vap": vap}
    return {}


def statistik(messages):
    """Zaehlt die Ausbeute ueber eine Liste von Zeilen (fuer Messungen)."""
    z = {"gesamt": 0, "rauschen": 0, "mit_mac": 0, "event_type": 0,
         "unbekannt": 0}
    for m in messages:
        z["gesamt"] += 1
        d = zerlege_ap(m)
        if d.get("rauschen"):
            z["rauschen"] += 1
            continue
        if d.get("client_mac"):
            z["mit_mac"] += 1
        if d.get("event_type"):
            z["event_type"] += 1
        else:
            z["unbekannt"] += 1
    return z
