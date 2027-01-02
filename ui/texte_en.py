# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Englische Fassung der erzeugten Sätze.


Die Daten bleiben deutsch - Regel-Titel, Alarmtexte und Risiko-Belege werden
in der Collector-Schicht gebaut. Für die englische Oberfläche werden sie
beim Anzeigen übersetzt. Was hier nicht steht, bleibt deutsch; lieber ein
deutscher Satz als ein erfundener.
"""
import re

import i18n

RULE_TITLES = {
    "new_domain": "Domain for the first time on this asset",
    "nxdomain_loop": "Repeated requests for non-existent names",
    "beaconing": "Regular connections to one target (beaconing)",
    "port_scan": "Many ports to one target",
    "horizontal_scan": "Many targets on one port",
    "outbound_volume": "Significantly more data than usual going out",
    "new_internal_peer": "First contact with an internal target",
    "dns_txt_burst": "Many TXT queries",
    "new_asset": "New device on the network",
    "dns_dga": "Random names (DGA pattern)",
    "typosquatting": "Look-alike domain of a frequently used family",
    "unusual_port": "Target port not in the profile or role list",
    "ha_login_fail": "Failed login to Home Assistant",
    "auth_fehlschlaege": "Failed logins",
    "neuer_offener_port": "New open port",
    "block_neues_ziel": "Firewall blocks a new target",
    "defender_treffer": "Defender triggered",
    "lolbin_netz": "Windows built-in tool opens a network connection",
    "prozess_aus_temp": "Process starts from Temp or Downloads",
    "konto_angelegt": "New account on a host",
    "dienst_abgestuerzt": "Service crashed",
    "ssh_bruteforce": "Many SSH failed attempts",
    "powershell_verschleiert": "Encoded PowerShell command line",
    "domain_burst": "Many new domains in one day",
    "dns_tunnel": "Many new names under one domain",
    "neues_geraet_aussen": "New device contacts an unknown target",
    "upload_ziel": "Data volume to a single target",
    # Namen aus collector/alarmtext.py, die nicht in ui/rules stehen
    "ssh_login_after_fail": "SSH login after failed attempts",
    "konto_neu": "New account",
    "konto_weg": "Account removed",
    "sudo_shell": "Shell call via sudo",
    "firewall_out_blocked": "Outbound connection blocked",
    "nginx_401_burst": "Frequent failed logins (nginx)",
    "nginx_exploit_pfad": "Attack path (nginx)",
    "dsm_login_fail": "Failed login (Synology)",
    "wlan_reconnect_schleife": "WLAN login loop",
    "wlan_anmelde_sturm": "WLAN login storm",
    "wlan_deauth_sturm": "WLAN disconnect storm",
    "wlan_unbekannte_mac": "Unknown device on WLAN",
}

# Deutsche Regel-Titel -> Englisch. Für Texte, die den Titel schon als
# Zeichenkette tragen (Alarmkopf, Feed) und keine Id mehr daneben haben.
GERMAN_TITLES = {
    "Erstmaliger Aufruf einer Domain": RULE_TITLES["new_domain"],
    "Viele Anfragen ohne Antwort (NXDOMAIN)": RULE_TITLES["nxdomain_loop"],
    "Regelmäßige Verbindungen zu einem Ziel (Beaconing)": RULE_TITLES["beaconing"],
    "Portscan gegen ein Ziel": RULE_TITLES["port_scan"],
    "Scan über viele Ziele (ein Port)": RULE_TITLES["horizontal_scan"],
    "Ungewöhnlich viel Verkehr nach draußen": RULE_TITLES["outbound_volume"],
    "Erstmaliger Kontakt im internen Netz": RULE_TITLES["new_internal_peer"],
    "Viele TXT-Abfragen": RULE_TITLES["dns_txt_burst"],
    "Neues Gerät im Netz": RULE_TITLES["new_asset"],
    "Zufallsnamen in DNS-Abfragen (DGA)": RULE_TITLES["dns_dga"],
    "Nachahmer-Domain einer bekannten Familie": RULE_TITLES["typosquatting"],
    "Ungewöhnlicher Zielport": RULE_TITLES["unusual_port"],
    "Fehlanmeldung an Home Assistant": RULE_TITLES["ha_login_fail"],
    "Gehäufte Fehlanmeldungen": RULE_TITLES["auth_fehlschlaege"],
    "Neuer offener Port": RULE_TITLES["neuer_offener_port"],
    "Firewall blockt ein neues Ziel": RULE_TITLES["block_neues_ziel"],
    "Defender-Fund": RULE_TITLES["defender_treffer"],
    "Windows-Bordmittel mit Netzverbindung": RULE_TITLES["lolbin_netz"],
    "Prozess aus Temp- oder Download-Ordner": RULE_TITLES["prozess_aus_temp"],
    "Neues Konto auf einem Host": RULE_TITLES["konto_angelegt"],
    "Dienst abgestürzt": RULE_TITLES["dienst_abgestuerzt"],
    "Viele SSH-Fehlversuche": RULE_TITLES["ssh_bruteforce"],
    "Kodierte PowerShell-Kommandozeile": RULE_TITLES["powershell_verschleiert"],
    "Viele neue Domains an einem Tag": RULE_TITLES["domain_burst"],
    "WLAN: Anmelde-Sturm": "WLAN login storm",
    "WLAN: Abmelde-Sturm": "WLAN disconnect storm",
    "WLAN: Reconnect-Schleife": "WLAN reconnect loop",
    "WLAN: Unbekannte MAC": "WLAN unknown MAC",
    "Schlüssel anfordern": "Request key",
    "Schlüssel holen": "Get key",
    "Firewall-Ereignisse, Admin-Aktivität und gerouteter Verkehr.":
        "Firewall events, admin activity and routed traffic.",
    "Automationen, Gerätezustände, Skripte.":
        "Automations, device states, scripts.",
    "DNS-Abfragen und geblockte Domains.":
        "DNS queries and blocked domains.",
    "Interner Verkehr, den die Firewall nicht sieht.":
        "Internal traffic the firewall does not see.",
    "Viele Namen unter einer Domain (DNS-Tunnel)": RULE_TITLES["dns_tunnel"],
    "Neues Gerät spricht sofort nach außen": RULE_TITLES["neues_geraet_aussen"],
    "Große Datenmenge an ein einzelnes Ziel": RULE_TITLES["upload_ziel"],
}

WAN_LABELS = {
    "ausgefallen": "down",
    "unbekannt": "unknown",
    "keine Daten": "no data",
    "gestört": "degraded",
    "ok": "ok",
}


def rule_title(rid, default=None):
    if not i18n.ist_en():
        return default or rid
    return RULE_TITLES.get(str(rid or "").strip(), default or rid)


def title(text):
    if not i18n.ist_en():
        return text
    return GERMAN_TITLES.get(str(text or "").strip(), text)


def wan_label(text):
    if not i18n.ist_en():
        return text
    return WAN_LABELS.get(str(text or "").strip(), text)


def _fenster(text):
    """'10 Minuten' -> '10 minutes', '1 Stunde' -> '1 hour'."""
    s = str(text or "").strip()
    m = re.fullmatch(r"(\d+) Minuten?", s)
    if m:
        return m.group(1) + (" minute" if m.group(1) == "1" else " minutes")
    m = re.fullmatch(r"(\d+) Stunden?", s)
    if m:
        return m.group(1) + (" hour" if m.group(1) == "1" else " hours")
    m = re.fullmatch(r"(\d+) Sekunden?", s)
    if m:
        return m.group(1) + " seconds"
    return s


def _zahl(text):
    """Deutsche Dezimalzahl im Satz -> englische: 28,6 -> 28.6."""
    return re.sub(r"(?<=\d),(?=\d)", ".", str(text))


def _age(text):
    s = str(text or "").strip()
    if s == "gerade eben":
        return "just now"
    if s == "heute":
        return "today"
    if s == "gestern":
        return "yesterday"
    m = re.fullmatch(r"vor (\d+) s", s)
    if m:
        return f"{m.group(1)} s ago"
    m = re.fullmatch(r"vor (\d+) min", s)
    if m:
        return f"{m.group(1)} min ago"
    m = re.fullmatch(r"vor (\d+(?:[.,]\d+)?) h", s)
    if m:
        return f"{_zahl(m.group(1))} h ago"
    m = re.fullmatch(r"vor (\d+) Tagen?", s)
    if m:
        return f"{m.group(1)} day ago" if m.group(1) == "1" else f"{m.group(1)} days ago"
    return s


def wan_cause(text):
    if not i18n.ist_en():
        return text
    s = str(text or "")
    s = re.sub(r"^UDM meldet WAN down seit (.+)$",
               r"UDM reports WAN down since \1", s)
    s = re.sub(r"^keine DNS-Daten und keine externen Flows seit (.+)$",
               r"no DNS data and no external flows since \1", s)
    s = re.sub(r"^DNS liefert keine Abfragen - Auflöser nicht beurteilbar$",
               "DNS returns no queries - resolver cannot be assessed", s)
    s = re.sub(r"^Internet weg - (.+)$", r"Internet down - \1", s)
    s = re.sub(r"^Auflöser ausgefallen - (.+)$", r"Resolver down - \1", s)
    s = re.sub(r"^Auflöser gestört - (.+)$", r"Resolver degraded - \1", s)
    s = re.sub(r"^Auflöser gestört ohne externe Flows$",
               "Resolver degraded, no external flows", s)
    s = re.sub(r"^Auflöser ausgefallen ohne externe Flows$",
               "Resolver down, no external flows", s)
    s = re.sub(r"^keine externen Flows seit (.+)$",
               r"no external flows for \1", s)
    s = re.sub(r"^keine Daten - weder DNS-Abfragen noch Flows.*$",
               "no data - neither DNS queries nor flows", s)
    if s == "DNS und externe Flows unauffällig":
        s = "DNS and external flows look normal"
    return s


def _risk(text):
    s = str(text or "")
    s = re.sub(r"\b(\d+) KEV-Treffer\b", lambda m: m.group(1) + " KEV hit" +
               ("" if m.group(1) == "1" else "s"), s)
    s = re.sub(r"\b(\d+) Auffälligkeiten?\b", lambda m: m.group(1) +
               (" anomaly" if m.group(1) == "1" else " anomalies"), s)
    s = re.sub(r"\b(\d+) offene CVE\b", lambda m: m.group(1) + " open CVE", s)
    s = re.sub(r"\b(\d+) offene CVEs\b", lambda m: m.group(1) + " open CVEs", s)
    return s


def _exposition(text):
    """'name aus dem Internet erreichbar (Port 443)' -> englisch."""
    teile = []
    for teil in str(text).split("; "):
        m = re.fullmatch(r"(.+) aus dem Internet erreichbar(?: \(Port (\d+)\))?", teil)
        if m:
            teil = (f"{m.group(1)} reachable from the Internet" +
                    (f" (port {m.group(2)})" if m.group(2) else ""))
        teile.append(teil)
    return "; ".join(teile)


def _cve_satz(text):
    """'3 Schwachstellen werden aktiv ausgenutzt (…)' -> englisch."""
    m = re.fullmatch(r"(\d+) Schwachstellen? (?:wird|werden) aktiv ausgenutzt \((.+)\)",
                     str(text).strip())
    if not m:
        return None
    n = int(m.group(1))
    return (f"{n} vulnerability is actively exploited ({m.group(2)})" if n == 1
            else f"{n} vulnerabilities are actively exploited ({m.group(2)})")


def alarm(text):
    """Erzeugten deutschen Satz für die Anzeige übersetzen.

    Reihenfolge: bekannte Muster, sonst unverändert zurück. Keine freie
    Übersetzung, keine erfundenen Details.
    """
    if not i18n.ist_en() or not text:
        return text
    s = _age(str(text).strip())
    if s != str(text).strip():
        return s
    s = _risk(str(text))
    s = _exposition(s)
    s = "; ".join((_cve_satz(t) or t) for t in s.split("; "))

    # new_domain
    s = re.sub(r"^(?P<a>.+?) fragt (?P<d>\S.*?) zum ersten Mal seit 7 Tagen an\.?$",
               lambda m: f"{m.group('a')} asks for {m.group('d')} for the first time in 7 days.",
               s)
    s = re.sub(r"^(?P<d>\S.*?) wurde von (?P<a>.+?) in den letzten 7 Tagen nie angefragt\.?$",
               lambda m: f"{m.group('d')} was never requested by {m.group('a')} in the last 7 days.",
               s)
    s = re.sub(r"^(?P<x>.+?) nicht erreichbar: (?P<e>.+)$",
               lambda m: f"{m.group('x')} unreachable: {m.group('e')}", s)
    s = re.sub(r"^(?P<a>.+?) spricht (?P<t>.+?) an - erstmals seit 7 Tagen\.?$",
               lambda m: f"{m.group('a')} connects to {m.group('t')} - first time in 7 days.", s)
    s = re.sub(r"^(?P<a>.+?) spricht (?P<t>.+?) an - dieses Ziel war in den letzten 7 Tagen nicht dabei(?:\s*·.*)?$",
               lambda m: (f"{m.group('a')} connects to {m.group('t')} - this target was not "
                          f"present in the last 7 days."), s)
    s = re.sub(r"^(?:(?P<rid>\w+) )?(?P<n>\d+) verschiedene Ziele auf Port (?P<p>\d+) in (?P<f>.+?) - das ist ein Rundlauf, kein Dienst(?:\s*·.*)?$",
               lambda m: ((m.group('rid') + " ") if m.group('rid') else "") +
               (f"{m.group('n')} different targets on port {m.group('p')} "
                f"in {m.group('f')} - that is a sweep, not a service."), s)
    s = re.sub(r"^(?P<a>.+?) spricht Port (?P<p>\d+) an - weder im eigenen Profil noch bei anderen Geräten dieser Rolle\.?$",
               lambda m: (f"{m.group('a')} connects to port {m.group('p')} - neither in its own profile "
                          f"nor in other devices of this role."), s)
    # domain_burst
    s = re.sub(r"^(?P<a>.+?): (?P<n>\d+) neue Domains an diesem Tag - das ist kein Surfen\.?$",
               lambda m: f"{m.group('a')}: {m.group('n')} new domains in one day - that is not browsing.",
               s)
    s = re.sub(r"^(?P<n>\d+) neue Domains an diesem Tag - (?P<k>\d+) oben einzeln, hier die restlichen (?P<r>\d+)\. Beispiele: (?P<b>.+)$",
               lambda m: (f"{m.group('n')} new domains in one day - {m.group('k')} listed above, "
                          f"the remaining {m.group('r')} here. Examples: {m.group('b')}"),
               s)
    # WLAN
    s = re.sub(r"^WLAN: (?P<m>.+?) haengt seit ueber einem Tag in einer Anmeldeschleife \((?P<n>\d+) Ereignisse in 24 h\)\.?$",
               lambda m: (f"WLAN: {m.group('m')} has been stuck in a login loop for over a day "
                          f"({m.group('n')} events in 24 h)."), s)
    s = re.sub(r"^WLAN: (?P<m>.+?) klopft (?P<n>\d+)-mal innerhalb von (?P<f>.+?) an\.?$",
               lambda m: f"WLAN: {m.group('m')} connects {m.group('n')} times within {_fenster(m.group('f'))}.", s)
    # collector/wlan_alarm.py nutzt "in 10 Minuten" statt "innerhalb von" und
    # hängt in der Detailansicht ", AP <name>" an.
    s = re.sub(r"^WLAN: (?P<m>.+?) klopft (?P<n>\d+)-mal in (?P<f>.+?) an(?P<rest>,.*)?\.?$",
               lambda m: (f"WLAN: {m.group('m')} connects {m.group('n')} times within "
                          f"{_fenster(m.group('f'))}" +
                          (m.group('rest') or "") + "."), s)
    s = re.sub(r"^WLAN: (?P<m>.+?) erzeugt (?P<n>\d+) Abmeldungen innerhalb von (?P<f>.+?)\.?$",
               lambda m: f"WLAN: {m.group('m')} generates {m.group('n')} disconnects within {_fenster(m.group('f'))}.", s)
    s = re.sub(r"^WLAN: (?P<m>.+?) erzeugt (?P<n>\d+) Abmeldungen in (?P<f>.+?)\.?$",
               lambda m: f"WLAN: {m.group('m')} generates {m.group('n')} disconnects within {_fenster(m.group('f'))}.", s)
    s = re.sub(r"^WLAN: (?P<m>.+?) meldet sich im WLAN an, ohne in einem Asset zu stehen\.?$",
               lambda m: f"WLAN: {m.group('m')} connects to WLAN without being in an asset.", s)
    # Volumen
    s = re.sub(r"^(?P<a>[\d.,]+) MB heute - das (?P<f>[\d.,]+)-fache des üblichen \((?P<b>[\d.,]+) MB\)\.?$",
               lambda m: (f"{_zahl(m.group('a'))} MB today - {_zahl(m.group('f'))}× the usual "
                          f"({_zahl(m.group('b'))} MB)."), s)
    s = re.sub(r"^(?P<f>[\d.,]+)-faches des ueblichen Datenvolumens \(ueblich (?P<b>[\d.,]+), jetzt (?P<n>[\d.,]+)/h\)\.?$",
               lambda m: (f"{_zahl(m.group('f'))}× the usual data volume "
                          f"(usual {_zahl(m.group('b'))}, now {_zahl(m.group('n'))}/h)."), s)
    # Login/Defender/Container
    s = re.sub(r"^Login von (?P<ip>.+?) nach Fehlversuchen \(vorher (?P<n>\d+) Fehlversuche\)\.?$",
               lambda m: f"Login from {m.group('ip')} after failed attempts ({m.group('n')} failed attempts before).", s)
    if s.strip() == "Defender hat angeschlagen.":
        return "Defender triggered."
    s = re.sub(r"^(?P<c>.+?) steht auf '(?P<st>.+?)'\.?$",
               lambda m: f"{m.group('c')} is in state '{m.group('st')}'.", s)
    # Eigene SAETZE aus alarmtext.py (mit und ohne Wer)
    verbs = [
        (r"meldet (?P<n>\d+) Fehlversuche innerhalb von (?P<f>.+)$",
         lambda m: f"reports {m.group('n')} failed attempts within {_fenster(m.group('f'))}."),
        (r"meldet sich an, nachdem (?P<n>\d+) Versuche fehlgeschlagen sind$",
         lambda m: f"logs in after {m.group('n')} failed attempts."),
        (r"legt ein neues Konto an$", lambda m: "creates a new account."),
        (r"entfernt ein Konto$", lambda m: "removes an account."),
        (r"ruft eine Shell ueber sudo auf$", lambda m: "calls a shell via sudo."),
        (r"wird ausgehend geblockt$", lambda m: "is blocked outbound."),
        (r"erzeugt (?P<n>\d+) fehlgeschlagene Anmeldungen innerhalb von (?P<f>.+)$",
         lambda m: f"generates {m.group('n')} failed logins within {_fenster(m.group('f'))}."),
        (r"ruft einen bekannten Angriffspfad auf$", lambda m: "requests a known attack path."),
        (r"meldet sich mit ungueltigen Zugangsdaten an$", lambda m: "logs in with invalid credentials."),
        (r"meldet sich (?P<n>\d+)-mal im Dauerzyklus an und wieder ab$",
         lambda m: f"logs in and out in a loop {m.group('n')} times."),
        (r"erzeugt (?P<n>\d+) Abmeldungen innerhalb von (?P<f>.+)$",
         lambda m: f"generates {m.group('n')} disconnects within {_fenster(m.group('f'))}."),
        (r"meldet sich im WLAN an, ohne in einem Asset zu stehen$",
         lambda m: "connects to WLAN without being in an asset."),
        (r"hat die Bedingungen der Regel erfuellt$",
         lambda m: "met the rule's conditions."),
    ]
    for muster, ersatz in verbs:
        s = re.sub(r"^(?P<w>.*?)(?P<v>" + muster + r")$",
                   lambda m, e=ersatz: (m.group("w") + e(m)).replace("  ", " "),
                   s) if re.search(r"(?:^|: )" + muster, s) else s
    return s


def system_text(text):
    """Systemzeilen: 'vor 3 s', Host-Zusammenfassung, Konsistenz-Etiketten."""
    if not i18n.ist_en() or not text:
        return text
    s = _age(str(text).strip())
    if s != str(text).strip():
        return s
    s = str(text)
    s = re.sub(r"^(?P<pre>.*?)(?P<n>\d+) Hosts: (?P<h>.+?) · (?P<e>[\d.]+) Ereignisse in 24 h · letzte (?P<l>.+)$",
               lambda m: (m.group('pre') + f"{m.group('n')} hosts: {m.group('h')} · "
                          f"{m.group('e')} events in 24 h · last {_age(m.group('l'))}"), s)
    s = re.sub(r"^(?P<n>\d+) Hosts · (?P<e>[\d.]+) Ereignisse in 24 h · letzte (?P<l>.+)$",
               lambda m: (f"{m.group('n')} hosts · {m.group('e')} events in 24 h · "
                          f"last {_age(m.group('l'))}"), s)
    s = re.sub(r"^(?P<n>\d+(?:[.,]\d+)?) % nicht zugeordnet$",
               lambda m: f"{_zahl(m.group('n'))} % unassigned", s)
    s = re.sub(r"^keine Daten seit (?P<d>.+?) \(erwartet alle (?P<e>.+)\)$",
               lambda m: f"no data for {_age(m.group('d'))} (expected every {m.group('e')})", s)
    s = re.sub(r"^seit (?P<d>.+?) kein Ereignis - Automation prüfen$",
               lambda m: f"no event for {_age(m.group('d'))} - check automation", s)
    s = re.sub(r"^letzter Eingang (?P<d>.+?), erwartet alle (?P<e>.+)$",
               lambda m: f"last input {_age(m.group('d'))}, expected every {m.group('e')}", s)
    s = re.sub(r"^keine Daten seit (?P<d>.+)$",
               lambda m: f"no data for {_age(m.group('d'))}", s)
    s = re.sub(r"^(?P<x>.+) heute$", r"\g<x> today", s)
    s = re.sub(r"^keine Zuordnung in data/sources.yaml$",
               "no assignment in data/sources.yaml", s)
    s = re.sub(r"^ohne MAC und UUID$", "without MAC and UUID", s)
    s = re.sub(r"^randomisierte MAC ohne Flag$", "randomised MAC without flag", s)
    s = re.sub(r"^konfiguriert, aber stumm$", "configured, but silent", s)
    s = re.sub(r"^keine Daten in 7 Tagen - nicht gezählt$",
               "no data in 7 days - not counted", s)
    s = re.sub(r"^keine Daten in 7 Tagen$", "no data in 7 days", s)
    s = re.sub(r"^nicht erreichbar$", "unreachable", s)
    s = re.sub(r"^nicht abfragbar$", "unavailable", s)
    s = re.sub(r"^gestoppt$", "stopped", s)
    return s
