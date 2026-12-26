# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Was hat diesen Alarm ausgelöst - und was ist zu tun.


Eine Stelle, zwei Listen: `was` erklärt den Befund in einem Satz, `tun` sagt,
was ein Mensch vernünftigerweise als Nächstes tut. Beides je Regel; ein Alarm
kann mehrere Regeln tragen (rule_ids), dann werden die Sätze zusammengeführt.

Keine Rechtsberatung, keine Automatik: die Empfehlung ist Text, sie schaltet
nichts. Wer sie befolgt, entscheidet der Mensch.
"""

REGELN = {
    "new_domain": {
        "was": "Das Gerät hat eine Domain angefragt, die es in den letzten sieben "
               "Tagen nie zuvor aufgelöst hat.",
        "tun": ["Prüfen, ob Software-Update, Update-Check oder ein neuer Dienst "
                "dahintersteckt.",
                "Bei unbekannter Domain: Ziel im Internet einordnen und das Gerät "
                "auf ungewöhnliche Aktivität ansehen."],
    },
    "nxdomain_loop": {
        "was": "Das Gerät fragt Namen ab, die es nicht gibt - sehr oft in kurzer "
               "Zeit. Das ist entweder kaputte Software oder ein Suchmuster.",
        "tun": ["Auf Tippfehler oder eine fehlerhafte Anwendung auf dem Gerät prüfen.",
                "Häufige, zufällig wirkende Namen können auf Schadsoftware deuten - "
                "dann das Gerät isolieren und untersuchen."],
    },
    "dns_dga": {
        "was": "Die abgefragten Namen sehen maschinell erzeugt aus - typisch für "
               "Schadsoftware, die ihren Steuer-Server sucht.",
        "tun": ["Gerät vom Netz nehmen oder den DNS-Zugriff blockieren.",
                "Prozessliste und Autostart auf dem Gerät prüfen."],
    },
    "beaconing": {
        "was": "Das Gerät spricht ein Ziel in sehr regelmäßigen Abständen an - "
               "das Muster passt zu einer Fernsteuerung.",
        "tun": ["Ziel und Port einordnen (bekannter Dienst oder unbekannter Server?).",
                "Besteht der Kontakt ohne fachlichen Grund: Verbindung blockieren "
                "und Gerät untersuchen."],
    },
    "outbound_volume": {
        "was": "Das Gerät hat deutlich mehr nach außen gesprochen als sonst - "
               "viele Verbindungen oder viel Datenvolumen.",
        "tun": ["Top-Ziele prüfen: Backup, Cloud-Sync oder Update?",
                "Wenn keines davon passt: Datenabfluss ausschließen, Verbindung "
                "blockieren."],
    },
    "new_internal_peer": {
        "was": "Das Gerät spricht ein anderes internes Gerät an, mit dem es bisher "
               "nicht geredet hat.",
        "tun": ["Prüfen, ob das erwartet ist (neuer Dienst, neue Freigabe).",
                "Sonst als mögliche seitliche Bewegung behandeln und beide Geräte "
                "prüfen."],
    },
    "unusual_port": {
        "was": "Das Gerät hat einen Port benutzt, der für seine Rolle unüblich ist.",
        "tun": ["Dienst auf der Gegenseite identifizieren.",
                "Unbekannten Dienst nicht freigeben; Port auf der Firewall schließen."],
    },
    "horizontal_scan": {
        "was": "Ein Gerät hat viele andere Geräte auf demselben Port angesprochen - "
               "das Muster eines Scans.",
        "tun": ["Gerät sofort isolieren, bis klar ist, was den Scan ausgelöst hat.",
                "Auf dem Gerät nach Schadsoftware und fremden Prozessen suchen."],
    },
    "known_vulnerable": {
        "was": "Auf dem Gerät läuft Software mit einer bekannten Sicherheitslücke "
               "(CVE).",
        "tun": ["Betroffenes Paket auf die vom Hersteller genannte Fassung anheben.",
                "Ist kein Update möglich: Dienst abschalten oder Zugriff auf "
                "notwendige Adressen begrenzen."],
    },
    "kev_ausgenutzt": {
        "was": "Die Schwachstelle steht auf der Liste der bereits aktiv "
               "ausgenutzten Lücken (CISA KEV) - sie wird nicht nur theoretisch "
               "angreifbar.",
        "tun": ["Dieser Patch hat Vorrang vor allen anderen Befunden auf dem Gerät.",
                "Bis zum Patch: prüfen, ob der Dienst von außen erreichbar ist, und "
                "die Erreichbarkeit notfalls schließen."],
    },
    "schwachstellen_cve": {
        "was": "Im Bestand des Geräts sind offene CVEs bekannt - ein Hintergrund"
               "signal, das den Alarm mit hochzieht.",
        "tun": ["Paketliste aktualisieren und die Funde mit den übrigen zusammen "
                "abarbeiten.",
                "Platzhalter ohne CVE-ID sind keine Lücke - sie zählen nicht."],
    },
    "sudo_shell": {
        "was": "Der Agent hat eine Shell oder sudo-Nutzung auf dem Gerät gesehen.",
        "tun": ["Prüfen, wer und wann - ein geplantes Skript oder ein Mensch?",
                "Unbekannte Nutzung: Sitzung und Befehlsverlauf auf dem Gerät "
                "nachvollziehen."],
    },
    "ha_login_fail": {
        "was": "Mindestens drei fehlgeschlagene Anmeldungen an Home Assistant von "
               "derselben Adresse in zehn Minuten.",
        "tun": ["Prüfen, ob ein Gerät oder eine App alte Zugangsdaten benutzt.",
                "Unbekannte Adresse: Anmeldung blockieren, Passwort ändern."],
    },
    "wlan_anmelde_sturm": {
        "was": "Ein Client meldet sich sehr oft hintereinander am Accesspoint an - "
               "meist ein schwaches Signal, ein Treiberproblem oder eine "
               "Anmeldeschleife.",
        "tun": ["Client identifizieren (MAC) und Signalstärke prüfen.",
                "Gerät neu verbinden oder WLAN-Zugang neu einrichten."],
    },
    "wlan_reconnect_schleife": {
        "was": "Ein Client hängt seit mehr als einem Tag in einer Anmeldeschleife.",
        "tun": ["Gerät neu starten und Verbindung neu einrichten.",
                "Bleibt es: Zugang am AP prüfen (Passwort, MAC-Filter, Band)."],
    },
    "wlan_unbekannte_mac": {
        "was": "Am Accesspoint ist eine MAC-Adresse aufgetaucht, die keinem "
               "bekannten Gerät zugeordnet ist.",
        "tun": ["Prüfen, ob es ein neues eigenes Gerät ist (auch: MAC-"
                "Randomisierung von Handys).",
                "Sonst den Zugang sperren."],
    },
    "system_ausfall": {
        "was": "Eine Quelle oder ein Dienst hat keine Daten mehr geliefert.",
        "tun": ["Unter System → Quellen prüfen, ob der Dienst läuft.",
                "Container oder Dienst neu starten; bleibt es, den Collector ansehen."],
    },
}

ALLGEMEIN = {
    "was": "Mehrere Signale dieses Geräts haben zusammen den Alarm ausgelöst.",
    "tun": ["Belege und Zeitachse unten prüfen.",
            "Wenn das Verhalten erwartet war: als Fehlalarm mit Grund markieren.",
            "Wenn nicht: Gerät beobachten und bei Bestätigung isolieren."],
}

REGELN_EN = {
    "new_domain": {
        "was": "The device requested a domain it has never resolved in the last seven days.",
        "tun": ["Check whether a software update, update check or a new service is behind it.",
                "If the domain is unknown: assess the destination on the internet and look at the device for unusual activity."],
    },
    "nxdomain_loop": {
        "was": "The device queries names that do not exist - very often in a short time. That is either broken software or a search pattern.",
        "tun": ["Check the device for typos or a faulty application.",
                "Frequent, seemingly random names can indicate malware - isolate and examine the device."],
    },
    "dns_dga": {
        "was": "The queried names look machine-generated - typical of malware looking for its command server.",
        "tun": ["Take the device off the network or block DNS access.",
                "Check the process list and autostart on the device."],
    },
    "beaconing": {
        "was": "The device contacts a target at very regular intervals - the pattern matches remote control.",
        "tun": ["Assess the target and port (known service or unknown server?).",
                "If the contact has no business reason: block the connection and examine the device."],
    },
    "outbound_volume": {
        "was": "The device talked significantly more to the outside than usual - many connections or a lot of data.",
        "tun": ["Check the top targets: backup, cloud sync or update?",
                "If none apply: rule out data exfiltration, block the connection."],
    },
    "new_internal_peer": {
        "was": "The device contacts another internal device it has not talked to before.",
        "tun": ["Check whether that is expected (new service, new share).",
                "Otherwise treat it as possible lateral movement and check both devices."],
    },
    "unusual_port": {
        "was": "The device used a port that is unusual for its role.",
        "tun": ["Identify the service on the other side.",
                "Do not allow an unknown service; close the port on the firewall."],
    },
    "horizontal_scan": {
        "was": "A device contacted many other devices on the same port - the pattern of a scan.",
        "tun": ["Isolate the device immediately until it is clear what triggered the scan.",
                "Search the device for malware and foreign processes."],
    },
    "known_vulnerable": {
        "was": "The device runs software with a known vulnerability (CVE).",
        "tun": ["Upgrade the affected package to the version named by the vendor.",
                "If no update is possible: disable the service or restrict access to the necessary addresses."],
    },
    "kev_ausgenutzt": {
        "was": "The vulnerability is on the list of actively exploited flaws (CISA KEV) - it is not merely theoretically exploitable.",
        "tun": ["This patch takes priority over all other findings on the device.",
                "Until patched: check whether the service is reachable from outside and close reachability if necessary."],
    },
    "schwachstellen_cve": {
        "was": "Open CVEs are known in the device inventory - a background signal that raises the alert.",
        "tun": ["Update the package list and work through the findings together with the others.",
                "Placeholders without a CVE ID are not a vulnerability - they do not count."],
    },
    "sudo_shell": {
        "was": "The agent saw a shell or sudo use on the device.",
        "tun": ["Check who and when - a scheduled script or a person?",
                "If unknown: trace the session and command history on the device."],
    },
    "ha_login_fail": {
        "was": "At least three failed logins to Home Assistant from the same address within ten minutes.",
        "tun": ["Check whether a device or app uses old credentials.",
                "Unknown address: block the login, change the password."],
    },
    "wlan_anmelde_sturm": {
        "was": "A client logs in to the access point very often in succession - usually a weak signal, a driver problem or a login loop.",
        "tun": ["Identify the client (MAC) and check signal strength.",
                "Reconnect the device or set up WLAN access again."],
    },
    "wlan_reconnect_schleife": {
        "was": "A client has been stuck in a login loop for more than a day.",
        "tun": ["Restart the device and set up the connection again.",
                "If it persists: check access at the AP (password, MAC filter, band)."],
    },
    "wlan_unbekannte_mac": {
        "was": "A MAC address appeared at the access point that is not assigned to any known device.",
        "tun": ["Check whether it is a new device of your own (also: MAC randomisation on phones).",
                "Otherwise block access."],
    },
    "system_ausfall": {
        "was": "A source or service has stopped delivering data.",
        "tun": ["Under System → Sources, check whether the service is running.",
                "Restart the container or service; if it persists, inspect the collector."],
    },
}

ALLGEMEIN_EN = {
    "was": "Several signals from this device together triggered the alert.",
    "tun": ["Check the evidence and timeline below.",
            "If the behaviour was expected: mark it as a false positive with a reason.",
            "If not: observe the device and isolate it if confirmed."],
}


def _katalog():
    import i18n
    return (REGELN_EN, ALLGEMEIN_EN) if i18n.ist_en() else (REGELN, ALLGEMEIN)


def fuer_alarm(alert):
    """Gibt {"regeln": [...], "was": [...], "tun": [...]} für einen Alarm zurück."""
    ids = []
    if alert.get("rule"):
        ids.append(alert["rule"])
    for r in (alert.get("rule_ids") or []):
        if r and r not in ids:
            ids.append(r)

    regeln, allgemein = _katalog()
    was, tun = [], []
    for r in ids:
        eintrag = regeln.get(r)
        if not eintrag:
            continue
        if eintrag["was"] not in was:
            was.append(eintrag["was"])
        for t in eintrag.get("tun", []):
            if t not in tun:
                tun.append(t)
    if not was:
        was = [allgemein["was"]]
    if not tun:
        tun = list(allgemein["tun"])
    return {"regeln": ids, "was": was, "tun": tun[:4]}
