# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Alarmtext ist ein Satz, kein Platzhalter.


DER BEFUND: Im Alarm steht
    "Regel wlan_anmelde_sturm hat auf die Zeile angesprochen.
     aa:bb:cc:dd:ee:e4, Ereignis -."
311-mal im Labor. Drei Fehler in einem Satz:

  1. Der Regelname ist eine Technik-Id, kein Wort fuer Menschen.
  2. Die MAC steht im Satz, obwohl sie daneben als `indicator` steht -
     sie ist Beweis, nicht Prosa.
  3. "Ereignis -" fuellt eine Luecke mit einem Strich auf.

DAS ZIEL: `text` sagt dasselbe wie `title`, in ganzer Sprache, ohne
Rohkennung. Der Rohbefund bleibt vollstaendig in `evidence`.
"""
import re

# WLAN-Regeln haben ein anderes Subjekt. Bei ihnen ist der Client das

# Thema und der AP der Ort - nicht umgekehrt.
try:
    import wlan_alarm as _wlan
except Exception:
    _wlan = None

# Klartext-Namen fuer die Regel-Ids. Fehlt eine, wird sie lesbar gemacht
# ("ssh_bruteforce" -> "SSH Bruteforce") - nie die Id roh.
REGELNAMEN = {
    "ssh_bruteforce": "SSH-Bruteforce",
    "ssh_login_after_fail": "SSH-Login nach Fehlversuchen",
    "konto_neu": "Neues Konto",
    "konto_weg": "Konto entfernt",
    "sudo_shell": "Shell-Aufruf ueber sudo",
    "firewall_out_blocked": "Ausgehende Verbindung geblockt",
    "nginx_401_burst": "Haeufige fehlgeschlagene Anmeldungen (nginx)",
    "nginx_exploit_pfad": "Angriffspfad (nginx)",
    "dsm_login_fail": "Fehlgeschlagene Anmeldung (Synology)",
    "ha_login_fail": "Fehlgeschlagene Anmeldung (Home Assistant)",
    "wlan_reconnect_schleife": "WLAN-Anmeldeschleife",
    "wlan_anmelde_sturm": "WLAN-Anmeldesturm",
    "wlan_deauth_sturm": "WLAN-Abmeldesturm",
    "wlan_unbekannte_mac": "Unbekanntes Geraet im WLAN",
    # Eigene Regeln auf /rules (data/eigene-regeln.yaml)
    "eigen_login_after_fail": "Login nach Fehlversuchen",
    "eigen_log_tampering": "Logs gelöscht oder Überwachung abgeschaltet",
    "eigen_nas_dateiflut": "Viele Dateiänderungen auf dem NAS",
    "eigen_iot_admin_access": "IoT-Gerät an Admin-Schnittstelle",
}

# Was eine Regel misst - fuer den Satz. Der Wert ist das Verb, das den
# Sachverhalt beschreibt, ohne eine Ursache zu behaupten.
SAETZE = {
    "ssh_bruteforce": "meldet {anzahl} Fehlversuche innerhalb von {fenster}",
    "ssh_login_after_fail": "meldet sich an, nachdem {anzahl} Versuche "
                            "fehlgeschlagen sind",
    "konto_neu": "legt ein neues Konto an",
    "konto_weg": "entfernt ein Konto",
    "sudo_shell": "ruft eine Shell ueber sudo auf",
    "firewall_out_blocked": "wird ausgehend geblockt",
    "nginx_401_burst": "erzeugt {anzahl} fehlgeschlagene Anmeldungen "
                       "innerhalb von {fenster}",
    "nginx_exploit_pfad": "ruft einen bekannten Angriffspfad auf",
    "dsm_login_fail": "meldet {anzahl} fehlgeschlagene Anmeldungen "
                      "innerhalb von {fenster}",
    "ha_login_fail": "meldet sich mit ungueltigen Zugangsdaten an",
    "wlan_reconnect_schleife": "meldet sich {anzahl}-mal im Dauerzyklus "
                               "an und wieder ab",
    "wlan_anmelde_sturm": "klopft {anzahl}-mal innerhalb von {fenster} an",
    "wlan_deauth_sturm": "erzeugt {anzahl} Abmeldungen innerhalb von "
                         "{fenster}",
    "wlan_unbekannte_mac": "meldet sich im WLAN an, ohne in einem Asset "
                           "zu stehen",
    # Eigene Regeln auf /rules (data/eigene-regeln.yaml)
    "eigen_login_after_fail": "meldet sich an, nachdem {anzahl} Versuche "
                              "fehlgeschlagen sind",
    "eigen_log_tampering": "löscht Protokolle oder schaltet die Überwachung ab",
    "eigen_nas_dateiflut": "ändert {anzahl} Dateien innerhalb von {fenster} "
                           "- Hinweis auf Ransomware",
    "eigen_iot_admin_access": "greift auf eine Admin-Schnittstelle zu",
}


def regelname(regel_id):
    """Der Klartext-Name einer Regel. Ohne Zuordnung lesbar gemacht."""
    rid = str(regel_id or "").strip()
    if rid in REGELNAMEN:
        return REGELNAMEN[rid]
    # Rueckfall: Unterstriche zu Leerzeichen, erster Buchstabe gross.
    # Nie die rohe Id - die ist kein Wort fuer Menschen.
    lesbar = rid.replace("_", " ").strip()
    return lesbar[:1].upper() + lesbar[1:] if lesbar else "Regel"


def _fenster_text(sekunden):
    """600 -> '10 Minuten'. Kurze Fenster in Sekunden."""
    try:
        s = int(sekunden)
    except (TypeError, ValueError):
        return None
    if s <= 0:
        return None
    if s % 3600 == 0 and s >= 3600:
        return f"{s // 3600} Stunde" + ("n" if s >= 7200 else "")
    if s % 60 == 0 and s >= 60:
        m = s // 60
        # "1 Minuten" ist falsch - Singular beachten.
        return f"{m} Minute" + ("n" if m > 1 else "")
    return f"{s} Sekunden"


def _ist_kennung(wert):
    """Sieht der Wert wie eine MAC oder ein Hostname-Schluessel aus?"""
    w = str(wert or "").strip()
    return bool(re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", w, re.I))


def alarmtext(regel, doc=None, anzahl=None, fenster=None, gruppe=None):
    """Der Satz unter dem Titel.

    Baut denselben Sachverhalt wie `title`, aber als Aussage:
      "<Wer> <was>." - und laesst weg, was nicht bekannt ist.

    KEINE MAC im Satz, wenn sie schon als `indicator` daneben steht.
    """
    regel = regel or {}
    rid = regel.get("id") or ""
    doc = doc or {}

    # WLAN-Regeln - der Client ist das Subjekt, der AP der Ort.

    # Vorher stand dort "U7 Keller klopft ...", und U7 Keller ist der AP.
    if _wlan is not None and _wlan.ist_wlan_regel(rid):
        return _wlan.wlan_satz(
            rid,
            client_name=doc.get("client_name"),
            client_mac=doc.get("client_mac") or (gruppe if _wlan.ist_mac(gruppe) else None),
            ap_name=doc.get("device") or doc.get("ap_name"),
            anzahl=anzahl,
            fenster_text=_fenster_text(fenster),
            seit_tage=doc.get("seit_tage"),
            gesamt=doc.get("gesamt"),
        )

    wer = None
    # Das betroffene Geraet hat einen Namen? Dann der. Sonst der Absender,
    # aber nur wenn er keine blosse MAC ist.
    for feld in ("asset_name", "host"):
        w = str(doc.get(feld) or "").strip()
        if w and not _ist_kennung(w):
            wer = w
            break
    if not wer:
        g = str(gruppe or "").strip()
        if g and not _ist_kennung(g):
            wer = g
        elif g:
            # Eine MAC als Wer - aber ohne sie im Satz zu wiederholen.
            wer = "Das Geraet"

    fw = _fenster_text(fenster)
    if rid == "ha_login_fail":
        ip = str(doc.get("from_ip") or doc.get("src_ip") or
                 doc.get("client_ip") or gruppe or "").strip()
        user = str(doc.get("user") or doc.get("account") or "").strip()
        user = user or "unbekannt"
        wer = wer or "Fehlanmeldung"
        return (f"{wer} meldet sich mit ungueltigen Zugangsdaten an "
                f"(Quell-IP {ip or 'unbekannt'}, Benutzer {user}).")
    satz = SAETZE.get(rid)
    if satz:
        try:
            tat = satz.format(anzahl=anzahl if anzahl is not None else 0,
                              fenster=fw or "kurzer Zeit")
        except Exception:
            tat = satz
    else:
        tat = "hat die Bedingungen der Regel erfuellt"

    if not wer:
        # Kein Wer bekannt: der Satz beginnt mit dem Regelnamen.
        return f"{regelname(rid)}: {tat}."

    return f"{wer} {tat}."


def alarm_text_und_titel(regel, doc, titel, anzahl, fenster, gruppe):
    """Titel und Text aus denselben Werten - sie duerfen sich nicht
    widersprechen."""
    return titel, alarmtext(regel, doc, anzahl, fenster, gruppe)
