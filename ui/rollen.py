# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": sechs Gruppen statt 23 Feinrollen - fuer Filter und Liste.


WARUM: Der Bestand fuehrt 23 Rollen (`iot 38, server 35, light 17, ...`).
Im Filter ist das keine Hilfe: "light" und "speaker" sind keine Kategorien,
in denen jemand denkt. Gemessen: "Sachen wie Lichter usw., was eigentlich IoT
ist aus dem Smart Home, wuerde ich auch in IoT packen."

WAS HIER ENTSTEHT: eine Tabelle Feinrolle -> Gruppe. Nur fuers Anzeigen.
Die FEINROLLE bleibt im Dokument und wird weiter benutzt - fuer
Risikopunkte (`ui/risk.py`), Berichte (`ui/berichte.py`) und den Detektor
(`ui/detector.py`). Es wird nichts neu geschrieben und nichts neu
berechnet: die Gruppe wird beim Anzeigen berechnet.

ABGRENZUNG zu `ui/risk.py`:
    risk.ROLLENKLASSE   vier Klassen (server/client/iot/mobile) fuer die
                        Risikogewichte - bleibt unveraendert.
    rollen.GRUPPE       sechs Gruppen fuer Filter und Liste - neu.

Das ist Absicht: die Risikogewichte sollen sich nicht aendern, nur weil
die Anzeige groeber wird.
"""
import i18n

# Die sechs Gruppen. Reihenfolge = Reihenfolge im Filter.
GRUPPEN = ("server", "netzwerk", "client", "iot", "kamera", "konsole")

# Anzeigenamen. Klein geschrieben im Code, gross in der Oberflaeche.
ANZEIGE = {
    "server": "Server",
    "netzwerk": "Netzwerk",
    "client": "Client",
    "iot": "IoT",
    "kamera": "Kamera",
    "konsole": "Konsole",
    "unbekannt": "Unbekannt",
}

# Feinrolle -> Gruppe. Eine Stelle, nicht verstreut.
GRUPPE = {
    # Server
    "server": "server",
    "hypervisor": "server",
    "nas": "server",
    "resolver": "server",

    # Netzwerk
    "firewall": "netzwerk",
    "router": "netzwerk",
    "switch": "netzwerk",
    "accesspoint": "netzwerk",

    # Client
    "phone": "client",
    "tablet": "client",
    "laptop": "client",
    "workstation": "client",
    "tv": "client",
    "display": "client",

    # IoT - alles aus dem Smart Home, plus Mess- und Hausgeraete
    "iot": "iot",
    "light": "iot",
    "sensor": "iot",
    "speaker": "iot",
    "appliance": "iot",
    "printer": "iot",
    "scanner": "iot",
    "shutter": "iot",
    "heating": "iot",
    "meter": "iot",
    "solar": "iot",
    "wallbox": "iot",

    # Kamera bleibt eigen: technisch IoT, im Betrieb aber ein eigener Fall
    # (Aufnahmen, Zugriff, Firmware).
    "kamera": "kamera",
    "camera": "kamera",

    # Konsole - heute unter `appliance` mit Waschmaschine und Kaffeemaschine.
    "konsole": "konsole",
    "console": "konsole",
    "xbox": "konsole",
    "playstation": "konsole",
    "nintendo": "konsole",
}


def gruppe(feinrolle):
    """Die Gruppe zu einer Feinrolle. Unbekannt -> 'unbekannt'."""
    r = str(feinrolle or "").strip().lower()
    if not r:
        return "unbekannt"
    return GRUPPE.get(r, "unbekannt")


def anzeige(gruppe_wert):
    """Der Anzeigename einer Gruppe - : über den Sprachkatalog.


    Der Wert im Dokument und im Filter bleibt unverändert (`netzwerk`);
    übersetzt wird nur die Beschriftung.
    """
    wert = str(gruppe_wert or "").strip().lower() or "unbekannt"
    if wert not in ANZEIGE:
        wert = "unbekannt"
    return i18n.t(f"rolle.{wert}", default=ANZEIGE[wert])


def beschriftung(feinrolle):
    """'IoT · light' - Gruppe und Feinrolle zusammen.

    Kein Informationsverlust: wer die Feinrolle sehen will, sieht sie.
    """
    r = str(feinrolle or "").strip().lower()
    g = gruppe(r)
    if g == "unbekannt":
        if not r or r in ("unknown", "unbekannt"):
            return i18n.t("rolle.unbekannt")
        return f"{i18n.t('rolle.unbekannt')} · {r}"
    if not r or r == g:
        return anzeige(g)
    return f"{anzeige(g)} · {i18n.t_daten('rolle', r, r)}"


def auswahl():
    """Die sechs Gruppen als (Wert, Anzeige) - fuer das Auswahlfeld im Detail.

    : Das Auswahlfeld zeigte weiter die 23 Feinrollen, waehrend Filter

    und Liste schon Gruppen waren. Hier kommt beides aus einer Quelle.
    """
    return [(g, anzeige(g)) for g in GRUPPEN]


def aufloesen(gruppe_wert, aktuelle_feinrolle=None):
    """Was gespeichert wird, wenn jemand eine Gruppe waehlt.

    Bleibt die Gruppe dieselbe, bleibt die Feinrolle stehen - sonst
    verloere ein Accesspoint sein `accesspoint`, nur weil jemand
    „Netzwerk" bestaetigt. Wechselt die Gruppe, wird die Gruppe selbst
    gespeichert; sie ist eine gueltige Rolle (siehe overrides.KNOWN_ROLES).
    """
    g = str(gruppe_wert or "").strip().lower()
    if g not in GRUPPEN:
        return None
    aktuell = str(aktuelle_feinrolle or "").strip().lower()
    if aktuell and gruppe(aktuell) == g:
        return aktuell
    return g


def zaehle(assets):
    """{gruppe: anzahl} - jedes Asset genau einmal.

    Ein Asset ohne Rolle zaehlt als 'unbekannt'. Was gar nicht da ist,
    fehlt auch in der Zaehlung - die Summe plus 'unbekannt' ergibt die
    Gesamtzahl.
    """
    aus = {g: 0 for g in GRUPPEN}
    aus["unbekannt"] = 0
    for a in (assets or []):
        g = gruppe((a or {}).get("role"))
        aus[g] = aus.get(g, 0) + 1
    return aus


def feinrollen_je_gruppe():
    """{gruppe: [feinrolle, ...]} - fuer Filter 'IoT liefert light, speaker ...'"""
    aus = {g: [] for g in GRUPPEN}
    for fein, g in GRUPPE.items():
        aus.setdefault(g, []).append(fein)
    for g in aus:
        aus[g].sort()
    return aus
