""": WLAN-Alarme - der Client ist das Thema, der AP der Ort.


DER BEFUND (gemessen 22.11.):
    356 Alarme `wlan_anmelde_sturm` fuer 36 verschiedene Client-MACs
    Spitzenreiter `4c:eb:d6:69:29:28` mit 117 Alarmen in 5 Tagen

Und der Satz aus :

    "U7 Keller klopft 30-mal innerhalb von 10 Minuten an."

Vier Fehler:
  1. FALSCHES SUBJEKT - "U7 Keller" ist der Access Point, nicht der Client.
     Anklopfen tut `4c:eb:d6:69:29:28`.
  2. DAUERZUSTAND STUENDLICH - `ruhe_s: 3600` ergab bis zu 24 Alarme/Tag.
  3. ROAMING = FEHLER - ein Wechsel zwischen APs ist normal, eine Schleife
     am SELBEN AP nicht.
  4. ZWEI NAMEN FUER EIN GERAET - `U7Gstezimmer` und `U7 Gästezimmer` als
     zwei Zeilen.

WAS HIER ENTSTEHT: `wlan_satz()` trennt Subjekt und Ort.
    "MacBook (4c:eb:d6:69:29:28) klopft 30-mal in 10 Minuten an,
     AP U7 Keller"
Ohne Client-Namen:
    "4c:eb:d6:69:29:28 klopft 30-mal in 10 Minuten an, AP U7 Keller"
Ohne AP:
    "4c:eb:d6:69:29:28 klopft 30-mal in 10 Minuten an, AP unbekannt"
"""
import re

# Welche Regeln zaehlen einen Client, nicht ein Geraet? Bei denen ist
# `indicator` das Subjekt und `device`/`host` der Ort.
WLAN_REGELN = {
    "wlan_anmelde_sturm",
    "wlan_reconnect_schleife",
    "wlan_deauth_sturm",
    "wlan_unbekannte_mac",
}

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.I)


def ist_mac(wert):
    return bool(_MAC.match(str(wert or "").strip()))


def ist_wlan_regel(regel_id):
    return str(regel_id or "") in WLAN_REGELN


def wlan_satz(regel_id, client_name, client_mac, ap_name, anzahl,
              fenster_text, seit_tage=None, gesamt=None):
    """Ein Satz mit getrenntem Subjekt und Ort.

    `client_name` darf None sein - dann steht die MAC.
    `ap_name` darf None sein - dann steht "AP unbekannt".
    """
    # Subjekt: Name mit MAC in Klammern, oder nur die MAC.
    mac = str(client_mac or "").strip()
    name = str(client_name or "").strip()
    if name and mac and not ist_mac(name):
        subjekt = f"{name} ({mac})"
    elif mac and ist_mac(mac):
        subjekt = mac
    elif name:
        subjekt = name
    else:
        subjekt = "Ein Client"

    tat = WAS.get(regel_id)
    if tat:
        try:
            tat = tat.format(anzahl=anzahl or 0, fenster=fenster_text or "kurzer Zeit")
        except Exception:
            tat = tat
    else:
        tat = "faellt im WLAN auf"

    ort = str(ap_name or "").strip()
    if ort and ist_mac(ort):
        ort = None
    ort_teil = f", AP {ort}" if ort else ", AP unbekannt"

    satz = f"{subjekt} {tat}{ort_teil}."

    # Dauer und Gesamtzahl als Nebensatz - nur wenn bekannt.
    zusatz = []
    if seit_tage and int(seit_tage) >= 1:
        tage = int(seit_tage)
        zusatz.append(f"seit {tage} Tag" + ("en" if tage > 1 else ""))
    if gesamt and int(gesamt) > 1:
        zusatz.append(f"{int(gesamt)} Mal")
    if zusatz:
        satz = satz.rstrip(".") + " - " + ", ".join(zusatz) + "."
    return satz


# Was passiert - das Verb. Getrennt von SUBJEKT und ORT.
WAS = {
    "wlan_anmelde_sturm": "klopft {anzahl}-mal in {fenster} an",
    "wlan_reconnect_schleife": "meldet sich {anzahl}-mal an und wieder ab",
    "wlan_deauth_sturm": "erzeugt {anzahl} Abmeldungen in {fenster}",
    "wlan_unbekannte_mac": "meldet sich an, ohne in einem Asset zu stehen",
}


def roaming_verdacht(eintraege, fenster_s=60):
    """Ist das ein AP-Wechsel (Roaming) statt einer Schleife?

    `eintraege` ist eine Liste von {zeit, ap}. Wechselt der Client innerhalb
    von `fenster_s` den AP, ist das normales Mesh-Verhalten.

    Rueckgabe: (ist_roaming, anzahl_ap_wechsel)
    """
    if not eintraege:
        return False, 0
    wechsel = 0
    vorher = None
    for e in eintraege:
        ap = str((e or {}).get("ap") or "").strip()
        if not ap:
            continue
        if vorher is not None and ap != vorher:
            wechsel += 1
        vorher = ap
    # Mehr Wechsel als Beteiligte heisst: er springt. Ein einzelner Wechsel
    # ist ein normales Roaming.
    return wechsel > 1, wechsel


def nur_selber_ap(eintraege):
    """Bleibt der Client am SELBEN AP? Dann ist es eine Schleife.

    Ohne AP-Angabe in den Eintraegen: True (wie bisher zaehlen), aber der
    Aufrufer soll "AP unbekannt" in den Text schreiben.
    """
    aps = {str((e or {}).get("ap") or "").strip() for e in (eintraege or [])}
    aps.discard("")
    return len(aps) <= 1
