"""
nghls - Metadaten je Quelle + Absenderstatistik


Zwei Dinge, die der Collector (noch) nicht kennt und die deshalb hier liegen:

  * **modus** - periodisch oder ereignisgetrieben. Ein ruhiges Home Assistant ist
    der Normalfall, kein Ausfall; „still" wäre dort ein Fehlalarm (Hermes' Befund 1).
  * **erwartet_s** - wie oft eine Quelle normalerweise sendet. Ohne Erwartungswert
    ist „keine Daten" nicht von Normalität zu unterscheiden.

Dazu `tz` und `format` als Felder, obwohl der Collector sie erst mit §5 auswertet -
sie stehen im Formular, damit die Angaben nicht später nachgetragen werden müssen.

Ablage: `data/source_meta.json`. Die Adressen selbst bleiben in `sources.yaml`;
diese Datei ist nur die Beschreibung. Getrennt, weil der Collector nur die Adressen
liest - und weil ein kaputtes Metadatenfeld keinen Scan/Collector stoppen darf.
"""
import json
import os
import settings

META_PATH = "/app/data/source_meta.json"

# Vorschläge je Art (Auftrag §1): Syslog-Gerät 300 s, NAS 3600 s, HA 3600 s,
# AdGuard 60 s. Der Bediener kann sie überschreiben.
VORGABEN = {
    "udm": {"modus": "periodisch", "erwartet_s": 300, "tz": None},
    "unifi-ap": {"modus": "periodisch", "erwartet_s": 300, "tz": None},
    "synology": {"modus": "periodisch", "erwartet_s": 3600, "tz": None},
    "homeassistant": {"modus": "ereignisgetrieben", "erwartet_s": 3600,
                      "tz": None},
    "adguard": {"modus": "periodisch", "erwartet_s": 60, "tz": None},
    "ipfix": {"modus": "periodisch", "erwartet_s": 300, "tz": None},
    # Beide kommen vom selben Geraet (192.0.2.1) wie `udm`, aber in

    # eigenen Formaten. Ohne Eintrag standen sie als "keine Art im Katalog"
    # und hatten keinen Erwartungswert - ein Ausfall waere unsichtbar.
    "udm-client": {"modus": "periodisch", "erwartet_s": 300,
                   "tz": None},
    "udm-firewall": {"modus": "periodisch", "erwartet_s": 300,
                     "tz": None},
    # Die Fritzbox schickt nur auf Anforderung (Collector fragt). Steht hier,
    # damit die Quellenseite sie nicht als "still" meldet.
    "pihole": {"modus": "periodisch", "erwartet_s": 900, "tz": None},
    "cloudflare": {"modus": "periodisch", "erwartet_s": 3600, "tz": None},
    "agent": {"modus": "ereignisgetrieben", "erwartet_s": 3600, "tz": None},
    "fritzbox": {"modus": "periodisch", "erwartet_s": 300,
                 "tz": None},
}

MODI = ("periodisch", "ereignisgetrieben")
ZEITZONEN = ("Europe/Berlin", "Europe/London", "UTC", "Europe/Zurich",
             "Europe/Vienna", "America/New_York")
FORMATE = ("RFC 3164 (BSD)", "RFC 5424", "JSON", "unbekannt")


def laden():
    try:
        with open(META_PATH, encoding="utf-8") as fh:
            daten = json.load(fh)
        return daten if isinstance(daten, dict) else {}
    except Exception:
        return {}


def speichern(daten):
    os.makedirs(os.path.dirname(META_PATH), exist_ok=True)
    tmp = META_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(daten, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, META_PATH)


def fuer(kind):
    """Metadaten einer Art: gespeicherte Werte über Vorgaben."""
    meta = dict(VORGABEN.get(kind, {"modus": "periodisch", "erwartet_s": 300,
                                    "tz": None}))
    meta.update(laden().get(kind) or {})
    if not meta.get("tz"):
        meta["tz"] = settings.get("DISPLAY_TZ") or "UTC"
    meta.setdefault("name", "")
    meta.setdefault("format", "unbekannt")
    meta.setdefault("unparsed", True)
    return meta


def gesetzt_tz(kind):
    """Nur wenn die Zone ausdrücklich gesetzt wurde (nicht die Vorgabe).

    Nötig, weil seit Harrys 707538a zusätzlich ein `zonen:`-Block in
    sources.yaml steht: gemessene Werte dort (z. B. `udm: utc`) dürfen nicht von
    den Vorgaben überschrieben werden - erst eine bewusste Änderung gewinnt.
    """
    return (laden().get(kind) or {}).get("tz")


def setzen(kind, werte):
    """Einzelne Felder je Art speichern. Unbekannte Felder werden ignoriert."""
    erlaubt = {"name", "modus", "erwartet_s", "tz", "format", "unparsed"}
    daten = laden()
    ziel = dict(daten.get(kind) or {})
    for k, v in (werte or {}).items():
        if k not in erlaubt:
            continue
        if k == "erwartet_s":
            try:
                v = int(v)
            except Exception:
                return False, "erwartet_s ist keine Zahl"
            if v < 10 or v > 604800:
                return False, "erwartet_s muss zwischen 10 s und 7 Tagen liegen"
        if k == "modus" and v not in MODI:
            return False, "modus: periodisch oder ereignisgetrieben"
        if k == "tz" and v not in ZEITZONEN:
            return False, "unbekannte Zeitzone"
        ziel[k] = v
    daten[kind] = ziel
    speichern(daten)
    return True, ""


def zustand(alter_s, erwartet_s, modus, je_gesehen=True):
    """Ampel nach dem Auftrag - relativ zur Erwartung, nicht fest bei 30 Minuten.

    grün:  < 2 × erwartet     gelb: < 5 × erwartet
    rot:   ≥ 5 × erwartet oder nie gesehen
    grau:  angelegt, noch nie Daten („wartet auf erste Zeile")
    """
    if not je_gesehen or alter_s is None:
        return "grau"
    if modus == "ereignisgetrieben":
        # Stille ist hier normal; erst nach 30 Tagen ist es ein Hinweis.
        return "ok" if alter_s < 30 * 86400 else "warn"
    try:
        e = max(10, int(erwartet_s))
    except Exception:
        e = 300
    if alter_s < 2 * e:
        return "ok"
    if alter_s < 5 * e:
        return "warn"
    return "still"
