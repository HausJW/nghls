# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Regelwerk - YAML laden, pruefen, ausfuehren.


Regeln stehen als YAML in rules/. Eine neue Regel ist eine neue Datei, keine
Codeaenderung.

Kein PyYAML: Das Regelformat ist bewusst einfach (Skalare, Listen, verschachtelte
Maps). Ein eigener Parser sind 80 Zeilen und keine neue Abhaengigkeit - derselbe
Grund wie bei settings.py.
"""
import json
import os
import re

import cache
import settings

client = None
RULES_DIR = os.getenv("RULES_DIR", "/app/rules")

# Die fuenf Typen. Mehr nicht - jeder weitere Typ ist eine neue Fehlerquelle.
# "sequence" ist im Auswerter nicht implementiert. Eine Regel dieses

# Typs wird beim Laden als "unbekannter Typ" abgelehnt (status kaputt),
# nicht als aktiv-und-stumm geführt.
TYPES = {"threshold", "distinct", "ratio", "interval", "match"}

PFLICHTFELDER = ["id", "title", "level", "weight", "type", "source", "text"]


# ---------------------------------------------------------------- YAML-Parser
def _typ(wert):
    """'25' -> 25, 'true' -> True, '[a, b]' -> ['a','b'], sonst String."""
    w = wert.strip()
    if not w:
        return None
    if w in ("true", "True", "yes"):
        return True
    if w in ("false", "False", "no"):
        return False
    if w in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", w):
        return int(w)
    if re.fullmatch(r"-?\d+\.\d+", w):
        return float(w)
    if w.startswith("[") and w.endswith("]"):
        innen = w[1:-1].strip()
        if not innen:
            return []
        return [_typ(t) for t in innen.split(",")]
    if (w.startswith('"') and w.endswith('"')) or \
       (w.startswith("'") and w.endswith("'")):
        return w[1:-1]
    return w


def parse_yaml(text):
    """Minimaler YAML-Parser: Maps, Listen, Skalare. Reicht fuer Regeldateien."""
    zeilen = []
    for roh in text.split("\n"):
        if not roh.strip() or roh.lstrip().startswith("#"):
            continue
        einzug = len(roh) - len(roh.lstrip())
        zeilen.append((einzug, roh.strip()))

    def block(start, einzug):
        """Liest einen Block ab Position start mit gegebenem Einzug."""
        ergebnis = {}
        liste = []
        i = start
        ist_liste = i < len(zeilen) and zeilen[i][1].startswith("- ")

        while i < len(zeilen):
            e, inhalt = zeilen[i]
            if e < einzug:
                break
            if e > einzug:
                i += 1
                continue

            if ist_liste:
                if not inhalt.startswith("- "):
                    break
                wert = inhalt[2:].strip()
                if ":" in wert and not wert.startswith(("[", "'", '"')):
                    # "- key: value" -> Map in der Liste
                    k, _, v = wert.partition(":")
                    eintrag = {k.strip(): _typ(v)}
                    i += 1
                    # Folgezeilen mit groesserem Einzug gehoeren dazu
                    while i < len(zeilen) and zeilen[i][0] > einzug:
                        e2, i2 = zeilen[i]
                        if ":" in i2:
                            k2, _, v2 = i2.partition(":")
                            eintrag[k2.strip()] = _typ(v2)
                        i += 1
                    liste.append(eintrag)
                else:
                    liste.append(_typ(wert))
                    i += 1
            else:
                if ":" not in inhalt:
                    i += 1
                    continue
                key, _, rest = inhalt.partition(":")
                key = key.strip()
                rest = rest.strip()
                if rest:
                    ergebnis[key] = _typ(rest)
                    i += 1
                else:
                    # Verschachtelter Block
                    naechster = i + 1
                    if naechster < len(zeilen) and zeilen[naechster][0] > einzug:
                        wert, i = block(naechster, zeilen[naechster][0])
                        ergebnis[key] = wert
                    else:
                        ergebnis[key] = None
                        i += 1
        return (liste if ist_liste else ergebnis), i

    ergebnis, _ = block(0, 0) if zeilen else ({}, 0)
    return ergebnis


# ---------------------------------------------------------------- Laden
class RuleError(Exception):
    """Eine Regel ist kaputt. Wird gemeldet, bricht aber nicht den Start ab."""


def _pruefe(regel, datei):
    """Prueft Pflichtfelder und Typ. Gibt eine Liste von Problemen."""
    probleme = []
    for feld in PFLICHTFELDER:
        if feld not in regel or regel[feld] in (None, ""):
            probleme.append(f"Pflichtfeld '{feld}' fehlt")
    typ = regel.get("type")
    if typ and typ not in TYPES:
        probleme.append(f"unbekannter Typ '{typ}' (erlaubt: {', '.join(sorted(TYPES))})")
    # Typabhaengige Felder duerfen oben ODER unter `when` stehen. Die Regeln
    # lesen sich besser, wenn Schwellen bei den Bedingungen stehen.
    def hat(feld):
        return regel.get(feld) is not None or \
               (isinstance(regel.get("when"), dict)
                and regel["when"].get(feld) is not None)

    if typ in ("threshold", "distinct", "interval") and not hat("count_min"):
        probleme.append(f"Typ '{typ}' braucht 'count_min'")
    if typ == "ratio" and not hat("factor"):
        probleme.append("Typ 'ratio' braucht 'factor'")
    if not isinstance(regel.get("weight"), (int, float)):
        probleme.append("'weight' muss eine Zahl sein")
    return probleme


def lade(datei_pfad):
    """Eine Regeldatei laden. Gibt (regel, probleme) zurueck."""
    try:
        with open(datei_pfad, encoding="utf-8") as f:
            text = f.read()
    except Exception as e:
        raise RuleError(f"{os.path.basename(datei_pfad)}: nicht lesbar ({e})")
    try:
        regel = parse_yaml(text)
    except Exception as e:
        raise RuleError(f"{os.path.basename(datei_pfad)}: YAML kaputt ({e})")
    if not isinstance(regel, dict) or not regel:
        raise RuleError(f"{os.path.basename(datei_pfad)}: leer oder keine Map")
    probleme = _pruefe(regel, datei_pfad)
    return regel, probleme


# Herkunft der Regel - Netz, Agent, System oder importiert (Sigma).

# Eine Regel ohne gültige Familie wird geladen, aber als „unbekannt" geführt.
FAMILIEN = ("netz", "agent", "system", "extern", "unbekannt")

# Techniken der Sigma-Regeln stehen nicht in jeder YAML - der Import

# hat sie frueher verworfen. Die Karte daneben (sigma_id -> [T...]) wird von
# werkzeuge/sigma_import/mitre_karte.py erzeugt und hier beim Laden dazugenommen.
MITRE_KARTE = "sigma_mitre.json"


def familie(regel):
    f = str((regel or {}).get("familie") or "").strip().lower()
    return f if f in FAMILIEN else "unbekannt"


def mitre_karte(verzeichnis=None):
    """sigma_id -> [T...] aus `sigma_mitre.json`; fehlt sie, bleibt es leer."""
    d = verzeichnis or RULES_DIR
    try:
        with open(os.path.join(d, MITRE_KARTE), encoding="utf-8") as f:
            daten = json.load(f)
    except Exception:
        return {}
    return daten if isinstance(daten, dict) else {}


def alle(verzeichnis=None):
    """Alle Regeln laden. Kaputte Dateien werden gemeldet, nicht geworfen.

    A-201: Eine kaputte Regel darf den Start nicht verhindern. Sie erscheint
    mit `status: kaputt` und wird nicht ausgefuehrt - sichtbar, nicht stumm.

    Die 1.090 Dateien zu lesen und zu parsen kostet 0,6 s je Seitenaufruf.
    Der Abdruck aus Anzahl und jüngster Änderungszeit macht den Zwischenspeicher
    von selbst ungültig, sobald eine Regel dazukommt oder bearbeitet wird.
    """
    d = verzeichnis or RULES_DIR
    try:
        namen = sorted(n for n in os.listdir(d) if n.endswith((".yaml", ".yml")))
        neu = max(os.path.getmtime(os.path.join(d, n)) for n in namen)
        # Die Karte aendert sich unabhaengig von den Regeln - ihr Alter gehoert
        # in denselben Abdruck, sonst bliebe die Seite nach einem Neuimport alt.
        try:
            karte_neu = os.path.getmtime(os.path.join(d, MITRE_KARTE))
        except OSError:
            karte_neu = 0.0
        abdruck = (d, len(namen), neu, karte_neu)
    except Exception:
        return _alle_berechnen(verzeichnis)
    return cache.hole(f"regeln:{abdruck}", 600,
                      lambda: _alle_berechnen(verzeichnis))


def _alle_berechnen(verzeichnis=None):
    d = verzeichnis or RULES_DIR
    regeln = []
    probleme = []

    if not os.path.isdir(d):
        print(f"[rules] Verzeichnis {d} fehlt", flush=True)
        return [], [{"datei": d, "probleme": ["Verzeichnis existiert nicht"]}]

    karte = mitre_karte(d)
    for name in sorted(os.listdir(d)):
        if not name.endswith((".yaml", ".yml")):
            continue
        pfad = os.path.join(d, name)
        try:
            regel, pr = lade(pfad)
        except RuleError as e:
            probleme.append({"datei": name, "probleme": [str(e)]})
            regeln.append({"id": name.rsplit(".", 1)[0], "status": "kaputt",
                           "datei": name, "title": "(nicht ladbar)"})
            continue

        if pr:
            probleme.append({"datei": name, "probleme": pr})
            regel["status"] = "kaputt"
        else:
            regel["status"] = ("aktiv" if ist_aktiv(regel.get("id"), regel) else "aus")
        regel["datei"] = name
        # Technik aus der Karte, wenn die YAML selbst keine traegt.

        if not regel.get("mitre") and regel.get("sigma_id"):
            regel["mitre"] = karte.get(str(regel["sigma_id"]).strip().lower()) or []
        fam = familie(regel)
        if fam == "unbekannt":
            print(f"[rules] {name}: keine gültige familie - als 'unbekannt' "
                  f"geführt", flush=True)
        regel["familie"] = fam
        regeln.append(regel)

    return regeln, probleme


def ist_aktiv(regel_id, regel=None):
    """A-204: Jede Regel ueber RULE_<ID>_ENABLED abschaltbar. Standard: true.

    : Importierte Regeln tragen `enabled:` in der YAML. Der Schalter auf

    /rules (Datei/Umgebung) gewinnt davor.
    """
    if not regel_id:
        return False
    name = f"RULE_{regel_id.upper().replace('-', '_')}_ENABLED"
    # Über settings, nicht über os.getenv: so wirkt der Schalter auf /rules
    # sofort (Datei vor Umgebung vor Standard), ohne den Container neu zu starten.
    wert = settings.get(name, None)
    if wert is not None:
        if isinstance(wert, bool):
            return wert
        return str(wert).strip().lower() not in ("0", "false", "no", "off", "")
    if regel is not None and regel.get("enabled") is not None:
        return bool(regel.get("enabled"))
    return True


def finde(regel_id, verzeichnis=None):
    regeln, _ = alle(verzeichnis)
    for r in regeln:
        if r.get("id") == regel_id:
            return r
    return None


def zaehle(verzeichnis=None):
    """Kurzstatistik fuer das Ladeprotokoll."""
    regeln, probleme = alle(verzeichnis)
    return {
        "gesamt": len(regeln),
        "aktiv": sum(1 for r in regeln if r.get("status") == "aktiv"),
        "aus": sum(1 for r in regeln if r.get("status") == "aus"),
        "kaputt": sum(1 for r in regeln if r.get("status") == "kaputt"),
        "probleme": probleme,
    }
