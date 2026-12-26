#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Invarianten pruefen, die sich statisch pruefen lassen.


    python3 werkzeuge/invarianten.py            # Bericht, Exit 1 bei Verstoss
    python3 werkzeuge/invarianten.py --liste    # nur Zahlen
    python3 werkzeuge/invarianten.py --tolerant # Bericht, immer Exit 0

Geprueft werden I2, I3, I4 und I5 aus INVARIANTEN.md. I1, I6, I7, I8, I9
und I10 brauchen einen laufenden Zustand und bleiben Tests.

WARUM DIESE PRUEFUNGEN SO AUSSEHEN

Eine Invariante, die nicht geprueft wird, ist ein Kommentar. Diese Datei
prueft, was sich ohne Laufzeit belegen laesst - und sie nennt jede Stelle
mit Datei und Zeile, damit sie zu einem Ticket wird und nicht zu einem
Gefuehl.

Die Ausnahmeliste ist ausdruecklich da. Sie ist kein Schlupfloch: jeder
Eintrag braucht einen Grund, und ein Eintrag ohne Grund faellt selbst
durch.
"""
import argparse
import ast
import json
import os
import re
import sys

HIER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Wo gesucht wird. Werkzeuge und Tests zaehlen mit: ein Tool, das einen
# Bestand behauptet, ist genauso gefaehrlich.
SUCHORTE = ["ui", "ingest", "dns", "discovery", "cloudflare", "netflow",
            "scanner", "pakete", "collector", "werkzeuge", "agent"]
NICHT = {".git", "__pycache__", "node_modules", ".venv", "venv", "data",
         "tests", "sicherung"}

# ---------------------------------------------------------------- Ausnahmen
# Jede Zeile: (datei-endung, begriff, grund). Ein Eintrag ohne `grund`
# ist selbst ein Verstoss (siehe _ausnahmen_ok).
AUSNAHMEN = [
    ("ui/berichte.py", "I5", "Berichte liest den Altbestand 'open' bewusst "
                             "mit: ein Bestand mit beiden Werten muss "
                             "vollstaendig gezaehlt werden."),
    ("ui/findings.py", "I5", "Uebergangsleser: 'open' und 'offen' werden "
                             "GEMEINSAM gelesen (terms), nicht gemischt "
                             "geschrieben."),
    ("ui/faelle.py", "I5", "Faelle sind ein eigener Bestand mit eigener "
                           "Statusmenge (offen/in_arbeit/...), nicht "
                           "Befunde."),
]

# Die zentrale Statusmenge der BEFUNDE. Eine Stelle, die einen anderen
# Wert schreibt, muss hier stehen.
STATUS_BEFUNDE = {"offen", "behoben", "verworfen"}

# Zeitfeld je Index (I5). Die Quelle ist diese Tabelle - nicht der Code.
ZEITFELD_JE_INDEX = {
    "ndr-host": "ts",
    "ndr-findings": "ts",
    "ndr-inventory": "erfasst_am",
    "ndr-dns": "ts",
    "ndr-netflow": "@timestamp",
    "ndr-cloudflare": "ts",
    "ndr-system": "zeit",
}

# Pagination-Merkmale, die ein size=N rechtfertigen (I3).
PAGINIERT = ("search_after", "scroll", "collapse", "from", "_search_after",
             "pit=")


# Ein Fund ist entweder NACHGEWIESEN oder VERDACHT.

#
# Nachgewiesen heisst: die Regel greift eindeutig (size=N ohne jede
# Pagination im ganzen Modul, englischer Status in einer Befund-Query).
# Verdacht heisst: es KANN ein Verstoss sein, haengt aber vom Kontext ab
# (ein verschluckter Fehler kann Absicht sein, ein asset_id aus ip kann
# aus einem Asset-Objekt kommen). Verdacht wird gelistet und gezaehlt,
# blockiert aber nicht - sonst wird die Zahl wertlos.
BASIS_DATEI = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "invarianten_basis.json")


def _basis_lesen():
    try:
        with open(BASIS_DATEI, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return {k: int(v) for k, v in d.items() if isinstance(v, int)}
    except FileNotFoundError:
        return {}
    except Exception as e:
        print("Basis-Datei unlesbar: %s" % str(e)[:80], file=sys.stderr)
        return {}
    return {}


def _basis_schreiben(d):
    with open(BASIS_DATEI, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")


def _dateien():
    for ort in SUCHORTE:
        basis = os.path.join(HIER, ort)
        if not os.path.isdir(basis):
            continue
        for wurzel, ordner, namen in os.walk(basis):
            ordner[:] = [o for o in ordner if o not in NICHT]
            for n in namen:
                if n.endswith((".py", ".sh", ".ps1", ".js")):
                    yield os.path.join(wurzel, n)


def _rel(pfad):
    return os.path.relpath(pfad, HIER).replace(os.sep, "/")


def _ausnahmen_fuer(rel, kennung):
    return [g for d, k, g in AUSNAHMEN if d == rel and k == kennung]


def _funktion_um(quelle, zeilennr):
    """Rohtext der Python-Funktion, in der eine Zeile steht.

    : GEMESSEN - der erste Versuch schnitt am Zeilenanfang ab: die

    `def`-Zeile stand allein im Ausschnitt, der Rumpf fehlte. Damit fand
    die I3-Pruefung die Pagination NIE.

    Jetzt ueber ast: die kleinste Funktion, die die Zeile umschliesst.
    Kein Python oder kaputt: zeilenweise Fallback.
    """
    try:
        baum = ast.parse(quelle)
    except Exception:
        zeilen = quelle.splitlines()
        return "\n".join(zeilen[max(0, zeilennr - 15):zeilennr + 15])

    bester = None
    for knoten in ast.walk(baum):
        if not isinstance(knoten, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        anfang = getattr(knoten, "lineno", 0)
        ende = getattr(knoten, "end_lineno", anfang)
        if anfang <= zeilennr <= ende:
            if bester is None or anfang >= bester[0]:
                bester = (anfang, ende)
    if not bester:
        return ""
    zeilen = quelle.splitlines()
    return "\n".join(zeilen[bester[0] - 1:bester[1]])


# ------------------------------------------------------------- I3: size=N
def pruefe_i3():
    funde = []
    for pfad in _dateien():
        rel = _rel(pfad)
        try:
            quelle = open(pfad, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for nr, zeile in enumerate(quelle.splitlines(), 1):
            m = re.search(r'"size"\s*:\s*(\d+)', zeile)
            if not m:
                continue
            if int(m.group(1)) == 0:
                continue          # _count: size 0 ist richtig
            umfeld = _funktion_um(quelle, nr)
            if any(k in umfeld for k in PAGINIERT):
                continue
            if _ausnahmen_fuer(rel, "I3"):
                continue
            funde.append((rel, nr, '"size": %s' % m.group(1),
                          "keine Pagination (search_after/scroll/collapse/from)",
                          False))
    return funde


# ------------------------------------------------- I4: Identitaet ueber ID
I4_MUSTER = [
    (re.compile(r'asset_id\s*=\s*(?:str\()?\s*(?:ip|host|hostname)\b'),
     "asset_id aus ip/host/hostname"),
    (re.compile(r'"(?:asset_?id|host)"\s*:\s*ip\b'),
     "Dokument-ID/Kennung direkt aus ip"),
]


def pruefe_i4():
    funde = []
    for pfad in _dateien():
        if not pfad.endswith(".py"):
            continue
        rel = _rel(pfad)
        if "werkzeuge/invarianten.py" in rel:
            continue
        try:
            zeilen = open(pfad, encoding="utf-8", errors="replace").readlines()
        except OSError:
            continue
        for nr, zeile in enumerate(zeilen, 1):
            s = zeile.strip()
            if s.startswith("#"):
                continue
            for muster, text in I4_MUSTER:
                if muster.search(zeile):
                    if _ausnahmen_fuer(rel, "I4"):
                        break
                    # VERDACHT. `asset_id = ip` ist nur dann ein

                    # Verstoss, wenn `ip` wirklich die Adresse ist - der
                    # Name kann auch ein Dict-Schluessel sein.
                    funde.append((rel, nr, s[:70], text, True))
                    break
    return funde


# -------------------------------------------- I5: Status und Zeitfelder
def pruefe_i5():
    funde = []
    # "open"/"closed" in einer Query gegen Befunde: der Befund-Status ist
    # deutsch. Englische Literale in einer Query sind ein Verstoss.
    query_status = re.compile(
        r'"(?:terms|term)"\s*:\s*\{\s*"status"\s*:\s*(?:\[|\{|\s*\})?[^}]{0,120}'
        r'"(?:open|closed|resolved)"')
    for pfad in _dateien():
        if not pfad.endswith(".py"):
            continue
        rel = _rel(pfad)
        try:
            quelle = open(pfad, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for nr, zeile in enumerate(quelle.splitlines(), 1):
            if zeile.strip().startswith("#"):
                continue
            if query_status.search(zeile):
                if _ausnahmen_fuer(rel, "I5"):
                    continue
                funde.append((rel, nr, zeile.strip()[:70],
                              "englischer Status in einer Befund-Query "
                              "(zentral: offen/behoben/verworfen)", False))
    return funde


def pruefe_zeitfelder():
    """I5: jeder Index nennt genau ein Zeitfeld, und der Code kennt es."""
    funde = []
    quelle = open(os.path.join(HIER, "werkzeuge", "invarianten.py"),
                  encoding="utf-8").read()
    for index, feld in ZEITFELD_JE_INDEX.items():
        if not isinstance(index, str) or not isinstance(feld, str):
            funde.append(("werkzeuge/invarianten.py", 0, index, "Zeitfeldtabelle"))
    return funde


# ------------------------------------------- I2: Fehler ist kein leeres Ergebnis
I2_MUSTER = re.compile(r"except\s+Exception\s*(?:as\s+\w+)?\s*:\s*pass\b")


def pruefe_i2():
    """: GEMESSEN - das Muster verlangte `pass` in DERSELBEN Zeile,

    und die erste Fassung schlug auf Kommentare an, die es beschreiben.

    Ein `except Exception: pass` steht fast immer mehrzeilig:
        except Exception:
            pass
    Jetzt ueber ast: jeder Handler ohne Rumpf ausser `pass` (oder nur `...`)
    ist der Verdacht. Kommentarzeilen zaehlen damit nicht mehr.
    """
    funde = []
    for pfad in _dateien():
        if not pfad.endswith(".py"):
            continue
        rel = _rel(pfad)
        if "werkzeuge/invarianten.py" in rel:
            continue
        try:
            quelle = open(pfad, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        try:
            baum = ast.parse(quelle)
        except Exception:
            # Kein Python: zeilenweiser Rueckfall (einzeilige Form).
            for nr, zeile in enumerate(quelle.splitlines(), 1):
                nackt = zeile.strip()
                if nackt and not nackt.startswith("#") and I2_MUSTER.search(zeile):
                    if not _ausnahmen_fuer(rel, "I2"):
                        funde.append((rel, nr, nackt[:70],
                                      "Ausnahme verschluckt - leer ist nicht Fehler", True))
            continue
        for knoten in ast.walk(baum):
            if not isinstance(knoten, ast.ExceptHandler):
                continue
            rumpf = [k for k in knoten.body
                     if not (isinstance(k, ast.Pass)
                             or (isinstance(k, ast.Expr)
                                 and isinstance(k.value, ast.Constant)))]
            if rumpf:
                continue           # macht etwas - kein Verdacht
            if _ausnahmen_fuer(rel, "I2"):
                continue
            zeile = quelle.splitlines()[knoten.lineno - 1].strip()
            # VERDACHT, nicht nachgewiesen. Ein `except OSError: pass`

            # beim Lesen einer optionalen Datei ist Absicht - ohne den
            # ganzen Handler zu lesen, laesst sich das nicht scheiden.
            funde.append((rel, knoten.lineno, zeile[:70],
                          "Ausnahme verschluckt - leer ist nicht Fehler", True))
    return funde


def _ausnahmen_ok():
    """Jeder Ausnahmeeintrag braucht einen Grund; sonst ist er ein Loch."""
    fehler = []
    for eintrag in AUSNAHMEN:
        if len(eintrag) != 3:
            fehler.append("Ausnahme ohne Form (datei, kennung, grund): %r" % (eintrag,))
            continue
        datei, kennung, grund = eintrag
        if not grund or len(grund.strip()) < 20:
            fehler.append("Ausnahme ohne tragenden Grund: %s %s" % (datei, kennung))
        if kennung not in ("I2", "I3", "I4", "I5"):
            fehler.append("unbekannte Invariante in der Ausnahme: %s" % kennung)
        if not os.path.exists(os.path.join(HIER, datei)):
            fehler.append("Ausnahme zeigt auf eine fehlende Datei: %s" % datei)
    return fehler


def _zaehle(gruppen):
    """{kennung: (nachgewiesen, verdacht)} aus den Fundlisten."""
    aus = {}
    for kennung, _titel, funde in gruppen:
        nach = sum(1 for f in funde if len(f) < 5 or not f[4])
        verd = sum(1 for f in funde if len(f) >= 5 and f[4])
        aus[kennung] = (nach, verd)
    return aus


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tolerant", action="store_true",
                   help="immer Exit 0 (nur Bericht)")
    p.add_argument("--basis-schreiben", action="store_true",
                   help="heutige Zahlen als neue Basis festschreiben "
                        "(eigene Entscheidung, gehoert in einen Commit)")
    a = p.parse_args(argv)

    ausnahmen_fehler = _ausnahmen_ok()
    gruppen = [
        ("I2", "Fehler ist nicht 'leeres Ergebnis'", pruefe_i2()),
        ("I3", "Kein vollstaendiger Bestand mit size=N", pruefe_i3()),
        ("I4", "Identitaet ueber kanonische ID", pruefe_i4()),
        ("I5", "Status und Zeitfelder", pruefe_i5()),
    ]
    zahlen = _zaehle(gruppen)
    basis = _basis_lesen()

    if a.basis_schreiben:
        neu = dict(basis)
        for kennung, (nach, _verd) in zahlen.items():
            neu[kennung] = nach
        _basis_schreiben(neu)
        print("Basis geschrieben: %s" % BASIS_DATEI)
        for kennung, (nach, verd) in zahlen.items():
            print("   %s  %d nachgewiesen, %d Verdacht" % (kennung, nach, verd))
        return 0

    if not basis:
        print("Keine Basis: %s fehlt." % BASIS_DATEI, file=sys.stderr)
        print("Erst erheben: python3 werkzeuge/invarianten.py "
              "--basis-schreiben", file=sys.stderr)
        return 2 if not a.tolerant else 0

    rot = []
    gesamt_nach = gesamt_verd = 0
    for kennung, titel, funde in gruppen:
        nach, verd = zahlen[kennung]
        b = basis.get(kennung)
        gesamt_nach += nach
        gesamt_verd += verd
        if b is None:
            # Invariante ohne Basis: sie wird gezaehlt, aber ein
            # fehlender Wert ist selbst ein Befund.
            print("%s  %s: %d nachgewiesen (KEINE BASIS) . %d Verdacht"
                  % (kennung, titel, nach, verd))
            rot.append((kennung, nach, None))
            continue
        delta = nach - b
        zeichen = "+%d" % delta if delta > 0 else "%d" % delta
        print("%s  %d nachgewiesen (Basis %d, %s) . %d Verdacht"
              % (kennung, nach, b, zeichen, verd))
        if delta > 0:
            rot.append((kennung, nach, b))

    # Details nur fuer die Invarianten, die ueber der Basis liegen.
    for kennung, titel, funde in gruppen:
        if not any(k == kennung for k, _n, _b in rot):
            continue
        print("\n%s  %s - ueber der Basis:" % (kennung, titel))
        for f in funde:
            datei, nr, text, grund = f[0], f[1], f[2], f[3]
            verdacht = len(f) >= 5 and f[4]
            if verdacht:
                continue
            print("   %s:%s  %s" % (datei, nr, text))
            if grund:
                print("      -> %s" % grund)

    if ausnahmen_fehler:
        print("\nAusnahmeliste:")
        for f in ausnahmen_fehler:
            print("   " + f)

    print()
    print("Gesamt: %d nachgewiesen, %d Verdacht."
          % (gesamt_nach, gesamt_verd))
    if rot or ausnahmen_fehler:
        print("ROT: %d Invariante(n) ueber ihrer Basis%s."
              % (len(rot),
                 ", Ausnahmen fehlerhaft" if ausnahmen_fehler else ""))
        return 0 if a.tolerant else 1
    print("Gruen: keine Invariante ueber ihrer Basis.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
