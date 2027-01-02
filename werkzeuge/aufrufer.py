#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Zeigt jede Stelle, an der ein Name vorkommt.

Warum: Zweimal an einem Tag hat eine Aenderung an einer Funktion eine andere
Stelle gebrochen, weil niemand die Aufrufer gesehen hat. Dieses Werkzeug
macht aus "ich hoffe, ich habe alles" ein "hier sind die sechs Stellen".

    ./werkzeuge/aufrufer.py _karten_adressen
    ./werkzeuge/aufrufer.py AUFTRAG_TAKT_S
    ./werkzeuge/aufrufer.py text_en --nur-code
    ./werkzeuge/aufrufer.py version_freigeben --ticket

Rueckgabe: 0 wenn gefunden, 1 wenn nichts gefunden (dann ist der Name tot
oder falsch geschrieben - auch das ist eine Antwort).
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ENDUNGEN = (".py", ".ps1", ".sh", ".yaml", ".yml", ".json", ".html", ".js")
AUS = {".git", "data", "__pycache__", "node_modules", ".venv", "venv",
       "sicherung", ".mypy_cache", ".pytest_cache"}


def dateien(wurzel: str, nur_code: bool):
    for basis, ordner, namen in os.walk(wurzel):
        ordner[:] = [o for o in ordner if o not in AUS]
        for name in namen:
            if not name.endswith(ENDUNGEN):
                continue
            if nur_code and not name.endswith((".py", ".ps1", ".sh")):
                continue
            yield os.path.join(basis, name)


def _ast_stellen(pfad, name):
    """-30/31: Python ueber ast einordnen statt Zeilen raten.


    GEMESSEN - `name` in Zeile 1 und `(` in Zeile 2 galt als "sonst"; ein
    Dekorator, eine Attributkette oder ein Text in einem String verfaelschte
    die Zaehlung.

    Gibt {zeile: art} fuer die Stellen zurueck, die ast sicher einordnen
    kann: defs, classes, Zuweisungen, Aufrufe.
    """
    import ast as _ast
    try:
        with open(pfad, encoding="utf-8", errors="replace") as f:
            baum = _ast.parse(f.read())
    except Exception:
        return None          # kein Python oder kaputt: Regex-Rueckfall

    stellen = {}

    def merke(node, art):
        if not hasattr(node, "lineno"):
            return
        for k in range(node.lineno,
                       getattr(node, "end_lineno", node.lineno) + 1):
            stellen[k] = art

    class Sammler(_ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node.name == name:
                merke(node, "def")
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            if node.name == name:
                merke(node, "def")
            self.generic_visit(node)

        def visit_ClassDef(self, node):
            if node.name == name:
                merke(node, "class")
            self.generic_visit(node)

        def visit_Call(self, node):
            f = node.func
            treffer = None
            if isinstance(f, _ast.Name) and f.id == name:
                treffer = f
            elif isinstance(f, _ast.Attribute) and f.attr == name:
                treffer = f
            if treffer is not None:
                merke(node, "aufruf")
            self.generic_visit(node)

    Sammler().visit(baum)
    return stellen


def einordnung(zeile: str, name: str):
    """def / class / Zuweisung / Aufruf / sonst."""
    n = re.escape(name)
    blank = zeile.strip()
    if blank.startswith("#"):
        return "sonst"
    if re.match(rf"\s*(async\s+)?def\s+{n}\b", zeile):
        return "def"
    if re.match(rf"\s*class\s+{n}\b", zeile):
        return "class"
    if re.match(rf"\s*{n}\s*(?::[^=]+)?=", zeile):
        return "wert"
    if re.search(rf"\b{n}\s*\(", zeile):
        return "aufruf"
    return "sonst"


def main() -> int:
    p = argparse.ArgumentParser(description="Alle Stellen eines Namens zeigen.")
    p.add_argument("name", help="Funktion, Variable, Filter, Env-Name …")
    p.add_argument("--repo", default=".", help="Wurzel (Vorgabe: .)")
    p.add_argument("--nur-code", action="store_true",
                   help="nur .py/.ps1/.sh (keine Regeln, Vorlagen, Daten)")
    p.add_argument("--ticket", action="store_true",
                   help="Ausgabe als Block fuer 'Beruehrte Schnittstellen'")
    a = p.parse_args()

    # -29: GEMESSEN - `\b` versagt bei Namen mit Punkt oder

    # Bindestrich: `\bfoo.bar\b` verlangt ein Wortzeichen ausserhalb und
    # scheitert, weil `.` selbst ein Nicht-Wortzeichen ist.
    # Jetzt eigene Grenzen: kein Wortzeichen und kein Punkt davor/danach.
    muster = re.compile(rf"(?<![\w.]){re.escape(a.name)}(?![\w.])")
    treffer = []
    for pfad in dateien(a.repo, a.nur_code):
        ast_stellen = _ast_stellen(pfad, a.name) if pfad.endswith(".py") else None
        try:
            with open(pfad, encoding="utf-8", errors="replace") as f:
                for nr, zeile in enumerate(f, 1):
                    if not muster.search(zeile):
                        continue
                    if ast_stellen is not None:
                        art = ast_stellen.get(nr)
                        if art is None:
                            # In Python: die Zeile enthaelt den Namen, aber
                            # ast kennt sie nicht als def/class/aufruf.
                            # Also ein Verweis (String, Kommentar, Import).
                            art = "sonst"
                    else:
                        art = einordnung(zeile, a.name)
                    treffer.append((os.path.relpath(pfad, a.repo), nr,
                                    art, zeile.strip()[:110]))
        except OSError:
            continue

    if not treffer:
        print(f"kein Vorkommen von {a.name!r} - Name tot oder falsch geschrieben.")
        return 1

    defs = [t for t in treffer if t[2] in ("def", "class", "wert")]
    calls = [t for t in treffer if t[2] == "aufruf"]
    rest = [t for t in treffer if t not in defs and t not in calls]

    if a.ticket:
        print("Beruehrte Schnittstellen:")
        print(f"- {a.name}: {len(defs)} Definition(en), {len(calls)} Aufruf(e), "
              f"{len(rest)} weitere Stelle(n)")
        for pfad, nr, art, _ in defs + calls:
            print(f"  - {pfad}:{nr} ({art})")
        if rest:
            print(f"  - ausserdem {len(rest)} Verweise (Vorlagen, Regeln, Doku)")
        return 0

    def block(titel, menge):
        if not menge:
            return
        print(f"\n{titel} ({len(menge)})")
        for pfad, nr, art, zeile in menge:
            print(f"  {pfad}:{nr:<5} {zeile}")

    block("Definition", defs)
    block("Aufruf", calls)
    block("Verweis", rest)
    print(f"\n{len(treffer)} Stellen insgesamt.")

    if defs and not calls and a.name[0].islower():
        # -32: GEMESSEN - "wird nirgends aufgerufen" kann falsch sein:

        # Alias-Import (`from x import f as g`), dynamische Aufrufe
        # (getattr), Callbacks (`sorted(key=f)`), Dekoratoren.
        print(f"Hinweis: kein statischer Aufruf von {a.name} gefunden - "
              f"Aliase, getattr oder Callbacks sind hier nicht sichtbar.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
