# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - ausgelieferte Shell-Skripte müssen laufen.


Anlass: in einer Kopie von `agent/macos/install.sh` stand
`"$BASIS/healthZ“` - ein Z zu viel und ein typografisches
Anführungszeichen statt eines geraden. bash bricht daran ab, bevor der
Installer irgendetwas tut, und der Fehler ist im Browser kaum zu sehen.

Dieser Test prüft alle ausgelieferten `.sh`:

1. `bash -n` - Syntax.
2. Keine typografischen Anführungszeichen (`“ ” „ ‚ ‘`), kein
   geschütztes Leerzeichen. Die entstehen beim Kopieren aus einem
   Textprogramm und sind in Shell-Code immer falsch.
3. Jeder `curl`-Aufruf auf `healthz` schreibt es klein - der Endpunkt heisst
   `/healthz`, nicht `/healthZ`.

Kein Netz, keine Datenbank. Aufruf:

    python3 tests/test_skripte.py
"""
import os
import re
import subprocess
import sys
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
WURZEL = os.path.join(HIER, "..")

VERBOTEN = {
    "\u201c": "typografisches Anführungszeichen (links)",
    "\u201d": "typografisches Anführungszeichen (rechts)",
    "\u201e": "deutsches Anführungszeichen unten",
    "\u2018": "einfaches Anführungszeichen (links)",
    "\u2019": "einfaches Anführungszeichen (rechts)",
    "\u00a0": "geschütztes Leerzeichen",
}

fehler = []


def check(name, bedingung, hinweis=""):
    if bedingung:
        print(f"  ok   {name}")
    else:
        print(f"  FEHL {name} {hinweis}")
        fehler.append(name)


def skripte():
    for wurzel, _, dateien in os.walk(WURZEL):
        if "/.git" in wurzel or "/sicherung" in wurzel:
            continue
        for d in dateien:
            if d.endswith(".sh"):
                yield os.path.join(wurzel, d)


def main():
    print("Shell-Skripte")
    alle = sorted(skripte())
    check("mindestens ein Skript gefunden", bool(alle))

    for pfad in alle:
        kurz = os.path.relpath(pfad, WURZEL)
        with open(pfad, encoding="utf-8") as f:
            text = f.read()

        p = subprocess.run(["bash", "-n", pfad], capture_output=True, text=True)
        check(f"{kurz}: Syntax", p.returncode == 0,
              (p.stderr or "").strip().splitlines()[-1] if p.stderr else "")

        treffer = [f"{z}/{name}" for z, name in VERBOTEN.items() if z in text]
        check(f"{kurz}: keine typografischen Zeichen", not treffer,
              ", ".join(treffer))

        # Die Regel dreht sich um. Gemessen:

        #   GET /health  -> 200
        #   GET /healthz -> 401   (die Wache greift; ein 401 sieht aus
        #                          wie ein Netzausfall)
        # Die Installer fragen deshalb /health. Verboten ist jetzt
        # /healthz - das war die Falle.
        for zeile in text.splitlines():
            z = zeile.lower()
            if z.lstrip().startswith("#"):
                continue
            if "healthz" in z:
                check(f"{kurz}: fragt /healthz statt /health", False,
                      f"→ {zeile.strip()[:80]}")

    print()
    if fehler:
        print(f"{len(fehler)} Fehler")
        return 1
    print("alles grün")
    return 0


# Der Prüfstand ruft `python -m unittest tests.<modul>`. Ohne TestCase

# fand unittest hier nichts und endete mit "NO TESTS RAN" (Exit 5), obwohl
# die Prüfungen nie liefen.
class SkripteTest(unittest.TestCase):
    def test_skripte(self):
        self.assertEqual(main(), 0)


if __name__ == "__main__":
    sys.exit(main())
