""" - keine Beispielzahlen aus der Vorlage im Markup."""

import os
import re
import sys
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402

BEISPIELE = ("1.269.887", "1269887")
DATEIEN = ("index.html", "_nav.html", "_warnbalken.html", "_leerzustand.html")


class Beispiele(unittest.TestCase):
    def test_keine_beispielzahlen_in_den_vorlagen(self):
        for name in DATEIEN:
            with open(f"/src/ui/templates/{name}", encoding="utf-8") as f:
                text = f.read()
            for b in BEISPIELE:
                self.assertNotIn(b, text, name)

    def test_balken_zeigt_uebergebene_zahlen(self):
        html = _anwendung.env.get_template("_warnbalken.html").render(
            gestoert=3, total=7)
        self.assertIn("3 von 7", html)
        for b in ("97", "231", "43"):
            self.assertIsNone(re.search(rf"\b{b}\b", html), b)


if __name__ == "__main__":
    unittest.main()
