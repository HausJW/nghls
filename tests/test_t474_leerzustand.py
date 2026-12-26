""" - leerer Index zeigt einen Grund, keine nackte Null."""

import os
import sys
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402


class Leer(unittest.TestCase):
    def test_grund_steht_da(self):
        html = _anwendung.env.get_template("_leerzustand.html").render(
            titel="Keine Ereignis-Zahlen messbar",
            grund="ndr-syslog ist nicht lesbar.")
        self.assertIn("Keine Ereignis-Zahlen messbar", html)
        self.assertIn("ndr-syslog ist nicht lesbar", html)
        self.assertNotIn(">0<", html)

    def test_index_bindet_den_leerzustand_ein(self):
        with open("/src/ui/templates/index.html", encoding="utf-8") as f:
            quelle = f.read()
        self.assertIn("_leerzustand.html", quelle)


if __name__ == "__main__":
    unittest.main()
