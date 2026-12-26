""" - Der Warnbalken zählt die Quellen, statt eine Zahl zu behaupten."""

import os
import sys
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402


def balken(gestoert, total):
    return _anwendung.env.get_template("_warnbalken.html").render(
        gestoert=gestoert, total=total)


class Status(unittest.TestCase):
    def test_zaehlt_die_uebergebenen_quellen(self):
        html = balken(2, 9)
        self.assertIn("2 von 9", html)
        self.assertIn("/system", html)

    def test_andere_zahlen_andern_den_text(self):
        self.assertIn("5 von 12", balken(5, 12))
        self.assertNotIn("2 von 9", balken(5, 12))

    def test_ohne_stoerung_kein_balken(self):
        self.assertEqual(balken(0, 9).strip(), "")


if __name__ == "__main__":
    unittest.main()
