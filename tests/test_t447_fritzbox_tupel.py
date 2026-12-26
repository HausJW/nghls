""": pruefe_fritzbox muss Tupel aus Fritzbox.hosts vertragen.


Gemessen auf .117: /sources/karte/fritzbox endete mit 500, sobald die Box
Geraete lieferte - AttributeError: 'tuple' object has no attribute 'get'.
"""
import os
import sys
import types
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HIER, "..", "ui"))


class FakeBox:
    """Antwortet wie die echte Box, aber ohne Netz."""

    letzter_fehler = None
    modus = "bridge"

    def __init__(self, *a, **k):
        pass

    def erkenne(self):
        return True

    def modus_text(self):
        return "bridge"

    def hosts(self):
        return [("aa:bb:cc:dd:ee:01", "10.0.0.2", True, "laptop"),
                ("aa:bb:cc:dd:ee:02", None, False, None),
                ("aa:bb:cc:dd:ee:03", "10.0.0.3", True, "drucker")]


class FakeBoxDict(FakeBox):
    def hosts(self):
        return [{"mac": "aa:bb", "ip": "10.0.0.2", "name": "laptop"},
                {"mac": "cc:dd", "ip": None, "name": ""}]


class FakeBoxLeer(FakeBox):
    def hosts(self):
        return []


def _modul(klasse):
    m = types.ModuleType("fritzbox")
    m.Fritzbox = klasse
    sys.modules["fritzbox"] = m


class FritzboxTupel(unittest.TestCase):
    def setUp(self):
        import einrichtung
        self.e = einrichtung

    def test_tupel_zaehlt_namen(self):
        _modul(FakeBox)
        ok, text = self.e.pruefe_fritzbox("http://10.0.0.1:49000", "u", "p")
        self.assertTrue(ok, text)
        self.assertIn("3 Geraet(e)", text)
        self.assertIn("mit Namen: 2", text)

    def test_woerterbuch_geht_auch(self):
        _modul(FakeBoxDict)
        ok, text = self.e.pruefe_fritzbox("http://10.0.0.1:49000", "u", "p")
        self.assertTrue(ok, text)
        self.assertIn("mit Namen: 1", text)

    def test_leer_bleibt_fehler(self):
        _modul(FakeBoxLeer)
        ok, text = self.e.pruefe_fritzbox("http://10.0.0.1:49000", "u", "p")
        self.assertFalse(ok)
        self.assertIn("LEER", text)


if __name__ == "__main__":
    unittest.main()
