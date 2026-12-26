""" - Rollenwechsel: 303 mit Begruendung statt 500.


Der Fehlerfall baute die Detailseite von Hand zusammen und vergass dabei
`ereignisse` - Jinja warf, der Nutzer sah „Internal Server Error" statt des
Grundes. Jetzt geht auch der Fehlerfall ueber die Detailseite.
"""
import sys
import unittest
import urllib.parse

sys.path.insert(0, "/src/ui")

import assets


class Rollenwechsel(unittest.TestCase):
    def setUp(self):
        self.alt = assets._rolle_setzen

    def tearDown(self):
        assets._rolle_setzen = self.alt

    def test_ungueltige_rolle_zeigt_grund(self):
        assets._rolle_setzen = lambda ip, role, note="": (
            False, "Unbekannte Rolle 'quatsch'. Erlaubt: server, client.")
        r = assets.set_asset_role(None, "10.0.0.1", "quatsch", "")
        self.assertEqual(r.status_code, 303)
        ziel = urllib.parse.unquote(r.headers.get("location", ""))
        self.assertIn("error=", ziel)
        self.assertIn("quatsch", ziel)
        self.assertIn("/assets/10.0.0.1", ziel)

    def test_gueltige_rolle_leitet_auf_seite(self):
        assets._rolle_setzen = lambda ip, role, note="": (True, None)
        r = assets.set_asset_role(None, "10.0.0.1", "server", "")
        self.assertEqual(r.status_code, 303)
        self.assertIn("saved=1", r.headers.get("location", ""))

    def test_fehlendes_asset_kein_stacktrace(self):
        assets._rolle_setzen = lambda ip, role, note="": (
            False, "Asset nicht gefunden")
        r = assets.set_asset_role(None, "10.9.9.9", "server", "")
        self.assertEqual(r.status_code, 303)
        self.assertIn("error=Asset%20nicht%20gefunden",
                      r.headers.get("location", ""))


if __name__ == "__main__":
    unittest.main()
