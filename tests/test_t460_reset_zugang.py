""" - Rücksetzseite erreichbar, lokaler Weg ehrlich benannt.


Die Seite stand nicht in der Wachen-Liste: genau die Leute, die ihr
Passwort vergessen haben, wurden auf /login geschickt. Ausserdem kommt im
Container auch eine lokale Anfrage vom Docker-Gateway - Weg 1 ist dort
nicht belegbar und muss das sagen.
"""
import json
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, "/src/ui")

import anmeldung


class Req:
    def __init__(self, host):
        self.client = SimpleNamespace(host=host)


class Zugang(unittest.TestCase):
    def test_seite_ist_frei(self):
        self.assertIn("/passwort-vergessen", anmeldung.FREI)

    def test_nur_loopback_ist_lokal(self):
        self.assertTrue(anmeldung._ist_lokal(Req("127.0.0.1")))
        self.assertTrue(anmeldung._ist_lokal(Req("::1")))
        self.assertFalse(anmeldung._ist_lokal(Req("172.17.0.1")))
        self.assertFalse(anmeldung._ist_lokal(Req("10.0.20.5")))

    def test_texte_beider_sprachen(self):
        for sprache in ("de", "en"):
            with open(f"/src/ui/i18n/{sprache}.json", encoding="utf-8") as f:
                daten = json.load(f)
            self.assertIn("reset.local_container", daten, sprache)

    def test_vorlage_nennt_den_grund(self):
        with open("/src/ui/templates/passwort_vergessen.html",
                  encoding="utf-8") as f:
            html = f.read()
        self.assertIn("reset.local_container", html)


if __name__ == "__main__":
    unittest.main()
