""": DNS_QUELLEN schreibt die gespeicherte Quelle fort, nicht pihole."""

import os
import sys
import unittest

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HIER, "..", "ui"))

import einrichtung


class Quellenliste(unittest.TestCase):
    def setUp(self):
        self._lesen = einrichtung.quellen_lesen
        self._schreiben = einrichtung.quellen_schreiben
        self.datei = {}

    def tearDown(self):
        einrichtung.quellen_lesen = self._lesen
        einrichtung.quellen_schreiben = self._schreiben

    def _mit(self, liste):
        self.datei = {"DNS_QUELLEN": liste} if liste is not None else {}
        einrichtung.quellen_lesen = lambda: dict(self.datei)
        einrichtung.quellen_schreiben = lambda d: self.datei.update(d)
        return self.datei

    def test_adguard_ergaenzt_sich_selbst(self):
        self._mit("pihole")
        self.assertEqual(einrichtung.dns_quellen_mit("adguard"), "pihole,adguard")

    def test_leere_liste(self):
        self._mit(None)
        self.assertEqual(einrichtung.dns_quellen_mit("adguard"), "adguard")

    def test_keine_dublette(self):
        self._mit("adguard")
        self.assertEqual(einrichtung.dns_quellen_mit("adguard"), "adguard")

    def test_abschalten_entfernt_nur_eigenen_eintrag(self):
        self._mit("adguard,pihole")
        self.assertEqual(einrichtung.dns_quellen_ohne("pihole"), "adguard")

    def test_abschalten_letzte_quelle(self):
        self._mit("pihole")
        self.assertEqual(einrichtung.dns_quellen_ohne("pihole"), "")

    def test_aus_zugang_erkennt_beide(self):
        self._mit(None)
        self.datei.update({"ADGUARD_URL": "https://a", "PIHOLE_URL": "http://p"})
        self.assertEqual(sorted(einrichtung.dns_quellen_aus_zugang()),
                         ["adguard", "pihole"])

    def test_aus_zugang_ohne_adresse(self):
        self._mit(None)
        self.assertEqual(einrichtung.dns_quellen_aus_zugang(), [])

if __name__ == "__main__":
    unittest.main()
