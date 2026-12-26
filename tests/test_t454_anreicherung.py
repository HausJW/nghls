""" - Anreicherungsquellen liefern Namen, keinen Ereignisstrom.


UniFi, Proxmox und FRITZ!Box schreiben keine Syslog-Zeilen; ein
Ereigniszaehler bleibt dort fuer immer 0. Der Zustand kommt deshalb aus
dem Bestand: wie viele Geraete wurden benannt, und wann zuletzt.
"""
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/src/ui")

import sources_page as sp


def iso(vor_minuten):
    return (datetime.now(timezone.utc)
            - timedelta(minutes=vor_minuten)).isoformat()


class FakeClient:
    def __init__(self, gesamt=37, benannt=34, letzte="2026-01-01T00:00:00Z"):
        self.gesamt, self.benannt, self.letzte = gesamt, benannt, letzte

    def search(self, index=None, body=None):
        return {"hits": {"total": {"value": self.gesamt}},
                "aggregations": {"letzte": {
                    "value_as_string": self.letzte}}}

    def count(self, index=None, body=None):
        return {"count": self.benannt}


class Anreicherung(unittest.TestCase):
    def setUp(self):
        sp._ANR_CACHE.clear()

    def test_frisch(self):
        sp.sources_api.client = FakeClient(letzte=iso(2))
        a = sp._anreicherung("unifi")
        self.assertEqual(a["gesamt"], 37)
        self.assertEqual(a["benannt"], 34)
        self.assertEqual(sp._zustand_anreicherung(a, True), "namen")
        text = sp._anreicherung_text(a)
        self.assertIn("34 von 37 benannt", text)
        self.assertIn("vor 2 Min", text)

    def test_ueber_15_minuten(self):
        sp.sources_api.client = FakeClient(letzte=iso(20))
        a = sp._anreicherung("fritzbox")
        self.assertEqual(sp._zustand_anreicherung(a, True), "namen_alt")
        self.assertEqual(sp._anreicherung_text(a),
                         "seit 20 Min keine Namen")

    def test_ohne_zugang(self):
        sp.sources_api.client = FakeClient()
        a = sp._anreicherung("proxmox")
        self.assertEqual(sp._zustand_anreicherung(a, False), "leer")

    def test_keine_namen(self):
        sp.sources_api.client = FakeClient(benannt=0, letzte=iso(1))
        a = sp._anreicherung("unifi")
        self.assertEqual(sp._zustand_anreicherung(a, True), "gespeichert")

    def test_ereignisquelle_bleibt(self):
        self.assertEqual(sp._zustand_quelle(5, 0, True), "liefert")
        self.assertEqual(sp._zustand_quelle(0, 0, True, token=True), "token")

    def test_fehler_liefert_keinen_zustand(self):
        class Kaputt:
            def search(self, **kw):
                raise Exception("Index nicht erreichbar")

            def count(self, **kw):
                raise Exception("Index nicht erreichbar")
        sp.sources_api.client = Kaputt()
        a = sp._anreicherung("unifi")
        self.assertIsNone(a)
        self.assertEqual(sp._zustand_anreicherung(a, True), "gespeichert")


if __name__ == "__main__":
    unittest.main()
