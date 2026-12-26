""" - Passwort zuruecksetzen: am Geraet selbst und per Einmalcode.


Zwei Wege ohne alte Anmeldung: Gegenstelle 127.0.0.1/::1, oder ein
8-stelliger Einmalcode (15 Minuten, einmal gueltig). Jeder Vorgang wird
protokolliert - der Code nie.
"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, "/src/ui")

import anmeldung


class Tpl:
    def __init__(self):
        self.name = None
        self.ctx = None

    def TemplateResponse(self, name, ctx, **kw):
        self.name, self.ctx = name, ctx
        return name


class Req:
    def __init__(self, host="127.0.0.1", form=None):
        self.client = SimpleNamespace(host=host)
        self._form = form or {}
        self.cookies = {}
        self.headers = {}
        self.url = SimpleNamespace(scheme="http")

    async def form(self):
        return self._form


def lese(pfad):
    with open(pfad, encoding="utf-8") as f:
        return json.load(f)


class Reset(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nghls-t458-")
        anmeldung.DATA_DIR = self.tmp
        anmeldung.ANMELDUNG_DATEI = os.path.join(self.tmp, "anmeldung.json")
        anmeldung.SECRET_DATEI = os.path.join(self.tmp, "sitzung.secret")
        anmeldung.CODE_DATEI = os.path.join(self.tmp, "passwortcode.json")
        anmeldung.PROTOKOLL_DATEI = os.path.join(
            self.tmp, "anmeldung-protokoll.json")
        anmeldung.templates = Tpl()
        # Der Testharness schaltet die Anmeldepflicht aus; hier wird sie
        # gebraucht, sonst leiten die Routen auf / um.
        anmeldung.pflicht = lambda: True
        anmeldung.einrichten("altes-passwort-123")

    def token(self):
        return anmeldung.sitzung_token("admin")

    def test_lokal_aendert_das_passwort(self):
        tok = self.token()
        self.assertEqual(anmeldung.sitzung_lesen(tok), "admin")
        neu = "neues-passwort-456"
        r = asyncio.run(anmeldung.vergessen(Req(form={
            "passwort": neu, "passwort2": neu})))
        self.assertEqual(getattr(r, "status_code", None), 303)
        daten = anmeldung.lade_anmeldung()
        self.assertTrue(anmeldung.pruefe_passwort(neu, daten))
        self.assertFalse(anmeldung.pruefe_passwort("altes-passwort-123", daten))
        # -5: bestehende Sitzungen sind ungueltig.

        self.assertIsNone(anmeldung.sitzung_lesen(tok))
        letzte = anmeldung.letzte_aenderung()
        self.assertEqual(letzte["weg"], "lokal")
        self.assertEqual(letzte["ergebnis"], "geaendert")

    def test_von_aussen_ohne_code(self):
        r = asyncio.run(anmeldung.vergessen(Req(
            host="10.0.0.5",
            form={"passwort": "neues-passwort-456",
                  "passwort2": "neues-passwort-456"})))
        self.assertEqual(r, "passwort_vergessen.html")
        self.assertFalse(anmeldung.pruefe_passwort(
            "neues-passwort-456", anmeldung.lade_anmeldung()))
        self.assertEqual(anmeldung.letzte_aenderung()["ergebnis"],
                         "Code ungueltig")

    def test_einmalcode_gilt_genau_einmal(self):
        code = anmeldung.code_erzeugen()
        self.assertRegex(code, r"^[0-9]{8}$")
        neu = "code-passwort-789"
        r = asyncio.run(anmeldung.vergessen(Req(
            host="10.0.0.5",
            form={"code": code, "passwort": neu, "passwort2": neu})))
        self.assertEqual(getattr(r, "status_code", None), 303)
        self.assertTrue(anmeldung.pruefe_passwort(
            neu, anmeldung.lade_anmeldung()))
        self.assertFalse(anmeldung.code_pruefen(code))
        r2 = asyncio.run(anmeldung.vergessen(Req(
            host="10.0.0.5",
            form={"code": code, "passwort": "noch-ein-passwort-1",
                  "passwort2": "noch-ein-passwort-1"})))
        self.assertEqual(r2, "passwort_vergessen.html")

    def test_code_laeuft_ab(self):
        code = anmeldung.code_erzeugen()
        doc = lese(anmeldung.CODE_DATEI)
        doc["bis"] = "2000-01-01T00:00:00+00:00"
        with open(anmeldung.CODE_DATEI, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        self.assertFalse(anmeldung.code_pruefen(code))

    def test_protokoll_ohne_code(self):
        code = anmeldung.code_erzeugen()
        with open(anmeldung.PROTOKOLL_DATEI, encoding="utf-8") as f:
            roh = f.read()
        self.assertIn("Code erzeugt", roh)
        self.assertNotIn(code, roh)

    def test_nur_die_gegenstelle_zaehlt(self):
        self.assertTrue(anmeldung._ist_lokal(Req(host="127.0.0.1")))
        self.assertTrue(anmeldung._ist_lokal(Req(host="::1")))
        self.assertFalse(anmeldung._ist_lokal(Req(host="10.0.0.5")))


if __name__ == "__main__":
    unittest.main()
