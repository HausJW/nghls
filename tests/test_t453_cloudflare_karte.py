""" - Cloudflare-Karte: Zustaende trennen, Knoepfe ehrlich.


Drei Zustaende, ein Knopf, der nicht wie gesperrt aussieht:
  kein Token                     -> "nicht eingerichtet", Pruefen gesperrt
  Token gespeichert, keine Daten -> "Token gespeichert, keine Daten"
  Daten kommen an                -> "liefert"
"""
import os
import sys
import unittest
from types import SimpleNamespace

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402

sys.path.insert(0, "/src/ui")
import sources_page as sp  # noqa: E402


class Url:
    hostname = "127.0.0.1"
    path = "/sources"
    scheme = "http"

    def include_query_params(self, **kw):
        return "/sources"


class Req:
    url = Url()
    headers = {}
    state = SimpleNamespace(benutzer=None)
    query_params = {}

    def include_query_params(self, **kw):
        return "/sources"


def karte(gesetzt, zustand):
    return {
        "kind": "cloudflare", "label": "Cloudflare - DNS + Tunnel",
        "art_key": "cloudflare", "help": "DNS und Tunnel.",
        "modus": "cloudflare", "syslog": False, "felder": [],
        "werte": {"token": "", "account": "", "zone": ""},
        "gesetzt": gesetzt, "geheim": {"token": gesetzt},
        "pruefung": None, "geraete": [], "zustand_quelle": zustand,
        "meta": {"name": "", "modus": "periodisch", "erwartet_s": 300,
                 "tz": "Europe/Berlin", "format": "unbekannt"},
        "ueberschrieben": False, "knopf_modus": "pruefen_speichern",
    }


def daten(k):
    return {
        "status": [], "quellen": [], "katalog": [k],
        "unbekannt_sender": None, "neu_gesehen": [], "sende_arten": [],
        "healthy": 0, "total": 0, "fehlend": [], "still": [], "fehler": [],
        "fehler_meldung": "", "meldung": None, "meldung_hinweis": False,
        "not_saved": False, "summe_events": 0, "unbekannt_events": 0,
        "zusatz": "", "agent_herz": {"text": ""}, "sources": [],
        "yaml": "", "yaml_pfad": "", "historisch": None,
        "generated_at": "", "window": {},
    }


def rendern(k):
    return _anwendung.env.get_template("sources.html").render(
        request=Req(), s=daten(k), server="127.0.0.1", ingest="http://x")


class Zustaende(unittest.TestCase):
    def test_token_ohne_daten(self):
        html = rendern(karte(True, "token"))
        self.assertIn("Token gespeichert, keine Daten", html)
        self.assertNotIn("nicht eingerichtet</span>", html)

    def test_ohne_token(self):
        html = rendern(karte(False, "leer"))
        self.assertIn("nicht eingerichtet", html)

    def test_liefert(self):
        html = rendern(karte(True, "liefert"))
        self.assertIn("liefert", html)

    def test_pruefen_ist_nicht_gesperrt_wenn_token_da(self):
        html = rendern(karte(True, "token"))
        i = html.find('value="pruefen"')
        self.assertGreater(i, 0)
        ausschnitt = html[max(0, i - 120):i + 60]
        self.assertIn("btn-rand", ausschnitt)
        self.assertNotIn("disabled", ausschnitt)

    def test_pruefen_ist_gesperrt_und_sagt_warum_ohne_token(self):
        html = rendern(karte(False, "leer"))
        i = html.find('title="Token zuerst eintragen"')
        self.assertGreater(i, 0)
        ausschnitt = html[max(0, i - 160):i + 120]
        self.assertIn("disabled", ausschnitt)
        self.assertIn("Token zuerst eintragen", html)

    def test_zustand_token(self):
        self.assertEqual(sp._zustand_quelle(0, 0, True, token=True), "token")
        self.assertEqual(sp._zustand_quelle(3, 0, True, token=True), "liefert")
        self.assertEqual(sp._zustand_quelle(0, 0, False, token=True), "leer")
        self.assertEqual(sp._zustand_quelle(0, 0, True), sp._zustand_quelle(
            0, 0, True, token=False))


if __name__ == "__main__":
    unittest.main()
