"""Quellen-Uebersicht: Kopf, Chips, eine Liste.

Die Vorlage (Copilot-Entwurf) liefert die Idee; umgesetzt mit unseren
Tokens, i18n und ohne neue Abhaengigkeiten. Der Test haelt die Struktur
fest - er rendert die Vorlage ohne Server.
"""
import os
import sys
import unittest
from types import SimpleNamespace

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402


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


def zeile(kind, zustand):
    return {"source_kind": kind, "geraete": [], "events_24h": 0,
            "unbekannt_prozent": None, "auswertung": None, "alter_s": None,
            "meta": {"name": "", "modus": "periodisch", "erwartet_s": 300,
                     "tz": "Europe/Berlin", "format": "unbekannt"},
            "zustand": None, "zustand_quelle": zustand, "eingerichtet": True}


class Aufbau(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        s = {
            "status": [zeile("udm", "liefert"), zeile("pihole", "gespeichert"),
                       zeile("synology", "wartet")],
            "quellen": [], "katalog": [], "unbekannt_sender": None,
            "neu_gesehen": [], "sende_arten": [], "healthy": 1, "total": 3,
            "fehlend": [], "still": [], "fehler": [], "fehler_meldung": "",
            "meldung": None, "meldung_hinweis": False, "not_saved": False,
            "summe_events": 0, "unbekannt_events": 0, "zusatz": "",
            "agent_herz": {"text": ""}, "sources": [], "yaml": "",
            "yaml_pfad": "", "historisch": None, "generated_at": "",
            "window": {},
        }
        cls.html = _anwendung.env.get_template("sources.html").render(
            request=Req(), s=s, server="127.0.0.1", ingest="http://x")

    def test_kopf(self):
        self.assertIn("Was ankommt", self.html)
        self.assertIn("/einrichtung/assistent", self.html)

    def test_chips(self):
        for f in ("alle", "liefert", "wartet", "gespeichert", "aus"):
            self.assertIn(f'data-filter="{f}"', self.html)

    def test_eine_liste_mit_gruppen(self):
        self.assertIn('id="status-liste"', self.html)
        self.assertIn('data-gruppe="liefert"', self.html)
        self.assertIn('data-gruppe="gespeichert"', self.html)
        self.assertIn('data-gruppe="wartet"', self.html)

    def test_status_heading_bleibt(self):
        self.assertIn("Quellen - Status", self.html)


if __name__ == "__main__":
    unittest.main()
