""" - genau ein Zustand pro Zeile in der Statustabelle.


Kein laufender Stapel, keine Anmeldung: die Vorlage wird mit der
Jinja-Umgebung der Anwendung und einer erfundenen Quellenliste gerendert.
Der alte Statusblock haette zwei Zustaende je Zelle -

dieser Test macht ihn rot.
"""
import os
import re
import sys
import unittest
from types import SimpleNamespace

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

import _anwendung  # noqa: E402 - legt cwd auf ui/ und liefert env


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


def zeile(kind, zustand_quelle, zustand=None):
    return {
        "source_kind": kind, "geraete": [], "events_24h": 0,
        "unbekannt_prozent": None, "auswertung": None, "alter_s": None,
        "meta": None, "zustand": zustand, "zustand_quelle": zustand_quelle,
        "eingerichtet": True, "status": zustand,
    }


def daten():
    return {
        "status": [zeile("udm", "liefert"),
                   zeile("pihole", "gespeichert"),
                   zeile("synology", "wartet"),
                   # -2: alter Wert ohne zustand_quelle -> einmal abbilden

                   zeile("homeassistant", None, "ok")],
        "quellen": [], "katalog": [], "unbekannt_sender": None,
        "neu_gesehen": [], "sende_arten": [], "healthy": 0, "total": 0,
        "fehlend": [], "still": [], "fehler": [], "fehler_meldung": "",
        "meldung": None, "meldung_hinweis": False, "not_saved": False,
        "summe_events": 0, "unbekannt_events": 0, "zusatz": "",
        "agent_herz": {"text": ""}, "sources": [], "yaml": "",
        "yaml_pfad": "", "historisch": None, "generated_at": "",
        "window": {},
    }


class Statusspalte(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = _anwendung.env.get_template("sources.html").render(
            request=Req(), s=daten(), server="127.0.0.1", ingest="http://x")

    def zellen(self):
        i = self.html.find("Quellen - Status")
        self.assertGreater(i, 0, "Statustabelle nicht gefunden")
        teil = self.html[i:]
        j, k = teil.find("<tbody>"), teil.find("</tbody>")
        self.assertTrue(0 <= j < k, "Tabellenkörper nicht gefunden")
        aus = []
        for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", teil[j:k], re.S):
            tds = re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)
            if tds:
                aus.append(tds[-1])
        return aus

    def test_vier_zeilen(self):
        self.assertEqual(len(self.zellen()), 4)

    def test_genau_ein_punkt_pro_zeile(self):
        for zelle in self.zellen():
            self.assertEqual(zelle.count("●"), 1, zelle.strip()[:100])

    def test_genau_ein_zustandswort_pro_zeile(self):
        worte = ("liefert", "gespeichert", "wartet auf Daten",
                 "nicht eingerichtet")
        for zelle in self.zellen():
            treffer = sum(zelle.count(w) for w in worte)
            self.assertEqual(treffer, 1,
                             f"{treffer} Zustandsworte: {zelle.strip()[:100]}")

    def test_alte_werte_werden_einmal_abgebildet(self):
        letzte = self.zellen()[-1]
        self.assertIn("liefert", letzte)
        self.assertEqual(letzte.count("●"), 1)


if __name__ == "__main__":
    unittest.main()
