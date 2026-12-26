""" - Feldname aus dem Mapping, nicht fest verdrahtet.


Index A hat `source_kind` als keyword, Index B als text mit `.keyword`.
Beide muessen dieselbe Zeile „Quelle liefert" ergeben - keine
Falschmeldung „keine Daten in 7 Tagen".
"""
import sys
import unittest

sys.path.insert(0, "/src/ui")

import system


class MappingClient:
    def __init__(self, mapping):
        self.mapping = mapping
        self.indices = self  # system._feld nutzt `client.indices.get_mapping`

    def get_mapping(self, index=None):
        return {"idx": {"mappings": {"properties": self.mapping}}}


class Feld(unittest.TestCase):
    def setUp(self):
        system._FELD_CACHE.clear()

    def test_keyword_direkt(self):
        system.client = MappingClient({"source_kind": {"type": "keyword"}})
        self.assertEqual(system._feld("ndr-syslog", "source_kind"),
                         "source_kind")

    def test_text_mit_unterfeld(self):
        system.client = MappingClient({"source_kind": {
            "type": "text", "fields": {"keyword": {"type": "keyword"}}}})
        self.assertEqual(system._feld("ndr-syslog", "source_kind"),
                         "source_kind.keyword")

    def test_unbekanntes_feld_bleibt_name(self):
        system.client = MappingClient({})
        self.assertEqual(system._feld("ndr-syslog", "source_kind"),
                         "source_kind")

    def test_mapping_fehler_behauptet_nichts(self):
        class Kaputt:
            def indices(self):
                raise Exception("kein Mapping")
        system.client = Kaputt()
        self.assertEqual(system._feld("ndr-syslog", "source_kind"),
                         "source_kind")
