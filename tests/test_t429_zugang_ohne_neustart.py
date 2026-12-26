""": Zugangsdaten aus quellen.env gelten ohne Neustart.


Der Pruefstand haelt den Fix nur, wenn dieser Test mitlaeuft: die Datei
wird NACH dem Import geschrieben, ohne `_neu_laden()` und ohne Neustart.
Ohne den Fix stehen die Modulvariablen still und liefern die alten Werte.
"""
import importlib.util
import os
import sys
import tempfile
import unittest


def _lade(pfad, name):
    spec = importlib.util.spec_from_file_location(name, pfad)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class QuellenZurLaufzeit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.datei = os.path.join(cls.tmp, "quellen.env")
        # Start ohne AdGuard-Werte.
        with open(cls.datei, "w", encoding="utf-8") as f:
            f.write("UNIFI_URL=http://10.0.0.1\n")
        os.environ["NGHLS_QUELLEN"] = cls.datei
        # opensearchpy fehlt in manchen Umgebungen; ein Stub reicht.
        if "opensearchpy" not in sys.modules:
            import types as _t

            class _S(object):
                def __init__(self, *a, **k):
                    pass

                def __getattr__(self, n):
                    return lambda *a, **k: None

            sys.modules["opensearchpy"] = _t.SimpleNamespace(
                OpenSearch=_S,
                helpers=_t.SimpleNamespace(bulk=lambda *a, **k: (0, [])))
        hier = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sys.path.insert(0, os.path.join(hier, "dienste", "discovery"))
        cls.mod = _lade(os.path.join(hier, "dienste", "discovery", "discovery.py"),
                        "disc_t429")

    def test_neue_werte_ohne_neustart(self):
        mod = self.mod
        # Start-Zustand selbst herstellen: leere Datei.
        with open(self.datei, "w", encoding="utf-8") as f:
            f.write("")
        self.assertEqual(mod._ag_werte()[0], "")

        # Der Assistent schreibt - der Container laeuft weiter.
        with open(self.datei, "w", encoding="utf-8") as f:
            f.write("ADGUARD_URL=http://10.0.20.7:3000\n"
                    "ADGUARD_USER=admin\n"
                    "ADGUARD_PASS=geheim\n")

        url, user, pw, _ = mod._ag_werte()
        self.assertEqual(url, "http://10.0.20.7:3000",
                         "Adresse nicht uebernommen - Neustart waere noetig")
        self.assertEqual(user, "admin")
        self.assertEqual(pw, "geheim")

    def test_konfiguriert_erkannt(self):
        mod = self.mod
        # Jeder Test steht fuer sich - die Datei selbst schreiben.
        with open(self.datei, "w", encoding="utf-8") as f:
            f.write("ADGUARD_URL=http://10.0.20.7:3000\n"
                    "ADGUARD_USER=admin\n"
                    "ADGUARD_PASS=geheim\n")
        da, zugang = mod._adguard_konfiguriert()
        self.assertTrue(da, "Adresse steht in der Datei, gilt aber nicht")
        self.assertTrue(zugang)


if __name__ == "__main__":
    unittest.main()
