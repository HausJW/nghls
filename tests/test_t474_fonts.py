""" - kein Fremdabruf: keine Google Fonts in HTML oder CSS."""

import glob
import os
import unittest

UI = "/src/ui"


class Fonts(unittest.TestCase):
    def test_keine_externen_schriften(self):
        treffer = []
        for muster in (f"{UI}/templates/*.html", f"{UI}/static/*.css"):
            for pfad in glob.glob(muster):
                with open(pfad, encoding="utf-8", errors="ignore") as f:
                    if "fonts.googleapis.com" in f.read():
                        treffer.append(os.path.basename(pfad))
        self.assertEqual(treffer, [])

    def test_systemschriften_im_style(self):
        with open(f"{UI}/static/style.css", encoding="utf-8") as f:
            css = f.read()
        self.assertTrue("system-ui" in css or "Segoe UI" in css)


if __name__ == "__main__":
    unittest.main()
