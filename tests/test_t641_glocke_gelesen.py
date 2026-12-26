# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - „Alle als gelesen" in der Glocke schickte ein leeres Objekt.


machte aus fehlenden `ids` einen 400. Der Knopf schickte danach

`body: '{}'` und bekam immer 400 - die Mitteilungen blieben ungelesen.
"""
import os
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HIER, "..", "ui", "templates", "_glocke.html")

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


html = open(TEMPLATE, encoding="utf-8").read()
check("Knopf schickt ids: 'alle'", "ids: 'alle'" in html)
check("kein leeres Objekt mehr an /gelesen", "body: '{}'" not in html)
check("Einzelzeile schickt eine Liste", "ids: [m._id]" in html)
print((": OK" if ok else ": FEHLER"))
sys.exit(0 if ok else 1)
