# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - natuerliche Sortierung im Software-Tab.


Reine Funktion, kein Index, kein Netz. `3.9` muss vor `3.15` stehen -
mit `str`-Vergleich waere es genau umgekehrt.
"""
import sys

sys.path.insert(0, "/app")

import inventory  # noqa: E402

checks = [
    ("3.9 vor 3.15", inventory.natkey("3.9") < inventory.natkey("3.15")),
    ("1.2.9 vor 1.2.10", inventory.natkey("1.2.9") < inventory.natkey("1.2.10")),
    ("10 nach 9", inventory.natkey("10") > inventory.natkey("9")),
    ("Gross/Klein gleich", inventory.natkey("Foo") == inventory.natkey("foo")),
    ("leere Version zuerst", inventory.natkey("") < inventory.natkey("a")),
    ("Name geht vor Version",
     inventory.natkey("zlib 1.3") < inventory.natkey("zlibx 1.0")),
]

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
