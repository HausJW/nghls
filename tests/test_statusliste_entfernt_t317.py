# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - eine Statusliste, und `entfernt` zaehlt nicht als offen.


Reine Pruefungen der Abfragen, kein Index. Haelt fest:
- `schwachstellen.LIST_CLOSED` ist die einzige Quelle (risk, berichte, Seite).
- `entfernt` ist geschlossen, `behoben` bleibt sichtbar.
- Die Sichtliste filtert `entfernt`, aber nicht `behoben`.
- Paket- und Fassungsfilter (Link aus dem Software-Tab) landen in der Query.
"""
import json
import sys

sys.path.insert(0, "/app")

import schwachstellen  # noqa: E402
import schwachstellen_page as sp  # noqa: E402
import risk  # noqa: E402
import berichte  # noqa: E402

checks = [
    ("eine Quelle: Seite", sp.LIST_CLOSED is schwachstellen.LIST_CLOSED),
    ("eine Quelle: risk", risk.LIST_CLOSED is schwachstellen.LIST_CLOSED),
    ("eine Quelle: berichte", berichte.LIST_CLOSED is schwachstellen.LIST_CLOSED),
    ("entfernt zaehlt geschlossen", "entfernt" in schwachstellen.LIST_CLOSED),
    ("behoben bleibt sichtbar", "behoben" not in schwachstellen.LIST_CLOSED),
]

q = json.dumps(sp._filter(None, None, None, False))
checks += [
    ("Sichtliste filtert entfernt", "entfernt" in q),
    ("Sichtliste behaelt behoben", "behoben" not in q),
]

q2 = json.dumps(sp._filter(None, None, None, False,
                          paket="openssl", version="3.0.11-1"))
checks += [
    ("Paketfilter gesetzt", "*openssl*" in q2),
    ("Fassungsfilter gesetzt", '"version": "3.0.11-1"' in q2),
    ("zusammengesetzte Pakete", schwachstellen.paket_namen(
        "binutils, libbinutils:amd64 (+2)") ==
     ["binutils", "libbinutils:amd64"]),
]

print()
for name, val in checks:
    print(("OK   " if val else "FEHL ") + name)
sys.exit(0 if all(v for _, v in checks) else 1)
