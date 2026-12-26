# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - alte Assets dürfen nicht als aktuell erscheinen.


Prüft die Markierung: 24-Stunden-Schwelle, kein Urteil ohne Beleg, die
Vorlage zeigt „veraltet" im Kopf und in der Tabellenzeile. Der Test wird
rot, wenn die Anzeige wieder verschwindet (der Fall aus ).

"""
import inspect
import io
import os
import sys
from datetime import datetime, timedelta, timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import assets  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{info}]" if info else ""))


jetzt = datetime.now(timezone.utc)
check("Schwelle ist 24 Stunden", assets.VERALTET_S == 24 * 3600,
      getattr(assets, "VERALTET_S", None))
check("frischer Beleg ist nicht veraltet",
      assets._veraltet(jetzt.isoformat()) is False)
check("3 Tage alter Beleg ist veraltet",
      assets._veraltet((jetzt - timedelta(days=3)).isoformat()) is True)
check("ohne Beleg kein Urteil", assets._veraltet(None) is None)

quelle = inspect.getsource(assets.asset_detail)
check("Detailseite reicht asset_veraltet an die Vorlage",
      "asset_veraltet" in quelle)

detail = io.open(os.path.join(UI, "templates", "asset_detail.html"),
                 encoding="utf-8").read()
check("Vorlage: Marke im Kopf und in der Zeile",
      detail.count("asset_veraltet") >= 2
      and "asset.stale" in detail)

import json  # noqa: E402
de = json.load(io.open(os.path.join(UI, "i18n", "de.json"),
                       encoding="utf-8"))
check("deutsche Marke heisst veraltet", de.get("asset.stale") == "veraltet")

sys.exit(0 if ok else 1)
