# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Alle /-Router in einem Aufruf.


Warum diese Datei: Der Include in main.py ist dreimal verloren gegangen, weil
zwei Agenten dieselbe Datei bearbeiten. Hier steht er an einer Stelle, die nur
Harry anfasst - main.py braucht genau eine Zeile:

    import ndr_routes
    ndr_routes.register(app, client)

Das ist die einzige Zeile, die ein anderer Agent versehentlich loeschen kann.
Alles andere ist hier gebuendelt.
"""
import alerts_from_risk
import api
import deviation
import findings
import profiles
import risk
import rules
import sources_api


def register(app, client):
    """Haengt alle Endpunkte an die App."""
    api.init(client)
    sources_api.init(client)
    alerts_from_risk.client = client
    rules.client = client
    findings.client = client

    app.include_router(api.router)
    app.include_router(sources_api.router)

    print(f"[ndr] {len(api.router.routes) + len(sources_api.router.routes)} "
          f"Endpunkte registriert", flush=True)
    return True
