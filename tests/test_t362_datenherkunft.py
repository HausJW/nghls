# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - an einem Asset sehen, welche Quellen Daten liefern.


Ohne Datenbank: ein Zähler-Client liefert je Index eine Anzahl. Geprüft
werden „Daten von" (Quelle, Dokumente, zuletzt), die Marken der Liste, der
Filter nach Quelle und die Vorlagen-Marken.
"""
import io
import os
import sys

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


class FakeClient:
    """Antwortet je Index mit fester Zahl; die Abfrage selbst ist egal."""
    zahlen = {"ndr-host": 5, "ndr-syslog": 7, "ndr-dns": 11, "ndr-proxmox": 0}

    def search(self, index, body):
        if "aggs" in body and isinstance(body.get("aggs"), dict) \
                and "letzte" in body["aggs"]:
            return {"hits": {"total": {"value": self.zahlen.get(index, 0)}},
                    "aggregations": {"letzte": {
                        "value_as_string": "2026-12-03T10:00:00+00:00"}}}
        if index == "ndr-assets":
            self.letzte_abfrage = body
            return {"hits": {"total": {"value": 0}, "hits": []}}
        # Aggregationen für _syslog_ips und die Listen-Zähler.
        return {"hits": {"total": {"value": 0}, "hits": []},
                "aggregations": {"i": {"buckets": []},
                                 "s": {"buckets": []}}}


fake = FakeClient()
assets.client = fake

d = assets.datenherkunft("192.0.2.10", ["proxmox"])
keys = [x["key"] for x in d]
check("Agent, Syslog, DNS erscheinen",
      "agent" in keys and "syslog" in keys and "dns" in keys, keys)
check("Dokumentzahlen je Quelle",
      {x["key"]: x["dokumente"] for x in d}.get("agent") == 5
      and {x["key"]: x["dokumente"] for x in d}.get("dns") == 11, d)
check("Proxmox ohne Index-IP erscheint ueber die Quellenliste",
      "proxmox" in keys, keys)
check("kein leerer Eintrag fuer eine Quelle ohne Dokumente",
      all(x["dokumente"] is not None for x in d if x["key"] != "proxmox"))

marks = assets._quelle_marks(["adguard"], "192.0.2.10", set())
check("Marke AdGuard", [m["label"] for m in marks] == ["AdGuard"], marks)
marks = assets._quelle_marks(["agent"], "192.0.2.10", {"192.0.2.10"})
check("Marke Syslog aus dem Index",
      [m["label"] for m in marks] == ["Agent", "Syslog"], marks)

# Filter „nur Assets von Quelle X" landet als sources-Term in der Abfrage.
assets.load_assets(quelle="agent", zustand="alle")
q = str(fake.letzte_abfrage)
check("Filter Quelle X in der Abfrage", "'sources': 'agent'" in q, q[:160])

# Verhalten statt Quelltext: die Liste wirklich rendern. Die Detailseite
# braucht den vollen App-Kontext; ihr Abschnitt wird deshalb am Vorlagenziel
# geprüft (keine Laufzeitbeobachtung ohne die halbe Anwendung).
import types  # noqa: E402

sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

req = types.SimpleNamespace(
    query_params={},
    url=types.SimpleNamespace(
        path="/assets", query="",
        include_query_params=lambda **kw: types.SimpleNamespace(
            path="/assets", query="lang=" + str(kw.get("lang", "")))),
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None))
html = _anwendung.env.get_template("assets.html").render(
    request=req,
    assets=[
        {"ip": "192.0.2.10", "display_name": "Test",
         "quellen_liste": [{"key": "agent", "label": "Agent"}],
         "nur_dns": False, "archiviert": False, "dns_queries": 1,
         "dns_blocked": 0, "role": "server", "vendor": "X",
         "network": "net", "agent": None, "risiko": None},
        {"ip": "192.0.2.11", "display_name": "Nur-DNS",
         "quellen_liste": [{"key": "adguard", "label": "AdGuard"}],
         "nur_dns": True, "archiviert": False, "dns_queries": 2,
         "dns_blocked": 0, "role": "iot", "vendor": "", "network": "",
         "agent": None, "risiko": None},
    ],
    total=2, shown=2, bestand={}, roles=[], networks=[], no_net=0,
    sel_role="", sel_network="", q="", sort="dns", dir="desc",
    qs_basis="", sel_zustand="aktiv", sel_neu=0, sel_quelle="agent",
    quellen_auswahl=[("agent", "Agent")], neu7=0, hinweis="",
    archiv_aktiv=None, dns_window={"from": "", "to": ""})
check("Liste rendert Quellen und Filter",
      'name="quelle"' in html and "Quellen" in html
      and "Agent" in html and "nur DNS-Sicht" in html)

detail = io.open(os.path.join(UI, "templates", "asset_detail.html"),
                 encoding="utf-8").read()
check("Detail: Abschnitt Daten von",
      'id="daten-von"' in detail and "daten_von" in detail)

sys.exit(0 if ok else 1)
