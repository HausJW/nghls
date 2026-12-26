""" - „unbekannt" bekommt Namen, tote Zeilen einen Weg heraus.


Die Zahl 344 allein sagt niemandem, welche Quelle fehlt. Und eine
konfigurierte IPFIX-Adresse, die nie geliefert hat, liess sich nur über
die Karte entfernen - ohne Grund im Text.
"""
import sys

sys.path.insert(0, "/src/ui")

import sources_page as sp

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


class FakeSearch:
    def __init__(self, buckets, total):
        self.buckets, self.total = buckets, total
        self.abfragen = []

    def search(self, index=None, body=None):
        self.abfragen.append((index, body))
        return {"hits": {"total": {"value": self.total}},
                "aggregations": {"sender": {"buckets": self.buckets}}}


# --- 1) Unbekannte Absender mit Anzahl und letztem Eingang --------------
sp.sources_api.client = FakeSearch(
    [{"key": "10.0.20.1", "doc_count": 344,
      "letzter": {"value_as_string": "2026-12-05T14:22:33+00:00"}}], 350)
u = sp._unbekannt_sender()
check("Adresse, Zahl und letzter Eingang",
      len(u["liste"]) == 1
      and u["liste"][0]["ip"] == "10.0.20.1"
      and u["liste"][0]["anzahl"] == 344
      and u["liste"][0]["letzter"] == "2026-12-05T14:22", u)
check("Rest als Summe",
      u["rest_summe"] == 6 and u["gesamt"] == 350, u)

# --- 2) Hoechstens zehn, der Rest als Summe ----------------------------
viele = [{"key": f"10.0.0.{i}", "doc_count": 2,
          "letzter": {"value_as_string": "2026-12-05T10:00:00+00:00"}}
         for i in range(1, 13)]
sp.sources_api.client = FakeSearch(viele, 24)
u = sp._unbekannt_sender()
check("hoechstens zehn Adressen", len(u["liste"]) == 10, len(u["liste"]))
check("Rest-Summe stimmt", u["rest_summe"] == 4, u["rest_summe"])

# --- 3) Tote IPFIX-Zeilen ----------------------------------------------
rows = [{"key": "ipfix:10.0.0.9", "last_seen_s": None},
        {"key": "ipfix:10.0.0.8", "last_seen_s": 5}]
tote = sp._tote_ipfix(["10.0.0.9", "10.0.0.8"], rows)
check("nur die nie gelieferte Adresse gilt als tot",
      [t["ip"] for t in tote] == ["10.0.0.9"], tote)
check("Adresse ohne Zeile ist nicht tote Zeile",
      sp._tote_ipfix(["10.0.0.7"], rows) == [])

# --- 4) Entfernen aus sources.yaml, idempotent -------------------------
DATEN = {"ipfix": ["10.0.0.9", "10.0.0.8"], "udm": ["10.0.20.1"]}
gespeichert = {}
sp.load_sources = lambda: (dict(DATEN), {})
sp.save_sources = lambda d: gespeichert.update(d)
r1 = sp.sources_remove(kind="ipfix", adresse="10.0.0.9")
check("Eintrag entfernt", gespeichert.get("ipfix") == ["10.0.0.8"],
      gespeichert)
check("andere Quelle bleibt", gespeichert.get("udm") == ["10.0.20.1"])
check("Weiterleitung mit Anker",
      getattr(r1, "status_code", None) == 303
      and "#quelle-ipfix" in r1.headers.get("location", ""),
      getattr(r1, "headers", {}).get("location"))
gespeichert.clear()
r2 = sp.sources_remove(kind="ipfix", adresse="10.0.0.9")
check("zweites Entfernen gelingt ohne Fehler",
      getattr(r2, "status_code", None) == 303)

# --- 5) "als Quelle anlegen" oeffnet die Karte mit der Adresse ---------
class Req:
    query_params = {"neu": "10.0.0.5"}


sp._render = lambda request, **kw: kw
ctx = sp.sources_page(Req())
check("UDM-Karte wird vorbelegt",
      ctx.get("form_werte") == {"udm": {"adresse": "10.0.0.5"}}, ctx)


class ReqLeer:
    query_params = {}


ctx = sp.sources_page(ReqLeer())
check("ohne neu keine Vorbelegung", not ctx.get("form_werte"), ctx)

sys.exit(0 if ok else 1)
