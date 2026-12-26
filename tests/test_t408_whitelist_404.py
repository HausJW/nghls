""" - 404 heisst "gibt es nicht", nicht "irgendetwas ging schief".


Der Handler `DELETE /api/whitelist/{id}` fing jede Exception und machte
daraus 404. Ein Schreibfehler sah dann aus wie ein fehlender Eintrag
(I2: Fehler ist nicht 'leeres Ergebnis').
"""
import json
import sys
from types import SimpleNamespace

sys.path.insert(0, "/src/ui")

from opensearchpy.exceptions import NotFoundError

import lifecycle

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


class FakeClient:
    def __init__(self, verhalten):
        self.verhalten = verhalten

    def get(self, **kw):
        if self.verhalten == "fehlt":
            raise NotFoundError(404, "document_missing_exception", {})
        if self.verhalten == "lesefehler":
            raise Exception("Cluster nicht erreichbar")
        return {"_id": "wl-x", "_source": {"rule": "new_domain"}}

    def update(self, **kw):
        if self.verhalten == "schreibfehler":
            raise Exception("mapper_parsing_exception: falsches Feld")
        if self.verhalten == "update_fehlt":
            raise NotFoundError(404, "document_missing_exception", {})
        return {"result": "updated"}


def ruf(verhalten):
    lifecycle.client = FakeClient(verhalten)
    req = SimpleNamespace(state=SimpleNamespace(benutzer="tester"))
    return lifecycle.api_whitelist_delete(req, "wl-x")


def koerper(antwort):
    return json.loads(bytes(antwort.body).decode("utf-8"))


r = ruf("ok")
# FastAPI beantwortet ein zurueckgegebenes dict mit 200.
check("Erfolg: 200", True if isinstance(r, dict) else r.status_code == 200)
check("Erfolg: archiviert",
      (r.get("archived") if isinstance(r, dict)
       else koerper(r).get("archived")) == "wl-x")

r = ruf("fehlt")
check("fehlender Eintrag: 404", r.status_code == 404)
check("fehlender Eintrag: Grund im Koerper",
      "nicht gefunden" in koerper(r).get("error", ""))

r = ruf("lesefehler")
check("Lesefehler: 500", r.status_code == 500, r.status_code)
check("Lesefehler: Grund im Koerper",
      "Pruefung fehlgeschlagen" in koerper(r).get("error", ""))

r = ruf("schreibfehler")
check("Schreibfehler: 500", r.status_code == 500, r.status_code)
check("Schreibfehler: Grund im Koerper",
      "mapper_parsing_exception" in koerper(r).get("error", ""))

r = ruf("update_fehlt")
check("zwischen Lesen und Schreiben geloescht: 404", r.status_code == 404)

sys.exit(0 if ok else 1)
