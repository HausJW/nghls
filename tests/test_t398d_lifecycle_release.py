# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Lifecycle (Whitelist) und Release (Tests, Rollback, Tag, Audit)."""

import asyncio
import io
import os
import shutil
import sys
import tempfile
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HIER, "..", "ui")
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import lifecycle as L  # noqa: E402
import release as R  # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and bool(cond)
    print(("OK   " if cond else "FEHL ") + name
          + (f"  [{str(info)[:110]}]" if info else ""))


class FakeClient:
    def __init__(self):
        self.searches = []
        self.updates = []
        self.indexed = []
        self.indices = types.SimpleNamespace(
            exists=lambda index: True,
            create=lambda index, body=None: None,
            put_mapping=lambda **kw: None,
            refresh=lambda index=None: None)

    def search(self, index=None, body=None, **kw):
        self.searches.append((index, body))
        if index == L.WL_INDEX:
            n = 1000 if len([1 for i, _ in self.searches
                            if i == L.WL_INDEX]) == 1 else 1
            return {"hits": {"hits": [
                {"_source": {"id": f"wl{u}", "created_at": "2026-12-01"}}
                for u in range(n)]}}
        if index == L.ALERT_INDEX:
            # Die Markierungs-Abfrage will die bereits markierten; die
            # Markier-Abfrage schliesst sie per must_not aus.
            if "must_not" in str(body):
                return {"hits": {"hits": [
                    {"_id": "a0", "_source": {"status": "open"}}]}}
            return {"hits": {"hits": [
                {"_id": "a1", "_source": {"whitelisted_by": "wl1"}},
                {"_id": "a2", "_source": {"whitelisted_by": "weg"}}]}}
        return {"hits": {"hits": []}}

    def update(self, **kw):
        self.updates.append(kw)
        return {}

    def get(self, **kw):
        return {"_source": {"rule": "r1"}}

    def index(self, **kw):
        self.indexed.append(kw)
        return {}


# --- 28: Whitelist-Eintraege paginieren --------------------------------
L.client = FakeClient()
e = L.whitelist_entries()
check("Whitelist paginiert", len(e) == 1001, len(e))
check("zweite Seite ab 1000",
      any(b and b.get("from") == 1000 for i, b in L.client.searches
          if i == L.WL_INDEX))

# --- 27: Markierungen zuruecknehmen ------------------------------------
L.whitelist_entries = lambda include_deleted=False: [
    {"id": "wl1", "reason": "r", "rule": None, "asset_ip": None,
     "domain_pattern": None}]
L.client = FakeClient()
res = L.apply_whitelist()
check("passender Alarm markiert", res.get("marked") == 1, res)
check("erloschene Markierung entfernt", res.get("unmarked") == 1, res)
entfernt = [u for u in L.client.updates
            if u.get("id") == "a2" and "script" in u.get("body", {})]
check("nur der verwaiste Alarm wird bereinigt", len(entfernt) == 1)

# --- 30/31/32: IP, Sitzung, naive Zeit ---------------------------------
class Request:
    def __init__(self, body, benutzer="alice"):
        self._body = body
        self.state = types.SimpleNamespace(benutzer=benutzer)

    async def json(self):
        return self._body


def create(body, benutzer="alice"):
    L.client = FakeClient()
    return asyncio.run(L.api_whitelist_create(Request(body, benutzer)))


r = create({"reason": "x", "expires_at": "2099-01-01T00:00:00",
            "asset_ip": "kein-ip"})
check("ungueltige IP wird abgelehnt", getattr(r, "status_code", None) == 400,
      r)
r = create({"reason": "x", "expires_at": "2099-01-01T00:00:00",
            "asset_ip": "192.0.2.1", "by": "bob"})
check("naive expires_at wird akzeptiert", getattr(r, "status_code", None) != 400,
      r)
doc = L.client.indexed[-1]["body"]
check("by kommt aus der Sitzung", doc.get("created_by") == "alice", doc)

L.client = FakeClient()
L.api_whitelist_delete(Request({}), "wl-x")
check("Loeschen nutzt die Sitzung",
      L.client.updates[-1]["body"]["doc"]["deleted_by"] == "alice")

# --- 22: pruefe fuehrt die Tests aus -----------------------------------
_orig = {n: getattr(R, n) for n in ("_repo", "_git", "_tests_ok", "client",
                                    "_remotes")}
tmp = tempfile.mkdtemp(prefix="t398d-")
os.makedirs(os.path.join(tmp, "ui"))
with io.open(os.path.join(tmp, "ui", "VERSION"), "w", encoding="utf-8") as f:
    f.write("0.1.2\n")
R._repo = lambda: tmp


def git_main(ort, *a):
    if a[:2] == ("status", "--porcelain"):
        return 0, "", ""
    if a[:3] == ("rev-parse", "--abbrev-ref", "HEAD"):
        return 0, "main", ""
    if a[:2] == ("describe", "--tags"):
        return 0, "v0.1.2", ""
    return 0, "", ""


R._git = git_main
R._tests_ok = lambda ort: (False, "Prüfstand rot")
okp, gruende = R.pruefe()
check("rote Tests blockieren den Release",
      okp is False and any("Tests:" in g for g in gruende), gruende)
R._tests_ok = lambda ort: (True, "grün")
okp, gruende = R.pruefe()
check("gruene Tests lassen zu", okp is True, gruende)

# --- 23/24/25/26: Rollback, Sicherung, kein -f, Audit ------------------
class RelClient(FakeClient):
    pass


R.client = RelClient()
R._remotes = lambda ort: ["origin"]
R.pruefe = lambda: (True, [])
R._tests_ok = lambda ort: (True, "grün")

aufrufe = []


def git_tag_fehler(ort, *a):
    aufrufe.append(a)
    if a and a[0] == "rev-parse" and a[1] == "HEAD":
        return 0, "altref", ""
    if a and a[0] == "rev-parse" and a[1] == "--short":
        return 0, "neu123", ""
    if a and a[0] == "remote":
        return 0, "origin", ""
    if a and a[0] == "tag":
        return 1, "", "existiert"
    return 0, "", ""


R._git = git_tag_fehler
lid, fehler = R.veroeffentlichen("alice")
check("Tag-Fehler bricht ab", lid is None and "tag" in str(fehler), fehler)
check("kein tag -f", all("-f" not in a for a in aufrufe))
check("Rollback auf ALT_REF",
      any(a[:2] == ("reset", "--hard") and a[2] == "altref"
          for a in aufrufe), aufrufe)
with io.open(os.path.join(tmp, "ui", "VERSION"), encoding="utf-8") as f:
    check("VERSION zurueckgesetzt", f.read().strip() == "0.1.2")
sicherung = os.path.join(tmp, "sicherung")
gefunden = []
for wurzel, _, dateien in os.walk(sicherung):
    if "VERSION" in dateien:
        gefunden.append(wurzel)
check("Sicherung angelegt", bool(gefunden), gefunden)
audit = [i for i in R.client.indexed
         if i.get("index") == R.SYSTEM
         and i.get("body", {}).get("art") == "release_fehlgeschlagen"]
check("Fehlversuch im Audit", len(audit) == 1, R.client.indexed)

# Erfolg: ohne Fehler wird getaggt, kein -f.
R.client = RelClient()
R._git = lambda ort, *a: (0, "neu123" if "rev-parse" in a else "", "")
# ALT_REF braucht einen Wert; HEAD liefert neu123, Reset nicht noetig.
lid, fehler = R.veroeffentlichen("alice")
check("Erfolg liefert eine Lauf-ID", lid is not None and fehler is None,
      fehler)

for n, f in _orig.items():
    setattr(R, n, f)
shutil.rmtree(tmp, ignore_errors=True)

sys.exit(0 if ok else 1)
