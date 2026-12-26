# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""/ - Geräteseite: Pakete statt CVE-Flut, Härtung getrennt."""

import os
import sys
import types
from zoneinfo import ZoneInfo

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import schwachstellen_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


def doc(cve, paket, version, fix, *, kev=False, epss=None, cvss=None,
        source_pkg="", quelle="paket", cve_art=None, ist_cve=True,
        beschreibung=""):
    return {
        "asset_id": "10.0.0.19", "cve": cve, "paket": paket,
        "version": version, "fix": fix, "quelle_paket": source_pkg,
        "quelle": quelle, "quellen": [quelle], "status": "offen",
        "kev": kev, "epss": epss, "cvss": cvss, "punkte": 0,
        "ist_cve": ist_cve, "cve_art": cve_art,
        "cvss_vektor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "beschreibung": beschreibung,
    }


DOCS = [
    doc("CVE-2025-0001", "linux-image-6.12.57-amd64", "6.12.57-1",
        "6.12.121-1", kev=True, epss=0.60, cvss=7.8,
        source_pkg="linux", cve_art="cve"),
    doc("CVE-2025-0002", "linux-image-6.12.57-amd64", "6.12.57-1",
        "6.12.121-1", kev=True, epss=0.20, cvss=5.6,
        source_pkg="linux", cve_art="cve"),
    # EPSS hoch und AV:N, aber kein KEV -> darf „Ausnutzbar" nicht heben
    doc("CVE-2025-0003", "linux-image-6.12.57-amd64", "6.12.57-1",
        "6.12.121-1", kev=False, epss=0.90, cvss=6.1,
        source_pkg="linux", cve_art="cve"),
    doc("CVE-2025-0010", "samba, libldb2", "2:4.22.2+dfsg-1",
        "2:4.22.4+dfsg-1+deb13u1", kev=False, epss=0.55, cvss=6.5,
        source_pkg="samba/libldb2", cve_art="cve"),
    doc("CVE-2025-0011", "samba, libldb2", "2:4.22.2+dfsg-1",
        "2:4.22.4+dfsg-1+deb13u1", kev=False, epss=0.10, cvss=5.3,
        source_pkg="samba/libldb2", cve_art="cve"),
    # Härtung: zählt nicht in offen / Paketlücken
    doc("HAERTUNG-MELTDOWN", "CPU-Mitigation Meltdown", "", "",
        cvss=7.5, quelle="haertung", cve_art="haertung", ist_cve=False,
        beschreibung="Vulnerable: No microcode"),
    doc("SSH-SCHWACH", "SSH schwache Algorithmen", "", "",
        cvss=4.6, quelle="haertung", cve_art="haertung", ist_cve=False,
        beschreibung="Schwache SSH-Algorithmen: hmac-sha1"),
    doc("TLS-ALT", "TLS veraltet", "", "",
        cvss=4.6, quelle="haertung", cve_art="haertung", ist_cve=False,
        beschreibung="Alte TLS-Protokolle: TLSv1.0"),
]

SORT_DOCS = [
    doc("CVE-2026-1001", "nofix", "1.0", "", source_pkg="nofix"),
    doc("CVE-2026-1002", "kevonly", "1.0", "", kev=True, epss=0.1,
        source_pkg="kevonly"),
    doc("CVE-2026-1003", "epssonly", "1.0", "", epss=0.8,
        source_pkg="epssonly"),
    doc("CVE-2026-1004", "fixpkg", "1.0", "1.2", source_pkg="fixpkg"),
]


def _wert(d, pfad):
    cur = d
    for teil in str(pfad).split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(teil)
    return cur


def _passt(d, query):
    if not query or "match_all" in query:
        return True
    if "term" in query:
        feld, wert = next(iter(query["term"].items()))
        return str(_wert(d, feld)) == str(wert)
    if "terms" in query:
        feld, werte = next(iter(query["terms"].items()))
        return str(d.get(feld)) in [str(w) for w in werte]
    if "prefix" in query:
        feld, wert = next(iter(query["prefix"].items()))
        if isinstance(wert, dict):
            wert = wert.get("value", "")
        return str(d.get(feld) or "").startswith(str(wert))
    if "range" in query:
        feld, grenze = next(iter(query["range"].items()))
        v = d.get(feld)
        try:
            v = float(v or 0)
        except Exception:
            return False
        if "gte" in grenze and v < float(grenze["gte"]):
            return False
        if "lt" in grenze and v >= float(grenze["lt"]):
            return False
        return True
    if "exists" in query:
        return d.get(query["exists"].get("field")) is not None
    if "bool" in query:
        q = query["bool"] or {}
        for must in q.get("must") or []:
            if not _passt(d, must):
                return False
        for f in q.get("filter") or []:
            if not _passt(d, f):
                return False
        for verb in q.get("must_not") or []:
            if _passt(d, verb):
                return False
        should = q.get("should") or []
        if should:
            n = sum(1 for s in should if _passt(d, s))
            if n < int(q.get("minimum_should_match") or 1):
                return False
        return True
    return True


class FakeClient:
    def __init__(self, docs):
        self.docs = docs

    def _docs(self, query):
        return [d for d in self.docs if _passt(d, query)]

    def count(self, index, body=None):
        if index == sp.INDEX:
            q = (body or {}).get("query")
            return {"count": len(self._docs(q))}
        return {"count": 0}

    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            return {"hits": {"hits": [{"_source": {
                "ip": "10.0.0.19", "hostname": "pihole",
                "os": "Debian GNU/Linux 13 (trixie)"}}]}}
        if index == "ndr-inventory":
            return {"hits": {"hits": [{"_source": {
                "asset_id": "10.0.0.19",
                "os": "Debian GNU/Linux 13 (trixie)",
                "erfasst_am": "2026-12-16T10:00:00+00:00",
                "pakete": [
                    {"name": "linux-image-6.12.57-amd64",
                     "version": "6.12.57-1", "quelle": "agent"},
                    {"name": "samba", "version": "2:4.22.2+dfsg-1",
                     "quelle": "agent"}]}}]}}
        if index == sp.INDEX:
            q = body.get("query") or {}
            docs = self._docs(q)
            if body.get("aggs"):
                aggs = body["aggs"]
                out = {"cardinality": len({d.get("cve") for d in docs})}
                if "c" in aggs:
                    out["c"] = {"value": len({d.get("cve") for d in docs})}
                if "a" in aggs:
                    out["a"] = {"value": None}
                if "h" in aggs:
                    out["h"] = {"buckets": []}
                return {"hits": {"total": {"value": len(docs)}, "hits": []},
                        "aggregations": out}
            return {"hits": {"total": {"value": len(docs)},
                             "hits": [{"_id": f"{d.get('asset_id')}|{d.get('quelle')}|{d.get('cve')}",
                                       "_source": d} for d in docs]}}
        return {"hits": {"total": {"value": 0}, "hits": []}}


class FakeTemplates:
    def __init__(self, env):
        self.env = env

    def TemplateResponse(self, name, context, **kw):
        ctx = dict(context)
        ctx.setdefault("request", req)
        html = self.env.get_template(name).render(**ctx)
        return types.SimpleNamespace(name=name, context=ctx, html=html)


sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

env = _anwendung.env
req = types.SimpleNamespace(
    app=types.SimpleNamespace(routes=[]),
    query_params={},
    url=types.SimpleNamespace(
        path="/schwachstellen/geraet/10.0.0.19", query="",
        include_query_params=lambda **kw: types.SimpleNamespace(
            path="/schwachstellen/geraet/10.0.0.19",
            query="lang=" + str(kw.get("lang", "")))),
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None))

sp.init(FakeClient(DOCS), FakeTemplates(env), ZoneInfo("Europe/Berlin"))
info = sp._geraet_info("10.0.0.19")
inv = sp._inventar("10.0.0.19")
gruppen = sp._paket_gruppen("10.0.0.19", info, inv, info.get("os"))
haertung = sp._haertung_funde("10.0.0.19")

check("zwei Quellpaket-Zeilen", len(gruppen["zeilen"]) == 2,
      [z["paket"] for z in gruppen["zeilen"]])
check("Summe der Zeilen = offene Paketlücken",
      sum(z["cves"] for z in gruppen["zeilen"]) == 5
      and gruppen["offen"] == 5, gruppen["offen"])
check("Härtung zählt nicht mit", all(
    z["paket"] not in ("CPU-Mitigation Meltdown", "SSH schwache Algorithmen")
    for z in gruppen["zeilen"]))
check("linux zuerst (Fix + KEV), samba danach",
      gruppen["zeilen"][0]["paket"] == "linux"
      and gruppen["zeilen"][1]["paket"] == "samba/libldb2",
      [z["paket"] for z in gruppen["zeilen"]])
lin = gruppen["zeilen"][0]
check("linux: 3 CVEs, 2 KEV, hoechste EPSS 0,90, Schwere hoch",
      lin["cves"] == 3 and lin["kev"] == 2 and lin["epss_text"] == "0,90"
      and lin["schwere"] == "hoch", lin)
check("linux: installiert → Fix aus Daten/Inventar",
      lin["installiert"].startswith("6.12.57")
      and lin["fix"] == "6.12.121-1", (lin["installiert"], lin["fix"]))
check("linux: Handlung nennt Metapaket, keinen alten --only-upgrade-Namen",
      "linux-image-amd64 linux-headers-amd64" in lin["handlung"]
      and "--only-upgrade" not in lin["handlung"], lin["handlung"])
sam = gruppen["zeilen"][1]
check("samba: 2 CVEs, 0 KEV, EPSS 0,55",
      sam["cves"] == 2 and sam["kev"] == 0 and sam["epss_text"] == "0,55",
      sam)
check("CVE-Liste aufklappbar (Details, max 50)",
      len(lin["cve_liste"]) == 3 and lin["cve_gesamt"] == 3)
check("Härtungsfunde getrennt: 3 Stück",
      len(haertung) == 3, len(haertung))
nach_cve = {h["cve"]: h for h in haertung}
check("Meltdown: gemessen, CVSS 7,5",
      nach_cve["HAERTUNG-MELTDOWN"]["sicherheit"] == "gemessen"
      and nach_cve["HAERTUNG-MELTDOWN"]["cvss_text"] == "7,5",
      nach_cve.get("HAERTUNG-MELTDOWN"))
check("SSH/TLS: von außen festgestellt",
      nach_cve["SSH-SCHWACH"]["sicherheit"] == "von außen festgestellt"
      and nach_cve["TLS-ALT"]["sicherheit"] == "von außen festgestellt",
      (nach_cve["SSH-SCHWACH"], nach_cve["TLS-ALT"]))

# Sortierung: mit Fix -> KEV -> EPSS >= 0,5 -> kein Fix
sp.init(FakeClient(SORT_DOCS), FakeTemplates(env), ZoneInfo("Europe/Berlin"))
g2 = sp._paket_gruppen("10.0.0.19")
check("Sortierung nach Handlung",
      [z["paket"] for z in g2["zeilen"]]
      == ["fixpkg", "kevonly", "epssonly", "nofix"],
      [z["paket"] for z in g2["zeilen"]])

# Geräteseite rendern
sp.init(FakeClient(DOCS), FakeTemplates(env), ZoneInfo("Europe/Berlin"))
resp = sp.geraet(req, "10.0.0.19")
html = " ".join(resp.html.split())
k = resp.context["kennzahlen"]
check("Kachel: Ausnutzbar = KEV (2)", k["ausnutzbar"] == 2, k["ausnutzbar"])
check("Kachel: 2 Pakete zu aktualisieren", k["pakete"] == 2
      and "2" == k["pakete_text"], (k["pakete"], k["pakete_text"]))
check("Kachel: Härtung getrennt (3)", k["haertung"] == 3, k["haertung"])
check("Kachel: offen = 5 (ohne Härtung)", k["offen"] == 5, k["offen"])
check("Abschnitte Pakete und Härtung da",
      'id="pakete"' in html and 'id="haertung"' in html
      and "Pakete zu aktualisieren" in html)
check("Härtung nennt Sicherheit",
      "gemessen" in html and "von außen festgestellt" in html)
check("CVE-Liste ist Details", 'class="paket-cves"' in html)
check("keine Riesenzahl in der Kachel",
      sp._deckel_text(8845) == "50+" and sp._deckel_text(6) == "6")

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
