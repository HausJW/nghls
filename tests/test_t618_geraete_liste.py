# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Geräteliste zählt Schwachstellen (Paketgruppen), nicht CVE-Dokumente."""

import os
import sys
import types
from datetime import timezone

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
sys.path.insert(0, "/app")
sys.path.insert(0, UI)

import schwachstellen_page as sp  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), info))


def doc(asset, paket, cve, *, kev=False, epss=0.0, cvss=5.0,
        status="offen", quelle="paket", cve_art="cve",
        fix="1.2", version="1.0", vektor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N"):
    return {
        "asset_id": asset, "paket": paket, "cve": cve, "kev": kev,
        "epss": epss, "cvss": cvss, "status": status, "quelle": quelle,
        "cve_art": cve_art, "fix": fix, "version": version,
        "versionsbezug": "before 2.0", "versionsbezug_status": "betroffen",
        "cvss_vektor": vektor, "ist_cve": True,
    }


DOCS = [
    # pihole: 3 Paketgruppen, 5 offene CVEs (+ Härtung + behoben zählen nicht)
    doc("10.0.20.19", "linux-headers-6.12.57-amd64", "CVE-2026-0001",
        kev=True, epss=0.4, cvss=7.8, version="6.12.57"),
    doc("10.0.20.19", "linux-headers-6.12.57-amd64", "CVE-2026-0002",
        cvss=5.6, version="6.12.57"),
    doc("10.0.20.19", "linux-headers-6.12.57-amd64", "CVE-2026-0003",
        cvss=5.6, version="6.12.57"),
    doc("10.0.20.19", "heif-gdk-pixbuf", "CVE-2026-0004", cvss=6.0),
    doc("10.0.20.19", "apache2-bin", "CVE-2026-0005", cvss=5.3),
    doc("10.0.20.19", "linux-headers-6.12.57-amd64", "CVE-2026-0006",
        status="behoben"),
    doc("10.0.20.19", "CPU-Mitigation Meltdown", "HAERTUNG-MELTDOWN",
        quelle="haertung", cve_art="haertung", fix="", cvss=7.5),
    # nginx: 2 Paketgruppen, 2 CVEs
    doc("10.0.20.30", "nginx-common", "CVE-2026-1001", kev=True,
        epss=0.2, cvss=8.0),
    doc("10.0.20.30", "libnginx-mod-http", "CVE-2026-1002", cvss=6.0),
    # 10.0.20.237: 1 Paketgruppe, 1 CVE
    doc("10.0.20.237", "openssl", "CVE-2026-2001", cvss=5.9),
]

NAMEN = {"10.0.20.19": "pihole", "10.0.20.30": "nginx",
         "10.0.20.237": "10.0.20.237"}


def _wert(d, pfad):
    cur = d
    for teil in str(pfad).split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(teil)
    return cur


def _passt(d, q):
    if not q or "match_all" in q:
        return True
    if "term" in q:
        feld, wert = next(iter(q["term"].items()))
        return _wert(d, feld) == wert
    if "terms" in q:
        feld, werte = next(iter(q["terms"].items()))
        return d.get(feld) in werte
    if "prefix" in q:
        feld, wert = next(iter(q["prefix"].items()))
        if isinstance(wert, dict):
            wert = wert.get("value", "")
        return str(d.get(feld) or "").startswith(str(wert))
    if "bool" in q:
        b = q["bool"] or {}
        for feld in ("filter", "must"):
            for c in b.get(feld) or []:
                if not _passt(d, c):
                    return False
        for c in b.get("must_not") or []:
            if _passt(d, c):
                return False
        should = b.get("should") or []
        if should:
            n = sum(1 for c in should if _passt(d, c))
            if n < int(b.get("minimum_should_match") or 1):
                return False
        return True
    return True


class FakeClient:
    def search(self, index, body):
        if index == sp.ASSET_INDEX:
            q = body.get("query") or {}
            werte = []
            if "terms" in q:
                feld, liste = next(iter(q["terms"].items()))
                if feld == "ip":
                    werte = [ip for ip in liste if ip in NAMEN]
            return {"hits": {"hits": [
                {"_source": {"ip": ip, "hostname": NAMEN.get(ip)}}
                for ip in werte]}}
        if index != sp.INDEX:
            return {"hits": {"hits": []}}
        q = body.get("query") or {}
        docs = [d for d in DOCS if _passt(d, q)]
        by_asset = {}
        for d in docs:
            by_asset.setdefault(d["asset_id"], []).append(d)
        geraete_buckets = []
        for asset, liste in by_asset.items():
            pakete = {}
            for d in liste:
                pakete[d["paket"]] = pakete.get(d["paket"], 0) + 1
            kev = sum(1 for d in liste if d.get("kev"))
            ausn = sum(1 for d in liste
                       if d.get("kev")
                       or ((d.get("epss") or 0) >= 0.1
                           and str(d.get("cvss_vektor") or "").startswith(
                               "CVSS:3.1/AV:N")))
            geraete_buckets.append({
                "key": asset, "doc_count": len(liste),
                "kev": {"doc_count": kev},
                "ausnutzbar": {"doc_count": ausn},
                "schwachstellen": {
                    "buckets": [{"key": k, "doc_count": v}
                                for k, v in pakete.items()],
                    "sum_other_doc_count": 0,
                },
                "fix": {"doc_count": sum(
                    1 for d in liste if d.get("fix"))},
                "stufe": {"value": max(
                    (float(d.get("cvss") or 0) for d in liste), default=None)},
                "dringlichkeit": {"buckets": []},
                "zuletzt_a": {"value": None},
                "zuletzt_b": {"value": None},
                "zuletzt_c": {"value": None},
            })
        return {"hits": {"total": {"value": len(docs)}, "hits": []},
                "aggregations": {"geraete": {
                    "buckets": geraete_buckets,
                    "sum_other_doc_count": 0}}}


sp.init(FakeClient(), None, timezone.utc)
g = sp._geraete_liste()
zeilen = g["zeilen"]
nach = {z["ip"]: z for z in zeilen}

check("drei Geräte", g["geraete"] == 3, g["geraete"])
check("pihole: 3 Schwachstellen (nicht 5 CVEs)",
      nach["10.0.20.19"]["schwachstellen"] == 3
      and nach["10.0.20.19"]["cves"] == 5, nach.get("10.0.20.19"))
check("nginx: 2 Schwachstellen, 2 CVEs",
      nach["10.0.20.30"]["schwachstellen"] == 2
      and nach["10.0.20.30"]["cves"] == 2, nach.get("10.0.20.30"))
check("10.0.20.237: 1 Schwachstelle, 1 CVE",
      nach["10.0.20.237"]["schwachstellen"] == 1
      and nach["10.0.20.237"]["cves"] == 1, nach.get("10.0.20.237"))
check("Summe der Schwachstellen = 6", g["schwachstellen"] == 6,
      g["schwachstellen"])
check("Härtung zählt nicht mit (pihole bleibt 3)",
      nach["10.0.20.19"]["schwachstellen"] == 3
      and nach["10.0.20.19"]["cves"] == 5)
check("Sortierung: ausnutzbar/KEV zuerst, dann Gruppen",
      [z["ip"] for z in zeilen]
      == ["10.0.20.19", "10.0.20.30", "10.0.20.237"],
      [z["ip"] for z in zeilen])
check("alte Spalte pakete ist weg",
      all("pakete" not in z for z in zeilen))

# Vorlage: Kopfzeile und führende Zahl
sys.path.insert(0, HIER)
import _anwendung  # noqa: E402,F401

req = types.SimpleNamespace(
    query_params={},
    url=types.SimpleNamespace(
        path="/schwachstellen", query="",
        include_query_params=lambda **kw: types.SimpleNamespace(
            path="/schwachstellen", query="lang=" + str(kw.get("lang", "")))),
    state=types.SimpleNamespace(anmeldung_aus=True, benutzer=None))
html = _anwendung.env.get_template("schwachstellen.html").render(
    request=req, kopf={"ausnutzbar": 2, "pakete": 0, "geraete": 3,
                       "kev": 2, "kev_cves": 2},
    liste=None, geraete=g, zaehlung={"offen": 8, "behoben": 1},
    ansicht="funde", fehler="", filter={})
flach = " ".join(html.split())
check("Kopfzeile nennt Geräte, Schwachstellen, ausnutzbar",
      "3 Geräte · 6 Schwachstellen · 2 ausnutzbar" in flach, "")
check("Kopf spalte Schwachstellen", ">Schwachstellen<" in flach)
check("keine Spalte Pakete mehr", ">Pakete<" not in flach)
check("kleine CVE-Zahl unter der führenden Zahl", "5 CVEs" in flach)

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info and not ok else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
