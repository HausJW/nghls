# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Scan-Ziel ohne Asset: IP -> MAC aufloesen, Asset anlegen/ergaenzen.


Befund (.117): 10.0.20.123 hatte kein ndr-assets-Dokument; der Scanner
schrieb asset_id = IP, das Asset (openvas) hing an der MAC. Jetzt: Join
IP -> MAC -> vorhandenes MAC-Asset (ip nachtragen), sonst Asset anlegen
mit ip/exposition.dienste/quellen.scanner; hostname nur aus PTR.

Gegenprobe (Fix zurueckgenommen -> rot):
  MAC-Suche im Join entfernt: 2 rot.
  asset_fuer_scan legt nicht an: 1 rot.
"""
import ast
import sys

sys.path.insert(0, "/src/dienste/scanner")

import asset_join as AJ  # noqa: E402

checks = []


def check(name, cond, info=""):
    checks.append((name, bool(cond), "" if cond else str(info)))


class FakeClient:
    def __init__(self, assets=None, vulns=None):
        self.assets = assets or {}
        self.vulns = vulns or []
        self.queries = []

    def search(self, index=None, size=None, body=None, **kw):
        self.queries.append((index, body))
        q = (body or {}).get("query") or {}
        if index == "ndr-assets":
            term = q.get("term") or {}
            if "ip" in term:
                v = term["ip"]
                for k, d in self.assets.items():
                    if d.get("ip") == v:
                        return {"hits": {"hits": [{"_id": k, "_source": d}]}}
                return {"hits": {"hits": []}}
            if "terms" in q:
                pass
            should = (q.get("bool") or {}).get("should") or []
            for c in should:
                t = c.get("term") or {}
                if "mac" in t:
                    for k, d in self.assets.items():
                        if d.get("mac") == t["mac"]:
                            return {"hits": {"hits": [{"_id": k, "_source": d}]}}
                if "macs_kw" in c.get("terms", {}):
                    for k, d in self.assets.items():
                        if t.get("mac") in (d.get("macs_kw") or []):
                            return {"hits": {"hits": [{"_id": k, "_source": d}]}}
            return {"hits": {"hits": []}}
        if index == "ndr-inventory":
            return {"hits": {"hits": []}}
        if index == "ndr-syslog":
            return {"hits": {"hits": []}}
        if index == "ndr-schwachstellen":
            from collections import Counter
            c = Counter(v.get("asset_id") for v in self.vulns)
            return {"aggregations": {"a": {"buckets": [
                {"key": k, "doc_count": n} for k, n in c.items()]}}}
        return {"hits": {"hits": []}}

    def exists(self, index=None, id=None, **kw):
        if index == "ndr-assets":
            return id in self.assets
        return False

    def index(self, index=None, id=None, body=None, **kw):
        if index == "ndr-assets":
            self.assets[id] = dict(body)
        return {"result": "creat"}

    def update(self, index=None, id=None, body=None, **kw):
        if index == "ndr-assets" and id in self.assets:
            doc = (body or {}).get("doc") or {}
            self.assets[id].update(doc)
            sc = (body or {}).get("script") or {}
            if sc.get("params", {}).get("t"):
                self.assets[id].setdefault("quellen", {})["scanner"] = sc["params"]["t"]
        return {"result": "updated"}

    def update_by_query(self, index=None, body=None, **kw):
        q = ((body or {}).get("query") or {}).get("term", {}).get("asset_id")
        p = ((body or {}).get("script") or {}).get("params") or {}
        for v in self.vulns:
            if v.get("asset_id") == q:
                v["asset_id"] = p.get("neu")
                v["asset_id_alt"] = p.get("alt")
        return {"updated": 1}


# Kein ARP/Syslog/Ptr in der Testumgebung: deterministisch leer
AJ.mac_aus_arp = lambda ip: ""
AJ.mac_aus_syslog = lambda client, ip, tage=30: ""
AJ.ptr_name = lambda ip, timeout=2.0: ""

print("=== 1) kein Asset, keine MAC, kein PTR -> anlegen ===")
fc = FakeClient()
dienste = [{"port": 80, "protocol": "tcp", "state": "open", "name": "http"},
           {"port": 443, "protocol": "tcp", "state": "open", "name": "https"}]
aid = AJ.asset_fuer_scan(fc, "10.0.20.123", dienste=dienste)
check("asset_id = IP", aid == "10.0.20.123", aid)
doc = fc.assets.get("10.0.20.123") or {}
check("Dokument angelegt mit ip", doc.get("ip") == "10.0.20.123")
check("exposition.dienste = 2", len((doc.get("exposition") or {}).get("dienste") or []) == 2,
      (doc.get("exposition") or {}).get("anzahl"))
check("exposition.quelle scan", (doc.get("exposition") or {}).get("quelle") == "scan")
check("quellen.scanner gesetzt", bool((doc.get("quellen") or {}).get("scanner")))
check("hostname leer ohne PTR", doc.get("hostname") == "", doc.get("hostname"))
check("nie unknown-<ip> als hostname", "unknown-" not in str(doc.get("hostname") or ""))

print("=== 2) zweiter Lauf legt nichts doppelt an ===")
n_vor = len(fc.assets)
aid2 = AJ.asset_fuer_scan(fc, "10.0.20.123", dienste=dienste)
check("gleiche Kennung", aid2 == aid)
check("kein zweites Dokument", len(fc.assets) == n_vor, len(fc.assets))

print("=== 3) IP -> MAC -> vorhandenes MAC-Asset ===")
fc2 = FakeClient({"02:e5:72:f9:39:f7": {"mac": "02:e5:72:f9:39:f7",
                                         "hostname": "openvas",
                                         "ohne_ip": True,
                                         "sources": ["proxmox"]}})
AJ.mac_aus_syslog = lambda client, ip, tage=30: "02:e5:72:f9:39:f7"
aid3 = AJ.asset_fuer_scan(fc2, "10.0.20.123", dienste=dienste)
check("MAC-Asset gewaehlt (kein neues)", aid3 == "02:e5:72:f9:39:f7", aid3)
check("kein IP-Dokument entstanden", "10.0.20.123" not in fc2.assets)
d3 = fc2.assets["02:e5:72:f9:39:f7"]
check("ip am Asset nachgetragen", d3.get("ip") == "10.0.20.123")
check("ohne_ip weg", d3.get("ohne_ip") is False)
check("exposition am MAC-Asset", len((d3.get("exposition") or {}).get("dienste") or []) == 2)
check("quellen.scanner am MAC-Asset", bool((d3.get("quellen") or {}).get("scanner")))

print("=== 4) PTR-Name wird uebernommen ===")
AJ.mac_aus_syslog = lambda client, ip, tage=30: ""
AJ.ptr_name = lambda ip, timeout=2.0: "openvas.example"
fc3 = FakeClient()
AJ.asset_fuer_scan(fc3, "10.0.20.99")
d4 = fc3.assets.get("10.0.20.99") or {}
check("hostname aus PTR", d4.get("hostname") == "openvas.example")
check("hostname_quelle ptr", d4.get("hostname_quelle") == "ptr")
AJ.ptr_name = lambda ip, timeout=2.0: ""

print("=== 5) reparatur_waisen: Funde von IP auf MAC-Asset ===")
fc4 = FakeClient({"02:e5:72:f9:39:f7": {"mac": "02:e5:72:f9:39:f7",
                                         "hostname": "openvas"}},
                 vulns=[{"asset_id": "10.0.20.123", "cve": "CVE-X"}])
AJ.mac_aus_syslog = lambda client, ip, tage=30: "02:e5:72:f9:39:f7"
r = AJ.reparatur_waisen(fc4, tun=True)
check("Waisen umgeschrieben", r["umgeschrieben"] == 1, r)
check("Funde haengen am MAC-Asset", fc4.vulns[0]["asset_id"] == "02:e5:72:f9:39:f7",
      fc4.vulns)

print("=== 6) Scanner: Join im Lauf, OS aus nmap nur gruendlich ===")
SCN = open("/src/dienste/scanner/scanner.py", encoding="utf-8").read()
check("asset_map im Lauf", "asset_map = {}" in SCN)
check("asset_fuer_scan je Ziel", "asset_join.asset_fuer_scan(" in SCN)
check("Befund traegt asset_map", "asset_map=asset_map" in SCN)
check("_t39 nutzt ziel_aid", "ziel_aid = str((asset_map or {}).get(str(ziel)) or ziel)" in SCN)
check("nmap -O nur bei gruendlich", '"--osscan-limit"' in SCN)
check("parse_nmap os_aus", "def parse_nmap(xml_text, ziel, melde_timeout=None, os_aus=None):" in SCN)
check("_t32 legt Asset an wenn fehlend", "asset_join as _aj" in SCN and "_da = client.exists(index=\"ndr-assets\", id=asset)" in SCN)
check("_t32 laute Logzeile", "schwachstellen {asset}:" in SCN)
check("Waisen-Reparatur beim Start", "reparatur_waisen(client, tun=True)" in SCN)

print("=== 7) parse_nmap OS-Erkennung (funktional) ===")
import xml.etree.ElementTree as ET
tree = ET.parse(io_str := __import__("io").StringIO("""<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="10.0.20.123" addrtype="ipv4"/>
<os><osmatch name="Linux 5.0 - 5.14" accuracy="96"/></os>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh"/></port></ports></host></nmaprun>"""))
os_aus = []
# parse_nmap braucht ET im Modul - Auszug laden
import re
m = re.search(r"def parse_nmap\(.*?\n(?:.*?\n)*?    return out\n", SCN)
ns = {"ET": ET, "print": print}
exec(m.group(0), ns)
d = ns["parse_nmap"](open("/dev/stdin").read() if False else """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="10.0.20.123" addrtype="ipv4"/>
<os><osmatch name="Linux 5.0 - 5.14" accuracy="96"/></os>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh"/></port></ports></host></nmaprun>""", "10.0.20.123", os_aus=os_aus)
check("parse_nmap liefert Dienst", len(d) == 1 and d[0]["port"] == 22)
check("OS aus osmatch", os_aus == ["Linux 5.0 - 5.14"], os_aus)

print("=== 7b) Waisen-Regel: 6er-Fixture ===")
FIX = ["10.0.20.237", "10.0.20.5", "10.0.20.124", "10.0.20.151",
       "unknown-10.0.10.33", "10.0.20.123"]
fc5 = FakeClient({}, vulns=[{"asset_id": a, "cve": "CVE-1"} for a in FIX]
                 + [{"asset_id": "10.0.20.19", "cve": "CVE-2"}])
fc5.assets["10.0.20.19"] = {"ip": "10.0.20.19"}
w = AJ.waisen_liste(fc5)
check("Waisen erkannt (6)", len(w) == 6 and set(w) == set(FIX), w)
check("Asset mit Dokument zaehlt nicht", "10.0.20.19" not in w)
check("Scanner meldet Waisen-Rest", "waisen_liste(client)" in SCN)

print("=== 8) Geraeteseite leitet IP auf Asset-Schluessel um ===")
SP = open("/src/ui/schwachstellen_page.py", encoding="utf-8").read()
check("Redirect von IP auf Asset", "schwachstellen/geraet/{_h[0]['_id']}" in SP)
check("RedirectResponse importiert", "RedirectResponse" in SP.split("def ")[0])

print()
rot = 0
for name, ok, info in checks:
    if not ok:
        rot += 1
    print(("OK   " if ok else "FEHL ") + name
          + (f"  [{info}]" if info else ""))
print(f"\n{len(checks)} Pruefungen, {rot} rot")
sys.exit(0 if rot == 0 else 1)
