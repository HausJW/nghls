""" - sort=ip mit IPv4, IPv6 und Zeilen ohne IP.


`ipaddress` vergleicht IPv4 nicht mit IPv6; die Seite antwortete mit 500.
Der Schluessel ist (Familie, Zahl), Unlesbares ans Ende.
"""
import sys
import unittest

sys.path.insert(0, "/src/ui")

import assets


class FakeClient:
    def __init__(self, hits):
        self.hits = hits

    def search(self, index=None, body=None, **kw):
        if index == assets.ASSET_INDEX:
            return {"hits": {"hits": self.hits,
                             "total": {"value": len(self.hits)}},
                    "aggregations": {}}
        return {"hits": {"hits": [], "total": {"value": 0}},
                "aggregations": {}}

    def count(self, index=None, body=None, **kw):
        return {"count": 0}


def a(ip=None):
    s = {"display_name": ip or "ohne"}
    if ip:
        s["ip"] = ip
    return {"_source": s}


class SortIp(unittest.TestCase):
    def setUp(self):
        assets.client = FakeClient([a("fe80::1"), a("10.0.0.2"),
                                    a("10.0.0.1"), a()])
        assets.overrides.get_all = lambda: {}

    def test_kein_500_und_v4_vor_v6(self):
        hits, _total = assets.load_assets(sort="ip", limit=20)
        ips = [h.get("ip") for h in hits]
        self.assertEqual(ips[:2], ["10.0.0.1", "10.0.0.2"], ips)
        self.assertIn("fe80::1", ips)
        self.assertIsNone(ips[-1], ips)

    def test_richtung_umkehr(self):
        hits, _total = assets.load_assets(sort="ip", richtung="desc", limit=20)
        ips = [h.get("ip") for h in hits]
        self.assertIsNone(ips[0], ips)  # Unlesbares zuerst bei desc
        self.assertLess(ips.index("fe80::1"), ips.index("10.0.0.1"))
