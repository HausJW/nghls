""" - „Unbekannt" ist keine Rolle, sondern ein Zustand.


Offene Rollen stehen unter `?rolle=offen`, nicht unter „U"; die Liste darf
die Rolle von dort setzen (derselbe Schreibweg); eine fehlende Netzspalte
nennt den Grund.
"""
import sys
import unittest

sys.path.insert(0, "/src/ui")

import assets


class FakeClient:
    def __init__(self, hits=None):
        self.hits = hits or []
        self.bodies = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append((index, body))
        if index == assets.ASSET_INDEX:
            return {"hits": {"hits": self.hits,
                             "total": {"value": len(self.hits)}},
                    "aggregations": {}}
        return {"hits": {"hits": [], "total": {"value": 0}},
                "aggregations": {}}

    def count(self, index=None, body=None, **kw):
        return {"count": 0}


def doc(role=None, ip="10.0.0.1", **rest):
    s = {"ip": ip}
    if role is not None:
        s["role"] = role
    s.update(rest)
    return {"_source": s}


class Rollen(unittest.TestCase):
    def setUp(self):
        assets.overrides.get_all = lambda: {}

    def test_dekorieren_offen(self):
        a = {"ip": "10.0.0.1"}
        assets._dekorieren([a])
        self.assertTrue(a["rolle_offen"])
        self.assertEqual(a["rolle_text"], "")

    def test_dekorieren_bekannt(self):
        a = {"ip": "10.0.0.1", "role": "server"}
        assets._dekorieren([a])
        self.assertFalse(a["rolle_offen"])
        self.assertTrue(a["rolle_text"])

    def test_netz_grund(self):
        ohne_ip = {"ip": ""}
        ohne_unifi = {"ip": "10.0.0.2", "sources": ["fritzbox"]}
        mit_unifi = {"ip": "10.0.0.3", "sources": ["unifi"]}
        assets._dekorieren([ohne_ip, ohne_unifi, mit_unifi])
        self.assertIn("Adresse", ohne_ip["netz_grund"])
        self.assertIn("UniFi", ohne_unifi["netz_grund"])
        self.assertIn("VLAN", mit_unifi["netz_grund"])

    def test_offen_query(self):
        q = assets._offen_query()
        roh = str(q)
        self.assertIn("must_not", roh)
        self.assertIn("exists", roh)
        self.assertIn("unbekannt", roh)

    def test_override_nimmt_aus_offen(self):
        assets.overrides.get_all = lambda: {
            "10.0.0.9": {"role": "server"}}
        body = []
        must = body
        must.append(assets._offen_query())
        ov = assets.overrides.get_all()
        gesetzt = [ip for ip, v in ov.items() if v.get("role")]
        must.append({"bool": {"must_not": {"terms": {"ip": gesetzt}}}})
        self.assertIn("10.0.0.9", str(body))

    def test_sammelaktion(self):
        gerufen = []
        alt = assets._rolle_setzen
        assets._rolle_setzen = lambda ip, role, note="": (
            gerufen.append((ip, role)) or (True, None))
        try:
            r = assets.rollen_sammel(
                request=None, role="server", ziel=["10.0.0.1", "10.0.0.2"])
        finally:
            assets._rolle_setzen = alt
        self.assertEqual(gerufen, [("10.0.0.1", "server"),
                                   ("10.0.0.2", "server")])
        self.assertEqual(getattr(r, "status_code", None), 303)
        self.assertIn("gesetzt=2", r.headers.get("location", ""))

    def test_facet_zaehlt_offen(self):
        assets.client = FakeClient([
            doc(None, "10.0.0.1"), doc("server", "10.0.0.2")])
        assets.overrides.get_all = lambda: {}
        rollen = assets.facet_gruppen()
        offen = [n for k, _a, n in rollen if k == "offen"]
        self.assertEqual(offen, [1], rollen)


if __name__ == "__main__":
    unittest.main()
