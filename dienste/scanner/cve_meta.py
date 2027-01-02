"""Die CVE-Beschreibung einzeln bei NVD holen - das geht, auch ohne Key.

Einzelabfrage per cveId ist deutlich billiger als cpeName und wurde beim Test
nicht mit 503 abgewiesen. Sie wird gecacht, damit sie nur einmal laeuft.
"""
import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/app")
import feeds

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def beschreibung(cve_id, timeout=45):
    """CVE-Beschreibung + CVSS. Gecacht 30 Tage."""
    key = f"cvemetadata:{cve_id}"
    z = feeds.cache_hol(key, 30 * 86400)
    if z is not None:
        return z, "cache"

    feeds._nvd_warte()
    url = f"{NVD}?cveId={cve_id}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "ndr-nextgen/1.0 (homelab)"})
    if feeds.NVD_KEY:
        req.add_header("apiKey", feeds.NVD_KEY)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, str(e)[:80]

    for v in d.get("vulnerabilities", []):
        c = v.get("cve", {})
        if c.get("id") != cve_id:
            continue
        cvss = None
        for q in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = c.get("metrics", {}).get(q) or []
            if ms:
                cvss = ms[0].get("cvssData", {}).get("baseScore")
                break
        wert = {
            "beschreibung": (c.get("descriptions") or [{}])[0].get("value", ""),
            "cvss": cvss,
            "published": c.get("published"),
        }
        feeds.cache_setz(key, wert)
        return wert, "nvd"
    return None, "nicht gefunden"


if __name__ == "__main__":
    for cve in ["CVE-2026-123158", "CVE-2021-44228"]:
        w, herkunft = beschreibung(cve)
        print(f"=== {cve} ({herkunft}) ===")
        if w:
            print(f"  CVSS: {w.get('cvss')}")
            print(f"  {w.get('beschreibung', '')[:200]}")
        print()
