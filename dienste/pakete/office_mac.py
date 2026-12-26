"""Office fuer Mac: CVEs aus Microsofts Release Notes.

Warum nicht NVD: `cpe:2.3:a:microsoft:excel_for_mac` liefert 25 CVEs, alle
ohne Versionsgrenze - sie "passen" damit auch auf Build 16.115 von 2026.
Die Release Notes fuehren je Update die Version, den Build und die
tatsaechlich geschlossenen CVEs.

Gemessen 02.12.: die Seite nennt z. B.
    November 10, 2026  Version 16.115 (Build 26110837)  140 CVEs
Damit ist die Aussage moeglich: installiert 16.103, offen bis 16.115:
diese CVEs.
"""
import json
import os
import re
import time
import urllib.request

URL = ("https://learn.microsoft.com/en-us/officeupdates/"
       "release-notes-office-for-mac")
CACHE = "/app/data/office-mac.html"
TTL = 24 * 3600


def _hole():
    jetzt = time.time()
    if os.path.exists(CACHE) and jetzt - os.path.getmtime(CACHE) < TTL:
        with open(CACHE, encoding="utf-8", errors="ignore") as f:
            return f.read(), "Cache"
    r = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 nghls"})
    with urllib.request.urlopen(r, timeout=45) as a:
        html = a.read().decode("utf-8", errors="ignore")
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        f.write(html)
    return html, "Microsoft"


def _zahl(v):
    return [int(x) for x in re.findall(r"\d+", str(v))]


def _kleiner(a, b):
    ta, tb = _zahl(a), _zahl(b)
    for x, y in zip(ta, tb):
        if x != y:
            return x < y
    return len(ta) < len(tb)


def lade_releases():
    """[{'version': '16.115', 'build': '26110837', 'datum': ..., 'cves': [...]}]"""
    html, herkunft = _hole()
    aus = []
    for block in re.split(r"(?=<h2 )", html):
        m2 = re.search(r"<h2[^>]*>(.*?)</h2>", block, re.S)
        if not m2:
            continue
        datum = re.sub("<[^>]+>", "", m2.group(1)).strip()
        text = re.sub(r"\s+", " ", re.sub("<[^>]+>", " ", block))
        mv = re.search(r"Version (\d+\.\d+)(?: \(Build (\d+)\))?", text)
        if not mv:
            continue
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", block)))
        aus.append({"version": mv.group(1), "build": mv.group(2) or "",
                    "datum": datum, "cves": cves})
    aus.sort(key=lambda x: _zahl(x["version"]))
    return aus, herkunft


def pruefe_app(version, releases=None):
    """Welche Releases sind neuer als die installierte Fassung?"""
    releases = releases if releases is not None else lade_releases()[0]
    v = ".".join(str(x) for x in _zahl(version)[:2])
    if not v:
        return {"version": version, "offen": [], "grund": "keine Version"}
    neuer = [r for r in releases if _kleiner(v, r["version"])]
    return {"version": v, "offen": neuer, "grund": "",
            "neueste": releases[-1]["version"] if releases else ""}


def als_befunde(ergebnis, asset_id, app_name, version):
    befunde = []
    for r in ergebnis.get("offen") or []:
        if not r["cves"]:
            continue
        befunde.append({
            "asset_id": asset_id,
            "paket": f"{app_name} {r['version']}",
            "version": str(version),
            "cve": r["cves"][0],
            "ist_cve": True,
            "quelle": "office-mac",
            "belegt_durch": f"{app_name} {r['version']} ({r['datum']})",
            "status": "open",
            "fix": f"{app_name} {r['version']}",
            "scope": "local",
            "urgency": "high",
            "beschreibung": (
                f"{app_name} {version} ist aelter als {r['version']} "
                f"({r['datum']}): {len(r['cves'])} CVEs geschlossen. "
                f"Update ueber Microsoft AutoUpdate."
            ),
            "cves": r["cves"][:50],
        })
    return befunde


if __name__ == "__main__":
    rel, herkunft = lade_releases()
    print(f"{herkunft}: {len(rel)} Releases, neuestes {rel[-1]['version']} "
          f"({rel[-1]['datum']}, {len(rel[-1]['cves'])} CVEs)")
    for v in ("16.115.3", "16.103.0"):
        e = pruefe_app(v, rel)
        print(f"\n{v}: offen bis {e.get('neueste')} - "
              f"{len(e['offen'])} Release(s)")
        for b in als_befunde(e, "x", "Microsoft Excel", v)[:3]:
            print(f"   {b['paket']}: {b['beschreibung'][:90]}")
