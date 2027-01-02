"""macOS-Schwachstellen aus dem Apple-Release-Feed (SOFA).

Warum nicht NVD: gemessen am 02.12. - `cpe:2.3:o:apple:macos:15.8.3`
liefert 268 CVEs, darunter CVE-2021-21300 (Git, 2021). Und
`excel_for_mac` liefert 25 CVEs, alle ohne Versionsgrenze, also "passt"
auch fuer einen Build von 2026. NVD taugt fuer Windows-KBs, fuer macOS
nicht.

SOFA (sofafeed.macadmins.io) fuehrt je Release die tatsaechlich
geschlossenen CVEs, inklusive "aktiv ausgenutzt". Damit ist die Aussage
moeglich: "installiert 15.8.2, offen seit 15.8.3: 8 CVEs, 2 davon aktiv
ausgenutzt".
"""
import json
import os
import re
import time
import urllib.request

SOFA_URL = "https://sofafeed.macadmins.io/v1/macos_data_feed.json"
CACHE = "/app/data/sofa.json"
TTL = 12 * 3600


def _teile(v):
    return [int(x) for x in re.findall(r"\d+", str(v))]


def _kleiner(a, b):
    ta, tb = _teile(a), _teile(b)
    for x, y in zip(ta, tb):
        if x != y:
            return x < y
    return len(ta) < len(tb)


def version_aus(os_text):
    """'macOS 15.8.3' -> '15.8.3'; 'macOS Sequoia 15.8.3' -> '15.8.3'."""
    m = re.search(r"(\d+(?:\.\d+){0,2})", str(os_text or ""))
    return m.group(1) if m else ""


def lade_feed(jetzt=None):
    jetzt = jetzt or time.time()
    try:
        if os.path.exists(CACHE) and jetzt - os.path.getmtime(CACHE) < TTL:
            with open(CACHE, encoding="utf-8") as f:
                return json.load(f), "Cache"
    except Exception:
        pass
    try:
        r = urllib.request.Request(SOFA_URL, headers={"User-Agent": "nghls/1.0"})
        with urllib.request.urlopen(r, timeout=45) as a:
            daten = json.loads(a.read().decode("utf-8"))
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(daten, f)
        return daten, "SOFA"
    except Exception as e:
        if os.path.exists(CACHE):
            with open(CACHE, encoding="utf-8") as f:
                return json.load(f), f"Cache (SOFA nicht erreichbar: {str(e)[:40]})"
        return {}, f"nicht erreichbar: {str(e)[:60]}"


def familie(feed, version):
    """Welcher Eintrag in OSVersions gehoert zu dieser Version?"""
    haupt = _teile(version)
    if not haupt:
        return None
    for e in feed.get("OSVersions") or []:
        name = str(e.get("OSVersion") or "")
        zahlen = _teile(name)
        if zahlen and zahlen[0] == haupt[0]:
            return e
    return None


def pruefe_os(os_text, feed=None):
    """Offene CVEs: alles, was nach der installierten Version geschlossen wurde."""
    version = version_aus(os_text)
    if not version:
        return {"version": "", "grund": "keine Version erkannt", "offen": []}
    feed = feed if feed is not None else lade_feed()[0]
    e = familie(feed, version)
    if not e:
        return {"version": version, "grund": "Familie nicht im Feed", "offen": []}
    neueste = (e.get("Latest") or {}).get("ProductVersion") or ""
    releases = e.get("SecurityReleases") or []
    offen = []
    for r in releases:
        rv = r.get("ProductVersion") or ""
        if not rv or not _kleiner(version, rv):
            continue
        cves = r.get("CVEs") or {}
        offen.append({
            "release": rv,
            "datum": str(r.get("ReleaseDate") or "")[:10],
            "cves": list(cves.keys()),
            "aktiv": [k for k, v in cves.items() if v],
            "anzahl": len(cves),
            "seite": r.get("SecurityInfo") or "",
        })
    offen.sort(key=lambda x: _teile(x["release"]))
    return {"version": version, "familie": e.get("OSVersion"),
            "neueste": neueste, "aktuell": not offen, "offen": offen,
            "grund": ""}


def als_befunde(ergebnis, asset_id, os_text):
    """Ein Befund je verpasstem Release - nicht je CVE (sonst 200 Zeilen)."""
    befunde = []
    for r in ergebnis.get("offen") or []:
        aktiv = r.get("aktiv") or []
        befunde.append({
            "asset_id": asset_id,
            "paket": f"macOS {r['release']}",
            "version": ergebnis.get("version") or os_text or "",
            "cve": aktiv[0] if aktiv else (r["cves"][0] if r["cves"] else ""),
            "ist_cve": True,
            "quelle": "sofa",
            "belegt_durch": f"Apple Security Release {r['release']} ({r['datum']})",
            "status": "open",
            "fix": f"macOS {r['release']}",
            "scope": "remote",
            "urgency": "critical" if aktiv else "high",
            "beschreibung": (
                f"macOS {ergebnis.get('version')} ist aelter als {r['release']} "
                f"({r['datum']}): {r['anzahl']} CVEs geschlossen"
                + (f", davon {len(aktiv)} aktiv ausgenutzt: "
                   + ", ".join(aktiv[:4]) if aktiv else "")
                + (f" - Belege: {r['seite']}" if r.get("seite") else "")
            ),
            "cves": r["cves"][:50],
        })
    return befunde


if __name__ == "__main__":
    feed, herkunft = lade_feed()
    print(f"Feed: {herkunft}, {len(feed.get('OSVersions') or [])} Familien")
    for v in ("macOS 15.8.3", "macOS 15.8.2", "macOS 14.7.1"):
        e = pruefe_os(v, feed)
        print(f"\n{v}: neueste {e.get('neueste')} aktuell={e.get('aktuell')} "
              f"offen={len(e.get('offen') or [])}")
        for r in (e.get("offen") or [])[:3]:
            print(f"   {r['release']} {r['datum']}: {r['anzahl']} CVEs, "
                  f"{len(r['aktiv'])} aktiv")
