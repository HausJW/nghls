# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: Befunde gewichten - KEV, EPSS, Urgency.


Ein Befund ohne Gewicht ist eine Liste, kein Befund. Hier entsteht die Zahl,
die eine Lücke von einer Fußnote unterscheidet.

Die Gewichte, und warum:

    KEV ausgenutzt            +40   das einzige Merkmal, das wirklich zählt
    EPSS >= 0.5               +25   wahrscheinlich in 30 Tagen
    EPSS >= 0.1               +15
    EPSS >= 0.01              +5
    Debian urgency unimportant -0   kein Aufschlag, aber auch kein Abzug
    scope local               -10   braucht lokalen Zugriff

Deckel 100. Ein 100-Punkte-Befund ist nicht "zehnmal schlimmer" als ein
10-Punkte-Befund - er ist "hier zuerst hinsehen".
"""
import json
import os
import time

KEV_CACHE = os.getenv("KEV_CACHE", "/app/data/kev.json")
EPSS_CACHE = os.getenv("EPSS_CACHE", "/app/data/epss-cache.json")
KEV_TTL_STUNDEN = 12
EPSS_TTL_STUNDEN = 24


def _frisch(pfad, stunden):
    try:
        return (time.time() - os.path.getmtime(pfad)) <= stunden * 3600
    except OSError:
        return False


def lade_kev(pfad=None, erneut=False):
    """CISA KEV: welche CVEs werden nachweislich ausgenutzt?

    Kein Key. 1781 Einträge (Stand 13.11.2026).
    """
    import urllib.request
    pfad = pfad or KEV_CACHE
    if not erneut and os.path.exists(pfad) and _frisch(pfad, KEV_TTL_STUNDEN):
        try:
            with open(pfad, encoding="utf-8") as f:
                d = json.load(f)
            return d, "cache"
        except Exception:
            pass
    url = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
    try:
        with urllib.request.urlopen(url, timeout=120) as r:
            roh = r.read()
        d = json.loads(roh)
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        with open(pfad, "wb") as f:
            f.write(roh)
        return d, "geladen"
    except Exception as e:
        if os.path.exists(pfad):
            try:
                with open(pfad, encoding="utf-8") as f:
                    return json.load(f), f"alter Cache ({str(e)[:50]})"
            except Exception:
                pass
        return {"vulnerabilities": []}, f"nicht ladbar: {str(e)[:80]}"


def kev_index(kev_daten):
    """{CVE: eintrag} - schneller Nachschlag."""
    out = {}
    for v in (kev_daten.get("vulnerabilities") or []):
        cve = v.get("cveID")
        if cve:
            out[cve] = v
    return out


def lade_epss(cves, pfad=None):
    """EPSS für eine Liste von CVEs. In Blöcken von 100.

    Jeder Eintrag traegt sein eigenes Alter (`ts`). Alte Dateien mit nackten
    Zahlen werden als veraltet behandelt und beim naechsten erfolgreichen
    Abruf umgeschrieben; ein Fehler laesst den alten Wert stehen.
    """
    import urllib.request
    pfad = pfad or EPSS_CACHE
    cache = {}
    if os.path.exists(pfad):
        try:
            with open(pfad, encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            cache = {}
    if not isinstance(cache, dict):
        cache = {}

    def wert(v):
        if isinstance(v, dict):
            return v.get("epss"), float(v.get("ts") or 0)
        if isinstance(v, (int, float)):
            return float(v), 0.0
        return None, 0.0

    jetzt = time.time()
    fehlend = []
    for c in cves:
        e, ts = wert(cache.get(c))
        if e is None or jetzt - ts > EPSS_TTL_STUNDEN * 3600:
            fehlend.append(c)
    geholt = 0
    for i in range(0, len(fehlend), 100):
        block = fehlend[i:i + 100]
        url = "https://api.first.org/data/v1/epss?cve=" + ",".join(block)
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                d = json.loads(r.read())
            for e in (d.get("data") or []):
                cache[e["cve"]] = {"epss": float(e.get("epss") or 0),
                                   "ts": jetzt}
                geholt += 1
        except Exception as e:
            print(f"[epss] Block {i//100}: {str(e)[:60]}", flush=True)
            continue
    if geholt:
        try:
            os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
            with open(pfad, "w", encoding="utf-8") as f:
                json.dump(cache, f)
        except Exception:
            pass
    return {c: wert(cache.get(c))[0] for c in cves}

def gewicht(befund, kev, epss):
    """Punkte für einen Befund. Gibt (punkte, gründe)."""
    gründe = []
    p = 10                      # Basis: es gibt eine offene Lücke

    if kev:
        p += 40
        gründe.append(("kev", 40, "wird nachweislich ausgenutzt"))

    if epss is not None:
        if epss >= 0.5:
            p += 25
            gründe.append(("epss_sehr_hoch", 25, f"EPSS {epss:.3f}"))
        elif epss >= 0.1:
            p += 15
            gründe.append(("epss_hoch", 15, f"EPSS {epss:.3f}"))
        elif epss >= 0.01:
            p += 5
            gründe.append(("epss_mittel", 5, f"EPSS {epss:.3f}"))
        else:
            gründe.append(("epss_niedrig", 0, f"EPSS {epss:.3f}"))
    else:
        gründe.append(("epss_unbekannt", 0, "keine EPSS-Angabe"))

    # Lokale Lücken sind weniger dringend als aus der Ferne erreichbare.
    if (befund.get("scope") or "") == "local":
        p -= 10
        gründe.append(("nur_lokal", -10, "braucht lokalen Zugriff"))

    # Debian hat entschieden, es nicht zu fixen. Das ist eine Aussage der
    # Quelle, keine Lücke, die wir entdeckt haben.
    urg = befund.get("urgency") or ""
    if urg == "unimportant":
        p -= 5
        gründe.append(("debian_unwichtig", -5,
                       "Debian: urgency unimportant"))
    elif urg == "low":
        gründe.append(("debian_niedrig", 0, "Debian: urgency low"))

    # -18: GEMESSEN - der Kopf der Anzeige sagt "Deckel 100",

    # `gewicht()` machte nur `max(p, 0)`. Ein Befund mit vielen
    # Zuschlägen konnte 400 Punkte tragen und die Liste
    # verzerren.
    return max(0, min(int(p), 100)), gründe


def anreichern(befunde, kev_daten=None, epss_map=None):
    """Befunde mit KEV und EPSS versehen und gewichten."""
    if kev_daten is None:
        kev_daten, _ = lade_kev()
    kidx = kev_index(kev_daten)

    if epss_map is None:
        cves = sorted({b["cve"] for b in befunde
                       if str(b.get("cve", "")).startswith("CVE-")})
        epss_map = lade_epss(cves)

    for b in befunde:
        cve = b.get("cve")
        k = kidx.get(cve)
        b["kev"] = bool(k)
        if k:
            b["kev_name"] = k.get("vulnerabilityName")
            b["kev_seit"] = k.get("dateAdded")
        b["epss"] = epss_map.get(cve) if cve else None
        punkte, gründe = gewicht(b, b["kev"], b["epss"])
        b["punkte"] = punkte
        # -17: GEMESSEN - der EPSS-Anteil wurde aus der

        # Gesamtpunktzahl ZURUECKGERECHNET: punkte - 10 - kev + lokal.
        # Der Abzug fuer "Debian: unimportant" (-5) fehlte in der
        # Formel, also stand dort 5 Punkte zu viel. Und der Deckel bei
        # 100 verfaelschte die Rechnung weiter.
        # Jetzt: die Beitraege aus den Gruenden ablesen, nicht raten.
        _posten = {g: pp for g, pp, _t in gründe}
        b["gewichte"] = {
            "basis": 10,
            "kev": 40 if b["kev"] else 0,
            "epss": sum(pp for g, pp in _posten.items()
                        if g.startswith("epss_")),
            "cvss": sum(pp for g, pp in _posten.items()
                        if g.startswith("cvss_")),
            "lokal": _posten.get("nur_lokal", 0),
            "debian": _posten.get("debian_unwichtig", 0),
        }
        b["begruendung"] = [{"grund": g, "punkte": p, "text": t}
                            for g, p, t in gründe]
    return befunde
