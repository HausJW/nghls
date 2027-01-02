# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Exposition - welche Dienste sind auf einem Asset offen?


**Warum nicht ueber eingehende Flows:** am 17.11. gemessen - 272.621 Flows
mit externem Absender und internem Ziel in 30 Tagen, davon 16.328 mit
direction=ingress. Die Zielports sind 57.152, 54.321, 49.153, 52.432 -
also Rueckwege ausgehender Verbindungen, keine eingehenden Dienste. Reine
SYN-Pakete werden nicht getrennt exportiert. Aus NetFlow laesst sich
"jemand wollte hereinkommen" nicht ableiten.

Also aus dem **Scan**: der liefert Port, Name, Produkt, Version, CPE.

**Kein Eintrag heisst "nicht gemessen", nicht "nicht erreichbar".** Ein
Asset ohne Scan bekommt kein `exposition`-Feld. Die Anzeige zeigt das als
"datenlage: teilweise", nicht als "0 offene Dienste".
"""
import re
from datetime import datetime

# Ports, auf denen eine Verwaltung sitzt. Wer einen davon offen hat,
# sollte das wissen - nicht weil es ein Fehler ist, sondern weil es eine
# Angriffsflaeche ist, die man absichtlich offen laesst oder nicht.
ADMIN_PORTS = (22, 3389, 5900, 445, 5001, 21, 23)

# Mehr als das braucht kein Mensch in einer Anzeige.
MAX_DIENSTE = 200


def _datum(wert):
    """Nur der Tag - die Anzeige will kein "T12:40:07.230778+00:00"."""
    if not wert:
        return None
    s = str(wert)
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return s[:10] if len(s) >= 10 else None


def _dienste_aus_job(job):
    """Alle offenen Dienste eines Scan-Jobs, nach IP.

    `ergebnisse` ist {ip: [ {port, name, product, version, cpe, state}, ... ]}.
    Nur `state == "open"` zaehlt - `filtered` und `closed` sind keine
    offenen Tueren.
    """
    aus = {}
    erg = (job or {}).get("ergebnisse") or {}
    if not isinstance(erg, dict):
        return aus
    for ip, ports in erg.items():
        if not isinstance(ports, list):
            continue
        offen = []
        for p in ports:
            if not isinstance(p, dict):
                continue
            if str(p.get("state") or "").lower() != "open":
                continue
            try:
                nummer = int(p.get("port"))
            except (TypeError, ValueError):
                continue
            d = {"port": nummer,
                 "name": (p.get("name") or "").strip()[:60] or None}
            if p.get("product"):
                d["product"] = str(p["product"]).strip()[:80]
            if p.get("version"):
                d["version"] = str(p["version"]).strip()[:80]
            if p.get("cpe"):
                d["cpe"] = str(p["cpe"]).strip()[:160]
            if p.get("protocol"):
                d["proto"] = str(p["protocol"]).lower()[:6]
            offen.append(d)
        offen.sort(key=lambda x: x["port"])
        aus[str(ip)] = offen[:MAX_DIENSTE]
    return aus


def exposition_je_ip(jobs):
    """Aus Scan-Jobs die Exposition je IP - der juengste Lauf gewinnt.

    `jobs` ist eine Liste von Job-Dokumenten, egal in welcher Reihenfolge.
    Ein aelterer Scan darf einen neueren NIE ueberschreiben: das waere
    eine Luege ueber den Zustand von heute.
    """
    # juengster zuerst
    def _zeit(j):
        w = (j or {}).get("beendet") or (j or {}).get("gestartet") or ""
        return str(w)

    sortiert = sorted([j for j in (jobs or []) if isinstance(j, dict)],
                      key=_zeit, reverse=True)

    aus = {}
    for job in sortiert:
        stand = _datum(job.get("beendet") or job.get("gestartet"))
        if not stand:
            continue
        for ip, dienste in _dienste_aus_job(job).items():
            if ip in aus:
                continue          # juengerer Lauf hat schon geliefert
            aus[ip] = {
                "dienste": dienste,
                "admin_offen": [d["port"] for d in dienste
                                if d["port"] in ADMIN_PORTS],
                "anzahl": len(dienste),
                "quelle": "scan",
                "stand": stand,
                "scan_id": job.get("scan_id") or job.get("_id"),
            }
    return aus


def kurz(exp):
    """Eine Zeile fuer das Log - ohne die ganze Liste."""
    if not exp:
        return "keine Exposition (nicht gemessen)"
    admin = exp.get("admin_offen") or []
    return (f"{exp.get('anzahl', 0)} offene Dienste, "
            f"admin: {','.join(str(p) for p in admin) or '-'}, "
            f"stand {exp.get('stand')}")


def lade_exposition(client, index_jobs="ndr-scan-jobs", max_jobs=200):
    """Scan-Jobs aus OpenSearch lesen und je IP die Exposition bauen.

    Der Index traegt die Ergebnisse IM Job-Dokument (`ergebnisse`), nicht
    als eigene Dokumente - deshalb ein Abruf, kein Join.

    Faellt die Abfrage aus, gibt es eine leere Zuordnung: kein Feld ist
    besser als ein falsches.
    """
    try:
        r = client.search(index=index_jobs, size=max_jobs, body={
            "query": {"term": {"status.keyword": "fertig"}},
            "sort": [{"beendet": "desc"}],
        })
        jobs = [h["_source"] for h in r["hits"]["hits"]]
    except Exception:
        # Aeltere Dokumente haben kein status-Feld. Dann ohne Filter holen.
        try:
            r = client.search(index=index_jobs, size=max_jobs, body={
                "sort": [{"beendet": "desc"}]})
            jobs = [h["_source"] for h in r["hits"]["hits"]]
        except Exception:
            return {}
    return exposition_je_ip(jobs)
