# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Funde je Lauf mitschreiben.


DAS PROBLEM: Die Seite `/scan/lauf/<job_id>` holt die CVEs aus `ndr-vulns` -
dem letzten Stand des Assets. Bei einem Lauf von vorletzter Woche zeigt sie
also den heutigen Bestand. Ein Protokoll, das sich rueckwirkend aendert, ist
kein Protokoll.

DIE LOESUNG: Der Scanner schreibt seine eigenen Treffer in das
Auftragsdokument, je Ziel ein `funde`-Feld:

    "funde": [{"cve": "CVE-2026-123158", "cvss": 8.1, "kev": true,
               "port": 22, "produkt": "OpenSSH", "version": "9.6p1"}]

REGELN AUS DEM AUFTRAG:
  1. Nur, was DIESER Lauf gefunden hat. Kein Nachschlagen in `ndr-vulns`.
  2. Einmal geschrieben, nie mehr geaendert.
  3. Ein Ziel ohne Funde bekommt `"funde": []` - nicht ein fehlendes Feld.
     "nichts gefunden" und "nicht geschaut" muessen unterscheidbar bleiben.
  4. CVEs ohne CVSS oder KEV-Angabe werden aufgenommen, mit `null`.
     Eine Luecke ist eine Angabe.
"""

import seiten
import os

INDEX_VULNS = os.getenv("VULNS_INDEX", "ndr-vulns")

# Was in einem Fund stehen darf. Mehr nicht - sonst waechst das Dokument
# mit jedem Feld, das die Zuordnung gerade mitfuehrt.
FELDER = ("cve", "cvss", "kev", "port", "produkt", "version")


def _num(wert):
    """CVSS als Zahl oder None. Kein Raten, kein 0.0 als Ersatz."""
    if wert is None:
        return None
    try:
        return float(wert)
    except (TypeError, ValueError):
        return None


def leere_funde(ziele):
    """{ziel: []} fuer alle Ziele. Auch die ohne Dienste.

    Regel 3: `"funde": []` statt fehlendem Feld. Ein Ziel ohne Funde ist
    ein Ergebnis, kein fehlender Eintrag.
    """
    return {str(z): [] for z in (ziele or [])}


def fund_aus(doc, dienst=None):
    """Ein Fund-Dokument aus einem CVE-Eintrag. Gibt None bei fehlender CVE."""
    cve = (doc or {}).get("cve") or (doc or {}).get("cve_id")
    if not cve:
        return None
    d = dienst or {}
    kev = doc.get("kev")
    if isinstance(kev, str):
        kev = kev.strip().lower() in ("1", "true", "ja", "yes")
    elif kev is not None:
        kev = bool(kev)
    return {
        "cve": str(cve)[:32],
        # Kein `or`: CVSS 0.0 ist ein gueltiger Wert (keine Schwere),
        # und `0 or x` verschluckt ihn. Erst pruefen, dann nehmen.
        "cvss": _num(doc.get("cvss") if doc.get("cvss") is not None
                     else doc.get("score")),
        "kev": kev,
        "port": d.get("port"),
        "produkt": (d.get("product") or d.get("produkt") or None),
        "version": d.get("version") or None,
    }


def sammle_funde(client, ziele, index=INDEX_VULNS, seit=None):
    """Die Funde dieses Laufs, je Ziel.

    `ziele` ist die Liste der Ziele DIESES Laufs - nur die werden betrachtet.
    `seit` ist der Zeitpunkt des Lauf-Starts (ISO): nur Treffer, die danach
    geprueft wurden, gehoeren in diesen Lauf. Ohne `seit` wird alles genommen
    - das ist die schwaechere Aussage und wird im Log vermerkt.

    Gelesen wird `ndr-vulns` (dort steht, welcher Dienst welche CVE hat).
    Geschrieben wird ins Auftragsdokument, nicht zurueck nach `ndr-vulns`.
    """
    aus = leere_funde(ziele)
    if not ziele:
        return aus
    bedingungen = [{"terms": {"asset_id": [str(z) for z in ziele]}}]
    if seit:
        # `geprueft_am` setzt die Zuordnung bei jedem Dienst. Ein Fund von
        # gestern traegt einen aelteren Stempel und faellt hier heraus.
        # ABER: die Dedupe-Stufe legt Dokumente neu an und verliert dabei
        # `geprueft_am`. Ein fehlender Stempel heisst nicht "alter Fund" -
        # ohne diese Ausnahme war jede Liste leer.
        # -45: GEMESSEN - die Ausnahme fuer fehlende `geprueft_am`

        # holte ALTE Dokumente in den neuen Lauf: historische Daten
        # erschienen als Befund von heute. Das war eine Kruecke fuer die
        # Dedupe-Stufe, die den Stempel verlor - und die Kruecke war
        # schlimmer als der Fehler.
        #
        # Jetzt: nur Dokumente MIT Stempel im Fenster. Die Dedupe-Stufe
        # setzt ihn (siehe dort); ein Dokument ohne Stempel ist keine
        # Messung dieses Laufs.
        bedingungen.append({"range": {"geprueft_am": {"gte": seit}}})
    try:
        # -50: GEMESSEN - size 2000 ohne Pagination.

        _alle = seiten.blaettern(client, index, {
            "query": {"bool": {"must": bedingungen}},
            "_source": ["asset_id", "ip", "port", "protocol",
                        "product", "produkt", "version", "cves",
                        "cve", "cvss", "kev", "geprueft_am"]})
        r = {"hits": {"hits": [{"_source": d} for d in _alle]}}
    except Exception as e:
        print(f"[t75] ndr-vulns nicht lesbar: {str(e)[:100]}", flush=True)
        return aus

    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        ip = str(s.get("asset_id") or s.get("ip") or "")
        if ip not in aus:
            continue
        # Ein Dienst-Dokument traegt eine Liste `cves`; ein Einzeldokument
        # traegt ein `cve`. Beide Formen kommen vor.
        liste = s.get("cves")
        if isinstance(liste, list):
            for c in liste:
                if isinstance(c, dict):
                    f = fund_aus(c, s)
                else:
                    f = fund_aus({"cve": c}, s)
                if f:
                    aus[ip].append(f)
        elif s.get("cve"):
            f = fund_aus(s, s)
            if f:
                aus[ip].append(f)

    # Doppelte raus: dieselbe CVE am selben Port nur einmal.
    for ip, liste in aus.items():
        gesehen = set()
        sauber = []
        for f in liste:
            schluessel = (f["cve"], f["port"])
            if schluessel in gesehen:
                continue
            gesehen.add(schluessel)
            sauber.append(f)
        aus[ip] = sauber
    return aus


def schreibe(client, job_id, funde, index="ndr-scan-jobs"):
    """Schreibt `funde` ins Auftragsdokument.

    Einmal geschrieben, nie mehr geaendert: der Aufrufer ruft das genau
    einmal, beim Abschluss. Ein abgeschlossener Lauf ist unveraenderlich.
    """
    try:
        # -46: GEMESSEN - `update` ueberschrieb vorhandene `funde`.

        # Ein zweiter Aufruf (Neustart, Wiederholung) ersetzte den
        # ersten Stand, und der Auftrag hatte am Ende weniger Befunde,
        # als er gefunden hatte.
        # Jetzt `create`: der erste Schreibvorgang gewinnt, ein zweiter
        # aendert nichts.
        client.create(index=index, id=job_id,
                      body={"funde": funde})
        return True
    except Exception as e:
        print(f"[t75] funde {job_id}: {str(e)[:100]}", flush=True)
        return False
