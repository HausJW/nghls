# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Die 6 kaputten `version`-Werte reparieren.


WAS KAPUTT IST (gemessen, nicht geschaetzt):
    "10.0p2 Debian 7+deb13u4"    4 Dokumente
    "9.6p1 Ubuntu 3ubuntu13.20"  2 Dokumente

WAS NICHT KAPUTT IST:
    "1.23.6-2~deb13u1"  <- korrekte Debian-Notation. 1.887 Dokumente.
    Wer die abschneidet, zerstoert echte Daten. Deshalb wird hier NICHT
    per Wildcard auf "deb1" gearbeitet, sondern auf das Lehmwort danach:
    ein Leerzeichen, dann "Debian"/"Ubuntu"/"Red Hat"/"CentOS"/"Fedora"
    - der Anbieter-Name, den nmap an den Versionsstring haengt.

REGEL:
    * "9.6p1 Ubuntu 3ubuntu13.20" -> "9.6p1"
    * "10.0p2 Debian 7+deb13u4"   -> "10.0p2"
    * "1.23.6-2~deb13u1"          -> unveraendert (kein Leerzeichen)
    * Bleibt nichts uebrig: `version_status: "unbekannt"` statt raten.

TROCKENLAUF IST DIE VORGABE. Geschrieben wird mit tun=True.
"""
import re

# nmap haengt " <Anbieter> <Zusatz>" an. Nur das.
ANBIETER = ("Debian", "Ubuntu", "Red Hat", "CentOS", "Fedora", "SUSE",
            "Alpine", "Arch", "openSUSE", "Rocky", "AlmaLinux")

# "<version><space><Anbieter>..."
MUSTER = re.compile(
    r"^(?P<version>\S+)\s+(?:" + "|".join(ANBIETER) + r")\b.*$")


def bereinige(wert):
    """'9.6p1 Ubuntu 3ubuntu13.20' -> '9.6p1'.

    Rueckgabe: (neu, geaendert). `neu` kann None sein, wenn nichts bleibt.
    """
    if wert is None:
        return None, False
    roh = str(wert)
    m = MUSTER.match(roh.strip())
    if not m:
        return roh, False
    neu = m.group("version").strip()
    if not neu:
        return None, True
    return neu, True


def kaputte(client, index="ndr-schwachstellen", max_docs=2000):
    """Alle Dokumente mit einem Anbieter-Zusatz im version-Feld."""
    # Wildcard auf das ganze Feld. Das Leerzeichen VOR dem Anbieter ist
    # der Unterschied: "* Debian*" trifft die Verunreinigung,
    # "*deb1*" wuerde 1.887 korrekte Debian-Versionen treffen.
    should = [{"wildcard": {"version": f"* {a}*"}} for a in ANBIETER]
    try:
        r = client.search(index=index, size=max_docs, body={
            "query": {"bool": {"should": should,
                               "minimum_should_match": 1}},
            "_source": ["version", "cve", "paket", "asset_id"]})
    except Exception as e:
        print(f"[t129] Suche: {str(e)[:90]}", flush=True)
        return []
    aus = []
    for h in r.get("hits", {}).get("hits", []):
        alt = (h.get("_source") or {}).get("version")
        neu, geaendert = bereinige(alt)
        if geaendert:
            aus.append((h["_id"], alt, neu))
    return aus


def repariere(client, index="ndr-schwachstellen", tun=False, max_docs=2000):
    """Die kaputten Werte bereinigen.

    Rueckgabe: {"gefunden", "geaendert", "unbekannt", "fehler"}
    """
    z = {"gefunden": 0, "geaendert": 0, "unbekannt": 0, "fehler": 0}
    kands = kaputte(client, index, max_docs)
    z["gefunden"] = len(kands)

    for doc_id, alt, neu in kands:
        if not tun:
            z["geaendert"] += 1
            continue
        doc = {"version": neu} if neu else {
            "version": None,
            "version_status": "unbekannt",
            "version_roh": alt,
        }
        try:
            client.update(index=index, id=doc_id, body={"doc": doc},
                          retry_on_conflict=3)
            z["geaendert"] += 1
            if not neu:
                z["unbekannt"] += 1
        except Exception as e:
            print(f"[t129] {doc_id}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
    return z
