# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Aufbewahrung - kuerzer halten statt wegwerfen.


Entscheidung des Nutzers am 17.11.: **90 Tage Standard**, AdGuard-Rohzeilen
gar nicht (die liegen strukturiert in `ndr-dns`), WLAN bleibt. Bei 62 MB je
Tag sind das etwa 5,6 GB. Ein Jahr ohne Loeschen waere ~20 GB - ausdruecklich
in Ordnung.

**Zwei Grundsaetze:**

1. `ndr-host` wird nicht angefasst. Das ist das eigene Thema der Agenten.
2. Was keine Regel trifft, weiss man beim Schreiben nicht. Regeln entstehen
   spaeter, aus Daten die schon da sind. Deshalb: kuerzer aufbewahren, nicht
   verwerfen.

**Kein stilles Loeschen.** Jeder Lauf schreibt eine Zeile: was, wie viele,
wie alt, wie lange es dauerte. Ohne diese Zeile ist es Aufraeumen ohne
Zeugen.

Kein ILM - zu viel Maschinerie fuer einen Index. Ein naechtlicher Lauf im
Discovery-Dienst, `delete_by_query` in kleinen Schritten.
"""
import os
from datetime import datetime, timedelta, timezone

# Je source_kind die Grenze in Tagen. `None` heisst: nicht anfassen.
# Der Standard gilt fuer alles, was hier nicht steht.
STANDARD_TAGE = 90

GRENZEN = {
    "unifi-ap": 90,       # WLAN: bleibt wie alles andere (Entscheidung 17.11.)
    "adguard": None,      # nicht speichern - liegt strukturiert in ndr-dns
    "udm": 90,
    "udm-firewall": 90,
    "udm-client": 90,
    "nginx": 90,
    "synology": 90,
    "homeassistant": 90,
    "unbekannt": 90,
}

# Diese Indizes werden nie angefasst - eigenes Thema, eigene Verantwortung.
NIE_ANFASSEN = ("ndr-host", "ndr-assets", "ndr-alerts", "ndr-dns",
                "ndr-findings", "ndr-risk", "ndr-profiles", "ndr-baseline",
                "ndr-scan-jobs", "ndr-inventory", "ndr-beobachtungen",
                "ndr-observations", "ndr-schwachstellen", "ndr-paketluecken",
                "ndr-vulns", "ndr-freigaben", "ndr-einmal-tokens",
                "ndr-tokens")

MAX_JE_LAUF = None         # kein Zwischendeckel - in Schritten bis alles weg ist
SCHRITT = 1000


def grenze_fuer(kind):
    """Tage fuer eine Quelle, oder None wenn sie nicht aufgeraeumt wird."""
    if kind in GRENZEN:
        return GRENZEN[kind]
    return STANDARD_TAGE


def _jetzt():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def plan(index, kinds, grenzen=None):
    """Was wuerde geloescht? Reine Rechnung, ohne Schreibzugriff.

    `kinds` ist {source_kind: anzahl}. Rueckgabe: eine Zeile je Quelle mit
    Grenze und einem ehrlichen Hinweis, wenn nichts zu tun ist.
    """
    g = dict(GRENZEN)
    if grenzen:
        g.update(grenzen)
    jetzt = _jetzt()
    zeilen = []
    for kind, anzahl in sorted(kinds.items(), key=lambda x: -x[1]):
        tage = g.get(kind, STANDARD_TAGE)
        if tage is None:
            zeilen.append({
                "quelle": kind, "dokumente": anzahl, "tage": None,
                "hinweis": "wird nicht gespeichert (strukturiert woanders)",
                "bis": None})
            continue
        bis = jetzt - timedelta(days=int(tage))
        zeilen.append({
            "quelle": kind, "dokumente": anzahl, "tage": int(tage),
            "hinweis": "aelter als die Grenze wird entfernt",
            "bis": _iso(bis)})
    return zeilen


def _zaehle_aelter(client, index, kind, bis, grenze=MAX_JE_LAUF):
    """Wie viele Dokumente dieser Quelle sind aelter als `bis`?"""
    try:
        r = client.count(index=index, body={"query": {"bool": {"must": [
            {"term": {"source_kind": kind}},
            {"range": {"@timestamp": {"lt": bis}}}]}}})
        return int(r.get("count", 0))
    except Exception as e:
        print(f"[bewahrung] zaehlen {kind}: {str(e)[:90]}", flush=True)
        return -1


def raeume_auf(client, index="ndr-syslog", kinds=None, grenzen=None,
               max_je_lauf=MAX_JE_LAUF, trockenlauf=False, jetzt=None,
               loesche_none=False):
    """Loescht alte Dokumente je Quelle. Gibt einen Bericht zurueck.

    `trockenlauf=True` rechnet nur und schreibt nichts - das ist der
    Standard, den die Einstellungsseite zum Vorfuehren nutzt.

    **Nichts wird geloescht ohne Zeile im Bericht.** Auch eine Null ist eine
    Zeile: "geprueft, nichts zu tun" ist eine Aussage, Schweigen nicht.
    """
    jetzt = jetzt or _jetzt()
    g = dict(GRENZEN)
    if grenzen:
        g.update(grenzen)

    if kinds is None:
        kinds = zaehle_quellen(client, index)
    bericht = []
    gesamt = 0
    for kind, anzahl in sorted(kinds.items(), key=lambda x: -x[1]):
        tage = g.get(kind, STANDARD_TAGE)
        zeile = {"quelle": kind, "dokumente": anzahl, "tage": tage,
                 "geloescht": 0, "geprueft": 0, "dauer_s": 0.0,
                 "hinweis": None, "trockenlauf": bool(trockenlauf)}
        if not anzahl:
            zeile["hinweis"] = "keine Dokumente"
            bericht.append(zeile)
            continue
        # -16: GEMESSEN - `None` hiess "nicht speichern", das Modul

        # laeuft aber NACH dem Schreiben und uebersprang nur das Loeschen.
        # AdGuard-Rohzeilen blieben damit dauerhaft im Index, obwohl die
        # Doku sagt, dass es sie dort nicht mehr geben soll.
        # Jetzt: mit `loesche_none=True` werden sie entfernt. Der
        # Aufrufer entscheidet - die Vorgabe bleibt schonend.
        if tage is None:
            if not loesche_none:
                zeile["hinweis"] = ("wird nicht gespeichert "
                                    "(strukturiert woanders)")
                bericht.append(zeile)
                continue
            # Alles dieser Quelle loeschen: sie soll nicht existieren.
            tage = 0

        bis = jetzt - timedelta(days=int(tage))
        zeile["bis"] = _iso(bis)
        alt = _zaehle_aelter(client, index, kind, zeile["bis"])
        if alt < 0:
            zeile["hinweis"] = "Zaehlen fehlgeschlagen - nicht geloescht"
            bericht.append(zeile)
            continue
        zeile["geprueft"] = alt
        if alt == 0:
            zeile["hinweis"] = f"geprueft, nichts aelter als {tage} Tage"
            bericht.append(zeile)
            continue
        if trockenlauf:
            zeile["hinweis"] = (f"{alt} waeren entfernt - Trockenlauf")
            zeile["geloescht"] = 0
            bericht.append(zeile)
            continue

        # In Schritten, damit der Cluster atmet und ein Abbruch nicht alles
        # halb erledigt. Ohne harte Obergrenze: frueher blieben nach 5000
        # Zeilen je Quelle/Tag den Rest des Tages liegen, weil der Lauf nur
        # einmal taeglich kommt. `max_je_lauf` bleibt als optionale Bremse.
        anfang = _zeit()
        weg = 0
        ziel = alt if max_je_lauf is None else min(alt, max_je_lauf)
        while weg < ziel:
            n = min(SCHRITT, ziel - weg)
            if n <= 0:
                break
            try:
                r = client.delete_by_query(
                    index=index, body={"size": n, "query": {"bool": {"must": [
                        {"term": {"source_kind": kind}},
                        {"range": {"@timestamp": {"lt": zeile["bis"]}}}]}}},
                    conflicts="proceed", refresh=False)
                gel = int(r.get("deleted", 0))
            except Exception as e:
                zeile["hinweis"] = f"Abbruch: {str(e)[:80]}"
                break
            weg += gel
            if gel <= 0:
                break
        zeile["geloescht"] = weg
        zeile["dauer_s"] = round(_zeit() - anfang, 1)
        if weg < alt:
            zeile["hinweis"] = (f"{alt - weg} bleiben fuer den naechsten Lauf"
                                + (f" (Grenze {max_je_lauf})"
                                   if max_je_lauf is not None else ""))
        gesamt += weg
        bericht.append(zeile)
    return {"bericht": bericht, "geloescht": gesamt, "wann": _iso(jetzt),
            "trockenlauf": bool(trockenlauf)}


def _zeit():
    import time
    return time.time()


# Flow-Aufbewahrung. `ndr-flow` waechst mit ~8 Mio. Dokumenten am

# Tag; am 16.12. standen 56 Mio. Docs (6,1 GB) in einem Index mit 1 GB
# Heap, bis OpenSearch jeden Request mit 429 abwies und die Agenten
# verstummten. Die bestehende Aufbewahrung greift nur auf `ndr-syslog`
# (source_kind, @timestamp) und kannte Flows nicht.
#
# Flows haben kein `source_kind` und heissen `ingested_at`. Deshalb ein
# eigener Lauf: alle zehn Minuten ein Stueck aelter als die Grenze
# entfernen, so lange bis das Zeitbudget aufgebraucht ist. Kein ILM.
FLOW_INDEX = os.getenv("FLOW_INDEX", "ndr-flow")
FLOW_TAGE_STANDARD = 7
FLOW_TAKT = 600
FLOW_MAX_JE_LAUF = 300000
FLOW_SCHRITT = 2000
FLOW_BUDGET_S = 240


def flow_tage(wert=None):
    """Tage, die Flows bleiben. Ungueltiges faellt auf den Standard."""
    if wert is None:
        wert = os.getenv("FLOW_TAGE", FLOW_TAGE_STANDARD)
    try:
        t = int(str(wert).strip())
    except (TypeError, ValueError):
        return FLOW_TAGE_STANDARD
    return t if 1 <= t <= 365 else FLOW_TAGE_STANDARD


def raeume_flow_auf(client, tage=None, max_je_lauf=FLOW_MAX_JE_LAUF,
                    trockenlauf=False, jetzt=None, index=FLOW_INDEX,
                    budget_s=FLOW_BUDGET_S):
    """Loescht Flows, die aelter sind als `tage`. Gibt einen Bericht zurueck.

    Der Bericht hat dieselbe Form wie `raeume_auf`: eine Zeile je Quelle,
    auch wenn nichts zu tun war.
    """
    tage = flow_tage(tage)
    jetzt = jetzt or _jetzt()
    bis = jetzt - timedelta(days=tage)
    zeile = {"quelle": "flow", "dokumente": None, "tage": tage,
             "bis": _iso(bis), "geloescht": 0, "geprueft": 0,
             "dauer_s": 0.0, "hinweis": None,
             "trockenlauf": bool(trockenlauf)}
    anfang = _zeit()
    try:
        r = client.count(index=index, body={"query": {"range": {
            "ingested_at": {"lt": zeile["bis"]}}}})
        alt = int(r.get("count", 0))
    except Exception as e:
        zeile["hinweis"] = f"Zaehlen fehlgeschlagen: {str(e)[:70]}"
        return {"bericht": [zeile], "geloescht": 0, "wann": _iso(jetzt),
                "trockenlauf": bool(trockenlauf)}
    zeile["dokumente"] = alt
    zeile["geprueft"] = alt
    if alt == 0:
        zeile["hinweis"] = f"geprueft, nichts aelter als {tage} Tage"
        zeile["dauer_s"] = round(_zeit() - anfang, 1)
        return {"bericht": [zeile], "geloescht": 0, "wann": _iso(jetzt),
                "trockenlauf": bool(trockenlauf)}
    if trockenlauf:
        zeile["hinweis"] = f"{alt} waeren entfernt - Trockenlauf"
        zeile["dauer_s"] = round(_zeit() - anfang, 1)
        return {"bericht": [zeile], "geloescht": 0, "wann": _iso(jetzt),
                "trockenlauf": True}

    weg = 0
    while weg < min(alt, max_je_lauf) and _zeit() - anfang < budget_s:
        n = min(FLOW_SCHRITT, max_je_lauf - weg)
        try:
            r = client.delete_by_query(
                index=index,
                body={"query": {"range": {"ingested_at": {"lt": zeile["bis"]}}},
                      "max_docs": n},
                conflicts="proceed", refresh=False)
            gel = int(r.get("deleted", 0))
        except Exception as e:
            zeile["hinweis"] = f"Abbruch nach {weg}: {str(e)[:70]}"
            break
        if gel <= 0:
            break
        weg += gel
    zeile["geloescht"] = weg
    zeile["dauer_s"] = round(_zeit() - anfang, 1)
    if weg < alt:
        zeile["hinweis"] = (f"{alt - weg} bleiben fuer den naechsten Lauf")
    return {"bericht": [zeile], "geloescht": weg, "wann": _iso(jetzt),
            "trockenlauf": False}


def flow_protokoll(zeile):
    """Eine Zeile fuers Betriebsprotokoll."""
    wann = _iso(_jetzt())[:16]
    return (f"{wann}  aufbewahrung  quelle=flow  grenze={zeile.get('tage')}d  "
            f"geloescht={zeile.get('geloescht', 0)}  "
            f"dauer={zeile.get('dauer_s', 0)}s"
            + (f"  hinweis={zeile['hinweis']}" if zeile.get("hinweis") else ""))


def zaehle_quellen(client, index="ndr-syslog"):
    """{source_kind: anzahl} - eine Abfrage, nicht eine je Quelle."""
    try:
        r = client.search(index=index, size=0, body={
            "aggs": {"q": {"terms": {"field": "source_kind",
                                     "size": 50}}}})
        return {b["key"]: b["doc_count"]
                for b in r["aggregations"]["q"]["buckets"]}
    except Exception as e:
        print(f"[bewahrung] Quellen zaehlen: {str(e)[:90]}", flush=True)
        return {}


def protokoll_zeile(zeile, index="ndr-syslog"):
    """Eine Zeile fuer das Betriebsprotokoll.


    Format wie im Auftrag:
        2026-11-18T03:00  aufbewahrung  quelle=unifi-ap  grenze=90d
                          geloescht=48211  dauer=6s
    """
    wann = zeile.get("wann") or _iso(_jetzt())
    teile = [wann[:16], "aufbewahrung", f"quelle={zeile.get('quelle')}"]
    tage = zeile.get("tage")
    teile.append(f"grenze={tage}d" if tage is not None else "grenze=-")
    teile.append(f"geloescht={zeile.get('geloescht', 0)}")
    teile.append(f"dauer={zeile.get('dauer_s', 0)}s")
    if zeile.get("hinweis"):
        teile.append(f"hinweis={zeile['hinweis']}")
    return "  ".join(teile)


def als_json(bericht):
    """Der Bericht fuer die Einstellungsseite."""
    zeilen = []
    for z in bericht.get("bericht", []):
        zeilen.append({
            "quelle": z.get("quelle"),
            "dokumente": z.get("dokumente", 0),
            "tage": z.get("tage"),
            "bis": z.get("bis"),
            "geloescht": z.get("geloescht", 0),
            "hinweis": z.get("hinweis"),
        })
    return {"geloescht": bericht.get("geloescht", 0),
            "wann": bericht.get("wann"),
            "trockenlauf": bericht.get("trockenlauf"),
            "quellen": zeilen}
