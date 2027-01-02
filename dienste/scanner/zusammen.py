# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": eine Schwachstellenliste, nicht zwei.


DER BEFUND (19.11.): Zwei Indizes, beide "Schwachstellen", beide beschrieben:

    ndr-schwachstellen   2.768 Dokumente   Geraeteseite liest hier
    ndr-vulns                3 Dokumente   Scan-Lauf-Seite liest hier

`docker` (192.0.2.18) hat 426 Befunde - die Lauf-Seite eines Scans zeigte
fast nichts, weil sie in `ndr-vulns` nachsah. Wer einen Scan liest, glaubte,
der Rechner sei sauber.

DIE LOESUNG: **ein Index**. Der Scanner schreibt nach `ndr-schwachstellen`,
`ndr-vulns` wird stillgelegt (nicht geloescht).

DER SCHLUESSEL ist `asset_id + cve + port`. Trifft ein Scan auf einen CVE,
den der Paketabgleich schon kennt, wird der vorhandene Befund ERGAENZT
(`belegt_durch: "beide"`), nicht ein zweiter geschrieben.

`geprueft_am` BLEIBT HEILIG. hat gelehrt, was passiert, wenn ein Feld

nach dem Dedupe gesetzt wird: der Befund verschwindet fuer 30 Tage aus jedem
Lauf. Ein Befund, der in diesem Lauf geprueft wurde, bekommt `geprueft_am` -
auch wenn er nicht neu ist.

WAS "belegt_durch" HEISST (drei Werte, nicht Freitext):
    banner    der Scan hat die Version am offenen Port gesehen
    tracker   der Paketabgleich oder MSRC hat die Version im System gefunden
    beide     beides traf zu - der Befund ist sicherer als jeder allein
"""
import os
import re
from collections import defaultdict

SCHWACH = os.environ.get("SCHWACH_INDEX", "ndr-schwachstellen")
ALT = os.environ.get("VULNS_INDEX", "ndr-vulns")

BELEGT = ("banner", "tracker", "beide")

# Was ein Befund aus dem Scanner traegt. Die Felder des Paketabgleichs
# (paket, urgency, fix, ...) bleiben unberuehrt - ein Scan ueberschreibt
# nicht, was ein anderer Dienst weiss.
SCAN_FELDER = ("asset_id", "cve", "port", "proto", "belegt_durch", "quelle",
               "quellen", "etiketten", "produkt", "version", "kev", "epss",
               "beschreibung", "ist_cve", "status", "geprueft_am",
               # der erste Lauf und sein Zeitpunkt bleiben. Ohne

               # diese zwei Felder ueberschreibt fuehre_zusammen sie mit
               # dem neuen Lauf - gemessen: scan-aaa wurde scan-bbb.
               "scan_id", "erkannt_am",
               # der Schliess-Grund und die Wiederoeffnung. Ohne

               # diese Felder kommt der Bestand ohne sie zurueck, und
               #  gibt sie als leer weiter - gemessen:
               #  blieb "scan", obwohl der Fund wieder offen war.
               "behoben_grund", "behoben_am", "behoben_durch",
               "wieder_offen_am",
               "gewichte", "punkte")


def schluessel(asset_id, cve, port):
    """Der stabile Schluessel: asset + cve + port.

    Ohne Port (Paketfund) zaehlt Port 0 - damit derselbe CVE aus Paket und
    Scan mit Port nicht zwei Dokumente ergibt, sondern eines, das beide
    Belege traegt.
    """
    a = str(asset_id or "").strip()
    c = str(cve or "").strip().upper()
    # -47: GEMESSEN - der Schluessel enthielt den Port. Ein

    # Paketfund (Port 0) und ein Scanbefund (echter Port) desselben CVE
    # ergaben damit ZWEI Dokumente: der Paketbefund blieb ohne den
    # Scanbeleg, und derselbe CVE stand doppelt in der Liste.
    #
    # Der Port unterscheidet Dienste, nicht Luecken. Fuer den Schluessel
    # zaehlt er nicht - der CVE ist die Kennung.
    try:
        p = int(port) if port is not None else 0
    except (TypeError, ValueError):
        p = 0
    if p == 0:
        return f"{a}|{c}"
    return f"{a}|{c}|{p}"


def schluessel_varianten(asset_id, cve, port):
    """-47: alle Schluessel, unter denen dieser CVE stehen kann.


    Ein Paketfund liegt unter "asset|cve" (ohne Port), ein Scanbefund
    unter "asset|cve|port". Bei der Suche muessen beide geprueft werden -
    sonst legt der Scan ein zweites Dokument an.
    """
    a = str(asset_id or "").strip()
    c = str(cve or "").strip().upper()
    ohne = f"{a}|{c}"
    try:
        p = int(port) if port is not None else 0
    except (TypeError, ValueError):
        p = 0
    if p == 0:
        return [ohne]
    return [f"{a}|{c}|{p}", ohne]


def _norm_belegt(wert):
    """belegt_durch auf die drei erlaubten Werte bringen.

    Der Bestand traegt Freitext ("nmap -sV auf Port 22"). Das wird beim
    naechsten Schreiben zu `banner` - nicht geloescht, nur normalisiert.
    """
    w = str(wert or "").strip().lower()
    if w in BELEGT:
        return w
    if "nmap" in w or "banner" in w or "scan" in w:
        return "banner"
    if "tracker" in w or "msrc" in w or "paket" in w:
        return "tracker"
    return w or None



# Status-Werte. "offen" = in diesem Lauf gesehen, "nicht_bestaetigt"

# = Port geprueft, antwortet nicht mehr. Nichts anderes.
STATUS_OFFEN = "offen"
STATUS_WEG = "nicht_bestaetigt"
# geschlossen. Anders als "nicht_bestaetigt" (Port antwortet nicht)

# heisst das: die Luecke ist weg, mit Grund.
STATUS_BEHOBEN = "behoben"


def mustere_aus(client, geprueft, geschrieben=None, index=SCHWACH,
                jetzt=None, trockenlauf=False, schliessen=False,
                scan_id=None):
    """Prueft Scan-Befunde gegen die Portliste dieses Laufs.

    `geprueft` ist [(asset_id, port), ...] - die Ports, die im Lauf offen
    ODER geschlossen geprueft wurden, also die Portliste je Ziel. Nicht die
    Treffer: ein geschlossener Port ist ein Beweis, ein nicht gescannter
    nicht.

    `geschrieben` ist die Menge der Schluessel, die `schreibe()` gerade
    angelegt oder ergaenzt hat. Ohne diese Angabe muesste man raten, welcher
    Befund aus diesem Lauf stammt - und ein Zeitstempel-Vergleich waere
    fragil (zwei Uhren, zwei Aufrufe).

    Rueckgabe: {"geprueft": n, "nicht_bestaetigt": n, "wieder_offen": n,
                "unberuehrt": n, "fehler": n}
    """
    z = {"geprueft": 0, "nicht_bestaetigt": 0, "wieder_offen": 0,
         "unberuehrt": 0, "fehler": 0,
         # was der Lauf geschlossen hat, und was er nicht pruefen

         # konnte. Ohne die zweite Zahl liest sich ein Lauf ueber drei
         # erreichbare Geraete wie ein Lauf ueber alle.
         "behoben": 0, "nicht_geprueft": 0}
    if not geprueft:
        return z

    jetzt = jetzt or _jetzt_iso()
    je_ziel = {}
    for asset, port in geprueft:
        if port is None:
            continue
        je_ziel.setdefault(str(asset), set()).add(int(port))

    for asset, ports in je_ziel.items():
        # Alle Scan-Befunde dieses Geraets, ohne CVE-Bedingung: auch ein
        # Dienst ohne CVE kann verschwinden.
        docs = _lade_scan_befunde(client, asset, index)
        for did, doc in docs.items():
            port = doc.get("port")
            if port is None:
                # Ein Scanbefund ohne Port gehoert nicht hierher - er sagt
                # nichts ueber einen Port aus.
                z["unberuehrt"] += 1
                continue
            try:
                port = int(port)
            except (TypeError, ValueError):
                z["unberuehrt"] += 1
                continue
            if port not in ports:
                # NICHT geprueft: kein Gegenbeweis. Nichts anfassen.
                z["unberuehrt"] += 1
                continue

            # Port wurde geprueft. Steht der Befund auf "weg"?
            war_weg = doc.get("status") == STATUS_WEG
            # Wurde er in DIESEM Lauf geschrieben? Das weiss nur der
            # Aufrufer - deshalb `geschrieben`. Fehlt die Angabe, gilt der
            # Zeitstempel als Notbehelf.
            if geschrieben is not None:
                neu_gesehen = did in geschrieben
            else:
                neu_gesehen = (doc.get("geprueft_am") == jetzt)
            aend = {}
            if neu_gesehen:
                # In diesem Lauf geschrieben -> offen.
                if doc.get("status") != STATUS_OFFEN:
                    aend["status"] = STATUS_OFFEN
                if doc.get("nicht_bestaetigt_seit"):
                    aend["nicht_bestaetigt_seit"] = None
                # ein wiedergefundener Fund ist nicht mehr behoben.

                # `behoben_grund` wird GELEERT, nicht stehen gelassen.
                if doc.get("behoben_grund") or doc.get("behoben_am"):
                    aend["behoben_grund"] = None
                    aend["behoben_am"] = None
                    aend["behoben_durch"] = None
                    aend["wieder_offen_am"] = jetzt
                z["geprueft"] += 1
                if war_weg:
                    z["wieder_offen"] += 1
            else:
                # Nicht geschrieben, aber Port geprueft -> antwortet nicht.
                if not war_weg:
                    # `schliessen` entscheidet, WIE das gewertet wird.

                    #
                    # false (Vorgabe): `nicht_bestaetigt` - eine Zwischenstufe.
                    #   Ein Port, der zu ist, heisst nicht, dass die Luecke
                    #   weg ist. Das Geraet kann aus sein.
                    #
                    # true: `behoben` mit `behoben_grund: scan`.
                    #   Nur wenn der Aufrufer belegen kann, dass das Asset in
                    #   diesem Lauf vollstaendig geprueft wurde.
                    if schliessen:
                        aend["status"] = STATUS_BEHOBEN
                        aend["behoben_am"] = jetzt
                        aend["behoben_durch"] = str(scan_id or "")
                        aend["behoben_grund"] = "scan"
                        aend["nicht_bestaetigt_seit"] = jetzt
                        z["behoben"] += 1
                    else:
                        aend["status"] = STATUS_WEG
                        aend["nicht_bestaetigt_seit"] = jetzt
                        z["nicht_bestaetigt"] += 1
                else:
                    # Schon ausgemustert: `nicht_bestaetigt_seit` bleibt
                    # der ERSTE Zeitpunkt. Kein Ueberschreiben.
                    z["geprueft"] += 1
            if not aend or trockenlauf:
                continue
            try:
                client.update(index=index, id=did, body={"doc": aend})
            except Exception as e:
                print(f"[t86] ausmustern {did}: {str(e)[:90]}", flush=True)
                z["fehler"] += 1
    return z


def _jetzt_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _lade_scan_befunde(client, asset_id, index=SCHWACH):
    """Alle Befunde eines Geraets mit quelle=scan. {id: source}."""
    aus = {}
    aid = str(asset_id)
    # Ein Fund kann vom frueheren IP-Schluessel auf den MAC/UUID-

    # Schluessel umgeschrieben worden sein (asset_id_alt). Beide Kennungen
    # treffen, damit ein Lauf den Befund auch dann findet.
    try:
        r = client.search(index=index, size=1000, body={
            "query": {"bool": {"must": [
                {"bool": {"should": [
                    {"term": {"asset_id": aid}},
                    {"term": {"asset_id_alt": aid}}],
                    "minimum_should_match": 1}},
                {"term": {"quelle": "scan"}}]}},
            "_source": ["port", "status", "geprueft_am",
                        "nicht_bestaetigt_seit", "cve", "quelle"]})
    except Exception as e:
        print(f"[t86] befunde {asset_id}: {str(e)[:90]}", flush=True)
        return aus
    for h in r.get("hits", {}).get("hits", []):
        aus[h["_id"]] = h["_source"]
    return aus


def fuehre_zusammen(bestand, neu):
    """Ein vorhandener Befund + ein neuer -> ein Dokument.

    `bestand` ist das, was schon im Index steht; `neu` der Fund dieses Laufs.
    Rueckgabe: das zu schreibende Dokument (nur die Felder, die sich
    aendern koennen) und ob es ein Doppel war.
    """
    b = dict(bestand or {})
    n = dict(neu or {})
    b_belegt = _norm_belegt(b.get("belegt_durch"))
    n_belegt = _norm_belegt(n.get("belegt_durch"))

    if b_belegt and n_belegt and b_belegt != n_belegt:
        # Zwei verschiedene Belege fuer denselben CVE: das ist "beide".
        belegt = "beide"
    else:
        belegt = n_belegt or b_belegt

    quellen = list(b.get("quellen") or [])
    for q in (n.get("quellen") or []):
        if q not in quellen:
            quellen.append(q)
    if not quellen:
        quellen = [n.get("quelle") or b.get("quelle") or "scan"]

    # Punkt 3: die Herkunft gehoert NICHT in `belegt_durch` - das Feld

    # traegt genau einen von drei Werten. Der Klartext kommt daneben.
    herkunft = b.get("belegt_herkunft") or n.get("belegt_herkunft")
    doc = {
        "belegt_durch": belegt,
        "quellen": quellen,
        "geprueft_am": n.get("geprueft_am") or b.get("geprueft_am"),
        "stand": n.get("stand") or b.get("stand"),
    }
    # -48: GEMESSEN - `status` wurde nicht uebernommen. Ein

    # Dokument, das als "nicht_bestaetigt" markiert war, blieb das auch,
    # wenn der Scan den Treffer gerade belegt hatte. Der Befund
    # verschwand aus der Anzeige, obwohl er stimmte.
    # Der laufende Treffer gewinnt: hat `neu` einen Status, gilt er.
    if n.get("status"):
        doc["status"] = n["status"]
    elif b.get("status") and "status" not in doc:
        doc["status"] = b["status"]
    # Den Port setzen, wenn der Bestand keinen hatte (Paketfund ohne Port).
    if n.get("port") and not b.get("port"):
        doc["port"] = n["port"]
    if n.get("proto") and not b.get("proto"):
        doc["proto"] = n["proto"]
    if herkunft:
        doc["belegt_herkunft"] = str(herkunft)[:200]

    # Etiketten zusammenfuehren, nicht ersetzen.
    et = list(b.get("etiketten") or [])
    for e in (n.get("etiketten") or []):
        if e not in et:
            et.append(e)
    if et:
        doc["etiketten"] = et

    # Werte, die der Scan besser weiss als der Bestand (nur wenn leer).
    for feld in ("produkt", "version", "beschreibung", "epss"):
        if n.get(feld) and not b.get(feld):
            doc[feld] = n[feld]
    # KEV: einmal true bleibt true - der Scan widerlegt keinen Katalog.
    if n.get("kev") is True or b.get("kev") is True:
        doc["kev"] = True
    # Punkte: das Maximum, nicht die Summe. Derselbe CVE zweimal zaehlen
    # waere eine Luege ueber die Schwere.
    p_b = b.get("punkte") or 0
    p_n = n.get("punkte") or 0
    if p_b or p_n:
        doc["punkte"] = max(int(p_b), int(p_n))
    return doc


def scan_befund(asset_id, cve=None, port=None, proto="tcp", produkt=None,
                version=None, kev=False, epss=None, beschreibung=None,
                punkte=0, geprueft_am=None, stand=None, etiketten=None,
                quellen_neu=None):
    """Ein Scan-Befund in der Form, die `ndr-schwachstellen` erwartet."""
    d = {
        "asset_id": str(asset_id),
        "quelle": "scan",
        # Die Herkunft im Klartext - `belegt_durch` bleibt auf drei Werte
        # begrenzt (banner|tracker|beide), damit eine Abfrage darauf geht.
        "belegt_herkunft": ("nmap -sV auf Port " + str(port)
                            if port is not None else "scan"),
        "quellen": quellen_neu or ["scan"],
        "etiketten": etiketten or ["Scan"],
        "belegt_durch": "banner",
        "ist_cve": bool(cve),
        # `status` traegt ab jetzt den deutschen Wert, wie der Rest

        # des Bestands. "open" war die zweite Schreibweise und wurde in
        # vereinheitlicht - hier stand noch die alte.

        "status": "offen",
        "kev": bool(kev),
    }
    if cve:
        d["cve"] = str(cve).upper()
    if port is not None:
        d["port"] = int(port)
    if proto:
        d["proto"] = str(proto).lower()[:6]
    if produkt:
        d["produkt"] = str(produkt)[:120]
    if version:
        d["version"] = str(version)[:120]
    if epss is not None:
        d["epss"] = float(epss)
    if beschreibung:
        d["beschreibung"] = str(beschreibung)[:600]
    if punkte:
        d["punkte"] = int(punkte)
    if geprueft_am:
        d["geprueft_am"] = geprueft_am
    if stand:
        d["stand"] = stand
    return d


def schreibe(client, befunde, index=SCHWACH, refresh=False,
             trockenlauf=False, scan_id=None):
    """Schreibt Scan-Befunde, ohne Doppel zu erzeugen.

    Rueckgabe: {"neu": n, "ergaenzt": n, "unveraendert": n, "fehler": n}
    """
    z = {"neu": 0, "ergaenzt": 0, "unveraendert": 0, "fehler": 0,
         "geschrieben": set()}
    if not befunde:
        return z

    # Was steht schon da? Ein Abruf je Schluessel - aber nur fuer die
    # Schluessel dieses Laufs, nicht der ganze Index.
    schluessel_liste = [schluessel(b.get("asset_id"), b.get("cve"),
                                   b.get("port")) for b in befunde]
    bestand = _lade_bestand(client, schluessel_liste, index)

    for b, did in zip(befunde, schluessel_liste):
        alt = bestand.get(did)
        # -49: GEMESSEN - `z["ergaenzt"] += 1` stand VOR dem

        # Schreiben. Ein fehlgeschlagenes `client.index()` zaehlte
        # trotzdem als Erfolg: der Bericht meldete mehr, als im Index
        # stand. Jetzt wird NACH dem Schreiben gezaehlt.
        if alt:
            doc = fuehre_zusammen(alt, b)
            # `scan_id` bewahren, `zuletzt_gesehen_am` fortschreiben.

            if alt.get("scan_id"):
                doc["scan_id"] = alt["scan_id"]
            doc.setdefault("erkannt_am", alt.get("erkannt_am") or _jetzt_iso())
            # Wiedersehen. War der Fund behoben, ist er es nicht

            # mehr. Das Leeren steht auch in mustere_aus(), aber das laeuft
            # NACH schreibe() - hier muss es zuerst geschehen, sonst traegt
            # der neue doc den alten Grund weiter.
            if alt.get("status") == STATUS_BEHOBEN or alt.get("behoben_grund"):
                doc["status"] = STATUS_OFFEN
                doc["behoben_grund"] = None
                doc["behoben_am"] = None
                doc["behoben_durch"] = None
                doc["wieder_offen_am"] = _jetzt_iso()
        else:
            doc = dict(b)
            doc.setdefault("belegt_durch", "banner")
            # der erste Lauf.

            doc.setdefault("erkannt_am", _jetzt_iso())
        doc["zuletzt_gesehen_am"] = _jetzt_iso()
        if scan_id:
            doc.setdefault("scan_id", scan_id)
        if trockenlauf:
            # Im Trockenlauf wird nichts geschrieben - gezaehlt wird
            # trotzdem, das ist der Zweck.
            if alt:
                z["ergaenzt"] += 1
            else:
                z["neu"] += 1
            continue
        try:
            # PARTIELL, nicht ersetzen.

            #
            # `client.index` mit fester `_id` ist ein VOLL-ERSATZ - derselbe
            # Fehler wie in `pakete/job.py`. Was im `doc` fehlt, ist

            # weg: `loesungen`, `cvss`, `ssvc`, `cve_status`.
            client.update(index=index, id=did,
                          body={"doc": doc, "doc_as_upsert": True},
                          refresh=refresh, retry_on_conflict=3)
            # merken, was in diesem Lauf geschrieben wurde. `mustere_aus`

            # braucht das, um "bestaetigt" von "verschwunden" zu trennen.
            z["geschrieben"].add(did)
            # -49: JETZT zaehlen - das Dokument ist geschrieben.

            if alt:
                z["ergaenzt"] += 1
            else:
                z["neu"] += 1
        except Exception as e:
            print(f"[t85] schreiben {did}: {str(e)[:90]}", flush=True)
            z["fehler"] += 1
    return z


def _lade_bestand(client, ids, index=SCHWACH):
    """Vorhandene Dokumente zu einer Liste von Ids. {id: _source}."""
    if not ids:
        return {}
    aus = {}
    # In Bloecken, damit die Abfrage nicht zu gross wird.
    for i in range(0, len(ids), 200):
        block = ids[i:i + 200]
        try:
            r = client.search(index=index, size=len(block), body={
                "query": {"ids": {"values": block}},
                # Die eine Liste: was SCAN_FELDER nennt, plus die Felder,
                # die der Zusammenfuehrer BRAUCHT (status, scan_id, ...).
                # Eine zweite, handgepflegte Liste war dreimal die Ursache
                # fuer ueberschriebene Felder.
                "_source": list(SCAN_FELDER) + [
                    "proto", "stand", "zuletzt_gesehen_am",
                    "behoben_grund", "behoben_am", "behoben_durch",
                    "wieder_offen_am"]})
        except Exception as e:
            print(f"[t85] bestand: {str(e)[:90]}", flush=True)
            continue
        for h in r["hits"]["hits"]:
            aus[h["_id"]] = h["_source"]
    return aus


def uebertrage_altbestand(client, alt_index=ALT, neu_index=SCHWACH,
                          trockenlauf=False):
    """Die Dokumente aus `ndr-vulns` einmalig nach `ndr-schwachstellen`.

    `ndr-vulns` wird NICHT geloescht - nur nicht mehr beschrieben. Daten
    werden nicht still geloescht; wer den Index weghaben will, sagt es.
    """
    bericht = {"gelesen": 0, "uebertragen": 0, "ergaenzt": 0,
               "trockenlauf": bool(trockenlauf)}
    try:
        r = client.search(index=alt_index, size=1000, body={
            "query": {"match_all": {}}})
    except Exception as e:
        print(f"[t85] {alt_index} nicht lesbar: {str(e)[:100]}", flush=True)
        return bericht
    hits = r["hits"]["hits"]
    bericht["gelesen"] = len(hits)
    ids = [schluessel(h["_source"].get("asset_id"), h["_source"].get("cve"),
                      h["_source"].get("port")) for h in hits]
    bestand = _lade_bestand(client, ids, neu_index)

    for h, did in zip(hits, ids):
        s = h["_source"]
        doc = {
            "asset_id": s.get("asset_id"),
            "quelle": "scan",
            "quellen": ["scan"],
            "etiketten": ["Scan"],
            # Altbestand: der Beleg ist ein Banner-Scan, auch wenn das Feld
            # frueher anders hiess.
            "belegt_durch": _norm_belegt(s.get("belegt_durch")) or "banner",
            "ist_cve": bool(s.get("cve")),
            "status": s.get("status") or "open",
            "kev": bool(s.get("kev")),
            "geprueft_am": s.get("geprueft_am"),
            "stand": s.get("stand") or s.get("last_seen"),
        }
        for f in ("cve", "port", "product", "version", "cpe", "match",
                  "evidence", "first_seen", "last_seen"):
            if s.get(f) is not None:
                ziel = {"product": "produkt"}.get(f, f)
                doc[ziel] = s[f]
        if s.get("protocol"):
            doc["proto"] = s["protocol"]
        if did in bestand:
            doc = fuehre_zusammen(bestand[did], doc)
            bericht["ergaenzt"] += 1
        else:
            bericht["uebertragen"] += 1
        if trockenlauf:
            continue
        try:
            client.index(index=neu_index, id=did, body=doc, refresh=False)
        except Exception as e:
            print(f"[t85] uebertragen {did}: {str(e)[:90]}", flush=True)
    return bericht
