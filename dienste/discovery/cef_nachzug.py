# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""/A: CEF-Altbestand nachziehen.


Befund 18.11.: 8.236 CEF-Zeilen der UDM liegen als `source_kind: udm` im
Index, ohne `signatur`, ohne `clientMac`, ohne jede Zerlegung. Sie kamen
herein, bevor der Parser existierte. Der Parser greift bei NEUEN

Zeilen - die alten bleiben roh.

Diese Zeilen enthalten, was fuer W1-W3 gebraucht wird:
    UNIFIclientMac=78:42:1c:7b:af:18
    UNIFIclientIp=192.0.2.25
    UNIFIclientHostname=XS01-WX_522126
    UNIFIclientAlias=Rauchmelder Kueche Oma
    UNIFIessid=wesch.iot          (bei WLAN-Signaturen)
    UNIFIconnectedToDeviceName=U7 Keller

Dieses Modul liest sie einmal, zerlegt sie mit demselben Parser und
schreibt die Felder nach. Es loescht nichts und aendert `message` nicht.

**Nicht raten:** fehlt ein Feld in der Zeile, bleibt es weg.
"""
import os
import re

# Die Erweiterungen sind `schluessel=wert`-Paare, durch Leerzeichen
# getrennt. Werte duerfen Leerzeichen enthalten - deshalb an der naechsten
# Zuweisung schneiden, nicht stumpf splitten.
RE_KV = re.compile(r"(?:^|\s)(?P<k>[A-Za-z][\w.\-]*)="
                   r"(?P<v>.*?)(?=\s+[A-Za-z][\w.\-]*=|$)", re.S)

# Felder, die wir aus einer CEF-Zeile ziehen wollen. Der Schluessel ist
# das Ziel im Index, der Wert die CEF-Namen (erster Treffer gewinnt).
ZIELE = {
    "client_mac": ("UNIFIclientMac", "UNIFIclientMacAddress"),
    "client_ip": ("UNIFIclientIp",),
    "client_name": ("UNIFIclientAlias", "UNIFIclientHostname"),
    "client_hostname": ("UNIFIclientHostname",),
    "ssid": ("UNIFIessid", "UNIFIssid", "UNIFIwifiName"),
    "ap_name": ("UNIFIconnectedToDeviceName",
                "UNIFIlastConnectedToDeviceName"),
    "ap_ip": ("UNIFIconnectedToDeviceIp",
              "UNIFIlastConnectedToDeviceIp"),
    "ap_mac": ("UNIFIconnectedToDeviceMac",
               "UNIFIlastConnectedToDeviceMac"),
}

MAX_JE_LAUF = 2000


def zerlege(message):
    """Eine CEF-Zeile in Felder. Gibt {} bei keiner CEF-Zeile."""
    text = str(message or "")
    idx = text.rfind("CEF:")
    if idx < 0:
        return {}
    rest = text[idx:]
    # Kopf: CEF:0|Hersteller|Produkt|Version|Signatur|Name|Schwere|ext
    teile = rest.split("|", 7)
    if len(teile) < 8:
        return {}
    aus = {}
    signatur = teile[4].strip()
    name = teile[5].strip()
    if signatur.isdigit():
        aus["signatur"] = signatur
    if name:
        aus["signatur_name"] = name[:120]
    try:
        aus["schwere"] = int(teile[6].strip())
    except ValueError:
        pass

    ext = {}
    for kv in RE_KV.finditer(teile[7]):
        ext[kv.group("k")] = kv.group("v").strip()

    for ziel, quellen in ZIELE.items():
        for q in quellen:
            wert = (ext.get(q) or "").strip()
            if wert:
                aus[ziel] = wert[:120]
                break
    return aus


def quelle_fuer(signatur):
    """2xx Firewall, 4xx Client - dieselbe Regel wie im Parser."""

    try:
        s = int(signatur)
    except (TypeError, ValueError):
        return None
    if 400 <= s < 500:
        return "udm-client", "client"
    if 200 <= s < 300:
        return "udm-firewall", "firewall"
    return None


def _suche(client, index, nach="client_mac", groesse=2000, ab=None):
    """Findet CEF-Zeilen, denen das Zielfeld fehlt."""
    must = [{"match_phrase": {"message": "CEF:"}}]
    body = {
        "size": groesse,
        "query": {"bool": {"must": must, "must_not": [
            {"exists": {"field": nach}}]}},
        "sort": [{"@timestamp": "asc"}],
        "_source": ["message", "source_kind", "@timestamp"],
    }
    if ab:
        body["search_after"] = ab
    try:
        r = client.search(index=index, body=body)
        return r["hits"]["hits"]
    except Exception as e:
        print(f"[t70] suchen: {str(e)[:100]}", flush=True)
        return []


def ziehe_nach(client, index="ndr-syslog", max_je_lauf=MAX_JE_LAUF,
               trockenlauf=True):
    """Zerlegt alte CEF-Zeilen und schreibt die Felder nach.

    Schreibt NUR Felder, die aus der Zeile kommen. `message` bleibt, die
    Quelle bleibt - ausser sie war falsch: eine Client-Zeile (4xx), die als
    `udm` liegt, wird `udm-client`. Das ist eine Berichtigung, keine
    Umschreibung: die Signatur sagt es eindeutig.
    """
    # nach `signatur` suchen, nicht nach `client_mac`. Firewall-Zeilen

    # (2xx) haben legitim kein clientMac - mit dem falschen Filter fielen
    # sie als "ohne Felder" durch, obwohl sie zerlegbar sind.
    hits = _suche(client, index, "signatur", max_je_lauf)
    bericht = {"gefunden": len(hits), "geaendert": 0, "ohne_cef": 0,
               "ohne_felder": 0, "trockenlauf": bool(trockenlauf),
               "beispiele": []}
    if not hits:
        return bericht

    for h in hits:
        src = h.get("_source") or {}
        felder = zerlege(src.get("message"))
        if not felder:
            bericht["ohne_cef"] += 1
            continue
        # Der Parser hat `signatur` schon gesetzt? Dann war es keine alte
        # Zeile - nicht noch einmal anfassen.
        if src.get("signatur"):
            continue          # schon zerlegt
        # `signatur` allein ist schon ein Gewinn. Eine Firewall-Zeile

        # (203) hat legitim kein clientMac - sie bekommt Signatur, Name und
        # Quelle, und damit ist sie auswertbar. Nur wenn GAR NICHTS
        # herauskam, ist die Zeile nutzlos.
        if not felder:
            bericht["ohne_felder"] += 1
            if len(bericht["beispiele"]) < 5:
                bericht["beispiele"].append(src.get("message", "")[:120])
            continue

        doc = dict(felder)
        art, dienst = quelle_fuer(felder.get("signatur")) or (None, None)
        alt_kind = src.get("source_kind")
        if art and alt_kind == "udm":
            doc["source_kind"] = art
            doc["quelle"] = art
            doc["dienst"] = dienst
            doc["_berichtigt"] = True

        if trockenlauf:
            bericht["geaendert"] += 1
            if len(bericht["beispiele"]) < 5:
                bericht["beispiele"].append(
                    f"{h['_id']}: {sorted(doc.keys())}")
            continue
        try:
            client.update(index=index, id=h["_id"], body={"doc": doc})
            bericht["geaendert"] += 1
        except Exception as e:
            print(f"[t70] schreiben {h['_id']}: {str(e)[:90]}", flush=True)
    return bericht
