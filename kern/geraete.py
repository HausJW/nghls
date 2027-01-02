# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Kanonische Geraete-Identitaet fuer Oberflaeche, Risiko und Schwachstellen.

Ein Geraet kann unter mehreren Kennungen gefuehrt werden: `asset_key`,
`asset_id`/aktuelle IP, alte IP (`ip_alt`), alte `asset_id` (`asset_id_alt`),
MACs und UUIDs. Dieses Modul ist die einzige Stelle, die diese Kennungen
aufloest.

Die Reihenfolge ist Teil der Regel: erst der Schluessel selbst, dann die
AKTUELLEN Kennungen (`asset_key`, `asset_id`, `ip`), zuletzt Altlasten
(`ip_alt`, MACs, UUIDs, `asset_id_alt`). Sonst verdeckt ein altes `ip_alt`
von Geraet A die aktuelle IP von Geraet B.
"""
from collections import defaultdict

AKTUELLE_FELDER = ("asset_key", "asset_id", "ip")
ALTE_FELDER = ("ip_alt", "mac", "uuid",
               "macs", "macs_kw", "uuid_liste", "uuid_kw", "asset_id_alt",
               "ips", "wan_ip", "wan_ips")
ALLE_FELDER = AKTUELLE_FELDER + ALTE_FELDER


def alias_werte(asset, feld):
    """Ein Feld ist Zeichenkette, Liste oder kommagetrennt - immer Liste."""
    wert = (asset or {}).get(feld)
    if isinstance(wert, str):
        return [w.strip() for w in wert.split(",")]
    if isinstance(wert, (list, tuple)):
        return [str(w).strip() for w in wert if w]
    return []


def asset_schluessel(asset, fallback=None):
    """Kanonischer Schluessel eines Asset-Dokuments (`asset_key` vor IP)."""
    for feld in AKTUELLE_FELDER:
        wert = str((asset or {}).get(feld) or "").strip()
        if wert:
            return wert
    return str(fallback or "").strip()


def alle_kennungen(asset, key=None):
    """Alle Kennungen eines Geraets, aktuell vor alt, ohne Dubletten.

    Reihenfolge: Schluessel, `asset_key`, `asset_id`, aktuelle IP, dann
    `ip_alt`, MACs, UUIDs und `asset_id_alt`.
    """
    a = asset or {}
    aus = []
    gesehen = set()

    def nimm(wert):
        n = str(wert or "").strip()
        if not n or n.lower() in gesehen:
            return
        gesehen.add(n.lower())
        aus.append(n)

    nimm(key or asset_schluessel(a))
    for feld in ALLE_FELDER:
        for w in alias_werte(a, feld):
            nimm(w)
    return aus


def enthaelt_kennung(asset, kennung):
    """Traegt das Asset-Dokument diese Kennung (auch alt oder als Liste)?"""
    k = str(kennung or "").strip().lower()
    if not k:
        return False
    return any(w.lower() == k for w in alle_kennungen(asset))


def _leer(a):
    a = a or {}
    # asset_key allein ist kein Inhalt: ein Eintrag nur mit Schluessel
    # darf keinen Namen verdecken.
    return not any(str(a.get(f) or "").strip() for f in
                   ("ip", "mac", "macs", "uuid", "uuid_liste",
                    "hostname", "hostname_override"))


def _ziel_von(key, assets, seen=None):
    """`zusammengefuehrt_in` folgen, mit Zyklusschutz."""
    seen = set(seen or ())
    k = str(key or "")
    while k and k not in seen:
        seen.add(k)
        a = assets.get(k) or {}
        t = str(a.get("zusammengefuehrt_in") or "").strip()
        if t and t in assets and t != k:
            k = t
            continue
        break
    return k


def alias_tabelle(assets=None):
    """`(alias, kennungen)` - Tabelle in beide Richtungen.

    Leere und archivierte Eintraege gewinnen nie. `zusammengefuehrt_in`
    wird gefolgt; aktive Dokumente werden zuerst eingetragen, danach
    Altlasten nur, soweit die Kennung noch frei ist.
    """
    assets = assets or {}
    alias = {}
    kennungen = defaultdict(set)
    aktiv_keys = set()
    for key, a in assets.items():
        if (a or {}).get("archiviert") or _leer(a):
            continue
        ziel = _ziel_von(key, assets)
        if ziel != key and assets.get(ziel) and not (assets.get(ziel) or {}).get("archiviert"):
            aktiv_keys.add(ziel)
        else:
            aktiv_keys.add(key)

    def merke(wert, key, vorrang=False):
        n = str(wert or "").strip()
        if not n:
            return
        k = n.lower()
        if vorrang or k not in alias:
            alias[k] = key
        if alias.get(k) == key:
            kennungen[key].add(n)
            kennungen[key].add(k)

    def _qual(k):
        a = assets.get(k) or {}
        if (a.get("hostname") or a.get("hostname_override") or a.get("mac")
                or a.get("uuid") or a.get("uuid_liste")):
            return 0
        return 1
    for key in sorted(aktiv_keys, key=_qual):
        merke(key, key, vorrang=True)
    for key in sorted(aktiv_keys, key=_qual):
        a = assets.get(key) or {}
        for feld in AKTUELLE_FELDER:
            for w in alias_werte(a, feld):
                merke(w, key)
    for key in sorted(aktiv_keys, key=_qual):
        a = assets.get(key) or {}
        for feld in ALTE_FELDER:
            for w in alias_werte(a, feld):
                merke(w, key)

    # Archivierte, leere und zusammengefuehrte Eintraege nur als Alias auf
    # ihr aktives Ziel, nie als Gewinner.
    for key, a in assets.items():
        ziel = _ziel_von(key, assets)
        if ziel != key and ziel in assets:
            merke(key, ziel)
            for feld in AKTUELLE_FELDER + ALTE_FELDER:
                for w in alias_werte(a, feld):
                    merke(w, ziel)
            continue
        if key in aktiv_keys:
            continue
        _ziel = None
        for feld in AKTUELLE_FELDER + ALTE_FELDER:
            for w in alias_werte(a, feld):
                _t = alias.get(w.lower())
                if _t and _t in aktiv_keys:
                    _ziel = _t
                    break
            if _ziel:
                break
        if _ziel:
            merke(key, _ziel)
            for feld in AKTUELLE_FELDER + ALTE_FELDER:
                for w in alias_werte(a, feld):
                    merke(w, _ziel)
    return alias, {k: sorted(v) for k, v in kennungen.items()}


def asset_alias(assets):
    """Kennung -> kanonischer Asset-Schluessel (nur Vorwaertsrichtung)."""
    return alias_tabelle(assets)[0]


def kanonisch(kennung, alias):
    """Kennung ueber eine Alias-Tabelle auf den Schluessel abbilden."""
    if not kennung:
        return kennung
    k = str(kennung).strip()
    return (alias or {}).get(k.lower(), k)


def kennungen_aus_tabelle(kennung, alias, tabelle):
    """`(Schluessel, [Kennungen])` aus bereits geladener Alias-Tabelle."""
    k = str(kennung or "").strip()
    if not k:
        return k, []
    schluessel = (alias or {}).get(k.lower(), k)
    namen = set((tabelle or {}).get(schluessel) or [])
    namen.update([k, schluessel, k.lower(), schluessel.lower()])
    return schluessel, sorted(n for n in namen if n)


def kennungen(asset, assets=None):
    """`(Schluessel, [alle Kennungen])` fuer Abfragen ueber IP/MAC/UUID."""
    k = str(asset or "").strip()
    if not k:
        return k, []
    alias, tabelle = alias_tabelle(assets or {})
    return kennungen_aus_tabelle(k, alias, tabelle)
