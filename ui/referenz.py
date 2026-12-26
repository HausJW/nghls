# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Referenz je Gerät aus seiner ersten vollen Woche.


WARUM NICHT EIN FESTES DATUM
    Ein festes Datum (Vorschlag vom 29.11.) hätte für neue Geräte keine
    Referenz ergeben: sie waren an diesem Tag nicht da. Entschieden wurde:
    jedes Gerät bekommt seinen eigenen Startpunkt.

    Der Startpunkt ist der erste Tag, an dem das Gerät eine VOLLE eigene
    Messung hat - 24 Stunden Abdeckung in mindestens einer Quelle. Kein
    einzelner Ping, kein halber Tag.

DIE IDENTITÄT IST DIE MAC
    Ein Gerät, das eine alte IP erbt (DHCP-Lease), darf die Referenz des
    Vorgängers nicht bekommen. Reihenfolge: MAC, asset_id, asset_key.

WAS HIER NICHT PASSIERT
    Kein `abweichung_pct`. Die Anzeige bildet die Differenz aus Referenz
    und aktuellem Dokument. Eine mitgeschriebene Zahl wäre eine zweite
    Wahrheit, die veraltet.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

# /: /app haengt hinten. Das Repo (/src) muss gewinnen, sonst

# laufen Aenderungen in die Image-Kopie (gemessen: sources_page aus /app).
if "/app" not in sys.path:
    sys.path.append("/app")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import baseline as B

REFERENZ_INDEX = "ndr-baseline-referenz"
SYSTEM_INDEX = "ndr-system"

# So lange darf ein Gerät weg sein, ohne seine Referenz zu verlieren.
LUECKE_TOLERANZ_TAGE = 30

# Ein Tag gilt als "voll gemessen", wenn so viele Minuten Abdeckung da sind.
VOLLER_TAG_MINUTEN = 23 * 60

client = None
TZ = None


def init(os_client, tz):
    global client, TZ
    client = os_client
    TZ = tz
    B.init(os_client, None, tz)


def ensure_index():
    """Der Referenz-Index. Wird nie neu gerechnet - nur angelegt."""
    if client is None:
        return False
    try:
        if client.indices.exists(index=REFERENZ_INDEX):
            return False
        client.indices.create(index=REFERENZ_INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {
                "identitaet": {"type": "keyword"},
                "asset_ip": {"type": "ip"},
                "asset_name": {"type": "keyword"},
                "referenz_von": {"type": "date"},
                "referenz_bis": {"type": "date"},
                "referenz_art": {"type": "keyword"},
                "referenz_version": {"type": "integer"},
                "archiviert": {"type": "boolean"},
                "rechenart": {"type": "integer"},
                "quellen": {"type": "keyword"},
                "computed_at": {"type": "date"},
                "window_days": {"type": "float"},
                "data_coverage": {"type": "float"},
                "confidence": {"type": "keyword"},
            }}})
        return True
    except Exception as e:
        print(f"[referenz] Index: {str(e)[:100]}", flush=True)
        return False


def identitaet(asset):
    """Woran erkennt man dieses Gerät wieder? MAC vor asset_id vor IP.

    Ein Gerät, das eine alte IP erbt, darf die Referenz des Vorgängers
    nicht bekommen.

    """
    macs = asset.get("macs") or []
    if isinstance(macs, list) and macs:
        return str(macs[0]).lower()
    if asset.get("mac"):
        return str(asset["mac"]).lower()
    aid = asset.get("asset_id") or asset.get("asset_key")
    if aid:
        return str(aid)
    return str(asset.get("ip") or "")


def _taegliche_abdeckung(ip, hostname, quellen, tage_zurueck=60):
    """Wie viele Minuten Abdeckung hat dieses Gerät je Tag?

    Rueckgabe: [{"tag": "2026-11-28", "minuten": 1440, "quelle": "dns"}, …]
    aufsteigend. Nur Tage mit Messung.
    """
    from collections import defaultdict
    je_tag = defaultdict(float)

    for name, index in quellen:
        try:
            koerper = {
                "size": 0,
                "query": B._geraete_filter(name, ip, hostname),
                "aggs": {"t": {
                    "date_histogram": {"field": "@timestamp",
                                       "calendar_interval": "day",
                                       "min_doc_count": 1},
                    "aggs": {
                        "mn": {"min": {"field": "@timestamp"}},
                        "mx": {"max": {"field": "@timestamp"}},
                    }}},
            }
            r = client.search(index=index, body=koerper)
            for b in r["aggregations"]["t"]["buckets"]:
                mn = (b.get("mn") or {}).get("value_as_string")
                mx = (b.get("mx") or {}).get("value_as_string")
                if not mn or not mx:
                    continue
                a = datetime.fromisoformat(mn.replace("Z", "+00:00"))
                z = datetime.fromisoformat(mx.replace("Z", "+00:00"))
                minuten = max(0.0, (z - a).total_seconds() / 60)
                tag = str(b.get("key_as_string") or "")[:10]
                if tag and minuten > je_tag[tag]:
                    je_tag[tag] = minuten
        except Exception as e:
            print(f"[referenz] {name}: {str(e)[:80]}", flush=True)

    return [{"tag": t, "minuten": m} for t, m in sorted(je_tag.items())]


def erste_vollstaendige_woche(ip, hostname=None):
    """ Punkt 1: Der erste Tag mit 24 h Abdeckung.


    Rueckgabe (von, bis) als ISO oder (None, None), wenn es keine gibt -
    dann hat das Gerät noch keine volle Woche.
    """
    if not ip or client is None:
        return None, None

    quellen = [("dns", B.DNS_INDEX), ("flow", B.FLOW_INDEX),
               ("syslog", "ndr-syslog")]
    tage = _taegliche_abdeckung(ip, hostname, quellen)
    if not tage:
        return None, None

    # Erster Tag mit voller Abdeckung
    for eintrag in tage:
        if eintrag["minuten"] >= VOLLER_TAG_MINUTEN:
            von = datetime.fromisoformat(eintrag["tag"] + "T00:00:00+00:00")
            bis = von + timedelta(days=7)
            return von.isoformat(), bis.isoformat()
    return None, None


def referenz_rechnen(asset):
    """ Punkt 2: die Referenzwoche rechnen. Gibt das Dokument oder None."""

    ip = asset.get("ip")
    hostname = asset.get("hostname")
    von, bis = erste_vollstaendige_woche(ip, hostname)
    if not von:
        return None

    # compute_asset rechnet heute ueber das eigene Fenster. Fuer die
    # Referenz brauchen wir einen FESTEN Zeitraum. Darum ein eigener Lauf
    # mit einem Fenster, das genau 7 Tage umfasst.
    # FESTES historisches Fenster, nicht „die letzten sieben Tage".

    doc = B.compute_asset({"ip": ip, "hostname": hostname,
                           "role": asset.get("role")},
                          {"hours": 7 * 24}, von=von, bis=bis)
    if not doc:
        return None

    ident = identitaet(asset)
    doc.update({
        # `_id` ist ein Metadaten-Feld. Steht es im Dokument,

        # antwortet OpenSearch mit mapper_parsing_exception.
        "identitaet": ident,
        "referenz_von": von,
        "referenz_bis": bis,
        "referenz_art": "erste_woche",
        "referenz_version": 1,
        "rechenart": doc.get("rechenart") or 2,
        "quellen": ["dns", "flow", "syslog"],
        "computed_at": datetime.now(timezone.utc).isoformat(),
        # Die letzte Sichtung des Geräts, nicht der Rechenzeitpunkt,

        # entscheidet später über die Lücke.
        "letzte_sichtung": (asset.get("last_seen")
                            or asset.get("updated_at")),
        "archiviert": False,
    })
    return doc


def referenz_holen(ident):
    try:
        return client.get(index=REFERENZ_INDEX, id=ident)["_source"]
    except Exception:
        return None


def referenz_setzen(asset, grund="erste_woche", von_wem="system"):
    """ Punkt 2+6: die Referenz einmalig festschreiben.


    Ist schon eine da und ist das Gerät nicht länger als 30 Tagen weg
    gewesen, bleibt sie. Sonst `referenz_version + 1`, die alte bleibt
    erhalten (Punkt 4).
    """
    if client is None:
        return None, "kein Index"

    ident = identitaet(asset)
    alt = referenz_holen(ident)
    jetzt = datetime.now(timezone.utc)

    if alt:
        # Die Lücke wird an der letzten SICHTUNG des Geräts gemessen,

        # nicht am Rechenzeitpunkt der Referenz. Sonst galt eine alte
        # Referenz allein wegen ihres Alters als „Gerät war weg".
        letzte = (asset.get("last_seen") or asset.get("updated_at")
                  or alt.get("letzte_sichtung")
                  or alt.get("computed_at") or alt.get("referenz_bis"))
        try:
            l = datetime.fromisoformat(str(letzte).replace("Z", "+00:00"))
            if l.tzinfo is None:
                l = l.replace(tzinfo=timezone.utc)
            tage_weg = (jetzt - l).total_seconds() / 86400
        except Exception:
            tage_weg = 0

        if tage_weg <= LUECKE_TOLERANZ_TAGE:
            return alt, "vorhanden"
        # Länger weg: neue Version, alte behalten.
        neue_version = int(alt.get("referenz_version") or 1) + 1
    else:
        neue_version = 1

    doc = referenz_rechnen(asset)
    if not doc:
        return None, "keine volle Woche"

    doc["referenz_version"] = neue_version
    doc["gesetzt_von"] = von_wem
    doc["gesetzt_grund"] = grund

    # Audit in ndr-system (Punkt 6)
    try:
        client.index(index=SYSTEM_INDEX, refresh=True, body={
            "art": "referenz_gesetzt",
            "identitaet": ident,
            "referenz_version": neue_version,
            "referenz_von": doc.get("referenz_von"),
            "referenz_bis": doc.get("referenz_bis"),
            "von": von_wem,
            "grund": grund,
            "zeit": jetzt.isoformat(),
        })
    except Exception:
        pass

    try:
        # Alte Fassungen bleiben erhalten. Die vorige Fassung wird

        # unter ihrer Versions-ID archiviert, die neue zusaetzlich dort
        # abgelegt; `id=ident` bleibt der neueste Stand fuer referenz_holen().
        if alt:
            v_alt = int(alt.get("referenz_version") or 1)
            try:
                client.index(index=REFERENZ_INDEX, id=f"{ident}:v{v_alt}",
                             body={**alt, "archiviert": True}, refresh=True)
            except Exception:
                pass
        doc["archiviert"] = False
        client.index(index=REFERENZ_INDEX, id=f"{ident}:v{neue_version}",
                     body={**doc, "archiviert": True}, refresh=True)
        client.index(index=REFERENZ_INDEX, id=ident, body=doc, refresh=True)
        return doc, "gesetzt"
    except Exception as e:
        return None, f"nicht geschrieben: {str(e)[:80]}"


def referenz_uebersicht():
    """Alle aktuellen Referenzen - mit Pagination.


    Archivierte Fassungen stehen im Index, sind aber nicht Teil der
    Übersicht. 500 Dokumente sind eine Seitengröße, keine Gesamtzahl.
    """
    out = []
    after = None
    try:
        while True:
            body = {
                "size": 500,
                "query": {"bool": {"must_not": [
                    {"term": {"archiviert": True}}]}},
                "sort": [{"referenz_von": {"order": "desc",
                                           "missing": "_last"}},
                         {"identitaet": {"order": "asc"}}],
            }
            if after:
                body["search_after"] = after
            r = client.search(index=REFERENZ_INDEX, body=body)
            hits = r["hits"]["hits"]
            out.extend(h["_source"] for h in hits)
            if len(hits) < 500:
                break
            after = hits[-1].get("sort")
            if not after:
                break
        return out
    except Exception:
        return out
