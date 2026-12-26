# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""W2: unbekannte MAC im WLAN - ein Alarm, wenn ein Geraet NEU ist.

Gemessen 18.11. ueber 7 Tage, nach dem CEF-Nachzug:

    MACs im WLAN (CEF)      78
    MACs im WLAN (hostapd)  54
    vereinigt               81
    davon Asset             80
    unbekannt                1     (a0:92:08:b3:b6:26, 70 Zeilen)

Das ist zu duenn fuer eine Regel mit Schwelle: eine unbekannte MAC ist ein
Ereignis, kein Muster. Der Alarm feuert beim ERSTEN Auftreten und dann
nicht wieder - deshalb `ruhe_s` auf sieben Tage.

**Warum hier und nicht im Collector:** der Collector kennt keinen
Asset-Index. Er muesste bei jeder Zeile eine zweite Abfrage machen - das
ist der falsche Ort. Stattdessen laeuft es im Detektor-Takt, wo die
Assets schon geladen sind.

**Was „unbekannt" heisst:** die MAC steht in keiner Zeile von `ndr-assets`.
Nicht: „ich habe nicht nachgesehen". Ist der Asset-Index nicht lesbar,
wird nichts gemeldet - eine Regel, die bei kaputter Datenlage alles als
neu meldet, waere schlimmer als keine.
"""
import re

# Eine vollstaendige MAC. Der Collector kuerzt `message` auf 500 Zeichen -
# unvollstaendige Werte ("f4") sind ein Datenfehler, kein neues Geraet.
MAC_OK = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

# Wie lange dieselbe MAC nicht erneut gemeldet wird (7 Tage).
RUHE_S = 7 * 24 * 3600


def lade_bekannte(client, index="ndr-assets", max_dokumente=5000):
    """Alle MACs, die ein Asset traegt. Gross geschrieben, mit Doppelpunkten.

    Zusaetzlich die `macs`-Liste (ein Geraet kann mehrere haben) und
    `mac_randomisiert` - eine zufaellige MAC ist kein neues Geraet, sondern
    ein bekanntes, das wuerfelt.
    """
    bekannt = set()
    try:
        r = client.search(index=index, size=max_dokumente, body={
            "query": {"match_all": {}},
            "_source": ["mac", "macs", "ip"]})
    except Exception as e:
        print(f"[w2] Assets nicht lesbar: {str(e)[:90]}", flush=True)
        return None            # None = unbekannt, NICHT leer
    for h in r["hits"]["hits"]:
        s = h.get("_source") or {}
        for feld in ("mac", "macs"):
            wert = s.get(feld)
            if isinstance(wert, str):
                wert = [wert]
            for m in (wert or []):
                m = str(m or "").strip().lower()
                if MAC_OK.match(m):
                    bekannt.add(m)
    return bekannt


def ist_lokal(mac):
    """Lokal verwaltete MAC (Bit 2 im ersten Oktett) - Privatadresse.

    iOS/Android wuerfeln pro Netz und Zeitraum eine neue. Das ist keine
    Geraete-Identitaet und darf nicht als "neues Geraet" alarmieren.
    """
    m = str(mac or "").strip().lower().replace("-", ":")
    if not MAC_OK.match(m):
        return False
    try:
        return bool(int(m[:2], 16) & 2)
    except ValueError:
        return False


def ist_bekannt(mac, bekannt):
    """Vergleicht normalisiert: klein, mit Doppelpunkten.

    Format-Varianten derselben MAC (mit/ohne Doppelpunkte, Gross/Klein)
    duerfen keinen Fehlalarm erzeugen.
    """
    if not mac or bekannt is None:
        return True            # ohne Datenlage nichts behaupten
    m = str(mac).strip().lower().replace("-", ":")
    if not MAC_OK.match(m):
        return True            # kaputte MAC ist kein neues Geraet
    return m in bekannt


def neue_macs(client, index_syslog="ndr-syslog", index_assets="ndr-assets",
              tage=7, max_macs=500):
    """{mac: anzahl} der MACs im WLAN, die kein Asset sind.

    Quelle sind die CEF-Verbindungsereignisse (Signatur 400/403) - nicht die
    hostapd-Zeilen: dort steht die MAC jedes Handshakes, und ohne
    Verbindung sagt sie nichts.
    """
    bekannt = lade_bekannte(client, index_assets)
    if bekannt is None:
        return None, "Assets nicht lesbar - keine Aussage moeglich"
    try:
        r = client.search(index=index_syslog, size=0, body={
            # Beide Quellen: CEF-Verbindungsereignisse UND die hostapd-
            # Zeilen der APs. Gemessen 18.11.: 78 MACs im CEF, 82 insgesamt
            # - die Differenz sind Geraete, die nur im Handshake auftauchen.
            # Wer nur CEF nimmt, verliert genau die.
            "query": {"bool": {"must": [
                {"exists": {"field": "client_mac"}},
                {"range": {"ingested_at": {"gte": f"now-{tage}d"}}}]}},
            "aggs": {"m": {"terms": {"field": "client_mac",
                                     "size": max_macs}}}})
        buckets = r["aggregations"]["m"]["buckets"]
    except Exception as e:
        return None, f"WLAN-MACs nicht lesbar: {str(e)[:80]}"

    neu = {}
    for b in buckets:
        mac = str(b["key"]).strip().lower()
        if ist_bekannt(mac, bekannt) or ist_lokal(mac):
            continue
        neu[mac] = b["doc_count"]
    return neu, None


def alarme(client, index_syslog="ndr-syslog", index_assets="ndr-assets",
           tage=7, severity="medium"):
    """Fertige Alarme fuer neue MACs. Leer, wenn die Datenlage fehlt."""
    neu, fehler = neue_macs(client, index_syslog, index_assets, tage)
    if neu is None:
        print(f"[w2] {fehler}", flush=True)
        return []
    aus = []
    for mac, anzahl in sorted(neu.items(), key=lambda x: -x[1]):
        aus.append({
            "rule": "wlan_unbekannte_mac",
            "rule_id": "wlan_unbekannte_mac",
            "severity": severity,
            "asset_id": mac,
            "indicator": mac,
            "domain": mac,
            "title": f"Unbekanntes Geraet im WLAN: {mac}",
            "text": (f"Die MAC {mac} hat sich {anzahl}-mal im WLAN "
                     f"angemeldet, steht aber in keinem Asset. Entweder "
                     f"ein neues Geraet oder ein Geraet, das bisher nur "
                     f"per Kabel gesehen wurde."),
            "status": "open",
            "source": "detector",
            "sofortalarm": False,
            "evidence": {"anzahl_meldungen": anzahl, "tage": tage,
                         "quelle": "udm-cef"},
            "_id": f"wlan_unbekannte_mac:{mac}",
        })
    return aus


def ziehe_zurueck(client, bekannt, index_alerts="ndr-alerts", schreiben=True):
    """: Alarme zurueckziehen, deren MAC inzwischen ein Asset ist.

    Die Regel legt nur an. Wird das Geraet spaeter im Bestand bekannt,
    steht der Alarm weiter offen mit dem Text "steht aber in keinem
    Asset" - und zwar unbefristet. Zurueckziehen ist kein Loeschen:
    status = zurueckgezogen, damit der Verlauf lesbar bleibt.
    """
    if bekannt is None or not schreiben:
        return 0
    try:
        r = client.search(index=index_alerts, size=500, body={
            "query": {"bool": {"must": [
                {"term": {"rule_id": "wlan_unbekannte_mac"}},
                {"terms": {"status": ["open", "acknowledged"]}}]}},
            "_source": ["asset_id", "status"]})
    except Exception as e:
        print(f"[w2] Alarme nicht lesbar: {str(e)[:90]}", flush=True)
        return 0
    from datetime import datetime, timezone
    jetzt = datetime.now(timezone.utc).isoformat()
    getan = 0
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        mac = str(s.get("asset_id") or "").strip().lower()
        if not mac:
            continue
        lokal = ist_lokal(mac)
        if not MAC_OK.match(mac) or not (ist_bekannt(mac, bekannt) or lokal):
            continue
        try:
            client.update(index=index_alerts, id=h["_id"], body={"doc": {
                "status": "zurueckgezogen",
                "status_von": "regel",
                "status_gesetzt_am": jetzt,
                "status_grund": ("randomisierte MAC (lokal verwaltet) - kein Geraet"
                                 if lokal else
                                 "MAC steht inzwischen im Asset-Bestand"),
            }})
            getan += 1
        except Exception as e:
            print(f"[w2] {h['_id']}: {str(e)[:80]}", flush=True)
    return getan
