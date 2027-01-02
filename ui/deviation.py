# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Abweichung vom Normalverhalten - in deutschen Saetzen.


Nimmt ein Profil und ein Fenster, gibt eine Liste von Abweichungen zurueck.
Jede Abweichung ist ein Satz, den ein Mensch liest - keine Feldnamen, keine
englischen Kuerzel.

Was hier NICHT passiert: Bewerten. Eine Abweichung ist eine Feststellung, kein
Alarm. Punkte entstehen erst im Risikokonto (risk.py).
"""
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from opensearchpy import OpenSearch

import profiles

client: OpenSearch = None
FLOW_INDEX = "ndr-flow"


def _fmt_dezimal(zahl):
    """2472.6 -> '2.472,6' (Punkt als Tausender, Komma dezimal)."""
    gerundet = f"{zahl:.1f}"
    ganz, _, nachkomma = gerundet.partition(".")
    zeichen = []
    for i, z in enumerate(reversed(ganz)):
        if i and i % 3 == 0:
            zeichen.append(".")
        zeichen.append(z)
    return "".join(reversed(zeichen)) + "," + nachkomma


def _fmt_bytes(n):
    """Bytes lesbar machen: 81234 -> 81 kB."""
    n = float(n or 0)
    for einheit in ["B", "kB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.0f} {einheit}" if einheit == "B" else f"{n:.0f} {einheit}"
        n /= 1024
    return f"{n:.0f} TB"


def _fmt_zahl(n):
    """Ganzzahl mit deutschem Tausenderpunkt."""
    return f"{int(n):,}".replace(",", ".")


def _fenster_flows(asset_id, minuten):
    """Flows eines Assets im Fenster."""
    seit = (datetime.now(timezone.utc) - timedelta(minutes=minuten)).isoformat()
    try:
        r = client.search(index=FLOW_INDEX, body={
            "size": 3000,
            "query": {"bool": {
                "must": [
                    {"term": {"src_ip": asset_id}},
                    {"range": {"ingested_at": {"gte": seit}}},
                ],
                "filter": [profiles._flow_dedup_filter()]}},
            "_source": ["src_ip", "dst_ip", "dst_port", "protocol",
                        "bytes", "packets", "ingested_at", "exporter_ip"],
        })
        return [h["_source"] for h in r["hits"]["hits"]]
    except Exception as e:
        print(f"[profiles] Fenster nicht lesbar: {str(e)[:100]}", flush=True)
        return []


def deviation(asset_id, window_minutes=None, profil=None):
    """Abweichungen des aktuellen Verhaltens vom Profil, mit Begruendung.

    Rueckgabe: Liste von Dicts mit `text` (deutscher Satz), `dimension` und
    `severity_hint` (nur ein Hinweis, keine Bewertung).
    """
    import settings
    if window_minutes is None:
        window_minutes = int(settings.get("DEVIATION_WINDOW_MIN") or 60)

    if profil is None:
        profil = profiles.hole(asset_id)
    if not profil:
        return []

    flows = _fenster_flows(asset_id, window_minutes)
    if not flows:
        return []

    abw = []

    # ---- 1. Volumen ----
    bytes_summe = sum(int(f.get("bytes") or 0) for f in flows)
    stunden = max(window_minutes / 60, 0.0167)
    bytes_pro_h = bytes_summe / stunden

    vol = profil.get("volume", {}).get("bytes_per_hour", {})
    med = vol.get("median") or 0
    p95w = vol.get("p95") or 0

    if med > 0 and bytes_pro_h > p95w and bytes_pro_h > med * 1.5:
        faktor = bytes_pro_h / med
        abw.append({
            "dimension": "volume",
            "severity_hint": "hoch" if bytes_pro_h > med * 3 else "mittel",
            "text": (f"{_fmt_dezimal(faktor)}-faches des üblichen Datenvolumens "
                     f"(üblich {_fmt_bytes(med)}/h, jetzt {_fmt_bytes(bytes_pro_h)}/h)"),
        })
    elif med > 0 and bytes_pro_h < med * 0.2 and bytes_summe > 0:
        abw.append({
            "dimension": "volume",
            "severity_hint": "niedrig",
            "text": (f"deutlich weniger Verkehr als üblich "
                     f"(üblich {_fmt_bytes(med)}/h, jetzt {_fmt_bytes(bytes_pro_h)}/h)"),
        })

    # ---- 2. Neue Peers ----
    bekannt_intern = set(profil.get("peers", {}).get("internal", {}).keys())
    bekannt_extern = set(profil.get("peers", {}).get("external", {}).keys())
    gesehen = defaultdict(int)
    for f in flows:
        ziel = f.get("dst_ip")
        if ziel:
            gesehen[ziel] += 1

    # Der Profil-Schluessel ist der Anzeigename (Hostname oder IP). Fuer den
    # Vergleich brauche ich die IP -> einmal umdrehen.
    ip_bekannt_intern = _ip_aus_namen(bekannt_intern)
    ip_bekannt_extern = _ip_aus_namen(bekannt_extern)

    neu_intern = [(ip, n) for ip, n in gesehen.items()
                  if profiles._ist_intern(ip) and ip not in ip_bekannt_intern]
    neu_extern = [(ip, n) for ip, n in gesehen.items()
                  if not profiles._ist_intern(ip) and ip not in ip_bekannt_extern]

    tage = profil.get("history_days", 0) or 0
    if tage < 1.5:
        tage_text = "24 Stunden"
    elif tage < 2.5:
        tage_text = "zwei Tagen"
    else:
        tage_text = f"{tage:.0f} Tagen"

    for ip, n in sorted(neu_intern, key=lambda x: -x[1])[:3]:
        ports = sorted({f.get("dst_port") for f in flows
                        if f.get("dst_ip") == ip and f.get("dst_port")})
        port_text = f":{ports[0]}" if ports else ""
        abw.append({
            "dimension": "peers",
            "severity_hint": "hoch",
            "text": f"Ziel {ip}{port_text} wurde in den letzten {tage_text} nie kontaktiert",
        })

    if len(neu_extern) > 10:
        abw.append({
            "dimension": "peers",
            "severity_hint": "mittel",
            "text": (f"{len(neu_extern)} neue externe Ziele in "
                     f"{window_minutes} Minuten"),
        })

    # ---- 3. Neue Ports ----
    # Nur Ports, die nicht im kurzlebigen Bereich liegen. Ein Resolver, der
    # 51.000+ als Quellport benutzt, ist normal - kein Befund. Die ersten
    # Tests haben genau das gemeldet (32859, 33236, ...), das war Rauschen.
    EPHEMER_MIN = 32768
    bekannt_ports = set(profil.get("services", {}).get("dst_ports_out", {}).keys())
    neue_ports = {
        str(f.get("dst_port")) for f in flows
        if f.get("dst_port")
        and str(f.get("dst_port")) not in bekannt_ports
        and not (EPHEMER_MIN <= int(f.get("dst_port")) <= 65535)
    }
    if neue_ports and len(flows) >= 5:
        beispiele = ", ".join(sorted(neue_ports)[:5])
        abw.append({
            "dimension": "services",
            "severity_hint": "mittel",
            "text": (f"Zielport {beispiele} war bisher nicht dabei "
                     f"({len(bekannt_ports)} "
                     f"{'bekannter Port' if len(bekannt_ports) == 1 else 'bekannte Ports'})"),
        })

    # ---- 4. Ungewoehnliche Zeit ----
    aktive = set(profil.get("time", {}).get("active_hours", []) or [])
    jetzt = datetime.now(timezone.utc)
    std = jetzt.hour
    if aktive and std not in aktive:
        abw.append({
            "dimension": "time",
            "severity_hint": "niedrig",
            "text": (f"aktiv um {jetzt.strftime('%H:%M')} Uhr, sonst nur "
                     f"{_stunden_text(aktive)}"),
        })

    # ---- 5. Namespace ----
    try:
        r = client.search(index="ndr-dns", body={
            "size": 0,
            "query": {"bool": {"filter": [
                {"term": {"client_ip": asset_id}},
                {"range": {"@timestamp": {"gte":
                    (datetime.now(timezone.utc)
                     - timedelta(minutes=window_minutes)).isoformat()}}},
            ]}},
            "aggs": {"d": {"terms": {"field": "domain", "size": 500}}},
        })
        doms = [b["key"] for b in r["aggregations"]["d"]["buckets"]]
        fams = {profiles.registrierbare_domain(d) for d in doms}
        fams.discard("")
        bekannt_fams = set(profil.get("namespace", {}).get("families", []))
        neue_fams = fams - bekannt_fams
        if neue_fams:
            beispiele = ", ".join(sorted(neue_fams)[:3])
            abw.append({
                "dimension": "namespace",
                "severity_hint": "mittel",
                "text": (f"Domain-Familie {beispiele} ist neu "
                         f"(bisher {len(bekannt_fams)} "
                         f"{'Familie' if len(bekannt_fams) == 1 else 'Familien'})"),
            })
    except Exception as e:
        # Ein Ausfall der DNS-Abfrage darf nicht wie "keine Abweichung"
        # aussehen. Genau dieser stille Zweig hat bei zu falschen

        # Erfolgsmeldungen gefuehrt.
        print(f"[deviation] DNS-Abfrage fuer {asset_id} fehlgeschlagen: "
              f"{str(e)[:100]}", flush=True)

    return abw


def _ip_aus_namen(namen_set):
    """Die Profil-Peers sind nach Anzeigename geschluesselt (Hostname ODER IP).

    Fuer den Vergleich brauche ich die Menge der IPs. Ein Hostname wird ueber
    ndr-assets aufgeloest; was nicht aufloesbar ist, bleibt als String und
    matcht dann eben nicht - lieber eine Abweichung zu viel als eine verschluckt.
    """
    ips = set()
    namen = []
    for n in namen_set:
        if _ist_ip(n):
            ips.add(n)
        else:
            namen.append(n)
    if namen and client is not None:
        try:
            r = client.search(index="ndr-assets", body={
                "size": 500,
                "query": {"terms": {"hostname": namen}},
                "_source": ["ip", "hostname"],
            })
            for h in r["hits"]["hits"]:
                if h["_source"].get("ip"):
                    ips.add(h["_source"]["ip"])
        except Exception:
            pass
    return ips


def _ist_ip(text):
    """Schnelle Pruefung, ohne Import."""
    teile = (text or "").split(".")
    if len(teile) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in teile)


def _stunden_text(stunden):
    """7,8,9,17,18 -> '07-09 und 17-18 Uhr'."""
    s = sorted(stunden)
    if not s:
        return "keine"
    bloecke = []
    start = prev = s[0]
    for h in s[1:]:
        if h == prev + 1:
            prev = h
            continue
        bloecke.append((start, prev))
        start = prev = h
    bloecke.append((start, prev))
    teile = []
    for a, b in bloecke:
        if a == b:
            teile.append(f"{a:02d}")
        else:
            teile.append(f"{a:02d}-{b:02d}")
    return " und ".join(teile) + " Uhr"
