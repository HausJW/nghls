# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Regel-Stufen: Alarm, Tagesmeldung, nur Anzeige.

Die Stufe ist eine Regel-Eigenschaft, keine Schwere. Ein unbekannter Regelname
bleibt Alarm (bisheriges Verhalten). Eine eigene Stufe kann in
`data/alarm_stufen.yaml` gesetzt werden; sie gewinnt gegen die Vorgabe.
"""
import ipaddress
import os

STUFEN = ("alarm", "tagesmeldung", "anzeige")

STANDARD = {
    # ausdrueckliche Stufen
    "kev_ausgenutzt": "alarm",
    "system_ausfall": "alarm",
    "ssh_login_after_fail": "alarm",
    "sudo_shell": "alarm",
    "pbs_kein_lauf": "alarm",
    "pbs_groesse_sprung": "tagesmeldung",
    "ha_update_offen": "tagesmeldung",
    "outbound_volume": "tagesmeldung",
    "upload_ziel": "tagesmeldung",
    "sigma_1cc50f3f_1fc8_4acf_b2e9_6f172e1fdebd": "tagesmeldung",
    "sigma_5bb68627_3198_40ca_b458_49f973db8752": "tagesmeldung",
    "wlan_reconnect_schleife": "tagesmeldung",
    "wlan_anmelde_sturm": "tagesmeldung",
    "wlan_anschluss_eskalation": "tagesmeldung",
    "firewall_out_blocked": "tagesmeldung",
    "eigen_iot_admin_access": "tagesmeldung",
    "ha_login_fail": "tagesmeldung",
    "nxdomain_loop": "tagesmeldung",
    "known_vulnerable": "tagesmeldung",
    "ha_alarmflut": "tagesmeldung",
    # nur Anzeige
    "pbs_verwaist": "anzeige",
    "ha_entitaet_stumm": "anzeige",
    "new_asset": "anzeige",
    "beaconing": "anzeige",
    # bisheriges Verhalten (alarmrelevant: false in der Regeldatei)
    "new_internal_peer": "anzeige",
}

DATEI = os.getenv("ALARMSTUFEN_DATEI", "/app/data/alarm_stufen.yaml")


def _datei():
    try:
        with open(DATEI, encoding="utf-8") as f:
            roh = f.read()
    except Exception:
        return {}
    try:
        import yaml
        d = yaml.safe_load(roh) or {}
        return d if isinstance(d, dict) else {}
    except Exception:
        # UI-Images haben kein PyYAML; einfache key: wert-Datei selbst lesen.
        d = {}
        for zeile in roh.splitlines():
            zeile = zeile.strip()
            if not zeile or zeile.startswith("#") or ":" not in zeile:
                continue
            k, v = zeile.split(":", 1)
            k = k.strip().strip('"\'')
            v = v.split("#", 1)[0].strip().strip('"\'').lower()
            if k:
                d[k] = v
        return d


def _oeffentlich(ip):
    """RFC1918, loopback, link-local sind intern; Dokumentationsnetze gelten hier
    als extern, weil sie nicht im eigenen LAN liegen."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                 "127.0.0.0/8", "169.254.0.0/16", "fe80::/10", "fc00::/7",
                 "::1/128"):
        try:
            if a in ipaddress.ip_network(cidr):
                return False
        except Exception:
            pass
    return True


def _bedrohung(kontext):
    for k in ("bedrohungsziel", "ziel_bedrohung", "bedrohung", "threat"):
        if kontext.get(k):
            return True
    ti = kontext.get("ti") or (kontext.get("evidence") or {}).get("ti")
    if isinstance(ti, dict):
        otx = ti.get("otx") or {}
        if isinstance(otx, dict) and int(otx.get("pulses") or 0) > 0:
            return True
        vt = ti.get("virustotal") or {}
        if isinstance(vt, dict) and int(vt.get("detections") or 0) > 0:
            return True
    ziel = str(kontext.get("ziel") or kontext.get("indicator") or "").strip()
    if ziel:
        liste = os.getenv("ALARM_BEDROHUNGSLISTE", "").strip()
        if liste:
            try:
                with open(liste, encoding="utf-8") as f:
                    for zeile in f:
                        if zeile.strip() and not zeile.startswith("#") and zeile.split()[0] == ziel:
                            return True
            except Exception:
                pass
    return False


def stufe(regel, **kontext):
    """Stufe fuer eine Regel; kontext: ip/from_ip, ti/evidence, bedrohungsziel,
    level/severity, alarmrelevant (bisheriges Verhalten).

    Eine eigene Einstellung in alarm_stufen.yaml gewinnt IMMER, auch bei
    beaconing, ha_login_fail, upload_ziel und outbound_volume.
    """
    r = str(regel or "").strip()
    eigen = _datei()
    wert = str(eigen.get(r) or "").strip().lower()
    if wert in STUFEN:
        return wert
    if r in ("upload_ziel", "outbound_volume"):
        lvl = str(kontext.get("level") or kontext.get("severity") or "").lower()
        return "alarm" if lvl in ("hoch", "high") else "tagesmeldung"
    if r == "ha_login_fail":
        ip = kontext.get("ip") or kontext.get("from_ip") or kontext.get("client_ip")
        return "alarm" if _oeffentlich(ip) else "tagesmeldung"
    if r == "beaconing":
        if _bedrohung(kontext):
            return "alarm"
        lvl = str(kontext.get("level") or kontext.get("severity") or "").lower()
        return "tagesmeldung" if lvl in ("hoch", "high") else "anzeige"
    if r in STANDARD:
        return STANDARD[r]
    if kontext.get("alarmrelevant") is False:
        return "anzeige"
    return "alarm"


NEBENREGELN_OHNE_ESKALATION = {
    "schwachstellen_cve", "neuer_offener_port", "new_domain", "new_internal_peer",
}


def neu_bewerten(client):
    """Offene Alarme aus 0.11.320 mit der neuen Stufenlogik neu bewerten."""
    if client is None:
        return 0
    geaendert = 0
    try:
        r = client.search(index="ndr-alerts", body={
            "size": 1000,
            "query": {"bool": {"filter": [
                {"terms": {"status": ["open", "acknowledged"]}},
            ]}},
            "_source": ["rule", "rule_ids", "evidence", "indicator", "domain",
                        "asset_ip", "level", "severity", "alarm_stufe",
                        "alarmrelevant"],
        })
    except Exception:
        return 0
    for h in (r.get("hits", {}).get("hits") or []):
        d = h.get("_source") or {}
        rid = str(d.get("rule") or ((d.get("rule_ids") or [None])[0]) or "")
        if not rid:
            continue
        ev = d.get("evidence") if isinstance(d.get("evidence"), dict) else {}
        ziel = str(d.get("indicator") or d.get("domain") or "").strip()
        ctx = dict(ip=ziel, ziel=ziel, indicator=ziel, ti=ev.get("ti"),
                   evidence=ev, bedrohungsziel=ev.get("bedrohungsziel") or ev.get("ziel_bedrohung"),
                   level=d.get("level"), severity=d.get("severity"),
                   alarmrelevant=d.get("alarmrelevant"))
        st = stufe(rid, **ctx)
        for c in (ev.get("contributors") or []):
            if not isinstance(c, dict):
                continue
            cr = str(c.get("rule_id") or "")
            if not cr or cr in NEBENREGELN_OHNE_ESKALATION:
                continue
            cz = str(c.get("indicator") or c.get("from_ip") or ziel or "").strip()
            cctx = dict(ctx, ip=cz, ziel=cz, indicator=cz, level=c.get("level") or d.get("level"),
                        severity=c.get("severity") or d.get("severity"))
            if stufe(cr, **cctx) == "alarm":
                st = "alarm"
                break
        rel = alarmrelevant(st)
        if d.get("alarm_stufe") == st and bool(d.get("alarmrelevant")) == rel:
            continue
        try:
            client.update(index="ndr-alerts", id=h["_id"], body={"doc": {
                "alarm_stufe": st, "alarmrelevant": rel,
                "neu_bewertet_am": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            }}, refresh=True)
            geaendert += 1
        except Exception:
            pass
    return geaendert


def alarmrelevant(stufe_wert):
    return str(stufe_wert or "").strip().lower() == "alarm"


def setze(regel, stufe_wert, pfad=None):
    """Eigene Stufe schreiben (fuer Einstellungen/Tests)."""
    if stufe_wert not in STUFEN:
        raise ValueError(f"unbekannte Stufe: {stufe_wert}")
    pfad = pfad or DATEI
    try:
        import yaml
        try:
            with open(pfad, encoding="utf-8") as f:
                d = yaml.safe_load(f) or {}
            if not isinstance(d, dict):
                d = {}
        except FileNotFoundError:
            d = {}
        d[str(regel)] = stufe_wert
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        with open(pfad, "w", encoding="utf-8") as f:
            yaml.safe_dump(d, f, allow_unicode=True, sort_keys=True)
        return d
    except Exception as e:
        print(f"[alarmstufen] nicht schreibbar: {str(e)[:100]}", flush=True)
        return None
