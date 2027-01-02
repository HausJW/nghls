# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Gemeinsame Sicht auf einen Scan-Lauf.

Die Laufseite, die Lauf-Liste und die Zahlen in der Oberflaeche benutzen
dieselben Helfer.  Ein Geraet kann unter IP, MAC, Asset-Key und Altkennung
gefunden werden; die Funde eines Laufs werden ueber ALLE Kennungen
zusammengefuehrt und nur einmal gezaehlt.
"""

import ipaddress
import re
from datetime import datetime, timezone

ASSET_INDEX = "ndr-assets"
JOB_INDEX = "ndr-scan-jobs"
SCHWACH_INDEX = "ndr-schwachstellen"
STANDARDPORTS = [21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445,
                 587, 993, 995, 1433, 3306, 3389, 5000, 5001, 5432, 8006,
                 8080, 8123, 8443, 9200, 9443, 32400]
TIEFE_TEXT = {"leicht": "leicht (-sV --version-light)",
              "normal": "normal (-sV)",
              "gruendlich": "gründlich (-sV --version-all)"}
DIENST_TEXT = {
    "ssh": "SSH-Fernzugang",
    "http": "Webserver (HTTP)",
    "https": "Webserver (HTTPS)",
    "netbios-ssn": "Windows-Freigabe (Samba)",
    "microsoft-ds": "Windows-Freigabe (Samba)",
    "domain": "DNS-Server",
    "smtp": "Mailserver (SMTP)",
    "imap": "Mailserver (IMAP)",
    "pop3": "Mailserver (POP3)",
    "rdp": "Windows-Remotedesktop (RDP)",
}
# Von Synology in DSM 7 bereits behobene, alte Dienst-Luecken.  Die
# konkreten Paketfassungen stehen nicht im nmap-Banner; deshalb bewertet
# die Anzeige sie am DSM-Stand und nennt den Hinweis ausdruecklich.
# Je CVE die DSM-Fassung, in der Synology die Luecke geschlossen hat.
# Unbekannte CVEs sind ABSICHTLICH nicht in der Tabelle: sie werden als
# "nicht bewertet" gezeigt und nie pauschal als behoben erklaert.
# Zu jeder Fix-Fassung gehoert die Synology-Sicherheitsmeldung (SA-Nummer).
# Ohne belegte SA-Nummer wird der Fund "nicht bewertet" - keine Behauptung
# aus einer blossen Versionsvermutung.
SYNOLOGY_FIX_DSM = {
    "CVE-2017-7494": {"dienst": "Samba", "fix": "6.2",
                      "sa": "Synology-SA-17:18 Samba"},
    "CVE-2018-15473": {"dienst": "OpenSSH", "fix": "7.0", "sa": None},
    "CVE-2020-14145": {"dienst": "OpenSSH", "fix": "7.0", "sa": None},
    "CVE-2021-41617": {"dienst": "OpenSSH", "fix": "7.0", "sa": None},
    "CVE-2023-38408": {"dienst": "OpenSSH", "fix": "7.2", "sa": None},
    "CVE-2021-23017": {"dienst": "nginx", "fix": "7.0", "sa": None},
    "CVE-2022-41741": {"dienst": "nginx", "fix": "7.2", "sa": None},
    "CVE-2022-41742": {"dienst": "nginx", "fix": "7.2", "sa": None},
    # nginx: belegt mit Synology-SA-26:20, geschlossen erst mit
    # DSM 7.4.1-90080 Update 2.
    "CVE-2026-123007": {"dienst": "nginx",
                         "fix": "7.4.1-90080 Update 2",
                         "sa": "Synology-SA-26:20 nginx"},
}


def _quelle(h):
    """Asset-Dokument: manche Quellen legen ihre Felder unter ``doc`` ab."""
    s = dict(h.get("_source") or {})
    innen = s.get("doc")
    if isinstance(innen, dict):
        zusammen = dict(innen)
        for k, v in s.items():
            if k != "doc" and v is not None:
                zusammen[k] = v
        s = zusammen
    return s


def _als_ip(w):
    try:
        ipaddress.ip_address(str(w or "").strip())
        return True
    except ValueError:
        return False


def lade_geraete(client, ips):
    """Alle Asset-Dokumente je Ziel zusammenfuehren.

    Rueckgabe: ``(info_je_ziel, aliase_je_ziel)``.  ``info`` traegt die
    zusammengefuehrten Geraetedaten (Name, OS/DSM, Exposition usw.).
    """
    ips = [str(x).strip() for x in (ips or []) if str(x).strip()]
    info_je = {ip: {"name": ip, "ip": ip, "aliases": [ip],
                    "exposition_dienste": [], "ist_synology": False}
               for ip in ips}
    if not ips or client is None:
        return info_je, {ip: {ip} for ip in ips}
    docs = []
    try:
        body = {
            "size": 1000,
            "query": {"bool": {"should": [
                {"terms": {"ip": ips}},
                {"terms": {"asset_key": ips}},
                {"terms": {"mac": ips}},
                {"terms": {"macs": ips}},
                {"ids": {"values": ips}},
            ], "minimum_should_match": 1}},
        }
        r = client.search(index=ASSET_INDEX, body=body)
        docs = r.get("hits", {}).get("hits") or []
    except Exception:
        docs = []
    # Ziel eines Dokuments bestimmen: IP, Asset-Key, MAC oder ID.
    for h in docs:
        s = _quelle(h)
        werte = [h.get("_id"), h.get("_id"), s.get("ip"), s.get("asset_key"),
                 s.get("mac")]
        for m in (s.get("macs") or []):
            werte.append(m)
        werte = [str(x) for x in werte if x]
        ziel = None
        for ip in ips:
            if ip in werte or ("unknown-" + ip) in werte:
                ziel = ip
                break
        if ziel is None:
            # Dokument ueber die IP einem Ziel zuordnen.
            for ip in ips:
                if str(s.get("ip") or "") == ip:
                    ziel = ip
                    break
        if ziel is None:
            continue
        info = info_je[ziel]
        aliase = set(info.get("aliases") or [ziel])
        for w in werte:
            aliase.add(w)
        if _als_ip(ziel):
            aliase.add("unknown-" + ziel)
        info["aliases"] = sorted(aliase)
        # Felder zusammenfuehren, leere nicht ueberschreiben.
        for feld in ("ip", "hostname", "hostname_override", "mac", "vendor",
                     "hersteller", "manufacturer", "model", "modell",
                     "os", "role", "asset_key", "last_seen", "zuletzt_aktiv",
                     "updated_at"):
            val = s.get(feld)
            if val not in (None, "", [], {}):
                if feld == "hostname":
                    # Der Unifi-Name (z. B. "NAS") ist aussagekraeftiger als
                    # ein DNS-/AdGuard-Name desselben Geraets.
                    if (not info.get("hostname")
                            or s.get("hostname_quelle") == "unifi"
                            or s.get("mac")):
                        info["hostname"] = str(val)
                elif feld not in info or info.get(feld) in (None, ""):
                    info[feld] = val
        if isinstance(s.get("inventar"), dict):
            inv = s["inventar"]
            for feld in ("os", "hersteller", "modell", "model", "mac"):
                if inv.get(feld) and not info.get(feld):
                    info[feld] = inv[feld]
        if isinstance(s.get("synology"), dict):
            syn = s["synology"]
            info["ist_synology"] = True
            if syn.get("dsm"):
                info["dsm"] = str(syn["dsm"])
            if syn.get("modell") and not info.get("modell"):
                info["modell"] = str(syn["modell"])
        if isinstance(s.get("exposition"), dict):
            exp = s["exposition"]
            if exp.get("dienste"):
                info["exposition_dienste"] = list(exp["dienste"] or [])
        if s.get("mac"):
            info["mac"] = str(s["mac"])
        if s.get("macs") and not info.get("mac"):
            macs = s.get("macs")
            if isinstance(macs, (list, tuple)):
                info["mac"] = ", ".join(str(x) for x in macs if x)
            else:
                info["mac"] = str(macs)
        if s.get("vendor") or s.get("hersteller"):
            vendor = str(s.get("vendor") or s.get("hersteller") or "")
            if "synology" in vendor.lower():
                info["ist_synology"] = True
        if "dsm" in str(s.get("os") or "").lower():
            info["ist_synology"] = True
    # Namen: Ueberschreibung, dann der sprechende Hostname, erst dann IP.
    for ip, info in info_je.items():
        name = (info.get("hostname_override") or info.get("hostname")
                or info.get("name") or ip)
        info["name"] = str(name or ip)
        info["ip"] = str(info.get("ip") or ip)
        if not info.get("os") and info.get("dsm"):
            info["os"] = info["dsm"]
    return info_je, {ip: set((info_je.get(ip) or {}).get("aliases") or [ip])
                     for ip in ips}


def _finde_zu(ziel, aliases):
    return any(str(ziel) == str(a) for a in (aliases or []))


def dienste_fuer(j, aliases):
    """Offene Dienste aus ``ergebnisse`` ueber alle Kennungen."""
    ergebnisse = j.get("ergebnisse") or {}
    aus = []
    gesehen = set()
    for k, liste in ergebnisse.items():
        if not _finde_zu(k, aliases) and str(k) != str(aliases[0] if aliases else ""):
            # Ein Lauf kann die Dienste unter einer anderen Kennung ablegen.
            if not any(str(k) == str(a) for a in (aliases or [])):
                continue
        for d in (liste or []):
            if str(d.get("state") or "open").lower() != "open":
                continue
            schluessel = (int(d.get("port") or 0), str(d.get("protocol") or "tcp"))
            if schluessel in gesehen:
                continue
            gesehen.add(schluessel)
            aus.append(dict(d))
    aus.sort(key=lambda d: (int(d.get("port") or 0),
                            str(d.get("protocol") or "tcp")))
    return aus


def _fund_schluessel(f):
    return (str(f.get("cve") or ""), int(f.get("port") or 0),
            str(f.get("dienst") or ""), str(f.get("produkt") or ""),
            str(f.get("version") or ""))


def funde_fuer(j, aliases):
    """Alle Funde eines Ziels ueber IP, MAC und Asset-Key zusammenfuehren."""
    if "funde" not in (j or {}):
        return None
    tabelle = j.get("funde") or {}
    if not isinstance(tabelle, dict):
        return []
    aus = []
    gesehen = set()
    for k, liste in tabelle.items():
        if not any(str(k) == str(a) for a in (aliases or [])):
            continue
        for f in (liste or []):
            if not isinstance(f, dict):
                continue
            schluessel = _fund_schluessel(f)
            if schluessel in gesehen:
                continue
            gesehen.add(schluessel)
            aus.append(dict(f))
    aus.sort(key=lambda f: (int(f.get("port") or 0), str(f.get("cve") or "")))
    return aus


def zaehle_funde(funde):
    """Die EINE Zaehlung fuer Liste, Laufseite und Geraeteseite."""
    liste = [f for f in (funde or []) if isinstance(f, dict)]
    cves = {str(f.get("cve")) for f in liste if f.get("cve")}
    return {"befunde": len(liste), "luecken": len(liste),
            "cves": len(cves),
            "kev": sum(1 for f in liste if f.get("kev") is True)}


def dienst_klartext(d):
    """Dienst in Klartext; unbekannte Dienste nie als ``Dienst - 2-4``."""
    name = str(d.get("name") or d.get("service") or "").strip().lower()
    product = str(d.get("product") or "").strip()
    port = int(d.get("port") or 0)
    methode = str(d.get("method") or "").strip().lower()
    if methode == "table":
        return "unbekannt (geraten)"
    if not name or name in ("unknown", "tcpwrapped", "-", "unbekannt"):
        return f"unbekannter Dienst auf Port {port}"
    if name in ("http", "https") and product:
        if "nginx" in product.lower():
            return "Webserver (nginx)"
        return f"Webserver ({product})"
    if name in ("http", "https") and d.get("tunnel") == "ssl":
        return "Webserver (HTTPS)"
    if name in DIENST_TEXT:
        return DIENST_TEXT[name]
    return f"unbekannter Dienst auf Port {port}"


def version_text(d):
    version = str(d.get("version") or "").strip()
    product = str(d.get("product") or "").strip()
    if not version:
        return "genaue Version unbekannt" if product else "-"
    if re.fullmatch(r"\d+(?:\.\d+)?", version):
        return f"{version}, genaue Version unbekannt"
    return version


def dsm_version(dsm):
    """DSM-Fassung als vergleichbares Tupel, z. B. 7.4.1-90080 Update 2."""
    s = str(dsm or "")
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:-(\d+))?(?:\s*Update\s*(\d+))?",
                  s, re.IGNORECASE)
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())


def dsm_aktuell(dsm, fix=None):
    """Vergleicht die DSM-Fassung mit der Fix-Fassung (nicht pauschal 7.0)."""
    ist = dsm_version(dsm)
    if not ist:
        return False
    if fix:
        soll = dsm_version(fix)
        return bool(soll and ist >= soll)
    # Ohne CVE-Bezug nur die frueher pauschale Mindestpruefung; die
    # Synology-Bewertung nutzt IMMER die CVE-Fix-Fassung.
    return ist >= (7, 0)


def synology_bewertung(info, d, f):
    """Bewertung eines Dienst-Funds am NAS gegen die DSM-Fix-Fassung."""
    if not (info or {}).get("ist_synology"):
        return None
    dsm = str((info or {}).get("dsm") or (info or {}).get("os") or "")
    if not dsm:
        return None
    cve = str((f or {}).get("cve") or "").upper()
    produkt = " ".join(str(x or "") for x in
                         ((d or {}).get("product"), (d or {}).get("name"),
                          (f or {}).get("produkt"))).lower()
    dienst = ""
    for n in ("samba", "smbd", "openssh", "ssh", "nginx"):
        if n in produkt:
            dienst = n
            break
    eintrag = SYNOLOGY_FIX_DSM.get(cve)
    if eintrag is None or not eintrag.get("sa"):
        # Ohne belegte Synology-Meldung (SA-Nummer) nicht raten.
        return {
            "vermutlich_nicht_zutreffend": False,
            "status": "nicht bewertet",
            "sa": eintrag.get("sa") if eintrag else None,
            "grund": "keine belegte Synology-Meldung (SA-Nummer) bekannt",
            "was_tun": "nicht bewertet",
            "hinweis": (f"Synology-Hinweis zu {cve or 'diesem Fund'} fehlt; "
                        f"Bewertung offen."),
        }
    fix = eintrag["fix"]
    if dsm_aktuell(dsm, fix):
        return {
            "vermutlich_nicht_zutreffend": True,
            "status": "behoben",
            "sa": eintrag.get("sa"),
            "grund": "DSM ist aktuell",
            "was_tun": "durch DSM-Update behoben",
            "hinweis": (f"Synology-Hinweis {eintrag.get('sa')}: "
                        f"{eintrag['dienst']} {cve} ist ab DSM {fix} "
                        f"geschlossen; installiert ist {dsm}."),
        }
    return {
        "vermutlich_nicht_zutreffend": False,
        "status": "offen",
        "sa": eintrag.get("sa"),
        "grund": f"DSM {dsm} ist aelter als Fix {fix}",
        "was_tun": f"DSM auf {fix} aktualisieren ({eintrag.get('sa')})",
        "hinweis": (f"Synology-Hinweis {eintrag.get('sa')}: "
                    f"{eintrag['dienst']} {cve} erst ab DSM {fix} behoben; "
                    f"installiert ist {dsm}."),
    }


def _parse_zeit(w):
    if not w:
        return None
    try:
        return datetime.fromisoformat(str(w).replace("Z", "+00:00"))
    except Exception:
        return None


def dauer_s(j):
    if j.get("dauer_s") is not None:
        try:
            return max(0, int(float(j.get("dauer_s"))))
        except Exception:
            pass
    a = _parse_zeit(j.get("gestartet") or j.get("zeitpunkt"))
    b = _parse_zeit(j.get("beendet"))
    if a and b:
        return max(0, int(round((b - a).total_seconds())))
    return None


def dauer_text(j):
    s = dauer_s(j)
    if s is None:
        return "-"
    if s < 60:
        return f"{s} s"
    m, r = divmod(s, 60)
    return f"{m} min {r} s"


def _vorherige_laeufe(client, j, aliases, limit=20):
    if client is None:
        return []
    ziele = [str(x) for x in (j.get("ziele") or [])]
    alle = set(aliases or [])
    for z in ziele:
        alle.add(z)
    try:
        body = {
            "size": limit,
            "sort": [{"zeitpunkt": "desc"}],
            "query": {"bool": {"filter": [
                {"terms": {"status": ["fertig", "ok"]}},
            ]}},
            "_source": ["job_id", "zeitpunkt", "status", "ziele", "ergebnisse"],
        }
        if ziele:
            body["query"]["bool"]["filter"].append(
                {"terms": {"ziele": ziele}})
        r = client.search(index=JOB_INDEX, body=body)
        hits = r.get("hits", {}).get("hits") or []
    except Exception:
        # Aeltere Indizes haben andere Mapping-Typen: ohne Filter suchen.
        try:
            r = client.search(index=JOB_INDEX, body={
                "size": 100, "sort": [{"zeitpunkt": "desc"}],
                "query": {"terms": {"status": ["fertig", "ok"]}},
                "_source": ["job_id", "zeitpunkt", "status", "ziele",
                            "ergebnisse"]})
            hits = r.get("hits", {}).get("hits") or []
        except Exception:
            hits = []
    aktuell = str(j.get("job_id") or "")
    jetzt = _parse_zeit(j.get("zeitpunkt"))
    aus = []
    for h in hits:
        s = h.get("_source") or {}
        jid = str(s.get("job_id") or h.get("_id") or "")
        if jid == aktuell:
            continue
        zt = _parse_zeit(s.get("zeitpunkt"))
        if jetzt and zt and zt >= jetzt:
            continue
        schluessel = set(str(x) for x in (s.get("ziele") or []))
        schluessel |= set(str(x) for x in (s.get("ergebnisse") or {}).keys())
        if schluessel and not (schluessel & alle):
            continue
        aus.append(s)
        if len(aus) >= 5:
            break
    return aus


def offene_ports_aus_lauf(s, aliases):
    ergebnisse = s.get("ergebnisse") or {}
    ports = {}
    for k, liste in ergebnisse.items():
        if not any(str(k) == str(a) for a in (aliases or [])):
            # Ein frueherer Lauf kann unter der IP liegen, waehrend das
            # Geraet heute unter der MAC gefunden wird. Nur bei genau
            # einem Ziel im Lauf duerfen wir dessen Dienste nehmen.
            if len(ergebnisse) != 1 and not (str(k) in (s.get("ziele") or [])):
                # Pruefung ueber die Ziele des alten Laufs.
                if not (set(str(x) for x in (s.get("ziele") or [])) & set(
                        str(a) for a in (aliases or []))):
                    continue
        for d in (liste or []):
            if str(d.get("state") or "open").lower() != "open":
                continue
            p = d.get("port")
            if p is None:
                continue
            key = (int(p), str(d.get("protocol") or "tcp"))
            ports[key] = (int(p), str(d.get("protocol") or "tcp"))
    return ports


def vergleich_und_frueher(client, j, aliases, aktuelle_dienste):
    """Vergleich mit dem letzten vollstaendigen Scan."""
    vorige = _vorherige_laeufe(client, j, aliases)
    aktuell = {}
    for d in (aktuelle_dienste or []):
        p = d.get("port")
        if p is None:
            continue
        aktuelle_dienste_key = (int(p), str(d.get("protocol") or "tcp"))
        aktuell[aktuelle_dienste_key] = aktuelle_dienste_key
    if not vorige:
        return ({"vorhanden": False, "neu": [], "geschlossen": [],
                 "unveraendert": [], "zeitpunkt": ""}, [])
    vor = vorige[0]
    alt = offene_ports_aus_lauf(vor, aliases)
    neu = sorted(k for k in aktuell if k not in alt)
    geschlossen = sorted(k for k in alt if k not in aktuell)
    gleich = sorted(k for k in aktuell if k in alt)
    def labels(keys):
        return [f"{p}/{proto}" for p, proto in keys]
    zt = _parse_zeit(vor.get("zeitpunkt"))
    vtext = (zt.strftime("%d.%m.%Y %H:%M") if zt else str(vor.get("zeitpunkt") or ""))
    vergleich = {"vorhanden": True, "zeitpunkt": vtext,
                 "neu": labels(neu), "geschlossen": labels(geschlossen),
                 "unveraendert": labels(gleich)}
    # Frueher offene Ports, die diesmal gar nicht geprueft wurden.
    geprueft = set(int(p) for p in (j.get("ports") or [])
                   if str(p).isdigit())
    geprueft |= set(int(p) for p in (j.get("udp_ports") or [])
                    if str(p).isdigit())
    frueher = []
    for p, proto in sorted(alt):
        if p not in geprueft:
            frueher.append({"port": p, "proto": proto,
                            "text": f"{p}: zuletzt offen am {vtext}, "
                                    f"diesmal nicht geprüft"})
    return vergleich, frueher


def umfang(j, frueher=None):
    tcp = [int(p) for p in (j.get("ports") or []) if str(p).isdigit()]
    udp = [int(p) for p in (j.get("udp_ports") or []) if str(p).isdigit()]
    if len(tcp) >= 65535:
        tcp_text = "alle 65535 TCP-Ports"
        offen_tcp = 0
    else:
        tcp_text = ", ".join(str(p) for p in tcp) or "-"
        offen_tcp = max(0, 65535 - len(tcp))
    nicht = []
    if not udp:
        nicht.append("UDP-Ports wurde nicht geprüft.")
    else:
        nicht.append("UDP-Ports: " + ", ".join(str(p) for p in udp))
    if offen_tcp:
        nicht.append(f"{offen_tcp} TCP-Ports lagen ausserhalb der Auswahl und wurden nicht geprüft.")
    tiefe = str(j.get("tiefe") or "normal")
    if tiefe != "gruendlich":
        nicht.append("Keine OS-Erkennung.")
    return {
        "tcp_text": tcp_text,
        "tcp_anzahl": len(tcp),
        "udp_text": (", ".join(str(p) for p in udp) if udp else "nicht geprüft"),
        "udp_anzahl": len(udp),
        "tiefe": tiefe,
        "tiefe_text": TIEFE_TEXT.get(tiefe, tiefe),
        "dauer_s": dauer_s(j),
        "dauer_text": dauer_text(j),
        "nicht_geprueft": nicht,
        "frueher_offen": list(frueher or []),
    }


def ergebnis_satz(name, zahl, info=None, auffaellig=False, hinweis=""):
    info = info or {}
    name = name or "Gerät"
    dienste = int(zahl.get("dienste") or 0)
    funde = int(zahl.get("befunde") or 0)
    kev = int(zahl.get("kev") or 0)
    if auffaellig:
        return (f"{name}: {dienste} Dienste erreichbar, Status auffällig"
                + (f" ({hinweis})" if hinweis else "") + ".")
    dringend = bool(kev) and not bool(zahl.get("vermutlich_nicht_zutreffend"))
    teil = "etwas Dringendes" if dringend else "nichts Dringendes"
    if not funde:
        return f"{name}: {dienste} Dienste erreichbar, {teil}."
    luecken = f"{funde} mögliche Lücke" if funde == 1 else f"{funde} mögliche Lücken"
    zusatz = ""
    if zahl.get("vermutlich_nicht_zutreffend"):
        grund = info.get("dsm") or "DSM ist aktuell"
        if str(grund).lower().startswith("dsm"):
            grund = "DSM ist aktuell"
        zusatz = f", vermutlich nicht zutreffend ({grund})"
    return f"{name}: {dienste} Dienste erreichbar, {teil}. {luecken}{zusatz}."
