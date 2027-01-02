""" Punkt 3: Reste im Bestand mit Beleg.


DREI FUNDE, alle am 22.11. nachgeprueft:

1. migr-test-a (192.0.2.10, role=workstation)
   Ein Testgeraet aus einer Migration. 192.0.2.0/24 ist kein Netz, das
   wir betreiben - geprueft gegen die UniFi-Netzliste.

2. 203.0.113.199
   Das ist die EIGENE WAN-Adresse, per api.ipify.org vom Host aus
   bestaetigt. Sie steht als Geraet mit role=unknown im Bestand, weil
   UniFi sie als Client meldet. Kein Geraet, sondern unser Anschluss.

3. 14 Geraete ohne IP
   Die Fritzbox liefert sie ohne Adresse (11 Stueck von 15), drei kommen
   aus anderen Quellen. Sie sind nicht falsch - nur anders. Sie bekommen
   `ohne_ip: true`, damit sie nicht unter den normalen Geraeten stehen.

REGEL: Wenn die Altbestaende noch zutreffen, muessen sie

dort stehen; sind sie gepatcht, muessen sie raus. Also: nicht pauschal
loeschen, sondern erst pruefen.

NICHTS WIRD GELOESCHT ohne `loeschen=True`. Vorgabe ist der Trockenlauf.
"""
import json


def _client():
    from opensearchpy import OpenSearch
    return OpenSearch(["http://opensearch:9200"], timeout=60)


def finde_wan(client, externe_ip, index="ndr-assets"):
    """Das Asset mit der eigenen WAN-Adresse. None, wenn keins."""
    if not externe_ip:
        return None
    try:
        r = client.search(index=index, size=1,
                          body={"query": {"term": {"ip": externe_ip}}})
        hits = r.get("hits", {}).get("hits", [])
        if hits:
            return hits[0]["_id"]
    except Exception as e:
        print(f"[t124] WAN-Suche: {str(e)[:70]}", flush=True)
    return None


def teste_geraete(client, netze, index="ndr-assets"):
    """Assets in einem Netz, das wir nicht betreiben.

    `netze` ist die Liste der eigenen Netze (CIDR). Was nicht in einem
    davon liegt UND keine oeffentliche Adresse ist, gilt als Testrest.
    """
    import ipaddress
    aus = []
    try:
        r = client.search(index=index, size=500,
                          body={"query": {"exists": {"field": "ip"}},
                                "_source": ["ip", "hostname", "role"]})
    except Exception as e:
        print(f"[t124] Geraetesuche: {str(e)[:70]}", flush=True)
        return aus
    eigene = []
    for n in (netze or []):
        try:
            eigene.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        ip = str(s.get("ip") or "")
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_private and not any(a in n for n in eigene):
            aus.append((h["_id"], ip, s.get("hostname"), s.get("role")))
    return aus


def kennzeichne_wan(client, doc_id, externe_ip, index="ndr-assets",
                    tun=False):
    """Die WAN-Adresse ist kein Geraet. Also: Rolle 'internet', kein Alarm.

    -Text: "die WAN-Adresse als 'Internet' kennzeichnen statt als

    Geraet". Also NICHT loeschen - die Adresse ist eine Tatsache, die
    spaeter nuetzlich ist (siehe Bericht).

    Frueher nahm diese Funktion `loeschen` entgegen und entfernte das
    Dokument, wenn der Aufrufer "echt ausfuehren" meinte. Ein Parameter mit
    zwei Bedeutungen war der Fehler. Jetzt: `tun` = schreiben.
    """
    if not doc_id:
        return False
    if not tun:
        return "waere_gekennzeichnet"
    try:
        client.update(index=index, id=doc_id, body={"doc": {
            "role": "internet",
            "internet": True,
            "hinweis": "eigene WAN-Adresse, kein Geraet im LAN",
            "ip": externe_ip,
        }})
        return "gekennzeichnet"
    except Exception as e:
        print(f"[t124] kennzeichnen {doc_id}: {str(e)[:70]}", flush=True)
        return False


def entferne_testgeraet(client, doc_id, index="ndr-assets", tun=False):
    """Ein Testgeraet archivieren, nicht loeschen. Handgepflegtes bleibt."""
    if not doc_id:
        return False
    if not tun:
        return "waere_archiviert"
    try:
        r = client.get(index=index, id=doc_id)
        if manuell_gepflegt((r or {}).get("_source") or {}):
            return "geschuetzt"
    except Exception:
        pass
    from datetime import datetime, timezone
    try:
        client.update(index=index, id=doc_id, body={"doc": {
            "archiviert": True,
            "archiviert_am": datetime.now(timezone.utc).isoformat(),
            "archiviert_von": "aufraeumen",
            "archivier_grund": "fremdes_netz"}})
        return "archiviert"
    except Exception as e:
        print(f"[t124] archivieren {doc_id}: {str(e)[:70]}", flush=True)
        return False


def ohne_ip_markieren(client, index="ndr-assets", tun=False):
    """Geraete ohne Adresse bekommen `ohne_ip: true`.

    Sie sind nicht falsch - die Fritzbox kennt ihre Adresse nicht. Aber sie
    sollen nicht als vollwertige Geraete in einer Liste stehen.
    """
    if not tun:
        return 0
    z = 0
    try:
        r = client.search(index=index, size=500,
                          body={"query": {"bool": {"must_not": [
                              {"exists": {"field": "ip"}}]}},
                              "_source": False})
        ids = [h["_id"] for h in r.get("hits", {}).get("hits", [])]
    except Exception as e:
        print(f"[t124] ohne-ip: {str(e)[:70]}", flush=True)
        return 0
    for i in ids:
        try:
            client.update(index=index, id=i,
                          body={"doc": {"ohne_ip": True}})
            z += 1
        except Exception as e:
            print(f"[t124] {i}: {str(e)[:60]}", flush=True)
    return z


# ---------------------------------------------------------------------------
# 0.11.309 Punkt 2: Aufraeumen des Bestands (Trockenlauf-Bericht).
# Nichts wird geloescht; Handgepflegtes (Name/Rolle/Notiz) bleibt stehen.

PLATZHALTER = {"0.0.0.0", "::", "0:0:0:0:0:0:0:0", "255.255.255.255",
               "any", "unknown", "-"}


def ist_platzhalter(wert):
    s = str(wert or "").strip().lower()
    if not s:
        return False
    if s in PLATZHALTER:
        return True
    try:
        import ipaddress
        a = ipaddress.ip_address(s)
        if a.is_unspecified:
            return True
        if a.version == 4 and str(a) == "255.255.255.255":
            return True
        if a.version == 6 and a.ipv4_mapped is not None:
            return bool(a.ipv4_mapped.is_unspecified)
        if a.version == 6 and a.packed == b"\xff" * 16:
            return True
    except Exception:
        pass
    return False


def ist_zufaellige_mac(mac):
    """Zweites Zeichen 2, 6, a oder e = lokal verwaltet/zufaellig."""
    s = str(mac or "").strip().lower()
    if not s:
        return False
    teile = s.replace("-", ":").split(":")
    erstes = teile[0] if teile else s[:2]
    return len(erstes) == 2 and erstes[0] in "0123456789abcdef" and erstes[1] in "26ae"


def manuell_gepflegt(doc):
    d = doc or {}
    for f in ("hostname_override", "role_override", "notiz", "note",
              "beschreibung", "kommentar", "manual", "von_hand"):
        v = d.get(f)
        if v not in (None, "", [], {}, False):
            return True
    return False


def ist_vm_oder_container(doc):
    d = doc or {}
    typ = str(d.get("geraetetyp") or d.get("type") or "").lower()
    if typ in ("lxc", "qemu", "vm", "container", "docker"):
        return True
    if d.get("vmid") or d.get("proxmox_vmid"):
        return True
    quellen = d.get("sources") or []
    if isinstance(quellen, str):
        quellen = [quellen]
    if any(str(q).lower() in ("proxmox", "docker") for q in quellen):
        return True
    q = d.get("quellen")
    if isinstance(q, dict) and (q.get("proxmox") or q.get("docker")):
        return True
    return False


def eigene_netze(cidrs):
    import ipaddress
    aus = []
    for c in (cidrs or []):
        for teil in str(c or "").split(","):
            teil = teil.strip()
            if not teil:
                continue
            try:
                aus.append(ipaddress.ip_network(teil, strict=False))
            except ValueError:
                continue
    return aus


def _privat_ausserhalb(ip, netze):
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    if not a.is_private:
        return False
    if not netze:
        return False
    return not any(a in n for n in netze)


def _quelle(doc):
    d = doc or {}
    q = d.get("sources")
    if isinstance(q, (list, tuple)):
        return ",".join(str(x) for x in q if x)
    if q:
        return str(q)
    if d.get("quelle"):
        return str(d.get("quelle"))
    quellen = d.get("quellen")
    if isinstance(quellen, dict):
        return ",".join(str(k) for k, v in quellen.items() if v)
    return ""


def _zuletzt(doc, jetzt):
    from datetime import datetime, timezone
    d = doc or {}
    pz = d.get("praesenz") or {}
    for w in (d.get("last_seen"), d.get("zuletzt_aktiv"),
              pz.get("last_seen"), pz.get("zuletzt"),
              d.get("last_seen_iso")):
        if w in (None, "", 0):
            continue
        try:
            if isinstance(w, (int, float)):
                return datetime.fromtimestamp(float(w), timezone.utc)
            t = datetime.fromisoformat(str(w).replace("Z", "+00:00"))
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
            return t
        except Exception:
            continue
    return None


def _id(doc, i=0):
    if isinstance(doc, dict) and "_id" in doc:
        return str(doc.get("_id"))
    return str((doc or {}).get("asset_key") or i)


def pruefe_bestand(docs, cidrs=None, jetzt=None, hand_ids=None):
    """Trockenlauf: was wuerde aus welchem Grund archiviert/gekennzeichnet."""
    from datetime import datetime, timezone, timedelta
    jetzt = jetzt or datetime.now(timezone.utc)
    if isinstance(jetzt, str):
        try:
            jetzt = datetime.fromisoformat(jetzt.replace("Z", "+00:00"))
        except Exception:
            jetzt = datetime.now(timezone.utc)
    netze = eigene_netze(cidrs)
    hand = {str(x) for x in (hand_ids or set())}
    archivieren = []
    kennzeichnen = []
    verbleibend = []
    gruende = {"platzhalter": {"gefunden": 0, "archiviert": 0},
               "fremdes_netz": {"gefunden": 0, "archiviert": 0},
               "zufaellige_mac": {"gefunden": 0, "archiviert": 0}}
    for i, h in enumerate(docs or []):
        s = (h.get("_source") if isinstance(h, dict) and "_source" in h else h) or {}
        key = _id(h, i) if isinstance(h, dict) and "_source" in h else str(s.get("asset_key") or i)
        if s.get("archiviert"):
            continue
        ip = str(s.get("ip") or "").strip()
        mac = str(s.get("mac") or "").strip()
        grund = ""
        if ist_platzhalter(ip) or ist_platzhalter(s.get("asset_key")):
            grund = "platzhalter"
        elif _privat_ausserhalb(ip, netze):
            hat_id = (mac or s.get("macs") or s.get("uuid") or s.get("uuid_liste")
                      or s.get("agent") or
                      (isinstance(s.get("quellen"), dict) and s.get("quellen")) or
                      "agent" in (s.get("sources") or []))
            if not hat_id:
                grund = "fremdes_netz"
        if not grund and ist_zufaellige_mac(mac):
            if not ist_vm_oder_container(s):
                z = _zuletzt(s, jetzt)
                if z is not None and (jetzt - z) > timedelta(days=14):
                    grund = "zufaellige_mac"
                if not s.get("mac_randomisiert"):
                    kennzeichnen.append({"id": key, "mac_randomisiert": True})
        eintrag = {"id": key, "name": s.get("hostname_override") or s.get("hostname") or "",
                   "ip": ip, "mac": mac, "quelle": _quelle(s)}
        if grund:
            gruende[grund]["gefunden"] += 1
            if hand and str(key) in hand or manuell_gepflegt(s):
                eintrag["grund"] = "manuell gepflegt"
                verbleibend.append(eintrag)
                continue
            eintrag["grund"] = grund
            archivieren.append(eintrag)
            gruende[grund]["archiviert"] += 1
        else:
            verbleibend.append(eintrag)
    for g in gruende.values():
        g["vorher"] = g["gefunden"]
        g["nachher"] = g["gefunden"] - g["archiviert"]
    return {"gesamt_vorher": len(docs or []),
            "gesamt_nachher": len(docs or []) - len(archivieren),
            "vorher": {k: v["vorher"] for k, v in gruende.items()},
            "nachher": {k: v["nachher"] for k, v in gruende.items()},
            "gruende": gruende, "archivieren": archivieren,
            "kennzeichnen": kennzeichnen, "verbleibend": verbleibend}


def bericht_text(report):
    z = ["=== Aufraeumen Trockenlauf ===",
         "Assets vorher: %d, nachher: %d" % (report.get("gesamt_vorher", 0),
                                             report.get("gesamt_nachher", 0))]
    for g, w in (report.get("gruende") or {}).items():
        z.append("%s: vorher %d, nachher %d (archivieren %d)"
                 % (g, w.get("vorher", 0), w.get("nachher", 0),
                    w.get("archiviert", 0)))
    z.append("Archivieren (Name, IP, MAC, Quelle, Grund):")
    for x in report.get("archivieren") or []:
        z.append("  %s | %s | %s | %s | %s" % (x.get("name") or "-",
                                              x.get("ip") or "-",
                                              x.get("mac") or "-",
                                              x.get("quelle") or "-",
                                              x.get("grund") or "-"))
    z.append("Verbleibende Geraete (Name, IP, MAC, Quelle):")
    for x in report.get("verbleibend") or []:
        z.append("  %s | %s | %s | %s" % (x.get("name") or "-",
                                         x.get("ip") or "-",
                                         x.get("mac") or "-",
                                         x.get("quelle") or "-"))
    return "\n".join(z)


def aufraeumen(client, cidrs=None, index="ndr-assets", tun=False, jetzt=None,
               hand_ids=None):
    """Bestand lesen, Trockenlauf-Bericht bauen und auf Wunsch archivieren.

    Liefert den Bericht. Bei Lesefehler: {"fehler": ...}, nichts geschrieben.
    Es wird nie geloescht, nur archiviert; Handgepflegtes bleibt.
    """
    docs = []
    offset = 0
    size = 2000
    if client is None:
        return {"fehler": "kein Client"}
    while True:
        try:
            r = client.search(index=index, body={
                "size": size, "from": offset, "query": {"match_all": {}},
                "_source": ["asset_key", "ip", "ip_alt", "ips", "mac", "macs",
                            "uuid", "uuid_liste", "vmid", "proxmox_vmid",
                            "agent", "quellen", "sources", "geraetetyp",
                            "hostname", "hostname_override", "role",
                            "role_override", "notiz", "note", "beschreibung",
                            "kommentar", "manual", "von_hand", "archiviert",
                            "archiviert_von", "zusammengefuehrt_in",
                            "praesenz", "last_seen", "zuletzt_aktiv",
                            "mac_randomisiert"]})
        except Exception as e:
            print("[aufraeumen] Bestand nicht lesbar: %s - Lauf abgebrochen"
                  % str(e)[:100], flush=True)
            return {"fehler": "Bestand nicht lesbar"}
        try:
            hits = r.get("hits", {}).get("hits", []) or []
        except Exception:
            return {"fehler": "Bestand nicht lesbar"}
        docs.extend(h for h in hits if isinstance(h, dict))
        if len(hits) < size:
            break
        offset += size
        if offset > 200000:
            break
    report = pruefe_bestand(docs, cidrs, jetzt=jetzt, hand_ids=hand_ids)
    print(bericht_text(report), flush=True)
    if tun:
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        for x in report.get("kennzeichnen") or []:
            try:
                client.update(index=index, id=x["id"],
                              body={"doc": {"mac_randomisiert": True}},
                              refresh=False)
            except Exception as e:
                print("[aufraeumen] kennzeichnen %s: %s"
                      % (x.get("id"), str(e)[:70]), flush=True)
        for x in report.get("archivieren") or []:
            try:
                client.update(index=index, id=x["id"], body={"doc": {
                    "archiviert": True, "archiviert_am": now,
                    "archiviert_von": "aufraeumen",
                    "archivier_grund": x.get("grund")}}, refresh=False)
            except Exception as e:
                print("[aufraeumen] archivieren %s: %s"
                      % (x.get("id"), str(e)[:70]), flush=True)
    return report


# ---------------------------------------------------------------------------
# 0.11.309 Punkt 7: Trockenlauf-Bericht als Datei und fuer die Oberflaeche.
# Kategorien A-F; zusammenfuehren erst nach Freigabe (tun=False).

def _huelle(s):
    return isinstance(s, dict) and isinstance(s.get("doc"), dict)


def _inner(s):
    if not _huelle(s):
        return s or {}
    # Felder auf oberster Ebene sind neuer als der alte doc-Stand und
    # gewinnen gegen "doc".
    innen = dict((s or {}).get("doc") or {})
    for k, v in (s or {}).items():
        if k != "doc" and not str(k).startswith("_"):
            innen[k] = v
    return innen


def _kurz(s, key):
    t = _inner(s)
    return {"id": str(key), "name": t.get("hostname_override") or t.get("hostname") or "",
            "ip": str(t.get("ip") or ""), "mac": str(t.get("mac") or ""),
            "quelle": _quelle(t)}


def _doc_macs(s):
    aus = set()
    for f in ("mac", "macs", "macs_kw"):
        w = (s or {}).get(f)
        if isinstance(w, str):
            if w.strip():
                aus.add(w.strip().lower())
        elif isinstance(w, (list, tuple, set)):
            aus |= {str(x).strip().lower() for x in w if str(x or "").strip()}
    return aus


def _doc_uuids(s):
    aus = set()
    for f in ("uuid", "uuid_liste", "uuid_kw"):
        w = (s or {}).get(f)
        if isinstance(w, str):
            if w.strip():
                aus.add(w.strip().lower())
        elif isinstance(w, (list, tuple, set)):
            aus |= {str(x).strip().lower() for x in w if str(x or "").strip()}
    return aus


def _ist_ip(w):
    import ipaddress
    try:
        ipaddress.ip_address(str(w).strip())
        return True
    except ValueError:
        return False


def _aktives_ziel(key, docs, seen=None):
    """Archivierte Eintraege sind kein Ziel, ausser zusammengefuehrt_in zeigt weiter."""
    seen = set(seen or ())
    k = str(key or "")
    while k and k not in seen:
        seen.add(k)
        s = (docs or {}).get(k)
        if not s:
            return None
        if s.get("archiviert"):
            t = str(s.get("zusammengefuehrt_in") or "").strip()
            if t and t in (docs or {}) and t != k:
                k = t
                continue
            return None
        return k
    return None


def _ziel_konflikt(huelle, ziel):
    """Huelle hat eine eigene, andere MAC/UUID als das Ziel."""
    hm, zm = _doc_macs(huelle), _doc_macs(ziel)
    if hm and zm and not (hm & zm):
        return True
    hu, zu = _doc_uuids(huelle), _doc_uuids(ziel)
    if hu and zu and not (hu & zu):
        return True
    return False


def _finde_ziel(inner, docs):
    # Zuerst MAC/UUID, dann erst IP.
    for w in sorted(_doc_macs(inner)):
        for key, s in (docs or {}).items():
            if w in _doc_macs(s):
                z = _aktives_ziel(key, docs)
                if z:
                    return z
    for w in sorted(_doc_uuids(inner)):
        for key, s in (docs or {}).items():
            if w in _doc_uuids(s):
                z = _aktives_ziel(key, docs)
                if z:
                    return z
    ip = str(inner.get("ip") or "").strip()
    if not ip and _ist_ip(inner.get("asset_key")):
        ip = str(inner.get("asset_key")).strip()
    if ip:
        for key, s in (docs or {}).items():
            if str(s.get("ip") or "").strip() == ip:
                z = _aktives_ziel(key, docs)
                if z:
                    return z
    ak = str(inner.get("asset_key") or "").strip()
    if ak:
        z = _aktives_ziel(ak, docs)
        if z:
            return z
    return None


def ist_geloeschter_proxmox_gast(s, proxmox_aktiv=None):
    s = s or {}
    if s.get("proxmox_gast_geloescht") or s.get("proxmox_aktiv") is False:
        return True
    q = s.get("quellen") if isinstance(s.get("quellen"), dict) else {}
    src = set(s.get("sources") or []) | {k for k, v in q.items() if v}
    ist_px = ("proxmox" in src or bool(s.get("vmid") or s.get("proxmox_vmid")))
    if not ist_px:
        return False
    if not proxmox_aktiv:
        # Leere, fehlende oder unvollstaendige Liste: keinen Gast als
        # geloescht werten.
        return False
    aktiv = {str(x).lower() for x in proxmox_aktiv}
    kenn = {str(s.get("vmid") or s.get("proxmox_vmid") or "").lower()}
    kenn |= _doc_macs(s)
    kenn.discard("")
    return not bool(kenn & aktiv)


_STANDARD_NETZE = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}


def _unifi_cidrs(netze):
    """Netzangaben als ipaddress-Objekte; akzeptiert auch {ip_subnet: ...}."""
    import ipaddress
    aus = []
    if isinstance(netze, dict):
        netze = (netze.get("data") or list(netze.values()))
    if isinstance(netze, str):
        netze = [netze]
    for n in (netze or []):
        if isinstance(n, str):
            kandidaten = [n]
        elif isinstance(n, dict):
            kandidaten = [n.get("ip_subnet"), n.get("subnet"),
                          n.get("ipSubnet")]
        else:
            continue
        for c in kandidaten:
            if not c:
                continue
            try:
                aus.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except ValueError:
                continue
    return aus


def _internal_prefix_cidrs(prefixes):
    """INTERNAL_PREFIXES: "10.0." -> 10.0.0.0/16, CIDRs bleiben CIDRs."""
    import ipaddress
    aus = []
    if isinstance(prefixes, str):
        teile = prefixes.split(",")
    elif isinstance(prefixes, (list, tuple, set)):
        teile = list(prefixes)
    else:
        teile = []
    for roh in teile:
        p = str(roh or "").strip()
        if not p:
            continue
        try:
            if "/" in p:
                aus.append(ipaddress.ip_network(p, strict=False))
                continue
            if p.endswith("."):
                p = p[:-1]
            teile_ip = p.split(".")
            if not all(x.isdigit() and 0 <= int(x) <= 255 for x in teile_ip):
                continue
            if len(teile_ip) > 4:
                continue
            ip = ".".join(teile_ip + ["0"] * (4 - len(teile_ip)))
            aus.append(ipaddress.ip_network(
                f"{ip}/{len(teile_ip) * 8}", strict=False))
        except ValueError:
            continue
    return aus


def _hat_andere_identitaet(s):
    """UUID, Agent, Name oder eine Quelle ausser flow schuetzen vor Loeschen."""
    d = s or {}
    if _doc_uuids(d):
        return True
    if d.get("agent") or d.get("agent_id") or d.get("agent_uuid"):
        return True
    if "agent" in (d.get("sources") or []):
        return True
    q = d.get("quellen")
    if isinstance(q, dict) and q.get("agent"):
        return True
    if d.get("name") or d.get("hostname") or d.get("hostname_override"):
        return True
    quellen = set()
    src = d.get("sources")
    if isinstance(src, str):
        quellen |= {x.strip().lower() for x in src.split(",") if x.strip()}
    elif isinstance(src, (list, tuple, set)):
        quellen |= {str(x).strip().lower() for x in src if str(x or "").strip()}
    if isinstance(q, dict):
        quellen |= {str(k).strip().lower() for k, v in q.items() if v}
    if d.get("quelle"):
        quellen.add(str(d.get("quelle")).strip().lower())
    if quellen and any(x != "flow" for x in quellen):
        return True
    return False


def _f_entfernbar(s, proxmox_aktiv=None, unifi_netze=None, fritz_netze=None,
                  internal_prefixes=None, internal_cidr=None):
    if manuell_gepflegt(s):
        return False
    if ist_geloeschter_proxmox_gast(s, proxmox_aktiv):
        return True
    # Nur reine Flow-/Platzhalter-Eintraege ohne weitere Identitaet.
    if _hat_andere_identitaet(s):
        return False
    if _doc_macs(s):
        return False
    werte = [str(s.get("ip") or "").strip(),
             str(s.get("asset_key") or "").strip()]
    for ip in werte:
        if ip in ("::", "0:0:0:0:0:0:0:0", "0.0.0.0"):
            return True
    # Privat, aber in keinem eigenen Netz (UniFi, FRITZ!Box,
    # INTERNAL_PREFIXES/CIDR) und ohne MAC. Die Standardwerte
    # 10/8, 172.16/12, 192.168/16 sind nur die Definition von "privat".
    try:
        import ipaddress
        a = ipaddress.ip_address(str(s.get("ip") or s.get("asset_key") or "").strip())
        privat = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "fc00::/7", "fe80::/10")]
        if not any(a in n for n in privat):
            return False
        eigene = (_unifi_cidrs(unifi_netze) + _unifi_cidrs(fritz_netze)
                  + _internal_prefix_cidrs(internal_prefixes)
                  + _unifi_cidrs(internal_cidr))
        eigene = [n for n in eigene if str(n) not in _STANDARD_NETZE]
        if not eigene:
            return False
        if any(a in n for n in eigene):
            return False
        return True
    except ValueError:
        return False


def _ist_pc_mac_name(name, mac=""):
    import re
    n = str(name or "").strip()
    if not re.fullmatch(r"PC(?:[-:_][0-9A-Fa-f]{2}){6}", n):
        return False
    teile = re.findall(r"([0-9A-Fa-f]{2})", n)
    if mac:
        return ":".join(x.lower() for x in teile) == str(mac).strip().lower()
    return True


def _fritz_pc_alt(s):
    """Alter FRITZ-Eintrag: PC-<MAC>, zufaellige MAC, ohne IP, inaktiv, nur fritzbox."""
    d = s or {}
    mac = str(d.get("mac") or "").strip().lower()
    if not mac or not ist_zufaellige_mac(mac):
        return False
    if str(d.get("ip") or "").strip():
        return False
    if manuell_gepflegt(d):
        return False
    if not _ist_pc_mac_name(d.get("hostname"), mac):
        return False
    if d.get("uuid") or d.get("uuid_liste") or d.get("uuid_kw"):
        return False
    if d.get("agent") or d.get("vmid") or d.get("proxmox_vmid"):
        return False
    quellen = set()
    src = d.get("sources")
    if isinstance(src, str):
        quellen |= {x.strip().lower() for x in src.split(",") if x.strip()}
    elif isinstance(src, (list, tuple, set)):
        quellen |= {str(x).strip().lower() for x in src if str(x or "").strip()}
    q = d.get("quellen")
    if isinstance(q, dict):
        quellen |= {str(k).strip().lower() for k, v in q.items() if v}
    if d.get("quelle"):
        quellen.add(str(d.get("quelle")).strip().lower())
    if quellen != {"fritzbox"}:
        return False
    pz = d.get("praesenz") if isinstance(d.get("praesenz"), dict) else {}
    if not (d.get("online") is False or pz.get("online") is False):
        return False
    return True


def _finde_archivierten_treffer(inner, docs):
    """Gibt es ein passendes, aber archiviertes Geraet (ohne aktives Ziel)?"""
    for w in sorted(_doc_macs(inner)):
        for key, s in (docs or {}).items():
            if s.get("archiviert") and w in _doc_macs(s):
                return key
    for w in sorted(_doc_uuids(inner)):
        for key, s in (docs or {}).items():
            if s.get("archiviert") and w in _doc_uuids(s):
                return key
    ip = str(inner.get("ip") or "").strip()
    if not ip and _ist_ip(inner.get("asset_key")):
        ip = str(inner.get("asset_key")).strip()
    if ip:
        for key, s in (docs or {}).items():
            if s.get("archiviert") and str(s.get("ip") or "").strip() == ip:
                return key
    ak = str(inner.get("asset_key") or "").strip()
    if ak:
        z = _aktives_ziel(ak, docs)
        if z is None and ak in (docs or {}) and (docs or {}).get(ak, {}).get("archiviert"):
            return ak
    return None


def _unifi_zaehlung(unifi):
    """UniFi-Zahl wie die Oberflaeche: online, offline, Netzwerkgeraete."""
    if isinstance(unifi, dict):
        werte = [v for v in unifi.values() if isinstance(v, dict)]
    elif isinstance(unifi, (list, tuple)):
        werte = [v for v in unifi if isinstance(v, dict)]
    else:
        werte = []
    netz = [v for v in werte if v.get("geraetetyp") or v.get("is_network_device")
            or v.get("netzgeraet") or v.get("type") in ("uap", "usw", "udm", "ugw",
                                                         "usg", "uxg")]
    client_ids = {id(v) for v in netz}
    clients = [v for v in werte if id(v) not in client_ids]
    online = sum(1 for v in clients if v.get("online"))
    return {"gesamt": len(werte), "online": online,
            "offline": len(clients) - online, "netzgeraete": len(netz)}


def bericht_abgleich(docs, unifi, proxmox_aktiv=None, unifi_netze=None,
                     fritz_netze=None, internal_prefixes=None,
                     internal_cidr=None):
    """Abgleich ndr-assets gegen UniFi ueber die MAC; Kategorien A bis F."""
    from datetime import datetime, timezone
    if isinstance(unifi, dict):
        uni_liste = []
        for k, v in unifi.items():
            if isinstance(v, dict):
                d = dict(v)
                d.setdefault("mac", k)
                uni_liste.append(d)
    else:
        uni_liste = [dict(x) for x in (unifi or []) if isinstance(x, dict)]
    uni_nach_mac = {}
    for u in uni_liste:
        m = str(u.get("mac") or "").strip().lower()
        if m:
            uni_nach_mac[m] = u
    alle = {str(h.get("_id") or ""): (h.get("_source") or {}) for h in (docs or [])}
    echt, huellen = {}, {}
    for key, s in alle.items():
        if _huelle(s):
            huellen[key] = s
        else:
            echt[key] = s
    # Zielmap: echte Dokumente, archivierte nur ueber zusammengefuehrt_in.
    docs_map = dict(echt)
    A, B, C, D, E, F = [], [], [], [], [], []
    for key, s in sorted(huellen.items()):
        inner = _inner(s)
        ziel = _finde_ziel(inner, docs_map)
        if ziel:
            zs = docs_map.get(ziel) or {}
            if _ziel_konflikt(inner, zs):
                B.append(_kurz(s, key))
            else:
                A.append(dict(_kurz(s, key), ziel=ziel))
        elif _finde_archivierten_treffer(inner, docs_map):
            # Das einzige passende Geraet ist archiviert: nicht auspacken,
            # sondern dem Menschen zur Entscheidung vorlegen.
            D.append(_kurz(s, key))
        elif (_quelle(inner) or _doc_macs(inner) or _doc_uuids(inner)
              or str(inner.get("asset_key") or inner.get("mac")
                     or inner.get("ip") or "") == str(key)):
            B.append(_kurz(s, key))
        elif manuell_gepflegt(inner):
            D.append(_kurz(s, key))
        else:
            C.append(_kurz(s, key))
    # Ehemalige Huellen mit eigener Identitaet werden nicht als Ziel gefuehrt.
    for key, s in sorted(echt.items()):
        if s.get("archiviert"):
            continue
        m = str(s.get("mac") or "").strip().lower()
        if not m:
            if _f_entfernbar(s, proxmox_aktiv, unifi_netze, fritz_netze,
                                      internal_prefixes, internal_cidr):
                F.append(dict(_kurz(s, key), grund="Platzhalter/geloeschter Gast ohne MAC",
                              entfernen=True, aktion="wird entfernt"))
            else:
                F.append(dict(_kurz(s, key), grund="keine MAC"))
        elif m not in uni_nach_mac:
            if s.get("archiviert"):
                grund = "archiviert"
            elif manuell_gepflegt(s):
                grund = "von Hand gepflegt"
            elif s.get("zusammengefuehrt_in"):
                grund = "zusammengefuehrt"
            elif _quelle(s):
                grund = "Quelle " + _quelle(s)
            else:
                grund = "keine Quelle"
            if _fritz_pc_alt(s):
                F.append(dict(_kurz(s, key), grund="FRITZ!Box: zufällige MAC, nicht aktiv",
                              entfernen=False, archivieren=True,
                              aktion="wird archiviert"))
            else:
                F.append(dict(_kurz(s, key), grund=grund,
                              entfernen=bool(_f_entfernbar(s, proxmox_aktiv, unifi_netze, fritz_netze,
                                          internal_prefixes, internal_cidr)),
                              aktion=("wird entfernt" if _f_entfernbar(s, proxmox_aktiv, unifi_netze, fritz_netze,
                                          internal_prefixes, internal_cidr) else "bleibt")))
    for m, u in sorted(uni_nach_mac.items()):
        if m not in {str(s.get("mac") or "").lower() for s in echt.values()}:
            E.append({"id": m, "mac": m,
                      "name": u.get("name") or u.get("hostname") or "",
                      "ip": str(u.get("ip") or ""), "quelle": "unifi"})
    uz = _unifi_zaehlung(uni_liste)
    return {"ts": datetime.now(timezone.utc).isoformat(),
            "unifi_anzahl": len(uni_liste),
            "unifi_online": uz["online"], "unifi_offline": uz["offline"],
            "unifi_netzgeraete": uz["netzgeraete"], "nghls_anzahl": len(echt),
            "huellen_anzahl": len(huellen), "A": A, "B": B, "C": C,
            "D": D, "E": E, "F": F,
            "zusammenfuehren": A, "auspacken": B, "loeschen": C,
            "entscheidung_noetig": D, "in_unifi_fehlt": E,
            "in_nghls_nicht_unifi": F,
            "pruefsumme": _aufraeum_pruefsumme({"A": A, "B": B, "C": C,
                                                 "D": D, "E": E, "F": F}),
            "hinweis": "Zusammenfuehren/Auspacken/Loeschen erst nach Freigabe"}


def _aufraeum_pruefsumme(plan):
    """Gleiche Form wie die UDM-Pruefsumme: sortierte id+ip, sha256."""
    import hashlib
    kern = {}
    for k in ("A", "B", "C", "D", "E", "F"):
        e = []
        for x in (plan or {}).get(k) or []:
            if isinstance(x, dict):
                e.append({"id": str(x.get("id") or ""),
                          "ziel": str(x.get("ziel") or ""),
                          "ip": str(x.get("ip") or ""),
                          "entfernen": bool(x.get("entfernen"))})
        e.sort(key=lambda y: (y["id"], y["ziel"], y["ip"], y["entfernen"]))
        kern[k] = e
    roh = json.dumps(kern, sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"))
    return hashlib.sha256(roh.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
def bericht_text_abgleich(b):
    z = ["=== Aufraeum-Bericht (Trockenlauf) ===",
         "UniFi: %d, nghls: %d, Huellen: %d" % (b.get("unifi_anzahl", 0),
                                                b.get("nghls_anzahl", 0),
                                                b.get("huellen_anzahl", 0))]
    for k, titel in (("A", "A Huelle -> zusammenfuehren mit"),
                     ("B", "B nur Huelle, Quelle kennt es -> auspacken"),
                     ("C", "C keine Quelle, nichts gepflegt -> loeschen"),
                     ("D", "D keine Quelle, von Hand -> Entscheidung nötig"),
                     ("E", "E in UniFi, fehlt in nghls"),
                     ("F", "F in nghls, nicht in UniFi")):
        z.append("%s: %d" % (titel, len(b.get(k) or [])))
        for x in (b.get(k) or []):
            z.append("  %s | %s | %s | %s%s%s" % (
                x.get("name") or "-", x.get("ip") or "-", x.get("mac") or "-",
                x.get("quelle") or "-",
                (" | " + str(x.get("grund") or x.get("ziel") or "")) if (x.get("grund") or x.get("ziel")) else "",
                " | wird entfernt" if x.get("entfernen") else ""))
    z.append(b.get("hinweis") or "")
    return "\n".join(z)


def bericht_abgleich_datei(client, unifi, pfad=None, index="ndr-assets", proxmox_aktiv=None, schreiben=True, unifi_netze=None, fritz_netze=None, internal_prefixes=None, internal_cidr=None):
    """Bericht bauen, als JSON und Text speichern; nichts aendern."""
    import json
    import os
    docs = []
    offset = 0
    while True:
        try:
            r = client.search(index=index, body={
                "size": 2000, "from": offset, "query": {"match_all": {}}})
        except Exception as e:
            print("[aufraeumen] Bericht: Bestand nicht lesbar: %s" % str(e)[:90],
                  flush=True)
            return {"fehler": "Bestand nicht lesbar"}
        hits = r.get("hits", {}).get("hits", []) or []
        docs.extend(hits)
        if len(hits) < 2000:
            break
        offset += 2000
        if offset > 200000:
            break
    b = bericht_abgleich(docs, unifi, proxmox_aktiv=proxmox_aktiv,
                         unifi_netze=unifi_netze, fritz_netze=fritz_netze,
                         internal_prefixes=internal_prefixes,
                         internal_cidr=internal_cidr)
    text = bericht_text_abgleich(b)
    print(text, flush=True)
    if pfad is None:
        pfad = os.getenv("AUFRAEUM_BERICHT", "/app/data/aufraeumen-bericht.json")
    if schreiben:
        try:
            os.makedirs(os.path.dirname(pfad), exist_ok=True)
            with open(pfad, "w", encoding="utf-8") as f:
                json.dump(b, f, ensure_ascii=False, indent=2)
            with open(os.path.splitext(pfad)[0] + ".txt", "w", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception as e:
            print("[aufraeumen] Bericht nicht schreibbar: %s" % str(e)[:90],
                  flush=True)
    return b


# ---------------------------------------------------------------------------
# 0.11.310: nach Freigabe des Berichts - Sicherung, A bis C, dauerhafte Regeln.

def sichere_bestand(client, pfad=None, index="ndr-assets"):
    """Vollstaendige Sicherung von ndr-assets als JSON, vor jedem Aufraeumen."""
    import json
    import os
    docs = []
    offset = 0
    while True:
        try:
            r = client.search(index=index, body={
                "size": 2000, "from": offset, "query": {"match_all": {}}})
        except Exception as e:
            print("[aufraeumen] Sicherung: Bestand nicht lesbar: %s" % str(e)[:90],
                  flush=True)
            return None
        hits = r.get("hits", {}).get("hits", []) or []
        docs.extend(hits)
        if len(hits) < 2000:
            break
        offset += 2000
        if offset > 200000:
            break
    if pfad is None:
        pfad = os.getenv("AUFRAEUM_SICHERUNG",
                         "/app/data/aufraeumen-sicherung.json")
    try:
        from datetime import datetime, timezone
        import glob
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        # Der feste Name wird vom taeglichen Lauf ueberschrieben. Deshalb
        # traegt jede Sicherung ihr Datum; die letzten fuenf bleiben.
        root, ext = os.path.splitext(pfad)
        if os.path.basename(pfad) == "aufraeumen-sicherung" + (ext or ".json"):
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
            ziel = "%s-%s%s" % (root, stamp, ext or ".json")
            nr = 1
            while os.path.exists(ziel):
                ziel = "%s-%s-%d%s" % (root, stamp, nr, ext or ".json")
                nr += 1
            pfad = ziel
        with open(pfad, "w", encoding="utf-8") as f:
            json.dump({"anzahl": len(docs), "docs": docs}, f,
                      ensure_ascii=False, indent=2)
        # Aufraeumen: nur die letzten fuenf datierten Sicherungen behalten.
        muster = glob.glob(os.path.join(os.path.dirname(pfad) or ".",
                                        os.path.basename(root) + "-*" +
                                        (ext or ".json")))
        muster = sorted(set(muster), key=lambda x: (os.path.getmtime(x), x))
        for alt in muster[:-5]:
            try:
                os.remove(alt)
            except OSError:
                pass
        print("[aufraeumen] Sicherung: %d Dokumente -> %s" % (len(docs), pfad),
              flush=True)
        return pfad
    except Exception as e:
        print("[aufraeumen] Sicherung nicht schreibbar: %s" % str(e)[:90],
              flush=True)
        return None


def _lies_doc(client, index, did):
    try:
        r = client.get(index=index, id=did)
        return (r or {}).get("_source") or None
    except Exception:
        try:
            r = client.search(index=index, body={
                "size": 1, "query": {"ids": {"values": [did]}}})
            hits = (r.get("hits") or {}).get("hits") or []
            if hits:
                return hits[0].get("_source") or None
        except Exception:
            pass
        return None


def _schreibe_und_lese(client, index, did, body):
    client.index(index=index, id=did, body=body, refresh=False)
    return _lies_doc(client, index, did) is not None


def _haenge_um(client, alt, neu, neu_ip=None):
    """Findings, Alarme, Profil, Baseline, Risikokonto auf das Ziel umhaengen.

    asset_ip ist ein IP-Feld: dort nie eine MAC eintragen. Profil und
    Baseline werden ueber die IP gefuehrt, nicht auf die MAC umgeschrieben.
    Fehler werden geloggt, nicht still verschluckt.
    """
    ip = str(neu_ip or "").strip()
    if not ip:
        ip = str(neu or "").strip() if _ist_ip(neu) else ""
    ziele = [
        ("ndr-findings", "asset_id", neu),
        ("ndr-alerts", "asset_id", neu),
        ("ndr-alerts", "asset_ip", ip),
        ("ndr-profiles", "asset_id", ip),
        ("ndr-baseline", "asset_ip", ip),
        ("ndr-risk", "asset_id", neu),
    ]
    for idx, feld, wert in ziele:
        if not wert:
            print(f"[aufraeumen] Umhaengen {idx}.{feld}: kein Zielwert "
                  f"(alt={alt})", flush=True)
            continue
        if feld == "asset_ip" and not _ist_ip(wert):
            print(f"[aufraeumen] Umhaengen {idx}.{feld}: {wert!r} ist keine IP "
                  f"(alt={alt})", flush=True)
            continue
        if idx in ("ndr-profiles", "ndr-baseline") and not _ist_ip(wert):
            print(f"[aufraeumen] Umhaengen {idx}.{feld}: Ziel {wert!r} ist "
                  f"keine IP (alt={alt})", flush=True)
            continue
        try:
            client.update_by_query(index=idx, body={
                "query": {"term": {feld: alt}},
                "script": {"source": "ctx._source.%s = params.neu" % feld,
                           "params": {"neu": wert}}}, refresh=False)
        except Exception as e:
            print(f"[aufraeumen] Umhaengen {idx}.{feld} {alt}->{wert}: "
                  f"{str(e)[:100]}", flush=True)


def _merke_in_ziel(ziel, inner):
    """Aeltestes first_seen, Handfelder, Listen und Dicts zusammenfuehren."""
    for k, v in (inner or {}).items():
        if k.startswith("_") or k in ("archiviert", "archiviert_am",
                                       "archiviert_von"):
            continue
        if v in (None, "", [], {}):
            continue
        cur = ziel.get(k)
        if k == "first_seen":
            if not cur or (isinstance(v, str) and isinstance(cur, str) and v < cur):
                ziel[k] = v
            continue
        if k in ("findings", "alarme", "alerts") and isinstance(v, list):
            alt = list(cur) if isinstance(cur, list) else []
            for x in v:
                if x not in alt:
                    alt.append(x)
            ziel[k] = alt
            continue
        if k in ("risikokonto", "profil", "baseline") and isinstance(v, dict):
            alt = dict(cur) if isinstance(cur, dict) else {}
            alt.update({bk: bv for bk, bv in v.items() if bv not in (None, "", [], {})})
            ziel[k] = alt
            continue
        if cur in (None, "", [], {}) or (k == "role" and cur == "unknown"):
            ziel[k] = v


def fuehre_bericht_aus(client, unifi, proxmox_ok=True, index="ndr-assets",
                       pfad_bericht=None, pfad_sicherung=None,
                       proxmox_aktiv=None, pruefsumme=None, unifi_netze=None,
                       fritz_netze=None, internal_prefixes=None,
                       internal_cidr=None):
    """0.11.311: Sicherung, A bis C und bereinigte F-Eintraege ausfuehren."""
    if not unifi:
        return {"fehler": "UniFi nicht erreichbar - nichts ausgefuehrt"}
    if not proxmox_ok:
        return {"fehler": "Proxmox nicht erreichbar - nichts ausgefuehrt"}
    if not pruefsumme:
        return {"fehler": "Kein bestaetigter Bericht (Pruefsumme fehlt) - nichts ausgefuehrt"}
    if sichere_bestand(client, pfad_sicherung, index=index) is None:
        return {"fehler": "Sicherung fehlgeschlagen - nichts ausgefuehrt"}
    b = bericht_abgleich_datei(client, unifi, pfad=pfad_bericht, index=index,
                               proxmox_aktiv=proxmox_aktiv,
                               schreiben=False, unifi_netze=unifi_netze,
                               fritz_netze=fritz_netze,
                               internal_prefixes=internal_prefixes,
                               internal_cidr=internal_cidr)
    if b.get("fehler"):
        return b
    if pruefsumme is not None and b.get("pruefsumme") != pruefsumme:
        return {"fehler": "Pruefsumme passt nicht - nichts ausgefuehrt"}
    docs = {}
    offset = 0
    while True:
        try:
            r = client.search(index=index, body={
                "size": 2000, "from": offset, "query": {"match_all": {}}})
        except Exception:
            return {"fehler": "Bestand nicht lesbar"}
        hits = r.get("hits", {}).get("hits", []) or []
        for h in hits:
            docs[str(h.get("_id"))] = h.get("_source") or {}
        if len(hits) < 2000:
            break
        offset += 2000
        if offset > 200000:
            break
    getan = {"A": 0, "B": 0, "C": 0, "F": 0, "fehler": []}
    for x in b.get("A") or []:
        kid, zid = x.get("id"), x.get("ziel")
        if not kid or not zid or kid not in docs or zid not in docs or kid == zid:
            continue
        if _lies_doc(client, index, zid) is None:
            getan["fehler"].append("A %s: Ziel fehlt vor dem Schreiben" % kid)
            continue
        inner = _inner(docs[kid])
        ziel = dict(docs[zid])
        _merke_in_ziel(ziel, inner)
        ziel_ip = str(ziel.get("ip") or inner.get("ip") or "").strip()
        _haenge_um(client, kid, zid, neu_ip=ziel_ip)
        try:
            if not _schreibe_und_lese(client, index, zid, ziel):
                raise RuntimeError("Ziel nicht lesbar nach Schreiben")
            _lies_doc(client, index, kid)
            client.delete(index=index, id=kid, refresh=False)
            getan["A"] += 1
        except Exception as e:
            getan["fehler"].append("A %s: %s" % (kid, str(e)[:70]))
    for x in b.get("B") or []:
        kid = x.get("id")
        if not kid or kid not in docs:
            continue
        inner = dict(_inner(docs[kid]))
        key = str(inner.get("asset_key") or inner.get("mac")
                  or inner.get("ip") or kid)
        inner.setdefault("asset_key", key)
        try:
            if key == kid:
                if not _schreibe_und_lese(client, index, kid, inner):
                    raise RuntimeError("Huelle nicht lesbar nach Schreiben")
                getan["B"] += 1
                continue
            if key in docs and not (docs.get(key) or {}).get("archiviert"):
                ziel = dict(docs[key])
                _merke_in_ziel(ziel, inner)
                _haenge_um(client, kid, key,
                           neu_ip=str(ziel.get("ip") or inner.get("ip") or "").strip())
                if not _schreibe_und_lese(client, index, key, ziel):
                    raise RuntimeError("Ziel nicht lesbar nach Schreiben")
            else:
                if not _schreibe_und_lese(client, index, key, inner):
                    raise RuntimeError("neue ID nicht lesbar nach Schreiben")
            client.delete(index=index, id=kid, refresh=False)
            getan["B"] += 1
        except Exception as e:
            getan["fehler"].append("B %s: %s" % (kid, str(e)[:70]))
    for x in b.get("C") or []:
        kid = x.get("id")
        if not kid or kid not in docs or manuell_gepflegt(docs.get(kid)):
            continue
        try:
            client.delete(index=index, id=kid, refresh=False)
            getan["C"] += 1
        except Exception as e:
            getan["fehler"].append("C %s: %s" % (kid, str(e)[:70]))
    for x in b.get("F") or []:
        kid = x.get("id")
        if not kid or kid not in docs:
            continue
        s = docs.get(kid) or {}
        if manuell_gepflegt(s):
            continue
        if x.get("archivieren") and not x.get("entfernen"):
            try:
                from datetime import datetime, timezone
                client.update(index=index, id=kid, body={"doc": {
                    "archiviert": True,
                    "archiviert_am": datetime.now(timezone.utc).isoformat(),
                    "archiviert_von": "aufraeumen"}}, refresh=False)
                getan["F"] += 1
                getan["archiviert"] = getan.get("archiviert", 0) + 1
            except Exception as e:
                getan["fehler"].append("F %s: %s" % (kid, str(e)[:70]))
            continue
        if not (x.get("entfernen") or _f_entfernbar(s, proxmox_aktiv, unifi_netze, fritz_netze,
                                      internal_prefixes, internal_cidr)):
            continue
        try:
            client.delete(index=index, id=kid, refresh=False)
            getan["F"] += 1
        except Exception as e:
            getan["fehler"].append("F %s: %s" % (kid, str(e)[:70]))
    if pruefsumme is not None:
        # Nach erfolgreicher Ausfuehrung den neuen Bericht schreiben.
        try:
            bericht_abgleich_datei(client, unifi, pfad=pfad_bericht,
                                   index=index, proxmox_aktiv=proxmox_aktiv,
                                   unifi_netze=unifi_netze,
                                   fritz_netze=fritz_netze,
                                   internal_prefixes=internal_prefixes,
                                   internal_cidr=internal_cidr)
        except Exception as e:
            print(f"[aufraeumen] neuer Bericht nicht schreibbar: {str(e)[:80]}",
                  flush=True)
    print("[aufraeumen] ausgefuehrt: A %d, B %d, C %d, F %d, Fehler %d"
          % (getan["A"], getan["B"], getan["C"], getan["F"],
             len(getan["fehler"])), flush=True)
    return dict(b, ausgefuehrt=getan)


def _eigene_identitaet(d):
    s = d or {}
    if (s.get("mac") or s.get("macs") or s.get("uuid")
            or s.get("uuid_liste") or s.get("uuid_kw")):
        return True
    if s.get("agent") or s.get("vmid") or s.get("proxmox_vmid"):
        return True
    if "agent" in (s.get("sources") or []) or "proxmox" in (s.get("sources") or []):
        return True
    q = s.get("quellen")
    if isinstance(q, dict) and (q.get("agent") or q.get("proxmox")):
        return True
    return False


def _ohne_quelle(doc):
    s = doc or {}
    pz = s.get("praesenz") or {}
    if pz.get("quelle") == "keine" or s.get("_nur_verwaist"):
        return True
    if s.get("sources") or s.get("quelle"):
        return False
    q = s.get("quellen")
    if isinstance(q, dict) and any(q.values()):
        return False
    return True


def _alter_tage(doc, jetzt):
    from datetime import datetime, timezone
    for w in (_zuletzt(doc, jetzt), doc.get("first_seen"), doc.get("updated_at")):
        if not w:
            continue
        try:
            if isinstance(w, str):
                t = datetime.fromisoformat(w.replace("Z", "+00:00"))
                if t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
            else:
                t = w
            return (jetzt - t).total_seconds() / 86400.0
        except Exception:
            continue
    return None


def dauerhafte_regeln(docs, jetzt=None):
    """0.11.310 Punkt 9: keine Quelle mehr -> alterbasiert loeschen/archivieren."""
    from datetime import datetime, timezone
    jetzt = jetzt or datetime.now(timezone.utc)
    if isinstance(jetzt, str):
        jetzt = datetime.fromisoformat(jetzt.replace("Z", "+00:00"))
    aus = {"loeschen": [], "archivieren": [], "behalten": []}
    for i, h in enumerate(docs or []):
        s = (h.get("_source") if isinstance(h, dict) and "_source" in h else h) or {}
        if s.get("archiviert"):
            continue
        key = str(h.get("_id") if isinstance(h, dict) and "_id" in h else
                  s.get("asset_key") or i)
        if not _ohne_quelle(s):
            continue
        if manuell_gepflegt(s):
            aus["archivieren"].append({"id": key, "grund": "von Hand, nur Archiv"})
            continue
        inhalt = any(str(s.get(f) or "").strip() for f in
                     ("ip", "mac", "macs", "uuid", "uuid_liste", "hostname",
                      "hostname_override"))
        if not inhalt:
            aus["loeschen"].append({"id": key, "grund": "leer"})
            continue
        ident = _eigene_identitaet(s)
        alter = _alter_tage(s, jetzt)
        if not ident:
            if alter is not None and alter >= 1.0:
                aus["loeschen"].append({"id": key, "grund": "nur IP, 24 h"})
            else:
                aus["behalten"].append({"id": key})
            continue
        if alter is not None and alter >= 30.0:
            aus["loeschen"].append({"id": key, "grund": "mit Kennung, 30 Tage"})
        elif alter is not None and alter >= 7.0:
            aus["archivieren"].append({"id": key, "grund": "mit Kennung, 7 Tage"})
        else:
            aus["behalten"].append({"id": key})
    return aus


def aufraeumen_dauerhaft(client, jetzt=None, tun=False, index="ndr-assets",
                         pfad_sicherung=None, unifi=None, proxmox_ok=True):
    """Bestand lesen, dauerhafte Regeln anwenden; vorher sichern."""
    if unifi is not None and not unifi:
        return {"fehler": "UniFi nicht erreichbar - nichts ausgefuehrt"}
    if not proxmox_ok:
        return {"fehler": "Proxmox nicht erreichbar - nichts ausgefuehrt"}
    docs = []
    offset = 0
    while True:
        try:
            r = client.search(index=index, body={
                "size": 2000, "from": offset, "query": {"match_all": {}}})
        except Exception as e:
            print("[aufraeumen] Bestand nicht lesbar: %s" % str(e)[:90],
                  flush=True)
            return {"fehler": "Bestand nicht lesbar"}
        hits = r.get("hits", {}).get("hits", []) or []
        docs.extend(hits)
        if len(hits) < 2000:
            break
        offset += 2000
        if offset > 200000:
            break
    aus = dauerhafte_regeln(docs, jetzt=jetzt)
    if tun:
        if sichere_bestand(client, pfad_sicherung, index=index) is None:
            return {"fehler": "Sicherung fehlgeschlagen - nichts ausgefuehrt"}
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        for x in aus["loeschen"]:
            try:
                client.delete(index=index, id=x["id"], refresh=False)
            except Exception as e:
                print("[aufraeumen] loeschen %s: %s" % (x["id"], str(e)[:70]))
        for x in aus["archivieren"]:
            try:
                client.update(index=index, id=x["id"], body={"doc": {
                    "archiviert": True, "archiviert_am": now,
                    "archiviert_von": "aufraeumen",
                    "archivier_grund": x.get("grund")}}, refresh=False)
            except Exception as e:
                print("[aufraeumen] archivieren %s: %s" % (x["id"], str(e)[:70]))
    return aus
