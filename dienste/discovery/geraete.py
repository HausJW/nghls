""" Punkt 4: die Fritzbox-Geraete nach ndr-assets.


NUR GERAETE IM EIGENEN LAN-PREFIX. In unserem Labor ist das 192.0.2.0/24 -
die Box steht als Bridge, ihre Clients sind ein eigenes Segment.

WAS ANGELEGT WIRD:
    mac        die Kennung
    ip         falls die Box eine kennt
    hostname   der Name aus der Box (oft "PC-10-10-50-2" - ehrlich, nicht huebscher)
    quellen    ["fritzbox"]
    praesenz   online aus NewActive
    role       router fuer die Box selbst

KEINE DOPPEL-ASSETS: existiert die MAC schon (Agent, UniFi), wird ergaenzt
statt neu angelegt.

KEINE ALARME: die Liste ist Inventar.
"""
import os


# GEMESSEN - kein einziges Asset hatte einen Namen. Die Liste

# zeigte Adressen statt Geraete. Die Quellen liefern Namen in sehr
# unterschiedlicher Guete - diese Ordnung gilt:
#
#   0 Proxmox-Gastname   (der Nutzer hat ihn dort gesetzt)
#   1 DNS / Reverse      (der Betreiber hat den Namen vergeben)
#   2 Agent-Hostname     (der Rechner sagt selbst, wie er heisst)
#   3 Syslog-Hostname    (oft nur "U7Gstezimmer")
#   4 unbenannt (ip)
#
# Ein Name mit besserem Rang ueberschreibt einen schlechteren, nie
# umgekehrt. Damit kann ein Flow-Absender ("unbenannt") den Proxmox-Namen
# nicht wegnehmen.
# GEMESSEN - die erste Rangfolge war falsch gewichtet:

#   - fritzbox stand auf 5, also SCHLECHTER als syslog (3). Ein DHCP-Name
#     aus der Box verlor gegen einen abgeleiteten Syslog-Namen.
#   - dns und unifi standen beide auf 1; bei Gleichstand gewann der alte
#     Wert - also entschied die Reihenfolge des Eintreffens, nicht der Rang.
#
# Jetzt neun Stufen, unifi in zwei getrennte Quellen (Alias und DHCP).
#   unifi:name   Alias aus der API           - der Betreiber hat ihn gesetzt
#   proxmox      Gastname                    - der Betreiber hat ihn gesetzt
#   agent        Selbstauskunft des Rechners
#   fritzbox     NewHostName (TR-064)        - DHCP-Name der Box
#   unifi:hostname  DHCP-Name aus der API
#   dns          pihole/adguard              - abgeleitet, nicht vergeben
#   syslog       Absendername                - oft nur "U7Gstezimmer"
NAMEN_RANG = {
    "unifi:name": 0,
    "proxmox": 1,
    "agent": 2,
    "fritzbox": 3,
    "unifi:hostname": 4,
    "dns": 5,
    "syslog": 6,
}


def _rang(quelle, name):
    """Wie gut ist dieser Name? 99 = gar keiner.

    : `unifi` ohne Zusatz stammt aus der Zeit vor der Trennung - es

    war immer der Alias. Darum gilt es als `unifi:name`.
    """
    n = str(name or "").strip()
    if not n:
        return 99
    q = str(quelle or "").lower()
    if q == "unifi":
        q = "unifi:name"
    return NAMEN_RANG.get(q, 7)


def _besserer_name(alt_name, alt_quelle, neu_name, neu_quelle):
    """(name, quelle) - der bessere gewinnt, bei Gleichstand der alte."""
    if _rang(neu_quelle, neu_name) < _rang(alt_quelle, alt_name):
        return str(neu_name).strip(), neu_quelle
    return alt_name, alt_quelle


def _asset_key(mac, ip):
    """Der Schluessel. MAC gewinnt - die IP wechselt."""
    m = str(mac or "").strip().lower()
    if m:
        return m
    return str(ip or "").strip()


def _uebernehme_alt(doc, alt_src, quelle=None):
    """Alle Felder des alten IP-Dokuments ins neue MAC-Dokument mitnehmen."""
    if not isinstance(alt_src, dict):
        return
    for feld in ("hostname", "hostname_norm", "hostname_quelle"):
        if alt_src.get(feld) and not doc.get(feld):
            doc[feld] = alt_src[feld]
    fa, fn = alt_src.get("first_seen"), doc.get("first_seen")
    if fa and (not fn or str(fa) < str(fn)):
        doc["first_seen"] = fa
    q = list(alt_src.get("sources") or [])
    if quelle and quelle not in q:
        q.append(quelle)
    for x in (doc.get("sources") or []):
        if x and x not in q:
            q.append(x)
    if q:
        doc["sources"] = q
    for feld in ("quellen", "inventar", "host", "schwachstellen", "risiko",
                 "exposition", "adguard", "dns", "unifi", "praesenz"):
        a = alt_src.get(feld)
        if not isinstance(a, dict):
            continue
        if not isinstance(doc.get(feld), dict):
            doc[feld] = dict(a)
        else:
            for k, v in a.items():
                if k not in doc[feld] or doc[feld][k] in (None, "", [], {}):
                    doc[feld][k] = v
    # Listen (z. B. schwachstellen) ebenso mitnehmen wie Dict-Abschnitte.
    for feld in ("quellen", "inventar", "host", "schwachstellen", "risiko",
                 "exposition", "adguard", "dns", "unifi", "praesenz"):
        a = alt_src.get(feld)
        if (a not in (None, "", [], {}) and not isinstance(a, dict)
                and not doc.get(feld)):
            doc[feld] = a
    for k, v in alt_src.items():
        if k.startswith("_") or k in ("asset_key", "_id", "archiviert",
                                      "archiviert_am"):
            continue
        if k in ("sources", "first_seen", "quellen", "inventar", "host",
                 "schwachstellen", "risiko", "exposition", "adguard", "dns",
                 "unifi", "praesenz"):
            continue
        if v in (None, "", [], {}):
            continue
        if k not in doc or doc.get(k) in (None, "", [], {}):
            doc[k] = v


def uebernimm(client, hosts, box_ip, cidr, index="ndr-assets",
              jetzt=None, trockenlauf=False, quelle="fritzbox"):
    """Legt die Box-Geraete an oder ergaenzt sie.

    `hosts` ist [(mac, ip, aktiv, name)] aus `Fritzbox.hosts()`.
    Rueckgabe: {"neu": n, "ergaenzt": n, "uebersprungen": n, "fehler": n}
    """
    from datetime import datetime, timezone
    jetzt = jetzt or datetime.now(timezone.utc).isoformat()
    z = {"neu": 0, "ergaenzt": 0, "uebersprungen": 0, "fehler": 0}

    # Was steht schon da? Ein Abruf je MAC.
    macs = [m for m, _, _, _ in (hosts or []) if m]
    if not macs:
        return z
    bestand = {}
    try:
        r = client.search(index=index, size=len(macs) * 2, body={
            "query": {"terms": {"mac": macs}},
            "size": 2000,
            # first_seen MUSS mit: fehlte es hier, hielt der Abgleich
            # alt.get("first_seen") fuer leer und schrieb "jetzt" - damit
            # war jedes Geraet bei Proxmox/Fritzbox jeden Lauf neu.
            "_source": ["mac", "ip", "hostname", "sources", "first_seen",
                        "last_seen", "praesenz", "updated_at",
                        "zuletzt_aktiv", "name"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            m = str(s.get("mac") or "").lower()
            if m:
                bestand[m] = (h["_id"], s)
    except Exception as e:
        # -14: GEMESSEN - ein Lesefehler liess `bestand` leer.

        # Dann galten ALLE Geraete als neu, und der Lauf schrieb sie
        # erneut - bei einem kurz nicht erreichbaren Index.
        # Jetzt: Abbruch. Lieber kein Lauf als ein Lauf auf leerem Bestand.
        print(f"[t119] Bestand nicht lesbar: {str(e)[:90]} - Lauf "
              f"abgebrochen", flush=True)
        z["fehler"] = "Bestand nicht lesbar"
        return z

    # GEMESSEN - auf einer FRISCHEN Installation gibt es kein

    # "alt": Discovery schreibt das Geraet ueber die IP (asset_key =
    # 10.0.20.18), Proxmox danach ueber die MAC (bc:24:11:...). Beide
    # entstehen im ERSTEN Lauf, `bestand` ist nach MAC leer, und
    # merge_duplikate hat sie nie gesehen - jedes Paar bleibt doppelt.
    #
    # Jetzt: vor dem Schreiben auch nach der IP suchen. Ein vorhandenes
    # Dokument mit derselben Adresse ist der Kandidat zum Verschmelzen.
    ip_bestand = {}
    ips = [str(i) for _, i, _, _ in (hosts or []) if i]
    if ips:
        try:
            r = client.search(index=index, size=len(ips) * 2, body={
                "query": {"terms": {"ip": ips}}})
            for h in r.get("hits", {}).get("hits", []):
                q = h.get("_source") or {}
                a = str(q.get("ip") or "")
                if a and not q.get("mac"):
                    # Nur Dokumente OHNE MAC: ein vorhandenes MAC-Dokument
                    # ist schon ueber `bestand` erfasst.
                    ip_bestand[a] = (h["_id"], q)
        except Exception as e:
            # Auch ein halber Bestand ist kein leerer Bestand.
            print(f"[t119] IP-Abgleich nicht lesbar: {str(e)[:80]} - "
                  f"Lauf abgebrochen", flush=True)
            z["fehler"] = "Bestand nicht lesbar"
            return z

    for mac, ip, aktiv, name in (hosts or []):
        _alt_loeschen = None
        mac = str(mac or "").strip().lower()
        if str(ip or "").strip() == "0.0.0.0":
            if not mac:
                z["uebersprungen"] += 1
                continue
            ip = ""
        if not mac:
            z["uebersprungen"] += 1
            continue
        # Nur im eigenen Prefix. Die Box selbst ist die Ausnahme - sie
        # steht auf .254 und gehoert dazu.
        if ip and str(ip) == str(box_ip):
            pass
        elif ip and cidr and not _im_prefix(ip, cidr):
            z["uebersprungen"] += 1
            continue

        doc = {
            "mac": mac,
            # NUR `sources`. `quellen` ist ein Objekt mit genau

            # drei Feldern (agent, pakete, scanner); ein viertes loest eine
            # mapper_parsing_exception aus. `sources` ist die Liste, die
            # dafuer gedacht ist.
            "sources": [quelle],
            "praesenz": {
                "online": bool(aktiv),
                "zuletzt": jetzt,
                "quelle": quelle,
                "zustand": "normal" if aktiv else "schlaeft",
            },
            "updated_at": jetzt,
            # GEMESSEN - Proxmox/Fritzbox legten Assets ueber

            # uebernimm() an, ohne first_seen und last_seen. Die Glocke
            # (_regel_neues_asset) braucht first_seen, sonst kein Fund
            # (openvas aa:bb:cc:dd:ee:f7).
            "first_seen": jetzt,
            "last_seen": jetzt,
        }
        if ip:
            doc["ip"] = str(ip)
        # Name mit Quelle. Die Rangfolge entscheidet spaeter, wer

        # gewinnt - hier wird nur festgehalten, woher er kommt.
        if name:
            doc["hostname"] = str(name)[:80]
            doc["hostname_quelle"] = quelle
        if str(ip) == str(box_ip):
            doc["role"] = "router"
            doc["hostname"] = name or "fritz.box"

        alt = bestand.get(mac)
        # kein Dokument mit dieser MAC, aber eines mit dieser IP

        # (Discovery hat es ueber die Adresse angelegt). Das ist derselbe
        # Gast - das MAC-Dokument gewinnt den Schluessel.
        ip_alt = None
        if not alt and ip:
            ip_alt = ip_bestand.pop(str(ip), None)
        _vorhanden = bool(alt) or bool(ip_alt)
        # Die FRITZ!Box fuehrt bekannte Geraete auch ohne Aktivitaet.
        # Solche Eintraege sind kein neues Asset - die Regel gilt nur
        # fuer die FRITZ!Box, nicht fuer ausgeschaltete Proxmox-VMs.
        if not aktiv and quelle == "fritzbox" and not _vorhanden:
            z["uebersprungen"] += 1
            continue
        vor_alt_src = None
        if ip_alt and alt is None:
            alt_id, alt_src = ip_alt
            vor_alt_src = alt_src
            # Das reichere alte Dokument gewinnt alle fehlenden Felder.
            doc.pop("role", None)
            _uebernehme_alt(doc, alt_src, quelle=quelle)
            if alt_src.get("role") and not doc.get("role"):
                doc["role"] = alt_src["role"]
            if alt_src.get("ip") and not doc.get("ip"):
                doc["ip"] = alt_src["ip"]
            # ERST schreiben und Erfolg pruefen, DANN altes loeschen.
            _alt_loeschen = (alt_id, alt_src)
            alt = None

        if alt:
            alt_id, alt_src = alt
            vor_alt_src = alt_src
            # Quellen zusammenfuehren, nicht ersetzen.
            q = list(alt_src.get("sources") or [])
            for x in (quelle,):
                if x not in q:
                    q.append(x)
            doc["sources"] = q
            # GEMESSEN - hier stand "Hostname nur setzen, wenn

            # keiner da ist". Damit gewann der ERSTE Name, auch wenn er
            # "unbenannt" oder ein Flow-Artefakt war. Ein spaeterer
            # Proxmox-Name kam nie an.
            #
            # Jetzt entscheidet die Rangfolge: ein besserer Name
            # ueberschreibt, ein schlechterer nicht.
            _alt_name = alt_src.get("hostname")
            _alt_q = alt_src.get("hostname_quelle")
            _neu_name, _neu_q = _besserer_name(_alt_name, _alt_q,
                                               doc.get("hostname"), quelle)
            if _neu_name:
                doc["hostname"] = _neu_name
                doc["hostname_quelle"] = _neu_q
            else:
                doc.pop("hostname", None)
                doc.pop("hostname_quelle", None)
            if alt_src.get("ip"):
                if str(alt_src.get("ip")).strip() == "0.0.0.0" and doc.get("ip"):
                    pass
                else:
                    doc.pop("ip", None)
            if alt_src.get("hostname_override"):
                doc.pop("hostname", None)
                doc.pop("hostname_quelle", None)
            # Rolle: automatische darf aktualisieren, Override nie.
            if alt_src.get("role_override"):
                doc.pop("role", None)
            elif not doc.get("role") or doc.get("role") == "unknown":
                doc.pop("role", None)
            # first_seen nur das aeltere schreiben.
            fa = alt_src.get("first_seen")
            fn = doc.get("first_seen")
            if fa and (not fn or str(fa) < str(fn)):
                doc["first_seen"] = fa
            else:
                doc.pop("first_seen", None)
            _war_da = True
            ziel_id = alt_id
        else:
            _war_da = False
            ziel_id = _asset_key(mac, ip)
            doc["asset_key"] = ziel_id
            doc.setdefault("role", "unknown")

        if not aktiv and quelle == "fritzbox" and vor_alt_src:
            alt_last = (vor_alt_src.get("last_seen")
                        or (vor_alt_src.get("praesenz") or {}).get("zuletzt")
                        or vor_alt_src.get("updated_at"))
            if alt_last:
                doc["last_seen"] = alt_last
                pz = dict(doc.get("praesenz") or {})
                pz["zuletzt"] = alt_last
                doc["praesenz"] = pz

        # -15: GEMESSEN - vorher stand `z["neu"] += 1` hier oben,

        # im Erfolgsfall UND im Fehlerfall. Der Bericht zeigte dann
        # "neu: 1" und "fehler: 1" fuer dasselbe Geraet.
        if _war_da:
            doc.pop("hostname_override", None)
            doc.pop("role_override", None)
        if trockenlauf:
            # Im Trockenlauf wird nichts geschrieben, aber gezaehlt -
            # das ist der Zweck.
            z["ergaenzt" if _war_da else "neu"] += 1
            continue
        try:
            if _war_da:
                client.update(index=index, id=ziel_id, body={"doc": doc})
            else:
                # Neu: nur create. Existiert die Kennung schon, wird sie
                # nicht ueberschrieben.
                client.index(index=index, id=ziel_id, body=doc,
                             op_type="create")
            # -15: JETZT zaehlen - das Dokument ist geschrieben.

            if not _war_da:
                print(f"[t119] {ziel_id}: angelegt (Herkunft: {quelle})",
                      flush=True)
                if _alt_loeschen:
                    _aid, _asrc = _alt_loeschen
                    try:
                        client.delete(index=index, id=_aid, ignore=[404])
                        z["aufgegangen"] = z.get("aufgegangen", 0) + 1
                        print(f"[t119] {_aid} in {ziel_id} aufgegangen "
                              f"(IP {ip})", flush=True)
                    except Exception as e:
                        print(f"[t119] {_aid} nicht geloescht: "
                              f"{str(e)[:70]}", flush=True)
            z["ergaenzt" if _war_da else "neu"] += 1
        except Exception as e:
            print(f"[t119] {ziel_id}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
    return z


def backfill_first_seen(client, index="ndr-assets", tun=False):
    """: bestehende Assets ohne first_seen nachtragen.


    GEMESSEN - openvas (aa:bb:cc:dd:ee:f7, Proxmox) hatte kein first_seen,
    nur updated_at/zuletzt_aktiv/praesenz.zuletzt. Fruehester bekannter
    Zeitpunkt wird first_seen (und last_seen, wenn es fehlt). Einmalig je
    Asset, dann ist das Feld gesetzt. Trockenlauf ist Standard (tun=False).
    Gibt {"geprueft", "nachgetragen", "ohne_zeit"}.
    """
    from datetime import datetime
    aus = {"geprueft": 0, "nachgetragen": 0, "ohne_zeit": 0}
    try:
        r = client.search(index=index, size=500, body={
            "query": {"bool": {"must_not": [{"exists": {"field": "first_seen"}}]}},
            "_source": ["updated_at", "zuletzt_aktiv", "last_seen",
                        "praesenz", "first_seen", "hostname"]})
        hits = r.get("hits", {}).get("hits", [])
    except Exception as e:
        print(f"[t636] backfill: {str(e)[:80]}", flush=True)
        return aus

    def _d(w):
        try:
            return datetime.fromisoformat(str(w).replace("Z", "+00:00"))
        except Exception:
            return None

    for h in hits:
        s_ = h.get("_source") or {}
        aus["geprueft"] += 1
        zeit = None
        for feld in ("updated_at", "zuletzt_aktiv", "last_seen"):
            zeit = _d(s_.get(feld))
            if zeit:
                break
        if zeit is None:
            p = s_.get("praesenz") or {}
            if isinstance(p, dict):
                zeit = _d(p.get("zuletzt"))
        if zeit is None:
            aus["ohne_zeit"] += 1
            continue
        aus["nachgetragen"] += 1
        if tun:
            doc = {"first_seen": zeit.isoformat()}
            if not s_.get("last_seen"):
                doc["last_seen"] = zeit.isoformat()
            try:
                client.update(index=index, id=h["_id"],
                              body={"doc": doc}, refresh=False)
            except Exception as e:
                print(f"[t636] {h['_id']}: {str(e)[:60]}", flush=True)
    return aus


def _fz(w):
    """Zeitstempel -> aware datetime oder None."""
    from datetime import datetime, timezone
    if not w:
        return None
    try:
        d = datetime.fromisoformat(str(w).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except Exception:
        return None


def reparatur_first_seen(client, tun=False, index="ndr-assets",
                         fund_index="ndr-findings",
                         inventar_index="ndr-inventory"):
    """Einmalige Reparatur: first_seen aus dem aeltesten Beleg.

    Belege: UniFi-first_seen (`praesenz.erste_verbindung`), aeltester
    Fund, aeltestes Inventar. `tun=False` ist Trockenlauf und schreibt
    nichts. Rueckgabe: {"geprueft", "kandidaten": [...], "geaendert"}.
    """
    aus = {"geprueft": 0, "kandidaten": [], "geaendert": 0}
    try:
        r = client.search(index=index, size=2000, body={
            "query": {"match_all": {}},
            "_source": ["asset_key", "ip", "ip_alt", "mac", "macs",
                        "hostname", "hostname_override", "first_seen",
                        "praesenz", "unifi", "sources"]})
        assets = [h for h in (r.get("hits") or {}).get("hits") or []]
    except Exception as e:
        print(f"[reparatur] Assets nicht lesbar: {str(e)[:100]}", flush=True)
        aus["fehler"] = "Assets nicht lesbar"
        return aus

    def kennungen(s):
        out = set()
        for feld in ("asset_key", "ip"):
            if s.get(feld):
                out.add(str(s[feld]).strip().lower())
        for feld in ("ip_alt", "macs"):
            for x in (s.get(feld) or []):
                if x:
                    out.add(str(x).strip().lower())
        if s.get("mac"):
            out.add(str(s["mac"]).strip().lower())
        return out

    id_map = {}
    quellen_s = []
    for h in assets:
        s = h.get("_source") or {}
        s["_id"] = h.get("_id")
        quellen_s.append(s)
        for k in kennungen(s):
            id_map.setdefault(k, []).append(s)

    # aeltester Fund
    fund_min = {}
    try:
        r = client.search(index=fund_index, size=10000, body={
            "sort": [{"ts": "asc"}],
            "_source": ["asset_id", "ts", "erkannt_am"]})
        for h in (r.get("hits") or {}).get("hits") or []:
            s = h.get("_source") or {}
            aid = str(s.get("asset_id") or "").strip().lower()
            d = _fz(s.get("ts") or s.get("erkannt_am"))
            if aid and d and (aid not in fund_min or d < fund_min[aid]):
                fund_min[aid] = d
    except Exception as e:
        print(f"[reparatur] Funde nicht lesbar: {str(e)[:100]}", flush=True)
    # aeltestes Inventar
    inv_min = {}
    try:
        r = client.search(index=inventar_index, size=10000, body={
            "sort": [{"ts": "asc"}],
            "_source": ["asset_id", "ip", "ts"]})
        for h in (r.get("hits") or {}).get("hits") or []:
            s = h.get("_source") or {}
            for feld in ("asset_id", "ip"):
                aid = str(s.get(feld) or "").strip().lower()
                d = _fz(s.get("ts"))
                if aid and d and (aid not in inv_min or d < inv_min[aid]):
                    inv_min[aid] = d
    except Exception as e:
        print(f"[reparatur] Inventar nicht lesbar: {str(e)[:100]}",
              flush=True)

    from datetime import timezone
    for s in quellen_s:
        aus["geprueft"] += 1
        key = str(s.get("asset_key") or s.get("_id") or "")
        if not key:
            continue
        fs_alt = _fz(s.get("first_seen"))
        belege = []
        pz = s.get("praesenz") or {}
        if isinstance(pz, dict) and pz.get("erste_verbindung"):
            belege.append((_fz(pz.get("erste_verbindung")), "unifi"))
        uni = s.get("unifi") or {}
        if isinstance(uni, dict) and uni.get("first_seen"):
            belege.append((_fz(uni.get("first_seen")), "unifi"))
        for ident in kennungen(s):
            if ident in fund_min:
                belege.append((fund_min[ident], "fund"))
            if ident in inv_min:
                belege.append((inv_min[ident], "inventar"))
        belege = [(d, q) for d, q in belege if d]
        if not belege:
            continue
        neu, quelle = min(belege, key=lambda x: x[0])
        if fs_alt and neu >= fs_alt:
            continue
        eintrag = {"asset_key": key,
                   "hostname": s.get("hostname_override")
                   or s.get("hostname") or "",
                   "first_seen_alt": s.get("first_seen") or "",
                   "first_seen_neu": neu.astimezone(timezone.utc).isoformat(),
                   "quelle": quelle}
        aus["kandidaten"].append(eintrag)
        print(f"[reparatur] {key}: first_seen {eintrag['first_seen_alt']} "
              f"-> {eintrag['first_seen_neu']} ({quelle})", flush=True)
        if tun:
            try:
                client.update(index=index, id=s.get("_id") or key,
                              body={"doc": {
                                  "first_seen": eintrag["first_seen_neu"]}},
                              refresh=False)
                aus["geaendert"] += 1
            except Exception as e:
                print(f"[reparatur] {key}: {str(e)[:80]}", flush=True)
    return aus


# ein Heimnetz ist nicht immer 10/8. FRITZ!Box und Proxmox liefern
# echte 192.0.2.x.x; der oeffentliche Export schreibt diese zwar zu
# 192.0.2.x um, die Erkennung muss aber beide Netze kennen.
# bei 192.0.2.x sonst gar nichts, weil der Standardfilter alles wegwirft.
STANDARD_CIDR = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,192.0.2.0/24"
HEIMNETZ_CIDR = "192.168.0.0/16"


def _im_prefix(ip, cidr):
    """Wie fritzbox.im_prefix - hier lokal, damit das Modul allein steht.

    : mehrere Bereiche, durch Komma getrennt, sind erlaubt. Ohne
    Konfiguration gilt der Standard inklusive 192.168.0.0/16; das Heimnetz
    wird auch dann erkannt, wenn eine aeltere INTERNAL_CIDR nur 10/8 nennt.
    """
    if not ip:
        return False
    if not cidr:
        cidr = STANDARD_CIDR
    for teil in str(cidr).split(","):
        if _im_einem_prefix(ip, teil.strip()):
            return True
    # 192.0.2.x.x ist der Heimnetz-Standard (FRITZ!Box/Proxmox). Nie
    # wegfiltern, nur weil eine alte Konfiguration es nicht auffuehrt.
    return _im_einem_prefix(ip, HEIMNETZ_CIDR)


def _im_einem_prefix(ip, cidr):
    if not ip or not cidr or "/" not in str(cidr):
        return False
    netz, bits = str(cidr).split("/", 1)
    try:
        bits = int(bits)
        a = [int(x) for x in str(ip).split(".")]
        b = [int(x) for x in str(netz).split(".")]
    except ValueError:
        return False
    if len(a) != 4 or len(b) != 4:
        return False
    if any(x < 0 or x > 255 for x in a + b):
        return False
    # -13: GEMESSEN - bei `/33` wurde `32 - bits` negativ, und

    # Python wirft bei einer negativen Verschiebung. Ein Tippfehler in
    # der Konfiguration brach den Lauf ab.
    if not (0 <= bits <= 32):
        return False
    maske = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    ia = (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]
    ib = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    return (ia & maske) == (ib & maske)
