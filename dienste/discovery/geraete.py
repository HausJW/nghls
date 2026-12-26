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
            "_source": ["mac", "ip", "hostname", "sources", "first_seen"]})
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
                "query": {"terms": {"ip": ips}},
                "_source": ["mac", "ip", "hostname", "role", "sources",
                            "first_seen"]})
            for h in r.get("hits", {}).get("hits", []):
                q = h.get("_source") or {}
                a = str(q.get("ip") or "")
                if a and not q.get("mac"):
                    # Nur Dokumente OHNE MAC: ein vorhandenes MAC-Dokument
                    # ist schon ueber `bestand` erfasst.
                    ip_bestand[a] = (h["_id"], q)
        except Exception as e:
            # Kein harter Abbruch: `bestand` ueber MAC ist die
            # verbindlichere Suche. Aber sagen, statt schweigen.
            print(f"[t119] IP-Abgleich nicht lesbar: {str(e)[:80]}",
                  flush=True)

    for mac, ip, aktiv, name in (hosts or []):
        mac = str(mac or "").strip().lower()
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
            # (openvas 02:e5:72:f9:39:f7).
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
        if ip_alt and alt is None:
            alt_id, alt_src = ip_alt
            # das reichere Dokument gewinnt die Felder. `unknown`

            # darf ein `workstation` nicht ueberschreiben, und first_seen
            # bleibt das aeltere.
            doc.pop("role", None)
            for feld in ("role", "hostname", "first_seen"):
                if alt_src.get(feld) and not doc.get(feld):
                    doc[feld] = alt_src[feld]
            if alt_src.get("first_seen"):
                doc["first_seen"] = alt_src["first_seen"]
            q = list(alt_src.get("sources") or [])
            if quelle not in q:
                q.append(quelle)
            doc["sources"] = q
            if alt_src.get("ip") and not doc.get("ip"):
                doc["ip"] = alt_src["ip"]
            # Altes Dokument loeschen, neues mit MAC-Schluessel schreiben.
            try:
                client.delete(index=index, id=alt_id, ignore=[404])
                z["aufgegangen"] = z.get("aufgegangen", 0) + 1
                print(f"[t119] {alt_id} in {mac} aufgegangen "
                      f"(IP {ip})", flush=True)
            except Exception as e:
                print(f"[t119] {alt_id} nicht geloescht: {str(e)[:70]}",
                      flush=True)
            alt = None

        if alt:
            alt_id, alt_src = alt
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
                doc.pop("ip", None)
            if alt_src.get("role"):
                doc.pop("role", None)
            # first_seen bleibt das aeltere (einmal), last_seen

            # wird bei jedem Update gesetzt.
            if alt_src.get("first_seen"):
                doc["first_seen"] = alt_src["first_seen"]
            _war_da = True
            ziel_id = alt_id
        else:
            _war_da = False
            ziel_id = _asset_key(mac, ip)
            doc["asset_key"] = ziel_id
            doc.setdefault("role", "unknown")

        # -15: GEMESSEN - vorher stand `z["neu"] += 1` hier oben,

        # im Erfolgsfall UND im Fehlerfall. Der Bericht zeigte dann
        # "neu: 1" und "fehler: 1" fuer dasselbe Geraet.
        if trockenlauf:
            # Im Trockenlauf wird nichts geschrieben, aber gezaehlt -
            # das ist der Zweck.
            z["ergaenzt" if _war_da else "neu"] += 1
            continue
        try:
            client.update(index=index, id=ziel_id, body={
                "doc": doc, "doc_as_upsert": True})
            # -15: JETZT zaehlen - das Dokument ist geschrieben.

            z["ergaenzt" if _war_da else "neu"] += 1
        except Exception as e:
            print(f"[t119] {ziel_id}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
    return z


def backfill_first_seen(client, index="ndr-assets", tun=False):
    """: bestehende Assets ohne first_seen nachtragen.


    GEMESSEN - openvas (02:e5:72:f9:39:f7, Proxmox) hatte kein first_seen,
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


# ein Heimnetz ist nicht immer 10/8. FRITZ!Box und Proxmox liefern

# bei 192.0.2.x sonst gar nichts, weil der Standardfilter alles wegwirft.
STANDARD_CIDR = "10.0.0.0/8,172.16.0.0/12,192.0.2.0/24"


def _im_prefix(ip, cidr):
    """Wie fritzbox.im_prefix - hier lokal, damit das Modul allein steht.

    : mehrere Bereiche, durch Komma getrennt, sind erlaubt.

    """
    if not ip or not cidr:
        return False
    for teil in str(cidr).split(","):
        if _im_einem_prefix(ip, teil.strip()):
            return True
    return False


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
