""" Punkt 3: Reste im Bestand mit Beleg.


DREI FUNDE, alle am 22.11. nachgeprueft:

1. migr-test-a (192.0.2.10, role=workstation)
   Ein Testgeraet aus einer Migration. 192.0.2.0/24 ist kein Netz, das
   wir betreiben - geprueft gegen die UniFi-Netzliste.

2. 109.192.12.199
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
    """Ein Testgeraet aus dem Bestand. Ohne `tun` nur die Anzeige."""
    if not doc_id:
        return False
    if not tun:
        return "waere_geloescht"
    try:
        client.delete(index=index, id=doc_id)
        return "geloescht"
    except Exception as e:
        print(f"[t124] loeschen {doc_id}: {str(e)[:70]}", flush=True)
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
