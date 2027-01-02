"""Produktnamen angleichen: 'Apache httpd' (CPE) vs 'HTTP Server' (KEV).

Hermes' Testfall: Apache httpd 2.4.49 und CVE-2021-41773. Der Eintrag existiert
in KEV, aber unter dem Produktnamen "HTTP Server" - nicht "httpd". Der einfache
Teilstring-Vergleich findet ihn nicht.

Das ist keine Ausnahme, das ist der Normalfall: CPE-Namen und KEV-Namen
unterscheiden sich fast immer.
"""
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/app")
from opensearchpy import OpenSearch
import feeds
import versionsbezug

# CPE-Produkt -> KEV-Produktnamen (alle Schreibweisen, die vorkommen)
PRODUKT_ALIAS = {
    "httpd": ["http server", "http_server", "httpd", "apache http server"],
    "http_server": ["http server", "http_server", "httpd"],
    "openssh": ["openssh"],
    "nginx": ["nginx"],
    "tomcat": ["tomcat"],
    "struts": ["struts"],
    "log4j": ["log4j2", "log4j"],
    "exchange": ["exchange server", "exchange"],
    "sharepoint": ["sharepoint", "sharepoint server"],
    "iis": ["internet information services", "iis"],
}

# Hersteller ebenfalls angleichen
HERSTELLER_ALIAS = {
    "apache": ["apache"],
    "openbsd": ["openbsd", "openssh"],
    "microsoft": ["microsoft"],
    "cisco": ["cisco"],
    "oracle": ["oracle"],
    "google": ["google", "chromium"],
    "apple": ["apple"],
    "adobe": ["adobe"],
    "linux": ["linux"],
}

c = OpenSearch([{"host": "opensearch", "port": 9200}])
VULN = "ndr-vulns"


def namen_fuer(hersteller, produkt):
    """Alle KEV-Schreibweisen, die zu diesem CPE passen koennen."""
    h = (hersteller or "").lower()
    p = (produkt or "").lower()
    h_liste = HERSTELLER_ALIAS.get(h, [h])
    p_liste = PRODUKT_ALIAS.get(p, [p])
    return h_liste, p_liste


def passt(kv, kp, h_liste, p_liste):
    """Passt ein KEV-Eintrag zu diesem CPE?"""
    kv, kp = (kv or "").lower(), (kp or "").lower()
    if not kv or not kp:
        return False
    if not any(x in kv or kv in x for x in h_liste if x):
        return False
    if not any(x in kp or kp in x for x in p_liste if x):
        return False
    return True


def zuordnen_mit_alias(client):
    """Zuordnung mit Namensangleichung."""
    kev = feeds.lade_kev()
    jetzt = datetime.now(timezone.utc).isoformat()

    r = client.search(index=VULN, body={
        "size": 300,
        "query": {"bool": {"must": [
            {"term": {"quelle": "scan"}},
            {"exists": {"field": "cpe"}},
        ]}},
        "_source": ["asset_id", "port", "protocol", "cpe", "version", "product"],
    })
    dienste = [h["_source"] for h in r["hits"]["hits"]]

    treffer = {}
    for d in dienste:
        cpe = (d.get("cpe") or "").replace("cpe:/", "cpe:2.3:")
        teile = cpe.split(":")
        if len(teile) < 5:
            continue
        hersteller, produkt = teile[3], teile[4]
        h_liste, p_liste = namen_fuer(hersteller, produkt)

        for cve, info in kev["cves"].items():
            if passt(info.get("vendor"), info.get("product"), h_liste, p_liste):
                treffer.setdefault((d["asset_id"], d["port"]), []).append({
                    "cve": cve, "info": info, "dienst": d,
                })

    print(f"=== {len(treffer)} Dienste mit KEV-Treffer ===")
    for (asset, port), liste in treffer.items():
        print(f"  {asset}:{port}:")
        for t in liste:
            print(f"    {t['cve']}: {t['info'].get('product')}")

    # Schreiben
    n = 0
    for (asset, port), liste in treffer.items():
        for t in liste:
            d = t["dienst"]
            version = (d.get("version") or "").split()[0]
            os_text = ""
            try:
                _a = client.get(index="ndr-assets", id=asset)
                os_text = str((_a.get("_source") or {}).get("os") or "")
            except Exception:
                os_text = ""
            status, grund = versionsbezug.betroffen(
                t["info"].get("name", ""), version,
                os_text=os_text, cve=t.get("cve"))
            doc = {
                "asset_id": asset, "port": port, "cve": t["cve"],
                "cvss": None, "epss": None,
                "kev": True, "kev_detail": t["info"],
                "product": d.get("product"), "version": d.get("version"),
                "cpe": d.get("cpe"),
                "match": ("KEV: Version betroffen" if status
                          else "KEV: Produkt betroffen, Version ungeprueft"),
                "versionsbezug": grund,
                "versionsbezug_status": ("betroffen" if status else "ungeprueft"),
                "quelle": "scan",
                "first_seen": jetzt, "last_seen": jetzt,
            }
            try:
                client.index(index=VULN, id=f"{asset}|{port}|{t['cve']}",
                             body=doc, refresh=False)
                n += 1
            except Exception as e:
                print(f"  {t['cve']}: {str(e)[:60]}")
    client.indices.refresh(index=VULN)
    print(f"\n{n} Dokumente geschrieben")
    return treffer


if __name__ == "__main__":
    zuordnen_mit_alias(c)
