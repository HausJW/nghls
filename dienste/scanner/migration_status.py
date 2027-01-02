import os
#!/usr/bin/env python3
""": `status: open` -> `status: offen`. Einmalig.


GEMESSEN: 2.216 mal `offen`, 552 mal `open`.
Beide bedeuten dasselbe; ein Filter auf `offen` verliert 552 Funde.

Trockenlauf ist die Vorgabe.
"""
import sys

from opensearchpy import OpenSearch

INDEX = "ndr-schwachstellen"


def zaehle(client):
    return {
        "offen": client.count(index=INDEX,
                              body={"query": {"term": {"status": "offen"}}})["count"],
        "open": client.count(index=INDEX,
                             body={"query": {"term": {"status": "open"}}})["count"],
    }


def migriere(client, tun=False):
    if not tun:
        return 0
    r = client.update_by_query(index=INDEX, body={
        "query": {"term": {"status": "open"}},
        "script": {"source": "ctx._source.status = 'offen'"}},
        refresh=True, conflicts="proceed", slices="auto")
    return int(r.get("updated") or 0)


def main():
    client = OpenSearch([{"host": os.getenv("OS_HOST", "127.0.0.1"),
                          "port": int(os.getenv("OS_PORT", "9200"))}],
                        timeout=120)
    vor = zaehle(client)
    print(f"vorher:  offen={vor['offen']}  open={vor['open']}")
    if "echt" not in sys.argv:
        print("Trockenlauf - nichts geaendert. Mit 'echt' ausfuehren.")
        return
    n = migriere(client, tun=True)
    nach = zaehle(client)
    print(f"{n} umgeschrieben")
    print(f"nachher: offen={nach['offen']}  open={nach['open']}")


if __name__ == "__main__":
    main()
