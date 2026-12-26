#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" - CVE-Feed (NVD) von der Kommandozeile laden.


`scanner/feeds_nvd.py` ist eine BIBLIOTHEK, kein Skript: es hat kein
`__main__` und kein argparse, nur `aktualisiere(client, ...)`. Dieses
kleine Programm ist der Einstiegspunkt, den der Host-Auftrag aufruft.

Kein opensearchpy auf dem Host (gemessen) - ein schlanker HTTP-Ersatz
genuegt: `feeds_nvd` braucht .index() und .count().

Aufruf:
    python3 scanner/feeds_laden.py [--recent] [--trocken]
"""
import argparse
import base64
import json
import os
import sys
import urllib.request

HIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HIER)

_BASIS = "http://%s:%s" % (os.getenv("OS_HOST", "opensearch"),
                           os.getenv("OS_PORT", "9200"))
_KOPF = {"Content-Type": "application/json"}
_u = os.getenv("OS_USER", "")
_p = os.getenv("OS_PASS", "")
if _u:
    _KOPF["Authorization"] = "Basic " + base64.b64encode(
        ("%s:%s" % (_u, _p)).encode()).decode()


def _ruf(pfad, koerper=None, methode=None):
    daten = json.dumps(koerper).encode() if koerper is not None else None
    r = urllib.request.Request(_BASIS + pfad, data=daten, headers=_KOPF,
                               method=methode or ("POST" if daten else "GET"))
    with urllib.request.urlopen(r, timeout=120) as a:
        return json.loads(a.read() or b"{}")


class KleinerClient:
    """Was `feeds_nvd` braucht: index() und count().

    : `feeds_nvd` schreibt EINZELN - ein HTTP-Aufruf je CVE. Bei

    250.000 CVEs sind das 250.000 Aufrufe; das laeuft stundenlang und sieht
    aus wie ein Haenger (gemessen: Prozess schlafend, eine offene
    Verbindung, CPU-Zeit waechst nicht).

    Also sammeln und als _bulk schicken. Ab BULK_AB Groesse wird
    geschrieben; `flush()` am Ende holt den Rest.
    """

    BULK_AB = 500

    def __init__(self):
        self._puffer = []
        self._fehler = 0   # -37


    def index(self, index=None, body=None, doc_type=None, id=None, **kw):
        self._puffer.append((index, id, body or {}))
        if len(self._puffer) >= self.BULK_AB:
            self.flush()
        return {"result": "queued"}

    def flush(self):
        if not self._puffer:
            return
        zeilen = []
        for index, doc_id, body in self._puffer:
            kopf = {"index": {"_index": index}}
            if doc_id:
                kopf["index"]["_id"] = doc_id
            zeilen.append(json.dumps(kopf, ensure_ascii=False))
            zeilen.append(json.dumps(body, ensure_ascii=False))
        daten = ("\n".join(zeilen) + "\n").encode()
        r = urllib.request.Request(
            _BASIS + "/_bulk", data=daten,
            headers=dict(_KOPF, **{"Content-Type": "application/x-ndjson"}),
            method="POST")
        with urllib.request.urlopen(r, timeout=300) as a:
            antwort = json.loads(a.read() or b"{}")
        # -36/37: GEMESSEN - der Puffer wurde IMMER geleert,

        # auch wenn der Bulk Schreibfehler meldete. Und die Fehler
        # landeten nur auf stderr: main() konnte Exitcode 0 liefern,
        # obwohl nichts geschrieben war.
        # Jetzt: abgelehnte Eintraege bleiben im Puffer, und der
        # Fehler wird gezaehlt, damit der Aufrufer ihn sieht.
        if antwort.get("errors"):
            behalten = []
            for (index, doc_id, body), item in zip(
                    list(self._puffer), antwort.get("items") or []):
                if list(item.values())[0].get("error"):
                    behalten.append((index, doc_id, body))
            self._fehler += len(self._puffer) - len(behalten)
            print(f"[bulk] {len(self._puffer) - len(behalten)} Fehler "
                  f"beim Schreiben, {len(behalten)} bleiben im Puffer",
                  file=sys.stderr)
            self._puffer = behalten
        else:
            self._puffer = []

    def count(self, index=None, body=None, **kw):
        return _ruf("/%s/_count" % index, body or {})

    @property
    def indices(self):
        """`feeds_nvd` ruft client.indices.refresh(index=...) vor dem Zaehlen."""
        aussen = self

        class _Indices:
            def refresh(self, index=None, **kw):
                return _ruf("/%s/_refresh" % index, None, "POST")

            def exists(self, index=None, **kw):
                try:
                    _ruf("/%s" % index)
                    return True
                except Exception:
                    return False

            def create(self, index=None, body=None, **kw):
                return _ruf("/%s" % index, body or {}, "PUT")

            def delete(self, index=None, **kw):
                return _ruf("/%s" % index, None, "DELETE")

        return _Indices()


def main():
    p = argparse.ArgumentParser(description="NVD-Feed laden")
    p.add_argument("--recent", action="store_true",
                   help="nur der 2-Stunden-Feed")
    p.add_argument("--trocken", action="store_true",
                   help="nichts schreiben, nur zeigen")
    p.add_argument("--jahre", default=None,
                   help="Komma-Liste, z. B. 2024,2025")
    a = p.parse_args()

    try:
        import feeds_nvd as N
    except Exception as e:
        print(f"feeds_nvd nicht ladbar: {e}", file=sys.stderr)
        return 2

    client = None
    if not a.trocken:
        try:
            _ruf("/_cluster/health")
        except Exception as e:
            print(f"OpenSearch nicht erreichbar ({_BASIS}): {e}",
                  file=sys.stderr)
            return 3
        client = KleinerClient()

    jahre = None
    if a.jahre:
        jahre = [int(x.strip()) for x in a.jahre.split(",") if x.strip()]

    print("NVD-Feed laden ...", flush=True)
    try:
        r = N.aktualisiere(client, jahre=jahre, recent=a.recent)
    except Exception as e:
        print(f"Abruf gescheitert: {e}", file=sys.stderr)
        return 4

    if client is not None:
        client.flush()
        _ruf("/%s/_refresh" % (r or {}).get("index", "ndr-cve-feed"),
             None, "POST")

    print(json.dumps({k: v for k, v in (r or {}).items() if k != "fehler"},
                     ensure_ascii=False))
    fehler = (r or {}).get("fehler") or []
    if fehler:
        print(f"{len(fehler)} Fehler beim Laden", file=sys.stderr)
        for f in fehler[:5]:
            print(f"  {f}", file=sys.stderr)
        return 5
    return 0


if __name__ == "__main__":
    sys.exit(main())
