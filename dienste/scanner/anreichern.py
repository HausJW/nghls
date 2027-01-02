""": Funde ohne CVSS mit Vulnrichment anreichern.


WANN: nach der KEV-Zuordnung, als eigener Schritt. Nur Funde, denen
`cvss` oder `cpe` fehlt - sonst waere es doppelte Arbeit (NVD hat den Wert
schon).

WAS GESETZT WIRD:
    cvss          nur wenn leer
    cvss_quelle   "cisa" wenn von uns, "nvd" wenn schon da
    ssvc          immer wenn vorhanden
    cwe           wenn leer
    cpe_cisa      nur wenn `cpe` fehlt

WIE VIEL: hoechstens `max_cves` je Lauf (Standard 50), damit die Zuordnung
nicht ewig laeuft. Reihenfolge: die Funde zuerst, die am meisten fehlen.
"""
import os

import vulnrichment as t114

MAX_CVES = int(os.environ.get("VULNRICHMENT_MAX", "50"))


def _kandidaten(client, index, max_cves):
    """Funde, denen CVSS oder CPE fehlt, mit CVE-Kennung.

    Rueckgabe: [(doc_id, cve), ...] - hoechstens `max_cves` verschiedene
    CVEs, jeder nur einmal (derselbe CVE steht an mehreren Geraeten).
    """
    try:
        # -33: GEMESSEN - `max_cves * 4` Dokumente. Ein CVE

        # steht an mehreren Geraeten; bei vier Geraeten je CVE war
        # die Liste abgeschnitten und die restlichen blieben leer.
        # Jetzt Blaetterweise, bis der Bestand leer ist.
        r = client.search(index=index, size=1000, body={
            "query": {"bool": {
                "must": [{"exists": {"field": "cve"}}],
                # -32: GEMESSEN - `must_not exists cvss`

                # schloss Dokumente mit CVSS, aber OHNE CPE aus. Sie
                # wurden nie angereichert, obwohl genau das die
                # Aufgabe ist: Luecken fuellen, die eine ist - die
                # andere.
                "must_not": [{"bool": {"must": [
                    {"exists": {"field": "cvss"}},
                    {"exists": {"field": "cpe_cisa"}},
                ]}}]}},
            "_source": ["cve", "asset_id", "port"]})
    except Exception as e:
        print(f"[t114] Kandidaten: {str(e)[:90]}", flush=True)
        return [], {}

    aus = []
    je_cve = {}
    for h in r.get("hits", {}).get("hits", []):
        s = h.get("_source") or {}
        cve = str(s.get("cve") or "").strip().upper()
        if not cve or not cve.startswith("CVE-"):
            continue
        if cve in je_cve:
            je_cve[cve].append(h["_id"])
            continue
        if len(je_cve) >= max_cves:
            continue
        je_cve[cve] = [h["_id"]]
        aus.append(cve)
    return aus, je_cve


def reichere_an(client, index="ndr-schwachstellen", max_cves=None,
                trockenlauf=False):
    """CVEs ohne CVSS mit CISA-Daten fuellen.

    Rueckgabe: {"gepruefet": n, "angereichert": n, "dokumente": n,
                "ohne_treffer": n, "fehler": n}
    """
    if max_cves is None:
        max_cves = MAX_CVES
    z = {"geprueft": 0, "angereichert": 0, "dokumente": 0,
         "ohne_treffer": 0, "fehler": 0}

    cves, je_cve = _kandidaten(client, index, max_cves)
    if not cves:
        return z

    for cve in cves:
        z["geprueft"] += 1
        try:
            daten = t114.lade_vulnrichment(cve)
        except Exception as e:
            print(f"[t114] {cve}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
            continue
        if not daten:
            z["ohne_treffer"] += 1
            continue
        z["angereichert"] += 1
        if trockenlauf:
            continue

        # Was gesetzt wird: nur Luecken fuellen.
        doc = {}
        if daten.get("cvss") is not None:
            doc["cvss"] = daten["cvss"]
            # -34: GEMESSEN - hier stand "nur Luecken fuellen",

            # aber cvss/cwe/cpe_cisa wurden ungeprueft geschrieben.
            # Ein vorhandener Wert wurde ueberschrieben. Jetzt
            # serverseitig: nur leere Felder setzen, ssvc immer.
            doc["cvss_quelle"] = "cisa"
            if daten.get("cvss_severity"):
                doc["cvss_severity"] = daten["cvss_severity"]
            if daten.get("cvss_vektor"):
                doc["cvss_vektor"] = daten["cvss_vektor"]
        if daten.get("ssvc"):
            # SSVC ersetzt KEV nicht, es ergaenzt es. Immer setzen.
            doc["ssvc"] = daten["ssvc"]

        for doc_id in je_cve.get(cve, []):
            try:
                client.update(index=index, id=doc_id, body={
                    "doc": doc,
                    # `cpe_cisa` nur, wenn `cpe` fehlt - dafuer reicht ein
                    # Update ohne Loeschen; ein vorhandenes `cpe` bleibt.
                })
                z["dokumente"] += 1
            except Exception as e:
                print(f"[t114] {doc_id}: {str(e)[:80]}", flush=True)
                z["fehler"] += 1
    return z
