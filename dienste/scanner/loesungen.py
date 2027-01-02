# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Loesung je Betriebssystem - Distributions- und KB-Angaben.


DAS PROBLEM:
    Im Reiter "Loesung" steht heute die Upstream-Version (10.6p2). Fuer
    Debian heisst die relevante Angabe aber 10.0p1-7+deb13u4, fuer Ubuntu
    eine andere, fuer Windows ein KB.

GEMESSEN (23.11. gegen die echten Quellen):

  Debian  https://security-tracker.debian.org/tracker/data/json  (89 MB!)
          JSON: {paket: {CVE: {description, releases: {suite: {...}}}}}
          je Suite: status (open|resolved), fixed_version, repositories
          -> Fuer CVE-2026-123158: trixie 1:10.0p1-7+deb13u4 (open),
             bookworm 1:9.2p1-2+deb12u10 (open), sid 1:10.6p2-1 (resolved)

  Ubuntu  https://ubuntu.com/security/cves/<CVE>.json     (5 KB)
          JSON: {status, notices_ids, packages: [{name, statuses: [...]}]}
          je Status: release_codename, status, description
          -> Der alte Pfad /security/CVE-...json gibt 404.

  MSRC    https://api.msrc.microsoft.com/cvrf/v3.0/updates  (55 KB)
          JSON: {value: [{ID, Alias, DocumentTitle, CvrfUrl}]}
          Die KBs stehen NICHT hier - je Update muss das CVRF geholt werden.
          Deshalb: nur fuer CVEs, die im Bestand als Windows erkannt sind.

WAS HIER NICHT PASSIERT:
    * Kein Raten. Fehlt eine Quelle, bleibt `loesungen` leer und
      `loesung_quelle` sagt warum.
    * Kein 89-MB-Abzug je CVE. Debian wird EINMAL geholt und im Speicher
      gehalten; danach ist jede Frage ein Woerterbuchzugriff.
    * Kein Massenabzug bei Windows. Ein CVRF je Update, nur wenn noetig.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

DEBIAN_JSON = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_JSON = "https://ubuntu.com/security/cves/{cve}.json"
MSRC_UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_CVRF = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{id}"

TIMEOUT_S = 60
PAUSE_S = 0.5

# Debian-Suiten, die uns interessieren - in dieser Reihenfolge.
# sid/forky sind Entwicklerzweige; fuer einen Betrieb zaehlen
# stable/oldstable/backports/security.
DEBIAN_REIHENFOLGE = ("trixie", "trixie-security", "bookworm",
                      "bookworm-security", "bookworm-backports",
                      "forky", "sid")

# Nur so viele Suiten je CVE - sonst wird die Liste unlesbar.
MAX_SUITEN = 4


def _hole(url, timeout=TIMEOUT_S):
    """Eine URL holen und als JSON lesen. Gibt (daten, fehler)."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as f:
            return json.load(f), ""
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, "kein Eintrag"
        if e.code == 429:
            raise
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, str(e)[:80]


class Debian:
    """Der Debian-Tracker. Ein Abzug, viele Fragen.

    Die Datei ist 89 MB. Sie wird beim ersten Zugriff geholt und im
    Speicher gehalten - nicht je CVE neu. `data/json` ist ein
    Gesamtabzug, kein Live-Endpunkt.
    """

    def __init__(self, pfad="/tmp/debian_tracker.json",
                 max_alter_s=7 * 86400):
        self.pfad = pfad
        self.max_alter_s = max_alter_s
        self._daten = None
        self._fehler = ""
        self._geladen_am = 0.0

    def _aus_datei(self):
        try:
            with open(self.pfad, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    def _alter(self):
        try:
            return time.time() - os.path.getmtime(self.pfad)
        except OSError:
            return None

    def daten(self):
        """Der ganze Tracker, einmal geholt und zwischengespeichert."""
        if self._daten is not None:
            return self._daten
        alter = self._alter()
        if alter is not None and alter < self.max_alter_s:
            d = self._aus_datei()
            if d:
                self._daten = d
                print(f"[t125] Debian-Tracker aus Datei "
                      f"({len(d)} Pakete, {alter / 3600:.0f} h alt)", flush=True)
                return d
        # Holt. 89 MB - das dauert. Fortschritt nicht anzeigen, es ist
        # ein Aufruf am Anfang eines Takts.
        try:
            os.makedirs(os.path.dirname(self.pfad), exist_ok=True)
            req = urllib.request.Request(DEBIAN_JSON)
            with urllib.request.urlopen(req, timeout=300) as f:
                roh = f.read()
            with open(self.pfad, "wb") as fh:
                fh.write(roh)
            d = json.loads(roh)
            self._daten = d
            print(f"[t125] Debian-Tracker geholt "
                  f"({len(roh) // 1048576} MB, {len(d)} Pakete)", flush=True)
            return d
        except Exception as e:
            self._fehler = str(e)[:80]
            print(f"[t125] Debian-Tracker nicht ladbar: {self._fehler}",
                  flush=True)
            return {}

    def loesungen(self, cve):
        """[(release, paket, version, status)] fuer ein CVE."""
        d = self.daten()
        if not d:
            return []
        cve = str(cve or "").strip().upper()
        aus = []
        for paket, cves in d.items():
            e = (cves or {}).get(cve)
            if not e:
                continue
            rel = (e.get("releases") or {})
            for suite in DEBIAN_REIHENFOLGE:
                if suite not in rel:
                    continue
                r = rel[suite] or {}
                version = r.get("fixed_version")
                if not version:
                    # Keine feste Version: die, die im Repo liegt. Das ist
                    # die EMPFEHLUNG, nicht der Fix - deshalb `status` mit.
                    repos = r.get("repositories") or {}
                    version = repos.get(suite) or next(
                        iter(repos.values()), None)
                if not version:
                    continue
                if str(version).strip() in ("0", "", "unfixed", "n/a"):
                    # Kein Paket in dieser Suite / nicht betroffen.
                    # Das ist ein Befund, keine Loesung.
                    continue
                aus.append({
                    "os": "debian",
                    "release": suite,
                    "paket": paket,
                    "version": version,
                    "status": r.get("status") or "",
                })
                if len(aus) >= MAX_SUITEN:
                    return aus
        return aus


_UNWICHTIG_CACHE = {}


def debian_unwichtig(cve):
    """Steht dieses CVE im Debian-Tracker auf urgency 'unimportant'?"""
    cve = str(cve or "").strip().upper()
    if not cve:
        return False
    if cve in _UNWICHTIG_CACHE:
        return _UNWICHTIG_CACHE[cve]
    try:
        d = Debian().daten()
        ergebnis = False
        for paket, cves in (d or {}).items():
            e = (cves or {}).get(cve)
            if not e:
                continue
            for suite, r in (e.get("releases") or {}).items():
                if str((r or {}).get("urgency") or "").lower() == "unimportant":
                    ergebnis = True
                    break
            if ergebnis:
                break
    except Exception:
        ergebnis = False
    _UNWICHTIG_CACHE[cve] = ergebnis
    return ergebnis


def ubuntu_loesungen(cve):
    """Loesungen und Befund aus ubuntu.com.

    Rueckgabe: (loesungen, befund, fehler)
        loesungen  [{os, release, paket, version, status}] - nur Releases,
                   bei denen eine Version zu installieren ist
        befund     "" | "nicht betroffen" | "keine Version fuer diese Releases"
        fehler     "" | "kein Eintrag" | "HTTP ..."

    "upstream" ist KEINE Distributionsangabe - der Auftrag will gerade
    nicht die Upstream-Version. Diese Zeile fliegt raus.
    """
    d, fehler = _hole(UBUNTU_JSON.format(cve=str(cve).strip().upper()))
    if d is None:
        return [], "", fehler

    aus = []
    alle_nicht_betroffen = True
    gesehen = False
    for paket in (d.get("packages") or []):
        name = paket.get("name")
        for st in (paket.get("statuses") or []):
            rel = st.get("release_codename") or ""
            status = st.get("status") or ""
            if rel == "upstream":
                continue
            gesehen = True
            if status in ("DNE", "ignored"):
                continue
            if status == "not-affected":
                continue
            alle_nicht_betroffen = False
            version = st.get("description") or ""
            if not version or status in ("needs-triage", "pending"):
                # Noch keine Version: das ist ein offener Punkt, keine Loesung.
                continue
            aus.append({
                "os": "ubuntu",
                "release": rel,
                "paket": name,
                "version": version,
                "status": status,
            })

    if aus:
        return aus[:MAX_SUITEN], "", ""
    if not gesehen:
        return [], "", "kein Eintrag"
    if alle_nicht_betroffen:
        return [], "nicht betroffen", ""
    return [], "keine Version fuer diese Releases", ""


class Msrc:
    """Windows-KB je CVE. Die KBs stehen im CVRF-Dokument je Update,
    nicht in der Uebersicht - deshalb wird je Update einmal geholt und
    das Ergebnis gehalten."""

    def __init__(self):
        self._updates = None
        self._cve_kb = {}
        self._fehler = ""

    def updates(self):
        if self._updates is not None:
            return self._updates
        d, fehler = _hole(MSRC_UPDATES, timeout=90)
        if d is None:
            self._fehler = fehler
            return []
        self._updates = d.get("value") or []
        return self._updates

    # 24 statt 6. Zwei Jahre monatlicher Updates; ein CVE von

    # Oktober steckt nicht in den sechs neuesten, wenn November schon da ist.
    def kb_fuer(self, cve, max_updates=24):
        """KB-Nummern fuer ein CVE. Sucht in den neuesten Updates.

        Die Uebersicht ist nach Datum sortiert (neueste zuerst). Ein CVE
        von vor Jahren waere in einem alten Update - deshalb die Grenze.
        """
        cve = str(cve or "").strip().upper()
        if cve in self._cve_kb:
            return self._cve_kb[cve]

        updates = self.updates()
        if not updates:
            return []
        # Die Liste kommt unsortiert vom Server. `CurrentReleaseDate`

        # ist ISO-8601, also vergleicht sich die Zeichenkette richtig -
        # ABER nur, wenn man tatsaechlich sortiert. Vorher stand hier
        # `sorted(...)` ohne Wirkung, weil ich die Liste genommen habe,
        # wie sie kam: 2026-Nov, 2026-Sep, 2026-Jul, 2024-Jun ...
        # Ein CVE von Oktober lag damit hinter Juli 2024.
        updates = sorted(
            updates,
            key=lambda u: str(u.get("CurrentReleaseDate") or ""),
            reverse=True)
        for u in updates[:max_updates]:
            doc, _ = _hole(MSRC_CVRF.format(id=u.get("ID")), timeout=90)
            if not doc:
                continue
            kbs = set()
            for vuln in (doc.get("Vulnerability") or []):
                ids = set()
                for c in (vuln.get("CVE") or "" for _ in [0]):
                    pass
                # CVE-Kennungen stehen unter CVE oder in Remarks
                for k in ("CVE", "Cve"):
                    if vuln.get(k):
                        ids.add(str(vuln[k]).upper())
                remark = str(vuln.get("Remediations") or "")
                if cve in remark:
                    ids.add(cve)
                for rem in (vuln.get("Remediations") or []):
                    txt = json.dumps(rem, ensure_ascii=False)
                    if cve in txt:
                        kb = re.search(r"KB\d{6,8}", txt)
                        if kb:
                            kbs.add(kb.group(0))
                if cve in ids:
                    for rem in (vuln.get("Remediations") or []):
                        kb = re.search(r"KB\d{6,8}",
                                       json.dumps(rem, ensure_ascii=False))
                        if kb:
                            kbs.add(kb.group(0))
            if kbs:
                self._cve_kb[cve] = sorted(kbs)
                return self._cve_kb[cve]
            time.sleep(0.2)
        self._cve_kb[cve] = []
        return []


# Singletons - der Takt laeuft lange, die Abzuege sollen einmal passieren.
_debian = None
_msrc = None


def debit():
    global _debian
    if _debian is None:
        _debian = Debian()
    return _debian


def msrc():
    global _msrc
    if _msrc is None:
        _msrc = Msrc()
    return _msrc


def loesungen_fuer(cve, os_hinweis=None):
    """Alle Loesungen zu einem CVE. Rueckgabe: (liste, quelle_text).

    `os_hinweis` ("windows"/"linux") spart den MSRC-Abruf bei Linux-Funden.
    """
    cve = str(cve or "").strip().upper()
    aus = []
    herkunft = []

    try:
        deb = debit().loesungen(cve)
        if deb:
            aus.extend(deb)
            herkunft.append(f"debian: {len(deb)}")
        else:
            herkunft.append("debian: kein Eintrag")
    except Exception as e:
        herkunft.append(f"debian: {str(e)[:40]}")

    try:
        ubu, befund, fehler = ubuntu_loesungen(cve)
        if ubu:
            aus.extend(ubu)
            herkunft.append(f"ubuntu: {len(ubu)}")
        else:
            herkunft.append(f"ubuntu: {befund or fehler or 'kein Eintrag'}")
    except Exception as e:
        herkunft.append(f"ubuntu: {str(e)[:40]}")

    # Windows nur, wenn der Fund danach aussieht. Ein Linux-CVE bei MSRC
    # zu suchen kostet einen CVRF-Abruf und bringt nie etwas.
    if str(os_hinweis or "").lower() in ("windows", "win", "microsoft", "kb"):
        try:
            kbs = msrc().kb_fuer(cve)
            for kb in kbs:
                aus.append({"os": "windows", "kb": kb})
            herkunft.append(f"windows: {len(kbs)}" if kbs
                            else "windows: kein Eintrag")
        except Exception as e:
            herkunft.append(f"windows: {str(e)[:40]}")
    else:
        herkunft.append("windows: nicht geprüft")

    return aus, "; ".join(herkunft)


# ------------------------------------------------------------ Schreiben
def rueckstand(client, index="ndr-schwachstellen"):
    """Wie viele echte CVEs haben keine Loesung? Eine count-Abfrage."""
    try:
        r = client.count(index=index, body={"query": {"bool": {
            "must": [{"prefix": {"cve": "CVE-"}}],
            "must_not": [
                {"exists": {"field": "loesungen"}},
                {"term": {"status": "zurueckgezogen"}},
            ]}}})
        return int(r.get("count") or 0)
    except Exception:
        return None


def kandidaten(client, index="ndr-schwachstellen", max_cves=60):
    """Funde ohne Loesung, mit CVE. Nur erreichbare Geraete.

    Rueckgabe: [(cve, [doc_ids])]
    """
    try:
        # NEUESTE ZUERST. Vorher sortierte Elasticsearch nach

        # _score - bei 2.439 gleich aussehenden Dokumenten eine beliebige,
        # aber stabile Reihenfolge. Der Takt bearbeitete damit immer
        # dieselben alten Funde, und neue warteten ~20 Tage.
        #
        # Zweites Kriterium: Windows vor Linux. Windows-KBs findet MSRC
        # zuverlaessig; bei alten Linux-CVEs gibt Debian oft "kein Eintrag".
        # Drittes: CVE alphabetisch - damit derselbe CVE mit mehreren
        # Funden zusammenbleibt (weniger API-Abrufe).
        # `stand` ist das Feld, das die Paket-Funde haben - und

        # das sind alle 2.439 offenen. `geprueft_am` setzt nur der
        # Port-Scan; nach ihm zu sortieren hiess, lauter gleiche Werte zu
        # sortieren.
        # Windows ZUERST. `asc` sortierte "Paket" vor "Patch" -

        # also Linux vor Windows, genau verkehrt. `desc` dreht es um.
        #
        # Danach `erkannt_am` (wird nie ueberschrieben, siehe pakete/job.py).
        # `stand` bleibt als Rueckfall: der Scanner schreibt ihn fuer den
        # ganzen Bestand neu, deshalb allein untauglich.
        sortierung = [
            {"etiketten": {"order": "desc", "missing": "_last"}},
            {"erkannt_am": {"order": "desc", "missing": "_last"}},
            {"stand": {"order": "desc", "missing": "_last"}},
            {"tag": {"order": "desc", "missing": "_last"}},
            {"cve": {"order": "asc", "missing": "_last"}},
        ]

        # Der CVE-Filter gehoert in die QUERY: die ersten Treffer sind
        # sonst Debian-Platzhalter (TEMP-...), und die Nachbearbeitung
        # wirft alles weg -> 0 Kandidaten.
        r = client.search(index=index, size=max_cves * 5, body={
            "query": {"bool": {
                "must": [{"exists": {"field": "cve"}}],
                "filter": [{"prefix": {"cve": "CVE-"}}],
                "must_not": [
                    {"exists": {"field": "loesungen"}},
                    {"term": {"status": "zurueckgezogen"}},
                ]}},
            "sort": sortierung,
            # der OS-Hinweis kommt aus dem FUND, nicht aus dem CVE.

            # Ohne ihn fragt loesungen_fuer() Windows nie.
            "_source": ["cve", "quelle", "etiketten", "paket"]})
    except Exception as e:
        print(f"[t125b] Kandidaten: {str(e)[:90]}", flush=True)
        return []

    aus, je_cve, os_je_cve = [], {}, {}
    for h in r.get("hits", {}).get("hits", []):
        s_ = h.get("_source") or {}
        cve = str(s_.get("cve") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        if cve in je_cve:
            je_cve[cve].append(h["_id"])
            # Ein Windows-Fund unter mehreren gewinnt: dann wird MSRC
            # gefragt, auch wenn ein Linux-Fund denselben CVE traegt.
            if _ist_windows(s_):
                os_je_cve[cve] = "windows"
            continue
        if len(je_cve) >= max_cves:
            continue
        je_cve[cve] = [h["_id"]]
        if _ist_windows(s_):
            os_je_cve[cve] = "windows"
        aus.append(cve)
    return [(c, je_cve[c], os_je_cve.get(c)) for c in aus]


def _ist_windows(src):
    """Ist dieser Fund ein Windows-Fund?

    Drei Merkmale, alle aus dem Dokument - kein Raten aus dem Hostnamen:
        quelle == "msrc"      der MSRC-Abgleich erzeugt nur Windows-Funde
        etiketten "Patch"     dito (aus pakete/msrc.py: als_befunde)
        paket "Windows-..."   der Paketname sagt es direkt
    """
    if str(src.get("quelle") or "").lower() in ("msrc", "patch"):
        return True
    etiketten = src.get("etiketten") or []
    if isinstance(etiketten, str):
        etiketten = [etiketten]
    if any(str(e).lower() == "patch" for e in etiketten):
        return True
    paket = str(src.get("paket") or "")
    return paket.lower().startswith("windows-")


def schreibe_loesungen(client, index="ndr-schwachstellen", max_cves=60,
                       trockenlauf=False):
    """Ein Lauf: Loesungen holen und an die Funde schreiben.

    Rueckgabe: {"geprueft", "mit_loesung", "ohne", "dokumente", "fehler"}
    """
    z = {"geprueft": 0, "mit_loesung": 0, "ohne": 0, "dokumente": 0,
         "fehler": 0, "offen_vorher": None, "offen_nachher": None}

    # der echte Rueckstand. Eine count-Abfrage, billig.

    z["offen_vorher"] = rueckstand(client, index)
    if z["offen_vorher"] == 0:
        # Nichts zu tun: keine HTTP-Anfragen an fremde APIs.
        return z

    kands = kandidaten(client, index, max_cves)
    for cve, doc_ids, os_hinweis in kands:
        z["geprueft"] += 1
        try:
            loes, quelle = loesungen_fuer(cve, os_hinweis=os_hinweis)
        except urllib.error.HTTPError:
            print("[t125b] 429 - Lauf abgebrochen, spaeter weiter", flush=True)
            z["fehler"] += 1
            break
        except Exception as e:
            print(f"[t125b] {cve}: {str(e)[:80]}", flush=True)
            z["fehler"] += 1
            continue

        if loes:
            z["mit_loesung"] += 1
        else:
            z["ohne"] += 1
        # Rueckstand mitzaehlen, damit der Bericht eine Zahl hat.

        z["offen_vorher"] = z.get("offen_vorher")

        doc = {"loesungen": loes, "loesung_quelle": quelle,
               "loesungen_geprueft_am": time.strftime(
                   "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if trockenlauf:
            continue
        for did in doc_ids:
            # Der Scanner schreibt denselben Fund parallel. Ein Konflikt
            # ist kein Fehler: die Loesung kommt beim naechsten Takt.
            for versuch in (1, 2):
                try:
                    client.update(index=index, id=did, body={"doc": doc},
                                  retry_on_conflict=3)
                    z["dokumente"] += 1
                    break
                except Exception as e:
                    if "version_conflict" in str(e) and versuch == 1:
                        time.sleep(0.4)
                        continue
                    print(f"[t125b] {did}: {str(e)[:70]}", flush=True)
                    z["fehler"] += 1
                    break
        time.sleep(PAUSE_S)

    # nachher nachzaehlen - die Differenz ist der Fortschritt.

    z["offen_nachher"] = rueckstand(client, index)
    return z
