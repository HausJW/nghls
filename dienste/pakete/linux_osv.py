# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Ubuntu- und Alpine-Pakete ueber OSV.

Die Abfrage ist dieselbe wie in `macos_osv.py` (POST /v1/query, kein
Schluessel, kein Konto). Nur das Ecosystem und die Paketnamen sind anders:

    Ubuntu:22.04   /   Ubuntu:24.04
    Alpine:v3.19

Wichtig fuer die Zuordnung:

  * OSV fuehrt Ubuntu- und Alpine-Pakete unter dem QUELLpaket, nicht unter
    jedem Binaerpaket. `libssl3` liefert nichts, `openssl` schon. Das
    Inventar traegt `quelle_paket`; es hat Vorrang vor `name`.
  * Die Antwort enthaelt zu einer CVE Eintraege fuer mehrere Releases
    (z. B. Ubuntu:22.04 *und* Ubuntu:24.04). Die Fixfassung muss aus dem
    Eintrag des laufenden Ecosystems kommen, sonst steht dort der Fix
    einer fremden Suite.
  * Die OSV-Kennung ist `UBUNTU-CVE-...` bzw. `ALPINE-CVE-...`. Fuer KEV
    und EPSS brauchen wir die reine CVE aus `upstream`/`aliases`.
  * Keine Version, kein Befund. Und nur Pakete aus der Paketverwaltung des
    jeweiligen Systems - keine App-Store-, Registry- oder Brew-Eintraege.
"""
import concurrent.futures
import json
import os
import re
import time

try:
    import macos_osv as _osv
except ImportError:  # pragma: no cover - Paketimport
    from . import macos_osv as _osv

MAX_ABFRAGEN = int(os.getenv("OSV_MAX_ABFRAGEN", "0")) or None
OSV_CACHE = os.getenv("OSV_CACHE", "/app/data/osv-cache.json")
OSV_CACHE_TTL = 24 * 3600
OSV_BLOCK = 100
OSV_TIMEOUT = 20
OSV_DETAIL_WORKER = max(1, min(10, int(os.getenv("OSV_DETAIL_WORKER", "10") or 10)))
OSV_DETAIL_BATCH = max(1, min(100, int(os.getenv("OSV_DETAIL_BATCH", "100") or 100)))
CACHE_VERSION = 3
CACHE_MAX_BYTES = 100 * 1024 * 1024
DETAIL_TTL = 30 * 86400
_DETAIL_FELDER = ("id", "aliases", "upstream", "summary", "details",
                  "severity", "affected")

# Codenamen, falls im OS-Text nur der Name steht.
UBUNTU_CODENAMES = {
    "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
    "mantic": "23.10", "lunar": "23.04", "noble": "24.04",
    "oracular": "24.10", "plucky": "25.04", "questing": "25.10",
}

# Diese Quellen sind Pakete des Linux-Systems. Alles andere (app, brew,
# registry, windows-update, ...) gehoert nicht in eine OSV-Abfrage.
_OS_PAKET_QUELLEN = {
    "dpkg", "apt", "apk", "ssh", "agent", "unbekannt", "",
}


def os_info(os_text):
    """OS-Text -> {"familie", "release", "ecosystem"} oder None.

    Erkennt nur, was OSV auch fuehrt: Ubuntu mit seiner Jahresnummer und
    Alpine mit seiner Minor-Reihe (v3.19). Fedora/Arch bleiben None - dort
    wird nicht geraten.
    """
    t = str(os_text or "").lower()
    if "ubuntu" in t:
        m = re.search(r"\b(\d{2}\.\d{2})\b", t)
        release = m.group(1) if m else ""
        if not release:
            for name, nummer in UBUNTU_CODENAMES.items():
                if re.search(r"\b" + name + r"\b", t):
                    release = nummer
                    break
        if not release:
            return None
        return {"familie": "ubuntu", "release": release,
                "ecosystem": f"Ubuntu:{release}"}
    if "alpine" in t:
        m = re.search(r"\bv?(\d+\.\d+)", t)
        if not m:
            return None
        release = m.group(1)
        return {"familie": "alpine", "release": release,
                "ecosystem": f"Alpine:v{release}"}
    return None


def ecosystem(os_text):
    info = os_info(os_text)
    return info["ecosystem"] if info else None


def _quelle_ok(paket):
    q = str(paket.get("quelle") or "").strip().lower()
    return q in _OS_PAKET_QUELLEN


def _name(paket):
    """Quellpaketname fuer OSV, sonst der Paketname.

    `libssl3` ist bei OSV kein Paket - `openssl` ist es. Der Agent schickt
    das Quellpaket als `quelle_paket`. Architektur-/Multiarch-Suffixe wie
    `:amd64` gehoeren nicht zum Namen.
    """
    qp = str(paket.get("quelle_paket") or "").strip()
    name = qp or str(paket.get("name") or "").strip()
    if not name:
        return None
    name = re.split(r"[\s(]", name)[0]
    name = name.split(":", 1)[0]
    if name.startswith("linux-signed"):
        name = "linux" + name[len("linux-signed"):]
    return name or None


def _version(paket):
    """Version fuer den Quellpaket-Abgleich (OSV kennt Quellversionen)."""
    qv = str(paket.get("quelle_version") or "").strip()
    v = qv or str(paket.get("version") or "").strip()
    if not v:
        return None
    return re.split(r"\s+", v)[0] or None


def _installierte_version(paket):
    v = str(paket.get("version") or "").strip()
    return re.split(r"\s+", v)[0] if v else ""


def _eco_passt(gefunden, gesucht):
    """'Ubuntu:22.04:LTS' passt zu 'Ubuntu:22.04', nicht zu Pro/24.04."""
    a = str(gefunden or "").strip().lower()
    b = str(gesucht or "").strip().lower()
    if not a or not b:
        return False
    return a == b or a.startswith(b + ":")


def _betrifft(vuln, name, eco):
    """Hat diese CVE einen Eintrag fuer genau dieses Paket+Ecosystem?"""
    n = str(name or "").lower()
    for a in (vuln.get("affected") or []):
        pkg = a.get("package") or {}
        if str(pkg.get("name") or "").lower() != n:
            continue
        if _eco_passt(pkg.get("ecosystem"), eco):
            return True
    return False


def _fix(vuln, name, eco):
    """Fixfassung aus dem Eintrag des laufenden Ecosystems, sonst ''."""
    n = str(name or "").lower()
    fixes = []
    for a in (vuln.get("affected") or []):
        pkg = a.get("package") or {}
        if str(pkg.get("name") or "").lower() != n:
            continue
        if not _eco_passt(pkg.get("ecosystem"), eco):
            continue
        for r in (a.get("ranges") or []):
            for ev in (r.get("events") or []):
                if ev.get("fixed"):
                    fixes.append(str(ev["fixed"]))
    return fixes[-1] if fixes else ""


def _cve(vuln):
    """Reine CVE-Kennung - KEV/EPSS kennen kein UBUNTU-CVE-..."""
    for feld in ("aliases", "upstream"):
        for k in (vuln.get(feld) or []):
            if str(k).startswith("CVE-"):
                return str(k)
    vid = str(vuln.get("id") or "")
    m = re.search(r"(CVE-\d{4}-\d{4,})", vid)
    return m.group(1) if m else vid


def _text(vuln):
    s = str(vuln.get("summary") or "").strip()
    if not s:
        s = str(vuln.get("details") or "").strip()
    return re.sub(r"\s+", " ", s)[:400]


def _scope_urgency(vuln):
    scope = "remote"
    urgency = ""
    for s in (vuln.get("severity") or []):
        typ = str(s.get("type") or "").lower()
        wert = str(s.get("score") or "").strip()
        if typ in ("ubuntu", "alpine") and wert:
            urgency = wert.lower()
        if "AV:L" in wert or "AV:P" in wert:
            scope = "local"
    return scope, urgency


def _detail_eco(eco):
    """Ecosystem-Schluessel fuer den Detail-Cache (z. B. Ubuntu:22.04:LTS)."""
    s = str(eco or "")
    if s.startswith("Ubuntu:") and s.count(":") == 1:
        rel = s.split(":", 1)[1]
        if rel in ("14.04", "16.04", "18.04", "20.04", "22.04", "24.04",
                   "26.04"):
            return s + ":LTS"
    return s


def _detail_key(vid, eco):
    return f"{_detail_eco(eco)}|{vid}"


def _detail_felder(vuln, eco=None):
    """Nur die Felder, die der Befund wirklich braucht.

    Aus `affected` nur Eintraege des eigenen Ecosystems, und dort nur
    `package` und `ranges` - keine `versions`-Listen.
    """
    out = {k: vuln.get(k) for k in _DETAIL_FELDER if k in vuln}
    if "affected" in vuln:
        aff = []
        for a in (vuln.get("affected") or []):
            if not isinstance(a, dict):
                continue
            pkg = a.get("package") or {}
            if eco and not _eco_passt(pkg.get("ecosystem"), eco):
                continue
            aff.append({"package": pkg, "ranges": a.get("ranges") or []})
        out["affected"] = aff
    return out


def _cache_neu():
    return {"version": CACHE_VERSION, "queries": {}, "details": {}}


def _alte_cache_entfernen():
    """Die alte gemeinsame osv-cache.json wird nicht mehr benutzt."""
    alt = str(OSV_CACHE)
    if not alt.endswith(".json"):
        return
    if os.path.basename(alt) != "osv-cache.json":
        return
    try:
        if os.path.exists(alt):
            os.remove(alt)
            print(f"[pakete] alte OSV-Cache {os.path.basename(alt)} geloescht",
                  flush=True)
    except Exception as e:
        print(f"[pakete] alte OSV-Cache loeschen: {str(e)[:70]}", flush=True)


def _cache_pfad_fuer(eco, basis=None):
    """Eine Cache-Datei je Ubuntu-/Alpine-Version."""
    basis = str(basis or OSV_CACHE)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(eco or "unbekannt"))
    if basis.endswith(".json"):
        return basis[:-5] + "-" + safe + ".json"
    return os.path.join(basis, safe + ".json")


def _cache_kuerzen(cache, max_bytes=None, gebraucht=None):
    """Kopie der aeltesten Detail-Eintraege kuerzen, nie den Lauf aendern.

    Eintraege, die der aktuelle Lauf nutzt (`gebraucht`), bleiben immer.
    Passen sie allein nicht in die Grenze, wird die Groesse protokolliert
    und trotzdem gespeichert.
    """
    grenze = int(max_bytes or CACHE_MAX_BYTES)
    neu = dict(cache)
    alt = cache.get("details")
    if not isinstance(alt, dict) or not alt:
        return neu
    det = dict(alt)
    geschuetzt = set(gebraucht or ())
    basis = len(json.dumps({"version": neu.get("version", CACHE_VERSION),
                            "queries": neu.get("queries") or {},
                            "details": {}}, separators=(",", ":")))
    groessen = []
    summe = basis
    for k, v in det.items():
        try:
            n = len(json.dumps({k: v}, separators=(",", ":")))
        except Exception:
            n = len(str(v))
        groessen.append((float((v or {}).get("last_used")
                               or (v or {}).get("ts") or 0), k, n))
        summe += n
    if summe > grenze:
        groessen.sort(key=lambda x: (x[0], str(x[1])))
        for _t, k, n in groessen:
            if summe <= grenze:
                break
            if k in geschuetzt or len(det) <= 1:
                continue
            det.pop(k, None)
            summe -= n
        if summe > grenze:
            print(f"[pakete] OSV-Cache: {summe / 1048576:.1f} MB, "
                  f"{len(det)} Eintraege (Grenze {grenze / 1048576:.1f} MB, "
                  f"laufende Eintraege behalten)", flush=True)
    neu["details"] = det
    return neu


def _cache_laden(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            kopf = f.read(512)
            m = re.search(r'"version"\s*:\s*(\d+)', kopf)
            if m and int(m.group(1)) != CACHE_VERSION:
                # Kleine v2-Dateien duerfen fuer die Migration noch gelesen
                # werden; alte grosse Dateien werden einmalig verworfen.
                if (int(m.group(1)) != 2
                        or os.path.getsize(pfad) > CACHE_MAX_BYTES):
                    print(f"[pakete] OSV-Cache alte Fassung verworfen "
                          f"({os.path.basename(pfad)})", flush=True)
                    return _cache_neu()
            if not m and os.path.getsize(pfad) > CACHE_MAX_BYTES:
                return _cache_neu()
            f.seek(0)
            d = json.load(f)
    except Exception:
        return _cache_neu()
    if not isinstance(d, dict):
        return _cache_neu()
    if "queries" in d or "details" in d:
        out = _cache_neu()
        if isinstance(d.get("queries"), dict):
            out["queries"] = d["queries"]
        if isinstance(d.get("details"), dict):
            # Alte Eintraege ohne Ecosystem-Schluessel (kein "|") verwerfen;
            # Felder alter Eintraege auf die benoetigten kuerzen.
            det = {}
            for k, v in d["details"].items():
                if not (isinstance(k, str) and "|" in k and isinstance(v, dict)):
                    continue
                v2 = dict(v)
                felder = v2.get("fields")
                if isinstance(felder, dict):
                    eco = v2.get("eco") or k.split("|", 1)[0]
                    v2["fields"] = _detail_felder(felder, eco)
                det[k] = v2
            out["details"] = det
        if os.path.getsize(pfad) > CACHE_MAX_BYTES:
            out = _cache_kuerzen(out)
            _cache_speichern(pfad, out, kuerzen=True)
        return out
    # Alte Fassung: Schluessel eco|name|version -> {ts, vulns voll}.
    out = _cache_neu()
    jetzt = time.time()
    for k, v in d.items():
        if not isinstance(v, dict) or "ts" not in v:
            continue
        if jetzt - float(v.get("ts") or 0) > OSV_CACHE_TTL:
            continue
        refs = []
        _eco_alt = str(k).split("|", 1)[0]
        for item in (v.get("vulns") or []):
            if not isinstance(item, dict) or not item.get("id"):
                continue
            vid = str(item.get("id"))
            mod = str(item.get("modified") or "")
            refs.append({"id": vid, "modified": mod})
            out["details"][_detail_key(vid, _eco_alt)] = {
                "modified": mod, "eco": _eco_alt,
                "fields": _detail_felder(item, _eco_alt)}
        out["queries"][k] = {"ts": float(v.get("ts") or 0), "vulns": refs}
    return out


def _cache_speichern(pfad, cache, gebraucht=None, kuerzen=False):
    if pfad is False or not pfad:
        return
    try:
        if kuerzen:
            cache = _cache_kuerzen(cache, gebraucht=gebraucht)
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        tmp = pfad + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f, separators=(",", ":"))
        os.replace(tmp, pfad)
    except Exception as e:
        print(f"[pakete] OSV-Cache schreiben: {str(e)[:80]}", flush=True)


def _detail_passt(eintrag, ref, eco=None):
    if not isinstance(eintrag, dict):
        return False
    if (str(eintrag.get("modified") or "")
            != str((ref or {}).get("modified") or "")):
        return False
    if eco and eintrag.get("eco") and eintrag.get("eco") != eco:
        return False
    return True


def _detail_rufen(detailf, vid):
    """Detail mit Timeout 20 s; bei 429 warten, nicht sofort aufgeben."""
    for versuch in range(4):
        try:
            d = detailf(vid)
            if not isinstance(d, dict) or not d:
                raise RuntimeError("leere Detailantwort")
            return d
        except Exception as e:
            code = getattr(e, "code", None)
            if code == 429 or "429" in str(e):
                if versuch < 3:
                    time.sleep(min(10, 1.5 * (2 ** versuch)))
                    continue
            raise


def _details_holen(detailf, details, refs, eco=None, speichern=None):
    """Fehlende/geaenderte Details parallel holen; Fehler zurueckgeben.

    hoechstens OSV_DETAIL_BATCH IDs je Gruppe, Futures danach freigeben;
    ruft `speichern` nach jeder Gruppe, damit ein Abbruch dort weitermacht.
    """
    todo = {}
    jetzt = time.time()
    for ref in (refs or []):
        if not isinstance(ref, dict) or not ref.get("id"):
            continue
        vid = str(ref["id"])
        key = _detail_key(vid, eco)
        if _detail_passt(details.get(key), ref, eco):
            details[key]["last_used"] = jetzt
            continue
        todo[key] = (vid, str(ref.get("modified") or ""))
    if not todo:
        return set()
    fehler = set()

    def ruf(vid):
        try:
            # Schon im Worker kuerzen: die vollstaendige Antwort mit
            # versions-Listen darf nicht bis zum Blockende im Speicher bleiben.
            return _detail_felder(_detail_rufen(detailf, vid), eco)
        except Exception as e:
            return e

    eintraege = list(todo.items())
    for start in range(0, len(eintraege), OSV_DETAIL_BATCH):
        gruppe = eintraege[start:start + OSV_DETAIL_BATCH]
        workers = min(OSV_DETAIL_WORKER, len(gruppe))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(ruf, todo[k][0]): k for k, _x in gruppe}
            for fut in concurrent.futures.as_completed(futs):
                key = futs[fut]
                vid, mod = todo[key]
                try:
                    d = fut.result()
                except BaseException:
                    raise
                if isinstance(d, BaseException):
                    fehler.add(vid)
                    print(f"[pakete] OSV Detail {vid}: {str(d)[:80]}",
                          flush=True)
                    continue
                details[key] = {"modified": mod, "eco": eco,
                                "last_used": time.time(),
                                "fields": d}
            futs.clear()
        if speichern is not None:
            speichern()
    return fehler


def _befund_aus_vuln(vuln, name, paket_name, version, eco, quelle,
                     asset_id):
    if not _betrifft(vuln, name, eco):
        return None
    fix = _fix(vuln, name, eco)
    cve = _cve(vuln)
    scope, urgency = _scope_urgency(vuln)
    b = {
        "paket": paket_name,
        "version": version,
        "cve": cve,
        "ist_cve": cve.startswith("CVE-"),
        "id": str(vuln.get("id") or ""),
        "summary": str(vuln.get("summary") or "")[:200],
        "beschreibung": _text(vuln),
        "quelle": quelle,
        "belegt_durch": ("https://osv.dev/vulnerability/"
                         + str(vuln.get("id") or "")),
        "status": "open",
        "fix": fix,
        "fix_stand": "fix_bekannt" if fix else "kein_fix",
        "scope": scope,
        "urgency": urgency,
    }
    if asset_id:
        b["asset_id"] = asset_id
    if name and name != paket_name:
        b["quelle_paket"] = name
    return b


def pruefe(pakete, os_text, asset_id=None, max_abfragen=None, abfrage=None,
           batch=None, detail=None, cache_pfad=None, rechner=None,
           kernel=None):
    """Gibt (befunde, bericht) - alle Pakete, per querybatch und Cache.

    Details je Vuln-ID werden parallel geholt und dauerhaft gespeichert;
    ein geaendertes `modified` aus querybatch laedt nur diese ID neu.
    """
    info = os_info(os_text)
    if not info:
        return [], {"geprueft": 0, "uebersprungen": 0, "kein_name": 0,
                    "keine_version": 0, "fehler": 0, "doppelt": 0,
                    "limit": False, "quelle": "osv",
                    "grund": "OS nicht unterstuetzt"}
    eco = info["ecosystem"]
    quelle = f"osv-{info['familie']}"
    bericht = {"geprueft": 0, "uebersprungen": 0, "kein_name": 0,
               "keine_version": 0, "fehler": 0, "doppelt": 0,
               "limit": False, "quelle": quelle, "ecosystem": eco,
               "grund": ""}
    grenze = int(max_abfragen) if max_abfragen is not None else MAX_ABFRAGEN
    if cache_pfad is None:
        _alte_cache_entfernen()
    pfad = cache_pfad if cache_pfad is not None else _cache_pfad_fuer(eco)
    jetzt = time.time()

    _laufend = str(kernel or "").strip().lower()
    _kern = []
    _rest = []
    for p in (pakete or []):
        if not isinstance(p, dict):
            _rest.append(p); continue
        _n = str(p.get("name") or "").strip().lower().split(":", 1)[0]
        if _n.startswith(("linux-headers-", "linux-tools-", "linux-libc-dev",
                          "linux-doc", "linux-kbuild-", "linux-cloud-tools-")):
            bericht["uebersprungen"] += 1
            continue
        if _n.startswith(("linux-image-", "linux-modules-")):
            if _laufend and not (_n.startswith("linux-image-" + _laufend)
                                 or _n.startswith("linux-modules-" + _laufend)):
                bericht["uebersprungen"] += 1
                continue
            _kern.append(p)
        else:
            _rest.append(p)
    if _laufend and _kern:
        _img = [p for p in _kern if str(p.get("name") or "").lower().startswith("linux-image-" + _laufend)]
        _mod = [p for p in _kern if str(p.get("name") or "").lower().startswith("linux-modules-" + _laufend)]
        _kern = _img[:1] if _img else _mod[:1]
    eintraege = []
    gesehen = set()
    for p in (_kern + _rest):
        if not isinstance(p, dict) or not _quelle_ok(p):
            bericht["uebersprungen"] += 1
            continue
        name, version = _name(p), _version(p)
        if not name:
            bericht["kein_name"] += 1
            continue
        if not version:
            bericht["keine_version"] += 1
            continue
        schluessel = (name.lower(), version)
        if schluessel in gesehen:
            bericht["doppelt"] += 1
            continue
        gesehen.add(schluessel)
        eintraege.append((p, name, version))

    zu_pruefen = []
    for p, name, version in eintraege:
        if grenze is not None and bericht["geprueft"] >= grenze:
            bericht["limit"] = True
            bericht["uebersprungen"] += 1
            continue
        bericht["geprueft"] += 1
        zu_pruefen.append((p, name, version))

    # Legacy-Testpfad: eine einzelne Abfrage je Paket.
    gebraucht = set()
    antworten = {}
    if abfrage is not None:
        for p, name, version in zu_pruefen:
            try:
                antworten[(name.lower(), version)] = abfrage(name, version)
            except Exception:
                bericht["fehler"] += 1
    else:
        batchf = batch or _osv.querybatch
        detailf = detail or _osv.vuln
        cache = _cache_laden(pfad) if cache_pfad is not False else _cache_neu()
        cache.setdefault("queries", {})
        cache.setdefault("details", {})
        details = cache["details"]
        # Details, die 30 Tage niemand brauchte, wirklich loeschen.
        for vid in list(details.keys()):
            e = details.get(vid)
            if not isinstance(e, dict) or "|" not in str(vid):
                details.pop(vid, None)
                continue
            letzte = float(e.get("last_used") or e.get("ts") or 0)
            if letzte and jetzt - letzte > DETAIL_TTL:
                details.pop(vid, None)
        # Abgelaufene Paket-Eintraege entfernen; Detail-Cache bleibt.
        for k in list(cache["queries"].keys()):
            v = cache["queries"].get(k)
            if (not isinstance(v, dict)
                    or jetzt - float(v.get("ts") or 0) > OSV_CACHE_TTL):
                cache["queries"].pop(k, None)
        auftraege = []
        offen = []
        for p, name, version in zu_pruefen:
            k = f"{eco}|{name.lower()}|{version}"
            eintrag = cache["queries"].get(k)
            if (isinstance(eintrag, dict)
                    and jetzt - float(eintrag.get("ts") or 0) <= OSV_CACHE_TTL):
                refs = []
                for item in (eintrag.get("vulns") or []):
                    if isinstance(item, str):
                        refs.append({"id": item, "modified": ""})
                    elif isinstance(item, dict) and item.get("id"):
                        refs.append({"id": str(item["id"]),
                                     "modified": str(item.get("modified") or "")})
                auftraege.append({"n": name, "v": version, "k": k,
                                  "refs": refs, "quelle": "cache",
                                  "fehler": False})
            else:
                offen.append((p, name, version, k))

        _cache_treffer = len(zu_pruefen) - len(offen)
        print(f"[pakete] OSV Rechner {rechner or asset_id or '?'}: "
              f"{len(offen)} neu geladen, {_cache_treffer} aus Cache",
              flush=True)
        if offen:
            _offen_namen = ", ".join(
                f"{n}@{v}" for _p, n, v, _k in offen[:20])
            print(f"[pakete] OSV offen: {_offen_namen}"
                  + (" ..." if len(offen) > 20 else ""), flush=True)
        # Neuester `modified`-Stand je Vuln-ID gilt fuer ALLE Verweise.
        neueste = {}

        def _merke(vid, mod):
            vid = str(vid or "")
            if not vid:
                return
            mod = str(mod or "")
            if vid not in neueste or mod > neueste[vid]:
                neueste[vid] = mod

        for _dk, e in details.items():
            if isinstance(e, dict):
                _vid = str(_dk).split("|", 1)[1] if "|" in str(_dk) else str(_dk)
                _merke(_vid, e.get("modified"))
        for j in auftraege:
            for r in j["refs"]:
                _merke(r["id"], r.get("modified"))

        def _angleichen():
            """Gespeicherte und laufende Verweise auf den neuesten Stand."""
            for e in cache["queries"].values():
                if not isinstance(e, dict):
                    continue
                for r in (e.get("vulns") or []):
                    if isinstance(r, dict) and r.get("id") in neueste:
                        r["modified"] = neueste[r["id"]]
            for j in auftraege:
                for r in j["refs"]:
                    if r.get("id") in neueste:
                        r["modified"] = neueste[r["id"]]

        # Cache-Treffer: Details nur holen, wenn sie fehlen/geaendert sind.
        if auftraege:
            refs_cache = [r for j in auftraege for r in j["refs"]]
            for _r in refs_cache:
                if isinstance(_r, dict) and _r.get("id"):
                    gebraucht.add(_detail_key(str(_r["id"]), eco))
            fehl = _details_holen(
                detailf, details, refs_cache, eco=eco,
                speichern=((lambda: _cache_speichern(pfad, cache))
                           if cache_pfad is not False else None))
            for j in auftraege:
                if any(r["id"] in fehl or not _detail_passt(
                        details.get(_detail_key(r["id"], eco)), r, eco)
                       for r in j["refs"]):
                    j["fehler"] = True
                    bericht["fehler"] += 1

        def _batch_block(queries):
            """Alle Seiten je Abfrage; Token stehen in results[i].

            Nur Abfragen mit `next_page_token` werden erneut gesendet,
            und der Token steckt im jeweiligen Query-Objekt. Nach 100
            Seiten mit Rest-Token ist das ein Fehler (nicht cachen).
            """
            alle = [None] * len(queries)
            offen_i = list(range(len(queries)))
            tokens = {}
            for _seite in range(100):
                if not offen_i:
                    return alle
                seite_queries = []
                for i in offen_i:
                    q = dict(queries[i])
                    if tokens.get(i):
                        q["page_token"] = tokens[i]
                    seite_queries.append(q)
                try:
                    r = batchf(seite_queries)
                except Exception as e:
                    if getattr(e, "code", None) == 429 or "429" in str(e):
                        time.sleep(2)
                        r = batchf(seite_queries)
                    else:
                        raise
                if not isinstance(r, dict):
                    raise RuntimeError("querybatch-Antwort fehlt")
                results = r.get("results")
                if not isinstance(results, list):
                    raise RuntimeError("querybatch-Ergebnisse fehlen")
                naechste = []
                for pos, i in enumerate(offen_i):
                    if pos >= len(results) or not isinstance(results[pos], dict):
                        continue
                    res = results[pos]
                    if alle[i] is None:
                        alle[i] = {"vulns": []}
                    _vorhanden = {str(v.get("id"))
                                  for v in (alle[i].get("vulns") or [])
                                  if isinstance(v, dict)}
                    for _v in (res.get("vulns") or []):
                        if not isinstance(_v, dict):
                            continue
                        _vid = str(_v.get("id") or "")
                        if _vid and _vid in _vorhanden:
                            continue
                        if _vid:
                            _vorhanden.add(_vid)
                        alle[i]["vulns"].append(_v)
                    token = res.get("next_page_token")
                    if token:
                        tokens[i] = token
                        naechste.append(i)
                    else:
                        tokens.pop(i, None)
                offen_i = naechste
            if offen_i:
                raise RuntimeError("next_page_token nach 100 Seiten noch offen")
            return alle

        verarbeitet = len(auftraege)
        try:
            for i in range(0, len(offen), OSV_BLOCK):
                block = offen[i:i + OSV_BLOCK]
                queries = [{"package": {"name": n, "ecosystem": eco},
                            "version": v} for _p, n, v, _k in block]
                try:
                    results = _batch_block(queries)
                except Exception:
                    bericht["fehler"] += len(block)
                    verarbeitet += len(block)
                    _cache_speichern(pfad, cache)
                    continue
                block_jobs = []
                for (p, n, v, k), res in zip(block, results):
                    if not isinstance(res, dict):
                        bericht["fehler"] += 1
                        continue
                    refs = []
                    ok = True
                    for item in (res.get("vulns") or []):
                        if not isinstance(item, dict):
                            continue
                        vid = str(item.get("id") or "")
                        if not vid:
                            bericht["fehler"] += 1
                            ok = False
                            continue
                        mod = str(item.get("modified") or "")
                        refs.append({"id": vid, "modified": mod})
                        if item.get("affected") is not None:
                            details[_detail_key(vid, eco)] = {
                                "modified": mod, "eco": eco,
                                "last_used": time.time(),
                                "fields": _detail_felder(item, eco)}
                    job = {"n": n, "v": v, "k": k, "refs": refs,
                           "quelle": "batch", "fehler": not ok}
                    block_jobs.append(job)
                    auftraege.append(job)
                for j in block_jobs:
                    for r in j["refs"]:
                        _merke(r["id"], r.get("modified"))
                _angleichen()
                refs_block = [r for j in block_jobs if not j["fehler"]
                              for r in j["refs"]]
                for _r in refs_block:
                    if isinstance(_r, dict) and _r.get("id"):
                        gebraucht.add(_detail_key(str(_r["id"]), eco))
                fehl = _details_holen(
                    detailf, details, refs_block, eco=eco,
                    speichern=((lambda: _cache_speichern(pfad, cache))
                               if cache_pfad is not False else None))
                for j in block_jobs:
                    if j["fehler"]:
                        continue
                    kaputt = [r for r in j["refs"]
                              if r["id"] in fehl or not _detail_passt(
                                  details.get(_detail_key(r["id"], eco)), r,
                                  eco)]
                    if kaputt:
                        bericht["fehler"] += max(1, len(kaputt))
                        j["fehler"] = True
                        continue
                    cache["queries"][j["k"]] = {
                        "ts": jetzt,
                        "vulns": [{"id": r["id"],
                                   "modified": r["modified"]}
                                  for r in j["refs"]],
                    }
                verarbeitet += len(block)
                print(f"[pakete] OSV Rechner "
                      f"{rechner or asset_id or '?'}: {verarbeitet} von "
                      f"{len(zu_pruefen)}", flush=True)
                _cache_speichern(pfad, cache)
        finally:
            if cache_pfad is not False:
                _cache_speichern(pfad, cache, gebraucht=gebraucht,
                                 kuerzen=True)

        for j in auftraege:
            if j.get("fehler"):
                continue
            vulns = []
            for r in j["refs"]:
                e = details.get(_detail_key(r["id"], eco))
                if _detail_passt(e, r, eco) and isinstance(
                        e.get("fields"), dict):
                    vulns.append(e["fields"])
                    e["last_used"] = time.time()
                else:
                    # Nie stillschweigend fallen lassen: Paket zaehlt als
                    # fehlerhaft/unvollstaendig.
                    j["fehler"] = True
                    bericht["fehler"] += 1
                    break
            if not j.get("fehler"):
                antworten[(j["n"].lower(), j["v"])] = {"vulns": vulns}

    befunde = []
    for p, name, version in zu_pruefen:
        antwort = antworten.get((name.lower(), version)) or {}
        paket_name = str(p.get("name") or name).strip()
        anzeige_version = _installierte_version(p) or version
        if _laufend and str(p.get("name") or "").strip().lower().startswith(
                ("linux-image-", "linux-modules-")):
            paket_name = "linux-image-" + str(kernel).strip()
        qv_fehlt = bool(str(p.get("quelle_paket") or "").strip()
                        and not str(p.get("quelle_version") or "").strip())
        for vuln in (antwort.get("vulns") or []):
            b = _befund_aus_vuln(vuln, name, paket_name, anzeige_version,
                                 eco, quelle, asset_id)
            if b:
                if qv_fehlt:
                    b["quelle_version_unsicher"] = True
                befunde.append(b)
    return befunde, bericht


if __name__ == "__main__":
    probe = [
        {"name": "libssl3", "quelle_paket": "openssl",
         "version": "3.0.2-0ubuntu1.10", "quelle": "dpkg"},
        {"name": "Fotos", "version": "10.0", "quelle": "app"},
        {"name": "ohne-version", "version": "", "quelle": "dpkg"},
    ]
    print("Ubuntu:", ecosystem("Ubuntu 22.04.4 LTS"))
    print("Alpine:", ecosystem("Alpine Linux v3.19"))
    print("Fedora:", ecosystem("Fedora Linux 40"))
    print("Probe (ohne Netz, Antwort leer):",
          pruefe(probe, "Ubuntu 22.04.4 LTS", abfrage=lambda n, v: {})[1])
