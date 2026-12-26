# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2, Schritt 3: Windows-Patches gegen MSRC.


Der Agent schickt `Get-HotFix` - eine Liste installierter KB-Nummern.
MSRC sagt, welche KBs es für welches Produkt gibt und wann. Fehlt eine KB
aus dem Monats-Update, ist der Patch-Stand alt.

**Was hier NICHT passiert:** raten, welche KB "fehlt". Das ist nicht
berechenbar, ohne den genauen Build zu kennen. Was berechenbar ist:

    Das neueste MSRC-Release (Monat) nennt KBs und CVEs.
    Ist KEINE der KBs dieses Monats installiert -> der Rechner hat den
    Monat verpasst. Das ist eine Aussage, keine Vermutung.

Deshalb: der Befund heißt "Monat ohne Patch", nicht "KB-1234 fehlt".

    quelle   https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct
    key      keiner
    blättert 317.446 Einträge, wir laden nur die letzten Monate
"""
import json
import os
import re
from datetime import datetime, timezone

MSRC_URL = ("https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct")
CACHE = os.getenv("MSRC_CACHE", "/app/data/msrc.json")
CACHE_MAX_ALTER_S = 24 * 3600


def lade_msrc(pfad=None, monate=6, erneut=False):
    """Die letzten N Monate MSRC laden.

    Die API blättert ($top/$skip). 317.446 Einträge komplett zu ziehen
    dauert Minuten und liefert Jahre alte Daten. Wir sortieren absteigend
    nach releaseDate und hören auf, wenn ein Monat älter als `monate` ist.
    """
    import urllib.request
    pfad = pfad or CACHE
    if not erneut and os.path.exists(pfad):
        alter = datetime.now().timestamp() - os.path.getmtime(pfad)
        if alter < CACHE_MAX_ALTER_S:
            try:
                with open(pfad, encoding="utf-8") as f:
                    d = json.load(f)
                return d, f"cache ({alter/3600:.1f}h alt)"
            except Exception:
                pass

    # Blättern über 317.446 Einträge ist keine Option. Gemessen:
    # November 2026 = 13.516 Windows-Einträge, Oktober = 20.636. Ein
    # einziger Monat füllt schon mehrere Seiten, und die Monate sind
    # ungleich groß. Also: Monat für Monat gezielt abfragen.
    jetzt = datetime.now(timezone.utc)
    MONATE = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    monate_liste = []
    jahr, monat = jetzt.year, jetzt.month
    for _ in range(monate):
        monate_liste.append(str(jahr) + "-" + MONATE[monat - 1])
        monat -= 1
        if monat == 0:
            monat = 12
            jahr -= 1

    eintraege = []
    fehlend = []
    for rel in monate_liste:
        f = ("%24filter=productFamily%20eq%20%27Windows%27%20and%20"
             f"releaseNumber%20eq%20%27{rel}%27")
        skip = 0
        while skip < 30000:
            url = (f"{MSRC_URL}?{f}&$top=500&$skip={skip}")
            try:
                with urllib.request.urlopen(url, timeout=90) as r:
                    d = json.loads(r.read())
            except Exception as e:
                # -19: GEMESSEN - ein API-Fehler brach die

                # Schleife ab, der Lauf ging weiter, und die
                # UNVOLLSTAENDIGEN Daten wurden 24 h gueltig
                # gespeichert. Danach fehlten echte Luecken.
                print(f"[msrc] {rel}: {str(e)[:70]} - Monat "
                      f"unvollstaendig", flush=True)
                fehlend.append(rel)
                break
            werte = d.get("value") or []
            eintraege.extend(werte)
            if len(werte) < 500:
                break
            skip += 500

    d = {"value": eintraege}
    # -19: nur bei vollstaendigem Lauf ersetzen.

    if fehlend:
        return d, (f"unvollstaendig ({len(eintraege)} Eintraege, "
                   f"{len(fehlend)} Monate fehlen: "
                   f"{", ".join(fehlend[:3])}) - Cache NICHT ersetzt")
    try:
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        with open(pfad, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except Exception:
        pass
    return d, f"geladen ({len(eintraege)} Eintraege)"


def _windows_eintraege(daten):
    """Nur Betriebssystem-Patches, keine Browser/Office/Server-Produkte.

    `Get-HotFix` liefert die KBs des Betriebssystems. Eine KB für
    "Windows Server 2016" auf einem Windows 11 hilft nicht.
    """
    out = []
    for v in (daten.get("value") or []):
        prod = str(v.get("product") or "")
        fam = str(v.get("productFamily") or "")
        if "Windows" not in prod and "Windows" not in fam:
            continue
        if not v.get("kbArticles"):
            continue
        out.append(v)
    return out


def kb_index(daten):
    """{release: {kb, cve, severity, product, url, datum}}

    Rückgabe: dict nach Release-Monat (z.B. "2026-Nov"), je Eintrag die
    KB-Nummern mit CVE und Schwere.
    """
    idx = {}
    for v in _windows_eintraege(daten):
        rel = v.get("releaseNumber") or ""
        if not rel:
            continue
        kbs = v.get("kbArticles") or []
        for k in kbs:
            name = str(k.get("articleName") or "").strip()
            if not re.fullmatch(r"\d{6,8}", name):
                continue
            idx.setdefault(rel, []).append({
                "kb": name,
                "cve": v.get("cveNumber"),
                "severity": v.get("severity"),
                "product": v.get("product"),
                "datum": (v.get("releaseDate") or "")[:10],
                "url": (k.get("articleUrl") or
                        f"https://support.microsoft.com/help/{name}"),
                "supercedence": k.get("supercedence"),
            })
    return idx


def normalisiere_kb(wert):
    """"KB5031234", "5031234", "kb5031234" -> "5031234"."""
    if not wert:
        return None
    s = str(wert).strip().upper().replace("KB", "").strip()
    return s if re.fullmatch(r"\d{6,8}", s) else None


def monate_aus_paketen(pakete):
    """Aus den Windows-Update-Paketen die Monate lesen.

    : Die KB-Nummer allein reicht nicht. Microsoft liefert je Build

    andere KBs aus (installiert KB5135565, im MSRC steht KB5135566) - der
    Abgleich ueber die Nummer meldet dann einen Monat als fehlend, obwohl
    das Update da ist. Das Paket traegt sein Datum; das ist der Beleg.
    """
    monate = set()
    import re as _re
    for p in pakete or []:
        if str(p.get("quelle")) != "windows-update":
            continue
        m = _re.match(r"(\d{4})-(\d{2})-\d{2}", str(p.get("version") or ""))
        if not m:
            continue
        namen = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        monate.add(m.group(1) + "-" + namen[int(m.group(2)) - 1])
    return monate


def pruefe_rechner(installierte_kbs, os_text, daten=None, monate=6,
                   installierte_monate=None):
    """Welche Monate fehlen?

    Regel, und sie ist bewusst vorsichtig:
      Je Release-Monat: sammle alle KBs, die Microsoft als Security Update
      ausgeliefert hat.
      Ist KEINE davon installiert -> der Monat fehlt.
      Ist mindestens eine da -> der Monat ist da (mehr können wir nicht sagen,
      ohne die einzelnen Produkte zu kennen).

    Das ist eine Untergrenze. Es kann sein, dass ein Monat als "da" gilt,
    obwohl eine bestimmte KB fehlt. Aber wir melden nie einen fehlenden
    Monat, der da ist.
    """
    installiert = set()
    for k in (installierte_kbs or []):
        n = normalisiere_kb(k)
        if n:
            installiert.add(n)

    if daten is None:
        daten, herkunft = lade_msrc()
    else:
        herkunft = "uebergeben"

    idx = kb_index(daten)

    # Nur Releases der letzten `monate`, neueste zuerst
    def rel_datum(rel):
        try:
            d = datetime.strptime(rel, "%Y-%b")
            return d
        except Exception:
            return datetime(1970, 1, 1)

    releases = sorted(idx.keys(), key=rel_datum, reverse=True)[:monate]

    fehlende = []
    vorhandene = []
    # -20: GEMESSEN - `os_text` wurde uebergeben, aber nie

    # benutzt. Fremde Produkt-KBs zaehlten damit als "vorhanden", und
    # passende konnten fehlen.
    # Jetzt: wenn der Rechner ein Produkt nennt (z. B. "Windows 11 23H2"),
    # zaehlen nur KBs mit diesem Produkt. Unbekanntes Produkt -> alle
    # (vorsichtig).
    _produkt = None
    _t = str(os_text or "").lower()
    import re as _re_m
    _pm = _re_m.search(r"windows\s+(\d+(?:\.\d+)*)", _t)
    if _pm:
        _produkt = _pm.group(1)
    for rel in releases:
        kbs = idx[rel]
        if _produkt:
            _gefiltert = [k for k in kbs if _produkt in
                          str(k.get("product") or "")]
            if _gefiltert:
                kbs = _gefiltert
        kb_nummern = {k["kb"] for k in kbs}
        treffer = kb_nummern & installiert
        if not treffer and installierte_monate and rel in installierte_monate:
            # Datum sagt: dieser Monat ist eingespielt (KB-Nummer weicht ab).
            vorhandene.append({"release": rel, "kb": [], "ueber_datum": True})
            continue
        if treffer:
            vorhandene.append({"release": rel, "kb": sorted(treffer)[:3]})
            continue
        # kein Treffer: der Monat fehlt
        # Nimm die schwerste CVE als Beleg
        schwer = sorted(
            [k for k in kbs if k.get("severity") == "Critical"],
            key=lambda x: x["kb"])
        basis = (schwer or kbs)[0] if kbs else None
        if not basis:
            continue
        fehlende.append({
            "release": rel,
            "kb_beispiel": basis["kb"],
            "cve": basis["cve"],
            "severity": basis["severity"],
            "product": basis["product"],
            "datum": basis["datum"],
            "belegt_durch": basis["url"],
            "kb_gesamt": len(kb_nummern),
            "kritisch_gesamt": len(schwer),
        })

    # Kumulative Updates ersetzen einander. Wer Dezember eingespielt

    # hat, hat die September-Fixes mit drin - die KB-Nummer von September
    # steht dann nicht mehr in der Liste. Vorher meldete die Pruefung
    # "2026-Sep fehlt" auf einem Rechner mit Dezember-Stand. Das war falsch.
    if vorhandene and fehlende:
        _datum = {v["release"]: rel_datum(v["release"]) for v in vorhandene}
        _neuestes = max(_datum.values())
        _deckend = max((v for v in vorhandene
                        if rel_datum(v["release"]) == _neuestes),
                       key=lambda v: len(v.get("kb") or []))
        _beleg = (_deckend.get("kb") or [None])[0]
        bleibt = []
        for m in fehlende:
            if rel_datum(m["release"]) < _neuestes:
                vorhandene.append({"release": m["release"], "kb": [],
                                   "abgedeckt_durch": _neuestes.strftime("%Y-%b"),
                                   "beleg_kb": _beleg})
            else:
                bleibt.append(m)
        fehlende = bleibt

    return {
        "fehlende_monate": fehlende,
        "vorhandene_monate": vorhandene,
        "installierte_kbs": len(installiert),
        "geprueft_releases": releases,
        "herkunft": herkunft,
    }


def als_befunde(ergebnis, asset_id, os_text):
    """Aus fehlenden Monaten Befunde machen."""
    befunde = []
    for m in ergebnis.get("fehlende_monate") or []:
        befunde.append({
            "asset_id": asset_id,
            "paket": f"Windows-Update {m['release']}",
            # Der Befund ist der FEHLENDE MONAT, nicht eine

            # einzelne CVE. Vorher stand hier das Betriebssystem, und
            # die Zeile las sich wie "unbekanntes Produkt".
            "produkt": "Windows-Update",
            "version": m["release"],
            "cve": m.get("cve") or "",
            "ist_cve": str(m.get("cve") or "").startswith("CVE-"),
            # Eine CVE des Monats als Beleg - nicht "die" Schwachstelle.
            "cve_beispiel": True,
            "quelle": "msrc",
            "belegt_durch": m["belegt_durch"],
            "status": "open",
            "fix": f"KB{m['kb_beispiel']}",
            "scope": "remote",
            "urgency": "critical" if m.get("severity") == "Critical" else "high",
            "beschreibung": (f"Monat {m['release']} ohne Patch: keine der "
                             f"{m['kb_gesamt']} KBs installiert, davon "
                             f"{m['kritisch_gesamt']} als Critical gemeldet"),
        })
    return befunde


if __name__ == "__main__":
    faelle = ["KB5031234", "5031234", "kb5031234", "5031", "Quatsch", None]
    for f in faelle:
        print(f"  {str(f):12} -> {normalisiere_kb(f)}")
