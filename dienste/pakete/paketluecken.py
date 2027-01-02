# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: aus installierten Paketen werden Befunde.


Warum nicht NVD: NVD kennt Produkte (CPE), keine Debian-Pakete. Aus
`libssl3t64 3.5.1-1` wird dort nichts oder etwas Falsches. Der
Debian-Security-Tracker kennt Paketnamen UND Versionen - er ist die
offizielle Stelle.

    quelle   https://security-tracker.debian.org/tracker/data/json
    key      keiner
    abgleich Paket -> CVE -> Release "trixie" -> Status + fixed_version

Die Regel, die alles traegt: KEINE VERSION, KEIN BEFUND. Ein Paketname
ohne Version ist ein Name, keine Luecke.

Und die zweite: NUR WAS DIE QUELLE KENNT. Der Tracker deckt Debian-Pakete.
Was er nicht kennt, ist nicht "unbedenklich" - es ist unbekannt.
"""
import json
import os
import os
import re
from datetime import datetime, timezone

TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
CACHE = os.getenv("TRACKER_CACHE", "/app/data/debian-tracker.json")
CACHE_MAX_ALTER_S = 24 * 3600


def _jetzt():
    return datetime.now(timezone.utc).isoformat()


def version_vergleiche(a, b):
    """Debian-Versionen vergleichen. -1, 0, 1.

    Debian-Version: [epoch:]upstream[-revision]
      "1:10.0p2-1"  "3.5.1-1"  "7.88.1-10+deb12u15"

    Kein vollstaendiger dpkg-Algorithmus - aber die Faelle, die zaehlen:
    Epoch, Zahlen, Buchstaben, Tilde. Wer es genauer braucht, ruft
    `dpkg --compare-versions`; das geht im Container nicht.
    """
    def zerlege(v):
        v = str(v or "").strip()
        epoch = 0
        if ":" in v:
            e, _, v = v.partition(":")
            try:
                epoch = int(e)
            except ValueError:
                epoch = 0
        rev = ""
        if "-" in v:
            v, _, rev = v.rpartition("-")
        return epoch, v, rev

    def teile(s):
        # Zahlen und Nicht-Zahlen trennen: "10.0p2" -> [10, '.', 0, 'p', 2]
        return re.findall(r"\d+|[a-zA-Z]+|[.~+]+", s or "")

    ea, ua, ra = zerlege(a)
    eb, ub, rb = zerlege(b)
    if ea != eb:
        return -1 if ea < eb else 1

    def teil_vergleich(x, y):
        tx, ty = teile(x), teile(y)
        for i in range(max(len(tx), len(ty))):
            # -14: GEMESSEN - endete eine Tokenliste, gab es

            # sofort -1/1 zurueck. "1.0~rc1" gegen "1.0" wurde damit
            # falsch sortiert: Debian sagt "~" sortiert VOR allem,
            # auch vor dem Stringende.
            if i >= len(tx):
                # x ist zu Ende. Steht bei y ein "~", ist y KLEINER.
                return 1 if (i < len(ty) and ty[i].startswith("~")) \
                    else -1
            if i >= len(ty):
                return -1 if tx[i].startswith("~") else 1
            p, q = tx[i], ty[i]
            if p == q:
                continue
            if p == "~":
                return -1
            if q == "~":
                return 1
            if p.isdigit() and q.isdigit():
                ip, iq = int(p), int(q)
                if ip != iq:
                    return -1 if ip < iq else 1
                continue
            if p.isdigit():
                return 1
            if q.isdigit():
                return -1
            return -1 if p < q else 1
        return 0

    r = teil_vergleich(ua, ub)
    if r != 0:
        return r
    return teil_vergleich(ra, rb)


def lade_tracker(pfad=None, erneut=False):
    """Tracker laden - aus dem Cache, wenn er frisch genug ist.

    86 MB, alle 24 h neu. Ein Abgleich, der bei jedem Lauf 86 MB zieht,
    ist kein Abgleich, den jemand laufen laesst.
    """
    pfad = pfad or CACHE
    if not erneut and os.path.exists(pfad):
        alter = datetime.now().timestamp() - os.path.getmtime(pfad)
        if alter < CACHE_MAX_ALTER_S:
            try:
                with open(pfad, encoding="utf-8") as f:
                    return json.load(f), f"cache ({alter/3600:.1f}h alt)"
            except Exception:
                pass

    import urllib.request
    try:
        with urllib.request.urlopen(TRACKER_URL, timeout=180) as r:
            roh = r.read()
        daten = json.loads(roh)
        os.makedirs(os.path.dirname(pfad) or ".", exist_ok=True)
        with open(pfad, "wb") as f:
            f.write(roh)
        return daten, "frisch geladen"
    except Exception as e:
        # Bei Netzausfall: alter Cache ist besser als nichts, aber es muss
        # im Ergebnis stehen.
        if os.path.exists(pfad):
            try:
                with open(pfad, encoding="utf-8") as f:
                    return json.load(f), f"alter Cache (Download: {str(e)[:60]})"
            except Exception:
                pass
        return {}, f"nicht ladbar: {str(e)[:100]}"


def release_name(os_text):
    """Aus "Debian GNU/Linux 13 (trixie)" wird "trixie".

    Der Name steht in Klammern. Fehlt er, wird das ganze Wort gesucht.
    Debian 12 = bookworm, 13 = trixie.
    """
    if not os_text:
        return None
    text = str(os_text)
    m = re.search(r"\((?:[^)]*?)(bookworm|trixie|forky|sid)", text, re.I)
    if m:
        return m.group(1).lower()
    for name in ("bookworm", "trixie", "forky", "sid"):
        if name in text.lower():
            return name
    # Nummer -> Name
    nummern = {"11": "bullseye", "12": "bookworm", "13": "trixie"}
    m = re.search(r"\b(\d{1,2})\b", text)
    if m and m.group(1) in nummern:
        return nummern[m.group(1)]
    return None


def _status_wert(status):
    """Debian-Status auf unsere Lesart bringen.

    resolved      -> behoben (fixed_version <= installiert: kein Befund)
    open          -> offen
    undetermined  -> offen (Debian hat es nicht entschieden)
    <no-dsa>      -> offen (wird nicht gefixt, also bleibt es)
    <not-affected>-> nicht betroffen
    <end-of-life> -> offen (kein Support mehr)
    <unfixed>     -> offen (kein Fix)
    """
    s = str(status or "").strip().lower()
    if s == "resolved":
        return "resolved"
    if s in ("<not-affected>", "not-affected"):
        return "not_affected"
    if s in ("<unfixed>", "unfixed", "open", "undetermined"):
        return "open"
    if s.startswith("<") and s.endswith(">"):
        return "open"
    return "open"


RELEASE_JE_NUMMER = {"11": "bullseye", "12": "bookworm", "13": "trixie"}


def _release_aus_fassung(version):
    """Suite aus der Debian-Revision: `1.12.0-1+deb12u4` -> bookworm.

    : Ein Paket aus bookworm kann auf einem trixie-Host liegen

    (libvpx7 1.12.0-1+deb12u4). Gegen trixies Fixfassung 1.15.0 verglichen
    waere es faelschlich offen - der Tracker fuehrt fuer bookworm
    1.12.0-1+deb12u1 als gefixt. Also gegen die Suite pruefen, fuer die
    das Paket gebaut wurde.

    Backports (`~bpo13+1` / `+bpo12+1`) werden gegen dieselbe Basis-Suite
    geprueft; der bpo-Zusatz nennt sie.
    """
    v = str(version or "")
    m = re.search(r"(?:~|\+|-)deb(\d{2})u?\d*", v)
    if m:
        return RELEASE_JE_NUMMER.get(m.group(1), "")
    m = re.search(r"(?:~|\+)bpo(\d{2})", v)
    if m:
        return RELEASE_JE_NUMMER.get(m.group(1), "")
    return ""


def _ist_backport(version):
    return "~bpo" in str(version) or "+bpo" in str(version)


def _vergleichsversion(version):
    """Fassung fuer den Versionsvergleich, ohne Backport-Zusatz.

    `1:2.4.72-1~bpo13+1` -> `1:2.4.72-1`. Debian sortiert `~` vor alles,
    ein Backport derselben Upstream-Fassung wuerde sonst kleiner als die
    Basis-Revision wirken und einen bereits enthaltenen Fix verdecken.
    Nur der Zusatz faellt weg, die Upstream-Fassung bleibt unveraendert.
    """
    v = str(version or "").strip()
    if not _ist_backport(v):
        return v
    return re.sub(r"(?:~|\+)bpo\d+(?:\+\d+)?$", "", v)


def _upstream(version):
    """Upstream-Teil ohne Epoch und ohne Debian-Revision.

    "1:2.4.72-1~bpo13+1" -> "2.4.72". Fuer den Vergleich mit einer
    Fixfassung der Basis-Suite zaehlt der Upstream-Stand: die Revision
    (~bpo13+1 gegen ~deb13u1) entscheidet nicht, ob der Fix drin ist.
    """
    v = str(version or "").strip()
    if ":" in v:
        v = v.split(":", 1)[1]
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    return v


# Diese Quellen bauen libvpx nicht mehr mit, sondern linken die

# Systembibliothek (Tracker-Hinweis zu CVE-2023-5217: "src:firefox,
# src:firefox-esr and src:thunderbird use the system libvpx starting in
# bookworm and above"). Der Tracker fuehrt sie trotzdem als "vulnerable",
# weil der Upstream-Code betroffen ist. Fuer die Bewertung zaehlt dann
# libvpx - ist das gepatcht, ist der Browser es auch.
BUNDLES = {"firefox", "firefox-esr", "thunderbird"}


def _gebundelt_gepatcht(tracker, release, cve, quelle, fassungen):
    if quelle not in BUNDLES:
        return False
    lv = (tracker.get("libvpx") or {}).get(cve) or {}
    fix = ((lv.get("releases") or {}).get(release) or {}).get("fixed_version")
    if not fix:
        return False        # libvpx ohne Fix: Aussage unklar, Fund bleibt
    inst = fassungen.get("libvpx")
    if not inst:
        # Bibliothek gar nicht installiert: es gibt keinen betroffenen Code
        # auf dem Host. Der Browser-Eintrag beschreibt dann nur den
        # Upstream-Stand.
        return True
    try:
        return version_vergleiche(_vergleichsversion(inst), fix) >= 0
    except Exception:
        return False


def _kev_cves_aus_cache():
    """KEV-CVEs aus dem lokalen Zwischenspeicher, ohne Netzaufruf.

    Der Paket-Lauf uebergibt die im Lauf geladene Menge selbst. Direkte
    Aufrufer sollen trotzdem KEV-Funde ohne Fix behalten; dafuer reicht der
    vorhandene Cache. Fehlt er, bleibt die Menge leer (kein Raten).
    """
    try:
        import gewichte as gw
        with open(gw.KEV_CACHE, encoding="utf-8") as f:
            daten = json.load(f)
        return set(gw.kev_index(daten))
    except Exception:
        return set()


def _versionsreihe(v):
    """: die "Reihe" einer Version - die erste Zahl.


    "2:2.11.0+samba4.22.11+dfsg-0+deb13u2" -> 2
    "2:4.3.7+dfsg-1"                      -> 4
    "1:9.2p1-2+deb12u7"                   -> 9
    ""
    """
    u = _upstream(v)
    m = re.match(r"(\d+)", u or "")
    return int(m.group(1)) if m else None


BROWSER_PAKETE = {
    "chromium", "chromium-browser", "chromium-common",
    "firefox", "firefox-esr", "thunderbird",
    "google-chrome", "chrome",
}


def _ist_zahlenversion(v):
    """Reine Zahlenversion wie 142.0.7444.175 (ohne +dfsg/+samba-Zusatz)."""
    return bool(re.fullmatch(r"\d+(?:\.\d+)*", _upstream(v) or ""))


def _reihe_passt(installed, fix, paket=None):
    """: Gehoeren installierte Version und Fixversion zur selben Reihe?


    GEMESSEN - 181 offene Funde auf libldb2/libtdb1/libtalloc2/libtevent0t64,
    Quelle `samba`, mit Fixversionen wie `2:4.3.7+dfsg-1`. Installiert war
    `2:2.11.0+samba4.22.11+dfsg-0+deb13u2`. Der Vergleich 2.11.0 < 4.3.7
    "gilt" - aber das sind zwei verschiedene Versionsschemata: Samba 4.x
    und libldb 2.x. Auf trixie mit samba 4.22 ist CVE-2017-7494 nicht offen.

    Reihen gleich -> Vergleich ist sinnvoll.
    Reihen verschieden -> die Zuordnung ist zu pruefen, kein offener Fund.

    AUSNAHME Browser (Chromium 142 mit Fix 143): dort ist ein hoeherer
    Major ein normales Update, kein fremdes Schema. Ebenso bei reinen
    Zahlenversionen; der Reihenfilter darf einen echten Versionssprung
    nicht als "nicht vergleichbar" verwerfen.
    """
    ri, rf = _versionsreihe(installed), _versionsreihe(fix)
    if ri is None or rf is None:
        return True        # keine Aussage moeglich: nicht verwerfen
    if ri == rf:
        return True
    if paket and str(paket).lower() in BROWSER_PAKETE:
        return True
    if _ist_zahlenversion(installed) and _ist_zahlenversion(fix):
        return True
    return False


def pruefe_paket(tracker, name, version, release, quelle_unsicher=False):
    """Ein Paket gegen den Tracker. Gibt Liste von Funden.

    Jeder Fund:
        {"cve", "beschreibung", "status", "fix", "scope", "belegt_durch"}
    """
    eintrag = tracker.get(name)
    if not eintrag:
        return []          # Tracker kennt das Paket nicht -> keine Aussage

    funde = []
    for cve, info in eintrag.items():
        rel = (info.get("releases") or {}).get(release) or {}
        status = rel.get("status")
        if not status:
            continue
        art = _status_wert(status)
        if art == "not_affected":
            continue

        fix = rel.get("fixed_version") or ""
        # GEMESSEN - 181 offene Funde auf libldb2/libtdb1/libtalloc2/

        # libtevent0t64 mit Quelle `samba` und Fixversionen wie
        # `2:4.3.7+dfsg-1`, waehrend `2:2.11.0+samba4.22.11+dfsg...`
        # installiert war. 2.11.0 < 4.3.7 "gilt" - aber libldb traegt ein
        # eigenes Versionsschema (2.x), die Samba-Fixversion ist 4.x.
        # Der Vergleich ist dann nicht falsch gerechnet, sondern bedeutungslos.
        if fix and version and not _reihe_passt(version, fix, name):
            continue
        if art == "resolved" and fix and version:
            # Ist die installierte Version >= Fix, ist die Luecke zu.
            try:
                if version_vergleiche(version, fix) >= 0:
                    continue
            except Exception:
                pass
        # -15: GEMESSEN - `resolved` OHNE Fixversion fiel durch und

        # wurde zum Befund. Der Tracker sagt "erledigt", wir haben nur
        # keine Nummer. Das ist kein offener Befund, sondern eine
        # Aussage ohne Beleg - und gehoert in die Zaehlung
        # "ueber_quelle", nicht in die Liste.
        if art == "resolved" and not fix:
            # "erledigt" ohne Nummer: keine Aussage, kein Befund. (Der
            # Zaehler steht in abgleich; hier ist `stats` nicht sichtbar.)
            continue

        # Ist ein Fix bekannt? Ohne diese Angabe sieht

        # "fix: '' + status offen" aus wie ein vergessener Wert - dabei
        # heisst es meistens "Debian hat keinen Fix".
        if fix:
            fix_stand = "fix_bekannt"
        elif art == "open":
            fix_stand = "kein_fix"
        else:
            fix_stand = "kein_fix"

        funde.append({
            "cve": cve,
            "ist_cve": str(cve).startswith("CVE-"),
            "beschreibung": str(info.get("description") or "")[:400],
            "status": status,
            "fix": fix,
            "fix_stand": fix_stand,
            "scope": info.get("scope") or "",
            "urgency": rel.get("urgency") or "",
            "belegt_durch": f"https://security-tracker.debian.org/tracker/{cve}",
            "paket_url": f"https://security-tracker.debian.org/tracker/{name}",
        })
    return funde


def abgleich(pakete, os_text, tracker=None, max_pro_paket=0, kev_cves=None,
             kernel=None):
    """max_pro_paket: 0 = alles. Die Ansicht entscheidet, was sie zeigt.

    Alle Pakete gegen den Tracker. Gibt (befunde, statistik).

    Keine Version -> kein Befund (Grenze 1 aus dem Auftrag).
    `kev_cves`: Menge der CVEs aus der CISA-KEV-Liste. Ohne Angabe wird der
    lokale KEV-Cache gelesen. Ein Fund ohne Fix wird nur verworfen, wenn er
    kein KEV-Treffer ist - eine nachweislich ausgenutzte Luecke ohne Patch
    darf nicht unsichtbar sein.
    """
    release = release_name(os_text)
    if tracker is None:
        tracker, herkunft = lade_tracker()
    else:
        herkunft = "uebergeben"

    stats = {
        "pakete_gesamt": len(pakete),
        "ohne_version": 0,
        "nicht_im_tracker": 0,
        "geprueft": 0,
        "befunde": 0,
        "ueber_quelle": 0,
        "release": release,
        "tracker_herkunft": herkunft,
    }
    stats["tracker_herkunft"] = herkunft

    _laufend = str(kernel or "").strip().lower()
    _kern, _rest = [], []
    for _p in (pakete or []):
        if not isinstance(_p, dict):
            _rest.append(_p); continue
        _n = str(_p.get("name") or "").strip().lower().split(":", 1)[0]
        if _n.startswith(("linux-headers-", "linux-tools-", "linux-libc-dev",
                          "linux-doc", "linux-kbuild-", "linux-cloud-tools-")):
            continue
        if _n.startswith(("linux-image-", "linux-modules-")):
            if _laufend and not (_n.startswith("linux-image-" + _laufend)
                                 or _n.startswith("linux-modules-" + _laufend)):
                continue
            _kern.append(_p)
        else:
            _rest.append(_p)
    if _laufend and _kern:
        _img = [p for p in _kern if str(p.get("name") or "").lower().startswith("linux-image-" + _laufend)]
        _mod = [p for p in _kern if str(p.get("name") or "").lower().startswith("linux-modules-" + _laufend)]
        _kern = _img[:1] if _img else _mod[:1]
    pakete = _kern + _rest
    fassungen = {}
    for p in pakete:
        _q = (str(p.get("quelle_paket") or "").strip()
              or str(p.get("name") or "").split(":")[0].strip())
        if _q.startswith("linux-signed"):
            _q = "linux" + _q[len("linux-signed"):]
        q = _q
        v = (str(p.get("quelle_version") or "").strip()
             or str(p.get("version") or "").strip())
        if q and v:
            fassungen.setdefault(q, v)

    befunde = []
    ueber_quelle = 0
    _kev = set(kev_cves) if kev_cves is not None else None
    for p in pakete:
        name = str(p.get("name") or "")
        version = str(p.get("version") or "")
        qp = str(p.get("quelle_paket") or "")
        if qp.startswith("linux-signed"):
            qp = "linux" + qp[len("linux-signed"):]
        if not name:
            continue
        if not version:
            stats["ohne_version"] += 1
            continue
        qv = str(p.get("quelle_version") or "").strip()
        qp_roh = str(p.get("quelle_paket") or "").strip()
        quelle_unsicher = bool(qp_roh and qp_roh != name and not qv)

        # Auflage 6: erst der Quellpaketname, dann der Binaername.

        # Der Tracker schluesselt nach Quellpaketen - `libssl3t64` steht
        # dort nicht, `openssl` schon.
        schluessel = None
        if qp and qp in tracker:
            schluessel = qp
            ueber_quelle += 1
        elif name in tracker:
            schluessel = name

        if schluessel is None:
            stats["nicht_im_tracker"] += 1
            continue
        # Backports werden geprueft, aber gegen die Basis-Suite.

        # Der Tracker fuehrt sie nicht als eigenes Release; `~bpo13+1` /
        # `+bpo12+1` nennt die Suite, fuer die gebaut wurde. Der Zusatz
        # faellt beim Versionsvergleich weg, damit ein enthaltener Fix
        # (gleiche Upstream-Fassung) nicht wegen des `~` als aelter gilt.
        if _ist_backport(version):
            stats["backport"] = stats.get("backport", 0) + 1
        stats["geprueft"] += 1
        vergleich = _vergleichsversion(qv or version)
        # gegen die Suite pruefen, fuer die das Paket gebaut wurde.

        rel = _release_aus_fassung(qv or version) or release
        funde = pruefe_paket(tracker, schluessel, vergleich, rel,
                             quelle_unsicher=quelle_unsicher)
        for f in (funde[:max_pro_paket] if max_pro_paket else funde):
            # "Debian fixt nicht" ist kein Fund. Der Tracker fuehrt

            # hunderte CVEs als `vulnerable` mit <no-dsa> (Minor issue) -
            # freerdp3 207, binutils 70 auf einem Pi-hole. Das ist kein
            # Handlungsbedarf und sprengt jede Liste. Gezaehlt, nicht
            # gespeichert. Wer sie sehen will: NGHLS_AUCH_OHNE_FIX=1.
            #
            # Ausnahme KEV: Wird die Luecke nachweislich aktiv ausgenutzt,
            # ist "Debian fixt nicht" keine Entschuldigung. Sie bleibt
            # sichtbar, auch ohne Patch - sonst ist der einzige Hinweis
            # auf einen laufenden Angriff unsichtbar.
            if str(f.get("fix_stand") or "") == "kein_fix":
                if _kev is None:
                    _kev = _kev_cves_aus_cache()
                if (f.get("cve") in _kev
                        and str(f.get("urgency") or "").lower()
                        != "unimportant"):
                    stats["kev_ohne_fix"] = stats.get("kev_ohne_fix", 0) + 1
                elif os.environ.get("NGHLS_AUCH_OHNE_FIX", "") != "1":
                    stats["ohne_fix"] = stats.get("ohne_fix", 0) + 1
                    continue
            if _gebundelt_gepatcht(tracker, release, f.get("cve"),
                                   schluessel, fassungen):
                stats["gebundelt"] = stats.get("gebundelt", 0) + 1
                continue
            f["paket"] = name
            if qp and qp != name:
                f["quelle_paket"] = qp
            f["version"] = version
            if qv:
                f["quelle_version"] = qv
            # Liegt das Binary hinter seiner eigenen Quelle zurueck

            # (Altlast aus der Vorgaengersuite), ist es nicht patchbar -
            # nur entfernbar. Das gehoert an den Fund, nicht in die Tonne.
            if qv and f.get("fix"):
                try:
                    if (version_vergleiche(_vergleichsversion(version),
                                           f["fix"]) < 0
                            and version_vergleiche(_vergleichsversion(qv),
                                                   f["fix"]) >= 0):
                        f["altlast"] = True
                        f["quelle_version"] = qv
                except Exception:
                    pass
            befunde.append(f)
    stats["befunde"] = len(befunde)
    stats["ueber_quelle"] = ueber_quelle
    return befunde, stats


if __name__ == "__main__":
    # Selbsttest ohne Netz: zwei Versionen vergleichen
    faelle = [
        ("3.5.1-1", "3.5.2-1", -1),
        ("3.5.2-1", "3.5.1-1", 1),
        ("3.5.1-1", "3.5.1-1", 0),
        ("1:10.0p2-1", "1:10.0p2-2", -1),
        ("10.0p2", "10.0p3", -1),
        ("7.88.1-10+deb12u15", "7.88.1-10+deb12u5", 1),
    ]
    fehler = 0
    for a, b, soll in faelle:
        ist = version_vergleiche(a, b)
        ok = ist == soll
        if not ok:
            fehler += 1
        print(f"{'ok  ' if ok else 'FEHL'} {a:24} vs {b:24} -> {ist} (soll {soll})")
    print()
    print(f"{len(faelle)-fehler}/{len(faelle)} richtig")
