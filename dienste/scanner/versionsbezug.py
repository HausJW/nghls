# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" Stufe 2: Versionsbezug aus dem CVE-Text.


Der Umweg, den NVD uns aufzwingt: KEV nennt Hersteller und Produkt, aber keine
Version. Die CVE-Beschreibung nennt sie oft:

    "sshd in OpenSSH before 10.6p2 on Linux ... lacks a workaround for a
     password authentication bypass"

Aus "before 10.6p2" und "gesehen: 9.6p1" wird eine belastbare Aussage:
**9.6p1 liegt vor 10.6p2, also betroffen.**

Das ist kein Raten - es ist das Lesen dessen, was dasteht. Wo der Text keine
Version nennt, bleibt es bei "ungeprueft".
"""
import re

# Muster, die eine Obergrenze nennen: "before X", "prior to X", "up to X",
# "through X", "X and earlier"
RE_VOR = re.compile(
    r"\b(?:before|prior\s+to|earlier\s+than|up\s+to|through)\s+"
    r"(?:version\s+)?v?(\d+(?:\.\d+)*(?:p\d+)?)", re.IGNORECASE)

RE_BIS = re.compile(
    r"v?(\d+(?:\.\d+)*(?:p\d+)?)\s+and\s+(?:earlier|before)", re.IGNORECASE)

RE_BEREICH = re.compile(
    r"(?:from|between)\s+v?(\d+(?:\.\d+)*(?:p\d+)?)\s+(?:to|and)\s+"
    r"v?(\d+(?:\.\d+)*(?:p\d+)?)", re.IGNORECASE)


def _version_tuple(text):
    """'10.6p2' -> (10, 6, 2). Nicht-numerische Teile zaehlen als 0."""
    if not text:
        return None
    teile = re.split(r"[.p\-]", str(text))
    zahlen = []
    for t in teile:
        try:
            zahlen.append(int(t))
        except ValueError:
            zahlen.append(0)
    return tuple(zahlen) if zahlen else None


def _kleiner(a, b):
    """Ist Version a kleiner als b? Ungleich lange Tupel auffuellen."""
    if a is None or b is None:
        return None
    laenge = max(len(a), len(b))
    a = a + (0,) * (laenge - len(a))
    b = b + (0,) * (laenge - len(b))
    return a < b


# CVE-2026-123158 betrifft OpenSSH nur auf musl-Systemen (Alpine, OpenWrt).
# Die Beschreibung nennt die Bedingung; hier steht sie zusaetzlich fuer den
# Fall, dass ein Feed den Text verkuerzt hat.
MUSL_CVES = {"CVE-2026-123158"}

_OS_RE = re.compile(
    r"\b(?:on|for|under|in)\s+(windows|linux|macos|mac\s*os\s*x|debian|"
    r"ubuntu|alpine(?:\s+linux)?|openwrt|fedora|red\s*hat|rhel|centos|"
    r"android|ios|freebsd|netbsd|openbsd|solaris)\b", re.I)


def _os_familien(os_text):
    t = str(os_text or "").lower()
    if not t:
        return set()
    fam = set()
    if "alpine" in t:
        fam.update(("alpine", "linux", "musl"))
    if "openwrt" in t:
        fam.update(("openwrt", "linux", "musl"))
    if "musl" in t:
        fam.add("musl")
    if "debian" in t:
        fam.update(("debian", "linux"))
    if "ubuntu" in t:
        fam.update(("ubuntu", "linux"))
    if "fedora" in t:
        fam.update(("fedora", "linux"))
    if "rhel" in t or "red hat" in t or "redhat" in t or "centos" in t:
        fam.update(("rhel", "linux"))
    if "windows" in t:
        fam.add("windows")
    if "macos" in t or "mac os" in t or "darwin" in t:
        fam.add("macos")
    if "android" in t:
        fam.update(("android", "linux"))
    if "ios" in t:
        fam.add("ios")
    if "freebsd" in t:
        fam.add("freebsd")
    if "netbsd" in t:
        fam.add("netbsd")
    if "openbsd" in t:
        fam.add("openbsd")
    if "solaris" in t:
        fam.add("solaris")
    if "linux" in t:
        fam.add("linux")
    return fam


def _cpe_os_produkt(cpe):
    t = str(cpe or "").replace("cpe:/", "cpe:2.3:").split(":")
    if len(t) >= 5 and t[2] == "o":
        return (t[4] or "").lower().replace("_", " ")
    return ""


def os_aussage(beschreibung, os_text=None, cve=None, cpes=None):
    """Betriebssystem-Bedingung aus CVE-Text und CPE pruefen.

    Rueckgabe: True (passt), False (passt nicht), None (nicht entscheidbar).
    """
    text = str(beschreibung or "").lower()
    cve = str(cve or "").upper()
    bedingungen = set()
    if cve in MUSL_CVES or "musl" in text:
        bedingungen.add("musl")
    m = _OS_RE.search(text)
    if m:
        roh = re.sub(r"\s+", " ", m.group(1).lower()).strip()
        zuordnung = {
            "windows": "windows", "linux": "linux", "macos": "macos",
            "mac os x": "macos", "debian": "debian", "ubuntu": "ubuntu",
            "alpine": "alpine", "alpine linux": "alpine",
            "openwrt": "openwrt", "fedora": "fedora",
            "red hat": "rhel", "redhat": "rhel", "rhel": "rhel",
            "centos": "rhel", "android": "android", "ios": "ios",
            "freebsd": "freebsd", "netbsd": "netbsd",
            "openbsd": "openbsd", "solaris": "solaris",
        }
        fam = zuordnung.get(roh)
        if fam:
            # "on Linux, when musl" meint nur die musl-Teilmenge; ein
            # allgemeines Linux darf daneben nicht alles freigeben.
            if not (fam == "linux" and "musl" in bedingungen):
                bedingungen.add(fam)
    os_cpes = []
    for cpe in (cpes or []):
        prod = _cpe_os_produkt(cpe)
        if prod:
            os_cpes.append(prod)
    fams = _os_familien(os_text)
    if os_cpes:
        if not fams:
            return None
        erlaubt = set()
        for prod in os_cpes:
            p = prod.lower()
            if "window" in p:
                erlaubt.add("windows")
            elif "mac" in p or "os x" in p:
                erlaubt.add("macos")
            elif "debian" in p:
                erlaubt.add("debian")
            elif "ubuntu" in p:
                erlaubt.add("ubuntu")
            elif "alpine" in p:
                erlaubt.add("alpine")
            elif "openwrt" in p:
                erlaubt.add("openwrt")
            elif "linux" in p or "kernel" in p:
                erlaubt.add("linux")
            elif "android" in p:
                erlaubt.add("android")
            elif "ios" in p:
                erlaubt.add("ios")
            elif "freebsd" in p:
                erlaubt.add("freebsd")
            elif "solaris" in p:
                erlaubt.add("solaris")
        if erlaubt and not (fams & erlaubt):
            return False
    if bedingungen:
        if not fams:
            return None
        if "musl" in bedingungen and not (fams & {"musl", "alpine", "openwrt"}):
            return False
        if not (fams & bedingungen):
            return False
    return True


def betroffen(beschreibung, version, os_text=None, cve=None, cpes=None):
    """Ist diese Version nach dem CVE-Text betroffen?

    Gibt (status, grund) zurueck:
      status = True  -> betroffen
      status = False -> nicht betroffen
      status = None  -> Text nennt keine Version, keine Aussage

    Betriebssystem-Bedingungen aus Beschreibung und CPE werden beachtet;
    ohne erkennbares System bleibt die Aussage offen (None), nicht "frei".
    """
    if not beschreibung or not version:
        return None, "keine Beschreibung oder Version"
    os_ok = os_aussage(beschreibung, os_text=os_text, cve=cve, cpes=cpes)
    if os_ok is False:
        return False, "Betriebssystem-Bedingung nicht erfuellt"
    if os_ok is None:
        return None, "Betriebssystem-Bedingung nicht entscheidbar"
    text = beschreibung
    v = _version_tuple(version)
    if v is None:
        return None, f"Version '{version}' unlesbar"

    # "X and earlier"
    m = RE_BIS.search(text)
    if m:
        # -31: GEMESSEN - hier stand ein Tupelvergleich mit

        # ungleich langen Tupeln: `v == (grenze + (0,)*...)`. (3, 1)
        # und (3, 1, 0) sind in Python NICHT gleich, also galt "3.1"
        # als nicht betroffen von "3.1 and earlier" - je nachdem, wie
        # viele Teile die Version hatte.
        # Jetzt beide auf gleiche Laenge auffuellen, dann <=.
        grenze = _version_tuple(m.group(1))
        _lang = max(len(v), len(grenze))
        _v = v + (0,) * (_lang - len(v))
        _g = grenze + (0,) * (_lang - len(grenze))
        if _v <= _g:
            return True, f"Version {version} <= {m.group(1)} (Text: '{m.group(0)}')"
        return False, f"Version {version} > {m.group(1)} (Text: '{m.group(0)}')"

    # "before X"
    m = RE_VOR.search(text)
    if m:
        grenze = _version_tuple(m.group(1))
        if _kleiner(v, grenze):
            return True, (f"Version {version} liegt vor {m.group(1)} "
                          f"(Text: '{m.group(0)}')")
        return False, (f"Version {version} liegt nicht vor {m.group(1)} "
                       f"(Text: '{m.group(0)}')")

    # "from X to Y"
    m = RE_BEREICH.search(text)
    if m:
        # -30: GEMESSEN - `_kleiner(unten, v) and _kleiner(v, oben)`

        # schloss BEIDE Grenzen aus. Ein Text "from 3.1 to 3.5" liess
        # 3.1 und 3.5 als "nicht betroffen" durch, obwohl NVD den
        # Bereich inklusiv meint. Semantik: unten <= v <= oben.
        unten, oben = _version_tuple(m.group(1)), _version_tuple(m.group(2))
        _lang = max(len(v), len(unten), len(oben))
        _v = v + (0,) * (_lang - len(v))
        _u = unten + (0,) * (_lang - len(unten))
        _o = oben + (0,) * (_lang - len(oben))
        if _u <= _v <= _o:
            return True, (f"Version {version} im Bereich {m.group(1)}-{m.group(2)}")
        return False, f"Version {version} nicht im Bereich {m.group(1)}-{m.group(2)}"

    return None, "Text nennt keine Version"


def probe():
    """Selbsttest mit den echten Texten."""
    faelle = [
        ("sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used",
         "9.6p1", True),
        ("sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used",
         "10.0p2", True),
        ("sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used",
         "10.6p2", False),
        ("A flaw in Product X 3.1 and earlier allows", "2.9", True),
        ("A flaw in Product X 3.1 and earlier allows", "3.5", False),
        ("Ein Text ohne jede Versionsangabe", "1.0", None),
    ]
    print("=== betroffen() Selbsttest ===")
    ok = 0
    for text, version, erwartet in faelle:
        ist_musl = "musl" in text.lower()
        status, grund = betroffen(
            text, version,
            os_text="Alpine Linux" if ist_musl else None)
        passt = (status == erwartet)
        ok += passt
        print(f"  {'OK ' if passt else 'FEHL'} {version:8} -> {status}  {grund[:60]}")
    print(f"  {ok} von {len(faelle)} richtig")
    return ok == len(faelle)


if __name__ == "__main__":
    probe()
