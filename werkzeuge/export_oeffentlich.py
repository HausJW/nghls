#!/usr/bin/env python3
"""Baut aus dem Arbeitsstand einen oeffentlichen Baum fuer GitHub.

Der Gitea-Stand bleibt unangetastet. Hier wird nur kopiert und gefiltert.

    python3 werkzeuge/export_oeffentlich.py /tmp/nghls-export
"""
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

WEG = ["docs/Anforderungen.md",
       # Pruefstand nennt Labor-IPs und gehoert nicht in den oeffentlichen Baum.
       "werkzeuge/pruefstand.py",
       "werkzeuge/sperrwoerter.local"]
T_RE = re.compile(r"\bT-\d{2,3}[a-zA-Z]?\b")
WEG_RE = re.compile(r"[\(\[]?T-\d{2,3}[a-zA-Z]?[\)\]]?(?::|-|-)?[ \t]?")
KLAMMER_RE = re.compile(r"[ \t]*\(\s*T-\d{2,3}[a-zA-Z]?[^)]*\)")
Q3 = '"' * 3
S3 = "'" * 3
PY = (".py",)
FREI = (".html", ".md", ".css", ".js", ".yml", ".yaml", ".sh", ".txt",
        ".ps1", ".psm1", ".xml", ".conf", ".example", ".env", ".toml", ".json")


HIER = os.path.dirname(os.path.abspath(__file__))
# die Repo-Wurzel, fuer `git archive` (Vergleich gegen das

# Original).
HIER_ORDNER = os.path.dirname(HIER)


def archiv(ziel):
    p = subprocess.run(["git", "archive", "--format=tar", "HEAD"], capture_output=True)
    p.check_returncode()
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as f:
        f.write(p.stdout)
        pfad = f.name
    with tarfile.open(pfad) as t:
        t.extractall(ziel)
    os.unlink(pfad)


def ist_kommentar(zeile):
    s = zeile.lstrip()
    return (s.startswith("#") or s.startswith("//") or s.startswith("/*")
            or s.startswith("*") or s.startswith("<!--")
            or s.startswith(Q3) or s.startswith(S3))


def filtere(pfad, bericht):
    """-13/14: T-Nummern nur dort entfernen, wo sie Prosa sind.


    GEMESSEN - hier standen `im_doc`, `im_string`, `oeffnet` und
    `ist_kommentar`, und keine davon beeinflusste das Ergebnis: jede
    Zeile mit einer T-Nummer wurde angefasst, auch `x = ""`.


    Jetzt: Kommentarzeilen, Docstrings und bei allen Nicht-Python-
    Dateien der Fliesstext. Ausfuehrbarer Python-Code bleibt unangetastet.
    Der Parameter `ueberall` ist weggelassen - ein Schalter, der nie
    ausgewertet wird, ist eine Luege im Funktionskopf.
    """
    with open(pfad, encoding="utf-8", errors="surrogateescape") as f:
        zeilen = f.readlines()

    ist_py = pfad.endswith(".py")
    raus, treffer = [], 0
    im_doc = False
    trenner = ""

    for z in zeilen:
        s_ = z.strip()

        if not ist_py:
            # Markdown, Shell, YAML, PS1: T-Nummern sind hier Prosa.
            if T_RE.search(z):
                treffer += len(T_RE.findall(z))
                raus.append(_entferne(z))
            else:
                raus.append(z)
            continue

        if im_doc:
            if T_RE.search(z):
                treffer += len(T_RE.findall(z))
                raus.append(_entferne(z))
            else:
                raus.append(z)
            # Docstring endet, wenn der Trenner allein steht oder
            # ein zweites Mal in der Zeile auftaucht.
            if s_.count(trenner) >= 1 and (s_ == trenner or
                                           s_.count(trenner) == 1):
                im_doc = False
            continue

        for anf in ("\"\"\"", "'''"):
            if s_.startswith(anf):
                trenner = anf
                im_doc = s_.count(anf) == 1
                break
        if s_.startswith(("\"\"\"", "'''")):
            if T_RE.search(z):
                treffer += len(T_RE.findall(z))
                raus.append(_entferne(z))
            else:
                raus.append(z)
            continue

        # Kommentarzeile: ersetzen. Code: unveraendert.
        if ist_kommentar(z):
            if T_RE.search(z):
                treffer += len(T_RE.findall(z))
                raus.append(_entferne(z))
            else:
                raus.append(z)
            continue

        # GEMESSEN - eine CODE-Zeile mit Kommentar am Ende

        # cves_aus_zuordnung = {} # 

        # hat eine T-Nummer im Kommentar, nicht im Code. Bisher landete die
        # Zeile im Zweig "Code unveraendert" und die Nummer blieb stehen.
        # Jetzt: nur den Kommentar-Teil ersetzen, den Code stehen lassen.
        if "#" in z and not _im_string(z, z.index("#")):
            code, haerte, kommentar = z.partition("#")
            if T_RE.search(kommentar):
                treffer += len(T_RE.findall(kommentar))
                raus.append(code + haerte + _entferne(kommentar))
                continue

        # GEMESSEN - die letzten sechs T-Nummern standen in

        # STRINGS, die einem Aufruf als Argument gegeben werden:
        # _loesche_doc(sid, f"Burst deckt den Tag ab")

        # grund = "Auftrags-Endpunkt fehlt"

        # Das sind Meldungstexte, kein Code: ein Anwender sieht sie, ein
        # Programmierer liest sie nicht. Eine Ticketnummer darin ist eine
        # Ausrede, kein Verweis (INVARIANTEN I5: Feldname, ein Typ).
        #
        # Regel: steht die Nummer in einem String-Literal UND der Code
        # ausserhalb der Strings ist kein Zuweisungs-Ziel einer Variable,
        # deren Wert spaeter als CODE gelesen wird (kein json.loads,
        # kein getattr), wird sie entfernt. Das ist zu fein fuer einen
        # Baum ohne Semantik - darum eng: nur wenn der String ein
        # Argument oder ein Meldungs-Wert ist.
        if "(" in z or re.search(r"=\s*[fFrRbB]?[\"']", z):
            neu_z = _entferne_nur_strings(z)
            if neu_z != z:
                treffer += len(T_RE.findall(z))
                raus.append(neu_z)
                continue

        raus.append(z)

    # GEMESSEN - 42 T-Nummern blieben, weil sie in STRINGS stehen:

    # "grund": "Konsistenz-Endpunkt fehlt"

    # sagt richtig: `x = ""` bleibt unveraendert - das ist CODE.

    # Aber ein Meldungstext ist kein Code. Was in einer Zeile mit einem
    # String-Literal steht UND keine Zuweisung ist, wird ersetzt.
    #
    # Die Zeichenkette selbst bleibt: aus "… fehlt" wird

    # "… fehlt". Eine Zuweisung (`= "…T-…"`) wird nicht angefasst.
    if ist_py:
        for i, z in enumerate(raus):
            if not T_RE.search(z) or nicht_anfassen(z):
                continue
            neu_z = _entferne(z)
            if neu_z != z:
                treffer += len(T_RE.findall(z))
                raus[i] = neu_z

    if treffer:
        with open(pfad, "w", encoding="utf-8",
                  errors="surrogateescape") as f:
            f.writelines(raus)
        bericht["dateien"] += 1
        bericht["stellen"] += treffer


def _im_string(z, pos):
    """Steht das Zeichen an `pos` in einem String-Literal?"""
    anfuehrer = None
    i = 0
    while i < pos:
        c = z[i]
        if anfuehrer:
            if c == "\\":
                i += 2
                continue
            if c == anfuehrer:
                anfuehrer = None
        elif c in ("\"", "'"):
            anfuehrer = c
        i += 1
    return anfuehrer is not None


def _entferne_nur_strings(z):
    """: entfernt T-Nummern NUR innerhalb von String-Literalen.


    Der Code zwischen den Strings bleibt Zeichen fuer Zeichen gleich -
    damit zerbricht keine Einrueckung und keine Klammer.
    """
    teile = []
    anfuehrer = None
    puffer = ""
    i = 0
    while i < len(z):
        c = z[i]
        if anfuehrer:
            puffer += c
            if c == "\\" and i + 1 < len(z):
                puffer += z[i + 1]
                i += 2
                continue
            if c == anfuehrer:
                # String zu Ende: Inhalt bereinigen
                teile.append(_entferne(puffer))
                puffer = ""
                anfuehrer = None
        else:
            if c in ("\"", "'"):
                teile.append(puffer)
                puffer = ""
                anfuehrer = c
                puffer += c
            else:
                teile.append(c)
        i += 1
    teile.append(puffer)
    return "".join(teile)


def nicht_anfassen(z):
    """: Zeilen, in denen eine T-Nummer Code ist, nicht Prosa.


    `x = ""` bleibt. Ebenso ein Import, ein Aufruf mit

    String-Argument, den jemand bewusst so geschrieben hat.

    Erlaubt sind Zeilen, in denen der String offensichtlich ein TEXT ist:
      - ein Dict-Wert mit Text:   "grund": "..."
      - ein return mit Meldung:   return False, "..."
      - ein f-String in einem Aufruf, der einen Text weitergibt
    Alles mit einer Zuweisung oder einem Import bleibt unangetastet.
    """
    s = z.strip()
    if not s:
        return True
    if s.startswith(("import ", "from ", "def ", "class ", "@")):
        return True
    # GEMESSEN - eine Zuweisung mit Kommentar am Zeilenende

    # (`cves_aus_zuordnung = {} # `) ist KEIN Code, was die Nummer

    # angeht: sie steht im Kommentar.
    # Also: erst den Kommentar abschneiden; was davor steht, entscheidet.
    code_teil = s.split("#", 1)[0].rstrip() if "#" in s else s
    if not code_teil:
        return False          # Zeile ist nur ein Kommentar
    # Zuweisung: der Wert wird programmatisch gelesen.
    if re.match(r"^[A-Za-z_][\w.\[\]'\"]*\s*(:[^=]+)?=(?!=)", code_teil):
        return True
    # Ein Aufruf/Konstruktor mit dem Text als Argument bleibt.
    if re.match(r"^[A-Za-z_][\w.]*\(", code_teil):
        return True
    return False


def _entferne(z):
    """: entfernt T-Nummern, ohne die Zeile zu zerlegen.


    GEMESSEN - der erste Versuch war zu grob: WEG_RE frass den Text
    NACH der Nummer mit. Aus dem Anfang eines Docstrings wurde dadurch
    der Trenner selbst, die Einrueckung ging verloren, und 67
    Python-Dateien waren nicht mehr uebersetzbar.

    Jetzt: KLAMMER_RE raeumt eine Klammer weg, die nur aus einer
    T-Nummer und einem Zusatz besteht; danach wird NUR die Nummer
    selbst entfernt. Kein Zeichen ausserhalb der Nummer wird
    angefasst.
    """
    # GEMESSEN - `re.sub(r"\(\s*\)", "", neu)` lief auf JEDER

    # Zeile, die als String-Literal bearbeitet wurde - auch auf Zeilen
    # ohne T-Nummer. `datetime.now()` wurde damit zu `datetime.now`: die
    # Klammern weg, die Datei syntaktisch gueltig, der Fehler erst zur
    # Laufzeit ("'builtin_function_or_method' object has no attribute
    # 'strftime'").
    #
    # Die Regel soll NUR die leere Klammer aufraeumen, die nach dem
    # Entfernen einer T-Nummer uebrig bleibt. Also: nur, wenn in dieser
    # Zeile tatsaechlich etwas ersetzt wurde.
    vorher = z
    neu = KLAMMER_RE.sub("", z)
    neu = T_RE.sub("", neu)
    if neu != vorher:
        # -4: GEMESSEN - die Aufraeum-Regeln liefen auf der

        # GANZEN Zeile. `x = datetime.now() # ` verlor dadurch

        # die Aufruf-Klammern: im Kommentar stand eine T-Nummer, im
        # Code ein Aufruf.
        #
        # Jetzt nur der Leerraum, der durch das Entfernen entstanden
        # ist. Eine leere Klammer nur, wenn sie der Rest eines
        # Klammer-Ausdrucks war - also wenn die Zeile keinen Code
        # vor dem Kommentar mehr traegt.
        neu = re.sub(r"[ \t]{2,}", " ", neu)
        neu = re.sub(r"\s+([,;.])", r"\1", neu)
        # -5: "X # Grund" -> "X # Grund" (Doppelpunkt ohne

        # linke Seite ist kein Satzzeichen mehr).
        neu = re.sub(r"#\s*:\s*", "# ", neu)
        if "#" not in z:
            neu = re.sub(r"\(\s*\)", "", neu)
    # GEMESSEN - z kam mit Zeilenende herein. `neu.lstrip()`

    # schluckte es, und die naechste Zeile rutschte in den Kommentar:
    # cves_aus_zuordnung = {} # 

    #   abgebrochen = False
    # wurde zu
    #   cves_aus_zuordnung = {}   #     abgebrochen = False
    # Im ausgelieferten Paket fehlte damit eine Zuweisung, und der
    # Scanner starb mit UnboundLocalError. Zeilenende bleibt jetzt.
    ende = "\n" if z.endswith("\n") else ""
    kern = z[:-1] if ende else z
    kopf_alt = kern[:len(kern) - len(kern.lstrip())]
    return kopf_alt + neu.lstrip() + ende


BINAER = (".csv", ".png", ".jpg", ".jpeg", ".pdf", ".woff", ".woff2", ".ico",
          ".gz", ".zip", ".tar", ".db", ".so", ".pyc", ".svg")


def ist_text(pfad):
    if pfad.lower().endswith(BINAER):
        return False
    try:
        with open(pfad, "rb") as f:
            return b"\x00" not in f.read(2048)
    except Exception:
        return False


# Oeffentliche IPs und MACs gehoeren nicht in den Export. Der Export
# ersetzt nichts still - er bricht ab und nennt Datei und Zeile.
_OEFF_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])")
_OEFF_MAC = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])")
_OEFF_MAC_BIND = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}-){5}[0-9a-f]{2}(?![0-9a-f])")
_OEFF_IPV6 = re.compile(
    r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f])")
_OEFF_DDNS = re.compile(
    r"(?i)\b(?:[a-z0-9-]+\.)+(?:synology\.me|dyndns\.(?:org|net|com)|"
    r"ddns\.net|duckdns\.org|no-ip\.(?:org|com|biz)|dynv6\.net|"
    r"myfritz\.net|selfhost\.de)\b")
_OEFF_FESTE_MAC = {
    "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff",
    "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03",
    "1e:aa:bb:cc:dd:ee", "d2:11:22:33:44:55", "02:00:00:00:00:01",
}
_SPERR_DATEI = os.environ.get(
    "NGHLS_SPERRWOERTER", os.path.join(HIER, "sperrwoerter.local"))


def _sperrwoerter():
    try:
        with open(_SPERR_DATEI, encoding="utf-8") as f:
            return [z.strip() for z in f
                    if z.strip() and not z.strip().startswith("#")]
    except OSError:
        return []
_OEFF_NETZE = []
for _n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
           "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
           "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
           "0.0.0.0/8", "255.255.255.255/32", "100.64.0.0/10"):
    import ipaddress as _ia
    _OEFF_NETZE.append(_ia.ip_network(_n))
_OEFF_BINAER = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".pdf",
                ".gz", ".zip", ".tar", ".pyc", ".db", ".sqlite", ".woff",
                ".woff2", ".ttf")


def _sperr_treffer(text, muster):
    """Sperrwort als eigenes Wort, nicht als Teil eines fremden Namens.

    So schlaegt ein Vorname an, aber nicht der Upstream-Handle
    "jonasLyk" in einer Sigma-Regel.
    """
    if not muster:
        return False
    m = str(muster).strip().lower()
    if not m:
        return False
    return re.search(r"(?<![a-z0-9])" + re.escape(m) + r"(?![a-z0-9])",
                     str(text or "").lower()) is not None


def _oeff_ip(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        if a.version != 4 or ip == "8.8.8.8":
            return False
        if any(a in n for n in _OEFF_NETZE):
            return False
        return bool(a.is_global)
    except Exception:
        return False


def _oeff_mac(wert):
    if "-" in wert:
        return False
    low = wert.lower().replace("-", ":")
    # Nur feste Beispielwerte sind erlaubt. 00:..., ff:... und lokal
    # vergebene Adressen werden sonst gemeldet.
    return low.startswith("aa:bb:cc:dd:ee:") or low in _OEFF_FESTE_MAC


def pruefe_netzangaben(ziel):
    """Jede Netzangabe im Export mit ipaddress.ip_network(strict=True) pruefen."""
    import ipaddress
    cidr4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,3}(?![\w.])")
    cidr6 = re.compile(
        r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}"
        r"[0-9A-Fa-f]{0,4}/\d{1,3}(?![0-9A-Fa-f:])")
    fehler = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            vp = os.path.join(wurzel, d)
            rel = vp.replace(ziel, "").replace("\\", "/").lstrip("/")
            if rel == "werkzeuge/export_oeffentlich.py":
                continue
            if os.path.basename(vp).lower() == "oui.csv" or "/oui/" in rel:
                continue
            try:
                roh = open(vp, "rb").read()
                if b"\x00" in roh[:2048]:
                    continue
                text = roh.decode("utf-8", errors="ignore")
            except Exception:
                continue
            for rx in (cidr4, cidr6):
                for m in rx.finditer(text):
                    wert = m.group(0)
                    try:
                        ipaddress.ip_network(wert, strict=True)
                    except ValueError as e:
                        zeile = text.count("\n", 0, m.start()) + 1
                        fehler.append("%s:%d: %s (%s)" %
                                      (rel, zeile, wert, str(e)[:80]))
    return fehler


def finde_oeffentliche(ziel):
    """Liste (relativer Pfad, Zeile, Wert, Zeilentext) fuer oeffentliche
    IPs, MACs, IPv6, DDNS-Namen und lokale Sperrwoerter."""
    treffer = []
    sperr = [w.lower() for w in _sperrwoerter()]
    for wurzel, _, namen in os.walk(ziel):
        for d in namen:
            rp = os.path.join(wurzel, d)
            rel = os.path.relpath(rp, ziel).replace("\\", "/")
            if rel == "werkzeuge/export_oeffentlich.py":
                continue
            if d.lower() == "oui.csv" or "/oui/" in rel:
                continue
            if rel.startswith("tests/") or rel.startswith("data/"):
                continue
            if d.lower().endswith(_OEFF_BINAER):
                continue
            try:
                with open(rp, encoding="utf-8", errors="ignore") as fh:
                    for nr, zeile in enumerate(fh, 1):
                        for m in _OEFF_IP.findall(zeile):
                            if _oeff_ip(m):
                                treffer.append((rel, nr, m, zeile.strip()[:120]))
                        for m in _OEFF_MAC.findall(zeile):
                            if not _oeff_mac(m):
                                treffer.append((rel, nr, m, zeile.strip()[:120]))
                        for m in _OEFF_MAC_BIND.findall(zeile):
                            if not _oeff_mac(m):
                                treffer.append((rel, nr, m, zeile.strip()[:120]))
                        for m in _OEFF_IPV6.findall(zeile):
                            if m.count(":") < 3:
                                continue
                            try:
                                import ipaddress as _ia
                                _a = _ia.ip_address(m)
                                if (_a.version == 6 and _a.is_global
                                        and not _a in _ia.ip_network("2001:db8::/32")):
                                    treffer.append((rel, nr, m, zeile.strip()[:120]))
                            except Exception:
                                pass
                        if not (rel.startswith("ui/rules/sigma_")
                                and rel.endswith(".yaml")):
                            for m in _OEFF_DDNS.findall(zeile):
                                treffer.append((rel, nr, m, zeile.strip()[:120]))
                        for w in sperr:
                            if _sperr_treffer(zeile, w):
                                treffer.append((rel, nr, w, zeile.strip()[:120]))
            except Exception:
                continue
    return treffer


def _ruff_funde():
    """Ruff F821/F823 auf dem Quellstand; (gefunden, neue_funde)."""
    exe = shutil.which("ruff")
    if not exe:
        p = os.path.expanduser("~/bin_ruff")
        if os.path.exists(p):
            exe = p
    if not exe:
        return None, ["ruff fehlt"]
    r = subprocess.run(
        [exe, "check", "--select", "F821,F823", "--output-format",
         "concise", "--exclude", ".git", "--exclude", "data",
         "--exclude", "sicherung", "--exclude", "config", "."],
        cwd=HIER_ORDNER, capture_output=True, text=True)
    baseline = set()
    try:
        with open(os.path.join(HIER, "ruff_baseline.txt"), encoding="utf-8") as f:
            baseline = {z.strip() for z in f if z.strip()}
    except OSError:
        pass
    funde = []
    for zeile in (r.stdout or "").splitlines():
        m = re.match(r"^([^:]+):\d+:\d+: (F8\d+) (.*)$", zeile.strip())
        if m:
            funde.append(f"{m.group(1)}:{m.group(2)}:{m.group(3)}")
    neue = [z for z in funde if z not in baseline]
    return funde, neue


def pruefe_kommentar_namen(ziel):
    """Geraete- und Vornamen in Kommentaren/Docstrings finden (Abbruch)."""
    namen = [w.lower() for w in _sperrwoerter() if w and w.lower()]
    if not namen:
        return []
    funde = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            vp = os.path.join(wurzel, d)
            rel = vp.replace(ziel, "").replace(os.sep, "/").lstrip("/")
            if rel == "werkzeuge/export_oeffentlich.py":
                continue
            ist_py = d.endswith(".py")
            try:
                text = open(vp, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            im_doc = False
            trenner = ""
            for nr, roh in enumerate(text.splitlines(), 1):
                s_ = roh.lstrip()
                teile = []
                if ist_py:
                    if im_doc:
                        teile.append(roh)
                        if trenner and trenner in roh:
                            im_doc = False
                        continue
                    for anf in (Q3, S3):
                        if s_.startswith(anf):
                            teile.append(roh)
                            if s_.count(anf) == 1:
                                im_doc = True
                                trenner = anf
                            break
                    if not teile and "#" in roh:
                        teile.append(roh.split("#", 1)[1])
                else:
                    roh_c = re.sub(r"https?://\S+", " ", roh)
                    for marke in ("#", "//", "/*", "<!--"):
                        if marke in roh_c:
                            teile.append(roh_c.split(marke, 1)[1])
                            break
                if not teile:
                    continue
                ctext = " ".join(teile).lower()
                # URLs sind Quellenangaben, keine Geraete-/Vornamen.
                ctext = re.sub(r"https?://\S+", " ", ctext)
                for name in namen:
                    if name in ctext:
                        funde.append("%s:%d (%s)" % (rel, nr, name))
                        break
    return funde


def main(ziel):
    if not _sperrwoerter():
        print("FEHLGESCHLAGEN - Sperrwoerterliste fehlt oder ist leer: "
              + _SPERR_DATEI)
        return 1
    _rf, _neu = _ruff_funde()
    if _neu:
        print("FEHLGESCHLAGEN - ruff F821/F823: " + "; ".join(_neu[:8]))
        return 1
    if os.path.exists(ziel):
        shutil.rmtree(ziel)
    os.makedirs(ziel)
    archiv(ziel)
    # Tests bleiben im eigenen Bestand (.80), gehen aber niemanden im
    # oeffentlichen Repo etwas an: 106 Dateien, 688 KB, nur T-Nummern-Namen.
    shutil.rmtree(os.path.join(ziel, "tests"), ignore_errors=True)

    for w in WEG:
        p = os.path.join(ziel, w)
        if os.path.exists(p):
            os.unlink(p)

    bericht = {"dateien": 0, "stellen": 0}
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            if d.endswith(PY):
                filtere(os.path.join(wurzel, d), bericht)
            elif d.endswith(FREI) or d.startswith(("Dockerfile", ".env")) \
                    or ist_text(os.path.join(wurzel, d)):
                filtere(os.path.join(wurzel, d), bericht)

    kaputt = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            if d.endswith(".py"):
                p = os.path.join(wurzel, d)
                # Im Speicher pruefen: py_compile schreibt sonst
                # __pycache__ in den Exportbaum (19 .pyc im Release).
                try:
                    compile(open(p, encoding="utf-8").read(), p, "exec")
                except SyntaxError as e:
                    kaputt.append((p, str(e)[-160:]))

    dateien = sum(len(f) for _, _, f in os.walk(ziel))
    # -15: GEMESSEN - die Restpruefung suchte `T-[0-9][0-9]*`, das

    # Ersetzen kennt aber auch das Buchstaben-Suffix (``). Eine

    # Regel, die weniger findet als sie entfernt, meldet "0 Rest", obwohl
    # welche geblieben sind. Jetzt dieselbe Definition: T_RE.
    rest = []
    # Hermes: `dateien` war oben schon die Zahl (Zeile 176); die Schleife
    # ueberschrieb sie mit einer Liste und der Ausdruck `%d` warf TypeError.
    for wurzel, _, namen in os.walk(ziel):
        for d in namen:
            rp = os.path.join(wurzel, d)
            try:
                with open(rp, encoding="utf-8", errors="ignore") as fh:
                    for nr, zeile in enumerate(fh, 1):
                        if T_RE.search(zeile):
                            rest.append("%s:%d:%s"
                                        % (rp, nr, zeile.strip()[:80]))
            except Exception:
                continue

    print("Ziel: " + ziel)
    print("Dateien: %d" % dateien)
    print("T-Nummern entfernt: %d in %d Dateien" % (bericht["stellen"], bericht["dateien"]))
    print("T-Nummern noch vorhanden: %d" % len(rest))
    for r in rest[:8]:
        print("   " + r.replace(ziel, ""))
    # Shell-Skripte pruefen, bevor etwas hochgeht. Ein Z zu viel

    # ("healthZ") hat einen mac-Installer bei einem Tester lahmgelegt.
    skripte = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            if d.endswith(".sh"):
                sp = os.path.join(wurzel, d)
                lauf = subprocess.run(["bash", "-n", sp], capture_output=True,
                                      text=True)
                if lauf.returncode != 0:
                    skripte.append(sp)
    # Sperre: eigene Namen und Adressen gehoeren nicht ins Veroeffentlichte.
    # Der Suchbegriff wird zusammengesetzt, damit diese Datei sich nicht
    # selbst anschlaegt. "HausJW" bleibt erlaubt: das ist die Adresse des
    # oeffentlichen Repos.
    # -16: GEMESSEN - geprueft wurde nur die Domain. E-Mail-Adressen,

    # interne Hosts und Laboradressen gingen durch, obwohl
    # der Kommentar das Gegenteil behauptete. Jetzt eine Musterliste.
    eigen = ""
    # GEMESSEN - die Sperrliste schlug auf die Datei

    # SELBST an: die Muster im Kommentar trafen den Kommentar.
    # Jetzt zusammengesetzt, damit das Werkzeug sich nicht selbst
    # erwischt - derselbe Trick wie bei `eigen`.

    SPERRMUSTER = [w for w in _sperrwoerter() if w.lower()]
    verboten = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            vp = os.path.join(wurzel, d)
            # das Werkzeug selbst traegt die Musterliste in

            # zusammengesetzter Form - inklusive der Teile, die zusammen
            # "@nghls.local" ergeben. Es prueft sich damit selbst.
            # Ausnahme: die Pruefdatei selbst. Sie enthaelt keinen Namen,
            # keine Adresse, kein Geheimnis - nur die Regel.
            if vp.replace(ziel, "").replace("\\", "/").lstrip("/") == \
                    "werkzeuge/export_oeffentlich.py":
                continue
            try:
                t = open(vp, encoding="utf-8", errors="ignore").read().lower()
            except Exception:
                continue
            for muster in SPERRMUSTER:
                if _sperr_treffer(t, muster):
                    verboten.append("%s (%s)" % (vp.replace(ziel, ""), muster))
                    break
    # -3: Die Sperrmuster wurden nur GEMELDET. Jetzt zaehlen sie

    # wie die T-Nummern: ab in die Fehlerliste, Exit 1 am Ende.
    # GEMESSEN - die Sperrmuster wurden nur GEMELDET. 24 echte

    # Treffer blieben: Firewall-Beispiele (`.env.example`), Platzhalter in
    # der Oberflaeche, Testdaten. Die gehoeren ersetzt, nicht toleriert.
    # Jeder Treffer wird durch einen neutralen Platzhalter ersetzt, die
    # Datei neu geschrieben. Was danach noch uebrig ist, ist ein Befund.
    # Interne Netze und Testdomains werden wie bisher still neutralisiert;
    # persoenliche Sperrwoerter stehen in der lokalen Datei und brechen ab.
    ERSATZ = {
        "@" + "nghls.local": "@example.invalid",
        "10" + ".10.": "10.0.",
        "192" + ".168.": "192.0.2.",
    }
    # Generische RFC1918-Netzkonstanten sind keine Laborwerte. Vor ALLEN
    # Ersetzungen schuetzen (Platzhalter), am Ende zuruecksetzen; sonst
    # macht die Adress-Ersetzung aus "192.168.0.0/16" ein ungueltiges
    # "192.0.2.0/16" (ip_network: has host bits set).
    NETZ_SCHUTZ = ("192.168.0.0/16",)
    ersetzt = 0
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            vp = os.path.join(wurzel, d)
            rel = vp.replace(ziel, "").replace("\\", "/").lstrip("/")
            if rel == "werkzeuge/export_oeffentlich.py":
                continue
            try:
                roh = open(vp, encoding="utf-8", errors="surrogateescape").read()
            except Exception:
                continue
            _geschuetzt = {}
            for _i, _netz in enumerate(NETZ_SCHUTZ):
                if _netz in roh:
                    _ph = "__NGHLS_NETZSCHUTZ_%d__" % _i
                    roh = roh.replace(_netz, _ph)
                    _geschuetzt[_ph] = _netz
            neu = roh
            # CIDR-Literale nicht zerschneiden. "192.168.0.0/16"

            # wurde zu "192.0.2.0.0/16" - ungueltig, settings.get lieferte
            # None, die WAN-Kachel zeigte "Keine Aussage".
            import re as _re_c
            # Die generische RFC1918-Konstante 192.168.0.0/16 ist kein
            # Laborwert; sie muss fuer die Laufzeitpruefung erhalten bleiben.
            neu = _re_c.sub(
                r"192[.]168[.]\d+[.]\d+/\d+",
                lambda m: (m.group(0) if m.group(0) == "192.168.0.0/16"
                           else "192.0.2.0/24"), neu)
            # Dieselbe Ersetzung fuer einzelne Adressen: "192.168.1.50"
            # wurde sonst zu "192.0.2.1.50" (fuenf Stellen, ungueltig).
            neu = _re_c.sub(r"192[.]168[.]\d+[.](\d+)",
                            r"192.0.2.\1", neu)
            for muster, wert in ERSATZ.items():
                if muster in neu.lower():
                    # Gross-/Kleinschreibung erhalten, wo es geht.
                    import re as _re
                    neu = _re.sub(_re.escape(muster), wert, neu, flags=_re.I)
                    ersetzt += 1
            for _ph, _netz in _geschuetzt.items():
                neu = neu.replace(_ph, _netz)
            if neu != roh:
                open(vp, "w", encoding="utf-8",
                     errors="surrogateescape").write(neu)

    # Jetzt erneut pruefen: was noch da ist, ist ein echter Befund.
    verboten = []
    for wurzel, _, dateien in os.walk(ziel):
        for d in dateien:
            vp = os.path.join(wurzel, d)
            rel = vp.replace(ziel, "").replace("\\", "/").lstrip("/")
            if rel == "werkzeuge/export_oeffentlich.py":
                continue
            if os.path.basename(vp).lower() == "oui.csv" or "/oui/" in rel:
                continue
            try:
                t = open(vp, encoding="utf-8", errors="ignore").read().lower()
            except Exception:
                continue
            for muster in SPERRMUSTER:
                if _sperr_treffer(t, muster):
                    verboten.append("%s (%s)" % (vp.replace(ziel, ""), muster))
                    break

    if ersetzt:
        print("Sperrmuster ersetzt: %d" % ersetzt)

    if verboten:
        print("Sperrmuster im Export:")
        for v in verboten[:20]:
            print("   " + v)
        if len(verboten) > 20:
            print("   ... und %d weitere" % (len(verboten) - 20))

    print("Shell-Skripte mit Syntaxfehler: %d" % len(skripte))
    for sp in skripte[:5]:
        print("   " + sp.replace(ziel, ""))

    print("py_compile Fehler: %d" % len(kaputt))
    for p, e in kaputt[:5]:
        print("   " + p.replace(ziel, "") + " " + (e.strip().splitlines()[-1] if e.strip() else ""))

    # -3: GEMESSEN - der Export hat `datetime.now()` zu

    # `datetime.now` gemacht, und niemand hat es gemerkt: die Datei blieb
    # syntaktisch gueltig, py_compile schwieg, der Fehler kam erst zur
    # Laufzeit im Feld.
    #
    # Jetzt: je Textdatei ein Zeilenvergleich gegen das Original aus
    # `git archive`, PAARWEISE (difflib.SequenceMatcher). Fuer jeden
    # geaenderten Block gilt: er ist erlaubt, wenn das ORIGINAL darin eine
    # T-Nummer oder ein Sperrmuster traegt. Sonst ist es ein Befund.
    import difflib as _dl
    import io as _io
    import subprocess as _sp
    import tarfile as _tf

    SPERR_ERKENNUNG = tuple(SPERRMUSTER) + (
        "10" + ".10.", "192" + ".168.", "@" + "nghls.local")
    fremd = []
    try:
        _arch = _sp.run(["git", "archive", "--format=tar", "HEAD"],
                        capture_output=True, timeout=180,
                        cwd=HIER_ORDNER)
        if _arch.returncode != 0:
            print("Zeilenvergleich: git archive scheiterte (%d)"
                  % _arch.returncode)
        else:
            with _tf.open(fileobj=_io.BytesIO(_arch.stdout)) as _t:
                for _m in _t.getmembers():
                    if not _m.isfile():
                        continue
                    _pfad = os.path.join(ziel, _m.name)
                    if not os.path.isfile(_pfad):
                        continue          # entfernte Datei - Absicht
                    try:
                        _orig = _t.extractfile(_m).read().decode(
                            "utf-8", "surrogateescape")
                        _neu = open(_pfad, encoding="utf-8",
                                    errors="surrogateescape").read()
                    except Exception:
                        continue
                    if _orig == _neu:
                        continue
                    _a = _orig.splitlines()
                    _b = _neu.splitlines()
                    _sm = _dl.SequenceMatcher(None, _a, _b, autojunk=False)
                    for _tag, _i1, _i2, _j1, _j2 in _sm.get_opcodes():
                        if _tag == "equal":
                            continue
                        _alt = "\n".join(_a[_i1:_i2])
                        if T_RE.search(_alt) or any(
                                x in _alt.lower() for x in SPERR_ERKENNUNG):
                            continue          # gewollt
                        _neu_text = "\n".join(_b[_j1:_j2])
                        fremd.append("%s: %r -> %r"
                                     % (_m.name, _alt.strip()[:60],
                                        _neu_text.strip()[:60]))
                        if len(fremd) >= 25:
                            break
                    if len(fremd) >= 25:
                        break
    except Exception as _e:
        print("Zeilenvergleich nicht moeglich: %s" % str(_e)[:100])

    if fremd:
        print()
        print("Fremde Aenderungen (ohne T-Nummer im Original):")
        for _z in fremd:
            print("   " + _z)

    # -12: GEMESSEN - ein fehlerhafter Export endete mit Exit 0.

    # Syntaxfehler, Shell-Fehler und verbliebene T-Nummern wurden nur
    # gedruckt; ein Aufrufer, der den Exitcode auswertet, hielt den Export
    # fuer gut und veroeffentlichte ihn. Jetzt: jeder Befund zaehlt, Exit 1.
    netzfehler = pruefe_netzangaben(ziel)
    print("Ungueltige Netzangaben: %d" % len(netzfehler))
    for _nf in netzfehler[:20]:
        print("   " + _nf)

    oeff = finde_oeffentliche(ziel)
    print("Oeffentliche IPs/MACs: %d" % len(oeff))

    kommentarnamen = pruefe_kommentar_namen(ziel)
    print("Namen in Kommentaren: %d" % len(kommentarnamen))
    for kn in kommentarnamen[:20]:
        print("   " + kn)
    for _r, _nr, _w, _t in oeff[:40]:
        print("   %s:%d: %s" % (_r, _nr, _w))
        print("      " + _t.replace("\n", " ")[:120])

    fehler = []
    if kaputt:
        fehler.append("%d Python-Dateien mit Syntaxfehler" % len(kaputt))
    if skripte:
        fehler.append("%d Shell-Skripte mit Syntaxfehler" % len(skripte))
    if rest:
        fehler.append("%d verbliebene T-Nummern" % len(rest))
    if verboten:
        muster = sorted({v.split("(")[-1].rstrip(")")
                         for v in verboten if "(" in v})
        fehler.append("%d Sperrmuster (%s)"
                      % (len(verboten), ", ".join(muster)[:120]))
    if fremd:
        fehler.append("%d fremde Aenderungen ohne T-Nummer" % len(fremd))
    if netzfehler:
        fehler.append("%d ungueltige Netzangaben" % len(netzfehler))
    if oeff:
        fehler.append("%d oeffentliche IPs/MACs" % len(oeff))
    if kommentarnamen:
        fehler.append("%d Geraete-/Vornamen in Kommentaren" % len(kommentarnamen))
    if fehler:
        print()
        print("FEHLGESCHLAGEN - nicht veroeffentlichen:")
        for f in fehler:
            print("   " + f)
        return 1
    print()
    print("Export sauber.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/nghls-export"))
