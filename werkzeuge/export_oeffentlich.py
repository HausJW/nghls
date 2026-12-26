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
       "werkzeuge/pruefstand.py"]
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


def main(ziel):
    if os.path.exists(ziel):
        shutil.rmtree(ziel)
    os.makedirs(ziel)
    archiv(ziel)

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
    eigen = "jwe" + "yand"
    # GEMESSEN - die Sperrliste schlug auf die Datei

    # SELBST an: die Muster im Kommentar trafen den Kommentar.
    # Jetzt zusammengesetzt, damit das Werkzeug sich nicht selbst
    # erwischt - derselbe Trick wie bei `eigen`.

    SPERRMUSTER = [
        eigen,
        "@" + "nghls.local",
        "10" + ".10.",
        "192" + ".168.",
        "obsidian" + "-vault",
    ]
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
                if muster in t:
                    verboten.append("%s (%s)" % (vp.replace(ziel, ""), muster))
                    break
    # -3: Die Sperrmuster wurden nur GEMELDET. Jetzt zaehlen sie

    # wie die T-Nummern: ab in die Fehlerliste, Exit 1 am Ende.
    # GEMESSEN - die Sperrmuster wurden nur GEMELDET. 24 echte

    # Treffer blieben: Firewall-Beispiele (`.env.example`), Platzhalter in
    # der Oberflaeche, Testdaten. Die gehoeren ersetzt, nicht toleriert.
    # Jeder Treffer wird durch einen neutralen Platzhalter ersetzt, die
    # Datei neu geschrieben. Was danach noch uebrig ist, ist ein Befund.
    ERSATZ = {
        "jwe" + "yand": "admin",
        "@" + "nghls.local": "@example.invalid",
        "10" + ".10.": "10.0.",
        "192" + ".168.": "192.0.2.",
        "obsidian" + "-vault": "vault",
    }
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
            neu = roh
            # CIDR-Literale nicht zerschneiden. "192.168.0.0/16"

            # wurde zu "192.0.2.0.0/16" - ungueltig, settings.get lieferte
            # None, die WAN-Kachel zeigte "Keine Aussage".
            import re as _re_c
            neu = _re_c.sub(r"192[.]168[.]\d+[.]\d+/\d+",
                            "192.0.2.0/24", neu)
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
            try:
                t = open(vp, encoding="utf-8", errors="ignore").read().lower()
            except Exception:
                continue
            for muster in ERSATZ:
                if muster in t:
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

    SPERR_ERKENNUNG = ("10" + ".10.", "192" + ".168.", "@" + "nghls.local",
                       "jwe" + "yand", "obsidian" + "-vault")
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
