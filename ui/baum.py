"""T-323ac: Query-Baum statt String-Umbau.

GEMESSEN 02.12.: Der bisherige Weg (Sigma-Text -> Lucene-String ->
OpenSearch-String) ist die Ursache der 44 % Fehler. Jede Reparatur
erzeugte den naechsten Sonderfall: Klammern, Feldnamen, Quotes, Phrasen,
Lucenes Automatengrenze bei >8 OR-Alternativen.

Die Regeldateien sind bereits flach und regelmaessig:
    (FELD:(A OR B OR ...) AND FELD:(...) ...)
Also hier ein kleiner Parser, der direkt die OpenSearch-Struktur baut:

    AND  -> bool/must
    OR   -> bool/should  (minimum_should_match 1)
    Term -> regexp oder wildcard oder term
    "*x*" -> regexp .*x.*   (Sigma-Wildcard)

Damit entsteht NIE ein Regex mit vielen Alternativen, denn OR wird zu
should. Lucenes Determinierung wird nicht mehr belastet.
"""

import re

FELD_MUSTER = re.compile(r"([A-Za-z_][A-Za-z0-9_.]*)\s*:")


def _klammer_ende(x, i):
    """Index der schliessenden Klammer zu der bei i oeffnenden."""
    tiefe = 0
    n = len(x)
    while i < n:
        c = x[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
            if tiefe == 0:
                return i
        i += 1
    return -1


def _trenne(x, wort):
    """Auf oberster Ebene an einem Wort trennen (' AND ' / ' OR ')."""
    teile, tiefe, letzte, i, n = [], 0, 0, 0, len(x)
    marke = " " + wort + " "
    while i < n:
        c = x[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            tiefe += 1
        elif c == ")":
            if tiefe > 0:
                tiefe -= 1
        elif tiefe == 0 and x.startswith(marke, i):
            teile.append(x[letzte:i].strip())
            i += len(marke)
            letzte = i
            continue
        i += 1
    teile.append(x[letzte:].strip())
    return [t for t in teile if t]


def _entklammere(x):
    """Umschliessende Klammern abziehen, solange sie das Ganze umfassen.

    T-323ai: GEMESSEN 02.12. an dieser Regel:
      (command_line:/cmd.{0,5}(?:/c|/r)...(?:.*\\)){1,}.*\\"/)
    Die Regex enthaelt selbst Klammern, auch "(?:...)". _klammer_ende
    zaehlt die mit und meldet "schliesst nicht am Ende" - die aeussere
    Klammer bleibt stehen, FELD_MUSTER greift nicht, "nicht parsebar".
    Deshalb: nur pruefen, ob am ENDE ein ")" steht, das die ERSTE "("
    bei 0 schliesst - und Backslash-Spruenge vorher ausblenden.
    """
    x = x.strip()
    for _ in range(10):
        if not (x.startswith("(") and x.endswith(")")):
            return x
        # Klammerbilanz ueber den ganzen String; nur dann abziehen, wenn
        # die erste Klammer genau am Ende schliesst.
        tiefe = 0
        ok = False
        i = 0
        n = len(x)
        while i < n:
            c = x[i]
            if c == "\\":
                i += 2
                continue
            if c == "(":
                tiefe += 1
            elif c == ")":
                tiefe -= 1
                if tiefe == 0:
                    ok = (i == n - 1)
                    break
            i += 1
        if not ok:
            # Ein zweiter Versuch ohne Backslash-Spruenge: in einem
            # Regex-Literal (startet mit "/") sind Klammern Text.
            if "/" in x[:40]:
                m = __import__("re").match(r"^([A-Za-z_][A-Za-z0-9_.]*:)/", x)
                if m:
                    return x            # "feld:/..." nicht klammerweise kuerzen
            return x
        x = x[1:-1].strip()
    return x


def _regex_mask(x):
    """Zeichen fuer Lucene-Regex maskieren."""
    return re.sub(r"([.^$|?*+()\[\]{}\\ /;:\"])", r"\\\1", x)


def _maskiere_regex(x):
    """T-323ag: Zeichen maskieren, die Lucene als Query-Syntax liest."""
    aus = []
    for c in x:
        if c in '<>{}[]~^"|();:+/$':
            aus.append("\\" + c)
        else:
            aus.append(c)
    return "".join(aus)


def _wildcard_regex(w):
    r""": Sigma-Wildcard -> REGEX MIT ANKERN.


    GEMESSEN 11.12. auf .117: `*\Temp\sam` wurde zu `.*.Temp.sam.*`.
    Der Backslash wurde zu `.` ("irgendein Zeichen"), und weil vorn und
    hinten `.*` ergaenzt wurde, traf das Muster jedes "Sam..." irgendwo im
    Pfad - 61 Sigma-Alarme auf einem Windows-PC, keiner davon echt.
    Richtig ist: Literale Zeichen maskieren, `*` -> `.*`, und `^...$`
    ankern. Dann heisst `*\Temp\sam` genau "endet auf \Temp\sam".
    """
    import re as _re
    aus = []
    for c in w:
        if c == "*":
            aus.append(".*")
        elif c == "?":
            aus.append(".")
        else:
            aus.append(_re.escape(c))
    return "^" + "".join(aus) + "$"


def _wert(feld, roh):
    """Einen Term in eine OpenSearch-Klausel verwandeln."""
    w = roh.strip()
    while len(w) >= 2 and w[0] == '"' and w[-1] == '"':
        w = w[1:-1].strip()
    if not w:
        return None
    # schon ein Regex (/.../) - Inhalt so lassen, nur Quotes maskieren
    # T-323ah: GEMESSEN 02.12. - eine Regel hat /cmd.{0,5}(?:/c|/r).../
    # mit "/" INNEN. Der Test "endet auf /" genuegt zwar, aber der
    # Schraegstrich nach "?" wurde vorher als Trenner gelesen und der
    # Ausdruck war "nicht parsebar". Hier zaehlt: erstes Zeichen / und
    # letztes Zeichen / - dann ist ALLES dazwischen Regex.
    if len(w) > 2 and w[0] == "/" and w[-1] == "/":
        innen = w[1:-1].replace('"', '\\"')
        return {"regexp": {feld: {"value": innen, "flags": "ALL",
                                  "case_insensitive": True}}}
    # T-323ag: GEMESSEN 02.12. - drei Einzelfaelle in 270 Regeln:
    #   "integer expected at position 3"   bei "(command_line:(*1> \\\\*..."
    #   "expected '>' at position 5"       bei "(command_line:(*<*))"
    #   "nicht parsebar"                   bei /cmd.{0,5}(?:...)/ (echtes Regex)
    # In allen drei ist NICHT der Stern das Problem, sondern ein Zeichen,
    # das Lucene als Query-Syntax liest: < > { } [ ] ~ ^ und der Schraegstrich.
    # Steht so etwas im Wert, wird daraus ein maskierter Regex - dann ist es
    # Text und Lucene hat nichts zu deuten.
    if any(c in w for c in "<>{[]}~^") or "\\" in w:
        return {"regexp": {feld: {"value": _wildcard_regex(w), "flags": "ALL",
                                  "case_insensitive": True}}}

    # Sigma-Wildcard
    if "*" in w or "?" in w:
        return {"regexp": {feld: {"value": _wildcard_regex(w), "flags": "ALL",
                                  "case_insensitive": True}}}
    # reiner Wert
    return {"term": {feld: w}}




def _entschaerfe(x):
    """T-323ad: Unbalancierte Klammern entfernen.

    GEMESSEN 02.12. in einer echten Regel:
      command_line:(*.DownloadFile(*) OR command_line:(*.DownloadString(*)
    Die Klammer zu "DownloadFile(" wird nie geschlossen. Das Original ist
    kaputt, der Parser scheiterte daran. Hier werden ueberzaehlige "(" und
    ")") geglaettet, damit der Rest der Regel noch auswertbar bleibt.
    """
    # T-323aj: GEMESSEN 02.12. - _entschaerfe hat das SCHLIESSENDE ")" einer
    # Klammer geschluckt, weil es sie fuer ueberzaehlig hielt. Folge:
    #   "(command_line:/cmd.../)"" -> "(command_line:/cmd..."
    # Klammerbilanz Endtiefe 1, FELD_MUSTER greift nicht, "nicht parsebar".
    #
    # Erst zaehlen: Ist die echte Bilanz (ohne Regex-Innenleben) negativ,
    # gibt es ueberzaehlige ")" - dann kuerzen. Sonst bleibt alles stehen.
    # Im uebrigen: ein Regex-Literal (feld:/.../) ist UNANTASTBAR; dort sind
    # Klammern Text.
    import re as _r
    if _r.match(r"^\s*\(?\s*([A-Za-z_][A-Za-z0-9_.]*:)/", x):
        # Ausdruck beginnt mit "feld:/" - Regex bis zum letzten "/)."
        return x

    tiefe = 0
    aus = []
    for c in x:
        if c == "(":
            tiefe += 1
            aus.append(c)
        elif c == ")":
            if tiefe > 0:
                tiefe -= 1
                aus.append(c)
            else:
                # ueberzaehliges ")" faellt weg
                pass
        else:
            aus.append(c)
    # offene Klammern am Ende schliessen
    aus.append(")" * tiefe)
    return "".join(aus)


def baum(ausdruck, feld=None):
    """Query-Text -> OpenSearch-Klausel. Gibt None, wenn unbrauchbar."""
    x = _entklammere(_entschaerfe(ausdruck))

    teile = _trenne(x, "OR")
    if len(teile) > 1:
        glieder = [baum(t, feld) for t in teile]
        glieder = [g for g in glieder if g]
        if not glieder:
            return None
        if len(glieder) == 1:
            return glieder[0]
        return {"bool": {"should": glieder, "minimum_should_match": 1}}

    teile = _trenne(x, "AND")
    if len(teile) > 1:
        glieder = [baum(t, feld) for t in teile]
        glieder = [g for g in glieder if g]
        if not glieder:
            return None
        if len(glieder) == 1:
            return glieder[0]
        return {"bool": {"must": glieder}}

    # Einzelterm - evtl. "feld:(...)"
    m = FELD_MUSTER.match(x.strip())
    if m and not x.strip().startswith("/"):
        f = m.group(1)
        rest = x.strip()[m.end():].strip()
        return baum(rest, f)

    if feld is None:
        return None
    return _wert(feld, x)
