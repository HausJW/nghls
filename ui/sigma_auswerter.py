# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Sigma-Regeln auswerten, Stufe 1.


WAS HIER STEHT
    Ein Auswerter fuer Sigma-Regeln auf `ndr-host`, Aktion `process_start`.
    Er liest den `query`-Ausdruck, den `werkzeuge/sigma_import/import.py` aus den
    Sigma-YAMLs gebaut hat, und zaehlt Treffer gegen die echten Ereignisse.

WAS NICHT GEHT - UND WARUM DAS HIER STEHT
    Der `query`-Ausdruck ist eine Lucene-Abfrage, keine Sigma-Bedingung.
    `import.py` hat sie gebaut; wir werten sie aus, statt Sigma neu zu
    interpretieren. Was der Import nicht verstanden hat, fehlt im Ausdruck -
    und wird hier gezaehlt (`uebersprungen`), nicht still ignoriert.

FELDABBILDUNG (gemessen 01.12., 264.741 echte process_start)
    Sigma `Image`            -> `process`
    Sigma `CommandLine`      -> `command_line`
    Sigma `User`             -> `user`
    Sigma `ParentImage`      -> `parent_image`
    Sigma `ParentCommandLine`-> `parent_command_line`
    Sigma `IntegrityLevel`   -> `integrity`

    NICHT VORHANDEN: `file_path` (immer null). Das Ticket nannte es, die
    Daten kennen es nicht. Wer `Image <- file_path` abbildet, bildet auf
    nichts ab.

DEDUPE

    Ein offener Alarm je Regel + Geraet. Keine Sekunde in der Kennung.
    `occurrences` zaehlt die Laeufe, `gesamt` die Treffer.
"""
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone

HOST_INDEX = "ndr-host"

# Die Aktionen, die der Auswerter kennt. Eine Regel ohne diese

# Aktion kann nie greifen - sie wird gezaehlt, nicht still uebergangen.
AKTIONEN = ("process_start", "network_connect", "file_create")
ALERT_INDEX = "ndr-alerts"
REGELN = "/app/rules"

# Die zehn Regeln der ersten Stufe: was auf einem normalen Windows-Rechner
# plausibel ist. Keine Phantasie-Auswahl - nach Prozessnamen, die in den
# Regeln vorkommen und im Datenbestand auftreten koennen.
ERSTE_STUFE = [
    # (Titel-Muster, was es finden soll) - die IDs sind Hashes, also nach
    # Titel auswaehlen. Gemessen 01.12.: diese zehn gibt es und sie sind
    # enabled.
    ("suspicious curl file upload", "curl laedt hoch"),
    ("suspicious curl change user agents", "curl mit fremdem UA"),
    ("curl usage on linux", "curl ueberhaupt"),
    ("potentially suspicious rundll32.exe execution", "rundll32"),
    ("potentially suspicious rundll32 activity", "rundll32"),
    ("suspicious process created via wmic.exe", "wmic"),
    ("invoke-obfuscation via use mshta", "mshta"),
    ("base64 encoded powershell command detected", "powershell -enc"),
    ("decode base64 encoded text", "base64 dekodieren"),
    ("suspicious download and execute pattern via curl", "curl download+exec"),
]

FELDABBILDUNG = {
    "Image": "process",
    "CommandLine": "command_line",
    "User": "user",
    "ParentImage": "parent_image",
    "ParentCommandLine": "parent_command_line",
    "IntegrityLevel": "integrity",
}

client = None

# Reihum-Position ueber die Regeln (siehe lauf()).

_position = 0


def init(os_client):
    global client
    client = os_client


def _basis():
    """Wo steht OpenSearch?

    : GEMESSEN 02.12. - 1.244 von 1.256 Fehlern waren

    "Connection refused" auf 127.0.0.1:9200. Der Auswerter baute seine
    URL aus OS_HOST, und das ist im UI-Container NICHT gesetzt. Er lief
    damit gegen das Nichts, waehrend der Scheduler ueber seinen Client
    problemlos zugriff.

    Reihenfolge: OS_HOST (wenn gesetzt), sonst der Host des Clients, den
    `init()` bekommen hat, sonst 127.0.0.1.
    """
    h = os.environ.get("OS_HOST", "").strip()
    if h:
        return h
    if client is not None:
        try:
            hosts = client.transport.hosts
            if hosts:
                return hosts[0].get("host") or "127.0.0.1"
        except Exception:
            pass
    return "127.0.0.1"


# GEMESSEN 02.12. - 1.262 Abfragen in Folge ergaben 1.069 x

# HTTP 429 "Too Many Requests". OpenSearch hat eine Warteschlange, und wir
# liefen sie mit einem Rutsch voll. Die Regeln waren in Ordnung; der Takt
# war es nicht.
_PAUSE_S = 0.05


def _ruf(pfad, koerper, versuche=3):
    """Eine Abfrage, mit Bremse und Wiederholung bei 429."""
    import time as _t
    letzter = None
    for n in range(versuche):
        r = urllib.request.Request(
            "http://" + _basis() + ":9200" + pfad,
            data=json.dumps(koerper).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            _t.sleep(_PAUSE_S)
            return json.loads(urllib.request.urlopen(r, timeout=60).read())
        except urllib.error.HTTPError as e:
            letzter = e
            if e.code == 429:
                # Zurueckhaltend warten, dann nochmal. 0,5 s / 1 s / 2 s.
                _t.sleep(0.5 * (2 ** n))
                continue
            raise
        except Exception as e:
            letzter = e
            break
    raise letzter


def _lies_yaml(pfad):
    """Minimaler YAML-Leser: nur die Felder, die eine Regel traegt.

    `yaml` fehlt im UI-Container (gemessen 01.12.). Wir brauchen kein
    vollstaendiges YAML - nur Schluessel: Wert auf oberster Ebene plus
    den Block `when`.
    """
    d = {}
    aktuell = None
    with open(pfad, encoding="utf-8") as f:
        for zeile in f:
            if not zeile.strip() or zeile.lstrip().startswith("#"):
                continue
            if zeile.startswith("  ") and aktuell == "when":
                k, _, v = zeile.strip().partition(":")
                d.setdefault("when", {})[k.strip()] = _wert(v)
                continue
            if zeile.startswith(" "):
                continue
            k, _, v = zeile.partition(":")
            k = k.strip()
            if not k:
                continue
            if k == "when" and not v.strip():
                aktuell = "when"
                d.setdefault("when", {})
                continue
            aktuell = None
            d[k] = _wert(v)
    return d


def _wert(v):
    v = (v or "").strip()
    if not v:
        return None
    if v.lower() in ("true", "yes"):
        return True
    if v.lower() in ("false", "no"):
        return False
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    if v.startswith("'") and v.endswith("'"):
        return v[1:-1]
    try:
        return int(v)
    except ValueError:
        return v


def lade_regeln():
    """Alle Sigma-Regeln von der Platte, die enabled sind."""
    aus = []
    if not os.path.isdir(REGELN):
        return aus
    for name in sorted(os.listdir(REGELN)):
        if not name.startswith("sigma_") or not name.endswith(".yaml"):
            continue
        pfad = os.path.join(REGELN, name)
        try:
            d = _lies_yaml(pfad)
        except Exception:
            continue
        if not d.get("enabled"):
            continue
        # Alle drei Aktionen, nicht nur Prozessstarts.

        # Gemessen 01.12.: 5.122.810 network_connect und 62.819 file_create
        # lagen ungenutzt, weil hier nur process_start durchkam.
        if (d.get("when") or {}).get("action") not in AKTIONEN:
            continue
        if not d.get("query"):
            continue
        aus.append(d)
    return aus


def _lucene(q):
    aus = []
    i = 0
    n = len(q)
    while i < n:
        # feld:( ... ) erkennen
        if q[i].isalpha() or q[i] == "_":
            j = i
            while j < n and (q[j].isalnum() or q[j] in "_."):
                j += 1
            if j < n and q[j] == ":" and j + 1 < n and q[j + 1] == "(":
                feld = q[i:j]
                # passende Klammer finden
                tiefe = 0
                k = j + 1
                while k < n:
                    if q[k] == "(":
                        tiefe += 1
                    elif q[k] == ")":
                        tiefe -= 1
                        if tiefe == 0:
                            break
                    k += 1
                inhalt = q[j + 2:k]
                # `_teil` liefert bereits "feld:wert" - das Feld

                # davorzusetzen ergab "process:(/.*.certutil.exe/)" mit
                # doppelter Klammer, und Lucene antwortete 400.
                aus.append(_teil(feld, inhalt))
                i = k + 1
                continue
            # kein feld:(... -> Zeichen uebernehmen
            aus.append(q[i:j])
            i = j
            continue
        aus.append(q[i])
        i += 1
    # _term liefert `feld:@muster` fuer regexp-Terme. Lucene

    # schreibt das als `feld:/muster/`. Ohne diese Zeile steht `:@` im
    # Ausdruck und Lucene antwortet 400.
    #
    # `aus` ist eine LISTE - erst zusammenfuegen, dann ersetzen.
    import re as _re2
    fertig = "".join(aus)
    fertig = _re2.sub(r":@([^\s()]+)", r":/\1/", fertig)

    # GEMESSEN 02.12. - 21 Restfehler kamen von Regeltexten wie

    #   parent_command_line:("C:\Windows\system32\mmc.exe" "...")
    # Die Anfuehrungszeichen sind Lucene-Syntax (Phrase). In einem
    # Regex-Muster sind sie Text. Also innerhalb /.../ maskieren.
    def _qs(m):
        return "/" + m.group(1).replace('"', '\\"') + "/"
    fertig = _re2.sub(r"/((?:[^/\\]|\\.)+)/", _qs, fertig)
    return fertig


def _re_findall(muster, text):
    import re as _r
    return _r.findall(muster, text)


def _teil(feld, inhalt):
    """Inhalt einer feld:(...)-Klammer umschreiben.

    Reihenfolge zaehlt: erst OR/AND zerlegen, dann Einzelterme behandeln.
    Vorher stand die Klammerpruefung zuerst und fing `command_line:(* x*)`
    als "verschachtelt" ab - der Term blieb mit Leerzeichen stehen.
    """
    if " OR " in inhalt:
        teile = [t.strip() for t in inhalt.split(" OR ") if t.strip()]
        return "(" + " OR ".join(_term(feld, t) for t in teile) + ")"
    if " AND " in inhalt:
        teile = [t.strip() for t in inhalt.split(" AND ") if t.strip()]
        return "(" + " AND ".join(_term(feld, t) for t in teile) + ")"
    if inhalt.strip().startswith('"'):
        # GEMESSEN 02.12. - "C:\\Windows\\system32\\mmc.exe"

        # "C:\\Windows\\system32\\eventvwr.msc" als Phrase gibt 400:
        #   Failed to parse query [... AND ("C:\\Win..." "...") ...]
        # Lucene liest die Backslashes als Escape und die Phrase bricht ab.
        #
        # Sigma meint: der Wert ENTHAELT diese Zeichenketten. Also kein
        # Phrase-Query, sondern ein maskierter Regex je Zeichenkette,
        # mit AND verbunden.
        treffer = _re_findall(r'"([^"]*)"', inhalt)
        if treffer:
            teile = []
            for t in treffer:
                teile.append(f"{feld}:/(.*{_re_escape(t)}.*)/")
            return "(" + " AND ".join(teile) + ")"
        return "(" + inhalt.strip() + ")"
    # Einzelterm (auch Pfad wie */curl): der Schraegstrich muss weg.
    # _term liefert "feld:wert" - hier brauchen wir nur den Wert, weil der
    # Aufrufer das Feld schon davorsetzt.
    if "(" not in inhalt:
        ganz = _term(feld, inhalt.strip())
        wert = ganz.split(":", 1)[1] if ":" in ganz else inhalt.strip()
        return "(" + wert + ")"
    if "(" in inhalt:
        return "(" + _lucene(inhalt) + ")"
    if " " in inhalt.strip():
        return '"' + inhalt.strip() + '"'
    return "(" + inhalt + ")"


def _term_regex(feld, t):
    """Sigma-Term -> Lucene-regexp. Gibt (muster, ist_regex).

    GEMESSEN 02.12. an 264.741 echten process_start (Windows-Pfade):
      "*Git*"              -> 32.299   (auch Pfade, die Git nur ENTHALTEN)
      ".*\\\\git[.]exe"     -> 25.462   (nur echte git.exe)
    Die Differenz von 6.837 sind Fehltreffer, die Sigma nicht meint.

    SYNTAX-GRENZEN, gemessen:
      /.*git[.]exe/        -> 25.462  richtig
      /[.]*git[.]exe/      ->      0  "[.]*" heisst "null oder mehr Punkte"
      /.*\\\\git[.]exe/    ->      0  Backslash im Muster trifft nicht

    Also: `*` wird zu `.*`, `.` zu `[.]`, Schraegstriche zu `[/]`, und
    Backslashes werden ENTFERNT - ein Pfad trennt mit Backslash, und der
    Sprung ueber ".*" deckt ihn ab. Sonst trifft das Muster nichts.
    """
    t = t.strip()
    if not t:
        return None, False

    # Regex-Literal aus Sigma bleibt Regex
    if t.startswith("/") and t.endswith("/") and len(t) > 2:
        return t[1:-1], True

    # REIHENFOLGE. Erst maskieren, DANN Stern ersetzen.

    # Vorher lief `*` -> `.*` zuerst; der Punkt wurde danach zu "[.]"
    # und aus `.*` wurde `[.]*` (null oder mehr Punkte) - traf nichts.
    # NUR Pfadwerte werden zum Regex. "true", "80", "443"

    # sind KEINE Pfade - sie wurden zu "@true.*" und trafen nichts.
    # Gemessen 02.12.: initiated:(@true.*) in 37 Netzregeln.
    ist_pfad = ("\\" in t or t.startswith("*/") or t.startswith("/")
                or t.lower().endswith((".exe", ".dll", ".ps1", ".bat",
                                        ".cmd", ".sys")))
    if not ist_pfad:
        return t, False
    unter = t.replace("\\", ".")
    unter = unter.replace("/", ".")
    unter = unter.replace("*", ".*")
    # GEMESSEN 02.12. - "C:\Program Files\Windows Media Player\osk.exe"

    # wurde zu "C:.Program Files.Windows Media Player.osk.exe". Das
    # Leerzeichen steht unmaskiert in der Regex, Lucene trennt daran und
    # antwortet 400 (21 von 25 Restfehlern).
    # Ein Leerzeichen im Regex ist ein Zeichen wie jedes andere - also
    # maskieren. Backslash-Leerzeichen heisst "dieses Leerzeichen".
    unter = unter.replace(" ", "\\ ")
    if not unter.rstrip(".*").lower().endswith(
            (".exe", ".dll", ".ps1", ".bat", ".cmd", ".sys")):
        unter = unter + ".*"
    return unter, True

def _re_escape(x):
    """: Zeichen fuer den Lucene-Regex maskieren.


    GEMESSEN 02.12.: `* | iex;*` landete als unmaskierter Term im
    Ausdruck, Lucene las das Leerzeichen als Trenner und antwortete 400.
    Alles, was in einem Regex Bedeutung hat, wird hier vorangestellt
    maskiert - dann ist der Inhalt nur noch Text.
    """
    import re as _r
    return _r.sub(r"([.^$|?*+()\[\]{}\\;/:\s])", r"\\\1", x)


def _term(feld, t):
    """Baut den Lucene-Ausdruck fuer einen Term. Leerstring = unbrauchbar."""
    muster, ist_regex = _term_regex(feld, t)
    if not muster:
        return ""
    if ist_regex:
        # Direkt /muster/ schreiben. Der Umweg ueber "@" und eine

        # spaetere Ersetzung ist beim Umbau verloren gegangen - gemessen
        # 02.12.: "process:(@.*.certutil.exe)" im Ausdruck, Lucene 400.
        return f"{feld}:/({muster})/"
    # GEMESSEN 02.12. - 44 % der Regeln kamen als HTTP 400 zurueck.

    # Ursache sind NICHT die Regexe, sondern nackte Terme mit Leerzeichen
    # und Sonderzeichen, die unmaskiert in den Lucene-String fielen:
    #     (* | iex;*)  (*-a*)  (* /add*)  (*Add-LocalGroupMember *)
    # Lucene liest das Leerzeichen als Feldtrenner und bricht ab.
    #
    # Sigma meint damit: "der Wert ENTHAELT diese Zeichenkette".
    # Also `*...*` -> ein maskierter Term, kein Regex.
    roh = muster.strip()
    if roh.startswith("*") or roh.endswith("*"):
        innen = roh.strip("*")
        if not innen:
            return ""                      # "*" allein trifft alles, nicht hier
        if innen != roh:
            # Als Regex ist "enthaelt" genau /.*<maskiert>.*/ - und der
            # Regex-Weg vertraegt Leerzeichen und Semikolons.
            m = _re_escape(innen)
            return f"{feld}:/(.*{m}.*)/"
    return f"{feld}:{muster}"

def _aktion(regel):
    """: Welche Aktion prueft diese Regel?


    GEMESSEN 02.12.: `_aktion()` wurde an zwei Stellen BENUTZT, war aber
    nirgends definiert - jeder Lauf waere mit NameError gestorben. Das
    faellt nicht auf, solange niemand den Auswerter aufruft (genau das
    war der Zustand).
    """
    a = str((regel.get("when") or {}).get("action") or "process_start")
    return a if a in AKTIONEN else "process_start"


def _teile_top_probe(ausdruck, trenner):
    """Zaehlt Trenner auf oberster Ebene, ohne Rekursion."""
    tiefe, n_, i, k = 0, 0, 0, len(ausdruck)
    while i < k:
        c = ausdruck[i]
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
        elif tiefe == 0 and ausdruck.startswith(trenner, i):
            n_ += 1
            i += len(trenner)
            continue
        i += 1
    return n_


def _teile_top(ausdruck, trenner):
    """: Auf oberster Klammerebene trennen, nicht blind.


    `a OR b AND c` blind an " OR " zu zerlegen ergibt Bruchstuecke.
    Hier wird nur getrennt, wo die Klammertiefe 0 ist.
    """
    # GEMESSEN 02.12. an einer echten Regel:

    #   "(((/(.*.wscript.exe)/) OR (/(.*.cscript.exe)/)) AND (...))"
    # Auf oberster Ebene: 0 Trenner. Innen: 2 Trenner - aber innen ist
    # die Klammerbilanz NICHT ausgeglichen ("passt innen: False"), weil
    # mehr als eine Klammer umschliesst.
    #
    # Deshalb hier keine Balance-Pruefung mehr: Solange die Klammerbilanz
    # nach dem Abschaelen im Plus bleibt (mehr "(" als ")"), ist es eine
    # umschliessende Klammer - abschaelen.
    # GEMESSEN 02.12. an einer echten Regel:

    #   laenge 495, auf 42, zu 42   ->  Klammern sind AUSGEGLICHEN.
    #   innen:   auf 41, zu 41      ->  auch ausgeglichen.
    #   _teile_top_probe(luc, " AND ") = 0    (nichts auf Ebene 0)
    #   _teile_top_probe(innen, " AND ") = 2  (zwei auf Ebene 0)
    #
    # Die Klammern sind also nicht im Ungleichgewicht - das ganze Feld
    # ist EINFACH umschlossen. Also: abschaelen, solange Innen eine
    # Trennung auf oberster Ebene hat und aussen nicht.
    for _ in range(8):
        if not (ausdruck.startswith("(") and ausdruck.endswith(")")):
            break
        innen = ausdruck[1:-1].strip()
        if not innen:
            break
        von_aussen = _teile_top_probe(ausdruck, trenner)
        von_innen = _teile_top_probe(innen, trenner)
        if von_innen > von_aussen:
            ausdruck = innen
            continue
        break
    teile, tiefe, letzte, i = [], 0, 0, 0
    n = len(ausdruck)
    while i < n:
        c = ausdruck[i]
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
        elif tiefe == 0 and ausdruck.startswith(trenner, i):
            teile.append(ausdruck[letzte:i].strip())
            i += len(trenner)
            letzte = i
            continue
        i += 1
    teile.append(ausdruck[letzte:].strip())
    return [t for t in teile if t]


def _gruppe(feld_block, aktion, seit, feld_hint=None):
    """Ein AND-Glied in eine Query verwandeln.

    : GEMESSEN 02.12. - der Vorgaenger scheiterte an zwei Dingen:

      1. `split(":", 1)` traf den Doppelpunkt INNERHALB des Regex
         "(.*:.Perflogs..*.*)" statt den Feldtrenner.
      2. Die Teile waren doppelt geklammert: "((/regex/))".
    Beides wird hier behandelt: erst alle umschliessenden Klammern weg,
    dann am ERSTEN Doppelpunkt trennen, der VOR einem "/" steht.
    """
    roh = feld_block.strip()
    # alle umschliessenden Klammern abziehen
    # GEMESSEN 02.12. - "(((/(.*Add-Exfiltration.*)/) OR...))"

    # hat auf der aeusseren UND der naechsten Ebene 0 Trenner. Nach
    # Trennerzahl zu entscheiden schaelte deshalb gar nicht.
    # Die Bilanz sagt es eindeutig:
    #   roh:   auf N+1, zu N+1  (aeussere Klammer umschliesst alles)
    #   innen: auf N,   zu N    (immer noch umschlossen)
    # Solange innen ausgeglichen ist UND mit "(" beginnt und auf ")"
    # endet, ist es eine umschliessende Klammer -> abziehen.
    for _ in range(8):
        if not (roh.startswith("(") and roh.endswith(")")):
            break
        innen = roh[1:-1].strip()
        if not innen:
            break
        if innen.count("(") != innen.count(")"):
            break
        # nur abziehen, wenn innen selbst wieder geklammert ist,
        # sonst zerstoeren wir echte Struktur wie "(a) OR (b)"
        if not (innen.startswith("(") and innen.endswith(")")):
            break
        roh = innen

    teile = _teile_top(roh, " OR ")

    # T-323ab: GEMESSEN 02.12. - die OR-Trenner liegen oft NICHT auf der
    # obersten Ebene. Beispiel mit 1 Trenner oben, 8 in der Mitte,
    # 20 innen. Deshalb hier ALLE Ebenen zaehlen.
    alle = _alle_or(roh)
    if len(alle) >= 6:
        should = []
        for f, w in alle:
            f = f or feld_hint
            if not f:
                continue
            w = w.strip()
            for _ in range(3):
                if w.startswith("(") and w.endswith(")") and \
                        w[1:-1].count("(") == w[1:-1].count(")"):
                    w = w[1:-1].strip()
                    continue
                break
            if w.startswith("/") and w.endswith("/") and len(w) > 2:
                should.append({"regexp": {f: {"value": w[1:-1], "flags": "ALL",
                                              "case_insensitive": True}}})
            elif w:
                should.append({"wildcard": {f: {"value": w,
                                                "case_insensitive": True}}})
        if len(should) >= 2:
            return {"bool": {"should": should, "minimum_should_match": 1}}

    if len(teile) < 6:
        return {"query_string": {"query": feld_block,
                                 "default_operator": "and",
                                 "analyze_wildcard": True,
                                 "allow_leading_wildcard": True}}

    # GEMESSEN 02.12. - nach dem Entklammern steht in jedem Teil

    # nur noch der WERT ("/(.*:.Perflogs..*.*)/"), das Feld ist verloren.
    # Deshalb zuerst am Original-Glied das Feld bestimmen: es steht vor
    # der ersten ":/" oder vor dem ersten ":" dass VOR einem "(" liegt.
    feld = feld_hint
    import re as _r3
    if feld is None:
        m = _r3.search(r"([A-Za-z_][A-Za-z0-9_.]*)\s*:\s*\(", feld_block)
        if m:
            feld = m.group(1)
    # feld darf None bleiben - die Teile tragen ihre Felder selbst.

    if feld is None and ":" not in roh:
        return {"query_string": {"query": feld_block,
                                 "default_operator": "and",
                                 "analyze_wildcard": True,
                                 "allow_leading_wildcard": True}}

    paare = []
    for t in teile:
        t = t.strip()
        for _ in range(4):
            if t.startswith("(") and t.endswith(")") and \
                    t[1:-1].count("(") == t[1:-1].count(")"):
                t = t[1:-1].strip()
                continue
            break
        # Einzelterm behaelt sein Feld ("feld:/wert/"); nach dem
        # Entklammern ist es oft nur der Wert.
        if ":" in t:
            f0, w0 = t.split(":", 1)
            if "/" not in f0 and f0.strip():
                paare.append((f0.strip(), w0.strip()))
                continue
        paare.append((feld, t))

    # GEMESSEN 02.12. - die letzten 26 Fehler kamen von Gliedern mit

    # VERSCHIEDENEN Feldern in einer OR-Kette:
    #   command_line:(*Add-Exfiltration*) OR parent_command_line:(*Add-Ex*)
    # Der Vorgaenger brach dort auf query_string zurueck und lief wieder in
    # Lucenes Automatengrenze. Jetzt: jedes Paar seine eigene Regex-Query,
    # das Feld steht ja in jedem Teil.
    should = []
    for f, w in paare:
        if not f:
            f = feld
        if not f:
            return {"query_string": {"query": feld_block,
                                     "default_operator": "and",
                                     "analyze_wildcard": True,
                                     "allow_leading_wildcard": True}}
        if w.startswith("/") and w.endswith("/") and len(w) > 2:
            should.append({"regexp": {f: {"value": w[1:-1], "flags": "ALL",
                                          "case_insensitive": True}}})
        else:
            should.append({"term": {f: w}})
    if not should:
        return {"query_string": {"query": feld_block,
                                 "default_operator": "and",
                                 "analyze_wildcard": True,
                                 "allow_leading_wildcard": True}}
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _passt(x):
    """Klammern ausbalanciert? Dann darf aussen gekuerzt werden."""
    tiefe = 0
    for i, c in enumerate(x):
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
            if tiefe == 0 and i != len(x) - 1:
                return False
    return tiefe == 0


def _alle_or(ausdruck):
    """T-323aa: Alle OR-Glieder auf ALLEN Ebenen, mit ihrem Feld.

    GEMESSEN 02.12.: Der Ausdruck
      (((/(.*.curl.exe)/) OR (/(.*.wget.exe)/)) OR ((/(.*Invoke-WebRequest.*)/) ...))
    hat auf oberster Ebene 1 Trenner, in der Mitte 8, innen 20. Nur die
    oberste Ebene zu sehen genuegt nicht - Lucene zaehlt alle.

    Rueckgabe: Liste (feld, wert) - feld darf None sein.
    """
    treffer = []
    import re as _r5

    def lauf(x, tiefe=0):
        if tiefe > 12:
            return
        x = x.strip()
        # umschliessende Klammern weg
        for _ in range(6):
            if x.startswith("(") and x.endswith(")") and \
                    x[1:-1].count("(") == x[1:-1].count(")") and \
                    x[1:-1].strip().startswith("("):
                x = x[1:-1].strip()
                continue
            break
        teile = _teile_top(x, " OR ")
        if len(teile) > 1:
            for t in teile:
                lauf(t, tiefe + 1)
            return
        # Einzelterm
        t = x.strip().strip("()")
        m = _r5.match(r"([A-Za-z_][A-Za-z0-9_.]*):(.*)$", t, _r5.S)
        if m:
            treffer.append((m.group(1), m.group(2).strip()))
        elif t.startswith("/") and t.endswith("/"):
            treffer.append((None, t))
        elif t:
            treffer.append((None, t))

    lauf(ausdruck)
    return treffer


try:
    import baum as _baummodul
except Exception:
    _baummodul = None


def _os_filter(os_art, aktion):
    """: Ereignisse des falschen Betriebssystems ausschliessen.


    Windows-Pfade tragen einen Backslash, Linux/macOS beginnen mit "/".
    Nur bei process_start - Datei- und Netzereignisse haben kein `process`.
    """
    if aktion != "process_start" or not os_art:
        return None
    if os_art == "windows":
        return {"regexp": {"process": {"value": ".*\\\\..*",
                                       "flags": "ALL"}}}
    if os_art in ("linux", "macos"):
        return {"regexp": {"process": {"value": "^/.*", "flags": "ALL"}}}
    return None


def _query_bau(q, aktion, seit, os_art=None):
    """/n: Abfrage bauen, lange OR-Ketten vertraeglich machen.


    GEMESSEN 02.12. an ndr-host (5,8 Mio Dokumente), Regexp auf
    target_filename:
        1 Alternative    OK,   0 Treffer
        2 Alternativen   OK,  27
        4 Alternativen   OK, 163
        6 Alternativen   OK, 220
        8 Alternativen   OK, 220
       10 Alternativen   HTTP 400 "failed to create query: Determinizing"

    Lucene baut fuer jeden Regex einen Automaten; bei zehn Alternativen
    explodiert die Determinierung. Deshalb 44 % Fehler - nicht Syntax,
    nicht fehlende Felder (alle 56 sind im Mapping, nachgemessen).

    Fix: Den Ausdruck an AND trennen (oberste Ebene), jedes Glied
    einzeln pruefen. Lange OR-Ketten ueber ein Feld werden zu
    bool/should aus Einzelregexen; kurze und gemischte bleiben
    query_string. Ergebnis gleich, jeder Automat klein.
    """
    # T-323ak: GEMESSEN 02.12. - der Baum-Parser loest, was der
    # String-Umbau nicht konnte:
    #   90 Regeln: 40 Fehler, 4 Treffer, 75 s
    #       danach: 0 Fehler, 102.683 Treffer, 7 s
    #  270 Regeln: 269 ohne Fehler, 157.574 Treffer, 28 s
    # Die Regeldateien sind flache Pseudo-Syntax (feld:(a OR b) AND ...);
    # baum.py baut daraus direkt bool/must und bool/should. Damit entsteht
    # NIE ein Regex mit vielen Alternativen - genau daran scheiterte
    # Lucene ("failed to create query: Determinizing").
    if _baummodul is not None:
        k = _baummodul.baum(q)
        os_f = _os_filter(os_art, aktion)
        zusatz = [os_f] if os_f else []
        if k is not None:
            return {"bool": {"filter": [
                k, *zusatz,
                {"term": {"action": aktion}},
                {"range": {"@timestamp": {"gte": seit}}}]}}
        return {"bool": {"filter": [
            {"match_none": {}},
            {"term": {"action": aktion}},
            {"range": {"@timestamp": {"gte": seit}}}]}}

    luc = _lucene(q)
    # T-323aa: GEMESSEN 02.12. - auch nach AND-Trennung bleiben Ausdruecke
    # mit 20+ OR-Alternativen uebrig, weil sie INNERHALB einer Klammer
    # stehen:
    #   (((/(.*.curl.exe)/) OR (/(.*.wget.exe)/)) OR ((/(.*Invoke-Web.*)/) OR ...))
    # Lucene bricht dort bei der Determinierung ab (400/500).
    # Deshalb hier zusaetzlich: jede OR-Kette auf jeder Ebene, die mehr
    # als 5 Glieder hat, zerlegen. Der einfachste Weg ist, ALLE OR-Teile
    # eines Glieds einzeln zu nehmen und als should zu verbauen, solange
    # sie ein Feld tragen.
    glieder = _teile_top(luc, " AND ")

    # GEMESSEN 02.12. - `_teil` setzt das Feld nur EINMAL an den

    # Anfang einer Gruppe; nach dem Splitten steht in jedem Glied nur noch
    # der Wert ("((/(.*:.Perflogs..*.*)/) OR ..."). Ein Regex auf
    # "feld:(" im Glied findet deshalb nichts.
    #
    # Die Feldnamen stehen aber im ROHEN Sigma-Ausdruck, in derselben
    # Reihenfolge wie die Glieder. Also dort holen und zuordnen.
    import re as _r4
    roh_felder = _r4.findall(r"([A-Za-z_][A-Za-z0-9_.]*)\s*:\s*\(", q)
    # eindeutige, reihenfolgetreue Liste
    gesehen, reihe = set(), []
    for f in roh_felder:
        if f not in gesehen:
            gesehen.add(f)
            reihe.append(f)

    gebaut = []
    for i, g in enumerate(glieder):
        feld_i = reihe[i] if i < len(reihe) else None
        gebaut.append(_gruppe(g, aktion, seit, feld_i))
    gebaut.append({"term": {"action": aktion}})
    gebaut.append({"range": {"@timestamp": {"gte": seit}}})
    return {"bool": {"filter": gebaut}}


def werte_aus(regel, seit="now-7d"):
    """Zaehlt Treffer einer Regel auf ndr-host."""
    q = regel.get("query") or ""
    if not q:
        return None, "kein query-Ausdruck"
    try:
        # _query_bau zerlegt lange OR-Ketten (siehe dort).

        d = _ruf(f"/{HOST_INDEX}/_count",
                 {"query": _query_bau(q, _aktion(regel), seit,
                                      regel.get("os"))})
    except Exception as e:
        return None, f"query_string: {str(e)[:70]}"
    if "fehler" in d:
        return None, str(d["fehler"])[:90]
    return d.get("count", 0), None


def treffer_holen(regel, groesse=20, seit="now-7d"):
    q = regel.get("query") or ""
    d = _ruf(f"/{HOST_INDEX}/_search", {
        "size": groesse,
        "sort": [{"@timestamp": "desc"}],
        "query": _query_bau(q, _aktion(regel), seit, regel.get("os")),
        "_source": ["process", "command_line", "user", "host", "asset_id",
                    "@timestamp"]})
    return d.get("hits", {}).get("hits", [])


_AUSNAHMEN = {"zeit": 0.0, "liste": []}


def _ausnahme_fuer(alarm):
    """: passende Whitelist-Ausnahme, 60 s zwischengespeichert."""

    import time as _time
    import lifecycle
    jetzt = _time.time()
    if jetzt - _AUSNAHMEN["zeit"] > 60:
        _AUSNAHMEN["liste"] = lifecycle.whitelist_entries()
        _AUSNAHMEN["zeit"] = jetzt
    return lifecycle.is_whitelisted(alarm, _AUSNAHMEN["liste"])


def schreibe_alarm(regel, ereignis, anzahl):
    """Ein offener Alarm je Regel + Geraet. Kennung ohne Zeit."""

    asset = ereignis.get("asset_id") or ereignis.get("host") or "?"
    schluessel = f"{regel['id']}:{asset}"
    jetzt = datetime.now(timezone.utc).isoformat()

    doc = {
        "rule": regel["id"],
        "rule_id": regel["id"],
        "rule_name": regel.get("title"),
        "rule_short": (regel.get("title") or "")[:40],
        "asset_id": asset,
        "asset_ip": ereignis.get("empfangen_von") or asset,
        "asset_name": ereignis.get("host") or asset,
        "severity": regel.get("level") or "medium",
        "score": regel.get("weight") or 20,
        "status": "open",
        "first_seen": ereignis.get("@timestamp") or jetzt,
        "last_seen": ereignis.get("@timestamp") or jetzt,
        "dedup_key": schluessel,
        "dedup_raw": schluessel,
        "evidence": {
            "anzahl": anzahl,
            "command_line": str(ereignis.get("command_line"))[:400],
            "process": ereignis.get("process"),
            "user": ereignis.get("user"),
            "sigma_id": regel.get("sigma_id"),
            "sigma_commit": regel.get("sigma_commit"),
            "quelle": "sigma-auswerter",
        },
    }

    # Der Alarm wird fortgeschrieben, nicht ersetzt.

    # GEMESSEN auf .117: `client.index` mit derselben Kennung hat bei jedem
    # neuen Treffer `status` auf "open" und die Whitelist-Markierung
    # geloescht. Ein als Fehlalarm geschlossener Alarm (PcaSvc auf einem Client)
    # war damit beim naechsten Wartungslauf wieder da - und die Kachel zaehlte
    # ihn erneut. Jetzt bleiben Urteil und Markierung stehen.
    try:
        alt = client.get(index=ALERT_INDEX, id=schluessel, _source=True)
        s = alt.get("_source") or {}
        doc["occurrences"] = int(s.get("occurrences") or 0) + 1
        doc["gesamt"] = int(s.get("gesamt") or 0) + anzahl
        doc["first_seen"] = s.get("first_seen") or doc["first_seen"]
        for feld in ("whitelisted_by", "whitelisted_at", "whitelist_reason"):
            if s.get(feld) is not None:
                doc[feld] = s[feld]
        # Ein Urteil gilt 24 h. Danach darf derselbe Alarm wieder aufgehen,
        # damit ein echter Dauerbefund nicht fuer immer unsichtbar bleibt.
        alt_status = s.get("status")
        if alt_status in ("closed", "false_positive"):
            wann = s.get("status_changed_at")
            frisch = True
            if wann:
                try:
                    from datetime import datetime as _dt
                    t = _dt.fromisoformat(str(wann).replace("Z", "+00:00"))
                    frisch = (datetime.now(timezone.utc) - t).total_seconds() < 86400
                except Exception:
                    frisch = True
            if frisch or doc.get("whitelisted_by"):
                doc["status"] = alt_status
                for feld in ("status_changed_at", "status_changed_by",
                             "status_note"):
                    if s.get(feld) is not None:
                        doc[feld] = s[feld]
    except Exception:
        doc["occurrences"] = 1
        doc["gesamt"] = anzahl

    # Ausnahme schon beim Schreiben anwenden - sonst steht der Alarm

    # bis zum naechsten Lebenszyklus-Lauf sichtbar in der Liste.
    if not doc.get("whitelisted_by"):
        try:
            e = _ausnahme_fuer(doc)
            if e:
                doc["whitelisted_by"] = e.get("id")
                doc["whitelisted_at"] = jetzt
                doc["whitelist_reason"] = e.get("reason")
        except Exception:
            pass
    doc["@timestamp"] = jetzt

    client.index(index=ALERT_INDEX, id=schluessel, body=doc, refresh=True)
    return schluessel


def lauf(seit="now-7d", schreibe=True):
    """Abgeschaltet: Sigma laeuft nur noch ueber `findings.lauf` (Python).

    Der OpenSearch-Zweig verlor NOT-Bedingungen, las `command_line` als
    `text` (Wildcards mit Leerzeichen trafen nie) und behandelte Anker in
    Regexen woertlich. Jede Regel wurde dadurch ein zweites Mal - und
    falsch - ausgewertet. Die Datei bleibt fuer Import/Anzeige erhalten.
    """
    return {"geprueft": 0, "uebersprungen": [], "treffer": [],
            "keine_treffer": 0, "abgeschaltet": True}


def _lauf_alt(seit="now-7d", schreibe=True):
    """Wertet die Regeln der ersten Stufe aus. Gibt einen Bericht."""
    regeln = lade_regeln()
    bericht = {"geprueft": 0, "uebersprungen": [], "treffer": [],
               "keine_treffer": 0}

    # WELCHE Regeln? Vorher nur die zehn aus ERSTE_STUFE (per

    # Titel). Gemessen 02.12.: "[sched] Sigma: 10 Regeln" - die 36 Netz-
    # und 161 Datei-Regeln aus fielen dabei unter den Tisch, obwohl

    # sie enabled und geprueft sind.
    #
    # Jetzt: alle enabled-Regeln, deren Aktion wir kennen. ERSTE_STUFE
    # bleibt als Vorrang-Liste - diese Regeln kommen zuerst und ihre
    # Treffer stehen oben im Bericht.
    vorrang = set()
    for r in regeln:
        t = (r.get("title") or "").lower()
        for muster, _was in ERSTE_STUFE:
            if muster in t:
                vorrang.add(r.get("id"))
                break

    passend = sorted(regeln, key=lambda r: (r.get("id") not in vorrang,
                                            r.get("id") or ""))

    # GEMESSEN 02.12. - 0,43 s je Regel, 1.262 Regeln = 544 s.

    # Das passt in keinen 10-Minuten-Takt neben Baseline, Regeln und
    # Alarmen. Und nach dem Fix von sind es nicht mehr zehn Regeln,

    # sondern alle.
    #
    # Also reihum: jeder Lauf prueft `budget` Regeln, der naechste setzt
    # fort. Bei 120 Regeln je Takt und 6 Takten je Stunde sind alle 1.262
    # in gut zwei Stunden einmal durch - und jede Regel laeuft mindestens
    # einmal je Stunde, weil der Scheduler nur stuendlich aufruft.
    budget = int(os.environ.get("SIGMA_REGELN_JE_LAUF", "90"))
    if budget > 0 and len(passend) > budget:
        global _position
        start = _position % max(1, len(passend))
        auswahl = (passend + passend)[start:start + budget]
        _position = (start + budget) % max(1, len(passend))
        bericht["von"] = len(passend)
        bericht["position"] = start
    else:
        auswahl = passend

    for r in auswahl:
        bericht["geprueft"] += 1
        anzahl, fehler = werte_aus(r, seit)
        if fehler:
            bericht["uebersprungen"].append(
                {"regel": r.get("id"), "grund": fehler})
            continue
        if not anzahl:
            bericht["keine_treffer"] += 1
            continue
        treffer = treffer_holen(r, seit=seit)
        if not treffer:
            bericht["keine_treffer"] += 1
            continue
        e = treffer[0]["_source"]
        kid = None
        if schreibe:
            kid = schreibe_alarm(r, e, anzahl)
        bericht["treffer"].append({
            "regel": r.get("id"), "titel": r.get("title"),
            "anzahl": anzahl, "alarm": kid,
            "command_line": str(e.get("command_line"))[:120],
            "host": e.get("host"),
        })

    return bericht
