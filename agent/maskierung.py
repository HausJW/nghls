# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Geheimnisse aus Befehlszeilen und Meldungen entfernen.


Warum das VOR dem ersten Lauf sein muss: ein Sammler auf einem Arbeitsplatz liest
`command_line` von jedem Prozess. Da stehen Tokens drin. Wer das ungefiltert
in einen Index legt, hat Zugangsdaten gespeichert - auch wenn er es nicht
wollte.

Die Maskierung passiert ZWEIMAL: im Sammler (damit nichts das Haus verlaesst)
und im Aufnahmedienst (damit auch ein fremder Sammler nichts einschleusen
kann). Zwei Netze, weil ein Netz reisst.

Was maskiert wird:
    --password=x  --passwort=x  -p x  -p=x  --pass x  --token x
    Authorization: Bearer <token>   Authorization: Basic <b64>
    token=x  api_key=x  secret=x  password=x
    ?token=x  im URL-Query

Was ausdruecklich NICHT maskiert wird: die Befehlszeile selbst. Wer `mysql -p`
sieht, soll `mysql -p ***` sehen, nicht eine leere Zeile. Weniger Kontext
hiesse: der Befund ist weg.

Zwei Fehler aus dem ersten Entwurf, die hier die Form bestimmen:
    1. FALSCH POSITIV: "ls -p /tmp" wurde zu "ls -p ***". Das -p von
       mkdir/ls/nmap hat nichts mit Passworten zu tun. Jetzt greift -p nur,
       wenn das Programm davor ein bekanntes Passwort-Programm ist.
    2. DURCHGELASSEN: "--token abc" blieb stehen, weil das Muster nur
       "=" kannte. Ein durchgelassenes Geheimnis ist schlimmer als ein
       falsch maskiertes Wort.
"""
import re

MARKE = "***"

# Programme, bei denen "-p <wert>" wirklich ein Passwort ist.
_PASSWORT_PROGRAMME = (
    "ssh", "sshpass", "scp", "sftp", "rsync", "mysql", "mysqldump",
    "mysqladmin", "psql", "pg_dump", "sqlcmd", "redis-cli", "mongosh",
    "mongo", "svn", "htpasswd", "openssl", "dropbear", "ldapsearch",
)

# Reihenfolge zaehlt: erst die langen Schluessel, sonst frisst ein kurzes
# Muster den Rest ("--password" wuerde zu "--***").
_MUSTER = [
    # Authorization: Bearer/Basic <wert>   (auch in Quotes)
    (re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)"
                r"(\"[^\"]*\"|'[^']*'|[^\s\"']+)"),
     r"\1" + MARKE),

    # JSON-artig: "password": "..."   - vor den = -Mustern, sonst bleibt
    # ein Backslash im Ergebnis.
    (re.compile(r"(?i)(\"(?:password|passwort|token|secret|api[_-]?key)\"\s*:\s*)"
                r"\"[^\"]*\""), '\\1"' + MARKE + '"'),

    # --password=x  --passwort=x  --pass=x  --token=x  --api_key=x ...
    (re.compile(r"(?i)(--?(?:password|passwort|pass|pwd|pw|token|secret|"
                r"api[_-]?key|apikey|access[_-]?key|client[_-]?secret)\s*=\s*)"
                r"(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1" + MARKE),

    # --password x  --token x  (Wert getrennt durch Leerzeichen)
    (re.compile(r"(?i)(--?(?:password|passwort|pass|pwd|token|secret|"
                r"api[_-]?key|apikey|access[_-]?key|client[_-]?secret)\s+)"
                r"(\"[^\"]*\"|'[^']*'|[^\s-]\S*)"),
     r"\1" + MARKE),

    # token=x  secret=x  api_key=x   (ohne fuehrende Striche)
    (re.compile(r"(?i)(\b(?:api[_-]?key|access[_-]?key|client[_-]?secret|"
                r"secret|token|password|passwort)\s*=\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s&\"']+)"),
     r"\1" + MARKE),

    # Inline in URLs: ?token=...  &key=...
    (re.compile(r"(?i)([?&](?:token|key|api_key|apikey|password|secret)=)"
                r"[^&\s\"']+"), r"\1" + MARKE),
]


# Optionen, deren Wert das eigene Argument ist. Beim Suchen des
# Programmnamens wird die Option MIT ihrem Wert uebersprungen.
_WERT_OPTIONEN = {
    "-u", "--user", "-h", "--host", "-p", "--port", "-P",
    "-d", "--database", "-S", "--socket", "-e", "--execute",
    "-H", "--header", "-U", "--username", "-i", "--identity",
    "-o", "--option",
}


def _programm_name(text):
    """-13: welches Programm startet diese Befehlszeile?


    GEMESSEN - die Linux-Fassung hatte denselben Fehler wie die
    Windows-Fassung vor : als Programmname galt das Wort UNMITTELBAR

    vor "-p".

        mysql -p geheim            -> maskiert
        mysql -u root -p geheim    -> NICHT maskiert  ("root")
        mysql --host db -p geheim  -> NICHT maskiert  ("db")

    Jetzt: das ERSTE Nicht-Options-Wort. Optionen mit eigenem Wert werden
    mitsamt dem Wert uebersprungen, sonst gilt der Wert als Programm.
    """
    worte = text.replace("'", " ").replace('"', " ").split()
    i = 0
    while i < len(worte):
        w = worte[i]
        if w.startswith("-"):
            name = w.split("=", 1)[0]
            if "=" not in w and name in _WERT_OPTIONEN:
                i += 2
            else:
                i += 1
            continue
        p = re.split(r"[/\\]", w)[-1]
        return re.sub(r"\.(exe|sh|py|bat|cmd)$", "", p).lower()
    return ""


def _maskiere_p_flag(text):
    """'-p wert' nur bei Programmen, bei denen -p ein Passwort ist.

    Gemessen: "ls -p /tmp" wurde im ersten Entwurf zu "ls -p ***". Falsch.
    Jetzt wird das Programm der Befehlszeile bestimmt, nicht das Wort
    direkt davor.
    """
    def ersetze(m):
        rest = text[:m.start()]
        programm = _programm_name(rest)
        if programm not in _PASSWORT_PROGRAMME:
            return m.group(0)      # unveraendert lassen
        return m.group(1) + MARKE

    return re.sub(
        r"(?i)(\s-p\s*(?:=\s*)?)(\"[^\"]*\"|'[^']*'|[^\s-]\S*)?",
        ersetze, text)


def maskiere(text, max_laenge=None):
    """Geheimnisse in einem Text durch *** ersetzen.

    Idempotent: was schon *** ist, bleibt ***.
    """
    if not text:
        return text
    ergebnis = str(text)
    for muster, ersatz in _MUSTER:
        try:
            ergebnis = muster.sub(ersatz, ergebnis)
        except Exception:
            continue          # eine kaputte Regex darf nichts anhalten
    try:
        ergebnis = _maskiere_p_flag(ergebnis)
    except Exception:
        pass
    if max_laenge:
        ergebnis = ergebnis[:max_laenge]
    return ergebnis


# Schluesselnamen, deren Felder im Dokument komplett maskiert werden
GEHEIME_FELDER = ("password", "passwort", "token", "secret", "api_key",
                  "apikey", "access_key", "client_secret", "authorization")


def maskiere_felder(doc):
    """Ein ganzes Ereignis bereinigen: command_line und message."""
    if not isinstance(doc, dict):
        return doc
    if doc.get("command_line"):
        doc["command_line"] = maskiere(doc["command_line"])
    if doc.get("message"):
        doc["message"] = maskiere(doc["message"])
    for feld in GEHEIME_FELDER:
        if feld in doc:
            doc[feld] = MARKE
    return doc


if __name__ == "__main__":
    faelle = [
        # --- muss maskiert werden ---
        ("mysql -u root --password=geheim123 db",
         "mysql -u root --password=*** db"),
        ("sshpass -p 'ganzgeheim' ssh host",
         "sshpass -p *** ssh host"),
        ("curl -H 'Authorization: Bearer abc123def' https://x",
         "curl -H 'Authorization: Bearer ***' https://x"),
        ("app --api_key=ABC123 --verbose",
         "app --api_key=*** --verbose"),
        ("python x.py --token abc",
         "python x.py --token ***"),
        ("curl 'https://host/p?token=xyz&a=1'",
         "curl 'https://host/p?token=***&a=1'"),
        ('{"password": "geheim", "user": "a"}',
         '{"password": "***", "user": "a"}'),
        ('--password="mit leerzeichen" rest',
         "--password=*** rest"),
        ("mysql -p geheim", "mysql -p ***"),
        ("--token=abcdef", "--token=***"),
        ("app.exe --passwort xyz", "app.exe --passwort ***"),
        ("export API_KEY=abcd1234", "export API_KEY=***"),
        # --- darf NICHT maskiert werden (falsch positiv) ---
        ("ls -p /tmp", "ls -p /tmp"),
        ("mkdir -p /var/lib/ndr", "mkdir -p /var/lib/ndr"),
        ("nmap -p 22,80 host", "nmap -p 22,80 host"),
        ("kein geheimnis hier", "kein geheimnis hier"),
        ("systemctl restart ndr-host-agent",
         "systemctl restart ndr-host-agent"),
        # --- idempotent ---
        ("mysql --password=*** db", "mysql --password=*** db"),
    ]
    fehler = 0
    for roh, soll in faelle:
        ist = maskiere(roh)
        ok = ist == soll
        print(f"{'ok  ' if ok else 'FEHL'} {roh!r}")
        if not ok:
            print(f"     erwartet: {soll!r}")
            print(f"     bekommen: {ist!r}")
            fehler += 1
    print()
    print(f"{len(faelle)-fehler}/{len(faelle)} richtig")
    raise SystemExit(1 if fehler else 0)
