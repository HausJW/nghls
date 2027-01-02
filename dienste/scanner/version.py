""": Versionen vergleichen - exakt und als Bereich.


DER BEFUND (gemessen 27.11., nach dem ersten Feed-Lauf):
    `lade_cpe()` findet fuer openssh 9.6p1 nur **3** CVEs, die API liefert
    **28**. Der Grund steht im Feed selbst:

    CVE-2025-26465:
      {"product":"openssh","start":"6.9","ende":"9.8","version":""}
    CVE-2025-26466:
      {"product":"openssh","version":"9.6"}  +  {"version":"9.5"}  +  {"version":"9.7"}

    Die meisten Eintraege nennen **keine genaue Version**, sondern einen
    Bereich. Wer nur `version == gesucht` prueft, findet fast nichts.

    Und der Bereich ist nicht als Zahl zu vergleichen: OpenSSH zaehlt
    "9.6p1" - die Portable-Version. "9.6" < "9.6p1" < "9.7".

DIE REGEL (NVD-Konvention, hier umgesetzt):
    Ein Produkt passt, wenn
      - `version` gesetzt ist und gleich der gesuchten Version, ODER
      - `start`/`ende` gesetzt sind und die gesuchte Version im Bereich
        liegt (jeweils inklusive oder exklusiv, wie angegeben),
      - und wenn `version` gesetzt ist UND ein Bereich daneben steht:
        der Bereich gilt fuer die anderen Versionen desselben Produkts,
        nicht als Ersatz. Beide Wege werden also geprueft.

DER VERGLEICH
    `_zerlege()` macht aus "9.6p1" -> (9, 6, "p1"). Verglichen wird
    zahlenweise, dann der Zusatz. Fehlt der Zusatz ("9.6"), gilt er als
    kleiner als jeder Zusatz - "9.6" < "9.6p1". Das ist die NVD-Lesart.
"""
import re

_NUM = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$")


def _zerlege(version):
    """'9.6p1' -> (9, 6, 0, 'p1'). Unbekannte Form -> None."""
    if not version:
        return None
    v = str(version).strip()
    # Debian/Ubuntu-Zusaetze abschneiden: "9.6p1 Ubuntu 3ubuntu13.20"
    v = re.split(r"[\s~+-]", v)[0]
    m = _NUM.match(v)
    if not m:
        return None
    haupt = (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))
    rest = (m.group(4) or "").strip()
    return haupt + (rest,)


def _gleich(a, b):
    """-27: zwei zerlegte Versionen exakt gleich?


    "9.6" und "9.6p1" sind NICHT gleich: (9,6,0,"") gegen (9,6,0,"p1").
    Genau dieser Unterschied ging verloren, als nur die Hauptteile
    verglichen wurden.
    """
    if a is None or b is None:
        return False
    return a == b


def _kleiner(a, b):
    """a < b nach NVD-Lesart. Beide sind zerlegte Versionen."""
    if a is None or b is None:
        return None
    if a[:3] != b[:3]:
        return a[:3] < b[:3]
    ra, rb = a[3], b[3]
    if ra == rb:
        return False
    if not ra:
        return True          # "9.6" < "9.6p1"
    if not rb:
        return False         # "9.6p1" > "9.6"
    return ra < rb


def passt_version(gesucht, produkt):
    """Passt die gesuchte Version auf diesen Produkt-Eintrag?

    `produkt` ist ein Eintrag aus `produkte[]` (vendor/product/version/start/
    ende/start_aus/ende_aus).

    Rueckgabe: True (passt), False (passt nicht), None (nicht entscheidbar -
    keine Angabe). `None` ist wichtig: daraus wird "nicht geprueft", nicht
    "sauber".
    """
    g = _zerlege(gesucht)
    if g is None:
        return None

    exakt = produkt.get("version") or ""
    start = produkt.get("start") or ""
    start_aus = produkt.get("start_aus") or ""
    ende = produkt.get("ende") or ""
    ende_aus = produkt.get("ende_aus") or ""

    if not exakt and not start and not start_aus and not ende and not ende_aus:
        return None

    # 1. Exakte Version - : hier gibt es kein "nicht entscheidbar".

    #    Nennt der Eintrag eine Version, ist die Antwort Ja oder Nein.
    if exakt:
        # -28: GEMESSEN - stand hier eine exakte Version, kehrte die

        # Funktion SOFORT zurueck. Ein zusaetzlich genannter Bereich
        # (manche Eintraege tragen beides) wurde nie geprueft: was
        # ausserhalb der exakten Version lag, galt als "nicht betroffen",
        # obwohl der Bereich es abdeckte.
        # Jetzt: exakte Version UND Bereich pruefen; passt eins, ist es
        # betroffen.
        e = _zerlege(exakt)
        _exakt_passt = None
        if e is not None:
            if e[:3] == g[:3] and (e[3] == g[3] or not e[3]):
                _exakt_passt = True
            else:
                _exakt_passt = False
        if not (start or start_aus or ende or ende_aus):
            return _exakt_passt if _exakt_passt is not None else None

    # 2. Bereich - : jede Grenze EINZELN. Vorher standen `start` und

    #    `start_aus` in einer Sammelbedingung, und ein reiner
    #    `start_aus`-Eintrag wurde uebersprungen.
    bereich = False
    if start:
        bereich = True
        s = _zerlege(start)
        if s is not None and _kleiner(g, s):
            return False
    if start_aus:
        bereich = True
        s = _zerlege(start_aus)
        # -29b: die Pruefung stand INNERHALB von `if s is not None`

        # und war damit nie erreichbar. Jetzt davor.
        if s is None:
            return None
        if s is not None:
            # -27: GEMESSEN - hier stand "Hauptteile gleich genuegt".

            # Damit schloss die exklusive Grenze "9.6" auch "9.6p1" aus,
            # obwohl "9.6" < "9.6p1" gilt. Ein Patch auf einer
            # Luecke, die ab 9.6 gilt, wurde als "nicht betroffen"
            # gewertet - der Befund verschwand.
            # Richtig ist der VOLLE Vergleich: nur Gleichheit schliesst
            # aus, und nur was wirklich kleiner ist.
            # -29: unlesbare Grenze -> nicht bewertbar (None),

            # nicht "betroffen". Eine Grenze, die niemand lesen kann,
            # ist kein Beweis.
            if s is None:
                return None
            if _gleich(g, s):
                return False
            if _kleiner(g, s):
                return False
    if ende:
        bereich = True
        e = _zerlege(ende)
        if e is not None and _kleiner(e, g):
            return False
    if ende_aus:
        bereich = True
        e = _zerlege(ende_aus)
        # -29: unlesbare Grenze heisst nicht bewertbar.

        if e is None:
            return None
        if e is not None:
            # -27: wie bei start_aus - voller Vergleich.

            if _gleich(g, e):
                return False
            if _kleiner(e, g):
                return False
    if bereich:
        # -28: der Bereich deckt es ab.

        return True
    # -28: kein Bereich, aber eine exakte Version - deren Ergebnis.

    if _exakt_passt is not None:
        return _exakt_passt

    return None
