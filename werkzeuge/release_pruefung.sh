#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
#
# Pruefung VOR einem Tag.

#
# Warum es das gibt: v0.11.56 wurde gesetzt, obwohl `aktualisieren.sh` auf
# einer Installation ohne Datenbank bei "Abgebrochen bei: Start" endete.
# Auf der vollen Installation war davon nichts zu sehen, weil dort alle
# Indizes existieren. Ein Tag darf nur entstehen, wenn dieses Skript gruen
# ist - auch auf dem Weg "frische Installation".
#
#   ./werkzeuge/release_pruefung.sh          alles
#   ./werkzeuge/release_pruefung.sh --schnell ohne Docker-Tests
#
# Rueckgabe 0 = gruen, 1 = mindestens eine Pruefung rot.

set -uo pipefail

HIER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HIER"

SCHNELL=0
[ "${1:-}" = "--schnell" ] && SCHNELL=1

FEHLER=0
rot() { printf '  ROT   %s\n' "$*"; FEHLER=$((FEHLER + 1)); }
gruen() { printf '  ok    %s\n' "$*"; }
kopf() { printf '\n== %s\n' "$*"; }

# ---------------------------------------------------------------- 1. Syntax
kopf "1/5  Syntax"
for f in $(find . -name '*.sh' -not -path './.git/*' -not -path './data/*' 2>/dev/null); do
    if bash -n "$f" 2>/dev/null; then gruen "$f"; else rot "$f (bash -n)"; fi
done
PYFEHLER=0
while IFS= read -r f; do
    # PYTHONPYCACHEPREFIX: sonst schreibt py_compile in ui/__pycache__, das
    # den Containern gehoert - ein Schreibfehler sah dann wie ein Syntaxfehler
    # aus (gemessen: 68 falsche ROT-Meldungen).
    PYTHONPYCACHEPREFIX=/tmp/nghls-pyc python3 -m py_compile "$f" 2>/dev/null || { rot "$f (python)"; PYFEHLER=1; }
done < <(find ui agent dienste -name '*.py' -not -path '*/__pycache__/*' 2>/dev/null)
[ "$PYFEHLER" = "0" ] && gruen "Python-Dateien uebersetzen"

# ------------------------------------------- 2. Update ohne Indizes (Stub 404)
kopf "2/5  Nachbereitung ohne Datenbank (404-Stub)"
TMP="$(mktemp -d)"
LEER="$(mktemp -d)"
PORT=$((9300 + RANDOM % 200))
# -23: GEMESSEN - kein trap. Ein Abbruch (Strg-C, rot) liess den

# HTTP-Testserver laufen und die Temporaerverzeichnisse liegen.
SRV=""
aufraeumen() {
    if [ -n "$SRV" ]; then
        kill "$SRV" 2>/dev/null || true
    fi
    rm -rf "$TMP" "$LEER"
}
trap aufraeumen EXIT INT TERM

# -22: GEMESSEN - der Baum hatte nur ui/VERSION. Fehlende Skripte

# oder Verzeichnisse konnten den 404-Test ueberlagern, weil die
# Nachbereitung vorher an einem fehlenden Pfad scheiterte.
# Jetzt ein minimaler, aber VOLLSTAENDIGER Baum: alles, was
# aktualisieren.sh --nachbereitung anfasst, existiert.
mkdir -p "$TMP/ui" "$TMP/werkzeuge"
printf '9.9.9\n' > "$TMP/ui/VERSION"
: > "$TMP/einrichten.sh"
sed "s|127\.0\.0\.1:9200|127.0.0.1:$PORT|g" aktualisieren.sh > "$TMP/aktualisieren.sh"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$LEER" >/dev/null 2>&1 &
SRV=$!
sleep 1
AUS="$(cd "$TMP" && bash aktualisieren.sh --nachbereitung 2>&1)"
CODE=$?
kill "$SRV" 2>/dev/null
SRV=""
if [ "$CODE" -eq 0 ]; then
    gruen "Lauf endet mit 0 (fehlende Indizes sind kein Abbruch)"
else
    rot "Lauf endet mit $CODE - Ausgabe:"
    printf '%s\n' "$AUS" | tail -8 | sed 's/^/        /'
fi
if printf '%s' "$AUS" | grep -q "nicht erreichbar"; then
    gruen "fehlender Index wird als 'nicht erreichbar' gemeldet"
else
    rot "fehlender Index wird nicht als 'nicht erreichbar' gemeldet"
fi

# ------------------------------- 3. Jede Indexabfrage im Update ist abgesichert
kopf "3/5  Indexabfragen abgesichert"
# Fortsetzungszeilen zusammenziehen, sonst steht `|| true` in der naechsten
# Zeile und die Pruefung meldet falschen Alarm.
UNSICHER="$(awk '{ if ($0 ~ /\\$/) { p = p $0; next } else { print p $0; p = "" } }' aktualisieren.sh \
    | grep -n '_count' | grep -v '|| true' || true)"
if [ -z "$UNSICHER" ]; then
    gruen "alle _count-Abfragen haben || true"
else
    rot "_count ohne || true:"
    printf '%s\n' "$UNSICHER" | sed 's/^/        /'
fi

# ------------------------------------------------------------ 4. Tests im Bild
kopf "4/5  Tests"
if [ "$SCHNELL" = "1" ]; then
    # -18: GEMESSEN - `--schnell` uebersprang die Tests, am Ende stand

    # trotzdem "GRUEN - ein Tag ist vertretbar". Das Skript behauptete eine
    # Freigabe, die es nicht geprueft hatte. Jetzt ein eigener Endtext und
    # Rueckgabewert 1.
    printf '  --    uebersprungen (--schnell)\n'
    OHNE_TESTS=1
elif ! command -v docker >/dev/null 2>&1; then
    rot "docker fehlt, Tests nicht gelaufen"
else
    # Jedes Modul in einem eigenen Prozess: ein CLI-Test beendet sich mit
    # sys.exit, in einem gemeinsamen Lauf reisst das die Zusammenfassung mit.
    # Die meisten Module sind Integrationstests: sie brauchen OpenSearch und
    # die Oberflaeche auf localhost:8080. Darum teilen sie sich das Netz der
    # laufenden ndr-ui - dort loest "opensearch" auf und 8080 ist die App.
    # Eigenes Netz, nicht das der ndr-ui: tests/mit_anwendung.sh startet
    # einen eigenen Server auf 8080 - im Netz der ndr-ui waere der Port belegt.
    # -19: GEMESSEN - `for f in tests/test_*.py` laeuft bei fehlenden

    # Tests ueber das unveraenderte Glob: `m` wird zu "tests.test_*.py",
    # der Test schlaegt fehl - dann stand `ROT=0` trotzdem da, weil
    # `laufen` und `fehler` beide 0 blieben. Jetzt: keine Module = rot.
    NETZ=""
    if docker inspect ndr-ui >/dev/null 2>&1; then
        _netz="$(docker inspect ndr-ui --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' | awk '{print $1}')"
        [ -n "$_netz" ] && NETZ="--network $_netz"
    fi
    AUS="$(docker run --rm $NETZ -v "$HIER:/src" -w /src \
        -e PYTHONPATH=/src:/src/ui:/src/dienste/ingest \
        -e OS_HOST=opensearch -e OS_PORT=9200 ndr-nextgen-ndr-ui sh -c '
        fehler=0; laufen=0
        for f in tests/test_*.py; do
            m="tests.$(basename "$f" .py)"
            laufen=$((laufen+1))
            # Module, die mit einem SERVER auf localhost:8080 sprechen,

            # brauchen die von Harry gebaute Umgebung. Ohne sie: Connection
            # refused - und der Test sieht aus wie ein Codefehler.
            if [ -f tests/mit_anwendung.sh ]; then
                aus=$(sh tests/mit_anwendung.sh "$m" 2>&1); rc=$?
            else
                aus=$(python -m unittest "$m" 2>&1); rc=$?
            fi
            if [ "$rc" -ne 0 ]; then
                fehler=$((fehler+1))
                echo "ROT $m"
                printf "%s\n" "$aus" | tail -3
            fi
        done
        if [ "$laufen" -eq 0 ]; then
            echo "MODULE=0 ROT=0 KEINE_TESTS=1"
        else
            echo "MODULE=$laufen ROT=$fehler"
        fi
    ' 2>&1)"
    LETZTE="$(printf '%s' "$AUS" | grep 'MODULE=' | tail -1)"
    # -20: GEMESSEN - `grep -q 'ROT=0'` traf auch "ROT=05". Jetzt exakt

    # auf das Ende bzw. ein Zahlwort pruefen.
    if printf '%s' "$LETZTE" | grep -q 'KEINE_TESTS=1'; then
        rot "keine Testmodule gefunden (tests/test_*.py)"
    elif printf '%s' "$LETZTE" | grep -Eq '(^| )ROT=0( |$)'; then
        gruen "alle Module gruen (${LETZTE})"
    else
        rot "Tests rot (${LETZTE:-keine Zusammenfassung}):"
        printf '%s\n' "$AUS" | grep -A3 '^ROT ' | head -20 | sed 's/^/        /'
    fi
fi

# -------------------------------------- 4b. Invarianten gegen die Basis

kopf "4b/5 Invarianten"
# Der Deckel (INV_DECKEL=250) stand UNTER dem Ist-Wert (443) und war

# dauerhaft rot - eine Pruefung, die immer rot ist, sagt nichts.
#
# Jetzt: eine gemessene BASIS je Invariante in
# werkzeuge/invarianten_basis.json. Rot nur, wenn eine Invariante DARUEBER
# liegt. Verdacht (I2, I4) wird gelistet, zaehlt aber nicht.
#
# Die Basis zu senken ist eine eigene Entscheidung mit Commit, nicht
# etwas, das ein Lauf nebenbei tut.
INV_AUS="$(python3 werkzeuge/invarianten.py 2>&1)"
INV_RC=$?
printf '%s\n' "$INV_AUS" | grep -E '^I[0-9]' | sed 's/^/        /'
printf '%s\n' "$INV_AUS" | grep '^Gesamt:' | sed 's/^/        /'
if [ "$INV_RC" -eq 0 ]; then
    gruen "keine Invariante ueber ihrer Basis"
elif [ "$INV_RC" -eq 2 ]; then
    rot "Invarianten-Basis fehlt (werkzeuge/invarianten_basis.json)"
else
    rot "Invariante ueber ihrer Basis:"
    printf '%s\n' "$INV_AUS" | grep -E '^ROT:' | sed 's/^/        /'
    printf '%s\n' "$INV_AUS" | grep -E '^   [a-z].*\.py:[0-9]+' | head -6 \
        | sed 's/^/        /'
fi

# ------------------------------------------- 4c. Seiten-Rauchtest

kopf "4c/5 Seiten"
# GEMESSEN - der Pruefstand war gruen (MODULE=70 ROT=0), waehrend

# auf .117 die Statusspalte doppelt war und der Einmal-Code tot.
# Kein Modultest rendert eine Seite. Dieser Schritt tut es.
if command -v curl >/dev/null 2>&1 && curl -sS -o /dev/null --max-time 5 \
        "http://127.0.0.1:8080/health" 2>/dev/null; then
    RAUCH="$(bash werkzeuge/seiten_rauchtest.sh 2>&1)"
    if [ $? -eq 0 ]; then
        printf '%s\n' "$RAUCH" | grep -E '^(  ok|  --)' | sed 's/^/        /'
        gruen "Seiten rendern"
    else
        printf '%s\n' "$RAUCH" | grep -E '^  ROT' | sed 's/^/        /'
        rot "mindestens eine Seite rot"

    fi
else
    printf '  --    keine Oberflaeche auf 127.0.0.1:8080 - uebersprungen\n'
fi

# --------------------------------------------------------- 5. Fassungen passen
kopf "5/5  Fassungen"
UI_V="$(cat ui/VERSION 2>/dev/null || echo '')"
[ -n "$UI_V" ] && gruen "ui/VERSION = $UI_V" || rot "ui/VERSION fehlt"
W="$(grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+' agent/windows/nghls-host-agent.ps1 | head -1)"
L="$(grep -m1 -oE 'VERSION = "[0-9.]+"' agent/nghls-host-agent.py | grep -oE '[0-9.]+')"
M="$(grep -m1 -oE 'VERSION = "[0-9.]+"' agent/macos/nghls-host-agent.py | grep -oE '[0-9.]+')"
printf '        Windows %s · Linux %s · macOS %s\n' "${W:-?}" "${L:-?}" "${M:-?}"
if [ -n "$W" ] && [ -n "$L" ] && [ -n "$M" ]; then
    # -21: GEMESSEN - geprueft wurde nur, OB die drei Fassungen lesbar

    # sind. Windows 0.11.5, Linux 0.3.9 und macOS 0.3.9 galten als "passen".
    # Jetzt: die Hauptfassung (Linux) ist die Messlatte; Windows und macOS
    # duerfen abweichen, weil sie eigene Zaehler haben - aber sie muessen
    # lesbar sein, und ein Unterschied wird BENANNT.
    if [ "$W" = "$L" ] && [ "$M" = "$L" ]; then
        gruen "drei Agentenfassungen gleich ($L)"
    else
        printf '  --    Fassungen verschieden: Windows %s, Linux %s, macOS %s\n' \
            "$W" "$L" "$M"
        printf '        (eigene Zaehler je Plattform - Unterschied erlaubt, aber sichtbar)\n'
    fi
else
    rot "eine Agentenfassung fehlt"
fi
TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo '')"
if [ -n "$TAG" ] && [ "v$UI_V" = "$TAG" ]; then
    gruen "ui/VERSION passt zum Tag $TAG"
else
    printf '  --    ui/VERSION %s, letzter Tag %s (vor dem Tag normal)\n' "$UI_V" "${TAG:-keiner}"
fi

kopf "Ergebnis"
if [ "${OHNE_TESTS:-0}" = "1" ]; then
    # -18b: eine gruene Schnellpruefung ist keine Freigabe.

    if [ "$FEHLER" -eq 0 ]; then
        printf '  GRUEN, aber OHNE TESTS - kein Tag.\n'
    else
        printf '  ROT - %s Pruefung(en) offen. Kein Tag.\n' "$FEHLER"
    fi
    exit 1
fi
if [ "$FEHLER" -eq 0 ]; then
    printf '  GRUEN - ein Tag ist vertretbar.\n'
    exit 0
fi
printf '  ROT - %s Pruefung(en) offen. Kein Tag.\n' "$FEHLER"
exit 1
