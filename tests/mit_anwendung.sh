#!/bin/sh
# Testumgebung mit laufender Anwendung.

#
# WARUM: Mehrere Module sprechen mit einem SERVER auf localhost:8080
# (test_sources_add, test_suppress, test_t23_abnahme). Im Testdurchlauf
# gab es keinen, also scheiterten sie an "Connection refused". Andere
# brauchen eine angemeldete Sitzung, sonst antwortet der Dienst 303 auf
# /login und der Test sieht eine Weiterleitung statt Daten.
#
# WAS HIER PASSIERT (im Container):
#   1. Anmeldung anlegen (data/anmeldung.json) - sonst ist /login erzwungen
#   2. uvicorn auf 127.0.0.1:8080 starten
#   3. warten, bis /health antwortet
#   4. Sitzungstoken bauen und als Cookie mitschicken (NGHLS_TEST_COOKIE)
#   5. Test laufen lassen, Server danach beenden
#
# Aufruf:  sh tests/mit_anwendung.sh tests.test_sources_add
set -e

MODUL="${1:?Modulname fehlt, z.B. tests.test_sources_add}"
PORT="${TESTPORT:-8080}"

cd /src
# GLOBAL vor allen Aufrufen setzen. Ein PYTHONPATH nur an der

# uvicorn-Zeile genuegt nicht: der Server importiert main, und main
# importiert sources_page. Steht /src/ui nicht VORNE, gewinnt die alte
# Kopie aus dem Image unter /app (26.11.). Gemessen 03.12.: die Route
# antwortete weiter mit der alten Meldung, obwohl die Datei im Repo neu war.
export PYTHONPATH=/src/ui:/src:/src/dienste/ingest
# main.py mountet StaticFiles(directory="static") - RELATIV.

# Ohne ui/ als Arbeitsverzeichnis bricht der Import mit
#   RuntimeError: Directory 'static' does not exist
# Genau dieser Fehler traf auch test_fresh_install. Also hier starten.

# 1. Anmeldung: Benutzer + Passwort-Hash, damit /login nicht greift.
# DATA_DIR ist relativ ("data"). Beim Einrichten stand das

# Arbeitsverzeichnis auf /src, beim Server auf /src/ui - die Anmeldung
# landete also in einem Verzeichnis, das der Server nie liest. Gemessen:
# /sources/add antwortete weiter 302 auf /setup.
# Ein fester Pfad fuer ALLE Schritte.
# Die Wache (anmeldung.wache) schaltet mit

# NGHLS_ANMELDUNG_PFLICHT=false KOMPLETT ab - dann setzt sie
# request.state.anmeldung_aus und laesst jede Anfrage durch. Die
# Testmodule schicken keinen Cookie; sie erwarten genau diesen Zustand.
# Ohne die Variable landete jeder POST auf /login (302).
export NGHLS_ANMELDUNG_PFLICHT=false
# kein Hintergrundlauf im Test. Der Scheduler wuerde findings.lauf

# alle 10 Minuten starten und die Anzeige ("letzter Lauf") ueberschreiben -
# der Test saehe dann 0, obwohl sein eigener Lauf 1 gezaehlt hat.
export NGHLS_SCHEDULER=0
# Nachtrag: frisches Datenverzeichnis je Lauf. Ein fester Pfad vererbt

# Anmeldung, Unterdrueckungen und Zustand an den naechsten Lauf; auf einer
# gebrauchten Maschine scheitert dann der zweite Lauf am ersten.
NGHLS_DATA_DIR="$(mktemp -d /tmp/nghls-test-XXXXXX)"
export NGHLS_DATA_DIR
trap 'rm -rf "$NGHLS_DATA_DIR"' EXIT INT TERM
# sources_page.YAML_PATH ist /app/data/sources.yaml - ein absoluter

# Pfad aus dem Betrieb. Im Testlauf gibt es /app/data nicht (der Code liegt
# unter /src), also schrieb die Route ins Nichts und der Test las eine
# andere Datei als die, die er gerade gefuellt hatte.
export SOURCES_YAML="$NGHLS_DATA_DIR/sources.yaml"
export NGHLS_SESSION_SECRET=testgeheimnis-feste-laenge
mkdir -p "$NGHLS_DATA_DIR"
# Lauf-ID. Der Test fragt sie ueber /health ab und merkt so, ob er

# mit DEM Server spricht, den er gerade gestartet hat.
export NGHLS_RUN_ID="$(basename "$NGHLS_DATA_DIR")"

# NGHLS_ANMELDUNG_PFLICHT=false genuegt NICHT. `/setup` greift,

# solange data/anmeldung.json fehlt - gemessen: /sources/add antwortet
# 302 auf /setup, und der Test sieht diesen Redirect als fehlende Route.
# Also die Anmeldung mit der Funktion der Anwendung anlegen.
python -c "
import sys
sys.path.insert(0, '/src/ui')
import anmeldung
if not anmeldung.eingerichtet():
    ok, fehler = anmeldung.einrichten('test-passwort-123')
    if not ok:
        raise SystemExit('anmeldung: ' + str(fehler))
print('anmeldung:', anmeldung.eingerichtet())
"

# 2. Server starten (Hintergrund, Log nach /tmp)
# GEMESSEN 03.12. - Im Image liegt eine ALTE Kopie unter

# /app/sources_page.py (26.11.). Stand /src nicht VORNE im PYTHONPATH,
# lud der Server /app und ignorierte jede Aenderung im Repo. Das ist
# derselbe Fehler wie "Container hat die alte Datei".

# Also: /src/ui zuerst, dann /src, und aus /src/ui starten.
# GEMESSEN 03.12. - auch mit "cd /src/ui" lud uvicorn

# /app/sources_page.py. Das Image hat WORKDIR /app, und sys.path[0] ist
# der cwd des PYTHON-Prozesses. Der Subshell-cd half nicht, weil uvicorn
# seine App ueber den Modulpfad aufloest.
# Also: ausdruecklich nach /src/ui wechseln, BEVOR python startet, und
# die Lage danach pruefen statt annehmen.
cd /src/ui
# Ein Server aus dem vorigen Modul hielt 8080 und antwortete weiter,

# obwohl sein Datenverzeichnis schon geloescht war. Dann spricht der Test
# mit einer anderen Umgebung als er denkt. Lieber abbrechen.
if python -c "
import socket, sys
s = socket.socket()
s.settimeout(0.3)
sys.exit(0 if s.connect_ex(('127.0.0.1', $PORT)) == 0 else 1)
"; then
    echo "Port $PORT belegt - Server aus einem frueheren Lauf laeuft noch" >&2
    exit 1
fi
python -m uvicorn main:app --host 0.0.0.0 --port "$PORT" \
    > /tmp/uvicorn.log 2>&1 &
SRV=$!
# ohne `wait` bleibt der Prozess nach `kill` noch kurz im Signal-

# Zustand und haelt den Port. Der naechste Lauf sah dann einen Toten.
trap 'kill $SRV 2>/dev/null || true; wait $SRV 2>/dev/null || true; rm -rf "$NGHLS_DATA_DIR"' EXIT INT TERM

# 3. Warten
i=0
while [ $i -lt 60 ]; do
    if python -c "
import urllib.request
try:
    urllib.request.urlopen('http://127.0.0.1:$PORT/health', timeout=1)
except Exception:
    raise SystemExit(1)
" 2>/dev/null; then
        break
    fi
    i=$((i+1))
    sleep 0.5
done
if [ $i -ge 60 ]; then
    echo "=== Server startet nicht, Log:"
    tail -30 /tmp/uvicorn.log
    exit 1
fi

# antwortet wirklich UNSER Server? Ein fremder waere ein alter

# Prozess mit geloeschtem Datenverzeichnis - dann ist der Test wertlos.
ANTWORT_ID="$(python -c "
import json, urllib.request
try:
    with urllib.request.urlopen('http://127.0.0.1:$PORT/health', timeout=2) as r:
        print(json.load(r).get('run_id') or '')
except Exception:
    print('')
")"
if [ "$ANTWORT_ID" != "$NGHLS_RUN_ID" ]; then
    echo "Server auf $PORT antwortet mit Lauf-ID '$ANTWORT_ID' (erwartet '$NGHLS_RUN_ID') - alter Prozess?" >&2
    tail -20 /tmp/uvicorn.log >&2
    exit 1
fi

# 4. Sitzungstoken bauen (dieselbe Funktion wie die Anwendung) und als
#    Cookie fuer die Tests bereitstellen.
export NGHLS_TEST_COOKIE="$(python -c "
import sys
sys.path.insert(0, '/src/ui')
import anmeldung
print(anmeldung.sitzung_token('tester'))
")"

# 5. Test
python -m unittest "$MODUL"
