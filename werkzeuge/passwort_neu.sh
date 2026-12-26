#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
#
# - Passwort neu setzen, wenn es vergessen wurde.

#
# WARUM ES DAS GIBT
# Wer sein Passwort vergisst, kam bisher nicht mehr hinein: /setup gibt 404,
# sobald data/anmeldung.json existiert - also genau dann, wenn man ihn
# braucht. Kein Werkzeug setzte ein neues Passwort, die Einstellungen hatten
# keinen Punkt dafuer.
#
# AUFRUF
#   sudo ./werkzeuge/passwort_neu.sh
#   sudo ./werkzeuge/passwort_neu.sh --benutzer NAME
#
# TECHNIK
# GEMESSEN - drei Fehlversuche, alle still:

#   1. `printf … | docker exec -i python3 - <<'PY'` - das Heredoc belegt
#      stdin, das Passwort kam nie an.
#   2. `docker exec -i sh -c "cat > datei"` - schrieb eine leere Datei.
#   3. `docker cp` eines Skripts + Aufruf - das Skript liegt dann IM
#      Container und importiert `anmeldung` aus seinem Arbeitsverzeichnis,
#      das ist /app. Es lief durch und schrieb nichts, weil der Pfad
#      `data/anmeldung.json` gegen ein anderes Verzeichnis aufgeloest
#      wurde.
#
# Jetzt: das Python-Skript wird als DATEI in den Container kopiert und mit
# `python3 /tmp/…` gestartet. Damit ist stdin frei, das Arbeitsverzeichnis
# wird ausdruecklich auf /app gesetzt, und der Zielpfad kommt aus dem
# Dienst selbst.

set -euo pipefail

HIER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HIER"

BENUTZER="admin"
if [ "${1:-}" = "--benutzer" ] && [ -n "${2:-}" ]; then
    BENUTZER="$2"
fi

CODE_MODUS=0
if [ "${1:-}" = "--code" ]; then
    CODE_MODUS=1
fi

CONTAINER="${CONTAINER:-ndr-ui}"
ARBEIT="${ARBEIT:-/app}"

if ! command -v docker >/dev/null 2>&1; then
    echo "docker fehlt - dieses Werkzeug schreibt in den laufenden Dienst." >&2
    exit 2
fi
if ! docker inspect "$CONTAINER" >/dev/null 2>&1; then
    echo "Container '$CONTAINER' laeuft nicht." >&2
    echo "  docker compose up -d $CONTAINER" >&2
    exit 2
fi

if [ "$CODE_MODUS" = "1" ]; then
    CSKRIPT="$(mktemp /tmp/nghls-code.XXXXXX.py)"
    trap 'rm -f "$CSKRIPT"' EXIT INT TERM
    cat > "$CSKRIPT" <<'PY'
import os
import sys
sys.path.insert(0, os.getcwd())
if os.getcwd() not in sys.path:
    sys.path.insert(0, "/app")
import anmeldung as anm
print(anm.code_erzeugen(os.environ.get("NGHLS_BENUTZER") or "admin"))
PY
    docker cp "$CSKRIPT" "$CONTAINER:/tmp/nghls-code.py" >/dev/null
    CODE="$(docker exec -w "$ARBEIT" -e NGHLS_BENUTZER="$BENUTZER" \
        "$CONTAINER" python3 /tmp/nghls-code.py 2>/dev/null \
        | tr -d '\r' | tail -n 1)"
    docker exec "$CONTAINER" rm -f /tmp/nghls-code.py 2>/dev/null || true
    if ! printf '%s' "$CODE" | grep -Eq '^[0-9]{8}$'; then
        echo "Keinen Code erhalten - laeuft der Dienst und ist eingerichtet?" >&2
        exit 2
    fi
    echo "Einmalcode (15 Minuten, einmal gueltig): $CODE"
    echo "Eingabe: http://<IP>:8080/passwort-vergessen"
    exit 0
fi

echo "Passwort neu setzen (Benutzer: $BENUTZER)"
echo

lese() {
    local prompt="$1" wert=""
    printf '%s' "$prompt" >&2
    stty -echo 2>/dev/null || true
    IFS= read -r wert || true
    stty echo 2>/dev/null || true
    printf '\n' >&2
    printf '%s' "$wert"
}

P1="$(lese 'Neues Passwort: ')"
P2="$(lese 'Noch einmal:    ')"

if [ "${#P1}" -lt 10 ]; then
    echo "Zu kurz - mindestens 10 Zeichen." >&2
    exit 1
fi
if [ "$P1" != "$P2" ]; then
    echo "Die Eingaben stimmen nicht ueberein." >&2
    exit 1
fi
unset P2

# --- Zielpfad aus dem Dienst -------------------------------------------
ZIEL="$(
    docker exec -w "$ARBEIT" "$CONTAINER" python3 -c \
      'import anmeldung as a; print(a.ANMELDUNG_DATEI)' 2>/dev/null | tr -d '\r'
)"
if [ -z "$ZIEL" ]; then
    echo "Der Dienst nennt seinen Datensatz nicht (anmeldung.py fehlt?)." >&2
    exit 2
fi
echo "  Datensatz: $ZIEL (im Container, Arbeitsverzeichnis $ARBEIT)"

STEMPEL="$(date +%Y%m%d-%H%M%S)"
if docker exec -w "$ARBEIT" "$CONTAINER" test -f "$ZIEL" 2>/dev/null; then
    docker exec -w "$ARBEIT" "$CONTAINER" \
        cp "$ZIEL" "${ZIEL}.alt-${STEMPEL}" 2>/dev/null || true
    echo "  Sicherung: ${ZIEL}.alt-${STEMPEL}"
fi

# --- Skript in den Container, Passwort per Umgebung --------------------
SKRIPT="$(mktemp /tmp/nghls-pw.XXXXXX.py)"
trap 'rm -f "$SKRIPT"' EXIT

cat > "$SKRIPT" <<'PY'
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime, timezone

passwort = os.environ.pop("NGHLS_NEUES_PASSWORT", "")
if not passwort:
    print("kein Passwort angekommen", file=sys.stderr)
    sys.exit(3)

# `python3 /tmp/skript.py` setzt /tmp in sys.path, nicht das

# Arbeitsverzeichnis. /app muss ausdruecklich davor.
sys.path.insert(0, os.getcwd())
if os.getcwd() not in sys.path:
    sys.path.insert(0, "/app")
import anmeldung as anm

N, R, P, LAENGE = anm.SCRYPT["n"], anm.SCRYPT["r"], anm.SCRYPT["p"], 64
salz = secrets.token_bytes(16)
h = hashlib.scrypt(passwort.encode("utf-8"), salt=salz, n=N, r=R, p=P,
                   dklen=LAENGE, maxmem=64 * 1024 * 1024)

doc = {"benutzer": os.environ.pop("NGHLS_BENUTZER", "admin"),
       "salz": salz.hex(), "hash": h.hex(),
       "n": N, "r": R, "p": P,
       "angelegt": datetime.now(timezone.utc).isoformat()}

ziel = anm.ANMELDUNG_DATEI
ordner = os.path.dirname(ziel) or "."
os.makedirs(ordner, exist_ok=True)
tmp = ziel + ".neu"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(doc, f)
os.replace(tmp, ziel)
try:
    os.chmod(ziel, 0o600)
except OSError:
    pass

# Nachweis im selben Prozess: der geschriebene Datensatz muss das Passwort
# annehmen. Ohne diesen Schritt waere "geschrieben" nur eine Behauptung.
if not anm.pruefe_passwort(passwort, doc):
    print("!! Der neue Datensatz nimmt das Passwort NICHT an.", file=sys.stderr)
    sys.exit(4)
print("  geschrieben: %s (%d Byte), Passwort angenommen"
      % (ziel, os.path.getsize(ziel)))
PY

docker cp "$SKRIPT" "$CONTAINER:/tmp/nghls-pw.py" >/dev/null

if ! docker exec -w "$ARBEIT" \
        -e NGHLS_NEUES_PASSWORT="$P1" -e NGHLS_BENUTZER="$BENUTZER" \
        "$CONTAINER" python3 /tmp/nghls-pw.py; then
    docker exec "$CONTAINER" rm -f /tmp/nghls-pw.py 2>/dev/null || true
    echo "Schreiben oder Nachweis fehlgeschlagen." >&2
    echo "  Sicherung: ${ZIEL}.alt-${STEMPEL}" >&2
    exit 3
fi
docker exec "$CONTAINER" rm -f /tmp/nghls-pw.py 2>/dev/null || true

echo
echo "Fertig. Jetzt im Browser anmelden: http://<IP>:8080/login"
echo "  Der laufende Dienst liest die Datei bei der naechsten Anmeldung."
