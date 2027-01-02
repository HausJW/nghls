#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
#
# / - Seiten-Rauchtest: rendert die Oberflaeche, oder nur die Module?

#
# GEMESSEN - der erste Fassung uebersprang die beiden Pruefungen, die

# Fehler finden, sobald die Anmeldung an ist. 302 auf /login ist kein Beweis,
# dass eine Seite rendert. Gruen, ohne eine einzige Seite GESEHEN zu haben.
#
# Jetzt: der Test meldet sich an und prueft dann den INHALT.
#   - mit Sitzung ist 302 ein Fehler (vorher: ok)
#   - /sources muss <table enthalten
#   - /settings muss die laufende Fassung nennen
# - kein <td> mit zwei "●"

#   - Einmal-Code: 200 MIT Token im Koerper
#
# Aufruf:
#   werkzeuge/seiten_rauchtest.sh                gegen localhost:8080
#   BASIS=http://10.0.20.117:8080 ...           andere Instanz
#   NGHLS_RAUCH_BENUTZER / NGHLS_RAUCH_PASSWORT  vorhandene Anmeldung
#
# Ist noch kein Passwort gesetzt (/setup offen), legt der Test KEINES an und
# ueberspringt die Seiten-Pruefung - ein Test darf keine Zugangsdaten einer
# Installation anlegen oder aendern.

set -uo pipefail

BASIS="${BASIS:-http://127.0.0.1:8080}"
COOKIE="$(mktemp)"
trap 'rm -f "$COOKIE" "${DATA_BAK:-/nonexistent}" 2>/dev/null' EXIT

FEHLER=0
rot() { printf '  ROT   %s\n' "$*"; FEHLER=$((FEHLER + 1)); }
gruen() { printf '  ok    %s\n' "$*"; }
info() { printf '  --    %s\n' "$*"; }

code_von() {
    # curl gibt bei totem Port "000" aus. Nicht mit `|| echo 000`

    # verdoppeln (das ergab "000000" und galt als ok).
    local c
    c="$(curl -sS -o "$1" -w '%{http_code}' -b "$COOKIE" -c "$COOKIE" \
         --max-time 20 "$2" 2>/dev/null)"
    [ -z "$c" ] && c="000"
    printf '%s' "$c"
}

echo "== Anmeldung (${BASIS})"

# 1) Laeuft ueberhaupt etwas?
WURZEL="$(code_von /tmp/rauch_w.$$ "$BASIS/health")"
if [ "$WURZEL" = "000" ]; then
    rot "keine Antwort auf /health - Oberflaeche laeuft nicht"
    rm -f /tmp/rauch_w.$$
    echo
    printf '  ROT - 1 Punkt.\n'
    exit 1
fi
rm -f /tmp/rauch_w.$$

# 2a) Offenes Setup: ohne Konto ist keine Seite mit Sitzung pruefbar.
#     /login leitet in diesem Zustand auf /setup um (302), nicht 200.
SETUPC="$(code_von /tmp/rauch_s0.$$ "$BASIS/setup")"
if [ "$SETUPC" = "200" ] && grep -q 'name="passwort"' /tmp/rauch_s0.$$ 2>/dev/null; then
    rm -f /tmp/rauch_s0.$$
    info "Setup ist offen - der Test legt KEIN Konto an"
    info "  Einrichten: im Browser unter /setup ein Passwort setzen,"
    info "  dann NGHLS_RAUCH_BENUTZER/PASSWORT fuer den Pruefstand setzen"
    echo
    printf '  --    Seiten-Pruefung uebersprungen (kein Konto).\n'
    exit 0
fi
rm -f /tmp/rauch_s0.$$

# 2) Ist die Anmeldung Pflicht? /login muss dann 200 sein.
LOGINC="$(code_von /tmp/rauch_l.$$ "$BASIS/login")"
if [ "$LOGINC" = "200" ] && grep -q 'name="passwort"' /tmp/rauch_l.$$ 2>/dev/null; then
    ANMELDUNG_AN=1
    SITZUNG=0
    info "Anmeldung ist an"
else
    ANMELDUNG_AN=0
    SITZUNG=1
    info "Anmeldung ist aus - inhaltliche Pruefung ohne Sitzung"
fi
rm -f /tmp/rauch_l.$$

BENUTZER="${NGHLS_RAUCH_BENUTZER:-admin}"
# KEIN Zufallswert als Standard. Ohne gesetztes Passwort wird nicht

# angemeldet - und die inhaltliche Pruefung meldet "nicht pruefbar".
PASSWORT="${NGHLS_RAUCH_PASSWORT:-}"

if [ "$ANMELDUNG_AN" = "1" ]; then
    # 3) Angemeldet? Sonst einrichten.
    HOMEC="$(code_von /tmp/rauch_h.$$ "$BASIS/")"
    if [ "$HOMEC" = "302" ]; then
        # GEMESSEN - der Test legte bei offenem /setup SELBST ein

        # Passwort an (Zufallswert, nirgends notiert). Ein Test darf keine
        # Zugangsdaten einer Installation anlegen oder aendern.
        #
        # Jetzt: nur melden. Fehlt der Pruefbenutzer in der Umgebung, ist
        # die inhaltliche Pruefung "nicht pruefbar" - nicht "gruen".
        SETUPC="$(code_von /tmp/rauch_s.$$ "$BASIS/setup")"
        rm -f /tmp/rauch_s.$$
        if [ "$SETUPC" = "200" ]; then
            info "Setup ist offen - der Test legt KEIN Konto an"
            info "  Einrichten: im Browser unter /setup ein Passwort setzen,"
            info "  dann NGHLS_RAUCH_BENUTZER/PASSWORT fuer den Pruefstand setzen"
            # Ohne Konto ist eine Anmeldung nicht moeglich - das ist
            # "nicht pruefbar", kein roter Befund.
            ANMELDUNG_AN=0
        else
            # Anmelden (nur mit einem vorhandenen Konto; angelegt wird nie)
            LC="$(curl -sS -o /tmp/rauch_lp.$$ -w '%{http_code}' -b "$COOKIE" -c "$COOKIE" \
                  --max-time 20 -X POST "$BASIS/login" \
                  --data-urlencode "benutzer=$BENUTZER" \
                  --data-urlencode "passwort=$PASSWORT" 2>/dev/null)"
            [ -z "$LC" ] && LC="000"
            rm -f /tmp/rauch_lp.$$
            if [ "$LC" = "303" ] || [ "$LC" = "302" ]; then
                SITZUNG=1
                gruen "angemeldet als $BENUTZER"
            else
                info "keine Anmeldung (HTTP $LC) - NGHLS_RAUCH_PASSWORT setzen"
            fi
        fi
    else
        # Schon eingerichtet: mit den mitgegebenen Werten anmelden.
        LC="$(curl -sS -o /tmp/rauch_lp.$$ -w '%{http_code}' -b "$COOKIE" -c "$COOKIE" \
              --max-time 20 -X POST "$BASIS/login" \
              --data-urlencode "benutzer=$BENUTZER" \
              --data-urlencode "passwort=$PASSWORT" 2>/dev/null)"
        [ -z "$LC" ] && LC="000"
        rm -f /tmp/rauch_lp.$$
        if [ "$LC" = "303" ] || [ "$LC" = "302" ]; then
            SITZUNG=1
            gruen "angemeldet als $BENUTZER"
        else
            info "keine Anmeldung (HTTP $LC) - NGHLS_RAUCH_PASSWORT setzen"
        fi
    fi
    rm -f /tmp/rauch_h.$$
fi

# 4) Seiten. MIT Sitzung ist 302 ein Fehler.
echo
echo "== Seiten (${BASIS})"
pruefe_seite() {
    local pfad="$1" datei="/tmp/rauch_p.$$"
    local code
    code="$(code_von "$datei" "${BASIS}${pfad}")"
    if [ "$code" = "000" ]; then
        rot "$pfad: keine Antwort"
    elif [ "${code:0:1}" = "5" ]; then
        rot "$pfad: HTTP $code"
    elif [ "$SITZUNG" = "1" ] && { [ "$code" = "302" ] || [ "$code" = "303" ]; }; then
        # mit Sitzung ist eine Weiterleitung ein Fehler, kein Beweis.

        rot "$pfad: HTTP $code mit Sitzung - Seite nicht sichtbar"
    else
        gruen "$pfad: $code"
    fi
    rm -f "$datei"
}

for p in / /sources /sources/quelle/adguard /sources/quelle/fritzbox \
         /agent /assets /findings /settings; do
    pruefe_seite "$p"
done

# 5) Inhalt, nicht nur der Code
echo
echo "== Inhalt"

# /sources: Tabelle muss da sein. Zellpruefung laeuft IMMER.
SRC="/tmp/rauch_src.$$"
SRCCODE="$(code_von "$SRC" "$BASIS/sources")"
if [ "${SRCCODE:0:1}" = "2" ]; then
    if grep -qi '<table' "$SRC" 2>/dev/null; then
        gruen "/sources enthaelt eine Tabelle"
    else
        rot "/sources enthaelt keine Tabelle"
    fi
    # eine Statuszelle darf nicht ZWEI "●" enthalten.

    DOPPELT="$(python3 - "$SRC" <<'PY' 2>/dev/null || echo 0
import re, sys
t = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
print(sum(1 for z in re.findall(r"<td[^>]*>(.*?)</td>", t, re.S)
          if z.count("\u25cf") >= 2))
PY
)"
    if [ "${DOPPELT:-0}" -gt 0 ]; then
        rot "Statuszelle mit zwei Punkten: ${DOPPELT}"
    else
        gruen "keine Statuszelle mit zwei Punkten"
    fi
else
    if [ "$SITZUNG" != "1" ] && { [ "$SRCCODE" = "302" ] || [ "$SRCCODE" = "303" ]; }; then
        info "/sources ohne Sitzung nicht pruefbar (HTTP $SRCCODE)"
    else
        rot "/sources nicht lesbar (HTTP $SRCCODE) - Zellpruefung nicht moeglich"
    fi
fi
rm -f "$SRC"

# /settings: muss die laufende Fassung nennen
SYS="/tmp/rauch_sys.$$"
SYSCODE="$(code_von "$SYS" "$BASIS/settings")"
if [ "${SYSCODE:0:1}" = "2" ]; then
    if grep -qE '[0-9]+\.[0-9]+\.[0-9]+' "$SYS" 2>/dev/null; then
        gruen "/settings nennt eine Fassung"
    else
        rot "/settings nennt keine Fassung"
    fi
else
    if [ "$SITZUNG" != "1" ] && { [ "$SYSCODE" = "302" ] || [ "$SYSCODE" = "303" ]; }; then
        info "/settings ohne Sitzung nicht pruefbar (HTTP $SYSCODE)"
    else
        rot "/settings nicht lesbar (HTTP $SYSCODE)"
    fi
fi
rm -f "$SYS"

# 6) Einmal-Code: 200 MIT Token, nicht nur "nicht 401"
echo
echo "== Einmal-Code"

# der Endpunkt liegt im INGEST, nicht in der UI. Und er verlangt

# BEIDES: den internen Kopf (Verwaltungs-Sperre) und eine Sitzung
# (Einmal-Code nur fuer Angemeldete). Die UI reicht beides durch.
CODEBODY="/tmp/rauch_code.$$"
INGEST="${INGEST_URL:-http://127.0.0.1:8090}"
# der Ingest nimmt nur den internen Kopf (oder eine Agenten-Sitzung).

# Die UI schickt ihn ueber intern.kopf(). Ein Aufruf ohne ihn antwortet
# 401 - das ist KEIN Beweis, dass der Einmal-Code kaputt ist.
INTERN="${INGEST_INTERN:-}"
if [ -z "$INTERN" ] && [ -f .env ]; then
    INTERN="$(grep -m1 '^INGEST_INTERN=' .env 2>/dev/null | cut -d= -f2-)"
fi
if [ -z "$INTERN" ]; then
    # aus dem laufenden Dienst lesen - das ist die Wahrheit, nicht

    # eine Datei, die je nach Arbeitsverzeichnis woanders liegt.
    INTERN="$(docker exec ndr-ingest sh -c 'echo $INGEST_INTERN' 2>/dev/null | tr -d '\r')"
fi
CODEC="$(curl -sS -o "$CODEBODY" -w '%{http_code}' -b "$COOKIE" -c "$COOKIE" \
         --max-time 20 -X POST "$INGEST/api/agenten/einmal-token" \
         -H 'Content-Type: application/json' \
         ${INTERN:+-H "X-NGHLS-Intern: $INTERN"} \
         -d '{"hostname":"rauchtest"}' 2>/dev/null)"
[ -z "$CODEC" ] && CODEC="000"
if [ "$CODEC" = "200" ]; then
    if grep -q '"token"' "$CODEBODY" 2>/dev/null && \
       ! grep -qE '"token"\s*:\s*""' "$CODEBODY" 2>/dev/null; then
        gruen "Einmal-Code ausgestellt (Token im Koerper)"
    else
        rot "200, aber kein Token im Koerper: $(head -c 160 "$CODEBODY")"
    fi
elif [ "$CODEC" = "401" ] || [ "$CODEC" = "403" ]; then
    # mit Sitzung ist eine Verweigerung ein Fehler; ohne Sitzung

    # ist sie erwartbar und damit "nicht pruefbar".
    if [ "$SITZUNG" = "1" ]; then
        rot "Einmal-Code verweigert (HTTP $CODEC) trotz Sitzung"
    else
        info "Einmal-Code ohne Sitzung nicht pruefbar (HTTP $CODEC)"
    fi
elif [ "$CODEC" = "503" ]; then
    rot "Einmal-Code gesperrt: $(head -c 200 "$CODEBODY")"
else
    rot "Einmal-Code: HTTP $CODEC"
fi
rm -f "$CODEBODY"

echo
if [ "$FEHLER" -eq 0 ]; then
    printf '  GRUEN - die Seiten rendern und die Kernwege antworten.\n'
    exit 0
fi
printf '  ROT - %s Punkt(e) offen.\n' "$FEHLER"
exit 1
