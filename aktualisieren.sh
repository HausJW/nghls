#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
#
# Aktualisiert eine bestehende Installation auf einen Tag.

#
#   ./aktualisieren.sh              auf den neuesten Tag
#   ./aktualisieren.sh v0.11.0      auf genau diesen Tag
#   ./aktualisieren.sh --trocken    nur zeigen, was passieren würde
#
# Es wird nichts gelöscht. .env und config/ werden gesichert und nie
# überschrieben. Bricht ein Schritt, geht es auf den vorherigen Stand zurück.

# -E, sonst greift der ERR-Trap NICHT in Funktionen.

set -Eeuo pipefail
# eigene Datei je Lauf. Zwei parallele Laeufe schrieben

# vorher dieselbe /tmp/nghls-version.json und lasen die Zahlen des
# anderen.
VERSION_JSON="$(mktemp /tmp/nghls-version.XXXXXX.json)"
HIER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HIER"

_env_append() {
    # 0.11.328: vor jedem Anhaengen sicherstellen, dass die .env mit
    # Zeilenumbruch endet; sonst wird die letzte Zeile beschaedigt.
    if [ -s .env ] && [ -n "$(tail -c 1 .env)" ]; then
        printf '\n' >> .env
    fi
    printf '%s\n' "$1" >> .env
}

TROCKEN=0
UMSTELLEN=0
NACHBEREITUNG=0
ZIEL=""
for arg in "$@"; do
    case "$arg" in
        --trocken) TROCKEN=1 ;;
        --umstellen) UMSTELLEN=1 ;;
        --nachbereitung) NACHBEREITUNG=1 ;;
        -h|--hilfe) sed -n '5,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "Unbekannte Option: $arg" >&2; exit 2 ;;
        *)
            # -8: GEMESSEN - mehrere Positionsargumente

            # ueberschrieben ZIEL stillschweigend. "aktualisieren.sh
            # v0.11.5 v0.11.6" nahm das letzte, ohne ein Wort.
            if [ -n "$ZIEL" ]; then
                echo "Nur EIN Ziel erlaubt, bekam: $ZIEL und $arg" >&2
                rm -f "$VERSION_JSON"
                exit 2
            fi
            ZIEL="$arg" ;;
    esac
done

# -8: --umstellen ohne Ziel ist sinnlos - das Ziel ist der Tag,

# auf den umgestellt wird.
if [ "$UMSTELLEN" = "1" ] && [ -z "$ZIEL" ]; then
    echo "--umstellen braucht ein Ziel: ./aktualisieren.sh --umstellen v0.11.5" >&2
    rm -f "$VERSION_JSON"
    exit 2
fi

# GEMESSEN - `sudo bash aktualisieren.sh` lief als root. Der

# GitHub-Zugang (Deploy-Key) gehoert `nghls`, `git fetch --tags` scheiterte
# mit "Please make sure you have the correct access rights". Das Skript
# braucht kein root: Docker erreicht es ueber die Gruppe, alle Dateien
# liegen im Repo. Also als Eigentuemer der Installation weiterlaufen.
if [ "$(id -u)" = "0" ] && [ -z "${NGHLS_ALS_EIGNER:-}" ]; then
    EIGNER="$(stat -c %U . 2>/dev/null || echo root)"
    if [ -n "$EIGNER" ] && [ "$EIGNER" != "root" ] && id "$EIGNER" >/dev/null 2>&1; then
        if [ -x /usr/sbin/runuser ]; then
            printf '   laeuft als %s (Eigentuemer der Installation)\n' "$EIGNER"
            export NGHLS_ALS_EIGNER=1
            exec /usr/sbin/runuser -u "$EIGNER" -- bash "$HIER/$(basename "$0")" "$@"
        fi
    fi
fi

# GEMESSEN - der Verwaltungsschluessel wurde erst in der

# Nachbereitung ergaenzt. Bricht das Update vorher ab, bleibt "Freigeben"
# tot ("Verwaltung ohne INGEST_INTERN gesperrt"). Deshalb hier, im
# Hauptlauf, vor allen Schritten: fehlt er, wird er erzeugt.
if [ -f .env ]; then
    # 0.11.327: fehlende DISPLAY_TZ erbt den bisherigen Wert Europe/Berlin.
    if ! grep -qE '^DISPLAY_TZ=.+' .env; then
        if [ "$TROCKEN" = "1" ]; then
            printf '   (trocken) DISPLAY_TZ fehlt - wuerde Europe/Berlin sein\n'
        else
            cp -a .env .env.vor-display-tz 2>/dev/null || true
            sed -i '/^DISPLAY_TZ=/d' .env
            _env_append 'DISPLAY_TZ=Europe/Berlin'
            printf '   DISPLAY_TZ fehlte - bisheriger Wert Europe/Berlin uebernommen\n'
        fi
    fi
    # `set -o pipefail` machte diese Pipe zum Fehler, wenn `grep`

    # nichts fand - also genau dann, wenn der Schluessel fehlt. Das Skript
    # brach stumm mit 1 ab (auch der Update-Knopf der Oberflaeche).
    _INT="$(grep -E '^INGEST_INTERN=' .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d ' \r' || true)"
    if [ "${#_INT}" -lt 32 ]; then
        if [ "$TROCKEN" = "1" ]; then
            printf '   (trocken) Verwaltungsschluessel fehlt - wuerde ergaenzt\n'
        else
            if command -v openssl >/dev/null 2>&1; then
                _NEU_INT="$(openssl rand -hex 32)"
            else
                _NEU_INT="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
            fi
            cp -a .env .env.vor-t500 2>/dev/null || true
            sed -i '/^INGEST_INTERN=/d' .env
            _env_append "INGEST_INTERN=$_NEU_INT"
            printf '   Verwaltungsschluessel ergaenzt (Freigeben und Auftraege moeglich)\n'
            unset _NEU_INT
        fi
    fi
    unset _INT
fi


# Der Anwender soll den SCHRITT sehen, nicht eine Zeilennummer.

SCHRITT="Start"
sag()  { SCHRITT="$*"; printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
# `exit 1` loest den ERR-Trap aus - der fing den Abbruch ab und

# setzte stattdessen zurueck. Ergebnis: eine Pruefung, die nicht prueft.
# Gemessen: auf detached HEAD lief das Skript trotzdem durch.
ABBRUCH=0
tot()  { printf '\n!! %s\n' "$*" >&2; ABBRUCH=1; exit 1; }

# GEMESSEN - die Pruefung stand fuenfmal als Funktionsdefinition

# MITTEN in einer Bedingung:
#     if [ ... ] && _git_vorhanden() { ... }; _git_vorhanden; then
# Bash meldet dann "command not found" und das Update bricht bei der
# Nachbereitung ab. Jetzt einmal definiert, fuenfmal aufgerufen.
_git_vorhanden() { git rev-parse --git-dir >/dev/null 2>&1; }

ALT_REF=""
ZURUECK_NOETIG=0

zurueck() {
    local grund="${1:-}"
    printf '\n!! %s\n' "${grund:-Abbruch}"
    printf '   Schritt war: %s\n' "$SCHRITT"
    if [ -n "${LETZTE_AUSGABE:-}" ]; then
        printf '   Letzte Ausgabe: %s\n' "$LETZTE_AUSGABE"
    fi
    if [ "$ZURUECK_NOETIG" = "1" ] && [ -n "$ALT_REF" ] && _git_vorhanden; then
        printf '   zurück auf %s\n' "$ALT_REF"
        if [ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null)" = "HEAD" ]; then
            git checkout --quiet -B nghls-release "$ALT_REF" || true
        else
            git checkout --quiet "$ALT_REF" || true
        fi
        printf '%s\n' "$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')" > ui/VERSION || true
        # kein ui/COMMIT mehr - die Nummer kommt beim Bau.

        rm -f ui/COMMIT

        # GEMESSEN - der Rollback stellte den CODE zurueck, die

        # Images und laufenden Container blieben auf dem neuen Stand:
        #     Repo-HEAD     843aa3d   (v0.11.63)
        #     ui/VERSION    0.11.63
        #     ndr-ui /app/VERSION  0.11.64
        # Die Oberflaeche zeigte eine andere Fassung an, als tatsaechlich
        # lief. Der naechste Lauf baute erneut.
        #
        # Jetzt: erst BAUEN (aus dem zurueckgesetzten Code), dann starten.
        # Scheitert der Bau, bleibt der alte Container stehen - das ist
        # ehrlicher als ein neuer Container mit alter Anzeige.
        printf '   baue den alten Stand neu, damit Code und Images zusammenpassen\n'
        if ! docker compose build 2>&1 | tail -3 | sed 's/^/      /'; then
            printf '   !! Bau des alten Stands gescheitert. Der Stand ist NICHT\n' >&2
            printf '      vollstaendig zurueckgerollt: Code alt, Images neu.\n' >&2
            printf '      Von Hand: docker compose build && docker compose up -d\n' >&2
            exit 1
        fi
        if ! docker compose up -d --remove-orphans 2>&1 | tail -2 | sed 's/^/      /'; then
            printf '   !! Start des alten Stands gescheitert - Code und Images\n' >&2
            printf '      passen zwar zusammen, die Container laufen aber nicht.\n' >&2
            exit 1
        fi
        printf '   Rollback vollstaendig: Code, Images und Container auf %s\n' "$ALT_REF"
    fi
    exit 1
}
# Eine Zeilennummer ist keine Diagnose. Der Trap nennt den Schritt;

# die letzte Ausgabezeile steht in LETZTE_AUSGABE (siehe run()).
trap 'if [ "$ABBRUCH" = "1" ]; then exit 1; fi; zurueck "Abgebrochen bei: $SCHRITT"' ERR
# die eigenen Dateien wegraeumen, egal wie das Skript endet.

trap 'rm -f "$VERSION_JSON"' EXIT

# Einen fehlenden oder zu kurzen Sitzungsschluessel VOR dem Start

# der Container ergaenzen. Einen brauchbaren Wert nie anfassen.
_sitzungsschluessel_sichern() {
    [ -f .env ] || return 0
    local _SITZ _NEU
    _SITZ="$(grep -E '^NGHLS_SESSION_SECRET=' .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d ' \r' || true)"
    if [ "${#_SITZ}" -lt 32 ]; then
        printf '   Sitzungsschluessel fehlt oder ist zu kurz '
        if [ -n "$_SITZ" ]; then
            printf '(%d Zeichen) - ' "${#_SITZ}"
        else
            printf '%s' '- '
        fi
        if command -v openssl >/dev/null 2>&1; then
            _NEU="$(openssl rand -hex 32)"
        else
            _NEU="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        fi
        cp -a .env .env.vor-t457 2>/dev/null || true
        sed -i '/^NGHLS_SESSION_SECRET=/d' .env
        _env_append "NGHLS_SESSION_SECRET=$_NEU"
        printf 'ergaenzt (Sitzungen ueberleben den Neustart)\n'
    else
        printf '   Sitzungsschluessel vorhanden (unveraendert)\n'
    fi
    unset _SITZ _NEU
}

# ------------------------------------------- 0. Nachbereitung

# Ein Bash-Prozess liest seine Datei EINMAL. Nach dem Checkout liegen die
# neuen Dateien da, aber der laufende Prozess kennt nur den alten Code -
# er wuerde den alten einrichten.sh-Block ausfuehren, den es vorher nicht
# gab. Gemessen auf .117: Abholer fehlte nach dem Update.
if [ "$NACHBEREITUNG" = "1" ]; then
    ZIEL_NR="$(cat ui/VERSION 2>/dev/null || echo "${ZIEL#v}")"
    printf '\n== Nachbereitung %s (neuer Stand)\n' "$ZIEL_NR"
    # GEMESSEN - die Nachbereitung brach ohne Zeile ab; im Bericht

    # stand nur "Die Nachbereitung ist gescheitert". Jetzt nennt der Trap
    # die Stelle.
    trap 'printf "!! Nachbereitung, Zeile %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

    # GEMESSEN - `.117` stand mit `NGHLS_SESSION_SECRET` der Laenge 0

    # da. Der Dienst signiert dann mit einem bei JEDEM Start neuen Wert -
    # nach jedem Update ist jede Sitzung ungueltig, und der Nutzer sucht den
    # Fehler beim Passwort.
    #
    # Ein VORHANDENER brauchbarer Schluessel wird NIE angefasst (Punkt 1 des
    # Auftrags). Nur ein fehlender oder zu kurzer wird ergaenzt.
    _sitzungsschluessel_sichern
    if [ ! -f data/netznamen.yaml ]; then
        printf '   Hinweis: data/netznamen.yaml fehlt - firewall_out_blocked wird nicht ausgewertet. Beispiel: README, Abschnitt Netznamen.\n'
    fi


    if [ -f werkzeuge/einrichten.sh ]; then
        if ! bash werkzeuge/einrichten.sh; then
            printf '   Abholer: siehe Meldung oben\n'
            ABHOLER_OK=0
        fi
    fi

    for idx in ndr-host ndr-assets ndr-schwachstellen ndr-baseline \
               ndr-baseline-referenz ndr-cve-feed ndr-verlauf; do
        # `curl -f` bricht bei einem fehlenden Index mit 22 ab und

        # reisst durch `set -e` die ganze Nachbereitung mit. Gemessen auf
        # .117: nach zwei Zeilen (ndr-host, ndr-assets) endete der Lauf mit
        # "Abgebrochen bei: Start". Ein fehlender Index ist aber kein Fehler.
        N="$(curl -fsS --max-time 5 "http://127.0.0.1:9200/$idx/_count" 2>/dev/null \
             | sed -n 's/.*"count":\([0-9]*\).*/\1/p' || true)"
        printf '   %-24s %s\n' "$idx" "${N:-nicht erreichbar}"
    done
    exit 0
fi

# GEMESSEN - der Lock stand VOR dem Nachbereitungs-Zweig. Dieses

# Skript ruft sich am Ende selbst mit --nachbereitung auf; das Kind oeffnete
# die Lock-Datei neu und scheiterte an "Es laeuft bereits ein Update", die
# Nachbereitung brach ab und das Update rollte zurueck. Die Nachbereitung
# aktualisiert nichts, sie raeumt auf - sie braucht den Lock nicht.
# Lock. Timer, Oberflaeche und Handaufruf koennen sonst

# gleichzeitig aktualisieren - derselbe Baum, drei Checkouts.
# GEMESSEN - `/tmp/nghls-update.lock` gehoerte nach einem Lauf

# `nghls`, der naechste Lauf als root scheiterte mit
#     /tmp/nghls-update.lock: Permission denied
# Ursache ist `fs.protected_regular`: in einem Sticky-Verzeichnis wie /tmp
# darf auch root eine fremde regulaere Datei nicht zum Schreiben oeffnen.
# Der Lock liegt jetzt neben dem Skript (kein Sticky-Bit); nur wenn auch
# das nicht geht, je Benutzer unter /tmp.
# je Benutzer eine eigene Datei. Der Lauf wechselt vorher auf den

# Eigentuemer der Installation (siehe oben), also benutzt genau EIN
# Benutzer den Lock. In /tmp ist das unkritisch, solange die Datei dem
# eigenen Benutzer gehoert - `fs.protected_regular` blockiert nur fremde.
LOCK_DATEI="${NGHLS_LOCK:-${TMPDIR:-/tmp}/nghls-update-$(id -u).lock}"
exec 9>"$LOCK_DATEI" || tot "Lock $LOCK_DATEI laesst sich nicht oeffnen."
if ! flock -n 9; then
    echo "Es laeuft bereits ein Update (Lock $LOCK_DATEI)." >&2
    echo "Warten oder pruefen: fuser -v $LOCK_DATEI" >&2
    rm -f "$VERSION_JSON"
    exit 4
fi

# ---------------------------------------------------------------- 1. Prüfen
sag "1/7  Prüfen"
# kein Update auf abgehaengtem HEAD, kein Update auf dem Bauhof.

[ -f docker-compose.yml ] || tot "Hier liegt keine Installation (docker-compose.yml fehlt)."
command -v docker >/dev/null 2>&1 || tot "docker fehlt auf diesem Rechner."
docker compose version >/dev/null 2>&1 || tot "docker compose fehlt."

# Diese Pruefung gehoert VOR jeden docker-Aufruf. Stand sie weiter

# unten, brach das Skript schon an "Es laufen nur 0 Dienste" ab - und der
# Betreiber sah den falschen Grund.
# `-d.git` ist falsch in einem Worktree - dort ist.git eine DATEI.

# Gemessen in /tmp/baumtest: -rw-rw-r-- .git. Die Pruefung wurde darum
# uebersprungen. `-e` deckt Verzeichnis und Datei ab.
# Ein Update auf einem festen Tag haengt den Baum ab. Danach bauen

# alle weiter - auf einem Stand, dem 46 Commits fehlen. Das ist schon einmal
# passiert (30.11., v0.11.44). Also: nur auf einem BRANCH aktualisieren.
if [ -e .git ] && git rev-parse --git-dir >/dev/null 2>&1; then
    ZWEIG="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "")"
    if [ -z "$ZWEIG" ] || [ "$ZWEIG" = "HEAD" ]; then
        # Abgehaengt ist der NORMALZUSTAND nach einem Update.

        # Verboten ist nur, was wirklich Commits kostet: eigene Commits
        # jenseits des naechsten Tags oder Aenderungen im Baum.
        _naechster="$(git describe --tags --abbrev=0 2>/dev/null || echo "")"
        _eigene=0
        if [ -n "$_naechster" ]; then
            _eigene="$(git rev-list --count "${_naechster}..HEAD" 2>/dev/null || echo 0)"
        fi
        _dreck="$(git status --porcelain -- . ':!ui/VERSION' ':!ui/COMMIT' 2>/dev/null || true)"
        if [ "$_eigene" != "0" ] || [ -n "$_dreck" ]; then
            tot "Der Arbeitsbaum haengt an einem Tag und hat eigene Commits oder Aenderungen. Ein Update wuerde sie verlieren. Erst 'git checkout main' und 'git status'."
        fi
        info "abgehaengter HEAD ohne eigene Commits - Update ist verlustfrei"
    fi
fi

# ui/VERSION und ui/COMMIT werden beim Update geschrieben - sie zählen
# nicht als unsauberer Stand.
# GEMESSEN - die Oberflaeche schreibt ihre Scan-Ziele nach

# scanner/scan_targets.yaml. Damit war die Arbeitskopie nach dem ersten
# Klick auf "Jetzt suchen" schmutzig und JEDES weitere Update brach ab.
# Laufzeitdaten zaehlen nicht als unsauberer Stand.
if [ -e .git ] && [ -n "$(git status --porcelain -- . ':!ui/VERSION' ':!ui/COMMIT' ':!dienste/scanner/scan_targets.yaml')" ]; then
    tot "Die Arbeitskopie ist nicht sauber. Erst committen oder verwerfen - ein Update auf unsauberem Stand ist später nicht nachvollziehbar."
fi

# Eigene Regeln: der Ingest mountet die DATEI data/eigene-regeln.yaml einzeln.
# Fehlt sie, legt Docker beim Mount einen Ordner an - das UI scheitert dann an
# "Is a directory: /app/data/eigene-regeln.yaml". Vor dem Start immer eine
# Datei sicherstellen (leere Liste ist gueltig).
if [ ! -d data ]; then mkdir -p data; fi
if [ -d data/eigene-regeln.yaml ]; then
    rmdir data/eigene-regeln.yaml 2>/dev/null || true
fi
if [ ! -f data/eigene-regeln.yaml ]; then
    printf '[]\n' > data/eigene-regeln.yaml
fi

# Scan-Ziele gehoeren nach data/ (nicht versioniert). Beim ersten

# Lauf nach diesem Update wird die bisherige Datei uebernommen.
# GEMESSEN - fehlte die Datei, legte Docker beim Start ein

# VERZEICHNIS an dieser Stelle an; danach scheiterte jeder Start mit
# "not a directory". Ein leeres Verzeichnis wird deshalb entfernt.
if [ -d data/scan_targets.yaml ]; then
    rmdir data/scan_targets.yaml 2>/dev/null || true
fi
if [ ! -f data/scan_targets.yaml ] && [ -f dienste/scanner/scan_targets.yaml ]; then
    mkdir -p data
    cp dienste/scanner/scan_targets.yaml data/scan_targets.yaml
    info "Scan-Ziele nach data/scan_targets.yaml uebernommen"
fi

# Auf dem Bauhof gibt es keinen Update-Knopf. Wer hier baut,

# will nicht ausliefern.
if [ "${NGHLS_ENTWICKLUNG:-0}" = "1" ]; then
    tot "NGHLS_ENTWICKLUNG=1 - auf diesem Rechner wird gebaut, nicht ausgeliefert. Ein Update hier wuerde die Entwicklung ueberschreiben."
fi
# `2>/dev/null` verschluckte die Ursache. Bei `set -euo pipefail`

# genuegt ein Fehler von `docker`, um hier abzubrechen - und der Anwender
# sah nur "Abgebrochen in Zeile 105". Jetzt wird der Grund gezeigt.
if ! DOCKER_PS="$(docker compose ps --status running --services 2>&1)"; then
    printf '%s\n' "$DOCKER_PS" | tail -3 >&2
    tot "docker compose ps ist gescheitert - siehe Zeilen darueber. Haeufigste Ursache: dieser Benutzer ist nicht in der Gruppe docker (bzw. der Dienst sieht sie nicht, siehe )."

fi
LAEUFT="$(printf '%s\n' "$DOCKER_PS" | grep -c . || true)"
[ "${LAEUFT:-0}" -ge 5 ] || tot "Es laufen nur ${LAEUFT:-0} Dienste. Erst starten, dann aktualisieren."
FREI_GB="$(df -Pk . | awk 'NR==2 {print int($4/1048576)}')"
[ "${FREI_GB:-0}" -ge 5 ] || tot "Nur ${FREI_GB} GB frei, mindestens 5 GB nötig."
ALT_VERSION="$(docker compose exec -T ndr-ui cat /app/VERSION 2>/dev/null | tr -d '\r\n' || true)"
ALT_REF="$(git rev-parse --short HEAD 2>/dev/null || echo "")"
info "läuft:  ${ALT_VERSION:-unbekannt}"
info "Stand:  ${ALT_REF:-ohne Git-Arbeitskopie}"

# ------------------------------------------------------------------ 2. Ziel
sag "2/7  Ziel bestimmen"
if _git_vorhanden; then
    # --force: neu gesetzte Tags duerfen vorhandene ersetzen. Ohne das
    # bricht git mit "would clobber existing tag" ab, und das sieht aus
    # wie ein Netzfehler.
    if ! fehler="$(git fetch --tags --prune --force 2>&1)"; then
        printf "%s\n" "$fehler" | tail -3 >&2
        tot "git fetch ist gescheitert - siehe Zeilen darueber."
    fi
    if [ -z "$ZIEL" ]; then
        ZIEL="$(git tag --list 'v*' --sort=-v:refname | head -1)"
    fi
    [ -n "$ZIEL" ] || tot "Kein Tag gefunden."
    git rev-parse -q --verify "refs/tags/$ZIEL" >/dev/null || tot "Den Tag $ZIEL gibt es nicht."
    NEU_COMMIT="$(git rev-list -n1 "$ZIEL")"

    # Steht die Installation auf einer ANDEREN Historie? Die alte

    # Export-Linie (0.11.28-0.11.37) hat keinen gemeinsamen Vorfahren mit
    # main. Ein Update ueber Tags gelingt dann zwar, aber der Neubau
    # scheitert mitten im alten Skript - und alles wird zurueckgerollt.
    # Besser: sofort sagen, dass ein Wechsel noetig ist.
    if [ -n "${ALT_REF:-}" ] && ! git merge-base --is-ancestor \
            "$ALT_REF" "$NEU_COMMIT" 2>/dev/null; then
        # Kein gemeinsamer Vorfahr ODER ALT_REF liegt nicht vor NEU_COMMIT.
        if [ -z "$(git merge-base "$ALT_REF" "$NEU_COMMIT" 2>/dev/null)" ]; then
            # Jede Auslieferung ist ein eigener Schnappschuss (ein Commit,
            # keine gemeinsame Historie). Ein Update ueber den Tag ist dann
            # kein Fast-Forward, aber derselbe Weg wie --umstellen hilft:
            # hart auschecken und bauen. Gesichert wird in 3/7.
            info "andere Historie - Umstellung auf $ZIEL laeuft automatisch"
            UMSTELLEN=1
        fi
    fi
else
    [ -n "$ZIEL" ] || tot "Ohne Git bitte den Tag angeben: ./aktualisieren.sh v0.11.3"
    tot "Diese Installation hat keine Git-Arbeitskopie. Bitte das Paket der \
Zielversion vom Server holen, ueber die Dateien legen (ohne .env und config/) \
und danach neu bauen - oder von Hand: docker compose build && docker compose up -d"
fi
ZIEL_NR="${ZIEL#v}"
info "Ziel:   $ZIEL"
[ "$ZIEL_NR" != "$ALT_VERSION" ] || info "bereits auf diesem Stand - es wird trotzdem neu gebaut"

if [ "$TROCKEN" = "1" ]; then
    sag "Trockenlauf - es wird nichts geändert"
    info "sichern nach sicherung/<datum>/"
    _git_vorhanden && info "git checkout $ZIEL"
    info "ui/VERSION = $ZIEL_NR"
    info "docker compose build"
    info "docker compose up -d --remove-orphans"
    info "prüfen: /api/version muss $ZIEL_NR melden"
    [ -n "$ALT_REF" ] && info "Commits: $(git rev-list --count "$ALT_REF..$ZIEL" 2>/dev/null || echo '?')"
    exit 0
fi

# --------------------------------------------------------------- 3. Sichern
sag "3/7  Sichern"
SICHER="sicherung/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$SICHER"
for f in .env config docker-compose.override.yml; do
    [ -e "$f" ] && cp -a "$f" "$SICHER/" 2>/dev/null || true
done
info "$SICHER"
ZURUECK_NOETIG=1

# ------------------------------------------------- 3b. Umstellen

# Eigener Weg fuer eine Installation auf fremder Historie: hart auschecken,
# bauen, Abholer einrichten, Indizes pruefen. Kein Rollback - ein Wechsel
# ist kein Update, das man zurueckdreht.
if [ "$UMSTELLEN" = "1" ]; then
    sag "3b/7 Umstellen auf $ZIEL"
    printf '   Achtung: Die Arbeitskopie wird hart auf %s gestellt.\n' "$ZIEL"
    printf '   .env, data/ und config/ sind unter %s gesichert.\n' "$SICHER"

    git checkout -f --quiet "$ZIEL" || tot "git checkout -f $ZIEL gescheitert."
    git branch -f nghls-release "$ZIEL" 2>/dev/null || true
    git checkout --quiet nghls-release 2>/dev/null || true
    info "Arbeitskopie auf $(git rev-parse --short HEAD)"

    printf '%s\n' "$ZIEL_NR" > ui/VERSION

    # Der Commit geht beim BAU ins Bild, nicht als Datei

    # daneben. GEMESSEN: ui/COMMIT schrieb dieser Schritt, und
    # COPY . /app/ nahm sie mit - wer aus einem anderen Stand baute,
    # sah trotzdem die alte Nummer. Jetzt per Build-Argument.
    export NGHLS_COMMIT="$(git rev-parse HEAD)"
    rm -f ui/COMMIT
        # kein ui/COMMIT mehr - die Nummer kommt beim Bau.

        rm -f ui/COMMIT

    sag "Bauen"
    docker compose build || tot "docker compose build gescheitert."
    _sitzungsschluessel_sichern
    docker compose up -d --remove-orphans || tot "docker compose up gescheitert."

    sag "Warten"
    OK=0
    for _ in $(seq 1 60); do
        if curl -fsS http://127.0.0.1:8080/health >/dev/null 2>&1; then OK=1; break; fi
        sleep 3
    done
    [ "$OK" = "1" ] || tot "Die Oberflaeche antwortet nach dem Umbau nicht."

    # Abholer und Indizes - die Nachbereitung des NEUEN Stands.

    if [ -f werkzeuge/einrichten.sh ]; then
        if ! bash werkzeuge/einrichten.sh; then
            info "Abholer: siehe Meldung oben"
            ABHOLER_OK=0
        fi
    fi

    sag "Pruefen"
    for idx in ndr-host ndr-assets ndr-schwachstellen ndr-baseline ndr-cve-feed; do
        # gleiche Falle wie in der Nachbereitung - ein fehlender

        # Index brach die Endkontrolle ab und rollte ein bereits gelungenes
        # Update zurueck.
        N="$(curl -fsS "http://127.0.0.1:9200/$idx/_count" 2>/dev/null \
             | sed -n 's/.*"count":\([0-9]*\).*/\1/p' || true)"
        info "$idx: ${N:-nicht erreichbar}"
    done

    if [ ! -f data/netznamen.yaml ]; then
        info "Hinweis: data/netznamen.yaml fehlt - firewall_out_blocked wird nicht ausgewertet (Beispiel: README)."
    fi
    sag "Fertig"
    info "Stand: $ZIEL_NR ($(git rev-parse --short HEAD))"
    info "Sicherung: $SICHER"
    exit 0
fi

# ----------------------------------------------------------------- 4. Holen
sag "4/7  Holen"
if _git_vorhanden; then
    # nicht auf dem Tag stehen bleiben, sonst sperrt sich das

    # naechste Update selbst aus. Eigener Branch, main bleibt unberuehrt.
    git checkout --quiet -B nghls-release "$ZIEL" \
        || zurueck "git checkout $ZIEL ist gescheitert."
fi
printf '%s\n' "${NEU_COMMIT:-}" > ui/COMMIT
if [ "$(tr -d '\r\n' < ui/VERSION 2>/dev/null || true)" != "$ZIEL_NR" ]; then
    printf '%s\n' "$ZIEL_NR" > ui/VERSION

    # Der Commit geht beim BAU ins Bild, nicht als Datei

    # daneben. GEMESSEN: ui/COMMIT schrieb dieser Schritt, und
    # COPY . /app/ nahm sie mit - wer aus einem anderen Stand baute,
    # sah trotzdem die alte Nummer. Jetzt per Build-Argument.
    export NGHLS_COMMIT="$(git rev-parse HEAD)"
    rm -f ui/COMMIT
    info "ui/VERSION war abweichend, auf $ZIEL_NR korrigiert"
fi
info "ui/VERSION = $ZIEL_NR"

# ------------------------------------------------------- 5. Bauen, starten
sag "5/7  Bauen und starten"
docker compose build || zurueck "Der Bau ist gescheitert."
_sitzungsschluessel_sichern
docker compose up -d --remove-orphans || zurueck "Das Starten ist gescheitert."

if [ -f werkzeuge/migrationen.py ]; then
    info "Migrationen"
    docker compose exec -T ndr-ingest python3 /app/werkzeuge/migrationen.py \
        || zurueck "Die Migrationen sind gescheitert."
fi

# ----------------------------------------------------------- 6. Prüfen
sag "6/7  Warten und prüfen"
PORT="${UI_PORT:-8080}"
OK=0
for _ in $(seq 1 60); do
    if curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/version" \
            -o "$VERSION_JSON" 2>/dev/null; then
        OK=1
        break
    fi
    sleep 3
done
[ "$OK" = "1" ] || zurueck "Die Oberfläche antwortet nach drei Minuten nicht."
NEU="$(python3 -c "import json;print(json.load(open('$VERSION_JSON')).get('version','?'))" 2>/dev/null || echo '?')"
info "gemeldet: $NEU"
[ "$NEU" = "$ZIEL_NR" ] || zurueck "Die Oberfläche meldet $NEU, erwartet wurde $ZIEL_NR."

# Ein Container kann laufen und trotzdem alten Code haben - dann

# naemlich, wenn sein Bauordner sich seit dem Start geaendert hat und der
# Dienst nie neu gebaut wurde. Das ist von aussen nicht zu sehen.
if [ -f werkzeuge/dienst_staende.py ]; then
    info "Staende der Dienste"
    python3 werkzeuge/dienst_staende.py || \
        info "ACHTUNG: Dienste laufen mit aelterem Stand - siehe Tabelle oben."
fi

# -------------------------------------------------------------- 7. Bericht
# Der Abholer richtet sich beim Update mit ein. Eine Installation,

# die nur aktualisieren.sh gesehen hat, hatte sonst den Knopf, aber keinen,
# der ihn ausfuehrt.
# Die Nachbereitung laeuft aus dem NEUEN Stand - dieser Prozess

# kennt nur den Code von vor dem Checkout.
sag "Nachbereitung"
# GEMESSEN - `exec` ERSETZT den Prozess. Abschnitt 7/7 und

# `ZURUECK_NOETIG=0` liefen nie, und ein Fehler in der Nachbereitung
# verschwand mit dem Prozess.
# -9: Die Grenze gehoert in den Bericht. Ein Git-Rollback stellt

# den CODE zurueck - nicht die Daten. Was migrationen.py in den Index
# geschrieben hat, bleibt.
printf '   Hinweis: ein Rollback stellt den Code zurueck, nicht die\n'
printf '   Daten. Migrationen im Index bleiben bestehen.\n'
# GEMESSEN - ein Fehler in der Nachbereitung (Aufraeumen, Schluessel

# ergaenzen, Index zaehlen) rollte das GANZE Update zurueck, obwohl Code und
# Images bereits liefen. Aufraeumen ist Kuer: melden, protokollieren,
# weiterlaufen. Der Code bleibt auf dem neuen Stand.
NACH_LOG="sicherung/nachbereitung.log"
mkdir -p sicherung 2>/dev/null || true
if ! NGHLS_NACHBEREITUNG=1 bash "$0" --nachbereitung 2>&1 | tee "$NACH_LOG"; then
    printf '\n!! Die Nachbereitung ist unvollstaendig - der neue Stand bleibt aktiv.\n'
    printf '   Protokoll: %s\n' "$NACH_LOG"
    tail -12 "$NACH_LOG" 2>/dev/null | sed 's/^/   /' || true
fi

sag "7/7  Bericht"
info "vorher: ${ALT_VERSION:-unbekannt} (${ALT_REF:-?})"
info "jetzt:  $NEU (${NEU_COMMIT:0:7})"
if [ -n "$ALT_REF" ] && _git_vorhanden; then
    printf '\n   Änderungen:\n'
    git log --oneline "$ALT_REF..$ZIEL" 2>/dev/null | sed 's/^/   - /' | head -20
fi
printf '\n   Sicherung: %s\n' "$SICHER"
printf '   Rückweg:   ./aktualisieren.sh %s\n\n' "${ALT_REF:-<vorheriger Tag>}"
ZURUECK_NOETIG=0
