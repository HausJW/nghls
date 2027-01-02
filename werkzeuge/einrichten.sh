#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
#
# - den Auftragsabholer einrichten, OHNE root.

#
# Der Knopf 'Update einspielen' schreibt einen Auftrag nach `ndr-system`.
# Ausgefuehrt wird er von `host_auftrag_abholer.py`.
#
# -1: GEMESSEN - der Docstring in host_auftrag_abholer.py sagt

# "laeuft als root". Das ist falsch: eingerichtet wird hier ein
# BENUTZERdienst bzw. ein Benutzer-Cronjob, und genau das ist Absicht
# (siehe unten und den Rest dieses Skripts).
# Wer das anstoesst, ist
# entscheidend: Die Installation laeuft als Benutzer in der `docker`-Gruppe.
# Wer Container bauen darf, hat ohnehin root-gleichwertige Rechte - eine
# System-Unit braechte sicherheitstechnisch nichts und kostete ein sudo.
#
# Also: systemd-Benutzerdienst, sonst cron, sonst Klartext.
#
#   ./werkzeuge/einrichten.sh          (als der Benutzer, der das Repo hat)
#
# Idempotent: mehrfaches Aufrufen aendert nichts.
set -euo pipefail

HIER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$HIER"
VORLAGE="$REPO/werkzeuge/systemd"
UNIT="de.nghls.auftrag"
USER_ZIEL="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

sag() { printf '%s\n' "$*"; }

# Die System-Vorlagen tragen @BENUTZER@ und @PFAD@, damit weder

# Benutzername noch Pfad der Entwicklungsmaschine im Repo stehen. Hier
# werden sie fuer die eigene Installation eingesetzt:
#   ./werkzeuge/einrichten.sh --system-vorlagen /tmp/nghls-units
if [ "${1:-}" = "--system-vorlagen" ]; then
    ZIEL="${2:?Zielverzeichnis fehlt}"
    mkdir -p "$ZIEL"
    for u in de.nghls.auftrag.service de.nghls.feed.service; do
        sed -e "s|@BENUTZER@|$USER|g" -e "s|@PFAD@|$REPO|g" \
            "$VORLAGE/$u" > "$ZIEL/$u"
        sag "  Vorlage:  $ZIEL/$u"
    done
    for u in de.nghls.auftrag.timer de.nghls.feed.timer; do
        [ -f "$VORLAGE/$u" ] || continue
        cp "$VORLAGE/$u" "$ZIEL/$u"
        sag "  Vorlage:  $ZIEL/$u"
    done
    exit 0
fi

# Alte Altlast: Docker legt data/eigene-regeln.yaml als Ordner an, wenn die
# Datei beim ersten Start fehlt. Der Ingest erwartet eine DATEI. Nur diesen
# Ordner entfernen und eine leere Datei anlegen - vorhandene Dateien nie
# ueberschreiben.
if [ -d "$REPO/data/eigene-regeln.yaml" ]; then
    rmdir "$REPO/data/eigene-regeln.yaml" 2>/dev/null || true
    if [ ! -e "$REPO/data/eigene-regeln.yaml" ]; then
        printf '[]\n' > "$REPO/data/eigene-regeln.yaml"
        if command -v docker >/dev/null 2>&1; then
            (cd "$REPO" && docker compose up -d --force-recreate ndr-ingest) \
                || true
        fi
    fi
fi

if [ ! -f "$VORLAGE/$UNIT.user.service" ]; then
    sag "!! Vorlage fehlt: $VORLAGE/$UNIT.user.service"
    exit 1
fi

chmod +x "$REPO/host_auftrag_abholer.py" 2>/dev/null || true

# ---------------------------------------------------------------- docker
# Die Gruppe muss im BENUTZER-MANAGER stehen, nicht in der Sitzung.

# Gruppen werden beim Sitzungsstart gesetzt und nicht nachgezogen. Wer nach
# dem Login in `docker` aufgenommen wurde, hat sie in der SSH-Sitzung - der
# Dienst sieht sie nicht. Gemessen auf .117: Manager-Gruppen ohne 989.
doker_gid_fehlt() {
    local gid pid
    gid="$(getent group docker 2>/dev/null | cut -d: -f3)"
    [ -z "$gid" ] && return 1          # keine docker-Gruppe: anderes Thema
    # Den Benutzer-Manager finden: user@<uid>.service oder `systemd --user`.
    # -2: GEMESSEN - hier stand

    #   systemctl --user show -p MainPID "user@$(id -u).service"
    # Das ist eine SYSTEM-Unit, keine des Benutzer-Managers. Sie hat mit
    # dem Prozess, der die Gruppen braucht, nichts zu tun.
    # -3: der Rueckfall `pgrep -f 'systemd --user' | head -1` kann den

    # Manager eines FREMDEN Benutzers treffen.
    #
    # Jetzt: den eigenen Manager ueber seinen Control-Socket finden
    # ($XDG_RUNTIME_DIR/systemd/private), und dessen PID steht im
    # systemd-Interface am Socket. Erst wenn das nicht geht, fragen wir
    # systemctl --user - ohne fremde Unit. Sonst: "nicht pruefbar".
    pid=""
    if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -S "$XDG_RUNTIME_DIR/systemd/private" ]; then
        # systemctl --user gibt PID 1 seines Managers in `show-environment`.
        # Ohne Manager scheitert das sauber (Rueckgabewert != 0).
        if systemctl --user show-environment >/dev/null 2>&1; then
            pid="$(pgrep -P 1 -f 'systemd --user' 2>/dev/null | head -1 || true)"
            if [ -z "$pid" ]; then
                # Der Manager laeuft unter dem Benutzer; mit /proc suchen
                # und dabei den Eigentuemer pruefen.
                for k in /proc/[0-9]*; do
                    [ -r "$k/cmdline" ] || continue
                    if tr '\0' ' ' < "$k/cmdline" 2>/dev/null | grep -q 'systemd --user'; then
                        owner="$(stat -c %u "$k" 2>/dev/null || echo "")"
                        if [ "$owner" = "$(id -u)" ]; then
                            pid="${k#/proc/}"
                            break
                        fi
                    fi
                done
            fi
        fi
    fi
    if [ -z "$pid" ]; then
        # Kein eigener Manager auffindbar: ehrlich sagen, statt den von
        # jemand anderem zu pruefen.
        sag "  docker:   Benutzer-Manager nicht pruefbar (kein eigener Socket)"
        return 1
    fi
    [ -z "$pid" ] && return 1          # kein Manager: nicht beurteilbar
    if grep -q "^Groups:.*\b$gid\b" "/proc/$pid/status" 2>/dev/null; then
        return 1                       # Gruppe ist da
    fi
    return 0                           # Gruppe fehlt
}

DOCKER_NACHTRAG=0
if command -v docker >/dev/null 2>&1; then
    if doker_gid_fehlt; then
        GID="$(getent group docker | cut -d: -f3)"
        # Die Meldung kommt erst, wenn das Nachziehen nicht moeglich war.
        # Wer sie ohne Not liest, sucht einen Fehler, den es nicht gibt.
        # Statt zu erklaeren, dass man sich ausloggen muss (was

        # mitten in der Installation niemand tut), den Benutzer-Manager
        # nach dem Ende dieses Skripts neu starten - losgeloest von
        # dieser Sitzung, sonst beendet es die Installation selbst.
        UID_JETZT="$(id -u)"
        if command -v systemd-run >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
            if sudo -n systemd-run --on-active=20 --collect \
                    --unit=nghls-gruppen-neu \
                    systemctl restart "user@$UID_JETZT.service" >/dev/null 2>&1; then
                sag "     Wird automatisch nachgezogen (in ~20 s)."
                sag "  docker:   Gruppe wird nachgezogen (Manager startet neu)"
                DOCKER_NACHTRAG=0
            fi
        fi
        if [ "$DOCKER_NACHTRAG" != 0 ]; then
            GID="$(getent group docker | cut -d: -f3)"
            sag "  !! Der Benutzer-Manager kennt die Gruppe docker nicht (GID $GID)."
            sag "     In dieser Sitzung ist sie da, im Dienst nicht."
            sag "     Einmalig:  loginctl terminate-user $USER"
            sag "     (beim naechsten Login sind die Gruppen aktuell)"
            DOCKER_NACHTRAG=1
        fi
    else
        sag "  docker:   Benutzer-Manager kennt die Gruppe"
    fi
fi

# ---------------------------------------------------------------- systemd
hat_systemd=0
if command -v systemctl >/dev/null 2>&1; then
    # `--user` geht nur, wenn eine Sitzung oder der Linger-Modus da ist.
    if systemctl --user is-system-running >/dev/null 2>&1 \
       || systemctl --user show-environment >/dev/null 2>&1; then
        hat_systemd=1
    fi
fi

if [ "$hat_systemd" = "1" ]; then
    mkdir -p "$USER_ZIEL"
    sed "s|__REPO__|$REPO|g" \
        "$VORLAGE/$UNIT.user.service" > "$USER_ZIEL/$UNIT.service"
    cp "$VORLAGE/$UNIT.user.timer" "$USER_ZIEL/$UNIT.timer"
    chmod 644 "$USER_ZIEL/$UNIT.service" "$USER_ZIEL/$UNIT.timer"

    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT.timer" >/dev/null 2>&1 || {
        sag "  !! Timer konnte nicht aktiviert werden."
        exit 1
    }
    sag "  Timer:    $UNIT.timer (alle 30 s, Benutzerdienst)"

    # Ohne Linger endet der Timer, sobald die Sitzung schliesst. Fuer den
    # eigenen Benutzer ist set-self-linger ohne Passwort erlaubt.
    if command -v loginctl >/dev/null 2>&1; then
        if loginctl show-user "$USER" 2>/dev/null | grep -q "Linger=yes"; then
            sag "  Linger:   aktiv (laeuft auch ohne Anmeldung)"
        else
            if loginctl enable-linger "$USER" >/dev/null 2>&1; then
                sag "  Linger:   aktiviert"
            else
                sag "  Linger:   NICHT aktiv - der Timer endet mit der Sitzung."
                sag "            Einmalig: loginctl enable-linger $USER"
            fi
        fi
    fi

    # Altlast: eine System-Unit von Hand. Nicht anfassen (fremde
    # Installation), aber sagen.
    if [ -f "/etc/systemd/system/$UNIT.timer" ]; then
        sag "  Hinweis:  Es gibt noch eine System-Unit unter"
        sag "            /etc/systemd/system/. Die bleibt unangetastet."
        sag "            Wenn sie stoert: sudo systemctl disable $UNIT.timer"
    fi

    # `start` aus der laufenden Unit heraus blockiert. systemd legt

    # den Auftrag in die Warteschlange und wartet auf das Ende der laufenden
    # Aktivierung - die auf genau diesen Start wartet. Gemessen 30.11. auf
    # .117: Update stand bei "Abholer pruefen", bis der Start abgebrochen
    # wurde. Laeuft ein Update ueber den Abholer, sind wir diese Unit selbst.
    if grep -q "/$UNIT.service" /proc/self/cgroup 2>/dev/null; then
        sag "  Liegen gebliebene Auftraege: holt der Timer beim naechsten Takt."
    else
        # vor dem Passwort gibt es nichts abzuspielen - die

        # Oberflaeche nimmt keine Auftraege an. Also gar nicht erst
        # starten, sonst wartet der Abholer auf ein Ergebnis, das nicht
        # kommen kann.
        if curl -sS -o /dev/null -w '%{http_code}' \
                "http://127.0.0.1:8080/setup" 2>/dev/null | grep -qE '^(200|302)$'; then
            sag "  Liegen gebliebene Auftraege: nach der Einrichtung."
        else
            sag "  Hole liegen gebliebene Auftraege nach ..."
            systemctl --user start --no-block "$UNIT.service" 2>/dev/null || true
        fi
    fi

elif command -v crontab >/dev/null 2>&1; then
    # Rueckfallebene ohne systemd (Container, LXC, systemd-lose Distros).
    # -4: GEMESSEN - `cd $REPO` ohne Quotes. Ein Repo-Pfad mit

    # Leerzeichen (oder einem Zeichen, das die Shell traegt) zerlegte die
    # Zeile. cron uebergibt sie an sh, also muss sie sh-sicher sein.
    # Pfade in einfache Anfuehrungszeichen setzen; ein Pfad mit einem
    # einfachen ' laesst sich hier nicht sicher einbauen, dann abbrechen.
    case "$REPO" in
        *"'"*)
            sag "  !! Repo-Pfad enthaelt ein einfaches Anfuehrungszeichen:"
            sag "     $REPO"
            sag "     Cron-Zeile nicht setzbar. Bitte den Pfad aendern."
            exit 1
            ;;
    esac
    ZEILE="* * * * * cd '$REPO' && NGHLS_REPO='$REPO' /usr/bin/python3 '$REPO/host_auftrag_abholer.py' --einmal >/dev/null 2>&1"
    if crontab -l 2>/dev/null | grep -qF "$REPO/host_auftrag_abholer.py"; then
        sag "  cron:     Eintrag ist schon da"
    else
        ( crontab -l 2>/dev/null || true; echo "$ZEILE" ) | crontab -
        sag "  cron:     Eintrag angelegt (jede Minute)"
    fi
else
    sag "  !! Weder systemd noch cron vorhanden."
    sag "     Der Update-Knopf ist auf diesem Rechner nicht verfuegbar."
    sag "     Ersatzweise von Hand:"
    sag "       python3 $REPO/host_auftrag_abholer.py --einmal"
    exit 1
fi

sag ""
# -5: GEMESSEN - hier stand 'Update einspielen\" - das oeffnende

# Anfuehrungszeichen einfach, das schliessende als \" . Innerhalb von
# doppelten Quotes beendete das den String mitten im Wort.
sag "Fertig. Der Knopf 'Update einspielen' ist eingerichtet."
