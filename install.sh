#!/usr/bin/env bash
# NGHLS - Installation in einem Schritt.
#
#   ./install.sh
#
# Prüft Docker, legt die .env an, erzeugt den Geräte-Token, baut und startet
# alles und wartet, bis die Oberfläche antwortet. Mehr ist nicht nötig.
set -euo pipefail

# B11b: Wer dieses Skript einzeln kopiert (scp, USB, Chat), hat kein

# Ausfuehrungsrecht. `bash: ./install.sh: Keine Berechtigung` sagt nicht,
# was zu tun ist.
#
# Im Repo steht 755, im Zip seit B11 auch - aber der Weg ueber eine

# Zwischenablage verliert es wieder.

cd "$(dirname "$0")"

_env_append() {
    # 0.11.328: vor jedem Anhaengen sicherstellen, dass die .env mit
    # Zeilenumbruch endet; sonst wird die letzte Zeile beschaedigt.
    if [ -s .env ] && [ -n "$(tail -c 1 .env)" ]; then
        printf '\n' >> .env
    fi
    printf '%s\n' "$1" >> .env
}

# /: Der Abholer ist ein BENUTZERDIENST (systemd --user),

# kein root-Dienst. Der frueher hier stehende Satz "Der Abholer
# braucht Root" war falsch und widersprach der Einrichtung weiter
# unten. Ohne diesen Selbst-Neustart lief der Normalfall in die
# Falle: Installation sieht fertig aus, der Knopf schreibt Auftraege,
# niemand holt sie ab.
NUR_ABHOLER=0
for arg in "$@"; do
    case "$arg" in
        --abholer) NUR_ABHOLER=1 ;;
    esac
done

if [ "$NUR_ABHOLER" = "1" ]; then
    bash werkzeuge/einrichten.sh
    exit $?
fi

echo "NGHLS - Installation"
echo

# --- : CPU pruefen ----------------------------------------------------

# OpenSearch und die Suche brauchen x86-64-v2. Eine VM mit `--cpu kvm64`
# (die Proxmox-Vorgabe) hat das NICHT: der Dienst startet, stirbt beim
# ersten SSE4.2-Befehl, und der Verbund bleibt halb stehen. Genau das
# kostet einen halben Tag, weil der Fehler wie ein Docker-Problem aussieht.
#
# Deshalb VOR Docker: kann diese CPU, was gebraucht wird?
ARCH="$(uname -m)"
if [ "$ARCH" = "x86_64" ]; then
    FEHLT=""
    # sse4_2 und avx stehen in /proc/cpuinfo unter `flags`.
    for f in sse4_2 avx; do
        if ! grep -qw "$f" /proc/cpuinfo 2>/dev/null; then
            FEHLT="$FEHLT $f"
        fi
    done
    if [ -n "$FEHLT" ]; then
        echo "Diese CPU kann nicht, was NGHLS braucht:$FEHLT"
        echo
        # fachlich korrekt. AVX gehoert NICHT zu x86-64-v2

        # (das sind SSE4.2, POPCNT, SSSE3, CMPXCHG16B). NGHLS
        # verlangt x86-64-v2 UND AVX - vor allem wegen OpenSearch.
        echo "  NGHLS verlangt x86-64-v2 PLUS AVX."
        echo "  x86-64-v2 allein sind SSE4.2, POPCNT, SSSE3 und"
        echo "  CMPXCHG16B - AVX kommt extra dazu. In einer"
        echo "  Proxmox-VM mit dem CPU-Typ 'kvm64' fehlt beides."
        echo
        echo "  Auf dem Proxmox-Host:  qm set <vmid> --cpu host"
        echo "  (oder: --cpu x86-64-v2-AES)"
        echo "  Danach die VM neu starten."
        echo
        echo "  Pruefen:  grep -o -w 'sse4_2\|avx' /proc/cpuinfo | sort -u"
        exit 2
    fi
    echo "CPU: x86-64-v2 (sse4_2, avx) vorhanden"
elif [ "$ARCH" = "aarch64" ]; then
    echo "CPU: aarch64 - keine x86-64-v2-Pruefung noetig"
else
    echo "CPU: $ARCH - nicht geprueft (NGHLS ist fuer x86_64 und aarch64 gebaut)"
fi
echo

# --- Docker prüfen ---------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
    # anbieten, nicht nur einen Link zeigen.

    echo "Docker fehlt."
    echo
    if [ -r /etc/os-release ] && grep -qiE "^(ID|ID_LIKE)=.*debian|ubuntu" \
            /etc/os-release 2>/dev/null; then
        echo "  Dieses System ist Debian-basiert. Ich kann Docker jetzt"
        echo "  installieren (get.docker.com, offizielles Skript des Herstellers):"
        echo
        echo "    curl -fsSL https://get.docker.com | sh"
        echo
        echo "  Von Hand, wenn Sie das Skript nicht wollen:"
        echo "    https://docs.docker.com/engine/install/"
        echo
        if [ -t 0 ]; then
            printf "  Jetzt installieren? [j/N] "
            read -r ANTWORT
            case "$ANTWORT" in
                j|J|ja|Ja)
                    # GEMESSEN - get.docker.com als normaler

                    # Benutzer scheitert ohne Rechte. Entweder mit
                    # sudo (und fragen, ob es da ist), oder abbrechen
                    # mit klarer Anweisung.
                    if command -v sudo >/dev/null 2>&1; then
                        if curl -fsSL https://get.docker.com | sudo sh; then
                            echo "  Docker installiert."
                            sudo systemctl enable --now docker 2>/dev/null || true
                            echo "  Hinweis: dieser Benutzer muss in der"
                            echo "  Gruppe 'docker' sein - danach neu"
                            echo "  anmelden (oder: sudo usermod -aG docker"
                            echo "  \$USER)."
                        else
                            echo "  Installation fehlgeschlagen." >&2
                            exit 1
                        fi
                    else
                        echo "  sudo fehlt. Docker laesst sich ohne"
                        echo "  Root-Rechte nicht installieren." >&2
                        echo "  Von Hand als root:" >&2
                        echo "    curl -fsSL https://get.docker.com | sh" >&2
                        exit 1
                    fi
                    ;;
                *)
                    echo "  Abgebrochen. Ohne Docker kein NGHLS."
                    exit 1
                    ;;
            esac
        else
            echo "  (Keine Eingabe moeglich - nicht interaktiv.)"
            exit 1
        fi
    else
        echo "  https://docs.docker.com/engine/install/"
        exit 1
    fi
fi
if ! docker compose version >/dev/null 2>&1; then
    echo "Das Docker-Compose-Plugin fehlt."
    echo "  Debian/Ubuntu: apt install docker-compose-plugin"
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "Docker läuft nicht, oder dieser Benutzer darf es nicht bedienen."
    echo "  systemctl start docker    (oder: sudo usermod -aG docker \$USER)"
    exit 1
fi

# --- B1: Wurde vorher von Hand gestartet? ----------------------------

# Der haeufigste Weg ist `docker compose up` ohne ./install.sh. Dann fehlt
# die .env, und Compose bricht ab (frueher mit `:?`, jetzt nicht mehr).
# Wer diesen Installer danach aufruft, soll wissen, warum es vorher nicht
# ging - und dass es jetzt geht.
if [ ! -f .env ] && docker compose ps --quiet 2>/dev/null | grep -q .; then
    echo "  Es laufen bereits Container, aber keine .env."
    echo "  Sie wurden ohne dieses Skript gestartet. Ich lege die .env an"
    echo "  und starte neu."
    echo
fi

# --- .env anlegen ----------------------------------------------------------
if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    echo "  .env angelegt"
    _SYS_TZ=""
    if [ -r /etc/timezone ]; then
        _SYS_TZ="$(tr -d ' \r\n' < /etc/timezone)"
    fi
    if [ -z "$_SYS_TZ" ] && command -v timedatectl >/dev/null 2>&1; then
        _SYS_TZ="$(timedatectl show -p Timezone --value 2>/dev/null | tr -d ' \r\n')"
    fi
    if [ -z "$_SYS_TZ" ] && [ -L /etc/localtime ]; then
        _SYS_TZ="$(readlink /etc/localtime | sed -n 's#.*/zoneinfo/##p')"
    fi
    if [ -n "$_SYS_TZ" ] && [ "$_SYS_TZ" != "UTC" ] && [ "$_SYS_TZ" != "Etc/UTC" ]; then
        sed -i.bak '/^DISPLAY_TZ=/d' .env
        _env_append "DISPLAY_TZ=$_SYS_TZ"
        echo "  Zeitzone uebernommen: $_SYS_TZ"
    else
        echo "  Zeitzone nicht erkannt oder UTC - DISPLAY_TZ bleibt UTC"
    fi
    unset _SYS_TZ
fi

# --- OpenSearch-Adresse ----------------------------------------------------
if ! grep -qE '^OS_HOST=.+' .env; then
    sed -i.bak '/^OS_HOST=/d' .env
    # Der Scanner laeuft mit network_mode: host. Dort loest kein
    # Docker-Name auf - 127.0.0.1 erreicht den veroeffentlichten Port 9200.
    _env_append 'OS_HOST=127.0.0.1'
    echo "  OS_HOST=127.0.0.1"
fi

# --- Geräte-Token ----------------------------------------------------------
if ! grep -qE '^INGEST_TOKEN=.{16,}' .env; then
    if command -v openssl >/dev/null 2>&1; then
        TOKEN="$(openssl rand -hex 24)"
    else
        TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    sed -i.bak '/^INGEST_TOKEN=/d' .env
    _env_append "INGEST_TOKEN=$TOKEN"
    echo "  Geräte-Token erzeugt"
fi

# --- Interner Verwaltungsschluessel ----------------------------------------
# GEMESSEN - `.117` hatte keinen `INGEST_INTERN`. Die Aufnahme sperrt

# seit -16 alle Verwaltungswege (Freigabe, Version, Token, Auftrag) ohne

# diesen Kopf; "Freigeben" antwortete mit
#     Verwaltung ohne INGEST_INTERN gesperrt
# Auf einer frischen Installation fehlte der Wert ebenfalls. Er wird hier
# erzeugt; ein vorhandener brauchbarer Wert bleibt unangetastet.
if ! grep -qE '^INGEST_INTERN=.{32,}' .env; then
    if command -v openssl >/dev/null 2>&1; then
        INTERN="$(openssl rand -hex 32)"
    else
        INTERN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    sed -i.bak '/^INGEST_INTERN=/d' .env
    _env_append "INGEST_INTERN=$INTERN"
    echo "  Verwaltungsschluessel erzeugt"
fi

# --- Sitzungsgeheimnis -----------------------------------------------------
# GEMESSEN - `install.sh` erzeugte `NGHLS_SESSION_SECRET` nie. In

# `.env` stand der Schluessel LEER, der Ingest bekam ihn nicht, und
# "Code erzeugen" antwortete mit 503:
#     Server ohne Sitzungsgeheimnis - Einmal-Codes aus Sperre
# Damit war der Einmal-Code auf jeder frischen Installation tot.
# GEMESSEN - die Pruefung verlangte nur 16 Zeichen, und `.117`

# stand mit Laenge 0 da. Ein zu kurzer oder leerer Wert ist kein
# Schluessel: der Dienst signiert dann mit einem bei jedem Start neuen
# Wert, und nach jedem Neustart ist jede Sitzung ungueltig.
#
# 32 Byte als Hex = 64 Zeichen. Ein VORHANDENER brauchbarer Wert wird NIE
# angefasst - nur ein fehlender oder zu kurzer ersetzt.
_SITZUNG_JETZT="$(grep -E '^NGHLS_SESSION_SECRET=' .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d ' \r')"
if [ "${#_SITZUNG_JETZT}" -lt 32 ]; then
    if command -v openssl >/dev/null 2>&1; then
        SITZUNGSGEHEIMNIS="$(openssl rand -hex 32)"
    else
        SITZUNGSGEHEIMNIS="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    sed -i.bak '/^NGHLS_SESSION_SECRET=/d' .env
    _env_append "NGHLS_SESSION_SECRET=$SITZUNGSGEHEIMNIS"
    if [ -n "$_SITZUNG_JETZT" ]; then
        echo "  Sitzungsgeheimnis erneuert (war zu kurz: ${#_SITZUNG_JETZT} Zeichen)"
    else
        echo "  Sitzungsgeheimnis erzeugt (64 Zeichen, Sitzungen ueberleben Neustart)"
    fi
else
    echo "  Sitzungsgeheimnis vorhanden (unveraendert gelassen)"
fi
unset _SITZUNG_JETZT

# --- Laufzeitordner --------------------------------------------------------
# Docker legt fehlende Bind-Mounts als root an. Damit die Oberfläche später
# schreiben darf, legen wir sie vorher an.
mkdir -p data config
# Der Ingest bindet data/eigene-regeln.yaml als einzelne Datei ein. Ohne
# Datei legt Docker einen Ordner an; deshalb hier eine gueltige leere Liste.
if [ -d data/eigene-regeln.yaml ]; then rmdir data/eigene-regeln.yaml 2>/dev/null || true; fi
if [ ! -f data/eigene-regeln.yaml ]; then printf '[]\n' > data/eigene-regeln.yaml; fi
# Lokale Netznamen fuer firewall_out_blocked. Fehlt die Datei, bleibt die
# Regel absichtlich aus - hier nur der klare Hinweis.
if [ ! -f data/netznamen.yaml ]; then
    echo "Hinweis: data/netznamen.yaml fehlt - firewall_out_blocked wird nicht ausgewertet."
    echo "         Beispiel: README, Abschnitt Netznamen."
fi
chmod 750 data config

# --- Bauen und starten -----------------------------------------------------
echo
echo "Baue und starte (erster Lauf: 10 bis 15 Minuten)"
# GEMESSEN - mit `set -e` beendet ein fehlgeschlagenes

# `docker compose up` das Skript SOFORT. Die naechste Zeile
# (`START_RC=$?`) wurde nie erreicht, und die Fehlerbehandlung
# darunter war toter Code: der Nutzer sah nur "Skript endet mit 1".
# In `if ... then` faengt die Shell den Status ab, statt zu sterben.
if docker compose up -d --build; then
    START_RC=0
else
    START_RC=$?
fi

# --- : ein Dienst, der nicht laeuft, nennt seinen Grund --------------

# GEMESSEN: "unhealthy" sagt nichts. Der Grund steht im Log des Dienstes,
# oft in der ersten Zeile (fehlender Port, Rechte, CPU-Befehl). Also
# nachsehen und die Zeile zeigen, statt den Nutzer mit dem Healthcheck
# allein zu lassen.
if [ "$START_RC" -ne 0 ]; then
    echo
    echo "!! 'docker compose up' endete mit $START_RC." >&2
fi

sleep 5
KAPUTT=""
for c in $(docker compose ps --format '{{.Name}} {{.State}}' 2>/dev/null \
        | awk '$2 != "running" {print $1}'); do
    KAPUTT="$KAPUTT $c"
done
if [ -n "$KAPUTT" ]; then
    echo
    echo "!! Diese Dienste laufen nicht:$KAPUTT"
    echo
    for c in $KAPUTT; do
        echo "   --- $c (letzte Zeilen) ---"
        docker compose logs --no-color --tail=12 "$c" 2>&1 \
            | sed 's/^/   /' | tail -12
        # Exit-Code und OOM nennen den Grund oft praeziser als das Log.
        EC="$(docker inspect -f '{{.State.ExitCode}} OOM={{.State.OOMKilled}}' \
                "$c" 2>/dev/null)"
        [ -n "$EC" ] && echo "   ExitCode/OOM: $EC"
        echo
    done
    echo "   Ohne alle Dienste ist der Verbund unvollstaendig."
    echo "   Nach dem Beheben:  docker compose up -d"
    exit 3
fi

# --- : Auftragsabholer einrichten -------------------------------------

# Ohne ihn bleibt der Knopf 'Update einspielen" auf 'wartet auf den Host"
# stehen: die Unit liegt im Repo, wird aber von niemandem installiert.
echo
echo "Richte den Auftragsabholer ein - für \"Update einspielen\""
ABHOLER_OK=0
# kein root, kein sudo. Der Abholer ist ein Benutzerdienst.

if bash werkzeuge/einrichten.sh; then ABHOLER_OK=1; fi

if [ "$ABHOLER_OK" != "1" ]; then
    echo
    echo "!! Der Update-Knopf funktioniert erst nach:"
    echo "     ./werkzeuge/einrichten.sh"
    echo "   Ohne ihn bleibt \"Update einspielen\" auf \"wartet auf den Host\" stehen."
fi

# --- Warten, bis die Oberfläche antwortet ----------------------------------
echo
printf "Warte auf die Oberfläche"
for _ in $(seq 1 90); do
    # /health, nicht /healthz - die Wache gibt auf /healthz 401.

    if curl -fsS "http://127.0.0.1:8080/health" >/dev/null 2>&1; then
        echo
        echo
        echo "Fertig."
        echo
        echo "  Oberfläche:  http://<IP-dieses-Rechners>:8080"
        echo "  Erster Start: dort ein Passwort setzen (/setup)"
        echo
        echo "  Geräte-Token steht in .env (INGEST_TOKEN)."

        # Punkt 5: Selbsttest statt stillem Erfolg. Auftrag schreiben,

        # 70 s warten, nachsehen ob der Abholer ihn geholt hat.
        echo
        printf "Selbsttest Update-Knopf"
        if [ "$ABHOLER_OK" != "1" ]; then
            echo
            echo "  Update-Knopf: nicht bereit - der Abholer fehlt."
            echo "     ./werkzeuge/einrichten.sh"
            exit 2
        fi

        # Der Selbsttest kann VOR der Einrichtung nicht gelingen -

        # die Oberflaeche nimmt ohne Passwort keine Auftraege an. Statt 70
        # Sekunden auf ein bekanntes Ergebnis zu warten und es danach zu
        # erklaeren: einmal nachsehen und den Test dorthin verschieben, wo
        # er hingehoert (Systemseite nach dem Login).
        if curl -sS -o /dev/null -w '%{http_code}' \
                "http://127.0.0.1:8080/setup" 2>/dev/null | grep -qE '^(200|302)$'; then
            echo
            echo "  Update-Knopf: wird nach dem Setzen des Passworts geprueft."
            echo "     Oberflaeche oeffnen, Passwort setzen, dann 'Update"
            echo "     einspielen' druecken."
            echo "     Zustand: systemctl --user status de.nghls.auftrag.timer"
            exit 0
        fi

        KENNUNG="selbsttest-$(date +%s)"
        JETZT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        AUFTRAG_OK=0

        # GEMESSEN - `|| true` verschluckte das Anlegen. Scheiterte

        # das Schreiben, wartete das Skript trotzdem 70 Sekunden auf
        # einen Auftrag, den es nie gab - und meldete am Ende einen
        # Fehler, der wie ein Abholer-Problem aussah.
        # Jetzt: Fehlschlag sofort melden, exit 3, nicht warten.
        if ! curl -fsS -X POST "http://127.0.0.1:9200/ndr-system/_doc?refresh=true" \
             -H "Content-Type: application/json" \
             -d "{\"art\":\"host_auftrag\",\"was\":\"selbsttest\",\"lauf\":\"$KENNUNG\",\"erledigt\":false,\"zeit\":\"$JETZT\"}" \
             >/dev/null 2>&1; then
            echo
            echo "  Selbsttest: Auftrag konnte nicht angelegt werden." >&2
            echo "  OpenSearch auf 127.0.0.1:9200 antwortet nicht." >&2
            exit 3
        fi

        # GEMESSEN - der erste Versuch traf eine Oberflaeche, die

        # noch nicht eingerichtet war (/setup nicht durchlaufen, API
        # antwortet 400). Der Abholer lief 90 s spaeter erfolgreich, ohne
        # dass jemand etwas getan hatte - und der Installer meldete die
        # letzte Zeile der Installation rot.
        #
        # Frist statt einmaligem Versuch. Und: 400/401 an dieser Stelle
        # heisst "noch nicht eingerichtet", nicht "kaputt".
        #
        # GEMESSEN - der Abholer meldet Fehler nur, wenn er sie

        # sieht. Ein leerer `ANTWORT` (curl scheiterte) ist NICHT dasselbe
        # wie "nicht geholt".
        FRIST=60
        ANTWORT_LEER=0
        for _ in $(seq 1 "$FRIST"); do
            ANTWORT="$(curl -sS -X POST "http://127.0.0.1:9200/ndr-system/_search?size=20" \
                -H "Content-Type: application/json" \
                -d "{\"query\":{\"bool\":{\"must\":[{\"term\":{\"art\":\"host_auftrag\"}},{\"term\":{\"erledigt\":true}},{\"term\":{\"was\":\"selbsttest\"}},{\"term\":{\"lauf\":\"$KENNUNG\"}}]}},\"sort\":[{\"zeit\":\"desc\"}]}" \
                2>/dev/null || true)"
            if [ -z "$ANTWORT" ]; then
                ANTWORT_LEER=$((ANTWORT_LEER + 1))
            fi
            case "$ANTWORT" in
                *'"erledigt":true'*) AUFTRAG_OK=1; break ;;
            esac
            printf '.'
            sleep 1
        done

        echo
        if [ "$AUFTRAG_OK" = "1" ]; then
            echo "  Update-Knopf: bereit"
            exit 0
        fi

        # unterscheiden, WARUM nicht.

        # Ist /setup noch offen (Oberflaeche antwortet 200 ohne Anmeldung,
        # oder 400/401 auf die API), dann ist das der Normalzustand direkt
        # nach der Installation - kein Fehler.
        SETUP_OFFEN=0
        if curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:8080/setup" 2>/dev/null | grep -qE '^(200|302)$'; then
            SETUP_OFFEN=1
        fi

        if [ "$SETUP_OFFEN" = "1" ]; then
            echo "  Update-Knopf: wartet auf die Einrichtung."
            echo "     Das ist normal: erst ein Passwort unter /setup setzen,"
            echo "     danach holt der Abholer den Auftrag beim naechsten Takt."
            echo "     Pruefen: systemctl --user status de.nghls.auftrag.timer"
            exit 0
        fi

        if [ "$ANTWORT_LEER" -ge "$FRIST" ]; then
            echo "  Update-Knopf: nicht prüfbar - die Auftragsablage antwortet nicht."
            echo "     docker compose ps ndr-ingest"
            echo "     curl -sS -o /dev/null -w '%%{http_code}\n' http://127.0.0.1:9200/"
            exit 2
        fi

        echo "  Update-Knopf: nicht bereit - der Auftrag wurde nicht abgeholt."
        echo "     systemctl --user status de.nghls.auftrag.timer"
        echo "     ./werkzeuge/einrichten.sh"
        exit 2
    fi
    printf '.'
    sleep 5
done

echo
echo "Die Oberfläche antwortet noch nicht."
echo "  docker compose ps          - was läuft?"
echo "  docker compose logs ndr-ui - was sagt sie?"
if [ "$ABHOLER_OK" != "1" ]; then
    echo
    echo "!! Ausserdem fehlt der Auftragsabholer:"
    echo "./werkzeuge/einrichten.sh" # ohne root

fi
exit 1
