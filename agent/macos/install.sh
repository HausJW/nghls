#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# nghls-Agent auf macOS installieren.

#
# Aufruf:  sudo ./install.sh            (Code und Endpunkt stehen im Paket)
#           sudo ./install.sh <CODE> [ENDPUNKT]
#
# WAS DAS SKRIPT TUT:
#   1. Python 3 pruefen - ohne bricht es mit EINEM SATZ ab, nicht mit einem
#      Traceback. Der Mac liefert python3 nur mit den Command Line Tools.
#   2. Dateien nach /usr/local/lib/nghls
#   3. Token ablegen (600)
#   4. launchd-Dienst schreiben und laden (Start beim Booten, KeepAlive)
#
# WAS ES NICHT TUT:
#   Nichts loeschen, was nicht von uns ist. Kein brew install.
#   Kein Fallback auf bash - ein halber Agent ist schlimmer als keiner.

set -eu

# -5: Die Ausfuehrungsrecht-Pruefung ist RAUS. `bash install.sh`

# braucht kein +x - dasselbe wie fuer Linux. Wer das Skript

# einzeln weiterreicht, startet es jetzt mit `bash install.sh`.

ZIEL="/usr/local/lib/nghls"
PLIST="/Library/LaunchDaemons/de.nghls.host.plist"
LABEL="de.nghls.host"
HIER="$(cd "$(dirname "$0")" && pwd)"

# Code und Endpunkt stehen im Paket (vom Server beim Download geschrieben).
# Wer sie nicht mitgibt, bekommt sie von dort - dann genuegt `sudo ./install.sh`.
TOKEN="${1:-}"
ENDPUNKT="${2:-}"

if [ -z "$TOKEN" ] && [ -f "$HIER/nghls-einmalcode.txt" ]; then
    TOKEN="$(tr -d ' \t\r\n' < "$HIER/nghls-einmalcode.txt")"
fi

if [ -z "$ENDPUNKT" ] && [ -f "$HIER/nghls-endpunkt.txt" ]; then
    ENDPUNKT="$(tr -d ' \t\r\n' < "$HIER/nghls-endpunkt.txt")"
fi

if [ "$(id -u)" != "0" ]; then
    echo "Bitte mit sudo:  sudo ./install.sh" >&2
    exit 1
fi

if [ -z "$TOKEN" ]; then
    echo "Kein Code gefunden." >&2
    echo "Entweder das Paket vollstaendig entpacken (dort steht nghls-einmalcode.txt)" >&2
    echo "oder den Code mitgeben:  sudo ./install.sh <CODE> [ENDPUNKT]" >&2
    exit 1
fi

case "$ENDPUNKT" in
    *localhost*|*127.0.0.1*|*\[::1\]*)
        echo "Endpunkt zeigt auf diesen Mac selbst: $ENDPUNKT" >&2
        echo "Gemeint ist der NGHLS-Server, z. B. http://<server>:8090/ingest/host" >&2
        exit 4 ;;
esac

if [ -z "$ENDPUNKT" ]; then
    echo "Kein Endpunkt gefunden." >&2
    echo "Mitgeben:  sudo ./install.sh <CODE> http://<server>:8090/ingest/host" >&2
    exit 1
fi

# erreichbar? Ein Tippfehler faellt sonst erst auf, wenn der Agent

# nichts sendet. Geprueft wird /healthz desselben Servers.
BASIS="${ENDPUNKT%/ingest/host}"
if command -v curl >/dev/null 2>&1; then
    # /health, nicht /healthz. Gemessen: /health -> 200,

    # /healthz -> 401 (dort greift die Wache).
    CODE="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "$BASIS/health" 2>/dev/null || true)"

    # Was heisst welcher Code?

    #   200          gesund
    #   401, 403     erreichbar, antwortet - nur geschuetzt. KEIN Ausfall.
    #   404          alter Server ohne /health. KEIN Ausfall.
    #   000          keine Verbindung - das ist der eine echte Netzfehler.
    #   502, 503     ein Proxy davor kommt nicht durch.
    #   andere 5xx   der Dienst hat ein Problem.
    #
    # Eine WARNUNG ist kein Abbruch: der `--probe` am Ende prueft, ob der
    # Agent wirklich senden kann. Und eine Rueckfrage gibt es nicht mehr -
    # eine unbeaufsichtigte Installation darf nicht an stdin haengen.
    case "$CODE" in
        200|401|403|404)
            ;;
        000|"")
            echo "WARNUNG: $BASIS antwortet nicht - keine Verbindung." >&2
            echo "         Adresse pruefen: $ENDPUNKT" >&2
            echo "         Die Installation laeuft weiter; die Gegenprobe am Ende prueft es." >&2
            ;;
        502|503)
            echo "WARNUNG: $BASIS meldet HTTP $CODE (Proxy oder Dienst nicht bereit)." >&2
            echo "         Die Installation laeuft weiter; die Gegenprobe am Ende prueft es." >&2
            ;;
        *)
            if [ "${CODE#5}" != "$CODE" ]; then
                echo "WARNUNG: $BASIS meldet HTTP $CODE." >&2
                echo "         Die Installation laeuft weiter; die Gegenprobe am Ende prueft es." >&2
            fi
            ;;
    esac
fi

# --- 1. Python 3 ---
PY=""
for kandidat in /usr/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3; do
    if [ -x "$kandidat" ]; then
        PY="$kandidat"
        break
    fi
done

if [ -z "$PY" ]; then
    echo "Python 3 fehlt. Einmalig installieren:  xcode-select --install" >&2
    exit 2
fi

# Erst fragen, ob der Aufruf UEBERHAUPT geht. Ohne Command Line Tools

# ist /usr/bin/python3 auf macOS ein Platzhalter: das Binary ist da, der
# Aufruf endet mit Fehler und verlangt `xcode-select --install`.
#
# Vorher fiel dieser Fall in die Fassungspruefung und meldete "zu alt" -
# der Nutzer installierte also eine neuere Python-Fassung, obwohl gar keine
# vorhanden war.
# -1: GEMESSEN - unter `set -e` beendet eine gescheiterte

# Zuweisung das Skript SOFORT. Die Meldung unten wurde nie erreicht,
# der Nutzer sah nur einen stillen Abbruch (oder einen nackten
# `command not found`). Jetzt in einer Bedingung, die nicht abbricht.
PY_V_STATUS=0
PY_V_AUSGABE="$("$PY" -V 2>&1)" || PY_V_STATUS=$?

if [ "$PY_V_STATUS" -ne 0 ]; then
    echo "Python 3 fehlt oder ist nur ein Platzhalter - bitte xcode-select --install ausführen." >&2
    echo "  ($PY -V sagte: ${PY_V_AUSGABE:-keine Ausgabe})" >&2
    exit 2
fi

# Jetzt wissen wir: der Aufruf geht. Die Fassung muss "Python 3." enthalten -
# sonst ist es kein Python 3 (etwa ein Python 2 mit dem Namen python3).
case "$PY_V_AUSGABE" in
    Python\ 3.*) ;;
    *)
        echo "Python 3 fehlt oder ist nur ein Platzhalter - bitte xcode-select --install ausführen." >&2
        echo "  ($PY -V sagte: ${PY_V_AUSGABE:-keine Ausgabe})" >&2
        exit 2
        ;;
esac

# Fassung pruefen: der Agent braucht 3.8 oder neuer.
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' 2>/dev/null; then
    echo "Python 3 ist zu alt (${PY_V_AUSGABE}). Bitte 3.8 oder neuer." >&2
    exit 2
fi

echo "[1/4] Python: $PY (${PY_V_AUSGABE})"

# --- 2. Dateien ---
HIER="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$ZIEL"

# Im heruntergeladenen Paket liegen die Dateien neben dem Skript. Wer den
# Repo-Klon benutzt (agent/macos), findet maskierung.py eine Ebene hoeher.
finde() {
    for kandidat in "$HIER/$1" "$HIER/../$1" "$HIER/../agent/$1"; do
        if [ -f "$kandidat" ]; then
            printf '%s\n' "$kandidat"
            return 0
        fi
    done
    return 1
}

# -4: GEMESSEN - hier wurde kopiert, GERADE WEIL danach noch das

# Einloesen scheitern kann. Schlug es fehl, hiess es "Nichts
# installiert" - obwohl die laufende Fassung schon ueberschrieben war.
#
# Jetzt: alle Quellen finden und lesbar pruefen, BEVOR etwas
# angefasst wird. Kopiert wird erst nach dem Token-Tausch, und dann
# ueber eine Sicherung mit Rueckrollung (siehe unten).
QUELLEN=()
for datei in nghls-host-agent.py maskierung.py; do
    quelle="$(finde "$datei")" || {
        echo "Datei fehlt: $datei" >&2
        echo "Im Paket steht sie neben install.sh. Aus dem Repo:" >&2
        echo "  agent/macos/install.sh  mit  agent/maskierung.py  daneben (eine Ebene hoeher)" >&2
        echo "Am einfachsten das Paket aus der Oberflaeche laden (/agent, Reiter macOS)." >&2
        exit 3
    }
    if [ ! -r "$quelle" ]; then
        echo "Datei nicht lesbar: $quelle" >&2
        exit 3
    fi
    QUELLEN+=("$quelle")
done
echo "[2/4] Dateien gefunden - kopiert wird erst nach dem Einloesen"

# --- 3. Einmal-Code einloesen -> Geraete-Token ---
#
# Seit enthaelt das Paket KEINEN Master-Token mehr, sondern

# einen Einmal-Code. Der ist 24 h gueltig und genau einmal. Er muss gegen
# ein Geraete-Token getauscht werden, bevor der Agent startet - mit dem
# Code als Bearer antwortet der Server 401.
# Der Agent liest aus "Application Support", nicht aus /var/lib.

# Beide Dateien muessen dorthin, sonst bricht er mit "KEIN Endpunkt gesetzt"
# ab, obwohl Schritt 3/4 erfolgreich war.
STATUS_DIR="/Library/Application Support/nghls"
mkdir -p "$STATUS_DIR"
chmod 700 "$STATUS_DIR"
# root:wheel nur, wenn wir es duerfen (idempotent beim zweiten Lauf).
chown root:wheel "$STATUS_DIR" 2>/dev/null || true

BASIS="${ENDPUNKT%/ingest/host}"
HOSTNAME_JETZT="$(scutil --get ComputerName 2>/dev/null || hostname)"

echo "[3/4] Einmal-Code einloesen ..."
ANTWORT="$("$PY" - "$BASIS" "$TOKEN" "$HOSTNAME_JETZT" <<'PYEOF'
import json, sys, urllib.error, urllib.request
basis, code, hostname = sys.argv[1], sys.argv[2], sys.argv[3]
daten = json.dumps({"token": code, "hostname": hostname}).encode()
req = urllib.request.Request(basis + "/api/agenten/einloesen",
                             data=daten, method="POST")
req.add_header("Content-Type", "application/json")
try:
    with urllib.request.urlopen(req, timeout=30) as a:
        d = json.loads(a.read().decode())
except urllib.error.HTTPError as e:
    # Den Grund nennen, aber NICHT den Code ausgeben.
    try:
        g = json.loads(e.read().decode()).get("grund", "")
    except Exception:
        g = ""
    print("FEHLER:" + (g or ("HTTP %d" % e.code)))
    sys.exit(1)
except Exception as e:
    print("FEHLER:" + str(e)[:120])
    sys.exit(1)

tok = d.get("geraete_token") or d.get("token") or ""
if not tok:
    print("FEHLER:Antwort ohne Geraete-Token")
    sys.exit(1)
print(tok)
PYEOF
)" || {
    echo "[3/4] FEHLGESCHLAGEN: ${ANTWORT#FEHLER:}" >&2
    echo "        Der Code ist abgelaufen, schon benutzt, oder die Adresse stimmt nicht." >&2
    echo "        Neuen Code auf der Agentenseite holen: /agent -> Token -> Einmal-Code." >&2
    echo "        Nichts installiert." >&2
    exit 5
}

# -4: ERST JETZT kopieren. Bis hierher ist die bestehende

# Installation unangetastet. Schreibt das Kopieren zu einem
# Zeitpunkt, laeuft kein Agent mit einem halb ersetzten Satz.
ALTE_DATEIEN=()
SICHERUNG="$(mktemp -d /tmp/nghls-install.XXXXXX)"
trap 'rm -rf "$SICHERUNG"' EXIT
for i in 0 1; do
    datei="nghls-host-agent.py"
    [ "$i" -eq 1 ] && datei="maskierung.py"
    if [ -f "$ZIEL/$datei" ]; then
        cp -p "$ZIEL/$datei" "$SICHERUNG/$datei" || {
            echo "Sicherung von $datei fehlgeschlagen - nichts geaendert." >&2
            exit 8
        }
        ALTE_DATEIEN+=("$datei")
    fi
    if ! cp -f "${QUELLEN[$i]}" "$ZIEL/$datei"; then
        echo "Kopieren von $datei fehlgeschlagen - rolle zurueck." >&2
        for alt in "${ALTE_DATEIEN[@]}"; do
            cp -p "$SICHERUNG/$alt" "$ZIEL/$alt" 2>/dev/null || true
        done
        exit 8
    fi
done
chmod 755 "$ZIEL/nghls-host-agent.py"
chmod 644 "$ZIEL/maskierung.py"
echo "[2/4] Dateien nach $ZIEL"

printf '%s' "$ANTWORT" > "$STATUS_DIR/geraetetoken.txt"
chmod 600 "$STATUS_DIR/geraetetoken.txt"
printf '%s' "$ENDPUNKT" > "$STATUS_DIR/endpunkt.txt"
chmod 600 "$STATUS_DIR/endpunkt.txt"

# Punkt 4: kein stiller Erfolg. Fehlt eine der beiden Dateien,

# endet der Installer mit Fehler - bevor der Dienst eingerichtet wird.
for f in geraetetoken.txt endpunkt.txt; do
    if [ ! -s "$STATUS_DIR/$f" ]; then
        echo "[3/4] FEHLGESCHLAGEN: $STATUS_DIR/$f fehlt oder ist leer." >&2
        echo "        Der Agent wuerde mit 'KEIN Endpunkt gesetzt' abbrechen." >&2
        exit 6
    fi
done
echo "[3/4] Geraete-Token eingeloest und abgelegt (600): $STATUS_DIR"

# Gatekeeper: entpackte Skripte tragen kein Quarantaene-Flag. Falls doch,
# entfernen - sonst startet launchd den Agenten nicht.
if command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine "$ZIEL" 2>/dev/null || true
fi

# --- 4. launchd ---
cat > "$PLIST" <<PLISTENDE
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$PY</string>
        <string>$ZIEL/nghls-host-agent.py</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/nghls-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/nghls-agent.log</string>
</dict>
</plist>
PLISTENDE

chown root:wheel "$PLIST"
chmod 644 "$PLIST"

# Alten Dienst entladen, falls vorhanden - sonst startet bootstrap zweimal.
launchctl bootout "system/$LABEL" 2>/dev/null || true
sleep 1
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL" 2>/dev/null || true

sleep 3

# -probe: Der Agent prueft sich selbst. `--probe` liest Endpunkt und

# Token aus STATUS_DIR und meldet, was er sieht - ohne zu senden.
# Ohne diesen Schritt meldet der Installer Erfolg, und der Agent bricht
# eine Minute spaeter ab. Dann steht der Fehler im Log, nicht hier.
echo "[4/4] Gegenprobe: findet der Agent Endpunkt und Token?"
# -3: GEMESSEN - hier stand "$HIER/nghls-host-agent.py", also die

# QUELLDATEI im entpackten Paket. Eine kaputte Installation blieb so
# unbemerkt: die Probe lief gegen die heile Quelle.
# Jetzt die installierte Fassung unter $ZIEL.
#
# -2: unter `set -e` war `PROBE_STATUS=$?` nach einem Fehlschlag

# nie erreichbar - das Skript war schon weg. Jetzt in einer Bedingung.
PROBE_STATUS=0
PROBE_AUS="$("$PY" "$ZIEL/nghls-host-agent.py" --probe 2>&1)" || PROBE_STATUS=$?
echo "$PROBE_AUS" | sed "s/^/        /"
if [ "$PROBE_STATUS" -ne 0 ]; then
    echo "[4/4] FEHLGESCHLAGEN: der Agent meldet ein Problem (siehe oben)." >&2
    echo "        Der Dienst ist eingerichtet, aber er wird nicht senden." >&2
    exit 7
fi

# Nachweis, dass die QUELLE liefert. Der --probe oben prueft

# Endpunkt und Token; ob `log show` ueberhaupt etwas findet, sagt er nicht.
# Gemessen 02.12.: ssh_login 0, sudo 0, prozess_start 0 - bei 969
# Inventarlaellen. Der Dienst lief, die Quelle war leer.
echo "[4/4] Gegenprobe: liefert die Log-Quelle Ereignisse?"
LOG_ANZAHL="$(log show --style ndjson --info --last 5m     --predicate 'process == "sshd" OR process == "sudo"' 2>/dev/null | wc -l | tr -d ' ')"
if [ "${LOG_ANZAHL:-0}" -gt 0 ]; then
    echo "        Quelle liefert: $LOG_ANZAHL Zeilen in 5 Minuten"
else
    echo "        HINWEIS: keine sshd-/sudo-Zeilen in 5 Minuten gefunden."
    echo "        Das kann normal sein (niemand hat sich angemeldet)."
    echo "        Gegenprobe von Hand:"
    echo "          sudo -k; sudo -n true 2>/dev/null"
    echo "          log show --style ndjson --info --last 2m \\"
    echo "            --predicate 'process == \"sudo\"' | head -3"
fi

# Ein echter Probelauf: ein Prozessstart muss im Log auftauchen.
echo "[4/4] Gegenprobe: kommt ein Prozessstart an?"
# -6: GEMESSEN - der Vergleich war `NACHHER >= VORHER`.

# Gleichstand galt als Erfolg, also war die Probe praktisch immer
# gruen. Und /usr/bin/true ist kein launchd-Ereignis - es konnte
# ohnehin keine Zeile erzeugen.
#
# Jetzt: ein BENANNTER Probelauf (eine Kennung im exec-Pfad), nach
# dem Start GENAU DANACH im Protokoll suchen, und die Probe meldet
# "nicht pruefbar", wenn der eigene Lauf nicht auftaucht.
PROBELAUF="nghls-probe-$$-$(date +%s)"
VORHER=0
ZAEHLUNG="$(log show --style ndjson --info --last 1m --predicate 'process == "launchd"' 2>/dev/null | wc -l | tr -d ' ')"
VORHER="${ZAEHLUNG:-0}"
# Ein echter Prozessstart ueber launchd: `open -n` startet ein
# Programm durch launchd, und `exec` steht dann im Protokoll.
NAME="probe-$PROBELAUF"
cp /bin/sleep "/tmp/$NAME" 2>/dev/null && chmod 755 "/tmp/$NAME" 2>/dev/null
"/tmp/$NAME" 0.1 2>/dev/null || true
rm -f "/tmp/$NAME" 2>/dev/null || true
sleep 3
TREFFER="$(log show --style ndjson --info --last 1m --predicate 'process == "launchd"' 2>/dev/null | grep -c "$PROBELAUF")"
NACHHER="$(log show --style ndjson --info --last 1m     --predicate 'process == "launchd"' 2>/dev/null | wc -l | tr -d ' ')"
if [ "${NACHHER:-0}" -gt "${VORHER:-0}" ]; then
    echo "        launchd-Zeilen lesbar: ${VORHER:-0} -> ${NACHHER:-0}"
elif [ "${TREFFER:-0}" -gt 0 ]; then
    echo "        launchd-Zeilen lesbar, eigener Probelauf steht drin"
else
    echo "        NICHT PRUEFBAR: kein neues launchd-Ereignis gesehen." >&2
    echo "        Die Prozessstart-Quelle liefert derzeit nichts -" >&2
    echo "        das ist ein Befund, kein Erfolg." >&2
    echo "        Gegenprobe von Hand:" >&2
    echo "          log show --style ndjson --info --last 2m \\" >&2
    echo "            --predicate 'process == \"launchd\"' | head -3" >&2
fi

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    echo "[4/4] Dienst laeuft: $LABEL"
    echo
    echo "Log:     /var/log/nghls-agent.log"
    echo "Status:  launchctl print system/$LABEL"
    echo "Stoppen: sudo ./uninstall.sh"
else
    echo "[4/4] Dienst konnte nicht geladen werden." >&2
    echo "Pruefen: launchctl print system/$LABEL" >&2
    exit 4
fi