#!/bin/sh
# nghls Host-Agent - Linux-Installation
#
# Aufruf (auf dem Zielrechner) - ein Befehl, kein Browser:
#   curl -fsSL "http://<server>:8090/agent/install.sh?key=<INSTALL_KEY>" | sudo bash
#
# INSTALL_KEY steht in der .env des Servers. Er darf nur Pakete laden -
# nicht Ereignisse einreichen. Der Schluessel steht danach in der
# Shell-Historie; auf einem frischen Rechner ist das vertretbar.
#
# Alternativ mit einem Einmal-Code aus der Oberflaeche:
#   curl -fsSL http://<server>:8090/agent/install.sh | sudo bash -s -- <CODE>
#
# Der Einmal-Code kommt von der Agentenseite (/agent -> Token -> Einmal-Code)
# und gilt 15 Minuten. Ohne ihn gibt es kein Paket: der Download verlangt
# seit einen Nachweis, und ein frischer Rechner hat keine Sitzung.

#
# Der Code steht danach in der Prozessliste (das ist bei `bash -s -- CODE`
# unvermeidlich) und in der Shell-Historie. Nach der Installation loeschen.
#
# Das Skript holt das Agent-Paket vom angegebenen Server, legt es nach
# /opt/nghls, schreibt die Konfiguration nach /etc/nghls-ingest-env (0600)
# und richtet den systemd-Dienst ein. Es ist wiederholbar: ein zweiter Lauf
# ersetzt die Dateien und startet den Dienst neu.

set -eu

SERVER="__SERVER__"
# Zwei Wege.

#   KEY  kommt aus der URL (?key=…) - der Server setzt ihn ins Skript,
#        wenn er beim Abruf dabei war. Siehe _install_skript().
#   CODE kommt als $1 (`bash -s -- <CODE>`).
KEY="__INSTALL_KEY__"
# der Platzhalter ist kein Schluessel. Wird er nicht ersetzt

# (Abruf ohne ?key=), muss der Einmal-Code greifen - sonst geht
# "key=__INSTALL_KEY__" an den Download und der antwortet 401.
if [ "$KEY" = "__INSTALL_KEY__" ]; then
    KEY=""
fi
CODE="${1:-}"
# Deinstallation. Steht als eigenes Wort im Aufruf, damit niemand

# versehentlich mit einem Code "installiert", der wie ein Schalter aussieht.
if [ "$CODE" = "--entfernen" ] || [ "$CODE" = "entfernen" ]; then
    ENTFERNEN=1
else
    ENTFERNEN=0
fi
ZIEL="/opt/nghls"
ENVDATEI="/etc/nghls-ingest-env"
DIENST="nghls-host-agent"

if [ "$(id -u)" != "0" ]; then
    echo "FEHLER: bitte als root ausfuehren (sudo)."
    exit 1
fi

# ---------------------------------------------------------------- 

# Deinstallation: Dienst stoppen, Unit weg, Programm weg, Konfiguration
# weg, Token weg, Zustand weg. Mit Bestaetigung und mit Nachpruefung -
# ein "entfernt" ohne Nachsehen ist kein Entfernen.
if [ "$ENTFERNEN" = "1" ]; then
    echo "NGHLS - Deinstallation"
    echo
    echo "Entfernt werden:"
    echo "  Dienst        $DIENST"
    echo "  Unit          /etc/systemd/system/$DIENST.service"
    echo "  Programm      $ZIEL"
    echo "  Konfiguration $ENVDATEI"
    echo "  Token         /etc/nghls-geraetetoken"
    echo "  Zustand       /var/lib/nghls-host-agent und /var/lib/ndr-host-agent"
    echo
    if [ -t 0 ]; then
        printf "Wirklich entfernen? [j/N] "
        read -r ANTWORT
        case "$ANTWORT" in
            j|J|ja|Ja) ;;
            *) echo "Abgebrochen. Nichts geaendert."; exit 0 ;;
        esac
    else
        # Ohne Terminal keine Rueckfrage - aber auch keine stille Loeschung.
        echo "FEHLER: keine Rueckfrage moeglich (kein Terminal)."
        echo "  Aufruf von Hand:  sudo ./install.sh --entfernen"
        exit 1
    fi
    echo

    # 1) Dienst anhalten und abmelden
    echo "   1/5 Dienst anhalten"
    systemctl stop "$DIENST" 2>/dev/null || true
    systemctl disable "$DIENST" 2>/dev/null || true

    # 2) Unit entfernen
    echo "   2/5 Unit entfernen"
    rm -f "/etc/systemd/system/$DIENST.service"
    systemctl daemon-reload 2>/dev/null || true

    # 3) Programm entfernen
    echo "   3/5 Programm entfernen"
    rm -rf "$ZIEL"

    # 4) Konfiguration und Token entfernen
    echo "   4/5 Konfiguration und Token entfernen"
    rm -f "$ENVDATEI" /etc/nghls-geraetetoken

    # 5) Zustand entfernen
    echo "   5/5 Zustand entfernen"
    rm -rf /var/lib/nghls-host-agent /var/lib/ndr-host-agent

    # NACHPRUEFUNG. Ein "entfernt" ohne Nachsehen ist kein Entfernen.
    echo
    echo "Pruefe:"
    REST=0
    for p in "/etc/systemd/system/$DIENST.service" "$ZIEL" "$ENVDATEI"              /etc/nghls-geraetetoken /var/lib/nghls-host-agent              /var/lib/ndr-host-agent; do
        if [ -e "$p" ]; then
            echo "   NOCH DA: $p"
            REST=1
        fi
    done
    # GEMESSEN im Test - `systemctl is-active` auf einem System

    # OHNE systemd gibt "inactive", das ist hier richtig. Steht aber kein
    # systemctl zur Verfuegung (Container, anderes Init), kann die Frage
    # nicht beantwortet werden und darf auch nicht als Fehler zaehlen.
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$DIENST" 2>/dev/null; then
            echo "   NOCH AKTIV: der Dienst laeuft"
            REST=1
        fi
    else
        echo "   (systemctl fehlt - Dienst-Status nicht pruefbar)"
    fi
    if [ "$REST" = "1" ]; then
        echo
        echo "Nicht alles entfernt. Die genannten Pfade von Hand pruefen."
        exit 2
    fi
    echo "   alles weg"
    echo
    echo "Fertig. Der Rechner ist aus dem Bestand genommen, sobald der"
    echo "Dienst ihn als abwesend fuehrt (letztes Lebenszeichen bleibt)."
    exit 0
fi
for b in python3 curl systemctl; do
    if ! command -v "$b" >/dev/null 2>&1; then
        echo "FEHLER: $b fehlt auf diesem System."
        exit 1
    fi
done

# ohne Schluessel und ohne Code braucht es gar nicht erst zu

# laden. Der Download antwortet sonst mit 401, und "HTTP 401" sagt
# niemandem, was zu tun ist.
if [ -z "$KEY" ] && [ -z "$CODE" ]; then
    echo "FEHLER: Installationsschluessel fehlt."
    echo
    echo "  Aufruf:  curl -fsSL \"$SERVER/agent/install.sh?key=<INSTALL_KEY>\" | sudo bash"
    echo
    echo "  INSTALL_KEY steht in der .env des Servers:"
    echo "    grep INSTALL_KEY .env"
    echo
    echo "  Oder mit einem Einmal-Code von der Agentenseite:"
    echo "    curl -fsSL $SERVER/agent/install.sh | sudo bash -s -- <CODE>"
    exit 2
fi

# Was wir an den Download haengen: der Schluessel, sonst der Code.
if [ -n "$KEY" ]; then
    ZUGANG="key=$KEY"
else
    ZUGANG="code=$CODE"
fi

echo "== nghls Host-Agent =="
echo "   Server:  $SERVER"
echo "   Ziel:    $ZIEL"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
mkdir -p "$ZIEL"

echo "   1/4 Paket holen"
# der Zugang gehoert an den Download. Mit `key=` legt der Server

# zusaetzlich einen Einmal-Code ins Paket - damit loest sich die
# Installation selbst ein (Schritt 2/4).
if ! curl -fsSL "$SERVER/agent/download?os=linux&$ZUGANG" -o "$TMP/a.zip"; then
    echo "FEHLER: Download von $SERVER fehlgeschlagen."
    echo "        Erreichbar? Firewall? Richtige Adresse?"
    exit 1
fi

python3 - "$TMP/a.zip" "$ZIEL" <<'PY'
import os
import sys
import zipfile

zf, ziel = sys.argv[1], sys.argv[2]
# Alles, was Python ist, wird entpackt -- keine Liste, die veraltet.
# Gemessen 18.11.: logdatei.py stand im Zip, aber nicht in dieser Liste;
# die Installation brach mit ModuleNotFoundError ab.
# Seit liegen die Dateien im Zip unter einem Ordner

# ("nghls-agent-linux/"). `os.path.join(ziel, name)` haengte den Ordner
# an den Zielpfad - /opt/nghls/nghls-agent-linux/nghls-host-agent.py.
# Diesen Ordner gibt es nicht, die Installation brach ab, und danach war
# /opt/nghls leer.
#
# Gemessen 02.12. auf unbound: FileNotFoundError auf genau diesen Pfad.
# Jetzt wird der Ordner abgestreift.
with zipfile.ZipFile(zf) as z:
    for name in z.namelist():
        if not name.endswith(".py"):
            continue
        basis = name.rsplit("/", 1)[-1]
        if not basis:
            continue
        with z.open(name) as src, open(os.path.join(ziel, basis), "wb") as dst:
            dst.write(src.read())
PY

# Dateien aus der NDR-Zeit heissen anders. Bleiben sie liegen, laeuft eine
# zweite, aeltere Fassung neben der neuen.
for alt in ndr-host-agent.py ndr-inventory.py; do
    if [ -f "$ZIEL/$alt" ]; then
        rm -f "$ZIEL/$alt" && echo "   alten Namen entfernt: $alt"
    fi
done

echo "   2/4 Token besorgen"
# `nghls-token.txt` gibt es seit nicht mehr. Im Paket liegt

# ein Einmal-Code; der wird hier gegen ein Geraete-Token getauscht.
TOKEN=$(python3 - "$TMP/a.zip" "$SERVER" <<'PY'
import json
import sys
import urllib.error
import urllib.request
import zipfile

zf, server = sys.argv[1], sys.argv[2]
# Derselbe Ordnerpraefix wie in, hier fuer die Textdateien.

# Gemessen 02.12. auf unbound: "FEHLER: kein Token und kein Einmal-Code im
# Paket" - obwohl der Server beides mitliefert. Die Pruefung
# `"nghls-einmalcode.txt" in namen` sah nur den nackten Namen; im Zip
# steht "nghls-agent-linux/nghls-einmalcode.txt".
with zipfile.ZipFile(zf) as z:
    namen = {n.rsplit("/", 1)[-1]: n for n in z.namelist()}
    # Altbestand zuerst: ein Paket aus der Zeit vor hat noch ein Token.

    if "nghls-token.txt" in namen:
        print(z.read(namen["nghls-token.txt"]).decode("utf-8-sig").strip())
        sys.exit(0)
    if "nghls-einmalcode.txt" not in namen:
        print("", end="")
        sys.exit(0)
    code = z.read(namen["nghls-einmalcode.txt"]).decode("utf-8-sig").strip()

# Der Hostname war HART "install-einzeiler" - der Platzhalter aus

# dem Einzeiler. Gemessen 02.12.: der neue Token auf unbound hiess darum
# "install-einzeiler" statt "unbound", asset_id ebenfalls. Damit ordnet
# die Aufnahme die Meldungen dem falschen Geraet zu.
#
# Jetzt: der echte Name des Rechners.
import socket as _socket
_hn = (_socket.gethostname() or "").strip() or "unbekannt"
koerper = json.dumps({"token": code, "hostname": _hn}).encode()
req = urllib.request.Request(server + "/api/agenten/einloesen", data=koerper,
                             method="POST")
req.add_header("Content-Type", "application/json")
try:
    with urllib.request.urlopen(req, timeout=30) as a:
        d = json.loads(a.read().decode())
    print(str(d.get("geraete_token") or d.get("token") or ""))
except urllib.error.HTTPError as e:
    try:
        g = json.loads(e.read().decode()).get("grund", "")
    except Exception:
        g = ""
    print("FEHLER:" + (g or ("HTTP %d" % e.code)))
except Exception as e:
    print("FEHLER:" + str(e)[:100])
PY
)
case "$TOKEN" in
    FEHLER:*)
        echo "FEHLER: Geraete-Token nicht bekommen - ${TOKEN#FEHLER:}"
        echo "        Der Einmal-Code im Paket gilt 15 Minuten."
        exit 1
        ;;
esac
if [ -z "$TOKEN" ]; then
    echo "FEHLER: kein Token und kein Einmal-Code im Paket."
    echo "        INSTALL_KEY pruefen, oder mit einem Code von /agent arbeiten."
    exit 1
fi

# erreichbar? Ein Tippfehler faellt sonst erst beim Senden auf.

BASIS="${SERVER%/ingest/host}"
# /health, nicht /healthz. Gemessen: /health -> 200,

# /healthz -> 401, und ein 401 sah aus wie ein Netzausfall.
# 401/403/404 heissen "erreichbar" - nur echte Netzfehler warnen.

CODE="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "$BASIS/health" 2>/dev/null || true)"
case "$CODE" in
    200|401|403|404) CODE_OK=1 ;;
    *) CODE_OK=0 ;;
esac
if [ "$CODE_OK" != "1" ]; then
    echo "WARNUNG: $BASIS antwortet nicht auf /health (HTTP ${CODE:-000})." >&2
    echo "         Adresse pruefen: $SERVER" >&2
    if [ -t 0 ]; then
        printf "Trotzdem installieren? [j/N] "
        read -r antwort
        case "$antwort" in
            j|J|ja|Ja) ;;
            *) echo "Abgebrochen." >&2; exit 5 ;;
        esac
    else
        echo "         Kein Terminal - Abbruch." >&2
        exit 5
    fi
fi

echo "   3/4 Konfiguration"
( umask 077
  printf 'NGHLS_ENDPUNKT=%s/ingest/host\nNGHLS_INGEST_TOKEN=%s\nNGHLS_TAKT=60\n' \
      "$SERVER" "$TOKEN" > "$ENVDATEI" )
chmod 600 "$ENVDATEI"

echo "   4/4 Dienst"
cat > "/etc/systemd/system/$DIENST.service" <<EOF
[Unit]
Description=nghls Host-Agent
After=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENVDATEI
ExecStart=/usr/bin/python3 $ZIEL/nghls-host-agent.py
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$DIENST" >/dev/null 2>&1 || true
systemctl restart "$DIENST"
sleep 3

if systemctl is-active --quiet "$DIENST"; then
    echo
    echo "OK    $DIENST laeuft"
    echo
    journalctl -u "$DIENST" -n 6 --no-pager | tail -6
    echo
    echo "Naechster Takt in 60 s. Log: journalctl -u $DIENST -f"
else
    echo "FEHLER: $DIENST startet nicht."
    journalctl -u "$DIENST" -n 20 --no-pager || true
    exit 1
fi
