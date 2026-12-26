#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# nghls-Agent von macOS entfernen.

#
# Was bleibt: /var/lib/nghls wird GELOESCHT (Token, Cursor, Inventarstand).
# Wer den Rechner spaeter wieder anbinden will, braucht ein neues Token.

set -eu

ZIEL="/usr/local/lib/nghls"
PLIST="/Library/LaunchDaemons/de.nghls.host.plist"
LABEL="de.nghls.host"
LOGDATEI="/var/log/nghls-agent.log"

if [ "$(id -u)" != "0" ]; then
    echo "Bitte mit sudo:  sudo ./uninstall.sh" >&2
    exit 1
fi

echo "[1/3] Dienst stoppen"
launchctl bootout "system/$LABEL" 2>/dev/null || true

echo "[2/3] Plist entfernen"
rm -f "$PLIST"

echo "[3/3] Dateien entfernen"
rm -rf "$ZIEL"
# das Verzeichnis des Agenten, nicht /var/lib.

rm -rf "/Library/Application Support/nghls"
# Alte Installer legten es unter /var/lib ab - mit aufraeumen.
rm -rf /var/lib/nghls
rm -f "$LOGDATEI"

echo
echo "Entfernt. Der Rechner meldet sich nicht mehr."
# -14: GEMESSEN - hier stand <NEUES-TOKEN>. Der Installer

# erwartet aber einen EINMAL-CODE (und optional den Endpunkt), sonst
# scheitert der Tausch mit 401.
echo "Wieder anbinden: sudo ./install.sh <NEUER-EINMAL-CODE> [ENDPUNKT]"