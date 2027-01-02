# -2: eigener Benutzer, keine root-Rechte im Betrieb.

#
# GEMESSEN: der Container lief als root. Nmap braucht für `-sS` (SYN-Scan)
# CAP_NET_RAW; mit eigenem Benutzer muss die Capability gesetzt werden —
# und `-sS` faellt ohne sie auf `-sT` zurueck (Connect-Scan), was laenger
# dauert, aber funktioniert. Der Code probiert das selbst.
FROM alpine:3.20

# nmap + nmap-scripts: -sV braucht die NSE-Engine (nse_main.lua).
# Ohne das Paket bricht jeder Versionsscan mit "could not locate nse_main.lua" ab,
# liefert aber Exit-Code 0 und ein leeres runstats — der Fehler ist stumm.
# SSH-Abruf fuer Geraete ohne Agent (OS, Pakete, Mitigations).

# openssh-client = ssh; sshpass nur fuer Kennwort-Login (ein Versuch je Lauf).
RUN apk add --no-cache nmap nmap-scripts python3 py3-pip openssh-client sshpass \
 && pip install --no-cache-dir --break-system-packages opensearch-py \
 && addgroup -S -g 10001 nghls \
 && adduser -S -u 10001 -G nghls -h /app nghls

WORKDIR /app
COPY . /app/

# -2: dem eigenen Benutzer gehoeren die Arbeitsdateien.

RUN chown -R nghls:nghls /app

# -2: USER statt root. CAP_NET_RAW kommt aus docker-compose

# (`cap_add`) — ohne die reicht es fuer `-sT`, und der Scanner merkt das.
USER nghls

CMD ["python3", "-u", "scanner.py"]
