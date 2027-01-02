<p align="center">
  <img src="docs/affe.jpg" alt="NGHLS" width="300">
</p>

<h1 align="center">NGHLS</h1>
<p align="center"><strong>Next Gen Homelab Security</strong><br>
Sicherheits- und Inventarübersicht für das eigene Netz: ein Bild je Gerät, ein Risikowert, ein Assistent.</p>

<p align="center">
  <a href="LICENSE"><img alt="Lizenz: AGPL-3.0" src="https://img.shields.io/badge/Lizenz-AGPL--3.0-blue"></a>
  <img alt="Status: Beta" src="https://img.shields.io/badge/Status-Beta-orange">
  <img alt="Docker Compose" src="https://img.shields.io/badge/Docker-Compose-2496ED">
</p>

> **Beta, in Entwicklung.** NGHLS ist noch nicht fertig. Funktionen, Oberfläche und Schnittstellen ändern sich, Fehler sind zu erwarten. Nicht für den produktiven Einsatz gedacht.

---

## Was ist das?

NGHLS sammelt, was im eigenen Netz anfällt und was die Geräte selbst melden,
und macht daraus **ein Bild je Gerät**: was es ist, welche Dienste offen sind,
mit wem es spricht, welche Schwachstellen offen sind, wie hoch das Risiko ist.
Daraus werden Alarme, Fälle und Berichte; ein Assistent beantwortet Fragen
dazu, Regeln und Whitelist lassen sich anpassen.

**Network Detection and Response** ist eine der Funktionen, die Erkennung im
Verkehr, nicht die ganze: dazu kommen Inventar, Schwachstellen, Risiko,
Berichte und Auswertung.

Kein SIEM zum Selbstbauen, keine Cloud-Pflicht, keine Agentenpflicht. Eine VM, ein
`install.sh`, ein Browser.

## Warum

Ein Homelab hat eine Firewall, einen DNS-Filter, ein Dutzend Geräte - und
trotzdem keine Antwort auf die einfache Frage: *Was macht dieses Gerät im
Netz?* Die Logs liegen verteilt, jede Herstelleroberfläche zeigt nur ihre
eigenen Geräte, und was kommerzielle NDR kostet, steht in keinem Verhältnis zu
einem Netz mit dreissig Geräten.

NGHLS sammelt die Spuren, die ohnehin anfallen, führt sie zusammen und zeigt
sie an einer Stelle - mit einem Risikowert, der erklärt, woher er kommt.

## Was es besonders macht

**Erst das Netz, dann der Rechner.** Die agentlose Erkennung ist die Basis:
Flows, DNS, Syslog und der UniFi-Controller reichen, um Geräte, Rollen und
Verbindungen zu sehen. Der Agent ist optional und erklärt, was das Netz nur
ahnen lässt - welcher **Prozess** eine Verbindung aufgebaut hat.

**Alarme statt Flut.** Wer täglich hunderte neue Domains sieht, meldet nicht
hunderte Alarme. NGHLS bündelt je Gerät und Tag; der Rest bleibt als Beweis
stehen, statt verworfen zu werden.

## Einblick

<p align="center">
  <img src="docs/bild_dashboard.jpg" alt="NGHLS Übersicht: Alarme, Quellen, Ereignisse, Top-Ziele" width="100%">
  <br><sub>Übersicht: Alarme, Quellen, Ereignisse, Top-Ziele</sub>
</p>

<p align="center">
  <img src="docs/bild_assets.jpg" alt="NGHLS Assets: Name, Rolle, Risiko, Quelle" width="100%">
  <br><sub>Assets: Name, Rolle, Risiko, Quelle</sub>
</p>

<p align="center">
  <img src="docs/bild_schwachstellen.jpg" alt="NGHLS Schwachstellen: Funde aus Scans und Paketquellen" width="100%">
  <br><sub>Schwachstellen: Funde aus Scans und Paketquellen</sub>
</p>

Wie Logs, Agent und Quellen zu Alarmen, Fällen und Berichten werden.

<p align="center">
  <img src="docs/architektur.jpg" alt="NGHLS Architektur: Quellen, Sammeln, Speichern, Erkennen, Anzeigen" width="100%">
</p>

## Anforderungen

- Debian 12/13 oder Ubuntu 24.04
- mindestens 2 vCPU / 6 GB RAM / 40 GB Platte, empfohlen 4 vCPU / 8 GB / 60 GB
- Docker Engine mit Compose-Plugin

NGHLS läuft auf einer VM.

## Installation

English version: [INSTALLATION_EN.md](INSTALLATION_EN.md)

```bash
git clone https://github.com/HausJW/nghls.git
cd nghls
bash install.sh
```

`install.sh` prüft Docker, legt die `.env` an, erzeugt den Geräte-Token, baut
und startet alles und wartet, bis die Oberfläche antwortet.

Der erste Bau dauert je nach Maschine einige Minuten, der erste Start 2-3
Minuten - OpenSearch braucht Zeit, bis es „green" meldet. Danach
**http://\<IP\>:8080/** öffnen.

### Erste Einrichtung

1. **Anmeldung** - beim ersten Öffnen wird nur ein Passwort gesetzt (mindestens
   6 Zeichen). Der Benutzername ist `admin`. Es gibt kein Standardpasswort und
   keines im Repository.
2. **Quellen** - nach dem Setzen des Passworts landet man auf **Quellen**. Dort wird
   jede Quelle eingetragen (UniFi, AdGuard, Pi-hole, FRITZ!Box, Proxmox,
   Home Assistant, Cloudflare …); jede wird vor dem Speichern geprüft, und je
   Quelle sind mehrere Instanzen möglich. Quellen und Netze lassen sich
   jederzeit ändern.
3. **Agenten** (optional) - **Einstellungen → Agenten** liefert Anleitung und
   Einmal-Code je Betriebssystem (Windows, Linux, macOS).
4. **Assistent** (optional) - **Einstellungen → Allgemein → Assistent**:
   Anbieter und Basis-URL wählen, bei OpenAI oder Anthropic den API-Schlüssel
   eintragen, dann „Modelle laden" und ein Modell wählen. Ohne Modell antwortet
   der Assistent aus den Regeln.
5. **Übersicht** - das Bild füllt sich, sobald Daten ankommen.

### Anmeldung

- Gespeichert wird `data/anmeldung.json` (Rechte `0600`): Salz und
  scrypt-Hash, kein Klartext.
- Sitzungscookie `nghls_sitzung`, 12 Stunden, gleitend verlängert.
- Fünf Fehlversuche in 15 Minuten sperren die Adresse für 15 Minuten.
- **Passwort vergessen:** auf dem Rechner, auf dem NGHLS läuft,
  `sudo ~/nghls/werkzeuge/passwort_neu.sh` - setzt ein neues Passwort (von
  dort ohne Code, aus der Ferne mit Einmalcode). `rm data/anmeldung.json` und
  Neustart führen zurück in die Ersteinrichtung.
- `NGHLS_ANMELDUNG_PFLICHT=false` schaltet die Anmeldung nur für die
  Entwicklung ab; der ausgelieferte Standard ist `true`.

## Aktualisieren

**Einstellungen → System → Version**: „Nach Updates sehen" fragt den neuesten
Tag ab, „Update einspielen" holt ihn, sichert `.env` und `config/` nach
`sicherung/<datum>/`, baut die Dienste neu und prüft die gemeldete Version.
Die Oberfläche ist für ein bis zwei Minuten nicht erreichbar; schlägt ein
Schritt fehl, geht es auf den vorherigen Stand zurück.

### Update von älteren Versionen

Direkt aktualisieren, kein Zwischenschritt nötig:

```bash
cd ~/nghls
./aktualisieren.sh
```

`aktualisieren.sh` erkennt eine fremde Historie und stellt automatisch um.
Einen alten Ordner `data/eigene-regeln.yaml` bereinigt es vor dem Start.

### Netznamen

`firewall_out_blocked` vergleicht die VLAN-Namen aus `data/netznamen.yaml`.
Die Datei bleibt lokal (nicht im Export). Beispiel:

```yaml
NETZ_PROD: "prod"
NETZ_IOT: "iot"
```

Fehlt die Datei oder ein Name, wird die Regel `firewall_out_blocked`
absichtlich nicht ausgewertet und einmal im Collector-Log gemeldet.

## Datenquellen

Zwei Wege: Geräte schicken selbst, oder NGHLS fragt ab. Abgefragte Quellen
werden unter **Einstellungen → Quellen** eingetragen und vor dem Speichern
geprüft.

| Quelle | Was sie liefert | Eintrag |
|--------|-----------------|---------|
| Syslog (5514/udp) | Firewall, Server, Netzwerkgeräte | - |
| softflowd / IPFIX (2055/udp) | Verbindungen, auch intern | Einstellungen → Quellen |
| NGHLS-Agent (Windows, Linux, macOS) | Prozesse, Verbindungen, Dateien, Defender | Einstellungen → Agenten |
| UniFi (UDM + APs) | Firewall-Ereignisse, Admin-Aktivität, gerouteter Verkehr | Einstellungen → Quellen |
| UniFi (Controller) | Gerätenamen | Einstellungen → Quellen |
| AdGuard Home · Pi-hole (v6) | DNS-Abfragen, geblockte Domains | Einstellungen → Quellen |
| FRITZ!Box | Geräte, Anschlüsse, WLAN | Einstellungen → Quellen |
| Proxmox VE · Proxmox Backup Server | Gäste und ihr Netzverkehr; Sicherungen, Datastores | Einstellungen → Quellen |
| Home Assistant (API) · Home Assistant (Syslog) | Gerätezustände; Automationen im Log | Einstellungen → Quellen |
| Synology DSM (Syslog) · DSM (Anmeldung) | Anmeldungen, Freigaben, Dateizugriffe; Version, Pakete, Volumes | Einstellungen → Quellen |
| Cloudflare | DNS-Antworten, Tunnel | Einstellungen → Quellen |
| CVE-Feed (NVD) | Schwachstellen-Daten, mit Schlüssel schneller | Einstellungen → Quellen |
| VirusTotal · AlienVault OTX | Reputationsdaten, Passiv-DNS | Einstellungen → Quellen |

Die grundlegende Netzwerkerkennung funktioniert ohne Agent - sie sieht dann
nur, was über Syslog und Flows hereinkommt.

### Syslog

Geräte schicken Syslog per UDP an Port **5514** des Docker-Hosts.

```bash
echo '<134>Nov 12 15:00:00 test device: hello' | nc -u -w1 localhost 5514
```

### IPFIX / NetFlow

Der Collector hört auf Port **2055/UDP**, IPFIX v10 oder NetFlow v9.

**Auf dem Proxmox-Host** (softflowd):

Nur **eine Zeile** ändern - die Adresse des NDR-Servers. Beide Variablen in derselben Shell setzen, in der die Unit entsteht:

```bash
NDR_HOST=10.0.20.117   # <- hier die Adresse eintragen
NF_IF=vmbr0             # Schnittstelle, die den Verkehr sieht
```

```bash
apt install softflowd

# Das Debian-Paket bringt einen eigenen Dienst mit. Laeuft er

# weiter, exportieren ZWEI Programme mit verschiedenen Einstellungen -
# und niemand sieht, welcher die Pakete schickt.
systemctl disable --now softflowd

# -d heisst: nicht daemonisieren, im Vordergrund bleiben. Systemd fuehrt
# den Prozess. -D waere Debug-Modus (zusaetzlich -d und -6, Log auf stderr).
# Ersatzdienst. ExecStart ist EINE Zeile: ein Leerzeichen nach einem
# Zeilenumbruch (`\`) macht die Unit ungueltig, und die Fehlermeldung
# sagt das nicht.
cat > /etc/systemd/system/softflowd-ndr.service <<EOF
[Unit]
Description=softflowd flow export for NDR
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/softflowd -d -i ${NF_IF} -n ${NDR_HOST}:2055 -v 10 -t maxlife=60s -t expint=2s -t tcp=30s -t tcp.fin=2s -t tcp.rst=2s -t udp=30s -t general=30s -t icmp=10s -m 8192 -A sec
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload && systemctl enable --now softflowd-ndr
```

**Prüfen, ob es wirklich ankommt** - der Dienststatus sagt das nicht:

```bash
sleep 60
curl -s "http://${NDR_HOST}:9200/ndr-flow/_count" \
     -H 'content-type: application/json' \
     -d "{\"query\":{\"term\":{\"exporter_ip\":\"$(hostname -I | awk '{print $1}')\"}}}" | head -c 200
```

Kommt `"count":0` oder ein Fehler, exportiert nichts - oder an eine andere
Stelle. Der `ndr-netflow`-Container schreibt jede Runde eine Zeile
`[listen] UDP …` und alle 30 s eine Statistik; `docker logs ndr-netflow`
zeigt, ob Pakete ankommen.

**Die Timeouts sind nicht optional.** Ohne `expint=2s` und `tcp.fin=2s` gehen
kurze HTTP-Verbindungen verloren - eine Verbindung dauert 6 ms, softflowd
prüft aber standardmässig erst nach 60 s. Ohne `-A sec` fehlen die Zeitstempel.

**Was `maxlife=60s` bedeutet:** softflowd schickt einen Datensatz für jede
Verbindung spätestens nach 60 s, auch wenn sie weiterläuft. Lange Verbindungen
(Tunnel, SSH, Dauer-Streams) werden also in 60-Sekunden-Stücke zerschnitten:
sichtbar wird der Verkehr, nicht die eine lange Sitzung. Wer Sitzungen
zusammenhängend sehen will, setzt `maxlife` höher (z. B. `300s`) und `expint`
ebenfalls höher (`30s`) - dann dauert es aber bis zu 30 s, bis ein
abgelaufener Fluss erscheint.

## Schlüssel, die man holen kann

Drei Dienste sind optional. Ohne sie läuft NGHLS vollständig - die Erkennung
im eigenen Netz braucht keinen Fremdschlüssel. Mit ihnen wird sie genauer.

| Dienst | Was er bringt | Schlüssel |
|--------|---------------|-----------|
| **NVD** | CVE-Daten zu Produkt und Version. Ohne Schlüssel 5 Anfragen je rollendem 30-Sekunden-Fenster, mit Schlüssel 50. | https://nvd.nist.gov/developers/request-an-api-key |
| **VirusTotal** | Reputation von Domains und Adressen. Public API: 4 Anfragen/Minute und 500/Tag, keine kommerzielle Nutzung. | https://www.virustotal.com/gui/my-apikey |
| **AlienVault OTX** | Passive DNS und Reputation aus offenen Quellen. | https://otx.alienvault.com/api |

Eingetragen wird in der Oberfläche: **NVD** unter *Einstellungen →
Allgemein → Schwachstellen*, **VirusTotal** und **AlienVault OTX** als
eigene Quellen unter *Einstellungen → Quellen*.

Die Schlüssel bleiben lokal. Bei aktiver Anreicherung gehen Abfragen an NVD,
VirusTotal und AlienVault OTX; sonst verlassen keine Kerndaten die Maschine.
Die Schlüssel stehen weder in Berichten noch im Kontext des Assistenten.

Zum Nachschauen von Hand, ohne Schlüssel: eine Datei oder Adresse bei
[VirusTotal hochladen](https://www.virustotal.com/gui/home/upload) oder bei
[AlienVault OTX](https://otx.alienvault.com/) eine Domain eingeben.

## Dienste und Ports

| Dienst | Port | Aufgabe |
|--------|------|---------|
| `ndr-ui` | 8080 | Oberfläche und API |
| `ndr-ingest` | 8090 | Eingang der Agenten |
| `ndr-collector` | 5514/udp | Syslog |
| `ndr-netflow` | 2055/udp | IPFIX / NetFlow |
| `ndr-discovery` | - | Geräte, Rollen, offene Ports (alle 5 Minuten) |
| `ndr-dns` | - | AdGuard-Abfragen |
| `ndr-scanner` | - | Scans, nur auf Erlaubnisliste |
| `ndr-waechter` | - | prüft, dass alles läuft und Daten ankommen |
| `ndr-pakete` | - | Paket- und Schwachstellenstand |
| `ndr-cloudflare` | - | optional: Cloudflare-Zone - DNS-Einträge, Tunnel, Zugriffszahlen |
| `ndr-opensearch` | 9200 | Datenbank |

## Indizes

`ndr-assets` · `ndr-syslog` · `ndr-flow` · `ndr-dns` · `ndr-host` ·
`ndr-inventory` · `ndr-alerts` · `ndr-findings` · `ndr-baseline` · `ndr-risk` ·
`ndr-profiles` · `ndr-schwachstellen` · `ndr-cve` · `ndr-scan-jobs` ·
`ndr-system` · `ndr-tokens` · `ndr-einmal-tokens` · `ndr-mitteilungen` ·
`ndr-whitelist` · `ndr-cloudflare` · `ndr-proxmox` · `ndr-ha-entities` ·
`ndr-netzgeraete` · `ndr-verlauf` · `ndr-cases` · `ndr-berichte` ·
`ndr-backups` · `ndr-backup-jobs` · `ndr-freigaben` · `ndr-datastores` ·
`ndr-dashboard` · `ndr-rule-state` · `ndr-update-laeufe` · `ndr-vulns`

Jeder Index wird vom Code angelegt. Eine leere Installation ist kein Fehler,
sondern der Zustand vor dem ersten Ereignis.

## Prüfen, ob es läuft

```bash
docker compose ps                                       # alles healthy/running
curl -s localhost:9200/_cluster/health                  # OpenSearch antwortet
curl -s -o /dev/null -w "%{http_code}\n" localhost:8080/health   # 200
```

## Sicherheit

- **Anmeldung ist Pflicht.** Ein Konto, scrypt-Hash, signiertes Cookie,
  12 Stunden gleitend, Sperre nach fünf Fehlversuchen. Kein Standardpasswort.
- **Zugangsdaten liegen in Dateien**, nicht in der Oberfläche:
  `config/quellen.env` (Rechte `0640`), `.env` (Rechte `0600`). In der
  Oberfläche steht nach dem Speichern nur „gesetzt".
- **Der Scanner tut nichts ohne Erlaubnis.** Ohne Eintrag in
  `dienste/scanner/scan_targets.yaml` scannt er kein Ziel; eine Verbotsliste gewinnt
  immer.
- **Kein Mailversand, keine Cloud-Pflicht.** Kerndaten und Oberfläche laufen
  lokal. Optionale Anreicherung kann externe APIs verwenden.

Für den Betrieb über das LAN hinaus: HTTPS über einen Reverse Proxy, und
`9200` nicht nach aussen geben. Siehe [docs/Zugang.md](docs/Zugang.md). Schwachstellen bitte privat melden: [SECURITY.md](SECURITY.md).

## Grenzen

Ehrlich, weil es sonst jemand später herausfindet:

- **Die Baseline braucht Zeit.** Vorher steht vieles auf „niedrig".
- **Die Firewall sieht nur gerouteten Traffic.** Container-zu-Container läuft
  über die Bridge und braucht dort einen Flow-Export.
- **Ein Gerät ohne Agent bleibt teilweise stumm.** Was es tut, sieht NGHLS;
  welches Programm es tut, erst mit Agent.
- **Beta.** Die Oberfläche ändert sich, Datenformate können sich mit einer
  Version ändern.

## Dokumentation

- [docs/Zugang.md](docs/Zugang.md) - LAN, VPN, Reverse Proxy
- [docs/adr/](docs/adr/README.md) - warum etwas so gebaut ist (Entscheidungen)
- [THIRD-PARTY.md](THIRD-PARTY.md) - Abhängigkeiten und Lizenzen

## Lizenz

**AGPL-3.0-or-later** - siehe [LICENSE](LICENSE).

Das Projekt läuft typischerweise als Netzwerkdienst. Wer eine veränderte
Fassung über ein Netzwerk zur Interaktion anbietet, muss diesen Nutzern den
Zugang zum Corresponding Source ermöglichen (§13 AGPL). Für den privaten
Gebrauch ändert sich nichts: lesen, betreiben, anpassen ist frei. Das ist
keine Rechtsberatung.

Beiträge sind willkommen - Fehlerberichte, neue Regeln, neue Quellen.
