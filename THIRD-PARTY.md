# Drittanbieter-Abhängigkeiten

NDR Next Gen steht unter **AGPL-3.0-or-later** (siehe `LICENSE`). Die nachfolgend
aufgeführten Drittanbieter-Komponenten werden unter den jeweils genannten
Lizenzen verwendet.

**Keine fremden Regeldateien im Repository.** Regelwerke von Dritten (SigmaHQ, ET Open,
Prebuilt-Detection-Rules) werden nicht mitgeliefert. Wer sie nutzt, lädt sie selbst und
beachtet deren Lizenz.

---

## Python - Laufzeit

| Paket | Version | Lizenz | Zweck |
|-------|---------|--------|-------|
| `fastapi` | 0.115.14 | MIT | HTTP-Server und Routing der Weboberfläche |
| `uvicorn` | 0.32.1 | BSD-3-Clause | ASGI-Server |
| `jinja2` | 3.1.6 | BSD-3-Clause | HTML-Vorlagen |
| `opensearch-py` | 3.2.0 | Apache-2.0 | Client für OpenSearch |
| `requests` | 2.34.2 | Apache-2.0 | HTTP-Aufrufe an OTX und VirusTotal |
| `python-multipart` | 0.0.34 | Apache-2.0 | Formulardaten (Rollen-Korrektur) |
| `httpx` | 0.29.0 | BSD-3-Clause | Testclient von FastAPI (fastapi.testclient) |
| `pyyaml` | 6.0.4 | MIT | YAML (Regeln, Pipeline, Konfiguration) |

: Die Versionen sind **gemessen**, nicht geschätzt. Quelle:


```
docker run --rm --entrypoint pip ndr-nextgen-ndr-ui freeze
docker run --rm --entrypoint pip ndr-nextgen-ndr-collector freeze
docker run --rm --entrypoint pip ndr-nextgen-ndr-ingest freeze
```

Jeder Dienst hat eine `requirements.txt` mit festen `==`-Angaben, das
Dockerfile installiert daraus (`pip install -r`). Transitive Abhängigkeiten
werden dadurch nicht festgehalten - dafür gehört ein Lockfile
(`pip-compile`) her; das ist ein eigener Schritt.

**Nur Standardbibliothek:** `settings.py`, `profiles.py`, `risk.py`, `domain_utils.py`,
`overrides.py` - kein Drittanbieter-Paket, nur `os`, `ipaddress`, `sqlite3`, `statistics`,
`datetime`, `json`, `math`.

---

## JavaScript - Laufzeit (mitgeliefert, kein CDN)

| Bibliothek | Version | Lizenz | Zweck |
|------------|---------|--------|-------|
| `gridstack` | 10.1.2 | MIT | Freies Kachel-Raster der Übersicht - Ziehen, Breite, Höhe nach Inhalt. Liegt mit Lizenz unter `ui/static/vendor/gridstack/`. |

Die Bibliothek wird lokal ausgeliefert, damit eine Installation ohne Internet
funktioniert. Aktualisieren: Dateien aus `dist/` des Pakets ersetzen und hier
die Version nachziehen.

---

## Container - Dienste

| Dienst | Image | Lizenz |
|--------|-------|--------|
| Datenbank | `opensearchproject/opensearch` | Apache-2.0 |
| Laufzeit | `python:3.12-slim` | PSF License |

**Hinweis zu OpenSearch:** OpenSearch und OpenSearch Dashboards stehen unter
Apache-2.0, seit Version 1.0.

---

## Externe Dienste (nur API-Aufrufe, kein Code)

| Dienst | Zweck | Bedingungen |
|--------|-------|-------------|
| AlienVault OTX | Threat-Intelligence-Abfragen | Kostenloser API-Key, Nutzungsbedingungen von AT&T Cybersecurity |
| VirusTotal | Reputation von IPs | Free Tier: 4 Anfragen/Minute, 500 Anfragen/Tag. Die Public API darf **nicht in kommerziellen Produkten oder Diensten** verwendet werden. Nutzungsbedingungen von Google |
| AdGuard Home | DNS-Abfragen lesen | Eigenes Gerät, keine externe Abhängigkeit |
| UniFi | Syslog und Flow-Export | Eigenes Gerät |

**Keine Daten gehen an Dritte**, außer der abgefragten IP-Adresse bei OTX und VirusTotal.
Wer das nicht will, lässt die Schlüssel in `.env` leer - die Anreicherung entfällt dann,
alles andere funktioniert weiter.

---

## Daten

| Quelle | Herkunft |
|--------|----------|
| OUI-Datenbank | IEEE Registration Authority (`standards-oui.ieee.org`); Nutzung gemäß den Bedingungen der IEEE |
| Public-Suffix-Liste | **nicht eingebunden** - `domain_utils.py` nutzt eine eigene Liste bekannter Zwei-Teil-Endungen |

---

*Stand: 13.11.2026*

---

## VirusTotal: keine kommerzielle Nutzung

: Die Public API von VirusTotal erlaubt **keine kommerzielle Nutzung**

(4 Anfragen/Minute, 500 Anfragen/Tag). Solange NGHLS privat läuft, ist das
unkritisch. Sobald es angeboten oder verkauft wird, braucht es eine
kommerzielle Lizenz oder eine andere Quelle - das ist keine Frage der
Konfiguration, sondern der Lizenz.
