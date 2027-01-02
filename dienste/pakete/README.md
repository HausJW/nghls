# Paketlücken


Aus installierten Paketen werden Befunde - ohne NVD-Key.

## Warum nicht NVD

NVD kennt Produkte (CPE), keine Debian-Pakete. Aus `libssl3t64 3.5.1-1` wird dort
nichts oder etwas Falsches. Der Debian-Security-Tracker kennt Paketnamen **und**
Versionen - er ist die offizielle Stelle.

## Aufbau

| Datei | Tut |
|---|---|
| `paketluecken.py` | Tracker laden, Debian-Versionen vergleichen, Paket gegen Release prüfen |
| `gewichte.py` | KEV + EPSS + Debian-Urgency zu Punkten |

**Quellen, alle ohne Key:**
- `https://security-tracker.debian.org/tracker/data/json` (86 MB, Cache 24 h)
- CISA KEV `known_exploited_vulnerabilities.json`
- FIRST EPSS `api.first.org/data/v1/epss`

## Aufruf

```python
import paketluecken as pl, gewichte as gw

tracker, herkunft = pl.lade_tracker()
befunde, stats = pl.abgleich(pakete, os_text, tracker=tracker)
befunde = gw.anreichern(befunde)
```
`pakete` ist die Liste aus `ndr-inventory` (`[{"name", "version", "quelle"}]`).

## Die Regeln

1. **Keine Version, kein Befund.** Ein Paketname ohne Version ist ein Name, keine Lücke.
2. **Nur was die Quelle kennt.** 307 der 363 Pakete stehen nicht im Tracker - das heißt
   „unbekannt", nicht „unbedenklich".
3. **`urgency` zählt.** Debian stuft selbst ein; `unimportant` gibt keine Punkte.
   Ohne das sieht jede Liste wie ein Notfall aus.
4. **`belegt_durch` ist Pflicht.** Jeder Befund hat eine Adresse zum Nachprüfen.
5. **Deckel 50 je Asset**, sortiert nach Punkten.

## Was es nicht ist

Kein Portscan (das ist ), keine Ausnutzung, kein Patch-Management. Nur:

installiert + verwundbar = Befund.
