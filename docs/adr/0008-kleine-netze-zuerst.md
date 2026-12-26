# 0008 - Kleine Netze zuerst: FRITZ!Box und Pi-hole sind vollwertig

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:**, 


## Kontext

Die ersten Quellen waren UniFi und Proxmox - Werkzeuge, die in einem
Homelab mit einer FRITZ!Box und einem Pi-hole nicht vorkommen. Wer dort anfängt,
hätte ein NDR ohne Daten. Die Versuchung war, „richtige“ Quellen (UDM, HA) als
Vorbedingung zu behandeln.

## Entscheidung

**FRITZ!Box und Pi-hole sind Quellen erster Klasse**, nicht Behelfe:
FRITZ!Box als Poller für den Gerätebestand, Pi-hole als DNS-Quelle für
Anfragen und Blockierungen. Ein Netz mit nur diesen beiden liefert eine
vollständige Übersicht; UniFi, Proxmox, Home Assistant und PBS kommen dazu,
sind aber keine Voraussetzung.

## Alternativen

- **Nur UniFi/Proxmox.** Verworfen: schliesst genau die Haushalte aus, für die
  das Werkzeug gedacht ist.
- **FRITZ!Box nur als Namensgeber (Textimport).** Verworfen: ohne Anwesenheit
  und Gerätebestand fehlt die halbe Übersicht.
- **Eigenes Plugin-Modell je Hersteller.** Verworfen: mehr Code als Nutzen bei
  vier Quellen; die Poller-Arten reichen.

## Folgen

- **Gut:** der Einstieg ist ein Router und ein DNS-Loch - beides vorhanden.
- **Schlecht:** die FRITZ!Box liefert weniger Felder als UniFi; manche Regeln
  bleiben dort ohne Daten und werden als „nicht ausgewertet“ markiert.
- **Offen:** weitere Heimrouter (Speedport, OPNsense) sind nicht abgedeckt.

## Belege

- `ui/system.py`: Poller-Arten inkl. `fritzbox`
- `ui/einrichtung.py`: `FRITZBOX_URL`, `FRITZBOX_USER`
- `tests/test_t427_fritzbox_text.py`, `tests/test_t447_fritzbox_tupel.py`
