# 0006 - Rohdaten heisst Stammdaten und Korrekturen

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** 


## Kontext

Der Reiter „Rohdaten“ zeigte keine Rohdaten, sondern Stammdaten, Korrekturen,
DNS-Aktivität und Ports - in einer einzigen Tabelle mit zehn Zeilen und einem
Formularblock, der unten hineingequetscht war. Der Name versprach JSON, der
Inhalt lieferte Pflegefelder. Zusätzlich stand „Daten von“ sowohl in der
Übersicht als auch in den Verbindungen.

## Entscheidung

Der Reiter heisst weiter „Rohdaten“, zeigt aber **drei klar getrennte Gruppen**:
Identität (Name, Rolle, Hersteller, MAC), Netzwerk (IP, Netz, VLAN, Quellen),
Status (zuletzt gesehen, Agent). Korrekturen sind ein eigener Abschnitt mit
Rollenauswahl, Notiz und Speichern; „Zusammenführen“ liegt aufklappbar darunter.
„Daten von“ erscheint **nur in der Übersicht**.

## Alternativen

- **Reiter in „Stammdaten“ umbenennen.** Verworfen, weil der Name in Doku und
  Links steckt; die Gruppen leisten die Erklärung besser als ein neuer Name.
- **JSON-Rohansicht ergänzen.** Verworfen: die YAML-/JSON-Sicht gibt es an den
  Stellen, wo sie gebraucht wird (Regeln, Alarme); hier ist sie nur ein viertes
  Fenster auf dieselben Felder.
- **Korrekturen als eigenes Modal.** Verworfen: der Zusammenhang „hier steht der
  Wert, hier änderst du ihn“ ginge verloren.

## Folgen

- **Gut:** die Seite liest sich von oben nach unten, jede Zeile hat eine
  Überschrift; die Doppelung mit den Verbindungen ist weg.
- **Schlecht:** der Reitername bleibt ungenau. Wer JSON erwartet, findet es nicht.
- **Offen:** „Rohdaten“ als Bezeichnung ist ein Kandidat für eine spätere
  Umbenennung mit Weiterleitung.

## Belege

- `8b6f94a`, `287ccdd`, `9dabff5` : Kopf, Gruppen, Korrekturen, „Daten von“

