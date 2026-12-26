# 0004 - Asset-Liste: eine Zeile je Gerät, sieben Spalten

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** 


## Kontext

Die Asset-Liste hatte zehn Spalten: IP, Name, Rolle, Risiko, Datenlage, Netz,
Quellen, DNS-Abfragen, blockiert, zuletzt gesehen. Auf 1280 px lief sie 41 px
aus dem Fenster, die Zeilen waren unterschiedlich hoch, und die IP stand weit
weg vom Namen, zu dem sie gehört.

## Entscheidung

**Eine Zeile = ein Gerät**, sieben Spalten: Name (mit IP und Hersteller als
Unterzeile), Risiko, Anwesenheit, Rolle, Netz, Quellen, DNS. Blockiert hängt an
der DNS-Zahl (`239.371 · 26.772 blockiert`), die frühere IP steht im Tooltip.
Feste Spaltenbreiten halten die Tabelle in der Karte.

## Alternativen

- **Alle Spalten behalten, kleiner setzen.** Verworfen: unter 12 px ist keine
  Zahl mehr lesbar, und das Problem war die Menge, nicht die Schriftgröße.
- **Zwei Zeilen je Gerät.** Verworfen: verdoppelt die Höhe und macht Sortieren
  mehrdeutig.
- **Ausklappbare Detailzeile je Gerät.** Verworfen: die wichtigsten fünf Werte
  sollen ohne Klick sichtbar sein.

## Folgen

- **Gut:** die Tabelle passt ohne Scrollen (1265 von 1280 px), Zahlen sind
  deutsch formatiert, die Zeile liest sich als ein Gerät.
- **Schlecht:** Hersteller und frühere IP sind eine Ebene tiefer (Unterzeile
  bzw. Tooltip). Wer sie häufig braucht, klickt.
- **Offen:** die festen Breiten gelten nur für diese Liste; andere Tabellen
  rechnen wieder selbst. Das ist bewusst, war aber einen Fehler wert (siehe
  Belege).

## Belege

- `19ca50f` : sieben Spalten, feste Breiten

- `173c406` : feste Breiten auf `table.assets.assetliste` begrenzt - vorher

  hatten sie die Alarmliste zusammengedrückt
