# 0003 - Übersicht 300 s zwischenspeichern, alle 240 s vorwärmen

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** 


## Kontext

Die Übersicht baute bei jedem Aufruf Status, Timeline, Kennzahlen und Risiko
neu aus OpenSearch - mehrere Abfragen über zehntausende Dokumente, sichtbar als
Sekunden bis zur ersten Kachel. Zugleich zeigten verschiedene Kacheln leicht
unterschiedliche Zahlen, weil sie zu verschiedenen Zeitpunkten rechneten.

## Entscheidung

Alle teuren Bausteine der Übersicht laufen durch **einen** Zwischenspeicher mit
**300 s** Gültigkeit. Ein Hintergrundlauf wärmt ihn alle **240 s** vor - also
**vor** Ablauf der Gültigkeit. Im Normalbetrieb wird der Eintrag nie kalt.

## Alternativen

- **Kein Cache, dafür schnellere Abfragen.** Verworfen: die Kosten liegen in der
  Menge, nicht in der einzelnen Abfrage.
- **Längerer Cache (z. B. 15 min).** Verworfen: neue Funde wären zu lange
  unsichtbar; 5 Minuten ist die Grenze, die niemand als „hängt“ empfindet.
- **Cache je Kachel.** Verworfen: genau daher kamen die widersprüchlichen Zahlen.

## Folgen

- **Gut:** die Übersicht ist sofort da, alle Kacheln stammen aus demselben Lauf.
- **Schlecht:** ein gerade eintreffender Fund ist bis zu 5 Minuten unsichtbar.
  Wer es genauer braucht, geht über die Liste, nicht über die Kachel.
- **Offen:** das Vorwärmen kostet dauerhaft Last, auch wenn niemand hinsieht.

## Belege

- `bf0e555` : Zwischenspeicher angeglichen, Vorwärmen dauerhaft

- `ui/main.py`: `cache.hole(..., 300, ...)`, Vorwärmen mit `sleep(240)`
