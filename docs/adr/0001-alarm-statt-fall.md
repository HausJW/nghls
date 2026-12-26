# 0001 - Alarm statt Fall: eine Regel über Geräte

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:**, 


## Kontext

Die Oberfläche hatte zwei Modelle für dasselbe Ereignis: „Fälle“ als Sammlung
und „Alarme“ als Einzelmeldung. Beide zeigten dieselben Funde, keiner der beiden
war die Wahrheit. Wer einen Fall schloss, liess den Alarm offen; die Übersicht
zeigte eine Fall-Karte, die auf eine andere Zahl verwies als die Alarmliste.

## Entscheidung

Ein Alarm bündelt **eine Regel über alle betroffenen Geräte**. Es gibt kein
Fall-Modell mehr. `/faelle` leitet auf die Alarmliste um, die Fall-Karte ist aus
der Übersicht entfernt. Ein Alarm hat einen Verlauf, betroffene Geräte und die
einzelnen Ereignisse - geschlossen wird auf Alarm- oder Geräteebene.

## Alternativen

- **Fälle behalten, Alarme darin gruppieren.** Verworfen: zwei Lebenszyklen
  („Fall offen“ vs. „Alarm offen“) hätten dauerhaft auseinanderlaufen können.
- **Nur Fälle, Alarme als Anzeige.** Verworfen: die Regel-Zuordnung ist die
  Einheit, in der unterdrückt und bewertet wird - sie muss den Zustand tragen.

## Folgen

- **Gut:** eine Zahl, ein Zustand, eine Liste. Unterdrückung wirkt dort, wo
  der Fund entsteht.
- **Schlecht:** wer Fälle als Vorgangsakte genutzt hat, verliert diese Ebene;
  Notizen hängen jetzt am Alarm.
- **Offen:** „ein Gerät aus einem Alarm heraus schliessen“ ist ein Sonderfall
  und bleibt eine eigene Aktion, keine zweite Datenstruktur.

## Belege

- `17e6af9` : Alarm ist Regel + Familie, Detail mit Verlauf

- `5d05916` : Fall-Karte entfernt, `/faelle` leitet auf die Alarmliste

