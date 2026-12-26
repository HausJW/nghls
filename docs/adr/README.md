# Architektur-Entscheidungen (ADR)

Hier steht, **warum** etwas so gebaut ist - nicht was es tut. Der Code und die
Tests sagen, was passiert; ein ADR sagt, welche Alternative verworfen wurde und
was wir dafür in Kauf nehmen.

Format: MADR in Kurzform (Nygard-Schnittmenge). Eine Seite, fünf Abschnitte,
kein Bewertungsraster.

## Wann ein ADR geschrieben wird

Immer dann, wenn eine der drei Bedingungen zutrifft:

1. Die Entscheidung wäre später **teuer zu ändern** (Datenmodell, Zählweise, Auslieferung).
2. Sie wurde **schon einmal erklärt** - im Chat, im Ticket oder im Commit.
3. Ein Agent oder ein neuer Mitleser würde sie sonst **falsch „korrigieren“**.

Für Farben, Abstände und einzelne Texte gibt es kein ADR.

## Lebenszyklus

- `proposed` - steht zur Debatte, noch nicht umgesetzt.
- `accepted` - gilt.
- `superseded by ADR-NNNN` - ersetzt. Der alte Text bleibt **unverändert** stehen;
  die Begründung, warum er nicht mehr gilt, steht im neuen ADR.
- `deprecated` - gilt nicht mehr, ohne Nachfolger.

Eine Entscheidung wird nie rückwirkend umgeschrieben. Sonst verliert der Log
seine einzige Aufgabe: zu zeigen, was man zum Zeitpunkt der Entscheidung wusste.

## Aufbau einer Datei

`NNNN-kurzer-titel.md`, vierstellig, fortlaufend, keine Lückenfüller.
Vorlage: [0000-template.md](0000-template.md).

## Index

| Nr. | Titel | Status |
|-----|-------|--------|
| [0001](0001-alarm-statt-fall.md) | Alarm statt Fall - eine Regel über Geräte | accepted |
| [0002](0002-risiko-gedeckelt.md) | Risikopunkte bei 100 gedeckelt | accepted |
| [0003](0003-zwischenspeicher.md) | Übersicht 300 s zwischenspeichern, alle 240 s vorwärmen | accepted |
| [0004](0004-asset-liste.md) | Asset-Liste: eine Zeile je Gerät | accepted |
| [0005](0005-update-kein-alarm.md) | Updates sind kein Alarm, Sicherungen schon | accepted |
| [0006](0006-rohdaten-tab.md) | Rohdaten heisst Stammdaten und Korrekturen | accepted |
| [0007](0007-release-ueber-tags.md) | Ausgeliefert wird über Tags, nicht über HEAD | accepted |
| [0008](0008-kleine-netze-zuerst.md) | Kleine Netze zuerst: FRITZ!Box und Pi-hole sind vollwertig | accepted |
