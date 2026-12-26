# 0007 - Ausgeliefert wird über Tags, nicht über HEAD

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** -

## Kontext

Entwickelt wird auf einer Instanz, die dem Repo folgt; ausgeliefert wird an
Instanzen, die nur laufen sollen. `aktualisieren.sh` holt Tags (`v0.11.x`),
schreibt `ui/VERSION` und startet die Container neu. Ohne diese Trennung wäre
„irgendein Commit von gestern“ ein Release - und der Fehler wäre erst beim
Kunden sichtbar.

## Entscheidung

Ein Release ist **ein Tag** `v0.11.N`. `HEAD` ist Entwicklungsstand und wird
nicht als Version ausgegeben. `aktualisieren.sh` bringt eine Instanz genau auf
einen Tag; der Upgrade-Pfad ist der Tag, nicht der Branch. Versionsnummer im
Footer ist die Anzeige von `ui/VERSION`.

## Alternativen

- **Branch-basiert (main = stabil).** Verworfen: erlaubt direkte Commits auf
  main und damit Releases, die niemand getaggt hat.
- **Commit-Hash als Version.** Verworfen: nicht sortierbar, nicht sprechbar.

## Folgen

- **Gut:** „welche Version läuft hier?“ ist eine Zeile im Footer, und sie ist
  eindeutig einem Stand zuzuordnen.
- **Schlecht:** jeder Fix braucht einen Tag, auch kleine. Das ist Absicht, kostet
  aber Disziplin.
- **Offen:** Rückrollen auf einen älteren Tag ist nicht beschrieben. Bei
  Datenmodell-Änderungen wäre es nicht bloss ein Neustart.

## Belege

- `aktualisieren.sh`, `git tag --sort=-v:refname` (aktuell `v0.11.72`)
