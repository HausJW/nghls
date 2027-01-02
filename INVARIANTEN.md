# Invarianten

Gilt **ab jetzt für jede Änderung**. Eine Invariante, die nicht geprüft wird,
ist ein Kommentar - deshalb je Regel eine Prüfung und ein Regressionstest.

Prüfer: `werkzeuge/invarianten.py` (Aufruf in `werkzeuge/release_pruefung.sh`).
Rückgabe ungleich 0 heisst: mindestens ein Verstoss.

## Meta-Regel

> NGHLS zeigt im Zweifel „unbekannt / Prüfung fehlgeschlagen" statt einen
> Zustand zu behaupten, den es nicht beweisen kann.

```
Timeout            ≠ keine Schwachstelle
API-Fehler         ≠ keine Daten
leerer Teilabruf   ≠ leerer Bestand
Container läuft    ≠ Dienst funktioniert
kein Scanergebnis  ≠ Port geschlossen
kein Finding       ≠ Risiko null
```

## 1. Persistenter Zustand erst nach bestätigtem Erfolg

Kein Cursor, Wasserstand, Offset, Auftragsstatus oder Zeitstempel darf so
fortgeschrieben werden, dass nicht persistierte Daten übersprungen werden.

Prüfung: Schreibfehler erzwingen - bleiben die Daten beim nächsten Lauf
verfügbar? Wird der Cursor erst nach Erfolg gesetzt? Wird der Offset nur bis
zum verarbeiteten Satz verschoben? Werden Teilfehler eines Bulk berücksichtigt?

Test: Schreiben scheitern lassen, Dienst neu starten, kein Satz verloren.

## 2. Fehler ist niemals „leeres Ergebnis"

„Keine Daten" und „nicht lesbar" sind zwei Zustände.

Prüfung: Gibt eine Exception `[]`, `{}` oder `0` zurück? Wird ein
fehlgeschlagener Scan als „0 offene Ports" gelesen? Ein API-Ausfall als
„0 CVEs"? Eine fehlgeschlagene Suche als „Asset existiert nicht"? Kann ein
leerer Cache einen guten überschreiben?

Test: Quelle ausfallen lassen - der bestehende Zustand darf dadurch nicht als
behoben, leer oder sauber gelten.

## 3. Kein vollständiger Bestand mit festem `size=N`

Prüfung: Wird in Python dedupliziert oder gruppiert, obwohl die Abfrage
begrenzt war? Steht „alle" in der Meldung? Erreicht eine Terms-Aggregation
ihren Deckel?

Lösung: Pagination, `search_after`, Collapse, Composite Aggregation.

Test: N+1 Sätze anlegen, der N+1 muss berücksichtigt werden.

## 4. Eine Identität, eine kanonische ID

Beziehungen über `asset_id`, nicht über Hostname, IP oder Anzeigename.

Prüfung: Wird eine Dokument-ID aus `hostname` gebaut? Wird eine Beziehung
über IP hergestellt, obwohl `asset_id` existiert? Überlebt sie Umbenennen und
IP-Wechsel?

Test: Gerät umbenennen - History, Findings, Inventar, Risiko bleiben beim
selben Asset.

## 5. Pro Index genau definierte Feldsemantik

Ein Konzept, ein Feldname, ein Typ. `@timestamp`/`ts`/`ingested_at`/
`erfasst_am` nicht synonym; `offen`/`open`/`closed`/`behoben` nicht gemischt.

Prüfung: Welches Zeitfeld gilt je Index? Welche Statuswerte? Ist `asset_id`
überall derselbe Typ? Ist das Feld schon `keyword` (dann kein `.keyword`)?
Passt die Query zum Mapping?

Soll: zentrale Tabelle im Code, je Index ein Zeitfeld.

Test: je Index einen Beispieldatensatz gegen alle zentralen Leser.

## 6. Retry erzeugt keine Duplikate

At-least-once **und** idempotent.

Prüfung: Derselbe Batch zweimal? Neustart mitten im Schreiben? Erhöht ein
Retry `occurrences`? Werden dieselben Logs doppelt geschrieben? Sind IDs
deterministisch, wo es fachlich sinnvoll ist?

Test: identischer Input zweimal - gleicher Endstand wie nach einem Lauf.

## 7. „Behoben" braucht positiven Nachweis

Ein Befund wird nur geschlossen, wenn ein erfolgreicher, vollständiger Lauf
belegt, dass die Bedingung nicht mehr besteht. **Nicht** ausreichend: Timeout,
API-Fehler, Containerfehler, leeres Ergebnis nach Exception, abgeschnittener
Bestand, fehlende Berechtigung.

Prüfung vor jedem `behoben`: War die Prüfung erfolgreich? Vollständig? Genau
dieses Asset? War die Quelle erreichbar? Ist das Fehlen bewiesen?

Test: offenen Befund erzeugen, Scanner ausfallen lassen - Befund bleibt offen.
**Wichtigste fachliche Regel des Produkts.**

## 8. Dry-Run verändert absolut nichts

`--trocken`, `-NurPruefen`, `schreiben=False`, Vorschau: kein
OpenSearch-Schreiben, kein Token-Verbrauch, kein Cursor, keine Sperre, keine
Konfiguration, kein Git, keine Datei, kein Dienst.

Test: Zustand vorher/nachher vergleichen (Dokumentstände, Dateihashes) -
identisch.

## 9. Konfiguration hat genau eine Wahrheit

Je Einstellung eine autoritative Quelle; kein stiller Fallback
(`quellen.env` → `.env` → Environment → Hardcode).

Prüfung: Wer schreibt, wer liest, wo liegt die Kopie? Wird sie zur Laufzeit
neu geladen? Gibt es einen zweiten Fallback? Lässt sie sich explizit löschen?

Test: Wert ändern, neu laden, alle Verbraucher sehen denselben Wert.

## 10. Zustandsübergänge atomar und nachvollziehbar

`wartend → läuft → fertig`, `offen → geholt → erledigt`, Einmal-Code →
verbraucht, Release → geprüft → gebaut → veröffentlicht.

Prüfung: Können zwei Prozesse dasselbe Objekt lesen und beide glauben, sie
hätten es? Gibt es `_seq_no`/`_primary_term`, Lock oder atomisches Update? Ist
nach Absturz der Zustand erkennbar? Ist „übernommen" von „erfolgreich beendet"
getrennt? Wird ein verwaister Zwischenzustand erneut verarbeitet?

Test: zwei Worker gleichzeitig - genau einer übernimmt.

## Maschinell geprüft

`werkzeuge/invarianten.py` prüft I2, I3, I4, I5 statisch im Baum:

- **I4** Dokument-IDs aus `hostname`, `asset_id = ip`, Beziehungen über IP.
- **I5** Statusliterale gegen die zentrale Menge; `"open"`/`"offen"`-Mischung
  in Queries; Zeitfelder je Index.
- **I3** jede `"size": N`-Zeile, in deren Funktion keine Pagination steht.
- **I2** `except Exception: pass` und `return []`/`{}` im Umfeld von Lesen.

I1, I6, I9, I10 bleiben Tests (Zustand über Zeit, Idempotenz, Neuladen,
Nebenläufigkeit) - statisch nicht beweisbar.

## Checkliste für jeden Auftrag

```
[ ] 1. Fortschritt erst nach bestätigtem Erfolg?
[ ] 2. Fehler und legitimes Leer getrennt?
[ ] 3. Keine „vollständige" Abfrage mit size=N?
[ ] 4. Beziehungen über kanonische IDs?
[ ] 5. Feldnamen, Status, Zeitfelder, Mapping stimmig?
[ ] 6. Retry/Neustart idempotent?
[ ] 7. „Behoben" nur nach vollständigem Gegenbeweis?
[ ] 8. Dry-Run ohne Seiteneffekte?
[ ] 9. Je Konfiguration eine autoritative Quelle?
[ ] 10. Konkurrierende Übergänge atomar?
```

Je verletzter Invariante: Stelle nennen, Fehler beheben, Regressionstest,
keine fachfremde Architekturänderung.
