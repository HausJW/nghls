# Prüfmodule - Mutationsnachweise


Die vier Module aus prüfen Verhalten, nicht Quelltext. Nachgewiesen:

Wird die geprüfte Funktion entfernt oder verfälscht, wird das Modul rot.

| Modul | Mutation | Ergebnis |
|---|---|---|
| `test_t360_quellen_speichern` | `einrichtung_mod.quellen_schreiben(schreiben)` im env-Zweig entfernt | `FEHL Werte trotz Fehlpruefung gespeichert` (u. a.) |
| `test_t361_anker` | Anker `#quelle-<kind>` aus dem Redirect entfernt | `FEHL Quelle: 303 mit #quelle-pihole` |
| `test_t362_datenherkunft` | `ui/assets.py` auf den Stand vor (`3966d0f^`) | `AttributeError: module 'assets' has no attribute 'datenherkunft'` |

| `test_t366_veraltet` | `ui/assets.py` auf den Stand vor (`3966d0f`) | `AttributeError: module 'assets' has no attribute 'VERALTET_S'` |


## Wie nachweisen

```bash
# / : alten Stand einsetzen, Modul laufen lassen, zurücksetzen

git show 3966d0f^:ui/assets.py > ui/assets.py # 

git show 3966d0f:ui/assets.py > ui/assets.py # 

python -m unittest tests.test_t362_datenherkunft   # bzw. test_t366_veraltet
git checkout -- ui/assets.py

# / : Mutation im Quelltext, Bild bauen, Modul im Container

# (die Tests sprechen die Anwendung über den Testclient an)
```

## Tranche 2: Quelltext-Prüfungen → Verhalten (03.12.)

- `test_t132_auftrag_cve` rendert `agent.html` mit drei Zeilen (Knopf,
  gesperrter Knopf, ohne Agent) und prüft die Texte im HTML.
- `test_agent_versionen` rendert dieselbe Seite mit den OS-Zeilen und prüft
  Tabelle, Formularfelder und „nicht gebaut".
- `test_t362_datenherkunft` rendert die Asset-Liste und prüft die Marken.
- `test_t366_veraltet` prüft die 24-h-Schwelle als Verhalten; die Marke im
  Detail bleibt zusätzlich als Vorlagenziel (ohne die halbe Anwendung nicht
  renderbar).

Bewusst strukturell geblieben, weil es ohne die vollständige Seite keine
Laufzeitbeobachtung gibt:

- `test_baseline_karte`: rendert die Teilvorlage; die Einbindung in
  `asset_detail.html` und die CSS-Klassen werden am Ziel geprüft.
- `test_i18n`: Katalogdaten und die echte Middleware (Verhalten).
- `test_ui_konsistenz`: Fußzeilen-Einbindung über alle Vorlagen.

## Regeln für neue Module

- Vom Bestand ausgehen, nicht von den neuesten Verkehrszeilen.
- Fehlende Daten sind ein sichtbarer Übersprung (`OK (übersprungen, Grund)`),
  kein `FEHL`.
- Höchstens 200 Dokumente lesen, wenn „alle" gemeint ist - sonst paginieren
  oder eine bewusst kleine Fixture anlegen.
- Wer schreibt, räumt am Ende auf oder nutzt ein eigenes `DATA_DIR`.
