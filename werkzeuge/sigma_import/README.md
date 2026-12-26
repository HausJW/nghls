# Sigma-Regeln importieren


Ein **Werkzeug für den Entwicklungsrechner**, kein Bestandteil des Containers.
Es liest einen ausgecheckten SigmaHQ-Stand und schreibt daraus Regeldateien in
unser Format. Der Commit-Hash steht in jeder erzeugten Regel.

-11: Der Checkout muss **alle** Verzeichnisse aus `pipeline.yml` holen.

`rules/windows/file/file_event` fehlte hier, obwohl die Pipeline ihn laedt -
das Werkzeug lief also durch und uebersah 250 Datei-Regeln still.

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma /tmp/sigma
cd /tmp/sigma
git sparse-checkout set \
    rules/windows/process_creation \
    rules/linux/process_creation \
    rules/windows/network_connection \
    rules/windows/file/file_event
```

Erst ein Probelauf, der nichts schreibt:

```bash
python3 werkzeuge/sigma_import/import.py \
    --sigma-pfad /tmp/sigma --commit "$(git rev-parse HEAD)" \
    --ziel ui/rules --dry-run
```

Wenn der Probelauf passt, schreiben und messen:

```bash
python3 werkzeuge/sigma_import/import.py --sigma-pfad /tmp/sigma \
    --commit <hash> --ziel ui/rules --messen http://localhost:9200
```

## Was abgebildet wird

`pipeline.yml` nennt die Felder und Modifikatoren. Alles andere fällt **raus** -
nicht halb umschreiben:

| Sigma | unser Feld |
|---|---|
| `Image` | `process` |
| `CommandLine` | `command_line` |
| `ParentImage` | `parent_process` |
| `ParentCommandLine` | `parent_command_line` |
| `OriginalFileName` | `file_name_original` |
| `IntegrityLevel` | `integrity` |
| `TargetFilename` | `file_path` |
| `QueryName` | `dns_query` |

Modifikatoren: `contains`, `startswith`, `endswith`, `all`, `re`.

`all` ist **kein** Substring-Modifikator, sondern eine Sammlung:
`CommandLine|contains|all: [powershell, encodedcommand]` heisst „beide Werte
muessen zutreffen" und wird als `AND` uebersetzt. Eine Werteliste

**ohne** `all` ist eine Alternative und wird `OR`.

Bedingungen: `A and B`, `A or B`, `A and not B`, `1 of sel*`, `all of sel*`.
Alles andere (Registry, Hashes, `gt/lt`, Verschachtelungen) wird aussortiert
und im Trockenlauf mit Grund genannt.

## Freigabe

`max_per_day: 1` steht in jeder Regel. Nach der Messung über sieben Tage:

- **≤ 20 Treffer** → `enabled: true`
- **> 20 Treffer** → `enabled: false` (Trefferzahl steht als `gemessen:` da)
- **0 Treffer** → `enabled: true` (kostet nichts, greift wenn es passiert)

Der Regellader liest `enabled` aus der YAML; der Schalter auf `/rules`
(`RULE_<ID>_ENABLED`) überstimmt sie.

## Lizenz

Die Sigma-Regeln stehen unter **DRL 1.1**. `author`, `sigma_id` und `license`
bleiben in jeder Regel; die Oberfläche zeigt sie an jedem Befund. Ohne
Namensnennung dürfen die Regeln nicht ausgeliefert werden.
