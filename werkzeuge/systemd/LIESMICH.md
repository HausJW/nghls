# Werkzeuge - Auftragsabholer


Die Oberfläche (ndr-ui) hat **kein git, kein Repo und keinen Docker-Socket**
- gemessen am 30.11.2026:

```
which git              -> nichts
/repo/.git             -> fehlt
/app/aktualisieren.sh  -> fehlt
docker.sock            -> nicht gemountet
```

Deshalb löst sie Updates **nicht selbst** aus, sondern schreibt einen
Auftrag nach `ndr-system` (Index `host_auftrag`). Dieses Programm holt ihn
ab und führt ihn aus.

## Warum nicht der Docker-Socket in der UI

Wer den Socket schreiben darf, ist root. Die UI ist der Dienst, den ein
Nutzer über HTTP anspricht. Diese beiden gehören nicht in einen Container.

## Ausführungskontext

Der Abholer läuft als **der Benutzer, dem das Repo gehört**, nicht als root:
nur dieser Benutzer hat den Gitea-Key und das Repo. Gemessen: als root
scheitert `git fetch` an `Host key verification failed`.

-7: Der Docstring in `host_auftrag_abholer.py` behauptete "läuft als

root". Das ist falsch und in Punkt 1 korrigiert.


## Installation - der normale Weg

```bash
./werkzeuge/einrichten.sh
```

`einrichten.sh` erledigt alles, was zu einem Timer dazugehört:

- **Benutzerdienst** unter `~/.config/systemd/user` (`de.nghls.auftrag.timer`)
- **Linger prüfen bzw. setzen** - ohne Linger endet der Timer mit der Sitzung
- **Docker-Gruppe im Benutzer-Manager prüfen** (eine Sitzung hat sie, der
  Dienst nicht)
- **Cron-Fallback**, wenn kein Benutzer-systemd da ist

-1/5: Hier stand früher `sudo cp … /etc/systemd/system/` und

`sudo systemctl enable --now`. Das ist **nicht** der Weg, den dieses Projekt
geht - es ist ein Benutzerdienst, kein systemweiter.

### Nur als Ausnahme: systemweite Units

Wer den Abholer ausdrücklich als Systemdienst betreiben will, kann die
Vorlagen erzeugen lassen. Zwei Dinge sind dann Handarbeit:

```bash
./werkzeuge/einrichten.sh --system-vorlagen /tmp/nghls-units
# Nur bei systemweiter Installation, nicht der Normalweg:
sudo cp /tmp/nghls-units/*.service /tmp/nghls-units/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now de.nghls.auftrag.timer
```

Die Vorlagen tragen die Platzhalter `@BENUTZER@` und `@PFAD@`;
`--system-vorlagen <ziel>` setzt sie ein. Linger, Docker-Gruppe und der
Cron-Fallback aus `einrichten.sh` entfallen dabei - sie gelten für den
Benutzerdienst.

## Was erlaubt ist

`WAS_ERLAUBT = {"update", "feed"}`. Aus dem Auftrag fließt **kein Feld in
eine Befehlszeile** - `was` ist ein Wort aus dieser Liste, alles andere
wird verworfen.

| Aktion | Was passiert |
|---|---|
| `update` | `bash aktualisieren.sh` im Repo |

| `feed`   | `docker compose exec -T ndr-scanner python /app/feeds_nvd.py` |

-3: Hier stand `python3 scanner/feeds_laden.py`. Der Abholer startet

`scanner/feeds_nvd.py`, und seit im **Scanner-Container** - auf dem

Host fehlen die Pakete.

## Prüfen

Benutzerdienst (normal):

```bash
systemctl --user list-timers de.nghls.auftrag.timer
journalctl --user -u de.nghls.auftrag.service -n 20
```

Systemdienst (nur bei der Ausnahme oben):

```bash
sudo systemctl list-timers de.nghls.auftrag.timer
sudo journalctl -u de.nghls.auftrag.service -n 20
```

Cron-Fallback (kein Benutzer-systemd): der Eintrag ruft den Abholer jede
Minute, die Ausgabe geht nach `/dev/null`. Nachsehen lässt sich das über
cron selbst:

```bash
crontab -l | grep host_auftrag_abholer
journalctl -u cron -n 40 | grep host_auftrag_abholer
```

## Was passiert mit einem abgebrochenen Auftrag

Der Abholer nimmt einen Auftrag in einer bedingten Schreiboperation an
(`if_seq_no` + `if_primary_term`); ein zweiter Abholer bekommt 409 und
lässt ihn. Danach läuft die Arbeit, danach wird das Ergebnis geschrieben.

Die Statuswerte sind:

```
offen -> geholt -> laeuft -> erfolgreich / fehlgeschlagen
```

`erledigt` wird erst am **Ende** gesetzt, also bei `erfolgreich` oder
`fehlgeschlagen`. -4: Früher stand hier, ein nicht ausgeführter

Auftrag bleibe mit `erledigt: false` liegen - das galt für den Stand vor
, als `erledigt: true` vor der Arbeit gesetzt wurde.


Bleibt ein Auftrag auf `laeuft` stehen (Abholer mit `kill -9` beendet,
Stromausfall), meldet ihn der nächste Lauf über `_haengende_raeumen()` als
**fehlgeschlagen**, sobald `NGHLS_AUFTRAG_FRIST_MIN` (120 Minuten)
überschritten ist. Mit dem Hinweis "hängt seit … (Abholer abgebrochen?)".

Ein Auftrag, der beim nächsten Takt noch `offen` ist, wird geholt.
