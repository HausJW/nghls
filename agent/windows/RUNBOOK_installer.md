# Installer - was der Agent erwartet

Stand 04.12. **-12**: dieser Text beschrieb noch den alten Token-Ablauf

(„nghls-token.txt vom Server eingesetzt"). Seit legt der Server einen

**Einmal-Code** ins Zip; der Installer loest ihn gegen ein Geraete-Token.

## Was fertig ist (`agent/windows/`)

| Datei | Was sie tut |
|---|---|
| `Install-nghls.cmd` | Doppelklick-Einstieg, prueft Adminrechte und den Code, ruft `install.ps1` mit Windows PowerShell 5.1 |
| `install.ps1` | die Arbeit: Paket pruefen, Code einloesen, Dateien legen, Sysmon (optional), Aufgabe anlegen, Nachweise, `-Uninstall`, `-NurPruefen` |
| `nghls-host-agent.ps1` | der Sammler (Sysmon + 4688) |
| `nghls-inventory.ps1` | Pakete, Ports, Benutzer, Dienste fuer das Inventar |
| `maskierung.ps1` | Geheimnisse aus Befehlszeilen entfernen |
| `nghls-sysmon.xml` | schmale Sysmon-Konfiguration (1, 3, 11, 22) |

## Was das Zip enthalten muss

Alle sechs Dateien oben, dazu **zwei** Textdateien vom Server:

```
nghls-einmalcode.txt   <- Einmal-Code, 15 Minuten gueltig, EINMAL nutzbar
nghls-endpunkt.txt     <- z. B. http://10.0.20.80:8090/ingest/host
```

Fehlt eine der fuenf Programmdateien, bricht der Installer **vor** dem
Einloesen ab; der Code bleibt dann gueltig.


## Ablauf

1. `Install-nghls.cmd` als Administrator starten. Der Code kann auch als
   erster Parameter mitgegeben werden: `Install-nghls.cmd -Code <CODE>`.
2. Der Installer prueft das Paket, loest den Code ein
   (`POST /api/agenten/einloesen`) und erhaelt ein **Geraete-Token**.
   Dieses Token ist kein Einmal-Code mehr und bleibt auf dem Rechner.
3. Dateien nach `C:\ProgramData\nghls`, Rechte: Token nur SYSTEM/Admins.
4. Optional Sysmon (`-MitSysmon`). Ohne Angabe kommen Prozessstarts aus der
   4688-Ueberwachung, die der Installer einschaltet.
5. Aufgabe `nghls Host Agent` (SYSTEM, beim Start).

`-Uninstall` entfernt Aufgabe, Sysmon (nur wenn von uns), und **alle**
Dateien in `C:\ProgramData\nghls`.

## -NurPruefen

Sagt, was passieren wuerde. **Verbraucht keinen Einmal-Code**.


## Gerätetokens

Seit dem Einmal-Code-Ablauf bekommt jeder PC sein eigenes Geraete-Token.
Der Server legt es beim Einloesen an. Ein gemeinsames Token aus
`INGEST_TOKEN` gibt es fuer Agenten nicht mehr - wer das annimmt, baut
wieder einen Sammelpunkt, an dem ein verlorenes Laptop alle Sammler
betrifft.
