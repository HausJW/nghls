# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
<#
.SYNOPSIS
    : Installiert den NDR-Host-Agent auf einem Windows-PC.


.DESCRIPTION
    Wird von Install-nghls.cmd gestartet (Rechtsklick, Als Administrator).
    Tut genau das, was in T28_Auftrag.md unter "Der Installer" steht.

    Was er NICHT tut: Firewall aendern, Defender-Ausnahmen eintragen,
    neu starten, nach draussen telefonieren (ausser dem Testereignis).

.PARAMETER Uninstall
    Aufgabe entfernen, Sysmon deinstallieren (nur wenn wir es installiert
    haben), Token-Dateien loeschen.

.PARAMETER NurPruefen
    Nichts aendern, nur sagen was passieren wuerde.

.EXAMPLE
    .\install.ps1
    .\install.ps1 -NurPruefen
    .\install.ps1 -Uninstall
#>
param(
    [switch]$Uninstall,
    [switch]$NurPruefen,
    # der Einmal-Code. Ohne ihn wird nghls-einmalcode.txt gelesen.

    [string]$Code = "",
    # -5: GEMESSEN - `if (-not $WeiterTrotz) { exit 1 }` stand im

    # Skript, aber die Variable existierte nirgends. `-not $null` ist
    # $true, also brach der Installer nach einem Sysmon-Nachweisfehler
    # IMMER ab - mit leerer Meldung.
    # Jetzt ein echter Schalter: er ist standardmaessig aus (Abbruch),
    # wer trotz Fehler weiter will, setzt ihn bewusst.
    [switch]$WeiterTrotz,
    # Sysmon ist optional. Ohne diesen Schalter wird es nicht

    # angefasst - Prozessstarts kommen aus dem Sicherheitsprotokoll.
    [switch]$MitSysmon
)

$ErrorActionPreference = "Stop"

$SkriptOrdner  = Split-Path -Parent $MyInvocation.MyCommand.Path
$ZielOrdner    = "C:\ProgramData\nghls"
$AufgabenName  = "nghls Host Agent"
$SysmonZiel    = Join-Path $ZielOrdner "sysmon64.exe"
$SysmonConfig  = Join-Path $ZielOrdner "nghls-sysmon.xml"

# die ausgelieferte Fassung des Sysmon-Profils daneben legen. Der

# Agent vergleicht sie mit der installierten und meldet "aktuell" oder
# "veraltet". Ohne diese Kopie waere die Antwort immer "unbekannt".
$SysmonPaket = Join-Path $ZielOrdner "nghls-sysmon.paket.xml"
$AgentZiel     = Join-Path $ZielOrdner "nghls-host-agent.ps1"
$MaskierZiel   = Join-Path $ZielOrdner "maskierung.ps1"
$TokenDatei    = Join-Path $ZielOrdner "nghls-token.txt"
$EndpunktDatei = Join-Path $ZielOrdner "nghls-endpunkt.txt"
$Marke         = "NGHLS_SYSMON_VON_UNS"     # merkt sich, ob WIR Sysmon installiert haben

function Sag($text, $farbe = "Gray") { Write-Host $text -ForegroundColor $farbe }
function Ok($text)    { Write-Host "  OK    $text" -ForegroundColor Green }
function Warn($text)  { Write-Host "  HINWEIS $text" -ForegroundColor Yellow }
function Fehler($text){ Write-Host "  FEHLER $text" -ForegroundColor Red }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------- Abmelden
function Remove-Alles {
    Sag "`n=== nghls-Agent entfernen ===" "Cyan"

    $aufgabe = Get-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue
    if ($aufgabe) {
        if ($NurPruefen) {
            Sag "  wuerde die Aufgabe '$AufgabenName' loeschen"
        } else {
            Stop-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $AufgabenName -Confirm:$false
            Ok "Aufgabe '$AufgabenName' entfernt"
        }
    } else {
        Warn "Aufgabe '$AufgabenName' war nicht vorhanden"
    }

    # Sysmon nur entfernen, wenn WIR es installiert haben.
    $unsere = Join-Path $ZielOrdner $Marke
    if ((Test-Path $SysmonZiel) -and (Test-Path $unsere)) {
        if ($NurPruefen) {
            Sag "  wuerde Sysmon deinstallieren (von uns installiert)"
        } else {
            try {
                & $SysmonZiel -u force 2>&1 | Out-Null
                Ok "Sysmon deinstalliert"
            } catch {
                Warn "Sysmon-Deinstallation meldete: $($_.Exception.Message)"
            }
        }
    } elseif (Test-Path $SysmonZiel) {
        Warn "Sysmon war schon vorher da - bleibt installiert"
    }

    # -10: GEMESSEN - sysmon64.exe, nghls-sysmon.paket.xml und die

    # Marke NGHLS_SYSMON_VON_UNS blieben liegen. "Dateien entfernt" stand
    # trotzdem da. Jetzt: alles loeschen, dann NACHSEHEN, ob der Ordner
    # leer ist, und nur dann OK melden.
    foreach ($f in @($TokenDatei, $EndpunktDatei, $AgentZiel, $MaskierZiel,
                     $SysmonConfig, $SysmonPaket, $SysmonZiel, $unsere,
                     (Join-Path $ZielOrdner "nghls-inventory.ps1"),
                     (Join-Path $ZielOrdner "ndr-inventar-stand.json"))) {
        if (Test-Path $f) {
            if ($NurPruefen) { Sag "  wuerde loeschen: $f" }
            else { Remove-Item $f -Force -ErrorAction SilentlyContinue }
        }
    }
    if (-not $NurPruefen) {
        $rest = @()
        if (Test-Path $ZielOrdner) {
            $rest = @(Get-ChildItem -Path $ZielOrdner -Force -ErrorAction SilentlyContinue)
        }
        if ($rest.Count -eq 0) {
            Ok "Dateien entfernt ($ZielOrdner ist leer)"
        } else {
            Warn "$($rest.Count) Datei(en) blieben in ${ZielOrdner}:"
            foreach ($r in $rest) { Sag "    $($r.Name)" }
        }
    }
    Sag "`nFertig. Sysmon-Konfiguration bleibt in der Registry, falls du sie pruefen willst." "Cyan"
}

# ---------------------------------------------------------------- Hauptteil
Sag "=====================================" "Cyan"
Sag " nghls Host-Agent - Installation" "Cyan"
Sag "=====================================" "Cyan"
if ($NurPruefen) { Sag "(NurPruefen: es wird nichts geaendert)" "Yellow" }

if (-not (Test-Admin)) {
    Fehler "Keine Administratorrechte."
    Sag ""
    Sag "  Rechtsklick auf Install-nghls.cmd"
    Sag "  -> 'Als Administrator ausfuehren'"
    Sag ""
    if (-not $NurPruefen) { exit 1 }
    Warn "Fahre trotzdem fort, weil -NurPruefen gesetzt ist (nur Anzeige)"
}

if ($Uninstall) { Remove-Alles; return }

# --- 1. Schon installiert? ---
$schonDa = $null -ne (Get-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue)
if ($schonDa -and -not $NurPruefen) {
    Sag "`nDer Agent ist schon installiert." "Yellow"
    $antwort = Read-Host "  Neu installieren? (j/n)"
    if ($antwort -notmatch '^[jJ]') {
        Sag "  Abgebrochen, nichts geaendert."
        return
    }
    Stop-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $AufgabenName -Confirm:$false
    Ok "alte Aufgabe entfernt"

    # Auch laufende Prozesse beenden. Gemessen 01.12.: Testrechner

    # meldete abwechselnd 0.10.1 und 0.10.4 - zwei Agenten parallel, beide
    # mit demselben Geraetetoken. Eine geloeschte Aufgabe beendet keinen
    # laufenden Prozess.
    $alte = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
              Where-Object { $_.CommandLine -match "nghls-host-agent" -and
                             $_.ProcessId -ne $PID })
    if ($alte.Count -gt 0) {
        Warn "$($alte.Count) laufender Agent(en) gefunden - werden beendet"
        foreach ($x in $alte) {
            try {
                Stop-Process -Id $x.ProcessId -Force -ErrorAction Stop
                Sag "  beendet: PID $($x.ProcessId)"
            } catch {
                Warn "  PID $($x.ProcessId): $($_.Exception.Message)"
            }
        }
        Start-Sleep -Seconds 2
    }

    # Gegenprobe: laeuft jetzt noch einer, den wir nicht kennen?
    $rest = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
              Where-Object { $_.CommandLine -match "nghls-host-agent" -and
                             $_.ProcessId -ne $PID })
    if ($rest.Count -gt 0) {
        Fehler "Es laufen noch $($rest.Count) Agent(en) - die Installation ist nicht eindeutig."
        foreach ($x in $rest) { Sag "  PID $($x.ProcessId): $($x.CommandLine)" }
        Sag "  Bitte von Hand beenden, dann erneut installieren."
        exit 1
    }
    Ok "kein alter Agent mehr aktiv"
}

# --- 2. Zielordner ---
if (-not $NurPruefen) {
    New-Item -ItemType Directory -Path $ZielOrdner -Force | Out-Null
    Ok "Zielordner: $ZielOrdner"
}

# --- 3. Token und Endpunkt ---
# /: Der Endpunkt gehoert VOR den Einloese-Schritt. Vorher stand er

# danach, und `$Endpunkt` war beim Einloesen leer - daraus wurde
# "/api/agenten/einloesen" ohne Host, und `Invoke-RestMethod` sagte
# "Hostname konnte nicht analysiert werden".
#
# Eine Schreibweise: `$Endpunkt` (gross), wie im Rest des Skripts.
# Die Pfade VOR ihrer Verwendung. `Test-Path $null` ist immer

# false - mit den Zuweisungen weiter unten wurde die Endpunkt-Datei nie
# gelesen.
$quelleEinmal = Join-Path $SkriptOrdner "nghls-einmalcode.txt"
$quelleToken = Join-Path $SkriptOrdner "nghls-token.txt"   # Altbestand
$quelleEndpunkt = Join-Path $SkriptOrdner "nghls-endpunkt.txt"

$Endpunkt = $env:NGHLS_ENDPUNKT
if (Test-Path $quelleEndpunkt) {
    $e = (Get-Content $quelleEndpunkt -Raw).Trim()
    if (-not [string]::IsNullOrWhiteSpace($e)) { $Endpunkt = $e }
}
if ([string]::IsNullOrWhiteSpace($Endpunkt)) {
    Fehler "Kein Endpunkt gesetzt."
    Sag "  Erwartet: http://<server>:8090/ingest/host"
    Sag "  In der Datei nghls-endpunkt.txt neben dem Installer,"
    Sag "  oder als Umgebungsvariable NGHLS_ENDPUNKT."
    Sag "  Auf der Agentenseite holen: /agent -> Paket herunterladen."
    exit 1
}

# -6/7: GEMESSEN - fehlende Pflichtdateien wurden im Abschnitt

# "Dateien" nur mit `continue` uebersprungen, und zwar NACH dem
# Einloesen. Ergebnis: Code verbrannt, Aufgabe angelegt, Agent
# gestartet - ohne die Datei, die er braucht.
#
# Jetzt: das Paket wird VOR dem Einloesen vollstaendig geprueft.
# Fehlt etwas, wird abgebrochen, bevor irgendein POST rausgeht und
# der Code ungueltig wird.
$PflichtDateien = @(
    "nghls-host-agent.ps1",
    "maskierung.ps1",
    "nghls-inventory.ps1",
    "nghls-sysmon.xml"
)
$fehlend = @()
foreach ($pf in $PflichtDateien) {
    $voll = Join-Path $SkriptOrdner $pf
    if (-not (Test-Path $voll)) { $fehlend += "$pf (fehlt)" }
    elseif ((Get-Item $voll).Length -eq 0) { $fehlend += "$pf (leer)" }
}
if ($fehlend.Count -gt 0) {
    Fehler "Das Paket ist unvollstaendig - Installation abgebrochen:"
    foreach ($fz in $fehlend) { Sag "    $fz" }
    Sag ""
    Sag "  Der Einmal-Code wurde NICHT verbraucht und bleibt gueltig." "Yellow"
    Sag "  Bitte das komplette Zip entpacken und erneut starten." 
    exit 1
}
Ok "Paket vollstaendig ($($PflichtDateien.Count) Dateien)"

# Seit enthaelt das Paket einen EINMAL-Code, keinen

# Master-Token. Der Code wird hier gegen ein Geraete-Token getauscht.
# (Die Pfade stehen oben bei der Endpunkt-Aufloesung -.)


# Einmal-Code zuerst, dann Altbestand, dann Parameter.

$einmalCode = ""
if ($Code) {
    $einmalCode = $Code.Trim()
} elseif (Test-Path $quelleEinmal) {
    $einmalCode = (Get-Content $quelleEinmal -Raw).Trim()
} elseif (Test-Path $quelleToken) {
    # Altbestand: ein bereits entpacktes Paket aus der Zeit vor.

    # Auch das ist ein Einmal-Code, kein Master - die Datei wurde nie mit
    # einem Geraete-Token ausgeliefert.
    $einmalCode = (Get-Content $quelleToken -Raw).Trim()
}

if (-not $einmalCode) {
    # Hier fehlte `exit 1`. Der Installer lief weiter, schickte einen

    # leeren Code und zeigte drei Folgefehler, die alle denselben Grund
    # hatten. Ein Fehler, der weiterlaeuft, erzeugt eine Kette.
    Fehler "Kein Einmal-Code gefunden - die Installation braucht einen."
    Sag ""
    Sag "  So holst du ihn:" "Yellow"
    Sag "    1. Im Browser anmelden:  http://<server>:8090/    (Passwort setzen,"
    Sag "       falls noch keins da ist)"
    Sag "    2. Dann:  /agent  ->  Knopf ""Einmal-Code"" "
    Sag "    3. Den Code kopieren und hier einsetzen:"
    Sag "         Install-nghls.cmd -Code <CODE>"
    Sag ""
    Sag "  Ohne Anmeldung gibt es keinen Code - das ist Absicht."
    Sag "  Der Code gilt 15 Minuten und genau einmal."
    exit 1
}
# Einloesen. Den Code NICHT als Token uebernehmen - der Server

# antwortet damit 401, und der Agent liefe stumm ohne Daten.
$token = ""
if ($NurPruefen) {
    # -1: GEMESSEN - der POST auf /api/agenten/einloesen stand

    # NICHT unter `if (-not $NurPruefen)`. Ein Pruefmodus verbrannte
    # damit den Einmal-Code und hinterliess einen abgelaufenen Code
    # beim naechsten echten Lauf.
    Sag ""
    Sag "  (NurPruefen: Einloesen uebersprungen - der Code wurde NICHT verbraucht)" "Yellow"
    $token = "<uebersprungen>"
} else {
try {
    $basisAuftrag = $Endpunkt -replace "/ingest/host$", ""
    $koerper = @{ token = $einmalCode; hostname = $env:COMPUTERNAME } |
        ConvertTo-Json -Compress
    $antwort = Invoke-RestMethod -Uri "$basisAuftrag/api/agenten/einloesen" `
        -Method Post -ContentType "application/json" -TimeoutSec 30 `
        -Body ([System.Text.Encoding]::UTF8.GetBytes($koerper))
    $token = [string]$antwort.geraete_token
    if (-not $token -and $antwort.token) { $token = [string]$antwort.token }
} catch {
    # Den Grund aus der Antwort lesen, nicht nur den HTTP-Code.

    # Vorher stand hier "(400) Ungueltige Anforderung" - wahr, aber nutzlos.
    $grund = $_.Exception.Message
    $code = $null
    try {
        $code = [int]$_.Exception.Response.StatusCode
    } catch { }
    try {
        $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
        $rumpf = $sr.ReadToEnd()
        $j = $rumpf | ConvertFrom-Json
        if ($j.grund) { $grund = [string]$j.grund }
    } catch { }

    Fehler "Einmal-Code nicht einloesbar: $grund"

    # Nach HTTP-Code sortiert sagen, was zu tun ist - nicht einen Satz fuer
    # alle Faelle.
    switch ($code) {
        401 {
            Sag "  Der Server verlangt eine Anmeldung. Der Code wird nur"
            Sag "  ausgestellt, wenn du im Browser angemeldet bist."
            Sag "  Im Browser anmelden: http://<server>:8090/"
        }
        404 {
            Sag "  Diesen Code kennt der Server nicht."
            Sag "  Vielleicht ein alter Code, oder ein Tippfehler."
        }
        409 {
            Sag "  Dieser Code wurde schon benutzt. Ein Code gilt genau einmal."
        }
        410 {
            Sag "  Dieser Code ist abgelaufen (15 Minuten)."
        }
        400 {
            Sag "  Der Code war leer oder unbrauchbar."
            Sag "  Auf der Agentenseite einen neuen holen: /agent -> Einmal-Code."
        }
        default {
            if ($code) { Sag "  HTTP $code." }
        }
    }
    Sag "  Neuen Code holen: /agent -> Einmal-Code."
}

}

if (-not $NurPruefen -and -not $token) {
    # Wenn wir hier ankommen, hat der Server 200 geantwortet, aber

    # kein `geraete_token` mitgeschickt. Das ist ein Serverfehler, kein
    # Bedienfehler - und soll es auch sagen.
    Fehler "Der Server hat geantwortet, aber kein Geraete-Token mitgeschickt."
    Sag "  Das ist ein Fehler auf der Serverseite, nicht bei dir."
    Sag "  Der Einmal-Code wurde dabei vermutlich verbraucht - auf der"
    Sag "  Agentenseite einen neuen holen."
    exit 1
}

# Der Endpunkt wird oben (Block 3) aufgeloest. Hier nur noch die

# Anzeige fuer -NurPruefen - keine zweite Zuweisung, sonst laufen zwei
# Schreibweisen auseinander.

if ($NurPruefen) {
    Sag "`n  Token:    vorhanden ($($token.Length) Zeichen)"
    Sag "  Endpunkt: $Endpunkt"
}

# --- 4. Sysmon ---
Sag "`n=== Sysmon ===" "Cyan"
$sysmonLaeuft = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
$sysmonInstalliert = $null -ne $sysmonLaeuft

function Test-SysmonEventID1 {
    # Kommt EventID 1 wirklich an? Probelauf, kein Dienststatus.

    #
    # -9: GEMESSEN - akzeptiert wurde JEDES EventID 1 mit neuerer

    # RecordId. Lief waehrend der Probe irgendein fremder Prozess, war die
    # Probe gruen, ohne dass der Probelauf selbst angekommen war.
    #
    # Jetzt: der Probelauf traegt eine eigene Kennung im Kommandozeilen-
    # Argument. Angenommen wird nur ein Ereignis, dessen Image auf
    # cmd.exe endet UND dessen Kommandozeile die Kennung enthaelt.
    $vorher = 0
    try {
        $letzte = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" `
            -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($letzte) { $vorher = [long]$letzte.RecordId }
    } catch { }
    $kennung = "nghls-probe-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    try { & cmd.exe /c "echo $kennung" 2>&1 | Out-Null } catch { }
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $treffer = Get-WinEvent -FilterHashtable @{
                LogName = "Microsoft-Windows-Sysmon/Operational"; ID = 1
                StartTime = (Get-Date).AddMinutes(-2)
            } -MaxEvents 50 -ErrorAction Stop
        } catch { continue }
        foreach ($e in $treffer) {
            if ([long]$e.RecordId -le $vorher) { continue }
            # Felder des Ereignisses lesen: Image und CommandLine.
            $image = ""
            $cmd = ""
            try {
                $xmlE = [xml]$e.ToXml()
                foreach ($d in $xmlE.Event.EventData.Data) {
                    if ($d.Name -eq "Image") { $image = [string]$d.'#text' }
                    if ($d.Name -eq "CommandLine") { $cmd = [string]$d.'#text' }
                }
            } catch { continue }
            if ($image -notmatch 'cmd\.exe$') { continue }
            if ($cmd -notmatch [regex]::Escape($kennung)) { continue }
            return @{ ok = $true; grund = "EventID 1 kommt an (RecordId $($e.RecordId), eigener Probelauf)" }
        }
    }
    return @{ ok = $false; grund = "kein EventID 1 zu unserem Probelauf ($kennung) nachgewiesen" }
}

if (-not $MitSysmon) {
    Sag "  uebersprungen (Prozessstarts kommen aus dem Sicherheitsprotokoll)"
    Sag "  mit -MitSysmon werden zusaetzlich Datei- und DNS-Ereignisse erfasst"
} elseif ($sysmonInstalliert) {
    # "laeuft schon, wird nicht ueberschrieben" war eine Annahme ohne

    # Nachweis. Gemessen 01.12.: Sysmon lief, die Vorlage griff nicht, und
    # niemand merkte es. Jetzt wird die Konfiguration GELADEN und das
    # Ergebnis GEPRUEFT.
    if (-not $NurPruefen) {
        # Das echte Programm: aus dem Dienst, nicht aus dem Ordner.
        $sysmonExe = $null
        try {
            $pfadDienst = (Get-CimInstance Win32_Service -Filter "Name='Sysmon64'" -ErrorAction Stop).PathName
            if ($pfadDienst) {
                $pfadDienst = $pfadDienst.Trim('"')
                if ($pfadDienst -match '^(?<exe>.+?\.exe)') { $pfadDienst = $Matches['exe'] }
                if (Test-Path $pfadDienst) { $sysmonExe = $pfadDienst }
            }
        } catch { }
        if (-not $sysmonExe) {
            $sysmonExe = $SysmonZiel
            if (-not (Test-Path $sysmonExe)) { $sysmonExe = $null }
        }

        if (-not $sysmonExe) {
            Fehler "Sysmon laeuft, aber sysmon64.exe ist nicht auffindbar."
            Sag  "  Ohne das Programm kann die Vorlage nicht geladen werden."
        } else {
            Ok "Sysmon gefunden: $sysmonExe"
            try {
                # -2: GEMESSEN - hier wurde die neue Konfiguration

                # nur nach $SysmonPaket kopiert, geladen aber `-c
                # $SysmonConfig`, also die ALTE. Ein bestehendes System
                # behielt damit seine alte Filterliste.
                # Jetzt: erst nach $SysmonConfig (dort liest Sysmon beim
                # Load), die Kopie nach $SysmonPaket bleibt fuer den
                # Versionsvergleich des Agenten.
                $vorlageNeu = Join-Path $SkriptOrdner "nghls-sysmon.xml"
                if (Test-Path $vorlageNeu) {
                    Copy-Item -Path $vorlageNeu -Destination $SysmonConfig -Force -ErrorAction SilentlyContinue
                    Copy-Item -Path $vorlageNeu -Destination $SysmonPaket -Force -ErrorAction SilentlyContinue
                } else {
                    Fehler "Vorlage nghls-sysmon.xml fehlt im Paket"
                }
                $altEAP2 = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                $ladeAus = (& $sysmonExe -c $SysmonConfig 2>&1 | Out-String)
                $ladeCode = $LASTEXITCODE
                $ErrorActionPreference = $altEAP2
                # -4: GEMESSEN - $ladeCode wurde gespeichert und

                # dann trotzdem $LASTEXITCODE geprueft. Zwischen den
                # beiden Zeilen kann $LASTEXITCODE kippen.
                if ($ladeCode -eq 0) {
                    Ok "Konfiguration geladen: $SysmonConfig"
                } else {
                    Fehler "Konfiguration nicht geladen (Code $ladeCode)"
                }
            } catch {
                Fehler "Konfiguration nicht geladen: $($_.Exception.Message)"
            }
        }

        # Prozessstarts kommen aus dem Sicherheitsprotokoll (EventID 4688).

# Windows schreibt sie nur, wenn die Auditrichtlinie es erlaubt. Nach einer
# Neuinstallation kann sie fehlen - dann ist der Kanal leer, und niemand
# sieht warum.
Sag "  Pruefe Auditrichtlinie fuer Prozessstarts (4688)..."
try {
    # -3: GEMESSEN - hier stand {0CCE922B-AA66-11D9-BFE4-000CF6E5C1C4}.

# Das ist nicht die GUID fuer Prozesserstellung; spaeter im Skript steht
# die richtige. Die Abfrage fragte also eine fremde Kategorie ab und
# meldete dann "Prozess-Audit ist AUS".
$audit = & auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" 2>&1 | Out-String
    if ($audit -match "Erfolg|Success") {
        Ok "Prozess-Audit ist eingeschaltet"
    } else {
        Warn "Prozess-Audit ist AUS - keine Prozessstarts aus 4688!"
        Sag  "  Einschalten:"
        Sag  "    auditpol /set /subcategory:\"Prozesserstellung\" /success:enable"
        Sag  "  (Windows schreibt 4688 dann ab dem naechsten Prozessstart.)"
    }
} catch {
    Warn "auditpol nicht abfragbar: $($_.Exception.Message)"
}

# NACHWEIS. Ein Probelauf zeigt, ob EventID 1 ankommt.

        Sag "  Probelauf: kommt EventID 1 an?"
        $nachweis = Test-SysmonEventID1
        if ($nachweis.ok) {
            Ok $nachweis.grund
        } else {
            Fehler $nachweis.grund
            Sag "  Ohne EventID 1 gibt es keine Prozessstarts und keine"
            Sag "  Sigma-Treffer. Ursachen: Vorlage leer, Kanal voll,"
            Sag "  Sysmon-Dienst gestoppt."
            Sag "  Pruefen:  & \"$sysmonExe\" -c"
            if (-not $WeiterTrotz) { exit 1 }
        }
    }
} else {
    if ($NurPruefen) {
        Sag "  wuerde Sysmon herunterladen von download.sysinternals.com"
    } else {
        $zip = Join-Path $env:TEMP "Sysmon.ndr.zip"
        try {
            Sag "  lade Sysmon..."
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            # Erst Microsoft, dann unser Server. Rechner ohne direkten

            # Internetzugang scheiterten hier, und die Installation lief ohne
            # Prozessstarts weiter - ohne dass es jemand merkte.
            $quellen = @("https://download.sysinternals.com/files/Sysmon.zip")
            if ($Endpunkt -match '^(https?://[^/]+)') {
                $quellen += ($Matches[1] + "/agent/sysmon.zip")
            }
            $geholt = $false
            foreach ($url in $quellen) {
                try {
                    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 120
                    $geholt = $true
                    Sag "  Sysmon geholt von $url"
                    break
                } catch {
                    Sag "  $url nicht erreichbar: $($_.Exception.Message)"
                }
            }
            if (-not $geholt) {
                throw "Sysmon weder bei Microsoft noch beim Server erhaeltlich"
            }
            $entpackt = Join-Path $env:TEMP "Sysmon.ndr"
            if (Test-Path $entpackt) { Remove-Item $entpackt -Recurse -Force }
            Expand-Archive -Path $zip -DestinationPath $entpackt -Force
            Copy-Item (Join-Path $entpackt "Sysmon64.exe") $SysmonZiel -Force
            Ok "Sysmon entpackt (kein Download-Problem)"

            # Die Vorlage muss VOR dem Dienst im Zielordner liegen.

            # Sie wurde bisher erst in Abschnitt 5 kopiert - `-i` lief damit
            # auf jedem frischen Rechner ins Leere, und die Meldung sagte
            # "Download fehlgeschlagen", obwohl der Download geklappt hatte.
            $vorlage = Join-Path $SkriptOrdner "nghls-sysmon.xml"
            if (Test-Path $vorlage) {
                Copy-Item $vorlage $SysmonConfig -Force
                Ok "Vorlage nach $SysmonConfig gelegt"
            } else {
                Fehler "Vorlage nghls-sysmon.xml fehlt im Paket"
            }

            # `2>&1 | Out-Null` bei $ErrorActionPreference="Stop" macht

            # aus jeder Sysmon-Meldung auf stderr einen Abbruch mit LEERER
            # Meldung. Genau das stand auf dem Bildschirm. Darum hier den
            # Fehler-Modus kurz ausschalten und die Ausgabe einsammeln.
            $altEAP = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $sysmonAus = (& $SysmonZiel -accepteula -i $SysmonConfig 2>&1 | Out-String)
            $sysmonCode = $LASTEXITCODE
            $ErrorActionPreference = $altEAP
            if ($sysmonCode -ne 0) {
                Fehler "Sysmon-Installation fehlgeschlagen (Code $sysmonCode)"
                foreach ($z in ($sysmonAus -split "`r?`n")) {
                    if (-not [string]::IsNullOrWhiteSpace($z)) { Sag "  $z" }
                }
                # -11: GEMESSEN - hier stand "Der Agent laeuft dann

                # nur mit Defender". Falsch: Prozessstarts kommen seit
                # aus der 4688-Ueberwachung, nicht aus Defender.

                Sag "  Nichts halb Fertiges: Token wird trotzdem geschrieben,"
                Sag "  aber Sysmon fehlt. Prozessstarts kommen dann nur aus"
                Sag "  der 4688-Ueberwachung; Datei- und DNS-Ereignisse fehlen."
            } else {
                Ok "Sysmon installiert"
                New-Item -ItemType File -Path (Join-Path $ZielOrdner $Marke) -Force | Out-Null
            }
        } catch {
            Fehler "Sysmon-Einrichtung fehlgeschlagen: $($_.Exception.Message)"
            # -11: derselbe Fehlschluss im catch-Zweig.

            Sag "  Der Agent wird trotzdem installiert (4688-Ueberwachung funktioniert)."
        } finally {
            Remove-Item $zip -Force -ErrorAction SilentlyContinue
            Remove-Item $entpackt -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# --- 4b. Prozessstarts: Audit-Richtlinie ---

# GUID statt lokalisiertem Namen: "Prozesserstellung" heisst auf englischen
# Systemen "Process Creation", die GUID ist ueberall dieselbe.
Sag "`n=== Prozessstarts (4688) ===" "Cyan"
if (-not $NurPruefen) {
    try {
        $aus = & auditpol.exe /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable 2>&1
        if ($LASTEXITCODE -eq 0) {
            Ok "Audit: Prozesserstellung wird protokolliert"
        } else {
            Fehler "Audit-Richtlinie nicht gesetzt (Code $LASTEXITCODE)"
            foreach ($z in $aus) { if ($z) { Sag "  $z" } }
        }
    } catch {
        Fehler "auditpol nicht ausfuehrbar: $($_.Exception.Message)"
    }
    try {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -Path $key -Name "ProcessCreationIncludeCmdLine_Enabled" `
            -PropertyType DWord -Value 1 -Force | Out-Null
        Ok "Kommandozeilen in 4688 eingeschaltet"
    } catch {
        Fehler "Registry-Schalter nicht gesetzt: $($_.Exception.Message)"
    }

    # Nachweis: ein Prozess, der im Sicherheitsprotokoll auftauchen muss.
    #
    # -8: GEMESSEN - geprueft wurde nur, ob IRGENDEIN 4688 der

    # letzten zwei Minuten existiert. Ein altes Ereignis im Log genuegte.
    #
    # Jetzt: hoechste RecordId vor dem Probelauf merken, eigene Kennung im
    # Kommandozeilen-Argument mitgeben und nur ein NEUERES Ereignis
    # akzeptieren, dessen Image auf cmd.exe endet und die Kennung traegt.
    $vorher4688 = [long]0
    try {
        $letzteS = Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($letzteS) { $vorher4688 = [long]$letzteS.RecordId }
    } catch { }
    $kennung4688 = "nghls-4688-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    try { & cmd.exe /c "echo $kennung4688" 2>&1 | Out-Null } catch { }
    $gesehen = $false
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 600
        try {
            $treffer = Get-WinEvent -FilterHashtable @{
                LogName = "Security"; ID = 4688
                StartTime = (Get-Date).AddMinutes(-2)
            } -MaxEvents 40 -ErrorAction Stop
        } catch { continue }
        foreach ($e in $treffer) {
            if ([long]$e.RecordId -le $vorher4688) { continue }
            $image = ""
            $cmd = ""
            try {
                $xmlE = [xml]$e.ToXml()
                foreach ($d in $xmlE.Event.EventData.Data) {
                    if ($d.Name -eq "NewProcessName") { $image = [string]$d.'#text' }
                    if ($d.Name -eq "CommandLine") { $cmd = [string]$d.'#text' }
                }
            } catch { continue }
            if ($image -notmatch 'cmd\.exe$') { continue }
            if ($cmd -notmatch [regex]::Escape($kennung4688)) { continue }
            $gesehen = $true
            break
        }
        if ($gesehen) { break }
    }
    if ($gesehen) { Ok "Nachweis: 4688 kommt an (eigener Probelauf)" }
    else { Fehler "Nachweis fehlt: kein 4688 zu unserem Probelauf ($kennung4688)" }
}

# --- 5. Dateien kopieren ---
Sag "`n=== Dateien ===" "Cyan"
$zuKopieren = @(
    @{ von = Join-Path $SkriptOrdner "nghls-host-agent.ps1"; nach = $AgentZiel },
    @{ von = Join-Path $SkriptOrdner "maskierung.ps1";     nach = $MaskierZiel },
    @{ von = Join-Path $SkriptOrdner "nghls-inventory.ps1";
       nach = (Join-Path $ZielOrdner "nghls-inventory.ps1") },
    @{ von = Join-Path $SkriptOrdner "nghls-sysmon.xml";     nach = $SysmonConfig }
)
foreach ($d in $zuKopieren) {
    if (-not (Test-Path $d.von)) {
        Warn "fehlt in der Zip: $(Split-Path $d.von -Leaf)"
        continue
    }
    if ($NurPruefen) {
        Sag "  wuerde kopieren: $(Split-Path $d.von -Leaf)"
    } else {
        Copy-Item $d.von $d.nach -Force
        Ok "$(Split-Path $d.von -Leaf)"
    }
}

# Dateien aus der NDR-Zeit heissen anders. Bleiben sie liegen, laeuft eine
# zweite, aeltere Fassung neben der neuen - und niemand merkt es.
foreach ($alt in @("ndr-host-agent.ps1", "ndr-inventory.ps1", "ndr-sysmon.xml",
                   "ndr-token.txt", "ndr-endpunkt.txt")) {
    $pfad = Join-Path $ZielOrdner $alt
    if (Test-Path $pfad) {
        if ($NurPruefen) {
            Sag "  wuerde entfernen: $alt (alter Name)"
        } else {
            Remove-Item $pfad -Force -ErrorAction SilentlyContinue
            if (Test-Path $pfad) { Warn "alte Datei gesperrt: $alt" }
            else { Ok "alter Name entfernt: $alt" }
        }
    }
}

if (-not $NurPruefen) {
    # Die alte Fassung setzte per icacls nur LESEN fuer Administratoren - beim
    # zweiten Lauf war die Datei darum nicht mehr beschreibbar ("Zugriff verweigert").
    # Darum: alte Datei loeschen, neu schreiben, Rechte erst danach setzen.
    if (Test-Path $TokenDatei) {
        # Erst normal loeschen. Klappt das nicht, hat die alte Fassung die Rechte
        # so gesetzt, dass selbst Administratoren nicht mehr drankommen.
        Remove-Item $TokenDatei -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $TokenDatei) {
        Warn "Alte Token-Datei ist gesperrt - hole sie zurueck"
        & takeown /f $TokenDatei /a 2>&1 | Out-Null
        & icacls $TokenDatei /reset 2>&1 | Out-Null
        & icacls $TokenDatei /grant "*S-1-5-32-544:(F)" 2>&1 | Out-Null
        Remove-Item $TokenDatei -Force -ErrorAction SilentlyContinue
    }
    try {
        Set-Content -Path $TokenDatei -Value $token -NoNewline -Encoding UTF8 -ErrorAction Stop
    } catch {
        Fehler "Token-Datei nicht schreibbar: $TokenDatei"
        Sag "  Ursache meist: alter Schreibschutz. Loesche die Datei von Hand und starte erneut."
        Sag "  Meldung: $($_.Exception.Message)"
        if (-not $NurPruefen) { exit 1 }
    }
    # Rechte ueber SIDs, nicht ueber Namen - sonst scheitert es auf einem
    # englischen Windows an "Administratoren". SYSTEM liest, Admins duerfen alles.
    & icacls $TokenDatei /inheritance:r /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" 2>&1 | Out-Null
    Set-Content -Path $EndpunktDatei -Value $Endpunkt -NoNewline -Encoding UTF8
    Ok "Token und Endpunkt abgelegt (Token nur fuer SYSTEM/Admins lesbar)"
}

# --- 5b. Alte Installation aufraeumen ---
# Bis 14.11.2026 hiess das Produkt NDR Next Gen und installierte nach
# C:\ProgramData\NDR. Eine liegengebliebene Aufgabe wuerde weiter senden.
$alteAufgabe = Get-ScheduledTask -TaskName "NDR Host Agent" -ErrorAction SilentlyContinue
if ($alteAufgabe) {
    if (-not $NurPruefen) {
        Unregister-ScheduledTask -TaskName "NDR Host Agent" -Confirm:$false
        Ok "alte Aufgabe 'NDR Host Agent' entfernt"
    } else {
        Sag "  wuerde alte Aufgabe 'NDR Host Agent' entfernen"
    }
}
if (Test-Path "C:\ProgramData\NDR") {
    Warn "Alter Ordner C:\ProgramData\NDR existiert noch"
    Sag  "  Er wird nicht mehr benutzt und kann geloescht werden."
}

# --- 6. Geplante Aufgabe ---
Sag "`n=== Geplante Aufgabe ===" "Cyan"
if ($NurPruefen) {
    Sag "  wuerde Aufgabe '$AufgabenName' anlegen (SYSTEM, bei Start)"
} else {
    $aktion = New-ScheduledTaskAction -Execute "powershell.exe" `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$AgentZiel`""
    $triggerStart = New-ScheduledTaskTrigger -AtStartup
    $trigger15 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 15) `
        -RepetitionDuration (New-TimeSpan -Days 3650)
    $einst = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -MultipleInstances IgnoreNew
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" `
        -LogonType ServiceAccount -RunLevel Highest

    Register-ScheduledTask -TaskName $AufgabenName -Action $aktion `
        -Trigger @($triggerStart, $trigger15) -Settings $einst -Principal $principal `
        -Description "Sammelt Sysmon- und Defender-Ereignisse fuer den NDR" `

        -Force | Out-Null
    $planXml = Export-ScheduledTask -TaskName $AufgabenName
    if ($planXml -match "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>") {
        Ok "Aufgabe angelegt (SYSTEM, bei Start und alle 15 Minuten, Zeitlimit PT0S)"
    } else {
        Warn "Aufgabe angelegt, aber Zeitlimit ist nicht PT0S (bitte Aufgabenplan pruefen)"
    }

    Start-ScheduledTask -TaskName $AufgabenName
    Start-Sleep -Seconds 3
    Ok "Aufgabe gestartet"
}

# --- 7. Test ---
Sag "`n=== Teste das Senden ===" "Cyan"
if ($NurPruefen) {
    Sag "  wuerde ein Testereignis an $Endpunkt senden"
    Sag "`nNichts geaendert (-NurPruefen)." "Yellow"
    return
}

$testKoerper = @{
    host = $env:COMPUTERNAME
    events = @(
        @{
            ts      = (Get-Date).ToUniversalTime().ToString("o")
            source  = "installer"
            action  = "installation_test"
            outcome = "success"
            user    = "$env:USERDOMAIN\$env:USERNAME"
            message = "Testereignis vom NDR-Installer"
        }
    )
} | ConvertTo-Json -Depth 5 -Compress

try {
    $r = Invoke-RestMethod -Uri $Endpunkt -Method Post `
        -Headers @{ Authorization = "Bearer $token" } `
        -ContentType "application/json" `
        -Body ([System.Text.Encoding]::UTF8.GetBytes($testKoerper)) `
        -TimeoutSec 20
    Ok "empfangen - $($r.angenommen) Ereignis(se) angenommen"
    if ($r.asset_id) { Ok "Asset erkannt: $($r.asset_id)" }
    else { Warn "Asset noch nicht bekannt (kommt beim naechsten Asset-Lauf)" }
} catch {
    $code = $null
    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    Fehler "Test fehlgeschlagen (HTTP $code)"
    Sag "  Endpunkt: $Endpunkt"
    Sag "  Die Aufgabe bleibt angelegt - der Agent sendet, sobald der Server"
    Sag "  erreichbar ist. Pruefe die Adresse in $EndpunktDatei"
}

Sag ""
Sag "=====================================" "Cyan"
Sag " Fertig." "Green"
Sag "=====================================" "Cyan"
Sag " Status:  Get-ScheduledTask -TaskName '$AufgabenName'"
Sag " Log:     Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5"
Sag " Pruefen: powershell -File $AgentZiel -Probe"
Sag " Weg:     .\install.ps1 -Uninstall"
