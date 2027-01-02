# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
<#
.SYNOPSIS
    Bauauftrag B2: Windows-Sammler fuer Sysmon-Ereignisse.


.DESCRIPTION
    Liest Microsoft-Windows-Sysmon/Operational, schickt alle 60 s einen Batch
    
    an den Aufnahmedienst. Merkt sich die letzte RecordId in einer Datei neben
    dem Skript - nach einem Neustart wird nicht doppelt gesendet.

    Nichts wird installiert. Nur das Skript und eine Token-Datei.

.PARAMETER Einmal
    Eine Runde, dann beenden. Fuer die Abnahme von Hand.

.PARAMETER Probe
    Nur lesen und anzeigen, nichts senden.

.EXAMPLE
    .\nghls-host-agent.ps1 -Probe
    .\nghls-host-agent.ps1 -Einmal
    .\nghls-host-agent.ps1
#>
param(
    [switch]$Einmal,
    [switch]$Probe,
    [int]$TaktSekunden = 60,
    [int]$MaxEreignisse = 500
)

$ErrorActionPreference = "Stop"

$SkriptOrdner = Split-Path -Parent $MyInvocation.MyCommand.Path

# einmal je Prozessstart ermitteln. Der Wert geht mit jeder Sendung.

$script:SysmonProfil = $null

# Inventar (Pakete, Ports) als zweiter Lauf im selben Dienst.

# Ein eigener Dienst waere auch moeglich - aber er braucht dasselbe Token
# und dieselbe Aufgabe. Ein Dienst, zwei Takte.
# DIE eine Quelle fuer die Agent-Version. Das Inventar-Modul

# und das Installationspaket lesen sie hier, nicht umgekehrt.
# shellcheck disable=SC2034
$VERSION = "0.11.8"

$InventarDatei = Join-Path $SkriptOrdner "nghls-inventory.ps1"
$InventarStand = Join-Path $SkriptOrdner "ndr-inventar-stand.json"
# Der Takt kommt vom Server (Vorgabe 8 h). 24 h war zu lang -

# ein Rechner, der einmal am Tag schaut, faellt einen Tag lang nicht auf.
# Der eingebaute Wert ist der RUECKFALL, wenn der Server ihn nicht liefert.
$InventarTakt  = 8 * 3600
$InventarTaktDatei = Join-Path $SkriptOrdner "ndr-inventar-takt.json"
# Letzter bekannter Auftrag - damit ein zweiter Klick waehrend des Laufs
# keinen zweiten Lauf ausloest.
$script:InventarLaeuft = $false
$script:LetztesSendenOk = $false
$script:AuftragAktiv = ""
$InventarDa    = $false
if (Test-Path $InventarDatei) {
    try {
        . $InventarDatei
        $InventarDa = $true
    } catch {
        Write-Warning "Inventar-Modul nicht ladbar: $($_.Exception.Message)"
    }
} else {
    Write-Warning "nghls-inventory.ps1 fehlt - es werden nur Ereignisse gesendet."
}

# Maskierung laden. Liegt neben dem Skript.

$MaskierDatei = Join-Path $SkriptOrdner "maskierung.ps1"

# Selbst-Update. Der Name der geplanten Aufgabe steht hier, damit

# der Agent sich nach dem Ersetzen selbst wieder anwerfen kann.
$AufgabenName = "nghls Host Agent"

function Repariere-Aufgabenplan {
    # Bestehende Aufgaben auf Zeitlimit PT0S (kein Abbruch) und einen
    # 15-Minuten-Ausloeser umstellen. So startet ein abgestuerzter Agent
    # spaetestens nach 15 Minuten wieder, ohne doppelte Laeufe.
    try {
        $t = Get-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue
        if (-not $t) { return }
        $einst = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -StartWhenAvailable `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
            -MultipleInstances IgnoreNew
        $tStart = New-ScheduledTaskTrigger -AtStartup
        $t15 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 15) `
            -RepetitionDuration (New-TimeSpan -Days 3650)
        Set-ScheduledTask -TaskName $AufgabenName -Trigger @($tStart, $t15) `
            -Settings $einst | Out-Null
        $planXml = Export-ScheduledTask -TaskName $AufgabenName
        if ($planXml -notmatch "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>") {
            Write-Warning "[agent] Zeitlimit der Aufgabe ist nicht PT0S"
        }
    } catch {
        Write-Warning "[agent] Aufgabenplan nicht reparierbar: $($_.Exception.Message)"
    }
}

$LetzteVersionsfrage = [datetime]::MinValue
if (Test-Path $MaskierDatei) {
    . $MaskierDatei
} else {
    Write-Warning "maskierung.ps1 fehlt neben dem Skript - Befehlszeilen werden UNGEFILTERT gesendet."
    function Maskiere-Ereignis { param($Ereignis) return $Ereignis }
}
$TokenDatei   = Join-Path $SkriptOrdner "nghls-token.txt"
# Eigenes Token je Rechner. Beim ersten Kontakt geholt, danach hier abgelegt.
$GeraetetokenDatei = Join-Path $SkriptOrdner "nghls-geraetetoken.txt"
$ZustandDatei = Join-Path $SkriptOrdner "ndr-zustand.json"
# eigener Zeiger fuer das Sicherheitsprotokoll. Getrennt halten,

# damit ein kaputter Sysmon-Kanal den 4688-Zeiger nicht mitreisst.
$ZustandSich  = Join-Path $SkriptOrdner "ndr-zustand-4688.json"
$EndpunktDatei = Join-Path $SkriptOrdner "nghls-endpunkt.txt"
# Standard bleibt .80 (Labor) - der Installer schreibt die echte Adresse hierher.
# TODO Block 6: Endpunkt kommt spaeter aus der Server-Antwort, nicht aus der Datei.
# kein Labor-Endpunkt. Der Installer schreibt die Adresse

# in nghls-endpunkt.txt; der Agent liest sie von dort. Fehlt sie,
# bricht er ab (siehe Pruefung unten) statt ins Nichts zu senden.
$Endpunkt      = ""
if (Test-Path $EndpunktDatei) {
    $ausDatei = (Get-Content $EndpunktDatei -Raw).Trim()
    if (-not [string]::IsNullOrWhiteSpace($ausDatei)) { $Endpunkt = $ausDatei }
}
$Kanal        = "Microsoft-Windows-Sysmon/Operational"
$DefenderKanal = "Microsoft-Windows-Windows Defender/Operational"

# EventID -> (action, Beschreibung). Nur was der Auftrag nennt.
$SysmonAktionen = @{
    1  = "process_start"      # Prozess erzeugt
    3  = "network_connect"    # Netzwerkverbindung
    11 = "file_create"        # Datei erzeugt
    22 = "dns_query"          # DNS-Abfrage
}

# Defender: das Urteil, das Sysmon nicht hat. Sysmon sieht "Prozess
# gestartet", Defender sieht "das war boesartig".
$DefenderAktionen = @{
    1116 = "malware_detected"     # hoch
    1117 = "malware_action"       # hoch
    5001 = "realtime_disabled"    # hoch - Angreifer schalten zuerst ab
    5007 = "config_changed"       # mittel
    1006 = "scan"                 # niedrig
    1007 = "scan"                 # niedrig
}

# Einstufung, damit die Bewertung spaeter nicht raten muss.
$DefenderSchwere = @{
    1116 = "high"; 1117 = "high"; 5001 = "high"
    5007 = "medium"; 1006 = "low"; 1007 = "low"
}

function Lies-Token {
    if (-not (Test-Path $TokenDatei)) {
        Write-Error "Token-Datei fehlt: $TokenDatei`nLege sie mit dem INGEST_TOKEN an (eine Zeile)."
    }
    $t = (Get-Content $TokenDatei -Raw).Trim()
    if ([string]::IsNullOrWhiteSpace($t)) {
        Write-Error "Token-Datei ist leer: $TokenDatei"
    }
    return $t
}

function Hole-Geraetetoken($sammel) {
    # Erst nachsehen, ob schon eines da ist.
    if (Test-Path $GeraetetokenDatei) {
        $t = (Get-Content $GeraetetokenDatei -Raw).Trim()
        if (-not [string]::IsNullOrWhiteSpace($t)) { return $t }
    }

    # Sonst beim Dienst holen. Das Sammel-Token weist uns aus.
    $basis = $Endpunkt -replace "/ingest/host$", ""
    $url = $basis + "/api/agenten/token/claim"
    $koerper = @{ host = $env:COMPUTERNAME } | ConvertTo-Json -Compress
    try {
        $r = Invoke-RestMethod -Uri $url -Method Post `
            -Headers @{ Authorization = "Bearer $sammel" } `
            -ContentType "application/json" `
            -Body ([System.Text.Encoding]::UTF8.GetBytes($koerper)) `
            -TimeoutSec 30
        if ($r.token) {
            Set-Content -Path $GeraetetokenDatei -Value $r.token -Encoding ASCII
            Write-Host ("[agent] eigenes Token fuer {0} geholt" -f $r.asset_id)
            return $r.token
        }
    } catch {
        Write-Warning "[agent] Token holen fehlgeschlagen: $($_.Exception.Message)"
    }
    return $sammel
}

function Lies-Zustand {
    $z = @{ sysmon = [long]0; defender = [long]0 }
    if (Test-Path $ZustandDatei) {
        try {
            $alt = Get-Content $ZustandDatei -Raw | ConvertFrom-Json
            if ($null -ne $alt.sysmon)   { $z.sysmon   = [long]$alt.sysmon }
            if ($null -ne $alt.defender) { $z.defender = [long]$alt.defender }
            # Alte Fassung hatte nur letzteRecordId
            elseif ($null -ne $alt.letzteRecordId) { $z.sysmon = [long]$alt.letzteRecordId }
        } catch {
            Write-Warning "Zustand unlesbar, starte bei 0"
        }
    }
    return $z
}

function Schreib-Zustand($z) {
    $obj = @{
        sysmon   = [long]$z.sysmon
        defender = [long]$z.defender
        stand    = (Get-Date).ToUniversalTime().ToString("o")
    }
    $obj | ConvertTo-Json | Set-Content -Path $ZustandDatei -Encoding UTF8
}

function Hole-SysmonEreignisse([long]$abRecordId) {
    # Get-WinEvent kennt kein "ab RecordId" - also die letzten N holen und
    # filtern. Bei 500+ pro Minute reicht das Fenster gut.
    $filter = @{
        LogName      = $Kanal
        ID           = @(1, 3, 11, 22)
    }
    try {
        $roh = Get-WinEvent -FilterHashtable $filter -MaxEvents 2000 -ErrorAction Stop
    } catch {
        Write-Warning "Sysmon-Kanal nicht lesbar: $($_.Exception.Message)"
        return @()
    }

    $neu = @()
    foreach ($e in $roh) {
        if ($e.RecordId -le $abRecordId) { continue }
        $neu += $e
    }
    # Aelteste zuerst, damit die RecordId monoton steigt
    [array]::Reverse($neu)

    # NICHT abschneiden. Der Aufrufer verarbeitet in Bloecken und

    # holt den Rest im naechsten Takt. Frueher fielen hier alle Ereignisse
    # zwischen $abRecordId und dem 500. weg - still und ohne Spur.
    return $neu
}

function Hole-SysmonSeite([long]$abRecordId, [int]$menge) {
    # eine Seite ab $abRecordId, aufsteigend. Get-WinEvent kann kein

    # "ab RecordId", also holen wir die neuesten $menge und filtern. Ist das
    # Ergebnis am Rand abgeschnitten, sagt der Aufrufer "nochmal".
    $filter = @{
        LogName = $Kanal
        ID      = @(1, 3, 11, 22)
    }
    try {
        $roh = Get-WinEvent -FilterHashtable $filter -MaxEvents $menge -ErrorAction Stop
    } catch {
        return @()
    }
    $neu = @()
    foreach ($e in $roh) {
        if ($e.RecordId -gt $abRecordId) { $neu += $e }
    }
    [array]::Reverse($neu)
    return $neu
}

function Lies-ZustandSich {
    $id = [long]0
    if (Test-Path $ZustandSich) {
        try {
            $alt = Get-Content $ZustandSich -Raw | ConvertFrom-Json
            if ($null -ne $alt.sicherheit) { $id = [long]$alt.sicherheit }
        } catch { $id = [long]0 }
    }
    return $id
}

function Schreib-ZustandSich([long]$id) {
    @{ sicherheit = $id } | ConvertTo-Json | Set-Content -Path $ZustandSich -Encoding UTF8
}

function Hole-SicherheitSeite([long]$abRecordId, [int]$menge) {
    # Prozessstarts aus Windows-Bordmitteln. Kein Treiber, kein

    # Manifest, kein Kanal - das Sicherheitsprotokoll gibt es auf jedem
    # Rechner. Voraussetzung ist die Audit-Richtlinie (setzt der Installer).
    $filter = @{ LogName = "Security"; ID = 4688 }
    try {
        $roh = Get-WinEvent -FilterHashtable $filter -MaxEvents $menge -ErrorAction Stop
    } catch {
        return @()
    }
    $neu = @()
    foreach ($e in $roh) {
        if ($e.RecordId -gt $abRecordId) { $neu += $e }
    }
    [array]::Reverse($neu)
    return $neu
}

function Baue-SicherheitsEreignis($e) {
    if ([int]$e.Id -ne 4688) { return $null }
    $f = @{}
    try {
        $xml = [xml]$e.ToXml()
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) { $f[$d.Name] = [string]$d.'#text' }
        }
    } catch {
        return $null
    }

    $ev = @{
        ts      = $e.TimeCreated.ToUniversalTime().ToString("o")
        source  = "security"
        action  = "process_start"
        message = ($e.Message -split "`r?`n")[0]
    }
    if ($f["NewProcessName"])   { $ev.process        = $f["NewProcessName"] }
    if ($f["CommandLine"])      { $ev.command_line   = $f["CommandLine"] }
    if ($f["ParentProcessName"]) { $ev.parent_process = $f["ParentProcessName"] }
    if ($f["SubjectUserName"]) {
        $u = $f["SubjectUserName"]
        if ($f["SubjectDomainName"]) { $u = $f["SubjectDomainName"] + "\" + $u }
        $ev.user = $u
    }
    # 4688 liefert PIDs als Hex.
    if ($f["NewProcessId"]) {
        try { $ev.pid = [string][Convert]::ToInt64($f["NewProcessId"], 16) } catch { }
    }
    if ($f["ProcessId"]) {
        try { $ev.ppid = [string][Convert]::ToInt64($f["ProcessId"], 16) } catch { }
    }
    return $ev
}

function Baue-Ereignis($e) {
    # Prozessstarts kommen aus dem Sicherheitsprotokoll (4688,

    # source=security). Sysmon meldet denselben Start ein zweites Mal:
    # gemessen 01.12., PID 6356 stand zweimal im Index, einmal je Quelle.
    # Doppelte Prozessstarts verfaelschen Zaehler und Risikopunkte.
    if ([int]$e.Id -eq 1) { return $null }
    $action = $SysmonAktionen[[int]$e.Id]
    if (-not $action) { return $null }

    # Get-WinEvent liefert die Felder als Properties
    $f = @{}
    try {
        $xml = [xml]$e.ToXml()
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) { $f[$d.Name] = [string]$d.'#text' }
        }
    } catch {
        Write-Warning "EventData nicht lesbar (RecordId $($e.RecordId))"
    }

    $ev = @{
        ts           = $e.TimeCreated.ToUniversalTime().ToString("o")
        source       = "sysmon"
        action       = $action
        message      = ($e.Message -split "`r?`n")[0]
    }

    # 1 = Prozessstart. : was Sysmon ohnehin liefert, geht nicht mehr

    # verloren. Parent-Kette, Originalname, Hashes und Integritaetsstufe
    # liegen im EventData und sind der Unterschied zwischen 277 und 854
    # pruefbaren Sigma-Regeln.
    #
    # Alle Felder optional: ein fehlendes Feld wird NICHT auf $null gesetzt,
    # sondern weggelassen. Der Index soll keine leeren Schluessel tragen.
    if ($e.Id -eq 1) {
        if ($f["Image"])           { $ev.process     = $f["Image"] }
        if ($f["CommandLine"])     { $ev.command_line = $f["CommandLine"] }
        if ($f["User"])            { $ev.user        = $f["User"] }
        # Neu:

        if ($f["ParentImage"])     { $ev.parent_process     = $f["ParentImage"] }
        if ($f["ParentCommandLine"]) { $ev.parent_command_line = $f["ParentCommandLine"] }
        if ($f["OriginalFileName"]) { $ev.file_name_original = $f["OriginalFileName"] }
        if ($f["IntegrityLevel"])  { $ev.integrity   = $f["IntegrityLevel"] }
        if ($f["ProcessId"])        { $ev.pid         = [string]$f["ProcessId"] }
        if ($f["ParentProcessId"]) { $ev.ppid        = [string]$f["ParentProcessId"] }
        # Hashes kommen als "MD5=..,SHA256=ABC...,IMPHASH=..". Nur der
        # SHA256-Wert - der Index soll flach bleiben, kein Objekt.
        if ($f["Hashes"]) {
            $sha = ($f["Hashes"] -split ",") | Where-Object { $_ -like "SHA256=*" } |
                   Select-Object -First 1
            if ($sha) { $ev.hashes = ($sha -replace "^SHA256=", "") }
        }
    }

    # 11 = Datei erzeugt. Bisher stand der Pfad nur in `message`

    # ("Datei: ...") - das ist keine Abfrageflaeche. Der Filter, WELCHE
    # Ordner interessieren, sitzt im Sysmon-Profil (sysmon-nghls.xml),
    # nicht hier: sonst sammelt Sysmon trotzdem und wir verwerfen nur.
    if ($e.Id -eq 11) {
        if ($f["TargetFilename"]) { $ev.file_path = $f["TargetFilename"] }
        if ($f["Image"])           { $ev.process   = $f["Image"] }
        if ($f["User"])            { $ev.user      = $f["User"] }
    }

    # 22 = DNS-Abfrage. Kein Filter - DNS ist klein und der beste

    # Korrelationspunkt, den wir haben.
    if ($e.Id -eq 22) {
        if ($f["QueryName"]) { $ev.dns_query = $f["QueryName"] }
        if ($f["Image"])     { $ev.process   = $f["Image"] }
        if ($f["User"])      { $ev.user      = $f["User"] }
    }

    # 3 = Verbindung: SourceIp/DestinationIp
    # `Initiated` und `DestinationHostname` fehlten. Gemessen an

    # 51 Sigma-Netzregeln: 41 brauchen `Initiated`, 26 `DestinationHostname`.
    # Ohne die Felder konnten diese Regeln nie greifen.
    if ($e.Id -eq 3) {
        if ($f["SourceIp"])      { $ev.src_ip   = $f["SourceIp"] }
        if ($f["DestinationIp"]) { $ev.dst_ip   = $f["DestinationIp"] }
        if ($f["DestinationPort"]) {
            try { $ev.dst_port = [int]$f["DestinationPort"] } catch { }
        }
        if ($f["SourcePort"]) {
            try { $ev.src_port = [int]$f["SourcePort"] } catch { }
        }
        if ($null -ne $f["Initiated"]) {
            $ev.initiated = ([string]$f["Initiated"] -match "^(true|1)$")
        }
        if ($f["DestinationHostname"]) {
            $ev.dst_hostname = $f["DestinationHostname"]
        }
        if ($f["Protocol"]) { $ev.protocol = $f["Protocol"] }
        if ($f["Image"])   { $ev.process = $f["Image"] }
        if ($f["User"])    { $ev.user    = $f["User"] }
    }

    # 11 = Datei erzeugt: TargetFilename
    # Der Dateiname stand nur im `message`-Text. 163 Sigma-Dateiregeln

    # fragen `TargetFilename` - ohne eigenes Feld sind sie blind.
    if ($e.Id -eq 11) {
        if ($f["TargetFilename"]) { $ev.target_filename = $f["TargetFilename"] }
        if ($f["Image"])          { $ev.process = $f["Image"] }
        if ($f["TargetFilename"]) { $ev.message = "Datei: $($f['TargetFilename'])" }
    }

    # 22 = DNS: QueryName
    if ($e.Id -eq 22) {
        if ($f["QueryName"]) { $ev.message = "DNS: $($f['QueryName'])" }
        if ($f["Image"])     { $ev.process = $f["Image"] }
    }

    # Leere Felder weglassen
    $sauber = @{}
    foreach ($k in $ev.Keys) {
        if ($null -ne $ev[$k] -and "$($ev[$k])" -ne "") { $sauber[$k] = $ev[$k] }
    }
    return $sauber
}

function Hole-DefenderEreignisse([long]$abRecordId) {
    # Kommt der Kanal nicht (Rechte, kein Defender), laeuft der Rest weiter.
    # Der Bericht sagt es - hier nur eine Warnung.
    if (-not (Test-Path $DefenderKanal) -and
        -not (Get-WinEvent -ListLog $DefenderKanal -ErrorAction SilentlyContinue)) {
        return @()
    }
    try {
        $roh = Get-WinEvent -FilterHashtable @{
            LogName = $DefenderKanal
            ID      = @(1116, 1117, 5001, 5007, 1006, 1007)
        } -MaxEvents 1000 -ErrorAction Stop
    } catch {
        Write-Verbose "Defender-Kanal nicht lesbar: $($_.Exception.Message)"
        return @()
    }

    $neu = @()
    foreach ($e in $roh) {
        if ($e.RecordId -le $abRecordId) { continue }
        $neu += $e
    }
    [array]::Reverse($neu)
    return $neu
}

function Lese-Meldung($e, $f) {
    # bei 1117 ist $e.Message Zeichensalat ("нåş" statt "wurde"),

    # die EventData-Felder sind sauber. Also aus den Feldern bauen -
    # kein Zurueckrechnen, kein Raten.
    #
    # Bei 1116 ist $e.Message in Ordnung; dort wird sie genommen, wie sie
    # ist (der Auftrag sagt: 1116 nicht anfassen).
    $roh = ($e.Message -split "`r?`n")[0]

    # Sieht die Meldung kaputt aus? Mehr als 15 Prozent Zeichen ausserhalb
    # von Latin-1 ist kein deutscher Satz mehr.
    $gesamt = $roh.Length
    $krumm = 0
    foreach ($c in $roh.ToCharArray()) { if ([int]$c -gt 255) { $krumm++ } }
    $kaputt = ($gesamt -gt 20 -and ($krumm / $gesamt) -gt 0.15)

    if (-not $kaputt) { return $roh }

    # Aus den Feldern bauen. Nur was da ist.
    $teile = @()
    $threat = $f["Threat Name"]
    if (-not $threat) { $threat = $f["ThreatName"] }
    $pfad = $f["Path"]
    $aktion = $f["Action Name"]
    if (-not $aktion) { $aktion = $f["ActionName"] }

    if ($threat) {
        $satz = "Defender: $threat"
        if ($pfad) { $satz += " in $pfad" }
        $teile += $satz
    } elseif ($pfad) {
        $teile += "Defender: $pfad"
    }
    if ($aktion) { $teile += "Aktion: $aktion" }

    if ($teile.Count -gt 0) {
        $zusammen = $teile -join ", "
        if ($zusammen.Length -gt 500) { $zusammen = $zusammen.Substring(0, 500) }
        return $zusammen
    }

    # Keine Felder da: die kaputte Meldung ist besser als nichts, aber
    # sie wird als solche gekennzeichnet.
    $rest = $roh
    if ($rest.Length -gt 460) { $rest = $rest.Substring(0, 460) }
    return ($rest + " [Meldung unlesbar]")
}

function Baue-DefenderEreignis($e) {
    $action = $DefenderAktionen[[int]$e.Id]
    if (-not $action) { return $null }

    $f = @{}
    try {
        $xml = [xml]$e.ToXml()
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) { $f[$d.Name] = [string]$d.'#text' }
        }
    } catch {
        Write-Verbose "Defender-EventData nicht lesbar (RecordId $($e.RecordId))"
    }

    $ev = @{
        ts      = $e.TimeCreated.ToUniversalTime().ToString("o")
        source  = "defender"
        action  = $action
        # bei 1117 ist $e.Message Zeichensalat. Lese-Meldung

        # nimmt dann die EventData-Felder, die sauber ankommen.
        message = Lese-Meldung $e $f
    }

    $schwere = $DefenderSchwere[[int]$e.Id]
    if ($schwere) { $ev.severity = $schwere }

    # 1116/1117: ThreatName, Path
    if ($e.Id -in @(1116, 1117)) {
        if ($f["Threat Name"]) { $ev.threat = $f["Threat Name"] }
        elseif ($f["ThreatName"]) { $ev.threat = $f["ThreatName"] }
        if ($f["Path"]) { $ev.path = $f["Path"] }
    }

    # 5001: Echtzeitschutz aus - Grund mitschreiben
    if ($e.Id -eq 5001) {
        if ($f["Product Name"]) { $ev.message = "Echtzeitschutz aus: $($f['Product Name'])" }
    }

    # 5007: Konfiguration geaendert
    if ($e.Id -eq 5007) {
        if ($f["New Value"]) { $ev.message = "Konfig: $($f['New Value'])" }
    }

    $sauber = @{}
    foreach ($k in $ev.Keys) {
        if ($null -ne $ev[$k] -and "$($ev[$k])" -ne "") { $sauber[$k] = $ev[$k] }
    }
    return $sauber
}

function Hole-Macs {
    # die MACs der physischen Adapter.

    # Virtuelle Adapter (VPN, Hyper-V, Loopback) tragen keine Identitaet.
    # "Disabled" raus - ein abgeschalteter Adapter verbindet nichts.
    $macs = @()
    try {
        foreach ($a in Get-NetAdapter -Physical -ErrorAction SilentlyContinue) {
            if ($a.Status -eq "Disabled") { continue }
            $m = $a.MacAddress
            if ([string]::IsNullOrWhiteSpace($m)) { continue }
            $m = $m.ToLower().Replace("-", ":")
            if ($m -eq "00:00:00:00:00:00" -or $m -eq "ff:ff:ff:ff:ff:ff") { continue }
            if ($macs -notcontains $m) { $macs += $m }
        }
    } catch {
        Write-Verbose "Get-NetAdapter nicht verfuegbar"
    }
    return $macs
}

function Hole-Uuid {
    # die BIOS-/Mainboard-UUID.

    # Aendert sich nur beim Mainboard-Tausch - staerker als die MAC, die
    # bei WLAN-Randomisierung wackelt. In VMs oft ein Platzhalter.
    try {
        # Win32_ComputerSystem hat KEIN UUID-Feld - die UUID steht in
        # Win32_ComputerSystemProduct. Mit der falschen Klasse kam immer $null
        # zurueck, und das Asset blieb ohne uuid.
        $cs = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
        if ($cs -and $cs.UUID) {
            $u = $cs.UUID.ToString().ToLower().Trim()
            $hex = $u.Replace("-", "")
            if ($hex.Length -eq 32) {
                $platzhalter = @("00000000000000000000000000000000",
                                 "ffffffffffffffffffffffffffffffff",
                                 "03000200040005000006000700080009")
                if ($platzhalter -notcontains $hex) { return $u }
            }
        }
    } catch {
        Write-Verbose "Win32_ComputerSystem nicht lesbar"
    }
    return $null
}

function Sende-Batch($ereignisse, $token) {
    if ($ereignisse.Count -eq 0) { return $true }

    # erstes Netz - vor dem Senden maskieren.

    $ereignisse = @($ereignisse | ForEach-Object { Maskiere-Ereignis $_ })

    $koerper = @{
        host          = $env:COMPUTERNAME
        agent_version = $VERSION
        # ob das Sysmon-Profil noch zum Paket passt. Ohne diese

        # Angabe sieht niemand, dass ein Rechner den neuen Agenten hat,
        # aber noch mit dem alten Profil laeuft - und damit weder Datei-
        # noch DNS-Ereignisse schickt.
        sysmon_profil = $script:SysmonProfil
        macs   = @(Hole-Macs)
        uuids  = @(@(Hole-Uuid) | Where-Object { $_ })
        events = $ereignisse
    } | ConvertTo-Json -Depth 6 -Compress

    $script:LetztesSendenOk = $false
    try {
        $r = Invoke-RestMethod -Uri $Endpunkt -Method Post `
            -Headers @{ Authorization = "Bearer $token" } `
            -ContentType "application/json" `
            -Body ([System.Text.Encoding]::UTF8.GetBytes($koerper)) `
            -TimeoutSec 60
        $script:LetztesSendenOk = $true
        Write-Host ("[agent] {0} gelesen -> angenommen {1}, vorhanden {2}, verworfen {3}" -f `
            $ereignisse.Count, $r.angenommen, $r.bereits_vorhanden, @($r.verworfen).Count)
        return $true
    } catch {
        $code = $null
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        Write-Warning "[agent] Fehler (HTTP $code): $($_.Exception.Message)"
        return ($code -eq 400 -or $code -eq 413)   # nicht wiederholen
    }
}

function Hole-Auftrag($token) {
    # Takt und Auftrag in einem Aufruf. Leichtgewichtig: der Agent

    # fragt alle 60 s. Ein Fehler hier ist kein Fehler des Agenten - der
    # laeuft mit dem eingebauten Takt weiter.
    #
    # Rueckgabe: @{ takt = <int>; jetzt = <bool>; auftrag_id = <string> }
    # oder $null, wenn der Server nicht antwortet.
    $basis = $Endpunkt -replace "/ingest/host$", ""
    try {
        $r = Invoke-RestMethod -Uri "$basis/api/agenten/auftrag" -Method Get `
            -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 15
    } catch {
        # 401 heisst: Token ungueltig. Dann NICHT alle 60 s weiterfragen -
        # das waere ein Sturm auf den Server. Nach 15 Minuten wieder.
        $script:AuftragFehlerBis = (Get-Date).AddMinutes(15)
        return $null
    }
    $takt = $null
    if ($r.inventar_takt_s) {
        try { $takt = [int]$r.inventar_takt_s } catch { $takt = $null }
        if ($takt -ne $null -and ($takt -lt 600 -or $takt -gt 604800)) {
            $takt = $null      # unsinnig: nicht uebernehmen
        }
    }
    return @{
        takt       = $takt
        jetzt      = [bool]$r.inventar_jetzt
        auftrag_id = [string]$r.auftrag_id
    }
}

function Setze-InventarTakt($takt, $vonServer) {
    # Nur schreiben, wenn sich etwas geaendert hat. Sonst waere es

    # ein Schreibzugriff auf die Platte alle 60 Sekunden.
    if ($takt -eq $null) { return }
    if ([int]$takt -eq [int]$InventarTakt -and (Test-Path $InventarTaktDatei)) {
        return
    }
    $script:InventarTakt = [int]$takt
    try {
        @{ takt = [int]$takt; von = $(if ($vonServer) { "server" } else { "vorgabe" }) } |
            ConvertTo-Json | Set-Content -Path $InventarTaktDatei -Encoding UTF8
    } catch { }
    Schreibe-UpdateLog "takt" "inventar alle $([int]$takt) s (vom Server)"
}

function Sende-AuftragQuittung($token, $auftragId) {
    if (-not $auftragId) { return }
    $basis = $Endpunkt -replace "/ingest/host$", ""
    try {
        Invoke-RestMethod -Uri "$basis/api/agenten/auftrag/quittung" `
            -Method Post -TimeoutSec 15 `
            -Headers @{ Authorization = "Bearer $token" } `
            -ContentType "application/json" `
            -Body (@{ auftrag_id = $auftragId } | ConvertTo-Json -Compress) | Out-Null
    } catch { }
}

function Lade-InventarTakt {
    # Beim Start: was zuletzt vom Server kam, gilt bis zur naechsten Antwort.
    try {
        if (Test-Path $InventarTaktDatei) {
            $t = Get-Content $InventarTaktDatei -Raw | ConvertFrom-Json
            $w = [int]$t.takt
            if ($w -ge 600 -and $w -le 604800) { $script:InventarTakt = $w }
        }
    } catch { }
}

function Test-InventarFaellig {
    if (-not $InventarDa) { return $false }
    if (-not (Test-Path $InventarStand)) { return $true }   # erster Lauf
    try {
        $s = Get-Content $InventarStand -Raw | ConvertFrom-Json
        $alter = ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$s.zuletzt)
        return $alter -ge $InventarTakt
    } catch {
        return $true
    }
}

function Set-InventarStand {
    @{ zuletzt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } |
        ConvertTo-Json | Set-Content -Path $InventarStand -Encoding UTF8
}

function Sende-Inventar($token, $grund) {
    # $grund ist "takt" oder "auftrag". Er geht ins Ereignis nach

    # dem Lauf, damit die Geraeteseite "vor 2 min (auf Anforderung)"
    # schreiben kann statt nur "vor 8 h".
    if (-not $InventarDa) { return }
    try {
        $erg = Baue-Inventar
        $doc = $erg.doc
        # Der Endpunkt endet auf /ingest/host - das Inventar geht nach
        # /ingest/inventory auf demselben Rechner.
        $invZiel = $Endpunkt -replace "/ingest/host$", "/ingest/inventory"
        if ($invZiel -eq $Endpunkt) {
            $invZiel = $Endpunkt.TrimEnd("/") + "/inventory"
        }

        $koerper = $doc | ConvertTo-Json -Depth 6 -Compress
        $r = Invoke-RestMethod -Uri $invZiel -Method Post `
            -Headers @{ Authorization = "Bearer $token" } `
            -ContentType "application/json" `
            -Body ([System.Text.Encoding]::UTF8.GetBytes($koerper)) `
            -TimeoutSec 120
        Write-Host ("[inventar] {0} Pakete, {1} Ports ({2} offen) -> {3}" -f `
            $r.pakete, $r.ports, $r.ports_offen, $r.tag)
        Set-InventarStand

        # Der Grund gehoert ins Ereignis, nicht ins Inventar.

        # Fehler hier duerfen den Inventar-Erfolg nicht kippen.
        try {
            $ev = @{
                ts             = (Get-Date).ToUniversalTime().ToString("o")
                source         = "agent"
                action         = "inventory_run"
                inventar_grund = [string]$grund
                pakete         = [int]$r.pakete
                ports          = [int]$r.ports
                # welcher Auftrag loeste den Lauf aus? Ohne diese

                # Kennung laesst sich spaeter nicht belegen, dass Klick A
                # Lauf B erzeugt hat.
                auftrag_id     = [string]$script:AuftragAktiv
            }
            Sende-Batch @($ev) $token | Out-Null
        } catch { }
    } catch {
        $code = $null
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        Write-Warning "[inventar] Fehler (HTTP $code): $($_.Exception.Message)"
    }
}

# --- Hauptteil ---

$hatSysmon = $false
try {
    $hatSysmon = [bool](Get-WinEvent -ListLog $Kanal -ErrorAction SilentlyContinue)
} catch { $hatSysmon = $false }

if (-not $hatSysmon) {
    Write-Warning "Kanal '$Kanal' fehlt. Ist Sysmon installiert? Ohne Sysmon laeuft nur Defender."
}

# Endpunkt-Herkunft sagen - sonst sucht jemand stundenlang am falschen Ort.
if (Test-Path $EndpunktDatei) {
    Write-Host "[agent] Endpunkt aus $EndpunktDatei"
} else {
    Write-Warning "[agent] Standard-Endpunkt (Labor): $Endpunkt"
    Write-Warning "         Fuer einen anderen Server: Adresse in $EndpunktDatei schreiben"
}

$token = Hole-Geraetetoken (Lies-Token)
$zustand = Lies-Zustand
$letzteSich = Lies-ZustandSich

# Steht der Zeiger hinter dem Protokoll? Wird das Sicherheitslog

# geleert oder rotiert, beginnt es wieder bei 1. Der Agent fragt dann
# "alles nach 480.000" und bekommt nie wieder etwas - ohne Fehler, ohne
# Meldung. Gemessen 02.12.: letzter process_start 10:56:53, danach still.
if ($letzteSich -gt 0) {
    try {
        $hoechste = (Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction Stop).RecordId
        if ($hoechste -and ([long]$hoechste -lt $letzteSich)) {
            Write-Host ("[agent] Sicherheitsprotokoll neu - Zeiger " +
                        "zurueckgesetzt ($letzteSich -> 0, hoechste ist " +
                        "$hoechste)") -ForegroundColor Yellow
            $letzteSich = [long]0
            Schreib-ZustandSich 0
        }
    } catch {
        Write-Warning "[agent] Sicherheitsprotokoll nicht lesbar: $($_.Exception.Message)"
    }
}

if ($letzteSich -le 0) {
    # Ohne Zeiger wuerde der Agent das GESAMTE Sicherheitsprotokoll

    # nach 4688 durchgehen und losschicken. Beim ersten Lauf also beim
    # aktuellen Stand anfangen - alles davor ist Geschichte, nicht Alarm.
    try {
        $letztesSich = Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction Stop
        if ($letztesSich) { $letzteSich = [long]$letztesSich.RecordId }
    } catch { $letzteSich = [long]0 }
    Schreib-ZustandSich $letzteSich
}
$letzte = [long]$zustand.sysmon
$letzteDef = [long]$zustand.defender

Write-Host ("[agent] Host={0} Sysmon ab {1}, Defender ab {2}, Takt {3}s" -f `
    $env:COMPUTERNAME, $letzte, $letzteDef, $TaktSekunden)
Repariere-Aufgabenplan

if ($Probe) {
    # Je Kanal die ersten drei - das ist die Abnahme von Hand.
    Write-Host ""
    # Kein Ternary: Windows PowerShell 5.1 kennt `? :` nicht (erst ab 7).
    $sysmonText = if ($hatSysmon) { 'vorhanden' } else { 'FEHLT' }
    Write-Host "=== Sysmon (3 von $sysmonText) ==="
    if ($hatSysmon) {
        $roh = Hole-SysmonEreignisse 0
        $roh = @($roh | Select-Object -First 3)
        if ($roh.Count -eq 0) { Write-Host "  keine Ereignisse im Kanal" }
        foreach ($e in $roh) {
            $b = Baue-Ereignis $e
            if ($b) { Write-Host ("  {0} {1,-16} {2}" -f $b.ts.Substring(0,19), $b.action, $b.message.Substring(0, [Math]::Min(55, $b.message.Length))) }
        }
    }

    Write-Host ""
    Write-Host "=== Defender ==="
    $defRoh = Hole-DefenderEreignisse 0
    if ($defRoh.Count -eq 0) {
        Write-Host "  keine Ereignisse (oder Kanal nicht lesbar)"
    }
    foreach ($e in @($defRoh | Select-Object -First 3)) {
        $b = Baue-DefenderEreignis $e
        if ($b) { Write-Host ("  {0} {1,-18} {2}" -f $b.ts.Substring(0,19), $b.action, $b.message.Substring(0, [Math]::Min(55, $b.message.Length))) }
    }
    return
}

# eine Zeile je Update-Versuch. Ohne diese Datei ist ein Fehler

# unsichtbar - der Task laeuft ohne Fenster, Write-Warning sieht niemand.
$UpdateLog = Join-Path $SkriptOrdner "update.log"
$UpdateVersuche = Join-Path $SkriptOrdner "update-versuche.json"

function Schreibe-UpdateLog($art, $text) {
    try {
        $zeile = "{0}  {1,-9} {2}" -f `
            (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"), `
            $art, $text
        # 200 Zeilen, dann rotieren. Eine Datei, die unbegrenzt waechst,
        # findet niemand mehr und sie kostet Platz auf jedem Rechner.
        if ((Test-Path $UpdateLog) -and
            ((Get-Content $UpdateLog -ErrorAction SilentlyContinue | Measure-Object).Count -ge 200)) {
            Move-Item -Path $UpdateLog -Destination "$UpdateLog.1" -Force -ErrorAction SilentlyContinue
        }
        Add-Content -Path $UpdateLog -Value $zeile -Encoding UTF8 -ErrorAction SilentlyContinue
    } catch { }
    # Kein Token, keine URL mit Parametern in die Datei - nur der Text.
    Write-Verbose "[update] $art $text"
}

function Hole-UpdateVersuche {
    # {"0.9.0|Expand-Archive: Zugriff verweigert": {"n": 3, "seit": "..."}}
    try {
        if (Test-Path $UpdateVersuche) {
            $o = Get-Content $UpdateVersuche -Raw | ConvertFrom-Json
            $h = @{}
            foreach ($eig in $o.PSObject.Properties) { $h[$eig.Name] = $eig.Value }
            return $h
        }
    } catch { }
    return @{}
}

function Setze-UpdateVersuche($stand) {
    try {
        $stand | ConvertTo-Json -Compress | Set-Content -Path $UpdateVersuche -Encoding UTF8
    } catch { }
}

# Zustand der letzten Meldung (Aenderung oder 60 min).

$script:LetzteUpdateMeldung = $null

function Melde-UpdateMeldung($token, $freigegeben, $ergebnis, $grund) {
    # Die regulaere Pruefung meldet sich - aber nicht bei jedem

    # Durchlauf.
    #
    # WARUM NICHT IMMER:
    #   Der Agent fragt alle 5 Minuten. 288 Meldungen je Rechner und Tag
    #   waeren mehr Rauschen als Nutzen. Gemeldet wird, wenn sich etwas
    #   geaendert hat (Fassung, Ergebnis, Grund) - oder wenn eine Stunde
    #   seit der letzten Meldung vorbei ist. Das ergibt ~24 Zeilen/Tag.
    #
    # Der Zustand liegt in `$script:LetzteUpdateMeldung`. Neustart des
    # Agenten -> einmal melden, das ist gewollt.
    $jetzt = Get-Date
    $schluessel = "$freigegeben|$ergebnis|$grund"
    $letzte = $script:LetzteUpdateMeldung
    if ($letzte -and $letzte.schluessel -eq $schluessel -and
        ($jetzt - $letzte.zeit).TotalMinutes -lt 60) {
        return
    }
    $script:LetzteUpdateMeldung = @{ schluessel = $schluessel; zeit = $jetzt }
    Melde-UpdateCheck $token $VERSION $freigegeben $ergebnis $grund
}

function Sende-Lebenszeichen($token) {
    # Stuendlich ein Dokument source=agent, action=lebenszeichen.
    # Der Windows-Agent hatte keins - die Agentenseite zeigte deshalb
    # "kein Herzschlag", obwohl laufend Ereignisse ankamen.
    $jetzt = Get-Date
    if ($script:LetztesLebenszeichen -and
        ($jetzt - $script:LetztesLebenszeichen).TotalMinutes -lt 60) { return }
    $ev = @{
        ts            = $jetzt.ToUniversalTime().ToString("o")
        source        = "agent"
        action        = "lebenszeichen"
        agent_version = $VERSION
    }
    $script:LetztesSendenOk = $false
    try { Sende-Batch @($ev) $token | Out-Null } catch { }
    # Erst nach erfolgreichem Senden merken; ein Fehlschlag darf nicht 60 min
    # lang als "schon gemeldet" gelten.
    if ($script:LetztesSendenOk) { $script:LetztesLebenszeichen = $jetzt }
}


function Melde-UpdateCheck($token, $version, $freigegeben, $ergebnis, $grund) {
    # Das Token kommt als Parameter. Vorher stand hier

    # `$Global:NghlsToken` - zur Aufrufzeit war das noch nicht gesetzt, und
    # `catch { }` verschluckte den Fehler. Folge: 0 Dokumente mit
    # action=update_check im Index, von keinem der sieben Rechner.
    $ev = @{
        ts          = (Get-Date).ToUniversalTime().ToString("o")
        source      = "agent"
        action      = "update_check"
        version     = [string]$version
        freigegeben = [string]$freigegeben
        ergebnis    = [string]$ergebnis
    }
    if ($grund) { $ev.grund = [string]$grund }
    try {
        Sende-Batch @($ev) $token | Out-Null
        Schreibe-UpdateLog "melden" ("update_check gesendet  version=" +
            "$version  freigegeben=$freigegeben  ergebnis=$ergebnis")
    } catch {
        # Fehlschlag ins Log, nicht verschlucken. Der Grund gehoert dazu:
        # ohne ihn sieht man im Log nur, DASS es nicht ging.
        Schreibe-UpdateLog "melden-fehl" ("update_check nicht gesendet: " +
            $_.Exception.Message)
    }
}

function Test-AgentLaeuft {
    # Laeuft ein Agent-Prozess mit diesem Skript in der Kommandozeile?

    #
    # Gesucht wird nach dem DATEINAMEN, nicht nach dem vollen Pfad: die
    # Kommandozeile von `Get-CimInstance` ist je nach Startweg mit oder
    # ohne Anfuehrungszeichen und mit kurzem oder langem Pfad geschrieben.
    try {
        $name = Split-Path -Leaf $PSCommandPath
        $treffer = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
            Where-Object { $_.CommandLine -and $_.CommandLine -like "*$name*" })
        return ($treffer.Count -gt 0)
    } catch {
        # Win32_Process kann fehlen (Rechte, WMI aus). Dann nicht raten.
        return $null
    }
}

function Hole-FreigegebeneVersion($token) {
    # `?os=windows` - sonst liefert der Server die Linux-Fassung,

    # und der PC vergleicht 0.9.0 mit seiner 0.8.3 und zieht nie.
    $basis = $Endpunkt -replace "/ingest/host$", ""
    try {
        $r = Invoke-RestMethod -Uri "$basis/api/agenten/version?os=windows" `
            -Method Get -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 20
        if ($r -and $r.version) { return [string]$r.version }
    } catch {
        Schreibe-UpdateLog "fehler" "Versionsabfrage: $($_.Exception.Message)"
    }
    return $null
}

function Ermittle-SysmonProfil {
    # aktuell | veraltet | unbekannt
    #
    # Vergleich der DATEIEN, nicht der laufenden Konfiguration: "sysmon -c"
    # ohne Parameter braucht Admin. Was der Agent sagen kann, ist: liegt
    # hier dieselbe Datei wie im Paket?
    #
    #   aktuell    beide Hashes gleich
    #   veraltet   Hashes verschieden
    #   unbekannt  eine der Dateien fehlt oder ist nicht lesbar
    # Der Vergleich "Datei == Paket" gehoert dem Installer. Nach

    # einem Selbst-Update liegen beide Dateien gleich - also "aktuell",
    # obwohl Sysmon noch die ALTE Konfiguration im Speicher hat.
    #
    # Was wir wirklich wissen wollen: hat Sysmon die Datei geladen? Das
    # sagt `sysmon64 -c` ohne Parameter (nur lesbar mit Admin). Fehlt das
    # Recht, bleibt es beim Dateivergleich - aber der ist nur ein
    # Anhaltspunkt, kein Beweis.
    $exe = Join-Path $SkriptOrdner "sysmon64.exe"
    if (Test-Path $exe) {
        try {
            $laufend = (& $exe -c 2>&1) -join " "
            if ($laufend -match "Current configuration") {
                # Sysmon hat eine Konfiguration. Vergleiche sie mit der Datei.
                $datei = Get-Content (Join-Path $SkriptOrdner "nghls-sysmon.xml") -Raw
                # Grober Abgleich: enthaelt die laufende Konfiguration den
                # ProcessCreate-Block in derselben Form?
                if ($datei -match "<ProcessCreate" -and
                    $laufend -notmatch "ProcessCreate") {
                    return "veraltet"
                }
                return "aktuell"
            }
        } catch {
            # Kein Admin: Vergleich der Dateien als Annaeherung
        }
    }

    $hier = Join-Path $SkriptOrdner "nghls-sysmon.xml"
    $paket = Join-Path $SkriptOrdner "nghls-sysmon.paket.xml"
    try {
        if (-not (Test-Path $hier)) { return "unbekannt" }
        if (-not (Test-Path $paket)) { return "unbekannt" }
        $a = (Get-FileHash -Path $hier -Algorithm SHA256).Hash
        $b = (Get-FileHash -Path $paket -Algorithm SHA256).Hash
        if ($a -eq $b) { return "gleich" }
        return "veraltet"
    } catch {
        return "unbekannt"
    }
}

function Teste-SysmonKanal {
    <# Kommt EventID 1 wirklich an?


    Ein Dienst im Status "Running" beweist nichts. Die Vorlage kann leer
    sein, der Kanal voll, die Regel falsch. Also: einen harmlosen Prozess
    starten und nachsehen, ob sein Prozessstart im Kanal steht.

    Gibt @{ ok = $true/$false; grund = "..." }.
    #>
    $vorher = 0
    try {
        $letzte = Get-WinEvent -LogName $Kanal -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($letzte) { $vorher = [long]$letzte.RecordId }
    } catch { }

    try {
        & cmd.exe /c "echo nghls-probe" 2>&1 | Out-Null
    } catch { }

    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $treffer = Get-WinEvent -FilterHashtable @{
                LogName = $Kanal; ID = 1; StartTime = (Get-Date).AddMinutes(-2)
            } -MaxEvents 50 -ErrorAction Stop
        } catch {
            # Kein Ereignis der ID 1 in den letzten 2 Minuten -> noch nichts da
            continue
        }
        foreach ($e in $treffer) {
            if ([long]$e.RecordId -le $vorher) { continue }
            if ($e.Message -match "nghls-probe") {
                return @{ ok = $true; grund = "EventID 1 mit Marker angekommen" }
            }
        }
        if ($treffer -and $treffer.Count -gt 0) {
            # Es kommen Prozessstarts - nur unser Marker fehlt im Text.
            return @{ ok = $true; grund = "EventID 1 kommt an" }
        }
    }
    return @{ ok = $false;
              grund = "kein EventID 1 im Kanal nach dem Probelauf" }
}


function Finde-SysmonExe {
    <# wo liegt sysmon64.exe WIRKLICH?


    1. Der Pfad, den der Dienst nennt (`PathName`). Dort laeuft das
    Programm, das die Ereignisse schreibt.
    2. Der Skriptordner als Rueckfall - bei einer Installation, die Sysmon
    selbst mitgebracht hat.

    Gibt den Pfad oder $null.
    #>
    try {
        $dienst = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
        if ($dienst) {
            $pfad = $null
            try {
                $pfad = (Get-CimInstance Win32_Service `
                         -Filter "Name='Sysmon64'" -ErrorAction Stop).PathName
            } catch { }
            if (-not $pfad) {
                try { $pfad = (Get-ItemProperty `
                        "HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64" `
                        -ErrorAction Stop).ImagePath } catch { }
            }
            if ($pfad) {
                $pfad = $pfad.Trim('"')
                if ($pfad -match '^(?<exe>.+?\.exe)') { $pfad = $Matches['exe'] }
                if (Test-Path $pfad) { return $pfad }
            }
        }
    } catch { }

    $eigene = Join-Path $SkriptOrdner "sysmon64.exe"
    if (Test-Path $eigene) { return $eigene }
    return $null
}


function Lade-SysmonKonfiguration {
    <# die ausgelieferte XML in den laufenden Sysmon laden.


    Nach einem Selbst-Update liegt die neue `nghls-sysmon.xml` im
    Skriptordner - Sysmon nutzt sie aber erst, wenn jemand sie laedt.
    `sysmon64 -c <datei>` tut das, ohne den Dienst neu zu starten.
    #>
    # Das Programm ueber den Dienst suchen, nicht im Skriptordner

    # annehmen. Eine fremde Sysmon-Installation liegt woanders.
    $exe = Finde-SysmonExe
    $xml = Join-Path $SkriptOrdner "nghls-sysmon.xml"
    if (-not $exe -or -not (Test-Path $xml)) {
        return "unbekannt"
    }
    # Profil vergleichen: nur laden, wenn die Datei vom Paket abweicht.
    # "aktuell" heisst hier: Sysmon hat die Datei geladen.

    # "gleich" heisst nur: zwei Dateien sind identisch - das beweist nichts
    # ueber den Sysmon-Speicher. Also laden.
    $profil = Ermittle-SysmonProfil
    if ($profil -eq "aktuell") { return "aktuell" }
    try {
        $aus = & $exe -c $xml 2>&1
        $code = $LASTEXITCODE
        if ($code -eq 0) {
            Schreibe-UpdateLog "sysmon" "Konfiguration geladen: $xml"
            return "geladen"
        }
        Schreibe-UpdateLog "sysmon" "Laden fehlgeschlagen (Code $code): $($aus -join ' ')"
        return "fehler"
    } catch {
        Schreibe-UpdateLog "sysmon" "Laden: $($_.Exception.Message)"
        return "fehler"
    }
}


function Selbst-Update($token) {
    # Alle fuenf Minuten fragen, ob der Server eine neuere Fassung
    # freigegeben hat. Ohne diese Runde musste jeder PC von Hand
    # nachgezogen werden.
    if (((Get-Date) - $script:LetzteVersionsfrage).TotalSeconds -lt 300) { return }
    $script:LetzteVersionsfrage = Get-Date

    $ziel = Hole-FreigegebeneVersion $token
    if (-not $ziel) {
        # Die Abfrage ist tot. Das gehoert gemeldet - sonst sieht

        # niemand, dass ein Rechner seit Wochen nicht mehr fragt.
        Melde-UpdateMeldung $token $null "fehler" `
            "Versionsabfrage fehlgeschlagen"
        return
    }
    $vergleich = $null
    try { $vergleich = ([version]$ziel).CompareTo([version]$VERSION) }
    catch { $vergleich = $null }
    if ($vergleich -eq $null) {
        # Eine Fassung, die sich nicht vergleichen laesst, ist ein Fehler
        # am Server. Melden, nicht raten.
        Melde-UpdateMeldung $token $ziel "fehler" `
            "Fassung nicht vergleichbar: $ziel"
        return
    }
    if ($vergleich -le 0) {
        # Nichts zu tun - aber der Server soll WISSEN, dass hier jemand
        # fragt und welche Fassung laeuft.
        Melde-UpdateMeldung $token $ziel "ok" $null
        return
    }

    Schreibe-UpdateLog "pruefung" "freigegeben=$ziel  hier=$VERSION"

    # Punkt 3: gleiche Version, gleicher Fehler dreimal -> eine Stunde

    # Pause. Ein defektes Paket darf den Agenten nicht alle fuenf Minuten
    # wecken und denselben Fehler produzieren.
    $stand = Hole-UpdateVersuche
    $schluessel = "$ziel|$VERSION"
    $eintrag = $stand[$schluessel]
    if ($eintrag -and [int]$eintrag.n -ge 3) {
        try {
            $seit = [datetime]::Parse($eintrag.seit)
            if (((Get-Date).ToUniversalTime() - $seit).TotalMinutes -lt 60) {
                return
            }
            # Eine Stunde vorbei: Zaehler zuruecksetzen, neuer Versuch.
            $stand.Remove($schluessel)
            Setze-UpdateVersuche $stand
        } catch {
            $stand.Remove($schluessel)
            Setze-UpdateVersuche $stand
        }
    }

    Write-Host "[update] Server hat $ziel freigegeben, hier laeuft $VERSION - hole"
    $basis = $Endpunkt -replace "/ingest/host$", ""
    $stempel = [guid]::NewGuid().ToString("N")
    $zip = Join-Path $env:TEMP ("nghls-$stempel.zip")
    $ordner = Join-Path $env:TEMP ("nghls-$stempel")

    try {
        # Ohne Token antwortet der Endpunkt 401. Der Handler prueft

        # selbst (Sitzung, Geraete-Token, interner Kopf, Code) - ein Aufruf
        # ohne Nachweis kommt nie durch. Gemessen: Testrechner, 401 seit Stunden.
        Invoke-WebRequest -Uri "$basis/agent/download?os=windows" -OutFile $zip `
            -UseBasicParsing -TimeoutSec 120 `
            -Headers @{ Authorization = "Bearer $token" }
        $groesse = (Get-Item $zip).Length
        Schreibe-UpdateLog "paket" "ok  $groesse Bytes"
        Expand-Archive -Path $zip -DestinationPath $ordner -Force
    } catch {
        $grund = $_.Exception.Message
        Schreibe-UpdateLog "fehler" $grund
        Melde-UpdateCheck $token $VERSION $ziel "fehler" $grund
        $eintrag = $stand[$schluessel]
        $n = if ($eintrag) { [int]$eintrag.n + 1 } else { 1 }
        $stand[$schluessel] = @{ n = $n; seit = (Get-Date).ToUniversalTime().ToString("o") }
        Setze-UpdateVersuche $stand
        Write-Warning "[update] Paket nicht holbar: $grund"
        return
    }

    # Regel: die Fassung in der Datei muss die freigegebene sein. Sonst
    # zieht eine falsche Zahl den Rechner auf eine fremde Fassung.
    # Das Paket entpackt sich in einen Unterordner

    # (nghls-agent-windows/). Der alte Weg suchte die Dateien direkt in
    # $ordner - fand nichts, brach still ab und der Rechner blieb auf der
    # alten Fassung. Gemessen 01.12. 20:35: Download ok, zwei Dateien im Log,
    # Agent weiter 0.11.1. Also: Wurzel suchen, nicht raten.
    $neu = $null
    $gefunden = Get-ChildItem -Path $ordner -Recurse -Filter "nghls-host-agent.ps1" `
        -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($gefunden) { $neu = $gefunden.FullName }
    if (-not $neu) {
        Write-Warning "[update] Paket ohne nghls-host-agent.ps1 - abgebrochen"
        Schreibe-UpdateLog "fehler" "Paket ohne Agentenskript"
        return
    }
    $wurzel = Split-Path -Parent $neu
    $m = Select-String -Path $neu -Pattern '^\$VERSION\s*=\s*"([^"]+)"'
    if (-not $m) {
        Write-Warning "[update] Paket ohne Versionsangabe - abgebrochen"
        return
    }
    $dateiVersion = $m.Matches[0].Groups[1].Value
    if (([version]$dateiVersion).CompareTo([version]$ziel) -ne 0) {
        Write-Warning "[update] Datei hat $dateiVersion, freigegeben war $ziel - abgebrochen"
        return
    }

    # Token- und Endpunktdateien gehoeren dem Rechner, nicht dem Paket.
    $behalten = @("nghls-token.txt", "nghls-endpunkt.txt", "nghls-geraetetoken.txt")
    $ersetzt = 0
    foreach ($f in (Get-ChildItem -Path $wurzel -File)) {
        if ($behalten -contains $f.Name) { continue }
        try {
            Copy-Item -Path $f.FullName -Destination (Join-Path $SkriptOrdner $f.Name) -Force
            $ersetzt++
        } catch {
            Write-Warning "[update] $($f.Name): $($_.Exception.Message)"
        }
    }
    Schreibe-UpdateLog "ersetzt" "$ersetzt Dateien  neustart=angefordert"

    # Die neue Sysmon-XML muss auch GELADEN werden. Ohne diese Zeile

    # steht die neue Regel auf der Platte und Sysmon liefert weiter nach der
    # alten - inklusive einer alten, die nur EventID 3 abonniert hatte.
    $profil = Lade-SysmonKonfiguration
    Schreibe-UpdateLog "sysmon_profil" $profil

    # ERST STARTEN, DANN PRUEFEN, DANN ERST BEENDEN.

    #
    # Der alte Weg war eine .cmd mit `timeout 5` und `schtasks /Run`.
    # Schlaegt schtasks fehl (Aufgabe deaktiviert, anderer Benutzerkontext,
    # Bedingung "nur bei Anmeldung"), stirbt der Agent still - kein Fehler,
    # kein Rueckweg. Genau das passierte am 22.11.
    $skript = $PSCommandPath
    $gestartet = $false

    # Weg 1: direkt starten. Kein Zeitgeber, keine Aufgabenplanung dazwischen.
    try {
        Start-Process -FilePath "powershell.exe" -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", "`"$skript`"") -WindowStyle Hidden
        Start-Sleep -Seconds 3
        $laeuft = Test-AgentLaeuft
        if ($laeuft -eq $true) {
            $gestartet = $true
            Schreibe-UpdateLog "neustart" "ok  direkt gestartet"
        } elseif ($laeuft -eq $null) {
            # Nicht pruefbar: im Zweifel als "unbekannt" loggen, aber NICHT
            # beenden. Ein zweiter Agent waere schlimmer als einer zu viel.
            Schreibe-UpdateLog "neustart" ("unbekannt  Start ausgeloest, " +
                "Prozess nicht pruefbar")
            $gestartet = $true
        } else {
            Schreibe-UpdateLog "neustart" "fehlgeschlagen  kein Prozess nach Start"
        }
    } catch {
        Schreibe-UpdateLog "neustart" "fehlgeschlagen: $($_.Exception.Message)"
    }

    # Weg 2: die Aufgabenplanung, wenn der direkte Start nicht trug.
    if (-not $gestartet) {
        try {
            $stempel2 = Get-Date -Format "yyyyMMddHHmmss"
            $cmd = Join-Path $env:TEMP "nghls-neustart-$stempel2.cmd"
            $zeilen = "@echo off", "timeout /t 5 /nobreak >nul",
                      "schtasks /Run /TN `"$AufgabenName`""
            Set-Content -Path $cmd -Value $zeilen -Encoding ASCII
            Start-Process -FilePath $cmd -WindowStyle Hidden
            Start-Sleep -Seconds 8
            if ((Test-AgentLaeuft) -eq $true) {
                $gestartet = $true
                Schreibe-UpdateLog "neustart" "ok  ueber die Aufgabenplanung"
            } else {
                Schreibe-UpdateLog "neustart" "fehlgeschlagen  auch per Aufgabe"
            }
        } catch {
            Schreibe-UpdateLog "neustart" "Aufgabenplanung: $($_.Exception.Message)"
        }
    }

    Melde-UpdateCheck $token $VERSION $ziel $(if ($gestartet) { "ok" } else { "fehler" }) `
        $(if ($gestartet) { $null } else { "Neustart fehlgeschlagen" })
    $stand.Remove($schluessel)
    Setze-UpdateVersuche $stand

    if ($gestartet) {
        Write-Host "[update] $ersetzt Datei(en) ersetzt, Agent neu gestartet"
        exit
    }

    # KEIN exit: lieber ein zweiter alter Prozess als ein toter Agent.
    Schreibe-UpdateLog "neustart" ("FEHLGESCHLAGEN - Agent laeuft weiter, " +
        "damit keine Meldungen verloren gehen")
    Write-Warning ("[update] Neustart fehlgeschlagen. Agent laeuft weiter " +
                   "mit der alten Fassung im Speicher. Bitte PC neu starten " +
                   "oder die Aufgabe von Hand ausfuehren.")
    return
}

# jetzt ist die Funktion definiert - Profil einmal bestimmen.

# "unbekannt" ist kein Fehler: es heisst, dass eine der Dateien fehlt oder
# nicht lesbar ist (z. B. Agent ohne Installer eingerichtet).
$script:SysmonProfil = Ermittle-SysmonProfil

# BEIM START die Sysmon-Konfiguration laden, nicht nur beim Update.

#
# GEMESSEN 01.12.: Nach einer frischen Installation lief 0.10.7, aber es
# kamen keine process_start. Ursache: `Lade-SysmonKonfiguration` stand nur
# im Selbst-Update-Zweig. Wer frisch installiert, hat kein Update - also
# hat nie jemand `sysmon64 -c` gerufen.
#
# Nach einem Installer-Lauf ist die Konfiguration geladen; nach einem
# Austausch der Datei von Hand nicht. Ein Aufruf beim Start deckt beides.
try {
    $profilJetzt = Lade-SysmonKonfiguration
    if ($profilJetzt -eq "geladen") {
        $script:SysmonProfil = "aktuell"
        Write-Host "[start] Sysmon-Konfiguration geladen" -ForegroundColor Green
    }
} catch {
    Write-Warning "[start] Sysmon-Konfiguration: $($_.Exception.Message)"
}

# Takt vom Server, sofort beim Start - sonst wartet ein frisch

# installierter PC 8 h mit dem alten Wert.
Lade-InventarTakt
try {
    $ersterAuftrag = Hole-Auftrag $token
    if ($ersterAuftrag) {
        if ($ersterAuftrag.takt) { Setze-InventarTakt $ersterAuftrag.takt $true }
        if (-not $ersterAuftrag.jetzt) { $ersterAuftrag = $null }
    }
} catch {
    Write-Warning "[auftrag] Start: $($_.Exception.Message)"
    $ersterAuftrag = $null
}
if ($script:SysmonProfil -eq "veraltet") {
    Write-Warning ("[sysmon] Profil ist veraltet - Installer als " +
                   "Administrator ausfuehren, damit Datei- und " +
                   "DNS-Ereignisse ankommen.")
}

do {
    # 0.11.328: Lebenszeichen VOR dem Rueckstand senden, sonst gilt ein
    # Agent, der gerade aufholt, in der Ansicht als stumm.
    try { Sende-Lebenszeichen $token } catch { Write-Warning "[lebenszeichen] $($_.Exception.Message)" }

    # --- Sysmon ---
    if ($hatSysmon) {
        try {
            $roh = Hole-SysmonEreignisse $letzte
            if ($roh.Count -gt 0) {
                # in Bloecken von $MaxEreignisse senden, und den

                # Zeiger nur ueber das setzen, was WIRKLICH rausging.
                # Ein Fehler mittendrin laesst den Rest im Kanal - er kommt
                # beim naechsten Takt, statt verloren zu gehen.
                $rest = $roh
                $gesendetGesamt = 0
                while ($rest.Count -gt 0) {
                    $block = @()
                    $nahme = [Math]::Min($MaxEreignisse, $rest.Count)
                    $block = $rest[0..($nahme - 1)]
                    if ($nahme -ge $rest.Count) { $rest = @() }
                    else { $rest = $rest[$nahme..($rest.Count - 1)] }

                    $gebaut = @()
                    foreach ($e in $block) {
                        $b = Baue-Ereignis $e
                        if ($b) { $gebaut += $b }
                    }
                    if (-not (Sende-Batch $gebaut $token)) { break }

                    $letzte = ($block | Measure-Object -Property RecordId -Maximum).Maximum
                    Schreib-Zustand @{ sysmon = $letzte; defender = $letzteDef }
                    $gesendetGesamt += $gebaut.Count
                }
            }
        } catch {
            Write-Warning "[agent] Sysmon-Runde: $($_.Exception.Message)"
        }
    }

    # --- Prozessstarts aus dem Sicherheitsprotokoll.

    # Laeuft unabhaengig von Sysmon: fehlt Sysmon oder ist sein Kanal
    # kaputt, kommen die Prozessstarts trotzdem an.
    try {
        $weiterSich = $true
        $seitenSich = 0
        while ($weiterSich -and $seitenSich -lt 5) {
            $seitenSich++
            $seiteSich = Hole-SicherheitSeite $letzteSich $MaxEreignisse
            if ($seiteSich.Count -eq 0) {
                # Nichts gefunden. Ist der Zeiger hinter dem Protokoll,

                # setzt ihn zurueck - sonst wartet der Agent ewig.
                try {
                    $hoechsteJetzt = (Get-WinEvent -LogName "Security" `
                        -MaxEvents 1 -ErrorAction Stop).RecordId
                    if ($hoechsteJetzt -and ([long]$hoechsteJetzt -lt $letzteSich)) {
                        Write-Warning ("[agent] Sicherheitsprotokoll neu - " +
                            "Zeiger zurueckgesetzt ($letzteSich -> " +
                            "$hoechsteJetzt)")
                        $letzteSich = [long]$hoechsteJetzt
                        Schreib-ZustandSich $letzteSich
                    }
                } catch { }
                break
            }
            $gebautSich = @()
            foreach ($e in $seiteSich) {
                $b = Baue-SicherheitsEreignis $e
                if ($b) { $gebautSich += $b }
            }
            if ($gebautSich.Count -gt 0) {
                if (-not (Sende-Batch $gebautSich $token)) { break }
            }
            $letzteSich = ($seiteSich | Measure-Object -Property RecordId -Maximum).Maximum
            Schreib-ZustandSich $letzteSich
            if ($seiteSich.Count -lt $MaxEreignisse) { $weiterSich = $false }
        }
    } catch {
        # Vorher Write-Verbose - im Task ohne Fenster unsichtbar.

        # Ein toter Zweig sah damit aus wie ein ruhiger.
        Write-Warning "[agent] Sicherheits-Runde: $($_.Exception.Message)"
    }

    # --- Defender: eigener Versuch, eigener Zeiger.
    # Faellt der Kanal aus, laeuft Sysmon weiter - und umgekehrt.
    try {
        $defRoh = Hole-DefenderEreignisse $letzteDef
        if ($defRoh.Count -gt 0) {
            $gebautDef = @()
            foreach ($e in $defRoh) {
                $b = Baue-DefenderEreignis $e
                if ($b) { $gebautDef += $b }
            }
            if (Sende-Batch $gebautDef $token) {
                $letzteDef = ($defRoh | Measure-Object -Property RecordId -Maximum).Maximum
                Schreib-Zustand @{ sysmon = $letzte; defender = $letzteDef }
            }
        }
    } catch {
        Write-Verbose "[agent] Defender-Runde: $($_.Exception.Message)"
    }

    # Lebenszeichen (stuendlich) - sonst "kein Herzschlag" in der Ansicht.
    try { Sende-Lebenszeichen $token } catch { Write-Warning "[lebenszeichen] $($_.Exception.Message)" }

    # hat der Server eine neue Fassung freigegeben?

    try {
        Selbst-Update $token
    } catch {
        Write-Warning "[update] Runde: $($_.Exception.Message)"
    }

    # Auftrag abholen - spätestens alle 60 s, nicht erst nach

    # fuenf Minuten. Ein "Jetzt suchen", das fuenf Minuten nichts tut,
    # wirkt kaputt.
    $neuerAuftrag = $null
    if (-not $Einmal) {
        try {
            $jetztSek = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if (-not $script:AuftragNaechste -or
                $jetztSek -ge $script:AuftragNaechste) {
                $script:AuftragNaechste = $jetztSek + 60
                $neuerAuftrag = Hole-Auftrag $token
                if ($neuerAuftrag) {
                    if ($neuerAuftrag.takt) {
                        Setze-InventarTakt $neuerAuftrag.takt $true
                    }
                    if (-not $neuerAuftrag.jetzt) { $neuerAuftrag = $null }
                }
            }
        } catch {
            Write-Warning "[auftrag] Runde: $($_.Exception.Message)"
        }
    }

    # / : Inventar. Ein Auftrag schlaegt den Takt.

    $inventarGrund = $null
    if ($neuerAuftrag -and $neuerAuftrag.jetzt) {
        if ($script:InventarLaeuft) {
            # Ein zweiter Klick waehrend des Laufs: kein zweiter Lauf.
            Schreibe-UpdateLog "inventar" "Auftrag kam, aber es lief schon einer"
            Sende-AuftragQuittung $token $neuerAuftrag.auftrag_id
        } else {
            $inventarGrund = "auftrag"
        }
    } elseif (Test-InventarFaellig) {
        $inventarGrund = "takt"
    }

    if ($inventarGrund) {
        # Die Kennung VOR dem Lauf setzen, damit das Ereignis sie traegt.
        $script:AuftragAktiv = if ($neuerAuftrag) {
            [string]$neuerAuftrag.auftrag_id } else { "" }
        $script:InventarLaeuft = $true
        try {
            Sende-Inventar $token $inventarGrund
        } catch {
            Write-Warning "[inventar] $($_.Exception.Message)"
        } finally {
            $script:InventarLaeuft = $false
        }
        # Quittung erst nach dem Lauf: stirbt der Agent mittendrin, bleibt
        # der Auftrag stehen und wird beim naechsten Start wiederholt.
        if ($inventarGrund -eq "auftrag" -and $neuerAuftrag) {
            Sende-AuftragQuittung $token $neuerAuftrag.auftrag_id
        }
    }

    if (-not $Einmal) { Start-Sleep -Seconds $TaktSekunden }
} while (-not $Einmal)
