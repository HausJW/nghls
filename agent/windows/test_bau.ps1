# Prueft Baue-Ereignis mit nachgebauten Event-Objekten (kein Sysmon auf Linux).
$Fehler = @()
function Assert($name, $ist, $soll) {
    if ("$ist" -ne "$soll") {
        $script:Fehler += "$name : ist='$ist' soll='$soll'"
        Write-Host "  FEHLT $name ('$ist' statt '$soll')"
    } else {
        Write-Host "  ok   $name = $ist"
    }
}

# Funktionen aus dem Skript laden, ohne den Hauptteil zu starten
$text = Get-Content "/tmp/t27/nghls-host-agent.ps1" -Raw
$start = $text.IndexOf('$SysmonAktionen = @{')
$ende = $text.IndexOf('# --- Hauptteil ---')
$teil = $text.Substring($start, $ende - $start)
Invoke-Expression $teil

# Fake-Event: 1 = Prozessstart
function New-FakeEvent([int]$id, [hashtable]$daten) {
    $xmlDaten = ""
    foreach ($k in $daten.Keys) {
        $xmlDaten += "<Data Name=`"$k`">$($daten[$k])</Data>"
    }
    $xml = "<Event><System><EventID>$id</EventID></System><EventData>$xmlDaten</EventData></Event>"
    $obj = [pscustomobject]@{
        Id = $id
        RecordId = 42
        TimeCreated = (Get-Date "2026-11-14T13:00:00Z").ToUniversalTime()
        Message = "Testnachricht`nZeile 2"
    }
    $obj | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $xml }.GetNewClosure()
    return $obj
}

Write-Host "=== 1 Prozessstart ==="
$e = New-FakeEvent 1 @{ Image = "C:\Windows\System32\cmd.exe"; CommandLine = "cmd.exe /c whoami"; User = "PC\Testuser" }
$b = Baue-Ereignis $e
Assert "action" $b.action "process_start"
Assert "source" $b.source "sysmon"
Assert "process" $b.process "C:\Windows\System32\cmd.exe"
Assert "user" $b.user "PC\Testuser"
Assert "kein Zeilenumbruch" ($b.message -like "*`n*") "False"

Write-Host "=== 3 Verbindung ==="
$e = New-FakeEvent 3 @{ SourceIp = "192.0.2.50"; DestinationIp = "8.8.8.8"; DestinationPort = "443"; Image = "chrome.exe"; User = "PC\Testuser" }
$b = Baue-Ereignis $e
Assert "action" $b.action "network_connect"
Assert "src_ip" $b.src_ip "192.0.2.50"
Assert "dst_ip" $b.dst_ip "8.8.8.8"
Assert "dst_port" $b.dst_port "443"

Write-Host "=== 22 DNS ==="
$e = New-FakeEvent 22 @{ QueryName = "example.org"; Image = "chrome.exe" }
$b = Baue-Ereignis $e
Assert "action" $b.action "dns_query"
Assert "message" $b.message "DNS: example.org"

Write-Host "=== unbekannte EventID ==="
$e = New-FakeEvent 99 @{ Foo = "bar" }
Assert "gibt null" (Baue-Ereignis $e) ""

Write-Host "=== leere Felder weg ==="
$e = New-FakeEvent 1 @{ Image = "x.exe"; CommandLine = ""; User = "" }
$b = Baue-Ereignis $e
Assert "kein command_line" ($b.ContainsKey("command_line")) "False"
Assert "kein user" ($b.ContainsKey("user")) "False"

Write-Host ""
if ($Fehler.Count -eq 0) { Write-Host "ALLE TESTS OK" } else { Write-Host "$($Fehler.Count) FEHLER"; exit 1 }
