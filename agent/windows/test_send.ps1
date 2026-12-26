# Sende-Batch gegen den echten Aufnahmedienst auf .80
$Fehler = @()
$text = Get-Content "/tmp/t27/nghls-host-agent.ps1" -Raw
$start = $text.IndexOf('$SysmonAktionen = @{')
$ende  = $text.IndexOf('# --- Hauptteil ---')
Invoke-Expression $text.Substring($start, $ende - $start)

$env:COMPUTERNAME = "win-test"
$Endpunkt = $env:ENDPUNKT_TEST
$token    = $env:TOKEN_TEST

$events = @(
  @{ ts = "2026-11-14T13:40:00Z"; source = "sysmon"; action = "process_start";
     process = "C:\Windows\System32\cmd.exe"; command_line = "cmd.exe /c whoami";
     user = "WIN\Testuser"; message = "Prozess gestartet" },
  @{ ts = "2026-11-14T13:40:01Z"; source = "sysmon"; action = "network_connect";
     # Dokumentationsadresse statt Labor-IP.

    src_ip = "192.0.2.50"; dst_ip = "8.8.8.8"; dst_port = 443;
     process = "chrome.exe"; message = "Verbindung" }
)

Write-Host "=== Senden ==="
$ok = Sende-Batch $events $token
Write-Host "  Rueckgabe: $ok"

Write-Host "=== Nochmal (Idempotenz) ==="
$ok2 = Sende-Batch $events $token
Write-Host "  Rueckgabe: $ok2"

Write-Host "=== Falscher Token ==="
$ok3 = Sende-Batch $events "falschertoken"
Write-Host "  Rueckgabe (soll False): $ok3"

Write-Host "=== Ohne Token ==="
try {
  $r = Invoke-RestMethod -Uri $Endpunkt -Method Post -ContentType "application/json" -Body '{"host":"x","events":[]}' -TimeoutSec 15
  Write-Host "  UNERWARTET: $r"
} catch {
  $code = [int]$_.Exception.Response.StatusCode
  Write-Host "  HTTP $code"
}
