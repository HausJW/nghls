# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
<#
.SYNOPSIS
    : Windows-Inventar - installierte Software und lauschende Ports.


.DESCRIPTION
    Wird vom Sammler (nghls-host-agent.ps1) aufgerufen, nicht von Hand.
    Liefert ein Objekt, das direkt an /ingest/inventory geht.

    Pakete:  Registry Uninstall\* (DisplayName, DisplayVersion)
             + Get-HotFix (KB-Nummern als "Updates")
    Ports:   Get-NetTCPConnection -State Listen
             + Get-NetUDPEndpoint

    Kein Scan. Die Registry ist eine Datei, die es ohnehin gibt -
    Get-NetTCPConnection fragt die Socket-Tabelle des Kernels.

.PARAMETER NurAnzeigen
    Gibt das Objekt aus, ohne zu senden.
#>

# keine eigene Version. Der Host-Agent liegt daneben und ist die

# Wahrheit - sonst gibt es zwei Zahlen und die aeltere gewinnt.
$hostAgent = Join-Path $PSScriptRoot "nghls-host-agent.ps1"
if (-not (Test-Path $hostAgent)) {
    throw "Host-Agent nicht gefunden: $hostAgent"

}
$_m = Select-String -Path $hostAgent -Pattern '^\$VERSION\s*=\s*"([^"]+)"'
if (-not $_m -or -not $_m.Matches.Count) {
    throw "Version im Host-Agenten nicht gefunden: $hostAgent"

}
$VERSION = $_m.Matches[0].Groups[1].Value

$MAX_PAKETE = 800
$MAX_PORTS = 300

# Registry-Pfade, in denen installierte Software steht. 64-Bit zuerst:
# auf einem 64-Bit-System liegt das meiste dort, und Wow6432Node wuerde
# sonst doppelt zaehlen.
# -14: GEMESSEN - hier stand HKCU:. Der Dienst laeuft als SYSTEM;

# HKCU ist dann das Profil von SYSTEM, nicht das eines angemeldeten
# Benutzers. Benutzersoftware (Chrome, Zoom, Teams je Benutzer) fehlte.
#
# Jetzt werden die geladenen Benutzer-Hives aus HKU aufgezaehlt:
# HKEY_USERS\<SID>\...\Uninstall. Systemprofile (S-1-5-18, S-1-5-19,
# S-1-5-20, Klassenhive _Classes) bleiben aussen vor.
$UninstallPfade = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
foreach ($sid in @(Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue |
                    Where-Object {
                        $_.PSChildName -match '^S-1-5-21-' -and
                        $_.PSChildName -notmatch '_Classes$'
                    })) {
    $UninstallPfade += "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    $UninstallPfade += "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
}

function Hole-Pakete {
    $pakete = @{}
    $quelle = "registry"

    foreach ($pfad in $UninstallPfade) {
        try {
            $eintraege = Get-ItemProperty -Path $pfad -ErrorAction SilentlyContinue
        } catch {
            continue
        }
        foreach ($e in $eintraege) {
            $name = $e.DisplayName
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            # Patches und Sprachpakete sind kein "installiertes Programm".
            if ($e.SystemComponent -eq 1) { continue }
            if ($e.ParentKeyName -and $e.ReleaseType -eq "Update") { continue }
            if ($e.ReleaseType -eq "Security Update") { continue }

            $ver = $e.DisplayVersion
            if ([string]::IsNullOrWhiteSpace($ver)) { $ver = "" }
            # Schluessel ist Name+Version, damit zwei Versionen desselben
            # Programms nicht zu einem Eintrag verschmelzen.
            $pakete["$name|$ver"] = @{
                name    = $name
                version = $ver
                quelle  = "registry"
            }
        }
    }

    # -19: GEMESSEN - Get-HotFix stand hier UND in Hole-Updates.

    # Dieselben KBs gingen als Paket und als Update raus, doppelt gezaehlt.
    # Einmal, an einer Stelle: Hole-Updates. Das "updates"-Feld im
    # Inventar ist die Wahrheit fuer installierte Hotfixes.
    #
    # Ausserdem klar benannt: das sind INSTALLIERTE Hotfixes, keine
    # fehlenden Updates. Ein fehlendes Update kennt der Agent nicht.

    $liste = @($pakete.Values | Sort-Object { $_.name })
    if ($liste.Count -eq 0) {
        # Fallback: DISM, wenn die Registry leer ist (selten, aber moeglich)
        # -18: GEMESSEN - das Muster erwartete die ENGLISCHE Ausgabe

        # ("Package for", "Installed"). Auf einem deutschen Windows stand
        # dort "Paket fuer ...", und die Liste blieb leer, ohne dass es
        # jemand merkte.
        # Jetzt: Get-WindowsPackage (sprachunabhaengig, Objekt statt Text).
        # Wenn auch das nicht geht: als "nicht ermittelbar" MELDEN.
        try {
            foreach ($wp in @(Get-WindowsPackage -Online -ErrorAction Stop)) {
                if ($null -eq $wp) { continue }
                $n = [string]$wp.PackageName
                if ([string]::IsNullOrWhiteSpace($n)) { continue }
                $liste += @{
                    name    = $n
                    version = [string]$wp.ReleaseType
                    quelle  = "dism"
                }
            }
            $quelle = "dism"
        } catch {
            Write-Verbose "Get-WindowsPackage nicht verfuegbar: $($_.Exception.Message)"
            $quelle = "nicht-ermittelbar"
        }
    }
    return @{ liste = $liste; quelle = $quelle }
}

function Hole-Ports {
    $ports = @()
    $gesehen = @{}

    # TCP: nur lauschende Verbindungen. Established ist kein offener Port.
    try {
        foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) {
            $adresse = $c.LocalAddress
            $nr = [int]$c.LocalPort
            $schluessel = "tcp|$nr|$adresse"
            if ($gesehen.ContainsKey($schluessel)) { continue }
            $gesehen[$schluessel] = $true

            $prozess = ""
            try {
                if ($c.OwningProcess) {
                    $prozess = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                }
            } catch { }

            $ports += @{
                proto    = "tcp"
                port     = $nr
                adresse  = $adresse
                prozess  = if ($prozess) { $prozess } else { "" }
            }
        }
    } catch {
        Write-Verbose "Get-NetTCPConnection nicht verfuegbar"
    }

    # -21: GEMESSEN - eine Bindung an einen UDP-Socket beweist

    # KEINE externe Erreichbarkeit. Der Port kann hinter der Firewall
    # liegen, oder der Socket gehoert einer Anwendung, die nur sendet.
    # Darum wird UDP als "gebunden" gefuehrt, nicht als bestaetigt offen.
    #
    # UDP hat keinen "Listen"-Zustand - es gibt nur gebundene Endpunkte.
    try {
        foreach ($c in Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
            $adresse = $c.LocalAddress
            $nr = [int]$c.LocalPort
            $schluessel = "udp|$nr|$adresse"
            if ($gesehen.ContainsKey($schluessel)) { continue }
            $gesehen[$schluessel] = $true

            $prozess = ""
            try {
                if ($c.OwningProcess) {
                    $prozess = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                }
            } catch { }

            $ports += @{
                proto    = "udp"
                port     = $nr
                adresse  = $adresse
                prozess  = if ($prozess) { $prozess } else { "" }
                # -21: nicht "offen", sondern nur gebunden.

                zustand  = "gebunden"
            }
        }
    } catch {
        Write-Verbose "Get-NetUDPEndpoint nicht verfuegbar"
    }

    return $ports
}

function Hole-Updates {
    # D: die installierten KBs mit Titel und Datum.

    # Ohne Liste ist "keine der 16 Monats-KBs gefunden" nur eine Naeherung -
    # mit Liste kann der MSRC-Abgleich je KB sagen: installiert ja/nein.
    $out = @()
    try {
        foreach ($h in Get-HotFix -ErrorAction SilentlyContinue) {
            $kb = $h.HotFixID
            if ([string]::IsNullOrWhiteSpace($kb)) { continue }
            # -20: GEMESSEN - `InstalledOn.ToUniversalTime()` ist

            # nicht abgesichert. InstalledOn ist nicht immer ein DateTime
            # (bei einigen KBs ein String oder $null). Ein Fehler hier
            # kippte die ganze Erfassung.
            # Jetzt try/catch je Eintrag, bei Fehler leer statt Abbruch.
            $wann = ""
            try {
                if ($h.InstalledOn -is [datetime]) {
                    $wann = $h.InstalledOn.ToUniversalTime().ToString("o")
                } elseif ($h.InstalledOn) {
                    $wann = ([datetime]$h.InstalledOn).ToUniversalTime().ToString("o")
                }
            } catch {
                $wann = ""
            }
            $out += @{
                kb             = $kb
                titel          = [string]$h.Description
                installiert_am = $wann
            }
        }
    } catch {
        Write-Verbose "Get-HotFix nicht verfuegbar"
    }
    if ($out.Count -eq 0) {
        # Rueckfall: WMI
        try {
            foreach ($q in Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue) {
                if ([string]::IsNullOrWhiteSpace($q.HotFixID)) { continue }
                $out += @{
                    kb             = $q.HotFixID
                    titel          = [string]$q.Description
                    installiert_am = [string]$q.InstalledOn
                }
            }
        } catch { }
    }
    return $out
}

function Hole-System {
    $os = ""
    try {
        $os = (Get-CimInstance Win32_OperatingSystem).Caption
    } catch {
        $os = $env:OS
    }
    $kernel = ""
    try {
        $kernel = (Get-CimInstance Win32_OperatingSystem).Version
    } catch { }
    return @{ os = $os; kernel = $kernel }
}

function Hole-Benutzer {
    # Lokale Konten. `Win32_UserAccount` mit LocalAccount=true filtert die
    # Domaene weg - auf einem Domaenenrechner waeren das Tausende.
    $out = @()
    try {
        foreach ($u in Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction SilentlyContinue) {
            $gesperrt = ($u.Disabled -eq $true)
            $out += @{
                name        = [string]$u.Name
                gesperrt    = $gesperrt
                beschreibung = [string]$u.Description
                # SID als Kennung, nicht als Name. Der Name aendert sich,
                # die SID bleibt.
                sid         = [string]$u.SID
                # Kein Passwort-Status: "PasswordRequired" sagt nur, ob
                # eins verlangt wird, nicht ob eins gesetzt ist.
                passwort_noetig = ($u.PasswordRequired -eq $true)
            }
        }
    } catch {
        Write-Verbose "Win32_UserAccount nicht lesbar"
    }
    return $out
}

function Hole-Administratoren {
    # Mitglieder der lokalen Administratorengruppe. Auf einem PC mit
    # Domaene sind hier auch Domaenengruppen - die zaehlen mit, weil sie
    # Rechte geben.
    #
    # -15: GEMESSEN - gesucht wurde nach "Administratoren" bzw.

    # "Administrators". Auf einem franzoesischen oder spanischen Windows
    # heisst die Gruppe anders, und die Liste war leer.
    # Jetzt ueber die feste SID S-1-5-32-544 aufgeloest.
    #
    # -16: GEMESSEN - im 32-Bit-PowerShell auf 64-Bit-Windows gibt es

    # Get-LocalGroupMember nicht; die Liste war still leer. Jetzt zuerst
    # die Architektur pruefen und, falls 32-Bit, den Weg ueber
    # `net localgroup` + SID-Abgleich nehmen.
    $out = @()
    $sidAdmins = "S-1-5-32-544"

    $ist32Bit = $false
    try {
        $ist32Bit = -not [Environment]::Is64BitProcess
    } catch { }

    if (-not $ist32Bit -and (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue)) {
        try {
            # Gruppe ueber SID finden, nicht ueber den Namen.
            $gruppe = Get-LocalGroup -SID $sidAdmins -ErrorAction Stop
            foreach ($a in @(Get-LocalGroupMember -Group $gruppe -ErrorAction SilentlyContinue)) {
                $out += @{
                    name   = [string]$a.Name
                    typ    = [string]$a.ObjectClass
                    quelle = [string]$a.PrincipalSource
                }
            }
        } catch {
            Write-Verbose "Get-LocalGroupMember nicht verfuegbar: $($_.Exception.Message)"
        }
    }

    if ($out.Count -eq 0) {
        # Rueckfall ohne Get-LocalGroupMember: net localgroup + SID.
        try {
            $gruppe = Get-LocalGroup -SID $sidAdmins -ErrorAction Stop
            $roh = & net.exe localgroup $gruppe.Name 2>&1
            $kopf = $false
            foreach ($z in $roh) {
                $t = ([string]$z).Trim()
                if (-not $t) { continue }
                if ($t -match '^-{3,}') { $kopf = $true; continue }
                if (-not $kopf) { continue }
                if ($t -match '^(The command completed|Der Befehl wurde|Le commande)') { break }
                $typ = "Unbekannt"
                # -16: "Domäne\\Benutzer" zerlegen - erstes

                # Backslash-Trennzeichen, nicht der letzte Teil.
                if ($t -match '^([^\\]+)\\(.+)$') { $typ = $Matches[1] }
                $out += @{ name = $t; typ = $typ; quelle = "net localgroup" }
            }
        } catch {
            Write-Verbose "net localgroup nicht verfuegbar: $($_.Exception.Message)"
        }
    }

    return $out
}

function Hole-Dienste {
    # Dienste mit Starttyp. NICHT alle Prozesse - das waere eine Liste,
    # die niemand liest.
    $out = @()
    try {
        foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
            $out += @{
                name    = [string]$s.Name
                anzeige = [string]$s.DisplayName
                start   = [string]$s.StartMode      # Auto, Manual, Disabled
                zustand = [string]$s.State          # Running, Stopped
                konto   = [string]$s.StartName      # LocalSystem, Netzwerkdienst ...
                prozess_id = [int]$s.ProcessId
            }
        }
    } catch {
        Write-Verbose "Win32_Service nicht lesbar"
    }
    # Nur was beim Start laeuft oder laufen soll - "Manual" ist meist
    # harmlos, aber "Auto" und laeuft ist die interessante Menge.
    $relevant = @($out | Where-Object { $_.start -eq "Auto" })
    return @{ alle = $out.Count; auto = $relevant }
}

function Hole-WindowsSicherheit {
    $ben = Hole-Benutzer
    $adm = Hole-Administratoren
    $die = Hole-Dienste

    return @{
        benutzer        = $ben
        administratoren = $adm
        dienste         = @{
            gesamt = $die.alle
            auto   = @($die.auto | Select-Object -First 80)
        }
        stand = (Get-Date).ToUniversalTime().ToString("o")
        quelle = "windows-agent"
    }
}

function Baue-Inventar {
    $paketeErg = Hole-Pakete
    $ports = @(Hole-Ports)
    $sys = Hole-System

    # -17: GEMESSEN - die Gesamtzahlen fehlten, und `gekuerzt` sagte

    # nicht, WELCHE Liste gekuerzt wurde. Wer 800 von 1900 Paketen sieht,
    # kann nicht rechnen, wenn die 1900 nirgends stehen.
    $paketGesamt = @($paketeErg.liste).Count
    $portGesamt = $ports.Count
    $paketeGekuerzt = $false
    $portsGekuerzt = $false
    $liste = @($paketeErg.liste)
    if ($liste.Count -gt $MAX_PAKETE) {
        $liste = $liste[0..($MAX_PAKETE - 1)]
        $paketeGekuerzt = $true
    }
    if ($ports.Count -gt $MAX_PORTS) {
        $ports = $ports[0..($MAX_PORTS - 1)]
        $portsGekuerzt = $true
    }

    $doc = @{

        sicherheit    = (Hole-WindowsSicherheit)
        host          = $env:COMPUTERNAME
        updates       = @(Hole-Updates)
        os            = $sys.os
        kernel        = $sys.kernel
        erfasst_am    = (Get-Date).ToUniversalTime().ToString("o")
        agent_version = $VERSION
        pakete        = $liste
        ports         = $ports
        # -17: Gesamtzahlen VOR der Kuerzung, plus getrennte Flags.

        paket_count_gesamt = $paketGesamt
        port_count_gesamt  = $portGesamt
    }
    $doc["pakete_gekuerzt"] = $paketeGekuerzt
    $doc["ports_gekuerzt"] = $portsGekuerzt
    $doc["gekuerzt"] = ($paketeGekuerzt -or $portsGekuerzt)
    return @{ doc = $doc; quelle = $paketeErg.quelle }
}
