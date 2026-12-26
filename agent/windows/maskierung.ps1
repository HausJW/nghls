# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
<#
.SYNOPSIS
    : Geheimnisse aus Befehlszeilen entfernen - PowerShell-Fassung.


.DESCRIPTION
    Dieselben Muster wie maskierung.py, damit ein Windows-Ereignis genauso
    aussieht wie ein Linux-Ereignis.

    Zwei Muster, die in der Python-Fassung Fehler gemacht haben, sind hier
    von Anfang an richtig:
      - "-p wert" greift NUR bei Passwort-Programmen (mysql, ssh, sshpass ...).
        "mkdir -p C:\temp" bleibt unangetastet.
      - "--token wert" (getrennt) wird auch maskiert, nicht nur "--token=wert".
#>

$MARKE = "***"

# Programme, bei denen "-p <wert>" wirklich ein Passwort ist.
$PasswortProgramme = @(
    "ssh", "sshpass", "scp", "sftp", "rsync", "mysql", "mysqldump",
    "mysqladmin", "psql", "pg_dump", "sqlcmd", "redis-cli", "mongosh",
    "mongo", "svn", "htpasswd", "openssl", "ldapsearch"
)

$Muster = @(
    # Authorization: Bearer/Basic <wert>
    @{
        Regex = '(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)(\"[^\"]*\"|''[^'']*''|[^\s\"'']+)'
        Ersatz = '$1' + $MARKE
    },
    # JSON-artig: "password": "..."
    @{
        Regex = '(?i)(\"(?:password|passwort|token|secret|api[_-]?key)\"\s*:\s*)\"[^\"]*\"'
        Ersatz = ('$1"' + $MARKE + '"')
    },
    # --password=x  --token=x  --api_key=x
    @{
        Regex = '(?i)(--?(?:password|passwort|pass|pwd|pw|token|secret|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)\s*=\s*)(\"[^\"]*\"|''[^'']*''|\S+)'
        Ersatz = '$1' + $MARKE
    },
    # --password x  --token x   (getrennt)
    @{
        Regex = '(?i)(--?(?:password|passwort|pass|pwd|token|secret|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)\s+)(\"[^\"]*\"|''[^'']*''|[^\s-]\S*)'
        Ersatz = '$1' + $MARKE
    },
    # token=x  secret=x  api_key=x
    @{
        Regex = '(?i)(\b(?:api[_-]?key|access[_-]?key|client[_-]?secret|secret|token|password|passwort)\s*=\s*)(\"[^\"]*\"|''[^'']*''|[^\s&\"'']+)'
        Ersatz = '$1' + $MARKE
    },
    # URL-Query: ?token=...  &key=...
    @{
        Regex = '(?i)([?&](?:token|key|api_key|apikey|password|secret)=)[^&\s\"'']+'
        Ersatz = '$1' + $MARKE
    }
)

# -13: Welches Programm startet diese Befehlszeile?

# Optionen mit eigenem Wert werden mitsamt Wert uebersprungen, damit
# "mysql --host db -p geheim" -> "mysql" ergibt und nicht "db".
function Get-ProgrammName {
    param([string]$Befehl)

    if ([string]::IsNullOrWhiteSpace($Befehl)) { return $null }

    $mitWert = @(
        "-u", "--user", "-h", "--host", "-p", "--port", "-P",
        "-d", "--database", "-S", "--socket", "-e", "--execute",
        "-H", "--header", "-U", "--username", "-i", "--identity",
        "-o", "--option"
    )

    $worte = @($Befehl.Trim() -split '\s+' | Where-Object { $_ -ne "" })
    $i = 0
    while ($i -lt $worte.Count) {
        $w = $worte[$i]
        if ($w.StartsWith("-")) {
            $name = ($w -split '=')[0]
            if (-not $w.Contains("=") -and ($mitWert -contains $name)) {
                $i += 2
            } else {
                $i += 1
            }
            continue
        }
        $p = ($w -split '[\\/]')[-1]
        $p = $p -replace '\.(exe|sh|py|bat|cmd)$', ''
        return $p
    }
    return $null
}

function Maskiere-Text {
    param([string]$Text)

    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    $ergebnis = $Text
    foreach ($m in $Muster) {
        try {
            $ergebnis = [regex]::Replace($ergebnis, $m.Regex, $m.Ersatz)
        } catch {
            Write-Verbose "Muster fehlgeschlagen: $($m.Regex)"
        }
    }

    # "-p wert" nur bei Passwort-Programmen.
    #
    # -13: GEMESSEN - als Programmname galt das Wort UNMITTELBAR vor

    # "-p". Das ist nur richtig, wenn das Programm zuerst kommt:
    #     mysql -p geheim            -> maskiert
    #     mysql -u root -p geheim    -> NICHT maskiert ("root" ist nicht mysql)
    #     mysql --host db -p geheim  -> NICHT maskiert ("db")
    # Ein Passwort hinter einer Option blieb also im Klartext stehen.
    #
    # Jetzt: der Programmname ist das ERSTE Nicht-Options-Wort der
    # Befehlszeile. Optionen mit eigenem Wert (-u X, --host X ...) werden
    # mitsamt ihrem Wert uebersprungen.
    #
    # Der ScriptBlock bei [regex]::Replace bekommt KEIN Closure ueber
    # $ergebnis - er sieht eine leere Variable. Deshalb hier von Hand:
    # Treffer sammeln, rueckwaerts ersetzen (Indizes bleiben so gueltig).
    $treffer = [regex]::Matches($ergebnis, '(?i)(\s-p\s*(?:=\s*)?)("[^"]*"|''[^'']*''|[^\s-]\S*)?')
    for ($i = $treffer.Count - 1; $i -ge 0; $i--) {
        $t = $treffer[$i]
        $davor = $ergebnis.Substring(0, $t.Index)
        $programm = (Get-ProgrammName -Befehl $davor)
        if ($programm -and ($PasswortProgramme -contains $programm.ToLower())) {
            $ersatz = $t.Groups[1].Value + $MARKE
            $ergebnis = $ergebnis.Remove($t.Index, $t.Length).Insert($t.Index, $ersatz)
        }
    }

    return $ergebnis
}

function Maskiere-Ereignis {
    param($Ereignis)

    if ($null -eq $Ereignis) { return $Ereignis }
    $neu = @{}
    foreach ($k in $Ereignis.Keys) {
        if ($k -in @("command_line", "message")) {
            $neu[$k] = Maskiere-Text ([string]$Ereignis[$k])
        } elseif ($k -in @("password", "passwort", "token", "secret",
                           "api_key", "apikey", "access_key",
                           "client_secret", "authorization")) {
            $neu[$k] = $MARKE
        } else {
            $neu[$k] = $Ereignis[$k]
        }
    }
    return $neu
}
