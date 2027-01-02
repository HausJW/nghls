@echo off
REM  SPDX-License-Identifier: AGPL-3.0-or-later
REM  Copyright (C) 2026 NGHLS
REM
REM : Doppelklick-Installer fuer den nghls Host-Agent.

REM -4: hiess frueher "NDR-Host-Agent" - der alte Name

REM  steht nirgends mehr.
REM  Rechtsklick -> "Als Administrator ausfuehren".
REM
REM  Diese Datei macht nichts selbst. Sie findet PowerShell und startet
REM  install.ps1 daneben. Damit bleibt die Arbeit in einer lesbaren Datei.

setlocal
set "ORDNER=%~dp0"

echo.
echo  =====================================
echo   nghls Host-Agent
echo  =====================================
echo.

REM --- Adminrechte pruefen (ohne sie kommt gleich ein Fehler aus dem Skript) ---
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo  FEHLER: Keine Administratorrechte.
    echo.
    echo  Rechtsklick auf diese Datei
    echo  -^> "Als Administrator ausfuehren"
    echo.
    pause
    exit /b 1
)

REM --- PowerShell finden ---
REM -2: GEMESSEN - install.ps1 nutzt Get-ScheduledTask,

REM  Register-ScheduledTask und New-ScheduledTaskPrincipal. Das
REM  Modul ScheduledTasks gibt es nur in Windows PowerShell 5.1;
REM  unter PowerShell 7 haengt es am WindowsCompatibility-Shim
REM  und ist nicht verlaesslich. Darum fest powershell.exe.
set "PS=powershell.exe"

if not exist "%ORDNER%install.ps1" (
    echo  FEHLER: install.ps1 fehlt neben dieser Datei.
    echo  Bitte das komplette Zip entpacken, nicht nur diese Datei.
    echo.
    pause
    exit /b 1
)

REM -3: GEMESSEN - `%*` wurde ungeprueft weitergereicht. Ein

REM  Code mit `&`, `|`, `^`, `<`, `>` oder `"` wird von cmd.exe
REM  als Befehlstrenner gelesen - aus einem Code werden zwei
REM  Befehle. Ein gutes Code-Alphabet braucht diese Zeichen nicht.
REM  Pruefung vor dem Aufruf, Ablehnung mit Code 2.
for %%A in (%*) do (
    echo(%%~A| findstr /R /C:"[&|^<>\"]" >nul 2>&1
    if not errorlevel 1 (
        echo  FEHLER: Der Code enthaelt ein Zeichen, das cmd.exe
        echo  als Befehlszeichen liest: ^& ^| ^^ ^< ^> oder ^"
        echo  Bitte den Code erneut kopieren - ohne diese Zeichen.
        pause
        exit /b 2
    )
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%ORDNER%install.ps1" %*
set "CODE=%errorLevel%"

echo.
if "%CODE%"=="0" (
    echo  Fertig. Mit einer beliebigen Taste schliessen.
) else (
    echo  Beendet mit Fehlercode %CODE%.
)
pause
exit /b %CODE%
