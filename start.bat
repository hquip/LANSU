@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo.
echo   _        _    _   _ ____  _   _
echo  ^| ^|      / \  ^| \ ^| / ___^|^| ^| ^| ^|
echo  ^| ^|     / _ \ ^|  \^| \___ \^| ^| ^| ^|
echo  ^| ^|___ / ___ \^| ^|\  ^|___^) ^| ^|_^| ^|
echo  ^|_____/_/   \_\_^| \_^|____/ \___/
echo  ========================================
echo   LANSU Security Automation Platform
echo   Web UI : http://127.0.0.1:18790
echo  ========================================
echo.

rem LANSU Windows launcher (ASCII + CRLF to avoid cmd.exe UTF-8 seek corruption)
rem Usage: start.bat [extra lansu flags, e.g. -addr 127.0.0.1:8787]

if not defined LANSU_CONFIG set "LANSU_CONFIG=%~dp0config.json"
if not defined LANSU_SKILL_DIR set "LANSU_SKILL_DIR=%~dp0skills"

if exist "%~dp0start-local.ps1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-local.ps1" -PrepareOnly %*
    set "PREPARE_EXIT=!ERRORLEVEL!"
    if "!PREPARE_EXIT!"=="10" (
        echo [lansu] Already running at http://127.0.0.1:18790
        pause
        exit /b 0
    )
    if not "!PREPARE_EXIT!"=="0" (
        echo [lansu] Local runtime prepare failed ^(exit=!PREPARE_EXIT!^).
        pause
        exit /b !PREPARE_EXIT!
    )
)

set "BIN=%~dp0lansu.exe"
if not exist "%BIN%" set "BIN=%~dp0dist\lansu.exe"
if not exist "%BIN%" (
    echo [lansu] Executable not found: %BIN% 1>&2
    pause
    exit /b 1
)

echo [lansu] Starting %BIN% on http://127.0.0.1:18790 ...
echo [lansu] Press Ctrl+C to stop.

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" -addr 127.0.0.1:18790 -data "%~dp0data" -proxy="" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
    echo [lansu] Exited normally.
    exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
    echo [lansu] Restart requested to apply update...
    set /a delay=1
    goto loop
)

echo [lansu] Exited unexpectedly ^(code=!code!^), restarting in !delay!s... 1>&2
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
