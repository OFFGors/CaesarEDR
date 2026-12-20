@echo off
setlocal EnableExtensions

set "SCRIPTS_DIR=%~dp0"
for %%I in ("%SCRIPTS_DIR%..") do set "PARENT_DIR=%%~fI"

set "PD_ROOT=%ProgramData%"
if not defined PD_ROOT set "PD_ROOT=C:\ProgramData"
set "PROD_DIR=%PD_ROOT%\CaesarEDR"
set "PROD_TUI=%PROD_DIR%\bin\Tui\CaesarTui.exe"
set "PROD_SENSOR=%PROD_DIR%\bin\Sensor\CaesarSensor.exe"

set "IS_PROTECTED_CLI=0"
if /I "%SCRIPTS_DIR%"=="%PROD_DIR%\bin\Cli\" set "IS_PROTECTED_CLI=1"

set "DEV_TUI_REL=%PARENT_DIR%\CaesarTui\bin\Release\net8.0-windows\CaesarTui.exe"
set "DEV_TUI_DBG=%PARENT_DIR%\CaesarTui\bin\Debug\net8.0-windows\CaesarTui.exe"
set "DEV_SENSOR_REL=%PARENT_DIR%\CaesarSensor\bin\Release\net8.0-windows\CaesarSensor.exe"

set "CMD=%~1"
if "%CMD%"=="" set "CMD=tui"

REM Native launch for TUI (UAC manifest + Win32 SCM autostart, no PowerShell)
if /I "%CMD%"=="tui" goto :launch_tui
if /I "%CMD%"=="psy" goto :launch_psy
if /I "%CMD%"=="cyber" goto :launch_psy
if /I "%CMD%"=="cyberpsychosis" goto :launch_psy

REM Fast Control Pipe IPC commands directly via CaesarSensor.exe --ctl
for %%C in (status metrics s approvals a chat c watch list-allowlist allow disallow resolve host-isolate host-unisolate ping) do (
    if /I "%CMD%"=="%%C" goto :launch_ctl
)

REM Other admin/dev commands (deploy, stop, dev, test, vm, install-cli, install, uninstall)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPTS_DIR%_caesar_cli.ps1" %*
exit /b %ERRORLEVEL%

:launch_tui
call :resolve_tui
if not defined TUI_EXE goto :fallback_ps
if /I "%~1"=="tui" (
    shift
    "%TUI_EXE%" %1 %2 %3 %4 %5 %6 %7 %8 %9
) else (
    "%TUI_EXE%"
)
exit /b %ERRORLEVEL%

:launch_psy
call :resolve_tui
if not defined TUI_EXE goto :fallback_ps
"%TUI_EXE%" --cyberpsychosis
exit /b %ERRORLEVEL%

:launch_ctl
call :resolve_sensor
if not defined SENSOR_EXE goto :fallback_ps
net session >nul 2>&1
if %ERRORLEVEL%==0 (
    "%SENSOR_EXE%" --ctl %*
    exit /b %ERRORLEVEL%
)
where gsudo >nul 2>&1
if %ERRORLEVEL%==0 (
    gsudo "%SENSOR_EXE%" --ctl %*
    exit /b %ERRORLEVEL%
)
goto :fallback_ps

:resolve_tui
set "TUI_EXE="
if exist "%PROD_TUI%" (
    set "TUI_EXE=%PROD_TUI%"
    exit /b 0
)
if "%IS_PROTECTED_CLI%"=="1" exit /b 1
if exist "%DEV_TUI_REL%" (
    set "TUI_EXE=%DEV_TUI_REL%"
    exit /b 0
)
if exist "%DEV_TUI_DBG%" (
    set "TUI_EXE=%DEV_TUI_DBG%"
    exit /b 0
)
exit /b 1

:resolve_sensor
set "SENSOR_EXE="
if exist "%PROD_SENSOR%" (
    set "SENSOR_EXE=%PROD_SENSOR%"
    exit /b 0
)
sc.exe query CaesarEDR >nul 2>&1
if %ERRORLEVEL%==0 (
    set "SENSOR_EXE=%PROD_SENSOR%"
    exit /b 0
)
if "%IS_PROTECTED_CLI%"=="1" exit /b 1
if exist "%DEV_SENSOR_REL%" (
    set "SENSOR_EXE=%DEV_SENSOR_REL%"
    exit /b 0
)
exit /b 1

:fallback_ps
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPTS_DIR%_caesar_cli.ps1" %*
exit /b %ERRORLEVEL%
