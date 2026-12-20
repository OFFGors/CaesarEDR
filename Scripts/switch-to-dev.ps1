<#
.SYNOPSIS
    Быстрое переключение со служб Windows (24/7) обратно в консольный dev-режим.
.DESCRIPTION
    Корректно останавливает сначала CaesarWatchdog (чтобы он не поднимал сенсор заново),
    затем CaesarEDR. Освобождает глобальный Mutex и Named Pipe.
    Опционально отключает автозапуск (-DisableAutoStart) или удаляет службы (-Uninstall).
#>
[CmdletBinding()]
param(
    [switch]$DisableAutoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $PSScriptRoot

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-ServiceClean([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "[DEV-SWITCH] Служба $Name не установлена." -ForegroundColor DarkGray
        return
    }
    if ($svc.Status -ne "Stopped") {
        Write-Host "[DEV-SWITCH] Останавливаю $Name..." -ForegroundColor Yellow
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 15) {
            Start-Sleep -Milliseconds 250
            $svc.Refresh()
            if ($svc.Status -eq "Stopped") { break }
        }
        Write-Host "[DEV-SWITCH] $Name -> $($svc.Status)" -ForegroundColor Green
    } else {
        Write-Host "[DEV-SWITCH] $Name уже остановлена." -ForegroundColor Gray
    }
}

if (-not (Test-IsAdmin)) {
    Write-Error "Запустите скрипт с правами Администратора (в повышенной консоли PowerShell)."
    exit 1
}

# Порядок критичен: сначала Watchdog, потом Sensor!
Stop-ServiceClean "CaesarWatchdog"
Stop-ServiceClean "CaesarEDR"

if ($Uninstall) {
    Write-Host "[DEV-SWITCH] Удаляю службы CaesarWatchdog и CaesarEDR из SCM..." -ForegroundColor Yellow
    if (Get-Service -Name "CaesarWatchdog" -ErrorAction SilentlyContinue) { sc.exe delete CaesarWatchdog | Out-Null }
    if (Get-Service -Name "CaesarEDR" -ErrorAction SilentlyContinue) { sc.exe delete CaesarEDR | Out-Null }
} elseif ($DisableAutoStart) {
    Write-Host "[DEV-SWITCH] Перевожу автозапуск служб в Manual (demand)..." -ForegroundColor Yellow
    if (Get-Service -Name "CaesarWatchdog" -ErrorAction SilentlyContinue) { sc.exe config CaesarWatchdog start= demand | Out-Null }
    if (Get-Service -Name "CaesarEDR" -ErrorAction SilentlyContinue) { sc.exe config CaesarEDR start= demand | Out-Null }
}

$devExe = Join-Path $RepoDir "CaesarSensor\bin\Debug\net8.0-windows\CaesarSensor.exe"
$deployScript = Join-Path $RepoDir "Scripts\deploy-service.ps1"

Write-Host ""
Write-Host "=========================================================================" -ForegroundColor Green
Write-Host "  Службы остановлены. Можно работать в консольном dev-режиме ($RepoDir):" -ForegroundColor Green
Write-Host "  $devExe" -ForegroundColor White
Write-Host "  Обратно в 24/7 службы:" -ForegroundColor Green
Write-Host "  powershell -NoProfile -ExecutionPolicy Bypass -File `"$deployScript`"" -ForegroundColor White
Write-Host "=========================================================================" -ForegroundColor Green
