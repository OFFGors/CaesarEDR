<#
.SYNOPSIS
    Полное удаление служб CaesarEDR / CaesarWatchdog, CLI-пути из PATH и ярлыков Рабочего стола.
.DESCRIPTION
    По умолчанию сохраняет данные (Quarantine, incidents.db, baseline.json) в ProgramData.
    Укажите -PurgeData только если нужно удалить каталог ProgramData\CaesarEDR целиком.
#>
[CmdletBinding()]
param(
    [switch]$PurgeData,
    [string]$ProdDir = (Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "CaesarEDR")
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $PSScriptRoot
$ProdDir = [System.IO.Path]::GetFullPath($ProdDir)

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Remove-FromEnvPath([string]$Scope, [string[]]$TargetsToRemove) {
    $current = [Environment]::GetEnvironmentVariable("Path", $Scope)
    if ([string]::IsNullOrWhiteSpace($current)) { return }
    $normTargets = $TargetsToRemove | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim().TrimEnd('\') }
    $kept = New-Object System.Collections.Generic.List[string]
    $changed = $false
    foreach ($seg in $current.Split(';')) {
        if ([string]::IsNullOrWhiteSpace($seg)) { continue }
        $norm = $seg.Trim().TrimEnd('\')
        $remove = $false
        foreach ($t in $normTargets) {
            if ($norm -ieq $t) { $remove = $true; break }
        }
        if ($remove) {
            $changed = $true
            Write-Host "[UNINSTALL] Удалён путь из $Scope PATH: $norm" -ForegroundColor Gray
        } else {
            $kept.Add($seg.Trim())
        }
    }
    if ($changed) {
        [Environment]::SetEnvironmentVariable("Path", ($kept -join ";"), $Scope)
    }
}

if (-not (Test-IsAdmin)) {
    $argParts = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-ProdDir", "`"$ProdDir`"")
    if ($PurgeData) { $argParts += "-PurgeData" }
    $proc = Start-Process -FilePath "powershell.exe" -ArgumentList ($argParts -join " ") -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

& (Join-Path $RepoDir "Scripts\switch-to-dev.ps1") -Uninstall

# Удаляем ярлык с Public Desktop и личного Desktop (защита от дублей при split-token UAC)
$desktops = @(
    [Environment]::GetFolderPath("CommonDesktopDirectory"),
    [Environment]::GetFolderPath("Desktop")
) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

foreach ($desk in $desktops) {
    $lnkPath = Join-Path $desk "Caesar-EDR Console.lnk"
    if (Test-Path -LiteralPath $lnkPath) {
        Remove-Item -LiteralPath $lnkPath -Force
        Write-Host "[UNINSTALL] Удалён ярлык: $lnkPath" -ForegroundColor Gray
    }
}

# Убираем защищённый CLI-каталог из Machine PATH и User PATH
$cliTargets = @(
    (Join-Path $ProdDir "bin\Cli"),
    (Join-Path $RepoDir "Scripts")
)
Remove-FromEnvPath "Machine" $cliTargets
Remove-FromEnvPath "User" $cliTargets

if ($PurgeData -and (Test-Path -LiteralPath $ProdDir)) {
    Write-Host "[UNINSTALL] Удаляю каталог данных $ProdDir..." -ForegroundColor Yellow
    Remove-Item -LiteralPath $ProdDir -Recurse -Force
}

Write-Host "[UNINSTALL-OK] Службы Caesar-EDR, ярлыки и записи PATH удалены." -ForegroundColor Green
