<#
.SYNOPSIS
    Запускает новые безопасные обучающие сценарии (MlThreatTrainSim, класс label=1) для расширения датасета.
    Запускать во время работы CaesarSensor в режиме AUDIT с флагом --collect-features.
#>
param(
    [int]$Rounds = 3,
    [switch]$OnlyScriptEngines
)

$ErrorActionPreference = "Stop"
$publishDir = Join-Path $PSScriptRoot "MlThreatTrainSim\bin\Release\net8.0-windows\win-x64\publish"
$sourceExe = Join-Path $publishDir "MlThreatTrainSim.exe"

$programCs = Join-Path $PSScriptRoot "MlThreatTrainSim\Program.cs"
$needsBuild = -not (Test-Path $sourceExe)
if (-not $needsBuild -and (Test-Path $programCs)) {
    $needsBuild = (Get-Item $programCs).LastWriteTimeUtc -gt (Get-Item $sourceExe).LastWriteTimeUtc
}

if ($needsBuild) {
    Write-Host "[*] Собираю MlThreatTrainSim..." -ForegroundColor Cyan
    dotnet publish (Join-Path $PSScriptRoot "MlThreatTrainSim\MlThreatTrainSim.csproj") -c Release -r win-x64 --no-self-contained -p:PublishSingleFile=true
    if ($LASTEXITCODE -ne 0) {
        throw "Ошибка сборки MlThreatTrainSim (exit=$LASTEXITCODE)"
    }
}

$stagingRoots = @(
    Join-Path $env:TEMP "CaesarTrainStage"
    Join-Path $env:LOCALAPPDATA "Temp\CaesarTrainLocal"
    "C:\Users\Public\CaesarTrainPublic"
)

# Суффикс *_sim.exe автоматически распознаётся CaesarMlTrainer --auto-label как класс 1.
if ($OnlyScriptEngines) {
    $scenarios = @(
        @{ Flag = "--script-cscript"; Exe = "vbe_exec_sim.exe" }
        @{ Flag = "--script-cmd";     Exe = "cmd_stage_sim.exe" }
    )
}
else {
    $scenarios = @(
        @{ Flag = "--lolbin-recon";   Exe = "sys_audit_sim.exe" }
        @{ Flag = "--script-dropper"; Exe = "pkg_drop_sim.exe" }
        @{ Flag = "--script-cscript"; Exe = "vbe_exec_sim.exe" }
        @{ Flag = "--script-cmd";     Exe = "cmd_stage_sim.exe" }
        @{ Flag = "--dga-beacon";     Exe = "dns_sync_sim.exe" }
        @{ Flag = "--canary-ransom";  Exe = "doc_vault_sim.exe" }
        @{ Flag = "--proc-inspect";   Exe = "mem_audit_sim.exe" }
        @{ Flag = "--persist-lnk";    Exe = "lnk_boot_sim.exe" }
    )
}

Write-Host "[*] Запуск $Rounds раундов новых обучающих сценариев (по $($scenarios.Count) сценариев в каждом)..." -ForegroundColor Yellow

for ($r = 1; $r -le $Rounds; $r++) {
    $root = $stagingRoots[($r - 1) % $stagingRoots.Length]
    $runDir = Join-Path $root ("run_" + $r + "_" + [Guid]::NewGuid().ToString("N").Substring(0, 6))
    New-Item -ItemType Directory -Path $runDir -Force | Out-Null

    try {
        foreach ($sc in $scenarios) {
            $stagedExe = Join-Path $runDir $sc.Exe
            Copy-Item -Path $sourceExe -Destination $stagedExe -Force

            # Безвредный уникальный overlay (4 КБ) + Mark of the Web (ZoneId=3)
            $rndBytes = New-Object byte[] 4096
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($rndBytes) } finally { $rng.Dispose() }
            $fs = [System.IO.File]::Open($stagedExe, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
            try { $fs.Write($rndBytes, 0, $rndBytes.Length) } finally { $fs.Dispose() }

            Set-Content -Path ($stagedExe + ":Zone.Identifier") -Value "[ZoneTransfer]`r`nZoneId=3" -Encoding Ascii

            Write-Host "  [Раунд $r/$Rounds] $($sc.Flag) -> $($sc.Exe)" -ForegroundColor Cyan
            $procPsi = New-Object System.Diagnostics.ProcessStartInfo
            $procPsi.FileName = $stagedExe
            $procPsi.Arguments = "$($sc.Flag) `"$runDir`""
            $procPsi.UseShellExecute = $false
            $procPsi.CreateNoWindow = $true
            $proc = [System.Diagnostics.Process]::Start($procPsi)
            if (-not $proc.WaitForExit(15000)) {
                $proc.Kill()
                Write-Warning "Сценарий $($sc.Exe) ($($sc.Flag)) превысил таймаут 15с и был остановлен."
            }
            elseif ($proc.ExitCode -ne 0) {
                Write-Warning "Сценарий $($sc.Exe) ($($sc.Flag)) завершился с кодом $($proc.ExitCode)"
            }
        }

        # Короткая пауза, чтобы сенсор успел дочитать PE/MotW с диска до очистки временной папки
        Start-Sleep -Milliseconds 1500
    }
    finally {
        if (Test-Path $runDir) {
            Remove-Item -Path $runDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[OK] Новые обучающие симуляции завершены." -ForegroundColor Green
