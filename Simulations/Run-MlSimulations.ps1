<#
.SYNOPSIS
    Безопасный генератор имитационных GreyZone-событий (класс label=1) для обучения Уровня 2 (ONNX LightGBM).
    Запускать ТОЛЬКО когда CaesarSensor запущен в режиме AUDIT с флагом --collect-features!
#>
param(
    [int]$Rounds = 3
)

$ErrorActionPreference = "Stop"
$publishDir = Join-Path $PSScriptRoot "MlSimHarness\bin\Release\net8.0-windows\win-x64\publish"
$sourceExe = Join-Path $publishDir "MlSimHarness.exe"

if (-not (Test-Path $sourceExe)) {
    Write-Host "[*] Собираю MlSimHarness..." -ForegroundColor Cyan
    dotnet publish (Join-Path $PSScriptRoot "MlSimHarness\MlSimHarness.csproj") -c Release -r win-x64 --no-self-contained -p:PublishSingleFile=true
}

$stagingRoots = @(
    Join-Path $env:TEMP "CaesarSimStage"
    Join-Path $env:LOCALAPPDATA "Temp\CaesarSimLocal"
    "C:\Users\Public\CaesarSimPublic"
)

$scenarios = @(
    @{ Flag = "--beacon";        Exe = "svc_upd_sim.exe" }
    @{ Flag = "--collector";     Exe = "loot_arch_sim.exe" }
    @{ Flag = "--discovery";     Exe = "disc_agent_sim.exe" }
    @{ Flag = "--obfuscated-ps"; Exe = "ps_stage_sim.exe" }
    @{ Flag = "--registry";      Exe = "reg_persist_sim.exe" }
    @{ Flag = "--memory";        Exe = "mem_probe_sim.exe" }
)

Write-Host "[*] Запуск $Rounds раундов безопасных симуляций для датасета (по 6 изолированных сценариев в каждом)..." -ForegroundColor Yellow

for ($r = 1; $r -le $Rounds; $r++) {
    $root = $stagingRoots[($r - 1) % $stagingRoots.Length]
    $runDir = Join-Path $root ("run_" + $r + "_" + [Guid]::NewGuid().ToString("N").Substring(0, 6))
    New-Item -ItemType Directory -Path $runDir -Force | Out-Null

    try {
        foreach ($sc in $scenarios) {
            $stagedExe = Join-Path $runDir $sc.Exe
            Copy-Item -Path $sourceExe -Destination $stagedExe -Force

            # Добавляем безвредный случайный overlay (4 КБ) и Mark of the Web (ZoneId=3)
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
            }
            Start-Sleep -Milliseconds 300
        }

        # Даём сенсору время прочитать PE/MotW с диска до удаления временной папки
        Start-Sleep -Milliseconds 1500
    }
    finally {
        if (Test-Path $runDir) {
            Remove-Item -Path $runDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[OK] Симуляции завершены. Проверь Ml\features_v3.jsonl и переходи к Шагу 3!" -ForegroundColor Green
