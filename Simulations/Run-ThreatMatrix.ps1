<#
.SYNOPSIS
    Единая Матрица 6 семейств угроз (Infostealer, Ransomware, RAT/Loader, CredDumper, Persistence, Miner)
    для проверки покрытия CaesarSensor и сбора разнообразного v2-датасета Shadow (класс label=1).
    Все запуски строго headless (UseShellExecute=$false, CreateNoWindow=$true), без GUI/SmartScreen.
#>
[CmdletBinding()]
param(
    [int]$Rounds = 2
)

$ErrorActionPreference = "Stop"
$projPath = Join-Path $PSScriptRoot "ThreatMatrixSim\ThreatMatrixSim.csproj"
$binDir = Join-Path $PSScriptRoot "ThreatMatrixSim\bin\Release\net8.0-windows"

Write-Host "[ThreatMatrix] Сборка ThreatMatrixSim (Release)..." -ForegroundColor Cyan
& dotnet build $projPath -c Release --nologo -v q
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка сборки ThreatMatrixSim (exit=$LASTEXITCODE)"
}

$familySpecs = @(
    @{ Family = "infostealer";       Names = @("stealer_mtx_sim.exe", "sync_mtx_sim.exe");       AddMotW = $true;  AddOverlay = $false },
    @{ Family = "ransomware";        Names = @("ransom_mtx_sim.exe",  "crypt_mtx_sim.exe");      AddMotW = $true;  AddOverlay = $false },
    @{ Family = "rat-loader";        Names = @("rat_mtx_sim.exe",     "loader_mtx_sim.exe");     AddMotW = $true;  AddOverlay = $false },
    @{ Family = "cred-dumper";       Names = @("creddump_mtx_sim.exe","memdump_mtx_sim.exe");    AddMotW = $false; AddOverlay = $false },
    @{ Family = "persistence";       Names = @("persist_mtx_sim.exe", "autorun_mtx_sim.exe");    AddMotW = $false; AddOverlay = $false },
    @{ Family = "miner-packed";      Names = @("miner_mtx_sim.exe",   "worker_mtx_sim.exe");     AddMotW = $true;  AddOverlay = $true  },
    @{ Family = "self-persist-term"; Names = @("selfpers_mtx_sim.exe","termpers_mtx_sim.exe");   AddMotW = $true;  AddOverlay = $false },
    @{ Family = "dns-beacon";        Names = @("dnsbcn_mtx_sim.exe",  "dnstnl_mtx_sim.exe");     AddMotW = $true;  AddOverlay = $false },
    @{ Family = "evasion-dropper";   Names = @("evdrop_mtx_sim.exe",  "stager_mtx_sim.exe");     AddMotW = $true;  AddOverlay = $true  }
)

$startUtc = [DateTime]::UtcNow.AddSeconds(-2).ToString("O")

for ($r = 1; $r -le $Rounds; $r++) {
    $shortId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $stageRoot = if ($r % 2 -eq 1) {
        Join-Path $env:LOCALAPPDATA "Temp\MtxStage_$shortId"
    } else {
        Join-Path "C:\Users\Public" "MtxStage_$shortId"
    }
    New-Item -ItemType Directory -Path $stageRoot -Force | Out-Null

    try {
        foreach ($spec in $familySpecs) {
            $aliasExe = $spec.Names[($r - 1) % $spec.Names.Count]
            $famDir = Join-Path $stageRoot $spec.Family
            New-Item -ItemType Directory -Path $famDir -Force | Out-Null

            foreach ($f in @("ThreatMatrixSim.dll", "ThreatMatrixSim.runtimeconfig.json", "ThreatMatrixSim.deps.json")) {
                $src = Join-Path $binDir $f
                if (Test-Path -LiteralPath $src) {
                    Copy-Item -LiteralPath $src -Destination (Join-Path $famDir $f) -Force
                }
            }

            $stagedExe = Join-Path $famDir $aliasExe
            Copy-Item -LiteralPath (Join-Path $binDir "ThreatMatrixSim.exe") -Destination $stagedExe -Force

            # Уникальный 32-байтный хвост меняет SHA-256 на каждое семейство (не триггерит HasOverlay > 256),
            # а для miner-packed добавляем 4 КБ высокоэнтропийный overlay (HasOverlay = true).
            $trailerLen = if ($spec.AddOverlay) { 4096 } else { 32 }
            $trailer = New-Object byte[] $trailerLen
            $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
            try { $rng.GetBytes($trailer) } finally { $rng.Dispose() }
            $fs = [System.IO.File]::Open($stagedExe, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
            try { $fs.Write($trailer, 0, $trailer.Length) } finally { $fs.Dispose() }

            if ($spec.AddMotW) {
                Set-Content -LiteralPath $stagedExe -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
            }

            Write-Host "  [Раунд $r/$Rounds] $($spec.Family) -> $aliasExe" -ForegroundColor Yellow
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $stagedExe
            $psi.Arguments = "--family $($spec.Family)"
            $psi.WorkingDirectory = $famDir
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true

            $p = [System.Diagnostics.Process]::Start($psi)
            if (-not $p.WaitForExit(12000)) {
                try { $p.Kill() } catch {}
            }
            Start-Sleep -Milliseconds 350
        }
    }
    finally {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$endUtc = [DateTime]::UtcNow.AddSeconds(2).ToString("O")
Write-Host ""
Write-Host "[ThreatMatrix-OK] Завершено ($Rounds раундов x 6 семейств). Разметка в CaesarMlTrainer:" -ForegroundColor Green
Write-Host "  CaesarMlTrainer.exe --label-unlabeled --label 1 --process-suffix `"_mtx_sim.exe`" --from `"$startUtc`" --to `"$endUtc`" --no-train" -ForegroundColor Gray
