<#
.SYNOPSIS
    Оркестратор переобучения Уровня 2 (Shadow v3, 80 ортогональных признаков, GreyZone-only, Golden Holdout Gate):
    1) Опционально (-RefreshData / -ReplaySysmon / -CollectMatrix) добирает свежие данные:
       - Sysmon Replay за последние -ReplayHours часов -> merge в features_v3.jsonl
       - Headless AUDIT-сессия (--collect-features --no-ai) с Матрицей 9 семейств и BenignStressSuite + безопасная авторазметка
    2) Синхронизирует подтверждения оператора из operator_feedback.jsonl
    3) Показывает сводку неразмеченных строк
    4) Выполняет 5-Fold Stratified Group CV + калибровку вероятностей + Golden Holdout Quality Gate и обновляет caesar_l2_v3.onnx
#>
[CmdletBinding()]
param(
    [switch]$RefreshData,
    [switch]$ReplaySysmon,
    [switch]$CollectMatrix,
    [int]$ReplayHours = 72,
    [int]$MatrixRounds = 2,
    [int]$BenignRounds = 2,
    [switch]$ForcePromote,
    [string]$MergePath = ""
)

$ErrorActionPreference = "Stop"
$mlDir = $PSScriptRoot
$repoDir = Split-Path -Parent $mlDir
$trainerProj = Join-Path $mlDir "CaesarMlTrainer\CaesarMlTrainer.csproj"
$trainerExe = Join-Path $mlDir "CaesarMlTrainer\bin\Release\net8.0-windows\CaesarMlTrainer.exe"
$sensorProj = Join-Path $repoDir "CaesarSensor\CaesarSensor.csproj"
$sensorExe = Join-Path $repoDir "CaesarSensor\bin\Debug\net8.0-windows\CaesarSensor.exe"
$replayOut = Join-Path $mlDir "replay_v3_candidates.jsonl"

$doReplay = $ReplaySysmon -or $RefreshData
$doMatrix = $CollectMatrix -or $RefreshData

Write-Host "[Retrain-v3] Сборка CaesarMlTrainer (Release)..." -ForegroundColor Cyan
& dotnet build --no-restore -c Release $trainerProj --nologo -v q
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка сборки CaesarMlTrainer (exit=$LASTEXITCODE)"
}

if ($doReplay -or $doMatrix) {
    if (-not (Test-Path -LiteralPath $sensorExe)) {
        Write-Host "[Retrain-v3] Сборка CaesarSensor (Debug)..." -ForegroundColor Cyan
        & dotnet build --no-restore -c Debug $sensorProj --nologo -v q
        if ($LASTEXITCODE -ne 0) {
            throw "Ошибка сборки CaesarSensor (exit=$LASTEXITCODE)"
        }
    }
}

if ($doReplay) {
    Write-Host "[Retrain-v3] Запуск Sysmon Replay (v3, ${ReplayHours}ч)..." -ForegroundColor Cyan
    & $sensorExe --replay-sysmon --replay-hours $ReplayHours --no-thirdparty --replay-out $replayOut
    if ($LASTEXITCODE -ne 0) {
        throw "Ошибка Sysmon Replay (exit=$LASTEXITCODE)"
    }

    & $trainerExe --merge $replayOut --no-train
    if ($LASTEXITCODE -ne 0) {
        throw "Ошибка слияния Replay-кандидатов (exit=$LASTEXITCODE)"
    }
}

if (-not [string]::IsNullOrWhiteSpace($MergePath)) {
    Write-Host "[Retrain-v3] Слияние $MergePath..." -ForegroundColor Cyan
    & $trainerExe --merge $MergePath --no-train
    if ($LASTEXITCODE -ne 0) {
        throw "Ошибка слияния (exit=$LASTEXITCODE)"
    }
}

if ($doMatrix) {
    $running = Get-Process -Name "CaesarSensor" -ErrorAction SilentlyContinue
    if ($running) {
        throw "Невозможно запустить -CollectMatrix/-RefreshData: уже запущен экземпляр CaesarSensor (PID: $($running.Id -join ', ')). Сначала остановите его."
    }

    Write-Host "[Retrain-v3] Старт временного AUDIT-сбора (строго без --enforce) для Матрицы 9 семейств и BenignStressSuite..." -ForegroundColor Cyan
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $sensorExe
    $psi.Arguments = "--collect-features --no-ai"
    $psi.WorkingDirectory = $repoDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $sensorProc = New-Object System.Diagnostics.Process
    $sensorProc.StartInfo = $psi
    [void]$sensorProc.Start()
    $outTask = $sensorProc.StandardOutput.ReadToEndAsync()
    $errTask = $sensorProc.StandardError.ReadToEndAsync()

    $matrixFrom = $null; $matrixTo = $null
    $benignFrom = $null; $benignTo = $null

    try {
        Start-Sleep -Seconds 3

        $matrixFrom = [DateTime]::UtcNow.AddSeconds(-1).ToString("O")
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoDir "Simulations\Run-ThreatMatrix.ps1") -Rounds $MatrixRounds
        if ($LASTEXITCODE -ne 0) { throw "Run-ThreatMatrix завершился с ошибкой ($LASTEXITCODE)" }
        Start-Sleep -Seconds 2
        $matrixTo = [DateTime]::UtcNow.AddSeconds(1).ToString("O")

        $benignFrom = [DateTime]::UtcNow.AddSeconds(-1).ToString("O")
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoDir "Simulations\Run-BenignStressSuite.ps1") -Rounds $BenignRounds
        if ($LASTEXITCODE -ne 0) { throw "Run-BenignStressSuite завершился с ошибкой ($LASTEXITCODE)" }
        Start-Sleep -Seconds 3
        $benignTo = [DateTime]::UtcNow.AddSeconds(1).ToString("O")
    }
    finally {
        try {
            $sensorProc.StandardInput.WriteLine("q")
            $sensorProc.StandardInput.Flush()
        } catch {}
        if (-not $sensorProc.WaitForExit(8000)) {
            try { $sensorProc.Kill() } catch {}
        }
        [void]$outTask.Wait(3000)
        [void]$errTask.Wait(3000)
    }

    Write-Host "[Retrain-v3] Безопасная авторазметка новых строк (исключая голые стартовые PROC_UNSIGNED_*)..." -ForegroundColor Cyan
    & $trainerExe --label-unlabeled --label 1 --process-suffix "_mtx_sim.exe" --exclude-rule "PROC_UNSIGNED_USERSPACE,PROC_UNSIGNED_MISSING_IMAGE" --from $matrixFrom --to $matrixTo --no-train
    & $trainerExe --label-unlabeled --label 1 --process "ipconfig.exe,whoami.exe,hostname.exe" --rule "PROC_DISCOVERY_BURST" --from $matrixFrom --to $matrixTo --no-train
    & $trainerExe --label-unlabeled --label 0 --process "ToolkitHelper.exe,DevPackerTool.exe,LocalSyncUtil.exe,BuildDiagApp.exe,dotnet.exe" --from $benignFrom --to $benignTo --no-train
}

Write-Host "[Retrain-v3] Синхронизация operator_feedback.jsonl и аудит неразмеченных строк..." -ForegroundColor Cyan
& $trainerExe --sync-feedback --inspect-unlabeled --no-train
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка синхронизации feedback (exit=$LASTEXITCODE)"
}

Write-Host "[Retrain-v3] Обучение caesar_l2_v3.onnx с проверкой Golden Holdout Quality Gate..." -ForegroundColor Yellow
if ($ForcePromote) {
    & $trainerExe --force-promote
}
else {
    & $trainerExe
}

if ($LASTEXITCODE -ne 0) {
    Write-Error "[Retrain-v3] Обучение остановлено (exit=$LASTEXITCODE). Действующая модель не затронута."
    exit $LASTEXITCODE
}

Write-Host "[Retrain-v3-OK] Модель Уровня 2 (Shadow v3) успешно обновлена." -ForegroundColor Green
