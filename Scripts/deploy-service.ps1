<#
.SYNOPSIS
    Деплой/обновление служб CaesarEDR и CaesarWatchdog в C:\ProgramData\CaesarEDR.
.DESCRIPTION
    По умолчанию разворачивает службу в безопасном режиме AUDIT (без --enforce).
    Для перевода в боевой режим блокировки требуется явный ключ -Enforce.
    Исходники и стендовые данные репозитория не удаляются и не перезаписываются.
#>
[CmdletBinding()]
param(
    [switch]$Enforce,
    [switch]$NoStart,
    [switch]$BackupBin,
    [switch]$ApplySysmon,
    [switch]$RestoreNuGet,
    [string]$ProdDir = "",
    [string]$SourceDir = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($ProdDir)) {
    $ProdDir = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "CaesarEDR"
}
if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Split-Path -Parent $PSScriptRoot
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-ServiceClean([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return }
    if ($svc.Status -ne "Stopped") {
        Write-Host "[DEPLOY] Останавливаю службу $Name..." -ForegroundColor Yellow
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 15) {
            Start-Sleep -Milliseconds 300
            $svc.Refresh()
            if ($svc.Status -eq "Stopped") { break }
        }
        if ($svc.Status -ne "Stopped") {
            throw "Не удалось остановить службу $Name за 15 секунд (текущий статус: $($svc.Status))."
        }
    }
}

if (-not (Test-IsAdmin)) {
    Write-Error "Запустите скрипт с правами Администратора (в повышенной консоли PowerShell или через Scripts\install.ps1)."
    exit 1
}

$SourceDir = [System.IO.Path]::GetFullPath($SourceDir)
$ProdDir = [System.IO.Path]::GetFullPath($ProdDir)

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "  CAESAR-EDR // DEPLOY WINDOWS SERVICES" -ForegroundColor Cyan
Write-Host "  SourceDir: $SourceDir" -ForegroundColor Gray
Write-Host "  ProdDir  : $ProdDir" -ForegroundColor Gray
Write-Host "  Режим    : $(if ($Enforce) { 'ENFORCE (Активная защита)' } else { 'AUDIT (Безопасное наблюдение)' })" -ForegroundColor $(if ($Enforce) { 'Red' } else { 'Yellow' })
Write-Host "=========================================================================" -ForegroundColor Cyan

# 1. Сначала останавливаем Watchdog, затем Sensor, чтобы Watchdog не перезапустил Sensor во время обновления.
Stop-ServiceClean "CaesarWatchdog"
Stop-ServiceClean "CaesarEDR"

# 1.5. Опциональный бэкап текущего bin\ перед обновлением (для отката).
$binRoot = Join-Path $ProdDir "bin"
if ($BackupBin -and (Test-Path $binRoot)) {
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $backupDir = Join-Path $ProdDir "_backup_bin_$stamp"
    Write-Host "[DEPLOY] Создаю резервную копию bin\ -> $backupDir" -ForegroundColor Cyan
    Copy-Item -Path $binRoot -Destination $backupDir -Recurse -Force
}

# 2. Создаём структуру каталогов в ProgramData.
$sensorBinDir = Join-Path $ProdDir "bin\Sensor"
$watchdogBinDir = Join-Path $ProdDir "bin\Watchdog"
$tuiBinDir = Join-Path $ProdDir "bin\Tui"
$cliBinDir = Join-Path $ProdDir "bin\Cli"
$mlDir = Join-Path $ProdDir "Ml"
$sysmonDir = Join-Path $ProdDir "Sysmon"
$quarantineDir = Join-Path $ProdDir "Quarantine"
$logsDir = Join-Path $ProdDir "Logs"

foreach ($dir in @($ProdDir, $binRoot, $sensorBinDir, $watchdogBinDir, $tuiBinDir, $cliBinDir, $mlDir, $sysmonDir, $quarantineDir, $logsDir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

# 3. Публикуем Release-сборки Sensor, Watchdog и TUI-клиента.
$publishCommonArgs = @("-c", "Release")
if (-not $RestoreNuGet) {
    $publishCommonArgs += "--no-restore"
}

Write-Host "[DEPLOY] Публикация CaesarSensor (Release) -> $sensorBinDir" -ForegroundColor Cyan
& dotnet publish (Join-Path $SourceDir "CaesarSensor\CaesarSensor.csproj") @publishCommonArgs -o $sensorBinDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish CaesarSensor завершился с кодом $LASTEXITCODE" }

Write-Host "[DEPLOY] Публикация CaesarWatchdog (Release) -> $watchdogBinDir" -ForegroundColor Cyan
& dotnet publish (Join-Path $SourceDir "CaesarWatchdog\CaesarWatchdog.csproj") @publishCommonArgs -o $watchdogBinDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish CaesarWatchdog завершился с кодом $LASTEXITCODE" }

Write-Host "[DEPLOY] Публикация CaesarTui (Release) -> $tuiBinDir" -ForegroundColor Cyan
& dotnet publish (Join-Path $SourceDir "CaesarTui\CaesarTui.csproj") @publishCommonArgs -o $tuiBinDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish CaesarTui завершился с кодом $LASTEXITCODE" }

# 4. Копируем ML-модели Shadow и рендерим конфиг Sysmon под фактический $ProdDir.
foreach ($mlFile in @("caesar_l2_v3.onnx", "caesar_l2_v3.meta.json", "caesar_l2_v2.onnx", "caesar_l2_v2.meta.json")) {
    $src = Join-Path $SourceDir "Ml\$mlFile"
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $mlDir $mlFile) -Force
    }
}

$sysmonCfgSrc = Join-Path $SourceDir "Sysmon\caesar_sysmon.xml"
$sysmonCfgDst = Join-Path $sysmonDir "caesar_sysmon.xml"
if (Test-Path $sysmonCfgSrc) {
    $xmlContent = Get-Content -Path $sysmonCfgSrc -Raw -Encoding UTF8
    $xmlContent = $xmlContent.Replace("C:\ProgramData\CaesarEDR", $ProdDir)
    [System.IO.File]::WriteAllText($sysmonCfgDst, $xmlContent, (New-Object System.Text.UTF8Encoding($false)))
    if ($ApplySysmon) {
        $sysmonExe = $null
        foreach ($svcName in @("Sysmon64", "Sysmon")) {
            if ($null -ne (Get-Service -Name $svcName -ErrorAction SilentlyContinue)) {
                $rawImg = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
                if (-not [string]::IsNullOrWhiteSpace($rawImg)) {
                    $exp = [Environment]::ExpandEnvironmentVariables($rawImg.Trim())
                    if ($exp.StartsWith("\SystemRoot\", [StringComparison]::OrdinalIgnoreCase)) {
                        $exp = Join-Path $env:SystemRoot $exp.Substring("\SystemRoot\".Length)
                    }
                    $exeIdx = $exp.IndexOf(".exe", [StringComparison]::OrdinalIgnoreCase)
                    if ($exeIdx -gt 0) { $sysmonExe = $exp.Substring(0, $exeIdx + 4).Trim('"') }
                }
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($sysmonExe) -or (-not (Test-Path -LiteralPath $sysmonExe))) {
            foreach ($cand in @((Join-Path $env:WINDIR "Sysmon64.exe"), (Join-Path $env:WINDIR "Sysmon64a.exe"), (Join-Path $env:WINDIR "Sysmon.exe"))) {
                if (Test-Path -LiteralPath $cand) { $sysmonExe = $cand; break }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($sysmonExe) -and (Test-Path -LiteralPath $sysmonExe)) {
            Write-Host "[DEPLOY] Обновляю конфигурацию Sysmon ($sysmonExe) -> $sysmonCfgDst" -ForegroundColor Cyan
            & $sysmonExe -c $sysmonCfgDst | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "[DEPLOY-WARN] Sysmon -c вернул код $LASTEXITCODE."
            }
        }
    }
}

# Защищённый CLI-шим (caesar.cmd + _caesar_cli.ps1) в bin\Cli (SYSTEM+Admins:F, Users:RX),
# чтобы User PATH не ссылался на доступную на запись папку репозитория (защита от LPE).
foreach ($cliFile in @("caesar.cmd", "_caesar_cli.ps1")) {
    $cliSrc = Join-Path $SourceDir "Scripts\$cliFile"
    if (Test-Path $cliSrc) {
        Copy-Item -Path $cliSrc -Destination (Join-Path $cliBinDir $cliFile) -Force
    }
}
$legacyCliCopy = Join-Path $ProdDir "bin\_caesar_cli.ps1"
if (Test-Path $legacyCliCopy) {
    Remove-Item -Path $legacyCliCopy -Force -ErrorAction SilentlyContinue
}

# 5. Начальная инициализация state-файлов (НЕ перезаписываем существующие прод-файлы!).
foreach ($stateFile in @("baseline.json", ".baseline.key", "revoked.json", "user_allowlist.json")) {
    $src = Join-Path $SourceDir $stateFile
    $dst = Join-Path $ProdDir $stateFile
    if ((Test-Path $src) -and (-not (Test-Path $dst))) {
        Copy-Item -Path $src -Destination $dst -Force
        Write-Host "[DEPLOY] Инициализирован state-файл: $stateFile" -ForegroundColor Gray
    }
}

$configPath = Join-Path $ProdDir "config.json"
if (-not (Test-Path $configPath)) {
    $defaultConfigJson = @'
{
  "OllamaUrl": "http://127.0.0.1:11434/api/chat",
  "OllamaModel": "qwen3:4b",
  "AllowUnpinnedRemoteOllama": false,
  "PausePostmortemOnGpuLoad": true,
  "UnloadOllamaOnGpuLoad": true,
  "SoftQuarantineTtlSeconds": 12,
  "MaxDatabaseSizeMb": 256,
  "MaxQuarantineTotalMb": 512,
  "MaxQuarantineSingleFileMb": 100
}
'@
    [System.IO.File]::WriteAllText($configPath, $defaultConfigJson, (New-Object System.Text.UTF8Encoding($false)))
}

# 6. Жёсткий NTFS ACL по SID (независимо от локали Windows):
#    - Корень $ProdDir и все данные/карантин/ключи/БД/бинарники сенсора закрыты строго SYSTEM:F + Administrators:F.
#    - Ненаследуемый traverse/read-execute (*S-1-5-32-545:(RX)) выдаётся ТОЛЬКО на каталог-обёртку $ProdDir и $ProdDir\bin,
#      и (OI)(CI)(RX) ТОЛЬКО на $ProdDir\bin\Tui, чтобы не-elevated Explorer.exe мог открыть ярлык Desktop -> CaesarTui.exe
#      (который сам запрашивает UAC через app.manifest), НЕ получая доступа к Quarantine/, Logs/, Ml/, incidents.db, .baseline.key.
Write-Host "[DEPLOY] Применяю жёсткий NTFS ACL на $ProdDir (SYSTEM + Administrators, least-privilege RX на bin\Tui)..." -ForegroundColor Cyan
icacls $ProdDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (root) завершился с кодом $LASTEXITCODE" }
icacls (Join-Path $ProdDir "*") /reset /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (reset children) завершился с кодом $LASTEXITCODE" }

# Точечный non-inherited RX только на корень и bin\ для прохода пути Explorer.exe / CLI -> bin\Tui и bin\Cli
icacls $ProdDir /grant "*S-1-5-32-545:(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (root traverse) завершился с кодом $LASTEXITCODE" }
icacls $binRoot /grant "*S-1-5-32-545:(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (bin traverse) завершился с кодом $LASTEXITCODE" }
icacls $tuiBinDir /grant "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (bin\Tui RX) завершился с кодом $LASTEXITCODE" }
icacls $cliBinDir /grant "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls (bin\Cli RX) завершился с кодом $LASTEXITCODE" }

# 7. Регистрация источника Windows EventLog.
if (-not [System.Diagnostics.EventLog]::SourceExists("CaesarEDR")) {
    [System.Diagnostics.EventLog]::CreateEventSource("CaesarEDR", "Application")
    Write-Host "[DEPLOY] Зарегистрирован источник EventLog 'CaesarEDR'." -ForegroundColor Green
}

# 8. Регистрация / обновление служб Windows и SCM Failure Recovery.
$sensorExe = Join-Path $sensorBinDir "CaesarSensor.exe"
$watchdogExe = Join-Path $watchdogBinDir "CaesarWatchdog.exe"
$sensorArgs = if ($Enforce) { "--service --base-dir `"$ProdDir`" --enforce" } else { "--service --base-dir `"$ProdDir`"" }
$sensorBinPath = "`"$sensorExe`" $sensorArgs"
$watchdogBinPath = "`"$watchdogExe`" --service --base-dir `"$ProdDir`""

if ($null -eq (Get-Service -Name "CaesarEDR" -ErrorAction SilentlyContinue)) {
    sc.exe create CaesarEDR binPath= $sensorBinPath start= auto obj= LocalSystem DisplayName= "Caesar-EDR Sensor" | Out-Null
} else {
    sc.exe config CaesarEDR binPath= $sensorBinPath start= auto obj= LocalSystem DisplayName= "Caesar-EDR Sensor" | Out-Null
}
sc.exe description CaesarEDR "Caesar-EDR 24/7 Endpoint Detection and Response Sensor (Session 0)" | Out-Null
sc.exe failure CaesarEDR reset= 86400 actions= restart/1000/restart/2000/restart/5000 | Out-Null
sc.exe failureflag CaesarEDR 1 | Out-Null

if ($null -eq (Get-Service -Name "CaesarWatchdog" -ErrorAction SilentlyContinue)) {
    sc.exe create CaesarWatchdog binPath= $watchdogBinPath start= auto obj= LocalSystem DisplayName= "Caesar-EDR Watchdog" | Out-Null
} else {
    sc.exe config CaesarWatchdog binPath= $watchdogBinPath start= auto obj= LocalSystem DisplayName= "Caesar-EDR Watchdog" | Out-Null
}
sc.exe description CaesarWatchdog "Caesar-EDR Watchdog: monitors CaesarEDR and Sysmon health and recovers from tamper" | Out-Null
sc.exe failure CaesarWatchdog reset= 86400 actions= restart/1000/restart/2000/restart/5000 | Out-Null
sc.exe failureflag CaesarWatchdog 1 | Out-Null

if (-not $NoStart) {
    Write-Host "[DEPLOY] Запускаю службу CaesarEDR..." -ForegroundColor Green
    Start-Service -Name "CaesarEDR"
    Start-Sleep -Seconds 2
    Write-Host "[DEPLOY] Запускаю службу CaesarWatchdog..." -ForegroundColor Green
    Start-Service -Name "CaesarWatchdog"
    Start-Sleep -Seconds 1

    Write-Host "[DEPLOY] Проверка Control IPC (--ctl status):" -ForegroundColor Cyan
    & $sensorExe --ctl status
}

Write-Host "[DEPLOY] Готово! Для возврата в dev-консоль выполните: caesar stop" -ForegroundColor Green
