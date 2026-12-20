<#
.SYNOPSIS
    Единый установщик Caesar-EDR для чистой Windows-машины (GitHub / fresh setup).
.DESCRIPTION
    1. Проверяет права Администратора (при отсутствии автоматически перезапускается через UAC).
    2. Проверяет наличие .NET 8 SDK.
    3. Обнаруживает установленный Sysmon (Sysmon64, 32-bit Sysmon или кастомное имя службы) и обновляет его конфиг,
       либо скачивает официальный Sysinternals Sysmon, проверяет подпись Microsoft Authenticode и устанавливает его.
    4. Проверяет локальную Ollama (если не установлена — продолжает работу на L1 + Shadow без L3).
    5. Собирает и разворачивает службы CaesarEDR + CaesarWatchdog в безопасном режиме AUDIT.
    6. Регистрирует защищённый CLI (ProgramData\CaesarEDR\bin\Cli) в System PATH и ярлык в Public Desktop
       (корректно работает при split-token UAC).
#>
[CmdletBinding()]
param(
    [switch]$Enforce,
    [switch]$SkipSysmon,
    [switch]$NoDownloadSysmon,
    [switch]$SkipCli,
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

function Resolve-ServiceExePath([string]$RawImagePath) {
    if ([string]::IsNullOrWhiteSpace($RawImagePath)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($RawImagePath.Trim())
    if ($expanded.StartsWith("\SystemRoot\", [StringComparison]::OrdinalIgnoreCase)) {
        $expanded = Join-Path $env:SystemRoot $expanded.Substring("\SystemRoot\".Length)
    }
    if ($expanded.StartsWith('"')) {
        $endQuote = $expanded.IndexOf('"', 1)
        if ($endQuote -gt 1) { return $expanded.Substring(1, $endQuote - 1) }
    }
    $exeIdx = $expanded.IndexOf(".exe", [StringComparison]::OrdinalIgnoreCase)
    if ($exeIdx -gt 0) {
        return $expanded.Substring(0, $exeIdx + 4)
    }
    return $expanded.Split(' ')[0]
}

function Find-InstalledSysmon {
    # 1. Стандартные имена служб Sysmon (64-bit и 32-bit)
    foreach ($svcName in @("Sysmon64", "Sysmon")) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -ne $svc) {
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
            $imgRaw = (Get-ItemProperty -Path $regPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
            $exePath = Resolve-ServiceExePath $imgRaw
            return [PSCustomObject]@{ ServiceName = $svcName; ExePath = $exePath }
        }
    }

    # 2. Кастомное имя службы Sysmon (поиск по ImagePath в ветке Services)
    $servicesRoot = "HKLM:\SYSTEM\CurrentControlSet\Services"
    foreach ($sub in (Get-ChildItem -Path $servicesRoot -ErrorAction SilentlyContinue)) {
        $imgRaw = (Get-ItemProperty -Path $sub.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
        if (-not [string]::IsNullOrWhiteSpace($imgRaw) -and $imgRaw -match '(?i)sysmon(64|64a)?\.exe') {
            $exePath = Resolve-ServiceExePath $imgRaw
            return [PSCustomObject]@{ ServiceName = $sub.PSChildName; ExePath = $exePath }
        }
    }

    return $null
}

function Verify-MicrosoftAuthenticode([string]$FilePath) {
    $sig = Get-AuthenticodeSignature -FilePath $FilePath
    if ($null -eq $sig -or $sig.Status -ne "Valid" -or $null -eq $sig.SignerCertificate) {
        $status = if ($null -ne $sig) { $sig.Status } else { "Unknown" }
        throw "Проверка Authenticode-подписи для $FilePath провалилась (Status=$status). Установка прервана."
    }
    if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "Недоверенный издатель Sysmon ($($sig.SignerCertificate.Subject)). Ожидалась подпись Microsoft Corporation."
    }
}

if (-not (Test-IsAdmin)) {
    Write-Host "[INSTALL] Требуются права Администратора — запрашиваю повышение UAC..." -ForegroundColor Yellow
    $argParts = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-ProdDir", "`"$ProdDir`"")
    if ($Enforce) { $argParts += "-Enforce" }
    if ($SkipSysmon) { $argParts += "-SkipSysmon" }
    if ($NoDownloadSysmon) { $argParts += "-NoDownloadSysmon" }
    if ($SkipCli) { $argParts += "-SkipCli" }
    $proc = Start-Process -FilePath "powershell.exe" -ArgumentList ($argParts -join " ") -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "  CAESAR-EDR // FRESH INSTALLER" -ForegroundColor Cyan
Write-Host "  RepoDir : $RepoDir" -ForegroundColor Gray
Write-Host "  ProdDir : $ProdDir" -ForegroundColor Gray
Write-Host "  Mode    : $(if ($Enforce) { 'ENFORCE' } else { 'AUDIT (Recommended)' })" -ForegroundColor $(if ($Enforce) { 'Red' } else { 'Yellow' })
Write-Host "=========================================================================" -ForegroundColor Cyan

# 1. Проверка .NET 8 SDK
$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
if ($null -eq $dotnetCmd) {
    throw ".NET 8 SDK не найден в PATH. Установите .NET 8 SDK: https://dotnet.microsoft.com/download/dotnet/8.0"
}
$sdks = & dotnet --list-sdks 2>$null
if (-not ($sdks -match '^8\.')) {
    throw "Требуется .NET 8 SDK (найдены: $($sdks -join ', ')). Установите .NET 8 SDK."
}
Write-Host "[OK] .NET 8 SDK обнаружен." -ForegroundColor Green

# 2. Установка / обновление Sysmon (64-bit, 32-bit или кастомная служба)
if (-not $SkipSysmon) {
    $sysmonCfgSrc = Join-Path $RepoDir "Sysmon\caesar_sysmon.xml"
    if (-not (Test-Path $sysmonCfgSrc)) {
        throw "Не найден конфиг Sysmon: $sysmonCfgSrc"
    }

    $sysmonDir = Join-Path $ProdDir "Sysmon"
    New-Item -ItemType Directory -Path $sysmonDir -Force | Out-Null
    $renderedCfg = Join-Path $sysmonDir "caesar_sysmon.xml"
    $xmlText = (Get-Content -Path $sysmonCfgSrc -Raw -Encoding UTF8).Replace("C:\ProgramData\CaesarEDR", $ProdDir)
    [System.IO.File]::WriteAllText($renderedCfg, $xmlText, (New-Object System.Text.UTF8Encoding($false)))

    $installedSysmon = Find-InstalledSysmon
    $archExeName = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "Sysmon64a.exe" } elseif ([Environment]::Is64BitOperatingSystem) { "Sysmon64.exe" } else { "Sysmon.exe" }

    if ($null -ne $installedSysmon) {
        $cfgTool = $installedSysmon.ExePath
        if ([string]::IsNullOrWhiteSpace($cfgTool) -or (-not (Test-Path -LiteralPath $cfgTool))) {
            foreach ($cand in @(
                (Join-Path $env:WINDIR $archExeName),
                (Join-Path $env:WINDIR "Sysmon64.exe"),
                (Join-Path $env:WINDIR "Sysmon.exe"),
                (Join-Path $RepoDir "Sysmon\$archExeName")
            )) {
                if (Test-Path -LiteralPath $cand) { $cfgTool = $cand; break }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($cfgTool) -and (Test-Path -LiteralPath $cfgTool)) {
            Write-Host "[INSTALL] Обнаружена служба Sysmon '$($installedSysmon.ServiceName)' ($cfgTool) — обновляю конфиг..." -ForegroundColor Cyan
            & $cfgTool -c $renderedCfg | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "[WARN] '$cfgTool -c' вернул код $LASTEXITCODE. Проверьте права и схему Sysmon."
            } else {
                Write-Host "[OK] Конфигурация Sysmon актуализирована." -ForegroundColor Green
            }
        } else {
            Write-Warning "[WARN] Служба Sysmon '$($installedSysmon.ServiceName)' обнаружена, но исполняемый файл не найден. Примените конфиг вручную: Sysmon64.exe -c `"$renderedCfg`""
        }
    } else {
        $localExe = $null
        foreach ($cand in @(
            (Join-Path $RepoDir "Sysmon\$archExeName"),
            (Join-Path $env:WINDIR $archExeName),
            (Join-Path $RepoDir "Sysmon\Sysmon64.exe"),
            (Join-Path $RepoDir "Sysmon\Sysmon.exe")
        )) {
            if (Test-Path -LiteralPath $cand) { $localExe = $cand; break }
        }

        $tempSysmonDir = $null
        try {
            if ($null -eq $localExe -and (-not $NoDownloadSysmon)) {
                Write-Host "[INSTALL] Sysmon не установлен — загружаю официальный Sysinternals Sysmon.zip..." -ForegroundColor Cyan
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                $tempSysmonDir = Join-Path $env:TEMP ("CaesarSysmonDl_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
                New-Item -ItemType Directory -Path $tempSysmonDir -Force | Out-Null
                $zipPath = Join-Path $tempSysmonDir "Sysmon.zip"
                Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zipPath -UseBasicParsing
                Expand-Archive -Path $zipPath -DestinationPath $tempSysmonDir -Force
                $downloadedExe = Join-Path $tempSysmonDir $archExeName
                if (-not (Test-Path -LiteralPath $downloadedExe)) {
                    $downloadedExe = Join-Path $tempSysmonDir "Sysmon64.exe"
                }
                if (-not (Test-Path -LiteralPath $downloadedExe)) {
                    throw "Архив Sysmon.zip не содержит ожидаемого бинарника $archExeName."
                }
                Verify-MicrosoftAuthenticode $downloadedExe
                Write-Host "[OK] Подпись Microsoft Authenticode для $(Split-Path -Leaf $downloadedExe) подтверждена." -ForegroundColor Green
                $localExe = $downloadedExe
            }

            if ($null -eq $localExe) {
                Write-Warning "[WARN] Sysmon не установлен и не загружен (-NoDownloadSysmon). Скачайте официальный Sysinternals Sysmon и выполните: $archExeName -accepteula -i `"$renderedCfg`""
            } else {
                Verify-MicrosoftAuthenticode $localExe
                Write-Host "[INSTALL] Устанавливаю Sysmon ($localExe) с конфигурацией Caesar-EDR..." -ForegroundColor Cyan
                & $localExe -accepteula -i $renderedCfg
                if ($LASTEXITCODE -ne 0) { throw "Установка Sysmon завершилась с кодом $LASTEXITCODE" }
                Write-Host "[OK] Sysmon установлен и запущен." -ForegroundColor Green
            }
        }
        finally {
            if (-not [string]::IsNullOrWhiteSpace($tempSysmonDir) -and (Test-Path -LiteralPath $tempSysmonDir)) {
                Remove-Item -LiteralPath $tempSysmonDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

# 3. Проверка локальной Ollama (опциональный L3)
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if ($null -eq $ollamaCmd) {
    Write-Host "[INFO] Локальная Ollama не обнаружена — Caesar-EDR будет работать на L1 + Shadow (L2). Для включения L3 установите Ollama и выполните 'ollama pull qwen3:4b'." -ForegroundColor DarkYellow
} else {
    Write-Host "[OK] Ollama обнаружена ($($ollamaCmd.Source)). Убедитесь, что загружена модель: ollama pull qwen3:4b" -ForegroundColor Green
}

# 4. Сборка и деплой служб Windows
$deployArgs = @{
    ProdDir      = $ProdDir
    SourceDir    = $RepoDir
    RestoreNuGet = $true
}
if ($Enforce) { $deployArgs["Enforce"] = $true }
& (Join-Path $RepoDir "Scripts\deploy-service.ps1") @deployArgs

# 5. Регистрация защищённого CLI в System PATH и ярлыка в Public Desktop (split-token UAC safe)
if (-not $SkipCli) {
    & (Join-Path $RepoDir "Scripts\_caesar_cli.ps1") install-cli
}

Write-Host ""
Write-Host "[INSTALL-OK] Установка Caesar-EDR завершена! Откройте консоль через ярлык 'Caesar-EDR Console' или команду 'caesar' (в новом окне терминала)." -ForegroundColor Green
