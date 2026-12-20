<#
.SYNOPSIS
    Собирает автономный (self-contained win-x64) пакет Caesar-EDR для переноса на чистую Windows-ВМ.
.DESCRIPTION
    Намеренно НЕ копирует .baseline.key / baseline.json / revoked.json / user_allowlist.json,
    так как они привязаны к DPAPI LocalMachine хоста. На ВМ сенсор создаст чистое состояние при первом старте.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Split-Path -Parent $PSScriptRoot
}
$SourceDir = [System.IO.Path]::GetFullPath($SourceDir)
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $SourceDir "_vm_package"
}

Write-Host "[VM-PACK] Сборка автономного пакета Caesar-EDR -> $OutputDir" -ForegroundColor Cyan
Remove-Item $OutputDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path "$OutputDir\Sensor", "$OutputDir\Watchdog", "$OutputDir\Tui", "$OutputDir\Ml", "$OutputDir\Sysmon" -Force | Out-Null

dotnet publish (Join-Path $SourceDir "CaesarSensor\CaesarSensor.csproj")     -c Release -r win-x64 --self-contained true -o "$OutputDir\Sensor"
if ($LASTEXITCODE -ne 0) { throw "publish CaesarSensor failed ($LASTEXITCODE)" }

dotnet publish (Join-Path $SourceDir "CaesarWatchdog\CaesarWatchdog.csproj") -c Release -r win-x64 --self-contained true -o "$OutputDir\Watchdog"
if ($LASTEXITCODE -ne 0) { throw "publish CaesarWatchdog failed ($LASTEXITCODE)" }

dotnet publish (Join-Path $SourceDir "CaesarTui\CaesarTui.csproj")           -c Release -r win-x64 --self-contained true -o "$OutputDir\Tui"
if ($LASTEXITCODE -ne 0) { throw "publish CaesarTui failed ($LASTEXITCODE)" }

Copy-Item (Join-Path $SourceDir "Ml\caesar_l2_v3.onnx"), (Join-Path $SourceDir "Ml\caesar_l2_v3.meta.json") "$OutputDir\Ml\"
$sysmonBin = Join-Path $SourceDir "Sysmon\Sysmon64.exe"
if (Test-Path $sysmonBin) { Copy-Item $sysmonBin "$OutputDir\Sysmon\" }
Copy-Item (Join-Path $SourceDir "Sysmon\caesar_sysmon.xml") "$OutputDir\Sysmon\"

$vmConfigJson = @'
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
[System.IO.File]::WriteAllText((Join-Path $OutputDir "config.json"), $vmConfigJson, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[VM-PACK] Готово! Скопируйте содержимое $OutputDir в целевой каталог на виртуалке." -ForegroundColor Green
