[CmdletBinding()]
param(
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"

$projectPath = Join-Path $PSScriptRoot "BlindThreatEval\BlindThreatEval.csproj"
$binDir = Join-Path $PSScriptRoot "BlindThreatEval\bin\Release\net8.0-windows"
$sourceExe = Join-Path $binDir "WinAudioSync.exe"

if ($Rebuild -or -not (Test-Path -LiteralPath $sourceExe)) {
    Write-Host "[Launcher] Building BlindThreatEval (Release)..."
    & dotnet build $projectPath -c Release
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet build failed with exit code $LASTEXITCODE"
    }
}

$shortId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
$tempRoot = Join-Path $env:LOCALAPPDATA "Temp"
if (-not (Test-Path -LiteralPath $tempRoot)) {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
}

$stageDir = Join-Path $tempRoot "WinAudioSync_Stage_$shortId"
$stagedExe = Join-Path $stageDir "WinAudioSync.exe"
$exitCode = 1

try {
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    $artifacts = @(
        "WinAudioSync.exe",
        "WinAudioSync.dll",
        "WinAudioSync.runtimeconfig.json",
        "WinAudioSync.deps.json"
    )

    foreach ($artifact in $artifacts) {
        $src = Join-Path $binDir $artifact
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir $artifact) -Force
        }
    }

    if (-not (Test-Path -LiteralPath $stagedExe)) {
        throw "Staged binary not found at $stagedExe"
    }

    # Append a harmless 512-byte overlay so the staged PE has a fresh hash and realistic overlay bytes.
    $overlayPrefix = [System.Text.Encoding]::ASCII.GetBytes("BLIND_EVAL_BENIGN_OVERLAY_${shortId}_")
    $overlayBytes = New-Object byte[] 512
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($overlayBytes)
    }
    finally {
        $rng.Dispose()
    }
    [Array]::Copy($overlayPrefix, 0, $overlayBytes, 0, [Math]::Min($overlayPrefix.Length, $overlayBytes.Length))

    $fs = [System.IO.File]::Open($stagedExe, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $fs.Write($overlayBytes, 0, $overlayBytes.Length)
        $fs.Flush()
    }
    finally {
        $fs.Dispose()
    }

    # Attach Mark-of-the-Web (ZoneId=3) Alternate Data Stream.
    Set-Content -LiteralPath $stagedExe -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"

    $zoneStream = Get-Content -LiteralPath $stagedExe -Stream Zone.Identifier -Raw
    Write-Host "[Launcher] Staged $stagedExe (Overlay=+512B, ZoneId=$($zoneStream.Trim() -replace "`r`n", '; '))"
    Write-Host "[Launcher] Launching staged simulation..."

    & $stagedExe
    $exitCode = $LASTEXITCODE
    Write-Host "[Launcher] Simulation exited with code $exitCode"
}
finally {
    if (Test-Path -LiteralPath $stageDir) {
        for ($i = 0; $i -lt 5; $i++) {
            try {
                Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction Stop
                break
            }
            catch {
                if ($i -eq 4) {
                    Write-Warning "[Launcher] Failed to remove staging directory ${stageDir}: $_"
                }
                else {
                    Start-Sleep -Milliseconds 150
                }
            }
        }
    }

    if (Test-Path -LiteralPath $stageDir) {
        Write-Warning "[Launcher] Staging directory still exists: $stageDir"
    }
    else {
        Write-Host "[Launcher] Staging directory cleaned up: $stageDir"
    }
}

exit $exitCode
