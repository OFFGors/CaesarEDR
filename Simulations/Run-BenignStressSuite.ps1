<#
.SYNOPSIS
    Безопасный генератор пограничной легитимной активности (класс label=0) для выравнивания баланса Shadow.
    Запускать при работающем CaesarSensor в режиме AUDIT с флагами: --collect-features --no-ai
#>
[CmdletBinding()]
param(
    [int]$Rounds = 2
)

$ErrorActionPreference = "Stop"
$projPath = Join-Path $PSScriptRoot "BenignStressApp\BenignStressApp.csproj"
$binDir = Join-Path $PSScriptRoot "BenignStressApp\bin\Release\net8.0-windows"
$sourceExe = Join-Path $binDir "ToolkitHelper.exe"

Write-Host "[BenignSuite] Сборка BenignStressApp (Release)..." -ForegroundColor Cyan
& dotnet build $projPath -c Release
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка сборки BenignStressApp (exit=$LASTEXITCODE)"
}

$startUtc = [DateTime]::UtcNow.AddSeconds(-2).ToString("O")

$benignAliases = @("ToolkitHelper.exe", "DevPackerTool.exe", "LocalSyncUtil.exe", "BuildDiagApp.exe")

for ($r = 1; $r -le $Rounds; $r++) {
    $shortId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $aliasExe = $benignAliases[($r - 1) % $benignAliases.Count]
    $stageDir = if ($r % 2 -eq 1) {
        Join-Path $env:LOCALAPPDATA "Temp\BenignStage_$shortId"
    } else {
        Join-Path $env:USERPROFILE "CaesarBenignWork_$shortId"
    }
    $compileDir = Join-Path $env:LOCALAPPDATA "Temp\BenignCompile_$shortId"
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    New-Item -ItemType Directory -Path $compileDir -Force | Out-Null

    try {
        foreach ($f in @("ToolkitHelper.dll", "ToolkitHelper.runtimeconfig.json", "ToolkitHelper.deps.json")) {
            $src = Join-Path $binDir $f
            if (Test-Path -LiteralPath $src) {
                Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir $f) -Force
            }
        }

        $stagedExe = Join-Path $stageDir $aliasExe
        Copy-Item -LiteralPath $sourceExe -Destination $stagedExe -Force
        $trailer = New-Object byte[] 32
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($trailer) } finally { $rng.Dispose() }
        $fs = [System.IO.File]::Open($stagedExe, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
        try { $fs.Write($trailer, 0, $trailer.Length) } finally { $fs.Dispose() }

        # Намеренно ставим ZoneId=3 (MotW) на половину безобидных утилит,
        # чтобы Shadow не учился считать MotW=1 безусловным признаком малваря.
        if ($r % 2 -eq 1) {
            Set-Content -LiteralPath $stagedExe -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
        }

        Write-Host "  [Раунд $r/$Rounds] 1) MotW benign check..." -ForegroundColor Green
        & $stagedExe --motw-check
        if ($LASTEXITCODE -ne 0) { throw "ToolkitHelper --motw-check failed ($LASTEXITCODE)" }

        Write-Host "  [Раунд $r/$Rounds] 2) Archive & extract в Temp..." -ForegroundColor Green
        & $stagedExe --archive-work
        if ($LASTEXITCODE -ne 0) { throw "ToolkitHelper --archive-work failed ($LASTEXITCODE)" }

        Write-Host "  [Раунд $r/$Rounds] 3) Локальный loopback IPC (127.0.0.1)..." -ForegroundColor Green
        & $stagedExe --loopback-ipc
        if ($LASTEXITCODE -ne 0) { throw "ToolkitHelper --loopback-ipc failed ($LASTEXITCODE)" }

        Write-Host "  [Раунд $r/$Rounds] 4) Одиночная диагностика + компиляция dotnet..." -ForegroundColor Green
        & ipconfig.exe /displaydns | Out-Null
        Set-Content -Path (Join-Path $compileDir "Hello.csproj") -Value "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>" -Encoding UTF8
        Set-Content -Path (Join-Path $compileDir "Program.cs") -Value "System.Console.WriteLine(""OK"");" -Encoding UTF8
        & dotnet build (Join-Path $compileDir "Hello.csproj") --nologo -v q | Out-Null

        Start-Sleep -Milliseconds 1200
    }
    finally {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $compileDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$endUtc = [DateTime]::UtcNow.AddSeconds(2).ToString("O")
Write-Host ""
Write-Host "[BenignSuite-OK] Завершено. Для разметки собранных строк в CaesarMlTrainer:" -ForegroundColor Green
Write-Host "  CaesarMlTrainer.exe --label-unlabeled --label 0 --process `"ToolkitHelper.exe,DevPackerTool.exe,LocalSyncUtil.exe,BuildDiagApp.exe,dotnet.exe,csc.exe,VBCSCompiler.exe`" --from `"$startUtc`" --to `"$endUtc`" --no-train" -ForegroundColor Gray
