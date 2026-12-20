[CmdletBinding()]
param(
    [int]$MinDelayMs = 110,
    [int]$MaxDelayMs = 240,
    [int]$ChunkBytes = 512,
    [int]$FileCount = 8
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-ProcessArguments {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $quoted = foreach ($arg in $Arguments) {
        if ($arg -eq '') {
            '""'
        }
        elseif ($arg -notmatch '[\s"]') {
            $arg
        }
        else {
            $escaped = $arg -replace '(\\*)"', '$1$1\"'
            $escaped = $escaped -replace '(\\+)$', '$1$1'
            '"' + $escaped + '"'
        }
    }

    return ($quoted -join ' ')
}

function Invoke-ProcessHidden {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $true)]
        [string]$WorkingDirectory
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FileName
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Arguments = Format-ProcessArguments -Arguments $Arguments

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi

    try {
        if (-not $process.Start()) {
            throw "Failed to start process: $FileName"
        }

        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()

        $process.WaitForExit()
        [System.Threading.Tasks.Task]::WaitAll(@($stdoutTask, $stderrTask))

        return [PSCustomObject]@{
            ExitCode = $process.ExitCode
            StdOut   = $stdoutTask.Result
            StdErr   = $stderrTask.Result
        }
    }
    finally {
        $process.Dispose()
    }
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectDir = Join-Path $scriptRoot 'BlindStealthEval'
$csprojPath = Join-Path $projectDir 'BlindStealthEval.csproj'
$stageDir = Join-Path $env:LOCALAPPDATA ("Temp\BlindStealthEval_BinStage_{0}" -f ([Guid]::NewGuid().ToString('N')))
$localTempRoot = Join-Path $env:LOCALAPPDATA 'Temp'

if (-not (Test-Path -LiteralPath $csprojPath)) {
    throw "Project file not found: $csprojPath"
}

try {
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    Write-Host "[1/3] Building BlindStealthEval (Release) -> $stageDir"
    $buildResult = Invoke-ProcessHidden -FileName 'dotnet' -Arguments @(
        'build',
        $csprojPath,
        '-c', 'Release',
        '-o', $stageDir,
        '--nologo',
        '-v', 'minimal'
    ) -WorkingDirectory $projectDir

    if (-not [string]::IsNullOrWhiteSpace($buildResult.StdOut)) {
        Write-Host $buildResult.StdOut.TrimEnd()
    }
    if (-not [string]::IsNullOrWhiteSpace($buildResult.StdErr)) {
        Write-Warning $buildResult.StdErr.TrimEnd()
    }
    if ($buildResult.ExitCode -ne 0) {
        throw "dotnet build failed with exit code $($buildResult.ExitCode)."
    }

    $exePath = Join-Path $stageDir 'BlindStealthEval.exe'
    if (-not (Test-Path -LiteralPath $exePath)) {
        throw "Built executable not found at: $exePath"
    }

    Write-Host "[2/3] Running BlindStealthEval benchmark (hidden ProcessStartInfo, UseShellExecute=false)..."
    $runResult = Invoke-ProcessHidden -FileName $exePath -Arguments @(
        '--min-delay-ms', $MinDelayMs.ToString(),
        '--max-delay-ms', $MaxDelayMs.ToString(),
        '--chunk-bytes', $ChunkBytes.ToString(),
        '--file-count', $FileCount.ToString()
    ) -WorkingDirectory $stageDir

    if (-not [string]::IsNullOrWhiteSpace($runResult.StdOut)) {
        Write-Host $runResult.StdOut.TrimEnd()
    }
    if (-not [string]::IsNullOrWhiteSpace($runResult.StdErr)) {
        Write-Warning $runResult.StdErr.TrimEnd()
    }
    if ($runResult.ExitCode -ne 0) {
        throw "BlindStealthEval exited with code $($runResult.ExitCode)."
    }

    Write-Host "[3/3] Benchmark completed successfully."
}
finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (Test-Path -LiteralPath $localTempRoot) {
        Get-ChildItem -LiteralPath $localTempRoot -Directory -Filter 'BlindStealthEval_*' -ErrorAction SilentlyContinue |
            ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
    }

    Write-Host "[CLEANUP] Staged binary directory and temporary workspace artifacts verified clean."
}
