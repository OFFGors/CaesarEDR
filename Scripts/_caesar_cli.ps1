<#
.SYNOPSIS
    Универсальный CLI-лаунчер Caesar-EDR без жёстких локальных путей, с защищённым PATH (ProgramData\CaesarEDR\bin\Cli)
    и авто-фоллбэком UAC (без обязательного gsudo).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = "tui",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
$ProdDir = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "CaesarEDR"
$ProtectedCliDir = Join-Path $ProdDir "bin\Cli"
$ScriptParent = Split-Path -Parent $PSScriptRoot
$IsRepoContext = Test-Path (Join-Path $ScriptParent "CaesarSensor\CaesarSensor.csproj")
$RepoDir = if ($IsRepoContext) { $ScriptParent } else { "" }

$ProdSensorExe = Join-Path $ProdDir "bin\Sensor\CaesarSensor.exe"
$ProdTuiExe = Join-Path $ProdDir "bin\Tui\CaesarTui.exe"
$DevSensorExe = if ($IsRepoContext) { Join-Path $RepoDir "CaesarSensor\bin\Release\net8.0-windows\CaesarSensor.exe" } else { "" }
$DevTuiExe = if ($IsRepoContext) { Join-Path $RepoDir "CaesarTui\bin\Release\net8.0-windows\CaesarTui.exe" } else { "" }

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Format-QuotedArgs([string[]]$ArgList) {
    if ($null -eq $ArgList -or $ArgList.Count -eq 0) { return "" }
    return ($ArgList | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join " "
}

function Invoke-Elevated([string]$Exe, [string[]]$ArgList) {
    if (Test-IsAdmin) {
        & $Exe @ArgList
        return
    }

    $gsudoCmd = Get-Command gsudo -ErrorAction SilentlyContinue
    if ($null -ne $gsudoCmd) {
        & $gsudoCmd.Source $Exe @ArgList
        return
    }

    $quoted = Format-QuotedArgs $ArgList
    $proc = if ([string]::IsNullOrWhiteSpace($quoted)) {
        Start-Process -FilePath $Exe -Verb RunAs -Wait -PassThru
    } else {
        Start-Process -FilePath $Exe -ArgumentList $quoted -Verb RunAs -Wait -PassThru
    }
    if ($null -ne $proc -and $proc.ExitCode -ne 0) {
        exit $proc.ExitCode
    }
}

function Require-RepoContext([string]$CmdName) {
    if (-not $IsRepoContext) {
        throw "Команда 'caesar $CmdName' требует запуска из скриптов исходного репозитория (Scripts\_caesar_cli.ps1), чтобы защищённый CLI не запускал код из пользовательских каталогов."
    }
}

function Resolve-TuiExe {
    if (Test-Path $ProdTuiExe) { return $ProdTuiExe }
    if ($IsRepoContext) {
        if (Test-Path $DevTuiExe) { return $DevTuiExe }
        $dbgTui = Join-Path $RepoDir "CaesarTui\bin\Debug\net8.0-windows\CaesarTui.exe"
        if (Test-Path $dbgTui) { return $dbgTui }
    }
    throw "CaesarTui.exe не найден. Выполните деплой служб из репозитория: Scripts\deploy-service.ps1"
}

function Resolve-SensorExe {
    # В не-elevated консоли bin\Sensor закрыт ACL (SYSTEM+Admins), поэтому Test-Path вернёт $false.
    # Если служба CaesarEDR зарегистрирована в SCM, используем защищённый $ProdSensorExe — доступ откроется после UAC/gsudo.
    if (Test-Path $ProdSensorExe) { return $ProdSensorExe }
    if ($null -ne (Get-Service -Name "CaesarEDR" -ErrorAction SilentlyContinue)) { return $ProdSensorExe }
    if ($IsRepoContext) {
        if (Test-Path $DevSensorExe) { return $DevSensorExe }
        $dbgSensor = Join-Path $RepoDir "CaesarSensor\bin\Debug\net8.0-windows\CaesarSensor.exe"
        if (Test-Path $dbgSensor) { return $dbgSensor }
    }
    throw "CaesarSensor.exe не найден и служба CaesarEDR не установлена. Выполните деплой из репозитория: Scripts\deploy-service.ps1"
}

switch ($Command.ToLowerInvariant()) {
    "tui" {
        $tui = Resolve-TuiExe
        Invoke-Elevated $tui @($ExtraArgs)
    }
    { $_ -in @("psy", "cyber", "cyberpsychosis") } {
        $tui = Resolve-TuiExe
        Invoke-Elevated $tui @("--cyberpsychosis")
    }
    { $_ -in @("status", "metrics", "s", "approvals", "a", "chat", "c", "watch", "list-allowlist", "allow", "disallow", "resolve", "host-isolate", "host-unisolate", "ping") } {
        $sensor = Resolve-SensorExe
        $ctlArgs = @("--ctl", $Command) + $ExtraArgs
        Invoke-Elevated $sensor $ctlArgs
    }
    "install" {
        Require-RepoContext "install"
        $argsList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoDir "Scripts\install.ps1")) + $ExtraArgs
        Invoke-Elevated "powershell.exe" $argsList
    }
    "uninstall" {
        Require-RepoContext "uninstall"
        $argsList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoDir "Scripts\uninstall.ps1")) + $ExtraArgs
        Invoke-Elevated "powershell.exe" $argsList
    }
    "deploy" {
        Require-RepoContext "deploy"
        $argsList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoDir "Scripts\deploy-service.ps1")) + $ExtraArgs
        Invoke-Elevated "powershell.exe" $argsList
    }
    "stop" {
        # Автономная остановка служб без запуска внешних скриптов из user-writable репозитория.
        $stopCmd = 'foreach ($n in @("CaesarWatchdog","CaesarEDR")) { $s = Get-Service -Name $n -ErrorAction SilentlyContinue; if ($s) { if ($s.Status -ne "Stopped") { Stop-Service -Name $n -Force -ErrorAction SilentlyContinue }; sc.exe config $n start= demand | Out-Null } }'
        Invoke-Elevated "powershell.exe" @("-NoProfile", "-Command", $stopCmd)
        Write-Host "[CAESAR] Службы CaesarWatchdog и CaesarEDR остановлены и переведены в Manual." -ForegroundColor Green
    }
    "dev" {
        Require-RepoContext "dev"
        Invoke-Elevated "powershell.exe" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoDir "Scripts\switch-to-dev.ps1"))
        Write-Host "[CAESAR] Запускаю dev-консоль ($RepoDir)..." -ForegroundColor Cyan
        $devExe = if (Test-Path $DevSensorExe) { $DevSensorExe } else { Join-Path $RepoDir "CaesarSensor\bin\Debug\net8.0-windows\CaesarSensor.exe" }
        Invoke-Elevated $devExe (@("--base-dir", $RepoDir) + $ExtraArgs)
    }
    "test" {
        Require-RepoContext "test"
        dotnet test (Join-Path $RepoDir "CaesarSensor.Tests\CaesarSensor.Tests.csproj") --verbosity normal
    }
    "vm" {
        Require-RepoContext "vm"
        & (Join-Path $RepoDir "Scripts\pack-vm.ps1") @ExtraArgs
    }
    "install-cli" {
        # При правах Администратора регистрируем защищённый каталог ProgramData\CaesarEDR\bin\Cli (SYSTEM+Admins:F, Users:RX)
        # в Machine PATH и ярлык в Public Desktop — корректно работает при split-token UAC для всех пользователей.
        if (-not (Test-IsAdmin)) {
            Invoke-Elevated "powershell.exe" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath, "install-cli")
            break
        }

        $targetPathDir = if (Test-Path (Join-Path $ProtectedCliDir "caesar.cmd")) {
            $ProtectedCliDir
        } elseif ($IsRepoContext) {
            Write-Warning "[WARN] Защищённый $ProtectedCliDir не найден (сначала выполните deploy-service.ps1). Временно использую Scripts."
            Join-Path $RepoDir "Scripts"
        } else {
            throw "Не найден защищённый CLI-каталог $ProtectedCliDir."
        }

        $isProtectedTarget = ($targetPathDir.TrimEnd('\') -ieq $ProtectedCliDir.TrimEnd('\'))
        $repoScriptsDir = if ($IsRepoContext) { (Join-Path $RepoDir "Scripts").TrimEnd('\') } else { "" }

        # 1. Регистрируем защищённый путь в Machine PATH (а при fallback — в User PATH)
        $targetScope = if ($isProtectedTarget) { "Machine" } else { "User" }
        $scopePath = [Environment]::GetEnvironmentVariable("Path", $targetScope)
        $segments = if ([string]::IsNullOrWhiteSpace($scopePath)) { @() } else { $scopePath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } }
        $cleaned = New-Object System.Collections.Generic.List[string]
        $alreadyHasTarget = $false
        foreach ($seg in $segments) {
            $norm = $seg.Trim().TrimEnd('\')
            if ($isProtectedTarget -and -not [string]::IsNullOrWhiteSpace($repoScriptsDir) -and $norm -ieq $repoScriptsDir) {
                Write-Host "[SECURITY] Удалён user-writable путь из $targetScope PATH (защита от LPE): $norm" -ForegroundColor Yellow
                continue
            }
            if ($norm -ieq $targetPathDir.TrimEnd('\')) { $alreadyHasTarget = $true }
            $cleaned.Add($seg.Trim())
        }
        if (-not $alreadyHasTarget) {
            $cleaned.Add($targetPathDir)
        }
        $newScopePath = ($cleaned -join ";")
        if ($newScopePath -ne $scopePath) {
            [Environment]::SetEnvironmentVariable("Path", $newScopePath, $targetScope)
            Write-Host "[OK] Обновлён $targetScope PATH -> $targetPathDir (переоткройте терминал для применения)." -ForegroundColor Green
        } else {
            Write-Host "[OK] Защищённый путь $targetPathDir уже прописан в $targetScope PATH." -ForegroundColor Gray
        }

        # 2. Очищаем User PATH от устаревшего user-writable Scripts\ и дублей $ProtectedCliDir
        if ($isProtectedTarget) {
            $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
            if (-not [string]::IsNullOrWhiteSpace($userPath)) {
                $userCleaned = New-Object System.Collections.Generic.List[string]
                $userChanged = $false
                foreach ($seg in $userPath.Split(';')) {
                    if ([string]::IsNullOrWhiteSpace($seg)) { continue }
                    $norm = $seg.Trim().TrimEnd('\')
                    if ((-not [string]::IsNullOrWhiteSpace($repoScriptsDir) -and $norm -ieq $repoScriptsDir) -or
                        ($norm -ieq $ProtectedCliDir.TrimEnd('\'))) {
                        $userChanged = $true
                        continue
                    }
                    $userCleaned.Add($seg.Trim())
                }
                if ($userChanged) {
                    [Environment]::SetEnvironmentVariable("Path", ($userCleaned -join ";"), "User")
                    Write-Host "[OK] Очищены устаревшие/дублирующие записи Caesar-EDR из User PATH." -ForegroundColor Gray
                }
            }
        }

        # 3. Ярлык на Public Desktop (виден исходному пользователю даже при split-token UAC)
        $publicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
        $userDesktop = [Environment]::GetFolderPath("Desktop")
        $desktop = if (-not [string]::IsNullOrWhiteSpace($publicDesktop) -and (Test-Path -LiteralPath $publicDesktop)) { $publicDesktop } else { $userDesktop }
        $lnkPath = Join-Path $desktop "Caesar-EDR Console.lnk"
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($lnkPath)
        if (Test-Path $ProdTuiExe) {
            $sc.TargetPath = $ProdTuiExe
            $sc.Arguments = ""
            $sc.WorkingDirectory = (Split-Path -Parent $ProdTuiExe)
        } else {
            $fallbackTui = Resolve-TuiExe
            $sc.TargetPath = $fallbackTui
            $sc.Arguments = ""
            $sc.WorkingDirectory = (Split-Path -Parent $fallbackTui)
        }
        $sc.Description = "Caesar-EDR Guardian TUI Console"
        $sc.Save()

        # Устанавливаем бит RunAsAdministrator (байт 0x15 |= 0x20) в .lnk файле.
        $bytes = [System.IO.File]::ReadAllBytes($lnkPath)
        $bytes[0x15] = $bytes[0x15] -bor 0x20
        [System.IO.File]::WriteAllBytes($lnkPath, $bytes)
        Write-Host "[OK] Создан ярлык с правами Администратора: $lnkPath -> $($sc.TargetPath)" -ForegroundColor Green

        # Убираем старый дубликат на личном Рабочем столе, если ярлык перенесён в Public Desktop
        if (-not [string]::IsNullOrWhiteSpace($userDesktop) -and ($desktop -ine $userDesktop)) {
            $dupLnk = Join-Path $userDesktop "Caesar-EDR Console.lnk"
            if (Test-Path -LiteralPath $dupLnk) {
                Remove-Item -LiteralPath $dupLnk -Force -ErrorAction SilentlyContinue
            }
        }
    }
    default {
        Write-Host "Использование: caesar [команда]" -ForegroundColor Cyan
        Write-Host "  caesar              — поднять службы (если остановлены) и открыть TUI-пульт"
        Write-Host "  caesar psy          — открыть TUI-пульт в режиме --cyberpsychosis"
        Write-Host "  caesar status       — статус 24/7 службы"
        Write-Host "  caesar metrics      — метрики событий, кэша, SQLite, LLM"
        Write-Host "  caesar watch        — live-поток событий прямо в консоли"
        Write-Host "  caesar stop         — остановить службы (Watchdog -> Sensor)"
        Write-Host "  caesar install-cli  — прописать защищённый CLI в PATH и создать ярлык на Рабочем столе"
        if ($IsRepoContext) {
            Write-Host "  caesar install      — первичная установка на чистую машину (AUDIT)"
            Write-Host "  caesar uninstall    — удаление служб и ярлыка"
            Write-Host "  caesar deploy       — пересобрать и развернуть службы (AUDIT)"
            Write-Host "  caesar dev          — переключиться в консольный dev-режим ($RepoDir)"
            Write-Host "  caesar test         — запустить xUnit-автотесты CaesarSensor.Tests"
            Write-Host "  caesar vm           — собрать self-contained пакет для виртуалки"
        }
    }
}
