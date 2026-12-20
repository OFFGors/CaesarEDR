using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;

namespace CaesarWatchdog
{
    internal sealed class WatchdogWorker : BackgroundService
    {
        public const string TargetServiceName = "CaesarEDR";
        public const string ControlPipeName = "CaesarEdrControl";
        public const string EventLogSource = "CaesarEDR";

        private readonly string _logsDir;
        private readonly bool _isServiceMode;
        private readonly object _logLock = new();
        private string _lastCleanupDateStamp = "";
        private bool _sysmonWasRunning;
        private int _sysmonTickCounter;
        private bool _eventLogReady;

        public WatchdogWorker(string logsDir, bool isServiceMode)
        {
            _logsDir = logsDir;
            _isServiceMode = isServiceMode;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            Directory.CreateDirectory(_logsDir);
            _eventLogReady = TryEnsureEventSource();

            if (WatchdogDacl.TryHardenProcessDacl(_isServiceMode, out string daclErr))
            {
                Log("INFO", $"[WATCHDOG] DACL процесса защищён ({(_isServiceMode ? "SYSTEM=Full, Admins=QueryOnly" : "SYSTEM+Admins")}).");
            }
            else if (!string.IsNullOrWhiteSpace(daclErr))
            {
                Log("WARN", $"[WATCHDOG] Не удалось ужесточить DACL: {daclErr}");
            }

            Log("INFO", $"[WATCHDOG] Служба CaesarWatchdog запущена (PID={Environment.ProcessId}). Контроль службы '{TargetServiceName}' (интервал 1с).");
            WriteEventLog($"CaesarWatchdog запущен (PID={Environment.ProcessId}). Мониторинг {TargetServiceName} активен.", EventLogEntryType.Information, 2001);

            _sysmonWasRunning = IsAnySysmonRunning(out _);

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            try
            {
                while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
                {
                    await CheckPrimaryServiceAsync(stoppingToken).ConfigureAwait(false);

                    if (++_sysmonTickCounter >= 10)
                    {
                        _sysmonTickCounter = 0;
                        await CheckSysmonServiceAsync(stoppingToken).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальная остановка CaesarWatchdog через SCM.
            }
            finally
            {
                Log("INFO", "[WATCHDOG] CaesarWatchdog остановлен корректно.");
                WriteEventLog("CaesarWatchdog остановлен корректно.", EventLogEntryType.Information, 2002);
            }
        }

        private async Task CheckPrimaryServiceAsync(CancellationToken ct)
        {
            try
            {
                using var sc = new ServiceController(TargetServiceName);
                ServiceControllerStatus status;
                try
                {
                    status = sc.Status;
                }
                catch (InvalidOperationException)
                {
                    // Служба CaesarEDR не установлена.
                    return;
                }

                if (status == ServiceControllerStatus.Running || status == ServiceControllerStatus.StartPending)
                    return;

                if (status == ServiceControllerStatus.StopPending)
                {
                    // Даём 1.5 секунды на завершение остановки, после чего проверим снова.
                    await Task.Delay(1500, ct).ConfigureAwait(false);
                    sc.Refresh();
                    if (sc.Status != ServiceControllerStatus.Stopped)
                        return;
                }

                // Незапланированная остановка/убийство службы CaesarEDR!
                var sw = Stopwatch.StartNew();
                Log("CRIT", $"[WATCHDOG][TAMPER] Обнаружена неожиданная остановка службы '{TargetServiceName}' (Status={sc.Status}). Выполняю немедленное восстановление!");
                WriteEventLog(
                    $"CRITICAL TAMPER: Служба {TargetServiceName} остановилась неожиданно (Status={sc.Status}). CaesarWatchdog запускает восстановление.",
                    EventLogEntryType.Error,
                    4900);

                try
                {
                    sc.Start();
                }
                catch (InvalidOperationException startEx)
                {
                    // Возможно, SCM Recovery уже запустил службу параллельно — проверяем статус.
                    Log("WARN", $"[WATCHDOG] ServiceController.Start: {startEx.Message}");
                }

                bool recovered = false;
                while (sw.Elapsed < TimeSpan.FromSeconds(10) && !ct.IsCancellationRequested)
                {
                    await Task.Delay(250, ct).ConfigureAwait(false);
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.Running)
                    {
                        recovered = true;
                        break;
                    }
                }

                sw.Stop();
                if (recovered)
                {
                    string desc = $"Служба {TargetServiceName} была неожиданно остановлена/убита и автоматически восстановлена CaesarWatchdog за {sw.ElapsedMilliseconds} мс.";
                    Log("CRIT", $"[WATCHDOG][RECOVERED] {desc}");
                    WriteEventLog(desc, EventLogEntryType.Warning, 4901);
                    await ReportTamperToSensorAsync("WatchdogServiceRecovery", desc, ct).ConfigureAwait(false);
                }
                else
                {
                    string desc = $"КРИТИЧНО: не удалось восстановить службу {TargetServiceName} за {sw.ElapsedMilliseconds} мс (текущий статус: {sc.Status}).";
                    Log("CRIT", $"[WATCHDOG][FAIL] {desc}");
                    WriteEventLog(desc, EventLogEntryType.Error, 4902);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log("ERROR", $"[WATCHDOG] Ошибка проверки {TargetServiceName}: {ex.Message}");
            }
        }

        private async Task CheckSysmonServiceAsync(CancellationToken ct)
        {
            bool running = IsAnySysmonRunning(out string? stoppedName);
            if (!running && _sysmonWasRunning && !string.IsNullOrWhiteSpace(stoppedName))
            {
                string desc = $"Служба телеметрии {stoppedName} была остановлена! Возможна попытка ослепления EDR (Defense Evasion).";
                Log("CRIT", $"[WATCHDOG][TAMPER] {desc}");
                WriteEventLog(desc, EventLogEntryType.Error, 4910);

                try
                {
                    using var sc = new ServiceController(stoppedName);
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        sc.Start();
                        Log("INFO", $"[WATCHDOG] Инициирован перезапуск {stoppedName}.");
                    }
                }
                catch (Exception ex)
                {
                    Log("ERROR", $"[WATCHDOG] Не удалось перезапустить {stoppedName}: {ex.Message}");
                }

                await ReportTamperToSensorAsync("WatchdogSysmonStopped", desc, ct).ConfigureAwait(false);
            }

            _sysmonWasRunning = running;
        }

        private static bool IsAnySysmonRunning(out string? stoppedServiceName)
        {
            stoppedServiceName = null;
            foreach (string name in new[] { "Sysmon64", "Sysmon" })
            {
                try
                {
                    using var sc = new ServiceController(name);
                    if (sc.Status == ServiceControllerStatus.Running)
                        return true;
                    stoppedServiceName = name;
                }
                catch (InvalidOperationException)
                {
                }
            }

            // Fallback: обнаружение переименованной/кастомной службы Sysmon (например, установленной с ключом -d)
            if (stoppedServiceName == null)
            {
                string? customName = TryFindCustomSysmonServiceName();
                if (!string.IsNullOrWhiteSpace(customName))
                {
                    try
                    {
                        using var sc = new ServiceController(customName);
                        if (sc.Status == ServiceControllerStatus.Running)
                            return true;
                        stoppedServiceName = customName;
                    }
                    catch (InvalidOperationException)
                    {
                    }
                }
            }

            return false;
        }

        private static string? TryFindCustomSysmonServiceName()
        {
            try
            {
                using RegistryKey? servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
                if (servicesKey == null)
                    return null;

                foreach (string subName in servicesKey.GetSubKeyNames())
                {
                    if (string.Equals(subName, "Sysmon64", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "Sysmon", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try
                    {
                        using RegistryKey? sub = servicesKey.OpenSubKey(subName);
                        string? imgPath = sub?.GetValue("ImagePath") as string;
                        if (!string.IsNullOrWhiteSpace(imgPath) &&
                            imgPath.Contains("sysmon", StringComparison.OrdinalIgnoreCase) &&
                            imgPath.Contains(".exe", StringComparison.OrdinalIgnoreCase))
                        {
                            return subName;
                        }
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }

            return null;
        }

        private async Task ReportTamperToSensorAsync(string kind, string description, CancellationToken ct)
        {
            // Даём перезапущенному сенсору до 6 секунд на поднятие ControlPipeServer.
            for (int attempt = 0; attempt < 12 && !ct.IsCancellationRequested; attempt++)
            {
                try
                {
                    using var pipe = new NamedPipeClientStream(".", ControlPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    await pipe.ConnectAsync(1000, ct).ConfigureAwait(false);
                    EnsureTrustedPipeServer(pipe);

                    using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
                    using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);

                    string payload = JsonSerializer.Serialize(new
                    {
                        id = $"wd-{DateTime.UtcNow:HHmmssfff}",
                        method = "tamper.report",
                        @params = new { kind, description }
                    });
                    await writer.WriteLineAsync(payload.AsMemory(), ct).ConfigureAwait(false);
                    _ = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                    Log("INFO", $"[WATCHDOG] Tamper-алерт '{kind}' доставлен в CaesarEDR через Control IPC.");
                    return;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    await Task.Delay(500, ct).ConfigureAwait(false);
                }
            }

            Log("WARN", $"[WATCHDOG] Не удалось доставить tamper-алерт '{kind}' в CaesarEDR по IPC (канал ещё не готов).");
        }

        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint TokenQuery = 0x0008;

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr processHandle, uint flags, StringBuilder exeName, ref int size);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private static bool TryInspectPipeServer(uint pid, out string? imagePath, out bool isPrivileged)
        {
            imagePath = null;
            isPrivileged = false;

            IntPtr hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero)
                return false;

            IntPtr hToken = IntPtr.Zero;
            try
            {
                var sb = new StringBuilder(1024);
                int len = sb.Capacity;
                if (QueryFullProcessImageName(hProc, 0, sb, ref len))
                    imagePath = sb.ToString(0, len);

                if (OpenProcessToken(hProc, TokenQuery, out hToken) && hToken != IntPtr.Zero)
                {
                    using var identity = new WindowsIdentity(hToken);
                    var principal = new WindowsPrincipal(identity);
                    bool isSystem = identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
                    bool isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
                    isPrivileged = isSystem || isAdmin;
                }

                return !string.IsNullOrWhiteSpace(imagePath);
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                    CloseHandle(hToken);
                CloseHandle(hProc);
            }
        }

        private void EnsureTrustedPipeServer(NamedPipeClientStream pipe)
        {
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid) || serverPid <= 4)
                throw new UnauthorizedAccessException("Cannot verify Named Pipe server PID.");

            if (!TryInspectPipeServer(serverPid, out string? path, out bool isPrivileged) ||
                string.IsNullOrWhiteSpace(path) ||
                !isPrivileged)
            {
                throw new UnauthorizedAccessException($"Untrusted or unprivileged Named Pipe server (PID {serverPid}).");
            }

            string normalizedActual = Path.GetFullPath(path);
            string expectedPath = Path.GetFullPath(Path.Combine(_logsDir, "..", "bin", "Sensor", "CaesarSensor.exe"));
            if (_isServiceMode)
            {
                if (!string.Equals(normalizedActual, expectedPath, StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException($"Named Pipe server path mismatch in service mode (PID {serverPid}: {normalizedActual}).");
            }
            else if (!string.Equals(normalizedActual, expectedPath, StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(Path.GetFileName(normalizedActual), "CaesarSensor.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException($"Untrusted Named Pipe server (PID {serverPid}).");
            }
        }

        private void Log(string level, string message)
        {
            string line = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss.fff}Z [{level}] {message}";
            lock (_logLock)
            {
                try
                {
                    Directory.CreateDirectory(_logsDir);
                    string dateStamp = DateTime.UtcNow.ToString("yyyyMMdd");
                    string path = Path.Combine(_logsDir, $"watchdog-{dateStamp}.log");
                    File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);

                    if (!string.Equals(_lastCleanupDateStamp, dateStamp, StringComparison.Ordinal))
                    {
                        _lastCleanupDateStamp = dateStamp;
                        CleanupOldWatchdogLogsLocked();
                    }
                }
                catch
                {
                }
            }

            if (!_isServiceMode)
            {
                Console.WriteLine(line);
            }
        }

        private void CleanupOldWatchdogLogsLocked()
        {
            try
            {
                DateTime cutoff = DateTime.UtcNow.AddDays(-14);
                foreach (string file in Directory.EnumerateFiles(_logsDir, "watchdog-*.log"))
                {
                    if (File.GetLastWriteTimeUtc(file) < cutoff)
                        File.Delete(file);
                }
            }
            catch
            {
            }
        }

        private static bool TryEnsureEventSource()
        {
            try
            {
                if (!EventLog.SourceExists(EventLogSource))
                    EventLog.CreateEventSource(EventLogSource, "Application");
                return true;
            }
            catch
            {
                return false;
            }
        }

        private void WriteEventLog(string message, EventLogEntryType type, int eventId)
        {
            if (!_eventLogReady)
                return;
            try
            {
                EventLog.WriteEntry(EventLogSource, message, type, eventId);
            }
            catch
            {
            }
        }
    }
}
