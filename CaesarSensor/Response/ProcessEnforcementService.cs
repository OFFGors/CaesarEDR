using System;
using System.IO;
using System.Runtime.InteropServices;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;

namespace CaesarSensor.Response
{
    /// <summary>
    /// Сервис активного воздействия на процессы (заморозка, разморозка и безопасное завершение с анти-BSOD и PID-reuse проверками).
    /// </summary>
    internal sealed class ProcessEnforcementService
    {
        private readonly bool _enforceMode;
        private readonly int _selfPid;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;

        public ProcessEnforcementService(
            bool enforceMode,
            int selfPid,
            Func<bool> isShuttingDown,
            ISensorOutput output)
        {
            _enforceMode = enforceMode;
            _selfPid = selfPid;
            _isShuttingDown = isShuttingDown;
            _output = output;
        }

        public bool CanSafelyTerminateOrSuspendTarget(IntPtr hProcess, string actualImagePath, out string blockReason)
        {
            blockReason = "";

            if (NativeProcessApi.IsProcessCritical(hProcess, out bool isCritical))
            {
                if (isCritical)
                {
                    blockReason = "WinAPI IsProcessCritical=true (защита от BSOD CRITICAL_PROCESS_DIED).";
                    return false;
                }
            }
            else if (PathAndNetworkClassifier.IsSystemWindowsDirectory(actualImagePath, _output.LogError))
            {
                blockReason = "Не удалось подтвердить IsProcessCritical для системного процесса.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(actualImagePath))
            {
                blockReason = "Пустой путь к образу процесса.";
                return false;
            }

            if (PathAndNetworkClassifier.IsLegitimateSysmonPath(actualImagePath, _output.LogError))
            {
                blockReason = $"Защищённый компонент телеметрии ({Path.GetFileName(actualImagePath)}).";
                return false;
            }

            string procName = Path.GetFileName(actualImagePath).ToLowerInvariant();
            if (DetectionCatalog.NeverTerminateNames.Contains(procName))
            {
                blockReason = $"Критически важный системный процесс ({procName}).";
                return false;
            }

            if (PathAndNetworkClassifier.IsSystemWindowsDirectory(actualImagePath, _output.LogError))
            {
                if (DetectionCatalog.ProtectedSystemNames.Contains(procName) ||
                    DetectionCatalog.NeverTerminateNames.Contains(procName))
                {
                    blockReason = $"Критически важный процесс Windows ({procName}).";
                    return false;
                }

                bool isAbusableSystemUtility =
                    DetectionCatalog.ScriptEngines.Contains(procName) ||
                    DetectionCatalog.SystemAdminLolbins.Contains(procName) ||
                    string.Equals(procName, "netsh.exe", StringComparison.OrdinalIgnoreCase) ||
                    DetectionCatalog.DestructiveUtilityNames.Contains(procName) ||
                    DetectionCatalog.InjectionTargetNames.Contains(procName) ||
                    DetectionCatalog.InjectionLolbinNames.Contains(procName);

                if (!isAbusableSystemUtility)
                {
                    blockReason = $"Защищённый системный процесс из каталога Windows ({procName}).";
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Рекурсивное завершение дерева процессов (сначала дочерние процессы снизу вверх, затем корень)
        /// с анти-BSOD и PID-reuse проверками на каждом узле.
        /// </summary>
        public bool KillProcessTreeSafe(
            int rootPid,
            DateTime expectedStartTimeUtc,
            string expectedImagePath,
            bool fileMissingOnDisk,
            string successMessage)
        {
            if (!_enforceMode || rootPid <= 4 || rootPid == _selfPid) return false;

            var descendants = NativeProcessApi.GetDescendantProcessesBottomUp(rootPid, expectedStartTimeUtc, _output.LogError);
            int killedChildren = 0;
            foreach (var (childPid, childStartUtc, childImage) in descendants)
            {
                if (childPid == _selfPid)
                    continue;

                if (KillProcessSafe(
                        childPid,
                        childStartUtc,
                        childImage,
                        fileMissingOnDisk: false,
                        $"Дочерний процесс {Path.GetFileName(childImage)} (PID {childPid}) ликвидирован в рамках containment дерева PID {rootPid}."))
                {
                    killedChildren++;
                }
            }

            bool rootKilled = KillProcessSafe(rootPid, expectedStartTimeUtc, expectedImagePath, fileMissingOnDisk, successMessage);
            if (killedChildren > 0 && rootKilled)
            {
                _output.WriteLine($"  [CONTAINMENT] Ликвидировано дочерних процессов в дереве PID {rootPid}: {killedChildren}.");
            }
            return rootKilled;
        }

        public int SuspendOrResumeDescendants(int rootPid, DateTime rootStartUtc, bool suspend)
        {
            if (rootPid <= 4 || rootPid == _selfPid) return 0;
            if (suspend && (!_enforceMode || _isShuttingDown())) return 0;

            var descendants = NativeProcessApi.GetDescendantProcessesBottomUp(rootPid, rootStartUtc, _output.LogError);
            int affected = 0;
            foreach (var (childPid, childStartUtc, childImage) in descendants)
            {
                if (childPid == _selfPid)
                    continue;

                if (SetProcessSuspendState(childPid, suspend, childStartUtc, childImage, fileMissingOnDisk: false))
                    affected++;
            }
            return affected;
        }

        public bool KillProcessSafe(
            int pid,
            DateTime expectedStartTimeUtc,
            string expectedImagePath,
            bool fileMissingOnDisk,
            string successMessage)
        {
            if (!_enforceMode || pid <= 4 || pid == _selfPid) return false;

            IntPtr hProcess = NativeProcessApi.OpenProcess(
                NativeProcessApi.PROCESS_QUERY_LIMITED_INFORMATION | NativeProcessApi.PROCESS_TERMINATE | NativeProcessApi.SYNCHRONIZE,
                false,
                pid);
            bool canWait = hProcess != IntPtr.Zero;
            if (hProcess == IntPtr.Zero)
            {
                int firstErr = Marshal.GetLastWin32Error();
                if (firstErr == NativeProcessApi.ERROR_INVALID_PARAMETER)
                {
                    _output.WriteLine($"  [INFO] Процесс PID {pid} уже завершился до ликвидации.");
                    return true;
                }

                hProcess = NativeProcessApi.OpenProcess(
                    NativeProcessApi.PROCESS_QUERY_LIMITED_INFORMATION | NativeProcessApi.PROCESS_TERMINATE,
                    false,
                    pid);
                if (hProcess == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == NativeProcessApi.ERROR_INVALID_PARAMETER)
                    {
                        _output.WriteLine($"  [INFO] Процесс PID {pid} уже завершился до ликвидации.");
                        return true;
                    }

                    _output.WriteErrorLine($"[SENSOR-WARN] KillProcessSafe (PID {pid}): OpenProcess failed (Win32={err}).");
                    return false;
                }
            }

            try
            {
                if (!NativeProcessApi.TryVerifyHandleIdentity(
                        hProcess,
                        expectedStartTimeUtc,
                        expectedImagePath,
                        fileMissingOnDisk,
                        path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                        out _,
                        out string actualImagePath,
                        _output.LogError))
                {
                    _output.WriteErrorLine($"[PID-REUSE-BLOCKED] Отменено убийство PID {pid}: StartTime или путь образа не совпали.");
                    return false;
                }

                if (!CanSafelyTerminateOrSuspendTarget(hProcess, actualImagePath, out string blockReason))
                {
                    _output.WriteErrorLine($"[CRITICAL-OS-GUARD] Отменена ликвидация PID {pid} ({actualImagePath}): {blockReason}");
                    return false;
                }

                if (!NativeProcessApi.TerminateProcess(hProcess, 1))
                {
                    int err = Marshal.GetLastWin32Error();
                    _output.WriteErrorLine($"[SENSOR-WARN] KillProcessSafe (PID {pid}): TerminateProcess failed (Win32={err}).");
                    return false;
                }

                if (canWait)
                    NativeProcessApi.WaitForSingleObject(hProcess, 1000);

                _output.WriteLine($"  {successMessage}");
                return true;
            }
            finally
            {
                NativeProcessApi.CloseHandle(hProcess);
            }
        }

        public bool SetProcessSuspendState(
            int pid,
            bool suspend,
            DateTime expectedStartTimeUtc,
            string expectedImagePath,
            bool fileMissingOnDisk)
        {
            if (suspend && (_isShuttingDown() || !_enforceMode)) return false;
            if (pid <= 4 || pid == _selfPid) return false;

            IntPtr hProcess = NativeProcessApi.OpenProcess(
                NativeProcessApi.PROCESS_QUERY_LIMITED_INFORMATION | NativeProcessApi.PROCESS_SUSPEND_RESUME,
                false,
                pid);
            if (hProcess == IntPtr.Zero) return false;

            try
            {
                if (!NativeProcessApi.TryVerifyHandleIdentity(
                        hProcess,
                        expectedStartTimeUtc,
                        expectedImagePath,
                        fileMissingOnDisk,
                        path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                        out _,
                        out string actualImagePath,
                        _output.LogError))
                {
                    return false;
                }

                if (suspend)
                {
                    if (!CanSafelyTerminateOrSuspendTarget(hProcess, actualImagePath, out string blockReason))
                    {
                        _output.WriteErrorLine($"[CRITICAL-OS-GUARD] Отменена заморозка PID {pid} ({actualImagePath}): {blockReason}");
                        return false;
                    }

                    if (_isShuttingDown())
                        return false;
                }

                return suspend ? NativeProcessApi.NtSuspendProcess(hProcess) == 0 : NativeProcessApi.NtResumeProcess(hProcess) == 0;
            }
            finally
            {
                NativeProcessApi.CloseHandle(hProcess);
            }
        }

        public bool TryResumeVerifiedProcess(TrackedProcess tracked)
        {
            return SetProcessSuspendState(
                tracked.Pid,
                suspend: false,
                tracked.StartTimeUtc,
                tracked.ImagePath,
                tracked.FileMissingOnDisk);
        }

        public bool TryAcquireVerifiedQuarantineHandle(
            int pid,
            DateTime expectedStartTimeUtc,
            string expectedImagePath,
            bool fileMissingOnDisk,
            out SafeProcessHandle handle,
            out string blockReason)
        {
            handle = new SafeProcessHandle();
            blockReason = "";

            if (!_enforceMode || _isShuttingDown() || pid <= 4 || pid == _selfPid)
            {
                blockReason = "Режим Audit, остановка сенсора или защищённый PID.";
                return false;
            }

            uint access = NativeProcessApi.PROCESS_QUERY_LIMITED_INFORMATION |
                          NativeProcessApi.PROCESS_SUSPEND_RESUME |
                          NativeProcessApi.PROCESS_TERMINATE |
                          NativeProcessApi.SYNCHRONIZE;

            SafeProcessHandle opened = NativeProcessApi.OpenProcessSafe(access, false, pid);
            if (opened.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                opened.Dispose();
                blockReason = $"OpenProcessSafe failed (Win32={err})";
                return false;
            }

            try
            {
                if (!NativeProcessApi.TryVerifySafeHandleIdentity(
                        opened,
                        expectedStartTimeUtc,
                        expectedImagePath,
                        fileMissingOnDisk,
                        path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                        out _,
                        out string actualImagePath,
                        _output.LogError))
                {
                    opened.Dispose();
                    blockReason = "PID-reuse check failed";
                    return false;
                }

                bool addedRef = false;
                try
                {
                    opened.DangerousAddRef(ref addedRef);
                    if (!CanSafelyTerminateOrSuspendTarget(opened.DangerousGetHandle(), actualImagePath, out blockReason))
                    {
                        opened.Dispose();
                        return false;
                    }
                }
                finally
                {
                    if (addedRef)
                        opened.DangerousRelease();
                }

                handle = opened;
                return true;
            }
            catch
            {
                opened.Dispose();
                throw;
            }
        }

        public bool SetSuspendByVerifiedHandle(SafeProcessHandle hProcess, bool suspend)
        {
            if (hProcess.IsInvalid || hProcess.IsClosed) return false;
            if (suspend && (_isShuttingDown() || !_enforceMode)) return false;

            bool addedRef = false;
            try
            {
                hProcess.DangerousAddRef(ref addedRef);
                IntPtr raw = hProcess.DangerousGetHandle();
                if (!NativeProcessApi.IsHandleProcessAlive(raw))
                    return false;

                return suspend
                    ? NativeProcessApi.NtSuspendProcess(raw) == 0
                    : NativeProcessApi.NtResumeProcess(raw) == 0;
            }
            finally
            {
                if (addedRef)
                    hProcess.DangerousRelease();
            }
        }

        public bool KillByVerifiedHandle(SafeProcessHandle hProcess, int pid, string successMessage)
        {
            if (!_enforceMode || hProcess.IsInvalid || hProcess.IsClosed) return false;

            bool addedRef = false;
            try
            {
                hProcess.DangerousAddRef(ref addedRef);
                IntPtr raw = hProcess.DangerousGetHandle();
                if (!NativeProcessApi.IsHandleProcessAlive(raw))
                    return true;

                if (!NativeProcessApi.TerminateProcess(raw, 1))
                {
                    int err = Marshal.GetLastWin32Error();
                    _output.WriteErrorLine($"[SENSOR-WARN] KillByVerifiedHandle (PID {pid}): TerminateProcess failed (Win32={err}).");
                    return false;
                }

                NativeProcessApi.WaitForSingleObject(raw, 1000);
                _output.WriteLine($"  {successMessage}");
                return true;
            }
            finally
            {
                if (addedRef)
                    hProcess.DangerousRelease();
            }
        }
    }
}
