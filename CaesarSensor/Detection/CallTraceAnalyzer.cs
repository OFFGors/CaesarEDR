using System;
using System.IO;

namespace CaesarSensor.Detection
{
    internal enum CallTraceKind
    {
        FullyBacked = 0,
        ManagedOrDeepJitBackedApi = 1,
        DirectUnbackedCallerOrSyscall = 2
    }

    /// <summary>
    /// Топологический анализатор Sysmon EventID 10 CallTrace.
    /// Отличает реальный шеллкод / прямой unbacked syscall (UNKNOWN в вершине стека или сразу за системными Win32/OS-обёртками)
    /// от легитимного управляемого JIT-кода (.NET / PowerShell / V8 / JVM), где непосредственный вызов Win32 API
    /// выполнен из файлово-подкреплённого модуля на диске (например, C:\Windows\assembly\NativeImages_...\System.ni.dll),
    /// а UNKNOWN(...) находится глубже на дне стека.
    /// </summary>
    internal static class CallTraceAnalyzer
    {
        // Системные thunk/обёртки в System32/SysWOW64, через которые шеллкод может вызывать OpenProcess / MiniDumpWriteDump.
        private static readonly string[] OsSyscallAndApiWrapperModules =
        {
            "ntdll.dll",
            "kernelbase.dll",
            "kernel32.dll",
            "wow64.dll",
            "wow64cpu.dll",
            "wow64win.dll",
            "wow64base.dll",
            "win32u.dll",
            "advapi32.dll",
            "sechost.dll",
            "dbghelp.dll",
            "dbgcore.dll",
            "psapi.dll",
            "rpcrt4.dll",
            "combase.dll",
            "sspicli.dll"
        };

        private static readonly string[] OsBrokerLaunchMarkers =
        {
            "appinfo.dll",
            "shell32.dll",
            "windows.storage.dll",
            "rpcss.dll",
            "ubpm.dll",
            "pcasvc.dll",
            "apphelp.dll",
            "twinui.pcshell.dll"
        };

        public static CallTraceKind Classify(string? callTrace)
        {
            if (string.IsNullOrWhiteSpace(callTrace) ||
                !callTrace.Contains("UNKNOWN(", StringComparison.OrdinalIgnoreCase))
            {
                return CallTraceKind.FullyBacked;
            }

            string[] rawFrames = callTrace.Split('|', StringSplitOptions.RemoveEmptyEntries);
            if (rawFrames.Length == 0)
                return CallTraceKind.FullyBacked;

            bool sawFirstFrame = false;
            for (int i = 0; i < rawFrames.Length; i++)
            {
                string frame = rawFrames[i].Trim();
                if (frame.Length == 0)
                    continue;

                bool isUnknown = frame.StartsWith("UNKNOWN(", StringComparison.OrdinalIgnoreCase);

                if (!sawFirstFrame)
                {
                    sawFirstFrame = true;
                    // Прямой вызов из неподкреплённой памяти (frame[0] == UNKNOWN) — всегда прямое unbacked исполнение.
                    if (isUnknown)
                        return CallTraceKind.DirectUnbackedCallerOrSyscall;
                }

                // Первый не-системный кадр сразу после OS-thunk/Win32-обёрток (ntdll/KERNELBASE/kernel32/dbghelp/advapi32)
                // оказался UNKNOWN(...): это прямое выполнение шеллкода/reflective loader,
                // даже если глубже по стеку находится clr.dll/coreclr.dll (execute-assembly / CLR-hosted shellcode).
                if (isUnknown)
                    return CallTraceKind.DirectUnbackedCallerOrSyscall;

                string modulePath = ExtractModulePath(frame);
                string moduleName = ExtractModuleFileName(modulePath);

                // Пропускаем только верифицированные системные обёртки из Windows\System32 или Windows\SysWOW64.
                if (IsVerifiedSystem32OrSysWow64Path(modulePath) && IsOsSyscallOrApiWrapper(moduleName))
                    continue;

                // Непосредственный вызывающий модуль после системных обёрток — реальный файл на диске
                // (например System.ni.dll, основной .exe или локальная DLL), а UNKNOWN(...) находится глубже на дне стека.
                return CallTraceKind.ManagedOrDeepJitBackedApi;
            }

            return CallTraceKind.FullyBacked;
        }

        public static bool HasDirectUnbackedCaller(string? callTrace) =>
            Classify(callTrace) == CallTraceKind.DirectUnbackedCallerOrSyscall;

        public static bool HasOsBrokerLaunchFrame(string? callTrace)
        {
            if (string.IsNullOrWhiteSpace(callTrace))
                return false;

            string[] rawFrames = callTrace.Split('|', StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in rawFrames)
            {
                string frame = raw.Trim();
                if (frame.Length == 0 || frame.StartsWith("UNKNOWN(", StringComparison.OrdinalIgnoreCase))
                    continue;

                string modulePath = ExtractModulePath(frame);
                if (!IsVerifiedSystem32OrSysWow64Path(modulePath))
                    continue;

                string moduleName = ExtractModuleFileName(modulePath);
                foreach (string marker in OsBrokerLaunchMarkers)
                {
                    if (string.Equals(moduleName, marker, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            return false;
        }

        private static string ExtractModulePath(string frame)
        {
            int plusIdx = frame.IndexOf('+');
            return (plusIdx > 0 ? frame[..plusIdx] : frame).Trim();
        }

        private static string ExtractModuleFileName(string modulePath)
        {
            try
            {
                return Path.GetFileName(modulePath).ToLowerInvariant();
            }
            catch
            {
                return modulePath.ToLowerInvariant();
            }
        }

        private static bool IsVerifiedSystem32OrSysWow64Path(string modulePath)
        {
            if (string.IsNullOrWhiteSpace(modulePath))
                return false;

            return (!string.IsNullOrEmpty(DetectionCatalog.System32Dir) &&
                    modulePath.StartsWith(DetectionCatalog.System32Dir, StringComparison.OrdinalIgnoreCase)) ||
                   (!string.IsNullOrEmpty(DetectionCatalog.SysWow64Dir) &&
                    modulePath.StartsWith(DetectionCatalog.SysWow64Dir, StringComparison.OrdinalIgnoreCase));
        }

        private static bool IsOsSyscallOrApiWrapper(string moduleName)
        {
            foreach (string thunk in OsSyscallAndApiWrapperModules)
            {
                if (string.Equals(moduleName, thunk, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
    }
}
