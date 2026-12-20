using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace CaesarTui
{
    /// <summary>
    /// Нативный запуск служб CaesarEDR и CaesarWatchdog через Win32 SCM (advapi32.dll)
    /// без запуска powershell.exe и без лишних NuGet-зависимостей.
    /// </summary>
    internal static class ServiceStarter
    {
        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const uint SERVICE_START = 0x0010;
        private const uint SERVICE_STOPPED = 0x00000001;
        private const uint SERVICE_START_PENDING = 0x00000002;
        private const uint SERVICE_RUNNING = 0x00000004;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool StartServiceW(IntPtr hService, int dwNumServiceArgs, IntPtr lpServiceArgVectors);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        public static void EnsureServicesRunning(int maxWaitMs = 5000)
        {
            IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero)
                return;

            try
            {
                bool startedSensor = TryEnsureServiceStarted(scm, "CaesarEDR", maxWaitMs);
                _ = TryEnsureServiceStarted(scm, "CaesarWatchdog", Math.Min(maxWaitMs, 3000));

                // Если сенсор только что поднялся, даём короткое время на инициализацию Named Pipe.
                if (startedSensor)
                    WaitUntilPipeLikelyReady(600);
            }
            finally
            {
                CloseServiceHandle(scm);
            }
        }

        private static bool TryEnsureServiceStarted(IntPtr scm, string serviceName, int maxWaitMs)
        {
            IntPtr svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS | SERVICE_START);
            if (svc == IntPtr.Zero)
                return false;

            try
            {
                if (!QueryServiceStatus(svc, out SERVICE_STATUS status))
                    return false;

                if (status.dwCurrentState == SERVICE_RUNNING)
                    return false;

                if (status.dwCurrentState == SERVICE_STOPPED)
                {
                    if (!StartServiceW(svc, 0, IntPtr.Zero))
                        return false;
                }

                var sw = Stopwatch.StartNew();
                using var pollWait = new ManualResetEventSlim(false);
                while (sw.ElapsedMilliseconds < maxWaitMs)
                {
                    if (!QueryServiceStatus(svc, out status))
                        break;
                    if (status.dwCurrentState == SERVICE_RUNNING)
                        return true;
                    if (status.dwCurrentState != SERVICE_START_PENDING)
                        break;
                    pollWait.Wait(150);
                }

                return status.dwCurrentState == SERVICE_RUNNING;
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }

        private static void WaitUntilPipeLikelyReady(int delayMs)
        {
            using var gate = new ManualResetEventSlim(false);
            gate.Wait(delayMs);
        }
    }
}
