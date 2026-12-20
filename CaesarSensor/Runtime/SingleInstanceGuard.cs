using System;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Глобальный межсессионный Mutex (Session 0 Service + Admin Dev Console),
    /// предотвращающий одновременный запуск двух экземпляров CaesarSensor и гонки за Sysmon/ETW/SQLite/Pipe.
    /// </summary>
    internal sealed class SingleInstanceGuard : IDisposable
    {
        public const string GlobalMutexName = @"Global\CaesarEdrSensorSingleton";

        private Mutex? _mutex;
        private bool _hasHandle;
        private int _disposed;

        private SingleInstanceGuard(Mutex mutex, bool hasHandle)
        {
            _mutex = mutex;
            _hasHandle = hasHandle;
        }

        public static bool TryAcquire(out SingleInstanceGuard? guard, out string error)
        {
            guard = null;
            error = "";

            Mutex? mutex = null;
            try
            {
                var security = new MutexSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new MutexAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    MutexRights.FullControl,
                    AccessControlType.Allow));
                security.AddAccessRule(new MutexAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    MutexRights.FullControl,
                    AccessControlType.Allow));

                mutex = MutexAcl.Create(initiallyOwned: false, name: GlobalMutexName, createdNew: out _, mutexSecurity: security);

                bool acquired;
                try
                {
                    acquired = mutex.WaitOne(TimeSpan.Zero, exitContext: false);
                }
                catch (AbandonedMutexException)
                {
                    // Предыдущий процесс был убит аварийно — владение безопасно переходит к нам.
                    acquired = true;
                }

                if (!acquired)
                {
                    mutex.Dispose();
                    error = "Другой экземпляр CaesarSensor уже запущен (Global\\CaesarEdrSensorSingleton занят).";
                    return false;
                }

                guard = new SingleInstanceGuard(mutex, hasHandle: true);
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                mutex?.Dispose();
                error = "Другой экземпляр CaesarSensor уже запущен с повышенными привилегиями (SYSTEM/Admin).";
                return false;
            }
            catch (Exception ex)
            {
                mutex?.Dispose();
                error = $"Не удалось захватить глобальный Mutex: {ex.Message}";
                return false;
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            Mutex? m = _mutex;
            _mutex = null;
            if (m != null)
            {
                if (_hasHandle)
                {
                    try { m.ReleaseMutex(); } catch { }
                    _hasHandle = false;
                }
                m.Dispose();
            }
        }
    }
}
