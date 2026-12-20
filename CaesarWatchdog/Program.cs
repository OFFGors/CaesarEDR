using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace CaesarWatchdog
{
    internal static class Program
    {
        private const string DefaultProdBaseDir = @"C:\ProgramData\CaesarEDR";
        private const string GlobalMutexName = @"Global\CaesarEdrWatchdogSingleton";

        static void Main(string[] args)
        {
            bool isService = WindowsServiceHelpers.IsWindowsService() ||
                             args.Any(a => string.Equals(a, "--service", StringComparison.OrdinalIgnoreCase));

            string baseDir = ResolveBaseDir(args);
            string logsDir = Path.Combine(baseDir, "Logs");

            using Mutex? guard = TryAcquireGlobalMutex();
            if (guard == null)
            {
                if (!isService)
                    Console.Error.WriteLine("[WATCHDOG-ERR] Другой экземпляр CaesarWatchdog уже запущен.");
                Environment.ExitCode = 1;
                return;
            }

            try
            {
                IHost host = Host.CreateDefaultBuilder(args)
                    .UseWindowsService(o => o.ServiceName = "CaesarWatchdog")
                    .ConfigureServices(services =>
                    {
                        services.AddHostedService(_ => new WatchdogWorker(logsDir, isService));
                    })
                    .Build();

                host.Run();
            }
            finally
            {
                try { guard.ReleaseMutex(); } catch { }
            }
        }

        private static string ResolveBaseDir(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--base-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    return Path.GetFullPath(args[i + 1].Trim());
                if (args[i].StartsWith("--base-dir=", StringComparison.OrdinalIgnoreCase))
                    return Path.GetFullPath(args[i]["--base-dir=".Length..].Trim());
            }
            return DefaultProdBaseDir;
        }

        private static Mutex? TryAcquireGlobalMutex()
        {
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

                mutex = MutexAcl.Create(false, GlobalMutexName, out _, security);
                bool acquired;
                try
                {
                    acquired = mutex.WaitOne(TimeSpan.Zero, false);
                }
                catch (AbandonedMutexException)
                {
                    acquired = true;
                }

                if (!acquired)
                {
                    mutex.Dispose();
                    return null;
                }
                return mutex;
            }
            catch
            {
                mutex?.Dispose();
                return null;
            }
        }
    }
}
