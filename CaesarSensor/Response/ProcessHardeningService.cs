using System;
using System.Security.Principal;
using CaesarSensor.Detection;
using Microsoft.Win32;

namespace CaesarSensor.Response
{
    /// <summary>
    /// Нативная настройка политик Windows Exploit Protection (DisallowChildProcessCreation)
    /// напрямую через HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<app>\MitigationOptions
    /// без запуска powershell.exe / reg.exe.
    /// </summary>
    internal static class ProcessHardeningService
    {
        private const string IfeoRootPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        private const string MitigationOptionsValueName = "MitigationOptions";
        private const int MitigationOptionsByteLength = 24;
        private const int ChildProcessPolicyByteIndex = 12;
        private const byte ChildProcessMask = 0xF0;
        private const byte ChildProcessAlwaysOn = 0x10;
        private const byte ChildProcessAlwaysOff = 0x20;

        public static int RunProcessMitigationHardeningCli(bool enable)
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                var principal = new WindowsPrincipal(identity);
                if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    Console.Error.WriteLine("[HARDEN-ERR] Для изменения нативных политик IFEO MitigationOptions требуются права администратора.");
                    return 1;
                }
            }

            string expectedState = enable ? "ON" : "OFF";
            bool allSucceeded = true;

            foreach (string app in DetectionCatalog.HardenedMessengerApps)
            {
                if (!DetectionCatalog.HardenedAppNameRegex.IsMatch(app))
                {
                    Console.Error.WriteLine($"[HARDEN-ERR] Недопустимое имя приложения: {app}");
                    allSucceeded = false;
                    continue;
                }

                try
                {
                    string subKeyPath = $@"{IfeoRootPath}\{app}";
                    using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                    using RegistryKey? appKey = baseKey.CreateSubKey(subKeyPath, writable: true);
                    if (appKey == null)
                    {
                        Console.Error.WriteLine($"[HARDEN-ERR] Не удалось открыть/создать IFEO ключ для {app}.");
                        allSucceeded = false;
                        continue;
                    }

                    byte[] options = new byte[MitigationOptionsByteLength];
                    object? existingObj = appKey.GetValue(MitigationOptionsValueName);
                    if (existingObj is byte[] existingBytes)
                    {
                        Array.Copy(existingBytes, options, Math.Min(existingBytes.Length, options.Length));
                    }

                    options[ChildProcessPolicyByteIndex] = (byte)((options[ChildProcessPolicyByteIndex] & ~ChildProcessMask) |
                                                                  (enable ? ChildProcessAlwaysOn : ChildProcessAlwaysOff));

                    appKey.SetValue(MitigationOptionsValueName, options, RegistryValueKind.Binary);

                    // Читаем обратно для верификации записи.
                    object? readBack = appKey.GetValue(MitigationOptionsValueName);
                    bool verified = readBack is byte[] rb &&
                                    rb.Length > ChildProcessPolicyByteIndex &&
                                    (rb[ChildProcessPolicyByteIndex] & ChildProcessMask) == (enable ? ChildProcessAlwaysOn : ChildProcessAlwaysOff);

                    if (!verified)
                    {
                        Console.Error.WriteLine($"[HARDEN-ERR] Верификация IFEO MitigationOptions не пройдена для {app}.");
                        allSucceeded = false;
                        continue;
                    }

                    Console.WriteLine(
                        $"[HARDEN-OK] {app}: IFEO DisallowChildProcessCreation = {expectedState} (нативная политика {(enable ? "включена" : "отключена")})");
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[HARDEN-ERR] Исключение при настройке IFEO для {app}: {ex.Message}");
                    allSucceeded = false;
                }
            }

            return allSucceeded ? 0 : 1;
        }
    }
}
