using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using CaesarSensor.Diagnostics;
using CaesarSensor.Storage;
using Microsoft.Win32;

namespace CaesarSensor.Response
{
    internal sealed class RemediatedRegistryBackup
    {
        public string RootHive { get; set; } = "";
        public string SubKeyPath { get; set; } = "";
        public string ValueName { get; set; } = "";
        public string ValueKind { get; set; } = "";
        public string PreviousValue { get; set; } = "";
    }

    internal sealed class RemediationRollbackManifest
    {
        public int Version { get; set; } = 1;
        public string IncidentId { get; set; } = "";
        public string ProcessImagePath { get; set; } = "";
        public string RemediatedAtUtc { get; set; } = "";
        public List<RemediatedRegistryBackup> RemovedRegistryValues { get; set; } = new();
        public List<string> QuarantinedStartupFiles { get; set; } = new();
        public string ManifestHmacSha256 { get; set; } = "";
    }

    /// <summary>
    /// Транзакционный откат артефактов персистентности (Run/RunOnce ключи реестра и файлы Startup),
    /// созданных процессом, при его ликвидации и карантине (KILL_AND_QUARANTINE).
    /// </summary>
    internal sealed class PersistenceRemediationService
    {
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

        private sealed class ProcessPersistenceLedger
        {
            public object SyncLock { get; } = new();
            public HashSet<string> RegistryTargets { get; } = new(StringComparer.OrdinalIgnoreCase);
            public HashSet<string> StartupFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
            public DateTime LastUpdatedUtc { get; set; } = DateTime.UtcNow;
        }

        private readonly string _quarantineDir;
        private readonly ISensorOutput _output;
        private readonly ConcurrentDictionary<int, ProcessPersistenceLedger> _byPid = new();
        private readonly ConcurrentDictionary<string, ProcessPersistenceLedger> _byImagePath = new(StringComparer.OrdinalIgnoreCase);

        public PersistenceRemediationService(string quarantineDir, ISensorOutput output)
        {
            _quarantineDir = quarantineDir;
            _output = output;
        }

        public void RecordRegistryPersistence(int pid, string imagePath, string fullTargetObject)
        {
            if (string.IsNullOrWhiteSpace(fullTargetObject))
                return;

            // Откатываем только безопасные автозапусковые ветки Run / RunOnce (не трогаем системные службы/драйверы).
            if (!fullTargetObject.Contains(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase))
                return;

            if (pid > 4)
            {
                var ledger = _byPid.GetOrAdd(pid, _ => new ProcessPersistenceLedger());
                lock (ledger.SyncLock)
                {
                    ledger.RegistryTargets.Add(fullTargetObject.Trim());
                    ledger.LastUpdatedUtc = DateTime.UtcNow;
                }
            }

            if (!string.IsNullOrWhiteSpace(imagePath))
            {
                var ledger = _byImagePath.GetOrAdd(imagePath, _ => new ProcessPersistenceLedger());
                lock (ledger.SyncLock)
                {
                    ledger.RegistryTargets.Add(fullTargetObject.Trim());
                    ledger.LastUpdatedUtc = DateTime.UtcNow;
                }
            }
        }

        public void RecordStartupFilePersistence(int pid, string imagePath, string startupFilePath)
        {
            if (string.IsNullOrWhiteSpace(startupFilePath))
                return;

            if (pid > 4)
            {
                var ledger = _byPid.GetOrAdd(pid, _ => new ProcessPersistenceLedger());
                lock (ledger.SyncLock)
                {
                    ledger.StartupFiles.Add(startupFilePath.Trim());
                    ledger.LastUpdatedUtc = DateTime.UtcNow;
                }
            }

            if (!string.IsNullOrWhiteSpace(imagePath))
            {
                var ledger = _byImagePath.GetOrAdd(imagePath, _ => new ProcessPersistenceLedger());
                lock (ledger.SyncLock)
                {
                    ledger.StartupFiles.Add(startupFilePath.Trim());
                    ledger.LastUpdatedUtc = DateTime.UtcNow;
                }
            }
        }

        public int RemediateForProcess(
            int pid,
            string imagePath,
            string incidentId,
            QuarantineService quarantine,
            bool enforceMode)
        {
            var regTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var startupTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (pid > 4 && _byPid.TryRemove(pid, out ProcessPersistenceLedger? pidLedger))
            {
                lock (pidLedger.SyncLock)
                {
                    foreach (string r in pidLedger.RegistryTargets) regTargets.Add(r);
                    foreach (string s in pidLedger.StartupFiles) startupTargets.Add(s);
                }
            }

            if (!string.IsNullOrWhiteSpace(imagePath) && _byImagePath.TryRemove(imagePath, out ProcessPersistenceLedger? imgLedger))
            {
                lock (imgLedger.SyncLock)
                {
                    foreach (string r in imgLedger.RegistryTargets) regTargets.Add(r);
                    foreach (string s in imgLedger.StartupFiles) startupTargets.Add(s);
                }
            }

            if (regTargets.Count == 0 && startupTargets.Count == 0)
                return 0;

            if (!enforceMode)
            {
                _output.WriteLine(
                    $"  [AUDIT:REMEDIATION] Был бы выполнен откат персистентности для {Path.GetFileName(imagePath)}: реестр={regTargets.Count}, Startup={startupTargets.Count}.",
                    ConsoleColor.DarkYellow);
                return 0;
            }

            var manifest = new RemediationRollbackManifest
            {
                IncidentId = incidentId,
                ProcessImagePath = imagePath,
                RemediatedAtUtc = DateTime.UtcNow.ToString("O")
            };

            int remediatedCount = 0;

            // 1. Транзакционно бэкапим и удаляем значения реестра Run/RunOnce.
            foreach (string fullRegPath in regTargets)
            {
                if (TryBackupAndDeleteRegistryValue(fullRegPath, out RemediatedRegistryBackup? backup) && backup != null)
                {
                    manifest.RemovedRegistryValues.Add(backup);
                    remediatedCount++;
                    _output.WriteLine($"  [REMEDIATION] Удалён ключ автозапуска: {fullRegPath}", ConsoleColor.Green);
                }
            }

            // 2. Изымаем созданные Startup-файлы в XOR-карантин.
            int startupIdx = 0;
            foreach (string startupFile in startupTargets)
            {
                if (File.Exists(startupFile) &&
                    quarantine.MoveToXorSafe(startupFile, incidentId, $"STARTUP_{++startupIdx}", expectedSha256: ""))
                {
                    manifest.QuarantinedStartupFiles.Add(startupFile);
                    remediatedCount++;
                }
            }

            if (remediatedCount > 0)
            {
                WriteSignedRollbackManifest(manifest);
            }

            return remediatedCount;
        }

        private bool TryBackupAndDeleteRegistryValue(string sysmonTargetObject, out RemediatedRegistryBackup? backup)
        {
            backup = null;
            if (!TrySplitRegistryTarget(sysmonTargetObject, out RegistryHive hive, out string hiveLabel, out string subKeyPath, out string valueName))
                return false;

            try
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
                using RegistryKey? subKey = baseKey.OpenSubKey(subKeyPath, writable: true);
                if (subKey == null)
                    return false;

                object? currentVal = subKey.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (currentVal == null)
                    return false;

                RegistryValueKind kind = subKey.GetValueKind(valueName);
                backup = new RemediatedRegistryBackup
                {
                    RootHive = hiveLabel,
                    SubKeyPath = subKeyPath,
                    ValueName = valueName,
                    ValueKind = kind.ToString(),
                    PreviousValue = currentVal.ToString() ?? ""
                };

                subKey.DeleteValue(valueName, throwOnMissingValue: false);
                return true;
            }
            catch (Exception ex)
            {
                _output.LogError($"PersistenceRemediationService.DeleteValue ({sysmonTargetObject})", ex);
                return false;
            }
        }

        internal static bool TrySplitRegistryTarget(
            string targetObject,
            out RegistryHive hive,
            out string hiveLabel,
            out string subKeyPath,
            out string valueName)
        {
            hive = RegistryHive.CurrentUser;
            hiveLabel = "";
            subKeyPath = "";
            valueName = "";

            string trimmed = targetObject.Trim().TrimEnd('\\');
            int firstSlash = trimmed.IndexOf('\\');
            if (firstSlash <= 0)
                return false;

            string root = trimmed[..firstSlash].ToUpperInvariant();
            string rest = trimmed[(firstSlash + 1)..];

            if (root is "HKCU" or "HKEY_CURRENT_USER")
            {
                hive = RegistryHive.CurrentUser;
                hiveLabel = "HKCU";
            }
            else if (root is "HKLM" or "HKEY_LOCAL_MACHINE")
            {
                hive = RegistryHive.LocalMachine;
                hiveLabel = "HKLM";
            }
            else if (root is "HKU" or "HKEY_USERS")
            {
                hive = RegistryHive.Users;
                hiveLabel = "HKU";
            }
            else
            {
                return false;
            }

            int lastSlash = rest.LastIndexOf('\\');
            if (lastSlash <= 0 || lastSlash >= rest.Length - 1)
                return false;

            subKeyPath = rest[..lastSlash];
            valueName = rest[(lastSlash + 1)..];
            return true;
        }

        private void WriteSignedRollbackManifest(RemediationRollbackManifest manifest)
        {
            try
            {
                ProtectedStorage.EnsureRestrictedDirectory(_quarantineDir);
                string canonical = $"{manifest.Version}|{manifest.IncidentId}|{manifest.ProcessImagePath}|{manifest.RemediatedAtUtc}|{manifest.RemovedRegistryValues.Count}|{manifest.QuarantinedStartupFiles.Count}";
                if (BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] hmacKey))
                {
                    manifest.ManifestHmacSha256 = ProtectedStorage.ComputeDomainHmacHex(
                        hmacKey,
                        ProtectedStorage.DomainQuarantineManifestV1,
                        Encoding.UTF8.GetBytes(canonical));
                }

                string path = Path.Combine(_quarantineDir, $"{manifest.IncidentId}_remediation.meta.json");
                File.WriteAllText(path, JsonSerializer.Serialize(manifest, JsonOptions), Encoding.UTF8);
                ProtectedStorage.ApplyRestrictedFileAcl(path);
            }
            catch (Exception ex)
            {
                _output.LogError($"PersistenceRemediationService.WriteSignedRollbackManifest ({manifest.IncidentId})", ex);
            }
        }
    }
}
