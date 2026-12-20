using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Runtime;

namespace CaesarSensor.Storage
{
    public sealed class OperatorAllowEntry
    {
        public string Sha256 { get; set; } = "";
        public string ImagePath { get; set; } = "";
        public string ProcessName { get; set; } = "";
        public string SourceIncidentId { get; set; } = "";
        public string ApprovedAtUtc { get; set; } = "";
        public string Reason { get; set; } = "";
    }

    /// <summary>
    /// HMAC-защищённый операторский allowlist (C:\CaesarLab\user_allowlist.json), привязанный к SHA-256 + ImagePath.
    /// Подавляет ТОЛЬКО базовый статический шум (PROC_UNSIGNED_USERSPACE, NET_UNSIGNED_TRUSTED_DIR, NET_UNSIGNED_USERSPACE)
    /// и НИКОГДА не отключает поведенческие детекты, память, реестр, sideloading и CRITICAL-правила.
    /// </summary>
    internal static class OperatorAllowlistManager
    {
        private const int CurrentVersion = 2;
        private const int LegacySignedVersion = 1;
        private static string AllowlistPath => SensorConfig.Current.AllowlistPath;
        private static readonly JsonSerializerOptions CanonicalJsonOptions = new() { WriteIndented = false };
        private static readonly JsonSerializerOptions FileWriteJsonOptions = new() { WriteIndented = true };

        private sealed class SignedAllowlistEnvelope
        {
            public int Version { get; set; } = CurrentVersion;
            public string HmacSha256 { get; set; } = "";
            public Dictionary<string, OperatorAllowEntry> Entries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        }

        private static readonly HashSet<string> SuppressibleStaticNoiseRules = new(StringComparer.Ordinal)
        {
            "PROC_UNSIGNED_USERSPACE",
            "NET_UNSIGNED_TRUSTED_DIR",
            "NET_UNSIGNED_USERSPACE"
        };

        private static readonly ConcurrentDictionary<string, OperatorAllowEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
        private static readonly object _fileLock = new();
        private static bool _loadedCleanly = true;
        private static bool _tamperDetected;

        static OperatorAllowlistManager()
        {
            LoadFromDisk();
        }

        public static int Count => _entries.Count;
        public static bool IsTamperDetected => _tamperDetected;

        public static bool IsSuppressibleStaticRule(string ruleId) =>
            SuppressibleStaticNoiseRules.Contains(ruleId);

        public static bool IsApprovedForStaticNoise(string? sha256, string? imagePath)
        {
            if (_tamperDetected || !_loadedCleanly)
                return false;

            if (!BaselineManager.IsValidSha256(sha256) || string.IsNullOrWhiteSpace(imagePath))
                return false;

            if (BaselineManager.IsRevoked(sha256))
                return false;

            if (!_entries.TryGetValue(sha256!, out OperatorAllowEntry? entry))
                return false;

            try
            {
                string fullPath = Path.GetFullPath(imagePath);
                return string.Equals(entry.ImagePath, fullPath, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static bool TryApproveBinary(
            string sha256,
            string imagePath,
            string sourceIncidentId,
            string reason,
            out string error)
        {
            error = "";
            if (_tamperDetected || !_loadedCleanly)
            {
                error = "user_allowlist.json находится в режиме fail-closed из-за ошибки целостности.";
                return false;
            }

            if (!BaselineManager.IsValidSha256(sha256))
            {
                error = $"Некорректный SHA-256: '{sha256}'.";
                return false;
            }

            if (BaselineManager.IsRevoked(sha256))
            {
                error = "Этот SHA-256 отозван в revoked.json. Сначала восстановите/проверьте инцидент.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(imagePath) || !Path.IsPathFullyQualified(imagePath))
            {
                error = $"Требуется полный путь к исполняемому файлу: '{imagePath}'.";
                return false;
            }

            string fullPath = Path.GetFullPath(imagePath);
            string procName = Path.GetFileName(fullPath).ToLowerInvariant();

            if (DetectionCatalog.ProtectedSystemNames.Contains(procName) ||
                DetectionCatalog.IsAnyAbusableOrSecurityUtilityName(procName))
            {
                error = $"Запрещено добавлять системные/LOLBin утилиты в операторский allowlist ({procName}).";
                return false;
            }

            if (IsTransientStagingPath(fullPath))
            {
                error = $"Запрещено одобрять файлы из временных staging-каталогов (Temp / Downloads / Users\\Public): {fullPath}";
                return false;
            }

            if (NativeProcessApi.HasReparsePointInPath(fullPath, out string? reparse))
            {
                error = $"Обнаружен симлинк/reparse point в пути: {reparse ?? fullPath}";
                return false;
            }

            var entry = new OperatorAllowEntry
            {
                Sha256 = sha256.ToUpperInvariant(),
                ImagePath = fullPath,
                ProcessName = procName,
                SourceIncidentId = sourceIncidentId ?? "",
                ApprovedAtUtc = DateTime.UtcNow.ToString("O"),
                Reason = string.IsNullOrWhiteSpace(reason) ? "Explicit operator approval" : reason
            };

            lock (_fileLock)
            {
                bool hadPrevious = _entries.TryGetValue(entry.Sha256, out OperatorAllowEntry? previous);
                _entries[entry.Sha256] = entry;
                if (!SaveToDiskLocked(out error))
                {
                    if (hadPrevious && previous != null)
                        _entries[entry.Sha256] = previous;
                    else
                        _entries.TryRemove(entry.Sha256, out _);
                    return false;
                }
            }

            if (!string.IsNullOrWhiteSpace(sourceIncidentId))
            {
                OperatorFeedbackLogger.RecordDecision(
                    sourceIncidentId,
                    entry.Sha256,
                    entry.ProcessName,
                    entry.ImagePath,
                    "BENIGN",
                    "ALLOWLIST");
            }

            return true;
        }

        public static bool RemoveSha256(string sha256)
        {
            if (!BaselineManager.IsValidSha256(sha256))
                return false;

            lock (_fileLock)
            {
                if (!_entries.TryRemove(sha256, out _))
                    return false;

                if (_loadedCleanly && !_tamperDetected)
                    SaveToDiskLocked(out _);

                return true;
            }
        }

        public static List<OperatorAllowEntry> ListEntries() =>
            _entries.Values.OrderBy(e => e.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();

        public static bool ReloadFromDisk(out int count)
        {
            LoadFromDisk();
            count = _entries.Count;
            return _loadedCleanly && !_tamperDetected;
        }

        public static bool TryApproveByIncidentId(string incidentId, out OperatorAllowEntry? approvedEntry, out string error)
        {
            approvedEntry = null;
            error = "";

            if (string.IsNullOrWhiteSpace(incidentId) || !Regex.IsMatch(incidentId, @"^[A-Za-z0-9_-]{6,64}$"))
            {
                error = $"Недопустимый формат IncidentId: '{incidentId}'.";
                return false;
            }

            string? rawJson = IncidentStore.GetIncidentPassportJson(incidentId);
            if (string.IsNullOrWhiteSpace(rawJson))
            {
                error = $"Инцидент '{incidentId}' не найден в incidents.db.";
                return false;
            }

            IncidentPassport? passport = JsonSerializer.Deserialize<IncidentPassport>(rawJson);
            if (passport == null)
            {
                error = $"Не удалось разобрать паспорт инцидента '{incidentId}'.";
                return false;
            }

            if (!TryApproveBinary(
                    passport.ChildSha256,
                    passport.ImagePath,
                    incidentId,
                    $"Operator approved from incident {incidentId}",
                    out error))
            {
                return false;
            }

            _entries.TryGetValue(passport.ChildSha256, out approvedEntry);
            return true;
        }

        public static int RunAllowByIncidentCli(string quarantineDir, string incidentId)
        {
            if (!Regex.IsMatch(incidentId, @"^[A-Za-z0-9_-]{6,64}$"))
            {
                Console.Error.WriteLine($"[ALLOW-ERR] Недопустимый формат IncidentId: '{incidentId}'.");
                return 2;
            }

            IncidentStore.Initialize(quarantineDir);
            try
            {
                string? rawJson = IncidentStore.GetIncidentPassportJson(incidentId);
                if (string.IsNullOrWhiteSpace(rawJson))
                {
                    Console.Error.WriteLine($"[ALLOW-ERR] Инцидент '{incidentId}' не найден в incidents.db.");
                    return 1;
                }

                IncidentPassport? passport = JsonSerializer.Deserialize<IncidentPassport>(rawJson);
                if (passport == null)
                {
                    Console.Error.WriteLine($"[ALLOW-ERR] Не удалось разобрать паспорт инцидента '{incidentId}'.");
                    return 1;
                }

                if (!TryApproveBinary(
                        passport.ChildSha256,
                        passport.ImagePath,
                        incidentId,
                        $"Operator approved from incident {incidentId}",
                        out string error))
                {
                    Console.Error.WriteLine($"[ALLOW-ERR] {error}");
                    return 1;
                }

                Console.WriteLine($"[ALLOW-OK] Одобрен для подавления статического шума: {passport.ProcessName}");
                Console.WriteLine($"           Путь:    {passport.ImagePath}");
                Console.WriteLine($"           SHA-256: {passport.ChildSha256}");
                Console.WriteLine("           Поведенческие детекты (память/реестр/sideload/CRITICAL) остаются полностью активными.");
                return 0;
            }
            finally
            {
                IncidentStore.Shutdown();
            }
        }

        public static int RunDisallowCli(string sha256)
        {
            if (!BaselineManager.IsValidSha256(sha256))
            {
                Console.Error.WriteLine($"[DISALLOW-ERR] Некорректный SHA-256: '{sha256}'.");
                return 2;
            }

            if (RemoveSha256(sha256))
            {
                Console.WriteLine($"[DISALLOW-OK] Хэш {sha256} удалён из user_allowlist.json.");
                return 0;
            }

            Console.Error.WriteLine($"[DISALLOW-ERR] Хэш {sha256} не найден в user_allowlist.json.");
            return 1;
        }

        public static int RunListCli()
        {
            var list = ListEntries();
            if (list.Count == 0)
            {
                Console.WriteLine("[ALLOWLIST] Операторский список пуст.");
                return 0;
            }

            Console.WriteLine($"[ALLOWLIST] Одобрено бинарников ({list.Count}):");
            foreach (OperatorAllowEntry e in list)
            {
                Console.WriteLine($"  - {e.ProcessName} | {e.ImagePath}");
                Console.WriteLine($"    SHA-256: {e.Sha256} | Incident: {e.SourceIncidentId} | {e.ApprovedAtUtc}");
            }
            return 0;
        }

        private static bool IsTransientStagingPath(string fullPath)
        {
            return fullPath.Contains("\\Temp\\", StringComparison.OrdinalIgnoreCase) ||
                   fullPath.Contains("\\Downloads\\", StringComparison.OrdinalIgnoreCase) ||
                   fullPath.Contains("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase);
        }

        private static void LoadFromDisk()
        {
            lock (_fileLock)
            {
                try
                {
                    if (!File.Exists(AllowlistPath))
                    {
                        _loadedCleanly = true;
                        return;
                    }

                    string raw = File.ReadAllText(AllowlistPath, Encoding.UTF8);
                    var envelope = JsonSerializer.Deserialize<SignedAllowlistEnvelope>(raw);
                    if (envelope == null ||
                        (envelope.Version != CurrentVersion && envelope.Version != LegacySignedVersion) ||
                        envelope.Entries == null || string.IsNullOrWhiteSpace(envelope.HmacSha256))
                    {
                        FailClosed("Повреждена структура user_allowlist.json");
                        return;
                    }

                    if (!BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] key))
                    {
                        FailClosed("Недоступен DPAPI-ключ .baseline.key для проверки user_allowlist.json");
                        return;
                    }

                    string expectedHmac = envelope.Version == CurrentVersion
                        ? ComputeHmacV2(key, envelope.Entries)
                        : ComputeHmac(key, envelope.Entries);
                    if (!ProtectedStorage.FixedTimeHexEquals(expectedHmac, envelope.HmacSha256))
                    {
                        FailClosed("Несовпадение HMAC-SHA256 user_allowlist.json — вероятна внешняя модификация");
                        return;
                    }

                    foreach (var kv in envelope.Entries)
                    {
                        if (kv.Value == null || !BaselineManager.IsValidSha256(kv.Value.Sha256))
                            continue;
                        if (BaselineManager.IsRevoked(kv.Value.Sha256))
                            continue;
                        _entries[kv.Value.Sha256] = kv.Value;
                    }

                    _loadedCleanly = true;
                }
                catch (Exception ex)
                {
                    _loadedCleanly = false;
                    _entries.Clear();
                    Console.Error.WriteLine($"[ALLOWLIST-ERR] Ошибка загрузки user_allowlist.json (fail-closed): {ex.Message}");
                }
            }
        }

        private static bool SaveToDiskLocked(out string error)
        {
            error = "";
            if (!BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] key))
            {
                error = "Не удалось получить DPAPI HMAC-ключ (.baseline.key).";
                return false;
            }

            try
            {
                var snapshot = new Dictionary<string, OperatorAllowEntry>(_entries, StringComparer.OrdinalIgnoreCase);
                var envelope = new SignedAllowlistEnvelope
                {
                    Version = CurrentVersion,
                    HmacSha256 = ComputeHmacV2(key, snapshot),
                    Entries = snapshot
                };

                string json = JsonSerializer.Serialize(envelope, FileWriteJsonOptions);
                ProtectedStorage.WriteAllBytesAtomicRestricted(AllowlistPath, Encoding.UTF8.GetBytes(json));
                return true;
            }
            catch (Exception ex)
            {
                error = $"Ошибка сохранения user_allowlist.json: {ex.Message}";
                return false;
            }
        }

        private static string ComputeHmacV2(byte[] masterKey, IDictionary<string, OperatorAllowEntry> entries)
        {
            var sorted = new SortedDictionary<string, OperatorAllowEntry>(entries, StringComparer.OrdinalIgnoreCase);
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(sorted, CanonicalJsonOptions);
            return ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainAllowlistV2, payload);
        }

        private static void FailClosed(string reason)
        {
            _entries.Clear();
            _loadedCleanly = false;
            _tamperDetected = true;
            Console.Error.WriteLine($"[ALLOWLIST-SECURITY] {reason}. Операторский allowlist отключён (fail-closed)!");
        }

        private static string ComputeHmac(byte[] key, Dictionary<string, OperatorAllowEntry> entries)
        {
            var sorted = new SortedDictionary<string, OperatorAllowEntry>(entries, StringComparer.Ordinal);
            byte[] canonical = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(sorted, CanonicalJsonOptions));
            return Convert.ToHexString(HMACSHA256.HashData(key, canonical));
        }

        private static bool FixedTimeHexEquals(string expectedHex, string actualHex)
        {
            try
            {
                byte[] a = Convert.FromHexString(expectedHex.Trim());
                byte[] b = Convert.FromHexString(actualHex.Trim());
                return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
            }
            catch
            {
                return false;
            }
        }
    }
}
