using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using CaesarSensor.Native;
using CaesarSensor.Runtime;

namespace CaesarSensor.Storage
{
    public class BaselineEntry
    {
        public string ParentSha256 { get; set; } = "";
        public string ChildSha256 { get; set; } = "";
        public string ParentName { get; set; } = "";
        public string ChildName { get; set; } = "";
        public string CommandLine { get; set; } = "";
        public string LearnedAtUtc { get; set; } = "";
        public string Reason { get; set; } = "";
    }

    public static class BaselineManager
    {
        private const string NetworkParentMarker = "NETWORK";
        private const int CurrentEnvelopeVersion = 3;
        private const int LegacySignedEnvelopeVersion = 2;
        private const int CurrentRevokedVersion = 1;
        private const int MaxCacheEntries = 20000;
        private const int EvictBatchSize = 2000;
        private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(8);
        private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("CaesarEDR.MasterKey.DPAPI.v1");

        private static string BaselinePath => SensorConfig.Current.BaselinePath;
        private static string BaselineKeyPath => SensorConfig.Current.BaselineKeyPath;
        private static string RevokedPath => SensorConfig.Current.RevokedPath;

        private sealed class SignedBaselineEnvelope
        {
            public int Version { get; set; } = CurrentEnvelopeVersion;
            public string HmacSha256 { get; set; } = "";
            public Dictionary<string, BaselineEntry> Entries { get; set; } = new();
        }

        private sealed class SignedRevokedEnvelope
        {
            public int Version { get; set; } = CurrentRevokedVersion;
            public string HmacSha256 { get; set; } = "";
            public List<string> Hashes { get; set; } = new();
        }

        private static readonly ConcurrentDictionary<string, BaselineEntry> _cache = new();
        private static readonly ConcurrentDictionary<string, byte> _revoked = new(StringComparer.OrdinalIgnoreCase);
        private static readonly object _fileLock = new();
        private static readonly object _hmacKeyLock = new();
        private static readonly JsonSerializerOptions CanonicalHmacJsonOptions = new() { WriteIndented = false };
        private static readonly JsonSerializerOptions FileWriteJsonOptions = new() { WriteIndented = true };

        private static Func<BaselineEntry, bool>? _entryPolicyValidator;
        private static byte[]? _hmacKey;
        private static bool _loadedCleanly = true;
        private static bool _tamperDetected;
        private static bool _needsV2Upgrade;
        private static volatile bool _isDirty;
        private static readonly Timer _flushTimer;

        private static readonly Regex DynamicHandleFlagRegex = new(
            @"(--(?:mojo-platform-channel-handle|field-trial-handle|metrics-shmem-handle|crashpad-handler-pid|parent-pid|renderer-client-id|service-request-channel-token|gpu-preferences)=)[^\s""]+",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex GuidRegex = new(
            @"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex TempPathRegex = new(
            @"[a-z]:\\(?:users\\[^\\""]+\\appdata\\local\\temp|windows\\temp)\\[^\s""]+",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex LongHexTokenRegex = new(
            @"\b[0-9a-f]{16,}\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex MultiWhitespaceRegex = new(
            @"\s{2,}",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        static BaselineManager()
        {
            LoadFromDisk();
            _flushTimer = new Timer(_ => FlushIfDirty(), null, FlushInterval, FlushInterval);
        }

        public static bool IsTamperDetected => _tamperDetected;

        internal static bool IsRevoked(string? sha256)
        {
            return IsValidSha256(sha256) && _revoked.ContainsKey(sha256!);
        }

        internal static bool TryGetOrCreateMachineHmacKey(out byte[] key)
        {
            lock (_hmacKeyLock)
            {
                try
                {
                    key = GetOrCreateHmacKeyLocked();
                    return key.Length >= 32;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[BASELINE-ERR] TryGetOrCreateMachineHmacKey: {ex.Message}");
                    key = Array.Empty<byte>();
                    return false;
                }
            }
        }

        public static void ConfigurePolicyValidator(Func<BaselineEntry, bool> validator)
        {
            if (validator == null) throw new ArgumentNullException(nameof(validator));

            lock (_fileLock)
            {
                _entryPolicyValidator = validator;
                if (_tamperDetected || !_loadedCleanly)
                    return;

                var invalidKeys = _cache
                    .Where(kv => !IsEntryAcceptableLocked(kv.Value))
                    .Select(kv => kv.Key)
                    .ToList();

                int purged = 0;
                foreach (string key in invalidKeys)
                {
                    if (_cache.TryRemove(key, out _))
                        purged++;
                }

                if (purged > 0 || _needsV2Upgrade)
                {
                    _isDirty = true;
                    SaveToDiskLocked();
                    _needsV2Upgrade = false;
                    Console.WriteLine($"[BASELINE-OK] Верифицирован/очищен белый список (удалено невалидных записей: {purged}, осталось: {_cache.Count}, HMAC v2 активен).");
                }
            }
        }

        public static bool IsValidSha256(string? sha)
        {
            if (string.IsNullOrWhiteSpace(sha) || sha.Length != 64)
                return false;

            for (int i = 0; i < sha.Length; i++)
            {
                if (!Uri.IsHexDigit(sha[i]))
                    return false;
            }

            return true;
        }

        public static string NormalizeCommandLine(string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine))
                return "";

            string normalized = cmdLine.Trim();
            normalized = DynamicHandleFlagRegex.Replace(normalized, "$1<DYN>");
            normalized = GuidRegex.Replace(normalized, "<GUID>");
            normalized = TempPathRegex.Replace(normalized, "<TEMP_PATH>");
            normalized = LongHexTokenRegex.Replace(normalized, "<HEX>");
            normalized = MultiWhitespaceRegex.Replace(normalized, " ");
            return normalized;
        }

        private static string BuildFingerprint(string parentSha, string childSha, string cmdLine, bool normalizeCmdLine)
        {
            string effectiveCmd = normalizeCmdLine && parentSha != NetworkParentMarker
                ? NormalizeCommandLine(cmdLine)
                : cmdLine.Trim();

            return $"{parentSha}|{childSha}|{effectiveCmd}";
        }

        public static bool IsKnownBenign(string parentSha, string childSha, string cmdLine, out BaselineEntry? entry)
        {
            entry = null;
            if (_tamperDetected || !_loadedCleanly)
                return false;

            bool isNetworkRule = parentSha == NetworkParentMarker;
            if ((!isNetworkRule && !IsValidSha256(parentSha)) || !IsValidSha256(childSha))
                return false;

            if ((!isNetworkRule && _revoked.ContainsKey(parentSha)) || _revoked.ContainsKey(childSha))
                return false;

            string normalizedKey = BuildFingerprint(parentSha, childSha, cmdLine, normalizeCmdLine: true);
            if (_cache.TryGetValue(normalizedKey, out entry))
                return true;

            // Обратная совместимость чтения для уже сохранённых ненормализованных записей в baseline.json.
            if (!isNetworkRule)
            {
                string rawKey = BuildFingerprint(parentSha, childSha, cmdLine, normalizeCmdLine: false);
                if (!string.Equals(rawKey, normalizedKey, StringComparison.Ordinal) &&
                    _cache.TryGetValue(rawKey, out entry))
                {
                    return true;
                }
            }

            return false;
        }

        public static bool IsKnownBenignNetwork(string childSha, string imagePath, out BaselineEntry? entry)
        {
            return IsKnownBenign(NetworkParentMarker, childSha, imagePath, out entry);
        }

        /// <summary>
        /// Разрешает автоматическую запись в baseline.json ТОЛЬКО для криптографически подтверждённых бинарников Microsoft,
        /// прошедших проверку политики. Запись на диск выполняется асинхронно фоновым debounced-таймером.
        /// </summary>
        public static void RegisterVerifiedMicrosoftBehavior(
            string parentSha,
            string childSha,
            string parentName,
            string childName,
            string cmdLine,
            string parentTrustTier,
            string childTrustTier,
            string reason)
        {
            if (_tamperDetected || !_loadedCleanly)
                return;

            if (!string.Equals(parentTrustTier, "Microsoft", StringComparison.Ordinal) ||
                !string.Equals(childTrustTier, "Microsoft", StringComparison.Ordinal))
            {
                return;
            }

            if (!IsValidSha256(parentSha) || !IsValidSha256(childSha))
                return;

            if (_revoked.ContainsKey(parentSha) || _revoked.ContainsKey(childSha))
                return;

            string normalizedCmd = NormalizeCommandLine(cmdLine);
            string key = $"{parentSha}|{childSha}|{normalizedCmd}";
            if (_cache.ContainsKey(key))
                return;

            var entry = new BaselineEntry
            {
                ParentSha256 = parentSha,
                ChildSha256 = childSha,
                ParentName = parentName,
                ChildName = childName,
                CommandLine = normalizedCmd,
                LearnedAtUtc = DateTime.UtcNow.ToString("O"),
                Reason = reason
            };

            lock (_fileLock)
            {
                if (_tamperDetected || !_loadedCleanly)
                    return;

                if (!IsEntryAcceptableLocked(entry))
                    return;

                if (_revoked.ContainsKey(parentSha) || _revoked.ContainsKey(childSha))
                    return;

                EnforceCacheCapacityLocked();
                if (_cache.TryAdd(key, entry))
                    _isDirty = true;
            }
        }

        /// <summary>
        /// Разрешает автоматическую запись сетевого профиля ТОЛЬКО для криптографически подтверждённых бинарников Microsoft.
        /// </summary>
        public static void RegisterVerifiedMicrosoftNetwork(
            string childSha,
            string childName,
            string imagePath,
            string trustTier,
            string reason)
        {
            if (_tamperDetected || !_loadedCleanly)
                return;

            if (!string.Equals(trustTier, "Microsoft", StringComparison.Ordinal))
                return;

            if (!IsValidSha256(childSha))
                return;

            if (_revoked.ContainsKey(childSha))
                return;

            string key = BuildFingerprint(NetworkParentMarker, childSha, imagePath, normalizeCmdLine: false);
            if (_cache.ContainsKey(key))
                return;

            var entry = new BaselineEntry
            {
                ParentSha256 = NetworkParentMarker,
                ChildSha256 = childSha,
                ParentName = "network",
                ChildName = childName,
                CommandLine = imagePath.Trim(),
                LearnedAtUtc = DateTime.UtcNow.ToString("O"),
                Reason = reason
            };

            lock (_fileLock)
            {
                if (_tamperDetected || !_loadedCleanly)
                    return;

                if (!IsEntryAcceptableLocked(entry))
                    return;

                if (_revoked.ContainsKey(childSha))
                    return;

                EnforceCacheCapacityLocked();
                if (_cache.TryAdd(key, entry))
                    _isDirty = true;
            }
        }

        public static int RevokeSha256(string compromisedSha)
        {
            if (!IsValidSha256(compromisedSha))
                return 0;

            int removed = 0;
            lock (_fileLock)
            {
                _revoked.TryAdd(compromisedSha, 1);

                var poisonedKeys = _cache
                    .Where(kv => kv.Value.ChildSha256.Equals(compromisedSha, StringComparison.OrdinalIgnoreCase) ||
                                 kv.Value.ParentSha256.Equals(compromisedSha, StringComparison.OrdinalIgnoreCase))
                    .Select(kv => kv.Key)
                    .ToList();

                foreach (var key in poisonedKeys)
                {
                    if (_cache.TryRemove(key, out _)) removed++;
                }

                // Отзыв компрометированного хэша фиксируется на диске немедленно.
                _isDirty = true;
                SaveToDiskLocked();
            }

            // Вызываем OperatorAllowlistManager строго ВНЕ _fileLock, чтобы исключить AB-BA дедлок.
            OperatorAllowlistManager.RemoveSha256(compromisedSha);
            return removed;
        }

        public static bool UnrevokeSha256(string sha256)
        {
            if (!IsValidSha256(sha256))
                return false;

            lock (_fileLock)
            {
                if (!_revoked.TryRemove(sha256, out _))
                    return false;

                if (_loadedCleanly && !_tamperDetected)
                {
                    SaveToDiskLocked();
                }

                return true;
            }
        }

        public static void FlushIfDirty()
        {
            if (!_isDirty)
                return;

            lock (_fileLock)
            {
                if (!_isDirty)
                    return;

                SaveToDiskLocked();
            }
        }

        public static void FlushOnShutdown()
        {
            try
            {
                _flushTimer.Change(Timeout.Infinite, Timeout.Infinite);
            }
            catch
            {
                // Игнорируем ошибку остановки таймера при выходе.
            }

            FlushIfDirty();
        }

        private static bool IsEntryAcceptableLocked(BaselineEntry entry)
        {
            if (entry == null || !IsValidSha256(entry.ChildSha256))
                return false;

            bool isNetwork = string.Equals(entry.ParentSha256, NetworkParentMarker, StringComparison.Ordinal);
            if (!isNetwork && !IsValidSha256(entry.ParentSha256))
                return false;

            if (_revoked.ContainsKey(entry.ChildSha256) || (!isNetwork && _revoked.ContainsKey(entry.ParentSha256)))
                return false;

            return _entryPolicyValidator == null || _entryPolicyValidator(entry);
        }

        private static void EnforceCacheCapacityLocked()
        {
            if (_cache.Count < MaxCacheEntries)
                return;

            var oldestKeys = _cache
                .OrderBy(kv => kv.Value.LearnedAtUtc, StringComparer.Ordinal)
                .Take(EvictBatchSize)
                .Select(kv => kv.Key)
                .ToList();

            foreach (string key in oldestKeys)
            {
                _cache.TryRemove(key, out _);
            }
        }

        private static void LoadFromDisk()
        {
            lock (_fileLock)
            {
                try
                {
                    if (File.Exists(RevokedPath))
                    {
                        string rawRevoked = File.ReadAllText(RevokedPath, Encoding.UTF8);
                        using JsonDocument revDoc = JsonDocument.Parse(rawRevoked);
                        if (revDoc.RootElement.ValueKind == JsonValueKind.Object &&
                            revDoc.RootElement.TryGetProperty("Version", out JsonElement revVer) &&
                            revVer.ValueKind == JsonValueKind.Number &&
                            revVer.TryGetInt32(out int rv) &&
                            rv == CurrentRevokedVersion)
                        {
                            var revEnv = JsonSerializer.Deserialize<SignedRevokedEnvelope>(rawRevoked);
                            if (revEnv == null || revEnv.Hashes == null || string.IsNullOrWhiteSpace(revEnv.HmacSha256))
                            {
                                FailClosedTamper("Повреждена структура подписанного revoked.json");
                                return;
                            }

                            byte[]? revKey;
                            lock (_hmacKeyLock)
                            {
                                revKey = TryLoadExistingHmacKeyLocked();
                                if (revKey != null)
                                    _hmacKey = revKey;
                            }
                            if (revKey == null)
                            {
                                FailClosedTamper("Отсутствует DPAPI-ключ для проверки revoked.json");
                                return;
                            }

                            string expectedRevHmac = ComputeRevokedHmac(revKey, revEnv.Hashes);
                            if (!ProtectedStorage.FixedTimeHexEquals(expectedRevHmac, revEnv.HmacSha256))
                            {
                                FailClosedTamper("Несовпадение HMAC-SHA256 revoked.json — вероятна внешняя модификация!");
                                return;
                            }

                            foreach (string sha in revEnv.Hashes)
                            {
                                if (IsValidSha256(sha))
                                    _revoked.TryAdd(sha, 1);
                            }
                        }
                        else if (revDoc.RootElement.ValueKind == JsonValueKind.Array)
                        {
                            var legacyRevoked = JsonSerializer.Deserialize<List<string>>(rawRevoked);
                            if (legacyRevoked != null && legacyRevoked.Count > 0)
                            {
                                FailClosedTamper("Обнаружен неподписанный непустой revoked.json — требуется переподпись");
                                return;
                            }
                        }
                        else
                        {
                            FailClosedTamper("Неподдерживаемый формат revoked.json");
                            return;
                        }
                    }

                    if (!File.Exists(BaselinePath))
                    {
                        _loadedCleanly = true;
                        _needsV2Upgrade = true;
                        return;
                    }

                    string rawBaseline = File.ReadAllText(BaselinePath, Encoding.UTF8);
                    using JsonDocument doc = JsonDocument.Parse(rawBaseline);
                    JsonElement root = doc.RootElement;

                    if (root.ValueKind == JsonValueKind.Object &&
                        root.TryGetProperty("Version", out JsonElement verElem) &&
                        verElem.ValueKind == JsonValueKind.Number &&
                        verElem.TryGetInt32(out int version))
                    {
                        if (version != CurrentEnvelopeVersion && version != LegacySignedEnvelopeVersion)
                        {
                            FailClosedTamper($"Неподдерживаемая версия формата baseline.json (v{version})");
                            return;
                        }

                        var envelope = JsonSerializer.Deserialize<SignedBaselineEnvelope>(rawBaseline);
                        if (envelope == null || envelope.Entries == null || string.IsNullOrWhiteSpace(envelope.HmacSha256))
                        {
                            FailClosedTamper("Повреждена структура подписанного конверта baseline.json");
                            return;
                        }

                        byte[]? key;
                        lock (_hmacKeyLock)
                        {
                            key = TryLoadExistingHmacKeyLocked();
                            if (key != null)
                                _hmacKey = key;
                        }
                        if (key == null)
                        {
                            FailClosedTamper("Отсутствует или не расшифровывается DPAPI-ключ .baseline.key");
                            return;
                        }

                        string expectedHmac = version == CurrentEnvelopeVersion
                            ? ComputeEntriesHmacV3(key, envelope.Entries)
                            : ComputeEntriesHmac(key, envelope.Entries);
                        if (!ProtectedStorage.FixedTimeHexEquals(expectedHmac, envelope.HmacSha256))
                        {
                            FailClosedTamper("Несовпадение HMAC-SHA256 baseline.json — вероятна внешняя модификация/отравление!");
                            return;
                        }

                        LoadEntriesIntoCacheLocked(envelope.Entries);
                        _loadedCleanly = true;
                        return;
                    }

                    // Downgrade-атака (удаление Version/HmacSha256) запрещена: переходим в fail-closed без авто-подписи.
                    FailClosedTamper("Обнаружен неподписанный формат baseline.json без Version/HmacSha256 (downgrade запрещён)");
                    return;
                }
                catch (Exception ex)
                {
                    _loadedCleanly = false;
                    _cache.Clear();
                    Console.Error.WriteLine($"[BASELINE-ERR] Ошибка загрузки базы (белый список отключён fail-closed): {ex.Message}");
                }
            }
        }

        private static void LoadEntriesIntoCacheLocked(Dictionary<string, BaselineEntry> source)
        {
            foreach (var kv in source)
            {
                if (kv.Value == null) continue;
                if (_revoked.ContainsKey(kv.Value.ChildSha256) ||
                    (kv.Value.ParentSha256 != NetworkParentMarker && _revoked.ContainsKey(kv.Value.ParentSha256)))
                {
                    continue;
                }

                if (_entryPolicyValidator != null && !_entryPolicyValidator(kv.Value))
                    continue;

                _cache[kv.Key] = kv.Value;
            }
        }

        private static void FailClosedTamper(string reason)
        {
            _cache.Clear();
            _loadedCleanly = false;
            _tamperDetected = true;
            _isDirty = false;
            Console.Error.WriteLine($"[BASELINE-SECURITY] {reason}. Белый список полностью отключён (fail-closed)!");
        }

        private static void SaveToDiskLocked()
        {
            if (!_loadedCleanly || _tamperDetected)
            {
                Console.Error.WriteLine("[BASELINE-WARN] Пропуск записи: база в режиме fail-closed.");
                _isDirty = false;
                return;
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(BaselinePath)!);

                byte[] key;
                lock (_hmacKeyLock)
                {
                    key = GetOrCreateHmacKeyLocked();
                }
                var snapshotEntries = new Dictionary<string, BaselineEntry>(_cache);
                string hmacHex = ComputeEntriesHmacV3(key, snapshotEntries);

                var envelope = new SignedBaselineEnvelope
                {
                    Version = CurrentEnvelopeVersion,
                    HmacSha256 = hmacHex,
                    Entries = snapshotEntries
                };

                List<string> revokedHashes = _revoked.Keys
                    .OrderBy(h => h, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var revokedEnvelope = new SignedRevokedEnvelope
                {
                    Version = CurrentRevokedVersion,
                    HmacSha256 = ComputeRevokedHmac(key, revokedHashes),
                    Hashes = revokedHashes
                };

                string baselineSnapshot = JsonSerializer.Serialize(envelope, FileWriteJsonOptions);
                string revokedSnapshot = JsonSerializer.Serialize(revokedEnvelope, FileWriteJsonOptions);

                ProtectedStorage.WriteAllBytesAtomicRestricted(BaselinePath, Encoding.UTF8.GetBytes(baselineSnapshot));
                ProtectedStorage.WriteAllBytesAtomicRestricted(RevokedPath, Encoding.UTF8.GetBytes(revokedSnapshot));
                _isDirty = false;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[BASELINE-ERR] Ошибка сохранения базы: {ex.Message}");
            }
        }

        private static byte[]? TryLoadExistingHmacKeyLocked()
        {
            if (!File.Exists(BaselineKeyPath))
                return null;

            byte[] protectedBytes = File.ReadAllBytes(BaselineKeyPath);
            if (NativeProcessApi.TryUnprotectMachineSecret(protectedBytes, out byte[] plainWithEntropy, DpapiEntropy) &&
                plainWithEntropy.Length >= 32)
            {
                return plainWithEntropy;
            }

            // Обратная совместимость чтения существующего .baseline.key без entropy.
            return NativeProcessApi.TryUnprotectMachineSecret(protectedBytes, out byte[] plainLegacy, optionalEntropy: null) &&
                   plainLegacy.Length >= 32
                ? plainLegacy
                : null;
        }

        private static byte[] GetOrCreateHmacKeyLocked()
        {
            if (_hmacKey != null && _hmacKey.Length >= 32)
                return _hmacKey;

            byte[]? existing = TryLoadExistingHmacKeyLocked();
            if (existing != null)
            {
                _hmacKey = existing;
                return _hmacKey;
            }

            byte[] freshKey = RandomNumberGenerator.GetBytes(32);
            if (!NativeProcessApi.TryProtectMachineSecret(freshKey, out byte[] protectedKey, DpapiEntropy))
                throw new InvalidOperationException("Не удалось запечатать HMAC-ключ через DPAPI CryptProtectData.");

            ProtectedStorage.WriteAllBytesAtomicRestricted(BaselineKeyPath, protectedKey);
            _hmacKey = freshKey;
            return _hmacKey;
        }

        private static string ComputeEntriesHmacV3(byte[] masterKey, IDictionary<string, BaselineEntry> entries)
        {
            var sorted = new SortedDictionary<string, BaselineEntry>(entries, StringComparer.Ordinal);
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(sorted, CanonicalHmacJsonOptions);
            return ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainBaselineV3, payload);
        }

        private static string ComputeRevokedHmac(byte[] masterKey, IEnumerable<string> hashes)
        {
            var sorted = hashes.OrderBy(h => h, StringComparer.OrdinalIgnoreCase).ToList();
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(sorted, CanonicalHmacJsonOptions);
            return ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainRevokedV1, payload);
        }

        private static string ComputeEntriesHmac(byte[] key, Dictionary<string, BaselineEntry> entries)
        {
            var sorted = new SortedDictionary<string, BaselineEntry>(entries, StringComparer.Ordinal);
            byte[] canonicalBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(sorted, CanonicalHmacJsonOptions));
            byte[] mac = HMACSHA256.HashData(key, canonicalBytes);
            return Convert.ToHexString(mac);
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

        private static void WriteAllBytesAtomic(string targetPath, byte[] content)
        {
            string tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllBytes(tempPath, content);
                File.Move(tempPath, targetPath, overwrite: true);
            }
            catch
            {
                try
                {
                    if (File.Exists(tempPath))
                        File.Delete(tempPath);
                }
                catch
                {
                    // Игнорируем сбой очистки временного файла.
                }
                throw;
            }
        }
    }
}
