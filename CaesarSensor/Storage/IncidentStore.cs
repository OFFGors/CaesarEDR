using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Models;
using CaesarSensor.Runtime;
using Microsoft.Data.Sqlite;

namespace CaesarSensor.Storage
{
    public readonly record struct IncidentRecordResult(
        string IncidentId,
        bool IsCoalescedDuplicate,
        int OccurrenceCount);

    public readonly record struct IncidentSummaryRow(
        string IncidentId,
        string EventType,
        string DeterministicVerdict,
        string DeterministicRule,
        string ParentName,
        string ProcessName,
        string MitreTechnique,
        int RiskScore,
        int OccurrenceCount,
        string FirstSeenUtc,
        string LastSeenUtc,
        string EnrichmentStatus);

    /// <summary>
    /// Структурированное хранилище инцидентов на базе SQLite (WAL) с временной агрегацией
    /// повторяющихся алертов (coalescing) и политикой ротации/квотирования диска.
    /// </summary>
    public static class IncidentStore
    {
        private static readonly TimeSpan CoalescingWindow = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan SuspiciousRetention = TimeSpan.FromDays(30);
        private static readonly TimeSpan CriticalRetention = TimeSpan.FromDays(90);
        private static long MaxDatabaseSizeBytes => SensorConfig.Current.MaxDatabaseSizeBytes;
        private const long WalCheckpointThresholdBytes = 16L * 1024 * 1024;
        private const int MaxActiveBuckets = 2048;

        private sealed class ActiveBucket
        {
            public string IncidentId { get; }
            public DateTime LastSeenUtc { get; set; }
            public int OccurrenceCount { get; set; }

            public ActiveBucket(string incidentId, DateTime lastSeenUtc, int occurrenceCount)
            {
                IncidentId = incidentId;
                LastSeenUtc = lastSeenUtc;
                OccurrenceCount = occurrenceCount;
            }
        }

        private static readonly SemaphoreSlim _dbLock = new(1, 1);
        private static readonly ConcurrentDictionary<string, ActiveBucket> _activeBuckets = new(StringComparer.OrdinalIgnoreCase);
        private static readonly JsonSerializerOptions _jsonOptions = new() { WriteIndented = true };

        private static string _dbPath = "";
        private static string _connectionString = "";
        private static string _readConnectionString = "";
        private static SqliteConnection? _writeConn;
        private static volatile bool _initialized;

        public static string DatabasePath => _dbPath;

        public static void Initialize(string quarantineDir)
        {
            _dbLock.Wait();
            try
            {
                ProtectedStorage.EnsureRestrictedDirectory(quarantineDir);
                _dbPath = Path.Combine(quarantineDir, "incidents.db");
                _connectionString = new SqliteConnectionStringBuilder
                {
                    DataSource = _dbPath,
                    Mode = SqliteOpenMode.ReadWriteCreate,
                    Cache = SqliteCacheMode.Default,
                    DefaultTimeout = 5
                }.ToString();
                _readConnectionString = new SqliteConnectionStringBuilder
                {
                    DataSource = _dbPath,
                    Mode = SqliteOpenMode.ReadOnly,
                    Cache = SqliteCacheMode.Default,
                    DefaultTimeout = 5
                }.ToString();

                EnsureWriteConnectionOpenLocked();

                using var cmd = _writeConn!.CreateCommand();
                cmd.CommandText = @"
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    aggregation_key TEXT NOT NULL,
    sensor_mode TEXT NOT NULL,
    event_type TEXT NOT NULL,
    deterministic_rule TEXT NOT NULL,
    deterministic_verdict TEXT NOT NULL,
    deterministic_action TEXT NOT NULL,
    pid INTEGER NOT NULL,
    parent_pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    parent_name TEXT NOT NULL,
    image_path TEXT NOT NULL,
    parent_process_path TEXT NOT NULL,
    child_sha256 TEXT NOT NULL,
    parent_sha256 TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    parent_trust_tier TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    destination_port TEXT NOT NULL,
    target_process_name TEXT NOT NULL,
    granted_access TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_seen_utc TEXT NOT NULL,
    last_seen_utc TEXT NOT NULL,
    enrichment_status TEXT NOT NULL,
    mitre_technique TEXT NOT NULL DEFAULT 'NONE',
    risk_score INTEGER NOT NULL DEFAULT 0,
    ai_verdict TEXT NOT NULL DEFAULT '',
    passport_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen_utc DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_agg_last ON incidents(aggregation_key, last_seen_utc DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_rule ON incidents(deterministic_rule);
CREATE INDEX IF NOT EXISTS idx_incidents_child_sha ON incidents(child_sha256);
CREATE INDEX IF NOT EXISTS idx_incidents_verdict ON incidents(deterministic_verdict);";
                cmd.ExecuteNonQuery();

                EnsureSchemaColumnsLocked();
                _initialized = true;
            }
            finally
            {
                _dbLock.Release();
            }
        }

        public static async Task<IncidentRecordResult> RecordIncidentAsync(
            IncidentPassport passport,
            bool forceNewRecord,
            CancellationToken cancellationToken = default)
        {
            if (!_initialized)
                return new IncidentRecordResult(passport.IncidentId, IsCoalescedDuplicate: false, OccurrenceCount: 1);

            string aggKey = BuildAggregationKey(passport);
            DateTime nowUtc = DateTime.UtcNow;
            string nowIso = nowUtc.ToString("O");

            await _dbLock.WaitAsync(cancellationToken);
            try
            {
                if (!_initialized)
                    return new IncidentRecordResult(passport.IncidentId, IsCoalescedDuplicate: false, OccurrenceCount: 1);

                EnsureWriteConnectionOpenLocked();

                if (!forceNewRecord &&
                    _activeBuckets.TryGetValue(aggKey, out ActiveBucket? bucket) &&
                    (nowUtc - bucket.LastSeenUtc) <= CoalescingWindow)
                {
                    using var updateCmd = _writeConn!.CreateCommand();
                    updateCmd.CommandText = @"
UPDATE incidents
SET occurrence_count = occurrence_count + 1,
    last_seen_utc = @lastSeen,
    pid = @pid,
    risk_score = MAX(risk_score, @risk),
    destination_ip = CASE WHEN @destIp != '' THEN @destIp ELSE destination_ip END,
    destination_port = CASE WHEN @destPort != '' THEN @destPort ELSE destination_port END
WHERE incident_id = @id;";
                    updateCmd.Parameters.AddWithValue("@lastSeen", nowIso);
                    updateCmd.Parameters.AddWithValue("@pid", passport.Pid);
                    updateCmd.Parameters.AddWithValue("@risk", Math.Max(passport.CumulativeRiskScore, passport.AiDecision?.RiskScore ?? 0));
                    updateCmd.Parameters.AddWithValue("@destIp", passport.DestinationIp);
                    updateCmd.Parameters.AddWithValue("@destPort", passport.DestinationPort);
                    updateCmd.Parameters.AddWithValue("@id", bucket.IncidentId);

                    int affected = await updateCmd.ExecuteNonQueryAsync(cancellationToken);
                    if (affected > 0)
                    {
                        bucket.LastSeenUtc = nowUtc;
                        bucket.OccurrenceCount++;
                        return new IncidentRecordResult(bucket.IncidentId, IsCoalescedDuplicate: true, bucket.OccurrenceCount);
                    }

                    // Запись была удалена ротацией — создадим новую.
                    _activeBuckets.TryRemove(aggKey, out _);
                }

                string passportJson = JsonSerializer.Serialize(passport, _jsonOptions);
                using var insertCmd = _writeConn!.CreateCommand();
                insertCmd.CommandText = @"
INSERT INTO incidents (
    incident_id, aggregation_key, sensor_mode, event_type,
    deterministic_rule, deterministic_verdict, deterministic_action,
    pid, parent_pid, process_name, parent_name,
    image_path, parent_process_path, child_sha256, parent_sha256,
    trust_tier, parent_trust_tier, destination_ip, destination_port,
    target_process_name, granted_access, occurrence_count,
    first_seen_utc, last_seen_utc, enrichment_status,
    mitre_technique, risk_score, ai_verdict, ai_confidence,
    level1_route, level2_score, level2_risk_band, quarantine_state, policy_action,
    passport_json
) VALUES (
    @id, @aggKey, @mode, @eventType,
    @rule, @verdict, @action,
    @pid, @parentPid, @procName, @parentName,
    @imagePath, @parentPath, @childSha, @parentSha,
    @trustTier, @parentTrustTier, @destIp, @destPort,
    @targetProc, @grantedAccess, 1,
    @firstSeen, @lastSeen, @enrichStatus,
    @mitre, @risk, @aiVerdict, @aiConfidence,
    @l1Route, @l2Score, @l2Band, @quarState, @policyAction,
    @json
);";

                insertCmd.Parameters.AddWithValue("@id", passport.IncidentId);
                insertCmd.Parameters.AddWithValue("@aggKey", aggKey);
                insertCmd.Parameters.AddWithValue("@mode", passport.SensorMode);
                insertCmd.Parameters.AddWithValue("@eventType", passport.EventType);
                insertCmd.Parameters.AddWithValue("@rule", passport.DeterministicRule);
                insertCmd.Parameters.AddWithValue("@verdict", passport.DeterministicVerdict);
                insertCmd.Parameters.AddWithValue("@action", passport.DeterministicAction);
                insertCmd.Parameters.AddWithValue("@pid", passport.Pid);
                insertCmd.Parameters.AddWithValue("@parentPid", passport.ParentPid);
                insertCmd.Parameters.AddWithValue("@procName", passport.ProcessName);
                insertCmd.Parameters.AddWithValue("@parentName", passport.ParentName);
                insertCmd.Parameters.AddWithValue("@imagePath", passport.ImagePath);
                insertCmd.Parameters.AddWithValue("@parentPath", passport.ParentProcessPath);
                insertCmd.Parameters.AddWithValue("@childSha", passport.ChildSha256);
                insertCmd.Parameters.AddWithValue("@parentSha", passport.ParentSha256);
                insertCmd.Parameters.AddWithValue("@trustTier", passport.TrustTier);
                insertCmd.Parameters.AddWithValue("@parentTrustTier", passport.ParentTrustTier);
                insertCmd.Parameters.AddWithValue("@destIp", passport.DestinationIp);
                insertCmd.Parameters.AddWithValue("@destPort", passport.DestinationPort);
                insertCmd.Parameters.AddWithValue("@targetProc", passport.TargetProcessName);
                insertCmd.Parameters.AddWithValue("@grantedAccess", passport.GrantedAccess);
                insertCmd.Parameters.AddWithValue("@firstSeen", string.IsNullOrEmpty(passport.TimestampUtc) ? nowIso : passport.TimestampUtc);
                insertCmd.Parameters.AddWithValue("@lastSeen", nowIso);
                insertCmd.Parameters.AddWithValue("@enrichStatus", passport.EnrichmentStatus);
                insertCmd.Parameters.AddWithValue("@mitre", passport.AiDecision?.MitreTechnique ?? "NONE");
                insertCmd.Parameters.AddWithValue("@risk", Math.Max(passport.CumulativeRiskScore, passport.AiDecision?.RiskScore ?? 0));
                insertCmd.Parameters.AddWithValue("@aiVerdict", passport.AiDecision?.Verdict ?? "");
                insertCmd.Parameters.AddWithValue("@aiConfidence", passport.AiDecision?.Confidence ?? 0);
                insertCmd.Parameters.AddWithValue("@l1Route", passport.Level1Route);
                insertCmd.Parameters.AddWithValue("@l2Score", passport.Level2Score.HasValue ? passport.Level2Score.Value : DBNull.Value);
                insertCmd.Parameters.AddWithValue("@l2Band", passport.Level2RiskBand);
                insertCmd.Parameters.AddWithValue("@quarState", string.IsNullOrWhiteSpace(passport.QuarantineState) ? "NONE" : passport.QuarantineState);
                insertCmd.Parameters.AddWithValue("@policyAction", passport.DeterministicAction);
                insertCmd.Parameters.AddWithValue("@json", passportJson);

                await insertCmd.ExecuteNonQueryAsync(cancellationToken);

                if (!forceNewRecord)
                {
                    _activeBuckets[aggKey] = new ActiveBucket(passport.IncidentId, nowUtc, 1);
                    if (_activeBuckets.Count > MaxActiveBuckets)
                        PruneExpiredBuckets(nowUtc);
                }

                return new IncidentRecordResult(passport.IncidentId, IsCoalescedDuplicate: false, OccurrenceCount: 1);
            }
            finally
            {
                _dbLock.Release();
            }
        }

        public static async Task UpdateEnrichmentAsync(
            string incidentId,
            IncidentPassport updatedPassport,
            CancellationToken cancellationToken = default)
        {
            if (!_initialized || string.IsNullOrWhiteSpace(incidentId))
                return;

            string passportJson = JsonSerializer.Serialize(updatedPassport, _jsonOptions);
            await _dbLock.WaitAsync(cancellationToken);
            try
            {
                EnsureWriteConnectionOpenLocked();
                using var cmd = _writeConn!.CreateCommand();
                cmd.CommandText = @"
UPDATE incidents
SET enrichment_status = @status,
    mitre_technique = @mitre,
    risk_score = MAX(risk_score, @risk),
    ai_verdict = @aiVerdict,
    ai_confidence = @aiConfidence,
    passport_json = @json
WHERE incident_id = @id;";
                cmd.Parameters.AddWithValue("@status", updatedPassport.EnrichmentStatus);
                cmd.Parameters.AddWithValue("@mitre", updatedPassport.AiDecision?.MitreTechnique ?? "NONE");
                cmd.Parameters.AddWithValue("@risk", Math.Max(updatedPassport.CumulativeRiskScore, updatedPassport.AiDecision?.RiskScore ?? 0));
                cmd.Parameters.AddWithValue("@aiVerdict", updatedPassport.AiDecision?.Verdict ?? "");
                cmd.Parameters.AddWithValue("@aiConfidence", updatedPassport.AiDecision?.Confidence ?? 0);
                cmd.Parameters.AddWithValue("@json", passportJson);
                cmd.Parameters.AddWithValue("@id", incidentId);

                await cmd.ExecuteNonQueryAsync(cancellationToken);
            }
            finally
            {
                _dbLock.Release();
            }
        }

        public static async Task UpdateQuarantineStateAsync(
            string incidentId,
            IncidentPassport updatedPassport,
            CancellationToken cancellationToken = default)
        {
            if (!_initialized || string.IsNullOrWhiteSpace(incidentId))
                return;

            string passportJson = JsonSerializer.Serialize(updatedPassport, _jsonOptions);
            await _dbLock.WaitAsync(cancellationToken);
            try
            {
                EnsureWriteConnectionOpenLocked();
                using var cmd = _writeConn!.CreateCommand();
                cmd.CommandText = @"
UPDATE incidents
SET quarantine_state = @quarState,
    passport_json = @json
WHERE incident_id = @id;";
                cmd.Parameters.AddWithValue("@quarState", string.IsNullOrWhiteSpace(updatedPassport.QuarantineState) ? "NONE" : updatedPassport.QuarantineState);
                cmd.Parameters.AddWithValue("@json", passportJson);
                cmd.Parameters.AddWithValue("@id", incidentId);

                await cmd.ExecuteNonQueryAsync(cancellationToken);
            }
            finally
            {
                _dbLock.Release();
            }
        }

        public static List<IncidentSummaryRow> ListRecentIncidents(int limit = 30)
        {
            var result = new List<IncidentSummaryRow>();
            if (!_initialized || !File.Exists(_dbPath))
                return result;

            try
            {
                using var conn = OpenReadConnection();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = @"
SELECT incident_id, event_type, deterministic_verdict, deterministic_rule,
       parent_name, process_name, mitre_technique, risk_score,
       occurrence_count, first_seen_utc, last_seen_utc, enrichment_status
FROM incidents
ORDER BY last_seen_utc DESC
LIMIT @limit;";
                cmd.Parameters.AddWithValue("@limit", Math.Clamp(limit, 1, 200));

                using SqliteDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    result.Add(new IncidentSummaryRow(
                        IncidentId: reader.GetString(0),
                        EventType: reader.GetString(1),
                        DeterministicVerdict: reader.GetString(2),
                        DeterministicRule: reader.GetString(3),
                        ParentName: reader.GetString(4),
                        ProcessName: reader.GetString(5),
                        MitreTechnique: reader.GetString(6),
                        RiskScore: reader.GetInt32(7),
                        OccurrenceCount: reader.GetInt32(8),
                        FirstSeenUtc: reader.GetString(9),
                        LastSeenUtc: reader.GetString(10),
                        EnrichmentStatus: reader.GetString(11)));
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORE-WARN] ListRecentIncidents: {ex.Message}");
            }

            return result;
        }

        public static string? GetIncidentPassportJson(string incidentId)
        {
            if (!_initialized || string.IsNullOrWhiteSpace(incidentId) || !File.Exists(_dbPath))
                return null;

            try
            {
                using var conn = OpenReadConnection();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "SELECT passport_json FROM incidents WHERE incident_id = @id LIMIT 1;";
                cmd.Parameters.AddWithValue("@id", incidentId);
                return cmd.ExecuteScalar() as string;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORE-WARN] GetIncidentPassportJson ({incidentId}): {ex.Message}");
                return null;
            }
        }

        public static long GetTotalIncidentCount()
        {
            if (!_initialized || !File.Exists(_dbPath))
                return 0;

            try
            {
                using var conn = OpenReadConnection();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM incidents;";
                object? val = cmd.ExecuteScalar();
                return val is long l ? l : 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORE-WARN] GetTotalIncidentCount: {ex.Message}");
                return 0;
            }
        }

        private static SqliteConnection OpenReadConnection()
        {
            var conn = new SqliteConnection(_readConnectionString);
            conn.Open();
            using var pragma = conn.CreateCommand();
            pragma.CommandText = "PRAGMA busy_timeout = 5000;";
            pragma.ExecuteNonQuery();
            return conn;
        }

        public static async Task<int> RunRetentionSweepAsync(CancellationToken cancellationToken = default)
        {
            if (!_initialized)
                return 0;

            DateTime nowUtc = DateTime.UtcNow;
            string suspiciousCutoff = nowUtc.Subtract(SuspiciousRetention).ToString("O");
            string criticalCutoff = nowUtc.Subtract(CriticalRetention).ToString("O");

            await _dbLock.WaitAsync(cancellationToken);
            try
            {
                if (!_initialized)
                    return 0;

                EnsureWriteConnectionOpenLocked();
                int totalDeleted = 0;

                using (var delOld = _writeConn!.CreateCommand())
                {
                    delOld.CommandText = @"
DELETE FROM incidents
WHERE (deterministic_verdict != 'CRITICAL' AND last_seen_utc < @suspCutoff)
   OR (deterministic_verdict = 'CRITICAL' AND last_seen_utc < @critCutoff);";
                    delOld.Parameters.AddWithValue("@suspCutoff", suspiciousCutoff);
                    delOld.Parameters.AddWithValue("@critCutoff", criticalCutoff);
                    totalDeleted += await delOld.ExecuteNonQueryAsync(cancellationToken);
                }

                // Квота размера БД учитывает и основной файл, и -wal.
                // Квота НИКОГДА не удаляет CRITICAL-инциденты (защита улик от alert-flood DoS).
                string walPath = _dbPath + "-wal";
                long dbBytes = File.Exists(_dbPath) ? new FileInfo(_dbPath).Length : 0;
                long walBytes = File.Exists(walPath) ? new FileInfo(walPath).Length : 0;
                if ((dbBytes + walBytes) > MaxDatabaseSizeBytes)
                {
                    using var delQuota = _writeConn!.CreateCommand();
                    delQuota.CommandText = @"
DELETE FROM incidents
WHERE incident_id IN (
    SELECT incident_id FROM incidents
    WHERE deterministic_verdict != 'CRITICAL'
    ORDER BY last_seen_utc ASC
    LIMIT (SELECT MAX(100, COUNT(*) / 5) FROM incidents WHERE deterministic_verdict != 'CRITICAL')
);";
                    totalDeleted += await delQuota.ExecuteNonQueryAsync(cancellationToken);
                }

                if (totalDeleted > 0 || walBytes >= WalCheckpointThresholdBytes)
                {
                    using var maintCmd = _writeConn!.CreateCommand();
                    maintCmd.CommandText = "PRAGMA incremental_vacuum(256); PRAGMA wal_checkpoint(TRUNCATE);";
                    await maintCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                PruneExpiredBuckets(nowUtc);
                return totalDeleted;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORE-WARN] RunRetentionSweepAsync: {ex.Message}");
                return 0;
            }
            finally
            {
                _dbLock.Release();
            }
        }

        public static void Shutdown()
        {
            if (!_initialized)
                return;

            _dbLock.Wait();
            try
            {
                if (_writeConn != null)
                {
                    try
                    {
                        using var cmd = _writeConn.CreateCommand();
                        cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
                        cmd.ExecuteNonQuery();
                    }
                    catch
                    {
                        // Игнорируем ошибку чекпоинта при аварийном выходе.
                    }

                    _writeConn.Dispose();
                    _writeConn = null;
                }
            }
            finally
            {
                _initialized = false;
                _dbLock.Release();
            }
        }

        private static void EnsureWriteConnectionOpenLocked()
        {
            if (_writeConn != null && _writeConn.State == System.Data.ConnectionState.Open)
                return;

            _writeConn?.Dispose();
            _writeConn = new SqliteConnection(_connectionString);
            _writeConn.Open();
        }

        private static void PruneExpiredBuckets(DateTime nowUtc)
        {
            foreach (var kv in _activeBuckets)
            {
                if ((nowUtc - kv.Value.LastSeenUtc) > CoalescingWindow)
                    _activeBuckets.TryRemove(kv.Key, out _);
            }

            // Защита от O(N^2) DoS при шторме >MaxActiveBuckets уникальных ключей внутри 15-минутного окна.
            if (_activeBuckets.Count > MaxActiveBuckets)
            {
                int targetCount = (MaxActiveBuckets * 3) / 4;
                int toEvict = _activeBuckets.Count - targetCount;
                foreach (var kv in System.Linq.Enumerable.Take(
                    System.Linq.Enumerable.OrderBy(_activeBuckets, x => x.Value.LastSeenUtc),
                    toEvict))
                {
                    _activeBuckets.TryRemove(kv.Key, out _);
                }
            }
        }

        private static void EnsureSchemaColumnsLocked()
        {
            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var pragmaCmd = _writeConn!.CreateCommand())
            {
                pragmaCmd.CommandText = "PRAGMA table_info(incidents);";
                using SqliteDataReader reader = pragmaCmd.ExecuteReader();
                while (reader.Read())
                {
                    existing.Add(reader.GetString(1));
                }
            }

            (string Name, string Definition)[] migrations =
            {
                ("level1_route", "TEXT NOT NULL DEFAULT 'NONE'"),
                ("level2_score", "REAL"),
                ("level2_risk_band", "TEXT NOT NULL DEFAULT 'NONE'"),
                ("ai_confidence", "INTEGER NOT NULL DEFAULT 0"),
                ("quarantine_state", "TEXT NOT NULL DEFAULT 'NONE'"),
                ("policy_action", "TEXT NOT NULL DEFAULT ''")
            };

            foreach (var (name, def) in migrations)
            {
                if (existing.Contains(name))
                    continue;

                using var alterCmd = _writeConn!.CreateCommand();
                alterCmd.CommandText = $"ALTER TABLE incidents ADD COLUMN {name} {def};";
                alterCmd.ExecuteNonQuery();
            }
        }

        private static string BuildAggregationKey(IncidentPassport passport)
        {
            string targetKey;
            if (passport.EventType == "Network")
            {
                // Для базовых некритичных сетевых правил GreyZone (VPN/CDN/P2P-демоны с десятками IP)
                // агрегируем по бинарнику (SHA-256 + правило), сохраняя детализацию IP:Port для CRITICAL и скомпрометированных процессов.
                bool isBaselineNetworkNoiseRule =
                    (string.Equals(passport.Level1Route, "GreyZone", StringComparison.Ordinal) &&
                     (string.Equals(passport.DeterministicRule, "NET_UNSIGNED_TRUSTED_DIR", StringComparison.Ordinal) ||
                      string.Equals(passport.DeterministicRule, "NET_UNSIGNED_USERSPACE", StringComparison.Ordinal))) ||
                    string.Equals(passport.DeterministicRule, "CORR_RISK_THRESHOLD_EXCEEDED", StringComparison.Ordinal);

                targetKey = isBaselineNetworkNoiseRule
                    ? (string.Equals(passport.DeterministicRule, "CORR_RISK_THRESHOLD_EXCEEDED", StringComparison.Ordinal)
                        ? "NET_CORR_ESCALATION"
                        : "NET_BINARY_EGRESS")
                    : $"{passport.DestinationIp}:{passport.DestinationPort}";
            }
            else if (passport.EventType == "Memory")
            {
                // Для массового скана некритичных процессов (RAM-оптимизаторы, мониторинг процессов)
                // агрегируем по источнику и маске доступа, сохраняя детализацию TargetProcessName
                // для критичных целей (LSASS/CSRSS/winlogon), оболочки и self-defense.
                bool isSweepAggregatableRule =
                    string.Equals(passport.DeterministicRule, "MEM_BROAD_PROCESS_SWEEP", StringComparison.Ordinal) ||
                    string.Equals(passport.DeterministicRule, "MEM_SUSPICIOUS_WRITE_ACCESS", StringComparison.Ordinal) ||
                    string.Equals(passport.DeterministicRule, "MEM_BROWSER_CRED_READ", StringComparison.Ordinal) ||
                    (string.Equals(passport.DeterministicRule, "MEM_UNBACKED_CALLTRACE_ACCESS", StringComparison.Ordinal) &&
                     !string.Equals(passport.Level1Route, "CriticalImmediate", StringComparison.Ordinal));

                targetKey = isSweepAggregatableRule
                    ? $"MEM_SWEEP|{passport.GrantedAccess}"
                    : $"{passport.TargetProcessName}|{passport.GrantedAccess}";
            }
            else
            {
                targetKey = passport.ImagePath.ToLowerInvariant();
            }

            return $"{passport.SensorMode}|{passport.EventType}|{passport.Level1Route}|{passport.Level2RiskBand}|{passport.DeterministicRule}|{passport.ProcessName}|{passport.ChildSha256}|{passport.ParentSha256}|{targetKey}";
        }
    }
}
