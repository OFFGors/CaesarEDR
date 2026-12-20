using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace CaesarSensor.Detection
{
    internal readonly record struct RiskSnapshot(
        int TotalScore,
        List<string> Chain,
        bool CrossedThresholdNow,
        bool HasSideloadedDll,
        bool HasVulnerableParent,
        int FileCreateCount10s = 0,
        int FileDeleteCount10s = 0,
        int ChildSpawnCount60s = 0,
        int UniqueExternalIpCount = 0,
        bool HasInheritedParentRisk = false,
        bool HasCanaryHit = false,
        bool HasRawIpNoDns = false,
        bool HasRegistryPersistence = false,
        bool IsSelfReferencingPersistence = false,
        bool HasStartupPersistence = false,
        bool HasCrossProcessTerminate = false,
        bool HasMemoryTamperOrAccess = false,
        bool HasDiscoveryBurst = false,
        bool HasEvasionDelete = false,
        bool HasFilelessDotNet = false,
        bool HasSuspiciousScriptBlock = false,
        bool HasStagingExecDrop = false,
        bool HasArchiveStaging = false,
        bool HasRansomwareVelocity = false,
        bool HasSuspiciousDns = false)
    {
        public bool HasSevereBehavioralAnomaly =>
            HasSideloadedDll ||
            HasCanaryHit ||
            HasRansomwareVelocity ||
            HasCrossProcessTerminate ||
            HasMemoryTamperOrAccess ||
            HasFilelessDotNet ||
            HasSuspiciousScriptBlock ||
            HasRegistryPersistence ||
            HasStartupPersistence ||
            HasSuspiciousDns ||
            HasDiscoveryBurst;
    }

    internal readonly record struct DiscoveryBurstResult(
        bool Triggered,
        int UniqueToolCount,
        List<string> Tools,
        int TargetPid,
        string TargetImagePath,
        RiskSnapshot Snapshot);

    internal readonly record struct DnsQueryObservation(
        string QueryName,
        string QueryResults,
        DateTime TimestampUtc,
        double LabelEntropy,
        bool SuspiciousTld,
        bool IsTunnelLike = false);

    internal readonly record struct ProcessTerminateAttempt(
        int SourcePid,
        DateTime SourceStartTimeUtc,
        string SourceImagePath,
        string SourceSha256,
        string SourceTrustTier,
        int TargetPid,
        string TargetProcessName,
        string TargetImagePath,
        string GrantedAccess,
        DateTime TimestampUtc);

    /// <summary>
    /// Экземплярный корреляционный движок накопления поведенческого риска (Process-Tree Risk Scoring)
    /// и per-PID кольцевого буфера недавних DNS-запросов для обогащения сетевой телеметрии.
    /// </summary>
    internal sealed class ProcessRiskTracker
    {
        public const int KillThreshold = 100;
        private const int DiscoveryBurstThreshold = 3;
        private const int MaxProfiles = 4096;
        private const int MaxDnsRingPerPid = 16;
        private const int MaxDnsTrackedPids = 4096;
        private static readonly TimeSpan DiscoveryBurstWindow = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan FileVelocityWindow = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan ChildSpawnWindow = TimeSpan.FromSeconds(60);
        private const int MaxVelocitySamples = 64;
        private const int MaxTrackedExternalIps = 32;
        private static readonly TimeSpan StaleProfileTtl = TimeSpan.FromMinutes(30);
        private static readonly TimeSpan HighRiskStaleProfileTtl = TimeSpan.FromHours(4);
        private static readonly TimeSpan RiskDecayHalfLife = TimeSpan.FromMinutes(20);
        private const int HighRiskProtectionThreshold = 50;
        private static readonly TimeSpan DnsQueryTtl = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan TerminateCorrelationWindow = TimeSpan.FromSeconds(5);

        private static readonly HashSet<string> NonDecayingCategories = new(StringComparer.Ordinal)
        {
            "HONEYPOT_CANARY_READ",
            "HONEYPOT_CANARY_TAMPER",
            "MEM_PROCESS_TAMPERING",
            "SIDELOAD_UNSIGNED_DLL",
            "PROC_SHELL_TERMINATE_ATTEMPT",
            "CORR_CONFIRMED_PROCESS_TERMINATE",
            "RANSOMWARE_IO_VELOCITY",
            "PERSIST_REGISTRY_RUN",
            "PERSIST_REGISTRY_HIJACK",
            "PERSIST_SELF_STAGING_RUN",
            "PERSIST_STARTUP_FILE",
            "PERSIST_CLI_COMMAND"
        };

        private static readonly HashSet<string> SuspiciousTlds = new(StringComparer.OrdinalIgnoreCase)
        {
            ".top", ".xyz", ".sbs", ".shop", ".cfd", ".icu", ".tk", ".pw", ".su", ".click", ".gq", ".ml", ".ga", ".cf", ".onion"
        };

        private sealed class RiskContribution
        {
            public string Category { get; }
            public int Points { get; }
            public string Detail { get; }
            public DateTime TimestampUtc { get; }

            public RiskContribution(string category, int points, string detail, DateTime timestampUtc)
            {
                Category = category;
                Points = points;
                Detail = detail;
                TimestampUtc = timestampUtc;
            }
        }

        private sealed class ProcessRiskProfile
        {
            public int Pid { get; }
            public DateTime StartTimeUtc { get; }
            public int ParentPid { get; }
            public DateTime? ParentStartTimeUtc { get; set; }
            public string ParentName { get; set; }
            public string ParentImagePath { get; set; }
            public bool HasVulnerableParent { get; set; }
            public string ImagePath { get; }
            public string Sha256 { get; }
            public string TrustTier { get; }
            public DateTime LastUpdatedUtc { get; set; }
            public DateTime? ExitedUtc { get; set; }
            public object SyncLock { get; } = new();
            public Dictionary<string, RiskContribution> Categories { get; } = new(StringComparer.Ordinal);
            public Dictionary<string, DateTime> DiscoveryToolsWindow { get; } = new(StringComparer.OrdinalIgnoreCase);
            public Queue<DateTime> FileCreateWindow { get; } = new();
            public Queue<DateTime> FileDeleteWindow { get; } = new();
            public Queue<DateTime> ChildSpawnWindow { get; } = new();
            public HashSet<string> UniqueExternalIps { get; } = new(StringComparer.OrdinalIgnoreCase);
            public HashSet<string> RecentCreatedTempFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
            public Dictionary<int, DateTime> RecentMemorySweepTargets { get; } = new();
            public int TotalScore { get; set; }
            public bool EscalatedToCritical { get; set; }
            public int LastEscalatedCategoryCount { get; set; }
            public DateTime LastEscalationUtc { get; set; }

            public ProcessRiskProfile(
                int pid,
                DateTime startTimeUtc,
                int parentPid,
                DateTime? parentStartTimeUtc,
                string parentName,
                string parentImagePath,
                bool hasVulnerableParent,
                string imagePath,
                string sha256,
                string trustTier,
                DateTime nowUtc)
            {
                Pid = pid;
                StartTimeUtc = startTimeUtc;
                ParentPid = parentPid;
                ParentStartTimeUtc = parentStartTimeUtc;
                ParentName = parentName;
                ParentImagePath = parentImagePath;
                HasVulnerableParent = hasVulnerableParent;
                ImagePath = imagePath;
                Sha256 = sha256;
                TrustTier = trustTier;
                LastUpdatedUtc = nowUtc;
            }
        }

        private sealed class ProcessDnsRing
        {
            public string ImagePath { get; set; }
            public DateTime LastUpdatedUtc { get; set; }
            public object SyncLock { get; } = new();
            public List<DnsQueryObservation> Entries { get; } = new(MaxDnsRingPerPid);

            public ProcessDnsRing(string imagePath, DateTime nowUtc)
            {
                ImagePath = imagePath;
                LastUpdatedUtc = nowUtc;
            }
        }

        private readonly record struct OwnedTempSubdirEntry(
            string SubdirPrefix,
            string OwnerSha256,
            string OwnerImagePath,
            DateTime OwnerStartTimeUtc,
            DateTime LastSeenUtc);

        private static readonly TimeSpan OwnedTempSubdirTtl = TimeSpan.FromMinutes(30);
        private static readonly TimeSpan MemorySweepWindow = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan RecentDropTtl = TimeSpan.FromMinutes(30);

        private readonly Func<DateTime> _utcClock;
        private readonly ConcurrentDictionary<int, ProcessRiskProfile> _profiles = new();
        private readonly ConcurrentDictionary<int, ProcessDnsRing> _dnsRings = new();
        private readonly ConcurrentDictionary<int, ProcessTerminateAttempt> _recentTerminateAttemptsByTargetPid = new();
        private readonly ConcurrentDictionary<string, OwnedTempSubdirEntry> _ownedTempSubdirs = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, (string OwnerSha256, DateTime SeenUtc)> _ownedTempSubdirFiles = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _recentlyDroppedStagingFiles = new(StringComparer.OrdinalIgnoreCase);

        public ProcessRiskTracker(Func<DateTime>? utcClock = null)
        {
            _utcClock = utcClock ?? (() => DateTime.UtcNow);
        }

        public bool RecordDnsQuery(
            int pid,
            string normalizedImagePath,
            string queryName,
            string queryResults,
            out string anomalyReason)
        {
            anomalyReason = "";
            if (pid <= 4 || string.IsNullOrWhiteSpace(queryName))
                return false;

            DateTime nowUtc = _utcClock();
            string cleanQuery = queryName.Trim().TrimEnd('.');
            if (cleanQuery.Length == 0)
                return false;

            double entropy = ComputeFirstLabelEntropy(cleanQuery);
            bool suspTld = HasSuspiciousTld(cleanQuery);
            bool isCloudInfra = IsKnownCloudOrOsInfrastructureDomain(cleanQuery);
            bool rawTunnelLike = IsDnsTunnelLike(cleanQuery, entropy);
            bool rawDgaLike = entropy >= 3.85 && GetFirstLabelLength(cleanQuery) >= 12;

            int distinctHighEntropyForBase = 0;
            bool tunnelLike = rawTunnelLike;
            bool dgaLike = rawDgaLike;

            var obs = new DnsQueryObservation(cleanQuery, queryResults ?? "", nowUtc, entropy, suspTld, rawTunnelLike);

            ProcessDnsRing ring = _dnsRings.GetOrAdd(pid, _ => new ProcessDnsRing(normalizedImagePath, nowUtc));
            lock (ring.SyncLock)
            {
                if (!string.Equals(ring.ImagePath, normalizedImagePath, StringComparison.OrdinalIgnoreCase))
                {
                    ring.Entries.Clear();
                    ring.ImagePath = normalizedImagePath;
                }

                ring.LastUpdatedUtc = nowUtc;
                ring.Entries.Add(obs);
                if (ring.Entries.Count > MaxDnsRingPerPid)
                    ring.Entries.RemoveAt(0);

                if (isCloudInfra && (rawTunnelLike || rawDgaLike))
                {
                    DateTime cutoff = nowUtc - DnsQueryTtl;
                    string baseSuffix = ExtractBaseTwoLabels(cleanQuery);
                    distinctHighEntropyForBase = ring.Entries
                        .Where(e => e.TimestampUtc >= cutoff &&
                                    (e.IsTunnelLike || e.LabelEntropy >= 3.85) &&
                                    string.Equals(ExtractBaseTwoLabels(e.QueryName), baseSuffix, StringComparison.OrdinalIgnoreCase))
                        .Select(e => e.QueryName)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Count();
                }
            }

            // На известных облачных/ОС-доменах (*.run.app, *.azure.net, *.googleapis.com и т.д.)
            // одиночный длинный поддомен с ID проекта/ключа — штатный трафик; туннелем считаем серию >=4 разных поддоменов.
            if (isCloudInfra && !suspTld && distinctHighEntropyForBase < 4)
            {
                tunnelLike = false;
                dgaLike = false;
            }

            if (_dnsRings.Count > MaxDnsTrackedPids)
            {
                DateTime cutoff = nowUtc - DnsQueryTtl;
                foreach (var kv in _dnsRings)
                {
                    if (kv.Value.LastUpdatedUtc < cutoff)
                        _dnsRings.TryRemove(kv.Key, out _);
                }
            }

            if (tunnelLike)
            {
                anomalyReason = $"DNS-туннель/высокоэнтропийный поддомен (len={cleanQuery.Length}, H={entropy:F2}): {cleanQuery}";
                return true;
            }

            if (dgaLike)
            {
                anomalyReason = $"Подозрительный DGA-домен (H={entropy:F2}): {cleanQuery}";
                return true;
            }

            if (suspTld)
            {
                anomalyReason = $"Подозрительный TLD в DNS-запросе: {cleanQuery}";
                return true;
            }

            return false;
        }

        public void RecordProcessTerminateAccess(
            int sourcePid,
            DateTime sourceStartTimeUtc,
            string sourceImagePath,
            string sourceSha256,
            string sourceTrustTier,
            int targetPid,
            string targetProcessName,
            string targetImagePath,
            string grantedAccess)
        {
            if (sourcePid <= 4 || targetPid <= 4 || sourcePid == targetPid)
                return;

            DateTime nowUtc = _utcClock();
            _recentTerminateAttemptsByTargetPid[targetPid] = new ProcessTerminateAttempt(
                sourcePid,
                sourceStartTimeUtc,
                sourceImagePath,
                sourceSha256,
                sourceTrustTier,
                targetPid,
                targetProcessName,
                targetImagePath,
                grantedAccess,
                nowUtc);

            if (_recentTerminateAttemptsByTargetPid.Count > 1024)
            {
                DateTime cutoff = nowUtc - TerminateCorrelationWindow;
                foreach (var kv in _recentTerminateAttemptsByTargetPid)
                {
                    if (kv.Value.TimestampUtc < cutoff)
                        _recentTerminateAttemptsByTargetPid.TryRemove(kv.Key, out _);
                }
            }
        }

        public bool TryConsumeRecentProcessTerminateAttempt(int terminatedPid, out ProcessTerminateAttempt attempt)
        {
            attempt = default;
            if (terminatedPid <= 4 || !_recentTerminateAttemptsByTargetPid.TryRemove(terminatedPid, out ProcessTerminateAttempt found))
                return false;

            DateTime nowUtc = _utcClock();
            if ((nowUtc - found.TimestampUtc) > TerminateCorrelationWindow)
                return false;

            attempt = found;
            return true;
        }

        public (IReadOnlyList<string> Domains, bool HasSuspiciousQuery) GetRecentDnsContext(int pid, string normalizedImagePath)
        {
            if (pid <= 4 || !_dnsRings.TryGetValue(pid, out ProcessDnsRing? ring))
                return (Array.Empty<string>(), false);

            DateTime cutoff = _utcClock() - DnsQueryTtl;
            lock (ring.SyncLock)
            {
                if (!string.Equals(ring.ImagePath, normalizedImagePath, StringComparison.OrdinalIgnoreCase))
                    return (Array.Empty<string>(), false);

                var recent = ring.Entries
                    .Where(e => e.TimestampUtc >= cutoff)
                    .ToList();

                if (recent.Count == 0)
                    return (Array.Empty<string>(), false);

                bool susp = recent.Any(e =>
                    e.SuspiciousTld ||
                    (!IsKnownCloudOrOsInfrastructureDomain(e.QueryName) && (e.IsTunnelLike || e.LabelEntropy >= 3.8)));
                var domains = recent
                    .Select(e => e.QueryName)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .TakeLast(8)
                    .ToList();

                return (domains, susp);
            }
        }

        public void RecordChildSpawnOnParent(int parentPid, DateTime? parentStartTimeUtc)
        {
            if (parentPid <= 4 || !_profiles.TryGetValue(parentPid, out ProcessRiskProfile? parentProfile))
                return;

            if (parentStartTimeUtc.HasValue &&
                Math.Abs((parentProfile.StartTimeUtc - parentStartTimeUtc.Value).TotalMilliseconds) > 50)
            {
                return;
            }

            DateTime nowUtc = _utcClock();
            lock (parentProfile.SyncLock)
            {
                PruneQueue(parentProfile.ChildSpawnWindow, nowUtc - ChildSpawnWindow);
                if (parentProfile.ChildSpawnWindow.Count < MaxVelocitySamples)
                    parentProfile.ChildSpawnWindow.Enqueue(nowUtc);
                parentProfile.LastUpdatedUtc = nowUtc;
            }
        }

        public void RecordExternalDestinationIp(int pid, DateTime startTimeUtc, string imagePath, string sha256, string trustTier, string destIp)
        {
            if (pid <= 4 || string.IsNullOrWhiteSpace(destIp))
                return;

            ProcessRiskProfile profile = GetOrCreateProfile(pid, startTimeUtc, 0, null, imagePath, sha256, trustTier, false, "", "");
            DateTime nowUtc = _utcClock();
            lock (profile.SyncLock)
            {
                profile.LastUpdatedUtc = nowUtc;
                if (profile.UniqueExternalIps.Count < MaxTrackedExternalIps)
                    profile.UniqueExternalIps.Add(destIp);
            }
        }

        public (int Creates10s, int Deletes10s) RecordFileIoActivity(
            int pid,
            DateTime startTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            bool isDelete)
        {
            if (pid <= 4)
                return (0, 0);

            ProcessRiskProfile profile = GetOrCreateProfile(pid, startTimeUtc, 0, null, imagePath, sha256, trustTier, false, "", "");
            DateTime nowUtc = _utcClock();
            DateTime cutoff = nowUtc - FileVelocityWindow;
            lock (profile.SyncLock)
            {
                profile.LastUpdatedUtc = nowUtc;
                PruneQueue(profile.FileCreateWindow, cutoff);
                PruneQueue(profile.FileDeleteWindow, cutoff);

                Queue<DateTime> target = isDelete ? profile.FileDeleteWindow : profile.FileCreateWindow;
                if (target.Count < MaxVelocitySamples)
                    target.Enqueue(nowUtc);

                return (profile.FileCreateWindow.Count, profile.FileDeleteWindow.Count);
            }
        }

        private static void PruneQueue(Queue<DateTime> queue, DateTime cutoffUtc)
        {
            while (queue.Count > 0 && queue.Peek() < cutoffUtc)
                queue.Dequeue();
        }

        public void EnsureProfile(
            int pid,
            DateTime startTimeUtc,
            int parentPid,
            DateTime? parentStartTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            bool hasVulnerableParent = false,
            string parentName = "",
            string parentImagePath = "")
        {
            if (pid <= 4) return;
            GetOrCreateProfile(pid, startTimeUtc, parentPid, parentStartTimeUtc, imagePath, sha256, trustTier, hasVulnerableParent, parentName, parentImagePath);
        }

        public RiskSnapshot RecordBehavior(
            int pid,
            DateTime startTimeUtc,
            int parentPid,
            DateTime? parentStartTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            string category,
            int points,
            string detail,
            bool hasVulnerableParent = false,
            string parentName = "",
            string parentImagePath = "")
        {
            if (pid <= 4 || points <= 0)
                return new RiskSnapshot(0, new List<string>(), false, false, false);

            ProcessRiskProfile profile = GetOrCreateProfile(
                pid, startTimeUtc, parentPid, parentStartTimeUtc, imagePath, sha256, trustTier, hasVulnerableParent, parentName, parentImagePath);

            DateTime nowUtc = _utcClock();
            lock (profile.SyncLock)
            {
                profile.LastUpdatedUtc = nowUtc;
                if (hasVulnerableParent)
                    profile.HasVulnerableParent = true;
                if (!string.IsNullOrWhiteSpace(parentName) && string.IsNullOrWhiteSpace(profile.ParentName))
                    profile.ParentName = parentName;
                if (!string.IsNullOrWhiteSpace(parentImagePath) && string.IsNullOrWhiteSpace(profile.ParentImagePath))
                    profile.ParentImagePath = parentImagePath;
                if (parentStartTimeUtc.HasValue && !profile.ParentStartTimeUtc.HasValue)
                    profile.ParentStartTimeUtc = parentStartTimeUtc;

                if (!profile.Categories.ContainsKey(category))
                {
                    profile.Categories[category] = new RiskContribution(category, points, detail, nowUtc);
                }

                int effectiveScore = RecalculateScoreLocked(profile, nowUtc);
                bool crossedNow = !profile.EscalatedToCritical && effectiveScore >= KillThreshold;
                if (crossedNow)
                    profile.EscalatedToCritical = true;

                return BuildSnapshotLocked(profile, crossedNow);
            }
        }

        public DiscoveryBurstResult RecordDiscoveryToolWithGrandparentPropagation(
            int parentPid,
            DateTime? parentStartTimeUtc,
            string parentName,
            string parentImagePath,
            string parentSha256,
            string parentTrustTier,
            bool parentIsVulnerableOrUnsigned,
            string toolName,
            DateTime nowUtc,
            IReadOnlySet<string> nonAggregatingGrandparents)
        {
            DiscoveryBurstResult direct = RecordDiscoveryToolOnParent(
                parentPid, parentStartTimeUtc, parentImagePath, parentSha256, parentTrustTier,
                parentIsVulnerableOrUnsigned, toolName, nowUtc);

            DiscoveryBurstResult grandparentResult = default;
            if (string.Equals(parentName, "cmd.exe", StringComparison.OrdinalIgnoreCase) &&
                _profiles.TryGetValue(parentPid, out ProcessRiskProfile? parentProfile) &&
                parentProfile.ParentPid > 4 &&
                !string.IsNullOrWhiteSpace(parentProfile.ParentImagePath))
            {
                string gpName = Path.GetFileName(parentProfile.ParentImagePath);
                bool excludedGrandparent = nonAggregatingGrandparents.Contains(gpName);

                if (!excludedGrandparent)
                {
                    grandparentResult = RecordDiscoveryToolOnParent(
                        parentProfile.ParentPid,
                        parentProfile.ParentStartTimeUtc,
                        parentProfile.ParentImagePath,
                        "",
                        "Microsoft",
                        parentProfile.HasVulnerableParent,
                        toolName,
                        nowUtc);
                }
            }

            if (direct.Triggered)
                return direct;

            if (grandparentResult.Triggered)
                return grandparentResult;

            return direct;
        }

        public DiscoveryBurstResult RecordDiscoveryToolOnParent(
            int parentPid,
            DateTime? parentStartTimeUtc,
            string parentImagePath,
            string parentSha256,
            string parentTrustTier,
            bool parentIsVulnerableOrUnsigned,
            string toolName,
            DateTime nowUtc)
        {
            if (parentPid <= 4 || string.IsNullOrWhiteSpace(parentImagePath) || string.IsNullOrWhiteSpace(toolName))
                return default;

            ProcessRiskProfile? profile = null;
            if (!parentStartTimeUtc.HasValue &&
                _profiles.TryGetValue(parentPid, out ProcessRiskProfile? existing) &&
                string.Equals(existing.ImagePath, parentImagePath, StringComparison.OrdinalIgnoreCase))
            {
                lock (existing.SyncLock)
                {
                    if ((nowUtc - existing.LastUpdatedUtc) <= DiscoveryBurstWindow)
                        profile = existing;
                }
            }

            profile ??= GetOrCreateProfile(
                parentPid,
                parentStartTimeUtc ?? nowUtc,
                0,
                null,
                parentImagePath,
                parentSha256,
                parentTrustTier,
                parentIsVulnerableOrUnsigned,
                "",
                "");

            lock (profile.SyncLock)
            {
                DateTime cutoff = nowUtc - DiscoveryBurstWindow;
                var expiredKeys = new List<string>();
                foreach (var kv in profile.DiscoveryToolsWindow)
                {
                    if (kv.Value < cutoff)
                        expiredKeys.Add(kv.Key);
                }
                foreach (string key in expiredKeys)
                    profile.DiscoveryToolsWindow.Remove(key);

                profile.DiscoveryToolsWindow[toolName] = nowUtc;
                profile.LastUpdatedUtc = nowUtc;

                int count = profile.DiscoveryToolsWindow.Count;
                var tools = profile.DiscoveryToolsWindow.Keys.OrderBy(t => t, StringComparer.OrdinalIgnoreCase).ToList();

                if (count >= DiscoveryBurstThreshold && !profile.Categories.ContainsKey("RECON_DISCOVERY_BURST"))
                {
                    int points = (parentIsVulnerableOrUnsigned || profile.HasVulnerableParent ||
                                  string.Equals(profile.TrustTier, "Unsigned", StringComparison.Ordinal))
                        ? 45
                        : 35;

                    profile.Categories["RECON_DISCOVERY_BURST"] = new RiskContribution(
                        "RECON_DISCOVERY_BURST",
                        points,
                        $"Серийная разведка ({count} утилит за 60с): {string.Join(", ", tools)}",
                        nowUtc);

                    int effectiveScore = RecalculateScoreLocked(profile, nowUtc);
                    bool crossedNow = !profile.EscalatedToCritical && effectiveScore >= KillThreshold;
                    if (crossedNow)
                        profile.EscalatedToCritical = true;

                    return new DiscoveryBurstResult(
                        Triggered: true,
                        UniqueToolCount: count,
                        Tools: tools,
                        TargetPid: profile.Pid,
                        TargetImagePath: profile.ImagePath,
                        Snapshot: BuildSnapshotLocked(profile, crossedNow));
                }

                return new DiscoveryBurstResult(
                    Triggered: false,
                    UniqueToolCount: count,
                    Tools: tools,
                    TargetPid: profile.Pid,
                    TargetImagePath: profile.ImagePath,
                    Snapshot: BuildSnapshotLocked(profile, crossedNow: false));
            }
        }

        public RiskSnapshot GetSnapshot(int pid, DateTime startTimeUtc)
        {
            if (!_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return new RiskSnapshot(0, new List<string>(), false, false, false);

            if (Math.Abs((profile.StartTimeUtc - startTimeUtc).TotalMilliseconds) > 50)
                return new RiskSnapshot(0, new List<string>(), false, false, false);

            lock (profile.SyncLock)
            {
                return BuildSnapshotLocked(profile, crossedNow: false);
            }
        }

        public bool HasBehaviorCategory(int pid, DateTime startTimeUtc, string category)
        {
            if (!_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return false;

            if (Math.Abs((profile.StartTimeUtc - startTimeUtc).TotalMilliseconds) > 50)
                return false;

            lock (profile.SyncLock)
            {
                return profile.Categories.ContainsKey(category);
            }
        }

        public void MarkExitedIfMatch(int pid, string? expectedImagePath)
        {
            if (_dnsRings.TryGetValue(pid, out ProcessDnsRing? ring))
            {
                if (string.IsNullOrWhiteSpace(expectedImagePath) ||
                    PathsEqualSafe(expectedImagePath, ring.ImagePath))
                {
                    _dnsRings.TryRemove(new KeyValuePair<int, ProcessDnsRing>(pid, ring));
                }
            }

            if (!_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return;

            if (!string.IsNullOrWhiteSpace(expectedImagePath) &&
                !PathsEqualSafe(expectedImagePath, profile.ImagePath))
            {
                return;
            }

            lock (profile.SyncLock)
            {
                // Сохраняем профиль на короткое grace-окно (90с), чтобы асинхронные воркеры
                // успели дочитать события завершившегося процесса без сброса RiskScore.
                profile.ExitedUtc ??= _utcClock();
            }
        }

        public void SweepStaleProfiles(DateTime nowUtc)
        {
            foreach (var kv in _profiles)
            {
                ProcessRiskProfile profile = kv.Value;
                DateTime lastUpdated;
                DateTime? exitedUtc;
                int effectiveScore;
                lock (profile.SyncLock)
                {
                    lastUpdated = profile.LastUpdatedUtc;
                    exitedUtc = profile.ExitedUtc;
                    effectiveScore = RecalculateScoreLocked(profile, nowUtc);
                }

                bool expiredAfterExit = exitedUtc.HasValue && (nowUtc - exitedUtc.Value) > TimeSpan.FromSeconds(90);
                TimeSpan ttl = (!exitedUtc.HasValue && effectiveScore >= HighRiskProtectionThreshold)
                    ? HighRiskStaleProfileTtl
                    : StaleProfileTtl;

                if (expiredAfterExit || (nowUtc - lastUpdated) > ttl)
                    _profiles.TryRemove(new KeyValuePair<int, ProcessRiskProfile>(kv.Key, profile));
            }

            DateTime dnsCutoff = nowUtc - DnsQueryTtl;
            foreach (var kv in _dnsRings)
            {
                if (kv.Value.LastUpdatedUtc < dnsCutoff)
                    _dnsRings.TryRemove(new KeyValuePair<int, ProcessDnsRing>(kv.Key, kv.Value));
            }

            DateTime termCutoff = nowUtc - TerminateCorrelationWindow;
            foreach (var kv in _recentTerminateAttemptsByTargetPid)
            {
                if (kv.Value.TimestampUtc < termCutoff)
                    _recentTerminateAttemptsByTargetPid.TryRemove(new KeyValuePair<int, ProcessTerminateAttempt>(kv.Key, kv.Value));
            }

            DateTime subdirCutoff = nowUtc - OwnedTempSubdirTtl;
            foreach (var kv in _ownedTempSubdirs)
            {
                if (kv.Value.LastSeenUtc < subdirCutoff)
                    _ownedTempSubdirs.TryRemove(kv.Key, out _);
            }
            foreach (var kv in _ownedTempSubdirFiles)
            {
                if (kv.Value.SeenUtc < subdirCutoff)
                    _ownedTempSubdirFiles.TryRemove(kv.Key, out _);
            }

            DateTime dropCutoff = nowUtc - RecentDropTtl;
            foreach (var kv in _recentlyDroppedStagingFiles)
            {
                if (kv.Value < dropCutoff)
                    _recentlyDroppedStagingFiles.TryRemove(kv.Key, out _);
            }
        }

        public int RecordMemorySweepTarget(
            int srcPid,
            DateTime startTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            int targetPid)
        {
            if (srcPid <= 4 || targetPid <= 4)
                return 0;

            ProcessRiskProfile profile = GetOrCreateProfile(srcPid, startTimeUtc, 0, null, imagePath, sha256, trustTier, false, "", "");
            DateTime nowUtc = _utcClock();
            DateTime cutoff = nowUtc - MemorySweepWindow;
            lock (profile.SyncLock)
            {
                profile.LastUpdatedUtc = nowUtc;
                if (profile.RecentMemorySweepTargets.Count > 0)
                {
                    var expired = new List<int>();
                    foreach (var kv in profile.RecentMemorySweepTargets)
                    {
                        if (kv.Value < cutoff)
                            expired.Add(kv.Key);
                    }
                    foreach (int oldPid in expired)
                        profile.RecentMemorySweepTargets.Remove(oldPid);
                }

                if (profile.RecentMemorySweepTargets.Count < 256)
                    profile.RecentMemorySweepTargets[targetPid] = nowUtc;

                return profile.RecentMemorySweepTargets.Count;
            }
        }

        public static bool TryExtractDedicatedTempSubdir(string? filePath, out string subdirPrefix)
        {
            subdirPrefix = "";
            if (string.IsNullOrWhiteSpace(filePath))
                return false;

            string full;
            try
            {
                full = Path.GetFullPath(filePath.Trim());
            }
            catch
            {
                return false;
            }

            const string tempMarker = @"\Temp\";
            int markerIdx = full.IndexOf(tempMarker, StringComparison.OrdinalIgnoreCase);
            if (markerIdx < 0)
                return false;

            // Требуем именно выделенную поддиректорию внутри %TEMP%\<Subdir>\..., а не файл в корне %TEMP%\foo.dll,
            // и строго запрещаем любые NTFS junction / symlink в цепочке пути.
            if (Native.NativeProcessApi.HasReparsePointInPath(full, out _))
                return false;

            int afterTemp = markerIdx + tempMarker.Length;
            if (afterTemp >= full.Length)
                return false;

            int nextSlash = full.IndexOf('\\', afterTemp);
            if (nextSlash <= afterTemp)
                return false;

            subdirPrefix = full[..(nextSlash + 1)];
            return true;
        }

        public void RegisterOwnedTempSubdir(string filePath, string ownerSha256, string ownerImagePath, DateTime ownerStartTimeUtc)
        {
            if (string.IsNullOrWhiteSpace(ownerSha256) || !TryExtractDedicatedTempSubdir(filePath, out string prefix))
                return;

            string fullFile;
            try { fullFile = Path.GetFullPath(filePath.Trim()); }
            catch { return; }

            DateTime nowUtc = _utcClock();
            _ownedTempSubdirs.AddOrUpdate(
                prefix,
                _ => new OwnedTempSubdirEntry(prefix, ownerSha256, ownerImagePath, ownerStartTimeUtc, nowUtc),
                (_, prev) => string.Equals(prev.OwnerSha256, ownerSha256, StringComparison.OrdinalIgnoreCase)
                    ? prev with { LastSeenUtc = nowUtc }
                    : new OwnedTempSubdirEntry(prefix, ownerSha256, ownerImagePath, ownerStartTimeUtc, nowUtc));

            _ownedTempSubdirFiles[fullFile] = (ownerSha256, nowUtc);

            if (_ownedTempSubdirs.Count > 512)
            {
                DateTime cutoff = nowUtc - OwnedTempSubdirTtl;
                foreach (var kv in _ownedTempSubdirs)
                {
                    if (kv.Value.LastSeenUtc < cutoff)
                        _ownedTempSubdirs.TryRemove(kv.Key, out _);
                }
            }

            if (_ownedTempSubdirFiles.Count > 2048)
            {
                DateTime cutoff = nowUtc - OwnedTempSubdirTtl;
                foreach (var kv in _ownedTempSubdirFiles)
                {
                    if (kv.Value.SeenUtc < cutoff)
                        _ownedTempSubdirFiles.TryRemove(kv.Key, out _);
                }
            }
        }

        public bool WasFileCreatedInOwnedTempSubdirByOwner(string filePath, string sha256, out DateTime ownerStartTimeUtc)
        {
            ownerStartTimeUtc = default;
            if (!IsFileInOwnedTempSubdir(filePath, sha256, out ownerStartTimeUtc))
                return false;

            string fullFile;
            try { fullFile = Path.GetFullPath(filePath.Trim()); }
            catch { return false; }

            if (!_ownedTempSubdirFiles.TryGetValue(fullFile, out var entry))
                return false;

            DateTime nowUtc = _utcClock();
            if ((nowUtc - entry.SeenUtc) > OwnedTempSubdirTtl)
            {
                _ownedTempSubdirFiles.TryRemove(fullFile, out _);
                return false;
            }

            return string.Equals(entry.OwnerSha256, sha256, StringComparison.OrdinalIgnoreCase);
        }

        public bool IsFileInOwnedTempSubdir(string filePath, string sha256, out DateTime ownerStartTimeUtc)
        {
            ownerStartTimeUtc = default;
            if (string.IsNullOrWhiteSpace(sha256) || !TryExtractDedicatedTempSubdir(filePath, out string prefix))
                return false;

            if (!_ownedTempSubdirs.TryGetValue(prefix, out OwnedTempSubdirEntry entry))
                return false;

            DateTime nowUtc = _utcClock();
            if ((nowUtc - entry.LastSeenUtc) > OwnedTempSubdirTtl)
            {
                _ownedTempSubdirs.TryRemove(prefix, out _);
                return false;
            }

            if (!string.Equals(entry.OwnerSha256, sha256, StringComparison.OrdinalIgnoreCase))
                return false;

            ownerStartTimeUtc = entry.OwnerStartTimeUtc;
            return true;
        }

        public void RecordDroppedStagingFile(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return;

            string full;
            try { full = Path.GetFullPath(filePath.Trim()); }
            catch { return; }

            DateTime nowUtc = _utcClock();
            _recentlyDroppedStagingFiles[full] = nowUtc;
            if (_recentlyDroppedStagingFiles.Count > 2048)
            {
                DateTime cutoff = nowUtc - RecentDropTtl;
                foreach (var kv in _recentlyDroppedStagingFiles)
                {
                    if (kv.Value < cutoff)
                        _recentlyDroppedStagingFiles.TryRemove(kv.Key, out _);
                }
            }
        }

        public bool WasRecentlyDroppedStagingFile(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return false;

            string full;
            try { full = Path.GetFullPath(filePath.Trim()); }
            catch { return false; }

            if (!_recentlyDroppedStagingFiles.TryGetValue(full, out DateTime droppedUtc))
                return false;

            if ((_utcClock() - droppedUtc) <= RecentDropTtl)
                return true;

            _recentlyDroppedStagingFiles.TryRemove(full, out _);
            return false;
        }

        private ProcessRiskProfile GetOrCreateProfile(
            int pid,
            DateTime startTimeUtc,
            int parentPid,
            DateTime? parentStartTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            bool hasVulnerableParent,
            string parentName,
            string parentImagePath)
        {
            while (true)
            {
                if (_profiles.TryGetValue(pid, out ProcessRiskProfile? existing))
                {
                    if (Math.Abs((existing.StartTimeUtc - startTimeUtc).TotalMilliseconds) <= 50 &&
                        PathsEqualSafe(imagePath, existing.ImagePath))
                    {
                        lock (existing.SyncLock)
                        {
                            existing.ExitedUtc = null;
                            if (hasVulnerableParent)
                                existing.HasVulnerableParent = true;
                            if (!string.IsNullOrWhiteSpace(parentName) && string.IsNullOrWhiteSpace(existing.ParentName))
                                existing.ParentName = parentName;
                            if (!string.IsNullOrWhiteSpace(parentImagePath) && string.IsNullOrWhiteSpace(existing.ParentImagePath))
                                existing.ParentImagePath = parentImagePath;
                            if (parentStartTimeUtc.HasValue && !existing.ParentStartTimeUtc.HasValue)
                                existing.ParentStartTimeUtc = parentStartTimeUtc;
                        }
                        return existing;
                    }

                    _profiles.TryRemove(new KeyValuePair<int, ProcessRiskProfile>(pid, existing));
                }

                DateTime nowUtc = _utcClock();
                var fresh = new ProcessRiskProfile(
                    pid, startTimeUtc, parentPid, parentStartTimeUtc,
                    parentName, parentImagePath, hasVulnerableParent,
                    imagePath, sha256, trustTier, nowUtc);

                if (parentPid > 4 && parentStartTimeUtc.HasValue &&
                    _profiles.TryGetValue(parentPid, out ProcessRiskProfile? parentProfile) &&
                    Math.Abs((parentProfile.StartTimeUtc - parentStartTimeUtc.Value).TotalMilliseconds) <= 50)
                {
                    int inheritedPoints = 0;
                    lock (parentProfile.SyncLock)
                    {
                        if (parentProfile.TotalScore > 0)
                        {
                            string parentFileName = Path.GetFileName(parentProfile.ImagePath);
                            bool isBenignScriptLauncherParent =
                                string.Equals(parentProfile.TrustTier, "Microsoft", StringComparison.Ordinal) &&
                                DetectionCatalog.ScriptEngines.Contains(parentFileName) &&
                                !HasSevereBehavioralCategoriesLocked(parentProfile);
                            int cap = isBenignScriptLauncherParent ? 10 : 25;
                            inheritedPoints = Math.Min(cap, parentProfile.TotalScore / 2);
                        }
                    }

                    if (inheritedPoints > 0)
                    {
                        fresh.Categories["INHERITED_PARENT_RISK"] = new RiskContribution(
                            "INHERITED_PARENT_RISK",
                            inheritedPoints,
                            $"Унаследованный риск от родителя PID {parentPid}",
                            nowUtc);
                        fresh.TotalScore += inheritedPoints;
                    }
                }

                if (_profiles.TryAdd(pid, fresh))
                {
                    if (_profiles.Count > MaxProfiles)
                        EvictOldestProfiles();
                    return fresh;
                }
            }
        }

        private void EvictOldestProfiles()
        {
            int targetRemove = MaxProfiles / 4;
            var candidates = new List<(KeyValuePair<int, ProcessRiskProfile> Entry, bool IsHighRiskLive, DateTime LastUpdated)>(_profiles.Count);
            DateTime nowUtc = _utcClock();

            foreach (var kv in _profiles)
            {
                bool isHighRiskLive;
                DateTime lastUpdated;
                lock (kv.Value.SyncLock)
                {
                    int score = RecalculateScoreLocked(kv.Value, nowUtc);
                    isHighRiskLive = !kv.Value.ExitedUtc.HasValue && score >= HighRiskProtectionThreshold;
                    lastUpdated = kv.Value.LastUpdatedUtc;
                }

                candidates.Add((kv, isHighRiskLive, lastUpdated));
            }

            // Сначала вытесняем только низкорисковые и завершившиеся профили; живые high-risk профили защищены.
            var toEvict = candidates
                .Where(c => !c.IsHighRiskLive)
                .OrderBy(c => c.LastUpdated)
                .Take(targetRemove)
                .ToList();

            foreach (var item in toEvict)
                _profiles.TryRemove(item.Entry);
        }

        private static int RecalculateScoreLocked(ProcessRiskProfile profile, DateTime nowUtc)
        {
            int total = 0;
            foreach (RiskContribution c in profile.Categories.Values)
            {
                if (NonDecayingCategories.Contains(c.Category))
                {
                    total += c.Points;
                    continue;
                }

                double elapsedMinutes = Math.Max(0.0, (nowUtc - c.TimestampUtc).TotalMinutes);
                if (elapsedMinutes < 1.0)
                {
                    total += c.Points;
                }
                else
                {
                    double factor = Math.Pow(0.5, elapsedMinutes / RiskDecayHalfLife.TotalMinutes);
                    int decayed = (int)Math.Round(c.Points * factor);
                    total += decayed;
                }
            }

            profile.TotalScore = total;
            return total;
        }

        private RiskSnapshot BuildSnapshotLocked(ProcessRiskProfile profile, bool crossedNow)
        {
            DateTime nowUtc = _utcClock();
            int effectiveScore = RecalculateScoreLocked(profile, nowUtc);
            PruneQueue(profile.FileCreateWindow, nowUtc - FileVelocityWindow);
            PruneQueue(profile.FileDeleteWindow, nowUtc - FileVelocityWindow);
            PruneQueue(profile.ChildSpawnWindow, nowUtc - ChildSpawnWindow);

            var chain = profile.Categories.Values
                .OrderBy(c => c.TimestampUtc)
                .Select(c => $"[+{c.Points} {c.Category}] {c.Detail}")
                .ToList();

            bool hasSideload = profile.Categories.ContainsKey("SIDELOAD_UNSIGNED_DLL");
            bool hasInherited = profile.Categories.ContainsKey("INHERITED_PARENT_RISK");
            bool hasCanary = profile.Categories.ContainsKey("HONEYPOT_CANARY_READ") ||
                             profile.Categories.ContainsKey("HONEYPOT_CANARY_TAMPER");
            bool hasRawIpNoDns = profile.Categories.ContainsKey("NET_RAW_IP_NO_DNS");
            bool hasRegPersist = profile.Categories.ContainsKey("PERSIST_REGISTRY_RUN") ||
                                 profile.Categories.ContainsKey("PERSIST_REGISTRY_HIJACK") ||
                                 profile.Categories.ContainsKey("PERSIST_SELF_STAGING_RUN") ||
                                 profile.Categories.ContainsKey("PERSIST_CLI_COMMAND");
            bool isSelfRefPersist = profile.Categories.ContainsKey("PERSIST_SELF_STAGING_RUN");
            bool hasStartupPersist = profile.Categories.ContainsKey("PERSIST_STARTUP_FILE");
            bool hasCrossProcTerm = profile.Categories.ContainsKey("PROC_SHELL_TERMINATE_ATTEMPT") ||
                                    profile.Categories.ContainsKey("CORR_CONFIRMED_PROCESS_TERMINATE");
            bool hasMemTamperOrAccess = profile.Categories.ContainsKey("MEM_PROCESS_TAMPERING") ||
                                        profile.Categories.ContainsKey("MEM_BROWSER_CRED_READ") ||
                                        profile.Categories.ContainsKey("MEM_UNBACKED_CALLTRACE") ||
                                        profile.Categories.ContainsKey("MEM_SUSPICIOUS_WRITE") ||
                                        profile.Categories.ContainsKey("MEM_SUSPICIOUS_ACCESS");
            bool hasDiscoveryBurst = profile.Categories.ContainsKey("RECON_DISCOVERY_BURST");
            bool hasEvasionDelete = profile.Categories.ContainsKey("EVASION_ARTIFACT_DELETE") ||
                                    profile.Categories.ContainsKey("EVASION_ATTR_ACL");
            bool hasFilelessDotNet = profile.Categories.ContainsKey("MEM_FILELESS_DOTNET_ASSEMBLY");
            bool hasSuspiciousScriptBlock = profile.Categories.ContainsKey("ETW_SCRIPT_MALICIOUS_CONTENT");
            bool hasStagingExecDrop = profile.Categories.ContainsKey("FILE_DROP_STAGING_EXEC");
            bool hasArchiveStaging = profile.Categories.ContainsKey("COLLECTION_ARCHIVE_STAGING");
            bool hasRansomVelocity = profile.Categories.ContainsKey("RANSOMWARE_IO_VELOCITY");
            bool hasSuspiciousDns = profile.Categories.ContainsKey("DNS_TUNNEL_OR_C2") ||
                                    profile.Categories.ContainsKey("DNS_ANOMALOUS_QUERY") ||
                                    profile.Categories.ContainsKey("NET_SUSPICIOUS_DNS");

            return new RiskSnapshot(
                effectiveScore,
                chain,
                crossedNow,
                hasSideload,
                profile.HasVulnerableParent,
                FileCreateCount10s: profile.FileCreateWindow.Count,
                FileDeleteCount10s: profile.FileDeleteWindow.Count,
                ChildSpawnCount60s: profile.ChildSpawnWindow.Count,
                UniqueExternalIpCount: profile.UniqueExternalIps.Count,
                HasInheritedParentRisk: hasInherited,
                HasCanaryHit: hasCanary,
                HasRawIpNoDns: hasRawIpNoDns,
                HasRegistryPersistence: hasRegPersist,
                IsSelfReferencingPersistence: isSelfRefPersist,
                HasStartupPersistence: hasStartupPersist,
                HasCrossProcessTerminate: hasCrossProcTerm,
                HasMemoryTamperOrAccess: hasMemTamperOrAccess,
                HasDiscoveryBurst: hasDiscoveryBurst,
                HasEvasionDelete: hasEvasionDelete,
                HasFilelessDotNet: hasFilelessDotNet,
                HasSuspiciousScriptBlock: hasSuspiciousScriptBlock,
                HasStagingExecDrop: hasStagingExecDrop,
                HasArchiveStaging: hasArchiveStaging,
                HasRansomwareVelocity: hasRansomVelocity,
                HasSuspiciousDns: hasSuspiciousDns);
        }

        private static bool PathsEqualSafe(string a, string b)
        {
            if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b))
                return false;

            try
            {
                return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);
            }
        }

        private static int GetFirstLabelLength(string domain)
        {
            int dot = domain.IndexOf('.');
            return dot > 0 ? dot : domain.Length;
        }

        private static bool IsDnsTunnelLike(string domain, double firstLabelEntropy)
        {
            int firstLabelLen = GetFirstLabelLength(domain);
            if (firstLabelLen >= 36 && firstLabelEntropy >= 3.2)
                return true;

            if (domain.Length >= 80 && firstLabelEntropy >= 3.4)
                return true;

            int dotCount = 0;
            foreach (char ch in domain)
            {
                if (ch == '.')
                    dotCount++;
            }

            return dotCount >= 5 && firstLabelLen >= 16 && firstLabelEntropy >= 3.5;
        }

        private static double ComputeFirstLabelEntropy(string domain)
        {
            int dot = domain.IndexOf('.');
            string label = dot > 0 ? domain[..dot] : domain;
            if (label.Length < 8)
                return 0.0;

            Span<int> counts = stackalloc int[128];
            int total = 0;
            foreach (char ch in label)
            {
                if (ch < 128)
                {
                    counts[ch]++;
                    total++;
                }
            }

            if (total == 0)
                return 0.0;

            double entropy = 0.0;
            double inv = 1.0 / total;
            for (int i = 0; i < 128; i++)
            {
                if (counts[i] == 0) continue;
                double p = counts[i] * inv;
                entropy -= p * Math.Log2(p);
            }
            return entropy;
        }

        private static readonly string[] KnownCloudOrOsInfrastructureSuffixes =
        {
            ".run.app",
            ".azure.net",
            ".azureedge.net",
            ".azurewebsites.net",
            ".googleapis.com",
            ".gstatic.com",
            ".cloudfront.net",
            ".amazonaws.com",
            ".microsoft.com",
            ".windowsupdate.com",
            ".windows.com",
            ".akamaiedge.net",
            ".akamaihd.net",
            ".fastly.net",
            ".apple.com",
            ".icloud.com"
        };

        public void RecordCreatedTempFile(int pid, DateTime startTimeUtc, string filePath)
        {
            if (pid <= 4 || string.IsNullOrWhiteSpace(filePath))
                return;

            if (!_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return;

            if (Math.Abs((profile.StartTimeUtc - startTimeUtc).TotalMilliseconds) > 50)
                return;

            lock (profile.SyncLock)
            {
                if (profile.RecentCreatedTempFiles.Count >= 64)
                    profile.RecentCreatedTempFiles.Clear();
                profile.RecentCreatedTempFiles.Add(filePath.Trim());
            }
        }

        public bool TryConsumeCriticalEscalationBypass(int pid, DateTime startTimeUtc, int currentCategoryCount)
        {
            if (pid <= 4 || !_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return true;

            if (Math.Abs((profile.StartTimeUtc - startTimeUtc).TotalMilliseconds) > 50)
                return true;

            DateTime nowUtc = _utcClock();
            lock (profile.SyncLock)
            {
                bool isFirst = !profile.EscalatedToCritical;
                bool hasNewCategory = currentCategoryCount > profile.LastEscalatedCategoryCount;
                bool windowExpired = (nowUtc - profile.LastEscalationUtc) >= TimeSpan.FromMinutes(5);

                if (isFirst || hasNewCategory || windowExpired)
                {
                    profile.EscalatedToCritical = true;
                    profile.LastEscalatedCategoryCount = Math.Max(profile.LastEscalatedCategoryCount, currentCategoryCount);
                    profile.LastEscalationUtc = nowUtc;
                    return true;
                }

                return false;
            }
        }

        public bool WasRecentlyCreatedTempFile(int pid, DateTime startTimeUtc, string filePath)
        {
            if (pid <= 4 || string.IsNullOrWhiteSpace(filePath))
                return false;

            if (!_profiles.TryGetValue(pid, out ProcessRiskProfile? profile))
                return false;

            if (Math.Abs((profile.StartTimeUtc - startTimeUtc).TotalMilliseconds) > 50)
                return false;

            lock (profile.SyncLock)
            {
                return profile.RecentCreatedTempFiles.Contains(filePath.Trim());
            }
        }

        private static bool HasSevereBehavioralCategoriesLocked(ProcessRiskProfile profile)
        {
            foreach (string key in profile.Categories.Keys)
            {
                if (NonDecayingCategories.Contains(key) ||
                    key.StartsWith("MEM_", StringComparison.Ordinal) ||
                    key.StartsWith("NET_", StringComparison.Ordinal) ||
                    key == "AMSI_OR_SCRIPTBLOCK_ATTACK" ||
                    key == "DNS_TUNNEL_OR_C2")
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsKnownCloudOrOsInfrastructureDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain))
                return false;

            foreach (string suffix in KnownCloudOrOsInfrastructureSuffixes)
            {
                if (domain.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static string ExtractBaseTwoLabels(string domain)
        {
            int lastDot = domain.LastIndexOf('.');
            if (lastDot <= 0) return domain;
            int prevDot = domain.LastIndexOf('.', lastDot - 1);
            return prevDot >= 0 ? domain[(prevDot + 1)..] : domain;
        }

        private static bool HasSuspiciousTld(string domain)
        {
            int lastDot = domain.LastIndexOf('.');
            if (lastDot < 0) return false;
            return SuspiciousTlds.Contains(domain[lastDot..]);
        }
    }
}
