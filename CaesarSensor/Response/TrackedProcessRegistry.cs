using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;

namespace CaesarSensor.Response
{
    /// <summary>
    /// Реестр активных отслеживаемых процессов, стабильного кэша (StartTimeUtc/Trust) для завершившихся PID,
    /// cooldown-окон по scope, кэша недавних пар parent-child и замороженных PID.
    /// </summary>
    internal sealed class TrackedProcessRegistry
    {
        private static readonly TimeSpan ScopeCooldownDuration = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan ExitedInstanceGracePeriod = TimeSpan.FromSeconds(90);
        private static readonly TimeSpan StaleInstanceTtl = TimeSpan.FromMinutes(30);
        private const int MaxKnownInstances = 4096;

        private sealed class KnownProcessInstance
        {
            public DateTime StartTimeUtc { get; }
            public string ImagePath { get; }
            public FileTrustInfo Trust { get; set; }
            public DateTime LastSeenUtc { get; set; }
            public DateTime? ExitedUtc { get; set; }
            public object SyncLock { get; } = new();

            public KnownProcessInstance(DateTime startTimeUtc, string imagePath, FileTrustInfo trust, DateTime nowUtc)
            {
                StartTimeUtc = startTimeUtc;
                ImagePath = imagePath;
                Trust = trust;
                LastSeenUtc = nowUtc;
            }
        }

        private readonly ProcessRiskTracker _riskTracker;
        private readonly ConcurrentDictionary<int, TrackedProcess> _trackedProcesses = new();
        private readonly ConcurrentDictionary<int, KnownProcessInstance> _knownInstances = new();
        private readonly ConcurrentDictionary<string, KnownProcessInstance> _knownInstancesByGuid = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<int, RecentChildParent> _recentParentByChildPid = new();
        private readonly ConcurrentDictionary<string, RecentChildParent> _recentParentByChildGuid = new(StringComparer.OrdinalIgnoreCase);

        public TrackedProcessRegistry(ProcessRiskTracker riskTracker)
        {
            _riskTracker = riskTracker;
        }

        private static readonly TimeSpan StaticNoiseBackoffDuration = TimeSpan.FromHours(4);
        private readonly ConcurrentDictionary<string, (DateTime UntilUtc, int RiskCategoryCount)> _staticNoiseBackoff = new(StringComparer.OrdinalIgnoreCase);

        public bool IsStaticNoiseSuppressed(string sha256, string imagePath, string ruleId, int currentRiskCategoryCount)
        {
            if (string.IsNullOrWhiteSpace(sha256) || string.IsNullOrWhiteSpace(imagePath) || string.IsNullOrWhiteSpace(ruleId))
                return false;

            string key = $"{sha256}|{imagePath}|{ruleId}";
            if (!_staticNoiseBackoff.TryGetValue(key, out var state))
                return false;

            if (DateTime.UtcNow >= state.UntilUtc || currentRiskCategoryCount > state.RiskCategoryCount)
            {
                _staticNoiseBackoff.TryRemove(key, out _);
                return false;
            }

            return true;
        }

        public void RegisterStaticNoiseBackoff(string sha256, string imagePath, string ruleId, int currentRiskCategoryCount)
        {
            if (string.IsNullOrWhiteSpace(sha256) || string.IsNullOrWhiteSpace(imagePath) || string.IsNullOrWhiteSpace(ruleId))
                return;

            DateTime nowUtc = DateTime.UtcNow;
            string key = $"{sha256}|{imagePath}|{ruleId}";
            _staticNoiseBackoff[key] = (nowUtc.Add(StaticNoiseBackoffDuration), currentRiskCategoryCount);

            if (_staticNoiseBackoff.Count > 1024)
            {
                foreach (var kv in _staticNoiseBackoff)
                {
                    if (nowUtc >= kv.Value.UntilUtc)
                        _staticNoiseBackoff.TryRemove(kv.Key, out _);
                }
            }
        }

        public int Count => _trackedProcesses.Count;

        public bool TryAcquireScope(
            int pid,
            DateTime startTimeUtc,
            string imagePath,
            string sha256,
            string trustTier,
            bool fileMissingOnDisk,
            string scope,
            bool bypassCooldown,
            out TrackedProcess tracked)
        {
            DateTime nowUtc = DateTime.UtcNow;
            while (true)
            {
                if (_trackedProcesses.TryGetValue(pid, out var existing))
                {
                    if (Math.Abs((existing.StartTimeUtc - startTimeUtc).TotalMilliseconds) <= 50)
                    {
                        lock (existing.SyncLock)
                        {
                            if (!bypassCooldown &&
                                existing.ScopeCooldownUntilUtc.TryGetValue(scope, out DateTime cooldownUntil) &&
                                nowUtc < cooldownUntil)
                            {
                                tracked = existing;
                                return false;
                            }

                            if (!existing.ActiveEventScopes.Add(scope))
                            {
                                tracked = existing;
                                return false;
                            }
                            tracked = existing;
                            return true;
                        }
                    }

                    // PID Reuse detected: replace stale record
                    _trackedProcesses.TryRemove(new KeyValuePair<int, TrackedProcess>(pid, existing));
                }

                var fresh = new TrackedProcess(pid, startTimeUtc, imagePath, sha256, trustTier, fileMissingOnDisk);
                lock (fresh.SyncLock)
                {
                    fresh.ActiveEventScopes.Add(scope);
                }

                if (_trackedProcesses.TryAdd(pid, fresh))
                {
                    tracked = fresh;
                    return true;
                }
            }
        }

        public void ReleaseScope(TrackedProcess tracked, string eventScope, bool targetKilled)
        {
            lock (tracked.SyncLock)
            {
                tracked.ActiveEventScopes.Remove(eventScope);
                if (!targetKilled)
                {
                    tracked.ScopeCooldownUntilUtc[eventScope] = DateTime.UtcNow.Add(ScopeCooldownDuration);
                }
                else if (tracked.ActiveEventScopes.Count == 0 && !tracked.IsSuspended)
                {
                    _trackedProcesses.TryRemove(new KeyValuePair<int, TrackedProcess>(tracked.Pid, tracked));
                }
            }
        }

        public void RememberProcessInstance(
            int pid,
            DateTime startTimeUtc,
            string imagePath,
            FileTrustInfo trust,
            string? processGuid = null)
        {
            if (pid <= 4 || string.IsNullOrWhiteSpace(imagePath))
                return;

            DateTime nowUtc = DateTime.UtcNow;
            while (true)
            {
                if (_knownInstances.TryGetValue(pid, out KnownProcessInstance? existing))
                {
                    if (string.Equals(existing.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase) &&
                        Math.Abs((existing.StartTimeUtc - startTimeUtc).TotalMilliseconds) <= 50)
                    {
                        lock (existing.SyncLock)
                        {
                            existing.LastSeenUtc = nowUtc;
                            existing.ExitedUtc = null;
                            if (!trust.FileMissingOnDisk && existing.Trust.FileMissingOnDisk)
                                existing.Trust = trust;
                        }
                        RememberGuidMapping(processGuid, existing, nowUtc);
                        return;
                    }

                    _knownInstances.TryRemove(new KeyValuePair<int, KnownProcessInstance>(pid, existing));
                }

                var fresh = new KnownProcessInstance(startTimeUtc, imagePath, trust, nowUtc);
                if (_knownInstances.TryAdd(pid, fresh))
                {
                    RememberGuidMapping(processGuid, fresh, nowUtc);
                    if (_knownInstances.Count > MaxKnownInstances)
                        SweepKnownInstances(nowUtc);
                    return;
                }
            }
        }

        private void RememberGuidMapping(string? processGuid, KnownProcessInstance instance, DateTime nowUtc)
        {
            if (string.IsNullOrWhiteSpace(processGuid))
                return;

            _knownInstancesByGuid[processGuid] = instance;
            if (_knownInstancesByGuid.Count > MaxKnownInstances)
            {
                foreach (var kv in _knownInstancesByGuid)
                {
                    if ((nowUtc - kv.Value.LastSeenUtc) > StaleInstanceTtl)
                        _knownInstancesByGuid.TryRemove(kv.Key, out _);
                }
            }
        }

        public bool TryGetLastKnownInstance(
            int pid,
            out string imagePath,
            out DateTime startTimeUtc,
            out FileTrustInfo trust)
        {
            imagePath = "";
            startTimeUtc = default;
            trust = FileTrustInfo.Missing;

            if (pid <= 4)
                return false;

            if (_knownInstances.TryGetValue(pid, out KnownProcessInstance? known))
            {
                lock (known.SyncLock)
                {
                    known.LastSeenUtc = DateTime.UtcNow;
                    imagePath = known.ImagePath;
                    startTimeUtc = known.StartTimeUtc;
                    trust = known.Trust;
                    return !string.IsNullOrWhiteSpace(imagePath);
                }
            }

            if (_trackedProcesses.TryGetValue(pid, out TrackedProcess? tracked))
            {
                imagePath = tracked.ImagePath;
                startTimeUtc = tracked.StartTimeUtc;
                trust = FileTrustCache.GetOrInspect(tracked.ImagePath, tracked.Sha256);
                return !string.IsNullOrWhiteSpace(imagePath);
            }

            return false;
        }

        /// <summary>
        /// Единое разрешение экземпляра процесса: при живом PID фиксирует StartTimeUtc и on-disk Trust,
        /// а если процесс успел завершиться (и его временный .exe удалили после выхода) — восстанавливает
        /// исходный StartTimeUtc и ранее снятый FileTrustInfo вместо подстановки UtcNow/FileMissingOnDisk.
        /// </summary>
        public void ResolveExecutionIdentity(
            int pid,
            string resolvedImage,
            bool fileMissingOnDisk,
            string? sysmonUtcTime,
            ref FileTrustInfo trust,
            Action<string, Exception>? onError,
            out DateTime trackedStartUtc,
            out bool canActOnPid,
            string? processGuid = null)
        {
            bool hasLiveStart = NativeProcessApi.TryGetVerifiedLiveProcessStartTimeUtc(
                pid,
                resolvedImage,
                allowMissingPathMismatch: fileMissingOnDisk,
                path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, onError),
                out DateTime liveStartUtc,
                onError);

            // Если известен Sysmon ProcessGuid — приоритетно разрешаем экземпляр по нему (защита от PID-reuse).
            if (!string.IsNullOrWhiteSpace(processGuid) &&
                _knownInstancesByGuid.TryGetValue(processGuid, out KnownProcessInstance? byGuid))
            {
                lock (byGuid.SyncLock)
                {
                    byGuid.LastSeenUtc = DateTime.UtcNow;
                    trackedStartUtc = byGuid.StartTimeUtc;
                    if (fileMissingOnDisk && !byGuid.Trust.FileMissingOnDisk)
                        trust = byGuid.Trust;
                }

                canActOnPid = hasLiveStart && Math.Abs((liveStartUtc - trackedStartUtc).TotalMilliseconds) <= 50;
                return;
            }

            if (hasLiveStart)
            {
                trackedStartUtc = liveStartUtc;
                canActOnPid = true;
                RememberProcessInstance(pid, liveStartUtc, resolvedImage, trust, processGuid);
                return;
            }

            canActOnPid = false;

            if (_knownInstances.TryGetValue(pid, out KnownProcessInstance? known) &&
                string.Equals(known.ImagePath, resolvedImage, StringComparison.OrdinalIgnoreCase))
            {
                lock (known.SyncLock)
                {
                    known.LastSeenUtc = DateTime.UtcNow;
                    trackedStartUtc = known.StartTimeUtc;
                    if (fileMissingOnDisk && !known.Trust.FileMissingOnDisk)
                        trust = known.Trust;
                }
                return;
            }

            if (_trackedProcesses.TryGetValue(pid, out TrackedProcess? existing) &&
                string.Equals(existing.ImagePath, resolvedImage, StringComparison.OrdinalIgnoreCase))
            {
                trackedStartUtc = existing.StartTimeUtc;
                RememberProcessInstance(pid, trackedStartUtc, resolvedImage, trust, processGuid);
                return;
            }

            trackedStartUtc = ParseSysmonUtcOrNow(sysmonUtcTime);
            RememberProcessInstance(pid, trackedStartUtc, resolvedImage, trust, processGuid);
        }

        public static DateTime ParseSysmonUtcOrNow(string? sysmonUtcTime)
        {
            if (!string.IsNullOrWhiteSpace(sysmonUtcTime) &&
                DateTime.TryParse(
                    sysmonUtcTime,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out DateTime parsed))
            {
                return parsed;
            }
            return DateTime.UtcNow;
        }

        public void HandleProcessTerminate(int pid, string rawImage, int selfPid, Action<string, Exception>? onError = null)
        {
            if (pid <= 4 || pid == selfPid)
                return;

            _riskTracker.MarkExitedIfMatch(pid, rawImage);

            if (_knownInstances.TryGetValue(pid, out KnownProcessInstance? known))
            {
                bool imageMatches = string.IsNullOrWhiteSpace(rawImage) ||
                    (PathAndNetworkClassifier.TryNormalizeImagePath(rawImage, out string normImg, out _, onError) &&
                     string.Equals(known.ImagePath, normImg, StringComparison.OrdinalIgnoreCase));

                if (imageMatches && !NativeProcessApi.IsProcessAliveVerified(
                        pid,
                        known.StartTimeUtc,
                        known.ImagePath,
                        known.Trust.FileMissingOnDisk,
                        path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, onError),
                        onError))
                {
                    lock (known.SyncLock)
                    {
                        known.ExitedUtc ??= DateTime.UtcNow;
                    }
                }
            }

            if (!_trackedProcesses.TryGetValue(pid, out TrackedProcess? tracked))
                return;

            if (!string.IsNullOrWhiteSpace(rawImage) &&
                PathAndNetworkClassifier.TryNormalizeImagePath(rawImage, out string normalizedImage, out _, onError) &&
                !string.Equals(tracked.ImagePath, normalizedImage, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (NativeProcessApi.IsProcessAliveVerified(
                    tracked.Pid,
                    tracked.StartTimeUtc,
                    tracked.ImagePath,
                    tracked.FileMissingOnDisk,
                    path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, onError),
                    onError))
            {
                return;
            }

            lock (tracked.SyncLock)
            {
                tracked.IsSuspended = false;
            }

            _trackedProcesses.TryRemove(new KeyValuePair<int, TrackedProcess>(pid, tracked));
        }

        public void RecordRecentChildParent(
            int childPid,
            int parentPid,
            string resolvedChildImage,
            string childProcessGuid = "",
            string finalChildImage = "",
            string parentImagePath = "",
            string parentTrustTier = "",
            bool launchedViaTrustedJunction = false)
        {
            if (childPid <= 4 || parentPid <= 4)
                return;

            DateTime nowUtc = DateTime.UtcNow;
            var entry = new RecentChildParent(
                parentPid,
                resolvedChildImage,
                nowUtc,
                childProcessGuid ?? "",
                string.IsNullOrWhiteSpace(finalChildImage) ? resolvedChildImage : finalChildImage,
                parentImagePath ?? "",
                parentTrustTier ?? "",
                launchedViaTrustedJunction);
            _recentParentByChildPid[childPid] = entry;
            if (!string.IsNullOrWhiteSpace(childProcessGuid))
                _recentParentByChildGuid[childProcessGuid] = entry;

            if (_recentParentByChildPid.Count > 4096)
            {
                DateTime cutoff = nowUtc.AddMinutes(-5);
                foreach (var kv in _recentParentByChildPid)
                {
                    if (kv.Value.SeenUtc < cutoff)
                        _recentParentByChildPid.TryRemove(kv.Key, out _);
                }
            }
            if (_recentParentByChildGuid.Count > 4096)
            {
                DateTime cutoff = nowUtc.AddMinutes(-5);
                foreach (var kv in _recentParentByChildGuid)
                {
                    if (kv.Value.SeenUtc < cutoff)
                        _recentParentByChildGuid.TryRemove(kv.Key, out _);
                }
            }
        }

        public bool TryGetRecentChildParent(int childPid, out RecentChildParent recent, string? childProcessGuid = null)
        {
            if (!string.IsNullOrWhiteSpace(childProcessGuid) &&
                _recentParentByChildGuid.TryGetValue(childProcessGuid, out recent))
            {
                return true;
            }
            return _recentParentByChildPid.TryGetValue(childPid, out recent);
        }

        public void SweepOnce(DateTime nowUtc, Func<TrackedProcess, bool> tryResume, Action<string, Exception>? onError = null)
        {
            foreach (var kv in _trackedProcesses)
            {
                TrackedProcess tracked = kv.Value;
                if ((nowUtc - tracked.TrackedAtUtc).TotalSeconds < 30)
                    continue;

                bool alive = NativeProcessApi.IsProcessAliveVerified(
                    tracked.Pid,
                    tracked.StartTimeUtc,
                    tracked.ImagePath,
                    tracked.FileMissingOnDisk,
                    path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, onError),
                    onError);

                if (!alive)
                {
                    lock (tracked.SyncLock)
                    {
                        tracked.IsSuspended = false;
                    }
                    _trackedProcesses.TryRemove(new KeyValuePair<int, TrackedProcess>(kv.Key, tracked));
                    continue;
                }

                lock (tracked.SyncLock)
                {
                    if (tracked.IsHeldInSoftQuarantine)
                        continue;

                    if (tracked.ActiveEventScopes.Count == 0 &&
                        tracked.ScopeCooldownUntilUtc.Values.All(until => nowUtc >= until))
                    {
                        if (tracked.IsSuspended)
                        {
                            tryResume(tracked);
                            tracked.IsSuspended = false;
                        }

                        _trackedProcesses.TryRemove(new KeyValuePair<int, TrackedProcess>(kv.Key, tracked));
                    }
                }
            }

            _riskTracker.SweepStaleProfiles(nowUtc);
            SweepKnownInstances(nowUtc);
        }

        private void SweepKnownInstances(DateTime nowUtc)
        {
            foreach (var kv in _knownInstances)
            {
                KnownProcessInstance inst = kv.Value;
                DateTime lastSeen;
                DateTime? exited;
                lock (inst.SyncLock)
                {
                    lastSeen = inst.LastSeenUtc;
                    exited = inst.ExitedUtc;
                }

                bool expiredAfterExit = exited.HasValue && (nowUtc - exited.Value) > ExitedInstanceGracePeriod;
                if (expiredAfterExit || (nowUtc - lastSeen) > StaleInstanceTtl)
                {
                    _knownInstances.TryRemove(new KeyValuePair<int, KnownProcessInstance>(kv.Key, inst));
                }
            }
        }

        public void CleanupAllFrozen(string trigger, Func<TrackedProcess, bool> tryResume, ISensorOutput output)
        {
            int resumed = 0;
            foreach (var tracked in _trackedProcesses.Values)
            {
                lock (tracked.SyncLock)
                {
                    if (!tracked.IsSuspended)
                        continue;

                    if (tryResume(tracked))
                        resumed++;

                    tracked.IsSuspended = false;
                }
            }

            if (resumed > 0)
            {
                output.WriteLine($"\n[CLEANUP:{trigger}] Гарантированно разморожено процессов: {resumed}");
            }
        }
    }
}
