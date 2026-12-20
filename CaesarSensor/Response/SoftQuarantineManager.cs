using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Storage;
using CaesarSensor.Trust;

namespace CaesarSensor.Response
{
    internal enum SoftQuarantineState
    {
        ActiveTtl = 0,
        PendingUserApproval = 1,
        Resolved = 2
    }

    internal sealed record PendingApprovalSummary(
        string IncidentId,
        int Pid,
        string ProcessName,
        string ImagePath,
        int RiskScore,
        string RuleId,
        string L3Verdict,
        int L3Confidence,
        DateTime CreatedAtUtc);

    internal sealed class SoftQuarantineLease : IDisposable
    {
        public string IncidentId { get; }
        public int Pid { get; }
        public string ProcessName { get; }
        public string ImagePath { get; }
        public string ChildSha256 { get; }
        public TrackedProcess Tracked { get; }
        public IncidentPassport Passport { get; }
        public SafeProcessHandle? VerifiedHandle { get; private set; }
        public int RiskScore { get; }
        public bool HasBehavioralSignalBeyondUnsigned { get; }
        public bool HasSevereBehavioralAnomaly { get; }
        public bool IsSigned { get; }
        public string TrustTier { get; }
        public bool IsTrustedDirectory { get; }
        public Level2Assessment Level2 { get; }
        public DateTime CreatedAtUtc { get; }
        public DateTime ExpiresAtUtc { get; set; }
        public SoftQuarantineState State { get; set; } = SoftQuarantineState.ActiveTtl;
        public TriageVerdict? LastL3Verdict { get; set; }
        public bool NetworkBlocked { get; set; }
        public bool ExternalResumeAlerted { get; set; }
        public object SyncLock { get; } = new();

        public SoftQuarantineLease(
            string incidentId,
            TrackedProcess tracked,
            IncidentPassport passport,
            SafeProcessHandle? verifiedHandle,
            int riskScore,
            bool hasBehavioralSignalBeyondUnsigned,
            bool hasSevereBehavioralAnomaly,
            bool isSigned,
            string trustTier,
            bool isTrustedDirectory,
            Level2Assessment level2,
            TimeSpan ttl)
        {
            IncidentId = incidentId;
            Pid = passport.Pid;
            ProcessName = passport.ProcessName;
            ImagePath = passport.ImagePath;
            ChildSha256 = passport.ChildSha256;
            Tracked = tracked;
            Passport = passport;
            VerifiedHandle = verifiedHandle;
            RiskScore = riskScore;
            HasBehavioralSignalBeyondUnsigned = hasBehavioralSignalBeyondUnsigned;
            HasSevereBehavioralAnomaly = hasSevereBehavioralAnomaly;
            IsSigned = isSigned;
            TrustTier = trustTier;
            IsTrustedDirectory = isTrustedDirectory;
            Level2 = level2;
            CreatedAtUtc = DateTime.UtcNow;
            ExpiresAtUtc = CreatedAtUtc.Add(ttl);
        }

        public void Dispose()
        {
            SafeProcessHandle? handle = VerifiedHandle;
            VerifiedHandle = null;
            handle?.Dispose();
        }
    }

    /// <summary>
    /// Управляет обратимым «мягким карантином» (TTL-заморозкой с удержанием верифицированного SafeProcessHandle),
    /// 500-мс супервизором таймаутов и очередью подтверждения оператором [a].
    /// </summary>
    internal sealed class SoftQuarantineManager
    {
        private static TimeSpan DefaultTtl => TimeSpan.FromSeconds(
            Math.Clamp(CaesarSensor.Runtime.SensorConfig.Current.SoftQuarantineTtlSeconds, 5, 120));
        private static readonly TimeSpan MaxTotalTtl = TimeSpan.FromSeconds(45);
        private const int MaxActiveTtlLeases = 8;

        private readonly bool _enforceMode;
        private readonly ProcessEnforcementService _enforcement;
        private readonly QuarantineService _quarantine;
        private readonly ConsensusPolicyEngine _policyEngine;
        private readonly ProcessRiskTracker _riskTracker;
        private readonly NetworkContainmentService _networkContainment;
        private readonly PersistenceRemediationService _remediation;
        private readonly ISensorOutput _output;

        private readonly ConcurrentDictionary<string, SoftQuarantineLease> _leasesByIncident = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<int, string> _activeIncidentByPid = new();

        public SoftQuarantineManager(
            bool enforceMode,
            ProcessEnforcementService enforcement,
            QuarantineService quarantine,
            ConsensusPolicyEngine policyEngine,
            ProcessRiskTracker riskTracker,
            NetworkContainmentService networkContainment,
            PersistenceRemediationService remediation,
            ISensorOutput output)
        {
            _enforceMode = enforceMode;
            _enforcement = enforcement;
            _quarantine = quarantine;
            _policyEngine = policyEngine;
            _riskTracker = riskTracker;
            _networkContainment = networkContainment;
            _remediation = remediation;
            _output = output;
        }

        public void ExtendTtlIfActive(string incidentId, TimeSpan extra)
        {
            if (!_leasesByIncident.TryGetValue(incidentId, out SoftQuarantineLease? lease))
                return;

            lock (lease.SyncLock)
            {
                if (lease.State != SoftQuarantineState.ActiveTtl)
                    return;

                DateTime maxAllowed = lease.CreatedAtUtc.Add(MaxTotalTtl);
                DateTime proposed = DateTime.UtcNow.Add(extra);
                if (proposed > lease.ExpiresAtUtc)
                {
                    lease.ExpiresAtUtc = proposed < maxAllowed ? proposed : maxAllowed;
                }
            }
        }

        public bool TryAcquireSoftQuarantine(
            IncidentPassport passport,
            TrackedProcess tracked,
            bool hasBehavioralSignalBeyondUnsigned,
            bool hasSevereBehavioralAnomaly,
            Level2Assessment level2,
            out string stateLabel)
        {
            stateLabel = "NONE";

            // Атомарная бронь на уровне PID: исключает гонку двух параллельных воркеров (например ProcessCreate + ImageLoad).
            if (!_activeIncidentByPid.TryAdd(passport.Pid, passport.IncidentId))
                return false;

            bool slotReserved = true;
            SafeProcessHandle? handle = null;
            try
            {
                int activeTtlCount = _leasesByIncident.Values.Count(l => l.State == SoftQuarantineState.ActiveTtl);
                if (activeTtlCount >= MaxActiveTtlLeases)
                {
                    _output.WriteErrorLine($"[SOFT-QUARANTINE-QUOTA] Достигнут лимит активных заморозок ({MaxActiveTtlLeases}), пропуск PID {passport.Pid}.");
                    return false;
                }

                if (_enforceMode)
                {
                    if (!_enforcement.TryAcquireVerifiedQuarantineHandle(
                            passport.Pid,
                            tracked.StartTimeUtc,
                            tracked.ImagePath,
                            tracked.FileMissingOnDisk,
                            out handle,
                            out string blockReason))
                    {
                        _output.WriteErrorLine($"[SOFT-QUARANTINE-SKIP] PID {passport.Pid} ({passport.ProcessName}): {blockReason}");
                        return false;
                    }

                    lock (tracked.SyncLock)
                    {
                        if (tracked.IsHeldInSoftQuarantine || tracked.IsSuspended || !_enforcement.SetSuspendByVerifiedHandle(handle, suspend: true))
                        {
                            handle.Dispose();
                            handle = null;
                            return false;
                        }
                        tracked.IsSuspended = true;
                        tracked.IsHeldInSoftQuarantine = true;
                    }

                    // Рекурсивно замораживаем дочерние процессы и включаем per-process WFP-блокировку сети.
                    int frozenChildren = _enforcement.SuspendOrResumeDescendants(passport.Pid, tracked.StartTimeUtc, suspend: true);
                    bool netBlocked = _networkContainment.TryBlockProcessNetwork(passport.Pid, passport.ImagePath, out string wfpDetail);

                    stateLabel = netBlocked ? "SOFT_SUSPENDED_WFP_TTL" : "SOFT_SUSPENDED_TTL";
                    _output.WriteLine(
                        $"  [ENFORCE:МЯГКИЙ-КАРАНТИН] Процесс {passport.ProcessName} (PID: {passport.Pid}) заморожен на {DefaultTtl.TotalSeconds:F0}с (детей: {frozenChildren}, сеть: {wfpDetail}).",
                        ConsoleColor.DarkYellow);
                }
                else
                {
                    lock (tracked.SyncLock)
                    {
                        if (tracked.IsHeldInSoftQuarantine)
                            return false;
                        tracked.IsHeldInSoftQuarantine = true;
                    }
                    stateLabel = "AUDIT_WOULD_SUSPEND";
                    _output.WriteLine(
                        $"  [AUDIT:МЯГКИЙ-КАРАНТИН] Симуляция заморозки {passport.ProcessName} (PID: {passport.Pid}, RiskScore: {passport.CumulativeRiskScore}) + WFP per-process + P0 LLM.",
                        ConsoleColor.DarkYellow);
                }

                FileTrustInfo leaseTrust = !tracked.FileMissingOnDisk
                    ? FileTrustCache.GetOrInspect(passport.ImagePath, passport.ChildSha256)
                    : FileTrustInfo.Missing;
                bool isInstalledProtectedDir = PathAndNetworkClassifier.ClassifyPathTrust(passport.ImagePath, leaseTrust) is
                    PathTrustKind.TrustedSystemOrProgramDir or PathTrustKind.AdminProtectedAppData;

                var lease = new SoftQuarantineLease(
                    passport.IncidentId,
                    tracked,
                    passport,
                    handle,
                    passport.CumulativeRiskScore,
                    hasBehavioralSignalBeyondUnsigned,
                    hasSevereBehavioralAnomaly,
                    passport.IsDigitallySigned,
                    passport.TrustTier,
                    isInstalledProtectedDir,
                    level2,
                    DefaultTtl)
                {
                    NetworkBlocked = stateLabel == "SOFT_SUSPENDED_WFP_TTL"
                };

                if (!_leasesByIncident.TryAdd(passport.IncidentId, lease))
                {
                    if (_enforceMode && handle != null)
                    {
                        _enforcement.SetSuspendByVerifiedHandle(handle, suspend: false);
                        lock (tracked.SyncLock)
                        {
                            tracked.IsSuspended = false;
                            tracked.IsHeldInSoftQuarantine = false;
                        }
                    }
                    else
                    {
                        lock (tracked.SyncLock) { tracked.IsHeldInSoftQuarantine = false; }
                    }
                    lease.Dispose();
                    handle = null;
                    return false;
                }

                handle = null;
                slotReserved = false;
                return true;
            }
            finally
            {
                handle?.Dispose();
                if (slotReserved)
                {
                    _activeIncidentByPid.TryRemove(new KeyValuePair<int, string>(passport.Pid, passport.IncidentId));
                }
            }
        }

        public async Task ApplyL3VerdictAsync(string incidentId, TriageVerdict l3, CancellationToken cancellationToken)
        {
            if (!_leasesByIncident.TryGetValue(incidentId, out SoftQuarantineLease? lease))
                return;

            PostL3Resolution resolution;
            lock (lease.SyncLock)
            {
                if (lease.State == SoftQuarantineState.Resolved)
                    return;

                // Если TTL уже истёк и процесс ждёт решения оператора [a], всё равно сохраняем пришедший вердикт L3 для UI.
                lease.LastL3Verdict = l3;
                if (lease.State != SoftQuarantineState.ActiveTtl)
                    return;

                resolution = _policyEngine.EvaluatePostL3Consensus(
                    lease.RiskScore,
                    lease.HasBehavioralSignalBeyondUnsigned,
                    lease.HasSevereBehavioralAnomaly,
                    lease.IsSigned,
                    lease.TrustTier,
                    lease.IsTrustedDirectory,
                    lease.Level2,
                    l3);
            }

            await ExecuteResolutionAsync(lease, resolution, "L3_CONSENSUS", cancellationToken);
        }

        public async Task RunTtlSupervisorAsync(CancellationToken cancellationToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
            try
            {
                while (await timer.WaitForNextTickAsync(cancellationToken))
                {
                    DateTime nowUtc = DateTime.UtcNow;
                    foreach (var kv in _leasesByIncident)
                    {
                        SoftQuarantineLease lease = kv.Value;
                        if (lease.State == SoftQuarantineState.Resolved)
                            continue;

                        // 1. Авто-очистка умерших процессов (например, после внешнего/DWM kill) из ActiveTtl и [APPROVAL].
                        if (!IsLeaseProcessAlive(lease))
                        {
                            await CleanupExitedLeaseAsync(lease, cancellationToken);
                            continue;
                        }

                        // 2. Детекция внешнего NtResumeProcess в режиме --enforce.
                        if (_enforceMode &&
                            lease.VerifiedHandle != null &&
                            NativeProcessApi.TryCheckAllThreadsSuspended(lease.Pid, out bool allSuspended) &&
                            !allSuspended)
                        {
                            _enforcement.SetSuspendByVerifiedHandle(lease.VerifiedHandle, suspend: true);
                            if (!lease.ExternalResumeAlerted)
                            {
                                lease.ExternalResumeAlerted = true;
                                _riskTracker.RecordBehavior(
                                    lease.Pid,
                                    lease.Tracked.StartTimeUtc,
                                    0,
                                    null,
                                    lease.ImagePath,
                                    lease.ChildSha256,
                                    lease.Passport.TrustTier,
                                    "TAMPER_EXTERNAL_RESUME",
                                    75,
                                    $"Обнаружена внешняя разморозка (NtResumeProcess) удерживаемого процесса PID {lease.Pid}");
                                _output.WriteLines(
                                    ConsoleColor.Red,
                                    $"\n[TAMPER-CRITICAL] Обнаружена внешняя разморозка (NtResumeProcess) процесса {lease.ProcessName} (PID: {lease.Pid})!",
                                    "                  Выполнена повторная заморозка (+75 риска).\n");
                            }
                        }

                        if (lease.State != SoftQuarantineState.ActiveTtl || nowUtc < lease.ExpiresAtUtc)
                            continue;

                        PostL3Resolution timeoutResolution = _policyEngine.EvaluateTimeoutConsensus(
                            lease.RiskScore,
                            lease.HasBehavioralSignalBeyondUnsigned,
                            lease.HasSevereBehavioralAnomaly,
                            lease.IsSigned,
                            lease.TrustTier,
                            lease.IsTrustedDirectory,
                            lease.Level2);

                        await ExecuteResolutionAsync(lease, timeoutResolution, "TTL_EXPIRED", cancellationToken);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение TTL-супервизора.
            }
            catch (Exception ex)
            {
                _output.LogError("SoftQuarantineManager.RunTtlSupervisorAsync", ex);
            }
        }

        public List<PendingApprovalSummary> GetPendingApprovals()
        {
            return _leasesByIncident.Values
                .Where(l => l.State == SoftQuarantineState.PendingUserApproval)
                .OrderBy(l => l.CreatedAtUtc)
                .Select(l => new PendingApprovalSummary(
                    l.IncidentId,
                    l.Pid,
                    l.ProcessName,
                    l.ImagePath,
                    l.RiskScore,
                    l.Passport.DeterministicRule,
                    l.LastL3Verdict?.Verdict ?? "NONE",
                    l.LastL3Verdict?.Confidence ?? 0,
                    l.CreatedAtUtc))
                .ToList();
        }

        public async Task<bool> ResolvePendingApprovalAsync(string incidentId, bool killAndQuarantine, CancellationToken cancellationToken)
        {
            if (!_leasesByIncident.TryGetValue(incidentId, out SoftQuarantineLease? lease))
                return false;

            lock (lease.SyncLock)
            {
                if (lease.State != SoftQuarantineState.PendingUserApproval)
                    return false;
            }

            PostL3Resolution resolution = killAndQuarantine
                ? PostL3Resolution.KillAndQuarantine
                : PostL3Resolution.Resume;

            await ExecuteResolutionAsync(lease, resolution, "USER_DECISION", cancellationToken);
            OperatorFeedbackLogger.RecordDecision(
                lease.IncidentId,
                lease.ChildSha256,
                lease.ProcessName,
                lease.ImagePath,
                killAndQuarantine ? "MALICIOUS" : "BENIGN",
                "APPROVAL_MENU");
            return true;
        }

        public void CleanupAllOnShutdown(string trigger)
        {
            int resumed = 0;
            foreach (var kv in _leasesByIncident)
            {
                SoftQuarantineLease lease = kv.Value;
                lock (lease.SyncLock)
                {
                    if (lease.State == SoftQuarantineState.Resolved)
                        continue;

                    if (_enforceMode && lease.VerifiedHandle != null)
                    {
                        if (_enforcement.SetSuspendByVerifiedHandle(lease.VerifiedHandle, suspend: false))
                            resumed++;
                        _enforcement.SuspendOrResumeDescendants(lease.Pid, lease.Tracked.StartTimeUtc, suspend: false);

                        lock (lease.Tracked.SyncLock)
                        {
                            lease.Tracked.IsSuspended = false;
                            lease.Tracked.IsHeldInSoftQuarantine = false;
                        }
                    }

                    if (lease.NetworkBlocked)
                    {
                        _networkContainment.UnblockProcessNetwork(lease.ImagePath);
                        lease.NetworkBlocked = false;
                    }

                    lease.State = SoftQuarantineState.Resolved;
                    lease.Dispose();
                }
            }

            _leasesByIncident.Clear();
            _activeIncidentByPid.Clear();

            if (resumed > 0)
            {
                _output.WriteLine($"\n[SOFT-QUARANTINE:{trigger}] Разморожено удерживаемых процессов: {resumed}");
            }
        }

        private async Task ExecuteResolutionAsync(
            SoftQuarantineLease lease,
            PostL3Resolution resolution,
            string trigger,
            CancellationToken cancellationToken)
        {
            bool transitionToPending = false;
            lock (lease.SyncLock)
            {
                if (lease.State == SoftQuarantineState.Resolved)
                    return;

                if (resolution == PostL3Resolution.PendingUserApproval)
                {
                    if (lease.State == SoftQuarantineState.PendingUserApproval)
                        return;
                    lease.State = SoftQuarantineState.PendingUserApproval;
                    transitionToPending = true;
                }
                else
                {
                    lease.State = SoftQuarantineState.Resolved;
                }
            }

            if (transitionToPending)
            {
                lease.Passport.QuarantineState = "PENDING_USER_APPROVAL";
                await IncidentStore.UpdateQuarantineStateAsync(lease.IncidentId, lease.Passport, cancellationToken);
                _output.WriteLines(
                    ConsoleColor.Yellow,
                    $"\n  [!] ТРЕБУЕТСЯ РЕШЕНИЕ ОПЕРАТОРА ({trigger}): {lease.ProcessName} (PID: {lease.Pid}, Risk: {lease.RiskScore})",
                    $"      Инцидент: {lease.IncidentId} | Путь: {lease.ImagePath}",
                    "      Нажмите [a] + Enter для выбора действия (Убить в карантин / Разморозить).\n");
                return;
            }

            try
            {
                if (resolution == PostL3Resolution.KillAndQuarantine)
                {
                    if (_enforceMode && lease.VerifiedHandle != null)
                    {
                        // Сначала ликвидируем дочерние процессы дерева, затем сам корень.
                        var descendants = NativeProcessApi.GetDescendantProcessesBottomUp(lease.Pid, lease.Tracked.StartTimeUtc, _output.LogError);
                        foreach (var (childPid, childStartUtc, childImg) in descendants)
                        {
                            _enforcement.KillProcessSafe(
                                childPid, childStartUtc, childImg, fileMissingOnDisk: false,
                                $"Дочерний процесс {Path.GetFileName(childImg)} (PID: {childPid}) ликвидирован вместе с PID {lease.Pid}.");
                        }

                        bool killed = _enforcement.KillByVerifiedHandle(
                            lease.VerifiedHandle,
                            lease.Pid,
                            $"Процесс {lease.ProcessName} (PID: {lease.Pid}) ликвидирован по консенсусу L4 ({trigger}).");

                        if (killed)
                        {
                            lock (lease.Tracked.SyncLock)
                            {
                                lease.Tracked.IsSuspended = false;
                                lease.Tracked.IsHeldInSoftQuarantine = false;
                            }
                            BaselineManager.RevokeSha256(lease.ChildSha256);

                            bool quarantined = !lease.Passport.FileMissingOnDisk &&
                                               File.Exists(lease.ImagePath) &&
                                               !PathAndNetworkClassifier.IsSystemWindowsDirectory(lease.ImagePath, _output.LogError) &&
                                               _quarantine.MoveToXorSafe(lease.ImagePath, lease.IncidentId, "TARGET", lease.ChildSha256);

                            _remediation.RemediateForProcess(lease.Pid, lease.ImagePath, lease.IncidentId, _quarantine, _enforceMode);

                            lease.Passport.QuarantineState = quarantined ? "KILLED_AND_XOR_QUARANTINED" : "KILLED_BY_CONSENSUS";
                        }
                        else
                        {
                            // Не оставляем процесс навсегда замороженным после закрытия VerifiedHandle.
                            _enforcement.SetSuspendByVerifiedHandle(lease.VerifiedHandle, suspend: false);
                            _enforcement.SuspendOrResumeDescendants(lease.Pid, lease.Tracked.StartTimeUtc, suspend: false);
                            lock (lease.Tracked.SyncLock)
                            {
                                lease.Tracked.IsSuspended = false;
                                lease.Tracked.IsHeldInSoftQuarantine = false;
                            }
                            lease.Passport.QuarantineState = "KILL_FAILED_RELEASED";
                            _output.WriteErrorLine(
                                $"[L4-WARN] Не удалось ликвидировать {lease.ProcessName} (PID: {lease.Pid}) по консенсусу ({trigger}) — заморозка снята во избежание зависания процесса.");
                        }
                    }
                    else
                    {
                        lock (lease.Tracked.SyncLock)
                        {
                            lease.Tracked.IsSuspended = false;
                            lease.Tracked.IsHeldInSoftQuarantine = false;
                        }
                        lease.Passport.QuarantineState = "AUDIT_WOULD_KILL";
                        _output.WriteLine($"  [AUDIT:L4-КОНСЕНСУС] {lease.ProcessName} (PID: {lease.Pid}) -> был бы ликвидирован ({trigger}).", ConsoleColor.Red);
                    }
                }
                else
                {
                    if (_enforceMode && lease.VerifiedHandle != null)
                    {
                        _enforcement.SetSuspendByVerifiedHandle(lease.VerifiedHandle, suspend: false);
                        _enforcement.SuspendOrResumeDescendants(lease.Pid, lease.Tracked.StartTimeUtc, suspend: false);
                    }
                    lock (lease.Tracked.SyncLock)
                    {
                        lease.Tracked.IsSuspended = false;
                        lease.Tracked.IsHeldInSoftQuarantine = false;
                    }

                    if (resolution == PostL3Resolution.ResumeWithElevatedWatch)
                    {
                        _riskTracker.RecordBehavior(
                            lease.Pid,
                            lease.Tracked.StartTimeUtc,
                            0,
                            null,
                            lease.ImagePath,
                            lease.ChildSha256,
                            lease.Passport.TrustTier,
                            "SOFT_QUARANTINE_WATCH_BOOST",
                            25,
                            $"Усиленное наблюдение после мягкого карантина ({trigger})");

                        lease.Passport.QuarantineState = _enforceMode ? "RELEASED_ELEVATED_WATCH" : "AUDIT_WOULD_WATCH";
                        _output.WriteLine(
                            $"  [L4:{trigger}] {lease.ProcessName} (PID: {lease.Pid}) переведён под усиленное наблюдение (+25 риска).",
                            ConsoleColor.DarkYellow);
                    }
                    else
                    {
                        lease.Passport.QuarantineState = _enforceMode ? "RELEASED_BY_CONSENSUS" : "AUDIT_WOULD_RELEASE";
                        _output.WriteLine(
                            $"  [L4:{trigger}] {lease.ProcessName} (PID: {lease.Pid}) разморожен по консенсусу.",
                            ConsoleColor.Green);
                    }
                }

                await IncidentStore.UpdateQuarantineStateAsync(lease.IncidentId, lease.Passport, cancellationToken);
            }
            finally
            {
                if (lease.NetworkBlocked)
                {
                    _networkContainment.UnblockProcessNetwork(lease.ImagePath);
                    lease.NetworkBlocked = false;
                }
                _leasesByIncident.TryRemove(lease.IncidentId, out _);
                _activeIncidentByPid.TryRemove(new KeyValuePair<int, string>(lease.Pid, lease.IncidentId));
                lease.Dispose();
            }
        }

        private bool IsLeaseProcessAlive(SoftQuarantineLease lease)
        {
            if (lease.VerifiedHandle != null && !lease.VerifiedHandle.IsInvalid && !lease.VerifiedHandle.IsClosed)
            {
                bool addedRef = false;
                try
                {
                    lease.VerifiedHandle.DangerousAddRef(ref addedRef);
                    return NativeProcessApi.IsHandleProcessAlive(lease.VerifiedHandle.DangerousGetHandle());
                }
                finally
                {
                    if (addedRef)
                        lease.VerifiedHandle.DangerousRelease();
                }
            }

            return NativeProcessApi.IsProcessAliveVerified(
                lease.Pid,
                lease.Tracked.StartTimeUtc,
                lease.ImagePath,
                lease.Passport.FileMissingOnDisk,
                path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                _output.LogError);
        }

        private async Task CleanupExitedLeaseAsync(SoftQuarantineLease lease, CancellationToken cancellationToken)
        {
            lock (lease.SyncLock)
            {
                if (lease.State == SoftQuarantineState.Resolved)
                    return;
                lease.State = SoftQuarantineState.Resolved;
            }

            try
            {
                lock (lease.Tracked.SyncLock)
                {
                    lease.Tracked.IsSuspended = false;
                    lease.Tracked.IsHeldInSoftQuarantine = false;
                }

                if (lease.NetworkBlocked)
                {
                    _networkContainment.UnblockProcessNetwork(lease.ImagePath);
                    lease.NetworkBlocked = false;
                }

                lease.Passport.QuarantineState = "EXITED_EXTERNALLY";
                await IncidentStore.UpdateQuarantineStateAsync(lease.IncidentId, lease.Passport, cancellationToken);
                _output.WriteLine(
                    $"  [APPROVAL-CLEANUP] Процесс {lease.ProcessName} (PID: {lease.Pid}) завершился извне — удалён из очереди ожидания.",
                    ConsoleColor.DarkGray);
            }
            finally
            {
                _leasesByIncident.TryRemove(lease.IncidentId, out _);
                _activeIncidentByPid.TryRemove(new KeyValuePair<int, string>(lease.Pid, lease.IncidentId));
                lease.Dispose();
            }
        }
    }
}
