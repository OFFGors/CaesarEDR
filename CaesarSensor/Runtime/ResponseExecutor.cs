using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using CaesarSensor.Ai;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Response;
using CaesarSensor.Storage;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Исполнитель решений Уровня 4: превентивная заморозка, ликвидация, отзыв хэшей,
    /// XOR-карантин, запись в SQLite и постановка в очередь LLM.
    /// </summary>
    internal sealed class ResponseExecutor
    {
        private readonly SensorOptions _options;
        private readonly SensorLifecycle _lifecycle;
        private readonly ProcessEnforcementService _enforcement;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly QuarantineService _quarantine;
        private readonly PersistenceRemediationService _remediation;
        private readonly EnrichmentCoordinator _enrichment;
        private readonly SoftQuarantineManager _softQuarantine;
        private readonly ISensorOutput _output;

        public ResponseExecutor(
            SensorOptions options,
            SensorLifecycle lifecycle,
            ProcessEnforcementService enforcement,
            TrackedProcessRegistry trackedRegistry,
            QuarantineService quarantine,
            PersistenceRemediationService remediation,
            EnrichmentCoordinator enrichment,
            SoftQuarantineManager softQuarantine,
            ISensorOutput output)
        {
            _options = options;
            _lifecycle = lifecycle;
            _enforcement = enforcement;
            _trackedRegistry = trackedRegistry;
            _quarantine = quarantine;
            _remediation = remediation;
            _enrichment = enrichment;
            _softQuarantine = softQuarantine;
            _output = output;
        }

        public async Task ExecutePolicyDecisionAsync(
            IncidentPassport passport,
            PolicyDecision decision,
            TrackedProcess? tracked,
            string eventScope,
            bool canActOnPid,
            bool hasBehavioralSignalBeyondUnsigned = true,
            bool hasSevereBehavioralAnomaly = false,
            Level2Assessment? level2 = null,
            ConsoleColor? bannerColor = null,
            string[]? bannerLines = null,
            Action? onNewNonCoalescedIncident = null)
        {
            bool targetKilled = false;
            bool shouldQuarantineTarget = false;
            bool shouldQuarantineParent = false;
            string verifiedParentImageToQuarantine = "";
            bool wasSuspendedByThisFlow = false;
            bool softQuarantineAcquired = false;

            try
            {
                if (tracked != null && decision.ShouldSoftQuarantineWithTtl)
                {
                    softQuarantineAcquired = _softQuarantine.TryAcquireSoftQuarantine(
                        passport,
                        tracked,
                        hasBehavioralSignalBeyondUnsigned,
                        hasSevereBehavioralAnomaly,
                        level2 ?? Level2Assessment.NotExecuted,
                        out string sqState);
                    if (softQuarantineAcquired)
                    {
                        passport.QuarantineState = sqState;
                    }
                }

                if (tracked != null && decision.ShouldSuspendPreemptively && !softQuarantineAcquired)
                {
                    if (_options.EnforceMode && !_lifecycle.IsShuttingDown && canActOnPid)
                    {
                        lock (tracked.SyncLock)
                        {
                            if (!_lifecycle.IsShuttingDown && !tracked.IsSuspended &&
                                _enforcement.SetProcessSuspendState(passport.Pid, suspend: true, tracked.StartTimeUtc, tracked.ImagePath, tracked.FileMissingOnDisk))
                            {
                                tracked.IsSuspended = true;
                                wasSuspendedByThisFlow = true;
                                if (_lifecycle.IsShuttingDown)
                                {
                                    if (_enforcement.TryResumeVerifiedProcess(tracked))
                                        tracked.IsSuspended = false;
                                    wasSuspendedByThisFlow = false;
                                }
                                else
                                {
                                    _output.WriteLine($"  [ENFORCE:ПАУЗА] Процесс {passport.ProcessName} (PID: {passport.Pid}) заморожен перед исполнением решения [{decision.RuleId}].", ConsoleColor.DarkYellow);
                                }
                            }
                        }
                    }
                    else if (!_options.EnforceMode)
                    {
                        _output.WriteLine($"  [AUDIT] Заморозка пропущена для {passport.ProcessName} (активен режим Audit).", ConsoleColor.DarkYellow);
                    }
                }

                if (_options.EnforceMode && tracked != null && canActOnPid && decision.Verdict == "CRITICAL")
                {
                    if (decision.ShouldKill)
                    {
                        targetKilled = _enforcement.KillProcessTreeSafe(
                            passport.Pid,
                            tracked.StartTimeUtc,
                            tracked.ImagePath,
                            tracked.FileMissingOnDisk,
                            $"Цель PID {passport.Pid} ликвидирована по решению [{decision.RuleId}].");

                        if (targetKilled)
                        {
                            lock (tracked.SyncLock)
                            {
                                tracked.IsSuspended = false;
                            }
                            wasSuspendedByThisFlow = false;

                            if (!PathAndNetworkClassifier.IsSystemWindowsDirectory(passport.ImagePath, _output.LogError) &&
                                !DetectionCatalog.ScriptEngines.Contains(passport.ProcessName))
                            {
                                BaselineManager.RevokeSha256(passport.ChildSha256);
                            }

                            if (decision.ShouldQuarantine &&
                                !passport.FileMissingOnDisk &&
                                File.Exists(passport.ImagePath) &&
                                !PathAndNetworkClassifier.IsSystemWindowsDirectory(passport.ImagePath, _output.LogError))
                            {
                                shouldQuarantineTarget = true;
                            }
                        }
                    }

                    if (decision.ShouldKillUserSpaceParent)
                    {
                        int verifiedParentPid;
                        DateTime? verifiedParentStartUtc;
                        string verifiedParentImage;
                        lock (tracked.SyncLock)
                        {
                            verifiedParentPid = tracked.VerifiedParentPid;
                            verifiedParentStartUtc = tracked.VerifiedParentStartTimeUtc;
                            verifiedParentImage = tracked.VerifiedParentImagePath;
                        }

                        if (verifiedParentPid > 4 &&
                            verifiedParentStartUtc.HasValue &&
                            !string.IsNullOrWhiteSpace(verifiedParentImage) &&
                            CommandLineIndicators.CanSafelyKillParent(verifiedParentImage, passport.ParentTrustTier))
                        {
                            bool parentKilled = _enforcement.KillProcessSafe(
                                verifiedParentPid,
                                verifiedParentStartUtc.Value,
                                verifiedParentImage,
                                fileMissingOnDisk: false,
                                $"Дроппер-родитель PID {verifiedParentPid} ликвидирован.");

                            if (parentKilled)
                            {
                                BaselineManager.RevokeSha256(passport.ParentSha256);
                                if (File.Exists(verifiedParentImage) &&
                                    !PathAndNetworkClassifier.IsSystemWindowsDirectory(verifiedParentImage, _output.LogError))
                                {
                                    shouldQuarantineParent = true;
                                    verifiedParentImageToQuarantine = verifiedParentImage;
                                }
                            }
                        }
                    }
                }

                if (wasSuspendedByThisFlow && tracked != null && !targetKilled)
                {
                    lock (tracked.SyncLock)
                    {
                        if (tracked.IsSuspended)
                        {
                            if (_enforcement.TryResumeVerifiedProcess(tracked))
                                _output.WriteLine($"  [ОТПУЩЕН] Процесс PID {passport.Pid} разморожен (убийство не выполнено).");
                            tracked.IsSuspended = false;
                        }
                    }
                    wasSuspendedByThisFlow = false;
                }

                string telemetryJson = EnrichmentCoordinator.BuildTelemetryJson(passport);
                string plannedStatus;
                if (decision.SkipEnrichmentByPolicy ||
                    string.Equals(passport.EnrichmentStatus, "SKIPPED_POLICY", StringComparison.Ordinal) ||
                    string.Equals(passport.EnrichmentStatus, "DISABLED", StringComparison.Ordinal))
                {
                    plannedStatus = string.Equals(passport.EnrichmentStatus, "DISABLED", StringComparison.Ordinal)
                        ? "DISABLED"
                        : "SKIPPED_POLICY";
                    SensorMetrics.RecordEnrichmentSkippedPolicy();
                }
                else
                {
                    plannedStatus = _enrichment.EvaluatePolicy(decision.Verdict, decision.RuleId, passport.ChildSha256, decision.EnrichmentPriority);
                }

                passport.EnrichmentStatus = plannedStatus;
                passport.AiDecision = null;

                bool forceNewRecord = shouldQuarantineTarget ||
                                      shouldQuarantineParent ||
                                      decision.EnrichmentPriority == EnrichmentPriority.P0_Urgent;
                bool persistDossier = decision.ShouldSaveDossier || forceNewRecord;

                // Выполняем XOR-карантин и транзакционный откат персистентности ДО записи в SQLite,
                // чтобы изъять вредоносный файл максимально быстро и сразу сохранить финальный QuarantineState.
                bool targetQuarantined = shouldQuarantineTarget &&
                                         _quarantine.MoveToXorSafe(passport.ImagePath, passport.IncidentId, "TARGET", passport.ChildSha256);
                bool parentQuarantined = shouldQuarantineParent &&
                                         _quarantine.MoveToXorSafe(verifiedParentImageToQuarantine, passport.IncidentId, "PARENT", passport.ParentSha256);

                if (targetKilled && (targetQuarantined || decision.ShouldQuarantine))
                {
                    _remediation.RemediateForProcess(passport.Pid, passport.ImagePath, passport.IncidentId, _quarantine, _options.EnforceMode);
                }

                if (targetQuarantined || parentQuarantined)
                {
                    passport.QuarantineState = targetQuarantined && parentQuarantined
                        ? "XOR_TARGET_AND_PARENT"
                        : (targetQuarantined ? "XOR_TARGET" : "XOR_PARENT");
                }

                IncidentRecordResult storeResult = persistDossier
                    ? await IncidentStore.RecordIncidentAsync(passport, forceNewRecord, _lifecycle.Token)
                    : new IncidentRecordResult(passport.IncidentId, IsCoalescedDuplicate: false, OccurrenceCount: 1);

                if (storeResult.IsCoalescedDuplicate)
                {
                    SensorMetrics.RecordIncidentCoalesced();
                    _output.WriteLine(
                        $"  [COALESCED x{storeResult.OccurrenceCount}] [{decision.RuleId}] {passport.ProcessName} (PID: {passport.Pid}) -> {storeResult.IncidentId}",
                        ConsoleColor.DarkGray);
                    return;
                }

                if (persistDossier)
                    SensorMetrics.RecordIncidentRecorded();

                onNewNonCoalescedIncident?.Invoke();

                if (bannerLines is { Length: > 0 })
                    _output.WriteLines(bannerColor, bannerLines);

                if (plannedStatus == "PENDING")
                {
                    var workItem = new EnrichmentWorkItem(passport, telemetryJson, decision);
                    if (_enrichment.TryEnqueue(workItem))
                    {
                        SensorMetrics.RecordEnrichmentQueued();
                    }
                    else
                    {
                        SensorMetrics.RecordEnrichmentDropped();
                        passport.EnrichmentStatus = "SKIPPED_OVERLOAD";
                        if (persistDossier)
                        {
                            await IncidentStore.UpdateEnrichmentAsync(passport.IncidentId, passport, _lifecycle.Token);
                        }
                        if (softQuarantineAcquired)
                        {
                            await _softQuarantine.ApplyL3VerdictAsync(
                                passport.IncidentId,
                                new TriageVerdict { Verdict = "UNCERTAIN", Outcome = TriageOutcomeKind.SkippedOverload },
                                _lifecycle.Token);
                        }
                    }
                }
                else if (softQuarantineAcquired)
                {
                    await _softQuarantine.ApplyL3VerdictAsync(
                        passport.IncidentId,
                        new TriageVerdict { Verdict = "UNCERTAIN", Outcome = TriageOutcomeKind.SkippedOverload },
                        _lifecycle.Token);
                }

                var alertLines = new List<string>(7)
                {
                    $"\n  =================== [АЛЕРТ {_options.BannerMode} / {decision.RuleId}] ===================",
                    $"  СЕНСОР:        {passport.EventType}",
                    $"  ЦЕЛЬ:          {passport.ProcessName} (PID: {passport.Pid})",
                    $"  ВЕРДИКТ ЯДРА:  {decision.Verdict} -> {decision.Action}",
                    $"  LLM ОБОГАЩ.:   [{passport.EnrichmentStatus}]"
                };
                if (persistDossier)
                    alertLines.Add($"  ДОСЬЕ:         SQLite [{passport.IncidentId}]");
                alertLines.Add("  ====================================================================\n");

                _output.WriteLines(
                    decision.Verdict == "CRITICAL" ? ConsoleColor.Red : ConsoleColor.Yellow,
                    alertLines.ToArray());
            }
            catch (Exception ex)
            {
                _output.LogError($"ExecutePolicyDecisionAsync ({passport.ProcessName}, PID {passport.Pid})", ex);
            }
            finally
            {
                if (wasSuspendedByThisFlow && tracked != null && !targetKilled)
                {
                    lock (tracked.SyncLock)
                    {
                        if (tracked.IsSuspended)
                        {
                            if (_enforcement.TryResumeVerifiedProcess(tracked))
                                _output.WriteLine($"  [ОТПУЩЕН:FINALLY] Процесс PID {passport.Pid} гарантированно разморожен.");
                            tracked.IsSuspended = false;
                        }
                    }
                }

                if (tracked != null)
                    _trackedRegistry.ReleaseScope(tracked, eventScope, targetKilled);
            }
        }
    }
}
