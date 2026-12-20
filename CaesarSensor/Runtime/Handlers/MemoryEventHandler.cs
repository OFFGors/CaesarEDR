using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Telemetry;
using CaesarSensor.Trust;

namespace CaesarSensor.Runtime.Handlers
{
    /// <summary>
    /// Нормализатор событий вмешательства в память и подмены образа (Sysmon EventID 8, 10, 25)
    /// с неблокирующей отложенной перепроверкой гонки CreateProcess.
    /// </summary>
    internal sealed class MemoryEventHandler
    {
        private readonly record struct DeferredMemoryCheck(ParsedSysmonEvent Event, DateTime ReadyAtUtc);
        private readonly record struct SplitHandleState(uint AccumulatedMask, DateTime LastSeenUtc);
        private static readonly TimeSpan SplitHandleWindow = TimeSpan.FromSeconds(15);

        private readonly SelfProcessIdentity _selfIdentity;
        private readonly TrustedInferenceRegistry _inferenceRegistry;
        private readonly DeterministicRuleEngine _ruleEngine;
        private readonly ProcessRiskTracker _riskTracker;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly DetectionPipeline _pipeline;
        private readonly ISensorOutput _output;
        private readonly Action<ParsedSysmonEvent> _requeueToShard;

        private readonly ConcurrentDictionary<(int SrcPid, int TargetPid), SplitHandleState> _splitHandleAccess = new();
        private readonly ConcurrentDictionary<int, DateTime> _recentExternalWriteTargets = new();
        private static readonly TimeSpan ExternalWriteCorrelationWindow = TimeSpan.FromSeconds(60);

        private readonly Channel<DeferredMemoryCheck> _deferredChannel = Channel.CreateBounded<DeferredMemoryCheck>(
            new BoundedChannelOptions(512)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

        public MemoryEventHandler(
            SelfProcessIdentity selfIdentity,
            TrustedInferenceRegistry inferenceRegistry,
            DeterministicRuleEngine ruleEngine,
            ProcessRiskTracker riskTracker,
            TrackedProcessRegistry trackedRegistry,
            DetectionPipeline pipeline,
            ISensorOutput output,
            Action<ParsedSysmonEvent> requeueToShard)
        {
            _selfIdentity = selfIdentity;
            _inferenceRegistry = inferenceRegistry;
            _ruleEngine = ruleEngine;
            _riskTracker = riskTracker;
            _trackedRegistry = trackedRegistry;
            _pipeline = pipeline;
            _output = output;
            _requeueToShard = requeueToShard;
        }

        public void CompleteDeferredWriter() => _deferredChannel.Writer.TryComplete();

        public async Task RunDeferredChecksAsync(CancellationToken cancellationToken)
        {
            try
            {
                await foreach (DeferredMemoryCheck item in _deferredChannel.Reader.ReadAllAsync(cancellationToken))
                {
                    try
                    {
                        TimeSpan remaining = item.ReadyAtUtc - DateTime.UtcNow;
                        if (remaining > TimeSpan.Zero)
                            await Task.Delay(remaining, cancellationToken);

                        // Возвращаем отложенную проверку в исходный PID-шард, чтобы не нарушать
                        // последовательность обработки событий одного процесса.
                        _requeueToShard(item.Event with { IsDeferredRecheck = true });
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        _output.LogError("RunDeferredChecksAsync", ex);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение очереди отложенной проверки.
            }
        }

        public async Task HandleMemoryAccessAsync(ParsedSysmonEvent evt)
        {
            int eventId = evt.EventId;
            int srcPid = evt.ProcessId;
            int targetPid = evt.SecondaryProcessId;
            string srcImage = evt.Image;
            string targetImage = evt.SecondaryImage;
            string grantedAccessStr = eventId == 10 ? evt.GrantedAccess : "";

            if (srcPid == _selfIdentity.SelfPid || srcPid <= 4) return;

            if (eventId == 10 &&
                targetPid == _selfIdentity.SelfPid &&
                _selfIdentity.ParentPid > 4 &&
                srcPid == _selfIdentity.ParentPid &&
                (DateTime.UtcNow - _selfIdentity.SelfStartTimeUtc).TotalSeconds <= 10.0)
            {
                if (!PathAndNetworkClassifier.TryNormalizeImagePath(srcImage, out string selfParentImg, out bool parentMissing, _output.LogError))
                    return;

                bool parentIdentityOk = _selfIdentity.ParentStartTimeUtc.HasValue &&
                    NativeProcessApi.TryGetVerifiedLiveProcessStartTimeUtc(
                        srcPid,
                        selfParentImg,
                        parentMissing,
                        path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                        out DateTime parentLiveStart,
                        _output.LogError) &&
                    Math.Abs((parentLiveStart - _selfIdentity.ParentStartTimeUtc.Value).TotalMilliseconds) <= 50;

                if (parentIdentityOk)
                    return;
            }

            if ((eventId == 8 || eventId == 10) && targetPid == srcPid)
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(srcImage, out string resolvedSrcImage, out _, _output.LogError))
                return;

            string srcName = Path.GetFileName(resolvedSrcImage).ToLowerInvariant();
            string targetName = Path.GetFileName(targetImage).ToLowerInvariant();
            string normalizedTargetImage = PathAndNetworkClassifier.TryNormalizeImagePath(targetImage, out string normTarget, out _, _output.LogError)
                ? normTarget
                : targetImage;

            uint effectiveMask = 0;
            if (eventId == 10)
            {
                bool isCriticalTarget = DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                                        PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normalizedTargetImage, _output.LogError);
                bool isProtectedShellTarget = DetectionCatalog.IsProtectedSessionShellTarget(normalizedTargetImage, targetName, _output.LogError);
                bool isSelfDefenseTarget = _ruleEngine.IsSelfDefenseMemoryTarget(targetPid, normalizedTargetImage, targetName);
                bool isBrowserTarget = DetectionCatalog.BrowserCredentialTargets.Contains(targetName);

                if (!PathAndNetworkClassifier.TryParseAccessMask(grantedAccessStr, out uint mask))
                    return;

                // Детекция split-handle (разделение 0x0008 VM_OPERATION и 0x0020 VM_WRITE на два вызова OpenProcess).
                effectiveMask = AccumulateSplitHandleMask(srcPid, targetPid, mask);

                const uint DestructiveControlMask =
                    NativeProcessApi.PROCESS_TERMINATE |
                    NativeProcessApi.PROCESS_SUSPEND_RESUME |
                    NativeProcessApi.WRITE_DAC |
                    NativeProcessApi.WRITE_OWNER;

                bool hasUnbackedCallTrace = CallTraceAnalyzer.HasDirectUnbackedCaller(evt.ArtifactDetails);

                // Фиксируем попытки PROCESS_TERMINATE для последующей корреляции с EventID 5 (ProcessTerminate).
                if ((mask & NativeProcessApi.PROCESS_TERMINATE) != 0 &&
                    (isProtectedShellTarget || isCriticalTarget || isSelfDefenseTarget || !PathAndNetworkClassifier.IsTrustedDirectory(resolvedSrcImage, _output.LogError)))
                {
                    RecordTerminateAttemptForCorrelation(evt, resolvedSrcImage, targetPid, targetName, normalizedTargetImage, grantedAccessStr, mask, hasUnbackedCallTrace);
                }

                if (isCriticalTarget || isSelfDefenseTarget)
                {
                    bool hasDangerousMask = isSelfDefenseTarget
                        ? DeterministicRuleEngine.HasSelfDefenseTamperMask(effectiveMask)
                        : ((effectiveMask & (NativeProcessApi.ACCESS_VM_READ |
                                             NativeProcessApi.PROCESS_DUP_HANDLE |
                                             NativeProcessApi.PROCESS_CREATE_PROCESS |
                                             DestructiveControlMask)) != 0 ||
                           (effectiveMask & NativeProcessApi.ACCESS_ALL_MASK) == NativeProcessApi.ACCESS_ALL_MASK);
                    if (!hasDangerousMask)
                        return;

                    // Запуск короткоживущего CLI-клиента (--ctl) из PowerShell/CMD/OpenConsole открывает handle
                    // к дочернему процессу CaesarSensor.exe (PID != _selfPid), что не является атакой на живой сенсор.
                    if (isSelfDefenseTarget &&
                        targetPid != _selfIdentity.SelfPid &&
                        PathAndNetworkClassifier.IsOwnSensorImagePath(normalizedTargetImage) &&
                        !hasUnbackedCallTrace)
                    {
                        if (IsBenignCreateProcessChildHandle(srcPid, resolvedSrcImage, targetPid, evt.SecondaryProcessGuid, normalizedTargetImage, targetName, mask, evt.ArtifactDetails))
                            return;

                        bool isConsoleOrShellHost =
                            srcName is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "conhost.exe" or "openconsole.exe";
                        if (isConsoleOrShellHost)
                        {
                            FileTrustInfo srcTrust = FileTrustCache.GetOrInspect(resolvedSrcImage);
                            if (srcTrust.IsSigned && string.Equals(srcTrust.TrustTier, "Microsoft", StringComparison.Ordinal))
                                return;
                        }
                    }
                }
                else if (isProtectedShellTarget)
                {
                    bool hasShellTamperMask =
                        (effectiveMask & DestructiveControlMask) != 0 ||
                        (effectiveMask & (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION)) ==
                        (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION) ||
                        (effectiveMask & NativeProcessApi.ACCESS_ALL_MASK) == NativeProcessApi.ACCESS_ALL_MASK;
                    if (!hasShellTamperMask)
                        return;
                }
                else
                {
                    bool hasInjectionWriteMask = (effectiveMask & (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION)) ==
                                                 (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION);
                    bool hasBrowserVmRead = isBrowserTarget && (effectiveMask & NativeProcessApi.ACCESS_VM_READ) != 0;
                    bool hasUnbackedSuspiciousAccess = hasUnbackedCallTrace &&
                                                       (effectiveMask & (NativeProcessApi.ACCESS_VM_READ |
                                                                         NativeProcessApi.ACCESS_VM_WRITE |
                                                                         NativeProcessApi.ACCESS_VM_OPERATION |
                                                                         NativeProcessApi.PROCESS_CREATE_THREAD |
                                                                         NativeProcessApi.PROCESS_DUP_HANDLE |
                                                                         NativeProcessApi.PROCESS_TERMINATE)) != 0;

                    if (!hasInjectionWriteMask && !hasBrowserVmRead && !hasUnbackedSuspiciousAccess)
                        return;

                    if (hasInjectionWriteMask && !hasUnbackedCallTrace && !DetectionCatalog.InjectionLolbinNames.Contains(srcName))
                    {
                        if (IsBenignPowerShellManagementAccess(srcName, targetName, mask, evt.ArtifactDetails))
                            return;

                        if (IsBenignCreateProcessChildHandle(srcPid, resolvedSrcImage, targetPid, evt.SecondaryProcessGuid, normalizedTargetImage, targetName, mask, evt.ArtifactDetails))
                            return;

                        if (!evt.IsDeferredRecheck &&
                            (mask == 0x001FFFFF || mask == 0x001F0FFF || mask == 0x101FFFFF) &&
                            !DetectionCatalog.InjectionTargetNames.Contains(targetName) &&
                            !PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedSrcImage))
                        {
                            // Неблокирующая отложенная перепроверка с возвратом в PID-шард.
                            _deferredChannel.Writer.TryWrite(new DeferredMemoryCheck(evt, DateTime.UtcNow.AddMilliseconds(150)));
                            return;
                        }
                    }
                }
            }
            else if (eventId == 8)
            {
                // Штатный консольный поток CtrlRoutine от системного csrss.exe (Microsoft) при остановке/закрытии консольного процесса.
                if (string.Equals(srcName, "csrss.exe", StringComparison.OrdinalIgnoreCase) &&
                    PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedSrcImage, _output.LogError))
                {
                    FileTrustInfo srcTrust = FileTrustCache.GetOrInspect(resolvedSrcImage);
                    if (srcTrust.IsSigned && string.Equals(srcTrust.TrustTier, "Microsoft", StringComparison.Ordinal))
                    {
                        string startInfo = evt.ArtifactDetails ?? "";
                        bool isBenignCtrlThread =
                            targetPid != _selfIdentity.SelfPid ||
                            startInfo.Contains("CtrlRoutine", StringComparison.OrdinalIgnoreCase) ||
                            startInfo.Contains("kernelbase.dll", StringComparison.OrdinalIgnoreCase) ||
                            startInfo.Contains("kernel32.dll", StringComparison.OrdinalIgnoreCase);
                        if (isBenignCtrlThread)
                            return;
                    }
                }
            }

            await EvaluateAndDispatchMemoryAccessAsync(evt, effectiveMask);
        }

        private void RecordSuspiciousExternalWriteTarget(int targetPid, int eventId, uint effectiveMask)
        {
            if (targetPid <= 4)
                return;

            bool isWriteOrThread =
                eventId == 8 ||
                (effectiveMask & (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION)) ==
                (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION) ||
                (effectiveMask & NativeProcessApi.PROCESS_CREATE_THREAD) != 0;

            if (!isWriteOrThread)
                return;

            DateTime nowUtc = DateTime.UtcNow;
            _recentExternalWriteTargets[targetPid] = nowUtc;

            if (_recentExternalWriteTargets.Count > 2048)
            {
                DateTime cutoff = nowUtc - ExternalWriteCorrelationWindow;
                foreach (var kv in _recentExternalWriteTargets)
                {
                    if (kv.Value < cutoff)
                        _recentExternalWriteTargets.TryRemove(kv.Key, out _);
                }
            }
        }

        private bool HasRecentExternalMemoryWrite(int targetPid)
        {
            if (targetPid <= 4 || !_recentExternalWriteTargets.TryGetValue(targetPid, out DateTime seenUtc))
                return false;

            if ((DateTime.UtcNow - seenUtc) <= ExternalWriteCorrelationWindow)
                return true;

            _recentExternalWriteTargets.TryRemove(targetPid, out _);
            return false;
        }

        private async Task EvaluateAndDispatchMemoryAccessAsync(ParsedSysmonEvent evt, uint effectiveMask)
        {
            int eventId = evt.EventId;
            int srcPid = evt.ProcessId;
            int targetPid = evt.SecondaryProcessId;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedSrcImage, out bool fileMissingOnDisk, _output.LogError))
                return;

            string srcName = Path.GetFileName(resolvedSrcImage).ToLowerInvariant();
            string targetName = Path.GetFileName(evt.SecondaryImage).ToLowerInvariant();
            string normalizedTargetImage = PathAndNetworkClassifier.TryNormalizeImagePath(evt.SecondaryImage, out string normTarget, out _, _output.LogError)
                ? normTarget
                : evt.SecondaryImage;
            string grantedAccessStr = eventId == 10 ? evt.GrantedAccess : "";

            FileTrustInfo srcTrust = fileMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedSrcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                srcPid,
                resolvedSrcImage,
                fileMissingOnDisk,
                evt.UtcTime,
                ref srcTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(srcTrust.Sha256, resolvedSrcImage, srcTrust))
                return;

            bool isCriticalOrShellOrSelf =
                (DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                 PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normalizedTargetImage, _output.LogError)) ||
                DetectionCatalog.IsProtectedSessionShellTarget(normalizedTargetImage, targetName, _output.LogError) ||
                _ruleEngine.IsSelfDefenseMemoryTarget(targetPid, normalizedTargetImage, targetName);

            bool isBroadMemorySweep = false;
            if (eventId == 10 && !isCriticalOrShellOrSelf &&
                !CallTraceAnalyzer.HasDirectUnbackedCaller(evt.ArtifactDetails))
            {
                int distinctTargets3s = _riskTracker.RecordMemorySweepTarget(
                    srcPid, trackedStartUtc, resolvedSrcImage, srcTrust.Sha256, srcTrust.TrustTier, targetPid);
                isBroadMemorySweep = distinctTargets3s >= 8;
            }

            // Всегда фиксируем внешние VM_WRITE/CreateRemoteThread цели (даже при широком обходе памяти),
            // чтобы 8-целевой флуд OpenProcess не мог скрыть последующий Process Hollowing (EventID 25).
            RecordSuspiciousExternalWriteTarget(targetPid, eventId, effectiveMask);

            BinaryIdentity srcId = DetectionCatalog.CreateBinaryIdentity(
                resolvedSrcImage, srcTrust.OriginalFileName, srcTrust.InternalName);

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                EventScope = "Memory",
                Pid = srcPid,
                ProcessGuid = evt.ProcessGuid,
                SecondaryProcessGuid = evt.SecondaryProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = srcName,
                ImagePath = resolvedSrcImage,
                Trust = srcTrust,
                Identity = srcId,
                MemoryEventId = eventId,
                TargetPid = targetPid,
                TargetProcessName = targetName,
                TargetImagePath = normalizedTargetImage,
                GrantedAccess = grantedAccessStr,
                EffectiveAccessMask = effectiveMask,
                IsBroadMemorySweep = isBroadMemorySweep,
                CallTrace = evt.ArtifactDetails,
                StartModule = evt.StartModule
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleProcessTamperingAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfIdentity.SelfPid || pid <= 4)
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedImage, out bool fileMissingOnDisk, _output.LogError))
                return;

            FileTrustInfo trust = fileMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedImage,
                fileMissingOnDisk,
                evt.UtcTime,
                ref trust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(trust.Sha256, resolvedImage, trust))
                return;

            string procName = Path.GetFileName(resolvedImage).ToLowerInvariant();
            string tamperType = string.IsNullOrWhiteSpace(evt.TargetArtifact) ? "UnknownTampering" : evt.TargetArtifact.Trim();

            bool launchedViaTrustedJunction = false;
            bool hasVerifiedTrustedParent = false;
            string parentImage = "";
            FileTrustInfo parentTrust = FileTrustInfo.Missing;

            bool hasChildRel = _trackedRegistry.TryGetRecentChildParent(pid, out RecentChildParent childRel, evt.ProcessGuid);
            if (!hasChildRel &&
                !evt.IsDeferredRecheck &&
                trust.IsSigned &&
                string.Equals(trust.TrustTier, "ThirdParty", StringComparison.Ordinal) &&
                PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage, _output.LogError))
            {
                // Закрытие гонки Sysmon EventID 25 < EventID 1 (например gsudo.exe при старте через NTFS junction):
                // откладываем на 150мс в PID-шард, чтобы ProcessCreate успел зафиксировать junction и родителя.
                _deferredChannel.Writer.TryWrite(new DeferredMemoryCheck(evt, DateTime.UtcNow.AddMilliseconds(150)));
                return;
            }

            if (hasChildRel)
            {
                launchedViaTrustedJunction = childRel.LaunchedViaTrustedJunction;
                parentImage = childRel.ParentImagePath;
                if (!string.IsNullOrWhiteSpace(parentImage) && File.Exists(parentImage))
                {
                    parentTrust = FileTrustCache.GetOrInspect(parentImage);
                    BinaryIdentity parentId = DetectionCatalog.CreateBinaryIdentity(
                        parentImage, parentTrust.OriginalFileName, parentTrust.InternalName);
                    bool isSelfRespawn = PathAndNetworkClassifier.CanonicalPathsEqual(parentImage, resolvedImage);
                    bool parentIsLolbinOrRenamed =
                        DetectionCatalog.IsAnyAbusableOrSecurityUtility(parentId) ||
                        DetectionCatalog.IsRenamedKnownUtility(parentId, parentImage, out _);

                    bool parentHasRisk = false;
                    if (childRel.ParentPid > 4 &&
                        _trackedRegistry.TryGetLastKnownInstance(childRel.ParentPid, out _, out DateTime parentStartUtc, out _))
                    {
                        RiskSnapshot pRisk = _riskTracker.GetSnapshot(childRel.ParentPid, parentStartUtc);
                        parentHasRisk = pRisk.TotalScore > 0 || pRisk.HasSevereBehavioralAnomaly;
                    }

                    // Разрешаем доверенного родителя для EventID 25 только если это self-respawn того же бинарника
                    // (VirtualBoxVM -> VirtualBoxVM) либо чистый подписанный не-LOLBin родитель без риска.
                    hasVerifiedTrustedParent = parentTrust.IsSigned &&
                                               PathAndNetworkClassifier.IsTrustedDirectory(parentImage, _output.LogError) &&
                                               !parentHasRisk &&
                                               (isSelfRespawn || !parentIsLolbinOrRenamed);
                }
            }

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                EventScope = "ProcessTampering",
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedImage,
                Trust = trust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedImage, trust.OriginalFileName, trust.InternalName),
                ParentImagePath = parentImage,
                ParentTrust = parentTrust,
                HasVerifiedTrustedParent = hasVerifiedTrustedParent,
                LaunchedViaTrustedJunction = launchedViaTrustedJunction,
                TargetArtifact = tamperType,
                HasExternalMemoryWriteToSelf = HasRecentExternalMemoryWrite(pid),
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails)
            };

            await _pipeline.ProcessAsync(ctx);
        }

        private uint AccumulateSplitHandleMask(int srcPid, int targetPid, uint currentMask)
        {
            const uint SplitBits = NativeProcessApi.ACCESS_VM_OPERATION | NativeProcessApi.ACCESS_VM_WRITE;
            if ((currentMask & SplitBits) == 0)
                return currentMask;

            DateTime nowUtc = DateTime.UtcNow;
            var key = (srcPid, targetPid);
            SplitHandleState updated = _splitHandleAccess.AddOrUpdate(
                key,
                _ => new SplitHandleState(currentMask & SplitBits, nowUtc),
                (_, prev) => (nowUtc - prev.LastSeenUtc) <= SplitHandleWindow
                    ? new SplitHandleState(prev.AccumulatedMask | (currentMask & SplitBits), nowUtc)
                    : new SplitHandleState(currentMask & SplitBits, nowUtc));

            if (_splitHandleAccess.Count > 2048)
            {
                DateTime cutoff = nowUtc - SplitHandleWindow;
                foreach (var kv in _splitHandleAccess)
                {
                    if (kv.Value.LastSeenUtc < cutoff)
                        _splitHandleAccess.TryRemove(kv.Key, out _);
                }
            }

            return currentMask | updated.AccumulatedMask;
        }

        private void RecordTerminateAttemptForCorrelation(
            ParsedSysmonEvent evt,
            string resolvedSrcImage,
            int targetPid,
            string targetName,
            string normalizedTargetImage,
            string grantedAccessStr,
            uint mask,
            bool hasDirectUnbackedCallTrace)
        {
            bool fileMissing = !File.Exists(resolvedSrcImage);
            FileTrustInfo srcTrust = fileMissing
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedSrcImage);

            string srcFileName = Path.GetFileName(resolvedSrcImage);
            BinaryIdentity srcId = DetectionCatalog.CreateBinaryIdentity(resolvedSrcImage, srcTrust.OriginalFileName, srcTrust.InternalName);
            bool isMicrosoftSigned = srcTrust.IsSigned && string.Equals(srcTrust.TrustTier, "Microsoft", StringComparison.Ordinal);

            // 1. Брокерский/CreateProcess handle (0x1FFFFF/0x1F0FFF/0x1F3FFF) от родителя или системного брокера запуска
            //    в первые 2с жизни дочернего процесса (например Appinfo/Explorer -> Taskmgr) — это запуск, а не убийство.
            bool isCreateProcessBroadMask = mask == 0x001FFFFF || mask == 0x001F0FFF || mask == 0x001F3FFF || mask == 0x101FFFFF;
            if (!hasDirectUnbackedCallTrace && isCreateProcessBroadMask && srcTrust.IsSigned)
            {
                if (CallTraceAnalyzer.HasOsBrokerLaunchFrame(evt.ArtifactDetails))
                    return;

                if (_trackedRegistry.TryGetRecentChildParent(targetPid, out RecentChildParent rel, evt.SecondaryProcessGuid) &&
                    (DateTime.UtcNow - rel.SeenUtc).TotalSeconds <= 2.0 &&
                    (rel.ParentPid == evt.ProcessId || isMicrosoftSigned))
                {
                    return;
                }
            }

            // 2. Криптографически верифицированный системный хост ядра Windows (Microsoft в System32/Windows:
            //    explorer.exe, svchost.exe, csrss.exe, sihost.exe, ApplicationFrameHost.exe и др.),
            //    НЕ являющийся LOLBin/утилитой убийства (taskkill/powershell/cmd/wmic), БЕЗ sideloading,
            //    БЕЗ внешней записи в свою память и БЕЗ unbacked CallTrace — штатный менеджмент окон и сессий ОС.
            if (isMicrosoftSigned &&
                !hasDirectUnbackedCallTrace &&
                PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedSrcImage, _output.LogError) &&
                !DetectionCatalog.IsAnyAbusableOrSecurityUtility(srcId) &&
                !DetectionCatalog.IsRenamedKnownUtility(srcId, resolvedSrcImage, out _) &&
                !HasRecentExternalMemoryWrite(evt.ProcessId) &&
                targetPid != _selfIdentity.SelfPid)
            {
                _trackedRegistry.ResolveExecutionIdentity(
                    evt.ProcessId, resolvedSrcImage, fileMissing, evt.UtcTime, ref srcTrust,
                    _output.LogError, out DateTime coreSrcStartUtc, out _, evt.ProcessGuid);
                if (!_riskTracker.HasBehaviorCategory(evt.ProcessId, coreSrcStartUtc, "SIDELOAD_UNSIGNED_DLL"))
                    return;
            }

            // 3. Консольные хосты Windows (conhost.exe / OpenConsole.exe, Microsoft) в WindowsApps/System32.
            if (isMicrosoftSigned &&
                (string.Equals(srcFileName, "conhost.exe", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(srcFileName, "openconsole.exe", StringComparison.OrdinalIgnoreCase)) &&
                (PathAndNetworkClassifier.IsTrustedDirectory(resolvedSrcImage, _output.LogError) ||
                 resolvedSrcImage.Contains(@"\WindowsApps\Microsoft.", StringComparison.OrdinalIgnoreCase)) &&
                targetPid != _selfIdentity.SelfPid &&
                !DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                !DetectionCatalog.ProtectedSessionShellTargets.Contains(targetName))
            {
                return;
            }

            // 4. Многопроцессные подписанные приложения (Electron / Chromium / IDE / браузеры) штатно завершают собственные
            //    дочерние renderer/worker-процессы с тем же каноническим ImagePath.
            if (srcTrust.IsSigned &&
                !string.IsNullOrWhiteSpace(normalizedTargetImage) &&
                PathAndNetworkClassifier.CanonicalPathsEqual(resolvedSrcImage, normalizedTargetImage) &&
                targetPid != _selfIdentity.SelfPid &&
                !DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                !DetectionCatalog.ProtectedSessionShellTargets.Contains(targetName))
            {
                return;
            }

            _trackedRegistry.ResolveExecutionIdentity(
                evt.ProcessId,
                resolvedSrcImage,
                fileMissing,
                evt.UtcTime,
                ref srcTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out _,
                evt.ProcessGuid);

            _riskTracker.RecordProcessTerminateAccess(
                evt.ProcessId,
                trackedStartUtc,
                resolvedSrcImage,
                srcTrust.Sha256,
                srcTrust.TrustTier,
                targetPid,
                targetName,
                normalizedTargetImage,
                grantedAccessStr);
        }

        private bool IsBenignCreateProcessChildHandle(
            int srcPid,
            string resolvedSrcImage,
            int targetPid,
            string targetProcessGuid,
            string targetImage,
            string targetName,
            uint mask,
            string callTrace)
        {
            if (DetectionCatalog.InjectionTargetNames.Contains(targetName))
                return false;

            if (CallTraceAnalyzer.HasDirectUnbackedCaller(callTrace))
                return false;

            bool isCreateProcessFullMask = mask == 0x001FFFFF || mask == 0x001F0FFF || mask == 0x001F3FFF || mask == 0x101FFFFF;
            if (!isCreateProcessFullMask)
                return false;

            // Закрытие Early-Bird APC hollowing: неподписанный staging-процесс, получающий полный доступ
            // к дочернему системному бинарнику Windows (notepad/werfault/dllhost и др.), не должен слепо
            // пропускаться — такой доступ пропускаем только если это подтверждённый не-staging родитель.
            if (PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedSrcImage) &&
                PathAndNetworkClassifier.IsSystemWindowsDirectory(targetImage, _output.LogError))
            {
                FileTrustInfo srcTrust = FileTrustCache.GetOrInspect(resolvedSrcImage);
                if (!srcTrust.IsSigned)
                    return false;
            }

            if (NativeProcessApi.TryGetProcessParentPid(targetPid, out int liveParentPid) && liveParentPid == srcPid)
                return true;

            if (_trackedRegistry.TryGetRecentChildParent(targetPid, out RecentChildParent recent, targetProcessGuid) &&
                recent.ParentPid == srcPid &&
                (DateTime.UtcNow - recent.SeenUtc).TotalSeconds <= 30.0)
            {
                if (!string.IsNullOrWhiteSpace(targetProcessGuid) &&
                    !string.IsNullOrWhiteSpace(recent.ChildProcessGuid) &&
                    string.Equals(targetProcessGuid, recent.ChildProcessGuid, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (string.IsNullOrWhiteSpace(targetImage) ||
                    PathAndNetworkClassifier.CanonicalPathsEqual(recent.FinalImagePath, targetImage) ||
                    PathAndNetworkClassifier.CanonicalPathsEqual(recent.ImagePath, targetImage))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsBenignPowerShellManagementAccess(
            string srcName,
            string targetName,
            uint mask,
            string callTrace)
        {
            if (mask != 0x001F3FFF)
                return false;

            if (!string.Equals(srcName, "powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(srcName, "pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (DetectionCatalog.InjectionTargetNames.Contains(targetName) || string.IsNullOrWhiteSpace(callTrace))
                return false;

            return callTrace.Contains("System.ni.dll", StringComparison.OrdinalIgnoreCase) &&
                   callTrace.Contains("Microsoft.PowerShell.Commands.Management.ni.dll", StringComparison.OrdinalIgnoreCase);
        }
    }
}
