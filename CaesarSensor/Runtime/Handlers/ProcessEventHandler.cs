using System;
using System.IO;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Storage;
using CaesarSensor.Telemetry;
using CaesarSensor.Trust;

namespace CaesarSensor.Runtime.Handlers
{
    /// <summary>
    /// Нормализатор событий жизненного цикла процессов (Sysmon EventID 1 ProcessCreate и EventID 5 ProcessTerminate).
    /// </summary>
    internal sealed class ProcessEventHandler
    {
        private readonly int _selfPid;
        private readonly TrustedInferenceRegistry _inferenceRegistry;
        private readonly ProcessRiskTracker _riskTracker;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly DetectionPipeline _pipeline;
        private readonly ISensorOutput _output;

        public ProcessEventHandler(
            int selfPid,
            TrustedInferenceRegistry inferenceRegistry,
            ProcessRiskTracker riskTracker,
            TrackedProcessRegistry trackedRegistry,
            DetectionPipeline pipeline,
            ISensorOutput output)
        {
            _selfPid = selfPid;
            _inferenceRegistry = inferenceRegistry;
            _riskTracker = riskTracker;
            _trackedRegistry = trackedRegistry;
            _pipeline = pipeline;
            _output = output;
        }

        public async Task HandleProcessTerminateAsync(ParsedSysmonEvent evt)
        {
            _trackedRegistry.HandleProcessTerminate(evt.ProcessId, evt.Image, _selfPid, _output.LogError);

            // Корреляция EventID 5 (ProcessTerminate) <-> EventID 10 (PROCESS_TERMINATE):
            // если в течение последних 5с сторонний процесс открывал завершённый PID с правом PROCESS_TERMINATE,
            // подтверждаем факт кросс-процессного убийства.
            if (!_riskTracker.TryConsumeRecentProcessTerminateAttempt(evt.ProcessId, out ProcessTerminateAttempt attempt))
                return;

            if (attempt.SourcePid == _selfPid || attempt.SourcePid <= 4)
                return;

            bool srcMissing = !File.Exists(attempt.SourceImagePath);
            FileTrustInfo srcTrust = srcMissing
                ? new FileTrustInfo(attempt.SourceSha256, SignatureInfo.Unsigned, FileMissingOnDisk: true)
                : FileTrustCache.GetOrInspect(attempt.SourceImagePath, attempt.SourceSha256);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(srcTrust.Sha256, attempt.SourceImagePath, srcTrust))
                return;

            // Подписанный родитель, завершающий собственный дочерний некритичный процесс — штатный жизненный цикл.
            bool isProtectedTarget =
                DetectionCatalog.IsProtectedSessionShellTarget(attempt.TargetImagePath, attempt.TargetProcessName, _output.LogError) ||
                (DetectionCatalog.CriticalMemoryTargets.Contains(attempt.TargetProcessName) &&
                 PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(attempt.TargetImagePath, _output.LogError));

            if (!isProtectedTarget &&
                srcTrust.IsSigned &&
                _trackedRegistry.TryGetRecentChildParent(attempt.TargetPid, out RecentChildParent childRel) &&
                childRel.ParentPid == attempt.SourcePid)
            {
                return;
            }

            bool canActOnSource = NativeProcessApi.IsProcessAliveVerified(
                attempt.SourcePid,
                attempt.SourceStartTimeUtc,
                attempt.SourceImagePath,
                srcTrust.FileMissingOnDisk,
                path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                _output.LogError);

            string srcName = Path.GetFileName(attempt.SourceImagePath).ToLowerInvariant();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTerminateCorrelation",
                EventScope = $"ConfirmedKill:{attempt.TargetProcessName}:{attempt.TargetPid}",
                Pid = attempt.SourcePid,
                StartTimeUtc = attempt.SourceStartTimeUtc,
                CanActOnPid = canActOnSource,
                ProcessName = srcName,
                ImagePath = attempt.SourceImagePath,
                Trust = srcTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(attempt.SourceImagePath, srcTrust.OriginalFileName, srcTrust.InternalName),
                TargetPid = attempt.TargetPid,
                TargetProcessName = attempt.TargetProcessName,
                TargetImagePath = attempt.TargetImagePath,
                GrantedAccess = attempt.GrantedAccess,
                TargetArtifact = attempt.TargetImagePath,
                ArtifactDetails = $"Подтверждённое завершение процесса {attempt.TargetProcessName} (PID: {attempt.TargetPid}) после PROCESS_TERMINATE ({attempt.GrantedAccess})"
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleProcessCreateAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            int parentPid = evt.SecondaryProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedImage, out bool childMissingOnDisk, _output.LogError))
                return;

            string resolvedParentImage = PathAndNetworkClassifier.TryNormalizeImagePath(evt.SecondaryImage, out string normParent, out _, _output.LogError)
                ? normParent
                : evt.SecondaryImage;

            if (string.IsNullOrWhiteSpace(resolvedParentImage) || resolvedParentImage == "-") return;

            string resolvedFinalChild = NativeProcessApi.TryResolveFinalPath(resolvedImage, out string finalChildPath, out bool childHadReparse)
                ? finalChildPath
                : resolvedImage;
            bool launchedViaTrustedJunction = childHadReparse &&
                                              PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage, _output.LogError);

            _trackedRegistry.RecordRecentChildParent(
                pid,
                parentPid,
                resolvedImage,
                evt.ProcessGuid,
                resolvedFinalChild,
                resolvedParentImage,
                "",
                launchedViaTrustedJunction);

            string fileName = Path.GetFileName(resolvedImage).ToLowerInvariant();
            string parentName = Path.GetFileName(resolvedParentImage).ToLowerInvariant();

            string sysmonChildSha = PathAndNetworkClassifier.ExtractSha256FromSysmonHashes(evt.Hashes);
            if (_inferenceRegistry.IsTrusted(sysmonChildSha, resolvedImage))
                return;

            FileTrustInfo childTrust = childMissingOnDisk
                ? new FileTrustInfo(
                    BaselineManager.IsValidSha256(sysmonChildSha) ? sysmonChildSha : "MISSING_ON_DISK",
                    SignatureInfo.Unsigned,
                    FileMissingOnDisk: true,
                    OriginalFileName: FileTrustCache.NormalizePeFileName(evt.OriginalFileName))
                : FileTrustCache.GetOrInspect(resolvedImage, sysmonChildSha);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(childTrust.Sha256, resolvedImage, childTrust))
                return;

            BinaryIdentity childId = DetectionCatalog.CreateBinaryIdentity(
                resolvedImage, childTrust.OriginalFileName, childTrust.InternalName, evt.OriginalFileName);

            bool isSysDir = PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage, _output.LogError);
            bool parentIsSysDir = PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedParentImage, _output.LogError);
            bool isRenamedChild = DetectionCatalog.IsRenamedKnownUtility(childId, resolvedImage, out _);

            if (parentIsSysDir && isSysDir && childTrust.TrustTier == "Microsoft" &&
                !isRenamedChild &&
                !DetectionCatalog.IsAnyAbusableOrSecurityUtility(childId) &&
                !CommandLineIndicators.HasDestructiveOrEvasionIndicators(childId, evt.CommandLine))
            {
                return;
            }

            FileTrustInfo parentTrust = FileTrustCache.GetOrInspect(resolvedParentImage);
            _trackedRegistry.RecordRecentChildParent(
                pid,
                parentPid,
                resolvedImage,
                evt.ProcessGuid,
                resolvedFinalChild,
                resolvedParentImage,
                parentTrust.TrustTier,
                launchedViaTrustedJunction);
            string safeCmd = PathAndNetworkClassifier.SanitizeTelemetry(evt.CommandLine);

            bool hasLiveStart = NativeProcessApi.TryGetVerifiedLiveProcessStartTimeUtc(
                pid,
                resolvedImage,
                allowMissingPathMismatch: childTrust.FileMissingOnDisk,
                path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                out DateTime liveStartUtc,
                _output.LogError);
            bool pidStillSameInstance = hasLiveStart && PathAndNetworkClassifier.IsTimestampConsistentWithSysmon(evt.UtcTime, liveStartUtc, maxSkewSeconds: 2.0);
            DateTime trackedStartUtc = pidStillSameInstance
                ? liveStartUtc
                : TrackedProcessRegistry.ParseSysmonUtcOrNow(evt.UtcTime);
            _trackedRegistry.RememberProcessInstance(pid, trackedStartUtc, resolvedImage, childTrust, evt.ProcessGuid);

            bool hasVerifiedParent = NativeProcessApi.TryGetVerifiedLiveProcessStartTimeUtc(
                parentPid,
                resolvedParentImage,
                allowMissingPathMismatch: false,
                path => PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(path, _output.LogError),
                out DateTime parentStartUtc,
                _output.LogError);

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessCreate",
                EventScope = "ProcessCreate",
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = pidStillSameInstance,
                ProcessName = fileName,
                ImagePath = resolvedImage,
                Trust = childTrust,
                Identity = childId,
                ParentPid = parentPid,
                ParentStartTimeUtc = hasVerifiedParent ? parentStartUtc : null,
                HasVerifiedParent = hasVerifiedParent,
                ParentName = parentName,
                ParentImagePath = resolvedParentImage,
                ParentTrust = parentTrust,
                LaunchedViaTrustedJunction = launchedViaTrustedJunction,
                RawCommandLine = evt.CommandLine,
                SanitizedCommandLine = safeCmd,
                User = PathAndNetworkClassifier.SanitizeTelemetry(evt.User),
                IntegrityLevel = PathAndNetworkClassifier.SanitizeTelemetry(evt.IntegrityLevel),
                CurrentDirectory = PathAndNetworkClassifier.SanitizeTelemetry(evt.CurrentDirectory),
                ParentCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ParentCommandLine)
            };

            await _pipeline.ProcessAsync(ctx);
        }
    }
}
