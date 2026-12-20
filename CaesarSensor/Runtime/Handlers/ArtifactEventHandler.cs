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
    /// Нормализатор артефактов ФС, DLL-загрузки, реестра и целостности Sysmon (EventID 4, 7, 11, 12-14, 16, 26).
    /// </summary>
    internal sealed class ArtifactEventHandler
    {
        private readonly int _selfPid;
        private readonly TrustedInferenceRegistry _inferenceRegistry;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly PersistenceRemediationService _remediation;
        private readonly DetectionPipeline _pipeline;
        private readonly ISensorOutput _output;

        public ArtifactEventHandler(
            int selfPid,
            TrustedInferenceRegistry inferenceRegistry,
            TrackedProcessRegistry trackedRegistry,
            PersistenceRemediationService remediation,
            DetectionPipeline pipeline,
            ISensorOutput output)
        {
            _selfPid = selfPid;
            _inferenceRegistry = inferenceRegistry;
            _trackedRegistry = trackedRegistry;
            _remediation = remediation;
            _pipeline = pipeline;
            _output = output;
        }

        public async Task HandleSysmonTamperEventAsync(ParsedSysmonEvent evt)
        {
            if (evt.EventId == 255)
            {
                _output.WriteErrorLine($"[SYSMON-ERR] Внутренняя ошибка Sysmon ({evt.TargetArtifact}): {evt.ArtifactDetails}");
                return;
            }

            bool isStateChange = evt.EventId == 4;
            string stateText = (evt.TargetArtifact ?? "").Trim();
            if (isStateChange && string.Equals(stateText, "Started", StringComparison.OrdinalIgnoreCase))
            {
                _output.WriteLine($"[SYSMON-INFO] [{DateTime.Now:HH:mm:ss}] Служба Sysmon запущена ({evt.ArtifactDetails}).", ConsoleColor.Green);
                return;
            }

            bool isWatchdogRecovery = isStateChange &&
                                      string.Equals(stateText, "WatchdogServiceRecovery", StringComparison.OrdinalIgnoreCase);
            bool isWatchdogSysmonStopped = isStateChange &&
                                           string.Equals(stateText, "WatchdogSysmonStopped", StringComparison.OrdinalIgnoreCase);
            bool isEtwTamper = isStateChange &&
                               string.Equals(stateText, "DotNetEtwSessionStopped", StringComparison.OrdinalIgnoreCase);
            bool isAuditOrLogTamper = isStateChange &&
                                      (stateText.StartsWith("SecurityLogCleared", StringComparison.OrdinalIgnoreCase) ||
                                       stateText.StartsWith("AuditPolicyChanged", StringComparison.OrdinalIgnoreCase) ||
                                       stateText.StartsWith("CanarySaclModified", StringComparison.OrdinalIgnoreCase) ||
                                       stateText.StartsWith("EventLogCleared", StringComparison.OrdinalIgnoreCase));

            string ownSensorPath = !string.IsNullOrWhiteSpace(DetectionCatalog.OwnSensorExePath)
                ? DetectionCatalog.OwnSensorExePath
                : @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe";

            (string eventType, string eventScope, string procName, string imgPath) = (isWatchdogRecovery, isWatchdogSysmonStopped, isEtwTamper, isAuditOrLogTamper) switch
            {
                (true, _, _, _) => ("WatchdogServiceRecovery", "WatchdogRecovery", "caesarsensor.exe", ownSensorPath),
                (_, true, _, _) => ("WatchdogSysmonStopped", "WatchdogSysmonStopped", "sysmon64.exe", @"C:\Windows\Sysmon64.exe"),
                (_, _, true, _) => ("DotNetEtwSessionStopped", "DotNetEtwTamper", "caesarsensor.exe", ownSensorPath),
                (_, _, _, true) => ("AuditOrLogTamper", "AuditOrLogTamper", "svchost.exe", @"C:\Windows\System32\svchost.exe"),
                _ => (isStateChange ? "SysmonState" : "SysmonConfig", "SysmonTamper", "sysmon64.exe", @"C:\Windows\Sysmon64.exe")
            };

            var ctx = new TelemetryEvaluationContext
            {
                EventType = eventType,
                EventScope = eventScope,
                Pid = 0,
                ProcessName = procName,
                ImagePath = imgPath,
                Trust = new FileTrustInfo(evt.Hashes, new SignatureInfo("Microsoft", "Microsoft", "", false), FileMissingOnDisk: false),
                TargetArtifact = stateText,
                ArtifactDetails = evt.ArtifactDetails,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                IsSysmonSelfDefenseStateOrConfig = true
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleDriverLoadAsync(ParsedSysmonEvent evt)
        {
            if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                return;

            string driverPath = evt.TargetArtifact.Trim();
            FileTrustInfo drvTrust = File.Exists(driverPath)
                ? FileTrustCache.GetOrInspect(driverPath, PathAndNetworkClassifier.ExtractSha256FromSysmonHashes(evt.Hashes))
                : FileTrustInfo.Missing;

            if (drvTrust.IsSigned && string.Equals(drvTrust.TrustTier, "Microsoft", StringComparison.Ordinal))
                return;

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "DriverLoad",
                EventScope = "DriverLoad:" + Path.GetFileName(driverPath).ToLowerInvariant(),
                Pid = 4,
                StartTimeUtc = DateTime.UtcNow,
                CanActOnPid = false,
                ProcessName = "System",
                ImagePath = driverPath,
                Trust = drvTrust,
                TargetArtifact = driverPath,
                ArtifactDetails = evt.ArtifactDetails,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails)
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleRawAccessReadAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4 || string.IsNullOrWhiteSpace(evt.TargetArtifact))
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid, resolvedProcImage, procMissingOnDisk, evt.UtcTime, ref procTrust,
                _output.LogError, out DateTime trackedStartUtc, out bool canActOnPid, evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "RawAccessRead",
                EventScope = "RawAccessRead",
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = canActOnPid,
                ProcessName = Path.GetFileName(resolvedProcImage).ToLowerInvariant(),
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = evt.TargetArtifact.Trim(),
                ArtifactDetails = evt.ArtifactDetails,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.TargetArtifact)
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandlePipeEventAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4 || string.IsNullOrWhiteSpace(evt.TargetArtifact))
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid, resolvedProcImage, procMissingOnDisk, evt.UtcTime, ref procTrust,
                _output.LogError, out DateTime trackedStartUtc, out bool canActOnPid, evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "PipeEvent",
                EventScope = "PipeEvent:" + evt.TargetArtifact.Trim().ToLowerInvariant(),
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = canActOnPid,
                ProcessName = Path.GetFileName(resolvedProcImage).ToLowerInvariant(),
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = evt.TargetArtifact.Trim(),
                ArtifactDetails = evt.ArtifactDetails,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry($"{evt.ArtifactDetails}: {evt.TargetArtifact}")
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleWmiEventAsync(ParsedSysmonEvent evt)
        {
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "WmiEvent",
                EventScope = "WmiPersistence",
                Pid = 0,
                StartTimeUtc = DateTime.UtcNow,
                CanActOnPid = false,
                ProcessName = "wmiprvse.exe",
                ImagePath = @"C:\Windows\System32\wbem\WmiPrvSE.exe",
                Trust = new FileTrustInfo("", new SignatureInfo("Microsoft", "Microsoft", "", false), FileMissingOnDisk: false),
                TargetArtifact = PathAndNetworkClassifier.SanitizeTelemetry(evt.TargetArtifact),
                ArtifactDetails = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                User = PathAndNetworkClassifier.SanitizeTelemetry(evt.User)
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleImageLoadAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.TargetArtifact, out string resolvedDllPath, out bool dllMissingOnDisk, _output.LogError))
                return;

            // Sysmon EventID 7 также фиксирует отображение самого основного .exe-файла процесса;
            // это не загрузка внешней DLL (sideload) и не должно триггерить IMG_UNSIGNED_STAGING_SIDELOAD.
            if (string.Equals(resolvedDllPath, resolvedProcImage, StringComparison.OrdinalIgnoreCase))
                return;

            if (!PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedDllPath))
                return;

            string sysmonDllSha = PathAndNetworkClassifier.ExtractSha256FromSysmonHashes(evt.Hashes);
            FileTrustInfo dllTrust = dllMissingOnDisk
                ? new FileTrustInfo(
                    BaselineManager.IsValidSha256(sysmonDllSha) ? sysmonDllSha : "MISSING_ON_DISK",
                    SignatureInfo.Unsigned,
                    FileMissingOnDisk: true)
                : FileTrustCache.GetOrInspect(resolvedDllPath, sysmonDllSha);

            if (dllTrust.IsSigned)
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedProcImage,
                procMissingOnDisk,
                evt.UtcTime,
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            string procName = Path.GetFileName(resolvedProcImage).ToLowerInvariant();
            string dllName = Path.GetFileName(resolvedDllPath).ToLowerInvariant();

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ImageLoad",
                EventScope = $"ImageLoad:{dllName}",
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = resolvedDllPath,
                TargetArtifactTrust = dllTrust
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleFileCreateAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                return;

            string targetFile = evt.TargetArtifact.Trim();
            string ext = Path.GetExtension(targetFile);
            bool isStartupPath = targetFile.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase);
            bool isStartupExec = isStartupPath && DetectionCatalog.StartupExecutableExtensions.Contains(ext);
            bool isStagingDir = !isStartupPath && PathAndNetworkClassifier.IsSuspiciousStagingDirectory(targetFile);
            bool isArchiveStaging = isStagingDir && DetectionCatalog.ArchiveStagingExtensions.Contains(ext);
            bool isExcludedBenign = PathAndNetworkClassifier.IsExcludedBenignArtifactPath(targetFile);
            bool isExecStaging = isStagingDir &&
                                 DetectionCatalog.StagingExecutableExtensions.Contains(ext) &&
                                 !isExcludedBenign;
            bool trackForVelocity = !isExcludedBenign && !string.Equals(ext, ".tmp", StringComparison.OrdinalIgnoreCase);

            if (!isStartupExec && !isArchiveStaging && !isExecStaging && !trackForVelocity)
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedProcImage,
                procMissingOnDisk,
                evt.UtcTime,
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            string procName = Path.GetFileName(resolvedProcImage).ToLowerInvariant();
            if (!isStartupExec && !isArchiveStaging && !isExecStaging &&
                procTrust.TrustTier == "Microsoft" &&
                (PathAndNetworkClassifier.IsTrustedDirectory(resolvedProcImage) || PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(resolvedProcImage)) &&
                !DetectionCatalog.IsAnyAbusableOrSecurityUtility(DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName)))
            {
                return;
            }

            string scopeKey = isStartupExec
                ? "FileStartup"
                : (isArchiveStaging ? "FileArchiveStaging" : (isExecStaging ? "FileExecStaging" : "FileVelocity"));

            if (isStartupExec)
            {
                _remediation.RecordStartupFilePersistence(pid, resolvedProcImage, targetFile);
            }

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "FileCreate",
                EventScope = scopeKey,
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = targetFile,
                IsStartupFileCreate = isStartupExec,
                IsArchiveStagingCreate = isArchiveStaging,
                IsExecutableStagingCreate = isExecStaging
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleFileDeleteAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                return;

            string targetFile = evt.TargetArtifact.Trim();
            bool isProtectedCaesarLab = PathAndNetworkClassifier.IsProtectedSensorArtifact(targetFile);
            if (!isProtectedCaesarLab &&
                (string.Equals(Path.GetExtension(targetFile), ".tmp", StringComparison.OrdinalIgnoreCase) ||
                 PathAndNetworkClassifier.IsExcludedBenignArtifactPath(targetFile)))
            {
                return;
            }

            bool isPrefetch = targetFile.Contains(@"\Windows\Prefetch\", StringComparison.OrdinalIgnoreCase);
            bool isStagingArtifact = PathAndNetworkClassifier.IsSuspiciousStagingDirectory(targetFile);
            if (!isProtectedCaesarLab && !isPrefetch && !isStagingArtifact)
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedProcImage,
                procMissingOnDisk,
                evt.UtcTime,
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            string procName = Path.GetFileName(resolvedProcImage).ToLowerInvariant();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "FileDelete",
                EventScope = "FileDelete",
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = targetFile,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                IsProtectedCaesarLabDelete = isProtectedCaesarLab,
                IsPrefetchDelete = isPrefetch
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleRegistryEventAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            string targetObject = evt.TargetArtifact;
            if (string.IsNullOrWhiteSpace(targetObject))
                return;

            // Отсекаем системный шум внутри ветки Services (например, BAM State или CreateKey на Tcpip\Parameters),
            // оставляя только реальные ключи персистентности служб (ImagePath/ServiceDll/Start/FailureCommand).
            if (targetObject.Contains(@"\System\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase))
            {
                if (targetObject.Contains(@"\Services\bam\", StringComparison.OrdinalIgnoreCase) ||
                    targetObject.Contains(@"\Services\dam\", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                bool isServicePersistenceValue =
                    targetObject.EndsWith(@"\ImagePath", StringComparison.OrdinalIgnoreCase) ||
                    targetObject.EndsWith(@"\ServiceDll", StringComparison.OrdinalIgnoreCase) ||
                    targetObject.EndsWith(@"\FailureCommand", StringComparison.OrdinalIgnoreCase) ||
                    targetObject.EndsWith(@"\Start", StringComparison.OrdinalIgnoreCase);

                if (evt.EventId == 12 || !isServicePersistenceValue)
                    return;
            }

            bool isHijackKey = targetObject.Contains("\\Image File Execution Options\\", StringComparison.OrdinalIgnoreCase) ||
                               targetObject.Contains("\\Software\\Classes\\CLSID\\", StringComparison.OrdinalIgnoreCase);

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedProcImage,
                procMissingOnDisk,
                evt.UtcTime,
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            string procName = Path.GetFileName(resolvedProcImage).ToLowerInvariant();
            string scopeKey = isHijackKey ? "RegistryHijack" : "RegistryRun";

            if (evt.EventId == 13 && !isHijackKey)
            {
                _remediation.RecordRegistryPersistence(pid, resolvedProcImage, targetObject);
            }

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Registry",
                EventScope = scopeKey,
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = targetObject,
                ArtifactDetails = evt.ArtifactDetails,
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                IsRegistryHijackKey = isHijackKey,
                RegistryEventId = evt.EventId
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleCanaryAccessAsync(CanaryAccessEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.ProcessImagePath, out string resolvedProcImage, out bool procMissingOnDisk, _output.LogError))
                return;

            FileTrustInfo procTrust = procMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedProcImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedProcImage,
                procMissingOnDisk,
                evt.UtcTime.ToString("O"),
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedProcImage, procTrust))
                return;

            string procName = Path.GetFileName(resolvedProcImage).ToLowerInvariant();
            string decoyName = Path.GetFileName(evt.ObjectName).ToLowerInvariant();
            string scopeKey = evt.IsTamper ? $"CanaryTamper:{decoyName}" : $"CanaryRead:{decoyName}";

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "CanaryAccess",
                EventScope = scopeKey,
                EventTimestampUtc = evt.UtcTime,
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = procName,
                ImagePath = resolvedProcImage,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(resolvedProcImage, procTrust.OriginalFileName, procTrust.InternalName),
                User = evt.SubjectUser,
                TargetArtifact = evt.ObjectName,
                ArtifactDetails = evt.AccessSummary,
                IsCanaryTamper = evt.IsTamper,
                CanaryAccessMask = evt.AccessSummary
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandlePowerShellScriptBlockAsync(PowerShellScriptBlockEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            string rawImagePath;
            DateTime trackedStartUtc;
            bool canActOnPid;
            FileTrustInfo procTrust;

            if (NativeProcessApi.TryQueryLiveProcessImageAndStartTime(pid, out string liveImage, out DateTime liveStartUtc, _output.LogError) &&
                !string.IsNullOrWhiteSpace(liveImage) &&
                liveStartUtc <= evt.UtcTime.AddMilliseconds(500))
            {
                if (!PathAndNetworkClassifier.TryNormalizeImagePath(liveImage, out string resolvedLive, out bool liveMissing, _output.LogError))
                    return;

                procTrust = liveMissing ? FileTrustInfo.Missing : FileTrustCache.GetOrInspect(resolvedLive);
                trackedStartUtc = liveStartUtc;
                canActOnPid = true;
                rawImagePath = resolvedLive;
                _trackedRegistry.RememberProcessInstance(pid, liveStartUtc, resolvedLive, procTrust);
            }
            else if (_trackedRegistry.TryGetLastKnownInstance(pid, out string cachedImage, out DateTime cachedStartUtc, out FileTrustInfo cachedTrust))
            {
                rawImagePath = cachedImage;
                trackedStartUtc = cachedStartUtc;
                procTrust = cachedTrust;
                canActOnPid = false;
            }
            else
            {
                rawImagePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
                trackedStartUtc = evt.UtcTime;
                procTrust = FileTrustCache.GetOrInspect(rawImagePath);
                canActOnPid = false;
            }

            string procName = Path.GetFileName(rawImagePath).ToLowerInvariant();
            string safeSnippet = PathAndNetworkClassifier.SanitizeTelemetry(evt.Snippet);
            string targetLabel = string.IsNullOrWhiteSpace(evt.Path)
                ? evt.MatchedIndicator
                : $"{evt.MatchedIndicator} ({PathAndNetworkClassifier.SanitizeTelemetry(evt.Path)})";

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "AmsiScriptBlock",
                EventScope = "ScriptBlock:" + evt.MatchedIndicator,
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = canActOnPid,
                ProcessName = procName,
                ImagePath = rawImagePath,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(rawImagePath, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = targetLabel,
                ArtifactDetails = safeSnippet,
                SanitizedCommandLine = safeSnippet
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleDotNetAssemblyLoadAsync(DotNetAssemblyLoadEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4) return;

            string rawImagePath;
            DateTime trackedStartUtc;
            bool canActOnPid;
            FileTrustInfo procTrust;

            if (NativeProcessApi.TryQueryLiveProcessImageAndStartTime(pid, out string liveImage, out DateTime liveStartUtc, _output.LogError) &&
                !string.IsNullOrWhiteSpace(liveImage) &&
                liveStartUtc <= evt.UtcTime.AddMilliseconds(500))
            {
                rawImagePath = liveImage;
                if (!PathAndNetworkClassifier.TryNormalizeImagePath(rawImagePath, out string resolvedLiveImage, out bool liveMissing, _output.LogError))
                    return;

                procTrust = liveMissing
                    ? FileTrustInfo.Missing
                    : FileTrustCache.GetOrInspect(resolvedLiveImage);

                trackedStartUtc = liveStartUtc;
                canActOnPid = true;
                _trackedRegistry.RememberProcessInstance(pid, liveStartUtc, resolvedLiveImage, procTrust);
                rawImagePath = resolvedLiveImage;
            }
            else if (_trackedRegistry.TryGetLastKnownInstance(pid, out string cachedImage, out DateTime cachedStartUtc, out FileTrustInfo cachedTrust))
            {
                rawImagePath = cachedImage;
                trackedStartUtc = cachedStartUtc;
                procTrust = cachedTrust;
                canActOnPid = false;
            }
            else
            {
                return;
            }

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, rawImagePath, procTrust))
                return;

            string procName = Path.GetFileName(rawImagePath).ToLowerInvariant();
            string asmLabel = !string.IsNullOrWhiteSpace(evt.ModuleILPath)
                ? evt.ModuleILPath.Trim()
                : (!string.IsNullOrWhiteSpace(evt.ModuleNativePath)
                    ? evt.ModuleNativePath.Trim()
                    : $"<in-memory:0x{evt.AssemblyId:X}>");

            string scopeSuffix = asmLabel.Length > 48 ? asmLabel[..48] : asmLabel;

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "DotNetAssemblyLoad",
                EventScope = $"FilelessDotNet:{scopeSuffix}",
                EventTimestampUtc = evt.UtcTime,
                Pid = pid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = canActOnPid,
                ProcessName = procName,
                ImagePath = rawImagePath,
                Trust = procTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(rawImagePath, procTrust.OriginalFileName, procTrust.InternalName),
                TargetArtifact = asmLabel,
                ArtifactDetails = $"ModuleFlags=0x{evt.ModuleFlags:X}, AssemblyID=0x{evt.AssemblyId:X}"
            };

            await _pipeline.ProcessAsync(ctx);
        }
    }
}
