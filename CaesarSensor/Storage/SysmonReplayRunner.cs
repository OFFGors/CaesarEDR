using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Response;
using CaesarSensor.Runtime;
using CaesarSensor.Telemetry;
using CaesarSensor.Trust;

namespace CaesarSensor.Storage
{
    /// <summary>
    /// Офлайн-воспроизведение исторических событий Sysmon (Microsoft-Windows-Sysmon/Operational)
    /// для безопасного добора кандидатов (label: null) без записи в SQLite, Quarantine, Baseline или Ollama.
    /// </summary>
    internal static class SysmonReplayRunner
    {
        private const string SysmonLogName = "Microsoft-Windows-Sysmon/Operational";
        private const int MaxSamplesPerFingerprint = 5;
        private const int MaxThirdPartyAllowSamplesPerSha = 2;

        private sealed class ReplayProcState
        {
            public DateTime StartTimeUtc { get; }
            public string ImagePath { get; }
            public FileTrustInfo Trust { get; }
            public int ParentPid { get; }
            public DateTime? ParentStartTimeUtc { get; }
            public string ParentImagePath { get; }
            public FileTrustInfo ParentTrust { get; }

            public ReplayProcState(
                DateTime startTimeUtc,
                string imagePath,
                FileTrustInfo trust,
                int parentPid,
                DateTime? parentStartTimeUtc,
                string parentImagePath,
                FileTrustInfo parentTrust)
            {
                StartTimeUtc = startTimeUtc;
                ImagePath = imagePath;
                Trust = trust;
                ParentPid = parentPid;
                ParentStartTimeUtc = parentStartTimeUtc;
                ParentImagePath = parentImagePath;
                ParentTrust = parentTrust;
            }
        }

        private sealed class ReplaySilentOutput : ISensorOutput
        {
            public int Errors { get; private set; }
            public void SetChatActive(bool active) { }
            public void WriteLine(string message, ConsoleColor? color = null) { }
            public void WriteLines(ConsoleColor? color, params string[] lines) { }
            public void WriteTrustLine(string trustTier, string message) { }
            public void WriteDirectLine(string message, ConsoleColor? color = null) { }
            public void WriteErrorLine(string message) { }
            public void LogError(string context, Exception ex) => Errors++;
        }

        public static int RunCli(int hours, string outputPath, bool includeThirdPartySigned)
        {
            hours = Math.Clamp(hours, 1, 720);
            long windowMs = (long)hours * 3600L * 1000L;
            string query =
                $"*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=7 or EventID=8 or EventID=10 or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=22 or EventID=25 or EventID=26) and TimeCreated[timediff(@SystemTime) <= {windowMs}]]]";

            var output = new ReplaySilentOutput();
            DateTime virtualNowUtc = DateTime.UtcNow;
            var riskTracker = new ProcessRiskTracker(() => virtualNowUtc);
            var ruleEngine = new DeterministicRuleEngine(Environment.ProcessId);
            string mlModelPath = SensorConfig.Current.ResolveMlModelPath();
            using var l2Scorer = new OnnxLevel2Scorer(mlModelPath, shadowMode: true, output);

            var procStates = new Dictionary<int, ReplayProcState>();
            var fingerprintCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var thirdPartyAllowCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var lines = new List<string>();

            int totalRead = 0, parsedCount = 0, skippedSimOrMissing = 0;
            int greyZoneExported = 0, thirdPartyExported = 0;

            Console.WriteLine($"[REPLAY] Читаю {SysmonLogName} за последние {hours} ч (включая ThirdParty-подписанные: {includeThirdPartySigned})...");

            try
            {
                var logQuery = new EventLogQuery(SysmonLogName, PathType.LogName, query)
                {
                    ReverseDirection = false
                };

                using var reader = new EventLogReader(logQuery);
                while (true)
                {
                    using EventRecord? record = reader.ReadEvent();
                    if (record == null)
                        break;

                    totalRead++;
                    if (!SysmonEventParser.TryParse(record, out ParsedSysmonEvent evt))
                        continue;

                    parsedCount++;
                    virtualNowUtc = TrackedProcessRegistry.ParseSysmonUtcOrNow(evt.UtcTime);

                    if (evt.EventId == 5)
                    {
                        if (riskTracker.TryConsumeRecentProcessTerminateAttempt(evt.ProcessId, out ProcessTerminateAttempt termAttempt) &&
                            !IsSimulationOrSelfPath(termAttempt.SourceImagePath) &&
                            !IsSimulationOrSelfPath(termAttempt.TargetImagePath))
                        {
                            FileTrustInfo srcTrust = File.Exists(termAttempt.SourceImagePath)
                                ? FileTrustCache.GetOrInspect(termAttempt.SourceImagePath, termAttempt.SourceSha256)
                                : FileTrustInfo.Missing;
                            var termCtx = new TelemetryEvaluationContext
                            {
                                EventType = "ProcessTerminateCorrelation",
                                EventScope = $"ProcessTerminate:{termAttempt.TargetProcessName}",
                                EventTimestampUtc = virtualNowUtc,
                                Pid = termAttempt.SourcePid,
                                StartTimeUtc = termAttempt.SourceStartTimeUtc,
                                CanActOnPid = false,
                                ProcessName = Path.GetFileName(termAttempt.SourceImagePath).ToLowerInvariant(),
                                ImagePath = termAttempt.SourceImagePath,
                                Trust = srcTrust,
                                Identity = DetectionCatalog.CreateBinaryIdentity(termAttempt.SourceImagePath, srcTrust.OriginalFileName, srcTrust.InternalName),
                                TargetPid = termAttempt.TargetPid,
                                TargetProcessName = termAttempt.TargetProcessName,
                                TargetImagePath = termAttempt.TargetImagePath,
                                GrantedAccess = termAttempt.GrantedAccess,
                                ArtifactDetails = $"Корреляция EventID 10 ({termAttempt.GrantedAccess}) -> EventID 5 для {termAttempt.TargetProcessName} (PID: {termAttempt.TargetPid})"
                            };
                            ExportReplayCandidateIfEligible(
                                termCtx, ruleEngine, riskTracker, l2Scorer, includeThirdPartySigned,
                                fingerprintCounts, thirdPartyAllowCounts, lines, virtualNowUtc, output,
                                ref greyZoneExported, ref thirdPartyExported);
                        }
                        riskTracker.MarkExitedIfMatch(evt.ProcessId, evt.Image);
                        continue;
                    }

                    if (evt.EventId == 22)
                    {
                        if (evt.ProcessId > 4 &&
                            !string.IsNullOrWhiteSpace(evt.QueryName) &&
                            PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string dnsImg, out bool dnsMissing, output.LogError) &&
                            !dnsMissing &&
                            !IsSimulationOrSelfPath(dnsImg))
                        {
                            bool isAnomalous = riskTracker.RecordDnsQuery(evt.ProcessId, dnsImg, evt.QueryName, evt.QueryResults, out string anomalyReason);
                            if (isAnomalous)
                            {
                                FileTrustInfo dnsTrust = FileTrustCache.GetOrInspect(dnsImg);
                                DateTime startTimeUtc = ResolveReplayStartTime(evt.ProcessId, dnsImg, virtualNowUtc, procStates);
                                var dnsCtx = new TelemetryEvaluationContext
                                {
                                    EventType = "DnsQuery",
                                    EventScope = "DnsAnomaly",
                                    EventTimestampUtc = virtualNowUtc,
                                    Pid = evt.ProcessId,
                                    StartTimeUtc = startTimeUtc,
                                    CanActOnPid = false,
                                    ProcessName = Path.GetFileName(dnsImg).ToLowerInvariant(),
                                    ImagePath = dnsImg,
                                    Trust = dnsTrust,
                                    Identity = DetectionCatalog.CreateBinaryIdentity(dnsImg, dnsTrust.OriginalFileName, dnsTrust.InternalName),
                                    TargetArtifact = evt.QueryName.Trim(),
                                    ArtifactDetails = anomalyReason,
                                    SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(anomalyReason),
                                    HasSuspiciousDnsHistory = true
                                };
                                ExportReplayCandidateIfEligible(
                                    dnsCtx, ruleEngine, riskTracker, l2Scorer, includeThirdPartySigned,
                                    fingerprintCounts, thirdPartyAllowCounts, lines, virtualNowUtc, output,
                                    ref greyZoneExported, ref thirdPartyExported);
                            }
                        }
                        continue;
                    }

                    TelemetryEvaluationContext? ctx = BuildReplayContext(evt, virtualNowUtc, procStates, riskTracker, output, ref skippedSimOrMissing);
                    if (ctx == null)
                        continue;

                    ExportReplayCandidateIfEligible(
                        ctx, ruleEngine, riskTracker, l2Scorer, includeThirdPartySigned,
                        fingerprintCounts, thirdPartyAllowCounts, lines, virtualNowUtc, output,
                        ref greyZoneExported, ref thirdPartyExported);
                }
            }
            catch (EventLogNotFoundException ex)
            {
                Console.Error.WriteLine($"[REPLAY-ERR] Журнал {SysmonLogName} не найден: {ex.Message}");
                return 1;
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.Error.WriteLine($"[REPLAY-ERR] Нет прав чтения {SysmonLogName} (запусти из-под Администратора): {ex.Message}");
                return 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[REPLAY-ERR] Сбой чтения Sysmon Replay: {ex.GetType().Name}: {ex.Message}");
                return 1;
            }

            string? dir = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            string tmpPath = outputPath + ".tmp";
            File.WriteAllLines(tmpPath, lines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmpPath, outputPath, overwrite: true);

            Console.WriteLine($"[REPLAY-OK] Прочитано событий: {totalRead} (разобрано: {parsedCount}, пропущено отсутствующих/симуляций: {skippedSimOrMissing})");
            Console.WriteLine($"[REPLAY-OK] Экспортировано кандидатов: {lines.Count} (GreyZone: {greyZoneExported}, ThirdParty: {thirdPartyExported}) -> {outputPath}");
            if (output.Errors > 0)
                Console.WriteLine($"[REPLAY-INFO] Несущественных ошибок парсинга/доступа к путям: {output.Errors}");

            return 0;
        }

        private static TelemetryEvaluationContext? BuildReplayContext(
            ParsedSysmonEvent evt,
            DateTime eventTimeUtc,
            Dictionary<int, ReplayProcState> procStates,
            ProcessRiskTracker riskTracker,
            ISensorOutput output,
            ref int skippedCount)
        {
            int pid = evt.ProcessId;
            if (pid <= 4)
                return null;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedImage, out bool fileMissing, output.LogError))
                return null;

            if (fileMissing || IsSimulationOrSelfPath(resolvedImage) || IsSimulationOrSelfPath(evt.TargetArtifact))
            {
                skippedCount++;
                return null;
            }

            string sysmonSha = PathAndNetworkClassifier.ExtractSha256FromSysmonHashes(evt.Hashes);
            FileTrustInfo trust = FileTrustCache.GetOrInspect(resolvedImage, sysmonSha);
            string procName = Path.GetFileName(resolvedImage).ToLowerInvariant();
            BinaryIdentity identity = DetectionCatalog.CreateBinaryIdentity(resolvedImage, trust.OriginalFileName, trust.InternalName, evt.OriginalFileName);

            switch (evt.EventId)
            {
                case 1:
                {
                    int parentPid = evt.SecondaryProcessId;
                    string resolvedParent = PathAndNetworkClassifier.TryNormalizeImagePath(evt.SecondaryImage, out string pNorm, out bool pMissing, output.LogError)
                        ? pNorm
                        : evt.SecondaryImage;
                    if (IsSimulationOrSelfPath(resolvedParent))
                    {
                        skippedCount++;
                        return null;
                    }

                    FileTrustInfo parentTrust = (!string.IsNullOrWhiteSpace(resolvedParent) && !pMissing && File.Exists(resolvedParent))
                        ? FileTrustCache.GetOrInspect(resolvedParent)
                        : FileTrustInfo.Missing;

                    DateTime? parentStart = procStates.TryGetValue(parentPid, out ReplayProcState? pState) &&
                                            string.Equals(pState.ImagePath, resolvedParent, StringComparison.OrdinalIgnoreCase)
                        ? pState.StartTimeUtc
                        : null;

                    procStates[pid] = new ReplayProcState(eventTimeUtc, resolvedImage, trust, parentPid, parentStart, resolvedParent, parentTrust);

                    return new TelemetryEvaluationContext
                    {
                        EventType = "ProcessCreate",
                        EventScope = "ProcessCreate",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = eventTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        ParentPid = parentPid,
                        ParentStartTimeUtc = parentStart,
                        HasVerifiedParent = parentStart.HasValue,
                        ParentName = Path.GetFileName(resolvedParent).ToLowerInvariant(),
                        ParentImagePath = resolvedParent,
                        ParentTrust = parentTrust,
                        RawCommandLine = evt.CommandLine,
                        SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.CommandLine),
                        User = PathAndNetworkClassifier.SanitizeTelemetry(evt.User),
                        IntegrityLevel = PathAndNetworkClassifier.SanitizeTelemetry(evt.IntegrityLevel),
                        CurrentDirectory = PathAndNetworkClassifier.SanitizeTelemetry(evt.CurrentDirectory),
                        ParentCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ParentCommandLine)
                    };
                }

                case 3:
                {
                    if (PathAndNetworkClassifier.IsOllamaApiEndpoint(evt.DestinationIp, evt.DestinationPort) ||
                        PathAndNetworkClassifier.IsNonRoutableNoiseIp(evt.DestinationIp))
                        return null;

                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    bool isLoopback = IPAddress.TryParse(evt.DestinationIp, out IPAddress? ip) && IPAddress.IsLoopback(ip);
                    bool isPublic = ip != null && !isLoopback && !PathAndNetworkClassifier.IsPrivateOrLocalIp(ip);
                    (IReadOnlyList<string> recentDns, bool suspDns) = riskTracker.GetRecentDnsContext(pid, resolvedImage);

                    return new TelemetryEvaluationContext
                    {
                        EventType = "Network",
                        EventScope = "Network",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        DestinationIp = evt.DestinationIp,
                        DestinationPort = evt.DestinationPort,
                        DestinationHostname = PathAndNetworkClassifier.SanitizeTelemetry(evt.DestinationHostname),
                        Protocol = PathAndNetworkClassifier.SanitizeTelemetry(evt.Protocol),
                        Initiated = evt.Initiated,
                        IsLoopback = isLoopback,
                        IsPublicExternalIp = isPublic,
                        RecentDnsDomains = recentDns,
                        HasSuspiciousDnsHistory = suspDns
                    };
                }

                case 7:
                {
                    if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.TargetArtifact, out string dllPath, out bool dllMissing, output.LogError))
                        return null;
                    if (dllMissing || string.Equals(dllPath, resolvedImage, StringComparison.OrdinalIgnoreCase))
                        return null;
                    if (!PathAndNetworkClassifier.IsSuspiciousStagingDirectory(dllPath))
                        return null;

                    FileTrustInfo dllTrust = FileTrustCache.GetOrInspect(dllPath, PathAndNetworkClassifier.ExtractSha256FromSysmonHashes(evt.Hashes));
                    if (dllTrust.IsSigned)
                        return null;

                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    return new TelemetryEvaluationContext
                    {
                        EventType = "ImageLoad",
                        EventScope = $"ImageLoad:{Path.GetFileName(dllPath).ToLowerInvariant()}",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        TargetArtifact = dllPath
                    };
                }

                case 10:
                case 8:
                {
                    if (evt.SecondaryProcessId == pid)
                        return null;

                    string normTarget = PathAndNetworkClassifier.TryNormalizeImagePath(evt.SecondaryImage, out string nt, out _, output.LogError)
                        ? nt
                        : evt.SecondaryImage;
                    if (IsSimulationOrSelfPath(normTarget))
                    {
                        skippedCount++;
                        return null;
                    }

                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    string targetName = Path.GetFileName(normTarget).ToLowerInvariant();
                    uint parsedMask = 0;
                    if (evt.EventId == 10)
                    {
                        if (!PathAndNetworkClassifier.TryParseAccessMask(evt.GrantedAccess, out parsedMask))
                            return null;

                        bool isCriticalTarget = DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                                                PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normTarget, output.LogError);
                        bool isProtectedShellTarget = DetectionCatalog.IsProtectedSessionShellTarget(normTarget, targetName, output.LogError);
                        bool isBrowserTarget = DetectionCatalog.BrowserCredentialTargets.Contains(targetName);
                        const uint DestructiveControlMask =
                            Native.NativeProcessApi.PROCESS_TERMINATE |
                            Native.NativeProcessApi.PROCESS_SUSPEND_RESUME |
                            Native.NativeProcessApi.WRITE_DAC |
                            Native.NativeProcessApi.WRITE_OWNER;

                        if ((parsedMask & Native.NativeProcessApi.PROCESS_TERMINATE) != 0 &&
                            (isProtectedShellTarget || isCriticalTarget || !PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage, output.LogError)))
                        {
                            riskTracker.RecordProcessTerminateAccess(
                                pid, startTimeUtc, resolvedImage, trust.Sha256, trust.TrustTier,
                                evt.SecondaryProcessId, targetName, normTarget, evt.GrantedAccess);
                        }

                        if (!isCriticalTarget && !isProtectedShellTarget)
                        {
                            bool hasWriteMask = (parsedMask & (Native.NativeProcessApi.ACCESS_VM_WRITE | Native.NativeProcessApi.ACCESS_VM_OPERATION)) ==
                                                (Native.NativeProcessApi.ACCESS_VM_WRITE | Native.NativeProcessApi.ACCESS_VM_OPERATION);
                            bool hasBrowserRead = isBrowserTarget && (parsedMask & Native.NativeProcessApi.ACCESS_VM_READ) != 0;
                            if (!hasWriteMask && !hasBrowserRead)
                                return null;

                            // Пропускаем штатный CreateProcess parent->child handle (паритет с MemoryEventHandler).
                            bool isCreateProcFullMask = parsedMask == 0x001FFFFF || parsedMask == 0x001F0FFF || parsedMask == 0x001F3FFF || parsedMask == 0x101FFFFF;
                            if (isCreateProcFullMask &&
                                procStates.TryGetValue(evt.SecondaryProcessId, out ReplayProcState? childState) &&
                                childState.ParentPid == pid &&
                                !DetectionCatalog.InjectionTargetNames.Contains(targetName) &&
                                !(PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedImage) &&
                                  !trust.IsSigned &&
                                  PathAndNetworkClassifier.IsSystemWindowsDirectory(normTarget, output.LogError)))
                            {
                                return null;
                            }
                        }
                        else if (isProtectedShellTarget)
                        {
                            bool hasShellTamperMask =
                                (parsedMask & DestructiveControlMask) != 0 ||
                                (parsedMask & (Native.NativeProcessApi.ACCESS_VM_WRITE | Native.NativeProcessApi.ACCESS_VM_OPERATION)) ==
                                (Native.NativeProcessApi.ACCESS_VM_WRITE | Native.NativeProcessApi.ACCESS_VM_OPERATION) ||
                                (parsedMask & Native.NativeProcessApi.ACCESS_ALL_MASK) == Native.NativeProcessApi.ACCESS_ALL_MASK;
                            if (!hasShellTamperMask)
                                return null;
                        }
                    }

                    return new TelemetryEvaluationContext
                    {
                        EventType = "Memory",
                        EventScope = "Memory",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        MemoryEventId = evt.EventId,
                        TargetPid = evt.SecondaryProcessId,
                        TargetProcessName = targetName,
                        TargetImagePath = normTarget,
                        GrantedAccess = evt.EventId == 10 ? evt.GrantedAccess : "",
                        EffectiveAccessMask = parsedMask,
                        CallTrace = evt.ArtifactDetails,
                        StartModule = evt.StartModule
                    };
                }

                case 11:
                {
                    if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                        return null;
                    string target = evt.TargetArtifact.Trim();
                    string ext = Path.GetExtension(target);
                    bool isStartup = target.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase);
                    bool isStartupExec = isStartup && DetectionCatalog.StartupExecutableExtensions.Contains(ext);
                    bool isStaging = !isStartup && PathAndNetworkClassifier.IsSuspiciousStagingDirectory(target);
                    bool isArchive = isStaging && DetectionCatalog.ArchiveStagingExtensions.Contains(ext);
                    bool isExec = isStaging && DetectionCatalog.StagingExecutableExtensions.Contains(ext) &&
                                  !PathAndNetworkClassifier.IsExcludedBenignArtifactPath(target);
                    if (!isStartupExec && !isArchive && !isExec)
                        return null;

                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    return new TelemetryEvaluationContext
                    {
                        EventType = "FileCreate",
                        EventScope = isStartupExec ? "FileStartup" : (isArchive ? "FileArchiveStaging" : "FileExecStaging"),
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        TargetArtifact = target,
                        IsStartupFileCreate = isStartupExec,
                        IsArchiveStagingCreate = isArchive,
                        IsExecutableStagingCreate = isExec
                    };
                }

                case 12:
                case 13:
                case 14:
                {
                    if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                        return null;
                    string targetObject = evt.TargetArtifact;
                    // Паритет с ArtifactEventHandler: отсекаем системный шум BAM/DAM и неперсистентные ключи Services.
                    if (targetObject.Contains(@"\System\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase))
                    {
                        if (targetObject.Contains(@"\Services\bam\", StringComparison.OrdinalIgnoreCase) ||
                            targetObject.Contains(@"\Services\dam\", StringComparison.OrdinalIgnoreCase))
                        {
                            return null;
                        }

                        bool isServicePersistenceValue =
                            targetObject.EndsWith(@"\ImagePath", StringComparison.OrdinalIgnoreCase) ||
                            targetObject.EndsWith(@"\ServiceDll", StringComparison.OrdinalIgnoreCase) ||
                            targetObject.EndsWith(@"\FailureCommand", StringComparison.OrdinalIgnoreCase) ||
                            targetObject.EndsWith(@"\Start", StringComparison.OrdinalIgnoreCase);

                        if (evt.EventId == 12 || !isServicePersistenceValue)
                            return null;
                    }

                    bool isHijack = targetObject.Contains("\\Image File Execution Options\\", StringComparison.OrdinalIgnoreCase) ||
                                    targetObject.Contains("\\Software\\Classes\\CLSID\\", StringComparison.OrdinalIgnoreCase);
                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    return new TelemetryEvaluationContext
                    {
                        EventType = "Registry",
                        EventScope = isHijack ? "RegistryHijack" : "RegistryRun",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        TargetArtifact = evt.TargetArtifact,
                        ArtifactDetails = evt.ArtifactDetails,
                        SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                        IsRegistryHijackKey = isHijack,
                        RegistryEventId = evt.EventId
                    };
                }

                case 26:
                {
                    if (string.IsNullOrWhiteSpace(evt.TargetArtifact))
                        return null;
                    string target = evt.TargetArtifact.Trim();
                    if (string.Equals(Path.GetExtension(target), ".tmp", StringComparison.OrdinalIgnoreCase) ||
                        PathAndNetworkClassifier.IsExcludedBenignArtifactPath(target))
                        return null;

                    bool isProtected = PathAndNetworkClassifier.IsProtectedSensorArtifact(target);
                    bool isPrefetch = target.Contains(@"\Windows\Prefetch\", StringComparison.OrdinalIgnoreCase);
                    bool isStaging = PathAndNetworkClassifier.IsSuspiciousStagingDirectory(target);
                    if (!isProtected && !isPrefetch && !isStaging)
                        return null;

                    DateTime startTimeUtc = ResolveReplayStartTime(pid, resolvedImage, eventTimeUtc, procStates);
                    return new TelemetryEvaluationContext
                    {
                        EventType = "FileDelete",
                        EventScope = "FileDelete",
                        EventTimestampUtc = eventTimeUtc,
                        Pid = pid,
                        StartTimeUtc = startTimeUtc,
                        CanActOnPid = false,
                        ProcessName = procName,
                        ImagePath = resolvedImage,
                        Trust = trust,
                        Identity = identity,
                        TargetArtifact = target,
                        SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(evt.ArtifactDetails),
                        IsProtectedCaesarLabDelete = isProtected,
                        IsPrefetchDelete = isPrefetch
                    };
                }

                default:
                    return null;
            }
        }

        private static DateTime ResolveReplayStartTime(
            int pid,
            string resolvedImage,
            DateTime fallbackUtc,
            Dictionary<int, ReplayProcState> procStates)
        {
            if (procStates.TryGetValue(pid, out ReplayProcState? state) &&
                string.Equals(state.ImagePath, resolvedImage, StringComparison.OrdinalIgnoreCase))
            {
                return state.StartTimeUtc;
            }
            return fallbackUtc;
        }

        private static void ExportReplayCandidateIfEligible(
            TelemetryEvaluationContext ctx,
            DeterministicRuleEngine ruleEngine,
            ProcessRiskTracker riskTracker,
            OnnxLevel2Scorer l2Scorer,
            bool includeThirdPartySigned,
            Dictionary<string, int> fingerprintCounts,
            Dictionary<string, int> thirdPartyAllowCounts,
            List<string> lines,
            DateTime virtualNowUtc,
            ISensorOutput output,
            ref int greyZoneExported,
            ref int thirdPartyExported)
        {
            Level1Assessment l1 = EvaluateReplayRule(ctx, ruleEngine, riskTracker, out RiskSnapshot risk);
            bool exportCandidate = false;

            if (l1.Route == Level1Route.GreyZone)
            {
                exportCandidate = true;
            }
            else if (includeThirdPartySigned &&
                     l1.Route == Level1Route.AllowFast &&
                     string.Equals(ctx.Trust.TrustTier, "ThirdParty", StringComparison.Ordinal) &&
                     !PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath, output.LogError))
            {
                thirdPartyAllowCounts.TryGetValue(ctx.Trust.Sha256, out int tpCount);
                if (tpCount < MaxThirdPartyAllowSamplesPerSha)
                {
                    thirdPartyAllowCounts[ctx.Trust.Sha256] = tpCount + 1;
                    exportCandidate = true;
                }
            }

            if (!exportCandidate)
                return;

            string fpKey = $"{ctx.Trust.Sha256}|{ctx.EventType}|{l1.RuleId}";
            fingerprintCounts.TryGetValue(fpKey, out int fpCount);
            if (fpCount >= MaxSamplesPerFingerprint)
                return;

            float[] features = FeatureExtractorV3.Extract(ctx, risk);
            if (features.Length != FeatureExtractorV3.FeatureCount)
                return;

            fingerprintCounts[fpKey] = fpCount + 1;
            Level2Assessment l2 = l1.Route == Level1Route.GreyZone
                ? l2Scorer.Score(ctx, l1, risk, out _)
                : Level2Assessment.NotExecuted;

            string incidentId = $"REPLAY_{virtualNowUtc:yyyyMMdd_HHmmss}_{lines.Count:D5}";
            var row = new
            {
                schema = FeatureExtractorV3.SchemaVersion,
                timestamp_utc = virtualNowUtc.ToString("O"),
                incident_id = incidentId,
                event_type = ctx.EventType,
                process_name = ctx.ProcessName,
                image_path = ctx.ImagePath,
                trust_tier = ctx.Trust.TrustTier,
                l1_route = l1.Route.ToString(),
                l1_rule = l1.RuleId,
                l2_executed = l2.Executed,
                l2_shadow = l2.IsShadowMode,
                l2_score = l2.MaliciousProbability,
                l2_band = l2.RiskBand,
                label = (int?)null,
                features
            };

            lines.Add(JsonSerializer.Serialize(row));
            if (l1.Route == Level1Route.GreyZone) greyZoneExported++;
            else thirdPartyExported++;
        }

        private static Level1Assessment EvaluateReplayRule(
            TelemetryEvaluationContext ctx,
            DeterministicRuleEngine ruleEngine,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            switch (ctx.EventType)
            {
                case "ProcessCreate": return ruleEngine.EvaluateProcessCreate(ctx, riskTracker, out risk);
                case "Network": return ruleEngine.EvaluateNetwork(ctx, riskTracker, out risk);
                case "Memory": return ruleEngine.EvaluateMemory(ctx, riskTracker, out risk);
                case "ImageLoad": return ruleEngine.EvaluateImageLoad(ctx, riskTracker, out risk);
                case "FileCreate": return ruleEngine.EvaluateFileCreate(ctx, riskTracker, out risk);
                case "FileDelete": return ruleEngine.EvaluateFileDelete(ctx, riskTracker, out risk);
                case "Registry": return ruleEngine.EvaluateRegistry(ctx, riskTracker, out risk);
                case "DnsQuery": return ruleEngine.EvaluateDnsQuery(ctx, riskTracker, out risk);
                case "ProcessTerminateCorrelation": return ruleEngine.EvaluateProcessTerminateCorrelation(ctx, riskTracker, out risk);
                default:
                    risk = default;
                    return new Level1Assessment();
            }
        }

        private static bool IsSimulationOrSelfPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return false;

            string name = Path.GetFileName(path);
            if (name.EndsWith("_sim.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "WinAudioSync.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "ToolkitHelper.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "MlSimHarness.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "MlThreatTrainSim.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "Phase4Tests.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "Phase5Tests.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "CaesarSensor.exe", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return path.Contains(@"\Simulations\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("WinAudioSync_Stage_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("BlindEval_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("BenignStage_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("BenignCompile_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("CaesarSimStage", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains("CaesarTrainStage", StringComparison.OrdinalIgnoreCase);
        }
    }
}
