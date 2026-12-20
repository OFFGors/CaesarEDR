using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Response;
using CaesarSensor.Storage;
using CaesarSensor.Trust;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Унифицированный 4-уровневый конвейер обработки нормализованных событий телеметрии:
    /// Baseline -> Уровень 1 (DeterministicRuleEngine) -> Уровень 2 (ILevel2Scorer) ->
    /// Уровень 4 (ConsensusPolicyEngine) -> Исполнитель (ResponseExecutor).
    /// </summary>
    internal sealed class DetectionPipeline
    {
        private readonly SensorOptions _options;
        private readonly DeterministicRuleEngine _ruleEngine;
        private readonly ProcessRiskTracker _riskTracker;
        private readonly ILevel2Scorer _level2Scorer;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly ConsensusPolicyEngine _policyEngine;
        private readonly ResponseExecutor _responseExecutor;
        private readonly FeatureDatasetLogger _datasetLogger;
        private readonly ISensorOutput _output;

        public DetectionPipeline(
            SensorOptions options,
            DeterministicRuleEngine ruleEngine,
            ProcessRiskTracker riskTracker,
            ILevel2Scorer level2Scorer,
            TrackedProcessRegistry trackedRegistry,
            ConsensusPolicyEngine policyEngine,
            ResponseExecutor responseExecutor,
            FeatureDatasetLogger datasetLogger,
            ISensorOutput output)
        {
            _options = options;
            _ruleEngine = ruleEngine;
            _riskTracker = riskTracker;
            _level2Scorer = level2Scorer;
            _trackedRegistry = trackedRegistry;
            _policyEngine = policyEngine;
            _responseExecutor = responseExecutor;
            _datasetLogger = datasetLogger;
            _output = output;
        }

        public async Task ProcessAsync(TelemetryEvaluationContext ctx)
        {
            if (ctx.IsSysmonSelfDefenseStateOrConfig)
            {
                await ProcessSysmonTamperAsync(ctx);
                return;
            }

            Level1Assessment l1;
            RiskSnapshot risk;
            switch (ctx.EventType)
            {
                case "ProcessCreate":
                    l1 = _ruleEngine.EvaluateProcessCreate(ctx, _riskTracker, out risk);
                    break;
                case "Network":
                    if (TrySkipKnownNetworkBaselineBeforeScoring(ctx))
                        return;
                    l1 = _ruleEngine.EvaluateNetwork(ctx, _riskTracker, out risk);
                    break;
                case "Memory":
                    l1 = _ruleEngine.EvaluateMemory(ctx, _riskTracker, out risk);
                    break;
                case "ProcessTampering":
                    l1 = _ruleEngine.EvaluateProcessTampering(ctx, _riskTracker, out risk);
                    break;
                case "ImageLoad":
                    l1 = _ruleEngine.EvaluateImageLoad(ctx, _riskTracker, out risk);
                    break;
                case "FileCreate":
                    l1 = _ruleEngine.EvaluateFileCreate(ctx, _riskTracker, out risk);
                    break;
                case "FileDelete":
                    l1 = _ruleEngine.EvaluateFileDelete(ctx, _riskTracker, out risk);
                    break;
                case "Registry":
                    l1 = _ruleEngine.EvaluateRegistry(ctx, _riskTracker, out risk);
                    break;
                case "CanaryAccess":
                    l1 = _ruleEngine.EvaluateCanaryAccess(ctx, _riskTracker, out risk);
                    break;
                case "DotNetAssemblyLoad":
                    l1 = _ruleEngine.EvaluateDotNetAssemblyLoad(ctx, _riskTracker, out risk);
                    break;
                case "DriverLoad":
                    l1 = _ruleEngine.EvaluateDriverLoad(ctx, _riskTracker, out risk);
                    break;
                case "RawAccessRead":
                    l1 = _ruleEngine.EvaluateRawAccessRead(ctx, _riskTracker, out risk);
                    break;
                case "PipeEvent":
                    l1 = _ruleEngine.EvaluatePipeEvent(ctx, _riskTracker, out risk);
                    break;
                case "WmiEvent":
                    l1 = _ruleEngine.EvaluateWmiPersistence(ctx, _riskTracker, out risk);
                    break;
                case "AmsiScriptBlock":
                    l1 = _ruleEngine.EvaluateAmsiOrScriptBlock(ctx, _riskTracker, out risk);
                    break;
                case "DnsQuery":
                    l1 = _ruleEngine.EvaluateDnsQuery(ctx, _riskTracker, out risk);
                    break;
                case "ProcessTerminateCorrelation":
                    l1 = _ruleEngine.EvaluateProcessTerminateCorrelation(ctx, _riskTracker, out risk);
                    break;
                default:
                    return;
            }

            if (l1.Route == Level1Route.AllowFast)
            {
                HandleAllowFast(ctx, risk);
                return;
            }

            if (l1.Route != Level1Route.CriticalImmediate && !l1.SuppressBaseline)
            {
                if (TrySkipKnownBaseline(ctx, l1, risk))
                    return;
            }

            // Сессионный 4-часовой backoff для подтверждённого статического шума установленных бинарников
            // (Program Files / AdminProtectedAppData): мгновенно снимается при появлении любого нового риска
            // и НИКОГДА не подавляет исходящую сеть на нестандартные порты (например, C2-порт 4444).
            bool isNetworkNonStandardPort =
                string.Equals(ctx.EventType, "Network", StringComparison.Ordinal) &&
                !string.IsNullOrWhiteSpace(ctx.DestinationPort) &&
                ctx.DestinationPort.Trim() is not ("53" or "80" or "123" or "443" or "8080" or "8443");

            bool eligibleForStaticNoiseBackoff =
                l1.Route == Level1Route.GreyZone &&
                OperatorAllowlistManager.IsSuppressibleStaticRule(l1.RuleId) &&
                !isNetworkNonStandardPort &&
                !ctx.Trust.FileMissingOnDisk &&
                !ctx.HasSuspiciousDnsHistory &&
                !risk.HasSevereBehavioralAnomaly &&
                risk.TotalScore <= 30 &&
                PathAndNetworkClassifier.ClassifyPathTrust(ctx.ImagePath, ctx.Trust) is PathTrustKind.TrustedSystemOrProgramDir or PathTrustKind.AdminProtectedAppData;

            if (eligibleForStaticNoiseBackoff &&
                _trackedRegistry.IsStaticNoiseSuppressed(ctx.Trust.Sha256, ctx.ImagePath, l1.RuleId, risk.Chain.Count))
            {
                return;
            }

            Level2Assessment l2 = _level2Scorer.Score(ctx, l1, risk, out float[]? featureVector);

            if (eligibleForStaticNoiseBackoff &&
                l2.Executed &&
                !l2.IsShadowMode &&
                string.Equals(l2.RiskBand, "LOW", StringComparison.Ordinal) &&
                l2.MaliciousProbability < 0.15)
            {
                _trackedRegistry.RegisterStaticNoiseBackoff(ctx.Trust.Sha256, ctx.ImagePath, l1.RuleId, risk.Chain.Count);
            }

            if (!_trackedRegistry.TryAcquireScope(
                    ctx.Pid,
                    ctx.StartTimeUtc,
                    ctx.ImagePath,
                    ctx.Trust.Sha256,
                    ctx.Trust.TrustTier,
                    ctx.Trust.FileMissingOnDisk,
                    ctx.EventScope,
                    bypassCooldown: l1.BypassCooldown,
                    out TrackedProcess tracked))
            {
                return;
            }

            if (ctx.EventType == "ProcessCreate" && ctx.HasVerifiedParent && ctx.ParentStartTimeUtc.HasValue)
            {
                lock (tracked.SyncLock)
                {
                    tracked.VerifiedParentPid = ctx.ParentPid;
                    tracked.VerifiedParentStartTimeUtc = ctx.ParentStartTimeUtc;
                    tracked.VerifiedParentImagePath = ctx.ParentImagePath;
                }
            }

            if (ctx.EventType == "ProcessCreate")
            {
                _output.WriteTrustLine(
                    ctx.Trust.TrustTier,
                    $"[{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) | Родитель: {ctx.ParentName} ({ctx.ParentTrust.TrustTier})");
            }

            PolicyDecision policy = _policyEngine.EvaluateInitialPolicy(ctx, l1, l2, risk);
            (ConsoleColor bannerColor, string[] bannerLines) = BuildDetectionBanner(ctx, policy, risk);

            IncidentPassport passport = BuildPassport(ctx, l1, l2, policy, risk);

            if (l2.Executed)
            {
                string l2Tag = l2.IsShadowMode ? "L2-SHADOW" : "L2-ACTIVE";
                _output.WriteLine(
                    $"  [{l2Tag}] {passport.ProcessName} (PID: {passport.Pid}) -> p={l2.MaliciousProbability:F3} ({l2.RiskBand}) | {string.Join(", ", l2.TopFeatures)}",
                    ConsoleColor.DarkCyan);
            }
            bool hasBehavioralSignalBeyondUnsigned = l1.SignalTags.Any(t =>
                !string.Equals(t, "UNSIGNED_USERSPACE", StringComparison.Ordinal) &&
                !string.Equals(t, "UNSIGNED", StringComparison.Ordinal));

            float[]? datasetVector = featureVector ??
                (_datasetLogger.IsEnabled ? FeatureExtractorV3.Extract(ctx, risk) : null);

            Action? onNewIncident = datasetVector != null
                ? () => _datasetLogger.EnqueueSample(passport.IncidentId, ctx, l1, l2, datasetVector)
                : null;

            await _responseExecutor.ExecutePolicyDecisionAsync(
                passport,
                policy,
                tracked,
                ctx.EventScope,
                ctx.CanActOnPid,
                hasBehavioralSignalBeyondUnsigned,
                risk.HasSevereBehavioralAnomaly,
                l2,
                bannerColor,
                bannerLines,
                onNewIncident);
        }

        private async Task ProcessSysmonTamperAsync(TelemetryEvaluationContext ctx)
        {
            Level1Assessment l1 = _ruleEngine.EvaluateSysmonTamper(ctx);
            PolicyDecision policy = _policyEngine.EvaluateInitialPolicy(ctx, l1, Level2Assessment.NotExecuted);

            _output.WriteLines(
                ConsoleColor.Red,
                $"\n[SELF-DEFENSE] [{DateTime.Now:HH:mm:ss}] КРИТИЧЕСКОЕ СОБЫТИЕ SYSMON ({ctx.EventType})",
                $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}");

            var passport = new IncidentPassport
            {
                IncidentId = $"{DateTime.UtcNow:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..6]}",
                TimestampUtc = DateTime.UtcNow.ToString("O"),
                SensorMode = _options.BannerMode,
                EventType = ctx.EventType,
                Pid = 0,
                ProcessName = string.IsNullOrWhiteSpace(ctx.ProcessName) ? "sysmon64.exe" : ctx.ProcessName,
                ImagePath = string.IsNullOrWhiteSpace(ctx.ImagePath) ? @"C:\Windows\Sysmon64.exe" : ctx.ImagePath,
                ChildSha256 = ctx.Trust.Sha256,
                TargetArtifact = ctx.TargetArtifact,
                SanitizedCommandLine = ctx.SanitizedCommandLine,
                TrustTier = "Microsoft",
                IsDigitallySigned = true,
                CumulativeRiskScore = 100,
                BehaviorChain = new List<string> { $"[+100 {policy.RuleId}] {policy.Reason}" },
                Level1Route = l1.Route.ToString(),
                DeterministicVerdict = policy.Verdict,
                DeterministicAction = policy.Action,
                DeterministicRule = policy.RuleId,
                EnrichmentStatus = "PENDING"
            };

            await _responseExecutor.ExecutePolicyDecisionAsync(
                passport,
                policy,
                tracked: null,
                ctx.EventScope,
                canActOnPid: false);
        }

        private void HandleAllowFast(TelemetryEvaluationContext ctx, RiskSnapshot risk)
        {
            if (ctx.EventType == "ProcessCreate")
            {
                bool isRenamedChild = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
                bool childTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath, _output.LogError) ||
                                            PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath, _output.LogError);
                bool parentTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ParentImagePath, _output.LogError) ||
                                             PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ParentImagePath, _output.LogError);

                if (ctx.Trust.TrustTier == "Microsoft" &&
                    ctx.ParentTrust.TrustTier == "Microsoft" &&
                    childTrustedLocation &&
                    parentTrustedLocation &&
                    !isRenamedChild &&
                    !DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity))
                {
                    BaselineManager.RegisterVerifiedMicrosoftBehavior(
                        ctx.ParentTrust.Sha256,
                        ctx.Trust.Sha256,
                        ctx.ParentName,
                        ctx.ProcessName,
                        ctx.SanitizedCommandLine,
                        ctx.ParentTrust.TrustTier,
                        ctx.Trust.TrustTier,
                        "Verified Microsoft parent-child execution");
                }

                _output.WriteTrustLine(
                    ctx.Trust.TrustTier,
                    $"[{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) | Родитель: {ctx.ParentName} ({ctx.ParentTrust.TrustTier})");
            }
            else if (ctx.EventType == "Network")
            {
                bool isRenamedUtil = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
                bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);
                bool trustedDir = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath, _output.LogError) ||
                                  PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath, _output.LogError);

                if (ctx.Trust.TrustTier == "Microsoft" &&
                    trustedDir &&
                    !isScriptEngine &&
                    !isRenamedUtil &&
                    !risk.HasSideloadedDll)
                {
                    BaselineManager.RegisterVerifiedMicrosoftNetwork(
                        ctx.Trust.Sha256,
                        ctx.ProcessName,
                        ctx.ImagePath,
                        ctx.Trust.TrustTier,
                        "Verified Microsoft signed network binary");
                }
            }
        }

        private bool TrySkipKnownNetworkBaselineBeforeScoring(TelemetryEvaluationContext ctx)
        {
            bool hasSideload = _riskTracker.HasBehaviorCategory(ctx.Pid, ctx.StartTimeUtc, "SIDELOAD_UNSIGNED_DLL");
            bool isRenamedUtil = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);
            if (!hasSideload &&
                !isScriptEngine &&
                !isRenamedUtil &&
                BaselineManager.IsKnownBenignNetwork(ctx.Trust.Sha256, ctx.ImagePath, out _))
            {
                _output.WriteLine(
                    $"[BASELINE]   [{DateTime.Now:HH:mm:ss}] [NET] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.DestinationIp}:{ctx.DestinationPort} | Пропуск.",
                    ConsoleColor.Cyan);
                return true;
            }

            RiskSnapshot existingRisk = _riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            if (!hasSideload &&
                !isScriptEngine &&
                !isRenamedUtil &&
                !ctx.Trust.FileMissingOnDisk &&
                !ctx.HasSuspiciousDnsHistory &&
                existingRisk.TotalScore < 40 &&
                OperatorAllowlistManager.IsApprovedForStaticNoise(ctx.Trust.Sha256, ctx.ImagePath))
            {
                return true;
            }

            return false;
        }

        private bool TrySkipKnownBaseline(TelemetryEvaluationContext ctx, Level1Assessment l1, RiskSnapshot risk)
        {
            if (l1.Route == Level1Route.GreyZone &&
                OperatorAllowlistManager.IsSuppressibleStaticRule(l1.RuleId) &&
                risk.TotalScore < 40 &&
                !risk.HasSideloadedDll &&
                !ctx.Trust.FileMissingOnDisk &&
                OperatorAllowlistManager.IsApprovedForStaticNoise(ctx.Trust.Sha256, ctx.ImagePath))
            {
                return true;
            }

            if (ctx.EventType == "ProcessCreate")
            {
                if (BaselineManager.IsKnownBenign(ctx.ParentTrust.Sha256, ctx.Trust.Sha256, ctx.SanitizedCommandLine, out _))
                {
                    _output.WriteLine(
                        $"[BASELINE]   [{DateTime.Now:HH:mm:ss}] {ctx.ParentName} -> {ctx.ProcessName} (PID: {ctx.Pid}) | Пропуск.",
                        ConsoleColor.Cyan);
                    return true;
                }
            }
            else if (ctx.EventType == "Network")
            {
                bool isRenamedUtil = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
                bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);
                if (!risk.HasSideloadedDll &&
                    !isScriptEngine &&
                    !isRenamedUtil &&
                    BaselineManager.IsKnownBenignNetwork(ctx.Trust.Sha256, ctx.ImagePath, out _))
                {
                    _output.WriteLine(
                        $"[BASELINE]   [{DateTime.Now:HH:mm:ss}] [NET] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.DestinationIp}:{ctx.DestinationPort} | Пропуск.",
                        ConsoleColor.Cyan);
                    return true;
                }
            }

            return false;
        }

        private static (ConsoleColor Color, string[] Lines) BuildDetectionBanner(TelemetryEvaluationContext ctx, PolicyDecision policy, RiskSnapshot risk)
        {
            ConsoleColor color = policy.Verdict == "CRITICAL"
                ? ConsoleColor.Red
                : (ctx.EventType == "Network" ? ConsoleColor.Magenta : ConsoleColor.DarkYellow);

            switch (ctx.EventType)
            {
                case "ProcessCreate":
                    return (color, new[]
                    {
                        $"\n  [?] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {ctx.ParentName} -> {ctx.ProcessName} (RiskScore: {risk.TotalScore})",
                        $"  [*] Основание: {policy.Reason}"
                    });

                case "Network":
                    string hostTag = string.IsNullOrWhiteSpace(ctx.DestinationHostname) ? "" : $" [{ctx.DestinationHostname}]";
                    return (color, new[]
                    {
                        $"\n[NETWORK]    [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.DestinationIp}:{ctx.DestinationPort}{hostTag} (RiskScore: {risk.TotalScore})",
                        $"  [?] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {ctx.Trust.TrustTier} ({ctx.ImagePath})",
                        $"  [*] Основание: {policy.Reason}"
                    });

                case "Memory":
                    string accessDesc = string.IsNullOrEmpty(ctx.GrantedAccess) ? "CreateRemoteThread" : ctx.GrantedAccess;
                    return (color, new[]
                    {
                        $"\n[MEMORY]     [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.TargetProcessName} (Access: {accessDesc}, RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "ProcessTampering":
                    return (color, new[]
                    {
                        $"\n[TAMPERING]  [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) | Type: {ctx.TargetArtifact} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "ImageLoad":
                    string dllName = Path.GetFileName(ctx.TargetArtifact).ToLowerInvariant();
                    return (color, new[]
                    {
                        $"\n[IMAGELOAD]  [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) <- {dllName} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "FileCreate":
                    string prefix = ctx.IsStartupFileCreate ? "[PERSIST-FILE]" : "[STAGING-FILE]";
                    return (color, new[]
                    {
                        $"\n{prefix} [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.TargetArtifact} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "FileDelete":
                    string delPrefix = ctx.IsProtectedCaesarLabDelete ? "[SELF-DEFENSE]" : "[EVASION-DEL]";
                    return (color, new[]
                    {
                        $"\n{delPrefix} [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -X {ctx.TargetArtifact} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "Registry":
                    return (color, new[]
                    {
                        $"\n[PERSIST-REG]  [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.TargetArtifact} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "CanaryAccess":
                    return (color, new[]
                    {
                        $"\n[CANARY-TRAP]  [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.TargetArtifact} [{ctx.CanaryAccessMask}] (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "DotNetAssemblyLoad":
                    return (color, new[]
                    {
                        $"\n[ETW-CLR]      [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) <- {ctx.TargetArtifact} ({ctx.ArtifactDetails}, RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "DnsQuery":
                    return (color, new[]
                    {
                        $"\n[DNS-ANOMALY]  [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -> {ctx.TargetArtifact} (RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                case "ProcessTerminateCorrelation":
                    return (color, new[]
                    {
                        $"\n[PROC-KILL]    [{DateTime.Now:HH:mm:ss}] {ctx.ProcessName} (PID: {ctx.Pid}) -X {ctx.TargetProcessName} (PID: {ctx.TargetPid}, RiskScore: {risk.TotalScore})",
                        $"  [!] ПРАВИЛО [{policy.RuleId}] ({policy.Verdict}): {policy.Reason}"
                    });

                default:
                    return (color, Array.Empty<string>());
            }
        }

        private IncidentPassport BuildPassport(
            TelemetryEvaluationContext ctx,
            Level1Assessment l1,
            Level2Assessment l2,
            PolicyDecision policy,
            RiskSnapshot risk)
        {
            BinaryStaticFeatures sf = ctx.Trust.StaticFeatures;
            return new IncidentPassport
            {
                IncidentId = $"{DateTime.UtcNow:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..6]}",
                TimestampUtc = DateTime.UtcNow.ToString("O"),
                SensorMode = _options.BannerMode,
                EventType = ctx.EventType,
                Pid = ctx.Pid,
                ParentPid = ctx.ParentPid,
                ProcessStartTimeUtc = ctx.StartTimeUtc.ToString("O"),
                ProcessName = ctx.ProcessName,
                ParentName = ctx.ParentName,
                ImagePath = ctx.ImagePath,
                ParentProcessPath = ctx.ParentImagePath,
                ChildSha256 = ctx.Trust.Sha256,
                ParentSha256 = ctx.ParentTrust.Sha256,
                SanitizedCommandLine = ctx.SanitizedCommandLine,
                User = ctx.User,
                IntegrityLevel = ctx.IntegrityLevel,
                CurrentDirectory = ctx.CurrentDirectory,
                ParentCommandLine = ctx.ParentCommandLine,
                IsDigitallySigned = ctx.Trust.IsSigned,
                TrustTier = ctx.Trust.TrustTier,
                ParentTrustTier = ctx.ParentTrust.TrustTier,
                FileMissingOnDisk = ctx.Trust.FileMissingOnDisk,
                DestinationIp = ctx.DestinationIp,
                DestinationPort = ctx.DestinationPort,
                DestinationHostname = ctx.DestinationHostname,
                Protocol = ctx.Protocol,
                Initiated = ctx.Initiated,
                RecentDnsDomains = ctx.RecentDnsDomains.ToList(),
                TargetProcessName = ctx.TargetProcessName,
                GrantedAccess = ctx.GrantedAccess,
                TargetArtifact = ctx.TargetArtifact,
                CumulativeRiskScore = risk.TotalScore,
                BehaviorChain = risk.Chain,
                HasMotW = sf.HasMotW,
                MotWZoneId = sf.MotWZoneId,
                MaxPeEntropy = sf.MaxSectionEntropy,
                SuspiciousPeImports = sf.SuspiciousImports == PeSuspiciousImportFlags.None ? "" : sf.SuspiciousImports.ToString(),
                Level1Route = l1.Route.ToString(),
                DeterministicVerdict = policy.Verdict,
                DeterministicAction = policy.Action,
                DeterministicRule = policy.RuleId,
                Level2Score = l2.Executed ? l2.MaliciousProbability : null,
                Level2RiskBand = l2.RiskBand,
                Level2TopFeatures = l2.TopFeatures.ToList(),
                EnrichmentStatus = policy.SkipEnrichmentByPolicy ? "SKIPPED_POLICY" : "PENDING"
            };
        }
    }
}
