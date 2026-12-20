using System;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Storage;

namespace CaesarSensor.Response
{
    internal enum PostL3Resolution
    {
        Resume = 0,
        ResumeWithElevatedWatch = 1,
        KillAndQuarantine = 2,
        PendingUserApproval = 3
    }

    /// <summary>
    /// Детерминированный Policy Engine Уровня 4: единственная точка принятия окончательных решений
    /// по активному воздействию (заморозка с TTL, убийство, карантин, эскалация в LLM и гибридный консенсус L1 + Shadow + L3).
    /// </summary>
    internal sealed class ConsensusPolicyEngine
    {
        private const int SoftQuarantineRiskThreshold = 70;
        private const double ShadowAutoKillProbability = 0.90;
        private readonly bool _enforceMode;

        public ConsensusPolicyEngine(bool enforceMode)
        {
            _enforceMode = enforceMode;
        }

        public PolicyDecision EvaluateInitialPolicy(
            TelemetryEvaluationContext ctx,
            Level1Assessment l1,
            Level2Assessment l2,
            RiskSnapshot risk = default)
        {
            if (l1.Route == Level1Route.AllowFast)
            {
                return new PolicyDecision
                {
                    Verdict = "BENIGN",
                    Action = "ALLOW",
                    RuleId = l1.RuleId,
                    Reason = l1.Reason,
                    EnrichmentPriority = EnrichmentPriority.None
                };
            }

            if (l1.Route == Level1Route.CriticalImmediate)
            {
                bool isNonProcessSelfDefense = ctx.Pid <= 4 || ctx.IsSysmonSelfDefenseStateOrConfig;
                bool isNeverTerminate = DetectionCatalog.NeverTerminateNames.Contains(ctx.ProcessName);
                bool isTrustedOemSelfDefenseAccessOnly =
                    string.Equals(l1.RuleId, "MEM_SELF_DEFENSE_ACCESS", StringComparison.Ordinal) &&
                    ctx.Trust.IsSigned &&
                    PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) &&
                    !risk.HasSideloadedDll;
                bool shouldKill = !isNonProcessSelfDefense && !isNeverTerminate && !isTrustedOemSelfDefenseAccessOnly;

                bool shouldQuarantine = shouldKill &&
                                        l1.ShouldQuarantineEligible &&
                                        !ctx.Trust.IsSigned &&
                                        !ctx.Trust.FileMissingOnDisk &&
                                        !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath);

                bool shouldKillParent = shouldKill &&
                                        l1.ShouldKillUserSpaceParentEligible &&
                                        ctx.HasVerifiedParent &&
                                        !string.IsNullOrWhiteSpace(ctx.ParentImagePath) &&
                                        CommandLineIndicators.CanSafelyKillParent(ctx.ParentImagePath, ctx.ParentTrust.TrustTier);

                bool shouldSuspend = _enforceMode &&
                                     shouldKill &&
                                     ctx.CanActOnPid &&
                                     l1.ShouldSuspendEligible &&
                                     !DetectionCatalog.NeverTerminateNames.Contains(ctx.ProcessName) &&
                                     (!ctx.Trust.IsSigned || risk.HasSevereBehavioralAnomaly) &&
                                     (!PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) || risk.HasSideloadedDll);

                string action = "ALERT_ONLY";
                if (_enforceMode && shouldKill)
                {
                    action = shouldQuarantine ? "KILL_AND_QUARANTINE" : "KILL_PROCESS";
                }

                return new PolicyDecision
                {
                    Verdict = "CRITICAL",
                    Action = action,
                    RuleId = l1.RuleId,
                    Reason = l1.Reason,
                    ShouldSuspendPreemptively = shouldSuspend,
                    ShouldKill = shouldKill,
                    ShouldQuarantine = shouldQuarantine,
                    ShouldKillUserSpaceParent = shouldKillParent,
                    ShouldSaveDossier = l1.ShouldSaveDossier,
                    EnrichmentPriority = EnrichmentPriority.P2_Postmortem,
                    SkipEnrichmentByPolicy = ctx.IsLoopback
                };
            }

            bool softQuarantine = ShouldEngageSoftQuarantine(ctx, l2, risk);
            bool l2ConfidentBenignStaticNoise =
                !softQuarantine &&
                l2.Executed &&
                !l2.IsShadowMode &&
                string.Equals(l2.RiskBand, "LOW", StringComparison.Ordinal) &&
                l2.MaliciousProbability < 0.15 &&
                risk.TotalScore < 40 &&
                !risk.HasSevereBehavioralAnomaly &&
                OperatorAllowlistManager.IsSuppressibleStaticRule(l1.RuleId);

            bool skipEnrichment = (!softQuarantine && ctx.IsLoopback) || l2ConfidentBenignStaticNoise;

            return new PolicyDecision
            {
                Verdict = l1.Verdict,
                Action = softQuarantine
                    ? (_enforceMode ? "SOFT_QUARANTINE_TTL" : "AUDIT_SOFT_QUARANTINE")
                    : "ALERT_ONLY",
                RuleId = l1.RuleId,
                Reason = l1.Reason,
                ShouldSuspendPreemptively = false,
                ShouldSoftQuarantineWithTtl = softQuarantine,
                ShouldKill = false,
                ShouldQuarantine = false,
                ShouldKillUserSpaceParent = false,
                ShouldSaveDossier = l1.ShouldSaveDossier,
                EnrichmentPriority = softQuarantine
                    ? EnrichmentPriority.P0_Urgent
                    : (skipEnrichment ? EnrichmentPriority.None : EnrichmentPriority.P2_Postmortem),
                SkipEnrichmentByPolicy = skipEnrichment
            };
        }

        public PostL3Resolution EvaluatePostL3Consensus(
            int riskScore,
            bool hasBehavioralSignalBeyondUnsigned,
            bool hasSevereBehavioralAnomaly,
            bool isSigned,
            string trustTier,
            bool isTrustedDirectory,
            Level2Assessment l2,
            TriageVerdict l3)
        {
            bool l2Active = l2.Executed && !l2.IsShadowMode;
            bool l2High = l2Active && string.Equals(l2.RiskBand, "HIGH", StringComparison.Ordinal);
            bool l2Low = l2Active && string.Equals(l2.RiskBand, "LOW", StringComparison.Ordinal);
            bool isMicrosoftSigned = isSigned && string.Equals(trustTier, "Microsoft", StringComparison.Ordinal);

            // Снятие слепого иммунитета: для ThirdParty-подписанных и файлов в IsTrustedDirectory
            // авто-ликвидация разрешена ТОЛЬКО при подтверждённой тяжёлой поведенческой аномалии (sideload, canary, tamper и др.).
            // Системные Microsoft-бинарники в пост-L3 консенсусе всегда переводятся на решение оператора для защиты стабильности ОС.
            bool canAutoKill = !isMicrosoftSigned &&
                               ((!isSigned && !isTrustedDirectory && (hasBehavioralSignalBeyondUnsigned || riskScore >= 50)) ||
                                hasSevereBehavioralAnomaly);

            if (l3.Outcome == TriageOutcomeKind.Completed)
            {
                if (l3.Verdict == "MALICIOUS")
                {
                    // Консенсус L3 (высокая уверенность) или гибридное подтверждение L2 (HIGH) + L3 (Confidence >= 60).
                    if (canAutoKill && (l3.Confidence >= 75 || (l2High && l3.Confidence >= 60)))
                    {
                        return PostL3Resolution.KillAndQuarantine;
                    }

                    return PostL3Resolution.PendingUserApproval;
                }

                if (l3.Verdict == "BENIGN" && l3.Confidence >= 80)
                {
                    // Расхождение L2 HIGH vs L3 BENIGN: не отпускаем молча при тяжёлой поведенческой аномалии или повышенном риске.
                    if (l2High && (hasSevereBehavioralAnomaly || riskScore >= 50))
                        return PostL3Resolution.PendingUserApproval;

                    if (l2High)
                        return PostL3Resolution.ResumeWithElevatedWatch;

                    // Двойное согласие L2 LOW + L3 BENIGN без тяжёлых поведенческих аномалий.
                    if (l2Low && l2.MaliciousProbability < 0.20 && riskScore < 70 && !hasSevereBehavioralAnomaly)
                        return PostL3Resolution.Resume;

                    return riskScore < 50
                        ? PostL3Resolution.Resume
                        : PostL3Resolution.PendingUserApproval;
                }
            }

            // Ветка недоступного/таймаутного L3 (--no-ai, overload, timeout) или вердикта UNCERTAIN:
            // при сильном согласии L1 (>=80 + тяжёлая поведенческая аномалия) и активного Shadow (HIGH, p >= 0.90)
            // на неподписанном файле вне доверенных директорий выполняем немедленную ликвидацию и карантин.
            if (!isSigned &&
                !isTrustedDirectory &&
                hasSevereBehavioralAnomaly &&
                riskScore >= 80 &&
                l2High &&
                l2.MaliciousProbability >= ShadowAutoKillProbability)
            {
                return PostL3Resolution.KillAndQuarantine;
            }

            if (riskScore >= 65 || l2High || hasSevereBehavioralAnomaly)
                return PostL3Resolution.PendingUserApproval;

            return PostL3Resolution.ResumeWithElevatedWatch;
        }

        public PostL3Resolution EvaluateTimeoutConsensus(
            int riskScore,
            bool hasBehavioralSignalBeyondUnsigned,
            bool hasSevereBehavioralAnomaly,
            bool isSigned,
            string trustTier,
            bool isTrustedDirectory,
            Level2Assessment l2)
        {
            return EvaluatePostL3Consensus(
                riskScore,
                hasBehavioralSignalBeyondUnsigned,
                hasSevereBehavioralAnomaly,
                isSigned,
                trustTier,
                isTrustedDirectory,
                l2,
                new TriageVerdict { Verdict = "UNCERTAIN", Outcome = TriageOutcomeKind.Timeout });
        }

        private static bool ShouldEngageSoftQuarantine(
            TelemetryEvaluationContext ctx,
            Level2Assessment l2,
            RiskSnapshot risk)
        {
            if (ctx.Pid <= 4 || !ctx.CanActOnPid)
                return false;

            if (DetectionCatalog.NeverTerminateNames.Contains(ctx.ProcessName))
                return false;

            bool mlTriggered = l2.Executed &&
                               !l2.IsShadowMode &&
                               string.Equals(l2.RiskBand, "HIGH", StringComparison.Ordinal);

            bool scoreTriggered = risk.TotalScore >= SoftQuarantineRiskThreshold;
            if (!mlTriggered && !scoreTriggered)
                return false;

            bool isCoreSysDir = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath);
            PathTrustKind pathTrust = PathAndNetworkClassifier.ClassifyPathTrust(ctx.ImagePath, ctx.Trust);
            bool isTrustedDir = pathTrust == PathTrustKind.TrustedSystemOrProgramDir;
            bool isAdminProtectedProgramData = pathTrust == PathTrustKind.AdminProtectedAppData;
            bool isMicrosoftSigned = ctx.Trust.IsSigned &&
                                     string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal);

            // Неподписанный процесс в пользовательской/user-writable зоне (Temp/Downloads/AppData/Public/user-drop в ProgramData).
            // Админ-защищённые пакеты в ProgramData (Users:RX, Owner=SYSTEM/Admins) НЕ приравниваются к Temp и требуют
            // подтверждённой тяжёлой поведенческой аномалии (sideloading/canary/tamper/ransomware/shell kill).
            if (!ctx.Trust.IsSigned && !isTrustedDir && !isAdminProtectedProgramData)
                return true;

            // Ядро ОС (Microsoft в System32/SysWOW64): допускаем заморозку только при подтверждённом DLL sideloading.
            if (isMicrosoftSigned)
                return !isCoreSysDir && risk.HasSideloadedDll;

            // Снятие слепого иммунитета для ThirdParty-подписанных и неподписанных бинарников в IsTrustedDirectory:
            // для подписанных служб/приложений в Program Files/Windows требуем либо тяжёлую компрометацию
            // (sideloading, canary, ransomware velocity, shell terminate), либо высокий накопленный риск (>=70 + тяжёлая аномалия),
            // чтобы не замораживать штатные OEM-службы (MSI/ASUS/Lenovo/Audio) по одиночному доступу к winlogon или embedded .NET сборке.
            if (ctx.Trust.IsSigned && isTrustedDir)
            {
                return !isCoreSysDir &&
                       (risk.HasSideloadedDll ||
                        risk.HasRansomwareVelocity ||
                        risk.HasCanaryHit ||
                        risk.HasCrossProcessTerminate ||
                        (risk.TotalScore >= SoftQuarantineRiskThreshold && risk.HasSevereBehavioralAnomaly));
            }

            return !isCoreSysDir && risk.HasSevereBehavioralAnomaly;
        }
    }
}
