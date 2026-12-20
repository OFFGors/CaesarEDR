using System;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Response;
using CaesarSensor.Trust;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class ConsensusPolicyEngineTests
    {
        private static readonly SignatureInfo SignedThirdParty = new("ThirdParty", "CN=Vendor", "THUMB", false, SignatureRevocationStatus.Valid);
        private static readonly SignatureInfo SignedMicrosoft = new("Microsoft", "CN=Microsoft Windows", "THUMB", true, SignatureRevocationStatus.Valid);

        [Fact]
        public void EvaluateInitialPolicy_EnforceCriticalUnsignedStaging_KillsAndQuarantines()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var ctx = new TelemetryEvaluationContext
            {
                Pid = 7000,
                CanActOnPid = true,
                ProcessName = "evil.exe",
                ImagePath = @"C:\Users\u\Downloads\evil.exe",
                Trust = new FileTrustInfo("AABB", SignatureInfo.Unsigned, FileMissingOnDisk: false)
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "CORR_RISK_THRESHOLD_EXCEEDED",
                ShouldSuspendEligible = true,
                ShouldQuarantineEligible = true,
                ShouldSaveDossier = true
            };

            PolicyDecision decision = engine.EvaluateInitialPolicy(ctx, l1, Level2Assessment.NotExecuted);

            Assert.Equal("CRITICAL", decision.Verdict);
            Assert.Equal("KILL_AND_QUARANTINE", decision.Action);
            Assert.True(decision.ShouldKill);
            Assert.True(decision.ShouldQuarantine);
            Assert.True(decision.ShouldSuspendPreemptively);
        }

        [Fact]
        public void EvaluateInitialPolicy_ThirdPartyTrustedDirWithoutSevereAnomaly_DoesNotSoftQuarantine()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var ctx = new TelemetryEvaluationContext
            {
                Pid = 7100,
                CanActOnPid = true,
                ProcessName = "quattro-tunnel.exe",
                ImagePath = @"C:\Program Files\Quattro VPN\quattro-tunnel.exe",
                Trust = new FileTrustInfo("CCDD", SignedThirdParty, FileMissingOnDisk: false)
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "NET_UNSIGNED_TRUSTED_DIR",
                ShouldSaveDossier = true
            };
            var l2High = new Level2Assessment(true, IsShadowMode: false, 0.92, "HIGH", Array.Empty<string>(), "v3");
            var calmRisk = new RiskSnapshot(30, new(), false, false, false);

            PolicyDecision decision = engine.EvaluateInitialPolicy(ctx, l1, l2High, calmRisk);

            Assert.False(decision.ShouldSoftQuarantineWithTtl);
            Assert.Equal("ALERT_ONLY", decision.Action);
        }

        [Fact]
        public void EvaluateInitialPolicy_ThirdPartyWithSevereBehavioralAnomaly_EngagesSoftQuarantine()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var ctx = new TelemetryEvaluationContext
            {
                Pid = 7104,
                CanActOnPid = true,
                ProcessName = "compromised.exe",
                ImagePath = @"C:\Program Files\App\compromised.exe",
                Trust = new FileTrustInfo("EEFF", SignedThirdParty, FileMissingOnDisk: false)
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "SIDELOAD_UNSIGNED_DLL",
                ShouldSaveDossier = true
            };
            var l2High = new Level2Assessment(true, IsShadowMode: false, 0.95, "HIGH", Array.Empty<string>(), "v3");
            var severeRisk = new RiskSnapshot(75, new(), false, HasSideloadedDll: true, HasVulnerableParent: false);

            PolicyDecision decision = engine.EvaluateInitialPolicy(ctx, l1, l2High, severeRisk);

            Assert.True(decision.ShouldSoftQuarantineWithTtl);
            Assert.Equal("SOFT_QUARANTINE_TTL", decision.Action);
            Assert.Equal(EnrichmentPriority.P0_Urgent, decision.EnrichmentPriority);
        }

        [Fact]
        public void EvaluatePostL3Consensus_L2HighVsL3BenignWithSevereAnomaly_RequiresUserApproval()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var l2High = new Level2Assessment(true, IsShadowMode: false, 0.94, "HIGH", Array.Empty<string>(), "v3");
            var l3Benign = new TriageVerdict { Outcome = TriageOutcomeKind.Completed, Verdict = "BENIGN", Confidence = 90 };

            PostL3Resolution res = engine.EvaluatePostL3Consensus(
                riskScore: 75,
                hasBehavioralSignalBeyondUnsigned: true,
                hasSevereBehavioralAnomaly: true,
                isSigned: false,
                trustTier: "Unsigned",
                isTrustedDirectory: false,
                l2: l2High,
                l3: l3Benign);

            Assert.Equal(PostL3Resolution.PendingUserApproval, res);
        }

        [Fact]
        public void EvaluateTimeoutConsensus_OfflineL3_AutoKillsUnsignedHighRiskShadowHigh()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var l2High = new Level2Assessment(true, IsShadowMode: false, 0.96, "HIGH", Array.Empty<string>(), "v3");

            PostL3Resolution res = engine.EvaluateTimeoutConsensus(
                riskScore: 85,
                hasBehavioralSignalBeyondUnsigned: true,
                hasSevereBehavioralAnomaly: true,
                isSigned: false,
                trustTier: "Unsigned",
                isTrustedDirectory: false,
                l2: l2High);

            Assert.Equal(PostL3Resolution.KillAndQuarantine, res);
        }

        [Fact]
        public void EvaluatePostL3Consensus_MicrosoftSignedNeverAutoKills()
        {
            var engine = new ConsensusPolicyEngine(enforceMode: true);
            var l2High = new Level2Assessment(true, IsShadowMode: false, 0.99, "HIGH", Array.Empty<string>(), "v3");
            var l3Mal = new TriageVerdict { Outcome = TriageOutcomeKind.Completed, Verdict = "MALICIOUS", Confidence = 99 };

            PostL3Resolution res = engine.EvaluatePostL3Consensus(
                riskScore: 95,
                hasBehavioralSignalBeyondUnsigned: true,
                hasSevereBehavioralAnomaly: true,
                isSigned: true,
                trustTier: SignedMicrosoft.TrustTier,
                isTrustedDirectory: true,
                l2: l2High,
                l3: l3Mal);

            Assert.Equal(PostL3Resolution.PendingUserApproval, res);
        }
    }
}
