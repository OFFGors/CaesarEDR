using System;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;
using Xunit;

namespace CaesarSensor.Tests
{
    /// <summary>
    /// Автоматизированная Red-Team матрица Фазы 7: проверка покрытия всех целевых техник из ROADMAP.md
    /// (FuseLocker, Early-Bird / 0x40 / 0x80 / split-handle, DNS-C2, PPID spoofing, Canary, BYOVD, WMI, ETW/Sysmon tamper).
    /// </summary>
    public sealed class RedTeamMatrixTests
    {
        private static readonly SignatureInfo SignedMs = new("Microsoft", "CN=Microsoft Windows", "T", true, SignatureRevocationStatus.Valid);

        [Fact]
        public void RedTeam_FuseLocker_ConfirmedShellKillCorrelation_TriggersCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTerminateCorrelation",
                Pid = 8224,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "fuselocker.exe",
                ImagePath = @"C:\Users\u\Downloads\FuseLocker.exe",
                Trust = new FileTrustInfo("FACE", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Downloads\FuseLocker.exe", "FuseLocker.exe", "FuseLocker"),
                TargetPid = 4792,
                TargetProcessName = "explorer.exe",
                TargetImagePath = @"C:\Windows\explorer.exe",
                GrantedAccess = "0x1",
                ArtifactDetails = "EventID 10 -> EventID 5"
            };

            Level1Assessment l1 = rules.EvaluateProcessTerminateCorrelation(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("PROC_CONFIRMED_SHELL_KILL", l1.RuleId);
            Assert.True(risk.HasCrossProcessTerminate);
        }

        [Theory]
        [InlineData(NativeProcessApi.PROCESS_DUP_HANDLE, "0x40")]
        [InlineData(NativeProcessApi.PROCESS_CREATE_PROCESS, "0x80")]
        [InlineData(NativeProcessApi.ACCESS_VM_READ, "0x10")]
        public void RedTeam_LsassStealthMasks_0x40_0x80_0x10_TriggerCritical(uint mask, string hex)
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                MemoryEventId = 10,
                Pid = 6012,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "dumper.exe",
                ImagePath = @"C:\Users\u\AppData\Local\Temp\dumper.exe",
                Trust = new FileTrustInfo("1234", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\AppData\Local\Temp\dumper.exe", "dumper.exe", "dumper"),
                TargetPid = 700,
                TargetProcessName = "lsass.exe",
                TargetImagePath = @"C:\Windows\System32\lsass.exe",
                GrantedAccess = hex,
                EffectiveAccessMask = mask
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, tracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("CRITICAL", l1.Verdict);
        }

        [Fact]
        public void RedTeam_SplitHandle_VmOperationPlusVmWrite_TriggersDetection()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                MemoryEventId = 10,
                Pid = 6020,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "earlybird.exe",
                ImagePath = @"C:\Users\u\Downloads\earlybird.exe",
                Trust = new FileTrustInfo("5678", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Downloads\earlybird.exe", "earlybird.exe", "earlybird"),
                TargetPid = 9100,
                TargetProcessName = "notepad.exe",
                TargetImagePath = @"C:\Windows\System32\notepad.exe",
                GrantedAccess = "0x20",
                EffectiveAccessMask = NativeProcessApi.ACCESS_VM_OPERATION | NativeProcessApi.ACCESS_VM_WRITE
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, tracker, out RiskSnapshot risk);

            Assert.NotEqual(Level1Route.AllowFast, l1.Route);
            Assert.True(risk.HasMemoryTamperOrAccess);
        }

        [Fact]
        public void RedTeam_DnsTunnelC2_UnsignedBinary_DetectedWithHighRisk()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "DnsQuery",
                Pid = 6030,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "beacon.exe",
                ImagePath = @"C:\Users\u\AppData\Local\Temp\beacon.exe",
                Trust = new FileTrustInfo("9988", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\AppData\Local\Temp\beacon.exe", "beacon.exe", "beacon"),
                TargetArtifact = "a8f92c1e7b4d901a3f22c8e1b7a9d4f0.c2.top",
                ArtifactDetails = "Подозрительный DNS-туннель (длинная метка / высокая энтропия)"
            };

            Level1Assessment l1 = rules.EvaluateDnsQuery(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal("DNS_TUNNEL_C2_INDICATOR", l1.RuleId);
            Assert.True(risk.HasSuspiciousDns);
            Assert.True(risk.TotalScore >= 55);
        }

        [Fact]
        public void RedTeam_PpidSpoofing_TriggersCriticalImmediate()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessCreate",
                Pid = 6040,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "implant.exe",
                ImagePath = @"C:\Users\u\Downloads\implant.exe",
                Trust = new FileTrustInfo("CAFE", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Downloads\implant.exe", "implant.exe", "implant"),
                ParentName = "explorer.exe",
                ParentImagePath = @"C:\Windows\explorer.exe",
                ParentTrust = new FileTrustInfo("1111", SignedMs, FileMissingOnDisk: false),
                IsPpidSpoofed = true,
                TrueCreatorPid = 7777
            };

            Level1Assessment l1 = rules.EvaluateProcessCreate(ctx, tracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("CRITICAL", l1.Verdict);
        }

        [Theory]
        [InlineData(false, false, "HONEYPOT_CANARY_READ", 75)]
        [InlineData(true, true, "HONEYPOT_CANARY_TAMPER", 100)]
        public void RedTeam_HoneypotCanaryAccess_DetectsReadAndTamper(
            bool isTamper,
            bool expectCritical,
            string expectedRule,
            int minRisk)
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "CanaryAccess",
                Pid = 6050,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "stealer.exe",
                ImagePath = @"C:\Users\u\Downloads\stealer.exe",
                Trust = new FileTrustInfo("BEEF", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Downloads\stealer.exe", "stealer.exe", "stealer"),
                TargetArtifact = @"C:\Users\u\AppData\Local\CaesarCanary\passwords.txt",
                IsCanaryTamper = isTamper
            };

            Level1Assessment l1 = rules.EvaluateCanaryAccess(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal(expectCritical ? Level1Route.CriticalImmediate : Level1Route.GreyZone, l1.Route);
            Assert.Equal(expectedRule, l1.RuleId);
            Assert.True(risk.HasCanaryHit);
            Assert.True(risk.TotalScore >= minRisk);
        }

        [Fact]
        public void RedTeam_ByovdUnsignedDriverLoad_TriggersCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "DriverLoad",
                TargetArtifact = @"C:\Users\Public\vuln_driver.sys",
                ArtifactDetails = "Signed=false, Status=Unsigned"
            };

            Level1Assessment l1 = rules.EvaluateDriverLoad(ctx, tracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("DRV_UNTRUSTED_OR_UNSIGNED_LOAD", l1.RuleId);
        }

        [Fact]
        public void RedTeam_WmiPersistenceSubscription_TriggersCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "WmiEvent",
                User = @"HOST\Admin",
                TargetArtifact = "CommandLineEventConsumer:EvilPersist",
                ArtifactDetails = "WmiEventConsumerToFilter"
            };

            Level1Assessment l1 = rules.EvaluateWmiPersistence(ctx, tracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("WMI_PERSISTENCE_SUBSCRIPTION", l1.RuleId);
        }

        [Theory]
        [InlineData("SysmonState", "SYSMON_SERVICE_STATE_CHANGED")]
        [InlineData("SysmonConfig", "SYSMON_CONFIG_TAMPERED")]
        public void RedTeam_SysmonAndEtwTamper_TriggersCriticalSelfDefense(string eventType, string expectedRule)
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var ctx = new TelemetryEvaluationContext
            {
                EventType = eventType,
                TargetArtifact = "DotNetEtwSessionStopped",
                ArtifactDetails = "Tamper detected"
            };

            Level1Assessment l1 = rules.EvaluateSysmonTamper(ctx);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal(expectedRule, l1.RuleId);
            Assert.True(l1.IsSelfDefense);
        }
    }
}
