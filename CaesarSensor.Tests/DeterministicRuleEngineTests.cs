using System;
using CaesarSensor.Ai;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Trust;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class DeterministicRuleEngineTests
    {
        private static readonly SignatureInfo SignedThirdParty = new("ThirdParty", "CN=Gerardo Grignoli", "THUMB", false, SignatureRevocationStatus.Valid);
        private static readonly SignatureInfo SignedMicrosoft = new("Microsoft", "CN=Microsoft Windows", "THUMB", true, SignatureRevocationStatus.Valid);

        [Fact]
        public void EvaluateProcessTampering_UnsignedStaging_TriggersCriticalImmediate()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                Pid = 4100,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "hollow.exe",
                ImagePath = @"C:\Users\u\Downloads\hollow.exe",
                Trust = new FileTrustInfo("1122", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                TargetArtifact = "Image is replaced"
            };

            Level1Assessment l1 = rules.EvaluateProcessTampering(ctx, riskTracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("CRITICAL", l1.Verdict);
            Assert.Equal("MEM_PROCESS_TAMPERING", l1.RuleId);
            Assert.Equal(100, risk.TotalScore);
        }

        [Fact]
        public void EvaluateProcessTampering_SignedProgramFilesWithoutExternalWrite_RoutesToGreyZone()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                Pid = 4104,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "signedtool.exe",
                ImagePath = @"C:\Program Files\SignedTool\signedtool.exe",
                Trust = new FileTrustInfo("3344", SignedThirdParty, FileMissingOnDisk: false),
                TargetArtifact = "Image is replaced",
                HasExternalMemoryWriteToSelf = false
            };

            Level1Assessment l1 = rules.EvaluateProcessTampering(ctx, riskTracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.GreyZone, l1.Route);
            Assert.Equal("SUSPICIOUS", l1.Verdict);
            Assert.Equal("MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", l1.RuleId);
            Assert.Equal(35, risk.TotalScore);
            Assert.False(risk.HasSevereBehavioralAnomaly);
        }

        [Fact]
        public void EvaluateProcessTampering_SignedProgramFilesWithExternalWrite_TriggersCriticalImmediate()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                Pid = 4108,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "signedtool.exe",
                ImagePath = @"C:\Program Files\SignedTool\signedtool.exe",
                Trust = new FileTrustInfo("3344", SignedThirdParty, FileMissingOnDisk: false),
                TargetArtifact = "Image is replaced",
                HasExternalMemoryWriteToSelf = true
            };

            Level1Assessment l1 = rules.EvaluateProcessTampering(ctx, riskTracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("CRITICAL", l1.Verdict);
            Assert.Equal("MEM_PROCESS_TAMPERING", l1.RuleId);
            Assert.Equal(100, risk.TotalScore);
        }

        [Fact]
        public void EvaluateRegistry_FuseLockerSelfReferencingStagingRun_EscalatesOverKillThreshold()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            DateTime start = DateTime.UtcNow;
            var staticFeats = BinaryStaticFeatures.Empty with
            {
                IsPe = true,
                SuspiciousImports = PeSuspiciousImportFlags.UiLockOrHook | PeSuspiciousImportFlags.ProcessControl
            };
            var trust = new FileTrustInfo("FACE", SignatureInfo.Unsigned, FileMissingOnDisk: false, StaticFeatures: staticFeats);

            // Шаг 1: запуск из Downloads с UiLockOrHook импортами (+25 + +20 = 45)
            var createCtx = new TelemetryEvaluationContext
            {
                EventType = "ProcessCreate",
                Pid = 8224,
                StartTimeUtc = start,
                ProcessName = "fuselocker.exe",
                ImagePath = @"C:\Users\u\Downloads\FuseLocker.exe",
                Trust = trust,
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Downloads\FuseLocker.exe", "FuseLocker.exe", "FuseLocker"),
                ParentName = "explorer.exe",
                ParentImagePath = @"C:\Windows\explorer.exe",
                ParentTrust = new FileTrustInfo("ABCD", SignedMicrosoft, FileMissingOnDisk: false)
            };
            rules.EvaluateProcessCreate(createCtx, riskTracker, out RiskSnapshot createRisk);
            Assert.True(createRisk.TotalScore >= 40);

            // Шаг 2: самозакрепление в Run (+75 -> >= 100 CRITICAL)
            var regCtx = new TelemetryEvaluationContext
            {
                EventType = "Registry",
                Pid = 8224,
                StartTimeUtc = start,
                ProcessName = "fuselocker.exe",
                ImagePath = @"C:\Users\u\Downloads\FuseLocker.exe",
                Trust = trust,
                Identity = createCtx.Identity,
                TargetArtifact = @"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\FuseLocker.exe",
                SanitizedCommandLine = @"C:\Users\u\Downloads\FuseLocker.exe"
            };
            Level1Assessment regL1 = rules.EvaluateRegistry(regCtx, riskTracker, out RiskSnapshot regRisk);

            Assert.Equal(Level1Route.CriticalImmediate, regL1.Route);
            Assert.Equal("CRITICAL", regL1.Verdict);
            Assert.True(regRisk.TotalScore >= ProcessRiskTracker.KillThreshold);
            Assert.True(regRisk.IsSelfReferencingPersistence);
        }

        [Fact]
        public void EvaluateMemory_UnsignedDestructiveAccessToExplorer_TriggersShellTamperCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                MemoryEventId = 10,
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
                EffectiveAccessMask = NativeProcessApi.PROCESS_TERMINATE
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, riskTracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("CRITICAL", l1.Verdict);
            Assert.Equal("MEM_SHELL_OR_SESSION_TAMPER", l1.RuleId);
        }

        [Fact]
        public void EvaluateFileDelete_SameTempArchiveJustCreated_DoesNotDoubleStackRisk()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            DateTime start = DateTime.UtcNow;
            var trust = new FileTrustInfo("1234", SignedThirdParty, FileMissingOnDisk: false);
            string tempZip = @"C:\Users\u\AppData\Local\Temp\_MEI1234\base_library.zip";

            var createCtx = new TelemetryEvaluationContext
            {
                EventType = "FileCreate",
                Pid = 7100,
                StartTimeUtc = start,
                ProcessName = "updater.exe",
                ImagePath = @"C:\Program Files (x86)\Vendor\updater.exe",
                Trust = trust,
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Program Files (x86)\Vendor\updater.exe", "updater.exe", "updater"),
                TargetArtifact = tempZip,
                IsArchiveStagingCreate = true
            };
            rules.EvaluateFileCreate(createCtx, riskTracker, out RiskSnapshot afterCreate);
            Assert.Equal(0, afterCreate.TotalScore);

            var deleteCtx = new TelemetryEvaluationContext
            {
                EventType = "FileDelete",
                Pid = 7100,
                StartTimeUtc = start,
                ProcessName = "updater.exe",
                ImagePath = @"C:\Program Files (x86)\Vendor\updater.exe",
                Trust = trust,
                Identity = createCtx.Identity,
                TargetArtifact = tempZip
            };
            Level1Assessment delL1 = rules.EvaluateFileDelete(deleteCtx, riskTracker, out RiskSnapshot afterDelete);

            Assert.Equal(Level1Route.AllowFast, delL1.Route);
            Assert.Equal("FILE_TEMP_SELF_CLEANUP_IGNORED", delL1.RuleId);
            Assert.Equal(0, afterDelete.TotalScore);

            // Проверяем также для неподписанного процесса в %TEMP%: +30 на архив, 0 на самоочистку того же файла
            var unsignedTrust = new FileTrustInfo("5678", SignatureInfo.Unsigned, FileMissingOnDisk: false);
            string unsignedZip = @"C:\Users\u\AppData\Local\Temp\work_bundle.zip";
            var uCreateCtx = createCtx with
            {
                Pid = 7101,
                ProcessName = "archiver.exe",
                ImagePath = @"C:\Users\u\Tools\archiver.exe",
                Trust = unsignedTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Users\u\Tools\archiver.exe", "archiver.exe", "archiver"),
                TargetArtifact = unsignedZip
            };
            rules.EvaluateFileCreate(uCreateCtx, riskTracker, out RiskSnapshot uAfterCreate);
            Assert.Equal(30, uAfterCreate.TotalScore);

            Level1Assessment uDelL1 = rules.EvaluateFileDelete(uCreateCtx with { EventType = "FileDelete" }, riskTracker, out RiskSnapshot uAfterDelete);
            Assert.Equal(Level1Route.AllowFast, uDelL1.Route);
            Assert.Equal("FILE_TEMP_SELF_CLEANUP_IGNORED", uDelL1.RuleId);
            Assert.Equal(30, uAfterDelete.TotalScore);
        }

        [Fact]
        public void EvaluateRawAccessRead_SignedMicrosoftSystemApps_ReturnsAllowFast()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "RawAccessRead",
                Pid = 4820,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "searchhost.exe",
                ImagePath = @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
                Trust = new FileTrustInfo("AAAA", SignedMicrosoft, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe", "SearchHost.exe", "SearchHost"),
                TargetArtifact = @"\Device\HarddiskVolume2"
            };

            Level1Assessment l1 = rules.EvaluateRawAccessRead(ctx, riskTracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.AllowFast, l1.Route);
            Assert.Equal("DISK_RAW_ACCESS_TRUSTED_MICROSOFT", l1.RuleId);
            Assert.Equal(0, risk.TotalScore);
        }

        [Fact]
        public void EvaluateSysmonTamper_WatchdogServiceRecovery_UsesDedicatedEdrRule()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "WatchdogServiceRecovery",
                ProcessName = "caesarsensor.exe",
                TargetArtifact = "WatchdogServiceRecovery",
                ArtifactDetails = "Recovered in 500 ms"
            };

            Level1Assessment l1 = rules.EvaluateSysmonTamper(ctx);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("EDR_WATCHDOG_SERVICE_RECOVERY", l1.RuleId);
        }

        [Fact]
        public void RecordDnsQuery_SingleCloudRunDomainIgnored_MultiSubdomainTunnelDetected()
        {
            var riskTracker = new ProcessRiskTracker();
            string img = @"C:\Users\u\AppData\Local\Programs\App\app.exe";

            bool single = riskTracker.RecordDnsQuery(
                5584, img,
                "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
                "", out _);
            Assert.False(single);

            bool tunnel = false;
            for (int i = 0; i < 4; i++)
            {
                string sub = $"a9f3c7e1b2d40861f5e9c3a7d1b4e8f2c6a0d9b{i}x9k7m2q.us-central1.run.app";
                tunnel = riskTracker.RecordDnsQuery(5584, img, sub, "", out _);
            }
            Assert.True(tunnel);
        }

        [Fact]
        public void TruncateAtReadableBoundary_CutsAtSentenceWithoutMidWordChop()
        {
            string longText = new string('а', 260) + " завершено корректно. " + new string('б', 300);
            string cut = CaesarBrain.TruncateAtReadableBoundary(longText, 480);

            Assert.True(cut.Length <= 480);
            Assert.EndsWith("завершено корректно.", cut);
        }

        [Fact]
        public void EvaluateNetwork_SignedThirdPartyOnTunFakeIp_DoesNotCascadeToCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            DateTime start = DateTime.UtcNow;
            var trust = new FileTrustInfo("BEEF", SignedThirdParty, FileMissingOnDisk: false);
            string img = @"C:\Users\u\AppData\Local\Game\GameClient.exe";

            // Шаг 1: RawAccessRead вне Program Files для чистого подписанного ThirdParty (+15 контекст метаданных тома)
            var rawCtx = new TelemetryEvaluationContext
            {
                EventType = "RawAccessRead",
                Pid = 17904,
                StartTimeUtc = start,
                ProcessName = "gameclient.exe",
                ImagePath = img,
                Trust = trust,
                Identity = DetectionCatalog.CreateBinaryIdentity(img, "GameClient.exe", "GameClient"),
                TargetArtifact = @"\Device\HarddiskVolume2"
            };
            rules.EvaluateRawAccessRead(rawCtx, riskTracker, out RiskSnapshot afterRaw);
            Assert.Equal(15, afterRaw.TotalScore);

            // Шаг 2: TUN Fake-IP (198.18.0.71:443) не должен добавлять +30 NET_EXTERNAL_UNTRUSTED
            var netCtx = new TelemetryEvaluationContext
            {
                EventType = "Network",
                Pid = 17904,
                StartTimeUtc = start,
                ProcessName = "gameclient.exe",
                ImagePath = img,
                Trust = trust,
                Identity = rawCtx.Identity,
                DestinationIp = "198.18.0.71",
                DestinationPort = "443",
                IsPublicExternalIp = true
            };
            Level1Assessment netL1 = rules.EvaluateNetwork(netCtx, riskTracker, out RiskSnapshot afterNet);
            Assert.NotEqual(Level1Route.CriticalImmediate, netL1.Route);
            Assert.Equal(15, afterNet.TotalScore);

            // Шаг 3: Самозапись подписанного приложения в свой HKCU\...\Run (+15 вместо +45)
            var regCtx = new TelemetryEvaluationContext
            {
                EventType = "Registry",
                Pid = 17904,
                StartTimeUtc = start,
                ProcessName = "gameclient.exe",
                ImagePath = img,
                Trust = trust,
                Identity = rawCtx.Identity,
                TargetArtifact = @"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\GameClient",
                SanitizedCommandLine = img
            };
            Level1Assessment regL1 = rules.EvaluateRegistry(regCtx, riskTracker, out RiskSnapshot afterReg);
            Assert.Equal(Level1Route.GreyZone, regL1.Route);
            Assert.Equal(30, afterReg.TotalScore);
        }

        [Fact]
        public void TryConsumeCriticalEscalationBypass_SuppressesRepeatedStormWithSameChain()
        {
            var tracker = new ProcessRiskTracker();
            DateTime start = DateTime.UtcNow;
            tracker.RecordBehavior(5555, start, 0, null, @"C:\Users\u\Downloads\evil.exe", "DEAD", "Unsigned", "NET_EXTERNAL_UNTRUSTED", 100, "test");

            Assert.True(tracker.TryConsumeCriticalEscalationBypass(5555, start, currentCategoryCount: 1));
            Assert.False(tracker.TryConsumeCriticalEscalationBypass(5555, start, currentCategoryCount: 1));
            Assert.True(tracker.TryConsumeCriticalEscalationBypass(5555, start, currentCategoryCount: 2));
        }

        [Fact]
        public void ConsensusPolicy_SignedTrustedServiceWithWinlogonAccessAndLowScore_DoesNotFreeze()
        {
            var policy = new ConsensusPolicyEngine(enforceMode: true);
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                Pid = 4480,
                CanActOnPid = true,
                ProcessName = "oemservice.exe",
                ImagePath = @"C:\Program Files (x86)\Vendor\OemService.exe",
                Trust = new FileTrustInfo("1111", SignedThirdParty, FileMissingOnDisk: false)
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "MEM_THIRDPARTY_CRITICAL_ACCESS",
                ShouldSaveDossier = true
            };
            var l2 = new Level2Assessment(Executed: true, IsShadowMode: false, MaliciousProbability: 0.92, RiskBand: "HIGH", TopFeatures: new[] { "target_shell_session" }, ModelVersion: "v3");
            var risk = new RiskSnapshot(
                TotalScore: 40,
                Chain: new System.Collections.Generic.List<string> { "[+40 MEM_SUSPICIOUS_ACCESS]" },
                CrossedThresholdNow: false,
                HasSideloadedDll: false,
                HasVulnerableParent: false,
                HasMemoryTamperOrAccess: true);

            PolicyDecision dec = policy.EvaluateInitialPolicy(ctx, l1, l2, risk);

            Assert.False(dec.ShouldSoftQuarantineWithTtl);
            Assert.Equal("ALERT_ONLY", dec.Action);
        }

        [Fact]
        public void EvaluateMemory_SignedTrustedNonInjectiveBroadHandleToSelf_DowngradedToSuspicious()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                MemoryEventId = 10,
                Pid = 5140,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "audioservice.exe",
                ImagePath = @"C:\Windows\System32\AudioService.exe",
                Trust = new FileTrustInfo("2222", SignedThirdParty, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\System32\AudioService.exe", "AudioService.exe", "AudioService"),
                TargetPid = 9999,
                TargetProcessName = "caesarsensor.exe",
                TargetImagePath = @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe",
                GrantedAccess = "0x1411",
                EffectiveAccessMask = 0x1411
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, riskTracker, out _);

            Assert.Equal(Level1Route.GreyZone, l1.Route);
            Assert.Equal("SUSPICIOUS", l1.Verdict);
            Assert.Equal("MEM_SELF_DEFENSE_BROAD_HANDLE", l1.RuleId);
        }

        [Fact]
        public void EvaluateFileCreate_SignedExplorerRecentLnk_ReturnsAllowFast()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            DateTime start = DateTime.UtcNow;
            riskTracker.RecordBehavior(4000, start, 0, null, @"C:\Windows\explorer.exe", "AAAA", "Microsoft", "SOME_PRIOR_RISK", 20, "prior");
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "FileCreate",
                Pid = 4000,
                StartTimeUtc = start,
                ProcessName = "explorer.exe",
                ImagePath = @"C:\Windows\explorer.exe",
                Trust = new FileTrustInfo("AAAA", SignedMicrosoft, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\explorer.exe", "explorer.exe", "explorer"),
                TargetArtifact = @"C:\Users\u\AppData\Roaming\Microsoft\Windows\Recent\test.lnk",
                IsExecutableStagingCreate = true
            };

            Level1Assessment l1 = rules.EvaluateFileCreate(ctx, riskTracker, out _);

            Assert.Equal(Level1Route.AllowFast, l1.Route);
            Assert.Equal("FILE_EXPLORER_RECENT_LNK_IGNORED", l1.RuleId);
        }

        [Fact]
        public void EvaluateFileDelete_SignedTaskhostwPrefetchMaintenance_ReturnsAllowFast()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "FileDelete",
                Pid = 4100,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "taskhostw.exe",
                ImagePath = @"C:\Windows\System32\taskhostw.exe",
                Trust = new FileTrustInfo("BBBB", SignedMicrosoft, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\System32\taskhostw.exe", "taskhostw.exe", "taskhostw"),
                TargetArtifact = @"C:\Windows\Prefetch\ResPriUHMStaticDb.ebd",
                IsPrefetchDelete = true
            };

            Level1Assessment l1 = rules.EvaluateFileDelete(ctx, riskTracker, out _);

            Assert.Equal(Level1Route.AllowFast, l1.Route);
            Assert.Equal("FILE_PREFETCH_MAINTENANCE_IGNORED", l1.RuleId);
        }

        [Fact]
        public void EvaluateCanaryAccess_SignedTaskhostwReadOnlyAllowed_TamperStillCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var readCtx = new TelemetryEvaluationContext
            {
                EventType = "CanaryAccess",
                Pid = 4100,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "taskhostw.exe",
                ImagePath = @"C:\Windows\System32\taskhostw.exe",
                Trust = new FileTrustInfo("BBBB", SignedMicrosoft, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\System32\taskhostw.exe", "taskhostw.exe", "taskhostw"),
                TargetArtifact = @"C:\Users\u\Documents\CaesarCanary",
                IsCanaryTamper = false
            };

            Level1Assessment readL1 = rules.EvaluateCanaryAccess(readCtx, riskTracker, out _);
            Assert.Equal(Level1Route.AllowFast, readL1.Route);
            Assert.Equal("CANARY_VERIFIED_OS_INDEXER", readL1.RuleId);

            var tamperCtx = readCtx with { IsCanaryTamper = true, CanaryAccessMask = "0x10000" };
            Level1Assessment tamperL1 = rules.EvaluateCanaryAccess(tamperCtx, riskTracker, out _);
            Assert.Equal(Level1Route.CriticalImmediate, tamperL1.Route);
            Assert.Equal("HONEYPOT_CANARY_TAMPER", tamperL1.RuleId);
        }

        [Fact]
        public void EvaluateNetwork_SignedPowerShellWithoutPriorRisk_RoutesToGreyZoneInsteadOfInstantKill()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var riskTracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Network",
                Pid = 6200,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "powershell.exe",
                ImagePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Trust = new FileTrustInfo("CCCC", SignedMicrosoft, FileMissingOnDisk: false),
                Identity = DetectionCatalog.CreateBinaryIdentity(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe", "powershell"),
                DestinationIp = "20.190.151.68",
                DestinationPort = "443",
                IsPublicExternalIp = true
            };

            Level1Assessment l1 = rules.EvaluateNetwork(ctx, riskTracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.GreyZone, l1.Route);
            Assert.Equal("NET_SCRIPT_ENGINE_SIGNED_EGRESS", l1.RuleId);
            Assert.True(risk.TotalScore >= 45);
        }

        [Fact]
        public void ConsensusPolicy_SignedTrustedOemSelfDefenseAccess_DoesNotKillInEnforce()
        {
            var policy = new ConsensusPolicyEngine(enforceMode: true);
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                Pid = 4100,
                CanActOnPid = true,
                ProcessName = "msi.centralserver.exe",
                ImagePath = @"C:\Program Files (x86)\MSI\One Dragon Center\MSI.CentralServer.exe",
                Trust = new FileTrustInfo("DDDD", SignedThirdParty, FileMissingOnDisk: false)
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "MEM_SELF_DEFENSE_ACCESS",
                ShouldSaveDossier = true
            };

            PolicyDecision dec = policy.EvaluateInitialPolicy(ctx, l1, Level2Assessment.NotExecuted);

            Assert.False(dec.ShouldKill);
            Assert.Equal("ALERT_ONLY", dec.Action);
        }

        [Fact]
        public void EvaluateSysmonTamper_DistinctTamperTypes_ProduceDedicatedRules()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);

            Assert.Equal("EDR_WATCHDOG_SYSMON_STOPPED", rules.EvaluateSysmonTamper(new TelemetryEvaluationContext
            {
                EventType = "WatchdogSysmonStopped",
                TargetArtifact = "WatchdogSysmonStopped"
            }).RuleId);

            Assert.Equal("EDR_ETW_SESSION_TAMPERED", rules.EvaluateSysmonTamper(new TelemetryEvaluationContext
            {
                EventType = "DotNetEtwSessionStopped",
                TargetArtifact = "DotNetEtwSessionStopped"
            }).RuleId);

            Assert.Equal("LOG_AUDIT_OR_SACL_TAMPERED", rules.EvaluateSysmonTamper(new TelemetryEvaluationContext
            {
                EventType = "AuditOrLogTamper",
                TargetArtifact = "SecurityLogCleared_1102"
            }).RuleId);
        }

        [Fact]
        public void IsSelfDefenseMemoryTarget_ProtectsLiveSensorNotCtlOrTui()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);

            Assert.True(rules.IsSelfDefenseMemoryTarget(9999, @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe", "caesarsensor.exe"));
            Assert.False(rules.IsSelfDefenseMemoryTarget(12345, @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe", "caesarsensor.exe"));
            Assert.False(rules.IsSelfDefenseMemoryTarget(21368, @"C:\ProgramData\CaesarEDR\bin\Tui\CaesarTui.exe", "caesartui.exe"));
        }
    }
}
