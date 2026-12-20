using System;
using CaesarSensor.Ai;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class ArchitecturalHardeningTests
    {
        private static readonly SignatureInfo SignedThirdParty = new("ThirdParty", "CN=Vendor Corp", "THUMB", false, SignatureRevocationStatus.Valid);

        [Fact]
        public void CallTraceAnalyzer_ClassifiesManagedDotNetVsDirectShellcode()
        {
            string dotNetSweep = @"C:\Windows\SYSTEM32\ntdll.dll+9e044|C:\Windows\System32\KERNELBASE.dll+21f5e|C:\Windows\assembly\NativeImages_v4.0.30319_64\System\System.ni.dll+41a02|UNKNOWN(00007FF812345678)";
            string directShellcode = @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|UNKNOWN(000001A4B2001040)";
            string directSyscall = @"UNKNOWN(000001A4B2001040)|C:\Windows\SYSTEM32\ntdll.dll+9d204";

            Assert.Equal(CallTraceKind.ManagedOrDeepJitBackedApi, CallTraceAnalyzer.Classify(dotNetSweep));
            Assert.False(CallTraceAnalyzer.HasDirectUnbackedCaller(dotNetSweep));

            Assert.Equal(CallTraceKind.DirectUnbackedCallerOrSyscall, CallTraceAnalyzer.Classify(directShellcode));
            Assert.True(CallTraceAnalyzer.HasDirectUnbackedCaller(directShellcode));

            Assert.Equal(CallTraceKind.DirectUnbackedCallerOrSyscall, CallTraceAnalyzer.Classify(directSyscall));
            Assert.True(CallTraceAnalyzer.HasDirectUnbackedCaller(directSyscall));

            // Red-Team 1.1: CLR-hosted shellcode, фейковая папка coreclr.dll_cache и обёртка dbghelp.dll
            string clrHostedShellcode = @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|UNKNOWN(000001A4B2001040)|C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll+5510";
            string fakeCoreClrFolder = @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|UNKNOWN(000001A4B2001040)|C:\Users\Public\coreclr.dll_cache\implant.exe+44";
            string dbghelpWrapperShellcode = @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|C:\Windows\System32\dbghelp.dll+881|UNKNOWN(000001A4B2001040)";

            Assert.True(CallTraceAnalyzer.HasDirectUnbackedCaller(clrHostedShellcode));
            Assert.True(CallTraceAnalyzer.HasDirectUnbackedCaller(fakeCoreClrFolder));
            Assert.True(CallTraceAnalyzer.HasDirectUnbackedCaller(dbghelpWrapperShellcode));
            Assert.False(CallTraceAnalyzer.HasOsBrokerLaunchFrame(@"C:\Users\Public\shell32.dll_fake\evil.exe+10"));
            Assert.True(CallTraceAnalyzer.HasOsBrokerLaunchFrame(@"C:\Windows\System32\shell32.dll+10"));
        }

        [Fact]
        public void EvaluateMemory_BroadSweepWithDotNetCallTrace_RoutesToGreyZoneNotCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;
            var trust = new FileTrustInfo("AABB", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: true, FileCreationTimeUtc: now.AddDays(-30));

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                EventTimestampUtc = now,
                Pid = 7100,
                StartTimeUtc = now.AddMinutes(-5),
                ProcessName = "oem_optimizer.exe",
                ImagePath = @"C:\ProgramData\VendorOem\Suite\oem_optimizer.exe",
                Trust = trust,
                MemoryEventId = 10,
                TargetPid = 4400,
                TargetProcessName = "runtimebroker.exe",
                TargetImagePath = @"C:\Windows\System32\RuntimeBroker.exe",
                GrantedAccess = "0x1F3FFF",
                EffectiveAccessMask = 0x1F3FFFu,
                IsBroadMemorySweep = true,
                CallTrace = @"C:\Windows\SYSTEM32\ntdll.dll+9e044|C:\Windows\System32\KERNELBASE.dll+21f5e|C:\Windows\assembly\NativeImages_v4.0.30319_64\System\System.ni.dll+41a02|UNKNOWN(00007FF812345678)"
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.GreyZone, l1.Route);
            Assert.Equal("MEM_BROAD_PROCESS_SWEEP", l1.RuleId);
            Assert.True(risk.TotalScore < 70);
        }

        [Fact]
        public void EvaluateMemory_UnsignedUserStagingDirectShellcode_TriggersCriticalImmediate()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                EventTimestampUtc = now,
                Pid = 7110,
                StartTimeUtc = now,
                ProcessName = "loader.exe",
                ImagePath = @"C:\Users\User\Downloads\loader.exe",
                Trust = new FileTrustInfo("CCDD", SignatureInfo.Unsigned, FileMissingOnDisk: false),
                MemoryEventId = 10,
                TargetPid = 4400,
                TargetProcessName = "notepad.exe",
                TargetImagePath = @"C:\Windows\System32\notepad.exe",
                GrantedAccess = "0x0028",
                EffectiveAccessMask = NativeProcessApi.ACCESS_VM_OPERATION | NativeProcessApi.ACCESS_VM_WRITE,
                CallTrace = @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|UNKNOWN(000001A4B2001040)"
            };

            Level1Assessment l1 = rules.EvaluateMemory(ctx, tracker, out _);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("MEM_UNBACKED_CALLTRACE_ACCESS", l1.RuleId);
        }

        [Fact]
        public void EvaluateMemory_SelfDefenseSignedProgramFiles_BroadHandleIsGreyZone_RemoteThreadIsCritical()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;
            var trust = new FileTrustInfo("EEFF", SignedThirdParty, FileMissingOnDisk: false);

            var handleCtx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                EventTimestampUtc = now,
                Pid = 5100,
                StartTimeUtc = now,
                ProcessName = "oem_central.exe",
                ImagePath = @"C:\Program Files\Vendor\oem_central.exe",
                Trust = trust,
                MemoryEventId = 10,
                TargetPid = 9999,
                TargetProcessName = "caesarsensor.exe",
                TargetImagePath = @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe",
                GrantedAccess = "0x1F3FFF",
                EffectiveAccessMask = 0x1F3FFFu,
                CallTrace = @"C:\Windows\SYSTEM32\ntdll.dll+9e044|C:\Windows\System32\KERNELBASE.dll+2c11a"
            };

            Level1Assessment l1Handle = rules.EvaluateMemory(handleCtx, tracker, out RiskSnapshot handleRisk);
            Assert.Equal(Level1Route.GreyZone, l1Handle.Route);
            Assert.Equal("MEM_SELF_DEFENSE_TRUSTED_BROAD_HANDLE", l1Handle.RuleId);
            Assert.Equal(20, handleRisk.TotalScore);

            var crtCtx = handleCtx with { MemoryEventId = 8 };
            Level1Assessment l1Crt = rules.EvaluateMemory(crtCtx, tracker, out _);
            Assert.Equal(Level1Route.CriticalImmediate, l1Crt.Route);
            Assert.Equal("MEM_SELF_DEFENSE_REMOTE_THREAD", l1Crt.RuleId);
        }

        [Fact]
        public void EvaluateProcessTampering_SignedProgramFilesViaVerifiedJunction_AllowFastWithoutExternalWrite()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                Pid = 4120,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "elev_cli.exe",
                ImagePath = @"C:\Program Files\ElevCli\2.6.1\elev_cli.exe",
                Trust = new FileTrustInfo("1234", SignedThirdParty, FileMissingOnDisk: false),
                TargetArtifact = "Image is replaced",
                LaunchedViaTrustedJunction = true,
                HasExternalMemoryWriteToSelf = false
            };

            Level1Assessment l1 = rules.EvaluateProcessTampering(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.AllowFast, l1.Route);
            Assert.Equal("MEM_TAMPERING_VERIFIED_SIGNED_REMAP_ALLOWED", l1.RuleId);
            Assert.Equal(0, risk.TotalScore);
        }

        [Fact]
        public void AdminProtectedProgramData_SelfRunAndCoInstalledDll_AreNotCritical_WhilePlantedDllAndUserDropAreCaught()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            DateTime now = DateTime.UtcNow;
            string adminExe = @"C:\ProgramData\VendorOem\App\helper.exe";
            var adminTrust = new FileTrustInfo("A1", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: true, FileCreationTimeUtc: now.AddDays(-20));
            var coInstalledDllTrust = new FileTrustInfo("A2", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: true, FileCreationTimeUtc: now.AddDays(-20));
            var plantedDllTrust = new FileTrustInfo("A3", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: false, FileCreationTimeUtc: now);

            // 1. AdminProtected self-Run -> GreyZone (+15), NOT CriticalImmediate (+100)
            var tracker1 = new ProcessRiskTracker();
            var regCtx = new TelemetryEvaluationContext
            {
                EventType = "Registry",
                EventTimestampUtc = now,
                Pid = 6001,
                StartTimeUtc = now,
                ProcessName = "helper.exe",
                ImagePath = adminExe,
                Trust = adminTrust,
                RegistryEventId = 13,
                TargetArtifact = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VendorHelper",
                ArtifactDetails = $"\"{adminExe}\" --tray",
                SanitizedCommandLine = adminExe
            };
            Level1Assessment l1Reg = rules.EvaluateRegistry(regCtx, tracker1, out RiskSnapshot regRisk);
            Assert.Equal(Level1Route.GreyZone, l1Reg.Route);
            Assert.Equal("REG_PERSISTENCE_MODIFICATION", l1Reg.RuleId);
            Assert.Equal(15, regRisk.TotalScore);

            // 2. Co-installed admin DLL in same ProgramData package root -> AllowFast
            var coDllCtx = new TelemetryEvaluationContext
            {
                EventType = "ImageLoad",
                EventTimestampUtc = now,
                Pid = 6001,
                StartTimeUtc = now,
                ProcessName = "helper.exe",
                ImagePath = adminExe,
                Trust = adminTrust,
                TargetArtifact = @"C:\ProgramData\VendorOem\App\lib\ui.dll",
                TargetArtifactTrust = coInstalledDllTrust
            };
            Level1Assessment l1CoDll = rules.EvaluateImageLoad(coDllCtx, tracker1, out _);
            Assert.Equal(Level1Route.AllowFast, l1CoDll.Route);
            Assert.Equal("IMG_ADMIN_PROGRAMDATA_PACKAGE_MODULE", l1CoDll.RuleId);

            // 3. Planted user-writable DLL in same folder -> STILL caught as sideloading!
            var plantedDllCtx = coDllCtx with { TargetArtifactTrust = plantedDllTrust };
            Level1Assessment l1Planted = rules.EvaluateImageLoad(plantedDllCtx, tracker1, out _);
            Assert.Equal(Level1Route.GreyZone, l1Planted.Route);
            Assert.Equal("IMG_UNSIGNED_STAGING_SIDELOAD", l1Planted.RuleId);

            // 4. User-writable ProgramData drop launching (+25) + writing self-Run (+75) -> STILL CriticalImmediate (100)!
            var tracker2 = new ProcessRiskTracker();
            var dropTrust = new FileTrustInfo("B1", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: false, FileCreationTimeUtc: now);
            var dropProcCtx = new TelemetryEvaluationContext
            {
                EventType = "ProcessCreate",
                EventTimestampUtc = now,
                Pid = 6002,
                StartTimeUtc = now,
                ProcessName = "helper.exe",
                ImagePath = adminExe,
                Trust = dropTrust,
                Identity = DetectionCatalog.CreateBinaryIdentity(adminExe, "helper.exe", "helper")
            };
            rules.EvaluateProcessCreate(dropProcCtx, tracker2, out _);
            var dropRegCtx = regCtx with { Pid = 6002, Trust = dropTrust };
            Level1Assessment l1DropReg = rules.EvaluateRegistry(dropRegCtx, tracker2, out RiskSnapshot dropRisk);
            Assert.Equal(Level1Route.CriticalImmediate, l1DropReg.Route);
            Assert.True(dropRisk.TotalScore >= 100);
        }

        [Fact]
        public void OwnedTempSubdir_SignedSelfExtractionIsAllowed_PrePlantedDllIsCaught()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;
            string exePath = @"C:\Program Files (x86)\VendorSuite\bin\updater.exe";
            var signedTrust = new FileTrustInfo("S1", SignedThirdParty, FileMissingOnDisk: false);

            // 1. Archive drop registers owned %TEMP%\_MEI176202\
            var zipCtx = new TelemetryEvaluationContext
            {
                EventType = "FileCreate",
                EventTimestampUtc = now,
                Pid = 8100,
                StartTimeUtc = now.AddSeconds(-2),
                ProcessName = "updater.exe",
                ImagePath = exePath,
                Trust = signedTrust,
                TargetArtifact = @"C:\Users\User\AppData\Local\Temp\_MEI176202\base_library.zip",
                IsArchiveStagingCreate = true
            };
            Level1Assessment l1Zip = rules.EvaluateFileCreate(zipCtx, tracker, out _);
            Assert.Equal(Level1Route.AllowFast, l1Zip.Route);
            Assert.Equal("FILE_SIGNED_TRUSTED_TEMP_EXTRACTION", l1Zip.RuleId);

            // 1b. Реальная распаковка hidapi.dll этим же подписанным бинарником (FileCreate -> регистрирует файл)
            var dllDropCtx = zipCtx with
            {
                TargetArtifact = @"C:\Users\User\AppData\Local\Temp\_MEI176202\hidapi.dll",
                IsArchiveStagingCreate = false,
                IsExecutableStagingCreate = true
            };
            Level1Assessment l1DllDrop = rules.EvaluateFileCreate(dllDropCtx, tracker, out _);
            Assert.Equal(Level1Route.AllowFast, l1DllDrop.Route);
            Assert.Equal("FILE_SIGNED_TRUSTED_TEMP_EXTRACTION", l1DllDrop.RuleId);

            // 2. Worker PID (same binary SHA-256!) loads freshly extracted DLL from owned subdir -> AllowFast
            var freshDllTrust = new FileTrustInfo("D1", SignatureInfo.Unsigned, FileMissingOnDisk: false, FileCreationTimeUtc: now);
            var dllLoadCtx = new TelemetryEvaluationContext
            {
                EventType = "ImageLoad",
                EventTimestampUtc = now,
                Pid = 8105,
                StartTimeUtc = now.AddSeconds(-1),
                ProcessName = "updater.exe",
                ImagePath = exePath,
                Trust = signedTrust,
                TargetArtifact = @"C:\Users\User\AppData\Local\Temp\_MEI176202\hidapi.dll",
                TargetArtifactTrust = freshDllTrust
            };
            Level1Assessment l1FreshDll = rules.EvaluateImageLoad(dllLoadCtx, tracker, out _);
            Assert.Equal(Level1Route.AllowFast, l1FreshDll.Route);
            Assert.Equal("IMG_SIGNED_SELF_EXTRACTED_TEMP_MODULE", l1FreshDll.RuleId);

            // 3. Cleanup of .pyd in owned temp subdir -> AllowFast
            var delPydCtx = new TelemetryEvaluationContext
            {
                EventType = "FileDelete",
                EventTimestampUtc = now.AddSeconds(1),
                Pid = 8100,
                StartTimeUtc = now.AddSeconds(-2),
                ProcessName = "updater.exe",
                ImagePath = exePath,
                Trust = signedTrust,
                TargetArtifact = @"C:\Users\User\AppData\Local\Temp\_MEI176202\select.pyd"
            };
            Level1Assessment l1Del = rules.EvaluateFileDelete(delPydCtx, tracker, out RiskSnapshot delRisk);
            Assert.Equal(Level1Route.AllowFast, l1Del.Route);
            Assert.Equal("FILE_TEMP_SELF_CLEANUP_IGNORED", l1Del.RuleId);
            Assert.Equal(0, delRisk.TotalScore);

            // 4. Подброшенная чужим процессом / pre-planted DLL в ту же подпапку (даже с поддельным CreationTimeUtc = now или default) -> STILL caught!
            var foreignDllTrust = new FileTrustInfo("D2", SignatureInfo.Unsigned, FileMissingOnDisk: false, FileCreationTimeUtc: now);
            var plantedLoadCtx = dllLoadCtx with
            {
                TargetArtifact = @"C:\Users\User\AppData\Local\Temp\_MEI176202\version.dll",
                TargetArtifactTrust = foreignDllTrust
            };
            Level1Assessment l1Planted = rules.EvaluateImageLoad(plantedLoadCtx, tracker, out _);
            Assert.Equal(Level1Route.GreyZone, l1Planted.Route);
            Assert.Equal("IMG_UNSIGNED_STAGING_SIDELOAD", l1Planted.RuleId);

            // 5. Fail-closed при FileCreationTimeUtc == default (не должен пропускаться даже для созданного файла)
            var defaultTimeTrust = new FileTrustInfo("D3", SignatureInfo.Unsigned, FileMissingOnDisk: false, FileCreationTimeUtc: default);
            Level1Assessment l1DefaultTime = rules.EvaluateImageLoad(dllLoadCtx with { TargetArtifactTrust = defaultTimeTrust }, tracker, out _);
            Assert.Equal(Level1Route.GreyZone, l1DefaultTime.Route);
            Assert.Equal("IMG_UNSIGNED_STAGING_SIDELOAD", l1DefaultTime.RuleId);
        }

        [Fact]
        public void EvaluateRawAccessRead_SignedTrustedAppAllowed_UnsignedFlagged()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;

            var signedCtx = new TelemetryEvaluationContext
            {
                EventType = "RawAccessRead",
                EventTimestampUtc = now,
                Pid = 9100,
                StartTimeUtc = now,
                ProcessName = "browser.exe",
                ImagePath = @"C:\Program Files\Browser\browser.exe",
                Trust = new FileTrustInfo("R1", SignedThirdParty, FileMissingOnDisk: false),
                TargetArtifact = @"\Device\HarddiskVolume3"
            };
            Level1Assessment l1Signed = rules.EvaluateRawAccessRead(signedCtx, tracker, out RiskSnapshot signedRisk);
            Assert.Equal(Level1Route.AllowFast, l1Signed.Route);
            Assert.Equal("DISK_RAW_ACCESS_TRUSTED_SIGNED_APP", l1Signed.RuleId);
            Assert.Equal(0, signedRisk.TotalScore);

            var unsignedCtx = signedCtx with
            {
                Pid = 9101,
                ImagePath = @"C:\Users\User\Downloads\dumper.exe",
                ProcessName = "dumper.exe",
                Trust = new FileTrustInfo("R2", SignatureInfo.Unsigned, FileMissingOnDisk: false)
            };
            Level1Assessment l1Unsigned = rules.EvaluateRawAccessRead(unsignedCtx, tracker, out RiskSnapshot unsignedRisk);
            Assert.Equal(Level1Route.CriticalImmediate, l1Unsigned.Route);
            Assert.Equal("DISK_RAW_ACCESS_READ", l1Unsigned.RuleId);
            Assert.True(unsignedRisk.TotalScore >= 40);
        }

        [Fact]
        public void EvaluateNetwork_TunFakeIpDoesNotStackRawIpNoDns()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            DateTime now = DateTime.UtcNow;
            var adminTrust = new FileTrustInfo("N1", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: true, FileCreationTimeUtc: now.AddDays(-15));

            var tunCtx = new TelemetryEvaluationContext
            {
                EventType = "Network",
                EventTimestampUtc = now,
                Pid = 9200,
                StartTimeUtc = now,
                ProcessName = "oem_helper.exe",
                ImagePath = @"C:\ProgramData\VendorOem\oem_helper.exe",
                Trust = adminTrust,
                DestinationIp = "198.18.0.208",
                DestinationPort = "443",
                IsPublicExternalIp = true
            };

            Level1Assessment l1 = rules.EvaluateNetwork(tunCtx, tracker, out RiskSnapshot risk);
            Assert.Equal(Level1Route.AllowFast, l1.Route);
            Assert.Equal(0, risk.TotalScore);

            float[] vec = FeatureExtractorV3.Extract(tunCtx, risk);
            Assert.Equal(0f, vec[71]); // is_raw_ip_no_dns must be 0 for TUN Fake-IP
        }

        [Fact]
        public void CommandLineIndicators_PlainBypassFileAllowed_AttackBypassStillCaught()
        {
            Assert.False(CommandLineIndicators.HasObfuscationIndicators(
                @"powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""C:\Tools\Scripts\deploy-service.ps1"""));
            Assert.True(CommandLineIndicators.HasObfuscationIndicators(
                @"powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""C:\Users\User\AppData\Local\Temp\drop.ps1"""));
            Assert.True(CommandLineIndicators.HasObfuscationIndicators(
                @"powershell.exe -ep bypass -c ""Start-Process calc.exe"""));
            Assert.True(CommandLineIndicators.HasObfuscationIndicators(
                @"powershell.exe -w h -ep bypass -c iex(New-Object Net.WebClient)"));
        }

        [Fact]
        public void CaesarBrain_NonLoopbackOllamaUrl_FailsClosedByDefault()
        {
            Assert.False(CaesarBrain.VerifyOllamaListenerPinned(
                out string httpReason, "http://10.0.0.5:11434/api/chat"));
            Assert.Contains("Отклонён", httpReason, StringComparison.OrdinalIgnoreCase);

            Assert.False(CaesarBrain.VerifyOllamaListenerPinned(
                out string httpsReason, "https://ollama.example.com/api/chat"));
            Assert.Contains("AllowUnpinnedRemoteOllama", httpsReason, StringComparison.OrdinalIgnoreCase);

            Assert.False(CaesarBrain.VerifyOllamaListenerPinned(
                out string fileReason, "file://localhost/C:/Windows/win.ini"));
            Assert.Contains("схема", fileReason, StringComparison.OrdinalIgnoreCase);

            Assert.False(CaesarBrain.VerifyOllamaListenerPinned(
                out string noRegReason, "http://localhost:11434/api/chat"));
            Assert.Contains("fail-closed", noRegReason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void NativeProcessApi_TryGetLoopbackTcpListenerPids_DetectsIpv6LoopbackListener()
        {
            using var v6Listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.IPv6Loopback, 0);
            v6Listener.Start();
            try
            {
                int port = ((System.Net.IPEndPoint)v6Listener.LocalEndpoint).Port;
                bool foundDual = NativeProcessApi.TryGetLoopbackTcpListenerPids(port, checkIpv4: true, checkIpv6: true, out var dualPids);
                Assert.True(foundDual);
                Assert.Contains(Environment.ProcessId, dualPids);

                bool foundV4Only = NativeProcessApi.TryGetLoopbackTcpListenerPids(port, checkIpv4: true, checkIpv6: false, out _);
                Assert.False(foundV4Only);
            }
            finally
            {
                v6Listener.Stop();
            }
        }

        [Fact]
        public void FeatureExtractorV3_CrossProcessTerminateDoesNotConflateOpenProcessHandle()
        {
            var emptyRisk = new RiskSnapshot(0, new(), false, false, false);
            var openCtx = new TelemetryEvaluationContext
            {
                EventType = "Memory",
                Pid = 5000,
                ProcessName = "oem_svc.exe",
                ImagePath = @"C:\Program Files\Vendor\oem_svc.exe",
                Trust = new FileTrustInfo("F1", SignedThirdParty, FileMissingOnDisk: false),
                MemoryEventId = 10,
                GrantedAccess = "0x1FFFFF",
                EffectiveAccessMask = 0x1FFFFFu
            };

            float[] openVec = FeatureExtractorV3.Extract(openCtx, emptyRisk);
            Assert.Equal(0f, openVec[59]);

            var termCtx = openCtx with { EventType = "ProcessTerminateCorrelation" };
            float[] termVec = FeatureExtractorV3.Extract(termCtx, emptyRisk);
            Assert.Equal(1f, termVec[59]);
        }

        [Fact]
        public void EvaluateProcessTampering_MicrosoftSystemBinary_NeverAllowedFast()
        {
            var rules = new DeterministicRuleEngine(selfPid: 9999);
            var tracker = new ProcessRiskTracker();
            var msSig = new SignatureInfo("Microsoft", "CN=Microsoft Windows", "THUMB", true, SignatureRevocationStatus.Valid);
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTampering",
                Pid = 4199,
                StartTimeUtc = DateTime.UtcNow,
                ProcessName = "notepad.exe",
                ImagePath = @"C:\Windows\System32\notepad.exe",
                Trust = new FileTrustInfo("MS01", msSig, FileMissingOnDisk: false),
                TargetArtifact = "Image is replaced",
                HasVerifiedTrustedParent = true,
                HasExternalMemoryWriteToSelf = false
            };

            Level1Assessment l1 = rules.EvaluateProcessTampering(ctx, tracker, out RiskSnapshot risk);

            Assert.Equal(Level1Route.CriticalImmediate, l1.Route);
            Assert.Equal("MEM_PROCESS_TAMPERING", l1.RuleId);
            Assert.Equal(100, risk.TotalScore);
        }

        [Fact]
        public void ConsensusPolicy_AdminProtectedProgramData_RequiresSevereAnomalyForSoftQuarantine()
        {
            var policy = new Response.ConsensusPolicyEngine(enforceMode: true);
            DateTime now = DateTime.UtcNow;
            var adminTrust = new FileTrustInfo("OEM1", SignatureInfo.Unsigned, FileMissingOnDisk: false,
                IsFileAdminProtected: true, FileCreationTimeUtc: now.AddDays(-30));
            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Network",
                Pid = 6200,
                CanActOnPid = true,
                StartTimeUtc = now,
                ProcessName = "oem_helper.exe",
                ImagePath = @"C:\ProgramData\VendorOem\Suite\oem_helper.exe",
                Trust = adminTrust
            };
            var l1 = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "NET_UNSIGNED_USERSPACE",
                Reason = "test"
            };

            var benignHighScore = new RiskSnapshot(75, new(), false, HasSideloadedDll: false, HasVulnerableParent: false);
            PolicyDecision decClean = policy.EvaluateInitialPolicy(ctx, l1, Level2Assessment.NotExecuted, benignHighScore);
            Assert.False(decClean.ShouldSoftQuarantineWithTtl);

            var compromised = new RiskSnapshot(75, new(), false, HasSideloadedDll: true, HasVulnerableParent: false);
            PolicyDecision decCompromised = policy.EvaluateInitialPolicy(ctx, l1, Level2Assessment.NotExecuted, compromised);
            Assert.True(decCompromised.ShouldSoftQuarantineWithTtl);
        }

        [Fact]
        public void PathAndNetworkClassifier_RejectsSpoofedAppDataLocalProgramsInsideDownloads()
        {
            Assert.True(PathAndNetworkClassifier.IsSuspiciousStagingDirectory(
                @"C:\Users\User\Downloads\AppData\Local\Programs\evil.dll"));
            Assert.False(PathAndNetworkClassifier.IsSuspiciousStagingDirectory(
                @"C:\Users\User\AppData\Local\Programs\VendorApp\app.exe"));
        }

        [Fact]
        public void GpuContentionMonitor_StickyBusyTransition_NotLostByNonConsumingCallers()
        {
            using var mon = new GpuContentionMonitor();
            DateTime t0 = new(2026, 12, 20, 18, 0, 0, DateTimeKind.Utc);

            // 1-й высокий сэмпл — ещё не Busy (нужно 2 подряд).
            GpuContentionSnapshot s1 = mon.RecordSyntheticObservationForTest(65, 2500, 4096, t0, consumeBusyTransition: false);
            Assert.False(s1.IsExternalGpuBusy);
            Assert.False(s1.TransitionedToBusy);

            // 2-й высокий сэмпл от CaesarBrain.IsExternalGpuBusy() (consumeBusyTransition=false):
            // переводит в Busy, но НЕ съедает sticky-флаг выгрузки!
            GpuContentionSnapshot s2 = mon.RecordSyntheticObservationForTest(70, 3200, 4096, t0.AddSeconds(4), consumeBusyTransition: false);
            Assert.True(s2.IsExternalGpuBusy);
            Assert.False(s2.TransitionedToBusy);

            // Воркер EnrichmentCoordinator (consumeBusyTransition=true) гарантированно получает TransitionedToBusy=true ровно 1 раз.
            GpuContentionSnapshot s3 = mon.RecordSyntheticObservationForTest(72, 3250, 4096, t0.AddSeconds(8), consumeBusyTransition: true);
            Assert.True(s3.IsExternalGpuBusy);
            Assert.True(s3.TransitionedToBusy);

            GpuContentionSnapshot s4 = mon.RecordSyntheticObservationForTest(75, 3300, 4096, t0.AddSeconds(12), consumeBusyTransition: true);
            Assert.True(s4.IsExternalGpuBusy);
            Assert.False(s4.TransitionedToBusy);

            // Восстановление после 30с покоя (< 25% и свободной VRAM >= 1200 МБ).
            GpuContentionSnapshot c1 = mon.RecordSyntheticObservationForTest(10, 800, 4096, t0.AddSeconds(20), consumeBusyTransition: true);
            Assert.True(c1.IsExternalGpuBusy);
            GpuContentionSnapshot c2 = mon.RecordSyntheticObservationForTest(8, 750, 4096, t0.AddSeconds(51), consumeBusyTransition: true);
            Assert.False(c2.IsExternalGpuBusy);
            Assert.False(c2.TransitionedToBusy);

            // После Dispose() сброшенный экземпляр снова пригоден к работе без вечного _disposed.
            mon.Dispose();
            GpuContentionSnapshot afterDispose = mon.RecordSyntheticObservationForTest(10, 500, 4096, t0.AddSeconds(60), consumeBusyTransition: true);
            Assert.False(afterDispose.IsExternalGpuBusy);
        }

        [Fact]
        public void GpuContentionMonitor_FormatWddmLuidToken_MatchesPdhFormat()
        {
            Assert.Equal("luid_0x00000000_0x0001234A_", GpuContentionMonitor.FormatWddmLuidToken(0, 0x0001234Au));
        }
    }
}
