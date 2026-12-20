using CaesarSensor.Detection;
using CaesarSensor.Models;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class CommandLineIndicatorsTests
    {
        [Fact]
        public void NormalizeCommandLine_DeobfuscatesCmdCaretsQuotesAndBackticks()
        {
            string raw = "p^o^w^e^r^s^h^e^l^l.e^x^e -e`n`c \"SGVsbG8=\"";
            string norm = CommandLineIndicators.NormalizeCommandLineForDetection(raw);

            Assert.Contains("powershell.exe", norm, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("-enc", norm, StringComparison.OrdinalIgnoreCase);
        }

        [Theory]
        [InlineData("powershell.exe -NoP -W Hidden -Enc JABhAD0AMQA=")]
        [InlineData("powershell.exe -e JABhAD0AMQA=")]
        [InlineData("powershell.exe -w h -ep bypass -c iex(New-Object Net.WebClient)")]
        public void HasObfuscationIndicators_DetectsEncodedAndHiddenFlags(string cmd)
        {
            Assert.True(CommandLineIndicators.HasObfuscationIndicators(cmd));
        }

        [Fact]
        public void HasObfuscationIndicators_DoesNotFlagNormalCommands()
        {
            Assert.False(CommandLineIndicators.HasObfuscationIndicators("dotnet build CaesarSensor.csproj -c Release"));
            Assert.False(CommandLineIndicators.HasObfuscationIndicators("git status --short"));
        }

        [Theory]
        [InlineData("rundll32.exe", @"C:\Windows\System32\rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 640 C:\\Temp\\lsass.dmp full")]
        [InlineData("rundll32.exe", @"C:\Windows\System32\rundll32.exe", "rundll32.exe comsvcs.dll #24 640 C:\\Temp\\lsass.dmp full")]
        public void HasCredentialDumpCliIndicators_DetectsLsassDumpCommands(string name, string path, string cmd)
        {
            BinaryIdentity id = DetectionCatalog.CreateBinaryIdentity(path, name, name);
            Assert.True(CommandLineIndicators.HasCredentialDumpCliIndicators(id, cmd, out string detail));
            Assert.False(string.IsNullOrWhiteSpace(detail));
        }

        [Theory]
        [InlineData("powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -c Set-MpPreference -DisableRealtimeMonitoring $true")]
        [InlineData("auditpol.exe", @"C:\Windows\System32\auditpol.exe", "auditpol /set /subcategory:\"File System\" /success:disable /failure:disable")]
        [InlineData("taskkill.exe", @"C:\Windows\System32\taskkill.exe", "taskkill /f /im caesarsensor.exe")]
        [InlineData("taskkill.exe", @"C:\Windows\System32\taskkill.exe", "taskkill /f /pid 5555")]
        public void HasSecurityTamperIndicators_DetectsDefenseEvasionAndSelfKill(string name, string path, string cmd)
        {
            BinaryIdentity id = DetectionCatalog.CreateBinaryIdentity(path, name, name);
            Assert.True(CommandLineIndicators.HasSecurityTamperIndicators(id, cmd, out string detail, selfPid: 5555));
            Assert.False(string.IsNullOrWhiteSpace(detail));
        }

        [Theory]
        [InlineData("sc.exe", @"C:\Windows\System32\sc.exe", "sc create EvilSvc binPath= \"C:\\Users\\Public\\evil.exe\" start= auto")]
        [InlineData("schtasks.exe", @"C:\Windows\System32\schtasks.exe", "schtasks /create /tn Updater /tr C:\\Users\\Public\\payload.exe /sc onlogon")]
        [InlineData("reg.exe", @"C:\Windows\System32\reg.exe", @"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d C:\Users\Public\p.exe /f")]
        public void HasCliPersistenceIndicators_DetectsServiceTaskAndRunPersistence(string name, string path, string cmd)
        {
            BinaryIdentity id = DetectionCatalog.CreateBinaryIdentity(path, name, name);
            Assert.True(CommandLineIndicators.HasCliPersistenceIndicators(id, cmd, out string ruleId, out _));
            Assert.False(string.IsNullOrWhiteSpace(ruleId));
        }

        [Theory]
        [InlineData("vssadmin.exe", @"C:\Windows\System32\vssadmin.exe", "vssadmin delete shadows /all /quiet")]
        [InlineData("cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe /c v^s^s^a^d^m^i^n delete shadows /all /quiet")]
        [InlineData("wevtutil.exe", @"C:\Windows\System32\wevtutil.exe", "wevtutil cl Security")]
        [InlineData("diskshadow.exe", @"C:\Windows\System32\diskshadow.exe", "diskshadow /s C:\\Temp\\wipe.txt")]
        [InlineData("wmic.exe", @"C:\Windows\System32\wbem\wmic.exe", "wmic shadowcopy delete")]
        public void HasDestructiveOrEvasionIndicators_DetectsShadowCopyAndLogClearing(string name, string path, string cmd)
        {
            BinaryIdentity id = DetectionCatalog.CreateBinaryIdentity(path, name, name);
            Assert.True(CommandLineIndicators.HasDestructiveOrEvasionIndicators(id, cmd));
        }
    }
}
