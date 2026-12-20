using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using CaesarSensor.Runtime;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    internal readonly record struct BinaryIdentity(
        string DiskFileName,
        string OriginalFileName,
        string InternalName);

    /// <summary>
    /// Каталог неизменяемых политик путей, списков LOLBin/целевых процессов, идентификации PE и скомпилированных регулярных выражений детекта.
    /// </summary>
    internal static class DetectionCatalog
    {
        public static readonly string SysDir = NormalizeDirectoryPrefix(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        public static readonly string System32Dir = NormalizeDirectoryPrefix(Environment.GetFolderPath(Environment.SpecialFolder.System));
        public static readonly string SysWow64Dir = NormalizeDirectoryPrefix(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86));
        public static readonly string ProgFiles = NormalizeDirectoryPrefix(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        public static readonly string ProgFilesX86 = NormalizeDirectoryPrefix(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));

        public static readonly string[] VerifiedWindowsSecurityDirs = BuildVerifiedSecurityDirs();
        public static readonly string OwnSensorExePath = GetOwnSensorPathSafe();
        public static string OwnSensorBinPrefix => SensorConfig.ResolveOwnSensorBinPrefix();

        public static readonly string[] UntrustedWindowsSubdirs =
        {
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Tasks")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Tracing")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Registration", "CRMLog")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Debug", "WIA")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Downloaded Program Files")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks_Migrated")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "FxsTmp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Com", "dmp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "spool", "drivers", "color")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "spool", "PRINTERS")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "spool", "SERVERS")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Microsoft", "Crypto", "RSA", "MachineKeys")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "Tasks")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "FxsTmp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "Com", "dmp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "ServiceProfiles", "LocalService", "AppData", "Local", "Temp")),
            NormalizeDirectoryPrefix(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "ServiceProfiles", "NetworkService", "AppData", "Local", "Temp"))
        };

        public static readonly HashSet<string> ScriptEngines = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
            "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe"
        };

        public static readonly HashSet<string> VulnerableParents = new(StringComparer.OrdinalIgnoreCase)
        {
            "winword.exe", "excel.exe", "powerpnt.exe", "chrome.exe", "msedge.exe",
            "firefox.exe", "outlook.exe", "telegram.exe", "discord.exe"
        };

        public static readonly HashSet<string> BrowserCredentialTargets = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "yandex.exe"
        };

        public static readonly HashSet<string> ProtectedSystemNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "runtimebroker.exe", "csrss.exe",
            "services.exe", "winlogon.exe", "smss.exe", "wininit.exe"
        };

        public static readonly HashSet<string> CriticalMemoryTargets = new(StringComparer.OrdinalIgnoreCase)
        {
            "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe"
        };

        public static readonly HashSet<string> ProtectedSessionShellTargets = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "dwm.exe", "taskmgr.exe"
        };

        public static bool IsProtectedSessionShellTarget(string normalizedTargetPath, string targetNameLower, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(targetNameLower) || !ProtectedSessionShellTargets.Contains(targetNameLower))
                return false;

            if (string.Equals(targetNameLower, "explorer.exe", StringComparison.OrdinalIgnoreCase))
                return PathAndNetworkClassifier.IsSystemWindowsDirectory(normalizedTargetPath, onError);

            return PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normalizedTargetPath, onError);
        }

        public static readonly HashSet<string> DestructiveUtilityNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "vssadmin.exe", "wevtutil.exe", "bcdedit.exe", "wbadmin.exe", "wmic.exe", "diskshadow.exe"
        };

        public static readonly HashSet<string> InjectionTargetNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "regasm.exe", "installutil.exe"
        };

        public static readonly HashSet<string> InjectionLolbinNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "mavinject.exe", "mavinject32.exe", "mavinject64.exe"
        };

        public static readonly HashSet<string> CredentialDumpTools = new(StringComparer.OrdinalIgnoreCase)
        {
            "procdump.exe", "procdump64.exe", "procdump64a.exe",
            "createdump.exe", "sqldumper.exe", "rdrleakdiag.exe", "tttracer.exe", "dumpert.exe"
        };

        public static readonly HashSet<string> NeverTerminateNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "dwm.exe", "sysmon.exe", "sysmon64.exe", "sysmon64a.exe", "conhost.exe"
        };

        public static readonly HashSet<string> SysmonBinaryNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "sysmon.exe", "sysmon64.exe", "sysmon64a.exe"
        };

        /// <summary>
        /// Системные компоненты индексации и защиты Windows, которым допускается read-only чтение канареечных файлов
        /// ТОЛЬКО при подтверждённой цифровой подписи Microsoft и запуске из защищённого системного/security каталога.
        /// </summary>
        public static readonly HashSet<string> VerifiedCanaryReadExemptOsNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "msmpeng.exe", "mpcmdrun.exe", "searchprotocolhost.exe", "searchindexer.exe", "tiworker.exe", "taskhostw.exe"
        };

        public static readonly HashSet<string> ExternalNetworkAuditTools = new(StringComparer.OrdinalIgnoreCase)
        {
            "msbuild.exe", "certutil.exe"
        };

        public static readonly HashSet<string> NonKillableParentNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe"
        };

        public static readonly HashSet<string> SystemAdminLolbins = new(StringComparer.OrdinalIgnoreCase)
        {
            "reg.exe", "schtasks.exe", "curl.exe", "certutil.exe", "msiexec.exe", "sc.exe", "at.exe"
        };

        public static readonly string[] HardenedMessengerApps =
        {
            "Telegram.exe", "Discord.exe"
        };

        public static readonly HashSet<string> DiscoveryUtilityNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "whoami.exe", "systeminfo.exe", "hostname.exe", "ipconfig.exe", "arp.exe",
            "nbtstat.exe", "netsh.exe", "net.exe", "net1.exe", "nltest.exe",
            "tasklist.exe", "query.exe", "quser.exe", "qwinsta.exe", "wmic.exe"
        };

        public static readonly HashSet<string> ArchiveUtilityNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "makecab.exe", "tar.exe", "7z.exe", "7za.exe", "rar.exe", "winrar.exe", "compact.exe"
        };

        public static readonly HashSet<string> DiscoveryNonAggregatingGrandparents = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "services.exe", "svchost.exe", "wininit.exe",
            "csrss.exe", "conhost.exe", "windowsterminal.exe", "wt.exe"
        };

        public static readonly HashSet<string> DefenseEvasionUtilityNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "fltmc.exe", "taskkill.exe", "attrib.exe", "icacls.exe", "takeown.exe", "cacls.exe", "auditpol.exe"
        };

        public static readonly string[] SecurityServiceStems =
        {
            "sysmon", "windefend", "mpssvc", "eventlog", "securityhealthservice", "wscsvc", "caesarsensor", "sense"
        };

        public static string[] ProtectedSensorPaths => SensorConfig.Current.GetProtectedSensorPaths();

        public static readonly HashSet<string> StartupExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".lnk", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
            ".ps1", ".bat", ".cmd", ".hta", ".scr", ".pif", ".com", ".url"
        };

        public static readonly HashSet<string> ArchiveStagingExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".zip", ".cab", ".7z", ".rar", ".tar", ".gz"
        };

        public static readonly HashSet<string> StagingExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".pyd", ".ocx", ".cpl", ".sys", ".scr", ".msi", ".msp",
            ".ps1", ".vbs", ".js", ".hta", ".lnk", ".bat", ".cmd"
        };

        public static readonly Regex WevtutilClearRegex = new(
            @"(?:^|\s)(?:cl|clear-log)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex PowerShellIexRegex = new(
            @"(?:^|[\s;|(&])iex(?:[\s(""'$]|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex RegAddVerbRegex = new(
            @"(?:^|\s)add(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex SchtasksCreateFlagRegex = new(
            @"(?:^|\s)[/-]create(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex TarCreateFlagRegex = new(
            @"(?:^|\s)(?:-[a-z]*c[a-z]*|--create)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex ArchiveAddVerbRegex = new(
            @"(?:^|\s)a(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex FltmcUnloadRegex = new(
            @"(?:^|\s)unload(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex SysmonUninstallRegex = new(
            @"(?:^|\s)[/-]u(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex SysmonConfigFlagRegex = new(
            @"(?:^|\s)[/-]c(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex ScTamperVerbRegex = new(
            @"(?:^|\s)(?:stop|delete|pause|config)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex AttribHideFlagRegex = new(
            @"(?:^|\s)\+[a-z]*[hs](?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex CmdDeleteCommandRegex = new(
            @"(?:^|[\s&|])(?:del|erase|rmdir|rd)\s+(?:[^\r\n]*?)(?:/[fqsp]|-[fqsp])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex HardenedAppNameRegex = new(
            @"^[A-Za-z0-9_.-]+\.exe$",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static readonly Regex MavinjectFlagRegex = new(
            @"(?:^|\s)[/-](?:injectrunning|hmodule)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static BinaryIdentity CreateBinaryIdentity(
            string resolvedImagePath,
            string? peOriginalFileName,
            string? peInternalName,
            string? sysmonOriginalFileName = null)
        {
            string diskName = string.IsNullOrWhiteSpace(resolvedImagePath)
                ? ""
                : Path.GetFileName(resolvedImagePath).ToLowerInvariant();

            string orig = FileTrustCache.NormalizePeFileName(peOriginalFileName);
            if (string.IsNullOrEmpty(orig))
                orig = FileTrustCache.NormalizePeFileName(sysmonOriginalFileName);

            string internalName = FileTrustCache.NormalizePeInternalName(peInternalName);
            return new BinaryIdentity(diskName, orig, internalName);
        }

        public static bool MatchesAny(BinaryIdentity id, IReadOnlySet<string> names)
        {
            if (!string.IsNullOrEmpty(id.DiskFileName) && names.Contains(id.DiskFileName))
                return true;

            if (!string.IsNullOrEmpty(id.OriginalFileName) && names.Contains(id.OriginalFileName))
                return true;

            if (!string.IsNullOrEmpty(id.InternalName))
            {
                if (names.Contains(id.InternalName))
                    return true;

                if (!id.InternalName.Contains('.') && !id.InternalName.Contains(' ') &&
                    names.Contains(id.InternalName + ".exe"))
                {
                    return true;
                }
            }

            return false;
        }

        public static bool IsAnyAbusableOrSecurityUtility(BinaryIdentity id)
        {
            return MatchesAny(id, ScriptEngines) ||
                   MatchesAny(id, SystemAdminLolbins) ||
                   MatchesAny(id, DestructiveUtilityNames) ||
                   MatchesAny(id, DiscoveryUtilityNames) ||
                   MatchesAny(id, ArchiveUtilityNames) ||
                   MatchesAny(id, DefenseEvasionUtilityNames) ||
                   MatchesAny(id, InjectionLolbinNames) ||
                   MatchesAny(id, SysmonBinaryNames) ||
                   MatchesAny(id, CredentialDumpTools);
        }

        public static bool IsAnyAbusableOrSecurityUtilityName(string fileName)
        {
            if (string.IsNullOrWhiteSpace(fileName))
                return false;

            string lower = fileName.Trim().ToLowerInvariant();
            return ScriptEngines.Contains(lower) ||
                   SystemAdminLolbins.Contains(lower) ||
                   DestructiveUtilityNames.Contains(lower) ||
                   DiscoveryUtilityNames.Contains(lower) ||
                   ArchiveUtilityNames.Contains(lower) ||
                   DefenseEvasionUtilityNames.Contains(lower) ||
                   InjectionLolbinNames.Contains(lower) ||
                   SysmonBinaryNames.Contains(lower) ||
                   CredentialDumpTools.Contains(lower);
        }

        public static bool IsRenamedKnownUtility(BinaryIdentity id, string resolvedImagePath, out string canonicalName)
        {
            canonicalName = "";
            if (string.IsNullOrEmpty(id.DiskFileName))
                return false;

            string candidate = id.OriginalFileName;
            if (string.IsNullOrEmpty(candidate) &&
                !string.IsNullOrEmpty(id.InternalName) &&
                !id.InternalName.Contains(' '))
            {
                candidate = id.InternalName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? id.InternalName
                    : id.InternalName + ".exe";
            }

            if (string.IsNullOrEmpty(candidate) ||
                string.Equals(id.DiskFileName, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Штатный mavinject.exe в System32/SysWOW64 имеет OriginalFilename = mavinject64.exe / mavinject32.exe.
            if (PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedImagePath) &&
                InjectionLolbinNames.Contains(id.DiskFileName) &&
                InjectionLolbinNames.Contains(candidate))
            {
                return false;
            }

            bool isKnownSensitiveUtility =
                ProtectedSystemNames.Contains(candidate) ||
                ScriptEngines.Contains(candidate) ||
                SystemAdminLolbins.Contains(candidate) ||
                DestructiveUtilityNames.Contains(candidate) ||
                DefenseEvasionUtilityNames.Contains(candidate) ||
                InjectionLolbinNames.Contains(candidate) ||
                CredentialDumpTools.Contains(candidate) ||
                SysmonBinaryNames.Contains(candidate);

            if (!isKnownSensitiveUtility)
                return false;

            canonicalName = candidate;
            return true;
        }

        public static string NormalizeDirectoryPrefix(string folderPath)
        {
            if (string.IsNullOrWhiteSpace(folderPath)) return "";
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(folderPath)) + Path.DirectorySeparatorChar;
        }

        private static string[] BuildVerifiedSecurityDirs()
        {
            var dirs = new List<string>(3);
            string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

            if (!string.IsNullOrWhiteSpace(commonAppData))
                dirs.Add(NormalizeDirectoryPrefix(Path.Combine(commonAppData, "Microsoft", "Windows Defender", "Platform")));

            if (!string.IsNullOrWhiteSpace(progFiles))
            {
                dirs.Add(NormalizeDirectoryPrefix(Path.Combine(progFiles, "Windows Defender")));
                dirs.Add(NormalizeDirectoryPrefix(Path.Combine(progFiles, "Windows Defender Advanced Threat Protection")));
            }

            return dirs.Where(d => !string.IsNullOrEmpty(d)).ToArray();
        }

        private static string GetOwnSensorPathSafe()
        {
            try
            {
                return string.IsNullOrWhiteSpace(Environment.ProcessPath)
                    ? ""
                    : Path.GetFullPath(Environment.ProcessPath);
            }
            catch
            {
                return "";
            }
        }
    }
}
