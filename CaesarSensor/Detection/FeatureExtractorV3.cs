using System;
using System.Collections.Generic;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// Детерминированный экстрактор вектора признаков v3 (80 ортогональных признаков) для Уровня 2 (Shadow / ONNX).
    /// Убрана leaky-фича cumulative_risk_score; добавлены one-hot event_stage, признаки реестра/персистентности,
    /// кросс-процессного завершения и целей оболочки, PE-импорты ProcessControl/UiLockOrHook, а также флаги памяти, CLI и родителя.
    /// </summary>
    internal static class FeatureExtractorV3
    {
        public const string SchemaVersion = "v3";

        private static readonly HashSet<string> StandardWebAndInfraPorts = new(StringComparer.Ordinal)
        {
            "53", "80", "123", "443", "8080", "8443"
        };

        public static readonly string[] FeatureNames =
        {
            // [0..11] — one-hot event_stage
            "stage_process_create",
            "stage_network",
            "stage_memory",
            "stage_image_load",
            "stage_file_create",
            "stage_file_delete",
            "stage_registry",
            "stage_canary",
            "stage_dotnet_etw",
            "stage_dns_query",
            "stage_proc_terminate_corr",
            "stage_other_evasion_or_script",

            // [12..22] — идентичность бинарника, подпись и доверие каталога
            "is_signed",
            "is_microsoft_signed",
            "is_thirdparty_signed",
            "file_missing_on_disk",
            "is_renamed_known_utility",
            "is_script_engine",
            "is_system_admin_lolbin",
            "is_core_windows_dir",
            "is_trusted_dir",
            "is_suspicious_staging_dir",
            "is_user_downloads_dir",

            // [23..39] — статические PE и MotW признаки
            "is_pe",
            "log_file_size",
            "section_count",
            "max_section_entropy",
            "has_overlay",
            "has_motw",
            "motw_zone_internet",
            "imp_memory_inject",
            "imp_cred_access",
            "imp_network_http",
            "imp_process_enum",
            "imp_anti_debug",
            "imp_crypto",
            "imp_process_control",
            "imp_ui_hook_lock",
            "risky_pe_import_count",
            "has_high_risk_pe_imports",

            // [40..49] — контекст родителя и командной строки
            "parent_is_signed",
            "parent_is_microsoft",
            "parent_is_vulnerable",
            "parent_is_staging_or_missing",
            "is_ppid_spoofed",
            "cmdline_len_log",
            "has_obfuscation_flags",
            "has_download_flags",
            "has_cli_defense_or_persist_flags",
            "integrity_level_ord",

            // [50..58] — реестр, персистентность, staging и файловые операции
            "has_registry_persistence",
            "is_registry_hijack_key",
            "is_self_referencing_persistence",
            "has_startup_persistence",
            "has_staging_exec_drop",
            "has_archive_staging",
            "has_evasion_delete",
            "file_create_rate_10s",
            "file_delete_rate_10s",

            // [59..67] — память, кросс-процессное завершение, оболочка и fileless
            "has_cross_process_terminate",
            "target_is_shell_or_session",
            "target_is_browser_or_cred",
            "mem_has_write_or_inject_mask",
            "mem_has_destructive_control_mask",
            "mem_has_unbacked_calltrace",
            "has_sideloaded_dll",
            "has_fileless_dotnet_or_script",
            "has_memory_tamper_history",

            // [68..79] — сеть, DNS, канарейки, темпы и сводное число поведенческих сигналов
            "is_public_external_ip",
            "recent_dns_count",
            "has_suspicious_dns",
            "net_raw_ip_no_dns",
            "net_nonstandard_port",
            "net_unique_external_ips",
            "canary_hit_read",
            "canary_hit_tamper",
            "child_spawn_rate_60s",
            "has_discovery_burst",
            "has_inherited_parent_risk",
            "distinct_behavior_signals_count"
        };

        public static int FeatureCount => FeatureNames.Length;

        public static float[] Extract(TelemetryEvaluationContext ctx, RiskSnapshot risk)
        {
            var f = new float[FeatureNames.Length];
            BinaryStaticFeatures sf = ctx.Trust.StaticFeatures;
            PeSuspiciousImportFlags imp = sf.SuspiciousImports;

            // [0..11] — one-hot event_stage
            switch (ctx.EventType)
            {
                case "ProcessCreate": f[0] = 1f; break;
                case "Network": f[1] = 1f; break;
                case "Memory":
                case "ProcessTampering": f[2] = 1f; break;
                case "ImageLoad": f[3] = 1f; break;
                case "FileCreate": f[4] = 1f; break;
                case "FileDelete": f[5] = 1f; break;
                case "Registry": f[6] = 1f; break;
                case "CanaryAccess": f[7] = 1f; break;
                case "DotNetAssemblyLoad": f[8] = 1f; break;
                case "DnsQuery": f[9] = 1f; break;
                case "ProcessTerminateCorrelation": f[10] = 1f; break;
                default: f[11] = 1f; break;
            }

            // [12..22] — идентичность бинарника и доверие пути
            bool isStagingDir = PathAndNetworkClassifier.IsSuspiciousStagingDirectory(ctx.ImagePath, ctx.Trust);
            f[12] = ctx.Trust.IsSigned ? 1f : 0f;
            f[13] = string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal) ? 1f : 0f;
            f[14] = string.Equals(ctx.Trust.TrustTier, "ThirdParty", StringComparison.Ordinal) ? 1f : 0f;
            f[15] = ctx.Trust.FileMissingOnDisk ? 1f : 0f;
            f[16] = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _) ? 1f : 0f;
            f[17] = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines) ? 1f : 0f;
            f[18] = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.SystemAdminLolbins) ? 1f : 0f;
            f[19] = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) ? 1f : 0f;
            f[20] = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ? 1f : 0f;
            f[21] = isStagingDir ? 1f : 0f;
            f[22] = PathAndNetworkClassifier.IsUserDownloadsDirectory(ctx.ImagePath) ? 1f : 0f;

            // [23..39] — статические PE и MotW признаки
            int nonAntiDebugImportCount = CountNonTrivialImportCategories(imp);
            bool hasHighRiskImports = (imp & (PeSuspiciousImportFlags.MemoryInject |
                                              PeSuspiciousImportFlags.CredAccess |
                                              PeSuspiciousImportFlags.ProcessControl |
                                              PeSuspiciousImportFlags.UiLockOrHook)) != 0 ||
                                      nonAntiDebugImportCount >= 2;

            f[23] = sf.IsPe ? 1f : 0f;
            f[24] = sf.FileSizeBytes > 0 ? MathF.Log10(1f + sf.FileSizeBytes) : 0f;
            f[25] = sf.SectionCount;
            f[26] = SanitizeFloat((float)sf.MaxSectionEntropy);
            f[27] = sf.HasOverlay ? 1f : 0f;
            f[28] = sf.HasMotW ? 1f : 0f;
            f[29] = sf.MotWZoneId >= 3 ? 1f : 0f;
            f[30] = (imp & PeSuspiciousImportFlags.MemoryInject) != 0 ? 1f : 0f;
            f[31] = (imp & PeSuspiciousImportFlags.CredAccess) != 0 ? 1f : 0f;
            f[32] = (imp & PeSuspiciousImportFlags.NetworkHttp) != 0 ? 1f : 0f;
            f[33] = (imp & PeSuspiciousImportFlags.ProcessEnum) != 0 ? 1f : 0f;
            f[34] = (imp & PeSuspiciousImportFlags.AntiDebug) != 0 ? 1f : 0f;
            f[35] = (imp & PeSuspiciousImportFlags.Crypto) != 0 ? 1f : 0f;
            f[36] = (imp & PeSuspiciousImportFlags.ProcessControl) != 0 ? 1f : 0f;
            f[37] = (imp & PeSuspiciousImportFlags.UiLockOrHook) != 0 ? 1f : 0f;
            f[38] = nonAntiDebugImportCount;
            f[39] = hasHighRiskImports ? 1f : 0f;

            // [40..49] — родитель и CLI
            bool parentIsStagingOrMissing = !string.IsNullOrWhiteSpace(ctx.ParentImagePath) &&
                                            (ctx.ParentTrust.FileMissingOnDisk ||
                                             PathAndNetworkClassifier.IsSuspiciousStagingDirectory(ctx.ParentImagePath));
            bool hasObfuscation = CommandLineIndicators.HasObfuscationIndicators(ctx.RawCommandLine);
            bool hasDownload = CommandLineIndicators.HasNetworkDownloadIndicators(ctx.RawCommandLine);
            bool hasCliDefenseOrPersist = HasCliDefenseOrPersistenceIndicators(ctx.Identity, ctx.RawCommandLine);

            f[40] = ctx.ParentTrust.IsSigned ? 1f : 0f;
            f[41] = string.Equals(ctx.ParentTrust.TrustTier, "Microsoft", StringComparison.Ordinal) ? 1f : 0f;
            f[42] = (DetectionCatalog.VulnerableParents.Contains(ctx.ParentName) || risk.HasVulnerableParent) ? 1f : 0f;
            f[43] = parentIsStagingOrMissing ? 1f : 0f;
            f[44] = ctx.IsPpidSpoofed ? 1f : 0f;
            f[45] = !string.IsNullOrEmpty(ctx.RawCommandLine) ? MathF.Log10(1f + ctx.RawCommandLine.Length) : 0f;
            f[46] = hasObfuscation ? 1f : 0f;
            f[47] = hasDownload ? 1f : 0f;
            f[48] = hasCliDefenseOrPersist ? 1f : 0f;
            f[49] = MapIntegrityLevel(ctx.IntegrityLevel);

            // [50..58] — реестр, персистентность, staging и файловые операции
            bool isCurrentRegistryEvent = string.Equals(ctx.EventType, "Registry", StringComparison.Ordinal);
            string regDetails = !string.IsNullOrWhiteSpace(ctx.ArtifactDetails) ? ctx.ArtifactDetails : ctx.SanitizedCommandLine;
            bool isCurrentSelfRefPersist = isCurrentRegistryEvent &&
                                           !ctx.IsRegistryHijackKey &&
                                           !string.IsNullOrWhiteSpace(regDetails) &&
                                           ((!string.IsNullOrWhiteSpace(ctx.ImagePath) &&
                                             regDetails.Contains(ctx.ImagePath, StringComparison.OrdinalIgnoreCase)) ||
                                            (!string.IsNullOrWhiteSpace(ctx.ProcessName) &&
                                             regDetails.Contains(ctx.ProcessName, StringComparison.OrdinalIgnoreCase)));

            bool hasRegistryPersistence = isCurrentRegistryEvent || risk.HasRegistryPersistence;
            bool isRegistryHijack = (isCurrentRegistryEvent && ctx.IsRegistryHijackKey);
            bool isSelfReferencingPersistence = isCurrentSelfRefPersist || risk.IsSelfReferencingPersistence;
            bool hasStartupPersistence = ctx.IsStartupFileCreate || risk.HasStartupPersistence;
            bool hasStagingExecDrop = ctx.IsExecutableStagingCreate || risk.HasStagingExecDrop;
            bool hasArchiveStaging = ctx.IsArchiveStagingCreate || risk.HasArchiveStaging;
            bool hasEvasionDelete = string.Equals(ctx.EventType, "FileDelete", StringComparison.Ordinal) ||
                                    ctx.IsPrefetchDelete ||
                                    risk.HasEvasionDelete;

            f[50] = hasRegistryPersistence ? 1f : 0f;
            f[51] = isRegistryHijack ? 1f : 0f;
            f[52] = isSelfReferencingPersistence ? 1f : 0f;
            f[53] = hasStartupPersistence ? 1f : 0f;
            f[54] = hasStagingExecDrop ? 1f : 0f;
            f[55] = hasArchiveStaging ? 1f : 0f;
            f[56] = hasEvasionDelete ? 1f : 0f;
            f[57] = risk.FileCreateCount10s;
            f[58] = risk.FileDeleteCount10s;

            // [59..67] — память, кросс-процессное завершение, оболочка и fileless
            uint effectiveMask = ctx.EffectiveAccessMask;
            if (effectiveMask == 0 && !string.IsNullOrWhiteSpace(ctx.GrantedAccess))
                PathAndNetworkClassifier.TryParseAccessMask(ctx.GrantedAccess, out effectiveMask);

            const uint DestructiveControlMask =
                NativeProcessApi.PROCESS_TERMINATE |
                NativeProcessApi.PROCESS_SUSPEND_RESUME |
                NativeProcessApi.WRITE_DAC |
                NativeProcessApi.WRITE_OWNER;

            bool isTerminateEvent = string.Equals(ctx.EventType, "ProcessTerminateCorrelation", StringComparison.Ordinal);
            bool isMemoryEvent = string.Equals(ctx.EventType, "Memory", StringComparison.Ordinal);
            // f[59] отражает ТОЛЬКО подтверждённое кросс-процессное завершение (EventID 10 <-> EventID 5),
            // не смешивая его с обычным широким OpenProcess(0x1FFFFF), который уже отражён в f[63].
            bool hasCrossProcessTerminate = isTerminateEvent || risk.HasCrossProcessTerminate;

            bool targetIsShellOrSession =
                (!string.IsNullOrWhiteSpace(ctx.TargetProcessName) &&
                 (DetectionCatalog.IsProtectedSessionShellTarget(ctx.TargetImagePath, ctx.TargetProcessName) ||
                  DetectionCatalog.CriticalMemoryTargets.Contains(ctx.TargetProcessName)));

            bool targetIsBrowserOrCred =
                !string.IsNullOrWhiteSpace(ctx.TargetProcessName) &&
                DetectionCatalog.BrowserCredentialTargets.Contains(ctx.TargetProcessName);

            bool memHasWriteOrInjectMask =
                (isMemoryEvent && ctx.MemoryEventId == 8) ||
                (isMemoryEvent &&
                 ((effectiveMask & (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION)) ==
                  (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION) ||
                  (effectiveMask & NativeProcessApi.PROCESS_CREATE_THREAD) != 0));

            bool memHasDestructiveControlMask =
                isMemoryEvent && (effectiveMask & DestructiveControlMask) != 0;

            bool memHasUnbackedCalltrace = isMemoryEvent && CallTraceAnalyzer.HasDirectUnbackedCaller(ctx.CallTrace);
            bool hasSideloadedDll = string.Equals(ctx.EventType, "ImageLoad", StringComparison.Ordinal) || risk.HasSideloadedDll;
            bool hasFilelessDotNetOrScript = string.Equals(ctx.EventType, "DotNetAssemblyLoad", StringComparison.Ordinal) ||
                                             string.Equals(ctx.EventType, "AmsiScriptBlock", StringComparison.Ordinal) ||
                                             risk.HasFilelessDotNet ||
                                             risk.HasSuspiciousScriptBlock;
            bool hasMemoryTamperHistory = string.Equals(ctx.EventType, "ProcessTampering", StringComparison.Ordinal) ||
                                          risk.HasMemoryTamperOrAccess;

            f[59] = hasCrossProcessTerminate ? 1f : 0f;
            f[60] = targetIsShellOrSession ? 1f : 0f;
            f[61] = targetIsBrowserOrCred ? 1f : 0f;
            f[62] = memHasWriteOrInjectMask ? 1f : 0f;
            f[63] = memHasDestructiveControlMask ? 1f : 0f;
            f[64] = memHasUnbackedCalltrace ? 1f : 0f;
            f[65] = hasSideloadedDll ? 1f : 0f;
            f[66] = hasFilelessDotNetOrScript ? 1f : 0f;
            f[67] = hasMemoryTamperHistory ? 1f : 0f;

            // [68..79] — сеть, DNS, канарейки, темпы и сводное число поведенческих сигналов
            bool hasSuspiciousDns = ctx.HasSuspiciousDnsHistory ||
                                    string.Equals(ctx.EventType, "DnsQuery", StringComparison.Ordinal) ||
                                    risk.HasSuspiciousDns;
            bool isTunFakeIp = PathAndNetworkClassifier.IsBenchmarkOrTunFakeIp(ctx.DestinationIp);
            bool isRawIpNoDns = (ctx.IsPublicExternalIp &&
                                 !isTunFakeIp &&
                                 ctx.RecentDnsDomains.Count == 0 &&
                                 string.IsNullOrWhiteSpace(ctx.DestinationHostname)) ||
                                risk.HasRawIpNoDns;
            bool isNonStandardPort = ctx.IsPublicExternalIp &&
                                     !string.IsNullOrWhiteSpace(ctx.DestinationPort) &&
                                     !StandardWebAndInfraPorts.Contains(ctx.DestinationPort.Trim());
            bool isCanaryTamper = string.Equals(ctx.EventType, "CanaryAccess", StringComparison.Ordinal) && ctx.IsCanaryTamper;
            bool isCanaryRead = (string.Equals(ctx.EventType, "CanaryAccess", StringComparison.Ordinal) && !ctx.IsCanaryTamper) ||
                                risk.HasCanaryHit;

            f[68] = ctx.IsPublicExternalIp ? 1f : 0f;
            f[69] = ctx.RecentDnsDomains.Count;
            f[70] = hasSuspiciousDns ? 1f : 0f;
            f[71] = isRawIpNoDns ? 1f : 0f;
            f[72] = isNonStandardPort ? 1f : 0f;
            f[73] = risk.UniqueExternalIpCount;
            f[74] = isCanaryRead ? 1f : 0f;
            f[75] = isCanaryTamper ? 1f : 0f;
            f[76] = risk.ChildSpawnCount60s;
            f[77] = risk.HasDiscoveryBurst ? 1f : 0f;
            f[78] = risk.HasInheritedParentRisk ? 1f : 0f;

            // Сводное число ортогональных поведенческих сигналов (НЕ cumulative_risk_score и без весов L1).
            int distinctSignals = 0;
            if (hasRegistryPersistence) distinctSignals++;
            if (isSelfReferencingPersistence) distinctSignals++;
            if (hasStartupPersistence) distinctSignals++;
            if (hasStagingExecDrop) distinctSignals++;
            if (hasArchiveStaging) distinctSignals++;
            if (hasEvasionDelete) distinctSignals++;
            if (hasCrossProcessTerminate) distinctSignals++;
            if (memHasWriteOrInjectMask || hasMemoryTamperHistory) distinctSignals++;
            if (hasSideloadedDll) distinctSignals++;
            if (hasFilelessDotNetOrScript) distinctSignals++;
            if (hasSuspiciousDns) distinctSignals++;
            if (isRawIpNoDns) distinctSignals++;
            if (isCanaryRead || isCanaryTamper) distinctSignals++;
            if (risk.HasDiscoveryBurst) distinctSignals++;
            if (hasObfuscation || hasCliDefenseOrPersist) distinctSignals++;
            if (risk.FileCreateCount10s >= 10 || risk.FileDeleteCount10s >= 6) distinctSignals++;
            f[79] = distinctSignals;

            return f;
        }

        public static IReadOnlyList<string> ExtractTopRiskSignals(float[] f)
        {
            var signals = new List<string>(8);
            if (f.Length < FeatureCount)
                return signals;

            if (f[75] > 0f) signals.Add("canary_tamper");
            else if (f[74] > 0f) signals.Add("canary_read");
            if (f[52] > 0f) signals.Add("self_ref_persistence");
            else if (f[50] > 0f) signals.Add("registry_persistence");
            if (f[53] > 0f) signals.Add("startup_persistence");
            if (f[59] > 0f) signals.Add("cross_proc_terminate");
            if (f[60] > 0f) signals.Add("target_shell_session");
            if (f[64] > 0f) signals.Add("unbacked_calltrace");
            if (f[62] > 0f) signals.Add("mem_write_inject");
            if (f[65] > 0f) signals.Add("sideloaded_dll");
            if (f[66] > 0f) signals.Add("fileless_dotnet_or_script");
            if (f[71] > 0f) signals.Add("raw_ip_no_dns");
            if (f[70] > 0f) signals.Add("suspicious_dns");
            if (f[57] >= 8f || f[58] >= 6f) signals.Add($"io_burst={f[57]:F0}c/{f[58]:F0}d");
            if (f[77] > 0f) signals.Add("discovery_burst");
            if (f[36] > 0f) signals.Add("imp_process_control");
            if (f[37] > 0f) signals.Add("imp_ui_hook_lock");
            if (f[39] > 0f) signals.Add($"risky_pe_imports={f[38]:F0}");
            if (f[46] > 0f) signals.Add("obfuscation_flags");
            if (f[48] > 0f) signals.Add("cli_defense_or_persist");
            if (f[42] > 0f) signals.Add("vulnerable_parent");
            if (f[12] == 0f) signals.Add("unsigned");
            if (f[21] > 0f) signals.Add("staging_dir");
            if (f[29] > 0f) signals.Add("motw_internet");
            if (f[26] >= 7.2f) signals.Add($"high_pe_entropy={f[26]:F2}");
            if (f[54] > 0f) signals.Add("staging_exec_drop");
            if (f[55] > 0f) signals.Add("archive_staging");
            if (f[56] > 0f) signals.Add("evasion_delete");
            if (f[72] > 0f) signals.Add("nonstd_port");

            if (signals.Count == 0)
            {
                if (f[17] > 0f) signals.Add("script_engine");
                else if (f[18] > 0f) signals.Add("admin_lolbin");
                else if (f[68] > 0f) signals.Add("external_net");
                else signals.Add($"l2_signals={f[79]:F0}");
            }

            return signals.Count > 5 ? signals.GetRange(0, 5) : signals;
        }

        private static bool HasCliDefenseOrPersistenceIndicators(BinaryIdentity id, string rawCmdLine)
        {
            if (string.IsNullOrWhiteSpace(rawCmdLine))
                return false;

            return CommandLineIndicators.HasCliPersistenceIndicators(id, rawCmdLine, out _, out _) ||
                   CommandLineIndicators.HasSecurityTamperIndicators(id, rawCmdLine, out _) ||
                   CommandLineIndicators.HasDestructiveOrEvasionIndicators(id, rawCmdLine) ||
                   CommandLineIndicators.HasPermissionOrAttributeEvasionIndicators(id, rawCmdLine, out _) ||
                   CommandLineIndicators.HasArtifactDeletionIndicators(id, rawCmdLine, out _) ||
                   CommandLineIndicators.HasCredentialDumpCliIndicators(id, rawCmdLine, out _) ||
                   CommandLineIndicators.HasProxyScriptExecutionIndicators(id, rawCmdLine) ||
                   CommandLineIndicators.HasLolbinInjectionIndicators(id, rawCmdLine);
        }

        private static int CountNonTrivialImportCategories(PeSuspiciousImportFlags imp)
        {
            int count = 0;
            if ((imp & PeSuspiciousImportFlags.MemoryInject) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.CredAccess) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.NetworkHttp) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.ProcessEnum) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.Crypto) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.ProcessControl) != 0) count++;
            if ((imp & PeSuspiciousImportFlags.UiLockOrHook) != 0) count++;
            return count;
        }

        private static float MapIntegrityLevel(string integrityLevel)
        {
            if (string.IsNullOrWhiteSpace(integrityLevel)) return 0f;
            if (integrityLevel.Contains("System", StringComparison.OrdinalIgnoreCase)) return 4f;
            if (integrityLevel.Contains("High", StringComparison.OrdinalIgnoreCase)) return 3f;
            if (integrityLevel.Contains("Medium", StringComparison.OrdinalIgnoreCase)) return 2f;
            if (integrityLevel.Contains("Low", StringComparison.OrdinalIgnoreCase)) return 1f;
            return 0f;
        }

        private static float SanitizeFloat(float value) =>
            float.IsNaN(value) || float.IsInfinity(value) ? 0f : value;
    }
}
