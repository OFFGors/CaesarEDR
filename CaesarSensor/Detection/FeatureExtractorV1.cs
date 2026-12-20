using System;
using System.Collections.Generic;
using CaesarSensor.Models;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// Детерминированный экстрактор фиксированного вектора признаков (v1, 37 признаков)
    /// для Уровня 2 (CPU ONNX / LightGBM) и экспорта датасета обучения.
    /// </summary>
    internal static class FeatureExtractorV1
    {
        public const string SchemaVersion = "v1";

        public static readonly string[] FeatureNames =
        {
            "event_stage",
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
            "parent_is_signed",
            "parent_is_vulnerable",
            "cmdline_len_log",
            "has_obfuscation_flags",
            "has_download_flags",
            "integrity_level_ord",
            "cumulative_risk_score",
            "behavior_chain_len",
            "has_sideloaded_dll",
            "is_public_external_ip",
            "recent_dns_count",
            "has_suspicious_dns"
        };

        public static int FeatureCount => FeatureNames.Length;

        public static float[] Extract(TelemetryEvaluationContext ctx, RiskSnapshot risk)
        {
            var f = new float[FeatureNames.Length];
            BinaryStaticFeatures sf = ctx.Trust.StaticFeatures;
            PeSuspiciousImportFlags imp = sf.SuspiciousImports;

            f[0] = MapEventStage(ctx.EventType);
            f[1] = ctx.Trust.IsSigned ? 1f : 0f;
            f[2] = string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal) ? 1f : 0f;
            f[3] = string.Equals(ctx.Trust.TrustTier, "ThirdParty", StringComparison.Ordinal) ? 1f : 0f;
            f[4] = ctx.Trust.FileMissingOnDisk ? 1f : 0f;
            f[5] = DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _) ? 1f : 0f;
            f[6] = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines) ? 1f : 0f;
            f[7] = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.SystemAdminLolbins) ? 1f : 0f;
            f[8] = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) ? 1f : 0f;
            f[9] = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ? 1f : 0f;
            f[10] = PathAndNetworkClassifier.IsSuspiciousStagingDirectory(ctx.ImagePath) ? 1f : 0f;
            f[11] = PathAndNetworkClassifier.IsUserDownloadsDirectory(ctx.ImagePath) ? 1f : 0f;
            f[12] = sf.IsPe ? 1f : 0f;
            f[13] = sf.FileSizeBytes > 0 ? MathF.Log10(1f + sf.FileSizeBytes) : 0f;
            f[14] = sf.SectionCount;
            f[15] = (float)sf.MaxSectionEntropy;
            f[16] = sf.HasOverlay ? 1f : 0f;
            f[17] = sf.HasMotW ? 1f : 0f;
            f[18] = sf.MotWZoneId >= 3 ? 1f : 0f;
            f[19] = (imp & PeSuspiciousImportFlags.MemoryInject) != 0 ? 1f : 0f;
            f[20] = (imp & PeSuspiciousImportFlags.CredAccess) != 0 ? 1f : 0f;
            f[21] = (imp & PeSuspiciousImportFlags.NetworkHttp) != 0 ? 1f : 0f;
            f[22] = (imp & PeSuspiciousImportFlags.ProcessEnum) != 0 ? 1f : 0f;
            f[23] = (imp & PeSuspiciousImportFlags.AntiDebug) != 0 ? 1f : 0f;
            f[24] = (imp & PeSuspiciousImportFlags.Crypto) != 0 ? 1f : 0f;
            f[25] = ctx.ParentTrust.IsSigned ? 1f : 0f;
            f[26] = DetectionCatalog.VulnerableParents.Contains(ctx.ParentName) ? 1f : 0f;
            f[27] = !string.IsNullOrEmpty(ctx.RawCommandLine) ? MathF.Log10(1f + ctx.RawCommandLine.Length) : 0f;
            f[28] = CommandLineIndicators.HasObfuscationIndicators(ctx.RawCommandLine) ? 1f : 0f;
            f[29] = CommandLineIndicators.HasNetworkDownloadIndicators(ctx.RawCommandLine) ? 1f : 0f;
            f[30] = MapIntegrityLevel(ctx.IntegrityLevel);
            f[31] = risk.TotalScore;
            f[32] = risk.Chain.Count;
            f[33] = risk.HasSideloadedDll ? 1f : 0f;
            f[34] = ctx.IsPublicExternalIp ? 1f : 0f;
            f[35] = ctx.RecentDnsDomains.Count;
            f[36] = ctx.HasSuspiciousDnsHistory ? 1f : 0f;

            return f;
        }

        public static IReadOnlyList<string> ExtractTopRiskSignals(float[] f)
        {
            var signals = new List<string>(6);
            if (f[1] == 0f) signals.Add("unsigned");
            if (f[10] > 0f) signals.Add("staging_dir");
            if (f[18] > 0f) signals.Add("motw_internet");
            if (f[15] >= 7.2f) signals.Add($"high_pe_entropy={f[15]:F2}");
            if (f[19] > 0f) signals.Add("imp_memory_inject");
            if (f[20] > 0f) signals.Add("imp_cred_access");
            if (f[26] > 0f) signals.Add("vulnerable_parent");
            if (f[28] > 0f) signals.Add("obfuscation_flags");
            if (f[33] > 0f) signals.Add("sideloaded_dll");
            if (f[36] > 0f) signals.Add("suspicious_dns");
            if (f[31] >= 40f) signals.Add($"risk_score={f[31]:F0}");
            return signals.Count > 5 ? signals.GetRange(0, 5) : signals;
        }

        private static float MapEventStage(string eventType) => eventType switch
        {
            "ProcessCreate" => 0f,
            "Network" => 1f,
            "Memory" => 2f,
            "ImageLoad" => 3f,
            "FileCreate" => 4f,
            "FileDelete" => 5f,
            "Registry" => 6f,
            "ProcessTampering" => 7f,
            "CanaryAccess" => 8f,
            "DotNetAssemblyLoad" => 9f,
            _ => -1f
        };

        private static float MapIntegrityLevel(string integrityLevel)
        {
            if (string.IsNullOrWhiteSpace(integrityLevel)) return 0f;
            if (integrityLevel.Contains("System", StringComparison.OrdinalIgnoreCase)) return 4f;
            if (integrityLevel.Contains("High", StringComparison.OrdinalIgnoreCase)) return 3f;
            if (integrityLevel.Contains("Medium", StringComparison.OrdinalIgnoreCase)) return 2f;
            if (integrityLevel.Contains("Low", StringComparison.OrdinalIgnoreCase)) return 1f;
            return 0f;
        }
    }
}
