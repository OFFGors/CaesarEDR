using System;
using System.Collections.Generic;
using CaesarSensor.Models;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// Детерминированный экстрактор расширенного вектора признаков (v2, 48 признаков)
    /// для Уровня 2 (CPU ONNX / LightGBM).
    /// Индексы [0..36] строго совместимы с FeatureExtractorV1; [37..47] добавляют
    /// канареечные ловушки, raw-IP без DNS, скорость I/O (ransomware velocity),
    /// скорость порождения процессов и счётчик опасных PE-импортов.
    /// </summary>
    internal static class FeatureExtractorV2
    {
        public const string SchemaVersion = "v2";

        private static readonly HashSet<string> StandardWebAndInfraPorts = new(StringComparer.Ordinal)
        {
            "53", "80", "123", "443", "8080", "8443"
        };

        public static readonly string[] FeatureNames =
        {
            // [0..36] — базовые признаки v1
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
            "has_suspicious_dns",

            // [37..47] — расширенные поведенческие и структурные признаки v2
            "risky_pe_import_count",
            "has_high_risk_pe_imports",
            "canary_hit_read",
            "canary_hit_tamper",
            "net_raw_ip_no_dns",
            "net_nonstandard_port",
            "net_unique_external_ips",
            "file_create_rate_10s",
            "file_delete_rate_10s",
            "child_spawn_rate_60s",
            "has_inherited_parent_risk"
        };

        public static int FeatureCount => FeatureNames.Length;

        public static float[] Extract(TelemetryEvaluationContext ctx, RiskSnapshot risk)
        {
            var f = new float[FeatureNames.Length];
            float[] v1 = FeatureExtractorV1.Extract(ctx, risk);
            Array.Copy(v1, f, v1.Length);

            PeSuspiciousImportFlags imp = ctx.Trust.StaticFeatures.SuspiciousImports;
            int nonAntiDebugCount = CountNonTrivialImportCategories(imp);
            bool hasHighRiskImports = (imp & (PeSuspiciousImportFlags.MemoryInject |
                                              PeSuspiciousImportFlags.CredAccess |
                                              PeSuspiciousImportFlags.ProcessControl |
                                              PeSuspiciousImportFlags.UiLockOrHook)) != 0 ||
                                      nonAntiDebugCount >= 2;

            bool isCanaryRead = (string.Equals(ctx.EventType, "CanaryAccess", StringComparison.Ordinal) && !ctx.IsCanaryTamper) ||
                                risk.HasCanaryHit;
            bool isCanaryTamper = string.Equals(ctx.EventType, "CanaryAccess", StringComparison.Ordinal) && ctx.IsCanaryTamper;

            bool isRawIpNoDns = (ctx.IsPublicExternalIp &&
                                 ctx.RecentDnsDomains.Count == 0 &&
                                 string.IsNullOrWhiteSpace(ctx.DestinationHostname)) ||
                                risk.HasRawIpNoDns;

            bool isNonStandardPort = ctx.IsPublicExternalIp &&
                                     !string.IsNullOrWhiteSpace(ctx.DestinationPort) &&
                                     !StandardWebAndInfraPorts.Contains(ctx.DestinationPort.Trim());

            f[37] = nonAntiDebugCount;
            f[38] = hasHighRiskImports ? 1f : 0f;
            f[39] = isCanaryRead ? 1f : 0f;
            f[40] = isCanaryTamper ? 1f : 0f;
            f[41] = isRawIpNoDns ? 1f : 0f;
            f[42] = isNonStandardPort ? 1f : 0f;
            f[43] = risk.UniqueExternalIpCount;
            f[44] = risk.FileCreateCount10s;
            f[45] = risk.FileDeleteCount10s;
            f[46] = risk.ChildSpawnCount60s;
            f[47] = risk.HasInheritedParentRisk ? 1f : 0f;

            return f;
        }

        public static IReadOnlyList<string> ExtractTopRiskSignals(float[] f)
        {
            var signals = new List<string>(8);
            if (f.Length >= 48)
            {
                if (f[40] > 0f) signals.Add("canary_tamper");
                else if (f[39] > 0f) signals.Add("canary_read");
                if (f[41] > 0f) signals.Add("raw_ip_no_dns");
                if (f[44] >= 8f || f[45] >= 6f) signals.Add($"io_burst={f[44]:F0}c/{f[45]:F0}d");
                if (f[38] > 0f) signals.Add($"risky_pe_imports={f[37]:F0}");
                if (f[42] > 0f) signals.Add("nonstd_port");
            }

            if (f[1] == 0f) signals.Add("unsigned");
            if (f[10] > 0f) signals.Add("staging_dir");
            if (f[18] > 0f) signals.Add("motw_internet");
            if (f[15] >= 7.2f) signals.Add($"high_pe_entropy={f[15]:F2}");
            if (f[26] > 0f) signals.Add("vulnerable_parent");
            if (f[28] > 0f) signals.Add("obfuscation_flags");
            if (f[33] > 0f) signals.Add("sideloaded_dll");
            if (f[36] > 0f) signals.Add("suspicious_dns");
            if (f[31] >= 40f) signals.Add($"risk_score={f[31]:F0}");

            return signals.Count > 5 ? signals.GetRange(0, 5) : signals;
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
    }
}
