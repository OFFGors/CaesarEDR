using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.ML;
using Microsoft.ML.Data;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using Microsoft.ML.Trainers.LightGbm;

namespace CaesarMlTrainer
{
    internal sealed class FeatureRowInput
    {
        [VectorType(80)]
        public float[] Features { get; set; } = new float[80];

        public bool Label { get; set; }

        public float Weight { get; set; } = 1.0f;
    }

    internal sealed record DatasetItem(
        string IncidentId,
        string ProcessName,
        string GroupKey,
        string EventType,
        string Rule,
        string L1Route,
        string TrustTier,
        FeatureRowInput Row);

    internal sealed class LabelFilterOptions
    {
        public int TargetLabel { get; set; } = -1;
        public HashSet<string> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? ProcessSuffix { get; set; }
        public HashSet<string> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExcludedRules { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> TrustTiers { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? FamilyTag { get; set; }
        public DateTimeOffset? FromUtc { get; set; }
        public DateTimeOffset? ToUtc { get; set; }
        public bool OverwriteExisting { get; set; }
        public bool MatchAllUnlabeled { get; set; }

        public bool HasSelector => Processes.Count > 0 || !string.IsNullOrWhiteSpace(ProcessSuffix) || MatchAllUnlabeled;
    }

    internal enum CalibrationMethod
    {
        None = 0,
        Platt = 1,
        Isotonic = 2
    }

    internal sealed record ProbabilityCalibrator(
        CalibrationMethod Method,
        double PlattA,
        double PlattB,
        double[] IsotonicX,
        double[] IsotonicY)
    {
        public static readonly ProbabilityCalibrator Identity = new(
            CalibrationMethod.None, 1.0, 0.0, Array.Empty<double>(), Array.Empty<double>());

        public double Apply(double rawProb)
        {
            double clamped = Math.Clamp(rawProb, 1e-6, 1.0 - 1e-6);
            if (Method == CalibrationMethod.Platt)
            {
                double logit = Math.Log(clamped / (1.0 - clamped));
                double z = Math.Clamp(PlattA * logit + PlattB, -30.0, 30.0);
                return 1.0 / (1.0 + Math.Exp(-z));
            }

            if (Method == CalibrationMethod.Isotonic && IsotonicX.Length >= 2 && IsotonicX.Length == IsotonicY.Length)
            {
                if (clamped <= IsotonicX[0]) return Math.Clamp(IsotonicY[0], 0.0, 1.0);
                int last = IsotonicX.Length - 1;
                if (clamped >= IsotonicX[last]) return Math.Clamp(IsotonicY[last], 0.0, 1.0);

                int idx = Array.BinarySearch(IsotonicX, clamped);
                if (idx >= 0) return Math.Clamp(IsotonicY[idx], 0.0, 1.0);
                int hi = ~idx;
                int lo = Math.Max(0, hi - 1);
                double dx = IsotonicX[hi] - IsotonicX[lo];
                if (dx <= 1e-12) return Math.Clamp(IsotonicY[lo], 0.0, 1.0);
                double t = (clamped - IsotonicX[lo]) / dx;
                return Math.Clamp(IsotonicY[lo] + t * (IsotonicY[hi] - IsotonicY[lo]), 0.0, 1.0);
            }

            return Math.Clamp(rawProb, 0.0, 1.0);
        }
    }

    internal sealed record EvalMetrics(
        int TotalCount,
        int PosCount,
        int NegCount,
        double HighThreshold,
        double RocAuc,
        double PrAuc,
        double BrierScore,
        double LogLoss,
        double Ece,
        double F1At050,
        double RecallAt050,
        double FprAt050,
        double RecallAtHigh,
        double FprAtHigh,
        int TpAtHigh,
        int FpAtHigh,
        int FnAtHigh);

    internal static class Program
    {
        private const int ExpectedFeatureCount = 80;
        private const string SchemaVersion = "v3";
        private const int KFoldCount = 5;
        private const int MaxRowsPerGroupRuleBucket = 48;

        // Пороги Quality Gate на фиксированном Golden Holdout (Phase 6 DoD + v3.2 Live Gate)
        private const double GateMinPrAuc = 0.93;
        private const double GateMinRecallAtHigh = 0.90;
        private const double GateMaxFprAtHigh = 0.01;
        private const double GateLiveMinPrAuc = 0.85;
        private const double GateLiveMinRecallAt050 = 0.70;
        private const double GateLiveMaxFprAtHigh = 0.02;
        private const double DefaultHighThreshold = 0.80;
        private const float LiveRowSampleWeight = 5.0f;
        private const float SyntheticCorpusSampleWeight = 1.0f;

        private static readonly string[] FeatureNamesV3 =
        {
            "stage_process_create", "stage_network", "stage_memory", "stage_image_load",
            "stage_file_create", "stage_file_delete", "stage_registry", "stage_canary",
            "stage_dotnet_etw", "stage_dns_query", "stage_proc_terminate_corr", "stage_other_evasion_or_script",
            "is_signed", "is_microsoft_signed", "is_thirdparty_signed", "file_missing_on_disk",
            "is_renamed_known_utility", "is_script_engine", "is_system_admin_lolbin", "is_core_windows_dir",
            "is_trusted_dir", "is_suspicious_staging_dir", "is_user_downloads_dir",
            "is_pe", "log_file_size", "section_count", "max_section_entropy", "has_overlay",
            "has_motw", "motw_zone_internet", "imp_memory_inject", "imp_cred_access",
            "imp_network_http", "imp_process_enum", "imp_anti_debug", "imp_crypto",
            "imp_process_control", "imp_ui_hook_lock", "risky_pe_import_count", "has_high_risk_pe_imports",
            "parent_is_signed", "parent_is_microsoft", "parent_is_vulnerable", "parent_is_staging_or_missing",
            "is_ppid_spoofed", "cmdline_len_log", "has_obfuscation_flags", "has_download_flags",
            "has_cli_defense_or_persist_flags", "integrity_level_ord",
            "has_registry_persistence", "is_registry_hijack_key", "is_self_referencing_persistence", "has_startup_persistence",
            "has_staging_exec_drop", "has_archive_staging", "has_evasion_delete", "file_create_rate_10s", "file_delete_rate_10s",
            "has_cross_process_terminate", "target_is_shell_or_session", "target_is_browser_or_cred",
            "mem_has_write_or_inject_mask", "mem_has_destructive_control_mask", "mem_has_unbacked_calltrace",
            "has_sideloaded_dll", "has_fileless_dotnet_or_script", "has_memory_tamper_history",
            "is_public_external_ip", "recent_dns_count", "has_suspicious_dns", "net_raw_ip_no_dns",
            "net_nonstandard_port", "net_unique_external_ips", "canary_hit_read", "canary_hit_tamper",
            "child_spawn_rate_60s", "has_discovery_burst", "has_inherited_parent_risk", "distinct_behavior_signals_count"
        };

        private static string MlDir = ResolveMlDir(Array.Empty<string>());
        private static string DefaultDatasetPath => Path.Combine(MlDir, "features_v3.jsonl");
        private static string DefaultHoldoutPath => Path.Combine(MlDir, "golden_holdout_v3.jsonl");
        private static string FeedbackPath => Path.Combine(MlDir, "operator_feedback.jsonl");
        private static string ModelOutPath => Path.Combine(MlDir, "caesar_l2_v3.onnx");
        private static string CandidateOutPath => Path.Combine(MlDir, "caesar_l2_v3.candidate.onnx");
        private static string MetaOutPath => Path.Combine(MlDir, "caesar_l2_v3.meta.json");
        private static string ArchiveDir => Path.Combine(MlDir, "Archive");

        private static readonly JsonSerializerOptions MetaJsonOptions = new() { WriteIndented = true };

        private static string ResolveMlDir(string[] args)
        {
            string? cliDir = GetOptionValue(args, "--ml-dir");
            if (!string.IsNullOrWhiteSpace(cliDir))
                return Path.GetFullPath(cliDir);

            string? envMl = Environment.GetEnvironmentVariable("CAESAR_ML_DIR");
            if (!string.IsNullOrWhiteSpace(envMl))
                return Path.GetFullPath(envMl);

            string? envBase = Environment.GetEnvironmentVariable("CAESAR_BASE_DIR");
            if (!string.IsNullOrWhiteSpace(envBase))
                return Path.Combine(Path.GetFullPath(envBase), "Ml");

            // Поднимаемся от бинарника (или CWD) к папке Ml в корне репозитория/инсталляции
            foreach (string start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
            {
                if (string.IsNullOrWhiteSpace(start)) continue;
                var dir = new DirectoryInfo(start);
                for (int depth = 0; depth < 8 && dir != null; depth++, dir = dir.Parent)
                {
                    if (string.Equals(dir.Name, "Ml", StringComparison.OrdinalIgnoreCase) &&
                        (File.Exists(Path.Combine(dir.FullName, "features_v3.jsonl")) ||
                         Directory.Exists(Path.Combine(dir.FullName, "CaesarMlTrainer"))))
                        return dir.FullName;

                    string candidate = Path.Combine(dir.FullName, "Ml");
                    if (Directory.Exists(candidate) &&
                        (File.Exists(Path.Combine(candidate, "features_v3.jsonl")) ||
                         Directory.Exists(Path.Combine(candidate, "CaesarMlTrainer"))))
                        return candidate;
                }
            }

            return Path.Combine(Directory.GetCurrentDirectory(), "Ml");
        }

        static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            MlDir = ResolveMlDir(args);

            if (args.Any(a => string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase) || string.Equals(a, "-h", StringComparison.OrdinalIgnoreCase)))
            {
                PrintUsage();
                return 0;
            }

            string datasetPath = GetOptionValue(args, "--dataset") ?? DefaultDatasetPath;
            string holdoutPath = GetOptionValue(args, "--holdout") ?? DefaultHoldoutPath;
            string? mergePath = GetOptionValue(args, "--merge");
            string? evalOnlyModel = GetOptionValue(args, "--eval-only");
            bool syncFeedback = args.Any(a => string.Equals(a, "--sync-feedback", StringComparison.OrdinalIgnoreCase));
            bool inspectUnlabeled = args.Any(a => string.Equals(a, "--inspect-unlabeled", StringComparison.OrdinalIgnoreCase));
            bool labelUnlabeled = args.Any(a => string.Equals(a, "--label-unlabeled", StringComparison.OrdinalIgnoreCase));
            bool noTrain = args.Any(a => string.Equals(a, "--no-train", StringComparison.OrdinalIgnoreCase));
            bool forcePromote = args.Any(a => string.Equals(a, "--force-promote", StringComparison.OrdinalIgnoreCase));
            bool overwriteLabels = args.Any(a => string.Equals(a, "--overwrite-labels", StringComparison.OrdinalIgnoreCase));

            if (!string.IsNullOrWhiteSpace(mergePath))
            {
                int mergeRc = MergeExternalDataset(mergePath, datasetPath);
                if (mergeRc != 0)
                    return mergeRc;
            }

            if (!string.IsNullOrWhiteSpace(evalOnlyModel))
            {
                return RunEvalOnly(evalOnlyModel, holdoutPath);
            }

            if (!File.Exists(datasetPath))
            {
                Console.Error.WriteLine($"[ML-ERR] Датасет не найден: {datasetPath}");
                return 1;
            }

            if (syncFeedback)
            {
                SyncOperatorFeedback(datasetPath, overwriteLabels);
            }

            if (inspectUnlabeled)
            {
                InspectUnlabeledRows(datasetPath);
                if (!labelUnlabeled && noTrain)
                    return 0;
            }

            if (labelUnlabeled)
            {
                if (!TryParseLabelOptions(args, out LabelFilterOptions opts, out string error))
                {
                    Console.Error.WriteLine($"[ML-ERR] {error}");
                    PrintUsage();
                    return 1;
                }

                ApplyFilteredLabels(datasetPath, opts);
                if (noTrain)
                    return 0;
            }

            if (noTrain || (inspectUnlabeled && !labelUnlabeled))
                return 0;

            return TrainAndExportWithQualityGate(datasetPath, holdoutPath, forcePromote);
        }

        private static void PrintUsage()
        {
            Console.WriteLine("Использование CaesarMlTrainer (Shadow v3, 80 признаков, GreyZone-only, Golden Holdout):");
            Console.WriteLine("  CaesarMlTrainer.exe                                 — 5-fold Group CV + калибровка + Golden Holdout Gate + ONNX v3");
            Console.WriteLine("  CaesarMlTrainer.exe --dataset <file.jsonl>          — путь к обучающему датасету (по умолчанию features_v3.jsonl)");
            Console.WriteLine("  CaesarMlTrainer.exe --holdout <file.jsonl>          — путь к Golden Holdout (по умолчанию golden_holdout_v3.jsonl)");
            Console.WriteLine("  CaesarMlTrainer.exe --eval-only <model.onnx>        — оценить ONNX-модель на Golden Holdout");
            Console.WriteLine("  CaesarMlTrainer.exe --inspect-unlabeled             — сводка неразмеченных (label=null) строк");
            Console.WriteLine("  CaesarMlTrainer.exe --merge <file.jsonl>            — слить кандидатов в --dataset");
            Console.WriteLine("  CaesarMlTrainer.exe --sync-feedback                 — перенести подтверждения из operator_feedback.jsonl");
            Console.WriteLine("  CaesarMlTrainer.exe --label-unlabeled --label <0|1> — разметить строки по фильтрам:");
            Console.WriteLine("      --process <a.exe,b.exe>       точное совпадение process_name");
            Console.WriteLine("      --process-suffix <_sim.exe>   суффикс process_name");
            Console.WriteLine("      --all-unlabeled               разметить все неразмеченные строки, подходящие под остальные фильтры");
            Console.WriteLine("      --family <tag>                записать мета-поле family для группировки K-Fold/Holdout");
            Console.WriteLine("      --rule / --exclude-rule / --trust / --from / --to / --overwrite-labels");
            Console.WriteLine("      --force-promote               разрешить замену модели при провале Gate (не использовать для продакшна)");
            Console.WriteLine("      --no-train                    выполнить служебные команды без запуска обучения");
        }

        private static string? GetOptionValue(string[] args, string flagName)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], flagName, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    return args[i + 1].Trim();
                if (args[i].StartsWith(flagName + "=", StringComparison.OrdinalIgnoreCase))
                    return args[i][(flagName.Length + 1)..].Trim();
            }
            return null;
        }

        private static int RunEvalOnly(string onnxPath, string holdoutPath)
        {
            if (!File.Exists(onnxPath))
            {
                Console.Error.WriteLine($"[EVAL-ERR] Модель не найдена: {onnxPath}");
                return 1;
            }
            if (!File.Exists(holdoutPath))
            {
                Console.Error.WriteLine($"[EVAL-ERR] Holdout не найден: {holdoutPath}");
                return 1;
            }

            List<DatasetItem> holdout = LoadGreyZoneLabeledRows(holdoutPath, out var stats);
            int livePos = holdout.Count(x => !IsSyntheticItem(x) && x.Row.Label);
            int liveNeg = holdout.Count(x => !IsSyntheticItem(x) && !x.Row.Label);
            Console.WriteLine($"[EVAL] Загружен holdout {holdoutPath}: GreyZone={holdout.Count} (pos={holdout.Count(x => x.Row.Label)}, neg={holdout.Count(x => !x.Row.Label)}; LIVE pos={livePos}, neg={liveNeg}), отфильтровано non-GreyZone={stats.SkippedNonGreyZone}");
            (ProbabilityCalibrator cal, double tHigh) = LoadCalibrationFromManifest(onnxPath);
            double[] rawProbs = PredictOnnxRawBatch(onnxPath, holdout);
            EvalMetrics metrics = EvaluateProbabilities(holdout, rawProbs, cal, tHigh, printDiagnostics: true);
            PrintEval("EVAL-ONLY (ALL)", metrics);
            EvalMetrics? liveMetrics = EvaluateSubset(holdout, rawProbs, cal, tHigh, x => !IsSyntheticItem(x), printDiagnostics: true);
            if (liveMetrics != null)
                PrintEval("EVAL-ONLY (LIVE ONLY)", liveMetrics);
            EvalMetrics? synthMetrics = EvaluateSubset(holdout, rawProbs, cal, tHigh, IsSyntheticItem, printDiagnostics: false);
            if (synthMetrics != null)
                PrintEval("EVAL-ONLY (SYNTHETIC ONLY)", synthMetrics);
            return 0;
        }

        private static int MergeExternalDataset(string sourcePath, string targetPath)
        {
            if (!File.Exists(sourcePath))
            {
                Console.Error.WriteLine($"[MERGE-ERR] Файл для слияния не найден: {sourcePath}");
                return 1;
            }

            string? dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);
            if (!File.Exists(targetPath))
                File.WriteAllText(targetPath, "", new UTF8Encoding(false));

            var existingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var existingLines = File.ReadAllLines(targetPath, Encoding.UTF8).Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
            var featureLabels = new Dictionary<string, int>(StringComparer.Ordinal);

            foreach (string raw in existingLines)
            {
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(raw);
                    JsonElement root = doc.RootElement;
                    string id = root.TryGetProperty("incident_id", out var idEl) ? idEl.GetString() ?? "" : "";
                    if (!string.IsNullOrWhiteSpace(id))
                        existingIds.Add(id);

                    if (root.TryGetProperty("label", out var lblEl) && lblEl.ValueKind == JsonValueKind.Number &&
                        TryBuildVectorSignature(root, out string sig))
                    {
                        featureLabels[sig] = lblEl.GetInt32();
                    }
                }
                catch (JsonException)
                {
                    // Пропускаем повреждённые строки при индексации.
                }
            }

            int added = 0, skippedDup = 0, skippedConflict = 0, skippedDim = 0;
            foreach (string raw in File.ReadLines(sourcePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(raw);
                    JsonElement root = doc.RootElement;

                    if (!root.TryGetProperty("features", out var featEl) || featEl.ValueKind != JsonValueKind.Array ||
                        featEl.GetArrayLength() != ExpectedFeatureCount)
                    {
                        skippedDim++;
                        continue;
                    }

                    string id = root.TryGetProperty("incident_id", out var idEl) ? idEl.GetString() ?? "" : "";
                    if (!string.IsNullOrWhiteSpace(id) && !existingIds.Add(id))
                    {
                        skippedDup++;
                        continue;
                    }

                    if (root.TryGetProperty("label", out var lblEl) && lblEl.ValueKind == JsonValueKind.Number &&
                        TryBuildVectorSignature(root, out string sig) &&
                        featureLabels.TryGetValue(sig, out int prevLbl) && prevLbl != lblEl.GetInt32())
                    {
                        skippedConflict++;
                        continue;
                    }

                    existingLines.Add(raw.Trim());
                    added++;
                }
                catch (JsonException)
                {
                    // Пропуск битой строки JSONL.
                }
            }

            string tmpPath = targetPath + ".tmp";
            File.WriteAllLines(tmpPath, existingLines, new UTF8Encoding(false));
            File.Move(tmpPath, targetPath, overwrite: true);

            Console.WriteLine($"[MERGE-OK] {sourcePath} -> {targetPath} | добавлено={added}, дублей={skippedDup}, конфликтов={skippedConflict}, неверная_dim={skippedDim}");
            return 0;
        }

        private static bool TryBuildVectorSignature(JsonElement root, out string signature)
        {
            signature = "";
            if (!root.TryGetProperty("features", out var featEl) || featEl.ValueKind != JsonValueKind.Array)
                return false;

            string ev = root.TryGetProperty("event_type", out var evEl) ? evEl.GetString() ?? "" : "";
            string rule = root.TryGetProperty("l1_rule", out var rEl) ? rEl.GetString() ?? "" : "";
            var sb = new StringBuilder(320);
            sb.Append(ev).Append('|').Append(rule);
            foreach (var v in featEl.EnumerateArray())
            {
                sb.Append('|').Append(v.GetSingle().ToString("R", CultureInfo.InvariantCulture));
            }
            signature = sb.ToString();
            return true;
        }

        private static void SyncOperatorFeedback(string datasetPath, bool overwriteExisting)
        {
            var feedbackSources = new List<string>();
            if (File.Exists(FeedbackPath))
                feedbackSources.Add(FeedbackPath);

            string prodFeedback = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "CaesarEDR", "Ml", "operator_feedback.jsonl");
            if (!string.Equals(prodFeedback, FeedbackPath, StringComparison.OrdinalIgnoreCase) && File.Exists(prodFeedback))
                feedbackSources.Add(prodFeedback);

            if (feedbackSources.Count == 0)
            {
                Console.WriteLine($"[FEEDBACK] Журнал {FeedbackPath} пока отсутствует — пропуск синхронизации.");
                return;
            }

            var feedbackByIncident = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var conflictedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string srcPath in feedbackSources)
            {
                IEnumerable<string> rawLines;
                try
                {
                    rawLines = File.ReadAllLines(srcPath, Encoding.UTF8);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    Console.WriteLine($"[FEEDBACK-WARN] Не удалось прочитать {srcPath}: {ex.Message}");
                    continue;
                }

                foreach (string raw in rawLines)
                {
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    try
                    {
                        using JsonDocument doc = JsonDocument.Parse(raw);
                        JsonElement root = doc.RootElement;
                        string id = root.TryGetProperty("incident_id", out var idEl) ? idEl.GetString() ?? "" : "";
                        string dec = root.TryGetProperty("decision", out var decEl) ? decEl.GetString() ?? "" : "";
                        if (string.IsNullOrWhiteSpace(id)) continue;

                        int? lbl = dec.ToUpperInvariant() switch
                        {
                            "BENIGN" => 0,
                            "MALICIOUS" => 1,
                            _ => null
                        };
                        if (!lbl.HasValue) continue;

                        if (feedbackByIncident.TryGetValue(id, out int existing) && existing != lbl.Value)
                            conflictedIds.Add(id);
                        else
                            feedbackByIncident[id] = lbl.Value;
                    }
                    catch (JsonException) { }
                }
            }

            foreach (string conflict in conflictedIds)
                feedbackByIncident.Remove(conflict);

            if (feedbackByIncident.Count == 0)
            {
                Console.WriteLine("[FEEDBACK] Нет новых однозначных решений оператора для синхронизации.");
                return;
            }

            string[] lines = File.ReadAllLines(datasetPath, Encoding.UTF8);
            var updated = new List<string>(lines.Length);
            int synced = 0;

            foreach (string rawLine in lines)
            {
                if (string.IsNullOrWhiteSpace(rawLine)) continue;
                JsonNode? node = JsonNode.Parse(rawLine);
                if (node is not JsonObject obj) continue;

                string id = obj["incident_id"]?.GetValue<string>() ?? "";
                JsonNode? existingLabel = obj["label"];
                bool hasLabel = existingLabel != null && existingLabel.GetValueKind() == JsonValueKind.Number;

                if ((!hasLabel || overwriteExisting) && feedbackByIncident.TryGetValue(id, out int fbLabel))
                {
                    obj["label"] = fbLabel;
                    synced++;
                }

                updated.Add(obj.ToJsonString());
            }

            string tmpPath = datasetPath + ".tmp";
            File.WriteAllLines(tmpPath, updated, new UTF8Encoding(false));
            File.Move(tmpPath, datasetPath, overwrite: true);

            Console.WriteLine($"[FEEDBACK-OK] Синхронизировано меток: {synced} (конфликтов пропущено: {conflictedIds.Count}).");
        }

        private static bool TryParseLabelOptions(string[] args, out LabelFilterOptions opts, out string error)
        {
            opts = new LabelFilterOptions();
            error = string.Empty;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--overwrite-labels", StringComparison.OrdinalIgnoreCase))
                {
                    opts.OverwriteExisting = true;
                    continue;
                }
                if (string.Equals(arg, "--all-unlabeled", StringComparison.OrdinalIgnoreCase))
                {
                    opts.MatchAllUnlabeled = true;
                    continue;
                }

                if (string.Equals(arg, "--label", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out int val) || (val != 0 && val != 1))
                    {
                        error = "Параметр --label должен быть 0 или 1.";
                        return false;
                    }
                    opts.TargetLabel = val;
                }
                else if (string.Equals(arg, "--process", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length) { error = "После --process нужно указать имя(имена) процессов."; return false; }
                    AddCsvValues(opts.Processes, args[++i]);
                }
                else if (string.Equals(arg, "--process-suffix", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1])) { error = "После --process-suffix нужно указать суффикс."; return false; }
                    opts.ProcessSuffix = args[++i].Trim();
                }
                else if (string.Equals(arg, "--family", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1])) { error = "После --family нужно указать имя семейства."; return false; }
                    opts.FamilyTag = args[++i].Trim();
                }
                else if (string.Equals(arg, "--rule", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length) { error = "После --rule нужно указать имя правила."; return false; }
                    AddCsvValues(opts.Rules, args[++i]);
                }
                else if (string.Equals(arg, "--exclude-rule", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length) { error = "После --exclude-rule нужно указать имя исключаемого правила."; return false; }
                    AddCsvValues(opts.ExcludedRules, args[++i]);
                }
                else if (string.Equals(arg, "--trust", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length) { error = "После --trust нужно указать trust_tier."; return false; }
                    AddCsvValues(opts.TrustTiers, args[++i]);
                }
                else if (string.Equals(arg, "--from", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || !DateTimeOffset.TryParse(args[++i], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset dt))
                    {
                        error = "Некорректный формат UTC-даты в --from.";
                        return false;
                    }
                    opts.FromUtc = dt.ToUniversalTime();
                }
                else if (string.Equals(arg, "--to", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || !DateTimeOffset.TryParse(args[++i], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset dt))
                    {
                        error = "Некорректный формат UTC-даты в --to.";
                        return false;
                    }
                    opts.ToUtc = dt.ToUniversalTime();
                }
            }

            if (opts.TargetLabel != 0 && opts.TargetLabel != 1)
            {
                error = "Для --label-unlabeled обязательно указать --label 0 или --label 1.";
                return false;
            }

            if (!opts.HasSelector)
            {
                error = "Нужно указать селектор: --process, --process-suffix или --all-unlabeled.";
                return false;
            }

            return true;
        }

        private static void AddCsvValues(HashSet<string> target, string csv)
        {
            foreach (string part in csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!string.IsNullOrWhiteSpace(part))
                    target.Add(part);
            }
        }

        private static void InspectUnlabeledRows(string datasetPath)
        {
            var groups = new Dictionary<string, (int Count, string MinTs, string MaxTs)>(StringComparer.OrdinalIgnoreCase);
            int total = 0, greyZone = 0, labeled0 = 0, labeled1 = 0, unlabeled = 0;

            foreach (string rawLine in File.ReadLines(datasetPath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(rawLine)) continue;
                total++;
                using JsonDocument doc = JsonDocument.Parse(rawLine);
                JsonElement root = doc.RootElement;

                string route = root.TryGetProperty("l1_route", out var rt) ? rt.GetString() ?? "" : "";
                if (string.Equals(route, "GreyZone", StringComparison.OrdinalIgnoreCase))
                    greyZone++;

                if (root.TryGetProperty("label", out JsonElement labelElem) && labelElem.ValueKind == JsonValueKind.Number)
                {
                    int v = labelElem.GetInt32();
                    if (v == 0) labeled0++;
                    else if (v == 1) labeled1++;
                    continue;
                }

                unlabeled++;
                string proc = root.TryGetProperty("process_name", out var p) ? p.GetString() ?? "" : "";
                string ev = root.TryGetProperty("event_type", out var e) ? e.GetString() ?? "" : "";
                string rule = root.TryGetProperty("l1_rule", out var r) ? r.GetString() ?? "" : "";
                string trust = root.TryGetProperty("trust_tier", out var t) ? t.GetString() ?? "" : "";
                string ts = root.TryGetProperty("timestamp_utc", out var tsEl) ? tsEl.GetString() ?? "" : "";

                string key = $"{proc} | {route} | {ev} | {rule} | {trust}";
                if (groups.TryGetValue(key, out var g))
                {
                    string minTs = string.CompareOrdinal(ts, g.MinTs) < 0 ? ts : g.MinTs;
                    string maxTs = string.CompareOrdinal(ts, g.MaxTs) > 0 ? ts : g.MaxTs;
                    groups[key] = (g.Count + 1, minTs, maxTs);
                }
                else
                {
                    groups[key] = (1, ts, ts);
                }
            }

            Console.WriteLine($"[INSPECT] {datasetPath} | Всего={total} (GreyZone={greyZone}) | label=0: {labeled0} | label=1: {labeled1} | без метки: {unlabeled}");
            if (groups.Count == 0)
            {
                Console.WriteLine("[INSPECT] Неразмеченных строк нет.");
                return;
            }

            Console.WriteLine("[INSPECT] Топ-30 групп неразмеченных строк:");
            foreach (var kv in groups.OrderByDescending(x => x.Value.Count).ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase).Take(30))
            {
                string minShort = kv.Value.MinTs.Length >= 19 ? kv.Value.MinTs[..19] : kv.Value.MinTs;
                string maxShort = kv.Value.MaxTs.Length >= 19 ? kv.Value.MaxTs[..19] : kv.Value.MaxTs;
                Console.WriteLine($"  {kv.Value.Count,4} | {kv.Key} | {minShort}..{maxShort}");
            }
        }

        private static void ApplyFilteredLabels(string datasetPath, LabelFilterOptions opts)
        {
            string[] lines = File.ReadAllLines(datasetPath, Encoding.UTF8);
            var updated = new List<string>(lines.Length);
            int matched = 0, alreadyLabeledSkipped = 0, unmatched = 0;

            foreach (string rawLine in lines)
            {
                if (string.IsNullOrWhiteSpace(rawLine)) continue;
                JsonNode? node = JsonNode.Parse(rawLine);
                if (node is not JsonObject obj) continue;

                JsonNode? existingLabel = obj["label"];
                bool hasLabel = existingLabel != null && existingLabel.GetValueKind() == JsonValueKind.Number;

                if (hasLabel && !opts.OverwriteExisting)
                {
                    alreadyLabeledSkipped++;
                    updated.Add(obj.ToJsonString());
                    continue;
                }

                string proc = obj["process_name"]?.GetValue<string>() ?? "";
                string rule = obj["l1_rule"]?.GetValue<string>() ?? "";
                string trust = obj["trust_tier"]?.GetValue<string>() ?? "";
                string tsRaw = obj["timestamp_utc"]?.GetValue<string>() ?? "";

                bool procMatches =
                    opts.MatchAllUnlabeled ||
                    (opts.Processes.Count > 0 && opts.Processes.Contains(proc)) ||
                    (!string.IsNullOrWhiteSpace(opts.ProcessSuffix) && proc.EndsWith(opts.ProcessSuffix, StringComparison.OrdinalIgnoreCase));

                bool ruleMatches = (opts.Rules.Count == 0 || opts.Rules.Contains(rule)) &&
                                   (opts.ExcludedRules.Count == 0 || !opts.ExcludedRules.Contains(rule));
                bool trustMatches = opts.TrustTiers.Count == 0 || opts.TrustTiers.Contains(trust);
                bool timeMatches = true;

                if (opts.FromUtc.HasValue || opts.ToUtc.HasValue)
                {
                    if (!DateTimeOffset.TryParse(tsRaw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset rowTs))
                    {
                        timeMatches = false;
                    }
                    else
                    {
                        rowTs = rowTs.ToUniversalTime();
                        if (opts.FromUtc.HasValue && rowTs < opts.FromUtc.Value) timeMatches = false;
                        if (opts.ToUtc.HasValue && rowTs > opts.ToUtc.Value) timeMatches = false;
                    }
                }

                if (procMatches && ruleMatches && trustMatches && timeMatches)
                {
                    obj["label"] = opts.TargetLabel;
                    if (!string.IsNullOrWhiteSpace(opts.FamilyTag))
                        obj["family"] = opts.FamilyTag;
                    matched++;
                }
                else
                {
                    unmatched++;
                }

                updated.Add(obj.ToJsonString());
            }

            string tmpPath = datasetPath + ".tmp";
            File.WriteAllLines(tmpPath, updated, new UTF8Encoding(false));
            File.Move(tmpPath, datasetPath, overwrite: true);

            Console.WriteLine($"[LABEL-OK] {datasetPath} (target={opts.TargetLabel}): обновлено={matched}, уже размечено={alreadyLabeledSkipped}, не совпало={unmatched}");
        }

        private static int TrainAndExportWithQualityGate(string datasetPath, string holdoutPath, bool forcePromote)
        {
            if (!File.Exists(holdoutPath))
            {
                Console.Error.WriteLine($"[ML-ERR] Фиксированный Golden Holdout не найден: {holdoutPath}");
                Console.Error.WriteLine("[ML-ERR] Честное обучение Shadow v3 требует независимого Golden Holdout (невидимые семейства).");
                return 1;
            }

            List<DatasetItem> holdoutItems = LoadGreyZoneLabeledRows(holdoutPath, out LoadStats holdoutStats);
            int holdoutPos = holdoutItems.Count(x => x.Row.Label);
            int holdoutNeg = holdoutItems.Count - holdoutPos;
            int holdoutLivePos = holdoutItems.Count(x => !IsSyntheticItem(x) && x.Row.Label);
            int holdoutLiveNeg = holdoutItems.Count(x => !IsSyntheticItem(x) && !x.Row.Label);
            Console.WriteLine(
                $"[HOLDOUT] Загружен {holdoutPath}: GreyZone={holdoutItems.Count} (benign={holdoutNeg}, attack={holdoutPos}; LIVE benign={holdoutLiveNeg}, LIVE attack={holdoutLivePos}; групп={holdoutItems.Select(x => x.GroupKey).Distinct(StringComparer.OrdinalIgnoreCase).Count()}) | отфильтровано non-GreyZone={holdoutStats.SkippedNonGreyZone}");
            if (holdoutLivePos == 0)
            {
                Console.WriteLine("[HOLDOUT-WARN] В Golden Holdout отсутствуют живые атаки (LIVE attack=0) — оценка может быть завышена синтетикой!");
            }

            if (holdoutPos < 10 || holdoutNeg < 10)
            {
                Console.Error.WriteLine("[ML-ERR] Слишком мало примеров в Golden Holdout (нужно минимум по 10 benign и attack в GreyZone).");
                return 2;
            }

            var holdoutIds = new HashSet<string>(holdoutItems.Select(x => x.IncidentId).Where(s => !string.IsNullOrWhiteSpace(s)), StringComparer.OrdinalIgnoreCase);
            var holdoutProcs = new HashSet<string>(holdoutItems.Select(x => x.ProcessName).Where(s => !string.IsNullOrWhiteSpace(s)), StringComparer.OrdinalIgnoreCase);
            var holdoutGroups = new HashSet<string>(holdoutItems.Select(x => x.GroupKey).Where(s => !string.IsNullOrWhiteSpace(s)), StringComparer.OrdinalIgnoreCase);

            List<DatasetItem> rawTrainItems = LoadGreyZoneLabeledRows(datasetPath, out LoadStats trainStats);
            Console.WriteLine(
                $"[ML] Загружен train {datasetPath}: GreyZone={rawTrainItems.Count} (benign={rawTrainItems.Count(x => !x.Row.Label)}, attack={rawTrainItems.Count(x => x.Row.Label)}) | отфильтровано non-GreyZone={trainStats.SkippedNonGreyZone}, unlabeled={trainStats.SkippedUnlabeled}, bad_dim={trainStats.SkippedBadDim}");

            // Строгая защита от утечки Golden Holdout в Train (по incident_id, process_name и family/GroupKey).
            var leakedProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var isolatedTrainItems = new List<DatasetItem>(rawTrainItems.Count);
            int strippedHoldoutLeaks = 0;
            foreach (DatasetItem item in rawTrainItems)
            {
                bool leaks = (!string.IsNullOrWhiteSpace(item.IncidentId) && holdoutIds.Contains(item.IncidentId)) ||
                             holdoutProcs.Contains(item.ProcessName) ||
                             holdoutGroups.Contains(item.GroupKey);
                if (leaks)
                {
                    strippedHoldoutLeaks++;
                    leakedProcs.Add(item.ProcessName);
                    continue;
                }
                isolatedTrainItems.Add(item);
            }

            if (strippedHoldoutLeaks > 0)
            {
                Console.WriteLine($"[ANTI-LEAK] Исключено из Train {strippedHoldoutLeaks} строк, пересекающихся с Golden Holdout ({string.Join(", ", leakedProcs.OrderBy(x => x).Take(10))}).");
            }

            // Контролируемое ограничение на (Label, GroupKey, EventType, Rule) против перекоса одним процессом
            var bucketCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var balancedItems = new List<DatasetItem>(isolatedTrainItems.Count);
            foreach (DatasetItem item in isolatedTrainItems)
            {
                string key = $"{(item.Row.Label ? 1 : 0)}|{item.GroupKey}|{item.EventType}|{item.Rule}";
                bucketCounts.TryGetValue(key, out int cur);
                if (cur >= MaxRowsPerGroupRuleBucket)
                    continue;
                bucketCounts[key] = cur + 1;
                balancedItems.Add(item);
            }

            int trainPos = balancedItems.Count(x => x.Row.Label);
            int trainNeg = balancedItems.Count - trainPos;
            int trainLivePos = balancedItems.Count(x => !IsSyntheticItem(x) && x.Row.Label);
            int trainLiveNeg = balancedItems.Count(x => !IsSyntheticItem(x) && !x.Row.Label);
            int liveWeightedRows = balancedItems.Count(x => x.Row.Weight > SyntheticCorpusSampleWeight + 0.01f);
            int uniqueGroups = balancedItems.Select(x => x.GroupKey).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            Console.WriteLine($"[ML] Обучающая выборка (GreyZone, Holdout-disjoint): всего={balancedItems.Count} (benign={trainNeg}, attack={trainPos}; LIVE benign={trainLiveNeg}, LIVE attack={trainLivePos}; живых/feedback x{LiveRowSampleWeight:F0}={liveWeightedRows}, групп={uniqueGroups})");

            AuditStaticProxyShortcuts(balancedItems, "TRAIN");
            AuditStaticProxyShortcuts(holdoutItems, "GOLDEN-HOLDOUT");

            if (trainPos < 30 || trainNeg < 30 || uniqueGroups < KFoldCount)
            {
                Console.Error.WriteLine($"[ML-ERR] Недостаточно данных/групп для {KFoldCount}-fold Stratified Group CV (pos={trainPos}, neg={trainNeg}, groups={uniqueGroups}).");
                return 2;
            }

            // 1. Stratified Group K-Fold (label-agnostic grouping: запрет утечки dual-use бинарников между train и val!)
            List<List<DatasetItem>> folds = BuildStratifiedGroupKFolds(balancedItems, KFoldCount);
            VerifyZeroDualUseLeakage(folds);

            var mlContext = new MLContext(seed: 42);
            var oofItems = new List<DatasetItem>(balancedItems.Count);
            var oofRawProbs = new List<double>(balancedItems.Count);
            var oofFoldIds = new List<int>(balancedItems.Count);

            Console.WriteLine($"[ML] Запуск {KFoldCount}-Fold Stratified Group CV (LightGBM v3, {ExpectedFeatureCount} признаков, L1/L2 регуляризация)...");
            Directory.CreateDirectory(MlDir);
            string tempFoldOnnx = Path.Combine(MlDir, "caesar_l2_v3.fold_tmp.onnx");

            try
            {
                for (int k = 0; k < KFoldCount; k++)
                {
                    List<DatasetItem> valFold = folds[k];
                    List<DatasetItem> trFold = new List<DatasetItem>(balancedItems.Count - valFold.Count);
                    for (int j = 0; j < KFoldCount; j++)
                    {
                        if (j != k) trFold.AddRange(folds[j]);
                    }

                    IDataView trData = mlContext.Data.LoadFromEnumerable(trFold.Select(x => x.Row));
                    ITransformer foldModel = CreateRegularizedLightGbmPipeline(mlContext, trFold).Fit(trData);
                    ExportOnnx(mlContext, foldModel, trData, tempFoldOnnx);

                    double[] foldProbs = PredictOnnxRawBatch(tempFoldOnnx, valFold);
                    EvalMetrics foldRawMetrics = EvaluateProbabilities(valFold, foldProbs, ProbabilityCalibrator.Identity, DefaultHighThreshold, printDiagnostics: false);
                    Console.WriteLine($"  [Fold {k + 1}/{KFoldCount}] n={valFold.Count} (pos={foldRawMetrics.PosCount}, neg={foldRawMetrics.NegCount}) | ROC-AUC={foldRawMetrics.RocAuc:F4} | PR-AUC={foldRawMetrics.PrAuc:F4} | Brier={foldRawMetrics.BrierScore:F4}");

                    for (int i = 0; i < valFold.Count; i++)
                    {
                        oofItems.Add(valFold[i]);
                        oofRawProbs.Add(foldProbs[i]);
                        oofFoldIds.Add(k);
                    }
                }
            }
            finally
            {
                try { if (File.Exists(tempFoldOnnx)) File.Delete(tempFoldOnnx); } catch (IOException) { }
            }

            double[] oofRawArray = oofRawProbs.ToArray();
            EvalMetrics oofRawMetrics = EvaluateProbabilities(oofItems, oofRawArray, ProbabilityCalibrator.Identity, DefaultHighThreshold, printDiagnostics: false);
            PrintEval("CV-OOF RAW", oofRawMetrics);

            // 2. Честный выбор калибратора (Raw vs Platt vs Isotonic) через вложенную кросс-валидацию по фолдам OOF
            (ProbabilityCalibrator chosenCalibrator, string calSummary, double rawBrier, double calBrier, double rawEce, double calEce) =
                SelectAndFitBestCalibrator(oofItems, oofRawArray, oofFoldIds, KFoldCount);
            Console.WriteLine($"[CALIBRATION] {calSummary}");

            // 3. Подбор порога T_high строго по откалиброванным OOF-предсказаниям (целевой FPR <= 0.01)
            (double tHigh, double tMedium) = SelectOperatingThresholds(oofItems, oofRawArray, chosenCalibrator);
            EvalMetrics oofCalMetrics = EvaluateProbabilities(oofItems, oofRawArray, chosenCalibrator, tHigh, printDiagnostics: false);
            PrintEval($"CV-OOF CALIBRATED ({chosenCalibrator.Method})", oofCalMetrics);
            Console.WriteLine($"[THRESHOLDS] Подобранные на OOF пороги: T_high={tHigh:F3}, T_medium={tMedium:F3}");

            // 4. Обучение финального Challenger на 100% Holdout-disjoint обучающей выборки
            IDataView fullTrainData = mlContext.Data.LoadFromEnumerable(balancedItems.Select(x => x.Row));
            ITransformer finalModel = CreateRegularizedLightGbmPipeline(mlContext, balancedItems).Fit(fullTrainData);
            ExportOnnx(mlContext, finalModel, fullTrainData, CandidateOutPath);

            // 5. Честная оценка Challenger (и Champion, если он v3) на фиксированном Golden Holdout
            double[] candHoldoutRaw = PredictOnnxRawBatch(CandidateOutPath, holdoutItems);
            EvalMetrics candHoldoutMetrics = EvaluateProbabilities(holdoutItems, candHoldoutRaw, chosenCalibrator, tHigh, printDiagnostics: true);
            PrintEval("CHALLENGER (GOLDEN HOLDOUT - ALL)", candHoldoutMetrics);

            EvalMetrics? candLiveHoldoutMetrics = EvaluateSubset(holdoutItems, candHoldoutRaw, chosenCalibrator, tHigh, x => !IsSyntheticItem(x), printDiagnostics: true);
            if (candLiveHoldoutMetrics != null)
                PrintEval("CHALLENGER (GOLDEN HOLDOUT - LIVE ONLY)", candLiveHoldoutMetrics);

            EvalMetrics? candSynthHoldoutMetrics = EvaluateSubset(holdoutItems, candHoldoutRaw, chosenCalibrator, tHigh, IsSyntheticItem, printDiagnostics: false);
            if (candSynthHoldoutMetrics != null)
                PrintEval("CHALLENGER (GOLDEN HOLDOUT - SYNTHETIC)", candSynthHoldoutMetrics);

            var topImportances = ComputeAndPrintPermutationImportances(CandidateOutPath, holdoutItems, candHoldoutRaw, chosenCalibrator, topK: 15);

            EvalMetrics? champHoldoutMetrics = null;
            if (File.Exists(ModelOutPath))
            {
                (ProbabilityCalibrator champCal, double champTHigh) = LoadCalibrationFromManifest(ModelOutPath);
                double[] champHoldoutRaw = PredictOnnxRawBatch(ModelOutPath, holdoutItems);
                champHoldoutMetrics = EvaluateProbabilities(holdoutItems, champHoldoutRaw, champCal, champTHigh, printDiagnostics: false);
                PrintEval("CHAMPION v3 (GOLDEN HOLDOUT - ALL)", champHoldoutMetrics);
            }

            // Обобщённая проверка FP по ВСЕМ живым benign-процессам в Holdout (без хардкода имён программ)
            int liveBenignFp = CountLiveBenignFalsePositives(holdoutItems, candHoldoutRaw, chosenCalibrator, tHigh, out string liveBenignFpSummary);
            Console.WriteLine($"[HOLDOUT-CHECK] FP на живых benign-процессах @ T_high={tHigh:F3}: {liveBenignFp} ({liveBenignFpSummary})");

            // 6. Quality Gate строго на Golden Holdout (Phase 6 DoD + Live Gate v3.2)
            var gateFailures = new List<string>();
            if (candHoldoutMetrics.PrAuc < GateMinPrAuc)
                gateFailures.Add($"Golden Holdout PR-AUC {candHoldoutMetrics.PrAuc:F4} < {GateMinPrAuc:F2}");
            if (candHoldoutMetrics.RecallAtHigh < GateMinRecallAtHigh)
                gateFailures.Add($"Golden Holdout Recall@{tHigh:F3} {candHoldoutMetrics.RecallAtHigh:F4} < {GateMinRecallAtHigh:F2}");
            if (candHoldoutMetrics.FprAtHigh > GateMaxFprAtHigh)
                gateFailures.Add($"Golden Holdout FPR@{tHigh:F3} {candHoldoutMetrics.FprAtHigh:F4} > {GateMaxFprAtHigh:F2}");

            if (candLiveHoldoutMetrics != null && candLiveHoldoutMetrics.PosCount >= 5 && candLiveHoldoutMetrics.NegCount >= 10)
            {
                if (candLiveHoldoutMetrics.PrAuc < GateLiveMinPrAuc)
                    gateFailures.Add($"LIVE Holdout PR-AUC {candLiveHoldoutMetrics.PrAuc:F4} < {GateLiveMinPrAuc:F2}");
                if (candLiveHoldoutMetrics.RecallAt050 < GateLiveMinRecallAt050)
                    gateFailures.Add($"LIVE Holdout Recall@0.50 {candLiveHoldoutMetrics.RecallAt050:F4} < {GateLiveMinRecallAt050:F2}");
                if (candLiveHoldoutMetrics.FprAtHigh > GateLiveMaxFprAtHigh)
                    gateFailures.Add($"LIVE Holdout FPR@{tHigh:F3} {candLiveHoldoutMetrics.FprAtHigh:F4} > {GateLiveMaxFprAtHigh:F2}");
            }

            if (champHoldoutMetrics != null)
            {
                if (candHoldoutMetrics.PrAuc + 0.01 < champHoldoutMetrics.PrAuc)
                    gateFailures.Add($"Регрессия PR-AUC против Champion ({candHoldoutMetrics.PrAuc:F4} < {champHoldoutMetrics.PrAuc:F4})");
                if (candHoldoutMetrics.FprAtHigh - 0.01 > champHoldoutMetrics.FprAtHigh)
                    gateFailures.Add($"Регрессия FPR против Champion ({candHoldoutMetrics.FprAtHigh:F4} > {champHoldoutMetrics.FprAtHigh:F4})");
            }

            bool passedGate = gateFailures.Count == 0;
            if (!passedGate && !forcePromote)
            {
                Console.Error.WriteLine("[GATE-REJECTED] Challenger НЕ прошёл Golden Holdout Quality Gate:");
                foreach (string reason in gateFailures)
                    Console.Error.WriteLine($"  - {reason}");
                try { File.Delete(CandidateOutPath); } catch (IOException) { }
                return 3;
            }

            if (File.Exists(ModelOutPath))
            {
                Directory.CreateDirectory(ArchiveDir);
                string archivePath = Path.Combine(ArchiveDir, $"caesar_l2_v3_{DateTime.UtcNow:yyyyMMdd_HHmmss}.onnx");
                File.Copy(ModelOutPath, archivePath, overwrite: true);
                Console.WriteLine($"[ARCHIVE] Предыдущая v3-модель сохранена: {archivePath}");
            }

            File.Move(CandidateOutPath, ModelOutPath, overwrite: true);
            string onnxSha256 = ComputeFileSha256(ModelOutPath);
            long onnxSize = new FileInfo(ModelOutPath).Length;

            object calibrationManifest = chosenCalibrator.Method switch
            {
                CalibrationMethod.Platt => new
                {
                    method = "platt",
                    a = Math.Round(chosenCalibrator.PlattA, 6),
                    b = Math.Round(chosenCalibrator.PlattB, 6),
                    raw_brier = Math.Round(rawBrier, 6),
                    cal_brier = Math.Round(calBrier, 6),
                    raw_ece = Math.Round(rawEce, 6),
                    cal_ece = Math.Round(calEce, 6)
                },
                CalibrationMethod.Isotonic => new
                {
                    method = "isotonic",
                    x = chosenCalibrator.IsotonicX.Select(v => Math.Round(v, 6)).ToArray(),
                    y = chosenCalibrator.IsotonicY.Select(v => Math.Round(v, 6)).ToArray(),
                    raw_brier = Math.Round(rawBrier, 6),
                    cal_brier = Math.Round(calBrier, 6),
                    raw_ece = Math.Round(rawEce, 6),
                    cal_ece = Math.Round(calEce, 6)
                },
                _ => new
                {
                    method = "none",
                    raw_brier = Math.Round(rawBrier, 6),
                    cal_brier = Math.Round(calBrier, 6),
                    raw_ece = Math.Round(rawEce, 6),
                    cal_ece = Math.Round(calEce, 6)
                }
            };

            var metaObj = new
            {
                model_version = "caesar_l2_v3",
                schema_version = SchemaVersion,
                feature_count = ExpectedFeatureCount,
                trained_at_utc = DateTime.UtcNow.ToString("O"),
                onnx_sha256 = onnxSha256,
                onnx_size_bytes = onnxSize,
                promoted = true,
                forced_promote = !passedGate && forcePromote,
                thresholds = new
                {
                    t_high = Math.Round(tHigh, 4),
                    t_medium = Math.Round(tMedium, 4)
                },
                calibration = calibrationManifest,
                gate_thresholds = new
                {
                    min_pr_auc = GateMinPrAuc,
                    min_recall_at_high = GateMinRecallAtHigh,
                    max_fpr_at_high = GateMaxFprAtHigh
                },
                dataset = new
                {
                    train_greyzone_total = balancedItems.Count,
                    train_benign = trainNeg,
                    train_attack = trainPos,
                    train_live_benign = trainLiveNeg,
                    train_live_attack = trainLivePos,
                    train_groups = uniqueGroups,
                    stripped_holdout_leaks = strippedHoldoutLeaks,
                    holdout_greyzone_total = holdoutItems.Count,
                    holdout_benign = holdoutNeg,
                    holdout_attack = holdoutPos,
                    holdout_live_benign = holdoutLiveNeg,
                    holdout_live_attack = holdoutLivePos,
                    holdout_groups = holdoutGroups.Count
                },
                top_feature_importances = topImportances,
                cv_oof_calibrated = oofCalMetrics,
                challenger_golden_holdout = candHoldoutMetrics,
                challenger_live_holdout = candLiveHoldoutMetrics,
                challenger_synthetic_holdout = candSynthHoldoutMetrics,
                champion_golden_holdout = champHoldoutMetrics
            };

            string metaTmp = MetaOutPath + ".tmp";
            File.WriteAllText(metaTmp, JsonSerializer.Serialize(metaObj, MetaJsonOptions), new UTF8Encoding(false));
            File.Move(metaTmp, MetaOutPath, overwrite: true);

            Console.WriteLine($"[ML-OK] ONNX-модель v3 прошла Quality Gate и сохранена: {ModelOutPath} ({onnxSize} байт, SHA256={onnxSha256[..12]}...)");
            Console.WriteLine($"[ML-OK] Манифест записан: {MetaOutPath}");
            return 0;
        }

        private static IEstimator<ITransformer> CreateRegularizedLightGbmPipeline(MLContext mlContext, List<DatasetItem> trainItems)
        {
            int minLeaf = Math.Clamp(trainItems.Count / 120, 8, 25);
            var boosterOptions = new GradientBooster.Options
            {
                L2Regularization = 2.0,
                L1Regularization = 0.5,
                SubsampleFraction = 0.8,
                SubsampleFrequency = 1,
                FeatureFraction = 0.75,
                MaximumTreeDepth = 6
            };

            var options = new LightGbmBinaryTrainer.Options
            {
                LabelColumnName = nameof(FeatureRowInput.Label),
                FeatureColumnName = nameof(FeatureRowInput.Features),
                ExampleWeightColumnName = nameof(FeatureRowInput.Weight),
                Booster = boosterOptions,
                NumberOfIterations = 180,
                NumberOfLeaves = 15,
                MinimumExampleCountPerLeaf = minLeaf,
                LearningRate = 0.04,
                UnbalancedSets = false,
                NumberOfThreads = 2,
                Seed = 42
            };

            return mlContext.BinaryClassification.Trainers.LightGbm(options);
        }

        private static void ExportOnnx(MLContext mlContext, ITransformer model, IDataView sampleData, string outPath)
        {
            IDataView featuresOnly = mlContext.Transforms.DropColumns(
                nameof(FeatureRowInput.Label),
                nameof(FeatureRowInput.Weight)).Fit(sampleData).Transform(sampleData);
            using var fs = File.Create(outPath);
            mlContext.Model.ConvertToOnnx(model, featuresOnly, fs);
        }

        private static List<List<DatasetItem>> BuildStratifiedGroupKFolds(List<DatasetItem> items, int k)
        {
            // Label-agnostic группировка: КАЖДЫЙ GroupKey (и каждый process_name, включая dual-use бинарники!)
            // попадает целиком ровно в один фолд, даже если у него есть и benign, и attack строки.
            var groups = items
                .GroupBy(x => x.GroupKey, StringComparer.OrdinalIgnoreCase)
                .Select(g => new
                {
                    Key = g.Key,
                    Items = g.ToList(),
                    Pos = g.Count(x => x.Row.Label),
                    Neg = g.Count(x => !x.Row.Label),
                    Total = g.Count()
                })
                .OrderByDescending(g => g.Pos > 0 && g.Neg > 0 ? 1 : 0) // Сначала dual-use группы
                .ThenByDescending(g => g.Total)
                .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var folds = Enumerable.Range(0, k).Select(_ => new List<DatasetItem>()).ToList();
            int[] foldPos = new int[k];
            int[] foldNeg = new int[k];

            double totalPos = Math.Max(1.0, items.Count(x => x.Row.Label));
            double totalNeg = Math.Max(1.0, items.Count(x => !x.Row.Label));
            double targetPosPerFold = totalPos / k;
            double targetNegPerFold = totalNeg / k;

            foreach (var grp in groups)
            {
                int bestFold = 0;
                double bestCost = double.MaxValue;
                for (int f = 0; f < k; f++)
                {
                    double pAfter = (foldPos[f] + grp.Pos) / targetPosPerFold;
                    double nAfter = (foldNeg[f] + grp.Neg) / targetNegPerFold;
                    // Минимизируем перекос по обоим классам одновременно
                    double cost = (pAfter * pAfter) + (nAfter * nAfter);
                    if (cost < bestCost)
                    {
                        bestCost = cost;
                        bestFold = f;
                    }
                }

                folds[bestFold].AddRange(grp.Items);
                foldPos[bestFold] += grp.Pos;
                foldNeg[bestFold] += grp.Neg;
            }

            return folds;
        }

        private static void VerifyZeroDualUseLeakage(List<List<DatasetItem>> folds)
        {
            var seenGroups = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var seenProcs = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            for (int f = 0; f < folds.Count; f++)
            {
                foreach (string g in folds[f].Select(x => x.GroupKey).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (seenGroups.TryGetValue(g, out int prevFold))
                        throw new InvalidOperationException($"[LEAK-ASSERT] GroupKey '{g}' обнаружен в фолдах {prevFold} и {f}!");
                    seenGroups[g] = f;
                }

                foreach (string p in folds[f].Select(x => x.ProcessName).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (seenProcs.TryGetValue(p, out int prevFold))
                        throw new InvalidOperationException($"[LEAK-ASSERT] Dual-use процесс '{p}' протёк между фолдами {prevFold} и {f}!");
                    seenProcs[p] = f;
                }
            }
        }

        private static (ProbabilityCalibrator Calibrator, string Summary, double RawBrier, double CalBrier, double RawEce, double CalEce)
            SelectAndFitBestCalibrator(
                List<DatasetItem> oofItems,
                double[] oofRawProbs,
                List<int> oofFoldIds,
                int k)
        {
            int n = oofItems.Count;
            bool[] y = oofItems.Select(x => x.Row.Label).ToArray();

            // Вложенная оценка калибраторов по фолдам OOF (fit на K-1 фолдах, eval на k-м фолде),
            // чтобы выбор между Raw / Platt / Isotonic был честным и без переобучения.
            double[] nestedPlatt = new double[n];
            double[] nestedIso = new double[n];

            for (int fold = 0; fold < k; fold++)
            {
                var trIdx = new List<int>(n);
                var valIdx = new List<int>(n / k + 1);
                for (int i = 0; i < n; i++)
                {
                    if (oofFoldIds[i] == fold) valIdx.Add(i);
                    else trIdx.Add(i);
                }

                double[] trP = trIdx.Select(i => oofRawProbs[i]).ToArray();
                bool[] trY = trIdx.Select(i => y[i]).ToArray();

                ProbabilityCalibrator plattFold = FitPlattScaling(trP, trY);
                ProbabilityCalibrator isoFold = FitIsotonicPava(trP, trY);

                foreach (int idx in valIdx)
                {
                    nestedPlatt[idx] = plattFold.Apply(oofRawProbs[idx]);
                    nestedIso[idx] = isoFold.Apply(oofRawProbs[idx]);
                }
            }

            double rawBrier = ComputeBrierScore(y, oofRawProbs);
            double plattBrier = ComputeBrierScore(y, nestedPlatt);
            double isoBrier = ComputeBrierScore(y, nestedIso);

            double rawLogLoss = ComputeLogLoss(y, oofRawProbs);
            double plattLogLoss = ComputeLogLoss(y, nestedPlatt);
            double isoLogLoss = ComputeLogLoss(y, nestedIso);

            double rawEce = ComputeEce(y, oofRawProbs);
            double plattEce = ComputeEce(y, nestedPlatt);
            double isoEce = ComputeEce(y, nestedIso);

            // Предпочитаем Platt, если он не хуже Raw и близок к Isotonic (гладкая монотонная калибровка),
            // или Isotonic, если он заметно выигрывает по nested Brier и LogLoss.
            if (isoBrier + 0.002 < plattBrier && isoLogLoss < plattLogLoss && isoBrier < rawBrier)
            {
                ProbabilityCalibrator finalIso = FitIsotonicPava(oofRawProbs, y);
                string summary = $"Выбран Isotonic (PAVA, knots={finalIso.IsotonicX.Length}): Brier {rawBrier:F4}->{isoBrier:F4}, LogLoss {rawLogLoss:F4}->{isoLogLoss:F4}, ECE {rawEce:F4}->{isoEce:F4}";
                return (finalIso, summary, rawBrier, isoBrier, rawEce, isoEce);
            }

            if (plattBrier <= rawBrier + 0.001 && plattLogLoss <= rawLogLoss + 0.005)
            {
                ProbabilityCalibrator finalPlatt = FitPlattScaling(oofRawProbs, y);
                string summary = $"Выбран Platt (a={finalPlatt.PlattA:F4}, b={finalPlatt.PlattB:F4}): Brier {rawBrier:F4}->{plattBrier:F4}, LogLoss {rawLogLoss:F4}->{plattLogLoss:F4}, ECE {rawEce:F4}->{plattEce:F4}";
                return (finalPlatt, summary, rawBrier, plattBrier, rawEce, plattEce);
            }

            string rawSummary = $"Оставлена исходная калибровка (Raw лучше на nested OOF): Raw Brier={rawBrier:F4} (Platt={plattBrier:F4}, Iso={isoBrier:F4}), ECE={rawEce:F4}";
            return (ProbabilityCalibrator.Identity, rawSummary, rawBrier, rawBrier, rawEce, rawEce);
        }

        private static ProbabilityCalibrator FitPlattScaling(double[] rawProbs, bool[] labels)
        {
            int n = rawProbs.Length;
            int nPos = labels.Count(x => x);
            int nNeg = n - nPos;
            if (nPos == 0 || nNeg == 0)
                return ProbabilityCalibrator.Identity;

            double tPos = (nPos + 1.0) / (nPos + 2.0);
            double tNeg = 1.0 / (nNeg + 2.0);

            double[] logits = new double[n];
            double[] targets = new double[n];
            for (int i = 0; i < n; i++)
            {
                double p = Math.Clamp(rawProbs[i], 1e-6, 1.0 - 1e-6);
                logits[i] = Math.Log(p / (1.0 - p));
                targets[i] = labels[i] ? tPos : tNeg;
            }

            // Демпфированный Newton-Raphson с L2-регуляризацией вокруг (a=1, b=0)
            double a = 1.0;
            double b = 0.0;
            const double l2Reg = 1e-3;

            for (int iter = 0; iter < 50; iter++)
            {
                double gA = l2Reg * (a - 1.0);
                double gB = l2Reg * b;
                double hAA = l2Reg;
                double hBB = l2Reg;
                double hAB = 0.0;

                for (int i = 0; i < n; i++)
                {
                    double z = Math.Clamp(a * logits[i] + b, -30.0, 30.0);
                    double q = 1.0 / (1.0 + Math.Exp(-z));
                    double diff = q - targets[i];
                    double w = Math.Max(q * (1.0 - q), 1e-9);

                    gA += diff * logits[i];
                    gB += diff;
                    hAA += w * logits[i] * logits[i];
                    hBB += w;
                    hAB += w * logits[i];
                }

                double det = hAA * hBB - hAB * hAB;
                if (Math.Abs(det) < 1e-12)
                    break;

                double stepA = (hBB * gA - hAB * gB) / det;
                double stepB = (-hAB * gA + hAA * gB) / det;

                // Ограничиваем шаг и гарантируем монотонность (a > 0.05)
                a = Math.Clamp(a - stepA, 0.05, 10.0);
                b = Math.Clamp(b - stepB, -10.0, 10.0);

                if (Math.Abs(stepA) < 1e-7 && Math.Abs(stepB) < 1e-7)
                    break;
            }

            return new ProbabilityCalibrator(CalibrationMethod.Platt, a, b, Array.Empty<double>(), Array.Empty<double>());
        }

        private static ProbabilityCalibrator FitIsotonicPava(double[] rawProbs, bool[] labels)
        {
            int n = rawProbs.Length;
            if (n < 4)
                return ProbabilityCalibrator.Identity;

            var ordered = Enumerable.Range(0, n)
                .Select(i => (X: Math.Clamp(rawProbs[i], 1e-6, 1.0 - 1e-6), Y: labels[i] ? 1.0 : 0.0))
                .GroupBy(t => Math.Round(t.X, 7))
                .OrderBy(g => g.Key)
                .Select(g => (MinX: g.Min(t => t.X), MaxX: g.Max(t => t.X), SumY: g.Sum(t => t.Y), Weight: (double)g.Count()))
                .ToList();

            var blocks = new List<(double MinX, double MaxX, double SumY, double Weight)>(ordered.Count);
            foreach (var item in ordered)
            {
                blocks.Add(item);
                while (blocks.Count >= 2)
                {
                    var last = blocks[^1];
                    var prev = blocks[^2];
                    if (prev.SumY / prev.Weight > last.SumY / last.Weight)
                    {
                        blocks[^2] = (prev.MinX, last.MaxX, prev.SumY + last.SumY, prev.Weight + last.Weight);
                        blocks.RemoveAt(blocks.Count - 1);
                    }
                    else
                    {
                        break;
                    }
                }
            }

            var xs = new List<double>(blocks.Count + 2);
            var ys = new List<double>(blocks.Count + 2);
            for (int i = 0; i < blocks.Count; i++)
            {
                double midX = 0.5 * (blocks[i].MinX + blocks[i].MaxX);
                // Сглаживаем крайние значения (Laplace) для конечного LogLoss
                double valY = Math.Clamp((blocks[i].SumY + 0.5) / (blocks[i].Weight + 1.0), 0.001, 0.999);
                if (xs.Count == 0 || midX > xs[^1] + 1e-9)
                {
                    xs.Add(midX);
                    ys.Add(valY);
                }
            }

            if (xs.Count < 2)
                return ProbabilityCalibrator.Identity;

            return new ProbabilityCalibrator(CalibrationMethod.Isotonic, 1.0, 0.0, xs.ToArray(), ys.ToArray());
        }

        private static (double HighThreshold, double MediumThreshold) SelectOperatingThresholds(
            List<DatasetItem> oofItems,
            double[] oofRawProbs,
            ProbabilityCalibrator calibrator)
        {
            double[] calProbs = oofRawProbs.Select(calibrator.Apply).ToArray();
            int totalPos = oofItems.Count(x => x.Row.Label);
            int totalNeg = oofItems.Count - totalPos;
            if (totalPos == 0 || totalNeg == 0)
                return (DefaultHighThreshold, 0.45);

            // Ищем наименьший порог в [0.75, 0.92], обеспечивающий FPR <= 0.01 на OOF
            // (пол 0.75 даёт запас безопасности против FP в SoftQuarantine на невидимом легитимном ПО).
            double bestThr = 0.80;
            double bestRecall = -1.0;
            bool foundValid = false;

            for (int step = 75; step <= 92; step++)
            {
                double thr = step / 100.0;
                int tp = 0, fp = 0;
                for (int i = 0; i < oofItems.Count; i++)
                {
                    if (calProbs[i] >= thr)
                    {
                        if (oofItems[i].Row.Label) tp++;
                        else fp++;
                    }
                }

                double fpr = (double)fp / totalNeg;
                double recall = (double)tp / totalPos;
                if (fpr <= GateMaxFprAtHigh)
                {
                    if (!foundValid || recall > bestRecall + 1e-9 || (Math.Abs(recall - bestRecall) <= 1e-9 && Math.Abs(thr - 0.80) < Math.Abs(bestThr - 0.80)))
                    {
                        foundValid = true;
                        bestRecall = recall;
                        bestThr = thr;
                    }
                }
            }

            double tHigh = foundValid ? bestThr : 0.85;
            double tMed = Math.Clamp(Math.Round(tHigh * 0.55, 2), 0.35, tHigh - 0.15);
            return (tHigh, tMed);
        }

        private static double[] PredictOnnxRawBatch(string onnxPath, List<DatasetItem> items)
        {
            using var opts = new SessionOptions { IntraOpNumThreads = 2, InterOpNumThreads = 1 };
            using var session = new InferenceSession(onnxPath, opts);

            string inputName = session.InputMetadata.Keys.First(k =>
                k.Contains("feature", StringComparison.OrdinalIgnoreCase) ||
                k.Contains("input", StringComparison.OrdinalIgnoreCase));
            string[] probOutputs = session.OutputMetadata.Keys.Where(k => k.Contains("prob", StringComparison.OrdinalIgnoreCase)).ToArray();

            var probs = new double[items.Count];
            for (int i = 0; i < items.Count; i++)
            {
                probs[i] = Math.Clamp(RunSingle(session, inputName, probOutputs, items[i].Row.Features), 0.0, 1.0);
            }
            return probs;
        }

        private static EvalMetrics EvaluateProbabilities(
            List<DatasetItem> items,
            double[] rawProbs,
            ProbabilityCalibrator calibrator,
            double highThreshold,
            bool printDiagnostics)
        {
            var scored = new List<(bool Label, double Prob)>(items.Count);
            bool[] yArr = new bool[items.Count];
            double[] pArr = new double[items.Count];

            var falseNegs = new List<string>();
            var falsePos = new List<string>();
            int tp050 = 0, fp050 = 0;
            int tpHigh = 0, fpHigh = 0, fnHigh = 0;

            for (int i = 0; i < items.Count; i++)
            {
                double p = Math.Clamp(calibrator.Apply(rawProbs[i]), 0.0, 1.0);
                bool y = items[i].Row.Label;
                yArr[i] = y;
                pArr[i] = p;
                scored.Add((y, p));

                if (p >= 0.50) { if (y) tp050++; else fp050++; }

                if (p >= highThreshold)
                {
                    if (y) tpHigh++;
                    else
                    {
                        fpHigh++;
                        if (printDiagnostics)
                            falsePos.Add($"{items[i].ProcessName} [{items[i].GroupKey}] | {items[i].EventType} | {items[i].Rule} -> p={p:F4} (raw={rawProbs[i]:F4})");
                    }
                }
                else if (y)
                {
                    fnHigh++;
                    if (printDiagnostics)
                        falseNegs.Add($"{items[i].ProcessName} [{items[i].GroupKey}] | {items[i].EventType} | {items[i].Rule} -> p={p:F4} (raw={rawProbs[i]:F4})");
                }
            }

            int pos = yArr.Count(x => x);
            int neg = yArr.Length - pos;

            double precision050 = (tp050 + fp050) > 0 ? (double)tp050 / (tp050 + fp050) : 0.0;
            double recall050 = pos > 0 ? (double)tp050 / pos : 0.0;
            double fpr050 = neg > 0 ? (double)fp050 / neg : 0.0;
            double f1050 = (precision050 + recall050) > 0 ? 2.0 * precision050 * recall050 / (precision050 + recall050) : 0.0;

            double recallHigh = pos > 0 ? (double)tpHigh / pos : 0.0;
            double fprHigh = neg > 0 ? (double)fpHigh / neg : 0.0;

            double rocAuc = ComputeRocAucTieSafe(scored, pos, neg);
            double prAuc = ComputePrAucTieSafe(scored, pos);
            double brier = ComputeBrierScore(yArr, pArr);
            double logLoss = ComputeLogLoss(yArr, pArr);
            double ece = ComputeEce(yArr, pArr);

            if (printDiagnostics)
            {
                var posProbs = scored.Where(x => x.Label).Select(x => x.Prob).OrderBy(x => x).ToList();
                var negProbs = scored.Where(x => !x.Label).Select(x => x.Prob).OrderByDescending(x => x).ToList();
                Console.WriteLine($"[DIAG] Min5 attack probs: {string.Join(", ", posProbs.Take(5).Select(p => p.ToString("F4")))}");
                Console.WriteLine($"[DIAG] Max5 benign probs: {string.Join(", ", negProbs.Take(5).Select(p => p.ToString("F4")))}");
                foreach (var grp in falseNegs.GroupBy(x => x).OrderByDescending(g => g.Count()).Take(15))
                    Console.WriteLine($"[DIAG-FN x{grp.Count()}] {grp.Key}");
                foreach (var grp in falsePos.GroupBy(x => x).OrderByDescending(g => g.Count()).Take(15))
                    Console.WriteLine($"[DIAG-FP x{grp.Count()}] {grp.Key}");
            }

            return new EvalMetrics(
                items.Count, pos, neg, highThreshold, rocAuc, prAuc, brier, logLoss, ece,
                f1050, recall050, fpr050, recallHigh, fprHigh, tpHigh, fpHigh, fnHigh);
        }

        private static bool IsSyntheticItem(DatasetItem item) =>
            item.IncidentId.StartsWith("CORPUS_", StringComparison.OrdinalIgnoreCase);

        private static EvalMetrics? EvaluateSubset(
            List<DatasetItem> items,
            double[] rawProbs,
            ProbabilityCalibrator cal,
            double highThreshold,
            Func<DatasetItem, bool> predicate,
            bool printDiagnostics)
        {
            var subItems = new List<DatasetItem>();
            var subProbs = new List<double>();
            for (int i = 0; i < items.Count; i++)
            {
                if (predicate(items[i]))
                {
                    subItems.Add(items[i]);
                    subProbs.Add(rawProbs[i]);
                }
            }

            if (subItems.Count == 0)
                return null;

            return EvaluateProbabilities(subItems, subProbs.ToArray(), cal, highThreshold, printDiagnostics);
        }

        private static int CountLiveBenignFalsePositives(
            List<DatasetItem> items,
            double[] rawProbs,
            ProbabilityCalibrator cal,
            double highThreshold,
            out string summary)
        {
            var byProc = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int total = 0;
            for (int i = 0; i < items.Count; i++)
            {
                if (!IsSyntheticItem(items[i]) &&
                    !items[i].Row.Label &&
                    cal.Apply(rawProbs[i]) >= highThreshold)
                {
                    total++;
                    byProc.TryGetValue(items[i].ProcessName, out int c);
                    byProc[items[i].ProcessName] = c + 1;
                }
            }

            summary = total == 0
                ? "clean"
                : string.Join(", ", byProc.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"));
            return total;
        }

        private static void AuditStaticProxyShortcuts(List<DatasetItem> items, string tag)
        {
            int pos = items.Count(x => x.Row.Label);
            int neg = items.Count - pos;
            if (pos == 0 || neg == 0)
                return;

            int[] proxyIndices = { 24, 25, 26, 45, 69 };
            var parts = new List<string>(proxyIndices.Length);
            var warnings = new List<string>();
            foreach (int idx in proxyIndices)
            {
                var scored = new List<(bool Label, double Prob)>(items.Count);
                for (int i = 0; i < items.Count; i++)
                    scored.Add((items[i].Row.Label, items[i].Row.Features[idx]));

                double auc = ComputeRocAucTieSafe(scored, pos, neg);
                double sep = Math.Max(auc, 1.0 - auc);
                string name = idx < FeatureNamesV3.Length ? FeatureNamesV3[idx] : $"f[{idx}]";
                parts.Add($"{name}={sep:F3}");
                if (sep > 0.80)
                    warnings.Add($"{name} (single-feature AUC={sep:F3})");
            }

            Console.WriteLine($"[SHORTCUT-AUDIT:{tag}] Static proxy single-feature AUC: {string.Join(", ", parts)}");
            if (warnings.Count > 0)
            {
                Console.WriteLine($"[SHORTCUT-WARN:{tag}] Высокая разделимость по статическим прокси: {string.Join(", ", warnings)}");
            }
        }

        private static List<object> ComputeAndPrintPermutationImportances(
            string onnxPath,
            List<DatasetItem> holdoutItems,
            double[] baseRawProbs,
            ProbabilityCalibrator cal,
            int topK)
        {
            var result = new List<object>();
            if (holdoutItems.Count < 10)
                return result;

            double[] baseCal = baseRawProbs.Select(cal.Apply).ToArray();
            var rng = new Random(42);

            using var opts = new SessionOptions { IntraOpNumThreads = 2, InterOpNumThreads = 1 };
            using var session = new InferenceSession(onnxPath, opts);
            string inputName = session.InputMetadata.Keys.First(k =>
                k.Contains("feature", StringComparison.OrdinalIgnoreCase) ||
                k.Contains("input", StringComparison.OrdinalIgnoreCase));
            string[] probOutputs = session.OutputMetadata.Keys.Where(k => k.Contains("prob", StringComparison.OrdinalIgnoreCase)).ToArray();

            var importances = new List<(int Index, string Name, double MeanAbsDelta)>(ExpectedFeatureCount);
            float[] buf = new float[ExpectedFeatureCount];
            int n = holdoutItems.Count;
            int[] perm = Enumerable.Range(0, n).ToArray();

            for (int fIdx = 0; fIdx < ExpectedFeatureCount; fIdx++)
            {
                // Пропускаем константные признаки
                float first = holdoutItems[0].Row.Features[fIdx];
                bool varies = false;
                for (int i = 1; i < n; i++)
                {
                    if (holdoutItems[i].Row.Features[fIdx] != first)
                    {
                        varies = true;
                        break;
                    }
                }
                if (!varies) continue;

                // Fisher-Yates перестановка индекса fIdx
                for (int i = n - 1; i > 0; i--)
                {
                    int j = rng.Next(i + 1);
                    (perm[i], perm[j]) = (perm[j], perm[i]);
                }

                double deltaSum = 0.0;
                for (int i = 0; i < n; i++)
                {
                    Array.Copy(holdoutItems[i].Row.Features, buf, ExpectedFeatureCount);
                    buf[fIdx] = holdoutItems[perm[i]].Row.Features[fIdx];
                    double pRaw = Math.Clamp(RunSingle(session, inputName, probOutputs, buf), 0.0, 1.0);
                    double pCal = cal.Apply(pRaw);
                    deltaSum += Math.Abs(pCal - baseCal[i]);
                }

                string name = fIdx < FeatureNamesV3.Length ? FeatureNamesV3[fIdx] : $"f[{fIdx}]";
                importances.Add((fIdx, name, deltaSum / n));
            }

            var top = importances.OrderByDescending(x => x.MeanAbsDelta).Take(topK).ToList();
            Console.WriteLine($"[IMPORTANCE] Топ-{top.Count} признаков ONNX-модели на Golden Holdout (mean |Δp| при перестановке):");
            foreach (var item in top)
            {
                Console.WriteLine($"  f[{item.Index,2}] {item.Name,-34} mean|Δp|={item.MeanAbsDelta:F4}");
                result.Add(new { index = item.Index, name = item.Name, mean_abs_delta = Math.Round(item.MeanAbsDelta, 5) });
            }

            return result;
        }

        /// <summary>
        /// Корректный ROC-AUC с группировкой равных вероятностей (tie-handling по Fawcett 2006):
        /// результат не зависит от порядка элементов с одинаковой вероятностью.
        /// </summary>
        private static double ComputeRocAucTieSafe(List<(bool Label, double Prob)> scored, int pos, int neg)
        {
            if (pos == 0 || neg == 0) return 0.0;

            var tieGroups = scored
                .GroupBy(x => Math.Round(x.Prob, 9))
                .OrderByDescending(g => g.Key);

            double tp = 0, fp = 0, prevTp = 0, prevFp = 0, auc = 0;
            foreach (var grp in tieGroups)
            {
                foreach (var item in grp)
                {
                    if (item.Label) tp++; else fp++;
                }
                auc += (fp - prevFp) * (tp + prevTp) * 0.5;
                prevTp = tp;
                prevFp = fp;
            }
            return auc / ((double)pos * neg);
        }

        /// <summary>
        /// Корректный PR-AUC (Average Precision) с группировкой равных вероятностей:
        /// исключает искусственное завышение Precision внутри tie-групп.
        /// </summary>
        private static double ComputePrAucTieSafe(List<(bool Label, double Prob)> scored, int pos)
        {
            if (pos == 0) return 0.0;

            var tieGroups = scored
                .GroupBy(x => Math.Round(x.Prob, 9))
                .OrderByDescending(g => g.Key);

            int tp = 0, fp = 0;
            double prevRecall = 0.0, prAuc = 0.0;
            foreach (var grp in tieGroups)
            {
                foreach (var item in grp)
                {
                    if (item.Label) tp++; else fp++;
                }
                double recall = (double)tp / pos;
                double precision = (tp + fp) > 0 ? (double)tp / (tp + fp) : 1.0;
                prAuc += (recall - prevRecall) * precision;
                prevRecall = recall;
            }
            return prAuc;
        }

        private static double ComputeBrierScore(bool[] labels, double[] probs)
        {
            if (labels.Length == 0) return 0.0;
            double sum = 0.0;
            for (int i = 0; i < labels.Length; i++)
            {
                double diff = probs[i] - (labels[i] ? 1.0 : 0.0);
                sum += diff * diff;
            }
            return sum / labels.Length;
        }

        private static double ComputeLogLoss(bool[] labels, double[] probs)
        {
            if (labels.Length == 0) return 0.0;
            double sum = 0.0;
            for (int i = 0; i < labels.Length; i++)
            {
                double p = Math.Clamp(probs[i], 1e-6, 1.0 - 1e-6);
                sum += labels[i] ? -Math.Log(p) : -Math.Log(1.0 - p);
            }
            return sum / labels.Length;
        }

        private static double ComputeEce(bool[] labels, double[] probs, int bins = 10)
        {
            if (labels.Length == 0) return 0.0;
            var binCount = new int[bins];
            var binConf = new double[bins];
            var binAcc = new double[bins];

            for (int i = 0; i < labels.Length; i++)
            {
                double p = Math.Clamp(probs[i], 0.0, 1.0);
                int b = Math.Min(bins - 1, (int)(p * bins));
                binCount[b]++;
                binConf[b] += p;
                binAcc[b] += labels[i] ? 1.0 : 0.0;
            }

            double ece = 0.0;
            for (int b = 0; b < bins; b++)
            {
                if (binCount[b] == 0) continue;
                double avgConf = binConf[b] / binCount[b];
                double avgAcc = binAcc[b] / binCount[b];
                ece += ((double)binCount[b] / labels.Length) * Math.Abs(avgAcc - avgConf);
            }
            return ece;
        }

        private static void PrintEval(string tag, EvalMetrics m)
        {
            Console.WriteLine(
                $"[EVAL:{tag}] n={m.TotalCount} (pos={m.PosCount}, neg={m.NegCount}) | ROC-AUC={m.RocAuc:F4} | PR-AUC={m.PrAuc:F4} | Brier={m.BrierScore:F4} | ECE={m.Ece:F4}");
            Console.WriteLine(
                $"             @0.50: F1={m.F1At050:F4}, Rec={m.RecallAt050:F4}, FPR={m.FprAt050:F4} | @T_high={m.HighThreshold:F3}: Recall={m.RecallAtHigh:F4}, FPR={m.FprAtHigh:F4} (TP={m.TpAtHigh}, FP={m.FpAtHigh}, FN={m.FnAtHigh})");
        }

        private static (ProbabilityCalibrator Calibrator, double HighThreshold) LoadCalibrationFromManifest(string onnxPath)
        {
            string metaPath = Path.ChangeExtension(onnxPath, ".meta.json");
            if (!File.Exists(metaPath))
                return (ProbabilityCalibrator.Identity, DefaultHighThreshold);

            try
            {
                using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(metaPath));
                JsonElement root = doc.RootElement;
                double tHigh = DefaultHighThreshold;
                if (root.TryGetProperty("thresholds", out var thrEl) && thrEl.TryGetProperty("t_high", out var thEl) && thEl.TryGetDouble(out double th))
                    tHigh = th;

                if (root.TryGetProperty("calibration", out var calEl) && calEl.ValueKind == JsonValueKind.Object)
                {
                    string method = calEl.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? "" : "";
                    if (string.Equals(method, "platt", StringComparison.OrdinalIgnoreCase) &&
                        calEl.TryGetProperty("a", out var aEl) && calEl.TryGetProperty("b", out var bEl))
                    {
                        return (new ProbabilityCalibrator(CalibrationMethod.Platt, aEl.GetDouble(), bEl.GetDouble(), Array.Empty<double>(), Array.Empty<double>()), tHigh);
                    }
                    if (string.Equals(method, "isotonic", StringComparison.OrdinalIgnoreCase) &&
                        calEl.TryGetProperty("x", out var xEl) && calEl.TryGetProperty("y", out var yEl))
                    {
                        double[] xs = xEl.EnumerateArray().Select(e => e.GetDouble()).ToArray();
                        double[] ys = yEl.EnumerateArray().Select(e => e.GetDouble()).ToArray();
                        return (new ProbabilityCalibrator(CalibrationMethod.Isotonic, 1.0, 0.0, xs, ys), tHigh);
                    }
                }

                return (ProbabilityCalibrator.Identity, tHigh);
            }
            catch
            {
                return (ProbabilityCalibrator.Identity, DefaultHighThreshold);
            }
        }

        private sealed class LoadStats
        {
            public int SkippedUnlabeled;
            public int SkippedNonGreyZone;
            public int SkippedBadDim;
        }

        private static List<DatasetItem> LoadGreyZoneLabeledRows(string path, out LoadStats stats)
        {
            stats = new LoadStats();
            var result = new List<DatasetItem>();

            foreach (string line in File.ReadLines(path, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                using JsonDocument doc = JsonDocument.Parse(line);
                JsonElement root = doc.RootElement;

                if (!root.TryGetProperty("label", out JsonElement labelElem) || labelElem.ValueKind != JsonValueKind.Number)
                {
                    stats.SkippedUnlabeled++;
                    continue;
                }
                int labelInt = labelElem.GetInt32();
                if (labelInt != 0 && labelInt != 1)
                {
                    stats.SkippedUnlabeled++;
                    continue;
                }

                // Строгий фильтр l1_route == "GreyZone": Shadow в рантайме оценивает ТОЛЬКО GreyZone.
                string route = root.TryGetProperty("l1_route", out var rtEl) ? rtEl.GetString() ?? "" : "";
                if (!string.Equals(route, "GreyZone", StringComparison.OrdinalIgnoreCase))
                {
                    stats.SkippedNonGreyZone++;
                    continue;
                }

                if (!root.TryGetProperty("features", out JsonElement featElem) || featElem.ValueKind != JsonValueKind.Array)
                {
                    stats.SkippedBadDim++;
                    continue;
                }

                float[] vec = featElem.EnumerateArray().Select(x => x.GetSingle()).ToArray();
                if (vec.Length != ExpectedFeatureCount || vec.Any(v => float.IsNaN(v) || float.IsInfinity(v)))
                {
                    stats.SkippedBadDim++;
                    continue;
                }

                string id = root.TryGetProperty("incident_id", out var idEl) ? idEl.GetString() ?? "" : "";
                string proc = root.TryGetProperty("process_name", out var p) ? (p.GetString() ?? "").Trim().ToLowerInvariant() : "";
                string ev = root.TryGetProperty("event_type", out var e) ? e.GetString() ?? "" : "";
                string rule = root.TryGetProperty("l1_rule", out var r) ? r.GetString() ?? "" : "";
                string trust = root.TryGetProperty("trust_tier", out var t) ? t.GetString() ?? "" : "";
                string explicitFamily = root.TryGetProperty("family", out var famEl) ? (famEl.GetString() ?? "").Trim().ToLowerInvariant() : "";

                string groupKey = ResolveGroupKey(proc, explicitFamily);
                bool isSyntheticCorpus = id.StartsWith("CORPUS_", StringComparison.OrdinalIgnoreCase);
                float sampleWeight = isSyntheticCorpus ? SyntheticCorpusSampleWeight : LiveRowSampleWeight;
                result.Add(new DatasetItem(
                    id, proc, groupKey, ev, rule, route, trust,
                    new FeatureRowInput { Features = vec, Label = labelInt == 1, Weight = sampleWeight }));
            }

            return result;
        }

        private static string ResolveGroupKey(string processNameLower, string explicitFamily)
        {
            // Для системных dual-use бинарников (powershell.exe, cmd.exe, dotnet.exe и т.д.)
            // всегда группируем по имени процесса, чтобы они НИКОГДА не делились между фолдами.
            if (IsDualUseSystemBinary(processNameLower))
                return processNameLower;

            if (!string.IsNullOrWhiteSpace(explicitFamily))
                return "fam:" + explicitFamily;

            return string.IsNullOrWhiteSpace(processNameLower) ? "unknown" : processNameLower;
        }

        private static bool IsDualUseSystemBinary(string procLower) => procLower is
            "powershell.exe" or "pwsh.exe" or "cmd.exe" or "wscript.exe" or "cscript.exe" or
            "mshta.exe" or "rundll32.exe" or "regsvr32.exe" or "certutil.exe" or "bitsadmin.exe" or
            "msbuild.exe" or "dotnet.exe" or "reg.exe" or "schtasks.exe" or "sc.exe" or "curl.exe" or
            "msiexec.exe" or "tar.exe" or "ipconfig.exe" or "whoami.exe" or "hostname.exe" or "net.exe" or
            "net1.exe" or "netsh.exe" or "taskkill.exe" or "attrib.exe" or "icacls.exe" or "conhost.exe";

        private static string ComputeFileSha256(string path)
        {
            using FileStream fs = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(fs));
        }

        private static double RunSingle(InferenceSession session, string inputName, string[] outputNames, float[] features)
        {
            var tensor = new DenseTensor<float>(features, new[] { 1, ExpectedFeatureCount });
            using var outputs = outputNames.Length > 0
                ? session.Run(new[] { NamedOnnxValue.CreateFromTensor(inputName, tensor) }, outputNames)
                : session.Run(new[] { NamedOnnxValue.CreateFromTensor(inputName, tensor) });
            foreach (var item in outputs)
            {
                if (item.Value is Tensor<float> t && item.Name.Contains("prob", StringComparison.OrdinalIgnoreCase))
                    return t.Length >= 2 ? t.GetValue(1) : t.GetValue(0);
            }
            return -1.0;
        }
    }
}
