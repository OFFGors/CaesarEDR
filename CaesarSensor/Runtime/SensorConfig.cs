using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Единая конфигурация путей и параметров Caesar-EDR (без хардкода C:\CaesarLab).
    /// Поддерживает разделение dev-стенда и боевого runtime (C:\ProgramData\CaesarEDR)
    /// через --base-dir / --prod / переменную окружения CAESAR_BASE_DIR / config.json.
    /// </summary>
    internal sealed class SensorConfig
    {
        public const string DefaultProdBaseDir = @"C:\ProgramData\CaesarEDR";
        public const string ConfigFileName = "config.json";

        private static readonly object _initLock = new();
        private static SensorConfig _current = LoadInternal(baseDirOverride: null, forceProd: false);

        public static SensorConfig Current => _current;

        public string BaseDir { get; }
        public string StateDir { get; }
        public string QuarantineDir { get; }
        public string MlDir { get; }
        public string LogsDir { get; }

        public string ConfigPath => Path.Combine(BaseDir, ConfigFileName);
        public string BaselinePath => Path.Combine(StateDir, "baseline.json");
        public string BaselineKeyPath => Path.Combine(StateDir, ".baseline.key");
        public string RevokedPath => Path.Combine(StateDir, "revoked.json");
        public string AllowlistPath => Path.Combine(StateDir, "user_allowlist.json");
        public string OperatorFeedbackPath => Path.Combine(MlDir, "operator_feedback.jsonl");
        public string ReplayDefaultOutputPath => Path.Combine(MlDir, "replay_candidates.jsonl");

        public string OllamaUrl { get; }
        public string OllamaModel { get; }
        public bool AllowUnpinnedRemoteOllama { get; }
        public bool PausePostmortemOnGpuLoad { get; }
        public bool UnloadOllamaOnGpuLoad { get; }
        public int SoftQuarantineTtlSeconds { get; }
        public long MaxDatabaseSizeBytes { get; }
        public long MaxQuarantineTotalBytes { get; }
        public long MaxQuarantineSingleFileBytes { get; }

        private sealed class ConfigFileDto
        {
            public string? StateDir { get; set; }
            public string? QuarantineDir { get; set; }
            public string? MlDir { get; set; }
            public string? LogsDir { get; set; }
            public string? OllamaUrl { get; set; }
            public string? OllamaModel { get; set; }
            public bool? AllowUnpinnedRemoteOllama { get; set; }
            public bool? PausePostmortemOnGpuLoad { get; set; }
            public bool? UnloadOllamaOnGpuLoad { get; set; }
            public int? SoftQuarantineTtlSeconds { get; set; }
            public int? MaxDatabaseSizeMb { get; set; }
            public int? MaxQuarantineTotalMb { get; set; }
            public int? MaxQuarantineSingleFileMb { get; set; }
        }

        private SensorConfig(
            string baseDir,
            string stateDir,
            string quarantineDir,
            string mlDir,
            string logsDir,
            string ollamaUrl,
            string ollamaModel,
            bool allowUnpinnedRemoteOllama,
            bool pausePostmortemOnGpuLoad,
            bool unloadOllamaOnGpuLoad,
            int softQuarantineTtlSeconds,
            long maxDatabaseSizeBytes,
            long maxQuarantineTotalBytes,
            long maxQuarantineSingleFileBytes)
        {
            BaseDir = baseDir;
            StateDir = stateDir;
            QuarantineDir = quarantineDir;
            MlDir = mlDir;
            LogsDir = logsDir;
            OllamaUrl = ollamaUrl;
            OllamaModel = ollamaModel;
            AllowUnpinnedRemoteOllama = allowUnpinnedRemoteOllama;
            PausePostmortemOnGpuLoad = pausePostmortemOnGpuLoad;
            UnloadOllamaOnGpuLoad = unloadOllamaOnGpuLoad;
            SoftQuarantineTtlSeconds = softQuarantineTtlSeconds;
            MaxDatabaseSizeBytes = maxDatabaseSizeBytes;
            MaxQuarantineTotalBytes = maxQuarantineTotalBytes;
            MaxQuarantineSingleFileBytes = maxQuarantineSingleFileBytes;
        }

        public static SensorConfig Initialize(string? baseDirOverride = null, bool forceProd = false)
        {
            lock (_initLock)
            {
                _current = LoadInternal(baseDirOverride, forceProd);
                return _current;
            }
        }

        public string ResolveMlModelPath()
        {
            string v3 = Path.Combine(MlDir, "caesar_l2_v3.onnx");
            if (File.Exists(v3))
                return v3;
            string v2 = Path.Combine(MlDir, "caesar_l2_v2.onnx");
            return File.Exists(v2) ? v2 : Path.Combine(MlDir, "caesar_l2_v1.onnx");
        }

        public string[] GetProtectedSensorPaths()
        {
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                QuarantineDir,
                Path.Combine(BaseDir, "Sysmon"),
                BaselinePath,
                RevokedPath,
                BaselineKeyPath,
                AllowlistPath,
                ConfigPath,
                Path.Combine(QuarantineDir, "incidents.db"),
                Path.Combine(MlDir, "caesar_l2_v1.onnx"),
                Path.Combine(MlDir, "caesar_l2_v1.meta.json"),
                Path.Combine(MlDir, "caesar_l2_v2.onnx"),
                Path.Combine(MlDir, "caesar_l2_v2.meta.json"),
                Path.Combine(MlDir, "caesar_l2_v3.onnx"),
                Path.Combine(MlDir, "caesar_l2_v3.meta.json"),
                Path.Combine(MlDir, "features_v1.jsonl"),
                Path.Combine(MlDir, "features_v2.jsonl"),
                Path.Combine(MlDir, "features_v3.jsonl"),
                Path.Combine(MlDir, "golden_holdout_v3.jsonl"),
                OperatorFeedbackPath
            };

            string binDir = ResolveOwnSensorBinPrefix();
            if (!string.IsNullOrWhiteSpace(binDir))
                paths.Add(binDir.TrimEnd(Path.DirectorySeparatorChar));

            return paths
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Select(p => Path.GetFullPath(p).ToLowerInvariant())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        public static string ResolveOwnSensorBinPrefix()
        {
            try
            {
                string baseDir = Path.GetFullPath(AppContext.BaseDirectory);
                return baseDir.EndsWith(Path.DirectorySeparatorChar)
                    ? baseDir
                    : baseDir + Path.DirectorySeparatorChar;
            }
            catch (Exception)
            {
                return "";
            }
        }

        private static SensorConfig LoadInternal(string? baseDirOverride, bool forceProd)
        {
            string baseDir = ResolveBaseDir(baseDirOverride, forceProd);

            string stateDir = baseDir;
            string quarantineDir = Path.Combine(baseDir, "Quarantine");
            string mlDir = Path.Combine(baseDir, "Ml");
            string logsDir = Path.Combine(baseDir, "Logs");
            string ollamaUrl = "http://127.0.0.1:11434/api/chat";
            string ollamaModel = "qwen3:4b";
            bool allowUnpinnedRemoteOllama = false;
            bool pausePostmortemOnGpuLoad = true;
            bool unloadOllamaOnGpuLoad = true;
            int softQuarantineTtlSec = 12;
            long maxDbBytes = 256L * 1024 * 1024;
            long maxQuarTotalBytes = 512L * 1024 * 1024;
            long maxQuarSingleBytes = 100L * 1024 * 1024;

            string configPath = Path.Combine(baseDir, ConfigFileName);
            if (File.Exists(configPath))
            {
                try
                {
                    string raw = File.ReadAllText(configPath, Encoding.UTF8);
                    ConfigFileDto? dto = JsonSerializer.Deserialize<ConfigFileDto>(raw);
                    if (dto != null)
                    {
                        if (!string.IsNullOrWhiteSpace(dto.StateDir))
                            stateDir = ResolveSubPath(baseDir, dto.StateDir);
                        if (!string.IsNullOrWhiteSpace(dto.QuarantineDir))
                            quarantineDir = ResolveSubPath(baseDir, dto.QuarantineDir);
                        if (!string.IsNullOrWhiteSpace(dto.MlDir))
                            mlDir = ResolveSubPath(baseDir, dto.MlDir);
                        if (!string.IsNullOrWhiteSpace(dto.LogsDir))
                            logsDir = ResolveSubPath(baseDir, dto.LogsDir);
                        if (!string.IsNullOrWhiteSpace(dto.OllamaUrl))
                            ollamaUrl = dto.OllamaUrl.Trim();
                        if (!string.IsNullOrWhiteSpace(dto.OllamaModel))
                            ollamaModel = dto.OllamaModel.Trim();
                        if (dto.AllowUnpinnedRemoteOllama.HasValue)
                            allowUnpinnedRemoteOllama = dto.AllowUnpinnedRemoteOllama.Value;
                        if (dto.PausePostmortemOnGpuLoad.HasValue)
                            pausePostmortemOnGpuLoad = dto.PausePostmortemOnGpuLoad.Value;
                        if (dto.UnloadOllamaOnGpuLoad.HasValue)
                            unloadOllamaOnGpuLoad = dto.UnloadOllamaOnGpuLoad.Value;
                        if (dto.SoftQuarantineTtlSeconds is >= 3 and <= 120)
                            softQuarantineTtlSec = dto.SoftQuarantineTtlSeconds.Value;
                        if (dto.MaxDatabaseSizeMb is >= 16 and <= 4096)
                            maxDbBytes = dto.MaxDatabaseSizeMb.Value * 1024L * 1024L;
                        if (dto.MaxQuarantineTotalMb is >= 32 and <= 8192)
                            maxQuarTotalBytes = dto.MaxQuarantineTotalMb.Value * 1024L * 1024L;
                        if (dto.MaxQuarantineSingleFileMb is >= 1 and <= 1024)
                            maxQuarSingleBytes = dto.MaxQuarantineSingleFileMb.Value * 1024L * 1024L;
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[CONFIG-WARN] Не удалось прочитать {configPath} (используются значения по умолчанию): {ex.Message}");
                }
            }

            return new SensorConfig(
                baseDir: baseDir,
                stateDir: stateDir,
                quarantineDir: quarantineDir,
                mlDir: mlDir,
                logsDir: logsDir,
                ollamaUrl: ollamaUrl,
                ollamaModel: ollamaModel,
                allowUnpinnedRemoteOllama: allowUnpinnedRemoteOllama,
                pausePostmortemOnGpuLoad: pausePostmortemOnGpuLoad,
                unloadOllamaOnGpuLoad: unloadOllamaOnGpuLoad,
                softQuarantineTtlSeconds: softQuarantineTtlSec,
                maxDatabaseSizeBytes: maxDbBytes,
                maxQuarantineTotalBytes: maxQuarTotalBytes,
                maxQuarantineSingleFileBytes: maxQuarSingleBytes);
        }

        private static string ResolveBaseDir(string? baseDirOverride, bool forceProd)
        {
            if (forceProd)
                return Path.GetFullPath(DefaultProdBaseDir);

            if (!string.IsNullOrWhiteSpace(baseDirOverride))
                return Path.GetFullPath(baseDirOverride.Trim());

            string? envDir = Environment.GetEnvironmentVariable("CAESAR_BASE_DIR");
            if (!string.IsNullOrWhiteSpace(envDir))
                return Path.GetFullPath(envDir.Trim());

            // Автоопределение dev-корня вверх по дереву от AppContext.BaseDirectory (например, <repo>\CaesarSensor\bin\Debug\net8.0-windows -> <repo>).
            // Проверяем ДО DefaultProdBaseDir, чтобы консольный dev-запуск из C:\CaesarLab не перехватывался прод-конфигом в ProgramData.
            string? probe = AppContext.BaseDirectory;
            for (int depth = 0; depth < 6 && !string.IsNullOrWhiteSpace(probe); depth++)
            {
                string full = Path.GetFullPath(probe).TrimEnd(Path.DirectorySeparatorChar);
                if (File.Exists(Path.Combine(full, "baseline.json")) ||
                    Directory.Exists(Path.Combine(full, "Quarantine")) ||
                    Directory.Exists(Path.Combine(full, "Ml")))
                {
                    return full;
                }

                probe = Path.GetDirectoryName(full);
            }

            if (File.Exists(Path.Combine(DefaultProdBaseDir, ConfigFileName)))
                return Path.GetFullPath(DefaultProdBaseDir);

            return Path.GetFullPath(DefaultProdBaseDir);
        }

        private static string ResolveSubPath(string baseDir, string configuredPath)
        {
            string trimmed = configuredPath.Trim();
            return Path.IsPathRooted(trimmed)
                ? Path.GetFullPath(trimmed)
                : Path.GetFullPath(Path.Combine(baseDir, trimmed));
        }
    }
}
