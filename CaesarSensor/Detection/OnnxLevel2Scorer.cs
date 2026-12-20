using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Storage;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// CPU-only ONNX-классификатор Уровня 2 (LightGBM -> ONNX, 0 МБ VRAM, 1–2 мс).
    /// Поддерживает схемы v1 (37), v2 (48) и v3 (80), проверку SHA-256 манифеста
    /// и детерминированную калибровку вероятностей (Platt / Isotonic) из верифицированного .meta.json.
    /// </summary>
    internal sealed class OnnxLevel2Scorer : ILevel2Scorer
    {
        private const double DefaultHighRiskThreshold = 0.80;
        private const double DefaultMediumRiskThreshold = 0.45;

        private enum CalibrationKind
        {
            None = 0,
            Platt = 1,
            Isotonic = 2
        }

        private readonly record struct ModelCalibration(
            CalibrationKind Kind,
            double PlattA,
            double PlattB,
            double[] IsotonicX,
            double[] IsotonicY,
            double HighThreshold,
            double MediumThreshold)
        {
            public static readonly ModelCalibration Identity = new(
                CalibrationKind.None,
                1.0,
                0.0,
                Array.Empty<double>(),
                Array.Empty<double>(),
                DefaultHighRiskThreshold,
                DefaultMediumRiskThreshold);

            public double Apply(double rawProb)
            {
                double clamped = Math.Clamp(rawProb, 1e-6, 1.0 - 1e-6);
                if (Kind == CalibrationKind.Platt)
                {
                    double logit = Math.Log(clamped / (1.0 - clamped));
                    double z = Math.Clamp(PlattA * logit + PlattB, -30.0, 30.0);
                    return 1.0 / (1.0 + Math.Exp(-z));
                }

                if (Kind == CalibrationKind.Isotonic && IsotonicX.Length >= 2 && IsotonicX.Length == IsotonicY.Length)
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

        private readonly SessionOptions? _sessionOptions;
        private readonly InferenceSession? _session;
        private readonly string _inputName = "";
        private readonly string[] _outputNames = Array.Empty<string>();
        private readonly int _modelFeatureDim = FeatureExtractorV3.FeatureCount;
        private readonly bool _shadowMode;
        private readonly string _modelVersion;
        private readonly string _modelMetadataSummary = "none";
        private readonly ModelCalibration _calibration = ModelCalibration.Identity;
        private readonly ISensorOutput _output;

        public bool IsModelLoaded => _session != null;
        public bool IsShadowMode => _shadowMode;
        public string ModelMetadataSummary => _modelMetadataSummary;

        public OnnxLevel2Scorer(string modelPath, bool shadowMode, ISensorOutput output)
        {
            _shadowMode = shadowMode;
            _output = output;
            _modelVersion = Path.GetFileName(modelPath);

            if (string.IsNullOrWhiteSpace(modelPath) || !File.Exists(modelPath))
            {
                return;
            }

            try
            {
                if (!VerifyModelIntegrityAndLoadCalibration(modelPath, out string actualSha256, out ModelCalibration loadedCalibration, out string integrityError))
                {
                    _output.WriteErrorLine($"[L2-SECURITY] Отказ загрузки модели {modelPath}: {integrityError}");
                    return;
                }

                var opts = new SessionOptions
                {
                    IntraOpNumThreads = 2,
                    InterOpNumThreads = 1,
                    GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                    ExecutionMode = ExecutionMode.ORT_SEQUENTIAL
                };

                var session = new InferenceSession(modelPath, opts);
                if (session.InputMetadata.Count == 0)
                {
                    session.Dispose();
                    opts.Dispose();
                    _output.WriteErrorLine($"[L2-ML] Модель {modelPath} не содержит входных тензоров — переключено на PassThrough.");
                    return;
                }

                var firstInput = session.InputMetadata.FirstOrDefault(kv =>
                    kv.Key.Contains("feature", StringComparison.OrdinalIgnoreCase) ||
                    kv.Key.Contains("input", StringComparison.OrdinalIgnoreCase));
                if (string.IsNullOrEmpty(firstInput.Key))
                    firstInput = session.InputMetadata.First();

                int[] dims = firstInput.Value.Dimensions;
                int detectedDim = (dims.Length >= 2 && dims[1] > 0) ? dims[1] : FeatureExtractorV3.FeatureCount;
                if (detectedDim != FeatureExtractorV1.FeatureCount &&
                    detectedDim != FeatureExtractorV2.FeatureCount &&
                    detectedDim != FeatureExtractorV3.FeatureCount)
                {
                    session.Dispose();
                    opts.Dispose();
                    _output.WriteErrorLine(
                        $"[L2-ML] Несовпадение размерности модели {modelPath}: ожидалось {FeatureExtractorV1.FeatureCount}/{FeatureExtractorV2.FeatureCount}/{FeatureExtractorV3.FeatureCount}, получено {detectedDim}.");
                    return;
                }
                _modelFeatureDim = detectedDim;

                string[] probOutputs = session.OutputMetadata.Keys
                    .Where(k => k.Contains("prob", StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                _outputNames = probOutputs.Length > 0
                    ? probOutputs
                    : session.OutputMetadata.Keys
                        .Where(k => !k.StartsWith("Label", StringComparison.OrdinalIgnoreCase) &&
                                    !k.StartsWith("Features", StringComparison.OrdinalIgnoreCase))
                        .ToArray();

                _sessionOptions = opts;
                _session = session;
                _inputName = firstInput.Key;
                _calibration = loadedCalibration;
                _modelMetadataSummary = BuildModelMetadataSummary(modelPath, actualSha256, detectedDim, loadedCalibration);
            }
            catch (Exception ex)
            {
                _output.LogError($"OnnxLevel2Scorer.Load ({modelPath})", ex);
            }
        }

        public Level2Assessment Score(TelemetryEvaluationContext ctx, Level1Assessment l1, RiskSnapshot risk, out float[]? features)
        {
            features = null;
            if (l1.Route == Level1Route.AllowFast)
                return Level2Assessment.NotExecuted;

            // Всегда извлекаем актуальный вектор v3 для датасета обучения/аудита.
            features = FeatureExtractorV3.Extract(ctx, risk);
            if (_session == null)
                return Level2Assessment.NotExecuted;

            // Для CriticalImmediate выполняем скоринг Shadow в консультативном режиме (IsShadowMode=true),
            // чтобы SQLite/TUI фиксировали ML-оценку вместо пустого NONE, не ослабляя детерминированные CRITICAL-правила.
            bool effectiveShadowMode = _shadowMode || l1.Route == Level1Route.CriticalImmediate;

            try
            {
                float[] modelInput;
                if (_modelFeatureDim == FeatureExtractorV3.FeatureCount)
                {
                    modelInput = features;
                }
                else if (_modelFeatureDim == FeatureExtractorV2.FeatureCount)
                {
                    modelInput = FeatureExtractorV2.Extract(ctx, risk);
                }
                else
                {
                    modelInput = FeatureExtractorV1.Extract(ctx, risk);
                }

                var tensor = new DenseTensor<float>(modelInput, new[] { 1, _modelFeatureDim });
                var inputs = new[] { NamedOnnxValue.CreateFromTensor(_inputName, tensor) };

                using IDisposableReadOnlyCollection<DisposableNamedOnnxValue> results = _outputNames.Length > 0
                    ? _session.Run(inputs, _outputNames)
                    : _session.Run(inputs);
                if (!TryExtractPositiveProbability(results, out double rawProb) ||
                    double.IsNaN(rawProb) || double.IsInfinity(rawProb))
                {
                    return Level2Assessment.NotExecuted;
                }

                double prob = _calibration.Apply(rawProb);
                if (double.IsNaN(prob) || double.IsInfinity(prob))
                    return Level2Assessment.NotExecuted;

                prob = Math.Clamp(prob, 0.0, 1.0);
                string band = prob >= _calibration.HighThreshold
                    ? "HIGH"
                    : (prob >= _calibration.MediumThreshold ? "MEDIUM" : "LOW");

                IReadOnlyList<string> topFeatures = _modelFeatureDim == FeatureExtractorV3.FeatureCount
                    ? FeatureExtractorV3.ExtractTopRiskSignals(modelInput)
                    : (_modelFeatureDim == FeatureExtractorV2.FeatureCount
                        ? FeatureExtractorV2.ExtractTopRiskSignals(modelInput)
                        : FeatureExtractorV1.ExtractTopRiskSignals(modelInput));

                return new Level2Assessment(
                    Executed: true,
                    IsShadowMode: effectiveShadowMode,
                    MaliciousProbability: Math.Round(prob, 4),
                    RiskBand: band,
                    TopFeatures: topFeatures,
                    ModelVersion: _modelVersion);
            }
            catch (Exception ex)
            {
                _output.LogError($"OnnxLevel2Scorer.Score ({ctx.ProcessName})", ex);
                return Level2Assessment.NotExecuted;
            }
        }

        public void Dispose()
        {
            _session?.Dispose();
            _sessionOptions?.Dispose();
        }

        private static bool VerifyModelIntegrityAndLoadCalibration(
            string modelPath,
            out string actualSha256,
            out ModelCalibration calibration,
            out string error)
        {
            actualSha256 = "";
            calibration = ModelCalibration.Identity;
            error = "";
            try
            {
                using FileStream fs = File.OpenRead(modelPath);
                actualSha256 = Convert.ToHexString(SHA256.HashData(fs));

                string metaPath = Path.ChangeExtension(modelPath, ".meta.json");
                if (!File.Exists(metaPath))
                    return true;

                using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(metaPath));
                JsonElement root = doc.RootElement;
                if (root.TryGetProperty("onnx_sha256", out JsonElement shaElem) &&
                    shaElem.ValueKind == JsonValueKind.String)
                {
                    string? expectedSha = shaElem.GetString();
                    if (!string.IsNullOrWhiteSpace(expectedSha) &&
                        !ProtectedStorage.FixedTimeHexEquals(expectedSha, actualSha256))
                    {
                        error = $"несовпадение SHA-256 с манифестом {Path.GetFileName(metaPath)} (возможна подмена модели!).";
                        return false;
                    }
                }

                double tHigh = DefaultHighRiskThreshold;
                double tMed = DefaultMediumRiskThreshold;
                if (root.TryGetProperty("thresholds", out JsonElement thrEl) && thrEl.ValueKind == JsonValueKind.Object)
                {
                    if (thrEl.TryGetProperty("t_high", out var thEl) && thEl.TryGetDouble(out double parsedHigh) &&
                        !double.IsNaN(parsedHigh) && parsedHigh is >= 0.50 and <= 0.99)
                    {
                        tHigh = parsedHigh;
                    }
                    if (thrEl.TryGetProperty("t_medium", out var tmEl) && tmEl.TryGetDouble(out double parsedMed) &&
                        !double.IsNaN(parsedMed) && parsedMed is >= 0.20 and < 0.90 && parsedMed < tHigh)
                    {
                        tMed = parsedMed;
                    }
                }

                CalibrationKind kind = CalibrationKind.None;
                double plattA = 1.0, plattB = 0.0;
                double[] isoX = Array.Empty<double>();
                double[] isoY = Array.Empty<double>();

                if (root.TryGetProperty("calibration", out JsonElement calEl) && calEl.ValueKind == JsonValueKind.Object)
                {
                    string method = calEl.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "") : "";
                    if (string.Equals(method, "platt", StringComparison.OrdinalIgnoreCase) &&
                        calEl.TryGetProperty("a", out var aEl) && aEl.TryGetDouble(out double aVal) &&
                        calEl.TryGetProperty("b", out var bEl) && bEl.TryGetDouble(out double bVal) &&
                        double.IsFinite(aVal) && double.IsFinite(bVal) && aVal > 0.0)
                    {
                        kind = CalibrationKind.Platt;
                        plattA = aVal;
                        plattB = bVal;
                    }
                    else if (string.Equals(method, "isotonic", StringComparison.OrdinalIgnoreCase) &&
                             calEl.TryGetProperty("x", out var xEl) && xEl.ValueKind == JsonValueKind.Array &&
                             calEl.TryGetProperty("y", out var yEl) && yEl.ValueKind == JsonValueKind.Array)
                    {
                        double[] parsedX = xEl.EnumerateArray().Select(e => e.GetDouble()).ToArray();
                        double[] parsedY = yEl.EnumerateArray().Select(e => e.GetDouble()).ToArray();
                        if (parsedX.Length >= 2 && parsedX.Length == parsedY.Length &&
                            parsedX.All(double.IsFinite) && parsedY.All(double.IsFinite))
                        {
                            kind = CalibrationKind.Isotonic;
                            isoX = parsedX;
                            isoY = parsedY;
                        }
                    }
                }

                calibration = new ModelCalibration(kind, plattA, plattB, isoX, isoY, tHigh, tMed);
                return true;
            }
            catch (Exception ex)
            {
                error = $"ошибка проверки целостности модели: {ex.Message}";
                return false;
            }
        }

        private static string BuildModelMetadataSummary(string modelPath, string actualSha256, int dim, ModelCalibration cal)
        {
            try
            {
                var fi = new FileInfo(modelPath);
                string shaShort = actualSha256.Length >= 10 ? actualSha256[..10] : actualSha256;
                string calTag = cal.Kind == CalibrationKind.None ? "raw" : cal.Kind.ToString().ToLowerInvariant();
                return $"SHA256:{shaShort}, {fi.Length} Б, dim={dim}, cal={calTag}, T_high={cal.HighThreshold:F2}, изм. {fi.LastWriteTime:dd.MM HH:mm}";
            }
            catch (IOException)
            {
                return "metadata-unavailable";
            }
        }

        private static bool TryExtractPositiveProbability(
            IDisposableReadOnlyCollection<DisposableNamedOnnxValue> results,
            out double probability)
        {
            probability = 0.0;

            foreach (DisposableNamedOnnxValue item in results)
            {
                if (item.Value is IEnumerable<NamedOnnxValue> seq)
                {
                    foreach (NamedOnnxValue elem in seq)
                    {
                        if (elem.Value is IDictionary<long, float> probMap && probMap.TryGetValue(1L, out float p1))
                        {
                            probability = p1;
                            return true;
                        }
                    }
                }

                if (item.Value is Tensor<float> namedTensor &&
                    item.Name.Contains("prob", StringComparison.OrdinalIgnoreCase))
                {
                    int len = (int)namedTensor.Length;
                    if (len >= 2)
                    {
                        probability = namedTensor.GetValue(1);
                        return true;
                    }
                    if (len == 1)
                    {
                        probability = namedTensor.GetValue(0);
                        return true;
                    }
                }
            }

            foreach (DisposableNamedOnnxValue item in results)
            {
                if (item.Value is Tensor<float> floatTensor)
                {
                    int len = (int)floatTensor.Length;
                    if (len >= 2)
                    {
                        probability = floatTensor.GetValue(1);
                        return true;
                    }
                    if (len == 1 &&
                        !item.Name.Contains("label", StringComparison.OrdinalIgnoreCase) &&
                        !item.Name.Contains("score", StringComparison.OrdinalIgnoreCase))
                    {
                        probability = floatTensor.GetValue(0);
                        return true;
                    }
                }
            }

            return false;
        }
    }
}
