using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;

namespace CaesarSensor.Storage
{
    /// <summary>
    /// Неблокирующий асинхронный сборщик датасета признаков (JSONL) для обучения и калибровки LightGBM/ONNX.
    /// Работает при флаге --collect-features с жёстким ограничением размера файла (32 МБ).
    /// </summary>
    internal sealed class FeatureDatasetLogger
    {
        private const long MaxFileSizeBytes = 32L * 1024 * 1024;
        private const int MaxSamplesPerFingerprint = 5;
        private const int MaxTrackedFingerprints = 4096;

        private readonly bool _enabled;
        private readonly string _outputPath;
        private readonly ISensorOutput _output;
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> _samplesByFingerprint = new(StringComparer.OrdinalIgnoreCase);
        private volatile bool _quotaReached;
        private bool _sizeLimitWarned;

        private readonly Channel<string> _writeChannel = Channel.CreateBounded<string>(
            new BoundedChannelOptions(1024)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

        public FeatureDatasetLogger(bool enabled, string mlDir, ISensorOutput output, string? customOutputPath = null)
        {
            _enabled = enabled;
            _outputPath = !string.IsNullOrWhiteSpace(customOutputPath)
                ? Path.GetFullPath(customOutputPath)
                : Path.Combine(mlDir, "features_v3.jsonl");
            _output = output;
        }

        public bool IsEnabled => _enabled;
        public string OutputPath => _outputPath;

        public void EnqueueSample(
            string incidentId,
            TelemetryEvaluationContext ctx,
            Level1Assessment l1,
            Level2Assessment l2,
            float[] features)
        {
            if (!_enabled || _quotaReached) return;

            if (_samplesByFingerprint.Count >= MaxTrackedFingerprints)
                _samplesByFingerprint.Clear();

            // Квота на (SHA-256, EventType, L1Rule) не даёт одному шумному сетевому/фоновому процессу перекосить датасет.
            string fpKey = $"{ctx.Trust.Sha256}|{ctx.EventType}|{l1.RuleId}";
            int count = _samplesByFingerprint.AddOrUpdate(fpKey, 1, (_, current) => current + 1);
            if (count > MaxSamplesPerFingerprint)
                return;

            var row = new
            {
                schema = FeatureExtractorV3.SchemaVersion,
                timestamp_utc = DateTime.UtcNow.ToString("O"),
                incident_id = incidentId,
                event_type = ctx.EventType,
                process_name = ctx.ProcessName,
                image_path = ctx.ImagePath,
                trust_tier = ctx.Trust.TrustTier,
                l1_route = l1.Route.ToString(),
                l1_rule = l1.RuleId,
                l2_executed = l2.Executed,
                l2_shadow = l2.IsShadowMode,
                l2_score = l2.MaliciousProbability,
                l2_band = l2.RiskBand,
                label = (int?)null,
                features
            };

            _writeChannel.Writer.TryWrite(JsonSerializer.Serialize(row));
        }

        public void CompleteWriter() => _writeChannel.Writer.TryComplete();

        public async Task RunWriterAsync(CancellationToken cancellationToken)
        {
            if (!_enabled) return;

            try
            {
                string? dir = Path.GetDirectoryName(_outputPath);
                if (!string.IsNullOrWhiteSpace(dir))
                    Directory.CreateDirectory(dir);

                await using var stream = new FileStream(_outputPath, FileMode.Append, FileAccess.Write, FileShare.Read);
                ProtectedStorage.ApplyRestrictedFileAcl(_outputPath);
                await using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                // Дренируем буферизованные сэмплы до закрытия канала (CompleteWriter), не обрывая их мгновенно на shutdown.
                await foreach (string line in _writeChannel.Reader.ReadAllAsync(CancellationToken.None))
                {
                    if (stream.Length >= MaxFileSizeBytes)
                    {
                        _quotaReached = true;
                        if (!_sizeLimitWarned)
                        {
                            _sizeLimitWarned = true;
                            _output.WriteErrorLine($"[ML-DATASET] Достигнут лимит 32 МБ для {_outputPath}, запись новых сэмплов остановлена.");
                        }
                        continue;
                    }

                    await writer.WriteLineAsync(line);
                    await writer.FlushAsync();
                }

                await writer.FlushAsync();
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение сборщика датасета.
            }
            catch (Exception ex)
            {
                _output.LogError("FeatureDatasetLogger.RunWriterAsync", ex);
            }
        }
    }
}
