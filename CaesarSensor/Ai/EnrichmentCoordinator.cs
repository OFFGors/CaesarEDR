using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Storage;

namespace CaesarSensor.Ai
{
    /// <summary>
    /// Приоритетный координатор очереди и политики rate-limiting для консультативного обогащения (P0_Urgent > P2_Postmortem).
    /// </summary>
    internal sealed class EnrichmentCoordinator : IDisposable
    {
        private static readonly TimeSpan SuspiciousGlobalEnrichCooldown = TimeSpan.FromSeconds(15);
        private static readonly TimeSpan SuspiciousKeyEnrichCooldown = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan DeferredDrainInterval = TimeSpan.FromSeconds(10);
        private const int MaxSuspiciousEnrichQueueDepth = 4;
        private const int MaxDeferredGpuBacklog = 32;
        private static readonly JsonSerializerOptions DossierJsonOptions = new() { WriteIndented = true };

        private readonly bool _aiDisabled;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;
        private Func<string, TriageVerdict, CancellationToken, Task>? _onUrgentVerdictReady;
        private Action<string, TimeSpan>? _onUrgentInferenceStarted;

        private readonly Channel<EnrichmentWorkItem> _urgentChannel = Channel.CreateBounded<EnrichmentWorkItem>(
            new BoundedChannelOptions(16)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false
            });

        private readonly Channel<EnrichmentWorkItem> _postmortemChannel = Channel.CreateBounded<EnrichmentWorkItem>(
            new BoundedChannelOptions(64)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false
            });

        private readonly ConcurrentDictionary<string, long> _suspiciousEnrichCooldowns = new(StringComparer.OrdinalIgnoreCase);
        private readonly object _deferredLock = new();
        private readonly System.Collections.Generic.Queue<EnrichmentWorkItem> _deferredGpuQueue = new();
        private readonly System.Collections.Generic.HashSet<string> _deferredGpuKeys = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastDeferredDrainUtc = DateTime.MinValue;
        private readonly SemaphoreSlim _signal = new(0, 1);
        private int _hasSignal;
        private int _disposed;
        private long _lastGlobalSuspiciousEnrichTicks;

        public EnrichmentCoordinator(bool aiDisabled, Func<bool> isShuttingDown, ISensorOutput output)
        {
            _aiDisabled = aiDisabled;
            _isShuttingDown = isShuttingDown;
            _output = output;
        }

        public int QueueDepth
        {
            get
            {
                int deferredCount;
                lock (_deferredLock) deferredCount = _deferredGpuQueue.Count;
                return _urgentChannel.Reader.Count + _postmortemChannel.Reader.Count + deferredCount;
            }
        }

        public void AttachUrgentVerdictCallback(Func<string, TriageVerdict, CancellationToken, Task> callback)
        {
            _onUrgentVerdictReady = callback;
        }

        public void AttachUrgentInferenceStartedCallback(Action<string, TimeSpan> callback)
        {
            _onUrgentInferenceStarted = callback;
        }

        public static string BuildTelemetryJson(IncidentPassport passport)
        {
            const int maxChainSteps = 6;
            const int maxChainEntryLength = 160;
            string[] sanitizedChain = passport.BehaviorChain
                .TakeLast(maxChainSteps)
                .Select(PathAndNetworkClassifier.SanitizeTelemetry)
                .Select(s => s.Length > maxChainEntryLength ? s[..maxChainEntryLength] + "..." : s)
                .ToArray();
            string[] sanitizedDns = passport.RecentDnsDomains
                .TakeLast(6)
                .Select(PathAndNetworkClassifier.SanitizeTelemetry)
                .ToArray();

            object telemetryPayload = passport.EventType switch
            {
                "Network" => new
                {
                    Event = passport.EventType,
                    passport.ProcessName,
                    ImagePath = PathAndNetworkClassifier.SanitizeTelemetry(passport.ImagePath),
                    passport.TrustTier,
                    IsScriptEngine = DetectionCatalog.ScriptEngines.Contains(passport.ProcessName),
                    passport.DestinationIp,
                    passport.DestinationPort,
                    DestinationHostname = PathAndNetworkClassifier.SanitizeTelemetry(passport.DestinationHostname),
                    passport.Protocol,
                    passport.Initiated,
                    RecentDnsDomains = sanitizedDns,
                    passport.FileMissingOnDisk,
                    passport.HasMotW,
                    passport.MaxPeEntropy,
                    passport.CumulativeRiskScore,
                    BehaviorChain = sanitizedChain
                },
                "Memory" => new
                {
                    Event = passport.EventType,
                    AttackerProcess = passport.ProcessName,
                    AttackerPath = PathAndNetworkClassifier.SanitizeTelemetry(passport.ImagePath),
                    passport.TrustTier,
                    TargetProcess = passport.TargetProcessName,
                    passport.GrantedAccess,
                    passport.FileMissingOnDisk,
                    passport.HasMotW,
                    passport.MaxPeEntropy,
                    passport.CumulativeRiskScore,
                    BehaviorChain = sanitizedChain
                },
                "ImageLoad" or "FileCreate" or "FileDelete" or "Registry" or "ProcessTampering" or
                "SysmonState" or "SysmonConfig" or "CanaryAccess" or "DotNetAssemblyLoad" or
                "DriverLoad" or "RawAccessRead" or "PipeEvent" or "WmiEvent" or "AmsiScriptBlock" or
                "DnsQuery" or "ProcessTerminateCorrelation" => new
                {
                    Event = passport.EventType,
                    passport.ProcessName,
                    ImagePath = PathAndNetworkClassifier.SanitizeTelemetry(passport.ImagePath),
                    passport.TrustTier,
                    TargetArtifact = PathAndNetworkClassifier.SanitizeTelemetry(passport.TargetArtifact),
                    TargetProcess = passport.TargetProcessName,
                    Details = passport.SanitizedCommandLine,
                    passport.FileMissingOnDisk,
                    passport.CumulativeRiskScore,
                    BehaviorChain = sanitizedChain
                },
                _ => new
                {
                    Event = passport.EventType,
                    passport.ProcessName,
                    ImagePath = PathAndNetworkClassifier.SanitizeTelemetry(passport.ImagePath),
                    passport.TrustTier,
                    ParentProcessPath = PathAndNetworkClassifier.SanitizeTelemetry(passport.ParentProcessPath),
                    passport.ParentTrustTier,
                    passport.SanitizedCommandLine,
                    passport.User,
                    passport.IntegrityLevel,
                    passport.CurrentDirectory,
                    passport.ParentCommandLine,
                    passport.FileMissingOnDisk,
                    passport.HasMotW,
                    passport.MotWZoneId,
                    passport.MaxPeEntropy,
                    passport.SuspiciousPeImports,
                    passport.CumulativeRiskScore,
                    BehaviorChain = sanitizedChain
                }
            };

            return JsonSerializer.Serialize(telemetryPayload, DossierJsonOptions);
        }

        public string EvaluatePolicy(string verdict, string ruleId, string childSha, EnrichmentPriority priority = EnrichmentPriority.P2_Postmortem)
        {
            if (_aiDisabled || _isShuttingDown() || priority == EnrichmentPriority.None)
            {
                SensorMetrics.RecordEnrichmentSkippedPolicy();
                return "DISABLED";
            }

            if (priority == EnrichmentPriority.P0_Urgent)
                return "PENDING";

            if (string.Equals(verdict, "CRITICAL", StringComparison.Ordinal))
            {
                if (!TryAllowCriticalPostmortemEnrichment(ruleId, childSha))
                {
                    SensorMetrics.RecordEnrichmentSkippedPolicy();
                    return "SKIPPED_POLICY";
                }
                return "PENDING";
            }

            if (!TryAllowSuspiciousEnrichment(ruleId, childSha))
            {
                SensorMetrics.RecordEnrichmentSkippedPolicy();
                return "SKIPPED_POLICY";
            }

            return "PENDING";
        }

        public bool TryEnqueue(EnrichmentWorkItem item)
        {
            bool written = item.Decision.EnrichmentPriority == EnrichmentPriority.P0_Urgent
                ? _urgentChannel.Writer.TryWrite(item)
                : _postmortemChannel.Writer.TryWrite(item);
            if (written)
                Signal();
            return written;
        }

        public void CompleteWriter()
        {
            _urgentChannel.Writer.TryComplete();
            _postmortemChannel.Writer.TryComplete();
            Signal();
        }

        private void Signal()
        {
            if (Volatile.Read(ref _disposed) != 0)
                return;

            if (Interlocked.Exchange(ref _hasSignal, 1) == 0)
            {
                try
                {
                    _signal.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Координатор уже освобождён при остановке.
                }
                catch (SemaphoreFullException)
                {
                    // Сигнал уже выставлен.
                }
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _signal.Dispose();
            }
        }

        public async Task RunWorkerAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested && !_isShuttingDown())
                {
                    GpuContentionSnapshot gpuState = GpuContentionMonitor.Shared.Sample(ollamaInferenceActive: false, consumeBusyTransition: true);
                    if (gpuState.TransitionedToBusy)
                    {
                        await HandleGpuBecameBusyAsync(gpuState, cancellationToken);
                    }

                    if (_urgentChannel.Reader.TryRead(out EnrichmentWorkItem? urgentItem))
                    {
                        await ProcessItemAsync(urgentItem, cancellationToken);
                        continue;
                    }

                    if (_postmortemChannel.Reader.TryRead(out EnrichmentWorkItem? postItem))
                    {
                        if (gpuState.IsExternalGpuBusy)
                        {
                            await DeferPostmortemForGpuAsync(postItem, gpuState, cancellationToken);
                        }
                        else
                        {
                            await ProcessItemAsync(postItem, cancellationToken);
                        }
                        continue;
                    }

                    if (!gpuState.IsExternalGpuBusy &&
                        (DateTime.UtcNow - _lastDeferredDrainUtc) >= DeferredDrainInterval &&
                        TryDequeueDeferredGpuItem(out EnrichmentWorkItem? deferredItem) &&
                        deferredItem != null)
                    {
                        _lastDeferredDrainUtc = DateTime.UtcNow;
                        await ProcessItemAsync(deferredItem, cancellationToken);
                        continue;
                    }

                    if (_urgentChannel.Reader.Completion.IsCompleted &&
                        _postmortemChannel.Reader.Completion.IsCompleted)
                    {
                        break;
                    }

                    // Периодический 10с пульс позволяет выгрузить idle-модель при запуске 3D-игры
                    // и плавно дренировать DEFERRED_GPU_BUSY после освобождения GPU.
                    bool signaled = await _signal.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
                    if (signaled)
                        Interlocked.Exchange(ref _hasSignal, 0);
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение воркера обогащения.
            }
            catch (ObjectDisposedException)
            {
                // Завершение при освобождении координатора.
            }
            catch (Exception ex)
            {
                _output.LogError("RunEnrichmentWorkerAsync", ex);
            }
            finally
            {
                await FlushDeferredQueueOnShutdownAsync().ConfigureAwait(false);
            }
        }

        private async Task FlushDeferredQueueOnShutdownAsync()
        {
            var remaining = new System.Collections.Generic.List<EnrichmentWorkItem>();
            lock (_deferredLock)
            {
                while (_deferredGpuQueue.Count > 0)
                    remaining.Add(_deferredGpuQueue.Dequeue());
                _deferredGpuKeys.Clear();
            }

            if (remaining.Count == 0)
                return;

            using var shutdownCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            foreach (EnrichmentWorkItem item in remaining)
            {
                SensorMetrics.RecordEnrichmentDropped();
                await MarkDeferredItemDroppedAsync(
                    item,
                    "Отложенный GPU-триаж отменён при остановке службы.",
                    shutdownCts.Token).ConfigureAwait(false);
            }
        }

        private async Task MarkDeferredItemDroppedAsync(EnrichmentWorkItem item, string comment, CancellationToken ct)
        {
            item.Passport.EnrichmentStatus = "SKIPPED_OVERLOAD";
            item.Passport.AiDecision = new TriageVerdict
            {
                Verdict = "UNCERTAIN",
                Action = "ADVISORY_ONLY",
                Confidence = 0,
                RiskScore = item.Passport.CumulativeRiskScore,
                MitreTechnique = "NONE",
                Outcome = TriageOutcomeKind.SkippedOverload,
                CaesarComment = comment
            };

            if (!item.Decision.ShouldSaveDossier)
                return;

            try
            {
                await IncidentStore.UpdateEnrichmentAsync(item.Passport.IncidentId, item.Passport, ct).ConfigureAwait(false);
            }
            catch
            {
                // Не прерываем остановку/вытеснение при таймауте или закрытой БД.
            }
        }

        private async Task HandleGpuBecameBusyAsync(GpuContentionSnapshot gpuState, CancellationToken cancellationToken)
        {
            bool unloaded = await CaesarBrain.TryUnloadModelAsync(cancellationToken);
            string unloadNote = unloaded ? "модель Ollama выгружена из VRAM (keep_alive=0)" : "P2 переведён в режим отложенного ожидания";
            _output.WriteLine(
                $"  [GPU-GUARD] Высокая внешняя нагрузка GPU (3D/Compute={gpuState.External3DAndComputePercent:F0}%, VRAM={gpuState.DedicatedVramUsedMb:F0}/{gpuState.DiscreteVramTotalMb:F0} МБ) — {unloadNote}.",
                ConsoleColor.DarkCyan);
        }

        private async Task DeferPostmortemForGpuAsync(EnrichmentWorkItem item, GpuContentionSnapshot gpuState, CancellationToken cancellationToken)
        {
            string dedupKey = $"{item.Decision.RuleId}|{item.Passport.ChildSha256}";
            EnrichmentWorkItem? evicted = null;
            bool enqueued = false;
            lock (_deferredLock)
            {
                if (_deferredGpuKeys.Add(dedupKey))
                {
                    if (_deferredGpuQueue.Count >= MaxDeferredGpuBacklog)
                    {
                        evicted = _deferredGpuQueue.Dequeue();
                        _deferredGpuKeys.Remove($"{evicted.Decision.RuleId}|{evicted.Passport.ChildSha256}");
                    }
                    _deferredGpuQueue.Enqueue(item);
                    enqueued = true;
                }
            }

            if (evicted != null)
            {
                SensorMetrics.RecordEnrichmentDropped();
                await MarkDeferredItemDroppedAsync(
                    evicted,
                    "Вытеснен из очереди DEFERRED_GPU_BUSY из-за переполнения буфера во время нагрузки GPU.",
                    cancellationToken).ConfigureAwait(false);
            }

            if (!enqueued)
            {
                SensorMetrics.RecordEnrichmentSkippedPolicy();
                await MarkDeferredItemDroppedAsync(
                    item,
                    $"Дубликат уже ожидает в очереди DEFERRED_GPU_BUSY (3D={gpuState.External3DAndComputePercent:F0}%, VRAM={gpuState.DedicatedVramUsedMb:F0} МБ).",
                    cancellationToken).ConfigureAwait(false);
                return;
            }

            item.Passport.EnrichmentStatus = "DEFERRED_GPU_BUSY";
            item.Passport.AiDecision = new TriageVerdict
            {
                Verdict = "UNCERTAIN",
                Action = "ADVISORY_ONLY",
                Confidence = 0,
                RiskScore = item.Passport.CumulativeRiskScore,
                MitreTechnique = "NONE",
                Outcome = TriageOutcomeKind.DeferredGpuBusy,
                CaesarComment = $"Триаж отложен из-за нагрузки GPU (3D={gpuState.External3DAndComputePercent:F0}%, VRAM={gpuState.DedicatedVramUsedMb:F0} МБ) — выполнится после освобождения."
            };

            if (item.Decision.ShouldSaveDossier)
            {
                await IncidentStore.UpdateEnrichmentAsync(item.Passport.IncidentId, item.Passport, cancellationToken);
            }
        }

        private bool TryDequeueDeferredGpuItem(out EnrichmentWorkItem? item)
        {
            lock (_deferredLock)
            {
                if (_deferredGpuQueue.Count == 0)
                {
                    item = null;
                    return false;
                }

                item = _deferredGpuQueue.Dequeue();
                _deferredGpuKeys.Remove($"{item.Decision.RuleId}|{item.Passport.ChildSha256}");
                return true;
            }
        }

        private async Task ProcessItemAsync(EnrichmentWorkItem item, CancellationToken cancellationToken)
        {
            if (_isShuttingDown()) return;

            try
            {
                Action? onGpuAcquired = item.Decision.EnrichmentPriority == EnrichmentPriority.P0_Urgent && _onUrgentInferenceStarted != null
                    ? () => _onUrgentInferenceStarted(item.Passport.IncidentId, TimeSpan.FromSeconds(18))
                    : null;

                TriageVerdict enrichment = await CaesarBrain.EnrichIncidentAsync(
                    item.TelemetryJson,
                    item.Decision.EnrichmentPriority,
                    cancellationToken,
                    onGpuAcquired);

                item.Passport.AiDecision = enrichment;
                item.Passport.EnrichmentStatus = enrichment.Outcome switch
                {
                    TriageOutcomeKind.Completed => "COMPLETED",
                    TriageOutcomeKind.SkippedOverload or TriageOutcomeKind.CircuitOpen => "SKIPPED_OVERLOAD",
                    TriageOutcomeKind.SkippedOffline => "OFFLINE_SKIPPED",
                    TriageOutcomeKind.DeferredGpuBusy => "DEFERRED_GPU_BUSY",
                    TriageOutcomeKind.Truncated => "TRUNCATED",
                    _ => "FAILED"
                };

                if (item.Passport.EnrichmentStatus == "COMPLETED")
                    SensorMetrics.RecordEnrichmentCompleted();
                else if (item.Passport.EnrichmentStatus is "SKIPPED_OVERLOAD" or "OFFLINE_SKIPPED")
                    SensorMetrics.RecordEnrichmentSkippedPolicy();
                else
                    SensorMetrics.RecordEnrichmentFailed();

                if (item.Decision.ShouldSaveDossier)
                {
                    await IncidentStore.UpdateEnrichmentAsync(item.Passport.IncidentId, item.Passport, cancellationToken);
                }

                _output.WriteLines(
                    ConsoleColor.Cyan,
                    $"  [LLM-ENRICH] {item.Passport.IncidentId} ({item.Passport.ProcessName}) -> " +
                    $"[{item.Passport.EnrichmentStatus}] {enrichment.Verdict} (conf:{enrichment.Confidence}%) | MITRE: {enrichment.MitreTechnique} | Риск: {enrichment.RiskScore}/100",
                    $"               {enrichment.CaesarComment}");

                if (item.Decision.EnrichmentPriority == EnrichmentPriority.P0_Urgent && _onUrgentVerdictReady != null)
                {
                    await _onUrgentVerdictReady(item.Passport.IncidentId, enrichment, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                SensorMetrics.RecordEnrichmentFailed();
                _output.LogError($"RunEnrichmentWorkerAsync ({item.Passport.IncidentId})", ex);

                if (item.Decision.EnrichmentPriority == EnrichmentPriority.P0_Urgent && _onUrgentVerdictReady != null)
                {
                    try
                    {
                        var fallback = new TriageVerdict
                        {
                            Verdict = "UNCERTAIN",
                            Action = "ADVISORY_ONLY",
                            Confidence = 0,
                            RiskScore = 50,
                            MitreTechnique = "NONE",
                            CaesarComment = $"Ошибка конвейера обогащения L3 ({ex.GetType().Name}) — вынесен безопасный UNCERTAIN.",
                            Outcome = TriageOutcomeKind.Error
                        };
                        await _onUrgentVerdictReady(item.Passport.IncidentId, fallback, cancellationToken);
                    }
                    catch (Exception cbEx)
                    {
                        _output.LogError($"RunEnrichmentWorkerAsync.UrgentFallback ({item.Passport.IncidentId})", cbEx);
                    }
                }
            }
        }

        private bool TryAllowCriticalPostmortemEnrichment(string ruleId, string childSha)
        {
            if (_postmortemChannel.Reader.Count >= 48)
                return false;

            long nowTicks = DateTime.UtcNow.Ticks;
            string key = $"CRIT|{ruleId}|{childSha}";
            if (_suspiciousEnrichCooldowns.TryGetValue(key, out long lastKeyTicks) &&
                (nowTicks - lastKeyTicks) < SuspiciousKeyEnrichCooldown.Ticks)
            {
                return false;
            }

            _suspiciousEnrichCooldowns[key] = nowTicks;
            return true;
        }

        private bool TryAllowSuspiciousEnrichment(string ruleId, string childSha)
        {
            if (_postmortemChannel.Reader.Count >= MaxSuspiciousEnrichQueueDepth)
                return false;

            long nowTicks = DateTime.UtcNow.Ticks;
            long lastGlobal = Volatile.Read(ref _lastGlobalSuspiciousEnrichTicks);
            if ((nowTicks - lastGlobal) < SuspiciousGlobalEnrichCooldown.Ticks)
                return false;

            string key = $"{ruleId}|{childSha}";
            if (_suspiciousEnrichCooldowns.TryGetValue(key, out long lastKeyTicks) &&
                (nowTicks - lastKeyTicks) < SuspiciousKeyEnrichCooldown.Ticks)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _lastGlobalSuspiciousEnrichTicks, nowTicks, lastGlobal) != lastGlobal)
                return false;

            _suspiciousEnrichCooldowns[key] = nowTicks;
            if (_suspiciousEnrichCooldowns.Count > 1024)
            {
                long cutoff = nowTicks - SuspiciousKeyEnrichCooldown.Ticks;
                foreach (var kv in _suspiciousEnrichCooldowns)
                {
                    if (kv.Value < cutoff)
                        _suspiciousEnrichCooldowns.TryRemove(kv.Key, out _);
                }
            }

            return true;
        }
    }
}
