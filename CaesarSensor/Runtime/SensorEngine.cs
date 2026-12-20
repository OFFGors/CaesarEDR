using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using CaesarSensor.Ai;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Runtime.Handlers;
using CaesarSensor.Storage;
using CaesarSensor.Telemetry;
using CaesarSensor.Trust;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Независимый от консоли оркестратор сенсора: управляет приоритетным и обычным каналами событий, воркерами,
    /// источником телеметрии, периодическим обслуживанием и корректной разморозкой процессов при остановке.
    /// </summary>
    internal sealed class SensorEngine
    {
        private readonly SensorOptions _options;
        private readonly ISensorOutput _output;
        private readonly SensorLifecycle _lifecycle = new();
        private readonly SelfProcessIdentity _selfIdentity;
        private readonly TrustedInferenceRegistry _inferenceRegistry = new();
        private readonly ProcessRiskTracker _riskTracker = new();
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly DeterministicRuleEngine _ruleEngine;
        private readonly ILevel2Scorer _level2Scorer;
        private readonly FeatureDatasetLogger _datasetLogger;
        private readonly ProcessEnforcementService _enforcement;
        private readonly QuarantineService _quarantine;
        private readonly NetworkContainmentService _networkContainment;
        private readonly PersistenceRemediationService _remediation;
        private readonly EnrichmentCoordinator _enrichment;
        private readonly ConsensusPolicyEngine _policyEngine;
        private readonly SoftQuarantineManager _softQuarantine;
        private readonly ResponseExecutor _responseExecutor;
        private readonly DetectionPipeline _pipeline;

        private readonly ProcessEventHandler _processHandler;
        private readonly NetworkEventHandler _networkHandler;
        private readonly MemoryEventHandler _memoryHandler;
        private readonly ArtifactEventHandler _artifactHandler;

        private enum ShardEventKind : byte
        {
            Sysmon = 0,
            Canary = 1,
            DotNetEtw = 2,
            PowerShellScriptBlock = 3
        }

        private readonly record struct ShardEvent(
            ShardEventKind Kind,
            ParsedSysmonEvent Sysmon,
            CanaryAccessEvent Canary,
            DotNetAssemblyLoadEvent DotNetEtw,
            PowerShellScriptBlockEvent ScriptBlock = default);

        private sealed class WorkerShard : IDisposable
        {
            public Channel<ShardEvent> TamperChannel { get; }
            public Channel<ShardEvent> CriticalChannel { get; }
            public Channel<ParsedSysmonEvent> NormalChannel { get; }

            private readonly SemaphoreSlim _signal = new(0, 1);
            private int _hasSignal;
            private int _disposed;

            public WorkerShard()
            {
                TamperChannel = Channel.CreateBounded<ShardEvent>(
                    new BoundedChannelOptions(512)
                    {
                        FullMode = BoundedChannelFullMode.DropOldest,
                        SingleReader = true,
                        SingleWriter = false
                    },
                    itemDropped: static _ => SensorMetrics.RecordEventDropped());

                CriticalChannel = Channel.CreateBounded<ShardEvent>(
                    new BoundedChannelOptions(2048)
                    {
                        FullMode = BoundedChannelFullMode.DropOldest,
                        SingleReader = true,
                        SingleWriter = false
                    },
                    itemDropped: static _ => SensorMetrics.RecordEventDropped());

                NormalChannel = Channel.CreateBounded<ParsedSysmonEvent>(
                    new BoundedChannelOptions(4096)
                    {
                        FullMode = BoundedChannelFullMode.DropOldest,
                        SingleReader = true,
                        SingleWriter = false
                    },
                    itemDropped: static _ => SensorMetrics.RecordEventDropped());
            }

            public int QueuedCount =>
                TamperChannel.Reader.Count +
                CriticalChannel.Reader.Count +
                NormalChannel.Reader.Count;

            public bool TryWriteTamper(ShardEvent item)
            {
                bool written = TamperChannel.Writer.TryWrite(item);
                if (written) Signal();
                return written;
            }

            public bool TryWriteCritical(ShardEvent item)
            {
                bool written = CriticalChannel.Writer.TryWrite(item);
                if (written) Signal();
                return written;
            }

            public bool TryWriteNormal(ParsedSysmonEvent item)
            {
                bool written = NormalChannel.Writer.TryWrite(item);
                if (written) Signal();
                return written;
            }

            public Task WaitForSignalAsync(CancellationToken cancellationToken)
            {
                return _signal.WaitAsync(cancellationToken);
            }

            public void ResetSignalFlag()
            {
                Interlocked.Exchange(ref _hasSignal, 0);
            }

            public bool AllCompleted =>
                TamperChannel.Reader.Completion.IsCompleted &&
                CriticalChannel.Reader.Completion.IsCompleted &&
                NormalChannel.Reader.Completion.IsCompleted;

            public void CompleteWriters()
            {
                TamperChannel.Writer.TryComplete();
                CriticalChannel.Writer.TryComplete();
                NormalChannel.Writer.TryComplete();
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
                        // Шард уже освобождён при остановке.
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
        }

        private readonly WorkerShard[] _shards;

        private readonly ITelemetrySource _telemetrySource;
        private readonly HoneypotCanaryManager _canaryManager;
        private readonly DotNetRuntimeEtwSource _dotNetEtwSource;
        private readonly PowerShellScriptBlockSource _psScriptBlockSource;
        private readonly List<Task> _backgroundTasks = new();
        private readonly DateTime _startedAtUtc = DateTime.UtcNow;
        private int _shutdownInitiated;
        private int _flushCompleted;
        private string _shutdownTrigger = "Shutdown";

        public SensorEngine(SensorOptions options, ISensorOutput output)
        {
            _options = options;
            _output = output;
            _selfIdentity = NativeProcessApi.QuerySelfParentIdentity(_output.LogError);

            _trackedRegistry = new TrackedProcessRegistry(_riskTracker);
            _ruleEngine = new DeterministicRuleEngine(_selfIdentity.SelfPid);
            _level2Scorer = new OnnxLevel2Scorer(_options.MlModelPath, shadowMode: !_options.MlActiveMode, _output);
            _datasetLogger = new FeatureDatasetLogger(_options.CollectFeatures, _options.MlDir, _output, _options.DatasetOutputPathOverride);
            _enforcement = new ProcessEnforcementService(_options.EnforceMode, _selfIdentity.SelfPid, () => _lifecycle.IsShuttingDown, _output);
            _quarantine = new QuarantineService(_options.QuarantineDir, _options.EnforceMode, _output);
            _networkContainment = new NetworkContainmentService(_options.EnforceMode, _output);
            _remediation = new PersistenceRemediationService(_options.QuarantineDir, _output);
            _enrichment = new EnrichmentCoordinator(_options.AiDisabled, () => _lifecycle.IsShuttingDown, _output);
            _policyEngine = new ConsensusPolicyEngine(_options.EnforceMode);
            _softQuarantine = new SoftQuarantineManager(
                _options.EnforceMode,
                _enforcement,
                _quarantine,
                _policyEngine,
                _riskTracker,
                _networkContainment,
                _remediation,
                _output);
            _enrichment.AttachUrgentVerdictCallback(_softQuarantine.ApplyL3VerdictAsync);
            _enrichment.AttachUrgentInferenceStartedCallback(_softQuarantine.ExtendTtlIfActive);
            _responseExecutor = new ResponseExecutor(
                _options,
                _lifecycle,
                _enforcement,
                _trackedRegistry,
                _quarantine,
                _remediation,
                _enrichment,
                _softQuarantine,
                _output);
            _pipeline = new DetectionPipeline(
                _options,
                _ruleEngine,
                _riskTracker,
                _level2Scorer,
                _trackedRegistry,
                _policyEngine,
                _responseExecutor,
                _datasetLogger,
                _output);

            _processHandler = new ProcessEventHandler(
                _selfIdentity.SelfPid, _inferenceRegistry, _riskTracker, _trackedRegistry, _pipeline, _output);
            _networkHandler = new NetworkEventHandler(
                _selfIdentity.SelfPid, _inferenceRegistry, _riskTracker, _trackedRegistry, _pipeline, _output);
            _memoryHandler = new MemoryEventHandler(
                _selfIdentity, _inferenceRegistry, _ruleEngine, _riskTracker, _trackedRegistry, _pipeline, _output, EnqueueDeferredMemoryEvent);
            _artifactHandler = new ArtifactEventHandler(
                _selfIdentity.SelfPid, _inferenceRegistry, _trackedRegistry, _remediation, _pipeline, _output);

            _shards = new WorkerShard[Math.Max(1, _options.WorkerCount)];
            for (int i = 0; i < _shards.Length; i++)
            {
                _shards[i] = new WorkerShard();
            }

            _telemetrySource = new SysmonTelemetrySource(EnqueueEvent, () => _lifecycle.IsShuttingDown, _output);
            _canaryManager = new HoneypotCanaryManager(
                _selfIdentity.SelfPid,
                EnqueueCanaryEvent,
                () => _lifecycle.IsShuttingDown,
                _output,
                onSecurityTamper: (kind, desc) => EnqueueEvent(new ParsedSysmonEvent(
                    EventId: 4,
                    ProcessId: 0,
                    SecondaryProcessId: 0,
                    Image: "",
                    SecondaryImage: "",
                    CommandLine: "",
                    Hashes: "",
                    UtcTime: DateTime.UtcNow.ToString("O"),
                    DestinationIp: "",
                    DestinationPort: "",
                    GrantedAccess: "",
                    TargetArtifact: kind,
                    ArtifactDetails: desc)));
            _dotNetEtwSource = new DotNetRuntimeEtwSource(
                _selfIdentity.SelfPid,
                EnqueueDotNetEtwEvent,
                () => _lifecycle.IsShuttingDown,
                _output,
                onUnexpectedStop: reason => EnqueueEvent(new ParsedSysmonEvent(
                    EventId: 4,
                    ProcessId: 0,
                    SecondaryProcessId: 0,
                    Image: "",
                    SecondaryImage: "",
                    CommandLine: "",
                    Hashes: "",
                    UtcTime: DateTime.UtcNow.ToString("O"),
                    DestinationIp: "",
                    DestinationPort: "",
                    GrantedAccess: "",
                    TargetArtifact: "DotNetEtwSessionStopped",
                    ArtifactDetails: reason)));
            _psScriptBlockSource = new PowerShellScriptBlockSource(
                _selfIdentity.SelfPid,
                EnqueuePowerShellScriptBlockEvent,
                () => _lifecycle.IsShuttingDown,
                _output);
        }

        public int SelfPid => _selfIdentity.SelfPid;
        public bool IsShuttingDown => _lifecycle.IsShuttingDown;

        public void Start()
        {
            Directory.CreateDirectory(_options.QuarantineDir);
            IncidentStore.Initialize(_options.QuarantineDir);

            BaselineManager.ConfigurePolicyValidator(entry =>
                CommandLineIndicators.IsBaselineEntryPolicyValid(
                    entry.ParentName,
                    entry.ChildName,
                    entry.CommandLine,
                    entry.Reason,
                    string.Equals(entry.ParentSha256, "NETWORK", StringComparison.Ordinal)));

            try
            {
                Process.EnterDebugMode();
                _output.WriteLine($"[OK] SeDebugPrivilege активна. Сейф досье: {_options.QuarantineDir}", ConsoleColor.Green);
            }
            catch (Exception ex)
            {
                _output.WriteErrorLine($"[SENSOR-WARN] EnterDebugMode: {ex.Message}");
            }

            if (NativeProcessApi.TryHardenCurrentProcessDacl(_output.LogError, serviceStrictMode: _options.IsServiceMode))
            {
                string daclMode = _options.IsServiceMode ? "SYSTEM=Full, Admins=QueryOnly" : "SYSTEM + Administrators";
                _output.WriteLine($"[OK] DACL процесса сенсора защищён ({daclMode}).", ConsoleColor.Green);
            }

            _inferenceRegistry.Initialize(_output);
            CaesarBrain.ConfigureTrustedInferenceRegistry(_inferenceRegistry);
            _output.WriteLine($"[OK] Локальных SHA-256 бинарников Ollama зафиксировано: {_inferenceRegistry.Count}", ConsoleColor.Gray);
            _output.WriteLine($"[OK] Операторский allowlist (HMAC): {OperatorAllowlistManager.Count} записей.", ConsoleColor.Gray);
            if (_level2Scorer.IsModelLoaded)
            {
                _output.WriteLine($"[OK] Уровень 2 (CPU ONNX): загружен ({_options.MlModelPath} | {_level2Scorer.ModelMetadataSummary}) | Режим: {(_level2Scorer.IsShadowMode ? "SHADOW (--ml-shadow)" : "ACTIVE (SoftQuarantine)")}", ConsoleColor.Gray);
            }
            else
            {
                _output.WriteLine($"[INFO] Уровень 2 (CPU ONNX): модель {_options.MlModelPath} не найдена — активен PassThrough.", ConsoleColor.Gray);
            }
            if (_datasetLogger.IsEnabled)
            {
                _output.WriteLine($"[OK] Сбор датасета L2 (--collect-features): {_datasetLogger.OutputPath}", ConsoleColor.Gray);
            }
            if (_canaryManager.TryStart(out string canaryStatus))
            {
                _output.WriteLine($"[OK] Канареечные ловушки (Honeypot): активны ({canaryStatus}).", ConsoleColor.Gray);
            }
            else
            {
                _output.WriteErrorLine($"[CANARY-WARN] Канареечные ловушки не активированы: {canaryStatus}.");
            }

            if (_dotNetEtwSource.TryStart(out string etwStatus))
            {
                _output.WriteLine($"[OK] ETW-сенсор (.NET Runtime): активен ({etwStatus}).", ConsoleColor.Gray);
            }
            else
            {
                _output.WriteErrorLine($"[ETW-WARN] ETW-сенсор (.NET Runtime) не активирован: {etwStatus}.");
            }
            if (_psScriptBlockSource.TryStart(out string psStatus))
            {
                _output.WriteLine($"[OK] PowerShell ScriptBlock (4104): активен ({psStatus}).", ConsoleColor.Gray);
            }
            else
            {
                _output.WriteErrorLine($"[PS-WARN] PowerShell ScriptBlock (4104) не активирован: {psStatus}.");
            }

            for (int i = 0; i < _shards.Length; i++)
            {
                WorkerShard shard = _shards[i];
                _backgroundTasks.Add(Task.Run(() => RunEventWorkerAsync(shard, _lifecycle.Token)));
            }
            _backgroundTasks.Add(Task.Run(() => _memoryHandler.RunDeferredChecksAsync(_lifecycle.Token)));
            _backgroundTasks.Add(Task.Run(() => _softQuarantine.RunTtlSupervisorAsync(_lifecycle.Token)));
            _backgroundTasks.Add(Task.Run(() => _datasetLogger.RunWriterAsync(_lifecycle.Token)));
            _backgroundTasks.Add(Task.Run(() => RunTrackedProcessReaperAsync(_lifecycle.Token)));
            _backgroundTasks.Add(Task.Run(() => _enrichment.RunWorkerAsync(_lifecycle.Token)));
            _backgroundTasks.Add(Task.Run(() => RunIncidentRetentionLoopAsync(_lifecycle.Token)));
            if (_canaryManager.IsActive)
            {
                _backgroundTasks.Add(Task.Run(() => _canaryManager.RunSupervisorAsync(_lifecycle.Token)));
            }
            if (_dotNetEtwSource.IsActive)
            {
                _backgroundTasks.Add(Task.Run(() => _dotNetEtwSource.RunSupervisorAsync(_lifecycle.Token)));
            }

            _telemetrySource.TryStart();
            _backgroundTasks.Add(Task.Run(() => _telemetrySource.RunSupervisorAsync(_lifecycle.Token)));
        }

        public void InitiateShutdown(string trigger)
        {
            if (Interlocked.Exchange(ref _shutdownInitiated, 1) != 0)
                return;

            _shutdownTrigger = string.IsNullOrWhiteSpace(trigger) ? "Shutdown" : trigger;
            _lifecycle.RequestShutdown(_output, _shutdownTrigger);
            _telemetrySource.Stop();
            _canaryManager.Stop();
            _dotNetEtwSource.Stop();
            _psScriptBlockSource.Stop();
            foreach (WorkerShard shard in _shards)
            {
                shard.CompleteWriters();
            }
            _memoryHandler.CompleteDeferredWriter();
            _datasetLogger.CompleteWriter();
            _enrichment.CompleteWriter();
        }

        public void WaitForShutdownAndFlush(TimeSpan timeout)
        {
            if (Interlocked.Exchange(ref _flushCompleted, 1) != 0)
                return;

            bool allWorkersCompleted = false;
            try
            {
                allWorkersCompleted = Task.WhenAll(_backgroundTasks).Wait(timeout);
                if (!allWorkersCompleted)
                {
                    _output.WriteErrorLine($"[SENSOR-WARN] Не все фоновые задачи завершились за {timeout.TotalSeconds:F1}с — выполняю безопасную разморозку и сброс буферов.");
                }
            }
            catch (Exception ex)
            {
                _output.LogError("Main worker shutdown", ex);
            }
            finally
            {
                // Разморозка выполняется строго ПОСЛЕ дренажа воркеров, чтобы in-flight воркер не оставил процесс замороженным.
                _softQuarantine.CleanupAllOnShutdown(_shutdownTrigger);
                _networkContainment.Dispose();
                _trackedRegistry.CleanupAllFrozen(_shutdownTrigger, _enforcement.TryResumeVerifiedProcess, _output);

                _telemetrySource.Dispose();
                _canaryManager.Dispose();
                _dotNetEtwSource.Dispose();
                _psScriptBlockSource.Dispose();
                if (allWorkersCompleted)
                {
                    _level2Scorer.Dispose();
                    foreach (WorkerShard shard in _shards)
                    {
                        shard.Dispose();
                    }
                    _enrichment.Dispose();
                }
                Ai.GpuContentionMonitor.Shared.Dispose();
                BaselineManager.FlushOnShutdown();
                IncidentStore.Shutdown();
                _lifecycle.Dispose();
            }
        }

        public List<PendingApprovalSummary> GetPendingApprovals() => _softQuarantine.GetPendingApprovals();

        public Task<bool> ResolvePendingApprovalAsync(string incidentId, bool killAndQuarantine)
            => _softQuarantine.ResolvePendingApprovalAsync(incidentId, killAndQuarantine, _lifecycle.Token);

        public string GetMetricsSummary()
        {
            int totalQueued = GetTotalEventQueueDepth();
            return SensorMetrics.FormatSummary(
                _trackedRegistry.Count,
                totalQueued,
                _enrichment.QueueDepth);
        }

        public int GetTotalEventQueueDepth()
        {
            int totalQueued = 0;
            foreach (WorkerShard shard in _shards)
                totalQueued += shard.QueuedCount;
            return totalQueued;
        }

        public int TrackedProcessCount => _trackedRegistry.Count;
        public int EnrichmentQueueDepth => _enrichment.QueueDepth;
        public DateTime StartedAtUtc => _startedAtUtc;
        public SensorOptions Options => _options;
        public bool IsLevel2Loaded => _level2Scorer.IsModelLoaded;
        public bool IsLevel2ShadowMode => _level2Scorer.IsShadowMode;
        public string Level2MetadataSummary => _level2Scorer.ModelMetadataSummary;

        /// <summary>
        /// Инжектирует внешний tamper-алерт (например, от CaesarWatchdog после аварийного перезапуска службы)
        /// в приоритетный TamperChannel для записи в incidents.db, EventLog и live-поток.
        /// </summary>
        public void InjectExternalTamperAlert(string kind, string description)
        {
            if (_lifecycle.IsShuttingDown)
                return;

            string safeKind = string.IsNullOrWhiteSpace(kind) ? "WatchdogServiceRecovery" : kind.Trim();
            string safeDesc = string.IsNullOrWhiteSpace(description) ? "External tamper detected" : description.Trim();
            EnqueueEvent(new ParsedSysmonEvent(
                EventId: 4,
                ProcessId: 0,
                SecondaryProcessId: 0,
                Image: "",
                SecondaryImage: "",
                CommandLine: "",
                Hashes: "",
                UtcTime: DateTime.UtcNow.ToString("O"),
                DestinationIp: "",
                DestinationPort: "",
                GrantedAccess: "",
                TargetArtifact: safeKind,
                ArtifactDetails: safeDesc));
        }

        private WorkerShard GetShardForPid(int pid)
        {
            if (pid <= 4 || _shards.Length == 1)
                return _shards[0];

            // В Windows PID всегда кратен 4 — сдвиг >> 2 обеспечивает равномерное распределение по 2/4 шардам.
            return _shards[(int)(((uint)pid >> 2) % (uint)_shards.Length)];
        }

        private void EnqueueCanaryEvent(CanaryAccessEvent evt)
        {
            SensorMetrics.RecordEventReceived();
            GetShardForPid(evt.ProcessId).TryWriteTamper(new ShardEvent(ShardEventKind.Canary, default, evt, default));
        }

        private void EnqueueDotNetEtwEvent(DotNetAssemblyLoadEvent evt)
        {
            SensorMetrics.RecordEventReceived();
            GetShardForPid(evt.ProcessId).TryWriteCritical(new ShardEvent(ShardEventKind.DotNetEtw, default, default, evt));
        }

        private void EnqueuePowerShellScriptBlockEvent(PowerShellScriptBlockEvent evt)
        {
            SensorMetrics.RecordEventReceived();
            GetShardForPid(evt.ProcessId).TryWriteCritical(new ShardEvent(ShardEventKind.PowerShellScriptBlock, default, default, default, evt));
        }

        private void EnqueueDeferredMemoryEvent(ParsedSysmonEvent evt)
        {
            if (_lifecycle.IsShuttingDown)
                return;

            GetShardForPid(evt.ProcessId).TryWriteCritical(new ShardEvent(ShardEventKind.Sysmon, evt, default, default));
        }

        private void EnqueueEvent(ParsedSysmonEvent evt)
        {
            WorkerShard shard = GetShardForPid(evt.ProcessId);
            if (IsTamperOrSelfDefenseEvent(evt))
                shard.TryWriteTamper(new ShardEvent(ShardEventKind.Sysmon, evt, default, default));
            else if (IsHighPriorityEvent(evt))
                shard.TryWriteCritical(new ShardEvent(ShardEventKind.Sysmon, evt, default, default));
            else
                shard.TryWriteNormal(evt);
        }

        private bool IsTamperOrSelfDefenseEvent(ParsedSysmonEvent evt)
        {
            if (evt.EventId is 4 or 16 or 25)
                return true;

            if (evt.EventId is 8 or 10)
            {
                if (evt.SecondaryProcessId == _selfIdentity.SelfPid)
                    return true;

                string targetName = Path.GetFileName(evt.SecondaryImage).ToLowerInvariant();
                if (_ruleEngine.IsSelfDefenseMemoryTarget(evt.SecondaryProcessId, evt.SecondaryImage, targetName))
                    return true;
            }

            return false;
        }

        private bool IsHighPriorityEvent(ParsedSysmonEvent evt)
        {
            if (evt.EventId is 1 or 8 or 26)
                return true;

            if (evt.EventId == 10)
            {
                string targetName = Path.GetFileName(evt.SecondaryImage).ToLowerInvariant();
                if (DetectionCatalog.CriticalMemoryTargets.Contains(targetName))
                {
                    return true;
                }
            }

            return false;
        }

        private async Task RunEventWorkerAsync(WorkerShard shard, CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested && !_lifecycle.IsShuttingDown)
                {
                    if (shard.TamperChannel.Reader.TryRead(out ShardEvent tamperItem))
                    {
                        await DispatchShardEventAsync(tamperItem);
                        SensorMetrics.RecordEventProcessed();
                        continue;
                    }

                    if (shard.CriticalChannel.Reader.TryRead(out ShardEvent critItem))
                    {
                        await DispatchShardEventAsync(critItem);
                        SensorMetrics.RecordEventProcessed();
                        continue;
                    }

                    if (shard.NormalChannel.Reader.TryRead(out ParsedSysmonEvent normEvt))
                    {
                        await ProcessSysmonEventAsync(normEvt);
                        SensorMetrics.RecordEventProcessed();
                        continue;
                    }

                    if (shard.AllCompleted)
                        break;

                    await shard.WaitForSignalAsync(cancellationToken).ConfigureAwait(false);
                    shard.ResetSignalFlag();
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение воркера при остановке сенсора.
            }
            catch (ObjectDisposedException)
            {
                // Завершение при освобождении шарда.
            }
            catch (Exception ex)
            {
                _output.LogError("RunEventWorkerAsync", ex);
            }
        }

        private Task DispatchShardEventAsync(ShardEvent item) => item.Kind switch
        {
            ShardEventKind.Canary => ProcessCanaryEventAsync(item.Canary),
            ShardEventKind.DotNetEtw => ProcessDotNetEtwEventAsync(item.DotNetEtw),
            ShardEventKind.PowerShellScriptBlock => ProcessPowerShellScriptBlockEventAsync(item.ScriptBlock),
            _ => ProcessSysmonEventAsync(item.Sysmon)
        };

        private async Task ProcessPowerShellScriptBlockEventAsync(PowerShellScriptBlockEvent evt)
        {
            try
            {
                await _artifactHandler.HandlePowerShellScriptBlockAsync(evt);
            }
            catch (Exception ex)
            {
                _output.LogError("ProcessPowerShellScriptBlockEventAsync", ex);
            }
        }

        private async Task ProcessCanaryEventAsync(CanaryAccessEvent evt)
        {
            try
            {
                await _artifactHandler.HandleCanaryAccessAsync(evt);
            }
            catch (Exception ex)
            {
                _output.LogError("ProcessCanaryEventAsync", ex);
            }
        }

        private async Task ProcessDotNetEtwEventAsync(DotNetAssemblyLoadEvent evt)
        {
            try
            {
                await _artifactHandler.HandleDotNetAssemblyLoadAsync(evt);
            }
            catch (Exception ex)
            {
                _output.LogError("ProcessDotNetEtwEventAsync", ex);
            }
        }

        private async Task ProcessSysmonEventAsync(ParsedSysmonEvent evt)
        {
            try
            {
                if (evt.EventId == 1) await _processHandler.HandleProcessCreateAsync(evt);
                else if (evt.EventId == 3) await _networkHandler.HandleNetworkConnectionAsync(evt);
                else if (evt.EventId is 4 or 16 or 255) await _artifactHandler.HandleSysmonTamperEventAsync(evt);
                else if (evt.EventId == 5) await _processHandler.HandleProcessTerminateAsync(evt);
                else if (evt.EventId == 6) await _artifactHandler.HandleDriverLoadAsync(evt);
                else if (evt.EventId == 7) await _artifactHandler.HandleImageLoadAsync(evt);
                else if (evt.EventId == 8 || evt.EventId == 10) await _memoryHandler.HandleMemoryAccessAsync(evt);
                else if (evt.EventId == 9) await _artifactHandler.HandleRawAccessReadAsync(evt);
                else if (evt.EventId == 11) await _artifactHandler.HandleFileCreateAsync(evt);
                else if (evt.EventId is 12 or 13 or 14) await _artifactHandler.HandleRegistryEventAsync(evt);
                else if (evt.EventId is 17 or 18) await _artifactHandler.HandlePipeEventAsync(evt);
                else if (evt.EventId is 19 or 20 or 21) await _artifactHandler.HandleWmiEventAsync(evt);
                else if (evt.EventId == 22) await _networkHandler.HandleDnsQueryAsync(evt);
                else if (evt.EventId == 25) await _memoryHandler.HandleProcessTamperingAsync(evt);
                else if (evt.EventId == 26) await _artifactHandler.HandleFileDeleteAsync(evt);
            }
            catch (Exception ex)
            {
                _output.LogError($"ProcessSysmonEventAsync (EventID={evt.EventId})", ex);
            }
        }

        private async Task RunTrackedProcessReaperAsync(CancellationToken cancellationToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
            try
            {
                while (await timer.WaitForNextTickAsync(cancellationToken))
                {
                    if (_lifecycle.IsShuttingDown)
                        break;

                    _trackedRegistry.SweepOnce(DateTime.UtcNow, _enforcement.TryResumeVerifiedProcess, _output.LogError);
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение reaper при остановке сенсора.
            }
            catch (Exception ex)
            {
                _output.LogError("RunTrackedProcessReaperAsync", ex);
            }
        }

        private async Task RunIncidentRetentionLoopAsync(CancellationToken cancellationToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
            try
            {
                await IncidentStore.RunRetentionSweepAsync(cancellationToken);

                while (await timer.WaitForNextTickAsync(cancellationToken))
                {
                    if (_lifecycle.IsShuttingDown) break;
                    await IncidentStore.RunRetentionSweepAsync(cancellationToken);
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение цикла ротации.
            }
            catch (Exception ex)
            {
                _output.LogError("RunIncidentRetentionLoopAsync", ex);
            }
        }
    }
}
