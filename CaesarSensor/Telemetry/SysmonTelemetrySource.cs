using System;
using System.Diagnostics.Eventing.Reader;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Telemetry
{
    /// <summary>
    /// Поставщик событий Sysmon из журнала Microsoft-Windows-Sysmon/Operational с закладкой,
    /// мониторингом EventID 4/16 и экспоненциальным backoff при сбоях подписки.
    /// </summary>
    internal sealed class SysmonTelemetrySource : ITelemetrySource
    {
        private const string SysmonLogName = "Microsoft-Windows-Sysmon/Operational";
        private const string SystemLogName = "System";
        private const string SysmonEventQuery =
            "*[System[((EventID>=1 and EventID<=26) or EventID=255)]]";
        private const string SystemLogClearQuery = "*[System[(EventID=104)]]";

        private const long HealthyWatcherResetMs = 30_000;

        private readonly Action<ParsedSysmonEvent> _onParsedEvent;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;

        private readonly object _watcherLock = new();
        private EventLogWatcher? _watcher;
        private EventLogWatcher? _systemClearWatcher;
        private EventBookmark? _lastBookmark;
        private int _watcherRestartRequested;
        private long _watcherStartedTicks;
        private int _consecutiveErrors;
        private readonly SemaphoreSlim _watcherRestartSignal = new(0, 1);

        public SysmonTelemetrySource(
            Action<ParsedSysmonEvent> onParsedEvent,
            Func<bool> isShuttingDown,
            ISensorOutput output)
        {
            _onParsedEvent = onParsedEvent;
            _isShuttingDown = isShuttingDown;
            _output = output;
        }

        public bool TryStart()
        {
            if (!TryStartOrRecreateWatcher(isRestart: false))
            {
                RequestWatcherRestart();
                return false;
            }

            return true;
        }

        public void Stop()
        {
            DisposeWatcherSafe();
        }

        public async Task RunSupervisorAsync(CancellationToken cancellationToken)
        {
            int backoffSeconds = 1;
            try
            {
                while (!cancellationToken.IsCancellationRequested && !_isShuttingDown())
                {
                    await _watcherRestartSignal.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                    if (_isShuttingDown()) break;

                    bool needsRestart = Interlocked.Exchange(ref _watcherRestartRequested, 0) == 1;
                    if (!needsRestart)
                    {
                        lock (_watcherLock)
                        {
                            needsRestart = _watcher == null || !_watcher.Enabled;
                        }
                    }

                    if (!needsRestart)
                        continue;

                    long startedTicks = Interlocked.Read(ref _watcherStartedTicks);
                    if (startedTicks > 0 && (Environment.TickCount64 - startedTicks) >= HealthyWatcherResetMs)
                    {
                        backoffSeconds = 1;
                        Interlocked.Exchange(ref _consecutiveErrors, 0);
                    }

                    await Task.Delay(TimeSpan.FromSeconds(backoffSeconds), cancellationToken);
                    if (_isShuttingDown()) break;

                    if (TryStartOrRecreateWatcher(isRestart: true))
                    {
                        if (Volatile.Read(ref _consecutiveErrors) <= 1)
                            _output.WriteErrorLine("[SENSOR-INFO] Подписка EventLogWatcher успешно восстановлена.");

                        backoffSeconds = Math.Min(backoffSeconds * 2, 30);
                    }
                    else
                    {
                        backoffSeconds = Math.Min(backoffSeconds * 2, 30);
                        RequestWatcherRestart();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение супервизора.
            }
            catch (Exception ex)
            {
                _output.LogError("RunWatcherSupervisorAsync", ex);
            }
        }

        public void Dispose()
        {
            DisposeWatcherSafe();
            _watcherRestartSignal.Dispose();
        }

        private void OnSysmonEvent(object? sender, EventRecordWrittenEventArgs e)
        {
            using EventRecord? record = e.EventRecord;
            if (_isShuttingDown()) return;

            if (e.EventException != null)
            {
                if (e.EventException is OperationCanceledException)
                    return;

                SensorMetrics.RecordWatcherError();
                int errCount = Interlocked.Increment(ref _consecutiveErrors);
                if (errCount <= 3 || errCount % 10 == 0)
                    _output.LogError("EventLogWatcher", e.EventException);
                RequestWatcherRestart();
                return;
            }

            if (record == null) return;

            try
            {
                Interlocked.Exchange(ref _consecutiveErrors, 0);

                try
                {
                    EventBookmark? bookmark = record.Bookmark;
                    if (bookmark != null)
                        Volatile.Write(ref _lastBookmark, bookmark);
                }
                catch (Exception ex)
                {
                    _output.LogError("SysmonTelemetrySource.Bookmark", ex);
                }

                if (SysmonEventParser.TryParse(record, out ParsedSysmonEvent parsed))
                {
                    SensorMetrics.RecordEventReceived();
                    _onParsedEvent(parsed);
                }
            }
            catch (Exception ex)
            {
                SensorMetrics.RecordParseError();
                _output.LogError("OnSysmonEvent", ex);
            }
        }

        private void RequestWatcherRestart()
        {
            if (_isShuttingDown()) return;
            Interlocked.Exchange(ref _watcherRestartRequested, 1);
            try
            {
                if (_watcherRestartSignal.CurrentCount == 0)
                    _watcherRestartSignal.Release();
            }
            catch (SemaphoreFullException)
            {
                // Сигнал уже выставлен.
            }
            catch (ObjectDisposedException)
            {
                // Сенсор уже останавливается.
            }
        }

        private bool TryStartOrRecreateWatcher(bool isRestart)
        {
            if (_isShuttingDown()) return false;

            lock (_watcherLock)
            {
                if (_isShuttingDown()) return false;

                DisposeWatcherLocked();

                var eventQuery = new EventLogQuery(SysmonLogName, PathType.LogName, SysmonEventQuery);
                EventBookmark? bookmark = Volatile.Read(ref _lastBookmark);

                if (bookmark != null)
                {
                    try
                    {
                        var resumedWatcher = new EventLogWatcher(eventQuery, bookmark, readExistingEvents: false);
                        resumedWatcher.EventRecordWritten += OnSysmonEvent;
                        resumedWatcher.Enabled = true;
                        _watcher = resumedWatcher;
                        TryStartSystemClearWatcherLocked();
                        Interlocked.Exchange(ref _watcherStartedTicks, Environment.TickCount64);
                        if (isRestart)
                            SensorMetrics.RecordWatcherRestart();
                        return true;
                    }
                    catch (Exception ex)
                    {
                        _output.LogError("Watcher restart with bookmark (possible log clear — emitting tamper alert)", ex);
                        Volatile.Write(ref _lastBookmark, null);
                        EmitSyntheticLogTamperEvent(
                            "LogClearedOrBookmarkInvalidated",
                            $"Закладка журнала Sysmon стала невалидной (возможна очистка журнала wevtutil cl): {ex.Message}");
                    }
                }

                try
                {
                    var freshWatcher = new EventLogWatcher(eventQuery);
                    freshWatcher.EventRecordWritten += OnSysmonEvent;
                    freshWatcher.Enabled = true;
                    _watcher = freshWatcher;
                    TryStartSystemClearWatcherLocked();
                    Interlocked.Exchange(ref _watcherStartedTicks, Environment.TickCount64);
                    if (isRestart)
                        SensorMetrics.RecordWatcherRestart();
                    return true;
                }
                catch (Exception ex)
                {
                    SensorMetrics.RecordWatcherError();
                    _output.LogError("TryStartOrRecreateWatcher", ex);
                    return false;
                }
            }
        }

        private void DisposeWatcherSafe()
        {
            lock (_watcherLock)
            {
                DisposeWatcherLocked();
            }
        }

        private void TryStartSystemClearWatcherLocked()
        {
            if (_systemClearWatcher != null) return;
            try
            {
                var q = new EventLogQuery(SystemLogName, PathType.LogName, SystemLogClearQuery);
                var w = new EventLogWatcher(q);
                w.EventRecordWritten += OnSystemLogClearEvent;
                w.Enabled = true;
                _systemClearWatcher = w;
            }
            catch (Exception ex)
            {
                _output.LogError("SysmonTelemetrySource.SystemClearWatcher", ex);
            }
        }

        private void OnSystemLogClearEvent(object? sender, EventRecordWrittenEventArgs e)
        {
            using EventRecord? rec = e.EventRecord;
            if (_isShuttingDown() || rec == null) return;
            try
            {
                string desc = rec.FormatDescription() ?? "EventLog cleared (EventID 104)";
                EmitSyntheticLogTamperEvent("EventLogCleared_104", $"Обнаружена очистка системного журнала Windows (EventID 104): {desc}");
            }
            catch (Exception ex)
            {
                _output.LogError("OnSystemLogClearEvent", ex);
            }
        }

        private void EmitSyntheticLogTamperEvent(string state, string details)
        {
            _onParsedEvent(new ParsedSysmonEvent(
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
                TargetArtifact: state,
                ArtifactDetails: details));
        }

        private void DisposeWatcherLocked()
        {
            if (_systemClearWatcher != null)
            {
                try
                {
                    _systemClearWatcher.Enabled = false;
                    _systemClearWatcher.EventRecordWritten -= OnSystemLogClearEvent;
                    _systemClearWatcher.Dispose();
                }
                catch (Exception ex)
                {
                    _output.LogError("DisposeSystemClearWatcher", ex);
                }
                finally
                {
                    _systemClearWatcher = null;
                }
            }

            if (_watcher == null) return;
            try
            {
                _watcher.Enabled = false;
                _watcher.EventRecordWritten -= OnSysmonEvent;
                _watcher.Dispose();
            }
            catch (Exception ex)
            {
                _output.LogError("DisposeWatcherLocked", ex);
            }
            finally
            {
                _watcher = null;
            }
        }
    }
}
