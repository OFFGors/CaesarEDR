using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Diagnostics;
using CaesarSensor.Ipc;
using CaesarSensor.Storage;
using Microsoft.Extensions.Hosting;

namespace CaesarSensor.Runtime
{
    /// <summary>
    /// Хост-воркер Windows Service (NT AUTHORITY\SYSTEM, Session 0) для Caesar-EDR.
    /// Управляет жизненным циклом SensorEngine, ServiceSensorOutput, LiveEventHub и ControlPipeServer.
    /// </summary>
    internal sealed class CaesarSensorWorker : BackgroundService
    {
        private readonly SensorConfig _config;
        private readonly SensorOptions _options;
        private ServiceSensorOutput? _serviceOutput;
        private ControlPipeServer? _pipeServer;
        private SensorEngine? _engine;

        public CaesarSensorWorker(SensorConfig config, SensorOptions options)
        {
            _config = config;
            _options = options;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            ProtectedStorage.EnsureRestrictedDirectory(_config.BaseDir, allowNonInheritedUsersTraverse: true);
            ProtectedStorage.EnsureRestrictedDirectory(_config.QuarantineDir);
            ProtectedStorage.EnsureRestrictedDirectory(_config.LogsDir);
            ProtectedStorage.EnsureRestrictedDirectory(_config.MlDir);

            _serviceOutput = new ServiceSensorOutput(_config.LogsDir, filePrefix: "caesar-sensor", enableEventLog: true);
            var hub = new LiveEventHub();
            var output = new CompositeSensorOutput(_serviceOutput, hub);

            _engine = new SensorEngine(_options, output);
            _pipeServer = new ControlPipeServer(_engine, hub, output);

            _serviceOutput.WriteLifecycleEvent(
                $"[CAESAR-EDR SERVICE] Запуск службы. PID={_engine.SelfPid} | Режим={_options.BannerMode} | BaseDir={_config.BaseDir} | LLM={(_options.AiDisabled ? "OFF" : "ON")} | Workers={_options.WorkerCount}",
                EventLogEntryType.Information,
                eventId: 1001);

            _engine.Start();
            _pipeServer.Start();

            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Нормальная остановка службы через SCM (Stop / Shutdown).
            }
            finally
            {
                _serviceOutput.WriteLifecycleEvent(
                    $"[CAESAR-EDR SERVICE] Остановка службы (PID={_engine.SelfPid})...",
                    EventLogEntryType.Information,
                    eventId: 1002);

                _pipeServer.Stop(TimeSpan.FromSeconds(2));
                _pipeServer.Dispose();

                _engine.InitiateShutdown("WindowsServiceStop");
                _engine.WaitForShutdownAndFlush(TimeSpan.FromSeconds(8));

                _serviceOutput.WriteLifecycleEvent(
                    "[CAESAR-EDR SERVICE] Служба остановлена корректно, буферы сброшены.",
                    EventLogEntryType.Information,
                    eventId: 1003);
                _serviceOutput.Dispose();
            }
        }
    }
}
