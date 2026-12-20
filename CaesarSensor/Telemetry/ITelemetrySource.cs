using System;
using System.Threading;
using System.Threading.Tasks;

namespace CaesarSensor.Telemetry
{
    /// <summary>
    /// Источник событий безопасности для сенсора (Sysmon Event Log, в будущем — ETW / PowerShell / Security).
    /// </summary>
    internal interface ITelemetrySource : IDisposable
    {
        bool TryStart();
        Task RunSupervisorAsync(CancellationToken cancellationToken);
        void Stop();
    }
}
