using System;
using System.Threading;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Runtime
{
    internal sealed record SensorOptions(
        bool EnforceMode,
        bool AiDisabled,
        string QuarantineDir,
        int WorkerCount,
        string MlDir,
        string MlModelPath,
        bool CollectFeatures = false,
        bool MlActiveMode = false,
        string? DatasetOutputPathOverride = null,
        bool IsServiceMode = false)
    {
        public string BannerMode => EnforceMode ? "ENFORCE" : "AUDIT";
    }

    internal sealed class SensorLifecycle : IDisposable
    {
        private readonly CancellationTokenSource _shutdownCts = new();
        private volatile bool _shuttingDown;
        private int _cancelRequested;
        private int _disposed;

        public bool IsShuttingDown => _shuttingDown;
        public CancellationToken Token => _shutdownCts.Token;

        public void RequestShutdown(ISensorOutput output, string trigger)
        {
            _shuttingDown = true;
            if (Interlocked.Exchange(ref _cancelRequested, 1) != 0)
                return;

            try
            {
                _shutdownCts.Cancel();
            }
            catch (ObjectDisposedException ex)
            {
                output.LogError($"InitiateShutdown ({trigger})", ex);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _shutdownCts.Dispose();
            }
        }
    }
}
