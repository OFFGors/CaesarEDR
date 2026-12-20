using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace CaesarSensor.Ai
{
    internal enum InferencePriority
    {
        P0_Urgent = 0,
        P1_Chat = 1,
        P2_Postmortem = 2
    }

    /// <summary>
    /// Единый приоритетный планировщик GPU (1 слот для Ollama под 4 ГБ VRAM) с очередями P0 > P1 > P2
    /// и явным 3-состоятельным Circuit Breaker (Closed / Open / HalfOpen), оценивающим чистое время инференса без load_duration.
    /// </summary>
    internal sealed class OllamaInferenceScheduler
    {
        public static readonly OllamaInferenceScheduler Shared = new();

        private const long SlowInferenceThresholdMs = 22_000;
        private const int FailuresToOpenCircuit = 3;
        private static readonly TimeSpan CircuitOpenDuration = TimeSpan.FromSeconds(60);

        private enum CircuitState
        {
            Closed = 0,
            Open = 1,
            HalfOpen = 2
        }

        private sealed class Waiter
        {
            public InferencePriority Priority { get; }
            public TaskCompletionSource<GpuLease?> Tcs { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public bool Cancelled;

            public Waiter(InferencePriority priority) => Priority = priority;
        }

        internal sealed class GpuLease : IDisposable
        {
            private OllamaInferenceScheduler? _owner;
            private readonly CancellationTokenSource? _preemptCts;

            public InferencePriority Priority { get; }
            public CancellationToken PreemptionToken => _preemptCts?.Token ?? CancellationToken.None;

            public GpuLease(OllamaInferenceScheduler owner, InferencePriority priority, CancellationTokenSource? preemptCts)
            {
                _owner = owner;
                Priority = priority;
                _preemptCts = preemptCts;
            }

            public void Dispose()
            {
                OllamaInferenceScheduler? owner = Interlocked.Exchange(ref _owner, null);
                if (owner != null)
                {
                    owner.Release(_preemptCts);
                    _preemptCts?.Dispose();
                }
            }
        }

        private readonly object _lock = new();
        private readonly Queue<Waiter> _p0 = new();
        private readonly Queue<Waiter> _p1 = new();
        private readonly Queue<Waiter> _p2 = new();
        private bool _gpuBusy;
        private InferencePriority _activePriority;
        private CancellationTokenSource? _activeP2PreemptCts;

        private CircuitState _circuitState = CircuitState.Closed;
        private bool _halfOpenProbeInFlight;
        private int _consecutiveFailures;
        private long _circuitOpenUntilUtcTicks;

        internal OllamaInferenceScheduler() { }

        public bool TryEnterTriageCircuit(out TimeSpan remaining, out bool isHalfOpenProbe)
        {
            lock (_lock)
            {
                if (_circuitState == CircuitState.Closed)
                {
                    remaining = TimeSpan.Zero;
                    isHalfOpenProbe = false;
                    return true;
                }

                if (_circuitState == CircuitState.HalfOpen)
                {
                    if (_halfOpenProbeInFlight)
                    {
                        remaining = TimeSpan.FromSeconds(5);
                        isHalfOpenProbe = false;
                        return false;
                    }

                    _halfOpenProbeInFlight = true;
                    remaining = TimeSpan.Zero;
                    isHalfOpenProbe = true;
                    return true;
                }

                long now = DateTime.UtcNow.Ticks;
                if (now >= _circuitOpenUntilUtcTicks)
                {
                    _circuitState = CircuitState.HalfOpen;
                    _halfOpenProbeInFlight = true;
                    remaining = TimeSpan.Zero;
                    isHalfOpenProbe = true;
                    return true;
                }

                remaining = TimeSpan.FromTicks(_circuitOpenUntilUtcTicks - now);
                isHalfOpenProbe = false;
                return false;
            }
        }

        public void ReleaseAbandonedHalfOpenProbe(bool wasHalfOpenProbe)
        {
            if (!wasHalfOpenProbe) return;
            lock (_lock)
            {
                if (_circuitState == CircuitState.HalfOpen)
                    _halfOpenProbeInFlight = false;
            }
        }

        public void RecordTriageOutcome(bool success, long pureInferenceMs, bool wasHalfOpenProbe, bool evaluateLatency = true)
        {
            lock (_lock)
            {
                if (wasHalfOpenProbe)
                    _halfOpenProbeInFlight = false;

                bool degraded = !success || (evaluateLatency && pureInferenceMs > SlowInferenceThresholdMs);
                if (degraded)
                {
                    _consecutiveFailures++;
                    if (_circuitState == CircuitState.HalfOpen || _consecutiveFailures >= FailuresToOpenCircuit)
                    {
                        _circuitState = CircuitState.Open;
                        _circuitOpenUntilUtcTicks = DateTime.UtcNow.Add(CircuitOpenDuration).Ticks;
                    }
                }
                else
                {
                    _consecutiveFailures = 0;
                    _circuitState = CircuitState.Closed;
                    _circuitOpenUntilUtcTicks = 0;
                }
            }
        }

        public async Task<GpuLease?> AcquireAsync(
            InferencePriority priority,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();

            Waiter waiter;
            CancellationTokenSource? toPreempt = null;
            lock (_lock)
            {
                if (!_gpuBusy && !HasHigherOrEqualPendingLocked(priority))
                {
                    _gpuBusy = true;
                    _activePriority = priority;
                    CancellationTokenSource? p2Cts = priority == InferencePriority.P2_Postmortem
                        ? new CancellationTokenSource()
                        : null;
                    _activeP2PreemptCts = p2Cts;
                    return new GpuLease(this, priority, p2Cts);
                }

                // Preemption P0 > P2: если пришёл срочный P0-запрос, немедленно вытесняем текущий P2-инференс.
                if (priority == InferencePriority.P0_Urgent &&
                    _gpuBusy &&
                    _activePriority == InferencePriority.P2_Postmortem &&
                    _activeP2PreemptCts != null)
                {
                    toPreempt = _activeP2PreemptCts;
                    _activeP2PreemptCts = null;
                }

                waiter = new Waiter(priority);
                GetQueueLocked(priority).Enqueue(waiter);
            }

            if (toPreempt != null)
            {
                try
                {
                    toPreempt.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // P2-задача уже успела освободить слот.
                }
            }

            using var timeoutCts = timeout == Timeout.InfiniteTimeSpan
                ? null
                : new CancellationTokenSource(timeout);
            using var linkedCts = timeoutCts != null
                ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token)
                : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            using CancellationTokenRegistration reg = linkedCts.Token.Register(() =>
            {
                lock (_lock)
                {
                    waiter.Cancelled = true;
                }
                waiter.Tcs.TrySetResult(null);
            });

            GpuLease? lease = await waiter.Tcs.Task.ConfigureAwait(false);
            if (lease == null && cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            return lease;
        }

        private void Release(CancellationTokenSource? releasedP2Cts)
        {
            while (true)
            {
                Waiter? next;
                CancellationTokenSource? nextP2Cts = null;
                lock (_lock)
                {
                    if (ReferenceEquals(_activeP2PreemptCts, releasedP2Cts))
                        _activeP2PreemptCts = null;

                    next = DequeueNextLiveLocked(_p0)
                        ?? DequeueNextLiveLocked(_p1)
                        ?? DequeueNextLiveLocked(_p2);

                    if (next == null)
                    {
                        _gpuBusy = false;
                        return;
                    }

                    _activePriority = next.Priority;
                    if (next.Priority == InferencePriority.P2_Postmortem)
                    {
                        nextP2Cts = new CancellationTokenSource();
                        _activeP2PreemptCts = nextP2Cts;
                    }
                }

                // Если waiter успел отмениться/истечь после снятия _lock, TrySetResult вернёт false —
                // повторяем цикл и передаём GPU-слот следующему живому waiter-у (или освобождаем слот).
                if (next.Tcs.TrySetResult(new GpuLease(this, next.Priority, nextP2Cts)))
                {
                    return;
                }

                if (nextP2Cts != null)
                {
                    lock (_lock)
                    {
                        if (ReferenceEquals(_activeP2PreemptCts, nextP2Cts))
                            _activeP2PreemptCts = null;
                    }
                    nextP2Cts.Dispose();
                }
            }
        }

        private Queue<Waiter> GetQueueLocked(InferencePriority priority) => priority switch
        {
            InferencePriority.P0_Urgent => _p0,
            InferencePriority.P1_Chat => _p1,
            _ => _p2
        };

        private bool HasHigherOrEqualPendingLocked(InferencePriority priority) => priority switch
        {
            InferencePriority.P0_Urgent => _p0.Count > 0,
            InferencePriority.P1_Chat => _p0.Count > 0 || _p1.Count > 0,
            _ => _p0.Count > 0 || _p1.Count > 0 || _p2.Count > 0
        };

        private static Waiter? DequeueNextLiveLocked(Queue<Waiter> queue)
        {
            while (queue.Count > 0)
            {
                Waiter w = queue.Dequeue();
                if (!w.Cancelled)
                    return w;
            }
            return null;
        }
    }
}
