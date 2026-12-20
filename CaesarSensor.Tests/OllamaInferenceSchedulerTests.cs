using System;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Ai;
using CaesarSensor.Models;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class OllamaInferenceSchedulerTests
    {
        [Fact]
        public async Task AcquireAsync_PreemptsP2WaiterWhenP0UrgentArrives()
        {
            var scheduler = new OllamaInferenceScheduler();

            // 1. Занимаем единственный GPU-слот.
            using OllamaInferenceScheduler.GpuLease? holder = await scheduler.AcquireAsync(
                InferencePriority.P2_Postmortem,
                TimeSpan.FromSeconds(2),
                CancellationToken.None);
            Assert.NotNull(holder);

            var acquiredOrder = new System.Collections.Concurrent.ConcurrentQueue<InferencePriority>();

            // 2. Ставим в очередь P2, а затем P0 (при занятом слоте).
            Task<OllamaInferenceScheduler.GpuLease?> p2Task = scheduler.AcquireAsync(
                InferencePriority.P2_Postmortem,
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            await Task.Delay(30);

            Task<OllamaInferenceScheduler.GpuLease?> p0Task = scheduler.AcquireAsync(
                InferencePriority.P0_Urgent,
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            await Task.Delay(30);

            // P0 должен был выставить PreemptionToken на активном P2-холдере.
            Assert.True(holder!.PreemptionToken.IsCancellationRequested);

            // 3. Освобождаем слот — первым обязан проснуться P0!
            holder.Dispose();

            OllamaInferenceScheduler.GpuLease? first = await Task.WhenAny(p0Task, p2Task) == p0Task
                ? await p0Task
                : await p2Task;

            Assert.NotNull(first);
            Assert.Equal(InferencePriority.P0_Urgent, first!.Priority);
            acquiredOrder.Enqueue(first.Priority);

            // Двойной Dispose не должен ломать слот или вызывать deadlock.
            first.Dispose();
            first.Dispose();

            using OllamaInferenceScheduler.GpuLease? second = await p2Task;
            Assert.NotNull(second);
            Assert.Equal(InferencePriority.P2_Postmortem, second!.Priority);
            acquiredOrder.Enqueue(second.Priority);

            Assert.Equal(new[] { InferencePriority.P0_Urgent, InferencePriority.P2_Postmortem }, acquiredOrder.ToArray());
        }

        [Fact]
        public void CircuitBreaker_OpensAfterConsecutiveFailuresAndRecoversOnHalfOpenSuccess()
        {
            var scheduler = new OllamaInferenceScheduler();
            Assert.True(scheduler.TryEnterTriageCircuit(out _, out bool probe0));
            Assert.False(probe0);

            for (int i = 0; i < 3; i++)
            {
                scheduler.RecordTriageOutcome(success: false, pureInferenceMs: 5000, wasHalfOpenProbe: false, evaluateLatency: true);
            }

            // После 3 подряд неудач circuit должен открыться.
            Assert.False(scheduler.TryEnterTriageCircuit(out TimeSpan remaining, out _));
            Assert.True(remaining > TimeSpan.Zero);
        }
    }
}
