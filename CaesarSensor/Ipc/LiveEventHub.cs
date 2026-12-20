using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;

namespace CaesarSensor.Ipc
{
    public sealed record LiveEventDto(
        long Seq,
        string TimestampUtc,
        string Kind,
        string Severity,
        string Color,
        string Message);

    /// <summary>
    /// Потокобезопасный Pub/Sub брокер live-событий и алертов сенсора.
    /// Хранит кольцевой буфер последних событий для мгновенного контекста при подключении UI/TUI/CLI
    /// и раздаёт новые события подписчикам через ограниченные каналы (DropOldest), не блокируя ядро EDR.
    /// </summary>
    internal sealed class LiveEventHub
    {
        private const int RingBufferCapacity = 250;
        private const int SubscriberChannelCapacity = 512;

        private readonly object _ringLock = new();
        private readonly Queue<LiveEventDto> _ringBuffer = new(RingBufferCapacity);
        private readonly ConcurrentDictionary<long, Channel<LiveEventDto>> _subscribers = new();
        private long _nextSeq;
        private long _nextSubscriberId;

        public int SubscriberCount => _subscribers.Count;

        public void Publish(string kind, string severity, ConsoleColor? color, string message)
        {
            if (string.IsNullOrEmpty(message))
                return;

            long seq = Interlocked.Increment(ref _nextSeq);
            var evt = new LiveEventDto(
                Seq: seq,
                TimestampUtc: DateTime.UtcNow.ToString("O"),
                Kind: kind,
                Severity: severity,
                Color: color?.ToString() ?? "Gray",
                Message: message);

            lock (_ringLock)
            {
                if (_ringBuffer.Count >= RingBufferCapacity)
                    _ringBuffer.Dequeue();
                _ringBuffer.Enqueue(evt);
            }

            foreach (var kvp in _subscribers)
            {
                kvp.Value.Writer.TryWrite(evt);
            }
        }

        public List<LiveEventDto> GetRecentSnapshot(int maxCount)
        {
            int limit = Math.Clamp(maxCount, 0, RingBufferCapacity);
            if (limit == 0)
                return new List<LiveEventDto>(0);

            lock (_ringLock)
            {
                int count = _ringBuffer.Count;
                if (count == 0)
                    return new List<LiveEventDto>(0);

                var result = new List<LiveEventDto>(Math.Min(count, limit));
                int skip = Math.Max(0, count - limit);
                int idx = 0;
                foreach (LiveEventDto item in _ringBuffer)
                {
                    if (idx++ >= skip)
                        result.Add(item);
                }
                return result;
            }
        }

        public Subscription Subscribe(int replayCount, out List<LiveEventDto> replay)
        {
            var channel = Channel.CreateBounded<LiveEventDto>(new BoundedChannelOptions(SubscriberChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

            long id = Interlocked.Increment(ref _nextSubscriberId);
            _subscribers[id] = channel;
            replay = GetRecentSnapshot(replayCount);
            return new Subscription(this, id, channel);
        }

        private void Unsubscribe(long id)
        {
            if (_subscribers.TryRemove(id, out Channel<LiveEventDto>? ch))
            {
                ch.Writer.TryComplete();
            }
        }

        public sealed class Subscription : IDisposable
        {
            private readonly LiveEventHub _hub;
            private readonly long _id;
            private int _disposed;

            public ChannelReader<LiveEventDto> Reader { get; }

            public Subscription(LiveEventHub hub, long id, Channel<LiveEventDto> channel)
            {
                _hub = hub;
                _id = id;
                Reader = channel.Reader;
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    _hub.Unsubscribe(_id);
                }
            }
        }
    }
}
