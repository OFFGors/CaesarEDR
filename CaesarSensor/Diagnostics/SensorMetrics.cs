using System;
using System.Threading;
using CaesarSensor.Storage;
using CaesarSensor.Trust;

namespace CaesarSensor.Diagnostics
{
    public readonly record struct SensorMetricsSnapshot(
        long EventsReceived,
        long EventsProcessed,
        long EventsDropped,
        long ParseErrors,
        long WatcherErrors,
        long WatcherRestarts,
        long EnrichmentQueued,
        long EnrichmentDropped,
        long EnrichmentSkippedPolicy,
        long EnrichmentCompleted,
        long EnrichmentFailed,
        long IncidentsRecorded,
        long IncidentsCoalesced);

    public static class SensorMetrics
    {
        private static long _eventsReceived;
        private static long _eventsProcessed;
        private static long _eventsDropped;
        private static long _parseErrors;
        private static long _watcherErrors;
        private static long _watcherRestarts;
        private static long _enrichmentQueued;
        private static long _enrichmentDropped;
        private static long _enrichmentSkippedPolicy;
        private static long _enrichmentCompleted;
        private static long _enrichmentFailed;
        private static long _incidentsRecorded;
        private static long _incidentsCoalesced;

        public static void RecordEventReceived() => Interlocked.Increment(ref _eventsReceived);
        public static void RecordEventProcessed() => Interlocked.Increment(ref _eventsProcessed);
        public static void RecordEventDropped() => Interlocked.Increment(ref _eventsDropped);
        public static void RecordParseError() => Interlocked.Increment(ref _parseErrors);
        public static void RecordWatcherError() => Interlocked.Increment(ref _watcherErrors);
        public static void RecordWatcherRestart() => Interlocked.Increment(ref _watcherRestarts);
        public static void RecordEnrichmentQueued() => Interlocked.Increment(ref _enrichmentQueued);
        public static void RecordEnrichmentDropped() => Interlocked.Increment(ref _enrichmentDropped);
        public static void RecordEnrichmentSkippedPolicy() => Interlocked.Increment(ref _enrichmentSkippedPolicy);
        public static void RecordEnrichmentCompleted() => Interlocked.Increment(ref _enrichmentCompleted);
        public static void RecordEnrichmentFailed() => Interlocked.Increment(ref _enrichmentFailed);
        public static void RecordIncidentRecorded() => Interlocked.Increment(ref _incidentsRecorded);
        public static void RecordIncidentCoalesced() => Interlocked.Increment(ref _incidentsCoalesced);

        public static SensorMetricsSnapshot GetSnapshot()
        {
            return new SensorMetricsSnapshot(
                Interlocked.Read(ref _eventsReceived),
                Interlocked.Read(ref _eventsProcessed),
                Interlocked.Read(ref _eventsDropped),
                Interlocked.Read(ref _parseErrors),
                Interlocked.Read(ref _watcherErrors),
                Interlocked.Read(ref _watcherRestarts),
                Interlocked.Read(ref _enrichmentQueued),
                Interlocked.Read(ref _enrichmentDropped),
                Interlocked.Read(ref _enrichmentSkippedPolicy),
                Interlocked.Read(ref _enrichmentCompleted),
                Interlocked.Read(ref _enrichmentFailed),
                Interlocked.Read(ref _incidentsRecorded),
                Interlocked.Read(ref _incidentsCoalesced));
        }

        public static string FormatSummary(int trackedProcesses, int eventQueueDepth, int enrichmentQueueDepth)
        {
            SensorMetricsSnapshot m = GetSnapshot();
            FileTrustCacheStats cache = FileTrustCache.GetStats();
            long totalCacheLookups = cache.Hits + cache.Misses;
            double hitRate = totalCacheLookups > 0 ? (cache.Hits * 100.0 / totalCacheLookups) : 0.0;
            long dbRows = IncidentStore.GetTotalIncidentCount();

            return
                $"[METRICS] Events: recv={m.EventsReceived}, proc={m.EventsProcessed}, drop={m.EventsDropped}, parseErr={m.ParseErrors}, queue={eventQueueDepth} | " +
                $"Watcher: err={m.WatcherErrors}, restarts={m.WatcherRestarts} | " +
                $"Cache: entries={cache.EntryCount}, hitRate={hitRate:F1}% ({cache.Hits}/{totalCacheLookups}), evict={cache.Evictions} | " +
                $"Store(SQLite): rows={dbRows}, new={m.IncidentsRecorded}, coalesced={m.IncidentsCoalesced} | " +
                $"TrackedPIDs={trackedProcesses} | " +
                $"LLM: q={enrichmentQueueDepth}, queued={m.EnrichmentQueued}, ok={m.EnrichmentCompleted}, fail={m.EnrichmentFailed}, drop={m.EnrichmentDropped}, skipPolicy={m.EnrichmentSkippedPolicy}";
        }
    }
}
