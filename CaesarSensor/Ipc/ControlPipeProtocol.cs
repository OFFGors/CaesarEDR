using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CaesarSensor.Ipc
{
    internal static class ControlPipeProtocol
    {
        public const string PipeName = "CaesarEdrControl";
        public const int ProtocolVersion = 1;
        public const int MaxMessageBytes = 256 * 1024;

        public static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            WriteIndented = false
        };
    }

    internal sealed class ControlRequest
    {
        public string Id { get; set; } = "";
        public string Method { get; set; } = "";
        public JsonElement? Params { get; set; }
    }

    internal sealed class ControlResponse
    {
        public string Id { get; set; } = "";
        public bool Ok { get; set; }
        public object? Result { get; set; }
        public string? Error { get; set; }
    }

    internal sealed class ControlPushFrame
    {
        public string Event { get; set; } = "live";
        public LiveEventDto? Data { get; set; }
    }

    internal sealed class SensorStatusDto
    {
        public int ProtocolVersion { get; set; } = ControlPipeProtocol.ProtocolVersion;
        public int Pid { get; set; }
        public string Mode { get; set; } = "AUDIT";
        public bool IsServiceMode { get; set; }
        public string BaseDir { get; set; } = "";
        public string QuarantineDir { get; set; } = "";
        public string LogsDir { get; set; } = "";
        public string StartedAtUtc { get; set; } = "";
        public long UptimeSeconds { get; set; }
        public int WorkerCount { get; set; }
        public bool AiEnabled { get; set; }
        public bool MlLoaded { get; set; }
        public string MlMode { get; set; } = "";
        public string MlModel { get; set; } = "";
        public int PendingApprovals { get; set; }
        public int AllowlistCount { get; set; }
        public int TrackedProcesses { get; set; }
        public int EventQueueDepth { get; set; }
        public int EnrichmentQueueDepth { get; set; }
        public int LiveSubscribers { get; set; }
    }

    internal sealed class SensorMetricsDto
    {
        public string Summary { get; set; } = "";
        public long EventsReceived { get; set; }
        public long EventsProcessed { get; set; }
        public long EventsDropped { get; set; }
        public long ParseErrors { get; set; }
        public long WatcherErrors { get; set; }
        public long WatcherRestarts { get; set; }
        public long EnrichmentQueued { get; set; }
        public long EnrichmentCompleted { get; set; }
        public long EnrichmentFailed { get; set; }
        public long EnrichmentDropped { get; set; }
        public long EnrichmentSkippedPolicy { get; set; }
        public long IncidentsRecorded { get; set; }
        public long IncidentsCoalesced { get; set; }
        public long TotalDbIncidents { get; set; }
        public int CacheEntries { get; set; }
        public long CacheHits { get; set; }
        public long CacheMisses { get; set; }
        public long CacheEvictions { get; set; }
        public int TrackedProcesses { get; set; }
        public int EventQueueDepth { get; set; }
        public int EnrichmentQueueDepth { get; set; }
    }
}
