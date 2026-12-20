using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace CaesarTui.Ipc
{
    public sealed record LiveEventDto(
        long Seq,
        string TimestampUtc,
        string Kind,
        string Severity,
        string Color,
        string Message);

    public sealed class SensorStatusDto
    {
        public int ProtocolVersion { get; set; }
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

    public sealed class SensorMetricsDto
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

    public sealed class PendingApprovalDto
    {
        public string IncidentId { get; set; } = "";
        public int Pid { get; set; }
        public string ProcessName { get; set; } = "";
        public string ImagePath { get; set; } = "";
        public int RiskScore { get; set; }
        public string RuleId { get; set; } = "";
        public string L3Verdict { get; set; } = "";
        public int L3Confidence { get; set; }
        public DateTime CreatedAtUtc { get; set; }
    }

    public sealed class IncidentSummaryDto
    {
        public string IncidentId { get; set; } = "";
        public string EventType { get; set; } = "";
        public string DeterministicVerdict { get; set; } = "";
        public string DeterministicRule { get; set; } = "";
        public string ParentName { get; set; } = "";
        public string ProcessName { get; set; } = "";
        public string MitreTechnique { get; set; } = "";
        public int RiskScore { get; set; }
        public int OccurrenceCount { get; set; }
        public string FirstSeenUtc { get; set; } = "";
        public string LastSeenUtc { get; set; } = "";
        public string EnrichmentStatus { get; set; } = "";
    }

    public sealed class IncidentsListResultDto
    {
        public long TotalInDb { get; set; }
        public List<IncidentSummaryDto> Items { get; set; } = new();
    }

    public sealed class AllowEntryDto
    {
        public string Sha256 { get; set; } = "";
        public string ImagePath { get; set; } = "";
        public string ProcessName { get; set; } = "";
        public string SourceIncidentId { get; set; } = "";
        public string ApprovedAtUtc { get; set; } = "";
        public string Reason { get; set; } = "";
    }

    public sealed class ChatStartResultDto
    {
        public string SessionId { get; set; } = "";
        public string IncidentId { get; set; } = "";
        public string Reply { get; set; } = "";
    }

    public sealed class ChatAskResultDto
    {
        public string SessionId { get; set; } = "";
        public string Reply { get; set; } = "";
    }

    public sealed class PingResultDto
    {
        public bool Pong { get; set; }
        public string Utc { get; set; } = "";
        public int Pid { get; set; }
    }

    internal sealed class CaesarIpcClient
    {
        public const string PipeName = "CaesarEdrControl";
        private const int ConnectTimeoutMs = 2000;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        public async Task<PingResultDto> PingAsync(CancellationToken ct = default)
            => await SendRpcRequiredAsync<PingResultDto>("ping", null, 3000, ct).ConfigureAwait(false);

        public async Task<SensorStatusDto> GetStatusAsync(CancellationToken ct = default)
            => await SendRpcRequiredAsync<SensorStatusDto>("status", null, 4000, ct).ConfigureAwait(false);

        public async Task<SensorMetricsDto> GetMetricsAsync(CancellationToken ct = default)
            => await SendRpcRequiredAsync<SensorMetricsDto>("metrics", null, 4000, ct).ConfigureAwait(false);

        public async Task<List<PendingApprovalDto>> GetApprovalsAsync(CancellationToken ct = default)
            => await SendRpcRequiredAsync<List<PendingApprovalDto>>("approvals", null, 4000, ct).ConfigureAwait(false);

        public async Task<bool> ResolveApprovalAsync(string incidentId, bool kill, CancellationToken ct = default)
        {
            using JsonDocument doc = await SendRpcRawAsync("resolve", new
            {
                incidentId,
                action = kill ? "kill" : "resume"
            }, 15000, ct).ConfigureAwait(false);
            EnsureOk(doc);
            return true;
        }

        public async Task<IncidentsListResultDto> ListIncidentsAsync(int limit = 60, CancellationToken ct = default)
            => await SendRpcRequiredAsync<IncidentsListResultDto>("incidents.list", new { limit }, 5000, ct).ConfigureAwait(false);

        public async Task<string> GetIncidentPassportJsonAsync(string incidentId, CancellationToken ct = default)
        {
            using JsonDocument doc = await SendRpcRawAsync("incidents.get", new { incidentId }, 5000, ct).ConfigureAwait(false);
            JsonElement res = EnsureOk(doc);
            return res.TryGetProperty("passportJson", out JsonElement pj) ? (pj.GetString() ?? "") : "";
        }

        public async Task<List<AllowEntryDto>> ListAllowlistAsync(CancellationToken ct = default)
            => await SendRpcRequiredAsync<List<AllowEntryDto>>("allowlist.list", null, 4000, ct).ConfigureAwait(false);

        public async Task<string> AllowByIncidentAsync(string incidentId, CancellationToken ct = default)
        {
            using JsonDocument doc = await SendRpcRawAsync("allowlist.allow", new { incidentId }, 5000, ct).ConfigureAwait(false);
            JsonElement res = EnsureOk(doc);
            int total = res.TryGetProperty("totalCount", out JsonElement tc) ? tc.GetInt32() : 0;
            return $"Добавлен в allowlist (hot-reload, всего: {total}).";
        }

        public async Task<string> DisallowSha256Async(string sha256, CancellationToken ct = default)
        {
            using JsonDocument doc = await SendRpcRawAsync("allowlist.disallow", new { sha256 }, 5000, ct).ConfigureAwait(false);
            JsonElement res = EnsureOk(doc);
            int total = res.TryGetProperty("totalCount", out JsonElement tc) ? tc.GetInt32() : 0;
            return $"Удалён из allowlist (hot-reload, всего: {total}).";
        }

        public async Task<string> SetHostIsolationAsync(bool isolate, CancellationToken ct = default)
        {
            using JsonDocument doc = await SendRpcRawAsync(isolate ? "host.isolate" : "host.unisolate", null, 8000, ct).ConfigureAwait(false);
            JsonElement res = EnsureOk(doc);
            return res.TryGetProperty("message", out JsonElement mp) ? (mp.GetString() ?? "OK") : "OK";
        }

        public async Task<ChatStartResultDto> StartChatAsync(string incidentId, CancellationToken ct = default)
            => await SendRpcRequiredAsync<ChatStartResultDto>("chat.start", new { incidentId }, 90000, ct).ConfigureAwait(false);

        public async Task<ChatAskResultDto> AskChatAsync(string sessionId, string message, CancellationToken ct = default)
            => await SendRpcRequiredAsync<ChatAskResultDto>("chat.ask", new { sessionId, message }, 90000, ct).ConfigureAwait(false);

        public async Task CloseChatAsync(string sessionId)
        {
            try
            {
                using JsonDocument _ = await SendRpcRawAsync("chat.close", new { sessionId }, 2000, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        public async Task SubscribeLiveLoopAsync(
            int replayCount,
            Action<LiveEventDto> onEvent,
            Action<bool, string> onConnectionChanged,
            CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    await pipe.ConnectAsync(ConnectTimeoutMs, ct).ConfigureAwait(false);
                    EnsureTrustedPipeServer(pipe);

                    using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
                    using var writer = new StreamWriter(pipe, new UTF8Encoding(false), bufferSize: 8192, leaveOpen: true) { AutoFlush = true };

                    string subReq = JsonSerializer.Serialize(new
                    {
                        id = "tui-sub",
                        method = "subscribe",
                        @params = new { replay = replayCount }
                    }, JsonOptions);

                    await writer.WriteLineAsync(subReq.AsMemory(), ct).ConfigureAwait(false);

                    string? ackLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(ackLine))
                        throw new IOException("Empty subscribe ack.");

                    using (JsonDocument ackDoc = JsonDocument.Parse(ackLine))
                    {
                        EnsureOk(ackDoc);
                    }

                    onConnectionChanged(true, "Connected");

                    while (!ct.IsCancellationRequested && pipe.IsConnected)
                    {
                        string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                        if (line == null)
                            break;

                        using JsonDocument frame = JsonDocument.Parse(line);
                        if (frame.RootElement.TryGetProperty("data", out JsonElement dataElem))
                        {
                            LiveEventDto? dto = JsonSerializer.Deserialize<LiveEventDto>(dataElem.GetRawText(), JsonOptions);
                            if (dto != null)
                                onEvent(dto);
                        }
                    }

                    onConnectionChanged(false, "Disconnected (reconnecting...)");
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (UnauthorizedAccessException)
                {
                    onConnectionChanged(false, "ACCESS_DENIED (run as Administrator)");
                    try { await Task.Delay(3000, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
                catch (Exception ex)
                {
                    onConnectionChanged(false, $"Offline ({ex.GetType().Name})");
                    try { await Task.Delay(1500, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
            }
        }

        private async Task<T> SendRpcRequiredAsync<T>(string method, object? parameters, int timeoutMs, CancellationToken ct)
        {
            using JsonDocument doc = await SendRpcRawAsync(method, parameters, timeoutMs, ct).ConfigureAwait(false);
            JsonElement res = EnsureOk(doc);
            T? parsed = JsonSerializer.Deserialize<T>(res.GetRawText(), JsonOptions);
            if (parsed == null)
                throw new InvalidDataException($"Empty IPC result for '{method}'.");
            return parsed;
        }

        private static async Task<JsonDocument> SendRpcRawAsync(string method, object? parameters, int timeoutMs, CancellationToken ct)
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linkedCts.CancelAfter(timeoutMs);

            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(Math.Min(timeoutMs, ConnectTimeoutMs), linkedCts.Token).ConfigureAwait(false);
            EnsureTrustedPipeServer(pipe);

            using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), bufferSize: 8192, leaveOpen: true) { AutoFlush = true };

            string payload = JsonSerializer.Serialize(new
            {
                id = Guid.NewGuid().ToString("N")[..8],
                method,
                @params = parameters
            }, JsonOptions);

            await writer.WriteLineAsync(payload.AsMemory(), linkedCts.Token).ConfigureAwait(false);

            string? respLine = await reader.ReadLineAsync(linkedCts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(respLine))
                throw new IOException($"Empty response from Control IPC for '{method}'.");

            return JsonDocument.Parse(respLine);
        }

        private static JsonElement EnsureOk(JsonDocument doc)
        {
            if (doc.RootElement.TryGetProperty("ok", out JsonElement okProp) && okProp.GetBoolean())
            {
                return doc.RootElement.TryGetProperty("result", out JsonElement resProp) ? resProp : default;
            }

            string err = doc.RootElement.TryGetProperty("error", out JsonElement errProp)
                ? (errProp.GetString() ?? "Unknown IPC error")
                : "Unknown IPC error";
            throw new InvalidOperationException(err);
        }

        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint TokenQuery = 0x0008;

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr processHandle, uint flags, StringBuilder exeName, ref int size);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private static bool TryVerifyProcessPathAndPrivilegedToken(uint pid, out string? imagePath)
        {
            imagePath = null;
            IntPtr hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero)
                return false;

            IntPtr hToken = IntPtr.Zero;
            try
            {
                var sb = new StringBuilder(1024);
                int len = sb.Capacity;
                if (!QueryFullProcessImageName(hProc, 0, sb, ref len))
                    return false;
                imagePath = sb.ToString(0, len);

                if (!OpenProcessToken(hProc, TokenQuery, out hToken) || hToken == IntPtr.Zero)
                    return false;

                using var identity = new System.Security.Principal.WindowsIdentity(hToken);
                if (identity.IsSystem)
                    return true;

                var principal = new System.Security.Principal.WindowsPrincipal(identity);
                return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                    CloseHandle(hToken);
                CloseHandle(hProc);
            }
        }

        private static void EnsureTrustedPipeServer(NamedPipeClientStream pipe)
        {
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid) || serverPid <= 4)
                throw new UnauthorizedAccessException("Cannot verify Named Pipe server PID.");

            if (!TryVerifyProcessPathAndPrivilegedToken(serverPid, out string? path) ||
                string.IsNullOrWhiteSpace(path) ||
                !string.Equals(Path.GetFileName(path), "CaesarSensor.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException($"Untrusted or unprivileged Named Pipe server (PID {serverPid}).");
            }
        }
    }
}
