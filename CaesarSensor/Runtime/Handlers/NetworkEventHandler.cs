using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Telemetry;
using CaesarSensor.Trust;

namespace CaesarSensor.Runtime.Handlers
{
    /// <summary>
    /// Нормализатор сетевых соединений (Sysmon EventID 3 NetworkConnect) и DNS-запросов (EventID 22 DnsQuery).
    /// </summary>
    internal sealed class NetworkEventHandler
    {
        private readonly int _selfPid;
        private readonly TrustedInferenceRegistry _inferenceRegistry;
        private readonly ProcessRiskTracker _riskTracker;
        private readonly TrackedProcessRegistry _trackedRegistry;
        private readonly DetectionPipeline _pipeline;
        private readonly ISensorOutput _output;

        public NetworkEventHandler(
            int selfPid,
            TrustedInferenceRegistry inferenceRegistry,
            ProcessRiskTracker riskTracker,
            TrackedProcessRegistry trackedRegistry,
            DetectionPipeline pipeline,
            ISensorOutput output)
        {
            _selfPid = selfPid;
            _inferenceRegistry = inferenceRegistry;
            _riskTracker = riskTracker;
            _trackedRegistry = trackedRegistry;
            _pipeline = pipeline;
            _output = output;
        }

        public async Task HandleDnsQueryAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid == _selfPid || pid <= 4 || string.IsNullOrWhiteSpace(evt.QueryName))
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedImage, out bool fileMissingOnDisk, _output.LogError))
                return;

            bool isAnomalous = _riskTracker.RecordDnsQuery(pid, resolvedImage, evt.QueryName, evt.QueryResults, out string anomalyReason);
            if (!isAnomalous)
                return;

            FileTrustInfo procTrust = fileMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedImage,
                fileMissingOnDisk,
                evt.UtcTime,
                ref procTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(procTrust.Sha256, resolvedImage, procTrust))
                return;

            string fileName = Path.GetFileName(resolvedImage).ToLowerInvariant();
            BinaryIdentity procId = DetectionCatalog.CreateBinaryIdentity(
                resolvedImage, procTrust.OriginalFileName, procTrust.InternalName);

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "DnsQuery",
                EventScope = "DnsQuery:" + evt.QueryName.Trim().ToLowerInvariant(),
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = fileName,
                ImagePath = resolvedImage,
                Trust = procTrust,
                Identity = procId,
                DestinationHostname = PathAndNetworkClassifier.SanitizeTelemetry(evt.QueryName),
                TargetArtifact = PathAndNetworkClassifier.SanitizeTelemetry(evt.QueryName),
                ArtifactDetails = PathAndNetworkClassifier.SanitizeTelemetry(anomalyReason),
                SanitizedCommandLine = PathAndNetworkClassifier.SanitizeTelemetry(anomalyReason),
                RecentDnsDomains = new[] { evt.QueryName.Trim() },
                HasSuspiciousDnsHistory = true
            };

            await _pipeline.ProcessAsync(ctx);
        }

        public async Task HandleNetworkConnectionAsync(ParsedSysmonEvent evt)
        {
            int pid = evt.ProcessId;
            string destIp = evt.DestinationIp;
            string destPort = evt.DestinationPort;

            if (pid == _selfPid || pid <= 4) return;

            if (PathAndNetworkClassifier.IsOllamaApiEndpoint(destIp, destPort))
                return;

            if (PathAndNetworkClassifier.IsNonRoutableNoiseIp(destIp))
                return;

            if (!PathAndNetworkClassifier.TryNormalizeImagePath(evt.Image, out string resolvedImage, out bool fileMissingOnDisk, _output.LogError))
                return;

            string fileName = Path.GetFileName(resolvedImage).ToLowerInvariant();
            FileTrustInfo childTrust = fileMissingOnDisk
                ? FileTrustInfo.Missing
                : FileTrustCache.GetOrInspect(resolvedImage);

            _trackedRegistry.ResolveExecutionIdentity(
                pid,
                resolvedImage,
                fileMissingOnDisk,
                evt.UtcTime,
                ref childTrust,
                _output.LogError,
                out DateTime trackedStartUtc,
                out bool hasLiveStart,
                evt.ProcessGuid);

            if (_inferenceRegistry.IsTrustedOrRefreshedInferenceBinary(childTrust.Sha256, resolvedImage, childTrust))
                return;

            BinaryIdentity procId = DetectionCatalog.CreateBinaryIdentity(
                resolvedImage, childTrust.OriginalFileName, childTrust.InternalName);
            bool isRenamedUtil = DetectionCatalog.IsRenamedKnownUtility(procId, resolvedImage, out _);

            bool hasSideloadedDll = _riskTracker.HasBehaviorCategory(pid, trackedStartUtc, "SIDELOAD_UNSIGNED_DLL");
            bool isLoopback = IPAddress.TryParse(destIp, out var parsedIp) && PathAndNetworkClassifier.IsLoopbackOrMappedLoopback(parsedIp);

            if (!hasSideloadedDll && !isRenamedUtil && isLoopback && childTrust.TrustTier != "Unsigned" && !childTrust.FileMissingOnDisk)
                return;

            bool isPublicExternalIp = parsedIp != null && !isLoopback && !PathAndNetworkClassifier.IsPrivateOrLocalIp(parsedIp);
            (IReadOnlyList<string> recentDnsDomains, bool hasSuspiciousDns) = _riskTracker.GetRecentDnsContext(pid, resolvedImage);

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "Network",
                EventScope = "Network",
                Pid = pid,
                ProcessGuid = evt.ProcessGuid,
                StartTimeUtc = trackedStartUtc,
                CanActOnPid = hasLiveStart,
                ProcessName = fileName,
                ImagePath = resolvedImage,
                Trust = childTrust,
                Identity = procId,
                DestinationIp = destIp,
                DestinationPort = destPort,
                DestinationHostname = PathAndNetworkClassifier.SanitizeTelemetry(evt.DestinationHostname),
                Protocol = PathAndNetworkClassifier.SanitizeTelemetry(evt.Protocol),
                Initiated = evt.Initiated,
                IsLoopback = isLoopback,
                IsPublicExternalIp = isPublicExternalIp,
                RecentDnsDomains = recentDnsDomains,
                HasSuspiciousDnsHistory = hasSuspiciousDns
            };

            await _pipeline.ProcessAsync(ctx);
        }
    }
}
