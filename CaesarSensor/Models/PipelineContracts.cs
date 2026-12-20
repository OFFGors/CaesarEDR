using System;
using System.Collections.Generic;
using CaesarSensor.Detection;
using CaesarSensor.Trust;

namespace CaesarSensor.Models
{
    internal enum Level1Route
    {
        AllowFast = 0,
        GreyZone = 1,
        CriticalImmediate = 2
    }

    internal enum EnrichmentPriority
    {
        None = 0,
        P2_Postmortem = 1,
        P0_Urgent = 2
    }

    internal sealed class Level1Assessment
    {
        public Level1Route Route { get; init; } = Level1Route.AllowFast;
        public string Verdict { get; init; } = "BENIGN";
        public string RuleId { get; init; } = "NONE";
        public string Reason { get; init; } = "";
        public IReadOnlyList<string> SignalTags { get; init; } = Array.Empty<string>();
        public bool ShouldQuarantineEligible { get; init; }
        public bool ShouldKillUserSpaceParentEligible { get; init; }
        public bool ShouldSuspendEligible { get; init; }
        public bool ShouldSaveDossier { get; init; }
        public bool IsSelfDefense { get; init; }
        public bool BypassCooldown { get; init; }
        public bool SuppressBaseline { get; init; }
    }

    internal sealed record Level2Assessment(
        bool Executed,
        bool IsShadowMode,
        double MaliciousProbability,
        string RiskBand,
        IReadOnlyList<string> TopFeatures,
        string ModelVersion)
    {
        public static readonly Level2Assessment NotExecuted = new(
            Executed: false,
            IsShadowMode: true,
            MaliciousProbability: 0.0,
            RiskBand: "NONE",
            TopFeatures: Array.Empty<string>(),
            ModelVersion: "none");
    }

    internal sealed class PolicyDecision
    {
        public string Verdict { get; init; } = "BENIGN";
        public string Action { get; init; } = "ALLOW";
        public string RuleId { get; init; } = "NONE";
        public string Reason { get; init; } = "";
        public bool ShouldSuspendPreemptively { get; init; }
        public bool ShouldSoftQuarantineWithTtl { get; init; }
        public bool ShouldKill { get; init; }
        public bool ShouldQuarantine { get; init; }
        public bool ShouldKillUserSpaceParent { get; init; }
        public bool ShouldSaveDossier { get; init; }
        public EnrichmentPriority EnrichmentPriority { get; init; } = EnrichmentPriority.None;
        public bool SkipEnrichmentByPolicy { get; init; }
    }

    internal sealed record TelemetryEvaluationContext
    {
        public string EventType { get; init; } = "";
        public string EventScope { get; init; } = "";
        public DateTime EventTimestampUtc { get; init; }
        public int Pid { get; init; }
        public string ProcessGuid { get; init; } = "";
        public string SecondaryProcessGuid { get; init; } = "";
        public DateTime StartTimeUtc { get; init; }
        public bool CanActOnPid { get; init; }
        public string ProcessName { get; init; } = "";
        public string ImagePath { get; init; } = "";
        public FileTrustInfo Trust { get; init; } = FileTrustInfo.Missing;
        public BinaryIdentity Identity { get; init; }

        public int ParentPid { get; init; }
        public DateTime? ParentStartTimeUtc { get; init; }
        public bool HasVerifiedParent { get; init; }
        public string ParentName { get; init; } = "";
        public string ParentImagePath { get; init; } = "";
        public FileTrustInfo ParentTrust { get; init; } = FileTrustInfo.Missing;
        public bool IsPpidSpoofed { get; init; }
        public int TrueCreatorPid { get; init; }

        public string RawCommandLine { get; init; } = "";
        public string SanitizedCommandLine { get; init; } = "";
        public string User { get; init; } = "";
        public string IntegrityLevel { get; init; } = "";
        public string CurrentDirectory { get; init; } = "";
        public string ParentCommandLine { get; init; } = "";

        public string DestinationIp { get; init; } = "";
        public string DestinationPort { get; init; } = "";
        public string DestinationHostname { get; init; } = "";
        public string Protocol { get; init; } = "";
        public bool? Initiated { get; init; }
        public bool IsLoopback { get; init; }
        public bool IsPublicExternalIp { get; init; }

        public int TargetPid { get; init; }
        public string TargetProcessName { get; init; } = "";
        public string TargetImagePath { get; init; } = "";
        public string GrantedAccess { get; init; } = "";
        public uint EffectiveAccessMask { get; init; }
        public int MemoryEventId { get; init; }
        public bool HasExternalMemoryWriteToSelf { get; init; }
        public bool HasVerifiedTrustedParent { get; init; }
        public bool LaunchedViaTrustedJunction { get; init; }
        public bool IsBroadMemorySweep { get; init; }
        public string CallTrace { get; init; } = "";
        public string StartModule { get; init; } = "";

        public string TargetArtifact { get; init; } = "";
        public FileTrustInfo TargetArtifactTrust { get; init; } = FileTrustInfo.Missing;
        public string ArtifactDetails { get; init; } = "";
        public string ExtraDetails { get; init; } = "";
        public IReadOnlyList<string> RecentDnsDomains { get; init; } = Array.Empty<string>();
        public bool HasSuspiciousDnsHistory { get; init; }

        public bool IsSysmonSelfDefenseStateOrConfig { get; init; }
        public bool IsProtectedCaesarLabDelete { get; init; }
        public bool IsPrefetchDelete { get; init; }
        public bool IsStartupFileCreate { get; init; }
        public bool IsArchiveStagingCreate { get; init; }
        public bool IsExecutableStagingCreate { get; init; }
        public bool IsRegistryHijackKey { get; init; }
        public int RegistryEventId { get; init; }
        public bool IsCanaryTamper { get; init; }
        public string CanaryAccessMask { get; init; } = "";
        public bool IsRansomwareVelocityBurst { get; init; }
    }
}
