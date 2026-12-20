using System.Collections.Generic;

namespace CaesarSensor.Models
{
    public class IncidentPassport
    {
        public string IncidentId { get; set; } = "";
        public string TimestampUtc { get; set; } = "";
        public string SensorMode { get; set; } = "AUDIT";
        public string EventType { get; set; } = "ProcessCreate";
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string ProcessStartTimeUtc { get; set; } = "";
        public string ProcessName { get; set; } = "";
        public string ParentName { get; set; } = "";
        public string ImagePath { get; set; } = "";
        public string ParentProcessPath { get; set; } = "";
        public string ChildSha256 { get; set; } = "";
        public string ParentSha256 { get; set; } = "";
        public string SanitizedCommandLine { get; set; } = "";
        public string User { get; set; } = "";
        public string IntegrityLevel { get; set; } = "";
        public string CurrentDirectory { get; set; } = "";
        public string ParentCommandLine { get; set; } = "";
        public bool IsDigitallySigned { get; set; }
        public string TrustTier { get; set; } = "Unsigned";
        public string ParentTrustTier { get; set; } = "Unsigned";
        public bool FileMissingOnDisk { get; set; }

        public string DestinationIp { get; set; } = "";
        public string DestinationPort { get; set; } = "";
        public string DestinationHostname { get; set; } = "";
        public string Protocol { get; set; } = "";
        public bool? Initiated { get; set; }
        public List<string> RecentDnsDomains { get; set; } = new();
        public string TargetProcessName { get; set; } = "";
        public string GrantedAccess { get; set; } = "";
        public string TargetArtifact { get; set; } = "";
        public int CumulativeRiskScore { get; set; }
        public List<string> BehaviorChain { get; set; } = new();

        public bool HasMotW { get; set; }
        public int MotWZoneId { get; set; } = -1;
        public double MaxPeEntropy { get; set; }
        public string SuspiciousPeImports { get; set; } = "";

        public string Level1Route { get; set; } = "NONE";
        public string DeterministicVerdict { get; set; } = "INFO";
        public string DeterministicAction { get; set; } = "LOG_ONLY";
        public string DeterministicRule { get; set; } = "NONE";

        public double? Level2Score { get; set; }
        public string Level2RiskBand { get; set; } = "NONE";
        public List<string> Level2TopFeatures { get; set; } = new();

        public string QuarantineState { get; set; } = "NONE";
        public string EnrichmentStatus { get; set; } = "PENDING";
        public TriageVerdict? AiDecision { get; set; }
    }
}
