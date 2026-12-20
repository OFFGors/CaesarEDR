using System.Text.Json.Serialization;

namespace CaesarSensor.Models
{
    public enum TriageOutcomeKind
    {
        Completed = 0,
        SkippedOverload = 1,
        CircuitOpen = 2,
        Truncated = 3,
        Timeout = 4,
        Error = 5,
        InvalidResponse = 6,
        SkippedOffline = 7,
        DeferredGpuBusy = 8
    }

    public class TriageVerdict
    {
        [JsonPropertyName("reasoning")]
        public string CaesarComment { get; set; } = "";

        [JsonPropertyName("mitre_technique")]
        public string MitreTechnique { get; set; } = "NONE";

        [JsonPropertyName("risk_score")]
        public int RiskScore { get; set; }

        [JsonPropertyName("confidence")]
        public int Confidence { get; set; }

        [JsonPropertyName("verdict")]
        public string Verdict { get; set; } = "UNCERTAIN";

        [JsonIgnore]
        public string Action { get; set; } = "ADVISORY_ONLY";

        [JsonIgnore]
        public TriageOutcomeKind Outcome { get; set; } = TriageOutcomeKind.Completed;
    }
}
