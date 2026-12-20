namespace CaesarSensor.Models
{
    internal sealed class QuarantineManifest
    {
        public int ManifestVersion { get; set; } = 1;
        public string ManifestHmacSha256 { get; set; } = "";
        public string IncidentId { get; set; } = "";
        public string Role { get; set; } = "";
        public string OriginalPath { get; set; } = "";
        public string OriginalFileName { get; set; } = "";
        public string OriginalSha256 { get; set; } = "";
        public long OriginalSizeBytes { get; set; }
        public string CreationTimeUtc { get; set; } = "";
        public string LastWriteTimeUtc { get; set; } = "";
        public int Attributes { get; set; }
        public string OriginalSddl { get; set; } = "";
        public string QuarantineBlobName { get; set; } = "";
        public string XorKeyHex { get; set; } = "";
        public string QuarantinedAtUtc { get; set; } = "";
    }
}
