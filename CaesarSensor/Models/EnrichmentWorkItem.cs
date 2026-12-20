namespace CaesarSensor.Models
{
    internal sealed record EnrichmentWorkItem(
        IncidentPassport Passport,
        string TelemetryJson,
        PolicyDecision Decision);
}
