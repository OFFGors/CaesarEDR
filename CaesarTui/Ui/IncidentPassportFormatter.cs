using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using CaesarTui.Ipc;

namespace CaesarTui.Ui
{
    /// <summary>
    /// Форматирует JSON-паспорт инцидента и карточки Approvals в наглядное SOC-досье
    /// со шкалой RiskScore, бейджами L1 / Shadow / L3 и деревом процессов.
    /// </summary>
    internal static class IncidentPassportFormatter
    {
        public static string FormatRiskBar(int score, int width = 12)
        {
            int clamped = Math.Clamp(score, 0, 100);
            int filled = (int)Math.Round((clamped / 100.0) * width);
            return $"[{new string('█', filled)}{new string('░', width - filled)}] {clamped}/100";
        }

        public static string FormatProbabilityBar(double prob, int width = 10)
        {
            double clamped = Math.Clamp(prob, 0.0, 1.0);
            int filled = (int)Math.Round(clamped * width);
            return $"[{new string('█', filled)}{new string('░', width - filled)}] {clamped:F3}";
        }

        public static string FormatApprovalDetails(PendingApprovalDto a)
        {
            var sb = new StringBuilder(512);
            sb.AppendLine($"╔══ FROZEN PROCESS APPROVAL: {a.IncidentId} ══╗");
            sb.AppendLine($"  Process   : {a.ProcessName} (PID: {a.Pid})");
            sb.AppendLine($"  RiskScore : {FormatRiskBar(a.RiskScore)}");
            sb.AppendLine($"  RuleId    : {a.RuleId}");
            sb.AppendLine($"  Ollama L3 : {a.L3Verdict} ({a.L3Confidence}% conf)");
            sb.AppendLine($"  ImagePath : {a.ImagePath}");
            sb.AppendLine($"  Created   : {a.CreatedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine();
            sb.AppendLine("Действия оператора:");
            sb.AppendLine("  • Kill + Quarantine : завершить дерево процессов, откатить персистентность и убрать файл в XOR-карантин.");
            sb.AppendLine("  • Resume            : разморозить процесс и снять WFP-блокировку.");
            sb.Append("  • Allowlist         : добавить SHA-256 в operator allowlist (только статический шум).");
            return sb.ToString();
        }

        public static string FormatPassport(string rawJson, bool includeRawJson = true)
        {
            if (string.IsNullOrWhiteSpace(rawJson))
                return "Паспорт инцидента пуст.";

            try
            {
                using JsonDocument doc = JsonDocument.Parse(rawJson);
                JsonElement root = doc.RootElement;

                string incidentId = GetStr(root, "IncidentId");
                string timestamp = GetStr(root, "TimestampUtc");
                string mode = GetStr(root, "SensorMode", "AUDIT");
                string eventType = GetStr(root, "EventType");
                int pid = GetInt(root, "Pid");
                int ppid = GetInt(root, "ParentPid");
                string proc = GetStr(root, "ProcessName", "?");
                string parent = GetStr(root, "ParentName", "?");
                string trust = GetStr(root, "TrustTier", "?");
                string parentTrust = GetStr(root, "ParentTrustTier", "?");
                bool signed = GetBool(root, "IsDigitallySigned");
                string imagePath = GetStr(root, "ImagePath");
                string sha256 = GetStr(root, "ChildSha256");
                string cmd = GetStr(root, "SanitizedCommandLine");
                string user = GetStr(root, "User");
                string integrity = GetStr(root, "IntegrityLevel");

                string targetProc = GetStr(root, "TargetProcessName");
                string grantedAccess = GetStr(root, "GrantedAccess");
                string targetArtifact = GetStr(root, "TargetArtifact");
                string dstIp = GetStr(root, "DestinationIp");
                string dstPort = GetStr(root, "DestinationPort");
                string dstHost = GetStr(root, "DestinationHostname");
                string proto = GetStr(root, "Protocol");

                int risk = GetInt(root, "CumulativeRiskScore");
                string l1Route = GetStr(root, "Level1Route", "NONE");
                string verdict = GetStr(root, "DeterministicVerdict", "INFO");
                string action = GetStr(root, "DeterministicAction", "LOG_ONLY");
                string rule = GetStr(root, "DeterministicRule", "NONE");

                double? l2Score = GetNullableDouble(root, "Level2Score");
                string l2Band = GetStr(root, "Level2RiskBand", "NONE");
                List<string> l2Top = GetStringList(root, "Level2TopFeatures");

                string qState = GetStr(root, "QuarantineState", "NONE");
                string enrichStatus = GetStr(root, "EnrichmentStatus", "PENDING");
                bool hasMotw = GetBool(root, "HasMotW");
                int motwZone = GetInt(root, "MotWZoneId", -1);
                double maxEntropy = GetDouble(root, "MaxPeEntropy");
                string peImports = GetStr(root, "SuspiciousPeImports");
                List<string> chain = GetStringList(root, "BehaviorChain");
                List<string> dns = GetStringList(root, "RecentDnsDomains");

                var sb = new StringBuilder(2048);
                sb.AppendLine($"╔══ INCIDENT PASSPORT: {incidentId} ═══════════════════════════╗");
                sb.AppendLine($"  Verdict : [{verdict}]  Action: {action}  Mode: {mode}");
                sb.AppendLine($"  Rule    : {rule}");
                sb.AppendLine($"  Risk    : {FormatRiskBar(risk)}  |  Event: {eventType}");
                sb.AppendLine($"  Time    : {FormatLocalTimestamp(timestamp)} (UTC: {timestamp})");
                sb.AppendLine();

                sb.AppendLine("[ PROCESS TREE & TARGET ]");
                sb.AppendLine($"  {parent} (PID:{ppid}) [{parentTrust}]");
                sb.AppendLine($"    └─> {proc} (PID:{pid}) [{trust}, Signed={(signed ? "Yes" : "No")}]");
                if (!string.IsNullOrEmpty(imagePath))
                    sb.AppendLine($"        Path   : {imagePath}");
                if (!string.IsNullOrEmpty(sha256))
                    sb.AppendLine($"        SHA256 : {sha256}");
                if (!string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(integrity))
                    sb.AppendLine($"        User   : {user} ({integrity})");
                if (!string.IsNullOrEmpty(cmd))
                    sb.AppendLine($"        Cmd    : {cmd}");

                if (!string.IsNullOrEmpty(targetProc) || !string.IsNullOrEmpty(grantedAccess))
                    sb.AppendLine($"        Memory : Target={targetProc} | Access={grantedAccess}");
                if (!string.IsNullOrEmpty(targetArtifact))
                    sb.AppendLine($"        Target : {targetArtifact}");
                if (!string.IsNullOrEmpty(dstIp) || !string.IsNullOrEmpty(dstHost))
                    sb.AppendLine($"        Net    : {proto} {dstHost} ({dstIp}:{dstPort})");
                sb.AppendLine();

                sb.AppendLine("[ CONSENSUS: L1 + SHADOW + L3 ]");
                sb.AppendLine($"  • L1 Engine : {verdict} / {rule} (Route={l1Route})");
                sb.AppendLine(l2Score.HasValue
                    ? $"  • Shadow L2 : {FormatProbabilityBar(l2Score.Value)} ({l2Band})"
                    : $"  • Shadow L2 : не оценивался ({l2Band})");
                if (l2Top.Count > 0)
                    sb.AppendLine($"    TopFeats  : {string.Join(", ", l2Top)}");

                if (TryGetProp(root, "AiDecision", out JsonElement ai) && ai.ValueKind == JsonValueKind.Object)
                {
                    string aiVerdict = GetStr(ai, "verdict", "UNCERTAIN");
                    int aiConf = GetInt(ai, "confidence");
                    int aiRisk = GetInt(ai, "risk_score");
                    string mitre = GetStr(ai, "mitre_technique", "NONE");
                    string reasoning = GetStr(ai, "reasoning");
                    sb.AppendLine($"  • Ollama L3 : {aiVerdict} (conf={aiConf}%, risk={aiRisk}, MITRE={mitre})");
                    if (!string.IsNullOrEmpty(reasoning))
                        sb.AppendLine($"    Reasoning : {reasoning}");
                }
                else
                {
                    sb.AppendLine($"  • Ollama L3 : {enrichStatus}");
                }
                sb.AppendLine();

                sb.AppendLine("[ ARTIFACTS & TELEMETRY ]");
                sb.AppendLine($"  Quarantine: {qState} | MotW: {(hasMotw ? $"Yes (Zone {motwZone})" : "No")} | MaxEntropy: {maxEntropy:F2}");
                if (!string.IsNullOrEmpty(peImports))
                    sb.AppendLine($"  PE Imports: {peImports}");
                if (chain.Count > 0)
                    sb.AppendLine($"  Behavior  : {string.Join(" -> ", chain)}");
                if (dns.Count > 0)
                    sb.AppendLine($"  RecentDNS : {string.Join(", ", dns)}");

                if (includeRawJson)
                {
                    sb.AppendLine();
                    sb.AppendLine("─── RAW PASSPORT JSON ──────────────────────────────────────────────────");
                    string pretty = JsonSerializer.Serialize(root, new JsonSerializerOptions
                    {
                        WriteIndented = true,
                        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                    });
                    sb.Append(pretty);
                }

                return sb.ToString();
            }
            catch
            {
                return rawJson;
            }
        }

        private static string FormatLocalTimestamp(string utcIso)
        {
            if (DateTimeOffset.TryParse(utcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset dto))
                return dto.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
            return utcIso;
        }

        private static bool TryGetProp(JsonElement obj, string name, out JsonElement value)
        {
            if (obj.ValueKind == JsonValueKind.Object)
            {
                if (obj.TryGetProperty(name, out value))
                    return true;
                foreach (JsonProperty p in obj.EnumerateObject())
                {
                    if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                    {
                        value = p.Value;
                        return true;
                    }
                }
            }
            value = default;
            return false;
        }

        private static string GetStr(JsonElement obj, string name, string fallback = "") =>
            TryGetProp(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.String
                ? (el.GetString() ?? fallback)
                : fallback;

        private static int GetInt(JsonElement obj, string name, int fallback = 0) =>
            TryGetProp(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out int v)
                ? v
                : fallback;

        private static double GetDouble(JsonElement obj, string name, double fallback = 0.0) =>
            TryGetProp(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out double v)
                ? v
                : fallback;

        private static double? GetNullableDouble(JsonElement obj, string name) =>
            TryGetProp(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out double v)
                ? v
                : null;

        private static bool GetBool(JsonElement obj, string name) =>
            TryGetProp(obj, name, out JsonElement el) && (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False) && el.GetBoolean();

        private static List<string> GetStringList(JsonElement obj, string name)
        {
            var result = new List<string>();
            if (!TryGetProp(obj, name, out JsonElement el) || el.ValueKind != JsonValueKind.Array)
                return result;

            foreach (JsonElement item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    string? s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                        result.Add(s);
                }
            }
            return result;
        }
    }
}
