using System;
using CaesarSensor.Ipc;

namespace CaesarSensor.Diagnostics
{
    /// <summary>
    /// Композитный вывод сенсора: направляет события одновременно в локальный sink
    /// (ConsoleSensorOutput или ServiceSensorOutput) и в LiveEventHub для Pub/Sub клиентов (CLI/TUI/UI).
    /// </summary>
    internal sealed class CompositeSensorOutput : ISensorOutput
    {
        private readonly ISensorOutput _primary;
        private readonly ISensorOutput? _secondary;
        private readonly LiveEventHub _hub;

        public CompositeSensorOutput(ISensorOutput primary, LiveEventHub hub, ISensorOutput? secondary = null)
        {
            _primary = primary;
            _hub = hub;
            _secondary = secondary;
        }

        public void WriteLine(string text, ConsoleColor? color = null)
        {
            _primary.WriteLine(text, color);
            _secondary?.WriteLine(text, color);
            if (!string.IsNullOrEmpty(text))
            {
                (string kind, string severity) = Classify(text, color);
                _hub.Publish(kind, severity, color, text);
            }
        }

        public void WriteLines(ConsoleColor? color, params string[] lines)
        {
            _primary.WriteLines(color, lines);
            _secondary?.WriteLines(color, lines);
            if (lines == null || lines.Length == 0)
                return;

            foreach (string line in lines)
            {
                if (string.IsNullOrEmpty(line))
                    continue;
                (string kind, string severity) = Classify(line, color);
                _hub.Publish(kind, severity, color, line);
            }
        }

        public void WriteTrustLine(string trustTier, string message)
        {
            _primary.WriteTrustLine(trustTier, message);
            _secondary?.WriteTrustLine(trustTier, message);

            ConsoleColor color = trustTier switch
            {
                "Microsoft" => ConsoleColor.Green,
                "ThirdParty" => ConsoleColor.Cyan,
                _ => ConsoleColor.Yellow
            };
            string tag = trustTier switch
            {
                "Microsoft" => "[MS-FRIEND]  ",
                "ThirdParty" => "[3RD-PARTY]  ",
                _ => "[UNKNOWN]    "
            };
            _hub.Publish("trust", "INFO", color, tag + message);
        }

        public void WriteErrorLine(string text)
        {
            _primary.WriteErrorLine(text);
            _secondary?.WriteErrorLine(text);
            if (!string.IsNullOrEmpty(text))
            {
                _hub.Publish("error", "WARN", ConsoleColor.DarkYellow, text);
            }
        }

        public void LogError(string context, Exception ex)
        {
            _primary.LogError(context, ex);
            _secondary?.LogError(context, ex);
            _hub.Publish("error", "WARN", ConsoleColor.DarkYellow, $"[SENSOR-WARN] {context}: {ex.Message}");
        }

        private static (string Kind, string Severity) Classify(string text, ConsoleColor? color)
        {
            if (color == ConsoleColor.Yellow || color == ConsoleColor.DarkYellow)
                return ("alert", "HIGH");
            if (text.Contains("[COALESCED", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", StringComparison.OrdinalIgnoreCase))
            {
                return ("log", "INFO");
            }
            if (text.Contains("[TAMPER]", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("TAMPER", StringComparison.OrdinalIgnoreCase))
            {
                return ("tamper", "CRITICAL");
            }
            if (text.Contains("[APPROVAL]", StringComparison.OrdinalIgnoreCase))
                return ("approval", "HIGH");
            if (color == ConsoleColor.Red || text.Contains("[CRITICAL", StringComparison.OrdinalIgnoreCase))
                return ("alert", "CRITICAL");
            if (text.Contains("[HIGH", StringComparison.OrdinalIgnoreCase))
                return ("alert", "HIGH");
            if (color == ConsoleColor.Magenta)
                return ("alert", "MEDIUM");
            return ("log", "INFO");
        }
    }
}
