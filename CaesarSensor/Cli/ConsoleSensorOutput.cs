using System;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Cli
{
    /// <summary>
    /// Консольная реализация ISensorOutput с синхронизацией цветов и подавлением вывода во время активного SOC-чата.
    /// </summary>
    internal sealed class ConsoleSensorOutput : ISensorOutput
    {
        private readonly object _consoleLock = new();
        private volatile bool _isChatActive;

        public void SetChatActive(bool active)
        {
            lock (_consoleLock)
            {
                _isChatActive = active;
                Console.ResetColor();
            }
        }

        public void WriteDirectLine(string text, ConsoleColor? color = null)
        {
            lock (_consoleLock)
            {
                if (color.HasValue)
                    Console.ForegroundColor = color.Value;
                Console.WriteLine(text);
                if (color.HasValue)
                    Console.ResetColor();
            }
        }

        public void WriteLine(string text, ConsoleColor? color = null)
        {
            if (_isChatActive) return;

            lock (_consoleLock)
            {
                if (_isChatActive) return;

                if (color.HasValue)
                    Console.ForegroundColor = color.Value;
                Console.WriteLine(text);
                if (color.HasValue)
                    Console.ResetColor();
            }
        }

        public void WriteLines(ConsoleColor? color, params string[] lines)
        {
            if (_isChatActive || lines.Length == 0) return;

            lock (_consoleLock)
            {
                if (_isChatActive) return;

                if (color.HasValue)
                    Console.ForegroundColor = color.Value;
                foreach (string line in lines)
                    Console.WriteLine(line);
                if (color.HasValue)
                    Console.ResetColor();
            }
        }

        public void WriteTrustLine(string trustTier, string message)
        {
            if (_isChatActive) return;

            lock (_consoleLock)
            {
                if (_isChatActive) return;

                if (trustTier == "Microsoft") { Console.ForegroundColor = ConsoleColor.Green; Console.Write("[MS-FRIEND]  "); }
                else if (trustTier == "ThirdParty") { Console.ForegroundColor = ConsoleColor.Cyan; Console.Write("[3RD-PARTY]  "); }
                else { Console.ForegroundColor = ConsoleColor.Yellow; Console.Write("[UNKNOWN]    "); }
                Console.ResetColor();
                Console.WriteLine(message);
            }
        }

        public void WriteErrorLine(string text)
        {
            if (_isChatActive) return;

            lock (_consoleLock)
            {
                if (_isChatActive) return;
                Console.Error.WriteLine(text);
            }
        }

        public void LogError(string context, Exception ex)
        {
            WriteErrorLine($"[SENSOR-WARN] {context}: {ex.Message}");
        }
    }
}
