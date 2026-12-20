using System;

namespace CaesarSensor.Diagnostics
{
    /// <summary>
    /// Абстракция канала вывода сенсора, отделяющая ядро мониторинга и реагирования от System.Console
    /// (для работы как в интерактивной консоли, так и в режиме Windows Service).
    /// </summary>
    public interface ISensorOutput
    {
        void WriteLine(string text, ConsoleColor? color = null);
        void WriteLines(ConsoleColor? color, params string[] lines);
        void WriteTrustLine(string trustTier, string message);
        void WriteErrorLine(string text);
        void LogError(string context, Exception ex);
    }

    internal sealed class NullSensorOutput : ISensorOutput
    {
        public static readonly NullSensorOutput Instance = new();

        private NullSensorOutput()
        {
        }

        public void WriteLine(string text, ConsoleColor? color = null)
        {
        }

        public void WriteLines(ConsoleColor? color, params string[] lines)
        {
        }

        public void WriteTrustLine(string trustTier, string message)
        {
        }

        public void WriteErrorLine(string text)
        {
            Console.Error.WriteLine(text);
        }

        public void LogError(string context, Exception ex)
        {
            Console.Error.WriteLine($"[SENSOR-WARN] {context}: {ex.Message}");
        }
    }
}
