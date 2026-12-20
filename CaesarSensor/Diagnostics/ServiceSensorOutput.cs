using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using CaesarSensor.Storage;

namespace CaesarSensor.Diagnostics
{
    /// <summary>
    /// Реализация ISensorOutput для работы в режиме Windows Service (Session 0):
    /// - потокобезопасная запись в rolling-файлы (LogsDir\caesar-sensor-yyyyMMdd.log, ротация по дате и размеру 20 МБ, ретеншн 14 дней);
    /// - запись критичных алертов, tamper-событий и жизненного цикла в Windows EventLog (Application / CaesarEDR);
    /// - полное отсутствие зависимостей от System.Console.
    /// </summary>
    internal sealed class ServiceSensorOutput : ISensorOutput, IDisposable
    {
        public const string EventLogSourceName = "CaesarEDR";
        public const string EventLogName = "Application";

        private const long MaxFileSizeBytes = 20L * 1024 * 1024;
        private const int RetentionDays = 14;
        private const int MaxRetainedFiles = 20;

        private readonly string _logsDir;
        private readonly string _filePrefix;
        private readonly bool _enableEventLog;
        private readonly object _writeLock = new();
        private StreamWriter? _writer;
        private string _currentDateStamp = "";
        private string _currentFilePath = "";
        private long _currentBytesWritten;
        private bool _eventLogAvailable;
        private bool _disposed;

        public ServiceSensorOutput(string logsDir, string filePrefix = "caesar-sensor", bool enableEventLog = true)
        {
            _logsDir = Path.GetFullPath(logsDir);
            _filePrefix = string.IsNullOrWhiteSpace(filePrefix) ? "caesar-sensor" : filePrefix.Trim();
            _enableEventLog = enableEventLog;

            ProtectedStorage.EnsureRestrictedDirectory(_logsDir);
            if (_enableEventLog)
            {
                _eventLogAvailable = TryEnsureEventSource();
            }
        }

        public void WriteLine(string text, ConsoleColor? color = null)
        {
            if (string.IsNullOrEmpty(text))
                return;

            string level = ClassifyLevel(text, color);
            WriteFileLine(level, text);

            if (_eventLogAvailable && IsEventLogWorthy(text, color))
            {
                EventLogEntryType entryType = color == ConsoleColor.Red || text.Contains("[CRITICAL", StringComparison.OrdinalIgnoreCase) || text.Contains("TAMPER", StringComparison.OrdinalIgnoreCase)
                    ? EventLogEntryType.Error
                    : EventLogEntryType.Warning;
                WriteEventLogSafe(text, entryType, eventId: entryType == EventLogEntryType.Error ? 4100 : 4000);
            }
        }

        public void WriteLines(ConsoleColor? color, params string[] lines)
        {
            if (lines == null || lines.Length == 0)
                return;

            var sb = new StringBuilder();
            foreach (string line in lines)
            {
                if (string.IsNullOrEmpty(line))
                    continue;
                string level = ClassifyLevel(line, color);
                WriteFileLine(level, line);
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(line);
            }

            if (_eventLogAvailable && sb.Length > 0)
            {
                string combined = sb.ToString();
                if (IsEventLogWorthy(combined, color))
                {
                    EventLogEntryType entryType = color == ConsoleColor.Red || combined.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase) || combined.Contains("TAMPER", StringComparison.OrdinalIgnoreCase)
                        ? EventLogEntryType.Error
                        : EventLogEntryType.Warning;
                    WriteEventLogSafe(combined, entryType, eventId: entryType == EventLogEntryType.Error ? 4100 : 4000);
                }
            }
        }

        public void WriteTrustLine(string trustTier, string message)
        {
            string tag = trustTier switch
            {
                "Microsoft" => "[MS-FRIEND]",
                "ThirdParty" => "[3RD-PARTY]",
                _ => "[UNKNOWN]"
            };
            WriteFileLine("INFO", $"{tag} {message}");
        }

        public void WriteErrorLine(string text)
        {
            if (string.IsNullOrEmpty(text))
                return;

            WriteFileLine("ERROR", text);
            if (_eventLogAvailable &&
                (text.Contains("-ERR]", StringComparison.OrdinalIgnoreCase) ||
                 text.Contains("[ERROR", StringComparison.OrdinalIgnoreCase) ||
                 text.Contains("TAMPER", StringComparison.OrdinalIgnoreCase)))
            {
                WriteEventLogSafe(text, EventLogEntryType.Warning, eventId: 4200);
            }
        }

        public void LogError(string context, Exception ex)
        {
            string msg = $"[SENSOR-WARN] {context}: {ex.GetType().Name}: {ex.Message}";
            WriteFileLine("ERROR", msg);
            if (_eventLogAvailable)
            {
                WriteEventLogSafe(msg, EventLogEntryType.Warning, eventId: 4201);
            }
        }

        public void WriteLifecycleEvent(string message, EventLogEntryType type = EventLogEntryType.Information, int eventId = 1000)
        {
            WriteFileLine(type == EventLogEntryType.Error ? "ERROR" : "INFO", message);
            if (_eventLogAvailable)
            {
                WriteEventLogSafe(message, type, eventId);
            }
        }

        private void WriteFileLine(string level, string message)
        {
            string line = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss.fff}Z [{level}] {message}";
            lock (_writeLock)
            {
                if (_disposed)
                    return;

                try
                {
                    EnsureWriterLocked();
                    _writer!.WriteLine(line);
                    _writer.Flush();
                    _currentBytesWritten += Encoding.UTF8.GetByteCount(line) + Environment.NewLine.Length;
                }
                catch
                {
                    // Если диск переполнен или файл заблокирован — не роняем сенсор, сбрасываем writer для повторного открытия.
                    CloseWriterLocked();
                }
            }
        }

        private void EnsureWriterLocked()
        {
            string today = DateTime.UtcNow.ToString("yyyyMMdd");
            bool needRoll = _writer == null ||
                            !string.Equals(_currentDateStamp, today, StringComparison.Ordinal) ||
                            _currentBytesWritten >= MaxFileSizeBytes;

            if (!needRoll)
                return;

            CloseWriterLocked();
            Directory.CreateDirectory(_logsDir);

            string targetPath = ResolveNextLogFilePath(today);
            var stream = new FileStream(targetPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            bool emitBom = stream.Length == 0;
            _writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: emitBom))
            {
                AutoFlush = false
            };
            _currentDateStamp = today;
            _currentFilePath = targetPath;
            _currentBytesWritten = stream.Length;
            ProtectedStorage.ApplyRestrictedFileAcl(targetPath);
            CleanupOldLogsLocked();
        }

        private string ResolveNextLogFilePath(string dateStamp)
        {
            string basePath = Path.Combine(_logsDir, $"{_filePrefix}-{dateStamp}.log");
            if (!File.Exists(basePath) || new FileInfo(basePath).Length < MaxFileSizeBytes)
                return basePath;

            for (int i = 1; i <= 999; i++)
            {
                string candidate = Path.Combine(_logsDir, $"{_filePrefix}-{dateStamp}_{i:D3}.log");
                if (!File.Exists(candidate) || new FileInfo(candidate).Length < MaxFileSizeBytes)
                    return candidate;
            }

            return Path.Combine(_logsDir, $"{_filePrefix}-{dateStamp}_{Guid.NewGuid():N}.log");
        }

        private void CleanupOldLogsLocked()
        {
            try
            {
                DateTime cutoff = DateTime.UtcNow.AddDays(-RetentionDays);
                var files = Directory.EnumerateFiles(_logsDir, $"{_filePrefix}-*.log")
                    .Select(p => new FileInfo(p))
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .ToList();

                for (int i = 0; i < files.Count; i++)
                {
                    FileInfo fi = files[i];
                    if (string.Equals(fi.FullName, _currentFilePath, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (i >= MaxRetainedFiles || fi.LastWriteTimeUtc < cutoff)
                    {
                        try { fi.Delete(); } catch { }
                    }
                }
            }
            catch
            {
                // Ретеншн логов — best-effort.
            }
        }

        private void CloseWriterLocked()
        {
            if (_writer != null)
            {
                try { _writer.Flush(); } catch { }
                try { _writer.Dispose(); } catch { }
                _writer = null;
            }
        }

        private static bool TryEnsureEventSource()
        {
            try
            {
                if (!EventLog.SourceExists(EventLogSourceName))
                {
                    EventLog.CreateEventSource(EventLogSourceName, EventLogName);
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void WriteEventLogSafe(string message, EventLogEntryType entryType, int eventId)
        {
            try
            {
                string truncated = message.Length > 16000 ? message[..16000] + "\n...[TRUNCATED]" : message;
                EventLog.WriteEntry(EventLogSourceName, truncated, entryType, eventId);
            }
            catch
            {
                // EventLog не должен ломать работу сенсора.
            }
        }

        private static string ClassifyLevel(string text, ConsoleColor? color)
        {
            if (color == ConsoleColor.Yellow || color == ConsoleColor.DarkYellow)
                return "WARN";
            if (text.Contains("[COALESCED", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", StringComparison.OrdinalIgnoreCase))
            {
                return "INFO";
            }
            if (color == ConsoleColor.Red || text.Contains("[CRITICAL", StringComparison.OrdinalIgnoreCase) || text.Contains("TAMPER", StringComparison.OrdinalIgnoreCase))
                return "CRIT";
            if (text.Contains("WARN", StringComparison.OrdinalIgnoreCase))
                return "WARN";
            return "INFO";
        }

        private static bool IsEventLogWorthy(string text, ConsoleColor? color)
        {
            if (color == ConsoleColor.Yellow || color == ConsoleColor.DarkYellow)
                return text.Contains("[APPROVAL]", StringComparison.OrdinalIgnoreCase);

            if (text.Contains("[COALESCED", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return color == ConsoleColor.Red ||
                   text.Contains("[CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                   text.Contains("TAMPER", StringComparison.OrdinalIgnoreCase) ||
                   text.Contains("KILL_AND_QUARANTINE", StringComparison.OrdinalIgnoreCase) ||
                   text.Contains("SOFT-QUARANTINE", StringComparison.OrdinalIgnoreCase) ||
                   text.Contains("[APPROVAL]", StringComparison.OrdinalIgnoreCase);
        }

        public void Dispose()
        {
            lock (_writeLock)
            {
                if (_disposed)
                    return;
                _disposed = true;
                CloseWriterLocked();
            }
        }
    }
}
