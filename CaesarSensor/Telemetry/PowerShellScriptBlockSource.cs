using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using System.Threading;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Telemetry
{
    public readonly record struct PowerShellScriptBlockEvent(
        int ProcessId,
        string ScriptBlockId,
        string Path,
        string MatchedIndicator,
        string Snippet,
        DateTime UtcTime);

    /// <summary>
    /// Независимый от Sysmon контур телеметрии PowerShell ScriptBlock Logging (EventID 4104).
    /// Перехватывает деобфусцированные буферы в памяти (AMSI-bypass, reflective .NET load,
    /// VirtualAlloc/shellcode, отключение Defender, удаление теневых копий).
    /// </summary>
    internal sealed class PowerShellScriptBlockSource : IDisposable
    {
        private const string PsLogName = "Microsoft-Windows-PowerShell/Operational";
        private const string Ps4104Query = "*[System[(EventID=4104)]]";

        private static readonly EventLogPropertySelector ScriptBlockSelector = new(new[]
        {
            "Event/EventData/Data[@Name='ScriptBlockText']",
            "Event/EventData/Data[@Name='ScriptBlockId']",
            "Event/EventData/Data[@Name='Path']"
        });

        private static readonly (string Name, Regex Pattern)[] HighSignalPatterns =
        {
            ("AMSI_BYPASS", new Regex(@"\b(?:amsiInitFailed|AmsiUtils|AmsiScanBuffer|amsiContext)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))),
            ("REFLECTIVE_DOTNET_LOAD", new Regex(@"\[(?:System\.)?Reflection\.Assembly\]::Load\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))),
            ("IN_MEMORY_SHELLCODE", new Regex(@"\b(?:VirtualAlloc|GetDelegateForFunctionPointer|CreateThread|RtlMoveMemory)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))),
            ("DEFENDER_TAMPER", new Regex(@"\b(?:Add-MpPreference|Set-MpPreference)\b[^\r\n]{0,120}(?:ExclusionPath|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))),
            ("SHADOWCOPY_DELETE", new Regex(@"\bWin32_ShadowCopy\b[^\r\n]{0,120}\b(?:Delete|Remove-CimInstance|Remove-WmiObject)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))),
            ("DOWNLOAD_EXEC_CRADLE", new Regex(@"\b(?:DownloadString|DownloadData|Invoke-RestMethod|Invoke-WebRequest|iwr|irm)\b[^\r\n]{0,160}\b(?:Invoke-Expression|iex)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100)))
        };

        private readonly int _selfPid;
        private readonly Action<PowerShellScriptBlockEvent> _onScriptBlock;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;
        private readonly object _lock = new();
        private EventLogWatcher? _watcher;
        private volatile bool _isActive;

        public bool IsActive => _isActive;

        public PowerShellScriptBlockSource(
            int selfPid,
            Action<PowerShellScriptBlockEvent> onScriptBlock,
            Func<bool> isShuttingDown,
            ISensorOutput output)
        {
            _selfPid = selfPid;
            _onScriptBlock = onScriptBlock;
            _isShuttingDown = isShuttingDown;
            _output = output;
        }

        public bool TryStart(out string statusMessage)
        {
            statusMessage = "";
            lock (_lock)
            {
                try
                {
                    DisposeWatcherLocked();
                    var query = new EventLogQuery(PsLogName, PathType.LogName, Ps4104Query);
                    var watcher = new EventLogWatcher(query);
                    watcher.EventRecordWritten += OnScriptBlockEvent;
                    watcher.Enabled = true;
                    _watcher = watcher;
                    _isActive = true;
                    statusMessage = "PowerShell ScriptBlock 4104 (in-memory deobfuscation)";
                    return true;
                }
                catch (Exception ex)
                {
                    _isActive = false;
                    statusMessage = ex.Message;
                    return false;
                }
            }
        }

        public void Stop()
        {
            _isActive = false;
            lock (_lock)
            {
                DisposeWatcherLocked();
            }
        }

        public void Dispose() => Stop();

        private void OnScriptBlockEvent(object? sender, EventRecordWrittenEventArgs e)
        {
            using EventRecord? record = e.EventRecord;
            if (_isShuttingDown() || !_isActive || record == null)
                return;

            if (e.EventException != null)
            {
                _output.LogError("PowerShellScriptBlockSource", e.EventException);
                return;
            }

            try
            {
                if (record is not EventLogRecord logRecord)
                    return;

                int pid = logRecord.ProcessId ?? 0;
                if (pid <= 4 || pid == _selfPid)
                    return;

                IList<object>? values = logRecord.GetPropertyValues(ScriptBlockSelector);
                if (values == null || values.Count < 1)
                    return;

                string text = values[0]?.ToString() ?? "";
                if (string.IsNullOrWhiteSpace(text))
                    return;

                string sample = text.Length > 8192 ? text[..8192] : text;
                foreach (var (name, regex) in HighSignalPatterns)
                {
                    if (regex.IsMatch(sample))
                    {
                        string sbId = values.Count > 1 ? (values[1]?.ToString() ?? "") : "";
                        string path = values.Count > 2 ? (values[2]?.ToString() ?? "") : "";
                        string snippet = sample.Length > 240 ? sample[..240] + "..." : sample;
                        DateTime utc = logRecord.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;

                        _onScriptBlock(new PowerShellScriptBlockEvent(
                            ProcessId: pid,
                            ScriptBlockId: sbId,
                            Path: path,
                            MatchedIndicator: name,
                            Snippet: snippet,
                            UtcTime: utc));
                        return;
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Защита от ReDoS на гигантском обфусцированном буфере.
            }
            catch (Exception ex)
            {
                _output.LogError("PowerShellScriptBlockSource.OnScriptBlockEvent", ex);
            }
        }

        private void DisposeWatcherLocked()
        {
            if (_watcher == null) return;
            try
            {
                _watcher.Enabled = false;
                _watcher.EventRecordWritten -= OnScriptBlockEvent;
                _watcher.Dispose();
            }
            catch (Exception ex)
            {
                _output.LogError("PowerShellScriptBlockSource.Dispose", ex);
            }
            finally
            {
                _watcher = null;
            }
        }
    }
}
