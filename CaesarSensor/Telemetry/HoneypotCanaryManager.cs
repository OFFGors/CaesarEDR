using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Diagnostics;
using CaesarSensor.Native;

namespace CaesarSensor.Telemetry
{
    public readonly record struct CanaryAccessEvent(
        int ProcessId,
        string ProcessImagePath,
        string ObjectName,
        uint AccessMask,
        string AccessSummary,
        bool IsTamper,
        string SubjectUser,
        DateTime UtcTime);

    /// <summary>
    /// Подсистема канареечных ловушек (Honeypot / Canary Traps) на базе NTFS SACL
    /// и журнала безопасности Windows (Security EventID 4663).
    /// Перехватывает тихое чтение/шифрование/удаление синтетических файлов-приманок без глобального оверхеда.
    /// </summary>
    internal sealed class HoneypotCanaryManager : IDisposable
    {
        private const string SecurityLogName = "Security";
        private const string CanaryEventQuery = "*[System[(EventID=4663 or EventID=1102 or EventID=4719 or EventID=4907)]]";
        private const string FileSystemAuditSubcategoryGuid = "{0CCE921D-69AE-11D9-BED3-505054503030}";

        private const uint FILE_READ_DATA = 0x00000001;
        private const uint FILE_WRITE_DATA = 0x00000002;
        private const uint FILE_APPEND_DATA = 0x00000004;
        private const uint FILE_DELETE_CHILD = 0x00000040;
        private const uint FILE_WRITE_ATTRIBUTES = 0x00000100;
        private const uint DELETE_ACCESS = 0x00010000;
        private const uint WRITE_DAC = 0x00040000;
        private const uint WRITE_OWNER = 0x00080000;
        private const uint RelevantContentAccessMask =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD |
            FILE_WRITE_ATTRIBUTES | DELETE_ACCESS | WRITE_DAC | WRITE_OWNER;
        private const uint TamperAccessMask =
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD |
            DELETE_ACCESS | WRITE_DAC | WRITE_OWNER;

        private const FileSystemRights CanaryAuditRights =
            FileSystemRights.ReadData |
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes |
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership;

        private const long HealthyWatcherResetMs = 30_000;

        private static readonly EventLogPropertySelector Security4907Selector = new(new[]
        {
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='ObjectName']"
        });

        private static readonly EventLogPropertySelector Security4663Selector = new(new[]
        {
            "Event/EventData/Data[@Name='SubjectUserName']",
            "Event/EventData/Data[@Name='ObjectType']",
            "Event/EventData/Data[@Name='ObjectName']",
            "Event/EventData/Data[@Name='AccessMask']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='ProcessName']"
        });

        private static readonly (string FileName, byte[] SyntheticContent)[] AppDataCanaryDecoys =
        {
            ("wallet.dat", BuildDecoyPayload("CAESAR_CANARY_WALLET_DECOY", "BDB-SYNTHETIC-WALLET-HEADER-NO-REAL-KEYS")),
            ("Login Data", BuildSqliteDecoyPayload("CAESAR_CANARY_BROWSER_LOGIN_DECOY")),
            ("cookies.sqlite", BuildSqliteDecoyPayload("CAESAR_CANARY_BROWSER_COOKIE_DECOY")),
            ("passwords.txt", Encoding.UTF8.GetBytes("# Synthetic Honeypot Decoy File (CaesarEDR)\r\nportal=canary.invalid\r\nuser=decoy_account\r\npass=NOT_A_REAL_SECRET_0000\r\n")),
            ("recovery_keys.txt", Encoding.UTF8.GetBytes("# Synthetic Honeypot Decoy File (CaesarEDR)\r\nseed=decoy alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo\r\n"))
        };

        private static readonly (string FileName, byte[] SyntheticContent)[] DocumentsCanaryDecoys =
        {
            ("financial_report_2026.docx", BuildDecoyPayload("CAESAR_CANARY_DOCX_DECOY", "PK-SYNTHETIC-DOCUMENT-DECOY-NO-REAL-DATA")),
            ("tax_backup_2026.xlsx", BuildDecoyPayload("CAESAR_CANARY_XLSX_DECOY", "PK-SYNTHETIC-SPREADSHEET-DECOY-NO-REAL-DATA")),
            ("important_notes.txt", Encoding.UTF8.GetBytes("# Synthetic Ransomware Canary Decoy (CaesarEDR)\r\naccount=DECOY-0000-0000\r\n"))
        };

        private readonly record struct CanaryVaultSpec(
            string DirectoryPath,
            string NormalizedPrefixWithSlash,
            (string FileName, byte[] SyntheticContent)[] Decoys);

        private readonly int _selfPid;
        private readonly Action<CanaryAccessEvent> _onCanaryEvent;
        private readonly Action<string, string>? _onSecurityTamper;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;

        private readonly List<CanaryVaultSpec> _vaults = new();

        private readonly object _watcherLock = new();
        private EventLogWatcher? _watcher;
        private EventBookmark? _lastBookmark;
        private int _watcherRestartRequested;
        private long _watcherStartedTicks;
        private int _consecutiveErrors;
        private readonly SemaphoreSlim _watcherRestartSignal = new(0, 1);
        private volatile bool _isActive;

        private static readonly HashSet<string> SkippedUserProfileDirs = new(StringComparer.OrdinalIgnoreCase)
        {
            "Public", "Default", "Default User", "All Users", "defaultuser0"
        };

        public HoneypotCanaryManager(
            int selfPid,
            Action<CanaryAccessEvent> onCanaryEvent,
            Func<bool> isShuttingDown,
            ISensorOutput output,
            string? customCanaryDirectory = null,
            Action<string, string>? onSecurityTamper = null)
        {
            _selfPid = selfPid;
            _onCanaryEvent = onCanaryEvent;
            _onSecurityTamper = onSecurityTamper;
            _isShuttingDown = isShuttingDown;
            _output = output;

            if (!string.IsNullOrWhiteSpace(customCanaryDirectory))
            {
                AddVaultSpec(customCanaryDirectory, AppDataCanaryDecoys);
            }
            else
            {
                var addedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrWhiteSpace(localAppData) &&
                    !localAppData.Contains(@"\systemprofile\", StringComparison.OrdinalIgnoreCase))
                {
                    string d = Path.Combine(localAppData, "CaesarCanary");
                    if (addedDirs.Add(Path.GetFullPath(d)))
                        AddVaultSpec(d, AppDataCanaryDecoys);
                }

                string myDocuments = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (!string.IsNullOrWhiteSpace(myDocuments) &&
                    Directory.Exists(myDocuments) &&
                    !myDocuments.Contains(@"\systemprofile\", StringComparison.OrdinalIgnoreCase))
                {
                    string d = Path.Combine(myDocuments, "CaesarCanary");
                    if (addedDirs.Add(Path.GetFullPath(d)))
                        AddVaultSpec(d, DocumentsCanaryDecoys);
                }

                // Для работы из Session 0 (NT AUTHORITY\SYSTEM) и многопользовательских систем:
                // разворачиваем приманки во всех интерактивных профилях C:\Users\*.
                try
                {
                    string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
                    if (Directory.Exists(usersRoot))
                    {
                        foreach (string profileDir in Directory.EnumerateDirectories(usersRoot))
                        {
                            string name = Path.GetFileName(profileDir);
                            if (string.IsNullOrWhiteSpace(name) || SkippedUserProfileDirs.Contains(name))
                                continue;

                            string appLocal = Path.Combine(profileDir, "AppData", "Local");
                            if (Directory.Exists(appLocal))
                            {
                                string d = Path.Combine(appLocal, "CaesarCanary");
                                if (addedDirs.Add(Path.GetFullPath(d)))
                                    AddVaultSpec(d, AppDataCanaryDecoys);
                            }

                            string docs = Path.Combine(profileDir, "Documents");
                            if (Directory.Exists(docs))
                            {
                                string d = Path.Combine(docs, "CaesarCanary");
                                if (addedDirs.Add(Path.GetFullPath(d)))
                                    AddVaultSpec(d, DocumentsCanaryDecoys);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _output.LogError("HoneypotCanaryManager.EnumerateUserProfiles", ex);
                }
            }
        }

        private void AddVaultSpec(string rawDir, (string FileName, byte[] SyntheticContent)[] decoys)
        {
            string full = Path.GetFullPath(rawDir);
            string noSlash = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            _vaults.Add(new CanaryVaultSpec(full, noSlash + Path.DirectorySeparatorChar, decoys));
        }

        public string CanaryDirectory => _vaults.Count > 0 ? _vaults[0].DirectoryPath : "";
        public bool IsActive => _isActive;

        public bool TryStart(out string statusMessage)
        {
            if (_isShuttingDown())
            {
                statusMessage = "сенсор завершает работу";
                return false;
            }

            if (_vaults.Count == 0)
            {
                statusMessage = "не удалось определить каталоги для канареечных ловушек";
                return false;
            }

            foreach (CanaryVaultSpec vault in _vaults)
            {
                if (NativeProcessApi.HasReparsePointInPath(vault.DirectoryPath, out string? reparseSegment))
                {
                    statusMessage = $"обнаружена символическая ссылка/junction в пути канарейки ({reparseSegment})";
                    return false;
                }
            }

            try
            {
                EnsureCanaryFilesOnDisk();
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.EnsureCanaryFilesOnDisk", ex);
                statusMessage = $"не удалось создать каталог приманок ({ex.Message})";
                return false;
            }

            if (!NativeProcessApi.TryEnablePrivilege("SeSecurityPrivilege", _output.LogError))
            {
                statusMessage = "недостаточно прав (SeSecurityPrivilege недоступна — требуется запуск от Администратора)";
                return false;
            }

            if (!TryEnsureFileSystemAuditPolicy(out string auditError))
            {
                statusMessage = $"не удалось включить аудит File System ({auditError})";
                return false;
            }

            try
            {
                EnsureCanarySacls();
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.EnsureCanarySacls", ex);
                statusMessage = $"не удалось применить NTFS SACL ({ex.Message})";
                return false;
            }

            // Выставляем _isActive ДО включения watcher, чтобы не терять первые события 4663/1102/4719/4907.
            _isActive = true;
            if (!TryStartOrRecreateWatcher(isRestart: false))
            {
                _isActive = false;
                statusMessage = "не удалось запустить подписку на журнал Security (EventID 4663/1102/4719/4907)";
                return false;
            }

            int totalDecoys = 0;
            foreach (CanaryVaultSpec v in _vaults) totalDecoys += v.Decoys.Length;

            statusMessage = $"{totalDecoys} приманок в {_vaults.Count} зонах (Profiles AppData+Documents | SACL + Security/4663,1102,4719,4907)";
            return true;
        }

        public void Stop()
        {
            _isActive = false;
            DisposeWatcherSafe();
        }

        public async Task RunSupervisorAsync(CancellationToken cancellationToken)
        {
            int backoffSeconds = 2;
            try
            {
                while (!cancellationToken.IsCancellationRequested && !_isShuttingDown())
                {
                    await _watcherRestartSignal.WaitAsync(TimeSpan.FromSeconds(45), cancellationToken);
                    if (_isShuttingDown() || !_isActive) break;

                    bool needsRestart = Interlocked.Exchange(ref _watcherRestartRequested, 0) == 1;
                    if (!needsRestart)
                    {
                        lock (_watcherLock)
                        {
                            needsRestart = _watcher == null || !_watcher.Enabled;
                        }
                    }

                    if (!needsRestart)
                        continue;

                    long startedTicks = Interlocked.Read(ref _watcherStartedTicks);
                    if (startedTicks > 0 && (Environment.TickCount64 - startedTicks) >= HealthyWatcherResetMs)
                    {
                        backoffSeconds = 2;
                        Interlocked.Exchange(ref _consecutiveErrors, 0);
                    }

                    await Task.Delay(TimeSpan.FromSeconds(backoffSeconds), cancellationToken);
                    if (_isShuttingDown() || !_isActive) break;

                    if (TryStartOrRecreateWatcher(isRestart: true))
                    {
                        backoffSeconds = Math.Min(backoffSeconds * 2, 30);
                    }
                    else
                    {
                        backoffSeconds = Math.Min(backoffSeconds * 2, 30);
                        RequestWatcherRestart();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение супервизора при остановке сенсора.
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.RunSupervisorAsync", ex);
            }
        }

        public void Dispose()
        {
            _isActive = false;
            DisposeWatcherSafe();
            _watcherRestartSignal.Dispose();
        }

        private void EnsureCanaryFilesOnDisk()
        {
            foreach (CanaryVaultSpec vault in _vaults)
            {
                var dirInfo = Directory.CreateDirectory(vault.DirectoryPath);
                if ((dirInfo.Attributes & FileAttributes.Hidden) == 0)
                {
                    dirInfo.Attributes |= FileAttributes.Hidden;
                }

                foreach ((string fileName, byte[] content) in vault.Decoys)
                {
                    string filePath = Path.Combine(vault.DirectoryPath, fileName);
                    if (File.Exists(filePath))
                        continue;

                    File.WriteAllBytes(filePath, content);
                }
            }
        }

        private void EnsureCanarySacls()
        {
            var everyoneSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

            foreach (CanaryVaultSpec vault in _vaults)
            {
                var dirInfo = new DirectoryInfo(vault.DirectoryPath);
                DirectorySecurity dirSecurity = dirInfo.GetAccessControl(AccessControlSections.Audit);
                if (!HasMatchingAuditRule(dirSecurity, everyoneSid))
                {
                    var dirRule = new FileSystemAuditRule(
                        everyoneSid,
                        CanaryAuditRights,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AuditFlags.Success);
                    dirSecurity.AddAuditRule(dirRule);
                    dirInfo.SetAccessControl(dirSecurity);
                }

                foreach ((string fileName, _) in vault.Decoys)
                {
                    string filePath = Path.Combine(vault.DirectoryPath, fileName);
                    if (!File.Exists(filePath))
                        continue;

                    var fileInfo = new FileInfo(filePath);
                    FileSecurity fileSecurity = fileInfo.GetAccessControl(AccessControlSections.Audit);
                    if (!HasMatchingAuditRule(fileSecurity, everyoneSid))
                    {
                        var fileRule = new FileSystemAuditRule(
                            everyoneSid,
                            CanaryAuditRights,
                            AuditFlags.Success);
                        fileSecurity.AddAuditRule(fileRule);
                        fileInfo.SetAccessControl(fileSecurity);
                    }
                }
            }
        }

        private static bool HasMatchingAuditRule(FileSystemSecurity security, SecurityIdentifier targetSid)
        {
            AuthorizationRuleCollection rules = security.GetAuditRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
            foreach (FileSystemAuditRule rule in rules)
            {
                if (rule.IdentityReference.Equals(targetSid) &&
                    (rule.AuditFlags & AuditFlags.Success) != 0 &&
                    (rule.FileSystemRights & CanaryAuditRights) == CanaryAuditRights)
                {
                    return true;
                }
            }

            return false;
        }

        private bool TryEnsureFileSystemAuditPolicy(out string errorDetail)
        {
            errorDetail = "";
            try
            {
                string auditPolPath = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
                if (!File.Exists(auditPolPath))
                {
                    errorDetail = "auditpol.exe не найден в System32";
                    return false;
                }

                var psi = new ProcessStartInfo
                {
                    FileName = auditPolPath,
                    Arguments = $"/set /subcategory:\"{FileSystemAuditSubcategoryGuid}\" /success:enable",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using Process? proc = Process.Start(psi);
                if (proc == null)
                {
                    errorDetail = "не удалось запустить auditpol.exe";
                    return false;
                }

                Task<string> outTask = proc.StandardOutput.ReadToEndAsync();
                Task<string> errTask = proc.StandardError.ReadToEndAsync();

                if (!proc.WaitForExit(5000))
                {
                    try { proc.Kill(); }
                    catch (Exception killEx) { _output.LogError("HoneypotCanaryManager.AuditPolKill", killEx); }
                    errorDetail = "таймаут auditpol.exe (5s)";
                    return false;
                }

                string stderr = errTask.GetAwaiter().GetResult().Trim();
                string stdout = outTask.GetAwaiter().GetResult().Trim();

                if (proc.ExitCode != 0)
                {
                    errorDetail = $"exit={proc.ExitCode} {(string.IsNullOrWhiteSpace(stderr) ? stdout : stderr)}";
                    return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.TryEnsureFileSystemAuditPolicy", ex);
                errorDetail = ex.Message;
                return false;
            }
        }

        private void OnSecurityEvent(object? sender, EventRecordWrittenEventArgs e)
        {
            using EventRecord? record = e.EventRecord;
            if (_isShuttingDown() || !_isActive) return;

            if (e.EventException != null)
            {
                if (e.EventException is OperationCanceledException)
                    return;

                int errCount = Interlocked.Increment(ref _consecutiveErrors);
                if (errCount <= 3 || errCount % 10 == 0)
                    _output.LogError("HoneypotCanaryManager.EventLogWatcher", e.EventException);
                RequestWatcherRestart();
                return;
            }

            if (record == null) return;

            try
            {
                Interlocked.Exchange(ref _consecutiveErrors, 0);

                try
                {
                    EventBookmark? bookmark = record.Bookmark;
                    if (bookmark != null)
                        Volatile.Write(ref _lastBookmark, bookmark);
                }
                catch (Exception ex)
                {
                    _output.LogError("HoneypotCanaryManager.Bookmark", ex);
                }

                if (record is not EventLogRecord logRecord)
                    return;

                if (logRecord.Id is 1102 or 4719 or 4907)
                {
                    if (logRecord.Id == 4907)
                    {
                        IList<object>? s4907 = logRecord.GetPropertyValues(Security4907Selector);
                        if (s4907 != null && s4907.Count >= 2)
                        {
                            if (TryParseIntValue(s4907[0], out int actorPid) && actorPid == _selfPid)
                                return;

                            string objName = (s4907[1]?.ToString() ?? "").Trim();
                            if (!IsCanaryFilePath(objName))
                                return;
                        }
                    }

                    string kind = logRecord.Id switch
                    {
                        1102 => "SecurityLogCleared_1102",
                        4719 => "AuditPolicyChanged_4719",
                        _ => "CanarySaclModified_4907"
                    };
                    string desc = logRecord.FormatDescription() ?? $"Security EventID {logRecord.Id}";

                    _output.WriteErrorLine($"[CANARY-SECURITY] Обнаружено вмешательство в аудит безопасности ({kind})!");
                    _onSecurityTamper?.Invoke(kind, desc);
                    return;
                }

                IList<object>? values = logRecord.GetPropertyValues(Security4663Selector);
                if (values == null || values.Count < 6)
                    return;

                string objectType = values[1]?.ToString() ?? "";
                if (!string.Equals(objectType, "File", StringComparison.OrdinalIgnoreCase))
                    return;

                string objectName = (values[2]?.ToString() ?? "").Trim();
                if (!IsCanaryFilePath(objectName))
                    return;

                if (!TryParseUintValue(values[3], out uint accessMask) || (accessMask & RelevantContentAccessMask) == 0)
                    return;

                if (!TryParseIntValue(values[4], out int pid) || pid <= 4 || pid == _selfPid)
                    return;

                string processImage = (values[5]?.ToString() ?? "").Trim();
                if (string.IsNullOrWhiteSpace(processImage))
                    return;

                string subjectUser = (values[0]?.ToString() ?? "").Trim();
                DateTime utcTime = logRecord.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
                bool isTamper = (accessMask & TamperAccessMask) != 0;
                string summary = FormatAccessSummary(accessMask);

                _onCanaryEvent(new CanaryAccessEvent(
                    ProcessId: pid,
                    ProcessImagePath: processImage,
                    ObjectName: objectName,
                    AccessMask: accessMask,
                    AccessSummary: summary,
                    IsTamper: isTamper,
                    SubjectUser: subjectUser,
                    UtcTime: utcTime));
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.OnSecurityEvent", ex);
            }
        }

        private bool IsCanaryFilePath(string objectName)
        {
            if (string.IsNullOrWhiteSpace(objectName))
                return false;

            string trimmed = objectName.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            foreach (CanaryVaultSpec vault in _vaults)
            {
                string vaultDirNoSlash = vault.DirectoryPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (string.Equals(trimmed, vaultDirNoSlash, StringComparison.OrdinalIgnoreCase) ||
                    objectName.StartsWith(vault.NormalizedPrefixWithSlash, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static string FormatAccessSummary(uint accessMask)
        {
            var parts = new List<string>(6);
            if ((accessMask & FILE_READ_DATA) != 0) parts.Add("ReadData");
            if ((accessMask & FILE_WRITE_DATA) != 0) parts.Add("WriteData");
            if ((accessMask & FILE_APPEND_DATA) != 0) parts.Add("AppendData");
            if ((accessMask & FILE_DELETE_CHILD) != 0) parts.Add("DeleteChild");
            if ((accessMask & FILE_WRITE_ATTRIBUTES) != 0) parts.Add("WriteAttr");
            if ((accessMask & DELETE_ACCESS) != 0) parts.Add("Delete");
            if ((accessMask & WRITE_DAC) != 0) parts.Add("WriteDac");
            if ((accessMask & WRITE_OWNER) != 0) parts.Add("WriteOwner");
            return parts.Count > 0
                ? $"{string.Join("|", parts)} (0x{accessMask:X})"
                : $"0x{accessMask:X}";
        }

        private static bool TryParseUintValue(object? raw, out uint result)
        {
            result = 0;
            if (raw == null) return false;

            switch (raw)
            {
                case uint u:
                    result = u;
                    return true;
                case int i when i >= 0:
                    result = (uint)i;
                    return true;
                case ulong ul when ul <= uint.MaxValue:
                    result = (uint)ul;
                    return true;
                case long l when l >= 0 && l <= uint.MaxValue:
                    result = (uint)l;
                    return true;
                case IntPtr ptr when ptr.ToInt64() >= 0 && ptr.ToInt64() <= uint.MaxValue:
                    result = (uint)ptr.ToInt64();
                    return true;
            }

            string text = raw.ToString()?.Trim() ?? "";
            if (string.IsNullOrEmpty(text)) return false;

            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return uint.TryParse(text[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out result);

            return uint.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
        }

        private static bool TryParseIntValue(object? raw, out int result)
        {
            result = 0;
            if (!TryParseUintValue(raw, out uint u) || u > int.MaxValue)
                return false;

            result = (int)u;
            return true;
        }

        private static byte[] BuildDecoyPayload(string tag, string header)
        {
            return Encoding.UTF8.GetBytes($"# {tag}\r\n# {header}\r\n# Synthetic canary trap managed by CaesarSensor\r\n");
        }

        private static byte[] BuildSqliteDecoyPayload(string tag)
        {
            // Синтетический заголовок формата SQLite 3 (16-байтная сигнатура + маркер-приманка),
            // не содержит реальных пользовательских данных.
            byte[] header = Encoding.ASCII.GetBytes("SQLite format 3\0");
            byte[] body = Encoding.UTF8.GetBytes($"\n{tag}|SYNTHETIC_DECOY_NO_REAL_USER_DATA\n");
            byte[] result = new byte[Math.Max(128, header.Length + body.Length)];
            Buffer.BlockCopy(header, 0, result, 0, header.Length);
            Buffer.BlockCopy(body, 0, result, header.Length, body.Length);
            return result;
        }

        private void RequestWatcherRestart()
        {
            if (_isShuttingDown() || !_isActive) return;
            Interlocked.Exchange(ref _watcherRestartRequested, 1);
            try
            {
                if (_watcherRestartSignal.CurrentCount == 0)
                    _watcherRestartSignal.Release();
            }
            catch (SemaphoreFullException)
            {
                // Сигнал уже выставлен.
            }
            catch (ObjectDisposedException)
            {
                // Менеджер уже остановлен.
            }
        }

        private bool TryStartOrRecreateWatcher(bool isRestart)
        {
            if (_isShuttingDown()) return false;

            lock (_watcherLock)
            {
                if (_isShuttingDown()) return false;

                DisposeWatcherLocked();

                var eventQuery = new EventLogQuery(SecurityLogName, PathType.LogName, CanaryEventQuery);
                EventBookmark? bookmark = Volatile.Read(ref _lastBookmark);

                if (bookmark != null)
                {
                    try
                    {
                        var resumedWatcher = new EventLogWatcher(eventQuery, bookmark, readExistingEvents: false);
                        resumedWatcher.EventRecordWritten += OnSecurityEvent;
                        resumedWatcher.Enabled = true;
                        _watcher = resumedWatcher;
                        Interlocked.Exchange(ref _watcherStartedTicks, Environment.TickCount64);
                        return true;
                    }
                    catch (Exception ex)
                    {
                        _output.LogError("HoneypotCanaryManager.WatcherRestartFallback", ex);
                        Volatile.Write(ref _lastBookmark, null);
                    }
                }

                try
                {
                    var freshWatcher = new EventLogWatcher(eventQuery);
                    freshWatcher.EventRecordWritten += OnSecurityEvent;
                    freshWatcher.Enabled = true;
                    _watcher = freshWatcher;
                    Interlocked.Exchange(ref _watcherStartedTicks, Environment.TickCount64);
                    return true;
                }
                catch (Exception ex)
                {
                    _output.LogError("HoneypotCanaryManager.TryStartOrRecreateWatcher", ex);
                    return false;
                }
            }
        }

        private void DisposeWatcherSafe()
        {
            lock (_watcherLock)
            {
                DisposeWatcherLocked();
            }
        }

        private void DisposeWatcherLocked()
        {
            if (_watcher == null) return;
            try
            {
                _watcher.Enabled = false;
                _watcher.EventRecordWritten -= OnSecurityEvent;
                _watcher.Dispose();
            }
            catch (Exception ex)
            {
                _output.LogError("HoneypotCanaryManager.DisposeWatcherLocked", ex);
            }
            finally
            {
                _watcher = null;
            }
        }
    }
}
