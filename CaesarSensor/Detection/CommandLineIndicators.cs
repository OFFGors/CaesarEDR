using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// Чистые детекторы индикаторов атаки в командной строке, связях родитель-потомок и политике baseline.
    /// </summary>
    internal static class CommandLineIndicators
    {
        private static readonly Regex PsEncodedFlagRegex = new(
            @"(?:^|\s)[/-]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PsWindowHiddenRegex = new(
            @"(?:^|\s)[/-]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?\s+(?:h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?|1)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PsBypassFlagRegex = new(
            @"(?:^|\s)[/-](?:ep|exec(?:utionpolicy)?)\s+(?:bypass|unrestricted)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PsFileFlagRegex = new(
            @"(?:^|\s)[/-]f(?:i(?:l(?:e)?)?)?\s+",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PsCommandFlagRegex = new(
            @"(?:^|\s)[/-]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PsDownloadAliasRegex = new(
            @"(?:^|[\s;|(&])(?:iwr|irm|curl|wget)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex ScCreateVerbRegex = new(
            @"(?:^|\s)create(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex AuditpolTamperRegex = new(
            @"(?:^|\s)[/-](?:clear|remove)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex AuditpolDisableRegex = new(
            @"(?:^|\s)[/-](?:success|failure)\s*:\s*disable(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex TaskkillPidRegex = new(
            @"(?:^|\s)[/-]pid\s+(\d+)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex ComsvcsMiniDumpRegex = new(
            @"comsvcs(?:\.dll)?[\s,]+(?:#?24|minidump)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        /// <summary>
        /// Деобфускация командной строки перед проверкой L1-индикаторов:
        /// удаляет cmd-экранирование (^), PowerShell backtick (`) и пустые пары кавычек ("" / ''),
        /// а также схлопывает повторяющиеся пробелы.
        /// </summary>
        public static string NormalizeCommandLineForDetection(string rawCmdLine)
        {
            if (string.IsNullOrWhiteSpace(rawCmdLine))
                return "";

            var sb = new System.Text.StringBuilder(rawCmdLine.Length);
            bool lastSpace = true;

            for (int i = 0; i < rawCmdLine.Length; i++)
            {
                char c = rawCmdLine[i];

                // Убираем cmd caret (^) и PowerShell backtick (`).
                if (c == '^' || c == '`')
                    continue;

                // Убираем пустые вставки кавычек вида p""ow""er или p''ow''er.
                if ((c == '"' || c == '\'') && i + 1 < rawCmdLine.Length && rawCmdLine[i + 1] == c)
                {
                    i++;
                    continue;
                }

                if (char.IsWhiteSpace(c))
                {
                    if (!lastSpace)
                    {
                        sb.Append(' ');
                        lastSpace = true;
                    }
                    continue;
                }

                sb.Append(c);
                lastSpace = false;
            }

            return sb.ToString().TrimEnd();
        }

        public static bool HasObfuscationIndicators(string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);
            if (norm.Length == 0) return false;

            if (norm.Contains("-encodedcommand", StringComparison.OrdinalIgnoreCase) ||
                PsEncodedFlagRegex.IsMatch(norm) ||
                PsWindowHiddenRegex.IsMatch(norm) ||
                norm.Contains("-hidden", StringComparison.OrdinalIgnoreCase) ||
                norm.Contains("frombase64string", StringComparison.OrdinalIgnoreCase) ||
                norm.Contains("invoke-expression", StringComparison.OrdinalIgnoreCase) ||
                DetectionCatalog.PowerShellIexRegex.IsMatch(norm))
            {
                return true;
            }

            // -ExecutionPolicy Bypass / -ep bypass сам по себе является стандартным флагом
            // административных/локальных скриптов (-File <local_script>.ps1).
            // Считаем его подозрительной обфускацией только в сочетании с:
            //  - символьной обфускацией (^, `, пустые кавычки "" / ''),
            //  - инлайн-выполнением (-c / -Command) или сетевой загрузкой,
            //  - запуском скрипта из пользовательской staging-папки (\Temp\, \Downloads\, \AppData\, \Users\Public\),
            //  - либо отсутствием явного -File (передача команды позиционно).
            if (PsBypassFlagRegex.IsMatch(norm))
            {
                bool hasCharObfuscation = cmdLine.IndexOf('^') >= 0 ||
                                          cmdLine.IndexOf('`') >= 0 ||
                                          cmdLine.Contains("\"\"", StringComparison.Ordinal) ||
                                          cmdLine.Contains("''", StringComparison.Ordinal);
                if (hasCharObfuscation ||
                    PsCommandFlagRegex.IsMatch(norm) ||
                    HasNetworkDownloadIndicators(norm))
                {
                    return true;
                }

                if (!PsFileFlagRegex.IsMatch(norm))
                    return true;

                // -File с -ExecutionPolicy Bypass на скрипт в user-writable staging-директории — всё ещё подозрителен.
                if (norm.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\downloads\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\programdata\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public static bool HasNetworkDownloadIndicators(string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);
            if (norm.Length == 0) return false;

            return norm.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("https://", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("ftp://", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("downloadstring", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("downloadfile", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("invoke-webrequest", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("invoke-restmethod", StringComparison.OrdinalIgnoreCase) ||
                   PsDownloadAliasRegex.IsMatch(norm) ||
                   norm.Contains("net.webclient", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("tcpclient", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("bitsadmin", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("urlcache", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("msxml2.", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("xmlhttp", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("system.xml.xmldocument", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("winhttp.winhttprequest", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("start-bitstransfer", StringComparison.OrdinalIgnoreCase);
        }

        public static bool HasCredentialDumpCliIndicators(BinaryIdentity id, string cmdLine, out string dumpDetail)
        {
            dumpDetail = "";
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);

            if ((MatchesBinary(id, "rundll32.exe", "rundll") || norm.Contains("rundll32", StringComparison.OrdinalIgnoreCase)) &&
                ComsvcsMiniDumpRegex.IsMatch(norm))
            {
                dumpDetail = "Дамп памяти процесса (LSASS) через rundll32 comsvcs.dll MiniDump";
                return true;
            }

            return false;
        }

        public static bool HasProxyScriptExecutionIndicators(BinaryIdentity id, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);

            if (MatchesBinary(id, "rundll32.exe", "rundll"))
            {
                return norm.Contains("javascript:", StringComparison.OrdinalIgnoreCase) ||
                       norm.Contains("vbscript:", StringComparison.OrdinalIgnoreCase) ||
                       (norm.Contains("mshtml", StringComparison.OrdinalIgnoreCase) &&
                        norm.Contains("runhtmlapplication", StringComparison.OrdinalIgnoreCase)) ||
                       (norm.Contains("pcwutl", StringComparison.OrdinalIgnoreCase) &&
                        norm.Contains("launchapplication", StringComparison.OrdinalIgnoreCase)) ||
                       (norm.Contains("shell32", StringComparison.OrdinalIgnoreCase) &&
                        norm.Contains("shellexec_rundll", StringComparison.OrdinalIgnoreCase)) ||
                       ((norm.Contains("advpack", StringComparison.OrdinalIgnoreCase) ||
                         norm.Contains("ieadvpack", StringComparison.OrdinalIgnoreCase)) &&
                        norm.Contains("launchinfsection", StringComparison.OrdinalIgnoreCase)) ||
                       norm.Contains("scrobj.dll", StringComparison.OrdinalIgnoreCase);
            }

            if (MatchesBinary(id, "mshta.exe"))
            {
                return norm.Contains("javascript:", StringComparison.OrdinalIgnoreCase) ||
                       norm.Contains("vbscript:", StringComparison.OrdinalIgnoreCase) ||
                       norm.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
                       norm.Contains("https://", StringComparison.OrdinalIgnoreCase);
            }

            if (MatchesBinary(id, "regsvr32.exe"))
            {
                bool hasScriptletFlag = norm.Contains("/i:", StringComparison.OrdinalIgnoreCase) ||
                                        norm.Contains("-i:", StringComparison.OrdinalIgnoreCase);
                return hasScriptletFlag &&
                       (norm.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
                        norm.Contains("https://", StringComparison.OrdinalIgnoreCase) ||
                        norm.Contains("scrobj.dll", StringComparison.OrdinalIgnoreCase));
            }

            if (MatchesBinary(id, "wmic.exe") || norm.Contains("wmic ", StringComparison.OrdinalIgnoreCase))
            {
                bool isProcessCreate = norm.Contains("process", StringComparison.OrdinalIgnoreCase) &&
                                       norm.Contains("call", StringComparison.OrdinalIgnoreCase) &&
                                       norm.Contains("create", StringComparison.OrdinalIgnoreCase);
                bool isRemoteNode = norm.Contains("/node:", StringComparison.OrdinalIgnoreCase) ||
                                    norm.Contains("-node:", StringComparison.OrdinalIgnoreCase);
                return isProcessCreate || isRemoteNode;
            }

            return false;
        }

        public static bool HasCliPersistenceIndicators(
            BinaryIdentity id,
            string cmdLine,
            out string persistenceType,
            out bool isHighRisk)
        {
            persistenceType = "";
            isHighRisk = false;
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);

            if (MatchesBinary(id, "reg.exe") &&
                DetectionCatalog.RegAddVerbRegex.IsMatch(norm))
            {
                bool isPersistKey =
                    norm.Contains(@"\currentversion\run", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\image file execution options\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\winlogon\shell", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\winlogon\userinit", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\software\classes\clsid\", StringComparison.OrdinalIgnoreCase);

                if (isPersistKey)
                {
                    persistenceType = "REGISTRY_AUTORUN";
                    isHighRisk = false;
                    return true;
                }
            }

            if (MatchesBinary(id, "sc.exe") &&
                ScCreateVerbRegex.IsMatch(norm) &&
                norm.Contains("binpath=", StringComparison.OrdinalIgnoreCase))
            {
                persistenceType = "SERVICE_CREATE";
                bool launchesScriptOrStaging =
                    norm.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("cmd ", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("pwsh", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("rundll32", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase);
                isHighRisk = launchesScriptOrStaging;
                return true;
            }

            if (MatchesBinary(id, "schtasks.exe") &&
                DetectionCatalog.SchtasksCreateFlagRegex.IsMatch(norm))
            {
                persistenceType = "SCHEDULED_TASK";

                bool launchesScriptOrStaging =
                    norm.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("cmd ", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("pwsh", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("cscript", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("rundll32", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("regsvr32", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase);

                bool runsElevated =
                    norm.Contains("/ru system", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("/ru \"nt authority\\system\"", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("/ru nt authority\\system", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("/rl highest", StringComparison.OrdinalIgnoreCase);

                isHighRisk = launchesScriptOrStaging && runsElevated;
                return true;
            }

            return false;
        }

        public static bool HasArchiveStagingIndicators(BinaryIdentity id, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;

            if (MatchesBinary(id, "powershell.exe") ||
                MatchesBinary(id, "pwsh.exe") ||
                MatchesBinary(id, "cmd.exe"))
            {
                return cmdLine.Contains("compress-archive", StringComparison.OrdinalIgnoreCase) ||
                       cmdLine.Contains("zipfile]::createfromdirectory", StringComparison.OrdinalIgnoreCase) ||
                       cmdLine.Contains("system.io.compression.zipfile", StringComparison.OrdinalIgnoreCase);
            }

            bool hasStagingTarget =
                cmdLine.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains("%temp%", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains("$env:temp", StringComparison.OrdinalIgnoreCase);

            if (MatchesBinary(id, "makecab.exe"))
            {
                if (cmdLine.Contains("/?", StringComparison.OrdinalIgnoreCase) ||
                    cmdLine.Contains("-?", StringComparison.OrdinalIgnoreCase) ||
                    cmdLine.Contains("/help", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                int exeIdx = cmdLine.IndexOf("makecab", StringComparison.OrdinalIgnoreCase);
                string remainder = exeIdx >= 0 ? cmdLine[(exeIdx + "makecab".Length)..].Trim() : cmdLine.Trim();
                if (remainder.StartsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    remainder = remainder[4..].TrimStart('"', ' ', '\t');
                else
                    remainder = remainder.TrimStart('"', ' ', '\t');

                return !string.IsNullOrWhiteSpace(remainder);
            }

            if (MatchesBinary(id, "tar.exe"))
            {
                return DetectionCatalog.TarCreateFlagRegex.IsMatch(cmdLine) && hasStagingTarget;
            }

            if (MatchesBinary(id, "7z.exe") ||
                MatchesBinary(id, "7za.exe") ||
                MatchesBinary(id, "rar.exe") ||
                MatchesBinary(id, "winrar.exe"))
            {
                return DetectionCatalog.ArchiveAddVerbRegex.IsMatch(cmdLine) &&
                       (hasStagingTarget || cmdLine.Contains(" -p", StringComparison.OrdinalIgnoreCase));
            }

            return false;
        }

        public static bool HasLolbinInjectionIndicators(BinaryIdentity id, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine) || !DetectionCatalog.MatchesAny(id, DetectionCatalog.InjectionLolbinNames))
                return false;

            return DetectionCatalog.MavinjectFlagRegex.IsMatch(cmdLine);
        }

        public static bool HasSecurityTamperIndicators(BinaryIdentity id, string cmdLine, out string tamperDetail, int selfPid = 0)
        {
            tamperDetail = "";
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);

            if ((MatchesBinary(id, "fltmc.exe") ||
                 norm.Contains("fltmc", StringComparison.OrdinalIgnoreCase)) &&
                DetectionCatalog.FltmcUnloadRegex.IsMatch(norm))
            {
                tamperDetail = "Попытка выгрузки минифильтра ядра (fltmc unload)";
                return true;
            }

            if ((MatchesBinary(id, "auditpol.exe") || norm.Contains("auditpol", StringComparison.OrdinalIgnoreCase)) &&
                (AuditpolTamperRegex.IsMatch(norm) ||
                 (norm.Contains("/set", StringComparison.OrdinalIgnoreCase) && AuditpolDisableRegex.IsMatch(norm)) ||
                 (norm.Contains("-set", StringComparison.OrdinalIgnoreCase) && AuditpolDisableRegex.IsMatch(norm))))
            {
                tamperDetail = "Попытка изменения/отключения политик аудита безопасности (auditpol)";
                return true;
            }

            if (norm.Contains("set-mppreference", StringComparison.OrdinalIgnoreCase) ||
                norm.Contains("add-mppreference", StringComparison.OrdinalIgnoreCase))
            {
                if (norm.Contains("disablerealtimemonitoring", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("disablebehaviormonitoring", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("disableioavprotection", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("disablescriptscanning", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("exclusionpath", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("exclusionprocess", StringComparison.OrdinalIgnoreCase))
                {
                    tamperDetail = "Попытка отключения защиты или добавления исключений Windows Defender (Set-MpPreference)";
                    return true;
                }
            }

            bool isSysmonBinaryOrArg = DetectionCatalog.MatchesAny(id, DetectionCatalog.SysmonBinaryNames) ||
                                       norm.Contains("sysmon", StringComparison.OrdinalIgnoreCase);
            if (isSysmonBinaryOrArg && DetectionCatalog.SysmonUninstallRegex.IsMatch(norm))
            {
                tamperDetail = "Попытка удаления телеметрии Sysmon (-u)";
                return true;
            }

            if (isSysmonBinaryOrArg && DetectionCatalog.SysmonConfigFlagRegex.IsMatch(norm))
            {
                tamperDetail = "Попытка изменения/сброса конфигурации телеметрии Sysmon (-c)";
                return true;
            }

            bool hasSecurityServiceTarget = DetectionCatalog.SecurityServiceStems.Any(
                stem => norm.Contains(stem, StringComparison.OrdinalIgnoreCase));

            if (MatchesBinary(id, "sc.exe") &&
                DetectionCatalog.ScTamperVerbRegex.IsMatch(norm) &&
                hasSecurityServiceTarget)
            {
                bool isConfigVerb = Regex.IsMatch(norm, @"(?i)(?:^|\s)config(?:\s|$)");
                if (!isConfigVerb || norm.Contains("disabled", StringComparison.OrdinalIgnoreCase))
                {
                    tamperDetail = "Попытка остановки/отключения службы безопасности или мониторинга (sc)";
                    return true;
                }
            }

            bool isServiceControllerShell =
                MatchesBinary(id, "net.exe") ||
                MatchesBinary(id, "net1.exe") ||
                MatchesBinary(id, "powershell.exe") ||
                MatchesBinary(id, "pwsh.exe") ||
                MatchesBinary(id, "cmd.exe");

            if (isServiceControllerShell && hasSecurityServiceTarget &&
                (Regex.IsMatch(norm, @"(?i)(?:^|\s)stop(?:\s|$)") ||
                 norm.Contains("stop-service", StringComparison.OrdinalIgnoreCase) ||
                 (norm.Contains("set-service", StringComparison.OrdinalIgnoreCase) &&
                  norm.Contains("disabled", StringComparison.OrdinalIgnoreCase))))
            {
                tamperDetail = "Попытка остановки/отключения службы безопасности или мониторинга";
                return true;
            }

            bool isKillUtility = MatchesBinary(id, "taskkill.exe") ||
                                 norm.Contains("taskkill", StringComparison.OrdinalIgnoreCase) ||
                                 norm.Contains("stop-process", StringComparison.OrdinalIgnoreCase);

            if (isKillUtility)
            {
                if (norm.Contains("caesarsensor", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("sysmon", StringComparison.OrdinalIgnoreCase) ||
                    norm.Contains("msmpeng", StringComparison.OrdinalIgnoreCase))
                {
                    tamperDetail = "Попытка принудительного завершения процесса EDR/Sysmon/Defender";
                    return true;
                }

                if (selfPid > 4)
                {
                    Match pidMatch = TaskkillPidRegex.Match(norm);
                    if (pidMatch.Success &&
                        int.TryParse(pidMatch.Groups[1].Value, out int targetKillPid) &&
                        targetKillPid == selfPid)
                    {
                        tamperDetail = $"Попытка принудительного завершения процесса EDR по PID ({selfPid})";
                        return true;
                    }
                }
            }

            bool hasProtectedSensorPath = DetectionCatalog.ProtectedSensorPaths.Any(
                p => norm.Contains(p, StringComparison.OrdinalIgnoreCase));
            if (hasProtectedSensorPath)
            {
                bool isAclOrDeleteUtility =
                    MatchesBinary(id, "icacls.exe") ||
                    MatchesBinary(id, "cacls.exe") ||
                    MatchesBinary(id, "takeown.exe") ||
                    Regex.IsMatch(norm, @"(?i)(?:^|[\s&|])(?:del|erase|rmdir|rd|remove-item|icacls|cacls|takeown)(?:\s|$)");

                if (isAclOrDeleteUtility)
                {
                    tamperDetail = "Попытка модификации ACL или удаления защищённых ресурсов CaesarLab";
                    return true;
                }
            }

            return false;
        }

        public static bool HasPermissionOrAttributeEvasionIndicators(BinaryIdentity id, string cmdLine, out string evasionDetail)
        {
            evasionDetail = "";
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;

            if ((MatchesBinary(id, "attrib.exe") ||
                 cmdLine.Contains("attrib", StringComparison.OrdinalIgnoreCase)) &&
                DetectionCatalog.AttribHideFlagRegex.IsMatch(cmdLine))
            {
                evasionDetail = "Скрытие файла/каталога атрибутами (+h/+s)";
                return true;
            }

            if (MatchesBinary(id, "icacls.exe") || MatchesBinary(id, "cacls.exe"))
            {
                bool isPermissiveGrant = cmdLine.Contains("/grant", StringComparison.OrdinalIgnoreCase) &&
                                         (cmdLine.Contains("everyone", StringComparison.OrdinalIgnoreCase) ||
                                          cmdLine.Contains("*s-1-1-0", StringComparison.OrdinalIgnoreCase) ||
                                          cmdLine.Contains(":f", StringComparison.OrdinalIgnoreCase));
                if (isPermissiveGrant || cmdLine.Contains("/inheritance:r", StringComparison.OrdinalIgnoreCase))
                {
                    evasionDetail = "Ослабление/подмена прав доступа ACL (icacls/cacls)";
                    return true;
                }
            }

            if (MatchesBinary(id, "takeown.exe") && cmdLine.Contains("/f", StringComparison.OrdinalIgnoreCase))
            {
                evasionDetail = "Захват владения файлом/каталогом (takeown)";
                return true;
            }

            return false;
        }

        public static bool HasArtifactDeletionIndicators(BinaryIdentity id, string cmdLine, out string deleteDetail)
        {
            deleteDetail = "";
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;

            bool targetsStagingOrForensic =
                cmdLine.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains("%temp%", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains("$env:temp", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) ||
                cmdLine.Contains(@"\windows\prefetch\", StringComparison.OrdinalIgnoreCase);

            if (!targetsStagingOrForensic)
                return false;

            if (MatchesBinary(id, "cmd.exe") && DetectionCatalog.CmdDeleteCommandRegex.IsMatch(cmdLine))
            {
                deleteDetail = "Принудительное удаление артефактов через cmd.exe";
                return true;
            }

            if ((MatchesBinary(id, "powershell.exe") || MatchesBinary(id, "pwsh.exe")) &&
                cmdLine.Contains("remove-item", StringComparison.OrdinalIgnoreCase))
            {
                deleteDetail = "Удаление артефактов через PowerShell Remove-Item";
                return true;
            }

            return false;
        }

        public static bool HasDestructiveOrEvasionIndicators(BinaryIdentity id, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            string norm = NormalizeCommandLineForDetection(cmdLine);

            bool isVssAdmin = MatchesBinary(id, "vssadmin.exe") ||
                              norm.Contains("vssadmin", StringComparison.OrdinalIgnoreCase);
            if (isVssAdmin &&
                (norm.Contains("delete", StringComparison.OrdinalIgnoreCase) ||
                 norm.Contains("resize shadowstorage", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            bool isDiskshadow = MatchesBinary(id, "diskshadow.exe") ||
                                norm.Contains("diskshadow", StringComparison.OrdinalIgnoreCase);
            if (isDiskshadow &&
                (norm.Contains(" /s ", StringComparison.OrdinalIgnoreCase) ||
                 norm.Contains(" -s ", StringComparison.OrdinalIgnoreCase) ||
                 norm.Contains("delete shadows", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            bool isWevtutil = MatchesBinary(id, "wevtutil.exe") ||
                              norm.Contains("wevtutil", StringComparison.OrdinalIgnoreCase);
            if (isWevtutil && DetectionCatalog.WevtutilClearRegex.IsMatch(norm))
                return true;

            bool isBcdedit = MatchesBinary(id, "bcdedit.exe") ||
                             norm.Contains("bcdedit", StringComparison.OrdinalIgnoreCase);
            if (isBcdedit &&
                ((norm.Contains("recoveryenabled", StringComparison.OrdinalIgnoreCase) &&
                  norm.Contains("no", StringComparison.OrdinalIgnoreCase)) ||
                 (norm.Contains("bootstatuspolicy", StringComparison.OrdinalIgnoreCase) &&
                  norm.Contains("ignoreallfailures", StringComparison.OrdinalIgnoreCase)) ||
                 norm.Contains("/set", StringComparison.OrdinalIgnoreCase) ||
                 norm.Contains("/delete", StringComparison.OrdinalIgnoreCase) ||
                 norm.Contains("/deletevalue", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            bool isWbadmin = MatchesBinary(id, "wbadmin.exe") ||
                             norm.Contains("wbadmin", StringComparison.OrdinalIgnoreCase);
            if (isWbadmin && norm.Contains("delete", StringComparison.OrdinalIgnoreCase))
                return true;

            bool isWmic = MatchesBinary(id, "wmic.exe") ||
                          norm.Contains("wmic", StringComparison.OrdinalIgnoreCase);
            if (isWmic &&
                norm.Contains("shadowcopy", StringComparison.OrdinalIgnoreCase) &&
                norm.Contains("delete", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return norm.Contains("clear-eventlog", StringComparison.OrdinalIgnoreCase) ||
                   norm.Contains("remove-eventlog", StringComparison.OrdinalIgnoreCase) ||
                   (norm.Contains("win32_shadowcopy", StringComparison.OrdinalIgnoreCase) &&
                    norm.Contains("delete", StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsInjectionPrepBehavior(BinaryIdentity id, string resolvedParentImage, string parentTrustTier)
        {
            if (!DetectionCatalog.MatchesAny(id, DetectionCatalog.InjectionTargetNames))
                return false;

            return string.Equals(parentTrustTier, "Unsigned", StringComparison.Ordinal) ||
                   PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedParentImage);
        }

        public static bool CanSafelyKillParent(string parentImagePath, string parentTrustTier)
        {
            if (string.IsNullOrWhiteSpace(parentImagePath))
                return false;

            if (!string.Equals(parentTrustTier, "Unsigned", StringComparison.Ordinal))
                return false;

            if (PathAndNetworkClassifier.IsUnderWindowsOrProgramFiles(parentImagePath))
                return false;

            string parentFileName = Path.GetFileName(parentImagePath).ToLowerInvariant();
            if (DetectionCatalog.ProtectedSystemNames.Contains(parentFileName) ||
                DetectionCatalog.NonKillableParentNames.Contains(parentFileName))
            {
                return false;
            }

            return true;
        }

        /// <summary>
        /// Строгая проверка политики для записей baseline.json: разрешает только верифицированные Microsoft-записи
        /// из доверенных директорий, без потенциально опасных LOLBin и атакующих паттернов.
        /// </summary>
        public static bool IsBaselineEntryPolicyValid(
            string parentName,
            string childName,
            string commandLine,
            string reason,
            bool isNetworkEntry)
        {
            string expectedReason = isNetworkEntry
                ? "Verified Microsoft signed network binary"
                : "Verified Microsoft parent-child execution";

            if (!string.Equals(reason, expectedReason, StringComparison.Ordinal))
                return false;

            if (string.IsNullOrWhiteSpace(childName) || string.IsNullOrWhiteSpace(commandLine))
                return false;

            string lowerChild = childName.Trim().ToLowerInvariant();
            if (DetectionCatalog.IsAnyAbusableOrSecurityUtilityName(lowerChild) &&
                !(isNetworkEntry && DetectionCatalog.SysmonBinaryNames.Contains(lowerChild)))
            {
                return false;
            }

            if (isNetworkEntry)
            {
                string netPath = commandLine.Trim().Trim('"');
                return (PathAndNetworkClassifier.IsTrustedDirectory(netPath) ||
                        PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(netPath)) &&
                       !PathAndNetworkClassifier.IsSuspiciousStagingDirectory(netPath);
            }

            string exeToken = ExtractExecutableToken(commandLine);
            if (string.IsNullOrWhiteSpace(exeToken))
                return false;

            if (exeToken.StartsWith(@"\??\", StringComparison.Ordinal))
                exeToken = exeToken[4..];

            if (exeToken.Contains("<TEMP_PATH>", StringComparison.OrdinalIgnoreCase) ||
                PathAndNetworkClassifier.IsSuspiciousStagingDirectory(exeToken))
            {
                return false;
            }

            if (!Path.IsPathFullyQualified(exeToken))
                return false;

            bool inTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(exeToken) ||
                                     PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(exeToken);
            if (!inTrustedLocation)
                return false;

            var childId = new BinaryIdentity(lowerChild, "", "");
            if (HasDestructiveOrEvasionIndicators(childId, commandLine) ||
                HasSecurityTamperIndicators(childId, commandLine, out _) ||
                HasProxyScriptExecutionIndicators(childId, commandLine) ||
                HasCliPersistenceIndicators(childId, commandLine, out _, out _) ||
                HasObfuscationIndicators(commandLine))
            {
                return false;
            }

            return true;
        }

        private static string ExtractExecutableToken(string commandLine)
        {
            string trimmed = commandLine.Trim();
            if (trimmed.Length == 0)
                return "";

            if (trimmed[0] == '"')
            {
                int endQuote = trimmed.IndexOf('"', 1);
                return endQuote > 1 ? trimmed[1..endQuote] : "";
            }

            int spaceIdx = trimmed.IndexOf(' ');
            return spaceIdx > 0 ? trimmed[..spaceIdx] : trimmed;
        }

        private static bool MatchesBinary(BinaryIdentity id, string exeName, string? altInternalName = null)
        {
            if (string.Equals(id.DiskFileName, exeName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(id.OriginalFileName, exeName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(id.InternalName, exeName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string stem = Path.GetFileNameWithoutExtension(exeName);
            if (string.Equals(id.InternalName, stem, StringComparison.OrdinalIgnoreCase))
                return true;

            if (!string.IsNullOrEmpty(altInternalName) &&
                string.Equals(id.InternalName, altInternalName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return false;
        }
    }
}
