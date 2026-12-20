using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using CaesarSensor.Native;
using CaesarSensor.Storage;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    internal enum PathTrustKind
    {
        TrustedSystemOrProgramDir = 0,
        AdminProtectedAppData = 1,
        UserSpaceNonStaging = 2,
        UserWritableStaging = 3
    }

    /// <summary>
    /// Чистые классификаторы путей, сетевых адресов, масок доступа и телеметрии.
    /// </summary>
    internal static class PathAndNetworkClassifier
    {
        public static bool IsCoreWindowsSystemDirectory(string path, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                bool matchesCore = MatchesCoreWindowsPrefix(fullPath);
                if (!matchesCore)
                    return false;

                if (!NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return true;

                // Легитимный внутренний junction/symlink (например WinSxS / системный псевдоним) допустим
                // только если его финальный физический путь остаётся внутри защищённого ядра Windows.
                return NativeProcessApi.TryResolveFinalPath(fullPath, out string finalPath, out _) &&
                       !NativeProcessApi.HasReparsePointInPath(finalPath, out _) &&
                       MatchesCoreWindowsPrefix(finalPath);
            }
            catch (Exception ex)
            {
                onError?.Invoke($"IsCoreWindowsSystemDirectory ({path})", ex);
                return false;
            }
        }

        private static bool MatchesCoreWindowsPrefix(string fullPath)
        {
            foreach (string untrusted in DetectionCatalog.UntrustedWindowsSubdirs)
            {
                if (!string.IsNullOrEmpty(untrusted) && fullPath.StartsWith(untrusted, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            return (!string.IsNullOrEmpty(DetectionCatalog.System32Dir) && fullPath.StartsWith(DetectionCatalog.System32Dir, StringComparison.OrdinalIgnoreCase)) ||
                   (!string.IsNullOrEmpty(DetectionCatalog.SysWow64Dir) && fullPath.StartsWith(DetectionCatalog.SysWow64Dir, StringComparison.OrdinalIgnoreCase)) ||
                   fullPath.Equals(Path.Combine(DetectionCatalog.SysDir, "explorer.exe"), StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsSystemWindowsDirectory(string path, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(path) || string.IsNullOrEmpty(DetectionCatalog.SysDir)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (!MatchesSystemWindowsPrefix(fullPath))
                    return false;

                if (!NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return true;

                return NativeProcessApi.TryResolveFinalPath(fullPath, out string finalPath, out _) &&
                       !NativeProcessApi.HasReparsePointInPath(finalPath, out _) &&
                       MatchesSystemWindowsPrefix(finalPath);
            }
            catch (Exception ex)
            {
                onError?.Invoke($"IsSystemWindowsDirectory ({path})", ex);
                return false;
            }
        }

        private static bool MatchesSystemWindowsPrefix(string fullPath)
        {
            foreach (string untrusted in DetectionCatalog.UntrustedWindowsSubdirs)
            {
                if (!string.IsNullOrEmpty(untrusted) && fullPath.StartsWith(untrusted, StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return fullPath.StartsWith(DetectionCatalog.SysDir, StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsProgramDirectory(string path, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (!MatchesProgramPrefix(fullPath))
                    return false;

                if (!NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return true;

                // Легитимный версионный NTFS junction внутри Program Files (gsudo\Current -> 2.6.1, Scoop/Winget/OpenJDK)
                // допускается только если финальный путь также лежит внутри Program Files без выхода наружу.
                return NativeProcessApi.TryResolveFinalPath(fullPath, out string finalPath, out _) &&
                       !NativeProcessApi.HasReparsePointInPath(finalPath, out _) &&
                       MatchesProgramPrefix(finalPath);
            }
            catch (Exception ex)
            {
                onError?.Invoke($"IsProgramDirectory ({path})", ex);
                return false;
            }
        }

        private static bool MatchesProgramPrefix(string fullPath)
        {
            return (!string.IsNullOrEmpty(DetectionCatalog.ProgFiles) && fullPath.StartsWith(DetectionCatalog.ProgFiles, StringComparison.OrdinalIgnoreCase)) ||
                   (!string.IsNullOrEmpty(DetectionCatalog.ProgFilesX86) && fullPath.StartsWith(DetectionCatalog.ProgFilesX86, StringComparison.OrdinalIgnoreCase));
        }

        public static bool CanonicalPathsEqual(string? pathA, string? pathB)
        {
            if (string.IsNullOrWhiteSpace(pathA) || string.IsNullOrWhiteSpace(pathB))
                return false;

            string normA, normB;
            try
            {
                normA = Path.GetFullPath(pathA.Trim());
                normB = Path.GetFullPath(pathB.Trim());
            }
            catch
            {
                return string.Equals(pathA.Trim(), pathB.Trim(), StringComparison.OrdinalIgnoreCase);
            }

            if (string.Equals(normA, normB, StringComparison.OrdinalIgnoreCase))
                return true;

            string finalA = NativeProcessApi.TryResolveFinalPath(normA, out string resolvedA, out _) ? resolvedA : normA;
            string finalB = NativeProcessApi.TryResolveFinalPath(normB, out string resolvedB, out _) ? resolvedB : normB;
            return string.Equals(finalA, finalB, StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsTrustedDirectory(string path, Action<string, Exception>? onError = null)
        {
            return IsSystemWindowsDirectory(path, onError) || IsProgramDirectory(path, onError);
        }

        public static bool IsVerifiedWindowsSecurityDirectory(string path, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                bool matchesSecurityDir = DetectionCatalog.VerifiedWindowsSecurityDirs.Any(
                    dir => !string.IsNullOrEmpty(dir) && fullPath.StartsWith(dir, StringComparison.OrdinalIgnoreCase));

                if (!matchesSecurityDir)
                    return false;

                return !NativeProcessApi.HasReparsePointInPath(fullPath, out _);
            }
            catch (Exception ex)
            {
                onError?.Invoke($"IsVerifiedWindowsSecurityDirectory ({path})", ex);
                return false;
            }
        }

        public static bool IsOwnSensorImagePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (!string.IsNullOrEmpty(DetectionCatalog.OwnSensorExePath) &&
                    string.Equals(fullPath, DetectionCatalog.OwnSensorExePath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                return !string.IsNullOrEmpty(DetectionCatalog.OwnSensorBinPrefix) &&
                       fullPath.StartsWith(DetectionCatalog.OwnSensorBinPrefix, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(Path.GetFileName(fullPath), "caesarsensor.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsProtectedSensorArtifact(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (IsOwnSensorImagePath(fullPath))
                    return true;

                foreach (string protectedPath in DetectionCatalog.ProtectedSensorPaths)
                {
                    if (string.Equals(fullPath, protectedPath, StringComparison.OrdinalIgnoreCase) ||
                        fullPath.StartsWith(protectedPath + "\\", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        public static bool IsLegitimateSysmonPath(string path, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string name = Path.GetFileName(path).ToLowerInvariant();
            return DetectionCatalog.SysmonBinaryNames.Contains(name) &&
                   IsSystemWindowsDirectory(path, onError);
        }

        public static bool IsUnderWindowsOrProgramFiles(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                return (!string.IsNullOrEmpty(DetectionCatalog.SysDir) && fullPath.StartsWith(DetectionCatalog.SysDir, StringComparison.OrdinalIgnoreCase)) ||
                       (!string.IsNullOrEmpty(DetectionCatalog.ProgFiles) && fullPath.StartsWith(DetectionCatalog.ProgFiles, StringComparison.OrdinalIgnoreCase)) ||
                       (!string.IsNullOrEmpty(DetectionCatalog.ProgFilesX86) && fullPath.StartsWith(DetectionCatalog.ProgFilesX86, StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                return false;
            }
        }

        public static bool IsOwnWatchdogImagePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return false;

                string baseBinDir = Path.GetFullPath(Path.Combine(Runtime.SensorConfig.Current.BaseDir, "bin"));
                return fullPath.StartsWith(baseBinDir + "\\", StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(Path.GetFileName(fullPath), "caesarwatchdog.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsOwnEdrSuiteBinary(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                if (NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return false;

                string baseBinDir = Path.GetFullPath(Path.Combine(Runtime.SensorConfig.Current.BaseDir, "bin"));
                if (!fullPath.StartsWith(baseBinDir + "\\", StringComparison.OrdinalIgnoreCase))
                    return false;

                string fileName = Path.GetFileName(fullPath);
                return string.Equals(fileName, "caesarsensor.exe", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(fileName, "caesarwatchdog.exe", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(fileName, "caesartui.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static readonly TimeSpan AdminProgramDataMinAge = TimeSpan.FromMinutes(10);

        /// <summary>
        /// 3-уровневая классификация пути с учётом NTFS Owner + File DACL для C:\ProgramData\*:
        /// отличает защищённое установленное админом/MSI ПО (Users:RX) от user-writable staging-дропов.
        /// </summary>
        public static PathTrustKind ClassifyPathTrust(
            string path,
            FileTrustInfo trust,
            bool wasRecentlyDropped = false,
            DateTime? utcNow = null)
        {
            if (string.IsNullOrWhiteSpace(path))
                return PathTrustKind.UserWritableStaging;

            if (IsTrustedDirectory(path) || IsVerifiedWindowsSecurityDirectory(path))
                return PathTrustKind.TrustedSystemOrProgramDir;

            try
            {
                string fullPath = Path.GetFullPath(path);
                string edrBaseDir = Path.GetFullPath(Runtime.SensorConfig.Current.BaseDir).TrimEnd('\\') + "\\";
                if (fullPath.StartsWith(edrBaseDir, StringComparison.OrdinalIgnoreCase) &&
                    !NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                {
                    return PathTrustKind.TrustedSystemOrProgramDir;
                }

                if (IsRealUserInstalledProgramsDir(fullPath) ||
                    IsSystemProgramDataExemptDir(fullPath))
                {
                    return PathTrustKind.UserSpaceNonStaging;
                }

                if (fullPath.Contains("\\ProgramData\\", StringComparison.OrdinalIgnoreCase))
                {
                    bool hasInternetMotw = trust.StaticFeatures.HasMotW && trust.StaticFeatures.MotWZoneId >= 3;
                    DateTime nowUtc = utcNow ?? DateTime.UtcNow;
                    bool isFreshlyCreated = trust.FileCreationTimeUtc != default &&
                                            (nowUtc - trust.FileCreationTimeUtc) < AdminProgramDataMinAge;

                    if (trust.IsFileAdminProtected &&
                        !trust.FileMissingOnDisk &&
                        !hasInternetMotw &&
                        !wasRecentlyDropped &&
                        !isFreshlyCreated)
                    {
                        return PathTrustKind.AdminProtectedAppData;
                    }

                    return PathTrustKind.UserWritableStaging;
                }

                return IsSuspiciousStagingDirectory(fullPath)
                    ? PathTrustKind.UserWritableStaging
                    : PathTrustKind.UserSpaceNonStaging;
            }
            catch
            {
                return PathTrustKind.UserWritableStaging;
            }
        }

        public static bool IsSuspiciousStagingDirectory(string path, FileTrustInfo trust, bool wasRecentlyDropped = false, DateTime? utcNow = null) =>
            ClassifyPathTrust(path, trust, wasRecentlyDropped, utcNow) == PathTrustKind.UserWritableStaging;

        public static bool AreInSameProgramDataPackageRoot(string pathA, string pathB)
        {
            if (string.IsNullOrWhiteSpace(pathA) || string.IsNullOrWhiteSpace(pathB))
                return false;

            try
            {
                string fullA = Path.GetFullPath(pathA);
                string fullB = Path.GetFullPath(pathB);
                const string marker = @"\ProgramData\";
                int idxA = fullA.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
                int idxB = fullB.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
                if (idxA < 0 || idxB < 0)
                    return false;

                string relA = fullA[(idxA + marker.Length)..];
                string relB = fullB[(idxB + marker.Length)..];
                string[] segA = relA.Split('\\', StringSplitOptions.RemoveEmptyEntries);
                string[] segB = relB.Split('\\', StringSplitOptions.RemoveEmptyEntries);
                // Требуем совпадения минимум первого каталога вендора (C:\ProgramData\<Vendor>\...) и отсутствия reparse escape.
                if (segA.Length < 2 || segB.Length < 2)
                    return false;

                if (!string.Equals(segA[0], segB[0], StringComparison.OrdinalIgnoreCase))
                    return false;

                // Если у обоих есть подпапка продукта, проверяем её совпадение (если оба лежат глубже одного уровня).
                if (segA.Length >= 3 && segB.Length >= 3 &&
                    !string.Equals(segA[1], segB[1], StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                return !NativeProcessApi.HasReparsePointInPath(fullA, out _) &&
                       !NativeProcessApi.HasReparsePointInPath(fullB, out _);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsSuspiciousStagingDirectory(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                string edrBaseDir = Path.GetFullPath(Runtime.SensorConfig.Current.BaseDir).TrimEnd('\\') + "\\";
                if (fullPath.StartsWith(edrBaseDir, StringComparison.OrdinalIgnoreCase) &&
                    !NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                {
                    return false;
                }

                if (IsRealUserInstalledProgramsDir(fullPath) ||
                    IsSystemProgramDataExemptDir(fullPath))
                {
                    return false;
                }

                // Не считаем подпапки \temp\ внутри Program Files (например, Steam\steamapps\temp\) пользовательским staging.
                bool isProgramDir = IsProgramDirectory(fullPath);
                bool isUserOrWinTemp = !isProgramDir && fullPath.Contains("\\Temp\\", StringComparison.OrdinalIgnoreCase);

                return fullPath.Contains("\\AppData\\", StringComparison.OrdinalIgnoreCase) ||
                       isUserOrWinTemp ||
                       fullPath.Contains("\\Downloads\\", StringComparison.OrdinalIgnoreCase) ||
                       fullPath.Contains("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase) ||
                       fullPath.Contains("\\ProgramData\\", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsRealUserInstalledProgramsDir(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
                return false;

            const string usersRoot = @":\Users\";
            int usersIdx = fullPath.IndexOf(usersRoot, StringComparison.OrdinalIgnoreCase);
            if (usersIdx != 1)
                return false;

            int afterUsers = usersIdx + usersRoot.Length;
            int userEnd = fullPath.IndexOf('\\', afterUsers);
            if (userEnd <= afterUsers)
                return false;

            string userName = fullPath[afterUsers..userEnd];
            if (string.Equals(userName, "Public", StringComparison.OrdinalIgnoreCase))
                return false;

            string remainder = fullPath[userEnd..];
            return remainder.StartsWith(@"\AppData\Local\Programs\", StringComparison.OrdinalIgnoreCase) &&
                   !NativeProcessApi.HasReparsePointInPath(fullPath, out _);
        }

        private static bool IsSystemProgramDataExemptDir(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
                return false;

            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData))
                programData = @"C:\ProgramData";

            string msDir = Path.Combine(programData, "Microsoft") + "\\";
            string pkgDir = Path.Combine(programData, "Package Cache") + "\\";
            return (fullPath.StartsWith(msDir, StringComparison.OrdinalIgnoreCase) ||
                    fullPath.StartsWith(pkgDir, StringComparison.OrdinalIgnoreCase)) &&
                   !NativeProcessApi.HasReparsePointInPath(fullPath, out _);
        }

        public static bool IsUserDownloadsDirectory(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                return fullPath.Contains("\\Downloads\\", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Единая политика исключения шумных служебных/кэшевых путей для файловых артефактов (FileCreate / FileDelete).
        /// </summary>
        public static bool IsExcludedBenignArtifactPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            return path.Contains(@"\AppData\Local\Google\Chrome\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\AppData\Local\Mozilla\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\AppData\Local\NuGet\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\AppData\Local\Temp\msedge_chrome_Unpacker_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\AppData\Local\Temp\scoped_dir", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\__PSScriptPolicyTest_", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\CaesarSensor\bin\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\CaesarSensor\obj\", StringComparison.OrdinalIgnoreCase);
        }

        public static bool TryNormalizeImagePath(
            string rawImage,
            out string normalizedPath,
            out bool fileMissingOnDisk,
            Action<string, Exception>? onError = null)
        {
            normalizedPath = "";
            fileMissingOnDisk = false;
            if (string.IsNullOrWhiteSpace(rawImage)) return false;

            string trimmed = rawImage.Trim().Trim('"');
            if (trimmed == "-" ||
                (trimmed.StartsWith('<') && trimmed.EndsWith('>')) ||
                trimmed.Equals("System", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Equals("Registry", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Equals("Idle", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            try
            {
                if (!Path.IsPathFullyQualified(trimmed)) return false;
                normalizedPath = Path.GetFullPath(trimmed);
                fileMissingOnDisk = !File.Exists(normalizedPath);
                return true;
            }
            catch (Exception ex)
            {
                onError?.Invoke($"TryNormalizeImagePath ({rawImage})", ex);
                return false;
            }
        }

        public static bool IsLoopbackOrMappedLoopback(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();

            return IPAddress.IsLoopback(ip);
        }

        public static bool IsPrivateOrLocalIp(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();

            if (IPAddress.IsLoopback(ip))
                return true;

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal;

            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4)
                return false;

            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            return false;
        }

        /// <summary>
        /// RFC 2544 benchmark-диапазон 198.18.0.0/15, широко используемый TUN-VPN клиентами для Fake-IP маршрутизации.
        /// </summary>
        public static bool IsBenchmarkOrTunFakeIp(string ipText)
        {
            if (!IPAddress.TryParse(ipText, out var ip))
                return false;
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            if (ip.AddressFamily != AddressFamily.InterNetwork)
                return false;

            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19);
        }

        public static bool IsOllamaApiEndpoint(string destIp, string destPort)
        {
            if (!string.Equals(destPort?.Trim(), "11434", StringComparison.Ordinal))
                return false;

            if (!IPAddress.TryParse(destIp, out var ip))
                return false;

            return IsLoopbackOrMappedLoopback(ip);
        }

        public static bool IsNonRoutableNoiseIp(string ipText)
        {
            if (!IPAddress.TryParse(ipText, out var ip)) return false;
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();

            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast))
                return true;

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                return ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal;

            byte[] bytes = ip.GetAddressBytes();
            if (bytes.Length == 4)
            {
                if (bytes[0] == 169 && bytes[1] == 254) return true;
                if ((bytes[0] & 0xF0) == 224) return true;
            }

            return false;
        }

        public static string ExtractSha256FromSysmonHashes(string hashesField)
        {
            if (string.IsNullOrWhiteSpace(hashesField)) return "";
            foreach (string part in hashesField.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = part.Trim();
                if (trimmed.StartsWith("SHA256=", StringComparison.OrdinalIgnoreCase))
                {
                    string sha = trimmed[7..].Trim();
                    if (BaselineManager.IsValidSha256(sha))
                        return sha;
                }
            }
            return "";
        }

        public static string SanitizeTelemetry(string input, int maxChars = 450)
        {
            if (string.IsNullOrEmpty(input)) return "";

            int limit = Math.Max(32, maxChars);
            var sb = new System.Text.StringBuilder(Math.Min(input.Length, limit + 16));
            bool lastWasSpace = true; // Обрезаем ведущие пробелы сразу.
            bool truncated = false;

            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                var cat = CharUnicodeInfo.GetUnicodeCategory(c);
                bool isSpaceLike = char.IsWhiteSpace(c) ||
                                   cat == UnicodeCategory.Control ||
                                   cat == UnicodeCategory.Format ||
                                   cat == UnicodeCategory.Surrogate;

                if (isSpaceLike)
                {
                    if (!lastWasSpace && sb.Length < limit)
                    {
                        sb.Append(' ');
                        lastWasSpace = true;
                    }
                    continue;
                }

                int needed = (c == '<' || c == '>') ? 4 : 1;
                if (sb.Length + needed > limit)
                {
                    truncated = true;
                    break;
                }

                if (c == '<')
                    sb.Append("[LT]");
                else if (c == '>')
                    sb.Append("[GT]");
                else
                    sb.Append(c);

                lastWasSpace = false;
            }

            string cleaned = sb.ToString().TrimEnd();
            if (truncated)
                cleaned += "...[TRUNCATED]";

            return cleaned;
        }

        public static bool TryParseAccessMask(string accessText, out uint mask)
        {
            mask = 0;
            if (string.IsNullOrWhiteSpace(accessText)) return false;

            string trimmed = accessText.Trim();
            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return uint.TryParse(trimmed[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask);
            }

            bool hasHexLetters = trimmed.Any(c => (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
            return hasHexLetters
                ? uint.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask)
                : uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out mask);
        }

        public static bool IsTimestampConsistentWithSysmon(string sysmonUtcTime, DateTime liveStartUtc, double maxSkewSeconds)
        {
            if (!DateTime.TryParse(
                    sysmonUtcTime,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out DateTime sysmonUtc))
            {
                return false;
            }

            return Math.Abs((liveStartUtc - sysmonUtc).TotalSeconds) <= maxSkewSeconds;
        }
    }
}
