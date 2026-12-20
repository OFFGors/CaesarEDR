using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CaesarSensor.Detection;
using CaesarSensor.Diagnostics;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Runtime;
using CaesarSensor.Storage;
using CaesarSensor.Trust;
using Microsoft.Win32.SafeHandles;

namespace CaesarSensor.Response
{
    /// <summary>
    /// Управление XOR-карантином (ключ 0xCA) с защитой от репарс-пойнтов/симлинков, удалением через открытый дескриптор,
    /// квотированием размера и безопасным CLI-восстановлением (--restore).
    /// </summary>
    internal sealed class QuarantineService
    {
        private const byte XorKey = 0xCA;
        private static long MaxSingleFileSizeBytes => SensorConfig.Current.MaxQuarantineSingleFileBytes;
        private static long MaxTotalQuarantineBytes => SensorConfig.Current.MaxQuarantineTotalBytes;
        private static readonly JsonSerializerOptions DossierJsonOptions = new() { WriteIndented = true };

        private readonly string _quarantineDir;
        private readonly bool _enforceMode;
        private readonly ISensorOutput _output;
        private readonly object _quotaLock = new();

        public QuarantineService(string quarantineDir, bool enforceMode, ISensorOutput output)
        {
            _quarantineDir = quarantineDir;
            _enforceMode = enforceMode;
            _output = output;
        }

        public bool MoveToXorSafe(string sourcePath, string incidentId, string roleTag, string expectedSha256)
        {
            if (!_enforceMode || string.IsNullOrWhiteSpace(sourcePath))
                return false;

            string tempMetaPath = "";
            string tempBlobPath = "";
            try
            {
                string fullSourcePath = Path.GetFullPath(sourcePath);
                if (PathAndNetworkClassifier.IsSystemWindowsDirectory(fullSourcePath, _output.LogError))
                    return false;

                if (NativeProcessApi.HasReparsePointInPath(fullSourcePath, out string? reparseSegment))
                {
                    _output.WriteErrorLine($"[QUARANTINE-SECURITY] Отменено изъятие: обнаружен симлинк/reparse point ({reparseSegment ?? fullSourcePath}).");
                    return false;
                }

                bool hasDeleteAccess = true;
                if (!NativeProcessApi.OpenNonReparseFile(
                        fullSourcePath,
                        NativeProcessApi.GENERIC_READ | NativeProcessApi.DELETE,
                        out SafeFileHandle hSrc,
                        out NativeProcessApi.BY_HANDLE_FILE_INFORMATION srcInfo,
                        out string openError))
                {
                    hasDeleteAccess = false;
                    if (!NativeProcessApi.OpenNonReparseFile(
                            fullSourcePath,
                            NativeProcessApi.GENERIC_READ,
                            out hSrc,
                            out srcInfo,
                            out openError))
                    {
                        _output.WriteErrorLine($"[QUARANTINE-WARN] Пропуск изъятия ({fullSourcePath}): {openError}");
                        return false;
                    }
                }

                using (hSrc)
                {
                    if (srcInfo.nNumberOfLinks > 1)
                    {
                        _output.WriteErrorLine(
                            $"[QUARANTINE-WARN] Файл {fullSourcePath} имеет {srcInfo.nNumberOfLinks} жёстких ссылок (hardlinks) — удаление этой ссылки не удалит остальные копии!");
                    }

                    long fileSize = ((long)srcInfo.nFileSizeHigh << 32) | srcInfo.nFileSizeLow;
                    if (fileSize < 0 || fileSize > MaxSingleFileSizeBytes)
                    {
                        _output.WriteErrorLine(
                            $"[QUARANTINE-LIMIT] Файл {fullSourcePath} ({fileSize} байт) превышает лимит карантина ({MaxSingleFileSizeBytes} байт).");
                        return false;
                    }

                    ProtectedStorage.EnsureRestrictedDirectory(_quarantineDir);
                    EnforceQuarantineQuota(fileSize);

                    var fileInfo = new FileInfo(fullSourcePath);
                    string originalSddl = "";
                    try
                    {
                        originalSddl = fileInfo.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.All) ?? "";
                    }
                    catch (Exception aclEx)
                    {
                        _output.LogError($"MoveToXorSafe ACL ({fullSourcePath})", aclEx);
                    }

                    string blobName = $"{incidentId}_{roleTag}.quarantine";
                    string metaName = $"{blobName}.meta.json";
                    string destBlobPath = Path.Combine(_quarantineDir, blobName);
                    string destMetaPath = Path.Combine(_quarantineDir, metaName);
                    tempBlobPath = $"{destBlobPath}.{Guid.NewGuid():N}.tmp";
                    tempMetaPath = $"{destMetaPath}.{Guid.NewGuid():N}.tmp";

                    byte[] buffer = new byte[65536];
                    long totalCopied = 0;
                    string actualSha256;
                    using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                    using (var src = new FileStream(hSrc, FileAccess.Read, bufferSize: 65536, isAsync: false))
                    using (var dst = new FileStream(tempBlobPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        int read;
                        while ((read = src.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            totalCopied += read;
                            if (totalCopied > MaxSingleFileSizeBytes)
                            {
                                _output.WriteErrorLine($"[QUARANTINE-LIMIT] Превышен лимит размера при чтении {fullSourcePath}.");
                                return false;
                            }

                            hasher.AppendData(buffer, 0, read);
                            for (int i = 0; i < read; i++)
                                buffer[i] ^= XorKey;
                            dst.Write(buffer, 0, read);
                        }

                        actualSha256 = Convert.ToHexString(hasher.GetHashAndReset());
                    }

                    if (BaselineManager.IsValidSha256(expectedSha256) &&
                        !string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        _output.WriteErrorLine(
                            $"[QUARANTINE-TOCTOU] Несовпадение SHA-256 при изъятии {fullSourcePath}: ожидалось {expectedSha256}, прочитано {actualSha256}. Удаление отменено.");
                        return false;
                    }

                    var manifest = new QuarantineManifest
                    {
                        ManifestVersion = 1,
                        IncidentId = incidentId,
                        Role = roleTag,
                        OriginalPath = fullSourcePath,
                        OriginalFileName = fileInfo.Name,
                        OriginalSha256 = BaselineManager.IsValidSha256(expectedSha256) ? expectedSha256 : actualSha256,
                        OriginalSizeBytes = totalCopied,
                        CreationTimeUtc = srcInfo.ftCreationTime.ToDateTimeUtc().ToString("O"),
                        LastWriteTimeUtc = srcInfo.ftLastWriteTime.ToDateTimeUtc().ToString("O"),
                        Attributes = (int)srcInfo.dwFileAttributes,
                        OriginalSddl = originalSddl,
                        QuarantineBlobName = blobName,
                        XorKeyHex = $"0x{XorKey:X2}",
                        QuarantinedAtUtc = DateTime.UtcNow.ToString("O")
                    };

                    if (BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] hmacKey))
                    {
                        manifest.ManifestHmacSha256 = ComputeManifestHmac(hmacKey, manifest);
                    }

                    File.WriteAllText(tempMetaPath, JsonSerializer.Serialize(manifest, DossierJsonOptions), Encoding.UTF8);
                    ProtectedStorage.ApplyRestrictedFileAcl(tempMetaPath);
                    File.Move(tempMetaPath, destMetaPath, overwrite: true);
                    ProtectedStorage.ApplyRestrictedFileAcl(destMetaPath);
                    tempMetaPath = "";

                    ProtectedStorage.ApplyRestrictedFileAcl(tempBlobPath);
                    File.Move(tempBlobPath, destBlobPath, overwrite: true);
                    ProtectedStorage.ApplyRestrictedFileAcl(destBlobPath);
                    tempBlobPath = "";

                    bool deleted = hasDeleteAccess && NativeProcessApi.TryMarkHandleForDeletion(hSrc, out _);
                    if (!deleted &&
                        !NativeProcessApi.HasReparsePointInPath(fullSourcePath, out _))
                    {
                        File.Delete(fullSourcePath);
                    }

                    FileTrustCache.Invalidate(fullSourcePath);
                    _output.WriteLine($"  [КАРАНТИН] Файл изъят (XOR 0x{XorKey:X2}) в {blobName} (манифест: {metaName})");
                    return true;
                }
            }
            catch (Exception ex)
            {
                _output.LogError($"MoveToXorSafe ({sourcePath})", ex);
                return false;
            }
            finally
            {
                CleanupTempFileSafe(tempMetaPath, _output);
                CleanupTempFileSafe(tempBlobPath, _output);
            }
        }

        private void EnforceQuarantineQuota(long incomingBytes)
        {
            lock (_quotaLock)
            {
                try
                {
                    if (!Directory.Exists(_quarantineDir))
                        return;

                    var blobs = new DirectoryInfo(_quarantineDir)
                        .EnumerateFiles("*.quarantine", SearchOption.TopDirectoryOnly)
                        .OrderBy(f => f.CreationTimeUtc)
                        .ToList();

                    long totalQuarantineBytes = 0;
                    var entrySizes = new List<(FileInfo Blob, FileInfo? Meta, long CombinedBytes)>(blobs.Count);
                    foreach (FileInfo blob in blobs)
                    {
                        string metaPath = blob.FullName + ".meta.json";
                        FileInfo? meta = File.Exists(metaPath) ? new FileInfo(metaPath) : null;
                        long combined = blob.Length + (meta?.Length ?? 0);
                        totalQuarantineBytes += combined;
                        entrySizes.Add((blob, meta, combined));
                    }

                    if (totalQuarantineBytes + incomingBytes <= MaxTotalQuarantineBytes)
                        return;

                    int removedCount = 0;
                    foreach (var item in entrySizes)
                    {
                        if (totalQuarantineBytes + incomingBytes <= MaxTotalQuarantineBytes)
                            break;

                        try
                        {
                            item.Blob.Delete();
                            item.Meta?.Delete();
                            totalQuarantineBytes -= item.CombinedBytes;
                            removedCount++;
                        }
                        catch (Exception ex)
                        {
                            _output.LogError($"EnforceQuarantineQuota ({item.Blob.Name})", ex);
                        }
                    }

                    if (removedCount > 0)
                    {
                        _output.WriteLine($"  [КАРАНТИН-КВОТА] Ротация по лимиту {MaxTotalQuarantineBytes / (1024 * 1024)} МБ: удалено старых блобов: {removedCount}.");
                    }
                }
                catch (Exception ex)
                {
                    _output.LogError("EnforceQuarantineQuota", ex);
                }
            }
        }

        public static int RunRestoreCli(string quarantineDir, string incidentId, bool forceOverwrite)
        {
            if (!Regex.IsMatch(incidentId, @"^[A-Za-z0-9_-]{6,64}$"))
            {
                Console.Error.WriteLine($"[RESTORE-ERR] Недопустимый формат IncidentId: '{incidentId}'.");
                return 2;
            }

            if (!Directory.Exists(quarantineDir))
            {
                Console.Error.WriteLine($"[RESTORE-ERR] Каталог карантина не найден: {quarantineDir}");
                return 1;
            }

            string[] manifests = Directory.GetFiles(quarantineDir, $"{incidentId}_*.quarantine.meta.json")
                                          .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                                          .ToArray();

            if (manifests.Length == 0)
            {
                Console.Error.WriteLine($"[RESTORE-ERR] Манифесты карантина для инцидента '{incidentId}' не найдены в {quarantineDir}.");
                return 1;
            }

            Console.WriteLine($"[RESTORE] Найдено манифестов для {incidentId}: {manifests.Length}");
            bool allSucceeded = true;
            foreach (string metaPath in manifests)
            {
                if (!RestoreFromManifest(quarantineDir, metaPath, forceOverwrite))
                    allSucceeded = false;
            }

            return allSucceeded ? 0 : 1;
        }

        private static bool RestoreFromManifest(string quarantineDir, string metaPath, bool forceOverwrite)
        {
            string tempRestorePath = "";
            try
            {
                string rawMeta = File.ReadAllText(metaPath, Encoding.UTF8);
                QuarantineManifest? manifest = JsonSerializer.Deserialize<QuarantineManifest>(rawMeta);
                if (manifest == null ||
                    string.IsNullOrWhiteSpace(manifest.OriginalPath) ||
                    string.IsNullOrWhiteSpace(manifest.QuarantineBlobName))
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] Некорректный манифест: {Path.GetFileName(metaPath)}");
                    return false;
                }

                if (!Path.IsPathFullyQualified(manifest.OriginalPath))
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] Неполный OriginalPath в манифесте: {manifest.OriginalPath}");
                    return false;
                }

                if (!string.Equals(Path.GetFileName(manifest.QuarantineBlobName), manifest.QuarantineBlobName, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] Небезопасное имя блоба: {manifest.QuarantineBlobName}");
                    return false;
                }

                if (string.IsNullOrWhiteSpace(manifest.ManifestHmacSha256))
                {
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Отсутствует HMAC-подпись манифеста {Path.GetFileName(metaPath)} — восстановление заблокировано.");
                    return false;
                }

                if (!BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] verifyKey))
                {
                    Console.Error.WriteLine("[RESTORE-SECURITY] Недоступен DPAPI-ключ для проверки подписи манифеста.");
                    return false;
                }

                string expectedManifestHmac = ComputeManifestHmac(verifyKey, manifest);
                if (!ProtectedStorage.FixedTimeHexEquals(expectedManifestHmac, manifest.ManifestHmacSha256))
                {
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Несовпадение HMAC-SHA256 манифеста {Path.GetFileName(metaPath)} — вероятна подмена!");
                    return false;
                }

                if (!BaselineManager.IsValidSha256(manifest.OriginalSha256))
                {
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Невалидный OriginalSha256 в манифесте {Path.GetFileName(metaPath)} — восстановление запрещено.");
                    return false;
                }

                string originalPath = Path.GetFullPath(manifest.OriginalPath);
                if (PathAndNetworkClassifier.IsSystemWindowsDirectory(originalPath))
                {
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Запрещено восстановление в системный каталог Windows: {originalPath}");
                    return false;
                }

                if (NativeProcessApi.HasReparsePointInPath(originalPath, out string? reparseSegment))
                {
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Обнаружен симлинк/reparse point на целевом пути: {reparseSegment ?? originalPath}");
                    return false;
                }

                string blobPath = Path.Combine(quarantineDir, manifest.QuarantineBlobName);
                if (!File.Exists(blobPath))
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] XOR-блоб не найден: {blobPath}");
                    return false;
                }

                long blobLen = new FileInfo(blobPath).Length;
                if (blobLen > MaxSingleFileSizeBytes)
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] Размер блоба ({blobLen} байт) превышает лимит {MaxSingleFileSizeBytes} байт.");
                    return false;
                }

                if (File.Exists(originalPath) && !forceOverwrite)
                {
                    Console.Error.WriteLine($"[RESTORE-ERR] Целевой файл уже существует: {originalPath}. Добавьте --force для перезаписи.");
                    return false;
                }

                string? parentDir = Path.GetDirectoryName(originalPath);
                if (!string.IsNullOrWhiteSpace(parentDir))
                    Directory.CreateDirectory(parentDir);

                byte xorKey = ParseXorKey(manifest.XorKeyHex);
                tempRestorePath = $"{originalPath}.{Guid.NewGuid():N}.restore.tmp";

                string restoredSha256;
                byte[] buffer = new byte[65536];
                long totalWritten = 0;
                using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    using (var src = new FileStream(blobPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var dst = new FileStream(tempRestorePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        if (NativeProcessApi.TryGetFinalPathName(dst.SafeFileHandle, out string finalTmp) &&
                            !string.Equals(finalTmp, Path.GetFullPath(tempRestorePath), StringComparison.OrdinalIgnoreCase))
                        {
                            throw new UnauthorizedAccessException(
                                $"Обнаружен junction/TOCTOU при создании временного файла восстановления: '{finalTmp}'.");
                        }

                        int read;
                        while ((read = src.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            totalWritten += read;
                            if (totalWritten > MaxSingleFileSizeBytes)
                                throw new InvalidDataException("Размер восстанавливаемого файла превысил допустимый лимит.");

                            for (int i = 0; i < read; i++)
                                buffer[i] ^= xorKey;
                            hasher.AppendData(buffer, 0, read);
                            dst.Write(buffer, 0, read);
                        }
                    }

                    restoredSha256 = Convert.ToHexString(hasher.GetHashAndReset());
                }

                if (!string.Equals(restoredSha256, manifest.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                {
                    CleanupTempFileSafe(tempRestorePath, NullSensorOutput.Instance);
                    tempRestorePath = "";
                    Console.Error.WriteLine(
                        $"[RESTORE-ERR] Нарушена целостность SHA-256! Ожидалось: {manifest.OriginalSha256}, получено: {restoredSha256}");
                    return false;
                }

                if (NativeProcessApi.HasReparsePointInPath(originalPath, out string? preMoveReparse))
                {
                    CleanupTempFileSafe(tempRestorePath, NullSensorOutput.Instance);
                    tempRestorePath = "";
                    Console.Error.WriteLine($"[RESTORE-SECURITY] Обнаружен reparse point перед переносом: {preMoveReparse ?? originalPath}");
                    return false;
                }

                File.Move(tempRestorePath, originalPath, overwrite: forceOverwrite);
                tempRestorePath = "";

                RestoreFileMetadataSafe(originalPath, manifest);
                string aclStatus = RestoreFileSddlSafe(originalPath, manifest.OriginalSddl);

                bool unrevokedRestored = BaselineManager.UnrevokeSha256(restoredSha256);
                bool unrevokedOriginal = BaselineManager.IsValidSha256(manifest.OriginalSha256) &&
                                         !string.Equals(manifest.OriginalSha256, restoredSha256, StringComparison.OrdinalIgnoreCase) &&
                                         BaselineManager.UnrevokeSha256(manifest.OriginalSha256);

                FileTrustCache.Invalidate(originalPath);

                Console.WriteLine($"[RESTORE-OK] Роль: {manifest.Role} -> восстановлено: {originalPath}");
                Console.WriteLine($"             SHA-256: {restoredSha256} | ACL: {aclStatus} | revoked.json: {(unrevokedRestored || unrevokedOriginal ? "очищен" : "не требовалось")}");
                return true;
            }
            catch (Exception ex)
            {
                CleanupTempFileSafe(tempRestorePath, NullSensorOutput.Instance);
                Console.Error.WriteLine($"[RESTORE-ERR] Ошибка восстановления из {Path.GetFileName(metaPath)}: {ex.Message}");
                return false;
            }
        }

        private static string ComputeManifestHmac(byte[] masterKey, QuarantineManifest manifest)
        {
            string canonical = string.Join("|",
                manifest.ManifestVersion,
                manifest.IncidentId,
                manifest.Role,
                manifest.OriginalPath,
                manifest.OriginalFileName,
                manifest.OriginalSha256.ToUpperInvariant(),
                manifest.OriginalSizeBytes,
                manifest.CreationTimeUtc,
                manifest.LastWriteTimeUtc,
                manifest.Attributes,
                manifest.OriginalSddl,
                manifest.QuarantineBlobName,
                manifest.XorKeyHex,
                manifest.QuarantinedAtUtc);
            return ProtectedStorage.ComputeDomainHmacHex(
                masterKey,
                ProtectedStorage.DomainQuarantineManifestV1,
                Encoding.UTF8.GetBytes(canonical));
        }

        private static byte ParseXorKey(string? hex)
        {
            if (string.IsNullOrWhiteSpace(hex))
                return XorKey;

            string trimmed = hex.Trim();
            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[2..];

            return byte.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte parsed)
                ? parsed
                : XorKey;
        }

        private static void RestoreFileMetadataSafe(string targetPath, QuarantineManifest manifest)
        {
            try
            {
                if (DateTime.TryParse(manifest.CreationTimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime createdUtc))
                    File.SetCreationTimeUtc(targetPath, createdUtc);
                if (DateTime.TryParse(manifest.LastWriteTimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime modifiedUtc))
                    File.SetLastWriteTimeUtc(targetPath, modifiedUtc);

                if (manifest.Attributes != 0)
                {
                    FileAttributes attrs = (FileAttributes)manifest.Attributes & ~FileAttributes.ReadOnly;
                    if (attrs != 0)
                        File.SetAttributes(targetPath, attrs);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[RESTORE-WARN] Метаданные ({targetPath}): {ex.Message}");
            }
        }

        private static string RestoreFileSddlSafe(string targetPath, string? originalSddl)
        {
            if (string.IsNullOrWhiteSpace(originalSddl))
                return "отсутствовал в манифесте";

            var fileInfo = new FileInfo(targetPath);
            try
            {
                var fullSecurity = new FileSecurity();
                fullSecurity.SetSecurityDescriptorSddlForm(originalSddl, AccessControlSections.All);
                fileInfo.SetAccessControl(fullSecurity);
                return "полный SDDL восстановлен";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is PrivilegeNotHeldException)
            {
                try
                {
                    var daclSecurity = new FileSecurity();
                    daclSecurity.SetSecurityDescriptorSddlForm(originalSddl, AccessControlSections.Access);
                    fileInfo.SetAccessControl(daclSecurity);
                    return "DACL восстановлен (для Owner/SACL запустите от имени администратора)";
                }
                catch (Exception daclEx)
                {
                    Console.Error.WriteLine($"[RESTORE-WARN] Не удалось восстановить ACL ({targetPath}): {daclEx.Message}");
                    return $"ошибка ({daclEx.Message})";
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[RESTORE-WARN] Не удалось восстановить SDDL ({targetPath}): {ex.Message}");
                return $"ошибка ({ex.Message})";
            }
        }

        private static void CleanupTempFileSafe(string tempPath, ISensorOutput output)
        {
            if (string.IsNullOrWhiteSpace(tempPath)) return;
            try
            {
                if (File.Exists(tempPath))
                    File.Delete(tempPath);
            }
            catch (Exception ex)
            {
                output.LogError($"CleanupTempFileSafe ({tempPath})", ex);
            }
        }
    }
}
