using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using CaesarSensor.Storage;
using Microsoft.Win32.SafeHandles;

namespace CaesarSensor.Trust
{
    public readonly record struct FileTrustInfo(
        string Sha256,
        SignatureInfo Signature,
        bool FileMissingOnDisk,
        string OriginalFileName = "",
        string InternalName = "",
        BinaryStaticFeatures StaticFeatures = default,
        bool IsFileAdminProtected = false,
        DateTime FileCreationTimeUtc = default)
    {
        public string TrustTier => Signature.TrustTier;
        public bool IsSigned => Signature.IsSigned;

        public static readonly FileTrustInfo Missing = new("MISSING_ON_DISK", SignatureInfo.Unsigned, FileMissingOnDisk: true);
    }

    public readonly record struct FileTrustCacheStats(
        int EntryCount,
        long Hits,
        long Misses,
        long Evictions);

    /// <summary>
    /// Потокобезопасный ограниченный кэш SHA-256, криптографических подписей и PE-метаданных (OriginalFileName/InternalName)
    /// с валидацией NTFS/Win32 файлового штампа (VolumeSerial + FileIndex + размер + временные метки) для защиты от TOCTOU.
    /// </summary>
    public static class FileTrustCache
    {
        private const int MaxEntries = 8192;
        private const int EvictTargetEntries = 6144;
        private const int StripeCount = 64;
        private static readonly long EntryTtlTicks = TimeSpan.FromMinutes(15).Ticks;

        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint FSCTL_READ_FILE_USN_DATA = 0x000900EB;

        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;

        private readonly record struct FileIdentityStamp(
            uint VolumeSerialNumber,
            uint FileIndexHigh,
            uint FileIndexLow,
            uint FileSizeHigh,
            uint FileSizeLow,
            long CreationTimeUtcTicks,
            long LastWriteTimeUtcTicks,
            bool HasUsn,
            long Usn);

        private sealed class CacheEntry
        {
            public FileIdentityStamp Stamp { get; }
            public FileTrustInfo Info { get; }
            public long CreatedUtcTicks { get; }
            public long LastAccessUtcTicks;

            public CacheEntry(FileIdentityStamp stamp, FileTrustInfo info, long nowTicks)
            {
                Stamp = stamp;
                Info = info;
                CreatedUtcTicks = nowTicks;
                LastAccessUtcTicks = nowTicks;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WIN32_FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
            public long ToInt64() => ((long)dwHighDateTime << 32) | dwLowDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint dwFileAttributes;
            public WIN32_FILETIME ftCreationTime;
            public WIN32_FILETIME ftLastAccessTime;
            public WIN32_FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            [Out] byte[] lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        private static readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
        private static readonly object[] _stripeLocks = CreateStripeLocks();
        private static int _evicting;
        private static long _hits;
        private static long _misses;
        private static long _evictions;

        private static object[] CreateStripeLocks()
        {
            var locks = new object[StripeCount];
            for (int i = 0; i < StripeCount; i++)
                locks[i] = new object();
            return locks;
        }

        public static FileTrustCacheStats GetStats()
        {
            return new FileTrustCacheStats(
                _entries.Count,
                Interlocked.Read(ref _hits),
                Interlocked.Read(ref _misses),
                Interlocked.Read(ref _evictions));
        }

        public static void Invalidate(string? filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return;

            string key = NormalizeCacheKey(filePath);
            if (!string.IsNullOrEmpty(key))
                _entries.TryRemove(key, out _);
        }

        public static string NormalizePeFileName(string? rawName)
        {
            if (string.IsNullOrWhiteSpace(rawName))
                return "";

            string cleaned = rawName.Trim().Trim('"', '\'', '\0');
            if (string.IsNullOrWhiteSpace(cleaned))
                return "";

            string fileName;
            try
            {
                fileName = Path.GetFileName(cleaned);
            }
            catch
            {
                return "";
            }

            if (string.IsNullOrWhiteSpace(fileName))
                return "";

            if (fileName.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) && fileName.Length > 4)
                fileName = fileName[..^4];

            return fileName.ToLowerInvariant();
        }

        public static string NormalizePeInternalName(string? rawName)
        {
            if (string.IsNullOrWhiteSpace(rawName))
                return "";

            string cleaned = rawName.Trim().Trim('"', '\'', '\0');
            if (string.IsNullOrWhiteSpace(cleaned))
                return "";

            if (cleaned.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) && cleaned.Length > 4)
                cleaned = cleaned[..^4];

            return cleaned.ToLowerInvariant();
        }

        /// <summary>
        /// Возвращает SHA-256, данные цифровой подписи и PE-метаданные из кэша при совпадении NTFS-штампа файла.
        /// Если передан валидный <paramref name="knownSha256"/> из Sysmon, избегает повторного чтения файла для хэширования.
        /// </summary>
        public static FileTrustInfo GetOrInspect(string filePath, string? knownSha256 = null)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return FileTrustInfo.Missing;

            string key = NormalizeCacheKey(filePath);
            if (string.IsNullOrEmpty(key))
                return FileTrustInfo.Missing;

            bool hasKnownSha = BaselineManager.IsValidSha256(knownSha256);

            if (!TryReadFileIdentityStamp(key, out FileIdentityStamp stamp, out bool isMissing))
            {
                if (isMissing)
                {
                    _entries.TryRemove(key, out _);
                    return hasKnownSha
                        ? new FileTrustInfo(knownSha256!, SignatureInfo.Unsigned, FileMissingOnDisk: true)
                        : FileTrustInfo.Missing;
                }

                // Файл существует, но метаданные временно недоступны (например, ACCESS_DENIED / lock) — не отравляем кэш.
                return ComputeUncached(key, hasKnownSha ? knownSha256 : null);
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            if (TryGetFreshEntry(key, stamp, nowTicks, hasKnownSha ? knownSha256 : null, out FileTrustInfo cached))
            {
                Interlocked.Increment(ref _hits);
                return cached;
            }

            object stripeLock = _stripeLocks[GetStripeIndex(key)];
            lock (stripeLock)
            {
                nowTicks = DateTime.UtcNow.Ticks;
                if (TryGetFreshEntry(key, stamp, nowTicks, hasKnownSha ? knownSha256 : null, out cached))
                {
                    Interlocked.Increment(ref _hits);
                    return cached;
                }

                Interlocked.Increment(ref _misses);

                // До 2 попыток инспекции: при гонке TOCTOU (preStamp != postStamp) повторяем чтение,
                // а при повторной гонке отказываемся доверять результату (fail-safe Unsigned без кэширования).
                FileIdentityStamp currentPreStamp = stamp;
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    string sha = hasKnownSha ? knownSha256! : ComputeSha256Safe(key);
                    SignatureInfo sig = SignatureVerifier.InspectSignature(key);
                    (string origName, string internalName) = ReadPeMetadataSafe(key);
                    BinaryStaticFeatures staticFeatures = PeAndMotwInspector.Inspect(key, skipIfReparsePoint: true);
                    bool isAdminProtected = false;
                    DateTime creationUtc = default;
                    if (key.Contains(@"\ProgramData\", StringComparison.OrdinalIgnoreCase))
                    {
                        isAdminProtected = Native.NativeProcessApi.IsFileAdminProtectedReadOnlyForUsers(key, out creationUtc);
                    }
                    else
                    {
                        creationUtc = DateTime.FromFileTimeUtc(currentPreStamp.CreationTimeUtcTicks);
                    }

                    if (!TryReadFileIdentityStamp(key, out FileIdentityStamp postStamp, out bool missingAfter))
                    {
                        if (missingAfter)
                        {
                            _entries.TryRemove(key, out _);
                            return new FileTrustInfo(
                                BaselineManager.IsValidSha256(sha) ? sha : "MISSING_ON_DISK",
                                SignatureInfo.Unsigned,
                                FileMissingOnDisk: true,
                                OriginalFileName: origName,
                                InternalName: internalName);
                        }

                        // Не удалось подтвердить пост-штамп — возвращаем без доверия и без кэширования.
                        return new FileTrustInfo(sha, SignatureInfo.Unsigned, FileMissingOnDisk: false, OriginalFileName: origName, InternalName: internalName, StaticFeatures: staticFeatures, IsFileAdminProtected: isAdminProtected, FileCreationTimeUtc: creationUtc);
                    }

                    if (postStamp == currentPreStamp)
                    {
                        var result = new FileTrustInfo(sha, sig, FileMissingOnDisk: false, OriginalFileName: origName, InternalName: internalName, StaticFeatures: staticFeatures, IsFileAdminProtected: isAdminProtected, FileCreationTimeUtc: creationUtc);
                        if (BaselineManager.IsValidSha256(sha))
                        {
                            _entries[key] = new CacheEntry(postStamp, result, DateTime.UtcNow.Ticks);
                            if (_entries.Count > MaxEntries)
                                TryEvictExcessEntries();
                        }
                        return result;
                    }

                    // Файл изменился во время инспекции (TOCTOU) — повторяем с новым штампом.
                    currentPreStamp = postStamp;
                    hasKnownSha = false;
                }

                _entries.TryRemove(key, out _);
                return new FileTrustInfo("TOCTOU_RACE", SignatureInfo.Unsigned, FileMissingOnDisk: false);
            }
        }

        private static (string OriginalFileName, string InternalName) ReadPeMetadataSafe(string filePath)
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(filePath);
                return (
                    NormalizePeFileName(info.OriginalFilename),
                    NormalizePeInternalName(info.InternalName));
            }
            catch
            {
                return ("", "");
            }
        }

        private static bool TryGetFreshEntry(
            string key,
            FileIdentityStamp stamp,
            long nowTicks,
            string? knownSha256,
            out FileTrustInfo info)
        {
            info = default;
            if (!_entries.TryGetValue(key, out CacheEntry? entry))
                return false;

            if (entry.Stamp != stamp)
                return false;

            if ((nowTicks - entry.CreatedUtcTicks) > EntryTtlTicks)
                return false;

            if (knownSha256 != null &&
                !string.Equals(entry.Info.Sha256, knownSha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            Volatile.Write(ref entry.LastAccessUtcTicks, nowTicks);
            info = entry.Info;
            return true;
        }

        private static FileTrustInfo ComputeUncached(string filePath, string? knownSha256)
        {
            if (!File.Exists(filePath))
            {
                _entries.TryRemove(filePath, out _);
                return knownSha256 != null
                    ? new FileTrustInfo(knownSha256, SignatureInfo.Unsigned, FileMissingOnDisk: true)
                    : FileTrustInfo.Missing;
            }

            string sha = knownSha256 ?? ComputeSha256Safe(filePath);
            SignatureInfo sig = SignatureVerifier.InspectSignature(filePath);
            (string origName, string internalName) = ReadPeMetadataSafe(filePath);
            BinaryStaticFeatures staticFeatures = PeAndMotwInspector.Inspect(filePath, skipIfReparsePoint: true);
            DateTime creationUtc = default;
            bool isAdminProtected = false;
            if (filePath.Contains(@"\ProgramData\", StringComparison.OrdinalIgnoreCase))
            {
                isAdminProtected = Native.NativeProcessApi.IsFileAdminProtectedReadOnlyForUsers(filePath, out creationUtc);
            }
            if (creationUtc == default)
            {
                try { creationUtc = File.GetCreationTimeUtc(filePath); } catch { creationUtc = default; }
            }
            return new FileTrustInfo(sha, sig, FileMissingOnDisk: false, OriginalFileName: origName, InternalName: internalName, StaticFeatures: staticFeatures, IsFileAdminProtected: isAdminProtected, FileCreationTimeUtc: creationUtc);
        }

        private static bool TryReadFileIdentityStamp(
            string filePath,
            out FileIdentityStamp stamp,
            out bool isMissing)
        {
            stamp = default;
            isMissing = false;

            using SafeFileHandle hFile = CreateFileW(
                filePath,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                IntPtr.Zero);

            if (hFile.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                isMissing = err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
                return false;
            }

            if (!GetFileInformationByHandle(hFile, out BY_HANDLE_FILE_INFORMATION info))
                return false;

            bool hasUsn = TryReadFileUsn(hFile, out long usn);

            stamp = new FileIdentityStamp(
                info.dwVolumeSerialNumber,
                info.nFileIndexHigh,
                info.nFileIndexLow,
                info.nFileSizeHigh,
                info.nFileSizeLow,
                info.ftCreationTime.ToInt64(),
                info.ftLastWriteTime.ToInt64(),
                hasUsn,
                usn);

            return true;
        }

        private static bool TryReadFileUsn(SafeFileHandle hFile, out long usn)
        {
            usn = 0;
            byte[] buf = new byte[1024];
            if (!DeviceIoControl(
                    hFile,
                    FSCTL_READ_FILE_USN_DATA,
                    IntPtr.Zero,
                    0,
                    buf,
                    (uint)buf.Length,
                    out uint bytesReturned,
                    IntPtr.Zero))
            {
                return false;
            }

            if (bytesReturned < 32)
                return false;

            ushort majorVersion = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(4, 2));
            if (majorVersion == 2 && bytesReturned >= 32)
            {
                usn = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(24, 8));
                return true;
            }

            if (majorVersion == 3 && bytesReturned >= 48)
            {
                usn = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(40, 8));
                return true;
            }

            return false;
        }

        private static string ComputeSha256Safe(string path)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                return Convert.ToHexString(SHA256.HashData(stream));
            }
            catch (FileNotFoundException)
            {
                return "MISSING_ON_DISK";
            }
            catch (DirectoryNotFoundException)
            {
                return "MISSING_ON_DISK";
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[CACHE-WARN] ComputeSha256Safe ({path}): {ex.Message}");
                return "LOCKED";
            }
        }

        private static void TryEvictExcessEntries()
        {
            if (Interlocked.CompareExchange(ref _evicting, 1, 0) != 0)
                return;

            try
            {
                long nowTicks = DateTime.UtcNow.Ticks;
                int removed = 0;

                // 1. Сначала вычищаем просроченные записи по TTL.
                foreach (var kv in _entries)
                {
                    if ((nowTicks - kv.Value.CreatedUtcTicks) > EntryTtlTicks)
                    {
                        if (_entries.TryRemove(kv.Key, out _))
                            removed++;
                    }
                }

                // 2. Если лимит всё ещё превышен — approximate-LRU до целевого порога.
                int excess = _entries.Count - EvictTargetEntries;
                if (excess > 0)
                {
                    var oldestKeys = _entries
                        .Select(kv => (kv.Key, LastAccess: Volatile.Read(ref kv.Value.LastAccessUtcTicks)))
                        .OrderBy(x => x.LastAccess)
                        .Take(excess)
                        .Select(x => x.Key)
                        .ToList();

                    foreach (string key in oldestKeys)
                    {
                        if (_entries.TryRemove(key, out _))
                            removed++;
                    }
                }

                if (removed > 0)
                    Interlocked.Add(ref _evictions, removed);
            }
            finally
            {
                Volatile.Write(ref _evicting, 0);
            }
        }

        private static string NormalizeCacheKey(string filePath)
        {
            try
            {
                return Path.GetFullPath(filePath);
            }
            catch
            {
                return "";
            }
        }

        private static int GetStripeIndex(string key)
        {
            return (StringComparer.OrdinalIgnoreCase.GetHashCode(key) & 0x7FFFFFFF) % StripeCount;
        }
    }
}
