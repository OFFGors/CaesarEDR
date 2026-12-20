using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using CaesarSensor.Native;
using Microsoft.Win32.SafeHandles;

namespace CaesarSensor.Trust
{
    [Flags]
    public enum PeSuspiciousImportFlags
    {
        None = 0,
        MemoryInject = 1 << 0,
        CredAccess = 1 << 1,
        NetworkHttp = 1 << 2,
        ProcessEnum = 1 << 3,
        AntiDebug = 1 << 4,
        Crypto = 1 << 5,
        ProcessControl = 1 << 6,
        UiLockOrHook = 1 << 7
    }

    public readonly record struct BinaryStaticFeatures(
        bool IsPe,
        long FileSizeBytes,
        uint PeTimestampRaw,
        int SectionCount,
        double MaxSectionEntropy,
        bool HasOverlay,
        bool HasMotW,
        int MotWZoneId,
        PeSuspiciousImportFlags SuspiciousImports)
    {
        public static readonly BinaryStaticFeatures Empty = new(
            IsPe: false,
            FileSizeBytes: 0,
            PeTimestampRaw: 0,
            SectionCount: 0,
            MaxSectionEntropy: 0.0,
            HasOverlay: false,
            HasMotW: false,
            MotWZoneId: -1,
            SuspiciousImports: PeSuspiciousImportFlags.None);
    }

    /// <summary>
    /// Быстрый безопасный анализатор Mark of the Web (:Zone.Identifier) и статических PE-признаков
    /// (энтропия секций, overlay, timestamp и подозрительные импорты) без небезопасного кода и с жёсткими лимитами чтения.
    /// </summary>
    internal static class PeAndMotwInspector
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;

        private const int MaxSections = 96;
        private const int MaxEntropyBytesPerSection = 2 * 1024 * 1024;
        private const int MaxTotalEntropyBytes = 8 * 1024 * 1024;
        private const int MaxImportDescriptors = 128;
        private const int MaxThunksPerDll = 512;
        private const int MaxTotalImportThunks = 8192;
        private const int MaxMotwBytes = 8192;

        private readonly record struct SectionSpan(uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize);

        private static readonly Dictionary<string, PeSuspiciousImportFlags> SuspiciousApiMap = new(StringComparer.OrdinalIgnoreCase)
        {
            // Memory / Injection
            ["VirtualAllocEx"] = PeSuspiciousImportFlags.MemoryInject,
            ["VirtualProtect"] = PeSuspiciousImportFlags.MemoryInject,
            ["VirtualProtectEx"] = PeSuspiciousImportFlags.MemoryInject,
            ["WriteProcessMemory"] = PeSuspiciousImportFlags.MemoryInject,
            ["CreateRemoteThread"] = PeSuspiciousImportFlags.MemoryInject,
            ["CreateRemoteThreadEx"] = PeSuspiciousImportFlags.MemoryInject,
            ["NtCreateThreadEx"] = PeSuspiciousImportFlags.MemoryInject,
            ["NtWriteVirtualMemory"] = PeSuspiciousImportFlags.MemoryInject,
            ["NtAllocateVirtualMemory"] = PeSuspiciousImportFlags.MemoryInject,
            ["QueueUserAPC"] = PeSuspiciousImportFlags.MemoryInject,
            ["SetThreadContext"] = PeSuspiciousImportFlags.MemoryInject,
            ["NtUnmapViewOfSection"] = PeSuspiciousImportFlags.MemoryInject,

            // Credential / Secret Access
            ["CryptUnprotectData"] = PeSuspiciousImportFlags.CredAccess,
            ["NCryptDecrypt"] = PeSuspiciousImportFlags.CredAccess,
            ["CredEnumerateW"] = PeSuspiciousImportFlags.CredAccess,
            ["CredEnumerateA"] = PeSuspiciousImportFlags.CredAccess,
            ["LsaRetrievePrivateData"] = PeSuspiciousImportFlags.CredAccess,
            ["MiniDumpWriteDump"] = PeSuspiciousImportFlags.CredAccess,

            // Network / Exfiltration
            ["WinHttpOpen"] = PeSuspiciousImportFlags.NetworkHttp,
            ["WinHttpConnect"] = PeSuspiciousImportFlags.NetworkHttp,
            ["WinHttpSendRequest"] = PeSuspiciousImportFlags.NetworkHttp,
            ["InternetOpenW"] = PeSuspiciousImportFlags.NetworkHttp,
            ["InternetOpenA"] = PeSuspiciousImportFlags.NetworkHttp,
            ["InternetOpenUrlW"] = PeSuspiciousImportFlags.NetworkHttp,
            ["URLDownloadToFileW"] = PeSuspiciousImportFlags.NetworkHttp,
            ["WSAStartup"] = PeSuspiciousImportFlags.NetworkHttp,

            // Process / System Enumeration
            ["CreateToolhelp32Snapshot"] = PeSuspiciousImportFlags.ProcessEnum,
            ["Process32FirstW"] = PeSuspiciousImportFlags.ProcessEnum,
            ["Process32NextW"] = PeSuspiciousImportFlags.ProcessEnum,
            ["NtQuerySystemInformation"] = PeSuspiciousImportFlags.ProcessEnum,

            // Anti-Debug / Evasion
            ["IsDebuggerPresent"] = PeSuspiciousImportFlags.AntiDebug,
            ["CheckRemoteDebuggerPresent"] = PeSuspiciousImportFlags.AntiDebug,
            ["NtQueryInformationProcess"] = PeSuspiciousImportFlags.AntiDebug,

            // Crypto
            ["BCryptEncrypt"] = PeSuspiciousImportFlags.Crypto,
            ["BCryptDecrypt"] = PeSuspiciousImportFlags.Crypto,
            ["CryptEncrypt"] = PeSuspiciousImportFlags.Crypto,
            ["CryptDecrypt"] = PeSuspiciousImportFlags.Crypto,
            ["CryptAcquireContextW"] = PeSuspiciousImportFlags.Crypto,

            // Process Control (non-CRT Kill / Suspend / Debug; стандартный CRT-импорт TerminateProcess исключён как присутствующий в каждом MSVC/.NET apphost)
            ["NtTerminateProcess"] = PeSuspiciousImportFlags.ProcessControl,
            ["ZwTerminateProcess"] = PeSuspiciousImportFlags.ProcessControl,
            ["NtSuspendProcess"] = PeSuspiciousImportFlags.ProcessControl,
            ["ZwSuspendProcess"] = PeSuspiciousImportFlags.ProcessControl,
            ["DebugActiveProcess"] = PeSuspiciousImportFlags.ProcessControl,
            ["NtDebugActiveProcess"] = PeSuspiciousImportFlags.ProcessControl,

            // UI Lock / Input Blocking / Global Hooks
            ["SetWindowsHookExW"] = PeSuspiciousImportFlags.UiLockOrHook,
            ["SetWindowsHookExA"] = PeSuspiciousImportFlags.UiLockOrHook,
            ["BlockInput"] = PeSuspiciousImportFlags.UiLockOrHook,
            ["SwitchDesktop"] = PeSuspiciousImportFlags.UiLockOrHook,
            ["CreateDesktopW"] = PeSuspiciousImportFlags.UiLockOrHook,
            ["CreateDesktopA"] = PeSuspiciousImportFlags.UiLockOrHook
        };

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        public static BinaryStaticFeatures Inspect(string fullPath, bool skipIfReparsePoint = true)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
                return BinaryStaticFeatures.Empty;

            if (skipIfReparsePoint && NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                return BinaryStaticFeatures.Empty;

            (bool hasMotw, int zoneId) = ReadMotwZoneIdSafe(fullPath);

            try
            {
                using SafeFileHandle hFile = CreateFileW(
                    fullPath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                    IntPtr.Zero);

                if (hFile.IsInvalid)
                    return BinaryStaticFeatures.Empty with { HasMotW = hasMotw, MotWZoneId = zoneId };

                using var fs = new FileStream(hFile, FileAccess.Read, bufferSize: 4096, isAsync: false);
                long fileLength = fs.Length;
                if (fileLength < 64)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                byte[] dosHeader = new byte[64];
                if (!ReadExact(fs, 0, dosHeader, 64) || dosHeader[0] != (byte)'M' || dosHeader[1] != (byte)'Z')
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                uint eLfanew = BinaryPrimitives.ReadUInt32LittleEndian(dosHeader.AsSpan(0x3C, 4));
                if (eLfanew < 0x40 || eLfanew + 24 > fileLength)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                byte[] coffHeader = new byte[24];
                if (!ReadExact(fs, eLfanew, coffHeader, 24) ||
                    coffHeader[0] != (byte)'P' || coffHeader[1] != (byte)'E' ||
                    coffHeader[2] != 0 || coffHeader[3] != 0)
                {
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };
                }

                ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(coffHeader.AsSpan(6, 2));
                uint timeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(coffHeader.AsSpan(8, 4));
                ushort sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(coffHeader.AsSpan(20, 2));

                if (numSections == 0 || numSections > MaxSections || sizeOfOptionalHeader < 24)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                long optOffset = eLfanew + 24;
                if (optOffset + sizeOfOptionalHeader > fileLength)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                byte[] optBytes = new byte[Math.Min((int)sizeOfOptionalHeader, 512)];
                if (!ReadExact(fs, optOffset, optBytes, optBytes.Length))
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(optBytes.AsSpan(0, 2));
                bool isPe32Plus = optMagic == 0x20B;
                if (optMagic != 0x10B && !isPe32Plus)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                int ddStart = isPe32Plus ? 112 : 96;
                ulong imageBase = isPe32Plus
                    ? (optBytes.Length >= 32 ? BinaryPrimitives.ReadUInt64LittleEndian(optBytes.AsSpan(24, 8)) : 0UL)
                    : (optBytes.Length >= 32 ? BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(28, 4)) : 0UL);
                uint numRvaAndSizes = optBytes.Length >= ddStart
                    ? BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart - 4, 4))
                    : 0;

                uint importRva = 0;
                uint importSize = 0;
                uint certFileOffset = 0;
                uint certSize = 0;
                uint delayImportRva = 0;
                uint delayImportSize = 0;

                if (numRvaAndSizes > 1 && optBytes.Length >= ddStart + 16)
                {
                    importRva = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 8, 4));
                    importSize = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 12, 4));
                }
                if (numRvaAndSizes > 4 && optBytes.Length >= ddStart + 40)
                {
                    certFileOffset = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 32, 4));
                    certSize = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 36, 4));
                }
                if (numRvaAndSizes > 13 && optBytes.Length >= ddStart + 112)
                {
                    delayImportRva = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 104, 4));
                    delayImportSize = BinaryPrimitives.ReadUInt32LittleEndian(optBytes.AsSpan(ddStart + 108, 4));
                }

                long sectionTableOffset = optOffset + sizeOfOptionalHeader;
                int sectionTableBytesLen = numSections * 40;
                if (sectionTableOffset + sectionTableBytesLen > fileLength)
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                byte[] secTable = new byte[sectionTableBytesLen];
                if (!ReadExact(fs, sectionTableOffset, secTable, sectionTableBytesLen))
                    return BinaryStaticFeatures.Empty with { FileSizeBytes = fileLength, HasMotW = hasMotw, MotWZoneId = zoneId };

                var sections = new SectionSpan[numSections];
                long maxRawEnd = sectionTableOffset + sectionTableBytesLen;
                for (int i = 0; i < numSections; i++)
                {
                    ReadOnlySpan<byte> s = secTable.AsSpan(i * 40, 40);
                    uint vSize = BinaryPrimitives.ReadUInt32LittleEndian(s.Slice(8, 4));
                    uint vAddr = BinaryPrimitives.ReadUInt32LittleEndian(s.Slice(12, 4));
                    uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(s.Slice(16, 4));
                    uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(s.Slice(20, 4));
                    sections[i] = new SectionSpan(vAddr, vSize, rawPtr, rawSize);

                    if (rawSize > 0 && rawPtr > 0)
                    {
                        long end = (long)rawPtr + rawSize;
                        if (end <= fileLength && end > maxRawEnd)
                            maxRawEnd = end;
                    }
                }

                if (certFileOffset > 0 && certSize > 0 && (long)certFileOffset + certSize <= fileLength)
                {
                    long certEnd = (long)certFileOffset + certSize;
                    if (certEnd > maxRawEnd)
                        maxRawEnd = certEnd;
                }

                bool hasOverlay = fileLength - maxRawEnd > 256;
                double maxEntropy = ComputeMaxSectionEntropy(fs, fileLength, sections);

                // Сканируем импорты и Delay-Load импорты независимо от размера файла (защита от padding > 32 МБ),
                // опираясь на жёсткие лимиты дескрипторов и thunk-ов.
                PeSuspiciousImportFlags importFlags = PeSuspiciousImportFlags.None;
                int totalThunksBudget = MaxTotalImportThunks;
                if (importRva != 0 && importSize > 0)
                {
                    importFlags |= ScanSuspiciousImports(fs, fileLength, sections, importRva, isPe32Plus, ref totalThunksBudget);
                }
                if (delayImportRva != 0 && delayImportSize > 0 && totalThunksBudget > 0)
                {
                    importFlags |= ScanDelayLoadImports(fs, fileLength, sections, delayImportRva, isPe32Plus, imageBase, ref totalThunksBudget);
                }

                return new BinaryStaticFeatures(
                    IsPe: true,
                    FileSizeBytes: fileLength,
                    PeTimestampRaw: timeDateStamp,
                    SectionCount: numSections,
                    MaxSectionEntropy: Math.Round(maxEntropy, 3),
                    HasOverlay: hasOverlay,
                    HasMotW: hasMotw,
                    MotWZoneId: zoneId,
                    SuspiciousImports: importFlags);
            }
            catch (IOException)
            {
                return BinaryStaticFeatures.Empty with { HasMotW = hasMotw, MotWZoneId = zoneId };
            }
            catch (UnauthorizedAccessException)
            {
                return BinaryStaticFeatures.Empty with { HasMotW = hasMotw, MotWZoneId = zoneId };
            }
        }

        private static (bool HasMotW, int ZoneId) ReadMotwZoneIdSafe(string fullPath)
        {
            try
            {
                using SafeFileHandle hAds = CreateFileW(
                    fullPath + ":Zone.Identifier",
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                    IntPtr.Zero);

                if (hAds.IsInvalid)
                    return (false, -1);

                using var fs = new FileStream(hAds, FileAccess.Read, bufferSize: 4096, isAsync: false);
                byte[] buf = new byte[MaxMotwBytes];
                int totalRead = 0;
                while (totalRead < buf.Length)
                {
                    int chunk = fs.Read(buf, totalRead, buf.Length - totalRead);
                    if (chunk <= 0)
                        break;
                    totalRead += chunk;
                }

                if (totalRead <= 0)
                    return (true, -1);

                string text = DecodeMotwText(buf, totalRead);
                foreach (string rawLine in text.Split(new[] { '\r', '\n', '\0' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string line = rawLine.Trim().TrimStart('\uFEFF');
                    if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(line.AsSpan("ZoneId=".Length).Trim(), out int zoneId))
                    {
                        return (true, zoneId);
                    }
                }

                return (true, -1);
            }
            catch (IOException)
            {
                return (false, -1);
            }
            catch (UnauthorizedAccessException)
            {
                return (false, -1);
            }
        }

        private static string DecodeMotwText(byte[] buf, int length)
        {
            if (length >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF)
                return Encoding.UTF8.GetString(buf, 3, length - 3);

            if (length >= 2 && buf[0] == 0xFF && buf[1] == 0xFE)
                return Encoding.Unicode.GetString(buf, 2, length - 2);

            if (length >= 2 && buf[0] == 0xFE && buf[1] == 0xFF)
                return Encoding.BigEndianUnicode.GetString(buf, 2, length - 2);

            // Эвристика UTF-16LE без BOM: в ASCII-тексте в UTF-16LE каждый второй (нечётный) байт равен 0x00.
            if (length >= 4)
            {
                int samplePairs = Math.Min(length / 2, 128);
                int zeroOddCount = 0;
                for (int i = 0; i < samplePairs; i++)
                {
                    if (buf[i * 2 + 1] == 0)
                        zeroOddCount++;
                }

                if (zeroOddCount * 4 >= samplePairs)
                    return Encoding.Unicode.GetString(buf, 0, length - (length % 2));
            }

            return Encoding.UTF8.GetString(buf, 0, length);
        }

        private static double ComputeMaxSectionEntropy(FileStream fs, long fileLength, SectionSpan[] sections)
        {
            byte[] buffer = new byte[65536];
            int[] counts = new int[256];
            double maxEntropy = 0.0;
            int totalBudgetLeft = MaxTotalEntropyBytes;

            foreach (SectionSpan sec in sections)
            {
                if (totalBudgetLeft <= 0)
                    break;

                if (sec.RawSize == 0 || sec.RawOffset == 0 || sec.RawOffset >= fileLength)
                    continue;

                long available = Math.Min(sec.RawSize, fileLength - sec.RawOffset);
                int toReadTotal = (int)Math.Min(available, Math.Min(MaxEntropyBytesPerSection, totalBudgetLeft));
                if (toReadTotal <= 0)
                    continue;

                Array.Clear(counts);
                fs.Position = sec.RawOffset;
                int remaining = toReadTotal;
                long counted = 0;

                while (remaining > 0)
                {
                    int chunk = fs.Read(buffer, 0, Math.Min(buffer.Length, remaining));
                    if (chunk <= 0) break;

                    for (int i = 0; i < chunk; i++)
                        counts[buffer[i]]++;

                    remaining -= chunk;
                    counted += chunk;
                    totalBudgetLeft -= chunk;
                }

                if (counted <= 0)
                    continue;

                double entropy = 0.0;
                double invTotal = 1.0 / counted;
                for (int b = 0; b < 256; b++)
                {
                    int c = counts[b];
                    if (c == 0) continue;
                    double p = c * invTotal;
                    entropy -= p * Math.Log2(p);
                }

                if (entropy > maxEntropy)
                    maxEntropy = entropy;
            }

            return maxEntropy;
        }

        private static PeSuspiciousImportFlags ScanSuspiciousImports(
            FileStream fs,
            long fileLength,
            SectionSpan[] sections,
            uint importRva,
            bool isPe32Plus,
            ref int totalThunksBudget)
        {
            if (!TryRvaToFileOffset(importRva, sections, out long importDescOffset))
                return PeSuspiciousImportFlags.None;

            PeSuspiciousImportFlags flags = PeSuspiciousImportFlags.None;
            byte[] descBuf = new byte[20];
            byte[] thunkBuf = new byte[8];
            byte[] nameBuf = new byte[96];

            for (int d = 0; d < MaxImportDescriptors && totalThunksBudget > 0; d++)
            {
                long offset = importDescOffset + (long)d * 20;
                if (offset + 20 > fileLength || !ReadExact(fs, offset, descBuf, 20))
                    break;

                uint origFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(0, 4));
                uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(12, 4));
                uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(16, 4));

                if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    break;

                uint thunkTableRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
                if (thunkTableRva == 0 || !TryRvaToFileOffset(thunkTableRva, sections, out long thunkOffset))
                    continue;

                flags |= ScanThunkTable(
                    fs, fileLength, sections, thunkOffset, isPe32Plus,
                    useAbsoluteVa: false, imageBase: 0,
                    thunkBuf, nameBuf, ref totalThunksBudget);
            }

            return flags;
        }

        private static PeSuspiciousImportFlags ScanDelayLoadImports(
            FileStream fs,
            long fileLength,
            SectionSpan[] sections,
            uint delayImportRva,
            bool isPe32Plus,
            ulong imageBase,
            ref int totalThunksBudget)
        {
            if (!TryRvaToFileOffset(delayImportRva, sections, out long delayDescOffset))
                return PeSuspiciousImportFlags.None;

            PeSuspiciousImportFlags flags = PeSuspiciousImportFlags.None;
            byte[] descBuf = new byte[32];
            byte[] thunkBuf = new byte[8];
            byte[] nameBuf = new byte[96];

            for (int d = 0; d < MaxImportDescriptors && totalThunksBudget > 0; d++)
            {
                long offset = delayDescOffset + (long)d * 32;
                if (offset + 32 > fileLength || !ReadExact(fs, offset, descBuf, 32))
                    break;

                uint grAttrs = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(0, 4));
                uint dllNameAddr = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(4, 4));
                uint intAddr = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.AsSpan(16, 4));

                if (dllNameAddr == 0 && intAddr == 0)
                    break;

                bool usesRva = (grAttrs & 1) != 0;
                uint intRva;
                if (usesRva)
                {
                    intRva = intAddr;
                }
                else
                {
                    if (intAddr < imageBase || intAddr - imageBase > uint.MaxValue)
                        continue;
                    intRva = (uint)(intAddr - imageBase);
                }

                if (intRva == 0 || !TryRvaToFileOffset(intRva, sections, out long thunkOffset))
                    continue;

                flags |= ScanThunkTable(
                    fs, fileLength, sections, thunkOffset, isPe32Plus,
                    useAbsoluteVa: !usesRva, imageBase: imageBase,
                    thunkBuf, nameBuf, ref totalThunksBudget);
            }

            return flags;
        }

        private static PeSuspiciousImportFlags ScanThunkTable(
            FileStream fs,
            long fileLength,
            SectionSpan[] sections,
            long thunkOffset,
            bool isPe32Plus,
            bool useAbsoluteVa,
            ulong imageBase,
            byte[] thunkBuf,
            byte[] nameBuf,
            ref int totalThunksBudget)
        {
            PeSuspiciousImportFlags flags = PeSuspiciousImportFlags.None;
            int thunkSize = isPe32Plus ? 8 : 4;
            int perDllLimit = Math.Min(MaxThunksPerDll, totalThunksBudget);

            for (int t = 0; t < perDllLimit; t++)
            {
                totalThunksBudget--;
                long curThunkPos = thunkOffset + (long)t * thunkSize;
                if (curThunkPos + thunkSize > fileLength || !ReadExact(fs, curThunkPos, thunkBuf, thunkSize))
                    break;

                ulong val = isPe32Plus
                    ? BinaryPrimitives.ReadUInt64LittleEndian(thunkBuf.AsSpan(0, 8))
                    : BinaryPrimitives.ReadUInt32LittleEndian(thunkBuf.AsSpan(0, 4));

                if (val == 0)
                    break;

                bool isOrdinal = isPe32Plus ? (val & 0x8000000000000000UL) != 0 : (val & 0x80000000UL) != 0;
                if (isOrdinal)
                    continue;

                uint hintNameRva;
                if (useAbsoluteVa)
                {
                    if (val < imageBase || val - imageBase > uint.MaxValue)
                        continue;
                    hintNameRva = (uint)(val - imageBase);
                }
                else
                {
                    hintNameRva = (uint)(val & 0xFFFFFFFFUL);
                }

                if (!TryRvaToFileOffset(hintNameRva, sections, out long hintNameOffset))
                    continue;

                long funcNamePos = hintNameOffset + 2;
                if (funcNamePos >= fileLength)
                    continue;

                string funcName = ReadAsciiZ(fs, funcNamePos, fileLength, nameBuf);
                if (!string.IsNullOrEmpty(funcName) && SuspiciousApiMap.TryGetValue(funcName, out PeSuspiciousImportFlags matched))
                    flags |= matched;
            }

            return flags;
        }

        private static bool TryRvaToFileOffset(uint rva, SectionSpan[] sections, out long fileOffset)
        {
            foreach (SectionSpan s in sections)
            {
                uint spanSize = Math.Max(s.VirtualSize, s.RawSize);
                if (spanSize == 0) continue;
                if (rva >= s.VirtualAddress && rva < (ulong)s.VirtualAddress + spanSize)
                {
                    uint delta = rva - s.VirtualAddress;
                    if (delta < s.RawSize)
                    {
                        fileOffset = (long)s.RawOffset + delta;
                        return true;
                    }
                }
            }

            fileOffset = 0;
            return false;
        }

        private static string ReadAsciiZ(FileStream fs, long offset, long fileLength, byte[] buf)
        {
            int maxRead = (int)Math.Min(buf.Length, fileLength - offset);
            if (maxRead <= 0) return "";
            fs.Position = offset;
            int read = fs.Read(buf, 0, maxRead);
            if (read <= 0) return "";

            int zeroIdx = Array.IndexOf(buf, (byte)0, 0, read);
            int len = zeroIdx >= 0 ? zeroIdx : read;
            return len > 0 ? Encoding.ASCII.GetString(buf, 0, len) : "";
        }

        private static bool ReadExact(FileStream fs, long offset, byte[] buffer, int count)
        {
            fs.Position = offset;
            int total = 0;
            while (total < count)
            {
                int read = fs.Read(buffer, total, count - total);
                if (read <= 0) return false;
                total += read;
            }
            return true;
        }
    }
}
