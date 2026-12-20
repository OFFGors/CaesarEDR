using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CaesarSensor.Native
{
    internal readonly record struct SelfProcessIdentity(
        int SelfPid,
        DateTime SelfStartTimeUtc,
        int ParentPid,
        DateTime? ParentStartTimeUtc);

    internal sealed class SafeProcessHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeProcessHandle() : base(ownsHandle: true) { }
        public SafeProcessHandle(IntPtr handle) : base(ownsHandle: true) => SetHandle(handle);

        protected override bool ReleaseHandle() => NativeProcessApi.CloseHandle(handle);
    }

    internal static class NativeProcessApi
    {
        public delegate bool ConsoleCtrlDelegate(int ctrlType);

        [StructLayout(LayoutKind.Sequential)]
        public struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;

            public DateTime ToDateTimeUtc()
            {
                long fileTime = ((long)dwHighDateTime << 32) | dwLowDateTime;
                return DateTime.FromFileTimeUtc(fileTime);
            }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 8)]
        public struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr Reserved1;
            public IntPtr PebBaseAddress;
            public IntPtr Reserved2_0;
            public IntPtr Reserved2_1;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct BY_HANDLE_FILE_INFORMATION
        {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISPOSITION_INFO
        {
            public byte DeleteFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DATA_BLOB
        {
            public int cbData;
            public IntPtr pbData;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate? handler, bool add);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("ntdll.dll")]
        public static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            ref PROCESS_BASIC_INFORMATION processInformation,
            uint processInformationLength,
            out uint returnLength);

        [DllImport("ntdll.dll", SetLastError = true)]
        public static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll", SetLastError = true)]
        public static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
        public static extern SafeProcessHandle OpenProcessSafe(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetProcessTimes(
            IntPtr hProcess,
            out FILETIME lpCreationTime,
            out FILETIME lpExitTime,
            out FILETIME lpKernelTime,
            out FILETIME lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageNameW(
            IntPtr hProcess,
            uint dwFlags,
            [Out] char[] lpExeName,
            ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsProcessCritical(IntPtr hProcess, [MarshalAs(UnmanagedType.Bool)] out bool critical);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_DISPOSITION_INFO fileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_DISPOSITION_INFO_EX fileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle hFile,
            [Out] StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern void RtlZeroMemory(IntPtr destination, UIntPtr length);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISPOSITION_INFO_EX
        {
            public uint Flags;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptProtectData(
            ref DATA_BLOB pDataIn,
            string? szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DATA_BLOB pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(
            ref DATA_BLOB pDataIn,
            IntPtr ppszDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DATA_BLOB pDataOut);

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID_AND_ATTRIBUTES
        {
            public LUID Luid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privileges;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(
            IntPtr processHandle,
            uint desiredAccess,
            out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValueW(
            string? lpSystemName,
            string lpName,
            out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr tokenHandle,
            [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES newState,
            uint bufferLength,
            IntPtr previousState,
            IntPtr returnLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string stringSecurityDescriptor,
            uint stringSDRevision,
            out IntPtr securityDescriptor,
            out uint securityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetKernelObjectSecurity(
            IntPtr handle,
            uint securityInformation,
            IntPtr securityDescriptor);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(
            int systemInformationClass,
            IntPtr systemInformation,
            int systemInformationLength,
            out int returnLength);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int pdwSize,
            [MarshalAs(UnmanagedType.Bool)] bool bOrder,
            int ulAf,
            int tableClass,
            uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

        public const uint WAIT_OBJECT_0 = 0x00000000;
        public const uint WAIT_TIMEOUT = 0x00000102;
        private const uint TH32CS_SNAPPROCESS = 0x00000002;
        private const int SystemProcessInformation = 5;
        private const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const uint MIB_TCP_STATE_ESTAB = 5;
        private const uint MIB_TCP_STATE_DELETE_TCB = 12;

        public const uint PROCESS_TERMINATE = 0x0001;
        public const uint PROCESS_CREATE_THREAD = 0x0002;
        public const uint PROCESS_DUP_HANDLE = 0x0040;
        public const uint PROCESS_CREATE_PROCESS = 0x0080;
        public const uint PROCESS_SET_INFORMATION = 0x0200;
        public const uint PROCESS_SUSPEND_RESUME = 0x0800;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint SYNCHRONIZE = 0x00100000;
        public const uint DELETE = 0x00010000;
        public const uint WRITE_DAC = 0x00040000;
        public const uint WRITE_OWNER = 0x00080000;
        public const uint STILL_ACTIVE = 259;
        public const int ERROR_INVALID_PARAMETER = 87;
        public const int ERROR_INSUFFICIENT_BUFFER = 122;
        public const uint ACCESS_VM_OPERATION = 0x0008;
        public const uint ACCESS_VM_READ = 0x0010;
        public const uint ACCESS_VM_WRITE = 0x0020;
        public const uint ACCESS_ALL_MASK = 0x001F0FFF;

        public const uint GENERIC_READ = 0x80000000;
        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint FILE_SHARE_DELETE = 0x00000004;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const uint FILE_READ_ATTRIBUTES = 0x0080;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
        private const int FileDispositionInfo = 4;
        private const int FileDispositionInfoEx = 21;
        private const uint FILE_DISPOSITION_DELETE = 0x00000001;
        private const uint FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002;
        private const uint FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE = 0x00000010;
        private const uint VOLUME_NAME_DOS = 0x0;
        private const uint FILE_NAME_NORMALIZED = 0x0;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
        private const uint SDDL_REVISION_1 = 1;
        private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;
        private const uint CRYPTPROTECT_LOCAL_MACHINE = 0x4;
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int ERROR_NOT_ALL_ASSIGNED = 1300;

        /// <summary>
        /// Включает привилегию Windows в токене текущего процесса (например, SeSecurityPrivilege для управления SACL).
        /// Гарантированно освобождает дескриптор токена в finally.
        /// </summary>
        public static bool TryEnablePrivilege(string privilegeName, Action<string, Exception>? onError = null)
        {
            if (string.IsNullOrWhiteSpace(privilegeName))
                return false;

            IntPtr tokenHandle = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tokenHandle) ||
                    tokenHandle == IntPtr.Zero)
                {
                    return false;
                }

                if (!LookupPrivilegeValueW(null, privilegeName, out LUID luid))
                    return false;

                var tp = new TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Privileges = new LUID_AND_ATTRIBUTES
                    {
                        Luid = luid,
                        Attributes = SE_PRIVILEGE_ENABLED
                    }
                };

                if (!AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                    return false;

                int lastErr = Marshal.GetLastWin32Error();
                return lastErr != ERROR_NOT_ALL_ASSIGNED;
            }
            catch (Exception ex)
            {
                onError?.Invoke($"TryEnablePrivilege ({privilegeName})", ex);
                return false;
            }
            finally
            {
                if (tokenHandle != IntPtr.Zero)
                    CloseHandle(tokenHandle);
            }
        }

        /// <summary>
        /// Проверяет, работает ли указанный живой PID с привилегированным токеном NT AUTHORITY\SYSTEM
        /// или BUILTIN\Administrators. Используется для защиты Named Pipe клиентов от Pipe Squatting / Spoofing.
        /// </summary>
        public static bool IsProcessRunningAsSystemOrAdmin(int pid)
        {
            if (pid <= 4)
                return false;

            IntPtr hProc = IntPtr.Zero;
            IntPtr hToken = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero)
                    return false;

                if (!OpenProcessToken(hProc, TOKEN_QUERY, out hToken) || hToken == IntPtr.Zero)
                    return false;

                using var identity = new WindowsIdentity(hToken);
                if (identity.IsSystem)
                    return true;

                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                    CloseHandle(hToken);
                if (hProc != IntPtr.Zero)
                    CloseHandle(hProc);
            }
        }

        public static bool HasReparsePointInPath(string fullPath, out string? reparseSegment)
        {
            reparseSegment = null;
            if (string.IsNullOrWhiteSpace(fullPath))
                return false;

            string normalized;
            try
            {
                normalized = Path.GetFullPath(fullPath);
            }
            catch
            {
                return true;
            }

            string? root = Path.GetPathRoot(normalized);
            string? current = normalized;
            while (!string.IsNullOrEmpty(current))
            {
                uint attrs = GetFileAttributesW(current);
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    reparseSegment = current;
                    return true;
                }

                if (!string.IsNullOrEmpty(root) && string.Equals(current, root, StringComparison.OrdinalIgnoreCase))
                    break;

                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;

                current = parent;
            }

            return false;
        }

        public static bool TryGetFinalPathName(SafeFileHandle hFile, out string finalPath)
        {
            finalPath = "";
            if (hFile.IsInvalid || hFile.IsClosed)
                return false;

            var sb = new StringBuilder(512);
            uint len = GetFinalPathNameByHandleW(hFile, sb, (uint)sb.Capacity, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
            if (len == 0)
                return false;

            if (len >= sb.Capacity)
            {
                sb = new StringBuilder((int)len + 2);
                len = GetFinalPathNameByHandleW(hFile, sb, (uint)sb.Capacity, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
                if (len == 0 || len >= sb.Capacity)
                    return false;
            }

            string raw = sb.ToString();
            if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                raw = @"\\" + raw[@"\\?\UNC\".Length..];
            else if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
                raw = raw[@"\\?\".Length..];

            finalPath = raw;
            return true;
        }

        /// <summary>
        /// Разрешает физический канонический путь файла или каталога через GetFinalPathNameByHandleW
        /// с безопасным закрытием SafeFileHandle (поддерживает легитимные NTFS Junctions вроде gsudo\Current -> 2.6.1).
        /// </summary>
        public static bool TryResolveFinalPath(string path, out string finalPath, out bool hadReparsePoint)
        {
            finalPath = "";
            hadReparsePoint = false;
            if (string.IsNullOrWhiteSpace(path))
                return false;

            string normalized;
            try
            {
                normalized = Path.GetFullPath(path);
            }
            catch
            {
                return false;
            }

            hadReparsePoint = HasReparsePointInPath(normalized, out _);

            using SafeFileHandle hFile = CreateFileW(
                normalized,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero);

            if (hFile.IsInvalid)
                return false;

            if (!TryGetFinalPathName(hFile, out string resolved) || string.IsNullOrWhiteSpace(resolved))
                return false;

            try
            {
                finalPath = Path.GetFullPath(resolved);
                if (!hadReparsePoint && !string.Equals(finalPath, normalized, StringComparison.OrdinalIgnoreCase))
                    hadReparsePoint = true;
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Проверяет по NTFS Owner + DACL самого файла, защищён ли бинарник от записи/подмены непривилегированными пользователями.
        /// Возвращает true только если владелец — SYSTEM/Administrators/TrustedInstaller/Service,
        /// а в файловом DACL нет Allow-прав на запись/удаление/смену прав для Users, Authenticated Users, Everyone или пользовательских SID (RID >= 1000).
        /// </summary>
        public static bool IsFileAdminProtectedReadOnlyForUsers(string fullPath, out DateTime creationTimeUtc)
        {
            creationTimeUtc = DateTime.MinValue;
            if (string.IsNullOrWhiteSpace(fullPath))
                return false;

            try
            {
                var fi = new FileInfo(fullPath);
                if (!fi.Exists)
                    return false;

                creationTimeUtc = fi.CreationTimeUtc;
                FileSecurity sec = fi.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);

                if (sec.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier ownerSid)
                    return false;

                if (!IsPrivilegedSystemOrAdminSid(ownerSid))
                    return false;

                const FileSystemRights WriteOrTamperRights =
                    FileSystemRights.WriteData |
                    FileSystemRights.AppendData |
                    FileSystemRights.WriteAttributes |
                    FileSystemRights.WriteExtendedAttributes |
                    FileSystemRights.Delete |
                    FileSystemRights.ChangePermissions |
                    FileSystemRights.TakeOwnership;

                AuthorizationRuleCollection rules = sec.GetAccessRules(
                    includeExplicit: true,
                    includeInherited: true,
                    targetType: typeof(SecurityIdentifier));

                foreach (AuthorizationRule ruleObj in rules)
                {
                    if (ruleObj is not FileSystemAccessRule rule)
                        continue;

                    if (rule.AccessControlType != AccessControlType.Allow)
                        continue;

                    if ((rule.FileSystemRights & WriteOrTamperRights) == 0)
                        continue;

                    if (rule.IdentityReference is not SecurityIdentifier aceSid)
                        return false;

                    if (!IsPrivilegedSystemOrAdminSid(aceSid))
                        return false;
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        private const string TrustedInstallerSidValue = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        private static bool IsPrivilegedSystemOrAdminSid(SecurityIdentifier sid)
        {
            // Строго только SYSTEM, Administrators, точный SID TrustedInstaller и встроенный локальный Administrator (RID 500).
            // LocalService, NetworkService, CreatorOwner и произвольные NT SERVICE\* (S-1-5-80-*) намеренно исключены.
            if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
            {
                return true;
            }

            string val = sid.Value;
            if (string.Equals(val, TrustedInstallerSidValue, StringComparison.OrdinalIgnoreCase))
                return true;

            if (val.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
                val.EndsWith("-500", StringComparison.Ordinal))
            {
                return true;
            }

            return false;
        }

        public static bool OpenNonReparseFile(
            string fullPath,
            uint desiredAccess,
            out SafeFileHandle handle,
            out BY_HANDLE_FILE_INFORMATION fileInfo,
            out string failureReason)
        {
            handle = null!;
            fileInfo = default;
            failureReason = "";

            string expectedFullPath = Path.GetFullPath(fullPath);

            if (HasReparsePointInPath(expectedFullPath, out string? reparseSegment))
            {
                failureReason = $"Обнаружена точка повторной обработки / симлинк в цепочке пути: {reparseSegment ?? expectedFullPath}";
                return false;
            }

            SafeFileHandle opened = CreateFileW(
                expectedFullPath,
                desiredAccess,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);

            if (opened.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                opened.Dispose();
                failureReason = $"CreateFileW failed (Win32={err})";
                return false;
            }

            if (!GetFileInformationByHandle(opened, out fileInfo))
            {
                int err = Marshal.GetLastWin32Error();
                opened.Dispose();
                failureReason = $"GetFileInformationByHandle failed (Win32={err})";
                return false;
            }

            if ((fileInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                opened.Dispose();
                failureReason = $"Открытый дескриптор является reparse point ({expectedFullPath})";
                return false;
            }

            // Пост-open проверка финального пути закрывает TOCTOU-окно подмены промежуточного каталога на junction.
            if (TryGetFinalPathName(opened, out string finalPath) &&
                !string.Equals(finalPath, expectedFullPath, StringComparison.OrdinalIgnoreCase))
            {
                opened.Dispose();
                failureReason = $"Несовпадение финального пути после открытия (возможен junction/TOCTOU): ожидалось '{expectedFullPath}', получено '{finalPath}'";
                return false;
            }

            handle = opened;
            return true;
        }

        public static bool TryMarkHandleForDeletion(SafeFileHandle hFile, out int win32Error)
        {
            win32Error = 0;
            if (hFile.IsInvalid || hFile.IsClosed)
            {
                win32Error = ERROR_INVALID_PARAMETER;
                return false;
            }

            // Сначала пробуем POSIX-удаление с игнорированием FILE_ATTRIBUTE_READONLY (Win10 RS1+).
            var dispEx = new FILE_DISPOSITION_INFO_EX
            {
                Flags = FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
            };
            if (SetFileInformationByHandle(
                    hFile,
                    FileDispositionInfoEx,
                    ref dispEx,
                    (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO_EX>()))
            {
                return true;
            }

            var disposition = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
            bool ok = SetFileInformationByHandle(
                hFile,
                FileDispositionInfo,
                ref disposition,
                (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO>());

            if (!ok)
                win32Error = Marshal.GetLastWin32Error();

            return ok;
        }

        public static bool TryProtectMachineSecret(byte[] plainBytes, out byte[] protectedBlob, byte[]? optionalEntropy = null)
        {
            protectedBlob = Array.Empty<byte>();
            if (plainBytes == null || plainBytes.Length == 0)
                return false;

            IntPtr inPtr = IntPtr.Zero;
            IntPtr entropyDataPtr = IntPtr.Zero;
            IntPtr entropyBlobPtr = IntPtr.Zero;
            var outBlob = new DATA_BLOB();
            try
            {
                inPtr = Marshal.AllocHGlobal(plainBytes.Length);
                Marshal.Copy(plainBytes, 0, inPtr, plainBytes.Length);

                var inBlob = new DATA_BLOB
                {
                    cbData = plainBytes.Length,
                    pbData = inPtr
                };

                if (optionalEntropy is { Length: > 0 })
                {
                    entropyDataPtr = Marshal.AllocHGlobal(optionalEntropy.Length);
                    Marshal.Copy(optionalEntropy, 0, entropyDataPtr, optionalEntropy.Length);
                    var entBlob = new DATA_BLOB { cbData = optionalEntropy.Length, pbData = entropyDataPtr };
                    entropyBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<DATA_BLOB>());
                    Marshal.StructureToPtr(entBlob, entropyBlobPtr, false);
                }

                if (!CryptProtectData(
                        ref inBlob,
                        "CaesarEDR_MasterKey",
                        entropyBlobPtr,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                        out outBlob))
                {
                    return false;
                }

                if (outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
                    return false;

                protectedBlob = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, protectedBlob, 0, outBlob.cbData);
                return true;
            }
            finally
            {
                if (inPtr != IntPtr.Zero)
                {
                    RtlZeroMemory(inPtr, (UIntPtr)plainBytes.Length);
                    Marshal.FreeHGlobal(inPtr);
                }

                if (entropyBlobPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(entropyBlobPtr);

                if (entropyDataPtr != IntPtr.Zero)
                {
                    RtlZeroMemory(entropyDataPtr, (UIntPtr)(optionalEntropy?.Length ?? 0));
                    Marshal.FreeHGlobal(entropyDataPtr);
                }

                if (outBlob.pbData != IntPtr.Zero)
                    LocalFree(outBlob.pbData);
            }
        }

        public static bool TryUnprotectMachineSecret(byte[] protectedBlob, out byte[] plainBytes, byte[]? optionalEntropy = null)
        {
            plainBytes = Array.Empty<byte>();
            if (protectedBlob == null || protectedBlob.Length == 0)
                return false;

            IntPtr inPtr = IntPtr.Zero;
            IntPtr entropyDataPtr = IntPtr.Zero;
            IntPtr entropyBlobPtr = IntPtr.Zero;
            var outBlob = new DATA_BLOB();
            try
            {
                inPtr = Marshal.AllocHGlobal(protectedBlob.Length);
                Marshal.Copy(protectedBlob, 0, inPtr, protectedBlob.Length);

                var inBlob = new DATA_BLOB
                {
                    cbData = protectedBlob.Length,
                    pbData = inPtr
                };

                if (optionalEntropy is { Length: > 0 })
                {
                    entropyDataPtr = Marshal.AllocHGlobal(optionalEntropy.Length);
                    Marshal.Copy(optionalEntropy, 0, entropyDataPtr, optionalEntropy.Length);
                    var entBlob = new DATA_BLOB { cbData = optionalEntropy.Length, pbData = entropyDataPtr };
                    entropyBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<DATA_BLOB>());
                    Marshal.StructureToPtr(entBlob, entropyBlobPtr, false);
                }

                if (!CryptUnprotectData(
                        ref inBlob,
                        IntPtr.Zero,
                        entropyBlobPtr,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CRYPTPROTECT_UI_FORBIDDEN,
                        out outBlob))
                {
                    return false;
                }

                if (outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
                    return false;

                plainBytes = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, plainBytes, 0, outBlob.cbData);
                return true;
            }
            finally
            {
                if (inPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(inPtr);

                if (entropyBlobPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(entropyBlobPtr);

                if (entropyDataPtr != IntPtr.Zero)
                {
                    RtlZeroMemory(entropyDataPtr, (UIntPtr)(optionalEntropy?.Length ?? 0));
                    Marshal.FreeHGlobal(entropyDataPtr);
                }

                if (outBlob.pbData != IntPtr.Zero)
                {
                    if (outBlob.cbData > 0)
                        RtlZeroMemory(outBlob.pbData, (UIntPtr)outBlob.cbData);
                    LocalFree(outBlob.pbData);
                }
            }
        }

        public static bool TryHardenCurrentProcessDacl(Action<string, Exception>? onError = null, bool serviceStrictMode = false)
        {
            IntPtr pSd = IntPtr.Zero;
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    if (!identity.IsSystem)
                    {
                        var principal = new WindowsPrincipal(identity);
                        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
                            return false;
                    }
                }

                // Защищённый DACL (P):
                // - В режиме службы (SYSTEM): даже NT AUTHORITY\SYSTEM (SY) получает 0x00121401
                //   (Query + Synchronize + Terminate для SCM) БЕЗ VM_WRITE / VM_READ / CREATE_THREAD / WRITE_DAC,
                //   чтобы сторонние OEM-службы под SYSTEM без SeDebugPrivilege получали отказ при широком OpenProcess;
                //   Administrators (BA) получают только QueryLimited | Synchronize | ReadControl (0x00121000).
                // - В консольном dev-режиме: полный доступ SYSTEM + Administrators.
                string sddl = serviceStrictMode
                    ? "D:P(A;;0x00121401;;;SY)(A;;0x00121000;;;BA)"
                    : "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out pSd, out _))
                {
                    int err = Marshal.GetLastWin32Error();
                    onError?.Invoke("TryHardenCurrentProcessDacl(SDDL)", new InvalidOperationException($"Win32={err}"));
                    return false;
                }

                if (!SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, pSd))
                {
                    int err = Marshal.GetLastWin32Error();
                    onError?.Invoke("TryHardenCurrentProcessDacl(SetKernelObjectSecurity)", new InvalidOperationException($"Win32={err}"));
                    return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                onError?.Invoke("TryHardenCurrentProcessDacl", ex);
                return false;
            }
            finally
            {
                if (pSd != IntPtr.Zero)
                    LocalFree(pSd);
            }
        }

        public static SelfProcessIdentity QuerySelfParentIdentity(Action<string, Exception>? onError = null)
        {
            int selfPid = Environment.ProcessId;
            DateTime selfStartUtc = DateTime.UtcNow;
            int selfParentPid = 0;
            DateTime? selfParentStartUtc = null;

            try
            {
                IntPtr hSelf = GetCurrentProcess();
                if (GetProcessTimes(hSelf, out FILETIME selfCreation, out _, out _, out _))
                    selfStartUtc = selfCreation.ToDateTimeUtc();

                var pbi = new PROCESS_BASIC_INFORMATION();
                int status = NtQueryInformationProcess(
                    hSelf,
                    0,
                    ref pbi,
                    (uint)Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(),
                    out _);

                if (status == 0)
                {
                    long ppid = pbi.InheritedFromUniqueProcessId.ToInt64();
                    if (ppid > 4 && ppid <= int.MaxValue)
                    {
                        selfParentPid = (int)ppid;
                        IntPtr hParent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, selfParentPid);
                        if (hParent != IntPtr.Zero)
                        {
                            try
                            {
                                if (GetProcessTimes(hParent, out FILETIME parentCreation, out _, out _, out _))
                                    selfParentStartUtc = parentCreation.ToDateTimeUtc();
                            }
                            finally
                            {
                                CloseHandle(hParent);
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                onError?.Invoke("InitializeSelfParentIdentity", ex);
            }

            return new SelfProcessIdentity(selfPid, selfStartUtc, selfParentPid, selfParentStartUtc);
        }

        public static bool TryQueryProcessImagePath(
            IntPtr hProcess,
            out string normalizedPath,
            Action<string, Exception>? onError = null)
        {
            normalizedPath = "";
            char[] buffer = new char[1024];
            uint size = (uint)buffer.Length;

            if (!QueryFullProcessImageNameW(hProcess, 0, buffer, ref size))
            {
                if (Marshal.GetLastWin32Error() == ERROR_INSUFFICIENT_BUFFER)
                {
                    buffer = new char[32768];
                    size = (uint)buffer.Length;
                    if (!QueryFullProcessImageNameW(hProcess, 0, buffer, ref size))
                        return false;
                }
                else
                {
                    return false;
                }
            }

            if (size == 0) return false;

            string rawPath = new string(buffer, 0, (int)size);
            try
            {
                normalizedPath = Path.GetFullPath(rawPath);
                return true;
            }
            catch (Exception ex)
            {
                onError?.Invoke($"TryQueryProcessImagePath ({rawPath})", ex);
                return false;
            }
        }

        public static bool TryVerifySafeHandleIdentity(
            SafeProcessHandle hProcess,
            DateTime? expectedStartTimeUtc,
            string? expectedImagePath,
            bool allowMissingPathMismatch,
            Func<string, bool> isCoreSystemDir,
            out DateTime actualStartUtc,
            out string actualImagePath,
            Action<string, Exception>? onError = null)
        {
            actualStartUtc = default;
            actualImagePath = "";
            if (hProcess.IsInvalid || hProcess.IsClosed)
                return false;

            bool addedRef = false;
            try
            {
                hProcess.DangerousAddRef(ref addedRef);
                return TryVerifyHandleIdentity(
                    hProcess.DangerousGetHandle(),
                    expectedStartTimeUtc,
                    expectedImagePath,
                    allowMissingPathMismatch,
                    isCoreSystemDir,
                    out actualStartUtc,
                    out actualImagePath,
                    onError);
            }
            finally
            {
                if (addedRef)
                    hProcess.DangerousRelease();
            }
        }

        public static bool TryVerifyHandleIdentity(
            IntPtr hProcess,
            DateTime? expectedStartTimeUtc,
            string? expectedImagePath,
            bool allowMissingPathMismatch,
            Func<string, bool> isCoreSystemDir,
            out DateTime actualStartUtc,
            out string actualImagePath,
            Action<string, Exception>? onError = null)
        {
            actualStartUtc = default;
            actualImagePath = "";

            if (!GetProcessTimes(hProcess, out FILETIME creationTime, out _, out _, out _))
                return false;

            actualStartUtc = creationTime.ToDateTimeUtc();

            if (expectedStartTimeUtc.HasValue &&
                Math.Abs((actualStartUtc - expectedStartTimeUtc.Value).TotalMilliseconds) > 50)
            {
                return false;
            }

            if (!TryQueryProcessImagePath(hProcess, out actualImagePath, onError))
                return false;

            if (!string.IsNullOrWhiteSpace(expectedImagePath))
            {
                string normalizedExpected;
                try
                {
                    normalizedExpected = Path.GetFullPath(expectedImagePath);
                }
                catch (Exception ex)
                {
                    onError?.Invoke($"TryVerifyHandleIdentity ({expectedImagePath})", ex);
                    return false;
                }

                if (!string.Equals(actualImagePath, normalizedExpected, StringComparison.OrdinalIgnoreCase))
                {
                    if (!allowMissingPathMismatch || isCoreSystemDir(actualImagePath))
                        return false;
                }
            }

            return true;
        }

        public static bool TryGetVerifiedLiveProcessStartTimeUtc(
            int pid,
            string expectedImagePath,
            bool allowMissingPathMismatch,
            Func<string, bool> isCoreSystemDir,
            out DateTime startTimeUtc,
            Action<string, Exception>? onError = null)
        {
            startTimeUtc = default;
            if (pid <= 4) return false;

            IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero) return false;

            try
            {
                return TryVerifyHandleIdentity(
                    hProcess,
                    expectedStartTimeUtc: null,
                    expectedImagePath,
                    allowMissingPathMismatch,
                    isCoreSystemDir,
                    out startTimeUtc,
                    out _,
                    onError);
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        /// <summary>
        /// Запрашивает фактический путь образа и время старта живого процесса по PID
        /// (используется источниками телеметрии, которые отдают только PID, например ETW).
        /// </summary>
        public static bool TryQueryLiveProcessImageAndStartTime(
            int pid,
            out string imagePath,
            out DateTime startTimeUtc,
            Action<string, Exception>? onError = null)
        {
            imagePath = "";
            startTimeUtc = default;
            if (pid <= 4) return false;

            IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero) return false;

            try
            {
                if (!GetProcessTimes(hProcess, out FILETIME creationTime, out _, out _, out _))
                    return false;

                startTimeUtc = creationTime.ToDateTimeUtc();
                return TryQueryProcessImagePath(hProcess, out imagePath, onError);
            }
            catch (Exception ex)
            {
                onError?.Invoke($"TryQueryLiveProcessImageAndStartTime (PID={pid})", ex);
                return false;
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        public static bool TryGetProcessParentPid(int pid, out int parentPid)
        {
            parentPid = 0;
            if (pid <= 4)
                return false;

            IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero)
                return false;

            try
            {
                var pbi = new PROCESS_BASIC_INFORMATION();
                int status = NtQueryInformationProcess(
                    hProcess,
                    0,
                    ref pbi,
                    (uint)Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(),
                    out _);

                if (status != 0)
                    return false;

                long ppid = pbi.InheritedFromUniqueProcessId.ToInt64();
                if (ppid <= 4 || ppid > int.MaxValue)
                    return false;

                parentPid = (int)ppid;
                return true;
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        /// <summary>
        /// Надёжная проверка живости процесса по дескриптору с правом SYNCHRONIZE через WaitForSingleObject(0):
        /// не путает код возврата 259 (STILL_ACTIVE) с живым процессом.
        /// </summary>
        public static bool IsHandleProcessAlive(IntPtr hProcess)
        {
            if (hProcess == IntPtr.Zero)
                return false;

            uint waitResult = WaitForSingleObject(hProcess, 0);
            if (waitResult == WAIT_TIMEOUT)
                return true;
            if (waitResult == WAIT_OBJECT_0)
                return false;

            // Fallback только если у дескриптора не было права SYNCHRONIZE.
            return GetExitCodeProcess(hProcess, out uint exitCode) && exitCode == STILL_ACTIVE;
        }

        public static bool IsProcessAliveVerified(
            int pid,
            DateTime expectedStartTimeUtc,
            string expectedImagePath,
            bool fileMissingOnDisk,
            Func<string, bool> isCoreSystemDir,
            Action<string, Exception>? onError = null)
        {
            if (pid <= 4)
                return false;

            IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
            if (hProcess == IntPtr.Zero)
                hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero)
                return false;

            try
            {
                if (!IsHandleProcessAlive(hProcess))
                    return false;

                return TryVerifyHandleIdentity(
                    hProcess,
                    expectedStartTimeUtc,
                    expectedImagePath,
                    fileMissingOnDisk,
                    isCoreSystemDir,
                    out _,
                    out _,
                    onError);
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        /// <summary>
        /// Возвращает все живые дочерние процессы (рекурсивно, от листьев к корню) для указанного родителя
        /// с проверкой StartTimeUtc >= rootStartUtc - 500ms против PID-reuse.
        /// </summary>
        public static List<(int Pid, DateTime StartTimeUtc, string ImagePath)> GetDescendantProcessesBottomUp(
            int rootPid,
            DateTime rootStartUtc,
            Action<string, Exception>? onError = null)
        {
            var result = new List<(int Pid, DateTime StartTimeUtc, string ImagePath)>();
            if (rootPid <= 4)
                return result;

            var childrenByParent = new Dictionary<int, List<int>>();
            IntPtr hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap == IntPtr.Zero || hSnap == new IntPtr(-1))
                return result;

            try
            {
                var pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
                if (Process32FirstW(hSnap, ref pe))
                {
                    do
                    {
                        int pid = unchecked((int)pe.th32ProcessID);
                        int ppid = unchecked((int)pe.th32ParentProcessID);
                        if (pid > 4 && ppid > 4 && pid != ppid)
                        {
                            if (!childrenByParent.TryGetValue(ppid, out List<int>? list))
                            {
                                list = new List<int>(4);
                                childrenByParent[ppid] = list;
                            }
                            list.Add(pid);
                        }
                    } while (Process32NextW(hSnap, ref pe));
                }
            }
            finally
            {
                CloseHandle(hSnap);
            }

            var visited = new HashSet<int> { rootPid };
            var bfsOrder = new List<(int Pid, DateTime StartTimeUtc, string ImagePath)>();
            var queue = new Queue<(int Pid, DateTime MinStartUtc)>();
            queue.Enqueue((rootPid, rootStartUtc.AddMilliseconds(-500)));

            while (queue.Count > 0 && bfsOrder.Count < 128)
            {
                var (curPid, minStartUtc) = queue.Dequeue();
                if (!childrenByParent.TryGetValue(curPid, out List<int>? directChildren))
                    continue;

                foreach (int childPid in directChildren)
                {
                    if (!visited.Add(childPid))
                        continue;

                    if (!TryQueryLiveProcessImageAndStartTime(childPid, out string childImg, out DateTime childStartUtc, onError))
                        continue;

                    if (childStartUtc < minStartUtc)
                        continue;

                    bfsOrder.Add((childPid, childStartUtc, childImg));
                    queue.Enqueue((childPid, childStartUtc.AddMilliseconds(-500)));
                }
            }

            // Возвращаем снизу вверх (сначала самые глубокие потомки).
            for (int i = bfsOrder.Count - 1; i >= 0; i--)
                result.Add(bfsOrder[i]);

            return result;
        }

        /// <summary>
        /// Проверяет через NtQuerySystemInformation(SystemProcessInformation), находятся ли все потоки
        /// процесса в состоянии Waiting (5) с причиной WaitReason == Suspended (5).
        /// Позволяет обнаружить внешнюю разморозку процесса (NtResumeProcess).
        /// </summary>
        public static bool TryCheckAllThreadsSuspended(int pid, out bool allSuspended)
        {
            allSuspended = false;
            if (pid <= 4 || IntPtr.Size != 8)
                return false;

            int bufferSize = 512 * 1024;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    int status = NtQuerySystemInformation(SystemProcessInformation, buffer, bufferSize, out int needed);
                    if (status == 0)
                        break;

                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;

                    if (status != STATUS_INFO_LENGTH_MISMATCH)
                        return false;

                    bufferSize = Math.Max(bufferSize * 2, needed + 65536);
                    if (bufferSize > 64 * 1024 * 1024)
                        return false;
                }

                if (buffer == IntPtr.Zero)
                    return false;

                // Смещения SYSTEM_PROCESS_INFORMATION и SYSTEM_THREAD_INFORMATION на Windows x64:
                // NextEntryOffset = 0 (uint), NumberOfThreads = 4 (uint), UniqueProcessId = 80 (IntPtr),
                // sizeof(SYSTEM_PROCESS_INFORMATION) = 256, sizeof(SYSTEM_THREAD_INFORMATION) = 80,
                // ThreadState offset in SYSTEM_THREAD_INFORMATION = 68 (uint, 5 = Waiting),
                // WaitReason offset in SYSTEM_THREAD_INFORMATION = 72 (uint, 5 = Suspended).
                const int OffsetNumberOfThreads = 4;
                const int OffsetUniqueProcessId = 80;
                const int SizeOfSystemProcessInfo64 = 256;
                const int SizeOfSystemThreadInfo64 = 80;
                const int OffsetThreadState = 68;
                const int OffsetWaitReason = 72;

                IntPtr current = buffer;
                while (true)
                {
                    uint nextOffset = (uint)Marshal.ReadInt32(current, 0);
                    long curPid = Marshal.ReadIntPtr(current, OffsetUniqueProcessId).ToInt64();
                    if (curPid == pid)
                    {
                        uint threadCount = (uint)Marshal.ReadInt32(current, OffsetNumberOfThreads);
                        if (threadCount == 0 || threadCount > 4096)
                            return false;

                        IntPtr threadBase = IntPtr.Add(current, SizeOfSystemProcessInfo64);
                        bool everySuspended = true;
                        for (uint i = 0; i < threadCount; i++)
                        {
                            IntPtr tPtr = IntPtr.Add(threadBase, (int)(i * SizeOfSystemThreadInfo64));
                            uint state = (uint)Marshal.ReadInt32(tPtr, OffsetThreadState);
                            uint waitReason = (uint)Marshal.ReadInt32(tPtr, OffsetWaitReason);
                            if (state != 5 || waitReason != 5)
                            {
                                everySuspended = false;
                                break;
                            }
                        }

                        allSuspended = everySuspended;
                        return true;
                    }

                    if (nextOffset == 0)
                        break;

                    current = IntPtr.Add(current, (int)nextOffset);
                }

                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
        }

        /// <summary>
        /// Возвращает PID процесса, слушающего указанный локальный TCP-порт на 127.0.0.1/0.0.0.0 или [::1]/[::].
        /// </summary>
        public static bool TryGetTcpListenerPid(int localPort, out int listenerPid)
        {
            listenerPid = 0;
            if (!TryGetLoopbackTcpListenerPids(localPort, checkIpv4: true, checkIpv6: true, out List<int> pids) || pids.Count == 0)
                return false;

            listenerPid = pids[0];
            return true;
        }

        /// <summary>
        /// Возвращает ВСЕ уникальные PID процессов, слушающих указанный локальный TCP-порт на loopback/wildcard адресах
        /// по выбранным стекам (IPv4 AF_INET и/или IPv6 AF_INET6). Закрывает Dual-Stack Split-Listener Bypass на localhost.
        /// </summary>
        public static bool TryGetLoopbackTcpListenerPids(
            int localPort,
            bool checkIpv4,
            bool checkIpv6,
            out List<int> listenerPids)
        {
            listenerPids = new List<int>();
            if (localPort <= 0 || localPort > 65535)
                return false;

            var unique = new HashSet<int>();
            if (checkIpv4)
                CollectTcpListenersInFamily(localPort, AF_INET, isIpv6: false, unique);

            if (checkIpv6)
            {
                const int AF_INET6 = 23;
                CollectTcpListenersInFamily(localPort, AF_INET6, isIpv6: true, unique);
            }

            if (unique.Count == 0)
                return false;

            listenerPids.AddRange(unique);
            return true;
        }

        private static void CollectTcpListenersInFamily(int localPort, int addressFamily, bool isIpv6, HashSet<int> results)
        {
            const uint ErrorInsufficientBuffer = 122;

            for (int attempt = 0; attempt < 3; attempt++)
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, addressFamily, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (size <= 0 || size > 16 * 1024 * 1024)
                    return;

                IntPtr tablePtr = Marshal.AllocHGlobal(size);
                try
                {
                    uint ret = GetExtendedTcpTable(tablePtr, ref size, false, addressFamily, TCP_TABLE_OWNER_PID_LISTENER, 0);
                    if (ret == ErrorInsufficientBuffer)
                        continue;
                    if (ret != 0)
                        return;

                    int rowCount = Marshal.ReadInt32(tablePtr);
                    IntPtr rowPtr = IntPtr.Add(tablePtr, 4);

                    if (!isIpv6)
                    {
                        int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                        for (int i = 0; i < rowCount; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                            rowPtr = IntPtr.Add(rowPtr, rowSize);

                            int port = ((int)(row.dwLocalPort & 0xFF) << 8) | (int)((row.dwLocalPort >> 8) & 0xFF);
                            if (port != localPort)
                                continue;

                            // 127.0.0.1 (0x0100007F) или 0.0.0.0 (0x00000000)
                            if (row.dwLocalAddr == 0x0100007Fu || row.dwLocalAddr == 0u)
                            {
                                int pid = unchecked((int)row.dwOwningPid);
                                if (pid > 0)
                                    results.Add(pid);
                            }
                        }
                    }
                    else
                    {
                        int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
                        for (int i = 0; i < rowCount; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                            rowPtr = IntPtr.Add(rowPtr, rowSize);

                            int port = ((int)(row.ucLocalPort & 0xFF) << 8) | (int)((row.ucLocalPort >> 8) & 0xFF);
                            if (port != localPort)
                                continue;

                            if (IsLoopbackOrAnyIpv6(row.ucLocalAddr))
                            {
                                int pid = unchecked((int)row.dwOwningPid);
                                if (pid > 0)
                                    results.Add(pid);
                            }
                        }
                    }

                    return;
                }
                finally
                {
                    Marshal.FreeHGlobal(tablePtr);
                }
            }
        }

        // Точный 56-байтный layout MIB_TCP6ROW_OWNER_PID из Windows SDK (tcpmib.h):
        // LocalAddr(16) + LocalScopeId(4) + LocalPort(4) + RemoteAddr(16) + RemoteScopeId(4) + RemotePort(4) + State(4) + OwningPid(4).
        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucLocalAddr;
            public uint dwLocalScopeId;
            public uint ucLocalPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucRemoteAddr;
            public uint dwRemoteScopeId;
            public uint dwRemotePort;
            public uint dwState;
            public uint dwOwningPid;
        }

        private static bool IsLoopbackOrAnyIpv6(byte[]? addr)
        {
            if (addr == null || addr.Length != 16)
                return false;

            bool allZeroFirst15 = true;
            for (int i = 0; i < 15; i++)
            {
                if (addr[i] != 0)
                {
                    allZeroFirst15 = false;
                    break;
                }
            }
            return allZeroFirst15 && (addr[15] == 0 || addr[15] == 1);
        }

        /// <summary>
        /// Принудительно разрывает все установленные IPv4 TCP-сессии указанного PID через SetTcpEntry(DELETE_TCB).
        /// </summary>
        public static int TerminateTcpConnectionsForPid(int pid)
        {
            if (pid <= 4)
                return 0;

            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (size <= 0 || size > 32 * 1024 * 1024)
                return 0;

            IntPtr tablePtr = Marshal.AllocHGlobal(size);
            int terminated = 0;
            try
            {
                uint ret = GetExtendedTcpTable(tablePtr, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret != 0)
                    return 0;

                int rowCount = Marshal.ReadInt32(tablePtr);
                int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                IntPtr rowPtr = IntPtr.Add(tablePtr, 4);

                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    if (unchecked((int)row.dwOwningPid) != pid || row.dwState != MIB_TCP_STATE_ESTAB)
                        continue;

                    var killRow = new MIB_TCPROW
                    {
                        dwState = MIB_TCP_STATE_DELETE_TCB,
                        dwLocalAddr = row.dwLocalAddr,
                        dwLocalPort = row.dwLocalPort,
                        dwRemoteAddr = row.dwRemoteAddr,
                        dwRemotePort = row.dwRemotePort
                    };

                    if (SetTcpEntry(ref killRow) == 0)
                        terminated++;
                }

                return terminated;
            }
            finally
            {
                Marshal.FreeHGlobal(tablePtr);
            }
        }
    }
}
