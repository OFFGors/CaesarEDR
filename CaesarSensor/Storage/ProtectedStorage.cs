using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace CaesarSensor.Storage
{
    /// <summary>
    /// Криптографический и ACL-фундамент защищённого хранения Caesar-EDR:
    /// - HKDF-SHA256 разделение доменов от единого DPAPI master-секрета (с ZeroMemory);
    /// - жёсткие NTFS ACL (только NT AUTHORITY\SYSTEM + BUILTIN\Administrators, без наследования);
    /// - атомарная запись файлов с предварительным применением ACL.
    /// </summary>
    internal static class ProtectedStorage
    {
        public const string DomainBaselineV3 = "baseline_v3";
        public const string DomainAllowlistV2 = "allowlist_v2";
        public const string DomainRevokedV1 = "revoked_v1";
        public const string DomainQuarantineManifestV1 = "quarantine_manifest_v1";
        public const string DomainOperatorFeedbackV1 = "operator_feedback_v1";

        private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);

        public static string ComputeDomainHmacHex(byte[] masterKey, string domain, ReadOnlySpan<byte> payload)
        {
            if (masterKey == null || masterKey.Length < 32)
                throw new ArgumentException("Master key must be at least 32 bytes.", nameof(masterKey));

            byte[] info = Encoding.UTF8.GetBytes($"caesar-edr-v1:{domain}");
            byte[] derivedKey = new byte[32];
            try
            {
                HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, derivedKey, salt: ReadOnlySpan<byte>.Empty, info: info);
                byte[] mac = HMACSHA256.HashData(derivedKey, payload);
                return Convert.ToHexString(mac);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derivedKey);
            }
        }

        public static bool FixedTimeHexEquals(string? expectedHex, string? actualHex)
        {
            if (string.IsNullOrWhiteSpace(expectedHex) || string.IsNullOrWhiteSpace(actualHex))
                return false;

            byte[] a = Encoding.ASCII.GetBytes(expectedHex.Trim().ToUpperInvariant());
            byte[] b = Encoding.ASCII.GetBytes(actualHex.Trim().ToUpperInvariant());
            return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
        }

        public static void EnsureRestrictedDirectory(string directoryPath, bool allowNonInheritedUsersTraverse = false)
        {
            if (string.IsNullOrWhiteSpace(directoryPath))
                return;

            Directory.CreateDirectory(directoryPath);
            ApplyRestrictedDirectoryAcl(directoryPath, allowNonInheritedUsersTraverse);
        }

        public static void ApplyRestrictedDirectoryAcl(string directoryPath, bool allowNonInheritedUsersTraverse = false)
        {
            if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
                return;

            try
            {
                var dirInfo = new DirectoryInfo(directoryPath);
                var security = new DirectorySecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new FileSystemAccessRule(
                    SystemSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(
                    AdminsSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                if (allowNonInheritedUsersTraverse)
                {
                    // Ненаследуемый RX только на корневой контейнер, чтобы не-elevated Explorer.exe
                    // мог разрешить ярлык Desktop -> bin\Tui\CaesarTui.exe, не получая доступа к подпапкам/файлам.
                    security.AddAccessRule(new FileSystemAccessRule(
                        UsersSid,
                        FileSystemRights.ReadAndExecute,
                        InheritanceFlags.None,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                }
                dirInfo.SetAccessControl(security);
            }
            catch (UnauthorizedAccessException)
            {
                // В неадминистративном dev-запуске установка владельца/защищённого ACL недоступна.
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORAGE-ACL-WARN] Не удалось применить защищённый ACL на каталог {directoryPath}: {ex.Message}");
            }
        }

        public static void ApplyRestrictedFileAcl(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return;

            try
            {
                var fileInfo = new FileInfo(filePath);
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new FileSystemAccessRule(
                    SystemSid,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(
                    AdminsSid,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));
                fileInfo.SetAccessControl(security);
            }
            catch (UnauthorizedAccessException)
            {
                // В неадминистративном dev-запуске смена ACL может быть недоступна.
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[STORAGE-ACL-WARN] Не удалось применить защищённый ACL на файл {filePath}: {ex.Message}");
            }
        }

        public static void WriteAllBytesAtomicRestricted(string path, byte[] data)
        {
            string fullPath = Path.GetFullPath(path);
            string? dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            string tempPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllBytes(tempPath, data);
                ApplyRestrictedFileAcl(tempPath);
                File.Move(tempPath, fullPath, overwrite: true);
                ApplyRestrictedFileAcl(fullPath);
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try
                    {
                        File.Delete(tempPath);
                    }
                    catch (Exception delEx)
                    {
                        Console.Error.WriteLine($"[STORAGE-WARN] Не удалось удалить временный файл {tempPath}: {delEx.Message}");
                    }
                }
            }
        }
    }
}
