using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CaesarSensor.Trust
{
    public enum SignatureRevocationStatus : byte
    {
        Unknown = 0,
        Valid = 1,
        Revoked = 2,
        RevocationCheckFailed = 3
    }

    public readonly record struct SignatureInfo(
        string TrustTier,
        string SignerSubject,
        string SignerThumbprint,
        bool IsCatalogSigned,
        SignatureRevocationStatus RevocationStatus = SignatureRevocationStatus.Unknown)
    {
        public static readonly SignatureInfo Unsigned = new("Unsigned", "", "", false, SignatureRevocationStatus.Unknown);
        public bool IsSigned => TrustTier != "Unsigned" && RevocationStatus != SignatureRevocationStatus.Revoked;
    }

    public static class SignatureVerifier
    {
        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern uint WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(
            IntPtr pProvData,
            uint idxSigner,
            [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner,
            uint idxCounterSigner);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern IntPtr WTHelperGetProvCertFromChain(
            IntPtr pSgnr,
            uint idxCert);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(
            out IntPtr phCatAdmin,
            IntPtr pgSubsystem,
            string? pwszHashAlgorithm,
            IntPtr pStrongHashPolicy,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(
            IntPtr hCatAdmin,
            SafeFileHandle hFile,
            ref uint pcbHash,
            [Out] byte[]? pbHash,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
            IntPtr hCatAdmin,
            byte[] pbHash,
            uint cbHash,
            uint dwFlags,
            ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(
            IntPtr hCatAdmin,
            IntPtr hCatInfo,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATCatalogInfoFromContext(
            IntPtr hCatInfo,
            ref CATALOG_INFO psCatInfo,
            uint dwFlags);

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_WHOLECHAIN = 1;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00000004;
        private const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;

        private const string OidEnhancedKeyUsage = "2.5.29.37";
        private const string OidCodeSigning = "1.3.6.1.5.5.7.3.3";
        private const string OidWindowsSystemComponentVerification = "1.3.6.1.4.1.311.10.3.6";
        private const string OidLifetimeSigning = "1.3.6.1.4.1.311.10.3.13";

        private const uint CERT_E_REVOKED = 0x800B010C;
        private const uint CRYPT_E_REVOKED = 0x80092010;
        private const uint CERT_E_REVOCATION_FAILURE = 0x800B010E;
        private const uint CRYPT_E_NO_REVOCATION_CHECK = 0x80092012;
        private const uint CRYPT_E_REVOCATION_OFFLINE = 0x80092013;

        private const int ERROR_INVALID_HANDLE = 6;
        private const int RPC_S_MIN = 1700;
        private const int RPC_S_MAX = 1799;

        private const int MaxChainDepth = 32;
        private const int MaxPooledCatAdminHandles = 8;

        private static readonly Regex MicrosoftOrgRdnRegex = new(
            @"(?:^|,\s*)O=(?:""Microsoft Corporation""|Microsoft Corporation)(?:,|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex MicrosoftRootCnRegex = new(
            @"(?:^|,\s*)CN=""?Microsoft[^"",]*(?:Root|Authority)[^"",]*""?(?:,|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly HashSet<string> KnownMicrosoftRootThumbprints = new(StringComparer.OrdinalIgnoreCase)
        {
            "A43489159A520F0D93D032CCAF37E7FE20A8B419", // Microsoft Root Authority (1997)
            "CDD4EEAE6000AC7F40C3802C171E30148030C072", // Microsoft Root Certificate Authority (2001)
            "3B1EFD3A66EA28B16697394703A72CA340A05BD5", // Microsoft Root Certificate Authority 2010
            "8F43288AD272F3103B6FB1428485EA3014C0BCFE", // Microsoft Root Certificate Authority 2011
            "8FBE4D070EF8AB1BCCAF2A9D5CCAE7282A2C66B3", // Microsoft Code Verification Root
            "F77DC5FDC4E89A1B7764A7F51DA0CCBF87609A6D"  // Microsoft Identity Verification Root CA 2020
        };

        private static readonly ConcurrentBag<SafeCatAdminHandle> Sha256CatAdminPool = new();
        private static readonly ConcurrentBag<SafeCatAdminHandle> Sha1CatAdminPool = new();

        private sealed class SafeCatAdminHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            public SafeCatAdminHandle(IntPtr handle) : base(ownsHandle: true)
            {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle()
            {
                return CryptCATAdminReleaseContext(handle, 0);
            }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 8)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 8)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 8)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 8)]
        private struct CRYPT_PROVIDER_CERT_HEADER
        {
            public uint cbStruct;
            public IntPtr pCert;
            public int fCommercial;
            public int fTrustedRoot;
            public int fSelfSigned;
            public int fTestCert;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        public static bool Verify(string filePath) => InspectSignature(filePath).IsSigned;

        public static string GetTrustTier(string filePath) => InspectSignature(filePath).TrustTier;

        /// <summary>
        /// Криптографически проверяет встроенную или каталожную подпись (SHA-256 с fallback на SHA-1)
        /// через WinVerifyTrust без блокирующего онлайн-запроса X509Chain, сохраняя корректную работу
        /// с Authenticode timestamps (RFC 3161) и извлекая подписанта напрямую из состояния WinTrust.
        /// </summary>
        public static SignatureInfo InspectSignature(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return SignatureInfo.Unsigned;

            if (TryVerifyEmbeddedFileAndExtract(filePath, out SignatureInfo embeddedInfo))
                return embeddedInfo;

            if (embeddedInfo.RevocationStatus == SignatureRevocationStatus.Revoked)
                return embeddedInfo;

            if (TryVerifyViaCatalog(filePath, out SignatureInfo catalogInfo))
                return catalogInfo;

            if (catalogInfo.RevocationStatus == SignatureRevocationStatus.Revoked)
                return catalogInfo;

            return SignatureInfo.Unsigned;
        }

        private static bool TryVerifyEmbeddedFileAndExtract(string targetFilePath, out SignatureInfo info)
        {
            uint status = VerifyFileWithWholeChain(targetFilePath, out info);
            return InterpretVerifyStatus(status, ref info);
        }

        private static bool InterpretVerifyStatus(uint status, ref SignatureInfo info)
        {
            if (status == 0 && info.IsSigned)
                return true;

            if (status == CERT_E_REVOKED || status == CRYPT_E_REVOKED)
            {
                info = new SignatureInfo("Unsigned", info.SignerSubject, info.SignerThumbprint, info.IsCatalogSigned, SignatureRevocationStatus.Revoked);
                return false;
            }

            if ((status == CERT_E_REVOCATION_FAILURE ||
                 status == CRYPT_E_NO_REVOCATION_CHECK ||
                 status == CRYPT_E_REVOCATION_OFFLINE) &&
                info.IsSigned &&
                info.RevocationStatus == SignatureRevocationStatus.RevocationCheckFailed)
            {
                return true;
            }

            info = SignatureInfo.Unsigned;
            return false;
        }

        private static uint VerifyFileWithWholeChain(string filePath, out SignatureInfo info)
        {
            info = SignatureInfo.Unsigned;
            IntPtr filePathPtr = IntPtr.Zero;
            IntPtr fileInfoPtr = IntPtr.Zero;

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_FILE,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            try
            {
                filePathPtr = Marshal.StringToCoTaskMemUni(filePath);

                var fileInfo = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                    pcwszFilePath = filePathPtr,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };

                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);
                trustData.pFile = fileInfoPtr;

                uint status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref trustData);
                if (trustData.hWVTStateData != IntPtr.Zero &&
                    (status == 0 ||
                     status == CERT_E_REVOKED ||
                     status == CRYPT_E_REVOKED ||
                     status == CERT_E_REVOCATION_FAILURE ||
                     status == CRYPT_E_NO_REVOCATION_CHECK ||
                     status == CRYPT_E_REVOCATION_OFFLINE))
                {
                    SignatureRevocationStatus revStatus = status == 0
                        ? SignatureRevocationStatus.Valid
                        : ((status == CERT_E_REVOKED || status == CRYPT_E_REVOKED)
                            ? SignatureRevocationStatus.Revoked
                            : SignatureRevocationStatus.RevocationCheckFailed);

                    info = ExtractSignerFromStateData(trustData.hWVTStateData, isCatalogSigned: false, revStatus);
                }

                return status;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[SIGVER-WARN] VerifyFileWithWholeChain ({filePath}): {ex.Message}");
                info = SignatureInfo.Unsigned;
                return uint.MaxValue;
            }
            finally
            {
                if (trustData.hWVTStateData != IntPtr.Zero)
                {
                    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
                    try
                    {
                        WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref trustData);
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"[SIGVER-WARN] WinVerifyTrust(CLOSE) ({filePath}): {ex.Message}");
                    }
                }

                if (fileInfoPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(fileInfoPtr);

                if (filePathPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(filePathPtr);
            }
        }

        private static bool TryVerifyCatalogMemberWithHandle(
            string catalogFilePath,
            string memberFilePath,
            SafeFileHandle memberFileHandle,
            byte[] calculatedHash,
            uint hashSize,
            IntPtr hCatAdmin,
            out SignatureInfo info)
        {
            info = SignatureInfo.Unsigned;
            IntPtr catalogPathPtr = IntPtr.Zero;
            IntPtr memberPathPtr = IntPtr.Zero;
            IntPtr memberTagPtr = IntPtr.Zero;
            IntPtr hashBufPtr = IntPtr.Zero;
            IntPtr catInfoPtr = IntPtr.Zero;
            bool memberRefAdded = false;

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_CATALOG,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            try
            {
                memberFileHandle.DangerousAddRef(ref memberRefAdded);

                string memberTag = Convert.ToHexString(calculatedHash, 0, (int)hashSize);
                catalogPathPtr = Marshal.StringToCoTaskMemUni(catalogFilePath);
                memberPathPtr = Marshal.StringToCoTaskMemUni(memberFilePath);
                memberTagPtr = Marshal.StringToCoTaskMemUni(memberTag);
                hashBufPtr = Marshal.AllocHGlobal((int)hashSize);
                Marshal.Copy(calculatedHash, 0, hashBufPtr, (int)hashSize);

                var catInfo = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = catalogPathPtr,
                    pcwszMemberTag = memberTagPtr,
                    pcwszMemberFilePath = memberPathPtr,
                    hMemberFile = memberFileHandle.DangerousGetHandle(),
                    pbCalculatedFileHash = hashBufPtr,
                    cbCalculatedFileHash = hashSize,
                    pcCatalogContext = IntPtr.Zero,
                    hCatAdmin = hCatAdmin
                };

                catInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                Marshal.StructureToPtr(catInfo, catInfoPtr, fDeleteOld: false);
                trustData.pFile = catInfoPtr;

                uint status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref trustData);
                if (trustData.hWVTStateData != IntPtr.Zero &&
                    (status == 0 ||
                     status == CERT_E_REVOKED ||
                     status == CRYPT_E_REVOKED ||
                     status == CERT_E_REVOCATION_FAILURE ||
                     status == CRYPT_E_NO_REVOCATION_CHECK ||
                     status == CRYPT_E_REVOCATION_OFFLINE))
                {
                    SignatureRevocationStatus revStatus = status == 0
                        ? SignatureRevocationStatus.Valid
                        : ((status == CERT_E_REVOKED || status == CRYPT_E_REVOKED)
                            ? SignatureRevocationStatus.Revoked
                            : SignatureRevocationStatus.RevocationCheckFailed);

                    info = ExtractSignerFromStateData(trustData.hWVTStateData, isCatalogSigned: true, revStatus);
                }

                return InterpretVerifyStatus(status, ref info);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[SIGVER-WARN] TryVerifyCatalogMemberWithHandle ({memberFilePath}): {ex.Message}");
                info = SignatureInfo.Unsigned;
                return false;
            }
            finally
            {
                if (trustData.hWVTStateData != IntPtr.Zero)
                {
                    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
                    try
                    {
                        WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref trustData);
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"[SIGVER-WARN] WinVerifyTrust(CLOSE/CAT) ({memberFilePath}): {ex.Message}");
                    }
                }

                if (catInfoPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(catInfoPtr);
                if (hashBufPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(hashBufPtr);
                if (memberTagPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(memberTagPtr);
                if (memberPathPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(memberPathPtr);
                if (catalogPathPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(catalogPathPtr);
                if (memberRefAdded)
                    memberFileHandle.DangerousRelease();
            }
        }

        private static SignatureInfo ExtractSignerFromStateData(
            IntPtr hWvtStateData,
            bool isCatalogSigned,
            SignatureRevocationStatus revocationStatus)
        {
            try
            {
                IntPtr pProvData = WTHelperProvDataFromStateData(hWvtStateData);
                if (pProvData == IntPtr.Zero)
                    return SignatureInfo.Unsigned;

                IntPtr pSigner = WTHelperGetProvSignerFromChain(pProvData, idxSigner: 0, fCounterSigner: false, idxCounterSigner: 0);
                if (pSigner == IntPtr.Zero)
                    return SignatureInfo.Unsigned;

                IntPtr pLeafCertInfo = WTHelperGetProvCertFromChain(pSigner, idxCert: 0);
                if (pLeafCertInfo == IntPtr.Zero)
                    return SignatureInfo.Unsigned;

                var leafHeader = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT_HEADER>(pLeafCertInfo);
                if (leafHeader.pCert == IntPtr.Zero)
                    return SignatureInfo.Unsigned;

                CRYPT_PROVIDER_CERT_HEADER rootHeader = leafHeader;
                for (uint idx = 1; idx < MaxChainDepth; idx++)
                {
                    IntPtr pNextCertInfo = WTHelperGetProvCertFromChain(pSigner, idx);
                    if (pNextCertInfo == IntPtr.Zero)
                        break;

                    var candidate = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT_HEADER>(pNextCertInfo);
                    if (candidate.pCert != IntPtr.Zero)
                        rootHeader = candidate;
                }

                using var leafCert = new X509Certificate2(leafHeader.pCert);
                using var rootCert = rootHeader.pCert == leafHeader.pCert
                    ? new X509Certificate2(leafHeader.pCert)
                    : new X509Certificate2(rootHeader.pCert);

                bool leafIsTestCert = leafHeader.fTestCert != 0;
                bool rootIsTrusted = rootHeader.fTrustedRoot != 0;
                string leafSubject = leafCert.Subject ?? "";
                string leafThumbprint = leafCert.Thumbprint ?? "";

                if (revocationStatus == SignatureRevocationStatus.Revoked)
                {
                    return new SignatureInfo("Unsigned", leafSubject, leafThumbprint, isCatalogSigned, SignatureRevocationStatus.Revoked);
                }

                // Для ненулевых (офлайн) статусов требуем подтверждённый доверенный корень и валидный Code Signing EKU.
                if (!rootIsTrusted || leafIsTestCert || !HasValidCodeSigningEku(leafCert))
                {
                    return SignatureInfo.Unsigned;
                }

                string trustTier = IsVerifiedMicrosoftChain(leafSubject, rootCert, rootIsTrusted, leafIsTestCert)
                    ? "Microsoft"
                    : "ThirdParty";

                return new SignatureInfo(trustTier, leafSubject, leafThumbprint, isCatalogSigned, revocationStatus);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[SIGVER-WARN] ExtractSignerFromStateData: {ex.Message}");
                return SignatureInfo.Unsigned;
            }
        }

        private static bool HasValidCodeSigningEku(X509Certificate2 cert)
        {
            X509EnhancedKeyUsageExtension? ekuExt = null;
            foreach (X509Extension ext in cert.Extensions)
            {
                if (ext is X509EnhancedKeyUsageExtension typed)
                {
                    ekuExt = typed;
                    break;
                }
                if (string.Equals(ext.Oid?.Value, OidEnhancedKeyUsage, StringComparison.Ordinal))
                {
                    ekuExt = new X509EnhancedKeyUsageExtension(ext, ext.Critical);
                    break;
                }
            }

            // Если расширение EKU не задано вовсе (устаревшие сертификаты без ограничений EKU) — допускаем,
            // но если EKU присутствует, в нём обязан быть OID Code Signing / Windows System Component.
            if (ekuExt == null || ekuExt.EnhancedKeyUsages.Count == 0)
                return true;

            foreach (System.Security.Cryptography.Oid oid in ekuExt.EnhancedKeyUsages)
            {
                string? val = oid.Value;
                if (string.Equals(val, OidCodeSigning, StringComparison.Ordinal) ||
                    string.Equals(val, OidWindowsSystemComponentVerification, StringComparison.Ordinal) ||
                    string.Equals(val, OidLifetimeSigning, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsVerifiedMicrosoftChain(
            string leafSubject,
            X509Certificate2 rootCert,
            bool rootIsTrusted,
            bool leafIsTestCert)
        {
            if (!rootIsTrusted || leafIsTestCert)
                return false;

            if (!MicrosoftOrgRdnRegex.IsMatch(leafSubject))
                return false;

            string rootSubject = rootCert.Subject ?? "";
            if (rootSubject.Contains("Testing", StringComparison.OrdinalIgnoreCase) ||
                rootSubject.Contains("Test Root", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string rootThumbprint = rootCert.Thumbprint ?? "";
            if (!string.IsNullOrEmpty(rootThumbprint) && KnownMicrosoftRootThumbprints.Contains(rootThumbprint))
                return true;

            return MicrosoftOrgRdnRegex.IsMatch(rootSubject) && MicrosoftRootCnRegex.IsMatch(rootSubject);
        }

        private static bool TryVerifyViaCatalog(string filePath, out SignatureInfo info)
        {
            info = SignatureInfo.Unsigned;
            try
            {
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

                if (TryVerifyCatalogWithAlgorithm(fs, filePath, "SHA256", Sha256CatAdminPool, out info))
                    return true;

                if (info.RevocationStatus == SignatureRevocationStatus.Revoked)
                    return false;

                // Каталоги Windows 10/11 используют SHA-256; устаревший второй прогон SHA-1 сохраняем только
                // для системных/программных директорий, чтобы не замедлять горячий путь в user-space.
                if (Detection.PathAndNetworkClassifier.IsUnderWindowsOrProgramFiles(filePath))
                {
                    if (fs.CanSeek)
                        fs.Position = 0;

                    if (TryVerifyCatalogWithAlgorithm(fs, filePath, "SHA1", Sha1CatAdminPool, out info))
                        return true;
                }

                return false;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[SIGVER-WARN] TryVerifyViaCatalog ({filePath}): {ex.Message}");
                return false;
            }
        }

        private static bool TryVerifyCatalogWithAlgorithm(
            FileStream fs,
            string memberFilePath,
            string hashAlgorithm,
            ConcurrentBag<SafeCatAdminHandle> pool,
            out SignatureInfo info)
        {
            info = SignatureInfo.Unsigned;
            SafeCatAdminHandle? catAdmin = RentCatAdminHandle(hashAlgorithm, pool);
            if (catAdmin == null)
                return false;

            bool handleHealthy = true;
            IntPtr hCatInfo = IntPtr.Zero;
            bool addedRef = false;

            try
            {
                catAdmin.DangerousAddRef(ref addedRef);
                IntPtr hCatAdmin = catAdmin.DangerousGetHandle();

                uint hashSize = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref hashSize, null, 0) &&
                    hashSize == 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_INVALID_HANDLE || (err >= RPC_S_MIN && err <= RPC_S_MAX))
                        handleHealthy = false;
                    return false;
                }

                if (hashSize == 0)
                    return false;

                byte[] hash = new byte[hashSize];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref hashSize, hash, 0))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_INVALID_HANDLE || (err >= RPC_S_MIN && err <= RPC_S_MAX))
                        handleHealthy = false;
                    return false;
                }

                IntPtr hPrevCat = IntPtr.Zero;
                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref hPrevCat);
                while (hCatInfo != IntPtr.Zero)
                {
                    var catInfo = new CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>()
                    };

                    if (CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) &&
                        !string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                    {
                        if (TryVerifyCatalogMemberWithHandle(
                                catInfo.wszCatalogFile,
                                memberFilePath,
                                fs.SafeFileHandle,
                                hash,
                                hashSize,
                                hCatAdmin,
                                out info))
                        {
                            return true;
                        }

                        if (info.RevocationStatus == SignatureRevocationStatus.Revoked)
                            return false;
                    }

                    hPrevCat = hCatInfo;
                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref hPrevCat);
                }

                return false;
            }
            catch (Exception ex)
            {
                handleHealthy = false;
                Console.Error.WriteLine($"[SIGVER-WARN] TryVerifyCatalogWithAlgorithm ({hashAlgorithm}): {ex.Message}");
                return false;
            }
            finally
            {
                if (hCatInfo != IntPtr.Zero && addedRef)
                {
                    CryptCATAdminReleaseCatalogContext(catAdmin.DangerousGetHandle(), hCatInfo, 0);
                }

                if (addedRef)
                    catAdmin.DangerousRelease();

                ReturnCatAdminHandle(catAdmin, pool, handleHealthy);
            }
        }

        private static SafeCatAdminHandle? RentCatAdminHandle(string hashAlgorithm, ConcurrentBag<SafeCatAdminHandle> pool)
        {
            while (pool.TryTake(out var existing))
            {
                if (!existing.IsInvalid && !existing.IsClosed)
                    return existing;

                existing.Dispose();
            }

            if (!CryptCATAdminAcquireContext2(out IntPtr rawHandle, IntPtr.Zero, hashAlgorithm, IntPtr.Zero, 0) ||
                rawHandle == IntPtr.Zero)
            {
                return null;
            }

            return new SafeCatAdminHandle(rawHandle);
        }

        private static void ReturnCatAdminHandle(
            SafeCatAdminHandle handle,
            ConcurrentBag<SafeCatAdminHandle> pool,
            bool healthy)
        {
            if (!healthy || handle.IsInvalid || handle.IsClosed || pool.Count >= MaxPooledCatAdminHandles)
            {
                handle.Dispose();
                return;
            }

            pool.Add(handle);
        }
    }
}
