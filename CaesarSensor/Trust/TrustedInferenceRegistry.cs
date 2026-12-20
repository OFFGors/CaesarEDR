using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using CaesarSensor.Diagnostics;
using CaesarSensor.Native;
using CaesarSensor.Storage;

namespace CaesarSensor.Trust
{
    /// <summary>
    /// Реестр локальных бинарников инференса (Ollama / llama-server), подтверждённых строго по
    /// (канонический путь + отсутствие reparse-пойнтов + валидная подпись издателя Ollama Inc. + SHA-256).
    /// </summary>
    internal sealed class TrustedInferenceRegistry
    {
        private const int MaxTrustedEntries = 16;

        // Пиннинг издателя официального сертификата Ollama Inc. (CN=Ollama Inc. / O=Ollama Inc.)
        private static readonly Regex PinnedOllamaSignerRegex = new(
            @"(?:^|,\s*)(?:CN|O)\s*=\s*""?Ollama Inc\.?""?(?:\s*,|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        // Привязка доверия к конкретному каноническому пути: NormalizedFullPath -> SHA-256.
        private readonly ConcurrentDictionary<string, string> _trustedShaByPath = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _knownInstallBinaryPaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly object _rescanLock = new();
        private long _lastRescanTicks;
        private ISensorOutput? _lastOutput;

        public int Count => _trustedShaByPath.Count;

        public void Initialize(ISensorOutput output)
        {
            _lastOutput = output;
            System.Threading.Interlocked.Exchange(ref _lastRescanTicks, DateTime.UtcNow.Ticks);
            lock (_rescanLock)
            {
                InitializeLocked(output);
            }
        }

        private void TryLazyRescanIfNeeded()
        {
            if (!_trustedShaByPath.IsEmpty && _knownInstallBinaryPaths.Count > 0)
                return;

            long nowTicks = DateTime.UtcNow.Ticks;
            long prevTicks = System.Threading.Interlocked.Read(ref _lastRescanTicks);
            if ((nowTicks - prevTicks) < TimeSpan.FromSeconds(60).Ticks)
                return;

            if (System.Threading.Interlocked.CompareExchange(ref _lastRescanTicks, nowTicks, prevTicks) != prevTicks)
                return;

            lock (_rescanLock)
            {
                if (_lastOutput != null)
                    InitializeLocked(_lastOutput);
            }
        }

        private void InitializeLocked(ISensorOutput output)
        {
            _trustedShaByPath.Clear();
            _knownInstallBinaryPaths.Clear();

            var installRoots = new List<string>();
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            if (!string.IsNullOrWhiteSpace(localAppData))
                installRoots.Add(Path.Combine(localAppData, "Programs", "Ollama"));
            if (!string.IsNullOrWhiteSpace(progFiles))
                installRoots.Add(Path.Combine(progFiles, "Ollama"));
            if (!string.IsNullOrWhiteSpace(progFilesX86))
                installRoots.Add(Path.Combine(progFilesX86, "Ollama"));

            // В режиме Windows Service (NT AUTHORITY\SYSTEM, Session 0) SpecialFolder.LocalApplicationData
            // указывает на systemprofile, тогда как Ollama обычно установлена в профиле пользователя (C:\Users\<user>\AppData\Local\Programs\Ollama).
            try
            {
                string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
                if (Directory.Exists(usersRoot))
                {
                    foreach (string profileDir in Directory.EnumerateDirectories(usersRoot))
                    {
                        string name = Path.GetFileName(profileDir);
                        if (string.Equals(name, "Public", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(name, "Default User", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(name, "All Users", StringComparison.OrdinalIgnoreCase))
                            continue;

                        string candidate = Path.Combine(profileDir, "AppData", "Local", "Programs", "Ollama");
                        if (Directory.Exists(candidate))
                            installRoots.Add(candidate);
                    }
                }
            }
            catch (Exception ex)
            {
                output.LogError("InitializeTrustedOllamaHashes(UsersScan)", ex);
            }

            string[] exactRelativeBinaries =
            {
                "ollama.exe",
                "llama-server.exe",
                Path.Combine("lib", "ollama", "llama-server.exe")
            };

            foreach (string root in installRoots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (string relPath in exactRelativeBinaries)
                {
                    try
                    {
                        string exactPath = Path.GetFullPath(Path.Combine(root, relPath));
                        _knownInstallBinaryPaths.Add(exactPath);
                        if (!File.Exists(exactPath)) continue;

                        if (NativeProcessApi.HasReparsePointInPath(exactPath, out string? reparse))
                        {
                            output.WriteErrorLine($"[INFERENCE-WARN] Пропуск бинарника Ollama из-за reparse point ({reparse ?? exactPath}).");
                            continue;
                        }

                        FileTrustInfo trust = FileTrustCache.GetOrInspect(exactPath);
                        if (IsValidPinnedOllamaSignature(trust) && BaselineManager.IsValidSha256(trust.Sha256))
                        {
                            _trustedShaByPath[exactPath] = trust.Sha256;
                        }
                        else
                        {
                            output.WriteErrorLine(
                                $"[INFERENCE-WARN] Бинарник {exactPath} не прошёл пиннинг подписи Ollama Inc. (TrustTier={trust.TrustTier}, Signer='{trust.Signature.SignerSubject}') — доверие не выдано.");
                        }
                    }
                    catch (Exception ex)
                    {
                        output.LogError($"InitializeTrustedOllamaHashes ({root}\\{relPath})", ex);
                    }
                }
            }
        }

        public bool IsTrusted(string sha256, string imagePath)
        {
            if (!BaselineManager.IsValidSha256(sha256) || string.IsNullOrWhiteSpace(imagePath))
                return false;

            try
            {
                string fullPath = Path.GetFullPath(imagePath);
                return _trustedShaByPath.TryGetValue(fullPath, out string? pinnedSha) &&
                       string.Equals(pinnedSha, sha256, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                return false;
            }
        }

        public bool IsTrustedOrRefreshedInferenceBinary(string sha256, string imagePath, FileTrustInfo trust)
        {
            TryLazyRescanIfNeeded();

            if (IsTrusted(sha256, imagePath))
                return true;

            if (string.IsNullOrWhiteSpace(imagePath) || trust.FileMissingOnDisk)
                return false;

            try
            {
                string fullPath = Path.GetFullPath(imagePath);
                bool knownPath;
                lock (_rescanLock)
                {
                    knownPath = _knownInstallBinaryPaths.Contains(fullPath);
                }
                if (!knownPath)
                    return false;

                if (NativeProcessApi.HasReparsePointInPath(fullPath, out _))
                    return false;

                // Разрешаем динамическое обновление хэша ТОЛЬКО при валидной подписи официального издателя Ollama Inc.
                if (IsValidPinnedOllamaSignature(trust) &&
                    BaselineManager.IsValidSha256(trust.Sha256) &&
                    _trustedShaByPath.Count < MaxTrustedEntries)
                {
                    _trustedShaByPath[fullPath] = trust.Sha256;
                    return true;
                }
            }
            catch (Exception)
            {
                return false;
            }

            return false;
        }

        private static bool IsValidPinnedOllamaSignature(FileTrustInfo trust)
        {
            if (!trust.IsSigned || trust.FileMissingOnDisk)
                return false;

            string subject = trust.Signature.SignerSubject;
            return !string.IsNullOrWhiteSpace(subject) && PinnedOllamaSignerRegex.IsMatch(subject);
        }
    }
}
