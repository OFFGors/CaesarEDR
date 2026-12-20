using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using CaesarSensor.Runtime;

namespace CaesarSensor.Storage
{
    /// <summary>
    /// Потокобезопасный и межпроцессно-синхронизированный append-only журнал подтверждённых решений оператора
    /// (Active Learning) с построчным HMAC-SHA256 и защищённым ACL.
    /// </summary>
    internal static class OperatorFeedbackLogger
    {
        private const string GlobalMutexName = @"Global\CaesarEdrFeedbackMutex";
        private const string LocalMutexName = @"Local\CaesarEdrFeedbackMutex";
        private static readonly object _writeLock = new();

        public static void RecordDecision(
            string incidentId,
            string sha256,
            string processName,
            string imagePath,
            string decision,
            string source)
        {
            if (string.IsNullOrWhiteSpace(incidentId) ||
                (decision != "BENIGN" && decision != "MALICIOUS"))
            {
                return;
            }

            string feedbackPath = SensorConfig.Current.OperatorFeedbackPath;
            string tsUtc = DateTime.UtcNow.ToString("O");
            string safeSha = sha256 ?? "";
            string safeProc = processName ?? "";
            string safeImg = imagePath ?? "";
            string safeSource = source ?? "";

            string hmacHex = "";
            if (BaselineManager.TryGetOrCreateMachineHmacKey(out byte[] masterKey))
            {
                string canonical = $"{tsUtc}|{incidentId}|{safeSha}|{safeProc}|{safeImg}|{decision}|{safeSource}";
                hmacHex = ProtectedStorage.ComputeDomainHmacHex(
                    masterKey,
                    ProtectedStorage.DomainOperatorFeedbackV1,
                    Encoding.UTF8.GetBytes(canonical));
            }

            var entry = new
            {
                timestamp_utc = tsUtc,
                incident_id = incidentId,
                sha256 = safeSha,
                process_name = safeProc,
                image_path = safeImg,
                decision,
                source = safeSource,
                hmac_sha256 = hmacHex
            };

            string line = JsonSerializer.Serialize(entry);

            try
            {
                lock (_writeLock)
                {
                    using Mutex? crossProcMutex = TryOpenFeedbackMutex();
                    bool acquired = false;
                    try
                    {
                        if (crossProcMutex != null)
                        {
                            try
                            {
                                acquired = crossProcMutex.WaitOne(TimeSpan.FromSeconds(3));
                            }
                            catch (AbandonedMutexException)
                            {
                                acquired = true;
                            }
                        }

                        string? dir = Path.GetDirectoryName(feedbackPath);
                        if (!string.IsNullOrWhiteSpace(dir))
                            Directory.CreateDirectory(dir);

                        File.AppendAllText(
                            feedbackPath,
                            line + Environment.NewLine,
                            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                        ProtectedStorage.ApplyRestrictedFileAcl(feedbackPath);
                    }
                    finally
                    {
                        if (acquired && crossProcMutex != null)
                            crossProcMutex.ReleaseMutex();
                    }
                }
            }
            catch (IOException ex)
            {
                Console.Error.WriteLine($"[FEEDBACK-WARN] Не удалось записать {feedbackPath}: {ex.Message}");
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.Error.WriteLine($"[FEEDBACK-WARN] Нет доступа к {feedbackPath}: {ex.Message}");
            }
        }

        private static Mutex? TryOpenFeedbackMutex()
        {
            try
            {
                return new Mutex(initiallyOwned: false, GlobalMutexName);
            }
            catch (UnauthorizedAccessException)
            {
                try
                {
                    return new Mutex(initiallyOwned: false, LocalMutexName);
                }
                catch (Exception)
                {
                    return null;
                }
            }
            catch (Exception)
            {
                return null;
            }
        }
    }
}
