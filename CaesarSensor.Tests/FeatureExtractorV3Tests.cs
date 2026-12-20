using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Storage;
using CaesarSensor.Trust;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class FeatureExtractorV3Tests
    {
        [Fact]
        public void Extract_ProducesExact80FiniteFeaturesForFuseLockerAttack()
        {
            var staticFeats = new BinaryStaticFeatures(
                IsPe: true,
                FileSizeBytes: 120_000,
                PeTimestampRaw: 1700000000,
                SectionCount: 5,
                MaxSectionEntropy: 6.4,
                HasOverlay: false,
                HasMotW: true,
                MotWZoneId: 3,
                SuspiciousImports: PeSuspiciousImportFlags.ProcessControl | PeSuspiciousImportFlags.UiLockOrHook);

            var ctx = new TelemetryEvaluationContext
            {
                EventType = "ProcessTerminateCorrelation",
                Pid = 8224,
                ProcessName = "fuselocker.exe",
                ImagePath = @"C:\Users\u\Downloads\FuseLocker.exe",
                Trust = new FileTrustInfo("FACE", SignatureInfo.Unsigned, FileMissingOnDisk: false, StaticFeatures: staticFeats),
                TargetProcessName = "explorer.exe",
                TargetImagePath = @"C:\Windows\explorer.exe",
                GrantedAccess = "0x1",
                EffectiveAccessMask = NativeProcessApi.PROCESS_TERMINATE
            };

            var risk = new RiskSnapshot(
                TotalScore: 140,
                Chain: new(),
                CrossedThresholdNow: true,
                HasSideloadedDll: false,
                HasVulnerableParent: false,
                HasRegistryPersistence: true,
                IsSelfReferencingPersistence: true,
                HasCrossProcessTerminate: true);

            float[] vec = FeatureExtractorV3.Extract(ctx, risk);

            Assert.Equal(FeatureExtractorV3.FeatureCount, vec.Length);
            Assert.Equal(80, vec.Length);
            foreach (float val in vec)
            {
                Assert.False(float.IsNaN(val));
                Assert.False(float.IsInfinity(val));
            }

            // Проверяем ключевые FuseLocker-признаки по индексам из FeatureExtractorV3.
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "imp_process_control")]);
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "imp_ui_hook_lock")]);
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "has_registry_persistence")]);
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "is_self_referencing_persistence")]);
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "has_cross_process_terminate")]);
            Assert.Equal(1f, vec[Array.IndexOf(FeatureExtractorV3.FeatureNames, "target_is_shell_or_session")]);
            Assert.DoesNotContain("cumulative_risk_score", FeatureExtractorV3.FeatureNames);
        }

        [Fact]
        public void ScenarioCorpusGenerator_EliminatesStaticProxyShortcuts()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "CaesarCorpusTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string trainPath = Path.Combine(tempDir, "train.jsonl");
            string holdoutPath = Path.Combine(tempDir, "holdout.jsonl");

            try
            {
                int rc = ScenarioCorpusGenerator.RunCli(trainPath, holdoutPath);
                Assert.Equal(0, rc);

                AssertNoStaticShortcuts(trainPath, expectBalancedDualUse: true);
                AssertNoStaticShortcuts(holdoutPath, expectBalancedDualUse: false);
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        private static void AssertNoStaticShortcuts(string path, bool expectBalancedDualUse)
        {
            var pos = new System.Collections.Generic.List<float[]>();
            var neg = new System.Collections.Generic.List<float[]>();

            foreach (string line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                using JsonDocument doc = JsonDocument.Parse(line);
                JsonElement root = doc.RootElement;
                if (!string.Equals(root.GetProperty("l1_route").GetString(), "GreyZone", StringComparison.Ordinal))
                    continue;
                int label = root.GetProperty("label").GetInt32();
                float[] feat = root.GetProperty("features").EnumerateArray().Select(x => x.GetSingle()).ToArray();
                Assert.Equal(FeatureExtractorV3.FeatureCount, feat.Length);
                if (label == 1) pos.Add(feat);
                else if (label == 0) neg.Add(feat);
            }

            Assert.True(pos.Count >= 100, $"Expected >=100 POS rows in {path}, got {pos.Count}");
            Assert.True(neg.Count >= 100, $"Expected >=100 NEG rows in {path}, got {neg.Count}");

            double posSizeAvg = pos.Average(f => f[24]);
            double negSizeAvg = neg.Average(f => f[24]);
            Assert.True(Math.Abs(posSizeAvg - negSizeAvg) < 0.45,
                $"log_file_size shortcut detected: pos={posSizeAvg:F2}, neg={negSizeAvg:F2}");

            double posSecAvg = pos.Average(f => f[25]);
            double negSecAvg = neg.Average(f => f[25]);
            Assert.True(Math.Abs(posSecAvg - negSecAvg) < 0.60,
                $"section_count shortcut detected: pos={posSecAvg:F2}, neg={negSecAvg:F2}");

            double posDnsRate = (double)pos.Count(f => f[69] > 0f) / pos.Count;
            Assert.True(posDnsRate >= 0.10,
                $"recent_dns_count==0 attack shortcut detected: pos nonzero rate={posDnsRate:P1}");

            double posCmdRate = (double)pos.Count(f => f[45] > 0f) / pos.Count;
            Assert.True(posCmdRate >= 0.80,
                $"cmdline_len_log==0 attack shortcut detected: pos nonzero rate={posCmdRate:P1}");

            double posAntiDebugRate = (double)pos.Count(f => f[34] > 0f) / pos.Count;
            double posCryptoRate = (double)pos.Count(f => f[35] > 0f) / pos.Count;
            Assert.True(posAntiDebugRate >= 0.20, $"imp_anti_debug inverted in POS: {posAntiDebugRate:P1}");
            Assert.True(posCryptoRate >= 0.15, $"imp_crypto inverted in POS: {posCryptoRate:P1}");

            Assert.True(pos.Count(f => f[65] > 0f) >= 10 && neg.Count(f => f[65] > 0f) >= 10,
                "has_sideloaded_dll must be present in both POS and NEG GreyZone samples");

            if (expectBalancedDualUse)
            {
                Assert.True(pos.Count(f => f[17] > 0f) >= 10 && neg.Count(f => f[17] > 0f) >= 10,
                    "is_script_engine must be balanced across both POS and NEG in Train");
            }
        }
    }
}
