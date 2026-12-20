using System;
using CaesarSensor.Detection;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class ProcessRiskEngineTests
    {
        [Fact]
        public void RecordBehavior_AccumulatesAndCrossesKillThresholdOnce()
        {
            DateTime now = new(2026, 12, 13, 12, 0, 0, DateTimeKind.Utc);
            var tracker = new ProcessRiskTracker(() => now);
            DateTime start = now;

            RiskSnapshot s1 = tracker.RecordBehavior(
                4400, start, 0, null, @"C:\Users\u\Downloads\a.exe", "AA", "Unsigned",
                "EXEC_UNSIGNED_STAGING", 25, "staging");
            Assert.Equal(25, s1.TotalScore);
            Assert.False(s1.CrossedThresholdNow);

            RiskSnapshot s2 = tracker.RecordBehavior(
                4400, start, 0, null, @"C:\Users\u\Downloads\a.exe", "AA", "Unsigned",
                "PERSIST_SELF_STAGING_RUN", 75, "self run");
            Assert.Equal(100, s2.TotalScore);
            Assert.True(s2.CrossedThresholdNow);
            Assert.True(s2.HasRegistryPersistence);
            Assert.True(s2.IsSelfReferencingPersistence);
            Assert.True(s2.HasSevereBehavioralAnomaly);
        }

        [Fact]
        public void TimeDecay_DecaysTransientCategoriesButPreservesNonDecayingSignals()
        {
            DateTime now = new(2026, 12, 13, 12, 0, 0, DateTimeKind.Utc);
            var tracker = new ProcessRiskTracker(() => now);
            DateTime start = now;

            tracker.RecordBehavior(
                4404, start, 0, null, @"C:\Users\u\Downloads\b.exe", "BB", "Unsigned",
                "EXEC_UNSIGNED_STAGING", 40, "transient");
            tracker.RecordBehavior(
                4404, start, 0, null, @"C:\Users\u\Downloads\b.exe", "BB", "Unsigned",
                "HONEYPOT_CANARY_READ", 50, "canary");

            RiskSnapshot initial = tracker.GetSnapshot(4404, start);
            Assert.Equal(90, initial.TotalScore);

            // Продвигаем часы на 40 минут (2 периода полураспада = 25% для затухающих категорий, 100% для канарейки).
            now = now.AddMinutes(40);
            RiskSnapshot decayed = tracker.GetSnapshot(4404, start);
            Assert.True(decayed.TotalScore < initial.TotalScore);
            Assert.True(decayed.TotalScore >= 50); // HONEYPOT_CANARY_READ не затухает
            Assert.True(decayed.HasCanaryHit);
        }

        [Fact]
        public void PidReuse_WithDifferentStartTime_DoesNotLeakOldRisk()
        {
            DateTime now = new(2026, 12, 13, 12, 0, 0, DateTimeKind.Utc);
            var tracker = new ProcessRiskTracker(() => now);
            DateTime oldStart = now;
            DateTime newStart = now.AddSeconds(5);

            tracker.RecordBehavior(
                5000, oldStart, 0, null, @"C:\Users\u\Downloads\old.exe", "AA", "Unsigned",
                "HONEYPOT_CANARY_READ", 90, "old");

            RiskSnapshot fresh = tracker.GetSnapshot(5000, newStart);
            Assert.Equal(0, fresh.TotalScore);
            Assert.False(fresh.HasCanaryHit);
        }

        [Fact]
        public void RecordDnsQuery_DetectsDgaHighEntropySuspiciousTld()
        {
            var tracker = new ProcessRiskTracker();
            bool anomalous = tracker.RecordDnsQuery(
                6100,
                @"C:\Users\u\Downloads\c2.exe",
                "xk9q2z7m4v1p8n3b6w.top",
                "185.10.20.30",
                out string reason);

            Assert.True(anomalous);
            Assert.False(string.IsNullOrWhiteSpace(reason));
        }
    }
}
