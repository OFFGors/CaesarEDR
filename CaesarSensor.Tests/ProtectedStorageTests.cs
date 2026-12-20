using System;
using System.IO;
using System.Net;
using System.Text;
using CaesarSensor.Detection;
using CaesarSensor.Storage;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class ProtectedStorageTests
    {
        [Fact]
        public void ComputeDomainHmacHex_SeparatesDomainsDeterministically()
        {
            byte[] masterKey = new byte[32];
            for (int i = 0; i < masterKey.Length; i++) masterKey[i] = (byte)(i + 1);
            byte[] payload = Encoding.UTF8.GetBytes("{\"entry\":\"test\"}");

            string macBaseline1 = ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainBaselineV3, payload);
            string macBaseline2 = ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainBaselineV3, payload);
            string macAllowlist = ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainAllowlistV2, payload);
            string macRevoked = ProtectedStorage.ComputeDomainHmacHex(masterKey, ProtectedStorage.DomainRevokedV1, payload);

            Assert.Equal(64, macBaseline1.Length);
            Assert.Equal(macBaseline1, macBaseline2);
            Assert.NotEqual(macBaseline1, macAllowlist);
            Assert.NotEqual(macBaseline1, macRevoked);
            Assert.NotEqual(macAllowlist, macRevoked);
        }

        [Fact]
        public void FixedTimeHexEquals_ValidatesCorrectly()
        {
            const string hex = "AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233";
            Assert.True(ProtectedStorage.FixedTimeHexEquals(hex, hex.ToLowerInvariant()));
            Assert.False(ProtectedStorage.FixedTimeHexEquals(hex, "00" + hex[2..]));
            Assert.False(ProtectedStorage.FixedTimeHexEquals(hex, ""));
            Assert.False(ProtectedStorage.FixedTimeHexEquals(null, hex));
        }

        [Fact]
        public void WriteAllBytesAtomicRestricted_WritesCleanlyWithoutTempLeftovers()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"caesar_test_{Guid.NewGuid():N}");
            string targetFile = Path.Combine(tempDir, "state.json");
            try
            {
                byte[] expected = Encoding.UTF8.GetBytes("{\"ok\":true}");
                ProtectedStorage.WriteAllBytesAtomicRestricted(targetFile, expected);

                Assert.True(File.Exists(targetFile));
                Assert.Equal(expected, File.ReadAllBytes(targetFile));
                Assert.Empty(Directory.GetFiles(tempDir, "*.tmp"));
            }
            finally
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
        }

        [Theory]
        [InlineData("::ffff:127.0.0.1", true)]
        [InlineData("127.0.0.1", true)]
        [InlineData("::1", true)]
        [InlineData("::ffff:8.8.8.8", false)]
        [InlineData("1.1.1.1", false)]
        public void PathAndNetworkClassifier_HandlesIpv4MappedIpv6Loopback(string ipStr, bool expectedLoopback)
        {
            IPAddress ip = IPAddress.Parse(ipStr);
            Assert.Equal(expectedLoopback, PathAndNetworkClassifier.IsLoopbackOrMappedLoopback(ip));
        }

        [Theory]
        [InlineData("::ffff:10.0.0.5", true)]
        [InlineData("::ffff:192.168.1.10", true)]
        [InlineData("::ffff:172.16.5.2", true)]
        [InlineData("::ffff:8.8.8.8", false)]
        public void PathAndNetworkClassifier_HandlesIpv4MappedIpv6PrivateRanges(string ipStr, bool expectedPrivate)
        {
            IPAddress ip = IPAddress.Parse(ipStr);
            Assert.Equal(expectedPrivate, PathAndNetworkClassifier.IsPrivateOrLocalIp(ip));
        }

        [Fact]
        public void SanitizeTelemetry_CollapsesWhitespacePaddingBeforeTruncation()
        {
            string padded = "powershell.exe" + new string(' ', 600) + "-enc JABhAD0AMQA=";
            string sanitized = PathAndNetworkClassifier.SanitizeTelemetry(padded);

            Assert.Contains("-enc JABhAD0AMQA=", sanitized, StringComparison.Ordinal);
            Assert.True(sanitized.Length <= 460);
        }

        [Theory]
        [InlineData("0x1FFFFF", 0x1FFFFFu)]
        [InlineData("0x0001", 0x1u)]
        [InlineData("0x1010", 0x1010u)]
        public void TryParseAccessMask_ParsesHexMasks(string raw, uint expected)
        {
            Assert.True(PathAndNetworkClassifier.TryParseAccessMask(raw, out uint mask));
            Assert.Equal(expected, mask);
        }
    }
}
