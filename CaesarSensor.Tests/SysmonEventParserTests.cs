using System;
using System.Collections.Generic;
using CaesarSensor.Telemetry;
using Xunit;

namespace CaesarSensor.Tests
{
    public sealed class SysmonEventParserTests
    {
        [Fact]
        public void TryParseCore_Event1_ExtractsProcessGuidHashesAndCommandLine()
        {
            object[] values =
            {
                "2026-12-13 12:00:00.000",
                "4242",
                @"C:\Users\test\Downloads\evil.exe",
                "evil.exe --silent",
                "SHA256=AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233",
                "1200",
                @"C:\Windows\explorer.exe",
                "evil.exe",
                @"HOST\user",
                "Medium",
                @"C:\Users\test\Downloads\",
                @"C:\Windows\Explorer.EXE",
                "{11111111-1111-1111-1111-111111111111}",
                "{22222222-2222-2222-2222-222222222222}"
            };

            bool ok = SysmonEventParser.TryParseCore(1, _ => values, out ParsedSysmonEvent parsed);

            Assert.True(ok);
            Assert.Equal(1, parsed.EventId);
            Assert.Equal(4242, parsed.ProcessId);
            Assert.Equal(1200, parsed.SecondaryProcessId);
            Assert.Equal(@"C:\Users\test\Downloads\evil.exe", parsed.Image);
            Assert.Equal("evil.exe --silent", parsed.CommandLine);
            Assert.Equal("{11111111-1111-1111-1111-111111111111}", parsed.ProcessGuid);
            Assert.Equal("{22222222-2222-2222-2222-222222222222}", parsed.SecondaryProcessGuid);
        }

        [Fact]
        public void TryParseCore_Event10_FormatsHexAccessMaskAndCallTrace()
        {
            object[] values =
            {
                "5000",
                @"C:\Users\test\Downloads\locker.exe",
                "4792",
                @"C:\Windows\explorer.exe",
                1u, // PROCESS_TERMINATE
                @"C:\Windows\SYSTEM32\ntdll.dll+1234|UNKNOWN(00007FF00001)",
                "2026-12-13 12:00:01.000",
                "{aaaa-1111}",
                "{bbbb-2222}"
            };

            bool ok = SysmonEventParser.TryParseCore(10, _ => values, out ParsedSysmonEvent parsed);

            Assert.True(ok);
            Assert.Equal(10, parsed.EventId);
            Assert.Equal(5000, parsed.ProcessId);
            Assert.Equal(4792, parsed.SecondaryProcessId);
            Assert.Equal("0x1", parsed.GrantedAccess);
            Assert.Contains("UNKNOWN(", parsed.ArtifactDetails, StringComparison.Ordinal);
        }

        [Fact]
        public void TryParseCore_Event25_ParsesProcessTamperingType()
        {
            object[] values =
            {
                "2026-12-13 12:00:02.000",
                "2624",
                @"C:\Program Files\tool\app.exe",
                "Image is replaced",
                "{cccc-3333}"
            };

            bool ok = SysmonEventParser.TryParseCore(25, _ => values, out ParsedSysmonEvent parsed);

            Assert.True(ok);
            Assert.Equal(25, parsed.EventId);
            Assert.Equal(2624, parsed.ProcessId);
            Assert.Equal("Image is replaced", parsed.TargetArtifact);
        }

        [Fact]
        public void TryParseCore_Event22_ParsesDnsQuery()
        {
            object[] values =
            {
                "2026-12-13 12:00:03.000",
                "3300",
                @"C:\Users\test\Downloads\beacon.exe",
                "xk9q2z7m4v1p8n3b.top",
                "0",
                "1.2.3.4",
                "{dddd-4444}"
            };

            bool ok = SysmonEventParser.TryParseCore(22, _ => values, out ParsedSysmonEvent parsed);

            Assert.True(ok);
            Assert.Equal(22, parsed.EventId);
            Assert.Equal("xk9q2z7m4v1p8n3b.top", parsed.QueryName);
            Assert.Equal("1.2.3.4", parsed.QueryResults);
        }

        [Fact]
        public void TryParseCore_MalformedOrUnknownEventId_ReturnsFalseSafely()
        {
            Assert.False(SysmonEventParser.TryParseCore(999, _ => Array.Empty<object>(), out _));
            Assert.False(SysmonEventParser.TryParseCore(1, _ => new object[] { "only-one" }, out _));
            Assert.False(SysmonEventParser.TryParseCore(1, _ => throw new InvalidOperationException("broken xml"), out _));
        }
    }
}
