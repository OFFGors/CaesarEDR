using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Telemetry
{
    public readonly record struct ParsedSysmonEvent(
        int EventId,
        int ProcessId,
        int SecondaryProcessId,
        string Image,
        string SecondaryImage,
        string CommandLine,
        string Hashes,
        string UtcTime,
        string DestinationIp,
        string DestinationPort,
        string GrantedAccess,
        string TargetArtifact = "",
        string ArtifactDetails = "",
        bool? ArtifactSigned = null,
        string OriginalFileName = "",
        string User = "",
        string IntegrityLevel = "",
        string CurrentDirectory = "",
        string ParentCommandLine = "",
        string DestinationHostname = "",
        string Protocol = "",
        bool? Initiated = null,
        string QueryName = "",
        string QueryResults = "",
        string QueryStatus = "",
        string ProcessGuid = "",
        string SecondaryProcessGuid = "",
        string StartModule = "",
        bool? IsExecutable = null,
        bool IsDeferredRecheck = false);

    /// <summary>
    /// Извлекает поля Sysmon напрямую из бинарного EventLogRecord через предкомпилированные
    /// EventLogPropertySelector без генерации XML-строки (ToXml) и без парсинга XDocument.
    /// </summary>
    public static class SysmonEventParser
    {
        private static readonly EventLogPropertySelector ProcessCreateSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='CommandLine']",
            "Event/EventData/Data[@Name='Hashes']",
            "Event/EventData/Data[@Name='ParentProcessId']",
            "Event/EventData/Data[@Name='ParentImage']",
            "Event/EventData/Data[@Name='OriginalFileName']",
            "Event/EventData/Data[@Name='User']",
            "Event/EventData/Data[@Name='IntegrityLevel']",
            "Event/EventData/Data[@Name='CurrentDirectory']",
            "Event/EventData/Data[@Name='ParentCommandLine']",
            "Event/EventData/Data[@Name='ProcessGuid']",
            "Event/EventData/Data[@Name='ParentProcessGuid']"
        });

        private static readonly EventLogPropertySelector NetworkConnectSelector = new(new[]
        {
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='DestinationIp']",
            "Event/EventData/Data[@Name='DestinationPort']",
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='Protocol']",
            "Event/EventData/Data[@Name='Initiated']",
            "Event/EventData/Data[@Name='DestinationHostname']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector SysmonStateChangedSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='State']",
            "Event/EventData/Data[@Name='Version']",
            "Event/EventData/Data[@Name='SchemaVersion']"
        });

        private static readonly EventLogPropertySelector ProcessTerminateSelector = new(new[]
        {
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector DriverLoadSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ImageLoaded']",
            "Event/EventData/Data[@Name='Hashes']",
            "Event/EventData/Data[@Name='Signed']",
            "Event/EventData/Data[@Name='Signature']",
            "Event/EventData/Data[@Name='SignatureStatus']"
        });

        private static readonly EventLogPropertySelector ImageLoadSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='ImageLoaded']",
            "Event/EventData/Data[@Name='Hashes']",
            "Event/EventData/Data[@Name='Signed']",
            "Event/EventData/Data[@Name='SignatureStatus']",
            "Event/EventData/Data[@Name='ProcessGuid']",
            "Event/EventData/Data[@Name='Signature']"
        });

        private static readonly EventLogPropertySelector CreateRemoteThreadSelector = new(new[]
        {
            "Event/EventData/Data[@Name='SourceProcessId']",
            "Event/EventData/Data[@Name='SourceImage']",
            "Event/EventData/Data[@Name='TargetProcessId']",
            "Event/EventData/Data[@Name='TargetImage']",
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='SourceProcessGuid']",
            "Event/EventData/Data[@Name='TargetProcessGuid']",
            "Event/EventData/Data[@Name='StartAddress']",
            "Event/EventData/Data[@Name='StartModule']",
            "Event/EventData/Data[@Name='StartFunction']"
        });

        private static readonly EventLogPropertySelector RawAccessReadSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessGuid']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='Device']"
        });

        private static readonly EventLogPropertySelector ProcessAccessSelector = new(new[]
        {
            "Event/EventData/Data[@Name='SourceProcessId']",
            "Event/EventData/Data[@Name='SourceImage']",
            "Event/EventData/Data[@Name='TargetProcessId']",
            "Event/EventData/Data[@Name='TargetImage']",
            "Event/EventData/Data[@Name='GrantedAccess']",
            "Event/EventData/Data[@Name='CallTrace']",
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='SourceProcessGuid']",
            "Event/EventData/Data[@Name='TargetProcessGuid']"
        });

        private static readonly EventLogPropertySelector FileCreateSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='TargetFilename']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector RegistryEventSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='EventType']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='TargetObject']",
            "Event/EventData/Data[@Name='Details']",
            "Event/EventData/Data[@Name='NewName']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector FileCreateStreamHashSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessGuid']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='TargetFilename']",
            "Event/EventData/Data[@Name='Hash']",
            "Event/EventData/Data[@Name='Contents']"
        });

        private static readonly EventLogPropertySelector SysmonConfigChangedSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='Configuration']",
            "Event/EventData/Data[@Name='ConfigurationFileHash']"
        });

        private static readonly EventLogPropertySelector PipeEventSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessGuid']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='PipeName']"
        });

        private static readonly EventLogPropertySelector WmiEventSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='EventType']",
            "Event/EventData/Data[@Name='User']",
            "Event/EventData/Data[@Name='Name']",
            "Event/EventData/Data[@Name='Query']",
            "Event/EventData/Data[@Name='Destination']",
            "Event/EventData/Data[@Name='Consumer']",
            "Event/EventData/Data[@Name='Filter']"
        });

        private static readonly EventLogPropertySelector FileDeleteDetectedSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='TargetFilename']",
            "Event/EventData/Data[@Name='Hashes']",
            "Event/EventData/Data[@Name='IsExecutable']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector ProcessTamperingSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='Type']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector DnsQuerySelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='QueryName']",
            "Event/EventData/Data[@Name='QueryStatus']",
            "Event/EventData/Data[@Name='QueryResults']",
            "Event/EventData/Data[@Name='ProcessGuid']"
        });

        private static readonly EventLogPropertySelector SysmonErrorSelector = new(new[]
        {
            "Event/EventData/Data[@Name='UtcTime']",
            "Event/EventData/Data[@Name='ID']",
            "Event/EventData/Data[@Name='Description']"
        });

        public static bool TryParse(EventRecord record, out ParsedSysmonEvent parsed)
        {
            parsed = default;
            if (record is not EventLogRecord logRecord)
                return false;

            return TryParseCore(logRecord.Id, logRecord.GetPropertyValues, out parsed);
        }

        internal static bool TryParseCore(
            int eventId,
            Func<EventLogPropertySelector, IList<object>> getValues,
            out ParsedSysmonEvent parsed)
        {
            parsed = default;
            try
            {
                switch (eventId)
                {
                    case 1:
                    {
                        IList<object> v = getValues(ProcessCreateSelector);
                        if (v.Count < 7 || !TryToInt32(v[1], out int pid) || !TryToInt32(v[5], out int parentPid))
                            return false;

                        string origName = v.Count > 7 ? ToText(v[7]) : "";
                        string user = v.Count > 8 ? ToText(v[8]) : "";
                        string integrity = v.Count > 9 ? ToText(v[9]) : "";
                        string currentDir = v.Count > 10 ? ToText(v[10]) : "";
                        string parentCmd = v.Count > 11 ? ToText(v[11]) : "";
                        string procGuid = v.Count > 12 ? ToText(v[12]) : "";
                        string parentGuid = v.Count > 13 ? ToText(v[13]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 1,
                            ProcessId: pid,
                            SecondaryProcessId: parentPid,
                            Image: ToText(v[2]),
                            SecondaryImage: ToText(v[6]),
                            CommandLine: ToText(v[3]),
                            Hashes: ToText(v[4]),
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            OriginalFileName: origName,
                            User: user,
                            IntegrityLevel: integrity,
                            CurrentDirectory: currentDir,
                            ParentCommandLine: parentCmd,
                            ProcessGuid: procGuid,
                            SecondaryProcessGuid: parentGuid);
                        return true;
                    }

                    case 3:
                    {
                        IList<object> v = getValues(NetworkConnectSelector);
                        if (v.Count < 4 || !TryToInt32(v[0], out int pid))
                            return false;

                        string utcTime = v.Count > 4 ? ToText(v[4]) : "";
                        string protocol = v.Count > 5 ? ToText(v[5]) : "";
                        bool? initiated = v.Count > 6 ? TryToBool(v[6]) : null;
                        string destHost = v.Count > 7 ? ToText(v[7]) : "";
                        string procGuid = v.Count > 8 ? ToText(v[8]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 3,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[1]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: utcTime,
                            DestinationIp: ToText(v[2]),
                            DestinationPort: ToText(v[3]),
                            GrantedAccess: "",
                            DestinationHostname: destHost,
                            Protocol: protocol,
                            Initiated: initiated,
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 4:
                    {
                        IList<object> v = getValues(SysmonStateChangedSelector);
                        if (v.Count < 4)
                            return false;

                        string state = ToText(v[1]);
                        string version = ToText(v[2]);
                        string schema = ToText(v[3]);
                        parsed = new ParsedSysmonEvent(
                            EventId: 4,
                            ProcessId: 0,
                            SecondaryProcessId: 0,
                            Image: "",
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: state,
                            ArtifactDetails: $"SysmonStateChanged: State={state}, Version={version}, Schema={schema}");
                        return true;
                    }

                    case 5:
                    {
                        IList<object> v = getValues(ProcessTerminateSelector);
                        if (v.Count < 2 || !TryToInt32(v[0], out int pid))
                            return false;

                        string utcTime = v.Count > 2 ? ToText(v[2]) : "";
                        string procGuid = v.Count > 3 ? ToText(v[3]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 5,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[1]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: utcTime,
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 6:
                    {
                        IList<object> v = getValues(DriverLoadSelector);
                        if (v.Count < 6)
                            return false;

                        bool? signed = TryToBool(v[3]);
                        string sig = ToText(v[4]);
                        string sigStatus = ToText(v[5]);
                        parsed = new ParsedSysmonEvent(
                            EventId: 6,
                            ProcessId: 4,
                            SecondaryProcessId: 0,
                            Image: "System",
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: ToText(v[2]),
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[1]),
                            ArtifactDetails: string.IsNullOrWhiteSpace(sig) ? sigStatus : $"{sigStatus} ({sig})",
                            ArtifactSigned: signed);
                        return true;
                    }

                    case 7:
                    {
                        IList<object> v = getValues(ImageLoadSelector);
                        if (v.Count < 7 || !TryToInt32(v[1], out int pid))
                            return false;

                        bool? signed = TryToBool(v[5]);
                        string procGuid = v.Count > 7 ? ToText(v[7]) : "";
                        string signer = v.Count > 8 ? ToText(v[8]) : "";
                        string sigStatus = ToText(v[6]);
                        parsed = new ParsedSysmonEvent(
                            EventId: 7,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[2]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: ToText(v[4]),
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[3]),
                            ArtifactDetails: string.IsNullOrWhiteSpace(signer) ? sigStatus : $"{sigStatus} ({signer})",
                            ArtifactSigned: signed,
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 8:
                    {
                        IList<object> v = getValues(CreateRemoteThreadSelector);
                        if (v.Count < 4 || !TryToInt32(v[0], out int srcPid) || !TryToInt32(v[2], out int targetPid))
                            return false;

                        string utcTime = v.Count > 4 ? ToText(v[4]) : "";
                        string srcGuid = v.Count > 5 ? ToText(v[5]) : "";
                        string tgtGuid = v.Count > 6 ? ToText(v[6]) : "";
                        string startAddr = v.Count > 7 ? ToText(v[7]) : "";
                        string startMod = v.Count > 8 ? ToText(v[8]) : "";
                        string startFunc = v.Count > 9 ? ToText(v[9]) : "";
                        string threadInfo = string.IsNullOrWhiteSpace(startMod)
                            ? $"StartAddress={startAddr} (unbacked)"
                            : $"{startMod}!{startFunc} ({startAddr})";
                        parsed = new ParsedSysmonEvent(
                            EventId: 8,
                            ProcessId: srcPid,
                            SecondaryProcessId: targetPid,
                            Image: ToText(v[1]),
                            SecondaryImage: ToText(v[3]),
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: utcTime,
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            ArtifactDetails: threadInfo,
                            ProcessGuid: srcGuid,
                            SecondaryProcessGuid: tgtGuid,
                            StartModule: startMod);
                        return true;
                    }

                    case 9:
                    {
                        IList<object> v = getValues(RawAccessReadSelector);
                        if (v.Count < 5 || !TryToInt32(v[2], out int pid))
                            return false;

                        parsed = new ParsedSysmonEvent(
                            EventId: 9,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[3]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[4]),
                            ArtifactDetails: "RawAccessRead",
                            ProcessGuid: ToText(v[1]));
                        return true;
                    }

                    case 10:
                    {
                        IList<object> v = getValues(ProcessAccessSelector);
                        if (v.Count < 6 || !TryToInt32(v[0], out int srcPid) || !TryToInt32(v[2], out int targetPid))
                            return false;

                        string utcTime = v.Count > 6 ? ToText(v[6]) : "";
                        string srcGuid = v.Count > 7 ? ToText(v[7]) : "";
                        string tgtGuid = v.Count > 8 ? ToText(v[8]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 10,
                            ProcessId: srcPid,
                            SecondaryProcessId: targetPid,
                            Image: ToText(v[1]),
                            SecondaryImage: ToText(v[3]),
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: utcTime,
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: ToHexMaskText(v[4]),
                            ArtifactDetails: ToText(v[5]),
                            ProcessGuid: srcGuid,
                            SecondaryProcessGuid: tgtGuid);
                        return true;
                    }

                    case 11:
                    {
                        IList<object> v = getValues(FileCreateSelector);
                        if (v.Count < 4 || !TryToInt32(v[1], out int pid))
                            return false;

                        string procGuid = v.Count > 4 ? ToText(v[4]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 11,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[2]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[3]),
                            ArtifactDetails: "FileCreate",
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 12:
                    case 13:
                    case 14:
                    {
                        IList<object> v = getValues(RegistryEventSelector);
                        if (v.Count < 6 || !TryToInt32(v[2], out int pid))
                            return false;

                        string evtType = ToText(v[1]);
                        string details = ToText(v[5]);
                        string newName = v.Count > 6 ? ToText(v[6]) : "";
                        string procGuid = v.Count > 7 ? ToText(v[7]) : "";
                        string effectiveDetail = eventId == 14 && !string.IsNullOrWhiteSpace(newName)
                            ? newName
                            : details;
                        string combinedDetails = string.IsNullOrWhiteSpace(effectiveDetail)
                            ? evtType
                            : $"{evtType}: {effectiveDetail}";

                        parsed = new ParsedSysmonEvent(
                            EventId: eventId,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[3]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[4]),
                            ArtifactDetails: combinedDetails,
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 15:
                    {
                        IList<object> v = getValues(FileCreateStreamHashSelector);
                        if (v.Count < 6 || !TryToInt32(v[2], out int pid))
                            return false;

                        string contents = v.Count > 6 ? ToText(v[6]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 15,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[3]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: ToText(v[5]),
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[4]),
                            ArtifactDetails: string.IsNullOrWhiteSpace(contents) ? "FileCreateStreamHash" : contents,
                            ProcessGuid: ToText(v[1]));
                        return true;
                    }

                    case 16:
                    {
                        IList<object> v = getValues(SysmonConfigChangedSelector);
                        if (v.Count < 3)
                            return false;

                        string config = ToText(v[1]);
                        string hash = ToText(v[2]);
                        parsed = new ParsedSysmonEvent(
                            EventId: 16,
                            ProcessId: 0,
                            SecondaryProcessId: 0,
                            Image: "",
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: hash,
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: config,
                            ArtifactDetails: $"SysmonConfigChanged: Config={config}, Hash={hash}");
                        return true;
                    }

                    case 17:
                    case 18:
                    {
                        IList<object> v = getValues(PipeEventSelector);
                        if (v.Count < 5 || !TryToInt32(v[2], out int pid))
                            return false;

                        parsed = new ParsedSysmonEvent(
                            EventId: eventId,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[3]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[4]),
                            ArtifactDetails: eventId == 17 ? "PipeCreated" : "PipeConnected",
                            ProcessGuid: ToText(v[1]));
                        return true;
                    }

                    case 19:
                    case 20:
                    case 21:
                    {
                        IList<object> v = getValues(WmiEventSelector);
                        if (v.Count < 4)
                            return false;

                        string evtType = ToText(v[1]);
                        string user = ToText(v[2]);
                        string name = ToText(v[3]);
                        string query = v.Count > 4 ? ToText(v[4]) : "";
                        string dest = v.Count > 5 ? ToText(v[5]) : "";
                        string consumer = v.Count > 6 ? ToText(v[6]) : "";
                        string filter = v.Count > 7 ? ToText(v[7]) : "";
                        string detail = !string.IsNullOrWhiteSpace(dest)
                            ? $"{evtType}: {dest}"
                            : (!string.IsNullOrWhiteSpace(query)
                                ? $"{evtType}: {query}"
                                : $"{evtType}: Filter={filter} -> Consumer={consumer}");
                        parsed = new ParsedSysmonEvent(
                            EventId: eventId,
                            ProcessId: 0,
                            SecondaryProcessId: 0,
                            Image: "",
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: string.IsNullOrWhiteSpace(name) ? $"{filter}->{consumer}" : name,
                            ArtifactDetails: detail,
                            User: user);
                        return true;
                    }

                    case 25:
                    {
                        IList<object> v = getValues(ProcessTamperingSelector);
                        if (v.Count < 4 || !TryToInt32(v[1], out int pid))
                            return false;

                        string tamperType = ToText(v[3]);
                        string procGuid = v.Count > 4 ? ToText(v[4]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 25,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[2]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: tamperType,
                            ArtifactDetails: string.IsNullOrWhiteSpace(tamperType)
                                ? "ProcessTampering"
                                : $"ProcessTampering: {tamperType}",
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 26:
                    {
                        IList<object> v = getValues(FileDeleteDetectedSelector);
                        if (v.Count < 6 || !TryToInt32(v[1], out int pid))
                            return false;

                        bool? isExecutable = TryToBool(v[5]);
                        string procGuid = v.Count > 6 ? ToText(v[6]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 26,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[2]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: ToText(v[4]),
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[3]),
                            ArtifactDetails: isExecutable == true ? "FileDeleteDetected:Executable" : "FileDeleteDetected",
                            ProcessGuid: procGuid,
                            IsExecutable: isExecutable);
                        return true;
                    }

                    case 22:
                    {
                        IList<object> v = getValues(DnsQuerySelector);
                        if (v.Count < 4 || !TryToInt32(v[1], out int pid))
                            return false;

                        string queryStatus = v.Count > 4 ? ToText(v[4]) : "";
                        string queryResults = v.Count > 5 ? ToText(v[5]) : "";
                        string procGuid = v.Count > 6 ? ToText(v[6]) : "";
                        parsed = new ParsedSysmonEvent(
                            EventId: 22,
                            ProcessId: pid,
                            SecondaryProcessId: 0,
                            Image: ToText(v[2]),
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            QueryName: ToText(v[3]),
                            QueryResults: queryResults,
                            QueryStatus: queryStatus,
                            ProcessGuid: procGuid);
                        return true;
                    }

                    case 255:
                    {
                        IList<object> v = getValues(SysmonErrorSelector);
                        if (v.Count < 3)
                            return false;

                        parsed = new ParsedSysmonEvent(
                            EventId: 255,
                            ProcessId: 0,
                            SecondaryProcessId: 0,
                            Image: "",
                            SecondaryImage: "",
                            CommandLine: "",
                            Hashes: "",
                            UtcTime: ToText(v[0]),
                            DestinationIp: "",
                            DestinationPort: "",
                            GrantedAccess: "",
                            TargetArtifact: ToText(v[1]),
                            ArtifactDetails: $"SysmonError: {ToText(v[2])}");
                        return true;
                    }

                    default:
                        return false;
                }
            }
            catch
            {
                SensorMetrics.RecordParseError();
                return false;
            }
        }

        private static bool TryToInt32(object? value, out int result)
        {
            result = 0;
            if (value == null) return false;

            switch (value)
            {
                case int i:
                    result = i;
                    return true;
                case uint u when u <= int.MaxValue:
                    result = (int)u;
                    return true;
                case ushort us:
                    result = us;
                    return true;
                case short s:
                    result = s;
                    return true;
                case long l when l >= int.MinValue && l <= int.MaxValue:
                    result = (int)l;
                    return true;
                case ulong ul when ul <= int.MaxValue:
                    result = (int)ul;
                    return true;
                case string str:
                    return int.TryParse(str.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
                default:
                    return int.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
            }
        }

        private static bool? TryToBool(object? value)
        {
            if (value == null) return null;
            if (value is bool b) return b;
            if (bool.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out bool parsed))
                return parsed;
            return null;
        }

        private static string ToText(object? value)
        {
            if (value == null) return "";
            string text = value is string s
                ? s
                : (Convert.ToString(value, CultureInfo.InvariantCulture) ?? "");
            string trimmed = text.Trim();
            return string.Equals(trimmed, "-", StringComparison.Ordinal) ? "" : trimmed;
        }

        private static string ToHexMaskText(object? value)
        {
            if (value == null) return "";

            switch (value)
            {
                case uint u:
                    return $"0x{u:X}";
                case int i:
                    return $"0x{unchecked((uint)i):X}";
                case ulong ul:
                    return $"0x{unchecked((uint)ul):X}";
                case long l:
                    return $"0x{unchecked((uint)l):X}";
                case ushort us:
                    return $"0x{us:X}";
                case short s:
                    return $"0x{unchecked((ushort)s):X}";
                case string str:
                    string trimmed = str.Trim();
                    if (!trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                        uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint parsed))
                    {
                        return $"0x{parsed:X}";
                    }
                    return trimmed;
                default:
                    return ToText(value);
            }
        }
    }
}
