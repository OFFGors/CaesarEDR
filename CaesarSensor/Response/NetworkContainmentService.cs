using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using CaesarSensor.Diagnostics;
using CaesarSensor.Native;

namespace CaesarSensor.Response
{
    /// <summary>
    /// Нативный сервис сетевой изоляции на базе Windows Filtering Platform (fwpuclnt.dll):
    /// 1) Автоматическая per-process блокировка сети в динамической сессии (FWPM_SESSION_FLAG_DYNAMIC)
    ///    с гарантированным авто-откатом всех фильтров ядром Windows при завершении сенсора + разрыв активных TCP-сессий (SetTcpEntry).
    /// 2) Ручная полная изоляция хоста (--host-isolate / --host-unisolate) с разрешением loopback (127.0.0.0/8, ::1/128).
    /// </summary>
    internal sealed class NetworkContainmentService : IDisposable
    {
        private static readonly Guid DynamicSubLayerGuid = new("8A3B6D4E-9F21-4C7A-B102-CAECAE000001");
        private static readonly Guid HostIsolateProviderGuid = new("8A3B6D4E-9F21-4C7A-B102-CAECAE000010");
        private static readonly Guid HostIsolateSubLayerGuid = new("8A3B6D4E-9F21-4C7A-B102-CAECAE000011");

        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

        private static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
        private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

        private const uint RPC_C_AUTHN_WINNT = 10;
        private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
        private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
        private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
        private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
        private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;

        private const uint FWP_ACTION_BLOCK = 0x00001001;
        private const uint FWP_ACTION_PERMIT = 0x00001002;
        private const uint FWP_MATCH_EQUAL = 0;

        private const uint FWP_EMPTY = 0;
        private const uint FWP_UINT8 = 1;
        private const uint FWP_BYTE_BLOB_TYPE = 12;
        private const uint FWP_V4_ADDR_MASK = 0x100;
        private const uint FWP_V6_ADDR_MASK = 0x101;

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_DISPLAY_DATA0
        {
            public IntPtr name;
            public IntPtr description;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_BYTE_BLOB
        {
            public uint size;
            public IntPtr data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_SESSION0
        {
            public Guid sessionKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public uint txnWaitTimeoutInMSec;
            public uint processId;
            public IntPtr sid;
            public IntPtr username;
            public int kernelMode;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_PROVIDER0
        {
            public Guid providerKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public FWP_BYTE_BLOB providerData;
            public IntPtr serviceName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_SUBLAYER0
        {
            public Guid subLayerKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public IntPtr providerKey;
            public FWP_BYTE_BLOB providerData;
            public ushort weight;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_VALUE0
        {
            public uint type;
            public ulong value;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_CONDITION_VALUE0
        {
            public uint type;
            public IntPtr value;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_FILTER_CONDITION0
        {
            public Guid fieldKey;
            public uint matchType;
            public FWP_CONDITION_VALUE0 conditionValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_ACTION0
        {
            public uint type;
            public Guid filterType;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_FILTER0
        {
            public Guid filterKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public IntPtr providerKey;
            public FWP_BYTE_BLOB providerData;
            public Guid layerKey;
            public Guid subLayerKey;
            public FWP_VALUE0 weight;
            public uint numFilterConditions;
            public IntPtr filterCondition;
            public FWPM_ACTION0 action;
            public ulong rawContext;
            public IntPtr reserved;
            public ulong filterId;
            public FWP_VALUE0 effectiveWeight;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_V4_ADDR_AND_MASK
        {
            public uint addr;
            public uint mask;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_V6_ADDR_AND_MASK
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] addr;
            public byte prefixLength;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_FILTER_ENUM_TEMPLATE0
        {
            public IntPtr providerKey;
            public Guid layerKey;
            public uint enumType;
            public uint flags;
            public IntPtr providerContextTemplate;
            public uint numFilterConditions;
            public IntPtr filterCondition;
            public uint actionMask;
            public IntPtr calloutKey;
        }

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmEngineOpen0(
            [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
            uint authnService,
            IntPtr authIdentity,
            ref FWPM_SESSION0 session,
            out IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmEngineClose0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmProviderAdd0(
            IntPtr engineHandle,
            ref FWPM_PROVIDER0 provider,
            IntPtr sd);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmProviderDeleteByKey0(
            IntPtr engineHandle,
            ref Guid key);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmSubLayerAdd0(
            IntPtr engineHandle,
            ref FWPM_SUBLAYER0 subLayer,
            IntPtr sd);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmSubLayerDeleteByKey0(
            IntPtr engineHandle,
            ref Guid key);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmGetAppIdFromFileName0(
            [MarshalAs(UnmanagedType.LPWStr)] string fileName,
            out IntPtr appId);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern void FwpmFreeMemory0(ref IntPtr p);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterAdd0(
            IntPtr engineHandle,
            ref FWPM_FILTER0 filter,
            IntPtr sd,
            out ulong id);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterDeleteById0(
            IntPtr engineHandle,
            ulong id);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterCreateEnumHandle0(
            IntPtr engineHandle,
            ref FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate,
            out IntPtr enumHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterEnum0(
            IntPtr engineHandle,
            IntPtr enumHandle,
            uint numEntriesRequested,
            out IntPtr entries,
            out uint numEntriesReturned);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterDestroyEnumHandle0(
            IntPtr engineHandle,
            IntPtr enumHandle);

        private sealed class ProcessBlockEntry
        {
            public List<ulong> FilterIds { get; } = new(4);
            public int RefCount { get; set; }
        }

        private readonly bool _enforceMode;
        private readonly ISensorOutput _output;
        private readonly object _wfpLock = new();
        private readonly Dictionary<string, ProcessBlockEntry> _blockedByPath = new(StringComparer.OrdinalIgnoreCase);
        private IntPtr _dynamicEngineHandle = IntPtr.Zero;
        private bool _disposed;

        public NetworkContainmentService(bool enforceMode, ISensorOutput output)
        {
            _enforceMode = enforceMode;
            _output = output;
        }

        public bool IsDynamicEngineActive
        {
            get
            {
                lock (_wfpLock)
                    return _dynamicEngineHandle != IntPtr.Zero;
            }
        }

        /// <summary>
        /// Автоматическая per-process сетевая блокировка: добавляет динамические WFP-фильтры
        /// (ALE_AUTH_CONNECT_V4/V6 + ALE_AUTH_RECV_ACCEPT_V4/V6) для образа и разрывает активные TCP-сессии PID.
        /// </summary>
        public bool TryBlockProcessNetwork(int pid, string imagePath, out string detail, bool allowInAuditForTest = false)
        {
            detail = "";
            if (string.IsNullOrWhiteSpace(imagePath) || !File.Exists(imagePath))
            {
                detail = "Образ процесса отсутствует на диске.";
                return false;
            }

            if (!_enforceMode && !allowInAuditForTest)
            {
                detail = "AUDIT (симуляция WFP-блокировки)";
                return false;
            }

            string normalizedPath;
            try
            {
                normalizedPath = Path.GetFullPath(imagePath);
            }
            catch
            {
                detail = "Некорректный путь образа.";
                return false;
            }

            int killedTcp = pid > 4 ? NativeProcessApi.TerminateTcpConnectionsForPid(pid) : 0;

            lock (_wfpLock)
            {
                if (_disposed)
                {
                    detail = "WFP-сервис остановлен.";
                    return false;
                }

                if (_blockedByPath.TryGetValue(normalizedPath, out ProcessBlockEntry? existing))
                {
                    existing.RefCount++;
                    detail = $"WFP-блок уже активен (refs={existing.RefCount}, разорвано TCP={killedTcp})";
                    return true;
                }

                if (!EnsureDynamicSessionOpenLocked(out string openErr))
                {
                    detail = openErr;
                    return false;
                }

                IntPtr appIdPtr = IntPtr.Zero;
                IntPtr namePtr = IntPtr.Zero;
                IntPtr descPtr = IntPtr.Zero;
                IntPtr condPtr = IntPtr.Zero;
                var addedIds = new List<ulong>(4);

                try
                {
                    uint appRes = FwpmGetAppIdFromFileName0(normalizedPath, out appIdPtr);
                    if (appRes != 0 || appIdPtr == IntPtr.Zero)
                    {
                        detail = $"FwpmGetAppIdFromFileName0 failed (0x{appRes:X8})";
                        return false;
                    }

                    string procName = Path.GetFileName(normalizedPath);
                    namePtr = Marshal.StringToCoTaskMemUni($"CaesarEDR Block {procName}");
                    descPtr = Marshal.StringToCoTaskMemUni($"Dynamic per-process network block for {normalizedPath}");

                    var cond = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = FWPM_CONDITION_ALE_APP_ID,
                        matchType = FWP_MATCH_EQUAL,
                        conditionValue = new FWP_CONDITION_VALUE0
                        {
                            type = FWP_BYTE_BLOB_TYPE,
                            value = appIdPtr
                        }
                    };
                    condPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());
                    Marshal.StructureToPtr(cond, condPtr, false);

                    Guid[] layers =
                    {
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                    };

                    foreach (Guid layer in layers)
                    {
                        var filter = new FWPM_FILTER0
                        {
                            filterKey = Guid.NewGuid(),
                            displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = descPtr },
                            flags = 0,
                            providerKey = IntPtr.Zero,
                            layerKey = layer,
                            subLayerKey = DynamicSubLayerGuid,
                            weight = new FWP_VALUE0 { type = FWP_UINT8, value = 10 },
                            numFilterConditions = 1,
                            filterCondition = condPtr,
                            action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
                        };

                        uint addRes = FwpmFilterAdd0(_dynamicEngineHandle, ref filter, IntPtr.Zero, out ulong filterId);
                        if (addRes != 0)
                        {
                            foreach (ulong id in addedIds)
                                FwpmFilterDeleteById0(_dynamicEngineHandle, id);
                            detail = $"FwpmFilterAdd0 failed (0x{addRes:X8})";
                            return false;
                        }
                        addedIds.Add(filterId);
                    }

                    var entry = new ProcessBlockEntry { RefCount = 1 };
                    entry.FilterIds.AddRange(addedIds);
                    _blockedByPath[normalizedPath] = entry;
                    detail = $"WFP per-process block активен ({addedIds.Count} фильтров, разорвано TCP={killedTcp})";
                    return true;
                }
                finally
                {
                    if (condPtr != IntPtr.Zero)
                        Marshal.FreeHGlobal(condPtr);
                    if (descPtr != IntPtr.Zero)
                        Marshal.FreeCoTaskMem(descPtr);
                    if (namePtr != IntPtr.Zero)
                        Marshal.FreeCoTaskMem(namePtr);
                    if (appIdPtr != IntPtr.Zero)
                        FwpmFreeMemory0(ref appIdPtr);
                }
            }
        }

        public bool UnblockProcessNetwork(string imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath))
                return false;

            string normalizedPath;
            try
            {
                normalizedPath = Path.GetFullPath(imagePath);
            }
            catch
            {
                return false;
            }

            lock (_wfpLock)
            {
                if (!_blockedByPath.TryGetValue(normalizedPath, out ProcessBlockEntry? entry))
                    return false;

                entry.RefCount--;
                if (entry.RefCount > 0)
                    return true;

                _blockedByPath.Remove(normalizedPath);
                if (_dynamicEngineHandle != IntPtr.Zero)
                {
                    foreach (ulong id in entry.FilterIds)
                        FwpmFilterDeleteById0(_dynamicEngineHandle, id);
                }
                return true;
            }
        }

        public void Dispose()
        {
            lock (_wfpLock)
            {
                if (_disposed)
                    return;
                _disposed = true;
                _blockedByPath.Clear();

                if (_dynamicEngineHandle != IntPtr.Zero)
                {
                    // Закрытие динамической сессии (FWPM_SESSION_FLAG_DYNAMIC) атомарно удаляет все фильтры и sublayer.
                    FwpmEngineClose0(_dynamicEngineHandle);
                    _dynamicEngineHandle = IntPtr.Zero;
                }
            }
        }

        private bool EnsureDynamicSessionOpenLocked(out string error)
        {
            error = "";
            if (_dynamicEngineHandle != IntPtr.Zero)
                return true;

            IntPtr sessNamePtr = IntPtr.Zero;
            IntPtr sessDescPtr = IntPtr.Zero;
            IntPtr subNamePtr = IntPtr.Zero;
            IntPtr subDescPtr = IntPtr.Zero;

            try
            {
                sessNamePtr = Marshal.StringToCoTaskMemUni("CaesarEDR Dynamic Containment Session");
                sessDescPtr = Marshal.StringToCoTaskMemUni("Auto-cleanup per-process WFP containment");

                var session = new FWPM_SESSION0
                {
                    displayData = new FWPM_DISPLAY_DATA0 { name = sessNamePtr, description = sessDescPtr },
                    flags = FWPM_SESSION_FLAG_DYNAMIC
                };

                uint openRes = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out IntPtr handle);
                if (openRes != 0 || handle == IntPtr.Zero)
                {
                    error = $"FwpmEngineOpen0(DYNAMIC) failed (0x{openRes:X8})";
                    return false;
                }

                subNamePtr = Marshal.StringToCoTaskMemUni("CaesarEDR Dynamic SubLayer");
                subDescPtr = Marshal.StringToCoTaskMemUni("Per-process network containment sublayer");

                var subLayer = new FWPM_SUBLAYER0
                {
                    subLayerKey = DynamicSubLayerGuid,
                    displayData = new FWPM_DISPLAY_DATA0 { name = subNamePtr, description = subDescPtr },
                    weight = 0xFF00
                };

                uint subRes = FwpmSubLayerAdd0(handle, ref subLayer, IntPtr.Zero);
                if (subRes != 0 && subRes != FWP_E_ALREADY_EXISTS)
                {
                    FwpmEngineClose0(handle);
                    error = $"FwpmSubLayerAdd0 failed (0x{subRes:X8})";
                    return false;
                }

                _dynamicEngineHandle = handle;
                return true;
            }
            finally
            {
                if (subDescPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(subDescPtr);
                if (subNamePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(subNamePtr);
                if (sessDescPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(sessDescPtr);
                if (sessNamePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(sessNamePtr);
            }
        }

        /// <summary>
        /// Ручная полная сетевая изоляция хоста (--host-isolate / --host-unisolate):
        /// разрешает только loopback (127.0.0.0/8 и ::1/128) и блокирует весь остальной исходящий/входящий трафик.
        /// </summary>
        public static int RunHostIsolationCli(bool isolate)
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                var principal = new WindowsPrincipal(identity);
                if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    Console.Error.WriteLine("[WFP-ERR] Для управления изоляцией хоста требуются права администратора.");
                    return 1;
                }
            }

            return isolate ? EnableHostIsolation() : DisableHostIsolation();
        }

        private static int EnableHostIsolation()
        {
            IntPtr engine = IntPtr.Zero;
            IntPtr sessName = IntPtr.Zero;
            IntPtr provName = IntPtr.Zero;
            IntPtr subName = IntPtr.Zero;
            IntPtr provKeyPtr = IntPtr.Zero;
            IntPtr v4AddrPtr = IntPtr.Zero;
            IntPtr v6AddrPtr = IntPtr.Zero;
            IntPtr v4CondPtr = IntPtr.Zero;
            IntPtr v6CondPtr = IntPtr.Zero;
            IntPtr permitNamePtr = IntPtr.Zero;
            IntPtr blockNamePtr = IntPtr.Zero;

            try
            {
                sessName = Marshal.StringToCoTaskMemUni("CaesarEDR Host Isolate CLI");
                var session = new FWPM_SESSION0
                {
                    displayData = new FWPM_DISPLAY_DATA0 { name = sessName },
                    flags = 0 // Постоянные фильтры до явного --host-unisolate
                };

                uint openRes = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out engine);
                if (openRes != 0 || engine == IntPtr.Zero)
                {
                    Console.Error.WriteLine($"[WFP-ERR] FwpmEngineOpen0 failed (0x{openRes:X8}).");
                    return 1;
                }

                // Сначала вычищаем старые фильтры, если изоляция уже включалась.
                DeleteFiltersByProvider(engine, HostIsolateProviderGuid);

                provName = Marshal.StringToCoTaskMemUni("CaesarEDR Host Isolation Provider");
                var provider = new FWPM_PROVIDER0
                {
                    providerKey = HostIsolateProviderGuid,
                    displayData = new FWPM_DISPLAY_DATA0 { name = provName }
                };
                uint provRes = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
                if (provRes != 0 && provRes != FWP_E_ALREADY_EXISTS)
                {
                    Console.Error.WriteLine($"[WFP-ERR] FwpmProviderAdd0 failed (0x{provRes:X8}).");
                    return 1;
                }

                provKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
                Marshal.StructureToPtr(HostIsolateProviderGuid, provKeyPtr, false);

                subName = Marshal.StringToCoTaskMemUni("CaesarEDR Host Isolation SubLayer");
                var subLayer = new FWPM_SUBLAYER0
                {
                    subLayerKey = HostIsolateSubLayerGuid,
                    displayData = new FWPM_DISPLAY_DATA0 { name = subName },
                    providerKey = provKeyPtr,
                    weight = 0xFFFF
                };
                uint subRes = FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
                if (subRes != 0 && subRes != FWP_E_ALREADY_EXISTS)
                {
                    Console.Error.WriteLine($"[WFP-ERR] FwpmSubLayerAdd0 failed (0x{subRes:X8}).");
                    return 1;
                }

                // Loopback IPv4: 127.0.0.0/8 (host byte order)
                var v4Loop = new FWP_V4_ADDR_AND_MASK { addr = 0x7F000000u, mask = 0xFF000000u };
                v4AddrPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWP_V4_ADDR_AND_MASK>());
                Marshal.StructureToPtr(v4Loop, v4AddrPtr, false);
                var v4Cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_V4_ADDR_MASK, value = v4AddrPtr }
                };
                v4CondPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());
                Marshal.StructureToPtr(v4Cond, v4CondPtr, false);

                // Loopback IPv6: ::1/128
                byte[] v6Bytes = new byte[16];
                v6Bytes[15] = 1;
                var v6Loop = new FWP_V6_ADDR_AND_MASK { addr = v6Bytes, prefixLength = 128 };
                v6AddrPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWP_V6_ADDR_AND_MASK>());
                Marshal.StructureToPtr(v6Loop, v6AddrPtr, false);
                var v6Cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_V6_ADDR_MASK, value = v6AddrPtr }
                };
                v6CondPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());
                Marshal.StructureToPtr(v6Cond, v6CondPtr, false);

                permitNamePtr = Marshal.StringToCoTaskMemUni("CaesarEDR Host Isolate Permit Loopback");
                blockNamePtr = Marshal.StringToCoTaskMemUni("CaesarEDR Host Isolate Block All");

                (Guid Layer, IntPtr LoopCond)[] layers =
                {
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, v4CondPtr),
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, v4CondPtr),
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6CondPtr),
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6CondPtr)
                };

                foreach (var (layer, loopCond) in layers)
                {
                    var permitFilter = new FWPM_FILTER0
                    {
                        filterKey = Guid.NewGuid(),
                        displayData = new FWPM_DISPLAY_DATA0 { name = permitNamePtr },
                        providerKey = provKeyPtr,
                        layerKey = layer,
                        subLayerKey = HostIsolateSubLayerGuid,
                        weight = new FWP_VALUE0 { type = FWP_UINT8, value = 15 },
                        numFilterConditions = 1,
                        filterCondition = loopCond,
                        action = new FWPM_ACTION0 { type = FWP_ACTION_PERMIT }
                    };
                    uint r1 = FwpmFilterAdd0(engine, ref permitFilter, IntPtr.Zero, out _);
                    if (r1 != 0)
                    {
                        Console.Error.WriteLine($"[WFP-ERR] Не удалось добавить Permit Loopback фильтр (0x{r1:X8}).");
                        return 1;
                    }

                    var blockFilter = new FWPM_FILTER0
                    {
                        filterKey = Guid.NewGuid(),
                        displayData = new FWPM_DISPLAY_DATA0 { name = blockNamePtr },
                        providerKey = provKeyPtr,
                        layerKey = layer,
                        subLayerKey = HostIsolateSubLayerGuid,
                        weight = new FWP_VALUE0 { type = FWP_UINT8, value = 1 },
                        numFilterConditions = 0,
                        filterCondition = IntPtr.Zero,
                        action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
                    };
                    uint r2 = FwpmFilterAdd0(engine, ref blockFilter, IntPtr.Zero, out _);
                    if (r2 != 0)
                    {
                        Console.Error.WriteLine($"[WFP-ERR] Не удалось добавить Block All фильтр (0x{r2:X8}).");
                        return 1;
                    }
                }

                Console.WriteLine("[WFP-OK] Хост переведён в режим ручной сетевой изоляции (разрешён только loopback 127.0.0.0/8 и ::1/128).");
                Console.WriteLine("         Для снятия изоляции выполните: CaesarSensor.exe --host-unisolate");
                return 0;
            }
            finally
            {
                if (blockNamePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(blockNamePtr);
                if (permitNamePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(permitNamePtr);
                if (v6CondPtr != IntPtr.Zero) Marshal.FreeHGlobal(v6CondPtr);
                if (v4CondPtr != IntPtr.Zero) Marshal.FreeHGlobal(v4CondPtr);
                if (v6AddrPtr != IntPtr.Zero) Marshal.FreeHGlobal(v6AddrPtr);
                if (v4AddrPtr != IntPtr.Zero) Marshal.FreeHGlobal(v4AddrPtr);
                if (provKeyPtr != IntPtr.Zero) Marshal.FreeHGlobal(provKeyPtr);
                if (subName != IntPtr.Zero) Marshal.FreeCoTaskMem(subName);
                if (provName != IntPtr.Zero) Marshal.FreeCoTaskMem(provName);
                if (sessName != IntPtr.Zero) Marshal.FreeCoTaskMem(sessName);
                if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            }
        }

        private static int DisableHostIsolation()
        {
            IntPtr engine = IntPtr.Zero;
            IntPtr sessName = IntPtr.Zero;
            try
            {
                sessName = Marshal.StringToCoTaskMemUni("CaesarEDR Host Unisolate CLI");
                var session = new FWPM_SESSION0
                {
                    displayData = new FWPM_DISPLAY_DATA0 { name = sessName },
                    flags = 0
                };

                uint openRes = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out engine);
                if (openRes != 0 || engine == IntPtr.Zero)
                {
                    Console.Error.WriteLine($"[WFP-ERR] FwpmEngineOpen0 failed (0x{openRes:X8}).");
                    return 1;
                }

                int removed = DeleteFiltersByProvider(engine, HostIsolateProviderGuid);
                Guid subKey = HostIsolateSubLayerGuid;
                Guid provKey = HostIsolateProviderGuid;
                uint subDel = FwpmSubLayerDeleteByKey0(engine, ref subKey);
                uint provDel = FwpmProviderDeleteByKey0(engine, ref provKey);

                bool subOk = subDel == 0 || subDel == FWP_E_SUBLAYER_NOT_FOUND;
                bool provOk = provDel == 0 || provDel == FWP_E_PROVIDER_NOT_FOUND;
                if (!subOk || !provOk)
                {
                    Console.Error.WriteLine($"[WFP-WARN] Удалено фильтров: {removed}, subLayer=0x{subDel:X8}, provider=0x{provDel:X8}.");
                }
                else
                {
                    Console.WriteLine($"[WFP-OK] Ручная изоляция хоста снята (удалено WFP-фильтров: {removed}).");
                }
                return 0;
            }
            finally
            {
                if (sessName != IntPtr.Zero) Marshal.FreeCoTaskMem(sessName);
                if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            }
        }

        private static int DeleteFiltersByProvider(IntPtr engine, Guid providerGuid)
        {
            IntPtr provKeyPtr = IntPtr.Zero;
            IntPtr enumHandle = IntPtr.Zero;
            int removed = 0;

            try
            {
                provKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
                Marshal.StructureToPtr(providerGuid, provKeyPtr, false);

                var template = new FWPM_FILTER_ENUM_TEMPLATE0
                {
                    providerKey = provKeyPtr,
                    actionMask = 0xFFFFFFFF
                };

                if (FwpmFilterCreateEnumHandle0(engine, ref template, out enumHandle) != 0 || enumHandle == IntPtr.Zero)
                    return 0;

                while (true)
                {
                    IntPtr entriesPtr = IntPtr.Zero;
                    uint res = FwpmFilterEnum0(engine, enumHandle, 64, out entriesPtr, out uint returned);
                    if (res != 0 || returned == 0 || entriesPtr == IntPtr.Zero)
                        break;

                    try
                    {
                        for (int i = 0; i < returned; i++)
                        {
                            IntPtr filterPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                            if (filterPtr == IntPtr.Zero)
                                continue;

                            var f = Marshal.PtrToStructure<FWPM_FILTER0>(filterPtr);
                            uint delRes = FwpmFilterDeleteById0(engine, f.filterId);
                            if (delRes == 0 || delRes == FWP_E_FILTER_NOT_FOUND)
                                removed++;
                        }
                    }
                    finally
                    {
                        FwpmFreeMemory0(ref entriesPtr);
                    }
                }

                return removed;
            }
            finally
            {
                if (enumHandle != IntPtr.Zero)
                    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
                if (provKeyPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(provKeyPtr);
            }
        }
    }
}
