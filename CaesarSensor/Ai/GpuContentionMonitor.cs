using System;
using System.Globalization;
using System.Runtime.InteropServices;
using CaesarSensor.Native;
using CaesarSensor.Runtime;

namespace CaesarSensor.Ai
{
    internal readonly record struct GpuContentionSnapshot(
        bool IsExternalGpuBusy,
        double External3DAndComputePercent,
        double DedicatedVramUsedMb,
        double DiscreteVramTotalMb,
        bool TransitionedToBusy);

    /// <summary>
    /// Session-0 совместимый монитор нагрузки GPU и VRAM на базе локале-независимых WDDM PDH счётчиков
    /// (PdhAddEnglishCounterW + DXGI DedicatedVideoMemory + привязка к AdapterLuid дискретной GPU).
    /// Исключает собственный PID Ollama из подсчёта 3D/Compute нагрузки и использует sticky-флаг выгрузки,
    /// чтобы фоновые проверки IsExternalGpuBusy() из CaesarBrain не теряли событие перехода в Busy.
    /// </summary>
    internal sealed class GpuContentionMonitor : IDisposable
    {
        public static readonly GpuContentionMonitor Shared = new();

        private const double BusyEngineThresholdPercent = 45.0;
        private const double CalmEngineThresholdPercent = 25.0;
        private const double MinFreeVramHeadroomMb = 1200.0;
        private const double MinDiscreteVramToEvaluateMb = 2048.0;
        private static readonly TimeSpan SampleInterval = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan CalmRecoveryHold = TimeSpan.FromSeconds(30);

        private const uint PDH_FMT_DOUBLE = 0x00000200;
        private const uint PDH_FMT_LARGE = 0x00000400;
        private const uint PDH_MORE_DATA = 0x800007D2;

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhOpenQuery(string? szDataSource, IntPtr dwUserData, out IntPtr phQuery);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhAddEnglishCounterW(IntPtr hQuery, string szFullCounterPath, IntPtr dwUserData, out IntPtr phCounter);

        [DllImport("pdh.dll")]
        private static extern uint PdhCollectQueryData(IntPtr hQuery);

        [DllImport("pdh.dll")]
        private static extern uint PdhCloseQuery(IntPtr hQuery);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhGetFormattedCounterArrayW(
            IntPtr hCounter,
            uint dwFormat,
            ref uint lpdwBufferSize,
            out uint lpdwItemCount,
            IntPtr itemBuffer);

        [DllImport("dxgi.dll")]
        private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);

        [StructLayout(LayoutKind.Sequential)]
        private struct PDH_FMT_COUNTERVALUE_DOUBLE
        {
            public uint CStatus;
            public double DoubleValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PDH_FMT_COUNTERVALUE_ITEM_DOUBLE
        {
            public IntPtr SzName;
            public PDH_FMT_COUNTERVALUE_DOUBLE FmtValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PDH_FMT_COUNTERVALUE_LARGE
        {
            public uint CStatus;
            public long LargeValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PDH_FMT_COUNTERVALUE_ITEM_LARGE
        {
            public IntPtr SzName;
            public PDH_FMT_COUNTERVALUE_LARGE FmtValue;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DXGI_ADAPTER_DESC1
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string Description;
            public uint VendorId;
            public uint DeviceId;
            public uint SubSysId;
            public uint Revision;
            public UIntPtr DedicatedVideoMemory;
            public UIntPtr DedicatedSystemMemory;
            public UIntPtr SharedSystemMemory;
            public uint AdapterLuidLow;
            public int AdapterLuidHigh;
            public uint Flags;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int EnumAdapters1Delegate(IntPtr factory, uint index, out IntPtr adapter);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int GetDesc1Delegate(IntPtr adapter1, out DXGI_ADAPTER_DESC1 desc);

        private readonly object _sync = new();
        private IntPtr _hQuery;
        private IntPtr _h3dCounter;
        private IntPtr _hComputeCounter;
        private IntPtr _hLocalMemCounter;
        private IntPtr _hDedicatedMemCounter;
        private bool _initialized;
        private bool _pdhAvailable;
        private double _discreteVramTotalMb;
        private string _discreteAdapterLuidToken = "";

        private DateTime _lastSampleUtc = DateTime.MinValue;
        private int _consecutiveHighSamples;
        private DateTime? _calmSinceUtc;
        private bool _isBusy;
        private bool _unloadPendingForBusySession;
        private GpuContentionSnapshot _lastSnapshot;

        internal GpuContentionMonitor() { }

        public bool IsExternalGpuBusy()
        {
            if (!SensorConfig.Current.PausePostmortemOnGpuLoad)
                return false;

            // Никогда не забираем sticky-триггер выгрузки VRAM из вспомогательных проверок CaesarBrain.
            return Sample(ollamaInferenceActive: false, consumeBusyTransition: false).IsExternalGpuBusy;
        }

        public GpuContentionSnapshot Sample(bool ollamaInferenceActive = false, bool consumeBusyTransition = false)
        {
            if (!SensorConfig.Current.PausePostmortemOnGpuLoad)
                return new GpuContentionSnapshot(false, 0, 0, _discreteVramTotalMb, false);

            lock (_sync)
            {
                DateTime nowUtc = DateTime.UtcNow;
                if (_initialized && (nowUtc - _lastSampleUtc) < SampleInterval)
                {
                    bool pending = ConsumeBusyTransitionLocked(consumeBusyTransition);
                    return _lastSnapshot with { TransitionedToBusy = pending };
                }

                EnsureInitializedLocked();
                _lastSampleUtc = nowUtc;

                if (!_pdhAvailable || _hQuery == IntPtr.Zero)
                {
                    _lastSnapshot = new GpuContentionSnapshot(false, 0, 0, _discreteVramTotalMb, false);
                    return _lastSnapshot;
                }

                if (PdhCollectQueryData(_hQuery) != 0)
                {
                    bool pendingOnErr = ConsumeBusyTransitionLocked(consumeBusyTransition);
                    _lastSnapshot = _lastSnapshot with { TransitionedToBusy = pendingOnErr };
                    return _lastSnapshot;
                }

                int ollamaPid = ResolveOllamaPidSafe();
                bool ok3d = TryReadEngineUtilizationExcludingPid(_h3dCounter, ollamaPid, out double util3d);
                bool okCompute = _hComputeCounter == IntPtr.Zero;
                double utilCompute = 0.0;
                if (_hComputeCounter != IntPtr.Zero)
                    okCompute = TryReadEngineUtilizationExcludingPid(_hComputeCounter, ollamaPid, out utilCompute);

                bool okLocalMem = _hLocalMemCounter == IntPtr.Zero;
                double localMemMb = 0.0;
                if (_hLocalMemCounter != IntPtr.Zero)
                    okLocalMem = TryReadAdapterMemoryMb(_hLocalMemCounter, _discreteAdapterLuidToken, out localMemMb);

                bool okDedMem = _hDedicatedMemCounter == IntPtr.Zero;
                double dedMemMb = 0.0;
                if (_hDedicatedMemCounter != IntPtr.Zero)
                    okDedMem = TryReadAdapterMemoryMb(_hDedicatedMemCounter, _discreteAdapterLuidToken, out dedMemMb);

                // Если все PDH-счётчики сорвались из-за временной перестройки WDDM-инстансов (PDH_MORE_DATA),
                // не сбрасываем гистерезис _consecutiveHighSamples / _isBusy в 0.
                if (!ok3d && !okLocalMem && !okDedMem)
                {
                    bool pendingPreserve = ConsumeBusyTransitionLocked(consumeBusyTransition);
                    _lastSnapshot = _lastSnapshot with { TransitionedToBusy = pendingPreserve };
                    return _lastSnapshot;
                }

                double totalExternalUtil = Math.Min(100.0, util3d + (okCompute ? utilCompute : 0.0));
                double usedVramMb = Math.Max(localMemMb, dedMemMb);

                ApplyObservationLocked(totalExternalUtil, usedVramMb, ollamaInferenceActive, nowUtc);

                bool transitioned = ConsumeBusyTransitionLocked(consumeBusyTransition);
                _lastSnapshot = new GpuContentionSnapshot(
                    _isBusy,
                    Math.Round(totalExternalUtil, 1),
                    Math.Round(usedVramMb, 1),
                    Math.Round(_discreteVramTotalMb, 1),
                    transitioned);
                return _lastSnapshot;
            }
        }

        /// <summary>
        /// Детерминированный шаг конечного автомата гистерезиса (выделен для чистых unit-тестов без зависимости от PDH/GPU хоста).
        /// </summary>
        internal GpuContentionSnapshot RecordSyntheticObservationForTest(
            double totalExternalUtil,
            double usedVramMb,
            double discreteVramTotalMb,
            DateTime nowUtc,
            bool ollamaInferenceActive = false,
            bool consumeBusyTransition = false)
        {
            lock (_sync)
            {
                _discreteVramTotalMb = discreteVramTotalMb;
                ApplyObservationLocked(totalExternalUtil, usedVramMb, ollamaInferenceActive, nowUtc);
                bool transitioned = ConsumeBusyTransitionLocked(consumeBusyTransition);
                _lastSnapshot = new GpuContentionSnapshot(
                    _isBusy,
                    Math.Round(totalExternalUtil, 1),
                    Math.Round(usedVramMb, 1),
                    Math.Round(_discreteVramTotalMb, 1),
                    transitioned);
                return _lastSnapshot;
            }
        }

        private void ApplyObservationLocked(double totalExternalUtil, double usedVramMb, bool ollamaInferenceActive, DateTime nowUtc)
        {
            bool vramTight = !ollamaInferenceActive &&
                             _discreteVramTotalMb >= MinDiscreteVramToEvaluateMb &&
                             usedVramMb > 0.0 &&
                             (_discreteVramTotalMb - usedVramMb) < MinFreeVramHeadroomMb;

            bool snapshotHigh = totalExternalUtil >= BusyEngineThresholdPercent || vramTight;
            bool snapshotCalm = totalExternalUtil < CalmEngineThresholdPercent && !vramTight;

            if (snapshotHigh)
            {
                _consecutiveHighSamples++;
                _calmSinceUtc = null;
                if (!_isBusy && _consecutiveHighSamples >= 2)
                {
                    _isBusy = true;
                    _unloadPendingForBusySession = true;
                }
            }
            else
            {
                _consecutiveHighSamples = 0;
                if (_isBusy)
                {
                    if (snapshotCalm)
                    {
                        _calmSinceUtc ??= nowUtc;
                        if ((nowUtc - _calmSinceUtc.Value) >= CalmRecoveryHold)
                        {
                            _isBusy = false;
                            _calmSinceUtc = null;
                            _unloadPendingForBusySession = false;
                        }
                    }
                    else
                    {
                        _calmSinceUtc = null;
                    }
                }
            }
        }

        private bool ConsumeBusyTransitionLocked(bool consume)
        {
            if (!consume || !_unloadPendingForBusySession)
                return false;

            _unloadPendingForBusySession = false;
            return true;
        }

        private void EnsureInitializedLocked()
        {
            if (_initialized)
                return;
            _initialized = true;

            (_discreteVramTotalMb, _discreteAdapterLuidToken) = QueryMaxDiscreteAdapterInfo();

            if (PdhOpenQuery(null, IntPtr.Zero, out _hQuery) != 0 || _hQuery == IntPtr.Zero)
            {
                _hQuery = IntPtr.Zero;
                return;
            }

            uint s3d = PdhAddEnglishCounterW(_hQuery, @"\GPU Engine(*engtype_3D)\Utilization Percentage", IntPtr.Zero, out _h3dCounter);
            _ = PdhAddEnglishCounterW(_hQuery, @"\GPU Engine(*engtype_Compute*)\Utilization Percentage", IntPtr.Zero, out _hComputeCounter);
            _ = PdhAddEnglishCounterW(_hQuery, @"\GPU Local Adapter Memory(*)\Local Usage", IntPtr.Zero, out _hLocalMemCounter);
            _ = PdhAddEnglishCounterW(_hQuery, @"\GPU Adapter Memory(*)\Dedicated Usage", IntPtr.Zero, out _hDedicatedMemCounter);

            if (s3d == 0)
            {
                // Первичный сбор базы для расчёта дельты на следующем шаге.
                _ = PdhCollectQueryData(_hQuery);
                _pdhAvailable = true;
            }
            else
            {
                PdhCloseQuery(_hQuery);
                _hQuery = IntPtr.Zero;
            }
        }

        private static int ResolveOllamaPidSafe()
        {
            try
            {
                if (Uri.TryCreate(SensorConfig.Current.OllamaUrl, UriKind.Absolute, out Uri? uri) && uri.IsLoopback)
                {
                    int port = uri.Port > 0 ? uri.Port : 11434;
                    if (NativeProcessApi.TryGetTcpListenerPid(port, out int pid))
                        return pid;
                }
            }
            catch
            {
                // Отказоустойчивый fallback: считаем без вычета PID.
            }
            return 0;
        }

        private static bool TryReadEngineUtilizationExcludingPid(IntPtr hCounter, int excludePid, out double utilization)
        {
            utilization = 0.0;
            if (hCounter == IntPtr.Zero)
                return false;

            uint bufSize = 0;
            uint count = 0;
            uint st = PdhGetFormattedCounterArrayW(hCounter, PDH_FMT_DOUBLE, ref bufSize, out count, IntPtr.Zero);
            if ((st != PDH_MORE_DATA && st != 0) || bufSize == 0 || bufSize > 8 * 1024 * 1024)
                return false;

            for (int attempt = 0; attempt < 3; attempt++)
            {
                // Запас 25% против роста числа WDDM-инстансов между sizing и чтением.
                uint allocSize = Math.Min(8u * 1024u * 1024u, bufSize + Math.Max(4096u, bufSize / 4u));
                uint callSize = allocSize;
                IntPtr buf = Marshal.AllocHGlobal((int)allocSize);
                try
                {
                    st = PdhGetFormattedCounterArrayW(hCounter, PDH_FMT_DOUBLE, ref callSize, out count, buf);
                    if (st == PDH_MORE_DATA)
                    {
                        bufSize = callSize;
                        continue;
                    }
                    if (st != 0)
                        return false;
                    if (count == 0)
                        return true;

                    string excludePrefix = excludePid > 4 ? $"pid_{excludePid.ToString(CultureInfo.InvariantCulture)}_" : "";
                    int itemSize = Marshal.SizeOf<PDH_FMT_COUNTERVALUE_ITEM_DOUBLE>();
                    double sum = 0.0;
                    for (uint i = 0; i < count; i++)
                    {
                        var item = Marshal.PtrToStructure<PDH_FMT_COUNTERVALUE_ITEM_DOUBLE>(IntPtr.Add(buf, (int)(i * itemSize)));
                        if (item.FmtValue.CStatus != 0)
                            continue;

                        if (excludePrefix.Length > 0 && item.SzName != IntPtr.Zero)
                        {
                            string? name = Marshal.PtrToStringUni(item.SzName);
                            if (!string.IsNullOrEmpty(name) && name.StartsWith(excludePrefix, StringComparison.OrdinalIgnoreCase))
                                continue;
                        }

                        double v = item.FmtValue.DoubleValue;
                        if (double.IsFinite(v) && v > 0.0)
                            sum += v;
                    }
                    utilization = sum;
                    return true;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }

            return false;
        }

        private static bool TryReadAdapterMemoryMb(IntPtr hCounter, string? preferredLuidToken, out double usedMb)
        {
            usedMb = 0.0;
            if (hCounter == IntPtr.Zero)
                return false;

            uint bufSize = 0;
            uint count = 0;
            uint st = PdhGetFormattedCounterArrayW(hCounter, PDH_FMT_LARGE, ref bufSize, out count, IntPtr.Zero);
            if ((st != PDH_MORE_DATA && st != 0) || bufSize == 0 || bufSize > 4 * 1024 * 1024)
                return false;

            for (int attempt = 0; attempt < 3; attempt++)
            {
                uint allocSize = Math.Min(4u * 1024u * 1024u, bufSize + Math.Max(2048u, bufSize / 4u));
                uint callSize = allocSize;
                IntPtr buf = Marshal.AllocHGlobal((int)allocSize);
                try
                {
                    st = PdhGetFormattedCounterArrayW(hCounter, PDH_FMT_LARGE, ref callSize, out count, buf);
                    if (st == PDH_MORE_DATA)
                    {
                        bufSize = callSize;
                        continue;
                    }
                    if (st != 0)
                        return false;
                    if (count == 0)
                        return true;

                    int itemSize = Marshal.SizeOf<PDH_FMT_COUNTERVALUE_ITEM_LARGE>();
                    bool hasPreferredToken = !string.IsNullOrEmpty(preferredLuidToken);
                    bool matchedPreferred = false;
                    double preferredMb = 0.0;
                    double fallbackMaxMb = 0.0;

                    for (uint i = 0; i < count; i++)
                    {
                        var item = Marshal.PtrToStructure<PDH_FMT_COUNTERVALUE_ITEM_LARGE>(IntPtr.Add(buf, (int)(i * itemSize)));
                        if (item.FmtValue.CStatus != 0 || item.FmtValue.LargeValue <= 0)
                            continue;

                        double mb = item.FmtValue.LargeValue / (1024.0 * 1024.0);
                        if (mb > fallbackMaxMb)
                            fallbackMaxMb = mb;

                        if (hasPreferredToken && item.SzName != IntPtr.Zero)
                        {
                            string? name = Marshal.PtrToStringUni(item.SzName);
                            if (!string.IsNullOrEmpty(name) &&
                                name.StartsWith(preferredLuidToken!, StringComparison.OrdinalIgnoreCase))
                            {
                                matchedPreferred = true;
                                if (mb > preferredMb)
                                    preferredMb = mb;
                            }
                        }
                    }

                    // Если нашли именно дискретный адаптер по AdapterLuid — используем только его VRAM,
                    // не смешивая с shared-памятью встроенной iGPU.
                    usedMb = matchedPreferred ? preferredMb : fallbackMaxMb;
                    return true;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }

            return false;
        }

        internal static string FormatWddmLuidToken(int luidHigh, uint luidLow) =>
            $"luid_0x{unchecked((uint)luidHigh):X8}_0x{luidLow:X8}_";

        private static (double MaxVramMb, string LuidToken) QueryMaxDiscreteAdapterInfo()
        {
            Guid iidFactory1 = new("770aae78-f26f-4dba-a829-253c83d1b387");
            IntPtr factory = IntPtr.Zero;
            try
            {
                if (CreateDXGIFactory1(ref iidFactory1, out factory) < 0 || factory == IntPtr.Zero)
                    return (0.0, "");

                IntPtr vtbl = Marshal.ReadIntPtr(factory);
                // IDXGIFactory1::EnumAdapters1 = vtable slot 12
                var enumAdapters1 = Marshal.GetDelegateForFunctionPointer<EnumAdapters1Delegate>(
                    Marshal.ReadIntPtr(vtbl, 12 * IntPtr.Size));

                double maxMb = 0.0;
                string bestLuidToken = "";
                for (uint idx = 0; idx < 16; idx++)
                {
                    if (enumAdapters1(factory, idx, out IntPtr adapter) < 0 || adapter == IntPtr.Zero)
                        break;

                    try
                    {
                        IntPtr avtbl = Marshal.ReadIntPtr(adapter);
                        // IDXGIAdapter1::GetDesc1 = vtable slot 10
                        var getDesc1 = Marshal.GetDelegateForFunctionPointer<GetDesc1Delegate>(
                            Marshal.ReadIntPtr(avtbl, 10 * IntPtr.Size));

                        if (getDesc1(adapter, out DXGI_ADAPTER_DESC1 desc) >= 0)
                        {
                            // Пропускаем программный адаптер WARP (DXGI_ADAPTER_FLAG_SOFTWARE = 2).
                            if ((desc.Flags & 2u) != 0)
                                continue;

                            double mb = desc.DedicatedVideoMemory.ToUInt64() / (1024.0 * 1024.0);
                            if (mb > maxMb)
                            {
                                maxMb = mb;
                                bestLuidToken = FormatWddmLuidToken(desc.AdapterLuidHigh, desc.AdapterLuidLow);
                            }
                        }
                    }
                    finally
                    {
                        Marshal.Release(adapter);
                    }
                }

                return (maxMb, bestLuidToken);
            }
            catch
            {
                return (0.0, "");
            }
            finally
            {
                if (factory != IntPtr.Zero)
                    Marshal.Release(factory);
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_hQuery != IntPtr.Zero)
                {
                    PdhCloseQuery(_hQuery);
                    _hQuery = IntPtr.Zero;
                }

                _h3dCounter = IntPtr.Zero;
                _hComputeCounter = IntPtr.Zero;
                _hLocalMemCounter = IntPtr.Zero;
                _hDedicatedMemCounter = IntPtr.Zero;
                _initialized = false;
                _pdhAvailable = false;
                _consecutiveHighSamples = 0;
                _calmSinceUtc = null;
                _isBusy = false;
                _unloadPendingForBusySession = false;
                _lastSampleUtc = DateTime.MinValue;
            }
        }
    }
}
