using System;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using CaesarSensor.Diagnostics;

namespace CaesarSensor.Telemetry
{
    public readonly record struct DotNetAssemblyLoadEvent(
        int ProcessId,
        ulong AssemblyId,
        uint ModuleFlags,
        string ModuleILPath,
        string ModuleNativePath,
        DateTime UtcTime);

    /// <summary>
    /// Нативный ETW-потребитель реального времени для Microsoft-Windows-DotNETRuntime (LoaderKeyword = 0x8).
    /// Отлавливает fileless-загрузку .NET-сборок из памяти (Assembly.Load(byte[]) / LoadFromStream),
    /// отсекая штатные JIT Dynamic-сборки (0x4), NGEN Native-образы (0x2) и обычные DLL с путём на диске.
    /// </summary>
    internal sealed class DotNetRuntimeEtwSource : IDisposable
    {
        private const string SessionName = "CaesarEtwDotNetRuntime";
        private static readonly Guid DotNetRuntimeProviderGuid = new("e13c0d23-ccbc-4e12-931b-d9cc2eee27e4");
        private static readonly Guid ControlGuid = new("d7b1e680-39b2-46c0-9b48-34114c210101");

        private const ulong LoaderKeyword = 0x8UL;
        private const byte TraceLevelInformation = 4;
        private const ushort EventIdModuleLoad = 152;

        private const uint ModuleFlagNative = 0x00000002;
        private const uint ModuleFlagDynamic = 0x00000004;

        private const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
        private const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
        private const uint EVENT_TRACE_CONTROL_STOP = 1;
        private const uint EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0;
        private const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
        private const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        private const int ERROR_SUCCESS = 0;
        private const int ERROR_ALREADY_EXISTS = 183;
        private const int ERROR_WMI_INSTANCE_NOT_FOUND = 4201;
        private static readonly ulong InvalidProcessTraceHandle = ulong.MaxValue;

        [StructLayout(LayoutKind.Sequential)]
        private struct WNODE_HEADER
        {
            public uint BufferSize;
            public uint ProviderId;
            public ulong HistoricalContext;
            public long TimeStamp;
            public Guid Guid;
            public uint ClientContext;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE_PROPERTIES
        {
            public WNODE_HEADER Wnode;
            public uint BufferSize;
            public uint MinimumBuffers;
            public uint MaximumBuffers;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint FlushTimer;
            public uint EnableFlags;
            public int AgeLimit;
            public uint NumberOfBuffers;
            public uint FreeBuffers;
            public uint EventsLost;
            public uint BuffersWritten;
            public uint LogBuffersLost;
            public uint RealTimeBuffersLost;
            public IntPtr LoggerThreadId;
            public uint LogFileNameOffset;
            public uint LoggerNameOffset;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_DESCRIPTOR
        {
            public ushort Id;
            public byte Version;
            public byte Channel;
            public byte Level;
            public byte Opcode;
            public ushort Task;
            public ulong Keyword;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_HEADER
        {
            public ushort Size;
            public ushort HeaderType;
            public ushort Flags;
            public ushort EventProperty;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid ProviderId;
            public EVENT_DESCRIPTOR EventDescriptor;
            public ulong ProcessorTime;
            public Guid ActivityId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ETW_BUFFER_CONTEXT
        {
            public byte ProcessorNumber;
            public byte Alignment;
            public ushort LoggerId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_RECORD
        {
            public EVENT_HEADER EventHeader;
            public ETW_BUFFER_CONTEXT BufferContext;
            public ushort ExtendedDataCount;
            public ushort UserDataLength;
            public IntPtr ExtendedData;
            public IntPtr UserData;
            public IntPtr UserContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE_HEADER
        {
            public ushort Size;
            public ushort FieldTypeFlags;
            public uint Version;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid Guid;
            public ulong ProcessorTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE
        {
            public EVENT_TRACE_HEADER Header;
            public uint InstanceId;
            public uint ParentInstanceId;
            public Guid ParentGuid;
            public IntPtr MofData;
            public uint MofLength;
            public ETW_BUFFER_CONTEXT BufferContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEMTIME
        {
            public ushort Year;
            public ushort Month;
            public ushort DayOfWeek;
            public ushort Day;
            public ushort Hour;
            public ushort Minute;
            public ushort Second;
            public ushort Milliseconds;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TIME_ZONE_INFORMATION
        {
            public int Bias;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public ushort[] StandardName;
            public SYSTEMTIME StandardDate;
            public int StandardBias;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public ushort[] DaylightName;
            public SYSTEMTIME DaylightDate;
            public int DaylightBias;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TRACE_LOGFILE_HEADER
        {
            public uint BufferSize;
            public uint Version;
            public uint ProviderVersion;
            public uint NumberOfProcessors;
            public long EndTime;
            public uint TimerResolution;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint BuffersWritten;
            public Guid LogInstanceGuid;
            public IntPtr LoggerName;
            public IntPtr LogFileName;
            public TIME_ZONE_INFORMATION TimeZone;
            public long BootTime;
            public long PerfFreq;
            public long StartTime;
            public uint ReservedFlags;
            public uint BuffersLost;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate uint EventTraceBufferCallback(IntPtr logfile);

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void EventRecordCallback(ref EVENT_RECORD eventRecord);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct EVENT_TRACE_LOGFILEW
        {
            public string? LogFileName;
            public string? LoggerName;
            public long CurrentTime;
            public uint BuffersRead;
            public uint ProcessTraceMode;
            public EVENT_TRACE CurrentEvent;
            public TRACE_LOGFILE_HEADER LogfileHeader;
            public EventTraceBufferCallback? BufferCallback;
            public uint BufferSize;
            public uint Filled;
            public uint EventsLost;
            public EventRecordCallback? EventRecordCallback;
            public uint IsKernelTrace;
            public IntPtr Context;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint StartTraceW(
            out ulong traceHandle,
            string instanceName,
            IntPtr properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint ControlTraceW(
            ulong traceHandle,
            string? instanceName,
            IntPtr properties,
            uint controlCode);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint EnableTraceEx2(
            ulong traceHandle,
            ref Guid providerId,
            uint controlCode,
            byte level,
            ulong matchAnyKeyword,
            ulong matchAllKeyword,
            uint timeout,
            IntPtr enableParameters);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ulong OpenTraceW(ref EVENT_TRACE_LOGFILEW logfile);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint ProcessTrace(
            [In] ulong[] handleArray,
            uint handleCount,
            IntPtr startTime,
            IntPtr endTime);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint CloseTrace(ulong traceHandle);

        private readonly int _selfPid;
        private readonly Action<DotNetAssemblyLoadEvent> _onAssemblyLoad;
        private readonly Action<string>? _onUnexpectedStop;
        private readonly Func<bool> _isShuttingDown;
        private readonly ISensorOutput _output;
        private readonly SemaphoreSlim _restartSignal = new(0, 1);

        // Храним ссылки на делегаты на уровне экземпляра, пока поток ProcessTrace активен.
        private readonly EventTraceBufferCallback _bufferCallback;
        private readonly EventRecordCallback _recordCallback;
        private readonly byte[] _scratchPayloadBuffer = new byte[4096];

        private ulong _sessionHandle;
        private ulong _consumerHandle = InvalidProcessTraceHandle;
        private Thread? _processThread;
        private volatile bool _stopRequested;
        private volatile bool _isActive;

        public DotNetRuntimeEtwSource(
            int selfPid,
            Action<DotNetAssemblyLoadEvent> onAssemblyLoad,
            Func<bool> isShuttingDown,
            ISensorOutput output,
            Action<string>? onUnexpectedStop = null)
        {
            _selfPid = selfPid;
            _onAssemblyLoad = onAssemblyLoad;
            _onUnexpectedStop = onUnexpectedStop;
            _isShuttingDown = isShuttingDown;
            _output = output;
            _bufferCallback = OnBufferCallback;
            _recordCallback = OnEventRecord;
        }

        public bool IsActive => _isActive;

        public bool TryStart(out string statusMessage)
        {
            if (_isShuttingDown())
            {
                statusMessage = "сенсор завершает работу";
                return false;
            }

            // Закрываем возможную «осиротевшую» сессию от предыдущего аварийного завершения.
            StopTraceByNameSafe(SessionName);

            ulong sessionHandle = 0;
            ulong consumerHandle = InvalidProcessTraceHandle;
            IntPtr propsPtr = AllocateTraceProperties(SessionName, out int totalBytes);
            try
            {
                uint status = StartTraceW(out sessionHandle, SessionName, propsPtr);
                if (status == ERROR_ALREADY_EXISTS)
                {
                    StopTraceByNameSafe(SessionName);
                    Marshal.FreeHGlobal(propsPtr);
                    propsPtr = AllocateTraceProperties(SessionName, out totalBytes);
                    status = StartTraceW(out sessionHandle, SessionName, propsPtr);
                }

                if (status != ERROR_SUCCESS)
                {
                    statusMessage = status == 5
                        ? "недостаточно прав (требуется Администратор / Performance Log Users)"
                        : $"StartTraceW error={status}";
                    return false;
                }

                Guid provider = DotNetRuntimeProviderGuid;
                uint enableStatus = EnableTraceEx2(
                    sessionHandle,
                    ref provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TraceLevelInformation,
                    LoaderKeyword,
                    0,
                    0,
                    IntPtr.Zero);

                if (enableStatus != ERROR_SUCCESS)
                {
                    StopTraceByHandleSafe(sessionHandle);
                    statusMessage = $"EnableTraceEx2 error={enableStatus}";
                    return false;
                }

                var logfile = new EVENT_TRACE_LOGFILEW
                {
                    LoggerName = SessionName,
                    ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
                    BufferCallback = _bufferCallback,
                    EventRecordCallback = _recordCallback
                };

                consumerHandle = OpenTraceW(ref logfile);
                if (consumerHandle == InvalidProcessTraceHandle)
                {
                    int err = Marshal.GetLastWin32Error();
                    StopTraceByHandleSafe(sessionHandle);
                    statusMessage = $"OpenTraceW error={err}";
                    return false;
                }

                _sessionHandle = sessionHandle;
                _consumerHandle = consumerHandle;
                _stopRequested = false;
                _isActive = true;

                _processThread = new Thread(RunProcessTraceLoop)
                {
                    IsBackground = true,
                    Name = "CaesarEtwDotNet"
                };
                _processThread.Start();

                statusMessage = $"fileless AssemblyLoad (LoaderKeyword=0x{LoaderKeyword:X})";
                return true;
            }
            catch (Exception ex)
            {
                _output.LogError("DotNetRuntimeEtwSource.TryStart", ex);
                if (consumerHandle != InvalidProcessTraceHandle)
                {
                    try { CloseTrace(consumerHandle); }
                    catch (Exception closeEx) { _output.LogError("DotNetRuntimeEtwSource.TryStart.CloseTrace", closeEx); }
                }
                if (sessionHandle != 0)
                    StopTraceByHandleSafe(sessionHandle);
                statusMessage = ex.Message;
                return false;
            }
            finally
            {
                if (propsPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(propsPtr);
            }
        }

        public void Stop()
        {
            _stopRequested = true;
            _isActive = false;

            ulong sessionHandle = Interlocked.Exchange(ref _sessionHandle, 0);
            if (sessionHandle != 0)
            {
                Guid provider = DotNetRuntimeProviderGuid;
                try
                {
                    EnableTraceEx2(sessionHandle, ref provider, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, IntPtr.Zero);
                }
                catch
                {
                    // Продолжаем остановку сессии в ControlTraceW.
                }

                StopTraceByHandleSafe(sessionHandle);
            }

            ulong consumerHandle = Interlocked.Exchange(ref _consumerHandle, InvalidProcessTraceHandle);
            if (consumerHandle != InvalidProcessTraceHandle)
            {
                try
                {
                    CloseTrace(consumerHandle);
                }
                catch (Exception ex)
                {
                    _output.LogError("DotNetRuntimeEtwSource.CloseTrace", ex);
                }
            }

            Thread? worker = Interlocked.Exchange(ref _processThread, null);
            if (worker != null && worker.IsAlive && !ReferenceEquals(worker, Thread.CurrentThread))
            {
                worker.Join(millisecondsTimeout: 3000);
            }
        }

        public void Dispose()
        {
            Stop();
            _restartSignal.Dispose();
        }

        public async System.Threading.Tasks.Task RunSupervisorAsync(CancellationToken cancellationToken)
        {
            int backoffSec = 2;
            try
            {
                while (!cancellationToken.IsCancellationRequested && !_isShuttingDown())
                {
                    await _restartSignal.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                    if (_isShuttingDown() || _stopRequested || _isActive)
                        continue;

                    await System.Threading.Tasks.Task.Delay(TimeSpan.FromSeconds(backoffSec), cancellationToken);
                    if (_isShuttingDown() || _stopRequested || _isActive)
                        continue;

                    if (TryStart(out string status))
                    {
                        _output.WriteErrorLine($"[ETW-INFO] Сессия {SessionName} успешно восстановлена ({status}).");
                        backoffSec = 2;
                    }
                    else
                    {
                        _output.WriteErrorLine($"[ETW-WARN] Не удалось восстановить сессию {SessionName}: {status}");
                        backoffSec = Math.Min(backoffSec * 2, 30);
                        SignalRestartSafe();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Нормальное завершение супервизора ETW.
            }
            catch (ObjectDisposedException)
            {
                // Освобождение при остановке.
            }
        }

        private void SignalRestartSafe()
        {
            try
            {
                if (_restartSignal.CurrentCount == 0)
                    _restartSignal.Release();
            }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void RunProcessTraceLoop()
        {
            ulong handle = _consumerHandle;
            if (handle == InvalidProcessTraceHandle)
                return;

            try
            {
                var handles = new[] { handle };
                uint rc = ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
                if (!_stopRequested && !_isShuttingDown())
                {
                    string reason = rc == ERROR_SUCCESS
                        ? $"ETW-сессия {SessionName} была неожиданно остановлена извне (вероятно logman stop / ControlTraceW)!"
                        : $"Поток DotNETRuntime ProcessTrace завершился с кодом {rc}.";
                    _output.WriteErrorLine($"[ETW-SECURITY] {reason}");
                    _onUnexpectedStop?.Invoke(reason);
                }
            }
            catch (Exception ex)
            {
                if (!_stopRequested && !_isShuttingDown())
                    _output.LogError("DotNetRuntimeEtwSource.RunProcessTraceLoop", ex);
            }
            finally
            {
                _isActive = false;
                if (!_stopRequested && !_isShuttingDown())
                    SignalRestartSafe();
            }
        }

        private uint OnBufferCallback(IntPtr logfile)
        {
            return (_stopRequested || _isShuttingDown()) ? 0u : 1u;
        }

        private void OnEventRecord(ref EVENT_RECORD record)
        {
            if (_stopRequested || _isShuttingDown())
                return;

            if (record.EventHeader.EventDescriptor.Id != EventIdModuleLoad ||
                record.EventHeader.ProviderId != DotNetRuntimeProviderGuid)
            {
                return;
            }

            int pid = unchecked((int)record.EventHeader.ProcessId);
            if (pid <= 4 || pid == _selfPid)
                return;

            int len = record.UserDataLength;
            if (len < 26 || record.UserData == IntPtr.Zero)
                return;

            try
            {
                int copyLen = Math.Min(len, _scratchPayloadBuffer.Length);
                Marshal.Copy(record.UserData, _scratchPayloadBuffer, 0, copyLen);
                ReadOnlySpan<byte> payload = _scratchPayloadBuffer.AsSpan(0, copyLen);

                // ModuleLoad (EventID 152):
                // [0..7]   ModuleID (UInt64)
                // [8..15]  AssemblyID (UInt64)
                // [16..19] ModuleFlags (UInt32)
                // [20..23] Reserved1 (UInt32)
                // [24..]   ModuleILPath (UTF-16LE Z) + ModuleNativePath (UTF-16LE Z)
                ulong assemblyId = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(8, 8));
                uint moduleFlags = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(16, 4));

                if ((moduleFlags & (ModuleFlagDynamic | ModuleFlagNative)) != 0)
                    return;

                int offset = 24;
                string ilPath = ReadNullTerminatedUtf16(payload, ref offset);
                string nativePath = ReadNullTerminatedUtf16(payload, ref offset);

                if (IsVerifiedLocalDiskAssemblyPath(ilPath) || IsVerifiedLocalDiskAssemblyPath(nativePath))
                    return;

                DateTime utcTime = (record.EventHeader.TimeStamp > 0 && record.EventHeader.TimeStamp <= 2_650_467_743_999_999_999L)
                    ? DateTime.FromFileTimeUtc(record.EventHeader.TimeStamp)
                    : DateTime.UtcNow;

                _onAssemblyLoad(new DotNetAssemblyLoadEvent(
                    ProcessId: pid,
                    AssemblyId: assemblyId,
                    ModuleFlags: moduleFlags,
                    ModuleILPath: ilPath,
                    ModuleNativePath: nativePath,
                    UtcTime: utcTime));
            }
            catch (Exception ex)
            {
                _output.LogError("DotNetRuntimeEtwSource.OnEventRecord", ex);
            }
        }

        private static string ReadNullTerminatedUtf16(ReadOnlySpan<byte> span, ref int offset)
        {
            if (offset + 2 > span.Length)
                return "";

            int start = offset;
            int pos = start;
            while (pos + 1 < span.Length)
            {
                if (span[pos] == 0 && span[pos + 1] == 0)
                {
                    offset = pos + 2;
                    int byteLen = pos - start;
                    return byteLen <= 0 ? "" : Encoding.Unicode.GetString(span.Slice(start, byteLen)).Trim();
                }
                pos += 2;
            }

            offset = span.Length;
            int tailLen = span.Length - start - ((span.Length - start) % 2);
            return tailLen <= 0 ? "" : Encoding.Unicode.GetString(span.Slice(start, tailLen)).TrimEnd('\0').Trim();
        }

        private static bool IsVerifiedLocalDiskAssemblyPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return false;

            string trimmed = path.Trim();

            // Сетевые UNC-пути и kernel-редиректоры (\Device\Mup\, \Device\WebDavRedirector\, \Device\LanmanRedirector\)
            // НЕ считаются доверенным локальным диском.
            if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
                trimmed.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith(@"\Device\WebDavRedirector\", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith(@"\Device\LanmanRedirector\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                return true;

            // Проверяем реальное существование файла на диске, чтобы поддельный manifest-путь не обошёл детект.
            return Path.IsPathFullyQualified(trimmed) && File.Exists(trimmed);
        }

        private static IntPtr AllocateTraceProperties(string sessionName, out int totalBytes)
        {
            int structSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>();
            int nameBytes = (sessionName.Length + 1) * 2;
            totalBytes = structSize + nameBytes + 128;

            IntPtr ptr = Marshal.AllocHGlobal(totalBytes);
            byte[] zero = new byte[totalBytes];
            Marshal.Copy(zero, 0, ptr, totalBytes);

            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)totalBytes,
                    Guid = ControlGuid,
                    ClientContext = 1, // QPC
                    Flags = WNODE_FLAG_TRACED_GUID
                },
                BufferSize = 64,
                MinimumBuffers = 8,
                MaximumBuffers = 64,
                LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
                FlushTimer = 1,
                LoggerNameOffset = (uint)structSize,
                LogFileNameOffset = 0
            };

            Marshal.StructureToPtr(props, ptr, false);
            byte[] nameUtf16 = Encoding.Unicode.GetBytes(sessionName + "\0");
            Marshal.Copy(nameUtf16, 0, IntPtr.Add(ptr, structSize), nameUtf16.Length);
            return ptr;
        }

        private static void StopTraceByNameSafe(string sessionName)
        {
            IntPtr propsPtr = IntPtr.Zero;
            try
            {
                propsPtr = AllocateTraceProperties(sessionName, out _);
                uint rc = ControlTraceW(0, sessionName, propsPtr, EVENT_TRACE_CONTROL_STOP);
                if (rc != ERROR_SUCCESS && rc != ERROR_WMI_INSTANCE_NOT_FOUND)
                {
                    // Игнорируем ошибку остановки отсутствующей/недоступной старой сессии при предзачистке.
                }
            }
            finally
            {
                if (propsPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(propsPtr);
            }
        }

        private void StopTraceByHandleSafe(ulong sessionHandle)
        {
            IntPtr propsPtr = IntPtr.Zero;
            try
            {
                propsPtr = AllocateTraceProperties(SessionName, out _);
                ControlTraceW(sessionHandle, null, propsPtr, EVENT_TRACE_CONTROL_STOP);
            }
            catch (Exception ex)
            {
                _output.LogError("DotNetRuntimeEtwSource.StopTraceByHandleSafe", ex);
            }
            finally
            {
                if (propsPtr != IntPtr.Zero)
                    Marshal.FreeHGlobal(propsPtr);
            }
        }
    }
}
