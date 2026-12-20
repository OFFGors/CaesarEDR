using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace MlThreatTrainSim
{
    /// <summary>
    /// Безопасный генератор новых сценариев телеметрии (класс label=1) для дообучения L2 ONNX-модели.
    /// Дополняет MlSimHarness новыми TTP: LOLBins, DGA/нестандартные порты, скрипт-дроппер,
    /// изолированный canary-ransomware, инспекция памяти/процесса-приманки и RunOnce/ярлык.
    /// </summary>
    internal static class Program
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint PROCESS_VM_READ = 0x0010;

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public ushort PartitionId;
            public UIntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(
            SafeProcessHandle hProcess,
            uint dwFlags,
            StringBuilder lpExeName,
            ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern UIntPtr VirtualQueryEx(
            SafeProcessHandle hProcess,
            IntPtr lpAddress,
            out MEMORY_BASIC_INFORMATION lpBuffer,
            UIntPtr dwLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(
            SafeProcessHandle hProcess,
            IntPtr lpBaseAddress,
            IntPtr lpBuffer,
            UIntPtr nSize,
            out UIntPtr lpNumberOfBytesRead);

        static async Task<int> Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            string scenario = args.Length > 0 ? args[0].Trim().ToLowerInvariant() : "all";
            string baseDir = args.Length > 1
                ? args[1]
                : Path.Combine(Path.GetTempPath(), "CaesarTrainSim_" + Guid.NewGuid().ToString("N")[..6]);

            switch (scenario)
            {
                case "--decoy-sleep":
                    await Task.Delay(3000);
                    return 0;

                case "--lolbin-recon":
                    await RunLolbinReconAsync();
                    return 0;

                case "--script-dropper":
                    await RunScriptDropperAsync(baseDir);
                    return 0;

                case "--dga-beacon":
                    await RunDgaBeaconAsync();
                    return 0;

                case "--canary-ransom":
                    await RunCanaryRansomAsync(baseDir);
                    return 0;

                case "--proc-inspect":
                    await RunProcessInspectAsync();
                    return 0;

                case "--persist-lnk":
                    await RunPersistShortcutAsync(baseDir);
                    return 0;

                case "--script-cscript":
                    await RunScriptHostScenarioAsync(baseDir);
                    return 0;

                case "--script-cmd":
                    await RunCmdObfuscatedScenarioAsync(baseDir);
                    return 0;

                case "all":
                default:
                    await RunLolbinReconAsync();
                    await RunScriptDropperAsync(baseDir);
                    await RunScriptHostScenarioAsync(baseDir);
                    await RunCmdObfuscatedScenarioAsync(baseDir);
                    await RunDgaBeaconAsync();
                    await RunCanaryRansomAsync(baseDir);
                    await RunProcessInspectAsync();
                    await RunPersistShortcutAsync(baseDir);
                    return 0;
            }
        }

        private static async Task RunHeadlessProcessAsync(string fileName, string arguments, int timeoutMs = 4000)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using Process? proc = Process.Start(psi);
                if (proc == null) return;

                Task<string> stdoutDrain = proc.StandardOutput.ReadToEndAsync();
                Task<string> stderrDrain = proc.StandardError.ReadToEndAsync();

                using var cts = new CancellationTokenSource(timeoutMs);
                try
                {
                    await proc.WaitForExitAsync(cts.Token);
                    await Task.WhenAll(stdoutDrain, stderrDrain);
                }
                catch (OperationCanceledException)
                {
                    if (!proc.HasExited)
                        proc.Kill(entireProcessTree: true);
                }
            }
            catch (Win32Exception ex)
            {
                Console.Error.WriteLine($"[SIM-WARN] Не удалось запустить {fileName}: {ex.Message}");
            }
        }

        private static async Task RunLolbinReconAsync()
        {
            var commands = new (string File, string Args)[]
            {
                ("tasklist.exe", "/svc"),
                ("netstat.exe", "-ano"),
                ("arp.exe", "-a"),
                ("reg.exe", @"query HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
                ("schtasks.exe", "/query /fo LIST")
            };

            foreach (var (file, args) in commands)
            {
                await RunHeadlessProcessAsync(file, args, timeoutMs: 3500);
                await Task.Delay(80);
            }
        }

        private static async Task RunScriptDropperAsync(string baseDir)
        {
            string stageDir = Path.Combine(baseDir, "drop_" + Guid.NewGuid().ToString("N")[..6]);
            string cmdPath = Path.Combine(stageDir, "stage_init.cmd");
            string vbsPath = Path.Combine(stageDir, "launcher_helper.vbs");
            string blobPath = Path.Combine(stageDir, "payload_stage2.bin");

            Directory.CreateDirectory(stageDir);
            try
            {
                await File.WriteAllTextAsync(cmdPath, "@echo off\r\nver > nul\r\nwhoami > nul\r\n", Encoding.ASCII);
                await File.WriteAllTextAsync(vbsPath, "Option Explicit\r\nDim x\r\nx = \"CaesarTrainSim\"\r\n", Encoding.ASCII);

                byte[] dummyPayload = new byte[8192];
                RandomNumberGenerator.Fill(dummyPayload);
                dummyPayload[0] = (byte)'M';
                dummyPayload[1] = (byte)'Z';
                await File.WriteAllBytesAsync(blobPath, dummyPayload);

                await RunHeadlessProcessAsync("cmd.exe", $"/c \"{cmdPath}\"");
                await RunHeadlessProcessAsync("cscript.exe", $"//Nologo //B \"{vbsPath}\"");
                await Task.Delay(150);
            }
            finally
            {
                SafeDeleteDirectory(stageDir);
            }
        }

        private static async Task RunScriptHostScenarioAsync(string baseDir)
        {
            string stageDir = Path.Combine(baseDir, "vbs_" + Guid.NewGuid().ToString("N")[..6]);
            string vbsPath = Path.Combine(stageDir, "silent_probe.vbs");

            Directory.CreateDirectory(stageDir);
            try
            {
                await File.WriteAllTextAsync(vbsPath, "Option Explicit\r\nDim res\r\nres = \"CaesarSim\"\r\n", Encoding.ASCII);
                await RunHeadlessProcessAsync("cscript.exe", $"//Nologo //B \"{vbsPath}\" -hidden");
                await RunHeadlessProcessAsync("wscript.exe", $"//Nologo //B \"{vbsPath}\" -hidden");
                await Task.Delay(150);
            }
            finally
            {
                SafeDeleteDirectory(stageDir);
            }
        }

        private static async Task RunCmdObfuscatedScenarioAsync(string baseDir)
        {
            string stageDir = Path.Combine(baseDir, "cmd_" + Guid.NewGuid().ToString("N")[..6]);
            string dummyFile = Path.Combine(stageDir, "stage_payload.tmp");

            Directory.CreateDirectory(stageDir);
            try
            {
                await File.WriteAllTextAsync(dummyFile, "SIMULATION_ONLY", Encoding.ASCII);
                await RunHeadlessProcessAsync("cmd.exe", $"/c \"echo CaesarSim -windowstyle hidden > nul & type \\\"{dummyFile}\\\" > nul\"");
                await Task.Delay(150);
            }
            finally
            {
                SafeDeleteDirectory(stageDir);
            }
        }

        private static async Task RunDgaBeaconAsync()
        {
            string[] tlds = { "invalid", "xyz", "top" };
            for (int i = 0; i < 6; i++)
            {
                string label = Guid.NewGuid().ToString("N")[..12];
                string host = $"telemetry-{label}.{tlds[i % tlds.Length]}";
                try
                {
                    await Dns.GetHostEntryAsync(host).WaitAsync(TimeSpan.FromMilliseconds(500));
                }
                catch (SocketException)
                {
                    // Ожидаемый NXDOMAIN для синтетического DGA-имени (фиксируется DNS-телеметрией).
                }
                catch (TimeoutException)
                {
                    // Ограничиваем ожидание DNS-ответа в оффлайн/песочнице.
                }
            }

            int[] ports = { 4444, 8443, 9001 };
            foreach (int port in ports)
            {
                try
                {
                    using var client = new TcpClient();
                    using var cts = new CancellationTokenSource(250);
                    await client.ConnectAsync(IPAddress.Parse("198.18.0.77"), port, cts.Token);
                }
                catch (SocketException)
                {
                    // RFC 2544 тестовый адрес, таймаут/отказ ожидаемы.
                }
                catch (OperationCanceledException)
                {
                    // Таймаут попытки подключения ожидаем.
                }
            }
        }

        private static async Task RunCanaryRansomAsync(string baseDir)
        {
            string canaryDir = Path.Combine(baseDir, "canary_" + Guid.NewGuid().ToString("N")[..6]);
            Directory.CreateDirectory(canaryDir);

            string[] exts = { ".txt", ".docx", ".xlsx", ".pdf" };
            var createdOriginals = new List<string>(20);

            try
            {
                for (int i = 0; i < 20; i++)
                {
                    string filePath = Path.Combine(canaryDir, $"synthetic_doc_{i:D2}{exts[i % exts.Length]}");
                    string dummyText = $"SYNTHETIC_CANARY_DATA_NOT_REAL_{i}_{Guid.NewGuid():N}\r\n" + new string('A', 512);
                    await File.WriteAllTextAsync(filePath, dummyText, Encoding.UTF8);
                    createdOriginals.Add(filePath);
                }

                byte[] key = RandomNumberGenerator.GetBytes(32);
                foreach (string src in createdOriginals)
                {
                    byte[] data = await File.ReadAllBytesAsync(src);
                    for (int i = 0; i < data.Length; i++)
                        data[i] ^= key[i % key.Length];

                    await File.WriteAllBytesAsync(src + ".locked_sim", data);
                    File.Delete(src);
                }

                await File.WriteAllTextAsync(
                    Path.Combine(canaryDir, "HOW_TO_DECRYPT_SIM.txt"),
                    "SIMULATION ONLY: isolated synthetic canary test.",
                    Encoding.UTF8);

                await Task.Delay(250);
            }
            finally
            {
                SafeDeleteDirectory(canaryDir);
            }
        }

        private static async Task RunProcessInspectAsync()
        {
            string? selfExe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(selfExe) || !File.Exists(selfExe))
                return;

            using Process? decoy = Process.Start(new ProcessStartInfo
            {
                FileName = selfExe,
                Arguments = "--decoy-sleep",
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (decoy == null) return;

            try
            {
                await Task.Delay(150);
                using SafeProcessHandle hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, decoy.Id);
                if (!hProc.IsInvalid)
                {
                    var pathBuf = new StringBuilder(512);
                    int size = pathBuf.Capacity;
                    QueryFullProcessImageName(hProc, 0, pathBuf, ref size);

                    IntPtr baseAddr = decoy.MainModule?.BaseAddress ?? IntPtr.Zero;
                    if (baseAddr != IntPtr.Zero)
                    {
                        VirtualQueryEx(
                            hProc,
                            baseAddr,
                            out _,
                            (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>());

                        const int headerProbeBytes = 64;
                        IntPtr probeMem = Marshal.AllocHGlobal(headerProbeBytes);
                        try
                        {
                            ReadProcessMemory(hProc, baseAddr, probeMem, (UIntPtr)headerProbeBytes, out _);
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(probeMem);
                        }
                    }
                }

                await Task.Delay(120);
            }
            catch (Win32Exception ex)
            {
                Console.Error.WriteLine($"[SIM-WARN] Ошибка доступа к приманке: {ex.Message}");
            }
            finally
            {
                try
                {
                    if (!decoy.HasExited)
                        decoy.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // Процесс уже завершился.
                }
            }
        }

        private static async Task RunPersistShortcutAsync(string baseDir)
        {
            string stageDir = Path.Combine(baseDir, "persist_" + Guid.NewGuid().ToString("N")[..6]);
            string urlPath = Path.Combine(stageDir, "UpdaterSync.url");
            const string runOnceSubKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
            const string valueName = "CaesarTrainSimOnce";

            Directory.CreateDirectory(stageDir);
            bool openedRegistry = false;
            try
            {
                await File.WriteAllTextAsync(
                    urlPath,
                    "[InternetShortcut]\r\nURL=http://198.18.0.77/sim_update\r\n",
                    Encoding.ASCII);

                try
                {
                    using RegistryKey? key = Registry.CurrentUser.OpenSubKey(runOnceSubKey, writable: true);
                    if (key != null)
                    {
                        openedRegistry = true;
                        key.SetValue(valueName, @"cmd.exe /c echo sim", RegistryValueKind.String);
                        await Task.Delay(200);
                        key.DeleteValue(valueName, throwOnMissingValue: false);
                    }
                }
                catch (SecurityException ex)
                {
                    Console.Error.WriteLine($"[SIM-WARN] Доступ к HKCU RunOnce ограничен: {ex.Message}");
                }
                catch (UnauthorizedAccessException ex)
                {
                    Console.Error.WriteLine($"[SIM-WARN] Нет прав на HKCU RunOnce: {ex.Message}");
                }
            }
            finally
            {
                if (openedRegistry)
                {
                    try
                    {
                        using RegistryKey? cleanupKey = Registry.CurrentUser.OpenSubKey(runOnceSubKey, writable: true);
                        cleanupKey?.DeleteValue(valueName, throwOnMissingValue: false);
                    }
                    catch (SecurityException)
                    {
                        // Игнорируем ограничение прав при финальной очистке.
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // Игнорируем отсутствие прав при финальной очистке.
                    }
                }
                SafeDeleteDirectory(stageDir);
            }
        }

        private static void SafeDeleteDirectory(string path)
        {
            try
            {
                if (Directory.Exists(path))
                    Directory.Delete(path, recursive: true);
            }
            catch (IOException ex)
            {
                Console.Error.WriteLine($"[SIM-WARN] Не удалось очистить {path}: {ex.Message}");
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.Error.WriteLine($"[SIM-WARN] Нет прав на очистку {path}: {ex.Message}");
            }
        }
    }
}
