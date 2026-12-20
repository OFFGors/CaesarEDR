using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace MlSimHarness
{
    internal static class Program
    {
        private const uint PROCESS_VM_OPERATION = 0x0008;
        private const uint PROCESS_VM_WRITE = 0x0020;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        static async Task<int> Main(string[] args)
        {
            string scenario = args.Length > 0 ? args[0].Trim().ToLowerInvariant() : "all";
            string workDir = args.Length > 1 ? args[1] : Path.GetDirectoryName(Environment.ProcessPath) ?? Path.GetTempPath();

            switch (scenario)
            {
                case "--sleep":
                    await Task.Delay(2500);
                    return 0;

                case "--mem-open":
                    if (args.Length > 1 && int.TryParse(args[1], out int targetPid))
                    {
                        IntPtr h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, false, targetPid);
                        if (h != IntPtr.Zero)
                        {
                            await Task.Delay(100);
                            CloseHandle(h);
                        }
                    }
                    return 0;

                case "--beacon":
                    await RunBeaconScenarioAsync();
                    return 0;

                case "--collector":
                    RunCollectorScenario(workDir);
                    return 0;

                case "--discovery":
                    RunDiscoveryScenario();
                    return 0;

                case "--obfuscated-ps":
                    RunObfuscatedPowerShellScenario();
                    return 0;

                case "--registry":
                    RunRegistryScenario();
                    return 0;

                case "--memory":
                    await RunMemoryScenarioAsync();
                    return 0;

                case "all":
                default:
                    await RunBeaconScenarioAsync();
                    RunCollectorScenario(workDir);
                    RunDiscoveryScenario();
                    RunObfuscatedPowerShellScenario();
                    RunRegistryScenario();
                    await RunMemoryScenarioAsync();
                    return 0;
            }
        }

        private static async Task RunBeaconScenarioAsync()
        {
            string[] testDomains =
            {
                $"sim-telemetry-{Guid.NewGuid().ToString("N")[..8]}.xyz",
                $"cdn-edge-{Guid.NewGuid().ToString("N")[..8]}.top"
            };

            foreach (string domain in testDomains)
            {
                try
                {
                    await Dns.GetHostEntryAsync(domain);
                }
                catch
                {
                    // Ожидаемый NXDOMAIN для синтетического домена — событие Sysmon EventID 22 уже зафиксировано.
                }
            }

            try
            {
                using var tcp = new TcpClient();
                using var cts = new CancellationTokenSource(400);
                await tcp.ConnectAsync(IPAddress.Parse("198.18.0.10"), 443, cts.Token);
            }
            catch
            {
                // RFC 2544 тестовый адрес: соединение не обязано установиться, важно событие Sysmon EventID 3.
            }
        }

        private static void RunCollectorScenario(string workDir)
        {
            string lootDir = Path.Combine(workDir, "loot_" + Guid.NewGuid().ToString("N")[..6]);
            string zipPath = Path.Combine(workDir, $"stage_{Guid.NewGuid().ToString("N")[..6]}.zip");
            string scriptPath = Path.Combine(workDir, $"task_{Guid.NewGuid().ToString("N")[..6]}.ps1");

            try
            {
                Directory.CreateDirectory(lootDir);
                File.WriteAllText(Path.Combine(lootDir, "dummy_cookies.txt"), "SIMULATION_ONLY_NOT_REAL_DATA", Encoding.UTF8);
                File.WriteAllText(Path.Combine(lootDir, "dummy_wallet.dat"), "SIMULATION_ONLY_DUMMY_BYTES", Encoding.UTF8);

                ZipFile.CreateFromDirectory(lootDir, zipPath);
                File.WriteAllText(scriptPath, "Write-Output 'CaesarSim Staging Script'", Encoding.UTF8);
                Thread.Sleep(150);
            }
            finally
            {
                try { if (File.Exists(scriptPath)) File.Delete(scriptPath); } catch { }
                try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                try { if (Directory.Exists(lootDir)) Directory.Delete(lootDir, recursive: true); } catch { }
            }
        }

        private static void RunDiscoveryScenario()
        {
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = "/c \"whoami > nul & hostname > nul & ipconfig > nul\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using Process? p = Process.Start(psi);
            p?.WaitForExit(5000);
        }

        private static void RunObfuscatedPowerShellScenario()
        {
            // Base64 UTF-16LE: Write-Output "CaesarSim"
            const string encodedCmd = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAEMAYQBlAHMAYQByAFMAaQBtACIA";
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -EncodedCommand {encodedCmd}",
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using Process? p = Process.Start(psi);
            p?.WaitForExit(5000);
        }

        private static void RunRegistryScenario()
        {
            const string runKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
            const string valueName = "CaesarSimTempCheck";

            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(runKeyPath, writable: true);
            if (key == null) return;

            try
            {
                key.SetValue(valueName, @"C:\Windows\System32\rundll32.exe", RegistryValueKind.String);
                Thread.Sleep(200);
            }
            finally
            {
                try { key.DeleteValue(valueName, throwOnMissingValue: false); } catch { }
            }
        }

        private static async Task RunMemoryScenarioAsync()
        {
            string selfExe = Environment.ProcessPath ?? "";
            if (string.IsNullOrWhiteSpace(selfExe) || !File.Exists(selfExe))
                return;

            using Process? dummyTarget = Process.Start(new ProcessStartInfo
            {
                FileName = selfExe,
                Arguments = "--sleep",
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (dummyTarget == null)
                return;

            try
            {
                await Task.Delay(150);
                using Process? accessor = Process.Start(new ProcessStartInfo
                {
                    FileName = selfExe,
                    Arguments = $"--mem-open {dummyTarget.Id}",
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                accessor?.WaitForExit(3000);
            }
            finally
            {
                try
                {
                    if (!dummyTarget.HasExited)
                        dummyTarget.Kill();
                }
                catch { }
            }
        }
    }
}
