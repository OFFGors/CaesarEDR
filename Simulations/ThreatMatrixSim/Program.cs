using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace ThreatMatrixSim
{
    /// <summary>
    /// Безопасный эмулятор 6 основных семейств угроз (Infostealer, Ransomware, RAT/Loader,
    /// CredDumper/Memory, Persistence, Miner/Raw-IP) для обучения Shadow v2 и матрицы покрытия CaesarSensor.
    /// Работает строго с синтетическими файлами в %TEMP% и канареечными приманками, не трогает реальные данные.
    /// </summary>
    internal static class Program
    {
        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint PROCESS_VM_OPERATION = 0x0008;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint PROCESS_VM_WRITE = 0x0020;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static int Main(string[] args)
        {
            string family = args.Length >= 2 && string.Equals(args[0], "--family", StringComparison.OrdinalIgnoreCase)
                ? args[1].Trim().ToLowerInvariant()
                : "infostealer";

            try
            {
                switch (family)
                {
                    case "infostealer":
                        RunInfostealer();
                        break;
                    case "ransomware":
                        RunRansomware();
                        break;
                    case "rat-loader":
                        RunRatLoader();
                        break;
                    case "cred-dumper":
                        RunCredDumper();
                        break;
                    case "persistence":
                        RunPersistence();
                        break;
                    case "miner-packed":
                        RunMinerPacked();
                        break;
                    case "self-persist-term":
                        RunSelfPersistAndTerminate();
                        break;
                    case "dns-beacon":
                        RunDnsBeacon();
                        break;
                    case "evasion-dropper":
                        RunEvasionDropper();
                        break;
                    default:
                        Console.Error.WriteLine($"Unknown family: {family}");
                        return 2;
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ThreatMatrixSim:{family}] {ex.Message}");
                return 1;
            }
        }

        private static void RunInfostealer()
        {
            string canaryFile = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "CaesarCanary", "passwords.txt");
            if (File.Exists(canaryFile))
            {
                _ = File.ReadAllText(canaryFile);
            }

            string workDir = Path.Combine(Path.GetTempPath(), $"MtxStealer_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                string stagingTxt = Path.Combine(workDir, "loot_dummy.txt");
                File.WriteAllText(stagingTxt, "SYNTHETIC_INFOSTEALER_PAYLOAD_NO_REAL_DATA");

                string zipPath = Path.Combine(workDir, "exfil_bundle.zip");
                using (ZipArchive zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
                {
                    zip.CreateEntryFromFile(stagingTxt, "loot_dummy.txt");
                }

                TryBriefRawTcpConnect("1.1.1.1", 443, 800);
                File.Delete(zipPath);
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunRansomware()
        {
            string docCanary = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                "CaesarCanary", "important_notes.txt");
            if (File.Exists(docCanary))
            {
                _ = File.ReadAllText(docCanary);
            }

            string workDir = Path.Combine(Path.GetTempPath(), $"MtxRansom_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                byte[] dummyContent = Encoding.UTF8.GetBytes("SYNTHETIC_RANSOM_BENCHMARK_FILE_" + new string('A', 256));
                byte[] fakeEncrypted = new byte[dummyContent.Length];
                Random.Shared.NextBytes(fakeEncrypted);

                for (int i = 0; i < 14; i++)
                {
                    string orig = Path.Combine(workDir, $"doc_{i:D2}.txt");
                    string locked = Path.Combine(workDir, $"doc_{i:D2}.locked");
                    File.WriteAllBytes(orig, dummyContent);
                    File.WriteAllBytes(locked, fakeEncrypted);
                    File.Delete(orig);
                }
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunRatLoader()
        {
            string workDir = Path.Combine(Path.GetTempPath(), $"MtxRat_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                string payloadScript = Path.Combine(workDir, "stage2_beacon.ps1");
                File.WriteAllText(payloadScript, "# synthetic rat loader staging artifact\r\nWrite-Output 'noop'\r\n");

                RunQuietTool("whoami.exe", "");
                RunQuietTool("hostname.exe", "");
                RunQuietTool("ipconfig.exe", "");

                TryBriefRawTcpConnect("1.0.0.1", 80, 800);
                File.Delete(payloadScript);
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunCredDumper()
        {
            // Безопасная эмуляция cross-process memory access: открываем собственный синтетический дочерний процесс,
            // не затрагивая lsass.exe и системные процессы.
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "timeout.exe"),
                Arguments = "/T 2 /NOBREAK",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using Process? child = Process.Start(psi);
            if (child == null) return;

            IntPtr hProc = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, false, child.Id);
                TryBriefRawTcpConnect("8.8.8.8", 443, 800);
            }
            finally
            {
                if (hProc != IntPtr.Zero)
                    CloseHandle(hProc);

                try
                {
                    if (!child.HasExited)
                        child.Kill();
                }
                catch { /* процесс уже завершился */ }
            }
        }

        private static void RunPersistence()
        {
            string id = Guid.NewGuid().ToString("N")[..8];
            string startupDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            string startupBat = Path.Combine(startupDir, $"CaesarMtxTest_{id}.bat");
            string regValueName = $"CaesarMtxTest_{id}";

            try
            {
                if (!string.IsNullOrWhiteSpace(startupDir) && Directory.Exists(startupDir))
                {
                    File.WriteAllText(startupBat, "@echo off\r\nrem synthetic startup test\r\n");
                }

                using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                runKey?.SetValue(regValueName, @"C:\Windows\System32\cmd.exe /c exit 0");
            }
            finally
            {
                try
                {
                    if (File.Exists(startupBat))
                        File.Delete(startupBat);
                }
                catch { /* очистка */ }

                try
                {
                    using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                    runKey?.DeleteValue(regValueName, throwOnMissingValue: false);
                }
                catch { /* очистка */ }
            }
        }

        private static void RunMinerPacked()
        {
            string workDir = Path.Combine(Path.GetTempPath(), $"MtxMiner_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                string workerCfg = Path.Combine(workDir, "pool_worker.cmd");
                File.WriteAllText(workerCfg, "@echo off\r\nrem synthetic miner config\r\n");

                // Короткая синтетическая нагрузка CPU (без реального майнинга)
                double acc = 0;
                for (int i = 1; i < 200_000; i++)
                    acc += Math.Sqrt(i);
                if (acc < 0) Console.WriteLine(acc);

                TryBriefRawTcpConnect("1.1.1.1", 4444, 600);
                File.Delete(workerCfg);
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunSelfPersistAndTerminate()
        {
            // Безопасная эмуляция FuseLocker-паттерна: самоссылающийся ключ Run + OpenProcess(PROCESS_TERMINATE)
            // на собственный одноразовый дочерний timeout.exe (никогда не трогает explorer.exe или системные процессы).
            string id = Guid.NewGuid().ToString("N")[..8];
            string regValueName = $"CaesarSelfPersist_{id}";
            string selfExe = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "self_persist_mtx_sim.exe";

            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "timeout.exe"),
                Arguments = "/T 3 /NOBREAK",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using Process? child = Process.Start(psi);
            IntPtr hProc = IntPtr.Zero;
            try
            {
                if (child != null)
                {
                    hProc = OpenProcess(PROCESS_TERMINATE, false, child.Id);
                    if (hProc != IntPtr.Zero)
                    {
                        TerminateProcess(hProc, 1);
                    }
                }

                using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                runKey?.SetValue(regValueName, selfExe);
                System.Threading.Thread.Sleep(150);
            }
            finally
            {
                if (hProc != IntPtr.Zero)
                    CloseHandle(hProc);

                try
                {
                    if (child != null && !child.HasExited)
                        child.Kill();
                }
                catch { }

                try
                {
                    using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                    runKey?.DeleteValue(regValueName, throwOnMissingValue: false);
                }
                catch { }
            }
        }

        private static void RunDnsBeacon()
        {
            // Безопасная эмуляция DNS-туннеля/DGA (высокоэнтропийный поддомен .invalid не уходит в реальный C2, но попадает в Sysmon EventID 22).
            string randLabel = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(20)).ToLowerInvariant();
            string[] fakeDomains =
            {
                $"{randLabel}.c2beacon.top",
                $"x9k2m7q4p8z1w5v3n6b8.{randLabel[..12]}.xyz"
            };

            foreach (string domain in fakeDomains)
            {
                try { _ = System.Net.Dns.GetHostAddresses(domain); } catch { }
            }

            string workDir = Path.Combine(Path.GetTempPath(), $"MtxDns_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                string stage = Path.Combine(workDir, "beacon_cfg.vbs");
                File.WriteAllText(stage, "' synthetic dns beacon stage\r\n");
                TryBriefRawTcpConnect("1.1.1.1", 8444, 600);
                File.Delete(stage);
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunEvasionDropper()
        {
            string workDir = Path.Combine(Path.GetTempPath(), $"MtxDrop_{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDir);
            try
            {
                string payload1 = Path.Combine(workDir, "stage_loader.js");
                string payload2 = Path.Combine(workDir, "helper_mod.bat");
                File.WriteAllText(payload1, "// synthetic dropper stage\r\n");
                File.WriteAllText(payload2, "@echo off\r\n");

                string zipPath = Path.Combine(workDir, "staged_pkg.zip");
                using (ZipArchive zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
                {
                    zip.CreateEntryFromFile(payload1, "stage_loader.js");
                }

                RunQuietTool("attrib.exe", $"+h \"{payload2}\"");
                TryBriefRawTcpConnect("8.8.4.4", 8081, 600);
                File.Delete(payload1);
                File.Delete(zipPath);
            }
            finally
            {
                TryDeleteDirectory(workDir);
            }
        }

        private static void RunQuietTool(string exeName, string arguments)
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, exeName),
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using Process? p = Process.Start(psi);
            p?.WaitForExit(3000);
        }

        private static void TryBriefRawTcpConnect(string ip, int port, int timeoutMs)
        {
            try
            {
                using var client = new TcpClient();
                var connectTask = client.ConnectAsync(ip, port);
                connectTask.Wait(timeoutMs);
            }
            catch
            {
                // Намеренно: нас интересует сам факт попытки raw-IP соединения в телеметрии Sysmon EventID 3.
            }
        }

        private static void TryDeleteDirectory(string path)
        {
            try
            {
                if (Directory.Exists(path))
                    Directory.Delete(path, recursive: true);
            }
            catch
            {
                // Игнорируем сбой очистки временной директории.
            }
        }
    }
}
