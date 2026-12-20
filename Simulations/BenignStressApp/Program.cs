using System;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace BenignStressApp
{
    /// <summary>
    /// Безопасный генератор пограничных легитимных действий (Benign Stress-Suite)
    /// для сбалансированного обучения Shadow (Уровень 2).
    /// </summary>
    internal static class Program
    {
        static async Task<int> Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            string mode = args.Length > 0 ? args[0].Trim().ToLowerInvariant() : "--motw-check";

            switch (mode)
            {
                case "--motw-check":
                    Console.WriteLine("[BenignStress] Legitimate MotW executable health check: OK");
                    return 0;

                case "--archive-work":
                    await RunArchiveWorkAsync();
                    return 0;

                case "--loopback-ipc":
                    await RunLoopbackIpcAsync();
                    return 0;

                default:
                    Console.WriteLine($"[BenignStress] Unknown mode '{mode}', exiting cleanly.");
                    return 0;
            }
        }

        private static async Task RunArchiveWorkAsync()
        {
            string root = Path.Combine(Path.GetTempPath(), "BenignArchiveWork_" + Guid.NewGuid().ToString("N")[..6]);
            string srcDir = Path.Combine(root, "docs");
            string extractDir = Path.Combine(root, "extracted");
            string zipPath = Path.Combine(root, "bundle.zip");

            Directory.CreateDirectory(srcDir);
            Directory.CreateDirectory(extractDir);
            try
            {
                for (int i = 0; i < 8; i++)
                {
                    await File.WriteAllTextAsync(
                        Path.Combine(srcDir, $"note_{i:D2}.txt"),
                        $"Benign Stress-Suite note #{i}: standard user workflow sample.",
                        Encoding.UTF8);
                }

                ZipFile.CreateFromDirectory(srcDir, zipPath, CompressionLevel.Optimal, includeBaseDirectory: false);
                ZipFile.ExtractToDirectory(zipPath, extractDir, overwriteFiles: true);
                Console.WriteLine($"[BenignStress] Archived and extracted {Directory.GetFiles(extractDir).Length} benign files.");
            }
            finally
            {
                try
                {
                    if (Directory.Exists(root))
                        Directory.Delete(root, recursive: true);
                }
                catch (IOException ex)
                {
                    Console.Error.WriteLine($"[BenignStress-WARN] Cleanup IO: {ex.Message}");
                }
            }
        }

        private static async Task RunLoopbackIpcAsync()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            Task serverTask = Task.Run(async () =>
            {
                try
                {
                    using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream stream = client.GetStream();
                    byte[] buf = new byte[1024];
                    _ = await stream.ReadAsync(buf, cts.Token);
                    byte[] resp = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                    await stream.WriteAsync(resp, cts.Token);
                }
                catch (OperationCanceledException)
                {
                    // Завершение сервера по таймауту.
                }
                catch (SocketException ex)
                {
                    Console.Error.WriteLine($"[BenignStress-WARN] Loopback server socket: {ex.Message}");
                }
            }, cts.Token);

            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
                string body = await http.GetStringAsync($"http://127.0.0.1:{port}/health", cts.Token);
                Console.WriteLine($"[BenignStress] Loopback IPC response: {body}");
            }
            finally
            {
                cts.Cancel();
                listener.Stop();
                try { await serverTask; } catch (OperationCanceledException) { }
            }
        }
    }
}
