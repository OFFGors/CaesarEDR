using System;
using System.Linq;
using CaesarTui.Ui;

namespace CaesarTui
{
    internal static class Program
    {
        static void Main(string[] args)
        {
            if (args.Any(a => string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(a, "-h", StringComparison.OrdinalIgnoreCase)))
            {
                Console.WriteLine("CaesarTui — терминальный пульт управления Caesar-EDR (Named Pipe IPC).");
                Console.WriteLine("Использование: CaesarTui.exe [--cyberpsychosis] [--no-autostart]");
                Console.WriteLine("  --cyberpsychosis   Визуальный режим в стиле Night City (глитчи рамок и кота).");
                Console.WriteLine("  --no-autostart     Не запускать службы CaesarEDR/CaesarWatchdog автоматически.");
                return;
            }

            bool noAutoStart = args.Any(a => string.Equals(a, "--no-autostart", StringComparison.OrdinalIgnoreCase));
            if (!noAutoStart)
                ServiceStarter.EnsureServicesRunning();

            bool cyberMode = args.Any(a => string.Equals(a, "--cyberpsychosis", StringComparison.OrdinalIgnoreCase));
            using var app = new CaesarDashboardApp(cyberMode);
            app.Run();
        }
    }
}
