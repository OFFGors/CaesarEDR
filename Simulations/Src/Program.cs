using System.Diagnostics;
using System.Threading;

namespace TelegramSim
{
    class Program
    {
        static void Main()
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Write-Host 'Simulated WebRAT Stage-1'; Start-Sleep -Seconds 20\"",
                UseShellExecute = false
            };
            Process.Start(psi);
            Thread.Sleep(2000);
        }
    }
}
