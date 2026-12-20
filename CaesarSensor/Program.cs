using System;
using System.Text;
using CaesarSensor.Ai;
using CaesarSensor.Cli;
using CaesarSensor.Diagnostics;
using CaesarSensor.Ipc;
using CaesarSensor.Native;
using CaesarSensor.Response;
using CaesarSensor.Runtime;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace CaesarSensor
{
    class Program
    {
        private static NativeProcessApi.ConsoleCtrlDelegate? _consoleCtrlHandler;

        static void Main(string[] args)
        {
            bool runningAsWindowsService = WindowsServiceHelpers.IsWindowsService();
            bool isServiceMode = runningAsWindowsService || CliCommandParser.IsServiceFlagPresent(args);

            if (!isServiceMode)
            {
                try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            }

            // CLI-клиент управления работающей службой/сенсором через Named Pipe не требует захвата Mutex.
            if (!isServiceMode && CliCommandParser.TryParseControlCommand(args, out string[] ctlArgs))
            {
                Environment.ExitCode = ControlPipeClient.RunCli(ctlArgs);
                return;
            }

            if (!CliCommandParser.TryInitializeConfig(args, out SensorConfig config, defaultProd: isServiceMode))
            {
                Environment.ExitCode = 2;
                return;
            }

            string quarantineDir = config.QuarantineDir;

            if (!isServiceMode)
            {
                if (CliCommandParser.TryParseRestoreCommand(args, out string restoreIncidentId, out bool forceOverwrite, out bool restoreError))
                {
                    Environment.ExitCode = restoreError ? 2 : QuarantineService.RunRestoreCli(quarantineDir, restoreIncidentId, forceOverwrite);
                    return;
                }

                if (CliCommandParser.TryParseHardenCommand(args, out bool enableHardening, out bool hardenError))
                {
                    Environment.ExitCode = hardenError ? 2 : ProcessHardeningService.RunProcessMitigationHardeningCli(enableHardening);
                    return;
                }

                if (CliCommandParser.TryParseHostIsolationCommand(args, out bool isolateHost, out bool isoError))
                {
                    Environment.ExitCode = isoError ? 2 : NetworkContainmentService.RunHostIsolationCli(isolateHost);
                    return;
                }

                if (CliCommandParser.TryParseAllowlistCommand(args, out string allowCmd, out string allowArg, out bool allowError))
                {
                    int rc = allowError
                        ? 2
                        : allowCmd switch
                        {
                            "allow" => Storage.OperatorAllowlistManager.RunAllowByIncidentCli(quarantineDir, allowArg),
                            "disallow" => Storage.OperatorAllowlistManager.RunDisallowCli(allowArg),
                            _ => Storage.OperatorAllowlistManager.RunListCli()
                        };
                    if (rc == 0 && (allowCmd == "allow" || allowCmd == "disallow"))
                    {
                        ControlPipeClient.TryNotifyAllowlistReload();
                    }
                    Environment.ExitCode = rc;
                    return;
                }

                if (CliCommandParser.TryParseReplayCommand(args, out int replayHours, out string replayOut, out bool includeThirdParty, out bool replayError))
                {
                    Environment.ExitCode = replayError ? 2 : Storage.SysmonReplayRunner.RunCli(replayHours, replayOut, includeThirdParty);
                    return;
                }

                if (CliCommandParser.TryParseGenerateCorpusCommand(args, out string corpusTrainOut, out string corpusHoldoutOut, out bool corpusError))
                {
                    Environment.ExitCode = corpusError ? 2 : Storage.ScenarioCorpusGenerator.RunCli(corpusTrainOut, corpusHoldoutOut);
                    return;
                }
            }

            if (!SingleInstanceGuard.TryAcquire(out SingleInstanceGuard? instanceGuard, out string guardError))
            {
                if (isServiceMode)
                {
                    using var errOut = new ServiceSensorOutput(config.LogsDir);
                    errOut.WriteLifecycleEvent($"[CAESAR-EDR SERVICE] Отказ запуска: {guardError}", System.Diagnostics.EventLogEntryType.Error, eventId: 1099);
                }
                else
                {
                    Console.Error.WriteLine($"[SENSOR-ERR] {guardError}");
                }
                Environment.ExitCode = 1;
                return;
            }

            using (instanceGuard)
            {
                SensorOptions options = CliCommandParser.ParseSensorOptions(args, config, isServiceMode: isServiceMode);

                if (isServiceMode)
                {
                    RunAsWindowsService(args, config, options);
                    return;
                }

                RunAsInteractiveConsole(config, options, quarantineDir);
            }
        }

        private static void RunAsWindowsService(string[] args, SensorConfig config, SensorOptions options)
        {
            IHost host = Host.CreateDefaultBuilder(args)
                .UseWindowsService(o => o.ServiceName = "CaesarEDR")
                .ConfigureServices(services =>
                {
                    services.AddSingleton(config);
                    services.AddSingleton(options);
                    services.AddHostedService<CaesarSensorWorker>();
                })
                .Build();

            host.Run();
        }

        private static void RunAsInteractiveConsole(SensorConfig config, SensorOptions options, string quarantineDir)
        {
            var consoleOutput = new ConsoleSensorOutput();
            var liveHub = new LiveEventHub();
            var output = new CompositeSensorOutput(consoleOutput, liveHub);
            var engine = new SensorEngine(options, output);
            using var pipeServer = new ControlPipeServer(engine, liveHub, output);

            try
            {
                Console.Title = options.EnforceMode
                    ? "CAESAR-EDR // ENFORCE MODE"
                    : "CAESAR-EDR // AUDIT MODE";
            }
            catch
            {
            }

            _consoleCtrlHandler = ctrlType =>
            {
                pipeServer.Stop(TimeSpan.FromSeconds(1));
                engine.InitiateShutdown($"ConsoleCtrl({ctrlType})");
                engine.WaitForShutdownAndFlush(TimeSpan.FromSeconds(4));
                return false;
            };
            if (!NativeProcessApi.SetConsoleCtrlHandler(_consoleCtrlHandler, true))
            {
                Console.Error.WriteLine("[SENSOR-WARN] Не удалось зарегистрировать SetConsoleCtrlHandler.");
            }
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = false;
                pipeServer.Stop(TimeSpan.FromSeconds(1));
                engine.InitiateShutdown("CancelKeyPress");
                engine.WaitForShutdownAndFlush(TimeSpan.FromSeconds(4));
            };
            AppDomain.CurrentDomain.ProcessExit += (_, _) =>
            {
                pipeServer.Stop(TimeSpan.FromSeconds(1));
                engine.InitiateShutdown("ProcessExit");
                engine.WaitForShutdownAndFlush(TimeSpan.FromSeconds(4));
            };

            Console.ForegroundColor = options.EnforceMode ? ConsoleColor.Red : ConsoleColor.DarkYellow;
            Console.WriteLine("=========================================================================");
            Console.WriteLine($"  [CAESAR-EDR] Режим: {(options.EnforceMode ? "ENFORCE (Активная защита)" : "AUDIT (Только наблюдение, без блокировки и карантина)")}");
            Console.WriteLine($"  [CAESAR-EDR] Self PID: {engine.SelfPid} | BaseDir: {config.BaseDir} | LLM Enrichment: {(options.AiDisabled ? "OFF (--no-ai)" : "ON (bounded/rate-limited)")}");
            Console.WriteLine("=========================================================================\n");
            Console.ResetColor();

            engine.Start();
            pipeServer.Start();

            Console.WriteLine($"Слушаю систему (CPU/NET/MEM, воркеров: {options.WorkerCount})... Команды: [c] + Enter — чат | [a] + Enter — решения ({engine.GetPendingApprovals().Count}) | [s] + Enter — метрики | [q] + Enter — выход.\n");
            while (!engine.IsShuttingDown)
            {
                string? cmd = Console.ReadLine();
                if (cmd == null) break;
                string trimmed = cmd.Trim();
                if (trimmed.Equals("q", StringComparison.OrdinalIgnoreCase)) break;
                if (trimmed.Equals("a", StringComparison.OrdinalIgnoreCase))
                {
                    consoleOutput.SetChatActive(true);
                    try
                    {
                        HandlePendingApprovalsCli(engine);
                    }
                    finally
                    {
                        consoleOutput.SetChatActive(false);
                    }
                    continue;
                }
                if (trimmed.Equals("s", StringComparison.OrdinalIgnoreCase))
                {
                    consoleOutput.WriteDirectLine(engine.GetMetricsSummary(), ConsoleColor.Gray);
                    continue;
                }
                if (trimmed.Equals("c", StringComparison.OrdinalIgnoreCase))
                {
                    consoleOutput.SetChatActive(true);
                    try
                    {
                        IncidentForensicsChat.StartInteractiveSessionAsync(quarantineDir).GetAwaiter().GetResult();
                    }
                    finally
                    {
                        consoleOutput.SetChatActive(false);
                    }
                }
            }

            pipeServer.Stop(TimeSpan.FromSeconds(2));
            engine.InitiateShutdown("UserExit");
            engine.WaitForShutdownAndFlush(TimeSpan.FromSeconds(5));
        }

        private static void HandlePendingApprovalsCli(SensorEngine engine)
        {
            bool handledAny = false;

            while (true)
            {
                var pending = engine.GetPendingApprovals();
                if (pending.Count == 0)
                {
                    Console.WriteLine(handledAny
                        ? "\n[APPROVAL] Все ожидающие решения обработаны. Возврат в мониторинг.\n"
                        : "\n[APPROVAL] Нет процессов, ожидающих решения оператора.\n");
                    return;
                }

                Console.WriteLine($"\n[APPROVAL] Ожидают решения оператора ({pending.Count}):");
                for (int i = 0; i < pending.Count; i++)
                {
                    var p = pending[i];
                    Console.WriteLine($"  [{i + 1}] {p.IncidentId} | PID:{p.Pid} {p.ProcessName} | Risk:{p.RiskScore} | L3:{p.L3Verdict}({p.L3Confidence}%) | {p.ImagePath}");
                }
                Console.WriteLine("  [0] Назад\n");
                Console.Write("Номер > ");

                string? rawIdx = Console.ReadLine();
                if (rawIdx == null)
                    return;

                rawIdx = rawIdx.Trim();
                if (rawIdx.Length == 0 || rawIdx == "0")
                    return;

                if (!int.TryParse(rawIdx, out int idx) || idx < 1 || idx > pending.Count)
                {
                    Console.WriteLine($"[APPROVAL] Некорректный номер. Введите от 1 до {pending.Count} или 0 для выхода.");
                    continue;
                }

                var chosen = pending[idx - 1];
                Console.Write($"Действие для {chosen.ProcessName} (PID:{chosen.Pid}) — [k] Убить и в XOR-карантин | [r] Разморозить | [c] Отмена > ");
                string? act = Console.ReadLine()?.Trim();
                if (act == null)
                    return;

                if (string.Equals(act, "k", StringComparison.OrdinalIgnoreCase))
                {
                    engine.ResolvePendingApprovalAsync(chosen.IncidentId, killAndQuarantine: true).GetAwaiter().GetResult();
                    handledAny = true;
                }
                else if (string.Equals(act, "r", StringComparison.OrdinalIgnoreCase))
                {
                    engine.ResolvePendingApprovalAsync(chosen.IncidentId, killAndQuarantine: false).GetAwaiter().GetResult();
                    handledAny = true;
                }
                else if (string.Equals(act, "c", StringComparison.OrdinalIgnoreCase) || act.Length == 0)
                {
                    Console.WriteLine("[APPROVAL] Действие отменено, возврат к списку.");
                }
                else
                {
                    Console.WriteLine("[APPROVAL] Неизвестная команда. Используйте k, r или c.");
                }
            }
        }
    }
}
