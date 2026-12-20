using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CaesarSensor.Ipc;

namespace CaesarSensor.Cli
{
    /// <summary>
    /// CLI-клиент управления службой/сенсором через защищённый Named Pipe (\\.\pipe\CaesarEdrControl).
    /// Поддерживает команды: status, metrics (s), approvals (a), resolve, chat (c), watch,
    /// allow, disallow, list-allowlist, host-isolate, host-unisolate.
    /// </summary>
    internal static class ControlPipeClient
    {
        private const int ConnectTimeoutMs = 3000;

        public static int RunCli(string[] ctlArgs)
        {
            if (ctlArgs.Length == 0)
            {
                PrintUsage();
                return 2;
            }

            string cmd = ctlArgs[0].Trim().ToLowerInvariant();
            try
            {
                return cmd switch
                {
                    "status" => RunStatusAsync().GetAwaiter().GetResult(),
                    "metrics" or "s" => RunMetricsAsync().GetAwaiter().GetResult(),
                    "approvals" or "a" => RunApprovalsInteractiveAsync().GetAwaiter().GetResult(),
                    "resolve" => RunResolveAsync(ctlArgs).GetAwaiter().GetResult(),
                    "chat" or "c" => RunChatInteractiveAsync(ctlArgs).GetAwaiter().GetResult(),
                    "watch" => RunWatchAsync(ctlArgs).GetAwaiter().GetResult(),
                    "allow" => RunAllowAsync(ctlArgs).GetAwaiter().GetResult(),
                    "disallow" => RunDisallowAsync(ctlArgs).GetAwaiter().GetResult(),
                    "list-allowlist" => RunListAllowlistAsync().GetAwaiter().GetResult(),
                    "host-isolate" => RunHostIsolationAsync(isolate: true).GetAwaiter().GetResult(),
                    "host-unisolate" => RunHostIsolationAsync(isolate: false).GetAwaiter().GetResult(),
                    "ping" => RunPingAsync().GetAwaiter().GetResult(),
                    _ => UnknownCommand(cmd)
                };
            }
            catch (UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[CTL-ERR] ACCESS_DENIED: нет прав доступа к \\\\.\\pipe\\{ControlPipeProtocol.PipeName}. Запустите CLI от имени Администратора.");
                return 5;
            }
            catch (TimeoutException)
            {
                Console.Error.WriteLine($"[CTL-ERR] Служба/сенсор Caesar-EDR не отвечает на \\\\.\\pipe\\{ControlPipeProtocol.PipeName} (таймаут {ConnectTimeoutMs} мс).");
                return 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[CTL-ERR] Ошибка IPC: {ex.Message}");
                return 1;
            }
        }

        public static void TryNotifyAllowlistReload()
        {
            try
            {
                using JsonDocument? doc = SendRpcAsync("allowlist.reload", null, timeoutMs: 1200).GetAwaiter().GetResult();
                if (doc != null && doc.RootElement.TryGetProperty("ok", out JsonElement okProp) && okProp.GetBoolean())
                {
                    Console.WriteLine("[ALLOW-IPC] Запущенная служба уведомлена (hot-reload allowlist выполнен).");
                }
            }
            catch
            {
                // Служба может быть не запущена — это штатно для офлайн-команды.
            }
        }

        private static async Task<int> RunPingAsync()
        {
            using JsonDocument doc = await SendRpcAsync("ping", null).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;
            Console.WriteLine($"[CTL-OK] PONG | PID={res.GetProperty("pid").GetInt32()} | UTC={res.GetProperty("utc").GetString()}");
            return 0;
        }

        private static async Task<int> RunStatusAsync()
        {
            using JsonDocument doc = await SendRpcAsync("status", null).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;

            Console.WriteLine("=========================================================================");
            Console.WriteLine($"  CAESAR-EDR STATUS | Mode: {res.GetProperty("mode").GetString()} | Host: {(res.GetProperty("isServiceMode").GetBoolean() ? "Windows Service" : "Console")}");
            Console.WriteLine("=========================================================================");
            Console.WriteLine($"  PID:               {res.GetProperty("pid").GetInt32()}");
            Console.WriteLine($"  Uptime:            {TimeSpan.FromSeconds(res.GetProperty("uptimeSeconds").GetInt64()):g} (since {res.GetProperty("startedAtUtc").GetString()})");
            Console.WriteLine($"  BaseDir:           {res.GetProperty("baseDir").GetString()}");
            Console.WriteLine($"  QuarantineDir:     {res.GetProperty("quarantineDir").GetString()}");
            Console.WriteLine($"  LogsDir:           {res.GetProperty("logsDir").GetString()}");
            Console.WriteLine($"  Shadow (L2):       {res.GetProperty("mlMode").GetString()} ({res.GetProperty("mlModel").GetString()})");
            Console.WriteLine($"  LLM (L3):          {(res.GetProperty("aiEnabled").GetBoolean() ? "ON" : "OFF")}");
            Console.WriteLine($"  Workers:           {res.GetProperty("workerCount").GetInt32()} | Tracked PIDs: {res.GetProperty("trackedProcesses").GetInt32()}");
            Console.WriteLine($"  Queues:            events={res.GetProperty("eventQueueDepth").GetInt32()}, llm={res.GetProperty("enrichmentQueueDepth").GetInt32()}");
            Console.WriteLine($"  Pending Approvals: {res.GetProperty("pendingApprovals").GetInt32()} | Allowlist: {res.GetProperty("allowlistCount").GetInt32()} | Live Clients: {res.GetProperty("liveSubscribers").GetInt32()}");
            Console.WriteLine("=========================================================================");
            return 0;
        }

        private static async Task<int> RunMetricsAsync()
        {
            using JsonDocument doc = await SendRpcAsync("metrics", null).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;
            Console.WriteLine(res.GetProperty("summary").GetString());
            return 0;
        }

        private static async Task<int> RunApprovalsInteractiveAsync()
        {
            bool handledAny = false;
            while (true)
            {
                using JsonDocument doc = await SendRpcAsync("approvals", null).ConfigureAwait(false);
                if (!TryCheckOk(doc, out JsonElement list)) return 1;

                int count = list.GetArrayLength();
                if (count == 0)
                {
                    Console.WriteLine(handledAny
                        ? "\n[APPROVAL] Все ожидающие решения обработаны."
                        : "\n[APPROVAL] Нет процессов, ожидающих решения оператора.");
                    return 0;
                }

                var items = new List<(string IncidentId, int Pid, string ProcessName, int RiskScore, string L3Verdict, int L3Conf, string ImagePath)>(count);
                Console.WriteLine($"\n[APPROVAL] Ожидают решения оператора ({count}):");
                int i = 1;
                foreach (JsonElement item in list.EnumerateArray())
                {
                    string incId = item.GetProperty("incidentId").GetString() ?? "";
                    int pid = item.GetProperty("pid").GetInt32();
                    string proc = item.GetProperty("processName").GetString() ?? "";
                    int risk = item.GetProperty("riskScore").GetInt32();
                    string verdict = item.GetProperty("l3Verdict").GetString() ?? "";
                    int conf = item.GetProperty("l3Confidence").GetInt32();
                    string img = item.GetProperty("imagePath").GetString() ?? "";
                    items.Add((incId, pid, proc, risk, verdict, conf, img));
                    Console.WriteLine($"  [{i++}] {incId} | PID:{pid} {proc} | Risk:{risk} | L3:{verdict}({conf}%) | {img}");
                }
                Console.WriteLine("  [0] Выход\n");
                Console.Write("Номер > ");
                string? rawIdx = Console.ReadLine()?.Trim();
                if (string.IsNullOrEmpty(rawIdx) || rawIdx == "0")
                    return 0;

                if (!int.TryParse(rawIdx, out int idx) || idx < 1 || idx > items.Count)
                {
                    Console.WriteLine($"[APPROVAL] Введите число от 1 до {items.Count} или 0.");
                    continue;
                }

                var chosen = items[idx - 1];
                Console.Write($"Действие для {chosen.ProcessName} (PID:{chosen.Pid}) — [k] Убить и в XOR-карантин | [r] Разморозить | [c] Отмена > ");
                string? act = Console.ReadLine()?.Trim().ToLowerInvariant();
                if (act is "k" or "r")
                {
                    using JsonDocument resolveDoc = await SendRpcAsync("resolve", new
                    {
                        incidentId = chosen.IncidentId,
                        action = act == "k" ? "kill" : "resume"
                    }).ConfigureAwait(false);

                    if (TryCheckOk(resolveDoc, out _))
                    {
                        Console.WriteLine($"[APPROVAL-OK] Команда '{(act == "k" ? "KILL_AND_QUARANTINE" : "RESUME")}' применена для {chosen.IncidentId}.");
                        handledAny = true;
                    }
                }
                else
                {
                    Console.WriteLine("[APPROVAL] Отменено.");
                }
            }
        }

        private static async Task<int> RunResolveAsync(string[] ctlArgs)
        {
            if (ctlArgs.Length < 3)
            {
                Console.Error.WriteLine("[CTL-ERR] Использование: --ctl resolve <IncidentId> <kill|resume>");
                return 2;
            }

            using JsonDocument doc = await SendRpcAsync("resolve", new
            {
                incidentId = ctlArgs[1].Trim(),
                action = ctlArgs[2].Trim()
            }).ConfigureAwait(false);

            if (!TryCheckOk(doc, out _)) return 1;
            Console.WriteLine($"[CTL-OK] Решение '{ctlArgs[2]}' применено к {ctlArgs[1]}.");
            return 0;
        }

        private static async Task<int> RunAllowAsync(string[] ctlArgs)
        {
            if (ctlArgs.Length < 2)
            {
                Console.Error.WriteLine("[CTL-ERR] Использование: --ctl allow <IncidentId>");
                return 2;
            }

            using JsonDocument doc = await SendRpcAsync("allowlist.allow", new { incidentId = ctlArgs[1].Trim() }).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;

            JsonElement entry = res.GetProperty("entry");
            Console.WriteLine($"[ALLOW-OK] Hot-reload применён: {entry.GetProperty("processName").GetString()} | SHA256={entry.GetProperty("sha256").GetString()} | всего={res.GetProperty("totalCount").GetInt32()}");
            return 0;
        }

        private static async Task<int> RunDisallowAsync(string[] ctlArgs)
        {
            if (ctlArgs.Length < 2)
            {
                Console.Error.WriteLine("[CTL-ERR] Использование: --ctl disallow <Sha256>");
                return 2;
            }

            using JsonDocument doc = await SendRpcAsync("allowlist.disallow", new { sha256 = ctlArgs[1].Trim() }).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;

            Console.WriteLine($"[ALLOW-OK] Удалено из allowlist (hot-reload): {res.GetProperty("removed").GetString()} | всего={res.GetProperty("totalCount").GetInt32()}");
            return 0;
        }

        private static async Task<int> RunListAllowlistAsync()
        {
            using JsonDocument doc = await SendRpcAsync("allowlist.list", null).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement list)) return 1;

            int count = list.GetArrayLength();
            if (count == 0)
            {
                Console.WriteLine("[ALLOWLIST] Список пуст.");
                return 0;
            }

            Console.WriteLine($"[ALLOWLIST] Записей: {count}");
            foreach (JsonElement item in list.EnumerateArray())
            {
                Console.WriteLine($"  - {item.GetProperty("processName").GetString()} | {item.GetProperty("sha256").GetString()} | {item.GetProperty("imagePath").GetString()}");
            }
            return 0;
        }

        private static async Task<int> RunHostIsolationAsync(bool isolate)
        {
            using JsonDocument doc = await SendRpcAsync(isolate ? "host.isolate" : "host.unisolate", null).ConfigureAwait(false);
            if (!TryCheckOk(doc, out JsonElement res)) return 1;
            Console.WriteLine($"[WFP-OK] {res.GetProperty("message").GetString()}");
            return 0;
        }

        private static async Task<int> RunChatInteractiveAsync(string[] ctlArgs)
        {
            string incidentId = ctlArgs.Length >= 2 ? ctlArgs[1].Trim() : "";
            if (string.IsNullOrWhiteSpace(incidentId))
            {
                using JsonDocument listDoc = await SendRpcAsync("incidents.list", new { limit = 30 }).ConfigureAwait(false);
                if (!TryCheckOk(listDoc, out JsonElement res)) return 1;

                JsonElement items = res.GetProperty("items");
                int count = items.GetArrayLength();
                if (count == 0)
                {
                    Console.WriteLine("[CHAT] В базе пока нет инцидентов.");
                    return 0;
                }

                Console.WriteLine($"\n[CAESAR FORENSICS IPC] Последние {count} инцидентов (всего в БД: {res.GetProperty("totalInDb").GetInt64()}):\n");
                var ids = new List<string>(count);
                int idx = 1;
                foreach (JsonElement row in items.EnumerateArray())
                {
                    string id = row.GetProperty("incidentId").GetString() ?? "";
                    string verdict = row.GetProperty("deterministicVerdict").GetString() ?? "";
                    string rule = row.GetProperty("deterministicRule").GetString() ?? "";
                    string parent = row.GetProperty("parentName").GetString() ?? "";
                    string proc = row.GetProperty("processName").GetString() ?? "";
                    string mitre = row.GetProperty("mitreTechnique").GetString() ?? "";
                    string enrich = row.GetProperty("enrichmentStatus").GetString() ?? "";
                    string chain = string.IsNullOrWhiteSpace(parent) ? proc : $"{parent} -> {proc}";
                    ids.Add(id);
                    Console.WriteLine($"  [{idx++}] {id} | [{verdict}/{rule}] | {chain} [MITRE: {mitre}, LLM: {enrich}]");
                }
                Console.WriteLine("  [0] Выход\n");
                Console.Write("Номер инцидента > ");
                string? raw = Console.ReadLine()?.Trim();
                if (!int.TryParse(raw, out int choice) || choice <= 0 || choice > ids.Count)
                    return 0;
                incidentId = ids[choice - 1];
            }

            Console.WriteLine($"\n[*] Цезарь изучает досье {incidentId} (через службу)...");
            using JsonDocument startDoc = await SendRpcAsync("chat.start", new { incidentId }, timeoutMs: 90000).ConfigureAwait(false);
            if (!TryCheckOk(startDoc, out JsonElement startRes)) return 1;

            string sessionId = startRes.GetProperty("sessionId").GetString() ?? "";
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write("\n[ЦЕЗАРЬ SOC]: ");
            Console.ResetColor();
            Console.WriteLine(startRes.GetProperty("reply").GetString());
            Console.WriteLine("\nЗадай вопрос по инциденту (или 'exit' для выхода):");

            try
            {
                while (true)
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.Write("Ты > ");
                    Console.ResetColor();

                    string? q = Console.ReadLine();
                    if (q == null) break;
                    q = q.Trim();
                    if (q.Length == 0) continue;
                    if (q.Equals("exit", StringComparison.OrdinalIgnoreCase) || q.Equals("выход", StringComparison.OrdinalIgnoreCase))
                        break;

                    using JsonDocument askDoc = await SendRpcAsync("chat.ask", new { sessionId, message = q }, timeoutMs: 90000).ConfigureAwait(false);
                    if (!TryCheckOk(askDoc, out JsonElement askRes))
                        continue;

                    Console.ForegroundColor = ConsoleColor.Cyan;
                    Console.Write("\n[ЦЕЗАРЬ SOC]: ");
                    Console.ResetColor();
                    Console.WriteLine(askRes.GetProperty("reply").GetString());
                    Console.WriteLine();
                }
            }
            finally
            {
                try { using var _ = await SendRpcAsync("chat.close", new { sessionId }, timeoutMs: 2000).ConfigureAwait(false); } catch { }
            }

            return 0;
        }

        private static async Task<int> RunWatchAsync(string[] ctlArgs)
        {
            int replay = 30;
            for (int i = 1; i < ctlArgs.Length; i++)
            {
                if (string.Equals(ctlArgs[i], "--replay", StringComparison.OrdinalIgnoreCase) &&
                    i + 1 < ctlArgs.Length && int.TryParse(ctlArgs[i + 1], out int parsed))
                {
                    replay = Math.Clamp(parsed, 0, 250);
                }
            }

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                cts.Cancel();
            };

            using var pipe = new NamedPipeClientStream(".", ControlPipeProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(ConnectTimeoutMs, cts.Token).ConfigureAwait(false);
            EnsureTrustedPipeServer(pipe);

            using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), bufferSize: 8192, leaveOpen: true) { AutoFlush = true };

            var req = new { id = "sub-1", method = "subscribe", @params = new { replay } };
            await writer.WriteLineAsync(JsonSerializer.Serialize(req, ControlPipeProtocol.JsonOptions)).ConfigureAwait(false);

            string? ackLine = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(ackLine))
                return 1;

            using (JsonDocument ackDoc = JsonDocument.Parse(ackLine))
            {
                if (!TryCheckOk(ackDoc, out _))
                    return 1;
            }

            Console.WriteLine("[CTL-WATCH] Подключено к live-потоку Caesar-EDR (Ctrl+C для выхода).\n");

            try
            {
                while (!cts.IsCancellationRequested && pipe.IsConnected)
                {
                    string? line = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
                    if (line == null)
                        break;

                    using JsonDocument frame = JsonDocument.Parse(line);
                    if (!frame.RootElement.TryGetProperty("data", out JsonElement data))
                        continue;

                    string colorName = data.TryGetProperty("color", out JsonElement cp) ? (cp.GetString() ?? "Gray") : "Gray";
                    string msg = data.TryGetProperty("message", out JsonElement mp) ? (mp.GetString() ?? "") : "";
                    if (Enum.TryParse<ConsoleColor>(colorName, ignoreCase: true, out ConsoleColor cc))
                        Console.ForegroundColor = cc;
                    Console.WriteLine(msg);
                    Console.ResetColor();
                }
            }
            catch (OperationCanceledException)
            {
                Console.ResetColor();
                Console.WriteLine("\n[CTL-WATCH] Отключено.");
            }

            return 0;
        }

        private static async Task<JsonDocument> SendRpcAsync(string method, object? parameters, int timeoutMs = 10000)
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            using var pipe = new NamedPipeClientStream(".", ControlPipeProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(Math.Min(timeoutMs, ConnectTimeoutMs), cts.Token).ConfigureAwait(false);
            EnsureTrustedPipeServer(pipe);

            using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), bufferSize: 8192, leaveOpen: true) { AutoFlush = true };

            var req = new { id = Guid.NewGuid().ToString("N")[..8], method, @params = parameters };
            string payload = JsonSerializer.Serialize(req, ControlPipeProtocol.JsonOptions);
            await writer.WriteLineAsync(payload.AsMemory(), cts.Token).ConfigureAwait(false);

            string? respLine = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(respLine))
                throw new IOException("Пустой ответ от Control IPC сервера.");

            return JsonDocument.Parse(respLine);
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

        private static void EnsureTrustedPipeServer(NamedPipeClientStream pipe)
        {
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid) || serverPid <= 4)
                throw new UnauthorizedAccessException("Не удалось подтвердить PID сервера Named Pipe.");

            if (!CaesarSensor.Native.NativeProcessApi.TryQueryLiveProcessImageAndStartTime((int)serverPid, out string img, out _) ||
                string.IsNullOrWhiteSpace(img) ||
                CaesarSensor.Native.NativeProcessApi.HasReparsePointInPath(img, out _) ||
                !string.Equals(Path.GetFileName(img), "CaesarSensor.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException($"Недоверенный сервер Named Pipe (PID {serverPid}, '{img}').");
            }

            // Закрываем Pipe Squatting / Spoofing: сервер обязан работать под SYSTEM или Administrators,
            // а не быть подставным непривилегированным C:\Users\...\CaesarSensor.exe.
            if (!CaesarSensor.Native.NativeProcessApi.IsProcessRunningAsSystemOrAdmin((int)serverPid))
            {
                throw new UnauthorizedAccessException($"Отклонён непривилегированный сервер Named Pipe (PID {serverPid}, '{img}').");
            }
        }

        private static bool TryCheckOk(JsonDocument doc, out JsonElement result)
        {
            result = default;
            if (doc.RootElement.TryGetProperty("ok", out JsonElement okProp) && okProp.GetBoolean())
            {
                doc.RootElement.TryGetProperty("result", out result);
                return true;
            }

            string err = doc.RootElement.TryGetProperty("error", out JsonElement errProp)
                ? (errProp.GetString() ?? "Unknown error")
                : "Unknown error";
            Console.Error.WriteLine($"[CTL-ERR] {err}");
            return false;
        }

        private static int UnknownCommand(string cmd)
        {
            Console.Error.WriteLine($"[CTL-ERR] Неизвестная команда '--ctl {cmd}'.");
            PrintUsage();
            return 2;
        }

        private static void PrintUsage()
        {
            Console.WriteLine("Использование: CaesarSensor.exe --ctl <команда> [аргументы]");
            Console.WriteLine("  status                          — статус службы/сенсора, очереди, Shadow, uptime");
            Console.WriteLine("  metrics | s                     — метрики событий, кэша, SQLite, LLM");
            Console.WriteLine("  approvals | a                   — интерактивная обработка ожидающих решений");
            Console.WriteLine("  resolve <IncidentId> kill|resume — принять решение по инциденту напрямую");
            Console.WriteLine("  chat | c [IncidentId]           — SOC-чат разбора инцидента через службу");
            Console.WriteLine("  watch [--replay N]              — live-поток событий и алертов (Pub/Sub)");
            Console.WriteLine("  allow <IncidentId>              — добавить в allowlist с мгновенным hot-reload");
            Console.WriteLine("  disallow <Sha256>               — удалить из allowlist с мгновенным hot-reload");
            Console.WriteLine("  list-allowlist                  — показать текущий allowlist службы");
            Console.WriteLine("  host-isolate | host-unisolate   — ручная WFP-изоляция / снятие изоляции хоста");
        }
    }
}
