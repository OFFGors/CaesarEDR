using System;
using System.Linq;
using CaesarSensor.Runtime;

namespace CaesarSensor.Cli
{
    internal static class CliCommandParser
    {
        public static bool TryParseControlCommand(string[] args, out string[] ctlArgs)
        {
            ctlArgs = Array.Empty<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--ctl", StringComparison.OrdinalIgnoreCase))
                {
                    ctlArgs = args.Skip(i + 1).ToArray();
                    return true;
                }
            }
            return false;
        }

        public static bool IsServiceFlagPresent(string[] args) =>
            args.Any(a => string.Equals(a, "--service", StringComparison.OrdinalIgnoreCase));

        public static bool HasExplicitBaseDirFlag(string[] args) =>
            args.Any(a =>
                string.Equals(a, "--base-dir", StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith("--base-dir=", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "--prod", StringComparison.OrdinalIgnoreCase));

        public static bool TryInitializeConfig(string[] args, out SensorConfig config, bool defaultProd = false)
        {
            config = SensorConfig.Current;
            string? baseDir = null;
            bool forceProd = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--prod", StringComparison.OrdinalIgnoreCase))
                {
                    forceProd = true;
                }
                else if (string.Equals(arg, "--base-dir", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("[CONFIG-ERR] Использование: --base-dir <путь> | --prod");
                        return false;
                    }
                    baseDir = args[++i].Trim();
                }
                else if (arg.StartsWith("--base-dir=", StringComparison.OrdinalIgnoreCase))
                {
                    baseDir = arg["--base-dir=".Length..].Trim();
                    if (string.IsNullOrWhiteSpace(baseDir))
                    {
                        Console.Error.WriteLine("[CONFIG-ERR] Использование: --base-dir <путь> | --prod");
                        return false;
                    }
                }
            }

            if (forceProd && !string.IsNullOrWhiteSpace(baseDir))
            {
                Console.Error.WriteLine("[CONFIG-ERR] Флаги --prod и --base-dir взаимоисключающие.");
                return false;
            }

            bool effectiveProd = forceProd || (defaultProd && string.IsNullOrWhiteSpace(baseDir));
            config = SensorConfig.Initialize(baseDir, effectiveProd);
            return true;
        }

        public static SensorOptions ParseSensorOptions(string[] args, SensorConfig config, bool isServiceMode = false)
        {
            bool enforceMode = args.Any(a => string.Equals(a, "--enforce", StringComparison.OrdinalIgnoreCase));
            bool aiDisabled = args.Any(a => string.Equals(a, "--no-ai", StringComparison.OrdinalIgnoreCase));
            bool collectFeatures = args.Any(a => string.Equals(a, "--collect-features", StringComparison.OrdinalIgnoreCase));
            bool mlShadowExplicit = args.Any(a => string.Equals(a, "--ml-shadow", StringComparison.OrdinalIgnoreCase));
            bool mlActiveExplicit = args.Any(a => string.Equals(a, "--ml-active", StringComparison.OrdinalIgnoreCase));
            int workerCount = Math.Clamp(Environment.ProcessorCount / 2, 2, 4);

            string mlDir = config.MlDir;
            string resolvedModelPath = config.ResolveMlModelPath();
            bool hasActiveCapableModel =
                System.IO.File.Exists(System.IO.Path.Combine(mlDir, "caesar_l2_v3.onnx")) ||
                System.IO.File.Exists(System.IO.Path.Combine(mlDir, "caesar_l2_v2.onnx"));
            // Проверенная модель caesar_l2_v3.onnx / v2.onnx по умолчанию работает в ACTIVE-режиме (--ml-shadow отключает его).
            bool mlActive = !mlShadowExplicit && (mlActiveExplicit || hasActiveCapableModel);

            string? datasetOutOverride = null;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--dataset-out", StringComparison.OrdinalIgnoreCase) &&
                    i + 1 < args.Length && !string.IsNullOrWhiteSpace(args[i + 1]) && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    datasetOutOverride = args[++i].Trim();
                }
                else if (args[i].StartsWith("--dataset-out=", StringComparison.OrdinalIgnoreCase))
                {
                    string v = args[i]["--dataset-out=".Length..].Trim();
                    if (!string.IsNullOrWhiteSpace(v))
                        datasetOutOverride = v;
                }
            }

            return new SensorOptions(
                enforceMode,
                aiDisabled,
                config.QuarantineDir,
                workerCount,
                MlDir: mlDir,
                MlModelPath: resolvedModelPath,
                CollectFeatures: collectFeatures,
                MlActiveMode: mlActive,
                DatasetOutputPathOverride: datasetOutOverride,
                IsServiceMode: isServiceMode);
        }

        public static bool TryParseRestoreCommand(
            string[] args,
            out string incidentId,
            out bool forceOverwrite,
            out bool hasSyntaxError)
        {
            incidentId = "";
            forceOverwrite = false;
            hasSyntaxError = false;
            bool restoreRequested = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--force", StringComparison.OrdinalIgnoreCase))
                {
                    forceOverwrite = true;
                    continue;
                }

                if (string.Equals(arg, "--restore", StringComparison.OrdinalIgnoreCase))
                {
                    restoreRequested = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        incidentId = args[++i].Trim();
                    }
                    else
                    {
                        hasSyntaxError = true;
                    }
                    continue;
                }

                if (arg.StartsWith("--restore=", StringComparison.OrdinalIgnoreCase))
                {
                    restoreRequested = true;
                    incidentId = arg["--restore=".Length..].Trim();
                    if (string.IsNullOrWhiteSpace(incidentId))
                        hasSyntaxError = true;
                }
            }

            if (restoreRequested && hasSyntaxError)
            {
                Console.Error.WriteLine("[RESTORE-ERR] Использование: CaesarSensor.exe --restore <IncidentId> [--force]");
            }

            return restoreRequested;
        }

        public static bool TryParseHardenCommand(
            string[] args,
            out bool enableHardening,
            out bool hasSyntaxError)
        {
            enableHardening = false;
            hasSyntaxError = false;
            bool hasHarden = false;
            bool hasUnharden = false;

            foreach (string arg in args)
            {
                if (string.Equals(arg, "--harden", StringComparison.OrdinalIgnoreCase))
                    hasHarden = true;
                else if (string.Equals(arg, "--unharden", StringComparison.OrdinalIgnoreCase))
                    hasUnharden = true;
            }

            if (!hasHarden && !hasUnharden)
                return false;

            if (hasHarden && hasUnharden)
            {
                hasSyntaxError = true;
                Console.Error.WriteLine("[HARDEN-ERR] Флаги --harden и --unharden взаимоисключающие.");
                return true;
            }

            enableHardening = hasHarden;
            return true;
        }

        public static bool TryParseHostIsolationCommand(
            string[] args,
            out bool isolate,
            out bool hasSyntaxError)
        {
            isolate = false;
            hasSyntaxError = false;
            bool hasIsolate = false;
            bool hasUnisolate = false;

            foreach (string arg in args)
            {
                if (string.Equals(arg, "--host-isolate", StringComparison.OrdinalIgnoreCase))
                    hasIsolate = true;
                else if (string.Equals(arg, "--host-unisolate", StringComparison.OrdinalIgnoreCase))
                    hasUnisolate = true;
            }

            if (!hasIsolate && !hasUnisolate)
                return false;

            if (hasIsolate && hasUnisolate)
            {
                hasSyntaxError = true;
                Console.Error.WriteLine("[WFP-ERR] Флаги --host-isolate и --host-unisolate взаимоисключающие.");
                return true;
            }

            isolate = hasIsolate;
            return true;
        }

        public static bool TryParseAllowlistCommand(
            string[] args,
            out string commandKind,
            out string argument,
            out bool hasSyntaxError)
        {
            commandKind = "";
            argument = "";
            hasSyntaxError = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--list-allowlist", StringComparison.OrdinalIgnoreCase))
                {
                    commandKind = "list";
                    return true;
                }

                if (string.Equals(arg, "--allow", StringComparison.OrdinalIgnoreCase))
                {
                    commandKind = "allow";
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        argument = args[++i].Trim();
                    else
                        hasSyntaxError = true;
                    break;
                }

                if (arg.StartsWith("--allow=", StringComparison.OrdinalIgnoreCase))
                {
                    commandKind = "allow";
                    argument = arg["--allow=".Length..].Trim();
                    if (string.IsNullOrWhiteSpace(argument))
                        hasSyntaxError = true;
                    break;
                }

                if (string.Equals(arg, "--disallow", StringComparison.OrdinalIgnoreCase))
                {
                    commandKind = "disallow";
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        argument = args[++i].Trim();
                    else
                        hasSyntaxError = true;
                    break;
                }

                if (arg.StartsWith("--disallow=", StringComparison.OrdinalIgnoreCase))
                {
                    commandKind = "disallow";
                    argument = arg["--disallow=".Length..].Trim();
                    if (string.IsNullOrWhiteSpace(argument))
                        hasSyntaxError = true;
                    break;
                }
            }

            if (string.IsNullOrEmpty(commandKind))
                return false;

            if (hasSyntaxError)
            {
                Console.Error.WriteLine("[ALLOWLIST-ERR] Использование: --allow <IncidentId> | --disallow <Sha256> | --list-allowlist");
            }

            return true;
        }

        public static bool TryParseReplayCommand(
            string[] args,
            out int hours,
            out string outputPath,
            out bool includeThirdParty,
            out bool hasSyntaxError)
        {
            hours = 72;
            outputPath = SensorConfig.Current.ReplayDefaultOutputPath;
            includeThirdParty = true;
            hasSyntaxError = false;
            bool replayRequested = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--replay-sysmon", StringComparison.OrdinalIgnoreCase))
                {
                    replayRequested = true;
                }
                else if (string.Equals(arg, "--no-thirdparty", StringComparison.OrdinalIgnoreCase))
                {
                    includeThirdParty = false;
                }
                else if (string.Equals(arg, "--replay-hours", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out hours) || hours < 1 || hours > 720)
                    {
                        hasSyntaxError = true;
                    }
                }
                else if (string.Equals(arg, "--replay-out", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        hasSyntaxError = true;
                    }
                    else
                    {
                        outputPath = args[++i].Trim();
                    }
                }
            }

            if (replayRequested && hasSyntaxError)
            {
                Console.Error.WriteLine("[REPLAY-ERR] Использование: --replay-sysmon [--replay-hours <1..720>] [--replay-out <path>] [--no-thirdparty]");
            }

            return replayRequested;
        }

        public static bool TryParseGenerateCorpusCommand(
            string[] args,
            out string trainOut,
            out string holdoutOut,
            out bool hasSyntaxError)
        {
            trainOut = System.IO.Path.Combine(SensorConfig.Current.MlDir, "corpus_train_v3.jsonl");
            holdoutOut = System.IO.Path.Combine(SensorConfig.Current.MlDir, "corpus_holdout_v3.jsonl");
            hasSyntaxError = false;
            bool requested = false;

            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--generate-v3-corpus", StringComparison.OrdinalIgnoreCase))
                {
                    requested = true;
                }
                else if (string.Equals(args[i], "--train-out", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    trainOut = args[++i].Trim();
                }
                else if (string.Equals(args[i], "--holdout-out", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    holdoutOut = args[++i].Trim();
                }
            }

            return requested;
        }
    }
}
