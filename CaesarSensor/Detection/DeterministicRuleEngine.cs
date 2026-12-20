using System;
using System.IO;
using System.Linq;
using CaesarSensor.Models;
using CaesarSensor.Native;
using CaesarSensor.Trust;

namespace CaesarSensor.Detection
{
    /// <summary>
    /// Чистый детерминированный движок Уровня 1: оценивает события процессов, сети, памяти и артефактов,
    /// обновляет поведенческий риск и маршрутизирует события в AllowFast / GreyZone / CriticalImmediate
    /// без зависимости от режима --enforce и без выполнения активного реагирования.
    /// </summary>
    internal sealed class DeterministicRuleEngine
    {
        private readonly int _selfPid;

        public DeterministicRuleEngine(int selfPid)
        {
            _selfPid = selfPid;
        }

        public bool IsSelfDefenseMemoryTarget(int targetPid, string targetImage, string targetName)
        {
            // Защищаем живой процесс службы сенсора (_selfPid), живой Watchdog и Sysmon64.
            // Короткоживущие --ctl процессы (targetPid != _selfPid) и клиентский CaesarTui.exe не являются целями self-defense ядра.
            bool isLiveSensor = targetPid == _selfPid ||
                                (targetPid <= 0 && PathAndNetworkClassifier.IsOwnSensorImagePath(targetImage));
            return isLiveSensor ||
                   PathAndNetworkClassifier.IsOwnWatchdogImagePath(targetImage) ||
                   PathAndNetworkClassifier.IsLegitimateSysmonPath(targetImage);
        }

        public static bool HasSelfDefenseDestructiveOrInjectMask(uint mask)
        {
            return (mask & (NativeProcessApi.PROCESS_TERMINATE |
                            NativeProcessApi.PROCESS_CREATE_THREAD |
                            NativeProcessApi.ACCESS_VM_WRITE |
                            NativeProcessApi.PROCESS_SUSPEND_RESUME |
                            NativeProcessApi.WRITE_DAC |
                            NativeProcessApi.WRITE_OWNER)) != 0 ||
                   (mask & NativeProcessApi.ACCESS_ALL_MASK) == NativeProcessApi.ACCESS_ALL_MASK;
        }

        public static bool HasSelfDefenseControlOrWriteMask(uint mask)
        {
            return HasSelfDefenseDestructiveOrInjectMask(mask) ||
                   (mask & NativeProcessApi.PROCESS_SET_INFORMATION) != 0;
        }

        public static bool HasSelfDefenseTamperMask(uint mask)
        {
            return HasSelfDefenseControlOrWriteMask(mask) ||
                   (mask & NativeProcessApi.ACCESS_VM_READ) != 0;
        }

        public Level1Assessment EvaluateProcessCreate(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            string fileName = ctx.ProcessName;
            string resolvedImage = ctx.ImagePath;
            string trustTier = ctx.Trust.TrustTier;
            bool isSigned = ctx.Trust.IsSigned;
            bool fileMissingOnDisk = ctx.Trust.FileMissingOnDisk;
            bool isCoreSysDir = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedImage);
            bool isTrustedDir = PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage);
            bool isUserSpace = !isTrustedDir;
            bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);
            bool isSystemAdminLolbin = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.SystemAdminLolbins);
            bool isVulnerableParent = DetectionCatalog.VulnerableParents.Contains(ctx.ParentName);
            bool hasObfuscation = CommandLineIndicators.HasObfuscationIndicators(ctx.RawCommandLine);
            bool hasDownload = CommandLineIndicators.HasNetworkDownloadIndicators(ctx.RawCommandLine);
            bool hasCombinedAttackFlags = hasObfuscation && hasDownload;

            Level1Assessment initial = EvaluateProcessCreateCore(
                ctx, isCoreSysDir, isUserSpace, isScriptEngine, isSystemAdminLolbin,
                isVulnerableParent, hasObfuscation, hasDownload, hasCombinedAttackFlags, _selfPid);

            if (ctx.IsPpidSpoofed)
            {
                bool ppidCritical = !isSigned || isUserSpace || isScriptEngine || isSystemAdminLolbin;
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "PROC_PPID_SPOOFING", ppidCritical ? 100 : 75,
                    $"Обнаружен PPID spoofing (заявленный родитель PID {ctx.ParentPid}, реальный создатель PID {ctx.TrueCreatorPid})",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);

                return new Level1Assessment
                {
                    Route = ppidCritical ? Level1Route.CriticalImmediate : Level1Route.GreyZone,
                    Verdict = ppidCritical ? "CRITICAL" : "SUSPICIOUS",
                    RuleId = "PROC_PPID_SPOOFING",
                    Reason = $"Обнаружена подмена родительского процесса (PPID spoofing): {ctx.ProcessName} (заявлен PID {ctx.ParentPid}, реальный создатель PID {ctx.TrueCreatorPid}).",
                    SignalTags = new[] { "PPID_SPOOFING" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = !isSigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            riskTracker.EnsureProfile(
                ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                resolvedImage, ctx.Trust.Sha256, trustTier,
                isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            if (ctx.ParentPid > 4)
            {
                riskTracker.RecordChildSpawnOnParent(ctx.ParentPid, ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null);
            }

            if (!isSigned && isUserSpace)
            {
                bool isStagingOrMissing = fileMissingOnDisk ||
                                          PathAndNetworkClassifier.IsSuspiciousStagingDirectory(
                                              resolvedImage, ctx.Trust, riskTracker.WasRecentlyDroppedStagingFile(resolvedImage));
                if (isVulnerableParent && isStagingOrMissing)
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                        ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                        resolvedImage, ctx.Trust.Sha256, trustTier,
                        "EXEC_VULNERABLE_PARENT_UNSIGNED_STAGING", 70,
                        $"Запуск неподписанного процесса из staging-каталога от уязвимого родителя {ctx.ParentName} ({resolvedImage})",
                        isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                }
                else if (isStagingOrMissing)
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                        ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                        resolvedImage, ctx.Trust.Sha256, trustTier,
                        "EXEC_UNSIGNED_STAGING", 25,
                        $"Запуск неподписанного процесса из staging-каталога ({resolvedImage})",
                        isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                }
                else
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                        ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                        resolvedImage, ctx.Trust.Sha256, trustTier,
                        "EXEC_UNSIGNED_USERSPACE", 15,
                        $"Запуск неподписанного процесса в User Space ({resolvedImage})",
                        isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                }

                if (isStagingOrMissing && !fileMissingOnDisk)
                {
                    BinaryStaticFeatures sf = ctx.Trust.StaticFeatures;
                    if (sf.HasMotW && sf.MotWZoneId >= 3)
                    {
                        risk = riskTracker.RecordBehavior(
                            ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                            ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                            resolvedImage, ctx.Trust.Sha256, trustTier,
                            "STAGING_INTERNET_MOTW", 10,
                            $"Неподписанный staging-файл имеет Mark-of-the-Web из Интернета (ZoneId={sf.MotWZoneId})",
                            isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                    }

                    if (sf.IsPe && sf.MaxSectionEntropy >= 7.2)
                    {
                        risk = riskTracker.RecordBehavior(
                            ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                            ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                            resolvedImage, ctx.Trust.Sha256, trustTier,
                            "STAGING_HIGH_PE_ENTROPY", 15,
                            $"Высокая энтропия PE-секции ({sf.MaxSectionEntropy:F2}) — признаки упаковки/шифрования",
                            isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                    }

                    if (HasHighRiskStagingImports(sf.SuspiciousImports))
                    {
                        risk = riskTracker.RecordBehavior(
                            ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                            ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                            resolvedImage, ctx.Trust.Sha256, trustTier,
                            "STAGING_RISKY_PE_IMPORTS", 20,
                            $"Высокорисковые статические PE-импорты в staging-бинарнике ({sf.SuspiciousImports})",
                            isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
                    }
                }
            }
            else if (initial.RuleId == "PROC_VULNERABLE_PARENT_SCRIPT")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "EXEC_SCRIPT_SUSPICIOUS", 25,
                    $"Скриптовый движок {fileName} от подозрительного родителя {ctx.ParentName}",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_VULNERABLE_PARENT_LOLBIN")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "EXEC_VULNERABLE_PARENT_LOLBIN", 45,
                    $"Системная утилита {fileName} запущена от уязвимого родителя {ctx.ParentName}",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_CLI_PERSISTENCE")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "PERSIST_CLI_COMMAND", 50,
                    $"CLI-закрепление через {fileName} ({initial.Reason})",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_SCRIPT_OBFUSCATED")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "EXEC_SCRIPT_OBFUSCATED", 35,
                    $"Скриптовый движок {fileName} запущен с признаками обфускации",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_ARCHIVE_STAGING")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "COLLECTION_ARCHIVE_STAGING", 30,
                    $"CLI-упаковка данных в архив ({fileName})",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_EVASION_ATTR_ACL")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "EVASION_ATTR_ACL", 30,
                    $"Манипуляция атрибутами/правами доступа ({fileName})",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else if (initial.RuleId == "PROC_ARTIFACT_DELETION")
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    resolvedImage, ctx.Trust.Sha256, trustTier,
                    "EVASION_ARTIFACT_DELETE", 25,
                    $"CLI-удаление артефактов ({fileName})",
                    isVulnerableParent, ctx.ParentName, ctx.ParentImagePath);
            }
            else
            {
                risk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            }

            if (DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.DiscoveryUtilityNames) &&
                !string.Equals(initial.RuleId, "PROC_MALICIOUS_BEHAVIOR", StringComparison.Ordinal) &&
                !string.Equals(initial.RuleId, "PROC_RENAMED_LOLBIN", StringComparison.Ordinal))
            {
                bool parentIsRisky = isVulnerableParent || string.Equals(ctx.ParentTrust.TrustTier, "Unsigned", StringComparison.Ordinal);
                DiscoveryBurstResult burst = riskTracker.RecordDiscoveryToolWithGrandparentPropagation(
                    ctx.ParentPid,
                    ctx.HasVerifiedParent ? ctx.ParentStartTimeUtc : null,
                    ctx.ParentName,
                    ctx.ParentImagePath,
                    ctx.ParentTrust.Sha256,
                    ctx.ParentTrust.TrustTier,
                    parentIsRisky,
                    fileName,
                    ctx.EventTimestampUtc == default ? DateTime.UtcNow : ctx.EventTimestampUtc,
                    DetectionCatalog.DiscoveryNonAggregatingGrandparents);

                if (burst.Triggered)
                {
                    if (initial.Route == Level1Route.AllowFast)
                    {
                        initial = new Level1Assessment
                        {
                            Route = Level1Route.GreyZone,
                            Verdict = "SUSPICIOUS",
                            RuleId = "PROC_DISCOVERY_BURST",
                            Reason = $"Родительский процесс {Path.GetFileName(burst.TargetImagePath)} (PID: {burst.TargetPid}) запустил серию утилит разведки ({burst.UniqueToolCount} за 60с): {string.Join(", ", burst.Tools)}.",
                            SignalTags = new[] { "RECON_DISCOVERY_BURST" },
                            ShouldSaveDossier = true,
                            SuppressBaseline = true
                        };
                    }
                    risk = burst.Snapshot;
                }
            }

            return ApplyRiskEscalationIfNeeded(
                initial, risk, resolvedImage, trustTier, fileMissingOnDisk,
                ctx.ParentImagePath, ctx.ParentTrust.TrustTier);
        }

        public Level1Assessment EvaluateNetwork(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            string trustTier = ctx.Trust.TrustTier;
            bool fileMissingOnDisk = ctx.Trust.FileMissingOnDisk;
            bool hasSideloadedDll = riskTracker.HasBehaviorCategory(ctx.Pid, ctx.StartTimeUtc, "SIDELOAD_UNSIGNED_DLL");

            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            Level1Assessment decision = EvaluateNetworkCore(ctx, trustTier, fileMissingOnDisk, existingRisk);

            risk = existingRisk;
            if (string.Equals(decision.RuleId, "NET_SCRIPT_ENGINE_SIGNED_EGRESS", StringComparison.Ordinal))
            {
                string targetLabel = string.IsNullOrWhiteSpace(ctx.DestinationHostname)
                    ? $"{ctx.DestinationIp}:{ctx.DestinationPort}"
                    : $"{ctx.DestinationHostname} ({ctx.DestinationIp}:{ctx.DestinationPort})";
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                    "NET_SCRIPT_ENGINE_EGRESS", 45,
                    $"Внешнее сетевое соединение подписанного скриптового движка ({targetLabel})");
            }
            if (fileMissingOnDisk &&
                (string.Equals(decision.RuleId, "NET_MISSING_IMAGE", StringComparison.Ordinal) ||
                 string.Equals(decision.RuleId, "NET_MISSING_IMAGE_LOOPBACK", StringComparison.Ordinal)))
            {
                int missingPts = ctx.IsLoopback ? 40 : 70;
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                    "NET_MISSING_IMAGE", missingPts,
                    $"Сетевое соединение ({ctx.DestinationIp}:{ctx.DestinationPort}) при отсутствии файла на диске");
            }

            bool isTunFakeIp = PathAndNetworkClassifier.IsBenchmarkOrTunFakeIp(ctx.DestinationIp);
            PathTrustKind pathTrust = PathAndNetworkClassifier.ClassifyPathTrust(
                ctx.ImagePath, ctx.Trust, riskTracker.WasRecentlyDroppedStagingFile(ctx.ImagePath));
            bool isInstalledNonStaging = pathTrust == PathTrustKind.TrustedSystemOrProgramDir ||
                                         pathTrust == PathTrustKind.AdminProtectedAppData;
            bool isStandardWebPort = string.Equals(ctx.DestinationPort?.Trim(), "443", StringComparison.Ordinal) ||
                                     string.Equals(ctx.DestinationPort?.Trim(), "80", StringComparison.Ordinal);
            bool isBenignTunFakeIpWeb = isTunFakeIp &&
                                        !ctx.HasSuspiciousDnsHistory &&
                                        isInstalledNonStaging &&
                                        isStandardWebPort &&
                                        !hasSideloadedDll &&
                                        !risk.HasSevereBehavioralAnomaly;

            if (isBenignTunFakeIpWeb && !fileMissingOnDisk && existingRisk.TotalScore < 50)
            {
                return AllowFast("NET_BENIGN_TUN_FAKE_IP");
            }

            bool signedHighRisk = risk.HasSevereBehavioralAnomaly || risk.TotalScore >= 50;
            bool shouldScoreExternalNet = ctx.IsPublicExternalIp &&
                                          !isBenignTunFakeIpWeb &&
                                          (trustTier == "Unsigned" ||
                                           fileMissingOnDisk ||
                                           hasSideloadedDll ||
                                           (signedHighRisk && (!isTunFakeIp || ctx.HasSuspiciousDnsHistory)));

            if (shouldScoreExternalNet)
            {
                riskTracker.RecordExternalDestinationIp(
                    ctx.Pid, ctx.StartTimeUtc, ctx.ImagePath, ctx.Trust.Sha256, trustTier, ctx.DestinationIp);

                string targetLabel = string.IsNullOrWhiteSpace(ctx.DestinationHostname)
                    ? $"{ctx.DestinationIp}:{ctx.DestinationPort}"
                    : $"{ctx.DestinationHostname} ({ctx.DestinationIp}:{ctx.DestinationPort})";

                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                    "NET_EXTERNAL_UNTRUSTED", 30,
                    $"Исходящее соединение на внешний узел {targetLabel}");

                if (ctx.HasSuspiciousDnsHistory)
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "NET_SUSPICIOUS_DNS", 20,
                        $"Недавний DNS-запрос к подозрительному домену ({string.Join(", ", ctx.RecentDnsDomains.TakeLast(3))})");
                }

                // 198.18.0.0/15 (RFC 2544 TUN Fake-IP) выдаётся локальным DNS-перехватчиком VPN-клиента
                // и не является прямым обходом DNS к публичному IP C2-сервера.
                if (!isTunFakeIp &&
                    !ctx.Trust.IsSigned &&
                    (pathTrust == PathTrustKind.UserWritableStaging || fileMissingOnDisk) &&
                    ctx.RecentDnsDomains.Count == 0 &&
                    string.IsNullOrWhiteSpace(ctx.DestinationHostname))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "NET_RAW_IP_NO_DNS", 25,
                        $"Прямое соединение на публичный IP без предварительного DNS-запроса ({ctx.DestinationIp}:{ctx.DestinationPort})");
                }

                if (decision.Route == Level1Route.AllowFast && (hasSideloadedDll || risk.TotalScore >= ProcessRiskTracker.KillThreshold))
                {
                    decision = new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "NET_COMPROMISED_PROCESS_EGRESS",
                        Reason = $"Процесс {ctx.ProcessName} с накопленным риском (включая sideload/инъекцию) вышел на внешний узел {targetLabel}.",
                        SignalTags = new[] { "COMPROMISED_EGRESS" },
                        ShouldSaveDossier = true
                    };
                }
            }

            bool allowBypass = riskTracker.TryConsumeCriticalEscalationBypass(ctx.Pid, ctx.StartTimeUtc, risk.Chain.Count);
            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, trustTier, fileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned", allowBypassCooldown: allowBypass);
        }

        public Level1Assessment EvaluateMemory(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            string trustTier = ctx.Trust.TrustTier;
            bool fileMissingOnDisk = ctx.Trust.FileMissingOnDisk;
            RiskSnapshot preRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isUserWritableStaging = fileMissingOnDisk ||
                                         PathAndNetworkClassifier.IsSuspiciousStagingDirectory(ctx.ImagePath, ctx.Trust, riskTracker.WasRecentlyDroppedStagingFile(ctx.ImagePath));

            Level1Assessment decision = EvaluateMemoryCore(
                ctx.MemoryEventId,
                ctx.Identity,
                ctx.ImagePath,
                ctx.TargetPid,
                ctx.TargetProcessName,
                ctx.TargetImagePath,
                trustTier,
                ctx.GrantedAccess,
                ctx.EffectiveAccessMask,
                ctx.CallTrace,
                fileMissingOnDisk,
                ctx.IsBroadMemorySweep,
                preRisk.HasSideloadedDll,
                isUserWritableStaging);

            if (decision.Route == Level1Route.AllowFast)
            {
                risk = preRisk;
                return decision;
            }

            if (decision.Verdict == "SUSPICIOUS")
            {
                if (string.Equals(decision.RuleId, "MEM_SHELL_OR_SESSION_TAMPER", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "PROC_SHELL_TERMINATE_ATTEMPT", 75,
                        $"Разрушительный доступ ({ctx.GrantedAccess}) к процессу пользовательской оболочки {ctx.TargetProcessName}");
                }
                else if (string.Equals(decision.RuleId, "MEM_BROWSER_CRED_READ", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_BROWSER_CRED_READ", 55,
                        $"Чтение памяти браузера ({ctx.GrantedAccess}) процесса {ctx.TargetProcessName}");
                }
                else if (string.Equals(decision.RuleId, "MEM_UNBACKED_CALLTRACE_ACCESS", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_UNBACKED_CALLTRACE", 65,
                        $"Доступ к памяти {ctx.TargetProcessName} из неподкреплённого файлом кода (CallTrace UNKNOWN)");
                }
                else if (string.Equals(decision.RuleId, "MEM_BROAD_PROCESS_SWEEP", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_BROAD_PROCESS_SWEEP", 30,
                        $"Массовый опрос некритичных процессов ({ctx.GrantedAccess}, последняя цель: {ctx.TargetProcessName})");
                }
                else if (string.Equals(decision.RuleId, "MEM_SELF_DEFENSE_TRUSTED_BROAD_HANDLE", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_SELF_DEFENSE_TRUSTED_POLL", 20,
                        $"Широкий системный handle ({ctx.GrantedAccess}) к {ctx.TargetProcessName} от подписанного сервиса в доверенном каталоге");
                }
                else if (string.Equals(decision.RuleId, "MEM_SUSPICIOUS_WRITE_ACCESS", StringComparison.Ordinal))
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_SUSPICIOUS_WRITE", 50,
                        $"Кросс-процессная запись/аллокация памяти ({ctx.GrantedAccess}) в {ctx.TargetProcessName}");
                }
                else
                {
                    risk = riskTracker.RecordBehavior(
                        ctx.Pid, ctx.StartTimeUtc, 0, null,
                        ctx.ImagePath, ctx.Trust.Sha256, trustTier,
                        "MEM_SUSPICIOUS_ACCESS", 40,
                        $"Подозрительный доступ к памяти {ctx.TargetProcessName} ({decision.RuleId})");
                }
            }
            else
            {
                risk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            }

            bool allowBypass = riskTracker.TryConsumeCriticalEscalationBypass(ctx.Pid, ctx.StartTimeUtc, risk.Chain.Count);
            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, trustTier, fileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned", allowBypassCooldown: allowBypass);
        }

        public Level1Assessment EvaluateProcessTampering(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            bool isSigned = ctx.Trust.IsSigned;
            bool isTrustedDir = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath);
            bool isSensitiveSystemOrLolbin =
                DetectionCatalog.ProtectedSystemNames.Contains(ctx.ProcessName) ||
                DetectionCatalog.CriticalMemoryTargets.Contains(ctx.ProcessName) ||
                DetectionCatalog.ProtectedSessionShellTargets.Contains(ctx.ProcessName) ||
                DetectionCatalog.IsAnyAbusableOrSecurityUtilityName(ctx.ProcessName);

            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);

            // Валидно подписанные сторонние (ThirdParty) инструменты в Program Files (gsudo/VirtualBoxVM)
            // могут вызывать ложный Sysmon EventID 25 ("Image is replaced") без реального внешнего VM_WRITE/hollowing.
            // Системные бинарники Microsoft (notepad/werfault/dllhost/svchost) НЕ делают self-remap и всегда идут в CRITICAL.
            bool isBenignSignedSectionCandidate =
                isSigned &&
                string.Equals(ctx.Trust.TrustTier, "ThirdParty", StringComparison.Ordinal) &&
                !ctx.Trust.FileMissingOnDisk &&
                isTrustedDir &&
                !isSensitiveSystemOrLolbin &&
                !ctx.HasExternalMemoryWriteToSelf &&
                !existingRisk.HasSevereBehavioralAnomaly &&
                existingRisk.TotalScore < 40;

            if (isBenignSignedSectionCandidate)
            {
                bool isImageReplaced = string.IsNullOrWhiteSpace(ctx.TargetArtifact) ||
                                       ctx.TargetArtifact.Contains("Image is replaced", StringComparison.OrdinalIgnoreCase);

                // Подтверждённый запуск через внутренний NTFS Junction в доверенном каталоге (gsudo\Current -> 2.6.1)
                // или от подписанного доверенного родителя (включая hardened self-respawn VirtualBoxVM -> VirtualBoxVM)
                // без внешней записи в память является штатным артефактом EventID 25, а не Process Hollowing.
                if (isImageReplaced && (ctx.LaunchedViaTrustedJunction || ctx.HasVerifiedTrustedParent))
                {
                    risk = existingRisk;
                    return AllowFast("MEM_TAMPERING_VERIFIED_SIGNED_REMAP_ALLOWED");
                }

                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                    "MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", 35,
                    $"Несовпадение секции образа у подписанного бинарника в доверенном каталоге (Sysmon EventID 25: {ctx.TargetArtifact}, без внешнего VM_WRITE)");

                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "MEM_PROCESS_TAMPERING_SIGNED_TRUSTED",
                    Reason = $"Sysmon EventID 25 ({ctx.TargetArtifact}) у подписанного {ctx.ProcessName} ({ctx.Trust.TrustTier}) без внешнего VM_WRITE — передано в Shadow/L3.",
                    SignalTags = new[] { "PROCESS_TAMPERING_SIGNED" },
                    ShouldSuspendEligible = false,
                    ShouldQuarantineEligible = false,
                    ShouldSaveDossier = true,
                    BypassCooldown = false,
                    SuppressBaseline = false
                };
            }

            bool shouldQuarantine = !isSigned &&
                                    !ctx.Trust.FileMissingOnDisk &&
                                    !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath);

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "MEM_PROCESS_TAMPERING", 100,
                $"Подмена образа процесса в памяти (Sysmon EventID 25: {ctx.TargetArtifact})");

            return new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "MEM_PROCESS_TAMPERING",
                Reason = $"Обнаружена подмена образа процесса в памяти ({ctx.TargetArtifact}) для {ctx.ProcessName} ({ctx.Trust.TrustTier}).",
                SignalTags = new[] { "PROCESS_TAMPERING" },
                ShouldSuspendEligible = !isSigned && !isTrustedDir,
                ShouldQuarantineEligible = shouldQuarantine,
                ShouldSaveDossier = true,
                BypassCooldown = true,
                SuppressBaseline = true
            };
        }

        public Level1Assessment EvaluateImageLoad(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);

            // 1. Штатная загрузка сопутствующей Admin-защищённой DLL (Users:RX) из того же установленного
            //    пакета C:\ProgramData\<Vendor>\..., когда ни .exe, ни .dll не могут быть перезаписаны пользователем.
            //    Подложенная злоумышленником user-writable DLL в эту же папку будет иметь UserWritableStaging и поймается.
            bool dllDroppedRecently = riskTracker.WasRecentlyDroppedStagingFile(ctx.TargetArtifact);
            if (!isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                PathAndNetworkClassifier.ClassifyPathTrust(ctx.ImagePath, ctx.Trust, riskTracker.WasRecentlyDroppedStagingFile(ctx.ImagePath)) == PathTrustKind.AdminProtectedAppData &&
                PathAndNetworkClassifier.ClassifyPathTrust(ctx.TargetArtifact, ctx.TargetArtifactTrust, dllDroppedRecently) == PathTrustKind.AdminProtectedAppData &&
                PathAndNetworkClassifier.AreInSameProgramDataPackageRoot(ctx.ImagePath, ctx.TargetArtifact))
            {
                risk = existingRisk;
                return AllowFast("IMG_ADMIN_PROGRAMDATA_PACKAGE_MODULE");
            }

            // 2. Штатная самораспаковка подписанного не-LOLBin приложения из Program Files (PyInstaller / NSIS / SFX)
            //    в собственную выделенную поддиректорию %TEMP%\<Subdir>\ (без reparse points):
            //    разрешаем загрузку ТОЛЬКО тех конкретных DLL, которые были созданы этим же SHA-256 в текущей сессии
            //    (анти-pre-planting + анти-timestomping + защита от подброса чужим процессом).
            if (ctx.Trust.IsSigned &&
                PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                !existingRisk.HasSevereBehavioralAnomaly &&
                riskTracker.WasFileCreatedInOwnedTempSubdirByOwner(ctx.TargetArtifact, ctx.Trust.Sha256, out DateTime ownerStartUtc))
            {
                DateTime dllCreatedUtc = ctx.TargetArtifactTrust.FileCreationTimeUtc;
                bool isFreshUnpacked = dllCreatedUtc != default &&
                                       dllCreatedUtc >= ownerStartUtc.AddSeconds(-2);
                if (isFreshUnpacked)
                {
                    risk = existingRisk;
                    return AllowFast("IMG_SIGNED_SELF_EXTRACTED_TEMP_MODULE");
                }
            }

            int points = ctx.Trust.IsSigned ? 45 : 35;
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "SIDELOAD_UNSIGNED_DLL", points,
                $"Загрузка неподписанной DLL из staging ({ctx.TargetArtifact})");

            string dllName = Path.GetFileName(ctx.TargetArtifact).ToLowerInvariant();
            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "IMG_UNSIGNED_STAGING_SIDELOAD",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) загрузил неподписанную DLL {dllName} из staging-каталога ({ctx.TargetArtifact}).",
                SignalTags = new[] { "SIDELOAD_UNSIGNED_DLL" },
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        public Level1Assessment EvaluateFileCreate(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ||
                                     PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);

            if (ctx.Trust.TrustTier == "Microsoft" &&
                isTrustedLocation &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                existingRisk.TotalScore == 0)
            {
                risk = existingRisk;
                return AllowFast("FILE_TRUSTED_MICROSOFT");
            }

            (int creates10s, int deletes10s) = riskTracker.RecordFileIoActivity(
                ctx.Pid, ctx.StartTimeUtc, ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier, isDelete: false);

            bool isVelocityBurst = IsRansomwareVelocityBurst(ctx.Trust.IsSigned, isTrustedLocation, isAbusableUtility, existingRisk, creates10s, deletes10s, ctx.TargetArtifact);
            if (isVelocityBurst)
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                    "RANSOMWARE_IO_VELOCITY", 75,
                    $"Массовые файловые операции за 10с (создано: {creates10s}, удалено: {deletes10s}, последняя цель: {ctx.TargetArtifact})");

                var burstDecision = new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "FILE_RANSOMWARE_VELOCITY",
                    Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) выполнил всплеск файловых операций за 10с (create={creates10s}, delete={deletes10s}) — характерный паттерн шифровальщика/вайпера.",
                    SignalTags = new[] { "RANSOMWARE_IO_VELOCITY" },
                    ShouldSuspendEligible = !ctx.Trust.IsSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                    ShouldQuarantineEligible = !ctx.Trust.IsSigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };

                return ApplyRiskEscalationIfNeeded(
                    burstDecision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                    parentImage: "", parentTrustTier: "Unsigned");
            }

            if (!ctx.IsStartupFileCreate && !ctx.IsArchiveStagingCreate && !ctx.IsExecutableStagingCreate)
            {
                risk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
                return AllowFast("FILE_CREATE_VELOCITY_TRACKED_ONLY");
            }

            if (ctx.IsExecutableStagingCreate || ctx.IsArchiveStagingCreate)
            {
                riskTracker.RecordDroppedStagingFile(ctx.TargetArtifact);
            }

            // Самораспаковка подписанного не-LOLBin приложения из доверенного каталога (Program Files / Windows)
            // в собственную выделенную поддиректорию %TEMP%\<Subdir>\ (архивы и исполняемые модули PyInstaller/NSIS/SFX).
            // Архиваторы (7z/tar/winrar/makecab) и скриптовые движки входят в isAbusableUtility и сюда не попадают.
            if ((ctx.IsArchiveStagingCreate || ctx.IsExecutableStagingCreate) &&
                !ctx.IsStartupFileCreate &&
                ctx.Trust.IsSigned &&
                isTrustedLocation &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                !existingRisk.HasSevereBehavioralAnomaly &&
                ProcessRiskTracker.TryExtractDedicatedTempSubdir(ctx.TargetArtifact, out _))
            {
                riskTracker.RegisterOwnedTempSubdir(ctx.TargetArtifact, ctx.Trust.Sha256, ctx.ImagePath, ctx.StartTimeUtc);
                riskTracker.RecordCreatedTempFile(ctx.Pid, ctx.StartTimeUtc, ctx.TargetArtifact);
                risk = existingRisk;
                return AllowFast("FILE_SIGNED_TRUSTED_TEMP_EXTRACTION");
            }

            if (ctx.IsExecutableStagingCreate)
            {
                // Штатное обновление списка недавних файлов (Recent\*.lnk) подписанным explorer.exe (Microsoft).
                if (ctx.Trust.IsSigned &&
                    string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal) &&
                    string.Equals(ctx.ProcessName, "explorer.exe", StringComparison.OrdinalIgnoreCase) &&
                    PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) &&
                    !string.IsNullOrWhiteSpace(ctx.TargetArtifact) &&
                    ctx.TargetArtifact.Contains(@"\AppData\Roaming\Microsoft\Windows\Recent\", StringComparison.OrdinalIgnoreCase) &&
                    ctx.TargetArtifact.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    risk = existingRisk;
                    return AllowFast("FILE_EXPLORER_RECENT_LNK_IGNORED");
                }

                bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);

                // Общее правило без хардкода браузеров: криптографически подписанное не-LOLBin приложение
                // с нулевым риском, сохраняющее файл в пользовательский каталог Downloads, считается штатной загрузкой.
                if (ctx.Trust.IsSigned &&
                    !isAbusableUtility &&
                    existingRisk.TotalScore == 0 &&
                    PathAndNetworkClassifier.IsUserDownloadsDirectory(ctx.TargetArtifact))
                {
                    risk = existingRisk;
                    return AllowFast("FILE_SIGNED_DOWNLOAD_IGNORED");
                }

                bool writerIsHighRisk = !ctx.Trust.IsSigned || isAbusableUtility || existingRisk.HasVulnerableParent || existingRisk.TotalScore > 0;
                if (!writerIsHighRisk)
                {
                    risk = existingRisk;
                    return AllowFast("FILE_SIGNED_STAGING_WRITE_IGNORED");
                }
            }

            string riskCategory;
            int riskPoints;
            string riskDetail;
            string ruleId;
            string reason;

            if (ctx.IsStartupFileCreate)
            {
                riskCategory = "PERSIST_STARTUP_FILE";
                riskPoints = 45;
                riskDetail = $"Создание файла автозапуска Startup ({ctx.TargetArtifact})";
                ruleId = "FILE_STARTUP_PERSISTENCE";
                reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) создал файл в папке автозапуска Startup: {ctx.TargetArtifact}.";
            }
            else if (ctx.IsArchiveStagingCreate)
            {
                riskCategory = "COLLECTION_ARCHIVE_STAGING";
                riskPoints = 30;
                riskDetail = $"Создание архива в staging-каталоге ({ctx.TargetArtifact})";
                ruleId = "FILE_ARCHIVE_STAGING";
                reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) создал архив в staging-каталоге: {ctx.TargetArtifact}.";
            }
            else
            {
                riskCategory = "FILE_DROP_STAGING_EXEC";
                riskPoints = 30;
                riskDetail = $"Создание исполняемого/скриптового файла в staging ({ctx.TargetArtifact})";
                ruleId = "FILE_STAGING_EXEC_DROP";
                reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) создал исполняемый/скриптовый артефакт в staging-каталоге: {ctx.TargetArtifact}.";
            }

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                riskCategory, riskPoints, riskDetail);

            if ((ctx.IsArchiveStagingCreate || ctx.IsExecutableStagingCreate) &&
                !string.IsNullOrWhiteSpace(ctx.TargetArtifact) &&
                ctx.TargetArtifact.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
            {
                riskTracker.RecordCreatedTempFile(ctx.Pid, ctx.StartTimeUtc, ctx.TargetArtifact);
            }

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = ruleId,
                Reason = reason,
                SignalTags = new[] { riskCategory },
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        public Level1Assessment EvaluateFileDelete(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ||
                                     PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);

            if (!ctx.IsProtectedCaesarLabDelete &&
                ctx.Trust.TrustTier == "Microsoft" &&
                isTrustedLocation &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                existingRisk.TotalScore == 0 &&
                !ctx.IsPrefetchDelete)
            {
                risk = existingRisk;
                return AllowFast("FILE_DELETE_TRUSTED_MICROSOFT");
            }

            if (ctx.IsPrefetchDelete &&
                ctx.Trust.IsSigned &&
                string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal) &&
                string.Equals(ctx.ProcessName, "taskhostw.exe", StringComparison.OrdinalIgnoreCase) &&
                PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) &&
                !existingRisk.HasVulnerableParent &&
                existingRisk.TotalScore == 0)
            {
                risk = existingRisk;
                return AllowFast("FILE_PREFETCH_MAINTENANCE_IGNORED");
            }

            if (ctx.IsProtectedCaesarLabDelete)
            {
                risk = existingRisk;
                bool shouldQuarantine = !ctx.Trust.IsSigned &&
                                        !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath) &&
                                        !ctx.Trust.FileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "FILE_SELF_DEFENSE_DELETE",
                    Reason = $"Попытка удаления защищённого файла EDR ({ctx.TargetArtifact}) процессом {ctx.ProcessName} ({ctx.Trust.TrustTier}).",
                    SignalTags = new[] { "SELF_DEFENSE_FILE_DELETE" },
                    ShouldSuspendEligible = !ctx.Trust.IsSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldSaveDossier = true,
                    IsSelfDefense = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            (int creates10s, int deletes10s) = riskTracker.RecordFileIoActivity(
                ctx.Pid, ctx.StartTimeUtc, ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier, isDelete: true);

            if (IsRansomwareVelocityBurst(ctx.Trust.IsSigned, isTrustedLocation, isAbusableUtility, existingRisk, creates10s, deletes10s, ctx.TargetArtifact))
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                    "RANSOMWARE_IO_VELOCITY", 75,
                    $"Массовое удаление/перезапись файлов за 10с (создано: {creates10s}, удалено: {deletes10s}, последняя цель: {ctx.TargetArtifact})");

                var burstDecision = new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "FILE_RANSOMWARE_VELOCITY",
                    Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) выполнил массовое удаление/перезапись файлов за 10с (create={creates10s}, delete={deletes10s}) — характерный паттерн шифровальщика/вайпера.",
                    SignalTags = new[] { "RANSOMWARE_IO_VELOCITY" },
                    ShouldSuspendEligible = !ctx.Trust.IsSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                    ShouldQuarantineEligible = !ctx.Trust.IsSigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };

                return ApplyRiskEscalationIfNeeded(
                    burstDecision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                    parentImage: "", parentTrustTier: "Unsigned");
            }

            // Если процесс удаляет временный файл в %TEMP%, который сам создал (или внутри собственной
            // выделенной поддиректории самораспаковки OwnedTempSubdir), не начисляем +25 EVASION_ARTIFACT_DELETE.
            if (!ctx.IsPrefetchDelete &&
                !ctx.IsProtectedCaesarLabDelete &&
                !existingRisk.HasSevereBehavioralAnomaly &&
                (riskTracker.WasRecentlyCreatedTempFile(ctx.Pid, ctx.StartTimeUtc, ctx.TargetArtifact) ||
                 riskTracker.IsFileInOwnedTempSubdir(ctx.TargetArtifact, ctx.Trust.Sha256, out _)))
            {
                risk = existingRisk;
                return AllowFast("FILE_TEMP_SELF_CLEANUP_IGNORED");
            }

            int points = ctx.IsPrefetchDelete ? 35 : 25;
            string detail = ctx.IsPrefetchDelete
                ? $"Удаление следов выполнения в Prefetch ({ctx.TargetArtifact})"
                : $"Удаление артефакта в staging-каталоге ({ctx.TargetArtifact})";

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "EVASION_ARTIFACT_DELETE", points, detail);

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "FILE_ARTIFACT_DELETION",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) удалил артефакт ({ctx.TargetArtifact}).",
                SignalTags = new[] { "EVASION_ARTIFACT_DELETE" },
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        public Level1Assessment EvaluateRegistry(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);

            // EventID 12 (CreateKey) на самом корневом контейнере Run/RunOnce (без записи значения EventID 13 SetValue)
            // является штатным открытием ветки через RegCreateKeyEx и не создаёт персистентность.
            if (ctx.RegistryEventId == 12 && !ctx.IsRegistryHijackKey)
            {
                string trimmedTarget = ctx.TargetArtifact.TrimEnd('\\');
                if (trimmedTarget.EndsWith(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase) ||
                    trimmedTarget.EndsWith(@"\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase))
                {
                    risk = existingRisk;
                    return AllowFast("REG_RUN_CONTAINER_OPEN_IGNORED");
                }
            }

            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isTrustedLocation = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ||
                                     PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);

            if (ctx.Trust.TrustTier == "Microsoft" &&
                isTrustedLocation &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                existingRisk.TotalScore == 0)
            {
                risk = existingRisk;
                return AllowFast("REG_TRUSTED_MICROSOFT");
            }

            PathTrustKind procPathTrust = PathAndNetworkClassifier.ClassifyPathTrust(
                ctx.ImagePath, ctx.Trust, riskTracker.WasRecentlyDroppedStagingFile(ctx.ImagePath));
            bool isUnsignedStaging = !ctx.Trust.IsSigned &&
                                     (ctx.Trust.FileMissingOnDisk || procPathTrust == PathTrustKind.UserWritableStaging);
            string regValueDetails = !string.IsNullOrWhiteSpace(ctx.ArtifactDetails) ? ctx.ArtifactDetails : ctx.SanitizedCommandLine;
            bool pointsToSelf = !string.IsNullOrWhiteSpace(regValueDetails) &&
                                (regValueDetails.Contains(ctx.ImagePath, StringComparison.OrdinalIgnoreCase) ||
                                 (!string.IsNullOrWhiteSpace(ctx.ProcessName) &&
                                  regValueDetails.Contains(ctx.ProcessName, StringComparison.OrdinalIgnoreCase)));
            bool isSelfReferencingRun = !ctx.IsRegistryHijackKey &&
                                        isUnsignedStaging &&
                                        pointsToSelf;
            bool isCleanSelfRunFlags = !CommandLineIndicators.HasNetworkDownloadIndicators(regValueDetails) &&
                                       !CommandLineIndicators.HasObfuscationIndicators(regValueDetails);
            bool isSignedSelfRun = !ctx.IsRegistryHijackKey &&
                                   ctx.Trust.IsSigned &&
                                   !isAbusableUtility &&
                                   pointsToSelf &&
                                   isCleanSelfRunFlags;
            bool isAdminInstalledSelfRun = !ctx.IsRegistryHijackKey &&
                                           !ctx.Trust.IsSigned &&
                                           procPathTrust == PathTrustKind.AdminProtectedAppData &&
                                           !isAbusableUtility &&
                                           pointsToSelf &&
                                           isCleanSelfRunFlags;

            string category = ctx.IsRegistryHijackKey
                ? "PERSIST_REGISTRY_HIJACK"
                : (isSelfReferencingRun
                    ? "PERSIST_SELF_STAGING_RUN"
                    : (isSignedSelfRun
                        ? "PERSIST_SIGNED_SELF_RUN"
                        : (isAdminInstalledSelfRun ? "PERSIST_ADMIN_APP_SELF_RUN" : "PERSIST_REGISTRY_RUN")));
            int points = ctx.IsRegistryHijackKey
                ? 50
                : (isSelfReferencingRun ? 75 : ((isSignedSelfRun || isAdminInstalledSelfRun) ? 15 : 45));
            string behaviorDesc = isSelfReferencingRun
                ? $"Самозакрепление неподписанного staging-процесса в автозапуске ({ctx.TargetArtifact} -> {ctx.ProcessName})"
                : $"Модификация ключа закрепления в реестре ({ctx.TargetArtifact})";

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                category, points,
                behaviorDesc);

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = isSelfReferencingRun ? "REG_SELF_STAGING_PERSISTENCE" : "REG_PERSISTENCE_MODIFICATION",
                Reason = isSelfReferencingRun
                    ? $"Неподписанный staging-процесс {ctx.ProcessName} прописал сам себя в автозапуск: {ctx.TargetArtifact} ({ctx.SanitizedCommandLine})."
                    : $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) изменил ключ персистентности/перехвата: {ctx.TargetArtifact} ({ctx.SanitizedCommandLine}).",
                SignalTags = new[] { category },
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        public Level1Assessment EvaluateCanaryAccess(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isVerifiedOsLocation = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.ImagePath) ||
                                        PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);

            // Криптографически проверенные системные индексаторы/Defender при read-only сканировании не считаются угрозой.
            if (!ctx.IsCanaryTamper &&
                ctx.Trust.TrustTier == "Microsoft" &&
                isVerifiedOsLocation &&
                existingRisk.TotalScore == 0 &&
                !existingRisk.HasVulnerableParent &&
                DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.VerifiedCanaryReadExemptOsNames) &&
                !DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _))
            {
                risk = existingRisk;
                return AllowFast("CANARY_VERIFIED_OS_INDEXER");
            }

            string decoyName = Path.GetFileName(ctx.TargetArtifact);
            bool isSigned = ctx.Trust.IsSigned;
            bool shouldQuarantine = !isSigned &&
                                    !ctx.Trust.FileMissingOnDisk &&
                                    !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath);

            if (ctx.IsCanaryTamper)
            {
                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                    "HONEYPOT_CANARY_TAMPER", 100,
                    $"Модификация/удаление канареечной ловушки {decoyName} ({ctx.CanaryAccessMask})");

                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "HONEYPOT_CANARY_TAMPER",
                    Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) попытался изменить или удалить канареечный файл-ловушку {decoyName} ({ctx.CanaryAccessMask}) — характерный паттерн шифровальщика/вайпера.",
                    SignalTags = new[] { "HONEYPOT_CANARY_TAMPER" },
                    ShouldSuspendEligible = !isSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "HONEYPOT_CANARY_READ", 75,
                $"Чтение содержимого канареечной ловушки {decoyName} ({ctx.CanaryAccessMask})");

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "HONEYPOT_CANARY_READ",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) прочитал скрытый канареечный файл-приманку {decoyName} ({ctx.CanaryAccessMask}) — характерный паттерн инфостилера.",
                SignalTags = new[] { "HONEYPOT_CANARY_READ" },
                ShouldSuspendEligible = !isSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                ShouldQuarantineEligible = shouldQuarantine,
                ShouldSaveDossier = true,
                BypassCooldown = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        public Level1Assessment EvaluateDotNetAssemblyLoad(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isScriptEngine = DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines);
            bool isStaging = PathAndNetworkClassifier.IsSuspiciousStagingDirectory(ctx.ImagePath);
            bool isTrustedLoc = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ||
                                PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);
            bool isHighRiskHost = !ctx.Trust.IsSigned ||
                                  ctx.Trust.FileMissingOnDisk ||
                                  isScriptEngine ||
                                  isStaging ||
                                  !isTrustedLoc ||
                                  existingRisk.TotalScore > 0;

            string asmDisplay = string.IsNullOrWhiteSpace(ctx.TargetArtifact) ? "<in-memory>" : ctx.TargetArtifact;
            bool isBenignEmbeddedSignedHost = !isHighRiskHost &&
                                              ctx.Trust.IsSigned &&
                                              isTrustedLoc &&
                                              (asmDisplay.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                                               asmDisplay.StartsWith("System.", StringComparison.OrdinalIgnoreCase));
            int points = isHighRiskHost ? 65 : (isBenignEmbeddedSignedHost ? 15 : 40);
            string category = isBenignEmbeddedSignedHost ? "MEM_DOTNET_SIGNED_HOST_LOAD" : "MEM_FILELESS_DOTNET_ASSEMBLY";

            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                category, points,
                $"Fileless-загрузка .NET-сборки в память без пути на диске ({asmDisplay}, {ctx.ArtifactDetails})");

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "MEM_FILELESS_DOTNET_ASSEMBLY",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) загрузил .NET-сборку {asmDisplay} напрямую из памяти без файла на диске ({ctx.ArtifactDetails}).",
                SignalTags = new[] { "FILELESS_DOTNET_ASSEMBLY" },
                ShouldSuspendEligible = !ctx.Trust.IsSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                ShouldQuarantineEligible = !ctx.Trust.IsSigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                BypassCooldown = false,
                SuppressBaseline = isHighRiskHost
            };

            return ApplyRiskEscalationIfNeeded(
                decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk,
                parentImage: "", parentTrustTier: "Unsigned");
        }

        private static bool IsRansomwareVelocityBurst(
            bool isSigned,
            bool isTrustedLocation,
            bool isAbusableUtility,
            RiskSnapshot existingRisk,
            int creates10s,
            int deletes10s,
            string? targetArtifact = null)
        {
            // Криптографически подписанный не-LOLBin процесс в Program Files/Windows без признаков компрометации
            // (sideloading / уязвимый родитель) — это штатный компилятор, установщик или апдейтер.
            if (isSigned &&
                isTrustedLocation &&
                !isAbusableUtility &&
                !existingRisk.HasSideloadedDll &&
                !existingRisk.HasVulnerableParent)
            {
                return false;
            }

            // Классический цикл шифровальщика (create >= 10 && delete >= 6 за 10с) детектируется в любом каталоге.
            if (creates10s >= 10 && deletes10s >= 6)
                return true;

            // Чистое рекурсивное удаление без массового создания файлов внутри временных каталогов (%TEMP% / \Windows\Temp\)
            // характерно для штатной очистки (Remove-Item -Recurse, установщики, dotnet clean), а не для вайпера данных.
            bool isTempCleanupOnly = creates10s < 6 &&
                                     !string.IsNullOrWhiteSpace(targetArtifact) &&
                                     (targetArtifact.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
                                      targetArtifact.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase));

            return !isTempCleanupOnly && deletes10s >= 12;
        }

        private static bool HasHighRiskStagingImports(PeSuspiciousImportFlags imp)
        {
            if (imp == PeSuspiciousImportFlags.None)
                return false;

            if ((imp & (PeSuspiciousImportFlags.MemoryInject |
                        PeSuspiciousImportFlags.CredAccess |
                        PeSuspiciousImportFlags.ProcessControl |
                        PeSuspiciousImportFlags.UiLockOrHook)) != 0)
            {
                return true;
            }

            // Исключаем одиночный AntiDebug (IsDebuggerPresent входит в стандартный CRT/.NET apphost).
            PeSuspiciousImportFlags nonTrivial = imp & ~PeSuspiciousImportFlags.AntiDebug;
            int categoryCount = 0;
            if ((nonTrivial & PeSuspiciousImportFlags.NetworkHttp) != 0) categoryCount++;
            if ((nonTrivial & PeSuspiciousImportFlags.ProcessEnum) != 0) categoryCount++;
            if ((nonTrivial & PeSuspiciousImportFlags.Crypto) != 0) categoryCount++;
            return categoryCount >= 2;
        }

        public Level1Assessment EvaluateDnsQuery(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isTrustedLoc = PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath) ||
                                PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(ctx.ImagePath);

            // Подписанный не-LOLBin браузер/сервис с нулевым риском может случайно резолвить
            // легитимные CDN/рекламные домены с подозрительным TLD — пропускаем, если это не DNS-туннель.
            bool isTunnel = ctx.ArtifactDetails.Contains("DNS-туннель", StringComparison.OrdinalIgnoreCase);
            if (ctx.Trust.IsSigned &&
                isTrustedLoc &&
                !isAbusableUtility &&
                !isTunnel &&
                existingRisk.TotalScore == 0)
            {
                risk = existingRisk;
                return AllowFast("DNS_SIGNED_NON_TUNNEL_IGNORED");
            }

            int pts = isTunnel ? 55 : (!ctx.Trust.IsSigned || isAbusableUtility ? 40 : 25);
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                isTunnel ? "DNS_TUNNEL_OR_C2" : "DNS_ANOMALOUS_QUERY",
                pts,
                ctx.ArtifactDetails);

            bool isUnsigned = !ctx.Trust.IsSigned || ctx.Trust.FileMissingOnDisk;
            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = isTunnel ? "DNS_TUNNEL_C2_INDICATOR" : "DNS_ANOMALOUS_DOMAIN",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) выполнил аномальный DNS-запрос: {ctx.ArtifactDetails}.",
                SignalTags = new[] { isTunnel ? "DNS_TUNNEL" : "DNS_ANOMALY" },
                ShouldSuspendEligible = isUnsigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                ShouldQuarantineEligible = isUnsigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk, "", "Unsigned");
        }

        public Level1Assessment EvaluateProcessTerminateCorrelation(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            bool isProtectedShell = DetectionCatalog.IsProtectedSessionShellTarget(ctx.TargetImagePath, ctx.TargetProcessName);
            bool isCriticalTarget = DetectionCatalog.CriticalMemoryTargets.Contains(ctx.TargetProcessName) &&
                                    PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(ctx.TargetImagePath);
            bool isUnsigned = !ctx.Trust.IsSigned || ctx.Trust.FileMissingOnDisk;

            int pts = (isProtectedShell || isCriticalTarget) ? 80 : 40;
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "CORR_CONFIRMED_PROCESS_TERMINATE",
                pts,
                ctx.ArtifactDetails);

            if ((isProtectedShell || isCriticalTarget) && (isUnsigned || DetectionCatalog.MatchesAny(ctx.Identity, DetectionCatalog.ScriptEngines)))
            {
                bool shouldQuarantine = isUnsigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath);
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_CONFIRMED_SHELL_KILL",
                    Reason = $"Подтверждённое принудительное завершение защищённого процесса {ctx.TargetProcessName} (PID: {ctx.TargetPid}) процессом {ctx.ProcessName} ({ctx.Trust.TrustTier}) — корреляция EventID 10 ↔ EventID 5.",
                    SignalTags = new[] { "CONFIRMED_SHELL_KILL", "CROSS_PROCESS_TERMINATE" },
                    ShouldSuspendEligible = isUnsigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "PROC_CONFIRMED_CROSS_TERMINATE",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) завершил сторонний процесс {ctx.TargetProcessName} (PID: {ctx.TargetPid}) после PROCESS_TERMINATE ({ctx.GrantedAccess}).",
                SignalTags = new[] { "CROSS_PROCESS_TERMINATE" },
                ShouldSuspendEligible = isUnsigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                ShouldQuarantineEligible = isUnsigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk, "", "Unsigned");
        }

        public Level1Assessment EvaluateDriverLoad(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            risk = default;
            return new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "DRV_UNTRUSTED_OR_UNSIGNED_LOAD",
                Reason = $"Загружен неподписанный или невалидный драйвер ядра: {ctx.TargetArtifact} ({ctx.ArtifactDetails}).",
                SignalTags = new[] { "UNTRUSTED_DRIVER_LOAD" },
                ShouldSaveDossier = true,
                BypassCooldown = true,
                SuppressBaseline = true
            };
        }

        public Level1Assessment EvaluateRawAccessRead(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            RiskSnapshot existingRisk = riskTracker.GetSnapshot(ctx.Pid, ctx.StartTimeUtc);
            bool isAbusableUtility = DetectionCatalog.IsAnyAbusableOrSecurityUtility(ctx.Identity) ||
                                     DetectionCatalog.IsRenamedKnownUtility(ctx.Identity, ctx.ImagePath, out _);
            bool isVerifiedMicrosoftOsLocation =
                PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath) ||
                (!string.IsNullOrWhiteSpace(ctx.ImagePath) &&
                 ctx.ImagePath.Contains(@"\WindowsApps\Microsoft.", StringComparison.OrdinalIgnoreCase) &&
                 !Native.NativeProcessApi.HasReparsePointInPath(ctx.ImagePath, out _));

            // Штатное чтение метаданных тома системными процессами оболочки/поиска/обновлений Microsoft
            // (Explorer, SearchHost, StartMenuExperienceHost, GameBar, MoUsoCoreWorker) без других признаков атаки.
            if (ctx.Trust.IsSigned &&
                string.Equals(ctx.Trust.TrustTier, "Microsoft", StringComparison.Ordinal) &&
                isVerifiedMicrosoftOsLocation &&
                !isAbusableUtility &&
                !existingRisk.HasVulnerableParent &&
                existingRisk.TotalScore == 0)
            {
                risk = existingRisk;
                return AllowFast("DISK_RAW_ACCESS_TRUSTED_MICROSOFT");
            }

            // Штатные запросы геометрии тома / DirectStorage / SMART от подписанных ThirdParty не-LOLBin приложений
            // (игры, браузеры, OEM-утилиты) без MotW и без признаков компрометации (sideload/canary/tamper/DNS).
            bool hasInternetMotw = ctx.Trust.StaticFeatures.HasMotW && ctx.Trust.StaticFeatures.MotWZoneId >= 3;
            if (ctx.Trust.IsSigned &&
                string.Equals(ctx.Trust.TrustTier, "ThirdParty", StringComparison.Ordinal) &&
                !isAbusableUtility &&
                !hasInternetMotw &&
                !existingRisk.HasSideloadedDll &&
                !existingRisk.HasMemoryTamperOrAccess &&
                !existingRisk.HasCanaryHit &&
                !existingRisk.HasSuspiciousDns &&
                existingRisk.TotalScore < 30)
            {
                if (PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath))
                {
                    risk = existingRisk;
                    return AllowFast("DISK_RAW_ACCESS_TRUSTED_SIGNED_APP");
                }

                risk = riskTracker.RecordBehavior(
                    ctx.Pid, ctx.StartTimeUtc, 0, null,
                    ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                    "RAW_DISK_METADATA_READ", 15,
                    $"Контекстное чтение метаданных тома ({ctx.TargetArtifact}) подписанным приложением");
                return AllowFast("DISK_RAW_ACCESS_SIGNED_APP_CONTEXT");
            }

            bool isUnsigned = !ctx.Trust.IsSigned || ctx.Trust.FileMissingOnDisk;
            int pts = isUnsigned ? 70 : 40;
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "RAW_DISK_ACCESS", pts,
                $"Прямое чтение сырого тома диска ({ctx.TargetArtifact}) в обход NTFS/SACL");

            var decision = new Level1Assessment
            {
                Route = isUnsigned ? Level1Route.CriticalImmediate : Level1Route.GreyZone,
                Verdict = isUnsigned ? "CRITICAL" : "SUSPICIOUS",
                RuleId = "DISK_RAW_ACCESS_READ",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) выполнил прямое чтение сырого диска {ctx.TargetArtifact}.",
                SignalTags = new[] { "RAW_ACCESS_READ" },
                ShouldSuspendEligible = isUnsigned,
                ShouldQuarantineEligible = isUnsigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                BypassCooldown = isUnsigned,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk, "", "Unsigned");
        }

        public Level1Assessment EvaluatePipeEvent(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "C2_NAMED_PIPE", 65,
                $"Подозрительный именованный канал ({ctx.ArtifactDetails}): {ctx.TargetArtifact}");

            bool isUnsigned = !ctx.Trust.IsSigned || ctx.Trust.FileMissingOnDisk;
            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "PIPE_C2_INDICATOR",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) использовал подозрительный C2/lateral Named Pipe: {ctx.TargetArtifact}.",
                SignalTags = new[] { "C2_NAMED_PIPE" },
                ShouldSuspendEligible = isUnsigned,
                ShouldQuarantineEligible = isUnsigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk, "", "Unsigned");
        }

        public Level1Assessment EvaluateWmiPersistence(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            risk = default;
            return new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "WMI_PERSISTENCE_SUBSCRIPTION",
                Reason = $"Обнаружена WMI-подписка персистентности ({ctx.ArtifactDetails}) от имени {ctx.User}: {ctx.TargetArtifact}.",
                SignalTags = new[] { "WMI_PERSISTENCE" },
                ShouldSaveDossier = true,
                BypassCooldown = true,
                SuppressBaseline = true
            };
        }

        public Level1Assessment EvaluateAmsiOrScriptBlock(
            TelemetryEvaluationContext ctx,
            ProcessRiskTracker riskTracker,
            out RiskSnapshot risk)
        {
            risk = riskTracker.RecordBehavior(
                ctx.Pid, ctx.StartTimeUtc, 0, null,
                ctx.ImagePath, ctx.Trust.Sha256, ctx.Trust.TrustTier,
                "ETW_SCRIPT_MALICIOUS_CONTENT", 60,
                $"Опасный скрипт-буфер в памяти ({ctx.TargetArtifact}): {ctx.ArtifactDetails}");

            var decision = new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "ETW_AMSI_OR_SCRIPTBLOCK_SUSPICIOUS",
                Reason = $"Процесс {ctx.ProcessName} ({ctx.Trust.TrustTier}) исполнил подозрительный скрипт в памяти ({ctx.TargetArtifact}).",
                SignalTags = new[] { "AMSI_SCRIPTBLOCK_SUSPICIOUS" },
                ShouldSuspendEligible = !ctx.Trust.IsSigned && !PathAndNetworkClassifier.IsTrustedDirectory(ctx.ImagePath),
                ShouldQuarantineEligible = !ctx.Trust.IsSigned && !ctx.Trust.FileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(ctx.ImagePath),
                ShouldSaveDossier = true,
                SuppressBaseline = true
            };

            return ApplyRiskEscalationIfNeeded(decision, risk, ctx.ImagePath, ctx.Trust.TrustTier, ctx.Trust.FileMissingOnDisk, "", "Unsigned");
        }

        public Level1Assessment EvaluateSysmonTamper(TelemetryEvaluationContext ctx)
        {
            string eventType = ctx.EventType ?? "";
            string target = ctx.TargetArtifact ?? "";

            if (string.Equals(eventType, "WatchdogServiceRecovery", StringComparison.OrdinalIgnoreCase) ||
                (!string.Equals(eventType, "SysmonConfig", StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(target, "WatchdogServiceRecovery", StringComparison.OrdinalIgnoreCase)))
            {
                return BuildSelfDefenseCritical(
                    "EDR_WATCHDOG_SERVICE_RECOVERY",
                    $"Обнаружено аварийное восстановление службы CaesarEDR через CaesarWatchdog ({ctx.ArtifactDetails}).");
            }

            if (string.Equals(eventType, "WatchdogSysmonStopped", StringComparison.OrdinalIgnoreCase))
            {
                return BuildSelfDefenseCritical(
                    "EDR_WATCHDOG_SYSMON_STOPPED",
                    $"CaesarWatchdog зафиксировал остановку службы Sysmon64 ({ctx.ArtifactDetails}).");
            }

            if (string.Equals(eventType, "DotNetEtwSessionStopped", StringComparison.OrdinalIgnoreCase))
            {
                return BuildSelfDefenseCritical(
                    "EDR_ETW_SESSION_TAMPERED",
                    $"Обнаружено вмешательство в .NET ETW-сессию сенсора ({ctx.ArtifactDetails}).");
            }

            if (string.Equals(eventType, "AuditOrLogTamper", StringComparison.OrdinalIgnoreCase))
            {
                return BuildSelfDefenseCritical(
                    "LOG_AUDIT_OR_SACL_TAMPERED",
                    $"Обнаружена очистка системного журнала, изменение политики аудита или SACL ({target}: {ctx.ArtifactDetails}).");
            }

            bool isStateChange = string.Equals(eventType, "SysmonState", StringComparison.Ordinal);
            string ruleId = isStateChange ? "SYSMON_SERVICE_STATE_CHANGED" : "SYSMON_CONFIG_TAMPERED";
            string reason = isStateChange
                ? $"Обнаружено изменение состояния службы телеметрии Sysmon: {target} ({ctx.ArtifactDetails})."
                : $"Обнаружено изменение конфигурации Sysmon в реальном времени ({ctx.ArtifactDetails}).";

            return BuildSelfDefenseCritical(ruleId, reason);
        }

        private static Level1Assessment BuildSelfDefenseCritical(string ruleId, string reason) => new()
        {
            Route = Level1Route.CriticalImmediate,
            Verdict = "CRITICAL",
            RuleId = ruleId,
            Reason = reason,
            SignalTags = new[] { ruleId },
            ShouldSaveDossier = true,
            IsSelfDefense = true,
            BypassCooldown = true,
            SuppressBaseline = true
        };

        private Level1Assessment ApplyRiskEscalationIfNeeded(
            Level1Assessment current,
            RiskSnapshot risk,
            string resolvedImage,
            string trustTier,
            bool fileMissingOnDisk,
            string parentImage,
            string parentTrustTier,
            bool allowBypassCooldown = true)
        {
            if (risk.TotalScore < ProcessRiskTracker.KillThreshold ||
                current.Route == Level1Route.CriticalImmediate)
            {
                return current;
            }

            bool isSigned = trustTier != "Unsigned";
            bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
            string chainSummary = risk.Chain.Count > 0
                ? string.Join(" -> ", risk.Chain)
                : current.Reason;

            return new Level1Assessment
            {
                Route = Level1Route.CriticalImmediate,
                Verdict = "CRITICAL",
                RuleId = "CORR_RISK_THRESHOLD_EXCEEDED",
                Reason = $"Накопленный поведенческий риск достиг {risk.TotalScore}/{ProcessRiskTracker.KillThreshold} баллов. Цепочка TTP: {chainSummary}",
                SignalTags = current.SignalTags.Concat(new[] { "RISK_THRESHOLD_EXCEEDED" }).Distinct().ToArray(),
                ShouldSuspendEligible = !isSigned && !PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage),
                ShouldQuarantineEligible = shouldQuarantine,
                ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(parentImage, parentTrustTier),
                ShouldSaveDossier = true,
                BypassCooldown = allowBypassCooldown,
                SuppressBaseline = true
            };
        }

        private static Level1Assessment EvaluateProcessCreateCore(
            TelemetryEvaluationContext ctx,
            bool isCoreSysDir,
            bool isUserSpace,
            bool isScriptEngine,
            bool isSystemAdminLolbin,
            bool isVulnerableParent,
            bool hasObfuscation,
            bool hasDownload,
            bool hasCombinedAttackFlags,
            int selfPid)
        {
            BinaryIdentity childId = ctx.Identity;
            string resolvedImage = ctx.ImagePath;
            string trustTier = ctx.Trust.TrustTier;
            bool isSigned = ctx.Trust.IsSigned;
            bool fileMissingOnDisk = ctx.Trust.FileMissingOnDisk;
            string parentName = ctx.ParentName;
            string resolvedParentImage = ctx.ParentImagePath;
            string parentTrustTier = ctx.ParentTrust.TrustTier;
            string rawCmdLine = ctx.RawCommandLine;

            if (!fileMissingOnDisk && PathAndNetworkClassifier.IsOwnEdrSuiteBinary(resolvedImage))
                return AllowFast("PROC_OWN_EDR_SUITE_BINARY");

            if (DetectionCatalog.MatchesAny(childId, DetectionCatalog.ProtectedSystemNames) && !isCoreSysDir)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_MASQUERADING",
                    Reason = $"Системное имя {childId.DiskFileName} (PE: {childId.OriginalFileName}) запущено вне защищённой системной папки ({resolvedImage}).",
                    SignalTags = new[] { "MASQUERADING" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (DetectionCatalog.IsRenamedKnownUtility(childId, resolvedImage, out string canonicalName))
            {
                bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_RENAMED_LOLBIN",
                    Reason = $"Обнаружена подмена имени системной утилиты / LOLBin: файл {childId.DiskFileName} имеет PE-идентичность {canonicalName} ({resolvedImage}).",
                    SignalTags = new[] { "RENAMED_LOLBIN" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasDestructiveOrEvasionIndicators(childId, rawCmdLine))
            {
                bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_MALICIOUS_BEHAVIOR",
                    Reason = $"Обнаружен деструктивный/антифорензик-паттерн (удаление теневых копий, бэкапов, очистка логов или изменение загрузчика): {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "DESTRUCTIVE_BEHAVIOR" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasCredentialDumpCliIndicators(childId, rawCmdLine, out string dumpDetail))
            {
                bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_CREDENTIAL_DUMP_CLI",
                    Reason = $"{dumpDetail}: {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "CREDENTIAL_DUMP_CLI" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasSecurityTamperIndicators(childId, rawCmdLine, out string tamperDetail, selfPid))
            {
                bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_SELF_DEFENSE_TAMPER",
                    Reason = $"{tamperDetail}: {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "SECURITY_TAMPER" },
                    ShouldSuspendEligible = !isSigned && isUserSpace,
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    IsSelfDefense = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.IsInjectionPrepBehavior(childId, resolvedParentImage, parentTrustTier))
            {
                bool shouldQuarantine = !isSigned && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedImage) && !fileMissingOnDisk;
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_MALICIOUS_BEHAVIOR",
                    Reason = $"Подозрительная подготовка к инъекции/Process Hollowing: родитель {parentName} ({parentTrustTier}, {resolvedParentImage}) запустил целевой системный процесс {childId.DiskFileName}.",
                    SignalTags = new[] { "INJECTION_PREP" },
                    ShouldQuarantineEligible = shouldQuarantine,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasLolbinInjectionIndicators(childId, rawCmdLine))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_LOLBIN_INJECTION",
                    Reason = $"Системный LOLBin {childId.DiskFileName} запущен с параметрами инъекции в память другого процесса: {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "LOLBIN_INJECTION" },
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasProxyScriptExecutionIndicators(childId, rawCmdLine))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_LOLBIN_PROXY_EXECUTION",
                    Reason = $"Обнаружено прокси-выполнение кода через системный LOLBin {childId.DiskFileName} (mshtml/script URI/scrobj): {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "PROXY_EXECUTION" },
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasCliPersistenceIndicators(childId, rawCmdLine, out string persistKind, out bool isHighRiskPersist))
            {
                if (isHighRiskPersist || isVulnerableParent || parentTrustTier == "Unsigned")
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "PROC_CLI_PERSISTENCE_ABUSE",
                        Reason = $"Высокорисковое закрепление через CLI ({persistKind}): {parentName} ({parentTrustTier}) -> {childId.DiskFileName}.",
                        SignalTags = new[] { "CLI_PERSISTENCE_ABUSE" },
                        ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                        ShouldSaveDossier = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_CLI_PERSISTENCE",
                    Reason = $"Обнаружено создание автозапуска/задачи через CLI ({persistKind}): {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "CLI_PERSISTENCE" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (!isSigned && isUserSpace &&
                (hasCombinedAttackFlags || (hasObfuscation && isVulnerableParent)))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_UNSIGNED_USERSPACE_ATTACK",
                    Reason = $"Неподписанный процесс из User Space ({resolvedImage}) с совокупностью явных индикаторов атаки (родитель: {parentName}).",
                    SignalTags = new[] { "UNSIGNED_USERSPACE_ATTACK" },
                    ShouldSuspendEligible = true,
                    ShouldQuarantineEligible = !fileMissingOnDisk,
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (isScriptEngine && isVulnerableParent && (hasObfuscation || hasDownload))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_SCRIPT_ABUSE",
                    Reason = $"Скриптовый движок {childId.DiskFileName} запущен из уязвимого родителя {parentName} ({parentTrustTier}) с признаками скрытия/загрузки.",
                    SignalTags = new[] { "SCRIPT_ABUSE" },
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (isScriptEngine && hasCombinedAttackFlags)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "PROC_SCRIPT_OBFUSCATED_DOWNLOAD",
                    Reason = $"Скриптовый движок {childId.DiskFileName} сочетает обфускацию и сетевую загрузку.",
                    SignalTags = new[] { "SCRIPT_OBFUSCATED_DOWNLOAD" },
                    ShouldKillUserSpaceParentEligible = CommandLineIndicators.CanSafelyKillParent(resolvedParentImage, parentTrustTier),
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (!isSigned && isUserSpace && fileMissingOnDisk)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_UNSIGNED_MISSING_IMAGE",
                    Reason = $"Неподписанный процесс из User Space ({resolvedImage}) отсутствует на диске без совокупности критических индикаторов атаки (вероятный самообновляемый апдейтер или временный установщик).",
                    SignalTags = new[] { "UNSIGNED", "MISSING_IMAGE" },
                    ShouldSaveDossier = true
                };
            }

            if (!isSigned && isUserSpace)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_UNSIGNED_USERSPACE",
                    Reason = $"Неподписанный процесс в User Space без совокупности критических индикаторов атаки ({resolvedImage}).",
                    SignalTags = new[] { "UNSIGNED_USERSPACE" },
                    ShouldSaveDossier = true
                };
            }

            if (isScriptEngine && (isVulnerableParent || (parentTrustTier == "Unsigned" && (hasObfuscation || hasDownload))))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_VULNERABLE_PARENT_SCRIPT",
                    Reason = $"Потенциально опасный родитель {parentName} запустил скриптовый движок {childId.DiskFileName}.",
                    SignalTags = new[] { "VULNERABLE_PARENT_SCRIPT" },
                    ShouldSaveDossier = true
                };
            }

            if (isSystemAdminLolbin && isVulnerableParent)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_VULNERABLE_PARENT_LOLBIN",
                    Reason = $"Уязвимый родитель {parentName} ({parentTrustTier}) запустил системную утилиту {childId.DiskFileName}.",
                    SignalTags = new[] { "VULNERABLE_PARENT_LOLBIN" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (isScriptEngine && hasObfuscation)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_SCRIPT_OBFUSCATED",
                    Reason = $"Скриптовый движок {childId.DiskFileName} запущен с признаками обфускации командной строки.",
                    SignalTags = new[] { "SCRIPT_OBFUSCATED" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasArchiveStagingIndicators(childId, rawCmdLine))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_ARCHIVE_STAGING",
                    Reason = $"Обнаружена упаковка данных в архив ({childId.DiskFileName}) для возможного staging/эксфильтрации (родитель: {parentName}).",
                    SignalTags = new[] { "ARCHIVE_STAGING" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasPermissionOrAttributeEvasionIndicators(childId, rawCmdLine, out string evasionDetail))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_EVASION_ATTR_ACL",
                    Reason = $"{evasionDetail}: {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "EVASION_ATTR_ACL" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (CommandLineIndicators.HasArtifactDeletionIndicators(childId, rawCmdLine, out string deleteDetail))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "PROC_ARTIFACT_DELETION",
                    Reason = $"{deleteDetail}: {parentName} -> {childId.DiskFileName}.",
                    SignalTags = new[] { "ARTIFACT_DELETION" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            return AllowFast("PROC_TRUSTED");
        }

        private static Level1Assessment EvaluateNetworkCore(
            TelemetryEvaluationContext ctx,
            string trustTier,
            bool fileMissingOnDisk,
            RiskSnapshot existingRisk)
        {
            BinaryIdentity procId = ctx.Identity;
            string resolvedImage = ctx.ImagePath;
            string destIp = ctx.DestinationIp;
            string destPort = ctx.DestinationPort;
            string hostNote = string.IsNullOrWhiteSpace(ctx.DestinationHostname) ? "" : $" [{ctx.DestinationHostname}]";

            if (DetectionCatalog.IsRenamedKnownUtility(procId, resolvedImage, out string canonicalName))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "NET_RENAMED_LOLBIN",
                    Reason = $"Переименованная системная утилита {procId.DiskFileName} (PE: {canonicalName}) установила соединение с {destIp}:{destPort}{hostNote}.",
                    SignalTags = new[] { "RENAMED_LOLBIN", "NETWORK" },
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            bool isScriptEngine = DetectionCatalog.MatchesAny(procId, DetectionCatalog.ScriptEngines);
            bool isAdminLolbin = DetectionCatalog.MatchesAny(procId, DetectionCatalog.SystemAdminLolbins);
            bool isSigned = trustTier == "Microsoft" || trustTier == "ThirdParty";

            if (isSigned && !fileMissingOnDisk && ((!isScriptEngine && !isAdminLolbin) || ctx.IsLoopback))
            {
                return AllowFast(isScriptEngine || isAdminLolbin ? "NET_LOLBIN_LOOPBACK_ALLOWED" : "NET_SIGNED_SOFTWARE");
            }

            if (ctx.IsLoopback && !fileMissingOnDisk && !isScriptEngine)
            {
                return AllowFast("NET_LOOPBACK_IPC_ALLOWED");
            }

            if (isAdminLolbin && !isScriptEngine)
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "NET_ADMIN_LOLBIN_EGRESS",
                    Reason = $"Системная LOLBin-утилита {procId.DiskFileName} ({trustTier}) установила внешнее соединение с {destIp}:{destPort}{hostNote}.",
                    SignalTags = new[] { "ADMIN_LOLBIN_EGRESS" },
                    ShouldSaveDossier = true,
                    SuppressBaseline = true
                };
            }

            if (isScriptEngine)
            {
                if (isSigned && !fileMissingOnDisk && DetectionCatalog.MatchesAny(procId, DetectionCatalog.ExternalNetworkAuditTools))
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "NET_BUILD_OR_CERT_TOOL",
                        Reason = $"Подписанная утилита сборки/сертификатов {procId.DiskFileName} ({trustTier}) установила внешнее соединение с {destIp}:{destPort}{hostNote}.",
                        SignalTags = new[] { "BUILD_OR_CERT_TOOL_EGRESS" },
                        ShouldSaveDossier = true
                    };
                }

                // Подписанный скриптовый движок (powershell/pwsh) без накопленных тяжёлых аномалий не должен мгновенно убиваться
                // при штатном веб-запросе/обновлении модулей — переводим в GreyZone + +45 баллов риска для консенсуса.
                if (isSigned && !fileMissingOnDisk && !existingRisk.HasSevereBehavioralAnomaly && existingRisk.TotalScore < 50)
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "NET_SCRIPT_ENGINE_SIGNED_EGRESS",
                        Reason = $"Подписанный скриптовый движок {procId.DiskFileName} ({trustTier}) установил внешнее соединение с {destIp}:{destPort}{hostNote}.",
                        SignalTags = new[] { "SCRIPT_ENGINE_EGRESS" },
                        ShouldSaveDossier = true,
                        SuppressBaseline = true
                    };
                }

                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "NET_SCRIPT_ENGINE",
                    Reason = $"Скриптовый движок / LOLBin {procId.DiskFileName} установил соединение с {destIp}:{destPort}{hostNote}.",
                    SignalTags = new[] { "SCRIPT_ENGINE_EGRESS" },
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (fileMissingOnDisk)
            {
                if (ctx.IsLoopback)
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "NET_MISSING_IMAGE_LOOPBACK",
                        Reason = $"Процесс с отсутствующим на диске образом ({resolvedImage}) обратился к loopback {destIp}:{destPort}{hostNote}.",
                        SignalTags = new[] { "MISSING_IMAGE", "LOOPBACK" },
                        ShouldSaveDossier = true
                    };
                }

                return new Level1Assessment
                {
                    Route = Level1Route.CriticalImmediate,
                    Verdict = "CRITICAL",
                    RuleId = "NET_MISSING_IMAGE",
                    Reason = $"Процесс без файла на диске ({resolvedImage}) вышел в сеть на {destIp}:{destPort}{hostNote}.",
                    SignalTags = new[] { "MISSING_IMAGE", "NETWORK" },
                    ShouldSaveDossier = true,
                    BypassCooldown = true,
                    SuppressBaseline = true
                };
            }

            if (!PathAndNetworkClassifier.IsTrustedDirectory(resolvedImage))
            {
                return new Level1Assessment
                {
                    Route = Level1Route.GreyZone,
                    Verdict = "SUSPICIOUS",
                    RuleId = "NET_UNSIGNED_USERSPACE",
                    Reason = $"Неподписанный процесс из User Space ({resolvedImage}) вышел в сеть на {destIp}:{destPort}{hostNote}.",
                    SignalTags = new[] { "UNSIGNED_USERSPACE_EGRESS" },
                    ShouldSaveDossier = true
                };
            }

            return new Level1Assessment
            {
                Route = Level1Route.GreyZone,
                Verdict = "SUSPICIOUS",
                RuleId = "NET_UNSIGNED_TRUSTED_DIR",
                Reason = $"Неподписанный процесс из Program Files ({resolvedImage}) вышел в сеть на {destIp}:{destPort}{hostNote}.",
                SignalTags = new[] { "UNSIGNED_TRUSTED_DIR_EGRESS" },
                ShouldSaveDossier = true
            };
        }

        private Level1Assessment EvaluateMemoryCore(
            int eventId,
            BinaryIdentity srcId,
            string resolvedSrcImage,
            int targetPid,
            string targetName,
            string normalizedTargetImage,
            string trustTier,
            string grantedAccessStr,
            uint effectiveAccessMask,
            string callTrace,
            bool fileMissingOnDisk,
            bool isBroadMemorySweep,
            bool hasSideloadedDll,
            bool isUserWritableStaging)
        {
            string srcName = srcId.DiskFileName;
            bool isCriticalTarget = DetectionCatalog.CriticalMemoryTargets.Contains(targetName) &&
                                    PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normalizedTargetImage);
            bool isSelfDefenseTarget = IsSelfDefenseMemoryTarget(targetPid, normalizedTargetImage, targetName);
            bool isRenamedSource = DetectionCatalog.IsRenamedKnownUtility(srcId, resolvedSrcImage, out string renamedCanonical);
            bool isAbusableSource = DetectionCatalog.IsAnyAbusableOrSecurityUtility(srcId);
            bool hasUnbackedCallTrace = CallTraceAnalyzer.HasDirectUnbackedCaller(callTrace);

            if (eventId == 10)
            {
                uint mask = effectiveAccessMask;
                if (mask == 0 && !PathAndNetworkClassifier.TryParseAccessMask(grantedAccessStr, out mask))
                    return AllowFast("MEM_UNPARSEABLE_ACCESS");

                const uint DestructiveControlMask =
                    NativeProcessApi.PROCESS_TERMINATE |
                    NativeProcessApi.PROCESS_SUSPEND_RESUME |
                    NativeProcessApi.WRITE_DAC |
                    NativeProcessApi.WRITE_OWNER;

                bool isProtectedShellTarget = DetectionCatalog.IsProtectedSessionShellTarget(normalizedTargetImage, targetName);
                bool isBrowserTarget = DetectionCatalog.BrowserCredentialTargets.Contains(targetName);

                if (!isCriticalTarget && !isSelfDefenseTarget)
                {
                    bool hasInjectionWriteMask = (mask & (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION)) ==
                                                 (NativeProcessApi.ACCESS_VM_WRITE | NativeProcessApi.ACCESS_VM_OPERATION);
                    bool hasShellDestructiveMask = isProtectedShellTarget &&
                                                   ((mask & DestructiveControlMask) != 0 ||
                                                    (mask & NativeProcessApi.ACCESS_ALL_MASK) == NativeProcessApi.ACCESS_ALL_MASK);
                    bool hasBrowserVmRead = isBrowserTarget && (mask & NativeProcessApi.ACCESS_VM_READ) != 0;

                    if (!hasInjectionWriteMask && !hasShellDestructiveMask && !hasBrowserVmRead && !hasUnbackedCallTrace)
                        return AllowFast("MEM_NON_CRITICAL_TARGET");

                    bool isUnsigned = string.Equals(trustTier, "Unsigned", StringComparison.Ordinal) || fileMissingOnDisk;

                    if (hasUnbackedCallTrace && (isUnsigned || isRenamedSource || isAbusableSource))
                    {
                        bool isCriticalUnbacked = isUnsigned && isUserWritableStaging;
                        bool shouldQuarantine = isUnsigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage);
                        return new Level1Assessment
                        {
                            Route = isCriticalUnbacked ? Level1Route.CriticalImmediate : Level1Route.GreyZone,
                            Verdict = isCriticalUnbacked ? "CRITICAL" : "SUSPICIOUS",
                            RuleId = "MEM_UNBACKED_CALLTRACE_ACCESS",
                            Reason = $"Процесс {srcName} ({trustTier}) обратился к памяти {targetName} ({grantedAccessStr}) из неподкреплённого файлом кода (CallTrace UNKNOWN).",
                            SignalTags = new[] { "UNBACKED_CALLTRACE_ACCESS" },
                            ShouldSuspendEligible = isUnsigned && isUserWritableStaging,
                            ShouldQuarantineEligible = shouldQuarantine,
                            ShouldSaveDossier = true,
                            BypassCooldown = isCriticalUnbacked,
                            SuppressBaseline = true
                        };
                    }

                    if (hasBrowserVmRead && !hasInjectionWriteMask && !hasShellDestructiveMask)
                    {
                        if (isUnsigned || isRenamedSource || DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines))
                        {
                            return new Level1Assessment
                            {
                                Route = Level1Route.GreyZone,
                                Verdict = "SUSPICIOUS",
                                RuleId = "MEM_BROWSER_CRED_READ",
                                Reason = $"Процесс {srcName} ({trustTier}) запросил чтение памяти браузера {targetName} ({grantedAccessStr}) — вероятная кража cookies/учётных данных.",
                                SignalTags = new[] { "BROWSER_CRED_READ" },
                                ShouldSuspendEligible = isUnsigned && !PathAndNetworkClassifier.IsTrustedDirectory(resolvedSrcImage),
                                ShouldQuarantineEligible = isUnsigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage),
                                ShouldSaveDossier = true,
                                SuppressBaseline = true
                            };
                        }

                        return AllowFast("MEM_SIGNED_BROWSER_READ_ALLOWED");
                    }

                    if (hasShellDestructiveMask && !hasInjectionWriteMask)
                    {
                        if (isUnsigned || isRenamedSource || DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines))
                        {
                            bool isStagingOrMissing = fileMissingOnDisk ||
                                                      PathAndNetworkClassifier.IsSuspiciousStagingDirectory(resolvedSrcImage);
                            bool shouldQuarantine = isUnsigned && !fileMissingOnDisk &&
                                                    !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage);
                            return new Level1Assessment
                            {
                                Route = isStagingOrMissing ? Level1Route.CriticalImmediate : Level1Route.GreyZone,
                                Verdict = isStagingOrMissing ? "CRITICAL" : "SUSPICIOUS",
                                RuleId = "MEM_SHELL_OR_SESSION_TAMPER",
                                Reason = $"Процесс {srcName} ({trustTier}) запросил разрушительный доступ ({grantedAccessStr}) к процессу пользовательской оболочки {targetName}.",
                                SignalTags = new[] { "SHELL_OR_SESSION_TAMPER" },
                                ShouldSuspendEligible = isUnsigned,
                                ShouldQuarantineEligible = shouldQuarantine,
                                ShouldSaveDossier = true,
                                BypassCooldown = isStagingOrMissing,
                                SuppressBaseline = true
                            };
                        }

                        return AllowFast("MEM_SIGNED_SHELL_ACCESS_ALLOWED");
                    }

                    if (DetectionCatalog.MatchesAny(srcId, DetectionCatalog.InjectionLolbinNames))
                    {
                        return new Level1Assessment
                        {
                            Route = Level1Route.CriticalImmediate,
                            Verdict = "CRITICAL",
                            RuleId = "MEM_LOLBIN_INJECTION_ACCESS",
                            Reason = $"LOLBin {srcName} ({trustTier}) открыл память процесса {targetName} с правами записи/аллокации ({grantedAccessStr}).",
                            SignalTags = new[] { "LOLBIN_INJECTION_ACCESS" },
                            ShouldSaveDossier = true,
                            BypassCooldown = true,
                            SuppressBaseline = true
                        };
                    }

                    if (isUnsigned || isRenamedSource || DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines))
                    {
                        bool isHighRiskTarget = DetectionCatalog.InjectionTargetNames.Contains(targetName) &&
                                                PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(normalizedTargetImage);
                        if (isHighRiskTarget)
                        {
                            bool shouldQuarantine = isUnsigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage);
                            return new Level1Assessment
                            {
                                Route = Level1Route.CriticalImmediate,
                                Verdict = "CRITICAL",
                                RuleId = "MEM_CROSS_PROCESS_INJECTION_ACCESS",
                                Reason = $"Процесс {srcName} ({trustTier}) запросил опасный доступ записи ({grantedAccessStr}) в целевой системный процесс инъекции {targetName}.",
                                SignalTags = new[] { "CROSS_PROCESS_INJECTION_ACCESS" },
                                ShouldSuspendEligible = isUnsigned,
                                ShouldQuarantineEligible = shouldQuarantine,
                                ShouldSaveDossier = true,
                                BypassCooldown = true,
                                SuppressBaseline = true
                            };
                        }

                        if (isBroadMemorySweep && !isUserWritableStaging && !hasUnbackedCallTrace &&
                            !isRenamedSource && !DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines))
                        {
                            return new Level1Assessment
                            {
                                Route = Level1Route.GreyZone,
                                Verdict = "SUSPICIOUS",
                                RuleId = "MEM_BROAD_PROCESS_SWEEP",
                                Reason = $"Установленный процесс {srcName} ({trustTier}) выполнил массовый опрос некритичных процессов ({grantedAccessStr}, цель: {targetName}) без CreateRemoteThread.",
                                SignalTags = new[] { "BROAD_PROCESS_SWEEP" },
                                ShouldSaveDossier = true,
                                SuppressBaseline = false
                            };
                        }

                        return new Level1Assessment
                        {
                            Route = Level1Route.GreyZone,
                            Verdict = "SUSPICIOUS",
                            RuleId = "MEM_SUSPICIOUS_WRITE_ACCESS",
                            Reason = $"Процесс {srcName} ({trustTier}) открыл память процесса {targetName} с правами записи/аллокации ({grantedAccessStr}).",
                            SignalTags = new[] { "SUSPICIOUS_WRITE_ACCESS" },
                            ShouldSaveDossier = true,
                            SuppressBaseline = true
                        };
                    }

                    return AllowFast("MEM_SIGNED_NON_CRITICAL_ALLOWED");
                }

                if (isSelfDefenseTarget)
                {
                    if (!HasSelfDefenseTamperMask(mask))
                        return AllowFast("MEM_BENIGN_QUERY_ACCESS");

                    if (string.Equals(trustTier, "Microsoft", StringComparison.Ordinal) &&
                        !isRenamedSource)
                    {
                        bool isVerifiedSysmon = DetectionCatalog.MatchesAny(srcId, DetectionCatalog.SysmonBinaryNames) &&
                                                string.Equals(Path.GetDirectoryName(resolvedSrcImage), DetectionCatalog.SysDir.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) &&
                                                !CaesarSensor.Native.NativeProcessApi.HasReparsePointInPath(resolvedSrcImage, out _);

                        if (isVerifiedSysmon)
                            return AllowFast("MEM_MICROSOFT_SELF_DEFENSE_ALLOWED");

                        if (!isAbusableSource)
                        {
                            bool isCoreOsSource = PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedSrcImage);
                            bool isDefenderInspection = PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(resolvedSrcImage) &&
                                                        !HasSelfDefenseDestructiveOrInjectMask(mask);

                            if (isCoreOsSource || isDefenderInspection)
                                return AllowFast("MEM_MICROSOFT_SELF_DEFENSE_ALLOWED");
                        }
                    }

                    bool isUnsigned = string.Equals(trustTier, "Unsigned", StringComparison.Ordinal) || fileMissingOnDisk;

                    // Подписанные системные/OEM службы в доверенных каталогах (Program Files / System32),
                    // запрашивающие широкий handle без VM_WRITE / CREATE_THREAD / SUSPEND / WRITE_DAC (например 0x1411),
                    // понижаем до SUSPICIOUS вместо CRITICAL (DACL сенсора всё равно защищает процесс).
                    bool isNonInjectiveBroadHandle =
                        !isUnsigned &&
                        PathAndNetworkClassifier.IsTrustedDirectory(resolvedSrcImage) &&
                        (mask & (NativeProcessApi.ACCESS_VM_WRITE |
                                 NativeProcessApi.ACCESS_VM_OPERATION |
                                 NativeProcessApi.PROCESS_CREATE_THREAD |
                                 NativeProcessApi.PROCESS_SUSPEND_RESUME |
                                 NativeProcessApi.WRITE_DAC |
                                 NativeProcessApi.WRITE_OWNER)) == 0;
                    if (isNonInjectiveBroadHandle)
                    {
                        return new Level1Assessment
                        {
                            Route = Level1Route.GreyZone,
                            Verdict = "SUSPICIOUS",
                            RuleId = "MEM_SELF_DEFENSE_BROAD_HANDLE",
                            Reason = $"Подписанный процесс {srcName} ({trustTier}) запросил широкий handle ({grantedAccessStr}) без прав инъекции к {targetName}.",
                            SignalTags = new[] { "SELF_DEFENSE_BROAD_HANDLE" },
                            ShouldSaveDossier = true,
                            SuppressBaseline = true
                        };
                    }

                    // Подписанные не-LOLBin службы из доверенных каталогов (Program Files / System32),
                    // опрашивающие таблицу процессов с широкой маской (например 0x1F3FFF) без CreateRemoteThread,
                    // без sideloading и без unbacked CallTrace — уводим в GreyZone (вместо CRITICAL-шторма),
                    // оставляя EventID 8 и неавторизованные процессы в CriticalImmediate.
                    bool isTrustedServiceProcessPoll =
                        !isUnsigned &&
                        PathAndNetworkClassifier.IsTrustedDirectory(resolvedSrcImage) &&
                        !isAbusableSource &&
                        !isRenamedSource &&
                        !hasUnbackedCallTrace &&
                        !hasSideloadedDll;
                    if (isTrustedServiceProcessPoll)
                    {
                        return new Level1Assessment
                        {
                            Route = Level1Route.GreyZone,
                            Verdict = "SUSPICIOUS",
                            RuleId = "MEM_SELF_DEFENSE_TRUSTED_BROAD_HANDLE",
                            Reason = $"Подписанный сервис {srcName} ({trustTier}, {resolvedSrcImage}) запросил широкий handle ({grantedAccessStr}) к {targetName} без CreateRemoteThread — передано в Shadow/L3.",
                            SignalTags = new[] { "SELF_DEFENSE_TRUSTED_POLL" },
                            ShouldSaveDossier = true,
                            BypassCooldown = false,
                            SuppressBaseline = false
                        };
                    }

                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_SELF_DEFENSE_ACCESS",
                        Reason = $"Процесс {srcName} ({trustTier}, {resolvedSrcImage}) запросил опасный доступ ({grantedAccessStr}) к защищённому компоненту EDR ({targetName}).",
                        SignalTags = new[] { "SELF_DEFENSE_MEMORY_ACCESS" },
                        ShouldSuspendEligible = isUnsigned,
                        ShouldQuarantineEligible = isUnsigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage),
                        ShouldSaveDossier = true,
                        IsSelfDefense = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                bool hasDangerousMask = (mask & (NativeProcessApi.ACCESS_VM_READ |
                                                 NativeProcessApi.PROCESS_DUP_HANDLE |
                                                 NativeProcessApi.PROCESS_CREATE_PROCESS |
                                                 DestructiveControlMask)) != 0 ||
                                        (mask & NativeProcessApi.ACCESS_ALL_MASK) == NativeProcessApi.ACCESS_ALL_MASK;
                if (!hasDangerousMask)
                    return AllowFast("MEM_BENIGN_QUERY_ACCESS");

                if (trustTier == "Unsigned" || fileMissingOnDisk)
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_UNSIGNED_CRITICAL_ACCESS",
                        Reason = $"Неподписанный процесс {srcName} запросил опасный доступ ({grantedAccessStr}) к {targetName}.",
                        SignalTags = new[] { "UNSIGNED_CRITICAL_ACCESS" },
                        ShouldSuspendEligible = true,
                        ShouldQuarantineEligible = !fileMissingOnDisk,
                        ShouldSaveDossier = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                if (string.Equals(targetName, "lsass.exe", StringComparison.OrdinalIgnoreCase) &&
                    (DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines) ||
                     DetectionCatalog.MatchesAny(srcId, DetectionCatalog.CredentialDumpTools) ||
                     isRenamedSource))
                {
                    string extraNote = isRenamedSource ? $" (PE-подмена: {renamedCanonical})" : "";
                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_LOLBIN_LSASS_ACCESS",
                        Reason = $"Подписанный LOLBin / утилита дампа {srcName}{extraNote} ({trustTier}) запросил опасный доступ ({grantedAccessStr}) к памяти lsass.exe.",
                        SignalTags = new[] { "LOLBIN_LSASS_ACCESS" },
                        ShouldSaveDossier = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                if (trustTier == "Microsoft")
                {
                    bool isTrustedOsOrSecuritySource =
                        !isRenamedSource &&
                        !isAbusableSource &&
                        (PathAndNetworkClassifier.IsCoreWindowsSystemDirectory(resolvedSrcImage) ||
                         PathAndNetworkClassifier.IsVerifiedWindowsSecurityDirectory(resolvedSrcImage));

                    if (isTrustedOsOrSecuritySource)
                        return AllowFast("MEM_MICROSOFT_ACCESS");

                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_UNTRUSTED_LSASS_ACCESS",
                        Reason = $"Процесс с подписью Microsoft вне доверенных каталогов ОС/Defender ({resolvedSrcImage}) запросил опасный доступ ({grantedAccessStr}) к {targetName}.",
                        SignalTags = new[] { "UNTRUSTED_LSASS_ACCESS" },
                        ShouldSaveDossier = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                if (trustTier == "ThirdParty")
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "MEM_THIRDPARTY_CRITICAL_ACCESS",
                        Reason = $"Подписанный сторонний процесс {srcName} запросил доступ ({grantedAccessStr}) к {targetName}.",
                        SignalTags = new[] { "THIRDPARTY_CRITICAL_ACCESS" },
                        ShouldSaveDossier = true,
                        SuppressBaseline = true
                    };
                }

                return AllowFast("MEM_MICROSOFT_ACCESS");
            }

            if (eventId == 8)
            {
                if (isSelfDefenseTarget)
                {
                    bool isUnsigned = string.Equals(trustTier, "Unsigned", StringComparison.Ordinal) || fileMissingOnDisk;
                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_SELF_DEFENSE_REMOTE_THREAD",
                        Reason = $"Процесс {srcName} ({trustTier}, {resolvedSrcImage}) создал удалённый поток (CreateRemoteThread) в защищённом компоненте EDR ({targetName}).",
                        SignalTags = new[] { "SELF_DEFENSE_REMOTE_THREAD" },
                        ShouldSuspendEligible = isUnsigned,
                        ShouldQuarantineEligible = isUnsigned && !fileMissingOnDisk && !PathAndNetworkClassifier.IsSystemWindowsDirectory(resolvedSrcImage),
                        ShouldSaveDossier = true,
                        IsSelfDefense = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                bool isSystemTarget = isCriticalTarget || PathAndNetworkClassifier.IsSystemWindowsDirectory(normalizedTargetImage);

                if (DetectionCatalog.MatchesAny(srcId, DetectionCatalog.InjectionLolbinNames) ||
                    DetectionCatalog.MatchesAny(srcId, DetectionCatalog.ScriptEngines) ||
                    isRenamedSource)
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.CriticalImmediate,
                        Verdict = "CRITICAL",
                        RuleId = "MEM_LOLBIN_REMOTE_THREAD",
                        Reason = $"Системный LOLBin / скриптовый движок {srcName} ({trustTier}) создал удалённый поток (CreateRemoteThread) в процессе {targetName}.",
                        SignalTags = new[] { "LOLBIN_REMOTE_THREAD" },
                        ShouldSaveDossier = true,
                        BypassCooldown = true,
                        SuppressBaseline = true
                    };
                }

                if (trustTier == "Unsigned" || fileMissingOnDisk)
                {
                    if (isSystemTarget)
                    {
                        return new Level1Assessment
                        {
                            Route = Level1Route.CriticalImmediate,
                            Verdict = "CRITICAL",
                            RuleId = "MEM_UNSIGNED_REMOTE_THREAD",
                            Reason = $"Неподписанный процесс {srcName} создал удалённый поток в системном процессе {targetName}.",
                            SignalTags = new[] { "UNSIGNED_REMOTE_THREAD" },
                            ShouldSuspendEligible = isCriticalTarget,
                            ShouldQuarantineEligible = !fileMissingOnDisk,
                            ShouldSaveDossier = true,
                            BypassCooldown = true,
                            SuppressBaseline = true
                        };
                    }

                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "MEM_UNSIGNED_USERSPACE_REMOTE_THREAD",
                        Reason = $"Неподписанный процесс {srcName} создал удалённый поток в пользовательском процессе {targetName} (возможен отладчик, профилировщик или оверлей).",
                        SignalTags = new[] { "UNSIGNED_USERSPACE_REMOTE_THREAD" },
                        ShouldSaveDossier = true,
                        SuppressBaseline = true
                    };
                }

                if (trustTier == "ThirdParty" && isCriticalTarget)
                {
                    return new Level1Assessment
                    {
                        Route = Level1Route.GreyZone,
                        Verdict = "SUSPICIOUS",
                        RuleId = "MEM_THIRDPARTY_CRITICAL_THREAD",
                        Reason = $"Подписанный сторонний процесс {srcName} создал удалённый поток в критическом процессе {targetName}.",
                        SignalTags = new[] { "THIRDPARTY_CRITICAL_THREAD" },
                        ShouldSaveDossier = true,
                        SuppressBaseline = true
                    };
                }
            }

            return AllowFast("MEM_TRUSTED");
        }

        private static Level1Assessment AllowFast(string ruleId) => new()
        {
            Route = Level1Route.AllowFast,
            Verdict = "BENIGN",
            RuleId = ruleId
        };
    }
}
