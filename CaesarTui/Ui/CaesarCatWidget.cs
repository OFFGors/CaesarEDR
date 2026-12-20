using System;
using System.Text;

namespace CaesarTui.Ui
{
    internal enum CatMood
    {
        Calm,
        Attention,
        Alarm,
        Offline,
        Cyberpsychosis
    }

    /// <summary>
    /// Фирменный ASCII-виджет кота Цезаря (и Petya-череп в режиме --cyberpsychosis).
    /// Тревоги безопасности (Alarm / Attention / Offline) всегда имеют приоритет над музыкальным режимом.
    /// </summary>
    internal static class CaesarCatWidget
    {
        private static readonly string[] PetyaSkullLines =
        {
            "           uu$$$$$$$$$$$uu           ",
            "        uu$$$$$$$$$$$$$$$$$uu        ",
            "       u$$$$$$$$$$$$$$$$$$$$$u       ",
            "      u$$$$$$$$$$$$$$$$$$$$$$$u      ",
            "      u$$$$$$\"   \"$$$\"   \"$$$$$$u    ",
            "      \"$$$$\"      u$u       $$$$\"    ",
            "       $$$u      u$$$u      u$$$     ",
            "        \"$$$$uu$$$   $$$uu$$$$\"      ",
            "         \"$$$$$$$\"   \"$$$$$$$\"       ",
            "           u$$$$$$$u$$$$$$$u         ",
            "            u$\"$\"$\"$\"$\"$\"$u          ",
            " uuu        $$u$ $ $ $ $u$$       uuu",
            "u$$$$       $$$$$u$u$u$$$       u$$$$",
            " $$$$$uu     \"$$$$$$$$$\"     uu$$$$$$",
            "u$$$$$$$$$uu   \"\"\"\"\"   uuuu$$$$$$$$$",
            "$$$$\"\"\"$$$$$$$uuu   uu$$$$$$$$\"\"\"$$$",
            " \"\"\"     \"\"$$$$$$$$$$uu \"\"$\"\"\"      ",
            "          uuuu \"\"$$$$$$$$$$uuu       ",
            "u$$$uuu$$$$$$$$uu \"\"$$$$$$$$$uuu$$$  ",
            "$$$$$$$$$\"\"\"\"         \"\"$$$$$$$$$$\"  ",
            " \"$$$$$\"                  \"\"$$$$\"\"   "
        };

        private static readonly string[] CyberQuotesLine1 =
        {
            "CHROME OVERLOAD // Я СЛЫШУ ЯДРО",
            "MAXTAC УЖЕ В ПУТИ // СЕКТОР 0",
            "SYSMON ШЕПЧЕТ... ОН ЗНАЕТ PID",
            "ERROR 0xCA: ДУША В КАРАНТИНЕ",
            "КИБЕРПСИХОЗ 99.9% // СБОЙ СВЯЗИ",
            "НЕ СМОТРИ В ПРОЦЕССЫ — ОНИ СМОТРЯТ",
            "PETYA.EXE // ПРОТОКОЛ ЧЕРЕПА",
            "ИММУНОБЛОКАТОРЫ: 0% [ЖМИ B]"
        };

        private static readonly string[] CyberQuotesLine2 =
        {
            ">> NEURAL_LINK: COLLAPSING <<",
            ">> CORTISOL: 999% // BPM: 198 <<",
            ">> MEMORY_LEAK IN BRAIN.SYS <<",
            ">> ALL PROCESSES BELONG TO 0xCA <<",
            ">> PRESS [B] IF YOU STILL CAN <<"
        };

        private static readonly char[] GlitchGlyphs = { '#', '%', '▓', '▒', '░', '█', '@', 'X', '?' };
        private static readonly char[] EqLevels = { '_', '░', '▒', '▄', '▓', '█' };

        private static readonly string[] CyberMiniEyes =
        {
            "( @ ) _ ( X )",
            "( X ) _ ( @ )",
            "( ▓ ) _ ( ░ )",
            "( > ) _ ( < )"
        };

        public static string Render(
            CatMood mood,
            int pendingCount,
            int tick,
            bool isPaused,
            bool isVibing = false,
            bool beatPulse = false,
            float[]? spectrumBands = null)
        {
            if (mood == CatMood.Cyberpsychosis)
            {
                return RenderCyberpsychosisSkull(tick, isVibing, beatPulse, spectrumBands);
            }

            if (mood == CatMood.Alarm)
            {
                string alarmEyes = (tick % 4 == 0) ? "( > ) _ ( < )" : "( Ò ) _ ( Ó )";
                string caption = pendingCount > 0
                    ? $"ALARM! {pendingCount} frozen -> [F2]"
                    : "CRITICAL ALERT! Check [F3]/[O]";
                return RenderStandard(alarmEyes, caption, whiskerLeft: "!!", whiskerRight: "!!", tail: "!");
            }

            if (mood == CatMood.Attention)
            {
                string attEyes = (tick % 6 == 0) ? "( o ) _ ( O )" : "( O ) _ ( O )";
                string caption = pendingCount > 0
                    ? $"[!] {pendingCount} process frozen -> [F2]"
                    : "Suspicious activity detected";
                return RenderStandard(attEyes, caption, whiskerLeft: "~=", whiskerRight: "=~", tail: "~");
            }

            if (mood == CatMood.Offline)
            {
                string zzz = (tick % 4) switch
                {
                    0 => "z",
                    1 => "zZ",
                    2 => "zZz",
                    _ => "..."
                };
                return RenderStandard("( - ) _ ( - )", $"Reconnecting ({zzz})");
            }

            if (isVibing)
            {
                string vibeEyes = beatPulse ? "( - ) _ ( - )" : "( ^ ) _ ( ^ )";
                string vibeCaption = beatPulse
                    ? "♫ Caesar vibing *BASS* ♪"
                    : "♪ Caesar vibing to beat ♫";
                return RenderWithHeadphones(vibeEyes, vibeCaption, beatPulse, tick, spectrumBands);
            }

            bool isBlinking = !isPaused && (tick % 18 == 17);
            string calmEyes = (isPaused || isBlinking) ? "( - ) _ ( - )" : "( o ) _ ( o )";
            string whiskerL = !isPaused && (tick % 10 == 4) ? "~=" : "==";
            string whiskerR = !isPaused && (tick % 10 == 4) ? "=~" : "==";
            string tail = !isPaused && ((tick / 3) % 2 == 1) ? "~" : " ";
            string calmCaption = isPaused
                ? "Stream paused [Space to run]"
                : "Caesar is purring. System clean.";
            return RenderStandard(calmEyes, calmCaption, whiskerL, whiskerR, tail);
        }

        public static string FormatEqualizerBar(float[]? bands, bool cyberMode, bool beatPulse)
        {
            if (bands == null || bands.Length == 0)
                return "";

            var sb = new StringBuilder(bands.Length + 8);
            sb.Append(cyberMode ? "*[" : (beatPulse ? "♫ [" : "♪ ["));
            for (int i = 0; i < bands.Length; i++)
            {
                float v = Math.Clamp(bands[i], 0f, 1f);
                int idx = Math.Clamp((int)Math.Round(v * (EqLevels.Length - 1)), 0, EqLevels.Length - 1);
                sb.Append(EqLevels[idx]);
            }
            sb.Append(cyberMode ? "]*" : (beatPulse ? "] ♫" : "] ♪"));
            return sb.ToString();
        }

        public static string GetDynamicMeowQuote(CatMood mood, bool isVibing, long totalIncidents, int pendingApprovals)
        {
            if (mood == CatMood.Cyberpsychosis)
                return "МЯУ-0xDEAD! Иммуноблокаторы на нуле, но я держу периметр зубами.";
            if (mood == CatMood.Alarm)
                return $"Мяу! Зафиксирована CRITICAL-активность (инцидентов в SQLite: {totalIncidents}) — проверь [F3]!";
            if (pendingApprovals > 0)
                return $"Мрр-внимание: {pendingApprovals} процесс(ов) заморожены и ждут вердикта в [F2]!";
            if (isVibing)
                return "Мур-мяу~ Качаю басы в наушниках, но все потоки под контролем!";
            if (mood == CatMood.Offline)
                return "Мяу... жду переподключения к трубе службы CaesarEDR.";
            return $"Мурр. Все системы спокойны, в базе {totalIncidents} инцидентов, я на страже.";
        }

        private static string RenderCyberpsychosisSkull(int tick, bool isVibing, bool beatPulse, float[]? spectrumBands)
        {
            bool spike = (tick % 7 == 0) || (tick % 11 == 0) || beatPulse;
            var rng = new Random(unchecked(tick * 7919 + 0xCA));
            var sb = new StringBuilder(1024);

            for (int r = 0; r < PetyaSkullLines.Length; r++)
            {
                string line = PetyaSkullLines[r];

                // На психоз-вспышках чуть «ломаем» строки сдвигом и символами помех, сохраняя силуэт черепа Petya.
                if (spike && r == 4)
                {
                    // Глазницы черепа мигают символами помех.
                    line = beatPulse
                        ? "      u$$$$$$\" * \"$$$\" * \"$$$$$$u    "
                        : "      u$$$$$$\" @ \"$$$\" X \"$$$$$$u    ";
                }
                else if (spike && rng.NextDouble() < 0.28)
                {
                    char[] chars = line.ToCharArray();
                    int corruptCount = 1 + rng.Next(3);
                    for (int c = 0; c < corruptCount; c++)
                    {
                        int idx = rng.Next(chars.Length);
                        if (chars[idx] != ' ')
                            chars[idx] = GlitchGlyphs[rng.Next(GlitchGlyphs.Length)];
                    }
                    line = new string(chars);
                }

                if (spike && (tick % 13 == 0) && r % 5 == 0 && line.Length > 2)
                {
                    line = " " + line[..^1];
                }

                sb.AppendLine(line);
            }

            string q1 = CyberQuotesLine1[(tick / 10) % CyberQuotesLine1.Length];
            string q2 = isVibing
                ? (beatPulse ? ">> ♫ RAVE_OVERDRIVE // BASS 0xCA ♫ <<" : ">> ♪ AUDIO_SYNAPSE LINKED ♪ <<")
                : CyberQuotesLine2[(tick / 7) % CyberQuotesLine2.Length];

            sb.Append(" ").AppendLine(q1);
            sb.Append(" ").Append(q2);
            if (isVibing)
            {
                string eq = FormatEqualizerBar(spectrumBands, cyberMode: true, beatPulse: beatPulse);
                if (!string.IsNullOrEmpty(eq))
                    sb.AppendLine().Append("       ").Append(eq);
            }
            return sb.ToString();
        }

        private static string RenderStandard(
            string eyes,
            string caption,
            string whiskerLeft = "==",
            string whiskerRight = "==",
            string tail = " ")
        {
            return
                $"      .--.         .--.        \n" +
                $"    /    \\_______/    \\        \n" +
                $"   |    ___     ___    |       \n" +
                $"   |   {eyes}   |       \n" +
                $" --|    --- (_) ---    |--     \n" +
                $" {whiskerLeft}|       .' '.       |{whiskerRight}     \n" +
                $" --|      /     \\      |--     \n" +
                $"    \\                 /        \n" +
                $"     '._____________.'         \n" +
                $"      /   \\     /   \\          \n" +
                $"      |    \\   /    |          \n" +
                $"      |     '.'     |          \n" +
                $"      |             |          \n" +
                $"      |  ___   ___  |          \n" +
                $"       \\(___)_(___)/{tail}          \n" +
                $"  {caption}";
        }

        private static string RenderWithHeadphones(
            string eyes,
            string caption,
            bool beatPulse,
            int tick,
            float[]? spectrumBands)
        {
            string note1 = beatPulse ? "♫" : (tick % 2 == 0 ? "♪" : "♫");
            string note2 = beatPulse ? "*" : (tick % 2 == 0 ? "♫" : "♪");
            string bob = beatPulse ? " " : "";
            string tail = (tick % 2 == 0) ? "~" : "/";
            string eqLine = FormatEqualizerBar(spectrumBands, cyberMode: false, beatPulse: beatPulse);

            return
                $"{bob}        .---------------.      \n" +
                $"{bob}       /                 \\     \n" +
                $"{bob}      | .--.         .--. |    \n" +
                $"{bob}   .--|/    \\_______/    \\|--. \n" +
                $"{bob}  |  ||    ___     ___    ||  |\n" +
                $"{bob}  |  ||   {eyes}   ||  | {note1}\n" +
                $"{bob}  |  ||    --- (_) ---    ||  |\n" +
                $"{bob}   '--|       .' '.       |--' {note2}\n" +
                $"    --|      /     \\      |--  \n" +
                $"       \\                 /     \n" +
                $"        '._____________.'      \n" +
                $"         /   \\     /   \\       \n" +
                $"         |    \\   /    |       \n" +
                $"         |     '.'     |       \n" +
                $"         |             |       \n" +
                $"         |  ___   ___  |       \n" +
                $"          \\(___)_(___)/{tail}       \n" +
                $"    {caption}" +
                (string.IsNullOrEmpty(eqLine) ? "" : $"\n    {eqLine}");
        }

        public static string RenderBreachTransition(int frame)
        {
            string bar = frame switch
            {
                0 => "[██████████] 100% -> 62% FAILING",
                1 => "[█████░░░░░]  48% CORTISOL SPIKE",
                2 => "[██░░░░░░░░]  14% SYNAPSE BREACH",
                _ => "[░░░░░░░░░░]   0% OVERDRIVE"
            };
            return
                "  [!] NEURAL_LINK INTEGRITY LOSS [!]\n\n" +
                "    IMMUNOBLOCKER DOSE:\n" +
                $"    {bar}\n\n" +
                "    >> LOADING PETYA.EXE <<\n" +
                "    >> BYPASSING SANITY  <<";
        }

        public static string RenderFullSplashBanner()
        {
            return
                "      .--.         .--.     \n" +
                "    /    \\_______/    \\    \n" +
                "   |    ___     ___    |   \n" +
                "   |   ( o ) _ ( o )   |   \n" +
                " --|    --- (_) ---    |-- \n" +
                " ==|       .' '.       |== \n" +
                " --|      /     \\      |-- \n" +
                "    \\                 /    \n" +
                "     '._____________.'     \n" +
                "      /   \\     /   \\      \n" +
                "      |    \\   /    |      \n" +
                "      |     '.'     |      \n" +
                "      |             |      \n" +
                "      |  ___   ___  |      \n" +
                "       \\(___)_(___)/       ";
        }

        public static string RenderMiniHeader(bool cyberMode, int tick)
        {
            string eyes = cyberMode ? CyberMiniEyes[tick % CyberMiniEyes.Length] : "( O ) _ ( O )";
            return
                $"  .--._______ .--.  \n" +
                $" ( {eyes} ) ";
        }
    }
}
