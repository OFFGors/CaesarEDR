using System;
using System.Text;
using Terminal.Gui;
using Attribute = Terminal.Gui.Attribute;

namespace CaesarTui.Ui
{
    /// <summary>
    /// Цветовые схемы и визуальные глитч-эффекты для CaesarTui (обычный SOC-терминал + --cyberpsychosis).
    /// Чисто визуальный слой: не влияет на работу ядра сенсора и IPC.
    /// </summary>
    internal static class CyberpunkTheme
    {
        private static readonly char[] GlitchChars = { '░', '▒', '▓', '█', '#', '%', '/', '?' };

        public static void ApplyGlobalPalette(bool cyber)
        {
            ColorScheme win = CreateWindowScheme(cyber);
            Colors.TopLevel = win;
            Colors.Base = win;
            Colors.Dialog = CreateDialogScheme(cyber);
            Colors.Menu = win;
            Colors.Error = new ColorScheme
            {
                Normal = Attr(Color.White, Color.Red),
                Focus = Attr(Color.BrightYellow, Color.DarkGray),
                HotNormal = Attr(Color.BrightYellow, Color.Red),
                HotFocus = Attr(Color.BrightYellow, Color.Black),
                Disabled = Attr(Color.Gray, Color.Red)
            };
        }

        public static ColorScheme CreateWindowScheme(bool cyber)
        {
            return cyber
                ? new ColorScheme
                {
                    Normal = Attr(Color.BrightCyan, Color.Black),
                    Focus = Attr(Color.BrightYellow, Color.Magenta),
                    HotNormal = Attr(Color.BrightMagenta, Color.Black),
                    HotFocus = Attr(Color.White, Color.Magenta),
                    Disabled = Attr(Color.DarkGray, Color.Black)
                }
                : new ColorScheme
                {
                    Normal = Attr(Color.Gray, Color.Black),
                    Focus = Attr(Color.BrightCyan, Color.DarkGray),
                    HotNormal = Attr(Color.BrightCyan, Color.Black),
                    HotFocus = Attr(Color.BrightYellow, Color.DarkGray),
                    Disabled = Attr(Color.DarkGray, Color.Black)
                };
        }

        /// <summary>
        /// Схема для ReadOnly TextView: в Terminal.Gui v1 ReadOnly TextView использует Focus-атрибут для фона,
        /// поэтому все состояния держатся строго на чёрном фоне для высокой контрастности и читаемости.
        /// </summary>
        public static ColorScheme CreateTextViewScheme(bool cyber)
        {
            Color fg = cyber ? Color.BrightCyan : Color.Gray;
            Color focusFg = cyber ? Color.White : Color.White;
            return new ColorScheme
            {
                Normal = Attr(fg, Color.Black),
                Focus = Attr(focusFg, Color.Black),
                HotNormal = Attr(Color.BrightYellow, Color.Black),
                HotFocus = Attr(Color.BrightYellow, Color.Black),
                Disabled = Attr(Color.DarkGray, Color.Black)
            };
        }

        public static ColorScheme CreateDialogScheme(bool cyber)
        {
            return cyber
                ? new ColorScheme
                {
                    Normal = Attr(Color.BrightCyan, Color.Black),
                    Focus = Attr(Color.BrightYellow, Color.Magenta),
                    HotNormal = Attr(Color.BrightMagenta, Color.Black),
                    HotFocus = Attr(Color.White, Color.Magenta),
                    Disabled = Attr(Color.DarkGray, Color.Black)
                }
                : new ColorScheme
                {
                    Normal = Attr(Color.White, Color.Black),
                    Focus = Attr(Color.Black, Color.Gray),
                    HotNormal = Attr(Color.BrightCyan, Color.Black),
                    HotFocus = Attr(Color.BrightYellow, Color.DarkGray),
                    Disabled = Attr(Color.DarkGray, Color.Black)
                };
        }

        public static ColorScheme CreateHeaderScheme(bool cyber, bool isAlertOrEnforce, int tick = 0)
        {
            if (cyber)
            {
                bool redSpike = (tick % 6 == 0) || (tick % 11 == 0);
                Color bg = redSpike ? Color.Red : Color.Magenta;
                Color fg = redSpike ? Color.White : Color.BrightYellow;
                return new ColorScheme
                {
                    Normal = Attr(fg, bg),
                    Focus = Attr(Color.BrightYellow, Color.Red),
                    HotNormal = Attr(Color.White, bg),
                    HotFocus = Attr(Color.White, Color.Red)
                };
            }

            Color stdBg = isAlertOrEnforce ? Color.Red : Color.DarkGray;
            Color stdFg = isAlertOrEnforce ? Color.White : Color.BrightCyan;
            return new ColorScheme
            {
                Normal = Attr(stdFg, stdBg),
                Focus = Attr(Color.White, stdBg),
                HotNormal = Attr(Color.BrightYellow, stdBg),
                HotFocus = Attr(Color.BrightYellow, stdBg)
            };
        }

        public static ColorScheme CreateCatScheme(CatMood mood, bool isVibing = false, bool beatPulse = false, int tick = 0)
        {
            Color fg = mood switch
            {
                CatMood.Cyberpsychosis => (tick % 9 == 0 || beatPulse)
                    ? Color.BrightRed
                    : (tick % 5 == 0 ? Color.BrightYellow : Color.BrightMagenta),
                CatMood.Alarm => Color.BrightRed,
                CatMood.Attention => Color.BrightYellow,
                CatMood.Offline => Color.DarkGray,
                _ => isVibing
                    ? (beatPulse ? Color.BrightGreen : Color.BrightCyan)
                    : Color.BrightCyan
            };

            return new ColorScheme
            {
                Normal = Attr(fg, Color.Black),
                Focus = Attr(fg, Color.Black),
                HotNormal = Attr(Color.BrightYellow, Color.Black),
                HotFocus = Attr(Color.BrightYellow, Color.Black)
            };
        }

        public static ColorScheme CreateDangerButtonScheme()
        {
            return new ColorScheme
            {
                Normal = Attr(Color.White, Color.Red),
                Focus = Attr(Color.BrightYellow, Color.BrightRed),
                HotNormal = Attr(Color.BrightYellow, Color.Red),
                HotFocus = Attr(Color.White, Color.BrightRed)
            };
        }

        public static ColorScheme CreateSafeButtonScheme()
        {
            return new ColorScheme
            {
                Normal = Attr(Color.Black, Color.Green),
                Focus = Attr(Color.White, Color.BrightGreen),
                HotNormal = Attr(Color.BrightYellow, Color.Green),
                HotFocus = Attr(Color.Black, Color.BrightGreen)
            };
        }

        public static ColorScheme CreateStatusBarScheme(bool cyber, int tick = 0)
        {
            return cyber
                ? new ColorScheme
                {
                    Normal = Attr((tick % 8 == 0) ? Color.BrightRed : Color.BrightMagenta, Color.Black),
                    Focus = Attr(Color.BrightYellow, Color.Magenta),
                    HotNormal = Attr(Color.BrightYellow, Color.Black),
                    HotFocus = Attr(Color.White, Color.Red)
                }
                : new ColorScheme
                {
                    Normal = Attr(Color.Gray, Color.Black),
                    Focus = Attr(Color.BrightCyan, Color.DarkGray),
                    HotNormal = Attr(Color.BrightCyan, Color.Black),
                    HotFocus = Attr(Color.BrightYellow, Color.DarkGray)
                };
        }

        public static Attribute GetEventLineAttribute(string severity, string kind, string colorHint, bool cyber)
        {
            if (string.Equals(severity, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(kind, "tamper", StringComparison.OrdinalIgnoreCase))
            {
                return Attr(Color.BrightRed, Color.Black);
            }

            if (string.Equals(severity, "HIGH", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(kind, "approval", StringComparison.OrdinalIgnoreCase))
            {
                return Attr(Color.BrightYellow, Color.Black);
            }

            if (string.Equals(severity, "WARN", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(severity, "MEDIUM", StringComparison.OrdinalIgnoreCase))
            {
                return Attr(cyber ? Color.BrightMagenta : Color.Brown, Color.Black);
            }

            if (string.Equals(colorHint, "Green", StringComparison.OrdinalIgnoreCase))
                return Attr(Color.BrightGreen, Color.Black);
            if (string.Equals(colorHint, "Cyan", StringComparison.OrdinalIgnoreCase))
                return Attr(Color.BrightCyan, Color.Black);
            if (string.Equals(colorHint, "Magenta", StringComparison.OrdinalIgnoreCase))
                return Attr(Color.BrightMagenta, Color.Black);

            return Attr(cyber ? Color.Cyan : Color.Gray, Color.Black);
        }

        public static string GlitchifyTitle(string original, Random rng, double intensity = 0.25)
        {
            if (string.IsNullOrEmpty(original))
                return original;

            var sb = new StringBuilder(original.Length);
            foreach (char ch in original)
            {
                if (!char.IsWhiteSpace(ch) && rng.NextDouble() < intensity)
                    sb.Append(GlitchChars[rng.Next(GlitchChars.Length)]);
                else
                    sb.Append(ch);
            }
            return sb.ToString();
        }

        public static Attribute Attr(Color fg, Color bg) =>
            Application.Driver != null
                ? Application.Driver.MakeAttribute(fg, bg)
                : new Attribute(fg, bg);
    }
}
