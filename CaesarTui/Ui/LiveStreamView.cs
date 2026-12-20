using System;
using System.Collections.Generic;
using Terminal.Gui;
using Attribute = Terminal.Gui.Attribute;

namespace CaesarTui.Ui
{
    internal readonly record struct StyledLogLine(
        string Text,
        string Severity,
        string Kind,
        string ColorHint,
        string IncidentId = "");

    /// <summary>
    /// Высококонтрастный скроллируемый виджет живого потока событий на чисто чёрном фоне
    /// с посегментной раскраской токенов, переносом длинных строк, выделением строки мышью/клавиатурой
    /// и прямым переходом в инцидент по клику/Enter.
    /// </summary>
    internal sealed class LiveStreamView : View
    {
        private readonly record struct WrappedLineEntry(string Text, int RawIndex, StyledLogLine Raw);

        private readonly object _lock = new();
        private readonly List<StyledLogLine> _rawLines = new();
        private readonly List<WrappedLineEntry> _wrappedLines = new();
        private int _lastWidth = -1;
        private int _topRow;
        private int _selectedRawIndex = -1;
        private bool _followTail = true;
        private bool _cyberMode;

        public LiveStreamView()
        {
            CanFocus = true;
        }

        public event Action<StyledLogLine?>? SelectionChanged;
        public event Action<StyledLogLine>? LineActivated;

        public bool CyberMode
        {
            get => _cyberMode;
            set
            {
                _cyberMode = value;
                SetNeedsDisplay();
            }
        }

        public bool TryGetSelectedLine(out StyledLogLine line)
        {
            lock (_lock)
            {
                if (_selectedRawIndex >= 0 && _selectedRawIndex < _rawLines.Count)
                {
                    line = _rawLines[_selectedRawIndex];
                    return true;
                }
            }
            line = default;
            return false;
        }

        public void SetLines(List<StyledLogLine> lines, bool autoScrollToEnd)
        {
            lock (_lock)
            {
                string? selectedText = (_selectedRawIndex >= 0 && _selectedRawIndex < _rawLines.Count)
                    ? _rawLines[_selectedRawIndex].Text
                    : null;

                _rawLines.Clear();
                _rawLines.AddRange(lines);
                _lastWidth = -1;

                if (selectedText != null)
                {
                    int foundIdx = _rawLines.FindLastIndex(l => string.Equals(l.Text, selectedText, StringComparison.Ordinal));
                    _selectedRawIndex = foundIdx;
                    if (foundIdx < 0 && autoScrollToEnd)
                        _followTail = true;
                }
                else
                {
                    _selectedRawIndex = -1;
                    if (autoScrollToEnd)
                        _followTail = true;
                }
            }
            SetNeedsDisplay();
        }

        public void ScrollToEnd()
        {
            lock (_lock)
            {
                _selectedRawIndex = -1;
                _followTail = true;
            }
            SelectionChanged?.Invoke(null);
            SetNeedsDisplay();
        }

        public override void Redraw(Rect bounds)
        {
            int width = Math.Max(1, bounds.Width);
            int height = Math.Max(1, bounds.Height);

            Driver.SetAttribute(CyberpunkTheme.Attr(Color.Gray, Color.Black));
            Clear();

            lock (_lock)
            {
                if (_lastWidth != width)
                {
                    RebuildWrappedLocked(width);
                    _lastWidth = width;
                }

                int total = _wrappedLines.Count;
                int maxTop = Math.Max(0, total - height);
                if (_followTail)
                    _topRow = maxTop;
                else
                    _topRow = Math.Clamp(_topRow, 0, maxTop);

                for (int row = 0; row < height; row++)
                {
                    int idx = _topRow + row;
                    if (idx >= total)
                        break;

                    WrappedLineEntry entry = _wrappedLines[idx];
                    bool isSelected = entry.RawIndex >= 0 && entry.RawIndex == _selectedRawIndex;
                    DrawTokenizedRow(row, width, entry.Text, entry.Raw, isSelected);
                }
            }
        }

        public override bool ProcessKey(KeyEvent keyEvent)
        {
            int page = Math.Max(1, Bounds.Height - 1);
            switch (keyEvent.Key)
            {
                case Key.CursorUp:
                    MoveSelection(-1);
                    return true;
                case Key.CursorDown:
                    MoveSelection(1);
                    return true;
                case Key.PageUp:
                    MoveSelection(-page);
                    return true;
                case Key.PageDown:
                    MoveSelection(page);
                    return true;
                case Key.Home:
                    lock (_lock)
                    {
                        _followTail = false;
                        _topRow = 0;
                        _selectedRawIndex = _rawLines.Count > 0 ? 0 : -1;
                    }
                    NotifySelection();
                    SetNeedsDisplay();
                    return true;
                case Key.End:
                    ScrollToEnd();
                    return true;
                case Key.Esc:
                    if (_selectedRawIndex >= 0)
                    {
                        ScrollToEnd();
                        return true;
                    }
                    break;
                case Key.Enter:
                    if (TryGetSelectedLine(out StyledLogLine selected))
                    {
                        LineActivated?.Invoke(selected);
                        return true;
                    }
                    break;
            }
            return base.ProcessKey(keyEvent);
        }

        public override bool MouseEvent(MouseEvent mouseEvent)
        {
            if (mouseEvent.Flags.HasFlag(MouseFlags.WheeledUp))
            {
                ScrollBy(-3);
                return true;
            }
            if (mouseEvent.Flags.HasFlag(MouseFlags.WheeledDown))
            {
                ScrollBy(3);
                return true;
            }

            bool isClick = mouseEvent.Flags.HasFlag(MouseFlags.Button1Clicked);
            bool isDouble = mouseEvent.Flags.HasFlag(MouseFlags.Button1DoubleClicked);
            if (isClick || isDouble)
            {
                SetFocus();
                StyledLogLine? clickedLine = null;
                lock (_lock)
                {
                    int idx = _topRow + mouseEvent.Y;
                    if (idx >= 0 && idx < _wrappedLines.Count && _wrappedLines[idx].RawIndex >= 0)
                    {
                        _selectedRawIndex = _wrappedLines[idx].RawIndex;
                        _followTail = false;
                        clickedLine = _rawLines[_selectedRawIndex];
                    }
                }

                SelectionChanged?.Invoke(clickedLine);
                SetNeedsDisplay();

                if (isDouble && clickedLine.HasValue)
                    LineActivated?.Invoke(clickedLine.Value);

                return true;
            }

            return base.MouseEvent(mouseEvent);
        }

        private void MoveSelection(int delta)
        {
            StyledLogLine? selected = null;
            lock (_lock)
            {
                if (_rawLines.Count == 0)
                    return;

                if (_selectedRawIndex < 0)
                {
                    _selectedRawIndex = delta < 0 ? _rawLines.Count - 1 : 0;
                }
                else
                {
                    _selectedRawIndex = Math.Clamp(_selectedRawIndex + delta, 0, _rawLines.Count - 1);
                }

                _followTail = false;
                EnsureSelectedVisibleLocked(Math.Max(1, Bounds.Height));
                selected = _rawLines[_selectedRawIndex];
            }

            SelectionChanged?.Invoke(selected);
            SetNeedsDisplay();
        }

        private void EnsureSelectedVisibleLocked(int height)
        {
            if (_selectedRawIndex < 0)
                return;

            int firstWrap = -1;
            int lastWrap = -1;
            for (int i = 0; i < _wrappedLines.Count; i++)
            {
                if (_wrappedLines[i].RawIndex == _selectedRawIndex)
                {
                    if (firstWrap < 0) firstWrap = i;
                    lastWrap = i;
                }
            }

            if (firstWrap < 0)
                return;

            if (firstWrap < _topRow)
                _topRow = firstWrap;
            else if (lastWrap >= _topRow + height)
                _topRow = Math.Max(0, lastWrap - height + 1);
        }

        private void NotifySelection()
        {
            StyledLogLine? sel = TryGetSelectedLine(out StyledLogLine line) ? line : null;
            SelectionChanged?.Invoke(sel);
        }

        private void ScrollBy(int delta)
        {
            lock (_lock)
            {
                int height = Math.Max(1, Bounds.Height);
                int maxTop = Math.Max(0, _wrappedLines.Count - height);
                int next = Math.Clamp(_topRow + delta, 0, maxTop);
                _topRow = next;
                _followTail = _selectedRawIndex < 0 && next >= maxTop;
            }
            SetNeedsDisplay();
        }

        private void RebuildWrappedLocked(int width)
        {
            _wrappedLines.Clear();
            if (_rawLines.Count == 0)
            {
                _wrappedLines.Add(new WrappedLineEntry(
                    "[*] Ожидание событий по текущему фильтру...",
                    -1,
                    new StyledLogLine("", "INFO", "log", "Gray")));
                return;
            }

            for (int rawIdx = 0; rawIdx < _rawLines.Count; rawIdx++)
            {
                StyledLogLine raw = _rawLines[rawIdx];
                string[] subLines = raw.Text.Replace("\r", "").Split('\n');
                foreach (string sub in subLines)
                {
                    if (sub.Length <= width)
                    {
                        _wrappedLines.Add(new WrappedLineEntry(sub, rawIdx, raw));
                        continue;
                    }

                    int offset = 0;
                    while (offset < sub.Length)
                    {
                        int take = Math.Min(width, sub.Length - offset);
                        _wrappedLines.Add(new WrappedLineEntry(sub.Substring(offset, take), rawIdx, raw));
                        offset += take;
                    }
                }
            }
        }

        private void DrawTokenizedRow(int row, int width, string text, StyledLogLine raw, bool isSelected)
        {
            Color rowBg = isSelected ? (_cyberMode ? Color.Magenta : Color.DarkGray) : Color.Black;
            Attribute baseAttr = AdjustForSelection(
                CyberpunkTheme.GetEventLineAttribute(raw.Severity, raw.Kind, raw.ColorHint, _cyberMode),
                rowBg,
                isSelected);

            if (isSelected)
            {
                Driver.SetAttribute(CyberpunkTheme.Attr(Color.White, rowBg));
                Move(0, row);
                Driver.AddStr(new string(' ', width));
            }

            int pos = 0;
            int len = Math.Min(text.Length, width);
            while (pos < len)
            {
                if (text[pos] == '[')
                {
                    int close = text.IndexOf(']', pos + 1);
                    if (close > pos && close < len)
                    {
                        int tokenLen = close - pos + 1;
                        string token = text.Substring(pos, tokenLen);
                        Attribute tokAttr = ResolveBracketTokenAttribute(token, raw, rowBg, isSelected, baseAttr);
                        DrawSegment(pos, row, token, tokAttr);
                        pos += tokenLen;
                        continue;
                    }
                }

                if (IsPidTokenAt(text, pos, len, out int pidLen))
                {
                    Attribute pidAttr = CyberpunkTheme.Attr(isSelected ? Color.BrightYellow : Color.BrightCyan, rowBg);
                    DrawSegment(pos, row, text.Substring(pos, pidLen), pidAttr);
                    pos += pidLen;
                    continue;
                }

                if (IsIncidentIdAt(text, pos, len, out int idLen))
                {
                    Attribute idAttr = CyberpunkTheme.Attr(Color.BrightYellow, isSelected ? rowBg : Color.Black);
                    DrawSegment(pos, row, text.Substring(pos, idLen), idAttr);
                    pos += idLen;
                    continue;
                }

                if (IsProbabilityTokenAt(text, pos, len, out int probLen, out Color probColor))
                {
                    Attribute probAttr = CyberpunkTheme.Attr(probColor, rowBg);
                    DrawSegment(pos, row, text.Substring(pos, probLen), probAttr);
                    pos += probLen;
                    continue;
                }

                // Обычный текст до следующего потенциального токена.
                int nextStop = pos + 1;
                while (nextStop < len &&
                       text[nextStop] != '[' &&
                       text[nextStop] != '(' &&
                       text[nextStop] != 'p' &&
                       !char.IsDigit(text[nextStop]))
                {
                    nextStop++;
                }

                DrawSegment(pos, row, text.Substring(pos, nextStop - pos), baseAttr);
                pos = nextStop;
            }
        }

        private void DrawSegment(int col, int row, string text, Attribute attr)
        {
            Driver.SetAttribute(attr);
            Move(col, row);
            Driver.AddStr(text);
        }

        private Attribute ResolveBracketTokenAttribute(
            string token,
            StyledLogLine raw,
            Color rowBg,
            bool isSelected,
            Attribute fallback)
        {
            // Время [HH:mm:ss]
            if (token.Length == 10 && token[3] == ':' && token[6] == ':')
                return CyberpunkTheme.Attr(isSelected ? Color.Gray : Color.DarkGray, rowBg);

            if (token == "[CRIT]")
                return CyberpunkTheme.Attr(Color.White, Color.Red);
            if (token == "[HIGH]")
                return CyberpunkTheme.Attr(Color.Black, Color.BrightYellow);
            if (token == "[MED ]" || token == "[WARN]")
                return CyberpunkTheme.Attr(Color.BrightYellow, rowBg);
            if (token == "[INFO]")
                return CyberpunkTheme.Attr(isSelected ? Color.White : Color.Cyan, rowBg);

            if (token.StartsWith("[COALESCED", StringComparison.Ordinal))
                return CyberpunkTheme.Attr(isSelected ? Color.White : Color.Cyan, rowBg);
            if (token == "[L2-ACTIVE]" || token == "[L2-SHADOW]")
                return CyberpunkTheme.Attr(Color.BrightMagenta, rowBg);
            if (token == "[MS-FRIEND]" || token == "[3RD-PARTY]")
                return CyberpunkTheme.Attr(Color.BrightGreen, rowBg);
            if (token == "[UNKNOWN]")
                return CyberpunkTheme.Attr(Color.BrightYellow, rowBg);

            // Идентификатор правила детекта [PROC_...], [MEM_...], [NET_...] и т.п.
            if (token.Length > 4 && token.Contains('_') && token == token.ToUpperInvariant())
            {
                Color fg = string.Equals(raw.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase)
                    ? Color.BrightRed
                    : Color.BrightYellow;
                return CyberpunkTheme.Attr(fg, rowBg);
            }

            return fallback;
        }

        private static bool IsPidTokenAt(string text, int pos, int len, out int tokenLen)
        {
            const string prefix = "(PID: ";
            if (pos + prefix.Length < len &&
                text.AsSpan(pos, prefix.Length).SequenceEqual(prefix.AsSpan()))
            {
                int end = text.IndexOf(')', pos + prefix.Length);
                if (end > pos && end < len)
                {
                    tokenLen = end - pos + 1;
                    return true;
                }
            }
            tokenLen = 0;
            return false;
        }

        private static bool IsIncidentIdAt(string text, int pos, int len, out int tokenLen)
        {
            // Формат IncidentId: YYYYMMDD_HHMMSS_xxxxxx (22 символа)
            const int idLength = 22;
            if (pos + idLength <= len &&
                (pos == 0 || !char.IsLetterOrDigit(text[pos - 1])) &&
                (pos + idLength == len || !char.IsLetterOrDigit(text[pos + idLength])))
            {
                ReadOnlySpan<char> span = text.AsSpan(pos, idLength);
                if (span[8] == '_' && span[15] == '_' &&
                    AllDigits(span[..8]) &&
                    AllDigits(span.Slice(9, 6)) &&
                    AllHex(span.Slice(16, 6)))
                {
                    tokenLen = idLength;
                    return true;
                }
            }
            tokenLen = 0;
            return false;
        }

        private static bool IsProbabilityTokenAt(string text, int pos, int len, out int tokenLen, out Color color)
        {
            // Примеры: p=0,485 (LOW) / p=0.912 (HIGH)
            if (pos + 6 < len && text[pos] == 'p' && text[pos + 1] == '=')
            {
                int endParen = text.IndexOf(')', pos + 2);
                if (endParen > pos && endParen < len && endParen - pos <= 20)
                {
                    string slice = text.Substring(pos, endParen - pos + 1);
                    if (slice.EndsWith("(LOW)", StringComparison.Ordinal))
                    {
                        color = Color.BrightGreen;
                        tokenLen = slice.Length;
                        return true;
                    }
                    if (slice.EndsWith("(MEDIUM)", StringComparison.Ordinal))
                    {
                        color = Color.BrightYellow;
                        tokenLen = slice.Length;
                        return true;
                    }
                    if (slice.EndsWith("(HIGH)", StringComparison.Ordinal))
                    {
                        color = Color.BrightRed;
                        tokenLen = slice.Length;
                        return true;
                    }
                }
            }
            tokenLen = 0;
            color = Color.Gray;
            return false;
        }

        private static Attribute AdjustForSelection(Attribute original, Color rowBg, bool isSelected)
        {
            if (!isSelected)
                return original;

            Color fg = original.Foreground;
            if (fg == rowBg || fg == Color.DarkGray || fg == Color.Gray)
                fg = Color.White;
            return CyberpunkTheme.Attr(fg, rowBg);
        }

        private static bool AllDigits(ReadOnlySpan<char> s)
        {
            foreach (char c in s)
                if (!char.IsDigit(c)) return false;
            return true;
        }

        private static bool AllHex(ReadOnlySpan<char> s)
        {
            foreach (char c in s)
                if (!Uri.IsHexDigit(c)) return false;
            return true;
        }
    }
}
