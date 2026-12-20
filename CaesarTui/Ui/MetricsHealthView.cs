using System;
using System.Collections.Generic;
using CaesarTui.Ipc;
using Terminal.Gui;
using Attribute = Terminal.Gui.Attribute;

namespace CaesarTui.Ui
{
    /// <summary>
    /// Компактный дашборд метрик на чёрном фоне со спарклайном событий/сек и цветными индикаторами здоровья очередей/кэша.
    /// </summary>
    internal sealed class MetricsHealthView : View
    {
        private const int MaxRateSamples = 20;
        private static readonly char[] SparkChars = { '_', '░', '▒', '▄', '▓', '█' };

        private readonly Queue<double> _rateHistory = new(MaxRateSamples);
        private long _prevEventsReceived = -1;
        private DateTime _prevSampleUtc = DateTime.MinValue;
        private double _currentRatePerSec;

        private SensorStatusDto? _status;
        private SensorMetricsDto? _metrics;
        private bool _cyberMode;

        public bool CyberMode
        {
            get => _cyberMode;
            set
            {
                _cyberMode = value;
                SetNeedsDisplay();
            }
        }

        public void UpdateTelemetry(SensorStatusDto? status, SensorMetricsDto? metrics)
        {
            _status = status;
            _metrics = metrics;

            if (metrics != null)
            {
                DateTime now = DateTime.UtcNow;
                if (_prevEventsReceived >= 0 && metrics.EventsReceived >= _prevEventsReceived && _prevSampleUtc != DateTime.MinValue)
                {
                    double dt = Math.Max(0.25, (now - _prevSampleUtc).TotalSeconds);
                    _currentRatePerSec = (metrics.EventsReceived - _prevEventsReceived) / dt;
                    if (_rateHistory.Count >= MaxRateSamples)
                        _rateHistory.Dequeue();
                    _rateHistory.Enqueue(_currentRatePerSec);
                }
                else if (metrics.EventsReceived < _prevEventsReceived)
                {
                    // Сенсор был перезапущен — сбрасываем историю дельт.
                    _rateHistory.Clear();
                    _currentRatePerSec = 0;
                }

                _prevEventsReceived = metrics.EventsReceived;
                _prevSampleUtc = now;
            }

            SetNeedsDisplay();
        }

        public override void Redraw(Rect bounds)
        {
            int width = Math.Max(1, bounds.Width);
            Driver.SetAttribute(CyberpunkTheme.Attr(Color.Gray, Color.Black));
            Clear();

            if (_metrics == null || _status == null)
            {
                DrawLine(0, width, " Waiting for CaesarEDR telemetry...", CyberpunkTheme.Attr(Color.DarkGray, Color.Black));
                return;
            }

            SensorMetricsDto m = _metrics;
            SensorStatusDto st = _status;

            Attribute labelAttr = CyberpunkTheme.Attr(_cyberMode ? Color.Cyan : Color.Gray, Color.Black);
            Attribute valueAttr = CyberpunkTheme.Attr(Color.White, Color.Black);
            Attribute dimAttr = CyberpunkTheme.Attr(Color.DarkGray, Color.Black);

            // 1. Events + instant rate
            DrawKeyVal(0, width, " Events:  ", $"{m.EventsReceived:N0} recv / {m.EventsProcessed:N0} proc ({_currentRatePerSec:F1}/s)", labelAttr, valueAttr);

            // 2. Sparkline row
            DrawSparklineRow(1, width, labelAttr, dimAttr);

            // 3. Dropped / ParseErr / Tracked
            Color dropColor = (m.EventsDropped > 0 || m.ParseErrors > 0) ? Color.BrightRed : Color.BrightGreen;
            DrawLineSegments(2, width,
                (" Dropped: ", labelAttr),
                ($"{m.EventsDropped:N0}", CyberpunkTheme.Attr(dropColor, Color.Black)),
                (" | ParseErr: ", labelAttr),
                ($"{m.ParseErrors}", CyberpunkTheme.Attr(m.ParseErrors > 0 ? Color.BrightRed : Color.White, Color.Black)),
                ($" | Tracked: {m.TrackedProcesses}", labelAttr));

            // 4. Queues bars
            DrawQueuesRow(3, width, m, labelAttr);

            // 5. Cache bar
            DrawCacheRow(4, width, m, labelAttr);

            // 6. SQLite
            DrawKeyVal(5, width, " SQLite:  ", $"{m.TotalDbIncidents} rows (new={m.IncidentsRecorded}, coal={m.IncidentsCoalesced})", labelAttr, valueAttr);

            // 7. LLM L3
            Color llmFailColor = m.EnrichmentFailed > 0 ? Color.BrightYellow : Color.BrightGreen;
            DrawLineSegments(6, width,
                (" LLM L3:  ", labelAttr),
                ($"ok={m.EnrichmentCompleted}", CyberpunkTheme.Attr(Color.BrightGreen, Color.Black)),
                (" | ", dimAttr),
                ($"fail={m.EnrichmentFailed}", CyberpunkTheme.Attr(llmFailColor, Color.Black)),
                (" | ", dimAttr),
                ($"skip={m.EnrichmentSkippedPolicy}", valueAttr));

            // 8. Allowlist / Subscribers
            DrawKeyVal(7, width, " Policy:  ", $"Allowlist={st.AllowlistCount} | LiveClients={st.LiveSubscribers}", labelAttr, valueAttr);
        }

        private void DrawSparklineRow(int row, int width, Attribute labelAttr, Attribute dimAttr)
        {
            int col = 0;
            col += DrawSegment(col, row, width, " Rate:    ", labelAttr);

            double peak = 5.0;
            foreach (double r in _rateHistory)
                if (r > peak) peak = r;

            int pad = MaxRateSamples - _rateHistory.Count;
            for (int i = 0; i < pad && col < width; i++)
                col += DrawSegment(col, row, width, "_", dimAttr);

            foreach (double r in _rateHistory)
            {
                if (col >= width) break;
                double ratio = Math.Clamp(r / peak, 0.0, 1.0);
                int idx = Math.Clamp((int)Math.Round(ratio * (SparkChars.Length - 1)), 0, SparkChars.Length - 1);
                Color barColor = ratio >= 0.80
                    ? Color.BrightRed
                    : (ratio >= 0.45 ? Color.BrightYellow : (_cyberMode ? Color.BrightMagenta : Color.BrightGreen));
                col += DrawSegment(col, row, width, SparkChars[idx].ToString(), CyberpunkTheme.Attr(barColor, Color.Black));
            }

            DrawSegment(col, row, width, $" pk {peak:F0}/s", dimAttr);
        }

        private void DrawQueuesRow(int row, int width, SensorMetricsDto m, Attribute labelAttr)
        {
            string evtBar = BuildBar(Math.Min(1.0, m.EventQueueDepth / 256.0), 6);
            string llmBar = BuildBar(Math.Min(1.0, m.EnrichmentQueueDepth / 32.0), 6);
            Color evtColor = m.EventQueueDepth > 128 ? Color.BrightRed : (m.EventQueueDepth > 32 ? Color.BrightYellow : Color.BrightCyan);
            Color llmColor = m.EnrichmentQueueDepth > 16 ? Color.BrightRed : (m.EnrichmentQueueDepth > 4 ? Color.BrightYellow : Color.BrightCyan);

            DrawLineSegments(row, width,
                (" Queues:  ", labelAttr),
                ("evt ", labelAttr),
                ($"[{evtBar}] {m.EventQueueDepth}", CyberpunkTheme.Attr(evtColor, Color.Black)),
                ("  llm ", labelAttr),
                ($"[{llmBar}] {m.EnrichmentQueueDepth}", CyberpunkTheme.Attr(llmColor, Color.Black)));
        }

        private void DrawCacheRow(int row, int width, SensorMetricsDto m, Attribute labelAttr)
        {
            long totalCache = m.CacheHits + m.CacheMisses;
            double hitRate = totalCache > 0 ? (m.CacheHits * 100.0 / totalCache) : 0.0;
            string bar = BuildBar(hitRate / 100.0, 8);
            Color barColor = hitRate >= 85.0 ? Color.BrightGreen : (hitRate >= 60.0 ? Color.BrightYellow : Color.BrightRed);

            DrawLineSegments(row, width,
                (" Cache:   ", labelAttr),
                ($"[{bar}]", CyberpunkTheme.Attr(barColor, Color.Black)),
                ($" {hitRate:F1}% ({m.CacheEntries} ent, ev={m.CacheEvictions})", CyberpunkTheme.Attr(Color.White, Color.Black)));
        }

        private static string BuildBar(double ratio, int cells)
        {
            int filled = Math.Clamp((int)Math.Round(ratio * cells), 0, cells);
            return new string('█', filled) + new string('░', cells - filled);
        }

        private void DrawKeyVal(int row, int width, string key, string val, Attribute keyAttr, Attribute valAttr)
        {
            DrawLineSegments(row, width, (key, keyAttr), (val, valAttr));
        }

        private void DrawLine(int row, int width, string text, Attribute attr)
        {
            DrawSegment(0, row, width, text, attr);
        }

        private void DrawLineSegments(int row, int width, params (string Text, Attribute Attr)[] segments)
        {
            int col = 0;
            foreach (var seg in segments)
            {
                if (col >= width) break;
                col += DrawSegment(col, row, width, seg.Text, seg.Attr);
            }
        }

        private int DrawSegment(int col, int row, int width, string text, Attribute attr)
        {
            if (row < 0 || row >= Bounds.Height || col >= width || string.IsNullOrEmpty(text))
                return 0;

            int take = Math.Min(text.Length, width - col);
            Driver.SetAttribute(attr);
            Move(col, row);
            Driver.AddStr(take == text.Length ? text : text.Substring(0, take));
            return take;
        }
    }
}
