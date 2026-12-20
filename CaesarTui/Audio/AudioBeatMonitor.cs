using System;
using System.Threading;
using NAudio.Wave;

namespace CaesarTui.Audio
{
    /// <summary>
    /// Лёгкий WASAPI Loopback монитор аудио-выхода Windows (браузер, плеер, любые приложения).
    /// Использует time-scaled dual-EMA детектор атаки (kick/snare onset) и AGC-нормализацию спектра,
    /// поэтому стабильно считывает бит на любой громкости и размере аудио-буфера.
    /// Живёт исключительно в UI-процессе CaesarTui и не влияет на ядро EDR.
    /// </summary>
    internal sealed class AudioBeatMonitor : IDisposable
    {
        private const float MusicRmsThreshold = 0.0035f;
        private const double MinBassEnergyFloor = 1e-7;
        private static readonly TimeSpan EngageDuration = TimeSpan.FromMilliseconds(250);
        private static readonly TimeSpan SilenceHoldDuration = TimeSpan.FromSeconds(2.0);
        private static readonly TimeSpan BeatPulseDuration = TimeSpan.FromMilliseconds(210);
        private static readonly TimeSpan BeatCooldown = TimeSpan.FromMilliseconds(140);
        private static readonly TimeSpan ReattachInterval = TimeSpan.FromSeconds(3);

        private readonly object _captureLock = new();
        private WasapiLoopbackCapture? _capture;
        private Timer? _reattachTimer;

        private int _sampleRate = 48000;
        private float _lpBassState;
        private float _lpMidState;
        private float _lpBassAlpha = 0.025f;
        private float _lpMidAlpha = 0.16f;

        private double _fastBassEnergy;
        private double _slowBassEnergy = 1e-5;
        private double _bassDev = 1e-5;
        private double _prevBassEnergy;
        private double _prevMidEnergy;
        private float _agcPeak = 0.08f;

        private int _channels = 2;
        private int _bitsPerSample = 32;
        private WaveFormatEncoding _encoding = WaveFormatEncoding.IeeeFloat;

        private readonly object _spectrumLock = new();
        private readonly float[] _smoothedBands = new float[10];

        private long _activeSoundStartedTicks;
        private long _lastSoundTicks;
        private long _lastBeatTicks;
        private long _beatPulseUntilTicks;

        private volatile bool _enabled = true;
        private volatile bool _isMusicPlaying;
        private volatile bool _disposed;

        public bool IsEnabled
        {
            get => _enabled;
            set
            {
                _enabled = value;
                if (value)
                    EnsureStarted();
                else
                    StopCapture();
            }
        }

        public bool IsMusicPlaying => _enabled && _isMusicPlaying;

        public bool IsBeatPulseActive =>
            _enabled && _isMusicPlaying && DateTime.UtcNow.Ticks <= Interlocked.Read(ref _beatPulseUntilTicks);

        public void CopySpectrumBands(float[] destination)
        {
            if (destination == null || destination.Length == 0)
                return;

            if (!IsMusicPlaying)
            {
                Array.Clear(destination, 0, destination.Length);
                return;
            }

            lock (_spectrumLock)
            {
                int count = Math.Min(destination.Length, _smoothedBands.Length);
                for (int i = 0; i < count; i++)
                    destination[i] = _smoothedBands[i];
                for (int i = count; i < destination.Length; i++)
                    destination[i] = 0f;
            }
        }

        public void Start()
        {
            if (_disposed)
                return;

            _reattachTimer ??= new Timer(_ => EnsureStartedIfNeeded(), null, TimeSpan.FromSeconds(3), ReattachInterval);
            if (_enabled)
                EnsureStarted();
        }

        private void EnsureStartedIfNeeded()
        {
            if (_disposed || !_enabled)
                return;

            long nowTicks = DateTime.UtcNow.Ticks;
            if (_isMusicPlaying && (nowTicks - Interlocked.Read(ref _lastSoundTicks)) > SilenceHoldDuration.Ticks)
            {
                _isMusicPlaying = false;
                Interlocked.Exchange(ref _activeSoundStartedTicks, 0);
            }

            lock (_captureLock)
            {
                if (_capture == null)
                    StartCaptureLocked();
            }
        }

        private void EnsureStarted()
        {
            if (_disposed || !_enabled)
                return;

            lock (_captureLock)
            {
                if (_capture == null)
                    StartCaptureLocked();
            }
        }

        private void StartCaptureLocked()
        {
            try
            {
                var capture = new WasapiLoopbackCapture();
                WaveFormat fmt = capture.WaveFormat;
                _sampleRate = Math.Max(8000, fmt.SampleRate);
                _channels = Math.Max(1, fmt.Channels);
                _bitsPerSample = fmt.BitsPerSample;
                _encoding = fmt.Encoding;

                // Однополюсные IIR-фильтры: бас/кик (<= 180 Гц) и середина (180..1800 Гц).
                double dt = 1.0 / _sampleRate;
                double rcBass = 1.0 / (2.0 * Math.PI * 180.0);
                double rcMid = 1.0 / (2.0 * Math.PI * 1800.0);
                _lpBassAlpha = (float)(dt / (rcBass + dt));
                _lpMidAlpha = (float)(dt / (rcMid + dt));
                _lpBassState = 0f;
                _lpMidState = 0f;

                _fastBassEnergy = 0;
                _slowBassEnergy = 1e-5;
                _bassDev = 1e-5;
                _prevBassEnergy = 0;
                _prevMidEnergy = 0;
                _agcPeak = 0.08f;

                capture.DataAvailable += OnDataAvailable;
                capture.RecordingStopped += OnRecordingStopped;
                capture.StartRecording();
                _capture = capture;
            }
            catch
            {
                // На беззвучной/виртуальной системе без аудиоустройства работаем тихо без ошибок.
                _isMusicPlaying = false;
            }
        }

        private void StopCapture()
        {
            _isMusicPlaying = false;
            Interlocked.Exchange(ref _activeSoundStartedTicks, 0);
            Interlocked.Exchange(ref _beatPulseUntilTicks, 0);
            lock (_spectrumLock)
            {
                Array.Clear(_smoothedBands, 0, _smoothedBands.Length);
            }

            WasapiLoopbackCapture? old;
            lock (_captureLock)
            {
                old = _capture;
                _capture = null;
            }

            if (old != null)
            {
                try { old.DataAvailable -= OnDataAvailable; } catch { }
                try { old.RecordingStopped -= OnRecordingStopped; } catch { }
                try { old.StopRecording(); } catch { }
                try { old.Dispose(); } catch { }
            }
        }

        private void OnRecordingStopped(object? sender, StoppedEventArgs e)
        {
            lock (_captureLock)
            {
                if (ReferenceEquals(_capture, sender))
                {
                    try { _capture?.Dispose(); } catch { }
                    _capture = null;
                }
            }
            _isMusicPlaying = false;
        }

        private void OnDataAvailable(object? sender, WaveInEventArgs e)
        {
            if (!_enabled || _disposed || e.BytesRecorded <= 0)
                return;

            int bytesPerSample = Math.Max(1, _bitsPerSample / 8);
            int frameSize = bytesPerSample * _channels;
            int frames = e.BytesRecorded / frameSize;
            if (frames <= 0)
                return;

            double sumSq = 0.0;
            double bassSq = 0.0;
            double midSq = 0.0;
            double highSq = 0.0;
            float lpBass = _lpBassState;
            float lpMid = _lpMidState;
            float alphaBass = _lpBassAlpha;
            float alphaMid = _lpMidAlpha;

            for (int i = 0; i < frames; i++)
            {
                int frameOffset = i * frameSize;
                float mono = ReadMonoSample(e.Buffer, frameOffset, bytesPerSample);
                sumSq += mono * mono;

                lpBass += alphaBass * (mono - lpBass);
                lpMid += alphaMid * (mono - lpMid);
                float mid = lpMid - lpBass;
                float high = mono - lpMid;

                bassSq += lpBass * lpBass;
                midSq += mid * mid;
                highSq += high * high;
            }

            _lpBassState = lpBass;
            _lpMidState = lpMid;

            float rms = (float)Math.Sqrt(sumSq / frames);
            double bassEnergy = bassSq / frames;
            double midEnergy = midSq / frames;
            double dtSec = Math.Clamp(frames / (double)_sampleRate, 0.002, 0.25);
            long nowTicks = DateTime.UtcNow.Ticks;

            if (rms >= MusicRmsThreshold)
            {
                Interlocked.Exchange(ref _lastSoundTicks, nowTicks);
                long started = Interlocked.Read(ref _activeSoundStartedTicks);
                if (started == 0)
                {
                    Interlocked.CompareExchange(ref _activeSoundStartedTicks, nowTicks, 0);
                }
                else if (!_isMusicPlaying && (nowTicks - started) >= EngageDuration.Ticks)
                {
                    _isMusicPlaying = true;
                }
            }
            else if (_isMusicPlaying && (nowTicks - Interlocked.Read(ref _lastSoundTicks)) > SilenceHoldDuration.Ticks)
            {
                _isMusicPlaying = false;
                Interlocked.Exchange(ref _activeSoundStartedTicks, 0);
            }

            // Time-scaled dual-EMA + spectral flux детектор атаки (не зависит от громкости Windows и размера буфера).
            double fastAlpha = 1.0 - Math.Exp(-dtSec / 0.030);
            double slowAlpha = 1.0 - Math.Exp(-dtSec / 0.650);

            _fastBassEnergy += fastAlpha * (bassEnergy - _fastBassEnergy);
            double bassDiff = Math.Max(0.0, _fastBassEnergy - _slowBassEnergy);
            double bassFlux = Math.Max(0.0, bassEnergy - _prevBassEnergy);
            double midFlux = Math.Max(0.0, midEnergy - _prevMidEnergy);

            bool isBassHit =
                _fastBassEnergy > MinBassEnergyFloor &&
                _fastBassEnergy > _slowBassEnergy * 1.28 &&
                (bassDiff > _bassDev * 1.05 || bassFlux > _slowBassEnergy * 0.45);

            bool isPunchyTransient =
                bassEnergy > MinBassEnergyFloor &&
                (bassFlux + midFlux * 0.45) > Math.Max(_slowBassEnergy * 0.90, _bassDev * 2.2);

            _slowBassEnergy += slowAlpha * (bassEnergy - _slowBassEnergy);
            _bassDev += slowAlpha * (Math.Abs(bassEnergy - _slowBassEnergy) - _bassDev);
            _prevBassEnergy = bassEnergy;
            _prevMidEnergy = midEnergy;

            if (_isMusicPlaying &&
                (isBassHit || isPunchyTransient) &&
                (nowTicks - Interlocked.Read(ref _lastBeatTicks)) >= BeatCooldown.Ticks)
            {
                Interlocked.Exchange(ref _lastBeatTicks, nowTicks);
                Interlocked.Exchange(ref _beatPulseUntilTicks, nowTicks + BeatPulseDuration.Ticks);
            }

            float rawBass = (float)Math.Sqrt(bassEnergy);
            float rawMid = (float)Math.Sqrt(midEnergy);
            float rawHigh = (float)Math.Sqrt(highSq / frames);
            UpdateSpectrumBands(rms, rawBass, rawMid, rawHigh, dtSec, nowTicks);
        }

        private void UpdateSpectrumBands(float rms, float rawBass, float rawMid, float rawHigh, double dtSec, long nowTicks)
        {
            // AGC-нормализация по скользящему пику, чтобы шкала жила в диапазоне [0..1] на любой громкости.
            float instantPeak = Math.Max(rawBass, Math.Max(rawMid * 1.15f, rawHigh * 1.35f));
            float agcDecay = (float)Math.Exp(-dtSec / 1.8);
            _agcPeak = Math.Max(0.015f, Math.Max(instantPeak, _agcPeak * agcDecay));

            float bassLevel = CompressLevel(rawBass / _agcPeak);
            float midLevel = CompressLevel((rawMid * 1.15f) / _agcPeak);
            float highLevel = CompressLevel((rawHigh * 1.45f) / _agcPeak);
            float rmsNorm = CompressLevel(rms / _agcPeak);

            bool beatActive = nowTicks <= Interlocked.Read(ref _beatPulseUntilTicks);
            float beatBoost = beatActive ? 0.18f : 0f;

            float[] targets =
            {
                Math.Clamp(bassLevel * 1.05f + beatBoost, 0f, 1f),
                Math.Clamp(bassLevel * 0.92f + beatBoost * 0.7f, 0f, 1f),
                Math.Clamp(bassLevel * 0.65f + midLevel * 0.35f + beatBoost * 0.4f, 0f, 1f),
                Math.Clamp(bassLevel * 0.35f + midLevel * 0.65f, 0f, 1f),
                Math.Clamp(midLevel * 0.95f, 0f, 1f),
                Math.Clamp(midLevel * 0.78f + rmsNorm * 0.22f, 0f, 1f),
                Math.Clamp(midLevel * 0.50f + highLevel * 0.50f, 0f, 1f),
                Math.Clamp(midLevel * 0.25f + highLevel * 0.75f, 0f, 1f),
                Math.Clamp(highLevel * 0.95f, 0f, 1f),
                Math.Clamp(highLevel * 0.80f + beatBoost * 0.25f, 0f, 1f)
            };

            float attackAlpha = (float)(1.0 - Math.Exp(-dtSec / 0.025));
            float decayAlpha = (float)(1.0 - Math.Exp(-dtSec / 0.140));

            lock (_spectrumLock)
            {
                for (int i = 0; i < _smoothedBands.Length; i++)
                {
                    float prev = _smoothedBands[i];
                    float target = targets[i];
                    float alpha = target >= prev ? attackAlpha : decayAlpha;
                    _smoothedBands[i] = prev + alpha * (target - prev);
                }
            }
        }

        private static float CompressLevel(float x)
        {
            float clamped = Math.Clamp(x, 0f, 1.35f);
            return Math.Clamp(MathF.Pow(clamped, 0.78f) * 0.92f, 0f, 1f);
        }

        private float ReadMonoSample(byte[] buffer, int frameOffset, int bytesPerSample)
        {
            if (_encoding == WaveFormatEncoding.IeeeFloat && bytesPerSample == 4)
            {
                float sum = 0f;
                for (int ch = 0; ch < _channels; ch++)
                {
                    sum += BitConverter.ToSingle(buffer, frameOffset + (ch * 4));
                }
                return sum / _channels;
            }

            if (bytesPerSample == 2)
            {
                float sum = 0f;
                for (int ch = 0; ch < _channels; ch++)
                {
                    sum += BitConverter.ToInt16(buffer, frameOffset + (ch * 2)) / 32768f;
                }
                return sum / _channels;
            }

            return 0f;
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            _reattachTimer?.Dispose();
            _reattachTimer = null;
            StopCapture();
        }
    }
}
