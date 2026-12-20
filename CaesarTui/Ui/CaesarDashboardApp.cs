using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using CaesarTui.Audio;
using CaesarTui.Ipc;
using Terminal.Gui;

namespace CaesarTui.Ui
{
    internal enum LiveFilterMode
    {
        All = 0,
        Alerts = 1,
        Critical = 2
    }

    internal enum ActiveTab
    {
        Live = 0,
        Approvals = 1,
        Incidents = 2,
        Chat = 3,
        Allowlist = 4
    }

    internal sealed class CaesarDashboardApp : IDisposable
    {
        private const int MaxLiveBuffer = 400;

        private readonly CaesarIpcClient _ipc = new();
        private readonly AudioBeatMonitor _audioMonitor = new();
        private readonly CancellationTokenSource _appCts = new();
        private readonly Random _rng = new();
        private readonly object _liveLock = new();
        private readonly List<LiveEventDto> _liveEvents = new(MaxLiveBuffer);
        private readonly float[] _eqBands = new float[10];
        private string _lastCatSignature = "";
        private static readonly Regex IncidentIdRegex = new(@"\b(\d{8}_\d{6}_[0-9a-fA-F]{6})\b", RegexOptions.Compiled);

        private bool _cyberMode;
        private int _breachTransitionFrames;
        private ActiveTab _activeTab = ActiveTab.Live;
        private LiveFilterMode _filterMode = LiveFilterMode.All;
        private bool _isPaused;
        private string _searchQuery = "";

        private bool _pipeConnected;
        private string _pipeStatusText = "Connecting...";
        private SensorStatusDto? _lastStatus;
        private SensorMetricsDto? _lastMetrics;
        private List<PendingApprovalDto> _approvals = new();
        private List<IncidentSummaryDto> _incidents = new();
        private List<AllowEntryDto> _allowlist = new();

        private static readonly TimeSpan CriticalBannerDisplayTtl = TimeSpan.FromMinutes(2);

        private string _activeChatSessionId = "";
        private string _activeChatIncidentId = "";
        private bool _chatBusy;
        private DateTime _lastCriticalAtUtc = DateTime.MinValue;
        private DateTime _alarmClearedAtUtc = DateTime.MinValue;
        private string _latestCriticalIncidentId = "";
        private string _latestCriticalLabel = "";
        private string _latestAnyIncidentId = "";
        private string _selectedLiveIncidentId = "";
        private bool _showRawPassportJson = true;
        private int _pollInFlight;
        private int _animTick;
        private string _flashNotice = "";
        private DateTime _flashExpiresUtc = DateTime.MinValue;

        private bool IsRecentCriticalActive =>
            _lastCriticalAtUtc != DateTime.MinValue &&
            _lastCriticalAtUtc > _alarmClearedAtUtc &&
            (DateTime.UtcNow - _lastCriticalAtUtc) <= CriticalBannerDisplayTtl;

        // UI Controls
        private Toplevel _top = null!;
        private Label _headerLabel = null!;
        private Label _footerLabel = null!;
        private Button _btnLive = null!;
        private Button _btnApprovals = null!;
        private Button _btnIncidents = null!;
        private Button _btnChat = null!;
        private Button _btnAllowlist = null!;
        private View _contentHost = null!;

        private View _tabLive = null!;
        private FrameView _liveStreamFrame = null!;
        private LiveStreamView _liveStreamView = null!;
        private Button _btnFilterAll = null!;
        private Button _btnFilterAlerts = null!;
        private Button _btnFilterCrit = null!;
        private Button _btnPause = null!;
        private Button _btnOpenLiveIncident = null!;
        private Label _liveHintLabel = null!;
        private TextField _searchField = null!;
        private FrameView _metricsFrame = null!;
        private MetricsHealthView _metricsView = null!;
        private FrameView _catFrame = null!;
        private Label _catLabel = null!;

        private View _tabApprovals = null!;
        private ListView _approvalsList = null!;
        private TextView _approvalDetailView = null!;
        private int _selectedApprovalIdx = -1;

        private View _tabIncidents = null!;
        private ListView _incidentsList = null!;
        private TextView _incidentPassportView = null!;
        private Button _btnTogglePassportRaw = null!;
        private int _selectedIncidentIdx = -1;
        private string _lastLoadedPassportRawJson = "";

        private View _tabChat = null!;
        private Label _chatCatBadge = null!;
        private Label _chatHeaderLabel = null!;
        private TextView _chatHistoryView = null!;
        private TextField _chatInputField = null!;
        private Button _chatSendButton = null!;

        private View _tabAllowlist = null!;
        private ListView _allowlistList = null!;
        private Label _allowlistDetailLabel = null!;
        private int _selectedAllowIdx = -1;

        public CaesarDashboardApp(bool startCyberpsychosis)
        {
            _cyberMode = startCyberpsychosis;
        }

        public void Run()
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }

            Application.Init();
            try
            {
                BuildUi();
                ApplyTheme();

                _ = Task.Run(() => _ipc.SubscribeLiveLoopAsync(
                    replayCount: 60,
                    onEvent: HandleLiveEvent,
                    onConnectionChanged: HandleConnectionChanged,
                    ct: _appCts.Token));

                Application.MainLoop.AddTimeout(TimeSpan.FromSeconds(2), _ =>
                {
                    TriggerBackgroundPoll();
                    return !_appCts.IsCancellationRequested;
                });

                Application.MainLoop.AddTimeout(TimeSpan.FromMilliseconds(100), _ =>
                {
                    OnAnimationTick();
                    return !_appCts.IsCancellationRequested;
                });

                _audioMonitor.Start();
                TriggerBackgroundPoll();
                Application.Run(_top);
            }
            finally
            {
                _appCts.Cancel();
                _audioMonitor.Dispose();
                if (!string.IsNullOrEmpty(_activeChatSessionId))
                {
                    _ipc.CloseChatAsync(_activeChatSessionId).GetAwaiter().GetResult();
                }
                Application.Shutdown();
            }
        }

        private void BuildUi()
        {
            _top = Application.Top;
            _top.KeyPress += OnGlobalKeyPress;

            _headerLabel = new Label
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = 1,
                Text = " CAESAR-EDR // CONNECTING..."
            };

            var navBar = new View
            {
                X = 0,
                Y = 1,
                Width = Dim.Fill(),
                Height = 1
            };

            _btnLive = new Button("F1 Live") { X = 1, Y = 0 };
            _btnLive.Clicked += () => SwitchTab(ActiveTab.Live);

            _btnApprovals = new Button("F2 Approvals (0)") { X = Pos.Right(_btnLive) + 1, Y = 0 };
            _btnApprovals.Clicked += () => SwitchTab(ActiveTab.Approvals);

            _btnIncidents = new Button("F3 Incidents") { X = Pos.Right(_btnApprovals) + 1, Y = 0 };
            _btnIncidents.Clicked += () => SwitchTab(ActiveTab.Incidents);

            _btnChat = new Button("F4 SOC Chat") { X = Pos.Right(_btnIncidents) + 1, Y = 0 };
            _btnChat.Clicked += () => SwitchTab(ActiveTab.Chat);

            _btnAllowlist = new Button("F5 Allowlist") { X = Pos.Right(_btnChat) + 1, Y = 0 };
            _btnAllowlist.Clicked += () => SwitchTab(ActiveTab.Allowlist);

            var btnIsolate = new Button("I Isolate") { X = Pos.Right(_btnAllowlist) + 2, Y = 0 };
            btnIsolate.Clicked += ShowHostIsolationDialog;

            var btnMeow = new Button("M Meow") { X = Pos.Right(btnIsolate) + 1, Y = 0 };
            btnMeow.Clicked += ShowMeowDialog;

            var btnAbout = new Button("? About") { X = Pos.Right(btnMeow) + 1, Y = 0 };
            btnAbout.Clicked += ShowAboutDialog;

            var btnQuit = new Button("Q Quit") { X = Pos.Right(btnAbout) + 1, Y = 0 };
            btnQuit.Clicked += () => Application.RequestStop();

            navBar.Add(_btnLive, _btnApprovals, _btnIncidents, _btnChat, _btnAllowlist, btnIsolate, btnMeow, btnAbout, btnQuit);

            _contentHost = new View
            {
                X = 0,
                Y = 2,
                Width = Dim.Fill(),
                Height = Dim.Fill(1)
            };

            _footerLabel = new Label
            {
                X = 0,
                Y = Pos.AnchorEnd(1),
                Width = Dim.Fill(),
                Height = 1,
                Text = ""
            };

            BuildLiveTab();
            BuildApprovalsTab();
            BuildIncidentsTab();
            BuildChatTab();
            BuildAllowlistTab();

            _contentHost.Add(_tabLive, _tabApprovals, _tabIncidents, _tabChat, _tabAllowlist);
            _top.Add(_headerLabel, navBar, _contentHost, _footerLabel);

            SwitchTab(ActiveTab.Live);
            RefreshFooter();
        }

        private void BuildLiveTab()
        {
            _tabLive = new View { X = 0, Y = 0, Width = Dim.Fill(), Height = Dim.Fill() };

            _liveStreamFrame = new FrameView("LIVE STREAM (Pub/Sub)")
            {
                X = 0,
                Y = 0,
                Width = Dim.Percent(64),
                Height = Dim.Fill()
            };

            _btnFilterAll = new Button("1 All*") { X = 0, Y = 0 };
            _btnFilterAll.Clicked += () => SetLiveFilter(LiveFilterMode.All);

            _btnFilterAlerts = new Button("2 Alerts") { X = Pos.Right(_btnFilterAll) + 1, Y = 0 };
            _btnFilterAlerts.Clicked += () => SetLiveFilter(LiveFilterMode.Alerts);

            _btnFilterCrit = new Button("3 Crit") { X = Pos.Right(_btnFilterAlerts) + 1, Y = 0 };
            _btnFilterCrit.Clicked += () => SetLiveFilter(LiveFilterMode.Critical);

            _btnPause = new Button("Space: RUN") { X = Pos.Right(_btnFilterCrit) + 1, Y = 0 };
            _btnPause.Clicked += TogglePause;

            var searchLbl = new Label("Search:") { X = Pos.Right(_btnPause) + 2, Y = 0 };
            _searchField = new TextField("")
            {
                X = Pos.Right(searchLbl) + 1,
                Y = 0,
                Width = Dim.Fill()
            };
            _searchField.TextChanged += _ =>
            {
                _searchQuery = _searchField.Text?.ToString()?.Trim() ?? "";
                RenderLiveStreamText();
            };

            _liveStreamView = new LiveStreamView
            {
                X = 0,
                Y = 2,
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };
            _liveStreamView.SelectionChanged += OnLiveStreamSelectionChanged;
            _liveStreamView.LineActivated += OnLiveStreamLineActivated;

            _btnOpenLiveIncident = new Button("O: Open Latest -> F3")
            {
                X = 0,
                Y = 1
            };
            _btnOpenLiveIncident.Clicked += OpenTargetLiveIncidentInF3;

            _liveHintLabel = new Label("Click/↑↓ select | DblClick/Enter: open F3")
            {
                X = Pos.Right(_btnOpenLiveIncident) + 2,
                Y = 1,
                Width = Dim.Fill()
            };

            _liveStreamFrame.Add(_btnFilterAll, _btnFilterAlerts, _btnFilterCrit, _btnPause, searchLbl, _searchField, _btnOpenLiveIncident, _liveHintLabel, _liveStreamView);

            _metricsFrame = new FrameView("METRICS & HEALTH (2s)")
            {
                X = Pos.Right(_liveStreamFrame),
                Y = 0,
                Width = Dim.Fill(),
                Height = 10
            };

            _metricsView = new MetricsHealthView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };
            _metricsFrame.Add(_metricsView);

            _catFrame = new FrameView("GUARDIAN CAESAR")
            {
                X = Pos.Right(_liveStreamFrame),
                Y = Pos.Bottom(_metricsFrame),
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };

            _catLabel = new Label
            {
                X = 1,
                Y = 0,
                Width = Dim.Fill(1),
                Height = Dim.Fill(),
                Text = CaesarCatWidget.Render(CatMood.Offline, 0, 0, false)
            };
            _catFrame.Add(_catLabel);

            _tabLive.Add(_liveStreamFrame, _metricsFrame, _catFrame);
        }

        private void BuildApprovalsTab()
        {
            _tabApprovals = new View { X = 0, Y = 0, Width = Dim.Fill(), Height = Dim.Fill(), Visible = false };

            var leftFrame = new FrameView("PENDING APPROVALS")
            {
                X = 0,
                Y = 0,
                Width = Dim.Percent(48),
                Height = Dim.Fill()
            };

            _approvalsList = new ListView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(2),
                AllowsMarking = false
            };
            _approvalsList.SelectedItemChanged += args =>
            {
                _selectedApprovalIdx = args.Item;
                RenderSelectedApprovalDetails();
            };

            var btnRefresh = new Button("Refresh") { X = 0, Y = Pos.AnchorEnd(1) };
            btnRefresh.Clicked += TriggerBackgroundPoll;
            leftFrame.Add(_approvalsList, btnRefresh);

            var rightFrame = new FrameView("SELECTED INCIDENT DOSSIER")
            {
                X = Pos.Right(leftFrame),
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };

            _approvalDetailView = new TextView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(3),
                ReadOnly = true,
                WordWrap = true,
                Text = "Нет ожидающих решений оператора."
            };

            var btnKill = new Button("Kill + Quarantine")
            {
                X = 0,
                Y = Pos.AnchorEnd(2),
                ColorScheme = CyberpunkTheme.CreateDangerButtonScheme()
            };
            btnKill.Clicked += () => ExecuteResolveSelected(kill: true);

            var btnResume = new Button("Resume")
            {
                X = Pos.Right(btnKill) + 1,
                Y = Pos.AnchorEnd(2),
                ColorScheme = CyberpunkTheme.CreateSafeButtonScheme()
            };
            btnResume.Clicked += () => ExecuteResolveSelected(kill: false);

            var btnAllow = new Button("Allowlist") { X = Pos.Right(btnResume) + 1, Y = Pos.AnchorEnd(2) };
            btnAllow.Clicked += () =>
            {
                if (TryGetSelectedApproval(out PendingApprovalDto? item))
                    ExecuteAllowByIncident(item!.IncidentId);
            };

            var btnOpenChat = new Button("SOC Chat") { X = 0, Y = Pos.AnchorEnd(1) };
            btnOpenChat.Clicked += () =>
            {
                if (TryGetSelectedApproval(out PendingApprovalDto? item))
                    OpenIncidentInChat(item!.IncidentId);
            };

            rightFrame.Add(_approvalDetailView, btnKill, btnResume, btnAllow, btnOpenChat);
            _tabApprovals.Add(leftFrame, rightFrame);
        }

        private void BuildIncidentsTab()
        {
            _tabIncidents = new View { X = 0, Y = 0, Width = Dim.Fill(), Height = Dim.Fill(), Visible = false };

            var leftFrame = new FrameView("RECENT INCIDENTS (SQLite)")
            {
                X = 0,
                Y = 0,
                Width = Dim.Percent(46),
                Height = Dim.Fill()
            };

            _incidentsList = new ListView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(2),
                AllowsMarking = false
            };
            _incidentsList.SelectedItemChanged += args =>
            {
                _selectedIncidentIdx = args.Item;
                LoadSelectedIncidentPassport();
            };

            var btnRefresh = new Button("Refresh List") { X = 0, Y = Pos.AnchorEnd(1) };
            btnRefresh.Clicked += () => LoadIncidentsAsync();
            leftFrame.Add(_incidentsList, btnRefresh);

            var rightFrame = new FrameView("INCIDENT PASSPORT")
            {
                X = Pos.Right(leftFrame),
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };

            _incidentPassportView = new TextView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(2),
                ReadOnly = true,
                WordWrap = true,
                Text = "Выберите инцидент слева для просмотра паспорта."
            };

            var btnChat = new Button("Open in SOC Chat") { X = 0, Y = Pos.AnchorEnd(1) };
            btnChat.Clicked += () =>
            {
                if (TryGetSelectedIncident(out IncidentSummaryDto? inc))
                    OpenIncidentInChat(inc!.IncidentId);
            };

            var btnAllow = new Button("Add to Allowlist") { X = Pos.Right(btnChat) + 2, Y = Pos.AnchorEnd(1) };
            btnAllow.Clicked += () =>
            {
                if (TryGetSelectedIncident(out IncidentSummaryDto? inc))
                    ExecuteAllowByIncident(inc!.IncidentId);
            };

            _btnTogglePassportRaw = new Button("Format: Visual+JSON") { X = Pos.Right(btnAllow) + 2, Y = Pos.AnchorEnd(1) };
            _btnTogglePassportRaw.Clicked += TogglePassportFormat;

            rightFrame.Add(_incidentPassportView, btnChat, btnAllow, _btnTogglePassportRaw);
            _tabIncidents.Add(leftFrame, rightFrame);
        }

        private void BuildChatTab()
        {
            _tabChat = new View { X = 0, Y = 0, Width = Dim.Fill(), Height = Dim.Fill(), Visible = false };

            var topBox = new FrameView("CAESAR FORENSICS // SOC CHAT (qwen3:4b)")
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = 5
            };

            _chatCatBadge = new Label
            {
                X = 0,
                Y = 0,
                Width = 22,
                Height = 2,
                Text = CaesarCatWidget.RenderMiniHeader(_cyberMode, 0)
            };

            _chatHeaderLabel = new Label
            {
                X = Pos.Right(_chatCatBadge) + 1,
                Y = 0,
                Width = Dim.Fill(18),
                Height = 2,
                Text = "Выберите инцидент в [F2] или [F3] -> Open in SOC Chat\nили нажмите кнопку [Latest Incident]."
            };

            var btnPickLatest = new Button("Latest Incident") { X = Pos.AnchorEnd(19), Y = 0 };
            btnPickLatest.Clicked += OpenLatestIncidentInChat;

            topBox.Add(_chatCatBadge, _chatHeaderLabel, btnPickLatest);

            var chatFrame = new FrameView("DIALOG")
            {
                X = 0,
                Y = Pos.Bottom(topBox),
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };

            _chatHistoryView = new TextView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(2),
                ReadOnly = true,
                WordWrap = true,
                Text = "[ЦЕЗАРЬ SOC]: Мяу, аналитик. Выбери инцидент — разберём цепочку запуска, MITRE и улики.\n"
            };

            _chatInputField = new TextField("")
            {
                X = 0,
                Y = Pos.AnchorEnd(1),
                Width = Dim.Fill(12)
            };
            _chatInputField.KeyPress += args =>
            {
                if (args.KeyEvent.Key == Key.Enter)
                {
                    args.Handled = true;
                    SendChatMessage();
                }
            };

            _chatSendButton = new Button("Send")
            {
                X = Pos.AnchorEnd(10),
                Y = Pos.AnchorEnd(1)
            };
            _chatSendButton.Clicked += SendChatMessage;

            chatFrame.Add(_chatHistoryView, _chatInputField, _chatSendButton);
            _tabChat.Add(topBox, chatFrame);
        }

        private void BuildAllowlistTab()
        {
            _tabAllowlist = new View { X = 0, Y = 0, Width = Dim.Fill(), Height = Dim.Fill(), Visible = false };

            var frame = new FrameView("OPERATOR ALLOWLIST (HMAC-SHA256, Hot-Reload)")
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill()
            };

            _allowlistList = new ListView
            {
                X = 0,
                Y = 0,
                Width = Dim.Fill(),
                Height = Dim.Fill(5),
                AllowsMarking = false
            };
            _allowlistList.SelectedItemChanged += args =>
            {
                _selectedAllowIdx = args.Item;
                RenderSelectedAllowDetails();
            };

            _allowlistDetailLabel = new Label
            {
                X = 0,
                Y = Pos.AnchorEnd(4),
                Width = Dim.Fill(),
                Height = 2,
                Text = "Список одобренных бинарников пуст."
            };

            var btnRefresh = new Button("Refresh") { X = 0, Y = Pos.AnchorEnd(1) };
            btnRefresh.Clicked += LoadAllowlistAsync;

            var btnDisallow = new Button("Disallow Selected")
            {
                X = Pos.Right(btnRefresh) + 2,
                Y = Pos.AnchorEnd(1),
                ColorScheme = CyberpunkTheme.CreateDangerButtonScheme()
            };
            btnDisallow.Clicked += DisallowSelectedAllowEntry;

            frame.Add(_allowlistList, _allowlistDetailLabel, btnRefresh, btnDisallow);
            _tabAllowlist.Add(frame);
        }

        private void OnGlobalKeyPress(View.KeyEventEventArgs args)
        {
            Key key = args.KeyEvent.Key;

            if (key == Key.F1) { args.Handled = true; SwitchTab(ActiveTab.Live); return; }
            if (key == Key.F2) { args.Handled = true; SwitchTab(ActiveTab.Approvals); return; }
            if (key == Key.F3) { args.Handled = true; SwitchTab(ActiveTab.Incidents); return; }
            if (key == Key.F4) { args.Handled = true; SwitchTab(ActiveTab.Chat); return; }
            if (key == Key.F5) { args.Handled = true; SwitchTab(ActiveTab.Allowlist); return; }

            if (key == (Key.CtrlMask | Key.P))
            {
                args.Handled = true;
                ToggleCyberpsychosis();
                return;
            }
            if (key == (Key.CtrlMask | Key.Q))
            {
                args.Handled = true;
                Application.RequestStop();
                return;
            }

            // Когда фокус в поле ввода (поиск или чат) — не перехватываем обычные символы.
            if (_top.Focused is TextField)
            {
                if (key == Key.Esc)
                {
                    args.Handled = true;
                    _liveStreamView.SetFocus();
                }
                return;
            }

            switch (key)
            {
                case Key.q:
                case Key.Q:
                    args.Handled = true;
                    Application.RequestStop();
                    break;
                case Key.Space:
                    if (_activeTab == ActiveTab.Live)
                    {
                        args.Handled = true;
                        TogglePause();
                    }
                    break;
                case Key.D1:
                    if (_activeTab == ActiveTab.Live) { args.Handled = true; SetLiveFilter(LiveFilterMode.All); }
                    break;
                case Key.D2:
                    if (_activeTab == ActiveTab.Live) { args.Handled = true; SetLiveFilter(LiveFilterMode.Alerts); }
                    break;
                case Key.D3:
                    if (_activeTab == ActiveTab.Live) { args.Handled = true; SetLiveFilter(LiveFilterMode.Critical); }
                    break;
                case (Key)'/':
                    if (_activeTab == ActiveTab.Live)
                    {
                        args.Handled = true;
                        _searchField.SetFocus();
                    }
                    break;
                case Key.i:
                case Key.I:
                    args.Handled = true;
                    ShowHostIsolationDialog();
                    break;
                case Key.m:
                case Key.M:
                    args.Handled = true;
                    ShowMeowDialog();
                    break;
                case Key.b:
                case Key.B:
                    args.Handled = true;
                    ToggleCyberpsychosis();
                    break;
                case Key.x:
                case Key.X:
                    args.Handled = true;
                    ClearAlarmBanner("Индикатор тревоги сброшен (история в SQLite сохранена).");
                    break;
                case Key.v:
                case Key.V:
                    args.Handled = true;
                    ToggleVibeMode();
                    break;
                case Key.o:
                case Key.O:
                    if (_activeTab == ActiveTab.Live)
                    {
                        args.Handled = true;
                        OpenTargetLiveIncidentInF3();
                    }
                    break;
                case (Key)'?':
                    args.Handled = true;
                    ShowAboutDialog();
                    break;
            }
        }

        private void SwitchTab(ActiveTab tab, bool autoLoadIncidents = true)
        {
            _activeTab = tab;
            _tabLive.Visible = tab == ActiveTab.Live;
            _tabApprovals.Visible = tab == ActiveTab.Approvals;
            _tabIncidents.Visible = tab == ActiveTab.Incidents;
            _tabChat.Visible = tab == ActiveTab.Chat;
            _tabAllowlist.Visible = tab == ActiveTab.Allowlist;

            UpdateNavButtonsText();

            if (tab == ActiveTab.Incidents && autoLoadIncidents) LoadIncidentsAsync();
            else if (tab == ActiveTab.Allowlist) LoadAllowlistAsync();
            else if (tab == ActiveTab.Chat) _chatInputField.SetFocus();

            RefreshFooter();
        }

        private void SetLiveFilter(LiveFilterMode mode)
        {
            _filterMode = mode;
            _btnFilterAll.Text = mode == LiveFilterMode.All ? "1 All*" : "1 All";
            _btnFilterAlerts.Text = mode == LiveFilterMode.Alerts ? "2 Alerts*" : "2 Alerts";
            _btnFilterCrit.Text = mode == LiveFilterMode.Critical ? "3 Crit*" : "3 Crit";
            RenderLiveStreamText();
        }

        private void TogglePause()
        {
            _isPaused = !_isPaused;
            _btnPause.Text = _isPaused ? "Space: PAUSED" : "Space: RUN";
            RenderLiveStreamText();
            UpdateCatWidget();
        }

        private void ToggleCyberpsychosis()
        {
            _cyberMode = !_cyberMode;
            _breachTransitionFrames = _cyberMode ? 5 : 0;
            ApplyTheme();
            SetFlashNotice(_cyberMode
                ? "⚠ CYBERPSYCHOSIS OVERDRIVE ENGAGED — IMMUNOBLOCKERS AT 0%"
                : "[IMMUNOBLOCKER INJECTED] Neural link stabilized.");
            UpdateCatWidget();
            RefreshHeader();
            RefreshFooter();
        }

        private void ToggleVibeMode()
        {
            _audioMonitor.IsEnabled = !_audioMonitor.IsEnabled;
            SetFlashNotice(_audioMonitor.IsEnabled
                ? "♪ Музыкальный режим (WASAPI наушники): ВКЛЮЧЁН"
                : "Музыкальный режим (WASAPI наушники): ВЫКЛЮЧЕН");
            UpdateCatWidget();
            RefreshFooter();
        }

        private void ApplyTheme()
        {
            CyberpunkTheme.ApplyGlobalPalette(_cyberMode);
            ColorScheme winScheme = CyberpunkTheme.CreateWindowScheme(_cyberMode);
            ColorScheme textScheme = CyberpunkTheme.CreateTextViewScheme(_cyberMode);
            _top.ColorScheme = winScheme;
            _contentHost.ColorScheme = winScheme;
            _footerLabel.ColorScheme = CyberpunkTheme.CreateStatusBarScheme(_cyberMode);

            _liveStreamView.CyberMode = _cyberMode;
            _metricsView.CyberMode = _cyberMode;
            _approvalDetailView.ColorScheme = textScheme;
            _incidentPassportView.ColorScheme = textScheme;
            _chatHistoryView.ColorScheme = textScheme;
            _searchField.ColorScheme = textScheme;
            _chatInputField.ColorScheme = textScheme;

            if (!_cyberMode)
            {
                _liveStreamFrame.Title = "LIVE STREAM (Pub/Sub)";
                _metricsFrame.Title = "METRICS & HEALTH (2s)";
                _catFrame.Title = "GUARDIAN CAESAR";
            }

            RefreshOpenLiveIncidentButton();
            RefreshHeader();
            UpdateCatWidget();
        }

        private void ClearAlarmBanner(string notice)
        {
            _alarmClearedAtUtc = DateTime.UtcNow;
            _lastCriticalAtUtc = DateTime.MinValue;
            _latestCriticalIncidentId = "";
            _latestCriticalLabel = "";
            SetFlashNotice(notice);
            RefreshOpenLiveIncidentButton();
            RefreshOpenLiveIncidentButton();
            RefreshHeader();
            UpdateCatWidget();
        }

        private void HandleLiveEvent(LiveEventDto evt)
        {
            lock (_liveLock)
            {
                if (_liveEvents.Count >= MaxLiveBuffer)
                    _liveEvents.RemoveAt(0);
                _liveEvents.Add(evt);
            }

            string incidentId = ExtractIncidentId(evt.Message);
            if (!string.IsNullOrEmpty(incidentId))
            {
                _latestAnyIncidentId = incidentId;
                if (string.Equals(evt.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(evt.Kind, "tamper", StringComparison.OrdinalIgnoreCase))
                {
                    _latestCriticalIncidentId = incidentId;
                    _latestCriticalLabel = ExtractShortProcessLabel(evt.Message, incidentId);
                }
            }

            if (ShouldTriggerCriticalAlarm(evt, out DateTime evtUtc))
            {
                _lastCriticalAtUtc = evtUtc;
            }

            Application.MainLoop?.Invoke(() =>
            {
                if (!_isPaused && _activeTab == ActiveTab.Live)
                    RenderLiveStreamText();
                RefreshOpenLiveIncidentButton();
                RefreshHeader();
                UpdateCatWidget();
            });
        }

        private bool ShouldTriggerCriticalAlarm(LiveEventDto evt, out DateTime evtUtc)
        {
            evtUtc = DateTime.TryParse(evt.TimestampUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime parsed)
                ? parsed.ToUniversalTime()
                : DateTime.UtcNow;

            bool isCrit = string.Equals(evt.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(evt.Kind, "tamper", StringComparison.OrdinalIgnoreCase);
            if (!isCrit)
                return false;

            // Игнорируем исторический replay старше TTL или уже сброшенные оператором [X] алерты,
            // а также коалесцированные SUSPICIOUS-правила вроде MEM_PROCESS_TAMPERING_SIGNED_TRUSTED.
            if (evtUtc <= _alarmClearedAtUtc || (DateTime.UtcNow - evtUtc) > CriticalBannerDisplayTtl)
                return false;

            if (evt.Message.Contains("MEM_PROCESS_TAMPERING_SIGNED_TRUSTED", StringComparison.OrdinalIgnoreCase) ||
                evt.Message.Contains("[COALESCED", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return true;
        }

        private void HandleConnectionChanged(bool connected, string statusText)
        {
            _pipeConnected = connected;
            _pipeStatusText = statusText;
            Application.MainLoop?.Invoke(() =>
            {
                RefreshHeader();
                UpdateCatWidget();
                if (connected)
                    TriggerBackgroundPoll();
            });
        }

        private void TriggerBackgroundPoll()
        {
            if (_appCts.IsCancellationRequested)
                return;
            if (Interlocked.Exchange(ref _pollInFlight, 1) != 0)
                return;

            _ = Task.Run(async () =>
            {
                try
                {
                    SensorStatusDto status = await _ipc.GetStatusAsync(_appCts.Token).ConfigureAwait(false);
                    SensorMetricsDto metrics = await _ipc.GetMetricsAsync(_appCts.Token).ConfigureAwait(false);
                    List<PendingApprovalDto> approvals = await _ipc.GetApprovalsAsync(_appCts.Token).ConfigureAwait(false);

                    _lastStatus = status;
                    _lastMetrics = metrics;
                    _approvals = approvals;
                    _pipeConnected = true;
                    _pipeStatusText = "Connected";

                    Application.MainLoop?.Invoke(() =>
                    {
                        RefreshHeader();
                        RenderMetricsPanel();
                        UpdateNavButtonsText();
                        RenderApprovalsList();
                        UpdateCatWidget();
                    });
                }
                catch
                {
                    // Если служба перезапускается — подписка уже покажет Offline/Reconnecting.
                }
                finally
                {
                    Interlocked.Exchange(ref _pollInFlight, 0);
                }
            });
        }

        private void OnAnimationTick()
        {
            _animTick++;

            if (!string.IsNullOrEmpty(_flashNotice) && DateTime.UtcNow > _flashExpiresUtc)
            {
                _flashNotice = "";
                RefreshFooter();
            }

            if (_breachTransitionFrames > 0)
                _breachTransitionFrames--;

            // Обновляем анимацию кота (idle-моргание/хвост, музыкальный эквалайзер и глитчи в cyber-режиме).
            if (_lastCriticalAtUtc != DateTime.MinValue && !IsRecentCriticalActive)
            {
                _lastCriticalAtUtc = DateTime.MinValue;
                RefreshHeader();
            }
            UpdateCatWidget();

            if (!_cyberMode)
                return;

            if (_animTick % 2 == 0)
            {
                int cyberFrame = _animTick / 2;
                _chatCatBadge.Text = CaesarCatWidget.RenderMiniHeader(true, cyberFrame);
                _footerLabel.ColorScheme = CyberpunkTheme.CreateStatusBarScheme(true, cyberFrame);

                // Более агрессивные вспышки глитча на декоративных заголовках панелей (читаемость логов не трогаем).
                bool glitchFrame = (cyberFrame % 5 == 0) || (cyberFrame % 9 == 0);
                _liveStreamFrame.Title = glitchFrame
                    ? CyberpunkTheme.GlitchifyTitle("LIVE STREAM // 0xDEAD", _rng, 0.45)
                    : "LIVE STREAM [CYBER_LINK]";
                _metricsFrame.Title = glitchFrame
                    ? CyberpunkTheme.GlitchifyTitle("BIOMETRICS // CRITICAL", _rng, 0.40)
                    : "NEURAL METRICS (2s)";
                _catFrame.Title = (cyberFrame % 4 == 0)
                    ? "PETYA.EXE // CHROME_OVERLOAD"
                    : "MAXTAC // CYBERPSYCHOSIS";

                RefreshHeader();
                RefreshFooter();
            }
        }

        private void RenderLiveStreamText()
        {
            List<LiveEventDto> snapshot;
            lock (_liveLock)
            {
                snapshot = _liveEvents.ToList();
            }

            var styled = new List<StyledLogLine>(snapshot.Count);
            foreach (LiveEventDto e in snapshot)
            {
                if (!MatchesFilter(e))
                    continue;

                string timePart = TryFormatLocalTime(e.TimestampUtc);
                string sevTag = e.Severity switch
                {
                    "CRITICAL" => "CRIT",
                    "HIGH" => "HIGH",
                    "MEDIUM" => "MED ",
                    "WARN" => "WARN",
                    _ => "INFO"
                };

                string cleanMsg = e.Message.Trim('\r', '\n');
                if (string.IsNullOrEmpty(cleanMsg))
                    continue;
                string incId = ExtractIncidentId(cleanMsg);
                styled.Add(new StyledLogLine(
                    $"[{timePart}] [{sevTag}] {cleanMsg}",
                    e.Severity,
                    e.Kind,
                    e.Color,
                    incId));
            }

            _liveStreamView.SetLines(styled, autoScrollToEnd: !_isPaused);
        }

        private bool MatchesFilter(LiveEventDto e)
        {
            if (_filterMode == LiveFilterMode.Critical)
            {
                if (!string.Equals(e.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(e.Kind, "tamper", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(e.Kind, "approval", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            else if (_filterMode == LiveFilterMode.Alerts)
            {
                if (string.Equals(e.Kind, "trust", StringComparison.OrdinalIgnoreCase) ||
                    (string.Equals(e.Kind, "log", StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(e.Severity, "INFO", StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }
            }

            if (!string.IsNullOrEmpty(_searchQuery))
            {
                return e.Message.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase) ||
                       e.Kind.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase) ||
                       e.Severity.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase);
            }

            return true;
        }

        private void RenderMetricsPanel()
        {
            _metricsView.UpdateTelemetry(_lastStatus, _lastMetrics);
        }

        private void UpdateCatWidget()
        {
            if (_cyberMode && _breachTransitionFrames > 0)
            {
                int frame = 5 - _breachTransitionFrames;
                string breachSig = $"breach|{frame}";
                if (!string.Equals(breachSig, _lastCatSignature, StringComparison.Ordinal))
                {
                    _lastCatSignature = breachSig;
                    _catLabel.Text = CaesarCatWidget.RenderBreachTransition(frame);
                    _catLabel.ColorScheme = CyberpunkTheme.CreateCatScheme(CatMood.Cyberpsychosis, false, true, frame);
                }
                return;
            }

            CatMood mood = GetCurrentCatMood();

            bool isVibing = _audioMonitor.IsMusicPlaying &&
                            (mood == CatMood.Calm || mood == CatMood.Cyberpsychosis);
            bool beatPulse = isVibing && _audioMonitor.IsBeatPulseActive;
            int effectiveTick = (mood == CatMood.Cyberpsychosis || isVibing)
                ? (_animTick / 2)
                : (_animTick / 4);

            string eqKey = "";
            if (isVibing)
            {
                _audioMonitor.CopySpectrumBands(_eqBands);
                eqKey = CaesarCatWidget.FormatEqualizerBar(_eqBands, mood == CatMood.Cyberpsychosis, beatPulse);
            }

            string sig = $"{mood}|{_approvals.Count}|{_isPaused}|{isVibing}|{beatPulse}|{effectiveTick}|{eqKey}";
            if (string.Equals(sig, _lastCatSignature, StringComparison.Ordinal))
                return;

            _lastCatSignature = sig;
            _catLabel.Text = CaesarCatWidget.Render(
                mood,
                _approvals.Count,
                effectiveTick,
                _isPaused,
                isVibing,
                beatPulse,
                isVibing ? _eqBands : null);
            _catLabel.ColorScheme = CyberpunkTheme.CreateCatScheme(mood, isVibing, beatPulse, effectiveTick);
        }

        private CatMood GetCurrentCatMood()
        {
            if (_cyberMode)
                return CatMood.Cyberpsychosis;
            if (!_pipeConnected)
                return CatMood.Offline;
            if (IsRecentCriticalActive)
                return CatMood.Alarm;
            if (_approvals.Count > 0)
                return CatMood.Attention;
            return CatMood.Calm;
        }

        private void RefreshHeader()
        {
            bool isEnforce = string.Equals(_lastStatus?.Mode, "ENFORCE", StringComparison.OrdinalIgnoreCase);
            int cyberFrame = _cyberMode ? (_animTick / 2) : 0;
            _headerLabel.ColorScheme = CyberpunkTheme.CreateHeaderScheme(_cyberMode, isEnforce || IsRecentCriticalActive, cyberFrame);

            string connMark = _pipeConnected ? "● Pipe" : $"○ {_pipeStatusText}";
            if (_lastStatus == null)
            {
                _headerLabel.Text = _cyberMode
                    ? $" ⚠ CYBERPSYCHOSIS OVERDRIVE // MAXTAC_HUNT: {connMark}"
                    : $" CAESAR-EDR // {connMark}";
                return;
            }

            TimeSpan uptime = TimeSpan.FromSeconds(Math.Max(0, _lastStatus.UptimeSeconds));
            string up = uptime.Days > 0
                ? $"{uptime.Days}d {uptime:hh\\:mm\\:ss}"
                : uptime.ToString(@"hh\:mm\:ss");
            string shadow = $"{_lastStatus.MlMode} ({_lastStatus.MlModel})";
            string llm = _lastStatus.AiEnabled ? "ON" : "OFF";

            if (_cyberMode)
            {
                string prefix = (cyberFrame % 7 == 0)
                    ? CyberpunkTheme.GlitchifyTitle("CYBERPSYCHOSIS", _rng, 0.35)
                    : "CYBERPSYCHOSIS";
                _headerLabel.Text = $" ⚠ {prefix} │ PID:{_lastStatus.Pid} │ Up:{up} │ ROGUE_AI:{shadow} │ IMMUNOBLOCKERS:0% │ {connMark}";
            }
            else
            {
                _headerLabel.Text = $" CAESAR-EDR // {_lastStatus.Mode} │ PID:{_lastStatus.Pid} │ Up:{up} │ Shadow:{shadow} │ LLM:{llm} │ {connMark}";
            }
        }

        private void RefreshFooter()
        {
            if (!string.IsNullOrEmpty(_flashNotice) && DateTime.UtcNow <= _flashExpiresUtc)
            {
                _footerLabel.Text = $" {_flashNotice}";
                return;
            }

            if (_cyberMode)
            {
                int cyberFrame = _animTick / 2;
                double load = 96.0 + (cyberFrame % 39) * 0.1;
                int bpm = 172 + (cyberFrame % 29);
                _footerLabel.Text = $" SYNAPSE:{load:F1}% │ BPM:{bpm} │ CORTISOL:CRITICAL │ [B] Inject Immunoblocker │ [V] Vibe │ [Q] Quit";
                return;
            }

            string vibeTag = _audioMonitor.IsEnabled ? "[V] Vibe:ON" : "[V] Vibe:OFF";
            _footerLabel.Text = _activeTab switch
            {
                ActiveTab.Live => $" [Space] Pause  [1..3] Filter  [/] Search  [O/Enter] Open F3  [X] Clear  {vibeTag}  [I] Isolate  [M] Meow  [Q] Quit",
                ActiveTab.Approvals => " [F2] Approvals: выберите процесс и нажмите Kill+Quarantine / Resume / Allowlist / SOC Chat  [Q] Quit",
                ActiveTab.Incidents => " [F3] Incidents: выберите инцидент из SQLite для чтения паспорта или запуска SOC Chat  [Q] Quit",
                ActiveTab.Chat => " [F4] SOC Chat: Enter — отправить вопрос Цезарю (qwen3:4b)  [Esc] Снять фокус с поля  [Q] Quit",
                ActiveTab.Allowlist => " [F5] Allowlist: управление доверенными бинарниками (hot-reload в работающую службу)  [Q] Quit",
                _ => ""
            };
        }

        private void UpdateNavButtonsText()
        {
            _btnLive.Text = _activeTab == ActiveTab.Live ? "[F1 Live]" : "F1 Live";
            _btnApprovals.Text = _approvals.Count > 0
                ? (_activeTab == ActiveTab.Approvals ? $"[F2 Approvals ({_approvals.Count}!)]" : $"F2 Approvals ({_approvals.Count}!)")
                : (_activeTab == ActiveTab.Approvals ? "[F2 Approvals (0)]" : "F2 Approvals (0)");
            _btnIncidents.Text = _activeTab == ActiveTab.Incidents ? "[F3 Incidents]" : "F3 Incidents";
            _btnChat.Text = _activeTab == ActiveTab.Chat ? "[F4 SOC Chat]" : "F4 SOC Chat";
            _btnAllowlist.Text = _activeTab == ActiveTab.Allowlist ? "[F5 Allowlist]" : "F5 Allowlist";
        }

        private void RenderApprovalsList()
        {
            var rows = _approvals
                .Select(a => $"{a.IncidentId} | PID:{a.Pid} {a.ProcessName} | R:{a.RiskScore} | L3:{a.L3Verdict}({a.L3Confidence}%)")
                .ToList();

            int prev = _selectedApprovalIdx;
            _approvalsList.SetSource(rows);
            if (rows.Count > 0)
            {
                _selectedApprovalIdx = Math.Clamp(prev < 0 ? 0 : prev, 0, rows.Count - 1);
                _approvalsList.SelectedItem = _selectedApprovalIdx;
            }
            else
            {
                _selectedApprovalIdx = -1;
            }
            RenderSelectedApprovalDetails();
        }

        private void RenderSelectedApprovalDetails()
        {
            if (!TryGetSelectedApproval(out PendingApprovalDto? a))
            {
                _approvalDetailView.Text = "Нет процессов, ожидающих решения оператора.";
                return;
            }

            _approvalDetailView.Text = IncidentPassportFormatter.FormatApprovalDetails(a!);
        }

        private void ExecuteResolveSelected(bool kill)
        {
            if (!TryGetSelectedApproval(out PendingApprovalDto? item))
                return;

            string actionTitle = kill ? "Убить процесс и отправить в XOR-карантин" : "Разморозить процесс";
            int choice = MessageBox.Query(56, 8, "Подтверждение решения",
                $"{actionTitle}?\n{item!.ProcessName} (PID:{item.Pid})\nIncident: {item.IncidentId}",
                "Да", "Отмена");
            if (choice != 0)
                return;

            _ = Task.Run(async () =>
            {
                try
                {
                    await _ipc.ResolveApprovalAsync(item.IncidentId, kill, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() =>
                    {
                        ClearAlarmBanner($"Решение '{(kill ? "KILL" : "RESUME")}' применено для {item.IncidentId}.");
                        TriggerBackgroundPoll();
                    });
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("Ошибка Resolve", ex.Message);
                }
            });
        }

        private void OnLiveStreamSelectionChanged(StyledLogLine? selected)
        {
            _selectedLiveIncidentId = selected.HasValue ? selected.Value.IncidentId : "";
            RefreshOpenLiveIncidentButton();
        }

        private void OnLiveStreamLineActivated(StyledLogLine line)
        {
            if (!string.IsNullOrEmpty(line.IncidentId))
            {
                OpenIncidentInIncidentsTab(line.IncidentId);
                return;
            }

            // Если в строке нет явного IncidentId (например, сырой L1/tamper-алерт), пробуем открыть последний CRIT или новейший инцидент.
            OpenTargetLiveIncidentInF3();
        }

        private void OpenTargetLiveIncidentInF3()
        {
            string targetId = !string.IsNullOrEmpty(_selectedLiveIncidentId)
                ? _selectedLiveIncidentId
                : (!string.IsNullOrEmpty(_latestCriticalIncidentId) ? _latestCriticalIncidentId : _latestAnyIncidentId);

            OpenIncidentInIncidentsTab(targetId);
        }

        private void OpenIncidentInIncidentsTab(string? targetIncidentId)
        {
            SwitchTab(ActiveTab.Incidents, autoLoadIncidents: false);
            LoadIncidentsAsync(selectIncidentId: targetIncidentId);
        }

        private void RefreshOpenLiveIncidentButton()
        {
            if (!string.IsNullOrEmpty(_selectedLiveIncidentId))
            {
                _btnOpenLiveIncident.Text = EscapeButtonText($"O: Open {_selectedLiveIncidentId} -> F3");
                _btnOpenLiveIncident.ColorScheme = CyberpunkTheme.CreateSafeButtonScheme();
                _liveHintLabel.Text = "Selected line (Enter / DblClick -> F3)";
                _liveStreamFrame.LayoutSubviews();
                return;
            }

            if (!string.IsNullOrEmpty(_latestCriticalIncidentId))
            {
                string label = string.IsNullOrEmpty(_latestCriticalLabel)
                    ? _latestCriticalIncidentId
                    : _latestCriticalLabel;
                _btnOpenLiveIncident.Text = EscapeButtonText($"O: [!] CRIT {label} -> F3");
                _btnOpenLiveIncident.ColorScheme = CyberpunkTheme.CreateDangerButtonScheme();
                _liveHintLabel.Text = $"ID: {_latestCriticalIncidentId} (Click row or [O])";
                _liveStreamFrame.LayoutSubviews();
                return;
            }

            _btnOpenLiveIncident.ColorScheme = CyberpunkTheme.CreateWindowScheme(_cyberMode);
            if (!string.IsNullOrEmpty(_latestAnyIncidentId))
            {
                _btnOpenLiveIncident.Text = EscapeButtonText($"O: Open {_latestAnyIncidentId} -> F3");
                _liveHintLabel.Text = "Click/↑↓ select | DblClick/Enter: open F3";
            }
            else
            {
                _btnOpenLiveIncident.Text = "O: Open Latest -> F3";
                _liveHintLabel.Text = "Click/↑↓ select | DblClick/Enter: open F3";
            }
            _liveStreamFrame.LayoutSubviews();
        }

        private void LoadIncidentsAsync(string? selectIncidentId = null)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    IncidentsListResultDto result = await _ipc.ListIncidentsAsync(60, _appCts.Token).ConfigureAwait(false);
                    _incidents = result.Items;
                    var rows = _incidents
                        .Select(i =>
                        {
                            string chain = string.IsNullOrWhiteSpace(i.ParentName)
                                ? i.ProcessName
                                : $"{i.ParentName}->{i.ProcessName}";
                            return $"{i.IncidentId} | [{i.DeterministicVerdict}] {chain} | R:{i.RiskScore} | {i.MitreTechnique}";
                        })
                        .ToList();

                    Application.MainLoop?.Invoke(() =>
                    {
                        _incidentsList.SetSource(rows);

                        int targetIdx = -1;
                        if (!string.IsNullOrEmpty(selectIncidentId))
                        {
                            targetIdx = _incidents.FindIndex(i =>
                                string.Equals(i.IncidentId, selectIncidentId, StringComparison.OrdinalIgnoreCase));
                        }

                        if (targetIdx >= 0)
                        {
                            _selectedIncidentIdx = targetIdx;
                            _incidentsList.SelectedItem = targetIdx;
                            _incidentsList.TopItem = Math.Max(0, targetIdx - 3);
                            LoadSelectedIncidentPassport();
                            _incidentsList.SetFocus();
                            SetFlashNotice($"Открыт инцидент {selectIncidentId} в [F3].");
                        }
                        else if (!string.IsNullOrEmpty(selectIncidentId))
                        {
                            // Инцидент старше топ-60 (например, коалесцированный повтор) — загружаем паспорт напрямую по ID.
                            _selectedIncidentIdx = -1;
                            LoadIncidentPassportById(selectIncidentId);
                            SetFlashNotice($"Открыт паспорт инцидента {selectIncidentId} напрямую из SQLite.");
                        }
                        else if (rows.Count > 0)
                        {
                            _selectedIncidentIdx = 0;
                            _incidentsList.SelectedItem = 0;
                            LoadSelectedIncidentPassport();
                        }
                        else
                        {
                            _incidentPassportView.Text = "В SQLite пока нет инцидентов.";
                        }
                    });
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("Ошибка чтения SQLite", ex.Message);
                }
            });
        }

        private void LoadSelectedIncidentPassport()
        {
            if (!TryGetSelectedIncident(out IncidentSummaryDto? inc))
                return;

            LoadIncidentPassportById(inc!.IncidentId);
        }

        private void LoadIncidentPassportById(string incidentId)
        {
            _incidentPassportView.Text = $"Загрузка паспорта {incidentId}...";
            _ = Task.Run(async () =>
            {
                try
                {
                    string rawJson = await _ipc.GetIncidentPassportJsonAsync(incidentId, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() =>
                    {
                        _lastLoadedPassportRawJson = rawJson;
                        RenderPassportText();
                    });
                }
                catch (Exception ex)
                {
                    Application.MainLoop?.Invoke(() => _incidentPassportView.Text = $"Ошибка загрузки паспорта: {ex.Message}");
                }
            });
        }

        private void TogglePassportFormat()
        {
            _showRawPassportJson = !_showRawPassportJson;
            _btnTogglePassportRaw.Text = _showRawPassportJson ? "Format: Visual+JSON" : "Format: Visual Only";
            RenderPassportText();
        }

        private void RenderPassportText()
        {
            if (string.IsNullOrWhiteSpace(_lastLoadedPassportRawJson))
                return;

            _incidentPassportView.Text = IncidentPassportFormatter.FormatPassport(_lastLoadedPassportRawJson, _showRawPassportJson);
        }

        private void LoadAllowlistAsync()
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    _allowlist = await _ipc.ListAllowlistAsync(_appCts.Token).ConfigureAwait(false);
                    var rows = _allowlist
                        .Select(e => $"{e.ProcessName} | {ShortSha(e.Sha256)} | {e.ImagePath}")
                        .ToList();

                    Application.MainLoop?.Invoke(() =>
                    {
                        _allowlistList.SetSource(rows);
                        _selectedAllowIdx = rows.Count > 0 ? 0 : -1;
                        if (rows.Count > 0) _allowlistList.SelectedItem = 0;
                        RenderSelectedAllowDetails();
                    });
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("Ошибка Allowlist", ex.Message);
                }
            });
        }

        private void RenderSelectedAllowDetails()
        {
            if (_selectedAllowIdx < 0 || _selectedAllowIdx >= _allowlist.Count)
            {
                _allowlistDetailLabel.Text = "Список одобренных бинарников пуст.";
                return;
            }

            AllowEntryDto e = _allowlist[_selectedAllowIdx];
            _allowlistDetailLabel.Text = $"SHA256: {e.Sha256} | Incident: {e.SourceIncidentId}\nPath:   {e.ImagePath}";
        }

        private void ExecuteAllowByIncident(string incidentId)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    string msg = await _ipc.AllowByIncidentAsync(incidentId, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() =>
                    {
                        ClearAlarmBanner(msg);
                        TriggerBackgroundPoll();
                    });
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("Ошибка Allowlist", ex.Message);
                }
            });
        }

        private void DisallowSelectedAllowEntry()
        {
            if (_selectedAllowIdx < 0 || _selectedAllowIdx >= _allowlist.Count)
                return;

            AllowEntryDto entry = _allowlist[_selectedAllowIdx];
            int choice = MessageBox.Query(60, 8, "Удалить из Allowlist",
                $"Удалить {entry.ProcessName}?\nSHA256: {entry.Sha256}",
                "Удалить", "Отмена");
            if (choice != 0)
                return;

            _ = Task.Run(async () =>
            {
                try
                {
                    string msg = await _ipc.DisallowSha256Async(entry.Sha256, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() =>
                    {
                        SetFlashNotice(msg);
                        LoadAllowlistAsync();
                        TriggerBackgroundPoll();
                    });
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("Ошибка Disallow", ex.Message);
                }
            });
        }

        private void OpenLatestIncidentInChat()
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    IncidentsListResultDto list = await _ipc.ListIncidentsAsync(1, _appCts.Token).ConfigureAwait(false);
                    if (list.Items.Count == 0)
                    {
                        ShowErrorAsync("SOC Chat", "В SQLite пока нет инцидентов для разбора.");
                        return;
                    }
                    Application.MainLoop?.Invoke(() => OpenIncidentInChat(list.Items[0].IncidentId));
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("SOC Chat", ex.Message);
                }
            });
        }

        private void OpenIncidentInChat(string incidentId)
        {
            if (_chatBusy)
                return;

            SwitchTab(ActiveTab.Chat);
            _chatBusy = true;
            _activeChatIncidentId = incidentId;
            _chatHeaderLabel.Text = $"Инцидент: {incidentId}\nСтатус: Цезарь изучает досье (qwen3:4b)...";
            _chatHistoryView.Text = $"[*] Загружаю досье {incidentId} через службу...\n";
            _chatSendButton.Enabled = false;

            string prevSession = _activeChatSessionId;
            _activeChatSessionId = "";

            _ = Task.Run(async () =>
            {
                try
                {
                    if (!string.IsNullOrEmpty(prevSession))
                        await _ipc.CloseChatAsync(prevSession).ConfigureAwait(false);

                    ChatStartResultDto res = await _ipc.StartChatAsync(incidentId, _appCts.Token).ConfigureAwait(false);
                    _activeChatSessionId = res.SessionId;

                    Application.MainLoop?.Invoke(() =>
                    {
                        _chatHeaderLabel.Text = $"Инцидент: {incidentId}\nСессия: {res.SessionId} | Готов к вопросам";
                        _chatHistoryView.Text = $"[ЦЕЗАРЬ SOC]:\n{res.Reply}\n\n";
                        _chatHistoryView.MoveEnd();
                        _chatInputField.SetFocus();
                    });
                }
                catch (Exception ex)
                {
                    Application.MainLoop?.Invoke(() =>
                    {
                        _chatHeaderLabel.Text = $"Инцидент: {incidentId} | ОШИБКА";
                        _chatHistoryView.Text = $"[ОШИБКА ЧАТА]: {ex.Message}\n";
                    });
                }
                finally
                {
                    _chatBusy = false;
                    Application.MainLoop?.Invoke(() => _chatSendButton.Enabled = true);
                }
            });
        }

        private void SendChatMessage()
        {
            if (_chatBusy)
                return;

            string question = _chatInputField.Text?.ToString()?.Trim() ?? "";
            if (string.IsNullOrEmpty(question))
                return;

            if (string.IsNullOrEmpty(_activeChatSessionId))
            {
                SetFlashNotice("Сначала выберите инцидент (кнопка Latest Incident или вкладка F3).");
                return;
            }

            _chatInputField.Text = "";
            _chatBusy = true;
            _chatSendButton.Enabled = false;

            string sessionId = _activeChatSessionId;
            _chatHistoryView.Text = $"{_chatHistoryView.Text}Ты > {question}\n[*] Цезарь думает...\n";
            _chatHistoryView.MoveEnd();

            _ = Task.Run(async () =>
            {
                try
                {
                    ChatAskResultDto res = await _ipc.AskChatAsync(sessionId, question, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() =>
                    {
                        string current = _chatHistoryView.Text?.ToString() ?? "";
                        current = current.Replace("[*] Цезарь думает...\n", "");
                        _chatHistoryView.Text = $"{current}\n[ЦЕЗАРЬ SOC]:\n{res.Reply}\n\n";
                        _chatHistoryView.MoveEnd();
                    });
                }
                catch (Exception ex)
                {
                    Application.MainLoop?.Invoke(() =>
                    {
                        _chatHistoryView.Text = $"{_chatHistoryView.Text}[ОШИБКА]: {ex.Message}\n";
                        _chatHistoryView.MoveEnd();
                    });
                }
                finally
                {
                    _chatBusy = false;
                    Application.MainLoop?.Invoke(() =>
                    {
                        _chatSendButton.Enabled = true;
                        _chatInputField.SetFocus();
                    });
                }
            });
        }

        private void ShowHostIsolationDialog()
        {
            int choice = MessageBox.Query(64, 9, "WFP Host Isolation",
                "Ручное управление сетевой изоляцией хоста (WFP).\n" +
                "При изоляции блокируется весь внешний трафик, кроме loopback (127.0.0.1).",
                "Изолировать хост", "Снять изоляцию", "Отмена");

            if (choice is not (0 or 1))
                return;

            bool isolate = choice == 0;
            if (isolate)
            {
                int confirm = MessageBox.Query(58, 7, "ПОДТВЕРЖДЕНИЕ",
                    "Точно включить ПОЛНУЮ WFP-изоляцию хоста?",
                    "Да, изолировать", "Отмена");
                if (confirm != 0)
                    return;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    string msg = await _ipc.SetHostIsolationAsync(isolate, _appCts.Token).ConfigureAwait(false);
                    Application.MainLoop?.Invoke(() => SetFlashNotice(msg));
                }
                catch (Exception ex)
                {
                    ShowErrorAsync("WFP Error", ex.Message);
                }
            });
        }

        private void ShowMeowDialog()
        {
            _ = Task.Run(async () =>
            {
                string body;
                try
                {
                    PingResultDto ping = await _ipc.PingAsync(_appCts.Token).ConfigureAwait(false);
                    SensorStatusDto st = await _ipc.GetStatusAsync(_appCts.Token).ConfigureAwait(false);
                    long totalIncidents = _lastMetrics?.TotalDbIncidents ?? 0;
                    CatMood mood = GetCurrentCatMood();
                    string quote = CaesarCatWidget.GetDynamicMeowQuote(mood, _audioMonitor.IsMusicPlaying, totalIncidents, st.PendingApprovals);
                    body =
                        $"{CaesarCatWidget.RenderFullSplashBanner()}\n\n" +
                        $"  {quote}\n" +
                        $"  PID: {ping.Pid} ({st.Mode}) | Shadow: {st.MlMode} ({st.MlModel})\n" +
                        $"  Очереди: evt={st.EventQueueDepth}, llm={st.EnrichmentQueueDepth} | UTC: {ping.Utc}";
                }
                catch (Exception ex)
                {
                    body = $"{CaesarCatWidget.RenderFullSplashBanner()}\n\n  Мяу... связи с пайпом нет: {ex.Message}";
                }

                Application.MainLoop?.Invoke(() =>
                    MessageBox.Query(74, 25, "Caesar Guardian // Meow Check", body, "Мяу"));
            });
        }

        private void ShowAboutDialog()
        {
            string info =
                $"{CaesarCatWidget.RenderFullSplashBanner()}\n\n" +
                "  CAESAR-EDR // Guardian TUI Client\n" +
                "  Named Pipe: \\\\.\\pipe\\CaesarEdrControl\n" +
                "  [F1..F5] Вкладки   [B / Ctrl+P] Cyberpsychosis / Immunoblocker\n" +
                "  [V] Музыкальный режим (эквалайзер WASAPI)   [O / Enter] Открыть инцидент в F3\n" +
                "  [X] Сброс тревоги  [I] WFP Isolation  [M] Meow Ping  [Q] Выход";
            MessageBox.Query(78, 25, "About Caesar-EDR", info, "OK");
        }

        private void SetFlashNotice(string text)
        {
            _flashNotice = text;
            _flashExpiresUtc = DateTime.UtcNow.AddSeconds(5);
            RefreshFooter();
        }

        private void ShowErrorAsync(string title, string message)
        {
            Application.MainLoop?.Invoke(() => MessageBox.ErrorQuery(60, 8, title, message, "OK"));
        }

        private bool TryGetSelectedApproval(out PendingApprovalDto? item)
        {
            if (_selectedApprovalIdx >= 0 && _selectedApprovalIdx < _approvals.Count)
            {
                item = _approvals[_selectedApprovalIdx];
                return true;
            }
            item = null;
            return false;
        }

        private bool TryGetSelectedIncident(out IncidentSummaryDto? item)
        {
            if (_selectedIncidentIdx >= 0 && _selectedIncidentIdx < _incidents.Count)
            {
                item = _incidents[_selectedIncidentIdx];
                return true;
            }
            item = null;
            return false;
        }

        private static string TryFormatLocalTime(string utcIso)
        {
            if (DateTimeOffset.TryParse(utcIso, out DateTimeOffset dto))
                return dto.ToLocalTime().ToString("HH:mm:ss");
            return DateTime.Now.ToString("HH:mm:ss");
        }

        private static string ExtractIncidentId(string text)
        {
            if (string.IsNullOrWhiteSpace(text))
                return "";

            Match m = IncidentIdRegex.Match(text);
            return m.Success ? m.Groups[1].Value : "";
        }

        private static string EscapeButtonText(string text) =>
            string.IsNullOrEmpty(text) ? "" : text.Replace("_", "__");

        private static string ExtractShortProcessLabel(string message, string incidentId)
        {
            if (string.IsNullOrWhiteSpace(message))
                return incidentId;

            int targetIdx = message.IndexOf("ЦЕЛЬ:", StringComparison.OrdinalIgnoreCase);
            if (targetIdx >= 0)
            {
                string afterTarget = message[(targetIdx + 5)..].TrimStart();
                int endIdx = afterTarget.IndexOfAny(new[] { ' ', '(', '\r', '\n' });
                string candidate = endIdx > 0 ? afterTarget[..endIdx].Trim() : afterTarget.Trim();
                if (!string.IsNullOrEmpty(candidate))
                    return candidate.Length > 24 ? candidate[..24] : candidate;
            }

            int pidIdx = message.IndexOf(" (PID:", StringComparison.OrdinalIgnoreCase);
            if (pidIdx > 0)
            {
                int start = message.LastIndexOf(']', pidIdx);
                string candidate = (start >= 0 && start + 1 < pidIdx)
                    ? message.Substring(start + 1, pidIdx - start - 1).Trim()
                    : message[..pidIdx].Trim();
                if (!string.IsNullOrEmpty(candidate))
                    return candidate.Length > 24 ? candidate[..24] : candidate;
            }
            return incidentId;
        }

        private static string ShortSha(string sha) =>
            sha.Length > 12 ? sha[..12] + "..." : sha;

        public void Dispose()
        {
            _appCts.Cancel();
            _audioMonitor.Dispose();
            _appCts.Dispose();
        }
    }
}
