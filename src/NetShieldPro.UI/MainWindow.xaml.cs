using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using Color = System.Windows.Media.Color;
using NetShieldPro.Application;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;
using NetShieldPro.Infrastructure.Storage;
using NetShieldPro.UI.Controls;
using NetShieldPro.UI.Dialogs;
using NetShieldPro.UI.Services;

namespace NetShieldPro.UI;

public partial class MainWindow : Window
{
    private readonly MonitoringCoordinator _coordinator;
    private readonly INetworkRepository _repository;
    private readonly ResponseGuard _responseGuard;
    private readonly IExternalIntelligenceClient _intelClient;
    private readonly TrayNotificationService _tray;

    private readonly List<LiveTrafficChart.DataPoint> _liveRing = new();
    private string _trafficRangeMode = "LIVE";
    private List<ConnectionEntry> _latestConnections = new();
    private List<AdapterSnapshot> _latestAdapters = new();
    private bool _explicitExit;
    private bool _loadingSettingsUi;

    // Lightweight row view models for clean formatted DataGrid bindings
    private sealed record AdapterRow(string Name, string OperationalStatus, string InterfaceType,
        string DownloadSpeedText, string UploadSpeedText, string TotalRxText, string TotalTxText,
        string IPv4Text, string DnsText);

    private sealed record ConnRow(ConnectionEntry Source, string Protocol, string AddressFamily, string ProcessName,
        int ProcessId, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort,
        string State, string RemoteScope, string DurationText, string SignatureStatus);

    private sealed record AppRow(ApplicationUsage Source, string ProcessName, int SamplePid, int ActiveConnectionCount,
        int ExternalConnectionCount, int ListeningPortCount, string DownSpeedText, string UpSpeedText,
        string SignatureStatus, string BaselineText, string EndpointsText);

    private sealed record LanRow(LanDevice Source, string IpAddress, string MacAddress, string Vendor,
        string Hostname, string RoleText, bool Acknowledged, DateTimeOffset FirstSeenUtc, DateTimeOffset LastSeenUtc);

    public MainWindow(
        MonitoringCoordinator coordinator,
        INetworkRepository repository,
        ResponseGuard responseGuard,
        IExternalIntelligenceClient intelClient,
        TrayNotificationService tray)
    {
        InitializeComponent();
        _coordinator = coordinator;
        _repository = repository;
        _responseGuard = responseGuard;
        _intelClient = intelClient;
        _tray = tray;

        _coordinator.SnapshotUpdated += OnSnapshotUpdated;
        _coordinator.AlertsRaised += OnAlertsRaised;
        _coordinator.StateChanged += OnStateChanged;

        _tray.RestoreRequested += () => Dispatcher.Invoke(() => { Show(); WindowState = WindowState.Normal; Activate(); });
        _tray.PauseToggleRequested += () => Dispatcher.Invoke(() => PauseResume_Click(this, new RoutedEventArgs()));
        _tray.ExitRequested += () => Dispatcher.Invoke(() => { _explicitExit = true; Close(); });

        UpdatePrivilegeUi();
        UpdateStorageBanner();
        LoadSettingsIntoUi();
        UpdatePrivacyPill();
        _ = RefreshEventsAsync();
        _ = RefreshAuditAsync();
        _ = RefreshReportSummaryAsync();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_explicitExit && _coordinator.Settings.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    private void UpdatePrivilegeUi()
    {
        bool admin = WindowsPrivilegeHelper.IsAdministrator();
        PrivPillText.Text = admin ? "ADMINISTRATOR" : "STANDARD USER";
        PrivPill.Background = new SolidColorBrush(admin ? Color.FromRgb(6, 78, 59) : Color.FromRgb(30, 41, 59));
        PrivPill.BorderBrush = new SolidColorBrush(admin ? Color.FromRgb(16, 185, 129) : Color.FromRgb(71, 85, 105));
        ElevateBtn.Visibility = admin ? Visibility.Collapsed : Visibility.Visible;
        EtwElevateBtn.Visibility = admin ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateStorageBanner()
    {
        var info = _repository.StorageInfo;
        if (info.UsedFallback)
        {
            FallbackBanner.Visibility = Visibility.Visible;
            FallbackBannerText.Text = $"⚠ Storage Fallback Active: {info.FallbackReason}";
        }
        else
        {
            FallbackBanner.Visibility = Visibility.Collapsed;
        }

        StorageDiagText.Text =
            $"Active Database: {info.ActiveDatabasePath}\n" +
            $"Mode: {(info.UsedFallback ? "FALLBACK (%LOCALAPPDATA%)" : "PORTABLE (beside EXE)")}\n" +
            $"Database Size: {FormatHelpers.FormatBytes((ulong)Math.Max(0, info.DatabaseSizeBytes))}\n" +
            $"Retention Policy: {_coordinator.Settings.RetentionDays} days (raw 10s traffic pruned after 7 days)";
    }

    private void UpdatePrivacyPill()
    {
        bool ext = _coordinator.Settings.ExternalProviders.OutboundConsentGranted &&
                   (_coordinator.Settings.ExternalProviders.PublicIpProvider != PublicIpProviderKind.None ||
                    _coordinator.Settings.ExternalProviders.ReputationProvider != ReputationProviderKind.None);
        PrivacyPillText.Text = ext ? "● OPT-IN EXTERNAL ACTIVE" : "● 100% OFFLINE";
        PrivacyPill.Background = new SolidColorBrush(ext ? Color.FromRgb(66, 32, 6) : Color.FromRgb(15, 46, 36));
        PrivacyPill.BorderBrush = new SolidColorBrush(ext ? Color.FromRgb(245, 158, 11) : Color.FromRgb(16, 185, 129));
        PrivacyPillText.Foreground = new SolidColorBrush(ext ? Color.FromRgb(251, 191, 36) : Color.FromRgb(52, 211, 153));
    }

    private void OnStateChanged(MonitoringState state)
    {
        Dispatcher.InvokeAsync(() =>
        {
            var (text, bg, fg) = state switch
            {
                MonitoringState.Running => ("● LIVE", Color.FromRgb(6, 78, 59), Color.FromRgb(52, 211, 153)),
                MonitoringState.Paused => ("❚❚ PAUSED", Color.FromRgb(69, 26, 3), Color.FromRgb(251, 191, 36)),
                MonitoringState.Starting => ("… STARTING", Color.FromRgb(23, 37, 84), Color.FromRgb(96, 165, 250)),
                _ => ("■ STOPPED", Color.FromRgb(69, 10, 10), Color.FromRgb(248, 113, 113))
            };
            StatePillText.Text = text;
            StatePill.Background = new SolidColorBrush(bg);
            StatePillText.Foreground = new SolidColorBrush(fg);
            PauseResumeBtn.Content = state == MonitoringState.Paused ? "Resume" : "Pause";
            PauseResumeBtn.IsEnabled = state is MonitoringState.Running or MonitoringState.Paused;
            StartStopBtn.Content = state == MonitoringState.Stopped ? "Start" : "Stop";
        });
    }

    private void OnSnapshotUpdated(SystemMonitoringSnapshot snap, SecurityScoreReport score, BaselineSummary baseline)
    {
        _liveRing.Add(new LiveTrafficChart.DataPoint(snap.Timestamp, snap.TotalDownloadBps, snap.TotalUploadBps));
        if (_liveRing.Count > 300) _liveRing.RemoveAt(0);

        Dispatcher.InvokeAsync(async () =>
        {
            _latestConnections = snap.Connections;
            _latestAdapters = snap.Adapters;

            // Header ticker
            TopDownText.Text = FormatHelpers.FormatSpeed(snap.TotalDownloadBps);
            TopUpText.Text = FormatHelpers.FormatSpeed(snap.TotalUploadBps);
            TopConnText.Text = $"{snap.Connections.Count(c => c.Direction != ConnectionDirection.Listening)} Active · {snap.Connections.Count(c => c.IsExternal)} Ext";
            _tray.UpdateTooltip($"NETSHIELD PRO | ↓ {TopDownText.Text} ↑ {TopUpText.Text} | Score {score.Score}");

            // Score sidebar & Overview gauge
            NavScoreText.Text = score.Score.ToString();
            NavConfidenceText.Text = $"Confidence: {score.ObservableChecks}/{score.TotalChecks} checks";
            OverviewScoreRing.Update(score.Score, score.Rating);
            OverviewConfidenceText.Text = $"Confidence: {score.ObservableChecks}/{score.TotalChecks} checks active";

            // KPIs (zero SQLite query per tick — uses in-memory ActiveAlertsSnapshot!)
            KpiDownSpeed.Text = FormatHelpers.FormatSpeed(snap.TotalDownloadBps);
            KpiUpSpeed.Text = FormatHelpers.FormatSpeed(snap.TotalUploadBps);
            KpiDownTotal.Text = $"Total: {FormatHelpers.FormatBytes(snap.TotalBytesReceived)}";
            KpiUpTotal.Text = $"Total: {FormatHelpers.FormatBytes(snap.TotalBytesSent)}";

            int estTcp = snap.Connections.Count(c => c.Protocol == "TCP" && c.State.Equals("Established", StringComparison.OrdinalIgnoreCase));
            int listenCount = snap.Connections.Count(c => c.Direction == ConnectionDirection.Listening);
            int extCount = snap.Connections.Count(c => c.IsExternal);
            KpiConns.Text = snap.Connections.Count(c => c.Direction != ConnectionDirection.Listening).ToString();
            KpiExtConns.Text = $"{estTcp} Est. TCP · {listenCount} Listen · {extCount} Ext";

            if (snap.Firewall.IsAvailable)
            {
                bool allOn = snap.Firewall.Profiles.All(p => p.Enabled);
                KpiFirewall.Text = allOn ? "All Profiles ON" : "PROFILE OFF!";
                KpiFirewall.Foreground = new SolidColorBrush(allOn ? Color.FromRgb(16, 185, 129) : Color.FromRgb(239, 68, 68));
                KpiFwTimestamp.Text = $"Checked: {snap.Firewall.Timestamp.LocalDateTime:HH:mm:ss} ({snap.Firewall.EnabledRuleCount} rules)";
            }
            else
            {
                KpiFirewall.Text = "Unavailable";
                KpiFwTimestamp.Text = snap.Firewall.ErrorMessage ?? "Waiting for first poll…";
            }
            KpiVpn.Text = snap.ProxyVpn.VpnDetected
                ? $"VPN: {snap.ProxyVpn.ActiveVpnAdapters.FirstOrDefault()}"
                : "VPN: None detected";

            var firstDns = snap.DnsConfig.AdapterDnsServers.Values.SelectMany(v => v).Distinct().Take(2).ToList();
            KpiDns.Text = firstDns.Count > 0 ? $"DNS: {string.Join(", ", firstDns)}" : "DNS: (none)";
            var privV4 = snap.Adapters.Where(a => a.IsUp && !a.IsVpnOrVirtual).SelectMany(a => a.IPv4Addresses).FirstOrDefault();
            KpiPrivateIp.Text = privV4 is not null ? $"Private: {privV4} ({snap.DnsConfig.Timestamp.LocalDateTime:HH:mm:ss})" : "Private: Unavailable";
            KpiPublicIp.Text = snap.PublicIps.Count > 0
                ? $"Public: {string.Join(" / ", snap.PublicIps.Select(p => p.Address))}"
                : _coordinator.Settings.ExternalProviders.OutboundConsentGranted ? "Public: Pending lookup" : "Public: Offline (opt-in)";

            // Charts & Overview Top Apps / Score Explain
            OverviewChart.SetPoints(_liveRing);
            OverviewChartTs.Text = $"Updated {snap.Timestamp.LocalDateTime:HH:mm:ss}";
            if (_trafficRangeMode == "LIVE" && ViewTraffic.Visibility == Visibility.Visible)
                TrafficDetailChart.SetPoints(_liveRing);

            if (ViewOverview.Visibility == Visibility.Visible)
            {
                OverviewAppModeText.Text = snap.IsEtwActive ? "Per-process bytes/sec (ETW active)" : "Socket counts (Admin ETW for bytes)";
                OverviewAppsGrid.ItemsSource = snap.Applications.Take(8).Select(a => new AppRow(
                    a, a.ProcessName, a.SamplePid, a.ActiveConnectionCount, a.ExternalConnectionCount, a.ListeningPortCount,
                    a.IsEtwMeasured ? FormatHelpers.FormatSpeed(a.DownloadBps) : "Admin/ETW",
                    a.IsEtwMeasured ? FormatHelpers.FormatSpeed(a.UploadBps) : "Admin/ETW",
                    a.SignatureStatus,
                    a.IsInBaseline ? "Baselined" : "New",
                    string.Join(", ", a.RemoteEndpoints.Take(2)))).ToList();

                OverviewScoreExplain.Text = score.Deductions.Count == 0
                    ? $"No active deductions.\n{score.ObservableChecks}/{score.TotalChecks} checks observable.\nUnavailable: {score.UnavailableChecks.Count} (see Threats & Baseline)."
                    : string.Join("\n", score.Deductions.Take(5).Select(d => $"−{d.PointsDeducted} [{d.Category}]: {d.Reason}"))
                      + (score.Deductions.Count > 5 ? $"\n… +{score.Deductions.Count - 5} more in Threats & Baseline" : "");
            }

            // Health Pills
            RenderHealthPills(snap);

            // Adapters grid
            if (ViewTraffic.Visibility == Visibility.Visible)
            {
                AdaptersGrid.ItemsSource = snap.Adapters.Select(a => new AdapterRow(
                    a.Name, a.OperationalStatus, a.InterfaceType,
                    FormatHelpers.FormatSpeed(a.DownloadBps), FormatHelpers.FormatSpeed(a.UploadBps),
                    FormatHelpers.FormatBytes(a.BytesReceived), FormatHelpers.FormatBytes(a.BytesSent),
                    string.Join(", ", a.IPv4Addresses), string.Join(", ", a.DnsServers))).ToList();
            }

            // Connections grid
            if (ViewConnections.Visibility == Visibility.Visible)
                RefreshConnectionsGrid();

            // Apps grid
            if (ViewApps.Visibility == Visibility.Visible)
            {
                EtwBannerText.Text = snap.IsEtwActive
                    ? "● ETW Active: Showing real per-process network bytes/sec from Windows Kernel-Network."
                    : $"ℹ {snap.EtwStatusMessage ?? "Standard User mode."} Showing socket counts and remote endpoints; per-app byte throughput requires Administrator ETW.";
                AppsGrid.ItemsSource = snap.Applications.Select(a => new AppRow(
                    a, a.ProcessName, a.SamplePid, a.ActiveConnectionCount, a.ExternalConnectionCount, a.ListeningPortCount,
                    a.IsEtwMeasured ? FormatHelpers.FormatSpeed(a.DownloadBps) : "Admin/ETW",
                    a.IsEtwMeasured ? FormatHelpers.FormatSpeed(a.UploadBps) : "Admin/ETW",
                    a.SignatureStatus,
                    a.IsInBaseline ? "Baselined" : "New / Learning",
                    string.Join(", ", a.RemoteEndpoints.Take(3)))).ToList();
            }

            // LAN grid
            if (ViewLan.Visibility == Visibility.Visible)
            {
                LanGrid.ItemsSource = snap.LanDevices.Select(d => new LanRow(
                    d, d.IpAddress, d.MacAddress, d.Vendor, d.Hostname ?? "—",
                    d.IsLocalHost ? "This PC" : d.IsGateway ? "Gateway" : "Device",
                    d.Acknowledged, d.FirstSeenUtc, d.LastSeenUtc)).ToList();
            }

            // DNS & IP Intel view
            if (ViewDnsIp.Visibility == Visibility.Visible)
            {
                if (snap.PublicIps.Count > 0)
                {
                    var p = snap.PublicIps[0];
                    IntelPublicIpText.Text = string.Join("\n", snap.PublicIps.Select(x => $"IP{x.Family}: {x.Address}"));
                    IntelAsnText.Text = $"ISP: {p.Isp ?? "N/A"} | ASN: {p.Asn ?? "N/A"} | Source: {p.SourceProvider}";
                }
                else
                {
                    IntelPublicIpText.Text = _coordinator.Settings.ExternalProviders.OutboundConsentGranted
                        ? "No response yet — click Refresh"
                        : "Offline (opt-in required in Settings)";
                    IntelAsnText.Text = "Zero outbound IP requests made.";
                }

                IntelProxyText.Text = snap.ProxyVpn.SystemProxyEnabled || !string.IsNullOrEmpty(snap.ProxyVpn.AutoConfigUrl)
                    ? $"Proxy ON: {snap.ProxyVpn.SystemProxyServer ?? snap.ProxyVpn.AutoConfigUrl}"
                    : "Direct (no system proxy)";
                IntelVpnText.Text = snap.ProxyVpn.VpnDetected
                    ? $"Active VPN: {string.Join(", ", snap.ProxyVpn.ActiveVpnAdapters)}"
                    : "No active VPN adapter detected";
                IntelWinHttpText.Text = snap.ProxyVpn.WinHttpProxySummary;
                IntelIpv6Text.Text = snap.ProxyVpn.HasGlobalIPv6
                    ? "Global IPv6 Active (check firewall/VPN leak)"
                    : "No Global IPv6 (Link-local / IPv4 only)";
                IntelDohText.Text = $"DoH: {snap.DnsConfig.DohStatus}";
                IntelTunnelText.Text = snap.ProxyVpn.HasIPv6Tunneling
                    ? $"IPv6 tunneling detected: {string.Join(", ", snap.ProxyVpn.IPv6TunnelDetails)}"
                    : "";
                DnsQueriesGrid.ItemsSource = snap.DnsQueries;
                IpHistoryGrid.ItemsSource = await _repository.GetIpHistoryAsync(DateTimeOffset.UtcNow.AddDays(-30), 100);
            }

            // Baseline & Score Ledger view
            if (ViewBaseline.Visibility == Visibility.Visible)
            {
                BaseStatusText.Text = baseline.IsLearning ? $"Learning ({baseline.ProgressPercent:F0}%)" : "Baseline Active";
                BaseProgress.Value = baseline.ProgressPercent;
                BaseAppsText.Text = baseline.KnownApplications.ToString();
                BaseListenersText.Text = baseline.KnownListeningPorts.ToString();
                BaseAvgRateText.Text = $"↓ {FormatHelpers.FormatSpeed(baseline.BaselineAvgDownloadBps)} / ↑ {FormatHelpers.FormatSpeed(baseline.BaselineAvgUploadBps)}";
                ScoreLedgerGrid.ItemsSource = score.Deductions;
                UnavailableChecksText.Text = score.UnavailableChecks.Count == 0
                    ? "All 10 monitoring checks are currently observable."
                    : string.Join("\n", score.UnavailableChecks.Select(u => "• " + u));
            }

            // Overview recent alerts + KPI count (from in-memory cache!)
            var activeAlerts = _coordinator.ActiveAlertsSnapshot;
            KpiAlerts.Text = activeAlerts.Count.ToString();
            KpiCritHigh.Text = $"{activeAlerts.Count(a => a.Severity == AlertSeverity.Critical)} Crit · {activeAlerts.Count(a => a.Severity == AlertSeverity.High)} High";
            OverviewAlertsGrid.ItemsSource = activeAlerts.Take(12).ToList();

            var errSuffix = string.IsNullOrEmpty(_coordinator.LastError) ? "" : $"  |  ⚠ {_coordinator.LastError}";
            StatusLeftText.Text = $"Last tick: {snap.Timestamp.LocalDateTime:HH:mm:ss}  |  Interval: {_coordinator.Settings.RefreshIntervalMs} ms  |  {(snap.IsEtwActive ? "ETW Active" : "Standard APIs")}{errSuffix}";
            StatusRightText.Text = $"DB: {System.IO.Path.GetFileName(_repository.StorageInfo.ActiveDatabasePath)} ({FormatHelpers.FormatBytes((ulong)Math.Max(0, _repository.StorageInfo.DatabaseSizeBytes))})";
            await Task.CompletedTask;
        });
    }

    private void RenderHealthPills(SystemMonitoringSnapshot snap)
    {
        HealthList.Children.Clear();
        void AddPill(string label, CheckAvailability status)
        {
            var (badge, col) = status switch
            {
                CheckAvailability.Observable => ("ACTIVE", Color.FromRgb(16, 185, 129)),
                CheckAvailability.RequiresAdministrator => ("ADMIN", Color.FromRgb(245, 158, 11)),
                CheckAvailability.DisabledByUser => ("OFF", Color.FromRgb(100, 116, 139)),
                _ => ("N/A", Color.FromRgb(239, 68, 68))
            };
            var row = new DockPanel { Margin = new Thickness(0, 3, 0, 3) };
            var b = new TextBlock { Text = badge, FontSize = 10, FontWeight = FontWeights.Bold, Foreground = new SolidColorBrush(col) };
            DockPanel.SetDock(b, Dock.Right);
            row.Children.Add(b);
            row.Children.Add(new TextBlock { Text = label, FontSize = 12, Foreground = new SolidColorBrush(Color.FromRgb(203, 213, 225)) });
            HealthList.Children.Add(row);
        }

        AddPill("Traffic Counters", snap.Privileges.TrafficMetrics);
        AddPill("TCP/UDP Sockets", snap.Privileges.ConnectionTable);
        AddPill("Per-App Bytes (ETW)", snap.Privileges.PerAppByteCounters);
        AddPill("DNS Config & Cache", snap.Privileges.DnsCache);
        AddPill("Live DNS Stream", snap.Privileges.LiveDnsEtwStream);
        AddPill("Firewall Profiles", snap.Privileges.FirewallProfiles);
        AddPill("Security Event Log", snap.Privileges.WindowsSecurityEventLog);
        AddPill("LAN ARP Discovery", snap.Privileges.LanArpDiscovery);
    }

    private void OnAlertsRaised(IReadOnlyList<SecurityAlert> alerts)
    {
        Dispatcher.InvokeAsync(async () =>
        {
            if (ViewEvents.Visibility == Visibility.Visible)
                await RefreshEventsAsync();
        });
    }

    // ---------- Navigation ----------
    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (ViewOverview is null || sender is not System.Windows.Controls.RadioButton rb || rb.Tag is null) return;
        int idx = int.Parse(rb.Tag.ToString()!);
        FrameworkElement[] views =
        {
            ViewOverview, ViewTraffic, ViewConnections, ViewApps, ViewLan,
            ViewDnsIp, ViewEvents, ViewBaseline, ViewResponse, ViewReports, ViewSettings
        };
        for (int i = 0; i < views.Length; i++)
            views[i].Visibility = i == idx ? Visibility.Visible : Visibility.Collapsed;

        if (idx == 2) RefreshConnectionsGrid();
        if (idx == 6) _ = RefreshEventsAsync();
        if (idx == 8) _ = RefreshAuditAsync();
        if (idx == 9) _ = RefreshReportSummaryAsync();
        if (idx == 10) { LoadSettingsIntoUi(); UpdateStorageBanner(); }
    }

    // ---------- Top bar controls ----------
    private void PauseResume_Click(object sender, RoutedEventArgs e)
    {
        if (_coordinator.State == MonitoringState.Running) _coordinator.Pause();
        else if (_coordinator.State == MonitoringState.Paused) _coordinator.Resume();
    }

    private async void StartStop_Click(object sender, RoutedEventArgs e)
    {
        if (_coordinator.State == MonitoringState.Stopped) await _coordinator.StartAsync();
        else await _coordinator.StopAsync();
    }

    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        if (WindowsPrivilegeHelper.TryRestartAsAdministrator())
        {
            _explicitExit = true;
            Close();
        }
    }

    // ---------- Traffic History ----------
    private async void TrafficRange_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string mode) return;
        _trafficRangeMode = mode;
        if (mode == "LIVE")
        {
            TrafficDetailChart.SetPoints(_liveRing);
            return;
        }
        var now = DateTimeOffset.UtcNow;
        var from = mode switch
        {
            "1H" => now.AddHours(-1),
            "24H" => now.AddDays(-1),
            "7D" => now.AddDays(-7),
            "30D" => now.AddDays(-30),
            "90D" => now.AddDays(-90),
            _ => now.AddHours(-1)
        };
        var samples = await _repository.GetTrafficHistoryAsync("__TOTAL__", from, now);
        TrafficDetailChart.SetPoints(samples.Select(s => new LiveTrafficChart.DataPoint(s.Timestamp, s.DownloadBps, s.UploadBps)).ToList());
    }

    // ---------- Connections & Process Inspector ----------
    private void ConnFilter_Changed(object sender, EventArgs e) => RefreshConnectionsGrid();

    private void RefreshConnectionsGrid()
    {
        if (ConnectionsGrid is null) return;
        var q = ConnSearchBox.Text?.Trim() ?? "";
        var filterIdx = ConnFilterCombo.SelectedIndex;

        IEnumerable<ConnectionEntry> src = _latestConnections;
        src = filterIdx switch
        {
            1 => src.Where(c => c.IsExternal),
            2 => src.Where(c => c.Direction == ConnectionDirection.Listening),
            3 => src.Where(c => c.IsNew),
            4 => src.Where(c => c.State.Equals("SynSent", StringComparison.OrdinalIgnoreCase)),
            _ => src
        };
        if (!string.IsNullOrEmpty(q))
        {
            src = src.Where(c =>
                c.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.RemoteAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.LocalAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.RemotePort.ToString().Contains(q) ||
                c.LocalPort.ToString().Contains(q) ||
                c.State.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        ConnectionsGrid.ItemsSource = src.Take(1000).Select(c => new ConnRow(
            c, c.Protocol, c.AddressFamily, c.ProcessName, c.ProcessId,
            c.LocalAddress, c.LocalPort, c.RemoteAddress, c.RemotePort,
            c.State, c.RemoteScope.ToString(), FormatHelpers.FormatDuration(c.Duration), c.SignatureStatus)).ToList();
    }

    private void InspectSelectedConn_Click(object sender, RoutedEventArgs e)
    {
        if (ConnectionsGrid.SelectedItem is ConnRow row) OpenInspector(row.ProcessId);
    }

    private void InspectSelectedApp_Click(object sender, RoutedEventArgs e)
    {
        if (AppsGrid.SelectedItem is AppRow row) OpenInspector(row.SamplePid);
    }

    private void OpenInspector(int pid)
    {
        var details = _coordinator.InspectProcess(pid);
        new ProcessInspectorDialog(details, _responseGuard, _intelClient, _coordinator.Settings) { Owner = this }.ShowDialog();
    }

    // ---------- Local Network ----------
    private async void LanScan_Click(object sender, RoutedEventArgs e)
    {
        LanScanBtn.IsEnabled = false;
        LanStatusText.Text = "Scanning your authorized local RFC1918 /24 subnet (rate-limited ICMP)…";
        try
        {
            var devices = await _coordinator.TriggerAuthorizedLanScanAsync();
            LanStatusText.Text = $"Scan complete: {devices.Count} device(s) recorded in local inventory.";
        }
        finally
        {
            LanScanBtn.IsEnabled = true;
        }
    }

    private async void AckLanDevice_Click(object sender, RoutedEventArgs e)
    {
        if (LanGrid.SelectedItem is not LanRow row) return;
        await _repository.AcknowledgeLanDeviceAsync(row.MacAddress, true);
        LanStatusText.Text = $"Acknowledged device {row.IpAddress} ({row.MacAddress}).";
    }

    // ---------- DNS & IP Intel ----------
    private async void RefreshPublicIp_Click(object sender, RoutedEventArgs e)
    {
        if (!_coordinator.Settings.ExternalProviders.OutboundConsentGranted ||
            _coordinator.Settings.ExternalProviders.PublicIpProvider == PublicIpProviderKind.None)
        {
            System.Windows.MessageBox.Show(
                "External Public IP lookups are disabled (offline mode).\n\nTo enable, go to Settings → Optional External Providers, choose a provider (e.g., Ipify or IpInfo), and grant consent.",
                "Offline Privacy Mode", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var ips = await _coordinator.RefreshPublicIpNowAsync();
        IntelPublicIpText.Text = ips.Count > 0
            ? string.Join("\n", ips.Select(x => $"IP{x.Family}: {x.Address}"))
            : "Lookup failed (offline or rate limited).";
    }

    // ---------- Security Events ----------
    private async void EventFilter_Changed(object sender, EventArgs e) => await RefreshEventsAsync();
    private async void RefreshEvents_Click(object sender, RoutedEventArgs e) => await RefreshEventsAsync();

    private async Task RefreshEventsAsync()
    {
        if (EventsGrid is null) return;
        AlertSeverity? minSev = EventSeverityCombo.SelectedIndex switch
        {
            1 => AlertSeverity.Critical,
            2 => AlertSeverity.High,
            3 => AlertSeverity.Medium,
            4 => AlertSeverity.Informational,
            _ => null
        };
        AlertStatus? status = EventStatusCombo.SelectedIndex switch
        {
            1 => AlertStatus.Active,
            2 => AlertStatus.Acknowledged,
            _ => null
        };
        var alerts = await _repository.GetAlertsAsync(minSev, status, EventSearchBox.Text, 500);
        EventsGrid.ItemsSource = alerts;
    }

    private void EventsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not SecurityAlert a) return;
        EventDetailTitle.Text = a.Title;
        EventDetailMeta.Text = $"Severity: {a.Severity}  |  Evidence: {a.EpistemicTag}  |  Module: {a.Module}  |  Status: {a.Status}";
        EventDetailReason.Text = a.Reason;
        EventDetailSteps.Text = a.InvestigationSteps;
        EventDetailAction.Text = a.RecommendedAction;
        EventNoteBox.Text = a.UserNote ?? "";
    }

    private async void AckEvent_Click(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not SecurityAlert a) return;
        await _repository.UpdateAlertStatusAsync(a.Id, AlertStatus.Acknowledged, EventNoteBox.Text);
        await _coordinator.ReloadActiveAlertsCacheAsync();
        await RefreshEventsAsync();
    }

    private void InspectEventProcess_Click(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is SecurityAlert { RelatedProcessId: > 0 } a)
            OpenInspector(a.RelatedProcessId.Value);
    }

    // ---------- Baseline & Response ----------
    private async void ResetBaseline_Click(object sender, RoutedEventArgs e)
    {
        await RunConfirmedActionAsync(SafeActionPolicy.BuildRequest(RepairActionKind.ResetBaseline));
    }

    private async void RepairAction_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string tag) return;
        if (!Enum.TryParse<RepairActionKind>(tag, out var kind)) return;
        await RunConfirmedActionAsync(SafeActionPolicy.BuildRequest(kind));
    }

    private async void RestartAdapter_Click(object sender, RoutedEventArgs e)
    {
        var active = _latestAdapters.FirstOrDefault(a => a.IsUp && !a.IsVpnOrVirtual)?.Name;
        if (string.IsNullOrEmpty(active))
        {
            System.Windows.MessageBox.Show("No active physical adapter found.", "NETSHIELD PRO");
            return;
        }
        await RunConfirmedActionAsync(SafeActionPolicy.BuildRequest(RepairActionKind.RestartAdapter, active));
    }

    private async Task RunConfirmedActionAsync(ActionRequest req)
    {
        var dlg = new ActionConfirmDialog(req, WindowsPrivilegeHelper.IsAdministrator()) { Owner = this };
        if (dlg.ShowDialog() != true) return;
        var res = await _responseGuard.ExecuteAsync(req with { IsUserConfirmed = true });
        System.Windows.MessageBox.Show(
            string.IsNullOrWhiteSpace(res.Output) ? res.Message : $"{res.Message}\n\n{res.Output}",
            "NETSHIELD PRO — Action Result",
            MessageBoxButton.OK,
            res.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
        await RefreshAuditAsync();
    }

    private async void RefreshAudit_Click(object sender, RoutedEventArgs e) => await RefreshAuditAsync();
    private async Task RefreshAuditAsync()
    {
        if (AuditGrid is null) return;
        AuditGrid.ItemsSource = await _repository.GetAuditLogsAsync(300);
    }

    // ---------- Reports & Exports ----------
    private async void ReportPeriod_Changed(object sender, SelectionChangedEventArgs e) => await RefreshReportSummaryAsync();
    private async void RefreshSummary_Click(object sender, RoutedEventArgs e) => await RefreshReportSummaryAsync();

    private (DateTimeOffset From, DateTimeOffset To, string Label) GetSelectedReportPeriod()
    {
        var days = 1;
        if (ReportPeriodCombo?.SelectedItem is ComboBoxItem ci && int.TryParse(ci.Tag?.ToString(), out var d))
            days = d;
        var to = DateTimeOffset.UtcNow;
        return (to.AddDays(-days), to, $"Last {days} day(s)");
    }

    private async Task RefreshReportSummaryAsync()
    {
        if (ReportSummaryText is null) return;
        var (from, to, label) = GetSelectedReportPeriod();
        var s = await _repository.BuildSummaryAsync(from, to, label);
        ReportSummaryText.Text =
            $"Period: {s.PeriodLabel} ({s.FromUtc.LocalDateTime:yyyy-MM-dd HH:mm} → {s.ToUtc.LocalDateTime:yyyy-MM-dd HH:mm})\n" +
            $"Downloaded: {FormatHelpers.FormatBytes(s.TotalBytesReceived)} (Peak {FormatHelpers.FormatSpeed(s.PeakDownloadBps)})   |   " +
            $"Uploaded: {FormatHelpers.FormatBytes(s.TotalBytesSent)} (Peak {FormatHelpers.FormatSpeed(s.PeakUploadBps)})\n" +
            $"Alerts: {s.TotalAlerts} total ({s.CriticalAlerts} Critical, {s.HighAlerts} High, {s.MediumAlerts} Medium, {s.InfoAlerts} Info)\n" +
            $"DNS changes: {s.DnsChanges}   |   IP changes: {s.IpChanges}   |   User-approved actions: {s.UserApprovedActions}";
    }

    private async void ExportHtml_Click(object sender, RoutedEventArgs e) => await ExportAsync("HTML Report|*.html", "html");
    private async void ExportJson_Click(object sender, RoutedEventArgs e) => await ExportAsync("JSON Bundle|*.json", "json");
    private async void ExportCsv_Click(object sender, RoutedEventArgs e) => await ExportAsync("CSV Alerts|*.csv", "csv");

    private async Task ExportAsync(string filter, string kind)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Filter = filter,
            FileName = $"NetShieldPro_Report_{DateTime.Now:yyyyMMdd_HHmm}.{kind}"
        };
        if (dlg.ShowDialog() != true) return;
        var (from, to, label) = GetSelectedReportPeriod();
        var summary = await _repository.BuildSummaryAsync(from, to, label);
        var alerts = (await _repository.GetAlertsAsync(limit: 2000)).Where(a => a.Timestamp >= from).ToList();
        var audit = await _repository.GetAuditLogsAsync(500);

        if (kind == "html") await ReportExporter.ExportIncidentHtmlAsync(dlg.FileName, summary, _coordinator.LatestScore, alerts, audit);
        else if (kind == "json") await ReportExporter.ExportAlertsJsonAsync(dlg.FileName, summary, _coordinator.LatestScore, alerts, audit);
        else await ReportExporter.ExportAlertsCsvAsync(dlg.FileName, alerts);

        System.Windows.MessageBox.Show($"Report saved to:\n{dlg.FileName}", "Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    // ---------- Settings ----------
    private void LoadSettingsIntoUi()
    {
        _loadingSettingsUi = true;
        var s = _coordinator.Settings;
        SetRefreshMs.Text = s.RefreshIntervalMs.ToString();
        SetSensitivity.SelectedIndex = s.Sensitivity switch { AlertSensitivity.Low => 0, AlertSensitivity.High => 2, _ => 1 };
        SetDesktopNotif.IsChecked = s.DesktopNotificationsEnabled;
        SetSound.IsChecked = s.SoundAlertsEnabled;
        SetTrayClose.IsChecked = s.MinimizeToTrayOnClose;
        SetRetentionDays.Text = s.RetentionDays.ToString();

        ModTraffic.IsChecked = s.Modules.TrafficMonitor;
        ModConns.IsChecked = s.Modules.ConnectionMonitor;
        ModEtw.IsChecked = s.Modules.EtwPerAppAndDns;
        ModDns.IsChecked = s.Modules.DnsConfigAndCache;
        ModFirewall.IsChecked = s.Modules.FirewallAndSecurityLogs;
        ModProxy.IsChecked = s.Modules.ProxyAndVpnMonitor;
        ModLan.IsChecked = s.Modules.LanPassiveDiscovery;
        ModAnomaly.IsChecked = s.Modules.BaselineAnomalyEngine;

        SetExternalConsent.IsChecked = s.ExternalProviders.OutboundConsentGranted;
        SetPublicIpProvider.SelectedIndex = (int)s.ExternalProviders.PublicIpProvider;
        SetCustomPublicIpUrl.Text = s.ExternalProviders.CustomPublicIpUrl ?? "";
        SetRepProvider.SelectedIndex = (int)s.ExternalProviders.ReputationProvider;
        SetUseDpapi.IsChecked = s.ExternalProviders.UseDpapiForApiKey;
        SetRepApiKey.Password = SecretProtector.Unprotect(s.ExternalProviders.ReputationApiKeyEncrypted);
        _loadingSettingsUi = false;
    }

    private void ExternalConsent_Checked(object sender, RoutedEventArgs e)
    {
        if (_loadingSettingsUi) return;
        var dlg = new ConsentDialog(
            "• Public IP Provider: sends an empty HTTPS GET to your selected endpoint (e.g., api.ipify.org or ipinfo.io) so the service can echo your public IP/ASN.\n" +
            "• IP Reputation Provider: sends ONLY a specific external IP address (and your API key) when you click 'Lookup Selected IP'.\n" +
            "• Local RFC1918/private IPs are never sent externally.")
        { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            _loadingSettingsUi = true;
            SetExternalConsent.IsChecked = false;
            _loadingSettingsUi = false;
        }
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var s = _coordinator.Settings;
        if (int.TryParse(SetRefreshMs.Text, out var ms)) s.RefreshIntervalMs = Math.Clamp(ms, 500, 10_000);
        if (int.TryParse(SetRetentionDays.Text, out var days)) s.RetentionDays = Math.Clamp(days, 7, 365);
        s.Sensitivity = SetSensitivity.SelectedIndex switch { 0 => AlertSensitivity.Low, 2 => AlertSensitivity.High, _ => AlertSensitivity.Balanced };
        s.DesktopNotificationsEnabled = SetDesktopNotif.IsChecked == true;
        s.SoundAlertsEnabled = SetSound.IsChecked == true;
        s.MinimizeToTrayOnClose = SetTrayClose.IsChecked == true;

        s.Modules.TrafficMonitor = ModTraffic.IsChecked == true;
        s.Modules.ConnectionMonitor = ModConns.IsChecked == true;
        s.Modules.EtwPerAppAndDns = ModEtw.IsChecked == true;
        s.Modules.DnsConfigAndCache = ModDns.IsChecked == true;
        s.Modules.FirewallAndSecurityLogs = ModFirewall.IsChecked == true;
        s.Modules.ProxyAndVpnMonitor = ModProxy.IsChecked == true;
        s.Modules.LanPassiveDiscovery = ModLan.IsChecked == true;
        s.Modules.BaselineAnomalyEngine = ModAnomaly.IsChecked == true;

        s.ExternalProviders.OutboundConsentGranted = SetExternalConsent.IsChecked == true;
        if (s.ExternalProviders.OutboundConsentGranted && s.ExternalProviders.ConsentGrantedAtUtc is null)
            s.ExternalProviders.ConsentGrantedAtUtc = DateTimeOffset.UtcNow;
        s.ExternalProviders.PublicIpProvider = (PublicIpProviderKind)Math.Max(0, SetPublicIpProvider.SelectedIndex);
        s.ExternalProviders.CustomPublicIpUrl = string.IsNullOrWhiteSpace(SetCustomPublicIpUrl.Text) ? null : SetCustomPublicIpUrl.Text.Trim();
        s.ExternalProviders.ReputationProvider = (ReputationProviderKind)Math.Max(0, SetRepProvider.SelectedIndex);
        s.ExternalProviders.UseDpapiForApiKey = SetUseDpapi.IsChecked == true;
        s.ExternalProviders.ReputationApiKeyEncrypted = SecretProtector.Protect(SetRepApiKey.Password, s.ExternalProviders.UseDpapiForApiKey);

        await _coordinator.UpdateSettingsAsync(s);
        UpdatePrivacyPill();
        UpdateStorageBanner();
        System.Windows.MessageBox.Show("Settings saved to local database.", "NETSHIELD PRO", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void PurgeHistory_Click(object sender, RoutedEventArgs e)
    {
        var r = System.Windows.MessageBox.Show(
            "Delete all stored traffic, connection, DNS, IP, and security alert history from the local SQLite database? (Audit log and settings are preserved.)",
            "Confirm History Purge", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (r != MessageBoxResult.Yes) return;
        await _repository.PurgeAllHistoryAsync();
        await _repository.AddAuditLogAsync(new AuditLogEntry
        {
            ActionType = "PurgeHistory", Target = _repository.StorageInfo.ActiveDatabasePath,
            UserConfirmed = true, Outcome = "Success", Details = "Local history purged by user."
        });
        UpdateStorageBanner();
        await RefreshEventsAsync();
    }
}
