using System.Collections.Concurrent;
using System.Text.Json;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;

namespace NetShieldPro.Application;

public sealed class MonitoringCoordinator : IDisposable
{
    private readonly IAdapterTrafficCollector _trafficCollector;
    private readonly IConnectionCollector _connectionCollector;
    private readonly IDnsCollector _dnsCollector;
    private readonly IProxyVpnCollector _proxyVpnCollector;
    private readonly IFirewallCollector _firewallCollector;
    private readonly ILanDiscoveryCollector _lanCollector;
    private readonly IEtwNetworkMonitor _etwMonitor;
    private readonly IExternalIntelligenceClient _externalClient;
    private readonly INetworkRepository _repository;
    private readonly INotificationService? _notifications;

    private readonly ConnectionDiffEngine _connDiff = new();
    private readonly ConfigDiffEngine _configDiff = new();
    private readonly AnomalyEngine _anomaly = new();

    private readonly ConcurrentQueue<TrafficSample> _pendingTraffic = new();
    private readonly ConcurrentQueue<SecurityAlert> _pendingAlerts = new();
    private readonly ConcurrentQueue<DnsQueryEntry> _pendingDnsQueries = new();
    private readonly ConcurrentQueue<ConnectionEntry> _pendingNewConns = new();
    private readonly ConcurrentQueue<(ConnectionEntry Entry, TimeSpan Duration)> _pendingClosedConns = new();
    private readonly ConcurrentQueue<BaselineEntry> _pendingBaseline = new();
    private readonly ConcurrentQueue<DnsConfigSnapshot> _pendingDnsConfigs = new();
    private readonly List<SecurityAlert> _activeAlertsCache = new();
    private readonly object _alertCacheLock = new();
    private readonly List<DnsQueryEntry> _recentDnsRing = new();
    private readonly Dictionary<string, (long Rx, long Tx)> _cumulativeAppBytes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _appFirstSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenLanMacs = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _cts;
    private Task? _fastLoopTask;
    private Task? _flushLoopTask;
    private readonly object _stateLock = new();

    private DnsConfigSnapshot _lastDnsConfig = new();
    private ProxyVpnSnapshot _lastProxyVpn = new();
    private FirewallSnapshot _lastFirewall = new();
    private List<LanDevice> _lastLanDevices = new();
    private List<IpAddressInfo> _lastPublicIps = new();
    private List<AdapterSnapshot> _lastAdapters = new();
    private List<ConnectionEntry> _lastConnections = new();
    private DateTimeOffset _lastConfigPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastFirewallPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastLanPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastPublicIpPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastDbSampleAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastRetentionRun = DateTimeOffset.MinValue;
    private DateTimeOffset _lastEventLogRead = DateTimeOffset.UtcNow.AddMinutes(-5);
    private bool _lanScanInProgress;
    private bool _firewallPollInProgress;
    private bool _paused;

    public MonitoringState State { get; private set; } = MonitoringState.Stopped;
    public AppSettings Settings { get; private set; } = new();
    public SystemMonitoringSnapshot LatestSnapshot { get; private set; } = new();
    public SecurityScoreReport LatestScore { get; private set; } = new();
    public BaselineSummary LatestBaseline => _anomaly.GetSummary();
    public string? LastError { get; private set; }
    public DateTimeOffset LastFirewallCheckUtc => _lastFirewall.Timestamp;
    public IReadOnlyList<SecurityAlert> ActiveAlertsSnapshot
    {
        get { lock (_alertCacheLock) return _activeAlertsCache.ToList(); }
    }

    public event Action<SystemMonitoringSnapshot, SecurityScoreReport, BaselineSummary>? SnapshotUpdated;
    public event Action<IReadOnlyList<SecurityAlert>>? AlertsRaised;
    public event Action<MonitoringState>? StateChanged;

    public MonitoringCoordinator(
        IAdapterTrafficCollector trafficCollector,
        IConnectionCollector connectionCollector,
        IDnsCollector dnsCollector,
        IProxyVpnCollector proxyVpnCollector,
        IFirewallCollector firewallCollector,
        ILanDiscoveryCollector lanCollector,
        IEtwNetworkMonitor etwMonitor,
        IExternalIntelligenceClient externalClient,
        INetworkRepository repository,
        INotificationService? notifications = null)
    {
        _trafficCollector = trafficCollector;
        _connectionCollector = connectionCollector;
        _dnsCollector = dnsCollector;
        _proxyVpnCollector = proxyVpnCollector;
        _firewallCollector = firewallCollector;
        _lanCollector = lanCollector;
        _etwMonitor = etwMonitor;
        _externalClient = externalClient;
        _repository = repository;
        _notifications = notifications;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await _repository.InitializeAsync(ct);
        Settings = await _repository.LoadSettingsAsync(ct);
        var baseline = await _repository.GetBaselineEntriesAsync(ct: ct);
        _anomaly.LoadBaseline(baseline);
        _lastLanDevices = await _repository.GetLanDevicesAsync(ct);
        foreach (var d in _lastLanDevices)
            _seenLanMacs.Add(d.MacAddress);
        await ReloadActiveAlertsCacheAsync(ct);
    }

    public async Task ReloadActiveAlertsCacheAsync(CancellationToken ct = default)
    {
        var active = await _repository.GetAlertsAsync(status: AlertStatus.Active, limit: 150, ct: ct);
        lock (_alertCacheLock)
        {
            _activeAlertsCache.Clear();
            _activeAlertsCache.AddRange(active);
        }
    }

    public async Task StartAsync()
    {
        lock (_stateLock)
        {
            if (State == MonitoringState.Running) return;
            _paused = false;
            SetState(MonitoringState.Starting);
            _cts = new CancellationTokenSource();
        }

        if (Settings.Modules.EtwPerAppAndDns)
            _etwMonitor.TryStart();

        var ct = _cts.Token;
        _fastLoopTask = Task.Run(() => FastMonitoringLoopAsync(ct), ct);
        _flushLoopTask = Task.Run(() => PersistenceFlushLoopAsync(ct), ct);
        SetState(MonitoringState.Running);
        await Task.CompletedTask;
    }

    public void Pause()
    {
        if (State != MonitoringState.Running) return;
        _paused = true;
        SetState(MonitoringState.Paused);
    }

    public void Resume()
    {
        if (State != MonitoringState.Paused) return;
        _paused = false;
        SetState(MonitoringState.Running);
    }

    public async Task StopAsync()
    {
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            cts = _cts;
            _cts = null;
        }

        if (cts is not null)
        {
            cts.Cancel();
            try
            {
                if (_fastLoopTask is not null) await _fastLoopTask;
                if (_flushLoopTask is not null) await _flushLoopTask;
            }
            catch (OperationCanceledException) { }
            cts.Dispose();
        }

        _etwMonitor.Stop();
        await FlushPendingAsync(CancellationToken.None);
        SetState(MonitoringState.Stopped);
    }

    public async Task UpdateSettingsAsync(AppSettings newSettings)
    {
        Settings = newSettings;
        await _repository.SaveSettingsAsync(newSettings);
        if (newSettings.Modules.EtwPerAppAndDns && State == MonitoringState.Running && !_etwMonitor.IsRunning)
            _etwMonitor.TryStart();
        else if (!newSettings.Modules.EtwPerAppAndDns && _etwMonitor.IsRunning)
            _etwMonitor.Stop();
    }

    public async Task ResetBaselineAsync()
    {
        _anomaly.ResetBaseline();
        await _repository.ClearBaselineAsync();
    }

    public async Task<List<LanDevice>> TriggerAuthorizedLanScanAsync(CancellationToken ct = default)
    {
        if (_lanScanInProgress) return _lastLanDevices;
        _lanScanInProgress = true;
        try
        {
            var adapters = _lastAdapters.Count > 0 ? _lastAdapters : _trafficCollector.Collect();
            var devices = await _lanCollector.ScanAuthorizedLocalSubnetsAsync(adapters, ct);
            await MergeLanDevicesAsync(devices, ct);
            return _lastLanDevices;
        }
        finally
        {
            _lanScanInProgress = false;
        }
    }

    public async Task<List<IpAddressInfo>> RefreshPublicIpNowAsync(CancellationToken ct = default)
    {
        var ips = await _externalClient.LookupPublicIpAsync(Settings.ExternalProviders, ct);
        if (ips.Count > 0)
        {
            var alerts = _configDiff.DiffPublicIps(ips);
            _lastPublicIps = ips;
            await _repository.SaveIpHistoryAsync(ips, ct);
            if (alerts.Count > 0) EmitAlerts(alerts);
        }
        _lastPublicIpPoll = DateTimeOffset.UtcNow;
        return _lastPublicIps;
    }

    public ProcessInspectionDetails InspectProcess(int pid) =>
        _connectionCollector.InspectProcess(pid, _lastConnections, _recentDnsRing.ToList());

    private async Task FastMonitoringLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var loopStart = DateTimeOffset.UtcNow;
            try
            {
                if (!_paused)
                {
                    await ExecuteTickAsync(loopStart, ct);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
            }

            var targetDelay = Math.Clamp(Settings.RefreshIntervalMs, 500, 10_000);
            var elapsed = (int)(DateTimeOffset.UtcNow - loopStart).TotalMilliseconds;
            var remaining = Math.Max(150, targetDelay - elapsed);
            try { await Task.Delay(remaining, ct); } catch (OperationCanceledException) { break; }
        }
    }

    private async Task ExecuteTickAsync(DateTimeOffset now, CancellationToken ct)
    {
        var newAlerts = new List<SecurityAlert>();

        // 1. Traffic & adapters (~1s)
        var adapters = Settings.Modules.TrafficMonitor
            ? _trafficCollector.Collect(Settings.MonitoredAdapterIds)
            : _lastAdapters;
        _lastAdapters = adapters;

        double totalDown = adapters.Where(a => a.IsUp && !a.IsVpnOrVirtual).Sum(a => a.DownloadBps);
        double totalUp = adapters.Where(a => a.IsUp && !a.IsVpnOrVirtual).Sum(a => a.UploadBps);
        // Fallback if only VPN adapter is up
        if (totalDown == 0 && totalUp == 0 && adapters.Any(a => a.IsUp))
        {
            totalDown = adapters.Where(a => a.IsUp).Sum(a => a.DownloadBps);
            totalUp = adapters.Where(a => a.IsUp).Sum(a => a.UploadBps);
        }
        ulong totalRx = (ulong)adapters.Where(a => !a.IsVpnOrVirtual).Sum(a => (long)a.BytesReceived);
        ulong totalTx = (ulong)adapters.Where(a => !a.IsVpnOrVirtual).Sum(a => (long)a.BytesSent);

        newAlerts.AddRange(_configDiff.DiffAdapters(adapters));

        // 2. Active connections & diff (~1s)
        ConnectionDiffResult connDiff;
        if (Settings.Modules.ConnectionMonitor)
        {
            var rawConns = _connectionCollector.Collect();
            connDiff = _connDiff.Update(rawConns, now);
            _lastConnections = connDiff.EnrichedConnections;
        }
        else
        {
            connDiff = new ConnectionDiffResult();
        }

        // 3. ETW per-app byte rates & live DNS stream (Admin only)
        var etwRates = _etwMonitor.IsRunning
            ? _etwMonitor.DrainPerProcessRates()
            : new Dictionary<int, (long RxBytes, long TxBytes, double RxBps, double TxBps)>();

        if (_etwMonitor.IsRunning)
        {
            var liveDns = _etwMonitor.DrainLiveDnsQueries(200);
            AppendDnsQueries(liveDns);
        }

        // 4. Aggregate per-application usage
        var apps = BuildApplicationUsage(connDiff.EnrichedConnections, etwRates, now);

        // 5. Medium poll: DNS config/cache & Proxy/VPN (default 5s)
        if ((now - _lastConfigPoll).TotalSeconds >= Math.Max(2, Settings.ConfigPollIntervalSeconds))
        {
            _lastConfigPoll = now;
            if (Settings.Modules.DnsConfigAndCache)
            {
                var dnsCfg = _dnsCollector.CollectConfig();
                var dnsAlerts = _configDiff.DiffDns(dnsCfg);
                if (dnsAlerts.Count > 0)
                {
                    newAlerts.AddRange(dnsAlerts);
                    _pendingDnsConfigs.Enqueue(dnsCfg);
                }
                else if (_lastDnsConfig.AdapterDnsServers.Count == 0)
                {
                    _pendingDnsConfigs.Enqueue(dnsCfg);
                }
                _lastDnsConfig = dnsCfg;

                if (!_etwMonitor.IsRunning)
                {
                    var cacheEntries = _dnsCollector.CollectCache();
                    AppendDnsQueries(cacheEntries.Take(80));
                }
            }

            if (Settings.Modules.ProxyAndVpnMonitor)
            {
                var pv = _proxyVpnCollector.Collect(adapters);
                newAlerts.AddRange(_configDiff.DiffProxyVpn(pv));
                _lastProxyVpn = pv;
            }
        }

        // 6. Slow poll: Firewall profile & Windows Security Event Log (default 10s, off fast loop so cold COM scan never stalls 1s ticks!)
        if (Settings.Modules.FirewallAndSecurityLogs &&
            !_firewallPollInProgress &&
            (now - _lastFirewallPoll).TotalSeconds >= Math.Max(5, Settings.FirewallPollIntervalSeconds))
        {
            _lastFirewallPoll = now;
            _firewallPollInProgress = true;
            var since = _lastEventLogRead;
            _lastEventLogRead = now;
            _ = Task.Run(() =>
            {
                try
                {
                    var fw = _firewallCollector.Collect();
                    var fwAlerts = _configDiff.DiffFirewall(fw);
                    _lastFirewall = fw;

                    var evtAlerts = _firewallCollector.ReadRecentEvents(since);
                    var all = fwAlerts.Concat(evtAlerts).ToList();
                    if (all.Count > 0) EmitAlerts(all);
                }
                catch (Exception ex)
                {
                    LastError = $"Firewall poll error: {ex.Message}";
                }
                finally
                {
                    _firewallPollInProgress = false;
                }
            }, ct);
        }

        // 7. Passive LAN neighbor cache (30s)
        if (Settings.Modules.LanPassiveDiscovery && (now - _lastLanPoll).TotalSeconds >= 30)
        {
            _lastLanPoll = now;
            var passive = _lanCollector.ReadPassiveNeighbors(adapters);
            await MergeLanDevicesAsync(passive, ct);
        }

        // 8. Optional consent-gated Public IP lookup
        if (Settings.ExternalProviders.OutboundConsentGranted &&
            Settings.ExternalProviders.PublicIpProvider != PublicIpProviderKind.None &&
            (now - _lastPublicIpPoll).TotalMinutes >= Math.Max(1, Settings.ExternalProviders.PublicIpIntervalMinutes))
        {
            _lastPublicIpPoll = now;
            _ = Task.Run(() => RefreshPublicIpNowAsync(ct), ct);
        }

        // 9. Build snapshot
        var priv = WindowsPrivilegeHelper.BuildStatus(Settings, _etwMonitor.IsRunning, _lastFirewall.IsAvailable);
        List<DnsQueryEntry> dnsSnapshot;
        lock (_recentDnsRing)
            dnsSnapshot = _recentDnsRing.TakeLast(150).Reverse().ToList();

        var snapshot = new SystemMonitoringSnapshot
        {
            Timestamp = now,
            Adapters = adapters,
            TotalDownloadBps = totalDown,
            TotalUploadBps = totalUp,
            TotalBytesReceived = totalRx,
            TotalBytesSent = totalTx,
            Connections = connDiff.EnrichedConnections,
            Applications = apps,
            DnsConfig = _lastDnsConfig,
            DnsQueries = dnsSnapshot,
            ProxyVpn = _lastProxyVpn,
            Firewall = _lastFirewall,
            LanDevices = _lastLanDevices.ToList(),
            PublicIps = _lastPublicIps.ToList(),
            Privileges = priv,
            IsEtwActive = _etwMonitor.IsRunning,
            EtwStatusMessage = _etwMonitor.StatusMessage
        };

        // 10. Anomaly & baseline evaluation
        var (anomalyAlerts, touchedBaseline) = _anomaly.Evaluate(
            snapshot, connDiff, Settings.Sensitivity, Settings.Modules.BaselineAnomalyEngine);
        newAlerts.AddRange(anomalyAlerts);

        foreach (var be in touchedBaseline)
            _pendingBaseline.Enqueue(be);

        // Queue DB traffic rollup every 10s to save USB flash wear
        if ((now - _lastDbSampleAt).TotalSeconds >= 10)
        {
            _lastDbSampleAt = now;
            _pendingTraffic.Enqueue(new TrafficSample
            {
                Timestamp = now,
                AdapterId = "__TOTAL__",
                DownloadBps = totalDown,
                UploadBps = totalUp,
                TotalBytesReceived = totalRx,
                TotalBytesSent = totalTx
            });
            foreach (var a in adapters.Where(x => x.IsUp))
            {
                _pendingTraffic.Enqueue(new TrafficSample
                {
                    Timestamp = now,
                    AdapterId = a.Id,
                    DownloadBps = a.DownloadBps,
                    UploadBps = a.UploadBps,
                    TotalBytesReceived = a.BytesReceived,
                    TotalBytesSent = a.BytesSent
                });
            }
        }

        foreach (var nc in connDiff.NewConnections.Take(100))
            _pendingNewConns.Enqueue(nc);
        foreach (var cc in connDiff.ClosedConnections.Take(100))
            _pendingClosedConns.Enqueue(cc);

        if (newAlerts.Count > 0)
            EmitAlerts(newAlerts);

        // Compute transparent Security Score from in-memory alert cache (no per-second SQLite hit!)
        List<SecurityAlert> activeAlerts;
        lock (_alertCacheLock)
            activeAlerts = _activeAlertsCache.ToList();
        var score = SecurityScoreEngine.Evaluate(snapshot, activeAlerts, _lastLanDevices);

        LatestSnapshot = snapshot;
        LatestScore = score;
        SnapshotUpdated?.Invoke(snapshot, score, _anomaly.GetSummary());

        // Twice-daily retention maintenance (safely caught & reported)
        if ((now - _lastRetentionRun).TotalHours >= 12)
        {
            _lastRetentionRun = now;
            try { await _repository.ApplyRetentionPolicyAsync(Settings.RetentionDays, Settings.MaxDatabaseSizeMb, ct); }
            catch (Exception ex) { LastError = $"Retention error: {ex.Message}"; }
        }
    }

    private List<ApplicationUsage> BuildApplicationUsage(
        IReadOnlyList<ConnectionEntry> conns,
        Dictionary<int, (long RxBytes, long TxBytes, double RxBps, double TxBps)> etwRates,
        DateTimeOffset now)
    {
        var grouped = conns.GroupBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase);
        var list = new List<ApplicationUsage>();

        foreach (var g in grouped)
        {
            var first = g.First();
            if (!_appFirstSeen.TryGetValue(g.Key, out var fs))
            {
                fs = now;
                _appFirstSeen[g.Key] = fs;
            }

            long rx = 0, tx = 0;
            double rxBps = 0, txBps = 0;
            bool etwMeasured = false;
            foreach (var pid in g.Select(x => x.ProcessId).Distinct())
            {
                if (etwRates.TryGetValue(pid, out var rate))
                {
                    rx += rate.RxBytes;
                    tx += rate.TxBytes;
                    rxBps += rate.RxBps;
                    txBps += rate.TxBps;
                    etwMeasured = true;
                }
            }

            if (etwMeasured)
            {
                _cumulativeAppBytes.TryGetValue(g.Key, out var prev);
                _cumulativeAppBytes[g.Key] = (prev.Rx + rx, prev.Tx + tx);
            }
            _cumulativeAppBytes.TryGetValue(g.Key, out var cum);

            list.Add(new ApplicationUsage
            {
                ProcessName = g.Key,
                SamplePid = first.ProcessId,
                ExecutablePath = first.ExecutablePath,
                SignatureStatus = first.SignatureStatus,
                Publisher = first.Publisher,
                ActiveConnectionCount = g.Count(c => c.Direction != ConnectionDirection.Listening),
                ExternalConnectionCount = g.Count(c => c.IsExternal),
                ListeningPortCount = g.Count(c => c.Direction == ConnectionDirection.Listening),
                BytesReceived = cum.Rx,
                BytesSent = cum.Tx,
                DownloadBps = rxBps,
                UploadBps = txBps,
                IsEtwMeasured = etwMeasured,
                IsInBaseline = _anomaly.IsInBaseline("app", g.Key),
                FirstSeenUtc = fs,
                RemoteEndpoints = g.Where(c => c.IsExternal).Select(c => $"{c.RemoteAddress}:{c.RemotePort}").Distinct().Take(10).ToList()
            });
        }

        return list
            .OrderByDescending(a => a.DownloadBps + a.UploadBps)
            .ThenByDescending(a => a.ExternalConnectionCount)
            .ThenByDescending(a => a.ActiveConnectionCount)
            .ToList();
    }

    private void AppendDnsQueries(IEnumerable<DnsQueryEntry> entries)
    {
        lock (_recentDnsRing)
        {
            var existingKeys = _recentDnsRing.Select(d => $"{d.Domain}|{d.Source}").ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var e in entries)
            {
                if (existingKeys.Add($"{e.Domain}|{e.Source}") || e.Source.StartsWith("ETW"))
                {
                    _recentDnsRing.Add(e);
                    _pendingDnsQueries.Enqueue(e);
                }
            }
            if (_recentDnsRing.Count > 400)
                _recentDnsRing.RemoveRange(0, _recentDnsRing.Count - 400);
        }
    }

    private async Task MergeLanDevicesAsync(List<LanDevice> discovered, CancellationToken ct)
    {
        if (discovered.Count == 0) return;
        await _repository.UpsertLanDevicesAsync(discovered, ct);
        var updated = await _repository.GetLanDevicesAsync(ct);

        var newUnknown = new List<SecurityAlert>();
        foreach (var d in discovered)
        {
            if (_seenLanMacs.Add(d.MacAddress) && !d.IsGateway && !d.IsLocalHost && _seenLanMacs.Count > 2)
            {
                newUnknown.Add(new SecurityAlert
                {
                    Severity = AlertSeverity.Informational,
                    Module = "Local Network",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = $"New device discovered on local network: {d.IpAddress}",
                    Reason = $"Observed MAC {d.MacAddress} ({d.Vendor}) on your authorized local subnet.",
                    EvidenceJson = JsonSerializer.Serialize(d),
                    InvestigationSteps = "Confirm whether this is a phone, laptop, smart TV, or IoT device belonging to your network. Note: phones frequently use randomized MAC addresses.",
                    RecommendedAction = "Acknowledge and label the device in the Local Network tab if recognized.",
                    DeduplicationKey = $"lan_new:{d.MacAddress}"
                });
            }
        }

        _lastLanDevices = updated;
        if (newUnknown.Count > 0) EmitAlerts(newUnknown);
    }

    private void EmitAlerts(List<SecurityAlert> alerts)
    {
        lock (_alertCacheLock)
        {
            foreach (var a in alerts)
            {
                _pendingAlerts.Enqueue(a);
                if (a.Status == AlertStatus.Active && _activeAlertsCache.All(x => x.Id != a.Id))
                    _activeAlertsCache.Insert(0, a);
            }
            if (_activeAlertsCache.Count > 250)
                _activeAlertsCache.RemoveRange(250, _activeAlertsCache.Count - 250);
        }

        AlertsRaised?.Invoke(alerts);

        if (Settings.DesktopNotificationsEnabled && _notifications is not null)
        {
            foreach (var a in alerts.Where(x => x.Severity >= Settings.MinimumNotificationSeverity).Take(2))
            {
                _notifications.ShowAlert(a, Settings.SoundAlertsEnabled);
            }
        }
    }

    private async Task PersistenceFlushLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(5000, ct); } catch (OperationCanceledException) { break; }
            try { await FlushPendingAsync(ct); }
            catch (Exception ex) { LastError = $"DB flush error: {ex.Message}"; }
        }
    }

    private async Task FlushPendingAsync(CancellationToken ct)
    {
        var traffic = new List<TrafficSample>();
        while (_pendingTraffic.TryDequeue(out var t)) traffic.Add(t);
        if (traffic.Count > 0) await _repository.SaveTrafficSamplesAsync(traffic, ct);

        var alerts = new List<SecurityAlert>();
        while (_pendingAlerts.TryDequeue(out var a)) alerts.Add(a);
        if (alerts.Count > 0) await _repository.SaveAlertsAsync(alerts, ct);

        var dns = new List<DnsQueryEntry>();
        while (_pendingDnsQueries.TryDequeue(out var d)) dns.Add(d);
        if (dns.Count > 0) await _repository.SaveDnsQueriesAsync(dns, ct);

        while (_pendingDnsConfigs.TryDequeue(out var cfg))
            await _repository.SaveDnsConfigAsync(cfg, ct);

        var newConns = new List<ConnectionEntry>();
        while (_pendingNewConns.TryDequeue(out var nc)) newConns.Add(nc);
        var closedConns = new List<(ConnectionEntry, TimeSpan)>();
        while (_pendingClosedConns.TryDequeue(out var cc)) closedConns.Add(cc);
        if (newConns.Count > 0 || closedConns.Count > 0)
            await _repository.SaveConnectionEventsAsync(newConns, closedConns, ct);

        while (_pendingBaseline.TryDequeue(out var be))
            await _repository.UpsertBaselineEntryAsync(be, ct);
    }

    private void SetState(MonitoringState state)
    {
        State = state;
        StateChanged?.Invoke(state);
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _etwMonitor.Dispose();
    }
}
