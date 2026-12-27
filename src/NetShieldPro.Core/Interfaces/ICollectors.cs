using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Interfaces;

public interface IAdapterTrafficCollector
{
    List<AdapterSnapshot> Collect(IEnumerable<string>? monitoredAdapterIds = null);
}

public interface IConnectionCollector
{
    List<ConnectionEntry> Collect();
    ProcessInspectionDetails InspectProcess(int pid, IReadOnlyList<ConnectionEntry> allConnections, IReadOnlyList<DnsQueryEntry> recentDns);
}

public interface IDnsCollector
{
    DnsConfigSnapshot CollectConfig();
    List<DnsQueryEntry> CollectCache();
}

public interface IProxyVpnCollector
{
    ProxyVpnSnapshot Collect(IReadOnlyList<AdapterSnapshot> adapters);
}

public interface IFirewallCollector
{
    FirewallSnapshot Collect();
    List<SecurityAlert> ReadRecentEvents(DateTimeOffset sinceUtc);
}

public interface ILanDiscoveryCollector
{
    List<LanDevice> ReadPassiveNeighbors(IReadOnlyList<AdapterSnapshot> adapters);
    Task<List<LanDevice>> ScanAuthorizedLocalSubnetsAsync(IReadOnlyList<AdapterSnapshot> adapters, CancellationToken ct);
}

public interface IEtwNetworkMonitor : IDisposable
{
    bool IsRunning { get; }
    string StatusMessage { get; }
    bool TryStart();
    void Stop();
    Dictionary<int, (long RxBytes, long TxBytes, double RxBps, double TxBps)> DrainPerProcessRates();
    List<DnsQueryEntry> DrainLiveDnsQueries(int maxCount = 500);
}

public interface IExternalIntelligenceClient
{
    Task<List<IpAddressInfo>> LookupPublicIpAsync(ExternalProviderSettings settings, CancellationToken ct);
    Task<ReputationResult?> LookupReputationAsync(string ipAddress, ExternalProviderSettings settings, CancellationToken ct);
}

public interface INotificationService
{
    void ShowAlert(SecurityAlert alert, bool playSound);
}

public interface INetworkRepository
{
    StorageLocationInfo StorageInfo { get; }
    Task InitializeAsync(CancellationToken ct = default);
    Task SaveTrafficSamplesAsync(IReadOnlyList<TrafficSample> samples, CancellationToken ct = default);
    Task SaveConnectionEventsAsync(IReadOnlyList<ConnectionEntry> newConns, IReadOnlyList<(ConnectionEntry Entry, TimeSpan Duration)> closedConns, CancellationToken ct = default);
    Task SaveDnsConfigAsync(DnsConfigSnapshot config, CancellationToken ct = default);
    Task SaveDnsQueriesAsync(IReadOnlyList<DnsQueryEntry> queries, CancellationToken ct = default);
    Task SaveIpHistoryAsync(IReadOnlyList<IpAddressInfo> ips, CancellationToken ct = default);
    Task UpsertLanDevicesAsync(IReadOnlyList<LanDevice> devices, CancellationToken ct = default);
    Task<List<LanDevice>> GetLanDevicesAsync(CancellationToken ct = default);
    Task AcknowledgeLanDeviceAsync(string macAddress, bool acknowledged, string? label = null, CancellationToken ct = default);
    Task SaveAlertsAsync(IReadOnlyList<SecurityAlert> alerts, CancellationToken ct = default);
    Task<List<SecurityAlert>> GetAlertsAsync(AlertSeverity? minSeverity = null, AlertStatus? status = null, string? search = null, int limit = 500, CancellationToken ct = default);
    Task UpdateAlertStatusAsync(string alertId, AlertStatus status, string? note = null, CancellationToken ct = default);
    Task<List<TrafficSample>> GetTrafficHistoryAsync(string adapterId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default);
    Task<List<DnsConfigSnapshot>> GetDnsConfigHistoryAsync(DateTimeOffset fromUtc, int limit = 200, CancellationToken ct = default);
    Task<List<IpAddressInfo>> GetIpHistoryAsync(DateTimeOffset fromUtc, int limit = 200, CancellationToken ct = default);
    Task<List<ConnectionEntry>> GetRecentConnectionEventsAsync(DateTimeOffset fromUtc, int limit = 500, CancellationToken ct = default);
    Task UpsertBaselineEntryAsync(BaselineEntry entry, CancellationToken ct = default);
    Task<List<BaselineEntry>> GetBaselineEntriesAsync(string? category = null, CancellationToken ct = default);
    Task ClearBaselineAsync(CancellationToken ct = default);
    Task SaveReputationCacheAsync(ReputationResult result, CancellationToken ct = default);
    Task<ReputationResult?> GetCachedReputationAsync(string ipAddress, CancellationToken ct = default);
    Task ClearReputationCacheAsync(CancellationToken ct = default);
    Task AddAuditLogAsync(AuditLogEntry entry, CancellationToken ct = default);
    Task<List<AuditLogEntry>> GetAuditLogsAsync(int limit = 300, CancellationToken ct = default);
    Task SaveSettingsAsync(AppSettings settings, CancellationToken ct = default);
    Task<AppSettings> LoadSettingsAsync(CancellationToken ct = default);
    Task<IncidentReportSummary> BuildSummaryAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, string periodLabel, CancellationToken ct = default);
    Task ApplyRetentionPolicyAsync(int retentionDays, int maxSizeMb, CancellationToken ct = default);
    Task PurgeAllHistoryAsync(CancellationToken ct = default);
}
