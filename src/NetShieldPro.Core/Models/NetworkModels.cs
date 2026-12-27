namespace NetShieldPro.Core.Models;

public sealed record AdapterSnapshot
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string InterfaceType { get; init; } = string.Empty;
    public string OperationalStatus { get; init; } = string.Empty;
    public bool IsUp { get; init; }
    public bool IsVpnOrVirtual { get; init; }
    public bool IsWireless { get; init; }
    public string MacAddress { get; init; } = string.Empty;
    public long LinkSpeedBps { get; init; }
    public ulong BytesReceived { get; init; }
    public ulong BytesSent { get; init; }
    public ulong PacketsReceived { get; init; }
    public ulong PacketsSent { get; init; }
    public double DownloadBps { get; init; }
    public double UploadBps { get; init; }
    public List<string> IPv4Addresses { get; init; } = new();
    public List<string> IPv6Addresses { get; init; } = new();
    public List<string> GatewayAddresses { get; init; } = new();
    public List<string> DnsServers { get; init; } = new();
    public bool IsDhcpEnabled { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record TrafficSample
{
    public long Id { get; init; }
    public DateTimeOffset Timestamp { get; init; }
    public string AdapterId { get; init; } = "__TOTAL__";
    public double DownloadBps { get; init; }
    public double UploadBps { get; init; }
    public ulong TotalBytesReceived { get; init; }
    public ulong TotalBytesSent { get; init; }
    public bool IsHourlyRollup { get; init; }
}

public readonly record struct ConnectionKey(
    string Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    int ProcessId);

public sealed record ConnectionEntry
{
    public ConnectionKey Key => new(Protocol, LocalAddress, LocalPort, RemoteAddress, RemotePort, ProcessId);
    public string Protocol { get; init; } = "TCP";
    public string AddressFamily { get; init; } = "IPv4";
    public string LocalAddress { get; init; } = string.Empty;
    public int LocalPort { get; init; }
    public string RemoteAddress { get; init; } = string.Empty;
    public int RemotePort { get; init; }
    public string State { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = "Unknown";
    public string? ExecutablePath { get; init; }
    public string SignatureStatus { get; init; } = "Unknown";
    public string? Publisher { get; init; }
    public IpScope RemoteScope { get; init; } = IpScope.Unspecified;
    public bool IsExternal { get; init; }
    public bool IsListeningOnAllInterfaces { get; init; }
    public ConnectionDirection Direction { get; init; } = ConnectionDirection.Unknown;
    public DateTimeOffset FirstSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool IsNew { get; init; }
    public TimeSpan Duration => LastSeenUtc - FirstSeenUtc;
}

public sealed record ApplicationUsage
{
    public string ProcessName { get; init; } = string.Empty;
    public int SamplePid { get; init; }
    public string? ExecutablePath { get; init; }
    public string SignatureStatus { get; init; } = "Unknown";
    public string? Publisher { get; init; }
    public int ActiveConnectionCount { get; init; }
    public int ExternalConnectionCount { get; init; }
    public int ListeningPortCount { get; init; }
    public long BytesReceived { get; init; }
    public long BytesSent { get; init; }
    public double DownloadBps { get; init; }
    public double UploadBps { get; init; }
    public bool IsEtwMeasured { get; init; }
    public bool IsInBaseline { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public List<string> RemoteEndpoints { get; init; } = new();
}

public sealed record DnsConfigSnapshot
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public Dictionary<string, List<string>> AdapterDnsServers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, bool> AdapterDhcpEnabled { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public string DohStatus { get; init; } = "Not configured / Default";
    public bool GlobalDohAutoUpgrade { get; init; }
}

public sealed record DnsQueryEntry
{
    public long Id { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string Domain { get; init; } = string.Empty;
    public string RecordType { get; init; } = "A";
    public string? ResolvedData { get; init; }
    public string Source { get; init; } = "Cache";
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }
}

public sealed record IpAddressInfo
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string Scope { get; init; } = "private"; // private | public
    public string Family { get; init; } = "v4"; // v4 | v6
    public string Address { get; init; } = string.Empty;
    public string? AdapterName { get; init; }
    public string? Asn { get; init; }
    public string? Isp { get; init; }
    public string? Country { get; init; }
    public string SourceProvider { get; init; } = "Local OS";
}

public sealed record ProxyVpnSnapshot
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public bool SystemProxyEnabled { get; init; }
    public string? SystemProxyServer { get; init; }
    public string? AutoConfigUrl { get; init; }
    public string? ProxyBypassList { get; init; }
    public string WinHttpProxySummary { get; init; } = "Direct access (no proxy)";
    public bool VpnDetected { get; init; }
    public List<string> ActiveVpnAdapters { get; init; } = new();
    public bool HasGlobalIPv6 { get; init; }
    public bool HasIPv6Tunneling { get; init; }
    public List<string> IPv6TunnelDetails { get; init; } = new();
}

public sealed record FirewallProfileState
{
    public string Name { get; init; } = string.Empty;
    public bool Enabled { get; init; }
    public string DefaultInboundAction { get; init; } = "Unknown";
    public string DefaultOutboundAction { get; init; } = "Unknown";
    public bool NotificationsDisabled { get; init; }
}

public sealed record FirewallSnapshot
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public bool IsAvailable { get; init; }
    public string? ErrorMessage { get; init; }
    public List<FirewallProfileState> Profiles { get; init; } = new();
    public int EnabledRuleCount { get; init; }
    public int InboundAllowRuleCount { get; init; }
    public string RuleSetFingerprint { get; init; } = string.Empty;
}

public sealed record LanDevice
{
    public string MacAddress { get; init; } = string.Empty;
    public string IpAddress { get; init; } = string.Empty;
    public string Vendor { get; init; } = "Unknown";
    public string? Hostname { get; init; }
    public string AdapterName { get; init; } = string.Empty;
    public string State { get; init; } = "Reachable";
    public bool IsGateway { get; init; }
    public bool IsLocalHost { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool Acknowledged { get; init; }
    public string? CustomLabel { get; init; }
}

public sealed record PrivilegeStatus
{
    public bool IsAdministrator { get; init; }
    public CheckAvailability TrafficMetrics { get; init; } = CheckAvailability.Observable;
    public CheckAvailability ConnectionTable { get; init; } = CheckAvailability.Observable;
    public CheckAvailability PerAppByteCounters { get; init; } = CheckAvailability.RequiresAdministrator;
    public CheckAvailability DnsCache { get; init; } = CheckAvailability.Observable;
    public CheckAvailability LiveDnsEtwStream { get; init; } = CheckAvailability.RequiresAdministrator;
    public CheckAvailability FirewallProfiles { get; init; } = CheckAvailability.Observable;
    public CheckAvailability WindowsSecurityEventLog { get; init; } = CheckAvailability.RequiresAdministrator;
    public CheckAvailability LanArpDiscovery { get; init; } = CheckAvailability.Observable;
    public CheckAvailability PublicIpLookup { get; init; } = CheckAvailability.DisabledByUser;
    public CheckAvailability IpReputationLookup { get; init; } = CheckAvailability.DisabledByUser;
}

public sealed record SystemMonitoringSnapshot
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public List<AdapterSnapshot> Adapters { get; init; } = new();
    public double TotalDownloadBps { get; init; }
    public double TotalUploadBps { get; init; }
    public ulong TotalBytesReceived { get; init; }
    public ulong TotalBytesSent { get; init; }
    public List<ConnectionEntry> Connections { get; init; } = new();
    public List<ApplicationUsage> Applications { get; init; } = new();
    public DnsConfigSnapshot DnsConfig { get; init; } = new();
    public List<DnsQueryEntry> DnsQueries { get; init; } = new();
    public ProxyVpnSnapshot ProxyVpn { get; init; } = new();
    public FirewallSnapshot Firewall { get; init; } = new();
    public List<LanDevice> LanDevices { get; init; } = new();
    public List<IpAddressInfo> PublicIps { get; init; } = new();
    public PrivilegeStatus Privileges { get; init; } = new();
    public bool IsEtwActive { get; init; }
    public string? EtwStatusMessage { get; init; }
}
