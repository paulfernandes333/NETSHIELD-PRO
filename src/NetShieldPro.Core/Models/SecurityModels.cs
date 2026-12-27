namespace NetShieldPro.Core.Models;

public sealed record SecurityAlert
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public AlertSeverity Severity { get; init; } = AlertSeverity.Informational;
    public string Module { get; init; } = "General";
    public EpistemicTag EpistemicTag { get; init; } = EpistemicTag.ConfirmedObservation;
    public string Title { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string EvidenceJson { get; init; } = "{}";
    public string InvestigationSteps { get; init; } = string.Empty;
    public string RecommendedAction { get; init; } = string.Empty;
    public AlertStatus Status { get; init; } = AlertStatus.Active;
    public string? UserNote { get; init; }
    public string? DeduplicationKey { get; init; }
    public int? RelatedProcessId { get; init; }
    public string? RelatedProcessName { get; init; }
    public string? RelatedRemoteIp { get; init; }
    public int? RelatedPort { get; init; }
}

public sealed record BaselineEntry
{
    public string Category { get; init; } = string.Empty; // app | listener | dns | proxy | lan_mac | remote_port
    public string Key { get; init; } = string.Empty;
    public string MetadataJson { get; init; } = "{}";
    public int HitCount { get; init; } = 1;
    public DateTimeOffset FirstSeenUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record BaselineSummary
{
    public bool IsLearning { get; init; }
    public DateTimeOffset? StartedAtUtc { get; init; }
    public int SamplesCollected { get; init; }
    public int RequiredSamplesForReady { get; init; } = 30;
    public int KnownApplications { get; init; }
    public int KnownListeningPorts { get; init; }
    public int KnownDnsConfigs { get; init; }
    public int KnownLanDevices { get; init; }
    public double BaselineAvgDownloadBps { get; init; }
    public double BaselineAvgUploadBps { get; init; }
    public double ProgressPercent => RequiredSamplesForReady <= 0
        ? 100
        : Math.Min(100, Math.Round((double)SamplesCollected / RequiredSamplesForReady * 100, 1));
}

public sealed record ScoreDeduction
{
    public string Category { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public int PointsDeducted { get; init; }
    public EpistemicTag EpistemicTag { get; init; } = EpistemicTag.ConfirmedObservation;
    public string EvidenceRef { get; init; } = string.Empty;
}

public sealed record SecurityScoreReport
{
    public int Score { get; init; } = 100;
    public string Rating { get; init; } = "Strong";
    public int ObservableChecks { get; init; }
    public int TotalChecks { get; init; }
    public double DataConfidencePercent => TotalChecks == 0 ? 0 : Math.Round((double)ObservableChecks / TotalChecks * 100, 0);
    public List<ScoreDeduction> Deductions { get; init; } = new();
    public List<string> UnavailableChecks { get; init; } = new();
    public DateTimeOffset ComputedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record AuditLogEntry
{
    public long Id { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string ActionType { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string BeforeState { get; init; } = string.Empty;
    public string AfterState { get; init; } = string.Empty;
    public bool UserConfirmed { get; init; }
    public string Outcome { get; init; } = string.Empty;
    public string Details { get; init; } = string.Empty;
}

public sealed record ReputationResult
{
    public string IpAddress { get; init; } = string.Empty;
    public string Provider { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public int? RiskScore { get; init; }
    public int? TotalReports { get; init; }
    public string? CountryCode { get; init; }
    public string? Isp { get; init; }
    public string? Asn { get; init; }
    public bool FromCache { get; init; }
    public DateTimeOffset FetchedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAtUtc { get; init; } = DateTimeOffset.UtcNow.AddHours(24);
    public EpistemicTag EpistemicTag { get; init; } = EpistemicTag.UnverifiedPossibility;
}

public sealed record IncidentReportSummary
{
    public string PeriodLabel { get; init; } = string.Empty;
    public DateTimeOffset FromUtc { get; init; }
    public DateTimeOffset ToUtc { get; init; }
    public ulong TotalBytesReceived { get; init; }
    public ulong TotalBytesSent { get; init; }
    public double PeakDownloadBps { get; init; }
    public double PeakUploadBps { get; init; }
    public int TotalAlerts { get; init; }
    public int CriticalAlerts { get; init; }
    public int HighAlerts { get; init; }
    public int MediumAlerts { get; init; }
    public int InfoAlerts { get; init; }
    public int UniqueConnectionsObserved { get; init; }
    public int DnsChanges { get; init; }
    public int IpChanges { get; init; }
    public int UserApprovedActions { get; init; }
}

public sealed record MonitoringModuleSettings
{
    public bool TrafficMonitor { get; set; } = true;
    public bool ConnectionMonitor { get; set; } = true;
    public bool EtwPerAppAndDns { get; set; } = true;
    public bool DnsConfigAndCache { get; set; } = true;
    public bool FirewallAndSecurityLogs { get; set; } = true;
    public bool ProxyAndVpnMonitor { get; set; } = true;
    public bool LanPassiveDiscovery { get; set; } = true;
    public bool LanScheduledSweep { get; set; } = false;
    public bool BaselineAnomalyEngine { get; set; } = true;
}

public sealed record ExternalProviderSettings
{
    public bool OutboundConsentGranted { get; set; } = false;
    public DateTimeOffset? ConsentGrantedAtUtc { get; set; }
    public PublicIpProviderKind PublicIpProvider { get; set; } = PublicIpProviderKind.None;
    public string? CustomPublicIpUrl { get; set; }
    public int PublicIpIntervalMinutes { get; set; } = 15;
    public ReputationProviderKind ReputationProvider { get; set; } = ReputationProviderKind.None;
    public string? CustomReputationUrlTemplate { get; set; }
    public string? ReputationApiKeyEncrypted { get; set; }
    public bool UseDpapiForApiKey { get; set; } = true;
    public bool AutoCheckHighSeverityIps { get; set; } = false;
}

public sealed record AppSettings
{
    public int RefreshIntervalMs { get; set; } = 1000;
    public int ConfigPollIntervalSeconds { get; set; } = 5;
    public int FirewallPollIntervalSeconds { get; set; } = 10;
    public int RetentionDays { get; set; } = 90;
    public int MaxDatabaseSizeMb { get; set; } = 512;
    public AlertSensitivity Sensitivity { get; set; } = AlertSensitivity.Balanced;
    public bool DesktopNotificationsEnabled { get; set; } = true;
    public bool SoundAlertsEnabled { get; set; } = false;
    public AlertSeverity MinimumNotificationSeverity { get; set; } = AlertSeverity.High;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public List<string> MonitoredAdapterIds { get; set; } = new(); // Empty = all active
    public MonitoringModuleSettings Modules { get; set; } = new();
    public ExternalProviderSettings ExternalProviders { get; set; } = new();
    public bool FirstRunNoticeShown { get; set; } = false;
}

public sealed record StorageLocationInfo
{
    public string ActiveDatabasePath { get; init; } = string.Empty;
    public string ActiveDataDirectory { get; init; } = string.Empty;
    public bool UsedFallback { get; init; }
    public string? FallbackReason { get; init; }
    public long DatabaseSizeBytes { get; init; }
}

public sealed record ActionRequest
{
    public RepairActionKind Kind { get; init; }
    public string Target { get; init; } = string.Empty;
    public string DisplayTitle { get; init; } = string.Empty;
    public string CommandPreview { get; init; } = string.Empty;
    public string RiskNotice { get; init; } = string.Empty;
    public bool RequiresAdministrator { get; init; }
    public bool RequiresReboot { get; init; }
    public bool IsUserConfirmed { get; init; }
}

public sealed record ActionResult
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public string Output { get; init; } = string.Empty;
}

public sealed record ProcessInspectionDetails
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = "Unknown";
    public string? ExecutablePath { get; init; }
    public string? CommandLine { get; init; }
    public int? ParentProcessId { get; init; }
    public string? ParentProcessName { get; init; }
    public string? Sha256Hash { get; init; }
    public string SignatureStatus { get; init; } = "Unknown";
    public string? Publisher { get; init; }
    public DateTimeOffset? StartTimeUtc { get; init; }
    public double WorkingSetMb { get; init; }
    public List<ConnectionEntry> ActiveConnections { get; init; } = new();
    public List<string> RecentDnsQueries { get; init; } = new();
    public bool IsProtectedProcess { get; init; }
    public bool IsCriticalSystemProcess { get; init; }
}
