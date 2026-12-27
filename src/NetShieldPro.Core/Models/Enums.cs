namespace NetShieldPro.Core.Models;

public enum AlertSeverity
{
    Informational = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

/// <summary>
/// Distinguishes directly observed facts from deviations and contextual hypotheses.
/// </summary>
public enum EpistemicTag
{
    ConfirmedObservation,
    SuspiciousIndicator,
    UnverifiedPossibility
}

public enum AlertStatus
{
    Active,
    Acknowledged,
    Resolved
}

public enum MonitoringState
{
    Stopped,
    Starting,
    Running,
    Paused,
    Error
}

public enum AlertSensitivity
{
    Low,
    Balanced,
    High
}

public enum IpScope
{
    Loopback,
    Private,
    LinkLocal,
    CarrierGradeNat,
    Multicast,
    Unspecified,
    Public,
    TunnelingV6
}

public enum ConnectionDirection
{
    Unknown,
    Outbound,
    Inbound,
    Listening,
    Local
}

public enum CheckAvailability
{
    Observable,
    RequiresAdministrator,
    DisabledByUser,
    Unavailable
}

public enum RepairActionKind
{
    FlushDnsCache,
    RenewDhcpLease,
    ReleaseAndRenewDhcp,
    ResetWinsock,
    ResetTcpIpStack,
    RestartAdapter,
    TerminateProcess,
    AcknowledgeBaseline,
    ResetBaseline,
    ClearReputationCache
}

public enum ReputationProviderKind
{
    None,
    AbuseIpDb,
    VirusTotal,
    Custom
}

public enum PublicIpProviderKind
{
    None,
    Ipify,
    IpInfo,
    Custom
}
