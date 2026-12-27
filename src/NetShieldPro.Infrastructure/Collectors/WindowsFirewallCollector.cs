using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsFirewallCollector : IFirewallCollector
{
    private const int NET_FW_PROFILE2_DOMAIN = 1;
    private const int NET_FW_PROFILE2_PRIVATE = 2;
    private const int NET_FW_PROFILE2_PUBLIC = 4;
    private const int NET_FW_RULE_DIR_IN = 1;
    private const int NET_FW_ACTION_ALLOW = 1;

    private DateTimeOffset _lastRuleScanUtc = DateTimeOffset.MinValue;
    private int _cachedEnabledRules;
    private int _cachedInboundAllowRules;
    private string _cachedFingerprint = string.Empty;
    private static readonly TimeSpan RuleScanInterval = TimeSpan.FromSeconds(60);

    public string LastFirewallLogStatus { get; private set; } = "Not yet read";
    public string LastSecurityLogStatus { get; private set; } = "Not yet read";

    public FirewallSnapshot Collect()
    {
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (policyType is null)
            {
                return new FirewallSnapshot
                {
                    IsAvailable = false,
                    ErrorMessage = "Windows Firewall COM policy (HNetCfg.FwPolicy2) is unavailable."
                };
            }

            dynamic? policy = Activator.CreateInstance(policyType);
            if (policy is null)
                return new FirewallSnapshot { IsAvailable = false, ErrorMessage = "Failed to instantiate HNetCfg.FwPolicy2." };

            try
            {
                var profiles = new List<FirewallProfileState>
                {
                    ReadProfile(policy, NET_FW_PROFILE2_DOMAIN, "Domain"),
                    ReadProfile(policy, NET_FW_PROFILE2_PRIVATE, "Private"),
                    ReadProfile(policy, NET_FW_PROFILE2_PUBLIC, "Public")
                };

                var now = DateTimeOffset.UtcNow;
                // Enumerate expensive COM Rules collection every 60s instead of every 10s
                if ((now - _lastRuleScanUtc) >= RuleScanInterval || string.IsNullOrEmpty(_cachedFingerprint))
                {
                    int enabledCount = 0;
                    int inboundAllowCount = 0;
                    var hashBuilder = new StringBuilder();

                    foreach (dynamic rule in policy.Rules)
                    {
                        try
                        {
                            if ((bool)rule.Enabled)
                            {
                                enabledCount++;
                                int dir = (int)rule.Direction;
                                int action = (int)rule.Action;
                                if (dir == NET_FW_RULE_DIR_IN && action == NET_FW_ACTION_ALLOW)
                                {
                                    inboundAllowCount++;
                                    hashBuilder.Append((string?)rule.Name).Append('|');
                                }
                            }
                        }
                        catch { /* skip inaccessible individual rule */ }
                        finally
                        {
                            if (Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                        }
                    }

                    _cachedEnabledRules = enabledCount;
                    _cachedInboundAllowRules = inboundAllowCount;
                    _cachedFingerprint = Convert.ToHexString(
                        SHA256.HashData(Encoding.UTF8.GetBytes($"{enabledCount}:{inboundAllowCount}:{hashBuilder}")))[..16];
                    _lastRuleScanUtc = now;
                }

                return new FirewallSnapshot
                {
                    Timestamp = now,
                    IsAvailable = true,
                    Profiles = profiles,
                    EnabledRuleCount = _cachedEnabledRules,
                    InboundAllowRuleCount = _cachedInboundAllowRules,
                    RuleSetFingerprint = _cachedFingerprint
                };
            }
            finally
            {
                if (Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
            }
        }
        catch (Exception ex)
        {
            return new FirewallSnapshot
            {
                Timestamp = DateTimeOffset.UtcNow,
                IsAvailable = false,
                ErrorMessage = ex.Message
            };
        }
    }

    private static FirewallProfileState ReadProfile(dynamic policy, int profileFlag, string name)
    {
        bool enabled = policy.FirewallEnabled(profileFlag);
        int inAction = policy.DefaultInboundAction(profileFlag);
        int outAction = policy.DefaultOutboundAction(profileFlag);
        bool notifDisabled = policy.NotificationsDisabled(profileFlag);
        return new FirewallProfileState
        {
            Name = name,
            Enabled = enabled,
            DefaultInboundAction = inAction == 0 ? "Block" : "Allow",
            DefaultOutboundAction = outAction == 1 ? "Allow" : "Block",
            NotificationsDisabled = notifDisabled
        };
    }

    public List<SecurityAlert> ReadRecentEvents(DateTimeOffset sinceUtc)
    {
        var alerts = new List<SecurityAlert>();
        var sinceStr = sinceUtc.ToUniversalTime().ToString("o");

        // 1. Firewall Operational Log (often readable as Admin, sometimes restricted)
        LastFirewallLogStatus = ReadLog(
            alerts,
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            $"*[System[(EventID=2004 or EventID=2005 or EventID=2006 or EventID=2082 or EventID=2083) and TimeCreated[@SystemTime>='{sinceStr}']]]",
            "Firewall Event Log",
            id => id switch
            {
                2004 => ("Firewall rule added", AlertSeverity.Medium),
                2005 => ("Firewall rule modified", AlertSeverity.Medium),
                2006 => ("Firewall rule deleted", AlertSeverity.Medium),
                2082 => ("Firewall rule added (extended)", AlertSeverity.Medium),
                2083 => ("Firewall rule modified (extended)", AlertSeverity.Medium),
                _ => ($"Firewall configuration event ({id})", AlertSeverity.Informational)
            });

        // 2. Windows Security Event Log (requires Administrator)
        LastSecurityLogStatus = ReadLog(
            alerts,
            "Security",
            $"*[System[(EventID=4946 or EventID=4947 or EventID=4948 or EventID=4950 or EventID=4625) and TimeCreated[@SystemTime>='{sinceStr}']]]",
            "Windows Security Log",
            id => id switch
            {
                4946 => ("Windows Firewall exception list rule added", AlertSeverity.Medium),
                4947 => ("Windows Firewall exception list rule modified", AlertSeverity.Medium),
                4948 => ("Windows Firewall exception list rule deleted", AlertSeverity.Medium),
                4950 => ("Windows Firewall profile setting changed", AlertSeverity.High),
                4625 => ("Failed Windows logon attempt", AlertSeverity.Medium),
                _ => ($"Security event ({id})", AlertSeverity.Informational)
            });

        return alerts;
    }

    private static string ReadLog(
        List<SecurityAlert> alerts,
        string logName,
        string xpath,
        string moduleName,
        Func<int, (string Title, AlertSeverity Severity)> classify)
    {
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, xpath);
            using var reader = new EventLogReader(query);
            int read = 0;
            while (read++ < 25)
            {
                using var evt = reader.ReadEvent();
                if (evt is null) break;

                var (title, sev) = classify(evt.Id);
                string desc = string.Empty;
                try { desc = evt.FormatDescription() ?? string.Empty; } catch { }
                if (desc.Length > 400) desc = desc[..400] + "…";

                alerts.Add(new SecurityAlert
                {
                    Timestamp = evt.TimeCreated?.ToUniversalTime() ?? DateTimeOffset.UtcNow,
                    Severity = sev,
                    Module = moduleName,
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = $"{title} (Event ID {evt.Id})",
                    Reason = string.IsNullOrWhiteSpace(desc) ? $"Windows recorded Event ID {evt.Id} in '{logName}'." : desc,
                    EvidenceJson = JsonSerializer.Serialize(new { logName, eventId = evt.Id, recordId = evt.RecordId }),
                    InvestigationSteps = $"Open Event Viewer → '{logName}' and inspect Record ID {evt.RecordId} for full XML details.",
                    RecommendedAction = "Confirm the change matches an authorized software install or administrator update.",
                    DeduplicationKey = $"winlog:{logName}:{evt.RecordId}"
                });
            }
            return $"Accessible (read {read - 1} recent event(s))";
        }
        catch (UnauthorizedAccessException)
        {
            return "Access denied — requires Administrator privileges";
        }
        catch (EventLogNotFoundException)
        {
            return $"Log not found or disabled on this Windows installation";
        }
        catch (Exception ex)
        {
            return $"Unavailable: {ex.Message}";
        }
    }
}
