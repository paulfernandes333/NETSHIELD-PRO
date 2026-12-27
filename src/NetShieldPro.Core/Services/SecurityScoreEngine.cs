using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

public static class SecurityScoreEngine
{
    public static SecurityScoreReport Evaluate(
        SystemMonitoringSnapshot snapshot,
        IReadOnlyList<SecurityAlert> activeAlerts,
        IReadOnlyList<LanDevice> lanDevices)
    {
        var deductions = new List<ScoreDeduction>();
        var unavailable = new List<string>();
        int totalChecks = 10;
        int observable = 0;

        // 1. Traffic monitoring
        if (snapshot.Privileges.TrafficMetrics == CheckAvailability.Observable) observable++;
        else unavailable.Add("Network traffic counters");

        // 2. Active connections table
        if (snapshot.Privileges.ConnectionTable == CheckAvailability.Observable) observable++;
        else unavailable.Add("Active TCP/UDP connection table");

        // 3. Per-app byte tracking (ETW)
        if (snapshot.IsEtwActive) observable++;
        else unavailable.Add("Per-application ETW byte counters (requires Administrator)");

        // 4. DNS config & cache
        if (snapshot.Privileges.DnsCache == CheckAvailability.Observable) observable++;
        else unavailable.Add("DNS configuration & cache");

        // 5. Live DNS query stream (ETW)
        if (snapshot.Privileges.LiveDnsEtwStream == CheckAvailability.Observable && snapshot.IsEtwActive) observable++;
        else unavailable.Add("Live DNS query stream (requires Administrator ETW)");

        // 6. Firewall profile check
        if (snapshot.Firewall.IsAvailable)
        {
            observable++;
            int fwDeduct = 0;
            foreach (var p in snapshot.Firewall.Profiles)
            {
                if (!p.Enabled && fwDeduct < 30)
                {
                    fwDeduct += 10;
                    deductions.Add(new ScoreDeduction
                    {
                        Category = "Firewall",
                        Reason = $"Windows Firewall '{p.Name}' profile is disabled.",
                        PointsDeducted = 10,
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        EvidenceRef = $"Profile:{p.Name}"
                    });
                }
            }
        }
        else
        {
            unavailable.Add("Windows Firewall profile status");
        }

        // 7. Windows Security Event Log
        if (snapshot.Privileges.WindowsSecurityEventLog == CheckAvailability.Observable) observable++;
        else unavailable.Add("Windows Security Event Log (requires Administrator)");

        // 8. Proxy / VPN / IPv6 exposure check
        observable++;
        var unackProxy = activeAlerts.Any(a =>
            a.Status == AlertStatus.Active && a.Module == "Proxy & VPN" && a.Severity >= AlertSeverity.Medium);
        if (unackProxy)
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "Proxy & VPN",
                Reason = "Unacknowledged system proxy/PAC configuration change.",
                PointsDeducted = 8,
                EpistemicTag = EpistemicTag.ConfirmedObservation,
                EvidenceRef = snapshot.ProxyVpn.SystemProxyServer ?? snapshot.ProxyVpn.AutoConfigUrl ?? "Proxy"
            });
        }

        // 9. Public-facing listeners & IPv6 exposure
        observable++;
        var unackListenerAlerts = activeAlerts
            .Where(a => a.Status == AlertStatus.Active && a.Module == "Listening Ports" && a.Severity >= AlertSeverity.Medium)
            .Take(2)
            .ToList();
        foreach (var la in unackListenerAlerts)
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "Listening Ports",
                Reason = la.Title,
                PointsDeducted = 5,
                EpistemicTag = la.EpistemicTag,
                EvidenceRef = la.Id[..8]
            });
        }

        if (snapshot.ProxyVpn.HasGlobalIPv6 &&
            snapshot.Connections.Any(c => c.Direction == ConnectionDirection.Listening &&
                                          c.AddressFamily == "IPv6" &&
                                          c.IsListeningOnAllInterfaces &&
                                          c.IsNew))
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "IPv6 Exposure",
                Reason = "Global IPv6 is active alongside a new '::' wildcard listening socket.",
                PointsDeducted = 5,
                EpistemicTag = EpistemicTag.SuspiciousIndicator,
                EvidenceRef = "IPv6/Wildcard"
            });
        }

        // 10. LAN discovery
        if (snapshot.Privileges.LanArpDiscovery == CheckAvailability.Observable)
        {
            observable++;
            var unackDevices = lanDevices.Where(d => !d.Acknowledged && !d.IsLocalHost && !d.IsGateway).Take(2).ToList();
            foreach (var dev in unackDevices)
            {
                deductions.Add(new ScoreDeduction
                {
                    Category = "Local Network",
                    Reason = $"Unacknowledged LAN device {dev.IpAddress} ({dev.Vendor}).",
                    PointsDeducted = 3,
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    EvidenceRef = dev.MacAddress
                });
            }
        }
        else
        {
            unavailable.Add("Passive LAN neighbor table");
        }

        // Alert-based deductions (capped to keep scoring readable)
        var unackDns = activeAlerts.Any(a => a.Status == AlertStatus.Active && a.Module == "DNS Monitor" && a.Severity >= AlertSeverity.High);
        if (unackDns)
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "DNS Security",
                Reason = "Unacknowledged DNS server change detected.",
                PointsDeducted = 15,
                EpistemicTag = EpistemicTag.ConfirmedObservation,
                EvidenceRef = "DNS Config"
            });
        }

        foreach (var ca in activeAlerts.Where(a => a.Status == AlertStatus.Active && a.Severity == AlertSeverity.Critical && a.Module != "Firewall Monitor").Take(2))
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "Critical Alert",
                Reason = ca.Title,
                PointsDeducted = 12,
                EpistemicTag = ca.EpistemicTag,
                EvidenceRef = ca.Id[..8]
            });
        }

        foreach (var ha in activeAlerts.Where(a => a.Status == AlertStatus.Active && a.Severity == AlertSeverity.High && a.Module != "DNS Monitor" && a.Module != "Proxy & VPN").Take(3))
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "High Alert",
                Reason = ha.Title,
                PointsDeducted = 6,
                EpistemicTag = ha.EpistemicTag,
                EvidenceRef = ha.Id[..8]
            });
        }

        foreach (var ma in activeAlerts.Where(a => a.Status == AlertStatus.Active && a.Severity == AlertSeverity.Medium && a.Module != "Listening Ports" && a.Module != "Proxy & VPN").Take(4))
        {
            deductions.Add(new ScoreDeduction
            {
                Category = "Medium Alert",
                Reason = ma.Title,
                PointsDeducted = 2,
                EpistemicTag = ma.EpistemicTag,
                EvidenceRef = ma.Id[..8]
            });
        }

        int totalDeducted = deductions.Sum(d => d.PointsDeducted);
        int score = Math.Clamp(100 - totalDeducted, 0, 100);
        string rating = score switch
        {
            >= 85 => "Strong",
            >= 65 => "Moderate",
            >= 40 => "Elevated Risk",
            _ => "Attention Needed"
        };

        return new SecurityScoreReport
        {
            Score = score,
            Rating = rating,
            ObservableChecks = observable,
            TotalChecks = totalChecks,
            Deductions = deductions,
            UnavailableChecks = unavailable,
            ComputedAtUtc = DateTimeOffset.UtcNow
        };
    }
}
