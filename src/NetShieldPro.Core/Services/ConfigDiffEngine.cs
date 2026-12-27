using System.Text.Json;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

public sealed class ConfigDiffEngine
{
    private DnsConfigSnapshot? _prevDns;
    private ProxyVpnSnapshot? _prevProxyVpn;
    private FirewallSnapshot? _prevFirewall;
    private Dictionary<string, (bool IsUp, string Mac, List<string> IPv4)>? _prevAdapters;
    private Dictionary<string, string>? _prevPublicIps;

    public List<SecurityAlert> DiffDns(DnsConfigSnapshot current)
    {
        var alerts = new List<SecurityAlert>();
        if (_prevDns is not null)
        {
            foreach (var (adapter, servers) in current.AdapterDnsServers)
            {
                var curList = servers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
                _prevDns.AdapterDnsServers.TryGetValue(adapter, out var oldList);
                oldList = oldList?.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList() ?? new List<string>();

                if (!curList.SequenceEqual(oldList, StringComparer.OrdinalIgnoreCase))
                {
                    var oldText = oldList.Count == 0 ? "(none)" : string.Join(", ", oldList);
                    var newText = curList.Count == 0 ? "(none)" : string.Join(", ", curList);
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.High,
                        Module = "DNS Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"DNS servers changed on {adapter}",
                        Reason = $"Observed DNS server configuration on adapter '{adapter}' changed from [{oldText}] to [{newText}].",
                        EvidenceJson = JsonSerializer.Serialize(new { adapter, previous = oldList, current = curList }),
                        InvestigationSteps = "1. Confirm whether you changed networks, enabled a VPN, or adjusted DNS settings.\n2. Verify the new DNS server IP belongs to a trusted ISP, router, or DNS provider.\n3. Check recent software installs or browser extensions if unexpected.",
                        RecommendedAction = "If unexpected, inspect adapter IPv4/IPv6 DNS settings in Windows Settings or run 'Flush DNS Cache' after restoring trusted DNS servers.",
                        DeduplicationKey = $"dns_change:{adapter}:{newText}"
                    });
                }
            }

            if (_prevDns.GlobalDohAutoUpgrade != current.GlobalDohAutoUpgrade)
            {
                alerts.Add(new SecurityAlert
                {
                    Severity = AlertSeverity.Informational,
                    Module = "DNS Monitor",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = "Windows DoH configuration changed",
                    Reason = $"DNS-over-HTTPS auto-upgrade setting changed from '{_prevDns.GlobalDohAutoUpgrade}' to '{current.GlobalDohAutoUpgrade}'.",
                    EvidenceJson = JsonSerializer.Serialize(new { previous = _prevDns.GlobalDohAutoUpgrade, current = current.GlobalDohAutoUpgrade }),
                    InvestigationSteps = "Verify whether you or an administrator updated encrypted DNS preferences.",
                    RecommendedAction = "No action required if intentional.",
                    DeduplicationKey = $"doh_change:{current.GlobalDohAutoUpgrade}"
                });
            }
        }

        _prevDns = current;
        return alerts;
    }

    public List<SecurityAlert> DiffProxyVpn(ProxyVpnSnapshot current)
    {
        var alerts = new List<SecurityAlert>();
        if (_prevProxyVpn is not null)
        {
            if (_prevProxyVpn.SystemProxyEnabled != current.SystemProxyEnabled ||
                !string.Equals(_prevProxyVpn.SystemProxyServer, current.SystemProxyServer, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(_prevProxyVpn.AutoConfigUrl, current.AutoConfigUrl, StringComparison.OrdinalIgnoreCase))
            {
                alerts.Add(new SecurityAlert
                {
                    Severity = current.SystemProxyEnabled || !string.IsNullOrWhiteSpace(current.AutoConfigUrl)
                        ? AlertSeverity.High
                        : AlertSeverity.Medium,
                    Module = "Proxy & VPN",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = "System proxy configuration changed",
                    Reason = $"Proxy changed from Enabled={_prevProxyVpn.SystemProxyEnabled} ('{_prevProxyVpn.SystemProxyServer ?? "none"}', PAC='{_prevProxyVpn.AutoConfigUrl ?? "none"}') to Enabled={current.SystemProxyEnabled} ('{current.SystemProxyServer ?? "none"}', PAC='{current.AutoConfigUrl ?? "none"}').",
                    EvidenceJson = JsonSerializer.Serialize(new { previous = _prevProxyVpn, current }),
                    InvestigationSteps = "1. Confirm whether a corporate tool, VPN, or debugging proxy modified your settings.\n2. Unexpected proxy or PAC changes can intercept outbound HTTP/HTTPS routing.",
                    RecommendedAction = "Open Windows Settings → Network & Internet → Proxy to verify the configured server and PAC script URL.",
                    DeduplicationKey = $"proxy_change:{current.SystemProxyEnabled}:{current.SystemProxyServer}:{current.AutoConfigUrl}"
                });
            }

            if (_prevProxyVpn.VpnDetected != current.VpnDetected)
            {
                alerts.Add(new SecurityAlert
                {
                    Severity = AlertSeverity.Informational,
                    Module = "Proxy & VPN",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = current.VpnDetected ? "VPN / tunnel adapter connected" : "VPN / tunnel adapter disconnected",
                    Reason = current.VpnDetected
                        ? $"Detected active virtual/VPN adapter(s): {string.Join(", ", current.ActiveVpnAdapters)}."
                        : "Previously active VPN/tunnel adapter is no longer up. Traffic may route directly over your physical adapter.",
                    EvidenceJson = JsonSerializer.Serialize(new { current.ActiveVpnAdapters }),
                    InvestigationSteps = "Confirm this matches your intended VPN session state.",
                    RecommendedAction = current.VpnDetected
                        ? "Verify DNS and IPv6 routing to ensure traffic uses the intended tunnel."
                        : "Reconnect your VPN if you intended to remain tunneled.",
                    DeduplicationKey = $"vpn_state:{current.VpnDetected}"
                });
            }
        }

        _prevProxyVpn = current;
        return alerts;
    }

    public List<SecurityAlert> DiffFirewall(FirewallSnapshot current)
    {
        var alerts = new List<SecurityAlert>();
        if (!current.IsAvailable)
        {
            _prevFirewall = current;
            return alerts;
        }

        foreach (var profile in current.Profiles)
        {
            var prev = _prevFirewall?.Profiles.FirstOrDefault(p => p.Name.Equals(profile.Name, StringComparison.OrdinalIgnoreCase));
            if (!profile.Enabled && (prev is null || prev.Enabled))
            {
                alerts.Add(new SecurityAlert
                {
                    Severity = AlertSeverity.Critical,
                    Module = "Firewall Monitor",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = $"Windows Firewall disabled ({profile.Name} profile)",
                    Reason = $"Windows Firewall profile '{profile.Name}' is currently disabled. Inbound filtering on this profile is inactive.",
                    EvidenceJson = JsonSerializer.Serialize(profile),
                    InvestigationSteps = "1. Confirm whether an administrator or third-party security suite intentionally took over firewall management.\n2. Check recent system changes or Windows Security Event IDs 4946–4950.",
                    RecommendedAction = "Open Windows Security → Firewall & network protection and re-enable the disabled profile if no alternate firewall is active.",
                    DeduplicationKey = $"fw_disabled:{profile.Name}"
                });
            }
            else if (prev is not null && !prev.DefaultInboundAction.Equals(profile.DefaultInboundAction, StringComparison.OrdinalIgnoreCase))
            {
                alerts.Add(new SecurityAlert
                {
                    Severity = profile.DefaultInboundAction.Equals("Allow", StringComparison.OrdinalIgnoreCase)
                        ? AlertSeverity.Critical
                        : AlertSeverity.Informational,
                    Module = "Firewall Monitor",
                    EpistemicTag = EpistemicTag.ConfirmedObservation,
                    Title = $"Firewall default inbound action changed ({profile.Name})",
                    Reason = $"Default inbound policy for '{profile.Name}' changed from '{prev.DefaultInboundAction}' to '{profile.DefaultInboundAction}'.",
                    EvidenceJson = JsonSerializer.Serialize(new { profile = profile.Name, previous = prev.DefaultInboundAction, current = profile.DefaultInboundAction }),
                    InvestigationSteps = "Inspect Windows Defender Firewall with Advanced Security to review profile defaults.",
                    RecommendedAction = "Restore default inbound action to Block unless explicitly required for an isolated network.",
                    DeduplicationKey = $"fw_inbound:{profile.Name}:{profile.DefaultInboundAction}"
                });
            }
        }

        if (_prevFirewall is { IsAvailable: true } &&
            !string.Equals(_prevFirewall.RuleSetFingerprint, current.RuleSetFingerprint, StringComparison.Ordinal))
        {
            var delta = current.InboundAllowRuleCount - _prevFirewall.InboundAllowRuleCount;
            alerts.Add(new SecurityAlert
            {
                Severity = delta > 0 ? AlertSeverity.Medium : AlertSeverity.Informational,
                Module = "Firewall Monitor",
                EpistemicTag = EpistemicTag.ConfirmedObservation,
                Title = "Windows Firewall rule set changed",
                Reason = $"Enabled rules changed from {_prevFirewall.EnabledRuleCount} to {current.EnabledRuleCount}; inbound Allow rules changed from {_prevFirewall.InboundAllowRuleCount} to {current.InboundAllowRuleCount}.",
                EvidenceJson = JsonSerializer.Serialize(new
                {
                    prevRules = _prevFirewall.EnabledRuleCount,
                    curRules = current.EnabledRuleCount,
                    prevInboundAllow = _prevFirewall.InboundAllowRuleCount,
                    curInboundAllow = current.InboundAllowRuleCount
                }),
                InvestigationSteps = "Review recently added or modified firewall rules in 'wf.msc' to verify the associated application.",
                RecommendedAction = "Verify any newly allowed inbound application rules are expected.",
                DeduplicationKey = $"fw_ruleset:{current.RuleSetFingerprint}"
            });
        }

        _prevFirewall = current;
        return alerts;
    }

    public List<SecurityAlert> DiffAdapters(IReadOnlyList<AdapterSnapshot> adapters)
    {
        var alerts = new List<SecurityAlert>();
        var currentMap = adapters.ToDictionary(
            a => a.Id,
            a => (a.IsUp, a.MacAddress, a.IPv4Addresses.OrderBy(x => x).ToList()),
            StringComparer.OrdinalIgnoreCase);

        if (_prevAdapters is not null)
        {
            foreach (var a in adapters)
            {
                if (!_prevAdapters.TryGetValue(a.Id, out var prev))
                {
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.Informational,
                        Module = "Adapter Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"New network adapter detected: {a.Name}",
                        Reason = $"Adapter '{a.Description}' ({a.InterfaceType}, status: {a.OperationalStatus}) appeared.",
                        EvidenceJson = JsonSerializer.Serialize(new { a.Name, a.Description, a.MacAddress, a.IPv4Addresses }),
                        InvestigationSteps = "Verify whether you plugged in a USB/Ethernet device, enabled Wi-Fi, or launched a VPN/VM.",
                        RecommendedAction = "No action required if expected.",
                        DeduplicationKey = $"adapter_add:{a.Id}"
                    });
                    continue;
                }

                if (prev.IsUp != a.IsUp)
                {
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.Informational,
                        Module = "Adapter Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"Adapter {(a.IsUp ? "connected" : "disconnected")}: {a.Name}",
                        Reason = $"Adapter '{a.Name}' changed operational status to {a.OperationalStatus}.",
                        EvidenceJson = JsonSerializer.Serialize(new { a.Name, a.OperationalStatus, a.IPv4Addresses }),
                        InvestigationSteps = "Check cable, Wi-Fi signal, or VPN state if unexpected.",
                        RecommendedAction = "No action required if intentional.",
                        DeduplicationKey = $"adapter_state:{a.Id}:{a.IsUp}"
                    });
                }

                if (!string.IsNullOrEmpty(prev.Mac) && !string.IsNullOrEmpty(a.MacAddress) &&
                    !prev.Mac.Equals(a.MacAddress, StringComparison.OrdinalIgnoreCase))
                {
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.Medium,
                        Module = "Adapter Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"MAC address changed on {a.Name}",
                        Reason = $"MAC address changed from {prev.Mac} to {a.MacAddress}. Note: Windows randomizes Wi-Fi MAC addresses when 'Random hardware addresses' is enabled.",
                        EvidenceJson = JsonSerializer.Serialize(new { a.Name, previous = prev.Mac, current = a.MacAddress }),
                        InvestigationSteps = "Check Windows Wi-Fi settings for 'Random hardware addresses' before assuming tampering.",
                        RecommendedAction = "No action required if MAC randomization is intentional.",
                        DeduplicationKey = $"adapter_mac:{a.Id}:{a.MacAddress}"
                    });
                }

                if (!prev.IPv4.SequenceEqual(a.IPv4Addresses.OrderBy(x => x)) && a.IPv4Addresses.Count > 0)
                {
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.Informational,
                        Module = "IP Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"Private IPv4 changed on {a.Name}",
                        Reason = $"Private IPv4 changed from [{string.Join(", ", prev.IPv4)}] to [{string.Join(", ", a.IPv4Addresses)}].",
                        EvidenceJson = JsonSerializer.Serialize(new { a.Name, previous = prev.IPv4, current = a.IPv4Addresses }),
                        InvestigationSteps = "Confirm whether your router renewed DHCP or you switched networks.",
                        RecommendedAction = "No action required if expected.",
                        DeduplicationKey = $"priv_ip:{a.Id}:{string.Join(",", a.IPv4Addresses)}"
                    });
                }
            }
        }

        _prevAdapters = currentMap;
        return alerts;
    }

    public List<SecurityAlert> DiffPublicIps(IReadOnlyList<IpAddressInfo> currentIps)
    {
        var alerts = new List<SecurityAlert>();
        var curMap = currentIps.ToDictionary(x => x.Family, x => x.Address, StringComparer.OrdinalIgnoreCase);

        if (_prevPublicIps is not null)
        {
            foreach (var ip in currentIps)
            {
                if (_prevPublicIps.TryGetValue(ip.Family, out var oldIp) &&
                    !string.Equals(oldIp, ip.Address, StringComparison.OrdinalIgnoreCase))
                {
                    alerts.Add(new SecurityAlert
                    {
                        Severity = AlertSeverity.Medium,
                        Module = "Public IP Monitor",
                        EpistemicTag = EpistemicTag.ConfirmedObservation,
                        Title = $"Public IP{ip.Family} address changed",
                        Reason = $"External IP{ip.Family} reported by {ip.SourceProvider} changed from {oldIp} to {ip.Address} ({ip.Isp ?? "Unknown ISP"}, {ip.Asn ?? "ASN N/A"}).",
                        EvidenceJson = JsonSerializer.Serialize(new { previous = oldIp, current = ip }),
                        InvestigationSteps = "1. Confirm whether your VPN connected/disconnected or your ISP rotated your dynamic IP.\n2. If a VPN should be active, verify the new IP belongs to your VPN provider.",
                        RecommendedAction = "Verify VPN tunnel health if this change was unexpected.",
                        DeduplicationKey = $"pub_ip:{ip.Family}:{ip.Address}"
                    });
                }
            }
        }

        _prevPublicIps = curMap;
        return alerts;
    }
}
