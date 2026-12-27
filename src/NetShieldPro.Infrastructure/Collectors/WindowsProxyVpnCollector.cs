using Microsoft.Win32;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsProxyVpnCollector : IProxyVpnCollector
{
    public ProxyVpnSnapshot Collect(IReadOnlyList<AdapterSnapshot> adapters)
    {
        bool proxyEnabled = false;
        string? proxyServer = null;
        string? pacUrl = null;
        string? bypass = null;

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key is not null)
            {
                proxyEnabled = Convert.ToInt32(key.GetValue("ProxyEnable") ?? 0) != 0;
                proxyServer = key.GetValue("ProxyServer") as string;
                pacUrl = key.GetValue("AutoConfigURL") as string;
                bypass = key.GetValue("ProxyOverride") as string;
            }
        }
        catch { /* ignore registry errors */ }

        string winHttpSummary = "Direct access (no proxy)";
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections");
            if (key?.GetValue("WinHttpSettings") is byte[] bytes && bytes.Length > 8)
            {
                // Byte 8 flags: 0x01 direct, 0x03 manual proxy
                if ((bytes[8] & 0x02) != 0)
                    winHttpSummary = "Manual WinHTTP proxy configured";
                else if ((bytes[8] & 0x04) != 0)
                    winHttpSummary = "WinHTTP PAC auto-config configured";
            }
        }
        catch { /* ignore */ }

        var activeVpns = adapters
            .Where(a => a.IsUp && a.IsVpnOrVirtual && !a.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                        && !a.Description.Contains("VMware", StringComparison.OrdinalIgnoreCase)
                        && !a.Description.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase))
            .Select(a => $"{a.Name} ({a.Description})")
            .ToList();

        var hasGlobalV6 = false;
        var tunnelDetails = new List<string>();
        foreach (var a in adapters.Where(x => x.IsUp))
        {
            if (a.Description.Contains("Teredo", StringComparison.OrdinalIgnoreCase) ||
                a.Description.Contains("6to4", StringComparison.OrdinalIgnoreCase) ||
                a.Description.Contains("ISATAP", StringComparison.OrdinalIgnoreCase))
            {
                tunnelDetails.Add($"{a.Name}: {a.Description}");
            }

            foreach (var ip6 in a.IPv6Addresses)
            {
                var scope = IpClassifier.Classify(ip6);
                if (scope == IpScope.Public)
                    hasGlobalV6 = true;
                else if (scope == IpScope.TunnelingV6)
                    tunnelDetails.Add($"{a.Name}: {ip6}");
            }
        }

        return new ProxyVpnSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            SystemProxyEnabled = proxyEnabled,
            SystemProxyServer = string.IsNullOrWhiteSpace(proxyServer) ? null : proxyServer,
            AutoConfigUrl = string.IsNullOrWhiteSpace(pacUrl) ? null : pacUrl,
            ProxyBypassList = string.IsNullOrWhiteSpace(bypass) ? null : bypass,
            WinHttpProxySummary = winHttpSummary,
            VpnDetected = activeVpns.Count > 0,
            ActiveVpnAdapters = activeVpns,
            HasGlobalIPv6 = hasGlobalV6,
            HasIPv6Tunneling = tunnelDetails.Count > 0,
            IPv6TunnelDetails = tunnelDetails.Distinct().ToList()
        };
    }
}
