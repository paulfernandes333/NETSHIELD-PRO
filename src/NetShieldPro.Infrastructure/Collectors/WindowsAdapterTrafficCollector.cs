using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsAdapterTrafficCollector : IAdapterTrafficCollector
{
    private readonly Dictionary<string, (ulong Rx, ulong Tx, DateTimeOffset Ts)> _prevCounters = new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] VpnKeywords =
    {
        "vpn", "wireguard", "openvpn", "tap-windows", "tap0901", "tun", "wintun",
        "tailscale", "zerotier", "nordlynx", "proton", "mullvad", "cisco anyconnect",
        "fortinet", "globalprotect", "sonicwall", "hyper-v", "virtualbox", "vmware"
    };

    public List<AdapterSnapshot> Collect(IEnumerable<string>? monitoredAdapterIds = null)
    {
        var filter = monitoredAdapterIds?.Where(x => !string.IsNullOrWhiteSpace(x)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var now = DateTimeOffset.UtcNow;
        var results = new List<AdapterSnapshot>();

        NetworkInterface[] nics;
        try
        {
            nics = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch
        {
            return results;
        }

        foreach (var nic in nics)
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;

            if (filter is { Count: > 0 } && !filter.Contains(nic.Id))
                continue;

            try
            {
                var stats = nic.GetIPStatistics();
                ulong rx = stats.BytesReceived < 0 ? 0UL : (ulong)stats.BytesReceived;
                ulong tx = stats.BytesSent < 0 ? 0UL : (ulong)stats.BytesSent;
                ulong pkRx = stats.UnicastPacketsReceived < 0 ? 0UL : (ulong)stats.UnicastPacketsReceived;
                ulong pkTx = stats.UnicastPacketsSent < 0 ? 0UL : (ulong)stats.UnicastPacketsSent;

                double downBps = 0;
                double upBps = 0;
                if (_prevCounters.TryGetValue(nic.Id, out var prev))
                {
                    var dt = (now - prev.Ts).TotalSeconds;
                    if (dt > 0.1)
                    {
                        if (rx >= prev.Rx) downBps = (rx - prev.Rx) / dt;
                        if (tx >= prev.Tx) upBps = (tx - prev.Tx) / dt;
                    }
                }
                _prevCounters[nic.Id] = (rx, tx, now);

                var ipProps = nic.GetIPProperties();
                var ipv4 = ipProps.UnicastAddresses
                    .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(u => u.Address.ToString())
                    .ToList();
                var ipv6 = ipProps.UnicastAddresses
                    .Where(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6)
                    .Select(u => u.Address.ToString().Split('%')[0])
                    .ToList();
                var gw = ipProps.GatewayAddresses
                    .Select(g => g.Address.ToString().Split('%')[0])
                    .Where(a => a is not "0.0.0.0" and not "::")
                    .ToList();
                var dns = ipProps.DnsAddresses
                    .Select(d => d.ToString().Split('%')[0])
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                bool isDhcp = false;
                try
                {
                    if (ipv4.Count > 0)
                        isDhcp = ipProps.GetIPv4Properties()?.IsDhcpEnabled ?? false;
                }
                catch { /* IPv4 disabled on adapter */ }

                var descLower = (nic.Description + " " + nic.Name).ToLowerInvariant();
                bool isVpnOrVirtual = nic.NetworkInterfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp
                                      || VpnKeywords.Any(k => descLower.Contains(k));

                var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                var mac = macBytes.Length == 0 ? "" : string.Join("-", macBytes.Select(b => b.ToString("X2")));

                results.Add(new AdapterSnapshot
                {
                    Id = nic.Id,
                    Name = nic.Name,
                    Description = nic.Description,
                    InterfaceType = nic.NetworkInterfaceType.ToString(),
                    OperationalStatus = nic.OperationalStatus.ToString(),
                    IsUp = nic.OperationalStatus == OperationalStatus.Up,
                    IsVpnOrVirtual = isVpnOrVirtual,
                    IsWireless = nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211,
                    MacAddress = mac,
                    LinkSpeedBps = nic.Speed > 0 ? nic.Speed : 0,
                    BytesReceived = rx,
                    BytesSent = tx,
                    PacketsReceived = pkRx,
                    PacketsSent = pkTx,
                    DownloadBps = downBps,
                    UploadBps = upBps,
                    IPv4Addresses = ipv4,
                    IPv6Addresses = ipv6,
                    GatewayAddresses = gw,
                    DnsServers = dns,
                    IsDhcpEnabled = isDhcp,
                    Timestamp = now
                });
            }
            catch
            {
                // Skip transient/disconnecting adapter cleanly
            }
        }

        return results;
    }
}
