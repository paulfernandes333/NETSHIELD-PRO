using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsLanDiscoveryCollector : ILanDiscoveryCollector
{
    private const int AF_INET = 2;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_IPNETROW
    {
        public int dwIndex;
        public int dwPhysAddrLen;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] bPhysAddr;
        public int dwAddr;
        public int dwType;
    }

    public List<LanDevice> ReadPassiveNeighbors(IReadOnlyList<AdapterSnapshot> adapters)
    {
        var devices = new List<LanDevice>();
        var now = DateTimeOffset.UtcNow;
        var gateways = adapters.SelectMany(a => a.GatewayAddresses).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Add local host entries first
        foreach (var a in adapters.Where(x => x.IsUp && !x.IsVpnOrVirtual))
        {
            foreach (var ip in a.IPv4Addresses.Where(IpClassifier.IsAuthorizedLocalSubnet))
            {
                if (!string.IsNullOrEmpty(a.MacAddress))
                {
                    devices.Add(new LanDevice
                    {
                        MacAddress = a.MacAddress,
                        IpAddress = ip,
                        Vendor = "This PC (" + OuiVendorLookup.Lookup(a.MacAddress) + ")",
                        Hostname = Environment.MachineName,
                        AdapterName = a.Name,
                        State = "Local",
                        IsLocalHost = true,
                        Acknowledged = true,
                        FirstSeenUtc = now,
                        LastSeenUtc = now
                    });
                }
            }
        }

        int size = 0;
        GetIpNetTable(IntPtr.Zero, ref size, true);
        if (size <= 0) return devices;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buffer, ref size, true) != 0)
                return devices;

            int count = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_IPNETROW>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_IPNETROW>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                // Skip invalid (2) entries and non-6-byte MACs
                if (row.dwType == 2 || row.dwPhysAddrLen != 6)
                    continue;

                var ip = new IPAddress(BitConverter.GetBytes(row.dwAddr)).ToString();
                if (!IpClassifier.IsAuthorizedLocalSubnet(ip))
                    continue;

                var mac = string.Join("-", row.bPhysAddr.Take(6).Select(b => b.ToString("X2")));
                if (mac is "00-00-00-00-00-00" or "FF-FF-FF-FF-FF-FF")
                    continue;

                string state = row.dwType switch
                {
                    3 => "Dynamic",
                    4 => "Static",
                    _ => "Seen"
                };

                devices.Add(new LanDevice
                {
                    MacAddress = mac,
                    IpAddress = ip,
                    Vendor = OuiVendorLookup.Lookup(mac),
                    AdapterName = "Local Subnet",
                    State = state,
                    IsGateway = gateways.Contains(ip),
                    Acknowledged = gateways.Contains(ip),
                    FirstSeenUtc = now,
                    LastSeenUtc = now
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return devices.DistinctBy(d => d.MacAddress).ToList();
    }

    /// <summary>
    /// Rate-limited ICMP discovery strictly scoped to the user's own connected RFC1918 /24 subnet.
    /// Never scans external IPs or ports.
    /// </summary>
    public async Task<List<LanDevice>> ScanAuthorizedLocalSubnetsAsync(
        IReadOnlyList<AdapterSnapshot> adapters,
        CancellationToken ct)
    {
        var targets = new List<string>();
        foreach (var a in adapters.Where(x => x.IsUp && !x.IsVpnOrVirtual))
        {
            foreach (var ip in a.IPv4Addresses.Where(IpClassifier.IsAuthorizedLocalSubnet))
            {
                targets.AddRange(IpClassifier.EnumerateBoundedSlash24Hosts(ip, 254));
            }
        }

        var distinctTargets = targets.Distinct(StringComparer.OrdinalIgnoreCase).Take(254).ToList();
        using var gate = new SemaphoreSlim(24, 24);
        var tasks = distinctTargets.Select(async targetIp =>
        {
            await gate.WaitAsync(ct);
            try
            {
                using var ping = new Ping();
                await ping.SendPingAsync(targetIp, 350);
            }
            catch { /* unreachable or blocked ICMP */ }
            finally
            {
                gate.Release();
            }
        });

        await Task.WhenAll(tasks);

        // Give OS ARP cache a tiny moment to populate, then read passively
        await Task.Delay(250, ct);
        var devices = ReadPassiveNeighbors(adapters);

        // Best-effort local reverse DNS (bounded)
        var resolved = new List<LanDevice>(devices.Count);
        foreach (var d in devices)
        {
            if (ct.IsCancellationRequested) break;
            if (!string.IsNullOrEmpty(d.Hostname))
            {
                resolved.Add(d);
                continue;
            }
            string? host = null;
            try
            {
                var dnsTask = Dns.GetHostEntryAsync(d.IpAddress);
                if (await Task.WhenAny(dnsTask, Task.Delay(300, ct)) == dnsTask)
                    host = (await dnsTask).HostName;
            }
            catch { }
            resolved.Add(d with { Hostname = host });
        }

        return resolved;
    }
}
