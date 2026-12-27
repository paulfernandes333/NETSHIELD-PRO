using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsDnsCollector : IDnsCollector
{
    [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable")]
    private static extern bool DnsGetCacheDataTable(out IntPtr entry);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFree")]
    private static extern void DnsFree(IntPtr data, int freeType);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DNS_CACHE_ENTRY
    {
        public IntPtr pNext;
        public string recName;
        public ushort wType;
        public uint wDataLength;
        public uint dwFlags;
    }

    public DnsConfigSnapshot CollectConfig()
    {
        var adapterDns = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var adapterDhcp = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback || nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                var props = nic.GetIPProperties();
                var servers = props.DnsAddresses
                    .Select(d => d.ToString().Split('%')[0])
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                adapterDns[nic.Name] = servers;
                try
                {
                    adapterDhcp[nic.Name] = props.GetIPv4Properties()?.IsDhcpEnabled ?? false;
                }
                catch
                {
                    adapterDhcp[nic.Name] = false;
                }
            }
        }
        catch { /* ignore transient NIC errors */ }

        bool dohAuto = false;
        string dohStatus = "Default / Not configured in OS";
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters");
            var val = key?.GetValue("EnableAutoDoh");
            if (val is int i && i == 2)
            {
                dohAuto = true;
                dohStatus = "Enabled (Windows DoH auto-upgrade)";
            }
            else if (val is int i2 && i2 == 1)
            {
                dohStatus = "Manual template only";
            }
        }
        catch { /* Registry unavailable */ }

        return new DnsConfigSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            AdapterDnsServers = adapterDns,
            AdapterDhcpEnabled = adapterDhcp,
            DohStatus = dohStatus,
            GlobalDohAutoUpgrade = dohAuto
        };
    }

    public List<DnsQueryEntry> CollectCache()
    {
        var list = new List<DnsQueryEntry>();
        var now = DateTimeOffset.UtcNow;

        IntPtr head = IntPtr.Zero;
        try
        {
            if (!DnsGetCacheDataTable(out head) || head == IntPtr.Zero)
                return list;

            var ptr = head;
            int guard = 0;
            while (ptr != IntPtr.Zero && guard++ < 1000)
            {
                var entry = Marshal.PtrToStructure<DNS_CACHE_ENTRY>(ptr);
                if (!string.IsNullOrWhiteSpace(entry.recName))
                {
                    list.Add(new DnsQueryEntry
                    {
                        Timestamp = now,
                        Domain = entry.recName,
                        RecordType = DnsTypeName(entry.wType),
                        Source = "DNS Cache"
                    });
                }
                ptr = entry.pNext;
            }
        }
        catch
        {
            // Silently return partial/empty if DNS Client service is stopped
        }
        finally
        {
            if (head != IntPtr.Zero)
            {
                try { DnsFree(head, 1 /* DnsFreeRecordList */); } catch { }
            }
        }

        return list.DistinctBy(d => $"{d.Domain}:{d.RecordType}").ToList();
    }

    private static string DnsTypeName(ushort type) => type switch
    {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        _ => $"TYPE{type}"
    };
}
