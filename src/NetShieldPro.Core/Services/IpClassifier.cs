using System.Net;
using System.Net.Sockets;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

public static class IpClassifier
{
    public static IpScope Classify(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
            return IpScope.Unspecified;

        var clean = address.Split('%')[0].Trim(); // Strip IPv6 zone ID
        if (!IPAddress.TryParse(clean, out var ip))
            return IpScope.Unspecified;

        if (IPAddress.IsLoopback(ip))
            return IpScope.Loopback;

        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0)
                return IpScope.Unspecified;
            if (b[0] == 127)
                return IpScope.Loopback;
            if (b[0] == 10)
                return IpScope.Private;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                return IpScope.Private;
            if (b[0] == 192 && b[1] == 168)
                return IpScope.Private;
            if (b[0] == 169 && b[1] == 254)
                return IpScope.LinkLocal;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                return IpScope.CarrierGradeNat;
            if (b[0] >= 224 && b[0] <= 239)
                return IpScope.Multicast;
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255)
                return IpScope.Multicast;
            return IpScope.Public;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any))
                return IpScope.Unspecified;
            if (ip.IsIPv6LinkLocal)
                return IpScope.LinkLocal;
            if (ip.IsIPv6Multicast)
                return IpScope.Multicast;
            // fc00::/7 Unique Local Address (private)
            if ((b[0] & 0xFE) == 0xFC)
                return IpScope.Private;
            // Teredo 2001:0000::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
                return IpScope.TunnelingV6;
            // 6to4 2002::/16
            if (b[0] == 0x20 && b[1] == 0x02)
                return IpScope.TunnelingV6;
            // Global unicast 2000::/3
            if ((b[0] & 0xE0) == 0x20)
                return IpScope.Public;
            return IpScope.Private;
        }

        return IpScope.Unspecified;
    }

    public static bool IsExternalPublic(string? address) =>
        Classify(address) == IpScope.Public;

    public static bool IsAnyInterface(string? address)
    {
        if (string.IsNullOrWhiteSpace(address)) return false;
        var clean = address.Split('%')[0].Trim();
        return clean is "0.0.0.0" or "::" or "[::]";
    }

    public static bool IsAuthorizedLocalSubnet(string? ipText)
    {
        var scope = Classify(ipText);
        return scope == IpScope.Private;
    }

    public static List<string> EnumerateBoundedSlash24Hosts(string localIpv4, int maxHosts = 254)
    {
        var result = new List<string>();
        if (!IPAddress.TryParse(localIpv4, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return result;

        if (!IsAuthorizedLocalSubnet(localIpv4))
            return result;

        var b = ip.GetAddressBytes();
        int cap = Math.Clamp(maxHosts, 1, 254);
        for (int host = 1; host <= cap; host++)
        {
            if (host == b[3]) continue;
            result.Add($"{b[0]}.{b[1]}.{b[2]}.{host}");
        }
        return result;
    }
}
