namespace NetShieldPro.Infrastructure.Collectors;

/// <summary>
/// Offline IEEE OUI prefix database for common LAN device vendors (zero internet lookups).
/// </summary>
public static class OuiVendorLookup
{
    private static readonly Dictionary<string, string> PrefixMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["00-1A-11"] = "Google", ["3C-5A-B4"] = "Google", ["54-60-09"] = "Google", ["F4-F5-D8"] = "Google",
        ["00-1B-63"] = "Apple", ["28-CF-E9"] = "Apple", ["3C-06-30"] = "Apple", ["A4-5E-60"] = "Apple",
        ["DC-A6-32"] = "Raspberry Pi", ["B8-27-EB"] = "Raspberry Pi", ["E4-5F-01"] = "Raspberry Pi",
        ["00-50-56"] = "VMware", ["00-0C-29"] = "VMware", ["08-00-27"] = "VirtualBox", ["00-15-5D"] = "Microsoft Hyper-V",
        ["00-1D-D8"] = "Microsoft", ["28-18-78"] = "Microsoft", ["7C-1E-52"] = "Microsoft",
        ["34-97-F6"] = "ASUSTek", ["04-D4-C4"] = "ASUSTek", ["AC-9E-17"] = "ASUSTek", ["10-BF-48"] = "ASUSTek",
        ["14-CC-20"] = "TP-Link", ["50-C7-BF"] = "TP-Link", ["B0-4E-26"] = "TP-Link", ["C0-06-C3"] = "TP-Link", ["D8-07-B6"] = "TP-Link",
        ["20-AA-4B"] = "Linksys", ["C0-56-27"] = "Belkin / Linksys",
        ["A0-63-91"] = "Netgear", ["C4-04-15"] = "Netgear", ["9C-3D-CF"] = "Netgear", ["28-C6-8E"] = "Netgear",
        ["00-18-E7"] = "D-Link", ["28-10-7B"] = "D-Link", ["C8-D3-A3"] = "D-Link",
        ["00-18-0A"] = "Cisco Meraki", ["00-0B-46"] = "Cisco", ["00-1A-2F"] = "Cisco",
        ["78-45-58"] = "Ubiquiti", ["F0-9F-C2"] = "Ubiquiti", ["24-5A-4C"] = "Ubiquiti", ["74-83-C2"] = "Ubiquiti",
        ["00-1E-C2"] = "Intel", ["3C-97-0E"] = "Intel", ["48-51-B7"] = "Intel", ["8C-8D-28"] = "Intel", ["F4-8C-50"] = "Intel",
        ["00-E0-4C"] = "Realtek", ["52-54-00"] = "QEMU / KVM",
        ["18-B4-30"] = "Google Nest", ["64-16-66"] = "Google Nest",
        ["40-B0-76"] = "ASUSTek", ["D8-CB-8A"] = "MSI", ["00-19-DB"] = "MSI",
        ["00-1A-A0"] = "Dell", ["D4-BE-D9"] = "Dell", ["F8-BC-12"] = "Dell",
        ["3C-D9-2B"] = "HP", ["00-1E-0B"] = "HP", ["B4-99-BA"] = "HP",
        ["00-11-32"] = "Synology", ["00-08-9B"] = "QNAP",
        ["44-D9-E7"] = "Ubiquiti", ["1C-1B-0D"] = "Gigabyte",
        ["B8-AE-ED"] = "Samsung", ["CC-07-AB"] = "Samsung", ["00-26-37"] = "Samsung",
        ["74-DA-38"] = "Edimax", ["68-FF-7B"] = "TP-Link", ["EC-08-6B"] = "TP-Link",
        ["AC-BC-32"] = "Apple", ["88-66-5A"] = "Apple", ["F0-18-98"] = "Apple",
        ["18-65-90"] = "Apple", ["A8-5C-2C"] = "Apple", ["00-25-00"] = "Apple",
        ["50-DE-06"] = "Huawei", ["00-E0-FC"] = "Huawei", ["48-46-FB"] = "Huawei",
        ["F4-60-E2"] = "Xiaomi", ["64-09-80"] = "Xiaomi", ["28-6C-07"] = "Xiaomi",
        ["44-65-0D"] = "Amazon", ["68-37-E9"] = "Amazon", ["F0-27-2D"] = "Amazon", ["0C-47-C9"] = "Amazon",
        ["B0-A7-37"] = "Roku", ["D8-31-34"] = "Roku",
        ["70-EE-50"] = "Netatmo", ["A0-CC-2B"] = "Murata / IoT", ["24-0A-C4"] = "Espressif (IoT)", ["30-AE-A4"] = "Espressif (IoT)",
        ["DC-4F-22"] = "Espressif (IoT)", ["84-F3-EB"] = "Espressif (IoT)", ["A4-CF-12"] = "Espressif (IoT)"
    };

    public static string Lookup(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return "Unknown";
        var norm = mac.Trim().Replace(':', '-').ToUpperInvariant();
        if (norm.Length < 8) return "Unknown";
        var prefix = norm[..8];
        if (PrefixMap.TryGetValue(prefix, out var vendor))
            return vendor;

        // Check locally administered bit (2nd hex nibble is 2, 6, A, or E) — often randomized MAC
        char c = norm[1];
        if (c is '2' or '6' or 'A' or 'E')
            return "Randomized / Local MAC";

        return "Unknown Vendor";
    }
}
