using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Security.Principal;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Collectors;

public static class WindowsPrivilegeHelper
{
    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static PrivilegeStatus BuildStatus(AppSettings settings, bool etwActive, bool firewallAvailable)
    {
        bool isAdmin = IsAdministrator();
        bool secLogReadable = false;
        if (isAdmin)
        {
            try
            {
                var q = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4946)]]");
                using var r = new EventLogReader(q);
                secLogReadable = true;
            }
            catch { secLogReadable = false; }
        }

        return new PrivilegeStatus
        {
            IsAdministrator = isAdmin,
            TrafficMetrics = settings.Modules.TrafficMonitor ? CheckAvailability.Observable : CheckAvailability.DisabledByUser,
            ConnectionTable = settings.Modules.ConnectionMonitor ? CheckAvailability.Observable : CheckAvailability.DisabledByUser,
            PerAppByteCounters = !settings.Modules.EtwPerAppAndDns
                ? CheckAvailability.DisabledByUser
                : etwActive ? CheckAvailability.Observable : CheckAvailability.RequiresAdministrator,
            DnsCache = settings.Modules.DnsConfigAndCache ? CheckAvailability.Observable : CheckAvailability.DisabledByUser,
            LiveDnsEtwStream = !settings.Modules.EtwPerAppAndDns
                ? CheckAvailability.DisabledByUser
                : etwActive ? CheckAvailability.Observable : CheckAvailability.RequiresAdministrator,
            FirewallProfiles = !settings.Modules.FirewallAndSecurityLogs
                ? CheckAvailability.DisabledByUser
                : firewallAvailable ? CheckAvailability.Observable : CheckAvailability.Unavailable,
            WindowsSecurityEventLog = !settings.Modules.FirewallAndSecurityLogs
                ? CheckAvailability.DisabledByUser
                : secLogReadable ? CheckAvailability.Observable : CheckAvailability.RequiresAdministrator,
            LanArpDiscovery = settings.Modules.LanPassiveDiscovery ? CheckAvailability.Observable : CheckAvailability.DisabledByUser,
            PublicIpLookup = settings.ExternalProviders.OutboundConsentGranted && settings.ExternalProviders.PublicIpProvider != PublicIpProviderKind.None
                ? CheckAvailability.Observable
                : CheckAvailability.DisabledByUser,
            IpReputationLookup = settings.ExternalProviders.OutboundConsentGranted && settings.ExternalProviders.ReputationProvider != ReputationProviderKind.None
                ? CheckAvailability.Observable
                : CheckAvailability.DisabledByUser
        };
    }

    public static bool TryRestartAsAdministrator()
    {
        try
        {
            var exePath = Process.GetCurrentProcess().MainModule?.FileName;
            if (string.IsNullOrEmpty(exePath)) return false;

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false; // User cancelled UAC prompt
        }
    }
}
