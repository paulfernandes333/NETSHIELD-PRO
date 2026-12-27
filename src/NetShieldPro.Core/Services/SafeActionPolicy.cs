using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

/// <summary>
/// Hard safety guardrails enforced before any security- or network-changing action.
/// </summary>
public static class SafeActionPolicy
{
    private static readonly HashSet<string> ProtectedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "csrss", "wininit", "services", "lsass", "smss", "winlogon",
        "dwm", "MsMpEng", "NisSrv", "SecurityHealthService", "svchost", "explorer", "NetShieldPro"
    };

    public static bool IsCriticalSystemProcess(string? processName, int pid) =>
        pid <= 4 || (!string.IsNullOrWhiteSpace(processName) && ProtectedSystemProcesses.Contains(processName));

    public static (bool Allowed, string Reason) ValidateAction(ActionRequest request, bool isAdministrator)
    {
        if (!request.IsUserConfirmed)
            return (false, "Blocked: explicit user confirmation is required before executing any security- or network-changing action.");

        if (request.RequiresAdministrator && !isAdministrator)
            return (false, "Blocked: this operation requires Administrator privileges. Use 'Restart as Administrator' first.");

        if (request.Kind == RepairActionKind.TerminateProcess)
        {
            if (string.IsNullOrWhiteSpace(request.Target))
                return (false, "Blocked: no target process specified.");

            var parts = request.Target.Split(':');
            if (parts.Length >= 1 && int.TryParse(parts[0], out var pid))
            {
                var procName = parts.Length >= 2 ? parts[1] : null;
                if (IsCriticalSystemProcess(procName, pid))
                    return (false, $"Blocked: '{procName ?? pid.ToString()}' is a protected Windows or security process and cannot be terminated from NETSHIELD PRO.");
            }
        }

        return (true, "Approved");
    }

    public static ActionRequest BuildRequest(RepairActionKind kind, string target = "") => kind switch
    {
        RepairActionKind.FlushDnsCache => new ActionRequest
        {
            Kind = kind,
            Target = "Windows DNS Resolver Cache",
            DisplayTitle = "Flush DNS Resolver Cache",
            CommandPreview = "ipconfig /flushdns",
            RiskNotice = "Low risk. Clears cached DNS entries; Windows will re-resolve domains automatically on next request.",
            RequiresAdministrator = false
        },
        RepairActionKind.RenewDhcpLease => new ActionRequest
        {
            Kind = kind,
            Target = string.IsNullOrWhiteSpace(target) ? "Active DHCP Adapters" : target,
            DisplayTitle = "Renew DHCP Lease",
            CommandPreview = string.IsNullOrWhiteSpace(target) ? "ipconfig /renew" : $"ipconfig /renew \"{target}\"",
            RiskNotice = "Low risk. Brief 1–3 second network interruption while obtaining a lease from your router.",
            RequiresAdministrator = false
        },
        RepairActionKind.ReleaseAndRenewDhcp => new ActionRequest
        {
            Kind = kind,
            Target = string.IsNullOrWhiteSpace(target) ? "Active DHCP Adapters" : target,
            DisplayTitle = "Release & Renew DHCP Lease",
            CommandPreview = string.IsNullOrWhiteSpace(target)
                ? "ipconfig /release && ipconfig /renew"
                : $"ipconfig /release \"{target}\" && ipconfig /renew \"{target}\"",
            RiskNotice = "Medium risk. Temporarily disconnects active network sessions until a new IP is assigned.",
            RequiresAdministrator = false
        },
        RepairActionKind.ResetWinsock => new ActionRequest
        {
            Kind = kind,
            Target = "Windows Winsock Catalog",
            DisplayTitle = "Reset Winsock Catalog",
            CommandPreview = "netsh winsock reset",
            RiskNotice = "High impact. Requires Administrator and a reboot. Third-party VPN/proxy LSPs may need to be reconfigured.",
            RequiresAdministrator = true,
            RequiresReboot = true
        },
        RepairActionKind.ResetTcpIpStack => new ActionRequest
        {
            Kind = kind,
            Target = "Windows TCP/IP Stack",
            DisplayTitle = "Reset TCP/IP Stack",
            CommandPreview = "netsh int ip reset",
            RiskNotice = "High impact. Requires Administrator and a reboot. Static IP/DNS configurations may revert to DHCP.",
            RequiresAdministrator = true,
            RequiresReboot = true
        },
        RepairActionKind.RestartAdapter => new ActionRequest
        {
            Kind = kind,
            Target = target,
            DisplayTitle = $"Restart Network Adapter ({target})",
            CommandPreview = $"netsh interface set interface \"{target}\" admin=disable && enable",
            RiskNotice = "Medium risk. Temporarily disconnects this adapter for several seconds. Requires Administrator.",
            RequiresAdministrator = true
        },
        RepairActionKind.TerminateProcess => new ActionRequest
        {
            Kind = kind,
            Target = target,
            DisplayTitle = $"Terminate Process ({target})",
            CommandPreview = $"Process.Kill({target})",
            RiskNotice = "High impact. Immediately closes the selected process; unsaved data in that application may be lost.",
            RequiresAdministrator = false
        },
        RepairActionKind.ResetBaseline => new ActionRequest
        {
            Kind = kind,
            Target = "Local NetShield Baseline",
            DisplayTitle = "Reset Historical Baseline",
            CommandPreview = "DELETE FROM baseline_entries",
            RiskNotice = "Low risk. Clears learned normal-network entries and restarts baseline learning mode.",
            RequiresAdministrator = false
        },
        RepairActionKind.ClearReputationCache => new ActionRequest
        {
            Kind = kind,
            Target = "Local IP Reputation Cache",
            DisplayTitle = "Clear IP Reputation Cache",
            CommandPreview = "DELETE FROM reputation_cache",
            RiskNotice = "Low risk. Removes cached third-party IP lookup verdicts from local SQLite.",
            RequiresAdministrator = false
        },
        _ => new ActionRequest
        {
            Kind = kind,
            Target = target,
            DisplayTitle = kind.ToString(),
            CommandPreview = "(local state update)",
            RiskNotice = "Low risk."
        }
    };
}
