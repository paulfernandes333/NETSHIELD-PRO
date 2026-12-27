using System.Diagnostics;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;

namespace NetShieldPro.Application;

/// <summary>
/// Executes ONLY explicitly user-confirmed security/network operations after passing
/// SafeActionPolicy validation, and logs every attempt to the immutable audit log.
/// </summary>
public sealed class ResponseGuard
{
    private readonly INetworkRepository _repository;
    private readonly MonitoringCoordinator _coordinator;

    public ResponseGuard(INetworkRepository repository, MonitoringCoordinator coordinator)
    {
        _repository = repository;
        _coordinator = coordinator;
    }

    private static readonly string IpConfigExe = Path.Combine(Environment.SystemDirectory, "ipconfig.exe");
    private static readonly string NetshExe = Path.Combine(Environment.SystemDirectory, "netsh.exe");
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(30);

    public async Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct = default)
    {
        bool isAdmin = WindowsPrivilegeHelper.IsAdministrator();
        var (allowed, reason) = SafeActionPolicy.ValidateAction(request, isAdmin);

        if (!allowed)
        {
            await _repository.AddAuditLogAsync(new AuditLogEntry
            {
                ActionType = request.Kind.ToString(),
                Target = request.Target,
                BeforeState = "Requested",
                AfterState = "Blocked",
                UserConfirmed = request.IsUserConfirmed,
                Outcome = "Blocked",
                Details = reason
            }, ct);
            return new ActionResult { Success = false, Message = reason };
        }

        ActionResult result;
        try
        {
            result = request.Kind switch
            {
                RepairActionKind.FlushDnsCache => await RunProcessAsync(IpConfigExe, new[] { "/flushdns" }, ct),
                RepairActionKind.RenewDhcpLease => await RunDhcpAsync("/renew", request.Target, ct),
                RepairActionKind.ReleaseAndRenewDhcp => await ReleaseAndRenewAsync(request.Target, ct),
                RepairActionKind.ResetWinsock => await RunProcessAsync(NetshExe, new[] { "winsock", "reset" }, ct),
                RepairActionKind.ResetTcpIpStack => await RunProcessAsync(NetshExe, new[] { "int", "ip", "reset" }, ct),
                RepairActionKind.RestartAdapter => await RestartAdapterAsync(request.Target, ct),
                RepairActionKind.TerminateProcess => TerminateSingleProcess(request.Target),
                RepairActionKind.ResetBaseline => await ResetBaselineAsync(),
                RepairActionKind.ClearReputationCache => await ClearCacheAsync(),
                _ => new ActionResult { Success = false, Message = "Unsupported action." }
            };
        }
        catch (Exception ex)
        {
            result = new ActionResult { Success = false, Message = ex.Message };
        }

        await _repository.AddAuditLogAsync(new AuditLogEntry
        {
            ActionType = request.Kind.ToString(),
            Target = request.Target,
            BeforeState = request.CommandPreview,
            AfterState = result.Success ? "Completed" : "Failed",
            UserConfirmed = request.IsUserConfirmed,
            Outcome = result.Success ? "Success" : "Failed",
            Details = string.IsNullOrWhiteSpace(result.Output) ? result.Message : $"{result.Message} | {Truncate(result.Output, 300)}"
        }, ct);

        return result;
    }

    private async Task<ActionResult> RunDhcpAsync(string flag, string target, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(target) || target.Contains("Active", StringComparison.OrdinalIgnoreCase))
            return await RunProcessAsync(IpConfigExe, new[] { flag }, ct);

        var validated = ValidateAdapterName(target);
        if (validated is null)
            return new ActionResult { Success = false, Message = $"Rejected: adapter '{target}' is not in the active system adapter allowlist." };

        return await RunProcessAsync(IpConfigExe, new[] { flag, validated }, ct);
    }

    private async Task<ActionResult> ReleaseAndRenewAsync(string target, CancellationToken ct)
    {
        var rel = await RunDhcpAsync("/release", target, ct);
        var ren = await RunDhcpAsync("/renew", target, ct);
        return new ActionResult
        {
            Success = ren.Success,
            Message = ren.Success ? "DHCP lease released and renewed." : "DHCP renew returned an error.",
            Output = rel.Output + "\n" + ren.Output
        };
    }

    private async Task<ActionResult> RestartAdapterAsync(string adapterName, CancellationToken ct)
    {
        var validated = ValidateAdapterName(adapterName);
        if (validated is null)
            return new ActionResult { Success = false, Message = $"Rejected: adapter '{adapterName}' is not a valid active Windows adapter." };

        var dis = await RunProcessAsync(NetshExe, new[] { "interface", "set", "interface", validated, "admin=disable" }, ct);
        await Task.Delay(1500, ct);
        var ena = await RunProcessAsync(NetshExe, new[] { "interface", "set", "interface", validated, "admin=enable" }, ct);
        return new ActionResult
        {
            Success = ena.Success,
            Message = ena.Success ? $"Adapter '{validated}' restarted." : $"Failed to restart adapter '{validated}'.",
            Output = dis.Output + "\n" + ena.Output
        };
    }

    private string? ValidateAdapterName(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate)) return null;
        if (candidate.Any(c => char.IsControl(c) || c is '"' or ';' or '&' or '|' or '`' or '$')) return null;

        var known = _coordinator.LatestSnapshot.Adapters
            .Select(a => a.Name)
            .FirstOrDefault(n => string.Equals(n, candidate.Trim(), StringComparison.OrdinalIgnoreCase));
        return known;
    }

    private static ActionResult TerminateSingleProcess(string target)
    {
        var parts = target.Split(':', 2);
        if (parts.Length < 1 || !int.TryParse(parts[0], out var pid))
            return new ActionResult { Success = false, Message = "Invalid PID target." };

        var expectedName = parts.Length == 2 ? parts[1].Trim() : null;
        using var proc = Process.GetProcessById(pid);
        if (SafeActionPolicy.IsCriticalSystemProcess(proc.ProcessName, pid))
            return new ActionResult { Success = false, Message = $"Refused to terminate protected process '{proc.ProcessName}'." };

        // Prevent PID reuse race condition: verify process name still matches user-approved target
        if (!string.IsNullOrEmpty(expectedName) &&
            !string.Equals(proc.ProcessName, expectedName, StringComparison.OrdinalIgnoreCase))
        {
            return new ActionResult
            {
                Success = false,
                Message = $"Aborted for safety: PID {pid} is now '{proc.ProcessName}', not '{expectedName}' (PID may have been reused)."
            };
        }

        var name = proc.ProcessName;
        proc.Kill(entireProcessTree: false);
        return new ActionResult { Success = true, Message = $"Terminated process '{name}' (PID {pid})." };
    }

    private async Task<ActionResult> ResetBaselineAsync()
    {
        await _coordinator.ResetBaselineAsync();
        return new ActionResult { Success = true, Message = "Historical baseline reset. Learning mode restarted." };
    }

    private async Task<ActionResult> ClearCacheAsync()
    {
        await _repository.ClearReputationCacheAsync();
        return new ActionResult { Success = true, Message = "Local IP reputation cache cleared." };
    }

    private static async Task<ActionResult> RunProcessAsync(string executablePath, IEnumerable<string> arguments, CancellationToken ct)
    {
        if (!File.Exists(executablePath))
            return new ActionResult { Success = false, Message = $"Trusted system binary not found: {executablePath}" };

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in arguments)
            psi.ArgumentList.Add(arg);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(CommandTimeout);

        using var proc = Process.Start(psi);
        if (proc is null)
            return new ActionResult { Success = false, Message = $"Failed to launch {Path.GetFileName(executablePath)}." };

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);
        try
        {
            await proc.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(); } catch { }
            return new ActionResult { Success = false, Message = $"Command timed out after {CommandTimeout.TotalSeconds:F0}s." };
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        var combined = (stdout + "\n" + stderr).Trim();
        return new ActionResult
        {
            Success = proc.ExitCode == 0,
            Message = proc.ExitCode == 0
                ? $"Command completed: {Path.GetFileName(executablePath)}"
                : $"Command exited with code {proc.ExitCode}.",
            Output = combined
        };
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
