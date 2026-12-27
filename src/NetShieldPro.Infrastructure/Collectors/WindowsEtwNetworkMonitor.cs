using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Collectors;

/// <summary>
/// Optional Administrator-only ETW monitor providing:
/// 1) Per-process TCP/UDP byte throughput via Kernel NetworkTCPIP events
/// 2) Live OS DNS query stream via Microsoft-Windows-DNS-Client (note: browser DoH bypasses OS DNS)
/// Gracefully disables itself with an explanatory message in Standard User mode.
/// </summary>
public sealed class WindowsEtwNetworkMonitor : IEtwNetworkMonitor
{
    private const string KernelSessionName = "NetShieldPro-KernelNet";
    private const string DnsSessionName = "NetShieldPro-DnsClient";
    private static readonly Guid DnsClientProviderGuid = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");

    private TraceEventSession? _kernelSession;
    private TraceEventSession? _dnsSession;
    private Task? _kernelTask;
    private Task? _dnsTask;

    private readonly ConcurrentDictionary<int, (long Rx, long Tx)> _deltaBytes = new();
    private readonly ConcurrentQueue<DnsQueryEntry> _dnsQueue = new();
    private readonly Dictionary<int, string> _pidNameCache = new();
    private DateTimeOffset _lastDrainUtc = DateTimeOffset.UtcNow;

    public bool IsRunning { get; private set; }
    public string StatusMessage { get; private set; } = "ETW not started";

    public bool TryStart()
    {
        if (IsRunning) return true;

        if (!WindowsPrivilegeHelper.IsAdministrator())
        {
            StatusMessage = "Standard User mode — per-app bytes & live DNS stream require Administrator (ETW).";
            return false;
        }

        try
        {
            // Clean up any stale session with the same name
            TryStopExisting(KernelSessionName);
            TryStopExisting(DnsSessionName);

            _kernelSession = new TraceEventSession(KernelSessionName);
            _kernelSession.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            _kernelSession.Source.Kernel.TcpIpRecv += data => AddBytes(data.ProcessID, data.size, 0);
            _kernelSession.Source.Kernel.TcpIpRecvIPV6 += data => AddBytes(data.ProcessID, data.size, 0);
            _kernelSession.Source.Kernel.TcpIpSend += data => AddBytes(data.ProcessID, 0, data.size);
            _kernelSession.Source.Kernel.TcpIpSendIPV6 += data => AddBytes(data.ProcessID, 0, data.size);
            _kernelSession.Source.Kernel.UdpIpRecv += data => AddBytes(data.ProcessID, data.size, 0);
            _kernelSession.Source.Kernel.UdpIpRecvIPV6 += data => AddBytes(data.ProcessID, data.size, 0);
            _kernelSession.Source.Kernel.UdpIpSend += data => AddBytes(data.ProcessID, 0, data.size);
            _kernelSession.Source.Kernel.UdpIpSendIPV6 += data => AddBytes(data.ProcessID, 0, data.size);

            _kernelTask = Task.Run(() =>
            {
                try { _kernelSession.Source.Process(); } catch { }
            });

            _dnsSession = new TraceEventSession(DnsSessionName);
            _dnsSession.EnableProvider(DnsClientProviderGuid, TraceEventLevel.Informational);
            _dnsSession.Source.Dynamic.All += data =>
            {
                if (data.ProviderGuid != DnsClientProviderGuid) return;
                // Event 3006 = Query initiated, 3008 = Query completed
                if ((int)data.ID is not (3006 or 3008)) return;

                var qName = data.PayloadByName("QueryName") as string;
                if (string.IsNullOrWhiteSpace(qName)) return;

                var qType = data.PayloadByName("QueryType")?.ToString() ?? "A";
                var qResult = data.PayloadByName("QueryResults") as string;
                var pid = data.ProcessID;

                if (_dnsQueue.Count > 2000) _dnsQueue.TryDequeue(out _);
                _dnsQueue.Enqueue(new DnsQueryEntry
                {
                    Timestamp = data.TimeStamp.ToUniversalTime(),
                    Domain = qName,
                    RecordType = qType,
                    ResolvedData = qResult,
                    Source = "ETW DNS-Client",
                    ProcessId = pid > 0 ? pid : null,
                    ProcessName = ResolvePidName(pid)
                });
            };

            _dnsTask = Task.Run(() =>
            {
                try { _dnsSession.Source.Process(); } catch { }
            });

            _lastDrainUtc = DateTimeOffset.UtcNow;
            IsRunning = true;
            StatusMessage = "ETW active (per-app bytes & live OS DNS stream enabled)";
            return true;
        }
        catch (Exception ex)
        {
            Stop();
            StatusMessage = $"ETW unavailable: {ex.Message}";
            return false;
        }
    }

    public Dictionary<int, (long RxBytes, long TxBytes, double RxBps, double TxBps)> DrainPerProcessRates()
    {
        var now = DateTimeOffset.UtcNow;
        var dt = Math.Max(0.25, (now - _lastDrainUtc).TotalSeconds);
        _lastDrainUtc = now;

        var result = new Dictionary<int, (long RxBytes, long TxBytes, double RxBps, double TxBps)>();
        foreach (var pid in _deltaBytes.Keys.ToList())
        {
            if (_deltaBytes.TryRemove(pid, out var val))
            {
                result[pid] = (val.Rx, val.Tx, val.Rx / dt, val.Tx / dt);
            }
        }
        return result;
    }

    public List<DnsQueryEntry> DrainLiveDnsQueries(int maxCount = 500)
    {
        var list = new List<DnsQueryEntry>();
        while (list.Count < maxCount && _dnsQueue.TryDequeue(out var q))
            list.Add(q);
        return list;
    }

    public void Stop()
    {
        IsRunning = false;
        try { _kernelSession?.Stop(); } catch { }
        try { _dnsSession?.Stop(); } catch { }
        try { _kernelSession?.Dispose(); } catch { }
        try { _dnsSession?.Dispose(); } catch { }
        _kernelSession = null;
        _dnsSession = null;
        StatusMessage = "ETW stopped";
    }

    public void Dispose() => Stop();

    private void AddBytes(int pid, int rx, int tx)
    {
        if (pid < 0) return;
        _deltaBytes.AddOrUpdate(
            pid,
            (Math.Max(0, rx), Math.Max(0, tx)),
            (_, cur) => (cur.Rx + Math.Max(0, rx), cur.Tx + Math.Max(0, tx)));
    }

    private string? ResolvePidName(int pid)
    {
        if (pid <= 0) return null;
        if (pid == 4) return "System";
        lock (_pidNameCache)
        {
            if (_pidNameCache.TryGetValue(pid, out var cached))
                return cached;
        }
        try
        {
            using var p = Process.GetProcessById(pid);
            var name = p.ProcessName;
            lock (_pidNameCache)
            {
                if (_pidNameCache.Count > 500) _pidNameCache.Clear();
                _pidNameCache[pid] = name;
            }
            return name;
        }
        catch
        {
            return $"PID {pid}";
        }
    }

    private static void TryStopExisting(string name)
    {
        try
        {
            using var existing = TraceEventSession.GetActiveSession(name);
            existing?.Stop();
        }
        catch { }
    }
}
