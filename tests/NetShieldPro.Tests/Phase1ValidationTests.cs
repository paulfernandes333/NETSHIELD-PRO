using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using NetShieldPro.Application;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;
using NetShieldPro.Infrastructure.Storage;
using Xunit;
using Xunit.Abstractions;

namespace NetShieldPro.Tests;

public class Phase1ValidationTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _tempDir;

    public Phase1ValidationTests(ITestOutputHelper output)
    {
        _out = output;
        _tempDir = Path.Combine(Path.GetTempPath(), $"netshield_p1_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void LiveCollectors_ReadRealWindowsTelemetry()
    {
        var sw = Stopwatch.StartNew();
        var traffic = new WindowsAdapterTrafficCollector();
        var adapters1 = traffic.Collect();
        Assert.NotNull(adapters1);
        _out.WriteLine($"[Adapters] Count={adapters1.Count}, Up={adapters1.Count(a => a.IsUp)}, Ms={sw.ElapsedMilliseconds}");
        foreach (var a in adapters1.Take(5))
            _out.WriteLine($"  - {a.Name} ({a.InterfaceType}, {a.OperationalStatus}) IPv4=[{string.Join(",", a.IPv4Addresses)}] DNS=[{string.Join(",", a.DnsServers)}]");

        sw.Restart();
        var connCollector = new WindowsConnectionCollector();
        var conns = connCollector.Collect();
        var estTcp = conns.Count(c => c.Protocol == "TCP" && c.State.Equals("Established", StringComparison.OrdinalIgnoreCase));
        var listen = conns.Count(c => c.State.Equals("Listen", StringComparison.OrdinalIgnoreCase));
        var udp = conns.Count(c => c.Protocol == "UDP");
        Assert.NotEmpty(conns);
        _out.WriteLine($"[Connections] Total={conns.Count}, EstTCP={estTcp}, Listen={listen}, UDP={udp}, Ms={sw.ElapsedMilliseconds}");

        sw.Restart();
        var dns = new WindowsDnsCollector();
        var dnsCfg = dns.CollectConfig();
        var dnsCache = dns.CollectCache();
        _out.WriteLine($"[DNS] AdaptersWithDns={dnsCfg.AdapterDnsServers.Count}, DoH='{dnsCfg.DohStatus}', CacheEntries={dnsCache.Count}, Ms={sw.ElapsedMilliseconds}");

        sw.Restart();
        var pv = new WindowsProxyVpnCollector().Collect(adapters1);
        _out.WriteLine($"[Proxy/VPN] ProxyEnabled={pv.SystemProxyEnabled}, VpnDetected={pv.VpnDetected}, GlobalIPv6={pv.HasGlobalIPv6}, IPv6Tunnel={pv.HasIPv6Tunneling}, Ms={sw.ElapsedMilliseconds}");

        sw.Restart();
        var fw = new WindowsFirewallCollector();
        var fwSnap1 = fw.Collect();
        var fwMs1 = sw.ElapsedMilliseconds;
        sw.Restart();
        var fwSnap2 = fw.Collect();
        var fwMs2 = sw.ElapsedMilliseconds;
        _ = fw.ReadRecentEvents(DateTimeOffset.UtcNow.AddMinutes(-10));
        _out.WriteLine($"[Firewall] Available={fwSnap1.IsAvailable}, Rules={fwSnap1.EnabledRuleCount}, InboundAllow={fwSnap1.InboundAllowRuleCount}, ColdScanMs={fwMs1}, CachedScanMs={fwMs2}");
        _out.WriteLine($"[Firewall Logs] Operational='{fw.LastFirewallLogStatus}' | Security='{fw.LastSecurityLogStatus}'");
        if (fwSnap1.IsAvailable)
            _out.WriteLine($"[Firewall Profiles] {string.Join(", ", fwSnap1.Profiles.Select(p => $"{p.Name}={p.Enabled}"))}");

        sw.Restart();
        var lan = new WindowsLanDiscoveryCollector().ReadPassiveNeighbors(adapters1);
        _out.WriteLine($"[LAN ARP] PassiveDevices={lan.Count}, Ms={sw.ElapsedMilliseconds}");
        Assert.All(lan, d => Assert.True(IpClassifier.IsAuthorizedLocalSubnet(d.IpAddress), $"Non-private IP leaked: {d.IpAddress}"));

        using var etw = new WindowsEtwNetworkMonitor();
        var etwStarted = etw.TryStart();
        _out.WriteLine($"[ETW] IsAdmin={WindowsPrivilegeHelper.IsAdministrator()}, Started={etwStarted}, Status='{etw.StatusMessage}'");
        if (!WindowsPrivilegeHelper.IsAdministrator())
        {
            Assert.False(etwStarted);
            Assert.Contains("Administrator", etw.StatusMessage);
        }
    }

    [Fact]
    public void ControlledDetection_DetectsNewAndClosedLoopbackListener()
    {
        var collector = new WindowsConnectionCollector();
        var diff = new ConnectionDiffEngine();
        var myPid = Environment.ProcessId;

        // Baseline snapshot
        var snap0 = collector.Collect();
        diff.Update(snap0, DateTimeOffset.UtcNow);

        // Open controlled loopback-only listener (no external exposure)
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var snap1 = collector.Collect();
        var r1 = diff.Update(snap1, DateTimeOffset.UtcNow.AddSeconds(1));
        var found = r1.NewListeners.FirstOrDefault(c => c.LocalPort == port && c.ProcessId == myPid);
        Assert.NotNull(found);
        _out.WriteLine($"[Controlled Listener] Detected OPEN on 127.0.0.1:{port} PID={found!.ProcessId} Process='{found.ProcessName}'");

        // Close listener & verify closure + duration tracking
        listener.Stop();
        var snap2 = collector.Collect();
        var r2 = diff.Update(snap2, DateTimeOffset.UtcNow.AddSeconds(4));
        var closed = r2.ClosedConnections.FirstOrDefault(c => c.Entry.LocalPort == port && c.Entry.ProcessId == myPid);
        Assert.NotNull(closed.Entry);
        Assert.True(closed.Duration >= TimeSpan.FromSeconds(2));
        _out.WriteLine($"[Controlled Listener] Detected CLOSE on 127.0.0.1:{port}, Duration={closed.Duration.TotalSeconds:F1}s");
    }

    [Fact]
    public void SecurityDetection_DetectsProxyVpnAdapterAndConfigChanges()
    {
        var diff = new ConfigDiffEngine();

        diff.DiffProxyVpn(new ProxyVpnSnapshot { SystemProxyEnabled = false, VpnDetected = false });
        var proxyAlerts = diff.DiffProxyVpn(new ProxyVpnSnapshot { SystemProxyEnabled = true, SystemProxyServer = "127.0.0.1:8888", VpnDetected = true, ActiveVpnAdapters = new() { "WireGuard" } });
        Assert.Contains(proxyAlerts, a => a.Title.Contains("proxy", StringComparison.OrdinalIgnoreCase) && a.Severity == AlertSeverity.High);
        Assert.Contains(proxyAlerts, a => a.Title.Contains("VPN", StringComparison.OrdinalIgnoreCase));

        diff.DiffAdapters(new[] { new AdapterSnapshot { Id = "a1", Name = "Wi-Fi", IsUp = true, MacAddress = "AA-BB-CC-DD-EE-01", IPv4Addresses = new() { "192.168.1.10" } } });
        var downAlerts = diff.DiffAdapters(new[] { new AdapterSnapshot { Id = "a1", Name = "Wi-Fi", IsUp = false, MacAddress = "AA-BB-CC-DD-EE-01", IPv4Addresses = new() { "192.168.1.10" } } });
        Assert.Single(downAlerts);
        Assert.Contains("disconnected", downAlerts[0].Title, StringComparison.OrdinalIgnoreCase);

        diff.DiffPublicIps(new[] { new IpAddressInfo { Scope = "public", Family = "v4", Address = "203.0.113.10", SourceProvider = "test" } });
        var ipAlerts = diff.DiffPublicIps(new[] { new IpAddressInfo { Scope = "public", Family = "v4", Address = "198.51.100.20", SourceProvider = "test" } });
        Assert.Single(ipAlerts);
        Assert.Equal(AlertSeverity.Medium, ipAlerts[0].Severity);

        _out.WriteLine($"[ConfigDiff] Proxy={proxyAlerts.Count} alerts, Adapter={downAlerts.Count} alert, PublicIP={ipAlerts.Count} alert");
    }

    [Fact]
    public async Task SecurityHardening_BlocksSsrfAndAdapterInjectionAndPidReuse()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        var repo = new SqliteNetworkRepository(storage);
        await repo.InitializeAsync();

        // 1. SSRF rejection on custom reputation URLs
        var client = new ExternalIntelligenceClient(repo);
        var baseSettings = new ExternalProviderSettings
        {
            OutboundConsentGranted = true,
            ReputationProvider = ReputationProviderKind.Custom
        };
        foreach (var bad in new[]
        {
            "https://127.0.0.1/api?ip={ip}",
            "https://169.254.169.254/latest/meta-data/{ip}",
            "https://localhost/check/{ip}",
            "http://example.com/check/{ip}"
        })
        {
            var r = await client.LookupReputationAsync("8.8.8.8", baseSettings with { CustomReputationUrlTemplate = bad }, CancellationToken.None);
            Assert.NotNull(r);
            Assert.Equal("Custom URL Rejected", r!.Provider);
        }

        // 2. ResponseGuard blocks adapter injection & PID mismatch
        using var coord = new MonitoringCoordinator(
            new WindowsAdapterTrafficCollector(), new WindowsConnectionCollector(), new WindowsDnsCollector(),
            new WindowsProxyVpnCollector(), new WindowsFirewallCollector(), new WindowsLanDiscoveryCollector(),
            new WindowsEtwNetworkMonitor(), client, repo);
        await coord.InitializeAsync();
        var guard = new ResponseGuard(repo, coord);

        var inj = await guard.ExecuteAsync(SafeActionPolicy.BuildRequest(RepairActionKind.RenewDhcpLease, "Wi-Fi & whoami") with { IsUserConfirmed = true });
        Assert.False(inj.Success);
        Assert.Contains("allowlist", inj.Message, StringComparison.OrdinalIgnoreCase);

        var pidMismatch = await guard.ExecuteAsync(SafeActionPolicy.BuildRequest(RepairActionKind.TerminateProcess, $"{Environment.ProcessId}:definitely_not_this_app") with { IsUserConfirmed = true });
        Assert.False(pidMismatch.Success);
        Assert.Contains("Aborted for safety", pidMismatch.Message, StringComparison.OrdinalIgnoreCase);

        _out.WriteLine("[Hardening] SSRF blocked (4/4), adapter injection blocked, PID mismatch blocked.");
    }

    [Fact]
    public async Task SecurityHardening_RecoversFromCorruptedSqliteDatabase()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        Directory.CreateDirectory(storage.ActiveDataDirectory);
        await File.WriteAllTextAsync(storage.ActiveDatabasePath, "NOT A VALID SQLITE DATABASE!!!");

        var repo = new SqliteNetworkRepository(storage);
        await repo.InitializeAsync();

        Assert.True(repo.StorageInfo.UsedFallback);
        Assert.Contains("backed up", repo.StorageInfo.FallbackReason!, StringComparison.OrdinalIgnoreCase);
        Assert.True(Directory.GetFiles(storage.ActiveDataDirectory, "*.bak").Length == 1);
        _out.WriteLine($"[DB Recovery] {repo.StorageInfo.FallbackReason}");
    }

    [Fact]
    public async Task PerformanceAndLifecycle_CoordinatorAt1SecondInterval()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        var repo = new SqliteNetworkRepository(storage);
        var client = new ExternalIntelligenceClient(repo);
        using var etw = new WindowsEtwNetworkMonitor();
        using var coord = new MonitoringCoordinator(
            new WindowsAdapterTrafficCollector(), new WindowsConnectionCollector(), new WindowsDnsCollector(),
            new WindowsProxyVpnCollector(), new WindowsFirewallCollector(), new WindowsLanDiscoveryCollector(),
            etw, client, repo);

        await coord.InitializeAsync();

        var tickTimesMs = new List<double>();
        int tickCount = 0;
        var prevTs = DateTimeOffset.MinValue;
        coord.SnapshotUpdated += (snap, _, _) =>
        {
            if (prevTs != DateTimeOffset.MinValue)
                tickTimesMs.Add((snap.Timestamp - prevTs).TotalMilliseconds);
            prevTs = snap.Timestamp;
            Interlocked.Increment(ref tickCount);
        };

        var proc = Process.GetCurrentProcess();
        var cpuStart = proc.TotalProcessorTime;
        var wsStartMb = proc.WorkingSet64 / 1_048_576.0;
        var wall = Stopwatch.StartNew();

        await coord.StartAsync();
        Assert.Equal(MonitoringState.Running, coord.State);

        // Run live 1s monitoring for 12 seconds
        await Task.Delay(12_000);
        int ticksBeforePause = tickCount;
        Assert.True(ticksBeforePause >= 5, $"Expected >=5 ticks in 12s, got {ticksBeforePause}");

        // Verify Pause stops ticks
        coord.Pause();
        Assert.Equal(MonitoringState.Paused, coord.State);
        await Task.Delay(3_000);
        Assert.Equal(ticksBeforePause, tickCount);

        // Verify Resume restarts ticks
        coord.Resume();
        Assert.Equal(MonitoringState.Running, coord.State);
        await Task.Delay(4_000);
        Assert.True(tickCount > ticksBeforePause, "Expected ticks to resume after Resume()");

        await coord.StopAsync();
        Assert.Equal(MonitoringState.Stopped, coord.State);
        wall.Stop();

        proc.Refresh();
        var cpuDeltaMs = (proc.TotalProcessorTime - cpuStart).TotalMilliseconds;
        var cpuPercentAvg = cpuDeltaMs / wall.Elapsed.TotalMilliseconds * 100.0 / Environment.ProcessorCount;
        var wsEndMb = proc.WorkingSet64 / 1_048_576.0;
        var dbDir = Path.GetDirectoryName(storage.ActiveDatabasePath)!;
        var dbFiles = Directory.GetFiles(dbDir, "netshield.db*");
        var dbBytes = dbFiles.Sum(f => new FileInfo(f).Length);

        double avgTick = tickTimesMs.Count > 0 ? tickTimesMs.Average() : 0;
        double maxTick = tickTimesMs.Count > 0 ? tickTimesMs.Max() : 0;
        _out.WriteLine($"[Perf] Wall={wall.Elapsed.TotalSeconds:F1}s, Ticks={tickCount}, AvgIntervalMs={avgTick:F0}, MaxIntervalMs={maxTick:F0}");
        _out.WriteLine($"[Perf] CpuMs={cpuDeltaMs:F0}, AvgCpuPercent={cpuPercentAvg:F2}% (across {Environment.ProcessorCount} cores)");
        _out.WriteLine($"[Perf] WorkingSet Start={wsStartMb:F1} MB, End={wsEndMb:F1} MB, Delta={wsEndMb - wsStartMb:F1} MB");
        _out.WriteLine($"[Perf] TotalDbFootprint={dbBytes} bytes ({dbBytes / 1024.0:F1} KB across {dbFiles.Length} file(s)), LastError='{coord.LastError ?? "none"}'");
    }
}
