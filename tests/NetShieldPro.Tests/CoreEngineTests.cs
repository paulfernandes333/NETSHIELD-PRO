using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;
using Xunit;

namespace NetShieldPro.Tests;

public class CoreEngineTests
{
    [Theory]
    [InlineData("127.0.0.1", IpScope.Loopback)]
    [InlineData("::1", IpScope.Loopback)]
    [InlineData("192.168.1.42", IpScope.Private)]
    [InlineData("10.0.0.5", IpScope.Private)]
    [InlineData("172.16.4.9", IpScope.Private)]
    [InlineData("169.254.12.3", IpScope.LinkLocal)]
    [InlineData("100.64.0.1", IpScope.CarrierGradeNat)]
    [InlineData("8.8.8.8", IpScope.Public)]
    [InlineData("2001:4860:4860::8888", IpScope.Public)]
    [InlineData("fe80::1", IpScope.LinkLocal)]
    [InlineData("2001:0000:4136:e378::1", IpScope.TunnelingV6)]
    [InlineData("0.0.0.0", IpScope.Unspecified)]
    public void IpClassifier_ClassifiesAddressesCorrectly(string ip, IpScope expected)
    {
        Assert.Equal(expected, IpClassifier.Classify(ip));
    }

    [Fact]
    public void IpClassifier_NeverEnumeratesPublicSubnets()
    {
        Assert.Empty(IpClassifier.EnumerateBoundedSlash24Hosts("8.8.8.8"));
        var hosts = IpClassifier.EnumerateBoundedSlash24Hosts("192.168.1.10");
        Assert.Equal(253, hosts.Count);
        Assert.DoesNotContain("192.168.1.10", hosts);
    }

    [Fact]
    public void ConnectionDiffEngine_TracksNewClosedAndListeners()
    {
        var diff = new ConnectionDiffEngine();
        var t0 = DateTimeOffset.UtcNow;

        var c1 = new ConnectionEntry
        {
            Protocol = "TCP", LocalAddress = "192.168.1.5", LocalPort = 54000,
            RemoteAddress = "1.1.1.1", RemotePort = 443, State = "Established",
            ProcessId = 1234, ProcessName = "chrome"
        };
        var r0 = diff.Update(new[] { c1 }, t0);
        Assert.True(r0.IsFirstSnapshot);
        Assert.Empty(r0.NewConnections);

        var listener = new ConnectionEntry
        {
            Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 8080,
            RemoteAddress = "0.0.0.0", RemotePort = 0, State = "Listen",
            ProcessId = 5678, ProcessName = "python"
        };
        var r1 = diff.Update(new[] { c1, listener }, t0.AddSeconds(2));
        Assert.Single(r1.NewConnections);
        Assert.Single(r1.NewListeners);
        Assert.True(r1.NewListeners[0].IsListeningOnAllInterfaces);

        var r2 = diff.Update(new[] { listener }, t0.AddSeconds(5));
        Assert.Single(r2.ClosedConnections);
        Assert.Equal(TimeSpan.FromSeconds(5), r2.ClosedConnections[0].Duration);
    }

    [Fact]
    public void ConfigDiffEngine_FlagsDnsProxyAndFirewallDisabled()
    {
        var diff = new ConfigDiffEngine();

        diff.DiffDns(new DnsConfigSnapshot
        {
            AdapterDnsServers = new() { ["Wi-Fi"] = new() { "192.168.1.1" } }
        });
        var dnsAlerts = diff.DiffDns(new DnsConfigSnapshot
        {
            AdapterDnsServers = new() { ["Wi-Fi"] = new() { "45.90.28.1" } }
        });
        Assert.Single(dnsAlerts);
        Assert.Equal(AlertSeverity.High, dnsAlerts[0].Severity);
        Assert.Equal(EpistemicTag.ConfirmedObservation, dnsAlerts[0].EpistemicTag);

        var fwAlerts = diff.DiffFirewall(new FirewallSnapshot
        {
            IsAvailable = true,
            Profiles = new() { new FirewallProfileState { Name = "Public", Enabled = false } }
        });
        Assert.Single(fwAlerts);
        Assert.Equal(AlertSeverity.Critical, fwAlerts[0].Severity);
    }

    [Fact]
    public void AnomalyEngine_RespectsLearningPhaseAndEpistemicHonesty()
    {
        var engine = new AnomalyEngine();
        var connDiff = new ConnectionDiffResult
        {
            NewConnections = new()
            {
                new ConnectionEntry
                {
                    Protocol = "TCP", LocalAddress = "192.168.1.5", LocalPort = 51000,
                    RemoteAddress = "198.51.100.12", RemotePort = 4444, State = "Established",
                    ProcessId = 4321, ProcessName = "dropper",
                    ExecutablePath = @"C:\Users\Test\AppData\Local\Temp\dropper.exe",
                    SignatureStatus = "Unsigned", IsExternal = true,
                    Direction = ConnectionDirection.Outbound
                }
            }
        };

        var snap = new SystemMonitoringSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            TotalDownloadBps = 1000,
            TotalUploadBps = 500
        };

        // First 30 samples are learning mode -> no alerts
        for (int i = 0; i < 30; i++)
        {
            var (learnAlerts, _) = engine.Evaluate(snap, new ConnectionDiffResult(), AlertSensitivity.Balanced, true);
            Assert.Empty(learnAlerts);
        }

        // Sample 31 should flag suspicious indicator without claiming confirmed malware
        var (alerts, _) = engine.Evaluate(snap, connDiff, AlertSensitivity.Balanced, true);
        Assert.Single(alerts);
        Assert.Equal(EpistemicTag.SuspiciousIndicator, alerts[0].EpistemicTag);
        Assert.Contains("not proof of malware", alerts[0].Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SecurityScoreEngine_DeducesTransparentlyAndTracksConfidence()
    {
        var snap = new SystemMonitoringSnapshot
        {
            Firewall = new FirewallSnapshot
            {
                IsAvailable = true,
                Profiles = new()
                {
                    new FirewallProfileState { Name = "Domain", Enabled = true },
                    new FirewallProfileState { Name = "Private", Enabled = true },
                    new FirewallProfileState { Name = "Public", Enabled = false }
                }
            },
            IsEtwActive = false,
            Privileges = new PrivilegeStatus
            {
                TrafficMetrics = CheckAvailability.Observable,
                ConnectionTable = CheckAvailability.Observable,
                DnsCache = CheckAvailability.Observable,
                LanArpDiscovery = CheckAvailability.Observable,
                WindowsSecurityEventLog = CheckAvailability.RequiresAdministrator
            }
        };

        var report = SecurityScoreEngine.Evaluate(snap, Array.Empty<SecurityAlert>(), Array.Empty<LanDevice>());
        Assert.Equal(90, report.Score);
        Assert.Single(report.Deductions);
        Assert.Equal(7, report.ObservableChecks);
        Assert.Equal(10, report.TotalChecks);
        Assert.NotEmpty(report.UnavailableChecks);
    }

    [Fact]
    public void SafeActionPolicy_EnforcesHardGuardrails()
    {
        var unconfirmed = SafeActionPolicy.BuildRequest(RepairActionKind.FlushDnsCache);
        Assert.False(SafeActionPolicy.ValidateAction(unconfirmed, isAdministrator: true).Allowed);

        var winsockNonAdmin = SafeActionPolicy.BuildRequest(RepairActionKind.ResetWinsock) with { IsUserConfirmed = true };
        Assert.False(SafeActionPolicy.ValidateAction(winsockNonAdmin, isAdministrator: false).Allowed);

        var killLsass = SafeActionPolicy.BuildRequest(RepairActionKind.TerminateProcess, "600:lsass") with { IsUserConfirmed = true };
        Assert.False(SafeActionPolicy.ValidateAction(killLsass, isAdministrator: true).Allowed);

        var killDefender = SafeActionPolicy.BuildRequest(RepairActionKind.TerminateProcess, "2200:MsMpEng") with { IsUserConfirmed = true };
        Assert.False(SafeActionPolicy.ValidateAction(killDefender, isAdministrator: true).Allowed);

        var flushOk = SafeActionPolicy.BuildRequest(RepairActionKind.FlushDnsCache) with { IsUserConfirmed = true };
        Assert.True(SafeActionPolicy.ValidateAction(flushOk, isAdministrator: false).Allowed);
    }

    [Fact]
    public void OuiVendorLookup_DetectsKnownAndRandomizedMacs()
    {
        Assert.Equal("Raspberry Pi", OuiVendorLookup.Lookup("DC-A6-32-11-22-33"));
        Assert.Equal("TP-Link", OuiVendorLookup.Lookup("50:C7:BF:AA:BB:CC"));
        Assert.Equal("Randomized / Local MAC", OuiVendorLookup.Lookup("DA-11-22-33-44-55"));
    }
}
