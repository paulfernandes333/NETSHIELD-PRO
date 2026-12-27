using System.Diagnostics;
using System.Net;
using Microsoft.Data.Sqlite;
using NetShieldPro.Core.Models;
using NetShieldPro.Infrastructure.Collectors;
using NetShieldPro.Infrastructure.Storage;
using Xunit;
using Xunit.Abstractions;

namespace NetShieldPro.Tests;

public class StorageAndPrivacyTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ITestOutputHelper _out;

    public StorageAndPrivacyTests(ITestOutputHelper output)
    {
        _out = output;
        _tempDir = Path.Combine(Path.GetTempPath(), $"netshield_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task SqliteRuntime_UsesPatchedVersionWithWalAndIndexes()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        var repo = new SqliteNetworkRepository(storage);
        await repo.InitializeAsync();

        await using var conn = new SqliteConnection($"Data Source={storage.ActiveDatabasePath};Mode=ReadWrite");
        await conn.OpenAsync();

        await using var verCmd = conn.CreateCommand();
        verCmd.CommandText = "SELECT sqlite_version();";
        var versionStr = (await verCmd.ExecuteScalarAsync())?.ToString() ?? "0.0.0";
        var parsedVersion = Version.Parse(versionStr);
        _out.WriteLine($"[SQLite Runtime] sqlite_version() = {versionStr}");
        Assert.True(parsedVersion >= new Version(3, 50, 2),
            $"Expected SQLite >= 3.50.2 (CVE-2025-6965 patched), got {versionStr}");

        await using var walCmd = conn.CreateCommand();
        walCmd.CommandText = "PRAGMA journal_mode;";
        var journalMode = (await walCmd.ExecuteScalarAsync())?.ToString();
        _out.WriteLine($"[SQLite Runtime] journal_mode = {journalMode}");
        Assert.Equal("wal", journalMode, ignoreCase: true);

        await using var qcCmd = conn.CreateCommand();
        qcCmd.CommandText = "PRAGMA quick_check;";
        var quickCheck = (await qcCmd.ExecuteScalarAsync())?.ToString();
        _out.WriteLine($"[SQLite Runtime] quick_check = {quickCheck}");
        Assert.Equal("ok", quickCheck, ignoreCase: true);

        // Verify expected indexes exist
        async Task<List<string>> GetIndexes(string table)
        {
            var list = new List<string>();
            await using var c = conn.CreateCommand();
            c.CommandText = $"PRAGMA index_list('{table}');";
            await using var r = await c.ExecuteReaderAsync();
            while (await r.ReadAsync()) list.Add(r.GetString(1));
            return list;
        }
        var trafficIdx = await GetIndexes("traffic_samples");
        var eventIdx = await GetIndexes("security_events");
        Assert.Contains("idx_traffic_ts_adapter", trafficIdx);
        Assert.Contains("idx_secevt_ts", eventIdx);
        Assert.Contains("idx_secevt_sev", eventIdx);
        _out.WriteLine($"[SQLite Indexes] traffic_samples=[{string.Join(", ", trafficIdx)}], security_events=[{string.Join(", ", eventIdx)}]");

        // Verify loaded native module path
        var loaded = Process.GetCurrentProcess().Modules
            .Cast<ProcessModule>()
            .Where(m => m.ModuleName.Contains("sqlite", StringComparison.OrdinalIgnoreCase))
            .Select(m => $"{m.ModuleName} ({m.FileName})")
            .ToList();
        _out.WriteLine($"[SQLite Native Modules] {string.Join(" | ", loaded)}");
        Assert.NotEmpty(loaded);
    }

    [Fact]
    public void StoragePathResolver_UsesPrimaryFolderWhenWritable()
    {
        var info = StoragePathResolver.Resolve(_tempDir, Path.Combine(_tempDir, "fallback"));
        Assert.False(info.UsedFallback);
        Assert.StartsWith(Path.Combine(_tempDir, "data"), info.ActiveDataDirectory);
    }

    [Fact]
    public async Task SqliteRepository_PersistsAndPrunesWith90DayRetention()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        var repo = new SqliteNetworkRepository(storage);
        await repo.InitializeAsync();

        var now = DateTimeOffset.UtcNow;
        await repo.SaveTrafficSamplesAsync(new[]
        {
            new TrafficSample { Timestamp = now.AddDays(-120), AdapterId = "__TOTAL__", DownloadBps = 100, UploadBps = 50, TotalBytesReceived = 100, TotalBytesSent = 50, IsHourlyRollup = true },
            new TrafficSample { Timestamp = now.AddMinutes(-5), AdapterId = "__TOTAL__", DownloadBps = 5000, UploadBps = 1200, TotalBytesReceived = 50000, TotalBytesSent = 12000 }
        });

        await repo.SaveAlertsAsync(new[]
        {
            new SecurityAlert { Title = "Old alert", Timestamp = now.AddDays(-100), Severity = AlertSeverity.Medium },
            new SecurityAlert { Title = "Recent DNS alert", Timestamp = now, Severity = AlertSeverity.High, Module = "DNS Monitor" }
        });

        await repo.AddAuditLogAsync(new AuditLogEntry
        {
            ActionType = "FlushDnsCache", Target = "Windows DNS Cache",
            UserConfirmed = true, Outcome = "Success", Details = "ok"
        });

        await repo.ApplyRetentionPolicyAsync(retentionDays: 90, maxSizeMb: 512);

        var history = await repo.GetTrafficHistoryAsync("__TOTAL__", now.AddDays(-200), now.AddMinutes(1));
        Assert.Single(history);

        var alerts = await repo.GetAlertsAsync();
        Assert.Single(alerts);
        Assert.Equal("Recent DNS alert", alerts[0].Title);

        var summary = await repo.BuildSummaryAsync(now.AddDays(-1), now.AddMinutes(1), "Last 24h");
        Assert.Equal(1, summary.TotalAlerts);
        Assert.Equal(1, summary.HighAlerts);
        Assert.Equal(1, summary.UserApprovedActions);
    }

    [Fact]
    public void SecretProtector_RoundTripsDpapiAndPlain()
    {
        var dpapi = SecretProtector.Protect("my-secret-api-key", useDpapi: true);
        Assert.StartsWith("dpapi:", dpapi);
        Assert.Equal("my-secret-api-key", SecretProtector.Unprotect(dpapi));

        var plain = SecretProtector.Protect("portable-key", useDpapi: false);
        Assert.StartsWith("plain:", plain);
        Assert.Equal("portable-key", SecretProtector.Unprotect(plain));
    }

    [Fact]
    public async Task ExternalIntelligenceClient_MakesZeroRequestsWithoutConsent()
    {
        var storage = StoragePathResolver.Resolve(_tempDir);
        var repo = new SqliteNetworkRepository(storage);
        await repo.InitializeAsync();

        var handler = new CountingHandler();
        using var http = new HttpClient(handler);
        var client = new ExternalIntelligenceClient(repo, http);

        var settings = new ExternalProviderSettings
        {
            OutboundConsentGranted = false,
            PublicIpProvider = PublicIpProviderKind.IpInfo,
            ReputationProvider = ReputationProviderKind.AbuseIpDb
        };

        var ips = await client.LookupPublicIpAsync(settings, CancellationToken.None);
        var rep = await client.LookupReputationAsync("8.8.8.8", settings, CancellationToken.None);

        Assert.Empty(ips);
        Assert.Null(rep);
        Assert.Equal(0, handler.CallCount);
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
