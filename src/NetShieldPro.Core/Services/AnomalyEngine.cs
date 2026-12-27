using System.Text.Json;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

/// <summary>
/// Evaluates observed network activity against a local rolling baseline.
/// Always distinguishes Confirmed Observation, Suspicious Indicator, and Unverified Possibility,
/// and never automatically declares unfamiliar connections malicious.
/// </summary>
public sealed class AnomalyEngine
{
    private readonly Dictionary<string, BaselineEntry> _baseline = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _lastAlertUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _dedupWindow = TimeSpan.FromMinutes(10);
    private double _emaDownBps;
    private double _emaUpBps;
    private int _samplesCollected;
    private DateTimeOffset? _startedAtUtc;
    private const int LearningSamplesRequired = 30;

    private static readonly HashSet<int> CommonSafeOutboundPorts = new()
    {
        53, 80, 123, 443, 465, 587, 853, 993, 995, 5222, 5223, 5228
    };

    private static readonly HashSet<int> CommonlyAbusedPorts = new()
    {
        4444, 5555, 6667, 6697, 1337, 31337, 9001, 9050, 9150, 12345, 54321
    };

    private static string BKey(string category, string key) => $"{category}::{key}";

    public void LoadBaseline(IEnumerable<BaselineEntry> entries)
    {
        _baseline.Clear();
        foreach (var e in entries)
        {
            _baseline[BKey(e.Category, e.Key)] = e;
            if (e.Category == "meta" && e.Key == "samples")
                _samplesCollected = e.HitCount;
            if (e.Category == "meta" && e.Key == "ema_down" && double.TryParse(e.MetadataJson, out var d))
                _emaDownBps = d;
            if (e.Category == "meta" && e.Key == "ema_up" && double.TryParse(e.MetadataJson, out var u))
                _emaUpBps = u;
        }
    }

    public void ResetBaseline()
    {
        _baseline.Clear();
        _lastAlertUtc.Clear();
        _emaDownBps = 0;
        _emaUpBps = 0;
        _samplesCollected = 0;
        _startedAtUtc = DateTimeOffset.UtcNow;
    }

    public bool IsInBaseline(string category, string key) =>
        _baseline.ContainsKey(BKey(category, key));

    public BaselineSummary GetSummary() => new()
    {
        IsLearning = _samplesCollected < LearningSamplesRequired,
        StartedAtUtc = _startedAtUtc,
        SamplesCollected = _samplesCollected,
        RequiredSamplesForReady = LearningSamplesRequired,
        KnownApplications = _baseline.Values.Count(v => v.Category == "app"),
        KnownListeningPorts = _baseline.Values.Count(v => v.Category == "listener"),
        KnownDnsConfigs = _baseline.Values.Count(v => v.Category == "dns"),
        KnownLanDevices = _baseline.Values.Count(v => v.Category == "lan_mac"),
        BaselineAvgDownloadBps = _emaDownBps,
        BaselineAvgUploadBps = _emaUpBps
    };

    public (List<SecurityAlert> Alerts, List<BaselineEntry> UpdatedBaseline) Evaluate(
        SystemMonitoringSnapshot snapshot,
        ConnectionDiffResult connDiff,
        AlertSensitivity sensitivity,
        bool isBaselineEngineEnabled)
    {
        var alerts = new List<SecurityAlert>();
        var touched = new List<BaselineEntry>();
        var now = snapshot.Timestamp;
        var thresholds = SensitivityConfig.For(sensitivity);

        _startedAtUtc ??= now;
        _samplesCollected++;
        bool isLearning = _samplesCollected <= LearningSamplesRequired;

        // Update exponential moving averages for traffic baseline
        const double alpha = 0.08;
        _emaDownBps = _samplesCollected == 1 ? snapshot.TotalDownloadBps : (alpha * snapshot.TotalDownloadBps + (1 - alpha) * _emaDownBps);
        _emaUpBps = _samplesCollected == 1 ? snapshot.TotalUploadBps : (alpha * snapshot.TotalUploadBps + (1 - alpha) * _emaUpBps);

        if (_samplesCollected % 5 == 0)
        {
            touched.Add(RecordBaseline("meta", "samples", "{}", now, _samplesCollected));
            touched.Add(RecordBaseline("meta", "ema_down", _emaDownBps.ToString("F2"), now, 1));
            touched.Add(RecordBaseline("meta", "ema_up", _emaUpBps.ToString("F2"), now, 1));
        }

        // Seed baseline entries silently during learning (and update hit counts afterwards)
        foreach (var app in snapshot.Applications)
        {
            if (isLearning || _baseline.ContainsKey(BKey("app", app.ProcessName)))
            {
                var entry = RecordBaseline("app", app.ProcessName,
                    JsonSerializer.Serialize(new { app.ExecutablePath, app.SignatureStatus }), now);
                if (entry.HitCount == 1 || entry.HitCount % 20 == 0) touched.Add(entry);
            }
        }

        foreach (var listener in snapshot.Connections.Where(c => c.Direction == ConnectionDirection.Listening))
        {
            var lKey = $"{listener.Protocol}:{listener.LocalPort}:{listener.ProcessName}";
            if (isLearning || _baseline.ContainsKey(BKey("listener", lKey)))
            {
                var entry = RecordBaseline("listener", lKey,
                    JsonSerializer.Serialize(new { listener.LocalAddress, listener.IsListeningOnAllInterfaces }), now);
                if (entry.HitCount == 1 || entry.HitCount % 20 == 0) touched.Add(entry);
            }
        }

        foreach (var (adapter, servers) in snapshot.DnsConfig.AdapterDnsServers)
        {
            var dnsKey = $"{adapter}={string.Join(",", servers.OrderBy(s => s))}";
            if (!_baseline.ContainsKey(BKey("dns", dnsKey)))
            {
                touched.Add(RecordBaseline("dns", dnsKey, "{}", now));
            }
        }

        if (!isBaselineEngineEnabled || isLearning)
            return (alerts, touched);

        // 1. New listening ports
        foreach (var nl in connDiff.NewListeners)
        {
            var lKey = $"{nl.Protocol}:{nl.LocalPort}:{nl.ProcessName}";
            if (_baseline.ContainsKey(BKey("listener", lKey))) continue;
            if (!nl.IsListeningOnAllInterfaces && !thresholds.AlertOnNewListenerLocalOnly) continue;

            var severity = nl.IsListeningOnAllInterfaces
                ? (nl.SignatureStatus == "Unsigned" ? AlertSeverity.High : AlertSeverity.Medium)
                : AlertSeverity.Informational;

            TryAddAlert(alerts, new SecurityAlert
            {
                Severity = severity,
                Module = "Listening Ports",
                EpistemicTag = nl.IsListeningOnAllInterfaces
                    ? EpistemicTag.SuspiciousIndicator
                    : EpistemicTag.ConfirmedObservation,
                Title = nl.IsListeningOnAllInterfaces
                    ? $"New public-facing listener on {nl.Protocol} port {nl.LocalPort} ({nl.ProcessName})"
                    : $"New local listener on {nl.Protocol} port {nl.LocalPort} ({nl.ProcessName})",
                Reason = $"Process '{nl.ProcessName}' (PID {nl.ProcessId}, Signature: {nl.SignatureStatus}) began listening on {nl.LocalAddress}:{nl.LocalPort}, which was not in your baseline.",
                EvidenceJson = JsonSerializer.Serialize(new { nl.Protocol, nl.LocalAddress, nl.LocalPort, nl.ProcessName, nl.ProcessId, nl.ExecutablePath, nl.SignatureStatus }),
                InvestigationSteps = "1. Inspect the executable path and digital signature in the Process Inspector.\n2. Confirm whether you recently started a dev server, game, remote tool, or media app.\n3. Check Windows Firewall inbound rules for this application.",
                RecommendedAction = "If unexpected, block inbound access for this app in Windows Defender Firewall or inspect the process before taking action.",
                DeduplicationKey = $"new_listener:{lKey}",
                RelatedProcessId = nl.ProcessId,
                RelatedProcessName = nl.ProcessName,
                RelatedPort = nl.LocalPort
            }, now);
        }

        // 2. Unusual outbound connections (never auto-declared malicious!)
        foreach (var nc in connDiff.NewConnections.Where(c => c.IsExternal && c.Direction == ConnectionDirection.Outbound))
        {
            bool appKnown = _baseline.ContainsKey(BKey("app", nc.ProcessName));
            bool riskyPort = CommonlyAbusedPorts.Contains(nc.RemotePort);
            bool tempLocation = !string.IsNullOrEmpty(nc.ExecutablePath) &&
                                (nc.ExecutablePath.Contains("\\Temp\\", StringComparison.OrdinalIgnoreCase) ||
                                 nc.ExecutablePath.Contains("\\AppData\\Local\\Temp\\", StringComparison.OrdinalIgnoreCase));
            bool unsignedApp = nc.SignatureStatus.Equals("Unsigned", StringComparison.OrdinalIgnoreCase);

            if (tempLocation || (riskyPort && unsignedApp))
            {
                TryAddAlert(alerts, new SecurityAlert
                {
                    Severity = AlertSeverity.High,
                    Module = "Threat Engine",
                    EpistemicTag = EpistemicTag.SuspiciousIndicator,
                    Title = $"Unusual external connection from {nc.ProcessName} → {nc.RemoteAddress}:{nc.RemotePort}",
                    Reason = BuildUnusualReason(nc, appKnown, riskyPort, tempLocation, unsignedApp),
                    EvidenceJson = JsonSerializer.Serialize(new { nc.ProcessName, nc.ProcessId, nc.ExecutablePath, nc.SignatureStatus, nc.RemoteAddress, nc.RemotePort, nc.Protocol }),
                    InvestigationSteps = "1. Open the Process Inspector to review executable location, SHA-256 hash, and publisher.\n2. Check whether this belongs to an installer, updater, or portable tool you intentionally launched.\n3. Optionally run a user-consented IP reputation check.",
                    RecommendedAction = "Do not panic — verify legitimacy first. Many legitimate installers run from Temp folders. Terminate only if you confirm it is unwanted.",
                    DeduplicationKey = $"unusual_conn:{nc.ProcessName}:{nc.RemotePort}:{tempLocation}",
                    RelatedProcessId = nc.ProcessId,
                    RelatedProcessName = nc.ProcessName,
                    RelatedRemoteIp = nc.RemoteAddress,
                    RelatedPort = nc.RemotePort
                }, now);
            }
            else if (!appKnown && thresholds.AlertOnUnknownAppExternal && !CommonSafeOutboundPorts.Contains(nc.RemotePort))
            {
                TryAddAlert(alerts, new SecurityAlert
                {
                    Severity = AlertSeverity.Informational,
                    Module = "Threat Engine",
                    EpistemicTag = EpistemicTag.UnverifiedPossibility,
                    Title = $"New application connecting externally on non-standard port: {nc.ProcessName} ({nc.RemotePort})",
                    Reason = $"'{nc.ProcessName}' (PID {nc.ProcessId}, Signature: {nc.SignatureStatus}) is not yet in your baseline and connected to {nc.RemoteAddress}:{nc.RemotePort}. Unfamiliar traffic is not automatically malicious.",
                    EvidenceJson = JsonSerializer.Serialize(new { nc.ProcessName, nc.ProcessId, nc.RemoteAddress, nc.RemotePort, nc.SignatureStatus }),
                    InvestigationSteps = "1. Confirm whether this is a newly opened app, game, peer-to-peer tool, or cloud sync client.\n2. Acknowledge or add to baseline once verified.",
                    RecommendedAction = "Review only if you do not recognize the application name.",
                    DeduplicationKey = $"new_ext_app:{nc.ProcessName}:{nc.RemotePort}",
                    RelatedProcessId = nc.ProcessId,
                    RelatedProcessName = nc.ProcessName,
                    RelatedRemoteIp = nc.RemoteAddress,
                    RelatedPort = nc.RemotePort
                }, now);
            }
        }

        // 3. Connection burst / repeated failure churn (SynSent)
        if (connDiff.NewConnections.Count >= thresholds.ConnectionBurstThreshold)
        {
            TryAddAlert(alerts, new SecurityAlert
            {
                Severity = AlertSeverity.Medium,
                Module = "Threat Engine",
                EpistemicTag = EpistemicTag.SuspiciousIndicator,
                Title = $"High new-connection burst ({connDiff.NewConnections.Count} connections in 1 tick)",
                Reason = $"Observed {connDiff.NewConnections.Count} new socket entries in a single polling interval (threshold: {thresholds.ConnectionBurstThreshold}). Could be a browser loading heavy pages, P2P, or automated scanning.",
                EvidenceJson = JsonSerializer.Serialize(new { count = connDiff.NewConnections.Count, threshold = thresholds.ConnectionBurstThreshold }),
                InvestigationSteps = "Sort the Active Connections view by 'New' or Applications view by connection count to identify which process initiated the burst.",
                RecommendedAction = "Verify the top initiating application matches your current activity.",
                DeduplicationKey = "conn_burst"
            }, now);
        }

        if (connDiff.SynSentBurstCount >= thresholds.FailureChurnThreshold)
        {
            TryAddAlert(alerts, new SecurityAlert
            {
                Severity = AlertSeverity.Medium,
                Module = "Connection Health",
                EpistemicTag = EpistemicTag.SuspiciousIndicator,
                Title = $"Repeated outbound connection attempts pending/failing ({connDiff.SynSentBurstCount} SYN_SENT)",
                Reason = $"{connDiff.SynSentBurstCount} sockets are simultaneously stuck in SYN_SENT state (threshold: {thresholds.FailureChurnThreshold}). This can indicate network dropouts, blocked endpoints, or connection retries.",
                EvidenceJson = JsonSerializer.Serialize(new { synSentCount = connDiff.SynSentBurstCount }),
                InvestigationSteps = "1. Check internet connectivity and DNS resolution.\n2. Filter Active Connections by state 'SynSent' to see which app and remote IPs are failing.",
                RecommendedAction = "If widespread, check your router/VPN or use Network Repair → Flush DNS / Renew DHCP.",
                DeduplicationKey = "syn_sent_burst"
            }, now);
        }

        // 4. Bandwidth spike vs rolling baseline
        if (_emaUpBps > 50_000 &&
            snapshot.TotalUploadBps >= thresholds.MinBandwidthSpikeBytesPerSec &&
            snapshot.TotalUploadBps >= _emaUpBps * thresholds.BandwidthSpikeMultiplier)
        {
            TryAddAlert(alerts, new SecurityAlert
            {
                Severity = AlertSeverity.Medium,
                Module = "Traffic Anomaly",
                EpistemicTag = EpistemicTag.SuspiciousIndicator,
                Title = $"Unusual upload spike ({FormatHelpers.FormatSpeed(snapshot.TotalUploadBps)})",
                Reason = $"Upload speed ({FormatHelpers.FormatSpeed(snapshot.TotalUploadBps)}) is {snapshot.TotalUploadBps / Math.Max(1, _emaUpBps):F1}× higher than your baseline average ({FormatHelpers.FormatSpeed(_emaUpBps)}).",
                EvidenceJson = JsonSerializer.Serialize(new { currentUpBps = snapshot.TotalUploadBps, baselineAvgUpBps = _emaUpBps }),
                InvestigationSteps = "Check Applications view (enable Administrator ETW mode for exact per-app upload bytes) to see if cloud backup, video call, or uploads are running.",
                RecommendedAction = "Confirm an expected upload or backup is active.",
                DeduplicationKey = "upload_spike"
            }, now);
        }

        return (alerts, touched);
    }

    private static string BuildUnusualReason(ConnectionEntry nc, bool appKnown, bool riskyPort, bool tempLoc, bool unsignedApp)
    {
        var reasons = new List<string>();
        if (tempLoc) reasons.Add("executable is running from a temporary folder");
        if (riskyPort) reasons.Add($"remote port {nc.RemotePort} is frequently associated with remote shells, relays, or non-standard services");
        if (unsignedApp) reasons.Add("executable lacks a verified digital signature");
        if (!appKnown) reasons.Add("application has not yet been seen in your baseline");
        return $"'{nc.ProcessName}' (PID {nc.ProcessId}) connected to external IP {nc.RemoteAddress}:{nc.RemotePort}. Flagged because: {string.Join("; ", reasons)}. This is an indicator for review, not proof of malware.";
    }

    private BaselineEntry RecordBaseline(string category, string key, string metaJson, DateTimeOffset now, int? forceHitCount = null)
    {
        var bk = BKey(category, key);
        if (_baseline.TryGetValue(bk, out var existing))
        {
            var updated = existing with
            {
                MetadataJson = metaJson,
                HitCount = forceHitCount ?? existing.HitCount + 1,
                LastSeenUtc = now
            };
            _baseline[bk] = updated;
            return updated;
        }

        var created = new BaselineEntry
        {
            Category = category,
            Key = key,
            MetadataJson = metaJson,
            HitCount = forceHitCount ?? 1,
            FirstSeenUtc = now,
            LastSeenUtc = now
        };
        _baseline[bk] = created;
        return created;
    }

    private void TryAddAlert(List<SecurityAlert> alerts, SecurityAlert alert, DateTimeOffset now)
    {
        var key = alert.DeduplicationKey ?? alert.Title;
        if (_lastAlertUtc.TryGetValue(key, out var last) && (now - last) < _dedupWindow)
            return;
        _lastAlertUtc[key] = now;
        alerts.Add(alert);
    }
}
