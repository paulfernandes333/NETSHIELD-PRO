using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Storage;

public sealed class SqliteNetworkRepository : INetworkRepository
{
    private readonly string _connectionString;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private StorageLocationInfo _storageInfo;

    public StorageLocationInfo StorageInfo => RefreshSize();

    static SqliteNetworkRepository()
    {
        // Explicitly wire patched native SQLite binary (SourceGear.sqlite3 >= 3.50.2, remediates CVE-2025-6965)
        SQLitePCL.raw.SetProvider(new SQLitePCL.SQLite3Provider_e_sqlite3());
    }

    public SqliteNetworkRepository(StorageLocationInfo storageInfo)
    {
        _storageInfo = storageInfo;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = storageInfo.ActiveDatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = true
        }.ToString();
    }

    private StorageLocationInfo RefreshSize()
    {
        try
        {
            if (File.Exists(_storageInfo.ActiveDatabasePath))
                _storageInfo = _storageInfo with { DatabaseSizeBytes = new FileInfo(_storageInfo.ActiveDatabasePath).Length };
        }
        catch { /* ignore stat errors */ }
        return _storageInfo;
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        return conn;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            // Detect corruption (e.g., USB unplugged mid-write) and preserve backup instead of silently wiping
            if (File.Exists(_storageInfo.ActiveDatabasePath))
            {
                bool corrupt = false;
                try
                {
                    await using var checkConn = await OpenAsync(ct);
                    await using var checkCmd = checkConn.CreateCommand();
                    checkCmd.CommandText = "PRAGMA quick_check;";
                    var res = (await checkCmd.ExecuteScalarAsync(ct))?.ToString();
                    corrupt = !string.Equals(res, "ok", StringComparison.OrdinalIgnoreCase);
                }
                catch
                {
                    corrupt = true;
                }

                if (corrupt)
                {
                    SqliteConnection.ClearAllPools();
                    var backupPath = _storageInfo.ActiveDatabasePath + $".corrupt_{DateTime.UtcNow:yyyyMMdd_HHmmss}.bak";
                    File.Move(_storageInfo.ActiveDatabasePath, backupPath, overwrite: true);
                    _storageInfo = _storageInfo with
                    {
                        UsedFallback = true,
                        FallbackReason = $"Previous database failed integrity check and was backed up to '{Path.GetFileName(backupPath)}'. Started clean database."
                    };
                }
            }

            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA busy_timeout = 5000;
                PRAGMA auto_vacuum = INCREMENTAL;

                CREATE TABLE IF NOT EXISTS traffic_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    adapter_id TEXT NOT NULL,
                    rx_bps REAL NOT NULL,
                    tx_bps REAL NOT NULL,
                    rx_total INTEGER NOT NULL,
                    tx_total INTEGER NOT NULL,
                    is_hourly INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_ts_adapter ON traffic_samples(adapter_id, ts);

                CREATE TABLE IF NOT EXISTS connection_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    proto TEXT NOT NULL,
                    local_ip TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    remote_ip TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    is_external INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_conn_ts ON connection_events(ts);

                CREATE TABLE IF NOT EXISTS dns_config_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    config_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dnscfg_ts ON dns_config_history(ts);

                CREATE TABLE IF NOT EXISTS dns_queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    domain TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    resolved_data TEXT,
                    source TEXT NOT NULL,
                    pid INTEGER,
                    process_name TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_dnsq_ts ON dns_queries(ts);

                CREATE TABLE IF NOT EXISTS ip_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    scope TEXT NOT NULL,
                    family TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    adapter_name TEXT,
                    asn TEXT,
                    isp TEXT,
                    country TEXT,
                    source_provider TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_iph_ts ON ip_history(ts);

                CREATE TABLE IF NOT EXISTS lan_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    hostname TEXT,
                    adapter_name TEXT NOT NULL,
                    state TEXT NOT NULL,
                    is_gateway INTEGER NOT NULL DEFAULT 0,
                    is_local INTEGER NOT NULL DEFAULT 0,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    custom_label TEXT
                );

                CREATE TABLE IF NOT EXISTS baseline_entries (
                    category TEXT NOT NULL,
                    entry_key TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    hit_count INTEGER NOT NULL,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    PRIMARY KEY (category, entry_key)
                );

                CREATE TABLE IF NOT EXISTS security_events (
                    id TEXT PRIMARY KEY,
                    ts INTEGER NOT NULL,
                    severity INTEGER NOT NULL,
                    module TEXT NOT NULL,
                    epistemic_tag TEXT NOT NULL,
                    title TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    investigation_steps TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    user_note TEXT,
                    dedup_key TEXT,
                    related_pid INTEGER,
                    related_proc TEXT,
                    related_ip TEXT,
                    related_port INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_secevt_ts ON security_events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_secevt_sev ON security_events(severity, status);

                CREATE TABLE IF NOT EXISTS reputation_cache (
                    ip TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    fetched_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    before_state TEXT NOT NULL,
                    after_state TEXT NOT NULL,
                    user_confirmed INTEGER NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );
                """;
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveTrafficSamplesAsync(IReadOnlyList<TrafficSample> samples, CancellationToken ct = default)
    {
        if (samples.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO traffic_samples (ts, adapter_id, rx_bps, tx_bps, rx_total, tx_total, is_hourly)
                VALUES ($ts, $adapter, $rx, $tx, $rxt, $txt, $h)
                """;
            var pTs = cmd.Parameters.Add("$ts", SqliteType.Integer);
            var pAd = cmd.Parameters.Add("$adapter", SqliteType.Text);
            var pRx = cmd.Parameters.Add("$rx", SqliteType.Real);
            var pTx = cmd.Parameters.Add("$tx", SqliteType.Real);
            var pRxt = cmd.Parameters.Add("$rxt", SqliteType.Integer);
            var pTxt = cmd.Parameters.Add("$txt", SqliteType.Integer);
            var pH = cmd.Parameters.Add("$h", SqliteType.Integer);

            foreach (var s in samples)
            {
                pTs.Value = s.Timestamp.ToUnixTimeSeconds();
                pAd.Value = s.AdapterId;
                pRx.Value = s.DownloadBps;
                pTx.Value = s.UploadBps;
                pRxt.Value = unchecked((long)s.TotalBytesReceived);
                pTxt.Value = unchecked((long)s.TotalBytesSent);
                pH.Value = s.IsHourlyRollup ? 1 : 0;
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveConnectionEventsAsync(
        IReadOnlyList<ConnectionEntry> newConns,
        IReadOnlyList<(ConnectionEntry Entry, TimeSpan Duration)> closedConns,
        CancellationToken ct = default)
    {
        if (newConns.Count == 0 && closedConns.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO connection_events (ts, event_type, proto, local_ip, local_port, remote_ip, remote_port, state, pid, process_name, duration_ms, is_external)
                VALUES ($ts, $type, $proto, $lip, $lport, $rip, $rport, $state, $pid, $pname, $dur, $ext)
                """;
            var pTs = cmd.Parameters.Add("$ts", SqliteType.Integer);
            var pType = cmd.Parameters.Add("$type", SqliteType.Text);
            var pProto = cmd.Parameters.Add("$proto", SqliteType.Text);
            var pLip = cmd.Parameters.Add("$lip", SqliteType.Text);
            var pLport = cmd.Parameters.Add("$lport", SqliteType.Integer);
            var pRip = cmd.Parameters.Add("$rip", SqliteType.Text);
            var pRport = cmd.Parameters.Add("$rport", SqliteType.Integer);
            var pState = cmd.Parameters.Add("$state", SqliteType.Text);
            var pPid = cmd.Parameters.Add("$pid", SqliteType.Integer);
            var pPname = cmd.Parameters.Add("$pname", SqliteType.Text);
            var pDur = cmd.Parameters.Add("$dur", SqliteType.Integer);
            var pExt = cmd.Parameters.Add("$ext", SqliteType.Integer);

            foreach (var c in newConns.Take(200))
            {
                pTs.Value = c.FirstSeenUtc.ToUnixTimeSeconds();
                pType.Value = c.Direction == ConnectionDirection.Listening ? "LISTEN" : "OPEN";
                pProto.Value = c.Protocol;
                pLip.Value = c.LocalAddress;
                pLport.Value = c.LocalPort;
                pRip.Value = c.RemoteAddress;
                pRport.Value = c.RemotePort;
                pState.Value = c.State;
                pPid.Value = c.ProcessId;
                pPname.Value = c.ProcessName;
                pDur.Value = 0;
                pExt.Value = c.IsExternal ? 1 : 0;
                await cmd.ExecuteNonQueryAsync(ct);
            }

            foreach (var (c, dur) in closedConns.Take(200))
            {
                pTs.Value = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                pType.Value = "CLOSE";
                pProto.Value = c.Protocol;
                pLip.Value = c.LocalAddress;
                pLport.Value = c.LocalPort;
                pRip.Value = c.RemoteAddress;
                pRport.Value = c.RemotePort;
                pState.Value = c.State;
                pPid.Value = c.ProcessId;
                pPname.Value = c.ProcessName;
                pDur.Value = (long)Math.Max(0, dur.TotalMilliseconds);
                pExt.Value = c.IsExternal ? 1 : 0;
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveDnsConfigAsync(DnsConfigSnapshot config, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO dns_config_history (ts, config_json) VALUES ($ts, $json)";
            cmd.Parameters.AddWithValue("$ts", config.Timestamp.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(config));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveDnsQueriesAsync(IReadOnlyList<DnsQueryEntry> queries, CancellationToken ct = default)
    {
        if (queries.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO dns_queries (ts, domain, record_type, resolved_data, source, pid, process_name)
                VALUES ($ts, $dom, $rt, $data, $src, $pid, $pn)
                """;
            var pTs = cmd.Parameters.Add("$ts", SqliteType.Integer);
            var pDom = cmd.Parameters.Add("$dom", SqliteType.Text);
            var pRt = cmd.Parameters.Add("$rt", SqliteType.Text);
            var pData = cmd.Parameters.Add("$data", SqliteType.Text);
            var pSrc = cmd.Parameters.Add("$src", SqliteType.Text);
            var pPid = cmd.Parameters.Add("$pid", SqliteType.Integer);
            var pPn = cmd.Parameters.Add("$pn", SqliteType.Text);

            foreach (var q in queries.Take(250))
            {
                pTs.Value = q.Timestamp.ToUnixTimeSeconds();
                pDom.Value = q.Domain;
                pRt.Value = q.RecordType;
                pData.Value = (object?)q.ResolvedData ?? DBNull.Value;
                pSrc.Value = q.Source;
                pPid.Value = (object?)q.ProcessId ?? DBNull.Value;
                pPn.Value = (object?)q.ProcessName ?? DBNull.Value;
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveIpHistoryAsync(IReadOnlyList<IpAddressInfo> ips, CancellationToken ct = default)
    {
        if (ips.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO ip_history (ts, scope, family, ip_address, adapter_name, asn, isp, country, source_provider)
                VALUES ($ts, $sc, $fam, $ip, $ad, $asn, $isp, $cty, $prov)
                """;
            foreach (var ip in ips)
            {
                cmd.Parameters.Clear();
                cmd.Parameters.AddWithValue("$ts", ip.Timestamp.ToUnixTimeSeconds());
                cmd.Parameters.AddWithValue("$sc", ip.Scope);
                cmd.Parameters.AddWithValue("$fam", ip.Family);
                cmd.Parameters.AddWithValue("$ip", ip.Address);
                cmd.Parameters.AddWithValue("$ad", (object?)ip.AdapterName ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$asn", (object?)ip.Asn ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$isp", (object?)ip.Isp ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$cty", (object?)ip.Country ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$prov", ip.SourceProvider);
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task UpsertLanDevicesAsync(IReadOnlyList<LanDevice> devices, CancellationToken ct = default)
    {
        if (devices.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO lan_devices (mac, ip, vendor, hostname, adapter_name, state, is_gateway, is_local, first_seen, last_seen, acknowledged, custom_label)
                VALUES ($mac, $ip, $vendor, $host, $ad, $state, $gw, $loc, $fs, $ls, $ack, $lbl)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    vendor = CASE WHEN excluded.vendor != 'Unknown' THEN excluded.vendor ELSE lan_devices.vendor END,
                    hostname = COALESCE(excluded.hostname, lan_devices.hostname),
                    adapter_name = excluded.adapter_name,
                    state = excluded.state,
                    is_gateway = excluded.is_gateway,
                    is_local = excluded.is_local,
                    last_seen = excluded.last_seen
                """;
            foreach (var d in devices)
            {
                cmd.Parameters.Clear();
                cmd.Parameters.AddWithValue("$mac", d.MacAddress.ToUpperInvariant());
                cmd.Parameters.AddWithValue("$ip", d.IpAddress);
                cmd.Parameters.AddWithValue("$vendor", d.Vendor);
                cmd.Parameters.AddWithValue("$host", (object?)d.Hostname ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$ad", d.AdapterName);
                cmd.Parameters.AddWithValue("$state", d.State);
                cmd.Parameters.AddWithValue("$gw", d.IsGateway ? 1 : 0);
                cmd.Parameters.AddWithValue("$loc", d.IsLocalHost ? 1 : 0);
                cmd.Parameters.AddWithValue("$fs", d.FirstSeenUtc.ToUnixTimeSeconds());
                cmd.Parameters.AddWithValue("$ls", d.LastSeenUtc.ToUnixTimeSeconds());
                cmd.Parameters.AddWithValue("$ack", (d.Acknowledged || d.IsGateway || d.IsLocalHost) ? 1 : 0);
                cmd.Parameters.AddWithValue("$lbl", (object?)d.CustomLabel ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<List<LanDevice>> GetLanDevicesAsync(CancellationToken ct = default)
    {
        var list = new List<LanDevice>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT mac, ip, vendor, hostname, adapter_name, state, is_gateway, is_local, first_seen, last_seen, acknowledged, custom_label FROM lan_devices ORDER BY last_seen DESC";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new LanDevice
            {
                MacAddress = r.GetString(0),
                IpAddress = r.GetString(1),
                Vendor = r.GetString(2),
                Hostname = r.IsDBNull(3) ? null : r.GetString(3),
                AdapterName = r.GetString(4),
                State = r.GetString(5),
                IsGateway = r.GetInt32(6) == 1,
                IsLocalHost = r.GetInt32(7) == 1,
                FirstSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(8)),
                LastSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(9)),
                Acknowledged = r.GetInt32(10) == 1,
                CustomLabel = r.IsDBNull(11) ? null : r.GetString(11)
            });
        }
        return list;
    }

    public async Task AcknowledgeLanDeviceAsync(string macAddress, bool acknowledged, string? label = null, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE lan_devices SET acknowledged = $ack, custom_label = COALESCE($lbl, custom_label) WHERE mac = $mac";
            cmd.Parameters.AddWithValue("$ack", acknowledged ? 1 : 0);
            cmd.Parameters.AddWithValue("$lbl", (object?)label ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$mac", macAddress.ToUpperInvariant());
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveAlertsAsync(IReadOnlyList<SecurityAlert> alerts, CancellationToken ct = default)
    {
        if (alerts.Count == 0) return;
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO security_events
                (id, ts, severity, module, epistemic_tag, title, reason, evidence_json, investigation_steps, recommended_action, status, user_note, dedup_key, related_pid, related_proc, related_ip, related_port)
                VALUES ($id, $ts, $sev, $mod, $ep, $title, $reason, $ev, $inv, $rec, $st, $note, $dk, $pid, $pn, $ip, $port)
                """;
            foreach (var a in alerts)
            {
                cmd.Parameters.Clear();
                cmd.Parameters.AddWithValue("$id", a.Id);
                cmd.Parameters.AddWithValue("$ts", a.Timestamp.ToUnixTimeSeconds());
                cmd.Parameters.AddWithValue("$sev", (int)a.Severity);
                cmd.Parameters.AddWithValue("$mod", a.Module);
                cmd.Parameters.AddWithValue("$ep", a.EpistemicTag.ToString());
                cmd.Parameters.AddWithValue("$title", a.Title);
                cmd.Parameters.AddWithValue("$reason", a.Reason);
                cmd.Parameters.AddWithValue("$ev", a.EvidenceJson);
                cmd.Parameters.AddWithValue("$inv", a.InvestigationSteps);
                cmd.Parameters.AddWithValue("$rec", a.RecommendedAction);
                cmd.Parameters.AddWithValue("$st", a.Status.ToString());
                cmd.Parameters.AddWithValue("$note", (object?)a.UserNote ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$dk", (object?)a.DeduplicationKey ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$pid", (object?)a.RelatedProcessId ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$pn", (object?)a.RelatedProcessName ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$ip", (object?)a.RelatedRemoteIp ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$port", (object?)a.RelatedPort ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<List<SecurityAlert>> GetAlertsAsync(
        AlertSeverity? minSeverity = null,
        AlertStatus? status = null,
        string? search = null,
        int limit = 500,
        CancellationToken ct = default)
    {
        var list = new List<SecurityAlert>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        var clauses = new List<string>();
        if (minSeverity.HasValue)
        {
            clauses.Add("severity >= $minSev");
            cmd.Parameters.AddWithValue("$minSev", (int)minSeverity.Value);
        }
        if (status.HasValue)
        {
            clauses.Add("status = $status");
            cmd.Parameters.AddWithValue("$status", status.Value.ToString());
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            clauses.Add("(title LIKE $q OR reason LIKE $q OR module LIKE $q OR COALESCE(related_ip,'') LIKE $q OR COALESCE(related_proc,'') LIKE $q)");
            cmd.Parameters.AddWithValue("$q", $"%{search.Trim()}%");
        }
        var where = clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
        cmd.CommandText = $"""
            SELECT id, ts, severity, module, epistemic_tag, title, reason, evidence_json, investigation_steps, recommended_action, status, user_note, dedup_key, related_pid, related_proc, related_ip, related_port
            FROM security_events {where} ORDER BY ts DESC LIMIT $lim
            """;
        cmd.Parameters.AddWithValue("$lim", limit);

        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            Enum.TryParse<EpistemicTag>(r.GetString(4), out var ep);
            Enum.TryParse<AlertStatus>(r.GetString(10), out var st);
            list.Add(new SecurityAlert
            {
                Id = r.GetString(0),
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)),
                Severity = (AlertSeverity)r.GetInt32(2),
                Module = r.GetString(3),
                EpistemicTag = ep,
                Title = r.GetString(5),
                Reason = r.GetString(6),
                EvidenceJson = r.GetString(7),
                InvestigationSteps = r.GetString(8),
                RecommendedAction = r.GetString(9),
                Status = st,
                UserNote = r.IsDBNull(11) ? null : r.GetString(11),
                DeduplicationKey = r.IsDBNull(12) ? null : r.GetString(12),
                RelatedProcessId = r.IsDBNull(13) ? null : r.GetInt32(13),
                RelatedProcessName = r.IsDBNull(14) ? null : r.GetString(14),
                RelatedRemoteIp = r.IsDBNull(15) ? null : r.GetString(15),
                RelatedPort = r.IsDBNull(16) ? null : r.GetInt32(16)
            });
        }
        return list;
    }

    public async Task UpdateAlertStatusAsync(string alertId, AlertStatus status, string? note = null, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE security_events SET status = $st, user_note = COALESCE($note, user_note) WHERE id = $id";
            cmd.Parameters.AddWithValue("$st", status.ToString());
            cmd.Parameters.AddWithValue("$note", (object?)note ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", alertId);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<List<TrafficSample>> GetTrafficHistoryAsync(string adapterId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default)
    {
        var list = new List<TrafficSample>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, ts, adapter_id, rx_bps, tx_bps, rx_total, tx_total, is_hourly
            FROM traffic_samples
            WHERE adapter_id = $ad AND ts BETWEEN $from AND $to
            ORDER BY ts ASC
            """;
        cmd.Parameters.AddWithValue("$ad", adapterId);
        cmd.Parameters.AddWithValue("$from", fromUtc.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$to", toUtc.ToUnixTimeSeconds());
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new TrafficSample
            {
                Id = r.GetInt64(0),
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)),
                AdapterId = r.GetString(2),
                DownloadBps = r.GetDouble(3),
                UploadBps = r.GetDouble(4),
                TotalBytesReceived = unchecked((ulong)r.GetInt64(5)),
                TotalBytesSent = unchecked((ulong)r.GetInt64(6)),
                IsHourlyRollup = r.GetInt32(7) == 1
            });
        }
        return list;
    }

    public async Task<List<DnsConfigSnapshot>> GetDnsConfigHistoryAsync(DateTimeOffset fromUtc, int limit = 200, CancellationToken ct = default)
    {
        var list = new List<DnsConfigSnapshot>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT config_json FROM dns_config_history WHERE ts >= $from ORDER BY ts DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$from", fromUtc.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$lim", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var snap = JsonSerializer.Deserialize<DnsConfigSnapshot>(r.GetString(0));
            if (snap is not null) list.Add(snap);
        }
        return list;
    }

    public async Task<List<IpAddressInfo>> GetIpHistoryAsync(DateTimeOffset fromUtc, int limit = 200, CancellationToken ct = default)
    {
        var list = new List<IpAddressInfo>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT ts, scope, family, ip_address, adapter_name, asn, isp, country, source_provider
            FROM ip_history WHERE ts >= $from ORDER BY ts DESC LIMIT $lim
            """;
        cmd.Parameters.AddWithValue("$from", fromUtc.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$lim", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new IpAddressInfo
            {
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(0)),
                Scope = r.GetString(1),
                Family = r.GetString(2),
                Address = r.GetString(3),
                AdapterName = r.IsDBNull(4) ? null : r.GetString(4),
                Asn = r.IsDBNull(5) ? null : r.GetString(5),
                Isp = r.IsDBNull(6) ? null : r.GetString(6),
                Country = r.IsDBNull(7) ? null : r.GetString(7),
                SourceProvider = r.GetString(8)
            });
        }
        return list;
    }

    public async Task<List<ConnectionEntry>> GetRecentConnectionEventsAsync(DateTimeOffset fromUtc, int limit = 500, CancellationToken ct = default)
    {
        var list = new List<ConnectionEntry>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT ts, proto, local_ip, local_port, remote_ip, remote_port, state, pid, process_name, is_external
            FROM connection_events WHERE ts >= $from ORDER BY ts DESC LIMIT $lim
            """;
        cmd.Parameters.AddWithValue("$from", fromUtc.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$lim", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var ts = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(0));
            list.Add(new ConnectionEntry
            {
                FirstSeenUtc = ts,
                LastSeenUtc = ts,
                Protocol = r.GetString(1),
                LocalAddress = r.GetString(2),
                LocalPort = r.GetInt32(3),
                RemoteAddress = r.GetString(4),
                RemotePort = r.GetInt32(5),
                State = r.GetString(6),
                ProcessId = r.GetInt32(7),
                ProcessName = r.GetString(8),
                IsExternal = r.GetInt32(9) == 1
            });
        }
        return list;
    }

    public async Task UpsertBaselineEntryAsync(BaselineEntry entry, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO baseline_entries (category, entry_key, metadata_json, hit_count, first_seen, last_seen)
                VALUES ($cat, $key, $meta, $hits, $fs, $ls)
                ON CONFLICT(category, entry_key) DO UPDATE SET
                    metadata_json = excluded.metadata_json,
                    hit_count = excluded.hit_count,
                    last_seen = excluded.last_seen
                """;
            cmd.Parameters.AddWithValue("$cat", entry.Category);
            cmd.Parameters.AddWithValue("$key", entry.Key);
            cmd.Parameters.AddWithValue("$meta", entry.MetadataJson);
            cmd.Parameters.AddWithValue("$hits", entry.HitCount);
            cmd.Parameters.AddWithValue("$fs", entry.FirstSeenUtc.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$ls", entry.LastSeenUtc.ToUnixTimeSeconds());
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<List<BaselineEntry>> GetBaselineEntriesAsync(string? category = null, CancellationToken ct = default)
    {
        var list = new List<BaselineEntry>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = category is null
            ? "SELECT category, entry_key, metadata_json, hit_count, first_seen, last_seen FROM baseline_entries"
            : "SELECT category, entry_key, metadata_json, hit_count, first_seen, last_seen FROM baseline_entries WHERE category = $cat";
        if (category is not null) cmd.Parameters.AddWithValue("$cat", category);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new BaselineEntry
            {
                Category = r.GetString(0),
                Key = r.GetString(1),
                MetadataJson = r.GetString(2),
                HitCount = r.GetInt32(3),
                FirstSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(4)),
                LastSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(5))
            });
        }
        return list;
    }

    public async Task ClearBaselineAsync(CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM baseline_entries";
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SaveReputationCacheAsync(ReputationResult result, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO reputation_cache (ip, provider, result_json, fetched_at, expires_at)
                VALUES ($ip, $prov, $json, $fa, $ea)
                ON CONFLICT(ip) DO UPDATE SET
                    provider = excluded.provider,
                    result_json = excluded.result_json,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """;
            cmd.Parameters.AddWithValue("$ip", result.IpAddress);
            cmd.Parameters.AddWithValue("$prov", result.Provider);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(result));
            cmd.Parameters.AddWithValue("$fa", result.FetchedAtUtc.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$ea", result.ExpiresAtUtc.ToUnixTimeSeconds());
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<ReputationResult?> GetCachedReputationAsync(string ipAddress, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT result_json, expires_at FROM reputation_cache WHERE ip = $ip";
        cmd.Parameters.AddWithValue("$ip", ipAddress);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        if (DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)) < DateTimeOffset.UtcNow) return null;
        var res = JsonSerializer.Deserialize<ReputationResult>(r.GetString(0));
        return res is null ? null : res with { FromCache = true };
    }

    public async Task ClearReputationCacheAsync(CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM reputation_cache";
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task AddAuditLogAsync(AuditLogEntry entry, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO audit_log (ts, action_type, target, before_state, after_state, user_confirmed, outcome, details)
                VALUES ($ts, $act, $tgt, $bef, $aft, $conf, $out, $det)
                """;
            cmd.Parameters.AddWithValue("$ts", entry.Timestamp.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$act", entry.ActionType);
            cmd.Parameters.AddWithValue("$tgt", entry.Target);
            cmd.Parameters.AddWithValue("$bef", entry.BeforeState);
            cmd.Parameters.AddWithValue("$aft", entry.AfterState);
            cmd.Parameters.AddWithValue("$conf", entry.UserConfirmed ? 1 : 0);
            cmd.Parameters.AddWithValue("$out", entry.Outcome);
            cmd.Parameters.AddWithValue("$det", entry.Details);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<List<AuditLogEntry>> GetAuditLogsAsync(int limit = 300, CancellationToken ct = default)
    {
        var list = new List<AuditLogEntry>();
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, action_type, target, before_state, after_state, user_confirmed, outcome, details FROM audit_log ORDER BY ts DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new AuditLogEntry
            {
                Id = r.GetInt64(0),
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)),
                ActionType = r.GetString(2),
                Target = r.GetString(3),
                BeforeState = r.GetString(4),
                AfterState = r.GetString(5),
                UserConfirmed = r.GetInt32(6) == 1,
                Outcome = r.GetString(7),
                Details = r.GetString(8)
            });
        }
        return list;
    }

    public async Task SaveSettingsAsync(AppSettings settings, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO settings (key, value_json) VALUES ('app_settings', $json)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
                """;
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(settings));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<AppSettings> LoadSettingsAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value_json FROM settings WHERE key = 'app_settings'";
        var raw = await cmd.ExecuteScalarAsync(ct) as string;
        if (string.IsNullOrWhiteSpace(raw)) return new AppSettings();
        return JsonSerializer.Deserialize<AppSettings>(raw) ?? new AppSettings();
    }

    public async Task<IncidentReportSummary> BuildSummaryAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, string periodLabel, CancellationToken ct = default)
    {
        var f = fromUtc.ToUnixTimeSeconds();
        var t = toUtc.ToUnixTimeSeconds();
        await using var conn = await OpenAsync(ct);

        async Task<long> ScalarLong(string sql)
        {
            await using var c = conn.CreateCommand();
            c.CommandText = sql;
            c.Parameters.AddWithValue("$f", f);
            c.Parameters.AddWithValue("$t", t);
            var v = await c.ExecuteScalarAsync(ct);
            return v is null or DBNull ? 0 : Convert.ToInt64(v);
        }

        async Task<double> ScalarDouble(string sql)
        {
            await using var c = conn.CreateCommand();
            c.CommandText = sql;
            c.Parameters.AddWithValue("$f", f);
            c.Parameters.AddWithValue("$t", t);
            var v = await c.ExecuteScalarAsync(ct);
            return v is null or DBNull ? 0 : Convert.ToDouble(v);
        }

        var rxDelta = await ScalarLong("SELECT COALESCE(MAX(rx_total) - MIN(rx_total), 0) FROM traffic_samples WHERE adapter_id='__TOTAL__' AND ts BETWEEN $f AND $t");
        var txDelta = await ScalarLong("SELECT COALESCE(MAX(tx_total) - MIN(tx_total), 0) FROM traffic_samples WHERE adapter_id='__TOTAL__' AND ts BETWEEN $f AND $t");
        var peakRx = await ScalarDouble("SELECT COALESCE(MAX(rx_bps), 0) FROM traffic_samples WHERE adapter_id='__TOTAL__' AND ts BETWEEN $f AND $t");
        var peakTx = await ScalarDouble("SELECT COALESCE(MAX(tx_bps), 0) FROM traffic_samples WHERE adapter_id='__TOTAL__' AND ts BETWEEN $f AND $t");

        return new IncidentReportSummary
        {
            PeriodLabel = periodLabel,
            FromUtc = fromUtc,
            ToUtc = toUtc,
            TotalBytesReceived = (ulong)Math.Max(0, rxDelta),
            TotalBytesSent = (ulong)Math.Max(0, txDelta),
            PeakDownloadBps = peakRx,
            PeakUploadBps = peakTx,
            TotalAlerts = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE ts BETWEEN $f AND $t"),
            CriticalAlerts = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE severity=3 AND ts BETWEEN $f AND $t"),
            HighAlerts = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE severity=2 AND ts BETWEEN $f AND $t"),
            MediumAlerts = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE severity=1 AND ts BETWEEN $f AND $t"),
            InfoAlerts = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE severity=0 AND ts BETWEEN $f AND $t"),
            UniqueConnectionsObserved = (int)await ScalarLong("SELECT COUNT(*) FROM connection_events WHERE event_type IN ('OPEN','LISTEN') AND ts BETWEEN $f AND $t"),
            DnsChanges = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE module='DNS Monitor' AND ts BETWEEN $f AND $t"),
            IpChanges = (int)await ScalarLong("SELECT COUNT(*) FROM security_events WHERE module IN ('Public IP Monitor','IP Monitor') AND ts BETWEEN $f AND $t"),
            UserApprovedActions = (int)await ScalarLong("SELECT COUNT(*) FROM audit_log WHERE user_confirmed=1 AND ts BETWEEN $f AND $t")
        };
    }

    public async Task ApplyRetentionPolicyAsync(int retentionDays, int maxSizeMb, CancellationToken ct = default)
    {
        var cutoff = DateTimeOffset.UtcNow.AddDays(-Math.Clamp(retentionDays, 7, 365)).ToUnixTimeSeconds();
        var rawTrafficCutoff = DateTimeOffset.UtcNow.AddDays(-7).ToUnixTimeSeconds();

        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"""
                PRAGMA busy_timeout = 5000;
                DELETE FROM traffic_samples WHERE ts < {cutoff} OR (is_hourly = 0 AND ts < {rawTrafficCutoff});
                DELETE FROM connection_events WHERE ts < {cutoff};
                DELETE FROM dns_queries WHERE ts < {cutoff};
                DELETE FROM dns_config_history WHERE ts < {cutoff};
                DELETE FROM ip_history WHERE ts < {cutoff};
                DELETE FROM security_events WHERE ts < {cutoff};
                DELETE FROM reputation_cache WHERE expires_at < {DateTimeOffset.UtcNow.ToUnixTimeSeconds()};
                PRAGMA incremental_vacuum(200);
                """;
            await cmd.ExecuteNonQueryAsync(ct);

            // Enforce max database size cap (trim oldest non-audit history if exceeded)
            long maxBytes = Math.Clamp(maxSizeMb, 32, 4096) * 1024L * 1024L;
            if (File.Exists(_storageInfo.ActiveDatabasePath) && new FileInfo(_storageInfo.ActiveDatabasePath).Length > maxBytes)
            {
                await using var trimCmd = conn.CreateCommand();
                trimCmd.CommandText = """
                    DELETE FROM connection_events WHERE id IN (SELECT id FROM connection_events ORDER BY ts ASC LIMIT 5000);
                    DELETE FROM dns_queries WHERE id IN (SELECT id FROM dns_queries ORDER BY ts ASC LIMIT 5000);
                    DELETE FROM traffic_samples WHERE is_hourly = 0 AND id IN (SELECT id FROM traffic_samples WHERE is_hourly = 0 ORDER BY ts ASC LIMIT 5000);
                    PRAGMA incremental_vacuum(500);
                    """;
                await trimCmd.ExecuteNonQueryAsync(ct);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task PurgeAllHistoryAsync(CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                DELETE FROM traffic_samples;
                DELETE FROM connection_events;
                DELETE FROM dns_queries;
                DELETE FROM dns_config_history;
                DELETE FROM ip_history;
                DELETE FROM security_events;
                VACUUM;
                """;
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }
}
