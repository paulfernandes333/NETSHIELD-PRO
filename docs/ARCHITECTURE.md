# NETSHIELD PRO — Architecture Documentation

## Layered Architecture

```mermaid
flowchart TD
    subgraph UI["NetShieldPro.UI (WPF / XAML + System Tray)"]
        MW["MainWindow (11 Live SOC Views)"]
        CH["LiveTrafficChart & ScoreRingControl (DrawingContext)"]
        DLG["ActionConfirmDialog, ProcessInspectorDialog, ConsentDialog"]
        TRAY["TrayNotificationService (NotifyIcon + Optional Sound)"]
    end

    subgraph APP["NetShieldPro.Application (Orchestration & Safety)"]
        COORD["MonitoringCoordinator (Start/Stop/Pause/Resume + Async Loops)"]
        GUARD["ResponseGuard (Allowlist, System32 Paths, PID Match, Audit Log)"]
        EXP["ReportExporter (HTML / JSON / CSV)"]
    end

    subgraph CORE["NetShieldPro.Core (Pure Logic — No OS/UI Dependencies)"]
        MOD["Domain Models & Epistemic Tags"]
        IP["IpClassifier (RFC1918 / IPv6 / Tunneling)"]
        DIFF["ConnectionDiffEngine & ConfigDiffEngine"]
        ANOM["AnomalyEngine (Rolling Baseline & Deviations)"]
        SCORE["SecurityScoreEngine (Transparent 0–100 + Confidence)"]
        POL["SafeActionPolicy (Hard Guardrails)"]
    end

    subgraph INFRA["NetShieldPro.Infrastructure (Windows APIs & SQLite)"]
        NET["WindowsAdapterTrafficCollector & WindowsConnectionCollector"]
        DNS["WindowsDnsCollector & WindowsProxyVpnCollector"]
        FW["WindowsFirewallCollector (COM + EventLogReader)"]
        LAN["WindowsLanDiscoveryCollector + OuiVendorLookup"]
        ETW["WindowsEtwNetworkMonitor (Admin Only)"]
        EXT["ExternalIntelligenceClient (Consent-Gated, SSRF-Safe)"]
        DB["SqliteNetworkRepository (WAL, QuickCheck, 90-Day Retention)"]
    end

    INFRA --> COORD
    COORD --> DIFF
    DIFF --> ANOM
    ANOM --> SCORE
    COORD -->|"In-memory cache + batched flush"| DB
    COORD -->|"1 Hz immutable snapshot"| MW
    MW --> CH
    MW --> DLG
    DLG -->|"Explicit user confirmation"| GUARD
    GUARD --> POL
    GUARD --> DB
    DB --> EXP
```

## Epistemic Model

Every finding in NETSHIELD PRO carries an explicit evidence classification:

| Classification | Meaning |
|---|---|
| `ConfirmedObservation` | Directly read from a Windows API, registry setting, or event log |
| `SuspiciousIndicator` | Statistical deviation from local baseline or risky pattern requiring human review |
| `UnverifiedPossibility` | Contextual hypothesis that cannot be proved locally (unfamiliar traffic is never automatically declared malicious) |

## Transparency & Security Score (0–100)

The score starts at `100` and subtracts only explicit, itemized deductions:

| Check | Max Deduction | Rule |
|---|---|---|
| Windows Firewall profile disabled | `-30` | `-10` per disabled profile (`Domain`, `Private`, `Public`) |
| Unacknowledged Critical alerts | `-24` | `-12` per alert (capped at 2) |
| Unacknowledged High alerts | `-18` | `-6` per alert (capped at 3) |
| Unexpected DNS server change | `-15` | Active DNS differs from baseline and is unacknowledged |
| Public-facing listening port anomaly | `-10` | `-5` per unacknowledged new wildcard listener (capped at 2) |
| Proxy / PAC unexpected change | `-8` | System proxy or PAC URL differs from baseline |
| Unacknowledged Medium alerts | `-8` | `-2` per alert (capped at 4) |
| New unacknowledged LAN device | `-6` | `-3` per unknown device (capped at 2) |
| IPv6 wildcard exposure | `-5` | Global IPv6 active alongside new `::` wildcard listener |

A separate **Data Confidence** counter (`observableChecks / 10`) ensures missing Administrator permissions never silently inflate the score.

## Storage Architecture (SQLite WAL)

- **Runtime engine:** `Microsoft.Data.Sqlite.Core 10.0.16` + `SQLitePCLRaw.provider.e_sqlite3 2.1.11` + `SourceGear.sqlite3 3.55.0` (verified `sqlite_version() = 3.55.0`, remediating `CVE-2025-6965`)
- **Primary path (portable):** `<ExeDirectory>\data\netshield.db`
- **Fallback path (read-only USB/folder):** `%LOCALAPPDATA%\NetShieldPro\data\netshield.db` (banner displayed in UI)
- **Integrity protection:** `PRAGMA quick_check` on startup; if corrupted, backs up to `.corrupt_<timestamp>.bak` and starts clean.
- **Retention:** Configurable `7–365` days (default `90` days; raw `10s` traffic samples pruned after `7` days) + configurable max database size cap.
- **Core tables:** `traffic_samples`, `connection_events`, `dns_config_history`, `dns_queries`, `ip_history`, `lan_devices`, `baseline_entries`, `security_events`, `reputation_cache`, `audit_log`, `settings`.

## Polling & Concurrency Strategy

| Loop / Collector | Interval | Execution Model |
|---|---|---|
| Adapter traffic & TCP/UDP sockets | `1 s` (configurable `500–10000 ms`) | Fast async loop |
| DNS config/cache & Proxy/VPN | `5 s` (configurable) | Medium cadence inside loop |
| Firewall profile & Event Log | `10 s` (COM rule list cached `60 s`) | Background `Task.Run` (never stalls 1s ticks) |
| Passive ARP/NDP LAN neighbors | `30 s` | Passive local cache read |
| SQLite persistence flush | `5 s` (batched transactions) | Dedicated flush loop (gentle on USB drives) |
| Public IP lookup | `15 min` (disabled by default) | Consent-gated opt-in background task |
