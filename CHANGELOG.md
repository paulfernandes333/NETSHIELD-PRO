# Changelog

All notable changes to **NETSHIELD PRO** are documented in this file.

## [1.1.0] — 2026-12-27 (Unreleased — Pre-Push Review)
### Changed
- Upgraded target framework across all 5 projects from `.NET 8` (end of support) to **`.NET 10 LTS`** (`net10.0` / `net10.0-windows`).
- Replaced `Microsoft.Data.Sqlite` bundle with `Microsoft.Data.Sqlite.Core 10.0.16`, `SQLitePCLRaw.provider.e_sqlite3 2.1.11`, and **`SourceGear.sqlite3 3.55.0`** (explicitly initialized via `SQLitePCL.raw.SetProvider`).
- Updated `System.Diagnostics.EventLog` and `System.Security.Cryptography.ProtectedData` to `10.0.16`.
- Added private GitHub repository standards: `.gitignore`, `.editorconfig`, `.github/workflows/ci.yml`, PR/Issue templates, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, `docs/SETUP.md`, and `docs/ROADMAP.md`.

### Security & Hardening
- **Remediated CVE-2025-6965 (`GHSA-2m69-gcr7-jv3q`)** without warning suppressions: runtime `sqlite_version()` verified as **`3.55.0`** (`>= 3.50.2`) and `dotnet list package --vulnerable --include-transitive` reports **0 vulnerable packages** across all 5 projects.
- `ResponseGuard`: switched to absolute `System32` binaries + `ArgumentList`, added adapter allowlist validation, 30s timeout, and PID+ProcessName reuse guard.
- `ExternalIntelligenceClient`: added SSRF blocking for private/loopback/link-local/metadata URLs, disabled redirects, enforced 64 KB response limit, and redacted API keys from error text.
- `SqliteNetworkRepository`: added `PRAGMA busy_timeout = 5000`, startup `PRAGMA quick_check` with `.bak` recovery, and `maxSizeMb` cap enforcement.
- `WindowsFirewallCollector`: cached expensive COM rule enumeration (60s) and surfaced explicit Event Log access status messages instead of silently swallowing exceptions.
- `WindowsConnectionCollector`: shortened transient/unsigned process cache TTL to 15s to reduce PID-reuse window.

### Performance & Dashboard
- `WindowsAdapterTrafficCollector`: deduplicated repeated adapter DNS server addresses.
- `MonitoringCoordinator`: moved Firewall polling off the 1s fast loop, added in-memory active alerts cache, and queued connection/baseline/DNS config writes to the batched flush loop.
- `MainWindow` Overview: added explicit Established TCP, Listening Ports, Top Active Applications table, Private + Public IP status, check timestamps, and transparent score deduction preview.

## [1.0.0] — 2026-12-21
### Added
- Initial NETSHIELD PRO layered solution (`Core`, `Infrastructure`, `Application`, `UI`, `Tests`) on `.NET 8 LTS` + WPF.
- 11 live SOC views, custom `DrawingContext` charts, system tray notifications, transparent 0–100 Security Score + Data Confidence, consent-gated external providers (offline default), confirmation-gated recovery tools, SQLite WAL storage with 90-day retention, and automated xUnit suite.
