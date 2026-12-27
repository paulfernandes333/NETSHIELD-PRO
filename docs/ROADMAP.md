# Development Roadmap — NETSHIELD PRO

## Completed Milestones

### Phase 0 — Architecture & Initial Implementation
- [x] Layered solution (`Core`, `Infrastructure`, `Application`, `UI`, `Tests`)
- [x] 11 real-time SOC-inspired WPF views with custom `DrawingContext` charts
- [x] Local-first SQLite WAL storage with portable path + fallback and 90-day retention
- [x] Optional consent-gated external IP/ASN & reputation clients (100% offline default)
- [x] Permission-first `ResponseGuard` with `SafeActionPolicy` and immutable `audit_log`
- [x] Passive authorized RFC1918 LAN discovery + offline IEEE OUI lookup

### Phase 1 — Real-World Validation, Hardening & .NET 10 LTS Upgrade
- [x] Upgraded target framework from `.NET 8` (EOL) to **`.NET 10 LTS`** (`net10.0` / `net10.0-windows`)
- [x] Remediated **`CVE-2025-6965`** (`GHSA-2m69-gcr7-jv3q`) via `Microsoft.Data.Sqlite.Core 10.0.16` + `SourceGear.sqlite3 3.55.0` (verified `sqlite_version() = 3.55.0`, 0 vulnerable packages, 0 suppressions)
- [x] Hardened `ResponseGuard` (full System32 paths, `ArgumentList`, adapter allowlist, PID+name reuse guard, 30s timeout)
- [x] Hardened `ExternalIntelligenceClient` (HTTPS-only, SSRF private/loopback/metadata blocking, no auto-redirect, 64 KB response cap, secret redaction)
- [x] Hardened `SqliteNetworkRepository` (`busy_timeout=5000`, startup `PRAGMA quick_check` backup/recovery, `maxSizeMb` cap enforcement)
- [x] Deduplicated adapter DNS entries and offloaded slow Firewall COM rule enumeration off the 1s fast loop
- [x] In-memory active alerts cache & queued batched DB writes
- [x] Explicit Event Log permission status reporting (no silent swallowing)
- [x] Overview dashboard upgraded with Established TCP, Listening Ports, Top Apps table, Private+Public IP, timestamps, and score deduction preview
- [x] Professional private GitHub setup (`.gitignore`, `.editorconfig`, CI workflow, templates, docs)

## Planned Milestones

### Phase 2 — Elevated & Extended Verification
- [ ] Run Administrator-mode QA checklist (live ETW per-app byte rates, live `DNS-Client` stream, Security Event Log `4946–4950`)
- [ ] Extended 4-hour soak test measuring CPU, RAM, and SQLite growth under heavy traffic
- [ ] Verify automated GitHub Actions CI run on `windows-latest` after initial push

### Phase 3 — Detection Depth & Polish
- [ ] Per-adapter bandwidth history selector in Network Traffic view
- [ ] Interactive crosshair tooltips and peak markers on `LiveTrafficChart`
- [ ] Custom adapter-exclusion & process-allowlist rules for the baseline engine
- [ ] Multi-language IEEE OUI table updater (explicit manual offline import)
- [ ] Optional signed Windows release workflow (GitHub Releases — never committed to Git)
