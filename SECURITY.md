# Security Policy — NETSHIELD PRO

## Supported Versions

| Version | Target Framework | Status |
|---|---|---|
| `main` (dev) | `.NET 10 LTS` (`net10.0` / `net10.0-windows`) | Actively maintained |
| `v1.0` archive | `.NET 8` (`net8.0` / `net8.0-windows`) | Superseded (EOL — upgraded to .NET 10 LTS) |

## Security & Privacy Design Principles

1. **Local-first by default:** Zero telemetry and zero automatic outbound requests unless explicitly enabled with user consent.
2. **No secret or binary commits:** Executables, local SQLite databases, logs, and API keys are strictly excluded via `.gitignore` and verified in CI.
3. **Hard action guardrails:** `ResponseGuard` and `SafeActionPolicy` require explicit user confirmation before any network- or process-changing command, use full System32 paths with `ArgumentList` (no shell injection), verify process name against PID (mitigating PID reuse), and refuse to terminate critical Windows/security processes (`MsMpEng`, `lsass`, `svchost`, etc.).
4. **SSRF & response protection:** Optional custom HTTPS lookup endpoints reject non-public IP literals (`localhost`, RFC1918, link-local, metadata endpoints), disable automatic redirects, and cap response bodies to 64 KB.
5. **Honest non-claims:** NETSHIELD PRO is a network monitoring and privacy-awareness platform. It is **not** antivirus/EDR software, does **not** decrypt TLS/HTTPS traffic, does **not** capture raw packets via kernel drivers, and **cannot** prove ISP surveillance or guarantee anonymity.

## Dependency Security

- **SQLite (`CVE-2025-6965` / `GHSA-2m69-gcr7-jv3q`):** Remediated by replacing the default `Microsoft.Data.Sqlite` bundle (`SQLitePCLRaw.lib.e_sqlite3 2.1.11`) with `Microsoft.Data.Sqlite.Core 10.0.16` + `SQLitePCLRaw.provider.e_sqlite3 2.1.11` + `SourceGear.sqlite3 3.55.0`. Runtime engine verified at **`sqlite_version() = 3.55.0`** (`>= 3.50.2`), with **0 warnings / 0 vulnerable packages** in `dotnet list package --vulnerable --include-transitive` and no audit suppressions.

## Reporting a Vulnerability

Because `NETSHIELD-PRO` is a private repository, please report any discovered security issue directly to the repository owner via a private channel or GitHub Security Advisories — do **not** include personal IP addresses, DNS logs, API keys, or local SQLite databases in reports.
