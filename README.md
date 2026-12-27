# NETSHIELD PRO

**NETSHIELD PRO** is a real-time, local-first Windows 10/11 network security monitoring and privacy-awareness desktop platform built with **C# / .NET 10 LTS, WPF/XAML, SQLite, Windows APIs, ETW, and xUnit**.

> **Important Scope Disclosure:** NETSHIELD PRO monitors observed Windows networking telemetry, configuration changes, and local-baseline deviations. It is **not** antivirus/EDR software, does **not** decrypt HTTPS/TLS traffic, does **not** capture raw packets with kernel drivers (no Npcap), and **cannot** prove ISP surveillance or guarantee anonymity.

---

## Documentation

- [Architecture & Security Score Criteria](docs/ARCHITECTURE.md)
- [Setup, Build & Run Guide](docs/SETUP.md)
- [Development Roadmap](docs/ROADMAP.md)
- [Security Policy & Hardening Guardrails](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

---

## Technology Stack

| Layer | Technology |
|---|---|
| Language & Runtime | **C# / .NET 10 LTS** (`net10.0` / `net10.0-windows`) |
| Desktop UI & Charts | **WPF / XAML** + custom hardware-accelerated `DrawingContext` charts + System Tray (`NotifyIcon`) |
| Local Storage | **SQLite** (`Microsoft.Data.Sqlite`, WAL mode, `quick_check` recovery, 90-day retention) |
| Windows Telemetry | `iphlpapi.dll`, `dnsapi.dll`, COM `HNetCfg.FwPolicy2`, `EventLogReader`, Registry, optional **ETW** (`TraceEvent`) |
| Testing & CI | **xUnit** + GitHub Actions (`windows-latest`, hygiene check blocking binaries/databases/secrets) |

---

## Key Capabilities

- **11 Real-Time SOC Views** — Overview (with Established TCP, Listening Ports, Top Apps, Private/Public IP, live chart, timeline & score explanation), Network Traffic (`1m–90d` history), Active Connections, Applications, Authorized Local Network Discovery, DNS & IP Intelligence, Security Event Centre, Threats & Baseline, Response & Audit Log, Reports & Exports, and Settings & Controls.
- **~1-Second Live Updates** — Async background workers, off-loop Firewall COM polling, in-memory alert caching, and batched SQLite WAL writes.
- **Transparent Security Score (0–100)** — Every deduction is itemized alongside a **Data Confidence** indicator (`observable / 10 checks`), so missing permissions never silently inflate your score.
- **Epistemic Clarity** — Distinguishes `ConfirmedObservation`, `SuspiciousIndicator`, and `UnverifiedPossibility`. Unfamiliar connections are never automatically classified as malicious.
- **100% Local-First Privacy** — Zero telemetry and zero outbound requests by default. Optional Public IP/ASN and IP reputation providers require explicit user consent and reject private/loopback/metadata URLs.
- **Permission-First Response Guardrails** — Exact command preview, risk disclosure, System32 absolute paths with `ArgumentList`, adapter allowlist, PID+ProcessName check, protected-process blocking (`MsMpEng`, `lsass`, `svchost`, etc.), and immutable `audit_log`.
- **Portable Storage with Fallback** — Prefers `<ExeDir>\data\netshield.db`; falls back automatically to `%LOCALAPPDATA%\NetShieldPro\data\netshield.db` on read-only folders/USB drives with a visible warning banner.

---

## Quick Start

```powershell
# Restore & build (requires .NET 10 LTS SDK)
dotnet restore NetShieldPro.sln
dotnet build NetShieldPro.sln --no-restore -c Release

# Run automated tests
dotnet test tests/NetShieldPro.Tests/NetShieldPro.Tests.csproj --no-build -c Release

# Launch the app
dotnet run --project src/NetShieldPro.UI/NetShieldPro.UI.csproj -c Release
```

See [docs/SETUP.md](docs/SETUP.md) for per-user SDK installation, portable EXE publishing (kept out of Git), and Administrator/ETW mode details.

---

## Repository Structure

```text
NETSHIELD-PRO/
├── .github/
│   ├── workflows/ci.yml               # Automated .NET 10 build, test & hygiene check
│   ├── ISSUE_TEMPLATE/                # Bug report & feature request templates
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ROADMAP.md
│   └── SETUP.md
├── src/
│   ├── NetShieldPro.Core/             # Pure domain models, diff/anomaly/score engines, SafeActionPolicy
│   ├── NetShieldPro.Infrastructure/   # Windows API collectors, ETW, SQLite WAL, DPAPI, opt-in HTTP client
│   ├── NetShieldPro.Application/      # MonitoringCoordinator, ResponseGuard, ReportExporter
│   └── NetShieldPro.UI/               # WPF SOC Dashboard (11 views), charts, dialogs, tray service
├── tests/
│   └── NetShieldPro.Tests/            # xUnit unit, hardening, and integration tests
├── .editorconfig
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── NetShieldPro.sln
├── README.md
└── SECURITY.md
```

---

## Honest Limitations

- **Per-app byte rates & live DNS query stream** require **Administrator + ETW**; Standard User mode falls back to socket counts and DNS cache snapshot.
- **Browser DoH/DoT & VPN tunnels** bypass Windows DNS cache and `DNS-Client` ETW events.
- **Windows Security Event Log** (`4946–4950`, `4625`) requires Administrator privileges and OS audit policies.
- **WebRTC leak testing** must be performed inside your web browser (guided instructions included).
- **DPAPI key encryption** is tied to the current Windows user/machine when moving a USB drive across PCs.
