# Setup & Development Guide

## Prerequisites

- **OS:** Windows 10 (1809+) or Windows 11 (x64)
- **SDK:** [.NET 10.0 LTS SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- **Version Control:** [Git for Windows](https://git-scm.com/download/win) *(optional: [GitHub CLI `gh`](https://cli.github.com/))*

### Check Your Installation

```powershell
dotnet --list-sdks   # Expect 10.0.xxx
git --version
```

### Per-User .NET 10 SDK Install (No Admin Required)

```powershell
Invoke-WebRequest -Uri https://dot.net/v1/dotnet-install.ps1 -OutFile dotnet-install.ps1 -UseBasicParsing
powershell -NoProfile -ExecutionPolicy Bypass -File dotnet-install.ps1 -Channel 10.0 -InstallDir "$env:LOCALAPPDATA\Microsoft\dotnet"
```

## Build & Run

```powershell
# Restore & build Release
dotnet restore NetShieldPro.sln
dotnet build NetShieldPro.sln --no-restore -c Release

# Run automated tests
dotnet test tests/NetShieldPro.Tests/NetShieldPro.Tests.csproj --no-build -c Release

# Run the WPF desktop app locally
dotnet run --project src/NetShieldPro.UI/NetShieldPro.UI.csproj -c Release
```

## Build a Portable Single-File Executable (Local Only — Do Not Commit)

```powershell
dotnet publish src/NetShieldPro.UI/NetShieldPro.UI.csproj `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -o publish
```

> **Note:** `publish/` and `*.exe` are excluded by `.gitignore` and verified by CI so compiled binaries are never pushed to the Git repository.

## Standard User vs Administrator Mode

- By default, NETSHIELD PRO launches as **Standard User** (`requestedExecutionLevel="asInvoker"`).
- Click **Restart as Admin** inside the top header bar (triggers a standard Windows UAC prompt) to enable:
  - ETW per-application byte throughput (`Microsoft-Windows-Kernel-Network`)
  - Live OS DNS query stream (`Microsoft-Windows-DNS-Client`)
  - Windows Security Event Log monitoring (`4946–4950`, `4625`)
  - Elevated network recovery actions (Winsock reset, TCP/IP reset, adapter restart)
- All permission errors are surfaced honestly rather than silently ignored.

## Troubleshooting

- **USB Drive Read-Only:** NETSHIELD PRO automatically falls back to `%LOCALAPPDATA%\NetShieldPro\data\netshield.db` and shows an amber warning banner with the active path.
- **DPAPI API Key Notice:** Optional API keys encrypted with Windows DPAPI are bound to the current Windows user/machine. Moving a USB drive to another PC requires re-entering keys.
- **Browser DoH Bypass:** DNS-over-HTTPS configured inside Chrome/Edge/Firefox bypasses Windows DNS cache and `DNS-Client` ETW events.
