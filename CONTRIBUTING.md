# Contributing to NETSHIELD PRO

## Workflow

1. **Branching:** Keep `main` clean and passing CI. Create short-lived feature/fix branches (e.g., `feat/dns-history-chart`, `fix/fw-rule-diff`, `docs/roadmap-update`).
2. **Commits:** Use clear, scoped Conventional Commit messages:
   - `feat:` new capability
   - `fix:` bug fix
   - `security:` hardening or guardrail change
   - `perf:` performance or polling optimization
   - `test:` automated test coverage
   - `docs:` documentation updates
3. **Never commit sensitive data or binaries:** Do not stage `bin/`, `obj/`, `publish/`, `data/`, `*.exe`, `*.dll`, `*.db`, `*.log`, `*.env`, or exported incident reports containing real network data.

## Local Verification Before Opening a PR

```powershell
dotnet restore NetShieldPro.sln
dotnet build NetShieldPro.sln --no-restore -c Release
dotnet test tests/NetShieldPro.Tests/NetShieldPro.Tests.csproj --no-build -c Release
```

## Engineering Guidelines

- Preserve **epistemic clarity**: distinguish `ConfirmedObservation`, `SuspiciousIndicator`, and `UnverifiedPossibility`.
- Keep **offline mode as the default**; any outbound feature must be behind explicit user consent.
- Never silently swallow permission/access errors — surface clear status messages explaining whether Administrator privileges are required.
- Keep all Windows-modifying operations behind `SafeActionPolicy` + `ResponseGuard` + explicit confirmation dialogs + `audit_log`.
