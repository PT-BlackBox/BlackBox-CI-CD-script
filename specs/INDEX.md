# Spec Index

## Task → Spec

| Task | Read |
| ---- | ---- |
| Add or change a CLI option, env variable, exit code | [domains/cli.md](domains/cli.md) |
| Change scan flow, report fields, auth profiles, URL matching | [domains/scan.md](domains/scan.md) |
| Call a new API endpoint, change retries, TLS or error mapping | [contracts/blackbox-api.md](contracts/blackbox-api.md) |
| Add a dependency or generate the client | [decisions/001-go-stdlib-only.md](decisions/001-go-stdlib-only.md) |
| Support another server version | [contracts/blackbox-api.md](contracts/blackbox-api.md), [decisions/002-detect-server-version.md](decisions/002-detect-server-version.md) |
| Write or update a spec | [META.md](META.md) |

## Dependency Graph

```
cmd/blackbox-ci ──► internal/cli ──► internal/scan ──► internal/api ──► BlackBox HTTP API
                         │                                  ▲
                         └──────────────────────────────────┘
```

Imports go left to right only. `internal/api` imports no other project package.

## Files

- [META.md](META.md) — formats and rules
- [domains/cli.md](domains/cli.md)
- [domains/scan.md](domains/scan.md)
- [contracts/blackbox-api.md](contracts/blackbox-api.md)
- [decisions/001-go-stdlib-only.md](decisions/001-go-stdlib-only.md)
- [decisions/002-detect-server-version.md](decisions/002-detect-server-version.md)
- [decisions/_template.md](decisions/_template.md)
