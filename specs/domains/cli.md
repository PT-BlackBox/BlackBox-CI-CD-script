# CLI

## Purpose

Parses options and environment, runs the scan for one or many targets, prints the JSON report and maps the outcome to an exit code.

## Key Files

- `cmd/blackbox-ci/main.go` — entry point
- `internal/cli/options.go` — option parsing and validation
- `internal/cli/log.go` — log format
- `internal/cli/cli.go` — target processing, output, exit codes

## Core Types

```go
type options struct { ... }                                // parsed, validated input
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int // returns the exit code
```

## Flow

```
args + env ─► parse ─► validate ─► read --auth-data
   ─► per target: api.New ─► scan.Run | scan.Collect ─► Report
   ─► JSON to stdout ─► exit code
```

`scan.Collect` is chosen when `--results-only` or `--scan-uuid` is set, otherwise `scan.Run`.

## Invariants

- `stdout` carries only the JSON report; logs go to `stderr` as `<date time,ms> LEVEL [root] message`.
- Exit codes: `0` success, `1` a target has errors, `2` usage error, `3` score below `--fail-under-score`. Code `1` wins over `3`.
- A command-line option wins over its environment variable.
- An empty option value or variable means "not set".
- Exactly one of `--target-url`, `--target-file`, `--target-uuid` is set.
- `--auto-create` is rejected with `--target-uuid`.
- Outside results mode `--report-dir` is rejected with `--no-wait`, and `--auth-profile` with `--auth-data`.
- In results mode the options that configure a new scan are ignored: `--no-wait`, `--previous`, `--scan-profile`, `--auth-profile`, `--auth-data`, `--api-schema`.
- `--report-dir` is checked for writability before anything is sent to the server.
- `--target-url` and `--target-uuid` print a JSON object, `--target-file` prints a JSON array.
- Target file: one URL per line, blank lines skipped, duplicates scanned once with a warning, file order kept, 3 s pause between targets.
- All targets of a file share one auth profile created from `--auth-data`.

## Configuration

| Option | Env | Default / values |
| ------ | --- | ---------------- |
| `--blackbox-url` | `BLACKBOX_URL` | `https://bbs.ptcloud.ru/` |
| `--blackbox-api-token` | `BLACKBOX_API_TOKEN` | required |
| `--target-url` | `TARGET_URL` | |
| `--target-file` | `TARGET_FILE` | path, `-` is stdin |
| `--target-uuid` | `TARGET_UUID` | |
| `--group-uuid` | `GROUP_UUID` | |
| `--ignore-ssl` | `IGNORE_SSL` | off; env accepts `1/true/t/yes/y/on` and `0/false/f/no/n/off` |
| `--auto-create` | | off |
| `--previous` | | `fail`; `wait`, `stop` |
| `--no-wait` | | off |
| `--shared-link` | | off |
| `--scan-profile` | `SCAN_PROFILE` | |
| `--auth-profile` | `AUTH_PROFILE` | UUID or `RESET` |
| `--api-schema` | `API_SCHEMA` | UUID or `RESET` |
| `--fail-under-score` | | number 1..10 |
| `--vuln-status` | | all; comma-separated `open`, `fixed`, `false_positive` (any case) |
| `--report-dir` | | existing writable directory |
| `--report-template` | | `html`; `nist`, `oud4`, `owasp`, `owasp_mobile`, `pcidss`, `sarif`, `sans` (any case) |
| `--report-locale` | | `ru`; `en` (any case) |
| `--results-only` | | off |
| `--scan-uuid`, `--scan-id` | | UUID, or number on servers older than 3.1 |
| `--auth-data` | | path, `-` is stdin |

`AUTH_PASSWORD`, `AUTH_TOKEN`, `AUTH_API_KEY_VALUE` fill the `PASSWORD`, `TOKEN`, `VALUE` keys absent from the `--auth-data` file.

## Extension Points

New option: add a field and a flag in `options.go`, validate it in `validate`, add a row above, to `README.md` and to `README.ru.md`.

## Related Specs

- [scan](scan.md) — what runs for each target
- [BlackBox API](../contracts/blackbox-api.md) — error categories shown in the report
