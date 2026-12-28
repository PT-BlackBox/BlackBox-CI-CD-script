# Scan

## Purpose

Finds or creates the target site, applies its settings, runs a scan or picks an existing one, and builds the report.

## Key Files

- `internal/scan/scan.go` — target selection, settings, scan flow
- `internal/scan/report.go` — report types, vulnerabilities, report file
- `internal/scan/authprofile.go` — auth data parsing and profile body
- `internal/scan/url.go` — target URL normalization

## Core Types

```go
type Report struct { // JSON order; every field is always present, null when unknown
    TargetURL, TargetUUID, URL, ScanStatus *string
    Score *float64
    SharedLink, ReportPath *string
    Vulns *Vulns           // issue_groups, error_page_groups, cve_groups, trending_groups
    Errors []ErrorReport   // short_info, message, json
}
```

## Flow

```
Run:     select target ─► wait/stop/fail if busy ─► create auth profile ─► update settings
         ─► start ─► [poll every 2 s until idle ─► report file] ─► report
Collect: select target ─► pick --scan-uuid or last scan ─► [report file] ─► report
```

Target selection:

- By UUID: the site must exist, and be in the group if one is given.
- By URL: the group is the given `user` group, or the only `user` group. The site is matched by normalized URL inside it; `--auto-create` adds a missing site with the URL as given.

URL normalization: scheme and host lowercased; missing scheme becomes `https`, or is taken from port 80/443, any other port is an error; empty path becomes `/`; the default port of the scheme is dropped.

## Invariants

- A scan is idle in status `finished` or `stopped`; `scan_status` is one of those or `in_progress`.
- A scan succeeds only when it is `finished` and has no error reason; otherwise the report has an error, with score and vulnerabilities still filled in.
- `score` and `vulns` are filled when the scan is over, and always in Collect.
- A report file is written only for an idle scan.
- Settings not given on the command line keep their current values; `RESET` clears auth profile or API schema; unchanged settings are not sent.
- Issue and trending pages are requested with the group severity, error pages and CVEs with `info`; 100 items per page, the page is the last by `VulnPage.Last`.
- Groups of type `apps` list detected technologies, not vulnerabilities, and are left out of the report.
- Vulnerability status: `false_positive` if the server marks it so, else `fixed` if marked so, else `open`. Only items of type `issue` have these marks, all others are `open`.
- `--vuln-status` is applied by the tool, the API has no such filter. Groups left without items are omitted. The score and the report file are not affected.
- Every failure of a target ends up in `errors`; a second failure while building the error report is appended.
- The scan ID is a UUID or a number (servers older than 3.1). A `--scan-uuid` of the other kind is an error.
- `scan_status` is in lower case whatever the server sends.
- Auth data is `KEY=VALUE` lines, keys in any case. Keys that the auth type does not use are an error; missing optional values are sent as `null`, except those that 2.x does not know (`since3` in `authTypes`), which are left out there.
- Report file name: `<UTC yyyymmdd_hhmmss>_<site name>.[<template>_]<locale>.<html|sarif>`; the template part is omitted for `html` and `sarif`.

## Configuration

Comes from [cli](cli.md); poll interval and page size are constants in `internal/scan`.

## Extension Points

- New auth type: add an entry to `authTypes` in `authprofile.go`.
- New report template: add it to `Templates` in `report.go`.

## Related Specs

- [cli](cli.md) — input and exit codes
- [BlackBox API](../contracts/blackbox-api.md) — calls used here
