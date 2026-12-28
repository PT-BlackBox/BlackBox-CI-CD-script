# Contract: internal/scan <-> BlackBox API

## Boundary Rule

Only `internal/api` talks HTTP; it holds no scan logic and imports no other project package. The server side is described in `docs/openapi.yaml`.

## Interfaces

Base URL is `app` resolved against `--blackbox-url`. Paths are relative to `<base>/api/v1` and are given for servers 3.1 and newer.

| `api.Client` method | Request |
| ------------------- | ------- |
| `Groups` | `GET /groups` |
| `Group` | `GET /groups/{group}` |
| `Sites` | `GET /sites` |
| `Site` | `GET /sites/{site}` |
| `AddSite` | `POST /sites/add` |
| `SiteSettings` | `GET /sites/{site}/settings` |
| `SetSiteSettings` | `POST /sites/{site}/settings` |
| `StartScan` | `POST /sites/{site}/start` |
| `StopScan` | `POST /sites/{site}/stop` |
| `Scan` | `GET /scans/{scan}` |
| `CreateSharedLink` | `POST /scans/{scan}/shared` |
| `VulnGroups` | `GET /scans/{scan}/vulnerabilities` |
| `VulnPage` | `GET /scans/{scan}/vulnerabilities/{issueType}/{requestKey}/{severity}?page&limit` |
| `CreateAuthProfile` | `POST /auth-profiles` |
| `HTMLReport` | `GET /reports/html/{scan}?locale&template` |
| `SARIFReport` | `GET /reports/sarif/{scan}?locale` |

Older servers:

| | 2.8 | 3.0 | 3.1 and newer |
| - | --- | --- | ------------- |
| Answer | `{"ok": true, "data": ...}` | payload | payload |
| Enums | upper case | lower case | lower case |
| Scan ID | number `id` | number `id` | `uuid` |
| Scan path | `/sites/{site}/scans/{id}` | `/sites/{site}/scans/{id}` | `/scans/{uuid}` |
| Reports | `<base>/reports/v1/{format}/{site}/{id}` | `/reports/{format}/{site}/{id}` | `/reports/{format}/{uuid}` |
| Auth profiles | `/authprofiles` | `/auth-profiles` | `/auth-profiles` |
| Next page | `hasNextPage` | `totalCount` > `currentPage` | `totalCount` > `currentPage` |

The kind of the server is taken from its answers: the wrapper means 2.x (`Client.Legacy`), a numeric scan ID means older than 3.1. The first call is always `Groups` or `Sites`, so it is known before anything is changed on the server.

## Initialization

`api.New` sends one unauthenticated `GET` to `--blackbox-url` (5 s to connect, 5 s to respond). A 4xx/5xx answer or a failed connection stops the target.

- Every API request has the header `Authorization: Basic <token>`; the token is sent as given.
- Redirects are not followed.
- Proxy variables (`HTTPS_PROXY` etc.) apply to all requests.
- `--ignore-ssl` turns off certificate verification.
- A failed connection is retried 5 times after 0, 0.5, 1, 2 and 4 s. Nothing else is retried, so a `POST` never runs twice.

## Data Flow Across Boundary

JSON both ways; reports are raw bytes. Only fields the tool uses are decoded; unknown fields are ignored. UUIDs from the user are normalized with `api.ParseUUID` before use.

## Error Propagation

| Error | When | `short_info` |
| ----- | ---- | ------------ |
| `*api.HTTPError` | status is not 2xx; `json` is the body if it is JSON | `BlackBox API call failed` |
| `*api.URLError` | bad server URL, connection or TLS failure | `Invalid BlackBox url or server connection failed` |
| any other | everything else | `BlackBox error` |

## Breaking Change Checklist

- Endpoint added or changed: update the table above and the fake servers in `internal/cli/cli_test.go` and `internal/cli/old_server_test.go`.
- Error type added: update `errorReport` in `internal/scan/report.go`.
