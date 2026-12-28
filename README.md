# blackbox-ci

[Русская версия](README.ru.md)

Command-line client for [BlackBox](https://bbs.ptcloud.ru/). It runs DAST scans from a CI/CD pipeline, prints the results as JSON and fails the job if the site is not secure enough.

- [How-to](docs/how-to.md): GitLab CI, scheduled scans, quality gate, scans with authentication
- [Specifications](specs/INDEX.md): how the tool works inside

## Installation

The tool is a single binary without dependencies. Building it requires [Go](https://go.dev/) 1.23 or above, or Docker:

```shell
make build                       # ./blackbox-ci for this machine
make dist                        # dist/ for Linux, macOS and Windows
docker build -t blackbox-ci .    # image for CI jobs
```

## Supported BlackBox versions

| Server | Scan ID for `--scan-uuid` | Checked on a real server |
| ------ | ------------------------- | ------------------------ |
| 3.1 and newer | UUID | results and reports |
| 3.0 | number, e.g. `12` | no, only in tests |
| 2.8 | number, e.g. `12` | results and reports |

The version is detected automatically. The cloud and on-premise installations have the same API and differ only in `BLACKBOX_URL` and the token.

## Quick start

```shell
export BLACKBOX_URL=https://bbs.ptcloud.ru/
export BLACKBOX_API_TOKEN='<your API token>'

blackbox-ci --target-url http://staging.example.com/ --auto-create --report-dir . > report.json
```

The command waits for the end of the scan, which may take an hour or more. The report file is saved to the current directory.

If the token has access to several user groups, choose one with `--group-uuid`.

## Options

```
Usage: blackbox-ci [OPTIONS]

Connection:
  --blackbox-url URL          BlackBox server [env BLACKBOX_URL]
                              (default "https://bbs.ptcloud.ru/")
  --blackbox-api-token TOKEN  API token, required [env BLACKBOX_API_TOKEN]
  --ignore-ssl                Skip verification of the server certificate [env IGNORE_SSL]

Target, exactly one of:
  --target-url URL            URL of the scan target [env TARGET_URL]
  --target-file FILE          File with target URLs, one per line, "-" for stdin
                              [env TARGET_FILE]
  --target-uuid UUID          UUID of the scan target [env TARGET_UUID]

Site:
  --group-uuid UUID           Group of the site [env GROUP_UUID]
  --auto-create               Create a site if the group has no site with the target URL
  --scan-profile UUID         Scan profile for the new scan [env SCAN_PROFILE]
  --auth-profile UUID|RESET   Authentication profile for the site, RESET to scan without
                              authentication. Not allowed with --auth-data [env AUTH_PROFILE]
  --auth-data FILE            File with authentication data, "-" for stdin. A new profile is
                              created from it and used for the scan. Keep secrets in env
                              variables: AUTH_PASSWORD, AUTH_TOKEN, AUTH_API_KEY_VALUE
  --api-schema UUID|RESET     API schema for the site, RESET to scan without it [env API_SCHEMA]

Scan:
  --previous wait|stop|fail   What to do if the target is being scanned (default "fail")
  --no-wait                   Do not wait until the scan is finished
  --results-only              Do not scan, get results of the last scan
  --scan-uuid, --scan-id ID   Do not scan, get results of this scan: UUID, or number on
                              servers older than 3.1

Result:
  --fail-under-score N        Exit with code 3 if the score is less than N, 1 to 10
  --vuln-status LIST          Print only vulnerabilities with these statuses, separated by
                              commas: open, fixed, false_positive (default all)
  --shared-link               Create a shared link to the scan
  --report-dir DIR            Save a report file to this directory. The scan must be over,
                              so it is not allowed with --no-wait
  --report-template NAME      html, nist, oud4, owasp, owasp_mobile, pcidss, sarif or sans
                              (default "html")
  --report-locale ru|en       Language of the report file (default "ru")

  --help                      Show this message

Exit codes: 0 success, 1 scan or server error, 2 wrong options, 3 low score.
```

- An option wins over its environment variable. An empty value means "not set".
- `--scan-profile`, `--auth-profile`, `--auth-data` and `--api-schema` change the settings of the site on the server, and they stay after the scan.
- `--vuln-status` filters only `vulns` in the JSON report. The score, `--fail-under-score` and the report file come from the server as they are. Only `issue_groups` can have fixed vulnerabilities and false positives; the other groups are always `open`.

## Results

The JSON report is printed to `stdout`, the log to `stderr`. With `--target-file` the report is an array with one item per target.

```json
{
    "target_url": "http://staging.example.com/",
    "target_uuid": "ccb7de77-ff51-464d-bf25-7ebcfe0403d6",
    "url": "https://bbs.ptcloud.ru/sites/ccb7de77-ff51-464d-bf25-7ebcfe0403d6/scans/d1b06ccb-3d56-46e6-9826-b53df8e0ff9f",
    "scan_status": "finished",
    "score": 1,
    "sharedLink": null,
    "report_path": "/reports/20230825_182339_staging_example_com.ru.html",
    "vulns": {
        "issue_groups": [
            {
                "severity": "high",
                "category": "insecure_design",
                "group_title": "fileupload",
                "vulns": [{"url": "http://staging.example.com/upload.php"}]
            }
        ],
        "error_page_groups": [
            {
                "group_title": "404",
                "category": "tech_info",
                "vulns": [{"url": "http://staging.example.com/cgi-bin/"}]
            }
        ],
        "cve_groups": [
            {
                "category": "cve",
                "group_title": "Apache 2.4.43",
                "vulns": [{"cve_id": "CVE-2021-26691", "vector": "(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)"}]
            }
        ],
        "trending_groups": []
    },
    "errors": null
}
```

| Field | Value |
| ----- | ----- |
| `scan_status` | `finished`, `stopped` or `in_progress` |
| `score` | from 1 (worst) to 10; `null` if not known yet |
| `sharedLink` | link for viewing without an account, with `--shared-link` |
| `report_path` | saved report file, with `--report-dir` |
| `vulns` | `null` with `--no-wait` |
| `errors` | `null` or a list of `short_info`, `message` and `json` with the server answer |

| Exit code | Meaning |
| --------- | ------- |
| `0` | success |
| `1` | scan or server error, see `errors` |
| `2` | wrong options |
| `3` | the score is below `--fail-under-score` |

## Authentication on the target

The file for `--auth-data` has `KEY=VALUE` lines:

```
TYPE=htmlAutoForm
USERNAME=scanner
FORM_URL=http://staging.example.com/login/
SUCCESS_STRING=My profile
```

| `TYPE` | Required keys | Optional keys |
| ------ | --- | --- |
| `httpBasic` | `USERNAME`, `PASSWORD` | `TEST_STRING` |
| `htmlAutoForm` | `USERNAME`, `PASSWORD`, `FORM_URL`, `SUCCESS_STRING` | `SUCCESS_URL` |
| `htmlFormBased` | `FORM_URL`, `FORM_X_PATH`, `USERNAME_FIELD`, `USERNAME`, `PASSWORD_FIELD`, `PASSWORD`, `REGEXP_OF_SUCCESS` | `SUBMIT_VALUE`, `SUCCESS_URL` |
| `rawCookie` | `COOKIES`, `SUCCESS_URL`, `REGEXP_OF_SUCCESS` | |
| `apiKey` | `PLACE`, `NAME`, `VALUE`, `SUCCESS_URL` | `SUCCESS_STRING` |
| `bearer` | `TOKEN`, `SUCCESS_URL` | `SUCCESS_STRING` |

- `FORM_X_PATH`, `USERNAME_FIELD`, `PASSWORD_FIELD`, `SUBMIT_VALUE`: XPath of the form, IDs of its fields and of the submit button.
- `SUCCESS_URL`: page that is opened after signing in. `SUCCESS_STRING`, `TEST_STRING`, `REGEXP_OF_SUCCESS`: text or regular expression that proves the sign-in.
- `COOKIES`: cookies separated by `;`.
- `PLACE`: `COOKIE`, `HEADER` or `QUERY`; `NAME`: name of the cookie, header or query parameter.

Keep secrets out of the file: the variables `AUTH_PASSWORD`, `AUTH_TOKEN` and `AUTH_API_KEY_VALUE` replace the keys `PASSWORD`, `TOKEN` and `VALUE`. Set only the one that the type needs, an extra key is an error.

## Certificates and proxy

- Certificates are verified with the system store. On Linux, `SSL_CERT_FILE` sets another CA file.
- A certificate without the server host name, like the default one of an on-premise installation, can only be used with `--ignore-ssl`.
- `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are supported, including `socks5://`.

## Migration from the Python version

Replace `python main.py` with `blackbox-ci`. Options, environment variables, report fields and exit codes are the same, except:

- The JSON report is printed without spaces after `:` and `,`, and non-ASCII characters are not escaped.
- `vulns` has a new field `trending_groups` in the same format as `issue_groups`. Earlier these vulnerabilities were left out.
- `scan_status` is in lower case for all servers. The script for 2.8 printed `FINISHED`.
- An empty option value, e.g. `--target-url ""`, means "not set". Earlier an empty target URL ended with exit code `0` without a scan.
- The default port is ignored when a site is searched by URL, also for `example.com:80`.
- Blank lines in `--target-file` are skipped, targets are scanned in the file order.
- Failures that ended with a traceback, e.g. a wrong UUID, are now in the `errors` field of the report.
- Proxy variables apply to all requests, not only to the first connection check.
- Certificates are verified with the system store and not with the one bundled with Python packages.

## Development

`make check` runs the tests. Read [specs](specs/INDEX.md) before changing the behavior.

To report a problem, create an issue. For BlackBox terms of use, see [BlackBox License](https://bbs.ptcloud.ru/license); for the tool, see [LICENSE](LICENSE).
