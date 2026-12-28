# How-to

[Русская версия](how-to.ru.md) · [README](../README.md)

- [Prepare GitLab](#prepare-gitlab)
- [Scan after a deploy](#scan-after-a-deploy)
- [Scan on a GitLab schedule](#scan-on-a-gitlab-schedule)
- [Fail the pipeline on a low score](#fail-the-pipeline-on-a-low-score)
- [Do not wait for the scan](#do-not-wait-for-the-scan)
- [Scan with cron, without GitLab](#scan-with-cron-without-gitlab)
- [Scan a site that requires signing in](#scan-a-site-that-requires-signing-in)
- [Use several BlackBox servers](#use-several-blackbox-servers)
- [Process the report](#process-the-report)
- [Problems](#problems)

A scan attacks the site: it sends exploits, submits forms and loads the server. Scan only sites that you are allowed to, and prefer a staging copy to production.

## Prepare GitLab

1. Build the image and push it to a registry that your runners can use:

```shell
docker build -t registry.example.com/security/blackbox-ci:1 .
docker push registry.example.com/security/blackbox-ci:1
```

2. In **Settings → CI/CD → Variables** add:

| Variable | Value |
| -------- | ----- |
| `BLACKBOX_API_TOKEN` | API token, turn on **Masked**. A **Protected** variable works only on protected branches |
| `BLACKBOX_IMAGE` | `registry.example.com/security/blackbox-ci:1` |
| `BLACKBOX_URL` | your server; not needed for `https://bbs.ptcloud.ru/` |
| `GROUP_UUID` | group of the site; not needed if the token has access to one user group |

3. Add a common template to `.gitlab-ci.yml`. The jobs below extend it:

```yaml
.blackbox:
  image:
    name: $BLACKBOX_IMAGE
    entrypoint: [""]
  timeout: 3h                         # a scan may take hours, the default limit is 1 hour
  resource_group: blackbox-staging    # one scan of the site at a time
  variables:
    GIT_STRATEGY: none                # the code is not needed for the scan
    TARGET_URL: https://staging.example.com/
  before_script:
    - rm -rf reports && mkdir reports
  artifacts:
    when: always
    paths: [reports/]
    expire_in: 30 days
```

The `timeout` of a job cannot exceed the limit of the runner, check it in the runner settings.

## Scan after a deploy

```yaml
stages: [deploy, dast]

dast:
  extends: .blackbox
  stage: dast
  script:
    - blackbox-ci --auto-create --previous stop --report-dir reports > reports/report.json
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "push"
```

`--auto-create` adds the site to BlackBox at the first run. `--previous stop` stops the scan of the previous version if it is still running.

The HTML report and `report.json` are in the job artifacts. For another format add `--report-template sarif`, `owasp`, `pcidss` and so on.

## Scan on a GitLab schedule

1. Add a job that runs only on a schedule:

```yaml
dast-nightly:
  extends: .blackbox
  stage: dast
  timeout: 8h
  script:
    - blackbox-ci --previous wait --report-dir reports > reports/report.json
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

2. In **Build → Pipeline schedules** create a schedule, e.g. `0 1 * * *` for every night at 01:00. To scan another site, set `TARGET_URL` in the schedule: it wins over the value in the file.

Other jobs without `rules` run in this pipeline too. Add `- if: $CI_PIPELINE_SOURCE == "schedule"` with `when: never` to their rules if you do not need them.

To scan several sites one by one, keep their URLs in a file in the repository, remove `TARGET_URL` and `GIT_STRATEGY` from the job, and use `--target-file targets.txt`. Raise the `timeout`: the times of all scans add up.

## Fail the pipeline on a low score

```yaml
dast:
  # ...
  script:
    - blackbox-ci --fail-under-score 5 --report-dir reports > reports/report.json
  allow_failure:
    exit_codes: 3    # low score is a warning; remove to fail the pipeline
```

The score goes from 1 (worst) to 10. The exit code is `3` for a low score and `1` for an error, so the job can treat them differently. Start with the warning, see the usual score of your site and then make the check strict.

## Do not wait for the scan

When a pipeline must be fast, start the scan in it and check the results later, e.g. by a schedule:

```yaml
dast-start:
  extends: .blackbox
  stage: dast
  script:
    - blackbox-ci --auto-create --previous stop --no-wait > reports/report.json
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "push"

dast-results:
  extends: .blackbox
  stage: dast
  script:
    - blackbox-ci --results-only --fail-under-score 5 --report-dir reports > reports/report.json
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

If the last scan is still running, `dast-results` fails, because a report file can only be made after the end. Without `--report-dir` it prints what has been found so far, with `"scan_status":"in_progress"`.

## Scan with cron, without GitLab

1. Put the settings into a file that only the owner can read (`chmod 600`):

```shell
# /etc/blackbox-ci.env, chmod 600
BLACKBOX_URL=https://bbs.ptcloud.ru/
BLACKBOX_API_TOKEN='...'
GROUP_UUID=ee2e5f90-c9ee-454e-a4db-123463d29851
```

2. List the sites in `/etc/blackbox-targets`, one URL per line.

3. Create the directory `/var/lib/blackbox-ci` and the script:

```sh
#!/bin/sh
# /usr/local/bin/blackbox-scan
set -eu
conf=${BLACKBOX_CONF:-/etc}
dir=${BLACKBOX_DIR:-/var/lib/blackbox-ci}
set -a; . "$conf/blackbox-ci.env"; set +a

exec 9> "$dir/lock"
flock -n 9 || { echo "the previous scan is still running"; exit 1; }

code=0
blackbox-ci --target-file "$conf/blackbox-targets" --previous wait --fail-under-score 5 \
    --report-dir "$dir" > "$dir/last.json" 2> "$dir/last.log" || code=$?

find "$dir" -name '*.html' -mtime +30 -delete    # reports are kept for 30 days
case $code in
    0) ;;
    3) echo "low score, see $dir/last.json" ;;
    *) echo "scan failed"; grep ERROR "$dir/last.log" || cat "$dir/last.log" ;;
esac
exit $code
```

4. Add it to `crontab -e` of the same user. Cron sends an e-mail only if the script prints something, that is, on a low score or an error:

```
MAILTO=security@example.com
0 1 * * 6  /usr/local/bin/blackbox-scan
```

## Scan a site that requires signing in

For regular scans, create an authentication profile in the BlackBox UI once and pass its UUID:

```yaml
dast:
  # ...
  variables:
    AUTH_PROFILE: 22222222-3d56-46e6-9826-b53df8e0ff9f
```

`--auth-data` creates a new profile on the server at each run, so it is better for one-time scans:

```shell
export AUTH_PASSWORD='...'
blackbox-ci --target-url https://staging.example.com/ --auth-data auth.txt
```

The format of `auth.txt` is in the [README](../README.md#authentication-on-the-target). The profile stays in the site settings; `--auth-profile RESET` removes it.

## Use several BlackBox servers

One run works with one server, so make a job for each. The servers may have different versions:

```yaml
dast-cloud:
  extends: .blackbox
  stage: dast
  variables:
    BLACKBOX_URL: https://bbs.ptcloud.ru/
    BLACKBOX_API_TOKEN: $CLOUD_TOKEN
  script:
    - blackbox-ci --report-dir reports > reports/report.json

dast-onprem:
  extends: .blackbox
  stage: dast
  variables:
    BLACKBOX_URL: https://blackbox.example.com/
    BLACKBOX_API_TOKEN: $ONPREM_TOKEN
    IGNORE_SSL: "1"    # only if the certificate has no host name
  script:
    - blackbox-ci --report-dir reports > reports/report.json
```

Do not add `BLACKBOX_URL` and `BLACKBOX_API_TOKEN` in the project settings in this case: they win over the variables of the job.

## Process the report

One line per site, with the score and the number of high severity vulnerabilities:

```shell
jq -r '(if type == "array" then . else [.] end)[]
    | "\(.target_url)  score=\(.score)  high=\([.vulns.issue_groups[]? | select(.severity == "high") | .vulns[]] | length)  \(.url)"' report.json
```

Leave out fixed vulnerabilities and those marked as false positives in the BlackBox UI:

```shell
blackbox-ci --target-url https://staging.example.com/ --results-only --vuln-status open > report.json
```

Get the results of the scan that you started, even if there were newer ones:

```shell
blackbox-ci --target-url https://staging.example.com/ --no-wait > started.json
scan=$(jq -r '.url | split("/") | last' started.json)
# ...
blackbox-ci --target-url https://staging.example.com/ --scan-uuid "$scan" > report.json
```

There is no `jq` in the image. In GitLab, process `report.json` in a separate job with an image that has it.

## Problems

| Message | What to do |
| ------- | ---------- |
| `SSL verification failed` | Your own CA: add its file as a **File** variable `SSL_CERT_FILE`. A certificate without the host name: use `--ignore-ssl` or, better, install a proper certificate on the server |
| `HTTP 401` | Check the token. If it is in a **Protected** variable, the branch must be protected |
| `the group UUID for site is required` | The token has access to several user groups or to none. Set `GROUP_UUID` |
| `the site with the URL specified was not found` | Add `--auto-create`, or check that `http`/`https` in the URL is the same as in BlackBox |
| `the target is busy` | Another scan is running. Use `--previous wait` or `stop` |
| The job is stopped by timeout or cancelled | The scan goes on in BlackBox. Get its results later with `--results-only` |
