# How-to

[English version](how-to.md) · [README](../README.ru.md)

- [Подготовка GitLab](#подготовка-gitlab)
- [Скан после деплоя](#скан-после-деплоя)
- [Скан по расписанию в GitLab](#скан-по-расписанию-в-gitlab)
- [Порог качества](#порог-качества)
- [Не ждать окончания скана](#не-ждать-окончания-скана)
- [Скан через cron, без GitLab](#скан-через-cron-без-gitlab)
- [Скан сайта со входом](#скан-сайта-со-входом)
- [Несколько серверов BlackBox](#несколько-серверов-blackbox)
- [Обработка отчёта](#обработка-отчёта)
- [Частые проблемы](#частые-проблемы)

Скан атакует сайт: отправляет эксплойты, заполняет формы и нагружает сервер. Сканируйте только то, на что у вас есть разрешение, и лучше тестовый стенд, а не прод.

## Подготовка GitLab

1. Соберите образ и загрузите в registry, доступный вашим раннерам:

```shell
docker build -t registry.example.com/security/blackbox-ci:1 .
docker push registry.example.com/security/blackbox-ci:1
```

2. В **Settings → CI/CD → Variables** добавьте:

| Переменная | Значение |
| ---------- | -------- |
| `BLACKBOX_API_TOKEN` | токен API, включите **Masked**. С флагом **Protected** переменная видна только в защищённых ветках |
| `BLACKBOX_IMAGE` | `registry.example.com/security/blackbox-ci:1` |
| `BLACKBOX_URL` | ваш сервер; для `https://bbs.ptcloud.ru/` не нужна |
| `GROUP_UUID` | группа сайта; не нужна, если токену доступна одна пользовательская группа |

3. Добавьте в `.gitlab-ci.yml` общий шаблон, от него наследуются все джобы ниже:

```yaml
.blackbox:
  image:
    name: $BLACKBOX_IMAGE
    entrypoint: [""]
  timeout: 3h                         # скан может идти часами, лимит по умолчанию — 1 час
  resource_group: blackbox-staging    # не больше одного скана сайта одновременно
  variables:
    GIT_STRATEGY: none                # код для скана не нужен
    TARGET_URL: https://staging.example.com/
  before_script:
    - rm -rf reports && mkdir reports
  artifacts:
    when: always
    paths: [reports/]
    expire_in: 30 days
```

`timeout` джобы не может превышать лимит раннера, проверьте его в настройках раннера.

## Скан после деплоя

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

`--auto-create` при первом запуске добавит сайт в BlackBox. `--previous stop` остановит скан предыдущей версии, если он ещё идёт.

HTML-отчёт и `report.json` будут в артефактах джобы. Для другого формата добавьте `--report-template sarif`, `owasp`, `pcidss` и т. д.

## Скан по расписанию в GitLab

1. Добавьте джобу, которая запускается только по расписанию:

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

2. В **Build → Pipeline schedules** создайте расписание, например `0 1 * * *` — каждую ночь в 01:00. Чтобы просканировать другой сайт, задайте `TARGET_URL` в расписании: это значение важнее указанного в файле.

В этом же пайплайне запустятся и остальные джобы без `rules`. Если они не нужны, добавьте в их правила `- if: $CI_PIPELINE_SOURCE == "schedule"` с `when: never`.

Чтобы сканировать несколько сайтов подряд, храните их URL в файле в репозитории, уберите из джобы `TARGET_URL` и `GIT_STRATEGY` и используйте `--target-file targets.txt`. Увеличьте `timeout`: время всех сканов складывается.

## Порог качества

```yaml
dast:
  # ...
  script:
    - blackbox-ci --fail-under-score 5 --report-dir reports > reports/report.json
  allow_failure:
    exit_codes: 3    # низкая оценка — предупреждение; уберите, чтобы пайплайн падал
```

Оценка бывает от 1 (худшая) до 10. При низкой оценке код возврата `3`, при ошибке — `1`, поэтому джоба может реагировать на них по-разному. Начните с предупреждения, посмотрите на обычную оценку вашего сайта и потом сделайте проверку строгой.

## Не ждать окончания скана

Если пайплайн должен быть быстрым, запустите в нём скан, а результаты проверьте позже, например по расписанию:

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

Если последний скан ещё идёт, `dast-results` завершится с ошибкой: файл отчёта можно получить только после окончания. Без `--report-dir` команда выведет то, что уже найдено, со статусом `"scan_status":"in_progress"`.

## Скан через cron, без GitLab

1. Положите настройки в файл, доступный только владельцу (`chmod 600`):

```shell
# /etc/blackbox-ci.env, chmod 600
BLACKBOX_URL=https://bbs.ptcloud.ru/
BLACKBOX_API_TOKEN='...'
GROUP_UUID=ee2e5f90-c9ee-454e-a4db-123463d29851
```

2. Перечислите сайты в `/etc/blackbox-targets`, по одному URL в строке.

3. Создайте каталог `/var/lib/blackbox-ci` и скрипт:

```sh
#!/bin/sh
# /usr/local/bin/blackbox-scan
set -eu
conf=${BLACKBOX_CONF:-/etc}
dir=${BLACKBOX_DIR:-/var/lib/blackbox-ci}
set -a; . "$conf/blackbox-ci.env"; set +a

exec 9> "$dir/lock"
flock -n 9 || { echo "предыдущий скан ещё идёт"; exit 1; }

code=0
blackbox-ci --target-file "$conf/blackbox-targets" --previous wait --fail-under-score 5 \
    --report-dir "$dir" > "$dir/last.json" 2> "$dir/last.log" || code=$?

find "$dir" -name '*.html' -mtime +30 -delete    # отчёты хранятся 30 дней
case $code in
    0) ;;
    3) echo "низкая оценка, подробности: $dir/last.json" ;;
    *) echo "скан не удался"; grep ERROR "$dir/last.log" || cat "$dir/last.log" ;;
esac
exit $code
```

4. Добавьте его в `crontab -e` того же пользователя. Cron отправляет письмо, только если скрипт что-то вывел, то есть при низкой оценке или ошибке:

```
MAILTO=security@example.com
0 1 * * 6  /usr/local/bin/blackbox-scan
```

## Скан сайта со входом

Для регулярных сканов один раз создайте профиль аутентификации в интерфейсе BlackBox и передавайте его UUID:

```yaml
dast:
  # ...
  variables:
    AUTH_PROFILE: 22222222-3d56-46e6-9826-b53df8e0ff9f
```

`--auth-data` при каждом запуске создаёт на сервере новый профиль, поэтому больше подходит для разовых сканов:

```shell
export AUTH_PASSWORD='...'
blackbox-ci --target-url https://staging.example.com/ --auth-data auth.txt
```

Формат `auth.txt` описан в [README](../README.ru.md#аутентификация-на-сайте). Профиль остаётся в настройках сайта, убрать его можно через `--auth-profile RESET`.

## Несколько серверов BlackBox

Один запуск работает с одним сервером, поэтому сделайте по джобе на каждый. Версии серверов могут быть разными:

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
    IGNORE_SSL: "1"    # только если в сертификате нет имени сервера
  script:
    - blackbox-ci --report-dir reports > reports/report.json
```

В этом случае не задавайте `BLACKBOX_URL` и `BLACKBOX_API_TOKEN` в настройках проекта: они важнее переменных джобы.

## Обработка отчёта

По строке на сайт: оценка и число уязвимостей высокого уровня:

```shell
jq -r '(if type == "array" then . else [.] end)[]
    | "\(.target_url)  score=\(.score)  high=\([.vulns.issue_groups[]? | select(.severity == "high") | .vulns[]] | length)  \(.url)"' report.json
```

Получить уязвимости без исправленных и без отмеченных в интерфейсе BlackBox как ложные срабатывания:

```shell
blackbox-ci --target-url https://staging.example.com/ --results-only --vuln-status open > report.json
```

Результаты именно того скана, который вы запустили, даже если после него были другие:

```shell
blackbox-ci --target-url https://staging.example.com/ --no-wait > started.json
scan=$(jq -r '.url | split("/") | last' started.json)
# ...
blackbox-ci --target-url https://staging.example.com/ --scan-uuid "$scan" > report.json
```

В образе нет `jq`. В GitLab обрабатывайте `report.json` в отдельной джобе с образом, где он есть.

## Частые проблемы

| Сообщение | Что делать |
| --------- | ---------- |
| `SSL verification failed` | Свой CA: добавьте его файл переменной `SSL_CERT_FILE` типа **File**. Сертификат без имени сервера: используйте `--ignore-ssl`, а лучше поставьте на сервер нормальный сертификат |
| `HTTP 401` | Проверьте токен. Если он в **Protected**-переменной, ветка должна быть защищённой |
| `the group UUID for site is required` | Токену доступно несколько пользовательских групп или ни одной. Задайте `GROUP_UUID` |
| `the site with the URL specified was not found` | Добавьте `--auto-create` или проверьте, что `http`/`https` в URL те же, что в BlackBox |
| `the target is busy` | Уже идёт другой скан. Используйте `--previous wait` или `stop` |
| Джоба остановлена по таймауту или отменена | Скан в BlackBox продолжается. Заберите результаты позже через `--results-only` |
