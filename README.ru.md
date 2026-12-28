# blackbox-ci

[English version](README.md)

Консольный клиент [BlackBox](https://bbs.ptcloud.ru/). Запускает DAST-сканирование из CI/CD, выводит результаты в JSON и роняет джобу, если сайт недостаточно защищён.

- [How-to](docs/how-to.ru.md): GitLab CI, запуск по расписанию, порог качества, сканирование с аутентификацией
- [Спецификации](specs/INDEX.md): как утилита устроена внутри (на английском)

## Установка

Утилита — один бинарный файл без зависимостей. Для сборки нужен [Go](https://go.dev/) 1.23 или новее либо Docker:

```shell
make build                       # ./blackbox-ci для этой машины
make dist                        # dist/ для Linux, macOS и Windows
docker build -t blackbox-ci .    # образ для CI
```

## Поддерживаемые версии BlackBox

| Сервер | ID скана для `--scan-uuid` | Проверено на реальном сервере |
| ------ | -------------------------- | ----------------------------- |
| 3.1 и новее | UUID | результаты и отчёты |
| 3.0 | номер, например `12` | нет, только в тестах |
| 2.8 | номер, например `12` | результаты и отчёты |

Версия определяется автоматически. У облака и on-premise установок один и тот же API, отличаются только `BLACKBOX_URL` и токен.

## Быстрый старт

```shell
export BLACKBOX_URL=https://bbs.ptcloud.ru/
export BLACKBOX_API_TOKEN='<ваш токен API>'

blackbox-ci --target-url http://staging.example.com/ --auto-create --report-dir . > report.json
```

Команда ждёт окончания скана, это может занять час и больше. Файл отчёта сохраняется в текущий каталог.

Если токену доступно несколько пользовательских групп, выберите одну через `--group-uuid`.

## Опции

| Опция | Переменная | Значение |
| ----- | ---------- | -------- |
| `--blackbox-url` | `BLACKBOX_URL` | Сервер BlackBox, по умолчанию `https://bbs.ptcloud.ru/` |
| `--blackbox-api-token` | `BLACKBOX_API_TOKEN` | Токен API, обязателен |
| `--ignore-ssl` | `IGNORE_SSL` | Не проверять сертификат сервера |
| **Цель, ровно одна из трёх** | | |
| `--target-url` | `TARGET_URL` | URL цели |
| `--target-file` | `TARGET_FILE` | Файл с URL целей, по одному в строке; `-` читает stdin |
| `--target-uuid` | `TARGET_UUID` | UUID сайта |
| **Сайт** | | |
| `--group-uuid` | `GROUP_UUID` | Группа сайта |
| `--auto-create` | | Создать сайт, если в группе нет сайта с таким URL |
| `--scan-profile` | `SCAN_PROFILE` | UUID профиля сканирования |
| `--auth-profile` | `AUTH_PROFILE` | UUID профиля аутентификации; `RESET` — сканировать без неё |
| `--auth-data` | | Файл с данными для нового профиля аутентификации, `-` читает stdin; нельзя вместе с `--auth-profile` |
| `--api-schema` | `API_SCHEMA` | UUID схемы API; `RESET` — сканировать без неё |
| **Скан** | | |
| `--previous` | | Если цель уже сканируется: `fail` (по умолчанию) — ошибка, `wait` — дождаться, `stop` — остановить |
| `--no-wait` | | Не ждать окончания скана |
| `--results-only` | | Не сканировать, взять результаты последнего скана |
| `--scan-uuid`, `--scan-id` | | Не сканировать, взять результаты этого скана: UUID или номер, если сервер старше 3.1 |
| **Результат** | | |
| `--fail-under-score` | | Завершиться с кодом 3, если оценка ниже указанной, от 1 до 10 |
| `--vuln-status` | | Вывести только уязвимости с этими статусами, через запятую: `open`, `fixed`, `false_positive`; по умолчанию все |
| `--shared-link` | | Создать публичную ссылку на скан |
| `--report-dir` | | Каталог для файла отчёта; скан должен быть завершён, поэтому нельзя вместе с `--no-wait` |
| `--report-template` | | `html` (по умолчанию), `nist`, `oud4`, `owasp`, `owasp_mobile`, `pcidss`, `sarif`, `sans` |
| `--report-locale` | | Язык отчёта: `ru` (по умолчанию) или `en` |

- Опция важнее переменной окружения. Пустое значение означает «не задано».
- `--scan-profile`, `--auth-profile`, `--auth-data` и `--api-schema` меняют настройки сайта на сервере, и после скана они сохраняются.
- `--vuln-status` фильтрует только `vulns` в JSON-отчёте. Оценка, `--fail-under-score` и файл отчёта остаются такими, какими их отдаёт сервер. Статусы `fixed` и `false_positive` бывают только в `issue_groups`, в остальных группах всё считается `open`.

## Результаты

Отчёт в JSON выводится в `stdout`, журнал — в `stderr`. С `--target-file` отчёт — это массив, по одному элементу на цель.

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

| Поле | Значение |
| ---- | -------- |
| `scan_status` | `finished`, `stopped` или `in_progress` |
| `score` | оценка от 1 (худшая) до 10; `null`, если её ещё нет |
| `sharedLink` | ссылка для просмотра без учётной записи, с `--shared-link` |
| `report_path` | сохранённый файл отчёта, с `--report-dir` |
| `vulns` | `null` с `--no-wait` |
| `errors` | `null` или список из `short_info`, `message` и `json` с ответом сервера |

| Код возврата | Значение |
| ------------ | -------- |
| `0` | успех |
| `1` | ошибка скана или сервера, подробности в `errors` |
| `2` | неверные опции |
| `3` | оценка ниже `--fail-under-score` |

## Аутентификация на сайте

Файл для `--auth-data` состоит из строк `КЛЮЧ=ЗНАЧЕНИЕ`:

```
TYPE=htmlAutoForm
USERNAME=scanner
FORM_URL=http://staging.example.com/login/
SUCCESS_STRING=My profile
```

| `TYPE` | Обязательные ключи | Необязательные ключи |
| ------ | --- | --- |
| `httpBasic` | `USERNAME`, `PASSWORD` | `TEST_STRING` |
| `htmlAutoForm` | `USERNAME`, `PASSWORD`, `FORM_URL`, `SUCCESS_STRING` | `SUCCESS_URL` |
| `htmlFormBased` | `FORM_URL`, `FORM_X_PATH`, `USERNAME_FIELD`, `USERNAME`, `PASSWORD_FIELD`, `PASSWORD`, `REGEXP_OF_SUCCESS` | `SUBMIT_VALUE`, `SUCCESS_URL` |
| `rawCookie` | `COOKIES`, `SUCCESS_URL`, `REGEXP_OF_SUCCESS` | |
| `apiKey` | `PLACE`, `NAME`, `VALUE`, `SUCCESS_URL` | `SUCCESS_STRING` |
| `bearer` | `TOKEN`, `SUCCESS_URL` | `SUCCESS_STRING` |

- `FORM_X_PATH`, `USERNAME_FIELD`, `PASSWORD_FIELD`, `SUBMIT_VALUE`: XPath формы, ID её полей и кнопки отправки.
- `SUCCESS_URL`: страница, которая открывается после входа. `SUCCESS_STRING`, `TEST_STRING`, `REGEXP_OF_SUCCESS`: текст или регулярное выражение, по которому видно, что вход удался.
- `COOKIES`: куки через `;`.
- `PLACE`: `COOKIE`, `HEADER` или `QUERY`; `NAME`: имя куки, заголовка или параметра запроса.

Не храните секреты в файле: переменные `AUTH_PASSWORD`, `AUTH_TOKEN` и `AUTH_API_KEY_VALUE` заменяют ключи `PASSWORD`, `TOKEN` и `VALUE`. Задавайте только ту, что нужна для выбранного типа: лишний ключ — это ошибка.

## Сертификаты и прокси

- Сертификаты проверяются по системному хранилищу. В Linux другой файл CA задаётся через `SSL_CERT_FILE`.
- Если в сертификате нет имени сервера, как в стандартном сертификате on-premise установки, работать можно только с `--ignore-ssl`.
- Поддерживаются `HTTPS_PROXY`, `HTTP_PROXY` и `NO_PROXY`, в том числе `socks5://`.

## Переход с Python-версии

Замените `python main.py` на `blackbox-ci`. Опции, переменные окружения, поля отчёта и коды возврата прежние, кроме следующего:

- JSON выводится без пробелов после `:` и `,`, символы вне ASCII не экранируются.
- В `vulns` новое поле `trending_groups` того же формата, что и `issue_groups`. Раньше эти уязвимости не попадали в отчёт.
- `scan_status` для всех серверов в нижнем регистре. Скрипт для 2.8 выводил `FINISHED`.
- Пустое значение опции, например `--target-url ""`, означает «не задано». Раньше при пустом URL утилита завершалась с кодом `0` без сканирования.
- При поиске сайта по URL порт по умолчанию не учитывается, в том числе для `example.com:80`.
- Пустые строки в `--target-file` пропускаются, цели сканируются в порядке файла.
- Ошибки, которые раньше заканчивались traceback, например неверный UUID, теперь попадают в поле `errors` отчёта.
- Переменные прокси действуют на все запросы, а не только на первую проверку соединения.
- Сертификаты проверяются по системному хранилищу, а не по встроенному в Python-пакеты.

## Разработка

`make check` запускает тесты. Перед изменением поведения прочитайте [спецификации](specs/INDEX.md).

О проблемах сообщайте через issue. Условия использования BlackBox: [BlackBox License](https://bbs.ptcloud.ru/license), утилиты: [LICENSE](LICENSE).
