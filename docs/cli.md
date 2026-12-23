# CLI-справочник

Бинарь собирается как `izyan` (`go build -o izyan ./cmd/izyan`). Сабкоманды: `analyze`, `triage` (с подкомандой `triage bench`), `step`, `scan`, `eval`, `remediate`, `knowledge`.

## analyze — полный анализ одной advisory

```bash
izyan analyze --repo /src/product --vuln GO-2025-3595 [флаги]
```

Прогоняет весь конвейер ([`architecture.md`](architecture.md)) по одной уязвимости и
создаёт кейс в `--case-dir`.

Вход advisory — ровно один из:

| Флаг | Что делает |
|---|---|
| `--vuln <id>` | ID `GO-…`/`CVE-…`/`GHSA-…`; документ грузится из OSV API |
| `--vuln-file <path>` | локальный OSV JSON вместо API |
| `--ticket <path>` | тикет из трекера задач: generic JSON, выгрузка из Jira/GitLab/трекера, произвольный скопированный текст или `-` для stdin. Автоматически извлекает ID уязвимости, номер тикета, компонент, релиз, пакет и advisory |
| `--ticket-id <id>` | ключ тикета для выбора из списка/массива в ticket JSON |
| `--repo-map <path>` | путь к JSON-файлу маппинга компонентов/тикетов на локальные пути репозиториев (по умолчанию ищется `repos.json` в текущей директории) |
| `--llm-intake` | использовать LLM для извлечения идентификаторов и метаданных из неструктурированного текста тикета/сообщения (при `LLM_ENABLED=1`) |

Флаги продукта:

| Флаг | Что делает |
|---|---|
| `--repo <path>` | путь к Go-репозиторию продукта (обязателен, если не разрешён через `--ticket` и `--repo-map` / `repos.json`) |
| `--release <ver>` | релиз, ветка или тег продукта (или `--git-ref`); переопределяет релиз из тикета |
| `--checkout-release` | автоматически найти тег релиза и выполнить анализ в изолированном git worktree, не трогая рабочую директорию |
| `--goos`, `--goarch` | целевая платформа снапшота |
| `--build-tags <t1,t2>` | build tags при загрузке пакетов |
| `--binary <path>` | собранный бинарь релиза: `govulncheck -mode binary` + реальный toolchain и модули из встроенного build info |
| `--deploy-manifests <path>` | путь к каталогу, внешнему GitOps-репозиторию или архиву чарта (`.tgz`, `.tar.gz`, `.zip`) с манифестами развёртывания (Helm/K8s/Compose) с защитой от Zip Slip и автопоиском в `deploy/`, `helm/`, `deployments/` |
| `--perimeter <auto|cluster|public>` | контекст сетевого периметра развёртывания для разрешения вердикта (по умолчанию `auto`, выбирает кластер при наличии фактов изоляции) |
| `--release-go-version <ver>` | версия Go, которой собран релиз (из тикета/релиз-нот) — для `std`-advisory (по умолчанию извлекается из директивы `go` в `go.mod`) |

Ручные входы (обходят автоматику, полезны при отсутствии fix-commit):

| Флаг | Что делает |
|---|---|
| `--root-cause <pkg/path.Symbol>` | уязвимый символ вручную; повторяемый флаг |
| `--exploit-model <path>` | готовая модель условий эксплуатации JSON |
| `--non-locus-basis <sym:reason[:author]>` | экспертное исключение символа из сайтов дефекта (L = declared set − basis); повторяемый флаг |
| `--accept-locus-proposals` | автоматически применить проверенные машинные предложения (`ProposedNonLocus`) в модель анализа без ручного ввода `--non-locus-basis` (не модифицирует код продукта) |

### Входные форматы описания уязвимости

Анализатор может загружать описание уязвимости тремя путями:
1. **По идентификатору из базы OSV API** (`--vuln <id>`): автоматический сетевой запрос к `api.osv.dev` (Go Vulnerability Database);
2. **Из локального файла уязвимости OSV JSON** (`--vuln-file <path>`): офлайн-файл в открытом стандарте OSV;
3. **Из файла задачи/тикета трекера или произвольного текста** (`--ticket <path>`): структурированный JSON либо свободный текст из Jira/GitLab/чата/сканера.

#### 1. Локальный файл уязвимости OSV JSON (`--vuln-file <path>`)

Флаг `--vuln-file` загружает документ уязвимости из локального файла. Идентификатор уязвимости (`--vuln`) можно опустить — он автоматически считывается из поля `id` внутри файла.

Сценарии использования:
* **Air-gapped и изолированные контуры**: выполнение анализа в закрытых средах без выхода в интернет;
* **Приватные / unreleased / 0-day уязвимости**: проверка ещё не опубликованных отчётов безопасности и результатов внутреннего пентеста;
* **Воспроизводимый аудит**: фиксация точной версии advisory для детерминированного повторения в CI/CD без сетевых зависимостей.

Формат соответствует открытому стандарту **[OSV (Open Source Vulnerability Schema)](https://ossf.github.io/osv-schema/)**:

```json
{
  "schema_version": "1.3.1",
  "id": "GO-2026-6443",
  "modified": "2026-09-15T18:39:25Z",
  "published": "2026-09-15T18:39:25Z",
  "aliases": ["CVE-2026-84445", "GHSA-2v4p-qf9q-27wj"],
  "summary": "Server panic via missing authority or Host headers in google.golang.org/grpc",
  "details": "In google.golang.org/grpc, servers configured with xDS routing can panic when processing requests that lack both :authority and Host headers. The HTTP/2 transport layer accepted requests missing these headers, and the xDS server routing interceptor attempted to index the empty authority slice, causing an unhandled panic and terminating the server.",
  "affected": [
    {
      "package": {
        "name": "google.golang.org/grpc",
        "ecosystem": "Go"
      },
      "ranges": [
        {
          "type": "SEMVER",
          "events": [
            { "introduced": "0" },
            { "fixed": "1.82.2" },
            { "introduced": "1.83.0" },
            { "fixed": "1.83.2" }
          ]
        }
      ],
      "ecosystem_specific": {
        "imports": [
          {
            "path": "google.golang.org/grpc/internal/transport",
            "symbols": [
              "http2Server.HandleStreams",
              "http2Server.operateHeaders"
            ]
          },
          {
            "path": "google.golang.org/grpc/internal/xds/server",
            "symbols": [
              "RouteAndProcess"
            ]
          }
        ]
      }
    }
  ],
  "references": [
    { "type": "FIX", "url": "https://github.com/grpc/grpc-go/pull/9365" }
  ]
}
```

Примеры запуска:
```bash
# Идентификатор уязвимости читается автоматически из поля "id":
izyan analyze --repo /path/to/project --vuln-file ./advisory.json

# С явным указанием ID уязвимости (для валидации совпадения с документом):
izyan analyze --repo /path/to/project --vuln GO-2026-6443 --vuln-file ./advisory.json
```

#### 2. Структурированный файл задачи (`--ticket ticket.json`)

Позволяет описать задачу аудита в едином JSON-файле:

```json
{
  "id": "APP-538506",
  "vulnerability": "GO-2026-6443",
  "aliases": ["CVE-2026-84445"],
  "component": "api-gateway",
  "release": "v24.2.0",
  "module": "google.golang.org/grpc",
  "package": "google.golang.org/grpc/internal/transport",
  "fixed_versions": ["1.82.2"],
  "description": "DoS-уязвимость в gRPC сервере при пустых HTTP/2 authority-заголовках"
}
```

Если тикет содержит полный встроенный OSV-документ, его можно положить в поле `"osv"`:
```json
{
  "id": "APP-538506",
  "vulnerability": "GO-2026-6443",
  "component": "api-gateway",
  "release": "24.2",
  "osv": {
    "id": "GO-2026-6443",
    "affected": [
      {
        "package": { "name": "google.golang.org/grpc" },
        "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.82.2" }] }]
      }
    ]
  }
}
```

Пример запуска:
```bash
izyan analyze --repo /path/to/project --ticket ./ticket.json --checkout-release
```

### Интеграция с трекерами задач и произвольным текстом (`--ticket`)

Анализатор поддерживает автоматический умный импорт информации без необходимости вручную вычленять идентификаторы:

1. **Произвольный текст или буфер обмена (`--ticket -` или `--ticket file.txt`):**
   ```bash
   # Передача скопированного описания тикета через stdin:
   pbpaste | izyan analyze --ticket - --repo /path/to/project
   ```
   Анализатор автоматически находит:
   - Идентификаторы уязвимостей (`GO-…`, `CVE-…`, `GHSA-…`, `BDU:…`);
   - Номер тикета (`[A-Z]+-\d+`, например `APP-538506`, `APP-1234`, `APP-1001`);
   - Затронутую библиотеку/модуль и версию;
   - Название компонента и релиза.
   Номер тикета, компонент и релиз автоматически сохраняются в кейсе и выводятся в `report.md`, `report.en.md` и `report.json`.

2. **JSON-выгрузки трекеров (Jira, GitLab, Bugzilla, Redmine и др.):**
   ```bash
   izyan analyze --ticket ticket.json --repo /path/to/project
   ```
   Поддерживаются как плоские структуры JSON, так и вложенные конверты корпоративных трекеров (`unit` с полями `code`, `summary`, `descriptionPlain` и списком `attributes`), включая автоматическое извлечение обоснований триажа из полей `result_text` / `rationale`, идентификаторов уязвимостей и компонентов.
   Если JSON-файл содержит массив тикетов, можно выбрать нужный по ключу:
   ```bash
   izyan analyze --ticket tickets.json --ticket-id APP-1002
   ```

3. **Автоматический поиск репозитория по компоненту (`--repo-map` или `repos.json`):**
   Чтобы не передавать `--repo` каждый раз вручную, можно завести `repos.json` (или `.izyan-repos.json`) в текущей директории либо передать `--repo-map <path>`:
   ```json
   {
     "GATEWAY": "/srv/example.com/gateway",
     "CORE": "/srv/example.com/core",
     "APP-1001": "/srv/example.com/gateway"
   }
   ```
   Или в структурированном виде:
   ```json
   {
     "components": { "GATEWAY": "/srv/example.com/gateway" },
     "tickets":    { "APP-1001": "/srv/example.com/gateway" }
   }
   ```
   При запуске `izyan analyze --ticket ticket.json` анализатор автоматически сопоставит компонент или номер тикета с локальным репозиторием.

4. **Семантическое извлечение через LLM (`--llm-intake`):**
   Если текст тикета или сообщения из чата составлен в свободной форме (без стандартных меток или с нетривиальным контекстом), флаг `--llm-intake` (или включённый `LLM_ENABLED=1`) подключает языковую модель для извлечения информации.
   Строгий инвариант безопасности: извлечённые LLM данные проходят детерминистический шлюз проверки (anti-hallucination gate) — идентификатор уязвимости обязан присутствовать в исходном тексте, а пакет нормализуется по Go-стандартам.

5. **Безопасный чекаут версии в изолированный worktree (`--checkout-release`, `--release` / `--git-ref`):**
   Когда из тикета (или флага `--release <ver>`) известен релиз (например `24.2`, `v1.2.3`, `release/2026.1`), флаг `--checkout-release`:
   - Находит соответствующий git-тег или ветку в репозитории с нормализацией популярных соглашений (`v24.2`, `v24.2.0`, `release/24.2`, `rel-24.2`);
   - Разворачивает снапшот в изолированном временном `git worktree`, не трогая рабочую копию разработчика, незакоммиченные изменения и текущую ветку;
   - Если текущий `HEAD` чист и уже указывает на нужный коммит, анализ выполняется на месте без создания лишнего worktree;
   - По завершении анализа worktree гарантированно и чисто удаляется;
   - Запись о чекауте конкретного коммита релиза заносится в limitations и доказательную базу аудита.

<a id="triage"></a>
## triage — триаж одной уязвимости (5-шаговый конвейер `internal/harness`)

```bash
izyan triage --cve CVE-2023-48795 --repo /srv/example.com/product --out ./triage
```

Запускает полный 5-шаговый конвейер триажа (`intake → facts → investigate → verify → critic → report`) поверх `internal/harness` и пишет артефакты `input.json`, `facts.json`, `verdict.json`, `decision.md`, `openvex.json` (а при выполнении LLM-шагов также `analysis.json`, `transcript.jsonl`, `critic.json`).

Если детерминистическая стадия `facts` + `verify` доказывает `NOT_AFFECTED` (версия вне диапазона advisory, отсутствие модуля/пакета в графе сборки или `all_go`, бинарный `debug/buildinfo`, фикс в версии/коде, несовпадение `go_version` для stdlib), кейс закрывается на fast-path **без вызова LLM** и без требования LLM-кредов.

Спецификация конвейера: [`dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md`](dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md).

| Флаг | По умолчанию | Что делает |
|---|---|---|
| `--cve <id[,id…]>` / `--vuln <id>` | — | CVE/GHSA/GO-идентификаторы (для `--cve` — через запятую или пробел; 404 переводит к следующему); альтернатива — `--vuln-file` или `--input`/`--intake-cmd` |
| `--vuln-file <path>` | пусто | локальный OSV JSON вместо OSV API |
| `--osv-url <url>` | пусто | переопределение базового URL OSV API |
| `--input <file\|->` | пусто | канонический `triage-input` JSON (или `-` для stdin) |
| `--intake-cmd <cmd>` | пусто | внешний адаптер, выдающий `triage-input` JSON на stdout |
| `--artifact-resolver-cmd <cmd>` | пусто | внешний адаптер, разрешающий `binary_path` из `triage-input` JSON на stdin |
| `--repo <path>` | — | каталог снапшота продукта |
| `--commit <ref>` | пусто | ревизия снапшота (SHA, тег или ветка) |
| `--checkout-commit` | `false` | материализовать `--commit` в изолированном `git worktree` без изменения рабочей директории |
| `--ticket <file>` | пусто | текстовый контекст тикета (передаётся в `--intake-cmd` либо прикрепляется как ограниченный контекст) |
| `--context-file <path>` | авто `<repo>/.izyan/context.json` | JSON с контекстом продукта и развёртывания |
| `--component <name>` | пусто | имя компонента продукта |
| `--case-id <id>` | пусто | идентификатор кейса |
| `--go-version <1.N.P>` | пусто | релиз Go, которым собран продукт (выше `go.mod`, ниже бинаря из `--binary`/`--distribution`) |
| `--goos`, `--goarch`, `--build-tags` | пусто | целевая платформа и build tags |
| `--target-pkg <pattern>` | пусто | ограничение анализа целевыми Go-пакетами (повторяемый или через запятую) |
| `--binary <path>` | пусто | собранный Go-бинарь для `debug/buildinfo` и `govulncheck -mode binary` |
| `--distribution <path>` | пусто | Go-бинарь, каталог или ZIP поставки (включая вложенные архивы) |
| `--distributions-dir <dir>` | пусто | локальный каталог кэша дистрибутивов для `--artifact-url` |
| `--artifact-url <url>` | пусто | URL дистрибутива/артефакта |
| `--download-inputs` | `false` | разрешить HTTPS-скачивание отсутствующего ZIP дистрибутива из `--artifact-url` в `--distributions-dir` |
| `--out <dir>` | — (обязателен) | каталог выходных артефактов |
| `--model <name>` | `LLM_ANALYZE_MODEL` / `LLM_BUILD_MODEL` | переопределение модели LLM |
| `--llm-env <file>` | пусто (только окружение) | dotenv-файл с `LLM_*` |
| `--go-env <file>` | пусто (только окружение) | dotenv-файл с переменными Go-сборки (`GOPROXY`, `GOSUMDB`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) |
| `--reasoning-effort <value>` | пусто | gateway-specific reasoning effort (приоритет выше `LLM_REASONING_EFFORT`) |
| `--skill <path>` | встроенный | путь к пользовательскому `SKILL.md` системному промпту |
| `--max-steps <n>` | `12` | максимум шагов агентского исследования (Step 3) |
| `--max-repairs <n>` | `2` | максимум repair-итераций proof gate (Step 4) |
| `--critic` | `true` | запускать стерильного критика (Step 5) на `EXPLOITABLE` / `NEEDS_ENV_CONFIRMATION` и adversarial-аудит демотированного `not_exploitable` |
| `--timeout <duration>` | `20m` | общий дедлайн кейса |
| `--llm-timeout <duration>` | `10m` | отдельный таймаут агентского исследования (Step 3) |
| `--cache-dir <dir>` | `<out>/cache` | кэш advisory, govulncheck и модулей |
| `--download-modules` | `false` | разрешить `go mod download` в `<cache-dir>/gomod` для vendored `fixcheck`/`releasecheck` |
| `--mem-limit <size>` | `4GiB` | лимит памяти процесса с watchdog (`0` отключает) |
| `--skip-govulncheck` | `false` | пропустить запуск `govulncheck` |
| `--govulncheck-timeout <duration>` | `5m` | таймаут одного скана `govulncheck` |
| `--govulncheck-mem-limit <size>` | `4GiB` | жёсткий RSS-лимит процесса `govulncheck` (или `off`) |
| `--govulncheck-max-concurrent <n>` | `0` | одновременных сканов (`0`: `16GiB / mem-limit`, `-1`: без ограничения) |

### Источники версии Go и дистрибутива

Версия Go выбирается по приоритету: привязанный бинарь (`--binary` / `--distribution`) > `--go-version` > директивы `go`/`toolchain` в `go.mod`. При передаче `--distribution` или `--distributions-dir` (+ `--download-inputs` + `--artifact-url`) дистрибутив ищется локально, опционально скачивается по HTTPS и проверяется через `debug/buildinfo`; при отсутствии дистрибутива анализ честно продолжается по исходникам.

### Выходные артефакты `triage` и `step`

* `input.json` — нормализованный `TriageInput`;
* `facts.json` — детерминистические факты снапшота (`advisory`, `build_info`, `module_graph`, `govulncheck`, `all_go`, `precondition`, `typed_index`);
* `analysis.json` и `transcript.jsonl` — структурированное предложение и журнал инструментов Step 3 (создаются, если кейс не закрылся на детерминистическом fast-path);
* `verdict.json` — итоговый вердикт (`NOT_AFFECTED`, `NO_EXPLOIT_PATH_FOUND`, `EXPLOITABLE`, `UNKNOWN`, `NEEDS_ENV_CONFIRMATION`), статус доказательств, демоции proof gate и результат критика (`critic.json`);
* `decision.md` — карточка решения для человека;
* `openvex.json` — канонический документ **OpenVEX v0.2.0** (`not_affected` публикуется строго при детерминистическом доказательстве; LLM и критик сами по себе никогда не выдают `not_affected`).

## triage bench — параллельный прогон по задачам VEX-Bench

```bash
izyan triage bench --tasks /srv/example.com/vex-bench.jsonl \
  --repos-dir /srv/example.com/repos --out ./bench --workers 4
```

Прогоняет задачи VEX-Bench через `harness.ExecuteCase` в параллельном пуле воркеров (`--workers`, по умолчанию 4); ground truth в модель не попадает. Снапшот ищется как `<repos-dir>/<owner>/<repo>/<commit>` (или `<repos-dir>/<owner>/<repo>` с изолированным checkout коммита). Поддерживает те же флаги модели, окружения, кэша, дистрибутивов (`--distributions-dir`, `--download-inputs`), `--critic`, `--timeout`, `--llm-timeout`, `--mem-limit` (по умолчанию `8GiB`) и фильтр `--case <glob|substring>`.

Пишет по кейсам подкаталоги `<out>/<task_id>/`, построчный журнал `cases.jsonl` и агрегированные отчёты `metrics.json` и `metrics.md` (`cases`, `decided`, `correct`, `abstain`, `failed`, `false_safe`, `false_positive`, `det_closed`, `accuracy`, `decided_rate`, `safe_clear`, `exploitability_recall`). При срабатывании `--mem-limit` корректно прерывает прогон и сохраняет частичные метрики с пометкой `interrupted`.

## step — пошаговый отладочный конвейер триажа

```bash
izyan step intake      [--input <file|->] [--repo <path>] [--vuln <id>] --out <dir>
izyan step facts       (--input <file|-> | --repo <path> --vuln <id>) --out <dir>
izyan step investigate --facts <facts.json> --out <dir> [--llm-env <file>] [--model <id>]
izyan step verify      --facts <facts.json> [--analysis <analysis.json>] --out <dir>
izyan step critic      --facts <facts.json> --analysis <analysis.json> --verdict <verdict.json> --out <dir>
izyan step report      --facts <facts.json> --verdict <verdict.json> [--analysis <analysis.json>] --out <dir>
izyan step run         (--input <file|-> | --repo <path> --vuln <id>) --out <dir> [--checkout-commit] [--critic]
```

Позволяет выполнять и переигрывать каждый шаг конвейера `internal/harness` изолированно поверх JSON-артефактов (`input.json` → `facts.json` → `analysis.json` → `verdict.json` → `critic.json` → `decision.md` / `openvex.json`). `izyan step run` делегирует в тот же `harness.ExecuteCase`, что и `izyan triage`.

## scan — массовый прогон зависимостей

```bash
izyan scan --repo /src/product [--max-vulns 50]
```

Опрашивает OSV по всем зависимостям (`go list -m all`), дёшево
отсекает детерминистически-неаффектящие advisory и прогоняет выжившие
через полный пайплайн `analyze`. Сводка — `<case-dir>/scan.json`.

| Флаг | Что делает |
|---|---|
| `--max-vulns <n>` | потолок advisory для глубокого анализа (default 50) |

## remediate — исправление уязвимой зависимости

```bash
izyan remediate --repo /src/product --vuln GO-2025-3595 [--apply] [--run-tests] [--worktree /tmp/wt]
```

Без `--apply` — только план (минимальный `go get` до fixed-версии +
ожидаемый re-analyze). С `--apply` — реально мутирует `go.mod/go.sum`.

| Флаг | Что делает |
|---|---|
| `--apply` | применить фикс (`go get` + `go mod tidy`) |
| `--run-tests` | после фикса прогнать `go test ./...` до re-analyze |
| `--worktree <path>` | apply в `git worktree` — исходный checkout не трогается |

## eval — регрессионный корпус (для разработчиков)

```bash
izyan eval --corpus eval/corpus.json [--case <id|glob>] [-j <n>] [--clean] [--out report.md] [--json report.json] [--with-llm]
```

Прогоняет корпус кейсов через пайплайн, считает метрики
(`false_safe` — стоп-критерий, должен быть 0). Exit code 1 при любом
false-safe/expect-fail/claims-fail/error — пригоден для CI.
По умолчанию детерминистичен; `--with-llm` — opt-in замер LLM-варианта.
Флаг `--case <id|glob>` фильтрует кейсы (например `--case real-yaml*` или `--case real-yaml-const`), `-j <n>` задаёт размер параллельного пула воркеров (по умолчанию 4), `--clean` форсирует перегенерацию модулей в `.gen/`.
Пути в корпусе — относительно файла корпуса, `${VAR}` раскрывается
([`eval/README.md`](../eval/README.md)).

## knowledge — база знаний экосистемы

База знаний — таблицы семантики API экосистемы, по которым анализ
резолвит provenance и exposure (что такое база и почему она версиони-
руется — [`knowledge-base.md`](knowledge-base.md)). Встроенная база
embedded в бинарь и знает только публичные API: вызовы внутренних
библиотек продукта останутся `UNKNOWN`-provenance — их дописывают
расширением `--knowledge <file>` **без пересборки**.

```bash
izyan knowledge [--knowledge <path>]
```

Печатает эффективную базу в JSON — дефолты либо дефолты + расширение.
Дамп — шаблон для своего файла и валидатор: ошибки схемы/мержа
показываются до прогона анализа. Формат файла, поля и правила мержа —
в [`knowledge-base.md`](knowledge-base.md).

## Общие флаги legacy-контура

Флаги ниже действуют в `analyze`, `scan`, `eval` и `remediate`; `triage`
использует собственный набор из раздела выше.

| Флаг | Что делает |
|---|---|
| `--case-dir <path>` | каталог состояния кейсов (default `.izyan`) |
| `--lang <ru\|en>` | язык формирования отчётов и вывода CLI (default `ru`) |
| `--osv-url <url>` | альтернативный OSV API endpoint |
| `--cve-analysis <mode>` | режим автономного LLM CVE-исследования (`off`, `assist`, `verified`, default `off`) |
| `--strict-llm` | режим fail-fast: падать с ошибкой при сбое LLM, не переключаясь на детерминистику |
| `--deterministic-only` | выключить весь LLM-слой |
| `--mem-limit <size>` | лимит оперативной памяти процесса с watchdog (default `4GiB`) |
| `--allow-exec` | разрешить запуск кода репозитория (run_build/run_tests в доказательствах). Без флага exec-инструменты недоступны |
| `--knowledge <path>` | JSON-расширение базы знаний экосистемы — дописывает записи для API, которых нет во встроенной базе (внутренние библиотеки продукта). Формат, валидация и семантика мержа: [`knowledge-base.md`](knowledge-base.md). Дамп базы/шаблон: `izyan knowledge` |
| `--llm-env <path>` | файл с LLM-кредами; иначе `.env` в cwd или корне репо |

## LLM-конфигурация

LLM-слой включается только при `LLM_ENABLED` в truthy-значении
(`1`/`true`/`yes`/`on`) — иначе анализ идёт детерминистически. `triage`
не использует `LLM_ENABLED`: его модель обязательна и настраивается
разделом [`triage`](#triage--триаж-одной-уязвимости).
Переменные читаются из окружения или из dotenv-файла: явный `--llm-env
<path>`, иначе `.env` в cwd или в корне `--repo`. Значения из
dotenv **не переопределяют** уже выставленные переменные окружения.

Выбор backend'а: промпты анализатора — про уязвимости и эксплойт-
модели, поэтому провайдеры с safety-фильтрами (Gemini и подобные)
могут отвечать отказом — в отчёте это видно как `provider refusal
(content filter)` в limitation/findings. Рекомендуются self-hosted
модели за OpenAI-compatible gateway (локальный шлюз, ollama и
т.п.); отказ не ломает анализ — слой откатывается в детерминистику.

| Переменная | Что задаёт |
|---|---|
| `LLM_ENABLED` | `1`/`true`/`yes`/`on` — включает слой; иначе выключен |
| `LLM_BASE_URL` | endpoint LLM API (OpenAI-compatible) |
| `LLM_API_KEY` | ключ доступа |
| `LLM_ANALYZE_MODEL` | модель для root cause/review/gap-planner |
| `LLM_BUILD_MODEL` | модель для построения exploit-модели (default: `LLM_ANALYZE_MODEL`) |
| `LLM_MAX_TOKENS` | потолок токенов ответа (default 4000) |
| `LLM_TIMEOUT_SEC` | таймаут запроса (default 120) |
| `LLM_INSECURE_TLS` | `1`/`true` — отключить проверку TLS к endpoint'у |
| `LLM_BUILD_MAX_RETRIES` | retries JSON-repair для build-модели (default 0) |

Пример `.env`:

```dotenv
LLM_ENABLED=1
LLM_BASE_URL=https://llm.example.com/v1
LLM_API_KEY=sk-...
LLM_ANALYZE_MODEL=gpt-4o
LLM_BUILD_MODEL=gpt-4o
```

`.env*` файлы в `.gitignore` — не коммитятся.

## Прочие переменные окружения

| Переменная | Где используется |
|---|---|
| `${VAR}` внутри corpus JSON | `eval` раскрывает env в `repo`-путях (`VA_PRODUCT_REPO` для живого корпуса, см. [`eval/README.md`](../eval/README.md)) |
| `GOMODCACHE`, `GOPATH` | source-инструменты `read_source`/`search_source` допускают module cache как evidence-область |

## Что создаётся на выходе

`<case-dir>/<case-id>/`:

- `report.md` (RU) и `report.en.md` (EN) — короткий человекочитаемый
  отчёт, готовый для вставки в трекер: вердикт, суть уязвимости,
  применимость, подтверждённые факты, неопределённости, приоритет,
  рекомендация по исправлению, использование AI;
- `report.audit.md` и `report.audit.en.md` — технический аудит кейса:
  полные claims с evidence IDs, реестр доказательств, data flows,
  журнал инструментов, машинные гипотезы и полные limitations. Ссылка в
  конце human-отчёта указывает на audit-файл той же локали. Это другой
  артефакт, чем `--audit-dir` у `eval` (тот пишет отдельный
  review-пакет по signal-cleared кейсам, см.
  [`eval/README.md`](../eval/README.md));
- `report.json` — полный машиночитаемый снимок кейса (вердикт, claims с
  evidence, limitations, параметры triage);
- `tracker_comment.md` — готовый комментарий для трекера;
- `openvex.json`, `cyclonedx.json` — экспорты вердикта;
- сериализованный `AnalysisCase` — restartable состояние + аудит
  (`tool_executions`: tool, args, exit code, sha256 stdout/stderr).

## Ограничения и бюджеты

Встроенные потолки на прогон: ≤64 итераций workflow, ≤128 tool calls,
≤32 LLM calls, ≤256 чтений исходников, ≤2 repair-итераций. Исчерпание —
честный `INCONCLUSIVE`/`UNKNOWN` с limitation, а не тихий обрыв.

Exit codes: `0` — кейс завершён с вердиктом (включая INCONCLUSIVE);
не-ноль — инфраструктурный сбой пайплайна (`FAILED`); у `eval` — как
описано выше.
