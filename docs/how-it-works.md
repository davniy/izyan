# Izyan: Архитектура, поток обработки и модель принятия решений

> **Единый справочный документ** для службы информационной безопасности (AppSec / Security Engineers), архитекторов, аудиторов и разработчиков.
>
> **Связанные документы:**
> - Журнал архитектурных решений (ADR), включая отменённые и заменённые подходы: [`dev/decisions/architecture-decisions.md`](dev/decisions/architecture-decisions.md)
> - CLI-флаги и форматы входных/выходных файлов: [`cli.md`](cli.md)
> - Детали детерминистического движка `analyze` и его подсистем: [`architecture.md`](architecture.md)
> - Регрессионный корпус и метрики качества: [`../eval/README.md`](../eval/README.md)

---

## 1. Назначение, главные инварианты и границы доверия

**Izyan** определяет применимость и эксплуатируемость известной уязвимости (`CVE-*` / `GO-*` / `GHSA-*`) в конкретном снапшоте Go-продукта (исходники и, при наличии, собранный бинарь/дистрибутив) и выпускает аудируемый вердикт в стандарте **OpenVEX v0.2.0** плюс готовую карточку решения для человека (`decision.md`).

### 1.1. Пять инвариантов, на которых держится доверие ИБ

1. **Презумпция опасности (`NO EVIDENCE != FALSE`).** Отсутствие найденного пути эксплуатации **не доказывает** его отсутствие. Если статический анализ упёрся в динамическую диспетчеризацию, неполный граф, внешнюю конфигурацию или сбой инструмента — кейс честно завершается статусом `under_investigation` (`UNKNOWN` или `NEEDS_ENV_CONFIRMATION`), а не «безопасно».
2. **Абсолютный запрет на LLM-выдачу `not_affected` (`false-safe = 0`).** Канонический OpenVEX-статус `not_affected` формируется **исключительно** детерминистическим Go-кодом на основании воспроизводимого компиляторного/AST/бинарного доказательства. Ни агент-исследователь, ни критик не имеют API или права выставить `not_affected`.
3. **Асимметрия доказательства.** Для положительного вывода (`affected`) достаточно подтвердить достижимый путь эксплуатации с дословными цитатами кода (с последующей проверкой стерильным критиком). Для отрицательного вывода (`not_affected`) требуется полное опровержение обязательного условия по всему графу сборки и проверка отсутствия обходных механизмов (Safety Gates).
4. **Прозрачная история демоций и ограничений.** Если агент предложил `not_exploitable`, а детерминированный Proof Gate или предохранитель отклонил это предложение — факт предложения, причина демоции, ошибки гейта и ограничения измерения сохраняются в `verdict.json` и `decision.md`. Неопределённость никогда не скрывается.
5. **Воспроизводимость без зависимости от чата.** Все решения привязаны к сериализованным артефактам (`input.json`, `facts.json`, `analysis.json`, `verdict.json`, `openvex.json`). Шаг вынесения вердикта (`verify`) можно повторить офлайн за миллисекунды без единого вызова LLM.

### 1.2. Почему одного `govulncheck` / SCA недостаточно

`govulncheck` используется как один из авторитетных детерминированных сенсоров, но сам по себе он не закрывает задачу AppSec-триажа:

| Ограничение стандартных SCA / `govulncheck` | Как решает Izyan |
|---|---|
| **Шум на неиспользуемом коде и транспорте.** Библиотека в `go.mod` или общий транспорт в call graph вызывает алерт даже при отсутствии дефектного пакета/режима (например, gRPC без xDS). | Детерминированная проверка `debug/buildinfo`, `all_go` (отсутствие пакета во всех build-тегах), `zero_product_refs`, верифицированный `api_precondition_not_used`. |
| **Не различает происхождение данных.** Вызов `yaml.Unmarshal(data, &cfg)` для `govulncheck` одинаково «достижим» для HTTP-запроса и для compile-time константы. | Детерминированный `all_constant_input` с обязательным `IngressInventory` (проверяет, нет ли скрытых внешних входов внутри самой зависимости) + инспекция call sites в коде продукта. |
| **Ловушка «пропущенной проверки» (missing-call).** Если дефект в том, что валидация (например, `MapClaims.VerifyAudience`) не вызвана, `govulncheck` видит 0 вызовов и молчит. | Предохранитель `MissingCall` (`DepInvocationState`): при 0 вызовах целевого метода и активных соседних методах того же типа-ресивера блокирует любое отрицательное закрытие. |
| **Падение/OOM на крупных CGO-монорепозиториях и stripped-бинарях.** `govulncheck` может упереться в память или выдать синтетический шум на stripped-бинаре. | Compile-free `all_go` AST-проверка (`<5с`, `<100MB`) запускается до `govulncheck`; binary-mode автоматически пропускается на stripped-бинарях; подпроцесс ограничен `GOMEMLIMIT` + RSS-cap. |
| **Нет границы среды развёртывания.** Код достижим, но эксплуатация зависит от сети/флагов/ОС. | Выделенный статус `NEEDS_ENV_CONFIRMATION` с **одним конкретным да/нет вопросом** оператору вместо ручного разбора всей кодовой базы. |

### 1.3. Честные границы гарантий (где `false-safe = 0` имеет оговорки)

Инвариант `false-safe = 0` гарантируется в пределах статически наблюдаемой модели Go и данных advisory. Анализатор **не гарантирует** обнаружение пути эксплуатации при:

* неполноте самой базы уязвимостей (`AffectedSymbols` / `AffectedPackages` в OSV имеют полноту `KNOWN_ONLY` — если уязвимый пакет не перечислен в advisory, фальсификатор опирается только на объявленное множество);
* недетектируемых runtime-обходах (`unsafe`-преобразования указателей, произвольный `reflect` вне поддерживаемых маркеров, вызов через CGO из C-кода);
* несоответствии переданного снапшота реальному релизному артефакту (если `--distribution`/`--binary` не передан и ревизия исходников расходится с продакшеном — при переданном бинаре это ловится проверкой `ConfirmSourceAgainstBinary`);
* ложных операторских утверждениях в `.izyan/context.json` (контекст среды считается декларацией оператора и **не может** сам выдать OpenVEX `not_affected`, но влияет на `GOOS`-скоупинг при явном `target_os` и рассуждения агента/критика).

---

## 2. Карта двух контуров в репозитории

Чтобы не возникало путаницы при чтении репозитория, в `izyan` сосуществуют ровно **два** чётко разделённых контура (предыдущий третий контур — `internal/triage` / lean-checklist — полностью удалён, см. [ADR-014](dev/decisions/architecture-decisions.md#adr-014-удаление-lean-triage-чеклист-контура-internaltriage)):

| Контур | Команды CLI | Пакеты | Назначение и статус |
|---|---|---|---|
| **Основной конвейер триажа** | `izyan triage`, `izyan triage bench`, `izyan step <intake\|facts\|investigate\|verify\|critic\|report\|run>` | `internal/harness` (+ переиспользование `affected`, `goanalysis`, `vulnerability`, `repository`) | **Рекомендуемый контур для AppSec, CI и батч-триажа.** Линейный 5-шаговый конвейер: детерминированный Fast-Path → опциональный LLM-агент → детерминированный Proof Gate → стерильный критик → OpenVEX v0.2.0. |
| **Детерминистический глубокий анализатор** | `izyan analyze`, `izyan eval`, `izyan scan`, `izyan remediate`, `izyan knowledge` | `internal/states`, `internal/evaluator`, `internal/exploit`, `internal/rootcause`, `internal/exposure`, `internal/risk`, `internal/report` | Стейт-машина глубокого моделирования условий эксплуатации (`ExploitModel`, `DefectLocus`, `EvidenceGraph`, регрессионный корпус `eval/corpus-real.json` на 38 кейсов). |

Далее в этом документе подробно описан **основной 5-шаговый конвейер триажа (`izyan triage` / `izyan step`)**. Внутренняя стейт-машина контура `analyze` задокументирована в [`architecture.md`](architecture.md).

---

## 3. Сквозной поток обработки (`izyan triage` / `izyan step`)

Каждый запуск проходит 5 изолированных, сериализуемых шагов. На границе каждого шага на диск пишется JSON-артефакт, поэтому любой этап можно проверить, повторить и отладить отдельно (`izyan step facts`, `izyan step verify` и т.д.).

```mermaid
flowchart TD
    In["Вход: CLI / --input / --intake-cmd / .izyan/context.json"] --> S1["Step 1: INTAKE\nНормализация TriageInput\nОпц. изолированный git worktree"]
    S1 -->|"input.json"| S2["Step 2: FACTS и FAST-PATH\nТолько Go, 0 вызовов LLM\nOSV + vuln.go.dev | buildinfo | go list\nvendor fixcheck/releasecheck | all_go AST\ngovulncheck | typed goanalysis | Safety Guards"]

    S2 -->|"facts.json"| FP{"Детерминированный\nFast-Path закрыл кейс?"}
    FP -->|"Да (NOT_AFFECTED /\nNO_EXPLOIT_PATH_FOUND)"| S4["Step 4: VERIFY и PROOF GATE\nТолько Go, 0 вызовов LLM\nReplay EvidenceLedger\nПроверка Safety Guards\nТаблица истинности"]
    FP -->|"Нет (кейс открыт)"| S3["Step 3: INVESTIGATE\nОграниченный LLM-агент\n4 read-only тула + RedactSecrets\nAppend-only, max 12 шагов\nEvidenceLedger + Repair (max 2)"]

    S3 -->|"analysis.json +\ntranscript.jsonl"| S4

    S4 -->|"verdict.json"| CritGate{"Нужен Step 5 Critic?\nEXPLOITABLE |\nNEEDS_ENV_CONFIRMATION |\nдемотированный not_exploitable"}
    CritGate -->|"Нет (детерминированное\nзакрытие или жёсткий guard)"| Rep["Step 5b: REPORT\nverdict.json\ndecision.md\nopenvex.json (v0.2.0)"]
    CritGate -->|"Да (--critic=true)"| S5["Step 5a: STERILE CRITIC\n1 вызов LLM без истории чата\nStandard или Adversarial Negative\nНикогда не выдаёт not_affected"]
    S5 --> Rep
```

---

## 4. Подробное описание каждого шага

### Step 1: `intake` — Нормализация входа и изоляция снапшота

**Код:** [`internal/harness/intake.go`](../internal/harness/intake.go), [`internal/harness/run.go`](../internal/harness/run.go)  
**Артефакт:** `input.json` (`schema_version: "triage-input/v1"`)

1. **Каноническая схема `TriageInput`:** объединяет данные из `--input <file|->`, внешнего адаптера `--intake-cmd` (для интеграции с любым корпоративным трекером вне open-source ядра), файла контекста продукта (`--context-file` или автообнаруженного `<repo>/.izyan/context.json`) и явных CLI-флагов (CLI-флаги имеют наивысший приоритет).
2. **Опциональный резолвер артефакта (`--artifact-resolver-cmd`):** если не передан локальный `--binary`/`--distribution`, внешний адаптер может вернуть путь к локальному бинарю по `TriageInput` JSON.
3. **Изолированный чекаут (`--checkout-commit`):** если указан `--commit` (SHA, тег или ветка) и `--checkout-commit`, анализатор разрешает ref (`repository.ResolveRef`) и создаёт временный `git worktree` (`repository.NewWorktree`). Рабочая копия разработчика не мутируется, временный worktree гарантированно удаляется по завершении.
4. **Ограничение недоверенного текста:** поле `ContextNote` (текст тикета) обрезается до 2 000 байт и очищается от секретов (`RedactSecrets`).

---

### Step 2: `facts` — Детерминированные измерения и Fast-Path (0 вызовов LLM)

**Код:** [`internal/harness/facts.go`](../internal/harness/facts.go), [`internal/harness/binary.go`](../internal/harness/binary.go), [`internal/harness/dist_fetch.go`](../internal/harness/dist_fetch.go), [`internal/harness/source_confirm.go`](../internal/harness/source_confirm.go), [`internal/harness/vendor_compare.go`](../internal/harness/vendor_compare.go), [`internal/harness/allgo_ast.go`](../internal/harness/allgo_ast.go), [`internal/harness/scope.go`](../internal/harness/scope.go), [`internal/harness/cache.go`](../internal/harness/cache.go)  
**Артефакт:** `facts.json` (`schema_version: "triage-facts/v1"`)

Этот шаг полностью детерминирован и не обращается к LLM. Проверки выполняются от самых дешёвых и надёжных к более тяжёлым; при первом **математически строгом** закрытии кейса шаг завершается и помечает `FastPathVerdict` (Step 3 и Step 5 пропускаются, 0 токенов LLM):

#### 2.1. Загрузка и обогащение Advisory
* Поддерживаются `--vuln` / `--cve` (`GO-*`, `CVE-*`, `GHSA-*`) и офлайн `--vuln-file` (OSV JSON).
* Для сетевых запросов используется OSV API (`api.osv.dev`) с автоматическим fallback на `vuln.go.dev` для `GO-*` при сбое OSV и обогащением `GO-*` записей деталями из связанных `GHSA-*`/`CVE-*` алиасов (`internal/vulnerability`). Результаты кэшируются в `<cache-dir>/advisory/`.

#### 2.2. Дистрибутив, бинарь и проверка соответствия исходникам
* При наличии `--distribution`, `--binary` или `--artifact-url` (поиск в `--distributions-dir` и опциональная HTTPS-загрузка при `--download-inputs`) извлекаются все Go-бинари через стандартный `debug/buildinfo` (включая вложенные ZIP-архивы с лимитами: глубина ≤ 6, ≤ 25 000 записей, ≤ 4 GiB суммарно, ≤ 512 MiB на файл, пропуск Java-архивов `.jar`/`.war`).
* **Нефатальный source-only fallback:** если дистрибутив не передан или недоступен/не скачался, это фиксируется в `facts.Limitations`, а анализ продолжается по исходному коду — тикет никогда не «теряется» из-за отсутствия архива.
* **Приоритет версии Go и платформы:** измеренный бинарь (`debug/buildinfo`: `GoVersion`, `GOOS`, `GOARCH`, `BuildTags`, `CGO_ENABLED`) > явный `--go-version`/`--goos`/`--goarch` > `.izyan/context.json` (`target_os`) > директива `go` в `go.mod` (только как нижняя граница, см. §5.6).
* **Верификация бинарь ↔ исходники (`ConfirmSourceAgainstBinary`):** без вызова компилятора сверяет имя главного модуля, `MainPath` и версии всех зависимостей из `debug/buildinfo` против `vendor/modules.txt` или `go.mod`. При несоответствии модуля (`ErrSourceModuleMismatch`) бинарный fast-path блокируется, чтобы чужой бинарь не мог дать ложный `NOT_AFFECTED`.

#### 2.3. Цепочка детерминированных Fast-Path закрытий (строго по порядку)

| Порядок | Основание (`ClosureBasis`) | Внутренний вердикт → OpenVEX | Что именно доказывается |
|---|---|---|---|
| **1** | `binary_module_absent` | `NOT_AFFECTED` → `not_affected` (`component_not_present`) | Все подходящие бинари поставки инспектированы полностью (`Truncated=false`), привязка к модулю подтверждена, и ни один из затронутых сторонних модулей advisory не слинкован в `debug/buildinfo.Deps` (мгновенно отсекает test-only зависимости вроде `testcontainers`). |
| **2** | `affected_chain` | `NOT_AFFECTED` → `not_affected` (`component_not_present` / `vulnerable_code_not_present`) | `go list -m` + semver-диапазон OSV + `go list -deps` доказывают: модуль отсутствует, либо версия вне диапазона, либо пакет не входит в сборку, либо исключён `GOOS`/`GOARCH`. **Защита для `vendor/` (`releasecheck`):** если версия выглядит исправленной, но файлы в `vendor/` отличаются от опубликованного релиза (локальный форк), fast-path блокируется! Защита для генераторов кода: при `CodeGenerator=true` отсутствие пакета в графе **не закрывает** кейс. |
| **3** | `vendor_fix_identical` | `NOT_AFFECTED` → `not_affected` (`vulnerable_code_not_present`) | `fixcheck`: для vendored-репозитория с уязвимой версией (например, псевдоверсия или cherry-pick патча) каждый не-тестовый `.go`-файл каждого затронутого пакета в `vendor/` **байт-в-байт совпадает** с опубликованным исправленным релизом (и нет лишних/отсутствующих файлов). |
| **4a** | `all_go_package_absent` | `NOT_AFFECTED` → `not_affected` (`vulnerable_code_not_present`) | Compile-free `go list -e -deps` (`CGO_ENABLED=1`) + AST-обход **всех** не-тестовых `.go`-файлов репозитория (все build-теги и `IgnoredGoFiles`, плюс раскрытие vendored-импортов): ни один затронутый пакет не импортируется нигде; `plugin` и `//go:linkname` отсутствуют; генератор-ветов нет. |
| **4b** | `all_go_os_excluded` | `NOT_AFFECTED` → `not_affected` (`vulnerable_code_not_present`) | Только при **явно закреплённом** `GOOS` (`--goos`, бинарь или `context.target_os`): 100% объявленных уязвимых символов отсутствуют в компилируемых файлах и находятся исключительно в `IgnoredGoFiles` другой ОС (и нет `.s`-файлов). |
| **4c** | `all_go_ast_unreferenced` | `NO_EXPLOIT_PATH_FOUND` → `not_affected` (`vulnerable_code_not_in_execute_path`) | Внутри каждого слинкованного уязвимого пакета обратная AST-достижимость доказывает, что все уязвимые символы достижимы **только** через экспортированные пакетные функции (0 `init`, 0 пакетных `var`, 0 экспортированных методов типов, 0 asm/cgo/linkname/reflect), и **ни один** прямой импортёр во всём графе (включая `IgnoredGoFiles` и build-теги) не ссылается на них (и нет dot-импортов). |
| **5** | `zero_product_refs` | `NO_EXPLOIT_PATH_FOUND` → `not_affected` (`vulnerable_code_not_in_execute_path`) | После `govulncheck` и типизированного `goanalysis.Index`: 0 ссылок в продукте, `govulncheck` не нашёл call path (и покрывает advisory при наличии неэкспортированных/`internal` символов), 0 живых вызовов внутри зависимостей (`DepCallersUnbounded=false`), 0 динамических маркеров, 0 `MissingCall` и 0 `CodeGenerator`. |
| **6** | `all_constant_input` | `NO_EXPLOIT_PATH_FOUND` → `not_affected` (`vulnerable_code_cannot_be_controlled_by_adversary`) | Только для сторонних модулей (никогда для `stdlib`): все прямые вызовы передают compile-time константу / сгенерированный ввод (8 хопов provenance) **и** `IngressInventory` подтверждает отсутствие скрытых внешних входов внутри зависимости (например, HTTP-редиректа `X-Terraform-Get`), при 0 `MissingCall`/`DynamicEscape`/`CodeGenerator`. |

#### 2.4. `govulncheck` и scoped-анализ
* Если бинарь один, соответствует исходникам, не stripped (`Stripped=false`) и совпадает по версии зависимости — используется быстрый `govulncheck -mode=binary` (кэш на диске ключуется по SHA-256 бинаря, TTL 24ч).
* Если бинарь **stripped** (нет таблицы символов) — binary-mode намеренно пропускается, чтобы избежать ложных однофреймовых находок; запускается source-mode.
* В source-mode область скана сужается до `--target-pkg` или `MainPath` бинаря (если однозначен), иначе `./...` с fallback на обнаруженные `DiscoverMainPackages`. Параллелизм ограничен семафором по бюджету памяти (`16GiB / --govulncheck-mem-limit`), одноимённые сканы дедуплицируются через in-process singleflight.
* Граничные точки вызова в продукте (ближайший к уязвимой зависимости продуктовый фрейм + прямые ссылки `goanalysis` + AST call sites) записываются в `facts.CallSites` (до 12 обязательных точек) и передаются агенту в Step 3.

---

### Step 3: `investigate` — Ограниченный агентский цикл (LLM)

**Код:** [`internal/harness/loop.go`](../internal/harness/loop.go), [`internal/harness/tools.go`](../internal/harness/tools.go), [`internal/harness/ledger.go`](../internal/harness/ledger.go), [`internal/harness/prompt.go`](../internal/harness/prompt.go), [`internal/harness/client.go`](../internal/harness/client.go)  
**Артефакты:** `analysis.json`, `transcript.jsonl`

Запускается **только** если Step 2 не закрыл кейс детерминированно.

1. **4 универсальных read-only инструмента (нативный OpenAI `tool_calls` + `parallel_tool_calls: true`):**
   * `list_files` — обзор дерева файлов (исключая `.git`, `vendor`, `node_modules`; до 200 путей).
   * `grep` — поиск по Go-регулярному выражению с контекстом 0–3 строки (до 40 совпадений / 16 КБ).
   * `read_file` — чтение окна строк с нумерацией (default 150, max 250 строк / 32 КБ), фиксирует `ReadRange{File, StartLine, EndLine}` в `EvidenceLedger`.
   * `submit_analysis` — единственный способ завершить расследование (строгая JSON-схема с `assessment`, `summary`, `entrypoint`, `input_origin`, `mitigation_or_gate`, `external_question`, опциональным `precondition_api` + `precondition_advisory_quote` и массивом `citations`).
2. **Контейнеризация и безопасность данных:**
   * Каждый путь проходит `resolveContained` + `filepath.EvalSymlinks` — выход за пределы `repoRoot` невозможен.
   * Вывод каждого инструмента проходит `RedactSecrets` (маскирует PEM-ключи, `Bearer`-токены, `ghp_`/`AKIA`/`sk-`, пароли/секреты в присваиваниях и userinfo в URL) **до** записи в ledger и отправки в LLM.
   * Внешние тексты обрамляются тегами `<advisory>`, `<untrusted_context>`, `<tool_output>` с инструкцией трактовать их исключительно как недоверенные данные.
3. **Append-only контекст и предсказуемые бюджеты:**
   * История сообщений никогда не переписывается (100% сохранение prefix KV-кэша на шлюзе).
   * Лимиты: `--max-steps 12`, `--max-repairs 2`, потолок `max_tokens <= 8192`, резерв завершения `wrapUpReserve` (120с до дедлайна принудительно переводит ход в `tool_choice: submit_analysis`, чтобы не терять собранные доказательства).
4. **EvidenceLedger и inline Proof Gate (внутри цикла):**
   * Каждый вызов инструмента получает монотонный `ev-1`, `ev-2`, ...
   * При вызове `submit_analysis` Go-код проверяет: валидность `ev_id`, дословное совпадение каждой цитаты (≥ 6 символов, с учётом снятия номеров строк) с `RawOutput`, отсутствие `Tainted` для `not_exploitable`, наличие `external_question` для `needs_env_confirmation` и **Call-Site Accounting** (все зарегистрированные `facts.CallSites` должны быть прочитаны через `read_file`; для >8 шаблонных call sites экзистенциальные вердикты `exploitable`/`needs_env_confirmation` требуют минимум 1 прочитанный сайт, а `not_exploitable` **всегда** требует 100% покрытия).
   * При нарушении вызов отклоняется как ответ инструмента с точным списком ошибок (до `--max-repairs` попыток).

---

### Step 4: `verify` — Детерминированный Proof Gate и таблица истинности (0 вызовов LLM)

**Код:** [`internal/harness/verify.go`](../internal/harness/verify.go), [`internal/harness/precondition.go`](../internal/harness/precondition.go)  
**Артефакт:** `verdict.json` (`schema_version: "triage-verdict/v1"`)

Выполняет **независимый replay** `EvidenceLedger` по `analysis.Observations` (не доверяя тому, что произошло в цикле Step 3) и применяет строгую детерминированную таблицу истинности:

#### 4.1. Верификация `api_precondition_not_used` (единственный путь от предложения агента к детерминированному закрытию)

Если агент предложил `not_exploitable` и указал `precondition_api` + `precondition_advisory_quote`, Go-код запускает `VerifyPreconditionNotUsed`:
1. Безусловная блокировка, если активен любой из предохранителей `MissingCall`, `DynamicEscape`, `CodeGenerator`.
2. Дословная проверка `precondition_advisory_quote` (≥ 12 символов) в тексте `Advisory.Summary`/`Details`, обязательное упоминание API и **отклонение неисключительных формулировок** (`such as`, `for example`, `e.g.`, `including`, `among others`, `or custom`, `or similar`).
3. Разрешение цели в один из двух допустимых видов: подпакет внутри затронутого модуля **или** экспортированная пакетная функция/конструктор (`decl.Recv == nil`). **Методы на типах строго запрещены** (защита от missing-call ложных закрытий).
4. Проверка отсутствия по всему скомпилированному графу (`loadCompleteGoListGraph` + `scanRootModuleAllGo` по всем build-тегам + `IgnoredGoFiles` + `vendor/` + запрет `plugin`/`//go:linkname`), либо (если пакет в графе) 0 ссылок на экспортированную функцию у всех прямых импортёров (compile-free AST + fallback на typed `goanalysis.Index` с `DepInvocationState`).

Только если все 4 пункта пройдены Go-кодом, выставляется `NO_EXPLOIT_PATH_FOUND` (`ClosureBasis: "api_precondition_not_used"`, `DeterministicClosure: true`).

#### 4.2. Полная таблица принятия решений (Step 4)

| Условие входа | Итоговый `FinalVerdict` | OpenVEX `status` (`justification`) | `DeterministicClosure` | Примечание |
|---|---|---|---|---|
| Step 2 `FastPathVerdict == NOT_AFFECTED` | `NOT_AFFECTED` | `not_affected` (`component_not_present` / `vulnerable_code_not_present`) | `true` | Step 3 и Step 5 не запускаются |
| Step 2 детерминированный фальсификатор (`all_go_ast_unreferenced`, `zero_product_refs`, `all_constant_input`) | `NO_EXPLOIT_PATH_FOUND` | `not_affected` (`vulnerable_code_not_in_execute_path` / `vulnerable_code_cannot_be_controlled_by_adversary`) | `true` | Заблокировано при любом из `MissingCall`/`DynamicEscape`/`CodeGenerator` |
| Step 3 не сдан или провалил replay `EvidenceLedger` | `UNKNOWN` | `under_investigation` | `false` | Сохраняются `DemotedFrom`, `ProofGateErrors` |
| `assessment == "exploitable"` + stdlib-версия взята **только** из `go.mod` minimum (без бинаря и `--go-version`, и путь не обоснован через сторонний модуль) | `NEEDS_ENV_CONFIRMATION` | `under_investigation` | `false` | Демоция из `EXPLOITABLE` с вопросом о реальном Go toolchain релиза |
| `assessment == "exploitable"` (прошёл все проверки) | `EXPLOITABLE` | `affected` | `false` | Идёт на Step 5 `standard` critic |
| `assessment == "needs_env_confirmation"` | `NEEDS_ENV_CONFIRMATION` | `under_investigation` | `false` | Идёт на Step 5 `standard` critic (уточнение вопроса) |
| `assessment == "not_exploitable"` + активен `MissingCall` / `DynamicEscape` / `CodeGenerator` | `UNKNOWN` | `under_investigation` | `false` | Жёсткое вето; в Step 5 **не идёт** (остаётся `needs_review`) |
| `assessment == "not_exploitable"` + прошёл `VerifyPreconditionNotUsed` | `NO_EXPLOIT_PATH_FOUND` | `not_affected` (`vulnerable_code_not_in_execute_path`) | `true` | Детерминированно доказано Go-кодом |
| `assessment == "not_exploitable"` без детерминированного фальсификатора | `UNKNOWN` | `under_investigation` | `false` | Демоция (`DemotedFrom: "not_exploitable"`); при отсутствии жёстких вето идёт на Step 5 `adversarial_negative` critic |
| `assessment == "uncertain"` | `UNKNOWN` | `under_investigation` | `false` | Честная неопределённость |

---

### Step 5: `critic` и `report` — Стерильный независимый аудит и выходные артефакты

**Код:** [`internal/harness/verify.go`](../internal/harness/verify.go), [`internal/harness/report.go`](../internal/harness/report.go)  
**Артефакты:** `verdict.json` (обновлённый), `decision.md`, `openvex.json`

Стерильный критик — это **ровно 1 вызов LLM** (`response_format: json_schema`, без инструментов и **без истории чата Investigator**). Он получает только `<advisory>`, `<measured_facts>`, `<product_context>`, `<proposed_conclusion>` и `<raw_evidence>` (сырые фрагменты кода, процитированные агентом).

| Режим критика | Когда запускается | Эффект `AGREE` | Эффект `DISAGREE` | Может выдать `not_affected`? |
|---|---|---|---|---|
| **`standard`** | `EXPLOITABLE` или `NEEDS_ENV_CONFIRMATION` | Вердикт сохраняется. | `EXPLOITABLE` понижается до `NEEDS_ENV_CONFIRMATION` (если критик сформулировал `refined_question`) или `UNKNOWN`; для `NEEDS_ENV_CONFIRMATION` обновляется вопрос оператору. | **Нет** |
| **`adversarial_negative`** | `UNKNOWN`, демотированный из `not_exploitable` (при 0 ошибок Proof Gate и 0 жёстких предохранителей `MissingCall`/`DynamicEscape`/`CodeGenerator`) | OpenVEX **остаётся `under_investigation`**, `FinalVerdict` **остаётся `UNKNOWN`**, но операционный `TriageTier` переводится в **`likely_not_affected`** (низкоприоритетная проверка человеком). | `TriageTier` остаётся `needs_review`; выявленная слепая зона (`gap`) и вопрос (`refined_question`) записываются в отчёт. | **Нет** |

---

## 5. Шпаргалка для службы ИБ: OpenVEX, `FinalVerdict` и `TriageTier`

Для интеграции в процессы AppSec и DevSecOps система разделяет **нормативный статус безопасности** (OpenVEX v0.2.0) и **операционную очередь разбора** (`TriageTier`):

| OpenVEX v0.2.0 `status` | `FinalVerdict` | `TriageTier` | Доказательность | Рекомендуемое действие ИБ |
|---|---|---|---|---|
| **`not_affected`** | `NOT_AFFECTED` / `NO_EXPLOIT_PATH_FOUND` | `auto_not_affected` | **100% детерминировано** (`DeterministicClosure: true`) | Автоматическое закрытие алерта/тикета с приложением `openvex.json` и `decision.md`. |
| **`affected`** | `EXPLOITABLE` | `confirmed_affected` | Измеренный путь + дословные цитаты кода + `AGREE` стерильного критика | Приоритетное исправление (обновление зависимости или подтверждённая митигация). |
| **`under_investigation`** | `NEEDS_ENV_CONFIRMATION` | `needs_env_confirmation` | Код достижим/в сборке, исход зависит от среды | Отправить **1 конкретный да/нет вопрос** из поля `ExternalQuestion` владельцу сервиса/DevOps. |
| **`under_investigation`** | `UNKNOWN` (демотирован из `not_exploitable`) | `likely_not_affected` | Нет детерминированного Go-фальсификатора, но и агент, и adversarial-критик согласны, что механизм не срабатывает | Низкоприоритетная быстрая проверка аналитиком ИБ по готовому досье и цитатам; в VEX не закрывается автоматически. |
| **`under_investigation`** | `UNKNOWN` | `needs_review` | Сработал жёсткий предохранитель, ошибка Proof Gate, `DISAGREE` критика или неполные измерения | Полноценный ручной разбор аналитиком ИБ с опорой на `facts.json` и `GuardNotes`. |

---

## 6. Защитные предохранители (Safety Gates)

Ключевые механизмы, защищающие от конкретных классов ложно-безопасных выводов (подробная эволюция — в [ADR-018](dev/decisions/architecture-decisions.md#adr-018-запрет-на-отрицание-конкретных-методов-по-0-ссылкам-и-узкий-ischeckmember)):

1. **Missing-Call Gate (`DepInvocationState` + суженный `isCheckMember`):** если уязвимость состоит в пропуске вызова проверки безопасности (класс `jwt-go` `MapClaims.VerifyAudience`), 0 прямых вызовов при активных соседних методах того же типа выставляют `Guards.MissingCall = true` и безусловно запрещают `NO_EXPLOIT_PATH_FOUND` и `likely_not_affected`. При классификации проверок (`isCheckMember`) учитываются только явные security-предикаты (`Verify*`, `Validate*`, `Check*`, `Authenticate*`, `Authorize*`, `IsValid*`, `IsAuthorized*`), а не произвольные `Is*`/`Has*` вроде `norm.Form.IsNormal`.
2. **Constant Payload + `IngressInventory`:** `all_constant_input` закрывает константный ввод в парсеры (`yaml.Unmarshal`, `protojson.Unmarshal`), изолируя внутреннюю рефлексию по выходной структуре, но **отклоняет** закрытие, если внутри самой зависимости есть внешние входы/редиректы (например, HTTP-заголовок `X-Terraform-Get` в `go-getter`), и никогда не применяется к `stdlib`.
3. **Code Generator Plugin Gate (`CodeGenerator`):** для пакетов-генераторов (`*/plugin/*`, импортирующих `go/format`, `go/printer`, `text/template` или `go/ast`+`go/token`, например `protobuf/plugin/unmarshal`) сгенерированные файлы (`*.pb.go`) содержат уязвимую логику без runtime-импорта генератора. Предохранитель запрещает закрытие по отсутствию импорта или молчанию `govulncheck`.
4. **Dynamic Escape Gate (`DynamicEscape`):** обнаружение `func_value`, `//go:linkname` на целевой пакет или импорта `plugin` блокирует отрицательные фальсификаторы достижимости.
5. **Binary-to-Source Confirmation & Vendor `releasecheck`/`fixcheck`:** не позволяет чужому бинарю закрыть кейс (`ErrSourceModuleMismatch`), а локально модифицированному `vendor/` — притвориться чистым upstream-релизом (`releasecheck`).
6. **Stripped Binary Guard:** бинари без таблицы символов не подаются в `govulncheck -mode=binary`, исключая ложные однофреймовые срабатывания.
7. **`stdlib` `go.mod` Lower-Bound Guard:** директива `go 1.X` в `go.mod` — это минимальная версия языка, а не версия компилятора, собравшего релиз. Без бинаря или `--go-version` вердикт `EXPLOITABLE` по `stdlib` автоматически переводится в `NEEDS_ENV_CONFIRMATION` с вопросом о фактическом Go toolchain сборки.

---

## 7. Безопасность эксплуатации инструмента и аудит

### 7.1. Изоляция секретов, сети и ресурсов хоста
* **Секреты в коде:** `RedactSecrets` очищает приватные ключи, токены, пароли и URL-учётные данные во всех ответах инструментов (`read_file`, `grep`) и в `ContextNote` до отправки в LLM и до записи на диск.
* **Прокси и `.env`:** `.env*` исключены из git; автообнаруженные `.env` загружаются через `LoadDotEnvWithoutProxy`, поэтому репозиторий не может подменить `HTTP_PROXY`/`HTTPS_PROXY` и перенаправить трафик LLM.
* **Файловая изоляция:** `ToolBox.resolveContained` проверяет канонический путь после `filepath.EvalSymlinks`; чтение ZIP-дистрибутивов защищено от Zip Slip и ограничено по глубине, числу файлов и байтам.
* **Сетевые загрузки (`--download-inputs`):** отключены по умолчанию; при включении разрешён только `https://`, хост ограничен allowlist'ом/исходным origin, Basic Auth передаётся только реактивно на тот же origin.
* **Защита от OOM и зависаний:** процесс защищён двухуровневым watchdog `--mem-limit` (`cmd/izyan/memguard.go`), подпроцессы `govulncheck` имеют `GOMEMLIMIT` + RSS-cap и лимит конкурентности, а каждый шаг имеет собственный таймаут (`--timeout`, `--llm-timeout`, `--govulncheck-timeout`, 2м на typed index, 45с на `all_go`).
* **Никакого исполнения произвольного кода продукта:** в конвейере `triage` код анализируемого репозитория не запускается (используются только read-only инспекция, `go list`, `govulncheck` и `go/packages`).

### 7.2. Чеклист аудита решения для специалиста ИБ (2 минуты на кейс)

Чтобы независимо проверить любой вердикт `izyan triage`, достаточно открыть 3 файла в каталоге `--out`:

1. **Проверить `openvex.json` и шапку `decision.md`:** убедиться в `OpenVEX Status`, `Triage Tier` и флаге `deterministic: <basis>`.
2. **Если `not_affected` (`auto_not_affected`):** открыть `facts.json` и проверить поле `fast_path_basis` + `deterministic_facts` (или `verdict.json` → `closure_basis: "api_precondition_not_used"`). При `binary_module_absent` — проверить `product.source_confirmation.confirmed == true`; при `all_go_*` — проверить `limitations` и `guards`.
3. **Если `affected` (`confirmed_affected`) или `under_investigation`:** открыть в `decision.md` разделы `Grounded Code Evidence` (дословные цитаты с `file:line`), `Independent Critic Review` (режим и вердикт критика) и `Demotion History` (если была демоция). При необходимости полный ход рассуждений и сырые ответы инструментов доступны в `transcript.jsonl` и `analysis.json`.

---

## 8. Подтверждение на практике

* **Автономный регрессионный корпус ([`eval/corpus-real.json`](../eval/corpus-real.json)):** 38 реальных уязвимостей в 12 классах Go-зависимостей (`grpc`, `yaml.v2`/`v3`, `go-getter`, `ssh`, `miekg/dns`, `protobuf`, `jwt-go`, `jose`, `unix`, `http2`, `markdown`). Базовый прогон: **38/38 expect pass, `false-safe = 0`, `errors = 0`, Cleared Rate = 20/38 (53%), Signal-Cleared = 9/27 (33%)**.
* **Юнит- и интеграционные тесты конвейера (`internal/harness`, `cmd/izyan`):** покрывают все fast-path закрытия, предохранители (`MissingCall`, `DynamicEscape`, `CodeGenerator`, `releasecheck`, `fixcheck`, `ConfirmSourceAgainstBinary`, stripped binary), `VerifyPreconditionNotUsed`, Proof Gate replay, оба режима критика, изоляцию worktree и параллельный VEX-Bench (`izyan triage bench`) с прерыванием по `--mem-limit`.
