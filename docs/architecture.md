# Архитектура

Настоящий документ описывает архитектуру анализатора **Izyan (Vuln Analyzer)**: функциональные блоки, сквозную стейт-машину, подсистемы статического анализа, разграничение детерминистического компиляторного ядра и LLM-слоя, а также модель данных и подсистему отчетности.

Внутренняя механика реализации — [`dev/analysis-internals.md`](dev/analysis-internals.md); нормативная спека — [`dev/specs/governing-spec.md`](dev/specs/governing-spec.md).

---

## 1. Контекст системы

```mermaid
flowchart TD
    subgraph Inputs ["Входные данные"]
        direction LR
        Adv["Advisory & Ticket<br>(OSV / JSON / --ticket)"]
        Snap["Snapshot продукта<br>(Go repo / --binary / Go SDK)"]
        Dep["Манифесты развёртывания<br>(Helm / K8s / Compose / --deploy-manifests)"]
        Cfg["Параметры запуска<br>(--perimeter, --cve-analysis)"]
    end

    subgraph Architecture ["Архитектура Izyan"]
        direction LR

        subgraph Core ["Детерминистическое компиляторное ядро (Go Engine)"]
            direction TB
            subgraph Phase1 ["1. Фильтрация и локус"]
                direction LR
                S1["Применимость<br>(go list, semver)"] --> S2["Локус дефекта<br>(Root Cause AST)"] --> S3["Модель условий<br>(Exploit Patterns)"]
            end
            subgraph Phase2 ["2. Доказательства и факты"]
                direction LR
                S4["Сбор фактов<br>(AST, SSA, Provenance)"] --> S4b["Периметр и манифесты<br>(internal/exposure, .tgz/.zip)"] --> S5["Оценка условий<br>(Claims Evaluators)"] --> S6["Safety Gates<br>(Negative Check)"]
            end
            subgraph Phase3 ["3. Аудит и вердикт"]
                direction LR
                S7["Ревью и ремонт<br>(Review & Repair)"] --> S8["Вычисление вердикта<br>(Dual-Track Matrix: Zero Trust vs Mesh)"] --> S9["Генерация отчёта<br>(Report & VEX)"]
            end
            Phase1 --> Phase2 --> Phase3
        end

        subgraph LLMLayer ["LLM Assistant Layer (Опционально)"]
            direction TB
            L1["Ticket Intake Extractor<br>(--llm-intake)"]
            L2["CVE Researcher & Dossier<br>(--cve-analysis)"]
            L3["Exploit Model Builder<br>(Синтез условий)"]
            L4["Gap Hypothesis Planner<br>(Планирование гипотез)"]
            L5["Semantic Reviewer<br>(Аудит логики)"]
        end
    end

    subgraph Outputs ["Выходные артефакты"]
        direction LR
        RepMD["report.md с матрицей периметров (RU & EN)"]
        RepJSON["report.json (Аудит-досье)"]
        CaseJSON["case.json с массивом profiles"]
        VEX["openvex.json & cyclonedx.json (VEX)"]
    end

    Inputs ==> Phase1
    L1 -.->|ID, пакет, поля| S1
    L2 <.->|Patch-diff & досье| S2
    L3 <.->|Кандидаты условий| S3
    L4 <.->|Гипотезы путей| S4
    L5 <.->|Поиск противоречий| S7

    Phase3 ==> Outputs

    classDef llmNode stroke:#8b5cf6,stroke-width:2px,stroke-dasharray: 4 4;
    class L1,L2,L3,L4,L5 llmNode;
```

### Входы:
* **Advisory & Ticket**: документ уязвимости из OSV API (`--vuln`), локальный OSV JSON (`--vuln-file`) или тикет трекера задач (`--ticket`), включая вложенные конверты (Jira / Tracker nested envelope с атрибутами `unit` и `result_text` / `rationale`);
* **Снимок продукта**: путь к Go-репозиторию (`--repo`), опционально собранный бинарник релиза (`--binary`: `build info` + digest-bound build target), версия тулчейна (`--release-go-version` или директива в `go.mod`), флаги сборки (`--build-tags`, `--goos`, `--goarch`);
* **Манифесты развёртывания**: путь к каталогу, внешнему GitOps-репозиторию или архиву чарта (`.tgz`, `.tar.gz`, `.zip`) через `--deploy-manifests`, с автообнаружением в каталогах `deploy/`, `helm/`, `deployments/`;
* **Параметры управления**: режим целевого периметра (`--perimeter auto|cluster|public`), режим AI-исследователя (`--cve-analysis`), семантическое извлечение тикета (`--llm-intake`), флаг fail-fast (`--strict-llm`), отключение LLM (`--deterministic-only`), экспертный базис локуса (`--non-locus-basis`, `--accept-locus-proposals`), разрешение выполнения бинарников репозитория (`--allow-exec`), лимиты памяти (`--mem-limit`).

### Provenance сборки и допуск отрицательных выводов

Снимок несёт не только значения `GOOS/GOARCH`, но и структурный
`ProductTarget` с provenance и scope. Приоритет источников:

```
artifact-build-info > release-metadata > operator-declared > host-default
```

`artifact-build-info` — встроенные `debug.BuildInfo.Settings` артефакта
или обычного `--binary`, связанные с SHA-256 артефакта. `operator-declared`
требует **обоих** флагов `--goos`/`--goarch`; один флаг или только
`--build-tags` остаются `host-default` без scope. `--release` выбирает
identity исходников, `--deploy-manifests` — периметр.

Два независимых гейта допускают `FALSE`/`NOT_AFFECTED`/
`NO_EXPLOIT_PATH_FOUND`: (1) идентифицированная scoped сборка, чьи факты
совпадают с эффективным контекстом; (2) завершённое измерение с
покрытием субъекта/scope. Провал любого — `UNKNOWN`, а не `FALSE` с
оговоркой. Независимые факты (отсутствие модуля в графе, версия вне
диапазона, release-toolchain, ключ конфигурации репозитория,
deployment-policy) гейта 1 не требуют.

Резолв происходит один раз — до загрузки пакетов; affected-resolver,
govulncheck, source-index и negative-verifier делят один контекст
(identity, платформа, tags, CGO, toolchain, vendor/workspace).
Переименование уже загруженного индекса невозможно
(`domain.ErrBuildContextMismatch`), а отрицание описывает только эту
сборку — платформа/tags/CGO/provenance попадают в VEX-утверждение и
rationale.

### Scope записи advisory: `RecordExtent` и `RecordInventory`

Допуск отрицательного вывода состоит из двух независимых осей: **что
измерено в сборке** (build-target и завершённость измерения, выше) и
**какую область запроса покрывает вывод**. Вторая ось — структурная:
`AdvisoryScope` хранит, сколько загруженного документа advisory реально
представлено в модели.

* `kind` — что запрошено (`CVE` или `ADVISORY_ENTRIES`);
* `coverage` — полнота утверждения (`COMPLETE`/`KNOWN_ONLY`);
* `record_extent` — полнота представления документа (`FULL_RECORD`,
  `GO_PROJECTION`, `UNKNOWN`);
* `record_inventory` — census исходного `affected[]`: advisory identity,
  digest документа, все entries с исходными ecosystem/module и списки
  represented/omitted индексов. Перепись снимается до фильтрации
  экосистем и до слияния entries по имени модуля;
* `basis` — человеческое объяснение, никогда не исполняемая политика.

`AllowsNegativeClosure()` требует не только `ADVISORY_ENTRIES` +
`COMPLETE` + точную `GO-`/`GHSA-` identity, но и
`RecordExtent=FULL_RECORD` с валидной digest-привязанной переписью, где
каждая исходная entry представлена как Go-модуль. Проекция широкой
записи, сокращённая до Go-entries, закрывать запрос не может. `COMPLETE`
без структурных полей — legacy-утверждение, а не доказательство: такие
кейсы декодируются, но fail closed (`UNKNOWN`). `Basis` не читается.

Module/version-негативы (модуль отсутствует, версия вне диапазона)
независимы от build-target гейта, но не от scope-гейта: при
`GO_PROJECTION`/`KNOWN_ONLY` они остаются компонентными фактами, а не
закрытием finding-уровня.

**Смешанная запись.** `GHSA-qppj-fm5r-hxr3` (CVE-2023-44487): 22
исходные entries — Go 1 (`golang.org/x/net`), Maven 20, SwiftURL 1.
Перепись даёт `GO_PROJECTION` (22/1/21), закрытие отклоняется;
`v0.17.0` остаётся вне диапазона (`VersionAffected=FALSE`), но
`PackagePresent`/`BuildRelevant` не измерены, запрос не закрыт, итог —
`INCONCLUSIVE`, VEX — `under_investigation`/`in_triage`.

**Неразрешимый root cause** не обрывает кейс без вывода: он уходит в
`EVALUATE_VERDICT`, получает записанный `INCONCLUSIVE` и формирует
отчёты и экспорты (`--strict-llm` — по-прежнему `FAILED`).

---

## 2. Стейт-машина конвейера (Workflow State Machine)

Конвейер анализа реализован как строгая персистентная стейт-машина ([`internal/workflow`](../internal/workflow/)). Каждый переход между состояниями детерминирован и фиксируется на диске в сериализованном снимке `AnalysisCase`.

```mermaid
flowchart TD
    subgraph G1 ["Фаза 1: Применимость и фильтрация"]
        CREATED --> SNAPSHOT_PRODUCT
        SNAPSHOT_PRODUCT --> RESOLVE_VULNERABILITY["RESOLVE_VULNERABILITY<br><i>(Детерминистический парсинг + опция: --llm-intake)</i>"]
        RESOLVE_VULNERABILITY --> CHECK_AFFECTED
    end

    CHECK_AFFECTED -->|Пакет/версия вне сборки И scope записи закрывает запрос| EVALUATE_VERDICT

    subgraph G2 ["Фаза 2: Моделирование эксплойта"]
        CHECK_AFFECTED -->|Код в сборке или негатив без закрытия scope| RESOLVE_ROOT_CAUSE["RESOLVE_ROOT_CAUSE<br><i>(AST коммита + опция: --cve-analysis)</i>"]
        RESOLVE_ROOT_CAUSE --> BUILD_EXPLOIT_MODEL["BUILD_EXPLOIT_MODEL<br><i>(Паттерны условий + опция: ExploitBuilder)</i>"]
    end

    subgraph G3 ["Фаза 3: Доказательная база и анализ пробелов"]
        BUILD_EXPLOIT_MODEL --> COLLECT_EVIDENCE["COLLECT_EVIDENCE<br>(Call Graph, SSA, Provenance)"]
        COLLECT_EVIDENCE --> EVALUATE_CONDITIONS["EVALUATE_CONDITIONS<br>(Оценка Claims: True / False / Unknown)"]
        EVALUATE_CONDITIONS <-->|Цикл устранения пробелов| GAP_ANALYSIS["GAP_ANALYSIS<br><i>(детерминистика + опция: AI Planner)</i>"]
    end

    subgraph G4 ["Фаза 4: Верификация, аудит и вердикт"]
        EVALUATE_CONDITIONS --> NEGATIVE_CHECK["NEGATIVE_CHECK<br>(Проверка обходов: reflect, dynamic dispatch)"]
        NEGATIVE_CHECK --> REVIEW["REVIEW<br><i>(Структурный аудит + опция: AI Reviewer)</i>"]
        REVIEW <-->|Устранение противоречий| REPAIR_ANALYSIS["REPAIR_ANALYSIS<br><i>(демоция до UNKNOWN)</i>"]
        REVIEW --> EVALUATE_VERDICT["EVALUATE_VERDICT<br>(EXPLOITABLE / NO_EXPLOIT_PATH_FOUND / INCONCLUSIVE)"]
    end

    subgraph G5 ["Фаза 5: Формирование отчётов"]
        EVALUATE_VERDICT --> BUILD_REPORT["BUILD_REPORT<br>(report.md, OpenVEX, CycloneDX)"]
        BUILD_REPORT --> COMPLETED
    end

    CHECK_AFFECTED -.->|Ошибка| FAILED
    RESOLVE_ROOT_CAUSE -.->|Корневая причина не разрешена| EVALUATE_VERDICT
```

### Описание стадий стейт-машины

| Состояние | Отвечает на вопрос | Инструменты и методы | Выходные данные |
|---|---|---|---|
| **`SNAPSHOT_PRODUCT`** | «В каком окружении анализируется проект?» | Чтение `go.mod`, `go.sum`, `vendor/modules.txt`, git-коммита, определение локального или целевого Go SDK. | `domain.ProductSnapshot` |
| **`RESOLVE_VULNERABILITY`** | «Что задекларировано в advisory?» | Парсинг OSV JSON, нормализация semver-диапазонов, извлечение affected packages/symbols/aliases. | `domain.Vulnerability` |
| **`CHECK_AFFECTED`** | «Входит ли уязвимый код в сборку продукта?» | `go list -m all` (модуль и версия), `go list -deps` (наличие уязвимого пакета в графе сборки), semver-проверка. Негатив закрывает запрос только при `AllowsNegativeClosure()`: точная запись должна быть представлена полностью (`FULL_RECORD` + полная перепись). Иначе компонентный факт сохраняется, а кейс идёт дальше по конвейеру. | `domain.AffectedResult` + `domain.AdvisoryScope` (`RecordExtent`/`RecordInventory`) |
| **`RESOLVE_ROOT_CAUSE`** | «Где конкретно в коде зависимости находится дефект?» | Загрузка `git diff` фиксирующего коммита, AST-поиск изменённых функций в исходниках зависимости (`FindSymbol`), локализация дефектного локуса (`DefectLocus`). При `--cve-analysis` — запуск автономного AI-исследования. Неразрешённая корневая причина добавляет limitation и уходит в `EVALUATE_VERDICT` (а не обрывает кейс без вывода); `--strict-llm` → `FAILED`. | `domain.RootCauseModel` |
| **`BUILD_EXPLOIT_MODEL`** | «Какие обязательные условия нужны для эксплуатации?» | Классификация уязвимости по CWE и ключевым словам (`internal/exploit`), выбор декларативных паттернов условий (достижимость, внешний ввод, валидация, конфигурация). | `domain.ExploitModel` |
| **`COLLECT_EVIDENCE`** | «Что реально делает код продукта по отношению к дефекту?» | Запуск `govulncheck` (call graph), собственный компиляторный статический анализ (`internal/goanalysis`): поиск вызовов, трассировка происхождения данных (data provenance), поиск санитизаторов и гардов, сетевые слушатели. | `domain.EvidenceGraph` |
| **`EVALUATE_CONDITIONS`** | «Выполняются ли обязательные условия атаки?» | Детерминистические оценщики (`internal/evaluator`): оценка истинности условий (TRUE/FALSE/UNKNOWN) на основе собранных фактов. | Набор `domain.Claim` |
| **`GAP_ANALYSIS`** | «Можно ли устранить пробелы в доказательствах?» | Ограниченный цикл планирования гипотез: целенаправленные повторные трассировки аргументов вглубь дерева вызовов до фикспоинта или исчерпания бюджета. | Новые `Evidence` |
| **`NEGATIVE_CHECK`** | «Действительно ли условие невозможно (нет ли обходов)?» | Негативный верификатор (`Verifier`): проверка отсутствия динамических обходов (рефлексия `reflect`, небезопасные указатели `unsafe`, теги сборки `//go:build`, диспетчеризация через интерфейсы, defect-semantics admission для deadness). | `NegativeVerification` (`VERIFIED` / `CONTRADICTED` / `INSUFFICIENT_SCOPE`) |
| **`REVIEW`** | «Нет ли структурных или логических противоречий?» | Структурные инварианты (запрет TRUE без evidence, запрет FALSE без NV) + опциональный семантический LLM-ревьюер. | `ReviewFindings` |
| **`REPAIR_ANALYSIS`** | «Как устранить замечания ревью?» | Безопасная демоция (понижение) сомнительных claims из FALSE в `UNKNOWN`. | Обновленные `Claim` |
| **`EVALUATE_VERDICT`** | «Каков итоговый статус эксплуатируемости?» | Детерминистическая матрица вычисления вердикта (`NOT_AFFECTED`, `NO_EXPLOIT_PATH_FOUND`, `EXPLOITABLE`, `INCONCLUSIVE`). Отрицательные вердикты требуют `AllowsNegativeClosure()`; без него — `INCONCLUSIVE` с компонентными фактами и limitation. | Итоговый вердикт |
| **`BUILD_REPORT`** | «Как представить результат человеку и системам?» | Генерация двуязычных отчетов по принципу Inverted Pyramid (`report.md`, `report.en.md`), формирование VEX-документов (`openvex.json`, `cyclonedx.json`). | Выходные файлы |

---

## 3. Разделение ролей: детерминистический код и LLM (AI Governance)

В анализаторе действует строгий принцип разграничения: **детерминистический код компилятора Go авторитетен; LLM является лишь вспомогательным генератором предложений (proposals)**.

```text
       ┌────────────────────────────────────────────────────────┐
       │                  LLM-слой (Ассистент)                  │
       │   • Семантический AI-интейк тикетов (--llm-intake)     │
       │   • Автономное CVE Research (Researcher + Dossier)     │
       │   • Предложение кандидатов локуса и Root Cause         │
       │   • Синтез кандидатов модели условий (Exploit Builder) │
       │   • Планирование гипотез в анализе пробелов (Planner)  │
       │   • Семантический ревью диффа и условий (Reviewer)     │
       └───────────────────────────┬────────────────────────────┘
                                   │ Структурированные предложения (JSON)
                                   ▼
       ┌────────────────────────────────────────────────────────┐
       │              Детерминистическое ядро Go                │
       │   • Go AST, SSA, types, semver, build graph            │
       │   • Обязательная компиляторная валидация предложений   │
       │   • Anti-Hallucination Gate (проверка исходного текста)│
       │   • Data Provenance, Call Graph, Negative Verification │
       │   • Исключительное право вынесения вердикта            │
       └────────────────────────────────────────────────────────┘
```

### Матрица ответственности по стадиям

| Стадия | Детерминистический код | Опциональный LLM-слой |
|---|---|---|
| `SNAPSHOT_PRODUCT` | 100% код: `go list`, парсинг модулей | — |
| `RESOLVE_VULNERABILITY`| 100% код: парсинг OSV JSON, regex-извлечение из тикета | **AI Ticket Intake (`--llm-intake`)**: семантическое извлечение ID, пакета и метаданных из свободного текста тикета/чата (с Anti-Hallucination Gate) |
| `CHECK_AFFECTED` | 100% код: сопоставление версий и `go list -deps` | — |
| `RESOLVE_ROOT_CAUSE` | `git diff` парсинг, `FindSymbol` в AST зависимости | **CVE Analysis (`Researcher`) & `RootCauseResolver`**: семантический разбор механизма CVE, формирование досье и Human Remainder |
| `BUILD_EXPLOIT_MODEL` | Классификатор CWE, библиотека паттернов | **AI Exploit Builder**: синтез и адаптация моделей условий эксплуатации |
| `COLLECT_EVIDENCE` | `govulncheck`, сбор доказательств AST/SSA, provenance | — |
| `EVALUATE_CONDITIONS` | Математические evaluators условий | — |
| `GAP_ANALYSIS` | Детерминистический планировщик гипотез | **AI Gap Planner & Fallback ClaimEvaluator**: целенаправленные гипотезы при исчерпании детерминистики |
| `NEGATIVE_CHECK` | Верификатор обходов (`Verifier`): reflect, dynamic markers | — |
| `REVIEW` | Структурные инварианты целостности | **AI Semantic Reviewer**: поиск логических ошибок (только демоция в `UNKNOWN`) |
| `REPAIR_ANALYSIS` | Демоция утверждений (только в сторону UNKNOWN) | — |
| `EVALUATE_VERDICT` | 100% код: детерминистическая логика вердикта | — |
| `BUILD_REPORT` | Рендеринг отчетов, локализация, генерация VEX | — |

### Правила AI-безопасности:
1. **Запрет усиления вердикта**: LLM не может сделать вердикт более «безопасным» или объявить уязвимость закрытой без прохождения компиляторной негативной верификации (`Negative Verification: VERIFIED`).
2. **Безопасное направление ослабления**: Рецензент LLM имеет право только **понизить** уверенность анализатора (демотировать утверждение из FALSE в `UNKNOWN`), если заметил неучтенный контекст.
3. **Режим `--deterministic-only`**: полностью отключает сетевые вызовы к LLM. Анализатор переключается на чистый компиляторный анализ без потери математической строгости.
4. **Режим `--strict-llm`**: fail-fast режим для CI/CD-тестирования AI-компонентов. При отказе API или превышении лимитов токенов кейс завершается со статусом `FAILED`, исключая скрытый fallback.

---

## 4. Подсистемы статического анализа

### 4.1. Управление локусом дефекта (Defect Locus & Basis Separation)
Стандартные базы уязвимостей связывают с CVE все функции, затронутые коммитом исправления (включая вспомогательный транспорт и диспетчеры). Из-за этого `govulncheck` бьет ложную тревогу `REACHABLE` при вызове обычного сервера.

Подсистема локуса ([`internal/rootcause`](../internal/rootcause/)):
* Вычисляет множество **дефектного локуса** $L \subseteq \text{DeclaredSymbols}$;
* Автоматически распознает функции транспорта и диспетчеризации как вспомогательные, формируя рекомендации об исключении (`ProposedNonLocus`);
* Применяет экспертные решения через базис (`--non-locus-basis`) или флаг `--accept-locus-proposals`;
* Формирует фальсификаторы:
  * `FalsifierLocusPackageAbsent` — дефектный пакет физически не скомпилирован;
  * `FalsifierLocusFunctionUnreached` — пакет присутствует в сборке, но уязвимая функция доказанно недостижима.

### 4.2. Анализ происхождения данных (Data Provenance) и Safety Gates
Подсистема Data Provenance ([`internal/goanalysis`](../internal/goanalysis/)) строит дерево происхождения аргументов функций:

* **Классы источников**: `OriginExternalUntrusted` (сеть, HTTP-запросы), `OriginConfiguration` (локальные файлы хоста), `OriginConstant` (литералы и константы Go), `OriginGenerated` (рандом, UUID), `OriginInternalService`, `OriginDatabase`.
* **Constant Payload Isolation**: при вызове парсеров входной payload отделяется от выходного приемника данных. Внутренняя рефлексия парсера по выходной структуре изолируется и не компрометирует константность входных байт (`FalsifierConstantOrGeneratedInput`).
* **Trusted Host Infrastructure**: чтение локальных конфигурационных файлов (`os.ReadFile`) классифицируется как доверенная среда развертывания (`FalsifierTrustedInfrastructure`).
* **Defect-semantics admission (omitted vs defective check)**: проверочное имя и живой sibling-конвейер только номинируют кандидата и не задают семантику дефекта. Билдер разрешает один типизированный контракт из advisory/fix-доказательств: `DEFECTIVE_CHECK` (проверка исполняется, но её логика ошибочна при объявленных аргументах/состоянии), `OMITTED_CHECK` (отсутствие вызова само является уязвимостью) или `UNRESOLVED` (fail-closed). Любой потребитель отрицательного вывода по мёртвости символа требует допущенной invocation-necessity premise: под `DEFECTIVE_CHECK` неисполнение контрактной проверки может опровергать обязательный вызов, под `OMITTED_CHECK` дефектный локус — omission-site на конвейере, а не отсутствующая проверка; `UNRESOLVED` не даёт вердикта (`CODE/ROOT_CAUSE_UNRESOLVED`). Sibling-liveness остаётся наблюдением, а не семантическим вето. GO-2020-0017 (`jwt-go`) — `DEFECTIVE_CHECK` (`VerifyAudience` с `req=false`, массив `aud`), а не missing-call.

### 4.3. База знаний экосистемы (Knowledge Base)
Семантика публичных функций Go вынесена из исполняемого кода в декларативную JSON-базу знаний ([`internal/goanalysis/knowledge.json`](../internal/goanalysis/knowledge.json)):
* Описывает семантику листовых вызовов: источники данных (`os.Getenv`), проброс данных (passthrough: `io.ReadAll`, `bytes.NewBuffer`), санитизаторы, сетевые листенеры (`net.Listen`) и конфигурационные теги структур (`yaml`, `json`, `env`);
* Поддерживает бескомпиляционное расширение через оверлей `--knowledge <file>` для описания внутренних корпоративных библиотек продукта;
* Версионируется (`schema_version`, `data_version`) и хешируется (`digest=sha256`) для 100% воспроизводимости аудита.

### 4.4. Область вывода `library-api`: публичный API библиотеки

Для продукта-библиотеки вопрос «предоставляет ли деплоймент эту нагрузку
атакующему» не имеет ответа внутри артефакта: два потребителя одних и тех
же байтов дают разные приложения (HTTP-обработчик против константы).
Анализатор не выдумывает внешнее происхождение и не подменяет факт
допущением третьей стороны — он публикует **ортогональную область
вывода**:

* `verdict.exploitability_scope: library-api` и
  `profiles[].exploitability_scope` — вывод покрывает границу публичного
  API библиотеки;
* `claims[].control_basis: library-public-api` — TRUE-claim `C-INPUT`
  получен из доказанной связки «публичный формальный параметр → sink»;
* обязательное ограничение (`verdict.limitations`, отчёты, OpenVEX,
  CycloneDX): `Library-API scope: the payload is selectable by a library
  consumer; whether a downstream application exposes that payload to an
  attacker is outside the analyzed product and is not established.`

Значений вердикта по-прежнему четыре: `EXPLOITABLE` не меняет семантику,
а уточняется областью — «выбираемость нагрузки потребителем», а не
«контроль атакующего в деплойменте». Поэтому `DataFlow.Origin` остаётся
`UNKNOWN`, а тексты отчёта никогда не выводят «входные данные от
удалённого клиента» из такого claim.

**Форма продукта** (`product.shape`) доказывается по владению модулями:
корневой модуль и workspace-модули, непустой census пакетов, минимум один
импортируемый публичный пакет и **отсутствие принадлежащего продукту
`package main`**. Вложенный чужой модуль (например
`github.com/stretchr/testify/_codegen`) исключается именно по
принадлежности модулю, а не по имени каталога. Бинарный режим, неполный
census или неизвестное владение дают `UNKNOWN` — не библиотеку.
`ShippingScope.Complete` для библиотеки не требуется: у неё по построению
нет main-корней.

**Свидетель** (`data_flows[].library_input`) фиксируется для каждого
публичного формального параметра с полезным типом (`string`, `[]uint8`,
определённые типы на их основе, канонический `io.Reader`): API и место
объявления, номер/имя/тип параметра, sink и точная позиция его вызова,
номер аргумента, fingerprint формы и id доказательств. Допускаются только
тождественная передача, преобразования, сохраняющие байты, и вызовы,
сохраняющие нагрузку; константная подмена, срезы, числовые конверсии,
непрозрачные преобразования, перезапись параметра, guard/recover на пути и
неразрешённая диспетчеризация отклоняются.

**Допуск claim конъюнктивен:** доказанная библиотечная форма; условие
`ATTACKER_CONTROL` с неотрицательным точным индексом аргумента и обычным
input source; класс `DESERIALIZATION`; CWE-502 из advisory; разрешённый
root-cause sink; свидетель, согласованный с текущей формой и потоком;
разрешимые id доказательств. Свидетель **не** удовлетворяет
`INPUT_CONSTRAINT`, экспозицию, аутентификацию, protocol role,
конфигурацию, достижимость или локус дефекта — эти условия оцениваются
как раньше. Неудачный допуск означает «не доказано», а не «безопасно»:
FALSE-claim и закрытие отрицательного вывода не появляются.

**Отрицательные правила не изменились.** `KNOWN_ONLY` остаётся
`KNOWN_ONLY` (положительный путь он не блокирует, но и не закрывает
запрос), false-safe инвариант и negative-verification гейты прежние;
`Claim.AssumptionIDs` не используется — выбираемость нагрузки
потребителем является код-фактом, а не операторским допущением. Известные
ложные тревоги Podman/Kubernetes этот механизм не «чинит»: у них нет ни
библиотечной формы, ни класса `DESERIALIZATION`.

---

## 5. Подсистема отчётности (Reporting Architecture)

Подсистема генерации отчётов ([`internal/report`](../internal/report/)) реализует принцип **Inverted Pyramid (Executive Summary First)**:

```text
┌────────────────────────────────────────────────────────┐
│ 1. Заголовок и баннер вердикта (Verdict Banner)        │
├────────────────────────────────────────────────────────┤
│ 2. Резюме для трекера (Tracker-Ready Rationale)         │  <-- Готовый текст для Jira / GitLab
├────────────────────────────────────────────────────────┤
│ 3. Рекомендации по устранению (Remediation Plan)       │  <-- Команды go get / go mod tidy
├────────────────────────────────────────────────────────┤
│ 4. Доказательная база (Evidence Dossier)               │  <-- Таблицы проверок и фактов
│    • Анализ применимости (Affected Analysis)           │
│    • Обязательные условия (Claims Status)              │
│    • Точки экспозиции и сетевые листенеры              │
│    • Статус локуса дефекта                             │
├────────────────────────────────────────────────────────┤
│ 5. Технический аудит и методология                     │  <-- Детерминированные vs LLM проверки
└────────────────────────────────────────────────────────┘
```

### Поддерживаемые форматы:
1. **`report.md` (RU)**: человекочитаемый отчет на русском языке с блоком `## Резюме` для вставки в задачу трекера без редактирования;
2. **`report.en.md` (EN)**: дублирующий отчет на английском языке для международных аудитов;
3. **`openvex.json`**: стандартизированный VEX-документ (Vulnerability Exploitability eXchange);
4. **`cyclonedx.json`**: VEX-расширение в формате CycloneDX;
5. **`report.json`**: полный машиночитаемый снимок досье со всеми доказательствами и ограничениями.

Отрицательный вывод на любом уровне (`report.json`, RU/EN Markdown,
OpenVEX, CycloneDX) проходит повторный допуск при рендеринге: если
записанный scope не разрешает закрытие (CVE/алиас, `GO_PROJECTION`,
legacy `COMPLETE` без структурной переписи), кейс экспортируется как
`INCONCLUSIVE` с `under_investigation`/`in_triage`, а компонентные факты
остаются видимыми. `not_affected` в экспорте возможен только при
сохранённом `AllowsNegativeClosure()`.

---

## 6. Двухконтурная оценка угроз (Dual-Track Perimeter) и подсистема exposure

Подсистема `internal/exposure` отвечает за анализ сетевой топологии развёртывания приложения и автоматическую параллельную двухконтурную оценку без необходимости ручного подбора параметров оператором.

### 6.1. Сканирование манифестов и защита от Zip Slip
* **Универсальный сканер (`ScanDeployWithOptions`)**: извлекает сетевые манифесты из локальных каталогов (`deploy/`, `helm/`, `k8s/`, `manifests/`), внешних каталогов (`--deploy-manifests`), соседних GitOps-репозиториев (`<repo>-deploy`, `<repo>-helm`) и упакованных архивов Helm-чартов (`.tgz`, `.tar.gz`, `.zip`).
* **Защита от Zip Slip (Directory Traversal)**: потоковая проверка канонических путей файлов внутри архивов предотвращает чтение и запись за пределами изолированной временной песочницы.

### 6.2. Классификация сетевого периметра (`ClassifyPerimeter`)
Детерминированное сопоставление собранных фактов экспозиции (`domain.ExposureFact`):
* **`cluster` (закрытый кластерный контур)**: только при структурном доказательстве — атрибутированный продукту Service типа `ClusterIP` (либо все сетевые слушатели привязаны к `127.0.0.1` / `localhost` / `unix` и нет неразрешённых inbound-поверхностей). Mesh-политики и исходящие вызовы — лишь корроборация, самостоятельно периметр не устанавливают.
* **`public` (публичный контур)**: обнаружены атрибутированные внешние `Ingress`, `Gateway`, `LoadBalancer`, `NodePort` или проброшенные порты `compose:published-port` на интерфейсах `0.0.0.0`.
* **`unknown`**: манифесты развёртывания не обнаружены; либо найдены манифесты, которые нельзя атрибутировать продукту (шаблонизированное/отсутствующее имя) и содержащие объекты внешней маршрутизации — `Ingress`, `LoadBalancer` могут выставлять `ClusterIP`-сервис наружу и потому ветируют чтение `cluster`.

**Атрибуция манифестов (B35)**: каждый `ExposureFact` несёт `owner` — имя ресурса (`metadata.name` для k8s, ключ сервиса для compose, имя чарта `Chart.yaml` для шаблонизированных Helm-манифестов). Факт засчитывается в периметр только если `owner` совпадает с идентификатором продукта (basename модуля `go.mod`, имя бинаря, имя каталога репозитория) **точно**: совпадение по префиксу (`myapp-db` для `myapp`) помечает ресурс соседним сервисом — его `ClusterIP` не доказывает нашу изоляцию, а его `Ingress`/`LoadBalancer` не доказывает нашу публичность, но ветирует `cluster` (бэкенды Ingress не парсятся — принадлежность маршрута неизвестна). Ресурсы чужих сервисов из общих GitOps-бандлов игнорируются.

### 6.3. Основание доверия и гейт неполной модели
Вердикт `NO_EXPLOIT_PATH_FOUND`, опирающийся на `FalsifierTrustedInfrastructure`, маркируется основанием (`verdict.ground_basis`):
* `declared-trust` — заявленная оператором граница доверия (`--trusted-peer`, `--perimeter cluster`);
* `auto-perimeter` — автоматически детектированная кластерная изоляция;
* `config-origin` — все отслеженные входы резолвятся в локальную конфигурацию хоста.

Основание экспортируется различимо: OpenVEX `justification=vulnerable_code_cannot_be_controlled_by_adversary`, CycloneDX `protected_at_perimeter`/`protected_by_mitigating_control` — trust-grounded негатив не читается как доказанный кодом.

Покрытие неполной модели (`UnresolvedSubjects`) зависит от основания:
* `declared-trust` / `auto-perimeter` объявляют границу доверия, не зависящую от конкретного sink, и формально покрывают неразрешённые субъекты — но для `declared-trust` вердикт кластерного профиля понижается до `INCONCLUSIVE`: заявление оператора не может снять не смоделированную форму эксплойта.
* `config-origin` верифицирован только против **отслеженных** входов разрешённых sink'ов и ничего не говорит о входах неразрешённого субъекта — на неполной модели NEPF не обосновывает (как и `constant-input`).

### 6.4. Двухконтурный движок оценки (Dual-Track Assessment Engine)

```mermaid
flowchart TD
    subgraph ExposureSubsystem ["Подсистема internal/exposure"]
        Manifests["Манифесты развёртывания<br>(Helm / K8s / Compose / .tgz / .zip)"] --> Scan["ScanDeployWithOptions<br><i>(Zip Slip Protection)</i>"]
        Scan --> Classify["ClassifyPerimeter"]
        Classify --> Perim{"Периметр"}
        Perim -->|ClusterIP / mTLS| PCluster["cluster"]
        Perim -->|Ingress / NodePort| PPublic["public"]
        Perim -->|Не обнаружено| PUnknown["unknown"]
    end

    subgraph DualTrackEngine ["Двухконтурный расчет (EvaluateVerdict)"]
        TrackZT["Профиль 1: Zero Trust<br>(Hostile Peer / untrusted input)"]
        TrackCP["Профиль 2: Cluster Perimeter<br>(FalsifierTrustedInfrastructure)"]

        PCluster --> SelectTarget
        PPublic --> SelectTarget
        PUnknown --> SelectTarget

        SelectTarget{"Выбор целевого профиля<br>(--perimeter auto|cluster|public)"} -->|cluster| TargetCP["Целевой: Cluster Perimeter<br>Вердикт: NO_EXPLOIT_PATH_FOUND (DISMISSED)"]
        SelectTarget -->|public / unknown| TargetZT["Целевой: Zero Trust<br>Вердикт: INCONCLUSIVE (P2)"]
    end

    subgraph ReportOutput ["Отчётность"]
        TargetCP --> Matrix["Матрица периметров угроз в report.md"]
        TargetZT --> Matrix
        TrackZT --> Profiles["case.json (profiles[])"]
        TrackCP --> Profiles
    end
```

---

## 7. Масштабируемость и защита от OOM (Memory Management)

Для стабильной работы на масштабных кодовых базах со сложными транзитивными зависимостями (`grpc`, `go-getter`, `crypto`) реализованы механизмы контроля ресурсов:

1. **AST LRU-кэш пакетов**: синтаксические деревья зависимостей выгружаются из памяти (эвикция) при достижении квот (≤40 пакетов / ≤500 файлов), очищая связанные деревья типов;
2. **Свёртка fan-out вызовов (`classifyCache`)**: мемоизация классификации сайтов вызова предотвращает экспоненциальный комбинаторный взрыв графа вызовов (время анализа `yaml-file` снижено с 413с до 8с);
3. **Трассировочные бюджеты (`evalBudget`)**: попозиционные бюджеты выражений и лимиты сессий трассировки предотвращают зацикливание анализа;
4. **Watchdog оперативной памяти**: фоновый монитор памяти с порогом `--mem-limit` (по умолчанию 4GiB) выполняет принудительный возврат неиспользуемых спанов ОС (`debug.FreeOSMemory()`);
5. **Параллельный тестовый раннер**: утилита `eval` поддерживает параллельный пул воркеров (`-j <workers>`) с переиспользованием скомпилированных артефактов.

---

## 8. Модель данных (Domain Model)

Ключевые сущности ядра ([`internal/domain`](../internal/domain/)):

* **`AnalysisCase`**: агрегат всего анализа (метаданные уязвимости, снимок продукта, граф доказательств, список утверждений, история ревью, итоговый вердикт, профили периметров `Profiles` и аудит вызовов инструментов);
* **`AdvisoryScope`**: requested/resolved identity, `Kind`, `Coverage`, структурные `RecordExtent`/`RecordInventory` и человеческий `Basis`; только полная запись (`FULL_RECORD` + полная перепись) разрешает отрицательный вывод уровня finding;
* **`RecordInventory`**: digest-привязанная перепись исходного `affected[]` — все entries с ecosystem/module и представленные/пропущенные индексы (снимается до фильтрации и слияния);
* **`ThreatProfile`**: профиль модели угроз (`zero_trust` или `cluster_perimeter`) с отдельным вердиктом, приоритетом триажа и обоснованием;
* **`EvidenceGraph`**: направленный граф доказательств, где каждый узел несет криптографический хеш факта, источник его происхождения (`provenance`) и уровень надежности;
* **`Claim`**: формальное утверждение об обязательности и истинности условия эксплуатации (`ConditionID`, `State`: TRUE / FALSE / UNKNOWN, `Falsifier`, результат `NegativeVerification`, список `Limitations`, `ControlBasis` — основание TRUE-вывода);
* **`ProductShape`**: доказанная форма продукта (`LIBRARY` / `APPLICATION` / `UNKNOWN`) с владением модулями, census пакетов, fingerprint и id доказательств;
* **`LibraryInputWitness`**: свидетель связки «публичный формальный параметр → sink-аргумент» с точными позициями, шагами сохранения нагрузки и id доказательств;
* **`ExploitabilityScope`**: область вывода вердикта (`library-api` или пусто для деплоймент-вывода); в `ProfileVerdict` — плоская копия;
* **`Hypothesis`**: след работы планировщика `GAP_ANALYSIS` (какая гипотеза проверялась и к какому результату привела);
* **`ToolExecution`**: аудит вызова внешней утилиты (имя, аргументы, код возврата, длительность, SHA-256 вывода).

---

## 9. Безопасность окружения и изоляция

* **Exec Gate (`--allow-exec`)**: по умолчанию анализатор работает строго статически и не выполняет код из анализируемого репозитория. Запуск сборок и тестов (`go build`, `go test`) разрешен только при явном указании флага `--allow-exec`.
* **Аудируемость вызовов**: любой запуск дочерних процессов протоколируется в `tool_executions` со сверкой контрольных сумм при повторных прогонах.
* **Изоляция секретов**: файл `.env` с ключами доступа к LLM исключен из репозитория (`.gitignore`), а приватные пути хоста маскируются в отчетах.


## 10. Product B triage: человеческий результат и границы полномочий (2026-10-28)

Product B (`internal/productb/triage`, CLI `izyan triage`) — LLM-first
расследование, готовящее решение **для человека**. Product A остаётся
единственным источником authoritative verdict, negative verification и
VEX; Product B не импортирует `internal/evaluator`, `internal/finding` или
`internal/states` и не передаёт им свой judgment, support или Accept.

Один прогон создаёт `decision-package.v4` из live `assessment.v3`, где четыре оси разделены
структурно:

| Ось | Владелец | Что означает |
|---|---|---|
| `judgment` | модель | собственный вывод расследования (verdict/summary/mechanism), сохраняется дословно |
| `proposed_action` + `premises` | модель формулирует, детерминированный слой пере-выводит premises | конкретное действие для человека и его решающее замыкание посылок |
| `support` | `DeriveSupport` | уровень обоснованности **записанных оснований**, не вероятность |
| `machine_disposition` | composer/policy | единственная машинная рекомендация, baseline, профиль, demotions, residual assumptions, triggers, automation |

`technical_assessment`, `facts`, `falsifier_proofs` и `audit` — записи
детерминированного слоя; модель не может их задать (strict decode
отклоняет). `policy_outcome` не входит в пакет: CI-пороги вычисляются
отдельно и не меняют ни пакет, ни человеческое действие.

### Посылки и support

`DeriveSupport` обходит замыкание `decisive_claim_ids` действия и все их
зависимости. Для каждой посылки он перепроверяет привязку:

* `OBSERVATION_FACT` — канонический `det:`/`obs:` locator выбранной
  попытки, статус `OK`, payload digest, snapshot binding и полнота
  покрытия;
* `QUOTED_TEXT` — проверенный fact gate локатор и quote; доказывает
  наличие текста, не его интерпретацию;
* `FALSIFIER_PROOF` — только `VERIFIED` proof с checker basis,
  condition/claim/subject/snapshot/build bindings и полным покрытием.

Уровни: `INSUFFICIENT` (нет необходимой identity/материала), `LIMITED`
(интерпретация/assumption/неизвестное/противоречие/нестабильность или
непроверенная цитата), `SUBSTANTIATED` (решающие фактические листья
измерены/доказаны, интерпретации заземлены), `PROVED_WITHIN_SCOPE`
(допущенный proof contract покрывает конкретный вывод внутри записанных
records). `MEASURED`, `PROVED`, `INTERPRETED`, `ASSUMED`, `UNRESOLVED` и
`CONFLICTING` — разные основания; citation сама по себе не становится
`MEASURED`, а неподдержанная интерпретация не превращается в proof.
Support не влияет на машинную рекомендацию и не является admission-сигналом.

### Deadness observation, optional proposal, admitted falsifier

`symbol-unreachability` — read-only observation capability: замкнутый
scope, статус и build context наблюдения сохраняются в архиве, но
наблюдение само по себе не становится proof. Product B не запускает
kernel автоматически и не минтит proof из deadness; прежняя
nil-premise-проводка удалена.

`falsifier_proposals` опционален и является запросом на детерминированную
проверку. Admission выполняет только приложенный run-pinned
`condition-catalog.v1` (`--condition-catalog`+`--condition-catalog-hash`):
proposal обязан назвать mandatory `condition_id` и допустимый `kind`, а
verifier проверяет покрытие субъектов по записанным наблюдениям. Один
`VERIFIED` admitted proof может дать машинный reduction; proposal без
допуска, open observation или deadness observation — не могут.

Prompt и `lookup_advisory` показывают фактические `condition_id`/`kind`/
`subjects` привязанного каталога либо честную причину недоступности
machine falsifier proposals. Отсутствие каталога/source/semantic premise
— внешнее ограничение proof capability, не agent-repairable feedback:
repair turn получает только malformed proposal ownership (claim/evidence/
unknown condition). Это сохраняет человеческий результат без превращения
отсутствующего producer'а в обязательный шаг ответа.

### Область решения

`scope` фиксирует pinned snapshot, requested ids, captured records с
sha256, boundary (`EXACT_RECORDS`/`INPUT_MATERIAL_ONLY`) и
открытые границы. Один captured record (frozen advisory или finding на
совместимом транспорте) не создаёт CVE-wide вывод;
модельные `record_ids` не расширяют область. `decision.md` печатает эту
область в основной части карточки.

### Человеческое решение, replay и offline evaluation

Accept/Reject — отдельная append-only коллекция `human-decision.v2`,
привязанная к canonical package hash, branch ID, projection hash и assertion IDs.
Комментарий необязателен; reason code следует из выбора. `environment-assertion.v1`
хранит human-owned ответы с explicit supersession, не code facts или falsifiers.
Двухшаговый environment review передаёт напечатанный `--projection-hash` при
Accept/Reject; writer сравнивает его с текущей проекцией под lock. Supersession
после показа отклоняет старый pin, а не принимает невиденную новую ветвь.
`replay.v2` проверяет hashes, пере-выводит support/machine admissibility и выбор
ветви, копирует assertions/reviews verbatim, не создавая Accept или timestamp.
`human_review_plan` заранее содержит полный finite universe для 0–2 вопросов,
включая `unknown`, с максимум семью обязательными посылками. Действительный
ответ не спрашивается повторно; противоречие даёт `CONTRADICTED`/KEEP_OPEN,
overflow/неполная ветвь — `NOT_DECISION_READY`, без нового исследования человека.
Сравнение с внешним контролем (`triage-evaluation.v1`, `izyan eval triage`) —
отдельный offline-контур с собственным exit 1; live-прогон и replay не
требуют baseline или ground truth. `triage-vex-projection.v1` остаётся
default-off, читает только `machine_disposition` и не является
authoritative Product A VEX.

Исторические схемы (`assessment.v1`/`.v2`, `decision-package.v2`/`.v3`,
`human-decision.v1`, `stability-runs.v1`, `replay.v1`) читаются version-specific
history readers без upgrade authority. Этот раздел описывает контракт, а не
измеренный прирост качества или latency.

### LLM-first multi-agent loop (2026-11-17)

`decision-package.v7` отделяет статус основного ответа от полярности, мнения
ролей и полномочия. `ANSWERED` несёт бинарный `EXPLOITABLE`/`NOT_EXPLOITABLE`
и класс `SUPPORTED`/`INFERRED`; `UNRESOLVED`, `NOT_COVERED` и `NOT_ASSESSED`
не несут полярности. Между review и композицией кодовая фаза ограниченно
добирает read-only свидетельства (до двух проходов, восемь вызовов, 256 КиБ,
60 секунд) и не вызывает модель. Живой полный arm состоит из трёх независимых
сессий:

| Роль | Что создаёт | Что не может |
|---|---|---|
| investigator | `assessment.v4`: claims, evidence, confidence, `negative_argument`, `proposed_action` | authorization, verification status, resolution |
| blind reviewer | собственный `assessment.v4` без candidate/transcript/verification | видеть candidate, blind или review другого прогона |
| adversarial challenge | `adversarial-review.v1`: ACCEPT/UNCERTAIN/DISAGREE + реальные disconfirmation attempts | ACCEPT без собственного tool-backed witness; менять verdict голосованием |

Deterministic verifier проверяет declared evidence, quotes, observations,
falsifier bindings и citations; resolution/composer остаются code-owned.
Prompt исследователя и blind reviewer используют один `AssessmentV4OutputContract`;
raw `obs:`/`det:` id не считается evidence, а hash нельзя угадывать.
`decision-package.v7` публикуется только после verifier, bounded acquisition
и resolution. В нём `triage` отвечает на вопрос об эксплуатируемости для
заданной цели, `recommendation.v4` даёт необязательный совет, а `resolution`
отдельно фиксирует полномочия. `DECIDED`/dispatch требуют
`ANSWERED + COVERED + SUPPORTED`. Карточка начинается с ответа, а не с
перечня условий; не-ANSWERED статусы печатают `Assessment: …`.
reviewer dissent и missing evidence сохраняются как отдельные поля, а не
переписываются в успех. `single_agent` — matched control с тем же investigator
prompt и tools, но без blind/challenge ролей; `full` и `single_agent` нельзя
смешивать в одном сравнении.

Под versioned opt-in `entry-module-exclusion.v1` acquisition проецирует
исходные `affected[]` entries на exact выбранный модуль release-сборки.
Независимый `BindReleasePackageScope` binding и measured build из
`stage0.json` фиксируются вместе с verified `investigation-inputs.json`;
payload binding и inventory/selection streams обязаны воспроизвести их.
`ENTRY_MODULE_EXCLUDED` эмитится только когда complete `go list -m -json all`
показывает `SELECTED`/`NOT_SELECTED`, а admitted rooted `go list -deps`
closure даёт `NOT_LINKED` для того же exact declared/effective coordinate.
Факт несёт original entry index, covered branch keys и owner/session/payload
refs и снимает только `SIBLING_ENTRY_OPEN` этого entry; `LINKED` остаётся
inventory evidence, отсутствующие или truncated measurements дают типизированный
`UNKNOWN`, а не синтезированное отсутствие. Historical records без policy
воспроизводятся без изменений.

Scope binding различает executable release и library/API root. Пустой
`ReleasePackageScope.Kind` — прежний release-контракт; `library-root`
допускает ровно один non-test root package без `main`, с exact pinned import
path. `AdmitEntrypoint` для release scope не ослаблен, library-root проходит
отдельный `AdmitLibraryRoot`; rooted operation census для library scope берёт
`init`/var-инициализаторы и exported top-level funcs/methods этого root'а.
Literal `.` разрешён только как точный repo-root entrypoint; `./.`, `./` и
path-escape формы отвергаются. Binding hash для пустого kind не меняется,
поэтому исторические release-scope artifacts сохраняют identity.

Для v4 OPERATION-premise добавлен defensive rooted operation census.
Acquisition pass 1 измеряет release entrypoint inventory в собственной
сессии; pass 2 отправляет один `rooted_operation_census` batch с raw
inventory digest, exact selector'ами и canonical requirement hash'ами.
Capability `acquisition_census` есть только у prepared acquisition-сессии:
investigator/blind/challenge её не видят. Producer ограниченно захватывает
только snapshot-anchored bytes выбранного closure, проверяет каждый файл по
canonical manifest, offline type-check'ит и обходит roots без branch shortcuts.
Live и replay запускают один strict reducer: он заново пересчитывает census из
архивных bytes против независимых `ReleaseScopeBinding`, inventory и
requirement binding и отвергает несовпадающие аргументы, self-hash и
producing-call key set. `MAY_INVOKE`, `UNRESOLVED`, opaque dispatch,
build-sensitive source, native code, directives, timeout и budget exhaustion
остаются exact residual; только `COMPLETE + NO_INVOCATION_ROUTE` с
grounded reviewed descriptor и exact original affected index проецирует
`DEFECT_OPERATION_ABSENT` с basis `ROOTED_NO_INVOCATION`. Legacy/raw operation
locator без этого basis на v4 не блокирует premise; `MAY_INVOKE` никогда не
становится positive finding'ом. Если primary affected entry не содержит
structured symbol path, reviewed operation допускается только через versioned
digest-bound supplemental relation: primary digest+index → supplemental
digest+index+imports/symbols, с value receiver и повторным хешированием
архивных supplemental bytes. Relation не переопределяет primary structured
path и не создаёт отдельную bare-symbol branch.
Тот же producer может приложить versioned source-only attachment
(`rooted-operation-census-receipt.v2`): полные effective module ZIP'ы из
объявленного download cache, snapshot-anchored `go.sum` и exact selection
reference из pass-1 inventory. Каждый ZIP аутентифицируется full-version `h1`
из этого `go.sum`; контрольная сумма `/go.mod` проверяется отдельно по
литеральному имени `go.mod`. Для legacy-модуля без root `go.mod` (например
`+incompatible`) отдельный `.mod` проверяется по `/go.mod` h1 и module identity,
а отсутствие `go` directive трактуется как явно версионированный default, не
как произвольный host toolchain. Набор файлов и объединение их импортов
сверяются с измерением пакета. ZIP и `go.sum` читаются относительно
закреплённых дескрипторов каталогов; на платформах без нужных гарантий
захват недоступен. Извлечённые каталоги module cache и `.ziphash` не
используются. Attachment только валидируется live и replay
одинаковым planner/verifier'ом и никогда не входит в census или проекцию:
v2 receipt не может дать qualified finding, а missing/oversized/unverified
archive оставляет операцию открытой.

Для launcher-роли добавлен отдельный offline producer
`rooted-launcher-census.v1`: тот же admitted source closure и unpruned typed
graph сначала инвентаризируют deduplicated sites до анализа guards,
после чего polarity измеряется по каждому route edge отдельно. Локальные
bool/string значения, nonescaping value-struct поля и direct by-value wrapper
arguments распространяются с ordered writes; `if`/`else`, negation,
string-mode comparisons и early returns дают `PROVED_TRUE`/`PROVED_FALSE`
именно для фактически взятого edge, а unmodeled input, alias, writer или
control transfer остаются `UNKNOWN`. `go`/`defer` используют значения на
момент scheduling и не утверждают execution или timing. `COMPLETE_EMPTY`
выводится только из closed coverage с нулём sites, `ALL_DISABLED` — только
когда каждая route имеет measured false cut; измеренный enabled route
сохраняется как `ENABLED_ROUTE` даже при открытых соседних routes, иначе
сертификат `OPEN`. Certificate фиксирует scope, inventory/content refs,
canonical catalogue digest, source-profile policy, graph coverage, sites,
route proofs или cuts и типизированные residuals. Replay заново считает
certificate из pins и архивных bytes; source, route-state и output budgets,
timeout и неполная route coverage дают открытый residual, а не усечённый
отрицательный сертификат, и stored rows/`Complete` не дают admission.
Несмоделированные `switch`/type-switch/`select` join'ы инвалидируют
накопленные значения, range-таргеты и loop-carried writers остаются
`UNKNOWN`, promoted method receivers и interface-равенства без dynamic type
не дают cut'а. Каждый inventoried call edge, включая прямые literal
invocation и literal range iterator, обязан быть учтён живым route state
или проверенным cut state; иначе сертификат остаётся `OPEN`. Call-site inventory
канонизирован по scope, call-файлу/дайджесту, span и exact callee, а
malformed catalogue-координаты отвергаются до digest и coverage.

В v4 launcher admission authority задаёт не producer, а независимый
reviewed material `launcher-authority.v1`, опционально переданный через
`--investigation-inputs`. Кроме `SOURCE_DEFAULTS_ONLY` схема знает отдельный
`SOURCE_ARGUMENT_SELECTION` с exact argv и HTTP diagnostics mode; он не
считается source default. Текущий source-only census этот режим не измеряет,
поэтому cohort отказывает ему fail-closed и не выдаёт pin. Blob (до 64 KiB, до 256 requirement rows) архивируется
байт-в-байт по digest и восстанавливается только из verified
`investigation-inputs.json`; projection хранит лишь digest, размер и
digest-addressed path. Authority фиксирует prepared release scope hash,
именованный profile, exact primary advisory digest, source-only configuration
`SOURCE_DEFAULTS_ONLY` и canonical catalogue; каждая row называет canonical
requirement hash, original affected index/module и ровно те mechanism branches,
для которых ревьюер объявил каталог исчерпывающим. Entry-wide expansion row не
является authority на соседние branches. Planner и qualifier выводят один
immutable cohort из этих входов; prepared pin едет только в acquisition
`ToolRequest` после того, как `Runner.Run` воспроизвёл requirement и release
bindings, и обе CLI-фабрики ставят его session input. Investigator/blind/
challenge и sessions без authority pin не видят launcher capability.

Live и replay используют один strict reducer: он join'ит ровно один
successful pass-2 launcher receipt к его полному acquisition-owned observation
key и один successful pass-1 release inventory к raw ref, проверяет run/
session/role/phase/tool/status, canonical arguments, payload digest,
outer/envelope completeness, 128 KiB proof bound и записанный byte count,
после чего заново пересчитывает certificate из archived source bytes против
независимых pins. Пересчитанные findings, observation refs и rebuilt answer
обязаны совпасть с live. Только полностью воспроизведённый
`COMPLETE + Coverage.Closed`, без residuals, `COMPLETE_EMPTY`/`ALL_DISABLED`
проецирует exact `COMMON_BLOCKER` с basis `ROOTED_LAUNCHER_CENSUS` на каждый
authorized key; `ENABLED_ROUTE` и `OPEN` дают typed
`LAUNCHER_CENSUS_UNRESOLVED` для той же premise. Enabled/open receipts
неполярны: они не дают positive finding, generic entry-wide exclusion или
закрытия sibling branch. Admission хранится только в qualifier-owned
non-serialized map: сериализованный finding, completeness flag, stored
certificate rows или отсутствующая authority не дают authority. Publication и
offline replay получают authority blob только из verified
`ReadInvestigationInputs` и проходят общий `rebuildV7AnswerFromRecord`; proof
payload никогда не восполняет отсутствующий material, а старые artifacts
сохраняют свои hashes, когда launcher material/tool отсутствуют. Границы
прежние: 2 pass, 8 calls, 256 KiB accepted payload, 60 секунд, 120 KiB typed
payload и 128 KiB full proof envelope.

Reviewed universe задаёт ревьюер; анализатор доказывает coverage только внутри
него. Source-only configuration не утверждает отсутствие runtime overrides:
unknown overrides, indirect callbacks, reflection, plugins, code generation,
unsupported dispatch, missing routes, cancellation и exhaustion остаются
открытыми. Реальные Caddy/Headscale/Echo цели и deployment/runtime
эксплуатация этим контуром не измеряются.

Измерение 2026-11-22 показало, что pinned source closures для Echo
`./middleware` и Gitleaks `.` не помещаются в 256 KiB source cap
(2,338,541 и 8,596,009 Go bytes соответственно). Это исключает только путь
«весь closure в одном proof», но не доказывает, что минимальный проверяемый
proof слишком велик. Останавливать допуск источников из-за этих чисел было
неверно: существующие fixture lanes остаются `UNRESOLVED / COVERED` до
реализации root admission и coverage, без допущенного certificate. Отказ
capture, typecheck, coverage или бюджета остаётся открытым residual и никогда
не превращается в partial negative. Порядок работ — в
`docs/dev/gap-analysis.md`: сначала exact roots и reviewed requirements, затем
пригодные для verifier'а источники, и только потом проверка source/receipt
limits. Digest подтверждает bytes, но не их поведение.

### Rooted pass-one attestation (staged v5, 2026-11-23)

Staged v5 acquisition больше не перевозит raw `package-inventory` как pass-one
ответ. `PrepareRootedCasePins` фиксирует canonical `rooted-build-request.v1` из
независимых case material, а private worker измеряет ровно два `go list` потока
в pin'ованном checkout, module store и Go distribution и подписывает Ed25519
attestation. Triage проверяет request digest, trust epoch, signed statement и
exact openings, затем `RederiveRootedBuildFindings` повторяет projection из
`acquisition-observation-archive.v3`. Запись `evidence-acquisition.v5` не
содержит `RecordedObservation`, source spans или private handles; pass two
остаётся пустым, portable `decision-package.v8` не регистрируется. Исторические
v4 readers и writers не меняются.

Pinned fixture gate (`-lanes echo,gitleaks`, required fixtures, 2026-11-23)
прошёл 7/7 тестов и обе новые проверки получили **complete compact
attestation** (`QUALIFIED`). Для graph-only selected modules, которые не
владеют выбранными пакетами и отсутствуют в release `go.sum`, worker
использует подписанный `ModuleStore` manifest как независимый anchor;
package-owning modules по-прежнему требуют ZIP + go.mod из `go.sum`.

| Lane | variant | request | raw package/module | typed | envelope | reservation до → после | elapsed | calls |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Echo | operation | 4,017 | 534,994 / 10,452 | 1,887 | 9,446 | 262,144 → 252,698 | 4.537 s | 1 |
| Gitleaks | launcher | 4,917 | 1,025,803 / 71,281 | 1,897 | 2,128 | 262,144 → 260,016 | 18.282 s | 1 |

`after = before − accepted envelope bytes` выполняется в обеих строках.
Echo `affected[1]` sibling exclusion спроецирован как qualified; parent
остаётся LINKED, `affected[0]` открыт. Gitleaks обе launcher obligations
остаются открытыми, потому что pass two ещё не реализован. Оба ответа —
`UNRESOLVED / COVERED`; pass two, census frontier, portable publication и
offline decision остаются открытыми. Живой module-expansion cap поднят до
512 MiB; это ephemeral worker limit, не proof/envelope budget.

Проверенный на 2026-11-17 факт: Caddy single-agent и полный Gemini-прогон
дошли до `executed`; полный вернул `DECIDED/EXPLOITABLE/REMEDIATE` с
`AGENT_AUTO`. Reviewer в этом прогоне был той же модели с явным
`--allow-correlated-review`, поэтому это доказательство исполняемости
контура, а не независимости reviewer'а и не сравнение качества.

### Один investigator, одна registry, одна проекция (Phase 4)

Recovery Tasks 8–14 переносят capabilities до завершения cutover. Focused
preservation gate не заменяет owner-run integration/corpus и paired measurement.

| Ответственность | Единственный владелец | Что снято |
|---|---|---|
| Живое человеческое расследование | `internal/productb/triage` (`izyan triage`) | живой agent harness в `izyan research`; R5 flow-драйвер; R6 planner/reassessor |
| Доказательная authority | `internal/evaluator`, `internal/finding`, `internal/states` | `research` больше не собирает собственный verdict compiler |
| Capability/observation registry | `internal/evidencetools` (`ToolContract`) | дублирующие allowlist'ы и confidence-map'ы брокеров |
| Человеческая live-проекция | `decision-package.v4` + `DeriveSupport` + captured `human_review_plan` | Historical `decision-artifact/1` не current human package; pure validators сохранены |

`izyan research` сохраняет только доказательную половину: детерминированную
полосу (`RunDeterministic`), верификатор решения (`VerifyDecision`),
bounded verification plan (`RunVerificationPlanAudited`) и replay
сохранённого хода (`LoadPersistedAgentTurn`). Он не запускает модель,
не эмитит triage action/support package. Current `/5` публикуется canonical
`finding.Project` через exact-record/requested-case adapter со fresh admission.
Historical `/3`, `/4`, slice2 и flow проигрываются через `eval research-replay`
с original bytes/timestamps, `historical_only=true`, `current_admission=false`.
Retained offline `--decision-ready --deterministic-only` probe и recorded-flow
replay имеют реальную семантику; migrated census использует ordinary `research`.

Замороженный B1 (`internal/productb/research`) — evaluation control:
доступен только как `izyan eval research-b1`, с неизменными prompt, model key
и container image. Он не является вторым продуктовым runtime'ом.

## Definitive verdicts: outcome, requested finding and scope (2026-10-26)

The publication contract changed from "verdict or abstain" to three explicit
assessment outcomes. `assessment_outcome: DECIDED` publishes one of
`EXPLOITABLE` / `NOT_AFFECTED` / `NO_EXPLOIT_PATH_FOUND`;
`EXTERNAL_DEPENDENCY` publishes `INCONCLUSIVE` plus the named external facts that
would change the answer; `FAILED` publishes **no verdict** and carries typed
failure codes (`owner/code`) with a diagnostic report. `FAILED` is an analysis
refusal, not a vulnerability verdict. Claims keep `TRUE`/`FALSE`/`UNKNOWN`, so a
failed measurement leaves its claim `UNKNOWN` — the terminal classification
changes, the evidence does not.

The request pipeline is:

```text
CREATED -> SNAPSHOT_PRODUCT -> RESOLVE_VULNERABILITY (exact pin)
  -> DISCOVER_RECORDS -> per-record assessment (CHECK_AFFECTED ... EVALUATE_VERDICT)
  -> ASSESS_RELATED_RECORDS -> COMPOSE_REQUESTED_FINDING -> BUILD_REPORT
```

Discovery (`related`, aliases) nominates candidate records only. A directional
CVE attribution is a separate admitted proposition: the record's own id/alias, or
captured publisher/CNA material bound to the implementation, entry and fix.
Children are separate cases pinned to their own exact bytes; no claims, reviews,
proposals or conclusions cross the boundary. Composition is positive-only and
per profile/build; candidate negatives never close a CVE, and a CVE-wide negative
requires a declared, digest-pinned, completely enumerated corpus whose boundary
is stated verbatim.

`transport-peer` marks a witness-proved peer-input boundary and carries the
mandatory limitation that deployed adversary access is a separate question.

Specialized checkers are capabilities, not defaults. The rooted transport proof
runs only after `Index.TransportProofRequestFor` establishes applicability from
the affected module's own production source — a peer-frame loop that dispatches
on stream admission and stream reset — and returns the discovered mechanism with
the request; `ProveServerTransport` supplies no mechanism default, so an unnamed
mechanism yields a typed gap instead of an assumed lifecycle. The content
(fix) proof likewise runs only after `fixbinding.FixApplicability` resolves at
least one supported security operation in the captured material. A refused
capability is recorded as an observation: the model's nominated protocol role,
its condition params and advisory prose never dispatch a checker, and a refusal
never blocks an independent investigation.
Listener locality (Unix/loopback binding, ClusterIP) no longer selects a trusted
profile: trust needs an operator assertion or an admitted deployment policy.

Every consumer (JSON, Markdown, CLI, scan/eval, tracker, justification,
remediation, research, OpenVEX, CycloneDX) renders the single `requested_finding`
projection; the FINAL envelope is the publish authority, not the workflow
position. See `docs/dev/plans/2026-10-26-02-definitive-verdict.md` (+ Addendum A)
and the measured calibration `docs/dev/reports/2026-10-26-definitive-verdict-calibration.md`.

## Contextual independent fix captures (2026-10-29)

Content proofs use `fixbinding/re-derivation/3`. `AdmissionInput` carries the
caller's current product, vulnerability, exact advisory capture/pin, affected
selection and evidence. `Admit`, `Persist`, `Readmit` and `AdmitModelProof` require
this context; model-only historical proofs have no authority. `Derive` is pure
diagnostic reconstruction. `CaptureDigest` binds complete capture premises into
binding and cover identity. Direct `PatchSources`/`External` maps are projections,
recomputed from independently captured premises or the existing selected splice.

The product t1 manifest authenticates checksum and selection metadata only.
Independent archive h1 plus exact module/version establishes source identity;
complete tree carriers reconcile against that archive. Neither product-local
digests nor vendor membership become independent upstream identity. The existing
rootcause resolver produces both analyze and canonical research proofs; research
retains the real model, advisory capture and evidence before existing assessment.
No new semantic engine or negative-admission rule is introduced.
