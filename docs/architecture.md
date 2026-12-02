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
        RepMD["report.md / report.en.md (human)"]
        RepAudit["report.audit.md / report.audit.en.md (аудит)"]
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
* **Снимок продукта**: путь к Go-репозиторию (`--repo`), опционально собранный бинарник релиза (`--binary` для извлечения `build info`), версия тулчейна (`--release-go-version` или директива в `go.mod`), флаги сборки (`--build-tags`, `--goos`, `--goarch`);
* **Манифесты развёртывания**: путь к каталогу, внешнему GitOps-репозиторию или архиву чарта (`.tgz`, `.tar.gz`, `.zip`) через `--deploy-manifests`, с автообнаружением в каталогах `deploy/`, `helm/`, `deployments/`;
* **Параметры управления**: режим целевого периметра (`--perimeter auto|cluster|public`), режим AI-исследователя (`--cve-analysis`), семантическое извлечение тикета (`--llm-intake`), флаг fail-fast (`--strict-llm`), отключение LLM (`--deterministic-only`), экспертный базис локуса (`--non-locus-basis`, `--accept-locus-proposals`), разрешение выполнения бинарников репозитория (`--allow-exec`), лимиты памяти (`--mem-limit`).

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

    CHECK_AFFECTED -->|Пакет/версия вне сборки| StateNotAffected["NOT_AFFECTED<br>(детерминистически)"]

    subgraph G2 ["Фаза 2: Моделирование эксплойта"]
        CHECK_AFFECTED -->|Код в сборке| RESOLVE_ROOT_CAUSE["RESOLVE_ROOT_CAUSE<br><i>(AST коммита + опция: --cve-analysis)</i>"]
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
        StateNotAffected --> BUILD_REPORT
        EVALUATE_VERDICT --> BUILD_REPORT["BUILD_REPORT<br>(report.md + report.audit.md, OpenVEX, CycloneDX)"]
        BUILD_REPORT --> COMPLETED
    end

    CHECK_AFFECTED -.->|Ошибка| FAILED
    RESOLVE_ROOT_CAUSE -.->|Дефект не найден| INCONCLUSIVE
```

### Описание стадий стейт-машины

| Состояние | Отвечает на вопрос | Инструменты и методы | Выходные данные |
|---|---|---|---|
| **`SNAPSHOT_PRODUCT`** | «В каком окружении анализируется проект?» | Чтение `go.mod`, `go.sum`, `vendor/modules.txt`, git-коммита, определение локального или целевого Go SDK. | `domain.ProductSnapshot` |
| **`RESOLVE_VULNERABILITY`** | «Что задекларировано в advisory?» | Парсинг OSV JSON, нормализация semver-диапазонов, извлечение affected packages/symbols/aliases. | `domain.Vulnerability` |
| **`CHECK_AFFECTED`** | «Входит ли уязвимый код в сборку продукта?» | `go list -m all` (модуль и версия), `go list -deps` (наличие уязвимого пакета в графе сборки), semver-проверка. Если пакет отсутствует — немедленный переход к `NOT_AFFECTED`. | `domain.AffectedResult` |
| **`RESOLVE_ROOT_CAUSE`** | «Где конкретно в коде зависимости находится дефект?» | Загрузка `git diff` фиксирующего коммита, AST-поиск изменённых функций в исходниках зависимости (`FindSymbol`), локализация дефектного локуса (`DefectLocus`). При `--cve-analysis` — запуск автономного AI-исследования. | `domain.RootCauseModel` |
| **`BUILD_EXPLOIT_MODEL`** | «Какие обязательные условия нужны для эксплуатации?» | Классификация уязвимости по CWE и ключевым словам (`internal/exploit`), выбор декларативных паттернов условий (достижимость, внешний ввод, валидация, конфигурация). | `domain.ExploitModel` |
| **`COLLECT_EVIDENCE`** | «Что реально делает код продукта по отношению к дефекту?» | Запуск `govulncheck` (call graph), собственный компиляторный статический анализ (`internal/goanalysis`): поиск вызовов, трассировка происхождения данных (data provenance), поиск санитизаторов и гардов, сетевые слушатели. | `domain.EvidenceGraph` |
| **`EVALUATE_CONDITIONS`** | «Выполняются ли обязательные условия атаки?» | Детерминистические оценщики (`internal/evaluator`): оценка истинности условий (TRUE/FALSE/UNKNOWN) на основе собранных фактов. | Набор `domain.Claim` |
| **`GAP_ANALYSIS`** | «Можно ли устранить пробелы в доказательствах?» | Ограниченный цикл планирования гипотез: целенаправленные повторные трассировки аргументов вглубь дерева вызовов до фикспоинта или исчерпания бюджета. | Новые `Evidence` |
| **`NEGATIVE_CHECK`** | «Действительно ли условие невозможно (нет ли обходов)?» | Негативный верификатор (`Verifier`): проверка отсутствия динамических обходов (рефлексия `reflect`, небезопасные указатели `unsafe`, теги сборки `//go:build`, диспетчеризация через интерфейсы, missing-call гейт). | `NegativeVerification` (`VERIFIED` / `CONTRADICTED` / `INSUFFICIENT_SCOPE`) |
| **`REVIEW`** | «Нет ли структурных или логических противоречий?» | Структурные инварианты (запрет TRUE без evidence, запрет FALSE без NV) + опциональный семантический LLM-ревьюер. | `ReviewFindings` |
| **`REPAIR_ANALYSIS`** | «Как устранить замечания ревью?» | Безопасная демоция (понижение) сомнительных claims из FALSE в `UNKNOWN`. | Обновленные `Claim` |
| **`EVALUATE_VERDICT`** | «Каков итоговый статус эксплуатируемости?» | Детерминистическая матрица вычисления вердикта (`NOT_AFFECTED`, `NO_EXPLOIT_PATH_FOUND`, `EXPLOITABLE`, `INCONCLUSIVE`). | Итоговый вердикт |
| **`BUILD_REPORT`** | «Как представить результат человеку и системам?» | Генерация двуязычного human-отчёта (`report.md`, `report.en.md`) и технического аудита (`report.audit.md`, `report.audit.en.md`), формирование VEX-документов (`openvex.json`, `cyclonedx.json`). | Выходные файлы |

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
* **Missing-Call Safety Gate**: защитный предохранитель `DepInvocationState`. Если уязвимость вызвана отсутствием обязательной проверки в коде библиотеки (GO-2020-0017 в `jwt-go`), отсутствие вызова проверки блокирует отрицательный вывод и сохраняет вердикт `INCONCLUSIVE`.

### 4.3. База знаний экосистемы (Knowledge Base)
Семантика публичных функций Go вынесена из исполняемого кода в декларативную JSON-базу знаний ([`internal/goanalysis/knowledge.json`](../internal/goanalysis/knowledge.json)):
* Описывает семантику листовых вызовов: источники данных (`os.Getenv`), проброс данных (passthrough: `io.ReadAll`, `bytes.NewBuffer`), санитизаторы, сетевые листенеры (`net.Listen`) и конфигурационные теги структур (`yaml`, `json`, `env`);
* Поддерживает бескомпиляционное расширение через оверлей `--knowledge <file>` для описания внутренних корпоративных библиотек продукта;
* Версионируется (`schema_version`, `data_version`) и хешируется (`digest=sha256`) для 100% воспроизводимости аудита.

---

## 5. Подсистема отчётности (Reporting Architecture)

Подсистема генерации отчётов ([`internal/report`](../internal/report/)) разделяет результат на два документа: короткий человекочитаемый отчёт и полный технический аудит.

**Человекочитаемый отчёт** (`report.md` / `report.en.md`) — tracker-ready документ с фиксированной структурой из девяти разделов:

```text
┌─────────────────────────────────────────────────────────┐
│ # <VULN-ID> — <краткая суть уязвимости>                 │
├─────────────────────────────────────────────────────────┤
│ ## Результат: <вердикт>                                 │  <-- Вердикт, исходная критичность,
│                                                         │      итоговый приоритет, короткая причина
│ ## В чём уязвимость                                     │
│ ## Почему она применима / не применима к этому продукту │
│ ## Что подтверждено                                     │
│ ## Что не удалось подтвердить                           │  <-- + что может изменить оценку
│ ## Оценка и приоритет                                   │
│ ## Рекомендация по исправлению                          │  <-- Команды go get / go mod tidy
│ ## Использование AI                                     │
│ ## Ссылка на технический аудит                          │
└─────────────────────────────────────────────────────────┘
```

Весь технический dossier — полные claims с evidence IDs, реестр доказательств, data flows, журнал инструментов, машинные гипотезы, матрица профилей периметров и полные limitations — вынесен в **технический аудит** (`report.audit.md` / `report.audit.en.md`) и машинный `report.json`. Гипотетические профили развёртывания показываются в human-отчёте только как условия возможной переоценки, без альтернативных вердиктов.

### Triage без эскалации

Контекстный анализ ([`internal/risk`](../internal/risk/)) никогда не повышает исходную severity и приоритет advisory: итоговый приоритет не срочнее `base_priority`, числовой score не выше исходного балла. Диспозиция triage фиксируется полем `triage_disposition`:

* `UNCHANGED` — эксплуатируемость подтверждена, оснований для снижения не найдено;
* `LOWERED` — снижение только по доказанному структурному loopback/unix-контролю (не более двух уровней, с насыщением на P3);
* `DISMISSED` — `NOT_AFFECTED` / `NO_EXPLOIT_PATH_FOUND` с доказанным основанием закрытия;
* `INCONCLUSIVE` — недостаток данных: исходный приоритет сохраняется точно, автоматической демоции нет.

Отсутствие обнаруженного сетевого слушателя (`exposure = NONE`) — это «нет разрешённого факта», а не доказательство изоляции: оно не снижает приоритет. Наблюдаемая аутентификация без доказанного покрытия пути (B7) также не является основанием для снижения.

### Поддерживаемые форматы:
1. **`report.md` (RU) / `report.en.md` (EN)**: короткий человекочитаемый отчёт, пригодный для вставки в задачу трекера без редактирования;
2. **`report.audit.md` / `report.audit.en.md`**: технический аудит для эксперта, отладки и воспроизводимости решения;
3. **`openvex.json`**: стандартизированный VEX-документ (Vulnerability Exploitability eXchange);
4. **`cyclonedx.json`**: VEX-расширение в формате CycloneDX;
5. **`report.json`**: полный машиночитаемый снимок досье со всеми доказательствами и ограничениями.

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
        SelectTarget -->|public / unknown| TargetZT["Целевой: Zero Trust<br>Вердикт: INCONCLUSIVE<br>(базовый приоритет сохранён)"]
    end

    subgraph ReportOutput ["Отчётность"]
        TargetCP --> Matrix["Матрица профилей периметров<br>в report.audit.md / report.json"]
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
* **`ThreatProfile`**: профиль модели угроз (`zero_trust` или `cluster_perimeter`) с отдельным вердиктом, приоритетом триажа и обоснованием;
* **`EvidenceGraph`**: направленный граф доказательств, где каждый узел несет криптографический хеш факта, источник его происхождения (`provenance`) и уровень надежности;
* **`Claim`**: формальное утверждение об обязательности и истинности условия эксплуатации (`ConditionID`, `State`: TRUE / FALSE / UNKNOWN, `Falsifier`, результат `NegativeVerification`, список `Limitations`);
* **`Hypothesis`**: след работы планировщика `GAP_ANALYSIS` (какая гипотеза проверялась и к какому результату привела);
* **`ToolExecution`**: аудит вызова внешней утилиты (имя, аргументы, код возврата, длительность, SHA-256 вывода).

---

## 9. Безопасность окружения и изоляция

* **Exec Gate (`--allow-exec`)**: по умолчанию анализатор работает строго статически и не выполняет код из анализируемого репозитория. Запуск сборок и тестов (`go build`, `go test`) разрешен только при явном указании флага `--allow-exec`.
* **Аудируемость вызовов**: любой запуск дочерних процессов протоколируется в `tool_executions` со сверкой контрольных сумм при повторных прогонах.
* **Изоляция секретов**: файл `.env` с ключами доступа к LLM исключен из репозитория (`.gitignore`), а приватные пути хоста маскируются в отчетах.

---

## 10. Lean-контур триажа (`internal/triage`)

`izyan triage` — отдельный от legacy-анализатора контур: одна advisory, один
снапшот, один вердикт. Он не строит полную модель эксплойта, а проверяет
claims модели детерминированными измерениями. Реализация —
[`internal/triage`](../internal/triage/); полные правила форм, проверок и
output — в [`lean-triage.md`](lean-triage.md).

Поток данных:

1. **Предварительные измерения снапшота.** `LoadModuleGraph` читает
   `vendor/modules.txt` или `go.mod` без вызова Go-toolchain; измеряются
   shipped-surface (`first_party` — импорт-замыкание `main`-пакетов),
   toolchain (`measureToolchain`) и дистрибутив (`scanDistribution`).
   Advisory резолвится через OSV и кэш, исходники затронутых модулей
   материализуются из `vendor`, module cache или `go mod download`.
   `PreMeasure` выполняет стартовый набор наблюдений (чтения, поиски,
   объявления, версии модулей, call-graph в режиме `always`) — модель
   стартует не с пустого места.
2. **Сессия модели.** Один system-prompt и один user-prompt с кейсом,
   фактами продукта, исходниками зависимостей, advisory и справкой
   инструментов. Модель отвечает одним JSON-объектом: tool call или final
   answer. Доступны `read`, `search`, `symbols`, `modules`, `fetch`,
   `fixcheck`, `releasecheck`, `generated`, `govulncheck`; бюджеты — 24
   tool-вызова, 40 model-вызовов, 10 минут, 2 repair-тура.
3. **Верификация claims.** Каждый claim объявляет `check`, `subject`,
   `scope` и цитирует наблюдения. Runtime повторно исполняет наблюдение,
   сравнивает канонический текст и SHA-256, затем сам вычисляет предикат
   (`checks.go`). Статус — `VERIFIED`, `REFUTED` или `UNVERIFIED`; роль —
   decisive или supporting. Refuted/unverified decisive claim делает ответ
   `UNKNOWN`; failed supporting claim просто не считается.
4. **Политика категорий.** `policy.go` связывает субъекты с записями
   advisory, проверяет полноту формы по каждой записи и вычисляет
   `PolicyResult`: `accepted`, `reasons`, `basis`, `obligations`,
   `unmeasured`. Формы — `vulnerable`, `code_not_present`,
   `code_not_reachable`, `requires_*`, `*_protected`, `false_positive` и
   `uncertain` — описаны в [`lean-triage.md`](lean-triage.md). Ни одна
   категория не принимается без проверенных claims; негатив без полной
   формы не принимается.
5. **Runtime-замыкания и completion-проход.** `absent_modules` закрывает
   `code_not_present`, когда все модули отсутствуют, а все пути advisory
   отсутствуют в `all_go`; `fixed_code` — когда установленные пакеты
   байт-в-байт совпадают с исправленным релизом; `completed` дополняет
   категорию модели фактами, которые она сама подняла. Замыкания сами
   синтезируют и верифицируют наблюдения, пишут `policy.closed`,
   `policy.model_category` и `policy.synthesized` и не добавляют ход
   модели. После них release-доказательство может заменить категорию на
   `code_not_present`, если покрыт весь набор.
6. **Читатели поверхности, toolchain и дистрибутива.** Shipped-surface
   ограничивает `first_party` измеренным замыканием `main`-пакетов;
   `measureToolchain` выбирает релиз Go (бинарь > `--go-version` > тикет >
   `go.mod`); `scanDistribution` обходит бинарь, каталог или ZIP и читает
   каждый Go-бинарь через `debug/buildinfo`.
7. **Отчёт.** `decision.json` (схема `lean-triage/v1`), `decision.md`,
   `vex.json` и `transcript.jsonl`.

**Что детерминировано.** Модель авторствует только предложение: категорию,
claims и open questions. Runtime владеет наблюдениями, их хешами, статусами
верификации, политикой, замыканиями и вердиктом; модель не может записать
`status`, `basis` или `policy` и не может усилить негатив.

**Инварианты.** `NOT_AFFECTED` публикуется только с проверенной формой;
`UNKNOWN` называет недостающий факт; вердикт без проверенных claims
невозможен; runtime-замыкание решает только на собственных проверенных
фактах; в движке нет логики конкретной CVE, продукта или класса уязвимости.
