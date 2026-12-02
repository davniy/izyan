# Governing specification: модуль анализа эксплуатируемости уязвимостей

## 1. Назначение

Сервис на Go анализирует уязвимость относительно конкретного snapshot продукта и формирует воспроизводимый verdict с доказательствами.

Настоящий документ описывает **Product A** — канонический контур анализа и
формального доказательства. Разделы §12, §13, §19, §20, §21 и §26–§28 задают
обязательные ограничения Product A (включая запрет недетерминированного
verdict и требование negative verification для safe FALSE) и не ослабляются
другим контуром. Отдельный operational-контур **Product B triage**
(`agent_auto`) определён в §29: он может автоматически завершать triage на
основе расследования LLM, обязательного состязательного review и проверки
узких типизированных утверждений, но его `FinalResolution` не является
Product A `Claim`, `NegativeVerification`, `VerdictResult` или VEX-доказательством.
Нормативная спецификация контрактов — `docs/dev/specs/llm-first-agent-auto-spec.md`.

Ключевой вопрос: не «достижима ли уязвимая функция?», а «выполняются ли обязательные условия эксплуатации конкретной уязвимости?». Reachability является одним из условий, но не заменяет exploitability analysis.

## 2. Архитектура

```text
Task Tracker
  -> Vulnerability Intake
  -> Affected Resolver
  -> Root Cause Resolver
  -> Exploit Condition Builder
  -> Evidence Pipeline
  -> EvidenceGraph
  -> Condition Evaluator
  -> Negative Check
  -> Reviewer
  -> Deterministic Verdict Engine
  -> Report
```

Remediation — отдельный workflow.

## 3. AnalysisCase

```go
type AnalysisCase struct {
    ID            CaseID
    Vulnerability Vulnerability
    Product       ProductSnapshot
    Affected      *AffectedResult
    RootCause     *RootCauseModel
    Exploit       *ExploitModel
    EvidenceGraph EvidenceGraph
    Claims        []Claim
    Reviews       []Review
    Verdict       *VerdictResult
    Workflow      WorkflowStatus
}
```

Persisted `AnalysisCase`, а не LLM conversation, является источником истины.

## 4. ProductSnapshot

Любой вывод привязан к конкретному состоянию продукта:

- repository;
- commit/tag;
- Go version;
- GOOS/GOARCH;
- build tags;
- CGO;
- vendor mode;
- `go.work`;
- `replace` directives.

Без конкретного commit/tag финальный verdict запрещён.

## 5. Vulnerability model

Нормализуются:

- CVE/GO/GHSA и aliases;
- module/package;
- affected ranges;
- fixed versions;
- affected symbols;
- description/summary;
- CWE;
- references;
- provenance каждого существенного поля.

Источники: Go Vulnerability Database, OSV, GHSA/vendor advisory, task tracker, внутренние источники.

## 6. Affected Resolver

Дешёвые детерминированные проверки выполняются первыми:

```text
dependency exists?
 -> affected version?
 -> package present?
 -> relevant build?
```

Используются `go list -m -json all`, `go list -deps -json`, `go mod graph` и build context.

Если версия вне affected range — `NOT_AFFECTED` без LLM-heavy анализа.

## 7. RootCauseModel

Root cause — самостоятельная проверяемая сущность:

```go
type RootCause struct {
    Package     string
    Symbol      string
    Role        RootCauseRole
    Mechanism   string
    EvidenceIDs []EvidenceID
}
```

Статусы: `RESOLVED`, `AMBIGUOUS`, `NOT_FOUND`.

Приоритет источников:

1. явные affected symbols;
2. fix commit/patch;
3. vulnerable source;
4. vendor advisory;
5. CVE description/CWE.

LLM формирует кандидатов, но кандидат обязан пройти verification: symbol exists, принадлежит affected package, patch/source подтверждают механизм. Неоднозначный root cause — это незавершённый анализ кода, поэтому он даёт `assessment_outcome=FAILED` с типизированной причиной (`ROOT_CAUSE_UNRESOLVED`), а не `INCONCLUSIVE` (см. §28).

## 8. ExploitModel

После root cause строится минимальный набор обязательных условий эксплуатации.

```go
type ExploitModel struct {
    Impact              string
    RootCauses          []RootCauseRef
    MandatoryConditions []Condition
    SupportingFactors   []Condition
    EvidenceIDs         []EvidenceID
}
```

Условие должно быть атомарным и проверяемым. Примеры:

- `SYMBOL_REACHABLE`;
- `ATTACKER_CONTROL`;
- `INPUT_CONSTRAINT`;
- `VALIDATION_PRESENT/ABSENT`;
- `CONFIGURATION`;
- `BUILD_CONDITION`;
- `PLATFORM_CONDITION`;
- `AUTHENTICATION/AUTHORIZATION_CONDITION`;
- `RUNTIME_CONDITION`.

`MandatoryConditions` участвуют в verdict. `SupportingFactors` влияют только на risk/priority/report.

## 9. Exploit Pattern Library

Для типовых классов уязвимостей хранятся шаблоны вопросов, а не готовые verdict:

- panic/DoS;
- malformed input/OOB;
- path traversal;
- command injection;
- SSRF;
- unsafe deserialization;
- resource exhaustion;
- auth bypass/XXE/ReDoS по мере необходимости.

LLM адаптирует шаблон по advisory + patch + source.

## 10. Evidence

Факт из инструмента сохраняется как самостоятельный объект:

```go
type Evidence struct {
    ID           EvidenceID
    Kind         EvidenceKind
    Quality      EvidenceQuality
    Source       string
    Repository   string
    Commit       string
    File         string
    StartLine    int
    EndLine      int
    Tool         string
    ToolVersion  string
    Command      string
    Content      string
    ArtifactHash string
    Limitations  []string
}
```

Качество:

- `AUTHORITATIVE` — advisory/fix commit/официальные affected symbols;
- `DETERMINISTIC` — go list/govulncheck/build/runtime trace;
- `STRUCTURAL` — AST/SSA/call graph/data-flow;
- `HEURISTIC` — regex/proximity/pattern search;
- `LLM_INFERRED` — интерпретация модели.

`LLM_INFERRED` не может самостоятельно подтверждать Condition.

## 11. EvidenceGraph

Raw outputs анализаторов нормализуются в стабильный versioned contract:

```text
EvidenceGraph
  - Evidence
  - CallPaths
  - DataFlows
  - Entrypoints
  - Validations
  - Configuration
  - Runtime
  - ToolLimitations
  - Hash
```

Raw tool output хранится отдельно. EvidenceGraph должен быть deterministic, hashable и serializable.

## 12. Claims

Каждый mandatory Condition получает один текущий Claim:

```go
type Claim struct {
    ID                   ClaimID
    ConditionID          ConditionID
    Result               ClaimResult // TRUE/FALSE/UNKNOWN
    EvidenceIDs          []EvidenceID
    Explanation          string
    Limitations          []string
    NegativeVerification *NegativeVerification
}
```

Запрещены промежуточные псевдовердикты `LIKELY_TRUE`, `PROBABLY_SAFE` и т.п.

## 13. Правила TRUE/FALSE/UNKNOWN

`TRUE` требует положительного evidence.

`FALSE` требует более строгого положительного доказательства невозможности обязательного условия.

Главный инвариант:

```text
NO EVIDENCE != FALSE
```

Если путь не найден, но полнота анализа не доказана, Condition остаётся `UNKNOWN`.

Для сильного `FALSE` необходимо покрыть relevant callers/sources/configuration и существенные dynamic alternatives.

`UNKNOWN` — нормальный результат при reflection, unsafe, plugins, unresolved interfaces/function pointers, неизвестной конфигурации, недоступном runtime evidence, tool failure или исчерпании бюджета.

## 14. Go-specific analysis

В MVP основной источник reachability — `govulncheck` + Go Vulnerability Database.

Он используется для:

- affected module/package/symbol;
- call stacks/reachability;
- базовой связи уязвимости с программой.

Собственные `go/packages`, `go/ssa`, `go/callgraph`, `go/ast`, `go/types` применяются только для вопросов, которых `govulncheck` не закрывает: argument provenance, validation, alternate callers, entrypoints, configuration.

Полноценный универсальный taint engine в MVP не нужен.

## 15. Data origin / data flow

Origin классифицируется как:

- `EXTERNAL_UNTRUSTED`;
- `EXTERNAL_AUTHENTICATED`;
- `CONFIGURATION`;
- `DATABASE`;
- `INTERNAL_SERVICE`;
- `CONSTANT`;
- `GENERATED`;
- `UNKNOWN`.

`authenticated != trusted`, если пользователь контролирует значение.

Целевая форма анализа:

```text
source -> transformations -> validation -> sink
```

Важны security-relevant transformations, а не только начало и конец.

## 16. Validation analysis

Название функции `validate()` не является доказательством. Проверяется конкретное свойство, связанное с exploit precondition.

Если CVE требует `len(input) < 4`, доказательством mitigation является логика, гарантирующая `len(input) >= 4` до sink, а не общий факт «input validated».

## 17. Tool API

LLM работает только через типизированные инструменты:

- `get_vulnerability`;
- `get_advisory`;
- `get_fix_references`;
- `get_fix_diff`;
- `get_module_version`;
- `get_dependency_graph`;
- `run_govulncheck`;
- `find_symbol`;
- `find_references`;
- `find_callers`;
- `trace_call_path`;
- `find_entrypoints`;
- `read_function`;
- `read_source`;
- `trace_argument`;
- `find_validations`;
- `search_source`;
- `run_build`;
- `run_tests`.

`trace_call_path` выполняет ограниченный обратный поиск по статическому
графу вызовов: цель, необязательный source/entrypoint и root, пределы
`max_depth`/`max_nodes`. Каждое ребро несёт caller->callee, файл/строку и
собственную полноту. `COMPLETE` — статически разрешённый вызов; ребро
interface-dispatch или `go`/`defer`-вызова через function-value тоже
`COMPLETE`, но только когда загруженное замыкание разрешает
receiver/function ровно в один конкретный target (сам callee) и всё
множество загруженных реализаций покрыто. Неоднозначный dispatch остаётся
`PARTIAL` с перечисленными alternatives; signature-compatible may-call
никогда не повышается до прямого ребра. `resolved=true` требует полного
пути от распознанного product-entrypoint до цели; частичный путь и
неразрешённые may-call рёбра никогда не являются доказательством
достижимости и не дают `AST_CALL_PATH`.
Результат также несёт `closure`: `CLOSED` означает, что caller-scope
полностью перечислены, лимиты не сработали, ни один динамический переход не
остался неразрешённым **и** замыкание привязано к выбранному release import
census (`release_bound`). Пакет, импортируемый релизом, но не загруженный с
исходником, может содержать невидимого caller-а, поэтому он переводит
`closure` в `OPEN`; `CLOSED` поверх только резидентных пакетов не даёт
scoped negative. Только release-bound `CLOSED` без resolved path даёт scoped
`STATIC_PATH_ABSENT` (basis `AST_CALL_PATH_ABSENT`, действие
`LOWER_PRIORITY`) и никогда не является product-wide safety verdict:
reflection, plugins, runtime registration, generated-at-runtime code,
cgo-external code и незагруженные модули остаются вне замыкания.
Interface-dispatch promotion использует типизированных receiver-кандидатов
call site (`var x interface{ M() }` и unnamed embedded structs включены), а не
только package-scope named types; investigative candidate не становится
advisory-defined subject-ом и не даёт ни `AST_CALL_PATH`, ни
`AST_CALL_PATH_ABSENT`.

Universal shell не является основным интерфейсом агента.

Каждый аналитический tool call привязан к `ConditionID`, `HypothesisID` и purpose.

Tool failure — не отрицательное evidence.

## 18. Hypothesis-driven loop

```text
select UNKNOWN condition
 -> formulate hypothesis
 -> call targeted tool
 -> store Evidence
 -> update EvidenceGraph
 -> evaluate claim
 -> gap analysis
```

Оркестратор на Go управляет state, permissions, budgets, schema validation, persistence, retry/timeout. LLM выбирает, что проверить и как семантически интерпретировать полученный контекст.

## 19. Negative-check

Перед safe verdict каждый `FALSE`, влияющий на него, проходит попытку опровержения:

- альтернативные callers;
- interface implementations;
- function variables;
- runtime registration;
- reflection/unsafe;
- build-tagged implementation;
- alternate entrypoints;
- configuration overrides.

Результаты: `VERIFIED`, `INSUFFICIENT_SCOPE`, `CONTRADICTED`.

Только `VERIFIED` допускает использование `FALSE` для `NO_EXPLOIT_PATH_FOUND`.

## 20. Verdict Engine

Verdict вычисляется чистой Go-функцией:

```text
affected version FALSE (в пределах admitted scope)
    -> NOT_AFFECTED

all mandatory TRUE
    -> EXPLOITABLE

mandatory FALSE + negative verification VERIFIED
    -> NO_EXPLOIT_PATH_FOUND

атрибутированный к CVE независимо доказанный positive другого record
    -> EXPLOITABLE (тот же profile/build; scope = transport-peer или library-api)
```

Confidence, CVSS, EPSS, KEV и PoC availability не участвуют в этом вычислении.

Последний `otherwise` больше не превращается в `INCONCLUSIVE`: вердикт-движок
возвращает отсутствие вердикта вместе со структурированными причинами, а
terminal outcome классифицируется отдельным контрактом (три исхода, §28).
`FAILED` — не пятый вердикт, а отказ анализа ответить.

## 21. Reviewer

Reviewer получает immutable package:

- Vulnerability;
- ProductSnapshot;
- RootCauseModel;
- ExploitModel;
- EvidenceGraph;
- Claims;
- proposed Verdict.

Он проверяет:

- root cause;
- пропущенные mandatory conditions;
- unsupported TRUE/FALSE;
- missed caller/entrypoint;
- неправильную интерпретацию patch;
- scope mismatch;
- dynamic behavior;
- противоречия evidence.

Reviewer возвращает `ACCEPT` или `REVISE` с конкретными findings; новый verdict он не выставляет. Repair loop ограничен 1–2 итерациями.

## 22. Persistence/reproducibility

Сохраняются:

```text
case/
  vulnerability
  product_snapshot
  affected_analysis
  root_cause_model
  exploit_model
  hypotheses
  tool_executions
  evidence_graph
  claims
  reviews
  verdict
  report
```

Для tool execution фиксируются version/input/command/exit status/stdout/stderr/commit/build configuration/hash.

## 23. Autonomy budget

Минимальные лимиты:

- MaxIterations;
- MaxToolCalls;
- MaxLLMCalls;
- MaxSourceReads;
- MaxReviewIterations.

Исчерпание аналитического бюджета приводит к `assessment_outcome=FAILED` с причиной `ANALYSIS_BUDGET_EXHAUSTED`, а не к догадке и не к `INCONCLUSIVE`: бюджет — ограничение инструмента, а не внешний факт. Диагностический отчёт при этом пишется (см. §28).

## 24. Remediation

Не входит в критический путь MVP, но архитектура должна позволять:

```text
EXPLOITABLE
 -> fixed version
 -> isolated worktree
 -> dependency upgrade
 -> go mod tidy
 -> build/tests/govulncheck
 -> minimal compatibility repair if needed
 -> repeat exploitability analysis
```

## 25. Output

Внутренняя модель не должна зависеть от VEX. Выходы:

- JSON artifact;
- human-readable report;
- task tracker comment;
- позднее OpenVEX/CycloneDX VEX.

## 26. MVP acceptance criteria

MVP готов, если:

1. анализ всегда привязан к ProductSnapshot;
2. affected version определяется без LLM;
3. RootCauseModel существует отдельно и имеет evidence;
4. ExploitModel содержит проверяемые mandatory conditions;
5. raw tool output нормализуется в EvidenceGraph;
6. claims только TRUE/FALSE/UNKNOWN;
7. absence of evidence не становится FALSE;
8. safe FALSE проходит negative-check;
9. tool failure не становится negative evidence;
10. confidence/CVSS/EPSS/KEV не участвуют в verdict;
11. LLM не может напрямую задать итоговый verdict;
12. Reviewer проверяет root cause/conditions/claims;
13. `INCONCLUSIVE` — штатный результат, но только для `EXTERNAL_DEPENDENCY`: незавершённый анализ кода даёт `FAILED` без вердикта (§28);
14. persisted state позволяет продолжить анализ без LLM chat history;
15. evidence воспроизводимо;
16. формируется tracker-ready rationale.

## 27. Главные инварианты

```text
dependency present != exploitable
vulnerable function reachable != exploitable
path not found != path impossible
LLM statement != Evidence
high confidence != proof
```

Безопасный verdict требует положительного доказательства невозможности хотя бы одного обязательного условия эксплуатации.

Инварианты этого раздела относятся к Product A. Для Product B triage
`high confidence != proof` сохраняется: `authority=AGENT_AUTO` означает
operational triage authority, а не формальное доказательство; см. §29.

## 28. Terminal outcome, requested finding and record isolation

Настоящий раздел относится к Product A. Terminal-классы Product B triage
(`DECIDED`, `HUMAN_REQUIRED`, `FAILED`, `INPUT_UNAVAILABLE`) определены
отдельно в §29.3 и не переопределяют `assessment_outcome` Product A.

Настоящий раздел заменяет прежнюю трактовку, в которой ограничение инструмента
или исчерпанный бюджет становились terminal `INCONCLUSIVE`.

### 28.1 Три исхода

| `assessment_outcome` | Публикуемый вердикт | Смысл |
|---|---|---|
| `DECIDED` | `EXPLOITABLE`, `NOT_AFFECTED`, `NO_EXPLOIT_PATH_FOUND` | Правила доказательства дали ответ. |
| `EXTERNAL_DEPENDENCY` | `INCONCLUSIVE` | Названный факт, меняющий ответ, лежит вне артефакта и выбранного профиля. |
| `FAILED` | нет вердикта | Анализ, разрешение входа, возможность доказательства или authority scope недостаточны. |

`FAILED` — не пятый вердикт, а отказ анализа ответить; он несёт
структурированные причины (`AnalysisGap`: owner + code) и диагностический отчёт.
Claim-значения остаются `TRUE`/`FALSE`/`UNKNOWN`: неудавшееся измерение
оставляет claim `UNKNOWN`, а terminal outcome меняет классификация, не evidence.

Правило: незавершённая работа по коду (`• ReACHABILITY_PROOF_INCOMPLETE`,
`• INPUT_TRACE_INCOMPLETE`, `• TRIGGER_PROOF_INCOMPLETE`,
`• NEGATIVE_VERIFICATION_INCOMPLETE`, `• REVIEW_UNRESOLVED`,
`• ANALYSIS_BUDGET_EXHAUSTED`, `• ROOT_CAUSE_UNRESOLVED`,
`• MEASUREMENT_NOT_COMPLETED`, `• UNSUPPORTED_NEGATIVE_SCOPE`) — это `FAILED`.
`EXTERNAL_DEPENDENCY` требует именованного внешнего факта, доказательства
границы, объяснения, почему артефакт его не даёт, и какие варианты меняют ответ.
LLM не может объявить пробел внешним, присвоив ярлык.

### 28.2 Discovery, attribution и изоляция записей

Для запроса CVE `C` discover и attribution — разные propositions:

- discovery номинирует record'ы, чьи собственные `id`/`aliases`/прямые `related`
  называют `C` (без транзитивного замыкания `related` и без объединения
  aliases+related в один класс эквивалентности);
- attribution доказывает «C покрывает именно эту реализацию/механизм» через
  собственный `id`/alias записи **или** захваченный publisher/CNA материал,
  связывающий C с реализацией и fix. Persist: CVE, candidate + digest
  документа, covered entry/mechanism, basis, source URI + digest, поле/цитата,
  implementation/fix binding, admission result. Bare `related` недостаточно и
  никогда не поднимает positive.

Каждая assessment — включая primary — использует собственные точные байты
документа и собственные ranges/modules/packages/symbols, original census,
root cause, mandatory conditions, claims, review, severity и remediation.
Alias/feed-обогащение не является механизмом загрузки assessment. Общими
являются только immutable измерения продукта, которые перепроецируются на
subject'ы каждой записи.

Композиция — только независимо доказанные positives, по profile/build:

```text
Positive(C, p) <=> exists R: Attributed(R, C) and IndependentlyExploitable(R, p)
```

Один admitted positive решает CVE. Кандидатные negatives никогда не закрывают
CVE. Zero-trust positive не устанавливает cluster-perimeter positive.

### 28.3 Границы corpus (Addendum A)

Пустой результат или завершённый scan сами по себе не являются authority
закрытия. CVE-запрос может дать `NOT_AFFECTED` только если: (1) discovery
выполнен по явно сконфигурированному, digest-pinned corpus с завершённой
нумерацией; (2) каждый номинированный candidate оценён независимо; (3) нет
независимо `EXPLOITABLE` кандидата для профиля запроса; (4) нет неразрешённой
атрибуции, способной изменить ответ; (5) результат дословно сообщает corpus,
его digest, дату захвата и что реализации вне corpus не исследовались.
Отсутствующий/частичный/необъявленный corpus даёт
`FAILED / UNSUPPORTED_NEGATIVE_SCOPE`. `AllowsNegativeClosure()` не ослабляется.
Полнота corpus не заменяет семантическое доказательство: неизвестный или
проваленный child — не negative, а `NO_EXPLOIT_PATH_FOUND` не переименовывается
в `NOT_AFFECTED`.

### 28.4 transport-peer scope и «локальный ≠ доверенный»

`transport-peer` — ортогональный scope, а не новый вердикт или профиль. Он
устанавливается только admitted mandatory `TRUE` transport-input claim и
означает: клиент затронутого транспорта продукта может подать триггерные байты.
Вопрос доступа adversary к этому транспорту (права на сокет, размещение,
ingress, аутентификация) остаётся отдельным внешним вопросом и не
устанавливается. Локальность (Unix/loopback binding, ClusterIP, отсутствие
фактов экспозиции) не устанавливает доверенного peer'а: trusted actual profile
требует admitted deployment-policy basis или явного выбора оператора.
`transport-peer` не освобождается от cluster-perimeter перезаписи так, как
освобождаются library-public-api claims.

### 28.5 Один requested finding для всех публикаций

JSON, Markdown, CLI, scan/eval, tracker, justification, remediation, research,
OpenVEX и CycloneDX читают одну авторитетную проекцию `requested_finding`
(FINAL envelope — publish authority, а не позиция в workflow). Для composed
positive экспорт указывает CVE и witness конкретной записи/подкомпонента/
remediation, а не fix primary-записи. OpenVEX/CycloneDX могут использовать
`under_investigation`/`in_triage` и для внешней зависимости, и для failure, но
companion-проекция обязана их различать.

## 29. Product B triage: LLM-first `agent_auto`

Настоящий раздел определяет отдельный operational-контур Product B triage.
Он не изменяет Product A и не создаёт Product A authority objects. Полный
контракт — `docs/dev/specs/llm-first-agent-auto-spec.md`.

### 29.1 Граница authority

- Product A остаётся владельцем канонических `AnalysisCase`, `EvidenceGraph`,
  `Claim`, `NegativeVerification`, `VerdictResult` и proof-bound VEX.
- Product B реализует расследование и triage в `internal/productb/**`.
- `FinalResolution` — единственная live triage authority Product B. Она
  авторизует triage-действие (`CLOSE`/`REMEDIATE`/`KEEP_OPEN`/`OBTAIN_EVIDENCE`),
  но не является детерминистическим доказательством и не публикуется как
  checker-proved `not_affected`.
- Совпадение investigator и reviewer не является majority vote и не заменяет
  evidence integrity, negative argument и contradiction handling.

### 29.2 Decision modes

`DecisionMode` имеет ровно два значения:

| Mode | Смысл |
|---|---|
| `shadow` | Полный pipeline выполняется, результат записывается как would-be (`authority=SHADOW`, `authorized=false`); dispatchable closure не создаётся. |
| `agent_auto` | При выполнении всех условий §29.7 результат может авторизовать triage-действие (`authority=AGENT_AUTO`). |

Policy-owned mode никогда не приходит от модели.

### 29.3 Terminal outcome и FinalResolution

`FinalResolution` (schema `final-resolution.v1`) code-owned и содержит:
`outcome`, `verdict`, `action`, `authority`, `authorized`, `scope`,
`decisive_claim_ids`, хэши investigator/blind/review/verification,
`reason_codes`, `residual_risks`, `reassessment_triggers`.

| Outcome | Verdict | Authority / authorized | Action |
|---|---|---|---|
| `DECIDED` | `EXPLOITABLE` или `NOT_EXPLOITABLE` | `AGENT_AUTO`/`HUMAN`/`SHADOW`; authorized только `agent_auto` | `CLOSE`, `REMEDIATE` или `KEEP_OPEN` |
| `HUMAN_REQUIRED` | отсутствует | `NONE`, `authorized=false` | `KEEP_OPEN` или `OBTAIN_EVIDENCE` |
| `FAILED` | отсутствует | `NONE`, `authorized=false` | `KEEP_OPEN` или `OBTAIN_EVIDENCE` |
| `INPUT_UNAVAILABLE` | отсутствует | `NONE`, `authorized=false` | `KEEP_OPEN` или `OBTAIN_EVIDENCE` |

`AGENT_AUTO` не является deterministic proof. `SHADOW` вычисляет результат,
но не авторизует действие. Исчерпание rollout cap снимает `authorized`, не
меняя substantive outcome на «uncertain».

### 29.4 assessment.v4, evidence и claim checks

`assessment.v4` (`AgentAssessment`) расширяет model-owned assessment полями
`confidence`, `negative_argument` и `claim_check_assertions`. Строгий ingress
отвергает неизвестные поля, все historical machine-owned поля и любые
`authorized`/`authority`/`resolution`/`verification`/`audit`/`support`
самодекларации. Модель не может задать verification status, final outcome,
authority или authorization.

`ClaimCheckAssertion` — это узкое типизированное утверждение с predicate,
subject, parameters, expected polarity, scope и evidence refs. Список
поддерживаемых predicate и схемы параметров принадлежит существующему
verifier registry; в triage второго allowlist нет.

Verifier report: `CONFIRMED`, `CONTRADICTED`, `UNVERIFIED`, `INVALID`.
`UNVERIFIED` не равно `CONTRADICTED` и само по себе не является veto.
Hash-bound `VerificationReport` привязан к finding/snapshot/build context;
каждый результат несёт owner (role + assessment hash + session id) и полное
содержимое assertion, а evidence refs остаются в namespace этого owner.
Одинаковые local assertion ids investigator и blind reviewer сосуществуют и не
дедуплицируются. `ResolutionInput.ValidateBindings` отвергает foreign/stale
report с локально совпадающими id, но другим assessment, snapshot, build,
session, predicate, subject, parameters, scope или evidence refs.
Owner-qualified contradiction проверяется по тому же owner map; его `ClaimID`
должен существовать в assessment этого owner, а cited assertion принадлежать
ему же. Ownerless contradiction — только global note без claim/assertion.
`CONTRADICTED` и evidence-bound contradictions блокируют automatic resolution.

### 29.5 Negative argument

Для `NOT_EXPLOITABLE` обязателен структурированный `NegativeArgument`:

- отсутствующее prerequisite/applicability condition;
- почему оно необходимо;
- supporting claims и evidence;
- рассмотренные alternative implementations/entrypoints/dispatch/configuration/
  generated artifacts;
- strongest plausible counterexample;
- disconfirmation attempts с method/outcome и evidence/tool call;
- unresolved remainder.

Code проверяет наличие, ссылки и consistency. Структурно валидный negative
argument не объявляется доказанным; deterministic falsifier для каждого
negative не требуется.

### 29.6 Adversarial review

Reviewer обязателен. Blind-фаза получает только общий pinned case и не видит
вывод investigator. Затем sealed blind assessment раскрывается вместе с
frozen investigator assessment, decisive claim closure, negative argument и
verification outcomes; reviewer обязан независимо проверить decisive claims и
выполнить evidence-bound disconfirmation.

`AdversarialReview` содержит candidate/blind hashes, reviewed claim ids,
`ACCEPT|DISAGREE|UNCERTAIN`, verdict, confidence, disconfirmation attempts,
findings, remaining uncertainties и evidence refs. Code проверяет хэши,
полноту decisive closure и отсутствие ACCEPT при material unresolved finding
или remaining uncertainty. Same-family review допускается только явным
`allow_correlated_review`; отсутствие reviewer infrastructure — technical
failure, не разрешение пропустить review.

### 29.7 Условия automatic resolution

`authorized=true` под `agent_auto` требует одновременно:

```text
exact inputs и evidence bindings валидны
AND investigator: definite conclusion + HIGH confidence
AND blind assessment и mandatory challenge завершены
AND reviewer ACCEPT с HIGH confidence
AND нет unresolved material blind disagreement
AND все decisive claims покрыты review
AND negative argument присутствует для negative
AND disconfirmation evidence-bound
AND нет unresolved concrete contradiction
AND ни один агент не заявил material unresolved premise
AND все обязательные artifacts persisted
AND reviewer configuration одобрена
AND closure cap не исчерпан
```

Два согласных агента с битыми citations не авторизуют closure. Два согласных
агента при конкретном противоречащем observation не авторизуют closure.
`FactGate COMPLETE` и checker `UNKNOWN` не означают safety. Partial caller
search без попаданий — context, не доказанная недостижимость.

Technical failures (provider refusal, malformed output, budget exhaustion,
provenance corruption, persistence failure) дают `FAILED`, а не safe answer и
не successful human handoff. Отсутствие exact required input даёт
`INPUT_UNAVAILABLE`.

### 29.8 decision-package.v7 и historical schemas

`decision-package.v7` содержит один code-owned `triage` ответ со статусом
`ANSWERED`/`UNRESOLVED`/`NOT_COVERED`/`NOT_ASSESSED`. Только `ANSWERED`
несёт бинарный `EXPLOITABLE`/`NOT_EXPLOITABLE` и класс `SUPPORTED`/`INFERRED`;
остальные статусы не несут полярности и перечисляют точные недостающие
измерения. `DECIDED` и dispatch требуют `ANSWERED + COVERED + SUPPORTED` и
все §9-гейты; `CLOSE` дополнительно требует NO для той же цели. Пакет также
хранит ограниченный `acquisition` record (до двух проходов, восемь
read-only probes, 256 КиБ и 60 секунд) и `recommendation.v4`.

`decision-package.v5` содержит сохранённые judgment/action/premises/support,
diagnostic `deterministic_assessment` без `automation` и ровно один
`resolution`. Поля `machine_disposition` и nested `automation` в v5
запрещены. Для `FAILED`/`INPUT_UNAVAILABLE` assessment-derived поля
необязательны: пакет публикуется без фабрикации judgment/action/premises/
support/fact-validation, а присутствующие partial artifacts сохраняются и
валидируются по своей форме. `DECIDED` и `HUMAN_REQUIRED` требуют полный
assessment/action/premise/support contract.

Historical `assessment.v3` читается `DecodeHistoricalAssessmentV3`, historical
`decision-package.v4` — `DecodeHistoricalDecisionPackageV4`; их authority
смысл не повышается. Replay проверяет хэши и перевыводит evidence/claim/
contradiction eligibility из captured artifacts, не создавая новую
authorization, human decision или dispatchable action.

Historical `decision-package.v5`/`v6` с их `INCONCLUSIVE`, рендерами, хешами и
replay читаются version-specific readers без upgrade authority. Живой
LLM-first `agent_auto` runner эмитит `assessment.v4` и
`decision-package.v7`; применение v7 к старому захвату — отдельная
переоценка, а не исторический replay.

### 29.9 Rollout и residual risk

Rollout: `shadow` → offline qualification → canary `agent_auto` с closure cap →
expansion по recorded results. Принятый residual risk — automatic false-safe;
он измеряется от `FinalResolution`, а не от старой machine axis, на fixed
benchmark repeats. Shadow и replay не эмитят dispatchable closure. Rollback
отключает новые authorization, не переписывая историю.
