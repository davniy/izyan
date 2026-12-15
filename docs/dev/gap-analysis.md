# Gap analysis: спеки vs реализация

Сопоставление [`specs/governing-spec.md`](specs/governing-spec.md), [`specs/analyzer-agent-spec.md`](specs/analyzer-agent-spec.md),
[`goals-scope.md`](../goals-scope.md), [`history/features/mvp-implementation-plan.md`](history/features/mvp-implementation-plan.md), [`decisions/architecture-decisions.md`](decisions/architecture-decisions.md)
с кодом по состоянию на HEAD. Содержит только пробелы и бэклог.

## 1. Открытые пробелы (спека↔код)

Что реализовано — [`analysis-internals.md`](analysis-internals.md) и
[`implementation-status.md`](implementation-status.md); здесь только
пробелы. Механика подробностей — в internals; actionable-работа — в §2.

| Область | Пробел | Статус |
|---|---|---|
| Lean triage diagnostic export | LLM confidentiality review is advisory: completeness and non-disclosure cannot be guaranteed from saved observations; authorized human review remains required | limitation, не бэклог |
| Exploit model | Паттернов 4 семейства; PATH_TRAVERSAL/INJECTION/SSRF/AUTH_BYPASS/XXE/REDOS/RACE/DESERIALIZATION — на generic-модели; keyword-классификация score-эвристика (limitation) | → B9 |
| Condition kinds | `AUTHENTICATION_CONDITION` по дизайну не FALSE (per-route/gateway/deployment проверки вне скана) — только TRUE при покрытии wiring | → B7 |
| Data origins | `EXTERNAL_AUTHENTICATED` различён для outbound, inbound — deployment-hint не per-route доказательство → B7; детекция DB-драйверов по pkg path — эвристика; reflect/pointer-записи в поля невидимы скану → B11 | → B7, B11 |
| Transformations | Семантика трансформов не моделируется: opaque call → UNKNOWN (честно, но закрывает claim'ы) | limitation, не бэклог |
| Config-gated reachability & Mesh ingress (B6) | Разрешение адресов сетевых слушателей из полей структур и пакетных переменных; учет периметра Service Mesh/Istio (AuthorizationPolicy, RequestAuthentication, ClusterIP); отсечение мертвого кода при отключенных флагах (FalsifierConfigGatedOff) и conditional-reachability | закрыто |
| Reviewer | «patch misinterpretation» и «scope mismatch» из §21 не проверяются — Structural ловит только структурные дефекты | → B15 |
| Proof validation | Machine proposals о необходимости условия/полноте локусов не имеют отдельного проверяемого proof gate; B30 остаётся expert-basis веткой | → B32 |
| Контекстная критичность и триаж (B33) | Детерминированный движок triage assessment (internal/risk) сопоставляет базовую оценку advisory с сетевой экспозицией и графом сборки без эскалации: приоритет никогда не повышается над base_priority, снижение — только по доказанному loopback/unix-контролю (два уровня, насыщение P3), отсутствие слушателя (NONE) не снижает, INCONCLUSIVE сохраняет baseline; диспозиция triage (UNCHANGED/LOWERED/DISMISSED/INCONCLUSIVE) и провенанс severity/score добавлены в ContextualRisk/Vulnerability | закрыто |
| Missing-call model | Детерминированная проверка пропущенных проверок (missing-call): модель should-call для методов валидации на активных пайплайнах (напр., jwt-go `VerifyAudience` на конвейере `MapClaims.Valid`); доказательство пропуска (`EV-MISSING-CALL`) разрешает `C-REACH`, `C-OMISSION`, `C-INPUT`, `C-LOCUS` в TRUE | закрыто |
| Parsers & config | Compile-time константный payload (`FalsifierConstantOrGeneratedInput`) изолирован от рефлексии целевых структур в парсерах (`yaml`, `protojson`); чтение локальных конфигураций (`os.ReadFile`) подтверждается как доверенная среда (`FalsifierTrustedInfrastructure`); `eval` оптимизирован (параллелизация `-j`, `--case`, исключение дублирования govulncheck) | закрыто |
| Release checkout | Автоматическое разрешение тегов/веток релизов из тикетов и параметров (`--checkout-release`, `--release` / `--git-ref`) и безопасный изолированный анализ в git worktree без мутации рабочей копии разработчика | закрыто |
| Dep-internal opaque dispatch | Статическое разрешение функциональных полей и method values в struct-field/package-var/local колбэках (`funcFields`, `packageVars`, `funcEdges`, `resolveMethodValue`) в `moduleEdges` и reachability-анализе; разрешение внутренней цепочки диспетчеризации фильтров и транспорта gRPC xDS (`real-micro-xds` -> EXPLOITABLE, baseline corpus 100% resolved, 0 inconclusive) | закрыто |
| Reflect & reachability precision | Субъектно-ориентированная непрозрачность в `ModuleInternalReach` (проверка совместимости сигнатур/интерфейсов) + проверка инстанцирования типов ресиверов при обработке маркеров `reflect_method` в `negative.go`; разрешение `ghsa-465g-fh3v-9jw4` в `NO_EXPLOIT_PATH_FOUND` на live-корпусе (дефект D4 закрыт) | закрыто |
| Snapshot/toolchain platform conditions | Определение версии Go из бинаря, тикета/LLM и локального окружения; эксплойт-паттерн CRYPTO_DOWNGRADE с обязательным C-PLATFORM условием по go_version; разрешение ghsa-33mj-cw25-m34h в NO_EXPLOIT_PATH_FOUND (дефект D3 закрыт) | закрыто |
| Двухконтурная оценка угроз (Dual-Track Perimeter) и внешние манифесты (Helm/K8s/GitOps) (B34) | Сканер ScanDeployWithOptions с поддержкой внешних репозиториев и архивов (.tgz, .zip) с Zip Slip защитой; классификатор ClassifyPerimeter; двухконтурная оценка (zero_trust vs cluster_perimeter) с автовыбором целевого вердикта; матрица профилей периметров — в техническом аудите (`report.audit.md`) и `report.json`, human-отчёт показывает сценарии развёртывания только как условия возможной переоценки | closed (2026-10-05) |
| Атрибуция deploy-фактов продукту и строгое разделение ground_basis (B35) | Привязка манифестов по owner (имя k8s-ресурса/compose-сервиса/Helm-чарта) к модулю/бинарю; чужие манифесты игнорируются, неатрибутированная внешняя маршрутизация ветирует cluster; разделение ground_basis (declared-trust vs auto-perimeter vs config-origin) в VEX и отчётах; гейт неполной модели при операторском утверждении доверия | closed (2026-10-05) |
| Subpackage absence как детерминистическое доказательство | `RootCause.Absent`: кандидат, чей пакет отсутствует в валидном `go list -deps` evidence (EV-AFFECTED-PACKAGES), — доказательство нелинкованности дефектного кода, а не model failure; раньше source lookup miss уходил в Alternatives/Unverified → AMBIGUOUS → аварийный INCONCLUSIVE. Presence-split в reachability/input evaluator'ах: all-absent subjects → FALSE + falsifier `package-absent` (negative verification по build-graph без source index), mixed → оценка только по present, absent — в limitations; missing/corrupt package-list → без вывода об отсутствии. `ExploitModel.AbsentSubjects` (⊆ UnresolvedSubjects): absent-субъекты блокируют EXPLOITABLE (модель прунирована), но не считаются «unmodeled» для declared-trust демоции кластерного профиля | закрыто |
| Протокольная роль (Protocol Role: Server vs Client) | Типизация стороны дефекта (`ProtocolRoleServer`, `ProtocolRoleClient`, `ProtocolRoleSymmetric`) в `ExploitModel` и эвалюаторе `ServerTransportInput`; опровержение условий с фальсификатором `protocol-role-mismatch` при использовании чисто клиентской библиотеки для серверной уязвимости (или наоборот) | closed (2026-10-06) |
| Доверенная конфигурация исходящих вызовов (Config-Origin Outbound Grounding) | Связывание доказательств провенанса исходящих адресов (`ScopeConfigured` / `ScopeStatic`) с основанием `GroundBasis = domain.BasisConfigOrigin` для `FalsifierTrustedInfrastructure` в кластерном периметре | closed (2026-10-06) |
| Анализ SemVer-совместимости обновления (SemVer Drop-In vs Breaking Upgrade) | Определение совместимости целевой версии фикса (`UpgradeDropIn` vs `UpgradeMajorBump` через `semver.Major`) с выводом структурированных флагов и рекомендаций по обновлению без нарушения контрактов | closed (2026-10-06) |

## 2. Открытый бэклог (приоритетный, с done-критериями)

Бэклог упорядочен по принципу «какой UNKNOWN закрывает» — приоритет
получает работа, уменьшающая число неопределённых claims. Закрытые
пункты здесь не хранятся: история изменений — в `git log`, планах
[`history/features/`](history/features/) и роадмапах [`roadmaps/`](roadmaps/), текущая механика — в
[`analysis-internals.md`](analysis-internals.md). Закрытие пункта =
удаление строки из бэклога в том же коммите, что закрывает работу.

Критерий MVP: модуль даёт больше `govulncheck` и выдаёт доказательно
обоснованные вердикты. Приоритет P0 блокирует критерий.

### P1 — e2e-качество

**Трудозатраты аналитика.** Локальный журнал `triage ticket` сохраняет
рекомендацию, действие и заявленное время разбора. Для оценки на серии
тикетов остаётся посчитать долю изменений решения, медиану и p95 времени
с отдельным учётом пропущенных замеров и повторных разборов.

| # | Пункт | Зачем | Done-критерий |
|---|-------|-------|----------------|
| B26 | Явный контракт полноты sink set и доказательство nonpayload-входов (остаток) | `AffectedSymbols` остаётся `KNOWN_ONLY`; отсутствие найденного пути от ingress item не доказывает его нерелевантность при внешнем вводе | Константный ingress для `real-protojson-const` доказан и закрыт в NEPF через изоляцию константного payload и нулепараметрических методов парсера. Остаток: persisted advisory-scoped completeness artifact с vulnerability/module/version/mandatory-condition binding и evidence IDs для случаев с внешним/недоказанным вводом; регрессионные контрпримеры и live corpus false-safe=0 |
| B29 | Независимая доказательная база дополнительной пользы (остаток — живая разметка) | Cleared-rate и совпадение с собственной разметкой не доказывают преимущество над govulncheck | [Спека](specs/added-value-validation-spec.md) реализована: cleared раскладывается по уровню экспертизы (`signal_cleared_auto/expert`) и классу доказательства (`cleared_deeper/echo/affectedness` — echo-фальсификаторы, воспроизводящие контракт govulncheck, не считаются новым доказательством); `--audit-dir` пишет per-case audit packet с grounding falsifier/evidence IDs/рецептом ручной проверки; границы false-safe=0 зафиксированы в eval/README §4a; протокол слепой разметки — [independent-review-protocol.md](independent-review-protocol.md). Внешний референс: `eval/gen_reviewed_corpus.py` генерирует corpus из человеческих triage-решений (приватный экспорт и конфиг маппинга не коммитятся, схема — `eval/reviewed-map.example.json`): кейс пинится к компонентному release-ref (`ref` + `git archive`-материализация) и к версии Go из `go.mod` на ref, а не к локальному toolchain; expect — безопасное множество, `EXPLOITABLE` считается расхождением (eval/README §5.3). Остаток: полный прогон reviewed-корпуса и разбор расхождений, слепая разметка вторым аннотатором, adversarial-корпус сверх boundary-контролей testdata/locuslib |
| B32 | Независимая валидация necessity/completeness и применения основания | Проверка отсутствия пакета не доказывает правильность выбранного L; существующий evidence ID и согласие LLM не подтверждают proposition | [Спека §9](specs/llm-cve-analysis-spec.md), [роадмап Tasks 7–9](roadmaps/llm-cve-analysis-roadmap.md): immutable proof input, binding/scope/rule checks и replay; unsupported necessity остаётся OPEN; автономное сужение модели только после отдельного capability gate без NonLocusBasis; XDS/rename/incomplete-series/second-mechanism controls; до gate нет замены действующей экспертной границы B30 |
| B27 | LLM-assisted локальное основание отклонения (исследование) | Проверить дополнительную ценность поверх govulncheck без расширения production-анализатора; [спецификация](specs/llm-dismissal-research-spec.md), [роадмап](roadmaps/llm-dismissal-research-roadmap.md) | Четыре jose2go-контроля (`[]byte`, `string`, callback, deployment-dependent key), source audit necessity/coverage, воспроизводимые тесты и свежий govulncheck baseline; deterministic/LLM результаты либо явно NOT_RUN; досье с итогом «checker / эксперт / гипотеза опровергнута», без подмены ручного audit машинным VERIFIED и без изменения прежних expect |
| B30 | Exploit model: defect-locus / mode-gate mandatory-условия | Реализован контракт отрицательного доказательства (spec §8): `C-LOCUS` условие с subjects=ровно множеству дефектных локусов L; falsifiers: `locus-package-absent` (все пакеты L вне `go list -deps` графа EV-PACKAGE-LIST) и `locus-function-unreached` (пакеты в сборке, но функции дефектного локуса доказанно не вызываются продуктом или зависимостями, а динамические маркеры чисты); negative verification — перепроверка absence по build-graph evidence и глубокая проверка достижимости функций дефектного локуса с проверкой инкапсуляции (`internal/` пакетов); NEPF с `UnresolvedSubjects` допустим только когда все unresolved ∈ L. В `ingressScan` реализована изоляция рефлексии декодеров: reflective value operations по целевой структуре (out) не создают блокирующих UnknownCall для константного входного payload (in). **Замыкание necessity — консервативное:** L = advisory-declared set минус записанные экспертные решения `NonLocusBasis` (символ+основание+authority, persisted в модели и отчёте); автоматическое исключение из L запрещено — текстовое несовпадение fix/body-скана трактуется как «соответствие не установлено», не как чистое тело (review-контрпример: переименование `mdata`→`headers` давало ложный VERIFIED NEPF — закрыто). Machine anchors (guarded-site / enabler-candidate / fix-changed / not-fix-changed) — аннотации для эксперта, не исключения; модуль порождает `ProposedNonLocus` — draft-исключения с записанным наблюдением, не участвующие в вердикте до экспертного подтверждения через `non_locus` (через `--non-locus-basis` или флаг `--accept-locus-proposals`); технический аудит (`report.audit.md`) печатает блок «Машинная оценка» — предлагаемая оценка (МОЖНО ОТКЛОНИТЬ / ПОСЛЕ ПОДТВЕРЖДЕНИЯ / ТРЕБУЕТСЯ ПРОВЕРКА (УСЛОВНО)), per-symbol статус пакетов и требуемые экспертные решения (включая override guarded-site флага) + допущения вне машинной проверки (полнота declared set, истинность basis, build-контекст); в человекочитаемом `report.md` machine assessment не показывается после финального вердикта; эксперт отвечает на advisory-level вопрос без аудита кода продукта; решение для символа вне declared set игнорируется с limitation. Операнды из тестовых файлов и стандартные переменные ошибок (`err`) фильтруются. Отсутствие fix-diff (fetch-ошибка, advisory без фикса) не снимает `C-LOCUS` — L = declared set − basis сохраняется, теряются только аннотации/proposals (flake TLS-timeout на PR9365 молча снимал гейт и игнорировал basis — закрыто). Falsifier дополнительно требует покрытия build-вариантов: продуктовые файлы, исключённые записанным build-контекстом (//go:build, GOOS/GOARCH, cgo), но импортирующие пакет локуса, переводят verification в INSUFFICIENT_SCOPE → UNKNOWN (контроль `gated-scope`). Итоговый human-отчёт `report.md` и вывод CLI `analyze` формируют готовое для трекера задач обоснование на русском языке (Tracker-ready rationale) с полным контекстом проверки, подтверждением версии, фактами о сборке и остаточными рисками. Нейтральный пул corpus-real: `real-micro-plain-6443` (без basis → EXPLOITABLE: declared символ в трейсе → C-LOCUS TRUE), `real-micro-plain-6443x` (с basis → NEPF), `real-micro-xds-6443` (mode-on → EXPLOITABLE), `real-micro-wrap-6443` (factory → EXPLOITABLE), `real-micro-pkg-6443` (pkg в графе, но функция не вызывается → NEPF через `locus-function-unreached`), `real-yaml-const`, `real-yaml3-const`, `real-protojson-const` (константный payload → NEPF), `real-yaml-file` (trusted infrastructure config → NEPF). Boundary-контроли на testdata/locuslib: неполная fix series (непропатченный сайт остаётся в L → falsifier не покрывает → INCONCLUSIVE), rename (текстовое несовпадение не снимает обязательство), два независимых дефекта (partial package coverage → UNKNOWN), upstream-only fix (сайт не в diff → остаётся в L → INCONCLUSIVE). Открыто: сайт вне advisory declared set контракту невидим; корректность экспертных исключений — вне машины (verification фиксирует их наличие в limitations); regex-парсинг hunk'ов охватывает `len(x)==0`/`x==nil`; второй независимый advisory для переносимости не найден |
### P2 — глубина покрытия

| # | Пункт | Done-критерий |
|---|-------|----------------|
| B5 | Build-tag варианты в dep-коде | Snapshot фиксирует tag-set; claims помечаются при tag-зависимом покрытии; компилируемость tag-варианта проверяется, не только синтаксический импорт |
| B7 | `AUTHENTICATION_CONDITION` per-route | Route→handler→middleware маппинг; TRUE только при покрытии конкретного handler'а. Triage уже не понижает приоритет по наблюдаемому auth-wiring без доказанного покрытия пути (снижение — только по доказанному loopback/unix-контролю), но сам per-route контракт покрытия остаётся открытым |
| B8 | Bound-семантика шире | `len(x)`, `x != 0`, float, арифметика в термах; юнит-тесты каждой формы |
| B15 | Reviewer: patch-misinterpretation + scope-mismatch | §21 требует проверок, которые Structural не делает: «условие описывает не тот класс, что патч», «claim вне скоупа advisory» → детерминистический чек или semantic-review правило + тест; live 6c5v/GO-2026-6372: fix-subjects `openTune`/`pick` не связывают peer-controlled `recvContent` payload с условием, xwwf: peer tune value не доказан через opaque `pick`; truth EXPLOITABLE, допустимый результат INCONCLUSIVE до независимого доказательства payload, без args-only fallback |
| B17 | LLM advisory-контур (D16) | Параллельная оценка семантики + verdict estimate, репортируемая отдельно от авторитетного контура | `llm_assessment.json` + сырой assessment в `report.audit.md` и краткая пометка об использовании AI в разделе `## Использование AI` человекочитаемого `report.md`; расхождение с вердиктом → finding; unit-тест: advisory не меняет claims; e2e: кейс с divergence; спека: [`roadmaps/llm-advisory-roadmap.md`](roadmaps/llm-advisory-roadmap.md) |
| B16 | LLM semantic-гипотезы для KB | Opaque/unresolvable callee → UNKNOWN навсегда; LLM может подсказать семантику вызова | Гипотеза «f читает env/file» в GAP_ANALYSIS → детерминистический трейс внутрь тела ищет заявленный примитив; evidence с меткой llm-suggested/code-verified; draft-записи в `knowledge_suggestions` отчёта (мерж только через `--knowledge`, никогда не авто); тест: REJECTED-гипотеза не трогает claim |
| B14 | Build/test результат не влияет на claims | `actBuildTest` пишет BUILD/TEST evidence, но build failure — caveat, не демоция claim; покрытие пути тестами не оценивается → per-vulnerability test-coverage факт или claim-оговорка |
| B9 | Паттерны вне 4 семейств | По живым кейсам; каждый паттерн = registry entry + фикстура |
| B20 | Root-cause верификация теряет fix-added символы | `Verifier.Verify` ищет кандидата только в dep-версии продукта (`FindSymbol` → product-scope); символ, добавленный патчем, там отсутствует по определению → в Alternatives. 27gv: LLM верно предложил `PlainAuth.String`/`setSASL`/`Reconnect` — существуют в v1.13.0 (это и есть фикс), но отброшены | Двойная верификация: vuln-версия (exploit-субъект) + fix-diff/fixed source (root-cause идентичность, метка «added by fix»); кейс с аддитивным фиксом сохраняет fix-side кандидата в RootCauses; регресс-тест на 27gv-сценарий |
| B25 | Вызовы между вложенными модулями | `ModuleUsage` атрибутирует callee по реальному модулю; вызов API nested-модуля не доказывает использование родителя, но может вызвать его транзитивно и поэтому блокирует FALSE-кандидат. Done: проверять рёбра child→parent по полному import/call graph; тесты с таким ребром и без него; UNKNOWN при неполном графе, без false-safe |

|| B36 | Root-cause candidates для advisory без declared symbols и fix reference | OSV без `affected[].symbols` и без fix-commit в references оставляет единственный источник кандидатов — LLM; при отказе провайдера → `root cause NOT_FOUND` → терминальный INCONCLUSIVE (reviewed: GHSA-p77j-4mvh-x3m3). Done: детерминистический discovery fix-commit'а через cross-links (CVE→GitHub advisory→commit) или diff между resolved/fixed версией модуля; корпусный кейс резолвится без LLM |
|| B37 | Source-index resolution для present-package symbol variants | Символ advisory объявлен, пакет в сборке, но source index его не резолвит (переименование/вариант сигнатуры/обёртка) → genuine unmodeled subject → INCONCLUSIVE даже при верифицированных falsifiers (reviewed: amqp091-go `Channel.validateQos`, `negotiateFrameSize`; fasthttp `ServeFS`). Done: resolver покрывает rename/signature-variant субъекты или атрибутирует их к unverified-символу предка; кейсы reviewed-корпуса выходят из unmodeled без ослабления demotion |

### P3 — deferred by design

| # | Пункт | Почему |
|---|-------|--------|
| B10 | Сетевые адаптеры трекеров | `--ticket` generic JSON покрывает intake |
| B11 | goroutine/channel dispatch, interface-impl внутри dep-кода, глубокие generated-цепи | Терминальные ограничения синтаксического скана |

Процесс: пункт берётся сверху вниз; закрытие — только с done-критерием
(тест/живой кейс), после чего строка удаляется из §2 в коммите
закрытия; история — в `git log`, не в этом файле. Новые находки
добавляются с приоритетом, не висят в разговоре.

### Handoff notes (что читать/трогать новой сессией)

Самодостаточные задачи — можно делегировать субагенту или свежей
сессии. Общий контекст: репо плоский (`internal/` на корне, модуля
`github.com/fedorovmv/izyan`), репозиторий продукта задаётся через
`VA_PRODUCT_REPO` (env) или `--repo`, проверка — `go test ./...` +
`go run ./cmd/izyan eval --corpus eval/live-corpus.json`.

- **B1 закрыт** (выполнено): истина 11 кейсов — `eval/ground-truth.md`;
  `expect` пиннит истину. Разметка поймала два false-safe (6c5v,
  GO-2026-6372 → NEPF): исправлено — covered+silence FALSE теперь
  требует всех субъектов в `AffectedSymbols`, `ModuleReachable`-цепочка
  — позитивное TRUE-доказательство до FALSE-ветки. j497: истина
  INCONCLUSIVE (peer→shortstr config-contingent) → re-pin.
- **B8** (делегируемо): `internal/evaluator/provenance.go` —
  `parseBound`/`boundTerm.satisfies`/`falsifiedBy`;
  `internal/goanalysis/provenance.go` — `exprIntValue`,
  `boundsDirection`. Расширять по одной форме: `len(x)`, `x != 0`,
  float. Тесты — `provenance_bound_test.go` образец.
