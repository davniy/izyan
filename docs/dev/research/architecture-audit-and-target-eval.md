# Архитектурный аудит и стресс-тест целевой архитектуры `izyan` (RFC)

**Дата:** 2026-12-22  
**Режим аудита:** Read-Only анализ кодовой базы `izyan` на `HEAD`  
**Цель документа:** зафиксировать фактическое состояние репозитория, проверить целевую архитектуру на реальных edge-cases из `eval/` и корпусов, выделить критические инварианты, определить чистую границу open-source ядра и корпоративных расширений, а также задать пошаговый план миграции с изолированной отладкой каждого этапа.

---

## 0. Граница активного и легаси-кода (фактическая карта репозитория)

В репозитории сейчас сосуществуют **два полностью изолированных движка** общим объёмом **108 392 LOC** (без `*_test.go`):

1. **Старый детерминистический контур** (`izyan analyze`, `scan`, `eval`, `remediate`, `knowledge`; точка входа — `cmd/izyan/main.go:35-65`, `cmd/izyan/eval.go`, `cmd/izyan/remediate.go`): **49 582 LOC** в 24 пакетах (`internal/{affected,cveanalysis,domain,eval,evaluator,exploit,exposure,fix,goanalysis,justification,llm,persistence,report,repository,review,risk,rootcause,states,toolaudit,toolchain,tracker,vulnerability,workflow}`).
2. **Новый контур `internal/triage`** (`izyan triage` и `izyan triage bench`; точка входа — `cmd/izyan/triage.go:19-145`): **89 Go-файлов, 58 810 LOC**.
   * 49 не-тестовых файлов `internal/triage/` лежат после `internal/triage/entries_test.go` (`generated.go`, `govulncheck*.go`, `llmclient.go`, `observe.go`, `policy.go`, `precondition*.go`, `premeasure.go`, `prompt.go`, `report.go`, `run.go`, `session.go`, `shipped.go`, `source_*.go`, `toolchain.go`, `typed*.go`, `verdict*.go`, `verify*.go` и др.) — это **активное ядро рантайма**, а не вспомогательный код.
   * После пакета `internal/triage` в дереве находятся только 2 пакета старого контура: `internal/vulnerability` (806 LOC) и `internal/workflow` (68 LOC).
   * `internal/triage` **не импортирует** `domain`, `goanalysis`, `evaluator`, `llm`, `report`, `states`, `affected`, `exploit`, `exposure`. Единственные внутренние зависимости: `internal/repository` (материализация коммитов) и `internal/tracker` (парсинг выгрузок тикетов).

**Ключевой вывод:** `internal/triage` уже реализует значительную часть целевой архитектуры (и в части доказательности Go-сборок строже исходного эталона), но вырос в плоский монолит на 58.8K LOC без чистых модульных границ, без фасада `session`/`mcp`, без пошаговой сериализации/отладки и с подмешанными деталями конкретного формата тикетов и раскладки дистрибутивов.

---

## 1. Краткий вердикт по целевой архитектуре

### 1.1. Что точно попадает в цель
1. **Нормальный агентский харнес с нативным `tool_calls` и инструментами уровня кодинг-агента (P0 — корневой пробел текущего `triage`):**
   * **Проблема текущего протокола:** в `internal/triage/llmclient.go:218-226` структура `llmChatRequest` вообще **не поддерживает `tools` / `tool_choice`** (хотя даже в старом `internal/llm/client.go:208` нативный tool-calling уже был). Вместо этого `internal/triage/session.go:45-50` заставляет модель симулировать вызов инструментов через самописный текстовый JSON-конверт в обычном `content` (`{"tool":..., "args":..., "why":...}`) — строго по **1 вызову за ход**, без `parallel_tool_calls`, без `role: "tool"` и `tool_call_id`. На поддержание этого протокола уходит ~450 строк хрупкого парсинга и ремонта (`stripReasoningBlocks`, `extractJSONObject`, `braceSpan`, `unmarshalLenient`, `repair`, `lastResort`), а модели (дообученные на нативный tool-calling) тратят reasoning-бюджет на экранирование JSON вместо анализа кода.
   * **Проблема текущих инструментов (`internal/triage/observe.go`):** у модели нет базового универсального набора кодинг-агента для навигации по репозиторию — только построчный `read` (без дефолтного окна, нужно угадывать номера строк), примитивный литеральный substring-`search` (без regex, glob и контекстных строк) и `symbols` (только объявления). **Отсутствуют стандартные универсальные тулы кодинг-агента:**
     * `list_files` / `glob` (обзор структуры репозитория без `vendor`/`.git`);
     * `grep` (regex + фильтр по пути/glob + строки контекста);
     * нормальный `read_file` (с дефолтным окном ~120–150 строк, нумерацией строк и маскированием секретов; универсален для `.go`, `go.mod`, конфигов, `Dockerfile` и будущих языков — специализированный AST-тул `read_go_symbol` не нужен, т.к. модели натренированы на `read_file` + `grep`, а точные `file:line` call-sites уже приходят из детерминированного шага `facts`);
     * `inspect_diff` / чтение diff'а патча (`FixedDirs` уже материализуются в `modsrc.go`, но `fixcheck` отдаёт лишь `differs (file.go)` без самого diff'а).
     * *Опционально по факту замеров (не заранее):* `find_references` поверх уже загруженного `typedquery.go:481`, если на крупных монорепозиториях `grep` окажется недостаточным для обхода цепочек вызовов.
   * **Принцип разделения слоёв:** агентный слой (навигация, чтение кода, `SKILL.md`) остаётся **языконезависимым** (стандартные тулы кодинг-агента), а Go-специфика (`debug/buildinfo`, `govulncheck`, `go/packages`, `//go:linkname`) изолируется в детерминированных провайдерах фактов и верификации (`facts` + `proof`).
   * **Итог:** переход на стандартный агентский харнес (`tools` + `parallel_tool_calls` + `role: "tool"` + универсальные тулы кодинг-агента) — это **P0-фундамент**, без которого отладка промптов и снижение `UNKNOWN` упираются в искусственную «слепоту» модели.
2. **Единый фасад `internal/session` для CLI и `izyan mcp` (P1):** `internal/triage` уже имеет реестр наблюдений (`Observation`), перевыполнение предикатов и детерминированную таблицу вердиктов, но завязан на внутренний текстовый цикл `session.go`. Выделение `internal/session` + `internal/tools` позволяет использовать **один и тот же набор кодовых и верификационных тулов** и в собственном харнесе CLI, и в `izyan mcp` (для внешних кодинг-агентов), не отдавая наружу бесконтрольные файловые утилиты.
3. **Отказ от тяжёлых агентских фреймворков и схлопывание 10 legacy LLM-ролей (P1):** в старом контуре `internal/llm/` (11 файлов) + `internal/tracker/llm_intake.go` держат до 9–10 ролей и тратят до 32 вызовов / 11–16 минут на кейс (`docs/dev/research/2026-10-05-gemini-vs-qwen-live-corpus-comparison.md`). В новом харнесе достаточно 2 ролей в основном контуре (`Investigator` + `Verifier`) и опционального `Normalizer` для MCP.
4. **Отказ от детерминированного парсинга K8s/Istio/Helm (`internal/exposure`) (P1):** собственный опыт `izyan` подтвердил false-safe от `perimeter_protected` (`docs/dev/specs/2026-11-30-lean-triage-controls.md:127-134`). Вместо этого — типизированный условный статус `NEEDS_ENV_CONFIRMATION` (OpenVEX `under_investigation`) с одним конкретным да/нет вопросом человеку.
5. **Маскирование секретов в коде + сохранение `memguard.go` и изоляции памяти (P0/P1):** в `internal/triage/llmclient.go:724` и `internal/triage/goenv.go:65` маскируются только API-ключи и URL-credentials в ошибках, но **не** секреты внутри фрагментов кода, отправляемых в LLM. Двухуровневый watchdog (`cmd/izyan/memguard.go:33-108`) и `GOMEMLIMIT` + RSS-cap в `internal/triage/govulncheck.go:2432` обязательно сохранить.

### 1.2. Обязательные поправки под реалии `izyan` и уточнённый контекст
1. **Запрет на `PROVEN_FALSE` (VEX `not_affected`) на L2/L3 по одной аргументации LLM + `Verifier` (P0 — риск FNR >> 1%):**
   * В `izyan` правило 2 (`argued_closure`) умышленно выключено (`const arguedClosuresAdmitted = false`, `internal/triage/verdict.go:794`). На первом измерении из 146 задач нашлось лишь 8 кандидатов argued-closure и уже 1 расхождение с меткой (12.5%), а по argued exploitability модель разошлась с метками в 9 из 14 случаев (`docs/lean-triage.md:3570-3605`).
   * **Поправка:** LLM + `Verifier` на L2/L3 без детерминированного Go-доказательства вправе переводить кейс в `NEEDS_ENV_CONFIRMATION` (OpenVEX `under_investigation`, готовый комментарий для человека), но **не** в `not_affected`.
2. **Per-entry конъюнкция вместо плоского `P_L0 AND P_L1 AND P_L2 AND P_L3` (P0):**
   * OSV-advisory часто содержат несколько Go-записей (например, `stdlib` + `golang.org/x/net`). Закрытие одной записи не закрывает другую. Необходимо сохранить per-entry штамповку из `internal/triage/entries.go` и `internal/triage/verdict.go:1660-1730`.
3. **Коррекция стратегии `govulncheck` и `Main.Path` (P0):**
   * `debug.BuildInfo.Main.Path` — это путь **модуля**, а не `main`-пакета (пакет лежит в `bi.Path` / `EntryPath`, `internal/triage/distribution.go:662-665`).
   * При сборке вида `go build main.go` бинарник несёт `command-line-arguments` (открытый баг **B47**, `internal/triage/source_confirm.go:72`).
   * В монорепозиториях с несколькими бинарниками или при наличии `go.work` (`internal/triage/checks.go:1804`, `internal/triage/govulncheck.go:2316`) скан одного `main`-пакета доказывает лишь application-scoped недостижимость (OpenVEX `under_investigation`, `internal/triage/report.go:835`), а не product-wide `not_affected`.
   * Сохранить уже работающую экономику из `docs/dev/specs/2026-11-29-lean-govulncheck-economy.md`: режим `auto` (`always` для `vendor/`, `lazy` иначе), `singleflight`, кэш провалов на 24ч, проверку `db.json` и отложенный scoped-скан по `shipped.Roots`.
4. **Точечный `Tainted` вместо глобального сброса при `LoadErrors > 0` (P1):**
   * На реальных vendored-монорепозиториях регулярно есть некомпилируемые `providers/` (CGO) или `testtools/`. Глобальный `Tainted=true` переведёт большую часть запусков в `BLOCKED_BY_TOOLING`. Необходимо сохранить `shipped`-замыкание (`internal/triage/shipped.go:17-50`) и исключение неимпортируемых ill-typed корней вне `shipped` (`internal/triage/typed_scope.go:90`).
5. **Чистая граница open-source ядра vs корпоративные расширения (P0 — обязательное требование):**
   * Open-source репозиторий `izyan` **не должен содержать** форматов конкретных корпоративных трекеров, схем внутренних JSON-экспортов, русскоязычных заголовков парсинга полей (`internal/tracker/ticket_inputs_parse.go:11-21`, `internal/tracker/ticket_inputs.go:67-78`), захардкоженных раскладок внутренних дистрибутивов или специфики внутренних API.
   * Всё неуниверсальное выносится за явные **точки расширения (Extension Points)**:
     * **Вход тикета (`TicketAdapter` / внешний препроцессор):** open-source ядро принимает только универсальный канонический JSON (`TriageInput`: `ids`, `repo`/`commit`, `binary`/`artifact_url`, `go_version`, `component`, `context_text`) либо CLI-флаги. Парсинг экспорта конкретного трекера живёт во внешнем скрипте/адаптере (`--intake-cmd` или внешний конвейер, пишущий `TriageInput` JSON).
     * **Получение и выбор артефакта (`ArtifactProvider`):** open-source ядро умеет принимать локальный бинарник/директорию/ZIP или универсальный HTTP(S) URL (с поддержкой стандартных proxy/Basic/Bearer/.netrc, как в `internal/triage/distribution_fetch.go`). Специфичные правила навигации по нестандартной иерархии архивов/SWID/релизных метаданных выносятся в точку расширения (`--artifact-resolver-cmd` или отдельный адаптер).
     * **Взаимодействие с трекером (комментарии/вопросы):** ядро выдаёт структурированный `decision.json` + `decision.md` (с готовым блоком `open_question` для `NEEDS_ENV_CONFIRMATION`); публикация в конкретный трекер и обработка ответов человека — внешний коннектор.
     * **Корпоративные плейбуки и факты продуктов:** через `--skills-dir` и `.izyan/context.yaml` (без правок Go-кода ядра).
6. **Скоуп с учётом бизнес-уточнений (срезка лишнего):**
   * **`os_package` (`debug/elf`, `DT_NEEDED`) и `sast` — P4 (отложить):** целевой рантайм — distroless/scratch, почти все тикеты про Go.
   * **Обязательный LLM `Normalizer` — P3 (только опциональный fallback в MCP):** в CI/автоматизации вход нормализуется детерминированным внешним адаптером в канонический `TriageInput`.
   * **Скрытый `izyan __govulncheck` (`golang.org/x/vuln/scan`) — P3 (не нужен сейчас):** внешний `govulncheck` + прокси к `api.osv.dev` / `vuln.go.dev` уже работают и держат `go.mod` минимальным.
   * **Старые команды CLI (`scan`, `remediate`, `knowledge`, legacy `analyze`) — вывод в архив/удаление** после переноса `eval/corpus-real.json` на новый контур.
7. **Обязательная пошаговая декомпозиция и автономная валидация каждого шага (P0 — ключевой инженерный принцип):**
   * Накопленная логика (включая `prompt.go` на 1 093 строки, `checklist.go` на 1 091 строку и `checks.go` на 3 492 строки) покрыта unit-тестами на моках, но **сами шаги и промпты не валидировались изолированно на реальной LLM**. Отлаживать полный 15-минутный прогон «от тикета до VEX» дорого и непродуктивно: невозможно отделить дефект промпта от дефекта intake, `typedload` или таблицы вердиктов.
   * Поэтому конвейер обязан иметь **сериализуемые границы между шагами** (каждый шаг запускается и тестируется отдельно через CLI/eval):
     1. **Step 1 (`intake`):** адаптер/аргументы → `input.json` + локальный снапшот/бинарник (секунды, без LLM и компиляции).
     2. **Step 2 (`facts`):** `input.json` → `facts.json` (`advisory`, `module_graph`, `buildinfo`, `shipped`, `typedload`, `govulncheck`, pre-measured наблюдения; отлаживается без LLM, кэшируется на диск).
     3. **Step 3 (`investigate` — промпт + LLM-цикл):** `facts.json` + `SKILL.md` → `claims.json` + `transcript.jsonl` (**мгновенный перезапуск и A/B-валидация промптов на сохранённых `facts.json` без повторного `govulncheck`/`packages.Load`**).
     4. **Step 4 (`verify` — Proof Gate + Verdict Table):** `(facts.json, claims.json)` → `verdict.json` (чистый детерминированный Go, миллисекунды, регрессионный replay на сохранённых ответах модели без LLM).
     5. **Step 5 (`critic` / `Verifier` — опционально):** `(advisory, raw_tool_outputs, verdict.json)` → `verified.json` (отдельная валидация промпта `Verifier` на позитивных и негативных контролях).

### 1.3. Критические механизмы `izyan`, которые НЕЛЬЗЯ выбрасывать
1. **Типизированные запросы `go/packages` (`packageInBuild`, `declaration`, `references`) + `//go:linkname`-guard** (`internal/triage/typedload.go:17`, `internal/triage/typedquery.go:392-485`, `L1019-1403`).
2. **Запрет на non-liveness конкретных методов по 0 прямым ссылкам без call-graph** (`internal/triage/checks.go:1072,2501`, `internal/triage/typed_no_ssa_test.go:13`).
3. **Защита от `package-level` записей `govulncheck` и генераторов кода** (`internal/triage/govulncheck_verify.go:319`, `internal/triage/verdict.go:1759`, `internal/triage/generated.go`).
4. **Проверка привязки бинарника к исходникам (`vcs.revision`/`build_stamp`/`source_confirm`) и сверка `vendor/` с релизом (`fixcheck`/`releasecheck`)** (`internal/triage/distribution.go:36-46`, `internal/triage/buildtarget.go:93`, `internal/triage/source_confirm.go:62`, `internal/triage/checks.go:1295-1398`).
5. **Per-entry атрибуция + `precondition_not_used` / `runtime_gate_not_met` с проверкой каузальности цитаты** (`internal/triage/entries.go`, `internal/triage/checks.go:2439-2580,2943-3050`, `internal/triage/checks_precondition_forms.go:224`).
6. **L2 Shipped-surface сужение + разделение product-wide vs application-scoped VEX** (`internal/triage/shipped.go:17-50`, `internal/triage/report.go:835`).
7. **3 точечных примитива из старого `internal/goanalysis`:** `missingcall`-guard (`internal/goanalysis/missingcall.go:29` для `real-jwt-auth`), `excludedBuildImports` (`internal/goanalysis/locusverify.go:104`), и узкий локальный constant-payload check.
8. **Анти-подмена наблюдений (Replay + Submission Citation Snapshot)** (`internal/triage/verify.go:45-185`, `internal/triage/run.go:538-605`).

---

## 2. Карта причин `unknown`

Оценка долей основана на фактических замерах репозитория:
* **Lean Triage (146 реальных задач, E20):** 86/146 (**58.9%**) `UNKNOWN` (`docs/lean-triage.md:3652-3700`).
* **Lean Triage (38 задач, E22 финал):** 13/38 (**34.2%**) `UNKNOWN` — 8/8 exploitable-контролей + 5/30 неэксплуатируемых (`docs/lean-triage.md:3702-3740`).
* **Legacy Engine (`eval/live-corpus.json`, 11 кейсов):** 6/11 (**54.5%**) `INCONCLUSIVE` (`docs/dev/research/2026-10-05-gemini-vs-qwen-live-corpus-comparison.md:31-51`). На `eval/corpus-real.json` (38 кейсов) у legacy 0 `INCONCLUSIVE` (`eval/README.md:20-26`).

| Причина `unknown` | Ссылки `file:line` | Примеры из `eval/` и корпусов | Оценка доли среди `unknown` | Закроется ли целевой архитектурой и почему |
|---|---|---|---|---|
| **1. Достижимый код без доказанного триггера/данных (`code_reachable`, `arguedClosuresAdmitted=false`)** | `internal/triage/verdict.go:794,2248,2283`; `internal/states/gap.go:59`; `internal/evaluator/provenance.go:25` | E20: 55/86 (`code_reachable`); E22 38-set: 4/5 оставшихся негативов + 8/8 контролей; `live-corpus`: `ghsa-6c5v`, `ghsa-j497`, `ghsa-xwwf`, `go-2026-6372`, `ghsa-27gv` | **~55–65%** | **Частично и только при правильном гейте.** В `NEEDS_ENV_CONFIRMATION` (под разбор человека) — да; в `not_affected` — только для узкого класса детерминированных проверок (const-payload, B44), иначе рост FNR. |
| **2. Неполнота advisory / VulnDB (`package-level`, нет `symbols`, нет callable precondition, нет fix-diff)** | `internal/triage/precondition.go:97`; `internal/triage/govulncheck_verify.go:319`; `internal/evaluator/verdict.go:98` | VEX-Bench 30: 30/30 `precondition.stated=none`; E22 38-set: 1/5 (B45); `live-corpus`: `ghsa-xwwf`, `GHSA-p77j-4mvh-x3m3` (B36) | **~15–20%** | **Нет.** Без списка символов/дефектного локуса ни `govulncheck`, ни AST-поиск не могут безопасно доказать отсутствие. |
| **3. Ошибки сборки/загрузки: CGO, `go.work`, build-теги, deadline старого SDK, OOM `govulncheck`** | `internal/triage/buildtarget.go:291`; `internal/triage/checks.go:1804`; `internal/triage/typedload.go:255`; `internal/triage/govulncheck.go:580` | E19 38-set: 6 отказов `govulncheck did not scan`; бэклог: **B49**, **B51**, **B53** | **~10–15%** | **Только при сохранении точечной загрузки `triage`.** Глобальный `Tainted` при `LoadErrors > 0` ухудшит ситуацию; закрывается через **B49/B51/B53** и `typed_scope.go`. |
| **4. Зависимость от деплоя/периметра и trust boundary** | `internal/exposure/perimeter.go:47`; `internal/triage/verdict_exploitable_client.go:55`; `internal/evaluator/provenance.go:74` | 7 trust-boundary кейсов (XPath из конфига, доверенный брокер `amqp091`); `testdata/configprod` | **~10–15%** | **Да (как `NEEDS_ENV_CONFIRMATION`).** Превращает слепой `UNKNOWN` в 1 конкретный вопрос для человека (в комментарии тикета). |
| **5. Непрозрачный dispatch, конкретные методы, `//go:linkname`, reflect, генераторы** | `internal/triage/checks.go:1072,2501`; `internal/triage/typedquery.go:1035`; `internal/triage/verdict.go:1759`; `internal/goanalysis/negative.go:137-156` | E19 61-set: 3 генератора (`CASE-B`); `corpus-real`: `real-getter-fetch`, `real-micro-wrap-6443`; `testdata/funcvalprod` | **~5–10%** | **Нет.** Отказ от типизированных запросов и `//go:linkname`/generator-защит даст false-safe вместо честного `UNKNOWN`. |
| **6. Сбои LLM, обрезка JSON (32K токенов), протокольная дисперсия и невалидированные промпты** | `internal/triage/session.go:291,465`; `internal/triage/prompt.go:51-281`; `internal/triage/run.go:842` | E19/E20: `failed` (32K `finish_reason=length`, **B42**); E22 до levers: 6/30 потерь; **B50** (18 тикетов расхождения claims и измерений) | **~5–10%** (до 20% без derived claims) | **Да (главный быстрый выигрыш).** Нативный `tool_calls` + `json_schema` + автодеривация механических claims + изолированная отладка промптов на Step 3. |
| **7. Проблемы привязки бинарника/исходников (`command-line-arguments`, `source_unconfirmed`, `code_not_present` без формы)** | `internal/triage/source_confirm.go:72`; `internal/triage/buildtarget.go:93`; `internal/triage/abstain_reasons.go:11` | Бэклог: **B47**, **B48** (4 тикета) | **~3–5%** | **Да (через B47/B48).** Проверки привязки необходимо сохранить, закрыв конкретные дыры в Step 1/Step 4. |

---

## 3. Матрица «Текущее vs Целевое» по пакетам

| Пакет / Подсистема | LOC | Статус сейчас | Решение | Граница Open-Source / Расширения и аргументация |
|---|---:|---|---|---|
| **`internal/triage/` — ядро доказательности** (`checks*.go`, `verify*.go`, `verdict*.go`, `policy.go`, `entries.go`, `precondition*.go`, `checklist*.go`, `types.go`) | ~17.5K | Активный (`triage`) | **Оставить → `internal/proof`** | **Open-source ядро.** Хардкода CVE/продуктов нет (0 совпадений в `checks.go`). Разделить на чистую Step-4 функцию `(FactsBundle, Claims) -> Verdict` для мгновенного replay. |
| **`internal/triage/` — типизированная загрузка и `govulncheck`** (`typed*.go`, `govulncheck*.go`, `buildtoolchain*.go`, `shipped.go`, `scan_snapshot.go`, `modsrc.go`, `modules.go`, `generated.go`, `vendor_edges.go`) | ~14.5K | Активный (`triage`) | **Оставить → `internal/tools` (Go-провайдер)** | **Open-source ядро.** Step-2 детерминированные Go-примитивы (`facts`/`proof`). Навигационные тулы агента (`list_files`, `grep`, `read_file` с маскированием секретов) держим универсальными, без Go-заточки. |
| **`internal/triage/` — бинарники и артефакты** (`binary_facts.go`, `binary_scan.go`, `buildtarget.go`, `source_confirm.go`, `toolchain.go`, `distribution_fetch*.go`) | ~5.0K | Активный (`triage`) | **Оставить / Упростить → `internal/tools` + `internal/intake`** | **Open-source ядро.** Универсальный `debug/buildinfo`, `govulncheck -mode=binary`, `source_confirm`, generic HTTP artifact fetch (proxy/Basic/.netrc). Закрыть **B47**. |
| **`internal/triage/` — специфика корпоративных дистрибутивов** (`distribution_inventory*.go`, `distribution_select*.go`, `distribution_sbom.go`, `distribution_swid.go`, `distributionstamp.go`, `source_scope*.go`) | ~4.5K | Активный (`triage bench`) | **Вынести за точку расширения** | **Расширение / адаптер.** Навигация по конкретной иерархии архивов/SWID/релизных штампов не должна быть жёстко вшита в open-source ядро; оставить универсальный интерфейс `ArtifactResolver` (локальный путь / внешний `--artifact-resolver-cmd`). |
| **`internal/triage/` — сессия, промпт, LLM, отчёт, advisory** (`session.go`, `prompt.go`, `llmclient.go`, `observe.go`, `premeasure.go`, `run.go`, `advisory.go`, `report.go`) | ~13.5K | Активный (`triage`) | **Упростить → `internal/{session,harness,llm,report}`** | **Open-source ядро.** Перевести на нативный `tool_calls` + `json_schema` + Step-3 replay поверх `facts.json`; методику из `prompt.go` вынести в `SKILL.md`; добавить fallback `vuln.go.dev` (**B38**) и `CycloneDX 1.5`. |
| **`internal/triage/` — бенчмарк** (`bench*.go`, `abstain_reasons.go`) | ~3.8K | Активный (`triage bench`) | **Оставить → `internal/eval/bench`** | **Open-source ядро (с внешним адаптером тикетов).** Отделить от runtime; добавить режим пошагового eval (`--from-facts`). |
| **`internal/tracker/`** (`ticket_inputs*.go`, `intake.go`, `llm_intake.go`, `repomap.go`, `tracker.go`) | 2.1K | Активный | **Разделить: схема в ядро, парсер конкретного трекера — в расширение** | В `ticket_inputs_parse.go:11-21` захардкожены конкретные русские заголовки и JSON-конверт трекера (`unit.code`/`descriptionPlain`). В open-source ядре оставить только канонический `TriageInput` JSON + универсальный `--intake-cmd` (и опциональный `llm_intake` для MCP). |
| **`internal/repository/`** (`service.go`, `commit_source*.go`) | 3.1K | Активный | **Оставить** | **Open-source ядро.** Универсальный git worktree / archive / commit materializer. |
| **`internal/goanalysis/`** (15 файлов, 16.9K LOC) | 16.9K | Только legacy | **В архив (кроме 3 примитивов)** | Вытащить только: (1) `missingcall.go`, (2) `excludedBuildImports` (`locusverify.go:104`), (3) узкий локальный const-payload check. Межпроцедурные `provenance`/`ingress`/`dispatch`/`funcvalues`/`sinkclosure`/`exposure` — в архив. |
| **`internal/exploit/`** (4 файла) | 1.5K | Только legacy | **Перенести в `SKILL.md`** | Классовые шаблоны (`patterns.go`) перенести как декларативные плейбуки. |
| **`internal/report/`** (5 файлов) | 5.9K | Только legacy | **Перенести `cyclonedx.go` (158 LOC), остальное в архив** | `report.go`/`audit.go` (4.9K LOC) намертво привязаны к `domain.AnalysisCase`. `triage/report.go` уже генерирует `decision.json`/`decision.md`/OpenVEX 0.2.0. |
| **`internal/vulnerability/`** (2 файла, после `internal/triage/`) | 0.8K | Только legacy | **Слить `--vuln-file` в `advisory.go`, пакет в архив** | Дублирует OSV-клиент `triage/advisory.go`. |
| **`internal/states/`, `workflow/`, `evaluator/`, `exposure/`, `cveanalysis/`, `justification/`, `llm/`, `affected/`, `domain/`, `fix/`, `rootcause/`, `review/`, `risk/`, `persistence/`, `toolaudit/`, `toolchain/`** | ~16.8K | Только legacy | **В архив / удалить после миграции `eval/`** | Полностью перекрыты новым контуром; старые CLI-команды команде не нужны (уточнение 6/7). |
| **`cmd/izyan/`** | 2.5K | Активный | **Упростить + добавить `mcp` и пошаговые подкоманды** | Оставить `triage`, `mcp`, `eval`, `version` + `memguard.go` + скрытые/отладочные подкоманды шагов (`izyan step facts|investigate|verify`). |
| **`internal/skills/`, `internal/mcp/`** | 0 | Отсутствуют | **Добавить** | **Open-source ядро:** загрузчик `SKILL.md` (`embed` + `--skills-dir` + `.izyan/context.yaml`) и MCP-сервер поверх `internal/session`. |

---

## 4. Оценка рисков для DeepSeek Flash 4.1 и стратегия валидации промптов

### 4.1. Где обязателен детерминированный Go-код (опасно отдавать Flash 4.1 даже с `Verifier`)
1. **L0/L1 (версии, присутствие, достижимость, отсутствие вызовов):** SemVer/pseudo-version/`go.mod` lower-bound vs реальный toolchain, `replace`, `vendor/` vs release (`releasecheck`), `packageInBuild`, `references`, `//go:linkname`, генераторы кода (`generated.go`).
2. **Missing-call уязвимости (`real-jwt-auth` / GO-2020-0017):** Flash-модель и `Verifier` по сырым фрагментам склонны принять отсутствие вызова `VerifyAudience` за `PROVEN_FALSE`, хотя именно пропуск вызова и является уязвимостью.
3. **Неявный протокольный редирект и скрытый dispatch (`real-getter-const`, `real-micro-wrap-6443`, `real-micro-xds`):** константный URL `http://...` в `go-getter` скрывает редирект `X-Terraform-Get`; function value в `map` (`eval/products/micro-xds-wrap/main.go:25`) ускользает от простого AST-поиска вызовов.
4. **Межпроцедурный provenance и неполные guard-ветки (`&x.field`, `ghsa-j497`, `Caddy CVE-2025-29785`):** модель склонна принимать локальный `if h3ok {` за доказательство безопасности.
5. **Коррелированная ошибка `Investigator` + `Verifier` на одной модели:** если `Verifier` видит только срезы, выбранные `Investigator`, обе роли могут единогласно ошибиться. Поэтому на L2/L3 без детерминированного Go-доказательства допустим только `NEEDS_ENV_CONFIRMATION` (не `not_affected`).

### 4.2. Пять концептуальных ошибок текущего ИИ-агента (`internal/triage`)
Аудит `internal/triage/{run,session,prompt,llmclient}.go` показывает, что текущие проблемы — не просто нехватка тулов, а системный дефект архитектуры LLM-слоя, контекста и флоу:
1. **Перевёрнутый флоу (LLM вызывается даже когда Go уже знает ответ):** `run.go` собирает до 40 `pre-N` фактов, но всё равно запускает LLM-сессию, чтобы модель переписала эти факты в JSON-чеклист, который потом `verify.go` пересчитывает заново. Следствие — **B50** (18 тикетов потеряно на расхождении формулировок модели с уже полными Go-измерениями). **Исправление:** детерминированный Fast-Path (Step 2) закрывает очевидные `NOT_AFFECTED` до вызова LLM (0 токенов).
2. **Утечка внутренностей `Proof Kernel` в промпт:** `prompt.go` (1 093 строки) грузит в модель 12 пунктов чеклиста, 19 типов `check`, 5 скоупов, правила `policy.go` и дублирует `## Tool reference` дважды (`prompt.go:73` и `prompt.go:395`). Быстрая модель (DeepSeek Flash 4.1) тратит reasoning-бюджет на «бухгалтерию» анкеты вместо анализа кода. **Исправление:** модель решает чистую инженерную задачу (1–2 экрана промпта + `SKILL.md`), не зная про внутреннюю таблицу политики; сопоставление с `Proof Kernel` делает Go-код.
3. **Разрушение KV-кэша переписыванием середины истории:** `elideObservations` (`session.go:862`) после 6-го шага подменяет ранние сообщения в середине диалога заглушками `{"elided":true}`, чем сбрасывает префиксный KV-кэш на каждом последующем ходе и заставляет модель повторно читать файлы через `show`. **Исправление:** строго **append-only** контекст на коротком цикле (≤10 шагов), а объём контролируется жёсткими лимитами каждого ответа тула.
4. **Самописный текстовый JSON-протокол вместо нативных `tool_calls`:** `llmclient.go:218` не передаёт `tools`/`tool_calls`; модель симулирует вызовы текстом по 1 штуке за ход, без `parallel_tool_calls`, с хрупким парсером и ремонтами (**B42**). **Исправление:** нативный OpenAI `tools` + `parallel_tool_calls: true` + `role: "tool"` + единственный структурированный выход `submit_analysis`.
5. **«Луковица» из 5 слоёв переспросов (`run.go` 3 618 LOC):** `repair` + `lastResort` + `cross-check repair` + `obligations turn` + `lazy govulncheck continuation` + `fallback investigators`. Такой флоу невозможно отлаживать и невозможно понять, что именно сработало или сломало решение. **Исправление:** линейный 5-шаговый конвейер с сериализуемыми границами и максимум 1–2 repair-попытками только на ошибки схемы/цитат/непрочитанных call-sites.

### 4.3. Изолированная валидация промптов (без Pi и без полного прогона)
Поскольку собственный чистый Go-харнес с 4 стандартными тулами занимает ~300–400 строк, отлаживать промпты лучше **сразу в нём, а не в Pi**: у Pi свой системный промпт, свой формат тулов и своя компакция контекста, поэтому при переносе из Pi поведение DeepSeek Flash 4.1 снова изменится.
* Зафиксировать «золотой» набор из 15–20 сохранённых `facts.json` (из `eval/corpus-real.json` + обезличенные слепки реальных кейсов: явные `EXPLOITABLE`, явные `NOT_AFFECTED`, `missing-call`, `precondition_not_used`, `code_reachable`/trust-boundary, `package-level`, генераторы).
* Прогонять **только Step 3 (`investigate`)** поверх этих `facts.json` (стоимость — секунды на кейс, без `go/packages` и `govulncheck`) и измерять:
  1. **Protocol Compliance:** доля валидных `tool_calls` и `submit_analysis` с первой попытки (без repair loop и без обрезки `finish_reason=length`).
  2. **Prompt Regressions:** не ломает ли промпт правильные детерминированные выводы и не выдумывает ли модель неподтверждённые факты.
  3. **Tool Economy:** медиана шагов (цель ≤ 6–8 шагов, параллельные `read_file`) и отсутствие зацикливания.
  4. **Question Quality (для `NEEDS_ENV_CONFIRMATION`):** проверяемый, однозначный да/нет вопрос вместо расплывчатого пересказа advisory.
* Детальный технический дизайн нового харнеса, тулов, контекста и пошагового CLI вынесен в отдельный документ: `docs/dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md`.

---

## 5. Пошаговый план миграции (4 инкрементальных этапа с пошаговой отладкой)

### Этап 0 (P0, 2–3 дня): Smoke-тест шлюза + минимальный Go-харнес + пошаговые артефакты
* **Почему сразу минимальный Go-харнес (~300–400 LOC), а не Pi и не фреймворк:**
  * Свой Go-харнес сразу работает через корпоративный OpenAI-шлюз DeepSeek Flash 4.1, имеет точно такой же append-only контекст, те же 4 стандартных тула, запись в `Evidence Ledger` и детерминированный `transcript.jsonl`, как в продакшене — без эффекта «в Pi работало, в Go сломалось».
  * Тяжёлые агентские фреймворки (`Eino`, `langchaingo`) не решают главные задачи `izyan` (`Evidence Ledger`, `Call-Site Accounting`, маскирование секретов, единая сессия CLI+MCP), зато добавляют чужие абстракции и зависимости.
* **Что делаем (по дизайну `docs/dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md`):**
  1. Проверяем одним smoke-запросом на корпоративном шлюзе DeepSeek Flash 4.1: `tools`, `parallel_tool_calls`, `response_format: json_schema`, адекватный `max_tokens` (4K–8K вместо 32K) и поведение KV-кэша (`prompt_tokens_details.cached_tokens`).
  2. Поднимаем чистый минимальный пакет `internal/harness` + `internal/tools` (4 универсальных тула: `list_files`, `grep`, `read_file`, `submit_analysis` + маскирование секретов) и отладочную команду пошагового запуска (`izyan step facts | investigate | verify`).
  3. Собираем базовый мини-стенд из 15–20 сохранённых `facts.json` и **отлаживаем базовый промпт / `SKILL.md` напрямую на DeepSeek Flash 4.1**, читая `transcript.jsonl` и проверяя выход через Step 4 (`verify`).
* **Критерий приёмки:** Step 2 (`facts`), Step 3 (`investigate`) и Step 4 (`verify`) запускаются независимо; новый Go-харнес провалидирован на 15–20 кейсах с `false-safe = 0`, `failed = 0`, зафиксирована достаточность 4 универсальных тулов.

### Этап 1 (P0): Интеграция нового харнеса с `internal/triage`, Fast-Path и очистка Open-Source ядра
* **Что делаем:**
  1. **Включаем детерминированный Fast-Path (Step 2):** если все advisory entries закрыты детерминированно (`module_not_in_build`, `module_version:not_affected` + `releasecheck`, `package_absent`, `symbol_not_live`, `govulncheck_unreachable`, `precondition_not_used`, `runtime_gate_not_met`) — сразу выдаём вердикт `NOT_AFFECTED` **без вызова LLM** (закрытие **B50** на архитектурном уровне).
  2. **Заменяем старый текстовый цикл (`triage/session.go`, `triage/prompt.go`, 5 слоёв переспросов в `run.go`)** на проверенный на Этапе 0 `internal/harness` + `internal/session` (`Evidence Ledger` + `ReadRanges` + `Call-Site Accounting`) и выносим `internal/tools` / `internal/proof` / `internal/report` (добавляем `CycloneDX 1.5`, fallback `vuln.go.dev` **B38** и `--vuln-file`).
  3. **Очищаем open-source границу:** выносим корпоративный парсер тикетов (`internal/tracker/ticket_inputs_parse.go`) и специфичную навигацию по раскладке дистрибутивов за точки расширения (`TriageInput` JSON + `--intake-cmd` / `--artifact-resolver-cmd`), оставив в ядре универсальный HTTP artifact fetcher (`distribution_fetch.go`) и `debug/buildinfo` + `source_confirm.go`.
* **Критерий приёмки (`eval/`):**
  * `go test ./...` проходит; в open-source пакетах нет захардкоженных заголовков/схем корпоративных трекеров.
  * Step-4 replay подтверждает 100% совпадение решений с baseline (`false-safe = 0`).
  * Step-3 прогон на мини-стенде даёт `failed = 0`, снижение медианы шагов и отсутствие JSON-ремонтов (**B42**).

### Этап 2 (P1): Изолированная отладка промптов (`SKILL.md`) + снижение `unknown`
* **Что делаем:**
  1. Вводим `internal/skills` (`//go:embed skills/**` + `--skills-dir` + `.izyan/context.yaml`), разбиваем монолитный `prompt.go` (1 093 строки) на компактный базовый системный промпт + Go-плейбуки (`go-stdlib-cve`, `go-module-cve`, с переносом идей из `internal/exploit/patterns.go`).
  2. Проводим серию быстрых итераций **только на Step 3 (`--from-facts`)**, валидируя промпты на DeepSeek Flash 4.1: убираем инструкции, вызывающие ложные claims, противоречия и лишние tool calls.
  3. Закрываем самые результативные причины `unknown` в детерминированных слоях (Step 2 / Step 4):
     * **B47** (`command-line-arguments` сверка `main`-пакетов), **B48** (`code_not_present` closing-форма), **B50** (автодеривация claims при полном измерении), **B53** (переизвлечение битого SDK-кэша).
     * Переносим из старого `internal/goanalysis` 3 минимальных примитива: `missingcall`-guard (`real-jwt-auth`), узкий локальный constant-payload check (`yaml-const`/`protojson-const`, часть **B44**), и `excludedBuildImports` (`locusverify.go:104`).
  4. Оформляем статус `NEEDS_ENV_CONFIRMATION` (OpenVEX `under_investigation`, exit `20`) с одним чётким вопросом в `decision.md` (готовый текст для комментария в тикете) + изолированно валидируем `Verifier` (Step 5) для контроля `EXPLOITABLE` и `NEEDS_ENV_CONFIRMATION`.
* **Критерий приёмки (`eval/`):**
  * На `eval/corpus-real.json` (38 кейсов) и контрольном корпоративном наборе: `false-safe = 0`.
  * Измеримое снижение «слепого» `UNKNOWN` на ≥ 15–25 п.п. за счёт B48/B50/const-payload и перевода trust-boundary кейсов в `NEEDS_ENV_CONFIRMATION`.

### Этап 3 (P1/P2): `izyan mcp` поверх `internal/session` и удаление legacy-контура
* **Что делаем:**
  1. Добавляем `internal/mcp` (`github.com/modelcontextprotocol/go-sdk`, stdio) и команду `izyan mcp` поверх того же `internal/session` (`start_triage_session`, Go-примитивы, `submit_claims`) + опциональный `Normalizer` для свободного текста из IDE.
  2. Переводим `izyan eval` на новый движок.
  3. Удаляем неиспользуемый legacy-контур (~40K LOC: `states`, `workflow`, `evaluator`, `exposure`, `cveanalysis`, `justification`, старые `goanalysis`/`llm`/`domain`/`report`/`affected`/`vulnerability` и команды `scan`/`remediate`/`knowledge`).
* **Критерий приёмки (`eval/`):**
  * E2E-тесты `izyan mcp` (поддельный `ev_id` / цитата отклоняются `Proof Kernel`, валидный набор сворачивается в `VerdictReport`).
  * Финальный полный прогон `eval/corpus-real.json` и `eval/live-corpus.json`: `false-safe = 0`, отсутствие регрессий по точности и доле закрытых тикетов.

---

## 6. Зафиксированные ответы команды и оставшиеся открытые вопросы

### 6.1. Зафиксированный контекст (по ответам команды)
* **Типы уязвимостей:** преимущественно Go (`go_stdlib` / `go_module`), цель — distroless/scratch образы (`os_package` и `sast` не в приоритете).
* **Формат входа:** JSON-экспорт трекера с текстовым описанием внутри (извлекаются ссылка на дистрибутив, CVE и метаданные) — **выносится во внешний адаптер** вне open-source ядра.
* **Доступность бинарников:** ссылка на дистрибутив есть в тикете, механизм скачивания из артефактного хранилища уже работает; для open-source ядра оформляется как универсальный `ArtifactProvider` / точка расширения.
* **Взаимодействие с человеком:** онлайн-интерактив не нужен; первичный разбор делает человек, в будущем возможна интеграция через комментарии в тикете (подходит `NEEDS_ENV_CONFIRMATION` с одним структурированным вопросом).
* **Доступ к БД уязвимостей:** `api.osv.dev` и `vuln.go.dev` доступны через корпоративный прокси.
* **SLA и старые команды:** жёсткого SLA по токенам/времени на этапе разработки нет; старые CLI-команды (`scan`, `remediate`, `knowledge`) не используются.

### 6.2. Оставшиеся открытые вопросы (закрыть на Этапе 0)
1. **Фактические возможности шлюза DeepSeek Flash 4.1:** поддерживает ли конкретный корпоративный OpenAI-совместимый эндпоинт `tools` (`parallel_tool_calls: true`), `response_format: json_schema` (strict) и префиксное KV-кэширование, и какой у него реальный контекстный лимит? (Проверяется 10-минутным smoke-тестом на Этапе 0.)
2. **Точка интеграции корпоративного адаптера:** какой формат расширения удобнее команде для open-source ядра `izyan` — (а) внешняя CLI-команда/пайп (`corp-adapter ticket.json | izyan triage --input -`), (б) плагин-хук `--intake-cmd` / `--artifact-resolver-cmd`, или (в) Go-модуль с приватным wrapper-бинарём, импортирующим публичные пакеты `izyan`?
3. **Разделение прав на `not_affected` в CI vs IDE (`izyan mcp`):** в режиме `izyan mcp`, когда расследование ведёт сильный кодинг-агент разработчика под присмотром человека, оставляем те же строгие гейты `Proof Kernel` (запрет `not_affected` без детерминированного закрытия), или `mcp` дополнительно выдаёт черновик обоснования для ручного утверждения разработчиком?
