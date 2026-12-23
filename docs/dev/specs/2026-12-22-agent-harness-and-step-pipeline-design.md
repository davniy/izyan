# Проектирование нового агентского харнеса и пошагового конвейера `izyan`

**Дата:** 2026-12-22  
**Статус:** Реализовано (`internal/harness`, `cmd/izyan/step.go`; валидация на `eval/corpus-real.json`, live-корпусах и VEX-Bench с `false-safe = 0`)  
**Контекст:** [`docs/dev/research/architecture-audit-and-target-eval.md`](../research/architecture-audit-and-target-eval.md)

---

## 1. Цель и ключевые принципы

Спроектировать чистый, отлаживаемый и универсальный конвейер триажа уязвимостей поверх проверенных детерминированных измерений `izyan`, устранив 5 системных дефектов текущего `internal/triage`:
1. LLM вызывается **только** когда детерминированный Go Fast-Path не смог закрыть все advisory-записи (а не для «переписывания» уже измеренных Go-фактов).
2. Конвейер разделён на **5 сериализуемых шагов** (`input.json` → `facts.json` → `analysis.json` → `verdict.json` → `report`), каждый шаг можно запускать и отлаживать изолированно за секунды.
3. Агентский харнес (~300–400 LOC чистого Go, без внешних фреймворков) использует **нативный OpenAI `tool_calls`**, **`parallel_tool_calls: true`**, **append-only контекст** (сохранение префиксного KV-кэша) и **универсальные тулы кодинг-агента** (без заточки на Go в навигации).
4. **Промпт не знает про внутреннюю кухню `Proof Kernel`** (никаких 19 типов `check` и 12-пунктовых анкет в промпте) — модель решает понятную инженерную задачу, а сопоставление с доказательными инвариантами делает Go-код.
5. **Чистая граница Open-Source:** в коде ядра нет корпоративных форматов тикетов, внутренних API и специфичных раскладок дистрибутивов — для них заданы явные точки расширения.

---

## 2. Сквозной 5-шаговый конвейер (Dataflow и точки отладки)

Каждый шаг читает JSON-артефакт предыдущего шага и пишет свой JSON-артефакт в рабочую директорию кейса (`--out <dir>`).

```text
Step 1: INTAKE (Go + внешний адаптер)
  CLI flags / --input input.json / --intake-cmd <adapter>
        │
        ▼ writes: input.json
Step 2: FACTS & FAST-PATH (только Go, 0 LLM)
  • Advisory (OSV / vuln.go.dev / --vuln-file)
  • Binary (debug/buildinfo + source_confirm + govulncheck -mode=binary)
  • Source/Build (go.mod/vendor, shipped L2, typedload/typedquery, govulncheck, fixcheck/releasecheck)
  • Per-entry Deterministic Closure Check:
      Если ВСЕ advisory entries закрыты детерминированно
      ──► СРАЗУ Step 4 (verdict.json = NOT_AFFECTED), Step 3 НЕ ЗАПУСКАЕТСЯ!
        │
        ▼ writes: facts.json (содержит открытые entries + точные call_sites file:line)
Step 3: INVESTIGATE (Go Harness + DeepSeek Flash 4.1)
  • Вход: facts.json + SKILL.md (embed / --skills-dir / .izyan/context.yaml)
  • Цикл: ≤ 10 шагов, append-only контекст, 4 универсальных тула (+ inspect_diff)
  • Выход: строго через tool call submit_analysis
        │
        ▼ writes: ledger.json + analysis.json + transcript.jsonl
Step 4: VERIFY & VERDICT (только Go, Proof Kernel)
  • Проверка Ledger: все ev_id существуют, цитаты дословны, все required call_sites прочитаны
  • Проверка конфликтов с детерминированными фактами из facts.json (missing-call, linkname, generator, build-binding)
  • Таблица истинности (per-entry):
      NOT_AFFECTED | EXPLOITABLE | NEEDS_ENV_CONFIRMATION | BLOCKED_BY_TOOLING | UNKNOWN
        │
        ▼ writes: verdict.json
Step 5: CRITIC / VERIFIER (опционально, 1 стерильный вызов LLM, без истории чата)
  • Запускается только для EXPLOITABLE и NEEDS_ENV_CONFIRMATION (никогда не выдаёт NOT_AFFECTED сам)
  • Вход: CVE Spec + тезис из analysis.json + сырые фрагменты кода из ledger.json
  • Выход (json_schema): AGREE | DISAGREE (+ конкретная причина / незакрытый пробел)
  • При DISAGREE: EXPLOITABLE понижается до NEEDS_ENV_CONFIRMATION / UNKNOWN с сохранением замечания
        │
        ▼ writes: decision.json, decision.md (comment-ready), openvex.json, cyclonedx.json
```

### Отладочные подкоманды (для быстрой валидации каждого шага)
```bash
izyan step facts       --input input.json --out work/               # только Go, без LLM
izyan step investigate --facts work/facts.json --skill ... --out work/  # только LLM + промпт (секунды!)
izyan step verify      --facts work/facts.json --ledger work/ledger.json --analysis work/analysis.json --out work/
izyan step critic      --facts work/facts.json --ledger work/ledger.json --verdict work/verdict.json --out work/
izyan step eval-prompt --facts-dir eval/golden-facts/ --skill skills/go-cve.md  # батч-отладка промптов
```
**Зачем это критично:** правка промпта или `SKILL.md` проверяется на 15–20 сохранённых `facts.json` за ~1–2 минуты **без повторного `go/packages` и `govulncheck`**, с автоматическим диффом по вердиктам, числу шагов и `transcript.jsonl`.

---

## 3. Контракты данных между шагами

### 3.1. `input.json` — канонический Open-Source вход (граница расширений)
В open-source ядре нет знаний о корпоративных трекерах или форматах экспортов. Внешний адаптер (или CLI-флаги) формирует универсальный `TriageInput`:

```go
type TriageInput struct {
	SchemaVersion string   `json:"schema_version"` // "triage-input/v1"
	CaseID        string   `json:"case_id,omitempty"`
	VulnIDs       []string `json:"vuln_ids"`       // CVE-..., GHSA-..., GO-...
	VulnFile      string   `json:"vuln_file,omitempty"`
	RepoPath      string   `json:"repo_path"`      // локальный путь к снапшоту
	Commit        string   `json:"commit,omitempty"`
	BinaryPath    string   `json:"binary_path,omitempty"`  // локальный бинарник/директория/ZIP
	ArtifactURL   string   `json:"artifact_url,omitempty"` // опц. HTTP(S) URL артефакта
	GoVersion     string   `json:"go_version,omitempty"`   // явный override, если известен
	Component     string   `json:"component,omitempty"`
	ContextNote   string   `json:"context_note,omitempty"` // очищенный текст тикета (недоверенный)
}
```

**Точки расширения (Extension Points) вне open-source ядра:**
1. `--intake-cmd "<cmd>"` (или пайп `adapter ticket.json | izyan triage --input -`): внешний скрипт читает любой формат трекера и печатает `TriageInput` JSON в stdout.
2. `--artifact-resolver-cmd "<cmd>"`: опциональный внешний резолвер, который по `artifact_url` + `component` возвращает путь к локальному бинарнику (если структура корпоративного архива нестандартна; для стандартных URL/ZIP/бинарников работает встроенный универсальный загрузчик).
3. `--skills-dir <dir>` и `.izyan/context.yaml`: декларативные методики и факты продукта без правки Go-кода.

### 3.2. `facts.json` — детерминированный срез (Step 2)
```go
type FactsBundle struct {
	SchemaVersion string          `json:"schema_version"` // "triage-facts/v1"
	Input         TriageInput     `json:"input"`
	Advisory      AdvisorySummary `json:"advisory"`       // ID, aliases, summary, details, per-entry packages/symbols/ranges
	Build         BuildFacts      `json:"build"`          // main_module, go_version (+ source), vendored, tags, GOOS/GOARCH, binary_binding
	Entries       []EntryFact     `json:"entries"`        // стабильный per-entry статус
	CallSites     []CallSite      `json:"call_sites"`     // ВСЕ точки вызова/входа для открытых entries (file, line, symbol, caller, source)
	DiffAvailable []string        `json:"diff_available"` // модули, для которых материализован fix-diff
	FastPath      *FastPathResult `json:"fast_path,omitempty"` // если != nil, все entries закрыты без LLM
	Limitations   []string        `json:"limitations,omitempty"`
	Guards        GuardFlags      `json:"guards"`         // missing_call, linkname_hit, generator_entry, package_level_only
}

type EntryFact struct {
	Index           int      `json:"index"`
	Package         string   `json:"package"`
	Module          string   `json:"module"`
	InstalledVer    string   `json:"installed_version"`
	VersionStatus   string   `json:"version_status"` // affected | not_affected | absent | unknown
	DetStatus       string   `json:"det_status"`     // closed_not_affected | open_reachable | open_unmeasured
	DetClosureBasis string   `json:"det_closure_basis,omitempty"` // module_not_in_build | release_match | package_absent | symbol_not_live | govulncheck_unreachable | precondition_not_used | runtime_gate_not_met
	DetScope        string   `json:"det_scope,omitempty"` // product | application
	PreconditionAPI []string `json:"precondition_api,omitempty"` // кандидаты из advisory (если stated=api)
	Symbols         []string `json:"symbols,omitempty"`
}

type CallSite struct {
	ID         string `json:"id"`          // "cs-1", "cs-2"
	EntryIndex int    `json:"entry_index"`
	File       string `json:"file"`        // repo-relative путь
	Line       int    `json:"line"`
	Caller     string `json:"caller,omitempty"`
	Callee     string `json:"callee"`
	Trace      string `json:"trace,omitempty"` // краткая трасса из govulncheck (1 строка)
}
```

> **Ключевое отличие от старого `triage`:** модель получает не 40 сырых `pre-N` строк с инструкцией «процитируй их в A2/A3/B1/B2», а **уже вычисленную таблицу открытых записей и конкретный список `cs-1..cs-N` (`file:line`)**, которые нужно прочитать и проанализировать.

---

## 4. Проектирование агентского харнеса (`internal/harness`, `internal/session`, `internal/tools`)

### 4.1. Универсальные инструменты кодинг-агента (4 основных + 1 опциональный)

Все инструменты работают через единый `session.Session` (общий для CLI-харнеса и `izyan mcp`). Каждый вызов получает монотонный `ev_id` (`ev-1`, `ev-2`, ...), проходит **маскирование секретов** (regex токенов/ключей/паролей → `[REDACTED]`) и записывается в `EvidenceLedger`.

| Инструмент | Параметры (JSON Schema) | Поведение и лимиты | Что пишет в `EvidenceLedger` |
|---|---|---|---|
| **`list_files`** | `path` (опц., default `"."`), `pattern` (опц. glob), `max_results` (default 100, max 200) | Обход дерева снапшота с исключением `.git/`, `vendor/` (если явно не запрошен `vendor/...`), `testdata/`. | `ev_id`, список путей, `truncated`. |
| **`grep`** | `pattern` (regex), `path` (опц., default `"."`), `glob` (опц., напр. `"*.go"`), `context_lines` (0..3, default 1), `max_matches` (default 40, max 80) | Поиск по файлам (поддерживает и `module:<path>` для чтения материализованной зависимости). Исключает `.git/` и бинарники. | `ev_id`, совпадения `file:line: text`, `truncated`. |
| **`read_file`** | `path` (обяз., repo-relative или `module:<mod>/<rel>`), `start_line` (default 1), `limit` (default 120, max 200) | Читает указанное окно с нумерацией строк (`120: code`), обрезкой строк > 512 байт и маскированием секретов. Включает заголовок `path:start-end (total N lines)`. | `ev_id`, `raw_output`, **`ReadRange{Path, StartLine, EndLine}`** (используется для Call-Site Accounting и проверки цитат). |
| **`inspect_diff`** *(показывать только если `len(facts.DiffAvailable) > 0`)* | `module` (обяз.), `file` (опц.) | Возвращает компактный unified diff (до 200 строк) между установленной и исправленной версией зависимости. | `ev_id`, сырой diff, `truncated`. |
| **`submit_analysis`** | Строгая JSON Schema (см. §4.3) | **Единственный способ завершить расследование.** Запускает детерминированную проверку барьеров `Proof Gate` прямо в цикле; при ошибке возвращает список ошибок как `role: "tool"` (Repair Loop, макс. 2 попытки). | Финализирует `AnalysisSubmission` в сессии. |

*Принципиальное решение:* Go-специфичных тулов навигации (`read_go_symbol` и др.) **нет**. Семантический `find_references` поверх уже загруженного `typedBuild` добавляется только как P2, если замеры на реальных монорепо покажут, что `grep` + `call_sites` из `facts.json` недостаточно.

### 4.2. Архитектура контекста (под DeepSeek Flash 4.1 и KV-кэш)

Главное правило: **история сообщений строго `append-only`**. Никакого переписывания старых сообщений (`elideObservations` удаляется).

```text
[Message 0 — system (СТАТИЧНЫЙ ПРЕФИКС, 100% KV-cache hit между шагами и кейсами)]
  • Роль (5 строк): security engineer, только факты из инструментов, никаких домыслов.
  • Методика из SKILL.md (~40–60 строк, без терминов Proof Kernel).
  • Правила цитирования и использования <untrusted_*> тегов (защита от prompt injection).

[Message 1 — user (БРИФ КЕЙСА, ~1–2 КБ)]
  • <cve_spec>: ID, краткое описание дефекта, затронутые пакеты/символы, открытые entries.
  • <measured_facts>: build info, версии, список call_sites (cs-1..cs-N с file:line и трассой).
  • <untrusted_ticket>: очищенный фрагмент тикета (если есть, ≤ 2 КБ).
  • Задача: инспектируй все call_sites (можно параллельно через read_file), проверь
    источник данных и барьеры, вызови submit_analysis.

[Message 2..K — assistant (tool_calls) + tool (role="tool", tool_call_id=...)]
  • В конец ответа последнего тула на шаге дописывается компактный 3-строчный footer:
    <harness_state step="3/10" uninspected_callsites="cs-2 (pkg/srv.go:88)" />
  • Каждый ответ тула жёстко ограничен по байтам (≤ 8 КБ), поэтому за 10 шагов
    контекст физически не превышает ~20–25K токенов и никогда не требует обрезки прошлого.
```

**Параметры вызова DeepSeek Flash 4.1 (`internal/llm`):**
* `temperature: 0.0`, `top_p: 1.0`, `parallel_tool_calls: true`.
* `max_tokens: 4096` (вместо 32 000 в текущем `llmclient.go:23` — устраняет бесконечную генерацию **B42**).
* Стриминг SSE с no-progress timeout (переиспользуем проверенный механизм `triage/llmclient.go`) + аккуратная сборка `delta.tool_calls`.
* `tools`: OpenAI function definitions (для `submit_analysis` — `strict: true` если шлюз поддерживает, проверим на Этапе 0).
* Если на шаге `step == maxSteps - 1` модель не вызвала `submit_analysis`, в следующий вызов передаётся `tool_choice: {"type": "function", "function": {"name": "submit_analysis"}}` (детерминированное принудительное завершение без парсинга текста).

### 4.3. Схема выхода модели (`submit_analysis`) — без утечки `Proof Kernel`

Модель **не выставляет** VEX-вердикт (`not_affected` / `affected`) и **не заполняет** 19 внутренних `check`-типов. Она сдаёт инженерный разбор по каждой открытой записи и точке вызова:

```json
{
  "entries": [
    {
      "entry_index": 0,
      "assessment": "exploitable | mitigated_in_code | conditional_on_env | not_applicable | uncertain",
      "api_precondition_used": "yes | no | not_applicable | unknown",
      "precondition_token": "xds.NewGRPCServer",
      "precondition_advisory_quote": "servers created with xds.NewGRPCServer()",
      "call_sites": [
        {
          "call_site_id": "cs-1",
          "input_origin": "untrusted_network | untrusted_file | local_config | compile_time_const | internal_only | unknown",
          "protocol_role_matches": "yes | no | unknown",
          "mitigation_or_gate": "описание барьера или 'none'",
          "citations": [
            { "ev_id": "ev-2", "file": "internal/api/handler.go", "line": 42, "quote": "yaml.Unmarshal(body, &cfg)" }
          ]
        }
      ],
      "env_question": "Принимает ли сервис трафик от недоверенных клиентов извне кластера? (только для conditional_on_env)",
      "reasoning": "Краткое техническое обоснование (2–4 предложения)."
    }
  ]
}
```

---

## 5. Детерминированный `Proof Gate` и таблица вердиктов (Step 4)

`internal/proof` валидирует `submit_analysis` по **5 детерминированным барьерам** до выхода из цикла (ошибки возвращаются в Repair Loop, до 2 попыток):

1. **Evidence & Quote Integrity:** каждый `ev_id` существует в `EvidenceLedger` текущей сессии (и не помечен `Tainted`); нормализованная `quote` (≥ 8 символов) дословно содержится в `ev.RawOutput` и соответствует указанному `file`.
2. **Call-Site Accounting:** каждый `cs-i` из `facts.CallSites` для открытых entries **должен** иметь покрывающий `ReadRange` от не-tainted вызова `read_file` (`StartLine <= cs.Line <= EndLine`) и присутствовать в `entries[].call_sites` с непустой `citations`.
3. **Deterministic Guard Cross-Check (защита от галлюцинаций Flash 4.1):**
   * Если `facts.Guards.MissingCall == true` (например, `real-jwt-auth`) — запрещено закрывать запись как `not_applicable` / `mitigated_in_code` по аргументу «функция не вызывается».
   * Если модель указала `precondition_token` + `api_precondition_used: "no"` — Go-код **сам запускает** детерминированную проверку `precondition_not_used` (verbatim-цитата в eligible-поле advisory + уникальная декларация + `typedquery.references == 0` по `all_go` + `//go:linkname`-guard + запрет для конкретных методов). Только при успехе Go-проверки это становится `PROVEN_FALSE`.
   * Если модель указала `input_origin: "compile_time_const"` — Go-код проверяет это узкой детерминированной проверкой (либо оставляет `NEEDS_ENV_CONFIRMATION`, если доказать не удалось).
4. **Запрет на закрытие L2/L3 в `NOT_AFFECTED` без детерминированного доказательства (инвариант `FNR < 1%`):**
   * `NOT_AFFECTED` (`not_affected` в OpenVEX, exit `0`) выдаётся **ТОЛЬКО** если для **каждой** записи advisory выполнено одно из детерминированных закрытий (Fast-Path Step 2, либо Go-подтверждённый `precondition_not_used` / `runtime_gate_not_met` / `constant_payload`).
   * Если модель аргументировала `mitigated_in_code` или `conditional_on_env` (и все цитаты/call-sites прошли барьеры 1–2), но детерминированного Go-доказательства нет → итоговый статус **`NEEDS_ENV_CONFIRMATION`** (OpenVEX `under_investigation`, exit `20`) с готовым тезисом, цитатами и 1 конкретным вопросом человеку.
5. **Окончательная сводка (Таблица истинности в Go):**
   * Все entries закрыты детерминированно → `NOT_AFFECTED` (exit `0`; для application-scoped — OpenVEX `under_investigation` с явной границей).
   * Хотя бы одна открытая entry имеет `assessment == "exploitable"`, валидные цитаты по всем `call_sites` и проходит `Verifier` (Step 5) → `EXPLOITABLE` (OpenVEX `affected`, exit `10`).
   * Нет `EXPLOITABLE`, но открытые entries имеют обоснованные `conditional_on_env` / `mitigated_in_code` (с прошедшими цитатами) → `NEEDS_ENV_CONFIRMATION` (exit `20`).
   * Открытые entries не смогли быть измерены из-за сбоя инструментов (`Tainted`) → `BLOCKED_BY_TOOLING` (exit `30`).
   * Иначе → `UNKNOWN` (exit `20`, с точным указанием незакрытой entry и причины).

---

## 6. Стерильный `Verifier` (Step 5)

* **Когда запускается:** только при предварительном вердикте `EXPLOITABLE` или `NEEDS_ENV_CONFIRMATION`. **Никогда** не используется для выдачи `NOT_AFFECTED`.
* **Контекст:** 1 вызов LLM (`temperature=0.0`, `response_format: json_schema`, без инструментов и **без истории чата `Investigator`**):
  * `<cve_spec>` (описание уязвимости);
  * `<proposed_conclusion>` (только краткий `reasoning` и `env_question`);
  * `<raw_evidence>` (сырые фрагменты кода из `Ledger` по цитируемым `ev_id` + список `call_sites`).
* **Контракт ответа:** `{"verdict": "AGREE | DISAGREE", "gap": "...", "refined_question": "..."}`.
* **Эффект:** при `DISAGREE` на `EXPLOITABLE` вердикт безопасно понижается до `NEEDS_ENV_CONFIRMATION` / `UNKNOWN` с записью замечания в отчёт.

---

## 7. Структура новых пакетов и объём кода для Этапа 0

Чтобы начать отладку немедленно и не ломать существующие тесты, Этап 0 добавляет чистую вертикаль рядом с `internal/triage` (~1 000–1 300 LOC суммарно):

```text
internal/
  llm/           (новый минимальный клиент v2 или internal/harness/llm.go: ~220 LOC)
                 — OpenAI /chat/completions с tools, tool_calls, parallel_tool_calls,
                   json_schema, SSE-стриминг, ретраи 429/5xx, usage + cached_tokens
  tools/         (~300 LOC)
                 — list_files, grep, read_file, inspect_diff
                 — secret redactor (~60 LOC, regex токенов/ключей/PEM/basic-auth)
                 — containment check (запрет выхода за root / module dir)
  session/       (~250 LOC)
                 — EvidenceLedger (ev_id, RawOutput, Tainted, ReadRanges)
                 — Dispatch(tool, args) — единый фасад для CLI harness и будущего MCP
  harness/       (~300 LOC)
                 — append-only agent loop (≤10 шагов), <harness_state> footer,
                   submit_analysis + Repair Loop (≤2), запись transcript.jsonl
                 — Verifier (1 стерильный вызов)
  skills/        (~120 LOC)
                 — embed skills/go-cve.md + --skills-dir + .izyan/context.yaml
cmd/izyan/
  step.go        (~180 LOC)
                 — izyan step probe-llm    (smoke-тест шлюза DeepSeek Flash 4.1)
                 — izyan step facts        (обёртка над triage intake/typedload/govulncheck -> facts.json)
                 — izyan step investigate  (запуск нового harness поверх facts.json)
                 — izyan step verify       (Proof Gate + Verdict Table)
```

---

## 8. План верификации Этапа 0 (до переноса в основной `izyan triage`)

1. **Smoke-тест шлюза (`izyan step probe-llm`):**
   * Проверка 1: нативный вызов `tools` с 2 параллельными `tool_calls` в одном ответе.
   * Проверка 2: `tool_choice` на `submit_analysis` и валидность JSON по схеме.
   * Проверка 3: проверка `usage.prompt_tokens_details.cached_tokens` на 2-м и 3-м ходе append-only диалога.
2. **Генерация «золотых» `facts.json` (10–15 кейсов):**
   * Берём показательные кейсы из `eval/corpus-real.json`: `real-yaml-http`, `real-yaml-const`, `real-yaml-file`, `real-jwt-auth`, `real-getter-fetch`, `real-getter-const`, `real-micro-plain-6443`, `real-micro-plain-6443x`, `real-micro-wrap-6443`, `real-micro-pkg-6443`, `real-dns-marshal`, `real-unix-stat`.
3. **Изолированный прогон `izyan step investigate` + разбор транскриптов глазами:**
   * Смотрим `transcript.jsonl` каждого кейса: сколько шагов сделала модель, использует ли параллельные `read_file`, читает ли все `call_sites`, не галлюцинирует ли цитаты, ловит ли `real-getter-const` и `real-jwt-auth`.
   * Итерируем только `skills/go-cve.md` и лимиты тулов до стабильного `false-safe = 0`, `failed = 0` и медианы ≤ 6–8 шагов.
4. **Только после прохождения п. 3** переходим к Этапу 1: подключаем Fast-Path и заменяем старый цикл `internal/triage/session.go`.
