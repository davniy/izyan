# Цель, задачи и границы проекта

## Цель

Создать модуль на Go для автоматизированного анализа уязвимостей из task tracker, который определяет применимость и эксплуатируемость конкретной CVE/GO/GHSA для конкретного snapshot продукта и формирует воспроизводимое техническое обоснование.

Система должна отвечать не только на вопросы «есть ли уязвимая зависимость?» и «вызывается ли уязвимая функция?», а на главный вопрос:

> Выполняются ли в конкретной версии продукта все обязательные условия эксплуатации конкретной уязвимости?

## Основные задачи

- получить и нормализовать сведения об уязвимости;
- зафиксировать анализируемый commit, build context и зависимости продукта;
- детерминированно проверить affected version/package/build;
- определить root cause: конкретные функции/методы и механизм ошибки;
- построить минимальный набор обязательных условий эксплуатации;
- собрать проверяемые доказательства по каждому условию;
- классифицировать каждое условие как `TRUE`, `FALSE` или `UNKNOWN`;
- получить итоговый verdict только детерминированным Go-кодом;
- выполнить review наиболее критичных утверждений;
- сформировать отчёт для task tracker и аудита;
- сохранить состояние так, чтобы анализ можно было воспроизвести без истории LLM-чата.

## Verdicts

- `NOT_AFFECTED` — уязвимая версия/компонент неприменимы к snapshot продукта.
- `EXPLOITABLE` — все обязательные условия эксплуатации подтверждены.
- `NO_EXPLOIT_PATH_FOUND` — хотя бы одно обязательное условие доказанно ложно и отрицательное доказательство прошло дополнительную проверку.
- `INCONCLUSIVE` — существенное условие осталось `UNKNOWN` или анализ ограничен инструментами/конфигурацией.

## Что не является доказательством эксплуатируемости

- CVSS;
- EPSS;
- CISA KEV;
- наличие PoC;
- факт присутствия зависимости;
- факт импорта пакета;
- сам по себе найденный call path;
- высокий confidence модели.

Эти сигналы могут влиять на priority/SLA, но не на exploitability verdict.

## Главный trust boundary

```text
LLM reasoning
    -> typed tools
    -> Evidence
    -> Conditions / Claims
    -> deterministic Verdict
```

LLM используется для семантических задач: анализ patch/fix, построение exploit conditions, выбор следующей проверки, интерпретация кода и review. LLM не является источником фактов и не устанавливает финальный verdict.

## Единый 5-шаговый конвейер триажа (`izyan triage` / `izyan step`)

`izyan triage`, `izyan triage bench` и `izyan step` работают поверх `internal/harness` и отвечают на вопрос применимости и эксплуатируемости уязвимости в конкретном снапшоте продукта в каноническом формате **OpenVEX v0.2.0** (`not_affected` | `affected` | `under_investigation`):

* **`not_affected`** (`NOT_AFFECTED` / `NO_EXPLOIT_PATH_FOUND`) — **только** при наличии детерминистического Go-доказательства (`affected`-цепочка, `debug/buildinfo`, `vendor_fix_identical`, `all_go_package_absent`, `all_go_os_excluded`, `all_go_ast_unreferenced`, `zero_product_refs`, `all_constant_input`, `api_precondition_not_used`) и при отсутствии блокирующих предохранителей (`missing_call`, `dynamic_escape`, `code_generator`).
* **`affected`** (`EXPLOITABLE`) — подтверждённый путь к уязвимому коду с дословными цитатами из `EvidenceLedger`, прошедший Step 4 Proof Gate и независимый аудит стерильного критика (Step 5).
* **`under_investigation`** (`NEEDS_ENV_CONFIRMATION` / `UNKNOWN`) — честный терминальный результат при зависимости от окружения/деплоя (с одним конкретным да/нет вопросом оператору) либо при отсутствии детерминистического доказательства безопасности. Для операционной приоритизации рядом с OpenVEX публикуется `triage_tier` (`auto_not_affected`, `likely_not_affected`, `needs_env_confirmation`, `needs_review`, `confirmed_affected`).

Детальная архитектура, таблица принятия решений и гарантии ИБ описаны в [`how-it-works.md`](how-it-works.md), а реестр архитектурных решений — в [`dev/decisions/architecture-decisions.md`](dev/decisions/architecture-decisions.md).

## Границы MVP

В MVP входят:

- Go repositories;
- Go Vulnerability Database / OSV API;
- affected resolver (детерминистическая проверка `go list -m all`, `go list -deps`, semver);
- fix/reference resolver;
- Root Cause Resolver и разделение локуса дефекта (`DefectLocus`, `ProposedNonLocus`, `--accept-locus-proposals`);
- Exploit Condition Builder (декларативные паттерны по CWE и классам уязвимостей);
- `govulncheck` как основной Go-specific reachability source;
- targeted source analysis и Data Provenance (с изоляцией константного ввода от рефлексии парсеров и распознаванием доверенной инфраструктуры);
- поиск релевантной validation и сдерживающих проверок (guards);
- EvidenceGraph;
- `TRUE/FALSE/UNKNOWN` claims;
- negative-check для сильного `FALSE` с защитными предохранителями (Missing-Call Safety Gate);
- Reviewer и Repair loop (только безопасная демоция claims);
- deterministic Verdict Engine;
- автономный исследовательский AI-слой (`--cve-analysis assist|verified`);
- планирование и применение обновлений зависимостей (`remediate --apply [--run-tests] [--worktree]`);
- отчётность: двуязычные отчёты (`report.md` RU и `report.en.md` EN — короткий человекочитаемый отчёт с разделом `## Результат` для Jira/GitLab; `report.audit.md` / `report.audit.en.md` — технический аудит) + экспорт в стандарты VEX (**OpenVEX**, **CycloneDX VEX**) и `report.json`.

Не входят в MVP:

- универсальный taint engine;
- собственный полный call-graph engine вместо `govulncheck`;
- RAG по всему репозиторию;
- vector DB;
- создание Pull Request через сетевые API внешних хостингов (GitHub/GitLab PR API — исправление применяется только локально/в git worktree через `remediate`);
- полноценная runtime instrumentation platform.

## Критерий успеха

Успехом считается не красивый LLM-ответ и не простое совпадение с экспертом, а воспроизводимая цепочка:

```text
Root Cause
 -> Exploit Conditions
 -> Evidence
 -> Claims
 -> deterministic Verdict
```

* **Абсолютный стоп-критерий (`false-safe = 0`)**: ни один необоснованный safe verdict (`NO_EXPLOIT_PATH_FOUND`) не допускается для фактически эксплуатируемой или неразрешённой уязвимости.
* **Бизнес-эффект (Cleared Rate ≥ 50%)**: безопасное автоматическое снятие шумных алертов `govulncheck` (`REACHABLE` / `package-level`) при доказанной неэксплуатируемости дефекта в снимке продукта.
