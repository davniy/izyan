# Тесты

- Каждое новое правило/эвристика — регрессионный тест. Фикстуры —
  мини-репозитории `testdata/<name>prod` со своим `go.mod` и dep-
  пакетом (`example.com/dep` и т.п.).
- Покрывай границы: negative-кейсы так же важны, как positive
  (напр., односторонняя граница ≠ гарда — `onesidedprod`;
  address-taken ≠ покрытие — `addrtakenprod`).
- Тесты на семантику, не на форму: проверяй результат claim/verdict,
  не текст совпадения где возможно.
- Полный прогон перед завершением: `go test ./...`.
  Для финальной проверки анализатора используй автономный бенчмарк:
  `go run ./cmd/izyan eval --corpus eval/corpus-real.json -j 4`
  (базовый уровень: 20/38 cleared, строго `false-safe=0`).
  Интеграционный live-корпус:
  `VA_PRODUCT_REPO=<r> go run ./cmd/izyan eval --corpus eval/live-corpus.json`
  (цель 11/11, `false-safe=0`).
- **Экономия времени тестирования (запрет преждевременного полного эвала):**
  - На промежуточных шагах (TDD, микро-таски Task 1..N-1, исправление замечаний ревьюера) запускай **ТОЛЬКО** быстрые точечные юнит-тесты (`go test -run <Name> ./...` — секунды).
  - Если требуется проверить поведение анализатора на кейсе из корпуса — использовать **строго точечный запуск** через флаг `--case <id>`: `go run ./cmd/izyan eval --corpus eval/corpus-real.json --case <id>`.
  - Полный прогон корпусов (`eval/corpus-real.json` и `eval/live-corpus.json`) запускается **СТРОГО ОДИН РАЗ** — на этапе финальной валидации всей ветки/фичи перед сдачей работы.
- Флаки недопустимы: LLM-недетерминизм в тестах отсекается
  (`--deterministic-only`, стабы `StaticSource`/manual root causes).

## Тяжёлые triage-тесты: полосы и учёт

`internal/productb/triage` содержит pinned external probes (Caddy AST,
Headscale release/trace, Echo/Gitleaks acquisition). Они не должны делить
один process timeout с тысячей быстрых unit-тестов.

Инвентарь и полный учёт:

```bash
go test -list '^Test' ./internal/productb/triage
go run ./tools/triage-test-lanes \
  -fixture-root "$IZYAN_TRIAGE_FIXTURE_ROOT" \
  -out /tmp/triage-test-lanes
```

Полосы (`tools/triage-test-lanes`):

| Полоса | Что запускает | Флаги |
|---|---|---|
| `ordinary` | все тесты, кроме перечисленных integration | `-count=1 -json -timeout 15m -skip '^(...)$'` |
| `diagnostic-caddy` | `TestCaddyPinnedSymbolsKeepAgentConsensusWithoutCallPath` | `-count=1 -json -timeout 15m` |
| `caddy` | Caddy AST probe, prepared case, live acquisition | `-count=1 -json -parallel=1 -timeout 30m` |
| `headscale` | release inventory, trace closure, batched symbol absence | `-count=1 -json -parallel=1 -timeout 30m` |
| `echo`, `gitleaks` | pinned acquisition probes | `-count=1 -json -parallel=1 -timeout 30m` |
| `saved-captures` | archived run captures (optional) | `-count=1 -json -parallel=1 -timeout 30m` |

Правила:

- `-skip` в ordinary-полосе — только anchor-выражение с именами
  integration-тестов. Нельзя ослаблять assertions, caps или бюджеты,
  чтобы уложиться в timeout.
- `-short` — необязательное удобство разработчика и **не** доказательство
  завершённости.
- При timeout Go печатает стеки; они сохраняются в
  `/tmp/triage-test-lanes/<lane>.stderr.log` вместе с JSON-журналом полосы.
- Учёт: каждый тест из `go test -list '^Test'` должен иметь ровно один
  terminal JSON record (`pass`/`fail`/`skip`) в выбранных полосах.
  Убитая shard или тест, выпавший из обеих полос, не проходят учёт.
  В required-полосе допустим только `pass`; skip в `saved-captures`
  печатается отдельно как optional.
- Внутренние вызовы инструментов ограничены context deadline и падают с
  именем tool/args/scope, а не ждут внешний `go test -timeout`.

Фикстуры:

- Инвентарь: `internal/productb/triage/testdata/integration-fixtures.json`.
  В нём закреплены repository, commit, `content_sha256`, advisory/recipe
  digest и минимальная версия Go. Workstation-пути в тестах не хранятся.
- `IZYAN_TRIAGE_FIXTURE_ROOT` — корень, содержащий
  `repos/<owner>/<repo>/<sha>`; `IZYAN_TRIAGE_FIXTURES=required` превращает
  отсутствие/дрейф фикстуры в падение, а не в молчаливый skip.
- `IZYAN_TRIAGE_FIXTURE_GOMODCACHE` пиннит module cache; runner выставляет
  его вместе с `GOMODCACHE`.
- `TestCaddyQUICGoASTProbe` требует внешний Caddy checkout.
  `TestCaddyPinnedSymbolsKeepAgentConsensusWithoutCallPath` — синтетический
  diagnostic и внешней фикстуры не требует, но запускается отдельным
  процессом.

Финальная проверка (split — способ исполнения, не разрешение пропускать
тесты):

```bash
go vet ./...
go test -count=1 -timeout 30m ./...   # или полосы + остальные пакеты
```

Если полный прогон репозитория слишком дорог, фиксируй точную длительность
и фактические падения; отсутствие теста в отчёте не считается успехом.
