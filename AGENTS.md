# Izyan (Vuln Analyzer)

Go vulnerability analyzer. Определяет применимость и эксплуатируемость
уязвимости в конкретном снапшоте продукта, сохраняя неопределённость и
избегая небезопасных отрицательных выводов.

## Главные инварианты

* Отсутствие найденного exploit path не доказывает его отсутствие.
* Канонический внешний формат вердикта — **OpenVEX v0.2.0** (`not_affected` | `affected` | `under_investigation` + `justification`).
* `not_affected` допустим **только** при детерминистическом доказательстве (`false-safe = 0`):
  * `NOT_AFFECTED` (affected-цепочка, `debug/buildinfo`, `all_go` отсутствие пакета) → `component_not_present` / `vulnerable_code_not_present`;
  * `NO_EXPLOIT_PATH_FOUND` (верифицированный фальсификатор на mandatory-условии: `all_go_ast_unreferenced`, `zero_product_refs`, `all_constant_input`, `api_precondition_not_used`) → `vulnerable_code_not_in_execute_path` / `vulnerable_code_cannot_be_controlled_by_adversary`.
* `FALSE` допустим только при наличии `Falsifier` и успешной negative verification.
* `under_investigation` (`UNKNOWN` / `NEEDS_ENV_CONFIRMATION`) — валидный терминальный результат; не дожимай claim ради определённого вердикта.
* Детерминистические проверки авторитетнее LLM. LLM создаёт только structured proposals и сама по себе никогда не выдаёт `not_affected`.
* `VERIFIED` означает, что конкретный falsifier проверен с учётом dynamic markers и coverage, а не что «проверено всё».
* VERIFIED-FALSE и LLM-предложения могут быть демотированы в `UNKNOWN` / `NEEDS_ENV_CONFIRMATION`; история проверки и демоции должна сохраняться в отчёте.

## Репозиторий

* Go-код: `internal/`.
* CLI: `cmd/izyan`.
* Модуль: `github.com/davniy/izyan`.
* `internal/harness`, `cmd/izyan/step.go`, `cmd/izyan/triage.go` — единый 5-шаговый конвейер триажа (`izyan triage`, `izyan triage bench`, `izyan step`), дизайн [`docs/dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md`](docs/dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md).
* Тестовые mini-repo: `testdata/`.
* Канонический backlog: `docs/dev/gap-analysis.md`.
* Бенчмарки и корпуса: автономный `eval/corpus-real.json` (38 кейсов) и live-корпус `eval/live-corpus.json` (`eval/README.md`).
* Приватные локальные пути не коммитить.
* Публикационные правила: в исходниках, тестах и документации нет названий
  продуктов, номеров тикетов и приватных путей. История коммитов следует §5
  `CONTRIBUTING.md`: каждый коммит собирается и проходит свои тесты.

## Правила изменения

Каждое функциональное изменение должно обновлять:

* `docs/dev/gap-analysis.md`: закрытое удаляется из §2 в коммите
  закрытия, оставшееся/новое → §2; историю в файле не храним;
* `eval/README.md`, если изменилось наблюдаемое поведение анализатора.

Для оформления коммитов и истории изменений следуй разделу 5 `CONTRIBUTING.md`.

Во время работы допускаются промежуточные локальные коммиты.
Не выполнять `git push` и не переписывать опубликованную историю без явного указания пользователя.

Не создавать временные `.md`, `.out` и другие рабочие артефакты в корне репозитория.

Перед завершением задачи:

```bash
gofmt
go vet ./...
golangci-lint run
go test ./...
```

Для изменений анализатора корпуса (`eval/corpus-real.json` и `eval/live-corpus.json`) должны проходить с `false-safe=0`.

## Экономия времени тестирования (запрет преждевременного полного эвала)

* На промежуточных шагах (TDD, микро-таски Task 1..N-1, исправление замечаний ревьюера) запускать **ТОЛЬКО** быстрые точечные юнит-тесты (`go test -run <Name> ./...` — секунды).
* Если требуется проверить поведение анализатора на кейсе из корпуса — использовать **строго точечный запуск** через флаг `--case <id>`: `go run ./cmd/izyan eval --corpus eval/corpus-real.json --case <id>`.
* Полный прогон корпусов (`eval/corpus-real.json` и `eval/live-corpus.json`) запускается **СТРОГО ОДИН РАЗ** — на этапе финальной валидации всей ветки/фичи перед сдачей работы.

## Дополнительные правила

Тематические инструкции находятся в `docs/agent-rules/`.
Читай только относящиеся к текущей задаче.

| Область                              | Правила                                          |
| ------------------------------------ | ------------------------------------------------ |
| архитектура и доменная модель        | `architecture.md`                                |
| изменение Go-кода                    | `coding.md`                                      |
| тесты, фикстуры, live corpus         | `testing.md`                                     |
| отрицательные выводы и безопасность  | `security.md`                                    |
| CLI, схемы и внешние интерфейсы      | `api.md`                                         |
| метрики, аудит и отчётность          | `observability.md`                               |
| генеральность: knowledge-base, case-specific хардкод | `generality.md`                    |
| правка `internal/goanalysis/knowledge.json`, `--knowledge` | `knowledge-base.md`                 |
| `internal/goanalysis`                | `provenance-and-bounds.md`, `dynamic-markers.md` |
| `internal/evaluator`, `cmd/izyan` | `evaluators.md`                                  |
| `internal/harness`, `cmd/izyan/triage.go`, `cmd/izyan/step.go` | `docs/dev/specs/2026-12-22-agent-harness-and-step-pipeline-design.md` |
| `internal/llm`, `internal/states`, `internal/cveanalysis` | `llm-layer.md`              |
| документация и закрытие backlog      | `docs-sync.md`                                   |

Если задача затрагивает несколько областей, прочитай все соответствующие правила.
Не загружай остальные без необходимости.
