# Индекс документов

## Структура

- корень `docs/` — документация для пользователей
- `dev/specs/` — спецификации и контракты (что система должна делать;
  нормативные, меняются редко и осознанно)
- `dev/decisions/` — принятые архитектурные решения и запреты
- `dev/roadmaps/` — роадмапы развития фич и исследовательских направлений
  (стратегические документы срезов; после завершения фичи переносятся в архив)
- `dev/plans/` — временные пошаговые планы реализации (чек-листы для
  сессий разработки; после завершения фичи удаляются)
- `dev/` — живое состояние разработки: бэклог (`gap-analysis.md`),
  хроника реализации (`implementation-status.md`), внутренняя механика (`analysis-internals.md`)
- `dev/research/` — исследования и read-only разборы (не нормативные)
- `agent-rules/` — рабочие правила для агентов (on-demand, индекс в
  `AGENTS.md`; не проектная документация, а инструкции исполнителя)
- `dev/history/` — исторический архив: начальная архитектура и завершённые фичи
- [`eval/README.md`](../eval/README.md) — live-корпус (вне `docs/`, рядом с данными корпуса)

## Таблица

### Для пользователей (корень `docs/`)

| Файл | Статус | Назначение |
|---|---|---|
| [`goals-scope.md`](goals-scope.md) | актуальный | Цель, задачи, границы, verdicts, MVP — charter проекта; цель и пределы lean-триажа |
| [`architecture.md`](architecture.md) | актуальный | Архитектура: входы/выходы, конвейер состояний, средства, модель данных; [lean-контур триажа](architecture.md#10-lean-контур-триажа-internaltriage) |
| [`cli.md`](cli.md) | актуальный | Справочник команд, флагов, выходных артефактов; [`triage`](cli.md#triage) и `triage bench` |
| [`knowledge-base.md`](knowledge-base.md) | актуальный | База знаний экосистемы: формат файла, расширение `--knowledge`, версии и digest |
| [`how-it-works.md`](how-it-works.md) | актуальный | Методология и гарантии безопасности (Security Deep Dive): вердикты, предохранители, AI governance; [триаж одного тикета](how-it-works.md#8-как-проходит-триаж-одного-тикета) |
| [`lean-triage.md`](lean-triage.md) | актуальный | Lean-контур триажа: категории, проверки, формы политики, runtime-замыкания, output и bench |
| [`../README.md#триаж-уязвимостей-izyan-triage`](../README.md#триаж-уязвимостей-izyan-triage) | актуальный | Быстрый старт `izyan triage`: три решения, два примера, измеренный headline |

### Для разработчиков (`dev/`)

#### Нормативные спецификации (`dev/specs/`)

| Файл | Статус | Назначение |
|---|---|---|
| [`dev/specs/governing-spec.md`](dev/specs/governing-spec.md) | актуальный | Главная спецификация системы |
| [`dev/specs/analyzer-agent-spec.md`](dev/specs/analyzer-agent-spec.md) | актуальный | Контракт поведения Analyzer Agent |
| [`dev/specs/incremental-analysis-value-spec.md`](dev/specs/incremental-analysis-value-spec.md) | reviewed draft | Контракт дополнительной ценности поверх govulncheck; доказательство mandatory input condition |
| [`dev/specs/llm-cve-analysis-spec.md`](dev/specs/llm-cve-analysis-spec.md) | актуальный | Автономное LLM-исследование механизма CVE, стратегии, валидация доказательств, контекстная критичность; B31–B33 |
| [`dev/specs/llm-dismissal-research-spec.md`](dev/specs/llm-dismissal-research-spec.md) | исследовательская | LLM-assisted отклонение, экспертное досье, deployment и контекстная критичность; B27 |

#### Роадмапы развития (`dev/roadmaps/`)

| Файл | Статус | Назначение |
|---|---|---|
| [`dev/roadmaps/independent-opinions-roadmap.md`](dev/roadmaps/independent-opinions-roadmap.md) | в работе | Триаж тикетов B40, [целевая архитектура](dev/specs/ticket-triage-architecture.md), [план внедрения](dev/plans/ticket-triage-plan.md) и исходные замеры |
| [`dev/roadmaps/llm-cve-analysis-roadmap.md`](dev/roadmaps/llm-cve-analysis-roadmap.md) | в работе | Поэтапная поставка research/dossier, validated proof capabilities и критичности (задачи 1–6 выполнены, 7–16 в плане); B31–B33 |
| [`dev/roadmaps/ingress-closure-roadmap.md`](dev/roadmaps/ingress-closure-roadmap.md) | в работе | Ingress closure: полный inventory входов в reachable dep cone; falsifier `constant-or-generated-input`; B26 |
| [`dev/roadmaps/corpus-expansion-roadmap.md`](dev/roadmaps/corpus-expansion-roadmap.md) | бэклог | Расширение доказательной базы: generated-manifest продукты, baseline vs govulncheck; B13 |
| [`dev/roadmaps/llm-dismissal-research-roadmap.md`](dev/roadmaps/llm-dismissal-research-roadmap.md) | исследование | Пошаговая проверка локального type gate в jose2go: 4 контрольных продукта, baseline, LLM-прогоны и досье; B27 |
| [`dev/roadmaps/llm-advisory-roadmap.md`](dev/roadmaps/llm-advisory-roadmap.md) | бэклог | LLM advisory-контур (D16): параллельная оценка, llm_assessment.json; B17 |

#### Текущее состояние разработки (`dev/`)

| Файл | Статус | Назначение |
|---|---|---|
| [`dev/gap-analysis.md`](dev/gap-analysis.md) | актуальный | Gap analysis спека↔код + канонический бэклог (§2) |
| [`dev/implementation-status.md`](dev/implementation-status.md) | живой | Хроника реализации срезов и выполненных задач |
| [`dev/analysis-internals.md`](dev/analysis-internals.md) | актуальный | Механика реализации: evaluators, NV, pattern library, toolchain, audit |
| [`dev/research/2026-12-02-legacy-evidence-contracts-mining.md`](dev/research/2026-12-02-legacy-evidence-contracts-mining.md) | исследование | Что legacy-линия evidence contracts даёт lean-движку: ранжированные куски и цена переноса |
| [`dev/research/2026-11-30-commit-chain-audit.md`](dev/research/2026-11-30-commit-chain-audit.md) | исследование | Аудит истории коммитов: приближает ли она триаж-задачу |
| [`dev/plans/`](dev/plans/) | рабочая | Каталог для временных пошаговых планов реализации (чек-листы сессий) |

#### Архитектурные решения (`dev/decisions/`)

| Файл | Статус | Назначение |
|---|---|---|
| [`dev/decisions/architecture-decisions.md`](dev/decisions/architecture-decisions.md) | актуальный | Ключевые архитектурные решения и запреты (ADR) |
| [`dev/decisions/reference-projects-analysis.md`](dev/decisions/reference-projects-analysis.md) | актуальный | Разбор VEX Toolset / VulnReach / amihit / govulncheck — обоснование решений |

#### История и архив (`dev/history/`)

| Каталог / Файл | Назначение |
|---|---|
| [`dev/history/README.md`](dev/history/README.md) | Описание эволюции архитектуры и структуры архива |
| [`dev/history/01-initial-architecture.md`](dev/history/01-initial-architecture.md) | Исходная архитектура до анализа OSS-референсов |
| [`dev/history/go-skeleton-state-machine.md`](dev/history/go-skeleton-state-machine.md) | Bootstrap-каркас Go-структур до реализации ядра |
| [`dev/history/features/`](dev/history/features/) | Архив завершённых дизайн-спецификаций фич и планов реализации MVP (26 документов) |

## Рекомендуемый порядок чтения coding-agent'ом

1. [`goals-scope.md`](goals-scope.md)
2. [`dev/specs/governing-spec.md`](dev/specs/governing-spec.md)
3. [`dev/decisions/architecture-decisions.md`](dev/decisions/architecture-decisions.md)
4. [`dev/gap-analysis.md`](dev/gap-analysis.md) — бэклог открытых задач
5. [`dev/specs/analyzer-agent-spec.md`](dev/specs/analyzer-agent-spec.md) — перед реализацией LLM loop
6. [`architecture.md`](architecture.md) + [`how-it-works.md`](how-it-works.md) — устройство и поведение
7. [`dev/decisions/reference-projects-analysis.md`](dev/decisions/reference-projects-analysis.md) — как reference, не как governing source

При противоречии документов приоритет имеет [`dev/specs/governing-spec.md`](dev/specs/governing-spec.md), затем [`dev/decisions/architecture-decisions.md`](dev/decisions/architecture-decisions.md).
