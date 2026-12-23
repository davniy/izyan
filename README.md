# Izyan (Vuln Analyzer)

Оригинальный репозиторий: [https://github.com/davniy/izyan](https://github.com/davniy/izyan)

**Izyan** (рус. *«Изъян»* — дефект, уязвимость) — статический анализатор эксплуатируемости уязвимостей в коде на **Go**.

Определяет реальную применимость конкретной advisory (CVE / GO / GHSA) к кодовой базе приложения, отсекает ложные срабатывания SCA-сканеров с математической строгостью компилятора Go и формирует готовое для AppSec и трекеров аудируемое обоснование.

---

## Ключевая ценность

Стандартные сканеры зависимостей (`govulncheck`, `trivy`, `snyk`) бьют тревогу при любом совпадении уязвимой библиотеки в `go.mod` или при наличии вызова функции в графе вызовов, не учитывая происхождение данных (константа или сеть) и наличие сдерживающих проверок (guards). Это порождает сотни часов бесполезного ручного триажа.

**Izyan автоматизирует анализ с гарантией безопасности**:
* **53% ложных алертов снимаются автоматически** (20 из 38 кейсов на эталонном [live-бенчмарке](eval/README.md));
* **35% signal-cleared**: безопасное снятие шумных алертов `govulncheck` (`REACHABLE` / `package-level`);
* **Строгий инвариант `false-safe = 0`**: ни одного ложно-безопасного вердикта. Отрицательный вердикт выносится только при математически строгом доказательстве невыполнимости условий атаки.

---

## Главные инварианты и система вердиктов

> **Отсутствие найденного пути эксплуатации не доказывает его отсутствие.**
> Система никогда не объявляет уязвимость безопасной только потому, что «ничего не нашла». Для безопасного вердикта требуется доказанный **фальсификатор (Falsifier)** обязательного условия атаки.

| Вердикт | Статус | Требования к доказательству |
|---|---|---|
| 🟢 **`NOT_AFFECTED`** | Безопасно | Пакет уязвимости детерминистически отсутствует в транзитивном графе сборки (`go list -deps`) или версия вне диапазона advisory. |
| 🟢 **`NO_EXPLOIT_PATH_FOUND`** | Не эксплуатируемо | Обязательное условие опровергнуто (`Falsifier`) и пройдена фаза `Negative Verification` (проверено отсутствие обходов через рефлексию, dynamic dispatch и теги сборки). |
| 🔴 **`EXPLOITABLE`** | Эксплуатируемо | Доказана полная цепочка: недоверенный внешний ввод достигает локуса дефекта без сдерживающих проверок. |
| 🟡 **`INCONCLUSIVE`** | Неопределенно | Неразрешимые динамические вызовы или зависимость от внешнего деплоя. **Честно передается на ручной триаж человеку**. |

---

## Конвейер анализа

```mermaid
flowchart TD
    subgraph Intake ["Входные данные и Intake"]
        A["Тикет / Чат / Advisory"]
        DetParse["Детерминистический парсинг<br>(OSV JSON, regex)"]
        LLMParse["AI-интейк (--llm-intake)<br><i>(Anti-Hallucination Gate)</i>"]

        A --> DetParse
        A -.->|Свободный текст| LLMParse
        LLMParse -.->|ID, пакет, метаданные| DetParse
    end

    DetParse --> B["Анализ графа сборки<br>(go list -m, go list -deps, semver)"]
    B -->|Пакет вне сборки| C["NOT_AFFECTED<br>(детерминистически)"]

    subgraph Analysis ["Ядро анализа (компилятор Go + опциональный AI-слой)"]
        B -->|Пакет в сборке| D["Локализация дефекта (Root Cause)<br>и модель условий эксплуатации"]
        LLMResearch["AI CVE Research & Exploit Proposer<br>(--cve-analysis: анализ patch-diff)"]
        D -.-> LLMResearch
        LLMResearch -.->|Кандидаты условий| D

        D --> E["Сбор доказательств и путей<br>(Call Graph, Data Provenance, Guards)"]
        LLMGap["AI Gap Planner<br>(Планирование гипотез)"]
        E -.->|Неполные факты| LLMGap
        LLMGap -.->|Целенаправленные проверки| E

        E -->|Все условия доказаны| F["EXPLOITABLE"]
        E -->|Найдено опровержение| G["Negative Verification<br>(Поиск обходов: reflect, dynamic dispatch)"]
        G -->|Обходов нет: VERIFIED| H["NO_EXPLOIT_PATH_FOUND"]
        G -->|Есть сомнения / неполный скоуп| I["INCONCLUSIVE<br>(триаж человеком)"]
        E -->|Поток не доказан| I

        LLMRev["AI Reviewer<br>(Семантическая проверка)"]
        G -.-> LLMRev
        LLMRev -.->|Только демоция в UNKNOWN| I
    end

    C --> J["Генерация отчётов<br>(report.md, OpenVEX, CycloneDX)"]
    F --> J
    H --> J
    I --> J

    classDef llmNode stroke:#8b5cf6,stroke-width:2px,stroke-dasharray: 5 5;
    class LLMParse,LLMResearch,LLMGap,LLMRev llmNode;
```

---

## Быстрый старт

### Установка и сборка

```bash
# Установка через go install
go install github.com/davniy/izyan/cmd/izyan@latest

# Либо сборка из исходников
git clone https://github.com/davniy/izyan.git
cd izyan
go build -o izyan ./cmd/izyan
```

### Типовые сценарии использования
```bash
# 1. Анализ конкретной уязвимости из базы OSV по ID
izyan analyze --repo /path/to/project --vuln GO-2025-3595

# 2. Анализ по локальному файлу уязвимости OSV JSON (офлайн / закрытый контур)
izyan analyze --repo /path/to/project --vuln-file ./advisory.json

# 3. Анализ по задаче из трекера (JSON или текст) с авточекаутом релиза в worktree
izyan analyze --repo /path/to/project --ticket ./ticket.json --checkout-release

# 4. Анализ скопированного текста тикета или алерта сканера через stdin
pbpaste | izyan analyze --ticket - --repo /path/to/project --checkout-release

# 5. Анализ с автономным AI-исследованием механизма CVE и patch-diff
izyan analyze --repo /path/to/project --vuln GO-2026-6443 --cve-analysis assist

# 7. Анализ с учётом внешних Helm/K8s манифестов развёртывания (каталог или архив)
izyan analyze --repo /path/to/project --vuln GO-2026-6372 --deploy-manifests ./helm/chart.tgz

# 8. Полное сканирование всех зависимостей проекта
izyan scan --repo /path/to/project

# 9. Планирование и применение обновления с автопрогоном тестов
izyan remediate --repo /path/to/project --vuln GO-2025-3595 --apply --run-tests

# 10. Прогон тестового бенчмарка (38 реальных уязвимостей параллельно в 4 воркера)
izyan eval --corpus eval/corpus-real.json -j 4
```

### Двухконтурная оценка угроз (Dual-Track Perimeter Assessment)

Izyan автоматически рассчитывает вердикты параллельно для двух моделей угроз без необходимости вручную указывать параметры доверия:
* **Публичный интернет (Zero Trust / Hostile Peer)** — сетевой пир, брокер очереди или партнерский сервис рассматриваются как потенциально враждебные;
* **Внутренний кластер / Service Mesh (Доверенная инфраструктура)** — сервис изолирован в закрытом сетевом контуре (`ClusterIP`, mTLS, unix sockets, loopback).

Анализатор автоматически обнаруживает и сканирует деплой-манифесты (K8s Service, Ingress, Istio AuthorizationPolicy, docker-compose), поддерживает распаковку архивов Helm-чартов (`.tgz`, `.tar.gz`, `.zip`) с защитой от Zip Slip и строит в отчёте `report.md` наглядную **Матрицу сетевых периметров угроз**.

### Входные форматы описания уязвимости

Izyan поддерживает гибкие варианты передачи входных данных (подробные примеры — в [CLI-справочнике](docs/cli.md#входные-форматы-описания-уязвимости)):
* **ID уязвимости (`--vuln <id>`)**: автоматическая загрузка из публичной базы OSV API (`api.osv.dev`) с автоматическим переходом по алиасам (GO-, GHSA-, CVE-).
* **Локальный файл уязвимости (`--vuln-file advisory.json`)**: стандартный формат [OSV JSON](https://ossf.github.io/osv-schema/) со списком затронутых пакетов, версий и символов — для изолированных сетей (air-gapped) и приватных отчётов безопасности / 0-day. ID уязвимости считывается из файла автоматически.
* **Файл задачи или произвольный текст (`--ticket ticket.json|ticket.txt|-`)**: структурированный JSON (включая вложенные конверты трекеров задач с атрибутами `unit` и `result_text` / `rationale`) либо неструктурированный текст задачи (из Jira, GitLab, почты или сканера). Анализатор автоматически извлекает ID уязвимости, номер тикета, целевой компонент и релиз.
* **Манифесты развёртывания (`--deploy-manifests <path>`)**: путь к каталогу, внешнему GitOps-репозиторию или архиву чартов (`.tgz`, `.zip`).
* **Контекст периметра (`--perimeter auto|cluster|public`)**: выбор целевого сетевого контура для разрешения вердикта (по умолчанию `auto`).

---

## Выходные артефакты

По результатам анализа в каталоге `.izyan/<case-id>/` (или `.vuln-analyzer/<case-id>/`) формируются:
* **`report.md`** (русский) и **`report.en.md`** (английский): короткий человекочитаемый отчёт (вердикт, суть уязвимости, применимость, подтверждённые факты, неизвестные, triage, исправление, использование AI) для мгновенной вставки в задачу Jira/GitLab;
* **`report.audit.md`** (русский) и **`report.audit.en.md`** (английский): технический аудит (claims, evidence, потоки данных, журнал инструментов, ревью, гипотезы, внутренние машинные гипотезы и профили периметра) для отладки и воспроизводимости;
* **`openvex.json`** и **`cyclonedx.json`**: стандартизированные машиночитаемые документы VEX для интеграции с DevSecOps-пайплайнами;
* **`report.json`**: полный структурированный аудит-дамп досье и выполненных проверок.

---

## Триаж уязвимостей (`izyan triage`)

`izyan triage`, `izyan triage bench` и пошаговый `izyan step` работают поверх единого **5-шагового конвейера** [`internal/harness`](internal/harness/) (`intake → facts → investigate → verify → critic + report`):

* **Детерминистический Fast-Path (0 LLM):** если `debug/buildinfo`, `go list -m`/`-deps`, semver, `vendor` `fixcheck` или бескомпиляционный `all_go` AST-анализ доказывают неприменимость или отсутствие ссылок/константный ввод — кейс закрывается в OpenVEX **`not_affected`** без единого вызова LLM.
* **Агентское расследование (`investigate`) + жёсткий Proof Gate (`verify`):** для открытых кейсов LLM читает код через 3 read-only инструмента (`list_files`, `grep`, `read_file`) с маскированием секретов и обязательным осмотром call sites, но **не имеет права самостоятельно выставить `not_affected`**. Все цитаты, `ev_id` и детерминистические предохранители (`missing-call`, `dynamic_escape`, `code_generator`) перепроверяются Go-кодом.
* **Стерильный критик (`critic`):** независимый вызов без истории диалога проверяет `EXPLOITABLE` / `NEEDS_ENV_CONFIRMATION` (и adversarial-аудит демотированного `not_exploitable`, разделяя `triage_tier` без ослабления OpenVEX).

Канонический внешний формат вердикта — **OpenVEX v0.2.0** (`openvex.json`):
* **`not_affected`** (`NOT_AFFECTED` / `NO_EXPLOIT_PATH_FOUND`) — **только** при детерминистическом доказательстве Go-кодом (`false-safe = 0`);
* **`affected`** (`EXPLOITABLE`) — подтверждённый путь эксплуатации с дословными цитатами и пройденным критиком;
* **`under_investigation`** (`NEEDS_ENV_CONFIRMATION` / `UNKNOWN`) — честная остановка с конкретным вопросом оператору или точным перечнем ограничений.

```bash
izyan triage --cve CVE-2023-48795 --repo /srv/example.com/product --out ./triage
izyan triage --cve CVE-2023-48795 --repo /srv/example.com/product --out ./triage \
  --distribution /srv/example.com/product/bin/server
```

`izyan analyze` остаётся детерминистическим движком глубокого анализа одной advisory. Подробная архитектура, таблица принятия решений и гарантии для ИБ — в [`docs/how-it-works.md`](docs/how-it-works.md); полный реестр архитектурных решений и отменённых подходов — в [`docs/dev/decisions/architecture-decisions.md`](docs/dev/decisions/architecture-decisions.md); флаги и артефакты — в [`docs/cli.md#triage`](docs/cli.md#triage).

---

## Документация и детальные руководства

Вся расширенная документация вынесена в специализированные разделы:

* 🛡️ **[Архитектура, флоу и гарантии безопасности (Security & Architecture Guide)](docs/how-it-works.md)** — **главный документ для службы информационной безопасности (AppSec) и архитекторов**: сквозной 5-шаговый конвейер, таблица принятия решений, защитные предохранители (`false-safe = 0`), границы LLM и стерильного критика, аудит артефактов.
* 🧭 **[Реестр архитектурных решений (ADR)](docs/dev/decisions/architecture-decisions.md)** — почему система устроена именно так, какие прошлые подходы были заменены или отменены (`internal/triage`, текстовый JSON-протокол, `perimeter_protected`, LLM-закрытие L2/L3 и др.) и на каких фактах это основано.
* ⚙️ **[Справочник CLI и конфигурация](docs/cli.md)** — полное руководство по всем командам (`triage`, `triage bench`, `step`, `analyze`, `scan`, `remediate`, `eval`, `knowledge`), детальная таблица флагов и настройка окружения.
* 📊 **[Тестовый стенд и бенчмарк](eval/README.md)** — описание методологии оценки, baseline-таблица по 38 реальным уязвимостям, Decision Impact и воспроизводимость.
* 🏗️ **[Детальная архитектура ядра](docs/architecture.md)** — стейт-машина `analyze`, модель данных и обзор `internal/harness`.
* 📋 **[Канонический бэклог и статус](docs/dev/gap-analysis.md)** — открытые задачи, пробелы спека↔код и правила развития проекта.

---

## Участие в разработке и форки

Проект открыт для сообщества! Если вы форкаете или зеркалируете репозиторий (в том числе во внутренние корпоративные контуры), сохраняйте ссылку на оригинальный репозиторий: [https://github.com/davniy/izyan](https://github.com/davniy/izyan).

Все доработки, исправления дефектов и поддержка новых уязвимостей приветствуются обратно в апстрим через Pull Requests. Подробные правила, инварианты безопасности (`false-safe = 0`, no case-specific hardcode) и чеклист перед отправкой описаны в [**`CONTRIBUTING.md`**](CONTRIBUTING.md).

---

## Лицензия

MIT — см. [`LICENSE`](LICENSE).
