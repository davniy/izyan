# Участие в разработке Izyan (Contributing)

Оригинальный репозиторий проекта: [https://github.com/davniy/izyan](https://github.com/davniy/izyan)

Спасибо за интерес к развитию **Izyan**! Проект открыт для предложений, исправлений дефектов и добавления поддержки новых классов уязвимостей.

---

## 1. Форки, зеркала и обратная связь (Upstream First)

* **Оригинал и синхронизация:** Если вы форкаете или зеркалируете проект (в том числе во внутренние корпоративные контуры GitLab, Bitbucket и др.), сохраняйте ссылку на оригинальный репозиторий и регулярно синхронизируйте изменения ядра и базы знаний (`knowledge.json`).
* **Pull Requests обязательны:** Все исправления ошибок, оптимизации и новые возможности приветствуются в виде **Pull Request** в ветку `master` оригинального репозитория. Разработка вне апстрима приводит к расхождению баз знаний и потере точности анализа.
* **Атомарность:** Придерживайтесь правила: *один Pull Request — одно логическое изменение*. Не объединяйте исправление ошибки с масштабным рефакторингом или правкой нерелевантной документации.

---

## 2. Главные инварианты анализатора

Izyan — детерминированный анализатор уязвимостей Go, созданный для исключения ложных срабатываний без компромиссов по безопасности. Любой PR обязан строго соблюдать ключевые инварианты:

1. **`false-safe = 0`**: Запрещено выдавать ложно-безопасный вердикт. Вердикт `NO_EXPLOIT_PATH_FOUND` допустим только при наличии математически доказанного `Falsifier` на обязательном условии атаки.
2. **Отсутствие найденного пути эксплуатации не доказывает его отсутствие**: Если цепочка вызовов не найдена или прерывается на динамическом вызове, вердикт должен оставаться `INCONCLUSIVE` (или `UNKNOWN`). Запрещено дожимать вердикт до «безопасного» ради красивой статистики.
3. **Детерминизм превыше LLM**: Проверки компилятора Go (`go/types`, AST, reachability) и семантика языка абсолютны. Выводы языковых моделей (LLM) являются исключительно структурированными гипотезами и обязаны верифицироваться детерминированным кодом.
4. **Генеральность кода (Generality Rule)**: Запрещён любой case-specific хардкод имён конкретных анализируемых продуктов, пакетов или уязвимостей в коде ядра (`internal/goanalysis/`, `internal/evaluator/`). Логика строится на семантике типов Go, а частные свойства библиотек вносятся в расширяемую базу знаний (`--knowledge` или `internal/goanalysis/knowledge.json`).
5. **Приватность и безопасность**: Строгий запрет на попадание в коммиты любых приватных локальных путей, названий внутренних корпоративных систем, учетных данных или токенов.

---

## 3. Окружение и разработка

1. Требуется **Go 1.25** или новее.
2. Клонирование оригинального репозитория:
   ```bash
   git clone https://github.com/davniy/izyan.git
   cd izyan
   ```
3. Сборка CLI:
   ```bash
   go build -o izyan ./cmd/izyan
   ```

---

## 4. Локальная проверка качества (Quality Gates)

Перед отправкой Pull Request убедитесь, что все проверки проходят локально:

```bash
# Проверка форматирования
gofmt -l .

# Статический анализ и линтер
go vet ./...
golangci-lint run

# Запуск юнит-тестов
go test ./...
```

Если ваши изменения затрагивают логику вычисления достижимости, эвалуатор или негативную верификацию, обязателен прогон эталонного корпуса бенчмарков:

```bash
go run ./cmd/izyan eval --corpus eval/corpus-real.json -j 4
```

Критерий успешности: `cases=38 fail=0 false-safe=0`.

---

## 5. Коммиты и история

В проекте используется автоматическое тегирование версий релизов на основе спецификации **Conventional Commits**:

* `feat: ...` или `feat(scope): ...` — новая функциональность (минорный релиз, `v0.1.0` -> `v0.2.0`).
* `fix: ...`, `fix(scope): ...`, `perf: ...`, `refactor: ...` — исправление дефектов и оптимизации (патч-релиз, `v0.1.0` -> `v0.1.1`).
* `docs: ...`, `test: ...`, `chore: ...` — документация, тесты, внутренняя гигиена.
* `feat!: ...` или текст `BREAKING CHANGE:` в описании — мажорный релиз с изменением обратной совместимости (`v1.0.0` -> `v2.0.0`).

Один Pull Request должен решать одну логическую задачу. Количество рабочих коммитов внутри ветки не ограничивается.

По умолчанию Pull Request объединяется через **Squash and merge**. Итоговый commit message должен соответствовать Conventional Commits.

**Rebase and merge** используется только если необходимо сохранить несколько коммитов в `master`. Каждый такой коммит должен:

* представлять отдельное законченное изменение;
* собираться и проходить относящиеся к нему тесты;
* не зависеть от последующего коммита для исправления ошибок или завершения реализации;
* иметь самостоятельный Conventional Commit message;
* иметь смысл для отдельного просмотра, `git bisect` или `git revert`.

Если этим требованиям соответствует не каждый коммит, Pull Request должен быть объединён через **Squash and merge**.

Промежуточные коммиты (`wip`, `fix tests`, `review fixes`, `lint`, `format` и аналогичные) не сохраняются в `master`.

**Merge commit** для обычных Pull Request не используется.

---

## 6. Чеклист для Pull Request

- [ ] Изменение атомарно и решает одну конкретную задачу.
- [ ] Добавлены покрывающие юнит-тесты (TDD).
- [ ] `gofmt`, `go vet ./...`, `golangci-lint run` и `go test ./...` завершаются без ошибок и предупреждений.
- [ ] Нет регрессий на бенчмарках (`false-safe = 0`).
- [ ] В коде и тестах нет хардкода имён анализируемых продуктов и приватных путей.
- [ ] Описание PR содержит понятное объяснение решаемой проблемы и архитектурного подхода.

## 7. Beta and stable releases

Development PRs target `develop`. Successful CI on a code-changing push to
`develop` automatically tags a pre-release `vX.Y.Z-beta.N`. The target
version is calculated from the latest reachable stable tag using Conventional
Commits; N increments for that target version. A retry of the same commit
reuses its beta tag. Documentation-only pushes do not publish a beta.
To retry or request a beta manually, run the CI workflow on `develop`.

Beta releases are published in GitHub Releases with the pre-release flag and
never replace Latest. The existing Release workflow builds the same platform
archives for both channels. Stable releases on `master` consider only
reachable stable tags. Merge the stable-tag compatibility change into
`master` before enabling beta publication; merge/synchronize master into
develop as usual. Promote tested changes to master for a stable release.
