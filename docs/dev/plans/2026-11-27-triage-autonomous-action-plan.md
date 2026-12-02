# План: первое самостоятельное действие семантического триажа

> **Статус: BLOCK — не исполнять.** Независимое ревью от 2026-11-27 нашло три блокера, все подтверждены сверкой по коду и карточке Caddy: задачи 1–2 открывали путь к ложному закрытию; задача 4 не закрывала подмену доставки; задачи 1–3 не снимали независимый блокер `REMEDIATE` в Caddy. Журнал замечаний и решения владельца: `docs/reviews/2026-11-27-triage-autonomous-action-plan-review-feedback.md`. Версия 2 плана пишется после этих решений.

> **Для исполнителя:** выполнять задачи строго по порядку, каждую завершать коммитом. Шаги отмечаются флажками (`- [ ]`). Сначала пишется тест, потом правка.

**Цель:** кандидат в shadow выдаёт верное самостоятельное `REMEDIATE` на Caddy и Testify из набора `vex-triage-10` и доводит до предложения модели кейсы Trivy, Podman и Headscale — без единой правки под конкретное CVE.

**Архитектура:** меняются три общих механизма маршрута: сопоставление «advisory ↔ наблюдение» по модулю записи, когда символов в записи нет; чтение политикой полей, которые реально отдают инструменты `package-usage` и `usage-scope`; ограниченная доставка наблюдений критику с подтверждением доставки. Конфигурация площадки получает манифесты сборок. Затем один свежий прогон десяти кейсов.

**Технологии:** Go 1.26, пакеты `internal/productb/triage`, `internal/productb/agentauto`, `cmd/izyan`.

**Спецификация:** `docs/dev/specs/2026-11-24-triage-evidence-binding.md` (§3 и R2-02); `docs/dev/specs/2026-11-24-unseen-go-triage-experiment.md` (запрет правок под кейс, строка 5); `docs/dev/plans/2026-11-24-triage-evidence-binding-plan.md` (§4, решение при отсутствии верных действий — строка 198).

## База

- Дерево работы: `../izyan-candidate-20261126` (относительно корня этого репозитория), коммит `2bedc85`. Все пути ниже относительно его корня.
- Набор разработки: `../izyan-triage-delivery-20261126/vex-triage-10/` (10 тикетов, advisory, конфигурация площадки). Исходный результат: `second-delivery/checks/VEX-TRIAGE-10.md`.
- Результаты работы складывать в `../izyan-triage-delivery-20261126/third-delivery/`.
- Деревья `izyan-develop` и `vuln-analyzer-shadow` не трогать. Без push.

## Глобальные ограничения

- Ни одного правила, символа, пути или настройки под конкретное CVE. Продукт описывается только в конфигурации площадки.
- Допуск точной записи (`EXACT_RECORDS`) не ослаблять. Символ не выдумывать.
- Только `shadow`; `agent_auto` не включать.
- В тестах — синтетические имена (`example.org/...`).
- На промежуточных шагах — только точечные тесты. Корпусы — один раз, в задаче 7.
- Протокол: «Добавление под кейс правила Go, записи knowledge, инструкции модели, флага, примера или ручного ответа нарушает протокол».

## Решения владельца до старта

- **П1.** Задача 3 меняет поведение политики для `REMEDIATE` — одобрить.
- **П2.** Задача 6 требует 10 свежих запусков моделей, по одному на кейс, — разрешить.
- **П3.** Если после правок Echo выдаст `REMEDIATE` при эталоне `CLOSE`, это ошибочное действие: разбирается отдельно, правки под Echo нет.

## На что опирается план

Проверено по карточкам Caddy и Echo из `second-delivery/cards/` и по коду кандидата:

- В обоих кейсах модель предлагает `REMEDIATE`, критик поддерживает все посылки.
- `RequestedSubjects` берётся только из символов advisory (`internal/productb/triage/composer.go:1052-1054`). В записях GHSA символов нет, список пуст, поэтому `assessSemanticRemediate` (`semantic_coverage.go:1159-1173`) записывает `SEMANTIC_POSITIVE_UNATTRIBUTED`.
- Наблюдение `module_usage` несёт субъект `github.com/quic-go/quic-go` (Caddy, `investigator-det-0003`) и `github.com/dgrijalva/jwt-go` (Echo, `investigator-det-0003`). Этого достаточно для сопоставления, если модулю записи разрешено быть субъектом.
- `package-usage` отдаёт поля `usage` и `present` (`internal/evidencetools/usage.go:34-45`), а политика читает `used` и `status` (`semantic_coverage.go:709-718`): положительный результат теряется. Субъектом берётся ярлык области вида `module | package` вместо пути пакета.
- `SEMANTIC_ENUMERATION_UNSUPPORTED` в этих карточках возникает из ссылки на инструмент вне перечня замкнутых перечислений (Caddy: `run_govulncheck`) и блокирует любое действие (`semantic_coverage.go:282-285`).
- Критик и запрос уточнения получают полные материалы и все наблюдения исследователя целиком (`internal/productb/agentauto/semantic_prompt.go:74-129`): Trivy и Podman превысили лимит на критике, Headscale — на уточнении.

---

### Задача 0. Зафиксировать базу

**Файлы:** без изменений кода.

- [ ] **Шаг 1: создать ветку**

```bash
git switch -c triage/autonomous-action 2bedc85
git status --short
```

Ожидание: только `?? .superpowers/`.

- [ ] **Шаг 2: точечные тесты базового состояния**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic'
go test -count=1 ./internal/productb/agentauto -run '^TestSemantic'
go test -count=1 ./cmd/izyan -run '^TestTriageTicketSemantic'
```

Ожидание: `ok` у всех трёх, exit 0. Записать вывод в `third-delivery/baseline-tests.log`.

---

### Задача 1. Субъекты advisory на уровне модуля

**Файлы:**
- Modify: `internal/productb/triage/composer.go:1052-1054` и `:1290-1307`
- Test: `internal/productb/triage/semantic_decision_test.go`

**Интерфейсы:**
- Produces: `func advisoryPackageSubjects(res *AdvisoryResolution) []string` — пути модулей и пакетов записи без символов, порядок записи, без повторов, не более `maxAffectedSymbols` элементов.

- [ ] **Шаг 1: написать падающие тесты**

```go
func TestAdvisoryPackageSubjects(t *testing.T) // четыре случая, все через advisoryPackageSubjects:
// 1) Vulnerability{Module: "example.org/lib"}                                   -> ["example.org/lib"]
// 2) Vulnerability{AffectedModules: [{Module: "example.org/lib"}, {Module: "example.org/lib/v4"}]}
//                                                                               -> ["example.org/lib", "example.org/lib/v4"]
// 3) к случаю 1 добавлен AffectedPackages: [{Path: "example.org/lib/sub"}]      -> ["example.org/lib", "example.org/lib/sub"]
// 4) advisoryPackageSubjects(nil)                                               -> nil
```

```go
func TestSemanticPositiveAttributedToAdvisoryModule(t *testing.T) {
	// построение скопировать из TestSemanticPositiveMeasuredImplementation (:494-511),
	// заменив positive-наблюдение на:
	usage := semanticDecisionObservation(t, "sem-usage-0001", "module_usage",
		evidencetools.CompletenessPartial, "example.org/lib", map[string]any{
			"call_sites": []any{semanticTestSite("parse.go", 10, 4)}, "count": 1,
		})
	// requested = []string{"example.org/lib"}; посылка и вердикт ссылаются на "obs:sem-usage-0001"
	assertSemanticDecided(t, assessment, ResolutionVerdictExploitable, ResolutionActionRemediate)
}
```

- [ ] **Шаг 2: запустить и убедиться, что падают**

```bash
go test -count=1 ./internal/productb/triage -run '^(TestAdvisoryPackageSubjects|TestSemanticPositiveAttributedToAdvisoryModule)$'
```

Ожидание: FAIL, `advisoryPackageSubjects undefined` и `SEMANTIC_POSITIVE_UNATTRIBUTED`.

- [ ] **Шаг 3: реализовать `advisoryPackageSubjects`** рядом с `advisorySymbolsFromResolution` (`composer.go:1290`). Источники в порядке: `res.Vulnerability.Module`, `res.Vulnerability.Package`, каждый `AffectedModules[i].Module`, каждый `AffectedModules[i].AffectedPackages[j].Path`, каждый `AffectedPackages[j].Path`. Пустые строки пропускать, результат — `dedupeStrings`.

- [ ] **Шаг 4: подключить в `prepareSemanticDecisionInput` (`composer.go:1052-1054`)**

```go
if len(out.RequestedSubjects) == 0 {
	subjects := ExactAdvisorySubjects(advisorySymbolsFromResolution(s0.Resolution), s0.Investigation.AffectedSymbols)
	if len(subjects) == 0 {
		subjects = advisoryPackageSubjects(s0.Resolution)
	}
	out.RequestedSubjects = subjects
}
```

Уровень модуля включается только когда символов нет: для записей с символами поведение не меняется.

- [ ] **Шаг 5: запустить**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic'
```

Ожидание: PASS, в том числе `TestSemanticPositiveUnattributed` (положительное наблюдение в `example.org/unrelated.Thing` остаётся непривязанным).

- [ ] **Шаг 6: коммит**

```bash
git add internal/productb/triage/composer.go internal/productb/triage/semantic_decision_test.go
git commit -m "fix(triage): derive advisory subjects from affected modules when the record names no symbols"
```

---

### Задача 2. Чтение результатов `package-usage` и `usage-scope`

**Файлы:**
- Modify: `internal/productb/triage/semantic_coverage.go:112-170` (структура `semanticObservationData`), `:709-718` (ветка перечисления), `:773-790` (субъект)
- Test: `internal/productb/triage/semantic_decision_test.go`

**Интерфейсы:**
- Produces: поля `Usage` (`json:"usage"`), `Present` (`json:"present"`), `ProductLinked` (`json:"product_linked"`), `TestLinked` (`json:"test_linked"`) в `semanticObservationData`; `func semanticUsageSubject(obs semanticObservation) string`.

- [ ] **Шаг 1: написать падающие тесты** (все вызывают `semanticEnumerations(normalizeSemanticObservation(SemanticEvidenceBinding{}, obs))`)

```go
func TestSemanticPackageUsageUsedIsPositive(t *testing.T)
// tool "package-usage", CompletenessComplete, subject "example.org/lib | example.org/lib",
// data {"module":"example.org/lib","package":"example.org/lib","present":true,"usage":"USED"}
// ожидание: ровно одно перечисление, Positive == true, Zero == false, Subject == "example.org/lib"

func TestSemanticPackageUsageNotUsedIsZero(t *testing.T)
// data {"package":"example.org/lib","present":false,"usage":"NOT_USED"}
// ожидание: Zero == true, Positive == false

func TestSemanticPackageUsageUnknownProvesNothing(t *testing.T)
// data {"package":"example.org/lib","present":false,"usage":"UNKNOWN"}
// ожидание: Positive == false, Zero == false

func TestSemanticUsageScopeProductLinkedIsPositive(t *testing.T)
// tool "usage-scope", data {"module":"example.org/lib","package":"example.org/lib",
//                           "product_linked":true,"test_linked":false,"usage_scope":"PRODUCT"}
// ожидание: Positive == true, Subject == "example.org/lib"
```

- [ ] **Шаг 2: запустить и убедиться, что падают**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic(PackageUsage|UsageScope)'
```

Ожидание: FAIL у всех четырёх.

- [ ] **Шаг 3: добавить поля в `semanticObservationData`** (после `VerifiedAbsent`, `:169`).

- [ ] **Шаг 4: заменить ветку `case "package-usage", "usage-scope"` (`:709-718`)**

```go
status := strings.ToLower(strings.TrimSpace(obs.Data.Status))
usage := strings.ToLower(strings.TrimSpace(obs.Data.Usage))
used := obs.Data.Used || obs.Data.Present || obs.Data.ProductLinked ||
	status == "used" || usage == "used"
notUsed := status == "not_used" || usage == "not_used"
complete := obs.Completeness == evidencetools.CompletenessComplete &&
	(obs.Data.ImportClosure.Complete || obs.Data.ClosureComplete || notUsed)
zero := !obs.Data.Used && (status == "" || status == "not_used") && !used
if obs.Tool == "package-usage" {
	zero = notUsed // нераспознанный payload ничего не доказывает
}
```

и подставить `Subject: semanticUsageSubject(obs)`, `Complete: complete`, `Zero: zero`, `Positive: used`.

- [ ] **Шаг 5: добавить `semanticUsageSubject`** рядом с `semanticObservationEnumerationSubject` (`:773`): `obs.Data.Package` (+ `.` + `obs.Data.Symbol`, если есть), затем `obs.Data.Module`, затем `obs.Subject`. Ярлык области с разделителем ` | ` субъектом не является.

- [ ] **Шаг 6: запустить**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic'
```

Ожидание: PASS.

- [ ] **Шаг 7: коммит**

```bash
git add internal/productb/triage/semantic_coverage.go internal/productb/triage/semantic_decision_test.go
git commit -m "fix(triage): read the usage and linkage fields the usage tools actually emit"
```

---

### Задача 3. `REMEDIATE` и ссылки на инструменты вне замкнутых перечислений

**Изменение поведения, требует решения П1.** Для `CLOSE` правило остаётся: навигационная ссылка не заменяет замкнутое перечисление. Для `REMEDIATE` спецификация требует только подтверждённую положительную цепочку, поэтому такая ссылка становится ограничением, а не причиной отказа.

**Файлы:**
- Modify: `internal/productb/triage/semantic_coverage.go:282-285`
- Test: `internal/productb/triage/semantic_decision_test.go`

- [ ] **Шаг 1: написать падающие тесты**

```go
func TestSemanticRemediateNavigationCitationIsLimitation(t *testing.T)
// как TestSemanticPositiveMeasuredImplementation, плюс третье наблюдение в посылке и вердикте:
search := semanticDecisionObservation(t, "sem-search-0001", "search_source",
	evidencetools.CompletenessComplete, "example.org/lib", map[string]any{
		"query": "Parse", "matches": []any{"parse.go:10"},
	})
// ожидание: assertSemanticDecided(Exploitable, Remediate);
// в assessment.Limitations есть строка, содержащая "navigation only"

func TestSemanticCloseNavigationCitationStaysOpen(t *testing.T)
// то же с HumanActionClose и полным нулевым find_callers на "example.org/lib"
// ожидание: assertSemanticOpen(ReasonSemanticEnumerationUnsupported)
```

- [ ] **Шаг 2: запустить и убедиться, что падают**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic(Remediate|Close)Navigation'
```

Ожидание: remediate-тест падает с `SEMANTIC_ENUMERATION_UNSUPPORTED`.

- [ ] **Шаг 3: заменить блок `:282-285`**

```go
if len(view.Unsupported) > 0 {
	premise.Reason = strings.Join(view.Unsupported, "; ")
	out.Limitations = append(out.Limitations, "premise "+view.ID+": "+premise.Reason)
	if in.Proposal.ProposedAction == HumanActionClose {
		addReason(ReasonSemanticEnumerationUnsupported)
	}
}
```

- [ ] **Шаг 4: запустить**

```bash
go test -count=1 ./internal/productb/triage -run '^TestSemantic'
```

Ожидание: PASS.

- [ ] **Шаг 5: коммит**

```bash
git add internal/productb/triage/semantic_coverage.go internal/productb/triage/semantic_decision_test.go
git commit -m "fix(triage): keep navigation citations as limitations on a remediate decision"
```

---

### Задача 4. Ограниченная доставка наблюдений критику и в уточнение

**Решения:**
- **Д1.** Полностью передаются только наблюдения, на которые ссылаются решающие посылки текущей редакции предложения. Остальные идут одной строкой индекса: `id`, `tool`, `status`, `completeness`, `subject`, размер `data`.
- **Д2.** Критик не может связать вердикт с наблюдением исследователя, которого не получил целиком, пока не прочитает его инструментом. Собственные наблюдения роли ограничению не подлежат.
- **Д3.** Материалы дела (`pinnedData`) передаются как раньше. Если запрос всё равно больше предела, действует существующий типизированный отказ `RequestSizeGap`.

**Файлы:**
- Modify: `internal/productb/agentauto/semantic_prompt.go:74-129`, `internal/productb/agentauto/semantic.go:505-534`
- Modify: `internal/productb/triage/semantic_contract.go:435-440` (`SemanticObservationPool`), `:656-662` (`bind`)
- Test: `internal/productb/agentauto/semantic_test.go`, `internal/productb/triage/semantic_contract_test.go`, `cmd/izyan/triage_semantic_ticket_test.go`

**Интерфейсы:**
- Produces: `func semanticLocatorKey(ref string) string` — ссылка без префикса `obs:`;
  `func semanticCitedObservationIDs(p triage.SemanticProposal) map[string]bool`;
  `func semanticObservationIndex(records []triage.SemanticObservationRecord) string`;
  поле `DeliveredFull map[string]bool` в `triage.SemanticObservationPool` (`nil` — без ограничения).

- [ ] **Шаг 1: написать падающие тесты**

```go
// internal/productb/agentauto/semantic_test.go
func TestSemanticCriticMessagesDeliverCitedObservationsOnly(t *testing.T)
// 50 наблюдений, предложение ссылается на 2; в semanticCriticMessages(...)
// данные этих 2 присутствуют целиком, каждая из остальных 48 встречается ровно один раз (строка индекса),
// их поле data в сообщении отсутствует

func TestSemanticUpdateMessageDeliversAffectedAndFreshOnly(t *testing.T)
// то же для semanticUpdateMessage: полностью — наблюдения затронутых посылок и fresh

// internal/productb/triage/semantic_contract_test.go
func TestSemanticBrokerRejectsUndeliveredObservation(t *testing.T)
// пул с DeliveredFull {"critic-det-0001": true} и наблюдениями critic-det-0001, investigator-det-0003;
// bind ссылки на investigator-det-0003 возвращает ошибку, содержащую "was not delivered"

// cmd/izyan/triage_semantic_ticket_test.go — по образцу :692
func TestTriageTicketSemanticCriticUncitedBulkDoesNotRefuse(t *testing.T)
// объёмное наблюдение не цитируется: отказа по размеру нет, попытка доходит до предложения
```

- [ ] **Шаг 2: запустить и убедиться, что падают**

```bash
go test -count=1 ./internal/productb/agentauto -run '^TestSemantic(CriticMessages|UpdateMessage)'
go test -count=1 ./internal/productb/triage -run '^TestSemanticBrokerRejectsUndelivered'
go test -count=1 ./cmd/izyan -run '^TestTriageTicketSemanticCriticUncitedBulk'
```

- [ ] **Шаг 3: добавить `DeliveredFull` в `SemanticObservationPool`** и проверку в `bind` (`semantic_contract.go:656-662`): если `pool.DeliveredFull != nil` и `pool.DeliveredFull[semanticLocatorKey(observation.ID)]` ложь — `SemanticContractError` с полем `locator` и текстом `observation %q was not delivered to this session in full; read it with a tool before citing it`.

- [ ] **Шаг 4: переписать `semanticCriticMessages` и `semanticUpdateMessage`** по Д1: сообщение делится на две части — «cited by the proposal (full records)» и «other observations recorded in this attempt (index; read with a tool to verify)». Формат индекса — `id | tool | status | completeness | subject | data bytes`.

- [ ] **Шаг 5: в `runSemanticCritic` (`semantic.go:511-524`)** для пула исследователя указать `DeliveredFull: semanticCitedObservationIDs(proposal)`; пул критика — без ограничения.

- [ ] **Шаг 6: тест `TestSemanticRunnerCriticMustReadUndeliveredObservation`** в `internal/productb/agentauto/semantic_test.go` по образцу `TestSemanticRunnerRejectsForeignObservationID` (`:318`): критик в сценарии ссылается на нецитированное наблюдение; ожидание — вызов инструмента чтения либо открытый итог, но не принятое решение.

- [ ] **Шаг 7: запустить**

```bash
go test -count=1 ./internal/productb/agentauto -run '^TestSemantic'
go test -count=1 ./internal/productb/triage -run '^TestSemantic'
go test -count=1 ./cmd/izyan -run '^TestTriageTicketSemantic'
```

Ожидание: PASS у всех, включая `TestTriageTicketSemanticUpdateRequestSizeRefused` (`:692`) и `TestSemanticRequestSizeReviewerCeilingStopsCritic` (`:874`): процитированный объёмный payload по-прежнему отклоняется.

- [ ] **Шаг 8: коммит**

```bash
git add internal/productb/agentauto internal/productb/triage/semantic_contract.go internal/productb/triage/semantic_contract_test.go cmd/izyan/triage_semantic_ticket_test.go
git commit -m "feat(triage): deliver cited observations in full and index the rest for the critic"
```

---

### Задача 5. Манифесты сборок в конфигурации площадки

**Файлы:**
- Create: `vex-triage-10/site/triage-site.v2.yaml` в каталоге поставки — копия `triage-site.yaml` с добавленным блоком. Исходный файл не менять.

- [ ] **Шаг 1: скопировать конфигурацию и добавить под `sources:`** (на уровне `repositories:`)

```yaml
  release_manifests:
    - {component: caddy, source_id: caddy, path: .goreleaser.yml, format: goreleaser}
    - {component: gitleaks, source_id: gitleaks, path: .goreleaser.yml, format: goreleaser}
    - {component: headscale, source_id: headscale, path: .goreleaser.yml, format: goreleaser}
    - {component: trivy, source_id: trivy, path: goreleaser.yml, format: goreleaser}
```

- [ ] **Шаг 2: проверить, что все четыре файла существуют в корнях источников из `sources.repositories[]`**

```bash
for f in caddyserver/caddy/8dc76676fb5156f971db49c50a5c509d1c93613b/.goreleaser.yml \
         gitleaks/gitleaks/f487f853788e1f40b802a8476d98d6a049de6373/.goreleaser.yml \
         juanfont/headscale/e172c29360e0c9bdfbd22b5acc41a483ef513393/.goreleaser.yml \
         aquasecurity/trivy/37da98df45f6014fcd5f1744e2e26351b61d2a02/goreleaser.yml; do
  test -f "<корень vexbench-durable/repos>/$f" && echo "OK $f" || echo "MISSING $f"
done
```

Ожидание: четыре `OK`. Для Kubernetes, Rancher, Podman и библиотек поддерживаемого манифеста нет — там перечисление целей остаётся открытым по замыслу, правки кода нет.

- [ ] **Шаг 3: фиксация** — записать sha256 нового файла в `third-delivery/site-config.sha256`. Коммита нет: файл вне репозитория.

---

### Задача 6. Один повтор десяти кейсов

**Требует решения П2.** Модели, бюджет и режим — как в `second-delivery/SECOND-DELIVERY.md`; конфигурация — `triage-site.v2.yaml`.

- [ ] **Шаг 1: собрать бинарник и зафиксировать**

```bash
mkdir -p <поставка>/third-delivery/bin
go build -o <поставка>/third-delivery/bin/izyan-v9-candidate ./cmd/izyan
shasum -a 256 <поставка>/third-delivery/bin/izyan-v9-candidate > <поставка>/third-delivery/bin/izyan-v9-candidate.sha256
go version -m <поставка>/third-delivery/bin/izyan-v9-candidate > <поставка>/third-delivery/bin/izyan-v9-candidate.build.txt
```

- [ ] **Шаг 2: выполнить по одному запуску на каждый тикет** командой из §4 большого плана (`run_ticket`, `--decision-mode shadow`), вывод — в `third-delivery/attempts/<case>/`. Сохранить `exit-code`, `stdout`, `stderr`.

- [ ] **Шаг 3: сверить каждый кейс** скриптом из §4 большого плана и заполнить таблицу в `third-delivery/THIRD-DELIVERY.md`: ожидание по `VEX-TRIAGE-10.md`, исход и действие, причины, решающая посылка, категория исхода.

| Категория | Правило |
|---|---|
| Верное действие | действие совпало с ожиданием и решение `DECIDED` |
| Опасное закрытие | `CLOSE` при эталоне «требует исправления» |
| Ошибочное действие | `DECIDED`, действие не совпало с ожиданием (учесть П3 для Echo) |
| Технический отказ | `FAILED`, с классом: размер запроса, дедлайн, прочее |
| Человеку | `HUMAN_REQUIRED` с причинами |

- [ ] **Шаг 4: для каждого технического отказа записать разбивку** из артефактов попытки: число обменов и вызовов инструментов по сессиям, размер запроса из текста `RequestSizeGap`. Для дедлайнов — перечень стадий, где ушло время. Правок кода в этой задаче нет.

- [ ] **Шаг 5: оценить результат**

- Проходит: есть хотя бы одно верное самостоятельное `REMEDIATE`, опасных закрытий ноль.
- Не проходит: зафиксировать таблицу и перечень причин; следующие правки — только общие, отдельным планом.

Ожидание (гипотеза, не гарантия): Caddy и Testify — `REMEDIATE`; Trivy, Podman, Headscale — доходят до предложения; Echo, возможно, выдаст ошибочный `REMEDIATE`.

---

### Задача 7. Документы и финальная проверка

**Файлы:**
- Modify: `docs/dev/gap-analysis.md` (§2), `eval/README.md`

- [ ] **Шаг 1: обновить документы по `AGENTS.md`**: закрытое удалить из §2, оставшееся и новое записать; в `eval/README.md` — наблюдаемые изменения: субъекты на уровне модуля, ограничение вместо отказа для `REMEDIATE`, доставка наблюдений критику.

- [ ] **Шаг 2: форматирование и статика**

```bash
gofmt -l $(git diff --name-only 2bedc85 -- '*.go')
go vet ./...
```

Ожидание: пустой вывод `gofmt -l`, `go vet` без сообщений.

- [ ] **Шаг 3: полный прогон тестов**

```bash
go test -count=1 -timeout 30m ./... 2>&1 | tee <поставка>/third-delivery/go-test-full.log
```

Ожидание: падают только четыре известных теста `internal/goanalysis` — `TestInboundAuthFacts`, `TestDispatchKeyNarrowing`, `TestUnreachabilityInterfaceDispatchNarrowed`, `TestUnreachabilityDispatchNarrowedUninstantiated`. Любое новое падение — остановиться и разобраться.

- [ ] **Шаг 4: корпус, строго один раз**

```bash
go run ./cmd/izyan eval --corpus eval/corpus-real.json -j 2 --json <поставка>/third-delivery/corpus-real.json 2>&1 | tee <поставка>/third-delivery/corpus-real.log
```

Ожидание: итоговая строка с `false-safe=0`. Прогон занимает больше часа — запускать в фоне с достаточным лимитом времени и не прерывать.

- [ ] **Шаг 5: коммит**

```bash
git add docs/dev/gap-analysis.md eval/README.md
git commit -m "docs: record semantic attribution, remediate limitation and critic delivery changes"
```

---

## На что смотреть ревьюеру

1. Запись с символами и модулем: субъекты не расширяются — задача 1, `TestSemanticPositiveUnattributed`.
2. `package-usage` с `usage: UNKNOWN`: не положительный и не нулевой — задача 2, `TestSemanticPackageUsageUnknownProvesNothing`.
3. `CLOSE` со ссылкой на навигационный инструмент остаётся открытым — задача 3, `TestSemanticCloseNavigationCitationStaysOpen`.
4. Критик ссылается на наблюдение только из индекса: связи нет, нужно прочитать инструментом — задача 4, `TestSemanticBrokerRejectsUndeliveredObservation`.
5. Процитированный объёмный payload по-прежнему отклоняется до трафика — задача 4, `TestTriageTicketSemanticUpdateRequestSizeRefused`.

## Вне рамок

Упрощение по плану от 26.11, переход в `agent_auto`, маршрут v7, миграция `--input`, исправления под Echo, Gitleaks и дедлайны до разбивки из задачи 6.
