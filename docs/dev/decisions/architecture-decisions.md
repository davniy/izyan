# Ключевые архитектурные решения

## D1. Verdict только детерминированный (Product A)

В Product A LLM не имеет API для установки `NOT_AFFECTED`, `EXPLOITABLE`,
`NO_EXPLOIT_PATH_FOUND`, `INCONCLUSIVE`. Product B triage имеет отдельный
operational-контур `agent_auto` (D18): его `FinalResolution` не является
Product A verdict и не может быть импортирована как таковой.

## D2. Root cause — отдельный gate

Нельзя строить глубокий exploitability analysis относительно случайно выбранной функции. Ambiguous/not found -> INCONCLUSIVE.

## D3. ExploitModel состоит из обязательных условий

Reachability не равно exploitability. Каждая CVE разлагается на минимальные mandatory conditions.

## D4. EvidenceGraph — стабильная граница

LLM/reviewer не зависят от raw JSON конкретных scanner versions.

## D5. NO EVIDENCE != FALSE (Product A)

В Product A отрицательное заключение требует положительного доказательства
невозможности mandatory condition. Product B triage negative опирается на
структурированный `NegativeArgument` + independent review + disconfirmation
(D18); это operational closure, не замена Product A negative verification.

## D6. FALSE сильнее TRUE (Product A)

В Product A safe FALSE проходит отдельный negative-check и попытку найти
контрпример. Product B triage также требует mandatory disconfirmation для
negative, но не требует deterministic falsifier и не экспортирует closure как
Product A `not_affected`.

## D7. govulncheck раньше собственного call graph

Не писать в MVP то, что уже решает Go toolchain. Собственные SSA/AST tools нужны только для targeted gaps.

## D8. Не писать full taint engine в MVP

Сначала targeted argument provenance + validation + source slicing. Сложные случаи могут законно завершаться INCONCLUSIVE.

## D9. Confidence не участвует в security verdict (Product A)

В Product A confidence используется только для review priority/UI. В Product B
`agent_auto` confidence является одним из authority-gate условий, но не
вероятностью и не доказательством: `HIGH` не заменяет evidence, review и
отсутствие concrete contradiction (D18).

## D10. CVSS/EPSS/KEV/PoC отделены от exploitability

Они влияют на risk priority/SLA, но не доказывают applicability/exploitability продукта.

## D11. Один основной Analyzer + Reviewer

Не строить committee/majority multi-agent систему. Reviewer проверяет claims/evidence, а не голосует за итог. Product B `agent_auto` использует ту же дисциплину: один investigator + один обязательный context-isolated reviewer, ровно один challenge-проход, без majority vote/best-of/повторного debate до согласия (D18).

## D12. Persisted state важнее LLM transcript

Анализ должен быть restartable, auditable и model-independent.

## D13. LLM context должен быть bounded

Передавать только current condition + relevant evidence/source fragments + limitations + available tools.

## D14. Режим deterministic-only обязателен

Он нужен для диагностики границы между фактическим анализом и LLM reasoning.

## D15. Remediation отделён

Сначала измеряется качество exploitability analysis. Автообновление зависимостей/кода добавляется позже.

## D16. LLM advisory-контур — параллельно, репортируемо, не авторитетно (Product A)

В Product A отдельный LLM-контур оценивает семантику (назначение callee,
источники данных, оценку вердикта) и пишет `llm_assessment.json` + секцию в
отчёте. Он **не** входит в claim/verdict — это детерминистический контур;
расхождение оценки и вердикта — finding для человека, не override. Совпадение
контуров повышает уверенность в выводе; расхождение — чекпоинт ревью. Смысл:
LLM делает работу рассуждения, движок — работу доказательства; прозрачная
граница аудируется, а не прячется. Это правило не распространяется на
operational triage authority Product B: там LLM-first `FinalResolution`
определён в D18, но Product A claim/verdict/NV по-прежнему не создаёт.

## D17. Dual-product authority and adapter boundary

Canonical authority принадлежит только Product A: `AnalysisCase`,
`EvidenceGraph`, `Claim`, `NegativeVerification`, `VerdictResult`,
детерминистический verdict, exploit-model/proof и proof-bound VEX export —
под `internal/` canonical packages. Product B (портированный triage runtime,
research lane, heldout gate) живёт в `internal/productb/**` как adapter.

Product B имеет ровно одну **operational** authority — code-composed
`FinalResolution` (D18), которая под policy `agent_auto` может авторизовать
triage-действие (`CLOSE`/`REMEDIATE`/`KEEP_OPEN`/`OBTAIN_EVIDENCE`). Она не
является Product A claim/NV/verdict/VEX-доказательством, не импортируется в
canonical contract и не публикуется как checker-proved `not_affected`.
Остальные Product B outputs (investigator assessment, sealed blind
assessment, adversarial review, verification report, falsifier proposals,
research reports, diagnostic decision package, deployment projection) —
diagnostic/measurement material; они никогда не переходят в Product A
вердикт/claim/NV.

Правила границы:

- no V2 `internal/domain`/`affected`/`evaluator` merge — типы мапятся на
  канонические только через `internal/productb/domain` aliases (§14.3.2
  "map" disposition) или адаптер-локальные DTO; типа, для которого нет
  канонического эквивалента, в adapter не протаскивается (явный
  unsupported, не угадывание);
- operational authority Product B ограничена triage-action и mode policy; она
  не создаёт canonical authority и не ослабляет Product A import/proof
  boundary; admission любого Product B material в Product A — только через
  proposal-only ingress и `AdmitAssumption`-эквивалентные fail-closed gates;
- `FinalResolution` не может быть сконструирована моделью или внешним
  caller'ом: только code-owned composition из validated `ResolutionInput`
  (D18); model ingress отвергает `authority`/`authorized`/`resolution`/
  `verification` самодекларации;
- failure rules: PARTIAL/UNKNOWN/conflict/foreign/cross-run never admit;
  missing manifest → unknown, never isolation; malformed input → typed
  technical error, не silent admit;
- Product A mechanics (goanalysis, evidencetools, fix, toolaudit, llm)
  остаются shared — это canonical mechanics, не authority boundary;
- boundary pinned by `internal/productb/boundary_s12_test.go` +
  `internal/productb/triage/boundary_test.go`: forbidden imports
  отклоняются на уровне import graph + source scan, не конвенцией.

Escalation: любая попытка добавить canonical authority/type/verdict в
Product B, превратить `FinalResolution` в Product A verdict/NV или ослабить
fail-closed поведение в адаптере — blocking review item, не рефакторинг.
Изменение состава/условий `FinalResolution` authority требует review против
D18 и `docs/dev/specs/llm-first-agent-auto-spec.md`.

## D18. Product B triage authority: LLM-first `agent_auto`

Принята authority model B для Product B:

- LLM investigator — основной исследователь и автор содержательного вывода;
- отдельный context-isolated adversarial reviewer обязателен;
- deterministic tools проверяют точные evidence bindings и узкие
  типизированные claim-check assertions;
- при согласии, satisfactory evidence и отсутствии unresolved concrete
  contradiction triage-действие может быть авторизовано автоматически, без
  deterministic falsifier на каждый safe verdict и без human approval;
- accepted residual risk — automatic false-safe; он измеряется, а не
  скрывается за обязательным human gate.

Это осознанно не deterministic-first с LLM-советником и не набор per-case
checker'ов. Старый deterministic recommendation остаётся diagnostic
(`deterministic_assessment`) и не является конкурирующей authority.

### Контракты

- `assessment.v4` (`AgentAssessment`): model-owned verdict/summary/mechanism/
  claims/evidence/unknowns/counterarguments/action + required `confidence`,
  required `negative_argument` для `NOT_EXPLOITABLE`, optional
  `claim_check_assertions`.
- `verification-report.v1`: `CONFIRMED | CONTRADICTED | UNVERIFIED | INVALID`;
  hash-bound to finding/snapshot/build; каждый результат несёт owner
  (role/assessment hash/session id) и полное содержимое assertion; одинаковые
  local assertion/evidence ids ролей не дедуплицируются. Owner-qualified
  contradiction проверяется по тому же owner map, его ClaimID обязан
  существовать в assessment owner, а ownerless contradiction — global note без
  claim/assertion. `CONTRADICTED` — concrete contradiction, `UNVERIFIED` — не
  veto. Predicate allowlist и parameter schemas принадлежат verifier registry,
  не triage.
- `adversarial-review.v1`: candidate/blind hashes, полный decisive closure,
  `ACCEPT|DISAGREE|UNCERTAIN`, findings, remaining uncertainties,
  evidence-bound disconfirmation attempts.
- `final-resolution.v1`: единственная live triage authority; code-owned;
  outcomes `DECIDED | HUMAN_REQUIRED | FAILED | INPUT_UNAVAILABLE`;
  authorities `AGENT_AUTO | HUMAN | SHADOW | NONE`; action
  `CLOSE|REMEDIATE|KEEP_OPEN|OBTAIN_EVIDENCE`.
- `decision-package.v5`: сохраняет investigator judgment и diagnostic
  deterministic assessment, содержит ровно один `resolution`; поля
  `machine_disposition`/`automation` запрещены. Для `FAILED`/
  `INPUT_UNAVAILABLE` assessment-derived поля необязательны и partial
  artifacts сохраняются; `DECIDED`/`HUMAN_REQUIRED` требуют полный contract.

### Authority и modes

- `shadow`: полный pipeline, would-be result, `authority=SHADOW`,
  `authorized=false`, никакого dispatchable closure. Это default до
  qualification.
- `agent_auto`: автоматическая авторизация только при высоком согласии,
  полном review coverage, negative argument для negative, evidence-bound
  disconfirmation, отсутствии unresolved contradiction/material premise,
  persisted artifacts, approved reviewer pairing и неисчерпанном closure cap.
- `HUMAN_REQUIRED` — только substantive unresolved uncertainty/contradiction
  или policy threshold, не технический сбой и не «reviewer infrastructure
  отсутствует».
- Technical failure (provider refusal, malformed output, budget exhaustion,
  provenance/persistence failure) → `FAILED`; missing required exact input →
  `INPUT_UNAVAILABLE`. Оба не эмитят verdict или dispatchable action.
- `AGENT_AUTO` — operational authority, не deterministic proof. Из неё нельзя
  делать Product A claim/NV/verdict или proof-bound VEX.

### Инварианты

- один investigator + один reviewer; ровно один blind phase и один challenge
  pass; no majority vote, no best-of, no debate-until-agreement;
- reviewer по умолчанию иной model family; same-family допускается только
  явным `allow_correlated_review`;
- модель не может задать verification status, authority, authorization,
  final outcome или resolution scope; investigator не задаёт review verdict,
  reviewer не задаёт resolution;
- два согласных агента + битые citations/evidence → не automatic closure;
- два согласных агента + concrete contradictory observation → не automatic
  closure;
- successful JSON/FactGate/checker `UNKNOWN` не означает safety; partial
  caller search без попаданий — context, не доказанная недостижимость;
- old `assessment.v3`/`decision-package.v4` remain immutable historical
  schemas and never gain authority; replay не создаёт новую authorization.

### Rollout и измерение

`shadow` → offline qualification на fixed benchmark repeats → canary
`agent_auto` с closure cap → expansion по recorded results. False-safe
считается от `FinalResolution`, отдельно от baseline deterministic axis.
Rollback отключает новые authorization, не переписывая историю. Запрещены
per-case checker'ы, CVE/product IDs в runtime policy, benchmark label access
и outcome-driven retry.

Нормативная спецификация: `docs/dev/specs/llm-first-agent-auto-spec.md`.
Статус: контракты Task 1 реализованы в `internal/productb/triage`; runtime
orchestration/cutover — последующие задачи плана.
