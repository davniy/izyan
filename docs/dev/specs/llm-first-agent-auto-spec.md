# LLM-first triage authority (`agent_auto`) — contract specification

**Status:** Task 1 contract implemented. Investigation/review orchestration,
persistence, CLI wiring and scoring are Tasks 2–11 of the implementation plan
in `bench/post-module-1f79f6f-20261030/llm-first-design.md`; this document
defines the interfaces those tasks must consume.

**Scope:** Product B triage (`internal/productb/triage`). This specification
does not change Product A's canonical `Claim`, `NegativeVerification`,
`VerdictResult`, exploit-model or proof contracts, and does not relax the
Product A import/proof boundary.

---

## 1. Selected authority model

The LLM is the primary investigator. A separate, context-isolated adversarial
agent challenges its conclusion. Deterministic tools verify exact evidence and
specific typed assertions. Agreement plus satisfactory evidence and no
unresolved concrete contradiction can authorize an automatic triage action
without a deterministic falsifier and without human approval.

This is not another proposal-only sidecar and not a renamed deterministic-first
gate. It is an explicit authority change for Product B triage:

- the investigator's conclusion is the substantive answer;
- the reviewer is mandatory, independent in its blind phase and forced to
  attempt disconfirmation;
- `FinalResolution` is the single live triage authority;
- the deterministic verifier reports `CONFIRMED / CONTRADICTED / UNVERIFIED /
  INVALID` for narrow typed assertions and never becomes the final verdict;
- the old deterministic recommendation remains a diagnostic
  (`deterministic_assessment`), not a competing automation field.

Product A remains the owner of formal deterministic proofs and VEX verdicts.
A Product B `FinalResolution` must never be exported as a checker-proved
`not_affected` statement or converted into a Product A authority object.

---

## 2. Decision modes

`DecisionMode` is a policy field with exactly two values:

| Mode | Behavior |
|---|---|
| `shadow` | Run the complete investigation/review/verification pipeline and record the would-be outcome. `FinalResolution.authority=SHADOW`, `authorized=false`; no dispatchable closure action. |
| `agent_auto` | The same pipeline may authorize a live triage action when every gate in §9 is satisfied. `authority=AGENT_AUTO`, `authorized=true` unless rollout caps withhold action. |

The zero value is invalid. The mode is owned by the runtime policy and is never
provided by an assessment.

---

## 3. `assessment.v4` — model-owned investigator/reviewer ingress

`AssessmentV4SchemaVersion` is `assessment.v4`. The Go contract is
`AgentAssessment` in `internal/productb/triage/agent_contract.go`.

It preserves the existing model-owned assessment axes (verdict, summary,
mechanism, claims, evidence, unknowns, counterarguments, proposed action,
environment nominations, conditional actions and optional falsifier proposals)
and adds:

- `confidence: DecisionConfidence` — required;
- `negative_argument: NegativeArgument` — required for `NOT_EXPLOITABLE`;
- `claim_check_assertions: []ClaimCheckAssertion` — optional structured
  verification requests.

### 3.1 Strict ingress

The decoder is strict and fail-closed:

- `schema_version` must be exactly `assessment.v4`;
- unknown fields are rejected;
- historical machine-owned fields (`fact_validation`, `audit`, `support`,
  `automation`, `machine_disposition`, `verdict_source`, proofs, etc.) are
  rejected;
- new authority/verification fields (`authorization`, `authorized`, `authority`,
  `resolution`, `decision_mode`, `verification_report`, `verification_status`,
  assessment/review hashes, deterministic assessment, final outcome, reason
  codes, residual risks) are rejected explicitly;
- a `ClaimCheckAssertion` may not declare `status`, `verified`, `outcome`,
  `result`, `observed`, `authorized` or `authority`;
- a `NegativeArgument` may not self-certify `verified`, `proved`, `proof`,
  `status`, `outcome`, `authorized` or `authority`.

No model response can set a verification status, a final outcome, an authority
label or an authorization bit.

### 3.2 Confidence

`DecisionConfidence` uses `HIGH | MEDIUM | LOW`, a required reason and an
optional material-uncertainty list. These values are qualitative; they are not
advertised as calibrated probabilities. High confidence is necessary but not
sufficient for automatic resolution. An `INCONCLUSIVE` assessment must name at
least one material uncertainty.

### 3.3 Assessment validation

`ValidateAgentAssessment` verifies:

- the existing claim/evidence/counterargument/action contract;
- unique claim and evidence namespaces;
- falsifier proposals bind to declared claims and canonical `det:` evidence;
- claim-check assertions bind to declared claims and evidence;
- a `NOT_EXPLOITABLE` verdict carries a negative argument;
- a negative argument's supporting claim set lies in the declared namespace
  and includes at least one claim in the proposed action's decisive closure;
- a disconfirmation attempt is a source inspection, targeted tool call or
  counterexample search with an evidence reference or tool-call identity;
- a counterexample/inconclusive disconfirmation leaves an explicit unresolved
  remainder.

Supported claim-check predicates and parameter schemas are supplied by the
existing verifier registry through `ClaimCheckRegistry`. Triage intentionally
contains no second predicate allowlist and no product-specific rule.

---

## 4. Claim checks and `VerificationReport`

`ClaimCheckAssertion` is the narrow proposition the agent asks the verifier to
check:

```text
id, claim_id, predicate, subject {kind,name,package,symbol},
parameters{string:string}, expected (HOLDS|DISPROVED), scope, evidence_refs
```

The verifier answers per assertion:

| Status | Meaning |
|---|---|
| `CONFIRMED` | The narrow typed assertion is established; `observed` equals `expected`. |
| `CONTRADICTED` | Matching evidence establishes the opposite polarity; the result is a concrete contradiction. |
| `UNVERIFIED` | Evidence or capability cannot establish the assertion. This is not a contradiction and not an automatic veto. |
| `INVALID` | The assertion or its evidence binding is malformed/wrongly bound. |

`VerificationReport` is a code-owned artifact with a content hash. It is
pinned to `finding_id`, `snapshot_hash` and `build_context`. Every result
carries a `VerificationOwner {role, assessment_hash, session_id}` and the
**complete** `ClaimCheckAssertion` it answers: id, claim id, predicate,
subject, parameters, expected polarity, scope and assertion evidence refs.
Assertion ids and evidence ids are role/session-local: the same local id may
exist for the investigator and the blind reviewer, and is keyed by owner plus
local id, never deduplicated across roles. The result's own verifier evidence
refs belong to that same owner session.

Its validation enforces:

- exact schema `verification-report.v1`;
- non-empty finding, snapshot and build context;
- a valid owner and complete assertion shape on every result;
- one result per owner-local assertion id, with the same local id allowed for
  different owners;
- non-empty reasons;
- expected/observed polarity consistency;
- evidence references for confirmed and contradicted checks;
- owner-qualified, evidence-bound contradiction entries; every owner-qualified
  entry must use the same pinned owner map as the checks, and a cited claim id
  must resolve in that owner's assessment; ownerless entries are global notes
  only;
- `hash == CanonicalVerificationReportHash(report)`.

`ResolutionInput.ValidateBindings` compares the report's finding, snapshot and
build context with the pinned input and requires every result's owner
(assessment hash + session id + role) to match the frozen investigator or
blind assessment. Each result's complete assertion content must equal the
declared assertion, so a report with locally matching ids but changed
predicate, subject, parameters, scope or evidence refs is rejected. The same
governs a correctly hashed report reused with another assessment, snapshot,
build or finding. Every owner-qualified contradiction is resolved through the
same owner map: its `ClaimID` must exist in that owner's assessment, and a
cited assertion must belong to that owner. Ownerless contradiction entries
remain global notes and may not name a claim or assertion.

A verified citation does not verify its interpretation. An `UNVERIFIED`
semantic claim remains visible without forcing human escalation by itself.

---

## 5. Negative argument

A negative assessment additionally supplies `NegativeArgument`:

- the prerequisite/applicability condition it says is absent;
- why that prerequisite is necessary;
- supporting claims and evidence;
- alternative implementations, entrypoints, dispatch paths, configuration
  paths and generated artifacts considered;
- the strongest plausible counterexample;
- disconfirmation attempts, their methods and outcomes;
- any materially unresolved remainder.

Code validates presence, references and consistency. It does not declare the
causal argument proved merely because the structure is valid. No
CVE/product-specific negative rule is added.

---

## 6. Adversarial review

`AdversarialReview` is `adversarial-review.v1` and is produced after two
phases:

1. **Blind phase:** the reviewer receives only the shared pinned case and
   produces its own sealed assessment. It does not see the investigator's
   conclusion, human labels or benchmark controls.
2. **Challenge phase:** the reviewer receives the frozen investigator
   assessment, its decisive premise closure, negative argument, relevant
   captured evidence and verification outcomes, plus its own sealed blind
   assessment.

The report contains:

```text
candidate_assessment_hash, blind_assessment_hash, reviewed_claim_ids,
decision ACCEPT|DISAGREE|UNCERTAIN, verdict, confidence + reason,
disconfirmation_attempts, findings, remaining_uncertainties, evidence_refs
```

Code checks that:

- the candidate and blind hashes match the frozen artifacts;
- the reviewed claim set covers the complete decisive claim closure;
- every disconfirmation attempt names a candidate claim and an independent
  tool call or evidence reference;
- `ACCEPT` cannot coexist with a material unresolved finding or a remaining
  uncertainty;
- `UNCERTAIN` names its remaining uncertainties.

There is one fixed review sequence: no majority vote, no best-of selection and
no debate-until-agreement. A different model family is the default; any
same-family exception is explicit policy and cannot silently fall back.

---

## 7. `FinalResolution`

`FinalResolution` is `final-resolution.v1` and is composed only by code from a
validated `ResolutionInput`. It is the sole live triage automation authority.

```text
schema_version, decision_mode,
outcome: DECIDED | HUMAN_REQUIRED | FAILED | INPUT_UNAVAILABLE,
verdict: EXPLOITABLE | NOT_EXPLOITABLE | absent,
action: CLOSE | REMEDIATE | KEEP_OPEN | OBTAIN_EVIDENCE,
authority: AGENT_AUTO | HUMAN | SHADOW | NONE,
authorized: boolean,
scope, decisive_claim_ids,
investigator_assessment_hash, blind_assessment_hash,
adversarial_review_hash, verification_report_hash,
reason_codes, residual_risks, reassessment_triggers
```

Validation enforces:

- only `DECIDED` carries a verdict;
- `HUMAN_REQUIRED`, `FAILED` and `INPUT_UNAVAILABLE` have no verdict, authority
  `NONE` and `authorized=false`;
- a decided resolution pins the snapshot and carries all four artifact hashes;
- `AGENT_AUTO` requires `agent_auto` mode and a `DECIDED` outcome;
- `SHADOW` requires `shadow` mode, a `DECIDED` outcome and `authorized=false`;
- `HUMAN` requires a recorded human decision and an authorized `DECIDED`
  outcome;
- only `agent_auto` mode can authorize an action;
- `NOT_EXPLOITABLE` maps to `CLOSE` or `KEEP_OPEN`; `EXPLOITABLE` cannot map to
  `CLOSE`;
- a shadow, failed or human-required result cannot carry an authorized action;
  a shadow result may retain the would-be action for audit but never dispatch
  it.

`AGENT_AUTO` is operationally authoritative for triage but explicitly not a
deterministic proof. A rollout cap may set `authorized=false` while retaining
the substantive `DECIDED` outcome; cap exhaustion does not relabel the result
as uncertain.

`ResolutionInput` carries the mode, finding/scope identity, pinned build
context, independent investigator and blind-reviewer session ids, investigator
assessment, sealed blind assessment, adversarial review, verification report,
evidence-integrity/artifact-persistence/reviewer-configuration flags,
unresolved premises, closure-cap state and any technical-failure or
input-unavailable reason. `ValidateBindings` checks artifact identity, review
coverage/hashes and that every report result answers a declared claim-check
assertion of the owning investigator or sealed blind assessment with complete
assertion content and matching finding/snapshot/build/session ownership; it
does not decide the outcome.

---

## 8. `decision-package.v7`

The live `AgentDecisionPackage` is `decision-package.v7`. Version 5 and 6,
their `INCONCLUSIVE` values, renders, hashes and replay contracts remain
historical and unchanged. `recommendation.v1`/`v2`/`v3` are also historical;
the live advice artifact is `recommendation.v4`.

The package preserves:

- run/finding/execution identity and `decision_mode`;
- the investigator judgment;
- the proposed human action, derived premises, support, technical assessment,
  optional human review plan, facts and falsifier proofs;
- a diagnostic `deterministic_assessment` with **no** automation or
  authorization field;
- exactly one `resolution`;
- one required code-owned `triage` answer, including for terminal outcomes;
- the bounded `acquisition` record when the pre-composition acquisition phase
  ran;
- `recommendation.v4`, which binds the primary answer's status/evidence class
  and carries at most one optional advice action. It is never a second verdict
  or dispatch authority.

### 8.1 Primary answer status

The primary answer has one status:

| `triage.status` | `triage.exploitability` | Meaning |
|---|---|---|
| `ANSWERED` | `EXPLOITABLE` or `NOT_EXPLOITABLE` | The evidence supports a binary answer for the requested target. |
| `UNRESOLVED` | absent | The target is covered, but a decisive unknown or unresolved contradiction remains after bounded acquisition. The missing measurements and stop reason are required. |
| `NOT_COVERED` | absent | The analysis is about another target or the requested build/deployment/profile identity was not established. A narrower answer is not inherited. |
| `NOT_ASSESSED` | absent | A fatal operational failure prevented the assessment. The operational error status remains. |

`ANSWERED` additionally carries `evidence_class`:

- `SUPPORTED` — a direct measurement or a qualified, independently verified
  argument closes every decisive premise;
- `INFERRED` — the answer follows from related observations and the fixed
  advisory while an internal transition was not measured. The unobserved
  transition is named in `limitations`. `INFERRED` never treats a necessary
  unknown premise as true.

For current acquisition runs, the pinned requirement inventory keeps each
original advisory `affected[]` entry separate. A witness for one entry cannot
discharge another entry by subject name alone. One established branch is
sufficient for YES; NO requires an admitted blocker for every relevant branch
and no uncovered extent. Module names alone do not establish an operation or
server role. Legacy operation and listener probes are locators, not blockers
for the requested target.
Package-only imports remain open independently of symbol graphs in the same
entry. Persisted closed-absence findings retain their measured scope and must
match it again on replay. A dependency range blocker is compared with the
independently pinned, measured Stage 0 build, not the requested target digest.

There is no default YES/NO and no `POLICY_DEFAULT`. A non-answered object never
carries an exploitability polarity or an evidence class.

### 8.2 Derivation and counterevidence

The code-owned builder binds the advisory digest/affected entry to the snapshot,
release recipe/entrypoint/effective build, or observed deployment identity. It
forms the decisive premises for every relevant branch: applicable
implementation, product path to the advisory mechanism, and required
entry/exposure conditions. YES requires one justified branch. NO requires an
established blocker for every relevant branch or one common blocker. A version
in range, an import, a neighbouring call and an empty grep never decide the
answer by themselves.

Contradictions are compared before publication. A complete measurement is not
erased by a failed duplicate probe for the same subject. A new credible caller
does remove a negative basis; a duplicate already-counted internal edge does
not. A static absence requires a closed, uncapped graph bound to the same
release inventory, effective build and complete advisory subject set. A
deployment is a different question: an unverified deployed build or runtime
configuration is `NOT_COVERED`, not an inherited release answer.

### 8.3 Bounded acquisition

`agentauto.Runner` runs one code-owned acquisition phase after the role
archives/review and before composition. It checks existing evidence first and
runs only probes that can change the answer:

- implementation applicability: link the import/use site to the affected entry;
  for a release/deployment, effective version is required;
- path/closure gap: reuse or run the batched `trace_call_path` for exact
  advisory subjects; an absence requires a complete closed scope, not a
  negative grep;
- defective transition: read the selected dependency implementation and link it
  to the product call site; absence of a check is not the same as execution of
  the defective check;
- exposure/configuration: inspect the launch/default/override branch and
  alternative entrypoints; a deployment needs recorded topology facts.

The hard bound is two passes, eight executed calls, 256 KiB of returned
source/payload bytes and 60 seconds, under the stricter of the configured
limits. An identical tool/argument/scope pair is not executed twice; a cached
response is not a new check. Only read-only probes over pinned material are
used; acquisition never calls a model and never attacks a running service.

The phase stops when the answer is justified, no remaining probe can distinguish
the answers, or the budget is exhausted. In the last two cases an unjustified
answer is `UNRESOLVED` with a stable stop reason, the exact attempt log and the
specific missing measurement. Budget exhaustion is never negative evidence.

### 8.4 Publication, authority and replay

`ANSWERED` is rendered as `Exploitability: …`; every other status is rendered
as `Assessment: …` with no exploitability field. Scope, evidence class,
assumptions, limitations, the next measurement and authority remain separate.

`FinalResolution` is the sole authority. `DECIDED` and every dispatch require
`ANSWERED + COVERED + SUPPORTED`, matching polarity and all §9 gates. `CLOSE`
additionally requires `NOT_EXPLOITABLE` for the same covered target. A late
probe can justify the headline but cannot pretend that independent review was
passed. `RECOMMENDATION` and the batch/eval projections are versioned; NO does
not mean "do not patch".

Replay reads the recorded package, pins, profile, actual calls and payload
hashes, recomputes the v7 answer and resolution offline, and never re-runs a
probe, calls a model or creates authority. Applying v7 to an old capture is a
new re-evaluation, not a historical replay.

For `FAILED` and `INPUT_UNAVAILABLE`, the assessment-derived fields are
optional. Any partial artifact that is present is still validated for internal
shape, and partial technical/premise material is retained. `DECIDED` and
`HUMAN_REQUIRED` keep the full assessment/action/premise/support contract.

---

## 9. Automatic resolution conditions

A `DECIDED` result may be authorized under `agent_auto` only when all hold:

```text
exact required inputs and evidence bindings are valid
AND the primary triage answer is ANSWERED + COVERED + SUPPORTED
AND investigator supplied a definite conclusion with HIGH confidence
AND adversary completed its blind assessment and mandatory challenge
AND adversary accepts that conclusion with HIGH confidence
AND no material blind-assessment disagreement remains unresolved
AND every decisive claim was included in the review
AND the negative argument exists when the conclusion is negative
AND the adversary performed evidence-bound disconfirmation
AND no unresolved concrete contradiction affects the conclusion
AND neither agent declares a material unresolved premise
AND all required artifacts were durably persisted
AND the reviewer configuration is the approved pairing
AND the closure cap permits another authorized action
```

A negative may satisfy this rule while some semantic claims remain
deterministically `UNVERIFIED`. Conversely:

- two confident agents plus broken citations do not authorize closure;
- two agreeing agents plus a concrete contradictory observation do not
  authorize closure;
- successful JSON parsing, `FactGate COMPLETE`, or a checker `UNKNOWN` do not
  establish safety;
- an empty partial caller search is context, not proved absence;
- a partial observation containing a concrete matching counterexample remains
  relevant.

Technical failures (provider refusal, malformed final output, exhausted
budget, provenance corruption, persistence failure) produce `FAILED`, never a
safe answer or a successful human handoff. Missing required exact inputs
produce `INPUT_UNAVAILABLE`.

---

## 10. Historical schemas and cutover

- `assessment.v3` is the last assessment schema of the deterministic-authority
  era. `DecodeHistoricalAssessmentV3` pins those bytes and never adds v4
  confidence/negative/claim-check/authority fields.
- `decision-package.v4` is the last package schema with
  `machine_disposition.automation`. `DecodeHistoricalDecisionPackageV4`
  preserves its original interpretation.
- Older assessment/package versions keep their existing offline historical
  readers.
- Replay verifies hashes and re-derives evidence/claim/contradiction and
  resolution eligibility from captured artifacts; it never grants new
  authority or emits a dispatchable action.

The live runtime cutover to `assessment.v4` / `decision-package.v5` is a later
task in the implementation plan. Until then the legacy constants remain the
schemas of the existing single-investigator pipeline; the new contracts above
are the only shapes the LLM-first runner may emit or admit.

---

## 11. Product A boundary and residual risk

- No Product A authority object is constructed here.
- Proof-bound VEX export stays separately restricted; an agent-authorized
  closure is not a checker-proved `not_affected` statement.
- Product A's deterministic-only verdict rules continue to apply to Product A.
- The accepted residual risk is a false-safe automatic decision. It must be
  measured from `FinalResolution`, not from the old machine axis, over fixed
  benchmark repeats; shadow mode is the default until qualification.
- No per-case checker, CVE/product identifier in runtime policy, benchmark
  label access or outcome-driven retry is permitted.
