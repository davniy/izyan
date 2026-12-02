# LLM-first multi-agent loop: implementation status (2026-11-17)

**Scope:** this repository (repo root `.`), base commit `7ae2277`.
**Status:** code builds and targeted tests pass; not committed. Full-adversarial arm
has no clean end-to-end execution yet.

## Implemented

- `assessment.v4` investigator and blind prompts share one exact output contract:
  required confidence, typed claims/evidence, `negative_argument`, declared evidence
  IDs, exact-quote protocol, no guessed `sha256`, bounded repair/finalization.
- Independent blind reviewer with no candidate/transcript/verification input.
- `adversarial-review.v1` challenge with role-local tool witnesses; ACCEPT requires a
  real challenge-session observation. Code rejects foreign or invented witnesses.
- Deterministic verification, resolution and `decision-package.v5`; model output never
  carries authorization, resolution or machine disposition.
- Prepared human handoff, package-only `HUMAN_REQUIRED`, review-session ownership,
  environment answers, replay and human-effort telemetry.
- `triage-score.v2` and `triage-agent-metrics.v1`: automatic false-safe, abstain,
  failure/input, reviewer dissent, human measured/unmeasured, per-case ledger and
  release gates. Missing data stays missing, never zero.
- Schema registry updated for `vex-triage-run.v2`, `triage-score.v2`,
  `triage-agent-evaluation.v1`, `triage-agent-metrics.v1`.

## Verified

| Check | Result |
|---|---|
| `go build ./cmd/izyan` | pass |
| `go test ./internal/productb/triage ./internal/llm ./internal/productb/agentauto ./internal/eval/vexbench -count=1` | pass |
| `go test ./cmd/izyan -run 'TestOnlyTriageOwnsLiveHumanProjection\|TestTriageScoreWiringFromSavedRun' -count=1` | pass |
| Caddy single-agent, Gemini 3.8 Flash High | first run `executed=1`, verdict `EXPLOITABLE`, 88 s |
| Caddy single-agent, same model after stricter prompts | `executed=0`: real provider content-filter refusal |
| Caddy full arm, Gemini 3.8 Flash High | `executed=1`, `DECIDED`, `EXPLOITABLE`, `REMEDIATE`, `AGENT_AUTO`, 683 s |
| Score on the executed full run | `triage-score.v2`; `provenance_integrity=PASS`, automatic rate `FAIL` (only one case), human time `UNSUPPORTED` |

Run artifacts:
`eval/agent_auto/runs/task9-smoke-20261117/caddy-gemini-single-2` (executed),
`caddy-gemini-full-6` (executed), `caddy-gemini-single-3` (provider refusal) and
the earlier `caddy-gemini-full*` failures.

The full run used the same Gemini model for investigator and reviewer with an explicit
`--allow-correlated-review`; the result proves the loop can execute, not that a
same-family review is independent in the statistical sense.

### Gemini-specific fixes made during verification

- A JSON assessment containing refusal words such as `blocked by` was misclassified as
  a provider refusal; JSON-shaped output is now classified as malformed/truncated, and
  only real content-filter prose remains a refusal.
- A bare exported benchmark tree has no `.git`; a declared commit is now
  `UNAVAILABLE`, not `INVALID`, so C05 no longer blocks composition solely because the
  prepared tree is not a git checkout.
- The challenge contract now states that ACCEPT with zero challenge tool calls is
  invalid and requires a session-local `tool_call_id` or observation.
- The investigator session reserves two decode-repair exchanges and one finalization
  exchange; a malformed final JSON no longer exhausts the budget before repair.
- The v4 contract requests a compact answer under the 16000-token cap.

## Earlier full-arm failures (resolved or model limits)

1. Blind reviewer declared a fabricated `sha256` → validator rejected; prompt now says
   omit an unknown hash rather than guess.
2. Challenge ACCEPT cited another session's `tool_call_id` → rejected. A bounded
   no-tools witness-repair turn now lets the model reuse its own recorded ids or return
   UNCERTAIN; an invented ACCEPT remains terminal. The successful run used this repair.
3. `claude-opus-4-6` was retired by the provider mid-run → switched to available models.
4. Investigator copied an import line with a nonexistent alias → prompt now requires an
   exact substring or locator-only evidence.
5. A bare benchmark tree had no `.git`, so C05 marked the pinned commit INVALID → now
   UNAVAILABLE when no revision metadata exists.
6. Gemini returned malformed/truncated JSON and a string-valued `reconsider_when`; the
   classifier fix and two reserved repair exchanges address the first, while the second
   remains a model-contract failure.
7. Gemini's own safety layer returned `This request was blocked by Gemini's filters` on a
   later single-agent attempt; no harness retry can repair a provider policy refusal.

The full loop now has one clean execution. This is not a quality measurement: no matched
control over multiple cases, no repeats, and the reviewer is the same model family.

## AIHub cross-family attempt

Configured from `.env.aihub` (OpenAI-compatible AIHub endpoint) with two distinct
models:

| Run | Result |
|---|---|
| Caddy single-agent, `deepseek-ai/DeepSeek-V4.1-Flash-1017` | `executed=1`, `EXPLOITABLE`, 278 s |
| Full, DeepSeek investigator + `Qwen/Qwen3.8-27B` reviewer | failed at blind evidence integrity (Qwen cited wrong source lines) |
| Full, DeepSeek investigator + `Qwen/Qwen3.6-35B-A3B` reviewer | failed across attempts: blind decision-relevant claim outside action closure; challenge ACCEPT witness; investigator file evidence without quote |

No cross-family full run reached `executed`. The failures are model-contract failures
caught by the verifier, not silent acceptance. Code fixes made while diagnosing them:

- contradictory ACCEPT carrying `remaining_uncertainties` is degraded to UNCERTAIN;
- challenge witness repair is one no-tools response and is required to return UNCERTAIN
  when no own witness exists;
- explicit `file` evidence with a pinned locator/hash may publish without a quote;
  `source_span` still requires an exact quote;
- the prompt now tells the model to use `file`/`advisory`/`observation` rather than a
  fabricated `source_span` quote.

## Harness repair for the cross-family attempt

- Evidence acceptance, blind sealing and publication call one
  `ValidateRoleEvidence` rule. A `source_span` without a verbatim quote, a
  wrong-line span or a foreign observation is rejected in the bounded
  assessment repair turn, before the blind/challenge phases spend provider
  calls; a quote-free whole-file `file` identity remains valid and is checked
  against the pinned manifest hash.
- `read_file` returns `line_anchors`, a separate presentation-only list of
  absolute file line numbers (no `N: ` prefixes glued to source text). `content`,
  `bytes`, `sha256` and the observation truncation semantics are unchanged;
  `subject` and `scope` are stated as strings in the active prompt/repair
  contracts. A failed blind review retains its exact transcript, full
  observation archive, model provenance and validation error as a
  non-authoritative diagnostic artifact, never as a sealed assessment.
- A failed challenge retains its transcript, full observation archive and
  provider provenance as diagnostic artifacts, never as `agent-review.json`.
  The one bounded witness-correction turn is reserved inside the challenge
  exchange allocation and its accounting/provenance are merged with the
  initial challenge instead of replacing it.

### Live cross-family result (2026-11-18)

- Caddy `CVE-2025-29785`, DeepSeek V4.1 Flash investigator + Qwen3.6-35B-A3B
  reviewer: `executed=1` in 549 s, no integrity or publication failure.
  Investigator `EXPLOITABLE` at MEDIUM confidence (no recorded product build;
  deployment perimeter unknown), blind `EXPLOITABLE` at HIGH confidence,
  challenge `ACCEPT` after two decode repairs and one witness repair using its
  own `tool_call_id`/observation witnesses. The code-owned gate published
  `HUMAN_REQUIRED` / `OBTAIN_EVIDENCE` with
  `INVESTIGATOR_CONFIDENCE_NOT_HIGH, MATERIAL_UNCERTAINTY,
  HUMAN_REVIEW_REQUIRED`; all role transcripts, the sealed blind, reveal,
  challenge, verification and resolution artifacts are present.
- Run:
  `eval/agent_auto/runs/caddy-aihub-harness-debug-1/attempts/vex-attempt-e7d96556b8bf1c18f12b7fff02b15b536f2bc0e55506ade476ccf79c63df27c7/run`.
- Headscale attempt 1 (`eval/agent_auto/runs/headscale-aihub-harness-debug-1`,
  `executed=0`): blind Qwen returned observation evidence whose quote was
  `0 matches in 240 files` — the observation's coverage summary, not its
  `data` payload. The shared validator correctly rejected it, but the
  finalization turn did not state the observation-quote rule; the run ended in
  the bounded salvage sequence. The prompt, shared evidence contract, rejection
  message and repair guidance now state that an observation quote must be
  exact `data` payload text or omitted.
- Headscale retry (`eval/agent_auto/runs/headscale-aihub-harness-debug-2`,
  `executed=1` in 546 s): investigator and blind both `NOT_EXPLOITABLE`
  (`golang.org/x/net/html` absent; only `x/net/http2` imported), challenge
  `ACCEPT`; the code-owned gate published `HUMAN_REQUIRED` / `LOWER_PRIORITY`
  with `INVESTIGATOR_CONFIDENCE_NOT_HIGH, MATERIAL_UNCERTAINTY,
  UNRESOLVED_PREMISE, HUMAN_REVIEW_REQUIRED` because the module graph and ten
  scanned files left the transitive import closure unobserved. No harness
  integrity or publication failure.

## Known gaps before rollout

- Legacy `cmd/izyan` fixtures still script `assessment.v3` and a single LLM reply; the
  default product path now exercises v4/full-arm. Fifteen CLI tests are red until the
  fixtures provide v4 assessments and a challenge reply.
- No matched full-vs-single measurement over a case set; one successful full run and one
  successful single run are feasibility evidence only.
- Task 11 rollout documentation is limited to this report plus `docs/cli.md`,
  `eval/README.md` and `docs/architecture.md`; no rollout caps or production enablement
  beyond the existing authorization gates.
- Worktree is uncommitted; generated run artifacts remain local.
