# What the legacy evidence-contracts line holds for the lean engine

Research note, 2026-12-02. Read-only mining of the frozen legacy line (the
`develop` history plus the `wip/semantic-evidence-contracts-20261202` backup
of its uncommitted work) for pieces the lean engine in `internal/triage`
could reuse as design or as code. The line's architecture — stage 0 intake,
critic and challenge sessions, mandatory-condition binding, proof
certificates and replay — is deliberately not ported: it is the control-loop
design the lean engine replaced. Only self-contained pieces are listed.
Paths are relative to that line's tree; sizes are physical lines.

## Ranked pieces

| # | Piece | What it does | Lean item | Self-contained | Port cost |
|---|---|---|---|---|---|
| 1 | `productb/triage/environment_questions.go`, `human_branches.go`, `environment_answers.go` (1 174) | The code owns each decision question and its allowed values; the model only nominates a dimension with a quote; a human answer is an `environment-assertion.v1` record that selects a prepared branch and never becomes a machine fact | The trust-boundary question on the card (E15.8) | Yes | S as types (~150: `DecisionVariable`, the proposal, the assertion); L as shipped |
| 2 | `productb/triage/intake_proposal.go`, `intake_types.go`, `intake_validation.go` (1 061) | A ticket-intake schema — identifiers, aliases, package, version, component, product, release, Go version, severity, source hints — with a per-field `VALID / UNVERIFIED / CONFLICTING / INVALID / UNAVAILABLE` status; a non-VALID field blocks a reduction | Typed ticket fields (E10, E17) | Yes, once the catalog is removed | S for the schema (~100); M for the validator (~300) |
| 3 | `.github/workflows/ci.yml` | Formatting enforced on the Go files an event changes, vet, tests, a build matrix | CI | Yes | S — **taken** (the lean workflow) |
| 4 | `repository/releaseevidence.go`, `releasemetadata.go` (542) | Lexical Go-version declarations — go.mod, a `golang:` base image, setup-go, `.go-version`, release scripts — with an authoritative/supporting precedence; a strict `release-metadata/1` reader | Toolchain facts | Yes | M; usable only as a flagged fallback, never as an authority (E13.3) |
| 5 | `eval/vexbench/triage_score.go` (497) | Review-event metrics: repository opens, tool reruns, follow-ups, p50/p75/p95 review time, environment answers | "Did the tool remove human work" | Yes | S/M (~200) for the event and percentiles |
| 6 | `domain/assumptions.go`, `productb/deployment/deployment.go` (774) | Typed declared assumptions (`config-trust`, `supported-targets`) with product, artifact and deployment scopes, validity and fail-closed admission | E17 typed deployment facts | By imports; digest-pinned as shipped | S–M as a design (kinds, scopes, admission); L as shipped |
| 7 | `domain/domain.go` origins, `goanalysis/provenance.go` (4 390), `evaluator/provenance.go` | The origin lattice: `CONFIGURATION`, `DATABASE`, `INTERNAL_SERVICE` are deployment-dependent and never safe; `CONSTANT` and `GENERATED` are safe; `UNKNOWN` is inconclusive | Vocabulary for a future `policy.origins` | Yes | S for the taxonomy (~15); L for the tracer |
| 8 | `evaluator/postreach.go` (329) | A negative only with the exact sink reached, a complete advisory-bound sink closure, every live site's argument traced to a configuration origin, and an admitted config-trust assumption — yielding `NO_EXPLOIT_PATH_FOUND`, never `NOT_AFFECTED` | Trust boundary | Yes | L in practice; ~50 lines as design |
| 9 | `goanalysis/configwriters.go` (313) | Declaration-bound configuration reads with explicit blockers | E17 | Yes | M; value unproven after the origin pilot was cut |

Signatures worth keeping:

```go
type DecisionVariable struct { ID, Question string; AllowedValues []string; Required bool; DerivedFrom []string }
type EnvironmentAssertion struct { ID, Variable, Value, Principal, Source, Freshness string; Timestamp time.Time; Supersedes []string }
type IntakeProposal struct { SchemaVersion string; VulnerabilityIDs, Aliases []string; Package, Version, Component, ComponentVersion, Product, ProductVersion, Release, GoVersion, Severity, Summary string; SourceHints []string; RefHint string }
type DeclaredAssumption struct { ID string; Kind DeclaredAssumptionKind; Statement, Scope, Authority, Owner, SourceRef string; ValidFrom, ReviewDate string; Targets *ProductTargetScope }
```

## Leave behind

* The control loop: `admission.go`, `falsifier.go`, `mandatory_conditions.go` (88 KB), `adversary.go`, `agent_contract.go` (99 KB), `challenge_verification.go` — sessions and gates, not measurements.
* The proof and archive stack: `certificate.go`, `unreachability_proof.go`, `observation_archive.go`, `composer.go`, `replay.go` — digest-pinned packages and sealed replays.
* The prepared-branch universe and projection hashes of `human_branches.go` and `environment_answers.go`; keep only the question and the answer record.
* The cross-method tracer: `goanalysis/provenance.go`, `configcertificate.go`, `library_input.go` (49 KB) — the origin pilot in lean (2 560 lines) already showed a bounded tracer does not pay.
* `siteconfig.go` and the intake catalog: per-repository configuration.
* `triage_agent_score.go` (46 KB): the authority aggregate; lean needs only the review-event metrics.

## Decision

Taken now: the CI workflow (#3). Next when a human answer channel is
wanted: the typed question and answer record (#1). When tickets carry typed
fields: the intake schema (#2) and the assumption contract as design (#6).
Everything else stays where it is.

Note on method: the mining agent had no shell, so file presence and sizes
come from the two working trees, and commit-to-file attribution is inferred.
