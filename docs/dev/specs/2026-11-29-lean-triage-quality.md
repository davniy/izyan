# Lean triage: quality round

Binding specification. Measured basis: VEX-Bench runs 16–17 (`docs/lean-triage.md`,
"Bench results"; case details in `docs/lean-triage-coverage.md`). Every rule is
generic: no CVE, product or vulnerability class is named in code.

## Problem

1. **A module outside the build graph is not a closure** (go-zero CVE-2022-32149,
   undecided in every run). The scan reports `level=none` for every advisory id
   and its module list (100 modules) does not contain `golang.org/x/text`:
   the module is not built. `govulncheck_unreachable` is UNVERIFIED with
   "module not loaded or not affected per govulncheck", so a deterministic
   fact closes nothing.
2. **Import-path absence is a raw substring test** (helm CVE-2021-21334,
   undecided in five of seven runs). The subject `github.com/containerd/containerd`
   occurs in every import of a sub-package such as `.../content`, so the absence
   of the module-root package can never verify, and a model that searched for
   the quoted subject `"github.com/containerd/containerd"` cannot cite that
   observation for the unquoted claim.
3. **A release outside the affected ranges closes nothing**
   (podman CVE-2025-47914 at 5ae6347: x/crypto v0.49.0, fixed v0.45.0). It is
   the commonest triage outcome in practice. `code_not_present` has no form
   for it and `vulnerable` is not rejected on it.
4. **A bracket slip at the end of a reply costs the decision** (gitleaks
   CVE-2025-22871, run 16: three replies ended `]]}` where `]}}` was needed;
   the primary was lost and a second investigator needed four minutes).
5. **Safety.** `symbol_not_live` over `all_go` cannot see call sites inside a
   module the product requires but does not vendor; its source is outside the
   snapshot.

## Requirements

### Q1. A module outside the scanned build graph proves unreachable

`checkGovulncheckFinding` for `govulncheck_unreachable` verifies, with reason
`govulncheck's build graph does not contain module <module>`, when all hold:
the scan is `ok` with no failed root; every advisory id has `level=none`; and
no module of the advisory's affected Go packages is in `scan.Modules`. When a
module is in the graph but the id has no finding, the claim stays UNVERIFIED
with today's reason. The synthesized claim (R2 of the economy spec) follows
the same rule. Nothing else changes: reachable stays UNVERIFIED, the policy
treats the verified claim as the existing `govulncheck_unreachable` form.

### Q2. Import paths are measured in quoted form and re-cited

1. **Quoted form.** For a subject that is an import path (contains `/`, no
   whitespace), `CheckAbsence` verifies only when no file of the scope
   contains the subject as a complete string literal — `"<subject>"` or
   `` `<subject>` `` — and the scan coverage is complete. Hits of the raw
   search that are not such a literal do not count. `CheckOccurrence` keeps the
   raw search (any occurrence counts, which is the conservative direction for a
   positive). The third-party guard and the absence reasons list the quoted
   hits. The canonical text of a `search` observation is unchanged.
2. **Re-citation.** In `VerifyClaims`, when the cited observations do not
   support a claim, the claim is re-cited to the lowest-id observation that
   supports it and replays; if none exists it stays UNVERIFIED with today's
   reason. A cited observation that fails to replay still fails the claim
   before any re-citation.
3. **Quoted subjects.** For `absence`/`occurrence` and `symbol_absent`/
   `symbol_present`, an observation whose subject is the claim's subject
   wrapped in double quotes supports the claim.

### Q3. A release outside the affected ranges

1. **Replacement facts.** `ModuleGraph.Replacements` (JSON `replacements`)
   maps a module path to its replacement as written after `=>`, parsed from
   `replace` directives of `go.mod` (single-line and block form) and from
   `# <old> <version> => <replacement>` lines of `vendor/modules.txt`.
2. **Claim annotation.** A verified `module_version` claim carries
   `version_status` (`affected`, `not_affected` or `unknown`, from
   `ClassifyVersion` of the installed version) and `replaced_by` (empty when
   the module is not replaced). The reason text ends with both.
3. **Release check.** New observation kind `releasecheck` with arg `module`:
   for a vendored snapshot, every non-test Go file of each advisory package of
   the module is byte-identical in `vendor/<module>` and in the installed
   release as published, materialized like the fixed release; without a
   materialized release the status is `unknown`. Canonical text
   `releasecheck <module> installed=<version> status=identical|differs|unknown`
   and one line per package. Claim check `release_code_matches` verifies on
   `identical`. The pre-measured pass adds it for an advisory module installed
   at a `not_affected` release.
4. **Policy.** `code_not_present` gains the form *release not affected*: a
   verified decisive `module_version` claim for an advisory module with
   `version_status = not_affected` and no replacement; for a vendored snapshot
   also a verified decisive `release_code_matches` for that module; and a
   verified decisive `symbol_absent` over `first_party` for every symbol the
   advisory lists for that module's packages, or, when it lists none, a
   verified decisive `absence` over `first_party` of every advisory import
   path of that module. Basis `module_version:not_affected`. The form is a
   code fact plus a version fact and is not subject to the "version fact
   alone" veto. `vulnerable` is rejected with reason
   `the installed release of <modules> is outside the advisory's affected ranges`
   when every verified decisive `module_version` claim for an advisory module
   has `version_status = not_affected` and no replacement.
5. **Prompt.** The `code_not_present` forms list the new form; the sentence
   that a version fact alone never clears a product stays and names this form
   as the one way a version closes a case; the tool reference lists
   `releasecheck`.

### Q4. A bracket slip at the end of a reply

`lenientJSON` gains a third repair: when the first JSON object of the reply
cannot be decoded and its tail consists only of closing brackets that do not
match the open bracket stack, the tail is rewritten to the closers the stack
requires. Any other malformation is unchanged: the reply is still a repair
turn.

### Q5. The build closure includes a required module's source

`checkSymbolCallSites` with scope `all_go` for `symbol_not_live`: when the
symbol is declared in a module source outside the snapshot, call sites are
counted in that module's source too (every package of the module); when the
declaring module is in the product's module graph and its source is not
available, the claim is UNVERIFIED with reason
`build closure incomplete: source of <module> unavailable`. A symbol declared
nowhere stays UNVERIFIED as today.

## Non-goals

Nested-module scoping of `first_party`; standard-library advisories (the
`stdlib` module version from the `go` directive); data-flow analysis for the
lexical false positives (podman CVE-2024-37298, k8s CVE-2024-24786); the
non-Go case (minikube CVE-2019-5736); the generated-code case (k8s
CVE-2021-3121).

## Acceptance

* `gofmt -l`, `go vet ./...`, `go test ./internal/triage/ ./cmd/izyan/` pass.
* Tests: Q1 for an absent module, a present module without findings, and a
  scan with a failed root; Q2 for a sub-package import not counting, a raw
  string import, a comment mention, re-citation from a wrong citation, from a
  quoted-subject search, and no re-citation when nothing supports; Q3 for
  replacement parsing in both files, the three version statuses, the vendored
  release check (identical, differs, unknown), the policy form with and
  without a vendored snapshot, and the rejection of `vulnerable`; Q4 for the
  `]]}` tail and for an unchanged malformation elsewhere; Q5 for a call site
  inside the module source and for a required module without source.
* One bench run in `lazy` mode and one in `off` mode by the main agent,
  compared with runs 11–12 and 15–17; false-safe stays 0.
