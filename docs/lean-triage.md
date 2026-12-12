# Lean triage

A standalone vulnerability-triage engine for Go products, implemented in
`internal/triage`. A primary model session proposes a classification from the
advisory and the snapshot. Configured fallback investigators can propose a
classification after a primary abstention.

> The model proposes a category and the observations behind it. The runtime
> recomputes exactly those observations against the supplied snapshot, re-runs each
> claim's predicate itself, and binds every verdict-bearing subject to the
> advisory. A category's forms are evaluated over every verified claim, whatever
> its role; a basis that needs supporting evidence the decisive claims do not
> supply records ` (supporting claims)`. A negative verdict needs a complete
> verified absence form, a verified quote of the blocking condition or control
> plus presence of the vulnerable code, a mapping-mismatch quote, or a fixed-
> code/release-not-affected form. The runtime annotates whether a `requires_*`
> quote matches the narrow opt-in flag gate; it never makes that annotation an
> admission rule. Any refuted or unverified
> decisive claim makes the answer `UNKNOWN`, never `NOT_AFFECTED`; a failed
> supporting claim simply does not count.
>
> A complete release-not-affected proof is a deterministic fact: after the
> answer's own verification the runtime measures it itself for every advisory
> module and replaces the category with `code_not_present` when the whole set is
> covered, no verified reachable trace exists and the model's decisive claims
> did not fail. A partial proof decides nothing and is recorded as an open
> question.

There is no per-CVE, per-CWE or per-product code. The whole measurement surface
is a handful of primitives (read, literal search, Go declaration lookup,
module-version lookup, a measured `go.mod` toolchain fact, allowlisted
reference fetch, fix comparison) over two
source sets (the snapshot and the pinned source of the affected dependency
modules), at most one call-graph scan (pre-measured in `always`, applied after
the session in `lazy`, absent in `off`), and the claim predicates below.

## Package layout

| File | Holds |
|---|---|
| `internal/triage/types.go` | the shared contract: categories, verdicts, observations, claims, advisory, module graph, config, bench |
| `internal/triage/advisory.go` | resolve CVE/GHSA/GO to a normalized `Advisory` (OSV API, alias merge, disk cache) |
| `internal/triage/modules.go` | `LoadModuleGraph`: `vendor/modules.txt` or `go.mod`, plus the root `go`/`toolchain` directives; no toolchain invocation |
| `internal/triage/entries.go` | stable advisory-entry indices and the measured ownership helpers every claim uses |
| `internal/triage/toolchain.go` | `measureToolchain`: the bound binary, ticket/caller Go release over the snapshot `go.mod` directives, the fact behind a `stdlib` entry |
| `internal/triage/distribution.go` | `scanDistribution`: the bounded lexical walk of a binary, directory or nested ZIP and E13.5's per-binary guards over `debug/buildinfo` |
| `internal/triage/modsrc.go` | where a dependency's source can be read: vendor tree, module cache, or `go mod download` into the run cache |
| `internal/triage/observe.go` | execute and replay the observation kinds, with scan coverage |
| `internal/triage/generated.go` | the `generated` measurement: generator binaries, header-matched artifacts, installed-only and fixed-only emissions |
| `internal/triage/checks.go` | the self-executed claim predicates |
| `internal/triage/verify.go` | replay cited observations, require a supporting observation, evaluate claims |
| `internal/triage/prompt.go` | the single system prompt and the case/user prompt |
| `internal/triage/session.go` | the bounded tool-call session (text JSON protocol) |
| `internal/triage/policy.go` | advisory binding, role-independent forms, the release-proof requirement/coverage definition and the deterministic category → verdict table |
| `internal/triage/report.go` | `decision.json`, `decision.md`, `vex.json` |
| `internal/triage/run.go` | `Run`: intake → sources → session → verify/repair → call graph → runtime release closure → policy → report |
| `internal/triage/llmclient.go` | self-contained OpenAI-compatible chat client with usage and one retry |
| `internal/triage/bench.go` | VEX-Bench runner and scorer |
| `cmd/izyan/triage.go` | CLI: one case and the bench |

## Source sets

* **Snapshot**: the product tree supplied by the caller at `--repo`.
* **Dependency sources**: for each affected Go package the advisory names, the
  module that provides it is resolved to a readable directory — the snapshot's
  `vendor/<module>` when vendored, else `<cache>/gomod/<module>@<version>`, else
  the global module cache, else (only with `--download-modules`) a hermetic
  `go mod download` into `<cache>/gomod`. Missing sources are reported in the
  prompt and never fail the run.

Observations over a dependency use the scope `module:<module path>` or a read
with `{"module": "<module path>", "path": "..."}`. Their canonical text carries
`mod:<module>@<version>/...`, so a replay reads the same pinned bytes.
When an advisory module is installed at an affected version and the advisory
names a fixed release, that release is materialized too (`FixedDirs`), so the
vulnerable code can be compared with the fixed code. When it is installed at a
not-affected version, the published copy of that exact installed release is
materialized (`ReleaseDirs`), so a vendored snapshot can be compared with what
the module author published. A `replace` directive is recorded separately in
`ModuleGraph.Replacements`; the replacement target is never treated as the
published release, and the selected path and version stay in `Modules`.

## Observation kinds

| Kind | Args | Result (canonical text, hashed) |
|---|---|---|
| `read` | `path`, `start`, `end`, optional `module` | `read <loc>:<start>-<end>` then numbered lines; max 240 lines; lines cut at 512 bytes; path must stay inside its source root |
| `search` | `subject`, `scope` | `search <subject> scope=<scope> hits=<n> files=<n> skipped=<m>` then `path:line: text` sorted; max 200 hits |
| `symbols` | `subject`, `scope` | `symbols <subject> scope=<scope> decls=<n> files=<n> skipped=<m>` then `path:line: text` |
| `modules` | `path` (optional) | `modules <path\|all>` then `path version status` lines; `stdlib` is never listed as an absent dependency |
| `toolchain` | none | The header is `toolchain minimum=<go directive\|none> toolchain=<directive\|binary\|ticket\|none> [go=<binary or ticket release>] status=minimum\|unknown toolchain_status=enforced\|suggested\|ticket\|binary\|none`, followed by at most one limitation line when the measurement is not exact or the distribution walk was partial: `the go directive is a lower bound; the build toolchain is not pinned in the snapshot`, `the toolchain directive is a suggestion; the build toolchain is not measured`, or `no usable Go toolchain version is recorded in go.mod`. Four sources, narrowest first: a bound `--distribution` binary or bench `metadata.distribution` path (source `binary`; a Go binary, directory or nested ZIP walked lexically under the fixed bounds), the typed `--go-version` or bench `metadata.go_version` (source `metadata`), exactly one release stated verbatim in the ticket (source `ticket`; none or several falls back), then the `go` and `toolchain` directives of the snapshot `go.mod` (source `go.mod`). A binary is excluded, with the reason recorded in `case.binaries`, when its main module is not the snapshot module or nested under it, its `vcs.revision` is set and differs from a known case commit (also an open question), its release is below the `go` directive's language minimum or is not a release, or the shipped surface is complete and its main module is no shipped root; a revision that matches binds `binding=revision`, a main-module match binds `binding=module`, and an unbound binary is `binding=none`. When at least one binary binds by revision or module, unbound binaries are excluded with `unbound; a binary bound to the snapshot contributes`; unbound binaries decide only when nothing binds. Contributing binaries must agree: disagreement falls back to the next source with the limitation `the supplied binaries disagree on the Go release: <v1>, <v2>`; when any binary was excluded or a walk bound hit, the limitation reads `k of n supplied binaries contributed; <events>`. A ticket release below the `go` directive's language minimum cannot have built the product, so it is ignored and the limitation reads `the ticket states go<V>, below the go directive minimum <M>`. A measured binary release replaces the directive field with `toolchain=binary go=<V>`, uses `toolchain_status=binary`, carries no limitation when every supplied binary contributed, and is the single fact read by `module_version stdlib` and the policy's synthesized stdlib requirement; a ticket release keeps `toolchain=ticket go=<V>`. `case.go_version` and `case.go_version_source` record the release used and its source; `case.binaries` records every binary found with `{member, go_version, main, revision, sha256, binding, error}` and `case.go_version_conflict` records `binary=<v> <source>=<v>` when the ticket or metadata named another release. Observation execution and replay read the root snapshot `go.mod` and invoke no toolchain |
| `fetch` | `url` | `fetch <url> bytes=<n> sha256=<h>` then body text; only advisory reference URLs; cached |
| `fixcheck` | `module` | `fixcheck <module> installed=<v> fixed=<F> status=identical\|differs\|unknown` then one line per vulnerable package: `identical (N files)` or `differs (<changed files>)` |
| `releasecheck` | `module` | `releasecheck <module> installed=<v> status=identical\|differs\|unknown` then one line per advisory package: `identical (N files)`, `differs (<changed files>)` or the unknown reason. Compares `vendor/<module>` with the published release at the installed version; a missing published copy, an unreadable file or an unvendored snapshot is `unknown` |
| `generated` | `dependency` | `generated dependency=<D> binaries=<names> artifacts=<n> prefix_lines=<k> fixed_lines=<m> status=pre_fix\|fixed\|unknown` then up to five sorted `  <artifact>:<line>: <prefix line>` witness lines. `D` must be a vendored package whose source imports a non-importable `plugin/` or `internal/` advisory package and which first-party code imports. The artifact set is the non-vendor, non-test Go files whose comment before `package` carries `Code generated by <binary>` for a first-party `package main` directory importing `D`. `prefix` lines are string-literal lines (≥8 chars, containing `(`, `{` or `return`) that the installed generator package emits and the fixed release does not; `fixed` lines are the reverse. An artifact with a prefix line and no fixed line is `pre_fix`; a fixed line with complete comparison is `fixed`; missing artifacts, fixed source or complete coverage is `unknown` |
| `govulncheck` | `modules` (advisory Go packages, informational) | `govulncheck status=ok db=… db_modified=… tool=… go=… patterns=… [roots_failed=…] modules=<n>` then one line per advisory OSV id: `level=module\|package\|symbol\|none` with module, fixed version, package; symbol level adds up to three `trace:` lines from the vulnerable symbol to the first-party entry, except for a package-wide record, which adds `record=package-level` and a `note:` line instead of traces | 

Scopes: `first_party` = `*.go` outside `vendor/` and `testdata/`, no tests;
`all_go` = every `*.go` in the snapshot, vendor and tests included; `vendor` =
`vendor/**/*.go`; `repo` = every file; `module:<path>` = non-test `*.go` of that
dependency's source.

When the root module has a main package, `first_party` narrows to the L2
shipped closure: a `main` clause in any non-test, non-vendor, non-testdata file
makes its directory a root regardless of build tags, a nested `go.mod` ends the
root module at that boundary, and the closure follows non-test imports that
resolve to root-module directories (`vendor`, `testdata`, tests and nested
modules never ship). The measurement is incomplete when a file, directory,
package clause or import edge cannot be read or parsed, the root `go.mod` is
missing, malformed or has an empty module line, a directory mixes package
clauses, or a symlink or special file is skipped; an incomplete or rootless
measurement leaves `first_party` unrestricted and the case shapes as
`library_or_unknown`. Discovery reads each file's package clause with
`parser.PackageClauseOnly` and the closure's imports with `parser.ImportsOnly`;
`first_party` is restricted exactly when `Complete && len(Roots) > 0`.
Positives are measured on the narrow closure, while negatives keep the whole
build closure: `all_go` and `vendor` are unchanged.

`Result` is the canonical text and `Hash` = sha256(Result). Replay recomputes the
text and compares the hash byte-for-byte. A scan reports how many files it could
not read or parse; a `skipped > 0` scan never verifies an absence.

Symbols match by declared name; `T.M` matches only a method `M` on receiver
type `T`. A bare name never matches a qualified subject.

## Claim checks

| Check | Verified when | Refuted / UNVERIFIED when |
|---|---|---|
| `symbol_present` / `symbol_absent` | ≥1 / 0 declarations of `subject` in `scope` | the opposite |
| `occurrence` / `absence` | ≥1 / 0 literal occurrences in `scope`; for an advisory symbol in `first_party` only files importing an advisory import path count (the package path and its children only when the advisory lists no import paths). For an import-path subject (contains `/`, no whitespace) only the complete quoted literal — `"<path>"` or the backtick spelling — counts, on a complete scan | the opposite |
| `module_version` | `want == "absent"` and the module is absent, or the selected version equals `want`; a verified claim also carries `version_status` (`affected`, `not_affected` or `unknown`, from the selected advisory entry's ranges) and `replaced_by` (empty when there is no replacement). For the advisory `stdlib` entry the subject is `stdlib`: the fact is the `toolchain` observation (no arguments). When the observation carries the ticket's exact release (`toolchain=ticket go=<V>`), the scoped entry's ranges classify it directly and `want:"not_affected"` or `want:"affected"` can verify; a verified `not_affected` reason ends with `; the release is the one the ticket states`. Without one, only `want:"not_affected"` can verify, when the enforced `go` language minimum is at or above every fixed release of the scoped entry under Go's own version ordering (`go 1.26` is below the release `1.26.0`); a `toolchain` directive, an exact Go release want, or an `affected` want is UNVERIFIED with the applicable limitation because the toolchain that built the product is not measured. `stdlib` is never an absent module. A package path the stdlib entry lists (for example `net`) is never an ordinary module subject either: `want:"absent"` is REFUTED and every other want is UNVERIFIED; only subject `stdlib` measures the standard library | otherwise |
| `fixed_code_present` | every non-test Go file of each advisory package of `subject` (a module) is byte-identical in the installed and the fixed release — the comparison unit is the package because a fix lands in a callee, not in the listed entry point | any file differs; unknown when nothing could be compared |
| `release_code_matches` | `subject` is a module; every non-test Go file of each advisory package of that module is byte-identical between `vendor/<module>` and the published release at the installed version. The comparison is complete only when every advisory package was compared on both sides; a missing published copy, an unreadable file or an unvendored snapshot is unknown | any file differs |
| `generated_code` | `subject` is a vendored wrapper package `D`; the re-executed `generated` measurement is `pre_fix`, the `transitive_import` of `D` verifies, and the first-party `occurrence` of `D` verifies. The verified claim records the module that owns the matched generator package | `fixed` refutes; `unknown`, a missing source or an absent first-party use is UNVERIFIED. It never supports a negative category |
| `govulncheck_reachable` | subject is an OSV id of the advisory; a symbol-level finding of a record that names symbols has a first-party non-test entry frame | REFUTED when symbol-level findings exist without a first-party entry, or when there is no symbol-level finding. UNVERIFIED when every matching record is package-wide (it names no symbols, so govulncheck counts every function of the module) or when the scan did not finish (`failed`/`timeout`/`unavailable`) |
| `govulncheck_unreachable` | subject is an OSV id of the advisory; the module was scanned and the deepest level over all findings is module or package, or — on an `ok` scan with no failed root — every advisory id is `level=none` and no module providing an advisory package is in the scan module list (`govulncheck's build graph does not contain module <module>`) | REFUTED when a first-party symbol-level finding exists. UNVERIFIED when symbol-level findings exist only for vendor or test entries, when the module was not loaded or not affected, for a plugin-only advisory whose installed source is a code generator or is unavailable (a readable ordinary plugin package is evaluated normally), when the level is inconclusive, when the scan did not finish, or when any scan root failed (`govulncheck did not scan: <roots>`) |
| `quote` | `quote` appears verbatim in the current bytes of file `subject` | absent |
| `precondition_not_used` | subject is the callable token exactly as the advisory spells it (identifier or `pkg.Sym`) and is not one of the advisory's own names; `quote` is a verbatim whitespace-normalised contiguous span of `want` (`summary`/`details`; empty reads both) containing the token; the token's last segment has exactly one `func` declaration in the source of a present advisory entry's module (for `pkg.Sym`, the declaring package's basename equals the qualifier) and stamps that entry; the exact token is absent from `first_party` on a complete scan; the existing `symbol_not_live` of the last segment over `all_go` verifies | the quote is absent or lacks the token, the declaration is missing, ambiguous, not a `func` or in the wrong package, the token occurs in `first_party`, or the callable is live (REFUTED); an unreadable advisory module source, an incomplete scan or an incomplete call graph (UNVERIFIED) |
| `symbol_live` / `symbol_not_live` | `symbol_live`: ≥1 call site of `subject` inside the package that declares it (scope `module:<path>` or `vendor`); `symbol_not_live`: 0 call sites anywhere in the whole build closure (scope `all_go`), including the declaring module's own source when the product requires it without vendoring — declarations and comments excluded. Each selector and method value is classified on its own: `T.M` is live only for a receiver of type `T`; a selector is not live only when its receiver identifier is bound, at the selector, to a struct with no embedded field that the hit file declares, in the package the advisory names for the symbol (the one import path it lists for it), where that package declares the receiver exactly once, in files that were all read, with an alias chain that ends there and an underlying structure that embeds nothing — or that declares the method itself in a file the toolchain includes under every platform; every other receiver (a variable, a parameter, an index, a call result, a field, an import, a type declared elsewhere, an interface, a struct that embeds something, a name declared under build constraints in two ways) stays live so it is never absence; a required module whose source is unavailable makes the negative UNVERIFIED (`build closure incomplete: source of <module> unavailable`) | the opposite |
| `transitive_import` | a dependency the product uses imports an advisory import path (exact; the package path and its children only when the advisory lists no import paths), directly or through one more vendored dependency | no such import |
| `other` | never | never |

A claim is `VERIFIED` only when **both** gates pass:

1. every cited observation exists and replays to the recorded hash, and at
   least one cited, replayed observation *is* the measurement the check needs —
   a `search`/`symbols` call with the claim's subject and scope, a `modules`
   call for the claim's module, or a `read` of the claim's file whose result
   contains the quote;
2. the predicate, re-executed by the runtime over the declared scope, holds
   with complete coverage.

When the cited observations replay but none measures the claim, the verifier
re-cites the claim to the lowest-id observation that supports it and replays
that; a citation that does not replay still fails the claim before any
re-citation. A quoted subject (the claim subject wrapped in double quotes)
supports an `absence`/`occurrence` or `symbol_absent`/`symbol_present` claim.
The canonical text of a search observation never changes; only the predicate
counts the quoted form.

Three predicates carry the weight of Go dependency triage:

* `symbol_live` / `symbol_not_live` — does the library's own code call the
  vulnerable symbol? When the library never calls it and the product never
  names it, the symbol is unreachable; when the library calls it from the API
  the product uses, the product reaches it without naming it.
* import-scoped `occurrence` — a generic name such as `Decode` counts only in
  files that import the vulnerable package.
* `transitive_import` — a vendored dependency that imports the vulnerable
  package is a reachability path when first-party code uses that dependency.

## Policy

Every claim a form counts must be `VERIFIED`, whatever its role: a verified
supporting claim satisfies a form exactly like a decisive one, and its basis
entry carries the literal suffix ` (supporting claims)` when the decisive claims
alone would not. The veto is unchanged: a refuted or unverified decisive claim —
including a claim with an unset role — makes the answer `UNKNOWN`, while a
failed supporting claim is ignored; the one exception is a tool-limited
govulncheck claim classified as unmeasured, below. No category is accepted on
zero verified evidence; the runtime's synthesized release proof supplies its own
verified claims.

An UNVERIFIED decisive `govulncheck_reachable`/`govulncheck_unreachable` claim is
*unmeasured* only when the tool obtained no complete relevant measurement and
produced no contradiction: a generator, a partial scan, an unavailable or
failed scan, a package-level record, vendor/test-only entry points, a module
outside the scan graph, or inconclusive findings. Invalid evidence — a
foreign subject, a wrong entry, a failed replay, a missing citation, an unknown
check — still rejects, and a REFUTED claim always rejects. An unmeasured claim
never completes a form; it is recorded under `policy.unmeasured` and stops
rejecting only when the category has an independently verified complete form
covering the same source closure. On an unvendored checkout `all_go` scans the
checkout alone, so the checkout-only `lexical:import_absence_all_go` cannot
waive a tool limit; on a vendored snapshot it can.

Two runtime closures measure the facts they need themselves, add no model turn,
and publish `policy.closed` plus the model's category under
`policy.model_category`. They synthesize the per-entry facts — a
`module_version` absent or at the installed spelling, an `absence` of every
closure path over `all_go`, a `fixed_code_present`, and the stdlib toolchain
requirements — through the same observation, citation and verification plumbing
as the release closure, reuse the model's verified claim of the same check and
subject instead of duplicating it, and append the verified synthesized claims
with runtime ids so the decision shows what the runtime measured.
`module_not_in_build` closes `code_not_present` when every entry's module is
verified absent and every closure path is verified absent over `all_go` (a
`stdlib` entry by its complete toolchain proof: the release outside every
affected range plus first-party symbol absence).
`fixed_code_present+module_version` closes `code_not_present` when every present
entry's advisory packages were compared complete and byte-identical with the
fixed release and a verified present `module_version` names the same owner; it
supersedes a verified `govulncheck_reachable` (recorded under
`policy.superseded`). A REFUTED or non-tool-limit UNVERIFIED decisive claim, a
verified `govulncheck_reachable` trace (for the absent closure), a verified
`generated_code` positive, or a present generator entry keeps the closures off.
Absent entries in the fixed-code closure must meet the absent-module condition.
A closure that does not fire records `policy.closures` with its name and the
first unmet condition (`entry <i> (<package>): module present`,
`entry <i>: advisory paths compared <n> of <m>`,
`verified govulncheck_reachable without complete fixed-code proof`); the list is
empty when a closure fired.

A third runtime pass completes the category the model proposed, after the two
closures and before the release proof: it synthesizes the facts that category
admits and the snapshot measures — a `module_version` for the entries the
model's verified route claims name (else every present entry) and for `stdlib`
with the measured toolchain, a `fixed_code_present` for every present entry's
module, and an `absence <path> all_go`, `symbol_absent <sym> first_party` or
`symbol_not_live <sym> all_go` only for a subject the model already claimed
under that check. The authoring condition is the cost cap and the false-safe
guard: the runtime never introduces a reachability subject the model did not
raise, it refuses a `symbol_not_live` synthesis for a generator entry or when a
first-party file that imports `reflect` carries the symbol's last segment as a
quoted string, and a refuted decisive model claim stops the pass while a
non-tool-limit unverified one stops it unless the pass synthesizes the same
check, subject and scope. A decisive UNVERIFIED model claim replaced this way
is dropped from the evidence, the synthesized fact stands in for it, and the
model claim is recorded under `policy.synthesized` as `replaced by rt-<n>`; a
stand-in the product refutes, or a synthesis the pass cannot measure, still
rejects. The E12 per-entry conditions apply unchanged: a generator entry
or a verified `generated_code` positive keeps the fixed-code comparison off.
Synthesized claims go through the same observation, citation
and verification plumbing as the closures, are reused when the model's verified
claim already states the same check, subject and scope, and join the evidence
with runtime ids; a refuted one is dropped but stays in the record. When the
re-judged category becomes accepted the pass publishes `policy.closed="completed"`,
the unchanged category under `policy.model_category`, a
`[runtime] completed by measurement` summary prefix, and `policy.synthesized`
with every attempted claim's id, check, subject, scope, status, `used` flag and
reason; a claim measuring a fact no accepted form used stays listed with
`used=false`.

Verdict-bearing subjects must be tied to the advisory: named by it (a symbol, an
import path, a package, or their last segments, child or parent packages), or
measured inside the affected module's source — a symbol the advisory text does
not list but that is declared there, or a sub-package directory that exists
there. The measured binding is role-specific: a bound identifier can only be a
symbol, a bound path can only be an import. An unbound supporting claim is
ignored; an unbound decisive claim is a rejection with its reason.
An import path with an `internal` or `plugin` segment cannot be imported by a
product, so a first-party absence of it proves nothing; a closure-wide absence
(`all_go`, `vendor` or `repo`) does, because no file of the snapshot — the
dependency's own vendored source included — imports it. Importability is
checked before any binding. A relative sub-package name is accepted for an
absence only: when the shorter string never occurs, the full path cannot occur
either. A dotted name without a slash is a symbol and never stands in for an
import path. Every advisory-name comparison strips one pair of surrounding
double quotes or backticks (and trims), so a subject claimed in its quoted
import spelling binds the same path; a precise entry still admits only its
exact package and import paths, so a quoted child path is rejected.

Every normalized Go affected entry has a stable, zero-based index in advisory
order. Assembly folds entries that name the same package path into one entry at
the position of its first constituent: their intervals, versions, symbols and
import paths are unioned in record order, and the `Source` id survives only
when every constituent shares it; an entry with no `Package` (import paths
only) has no identity to fold on and stays separate. The verifier records the
entry a claim's package, import path or symbol matched (`Claim.Entry`,
runtime-only; `-1` when none or ambiguous); the model never supplies an index.
An entry the product does not contain — no package or
import path of it is the product's own module or lies under it or resolves to a
selected module, and the graph has a measured module selection — is not a
candidate at all: claim stamping drops it, so a
subject two advisory entries name but the product contains once stamps the
present entry. Several present candidates leave `Claim.Entry` at `-1` and the
claim keeps the full present-owner list (runtime-only); such an ambiguous claim
is a fact about every one of those entries, so a negative closes all of them.
A `stdlib` entry is always present, and a nil or selection-less graph proves
nothing absent, so every entry stays present there.

A `vulnerable` form pairs the reachability claims with a `module_version` claim
for every entry the routes name: the union of the routes' owner sets must be
non-empty, must not contain `-1`, and must not span several measured route
owners; every entry in it needs a verified present `module_version` that is
`affected` or `unknown`, unreplaced, and carries the route's measured owner
module (when no route measured one, each entry's own eligible version
suffices). A mixed set is rejected with
`vulnerable needs the module version and the reachability from one advisory entry; mixed: <entries>`
or, for several measured owners,
`vulnerable needs the module version and the reachability from one advisory owner; mixed: <owners>`.
When some route claim names no entry, the answer is accepted if exactly one
present entry has a verified, present, bound, unreplaced `module_version` that
is `affected` or `unknown` and every route that does name an entry names that
one under an eligible owner; two or more eligible present entries keep the
mixed-entry rejection.
`code_not_present` and `code_not_reachable` must close **every** Go entry by its
own claims; when some close and another stays open the reason is exactly
`<category> closes entry <i> (<package>) but not entry <j> (<package>)`. An
entry the product does not contain needs no claims: it counts as closed with
the form label `module_not_in_build`, and the release requirements skip it
instead of leaving it uncovered. A shared CVE id or symbol name alone supplies
no coverage. A graph negative normally requires the finding's own OSV record
to be the entry's exact `Source` or the advisory's primary record. The single
build scan can use a Go OSV finding for a GitHub entry whose equivalent scope
it verifies with the Go CNA. Every package and import path in each entry must
still lie in the measured module or package. The
outside-build-graph rule owns an entry only when every package and import path
it names is absent from the scanned inventory (a stdlib entry or an entry with
no package is never inferred absent). Form (a) of `code_not_reachable` covers
an entry through the import paths it lists, or its package path when it lists
none: an entry that lists import paths places the vulnerable code in them, so
its module path alone names no package to prove absent. The lexical
`code_not_present` form
closes each entry path only through a measured `absence` of that exact path; a
`module_version` with `want:"absent"` is a companion fact of the form and never
stands in for the path measurement, so an absent module no longer closes a path
whose own absence was not measured. A `stdlib` entry never closes through an
absent module: the standard library and the packages it names are not selected
modules, so only the enforced `go` minimum or measured code evidence closes it.
The advisory-wide form is also a complete negative when the per-entry forms
close no present entry: if every package and import path of every present entry
has its own verified `absence` over `all_go` (the exact path set the wide form
uses; a non-importable path never counts), all present entries close with
`lexical:import_absence_all_go`, marked ` (checkout only)` on an unvendored
checkout, while an absent entry keeps `module_not_in_build`. For
`code_not_present` the same complete path set also needs a verified absent
`module_version` of an advisory module (`lexical:import_absence_all_go`) or a
package-scope `symbol_absent` (`lexical:import_absence+symbol_absence`). A
listed path that is present has no verified absence, so the answer keeps the
partial or missing-path rejection; and when some present entry closes through
its own claims, the per-entry basis and the
`<category> closes entry <i> (<package>) but not entry <j> (<package>)` reason
stand unchanged. A refuted or unverified decisive claim still vetoes the whole
answer, wide form included. A rejected `code_not_present` or
`code_not_reachable` answer also reports its unmeasured obligations as
`policy.obligations`: for every present entry left open after the per-entry
loop and the advisory-wide fallback, the paths no verified `absence` of that
exact subject covers (with the symbols the record attributes to each path, or
the entry's symbols when the record predates `path_symbols`) and the entry's
symbols no verified `symbol_absent`, `absence` or `symbol_not_live` covers. An
absence claim (`absence` or `symbol_absent`) matches an advisory symbol by its
last dot segment as well as its full name — an identifier absent everywhere
implies the receiver-qualified symbol absent — and an `all_go` absence
satisfies the first-party half of the entry forms; presence, occurrence and
`symbol_live` keep the `isSymbolSubject` rule. When every listed path is
already verified absent, the rendered instruction asks only for
`symbol_absent` over `first_party` or `all_go`: the package has no declaration
in the closure, so `symbol_not_live` can only return UNVERIFIED. An accepted
answer and an absent (`module_not_in_build`) entry report none. The
continuation turn carries the rendered lines from
`PolicyResult.ObligationInstructions` to the model, so the next answer measures
the named paths and symbols instead of abstaining.
Runtime-synthesized requirements carry
their entry and are re-verified against it; a shared observation may support
several entry-specific claims, but each claim needs its own obligation and id.
Symbol ownership is package identity: a symbol measured in `M/unrelated` never
owns an entry for `M/vulnerable`, a first-party `symbol_present` needs an entry
that lists the symbol, and an unlocatable hit stays unbound. A `vulnerable`
positive needs, for every entry its routes name, a present `module_version`
that is `affected` or `unknown` by itself and carries the same measured owner
(module or stdlib) as the route; a `not_affected` version, the affected version
of another entry, or the affected version of a different module of the same
entry cannot carry it.

The CVE's OSV record can list `related` advisories; their Go affected entries are
merged into the advisory, because a CVE often covers more Go modules than the
primary record names. A package path named by several records — or several
times in one record — is still one entry; its `Source` names the contributing
record only when all of them agree.

| Category | Required verified claims (any role) |
|---|---|
| `vulnerable` | `module_version` of an advisory module when the advisory names Go packages, with no verified `fixed_code_present` for that module, **and** one of: an `occurrence`/`symbol_present` of an advisory symbol in `first_party` (counted only in files importing an advisory import path); `symbol_live` inside the dependency plus an `occurrence` in `first_party` of an importable advisory import path; `transitive_import` plus the `occurrence` in `first_party` of that same dependency; or `generated_code(D)` plus `transitive_import(D)`, the `occurrence` in `first_party` of `D`, and an affected `module_version` of the module that owns the matched generator package — when a decisive `generated_code` is offered, an incomplete or mismatched quartet is rejected instead of falling back to the transitive form. A verified `govulncheck_reachable` corroborates and is listed in `Basis`; a verified `govulncheck_unreachable` (with no reachable) rejects. Rejected with `the installed release of <modules> is outside the advisory's affected ranges` when every verified `module_version` claim for an advisory module has `version_status=not_affected` and an empty `replaced_by`; an unknown, affected or replaced applicable claim prevents only that veto and does not prove vulnerable |
| `code_not_present` | either a measured `absence` of **every** advisory import/package path over `all_go`/`vendor`/`repo` plus an absent `module_version` or a `symbol_absent` over `first_party` or the same broad scope (the absent module is a companion fact only, never a substitute for a path's measurement; a `stdlib` entry never uses it); or `fixed_code_present` plus `module_version` for that module — the installed pseudo-version already carries the fix; or the *release not affected* form: a verified present `module_version` for an advisory module with `version_status=not_affected` and empty `replaced_by`, plus a verified `release_code_matches` for that same module when the snapshot is vendored, plus, unless that release match verifies, a verified `symbol_absent` over `first_party` for every symbol the advisory lists for the module's packages, or — when it lists none — a verified `absence` over `first_party` of every advisory import path of that module (the package path when an entry lists none). A verified release match on a vendored snapshot is the code proof and waives the first-party absence. Basis `module_version:not_affected`. Each listed symbol or path needs its own claim; a parent, sibling or empty set never satisfies the form. The runtime closures add two bases: `module_not_in_build` (every advisory entry's module verified absent and every closure path verified absent over `all_go`; a `stdlib` entry by its complete toolchain proof) and `fixed_code_present+module_version` (every present entry's advisory packages compared complete and byte-identical with the fixed release, a verified present `module_version` for the same owner, and absent entries meeting the `module_not_in_build` condition); both are `NOT_AFFECTED`, measure their own facts, record `policy.closed` and `policy.model_category`, and name the first unmet condition under `policy.closures` when they do not fire |
| `code_not_reachable` | `govulncheck_unreachable` **or** one of: on any measured module graph, `absence` of every advisory package path and import path over `all_go` (nothing in the scanned closure imports any of them; a subset, parent or shorthand is rejected with the missing paths named; on an unvendored checkout the scan covers the checkout only and the basis records ` (checkout only)`); `absence` of an advisory import path over `first_party`/`all_go` (a non-importable `internal/`/`plugin/` path only over `all_go`) plus `absence`/`symbol_absent` of an advisory symbol over `first_party` or `all_go`; `symbol_not_live` over `all_go` plus `absence`/`symbol_absent` of that symbol over `first_party` or `all_go`. When `first_party` is the measured shipped closure, the `import_absence`+`symbol_absence` form needs the import absence over `all_go`; a first-party-only import absence is rejected with `first_party is the shipped closure; a negative needs the all_go import absence or the all_go symbol_not_live half`, and the `symbol_not_live`+`symbol_absence` form is unchanged. Rejected when a verified `govulncheck_reachable` exists and the advisory names the vulnerable symbols: a package-level record makes govulncheck count every function of the module, so its trace says nothing about the bug and does not veto |
| `requires_configuration`, `requires_dependency`, `requires_environment` | a verified decisive quote of the blocking condition or control from a first-party or non-vendor, non-test file plus `occurrence`/`symbol_present` of advisory-named code, or `transitive_import` plus the first-party use of that dependency. When any `govulncheck_reachable` claim is verified, the decisive quote must carry `control_on_path=true`: an off-path control is rejected with `govulncheck finds a reachable vulnerable symbol (<finding ids>) and no quoted control is measured on that path; answer vulnerable and name the control as an open question`. The model judges whether the quoted condition actually blocks the exploit. The runtime annotates whether it matches the narrow opt-in flag gate (literal `Bool`/`BoolP` false-default registration or `GetBool` of the same literal key in a depth-zero reaching `if`) as `gate_verified`; the annotation is reported and never read by the policy. `requires_configuration` also accepts the second basis `precondition_not_used`: a verified decisive `precondition_not_used` claim plus a verified decisive `symbol_present`/`occurrence` of the vulnerable code over `module:<path>` or `vendor` bound to the same advisory entry. It closes that entry only (with several present entries the partial-entry reason names the open entry and obligations name only it) and, when complete, is exempt from the `control_on_path` rejection; the `quote+presence` gate form keeps it. |
| `compiler_protected`, `runtime_protected`, `perimeter_protected`, `mitigating_control_protected` | a verified `quote` of the control from a first-party or non-vendor, non-test file plus `occurrence`/`symbol_present` of advisory-named code, or `transitive_import` plus the first-party use of that dependency. The same `control_on_path` rule applies when a `govulncheck_reachable` claim is verified. |
| `false_positive` | `quote` from a first-party file |
| `uncertain` | always `UNKNOWN` |

Global rules: any refuted or unverified decisive claim → `UNKNOWN`; a negative
resting only on `module_version` → `UNKNOWN`; no qualifying claim → `UNKNOWN`.
A form met only through verified supporting claims is accepted, and every basis
entry it supplies records the literal suffix ` (supporting claims)`; a failed
supporting claim neither counts nor vetoes. Claims are never relabelled and the
decisive counters count only decisive claims.
The *release not affected* form is a complete-coverage rule per advisory
entry: each entry's module must be an unreplaced selected module whose installed
release that entry's own ranges exclude, with `module_version` at the installed
version, a `release_code_matches` when vendored, and — unless that release match
verifies — first-party absence of every listed symbol (or of every listed import
path, using the package when an entry lists none). A `stdlib` entry is closed by
the enforced `go` language minimum at or above every fixed release of the
entry; it needs the first-party code evidence but never a
`release_code_matches` (`stdlib` is not in `vendor/`, and a search for the
pseudo-module name is not code evidence). A `toolchain` directive is a
suggestion and never establishes the stdlib version. A verified release match on a
vendored snapshot is the code proof and waives the first-party absence; on an
unvendored snapshot, or without a verified match, the absence stays required. A
single affected, unknown, unresolved or replaced module leaves the set
uncovered. After the answer's own verification — including repair,
call-graph continuation and fallbacks — the runtime synthesizes the missing
measurements, verifies them, and replaces the category with `code_not_present`
when the whole set is covered, no verified `govulncheck_reachable` exists, and no
decisive claim failed. An already accepted answer is complete: the proof adds
nothing to it. Coverage uses the same eligible claim set as `decide`:
a prose-only prerequisite fact supplies no release requirement. The replacement
is published only when the policy accepted the release form on that evidence,
with the basis the policy computed — `module_version:not_affected`, or that
entry with ` (supporting claims)` when the form rests on supporting evidence.
No basis is ever prepended to a verdict another form carried, and a
model-authored complete release proof keeps exactly its original claims. A
partial proof publishes nothing and adds one open question naming the uncovered
entries or paths; when no entry qualified, the open question names the first
unmet requirement per entry (`module_version`, `release_code_matches`,
`symbol_absent` or `absence`). An advisory path that resolves to no selected
module stays an uncovered obligation even when a sibling path in the same entry
resolves. An entry whose every path lies outside the product's own module and
resolves to no selected module is not an obligation at all: the product does not
contain it, so it never keeps the release form open.

A measured build selection is a precondition of the release form for both the
model-authored and the runtime proof. The module loader reads
`go.mod`/`vendor/modules.txt` and does not measure an active workspace's
selection or replacements. When the snapshot root contains a `go.work` file, or
`GOWORK` names a file (`off` and `auto` name none), `module_version` and
`release_code_matches` verify as `UNVERIFIED` with
`go.work present: the build's module selection is not measured`. The model's
release proof therefore fails on the same evidence, and the runtime closure is
skipped with an open question saying why.
A known limit of the quoted-form absence: `CheckAbsence` counts the canonical
quoted import spelling, so an escaped spelling in an interpreted string can
evade it. Runtime form (a) is admissible on any measured module graph; on an
unvendored checkout the `all_go` scan covers only the checkout, not selected
dependency source, and the basis entry records ` (checkout only)`. A nil graph
rejects the form.
The release-not-affected form is not subject to that version-only veto: it
pairs the version with a code fact — a verified byte-identical release on a
vendored snapshot, or, without that match, first-party absence of every listed
symbol or advisory import path. A version without that code evidence still
fails. A nil module graph is not "known unvendored": the form never fires
without the measured graph.
The verifier refutes a first-party import absence — decisive or supporting —
when a vendored third-party package imports the vulnerable package and
first-party code uses that package: the claim carries both file locations and a
decisive claim makes the answer `UNKNOWN` with a fact a human can check. The
prompt's negative rows carry the same condition: no first-party govulncheck
trace to the advisory and no first-party import chain into the advisory's
package (a vendored or module dependency importing it counts). A
rejected proposal keeps the model's category in the report with
`policy.accepted=false` and the reasons.

### Gate quotes and `gate_verified`

For `requires_configuration`, `requires_dependency` and `requires_environment`
admission is the historical rule: a verified decisive quote from a first-party
or non-vendor, non-test file plus verified presence of the vulnerable code
(an `occurrence`/`symbol_present` bound to the advisory, or the
`transitive_import` pair). Basis is `lexical:quote+presence`; the supporting-
evidence suffix applies as for other forms. The runtime verifies that the
quoted text exists and that the vulnerable code is present. Whether the quoted
condition is the exploit's blocking gate is the model's judgment, shown to the
human through the annotation below.

The runtime separately classifies whether the quote matches a narrow opt-in
flag gate and records `GateVerified` (`gate_verified`) on the claim. The policy
never reads it. The narrow rule is:

* a `Bool("key", …, false, …)` or `BoolP("key", …, false, …)` registration
  whose first argument is a string literal and whose default argument is the
  literal `false` at its positional slot (the second argument for `Bool`, the
  third for `BoolP`), or
* the condition of an `if` statement (never a `switch` or `case`) in a
  depth-zero reaching function, whose condition expression contains a call to
  `GetBool` with that same string literal as its only argument.

Every registration of that exact literal key in first-party non-test code must
have the literal `false` default: one `true` or non-literal default anywhere in
that tree makes the key ambiguous. Registrations in vendor or test files do not
count. The condition must be false when the key reads false. The gate is
verified when every depth-zero reaching function of every advisory target and
every vendored dependency route that reaches the advisory paths has all of its
reaching calls inside the then-branch of such an `if`. Caller frames are never
part of the annotation.

The claim reason ends with `; runtime: opt-in flag gate verified` or
`; runtime: quote verified; the gate is not machine-verified`. When an
accepted `requires_*` verdict rests on a quote, `decision.md`'s Measurement
section reports `gate_verified: true|false` (true if any verified quote claim
matched the narrow rule). The evidence table shows the reason suffix.

Known limits of the annotation: a functional condition (`err != nil`, a
non-empty list, an address, a string comparison) can be quoted and admitted as
the model's gate even though it is not a narrow opt-in flag; a key reused
across unrelated configurations with the same default cannot be told apart;
named flag keys are not resolved; caller frames are not verified. The
registration API is recognised by the callable's name only (`Bool`/`BoolP`).
A reaching call beyond the 512-byte line clip is also invisible in the prompt
preview even though it is present in the canonical read.

The absence of an advisory prerequisite token (R1) is a fact for the model and
the report. It carries no verdict and is never relabelled: a claim about an R1
token that the advisory's structured data does not name (package paths, import
paths, symbols) keeps its submitted role, counts for no negative form, and its
refutation or failure neither counts nor vetoes. The third-party guard does not
apply the parent-package check to such a fact. A child path of an advisory
package is an admissible absence subject only for a module-level entry that
names neither symbols nor import paths. An entry with symbols or import paths
admits only its exact package and import paths: no parent-of-listed shortcut,
no relative child, and no source-bound slash-containing subject (a qualified
symbol such as `P/child.Run` is never an import subject). Module-level entries
keep the parent, child and source-layout binding.

The four `*_protected` categories and `false_positive` keep the generic quote
rule. The prompt tells the investigator to read the `Reaching sites` group
before answering `vulnerable`, and to quote a control the product applies at a
reaching site with the matching `*_protected` category; it does not advertise
that those categories accept an arbitrary quote.

### Advisory preconditions and `precondition_not_used`

A second `requires_configuration` basis covers an advisory that itself states
a callable precondition. The decisive claim is one `precondition_not_used`
claim: `subject` is the token exactly as the advisory spells it (an identifier
or `pkg.Sym`), `quote` is the advisory sentence, and `want` optionally names
`summary` or `details` (empty reads both). Verification is runtime-owned and
ordered: the quote must be a verbatim whitespace-normalised contiguous span of
that field containing the exact token, and the token must not be one of the
advisory's own names (a vulnerable symbol, package name or import-path
segment: those are the code the record already identifies, not the callable it
says is required); the token's last segment must have
exactly one `func` declaration in the source of a present advisory entry's
module (for `pkg.Sym`, the declaring package's basename must equal the
qualifier) and the declaring module must provide exactly one present entry,
which is stamped as the claim's entry; the exact token spelling must be absent
from `first_party` on a complete scan; and the last segment must not be
referenced anywhere in `all_go` outside its own `func` declaration and comment
lines. Any remaining whole-identifier reference, including a wrapper, alias or
function value, refuses with `advisory precondition token <token> is referenced
in the build closure (<path>:<line>); a wrapper, alias or function value may
use it`; a scan that cannot complete refuses with `cannot prove advisory
precondition <token> unused: call-graph/source coverage is incomplete`. An
advisory quote that states the opposite of a precondition — `unaffected`, `not
affected`, `not vulnerable`, `not impacted`, `no impact`, `are safe`, `is
safe`, `mitigat`, `migrate`, `instead of`, `upgrade to`, `switch to`, `replaced
by` or `deprecated`, matched case-insensitively on the whitespace-normalised
quote — refuses with `advisory quote for <token> does not state a supported
causal precondition`. A token that is not one callable in
an advisory-named dependency refuses with `precondition token <token> is not a
uniquely resolved callable in an advisory-named dependency`. The claim cites
the model's own `search`/`symbols` observation of the token; the quote is never
model-authored evidence, and no observation kind is added. The policy pairs
the verified claim with a verified decisive `symbol_present`/`occurrence` of
the vulnerable code over `module:<path>` or `vendor` bound to the same entry.
The pair closes that entry only: another present entry needs its own complete
form, otherwise the answer is rejected with the partial-entry reason and
`policy.obligations` for the open entry alone. A verified composite claim
without that presence half closes nothing; the ordinary `quote+presence` form
then judges the answer and keeps the `control_on_path` veto. A complete pair is
a different proof from a quoted product gate, so it skips that rejection; a
product-local gate such as `if h3ok {` has no advisory callable precondition
and stays under the existing quote rule.

### Control quotes and `control_on_path`

Every verified `quote` claim of a `*_protected` or `requires_*` answer carries
`ControlOnPath` (`control_on_path`, always present in the claim JSON, including
`false`). The runtime builds the reaching analysis once per verification,
independently of prompt truncation, and re-measures the annotation on every
replay: a decoded value never survives. The annotation is true only when the
quote's matched span lies inside the cited first-party read **and** inside the
physical declaration extent of a reaching function, a `proven` caller frame, or
a first-party function that builds one of the reaching call's arguments. The
extent is the declaration's `FuncDecl.Pos` through `FuncDecl.End`, not its
lines: prose after the closing brace on the same line is off the declaration
and is `false`. A name-only caller frame (context), an unrelated declaration in
the same file, a matched occurrence outside the read window, a vendor or test
file, a non-Go file and a missing source are `false`; the whole file, a search
hit and the first textual occurrence in the file are never enough. The
annotation is location evidence: when the answer also carries a verified
`govulncheck_reachable` claim, a control category is rejected unless a decisive
quote is measured on the path, so an off-path control cannot close a reachable
symbol. Without such a trace the policy does not read the annotation, and
whether the quoted control blocks this vulnerability stays the investigator's
judgment. `decision.md`'s Measurement
section lists each verified control quote as
`<claim id> (<subject>) = true|false`.

## Pre-measured observations

Before the session the runtime runs the first pass an analyst would run and
hands the results to the model as ordinary citable observations (`pre-N`):
the installed version of each advisory module, the first-party and
whole-snapshot occurrences of each advisory import path, and for each advisory
symbol its declarations, its call sites inside the dependency, and its
first-party occurrences. An advisory with a `stdlib` entry seeds one
`toolchain {}` observation at the head of lexical work (after the eager
govulncheck observation, when one exists); it does not seed `modules stdlib`,
fetch standard-library source or treat `stdlib` as an absent dependency. An affected advisory module also gets a `fixcheck`;
a module installed at a `not_affected` release gets a `releasecheck`, even
when the published copy is unavailable, so the model sees why the code half of
the release-not-affected form cannot close. The lexical pass runs in every
scan mode; only `always` also adds the call-graph scan as `pre-1`. The model
cites the observations directly or re-measures. The pass adds no scan: a
missing `releasecheck` copy is an `unknown` observation, never a new download
or a new govulncheck execution. The seed list is capped for the prompt; the
runtime release closure is not. It builds the proof from every advisory entry
and executes any measurement the caps or the model left out, recording it under
a fresh `rt-N` id in the same observation map.

Two seeded classes exist for the configuration gate.

**Prerequisite searches.** Every whole backticked token of the advisory
`summary` and `details` that is an import path or dotted identifier (letters,
digits, `_`, `.`, `/`, `-`; at least one `.` or `/`) becomes two ordinary
`search` observations, `first_party` then `all_go`. The advisory's own package
paths and anything starting with `CVE-`, `GHSA-` or `GO-` are excluded; the
first six distinct tokens are kept in order of appearance. The searches are
emitted immediately after the first `modules` observation, before its
`fixcheck`/`releasecheck` comparison; when no module observation exists they
open the lexical work. They are ordinary observations and replay exactly like
a session search.

**Control searches.** From the same `summary` and `details`, outside backtick
spans, the pass extracts the Go-looking identifiers the prose names: tokens of
letters, digits, `_` and internal dots that either contain a dot between
identifier characters (`tls.Config`, `tls.VersionTLS12`) or have two uppercase
humps (`MinVersion`, `GetBool`; the initial capital counts as a hump, and a
lowercase-leading `getBoolValue` has two later capitals). Advisory ids
(`CVE-`, `GHSA-`, `GO-`), the advisory's package and import paths, its symbols
and the already-searched symbol spellings are excluded, as are backtick spans.
An id or a slash-containing path spelling is consumed whole before tokenizing,
so the domain of an excluded path and the prefix of an id never leak a
fragment; a decimal version is never an identifier. A package-qualified
spelling of an advisory symbol (`pkg.Run` for a listed `Run`) is the same name
the symbol seeds already measure only when the symbol and the plausible
package name (the package/import-path basename) are listed by the **same**
advisory entry; otherwise it is a separate control, so a genuine `tls.Config`
survives beside a `Config` symbol in another entry. Duplicates are dropped,
the order of appearance is kept and at most six tokens are searched. Each
token
becomes one ordinary `search <token> first_party`, emitted after the
prerequisite pairs and before the comparisons and bulk seeds, deduplicated
against any identical subject and scope. When at least one control search has
first-party hits, the `## Reaching sites` group ends with one
`control candidate: <token> at <path>:<line>` line per hit token, using the
first sorted witness; a zero-hit or vendor-only token produces no line. The
citable search block itself stays in `## Pre-measured observations` exactly
once. A control candidate nominates a question; it never establishes a
mitigation.

**Reaching sites.** The runtime parses first-party non-test source once and
finds every function whose body calls a package the advisory names: a selector
on the file's binding for an exact advisory import path, or for a package
inside the module of a vendored package that imports one. Package names are
resolved from the imported package clause, not guessed from the path; a
dot/blank import or a shadowed base is skipped. The reads are seeded in a
separate `## Reaching sites` group before `## Pre-measured observations`: at
most three reaching functions ordered by file and first call, emitted first,
then the unique one-hop builders of their arguments in root/call/argument
order, then their caller frames breadth-first to depth two, at most six
distinct reads and at most four builder reads, deduplicated by declaration.
A read starts at `max(declaration line, first qualifying call line - 25)` and
ends at `min(function end, start + 79)`, inclusive, so one read is at most 80
lines; a builder read starts at its declaration and follows the same 80-line
bound. A caller frame found only by the invoked name (`name(`) is labelled
context, never a bound call edge. No reaching function means no read.

Each selected reaching read carries the arguments of its reaching calls, one
header line per argument: `arg <position>: <text> <- <call|field|literal|
unknown> <description>`, grouped under `call at line <N>:` when the function
makes more than one qualifying call. The trace is syntactic and local to the
function: a plain identifier resolves to its most recent assignment in the
same lexical scope, with the right-hand side resolved before the write and
parallel assignments paired positionally; block shadowing is respected. A
range value inherits the origin of a known range expression, an index is not
its value, and a bare parameter is unknown. A selector on a parameter or a
typed local is a field; it is marked `config` only when the resolved final
field of a first-party struct carries a `yaml`, `json` or `mapstructure` tag,
and the tag is never taken as proof of who writes the value. Direct, assigned
and composite literals are literal; a direct or assigned first-party
invocation is a call. An origin is definite only when every path agrees: a
value written on only one branch is unknown, a `switch` without a `default`
merges its cases with the no-match path, and a case reached by `fallthrough`
sees the previous case's assignments or `unknown` when the tag path and the
fallthrough path disagree. A `break` before a case's textual end adds the
switch-exit path conservatively: the names the case writes are unknown unless
every path agrees. A loop that may run zero times keeps the pre-loop value only
when it agrees with the body's result, and a nested range assigns its targets
before the outer loop compares iterations. Writes to an existing range target
are replacements, like an ordinary assignment, so they do not keep a
configuration attribution. A call inside a loop sees the first entry and the
previous iteration; a value the loop changes between them is unknown, and an
early `break`, `continue`, `goto` or `return` makes every name the loop touches
unknown. A position with a `goto` is not traced syntactically at all. A
selector whose root value was overwritten, mutated or escaped is unknown:
after `cfg.Field = requestValue` the argument is not a configuration source. A
tagged field is configuration-sourced only when the current root supports the
attribution — an intact parameter, receiver, parameter alias or anchored field
chain — so after `cfg = requestConfig` `cfg.Field` is a field of a reassigned
value, not configuration. A struct tag is a field description, never a current
value origin. Unresolved selectors and calls are unknown too. For an argument
built by a unique proven first-party function or method, the plan also emits
the ordinary numbered read of that declaration,
with the header `arg <position> built by <function> at <path>:<line>`. The
builder is resolved by declaration and call-site receiver: a name-only match,
a same-spelled method on another receiver, a shadowed local or a dependency
call seeds nothing, and a builder that calls a second builder is not
followed. An argument still has its origin when its builder read did not fit
the budget. The argument headers and the control footer are display context:
they never change the canonical read bytes, its `args` or its hash.

**Generated code.** When the advisory names a non-importable `plugin/` or
`internal/` path, a vendored package `D` directly imports that path, and
first-party code imports exactly `D`, the pass seeds one `generated`
observation per sorted distinct `D`, followed by the companion
`search <D> first_party` seed (deduplicated against an equivalent search). A
generator constructed through another package of its module, or a two-hop
wrapper chain, is not a trigger. The measurement re-executes eligibility: it
derives every binary name from the last directory element of first-party
`package main` files that import `D` (the repository root's basename at the
root), matches `Code generated by <binary>` in a comment before `package` in
non-vendor, non-test Go files, and compares the string-literal lines the
installed and fixed generator packages emit. A prefix line in an artifact with
no fixed line is `pre_fix`; a fixed line with complete comparison is `fixed`;
missing artifacts, missing fixed source or incomplete coverage is `unknown`.
The observation is positive-only: `fixed` and `unknown` never clear a product,
and a decisive `generated_code` is refused in every negative category.

The two groups have independent presentation budgets: one reaching read may
use 4 KiB and the whole group 16 KiB, while an ordinary pre-measured result
keeps 1536 bytes and the whole ordinary section 28 KiB. A seeded reaching
read records the first qualifying call's byte span with the observation: a
call line longer than the 512-byte line clip is shown as a window that first
reserves the call span (leading context is added only from the room the span
leaves), and the returned window (not the raw line) counts toward the read's
byte cap. The recorded span is serialized, so the same observation replays
the same canonical text and hash after a JSON round trip; the read's
`path`/`start`/`end` arguments are unchanged. A reaching read's argument or
builder headers share its 4 KiB with the body, and the reaching call's own
line is reserved before any header space: a long header is cut so the call
stays visible. In the reaching group the heading, the introduction, every
header and body, the control footer, the separators and the omission notice
share the 16 KiB. The footer is bounded by whole lines before the read
windows are allocated; when it cannot fit it drops lines and says
`... footer truncated (section cap)`, and it stays the last content of the
group, even when the group holds no read. An overflow in one group does not
consume the other's allowance. The prompt cuts are presentation-only: they
never change the measured observation text or its hash.

## govulncheck

The call-graph measurement for Go cases. `--govulncheck-mode` selects when its
cost is paid:

- `off` never starts a scan. `Env.GovulncheckScan` stays nil, a
  `govulncheck_*` claim is UNVERIFIED with `govulncheck scan is unavailable`,
  and a model tool call gets the same error. The bench keeps its workers.
- `lazy` (the default, and the empty value) runs no scan before the session.
  After the primary session has returned and its verification and repair turns
  are done, one scan runs for every answer while at least the scan minimum
  (30 s) remains before the case deadline. The purpose follows the pre-scan
  policy result. An answer the policy did not accept gets a **deciding scan**
  with the normal scan budget; when the re-verified answer is still not
  accepted the session gets at most one call-graph continuation turn. An
  answer the policy accepted, in any category, gets a **best-effort scan**:
  at most 30 s waiting for a scan slot and at most two minutes of scanning,
  both inside the case deadline. A completed best-effort scan is applied as
  the `gov-1` observation and the same final answer is verified again, so it
  can corroborate the accepted answer or trigger the existing symbol-gated
  veto. A best-effort scan never spends the continuation and never writes a
  failure record: a failed, partial or interrupted corroboration leaves the
  accepted answer and its verified evidence standing, records the `gov-1`
  status as a warning, and a veto travels through the normal `UNKNOWN` path to
  the second investigators with the measurement.
- `always` is the old path: the scan runs before the session and its
  observation is pre-measured as `pre-1`. Only this mode clamps bench workers
  to the scan slots.

A scan in lazy mode covers the same snapshot and cache as an eager one. A
cached measurement is an immutable `<cache>/govulncheck/<sha256>.stream`
named by the SHA-256 of its bytes plus one atomic `<key>.scan.json` entry
that carries that digest, the patterns and the failed roots. An entry is
trusted only when its stream exists and hashes to the named digest; two
executions with identical bytes share the stream and keep the coverage of
their own execution in separate entries, so a stream can never be read with
another run's coverage. The verifier replays by re-parsing the stream and
never re-runs the tool; a cited observation still has to match a real
measurement byte for byte. A model tool request, a replay and a fallback read
only the cache; none of them schedules a scan — only the scheduler's own
lookups treat a miss as a reason to execute. A non-`ok` lazy scan is always
recorded as a `gov-1: <status>` warning on the decision; the primary model
sees that status only when the answer stayed unaccepted and the deciding
scan's call-graph continuation runs, which carries the full observation. A
best-effort scan's status is warning-only and never reopens the accepted
answer's session. The failed measurement supplies no evidence.

A stream that ends with a decode error is `failed` (`malformed govulncheck
output`): it is never written to the cache, and a cached one is logged,
invalidated by the scheduler and measured again. The old `<key>.json`
stream with its `.meta.json`, and failure records without the `stream-v2`
layout, are not measurements: the scheduler removes them and measures again.
An unreadable or invalid entry is a replay error, never failed text; graph
text supports a claim only when its first line is the `govulncheck
status=ok` header. Replay never deletes or schedules.

Two cases of one snapshot pay for one scan: callers with the same final cache
key share one flight and one cache write. The first caller executes and
publishes its result; later callers wait for that result or for their own
context end, and a waiter that times out returns its own timeout result
without touching the owner's result, the flight entry or the disk. A success
is replayed from the owner's raw stream even when a waiter uses another cache
directory.

A terminal execution failure of a **deciding** scan is remembered only when
the scanner process was started and ended by its own phase timeout or failure
(including a root phase that failed or timed out after the full pattern
failed). A best-effort corroboration scan never writes this record: its
timeout or failure must not suppress a later deciding scan of the same key. A
success stream always outranks a stored record. The record writes
`<cache>/govulncheck/<key>.failed.json` (layout `stream-v2`) with the status,
reason and write time.
A later scan with the same key returns that status with the reason
prefixed `cached: ` and does not run while the record is younger than 24
hours; at 24 hours or later the record is deleted and the scan runs. A
missing or malformed record suppresses nothing. `unavailable`, a partial
success, an intermediate full-pattern failure followed by successful roots,
and a cache write error are never recorded, and a successful scan clears an
obsolete record. A scan that never started — the slot wait ran out, the
process could not be started, a joined waiter was cancelled — reports
`govulncheck did not start: <why>` and writes no record. Only the scan's own
phase budget produces a record: when the caller's context ends first the
status is `timeout` with `govulncheck did not finish: cancelled`, nothing is
written, and joined waiters get the same uncached result. A root-phase
failure is recorded only when at least one root scanner started and the
phase was not cancelled.

An incomplete best-effort scan is never published: when the full pattern
fails and at least one enumerated root succeeds while another fails, the
result is `status=failed reason=govulncheck did not scan: <roots>` and
nothing is cached. A scan with failed roots is not evidence in either graph
direction: `govulncheck_reachable` is UNVERIFIED with that reason, exactly as
`govulncheck_unreachable` is. A complete `ok` measurement is shared by every
caller; when a best-effort owner ends without one, a deciding waiter starts
a successor deciding flight under its own budget and the other deciding
waiters join it, while a best-effort waiter accepts the owner's result and
never starts a successor. The slot of the best-effort `./...` attempt is
released as soon as that process is reaped, before root discovery; root
enumeration stops at the case deadline or at the corroboration cap. A
best-effort scan cut by its own cap reports
`corroboration budget exhausted` even when the case deadline ends during
process or pipe cleanup; `govulncheck did not finish: cancelled` is reserved
for a case deadline or cancellation that ended the scan first.

The key also includes the database's last modification time, read from
`<db>/index/db.json` (the `modified` field, RFC 3339): one lookup per process
and effective database URL (empty means `https://vuln.go.dev`; a trailing
slash is ignored), with a ten-second budget, and a miss is memoized like a
success. A missing, unreadable or invalid metadata leaves the five-part key —
repository, build tags, database URL, Go and tool versions — unchanged and
never fails or delays the scan past the case deadline. When readable, the
modification time is appended to the digest, so a changed database invalidates
successes and failure records alike. A local `file://` mirror is read under
the same budget; its `index/db.json` may be a symlink to a regular file, it
is opened nonblocking and the opened descriptor must be regular.

Invocation: `govulncheck -json [-db <url>] [-tags <tags>] <patterns>` with
`GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux`, `-mod=vendor` + `GOPROXY=off` on
a vendored snapshot and `-mod=mod` otherwise, a private build cache deleted
afterwards. Patterns: `./...`; when that fails to load, every top-level
directory with Go files (minus vendor/test/testdata/hack/docs) is scanned on
its own and the successful streams are merged — a root that fails is reported
as `roots_failed`, a root that matches no package of the module is skipped.
A root phase cut by its budget or by the case deadline is a `timeout`, never a
partial success; with any failed root `govulncheck_unreachable` is UNVERIFIED.
Before the first scan of a snapshot the tool and Go versions are probed once
per process (`govulncheck -version -db <db>`); later cases of that snapshot do
not probe. The probe is shared but runs under its own bounded context,
independent of any caller, with the scanner's process-group cancellation, and
publishes a miss on failure so no memo entry blocks a case.

Timing and memory on the bench snapshots: echo 5 s, podman 11 s / 2.9 GiB, k8s
50 s / 7.4 GiB per scan; cilium, moby and the non-vendored rancher exceed
9 GiB and are killed by the watchdog.

Reading: a module-level finding means the module is in the build; a
package-level finding means the package is imported but no listed symbol is
called; a symbol-level finding carries the call trace from the vulnerable
symbol to the entry frame — first-party, vendored or a test. A record that
names no symbol (a package-wide record) makes govulncheck count every function
of the module as vulnerable: its symbol-level finding renders with
`record=package-level`, carries no trace, verifies no `govulncheck_reachable`
claim and synthesizes none, while a module- or package-level finding of that
record still proves unreachable. The runtime synthesizes the matching
`govulncheck_*` claim for every advisory id (never reachable for a
package-wide record). The policy applies it asymmetrically, as the
measurements demand: an unreachable scan decides `code_not_reachable` (5 of 5
correct in the bench) and rejects a lexical `vulnerable`; a reachable trace
only corroborates `vulnerable` — a
call path is not exploitability, and 8 of the bench's 23 non-exploitable
cases carry one (a fixed pseudo-version, a gated feature, a client wrapper
of a daemon bug). `fixcheck` stays: govulncheck takes its ranges from the
same database and cannot see a fix inside a pseudo-version. When the tool is
unavailable, fails, exceeds the memory budget, or finds nothing for the
advisory ids, the claims are UNVERIFIED with the reason and the case is
decided by the lexical forms; the report's `Basis` line says which
measurement carried it.

The generator exclusion is not a path test alone. It needs every listed
advisory import path to be non-importable with an exact `plugin` segment and
the installed source of the first such package to look like a code generator:
one non-test Go file imports `go/format`, `go/printer`, `text/template`, or
both `go/ast` and `go/token`, or the file carries a `Code generated by` line.
An unavailable or uninspectable source keeps the exclusion; readable ordinary
source releases it, and the call-graph claims are then evaluated like any
other advisory's.

Resources: every scan runs under `GOMEMLIMIT` (default 4 GiB) with `GOGC=50`
in its own process group, and a watchdog kills the group when its resident
set exceeds one and a half times the limit — the soft limit alone let a
cilium scan reach 10 GiB. The number of scans running at once is bounded by a
16 GiB budget divided by the limit (4 GiB → 4, 6 GiB → 2); in `always` mode
the bench clamps its workers to that count. A scan may use a third of the
case deadline per phase, so the model keeps its share; the lazy step only
starts when at least the minimum remains. A best-effort scan gets at most 30 s
to acquire a slot and one shared two-minute process budget for its `./...`
attempt and root fallback, both capped by the case deadline; the `./...`
attempt holds one slot, released as soon as it is reaped before root
discovery, and the fallback then runs in parallel like a deciding scan, each
root process taking its own slot. A scan cut by the case deadline or
by its budget is killed as a whole process group, so a child holding an
output pipe cannot keep its slot. A watchdog `ps` sample is bound by the
scan context and a two-second cap, and the watchdog rechecks that the
scanner still runs before killing its group; it reports a memory kill only
when the group kill was delivered.

Timing: `timing.scan_ms` is the eager pre-measurement in `always`, the one
lazy `RunGovulncheck` call in `lazy`, and zero when no scan ran. The primary
session's `timing.model_ms` ends before the lazy scan: the scan and its
continuation are not charged to the model session. The control-check turn is a
model call, not a scan, and its time is added to `timing.model_ms`.

## Continuations and the second investigator

After verification the runtime may continue the session once per kind: an
evidence repair when a decisive claim failed (the turn names each claim, the
runtime's reason, and an existing observation that already measured it; it
also carries the answer's unmeasured obligations and, for a generator veto,
the generator limit), a commit turn when the answer is `uncertain` or rejected
with nothing to repair (it carries the answer's unmeasured obligations when
the policy listed any), and — in lazy mode, for a deciding scan — one
call-graph turn when the answer is still not accepted. A best-effort scan
never triggers this turn. The
call-graph turn carries the full `gov-1` observation
and states the rules: a verified `govulncheck_unreachable` alone decides
`code_not_reachable`; a verified `govulncheck_reachable` only corroborates
`vulnerable` and never replaces lexical evidence; a `record=package-level`
line is not reachability evidence. The system prompt's govulncheck description
states the generator limit: a generator's output is invisible to
govulncheck, so `govulncheck_unreachable` returns UNVERIFIED on generated
vulnerable code and cannot carry a negative; the lexical forms decide. The
system prompt's decision table states the four accepted shapes with their exact
scopes, the negative-row completeness condition and the citation rule.
There is no second call-graph turn. A
failed continuation keeps the previous answer and is recorded as a warning,
shown on the report card; a non-`ok` lazy scan records its status there too.
The commit turn keeps the unmeasured-obligations prefix and the verified
precondition hint ahead of one selected row. It names the first complete
decision-table shape the verified claims satisfy, in the order
`code_not_present` > `code_not_reachable` > `requires_configuration` >
`vulnerable`. The row carries the verified claims' check, subject and scope,
plus a version claim's `want`; when none is complete, the turn asks for
`uncertain` with the policy's first reason as the missing fact. The
evidence-repair instruction is unchanged.

A control-check turn challenges an accepted `vulnerable` answer when the
pre-measured seeds carry a measured signal: a first-party hit of a control
identifier extracted from the advisory prose, or a reaching-call argument
traced to a proven first-party builder or a config-tagged configuration field.
The turn is
`{"control_check":{"hits":["<token> at <path>:<line>"],"args":["arg <position>: … <- …"],"instruction":"…"}}`;
`hits` and `args` are ordered and encode a missing side as `[]`, and the
instruction names the tokens, locations, arguments and sources and asks for a
complete final answer with the matching `requires_*` or `*_protected` category
and a quote of the construction or the configuration load. It runs after the
lazy scan and any call-graph turn have settled which primary answer survived,
and before the release closure judges the replacement. Exactly one completion
is attempted: a tool request, malformed or invalid reply, provider failure,
exhausted budget or interrupted verification keeps the previous verified
answer and records `control-check continuation failed: <reason>` as a warning.
A valid replacement is verified like any final answer and may publish a
mitigation or a rejected (`UNKNOWN`) answer with its failed decisive claim. When
an accepted `vulnerable` answer still stands after the release closure, the
decision records `control candidates were not addressed: <tokens/locations>`
as an open question. A case without a signal gets no turn, and the second
investigators never run this challenge.

The case deadline publishes `UNKNOWN` only when no accepted answer exists. An
answer the policy accepted is complete once its claims are verified; when the
deadline passes during that last verification pass the verdict stands and the
overrun is recorded as a warning. Runs 14 and 15 lost an accepted, correct
answer on rancher CVE-2025-58181 to the earlier rule that discarded it.

When the result is still `UNKNOWN` and fallback models are configured, every
second investigator runs the same session from scratch under the same policy
and in parallel. A primary session failure also allows this step within the
case deadline. A verified fallback verdict preserves the primary failure as a
warning. An unresolved fallback preserves the primary failure in `error`.
The result stays `UNKNOWN` when none of the investigators is accepted. When
exactly one distinct verdict is accepted — even from investigators with
different negative categories — the first accepted answer in configuration
order is published, as before; the report keeps every investigator's outcome,
model, summary and claims. When two accepted investigators disagree on the
verdict (`EXPLOITABLE` against `NOT_AFFECTED`), no answer is published: the
decision keeps the primary's unaccepted evidence and model, stays `UNKNOWN`,
and records
`accepted fallback investigators disagree: <index>:<model> (<category>), <index>:<model> (<category>)`
in its open questions, in configuration order with zero-based indices. Each
accepted investigator's verified claims and their observation citations are
kept under that investigator in `fallbacks` and shown under its own heading on
the card. Reordering the investigators cannot change the conflict outcome; the
fallback mechanism stays a generic second opinion — no model-specific code.

## Session protocol

One system message; one user message with the case, the product facts, the
dependency sources, the advisory and the tool reference. Each assistant turn is
one JSON object — a tool call `{"tool":..., "args":{...}, "why":...}` or the
final answer `{"final":{"category":..., "confidence":..., "summary":...,
"claims":[...], "open_questions":[...]}}` — never both. Tool results come back
as `{"observation":{...}}` user messages. The first JSON object of a reply is
the action; anything after it (an imagined observation, a second draft) and any
`<think>` block is ignored.

Budgets: 24 tool calls, 40 model calls, 10 minutes per case, 2 repair turns.
A reply whose first JSON object ends with closing brackets that do not match
the open bracket stack has only that tail rewritten to the closers the stack
requires before decoding (for example `]]}` to `]}}`); any other malformation
still spends a repair turn. When a budget is about to run out the runtime asks
once for the final answer; a run that still fails to produce one is `UNKNOWN`
with `error` set, never a negative.

## Output

`decision.json` (schema `lean-triage/v1`): case, verdict, category, summary,
claims with per-claim status and reason, policy result, model, usage, advisory;
`warning` for non-fatal problems, `timing` for the case time split between the
scan, the model session and the second investigators. `fallbacks` records every
second investigator's model, category, accepted flag, verdict, reasons, error,
summary, verified claims and the `rt-*` observations those claims cite, in
configuration order; a conflicting investigator's evidence never joins
`claims`. `runtime_observations`
(omitted when empty) carries the full id, kind, args, result and hash of every
runtime-synthesized `rt-*` observation cited by the claims, so the published
proof is reproducible from the artifacts rather than only from the transcript.

`decision.md`: one card for a human — verdict, category, why, action, error and
warning lines, evidence table, open questions, measurement with the time split.

`vex.json`: OpenVEX statement — `affected`, `not_affected` with a justification,
or `under_investigation`.

`transcript.jsonl`: the session turns (user prompt, tool results, model replies)
so a reader can see what the model was shown and what it answered.

## CLI

```bash
izyan triage --cve CVE-2023-48795 --repo /path/to/snapshot --commit <sha> --out /tmp/out \
  --llm-env .env --model Qwen/Qwen3.8-27B --download-modules
# quote a whitespace-separated identifier list; a comma list needs no quoting
izyan triage --cve "CVE-2026-33997 GO-2026-0001" --repo /path/to/snapshot --out /tmp/out
izyan triage bench --tasks <vex_bench.jsonl> --repos-dir <repos> --out /tmp/bench \
  --workers 6 --llm-env .env --model Qwen/Qwen3.8-27B --download-modules [--case <glob>]
```

`--llm-env` loads a dotenv file (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_BUILD_MODEL`,
`LLM_TIMEOUT_SEC`, `LLM_MAX_TOKENS`); otherwise the same variables are read
from the environment. `--download-modules` lets the run fetch the affected
modules' source into `<out>/cache/gomod` when it is not cached.

For OpenCode Go, set `LLM_BASE_URL=https://opencode.ai/inference/go/openai/v1`
and supply the API key as `LLM_API_KEY`. Izyan sends the session header with
a separate identifier for each investigator and reviewer conversation. The
client honors the standard proxy environment variables.

`--cve`, `--repo`, and `--out` identify the case. `--cve` accepts one or more
CVE/GHSA/GO identifiers separated by commas or Unicode whitespace; quote a
whitespace-separated list. The loader tries them in input order, advances on a
404 only, and stops at the first record that resolves; any other lookup error
fails the case. `case.identifiers` records the request in order, `case.cve`
keeps the first identifier for single-id readers and VEX fields, and
`advisory.id` names the record that resolved. `--ticket` supplies optional
plain-text context to the model; exactly one release it states verbatim
(`go1.N.P`, `go v1.N.P`, `Go 1.N.P`, `golang 1.N.P`, `go_version: 1.N.P`)
becomes the toolchain fact and is recorded with `go_version_source: ticket`.
`--go-version` states the release Go version (`1.N.P`) when the caller knows
it; it outranks the ticket and `go.mod` and is recorded with
`go_version_source: metadata`. `--distribution <path>` supplies the binary the
distribution ships: a Go binary, a directory, or a ZIP (nested ZIPs included;
a path, never a URL). The walk is lexical and bounded (depth 6, 50 000
members, 8 GiB total, 1 GiB per leaf member); a nested archive is entered
regardless of its own size and counted toward the total, while Java archives
(`.jar`, `.war`, `.ear`, `.apk`, `.aab`) are counted but not entered and are
reported once as `distribution skip: java archive not entered <member>`.
`CAFEBABE` is accepted as a Mach-O fat binary only when `nfat_arch` is in
1–32; `.class` members and class bodies are skipped silently. Every ELF, PE
or Mach-O leaf is probed with `debug/buildinfo`, and `case.binaries` records
each binary with its binding and digest. A contributing binary outranks
`--go-version`, the
ticket, and `go.mod`, and a different stated release is recorded in
`case.go_version_conflict`; a missing path is an error. `--commit` records the
caller-provided revision in `decision.json`. The caller is responsible for supplying the
corresponding snapshot at `--repo`.

`--reasoning-effort <value>` (default empty) sets the gateway-specific reasoning
level for every model call — the primary and each `--fallback-model`. The flag
is exported as `LLM_REASONING_EFFORT` right after the flags are parsed, before
the dotenv file loads, so the flag wins over `--llm-env` and the file wins over
an unset variable. The value is trimmed but not validated: the engine sends it
as the top-level `reasoning_effort` string on `POST <base>/chat/completions`,
the shape this gateway honours; the opencode model `reasoningEffort` and the
LiteLLM `extraBody.extra_body.reasoning_effort` shapes are silently ignored by
it. An empty value sends no field and keeps the gateway default. An unsupported
level fails at the gateway with its own HTTP 400 message, and a 400 is not
retried.

`--govulncheck-mode off|lazy|always` (default `lazy`) selects when the
call graph runs; an unknown value is a flag error. `--govulncheck-bin`,
`--govulncheck-db` (`file://` for a local mirror),
`--govulncheck-tags` (build tags for the scan; podman needs
`containers_image_openpgp` to drop a cgo dependency), `--govulncheck-timeout`
(default 5m per phase), `--govulncheck-mem-limit` (GOMEMLIMIT, default 4GiB)
and `--govulncheck-max-concurrent` (0 = derived, -1 = unbounded) configure
the call-graph measurement.

For a single build, run `izyan triage` with `--govulncheck-target ./cmd/app`
and the build's `--govulncheck-tags`. This path calls govulncheck directly
without an LLM. Keep the report and cache outside the snapshot. The profile
uses Linux, the scanner host's Go architecture and disabled CGO. The report
records the root package, tags, measured Go version and source fingerprint.
A build recommendation requires the scanner to complete on that exact root
and the existing policy to verify evidence for every affected entry. A failed
root leaves the result open. The JSON report records the recommendation in
`build_verdict`. The product VEX status is `under_investigation`.

For a CVE with one Go OSV and one GitHub affected entry, the build scan can
apply a finding from the Go record to both entries. The Go CNA must confirm
the exact package, affected range and routines of the Go record in the scan.
The GitHub record must name the same package and range and reference the Go
record and the same fix. If a record is unavailable or scope differs, each
entry still requires its own evidence. The report cites the CNA and fix.
When normalization has folded both entries under the same module, the scan
rechecks the original records. The Go record must cover the entire merged
entry and the GitHub summary must identify the exact affected import path.

Use `izyan triage --govulncheck-matrix profiles.json` to record one snapshot
recommendation for a declared set of builds. The file is a JSON list of
profiles, for example

```json
[
  {"target": "./cmd/app", "goos": "linux", "goarch": "amd64", "tags": "production"},
  {"target": "./cmd/app", "goos": "linux", "goarch": "arm", "goarm": "7", "tags": "production"}
]
```

Use `module_dir` to select a nested Go module relative to the snapshot.
Targets are relative to that module. A profile may use `./...` to cover the
whole module. The scanner must then report every root package returned by
`go list` for the same profile. All profiles share the snapshot fingerprint,
including profiles that measure different modules.

The scoped policy uses the measured module inventory to identify transitive
modules missing from `go.mod`. For a whole-module profile, a complete package
inventory can verify absence of an exact affected import. This requires
verified canonical advisory coverage for that import and no advisory finding.

Use the Go toolchain on `PATH` that matches the snapshot. All profiles use
disabled CGO. ARM profiles require `goarm` of `5`, `6`, or `7`. Every profile
gets its own source scan and cache key. The report records `snapshot_verdict`
as `NOT_AFFECTED` when all profiles verify negative coverage with the same
snapshot fingerprint and Go version. A reachable, inconclusive or failed
profile keeps the aggregate `UNKNOWN`. The report lists each result. The
caller supplies the build inventory. Profile scans run serially by default
and share the case timeout. Use `--govulncheck-max-concurrent` to run multiple
profiles at once. Product VEX stays `under_investigation`.

For an analyst-supplied argument prerequisite, use `--argument-check file.json`
with a single `--govulncheck-target`. The request identifies an exact advisory
package and symbol, a zero-based `argument_index`, and the `slice_of_struct`
shape. Type analysis reuses the supported Go build environment. The report
records direct call argument types and possible indirect references. The result
describes the measured calls. Dynamic dispatch through reflection and other
build profiles require their own evidence. The product VEX remains under
investigation.

A single vendored target can use `--download-modules` for a mixed standard
library and dependency advisory. Triage measures the local Go release and checks
that `go list` reports the exact affected standard-library packages. Each
dependency entry still requires the complete fixed-code comparison. A complete
proof can decide the measured build before the call-graph scan. Cases with an
incomplete proof continue to the usual scan.

## Bench

An optional `metadata.build_profiles` list declares the snapshot scope of a
task using the same profile format as `--govulncheck-matrix`. The benchmark
scores a snapshot verdict only when the commit, advisory identifiers and
every profile match the task and the measurements verify the declared scope.
`metadata.go_version` can pin the expected Go version for that matrix. The
summary identifies runs with declared matrices. Product VEX keeps its own
status.

`bench` runs each task through `Run` (no ground truth in the input), then scores:
binary accuracy, decided rate, safe clear rate, exploitability recall,
false-safe, false-positive, abstain, failed, category accuracy. Snapshots are
resolved as `<repos-dir>/<owner>/<repo>/<commit>`; a missing snapshot is
`failed`, never safe. `--case` accepts a glob or substring over `task_id`. A
task's `cve_id` accepts the same comma- or whitespace-separated identifier
list as `--cve`, and an empty list is a load error naming the line. A case is
reused on rerun only when its three artifacts exist, carry the same ordered
identifier list and commit, and have no error; a report written before
`identifiers` existed is compared by the tokens of its recorded `cve`. Every
log line of a case carries its task id in brackets, so parallel cases stay
distinguishable in one stream.

## Bench results (VEX-Bench, 30 Go cases: 7 exploitable / 23 not)

Runs with Qwen/Qwen3.8-27B as the primary and two second investigators (a Qwen
repeat and DeepSeek-V4.1-Flash), one pass each:

| Run | Rules | Decided | Correct | False-safe | False positive | Abstain | Failed | Exploitable recall | Safe clear | Wall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 7 | primary only, before fix presence | 20/30 | 15 | 0 | 5 | 10 | 0 | 4/7 | 11/23 | 7 min |
| 9 | + two second investigators | 25/30 | 21 | 0 | 4 | 5 | 0 | 7/7 | 14/23 | 38 min |
| 11 | + fix presence (package comparison), exact import scoping | 25/30 | 22 | 0 | 3 | 5 | 0 | 6/7 | 16/23 | 24 min |
| 12 | same rules, repeat | 24/30 | 22 | 0 | 2 | 6 | 0 | 7/7 | 15/23 | 30 min |
| 13 | + govulncheck, symmetric (a reachable trace decides `vulnerable`) | 21/30 | 13 | 0 | 8 | 5 | 4 | 5/7 | 8/23 | 37 min |
| 14 | + govulncheck, asymmetric (reachable corroborates, unreachable decides `code_not_reachable`) | 19/30 | 16 | 0 | 3 | 9 | 2 | 5/7 | 11/23 | 77 min |
| 15 | + reachable vetoes a negative only when the advisory names symbols | 23/30 | 19 | 0 | 4 | 6 | 1 | 6/7 | 13/23 | 73 min |
| 16 | same rules; accepted answer survives the deadline, time split recorded | 24/30 | 21 | 0 | 3 | 6 | 0 | 7/7 | 14/23 | 85 min |
| 17 | lazy scan, undecided answers only; four workers | 24/30 | 20 | 0 | 4 | 6 | 0 | 6/7 | 14/23 | 56 min |
| 18 | lazy scan, best-effort scan for accepted answers | 22/30 | 18 | 0 | 4 | 8 | 0 | 4/7 | 14/23 | 43 min |
| 19 | scan off, same binary as run 18 | 21/30 | 18 | 0 | 3 | 9 | 0 | 4/7 | 14/23 | 33 min |
| 22 | quality round (quoted-form absence, re-citation, release form, bracket-tail repair, closure rules); lazy scan with best-effort scans and parallel roots | 27/30 | 25 | 0 | 2 | 3 | 0 | 7/7 | 18/23 | 36 min |
| 23 | same binary, scan off | 25/30 | 21 | 0 | 4 | 5 | 0 | 6/7 | 15/23 | 31 min |
| 24 | same binary, lazy scan, `--reasoning-effort low` | 26/30 | 23 | 0 | 3 | 4 | 0 | 6/7 | 17/23 | 32 min |
| 25 | same binary, lazy scan, `--reasoning-effort none` | 15/30 | 14 | 0 | 1 | 15 | 0 | 2/7 | 12/23 | 24 min |
| 26 | reaching sites, gate quote required, `generated_code`, closing rules (commit 4c72651); lazy scan, reasoning `low` | 23/30 | 20 | 0 | 3 | 7 | 0 | 7/7 | 14/23 | 36 min |
| 27 | gate quote restored as the basis, narrow gate kept as an annotation (commit 176214f); lazy scan, reasoning `low` | 23/30 | 21 | 0 | 2 | 7 | 0 | 7/7 | 14/23 | 24 min |
| 28 | + quoted subjects under the precise-entry rule, form (a) on unvendored checkouts with a suffix, fixed release closes without the generic-symbol veto (commit d36944a) | 25/30 | 22 | 0 | 3 | 5 | 0 | 7/7 | 15/23 | 25 min |

Across runs 11 and 12 the primary model decided 22–23 cases and the second
investigators 2 (DeepSeek: podman CVE-2023-48795 and one of helm CVE-2021-21334
/ k8s CVE-2021-3121 — the generated-code case, through a verified
`transitive_import` of the generator path). The abstentions (5–6) are trivy
CVE-2024-32473, trivy CVE-2024-24791, minikube CVE-2019-5736, go-zero
CVE-2022-32149 and one of helm CVE-2021-21334 / k8s CVE-2021-3121 — each with
the measurement that blocked it in `policy.reasons`.

govulncheck runs 13–16 were measured with the call graph as a mandatory
pre-measurement (GOMEMLIMIT 6 GiB per scan; the scan budget of 16 GiB then
admits two scans at once and the bench clamps its workers to two;
`--download-modules`, tag `containers_image_openpgp`):

* **Run 13, symmetric form** — `govulncheck_reachable` alone decided
  `vulnerable`. govulncheck verified a reachable vulnerable symbol in 13
  cases: the five exploitable ones it could scan and eight non-exploitable
  ones, where the same call path exists because the product disabled the
  feature, fixed the code inside a pseudo-version, or calls a client wrapper
  of a daemon-side bug. Eight false positives.
* **Run 14, asymmetric form** — reachable corroborates, unreachable decides
  `code_not_reachable`. False positives fell to three, each also resting on
  lexical evidence, but the reachable veto on lexical negatives cost
  coverage: for a package-level advisory (no symbols: docker, containerd)
  govulncheck marks every function of the module vulnerable, so trivy's call
  to `Client.ImageHistory` and helm's import of containerd's `remotes` read
  as "reachable".
* **Run 15, symbol-gated veto** — a reachable trace vetoes a lexical negative
  only when the advisory names the vulnerable symbols. The one failure was
  the harness, not the model: rancher CVE-2025-58181 had an accepted answer
  and was published `UNKNOWN` because the case deadline fired during its last
  verification pass.
* **Run 16, final rules** — an accepted answer survives the deadline (three
  rancher verdicts, all correct, published with the overrun as a warning).
  25 of 30 scans completed; rancher CVE-2025-47914/58181 hit the 9 GiB RSS
  cap, the two rancher 8761419 scans used their whole time share (about ten
  minutes each) without reaching a result, and k8s CVE-2021-3121 failed to
  load packages. Each of those cases was decided by the lexical forms.

Where the time goes in run 16 (167 case-minutes): the call graph 28, the
primary sessions 60, the second investigators 80. They decided six cases the
primary left open — four through DeepSeek, two through the Qwen repeat — in
3–13 minutes each. The two rancher 4dc4f53 sessions spent 11–13 minutes in
two to four model calls with at most 33k prompt tokens; per-call latency was
not recorded in that run, so the stall is attributed to the gateway by
elimination only, and every model call is now logged with its latency
(`usage.slowest_call_ms` on the decision).

Net against runs 11–12: the same coverage within run-to-run variance
(24 against 24–25 decided), one fewer correct answer, and three times the
wall clock. On this corpus the call graph is worth one verdict: of the five
negatives it carries, runs 11–12 closed four by the lexical forms alone, and
only moby CVE-2026-39883 (a false positive in run 11) owes its verdict to
it. Its reachable side improved no verdict in any of the four runs: a trace
corroborates positives, and as a veto on lexical negatives it cost two
correct closures (run 14) and recovered none. It stays, as the user required,
authoritative for closure when it reports a symbol unreachable — and never
carries a positive.

Runs 17–19 measured the scan economy on the code before the quality round.
Run 17 scanned only undecided answers: 56 minutes instead of 85, but skipping
the scan for an accepted `vulnerable` answer lost the veto the eager scan had
given (moby CVE-2026-39883, correct in runs 12, 15 and 16, a false positive
in run 17), and undecided-only scans starved the two scan slots — 52
scan-minutes, about 40 of them waits (istio waited 303 s for a 3 s scan).
Run 18 gave every accepted answer a best-effort scan (30 s slot wait, 2 min
scan) on four workers: 43 minutes, the veto back (moby CVE-2026-39883
correct), and ten best-effort scans on snapshots that need the per-root
fallback exhausted their budget on serial roots; the next change runs those
roots in parallel like a deciding scan. Run 19 is the same binary with the
scan off: 33 minutes. Across the three runs 21–24 cases were decided and
18–20 answered correctly, inside the run-to-run band of the lexical runs
11–12 (24–25 decided, 22 correct). The slowest model call took 261–293 s in
every run of that day; the undecided cases were dominated by second
investigators that ran out of their case deadline, not by the scan.

Runs 22–23 are the reviewed code of the quality round
(`docs/dev/specs/2026-11-29-lean-triage-quality.md`) with the lazy scan and
with it off. Lazy: 27 decided, 25 correct, the two lexical false positives,
three abstentions, 36 minutes and 127 case-minutes (scan 15, primary sessions
31, second investigators 67). Off on the same binary: 25 decided, 21 correct,
four false positives, 31 minutes. What the scan bought in run 22 is the
verdict it has carried all along: moby CVE-2026-39883 is correct in all six
runs that scanned it (13–16, 18, 22) through `govulncheck_unreachable`, and a
false positive in four of the five runs that did not (11, 17, 19, 23). The
other differences between runs 22 and 23 (cilium CVE-2026-35469 at 43bff35,
helm CVE-2024-25621, k8s CVE-2021-3121) are the flips these cases show in
every pair of runs. The quality round shows in the primary's decisions: helm
CVE-2021-21334 and trivy CVE-2024-32473 closed through import absences, eight
cases were decided by second investigators. The three abstentions are the
standard-library advisory (trivy CVE-2024-24791: there is no module version
for `stdlib`), the non-Go case (minikube CVE-2019-5736) and go-zero
CVE-2022-32149, where `golang.org/x/text` is in the scanned build graph as a
dependency's dependency and govulncheck reports no finding at all for the id,
so neither the absent-module rule nor a level applies.

Earlier arms on the same corpus (`eval/baselines/vexbench/`):

| Arm | Decided | Correct | False-safe | Exploitable recall | Safe clear |
|---|---:|---:|---:|---:|---:|
| deterministic analyzer, master (`external-baseline-1.md`) | 28/30 | 12 | 1 | 2/7 | 10/23 |
| plain Codex agent, 3×30 (`plain-agent-baseline-1.md`) | 90/90 | 86 | 1/7 per repeat | 6/7 | 97% |
| plain Qwen3.8 agent, one run | 28/30 | 26 | 0 | 6/7 | 20/23 |
| lean triage, first policy (run 3) | 17/30 | 14 | 0 | 4/7 | 10/23 |
| lean triage, GLM-5.2 primary, first policy | 10/30 | 8 | 0 | 2/7 | 6/23 |
| lean triage, lexical rules, no call graph (runs 11–12) | 24–25/30 | 22 | **0** | 6–7/7 | 15–16/23 |
| lean triage, eager govulncheck, rules of runs 15–16 (historical) | 23–24/30 | 19–21 | **0** | 6–7/7 | 13–14/23 |
| lean triage, quality round, lazy govulncheck (run 22) | 27/30 | 25 | **0** | 7/7 | 18/23 |
| lean triage, quality round, scan off (run 23) | 25/30 | 21 | **0** | 6/7 | 15/23 |
| lean triage, quality round, lazy govulncheck, reasoning `low` (run 24) | 26/30 | 23 | **0** | 6/7 | 17/23 |
| lean triage, reaching sites, `generated_code`, closing rules, lazy govulncheck, reasoning `low` (run 28, final binary) | 25/30 | 22 | **0** | 7/7 | 15/23 |
| lean triage, advisory entries, toolchain, controls on the path (run 53) | 20/30 | 19 | **0** | 6/7 | 13/23 |
| lean triage, entries, controls, receiver-identity hardening, wide negative form (run 54, 857b2bd, final) | 21/30 | 19 | **0** | 6/7 | 13/23 |

The separate Candidate Product B delivery (`VEX-TRIAGE-10.md`) recorded
0/10 decided cases, 0/9 correct autonomous `REMEDIATE` or `CLOSE` actions,
and 0/10 dangerous `CLOSE` actions. That run used ten cases and scored
ticket actions. The table above uses the 30-case VEX classification metrics.

Reading: with the gateway's default reasoning level or `low`, the lean tool
decides 70–90% of the corpus with zero false-safes in every run since 11 and
18–25 correct answers; the best run (22) leaves the two lexical false
positives the bench labels non-exploitable (a vendored dependency that really
calls `protojson.Unmarshal`, a first-party `schema.Decoder.Decode` on query
parameters). One run moves two or three cases either way, so the honest
comparison is by band: the lazy scan decides as much as the lexical rules do
and costs 32–56 minutes against 31–33 without it; the eager scan cost 73–85.
A plain agent still clears more safe cases, at the cost of one false-safe per
run.

### Reasoning effort

Both gateway models default to their highest reasoning level. On one
triage-like prompt, two samples each (reasoning tokens, wall time):
Qwen3.8-27B default 591 / 3.1–3.4 s, `medium` 798 / 4.2–5.4 s, `low` 591 /
4.4 s, `none` 0 / 1.2–1.7 s; DeepSeek-V4.1-Flash default 4645–9052 / 17–27 s,
`medium` 10428–16000 / 32–40 s (one sample hit `max_tokens` and returned an
empty answer), `low` 2519–5271 / 10–18 s, `none` 0 / 1.3–1.9 s. The default is
the highest level, and the second investigator (DeepSeek) is where the time
goes, so `--reasoning-effort low` (or `LLM_REASONING_EFFORT=low`) is the lever.
`--reasoning-effort none` switches thinking off; it is the fastest setting and
also turns a reasoning model into a plain one, so it is not the default here.
The engine sends only the top-level `reasoning_effort` body field on
`POST <base>/chat/completions`; the opencode-style model `reasoningEffort` and
the LiteLLM `extraBody.extra_body.reasoning_effort` shapes are ignored by this
gateway. Two full runs measured the lever on the corpus (lazy scan, the
reviewed code). `low` decided 26 and answered 23 correctly in 31.5 minutes
against 27 and 25 in 36.4 minutes on the default: the same quality within the
run-to-run band, 13% less wall clock, the second investigators' share down
from 67 to 51 case-minutes, the slowest call still 239 s. The Qwen calls did
not get cheaper (1888 against 1683 completion tokens per call) and their
median latency did not improve (10.5 s against 6.1 s on a quieter evening):
on this gateway `low` changes little for Qwen, and the saving came from fewer
and shorter DeepSeek sessions. `none` is a different tool: the median call
fell to 2.4 s, the slowest to 17 s, the run took 24 minutes — and the model
abstained on half the corpus (15 decided, recall 2/7) while making almost
twice the calls (765 against 398) in tool loops and repairs. `low` is the
level to use here; `none` is not for this engine. The flag applies to the
primary and every fallback model.

### Reaching sites, generated code and closing rules

Designs `docs/dev/history/features/2026-11-30-lean-triage-gates-design.md` and
`docs/dev/history/features/2026-11-30-lean-triage-closing-design.md`, from two read-only
investigations of runs 11–25 and a first run on 99 corporate tickets:

* **Facts in the first prompt.** The advisory's backticked prerequisite
  tokens are searched over `first_party` and `all_go`; the first-party
  functions that reach the advisory package, with up to two caller frames,
  are read before the session (`Reaching sites` group, own budget).
* **`generated_code`.** When a non-importable advisory path is imported by a
  vendored package that first-party code imports, the runtime measures whether
  checked-in files with a `Code generated by <binary>` header carry a line the
  installed generator emits and the fixed release does not; with the
  transitive import and the first-party occurrence it is a positive-only
  form of `vulnerable`.
* **Gate quote.** Every verified quote of a `requires_*` answer is annotated:
  `gate_verified` is true only when the runtime proved an opt-in flag gate (a
  `GetBool("key")` condition in the reaching function, every first-party
  registration of the key defaulting to `false`, every reaching call of every
  route inside the `if`). The quote still closes the case on its own; whether
  the quoted condition blocks the exploit is the model's judgment, shown to
  the human with the annotation.
* **Closing rules.** Forms are evaluated over every verified claim of the
  answer's category; a release outside the affected ranges closes the case
  through runtime-synthesized claims unless a `go.work` file makes the build
  selection unmeasured; form (a) of `code_not_reachable` needs every advisory
  path absent on a measured graph, recording ` (checkout only)` on an
  unvendored checkout; several advisory identifiers are tried
  in order; the call-graph exclusion for a `plugin/` path needs a generator in
  the package's source; the third-party guard covers every admitted spelling
  of an advisory package; `Bound` is runtime-only; a child path stands for an
  advisory package only in a module-level record.

Run 26 measured the state in which the narrow gate was still a requirement
(commit 4c72651): 23 decided, 20 correct. k8s CVE-2021-3121 was decided by the
primary through `generated_code` — the first time without a second
investigator — and go-zero CVE-2022-32149 closed through import absence; the
requirement turned gitleaks CVE-2025-22871 and cilium CVE-2026-35469 at
43bff35, both correctly closed before through a quote, into UNKNOWN. That
trade was reversed in commit 176214f: the gate became an annotation. cilium
CVE-2026-33186 stayed a false positive in that run — the model answered
`vulnerable` on a symbol occurrence although the reaching sites and the
prerequisite searches were in its prompt — and closed correctly through a
quote in runs 27 and 28. Run 27 also lost helm's two module-level cases and a
rancher case to two over-tight rules (the quoted subject under the
precise-entry rule, form (a) limited to vendored snapshots); both were
corrected and run 28, the final binary, sits in the band of runs 22–28:
23–27 decided, 20–25 correct, 2–3 false positives, 0 false-safe, 24–36
minutes. k8s CVE-2021-3121 is decided in every run since the `generated_code`
form exists. Across the band the model still flips cilium CVE-2026-35469 at
43bff35, istio CVE-2023-48795 and gitleaks CVE-2025-22871 between a correct
closure and UNKNOWN; one run moves two or three cases either way.

### Advisory entries, toolchain and controls (runs 29–54)

Spec `docs/dev/specs/2026-11-30-lean-triage-controls.md`. What the round set out
to fix: a positive could pair a route with another advisory entry's version, a
`toolchain` directive served as a proof of the installed compiler, and a
reachable symbol could be closed by a control that is not on the path.

What the final binary (`857b2bd`) does:

* every claim records the advisory entry it measures; a claim an entry
  ambiguity leaves unbound (`-1`) covers none until the pairing rules accept
  it; an entry the product does not contain is no obligation; a positive needs
  an eligible version for every entry its routes name and one owner module for
  the route and the version; a negative closes every present entry per-entry,
  or all of them through the advisory-wide all-paths-absent form;
* the standard library is versioned by the enforced `go` directive only: the
  directive is a lower bound, the `toolchain` directive a suggestion, and a
  language version such as `go 1.26` does not prove the release `1.26.0`;
* a control answer (`requires_*`, `*_protected`) is accepted only when no
  verified `govulncheck_reachable` stands, or the decisive quote is measured on
  that path: the TLS minimum-version and x/net tickets that were false
  positives in the previous round become UNKNOWN instead;
* two accepted fallbacks with opposite verdicts decide nothing;
* `generated_code` accepts an unclassified installed generator version, treats
  a replace of a module with itself as a version pin, and the rejection names
  the missing part of the quartet;
* the symbol classifier behind `symbol_not_live` refutes a call only on a type
  identity the advisory's own package settles: a struct that embeds the called
  type, a build-constrained or cgo-only override, a same-named field, a
  re-exported method value and an indexed or local receiver all stay live. A
  negative never turns an unproven receiver into absence.

Cost and residual. VEX: 20–21 decided, 19 correct, 0 false-safe in both final
runs (run 54: 21 decided, 19 correct, 2 false positives, 48 minutes; the two
known lexical ones). The previous round's band was 23–27 decided, 20–25
correct. Corporate: 75 decided, 67 agreeing, 24 undecided, 1 false-safe, 7
false positives, 62 minutes, against 94/84/5/0/6 before the round. The lost
decisions are not one defect: ten are negatives whose claims do not cover every
advisory path (the model measures one path of a two-path entry), six are failed
decisive model claims (`govulncheck` cannot see a generator's output), two are
the TLS tickets whose control is off the measured path, two are `uncertain`,
one a mixed-entry positive, one a present path. The false-safe is the
release-form ticket the human closed by upgrading, as before. The seven false
positives are five symbol-occurrence positives (the bench labels them on data
flow) and two transitive-form positives whose first-party use is a fuzz
harness.

After the final runs two continuation changes were measured on the twenty
tickets the previous round had decided: a rejected negative reports its
unmeasured paths and symbols (`policy.obligations`, with the symbols OSV
attributes to each path) and the commit and repair turns carry them; a
decisive `govulncheck` claim that fails on a generator is named as such. A
closure-wide absence now covers an `internal/` advisory path, and symbol
absence matches by last segment and over `all_go`. Four of six tickets of
that shape decided correctly (`lexical:import_absence+symbol_absence`, 0
false-safe); the grpc xDS tickets stay UNKNOWN because the vulnerable symbol
is live in the vendored dependency and the true argument — the advisory's
stated precondition (`xds.NewGRPCServer`) is not used — has no form yet.

A corporate set of 99 tickets on two Go components (33 the human triage
marked exploitable, 66 not) was run against those decisions before and after
this round. Before: 83 decided, 73 agreeing, 16 undecided, 9 failed on a CVE
that OSV does not know. On the final binary: 94 decided, 84 agreeing, 5
undecided, 0 failed, 48 minutes. The four disagreements in the exploitable
direction are tickets the human closed by upgrading the library — three of
the mapped snapshots already carry the fixed release; in the fourth the
vulnerable propagator is not instantiated. The six in the other direction are
trust-boundary decisions the ticket records (an administrator-controlled
broker address, configuration-only XPath expressions), a TLS minimum version
set in the product that the model did not quote, and one advisory whose
package the tool attributed to the standard library. Corporate identifiers
and paths stay out of this repository; the artifacts live next to the VEX
runs. The advisory-entries round (above) re-ran the same set on its final
binary: 75 decided, 67 agreeing, 24 undecided, 1 false-safe, 7 false
positives, 62 minutes.

### Precondition, shipped surface, closures and the distribution (runs 55–63)

Four rounds on the same two sets. Each closed a measured gap; each was
reviewed before it was implemented (statement, then code).

**The advisory's precondition.** The grpc xDS tickets on a vendored product
stayed UNKNOWN because the vulnerable symbol is live in the dependency and the
human's argument — the advisory says the bug requires servers created with a
constructor the product never calls — had no form. One composite check
`precondition_not_used` verifies that argument's measurable parts: the token
is quoted verbatim in the advisory, is declared exactly once as a function of a
present advisory module (through the published copy of the installed version
when `go mod vendor` pruned the declaring package), is absent from first-party
code, and has no whole-identifier reference anywhere in the build closure; an
inverse sentence (`unaffected`, `migrate`, …) refuses it. With the vulnerable
code present it closes that entry as `requires_configuration`. The model did
not reach the form on its own in three runs; the continuation turns now hand
it the runtime-verified claim with the advisory sentence and its own citation,
and it judges only whether the sentence states a precondition. Corporate: the
four target tickets and three more of that shape close `NOT_AFFECTED`, zero
false-safe.

**The shipped surface.** Two false positives came from a fuzz tree that
nobody ships but that counted as first-party code. `first_party` is now the
import closure of the root module's `package main` directories (a syntactic
union over build tags; nested modules, vendor, testdata and `_test.go` are
never roots; `replace` directives are followed); an incomplete enumeration
leaves it unrestricted; positives narrow, negatives keep the whole closure —
`code_not_reachable` no longer closes from a first-party-only import absence
when the scope is restricted; govulncheck roots are unchanged. Both tickets
close `NOT_AFFECTED` through `symbol_not_live + symbol_absence`; the two
negative guards still close.

**Tool limits and runtime closures.** A decisive govulncheck claim that is
UNVERIFIED only because no complete measurement was obtained (generator
invisibility, a partial scan, an unavailable scan) is recorded under
`policy.unmeasured` and no longer rejects a category whose independent form
is complete over the same closure; invalid evidence and REFUTED claims still
reject, and on an unvendored checkout a checkout-only import absence waives
nothing. Two runtime closures synthesize and verify their own facts after the
answer's policy — every advisory entry's module absent with every closure path
absent over `all_go`; every present entry byte-identical to the fixed release
with a verified present module version — and every closure that does not fire
names its first unmet condition under `policy.closures`. Corporate: two
tickets the generator limit held back close `NOT_AFFECTED`.

**The Go version the product was built with.** A stdlib comparison stayed
UNVERIFIED whenever go.mod carried only the language minimum. The toolchain
fact now reads, narrowest first, the binary the distribution ships
(`--distribution`: a Go binary, a directory or a ZIP with nested ZIPs; every
executable member read with `debug/buildinfo`; a binary bound to the snapshot
by module or revision contributes, unbound binaries of other components do
not, a root-main binary is a fallback that says so), then the single Go
release the ticket states verbatim (ranges, pre-releases and planned-or-later
qualifiers yield nothing; a release below the go directive minimum forces the
fact unknown), then go.mod. A negative that rests on the ticket says so in its
reason. The distribution's CycloneDX files carry no toolchain; the walk of the
real 3.3 GB distribution takes 19 seconds.

| Run | Binary | Corporate 99 | VEX 30 | Minutes |
|---|---|---|---|---|
| 55 | c38 | 81 decided, 75 agreeing, 18 undecided, 0 failed, 0 false-safe, 6 false positives | 17 decided, 15 agreeing (6 transport failures), 0 false-safe, 2 false positives | 90 + 38 |
| 56 | c40 | 82 decided, 78 agreeing, 17 undecided, 0 failed, 1 false-safe, 3 false positives | 21 decided, 19 agreeing, 9 undecided, 0 failed, 0 false-safe, 2 false positives | 69 + 33 |
| 57 | c47 | 82 decided, 75 agreeing, 17 undecided, 0 failed, 1 false-safe, 6 false positives | 22 decided, 21 agreeing, 8 undecided, 0 failed, 0 false-safe, 1 false positive | 54 + 27 |
| 58 | c64 (branch `feat/lean-triage`) | 86 decided, 78 agreeing, 11 undecided, 2 failed (OSV transport), 0 unresolved, 1 false-safe (label), 7 false positives | 21 decided, 18 agreeing, 9 undecided, 0 failed, 0 false-safe, 3 false positives | 95 + 42 |

Run 57 measured the toolchain of all 99 corporate tickets from the two
products' own binaries. The one false-safe is a label disagreement the
deterministic proof created: the product vendors a release above the
advisory's fixed version, byte-identical to the published copy, while the
ticket was closed by upgrading. Three of the six false positives are the same
disagreement in the other direction: the shipped binary was built with a Go
release inside the stdlib advisory's range, the ticket says not exploitable.
The remaining three are trust-boundary decisions (an administrator-controlled
XPath expression, a broker address and a prefetch count read from
configuration). Between runs 56 and 57 seventeen verdicts changed shape; five
negatives that closed in 56 were answered as an incomplete negative or as
`uncertain` in 57 — run-to-run variance of the model, each in the safe
direction, and the reason the next work is the model's claim hygiene rather
than another form.

### Final qualification of the branch (run 58)

The branch's final binary (commit `e4505fb`) ran both sets once: five passes
over the corporate 99 (all passes identical: 86 decided, 78 agreeing, 11
undecided, 2 transport failures on `api.osv.dev` timeouts for two tickets - the
only unresolved cases, re-attempted in every pass and never answered by the
upstream API; both are `CVE` ids the cache does not hold) and one pass over
VEX-Bench 30 (4 workers, 42 minutes). Corporate wall 95 minutes.

Two VEX false positives rest on deterministic positives that the bench label
contradicts or that the lexical form admits: podman CVE-2024-37298 accepted
on a govulncheck-reachable trace and the affected module version, with zero
model tool calls; cilium CVE-2026-35469 through a verified transitive import
and the installed version inside the advisory's range with a fixcheck
difference. The third, minikube CVE-2019-5736, closed `vulnerable` on a
lexical symbol occurrence alone while the installed runc (v1.1.14) is far past
the advisory's fixed release; the advisory has no module entry to bind the
version comparison, and no form converts the module's own version into a
`NOT_AFFECTED` here - the one gap this run exposes. All three err in the safe
direction by design: a positive costs an unnecessary fix, a false-safe does
not occur (0 on both sets).

The corporate seven false positives are one class: a deployment precondition
the human recorded in the ticket that the model had no form for. One is
administrator-controlled XPath expressions (`antchfx/xpath` v1.2.4, symbol
occurrence plus the affected version), one a stdlib entry reached through
`net.LookupCNAME` in `go-fqdn`, and five the same `rabbitmq/amqp091-go`
v1.10.0 family in a product that trusts its own broker (module version in the
range, the advisory symbols live or reachable). Every basis is deterministic
and correct; the missing piece is the precondition (trust boundary), which is
the next work. The one false-safe is the fixed-release label disagreement.

## Local diagnostic report

After a triage run, generate a diagnostic draft for debugging Izyan without
rerunning the analysis:

```bash
izyan triage diagnostic --input ./case-result --expected-verdict NOT_AFFECTED \
  --llm-env ./approved-llm.env --model generator --review-model reviewer
```

The expected verdict and model overrides are optional; the reviewer defaults to
the generator model, but uses an independent request. Existing LLM settings
(including `LLM_MAX_TOKENS`, timeout and reasoning effort) apply. Raise the
output budget if the report needs more detail; incomplete responses fail.

The command reads `decision.json`, `transcript.jsonl` and any fallback
transcripts. Both requests receive original case artifacts, so use only an
endpoint explicitly approved to process those artifacts. Missing primary
transcript is disclosed to the models. No source tree is scanned, no analysis
is repeated, and no existing decision or VEX file is changed.

Outputs are local drafts in the input directory: `diagnostic.md` and
`diagnostic-review.json`. On repeat runs these two files are replaced. A FAIL,
invalid or incomplete review, or model error returns a nonzero exit status;
review failures do not produce a PASS result. A failed candidate and review
findings can contain confidential material and must stay local. PASS is only
an advisory LLM result, not a guarantee or authorization to export. Review
both direct and indirect disclosures under the applicable data-handling rules
before transferring any report. Never send the entire case directory.
