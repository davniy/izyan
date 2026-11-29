# Lean triage

A small vulnerability-triage engine for Go products. One model session reads the
advisory and the product snapshot; deterministic code replays the model's own
measurements and decides.

The engine replaces the `productb/triage` contours (investigator + blind +
challenge + fact gate + certificates + census + replay) with one rule:

> The model proposes a category and the observations behind it. The runtime
> recomputes exactly those observations against the pinned snapshot, re-runs each
> claim's predicate itself, and binds every verdict-bearing subject to the
> advisory. A negative verdict needs a verified decisive absence of code the
> advisory names. Any refuted or unverified decisive claim makes the answer
> `UNKNOWN`, never `NOT_AFFECTED`.

There is no per-CVE, per-CWE or per-product code. The whole measurement surface
is a handful of primitives (read, literal search, Go declaration lookup,
module-version lookup, allowlisted reference fetch, fix comparison) over two
source sets (the snapshot and the pinned source of the affected dependency
modules), at most one call-graph scan (pre-measured in `always`, applied after
the session in `lazy`, absent in `off`), and the claim predicates below.

## Package layout

| File | Holds |
|---|---|
| `internal/triage/types.go` | the shared contract: categories, verdicts, observations, claims, advisory, module graph, config, bench |
| `internal/triage/advisory.go` | resolve CVE/GHSA/GO to a normalized `Advisory` (OSV API, alias merge, disk cache) |
| `internal/triage/modules.go` | `LoadModuleGraph`: `vendor/modules.txt` or `go.mod`, no toolchain |
| `internal/triage/modsrc.go` | where a dependency's source can be read: vendor tree, module cache, or `go mod download` into the run cache |
| `internal/triage/observe.go` | execute and replay the observation kinds, with scan coverage |
| `internal/triage/checks.go` | the self-executed claim predicates |
| `internal/triage/verify.go` | replay cited observations, require a supporting observation, evaluate claims |
| `internal/triage/prompt.go` | the single system prompt and the case/user prompt |
| `internal/triage/session.go` | the bounded tool-call session (text JSON protocol) |
| `internal/triage/policy.go` | advisory binding and the deterministic category → verdict table |
| `internal/triage/report.go` | `decision.json`, `decision.md`, `vex.json` |
| `internal/triage/run.go` | `Run`: intake → sources → session → verify → policy → report |
| `internal/triage/llmclient.go` | self-contained OpenAI-compatible chat client with usage and one retry |
| `internal/triage/bench.go` | VEX-Bench runner and scorer |
| `cmd/izyan/triage.go` | CLI: one case and the bench |

## Source sets

* **Snapshot**: the pinned product tree at `--repo`.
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
| `modules` | `path` (optional) | `modules <path\|all>` then `path version status` lines |
| `fetch` | `url` | `fetch <url> bytes=<n> sha256=<h>` then body text; only advisory reference URLs; cached |
| `fixcheck` | `module` | `fixcheck <module> installed=<v> fixed=<F> status=identical\|differs\|unknown` then one line per vulnerable package: `identical (N files)` or `differs (<changed files>)` |
| `releasecheck` | `module` | `releasecheck <module> installed=<v> status=identical\|differs\|unknown` then one line per advisory package: `identical (N files)`, `differs (<changed files>)` or the unknown reason. Compares `vendor/<module>` with the published release at the installed version; a missing published copy, an unreadable file or an unvendored snapshot is `unknown` |
| `govulncheck` | `modules` (advisory Go packages, informational) | `govulncheck status=ok db=… db_modified=… tool=… go=… patterns=… [roots_failed=…] modules=<n>` then one line per advisory OSV id: `level=module\|package\|symbol\|none` with module, fixed version, package; symbol level adds up to three `trace:` lines from the vulnerable symbol to the first-party entry, except for a package-wide record, which adds `record=package-level` and a `note:` line instead of traces | 

Scopes: `first_party` = `*.go` outside `vendor/` and `testdata/`, no tests;
`all_go` = every `*.go` in the snapshot, vendor and tests included; `vendor` =
`vendor/**/*.go`; `repo` = every file; `module:<path>` = non-test `*.go` of that
dependency's source.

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
| `module_version` | `want == "absent"` and the module is absent, or the selected version equals `want`; a verified claim also carries `version_status` (`affected`, `not_affected` or `unknown`, from the advisory ranges) and `replaced_by` (empty when there is no replacement), and its reason ends with both | otherwise |
| `fixed_code_present` | every non-test Go file of each advisory package of `subject` (a module) is byte-identical in the installed and the fixed release — the comparison unit is the package because a fix lands in a callee, not in the listed entry point | any file differs; unknown when nothing could be compared |
| `release_code_matches` | `subject` is a module; every non-test Go file of each advisory package of that module is byte-identical between `vendor/<module>` and the published release at the installed version. The comparison is complete only when every advisory package was compared on both sides; a missing published copy, an unreadable file or an unvendored snapshot is unknown | any file differs |
| `govulncheck_reachable` | subject is an OSV id of the advisory; a symbol-level finding of a record that names symbols has a first-party non-test entry frame | REFUTED when symbol-level findings exist without a first-party entry, or when there is no symbol-level finding. UNVERIFIED when every matching record is package-wide (it names no symbols, so govulncheck counts every function of the module) or when the scan did not finish (`failed`/`timeout`/`unavailable`) |
| `govulncheck_unreachable` | subject is an OSV id of the advisory; the module was scanned and the deepest level over all findings is module or package, or — on an `ok` scan with no failed root — every advisory id is `level=none` and no module providing an advisory package is in the scan module list (`govulncheck's build graph does not contain module <module>`) | REFUTED when a first-party symbol-level finding exists. UNVERIFIED when symbol-level findings exist only for vendor or test entries, when the module was not loaded or not affected, for a `plugin/` generator record, when the level is inconclusive, when the scan did not finish, or when any scan root failed (`govulncheck did not scan: <roots>`) |
| `quote` | `quote` appears verbatim in the current bytes of file `subject` | absent |
| `symbol_live` / `symbol_not_live` | `symbol_live`: ≥1 call site of `subject` inside the package that declares it (scope `module:<path>` or `vendor`); `symbol_not_live`: 0 call sites anywhere in the whole build closure (scope `all_go`), including the declaring module's own source when the product requires it without vendoring — declarations and comments excluded; a required module whose source is unavailable makes the negative UNVERIFIED (`build closure incomplete: source of <module> unavailable`) | the opposite |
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

Every decisive claim must be `VERIFIED`. Verdict-bearing subjects must be tied
to the advisory: named by it (a symbol, an import path, a package, or their last
segments, child or parent packages), or measured inside the affected module's
source — a symbol the advisory text does not list but that is declared there, or
a sub-package directory that exists there. The measured binding is role-specific:
a bound identifier can only be a symbol, a bound path can only be an import.
An import path with an `internal` or `plugin` segment cannot be imported by a
product, so its absence proves nothing; importability is checked before any
binding. A relative sub-package name is accepted for an absence only: when the
shorter string never occurs, the full path cannot occur either. A dotted name
without a slash is a symbol and never stands in for an import path.

The CVE's OSV record can list `related` advisories; their Go affected entries are
merged into the advisory (each entry keeps its `Source`), because a CVE often
covers more Go modules than the primary record names.

| Category | Required verified decisive claims |
|---|---|
| `vulnerable` | `module_version` of an advisory module when the advisory names Go packages, with no verified `fixed_code_present` for that module, **and** one of: an `occurrence`/`symbol_present` of an advisory symbol in `first_party` (counted only in files importing an advisory import path); `symbol_live` inside the dependency plus an `occurrence` in `first_party` of an importable advisory import path; `transitive_import` plus the `occurrence` in `first_party` of that same dependency. A verified `govulncheck_reachable` corroborates and is listed in `Basis`; a verified `govulncheck_unreachable` (with no reachable) rejects. Rejected with `the installed release of <modules> is outside the advisory's affected ranges` when every verified decisive `module_version` claim for an advisory module has `version_status=not_affected` and an empty `replaced_by`; an unknown, affected or replaced applicable claim prevents only that veto and does not prove vulnerable |
| `code_not_present` | either `absence` of an advisory import/package path over `all_go`/`vendor`/`repo` plus `module_version` absent or `symbol_absent` over the same broad scope; or `fixed_code_present` plus `module_version` for that module — the installed pseudo-version already carries the fix; or the *release not affected* form: a verified decisive present `module_version` for an advisory module with `version_status=not_affected` and empty `replaced_by`, plus a verified decisive `release_code_matches` for that same module when the snapshot is vendored, plus a verified decisive `symbol_absent` over `first_party` for every symbol the advisory lists for the module's packages, or — when it lists none — a verified decisive `absence` over `first_party` of every advisory import path of that module (the package path when an entry lists none). Basis `module_version:not_affected`. Each listed symbol or path needs its own claim; a parent, sibling or empty set never satisfies the form |
| `code_not_reachable` | `govulncheck_unreachable` **or** one of: `absence` of an importable advisory import path over `all_go` alone (nothing in the build closure imports it); `absence` of an importable advisory import path over `first_party`/`all_go` plus `absence`/`symbol_absent` of an advisory symbol over `first_party`; `symbol_not_live` over `all_go` plus `absence`/`symbol_absent` of that symbol over `first_party`. Rejected when a verified `govulncheck_reachable` exists and the advisory names the vulnerable symbols: a package-level record makes govulncheck count every function of the module, so its trace says nothing about the bug and does not veto |
| `requires_configuration`, `requires_dependency`, `requires_environment` | `quote` from a first-party file plus `occurrence`/`symbol_present` of advisory-named code, or `transitive_import` plus the first-party use of that dependency |
| `compiler_protected`, `runtime_protected`, `perimeter_protected`, `mitigating_control_protected` | same as above |
| `false_positive` | `quote` from a first-party file |
| `uncertain` | always `UNKNOWN` |

Global rules: any refuted or unverified decisive claim → `UNKNOWN`; a negative
resting only on `module_version` → `UNKNOWN`; no qualifying claim → `UNKNOWN`.
The release-not-affected form is not subject to that version-only veto: its
complete measurement contains a first-party code fact (every listed symbol or
advisory import path absent), and a vendored snapshot additionally proves the
installed release is the published one. A version without that code evidence
still fails. A nil module graph is not "known unvendored": the form never fires
without the measured graph.
The verifier refutes a first-party import absence when a vendored third-party
package imports the vulnerable package and first-party code uses that package:
the claim carries both file locations and the answer becomes `UNKNOWN` with a
fact a human can check. A rejected proposal keeps the model's category in the
report with `policy.accepted=false` and the reasons.

## Pre-measured observations

Before the session the runtime runs the first pass an analyst would run and
hands the results to the model as ordinary citable observations (`pre-N`):
the installed version of each advisory module, the first-party and
whole-snapshot occurrences of each advisory import path, and for each advisory
symbol its declarations, its call sites inside the dependency, and its
first-party occurrences. An affected advisory module also gets a `fixcheck`;
a module installed at a `not_affected` release gets a `releasecheck`, even
when the published copy is unavailable, so the model sees why the code half of
the release-not-affected form cannot close. The lexical pass runs in every
scan mode; only `always` also adds the call-graph scan as `pre-1`. The model
cites the observations directly or re-measures. The pass adds no scan: a
missing `releasecheck` copy is an `unknown` observation, never a new download
or a new govulncheck execution.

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
continuation are not charged to the model session.

## Continuations and the second investigator

After verification the runtime may continue the session once per kind: an
evidence repair when a decisive claim failed (the turn names each claim, the
runtime's reason, and an existing observation that already measured it), a
commit turn when the answer is `uncertain` or rejected with nothing to repair,
and — in lazy mode, for a deciding scan — one call-graph turn when the answer
is still not accepted. A best-effort scan never triggers this turn. The
call-graph turn carries the full `gov-1` observation
and states the rules: a verified `govulncheck_unreachable` alone decides
`code_not_reachable`; a verified `govulncheck_reachable` only corroborates
`vulnerable` and never replaces lexical evidence; a `record=package-level`
line is not reachability evidence. There is no second call-graph turn. A
failed continuation keeps the previous answer and is recorded as a warning,
shown on the report card; a non-`ok` lazy scan records its status there too.

The case deadline publishes `UNKNOWN` only when no accepted answer exists. An
answer the policy accepted is complete once its claims are verified; when the
deadline passes during that last verification pass the verdict stands and the
overrun is recorded as a warning. Runs 14 and 15 lost an accepted, correct
answer on rancher CVE-2025-58181 to the earlier rule that discarded it.

When the result is still `UNKNOWN` and a fallback model is configured, a second
investigator runs the same session from scratch under the same policy. Its
verified answer decides; the report keeps both outcomes. The fallback is a
generic second opinion — no model-specific code.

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
scan, the model session and the second investigators.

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
izyan triage bench --tasks <vex_bench.jsonl> --repos-dir <repos> --out /tmp/bench \
  --workers 6 --llm-env .env --model Qwen/Qwen3.8-27B --download-modules [--case <glob>]
```

`--llm-env` loads a dotenv file (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_BUILD_MODEL`,
`LLM_TIMEOUT_SEC`, `LLM_MAX_TOKENS`); otherwise the same variables are read
from the environment. `--download-modules` lets the run fetch the affected
modules' source into `<out>/cache/gomod` when it is not cached.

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

## Bench

`bench` runs each task through `Run` (no ground truth in the input), then scores:
binary accuracy, decided rate, safe clear rate, exploitability recall,
false-safe, false-positive, abstain, failed, category accuracy. Snapshots are
resolved as `<repos-dir>/<owner>/<repo>/<commit>`; a missing snapshot is
`failed`, never safe. `--case` accepts a glob or substring over `task_id`. A
case is reused on rerun only when its three artifacts exist, carry the same
CVE and commit, and have no error. Every log line of a case carries its task
id in brackets, so parallel cases stay distinguishable in one stream.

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
| develop triage, 10 cases (`VEX-TRIAGE-10.md`) | 0/10 | 0 | 0 | 0 | 0 |
| plain Codex agent, 3×30 (`plain-agent-baseline-1.md`) | 90/90 | 86 | 1/7 per repeat | 6/7 | 97% |
| plain Qwen3.8 agent, one run | 28/30 | 26 | 0 | 6/7 | 20/23 |
| lean triage, first policy (run 3) | 17/30 | 14 | 0 | 4/7 | 10/23 |
| lean triage, GLM-5.2 primary, first policy | 10/30 | 8 | 0 | 2/7 | 6/23 |
| lean triage, lexical rules, no call graph (runs 11–12) | 24–25/30 | 22 | **0** | 6–7/7 | 15–16/23 |
| lean triage, eager govulncheck, rules of runs 15–16 (historical) | 23–24/30 | 19–21 | **0** | 6–7/7 | 13–14/23 |
| lean triage, quality round, lazy govulncheck (run 22) | 27/30 | 25 | **0** | 7/7 | 18/23 |
| lean triage, quality round, scan off (run 23) | 25/30 | 21 | **0** | 6/7 | 15/23 |
| lean triage, quality round, lazy govulncheck, reasoning `low` (run 24) | 26/30 | 23 | **0** | 6/7 | 17/23 |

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
