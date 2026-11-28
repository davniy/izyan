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
is five primitives (read, literal search, Go declaration lookup, module-version
lookup, allowlisted reference fetch) over two source sets (the snapshot and the
pinned source of the affected dependency modules), and six claim checks.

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
vulnerable code can be compared with the fixed code.

## Observation kinds

| Kind | Args | Result (canonical text, hashed) |
|---|---|---|
| `read` | `path`, `start`, `end`, optional `module` | `read <loc>:<start>-<end>` then numbered lines; max 240 lines; lines cut at 512 bytes; path must stay inside its source root |
| `search` | `subject`, `scope` | `search <subject> scope=<scope> hits=<n> files=<n> skipped=<m>` then `path:line: text` sorted; max 200 hits |
| `symbols` | `subject`, `scope` | `symbols <subject> scope=<scope> decls=<n> files=<n> skipped=<m>` then `path:line: text` |
| `modules` | `path` (optional) | `modules <path\|all>` then `path version status` lines |
| `fetch` | `url` | `fetch <url> bytes=<n> sha256=<h>` then body text; only advisory reference URLs; cached |
| `fixcheck` | `module` | `fixcheck <module> installed=<v> fixed=<F> status=identical\|differs\|unknown` then one line per vulnerable package: `identical (N files)` or `differs (<changed files>)` |
| `govulncheck` | `modules` (advisory Go packages, informational) | `govulncheck status=ok db=… db_modified=… tool=… go=… patterns=… [roots_failed=…] modules=<n>` then one line per advisory OSV id: `level=module\|package\|symbol\|none` with module, fixed version, package; symbol level adds up to three `trace:` lines from the vulnerable symbol to the first-party entry | 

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

| Check | Verified when | Refuted when |
|---|---|---|
| `symbol_present` / `symbol_absent` | ≥1 / 0 declarations of `subject` in `scope` | the opposite |
| `occurrence` / `absence` | ≥1 / 0 literal occurrences in `scope`; for an advisory symbol in `first_party` only files importing an advisory import path count (the package path and its children only when the advisory lists no import paths) | the opposite |
| `module_version` | `want == "absent"` and the module is absent, or the selected version equals `want` | otherwise |
| `fixed_code_present` | every non-test Go file of each advisory package of `subject` (a module) is byte-identical in the installed and the fixed release — the comparison unit is the package because a fix lands in a callee, not in the listed entry point | any file differs; unknown when nothing could be compared |
| `govulncheck_reachable` / `govulncheck_unreachable` | subject is an OSV id of the advisory. Reachable: a symbol-level finding whose entry frame is first-party non-test code. Unreachable: the module was scanned and the deepest level is module or package | reachable: only vendor/test entries or no symbol-level finding; unreachable: a first-party symbol-level finding; both UNVERIFIED when the tool failed, the id has no finding, symbol-level entries are only tests/vendor, or every advisory import path is a `plugin/` generator |
| `quote` | `quote` appears verbatim in the current bytes of file `subject` | absent |
| `symbol_live` / `symbol_not_live` | `symbol_live`: ≥1 call site of `subject` inside the package that declares it (scope `module:<path>` or `vendor`); `symbol_not_live`: 0 call sites anywhere in the whole build closure (scope `all_go`) — declarations and comments excluded | the opposite |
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
| `vulnerable` | `module_version` of an advisory module when the advisory names Go packages, with no verified `fixed_code_present` for that module, **and** one of: an `occurrence`/`symbol_present` of an advisory symbol in `first_party` (counted only in files importing an advisory import path); `symbol_live` inside the dependency plus an `occurrence` in `first_party` of an importable advisory import path; `transitive_import` plus the `occurrence` in `first_party` of that same dependency. A verified `govulncheck_reachable` corroborates and is listed in `Basis`; a verified `govulncheck_unreachable` (with no reachable) rejects |
| `code_not_present` | either `absence` of an advisory import/package path over `all_go`/`vendor`/`repo` plus `module_version` absent or `symbol_absent` over the same broad scope; or `fixed_code_present` plus `module_version` for that module — the installed pseudo-version already carries the fix |
| `code_not_reachable` | `govulncheck_unreachable` **or** one of: `absence` of an importable advisory import path over `all_go` alone (nothing in the build closure imports it); `absence` of an importable advisory import path over `first_party`/`all_go` plus `absence`/`symbol_absent` of an advisory symbol over `first_party`; `symbol_not_live` over `all_go` plus `absence`/`symbol_absent` of that symbol over `first_party`. Rejected when a verified `govulncheck_reachable` exists |
| `requires_configuration`, `requires_dependency`, `requires_environment` | `quote` from a first-party file plus `occurrence`/`symbol_present` of advisory-named code, or `transitive_import` plus the first-party use of that dependency |
| `compiler_protected`, `runtime_protected`, `perimeter_protected`, `mitigating_control_protected` | same as above |
| `false_positive` | `quote` from a first-party file |
| `uncertain` | always `UNKNOWN` |

Global rules: any refuted or unverified decisive claim → `UNKNOWN`; a negative
resting only on `module_version` → `UNKNOWN`; no qualifying claim → `UNKNOWN`.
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
first-party occurrences. The model cites them directly or re-measures.

## govulncheck

The mandatory call-graph measurement for Go cases. One scan per case; the raw
stream is cached under `<cache>/govulncheck/` and replayed by re-parsing it, so
the verifier never re-runs the tool and a cited observation still has to match
a real measurement byte for byte.

Invocation: `govulncheck -json [-db <url>] [-tags <tags>] <patterns>` with
`GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux`, `-mod=vendor` + `GOPROXY=off` on
a vendored snapshot and `-mod=mod` otherwise, a private build cache deleted
afterwards. Patterns: `./...`; when that fails to load, every top-level
directory with Go files (minus vendor/test/testdata/hack/docs) is scanned on
its own and the successful streams are merged — a root that fails is reported
as `roots_failed`, a root that matches no package of the module is skipped.
Timing and memory on the bench snapshots: echo 5 s, podman 11 s / 2.9 GiB, k8s
50 s / 7.4 GiB per scan; cilium, moby and the non-vendored rancher exceed
9 GiB and are killed by the watchdog.

Reading: a module-level finding means the module is in the build; a
package-level finding means the package is imported but no listed symbol is
called; a symbol-level finding carries the call trace from the vulnerable
symbol to the entry frame — first-party, vendored or a test. The runtime
synthesizes the matching `govulncheck_*` claim for every advisory id. The
policy applies it asymmetrically, as the measurements demand: an unreachable
scan decides `code_not_reachable` (5 of 5 correct in the bench) and rejects a
lexical `vulnerable`; a reachable trace only corroborates `vulnerable` — a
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
16 GiB budget divided by the limit (4 GiB → 4, 6 GiB → 2); the bench clamps
its workers to that count. A scan may use a third of the case deadline per
phase, so the model keeps its share.

## Continuations and the second investigator

After verification the runtime may continue the session once per kind: an
evidence repair when a decisive claim failed (the turn names each claim, the
runtime's reason, and an existing observation that already measured it), and a
commit turn when the answer is `uncertain` or rejected with nothing to repair.
A failed continuation keeps the previous answer and is recorded as a warning.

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
When a budget is about to run out the runtime asks once for the final answer;
a run that still fails to produce one is `UNKNOWN` with `error` set, never a
negative.

## Output

`decision.json` (schema `lean-triage/v1`): case, verdict, category, summary,
claims with per-claim status and reason, policy result, model, usage, advisory.

`decision.md`: one card for a human — verdict, category, why, action, evidence
table, open questions, measurement.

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

`--govulncheck-bin`, `--govulncheck-db` (`file://` for a local mirror),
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
CVE and commit, and have no error.

## Bench results (VEX-Bench, 30 Go cases: 7 exploitable / 23 not)

Runs with Qwen/Qwen3.8-27B as the primary and two second investigators (a Qwen
repeat and DeepSeek-V4.1-Flash), one pass each:

| Run | Rules | Decided | Correct | False-safe | False positive | Abstain | Failed | Exploitable recall | Safe clear | Wall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 7 | primary only, before fix presence | 20/30 | 15 | 0 | 5 | 10 | 0 | 4/7 | 11/23 | 7 min |
| 9 | + two second investigators | 25/30 | 21 | 0 | 4 | 5 | 0 | 7/7 | 14/23 | 38 min |
| 11 | + fix presence (package comparison), exact import scoping | 25/30 | 22 | 0 | 3 | 5 | 0 | 6/7 | 16/23 | 24 min |
| 12 | same rules, repeat | 24/30 | 22 | 0 | 2 | 6 | 0 | 7/7 | 15/23 | 30 min |

Across runs 11 and 12 the primary model decided 22–23 cases and the second
investigators 2 (DeepSeek: podman CVE-2023-48795 and one of helm CVE-2021-21334
/ k8s CVE-2021-3121 — the generated-code case, through a verified
`transitive_import` of the generator path). The abstentions (5–6) are trivy
CVE-2024-32473, trivy CVE-2024-24791, minikube CVE-2019-5736, go-zero
CVE-2022-32149 and one of helm CVE-2021-21334 / k8s CVE-2021-3121 — each with
the measurement that blocked it in `policy.reasons`.

Earlier arms on the same corpus (`eval/baselines/vexbench/`):

| Arm | Decided | Correct | False-safe | Exploitable recall | Safe clear |
|---|---:|---:|---:|---:|---:|
| deterministic analyzer, master (`external-baseline-1.md`) | 28/30 | 12 | 1 | 2/7 | 10/23 |
| develop triage, 10 cases (`VEX-TRIAGE-10.md`) | 0/10 | 0 | 0 | 0 | 0 |
| plain Codex agent, 3×30 (`plain-agent-baseline-1.md`) | 90/90 | 86 | 1/7 per repeat | 6/7 | 97% |
| plain Qwen3.8 agent, one run | 28/30 | 26 | 0 | 6/7 | 20/23 |
| lean triage, first policy (run 3) | 17/30 | 14 | 0 | 4/7 | 10/23 |
| lean triage, GLM-5.2 primary, first policy | 10/30 | 8 | 0 | 2/7 | 6/23 |
| **lean triage, final rules (runs 11–12)** | **24–25/30** | **22** | **0** | 6–7/7 | 15–16/23 |

Reading: with the final rules the lean tool decides 80–83% of the corpus with
zero false-safes and 22 correct answers in both stability runs; the remaining
false positives are lexical truths the bench labels non-exploitable (a
vendored dependency that really calls `protojson.Unmarshal`, a first-party
`schema.Decoder.Decode` on query parameters). A plain agent still clears more
safe cases, at the cost of one false-safe per run.
