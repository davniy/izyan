# Lean triage: why it abstained and how coverage is raised

Target: decided rate ≥ 75% on VEX-Bench (30 Go cases) with false-safe = 0 and no
per-CVE or per-product code. Baseline for this analysis: run 3 with Qwen3.8-27B —
17 decided (14 correct), 13 abstentions, 0 false-safe.

## Failure analysis of the 13 abstentions

| # | Case | GT | Model's own conclusion | Why the tool abstained | Class |
|---|---|---|---|---|---|
| 1 | trivy / CVE-2024-32473 | not reachable | "daemon-side code, not reachable from Trivy" | advisory lists no symbols; subjects `libnetwork`, `setInterfaceIPv6` unbound; model answered `uncertain` | A |
| 2 | helm / CVE-2024-25621 | not reachable | "only called from the containerd daemon" | same: no symbols; `uncertain`, no decisive claims | A |
| 3 | helm / CVE-2021-21334 | not reachable | "imports content/errdefs/remotes, not CRI" | same | A |
| 4 | go-zero / CVE-2022-32149 | not reachable | "functions never called" | module not in the graph, source unavailable, `uncertain` | A/D |
| 5 | minikube / CVE-2019-5736 | not present | "binary vulnerability; Go module unaffected" | no Go advisory at all: nothing to bind to | D |
| 6 | rancher / CVE-2026-39883 | not reachable | import absent from all_go | symbol `New` too generic for a symbol absence; policy demanded one | B |
| 7 | moby / CVE-2026-39984 | not reachable | package and function absent | relative child path `timestamp-authority/v2/pkg/verification` unbound | B |
| 8 | cilium / CVE-2026-35469 @1228cbc | exploitable | reachable through client-go → apimachinery → spdystream | transitive claim subject ≠ first-party occurrence subject | B |
| 9 | k8s / CVE-2023-44487 | exploitable | x/net fixed | advisory lists x/net only; grpc (GO-2023-2153) is in the record's `related` | C |
| 10 | k8s / CVE-2021-3121 | exploitable | "generator plugin, not imported" | `plugin/` path is non-importable: its absence proves nothing (generated code) | D |
| 11 | k8s / CVE-2022-41717 | not present | "vulnerable version" | pseudo-version already contains the fix; OSV also reports it affected | D |
| 12 | trivy / CVE-2024-24791 | not reachable | "net/http used everywhere" | the trigger (`Expect: 100-continue`) is a runtime fact | D |
| 13 | cilium / CVE-2026-35469 @43bff35 | requires_configuration | "not reachable" | third-party guard refuted: first-party uses the dependency that imports the package | D |

Classes: **A** model abstains although its reasoning names a category (4);
**B** policy stricter than the evidence (3); **C** advisory narrower than the
CVE (1); **D** beyond lexical evidence (5).

## Design

Every change is generic; none names a CVE, a product or a vulnerability class.

| Change | Class | Mechanism |
|---|---|---|
| Related advisories | C | the CVE record's OSV `related` ids (GO-/GHSA-) are merged like aliases; each affected entry records its `Source`; the prompt lists them |
| Import absence over `all_go` is decisive alone | B | nothing in the whole build closure imports the package; the third-party guard still refutes when vendored code reaches it and first-party uses that code |
| Relative child-path binding | A, B | for an absence, a subject is bound when a suffix of the advisory package path is its prefix, or when the module source contains that directory |
| Binding by source for path subjects | A | a sub-package directory found under the affected module's source |
| Synthesized transitive claims | B | for every first-party occurrence of a vendored package the runtime evaluates `transitive_import` itself, so the model need not pair the subjects |
| Commit continuation | A | when the answer is `uncertain` with nothing to repair, one turn asks the model to state the category its measurements support |
| Think-block stripping | — | reasoning models emit `<think>` text before the JSON |
| Parallel second investigators | A, D | when the primary answer is UNKNOWN, every configured second model (a repeat of the primary, DeepSeek) runs the same session concurrently under the same policy; when the accepted results agree on the verdict, the first in configuration order decides, and when two accepted verdicts disagree (`EXPLOITABLE` against `NOT_AFFECTED`) nothing is published: the decision stays `UNKNOWN`, records the investigators and categories as an open question, and keeps each investigator's verified claims in the report |
| Bounded context | — | older observation results are stubbed in the prompt (ids kept), the assistant turn keeps only its action, the first JSON object of a reply is the action; long tool loops of a reasoning model no longer overflow its window |

Safety invariants unchanged: refuted or unverified decisive claims veto, version-only
negatives veto, non-importable paths never prove absence, the third-party guard
stays, every decisive claim is replayed.

## Regressions the bench caught during the work

Each relaxation was paid for by one false-safe on an exploitable case; each was
closed generically and pinned by a test:

| Symptom | Hole | Fix |
|---|---|---|
| k8s CVE-2021-3121 closed through `gogo/protobuf/plugin/unmarshal` | a measured binding (`Bound`) short-circuited the importability check | importability is checked before any binding |
| same case, second time | a bound path stood in for the symbol absence and a bound identifier for the import absence | binding is role-specific: an identifier can only be a symbol, a path only an import |
| same case, third time | `unmarshal.Generate` (a dotted symbol) matched the relative sub-package rule and doubled as the import absence | a dotted name without a slash is never an import path |
| cilium CVE-2026-35469 @1228cbc closed by `symbol_not_live` of one symbol inside the dependency | apimachinery (vendored, used by first-party code) calls `spdystream.NewConnection` directly; a dependency-only scope cannot see it | `symbol_not_live` is measured over the whole build closure (`all_go`) |

## Results

| Configuration | Decided | Correct | False-safe | False positive | Abstain |
|---|---:|---:|---:|---:|---:|
| before (run 3) | 17/30 | 14 | 0 | 3 | 13 |
| policy changes, primary only (run 7) | 20/30 | 15 | 0 | 5 | 10 |
| + two second investigators (run 9) | **25/30** | **21** | **0** | 4 | 5 |

Class A: trivy-32473, helm-25621 decided; helm-21334 still abstains. Class B:
rancher-8761419-39883, moby-39984, cilium-1228cbc decided. Class C: k8s-44487
decided exploitable through the related grpc advisory. Class D: k8s-3121 decided
exploitable by the second investigator (generator path); k8s-41717, trivy-24791,
minikube-5736 abstain or stay false positives; cilium-43bff35 decided not
affected.

## The four false positives of run 9

| Case | Why the tool said exploitable | Ground truth | Verdict |
|---|---|---|---|
| k8s CVE-2022-41717 | x/net at `v0.3.1-0.20221206200815-1e63c2f08a10`: semver says affected (fixed 0.4.0) | code_not_present — the pinned commit is the fix | **Fixed generically**: `fixcheck` compares the advisory symbols with the fixed release; identical → `fixed_code_present` → code_not_present, and `vulnerable` is rejected |
| moby CVE-2026-39883 | `New` occurred in files importing any child of `go.opentelemetry.io/otel/sdk` (trace, metric…) | not exploitable | **Fixed generically**: a symbol occurrence counts only in files importing the advisory import path (`…/sdk/resource`), where moby has no `New(` call |
| k8s CVE-2024-24786 | first-party uses cel-go; `cel-go/common/types/object.go` imports and calls `protojson.Unmarshal` | code_not_reachable | Lexical truth. The call graph was measured later (govulncheck, runs 13–16): it reports a first-party path to `protojson.Unmarshal` too, so the label rests on data flow that neither instrument sees. Left as is (same structure as the true positive cilium-1228cbc). The transitive match itself was tightened to exact advisory import paths |
| podman CVE-2024-37298 | first-party calls `schema.NewDecoder().Decode(&query, r.URL.Query())` | code_not_reachable | Lexical truth: the vulnerable call is there; the label rests on the decoded struct shapes. Left as is |

The two remaining false positives are the price of lexical reachability; removing
them would also remove true positives of the same shape (cilium-1228cbc,
rancher-47914).

## Stability runs

Run 10 (first pass with the fix-presence check) caught one more false-safe:
testify CVE-2022-28948 was closed as code_not_present because the listed entry
point `Unmarshal` read identical in yaml.v3 (2020) and the fixed release — the
fix had landed in a callee (`decode.go`). The comparison unit became the whole
vulnerable package (every non-test Go file byte-identical), pinned by a test;
testify then reads exploitable and k8s CVE-2022-41717 keeps code_not_present.

| Run | Rules | Decided | Correct | False-safe | False positive | Abstain | Failed | Exploitable recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 9 | before this round | 25/30 | 21 | 0 | 4 | 5 | 0 | 7/7 |
| 10 | entry-point fixcheck | 22/30 | 20 | 1 | 1 | 8 | 0 | 5/7 |
| 11 | package fixcheck | 25/30 | 22 | 0 | 3 | 5 | 0 | 6/7 |
| 12 | package fixcheck | 24/30 | 22 | 0 | 2 | 6 | 0 | 7/7 |

Residual false positives are the two lexical truths (k8s CVE-2024-24786, podman
CVE-2024-37298) and, in one run of two, moby CVE-2026-39883 through `symbol_live`
(the package is imported and calls `New` internally; the bench labels the path
not exploitable). k8s CVE-2022-41717 is correct in both runs. Abstentions vary
between five and six cases; each carries the blocking measurement.

## Call graph (govulncheck, mandatory since run 13)

| Run | Policy for the call graph | Decided | Correct | False-safe | False positive | Abstain | Failed | Exploitable recall | Wall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 13 | a reachable trace alone decides `vulnerable` | 21/30 | 13 | 0 | 8 | 5 | 4 | 5/7 | 37 min |
| 14 | reachable corroborates; unreachable decides `code_not_reachable`; reachable vetoes every lexical negative | 19/30 | 16 | 0 | 3 | 9 | 2 | 5/7 | 77 min |
| 15 | the veto applies only to advisories that name symbols | 23/30 | 19 | 0 | 4 | 6 | 1 | 6/7 | 73 min |
| 16 | same; accepted answers survive the case deadline | 24/30 | 21 | 0 | 3 | 6 | 0 | 7/7 | 85 min |

What the call graph does and does not settle on this corpus:

* **Reachable is not exploitability.** 13 cases carry a verified reachable
  trace — 5 exploitable, 8 not. The eight: a docker client method that never
  reaches the daemon-side bug (trivy CVE-2024-32473); code inside a
  pseudo-version that already carries the fix (k8s CVE-2022-41717); a
  vendored dependency the product really calls (k8s CVE-2024-24786 — the
  case this document expected a call graph to close; govulncheck reports
  the path too); a handler that really decodes query parameters (podman
  CVE-2024-37298); and three paths the bench labels not reachable or
  configuration-gated although a trace exists (cilium CVE-2026-33186,
  cilium CVE-2026-35469 at 43bff35, moby CVE-2026-39984).
* **Package-level records over-approximate.** An advisory without symbols
  makes govulncheck mark every function of the module vulnerable: trivy's
  call to docker's `Client.ImageHistory`, helm's `init` in containerd's
  `remotes` and moby's `init` in `pkg/verification` read as reachable. A
  trace vetoes a lexical negative only when the advisory names the symbols.
* **Unreachable is precise.** Five negatives rest on it, all correct:
  headscale CVE-2024-4533, podman CVE-2025-58181, echo CVE-2020-26160, istio
  CVE-2024-45338, moby CVE-2026-39883. Four of them the lexical forms closed
  in runs 11–12 as well.
* **It is expensive and does not always finish.** Scans take 0.3–35 s on
  the vendored snapshots; the four rancher cases either exceed the 9 GiB RSS
  cap or use their whole time share (about ten minutes each), and k8s
  CVE-2021-3121 fails to load packages. With a 6 GiB limit only two scans
  run at once, so the bench runs on two workers and takes three times longer.
  Each failed scan is recorded as `UNVERIFIED` with its reason and the case
  falls back to the lexical forms.

## Lazy scan and the quality round (runs 17–23)

| Run | Scan | Decided | Correct | False-safe | False positive | Abstain | Exploitable recall | Wall |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 17 | lazy, undecided answers only | 24/30 | 20 | 0 | 4 | 6 | 6/7 | 56 min |
| 18 | lazy, best-effort scan for accepted answers | 22/30 | 18 | 0 | 4 | 8 | 4/7 | 43 min |
| 19 | off, same binary as 18 | 21/30 | 18 | 0 | 3 | 9 | 4/7 | 33 min |
| 22 | lazy, quality round | 27/30 | 25 | 0 | 2 | 3 | 7/7 | 36 min |
| 23 | off, same binary as 22 | 25/30 | 21 | 0 | 4 | 5 | 6/7 | 31 min |

What the scan is worth, measured across runs: moby CVE-2026-39883 is correct
in all six runs that scanned it (13–16, 18, 22) — the scan reports the symbol
unreachable and that vetoes a lexical positive — and a false positive in four
of the five runs that did not scan it (11, 17, 19, 23). Nothing else in the
corpus follows the scan; a single run still moves two or three cases either
way (cilium CVE-2026-35469 at 43bff35 flips in every pair of runs).

The quality round (`docs/dev/specs/2026-11-29-lean-triage-quality.md`) changed
what closes a case:

* **Import paths are measured in quoted form.** The subject
  `github.com/containerd/containerd` occurred in every import of a
  sub-package, so the absence of a module-root package could never verify
  (helm CVE-2021-21334, undecided in five of seven earlier runs; decided by
  the primary in run 22).
* **Unsupported citations are re-cited** to the observation that measures the
  claim, never when an original citation fails to replay.
* **A release outside the affected ranges** closes a case with code evidence
  (`module_version:not_affected`: no replacement, the vendored bytes identical
  to the published release, every listed symbol absent from first-party code)
  and rejects a contradicted positive. It is the commonest closure in
  practice. Its bench case, podman CVE-2025-47914 at 5ae6347 (x/crypto
  v0.49.0 against a fix in v0.45.0), is also closed by the lexical forms in
  runs 17, 18 and 22, so the bench does not isolate the form's effect.
* **A reply with a bracket slip at its tail** is repaired instead of costing
  a repair turn (gitleaks CVE-2025-22871 lost its primary in run 16 to three
  such replies).
* **Safety.** `symbol_not_live` over the whole closure now counts call sites
  inside the source of a required, unvendored module and is UNVERIFIED when
  that source is missing; a scan with a failed root supports neither graph
  claim; an unfinished scan is never published or cached as finished.

What stays undecided, and why:

* trivy CVE-2024-24791 — a standard-library advisory; there is no module
  version for `stdlib`, and the trigger is a runtime fact.
* minikube CVE-2019-5736 — a vulnerability in a C binary; nothing in the Go
  snapshot to measure.
* go-zero CVE-2022-32149 — `golang.org/x/text` is in the scanned build graph
  as a dependency's dependency and govulncheck reports no finding at all for
  the id, so neither the absent-module rule nor a level applies.
* k8s CVE-2021-3121 — the generated-code case; decided by a second
  investigator in some runs only.

The two residual false positives (podman CVE-2024-37298, k8s CVE-2024-24786)
are lexical truths: the vulnerable call is really made, and the bench's label
rests on data flow that neither a lexical check nor a call graph sees.

## The advisory-entries round (runs 53–54)

The final binary decides 21 of 30 VEX cases (19 correct, 0 false-safe) and 75
of 99 corporate tickets (67 agreeing, 1 false-safe, 7 false positives). The
abstentions are not one mechanism:

* **Ten negatives whose claims do not cover every advisory path.** A grpc
  entry lists `internal/transport` and `internal/xds/server`; the model
  measured the second absent and left the first unmeasured although the
  product imports it. The per-entry and the advisory-wide forms both refuse
  this, correctly: the present path is where the vulnerable code lives.
* **Six failed decisive claims.** `govulncheck` reports UNVERIFIED for a
  generator's output, and the model had marked the graph claim decisive; a
  failing decisive claim vetoes the answer by design, and the lexical paths
  stay open because the model did not measure them.
* **Two control-gap rejections.** The TLS minimum-version and x/net tickets
  carry a verified reachable trace and a quoted control the tracer did not
  place on that path; they were false positives before and are UNKNOWN now.
* **Three model abstentions and two mixed-entry positives.** One advisory
  entry names the route, another the version; the ownership pairing wants the
  same one, and the model split them.
* **One present advisory path.** A module-level record whose module the
  product imports cannot close by import absence.

The five symbol-occurrence false positives and the two fuzz-harness
transitive ones are lexical truths of the bench's data-flow labels, the class
the corpus has always carried (podman CVE-2024-37298, k8s CVE-2024-24786 at
the VEX side). The release-form false-safe is the ticket the human closed by
upgrading; the mapped snapshot already carries the fixed release.
