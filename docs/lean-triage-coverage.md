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
| Parallel second investigators | A, D | when the primary answer is UNKNOWN, every configured second model (a repeat of the primary, DeepSeek) runs the same session concurrently under the same policy; the first accepted result in list order decides |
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
