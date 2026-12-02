# Commit audit: does the history move toward the triage task?

Scope: `master` (e351e0f, 2026-10-06) → `develop` (7ae2277, 2026-11-16) → the
uncommitted develop working tree (2026-11-27) → the candidate copy
(`izyan-candidate-20261126`, 2026-11-26). Evidence: git refs/reflogs and the
public GitHub API for `davniy/izyan`; measurements and recorded bench numbers
from `eval/baselines/vexbench/`, `docs/dev/reports/`, `docs/dev/plans/`,
`../izyan-triage-delivery-20261126/`.

Task reference: a fast, light triage tool that decides exploitability for a Go
product from an advisory and a pinned snapshot, scales to any CVE without new
code analyzers, and removes work from a human. Success is measured by decided,
correct actions — not by the number of verification contours.

## 1. History shape

| Point | Commits | non-test Go in `internal/` | Package dirs | Docs in `docs/dev/{plans,specs,reports}` |
|---|---:|---:|---:|---:|
| master e351e0f | 292 | 89 files / 1.45 MB | 24 | 11 files / 0.26 MB |
| develop 7ae2277 | +9 | 416 files / 7.48 MB | 61 | 95 files / 2.84 MB |
| develop working tree | uncommitted | ~536 files / ~11 MB | ≥63 | 116 files / 3.73 MB |
| candidate 2bedc85 | 4 | candidate `triage` package alone 79,636 LOC | — | — |

`master..develop` is 9 commits; 99.7% of the diff is one squash (`57271d3`,
+520,037/−13,853). The ~250-commit `consolidation/shadow-base` history is not an
ancestor of `master`; it was flattened into that squash. So the "chain" to audit
is short, and the uncommitted tree carries most of the growth.

## 2. Per-commit verdict

| Commit | Change | Verdict |
|---|---|---|
| `1f79f6f` | module rename | neutral |
| `57271d3` | squash: Product B triage, goanalysis 49k LOC, evidencetools 12k LOC, docs 10.9× | **away** — 5.2× code, 10.9× docs, no measured decision gain |
| `6d38dbe` | admit Go version only when the ticket confirms it | toward (intake correctness), narrow |
| `9036e27` | restore triage/evidence regressions | neutral (tests only) |
| `e7d2ceb` | CI formats changed sources only | neutral |
| `2674532` | isolate implementation snapshot in tests | neutral |
| `eebadf6` | remove private corpus admission from public CI | away-lite — removes the only public decide-rate signal |
| `b88b6b2` | decouple Go tests from the Python harness | neutral |
| `7ae2277` | merge PR: provenance and negative-gate fixes, 14 files | toward-lite, no decision-rate evidence |

Candidate copy:

| Commit | Change | Verdict |
|---|---|---|
| `0c4d7fb` | semantic evidence contracts, v9 shadow route: +4,123 LOC in the triage package | **away** — four more control layers; 0/4 ticket actions |
| `6a06481` | record corpus/qualification status | neutral (honest reporting) |
| `2bedc85` | fail-closed full-request size guard | toward (safety), no decision capability |

## 3. Uncommitted develop tree, by theme

| Theme | Size | Direction |
|---|---|---|
| Rooted census, signed attestation, certificates (`internal/rootedproof` ~6.9k LOC + census code ~9k + evidencetools ~6.6k) | ~22k LOC | **away** — control, not decisions |
| Triage v7 / agent decision loop (triage package to 75.5k LOC) | ~3.5 MB | **away** — decision package exists, but gates dominate |
| Acquisition v4/v5, launcher authority, witnesses | ~10k LOC | **away** |
| Docs: 2026-11-22…27 plans/specs, one 100 KB plan in four versions | +21 files / 0.89 MB | **away** — "months of development" artifact |
| Lanes, CLI, eval harness | large | measurement only; no decision path |
| Product A decision publication (`report`, `finding/project`) | modified | toward-lite, buried in 220 KB report code |

## 4. Recorded outcomes over the same period

| Date | Arm | Decided / correct actions | False-safe |
|---|---|---|---|
| 2026-10-06 | deterministic Product A, VEX-Bench 30 | 28/30 answers, 12/30 correct status; recall 2/7, SCR 43.5% | 1 |
| 2026-10-07 | plain Codex B1, 3×30 | accuracy 95.6%, recall 85.7%, SCR 97.1% | 1 per repeat |
| 2026-10-09 | Qwen plain vs +tools | recall 86→57% (3.6), 100→57% (3.8) | 1→3 and 0→3 |
| 2026-11-17 | triage full arm, Caddy | 1 DECIDED (683 s, 700k tokens) | 0 |
| 2026-11-25 | triage on 10 VEX-Bench cases | **0/10 decided, 0/9 correct actions**, 5/10 technical failures | 0 |
| 2026-11-25 | Product A, 4 VEX-Bench cases | 0 decided, 4 FAILED | 0 |
| 2026-11-26 | shadow cards, 4 tickets | 0 CLOSE/REMEDIATE | 0 |
| 2026-11-26 | corpus-real 38 | 14 decided, 24 expectation failures | 0 |

Plain-agent false-safes also exist (k8s-44487, rancher-47914, podman-48795), so a
model alone is not authoritative. But the trend is unambiguous: six weeks and
~5–7× code growth moved the safe side (false-safe stayed 0) and never moved the
decided side (0 correct actions on the live 10-case set).

## 5. Conclusion

The chain after master does not approach the task. It converts an
under-deciding analyzer into a larger under-deciding analyzer with more
admission, attestation, review and replay contours. The measured bottleneck is
not verification strength: it is that the tool refuses to conclude. The lean
line in `internal/triage` keeps the one thing the data supports — a capable model
finds the answer, and its evidence can be replayed — and removes the contours
that only re-derive the model's own observations.
