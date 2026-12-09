# Semantic triage experiment

Hypothesis: generic measurement tools plus independent semantic review will generalize to unseen products better than a fixed proof-form policy. This is a separate opt-in path, not a change to the default engine.

Build from this branch. Use an approved LLM endpoint for both models. The reviewer can be a different model (recommended).

```sh
izyan triage --repo /path/to/snapshot --cve CVE-ID --out ./baseline --model investigator \
  --download-modules --govulncheck-mode always
izyan triage --repo /path/to/snapshot --cve CVE-ID --out ./semantic --model investigator \
  --semantic-review-model reviewer --download-modules --govulncheck-mode always
```

The semantic run uses existing snapshot/advisory preparation and tools. One investigator and one independent reviewer each use the existing bounded tool session. The reviewer sees the proposal and its cited observations and may investigate independently. The code checks the answer format and whether references resolve to successful observations. Semantic review bypasses the policy forms, gates, runtime closures, and fallback investigators. Both sessions share the original case deadline and have individual tool and call budgets. The investigator gets at most two thirds of the remaining time, reserving the rest for review. Lazy govulncheck is measured before the sessions in this mode. Use the same explicit scan mode for both comparison runs.

The experimental result is a decision for an analyst. The reviewer evaluates the evidence for the investigator's proposed category. An `accept` assessment endorses the proposal with cited observations. A `needs_evidence` assessment identifies the missing fact and how to verify it. A `contradicted` assessment identifies the contradiction and cites the evidence. Both blocking assessments record a `decisive_issue` for the analyst. The reviewer can return the assessment directly or inside the `final` object.

The official decision and VEX remain UNKNOWN / under_investigation. The separate semantic object in decision.json records the proposal, review, cited evidence, recommendation and reason. A `requires_configuration` or `code_not_reachable` proposal can describe the product's source defaults or shipped code. Both roles must agree on the scope, advisory prerequisite, excluding fact and boundary. For a proposal of `code_not_reachable` with no deployment assumption, the reviewer can narrow acceptance to a fully specified source profile. Izyan replays the profile's source measurements and requires a read of the product's own code. The resulting `NOT_AFFECTED` recommendation carries the scope and evidence in the report. An effective setting or a network boundary that depends on the real deployment needs independent deployment evidence. An unresolved proposal keeps its reasons and gives the analyst a `next_check`.

Each model gets one final response to correct invalid citations or withdraw unsupported claims within its existing budget. The investigator and reviewer can also clarify a source profile once using the already measured source observations. The report records the initial citation issue. A future VEX publication flow can use this record and capture the analyst's approval. Automated publication requires an explicit approval policy and separate validation on held-out projects.

Before handing an unresolved case to an analyst, Izyan applies its existing snapshot checks for measured non-reachability, absent modules, fixed code and unaffected releases. An investigator proposal that already requires deployment confirmation goes directly to these checks, since another opinion on the same proposal cannot establish the missing fact. If the checks leave the case open and the deadline permits, Izyan runs one additional investigation with the existing observations, the reason the case is open and the machine-checkable policy. The continuation is limited to 150 seconds, six model calls and four tool calls, subject to the case's remaining budget and configured session limits. It can recover a configuration-related recommendation when the advisory prerequisite is verified absent from the build. A configuration default alone does not establish that result. The report records the verification claims and how the first assessment ended.

An uncertain continuation can still produce an `EXPLOITABLE` recommendation when its verified affected-version and code-use facts satisfy the existing positive policy after replay. Such a recommendation describes the analyzed snapshot. The report keeps the unresolved questions about actual deployment.

Install `govulncheck` and enable module downloads when the snapshot's dependencies can be fetched. This lets Izyan inspect dependency source and measure symbol reachability in the build. With module downloads enabled, the experimental path also measures `go list -deps -test` for advisory packages and records whether they enter the build graph and which packages directly import them. Failed or unavailable measurements supply diagnostics. An exact module-name lookup supplies module identity and version information.

## Benchmark

Use fresh, different output directories with identical cases, investigator model, timeout, scan mode and module-source settings. When resuming a semantic run, the benchmark reruns cases if either requested model name changes or the stored result comes from a different review protocol. Use a fresh directory when changing other evaluation settings. Scoped recommendations carry `configuration_scope` and `configuration_boundary` in the case rows.

```sh
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-base --model investigator \
  --download-modules --govulncheck-mode always
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-semantic --model investigator \
  --semantic-review-model reviewer --download-modules --govulncheck-mode always
```

Experimental metrics.json labels evaluation as semantic_recommendation. Only benchmark aggregate/row verdicts and accepted flags are projected from the recommendation; case artifacts remain UNKNOWN. Compare decided rate, accuracy, false-safe, false-positive, and review time, especially on held-out corporate projects. Compare equal time budgets; no tuning on held-out cases. Do not use benchmark projection as a production verdict. If there is no substantial improvement, discard the experiment rather than build another verification framework.
