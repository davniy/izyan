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

The official decision and VEX remain UNKNOWN / under_investigation. The separate semantic object in decision.json records the proposal, review, cited evidence, recommendation and reason. A `requires_configuration` or `code_not_reachable` proposal can describe the product's source defaults or shipped code. The reviewer accepts the measured profile by citing a first-party read from it in a claim. The recommendation uses the original scope, prerequisite, exclusion and boundary. For a proposal of `code_not_reachable` with no deployment assumption, the reviewer can narrow acceptance to a fully specified source profile. Izyan replays the profile's source measurements and requires a read of the product's own code. The resulting `NOT_AFFECTED` recommendation carries the scope and evidence in the report. An effective setting or a network boundary that depends on the real deployment needs independent deployment evidence. An unresolved proposal keeps its reasons and gives the analyst a `next_check`.

Each model gets one final response to correct invalid citations or withdraw unsupported claims within its existing budget. To repair a profile, the author can reuse a cited product read or make one additional source measurement in the same session, then finalize. Izyan checks the profile's fields and citations before review, then replays its source measurements once before publishing the recommendation. The case budget reserves time for that replay. The report records the initial citation issue. A future VEX publication flow can use this record and capture the analyst's approval. Automated publication requires an explicit approval policy and separate validation on held-out projects.

Before handing an unresolved case to an analyst, Izyan applies its existing snapshot checks for measured non-reachability, absent modules, fixed code and unaffected releases. An investigator proposal that already requires deployment confirmation goes directly to these checks, since another opinion on the same proposal cannot establish the missing fact. If the checks leave the case open and the deadline permits, Izyan runs one additional investigation with the existing observations, the reason the case is open and the machine-checkable policy. The continuation is limited to 150 seconds, six model calls and four tool calls, subject to the case's remaining budget and configured session limits. It can recover a configuration-related recommendation when the advisory prerequisite is verified absent from the build. A configuration default alone does not establish that result. The report records the verification claims and how the first assessment ended.

If the independent reviewer has not assessed the proposal, an uncertain continuation can produce an `EXPLOITABLE` recommendation when its verified affected-version and code-use facts satisfy the existing positive policy after replay. An independent evidence gap requires a supported proposal from the continuation. The report keeps the unresolved questions about actual deployment.

A positive continuation rejected by the policy can answer once more within the same call and time limits. It receives the failed verification and uses existing measurements. A refuted decisive claim blocks this repair. The revised proposal must pass the same policy.

Install `govulncheck` and enable module downloads when the snapshot's dependencies can be fetched. This lets Izyan inspect dependency source and measure symbol reachability in the build. With module downloads enabled, the experimental path measures `go list -deps -test` for advisory packages in the root module and records package inclusion and direct importers. A shipped-code profile can cite this graph alongside a first-party read. Replay uses the recorded platform, tags and module mode. The graph covers the measured root build and leaves nested modules, workspaces and other build profiles outside its scope. Failed or changed measurements cannot support a scoped recommendation. An exact module-name lookup supplies module identity and version information.

## Benchmark

Use fresh, different output directories with identical cases, investigator model, timeout, scan mode and module-source settings. When resuming a semantic run, the benchmark reruns cases if either requested model name changes or the stored result comes from a different review protocol. Use a fresh directory when changing other evaluation settings. Scoped recommendations carry `configuration_scope` and `configuration_boundary` in the case rows.

```sh
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-base --model investigator \
  --download-modules --govulncheck-mode always
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-semantic --model investigator \
  --semantic-review-model reviewer --download-modules --govulncheck-mode always
```

Experimental metrics.json labels evaluation as semantic_recommendation. Only benchmark aggregate/row verdicts and accepted flags are projected from the recommendation; case artifacts remain UNKNOWN. Compare decided rate, accuracy, false-safe, false-positive, and review time, especially on held-out corporate projects. Compare equal time budgets; no tuning on held-out cases. Do not use benchmark projection as a production verdict. If there is no substantial improvement, discard the experiment rather than build another verification framework.

## Interpreting repeated evaluations

Keep the source decision, the reviewed analyst recommendation and the benchmark score separate. The decision records the observations and their scope. The reviewer can accept a recommendation within that scope. Only the scoring layer reads the reference labels. Both table formats and the aggregate counts use the same task projection. An accepted recommendation about one build cannot close an unscoped benchmark task.

In the 30-task comparison, the uniform run yielded 20 correct decisions, two false positives, eight abstentions and zero false-safe decisions. Applying a second review to all eight abstentions yielded one additional correct recommendation, six abstentions and one execution failure. Subsequent targeted retries brought the combined total to 22 correct, three false positives and five abstentions. These retries changed the executable or settings. Their combined score measures diagnostic progress and cannot establish the accuracy of a single release.

The transport repair recovered a response that was a false positive. Track transport success separately from decision quality. A second review using the same model can repeat the first model's assumptions. For the next comparison, freeze the executable, model, input snapshots, profile selection, retry conditions and time budget before evaluating any labels. Count failures in the denominator. Report how many previously open tickets were resolved correctly, how many were resolved incorrectly and how many still require a human. Treat the absence of false-safe decisions on this small sample as an observation limited to the sample.
