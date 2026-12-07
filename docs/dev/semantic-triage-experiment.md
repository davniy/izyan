# Semantic triage experiment

Hypothesis: generic measurement tools plus independent semantic review will generalize to unseen products better than a fixed proof-form policy. This is a separate opt-in path, not a change to the default engine.

Build from this branch. Use an approved LLM endpoint for both models. The reviewer can be a different model (recommended).

```sh
izyan triage --repo /path/to/snapshot --cve CVE-ID --out ./baseline --model investigator
izyan triage --repo /path/to/snapshot --cve CVE-ID --out ./semantic --model investigator --semantic-review-model reviewer
```

The semantic run uses existing snapshot/advisory preparation and tools. One investigator and one independent reviewer each use the existing bounded tool session. The reviewer sees the proposal and its cited observations and may investigate independently. The code only checks the answer format and whether references resolve to successful observations. It does not interpret claim semantics or apply policy forms, gates, runtime closures, repairs of evidence, or fallback investigators. Protocol repair remains. Both sessions share the original case deadline and have individual tool/call budgets; the investigator gets at most two thirds of the remaining time, reserving the rest for review. Lazy govulncheck is measured before the sessions in this mode; use the same explicit scan mode for both comparison runs.

The official decision and VEX always remain UNKNOWN / under_investigation. The separate semantic object in decision.json contains the proposal, review, cited evidence, recommendation and reason. Model agreement is not proof. Human review is required. If the reviewer disagrees, abstains, fails, or cites unavailable evidence, the recommendation is uncertain.

## Benchmark

Use fresh, different output directories with identical cases, model, timeout, scan mode and module-source settings.

```sh
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-base --model investigator --govulncheck-mode always
izyan triage bench --tasks tasks.jsonl --repos-dir snapshots --out bench-semantic --model investigator --semantic-review-model reviewer --govulncheck-mode always
```

Experimental metrics.json labels evaluation as semantic_recommendation. Only benchmark aggregate/row verdicts and accepted flags are projected from the recommendation; case artifacts remain UNKNOWN. Compare decided rate, accuracy, false-safe, false-positive, and review time, especially on held-out corporate projects. Compare equal time budgets; no tuning on held-out cases. Do not use benchmark projection as a production verdict. If there is no substantial improvement, discard the experiment rather than build another verification framework.
