# agent_auto benchmark controller

Task 9 control plane for the LLM-first triage benchmark. The controller does
not implement an agent loop: it freezes the execution protocol, invokes the
real `izyan eval vex-triage execute` command and audits the immutable
`vex-triage-run.v2` records that command writes.

## Layout

```text
<results>/<experiment>/
  protocol/freeze.json      # models, families, prompts, tools, limits, policy,
                            # scorer, image, CLI digest, selected cases
  commands/<arm>/           # exact argv + stdout/stderr, written once
  runs/freeze.json          # the CLI's execution freeze
  runs/attempts/<key>/      # immutable attempt:
    input/prepared-case.json  # the only agent-visible case file
    vex-triage-run.json       # role-specific prompts/exchanges/usage/outputs
    run/                      # agentauto transcripts, audit, decision package
  status.json               # written once; executed only for real run records
```

Ground truth, task IDs, control joins (`bundle/control/control-joins.json`)
and sibling cases stay outside `runs/attempts`. `assert_isolation` rejects
control/GT/neighbor material and escaping symlinks inside an attempt.

## Protocol

`protocol.freeze_protocol` writes the pins once. A later invocation with a
different model, family, prompt contract, tool registry, limits, policy,
scorer, image, CLI digest, case set or repeat count raises
`FreezeConflictError`. The fixed repeats and arms (`full`, `single_agent`)
are part of the freeze; the single-agent arm uses the same investigator model,
prompt, tools and inputs without the reviewer.

## Usage

```python
from eval.agent_auto.controller import run_experiment
from eval.agent_auto.protocol import ARM_FULL, ARM_SINGLE_AGENT

pins = {
    "schema": "agent-auto-protocol/1",
    "experiment_id": "task9-smoke",
    "code_commit": "worktree",
    "cli_sha256": "...",
    "input_bundle_sha256": "...",
    "task_file_sha256": "...",
    "image": "local-process",
    "toolchain": "go1.26",
    "tool_registry_version": "triage-readonly-tools/1",
    "prompt_contract": "...",
    "prompt_schema_version": "prompt-input.v1",
    "assessment_schema_version": "assessment.v4",
    "policy_hash": "...",
    "scorer_version": "triage-score.v1",
    "investigator": {"model": "...", "family": "..."},
    "reviewer": {"model": "...", "family": "..."},
    "limits": {
        "max_steps": 10,
        "max_tool_calls": 20,
        "max_source_bytes": 1048576,
        "timeout_seconds": 900,
    },
    "repeats": 1,
    "arms": [ARM_FULL, ARM_SINGLE_AGENT],
    "selected_cases": ["vex-..."],
}
run_experiment(
    "eval/agent_auto/runs",
    experiment_id="task9-smoke",
    bundle="eval/agent_auto/runs/task9-smoke/bundle",
    izyan="/tmp/izyan-task9",
    cases=pins["selected_cases"],
    arms=pins["arms"],
    repeats=pins["repeats"],
    pins=pins,
    env={...},  # LLM_* configuration; never logged
)
```

The controller records `executed` only for records with
`status == "executed"`, `attempted == true` and `executed == true`; a command
failure or a metadata-only run leaves `status.json` at `not_executed`.
Scoring is Task 10 and deliberately absent here.
