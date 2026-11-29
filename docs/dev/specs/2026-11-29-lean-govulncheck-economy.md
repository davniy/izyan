# Lean triage: govulncheck economy

Binding specification for the change. Measured basis: VEX-Bench runs 11–17
(`docs/lean-triage.md`, "Bench results").

## Problem

1. **Cost without quality gain.** With the scan mandatory before every session
   the bench takes 73–85 minutes against 24–30 without it, at equal decided
   and correct counts. 167 case-minutes in run 16: 28 in the call graph, 60 in
   the primary sessions, 80 in the second investigators.
2. **Package-level records mislead the model.** An advisory that names no
   symbols makes govulncheck count every function of the module as vulnerable.
   The trace to an `init` or a client method then reads as reachability: moby
   CVE-2026-39984 is a false positive in all four scan runs and correct in both
   runs without a scan.
3. **Wasted scans.** Two cases of one snapshot scan concurrently (rancher
   pairs), and a scan that failed by memory or time is repeated for every case
   and every run of the same snapshot (up to ten minutes each).
4. **First lazy run (run 17).** Skipping the scan for an accepted `vulnerable`
   answer loses the veto an eager scan gave: moby CVE-2026-39883 is a false
   positive in run 17 and correct in runs 12, 15 and 16, where the scan
   reported the symbol unreachable. And undecided-only scans compete for the
   two scan slots: 52 scan-minutes, of which about 40 are waits (istio waits
   303 s for a 3 s scan), while the slots are held by hopeless five-minute
   scans of rancher and moby snapshots.

## Requirements

### R1. Scan modes

`GovulncheckConfig.Mode` of a new string type with three values; empty means
`lazy`. CLI flag `--govulncheck-mode off|lazy|always` on `izyan triage` and
`izyan triage bench`, default `lazy`; an unknown value is a flag error.

* **off** — no scan is ever started. `Env.GovulncheckScan` stays nil; a
  `govulncheck_*` claim is UNVERIFIED with the existing reason
  ("govulncheck scan is unavailable"). The bench never clamps its workers.
* **always** — today's behavior: the scan runs before the session and its
  observation is pre-measured. The bench clamps workers to the scan slots.
* **lazy** — no scan before the session. After `investigate` returns and while
  at least `govulncheckMinTimeout` remains before the case deadline, one scan
  runs for every answer: a **deciding scan** with the budget of R2.4 when the
  policy did not accept the answer, a **best-effort scan** (R2b) when it did.

### R2. Applying a lazy scan

1. The scan becomes one observation: ID `gov-1`, kind `govulncheck`, args
   `advisoryGoPackagePaths(adv)`, result `RenderGovulncheck(adv, scan)`, hash
   as for the pre-measured observation. It is added to the session's
   observation map and to the seed the second investigators receive;
   `Env.GovulncheckScan` is set. A failed scan (any status but `ok`) is
   recorded the same way, so the model and the report see why.
2. The final answer is verified again (`verifyAnswer`) so the synthesized
   claims and the policy apply: a verified `govulncheck_unreachable` closes an
   undecided `code_not_reachable` answer by itself, corroborates an accepted
   negative, and the existing symbol-gated veto applies.
3. When the answer is still not accepted, the session gets **one** call-graph
   continuation through `sessionResult.Continue`: a user message that carries
   the observation id, the observation text and an instruction stating the
   rules above (unreachable alone decides `code_not_reachable`; reachable
   corroborates `vulnerable` and never replaces lexical evidence; a
   `record=package-level` line is not evidence). The reply is verified like
   any final answer. A failed or non-answering continuation is a warning; the
   previous answer stays. No second call-graph turn.
4. The scan's time budget is the existing one: a third of the remaining case
   deadline per phase, never below `govulncheckMinTimeout`, never past the
   deadline. A scan cut by the deadline leaves the answer as it was.
5. `Decision.Timing.ScanMS` holds the lazy scan's duration;
   `Timing.ModelMS` keeps measuring the primary session with its verification
   and repair turns (the lazy step is not part of it).
6. The system prompt states, without depending on the mode: when the case
   carries no govulncheck observation the call graph was not measured, decide
   from the lexical forms, do not cite `govulncheck_*` claims; the runtime
   may show the measurement later.

### R2b. Best-effort scan for an accepted answer

An accepted answer — any category — already rests on verified evidence; the
scan can only corroborate it or trigger the existing symbol-gated veto. It is
therefore bounded: at most 30 seconds waiting for a scan slot and at most two
minutes of scanning, both inside the case deadline. When the scan cannot start
or finish in that budget the answer stands and the decision carries a warning
naming the reason (`govulncheck did not start: <why>` or
`corroboration budget exhausted`). A best-effort scan never writes a failure
record and never issues a call-graph continuation. A finished `ok` scan is
applied exactly as in R2.1–R2.2 (observation `gov-1`, re-verification, veto);
when the re-verified answer is no longer accepted, the second investigators
run with the measurement as in R2.

### R3. Package-level records

1. `parseGovulncheckStream` reads, from each `osv` entry, whether the record
   lists symbols for any import (`affected[].ecosystem_specific.imports[]
   .symbols`): `GovulncheckOSV.PackageLevel` is true when it lists none. The
   raw stream stays the only authority; a cached stream re-parses with the
   field.
2. `RenderGovulncheck`: a symbol-level finding whose record is package-level
   is written as `level=symbol ... record=package-level`, without `trace:`
   lines, followed by one line:
   `  note: the record names no symbols; govulncheck counts every function of the module as vulnerable, so no trace can show that the vulnerable function is reached`.
3. `appendSynthesizedGovulncheckClaims` synthesizes no `govulncheck_reachable`
   claim for a package-level id; `govulncheck_unreachable` synthesis is
   unchanged (no function of the module called is still a fact).
4. `checkGovulncheckFinding`: `govulncheck_reachable` for a package-level id
   is UNVERIFIED with the reason
   `package-level record: govulncheck counts every function of the module as vulnerable; the trace does not show that the vulnerable function is reached`.
5. The prompt's reachability section describes `record=package-level` in one
   sentence; the existing sentences about advisories without symbols are
   replaced by it.

### R4. Resource savers

1. **Single flight.** Two scans with the same cache key running in one process
   share one execution; the second caller waits for the first result or its
   own context end. The cache is written once.
2. **Failure record.** A scan that ends `timeout` or `failed` (after the
   per-root fallback) writes `<key>.failed.json` next to the stream with the
   status, the reason and the write time. A later scan with the same key
   returns that status with the reason prefixed `cached: ` and does not run
   while the record is younger than 24 hours; an older record is deleted and
   the scan runs. `unavailable` is never recorded.
3. **Database freshness.** The cache key includes the database's last
   modification time read from `<db>/index/db.json` (`modified`), fetched
   once per process and database URL with a ten-second timeout; when it cannot
   be read the key is today's.
4. **Bench clamp** applies only in `always`.

### Non-goals

No per-CVE, per-product or per-class code. No change to the lexical checks or
the policy table beyond R2 and R3. No new model calls in `off` and `always`.

## Acceptance

* `gofmt -l`, `go vet ./...`, `go test ./internal/triage/ ./cmd/izyan/` pass.
* Tests cover: the three modes through `Run` (off: no binary call; lazy: no
  call after an accepted `vulnerable` answer, a call otherwise, the
  observation reachable by fallbacks); the call-graph continuation (decides on
  unreachable, keeps the previous answer on failure, never twice); package-level
  parsing, rendering, synthesis and check; single flight; the failure record
  and its expiry; the key change on a database modification time; the clamp
  per mode.
* One bench run in `lazy` mode by the main agent, compared with runs 11–12
  and 15–16.
