# Lean triage: advisory entries, toolchain and controls on the path

Binding specification. Basis: two read-only investigations of the six false
positives of the fourth corporate run (reports kept for the implementers at
`.superpowers/sdd/2026-11-30-lean-triage-controls/corp-fp.md` and
`safe-env.md`) and what master and develop already measure for "safe
environment" decisions. Every rule is generic.

## Problem

1. **A route and a version from different advisory entries.** CVE-2026-46600
   has two Go entries: the standard library (`net`, fixed in Go 1.26.6) and
   `golang.org/x/net/dns/dnsmessage`. The product reaches the first through
   a dependency; the second is absent. The tool published `vulnerable` on a
   `module_version` of `golang.org/x/net` paired with a transitive route to
   `net`; the product's Go toolchain was never measured (the prompt said
   `Go version: (unknown)`; the model borrowed the scanner's toolchain).
2. **Two accepted fallbacks with opposite verdicts.** The same case had an
   accepted `requires_configuration` answer with a verified quote; the first
   accepted fallback in configuration order — `vulnerable` — was published.
3. **The control is one hop away and never in the prompt.** CVE-2026-77405:
   the product sets `MinVersion: tls.VersionTLS12` in the function that builds
   the `*tls.Config` passed to the reaching call; the prompt showed the
   reaching function and its callers, not the callee that builds the argument,
   and seeded no search for `MinVersion` because the advisory names it in
   plain prose, not in backticks. The model answered `vulnerable` without a
   single tool call.
4. **The origin of the vulnerable operation's input is not measured.** CVE-
   2026-32287 (XPath expressions compiled from configuration) and CVE-2026-79921
   (the broker address is administrator-configured) were closed by the human on
   where the input comes from; the tool has no fact about the argument of the
   reaching call, and `vulnerable` is accepted without any counter-hypothesis.

## Requirements

### E1. Every claim names the advisory entry it rests on

Each Go entry of the advisory gets a stable index in order of appearance.
`module_version`, `transitive_import`, `occurrence`, `symbol_present`,
`symbol_live` and `absence` claims record, at verification time, the entry
whose package, import path or symbol they matched (`Claim.Entry int`,
runtime-only, `-1` when none). For `vulnerable`, the `module_version` claim
and every reachability claim must name the same entry; a form assembled from
claims of different entries is rejected with reason
`vulnerable needs the module version and the reachability from one advisory entry; mixed: <entries>`.
For `code_not_present` and `code_not_reachable`, every Go entry must be
closed by its own claims before the category is accepted; a form that closes
one entry while another is open is rejected with reason
`<category> closes entry <i> (<package>) but not entry <j> (<package>)`.

### E2. The standard library is versioned by the enforced language minimum

New observation `toolchain` with no arguments. It reads `go.mod` of the
snapshot: the `go` directive (the enforced language minimum) and the
`toolchain` directive when present (a suggestion, not a measurement of the
toolchain that built the product). Canonical text:
`toolchain minimum=<go directive|none> toolchain=<directive|none> status=minimum|unknown toolchain_status=enforced|suggested|none`
followed by exactly one `limitation <text>` when the measurement is not an
exact build fact: `the go directive is a lower bound; the build toolchain is
not pinned in the snapshot`, `the toolchain directive is a suggestion; the
build toolchain is not measured`, or `no usable Go toolchain version is
recorded in go.mod`. It is pre-measured for every advisory that has a
`stdlib` entry. A `module_version` claim whose subject is `stdlib` verifies
`not_affected` only when the enforced `go` minimum is at or above every fixed
version of the scoped entry under Go's own version ordering (`go/version`;
the language version `1.26` sorts below the release `1.26.0` and its
candidates). A `toolchain` directive at or above every fix with a lower `go`
directive, an exact release want, or an `affected` want is UNVERIFIED with the
applicable limitation; there is no measured installed toolchain. The runtime
release closure (closing spec C2) treats a `stdlib` entry the same way.

### E3. Conflicting accepted fallbacks decide nothing

When more than one second investigator is accepted and their verdicts differ
(`EXPLOITABLE` against `NOT_AFFECTED`), the published verdict is `UNKNOWN`;
the decision records, as an open question, the investigators and their
categories, and the claims of each stay in the report. Accepted fallbacks that
agree are published as today.

### E4. Control identifiers are searched

`advisoryControlTokens(adv)` extracts from `adv.Summary` and `adv.Details`
the Go-looking identifiers that are not inside backticks: tokens of letters,
digits, `_` and `.` that either contain a `.` between two identifier
characters (`tls.Config`, `tls.VersionTLS12`) or have two uppercase letters
after the first character (`MinVersion`, `GetBool`), excluding the advisory's
own package paths and symbols (they are already searched) and anything that
starts with `CVE-`, `GHSA-` or `GO-`; deduplicated, in order, at most six. The
pre-measured pass seeds `search <token> first_party` for each, next to the
prerequisite searches. When at least one of them has first-party hits, the
user prompt's reaching-site group ends with one line per hit token:
`control candidate: <token> at <path>:<line>`.

### E5. The arguments of a reaching call are read

For each selected reaching function, each reaching call argument that is a
plain identifier, a selector on an identifier, or a call is traced inside the
function to its source: a call to a first-party function or method, a field of
a parameter or of the first-party configuration, a literal, or unknown. The
reaching read gains a header line per argument:
`arg <position>: <text> <- <call|field|literal|unknown> <description>`.
For an argument sourced from a first-party call, the callee's declaration is
read too when it is in first-party code (one hop only, at most four such reads
in total, inside the reaching-site budget), and its line is
`arg <position> built by <function> at <path>:<line>`.

### E6. A counter-hypothesis before a positive is published

When the primary's accepted category is `vulnerable` and the pre-measured
control searches (E4) have first-party hits or an argument source (E5) names a
first-party callee or configuration field, the runtime issues one continuation
turn: `{"control_check": {"hits": [...], "args": [...], "instruction": "The
advisory names <tokens>; first-party code sets or reads them at <locations>,
and the reaching call receives <arguments> from <sources>. Before answering
vulnerable, decide whether a control the product applies at that site, or the
origin of that input, makes the vulnerability not exploitable; if so answer the
matching requires_* or *_protected category and quote the construction or the
configuration load. Reply with the complete final answer."}` The reply is
verified like any final answer; a failed continuation keeps the previous
answer. When the final answer is still `vulnerable`, the decision records the
hits and argument sources as an open question
`control candidates were not addressed: <tokens/locations>`.

### E7. The prompt names the control categories

One rule in the method section and one in the `*_protected` and
`requires_environment` category texts: the reaching-site reads show where each
argument of the reaching call comes from; a first-party function that builds
the argument and applies what the advisory says is missing (a minimum
protocol version, a sanitizer, a size limit, an explicit validation) is a
control — answer the matching `*_protected` category and quote the
construction; an argument that comes only from configuration files is an
environment fact — answer `requires_environment` and quote the configuration
load; state in the summary that the trust in that configuration is an
assumption. The runtime annotates each such quote with `control_on_path`:
true when the quoted line lies in a function on the reaching path (the
reaching function, one of its caller frames, or a callee that builds an
argument), false otherwise.

## Non-goals

Deploy-manifest and perimeter classification (master's `internal/exposure`):
its own records show `perimeter_protected` producing false-safes on
`rancher-47914` and `k8s-3121`, and listener locality never establishes trust;
the facts may be ported later for inbound advisories, the category is not
adopted. The typed condition catalog, the deployment projection, the release
entrypoint inventory and the offline false-safe evaluation are control
orchestration or heavy tooling, not measurement; they are not ported.

## Acceptance

* `gofmt -l`, `go vet ./...`, `go test ./internal/triage/ ./cmd/izyan/` pass.
* Fixtures: an advisory with two entries where the module of one and the route
  of the other are both verified → `vulnerable` rejected with the mixed
  reason; a negative that closes one of two entries → rejected naming the open
  entry; `go.mod` with a `toolchain` directive inside the affected range →
  `module_version stdlib` verifies as affected, at or above the fix → not
  affected; `go.mod` with only `go 1.25` and a fix at 1.26.6 → UNVERIFIED with
  the limitation; two accepted fallbacks with opposite verdicts → `UNKNOWN`
  and the open question; `MinVersion` and `tls.Config` extracted from prose,
  `CVE-2026-77405` and `GO-2026-5942` not; a reaching call whose argument is
  assigned from a first-party call → header line and callee read; a literal
  and an unknown source → header line, no read; an accepted `vulnerable` with
  control hits → one continuation turn, the hits recorded as an open question
  when the answer stays `vulnerable`; no continuation without hits or
  argument sources; `control_on_path` true for a quote in the reaching
  function, its caller or its argument's callee, false elsewhere; the three
  recorded k8s false-safes stay closed.
* VEX-Bench in `lazy` mode with reasoning `low`: false-safe stays 0. The
  corporate set is re-run and the six false positives are reported.
