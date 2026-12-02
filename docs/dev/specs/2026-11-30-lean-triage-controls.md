# Lean triage: advisory entries, toolchain and controls on the path

> The closed designs of this line live in `docs/dev/history/features/`: `2026-11-30-lean-triage-gates-design.md` and `2026-11-30-lean-triage-closing-design.md`.
> This file is the record of the current forms and open items.

Binding specification. Basis: two read-only investigations of the six false
positives of the fourth corporate run (kept with the implementation record)
and what master and develop already measure for "safe environment" decisions.
Every rule is generic.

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

## E8. Advisory precondition not used (architect, 2026-12-01)

### E8.0 Delivery shape (podelu review of this design, binding)

The semantics of E8.1–E8.10 stand; the mechanism is collapsed to one check:

* **One composite check `precondition_not_used`.** The model authors one decisive claim — `subject` the token exactly as the advisory spells it, `quote` the advisory sentence that states it — plus the ordinary vulnerable-code presence claim. The check performs, internally and in order: the verbatim quote span of the resolved advisory's `Summary`/`Details` containing the token; the token's binding to exactly one declaration in the affected module (and, for a qualified token, to a package whose basename is the qualifier); the exact token's absence from `first_party`; `symbol_not_live` of the token's last segment over `all_go`; and the entry stamp. Each failed part refuses with the E8.6 reason naming it; the claim's reason records every passed part. The advisory text is trusted runtime input: no `advisory_quote` check, no synthesized public guard claim, no new observation kind.
* **One basis under `requires_configuration`**: `precondition_not_used` plus the vulnerable-code presence bound to the same entry; entry-aware; the control-on-path veto is skipped only when this complete basis holds.
* **Cut** (P3/P4): a separate public claim per subcondition, a precondition phrasing catalog, support for arbitrary configuration or dynamic feature use, a separate dependency-wrapper implementation.
* **Fixtures.** P1: grpc acceptance, caddy counter-case, first-party wrapper through an alias, bad token, multiple entries. P2: unavailable dependency source.
* **Proof.** Package tests, then a targeted run of the five tickets and the caddy case; no full run for this change.

# E8 — Advisory precondition not used

## E8.1 Decision

**Disposition: ADAPT. Priority: P1.**

The proposal addresses the current corporate gap: the vulnerable grpc implementation and its symbols are present and live, but the advisory says exploitation requires a product-created xDS server, and the product never invokes the constructor.

The form is **sound only as a narrow, entry-bound basis under `requires_configuration`**. A first-party lexical absence by itself is not sufficient. The runtime must also prove that the callable precondition symbol has no call sites in the measured build closure. If that proof cannot be made, the result remains `UNKNOWN`.

The form must not become a general “the model says this feature is unused” escape hatch.

The three relevant choices are:

1. **Keep the current forms** — safe, but leaves CASE-A and equivalent tickets unresolved.
2. **Accept the proposal literally** — closes the tickets, but is unsound for aliases, wrappers, unavailable dependency source, and weak token attribution.
3. **Use a narrow precondition form with a runtime anti-wrapper guard** — closes the grpc case while conservatively refusing indirect or unmeasurable use.

Choose option 3.

---

## E8.2 Meaning and exact applicability

The new basis is:

```text
requires_configuration:
  precondition_not_used
```

It means:

> The advisory explicitly states that the vulnerable behavior requires a particular callable API or constructor; the product does not use that callable precondition; the vulnerable implementation may nevertheless be present and reachable.

It applies only when all of the following hold:

1. The advisory contains a verbatim, causal statement connecting the vulnerable behavior to a named precondition token.
2. The token is an exact Go callable symbol, such as `xds.NewGRPCServer`.
3. The token resolves uniquely to a declaration in an advisory-named package or its affected module source.
4. The product has no first-party occurrence of the token's exact advisory spelling.
5. The canonical callable symbol has no call sites in the measured build closure.
6. The vulnerable code is verified present and bound to the same advisory entry.
7. Every decisive claim is verified. Any refuted or unverified decisive claim produces `UNKNOWN`.

This form does **not** apply to:

- a product-local runtime flag;
- an arbitrary configuration value;
- a condition inferred only from the product source;
- a token that is merely mentioned in the advisory;
- a non-callable or dynamically resolved mechanism that the existing measurements cannot prove unused;
- an advisory whose relevant dependency source or call graph is incomplete.

For those cases, the existing `requires_configuration`, `requires_environment`, control-protected forms, or `UNKNOWN` remain appropriate.

---

## E8.3 Minimal claims and runtime checks

### Claims the model must supply

The model must supply these decisive claims:

| Claim | Required subject/scope | Purpose |
|---|---|---|
| `advisory_quote` | `subject=<exact token>`, `want=summary|details`, exact quote | Proves that the advisory, not the model, states the precondition |
| `absence` | exact token spelling, `scope=first_party` | Proves the product does not contain the advisory's exact token |
| `symbol_present` or `occurrence` | vulnerable symbol/code, dependency scope (`module:<path>` or `vendor`) | Proves the vulnerable implementation is present |

The vulnerable-code claim must bind to the advisory entry being closed. A symbol in an unrelated package must not satisfy the form.

A `module_version` claim is not required for this basis when the vulnerable code itself is verified in the affected dependency source. If the model supplies one as decisive, it must verify and bind to the same entry; otherwise it vetoes the answer like any other failed decisive claim.

### Runtime-only anti-wrapper guard

The runtime must add and verify one mandatory guard derived from the advisory token:

```text
symbol_not_live
subject=<canonical callable symbol, normally the final identifier>
scope=all_go
```

For `xds.NewGRPCServer`, the canonical symbol is `NewGRPCServer`.

This guard uses the existing declaration, search, call-site, source-closure, and call-graph machinery. It must detect:

- direct calls;
- calls through an import alias;
- calls from a first-party wrapper;
- method values and selector calls handled by the existing symbol checker;
- calls from vendored or materialized dependency source.

The model need not author this guard separately. It is a runtime requirement of the `precondition_not_used` basis and should be recorded as a synthesized verified or failed claim in the decision evidence.

The form is accepted only when the guard is `VERIFIED`. If it is `REFUTED` or `UNVERIFIED`, the negative answer is rejected.

This is the critical correction to risk (b). For example:

```go
import grpcxds "google.golang.org/grpc/xds"

func newXDSserver() *grpc.Server {
	return grpcxds.NewGRPCServer()
}
```

The exact advisory spelling `xds.NewGRPCServer` may be absent from first-party text, but the canonical symbol has a first-party call site. The runtime guard therefore refuses the form.

If the dependency source needed to establish the call graph is unavailable, the runtime must not treat that as absence:

```text
cannot prove advisory precondition <token> unused: call-graph/source coverage is incomplete
```

It must return `UNKNOWN`.

### Advisory quote verification

`advisory_quote` is a deterministic check over the resolved advisory's `Summary` or `Details`. The quote must be a verbatim contiguous span of that field and must contain the exact token.

It should be backed by the normal observation contract: the intake phase should expose a bounded advisory-text observation, and the claim must cite that observation. No network fetch or model-provided advisory text is trusted during verification.

The check must also verify that the token is uniquely attributable:

- it is a valid Go identifier or selector;
- its declaration is found in an advisory-named package or affected module;
- the declaration is unique enough for the runtime to identify the callable;
- the token is not merely a package name, prose noun, file name, or vulnerable symbol unrelated to the precondition.

A token that cannot be uniquely bound is rejected rather than guessed.

---

## E8.4 Supported advisory wording

The prompt should direct the model to inspect the advisory before searching the product. It should look for causal precondition wording such as:

- “servers created with `X` …”
- “constructed using `X` …”
- “applications that use `X` …”
- “when `X` is enabled …”
- “only when `X` …”
- “the issue occurs for objects created through `X` …”

The model must distinguish:

- an advisory statement that identifies the API needed to enter the vulnerable state; from
- a product-local branch such as `if h3ok {`, which is an ordinary runtime gate and must remain subject to the control-on-path rule.

The model must copy the token exactly as written by the advisory. It must not replace `xds.NewGRPCServer` with `HandleStreams`, `RouteAndProcess`, “xDS”, or an inferred wrapper name.

The initial implementation should support only direct callable preconditions. It should not attempt to classify arbitrary natural-language conditions or configuration schemas.

---

## E8.5 Worked example: CASE-A

The advisory states:

> “servers created with `xds.NewGRPCServer()` allow `internal/transport/http2_server.go` to accept an RPC … while `RouteAndProcess` … indexes the empty slice”

The model should identify:

```text
precondition token: xds.NewGRPCServer
vulnerable code: RouteAndProcess (or the advisory's bound vulnerable symbol)
```

It should propose:

```json
{
  "category": "requires_configuration",
  "claims": [
    {
      "check": "advisory_quote",
      "subject": "xds.NewGRPCServer",
      "want": "details",
      "quote": "servers created with xds.NewGRPCServer() allow internal/transport/http2_server.go to accept an RPC … while RouteAndProcess … indexes the empty slice",
      "role": "decisive"
    },
    {
      "check": "absence",
      "subject": "xds.NewGRPCServer",
      "scope": "first_party",
      "role": "decisive"
    },
    {
      "check": "symbol_present",
      "subject": "RouteAndProcess",
      "scope": "module:google.golang.org/grpc",
      "role": "decisive"
    }
  ]
}
```

The runtime additionally verifies:

```text
symbol_not_live subject=NewGRPCServer scope=all_go
```

The expected result is:

- `RouteAndProcess` or the vulnerable implementation: present;
- grpc's internal vulnerable symbol: possibly live through grpc's own `server.go`;
- exact constructor token: absent from first-party code;
- canonical constructor symbol: not live anywhere in the measured closure;
- advisory quote: verified;
- result: `NOT_AFFECTED`, basis `precondition_not_used`.

The existing `symbol_not_live` guard is deliberately stronger than “not called by first party”: any observed call in the closure causes refusal. That can produce `UNKNOWN` for dead or irrelevant dependency wrappers, but it does not produce a false-safe.

---

## E8.6 Refusal reasons

The policy should use stable, actionable reasons.

### Missing or invalid advisory evidence

```text
requires_configuration precondition form requires a verified advisory quote naming the precondition token
```

```text
advisory quote for <token> is not a verbatim span of the advisory
```

```text
advisory quote for <token> does not state a supported causal precondition
```

```text
precondition token <token> is not a uniquely resolved callable in an advisory-named dependency
```

### Missing product/dependency evidence

```text
requires_configuration precondition form requires a verified absence of <token> in first_party
```

```text
requires_configuration precondition form requires verified presence of the vulnerable code
```

```text
cannot prove advisory precondition <token> unused: call-graph/source coverage is incomplete
```

### Direct or indirect use

```text
advisory precondition token <token> occurs in first_party
```

```text
advisory precondition token <token> is live in the build closure; a wrapper or dependency call may use it
```

The second reason is used when the synthesized `symbol_not_live` guard is refuted. It should not attempt to distinguish “direct product use” from “dependency wrapper use” unless the existing graph has proved that distinction.

### Entry coverage

The basis is entry-sensitive. If it closes one entry but another present entry remains open, use the existing partial-coverage convention:

```text
requires_configuration closes entry <i> (<package>) but not entry <j> (<package>)
```

If the precondition claim itself is ambiguous across multiple advisory entries, refuse it rather than selecting one.

---

## E8.7 Composition with the control-on-path veto

The existing control-on-path veto remains unchanged for ordinary controls.

A `precondition_not_used` answer is a different proof:

- the advisory says that use of a particular API is required;
- the runtime proves that API is not called;
- therefore a reachable vulnerable symbol does not, by itself, defeat the proof.

Accordingly, a verified `govulncheck_reachable` claim does **not** trigger the normal control-gap refusal when the accepted basis is the complete `precondition_not_used` form.

The exemption is narrow and structural. It applies only when all of these are verified:

1. `advisory_quote`;
2. first-party `absence`;
3. runtime `symbol_not_live` anti-wrapper guard;
4. vulnerable-code presence;
5. the precondition token is uniquely bound to an advisory dependency.

A model cannot evade the veto by calling an arbitrary product quote an advisory precondition.

For the caddy counter-case, `if h3ok {` is a product runtime gate, not an advisory callable precondition. There is no valid `advisory_quote`/token binding, so the new exemption is unavailable. The existing control-on-path policy must continue to reject the false-safe `requires_configuration` answer.

---

## E8.8 Composition with per-entry obligations

The precondition basis is an **entry-closing negative form**.

When it verifies, it closes the present advisory entry associated with the vulnerable-code claim even though:

- the vulnerable path is present;
- the vulnerable symbol may be live;
- `symbol_absent` and `symbol_not_live` claims for the vulnerable symbol would be false.

This is necessary for the grpc case. The obligation is not “prove `HandleStreams` absent”; it is “prove the advisory's required constructor is not used.”

For advisories with multiple present entries:

- each entry needs its own complete precondition form, or another complete negative form;
- one precondition form must not close the whole advisory;
- open entries produce the existing `policy.obligations`;
- an accepted form for one entry plus an uncovered entry produces `UNKNOWN`, with the open entry named in the reason;
- the continuation prompt should ask for the open entry's paths and symbols, not repeat obligations for the entry already closed by `precondition_not_used`.

Supporting claims do not complete the form. The quote, absence, presence, and synthesized anti-wrapper guard are decisive for this basis. Any failed decisive claim vetoes the category.

---

## E8.9 Regression fixtures

The following fixtures are required.

1. **CASE-A / grpc xDS positive**
   - Advisory contains the `servers created with xds.NewGRPCServer()` sentence.
   - Vulnerable grpc code is present.
   - grpc's own vulnerable symbol is live.
   - No first-party constructor use exists.
   - `symbol_not_live(NewGRPCServer, all_go)` verifies.
   - Expected: `requires_configuration`, `NOT_AFFECTED`, `precondition_not_used`.

2. **Caddy CVE-2025-29785 counter-case**
   - Vulnerable code is present.
   - The product gate is `if h3ok {`.
   - No valid advisory callable-precondition quote binds `h3ok`.
   - Expected: the new basis does not apply; the existing control-on-path veto remains effective and the fixture does not become a false-safe `NOT_AFFECTED`.

3. **First-party wrapper counter-case**
   - The advisory names `xds.NewGRPCServer`.
   - First-party code calls it through an alias or wrapper such as `newXDSserver`.
   - Exact `xds.NewGRPCServer` text may be absent.
   - Canonical `NewGRPCServer` has a first-party call site.
   - Expected: synthesized `symbol_not_live` is `REFUTED`; result `UNKNOWN`, never `NOT_AFFECTED`.

4. **Unavailable-source counter-case**
   - The dependency is not vendored and its materialized source cannot be read.
   - Expected: anti-wrapper guard `UNVERIFIED`; result `UNKNOWN`.

5. **Bad-token attribution**
   - Advisory mentions a package name, file name, or vulnerable symbol in prose but does not state it as a causal precondition.
   - Expected: `advisory_quote` or unique declaration binding fails.

6. **Multiple-entry coverage**
   - One advisory entry is closed by `precondition_not_used`.
   - A second present entry has no complete negative proof.
   - Expected: partial-entry refusal naming the open entry and obligations only for that entry.

7. **Indirect dependency wrapper**
   - A vendored or materialized dependency calls the precondition constructor, while first-party code calls that dependency's wrapper.
   - Expected: closure-wide anti-wrapper guard refuses the form.

---

## E8.10 What to cut

Do not add the following:

- a general natural-language precondition parser;
- a typed catalog of advisory condition types;
- a new verdict or category beyond `requires_configuration`;
- a custom interprocedural analyzer when the existing symbol/call-graph measurement can conservatively detect calls;
- a claim that `govulncheck_reachable` proves the precondition is used;
- a broad “unused configuration token” rule for arbitrary flags, environment variables, or reflection;
- a new scope that duplicates `first_party`, `all_go`, `vendor`, or `module:<path>`;
- automatic acceptance when source or call-graph coverage is missing.

The essential addition is only:

1. one deterministic advisory-quote check;
2. one narrow `precondition_not_used` basis under `requires_configuration`;
3. one runtime-synthesized closure-wide `symbol_not_live` guard;
4. entry-aware closure and obligations.

Everything else should remain `UNKNOWN` until existing deterministic evidence can settle it.
## E9. The shipped surface (statement for review, 2026-12-01)

### E9.1 Measured problem

Two corporate false positives (`transitive_import`, x/text `unicode/norm`) come
from `testtools/http2/transport.go`: a copy of grpc
internals imported only by `*_test.go` fuzz harnesses (24 `func Fuzz` files, 65
packages under `testtools/`, no build tag). The product's single main package,
`cmd/gateway`, has zero `testtools` packages in `go list -deps`. Today
`first_party` is every non-vendor, non-testdata, non-`_test.go` file and
govulncheck runs over `./...`, so a fuzz tree is both first-party code and a
reachability root.

### E9.2 Constraint

No per-repository configuration: no flags, config files or directory-name
heuristics. The rule is derived from what the snapshot and the case already
state. "What went into the distribution" has no universal answer; every layer
below is a deterministic narrowing, recorded in the decision, and the absence
of a layer is not an error.

### E9.3 Roots, narrowest first

| Layer | Source | Rule | When absent |
|---|---|---|---|
| L0 declared | the case (`--ticket` JSON: `distribution`/`entrypoints`) | the entrypoints the ticket names, each must resolve to a `package main` directory in the main module | next layer |
| L1 recipe | the snapshot at the pinned commit | `.goreleaser.y*ml` `builds[].main`/`builds[].dir`, and `Dockerfile*` lines `go build ... ./dir` / `RUN go build` / `COPY --from=build <path>` naming a main package directory | next layer |
| L2 mains | the snapshot | every directory whose package clause is `main` in any non-test, non-vendor, non-testdata file; a directory the parser cannot read is a possible main unless every readable clause proves otherwise | fallback |

Fallback (no root at any layer, or the module has no main package): `first_party`
stays unrestricted and the decision says `shape=library_or_unknown`.

`Shipped` = the transitive closure of the roots over first-party import edges
(`parser.PackageClauseOnly|parser.ImportsOnly`, union over build tags — an
import under any tag keeps the package shipped: over-inclusion is the safe
direction). Module path from `LoadModuleGraph(repo).MainPath`, falling back to
the go.mod `module` line.

### E9.4 Completeness

`Shipped` carries `Complete bool` and `UnknownReasons []string`. It is
incomplete when: a first-party file cannot be parsed; a directory's package
clause is unreadable; the module path is empty; an L0 entrypoint does not
resolve to a main directory; an L1 recipe names a path that is not a main
directory. **Incomplete ⇒ unrestricted `first_party`** (more code counted on
both sides: positives keep their occurrences, negatives keep their
obligations). The decision never prunes on an incomplete scope.

### E9.5 Where it applies

1. `scopeTargets(ScopeFirstParty)` keeps only files in `Shipped` directories.
   This changes every first-party measurement: `absence`, `occurrence`,
   `symbol_live`, `symbol_absent`, `transitive_import`, `import_absence`, the
   precondition form's first-party half.
2. `all_go`, `vendor`, `repo` are unchanged: a call from a fuzz tree still
   blocks `symbol_not_live`, a fuzz import still appears in an all_go absence.
3. govulncheck roots = the root directories (`./cmd/gateway`), else `./...`;
   the patterns enter `govulncheckCacheKey`.
4. Decision: `case.shipped_roots` (layer + directories), `case.outside_shipped`
   (sorted first-party directories excluded), `case.shipped_complete` and
   `case.shipped_unknown_reasons`.
5. Prompt: when restricted, the `first_party` line states the closure rule so
   the model does not cite fuzz files as product use.

### E9.6 What this does not claim

Shipped = statically linked into some binary built from the snapshot's own
recipe or main packages. It does not see plugins loaded at runtime, `go:linkname`
tricks, reflection-built callers, or a distribution that ships a subset of the
module's binaries without saying so anywhere in the ticket or the recipe. A
`package main` fuzz harness (go-fuzz style) stays a root: over-inclusive.

### E9.7 Expected effect

327060 and 329992 lose their first-party occurrence: `transitive_import` does
not verify, the model's `vulnerable` is rejected, the likely outcome is
`UNKNOWN` (the all_go call still blocks a symbol-level negative). The four
trust-boundary false positives are untouched. No other corporate ticket changes
shape: the product has one main and no recipe files naming other binaries.

### E9.8 Fixtures

Module `example.com/product`: `cmd/app` (main) → `internal/a`;
`testtools/x/x.go` (not `_test.go`) → vendored `example.com/dep/vuln`.
(a) `ShippedPackages` = `{cmd/app, internal/a}`, roots layer L2, complete;
(b) `occurrence example.com/dep/vuln first_party` REFUTED, over `all_go` VERIFIED;
(c) a module without main → unrestricted, shape library_or_unknown;
(d) an unreadable package clause → incomplete → unrestricted with the reason;
(e) L1: a `.goreleaser.yml` naming `./cmd/app` and a second main `./cmd/tool`
    not in the recipe → roots L1 = `{cmd/app}`, `outside_shipped` lists
    `cmd/tool` and `testtools/x`;
(f) L0: `--ticket` entrypoints `./cmd/app` → layer L0; an entrypoint that is
    not a main directory → incomplete → unrestricted;
(g) govulncheck patterns `./cmd/app` restricted, `./...` unrestricted; the
    cache key differs for the two.

### E9.9 Questions for the reviewer

1. Soundness of each layer and of "incomplete ⇒ unrestricted" on both the
   positive and the negative side.
2. Hidden mains: a directory whose only `package main` clause sits in a file
   excluded by build tags — root or not? (Statement: root — over-inclusive.)
3. Whether L1 is worth its heuristics now or should be deferred until a ticket
   needs it (the measured product needs only L2).
4. Whether `first_party` narrowing must also narrow the first-party half of the
   `all_go` negative forms, or leaving `all_go` whole is the right conservative
   choice.
5. Anything here that is a control loop or a speculative safeguard by the
   standing standard; name the lines to cut.

### E9.10 Review outcome (binding; reviewer, 2026-12-01)

Verdict ADAPT. The measured problem stands; the statement narrows as follows.

**Layers.** L2 only. L0 (ticket entrypoints) is absent until a typed ticket
field declares the *complete* distribution — a descriptive list can omit the
shipped binary and make a helper the only root (false safe). L1 (release
recipe) is dropped for this product: a Dockerfile can name `./cmd/probe` while
`make release-binary` builds the gateway; recipe matches are metadata, never a
root set. Both stay deferred until a ticket needs them.

**L2 discovers mains in the root module only.** A nested `go.mod` ends the
root module at that boundary; a nested-module main is not a root. The
discovery uses the same exclusions as `scopeAccepts(ScopeFirstParty, …)`:
`vendor`, `testdata`, `_test.go` are never roots. A `package main` clause in a
file excluded by build tags on the scanning platform is still a root: a
deliberate syntactic union, over-inclusive on purpose.

**Completeness ⇒ `Complete=false` ⇒ unrestricted `first_party`** when: a
first-party file or package clause cannot be read or parsed; a directory
cannot be walked; an import edge cannot be parsed; the root `go.mod` is
missing or malformed or its module line is empty; a directory mixes package
clauses; a symlink or special file is skipped where the closure claims to
inspect. The decision never prunes on an incomplete scope.

**Where it applies.** Positive first-party measurements only: the
import/presence half of `lexical:symbol_occurrence`, `lexical:symbol_live+import`,
`lexical:transitive_import`, `generated_code`, and the presence half of the
`requires_*`/`*_protected` gate forms (`symbol_live` itself is measured over
`module:<path>`/`vendor`, not first-party). **Negatives keep the whole
closure**: when `Shipped` is restricted, `code_not_reachable` does not close
from the first-party-only `import_absence + symbol_absence` form — it needs
the all_go import absence or the all_go `symbol_not_live` half; `all_go`,
`vendor`, `repo` are unchanged; the `precondition_not_used` all_go reference
guard stays mandatory. A fuzz/test reference therefore keeps the result
`UNKNOWN`, never `NOT_AFFECTED`.

**govulncheck roots stay `./...`.** A root-specific scan would be a second
negative-evidence scope: one OS/tag configuration is not a union-over-tags
proof, and the cache key carries no patterns. Not needed for the two tickets.

**Decision output:** `case.shipped_roots` (directories), `case.outside_shipped`
(sorted excluded first-party directories), `case.shipped_complete`,
`case.shipped_unknown_reasons`. Explanatory only; they never replace the
negative rule above.

**Fixtures:** (a)–(d) of E9.8 with L2 wording, plus (h) the reviewer's
fixture — `cmd/app` main, `testtools/x` importing vendored `example.com/vuln`
and calling `Vulnerable`, a `code_not_reachable` answer with first_party
`absence` + `symbol_absent` → rejected, `UNKNOWN`; the same with `symbol_not_live`
over all_go → REFUTED, `UNKNOWN`; (i) a nested `tools/go.mod` with a main →
not a root, root-module packages stay first-party; (j) a `testdata` main and
a vendored main are not roots.

## E10. The Go version the ticket states (2026-12-01)

### E10.1 Problem

Three corporate `UNKNOWN`s (a stdlib CVE and a `net/http` positive) share one
cause: `module_version stdlib` is UNVERIFIED with `toolchain=none minimum=1.25
status=minimum … limitation the go directive is a lower bound`. The snapshot's
`go.mod` cannot state the toolchain that built the product. The old develop
line already had the rule (`6d38dbe`, "admit Go version only when confirmed by
ticket"): the ticket is an admitted source of the release Go version, and only
a value present verbatim in the raw ticket becomes a toolchain fact.

### E10.2 Rule

The toolchain fact has three sources, narrowest first: (1) `Case.GoVersion`, a
typed value the caller or a bench task's `metadata.go_version` supplies;
(2) the Go release the ticket text states verbatim — every spelling
`go1.N.P`, `go v1.N.P`, `Go 1.N.P`, `golang 1.N.P`, `go_version: 1.N.P` is
collected; exactly one distinct release ⇒ the ticket's version, more than one
⇒ ambiguous ⇒ not a fact; (3) the go.mod directives as today. A ticket version
is `toolchain_status=ticket`, the measured release of the product, and carries
no limitation line. Every `stdlib` version comparison — `module_version
stdlib`, the policy's synthesized stdlib requirement, the `toolchain`
observation — reads the same fact. The decision and the observation text name
the source (`toolchain=ticket go=1.26.1`).

### E10.3 What it does not do

The ticket text is never model-authored: the LLM cannot propose a Go version.
A version the ticket does not state is not inferred — not from the image name,
the CI file or the scanner output. When the ticket states a range or a
pre-release, the fact stays unknown.

### E10.4 Fixtures

(a) ticket text `built with go1.25.1` ⇒ `module_version stdlib` compares
1.25.1 with the advisory ranges and verifies affected or not_affected;
(b) two distinct releases in one ticket ⇒ unknown, go.mod fallback;
(c) no version in the ticket ⇒ today's behaviour (pin the limitation line);
(d) `metadata.go_version` wins over a different ticket spelling;
(e) the `toolchain` observation names `toolchain=ticket`.

## E11. A tool limit is not a failed claim (statement, 2026-12-02)

### E11.1 Measured

CASE-B (CVE-2026-33997): the model's decisive `govulncheck_unreachable`
is UNVERIFIED with `the vulnerable code is a generator; its generated output is
not visible to govulncheck`; its other three claims — every advisory import path
absent over `all_go` — are VERIFIED, a complete `lexical:import_absence_all_go`
negative. The answer stays UNKNOWN because any failed decisive claim rejects
the category (`decisive claims unverified: c1`). Three more tickets carry the
partial-scan limit `govulncheck did not scan: ./providers/...` as their only
decisive claim.

### E11.2 Rule

A decisive `govulncheck_reachable` / `govulncheck_unreachable` claim that is
UNVERIFIED **for a tool-limit reason** — the generator limit, a partial scan
(`did not scan: <pattern>`), the scan unavailable or timed out — is an
unmeasured claim, not a failed one: it does not reject the category when the
answer's other verified claims complete a lexical form for that category. A
REFUTED govulncheck claim still rejects (it contradicts the category), and a
tool-limit claim never completes a form by itself. The basis names the lexical
form only; the decision lists the unmeasured claim under `policy.unmeasured`.

### E11.3 Fixtures

(a) 227166 shape → `NOT_AFFECTED code_not_reachable lexical:import_absence_all_go`,
`unmeasured: [govulncheck_unreachable CVE-…]`; (b) the same with a REFUTED
govulncheck claim → still rejected; (c) a tool-limit claim without a complete
lexical form → still rejected; (d) a positive with `govulncheck_reachable`
UNVERIFIED (scan unavailable) and a complete `lexical:symbol_occurrence` form →
`EXPLOITABLE`.

## E12. Runtime closures on verified facts (statement, 2026-12-02)

### E12.1 Measured

CASE-C (CVE-2026-39882): both advisory modules are verified absent
(`module_version … is absent` VERIFIED, import paths absent over `all_go`
VERIFIED); the model answers `uncertain` → UNKNOWN. VEX kubernetes-6d4b94f
(CVE-2022-41717): `fixed_code_present` VERIFIED (the installed pseudo-version
and the fixed release carry byte-identical vulnerable packages) and
`module_version` VERIFIED; the model answers `uncertain` → UNKNOWN. Both facts
are deterministic and complete; only the model's category is missing.

### E12.2 Rule

Two siblings of `applyReleaseClosure`, applied after the answer's own
verification, on the answer's verified claims only:

**(a) every advisory module absent.** Every advisory entry's module is
`module_version` verified `absent` (or, for an entry with import paths, every
path verified absent over `all_go` with the module absent) ⇒ `code_not_present`
/ `NOT_AFFECTED`, basis `module_not_in_build`, whatever the model's category.
Nothing can override it except a failed non-tool-limit decisive claim (there is
no present entry to be positive about).

**(b) fixed code present.** For every present advisory entry, `fixed_code_present`
VERIFIED and `module_version` VERIFIED for the same module ⇒ `code_not_present`
/ `NOT_AFFECTED`, basis `fixed_code_present+module_version`, whatever the
model's category. It takes precedence over a verified `govulncheck_reachable`:
govulncheck flags by version range, and byte-identical fixed code refutes the
range for this build. It never overrides a REFUTED decisive claim.

Both closures write the model's category into `policy.model_category` and the
closure into `policy.basis`, and the card says the runtime closed on verified
facts. Neither adds a claim, an observation or a turn.

### E12.3 Fixtures

(a) 278647 shape with `category=uncertain` → `NOT_AFFECTED code_not_present
module_not_in_build`; (b) one module present and affected → closure does not
fire, UNKNOWN stays; (c) k8s-41717 shape with `uncertain` and a verified
`govulncheck_reachable` → `NOT_AFFECTED code_not_present fixed_code_present+module_version`;
(d) `fixed_code_present` VERIFIED with `module_version` UNVERIFIED → no closure;
(e) a REFUTED decisive claim → no closure.

### E11.4 / E12.4 Review outcome (binding; reviewer, 2026-12-02)

**E11 — tool limit is a classification, not a reason string.** A decisive
`govulncheck_reachable`/`govulncheck_unreachable` claim is *unmeasured* only
when no complete relevant govulncheck measurement was obtained **and** no
contradictory finding was produced: generator invisibility, `did not scan:
<roots>`, scan unavailable, every non-complete `govulncheck status=…`,
package-level record, vendor/test-only entry points, `module not loaded or not
affected per govulncheck`, inconclusive findings. Invalid evidence is never a
tool limit and still rejects: `subject is not an id of this advisory`, an
entry-ownership reason, `observation does not replay`, `no cited observation
supports this check`, an unknown check. A REFUTED govulncheck claim always
rejects. An unmeasured claim never completes a form; it stops rejecting only
when the category has an independently verified complete form covering the
same advisory entry and source closure. On an **unvendored** checkout `all_go`
is the checkout alone, so a checkout-only `lexical:import_absence_all_go`
cannot waive a partial scan (a first-party wrapper may reach the advisory
package through a dependency source outside the checkout); on a vendored
snapshot it can. The unmeasured claim is recorded under `policy.unmeasured`.

**E12(a) — per entry.** Close as `code_not_present` only when every advisory
entry is covered: its selected module is verified absent **and** every entry
closure path (each listed `import_path`, else the package path) is verified
absent over `all_go`; a standard-library entry is covered by its toolchain
proof instead. A verified reachable trace for any entry, a REFUTED decisive
claim, or a non-tool-limit UNVERIFIED decisive claim prevents the closure.

**E12(b) — per entry, complete comparison.** Close as `code_not_present` only
when, for every present entry, every advisory package/path owned by its
selected module was compared with the fixed release, the comparison was
complete (no package missing, unreadable or uncompared), every compared
package is byte-identical, and a verified present `module_version` names the
same owner (it need not be `not_affected`: a backport inside an affected range
is the point). The comparison must cover the source the build uses; an entry
whose vulnerable code is a generator is excluded unless the generated output
is itself covered, and a verified `generated_code` positive prevents the
closure. Under these conditions the fixed-code fact supersedes a verified
govulncheck reachability trace, because govulncheck flags by version range.

**"Whatever the model's category" means:** any otherwise accepted category
after the contradiction and evidence-integrity gates above; a verified
`requires_*`/`*_protected` quote is recorded under `policy.model_category`
and does not prevent a complete closure.

**Fixtures added:** E11 on an unvendored checkout with `import_absence_all_go`
and a partial scan → still rejected; a `module not loaded` unmeasured claim
with a complete lexical form → accepted, listed under `unmeasured`; an invalid
`no cited observation` decisive claim → still rejected. E12(a) with one entry
present → no closure; with a verified reachable trace → no closure. E12(b)
with two advisory packages and one compared → no closure; with a verified
`generated_code` positive → no closure.

## E13. The binary the distribution ships (statement, 2026-12-02)

### E13.1 Measured

The distribution's Go components ship as `*-bin-distrib.zip` → a statically
linked ELF binary. `go version -m` on it reads the embedded build info: the
toolchain (`go1.26.3`), the main module path, every dependency with its
version, and build settings (`-tags`, `CGO_ENABLED`, `vcs.revision`). None of
the distribution's CycloneDX files (top level or per component) carries the
toolchain. The user's decision: determine the Go version from the binaries.

### E13.2 Rule

**Input.** `--distribution <binary|dir|zip>`: one Go binary, a directory, or
a ZIP (nested ZIPs included) from the distribution. Any Go executable or
`go build` artifact; no product, registry or layout is assumed. Bench:
`metadata.distribution: <path>`.

**Measurement.** `debug/buildinfo.ReadFile` — the standard library's own
reader of the embedded build info; no toolchain invocation, no network. A file
that is not a Go binary, or whose build info cannot be read, is recorded and
ignored (never a fact).

**Facts.** (1) *Toolchain*: `GoVersion` of every binary must agree; one value
⇒ the measured toolchain of the product, source `binary`, `toolchain_status=binary`,
no limitation line; two different values ⇒ ambiguous ⇒ the next source. It
outranks the ticket and go.mod: a measurement beats a declaration. A binary
whose `vcs.revision` is present but is not a 7–40-hex-character Git revision,
or does not match the case's commit by a 7-character-or-longer prefix, is
excluded from the fact (still reported under `case.binaries` with its
revision), and the decision records the open question that a shipped binary
from another revision puts every snapshot fact in doubt.
(2) *Module inventory* (the follow-on, not this round): the union of every
binary's `Deps` is the shipped dependency set; a module absent from it is
`module_not_in_build` in the strongest sense. This round records the inventory
in the decision (`case.binary_modules`) and uses it for nothing else.

**Sources, narrowest first:** binary > ticket (E10) > go.mod. The decision
records `go_version_source= binary|ticket|metadata|go.mod` and
`case.binaries: [{path, go_version, main, revision}]`.

### E13.3 What it does not do

It does not compare the binary's code with the snapshot, does not derive
reachability, and does not treat a binary from another commit as evidence
about this snapshot's modules or toolchain: a revision-mismatched binary is
excluded and the doubt is recorded as an open question. A module-level use of
the inventory is a separate statement with its own review.

### E13.4 Fixtures

(a) a Go binary built in the test from `example.com/product` → toolchain
fact `binary`, `module_version stdlib` verifies against the advisory ranges;
(b) two binaries with different `GoVersion` ⇒ ambiguous ⇒ next source;
(c) a non-Go file ⇒ ignored, recorded; (d) binary beats a different ticket
spelling; (e) bench `metadata.distribution` reaches the fact; (f) the `toolchain`
observation prints `toolchain=binary go=<v>`.

### E13.5 Review outcome (binding; reviewer, 2026-12-02)

The measured distribution binary has `path=command-line-arguments`: no `Main`,
no `vcs.*`, `Deps` present. It is unbound; binding rests on the operator's
`--distribution` and on every contradiction the runtime can measure.

**Precedence.** binary (bound) > ticket (E10) > go.mod.

**Per binary.** `debug/buildinfo.ReadFile` fails ⇒ recorded `{path, error}`,
never a fact, never ambiguity; an explicitly named `--distribution` path that
does not exist is a hard error. Excluded, with the reason recorded, when any
of: `Main.Path` is set and is not the snapshot's module path or nested under
it; `vcs.revision` is set, the case commit is known, and the revision is not a
7–40-hex-character Git revision or does not match the commit by a
7-character-or-longer prefix (then also an open question: a shipped binary
from another revision puts every snapshot fact in doubt); `GoVersion` is below
the go directive's language minimum; `GoVersion` is not a release (`devel`,
custom); the shipped surface is complete and `Main.Path` matches no shipped
root (a test or helper binary — a `go test -c` binary carries no suffix, so the
roots are the only guard). When the surface is complete, a record whose
`Main.Path` is `modulePath/<root>` for a shipped root binds first; a record
whose `Main.Path` is exactly the module path is admitted only when no
shipped-root record contributes, and then with the open question that the
snapshot does not ship the module root as a root and the built revision's
layout may differ. Contributing binaries record `binding=none|module|revision`.

**Fact.** All contributing binaries agree ⇒ the toolchain fact, source
`binary`, `toolchain_status=binary`, no limitation line. They disagree ⇒
ambiguous ⇒ ticket, then go.mod, with one limitation line naming the
disagreeing values. When k<n supplied binaries contributed, one limitation line
says so; when the ticket or metadata named another release,
`case.go_version_conflict` records both.

**Cut.** The module-inventory promise and `case.binary_modules` (Deps omit the
main module and every unlinked module; the binary set's completeness is
unverifiable — the `command-line-arguments` shape fails the only check that
could verify it). The earlier repeatable binary-path list and its fixture (e);
one `--distribution <binary|dir|zip>` path (`metadata.distribution` in the
bench) carries the fact.

**Fixtures.** (a)–(d), (f) of E13.4 with the exclusions above: a binary whose
`Main.Path` is another module ⇒ excluded; `vcs.revision` ≠ case commit or not
a Git revision ⇒ excluded with the open question; a complete surface whose
root-main binary is outweighed by a shipped-root binary ⇒ the root-main record
excluded, alone ⇒ admitted with the open question; `GoVersion` below the go
directive ⇒ excluded; two contributing binaries at different releases ⇒
ambiguous with the limitation line; a missing `--distribution` path ⇒ error;
an unreadable file ⇒ recorded, no effect.

### E13.6 History and the input widened (2026-12-02)

The shadow line already had a distribution reader (`vuln-analyzer-shadow/internal/repository/artifact.go`, branch `consolidation/shadow-base`): a ZIP sniffed by magic, nested ZIPs walked to depth 4 with member identities `outer.zip/inner`, every regular member ≤512 MiB probed with `debug/buildinfo.ReadFile`, one candidate selected (a single binary; else `Main.Path` equal to the product module; else byte-equal inventory and lexical first; else `ARTIFACT_AMBIGUOUS_BINARY`), every failure named, a content-addressed cache. It measured a component bundle (`go1.25.10`, 143 modules) and rejected the real top-level distribution (`ARTIFACT_SIZE_LIMIT`, nesting limit 4), a bound the team chose not to raise. Nothing in any line derived the toolchain from an SBOM; `release-metadata/1` was an invented sidecar; the `go version -m` text path needed an ambient toolchain. The ticket's distribution link was recorded, never fetched.

**Input widened accordingly:** `--distribution <binary|dir|zip>` accepts a Go binary, a directory, or a ZIP (nested ZIPs included). A path, never a URL. The walk is sorted, bounded and non-extracting beyond a temp dir whose budget is named in the failure: total bytes 8 GiB, depth 6, members 50 000, each member 1 GiB. A member that exceeds the per-member bound is recorded with the bound's name and the walk continues; crossing the cumulative total ends the walk; a ZIP whose central directory cannot fit the remaining member budget is recorded and skipped without being entered (the outer distribution observed is 3.3 GB with a 2.5 GB nested bundle at depth 3, read in 19 s). Only members whose first bytes are ELF, PE or Mach-O are probed with `debug/buildinfo`; everything else is skipped without a read of the whole member. Every Go binary found is recorded under `case.binaries` as `{member, go_version, main, revision, sha256, binding, error}`; the selection then applies E13.5's guards and precedence. One walk per case; a per-distribution cache is not built until a release's tickets make the 19 s matter.

**Kept from the old reader:** member identities, lexical probing order, per-binary digests, binary facts AUTHORITATIVE over go.mod/Dockerfile/CI. **Dropped:** HTTPS acquisition, credentials, the invented sidecar, the text-parse path, and "one archive → one candidate" — the E13.5 guards exclude helpers by rule and disagreement stays visible.

## E14. The model's category, completed by measurement (statement, 2026-12-02)

### E14.1 Measured

Run 57 left 25 cases undecided and 8 wrong. The architect's class map of the
33 (`ResidualArch`): six to eight undecided cases carry a category the model
proposed (`code_not_reachable`, `code_not_present`, `vulnerable`) whose form
fails only on claims the runtime can measure itself — a `module_version`, an
`absence` or `symbol_absent` in the form's scope, a `symbol_not_live` over
`all_go`, a `fixed_code_present` — and five negatives flipped between two runs
of the same binary for the same reason. The true limits are separate and
named: generator output, a non-Go advisory, a package-level govulncheck
record, and the deployment trust boundary (the FP class), where no static rule
is sound.

### E14.2 Rule

**One deterministic pass, after the model's final answer and after the E12
closures, never a model turn.** For the category the model proposed, the
runtime synthesizes the claims that category's forms admit and the snapshot
can measure, through the existing checks and the E12 observation plumbing:

- `module_version <module>` for every advisory entry's module (and `stdlib`
  with the measured toolchain), want `absent` or the installed spelling;
- `absence <path> all_go` for every closure path, and `absence <path>
  module:<path>` when the entry's package is absent from the installed
  module's source;
- `symbol_absent <symbol> first_party` for every listed symbol;
- `symbol_not_live <symbol> all_go` for every listed symbol when the symbol
  is declared somewhere in the closure;
- `fixed_code_present <module>` for every present entry's module.

Each synthesized claim is verified like a model claim, deduplicated against
the model's verified claims by check and subject, and appended with a runtime
id. The policy then judges the model's category once more over model +
synthesized claims, under every existing gate: a REFUTED decisive model claim
still vetoes; the E9 negative rule (first-party-only halves do not close), the
E11 classification and the E12 per-entry conditions apply unchanged; a
synthesized claim never completes a form the model's category does not admit;
the pass never changes the category, never runs for `uncertain` (the E12
closures own that), and runs once. Every synthesized claim the policy did not
use is recorded under `policy.synthesized` so a reader sees what was measured.

**Not in scope:** control-on-path dataflow (E14.5 of the architect's plan),
govulncheck route-owner normalization (E14.6), generated-output negatives and
any trust-boundary or runtime-default form (E14.7/E14.8) — the last two are
user decisions, not rules.

### E14.3 Fixtures

(a) a `code_not_reachable` answer whose only claim is an unmeasured
govulncheck claim, the module absent, every path absent over `all_go` ⇒
`NOT_AFFECTED` with the synthesized claims listed; (b) a `vulnerable` answer
with `govulncheck_reachable` VERIFIED and no `module_version` ⇒ `EXPLOITABLE`
when the synthesized `module_version` verifies affected and the lexical half
completes, else unchanged; (c) a `code_not_present` answer whose package is
absent from the installed module's source ⇒ closed with `absence … module:`;
(d) a REFUTED decisive model claim ⇒ still rejected, synthesized claims
recorded; (e) `uncertain` ⇒ the pass does not run; (f) an unvendored checkout
with an unmeasured claim ⇒ the E11.4 condition holds; (g) the pass runs once
per answer (a counter in the decision).

### E14.4 Review outcome (binding; reviewer, 2026-12-02)

**Authoring condition.** The runtime completes a half the model attempted; it
never introduces a reachability fact the model did not assert. `symbol_not_live`,
`symbol_absent` and `absence` are synthesized **only for a subject the model's
answer already claims under that check** (any status). A model that never wrote
`symbol_not_live X` cannot have it synthesized: the lexical zero that
reflection or build-time generation hides stays unpublished. `module_version`
and `fixed_code_present` are version and code facts, not reachability facts,
and are synthesized for the entries the model's route claims name, else every
present entry. The condition is also the cost cap: scan-class claims are
bounded by what the model wrote.

**Guards.** No `symbol_not_live` synthesis for an entry whose vulnerable code is
a generator (its output is outside `all_go`). No `symbol_not_live` synthesis
when a first-party file that imports `reflect` carries the symbol's last
segment as a quoted string: a dispatch by name is a call the lexical check
cannot see. The E9 negative rule, the E11 classification and the E12 per-entry
conditions apply unchanged; a REFUTED decisive model claim still vetoes; the
pass does not run for `uncertain`.

**Order.** One helper, `applyRuntimeClosures`, called from both `Run` and
`investigateFallback`: absent modules → fixed code → completion → release.
Each step returns on `Accepted` or `Closed != ""`. The completion pass sets
`Closed = "completed"` when it turns a rejected answer into an accepted one, so
the release closure does not replace it. After it, only additive writers
remain, so no later step can veto it.

**Record.** `policy.synthesized`: every synthesized claim with its id, check,
subject, scope, status, and `used`; a REFUTED one is recorded with its reason
even though it is dropped — it is the audit line that says the runtime tried
the model's half and the product contradicts it.

**Cut.** The `absence … module:<path>` branch (E12(a) already owns it),
fixture (c) of E14.3, and a run counter in the decision (the call count is
asserted in-package).

**Fixtures.** (a′) `code_not_reachable`, module present, model-claimed
`symbol_absent`/`symbol_not_live` UNVERIFIED for a missing citation ⇒
`NOT_AFFECTED`, synthesized claims listed; (b) `vulnerable` + verified
`govulncheck_reachable` + no `module_version` ⇒ `EXPLOITABLE` when the
synthesized version verifies affected and the lexical half stands; with a
stdlib entry and an unmeasured toolchain ⇒ unchanged; (d) REFUTED decisive
model claim ⇒ still rejected, recorded; (e) `uncertain` ⇒ no pass; (f′) a
model-claimed `symbol_not_live` on a symbol a first-party `reflect`-importing
file names as a string ⇒ synthesis refused, `UNKNOWN`; (h) completion accepted
⇒ `Closed = "completed"`, the release closure leaves the category and the
record alone; (i) the fallback path runs the same sequence.

## E15. The origin of the value the advisory needs (pilot statement, 2026-12-02)

### E15.1 The distinction

Not "does exploitation depend on input" — every reachable bug does — but
**at the exact vulnerable operation the advisory names, where does the value
the advisory requires come from**: an attacker-facing ingress of the product
(request, response the product parses, uploaded or opened file), or
deployment-controlled state (operator configuration, flag, environment, a
trusted peer, an endpoint whose deployment is unknown). The control set is the
decided `EXPLOITABLE` cases that agree with the human label — request
decoding, malicious frame and response parsing, file parsing: they stay
`EXPLOITABLE` because at least one live reaching path carries an
attacker-facing value.

### E15.2 Measurement

**Site.** The first-party reaching call the govulncheck trace reports (the
existing reaching-site measurement), for every live site of the advisory's
symbols; when no trace exists, the lexical occurrence site in first-party
code. The vulnerable **argument index** is the one the advisory's own
description binds to the untrusted input (E8-style quote: the advisory
sentence naming the input); without such a sentence there is no measurement
and the positive stands.

**Window.** The reaching function's body (≤80 lines), its parameters'
first-party callers to depth two, and one hop of builders of the argument —
the reads the reaching-site measurement already performs. No whole-program
analysis; nothing beyond the window.

**Origin of the argument value** at the call: `ATTACKER` — a request/response
payload object, a decoded field of one, a file's contents, or a parameter
whose every first-party caller within the window passes such a value;
`OPERATOR` — a configuration/flag/environment read whose value is not merged
with external data on the way; `STATIC` — a literal or constant; `UNKNOWN` —
anything the window cannot resolve, branches that disagree, address-taken
values, reflection, callbacks or interface dispatch, a configuration root
reassigned after load.

**Fail closed.** Any `UNKNOWN` origin at any live site makes the case
`UNKNOWN`; any `ATTACKER` origin at any live site keeps `EXPLOITABLE`; only
when every live site is `OPERATOR` or `STATIC` does the case become the
question below. The measurement never produces `NOT_AFFECTED`.

### E15.3 Verdict and card

Every live site `OPERATOR`/`STATIC` ⇒ `UNKNOWN`, with the question the human
answers: *can an attacker, under this advisory's threat model and this
deployment, control this value before the vulnerable operation?* The card
lists each live site with its origin and the argument's source line. Any
`ATTACKER` site ⇒ `EXPLOITABLE` as today, the origins recorded. No new
category, claim kind or flag; the result is a positive demoted to `UNKNOWN`
on a measured origin, recorded under `policy.origins`.

### E15.4 Pilot

Implement behind the normal path, run on the dossier's false positives and on
ten agreeing positives (the control set); the pilot passes when every control
stays `EXPLOITABLE` and every configuration-fed false positive becomes
`UNKNOWN` with the question. Inclusion in the default path is decided on that
measurement.

### E15.5 Fixtures

(a) a handler passing a request field to the vulnerable call ⇒ `ATTACKER`,
`EXPLOITABLE`; (b) a function passing a config struct field read at startup ⇒
`OPERATOR`, `UNKNOWN` with the question; (c) a literal ⇒ `STATIC`; (d) a
parameter whose two callers pass a request and a config value ⇒ disagreement
⇒ `ATTACKER` dominates ⇒ `EXPLOITABLE`; (e) a value reassigned through a
pointer / interface call ⇒ `UNKNOWN` origin ⇒ `UNKNOWN` verdict; (f) no
advisory sentence naming the input ⇒ no measurement; (g) the window's bound
hit ⇒ `UNKNOWN` origin.

### E15.7 Pilot outcome (2026-12-02): cut

Implemented behind the normal path (one claim kind, a bounded tracer, the
completeness rule, the demotion to `UNKNOWN` with the human's question) and
run on the ten agreeing positives, the six corporate false positives and the
VEX false positive. The controls stayed `EXPLOITABLE` — trivially: the model
authored no `input_binding` claim on any of the seventeen cases, so the pass
never ran and nothing was demoted. The tracer had also grown to 2 560 lines
against the 250–450 estimated, and the review had already shown that the
measured configuration flows cross method boundaries the window does not
trace. By E15.6's own rule — no dossier false positive demoted ⇒ the pass is
cut — the commit is reverted. What stays: the distinction (the origin of the
value the advisory names, at the exact operation), the review's argument that
an advisory binds a semantic input rather than an argument ordinal, and the
conclusion that a bounded origin tracer does not pay for itself here. The
trust-boundary false positives remain `EXPLOITABLE` as VEX "code reachable"
until a ticket carries a typed deployment fact (E17) or a human answers the
question.

### E15.8 Return notes for a future attempt

**Why the trust-boundary false positives are a limit and not a bug.** Lean's
`EXPLOITABLE` is VEX "the vulnerable code is reached from first-party code".
The human labels mean "an attacker can trigger it". On the measured set the
gap is always the same: the reaching value comes from administrator
configuration or an endpoint whose deployment is unknown. The old lines never
closed such a case automatically; the one route that existed
(`BasisConfigOrigin`) needed the exact sink reached, a complete advisory-bound
sink closure, every live site's argument at the exact index traced to a
configuration origin, and a human-authored, admitted `declared-assumptions/1`
trust assumption — and yielded `NO_EXPLOIT_PATH_FOUND`, never `NOT_AFFECTED`.
Where to read it: `internal/evaluator/postreach.go:120-300`,
`internal/evaluator/provenance.go:70-100`, `internal/goanalysis/negative.go:876-900`,
`docs/dev/plans/2026-10-19-06-config-platform-facts-plan.md:20-78` in the
develop tree; the human contract in `internal/productb/triage/environment_questions.go:55-92`
and `human_branches.go:54-290` (the model nominates a dimension, a human
answers an `environment-assertion.v1` record, the only mitigation action is
contextual). The roadmap of that line kept these cases inconclusive
(`docs/dev/plans/2026-10-20-01-remaining-work-roadmap.md:383-401`).

**What this branch tried.** The pilot implementation is the reverted commit
`ca243d0` (`git show ca243d0`): one claim kind, a bounded origin tracer, the
completeness rule, the demotion to `UNKNOWN` with the human's question. It is
retrievable whole; what it lacked was a model that proposes the binding and a
tracer that follows receiver state across methods.

**When to return.** (1) A ticket system that carries a typed deployment fact
(input control, endpoint exposure, trusted peer) bound to the artifact — the
E17 contract; (2) a measured need: a ticket stream where these false positives
cost more than the ~2 500 lines of a sound tracer; (3) a tracer design that
resolves cross-method receiver state within a bounded window, proven on the
three measured flows before anything is built.

**The residual undecided set after run 57 and the E14 pass** (classes from the
architect's map; counts move by a case between runs with the model's variance):
generator output not visible to any static check (3); an advisory with no Go
entry for the product (1); stdlib and x/net entries whose route ownership is
mixed across entries (3); configuration-trust control quotes off the measured
path (2); govulncheck contradictions or refuted halves on an entry-sensitive
advisory the human marked exploitable (4); the model's abstention or an
incomplete claim set where the runtime found nothing to complete (2); VEX:
no ticket-stated Go release for a stdlib entry (3), refuted or unmeasured
halves the runtime confirmed (2), abstention (2).

## E16. One advisory entry earns the positive (statement, 2026-12-02)

### E16.1 Measured

A ticket with two advisory entries — `golang.org/x/net/http2` (installed
inside the affected range) and `stdlib net/http` (the measured toolchain at
the fixed release) — stays UNKNOWN with `vulnerable needs the module version
and the reachability from one advisory entry; mixed: 0, 1`. The model cited a
lexical route to the first entry (a transitive import through a first-party
dependency) and a govulncheck trace to the second entry's function; the
version fact for the first entry is verified affected. The positive is earned
by the first entry alone; the trace to the second names an entry whose version
is not affected and is not a contradiction. The human label is exploitable.

### E16.2 Rule

For `vulnerable`, entries are judged one by one. An entry earns the positive
when it has both: (i) a reachability route **bound to it** — a govulncheck
trace whose vulnerable function's package lies in the entry's package or
import paths, or a lexical route (`symbol_occurrence`, `symbol_live+import`,
`transitive_import`, `generated_code`) whose advisory-bound subject belongs to
the entry; and (ii) a verified `module_version` affected for the entry's
module, or the measured toolchain inside the stdlib entry's ranges. Any entry
earning both closes `EXPLOITABLE`; the basis names that entry; routes to other
entries are recorded under `policy.routes` and never contradict. A
package-level govulncheck finding (`level=package`) binds no route for a
positive. The "one owner" requirement stays for every negative: each entry
closes only on its own complete form.

### E16.3 Fixtures

(a) two entries, lexical route + affected version on the first, trace to the
second whose toolchain is at the fixed release ⇒ `EXPLOITABLE`, basis names
entry 0, `policy.routes` lists the stdlib trace as `entry 1: version not
affected`; (b) trace bound to an entry with an unverified version and a route
to another entry without a version ⇒ `UNKNOWN`; (c) a package-level finding ⇒
no route; (d) a negative with mixed entries ⇒ unchanged rejection.

## E17. The answer shape (statement, 2026-12-02)

### E17.1 Measured

Nine undecided cases are the model's abstention or an incomplete claim set on
tickets where the runtime had nothing to complete: `uncertain` with verified
facts on the table; a positive without its version claim; a negative with one
uncited half; a wrong category on a ticket whose govulncheck trace already
settled the direction. Run-to-run, five negatives flipped between two runs of
one binary. This is prompt hygiene, not a new form.

### E17.2 Rule

The system prompt gains a decision table under the category rules, ≤12 lines,
stating the four measured shapes and the exact claim set each needs: a
first-party govulncheck trace ⇒ `vulnerable` with `govulncheck_reachable` +
`module_version` (the stdlib entry's version from the measured toolchain); an
advisory module absent or every import path absent over `all_go` ⇒
`code_not_present` with `module_version` + `absence`; the symbol declared in a
dependency but without a first-party call ⇒ `code_not_reachable` with
`symbol_not_live` over `all_go` + `symbol_absent`; an advisory sentence
naming a precondition the product does not use ⇒ `requires_configuration`
with `precondition_not_used`. Then one sentence: `uncertain` is for a missing
fact the table cannot measure, and the answer must name it. Every claim cites
the observation that measured it; a claim without a citation is not an
answer. The commit-turn instruction repeats the table row that matches the
runtime's own measurements (the unmeasured obligations, the govulncheck
status, the verified facts) instead of the generic "restate your claims".

### E17.3 Fixtures

(a) the prompt contains the four rows and the `uncertain` sentence; (b) the
commit turn with a verified `govulncheck_reachable` names the `vulnerable` row;
(c) the commit turn with verified all-go absences names the `code_not_present`
row; (d) no other prompt text changes.

### E16.4 / E17.4 Review outcome (binding; reviewer, 2026-12-02)

**E16.** The per-entry judgement replaces only the positive-side `consistent`
block: for each distinct route entry, independently — the route is bound to
that entry (a trace's package covered by the entry's package/import paths and
the record owned by that entry; a transitive route bound to the entry owning
the terminal advisory path; a multi-owned or unbound route binds nothing);
its owner module, when present, matches the version owner; and that entry has
a version classified **affected** (a measured stdlib toolchain inside the
entry's ranges for a stdlib entry) — `VersionUnknown` never earns the
positive. The first entry earning all three closes `EXPLOITABLE` with a basis
naming it; `policy.routes` records every verified route's entry or entries,
owner and pairing result (`entry 1: version not affected` for a trace to a
fixed-release stdlib). The negative closures (`codeNotPresentClosures`,
`codeNotReachableClosures`) are untouched.

**E17.** The table rows must be shapes the policy accepts today, each with
"same advisory entry" and the exact scopes: (1) a first-party govulncheck
trace **plus** the lexical half (`symbol_occurrence`, `symbol_live+import`,
`transitive_import` or `generated_code` for the same entry) and an affected
`module_version` ⇒ `vulnerable`; (2) every advisory entry closed by its own
complete form — `module_version want=absent` with every closure path absent
over `all_go`, or the complete symbol-absence form ⇒ `code_not_present`; (3)
an advisory-bound symbol declared in a dependency with no first-party call ⇒
`code_not_reachable` with `symbol_not_live` over `all_go` + `symbol_absent`,
every present entry; (4) `precondition_not_used` **plus** a decisive
`symbol_present`/`occurrence` of the vulnerable code bound to the same entry ⇒
`requires_configuration`. Every negative row carries: *use only when the
required measurement is complete over the required closure, every advisory
entry is covered by its own claims, and no decisive claim is refuted or
unverified; missing paths, symbols, source, entries or coverage mean
`uncertain` — name the missing fact.* A package-level govulncheck record is
not a positive route; a tool-limit claim is unmeasured, not absence.

**Commit-turn row selection is deterministic from runtime facts**, replacing
the generic all-forms instruction: the first row whose complete form the
verified claims already satisfy — in the order `code_not_present` >
`code_not_reachable` > `requires_configuration` > `vulnerable` > `uncertain`
— with the unmeasured-obligations prefix kept ahead of it. `evidenceRepairInstruction`
is unchanged. The system-prompt addition stays ≤12 lines.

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
