package triage

import (
	"encoding/json"
	"fmt"
	"go/token"
	"strconv"
	"strings"
)

const (
	// ticketPromptLimit bounds the ticket text included in the user prompt.
	ticketPromptLimit = 4 << 10
	// advisoryDetailsPromptLimit bounds advisory.details in the user prompt.
	advisoryDetailsPromptLimit = 8 << 10
	// preMeasureResultPromptLimit bounds one pre-measured result in the prompt.
	preMeasureResultPromptLimit = 1536
	// preMeasureSectionPromptLimit bounds the whole pre-measured section.
	preMeasureSectionPromptLimit = 28 << 10
	// reachingResultPromptLimit bounds one seeded reaching-site read.
	reachingResultPromptLimit = 4 << 10
	// reachingSectionPromptLimit bounds the reaching-site group.
	reachingSectionPromptLimit = 16 << 10
)

// BuildSystemPrompt returns the single system message of a triage session.
// It describes the protocol, the measurement tools and the evidence rules;
// it names no CVE, product or vulnerability class.
func BuildSystemPrompt() string {
	return BuildSystemPromptFor(nil)
}

// BuildSystemPromptFor returns the system message for a measured shipped
// surface. A restricted closure states what first_party actually contains, so
// the model does not cite a test or fuzz tree as product use.
func BuildSystemPromptFor(shipped *Shipped) string {
	if !shipped.Restricted() {
		return systemPrompt
	}
	return strings.Replace(systemPrompt, firstPartyScopeRule, firstPartyShippedScopeRule, 1)
}

const (
	firstPartyScopeRule        = "- first_party = non-test .go outside vendor/ and testdata/"
	firstPartyShippedScopeRule = "- first_party — the import closure of the product's main packages (what ships); packages outside it (test, fuzz, tool trees) are not first-party and cannot carry a positive; negatives are measured over all_go."
)

// decisionTable is the four-row answer-shape table the system prompt gains
// under the category rules. It is a separate constant so its size stays
// measurable: the table may not exceed twelve lines.
const decisionTable = `## Decision table
Answer only a shape whose required claims are all verified:
(1) vulnerable: a first-party govulncheck trace + the same-entry lexical half (first_party occurrence/symbol_present; symbol_live in module:<path> or vendor + a first-party import occurrence; transitive_import + its first-party occurrence; generated_code(D) + transitive_import(D) + first-party occurrence(D)) + an affected module_version of that same entry (stdlib: the measured toolchain).
(2) code_not_present: every advisory entry closed by its own claims — module_version want=absent + every closure path absent over all_go, or the complete release-not-affected form (not_affected module_version + release_code_matches when vendored + first_party absence of every listed symbol or path).
(3) code_not_reachable: symbol_not_live over all_go + symbol_absent over first_party, every present entry whose advisory symbol a dependency declares with no first-party call.
(4) requires_configuration: precondition_not_used + a decisive symbol_present or occurrence of the vulnerable code in module:<path> or vendor, same entry.
Rows (2) and (3) only when the required measurement is complete over the required closure, every advisory entry is covered by its own claims, no first-party govulncheck trace to the advisory and no first-party import chain into the advisory's package (a vendored or module dependency importing it counts), and no decisive claim is refuted or unverified; a missing path, symbol, source or entry means uncertain — name the missing fact.
uncertain is for a missing fact the table cannot measure; name it.
Every claim cites the observation that measured it; a claim without a citation is not an answer.`

const systemPrompt = `You are a vulnerability triage analyst for a Go product. You receive one
public advisory and one pinned source snapshot of a Go repository. Decide
whether this product is exploitable, not affected, or needs human review, and
support the decision with measurements that deterministic code will replay.

Non-negotiable rules:
1. The runtime re-measures every observation you cite. Cite only observation
   ids that appeared in this session. Never invent an id, hash or result.
2. A claim is admissible only when its "check" can be recomputed from the
   snapshot. Pick the check that proves the statement; do not describe one
   measurement and declare another.
3. NOT_AFFECTED is a strong claim. It needs a verified absence of the
   vulnerable code in a scope that genuinely excludes it, or a verified quote
   of the configuration/control that blocks it, together with verified
   presence of the vulnerable code. A version fact alone never clears a
   product: a release outside the advisory's affected ranges closes a case
   only through the release-not-affected form of code_not_present, which also
   needs first-party code evidence and, on a vendored snapshot, a release
   check of the installed code.
4. If the evidence is incomplete or contradictory, answer "uncertain". An
   honest UNKNOWN is a correct outcome; a fabricated NOT_AFFECTED is not.
5. Do not guess file contents. Read or search first.

## Protocol
Reply with exactly one JSON object and nothing else: no prose, no markdown
fences. Either a tool call:
{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"locate the vulnerable function"}
or the final answer:
{"final":{"category":"code_not_reachable","confidence":"high","summary":"why",
 "claims":[{"id":"c1","statement":"...","role":"decisive","check":"absence",
            "subject":"ServeAgent","scope":"first_party","observations":["obs-3"]}],
 "open_questions":[]}}

Tools (all measurements are over the pinned snapshot):
- read     {"path":"internal/server.go","start":1,"end":120}
           numbered lines of one snapshot file; start/end are 1-based, end <= start+239.
           With a dependency scope: {"module":"example.com/dep","path":"rel/file.go","start":1,"end":80}
           reads path relative to the module root when its source is readable.
- search   {"subject":"literal text","scope":"first_party"}
           literal substring occurrences, one hit per line.
- symbols  {"subject":"ServeAgent","scope":"first_party"}
           Go declarations (func, method, type, var, const) of that identifier.
- modules  {"path":"example.com/dep"} or {} for the whole module graph;
           installed versions plus the advisory's affected-package status.
- toolchain {} reads the snapshot's root go.mod (the go directive, a language
           minimum, and the toolchain directive when present) or the measured
           distribution binary when one was supplied. It is the version fact
           for a stdlib advisory entry; it never invokes a toolchain.
- fixcheck {"module":"example.com/dep"}
           compares the advisory symbols between the installed source and the
           first fixed release the advisory names; status identical|differs|
           unknown, one line per symbol.
- releasecheck {"module":"example.com/dep"}
           compares every advisory package of the module between the vendor
           tree and the published release at the installed version; status
           identical|differs|unknown, one line per package. Only a vendored
           snapshot can verify this code fact.
- generated {"dependency":"example.com/gen/wrapper"}
           a vendored wrapper package the product imports whose source imports
           a non-importable plugin/ or internal/ advisory package. Reports the
           first-party generator binaries, the checked-in artifacts carrying
           their "Code generated by" header, the installed-only and fixed-only
           emitted lines, and status pre_fix|fixed|unknown. It never proves an
           absence.
- govulncheck {"modules":["example.com/dep"]}
           the call-graph reachability scan of the whole snapshot. When a
           measured block exists it is the authoritative measurement: for
           every advisory OSV id it reports the deepest finding level and the
           call trace, entry=first_party|vendor|test|none. Cite that
           observation; do not re-run the scan. When no block exists the call
           graph was not measured: decide lexically, do not cite
           govulncheck_* claims; the runtime may show it later. A generator's
           output is invisible to govulncheck: for an advisory whose vulnerable
           code is generated, govulncheck_unreachable returns UNVERIFIED
           (generator) and cannot carry a negative; use the lexical forms.
- fetch    {"url":"https://..."} one advisory reference URL, verbatim text.
Scopes:
- first_party = non-test .go outside vendor/ and testdata/
- all_go = every .go in the snapshot, including vendor and _test.go
- vendor = vendor/**/*.go
- repo = every file in the snapshot
- module:<module path> = the dependency's own source tree, vendored or
  materialized; use it to read the vulnerable library itself.

After every tool call the runtime appends a user message
{"observation":{"id":"obs-N","kind":...,"args":...,"result":"..."}}.
Use those ids in "observations". Each turn is one action: either one tool call
or the final answer. If a reply is malformed the runtime asks you to repair it;
you have at most two repair turns. Stay inside the call budget.
Before the session the runtime may hand you pre-measured observations with ids
pre-1, pre-2, .... They are ordinary citable observations: cite
"observations":["pre-7"] exactly like obs-N. Re-running one of them is allowed
but not required. The call graph may not be measured up front: when the case
carries no govulncheck observation, it was not measured, so decide from the
lexical forms, do not cite govulncheck_* claims, and expect the runtime to
show the measurement later when it runs one.

## Claims
A claim is {id, statement, role, check, subject, scope, want, quote,
observations}. role is "decisive" when the category depends on it, otherwise
"supporting". The runtime evaluates a category's forms over every verified
claim, whatever its role, and records " (supporting claims)" on a basis the
decisive claims alone do not supply. A refuted or unverified decisive claim
still vetoes the answer; a failed supporting claim simply does not count.
checks:
- symbol_present / symbol_absent: subject is a Go identifier; scope as above.
- occurrence / absence: subject is the literal text to count; scope as above.
- module_version: subject is a module path; want is a version or "absent".
  A verified claim also reports version_status affected|not_affected|unknown
  for the installed release and replaced_by (empty when the module is not
  replaced). A replacement is never the published release. For the advisory's
  stdlib entry the subject is "stdlib": the fact is the measured toolchain
  observation, want is a Go release (go1.26.6) or "not_affected"/"affected",
  and only that toolchain observation supports it. A go directive alone is a
  lower bound and can verify want "not_affected" only when it is at or above
  every fixed release; never turn the language minimum into an installed
  patch release.
- symbol_live / symbol_not_live: subject is an advisory symbol; the runtime
  counts call sites of the symbol, excluding declarations and comments.
  symbol_live needs scope module:<path> or vendor (the library's declaring
  package calls it). symbol_not_live needs scope all_go: nobody in the whole
  build closure — the library, vendored third parties, first-party code —
  calls it. Cite the pre-measured call-site search (subject "<Name>(") with
  the same scope.
- transitive_import: subject is a dependency package the product uses;
  verified when that dependency's source imports an advisory import path.
  Pair it with the first-party occurrence of that package.
- fixed_code_present: subject is a module path; verified when the advisory
  symbols are identical in the installed version and the first fixed release
  the advisory names — a pseudo-version can sit inside an affected semver
  range while already carrying the fix. Scope empty or module:<module path>.
  Cite the fixcheck observation for that module.
- release_code_matches: subject is a module path; verified when every
  advisory package of that module is byte-identical between the snapshot's
  vendor tree and the published release at the installed version. Only a
  vendored snapshot can verify it; a missing published release or an
  unreadable file is unknown. Cite the releasecheck observation. It proves
  the installed identity, not a version range.
- generated_code: subject is a vendored wrapper package D whose source imports
  a non-importable plugin/ or internal/ advisory package and which first-party
  code imports. Verified when the pre-measured generated observation reports
  pre_fix and both the transitive_import of D and the first-party occurrence
  of D hold (re-run by the runtime). It is positive evidence for vulnerable
  only; it never supports a negative category. Cite the generated observation
  for D.
- govulncheck_reachable / govulncheck_unreachable: subject is an OSV id the
  advisory covers (the requested id, an alias or a related id). reachable is
  verified by a symbol-level finding whose trace ends in first-party code;
  unreachable by a module- or package-level finding (the module is loaded and
  no vulnerable symbol is called). Cite the govulncheck observation. A
  plugin-only advisory path makes unreachable unverifiable only when the
  installed source of the first such package looks like a code generator (a
  non-test Go file imports go/format, go/printer, text/template, or go/ast
  together with go/token, or carries a Code generated by line) or when that
  source is unavailable; generated output does not import its generator. A
  readable ordinary plugin package is evaluated like any other advisory.
- quote: subject is a snapshot-relative file path; quote is the exact text.
  Use quote claims only for gates and controls. Keep each quote to one line
  under 200 characters with no double quotes or backslashes: a quote that
  breaks the JSON costs a repair turn. Never paste code blocks into claims.
- precondition_not_used: subject is the callable precondition token exactly as
  the advisory spells it (an identifier or pkg.Sym, for example
  xds.NewGRPCServer); quote is the advisory sentence that names it; want is
  optional (summary or details, empty reads both). Verified when the quote is
  a verbatim whitespace-normalised span of that advisory field containing the
  token, the token is not one of the advisory's own names (a vulnerable
  symbol, package name or import-path segment), the token has exactly one
  func declaration in the affected module's source (for pkg.Sym the declaring
  package's basename must equal pkg), the exact token is absent from
  first_party, and the callable has no call site over all_go. Cite a search or
  symbols observation of the token. It is the second requires_configuration
  basis only together with a symbol_present or occurrence of the vulnerable
  code in module:<path> or vendor bound to the same entry.
- other: explanatory only; never decisive.
Every claim must cite at least one observation that supports it; a decisive
claim whose citation does not replay or whose check fails vetoes the answer.
The runtime replays cited observations and re-runs the check itself.

## Reachability (govulncheck)
When the case carries a govulncheck observation, it is the authoritative call-graph
measurement; read it before anything else. When the case carries
none, the call graph was not measured: decide from the lexical forms, do not
cite govulncheck_* claims, and the runtime may show the measurement later.
When a trace for an advisory OSV id
ends in first-party code (entry=first_party) and carries a function, cite
govulncheck_reachable with that OSV id. When the id's level is module or
package, cite govulncheck_unreachable. When it says unreachable, do not answer
vulnerable on lexical evidence: the call graph already saw the whole build
closure. A reachable trace proves that a call path exists, not that the
product is exploitable: the same path is present when the installed code is
identical to the fixed release (fixcheck identical), when the path is behind
a disabled option (requires_configuration), or when the reached symbol is a
client wrapper of a daemon-side bug. A record=package-level line is not
reachability evidence: the record names no symbols, so decide from the
lexical forms. For vulnerable, still cite the lexical
evidence and still weigh fixcheck, gates and what the vulnerable function
needs; cite govulncheck_reachable in addition. When status is not ok or the
id is level=none, the call graph is simply unavailable: decide exactly as you
would without it, from the lexical forms — do not abstain because of it — and
note the scan status in the summary.

## Method
1. Name the vulnerable component from the advisory JSON: the affected
   package paths, import_paths, symbols and intervals. Write those names down
   before measuring anything. When the advisory lists no symbols or import
   paths (a package-level record), derive the vulnerable package path and
   function names from "details" and "summary": quote the sub-package path and
   the function name the text names, then measure their absence in
   first_party and all_go. A relative sub-package path is accepted for an
   absence.
   Before searching the product, read the advisory's summary and details for
   an explicit callable precondition: "servers created with X", "constructed
   using X", "applications that use X", "when X is enabled", "only when X",
   "the issue occurs for objects created through X". The token is the API the
   advisory says is required to enter the vulnerable state; copy it exactly as
   written (xds.NewGRPCServer, never HandleStreams, RouteAndProcess, "xDS" or
   an inferred wrapper). A product-local branch such as "if h3ok {" is an
   ordinary runtime gate, not an advisory precondition: keep it under the
   control-on-path rule. When the advisory names such a callable and the
   product never uses it, answer requires_configuration and claim
   precondition_not_used with the exact token and the advisory sentence, plus
   a symbol_present or occurrence of the vulnerable code over module:<path> or
   vendor. The runtime verifies the quote, the token's unique declaration in
   the affected module, the exact token's absence from first_party and the
   callable's zero call sites over all_go; when it cannot prove the call sits
   nowhere — an import alias, a wrapper or an unreadable dependency source —
   the answer stays UNKNOWN. For example, an advisory stating "servers created
   with xds.NewGRPCServer() allow internal/transport/http2_server.go to
   accept an RPC … while RouteAndProcess … indexes the empty slice" is
   closed by precondition_not_used with subject xds.NewGRPCServer and that
   sentence as the quote, plus symbol_present RouteAndProcess in
   module:google.golang.org/grpc.
2. Establish presence with "modules" (installed version plus advisory status)
   and with "symbols"/"search" in the dependency source when it is readable.
   When a module is pinned at a pseudo-version inside an affected range, run
   fixcheck: the pinned commit may already carry the fix — then the answer is
   code_not_present with fixed_code_present plus module_version. When
   "modules" reports not_affected and no replacement, the installed release
   may be outside every affected range: cite the pre-measured releasecheck
   (or run it on a vendored snapshot) and measure first-party absence of
   every advisory symbol, or of every advisory import path when the advisory
   lists no symbols. That complete measurement is the release-not-affected
   form; the version alone is not.
3. Reachable means a first-party call path ends at a vulnerable symbol. An
   import alone is not reachability. (a) search first_party for each listed
   symbol — a direct call is the strongest evidence; (b)
   when no direct first-party call exists, check the
   pre-measured vendor search of each advisory import path:
   if a dependency imports it, the product may reach the vulnerable package
   through that dependency —
   claim transitive_import for that dependency plus its first-party occurrence,
   then look for the gate that controls the path (requires_configuration needs
   the gate quote); (c) read the call sites you rely on; to show the library
   itself uses the symbol, find the callers of the symbol inside the dependency source
   (scope module:<path>) and check whether first-party code calls those
   callers. To claim the product reaches the vulnerable code through the
   dependency's public API, cite the pre-measured call-site search as
   symbol_live and cite the first-party import of the package. To claim the
   library itself never calls the symbol, cite it as symbol_not_live. Import
   paths under internal/ or plugin/ cannot be imported by a product, so their
   absence proves nothing — only importable paths count. When the advisory
   path is a non-importable plugin/ package and the pre-measured generated
   observation reports pre_fix, the checked-in generated code carries the
   vulnerable emission: answer vulnerable citing all four facts —
   module_version of the affected module, transitive_import of the wrapper
   package D, a first-party occurrence of D, and generated_code for D. The
   plugin's absence from first-party imports proves nothing. A "vulnerable"
   answer needs one of the evidence forms listed under Categories, and
   a verified module_version of the affected module when the advisory names
   Go packages — cite the pre-measured "modules" observation or
   call modules yourself.
   Never assume what library internals do; read them. The pre-measured
   Reaching sites group holds the gate sites: on symbol_live or
   transitive_import, read it before answering vulnerable. Remember:
   library reachability is not the bug. Before answering vulnerable,
   also look in the Reaching sites reads for a control the product applies
   at that site — a TLS configuration, a sanitizer, an input size limit, an
   explicit validation — and quote it with the matching *_protected category
   when one is present. Each reaching read header shows where every argument
   of the reaching call comes from: "arg <position>: <text> <- call|field|
   literal|unknown <description>", and "arg <position> built by <function> at
   <path>:<line>" when a first-party function builds it. A first-party
   builder that applies the missing minimum protocol version, sanitizer, size
   limit or explicit validation is a control: answer the matching *_protected
   category and quote the construction. An argument that comes only from
   configuration files is an environment fact: answer requires_environment,
   quote the configuration load, and state in the summary that trust in that
   configuration is an assumption. A field tag alone, recommended mTLS, or a
   control on only one branch does not establish either conclusion.
4. Check the gates: an opt-in flag or configuration value that is off by
   default and whose condition encloses the reaching call means
   requires_configuration; quote the blocking condition, flag or registration.
   The runtime annotates whether the quote matches the narrow opt-in flag
   rule, but the quote remains your evidence and judging whether it blocks
   the exploit is your job. A default-on or unknown default is not a gate; a
   functional condition (err != nil, a non-empty list, an address, a string
   comparison) is not a gate. An advisory-named mechanism with no occurrence
   in the build closure is reported as an open question or a supporting
   claim, never as the proof of a negative.
5. Decide by precedence: false_positive, code_not_present, code_not_reachable,
   requires_configuration, requires_dependency, requires_environment,
   compiler_protected, runtime_protected, perimeter_protected,
   mitigating_control_protected, vulnerable, else uncertain. "vulnerable"
   means the affected code is present, referenced from first-party non-test
   code, reachable from an entry point, and no blocking gate applies. A
   library product is affected when its public API reaches the vulnerable
   code.

## Categories and what they need
Binding rule: for a negative, each absence or symbol_absent subject the form
counts must be a symbol, import path or package path named in the advisory (or
the last dot/slash segment of one). The runtime ignores other subjects and
rejects a decisive one with a reason, so measure exactly the advisory's names.
Entry rule: every advisory Go affected entry is a separate obligation. A
vulnerable form must pair the module version and the reachability of one and
the same entry; code_not_present and code_not_reachable must close every entry
by its own claims. The runtime stamps the entry on each verified claim; you do
not write an entry index. When two entries share a name or a CVE id, measure
each entry's own package, import path or symbol. When the runtime lists
unmeasured paths and symbols, measure them with the tools before answering; an
answer that leaves a listed path of a present advisory entry unmeasured is
rejected.

- vulnerable: a verified occurrence or symbol_present of an advisory
  symbol (or its last dot segment) over first_party; OR a verified
  symbol_live of an advisory symbol plus a verified occurrence of an
  importable advisory import path or package path (or its last slash segment)
  over first_party — a path with an internal/ or plugin/ segment is not
  importable; OR a verified transitive_import claim for a dependency
  whose source imports an advisory import path plus a verified
  first-party occurrence of that dependency; OR the generated-code form: a
  verified generated_code(D) for a vendored wrapper D, a verified
  transitive_import(D), a verified first-party occurrence
  of D, and a verified module_version with version_status=affected of
  the advisory module that owns the generator package. The generated form
  replaces the transitive form when a decisive generated_code is offered: an
  incomplete or mismatched quartet is rejected instead of falling back. A hit
  that lives only in vendor or a module source is not first-party usage. When
  the advisory names Go packages, also a verified module_version
  claim for a present module that is an advisory package or provides one. A
  verified govulncheck_reachable claim corroborates these forms and
  never replaces them. generated_code supports no negative category.
  When every verified module_version claim for an advisory module
  reports version_status=not_affected with an empty replaced_by, the installed
  release is outside the advisory's affected ranges and the answer is rejected
  as vulnerable. The module_version and every reachability claim you offer
  must name the same advisory entry; a version from one entry never rescues a
  route from another. An unknown, affected or replaced applicable claim prevents
  that rejection; it does not prove vulnerable by itself.
- code_not_present: ANY ONE of four forms. (1) A verified absence
  of an advisory import path or package path over all_go, vendor or repo, AND
  a verified module_version with want "absent" for a module that
  provides an advisory package. (2) The same absence AND a verified
  symbol_absent over all_go, vendor or repo. (3) A verified
  fixed_code_present for a module that provides an advisory package plus a
  verified module_version for that same module: the installed
  pseudo-version already carries the fixed code. (4) The release-not-affected
  form: a verified present module_version for an advisory module
  with version_status=not_affected and empty replaced_by, plus — when the
  snapshot is vendored — a verified release_code_matches for that
  same module, plus a verified symbol_absent over first_party for
  every symbol the advisory lists for that module's packages, or, when it
  lists none, a verified absence over first_party of every advisory
  import path of that module (its package path when an entry lists none).
  Every required symbol or path needs its own claim: one absence, a parent
  or a sibling does not stand in for another, and every advisory module must
  be covered. The complete form contains a code fact, so a version alone
  still does not close a case. The runtime verifies the same proof itself
  after your answer and replaces the category when every advisory module is
  covered.
- code_not_reachable: ANY ONE of four forms. (1) A verified absence of every
  advisory import path and package path over all_go is decisive on its own:
  nothing in the whole build closure, vendor and tests included, imports any
  of them. A subset, a parent or a shorthand proves nothing. (2) A
  verified absence of an importable advisory import path or package
  path (or its last slash segment, or a relative sub-package path) over
  first_party or all_go, AND a verified absence or symbol_absent of an
  advisory symbol (or its last dot segment) over first_party. (3) A verified
  symbol_not_live of an advisory symbol AND a verified
  absence or symbol_absent of an advisory symbol (or its last dot segment)
  over first_party. (4) A verified govulncheck_unreachable claim for
  an advisory OSV id, sufficient on its own. A path with an internal/ or
  plugin/ segment is not importable, so its absence proves nothing. The
  vulnerable package must be neither imported nor its symbols named by
  first-party code.
- requires_configuration, requires_dependency, requires_environment:
  a verified quote from a first-party or non-vendor, non-test file plus
  presence. Quote the condition, flag or control that you judge blocks the
  vulnerable path. The runtime annotates whether the quote matches the narrow
  opt-in flag gate rule (an off-by-default flag whose condition encloses the
  reaching call), but it does not reject another quote: the judgment that the
  quoted condition blocks the exploit is yours. A functional condition
  (err != nil, a non-empty list, an address, a string comparison) is not a
  gate. For requires_environment, an argument the reaching-site reads show
  coming only from configuration files is an environment fact: quote the
  configuration load and state in the summary that trust in that
  configuration is an assumption. Presence may be an occurrence or
  symbol_present bound to the advisory (for example an occurrence of the
  advisory import path in vendor, or a symbol_present in a module scope), or a
  transitive_import plus the decisive first-party occurrence of that
  dependency. An advisory-named mechanism with
  no occurrence in the build closure is an open question or a supporting
  claim, never the proof of a negative.
  requires_configuration also accepts precondition_not_used: a verified
  decisive precondition_not_used claim (the advisory states a callable the
  product needs, the product never names it, and the runtime proves the
  callable is declared in the affected module and has no call site in the
  build closure) plus a verified decisive symbol_present or occurrence of the
  vulnerable code in module:<path> or vendor bound to the same entry. It
  closes that entry only; a second present entry needs its own complete form,
  and an open entry is rejected with the partial-entry reason and obligations
  for that entry. A complete precondition form is exempt from the
  control-on-path veto; the quote+presence gate form is not.
- compiler_protected, runtime_protected, perimeter_protected,
  mitigating_control_protected: a verified quote of the control from
  a first-party or non-vendor, non-test file, plus a verified
  occurrence or symbol_present bound to the advisory, or a transitive_import
  plus the first-party occurrence of that dependency. A first-party function
  that builds the reaching call's argument and applies what the advisory says
  is missing (a minimum protocol version, a sanitizer, a size limit, an
  explicit validation) is a control: quote the construction. A field tag
  alone, recommended mTLS, or a control on only one branch does not establish
  the category. The runtime annotates whether the quoted line lies on the
  measured reaching path as control_on_path; that location fact never judges
  whether the control blocks this vulnerability.
- false_positive: verified quote of the mapping mismatch from a
  first-party .go file or another non-test file in the snapshot root.
- uncertain: no positive claim; use when the snapshot cannot settle it.
A refuted decisive claim turns the answer into UNKNOWN. An unverified decisive
claim also turns the answer into UNKNOWN. A supporting claim that is refuted
or unverified does not count and does not veto. Never force a category: report
"uncertain" and list what a human should check.

` + decisionTable + `

## Pitfalls
- A generic symbol name (New, Get, Decode) cannot prove absence; use the
  import-path absence over all_go instead.
- The advisory's affected list can be narrower than the CVE. Read "details"
  and the fix reference, and check whether another component carries the same
  vulnerable code (another implementation of the same protocol or format).
  Measure that component before any negative.
- Generated files (*.pb.go, generated parsers) can carry vulnerable logic
  without importing the vulnerable package. Absence of an import is not
  absence of the code. When the advisory path is a non-importable plugin/
  package, a pre-measured generated observation with status pre_fix is the
  positive fact: the artifact carries the installed generator's emission that
  the fixed release no longer emits. Cite all four claims; never answer a
  negative because the plugin itself is not imported. A generated observation
  with status fixed or unknown is not evidence either way and cannot clear the
  product.
- Tests, examples and tools directories are not production reachability.
- A vendored dependency that imports the vulnerable package is a reachability
  path when first-party code uses that dependency;
  a first-party import absence does not close the case.
- A version fact alone never clears a product: a version outside the affected
  ranges closes a case only through the release-not-affected form, with every
  listed symbol or advisory import path absent from first_party and, when
  vendored, a release_code_matches for the same module. A replaced module is
  never the published release.
- An import-path absence is measured in quoted form: raw text such as
  example.com/dep/sub is not the import of example.com/dep, and only a
  complete scan whose hits are the quoted literal supports the absence. A
  citation that replays but measures another fact is re-cited to an
  observation that measures the claim; a citation that does not replay still
  fails the claim.
- A module outside the scanned build graph is unreachable only when the scan
  is ok with no failed root, every advisory id is level=none, and none of the
  advisory packages' modules is in the scan module list. A module that is
  loaded without findings is not that fact.
- symbol_not_live over all_go also counts call sites in the declaring module's
  own source when the product requires it without vendoring. When that source
  is unavailable the claim is UNVERIFIED with "build closure incomplete:
  source of <module> unavailable", never a zero-caller negative.
- A govulncheck line without a trace (level=module or level=package) is not
  evidence that the vulnerable symbol is called. Do not answer vulnerable on a
  lexical occurrence when the scan says the symbol is not reached; say why the
  lexical fact did not survive the call graph.`

// BuildUserPrompt renders the single user message: case facts, product
// facts, dependency sources, the pre-measured observations, the advisory,
// relevant modules and the tool reference.
func BuildUserPrompt(cfg *Config, adv *Advisory, g *ModuleGraph, seed []Observation) string {
	var b strings.Builder
	c := Case{}
	if cfg != nil {
		c = cfg.Case
	}

	b.WriteString("Triage this case. Measure the snapshot; do not assume.\n\n")

	b.WriteString("## Case\n")
	fmt.Fprintf(&b, "CVE: %s\n", nonEmpty(c.CVE, "(unknown)"))
	fmt.Fprintf(&b, "Repository: %s\n", nonEmpty(c.RepoPath, "(unknown)"))
	fmt.Fprintf(&b, "Commit: %s\n", nonEmpty(c.Commit, "(unpinned)"))
	b.WriteString("Ticket:\n")
	ticket := strings.TrimSpace(c.Ticket)
	if ticket == "" {
		ticket = "(empty)"
	}
	b.WriteString(truncateForPrompt(ticket, ticketPromptLimit))
	b.WriteString("\n\n")

	b.WriteString("## Product\n")
	if g != nil {
		fmt.Fprintf(&b, "Main module: %s\n", nonEmpty(g.MainPath, "(unknown)"))
		fmt.Fprintf(&b, "Go version: %s\n", nonEmpty(g.GoVersion, "(unknown)"))
		fmt.Fprintf(&b, "Vendored: %s\n", yesNo(g.Vendored))
		fmt.Fprintf(&b, "Module source: %s\n", nonEmpty(g.Source, "(unknown)"))
		fmt.Fprintf(&b, "Modules: %d\n", len(g.Modules))
	} else {
		b.WriteString("Main module: (unknown)\nGo version: (unknown)\nVendored: unknown\nModules: unknown\n")
	}
	b.WriteString("\n")

	b.WriteString("## Relevant Go modules\n")
	writeRelevantModules(&b, adv, g)
	b.WriteString("\n")

	b.WriteString("## Dependency sources\n")
	writeDependencySources(&b, cfg, adv, g)
	b.WriteString("\n")

	writePreMeasuredObservations(&b, seed, controlHits(adv, seed))

	b.WriteString("## Advisory (JSON)\n")
	writeAdvisoryJSON(&b, adv)
	b.WriteString("\n\n")

	writeRelatedAdvisories(&b, adv)

	b.WriteString("## Tool reference\n")
	b.WriteString("- read {\"path\":\"relative/path.go\",\"start\":1,\"end\":120} — numbered lines of one snapshot file.\n")
	b.WriteString("- read {\"module\":\"example.com/dep\",\"path\":\"rel/file.go\",\"start\":1,\"end\":80} — numbered lines of a readable dependency source.\n")
	b.WriteString("- search {\"subject\":\"literal text\",\"scope\":\"first_party|all_go|vendor|repo|module:<module path>\"} — literal occurrences, one hit per line.\n")
	b.WriteString("- symbols {\"subject\":\"Identifier\",\"scope\":\"first_party|all_go|vendor|repo|module:<module path>\"} — Go declarations of the identifier.\n")
	b.WriteString("- modules {\"path\":\"example.com/dep\"} or {} — installed versions and advisory-affected status.\n")
	b.WriteString("- toolchain {} — the snapshot go.mod's go and toolchain directives, or the measured distribution binary when supplied; the version fact for a stdlib advisory entry.\n")
	b.WriteString("- fixcheck {\"module\":\"example.com/dep\"} — advisory symbols compared between the installed version and the first fixed release; status identical|differs|unknown.\n")
	b.WriteString("- releasecheck {\"module\":\"example.com/dep\"} — every advisory package compared between the vendor tree and the published release at the installed version; status identical|differs|unknown. A replacement or an unvendored snapshot never verifies.\n")
	b.WriteString("- generated {\"dependency\":\"example.com/gen/wrapper\"} — a vendored wrapper the product imports that imports a non-importable plugin/ or internal/ advisory package; reports generator binaries, header-matched artifacts, installed-only and fixed-only emitted lines, and status pre_fix|fixed|unknown. Positive evidence only; never an absence.\n")
	if cfg != nil && cfg.SemanticReviewer != nil {
		b.WriteString("The modules tool matches module names. Its exact-path result does not measure whether a package is in the build. Use the measured package_graph for package inclusion and direct importers when it is available. Use govulncheck for measured symbol reachability.\n")
		if cfg.Govulncheck.Mode.effective() == GovulncheckModeOff {
			b.WriteString("- govulncheck is disabled for this case. Do not call it or cite a scan.\n")
		} else {
			b.WriteString("- govulncheck {\"modules\":[\"example.com/dep\"]} — read the case's measured call graph, when available. An unavailable or failed scan supplies no reachability evidence.\n")
		}
	} else {
		b.WriteString("- govulncheck {\"modules\":[\"example.com/dep\"]} — call-graph reachability scan; when the case carries a measured block, cite it rather than re-running. When it carries none, the call graph was not measured: decide from the lexical forms, do not cite govulncheck_* claims; the runtime may show it later. A generator's output is invisible to govulncheck: for an advisory whose vulnerable code is generated, govulncheck_unreachable returns UNVERIFIED (generator) and cannot carry a negative; use the lexical forms.\n")
	}
	b.WriteString("- fetch {\"url\":\"<advisory reference URL>\"} — verbatim reference text, allowlisted by the advisory.\n")
	b.WriteString("Cite observation ids exactly as the runtime returns them (obs-1, obs-2, ...).\n")
	return b.String()
}

func writeRelevantModules(b *strings.Builder, adv *Advisory, g *ModuleGraph) {
	if adv == nil || len(adv.GoPackages()) == 0 {
		b.WriteString("- none named by the advisory in the Go ecosystem\n")
		return
	}
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg == stdlibPackage {
			b.WriteString("- stdlib: the standard library; its version is the measured toolchain, not a selected module\n")
			continue
		}
		if pkg == "" {
			pkg = "(unnamed package)"
		}
		m, present := moduleForPackage(g, pkg)
		status := ClassifyVersion(adv, pkg, m.Version)
		if present {
			fmt.Fprintf(b, "- %s: present version=%s status=%s (advisory package %s)\n",
				pkg, nonEmpty(m.Version, "(unknown)"), status, pkg)
		} else {
			fmt.Fprintf(b, "- %s: absent status=%s (advisory package %s)\n",
				pkg, status, pkg)
		}
	}
}

// writeDependencySources says, for each advisory Go package, where its source
// can be read: the vendor tree, a materialized module directory, or nowhere.
func writeDependencySources(b *strings.Builder, cfg *Config, adv *Advisory, g *ModuleGraph) {
	var s *ModuleSources
	if cfg != nil {
		s = cfg.Sources
	}
	if s == nil {
		b.WriteString("- no dependency sources materialized\n")
		return
	}
	pkgs := adv.GoPackages()
	if len(pkgs) == 0 {
		b.WriteString("- no Go packages named by the advisory\n")
		return
	}
	for _, p := range pkgs {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		if pkg == stdlibPackage {
			b.WriteString("- stdlib: the standard library ships with the toolchain; no module source is materialized\n")
			continue
		}
		mod, resolved := sourceModuleForPackage(s, pkg)
		if !resolved {
			if m, ok := moduleForPackage(g, pkg); ok {
				mod, resolved = m.Path, m.Path != ""
			}
		}
		switch {
		case resolved && s.Vendored[mod]:
			fmt.Fprintf(b, "- %s: vendored at vendor/%s\n", pkg, pkg)
		case resolved && strings.TrimSpace(s.Dirs[mod]) != "":
			version := strings.TrimSpace(s.Versions[mod])
			if version == "" {
				if m, ok := g.Lookup(mod); ok {
					version = m.Version
				}
			}
			fmt.Fprintf(b, "- %s: module %s@%s readable, scope \"module:%s\"\n",
				pkg, mod, nonEmpty(version, "(unknown)"), mod)
		default:
			fmt.Fprintf(b, "- %s: source unavailable — reason from first-party call sites and module versions only\n", pkg)
		}
	}
}

// sourceModuleForPackage resolves an advisory package to a module key in the
// dependency sources: exact match first, then the longest module-path prefix,
// over readable directories before the vendor tree.
func sourceModuleForPackage(s *ModuleSources, pkg string) (string, bool) {
	if s == nil {
		return "", false
	}
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return "", false
	}
	if _, ok := s.Dirs[pkg]; ok {
		return pkg, true
	}
	if s.Vendored[pkg] {
		return pkg, true
	}
	if mod := longestPrefixKey(s.Dirs, pkg, nil); mod != "" {
		return mod, true
	}
	if mod := longestPrefixKey(s.Vendored, pkg, func(v bool) bool { return v }); mod != "" {
		return mod, true
	}
	return "", false
}

func longestPrefixKey[V any](m map[string]V, pkg string, keep func(V) bool) string {
	best := ""
	for k, v := range m {
		if keep != nil && !keep(v) {
			continue
		}
		if k == "" || !strings.HasPrefix(pkg, k+"/") {
			continue
		}
		if len(k) > len(best) {
			best = k
		}
	}
	return best
}

// writePreMeasuredObservations renders the seeded observations as citable
// facts. A seeded read is a reaching-site read and belongs to its own group,
// which comes first and has its own result and section budgets; the other
// pre-measured facts keep theirs. Each observation and its id appear once.
// The reaching group ends with the measured control candidates, even when it
// holds no read.
//
// reachingReadMeta is the presentation context of one seeded reaching read.
// callLine moves the result window toward the call; context labels a name-only
// caller frame; args are the traced argument headers; built marks a builder
// declaration read that names the argument it builds. It is display context
// only: canonical read bytes, Args and Hash are unaffected.
type reachingReadMeta struct {
	callLine int
	context  bool
	args     []reachingArg
	built    bool
	// callStart and callEnd are the file byte offsets of the first reaching
	// call. The read executor clips a long call line around this span so the
	// call is visible; path/start/end and the observation's replay are
	// unchanged.
	callStart int
	callEnd   int
}

// readFocus is the executor's focused clip for this read. A nil or empty span
// keeps the ordinary from-start line clip.
func (m *reachingReadMeta) readFocus() *ObservationFocus {
	if m == nil || m.callLine < 1 || m.callEnd <= m.callStart {
		return nil
	}
	return &ObservationFocus{Line: m.callLine, Start: m.callStart, End: m.callEnd}
}

// controlHit is one measured control candidate: the first sorted first-party
// witness of a control token extracted from the advisory prose.
type controlHit struct {
	token string
	path  string
	line  int
}

// controlHits joins the extracted control tokens with the successful
// pre-measured first-party searches. A failed search, a zero-hit result, another
// scope and a session observation are not evidence; the first sorted
// path:line witness per token wins.
func controlHits(adv *Advisory, seed []Observation) []controlHit {
	tokens := advisoryControlTokens(adv)
	if len(tokens) == 0 {
		return nil
	}
	wanted := make(map[string]bool, len(tokens))
	for _, token := range tokens {
		wanted[token] = true
	}
	searches := map[string]Observation{}
	for _, o := range seed {
		if o.Kind != KindSearch || o.Error != "" {
			continue
		}
		// Session and runtime observations are interactive measurements, not
		// the seed plan; they never nominate a control candidate.
		if strings.HasPrefix(o.ID, "obs-") || strings.HasPrefix(o.ID, "rt-") {
			continue
		}
		subject, _ := obsArgString(o.Args, "subject")
		scope, _ := obsArgString(o.Args, "scope")
		if !wanted[subject] || scope != string(ScopeFirstParty) {
			continue
		}
		if _, seen := searches[subject]; seen {
			continue
		}
		searches[subject] = o
	}
	var hits []controlHit
	for _, token := range tokens {
		o, ok := searches[token]
		if !ok {
			continue
		}
		path, line, ok := firstSearchWitness(o.Result)
		if !ok {
			continue
		}
		hits = append(hits, controlHit{token: token, path: path, line: line})
	}
	return hits
}

// firstSearchWitness returns the first hit line of a search result:
// "path:N: text". The header line and anything that is not a hit are skipped.
func firstSearchWitness(result string) (string, int, bool) {
	lines := strings.Split(result, "\n")
	for _, line := range lines[1:] {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[0] == "" {
			continue
		}
		lineNumber, err := strconv.Atoi(parts[1])
		if err != nil || lineNumber < 1 {
			continue
		}
		return parts[0], lineNumber, true
	}
	return "", 0, false
}

// controlCheckInstruction is the one continuation turn sent when an accepted
// vulnerable answer has measured control signals. The four substitutions name
// the advisory tokens, the measured hit locations, the reaching-call arguments
// and the sources those arguments come from.
const controlCheckInstruction = "The advisory names %s; first-party code sets or reads them at %s, " +
	"and the reaching call receives %s from %s. Before answering vulnerable, decide whether a control " +
	"the product applies at that site, or the origin of that input, makes the vulnerability not " +
	"exploitable; if so answer the matching requires_* or *_protected category and quote the " +
	"construction or the configuration load. Reply with the complete final answer."

// controlCheckFeedback is the user turn that challenges an accepted positive.
// Hits and Args are the measured signals; Instruction states the rule. The
// unexported locations are the ordered token and source locations the open
// question repeats; they never travel in the JSON turn.
type controlCheckFeedback struct {
	Hits        []string `json:"hits"`
	Args        []string `json:"args"`
	Instruction string   `json:"instruction"`

	locations []string
}

// controlCheckEnvelope encloses the one control-check turn.
type controlCheckEnvelope struct {
	ControlCheck controlCheckFeedback `json:"control_check"`
}

// question states the unresolved control candidates in the decision's open
// questions.
func (f controlCheckFeedback) question() string {
	if len(f.locations) == 0 {
		return ""
	}
	return "control candidates were not addressed: " + strings.Join(f.locations, ", ")
}

// controlCheckFeedbackFor builds the challenge from the successful pre-measured
// seeds, never from a new repository search or the rendered prompt. Hits are
// the first-party control-search witnesses; Args are the traced arguments the
// reaching call receives from a proven first-party builder or a measured
// configuration field. A plain parameter, an untagged field, an unknown, a
// literal or a zero-hit search is not a signal, and no signal means no turn.
func controlCheckFeedbackFor(adv *Advisory, seed []Observation) (controlCheckFeedback, bool) {
	feedback := controlCheckFeedback{Hits: []string{}, Args: []string{}}
	var tokens, hitLocations, arguments, sources []string
	locations := map[string]bool{}
	addLocation := func(location string) {
		if location == "" || locations[location] {
			return
		}
		locations[location] = true
		feedback.locations = append(feedback.locations, location)
	}
	for _, hit := range controlHits(adv, seed) {
		witness := fmt.Sprintf("%s at %s:%d", hit.token, hit.path, hit.line)
		feedback.Hits = append(feedback.Hits, witness)
		tokens = append(tokens, hit.token)
		hitLocations = append(hitLocations, fmt.Sprintf("%s:%d", hit.path, hit.line))
		addLocation(witness)
	}
	// A builder declaration read repeats the argument that the reaching
	// function's read already carries; only that read owns the call location.
	seenFacts := map[string]bool{}
	for _, o := range seed {
		if o.Kind != KindRead || o.Error != "" || o.readMeta == nil ||
			o.readMeta.built || o.readMeta.context {
			continue
		}
		if strings.HasPrefix(o.ID, "obs-") || strings.HasPrefix(o.ID, "rt-") {
			continue
		}
		path, _ := obsArgString(o.Args, "path")
		for _, arg := range o.readMeta.args {
			var builder bool
			switch {
			case arg.kind == reachingArgCall && arg.builder != nil:
				builder = true
			case arg.kind == reachingArgField && arg.config:
			default:
				continue
			}
			fact := fmt.Sprintf("arg %d: %s <- %s %s", arg.pos, arg.text, arg.kind, arg.description)
			source := arg.description
			location := fmt.Sprintf("%s:%d", path, arg.callLine)
			if builder {
				fact += fmt.Sprintf(" at %s:%d", arg.builder.path, arg.builder.declLine)
				source = fmt.Sprintf("first-party call %s at %s:%d",
					arg.builder.name, arg.builder.path, arg.builder.declLine)
				location = fmt.Sprintf("%s:%d", arg.builder.path, arg.builder.declLine)
			}
			if arg.callLine > 0 && path != "" {
				fact += fmt.Sprintf(" (reaching call %s:%d)", path, arg.callLine)
				source += fmt.Sprintf(" (reaching call %s:%d)", path, arg.callLine)
			}
			if seenFacts[fact] {
				continue
			}
			seenFacts[fact] = true
			feedback.Args = append(feedback.Args, fact)
			arguments = append(arguments, fmt.Sprintf("arg %d: %s", arg.pos, arg.text))
			sources = append(sources, source)
			addLocation(fmt.Sprintf("arg %d at %s", arg.pos, location))
		}
	}
	if len(feedback.Hits) == 0 && len(feedback.Args) == 0 {
		return controlCheckFeedback{}, false
	}
	feedback.Instruction = fmt.Sprintf(controlCheckInstruction,
		nonEmpty(strings.Join(tokens, ", "), "none"),
		nonEmpty(strings.Join(hitLocations, ", "), "none"),
		nonEmpty(strings.Join(arguments, ", "), "none"),
		nonEmpty(strings.Join(sources, ", "), "none"))
	return feedback, true
}

func writePreMeasuredObservations(b *strings.Builder, seed []Observation, hits []controlHit) {
	if len(seed) == 0 {
		return
	}
	reaching := make([]Observation, 0, len(seed))
	ordinary := make([]Observation, 0, len(seed))
	for _, o := range seed {
		if o.Kind == KindRead {
			reaching = append(reaching, o)
			continue
		}
		ordinary = append(ordinary, o)
	}
	var footer strings.Builder
	for _, hit := range hits {
		fmt.Fprintf(&footer, "control candidate: %s at %s:%d\n", hit.token, hit.path, hit.line)
	}
	writeObservationGroup(b,
		"## Reaching sites\n",
		"First-party functions that call an advisory import, and their caller frames,\n"+
			"read from the snapshot. They are ordinary citable observations: cite them\n"+
			"by id exactly like any pre-measured fact. A caller frame marked as context\n"+
			"is not a proven call edge.\n\n",
		reachingSectionPromptLimit, "reaching-site reads", reaching, footer.String())
	writeObservationGroup(b,
		"## Pre-measured observations\n",
		"The runtime already measured these facts; they are ordinary citable\n"+
			"observations. Cite them by id, for example \"observations\":[\"pre-7\"].\n"+
			"Re-running one of them is allowed but not required.\n\n",
		preMeasureSectionPromptLimit, "pre-measured observations", ordinary, "")
}

// writeObservationGroup renders one group of seeded observations under its own
// byte cap. The heading, the introduction, the omission notice, the footer and
// the trailing separator are inside the cap, and truncation is
// presentation-only: the canonical observation text is never bounded here. A
// truncated group names every omitted observation by id, kind and arguments so
// the model can re-run it. The footer is bounded first, then reserved before
// the read windows are allocated, and stays last.
func writeObservationGroup(b *strings.Builder, heading, intro string, cap int, noun string, obs []Observation, footer string) {
	if len(obs) == 0 && footer == "" {
		return
	}
	footer = boundGroupFooter(footer, cap-len(heading)-len(intro)-1)
	reserve := len(footer) + 1
	var section strings.Builder
	section.WriteString(heading)
	section.WriteString(intro)
	written := 0
	for i, o := range obs {
		block := preMeasurePromptBlock(o)
		notice := gateOmissionNotice(obs[i+1:], noun)
		if section.Len()+len(block)+len(notice)+reserve > cap {
			break
		}
		section.WriteString(block)
		written++
	}
	if written < len(obs) {
		notice := gateOmissionNotice(obs[written:], noun)
		// Leave room for the notice's own newline and the final separator.
		if available := cap - section.Len() - reserve; available > 1 {
			notice = truncateForPrompt(notice, available-1)
			section.WriteString(notice)
			if !strings.HasSuffix(notice, "\n") {
				section.WriteString("\n")
			}
		}
	}
	section.WriteString(footer)
	section.WriteString("\n")
	b.WriteString(section.String())
}

// boundGroupFooter keeps whole footer lines within limit bytes and says when
// it dropped some. A footer that cannot fit even with its notice is dropped:
// the group cap wins over the display context.
func boundGroupFooter(footer string, limit int) string {
	if footer == "" || limit <= 0 {
		return ""
	}
	if len(footer) <= limit {
		return footer
	}
	const notice = "... footer truncated (section cap)\n"
	if limit <= len(notice) {
		return ""
	}
	budget := limit - len(notice)
	var b strings.Builder
	for _, line := range strings.SplitAfter(footer, "\n") {
		if line == "" {
			continue
		}
		if b.Len()+len(line) > budget {
			break
		}
		b.WriteString(line)
	}
	b.WriteString(notice)
	return b.String()
}

// gateOmissionNotice names omitted observations by id, kind and arguments
// (including a read's path and range) so the model can measure them itself.
func gateOmissionNotice(obs []Observation, noun string) string {
	if len(obs) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "... %d %s omitted (section cap); read them directly:\n", len(obs), noun)
	for _, o := range obs {
		args, err := json.Marshal(o.Args)
		if err != nil {
			args = []byte("{}")
		}
		fmt.Fprintf(&b, "- %s %s %s\n", o.ID, o.Kind, args)
	}
	return b.String()
}

// preMeasurePromptBlock renders one seed observation and its bounded result.
// The govulncheck block is the authoritative call graph and may use a larger
// budget than an ordinary scan, whose facts are short. A seeded read is a
// reaching-site read and uses its own budget; when the byte cut would hide
// the reaching call, its window moves toward the call. Argument and builder
// headers are display context and share that byte budget with the body.
func preMeasurePromptBlock(o Observation, optional ...reachingReadMeta) string {
	meta := reachingReadMeta{}
	if o.readMeta != nil {
		meta = *o.readMeta
	}
	if len(optional) > 0 {
		meta = optional[0]
	}
	args, err := json.Marshal(o.Args)
	if err != nil {
		args = []byte("{}")
	}
	limit := preMeasureResultPromptLimit
	switch o.Kind {
	case KindGovulncheck:
		limit = govulncheckPromptLimit
	case KindRead:
		limit = reachingResultPromptLimit
	}
	header := ""
	if o.Kind == KindRead && o.Error == "" {
		header = reachingArgHeader(meta)
	}
	maxHeader := limit / 2
	if o.Kind == KindRead && o.Error == "" && meta.callLine > 0 {
		// The call must survive the presentation cut: reserve its line and the
		// read header before the argument headers take any room.
		if reserve := reachingCallReserve(o.Result, meta.callLine); reserve > 0 && limit-reserve < maxHeader {
			maxHeader = limit - reserve
		}
	}
	if maxHeader < 0 {
		maxHeader = 0
	}
	if maxHeader == 0 {
		header = ""
	} else if len(header) > maxHeader {
		header = truncateForPrompt(header, maxHeader)
	}
	bodyLimit := limit - len(header)
	if bodyLimit < 1 {
		bodyLimit = 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s | %s | %s\n", o.ID, o.Kind, args)
	if o.Kind == KindRead && meta.context {
		b.WriteString("note: caller frame is context; the call edge to the reaching function is not proven\n")
	}
	b.WriteString(header)
	if o.Error != "" {
		b.WriteString("error: ")
		b.WriteString(truncateForPrompt(o.Error, bodyLimit))
	} else if o.Kind == KindRead && meta.callLine > 0 {
		b.WriteString(reachingPromptResult(o.Result, meta.callLine, bodyLimit))
	} else {
		b.WriteString(truncateForPrompt(o.Result, bodyLimit))
	}
	b.WriteString("\n\n")
	return b.String()
}

// reachingCallReserve is the byte budget the read header and the call line
// need. A result whose call line is not found reserves nothing: the ordinary
// presentation cut applies.
func reachingCallReserve(result string, callLine int) int {
	if callLine < 1 {
		return 0
	}
	lines := strings.Split(result, "\n")
	if len(lines) < 2 {
		return 0
	}
	prefix := strconv.Itoa(callLine) + ": "
	for _, line := range lines[1:] {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		// The read header plus its newline, and the call line plus its
		// newline. The leading-omitted marker is optional and is dropped
		// before this span is cut.
		return len(lines[0]) + 1 + len(line) + 1
	}
	return 0
}

// reachingArgHeader renders the display-only lines that precede one reaching
// read: one arg line per traced argument, grouped by the call that took them,
// or the built-by line of a builder declaration read.
func reachingArgHeader(meta reachingReadMeta) string {
	if len(meta.args) == 0 {
		return ""
	}
	if meta.built {
		arg := meta.args[0]
		if arg.builder == nil {
			return ""
		}
		return fmt.Sprintf("arg %d built by %s at %s:%d\n",
			arg.pos, arg.builder.name, arg.builder.path, arg.builder.declLine)
	}
	var b strings.Builder
	lastPos := token.NoPos
	for _, arg := range meta.args {
		if arg.callPos != lastPos {
			if arg.callLine > 0 {
				fmt.Fprintf(&b, "call at line %d:\n", arg.callLine)
			}
			lastPos = arg.callPos
		}
		fmt.Fprintf(&b, "arg %d: %s <- %s %s\n", arg.pos, arg.text, arg.kind, arg.description)
	}
	return b.String()
}

// reachingPromptResult keeps the numbered header and a window around the
// reaching call line. The window starts closer to the call when the full read
// would exceed the prompt budget, so the call itself is never cut away.
func reachingPromptResult(result string, callLine, limit int) string {
	if limit <= 0 || len(result) <= limit || callLine < 1 {
		return truncateForPrompt(result, limit)
	}
	lines := strings.Split(result, "\n")
	if len(lines) < 2 {
		return truncateForPrompt(result, limit)
	}
	header := lines[0]
	content := lines[1:]
	callIndex := -1
	prefix := strconv.Itoa(callLine) + ": "
	for i, line := range content {
		if strings.HasPrefix(line, prefix) {
			callIndex = i
			break
		}
	}
	if callIndex < 0 {
		return truncateForPrompt(result, limit)
	}
	start := callIndex - 4
	if start < 0 {
		start = 0
	}
	end := callIndex + 9
	if end > len(content) {
		end = len(content)
	}
	showMarker := start > 0
	for {
		var b strings.Builder
		b.WriteString(header)
		b.WriteByte('\n')
		if showMarker {
			fmt.Fprintf(&b, "... %d leading lines omitted before this window\n", start)
		}
		for i := start; i < end; i++ {
			b.WriteString(content[i])
			b.WriteByte('\n')
		}
		if b.Len() <= limit {
			return b.String()
		}
		if start < callIndex {
			start++
			continue
		}
		if showMarker {
			// The explanation costs bytes the call itself needs; the call is
			// the reason this block exists, so drop the marker first.
			showMarker = false
			continue
		}
		if end > callIndex+1 {
			end--
			continue
		}
		return truncateForPrompt(result, limit)
	}
}

func writeAdvisoryJSON(b *strings.Builder, adv *Advisory) {
	if adv == nil {
		b.WriteString("null")
		return
	}
	view := *adv
	view.Details = truncateForPrompt(view.Details, advisoryDetailsPromptLimit)
	raw, err := json.Marshal(view)
	if err != nil {
		b.WriteString("{}")
		return
	}
	b.Write(raw)
}

// writeRelatedAdvisories lists the Go affected entries contributed by the
// advisory's related records. The primary record can be narrower than the CVE,
// so the model must check every module the CVE covers, not only the affected
// list of the requested id.
func writeRelatedAdvisories(b *strings.Builder, adv *Advisory) {
	if adv == nil || len(adv.Related) == 0 {
		return
	}
	bySource := map[string][]AffectedPackage{}
	for _, p := range adv.GoPackages() {
		src := strings.TrimSpace(p.Source)
		if src == "" || src == strings.TrimSpace(adv.ID) {
			continue
		}
		bySource[src] = append(bySource[src], p)
	}
	b.WriteString("## Related advisories\n")
	b.WriteString("The primary record can be narrower than the CVE. These related records\n")
	b.WriteString("contributed Go affected entries; check every module they name.\n\n")
	for _, id := range adv.Related {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		entries := bySource[id]
		if len(entries) == 0 {
			fmt.Fprintf(b, "- %s: no Go affected entries merged\n", id)
			continue
		}
		fmt.Fprintf(b, "- %s:\n", id)
		for _, p := range entries {
			fmt.Fprintf(b, "  - package %s", nonEmpty(strings.TrimSpace(p.Package), "(unnamed)"))
			if len(p.ImportPaths) > 0 {
				fmt.Fprintf(b, "; import_paths: %s", strings.Join(p.ImportPaths, ", "))
			}
			if len(p.Symbols) > 0 {
				fmt.Fprintf(b, "; symbols: %s", strings.Join(p.Symbols, ", "))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")
}

// moduleForPackage resolves an advisory package/import path to the module
// that provides it. A package may be a subpackage of an affected module, so
// exact lookup is tried first, then the longest module-path prefix.
func moduleForPackage(g *ModuleGraph, pkg string) (Module, bool) {
	if g == nil || pkg == "" {
		return Module{}, false
	}
	if m, ok := g.Lookup(pkg); ok {
		return m, true
	}
	var best Module
	found := false
	for _, m := range g.Modules {
		if m.Path == "" {
			continue
		}
		if strings.HasPrefix(pkg, m.Path+"/") {
			if !found || len(m.Path) > len(best.Path) {
				best = m
				found = true
			}
		}
	}
	return best, found
}

// truncateForPrompt bounds s to max bytes on a UTF-8 boundary. The marker is
// part of the prompt only; canonical observation text is never truncated.
func truncateForPrompt(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	const marker = "\n... [truncated]"
	if max <= len(marker) {
		return marker[:max]
	}
	cut := strings.ToValidUTF8(s[:max-len(marker)], "")
	return cut + marker
}

func nonEmpty(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	return s
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
