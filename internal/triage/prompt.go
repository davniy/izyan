package triage

import (
	"encoding/json"
	"fmt"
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
)

// BuildSystemPrompt returns the single system message of a triage session.
// It describes the protocol, the measurement tools and the evidence rules;
// it names no CVE, product or vulnerability class.
func BuildSystemPrompt() string {
	return systemPrompt
}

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
- fixcheck {"module":"example.com/dep"}
           compares the advisory symbols between the installed source and the
           first fixed release the advisory names; status identical|differs|
           unknown, one line per symbol.
- releasecheck {"module":"example.com/dep"}
           compares every advisory package of the module between the vendor
           tree and the published release at the installed version; status
           identical|differs|unknown, one line per package. Only a vendored
           snapshot can verify this code fact.
- govulncheck {"modules":["example.com/dep"]}
           the call-graph reachability scan of the whole snapshot. When a
           measured block exists it is the authoritative measurement: for
           every advisory OSV id it reports the deepest finding level and the
           call trace, entry=first_party|vendor|test|none. Cite that
           observation; do not re-run the scan. When no block exists the call
           graph was not measured: decide lexically, do not cite
           govulncheck_* claims; the runtime may show it later.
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
"supporting". checks:
- symbol_present / symbol_absent: subject is a Go identifier; scope as above.
- occurrence / absence: subject is the literal text to count; scope as above.
- module_version: subject is a module path; want is a version or "absent".
  A verified claim also reports version_status affected|not_affected|unknown
  for the installed release and replaced_by (empty when the module is not
  replaced). A replacement is never the published release.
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
- govulncheck_reachable / govulncheck_unreachable: subject is an OSV id the
  advisory covers (the requested id, an alias or a related id). reachable is
  verified by a symbol-level finding whose trace ends in first-party code;
  unreachable by a module- or package-level finding (the module is loaded and
  no vulnerable symbol is called). Cite the govulncheck observation. A
  plugin-only advisory path makes unreachable unverifiable: generated output
  does not import its generator.
- quote: subject is a snapshot-relative file path; quote is the exact text.
  Use quote claims only for gates and controls. Keep each quote to one line
  under 200 characters with no double quotes or backslashes: a quote that
  breaks the JSON costs a repair turn. Never paste code blocks into claims.
- other: explanatory only; never decisive.
Every decisive claim must cite at least one observation that supports it.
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
   absence proves nothing — only importable paths count. A "vulnerable"
   answer needs one of the three evidence forms listed under Categories, and
   a verified module_version of the affected module when the advisory names
   Go packages — cite the pre-measured "modules" observation or
   call modules yourself.
   Never assume what library internals do; read them.
4. Check the gates: option and flag defaults, build tags, environment
   variables. Quote the definition that blocks or enables the path.
5. Decide by precedence: false_positive, code_not_present, code_not_reachable,
   requires_configuration, requires_dependency, requires_environment,
   compiler_protected, runtime_protected, perimeter_protected,
   mitigating_control_protected, vulnerable, else uncertain. "vulnerable"
   means the affected code is present, referenced from first-party non-test
   code, reachable from an entry point, and no blocking gate applies. A
   library product is affected when its public API reaches the vulnerable
   code.

## Categories and what they need
Binding rule: for a negative, each decisive absence or symbol_absent subject
must be a symbol, import path or package path named in the advisory (or the
last dot/slash segment of one). The runtime ignores other subjects and rejects
the claim with a reason, so measure exactly the advisory's names.

- vulnerable: verified decisive occurrence or symbol_present of an advisory
  symbol (or its last dot segment) over first_party; OR a verified decisive
  symbol_live of an advisory symbol plus a verified decisive occurrence of an
  importable advisory import path or package path (or its last slash segment)
  over first_party — a path with an internal/ or plugin/ segment is not
  importable; OR a verified decisive transitive_import claim for a dependency
  whose source imports an advisory import path plus a verified decisive
  first-party occurrence of that dependency. A hit that lives only in vendor
  or a module source is not first-party usage. When the advisory names Go
  packages, also a verified decisive module_version claim for a present module
  that is an advisory package or provides one. A verified decisive
  govulncheck_reachable claim corroborates these forms and never replaces them.
  When every verified decisive module_version claim for an advisory module
  reports version_status=not_affected with an empty replaced_by, the installed
  release is outside the advisory's affected ranges and the answer is rejected
  as vulnerable. An unknown, affected or replaced applicable claim prevents
  that rejection; it does not prove vulnerable by itself.
- code_not_present: ANY ONE of four forms. (1) A verified decisive absence
  of an advisory import path or package path over all_go, vendor or repo, AND
  a verified decisive module_version with want "absent" for a module that
  provides an advisory package. (2) The same absence AND a verified decisive
  symbol_absent over all_go, vendor or repo. (3) A verified decisive
  fixed_code_present for a module that provides an advisory package plus a
  verified decisive module_version for that same module: the installed
  pseudo-version already carries the fixed code. (4) The release-not-affected
  form: a verified decisive present module_version for an advisory module
  with version_status=not_affected and empty replaced_by, plus — when the
  snapshot is vendored — a verified decisive release_code_matches for that
  same module, plus a verified decisive symbol_absent over first_party for
  every symbol the advisory lists for that module's packages, or, when it
  lists none, a verified decisive absence over first_party of every advisory
  import path of that module (its package path when an entry lists none).
  Every required symbol or path needs its own claim: one absence, a parent
  or a sibling does not stand in for another. The complete form contains a
  code fact, so a version alone still does not close a case.
- code_not_reachable: ANY ONE of four forms. (1) A verified decisive absence
  of an importable advisory import path (or package path when the advisory
  lists no import paths) over all_go is decisive on its own: nothing in the
  whole build closure, vendor and tests included, imports the package. (2) A
  verified decisive absence of an importable advisory import path or package
  path (or its last slash segment, or a relative sub-package path) over
  first_party or all_go, AND a verified decisive absence or symbol_absent of an
  advisory symbol (or its last dot segment) over first_party. (3) A verified
  decisive symbol_not_live of an advisory symbol AND a verified decisive
  absence or symbol_absent of an advisory symbol (or its last dot segment)
  over first_party. (4) A verified decisive govulncheck_unreachable claim for
  an advisory OSV id, sufficient on its own. A path with an internal/ or
  plugin/ segment is not importable, so its absence proves nothing. The
  vulnerable package must be neither imported nor its symbols named by
  first-party code.
- requires_configuration, requires_dependency, requires_environment:
  verified decisive quote of the gate from a first-party .go file or another
  non-test file in the snapshot root (never vendor/ or testdata/), plus a
  verified decisive occurrence or symbol_present bound to the advisory, or a
  verified decisive transitive_import plus the first-party occurrence of that
  dependency.
- compiler_protected, runtime_protected, perimeter_protected,
  mitigating_control_protected: the same quote and presence requirements as
  the requires_* categories, for the control that blocks the vulnerable path.
- false_positive: verified decisive quote of the mapping mismatch from a
  first-party .go file or another non-test file in the snapshot root.
- uncertain: no positive claim; use when the snapshot cannot settle it.
A refuted decisive claim turns the answer into UNKNOWN. An unverified decisive
claim also turns the answer into UNKNOWN. Never force a category: report
"uncertain" and list what a human should check.

## Pitfalls
- A generic symbol name (New, Get, Decode) cannot prove absence; use the
  import-path absence over all_go instead.
- The advisory's affected list can be narrower than the CVE. Read "details"
  and the fix reference, and check whether another component carries the same
  vulnerable code (another implementation of the same protocol or format).
  Measure that component before any negative.
- Generated files (*.pb.go, generated parsers) can carry vulnerable logic
  without importing the vulnerable package. Absence of an import is not
  absence of the code.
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

	writePreMeasuredObservations(&b, seed)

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
	b.WriteString("- fixcheck {\"module\":\"example.com/dep\"} — advisory symbols compared between the installed version and the first fixed release; status identical|differs|unknown.\n")
	b.WriteString("- releasecheck {\"module\":\"example.com/dep\"} — every advisory package compared between the vendor tree and the published release at the installed version; status identical|differs|unknown. A replacement or an unvendored snapshot never verifies.\n")
	b.WriteString("- govulncheck {\"modules\":[\"example.com/dep\"]} — call-graph reachability scan; when the case carries a measured block, cite it rather than re-running. When it carries none, the call graph was not measured: decide from the lexical forms, do not cite govulncheck_* claims; the runtime may show it later.\n")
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
// facts. Results are bounded per observation and the whole section is capped so
// the advisory and the tool reference always fit in one user message.
func writePreMeasuredObservations(b *strings.Builder, seed []Observation) {
	if len(seed) == 0 {
		return
	}
	const omissionReserve = 128
	var section strings.Builder
	section.WriteString("## Pre-measured observations\n")
	section.WriteString("The runtime already measured these facts; they are ordinary citable\n")
	section.WriteString("observations. Cite them by id, for example \"observations\":[\"pre-7\"].\n")
	section.WriteString("Re-running one of them is allowed but not required.\n\n")

	limit := preMeasureSectionPromptLimit - omissionReserve
	written := 0
	for _, o := range seed {
		block := preMeasurePromptBlock(o)
		if section.Len()+len(block) > limit {
			break
		}
		section.WriteString(block)
		written++
	}
	if omitted := len(seed) - written; omitted > 0 {
		fmt.Fprintf(&section, "... %d pre-measured observations omitted (section cap)\n", omitted)
	}
	section.WriteString("\n")
	b.WriteString(section.String())
}

// preMeasurePromptBlock renders one seed observation and its bounded result.
// The govulncheck block is the authoritative call graph and may use a larger
// budget than an ordinary scan, whose facts are short.
func preMeasurePromptBlock(o Observation) string {
	args, err := json.Marshal(o.Args)
	if err != nil {
		args = []byte("{}")
	}
	limit := preMeasureResultPromptLimit
	if o.Kind == KindGovulncheck {
		limit = govulncheckPromptLimit
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s | %s | %s\n", o.ID, o.Kind, args)
	if o.Error != "" {
		b.WriteString("error: ")
		b.WriteString(truncateForPrompt(o.Error, limit))
	} else {
		b.WriteString(truncateForPrompt(o.Result, limit))
	}
	b.WriteString("\n\n")
	return b.String()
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
