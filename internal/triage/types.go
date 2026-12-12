// Package triage is a lean vulnerability-triage engine for Go products.
//
// The invariant is one line: the model proposes a decision and the
// observations it rests on; deterministic code replays exactly those
// observations against the pinned snapshot and derives the verdict from the
// replay. Nothing in this package knows a CVE, a product or a vulnerability
// class: the only measurement primitives are file reads, literal searches,
// declaration lookups, module-version lookups and allowlisted fetches.
//
// A model claim never becomes evidence by itself. It is admissible only when
// its declared check can be recomputed from the snapshot, and a negative
// verdict (NOT_AFFECTED) requires a verified decisive absence or gate claim.
package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// SchemaVersion is the decision document schema emitted by Run.
const SchemaVersion = "lean-triage/v1"

// Category is the VEX-Bench classification vocabulary. The values match the
// public benchmark categories so a decision can be scored without translation.
type Category string

const (
	CategoryFalsePositive              Category = "false_positive"
	CategoryCodeNotPresent             Category = "code_not_present"
	CategoryCodeNotReachable           Category = "code_not_reachable"
	CategoryRequiresConfiguration      Category = "requires_configuration"
	CategoryRequiresDependency         Category = "requires_dependency"
	CategoryRequiresEnvironment        Category = "requires_environment"
	CategoryCompilerProtected          Category = "compiler_protected"
	CategoryRuntimeProtected           Category = "runtime_protected"
	CategoryPerimeterProtected         Category = "perimeter_protected"
	CategoryMitigatingControlProtected Category = "mitigating_control_protected"
	CategoryUncertain                  Category = "uncertain"
	CategoryVulnerable                 Category = "vulnerable"
)

// Categories lists every accepted category in precedence order.
var Categories = []Category{
	CategoryFalsePositive,
	CategoryCodeNotPresent,
	CategoryCodeNotReachable,
	CategoryRequiresConfiguration,
	CategoryRequiresDependency,
	CategoryRequiresEnvironment,
	CategoryCompilerProtected,
	CategoryRuntimeProtected,
	CategoryPerimeterProtected,
	CategoryMitigatingControlProtected,
	CategoryUncertain,
	CategoryVulnerable,
}

// Valid reports whether c is a member of Categories.
func (c Category) Valid() bool {
	for _, k := range Categories {
		if c == k {
			return true
		}
	}
	return false
}

// Negative reports whether c claims the product is not exploitable.
func (c Category) Negative() bool {
	switch c {
	case CategoryVulnerable, CategoryUncertain, "":
		return false
	}
	return c.Valid()
}

// Verdict projects the category onto the tri-state decision.
func (c Category) Verdict() Verdict {
	switch {
	case c == CategoryVulnerable:
		return VerdictExploitable
	case c.Negative():
		return VerdictNotAffected
	default:
		return VerdictUnknown
	}
}

// Verdict is the terminal triage answer.
type Verdict string

const (
	VerdictExploitable Verdict = "EXPLOITABLE"
	VerdictNotAffected Verdict = "NOT_AFFECTED"
	VerdictUnknown     Verdict = "UNKNOWN"
)

// ObservationKind names a measurement primitive. Every kind is generic: it
// takes a subject from the model and measures the snapshot.
type ObservationKind string

const (
	// KindRead returns numbered lines of one snapshot file.
	KindRead ObservationKind = "read"
	// KindSearch returns literal-substring hits in one scope.
	KindSearch ObservationKind = "search"
	// KindSymbols returns declarations of a Go identifier in one scope.
	KindSymbols ObservationKind = "symbols"
	// KindModules returns the module graph, optionally one module's version
	// and advisory-affected status.
	KindModules ObservationKind = "modules"
	// KindFetch returns the text of an allowlisted advisory reference URL.
	KindFetch ObservationKind = "fetch"
	// KindFixCheck compares the advisory symbols of one module between the
	// installed version and the first fixed release: identical declarations
	// mean the fix is already present (a pseudo-version pinned at the fix
	// commit reads as affected by semver while carrying the fixed code).
	KindFixCheck ObservationKind = "fixcheck"
	// KindReleaseCheck compares every advisory package of one module between
	// the snapshot's vendor tree and the published release the product
	// installed: byte-identical packages mean the vendored code is the
	// release the module author published.
	KindReleaseCheck ObservationKind = "releasecheck"
	// KindGenerated measures a vendored wrapper package that imports a
	// non-importable advisory package: the first-party generator binaries
	// whose artifacts carry that generator's header, and whether those
	// artifacts contain an emission only the installed generator produces.
	KindGenerated ObservationKind = "generated"
	// KindToolchain reads the snapshot's root go.mod: the go directive (a
	// language minimum) and the toolchain directive when present. It is the
	// measured version fact for a stdlib advisory entry; it invokes no
	// toolchain.
	KindToolchain ObservationKind = "toolchain"
)

// KindGovulncheck runs govulncheck over the snapshot once (raw stream cached,
// replayed by re-parsing) and reports, for every OSV id the advisory covers,
// the deepest finding level and its call trace. It is the mandatory
// call-graph measurement for Go cases; lexical checks complement it.
const KindGovulncheck ObservationKind = "govulncheck"

// Scope names the file set a search or symbol lookup runs over. The engine
// computes the file list; the model only picks a scope.
type Scope string

const (
	// ScopeFirstParty is every non-test .go file outside vendor and testdata.
	ScopeFirstParty Scope = "first_party"
	// ScopeAllGo is every .go file outside vendor, tests included.
	ScopeAllGo Scope = "all_go"
	// ScopeVendor is every .go file under vendor.
	ScopeVendor Scope = "vendor"
	// ScopeRepo is every file in the snapshot, regardless of extension.
	ScopeRepo Scope = "repo"
)

// Valid reports whether s is a known scope.
func (s Scope) Valid() bool {
	switch s {
	case ScopeFirstParty, ScopeAllGo, ScopeVendor, ScopeRepo:
		return true
	}
	return false
}

// ObservationFocus is the recorded byte span of the reaching call a seeded
// read centers on. It is part of the measurement, not display context: the
// read's canonical text and hash depend on it, so it is serialized with the
// observation and used by ReplayObservation.
type ObservationFocus struct {
	Line  int `json:"line"`
	Start int `json:"start"`
	End   int `json:"end"`
}

// Observation is one recorded tool call. The runtime fills Result and Hash
// after executing it; the verifier recomputes Hash from the snapshot and
// rejects a claim whose cited observation no longer replays.
type Observation struct {
	ID     string          `json:"id"`
	Kind   ObservationKind `json:"kind"`
	Args   map[string]any  `json:"args"`
	Result string          `json:"result,omitempty"`
	Hash   string          `json:"hash,omitempty"`
	Error  string          `json:"error,omitempty"`
	// Focus is the measured reaching-call span for a seeded read. It survives
	// JSON so a round-tripped observation replays the same canonical bytes.
	Focus *ObservationFocus `json:"focus,omitempty"`
	// readMeta is presentation-only context carried from the seed plan: the
	// reaching call line, a context-only frame label and the traced argument
	// headers. It never enters the canonical read bytes, Args or Hash.
	readMeta *reachingReadMeta
}

// CheckKind is the machine-checkable predicate behind a claim.
type CheckKind string

const (
	// CheckSymbolPresent requires >=1 declaration of Subject in Scope.
	CheckSymbolPresent CheckKind = "symbol_present"
	// CheckSymbolAbsent requires 0 declarations of Subject in Scope.
	CheckSymbolAbsent CheckKind = "symbol_absent"
	// CheckOccurrence requires >=1 literal occurrence of Subject in Scope.
	CheckOccurrence CheckKind = "occurrence"
	// CheckAbsence requires 0 literal occurrences of Subject in Scope.
	CheckAbsence CheckKind = "absence"
	// CheckModuleVersion compares the product's version of Subject with Want
	// ("absent", or a version string) and the advisory ranges.
	CheckModuleVersion CheckKind = "module_version"
	// CheckSymbolLive requires >=1 call site of Subject (an identifier or
	// Type.Method named by the advisory) in a dependency source scope
	// (module:<path> or vendor), excluding its declarations and comments: the
	// library's own code invokes the vulnerable symbol, so a product using the
	// library can reach it without naming it.
	CheckSymbolLive CheckKind = "symbol_live"
	// CheckSymbolNotLive requires 0 such call sites: neither the product nor
	// the library names the symbol at a call site.
	CheckSymbolNotLive CheckKind = "symbol_not_live"
	// CheckTransitiveImport requires that the third-party package named by
	// Subject (a module or package path present in the snapshot's vendor tree
	// or materialized sources) imports an advisory import path: the product
	// reaches the vulnerable package through that dependency.
	CheckTransitiveImport CheckKind = "transitive_import"
	// CheckFixedCodePresent requires that the advisory symbols of the module
	// named by Subject are identical in the installed and the fixed release.
	CheckFixedCodePresent CheckKind = "fixed_code_present"
	// CheckReleaseCodeMatches requires that every advisory package of the
	// module named by Subject is byte-identical between the snapshot's vendor
	// tree and the published release at the installed version.
	CheckReleaseCodeMatches CheckKind = "release_code_matches"
	// CheckGeneratedCode requires that the vendored wrapper package named by
	// Subject imports a non-importable advisory package, that first-party code
	// imports the wrapper, and that a checked-in artifact generated by the
	// wrapper's binary carries an emission of the installed generator that the
	// fixed release no longer emits. It supports no negative category.
	CheckGeneratedCode CheckKind = "generated_code"
	// CheckQuote requires Quote to appear verbatim in the file named by
	// Subject and in a cited read observation.
	CheckQuote CheckKind = "quote"
	// CheckPreconditionNotUsed requires the advisory's own Summary or Details
	// to state, verbatim, a callable precondition token (Subject) and the
	// token to be a uniquely declared callable in the affected module whose
	// exact spelling is absent from first-party code and whose name has no
	// call site in the whole build closure. It is the decisive claim of the
	// precondition_not_used basis under requires_configuration. Want may name
	// the field (summary or details); empty reads both.
	CheckPreconditionNotUsed CheckKind = "precondition_not_used"

	// CheckGovulncheckReachable requires a symbol-level govulncheck finding for
	// the advisory OSV id named by Subject whose trace reaches a vulnerable
	// symbol from first-party non-test code.
	CheckGovulncheckReachable CheckKind = "govulncheck_reachable"
	// CheckGovulncheckUnreachable requires that govulncheck scanned the
	// module of the advisory OSV id named by Subject and found no symbol-level
	// finding: the package is loaded, the vulnerable symbols are not called.
	CheckGovulncheckUnreachable CheckKind = "govulncheck_unreachable"
	// CheckOther is supporting only; the policy never accepts it as decisive.
	CheckOther CheckKind = "other"
)

// Valid reports whether c is a recognized check.
func (c CheckKind) Valid() bool {
	switch c {
	case CheckSymbolPresent, CheckSymbolAbsent, CheckOccurrence, CheckAbsence, CheckModuleVersion, CheckQuote, CheckPreconditionNotUsed, CheckSymbolLive, CheckSymbolNotLive, CheckTransitiveImport, CheckFixedCodePresent, CheckReleaseCodeMatches, CheckGeneratedCode, CheckGovulncheckReachable, CheckGovulncheckUnreachable, CheckOther:
		return true
	}
	return false
}

// ClaimRole separates claims that decide from claims that explain.
type ClaimRole string

const (
	RoleDecisive   ClaimRole = "decisive"
	RoleSupporting ClaimRole = "supporting"
)

// VerifyStatus is the outcome of replaying a claim.
type VerifyStatus string

const (
	StatusVerified   VerifyStatus = "VERIFIED"
	StatusRefuted    VerifyStatus = "REFUTED"
	StatusUnverified VerifyStatus = "UNVERIFIED"
)

// Claim is one proposition the model used to reach its category. The verifier
// replays the predicate itself; Observations only prove the model looked.
type Claim struct {
	ID           string       `json:"id"`
	Statement    string       `json:"statement"`
	Role         ClaimRole    `json:"role"`
	Check        CheckKind    `json:"check"`
	Subject      string       `json:"subject"`
	Scope        Scope        `json:"scope,omitempty"`
	Want         string       `json:"want,omitempty"`
	Quote        string       `json:"quote,omitempty"`
	Observations []string     `json:"observations,omitempty"`
	Status       VerifyStatus `json:"status"`
	Reason       string       `json:"reason,omitempty"`
	// VersionStatus and ReplacedBy annotate a verified module_version claim:
	// the advisory verdict on the installed release and the replacement
	// target recorded by the graph. The verifier derives both; a model value
	// never survives verification.
	VersionStatus VersionStatus `json:"version_status,omitempty"`
	ReplacedBy    string        `json:"replaced_by,omitempty"`
	// Bound records that the verifier tied Subject to the advisory by
	// measurement (for example the subject is declared inside the affected
	// module's source) even when the advisory text does not name it. It is
	// runtime-only: the final answer is decoded without it and VerifyClaims
	// clears it before the binder runs.
	Bound bool `json:"-"`
	// Entry is the zero-based index of the normalized advisory Go entry whose
	// package, import path or symbol the predicate matched at verification
	// time; noAdvisoryEntry when none matched or the match was ambiguous. It
	// is runtime-only: a model value is ignored and every verification clears
	// it before measuring. The claim input type has no entry field, so a model
	// value cannot even reach the decoder.
	Entry int `json:"-"`
	// GateVerified is the runtime's annotation that a requires_* quote matches
	// the narrow literal-key opt-in gate rule. It is decision-neutral: the
	// policy never reads it; the report shows it to the human. Claim's decoder
	// accepts only the model-facing input fields, so no supplied value can
	// enter through JSON.
	GateVerified bool `json:"gate_verified"`
	// ControlOnPath is the runtime's annotation that a verified control quote
	// lies inside a declaration on the measured reaching path: the reaching
	// function, one of its proven caller frames, or a first-party function
	// that builds one of its arguments. The verifier re-measures it on every
	// replay. A control category whose evidence includes a verified
	// govulncheck_reachable claim needs a decisive quote measured on that
	// path; without one, an off-path control does not close the finding. The
	// false value is published so a reader can tell an off-path quote from a
	// quote that was never classified.
	ControlOnPath bool `json:"control_on_path"`
	// prerequisiteFact marks an exact R1 token absence in a requires_* answer.
	// It is a fact for the report, not a verdict basis, so the third-party
	// guard must not refute it. Unexported and runtime-only.
	prerequisiteFact bool
	// generatedModules records the module owners of the matched generator
	// packages of a pre_fix generated_code claim. It is runtime-only: the
	// verifier derives it from the measured generator source, and the policy
	// pairs the module_version claim with it.
	generatedModules []string
	// generatedPackages records the advisory generator package paths the
	// generated-code measurement matched. The claim's Entry is derived from
	// them. Unexported and runtime-only.
	generatedPackages []string
	// fixedCodeComplete records whether a verified fixed_code_present
	// comparison covered every advisory package/path the measured module
	// provides, completely and byte-identically. A partial comparison still
	// verifies the policy form but never carries the runtime closure.
	// fixedCodeCompared and fixedCodeExpected are the covered and required
	// path counts the closure's diagnostic names.
	// Unexported and runtime-only.
	fixedCodeComplete bool
	fixedCodeCompared int
	fixedCodeExpected int
	// coverageModule records the module a fixed_code_present,
	// release_code_matches or module-level govulncheck_unreachable claim
	// measured; every advisory entry the module provides is covered by that
	// comparison. Unexported and runtime-only.
	coverageModule string
	// graphAllEntries is retained for the report-side annotation clear in
	// gate.go; new graph coverage is recorded per entry in graphEntries.
	// Unexported and runtime-only.
	graphAllEntries bool
	// graphEntries lists the advisory entries a govulncheck_unreachable claim
	// actually established: the measured package's owners, the module's
	// entries for the finding's own OSV record, or the non-stdlib entries whose
	// every named package and import path the scan inventory lacks. Unexported
	// and runtime-only.
	graphEntries []int
	// graphRecord, graphPackage and graphModule retain the finding identity
	// the coverage came from. Unexported and runtime-only.
	graphRecord  string
	graphPackage string
	graphModule  string
	// boundEntry and boundEntrySet carry the declaration binder's measured
	// owner into CheckClaim. The binder runs before the predicate; CheckClaim
	// clears Entry for direct callers and only reuses an owner this replay
	// actually measured. Unexported and runtime-only.
	boundEntry    int
	boundEntrySet bool
	// boundPackage and boundDeclaration retain the located witness the
	// declaration binder used: the hit's Go package path and file:line.
	// Unexported and runtime-only.
	boundPackage     string
	boundDeclaration string
	// OwnerModule is the module (or stdlib) that owns a reachability or
	// version measurement. The positive policy pairs an eligible version with
	// the route's owner as well as its advisory entry. Runtime-only.
	OwnerModule string `json:"-"`
	// entryOwners records every present advisory entry the measured predicate
	// matched, even when the match is ambiguous and Entry stays -1. A claim an
	// ambiguous subject narrowed to several entries is a fact about each of
	// them. Unexported and runtime-only: the verifier derives it on every
	// replay and the final answer's input type cannot carry it.
	entryOwners []int
}

// claimInput is the model-facing wire shape of a final-answer claim. It has
// no runtime status, annotation or ownership fields: a supplied
// gate_verified, control_on_path, entry, bound or version_status can neither
// decode nor cause a type error at the model boundary. Claim keeps the report
// representation, and saved decisions decode their annotations normally.
type claimInput struct {
	ID           string    `json:"id"`
	Statement    string    `json:"statement"`
	Role         ClaimRole `json:"role"`
	Check        CheckKind `json:"check"`
	Subject      string    `json:"subject"`
	Scope        Scope     `json:"scope,omitempty"`
	Want         string    `json:"want,omitempty"`
	Quote        string    `json:"quote,omitempty"`
	Observations []string  `json:"observations,omitempty"`
}

// claimFromInput converts one model-facing claim to the working claim. Every
// runtime field starts unset and is measured by verification.
func claimFromInput(in claimInput) Claim {
	return Claim{
		ID:           in.ID,
		Statement:    in.Statement,
		Role:         in.Role,
		Check:        in.Check,
		Subject:      in.Subject,
		Scope:        in.Scope,
		Want:         in.Want,
		Quote:        in.Quote,
		Observations: in.Observations,
		Entry:        noAdvisoryEntry,
		boundEntry:   noAdvisoryEntry,
	}
}

// UnmarshalJSON decodes the model-response envelope through claimInput, so
// runtime annotations are impossible to inject at intake. A saved Decision
// does not use this path: Claim's normal JSON tags preserve gate_verified and
// control_on_path on report readback.
func (f *finalAnswer) UnmarshalJSON(data []byte) error {
	var wire struct {
		Category            Category               `json:"category"`
		Assessment          semanticAssessment     `json:"assessment"`
		DecisiveIssue       string                 `json:"decisive_issue"`
		DeploymentCondition string                 `json:"deployment_condition"`
		Configuration       *semanticConfiguration `json:"configuration"`
		Confidence          string                 `json:"confidence"`
		Summary             string                 `json:"summary"`
		Claims              []claimInput           `json:"claims"`
		OpenQuestions       []string               `json:"open_questions"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	claims := make([]Claim, len(wire.Claims))
	for i, in := range wire.Claims {
		claims[i] = claimFromInput(in)
	}
	*f = finalAnswer{
		Category:            wire.Category,
		Assessment:          wire.Assessment,
		DecisiveIssue:       wire.DecisiveIssue,
		DeploymentCondition: wire.DeploymentCondition,
		Configuration:       wire.Configuration,
		Confidence:          wire.Confidence,
		Summary:             wire.Summary,
		Claims:              claims,
		OpenQuestions:       wire.OpenQuestions,
	}
	return nil
}

// Advisory is the normalized public vulnerability record.// Advisory is the normalized public vulnerability record. Only Go-ecosystem
// affected packages carry presence/version facts; the rest is context.
type Advisory struct {
	SchemaVersion string              `json:"schema_version"`
	ID            string              `json:"id"`
	Aliases       []string            `json:"aliases,omitempty"`
	Summary       string              `json:"summary,omitempty"`
	Details       string              `json:"details,omitempty"`
	Affected      []AffectedPackage   `json:"affected,omitempty"`
	References    []AdvisoryReference `json:"references,omitempty"`
	Source        string              `json:"source,omitempty"`
	// Related lists the advisory ids whose Go affected entries were merged
	// because the CVE record names them as related: the CVE may cover more Go
	// modules than the primary record lists.
	Related []string `json:"related,omitempty"`
}

// VersionInterval is one affected range exactly as the advisory states it:
// half-open [Introduced, Fixed) or closed [Introduced, LastAffected]. An
// Introduced of "0" means unbounded below. The bounds travel together so no
// alignment step can pair a fix with the wrong introduction.
type VersionInterval struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// AffectedPackage is one affected[].entry of an OSV record.
type AffectedPackage struct {
	Ecosystem   string            `json:"ecosystem,omitempty"`
	Package     string            `json:"package,omitempty"`
	Intervals   []VersionInterval `json:"intervals,omitempty"`
	Versions    []string          `json:"versions,omitempty"`
	Symbols     []string          `json:"symbols,omitempty"`
	ImportPaths []string          `json:"import_paths,omitempty"`
	// PathSymbols keeps which symbols the record attributes to which listed
	// import path. An advisory written before per-path attribution existed
	// has none; a consumer then reads Symbols as the symbols of every path.
	PathSymbols []PathSymbols `json:"path_symbols,omitempty"`
	// Source names the advisory id that contributed this entry (the requested
	// id, an alias, or a related advisory).
	Source string `json:"source,omitempty"`
}

// PathSymbols is the symbols one advisory import path names.
type PathSymbols struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}

// AdvisoryReference is one reference URL.
type AdvisoryReference struct {
	Type string `json:"type,omitempty"`
	URL  string `json:"url"`
}

// GoPackages returns the affected entries in the Go ecosystem.
func (a *Advisory) GoPackages() []AffectedPackage {
	if a == nil {
		return nil
	}
	var out []AffectedPackage
	for _, p := range a.Affected {
		if p.Ecosystem == "Go" || p.Ecosystem == "" {
			out = append(out, p)
		}
	}
	return out
}

// ReferenceURLs returns every reference URL, deduplicated.
func (a *Advisory) ReferenceURLs() []string {
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range a.References {
		if r.URL == "" || seen[r.URL] {
			continue
		}
		seen[r.URL] = true
		out = append(out, r.URL)
	}
	return out
}

// VersionStatus is the advisory's verdict on an installed module version.
type VersionStatus string

const (
	VersionAffected    VersionStatus = "affected"
	VersionNotAffected VersionStatus = "not_affected"
	VersionUnknown     VersionStatus = "unknown"
)

// Module is one selected module version in the product.
type Module struct {
	Path     string `json:"path"`
	Version  string `json:"version"`
	Indirect bool   `json:"indirect,omitempty"`
}

// ModuleGraph is the product's selected module set, read without invoking the
// Go toolchain: vendor/modules.txt when vendored, else the main go.mod.
type ModuleGraph struct {
	MainPath  string   `json:"main_path,omitempty"`
	GoVersion string   `json:"go_version,omitempty"`
	Toolchain string   `json:"toolchain,omitempty"`
	Modules   []Module `json:"modules"`
	Source    string   `json:"source,omitempty"` // vendor|gomod
	Vendored  bool     `json:"vendored,omitempty"`
	// Replacements maps a selected module path to its replacement as written
	// after "=>" in go.mod or vendor/modules.txt. The selected path and
	// version stay in Modules; the target never replaces them.
	Replacements map[string]string `json:"replacements,omitempty"`
}

// ModuleSources records where the source of each dependency module can be
// read: the snapshot's vendor tree, or a directory outside the snapshot pinned
// to the graph's selected version. Observations over a module scope resolve
// through it, so a replay reads the same bytes.
type ModuleSources struct {
	// Vendored lists modules whose source lives under <repo>/vendor.
	Vendored map[string]bool `json:"vendored,omitempty"`
	// Dirs maps a module path to a readable source directory outside the
	// snapshot.
	Dirs map[string]string `json:"dirs,omitempty"`
	// Versions maps a module path to the version Dirs holds.
	Versions map[string]string `json:"versions,omitempty"`
	// FixedDirs maps a module path to the source directory of the first fixed
	// release named by the advisory; FixedVersions holds those versions.
	FixedDirs     map[string]string `json:"fixed_dirs,omitempty"`
	FixedVersions map[string]string `json:"fixed_versions,omitempty"`
	// ReleaseDirs maps "<module>@<version>" to the source directory of the
	// release the module author published at that exact version. Only the
	// installed release is ever recorded here, and never the vendor tree or a
	// replacement.
	ReleaseDirs map[string]string `json:"release_dirs,omitempty"`
}

// Lookup returns the selected version of path, if present.
func (g *ModuleGraph) Lookup(path string) (Module, bool) {
	if g == nil {
		return Module{}, false
	}
	for _, m := range g.Modules {
		if m.Path == path {
			return m, true
		}
	}
	return Module{}, false
}

// Case is one triage request.
type Case struct {
	CVE      string
	RepoPath string
	Commit   string
	Ticket   string
	// GoVersion is the release Go version the caller supplies (1.N.P). It
	// outranks the release the ticket states and the go.mod directives; an
	// invalid value falls back to the ticket.
	GoVersion string
	// Distribution is a Go binary, a directory, or a ZIP whose Go binaries
	// measure the product's toolchain. A bound binary outranks every
	// declaration. A path only, never a URL; empty means no distribution was
	// supplied.
	Distribution string
	OutDir       string
	// Name labels every log line of the run (the bench task id), so the lines
	// of parallel cases stay distinguishable. Optional.
	Name string
}

// CaseInfo is the case as recorded in the decision document.
type CaseInfo struct {
	BuildScope *BuildScope `json:"build_scope,omitempty"`
	CVE        string      `json:"cve"`
	// Identifiers is the requested advisory identifier list in input order.
	// CVE keeps the first identifier so older single-id readers and VEX
	// fields never see a list.
	Identifiers []string `json:"identifiers,omitempty"`
	RepoPath    string   `json:"repo_path"`
	Commit      string   `json:"commit,omitempty"`
	MainModule  string   `json:"main_module,omitempty"`
	Vendored    bool     `json:"vendored,omitempty"`
	// GoVersion is the release the decision used for stdlib version facts,
	// and GoVersionSource names where it came from: binary (measured from a
	// supplied distribution binary), metadata (typed caller or bench
	// metadata), ticket (stated verbatim in the ticket), or go.mod (the
	// directives). Both are empty when no usable release or minimum exists.
	GoVersion       string `json:"go_version,omitempty"`
	GoVersionSource string `json:"go_version_source,omitempty"`
	// GoVersionConflict records a declaration that named a different release
	// than the bound binary ("binary=<v> <source>=<v>"). The binary wins; the
	// conflict stays visible.
	GoVersionConflict string `json:"go_version_conflict,omitempty"`
	// Binaries is every Go binary the distribution walk found, with its
	// binding, digest, and any exclusion reason. A record with an error
	// contributed nothing to the fact.
	Binaries []BinaryRecord `json:"binaries,omitempty"`
	// ShippedRoots are the main-package directories of the measured
	// first-party closure; OutsideShipped are the sorted first-party
	// directories it excludes. Both are explanatory: an incomplete or
	// rootless measurement leaves first_party unrestricted.
	ShippedRoots          []string `json:"shipped_roots,omitempty"`
	OutsideShipped        []string `json:"outside_shipped,omitempty"`
	ShippedComplete       bool     `json:"shipped_complete"`
	ShippedUnknownReasons []string `json:"shipped_unknown_reasons,omitempty"`
	// ProductShape is application when the measured closure is complete and
	// has a main package, library_or_unknown otherwise.
	ProductShape string `json:"product_shape,omitempty"`
}

type BuildScope struct {
	Target         string              `json:"target"`
	ModuleDir      string              `json:"module_dir,omitempty"`
	Package        string              `json:"package"`
	GOOS           string              `json:"goos"`
	GOARCH         string              `json:"goarch"`
	GOARM          string              `json:"goarm,omitempty"`
	CGOEnabled     bool                `json:"cgo_enabled"`
	Tags           string              `json:"tags,omitempty"`
	GoVersion      string              `json:"go_version,omitempty"`
	SnapshotSHA256 string              `json:"snapshot_sha256"`
	AdvisoryAlias  *buildAdvisoryAlias `json:"advisory_alias,omitempty"`
	Packages       []string            `json:"packages,omitempty"`
	StdlibPackages []string            `json:"stdlib_packages,omitempty"`
	snapshotRoot   string
}

// Timing splits the case time between its phases; a phase that did not run
// is zero. Scan covers the pre-measured observations including govulncheck
// (always mode) or the one lazy scan; Model the primary session with its
// verification and repair turns, Fallback the second investigators.
type Timing struct {
	ScanMS     int64 `json:"scan_ms"`
	ModelMS    int64 `json:"model_ms"`
	FallbackMS int64 `json:"fallback_ms,omitempty"`
}

// Decision is the output document of one triage run.
type Decision struct {
	// BuildVerdict applies only to Case.BuildScope.
	BuildVerdict    Verdict              `json:"build_verdict,omitempty"`
	SnapshotVerdict Verdict              `json:"snapshot_verdict,omitempty"`
	BuildProfiles   []BuildProfileResult `json:"build_profiles,omitempty"`
	Arguments       *ArgumentEvidence    `json:"argument_evidence,omitempty"`
	// Semantic is an experimental recommendation, never an authoritative verdict.
	Semantic *SemanticReview `json:"semantic,omitempty"`

	SchemaVersion string   `json:"schema_version"`
	Case          CaseInfo `json:"case"`
	Verdict       Verdict  `json:"verdict"`
	Category      Category `json:"category"`
	Confidence    string   `json:"confidence,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	Claims        []Claim  `json:"claims,omitempty"`
	OpenQuestions []string `json:"open_questions,omitempty"`
	// RuntimeObservations carries the runtime-synthesized measurements the
	// published claims cite (rt-*). The transcript holds model turns, so
	// without this field those citation ids would not be reproducible from
	// the saved artifacts.
	RuntimeObservations []Observation `json:"runtime_observations,omitempty"`
	Policy              PolicyResult  `json:"policy"`
	Model               ModelInfo     `json:"model,omitempty"`
	Usage               Usage         `json:"usage,omitempty"`
	ElapsedMS           int64         `json:"elapsed_ms"`
	Timing              Timing        `json:"timing"`
	Advisory            *Advisory     `json:"advisory,omitempty"`
	Error               string        `json:"error,omitempty"`
	// Warning records a non-fatal problem (a repair turn that failed while the
	// previous answer stayed published; a verdict published after the case
	// deadline). Error is reserved for runs that produced no answer at all.
	Warning   string           `json:"warning,omitempty"`
	Fallbacks []FallbackResult `json:"fallbacks,omitempty"`
}

// PolicyResult records why the policy accepted or rejected the proposal.
type PolicyResult struct {
	Accepted           bool     `json:"accepted"`
	Reasons            []string `json:"reasons,omitempty"`
	DecisiveVerified   int      `json:"decisive_verified"`
	DecisiveRefuted    int      `json:"decisive_refuted"`
	DecisiveUnverified int      `json:"decisive_unverified"`
	// Basis names the verified forms that decided the category (for example
	// "govulncheck_reachable", "lexical:symbol_live+import",
	// "govulncheck_unreachable"), so a reader sees what carried the verdict.
	Basis []string `json:"basis,omitempty"`
	// Routes records every verified reachability route the positive policy
	// paired with an advisory entry: the entry or entries the verifier
	// measured, its owner module and the pairing result. A non-winning route
	// stays listed as a diagnostic and never contradicts an entry that earns
	// the positive.
	Routes []RouteNote `json:"routes,omitempty"`
	// Obligations names, for a rejected negative answer, the present entries
	// whose advisory obligations the answer left unmeasured. The continuation
	// turn turns them into measurement instructions; an accepted answer and
	// an absent entry publish none.
	Obligations []Obligation `json:"obligations,omitempty"`
	// Unmeasured lists the decisive govulncheck claims that no measurement
	// could decide for a tool-limit reason (a generator, a partial scan, an
	// unavailable scan). They do not reject by themselves and never carry a
	// form; each entry is "<check> <subject>: <reason>".
	Unmeasured []string `json:"unmeasured,omitempty"`
	// Superseded lists the verified govulncheck_reachable findings a runtime
	// fixed-code closure overrode: the installed packages are byte-identical
	// to the fixed release, so the version-range finding is not this build.
	Superseded []string `json:"superseded,omitempty"`
	// ModelCategory records the category the model proposed when a runtime
	// closure replaced it with the category its verified facts decide.
	ModelCategory Category `json:"model_category,omitempty"`
	// Closed names the runtime closure that decided the category:
	// "absent_modules", "fixed_code" or "completed". Empty when no closure
	// fired.
	Closed string `json:"closed,omitempty"`
	// Closures names each runtime closure that did not fire and the first
	// condition that stopped it. Empty when a closure decided the case.
	Closures []ClosureNote `json:"closures,omitempty"`
	// Synthesized records every claim the completion pass attempted with its
	// runtime id, check, subject, scope, verification status and whether the
	// accepted basis used it. A refuted or unverifiable attempt stays listed
	// with its reason even though it carries no form.
	Synthesized []SynthesizedClaim `json:"synthesized,omitempty"`
}

// RouteNote is one verified reachability route's measured entry ownership and
// its pairing with the entry's version fact. Result is "earned" when the route
// carries the positive with an affected version, "version not affected",
// "version unknown" or "owner mismatch" when the pairing fails on that fact,
// and "unbound" when the route names no single advisory entry or has no
// verified version to pair with.
type RouteNote struct {
	Check   CheckKind `json:"check"`
	Subject string    `json:"subject"`
	Entries []int     `json:"entries,omitempty"`
	Owner   string    `json:"owner,omitempty"`
	Result  string    `json:"result"`
}

// SynthesizedClaim is one runtime claim the completion pass measured. Used is
// true when the claim is required for the accepted basis the policy computed.
type SynthesizedClaim struct {
	ID      string       `json:"id"`
	Check   CheckKind    `json:"check"`
	Subject string       `json:"subject"`
	Scope   Scope        `json:"scope,omitempty"`
	Status  VerifyStatus `json:"status"`
	Used    bool         `json:"used"`
	Reason  string       `json:"reason,omitempty"`
}

// ClosureNote is one runtime closure's diagnostic: the closure name and the
// first unmet condition, worded for the decision document.
type ClosureNote struct {
	Name string `json:"name"`
	Gap  string `json:"gap"`
}

// Obligation is one open advisory entry's unmeasured obligations: the closure
// paths no verified absence covers (with the symbols the record attributes to
// each) and the entry-level symbols no verified absence or not-live fact
// covers.
type Obligation struct {
	Entry   int              `json:"entry"`
	Package string           `json:"package"`
	Paths   []PathObligation `json:"paths"`
	// Missing lists the entry's symbols no verified symbol_absent, absence or
	// symbol_not_live claim covers, in record order.
	Missing []string `json:"missing,omitempty"`
}

// PathObligation is one unmeasured advisory path and the symbols the record
// attributes to it.
type PathObligation struct {
	Path string `json:"path"`
	// Symbols is the path's attributed symbols, or the entry's Symbols when
	// the advisory carries no per-path attribution.
	Symbols []string `json:"symbols,omitempty"`
}

// ModelInfo records the provider identity of the run.
type ModelInfo struct {
	Requested       string `json:"requested,omitempty"`
	Returned        string `json:"returned,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

// FallbackResult records the second investigator's outcome when the primary
// model abstained: the same deterministic policy judged it. Claims are that
// investigator's own verified evidence; they keep a conflicting answer's proof
// readable and never join Decision.Claims. RuntimeObservations resolves the
// rt-* observations those claims cite.
type FallbackResult struct {
	Model               ModelInfo     `json:"model"`
	Category            Category      `json:"category,omitempty"`
	Accepted            bool          `json:"accepted"`
	Verdict             Verdict       `json:"verdict,omitempty"`
	Reasons             []string      `json:"reasons,omitempty"`
	Summary             string        `json:"summary,omitempty"`
	Claims              []Claim       `json:"claims,omitempty"`
	RuntimeObservations []Observation `json:"runtime_observations,omitempty"`
	Usage               Usage         `json:"usage,omitempty"`
	Error               string        `json:"error,omitempty"`
}

// FallbackSpec names one second investigator: a model and its completer. When
// the primary answer is UNKNOWN every spec runs in parallel under the same
// policy. The first accepted result in configuration order decides unless
// accepted results disagree on the verdict (EXPLOITABLE against NOT_AFFECTED);
// a disagreement publishes no answer and is recorded as an open question.
// Categories are not compared: two negative categories agree.
type FallbackSpec struct {
	Model     string
	Completer Completer
}

// Usage is the run's accounting. SlowestCallMS is the longest single model
// call; a value near the client timeout points at the gateway, not at the
// investigation.
type Usage struct {
	PromptTokens     int64 `json:"prompt_tokens,omitempty"`
	CompletionTokens int64 `json:"completion_tokens,omitempty"`
	TotalTokens      int64 `json:"total_tokens,omitempty"`
	LLMCalls         int   `json:"llm_calls,omitempty"`
	ToolCalls        int   `json:"tool_calls,omitempty"`
	SlowestCallMS    int64 `json:"slowest_call_ms,omitempty"`
}

// Message is one chat turn handed to a Completer.
type Message struct {
	Role    string
	Content string
}

// Reply is one completer response.
type Reply struct {
	Content          string
	RequestedModel   string
	ReturnedModel    string
	ReasoningEffort  string
	FinishReason     string
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
}

// Completer is the only model dependency of the engine. Implementations are
// adapters over an OpenAI-compatible chat client.
type Completer interface {
	Complete(ctx context.Context, system string, messages []Message) (Reply, error)
}

// Config is one triage run.
type Config struct {
	// SemanticReviewer enables the opt-in experiment instead of deterministic admission.
	SemanticReviewer *FallbackSpec
	ArgumentCheck    *ArgumentCheck

	Case                Case
	Completer           Completer
	HTTP                *http.Client
	Model               string
	CacheDir            string
	MaxToolCalls        int
	MaxLLMCalls         int
	Timeout             time.Duration
	MaxObservationBytes int
	// Sources is filled by Run before the session: vendor tree plus the
	// materialized directories of the advisory's affected modules.
	Sources *ModuleSources
	// DownloadModules lets Run fetch missing module sources with
	// `go mod download` into <CacheDir>/gomod. Off by default.
	DownloadModules bool
	Log             func(format string, args ...any)
	// Fallbacks are second investigators run in parallel only when the primary
	// model's answer is UNKNOWN; each answer passes the same policy. The first
	// accepted result in configuration order decides, unless accepted results
	// disagree on the verdict; a disagreement publishes no answer. Empty
	// disables the mechanism.
	Fallbacks []FallbackSpec
	// Govulncheck configures the mandatory call-graph measurement.
	Govulncheck GovulncheckConfig
}

// GovulncheckMode selects when the call-graph scan runs. The empty value is
// lazy, so a Config built before the modes existed keeps the economical
// behaviour.
type GovulncheckMode string

const (
	// GovulncheckModeOff starts no scan; every govulncheck claim is
	// UNVERIFIED as unavailable.
	GovulncheckModeOff GovulncheckMode = "off"
	// GovulncheckModeLazy scans after the primary session, unless the policy
	// already accepted a vulnerable answer or too little time remains.
	GovulncheckModeLazy GovulncheckMode = "lazy"
	// GovulncheckModeAlways scans before the session and pre-measures the
	// observation.
	GovulncheckModeAlways GovulncheckMode = "always"
)

// effective maps the zero value to lazy.
func (m GovulncheckMode) effective() GovulncheckMode {
	if m == "" {
		return GovulncheckModeLazy
	}
	return m
}

// GovulncheckPurpose selects the budget and side effects of one scan. It is a
// property of the call, not a mode: the same case can schedule a deciding
// scan for a rejected answer and a bounded best-effort scan for an accepted
// one.
type GovulncheckPurpose uint8

const (
	// GovulncheckDeciding is the scan that can still change the answer. It
	// gets the configured or remaining-deadline budget and may record a
	// terminal failure for the cache key.
	GovulncheckDeciding GovulncheckPurpose = iota
	// GovulncheckBestEffort can only corroborate or veto an answer the policy
	// already accepted. It waits at most 30 s for a scan slot and scans at
	// most two minutes, and it never writes a failure record.
	GovulncheckBestEffort
)

// GovulncheckConfig is the call-graph measurement configuration; a nil or
// unavailable binary makes every govulncheck claim UNVERIFIED with the
// reason recorded, never a silent UNKNOWN.
type GovulncheckConfig struct {
	// Mode selects off, lazy or always; empty means lazy.
	Mode GovulncheckMode
	// Bin is the govulncheck executable; empty means "govulncheck" on PATH,
	// then $HOME/go/bin/govulncheck.
	Bin string
	// DB overrides the vulnerability database (-db), for example a local
	// mirror via file://. Empty keeps the tool default (https://vuln.go.dev).
	DB string
	// Tags are -tags build tags for the scan (for example a tag that swaps
	// a cgo dependency for a pure-Go one).
	Tags          string
	Target        string
	BuildProfiles []BuildProfile
	buildProfile  *BuildProfile
	buildScope    *BuildScope
	// Timeout bounds one scan; the full-pattern attempt and the per-root
	// fallback each get this budget. Zero means five minutes.
	Timeout time.Duration
	// MemLimit is GOMEMLIMIT for every govulncheck process (bytes); zero
	// means 4 GiB. A scan is memory-bound: without a soft limit the type
	// check of a large snapshot swaps the host.
	MemLimit int64
	// MaxConcurrent bounds the govulncheck processes running at once across
	// all bench workers of this process. Zero derives it from a 16 GiB
	// budget divided by MemLimit (4 GiB → 4, 6 GiB → 2, 8 GiB → 2); a
	// negative value removes the bound.
	MaxConcurrent int
	// RSSCap is the hard resident-memory cap of one scan's process group in
	// bytes; the watchdog kills a scan above it. Zero means one and a half
	// times MemLimit.
	RSSCap int64
	// bestEffortSlotWait bounds how long a best-effort scan waits for a scan
	// slot; zero means 30 seconds. It is a test override, not a CLI control.
	bestEffortSlotWait time.Duration
	// bestEffortScanTimeout bounds a best-effort scan process; zero means two
	// minutes. A shorter explicit Timeout still wins. It is a test override,
	// not a CLI control.
	bestEffortScanTimeout time.Duration
}

// bestEffortWait is the slot wait of one best-effort scan.
func (cfg GovulncheckConfig) bestEffortWait() time.Duration {
	if cfg.bestEffortSlotWait > 0 {
		return cfg.bestEffortSlotWait
	}
	return govulncheckBestEffortSlotWait
}

// bestEffortTimeout is the whole-process budget of one best-effort scan: the
// override or two minutes, capped by a shorter explicit Timeout.
func (cfg GovulncheckConfig) bestEffortTimeout() time.Duration {
	budget := cfg.bestEffortScanTimeout
	if budget <= 0 {
		budget = govulncheckBestEffortScanTimeout
	}
	if cfg.Timeout > 0 && cfg.Timeout < budget {
		budget = cfg.Timeout
	}
	return budget
}

// BenchCase is one VEX-Bench task.
type BenchCase struct {
	TaskID              string `json:"task_id"`
	RepoURL             string `json:"repo_url"`
	CommitSHA           string `json:"commit_sha"`
	CVE                 string `json:"cve_id"`
	GroundTruth         string `json:"ground_truth"`
	GroundTruthCategory string `json:"ground_truth_category"`
	Language            string `json:"-"`
	PRURL               string `json:"-"`
	// GoVersion is the task's metadata.go_version, passed to Case.GoVersion
	// and normalized by the run.
	GoVersion string `json:"-"`
	// Distribution is the task's metadata.distribution, passed verbatim to
	// Case.Distribution. It is a path, never a URL or a glob; empty means the
	// task supplied no distribution.
	Distribution  string         `json:"-"`
	RepoPath      string         `json:"-"`
	BuildProfiles []BuildProfile `json:"-"`
}

// BenchConfig is one benchmark run.
type BenchConfig struct {
	// SemanticReviewer enables scoring model-reviewed recommendations.
	SemanticReviewer *FallbackSpec

	TasksPath string
	ReposDir  string
	OutDir    string
	CaseGlob  string
	Workers   int
	Timeout   time.Duration
	Model     string
	CacheDir  string
	// DownloadModules is passed through to every case's Config.
	DownloadModules bool
	HTTP            *http.Client
	// Runner defaults to Run; tests inject a stub.
	Runner func(ctx context.Context, cfg Config) (*Decision, error)
	// Completer, when set, is shared by all workers; otherwise the caller
	// provides one through Runner.
	Completer Completer
	Log       func(format string, args ...any)
	// Fallbacks is passed through to every case's Config.
	Fallbacks []FallbackSpec
	// Govulncheck is passed through to every case's Config.
	Govulncheck GovulncheckConfig
}

// BenchSummary is the aggregate of one benchmark run.
type BenchSummary struct {
	// Evaluation identifies experimental scores, not official VEX decisions.
	Evaluation string `json:"evaluation,omitempty"`

	SchemaVersion        string  `json:"schema_version"`
	Tasks                int     `json:"tasks"`
	Exploitable          int     `json:"exploitable"`
	NotExploitable       int     `json:"not_exploitable"`
	Decided              int     `json:"decided"`
	Correct              int     `json:"correct"`
	FalseSafe            int     `json:"false_safe"`
	FalsePositive        int     `json:"false_positive"`
	Abstain              int     `json:"abstain"`
	Failed               int     `json:"failed"`
	CategoryCorrect      int     `json:"category_correct"`
	CategoryAccuracy     float64 `json:"category_accuracy"`
	Accuracy             float64 `json:"accuracy"`
	DecidedRate          float64 `json:"decided_rate"`
	SafeClearRate        float64 `json:"safe_clear_rate"`
	ExploitabilityRecall float64 `json:"exploitability_recall"`
	ElapsedMS            int64   `json:"elapsed_ms"`
}
