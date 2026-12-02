package triage

// This file projects the recorded observation archives and the release-scope
// binding into typed reachability facts. A fact is a measurement with an exact
// subject and a declared scope; it is not a verdict, an assessment or an
// authorization. The recommendation derivation consumes these facts only:
//
//   - STATIC_PATH_OBSERVED records a statically resolved product source path
//     to the exact subject. A direct product call/reference site is recorded
//     as a product static site, explicitly not entrypoint-qualified; it proves
//     source reachability, never attacker control or runtime execution.
//   - NO_SITES_OBSERVED records a successful zero-site probe for one exact
//     subject and one exact scan scope. It never supports a negative.
//   - PREREQUISITE_ABSENT records a package absent from a replay-admitted,
//     complete release import closure. It is a scoped build fact, not a
//     product-wide safety verdict, and only an admitted absence fact may
//     support a scoped negative recommendation.
//   - STATIC_PATH_ABSENT records a closed reverse static caller graph with no
//     resolved product-entrypoint path to the exact subject. It is a scoped
//     static-source fact: reflection, plugins, runtime registration, dynamic
//     loading and unloaded modules remain outside it.
//   - UNRESOLVED preserves missing coverage, malformed/capped evidence,
//     positive leads that are not a product path, and counterevidence.
//
// Facts are never pooled across subjects. Each observation keeps its owner,
// session and payload digest, and a concrete same-scope witness defeats an
// absence assertion rather than being erased by it.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/affected"
)

// ReachabilityFactKind is the closed fact vocabulary of the recommendation
// layer. It is not an exploitability verdict.
type ReachabilityFactKind string

const (
	ReachabilityFactStaticPathObserved ReachabilityFactKind = "STATIC_PATH_OBSERVED"
	ReachabilityFactNoSitesObserved    ReachabilityFactKind = "NO_SITES_OBSERVED"
	ReachabilityFactPrerequisiteAbsent ReachabilityFactKind = "PREREQUISITE_ABSENT"
	// ReachabilityFactEntryModuleExcluded records one exact original advisory
	// entry whose module is absent from both the selected-module list and the
	// rooted release import closure. It is module-level evidence: it cannot be
	// substituted for a package-only absence or for another entry's finding.
	ReachabilityFactEntryModuleExcluded ReachabilityFactKind = "ENTRY_MODULE_EXCLUDED"
	// ReachabilityFactStaticPathAbsent records a closed reverse static call
	// graph in which no resolved path from a recognized product entrypoint
	// reaches the exact subject. It is a scoped static-source fact, never a
	// product-wide safety verdict, and only a qualified fact may support a
	// scoped negative recommendation.
	ReachabilityFactStaticPathAbsent ReachabilityFactKind = "STATIC_PATH_ABSENT"
	ReachabilityFactUnresolved       ReachabilityFactKind = "UNRESOLVED"
)

func (k ReachabilityFactKind) Valid() bool {
	switch k {
	case ReachabilityFactStaticPathObserved, ReachabilityFactNoSitesObserved,
		ReachabilityFactPrerequisiteAbsent, ReachabilityFactStaticPathAbsent,
		ReachabilityFactEntryModuleExcluded, ReachabilityFactUnresolved:
		return true
	}
	return false
}

// ReachabilityTargetProvenance states where the fact's exact subject came
// from. An investigator-chosen candidate is never promoted into an
// advisory-defined target.
type ReachabilityTargetProvenance string

const (
	ReachabilityTargetAdvisoryDefined        ReachabilityTargetProvenance = "ADVISORY_DEFINED"
	ReachabilityTargetInvestigativeCandidate ReachabilityTargetProvenance = "INVESTIGATIVE_CANDIDATE"
)

func (p ReachabilityTargetProvenance) Valid() bool {
	return p == ReachabilityTargetAdvisoryDefined || p == ReachabilityTargetInvestigativeCandidate
}

const (
	// ReachabilityPathResolvedEntrypoint is a complete static chain from a
	// recognized product entrypoint to the exact target.
	ReachabilityPathResolvedEntrypoint = "RESOLVED_ENTRYPOINT_PATH"
	// ReachabilityPathProductStaticSite is one observed product source
	// call/reference site. It is not a traced entrypoint path.
	ReachabilityPathProductStaticSite = "PRODUCT_STATIC_SITE"
	// ReachabilityPathClosedGraphAbsence is a closed reverse static caller
	// graph in which no resolved product-entrypoint path reaches the exact
	// target. It covers the loaded static source only.
	ReachabilityPathClosedGraphAbsence = "CLOSED_GRAPH_ABSENCE"

	// Challenge-review observations are owner-qualified with the exported
	// VerificationRoleChallengeReviewer namespace; the verification report's
	// owner vocabulary covers the investigator and blind sides only, so facts
	// never merge the challenge archive into either.
)

// ReachabilityObservationRef is the owner-qualified identity of one archived
// observation. The same local observation id under two roles, sessions, tools
// or attempts is two distinct references. The v4 acquisition schema requires
// every component; historical archives legitimately leave the added fields
// empty, which keeps their recorded JSON identity unchanged.
type ReachabilityObservationRef struct {
	ID           string                     `json:"id"`
	Tool         string                     `json:"tool"`
	Owner        VerificationRole           `json:"owner,omitempty"`
	SessionID    string                     `json:"session_id,omitempty"`
	RunID        string                     `json:"run_id,omitempty"`
	Attempt      int                        `json:"attempt,omitempty"`
	SessionRole  SessionRole                `json:"session_role,omitempty"`
	Phase        SessionPhase               `json:"phase,omitempty"`
	PayloadHash  string                     `json:"payload_sha256,omitempty"`
	Status       string                     `json:"status,omitempty"`
	Completeness evidencetools.Completeness `json:"completeness,omitempty"`
	Scope        string                     `json:"scope,omitempty"`
}

func (r ReachabilityObservationRef) Key() string {
	return strings.Join([]string{
		string(r.Owner), r.RunID, fmt.Sprintf("%d", r.Attempt), r.SessionID,
		string(r.SessionRole), string(r.Phase), r.Tool, r.ID,
	}, "\x00")
}

// ObservationKey returns the structured identity this reference names.
func (r ReachabilityObservationRef) ObservationKey() ObservationKey {
	return ObservationKey{
		RunID: r.RunID, Attempt: r.Attempt, SessionID: r.SessionID,
		Role: r.SessionRole, Phase: r.Phase, Tool: r.Tool, ObservationID: r.ID,
	}
}

// FullKey reports whether the reference carries every acquisition v4
// identity component. A partial reference cannot be pooled with a complete
// one, and a v4 archive never accepts it.
func (r ReachabilityObservationRef) FullKey() bool {
	return r.ObservationKey().Complete() && strings.TrimSpace(string(r.Owner)) != ""
}

// ReachabilityWitness is one preserved positive lead or counterexample.
type ReachabilityWitness struct {
	Subject     string           `json:"subject,omitempty"`
	Tool        string           `json:"tool"`
	Owner       VerificationRole `json:"owner,omitempty"`
	SessionID   string           `json:"session_id,omitempty"`
	Observation string           `json:"observation_id"`
	PayloadHash string           `json:"payload_sha256,omitempty"`
	Detail      string           `json:"detail,omitempty"`
}

// ReachabilityFact is one code-owned measurement bound to the finding, the
// advisory digest, the snapshot/build, the release root or actual scan scope,
// coverage/exclusions, and owner-qualified observations. It carries no
// authority and no dispatch action.
type ReachabilityFact struct {
	Kind             ReachabilityFactKind         `json:"kind"`
	FindingID        string                       `json:"finding_id"`
	Subject          string                       `json:"subject,omitempty"`
	Package          string                       `json:"package,omitempty"`
	Symbol           string                       `json:"symbol,omitempty"`
	TargetProvenance ReachabilityTargetProvenance `json:"target_provenance"`
	PathKind         string                       `json:"path_kind,omitempty"`
	Qualified        bool                         `json:"qualified,omitempty"`
	AdvisoryDigest   string                       `json:"advisory_digest,omitempty"`
	SnapshotHash     string                       `json:"snapshot_hash,omitempty"`
	BuildContextHash string                       `json:"build_context_hash,omitempty"`
	ProfileDigest    string                       `json:"profile_digest,omitempty"`
	// ReleaseBound records that the measurement is bound to an admitted
	// release recipe and root. A trace's own flag alone is not enough: the
	// scope hash must be attached from the replay-admitted inventory.
	ReleaseBound        bool   `json:"release_bound,omitempty"`
	ReleaseScopeHash    string `json:"release_scope_hash,omitempty"`
	ReleaseRecipeSHA256 string `json:"release_recipe_sha256,omitempty"`
	EffectiveBuildHash  string `json:"effective_build_hash,omitempty"`
	TraceBindingHash    string `json:"trace_binding_hash,omitempty"`
	Entrypoint          string `json:"entrypoint,omitempty"`
	// SourcePackage is the actual import path of the trace source. It is
	// checked against the admitted release binding's RootImportPath; a
	// suffix match alone cannot distinguish two commands with the same name.
	SourcePackage string `json:"source_package,omitempty"`
	// AffectedEntry/AffectedEntryIndex bind module-level evidence to the one
	// original advisory entry it measured. They are absent from historical
	// facts and from every package/symbol fact.
	AffectedEntry      string `json:"affected_entry,omitempty"`
	AffectedEntryIndex *int   `json:"affected_entry_index,omitempty"`
	// ModuleSelection/Linkage are Task 1's independently derived facts for
	// the entry's exact declared/effective module coordinate. The exclusion
	// fact exists only when both admit a qualified NOT_LINKED result.
	ModuleSelection affected.ModuleSelectionStatus `json:"module_selection,omitempty"`
	ModuleLinkage   affected.ModuleLinkageStatus   `json:"module_linkage,omitempty"`
	ModuleOwners    []affected.RootedModuleOwner   `json:"module_owners,omitempty"`
	// CoveredBranches lists the exact planner branch ids this entry-level
	// measurement covers. An exclusion never blocks a branch outside the
	// original entry it names.
	CoveredBranches        []string                     `json:"covered_branches,omitempty"`
	EvidenceRefs           []string                     `json:"evidence_refs,omitempty"`
	ScanScope              string                       `json:"scan_scope,omitempty"`
	Coverage               evidencetools.Completeness   `json:"coverage,omitempty"`
	Exclusions             []string                     `json:"exclusions,omitempty"`
	ObservationRefs        []ReachabilityObservationRef `json:"observation_refs,omitempty"`
	Witnesses              []ReachabilityWitness        `json:"witnesses,omitempty"`
	VerificationRefs       []string                     `json:"verification_refs,omitempty"`
	VerificationReportHash string                       `json:"verification_report_hash,omitempty"`
	Conflict               bool                         `json:"conflict,omitempty"`
	Reason                 string                       `json:"reason,omitempty"`
	NextMeasurement        string                       `json:"next_measurement,omitempty"`
	Limitations            []string                     `json:"limitations,omitempty"`
}

// Validate checks the fact's closed shape. A fact with no subject is allowed
// only when it records a concrete unresolved reason.
func (f ReachabilityFact) Validate() error {
	if !f.Kind.Valid() {
		return fmt.Errorf("invalid reachability fact kind %q", f.Kind)
	}
	if !f.TargetProvenance.Valid() {
		return fmt.Errorf("invalid reachability target provenance %q", f.TargetProvenance)
	}
	if strings.TrimSpace(f.Subject) == "" && strings.TrimSpace(f.Reason) == "" {
		return fmt.Errorf("%s fact requires a subject or an unresolved reason", f.Kind)
	}
	if f.Kind == ReachabilityFactPrerequisiteAbsent {
		if !f.Qualified {
			return fmt.Errorf("PREREQUISITE_ABSENT fact is not replay-admitted")
		}
		if strings.TrimSpace(f.Package) == "" {
			return fmt.Errorf("PREREQUISITE_ABSENT fact requires an exact package")
		}
		if f.Conflict {
			return fmt.Errorf("PREREQUISITE_ABSENT fact cannot carry an unresolved conflict")
		}
	}
	if f.Kind == ReachabilityFactStaticPathObserved && strings.TrimSpace(f.PathKind) == "" {
		return fmt.Errorf("STATIC_PATH_OBSERVED fact requires a path kind")
	}
	if f.Kind == ReachabilityFactStaticPathAbsent {
		if !f.Qualified {
			return fmt.Errorf("STATIC_PATH_ABSENT fact is not qualified by a closed call graph")
		}
		if strings.TrimSpace(f.PathKind) == "" {
			return fmt.Errorf("STATIC_PATH_ABSENT fact requires a path kind")
		}
		if f.Conflict {
			return fmt.Errorf("STATIC_PATH_ABSENT fact cannot carry an unresolved conflict")
		}
	}
	if f.Kind == ReachabilityFactEntryModuleExcluded {
		if !f.Qualified {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact is not qualified")
		}
		if strings.TrimSpace(f.AffectedEntry) == "" || f.AffectedEntryIndex == nil {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact requires the original affected entry and index")
		}
		if fmt.Sprintf("affected[%d]", *f.AffectedEntryIndex) != f.AffectedEntry {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact affected entry and index disagree")
		}
		if f.ModuleSelection != affected.ModuleSelected && f.ModuleSelection != affected.ModuleNotSelected {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact requires an admitted selection status")
		}
		if f.ModuleLinkage != affected.ModuleNotLinked {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact requires NOT_LINKED linkage")
		}
		if len(f.CoveredBranches) == 0 {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact requires its covered branch keys")
		}
		if strings.TrimSpace(f.Subject) == "" {
			return fmt.Errorf("ENTRY_MODULE_EXCLUDED fact requires the exact module subject")
		}
	}
	for _, ref := range f.ObservationRefs {
		if strings.TrimSpace(ref.ID) == "" || strings.TrimSpace(ref.Tool) == "" {
			return fmt.Errorf("reachability observation reference requires id and tool")
		}
	}
	return nil
}

// ReachabilityFactInput is the complete evidence surface the projection may
// consume. Observations are role-local archives; they are never merged into a
// single owner namespace.
type ReachabilityFactInput struct {
	FindingID    string
	Scope        DecisionScope
	SnapshotHash string
	// ProfileDigest binds every derived fact to the selected profile. Empty
	// preserves historical unprofiled fact projections.
	ProfileDigest string
	// ReleaseScope opts into v6 release binding. Historical fact projections
	// intentionally omit these fields to preserve recommendation.v2 hashes.
	ReleaseScope *ReleasePackageScope
	// ReleaseScopeBinding is the independently pinned BindReleasePackageScope
	// identity persisted with the investigation projection. It is the only
	// admitted binding for entry-module membership; a binding embedded in an
	// observation must reproduce it.
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding
	// MeasuredBuildHash independently identifies the Stage 0 package build.
	// It must be non-empty and equal to the pinned binding's build before any
	// selection or linkage fact is admitted.
	MeasuredBuildHash string
	// EffectiveBuildHash independently identifies the requested target build.
	// Entry-module candidates must carry the same pinned target hash; an
	// empty observation header never broadens the scope.
	EffectiveBuildHash string
	// EntryModulePolicy is the versioned opt-in for entry-module exclusion.
	// Empty keeps historical fact projections byte-identical.
	EntryModulePolicy     string
	Dependency            *DependencyApplicability
	AdvisorySymbols       []string
	AffectedSymbols       []AffectedSymbol
	RequirementBinding    *PrerequisiteRequirementBinding
	Observations          []RecordedObservation
	BlindObservations     []RecordedObservation
	ChallengeObservations []RecordedObservation
	Verification          *VerificationReport
	// Assessment supplies claim subjects for verification contradictions.
	// It is optional and never feeds a verdict.
	Assessment *AgentAssessment
}

type reachabilityTarget struct {
	Subject     string
	Package     string
	Symbol      string
	PackageOnly bool
	// FromSymbol marks a package entry derived from an exact affected symbol.
	// An independently named affected package (FromSymbol=false) is not
	// covered by a symbol-level static-path absence.
	FromSymbol bool
	Provenance ReachabilityTargetProvenance
}

type reachabilityPayload struct {
	Tool         string                      `json:"tool"`
	Fact         string                      `json:"fact"`
	Scope        string                      `json:"scope"`
	Completeness string                      `json:"completeness"`
	ToolStatus   string                      `json:"tool_status"`
	Limitations  []string                    `json:"limitations"`
	ScopeDetails *evidencetools.ScopeDetails `json:"scope_details"`
	Data         reachabilityData            `json:"data"`
}

type reachabilityCallPath struct {
	Complete            bool `json:"complete"`
	EntrypointQualified bool `json:"entrypoint_qualified"`
	PartialEdges        int  `json:"partial_edges"`
	Source              struct {
		Package    string `json:"package"`
		Symbol     string `json:"symbol"`
		Product    bool   `json:"product"`
		Entrypoint bool   `json:"entrypoint"`
	} `json:"source"`
	Edges []struct {
		Completeness string `json:"completeness"`
		Possible     bool   `json:"possible"`
	} `json:"edges"`
}

// reachabilityTraceTarget is one symbol of a batched trace_call_path
// observation. The embedded result is target-local: closure, path, absence
// and limitations of one target are never read for another.
type reachabilityTraceTarget struct {
	Package      string                         `json:"package"`
	Symbol       string                         `json:"symbol"`
	Fact         string                         `json:"fact"`
	Completeness string                         `json:"completeness"`
	Error        string                         `json:"error"`
	Limitations  []string                       `json:"limitations"`
	Result       *reachabilityTraceTargetResult `json:"result"`
}

type reachabilityTraceTargetResult struct {
	releaseTraceGraph
	Entrypoint       string                `json:"entrypoint"`
	PathSource       *releaseTraceNode     `json:"source"`
	Resolved         bool                  `json:"resolved"`
	Path             *reachabilityCallPath `json:"path"`
	Truncated        bool                  `json:"truncated"`
	Closure          string                `json:"closure"`
	StaticPathAbsent bool                  `json:"static_path_absent"`
	ReleaseBound     bool                  `json:"release_bound"`
	Limitations      []string              `json:"limitations"`
}

type releaseTraceNode struct {
	Package    string `json:"package"`
	Symbol     string `json:"symbol"`
	Entrypoint bool   `json:"entrypoint"`
}

type releaseTraceGraph struct {
	Source           *releaseTraceNode `json:"source"`
	Root             string            `json:"root"`
	Open             bool              `json:"open"`
	ReleaseUnscanned []string          `json:"release_unscanned"`
	NodesExpanded    int               `json:"nodes_expanded"`
	Edges            []struct {
		From         releaseTraceNode `json:"from"`
		To           releaseTraceNode `json:"to"`
		Completeness string           `json:"completeness"`
		Possible     bool             `json:"possible"`
	} `json:"edges"`
	Frontier []releaseTraceNode `json:"frontier"`
}

func (g releaseTraceGraph) closedWithoutSourceStop() bool {
	if g.Open || g.Root != "" || len(g.ReleaseUnscanned) != 0 || g.NodesExpanded == 0 || g.Edges == nil || len(g.Frontier) == 0 {
		return false
	}
	blocked := func(n releaseTraceNode) bool {
		return n.Package == "" || n.Symbol == "" || n.Entrypoint ||
			(g.Source != nil && g.Source.Package == n.Package && g.Source.Symbol == n.Symbol)
	}
	for _, n := range g.Frontier {
		if blocked(n) {
			return false
		}
	}
	for _, edge := range g.Edges {
		if edge.Possible || edge.Completeness != "COMPLETE" || blocked(edge.From) || blocked(edge.To) {
			return false
		}
	}
	return true
}

type reachabilityData struct {
	releaseTraceGraph
	Count              int  `json:"count"`
	PossibleCount      int  `json:"possible_count"`
	PartialEnumeration bool `json:"partial_enumeration"`
	Found              bool `json:"found"`
	Truncated          bool `json:"truncated"`
	// Targets carries per-symbol results of a batched trace_call_path.
	// Their presence makes the observation a container: facts are derived
	// per target and never from a pooled summary.
	Targets []reachabilityTraceTarget `json:"targets"`
	Site    struct {
		Package  string `json:"package"`
		Function string `json:"function"`
	} `json:"site"`
	Target struct {
		Package string `json:"package"`
		Symbol  string `json:"symbol"`
	} `json:"target"`
	CallSites  []json.RawMessage     `json:"call_sites"`
	References []json.RawMessage     `json:"references"`
	Resolved   bool                  `json:"resolved"`
	Path       *reachabilityCallPath `json:"path"`

	// Closure is the call-graph coverage state reported by trace_call_path.
	// StaticPathAbsent is true only for a CLOSED graph with no resolved
	// product-entrypoint path. Both are absent in older payloads and must
	// then read as UNRESOLVED, never as an absence.
	Closure          string `json:"closure"`
	StaticPathAbsent bool   `json:"static_path_absent"`
	// ReleaseBound marks a CLOSED measurement bound to the selected release
	// import census. Resident-package-only closures cannot support absence.
	ReleaseBound bool   `json:"release_bound"`
	Entrypoint   string `json:"entrypoint"`

	Scope            string `json:"scope"`
	ClosureComplete  bool   `json:"closure_complete"`
	AffectedPackages []struct {
		ImportPath string `json:"import_path"`
		Status     string `json:"status"`
	} `json:"affected_packages"`
	Binding   *affected.ReleasePackageScopeBinding  `json:"binding"`
	Inventory *affected.PackageInventoryMeasurement `json:"inventory"`
	// Selection is the exact selected-module measurement archived with the
	// release inventory. Its absence keeps module selection UNKNOWN; the
	// decoded display graph is never accepted as a substitute.
	Selection *affected.ModuleSelectionMeasurement `json:"selection,omitempty"`
}

// BuildReachabilityFacts derives the typed fact projection. It is pure: live
// derivation and offline replay over the same archived bytes return the same
// ordered facts.
func BuildReachabilityFacts(in ReachabilityFactInput) []ReachabilityFact {
	targets := collectReachabilityTargets(in)
	builder := &reachabilityFactBuilder{
		in:              in,
		targets:         targets,
		advisoryDigest:  advisoryDigestOf(in),
		presentPackages: map[string]bool{},
		releaseBindings: map[string]affected.ReleasePackageScopeBinding{},
	}
	builder.run()
	return builder.finish()
}

func advisoryDigestOf(in ReachabilityFactInput) string {
	if in.RequirementBinding != nil {
		return in.RequirementBinding.PrimaryAdvisoryDigest
	}
	if in.Dependency != nil && strings.TrimSpace(in.Dependency.AdvisoryDigest) != "" {
		return in.Dependency.AdvisoryDigest
	}
	if len(in.Scope.Records) > 0 {
		return hashCanonical(in.Scope.Records)
	}
	return ""
}

type reachabilityFactBuilder struct {
	in              ReachabilityFactInput
	targets         []reachabilityTarget
	advisoryDigest  string
	facts           []ReachabilityFact
	presentPackages map[string]bool
	// releaseBindings are the replay-admitted inventory bindings this fact
	// set may attach to trace measurements. The key is the canonical scope
	// hash; the binding itself carries the recipe identity and root.
	releaseBindings map[string]affected.ReleasePackageScopeBinding
}

func (b *reachabilityFactBuilder) run() {
	b.projectEntryModuleMemberships()
	b.recordPresentPackageWitnesses()
	owned := func(observations []RecordedObservation, role VerificationRole) {
		for _, obs := range observations {
			owner := obs.Role
			if owner == "" {
				owner = role
			}
			b.observe(obs, owner)
		}
	}
	owned(b.in.Observations, VerificationRoleInvestigator)
	owned(b.in.BlindObservations, VerificationRoleBlindReviewer)
	owned(b.in.ChallengeObservations, verificationRoleChallengeReviewer)
	b.addVerificationContradictions()
	b.defeatConflictingAbsences()
}

func (b *reachabilityFactBuilder) projectEntryModuleMemberships() {
	if b.in.EntryModulePolicy != EntryModuleExclusionPolicyVersion || b.in.RequirementBinding == nil {
		return
	}
	entries := moduleBearingEntryBindings(b.in.RequirementBinding)
	if len(entries) == 0 {
		return
	}
	missing := b.entryModuleIndependentBindingProblem()
	var measurement *entryModuleMeasurement
	if missing == "" {
		candidates := b.entryModuleMeasurements()
		switch len(candidates) {
		case 0:
			missing = "no archived complete selected-module and rooted release inventory is available for this finding"
		case 1:
			measurement = &candidates[0]
		default:
			missing = "multiple archived release inventory measurements disagree; no single selected-module and rooted closure can be admitted"
		}
	}
	covered := make(map[string][]string, len(entries))
	modules := make([]string, 0, len(entries))
	for _, entry := range entries {
		covered[entryModuleEntryKey(entry)] = entryCoveredBranches(b.in.RequirementBinding, entry)
		if !slices.Contains(modules, entry.Module) {
			modules = append(modules, entry.Module)
		}
	}
	var memberships map[string]affected.RootedModuleMembership
	if measurement != nil {
		memberships = make(map[string]affected.RootedModuleMembership, len(modules))
		projected := measurement.inventory.ProjectRootedReleaseModuleMemberships(measurement.binding, &measurement.selection, modules)
		for i, module := range modules {
			memberships[module] = projected[i]
		}
	}
	for _, entry := range entries {
		index := entry.EntryIndex
		fact := ReachabilityFact{
			FindingID:          b.in.FindingID,
			Subject:            entry.Module,
			TargetProvenance:   ReachabilityTargetAdvisoryDefined,
			AdvisoryDigest:     b.advisoryDigest,
			SnapshotHash:       firstNonEmpty(b.in.SnapshotHash, entryModuleSnapshotHash(measurement)),
			ProfileDigest:      strings.TrimSpace(b.in.ProfileDigest),
			ReleaseBound:       measurement != nil,
			AffectedEntry:      entry.AffectedEntry,
			AffectedEntryIndex: &index,
			CoveredBranches:    covered[entryModuleEntryKey(entry)],
			ScanScope:          entryModuleScanScope(measurement),
			NextMeasurement:    "record one complete `go list -m -json all` stream and one validated `go list -deps -json` entrypoint closure for the exact module under the pinned scope and measured build",
		}
		if measurement != nil {
			fact.BuildContextHash = measurement.buildContextHash
			fact.ReleaseScopeHash = hashCanonical(measurement.binding.Scope)
			fact.ReleaseRecipeSHA256 = measurement.binding.Scope.RecipeSHA256
			fact.EffectiveBuildHash = hashCanonical(measurement.binding.Build)
			fact.ObservationRefs = []ReachabilityObservationRef{measurement.ref}
			fact.EvidenceRefs = entryModuleEvidenceRefs(measurement.binding, measurement.inventory, measurement.selection, entry)
		}
		if missing != "" {
			fact.Kind = ReachabilityFactUnresolved
			fact.Reason = "entry module membership is UNKNOWN: " + missing
			b.add(fact)
			continue
		}
		membership := memberships[entry.Module]
		fact.ModuleSelection = membership.Selection
		fact.ModuleLinkage = membership.Linkage
		fact.ModuleOwners = membership.Owners
		qualified, reasons := membership.QualifiedExclusion()
		if !qualified {
			fact.Kind = ReachabilityFactUnresolved
			if membership.Linkage == affected.ModuleLinked {
				fact.Reason = "entry module is LINKED in the admitted release closure; linkage is inventory evidence only and cannot ground an exclusion"
			} else {
				fact.Reason = "entry module membership is UNKNOWN: " + strings.Join(reasons, "; ")
				if len(reasons) == 0 {
					fact.Reason = "entry module membership is UNKNOWN: no qualified selected-module and rooted linkage proof"
				}
			}
			b.add(fact)
			continue
		}
		fact.Kind = ReachabilityFactEntryModuleExcluded
		fact.Qualified = true
		fact.Coverage = evidencetools.CompletenessComplete
		fact.Reason = fmt.Sprintf("original advisory entry %s module %s is %s and %s in the admitted release closure",
			entry.AffectedEntry, entry.Module, membership.Selection, membership.Linkage)
		b.add(fact)
	}
}

// EntryModuleExclusionPolicyVersion is the explicit opt-in for replaying
// selected-module and rooted-linkage evidence as ENTRY_MODULE_EXCLUDED.
// Historical acquisition records leave the policy empty and keep their
// recorded projections unchanged.
const EntryModuleExclusionPolicyVersion = "entry-module-exclusion.v1"

// EntryModulePolicyFor enables entry-module exclusion only when both the
// pinned release scope and the derived original-entry binding exist. A missing
// input keeps the policy off; it is never inferred from a decoded graph.
func EntryModulePolicyFor(scope *ReleasePackageScope, binding *PrerequisiteRequirementBinding) string {
	if scope == nil || binding == nil {
		return ""
	}
	return EntryModuleExclusionPolicyVersion
}

// evidenceAcquisitionPolicy returns the recorded opt-in only when the exact
// supported policy version is present.
func evidenceAcquisitionPolicy(acq *EvidenceAcquisition) string {
	if acq == nil || acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		return ""
	}
	return EntryModuleExclusionPolicyVersion
}

type entryModuleMeasurement struct {
	binding          affected.ReleasePackageScopeBinding
	inventory        affected.PackageInventoryMeasurement
	selection        affected.ModuleSelectionMeasurement
	ref              ReachabilityObservationRef
	identity         string
	buildContextHash string
}

// entryModuleIndependentBindingProblem returns the first missing independent
// proof, or empty when the pinned binding, measured build and frozen scope
// all agree.
func (b *reachabilityFactBuilder) entryModuleIndependentBindingProblem() string {
	binding := b.in.ReleaseScopeBinding
	if binding == nil {
		return "the release scope binding is not independently pinned in the investigation projection"
	}
	if err := binding.Validate(); err != nil {
		return "the independently pinned release scope binding did not validate: " + err.Error()
	}
	if b.in.ReleaseScope == nil {
		return "no release scope is pinned, so rooted module membership cannot be evaluated"
	}
	if hashCanonical(binding.Scope) != hashCanonical(*b.in.ReleaseScope) {
		return "the independently pinned binding describes a foreign release scope"
	}
	if strings.TrimSpace(b.in.MeasuredBuildHash) == "" {
		return "the Stage 0 measured-build hash is absent"
	}
	if strings.TrimSpace(b.in.EffectiveBuildHash) == "" {
		return "the requested effective-build hash is absent"
	}
	if hashCanonical(binding.Build) != strings.TrimSpace(b.in.MeasuredBuildHash) {
		return "the independently pinned binding build does not match the Stage 0 measured-build hash"
	}
	if b.in.SnapshotHash != "" && binding.Build.ContentHash != b.in.SnapshotHash {
		return "the independently pinned binding build does not match the pinned snapshot"
	}
	return ""
}

// entryModuleMeasurements collects at most one distinct admitted measurement.
// A reused role archive and an acquisition probe that contain the same
// bytes are one measurement, not a conflict.
func (b *reachabilityFactBuilder) entryModuleMeasurements() []entryModuleMeasurement {
	pools := []struct {
		observations []RecordedObservation
		role         VerificationRole
	}{
		{b.in.Observations, VerificationRoleInvestigator},
		{b.in.BlindObservations, VerificationRoleBlindReviewer},
		{b.in.ChallengeObservations, verificationRoleChallengeReviewer},
	}
	seen := map[string]bool{}
	var out []entryModuleMeasurement
	for _, pool := range pools {
		for _, obs := range pool.observations {
			if obs.Tool != "package-inventory" || obs.Status != string(ToolStatusOK) {
				continue
			}
			if strings.TrimSpace(obs.DataSHA256) == "" || len(obs.Payload) == 0 ||
				!payloadDigestMatches(obs.Payload, obs.DataSHA256) {
				continue
			}
			payload, ok := parseReachabilityPayload(obs)
			if !ok || payload.Data.Binding == nil || payload.Data.Inventory == nil || payload.Data.Selection == nil {
				continue
			}
			if reason := b.scopeMismatch(obs, payload); reason != "" {
				continue
			}
			observedSnapshot := firstNonEmpty(obs.SnapshotHash, payload.snapshotHash())
			if b.in.SnapshotHash != "" && observedSnapshot != b.in.SnapshotHash {
				continue
			}
			binding := *payload.Data.Binding
			if err := binding.Validate(); err != nil {
				continue
			}
			if b.in.ReleaseScopeBinding == nil || hashCanonical(binding) != hashCanonical(*b.in.ReleaseScopeBinding) {
				continue
			}
			if !strictBindingScopeHashMatches(payload, &binding) {
				continue
			}
			buildContextHash := firstNonEmpty(obs.BuildContextHash, payload.buildContextHash())
			if buildContextHash == "" || buildContextHash != b.in.EffectiveBuildHash {
				continue
			}
			if _, err := payload.Data.Selection.AdmitRelease(binding); err != nil {
				continue
			}
			if _, err := payload.Data.Inventory.AdmitScope(binding); err != nil {
				continue
			}
			identity := binding.ScopeHash + "\x00" + payload.Data.Inventory.RawSHA256 + "\x00" + payload.Data.Selection.RawSHA256
			if seen[identity] {
				continue
			}
			seen[identity] = true
			role := obs.Role
			if role == "" {
				role = pool.role
			}
			out = append(out, entryModuleMeasurement{
				binding: binding, inventory: *payload.Data.Inventory, selection: *payload.Data.Selection,
				ref: reachabilityObservationRef(obs, role), identity: identity,
				buildContextHash: buildContextHash,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].identity < out[j].identity })
	return out
}

func entryModuleSnapshotHash(measurement *entryModuleMeasurement) string {
	if measurement == nil {
		return ""
	}
	return measurement.binding.Build.ContentHash
}

func entryModuleScanScope(measurement *entryModuleMeasurement) string {
	if measurement == nil {
		return "rooted module membership"
	}
	kind := "release entrypoint "
	if measurement.binding.Scope.IsLibraryRoot() {
		kind = "library root "
	}
	return kind + measurement.binding.Scope.Entrypoint + " selected-module list plus rooted import closure"
}

func entryModuleEntryKey(entry PrerequisiteEntryBinding) string {
	return entry.AffectedEntry + "\x00" + fmt.Sprintf("%d", entry.EntryIndex) + "\x00" + entry.Module
}

func entryModuleEvidenceRefs(binding affected.ReleasePackageScopeBinding, inventory affected.PackageInventoryMeasurement,
	selection affected.ModuleSelectionMeasurement, entry PrerequisiteEntryBinding) []string {
	return dedupeSortedStrings([]string{
		"entry:" + entry.AffectedEntry,
		"release-scope:" + binding.ScopeHash,
		"release-inventory:" + inventory.RawSHA256,
		"selected-modules:" + selection.RawSHA256,
	})
}

func moduleBearingEntryBindings(binding *PrerequisiteRequirementBinding) []PrerequisiteEntryBinding {
	if binding == nil {
		return nil
	}
	out := make([]PrerequisiteEntryBinding, 0, len(binding.Entries))
	for _, entry := range binding.Entries {
		switch strings.TrimSpace(entry.Module) {
		case "", "std", "stdlib", "toolchain", "cmd":
			continue
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EntryIndex != out[j].EntryIndex {
			return out[i].EntryIndex < out[j].EntryIndex
		}
		return out[i].AffectedEntry < out[j].AffectedEntry
	})
	return out
}

func entryCoveredBranches(binding *PrerequisiteRequirementBinding, entry PrerequisiteEntryBinding) []string {
	if binding == nil {
		return nil
	}
	plan := BuildPrerequisitePlan(PrerequisitePlanInput{RequirementBinding: binding})
	seen := map[string]bool{}
	for _, branch := range plan.Branches {
		for _, key := range branch.Keys {
			if key.AffectedEntry != entry.AffectedEntry || key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != entry.EntryIndex {
				continue
			}
			seen[key.Branch] = true
		}
	}
	out := make([]string, 0, len(seen))
	for branch := range seen {
		out = append(out, branch)
	}
	sort.Strings(out)
	return out
}

// recordPresentPackageWitnesses keeps every witnessed present package
// explicit so a symbol-level probe can contradict a package-level absence.
func (b *reachabilityFactBuilder) recordPresentPackageWitnesses() {
	for _, observations := range [][]RecordedObservation{b.in.Observations, b.in.BlindObservations, b.in.ChallengeObservations} {
		for _, obs := range observations {
			if obs.Tool != "package-inventory" {
				continue
			}
			payload, ok := parseReachabilityPayload(obs)
			if !ok {
				continue
			}
			for _, pkg := range payload.Data.AffectedPackages {
				if pkg.Status == "present" && strings.TrimSpace(pkg.ImportPath) != "" {
					b.presentPackages[pkg.ImportPath] = true
				}
			}
		}
	}
}

func (b *reachabilityFactBuilder) add(fact ReachabilityFact) {
	if strings.TrimSpace(fact.FindingID) == "" {
		fact.FindingID = b.in.FindingID
	}
	if strings.TrimSpace(fact.AdvisoryDigest) == "" {
		fact.AdvisoryDigest = b.advisoryDigest
	}
	if strings.TrimSpace(fact.ProfileDigest) == "" {
		fact.ProfileDigest = strings.TrimSpace(b.in.ProfileDigest)
	}
	if fact.VerificationReportHash == "" && b.in.Verification != nil {
		fact.VerificationReportHash = b.in.Verification.Hash
	}
	// A concrete counterexample owned by another role is evidence; it is
	// never merged into the observation it contradicts.
	b.facts = append(b.facts, fact)
}

func (b *reachabilityFactBuilder) observe(obs RecordedObservation, owner VerificationRole) {
	switch obs.Tool {
	case "find_symbol", "find_callers", "find_references", "find_may_callers",
		"find_dep_callers", "trace_call_path", "package-inventory":
	default:
		// Other read-only tools remain raw evidence; they are not a
		// reachability measurement and must not become one.
		return
	}
	payload, ok := parseReachabilityPayload(obs)
	if !ok {
		b.add(ReachabilityFact{
			Kind:             ReachabilityFactUnresolved,
			TargetProvenance: ReachabilityTargetInvestigativeCandidate,
			SnapshotHash:     obs.SnapshotHash,
			BuildContextHash: obs.BuildContextHash,
			Coverage:         obs.Completeness,
			ObservationRefs:  []ReachabilityObservationRef{reachabilityObservationRef(obs, owner)},
			Reason:           "recorded observation payload did not parse; no reachability measurement is available",
			NextMeasurement:  "repeat the typed probe and preserve its exact payload",
			Limitations:      append([]string(nil), obs.Limitations...),
		})
		return
	}
	if obs.Tool == "trace_call_path" && len(payload.Data.Targets) > 0 {
		b.observeTraceCallPathTargets(obs, owner, payload)
		return
	}
	subject := payload.subject()
	target := b.targetFor(subject)
	ref := reachabilityObservationRef(obs, owner)
	scanScope := firstNonEmpty(payload.Scope, obs.Scope)
	entrypoint := payload.entrypoint()
	base := ReachabilityFact{
		FindingID:        b.in.FindingID,
		Subject:          subject,
		Package:          target.Package,
		Symbol:           target.Symbol,
		TargetProvenance: target.Provenance,
		SnapshotHash:     firstNonEmpty(payload.snapshotHash(), obs.SnapshotHash, b.in.SnapshotHash),
		BuildContextHash: firstNonEmpty(obs.BuildContextHash, payload.buildContextHash()),
		Entrypoint:       entrypoint,
		ScanScope:        scanScope,
		Coverage:         evidencetools.Completeness(firstNonEmpty(payload.Completeness, string(obs.Completeness))),
		Exclusions:       append([]string(nil), payload.Limitations...),
		ObservationRefs:  []ReachabilityObservationRef{ref},
		Limitations:      append([]string(nil), payload.Limitations...),
	}
	if obs.Status != string(ToolStatusOK) || (payload.ToolStatus != "" && payload.ToolStatus != string(ToolStatusOK)) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = fmt.Sprintf("%s did not complete (%s/%s); a failed probe cannot be turned into a negative and cannot erase narrower successful observations", obs.Tool, firstNonEmpty(obs.Status, payload.ToolStatus), firstNonEmpty(string(obs.Completeness), payload.Completeness))
		base.NextMeasurement = "rerun this probe with a validated exact subject and function identity under the pinned build"
		b.add(base)
		return
	}
	if reason := b.scopeMismatch(obs, payload); reason != "" {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = reason
		base.NextMeasurement = "re-record the probe under the pinned snapshot and effective build"
		b.add(base)
		return
	}
	if subject == "" && obs.Tool != "package-inventory" {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the observation carries no structured exact subject; no subject-specific fact is admitted"
		base.NextMeasurement = "re-run the probe with an exact package and symbol (or a structured target)"
		b.add(base)
		return
	}
	switch obs.Tool {
	case "find_symbol":
		b.findSymbol(base, payload)
	case "find_callers", "find_references":
		b.productSites(base, payload)
	case "find_dep_callers":
		b.dependencySites(base, payload)
	case "find_may_callers":
		b.maySites(base, payload)
	case "trace_call_path":
		b.traceCallPath(base, payload)
	case "package-inventory":
		b.releaseClosure(base, payload)
	default:
		// Non-reachability tools carry no fact of this kind. A fact with no
		// resolution would only duplicate the raw archive.
	}
}

func (b *reachabilityFactBuilder) findSymbol(base ReachabilityFact, payload reachabilityPayload) {
	switch {
	case payload.Data.Found:
		// Declaration presence is not reachability; it is preserved as
		// counterevidence against a package absence in defeatConflictingAbsences.
	case payload.ToolStatus == string(ToolStatusOK) && payload.Completeness == string(evidencetools.CompletenessComplete):
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the declaration probe found no declaration for this exact subject; a symbol absence alone does not meet the closed release-closure prerequisite predicate"
		base.NextMeasurement = "establish the exact advisory target and replay a closed release import closure for its package"
		if b.presentPackages[base.Package] {
			base.Conflict = true
			base.Reason = "CONFLICT: the declared symbol is absent while its package is present in the recorded release closure; neither result can be promoted"
		}
		b.add(base)
	default:
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the declaration probe did not complete; it records no reachability fact"
		base.NextMeasurement = "repeat find_symbol for this exact subject"
		b.add(base)
	}
}

func (b *reachabilityFactBuilder) productSites(base ReachabilityFact, payload reachabilityPayload) {
	count := payload.Data.Count
	if count == 0 {
		count = len(payload.Data.CallSites) + len(payload.Data.References)
	}
	if payload.Data.Truncated {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the probe output was capped; its empty or partial site list cannot stand in for a complete observation"
		base.NextMeasurement = "repeat the probe with a narrower exact subject so the observation stays within the cap"
		b.add(base)
		return
	}
	if payload.ToolStatus != string(ToolStatusOK) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the product call/reference probe did not complete"
		base.NextMeasurement = "repeat find_callers/find_references for this exact subject"
		b.add(base)
		return
	}
	if count > 0 {
		base.Kind = ReachabilityFactStaticPathObserved
		base.PathKind = ReachabilityPathProductStaticSite
		base.Qualified = false
		base.Reason = fmt.Sprintf("%d product-scope call/reference site(s) observed for this exact subject", count)
		base.Limitations = append(base.Limitations,
			"an observed product call/reference site is source reachability only; attacker control, runtime configuration and execution in a shipped binary remain separate proof obligations",
			"the site was not traced to a recognized product entrypoint")
		b.add(base)
		return
	}
	if payload.Completeness == string(evidencetools.CompletenessUnknown) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the product probe recorded zero sites with unknown completeness"
		base.NextMeasurement = "repeat the probe with a closed enumeration or trace a validated function identity"
		b.add(base)
		return
	}
	base.Kind = ReachabilityFactNoSitesObserved
	base.Reason = "a successful product-scope probe recorded zero sites for this exact subject in this exact scope"
	base.Limitations = append(base.Limitations,
		"zero observed sites in the declared product scope does not prove unreachability outside it; no negative verdict follows")
	b.add(base)
}

func (b *reachabilityFactBuilder) dependencySites(base ReachabilityFact, payload reachabilityPayload) {
	count := payload.Data.Count
	if count == 0 {
		count = len(payload.Data.CallSites)
	}
	if payload.ToolStatus != string(ToolStatusOK) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the dependency-internal caller probe did not complete"
		base.NextMeasurement = "repeat find_dep_callers for this exact subject"
		b.add(base)
		return
	}
	if count > 0 {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = fmt.Sprintf("%d dependency-internal call site(s) observed; internal callers are not a product source path", count)
		base.Witnesses = append(base.Witnesses, reachabilityWitness(base, payload, fmt.Sprintf("%d dependency-internal call site(s)", count)))
		base.Limitations = append(base.Limitations,
			"dependency-internal call sites were observed but no product source call path into them was recorded; internal callers do not establish exploitability")
		base.NextMeasurement = "trace a validated product path from a recognized entrypoint to this exact subject, if the subject is required"
		b.add(base)
		return
	}
	base.Kind = ReachabilityFactNoSitesObserved
	base.Reason = "a successful dependency-internal probe recorded zero sites for this exact subject in its own module scope"
	b.add(base)
}

func (b *reachabilityFactBuilder) maySites(base ReachabilityFact, payload reachabilityPayload) {
	count := payload.Data.Count
	if count == 0 {
		count = len(payload.Data.CallSites)
	}
	if payload.ToolStatus != string(ToolStatusOK) || payload.Data.PartialEnumeration ||
		payload.Completeness == string(evidencetools.CompletenessUnknown) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the may-call enumeration is incomplete or did not complete; a zero or partial candidate set is not a closed observation"
		base.NextMeasurement = "repeat the may-call scan with a closed candidate set or establish a direct product source path"
		b.add(base)
		return
	}
	if count > 0 || payload.Data.PossibleCount > 0 {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = fmt.Sprintf("%d may-call site(s) observed (%d with unproven targets); may-call and interface-dispatch edges are not a product source path", count, payload.Data.PossibleCount)
		base.Witnesses = append(base.Witnesses, reachabilityWitness(base, payload, fmt.Sprintf("%d may-call site(s), %d with unproven targets", count, payload.Data.PossibleCount)))
		base.Limitations = append(base.Limitations,
			"may-call sites, including direct targets in retained dependency scopes, are not a product source call path")
		base.NextMeasurement = "resolve the candidate target with a direct product caller/reference probe or a complete trace under the frozen build"
		b.add(base)
		return
	}
	base.Kind = ReachabilityFactNoSitesObserved
	base.Reason = "a successful may-call scan recorded zero candidate sites for this exact subject in the declared loaded scope"
	b.add(base)
}

// observeTraceCallPathTargets expands a batched trace observation into one
// fact per target. The observation is a container, not a subject: a target's
// closure and path are read only from that target's entry, so one target can
// never lend a resolved path or a closed absence to another.
func (b *reachabilityFactBuilder) observeTraceCallPathTargets(obs RecordedObservation, owner VerificationRole, payload reachabilityPayload) {
	ref := reachabilityObservationRef(obs, owner)
	entrypoint := payload.entrypoint()
	scanScope := firstNonEmpty(payload.Scope, obs.Scope)
	status := firstNonEmpty(payload.ToolStatus, string(obs.Status))
	scopeReason := b.scopeMismatch(obs, payload)
	for _, target := range payload.Data.Targets {
		if strings.TrimSpace(target.Package) == "" || strings.TrimSpace(target.Symbol) == "" {
			b.add(ReachabilityFact{
				Kind:             ReachabilityFactUnresolved,
				TargetProvenance: ReachabilityTargetInvestigativeCandidate,
				SnapshotHash:     firstNonEmpty(payload.snapshotHash(), obs.SnapshotHash, b.in.SnapshotHash),
				BuildContextHash: firstNonEmpty(obs.BuildContextHash, payload.buildContextHash()),
				Coverage:         evidencetools.Completeness(firstNonEmpty(payload.Completeness, string(obs.Completeness))),
				ObservationRefs:  []ReachabilityObservationRef{ref},
				Reason:           "a batched trace entry carries no exact subject; no subject-specific fact is admitted",
				NextMeasurement:  "re-run the trace with an exact package and symbol per target",
				Limitations:      append([]string(nil), payload.Limitations...),
			})
			continue
		}
		subject := target.Package + "." + target.Symbol
		resolvedTarget := b.targetFor(subject)
		entryLimitations := append([]string(nil), payload.Limitations...)
		entryLimitations = append(entryLimitations, target.Limitations...)
		base := ReachabilityFact{
			FindingID:        b.in.FindingID,
			Subject:          subject,
			Package:          resolvedTarget.Package,
			Symbol:           resolvedTarget.Symbol,
			TargetProvenance: resolvedTarget.Provenance,
			SnapshotHash:     firstNonEmpty(payload.snapshotHash(), obs.SnapshotHash, b.in.SnapshotHash),
			BuildContextHash: firstNonEmpty(obs.BuildContextHash, payload.buildContextHash()),
			Entrypoint:       entrypoint,
			ScanScope:        scanScope,
			Coverage:         evidencetools.Completeness(firstNonEmpty(target.Completeness, payload.Completeness, string(obs.Completeness))),
			Exclusions:       append([]string(nil), entryLimitations...),
			ObservationRefs:  []ReachabilityObservationRef{ref},
			Limitations:      entryLimitations,
		}
		switch {
		case status != "" && status != string(ToolStatusOK):
			base.Kind = ReachabilityFactUnresolved
			base.Reason = fmt.Sprintf("batched trace_call_path did not complete (%s); this target contributes no measurement", status)
			base.NextMeasurement = "rerun the batch under the pinned snapshot and effective build"
		case scopeReason != "":
			base.Kind = ReachabilityFactUnresolved
			base.Reason = scopeReason
			base.NextMeasurement = "re-record the batch under the pinned snapshot and effective build"
		case target.Error != "":
			base.Kind = ReachabilityFactUnresolved
			base.Reason = "batched trace target failed to resolve: " + target.Error
			base.NextMeasurement = "provide a validated function identity and rerun trace_call_path under the frozen release build"
			base.Limitations = append(base.Limitations, target.Error)
		case target.Result == nil:
			base.Kind = ReachabilityFactUnresolved
			base.Reason = "batched trace target carries no result; the container summary is not a measurement of this subject"
			base.NextMeasurement = "rerun the batch and preserve every per-target result"
		default:
			sub := payload
			sub.Completeness = firstNonEmpty(target.Completeness, payload.Completeness)
			sub.ToolStatus = status
			sub.Limitations = entryLimitations
			sub.Data.Resolved = target.Result.Resolved
			sub.Data.Path = target.Result.Path
			sub.Data.Truncated = target.Result.Truncated
			sub.Data.Closure = target.Result.Closure
			sub.Data.StaticPathAbsent = target.Result.StaticPathAbsent
			sub.Data.ReleaseBound = target.Result.ReleaseBound
			sub.Data.releaseTraceGraph = target.Result.releaseTraceGraph
			sub.Data.Entrypoint = firstNonEmpty(target.Result.Entrypoint, releaseTraceSourcePackage(target.Result.PathSource))
			b.traceCallPath(base, sub)
			continue
		}
		b.add(base)
	}
}

func (b *reachabilityFactBuilder) traceCallPath(base ReachabilityFact, payload reachabilityPayload) {
	base.ReleaseBound = payload.Data.ReleaseBound
	if (b.in.ReleaseScope != nil || b.in.RequirementBinding != nil) && payload.ScopeDetails != nil &&
		payload.ScopeDetails.BuildContext != nil && payload.ScopeDetails.BuildContext.EffectiveBuild != nil {
		base.EffectiveBuildHash = hashCanonical(*payload.ScopeDetails.BuildContext.EffectiveBuild)
		base.TraceBindingHash = payload.ScopeDetails.ReleaseScopeHash
	}
	if payload.ToolStatus != string(ToolStatusOK) {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "trace_call_path did not complete; its failure cannot be turned into a negative and cannot replace narrower successful observations"
		base.NextMeasurement = "provide a validated function identity and rerun trace_call_path under the frozen release build"
		b.add(base)
		return
	}
	if payload.Data.Truncated {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "trace_call_path output was capped; the partial trace is not a closed result"
		base.NextMeasurement = "reduce the hop/node caps or use a validated function identity under the frozen release build"
		b.add(base)
		return
	}
	path := payload.Data.Path
	if path != nil {
		base.SourcePackage = path.Source.Package
	}
	if b.in.ReleaseScope != nil && path != nil {
		// Every recorded entrypoint signal — the tool's selected source,
		// the structured result and the path's actual source package — must
		// name the selected release entrypoint. A selected-source claim
		// cannot hide a path that started in another executable.
		if strings.TrimSpace(path.Source.Package) == "" {
			base.Kind = ReachabilityFactUnresolved
			base.Reason = "trace_call_path recorded no source package for the selected release entrypoint"
			base.NextMeasurement = "re-run the trace from the selected release entrypoint"
			b.add(base)
			return
		}
		// scope_details.extra.entrypoint (when present) records the selected
		// recipe's directory argument, so it must name the selected release
		// entrypoint. data.entrypoint is the trace API's symbolic
		// package.symbol selector, not a directory; the resolved path source
		// below is the authoritative package identity, including the literal
		// dot root case where only the independently pinned RootImportPath
		// matches.
		if candidate := strings.TrimSpace(payload.entrypoint()); candidate != "" &&
			!sameReleaseEntrypoint(candidate, b.in.ReleaseScope.Entrypoint) {
			base.Kind = ReachabilityFactUnresolved
			base.Reason = "trace_call_path reached the subject from a source outside the selected release entrypoint"
			base.NextMeasurement = "re-run the trace from the selected release entrypoint"
			b.add(base)
			return
		}
		// The trace records the source package as a Go import path, not the
		// recipe argument. For a repo-root entrypoint (literal "."), the only
		// valid source is the independently pinned root import path.
		sourceMatches := sameReleaseEntrypoint(path.Source.Package, b.in.ReleaseScope.Entrypoint)
		if !sourceMatches && b.in.ReleaseScopeBinding != nil &&
			strings.TrimSpace(path.Source.Package) == strings.TrimSpace(b.in.ReleaseScopeBinding.RootImportPath) {
			sourceMatches = true
		}
		if !sourceMatches {
			base.Kind = ReachabilityFactUnresolved
			base.Reason = "trace_call_path reached the subject from a source outside the selected release entrypoint"
			base.NextMeasurement = "re-run the trace from the selected release entrypoint"
			b.add(base)
			return
		}
	}
	if payload.Data.Resolved && path != nil && path.Complete && path.EntrypointQualified &&
		path.Source.Product && path.Source.Entrypoint && len(path.Edges) > 0 {
		proven := true
		for _, edge := range path.Edges {
			if edge.Completeness != "COMPLETE" || edge.Possible {
				proven = false
				break
			}
		}
		if proven {
			base.Kind = ReachabilityFactStaticPathObserved
			base.PathKind = ReachabilityPathResolvedEntrypoint
			base.Qualified = true
			base.Reason = fmt.Sprintf("a complete static call path from product entrypoint %s.%s to this exact subject was recorded", path.Source.Package, path.Source.Symbol)
			base.Limitations = append(base.Limitations,
				"the resolved path is a static source chain; attacker control, runtime configuration and execution in a shipped binary remain separate proof obligations")
			b.add(base)
			return
		}
	}
	base.Kind = ReachabilityFactUnresolved
	switch {
	case path != nil && path.Complete && !path.EntrypointQualified:
		base.Reason = "trace_call_path recorded a complete chain but its source is not a recognized product entrypoint"
		base.Limitations = append(base.Limitations,
			"trace_call_path recorded a complete chain but its source is not a recognized product entrypoint")
	case path != nil && path.PartialEdges > 0:
		base.Reason = fmt.Sprintf("trace_call_path recorded a partial chain with %d unresolved hop(s); may-call and interface-dispatch edges are not a proven source call path", path.PartialEdges)
		base.Limitations = append(base.Limitations,
			"trace_call_path recorded a partial chain; a PARTIAL hop is a candidate relationship and is not a proven source call path")
	case staticPathAbsenceAdmitted(payload) && (b.in.ReleaseScope == nil || payload.Data.closedWithoutSourceStop()):
		base.Kind = ReachabilityFactStaticPathAbsent
		base.PathKind = ReachabilityPathClosedGraphAbsence
		base.Qualified = true
		base.Reason = "the loaded reverse static caller graph is closed and no resolved path from a recognized product entrypoint to this exact subject was found; this is a scoped static-source absence, not a product-wide safety verdict"
		base.Limitations = append(base.Limitations,
			"the absence covers the loaded product packages, the target's dependency module and retained dependency packages only; callers in unloaded modules are not enumerable",
			"reflection, plugin loading, runtime registration, generated code loaded at runtime and cgo-external code are outside the static closure")
		base.NextMeasurement = "re-run the closed static graph if the snapshot, build tags or dependency set changes; confirm any runtime registration path with a runtime observation"
	default:
		base.Reason = "trace_call_path did not establish a complete call path from a product entrypoint to the exact subject"
		base.Limitations = append(base.Limitations,
			"trace_call_path did not establish a complete call path; the bounded empty search is not a closed-graph negative")
	}
	base.NextMeasurement = "trace a validated function identity from a recognized product entrypoint under the frozen release build"
	b.add(base)
}

// traceClosureClosed is the trace_call_path closure value that permits a
// static-path absence. It is duplicated as a literal to keep the triage layer
// independent of the analyzer package.
const traceClosureClosed = "CLOSED"

// staticPathAbsenceAdmitted accepts only a COMPLETE, uncapped trace whose
// loaded caller graph closed with no resolved entrypoint path. Older payloads
// carry no closure state and are never read as an absence.
func staticPathAbsenceAdmitted(payload reachabilityPayload) bool {
	return payload.Data.ReleaseBound &&
		payload.Data.StaticPathAbsent &&
		payload.Data.Closure == traceClosureClosed &&
		!payload.Data.Truncated &&
		!payload.Data.Resolved &&
		payload.Completeness == string(evidencetools.CompletenessComplete)
}

func (b *reachabilityFactBuilder) releaseClosure(base ReachabilityFact, payload reachabilityPayload) {
	packages := b.advisoryPackages()
	if payload.ToolStatus != string(ToolStatusOK) || !payload.Data.ClosureComplete {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the release import closure did not complete; its missing package status is not an absence"
		base.NextMeasurement = "reproduce the frozen release entrypoint closure under the pinned build"
		b.add(base)
		return
	}
	if payload.Data.Binding == nil || payload.Data.Inventory == nil {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the release closure payload carries no replay binding/inventory; absence cannot be admitted"
		base.NextMeasurement = "record the full package inventory with its release scope binding"
		b.add(base)
		return
	}
	binding := payload.Data.Binding
	inventory := payload.Data.Inventory
	if err := binding.Validate(); err != nil {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the recorded release scope binding did not validate: " + err.Error()
		base.NextMeasurement = "reproduce the release scope binding from the frozen recipe and snapshot"
		b.add(base)
		return
	}
	admitted, err := inventory.AdmitScope(*binding)
	if err != nil {
		base.Kind = ReachabilityFactUnresolved
		base.Reason = "the rooted import closure did not replay-admit: " + err.Error()
		base.NextMeasurement = "reproduce the frozen package-root closure from its raw stream and effective build"
		b.add(base)
		return
	}
	if b.in.ReleaseScope != nil {
		if hashCanonical(binding.Scope) != hashCanonical(*b.in.ReleaseScope) || !payload.scopeHashMatchesBinding(binding) ||
			binding.Build.ContentHash != b.in.SnapshotHash || base.BuildContextHash == "" {
			return
		}
		base.EffectiveBuildHash = hashCanonical(binding.Build)
		b.releaseBindings[base.EffectiveBuildHash] = *binding
	}
	base.Entrypoint = firstNonEmpty(binding.Scope.Entrypoint, base.Entrypoint)
	base.SnapshotHash = firstNonEmpty(binding.Build.ContentHash, base.SnapshotHash)
	base.Coverage = evidencetools.CompletenessComplete
	present := map[string]bool{}
	for _, pkg := range payload.Data.AffectedPackages {
		if pkg.Status == "present" {
			present[pkg.ImportPath] = true
		}
	}
	for _, pkg := range packages {
		fact := base
		fact.Package = pkg
		fact.Subject = pkg
		fact.Symbol = ""
		fact.TargetProvenance = ReachabilityTargetAdvisoryDefined
		fact.ReleaseBound = true
		fact.ReleaseScopeHash = hashCanonical(binding.Scope)
		fact.ReleaseRecipeSHA256 = binding.Scope.RecipeSHA256
		switch {
		case admitted.Paths[pkg] || present[pkg]:
			fact.Kind = ReachabilityFactUnresolved
			fact.Reason = "the package is present in the replay-admitted release import closure; presence is not exploitability and it blocks a prerequisite-absence negative"
			fact.Witnesses = append(fact.Witnesses, ReachabilityWitness{
				Subject: pkg, Tool: "package-inventory", Owner: fact.ObservationRefs[0].Owner,
				SessionID: fact.ObservationRefs[0].SessionID, Observation: fact.ObservationRefs[0].ID,
				PayloadHash: fact.ObservationRefs[0].PayloadHash, Detail: "package present in the closed release closure",
			})
		case payload.scopeHashMatchesBinding(binding):
			fact.Kind = ReachabilityFactPrerequisiteAbsent
			fact.Qualified = true
			fact.Reason = "the package is absent from the replay-admitted, complete release import closure; this is a scoped build fact, not a product-wide safety verdict"
			fact.NextMeasurement = "re-run the release closure if the build, recipe or advisory target changes"
		default:
			fact.Kind = ReachabilityFactUnresolved
			fact.Reason = "the release closure does not bind to this observation's recorded scope hash; absence is not admitted"
			fact.NextMeasurement = "re-record the closure with its admitted scope hash"
		}
		b.add(fact)
	}
}

func (b *reachabilityFactBuilder) addVerificationContradictions() {
	if b.in.Verification == nil {
		return
	}
	for _, contradiction := range b.in.Verification.Contradictions {
		subject := contradiction.ClaimID
		if contradiction.AssertionID != "" {
			subject = contradiction.AssertionID
		}
		if b.in.Assessment != nil {
			for _, claim := range b.in.Assessment.Claims {
				if claim.ID == subject {
					if claimSubject := strings.TrimSpace(claim.Subject); claimSubject != "" {
						subject = claimSubject
					}
					break
				}
			}
		}
		b.add(ReachabilityFact{
			Kind:                   ReachabilityFactUnresolved,
			TargetProvenance:       ReachabilityTargetInvestigativeCandidate,
			Subject:                subject,
			SnapshotHash:           b.in.Verification.SnapshotHash,
			VerificationRefs:       append([]string(nil), contradiction.EvidenceRefs...),
			VerificationReportHash: b.in.Verification.Hash,
			Conflict:               true,
			Reason:                 "deterministic verification recorded a concrete contradiction: " + contradiction.Summary,
			NextMeasurement:        "resolve the contradiction with a same-scope observation before any negative is admitted",
		})
	}
}

func (b *reachabilityFactBuilder) defeatConflictingAbsences() {
	var out []ReachabilityFact
	for _, fact := range b.facts {
		if fact.Kind == ReachabilityFactStaticPathAbsent {
			fact, witnesses, refs := b.staticAbsenceConflict(fact)
			if len(witnesses) > 0 {
				fact.Kind = ReachabilityFactUnresolved
				fact.Qualified = false
				fact.Conflict = true
				fact.Reason = "a concrete same-subject positive path or conflict contradicts the closed static-path absence; the absence fact is withdrawn"
				fact.Witnesses = dedupeWitnesses(append(fact.Witnesses, witnesses...))
				fact.ObservationRefs = dedupeObservationRefs(append(fact.ObservationRefs, refs...))
			}
			out = append(out, fact)
			continue
		}
		if fact.Kind != ReachabilityFactPrerequisiteAbsent {
			out = append(out, fact)
			continue
		}
		var witnesses []ReachabilityWitness
		var refs []ReachabilityObservationRef
		for _, other := range b.facts {
			if b.in.ReleaseScope != nil && !sameReachabilityBuild(fact, other) {
				continue
			}
			if other.Subject == fact.Subject && other.Kind == ReachabilityFactPrerequisiteAbsent {
				continue
			}
			if !sameReachabilityPackage(other.Package, fact.Package) && !sameReachabilityPackage(other.Subject, fact.Package) {
				continue
			}
			if len(other.Witnesses) > 0 || other.Kind == ReachabilityFactStaticPathObserved || other.Conflict {
				witnesses = append(witnesses, other.Witnesses...)
				refs = append(refs, other.ObservationRefs...)
				if len(other.Witnesses) == 0 {
					witnesses = append(witnesses, ReachabilityWitness{
						Subject: other.Subject, Tool: firstObservationTool(other), Detail: other.Reason,
					})
				}
			}
		}
		if len(witnesses) == 0 {
			out = append(out, fact)
			continue
		}
		fact.Kind = ReachabilityFactUnresolved
		fact.Qualified = false
		fact.Conflict = true
		fact.Reason = "a concrete same-scope observation contradicts the package-absence assertion; the absence fact is withdrawn"
		fact.Witnesses = dedupeWitnesses(append(fact.Witnesses, witnesses...))
		fact.ObservationRefs = dedupeObservationRefs(append(fact.ObservationRefs, refs...))
		out = append(out, fact)
	}
	b.facts = out
}

// staticAbsenceConflict collects only same-subject counterevidence: another
// positive static path for the exact subject, or an explicit conflict. A
// dependency-internal or may-call lead for the same subject is not a product
// path and does not contradict a closed static graph that already accounted
// for it.
func sameReachabilityBuild(a, b ReachabilityFact) bool {
	return a.SnapshotHash != "" && a.SnapshotHash == b.SnapshotHash && a.BuildContextHash != "" && a.BuildContextHash == b.BuildContextHash
}

func (b *reachabilityFactBuilder) staticAbsenceConflict(fact ReachabilityFact) (ReachabilityFact, []ReachabilityWitness, []ReachabilityObservationRef) {
	var witnesses []ReachabilityWitness
	var refs []ReachabilityObservationRef
	for _, other := range b.facts {
		if b.in.ReleaseScope != nil && !sameReachabilityBuild(fact, other) {
			continue
		}
		if other.Kind == ReachabilityFactStaticPathAbsent {
			continue
		}
		if other.Subject != fact.Subject {
			continue
		}
		if other.Kind != ReachabilityFactStaticPathObserved && !other.Conflict {
			continue
		}
		witnesses = append(witnesses, other.Witnesses...)
		refs = append(refs, other.ObservationRefs...)
		if len(other.Witnesses) == 0 {
			witnesses = append(witnesses, ReachabilityWitness{
				Subject: other.Subject, Tool: firstObservationTool(other), Detail: other.Reason,
			})
		}
	}
	return fact, witnesses, refs
}

func (b *reachabilityFactBuilder) coverAdvisoryTargets() {
	hasSymbolTarget := false
	hasPackageTarget := false
	for _, target := range b.targets {
		if target.Symbol != "" {
			hasSymbolTarget = true
		}
		if target.PackageOnly {
			hasPackageTarget = true
		}
	}
	for _, target := range b.targets {
		covered := false
		for _, fact := range b.facts {
			if fact.Subject == target.Subject && fact.ScanScope != "no probe recorded" {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		b.add(ReachabilityFact{
			Kind:             ReachabilityFactUnresolved,
			Subject:          target.Subject,
			Package:          target.Package,
			Symbol:           target.Symbol,
			TargetProvenance: target.Provenance,
			ScanScope:        "no probe recorded",
			Reason:           "no recorded observation targeted this exact advisory subject with a reachability measurement",
			NextMeasurement:  "run find_symbol, find_callers, find_references, find_dep_callers, find_may_callers and trace_call_path against this exact subject under the frozen build",
			Limitations:      []string{"declaration, dependency-internal and may-call probes do not substitute for an exact-subject product observation"},
		})
	}
	if !hasSymbolTarget && hasPackageTarget {
		b.add(ReachabilityFact{
			Kind:             ReachabilityFactUnresolved,
			Subject:          "advisory symbol set",
			TargetProvenance: ReachabilityTargetAdvisoryDefined,
			ScanScope:        "advisory material",
			Reason:           "the advisory declares no authoritative affected symbol set; probes against investigator-chosen candidates do not define an exhaustive target set, so no symbol-level negative is admitted",
			NextMeasurement:  "establish a necessary advisory target and trace it under the frozen release build, or record why no such target can be established",
			Limitations:      []string{"a missing advisory symbol set is not an exhaustive empty set"},
		})
	}
	if len(b.facts) == 0 {
		b.add(ReachabilityFact{
			Kind:             ReachabilityFactUnresolved,
			Subject:          "reachability",
			TargetProvenance: ReachabilityTargetInvestigativeCandidate,
			ScanScope:        "no observation archive",
			Reason:           "no reachability observation was recorded; the advisory target set is not established",
			NextMeasurement:  "run the typed read-only probes against the pinned snapshot under the effective build",
		})
	}
}

func (b *reachabilityFactBuilder) finish() []ReachabilityFact {
	b.coverAdvisoryTargets()
	b.attachReleaseBindings()
	sort.SliceStable(b.facts, func(i, j int) bool {
		a, c := b.facts[i], b.facts[j]
		if a.Kind != c.Kind {
			return a.Kind < c.Kind
		}
		if a.Subject != c.Subject {
			return a.Subject < c.Subject
		}
		if a.ScanScope != c.ScanScope {
			return a.ScanScope < c.ScanScope
		}
		return firstObservationKey(a) < firstObservationKey(c)
	})
	return dedupeReachabilityFacts(b.facts)
}

// attachReleaseBindings binds a trace absence to the one replay-admitted
// inventory measurement for the same snapshot. A trace flag or a
// tool-selected source filter alone never proves release-wide absence, so a
// static absence without an admitted binding stays unbound and cannot support
// a negative.
func (b *reachabilityFactBuilder) attachReleaseBindings() {
	if b.in.ReleaseScope == nil {
		for i := range b.facts {
			fact := &b.facts[i]
			fact.ReleaseBound = false
			fact.ReleaseScopeHash = ""
			fact.ReleaseRecipeSHA256 = ""
		}
		return
	}
	for i := range b.facts {
		fact := &b.facts[i]
		if fact.Kind != ReachabilityFactStaticPathAbsent && !(fact.Kind == ReachabilityFactStaticPathObserved && fact.ReleaseBound) {
			continue
		}
		binding, ok := b.releaseBindings[fact.EffectiveBuildHash]
		if !ok || !fact.ReleaseBound || fact.SnapshotHash != binding.Build.ContentHash ||
			(fact.TraceBindingHash != "" && fact.TraceBindingHash != binding.ScopeHash) {
			fact.ReleaseBound = false
			if fact.Kind == ReachabilityFactStaticPathObserved {
				fact.Qualified = false
			}
			continue
		}
		if fact.Kind == ReachabilityFactStaticPathObserved {
			// A suffix match on the entrypoint cannot distinguish two
			// commands named similarly. The path must start at the exact
			// root import path admitted for this release.
			if binding.RootImportPath == "" || fact.SourcePackage != binding.RootImportPath {
				fact.ReleaseBound = false
				fact.Qualified = false
				continue
			}
		}
		fact.ReleaseScopeHash = hashCanonical(binding.Scope)
		fact.ReleaseRecipeSHA256 = binding.Scope.RecipeSHA256
		fact.Entrypoint = binding.Scope.Entrypoint
	}
}

func (b *reachabilityFactBuilder) scopeMismatch(obs RecordedObservation, payload reachabilityPayload) string {
	if obs.SnapshotHash != "" && payload.snapshotHash() != "" && obs.SnapshotHash != payload.snapshotHash() {
		return "the observation's recorded snapshot does not match its structured scope; its measurement is unresolved"
	}
	if payload.ScopeDetails == nil {
		return "the observation carries no structured scope details; its measurement is unresolved"
	}
	if obs.BuildContextHash != "" && payload.ScopeDetails.BuildContext != nil &&
		payload.ScopeDetails.BuildContext.EffectiveBuild != nil {
		if got := evidencetools.PinnedBuildContextHash(payload.ScopeDetails.BuildContext); got != "" && got != obs.BuildContextHash {
			return "the observation's recorded effective build does not match its structured scope; its measurement is unresolved"
		}
	}
	return ""
}

func (b *reachabilityFactBuilder) targetFor(subject string) reachabilityTarget {
	if subject == "" {
		return reachabilityTarget{Provenance: ReachabilityTargetInvestigativeCandidate}
	}
	for _, target := range b.targets {
		if target.Subject == subject {
			return target
		}
	}
	for _, target := range b.targets {
		if target.Package != "" && strings.HasPrefix(subject, target.Package+".") {
			return reachabilityTarget{
				Subject: subject, Package: target.Package,
				Symbol:     strings.TrimPrefix(subject, target.Package+"."),
				Provenance: ReachabilityTargetInvestigativeCandidate,
			}
		}
	}
	pkg, symbol := splitExactSubject(subject)
	return reachabilityTarget{
		Subject: subject, Package: pkg, Symbol: symbol,
		Provenance: ReachabilityTargetInvestigativeCandidate,
	}
}

func (b *reachabilityFactBuilder) advisoryPackages() []string {
	seen := map[string]bool{}
	var out []string
	add := func(pkg string) {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" || seen[pkg] {
			return
		}
		seen[pkg] = true
		out = append(out, pkg)
	}
	for _, target := range b.targets {
		if target.PackageOnly || target.Package != "" && target.Symbol == "" {
			add(target.Package)
		}
	}
	sort.Strings(out)
	return out
}

func collectReachabilityTargets(in ReachabilityFactInput) []reachabilityTarget {
	var targets []reachabilityTarget
	seenSymbol := map[string]bool{}
	pkgIndex := map[string]int{}
	symbolPackages := map[string]bool{}
	addPackage := func(pkg string, fromSymbol bool) {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" {
			return
		}
		// A package already named by an affected symbol is that symbol's
		// container. The inventory or advisory package listing for the same
		// package does not turn it into an independently affected package.
		if symbolPackages[pkg] {
			fromSymbol = true
		}
		if i, ok := pkgIndex[pkg]; ok {
			// An independently named affected package is never covered by a
			// symbol entry that happened to be recorded first.
			if !fromSymbol {
				targets[i].FromSymbol = false
			}
			return
		}
		pkgIndex[pkg] = len(targets)
		targets = append(targets, reachabilityTarget{
			Subject: pkg, Package: pkg, PackageOnly: true, FromSymbol: fromSymbol,
			Provenance: ReachabilityTargetAdvisoryDefined,
		})
	}
	addSymbol := func(pkg, symbol string) {
		pkg, symbol = strings.TrimSpace(pkg), strings.TrimSpace(symbol)
		if pkg == "" || symbol == "" {
			return
		}
		symbolPackages[pkg] = true
		subject := pkg + "." + symbol
		if seenSymbol[subject] {
			return
		}
		seenSymbol[subject] = true
		targets = append(targets, reachabilityTarget{
			Subject: subject, Package: pkg, Symbol: symbol,
			Provenance: ReachabilityTargetAdvisoryDefined,
		})
		addPackage(pkg, true)
	}
	for _, symbol := range in.AffectedSymbols {
		addSymbol(symbol.Package, symbol.Symbol)
	}
	for _, name := range in.AdvisorySymbols {
		addAdvisoryName(name, addSymbol, addPackage)
	}
	if in.RequirementBinding != nil {
		for _, entry := range in.RequirementBinding.Entries {
			for _, residual := range entry.Residual {
				if residual.Kind == "PACKAGE_IMPORT_OPEN" {
					addPackage(residual.Subject, false)
				}
			}
		}
	}
	for _, observations := range [][]RecordedObservation{in.Observations, in.BlindObservations, in.ChallengeObservations} {
		for _, obs := range observations {
			if obs.Tool == "lookup_advisory" {
				addLookupAdvisoryTargets(obs.Payload, addSymbol, addPackage)
			}
			if obs.Tool == "package-inventory" {
				if payload, ok := parseReachabilityPayload(obs); ok {
					for _, pkg := range payload.Data.AffectedPackages {
						addPackage(pkg.ImportPath, false)
					}
				}
			}
		}
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Provenance != targets[j].Provenance {
			return targets[i].Provenance < targets[j].Provenance
		}
		return targets[i].Subject < targets[j].Subject
	})
	return targets
}

func addAdvisoryName(name string, addSymbol func(string, string), addPackage func(string, bool)) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	// Advisory names are package-qualified symbols. The package is the
	// longest prefix ending before the first name segment that contains an
	// upper-case receiver/function identity; absent a structured affected
	// symbol record, the exact subject is still the full name.
	if i := strings.LastIndex(name, "/"); i >= 0 {
		if dot := strings.Index(name[i:], "."); dot >= 0 {
			at := i + dot
			addSymbol(name[:at], name[at+1:])
			addPackage(name[:at], true)
			return
		}
		// A slash-terminated name with no suffix is a package target, not
		// a symbol whose package is the hosting domain.
		addPackage(name, false)
		return
	}
	if dot := strings.Index(name, "."); dot >= 0 {
		addSymbol(name[:dot], name[dot+1:])
		addPackage(name[:dot], true)
	}
}

func addLookupAdvisoryTargets(raw json.RawMessage, addSymbol func(string, string), addPackage func(string, bool)) {
	var doc struct {
		Package             string   `json:"package"`
		Module              string   `json:"module"`
		AffectedImportPaths []string `json:"affected_import_paths"`
		AffectedSymbols     []struct {
			Package string `json:"package"`
			Symbol  string `json:"symbol"`
		} `json:"affected_symbols"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	addPackage(doc.Package, false)
	for _, pkg := range doc.AffectedImportPaths {
		addPackage(pkg, false)
	}
	for _, symbol := range doc.AffectedSymbols {
		addSymbol(symbol.Package, symbol.Symbol)
	}
}

func parseReachabilityPayload(obs RecordedObservation) (reachabilityPayload, bool) {
	var payload reachabilityPayload
	if err := json.Unmarshal(obs.Payload, &payload); err != nil {
		return payload, false
	}
	return payload, true
}

func (p reachabilityPayload) subject() string {
	if p.ScopeDetails != nil && strings.TrimSpace(p.ScopeDetails.Subject) != "" {
		return strings.TrimSpace(p.ScopeDetails.Subject)
	}
	data := p.Data
	if data.Target.Package != "" && data.Target.Symbol != "" {
		return data.Target.Package + "." + data.Target.Symbol
	}
	if data.Site.Package != "" && data.Site.Function != "" {
		return data.Site.Package + "." + data.Site.Function
	}
	return ""
}

func (p reachabilityPayload) snapshotHash() string {
	if p.ScopeDetails == nil {
		return ""
	}
	return strings.TrimSpace(p.ScopeDetails.SnapshotHash)
}

func (p reachabilityPayload) buildContextHash() string {
	if p.ScopeDetails == nil {
		return ""
	}
	return evidencetools.PinnedBuildContextHash(p.ScopeDetails.BuildContext)
}

func (p reachabilityPayload) entrypoint() string {
	if p.ScopeDetails == nil {
		return ""
	}
	if p.ScopeDetails.Extra != nil {
		if entry := strings.TrimSpace(p.ScopeDetails.Extra["entrypoint"]); entry != "" {
			return entry
		}
	}
	data := p.Data
	if data.Binding != nil {
		return data.Binding.Scope.Entrypoint
	}
	return ""
}

func (p reachabilityPayload) scopeHashMatchesBinding(binding *affected.ReleasePackageScopeBinding) bool {
	if binding == nil || p.ScopeDetails == nil || p.ScopeDetails.Extra == nil {
		return binding == nil
	}
	want := strings.TrimSpace(p.ScopeDetails.Extra["release_scope_hash"])
	return want == "" || want == binding.ScopeHash
}

// strictBindingScopeHashMatches requires the recorded release scope digest to
// be present and exact. An empty extra never broadens a release measurement.
func strictBindingScopeHashMatches(p reachabilityPayload, binding *affected.ReleasePackageScopeBinding) bool {
	if binding == nil || p.ScopeDetails == nil || p.ScopeDetails.Extra == nil {
		return false
	}
	return strings.TrimSpace(p.ScopeDetails.Extra["release_scope_hash"]) == binding.ScopeHash &&
		binding.ScopeHash != ""
}

func reachabilityObservationRef(obs RecordedObservation, owner VerificationRole) ReachabilityObservationRef {
	ref := ReachabilityObservationRef{
		ID: obs.ID, Tool: obs.Tool, Owner: owner, SessionID: obs.SessionID,
		PayloadHash: reachabilityPayloadHash(obs), Status: obs.Status,
		Completeness: obs.Completeness, Scope: obs.Scope,
	}
	if obs.Key != nil && obs.Key.Complete() {
		ref.RunID, ref.Attempt = obs.Key.RunID, obs.Key.Attempt
		ref.SessionRole, ref.Phase = obs.Key.Role, obs.Key.Phase
	}
	return ref
}

func reachabilityPayloadHash(obs RecordedObservation) string {
	if strings.TrimSpace(obs.DataSHA256) != "" {
		return obs.DataSHA256
	}
	sum := sha256.Sum256(obs.Payload)
	return hex.EncodeToString(sum[:])
}

func reachabilityWitness(base ReachabilityFact, _ reachabilityPayload, detail string) ReachabilityWitness {
	witness := ReachabilityWitness{Subject: base.Subject, Tool: "", Detail: detail}
	if len(base.ObservationRefs) > 0 {
		ref := base.ObservationRefs[0]
		witness.Tool, witness.Owner, witness.SessionID, witness.Observation, witness.PayloadHash =
			ref.Tool, ref.Owner, ref.SessionID, ref.ID, ref.PayloadHash
	}
	return witness
}

func splitExactSubject(subject string) (pkg, symbol string) {
	if i := strings.LastIndex(subject, "."); i > 0 {
		return subject[:i], subject[i+1:]
	}
	return "", subject
}

func sameReachabilityPackage(candidate, pkg string) bool {
	candidate, pkg = strings.TrimSpace(candidate), strings.TrimSpace(pkg)
	if candidate == "" || pkg == "" {
		return false
	}
	return candidate == pkg || strings.HasPrefix(candidate, pkg+".")
}

func firstObservationTool(f ReachabilityFact) string {
	if len(f.ObservationRefs) > 0 {
		return f.ObservationRefs[0].Tool
	}
	return ""
}

func firstObservationKey(f ReachabilityFact) string {
	if len(f.ObservationRefs) > 0 {
		return f.ObservationRefs[0].Key()
	}
	return ""
}

func dedupeObservationRefs(refs []ReachabilityObservationRef) []ReachabilityObservationRef {
	seen := map[string]bool{}
	var out []ReachabilityObservationRef
	for _, ref := range refs {
		key := ref.Key()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ref)
	}
	return out
}

func dedupeWitnesses(witnesses []ReachabilityWitness) []ReachabilityWitness {
	seen := map[string]bool{}
	var out []ReachabilityWitness
	for _, witness := range witnesses {
		key := string(witness.Owner) + "\x00" + witness.SessionID + "\x00" + witness.Observation + "\x00" + witness.Subject
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, witness)
	}
	return out
}

func dedupeReachabilityFacts(facts []ReachabilityFact) []ReachabilityFact {
	seen := map[string]bool{}
	var out []ReachabilityFact
	for _, fact := range facts {
		key := string(fact.Kind) + "\x00" + fact.Subject + "\x00" + fact.ScanScope + "\x00" +
			fact.AffectedEntry + "\x00" + affectedIndexKey(fact.AffectedEntryIndex) + "\x00" +
			firstObservationKey(fact) + "\x00" + fmt.Sprint(fact.ObservationRefs)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, fact)
	}
	return out
}

func releaseTraceSourcePackage(source *releaseTraceNode) string {
	if source == nil {
		return ""
	}
	return source.Package
}
