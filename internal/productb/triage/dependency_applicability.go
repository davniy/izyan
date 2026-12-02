package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/modfile"

	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

// DependencyApplicabilitySchemaVersion identifies the typed dependency fact.
// The fact is not a verdict: it records what a captured advisory and a
// declared/resolved module version establish about one module.
const DependencyApplicabilitySchemaVersion = "dependency-applicability.v1"

// DependencyVersionBasis names the evidence surface the observed version came
// from. A declaration never proves a shipped binary; a build-scoped fact does
// not rewrite the declaration.
type DependencyVersionBasis string

const (
	DependencyBasisDeclaredRequirement DependencyVersionBasis = "DECLARED_REQUIREMENT"
	DependencyBasisResolvedBuild       DependencyVersionBasis = "RESOLVED_BUILD"
)

func (b DependencyVersionBasis) Valid() bool {
	return b == DependencyBasisDeclaredRequirement || b == DependencyBasisResolvedBuild
}

// DependencyRangeResult is the deterministic result of comparing the observed
// version against the advisory's matching affected entry.
type DependencyRangeResult string

const (
	DependencyRangeInRange    DependencyRangeResult = "IN_RANGE"
	DependencyRangeOutOfRange DependencyRangeResult = "OUT_OF_RANGE"
	DependencyRangeUnknown    DependencyRangeResult = "UNKNOWN"
)

func (r DependencyRangeResult) Valid() bool {
	return r == DependencyRangeInRange || r == DependencyRangeOutOfRange || r == DependencyRangeUnknown
}

// DependencyApplicability is one typed, replayable dependency fact. It binds
// the advisory document identity, the exact affected entry selector, the
// observed module version and its basis to the pinned snapshot. BuildHash is
// populated only for build-scoped evidence.
type DependencyApplicability struct {
	SchemaVersion   string                 `json:"schema_version"`
	AdvisoryID      string                 `json:"advisory_id,omitempty"`
	AdvisoryDigest  string                 `json:"advisory_digest,omitempty"`
	AffectedEntry   string                 `json:"affected_entry,omitempty"`
	ModulePath      string                 `json:"module_path,omitempty"`
	ObservedVersion string                 `json:"observed_version,omitempty"`
	VersionBasis    DependencyVersionBasis `json:"version_basis,omitempty"`
	ManifestPath    string                 `json:"manifest_path,omitempty"`
	ManifestDigest  string                 `json:"manifest_digest,omitempty"`
	ManifestSpan    string                 `json:"manifest_span,omitempty"`
	AffectedRanges  []domain.VersionRange  `json:"affected_ranges,omitempty"`
	FixedVersions   []string               `json:"fixed_versions,omitempty"`
	SnapshotHash    string                 `json:"snapshot_hash,omitempty"`
	BuildHash       string                 `json:"build_hash,omitempty"`
	EvidenceRefs    []string               `json:"evidence_refs,omitempty"`
	Result          DependencyRangeResult  `json:"result"`
	Reason          string                 `json:"reason,omitempty"`
	Limitations     []string               `json:"limitations,omitempty"`
}

// DependencyApplicabilityInput carries the captured inputs the binder may
// read. Nothing is fetched or interpreted from model text.
type DependencyApplicabilityInput struct {
	Snapshot     SnapshotManifest
	Materials    MaterialSet
	Advisory     vulnerability.FrozenAdvisory
	AdvisoryRaw  []byte
	RequestedIDs []string
	// BuildContext, when supplied, is the admitted build identity used for a
	// build-scoped fact. It is never inferred from the analyzer host.
	BuildContext *domain.BuildContext
}

// BindDependencyApplicability derives the typed fact from the pinned advisory
// bytes and the snapshot's module declaration/build evidence. Integrity
// failures (digest mismatch, unparsable advisory) are errors; a semantic
// inability to bind a single affected entry or a version is recorded as
// UNKNOWN with a reason.
func BindDependencyApplicability(in DependencyApplicabilityInput) (DependencyApplicability, error) {
	fact := DependencyApplicability{
		SchemaVersion: DependencyApplicabilitySchemaVersion,
		SnapshotHash:  in.Snapshot.ContentHash,
		Result:        DependencyRangeUnknown,
	}
	if len(in.AdvisoryRaw) == 0 {
		fact.Reason = "no captured advisory document is available for dependency binding"
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}
	sum := sha256.Sum256(in.AdvisoryRaw)
	digest := hex.EncodeToString(sum[:])
	fact.AdvisoryDigest = digest
	if want := strings.TrimSpace(in.Advisory.SHA256); want != "" && !strings.EqualFold(want, digest) {
		return fact, fmt.Errorf("advisory digest mismatch: captured bytes hash to %s, freeze record records %s", digest, want)
	}
	vuln, err := vulnerability.ParseAdvisoryDoc(in.AdvisoryRaw)
	if err != nil {
		return fact, fmt.Errorf("parse captured advisory: %w", err)
	}
	fact.AdvisoryID = firstNonEmpty(vuln.ID, in.Advisory.ResolvedID, in.Advisory.ID)
	requested := requestedAdvisoryIDs(in, vuln)
	if !advisoryIdentityMatches(requested, vuln) {
		fact.Reason = "captured advisory id/aliases do not match the finding's requested ids"
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}
	graph := in.Materials.ModuleGraph
	if graph == nil || len(graph.Modules) == 0 {
		fact.Reason = "no module graph is available; dependency applicability is undecidable"
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}

	entries, err := parseAdvisoryAffectedEntries(in.AdvisoryRaw)
	if err != nil {
		return fact, fmt.Errorf("parse advisory affected entries: %w", err)
	}
	entry, reason := selectAffectedEntry(entries, graph)
	if reason != "" {
		fact.Reason = reason
		fact.Limitations = append(fact.Limitations, reason)
		return fact, nil
	}
	fact.AffectedEntry = fmt.Sprintf("affected[%d].ranges[type=SEMVER]", entry.Index)
	module := entry.Module
	fact.ModulePath = module
	ranges := parsedAffectedRanges(vuln, module)
	if len(ranges) == 0 {
		fact.Reason = "matching affected entry declares no SEMVER affected range"
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}
	fact.AffectedRanges = normalizeDependencyRanges(ranges)
	fact.FixedVersions = rangeFixedVersions(ranges)
	if fact.AdvisoryID != "" {
		fact.EvidenceRefs = append(fact.EvidenceRefs, "advisory:"+fact.AdvisoryID+"@sha256:"+digest)
	}

	basis, reason := moduleGraphBasis(graph)
	if reason != "" {
		fact.Reason = reason
		fact.Limitations = append(fact.Limitations, reason)
		return fact, nil
	}
	fact.VersionBasis = basis
	mv, ok := graph.moduleAt(module)
	if !ok {
		fact.Reason = fmt.Sprintf("advisory module %s is not present in the module graph", module)
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}

	switch basis {
	case DependencyBasisDeclaredRequirement:
		declared, manifestRaw, span, reason, err := declaredRequirement(in.Snapshot, module)
		if err != nil {
			return fact, err
		}
		if reason != "" {
			fact.Reason = reason
			fact.Limitations = append(fact.Limitations, reason)
			return fact, nil
		}
		fact.ObservedVersion = declared
		fact.ManifestPath = "go.mod"
		fact.ManifestDigest = hashBytes(manifestRaw)
		fact.ManifestSpan = span
		fact.EvidenceRefs = append(fact.EvidenceRefs, "manifest:go.mod@sha256:"+fact.ManifestDigest)
		if span != "" {
			fact.EvidenceRefs = append(fact.EvidenceRefs, "span:"+span)
		}
	case DependencyBasisResolvedBuild:
		if replacedVersionUnresolved(mv) {
			fact.Reason = fmt.Sprintf("module %s has an unresolved local replacement; the resolved build version is undecidable", module)
			fact.Limitations = append(fact.Limitations, fact.Reason)
			return fact, nil
		}
		fact.ObservedVersion = mv.Version
		fact.EvidenceRefs = append(fact.EvidenceRefs, "module_graph:"+graph.Source)
		if graph.SHA256 != "" {
			fact.EvidenceRefs = append(fact.EvidenceRefs, "module_graph@sha256:"+graph.SHA256)
		}
		if in.BuildContext != nil {
			fact.BuildHash = hashCanonical(*in.BuildContext)
		} else if graph.BuildPackageInventory != nil {
			fact.BuildHash = hashCanonical(graph.BuildPackageInventory.Build)
		} else {
			fact.BuildHash = graph.SHA256
		}
	}

	if normalizeModVersion(fact.ObservedVersion) == "" {
		fact.Reason = fmt.Sprintf("observed version %q is not comparable to advisory ranges", fact.ObservedVersion)
		fact.Limitations = append(fact.Limitations, fact.Reason)
		return fact, nil
	}
	if affectedByRanges(fact.ObservedVersion, ranges) {
		fact.Result = DependencyRangeInRange
		fact.Reason = fmt.Sprintf("%s@%s is inside %s", module, fact.ObservedVersion, fact.AffectedEntry)
	} else {
		fact.Result = DependencyRangeOutOfRange
		fact.Reason = fmt.Sprintf("%s@%s is outside %s", module, fact.ObservedVersion, fact.AffectedEntry)
	}
	return fact, nil
}

// BindStage0DependencyApplicability derives and stores the typed fact on a
// Stage 0 result. Both the ticket path and the prepared compatibility adapter
// call this same binder; the advisory document is taken from the frozen path
// when readable, otherwise from the captured record set.
func BindStage0DependencyApplicability(res *Stage0Result) error {
	if res == nil {
		return errors.New("dependency applicability: nil stage0 result")
	}
	raw, ok := stage0AdvisoryBytes(res)
	if !ok {
		fact := DependencyApplicability{
			SchemaVersion: DependencyApplicabilitySchemaVersion,
			SnapshotHash:  res.Snapshot.ContentHash,
			Result:        DependencyRangeUnknown,
			Reason:        "no captured advisory document is available for dependency binding",
		}
		fact.Limitations = append(fact.Limitations, fact.Reason)
		res.Dependency = &fact
		return nil
	}
	ids := stage0RequestedIDs(res)
	fact, err := BindDependencyApplicability(DependencyApplicabilityInput{
		Snapshot:     res.Snapshot,
		Materials:    res.Materials,
		Advisory:     res.Advisory,
		AdvisoryRaw:  raw,
		RequestedIDs: ids,
		BuildContext: res.Materials.PackageBuild,
	})
	if err != nil {
		return err
	}
	res.Dependency = &fact
	return nil
}

// stage0AdvisoryBytes returns the verbatim advisory document for a Stage 0
// result. The frozen path is preferred because its digest is the freeze
// identity; a finding-projection "path" that is not an advisory is skipped in
// favor of an explicitly captured record.
func stage0AdvisoryBytes(res *Stage0Result) ([]byte, bool) {
	if strings.TrimSpace(res.Advisory.Path) != "" {
		if data, err := os.ReadFile(res.Advisory.Path); err == nil {
			if sum := sha256.Sum256(data); res.Advisory.SHA256 == "" || strings.EqualFold(res.Advisory.SHA256, hex.EncodeToString(sum[:])) {
				if v, perr := vulnerability.ParseAdvisoryDoc(data); perr == nil && strings.TrimSpace(v.ID) != "" {
					return data, true
				}
			}
		}
	}
	if rec, ok := res.Investigation.CapturedAdvisoryForIDs(stage0RequestedIDs(res)); ok {
		return rec.Raw, true
	}
	return nil, false
}

func stage0RequestedIDs(res *Stage0Result) []string {
	// The finding's requested ids are the binding target. The resolved
	// advisory id/aliases are what the document must match; including them
	// here would make every selected advisory identity valid by definition.
	return dedupeStrings(res.Input.Finding.Vulnerability.IDs)
}

func requestedAdvisoryIDs(in DependencyApplicabilityInput, _ *domain.Vulnerability) []string {
	// Only the finding's requested identities are authoritative for this
	// check. Expanding the set with the freeze record or the document's own
	// aliases would make a wrong requested alias match itself.
	return dedupeStrings(in.RequestedIDs)
}

func advisoryIdentityMatches(requested []string, vuln *domain.Vulnerability) bool {
	normalized := map[string]bool{}
	for _, id := range requested {
		if id = strings.TrimSpace(id); id != "" {
			normalized[strings.ToUpper(id)] = true
		}
	}
	if len(normalized) == 0 {
		return true
	}
	for _, id := range append([]string{vuln.ID}, vuln.Aliases...) {
		if normalized[strings.ToUpper(strings.TrimSpace(id))] {
			return true
		}
	}
	return false
}

// rawAdvisoryEntry is the exact Go affected selector plus the raw range type.
// Imports preserve document order and the original affected[] index so the
// requirement derivation can name a locator without merging sibling entries.
type rawAdvisoryEntry struct {
	Index     int
	Module    string
	Ecosystem string
	SEMVER    bool
	Ranges    []rawAdvisoryRange
	Symbols   bool
	Imports   []rawAdvisoryImport
}

type rawAdvisoryImport struct {
	Path    string
	Symbols []string
	GOOS    []string
	GOARCH  []string
}

type rawAdvisoryRange struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced,omitempty"`
		Fixed        string `json:"fixed,omitempty"`
		LastAffected string `json:"last_affected,omitempty"`
		Limit        string `json:"limit,omitempty"`
	} `json:"events"`
}

func parseAdvisoryAffectedEntries(raw []byte) ([]rawAdvisoryEntry, error) {
	var doc struct {
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges            []rawAdvisoryRange `json:"ranges"`
			EcosystemSpecific struct {
				Imports []struct {
					Path    string   `json:"path"`
					Symbols []string `json:"symbols"`
					GOOS    []string `json:"goos"`
					GOARCH  []string `json:"goarch"`
				} `json:"imports"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []rawAdvisoryEntry
	for i, a := range doc.Affected {
		if eco := strings.TrimSpace(a.Package.Ecosystem); eco != "" && !strings.EqualFold(eco, "Go") {
			continue
		}
		entry := rawAdvisoryEntry{
			Index: i, Module: strings.TrimSpace(a.Package.Name), Ecosystem: strings.TrimSpace(a.Package.Ecosystem),
			Symbols: len(a.EcosystemSpecific.Imports) > 0,
		}
		for _, imp := range a.EcosystemSpecific.Imports {
			entry.Imports = append(entry.Imports, rawAdvisoryImport{
				Path:    strings.TrimSpace(imp.Path),
				Symbols: append([]string(nil), imp.Symbols...),
				GOOS:    append([]string(nil), imp.GOOS...),
				GOARCH:  append([]string(nil), imp.GOARCH...),
			})
			if len(imp.Symbols) > 0 {
				entry.Symbols = true
			}
		}
		for _, rng := range a.Ranges {
			if strings.EqualFold(rng.Type, "SEMVER") {
				entry.SEMVER = true
				entry.Ranges = append(entry.Ranges, rng)
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// selectAffectedEntry chooses one matching Go affected entry. Ambiguous
// matches are never resolved by document order.
func selectAffectedEntry(entries []rawAdvisoryEntry, graph *ModuleGraph) (rawAdvisoryEntry, string) {
	matched := map[string][]rawAdvisoryEntry{}
	var matchedModules []string
	for _, entry := range entries {
		if entry.Module == "" {
			continue
		}
		if _, ok := graph.moduleAt(entry.Module); !ok {
			continue
		}
		if _, seen := matched[entry.Module]; !seen {
			matchedModules = append(matchedModules, entry.Module)
		}
		matched[entry.Module] = append(matched[entry.Module], entry)
	}
	if len(matchedModules) == 0 {
		return rawAdvisoryEntry{}, "no advisory affected module matches an observed module in the module graph"
	}
	if len(matchedModules) > 1 {
		return rawAdvisoryEntry{}, "advisory has multiple affected modules present in the module graph; entry selection is ambiguous"
	}
	entriesForModule := matched[matchedModules[0]]
	if len(entriesForModule) > 1 {
		return rawAdvisoryEntry{}, "advisory has multiple affected entries for the matched module; entry selection is ambiguous"
	}
	entry := entriesForModule[0]
	if !entry.SEMVER || len(entry.Ranges) == 0 {
		return rawAdvisoryEntry{}, "matching affected entry declares no SEMVER affected range"
	}
	return entry, ""
}

func parsedAffectedRanges(vuln *domain.Vulnerability, module string) []domain.VersionRange {
	if vuln == nil {
		return nil
	}
	for _, am := range vuln.AffectedModules {
		if am.Module == module {
			return am.AffectedVersions
		}
	}
	if vuln.Module == module {
		return vuln.AffectedVersions
	}
	return nil
}

// moduleGraphBasis classifies the graph's evidence surface.
func moduleGraphBasis(graph *ModuleGraph) (DependencyVersionBasis, string) {
	source := strings.ToLower(strings.TrimSpace(graph.Source))
	switch {
	case source == "", strings.Contains(source, "go.sum"):
		return "", "module graph source " + source + " is not an admitted version declaration or build selection"
	case source == "go.mod":
		return DependencyBasisDeclaredRequirement, ""
	case strings.Contains(source, "go list -m"), strings.Contains(source, "vendor/modules.txt"):
		return DependencyBasisResolvedBuild, ""
	case graph.Complete:
		return DependencyBasisResolvedBuild, ""
	default:
		return DependencyBasisDeclaredRequirement, ""
	}
}

func replacedVersionUnresolved(mv ModuleVersion) bool {
	if mv.ReplacedBy == "" {
		return false
	}
	parts := strings.SplitN(mv.ReplacedBy, "@", 2)
	return len(parts) < 2 || strings.TrimSpace(parts[1]) == ""
}

// declaredRequirement reads the original require version from go.mod. A
// replacement is deliberately not applied: the declaration cannot prove the
// effective build, so the caller receives a reason instead of a rewritten
// version.
func declaredRequirement(snapshot SnapshotManifest, module string) (version string, raw []byte, span, reason string, err error) {
	root := strings.TrimSpace(snapshot.Repository)
	if root == "" {
		return "", nil, "", "snapshot has no repository root; the declared requirement is unavailable", nil
	}
	raw, err = os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", nil, "", "go.mod is unavailable in the snapshot: " + err.Error(), nil
	}
	// The bytes parsed here must be the bytes the snapshot pinned. Reading a
	// working tree that changed after snapshot creation can otherwise report
	// a new version under the old snapshot hash.
	decl := declaredFile(snapshot, "go.mod")
	if decl == nil || strings.TrimSpace(decl.SHA256) == "" {
		return "", nil, "", "the snapshot manifest does not pin go.mod identity; the declared requirement is unbound", nil
	}
	if actual := hashBytes(raw); !strings.EqualFold(actual, decl.SHA256) {
		return "", nil, "", "", fmt.Errorf("go.mod digest drift: snapshot records %s, working tree hashes to %s", decl.SHA256, actual)
	}
	// Strict parsing is required here: ParseLax silently drops a valid
	// local-path replace directive, which is exactly the unresolved
	// replacement this binder must not read as a declaration.
	f, perr := modfile.Parse("go.mod", raw, nil)
	if perr != nil {
		return "", nil, "", "", fmt.Errorf("parse go.mod: %w", perr)
	}
	found := false
	for _, req := range f.Require {
		if req.Mod.Path != module {
			continue
		}
		found = true
		version = req.Mod.Version
		break
	}
	if !found {
		return "", raw, "", fmt.Sprintf("module %s is not declared in go.mod", module), nil
	}
	for _, rep := range f.Replace {
		if rep.Old.Path == module {
			return "", raw, "", fmt.Sprintf("module %s has a replace directive; the declaration does not establish the shipped version", module), nil
		}
	}
	span = goModSpan(raw, module, version)
	return version, raw, span, "", nil
}

func goModSpan(raw []byte, module, version string) string {
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, module) && (version == "" || strings.Contains(line, version)) {
			return fmt.Sprintf("go.mod:%d", i+1)
		}
	}
	return ""
}

func normalizeDependencyRanges(ranges []domain.VersionRange) []domain.VersionRange {
	out := make([]domain.VersionRange, 0, len(ranges))
	for _, r := range ranges {
		out = append(out, domain.VersionRange{
			Introduced:   normalizeRangeBound(r.Introduced),
			Fixed:        normalizeRangeBound(r.Fixed),
			LastAffected: normalizeRangeBound(r.LastAffected),
		})
	}
	return out
}

func normalizeRangeBound(bound string) string {
	bound = strings.TrimSpace(bound)
	switch bound {
	case "", "0":
		return bound
	}
	normalized := normalizeModVersion(bound)
	if normalized == "" {
		return bound
	}
	return normalized
}

func rangeFixedVersions(ranges []domain.VersionRange) []string {
	var out []string
	for _, r := range ranges {
		if fixed := normalizeRangeBound(r.Fixed); fixed != "" && fixed != "0" {
			out = appendDependencyUnique(out, fixed)
		}
	}
	return out
}

// DependencyVersionRangeString renders normalized intervals for reports.
func DependencyVersionRangeString(ranges []domain.VersionRange) string {
	if len(ranges) == 0 {
		return "none"
	}
	var parts []string
	for _, r := range ranges {
		lower := orDashValue(normalizeRangeBound(r.Introduced))
		switch {
		case r.Fixed != "":
			parts = append(parts, "["+lower+", "+normalizeRangeBound(r.Fixed)+")")
		case r.LastAffected != "":
			parts = append(parts, "["+lower+", "+normalizeRangeBound(r.LastAffected)+"]")
		default:
			parts = append(parts, "["+lower+", ∞)")
		}
	}
	return strings.Join(parts, ", ")
}

func orDashValue(value string) string {
	if strings.TrimSpace(value) == "" {
		return "0"
	}
	return value
}

func appendDependencyUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
