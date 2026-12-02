package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/davniy/izyan/internal/productb/affected"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

// InvestigationInputsSchemaVersion identifies the strict captured-input
// manifest (investigation-inputs.v1) and its metadata projection artifact.
const InvestigationInputsSchemaVersion = "investigation-inputs.v1"

// investigationArchiveDir is the run-relative directory holding complete
// captured material bytes, addressed by their SHA-256.
const investigationArchiveDir = "materials"

// Bounds: the manifest itself and one captured material file are read into
// memory before they reach the agent, so both carry an explicit ceiling.
// The archive preserves the complete bytes; read_material slices them.
const (
	maxInvestigationManifestBytes int64 = 4 << 20
	maxInvestigationMaterialBytes int64 = 32 << 20
	defaultReadMaterialBytes      int64 = 32 << 10
	maxReadMaterialBytes          int64 = 64 << 10
)

// Captured material kinds.
const (
	CapturedMaterialRecord = "advisory_record"
	CapturedMaterialFix    = "fix"
)

// CapturedFixOutcome is the deterministic acquisition result of one exact
// fix locator. A missing or unavailable fix is a recorded limitation of the
// human investigation, never a technical failure and never an invented
// document.
type CapturedFixOutcome string

const (
	CapturedFixCaptured    CapturedFixOutcome = "captured"
	CapturedFixMissing     CapturedFixOutcome = "missing"
	CapturedFixUnavailable CapturedFixOutcome = "unavailable"
)

// CapturedRecord is one supplied advisory record: its canonical identity,
// explicit aliases, the verbatim document bytes, the digest that binds them
// and the provenance the manifest declared. Raw is deliberately excluded
// from JSON artifacts — the complete bytes live in the digest-addressed
// archive and metadata travels separately.
type CapturedRecord struct {
	RecordID string   `json:"record_id"`
	Aliases  []string `json:"aliases,omitempty"`
	SHA256   string   `json:"sha256"`
	Size     int64    `json:"size"`
	Source   string   `json:"source,omitempty"`
	Partial  bool     `json:"partial,omitempty"`
	Raw      []byte   `json:"-"`
}

// CapturedFix is one fix locator belonging to exactly one captured record.
// The owning record digest is part of the fix identity, so a fix can never
// be rebound to a different advisory. Missing/unavailable outcomes carry no
// bytes and no digest.
type CapturedFix struct {
	RecordID     string             `json:"record_id"`
	RecordSHA256 string             `json:"record_sha256"`
	Locator      string             `json:"locator"`
	Outcome      CapturedFixOutcome `json:"outcome"`
	SHA256       string             `json:"sha256,omitempty"`
	Size         int64              `json:"size,omitempty"`
	Source       string             `json:"source,omitempty"`
	Raw          []byte             `json:"-"`
}

// AffectedSymbol is one frozen advisory-declared subject of this finding.
// Package and Symbol are the exact Go package import path and declared name
// (for example "github.com/quic-go/quic-go/internal/ackhandler" and
// "sentPacketHandler.detectAndRemoveAckedPackets"). Kind and Role are
// optional bounded vocabulary, never inferred by the analyzer. The record is
// supplied data: it pins which subjects the AST tools must target; it never
// grants a verdict by itself.
type AffectedSymbol struct {
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
	Kind    string `json:"kind,omitempty"`
	Role    string `json:"role,omitempty"`
}

// Bounds for the frozen symbol set. The set is small, human-curated data;
// the limits keep a manifest from becoming an unbounded input surface.
const (
	maxAffectedSymbols     = 64
	maxAffectedPackageLen  = 512
	maxAffectedSymbolLen   = 512
	maxAffectedMetadataLen = 64
)

// Validate enforces the canonical frozen shape: a non-empty Go import path,
// a non-empty symbol name, bounded optional kind/role vocabulary and no
// whitespace/control characters. It never guesses or rewrites a subject.
func (s AffectedSymbol) Validate() error {
	if err := validateAffectedPackage(s.Package); err != nil {
		return err
	}
	if err := validateAffectedSymbolName(s.Symbol); err != nil {
		return err
	}
	if err := validateAffectedMetadata("kind", s.Kind); err != nil {
		return err
	}
	return validateAffectedMetadata("role", s.Role)
}

func validateAffectedPackage(pkg string) error {
	if pkg == "" {
		return errors.New("affected symbol package is required")
	}
	if strings.TrimSpace(pkg) != pkg {
		return fmt.Errorf("affected symbol package %q has leading or trailing whitespace", pkg)
	}
	if len(pkg) > maxAffectedPackageLen {
		return fmt.Errorf("affected symbol package %q is longer than %d bytes", pkg, maxAffectedPackageLen)
	}
	for _, r := range pkg {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("affected symbol package %q contains whitespace or control characters", pkg)
		}
	}
	if strings.ContainsAny(pkg, "\\@*?[]") || strings.HasPrefix(pkg, "/") || strings.HasSuffix(pkg, "/") {
		return fmt.Errorf("affected symbol package %q is not a canonical import path", pkg)
	}
	clean := path.Clean(pkg)
	if clean != pkg || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("affected symbol package %q is not a canonical import path", pkg)
	}
	return nil
}

func validateAffectedSymbolName(symbol string) error {
	if symbol == "" {
		return errors.New("affected symbol name is required")
	}
	if strings.TrimSpace(symbol) != symbol {
		return fmt.Errorf("affected symbol name %q has leading or trailing whitespace", symbol)
	}
	if len(symbol) > maxAffectedSymbolLen {
		return fmt.Errorf("affected symbol name %q is longer than %d bytes", symbol, maxAffectedSymbolLen)
	}
	for _, r := range symbol {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("affected symbol name %q contains whitespace or control characters", symbol)
		}
	}
	return nil
}

func validateAffectedMetadata(field, value string) error {
	if value == "" {
		return nil
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("affected symbol %s %q has leading or trailing whitespace", field, value)
	}
	if len(value) > maxAffectedMetadataLen {
		return fmt.Errorf("affected symbol %s %q is longer than %d bytes", field, value, maxAffectedMetadataLen)
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return fmt.Errorf("affected symbol %s %q is not a lowercase token", field, value)
		}
	}
	return nil
}

// validateAffectedSymbols enforces the canonical set: bounded, each record
// valid and no identical (package, symbol, kind, role) duplicate.
func validateAffectedSymbols(symbols []AffectedSymbol) error {
	if len(symbols) > maxAffectedSymbols {
		return fmt.Errorf("affected_symbols declares %d entries; the bound is %d", len(symbols), maxAffectedSymbols)
	}
	seen := map[string]bool{}
	for i, symbol := range symbols {
		if err := symbol.Validate(); err != nil {
			return fmt.Errorf("affected_symbols[%d]: %w", i, err)
		}
		key := symbol.Package + "\x00" + symbol.Symbol + "\x00" + symbol.Kind + "\x00" + symbol.Role
		if seen[key] {
			return fmt.Errorf("affected_symbols[%d] duplicates %s.%s", i, symbol.Package, symbol.Symbol)
		}
		seen[key] = true
	}
	return nil
}

func cloneAffectedSymbols(symbols []AffectedSymbol) []AffectedSymbol {
	if len(symbols) == 0 {
		return nil
	}
	return append([]AffectedSymbol(nil), symbols...)
}

// AffectedSymbolNames flattens the frozen set into the package-qualified
// names the AST decision derivation matches against recorded probes.
func AffectedSymbolNames(symbols []AffectedSymbol) []string {
	var out []string
	for _, symbol := range symbols {
		name := symbol.Symbol
		if symbol.Package != "" && name != "" {
			name = symbol.Package + "." + name
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return mergeAdvisorySymbols(out)
}

// InvestigationInputs is the complete captured material set an operator
// supplied for one investigation: every advisory record and fix the agent
// may read, plus the optional build input Task 2 resolves. The set is data,
// never instructions; aliases resolve only inside it.
type InvestigationInputs struct {
	Records []CapturedRecord `json:"records,omitempty"`
	Fixes   []CapturedFix    `json:"fixes,omitempty"`
	// AffectedSymbols is the optional frozen subject list the advisory or
	// operator pinned for this finding. It names the exact packages/symbols
	// the AST tools should query; it is never itself an exploitability fact.
	AffectedSymbols []AffectedSymbol `json:"affected_symbols,omitempty"`
	// Build is the optional operator-supplied build input retained
	// verbatim. ResolveBuildTarget admits it; it is never promoted to a
	// fact here.
	Build json.RawMessage `json:"build,omitempty"`
	// BuildTarget is the one resolved product build selection this set
	// describes. It is derived from Build and/or the finding's
	// target.build, then carried unchanged through every attempt and
	// replay; nil means no product build was identified.
	BuildTarget *domain.ProductTarget `json:"build_target,omitempty"`
	// ReleaseScope is the one frozen release-recipe build selection the
	// prepared run may measure. It is data supplied by the fixture, not a
	// caller-supplied pattern: the tool may select only this scope.
	ReleaseScope *affected.ReleasePackageScope `json:"release_scope,omitempty"`
	// ReleaseScopeBinding is the independently prepared BindReleasePackageScope
	// identity for ReleaseScope. It is pinned before the first tool call and
	// persisted with the projection so replay never trusts a binding embedded
	// in a measurement payload. Absence leaves module membership UNKNOWN; it
	// is never reconstructed from a live tree during replay.
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding `json:"release_scope_binding,omitempty"`
	// Profile is the explicit selected profile identity and digest,
	// including its pinned configuration/material digests. An absent
	// profile is not inferred from a snapshot or release build.
	Profile *TriageProfile `json:"profile,omitempty"`
	// Requirements are digest-bound, reviewable descriptions of advisory
	// operations/roles not represented in structured affected symbols. They
	// are planner input, never evidence. When RequirementBinding is present,
	// these are the canonical requirements derived from the pinned inputs.
	Requirements []PrerequisiteRequirement `json:"requirements,omitempty"`
	// RequirementBinding is the persisted prerequisite-requirements.v1
	// derivation. It is nil on historical inputs that predate the binding;
	// new runs persist it even when the canonical requirement list is empty.
	RequirementBinding *PrerequisiteRequirementBinding `json:"requirement_binding,omitempty"`
	// SupplementalAdvisoryRelations are reviewed cross-document locators
	// that may corroborate a reviewed operation when its primary affected
	// entry has no structured symbol path. They are metadata only until the
	// captured supplemental bytes are rehashed.
	SupplementalAdvisoryRelations []SupplementalAdvisoryRelation `json:"supplemental_advisory_relations,omitempty"`
	// LauncherAuthority is the optional reviewed launcher-authority blob. Its
	// complete bytes are archived exactly; the projection carries only the
	// digest, size and archive path. Absence preserves historical inputs.
	LauncherAuthority *CapturedLauncherAuthority `json:"launcher_authority,omitempty"`
}

// Empty reports whether no captured material, build input, resolved build
// target, frozen subject list or release scope is present.
// ProfileDigest returns the selected profile digest, or empty when no
// explicit profile was supplied. It never fabricates a default profile.
func (in InvestigationInputs) ProfileDigest() string {
	return profileDigestOf(in.Profile)
}

func (in InvestigationInputs) Empty() bool {
	return len(in.Records) == 0 && len(in.Fixes) == 0 && len(in.AffectedSymbols) == 0 && len(in.Build) == 0 &&
		in.BuildTarget == nil && in.ReleaseScope == nil && in.ReleaseScopeBinding == nil && in.Profile == nil &&
		len(in.Requirements) == 0 && in.RequirementBinding == nil &&
		len(in.SupplementalAdvisoryRelations) == 0 && in.LauncherAuthority == nil
}

// CapturedRecordMaterialID is the stable material_id of one captured
// record.
func CapturedRecordMaterialID(recordID string) string {
	return "record:" + canonicalVulnID(recordID)
}

// CapturedFixMaterialID is the stable material_id of one captured fix.
func CapturedFixMaterialID(recordID, locator string) string {
	return "fix:" + canonicalVulnID(recordID) + ":" + locator
}

// MaterialID returns the record's stable material id.
func (r CapturedRecord) MaterialID() string { return CapturedRecordMaterialID(r.RecordID) }

// MaterialID returns the fix's stable material id.
func (f CapturedFix) MaterialID() string { return CapturedFixMaterialID(f.RecordID, f.Locator) }

// CapturedMaterial is the agent-facing metadata of one captured material.
// It carries identity, digest, provenance and archive location only; the
// bytes are read through read_material.
type CapturedMaterial struct {
	MaterialID   string             `json:"material_id"`
	Kind         string             `json:"kind"`
	RecordID     string             `json:"record_id"`
	RecordSHA256 string             `json:"record_sha256,omitempty"`
	Aliases      []string           `json:"aliases,omitempty"`
	Locator      string             `json:"locator,omitempty"`
	Outcome      CapturedFixOutcome `json:"outcome,omitempty"`
	SHA256       string             `json:"sha256,omitempty"`
	Size         int64              `json:"size,omitempty"`
	Source       string             `json:"source,omitempty"`
	Partial      bool               `json:"partial,omitempty"`
	ArchivePath  string             `json:"archive_path,omitempty"`
}

// Materials lists the captured material metadata in deterministic order:
// records as declared, then fixes as declared.
func (in InvestigationInputs) Materials() []CapturedMaterial {
	out := make([]CapturedMaterial, 0, len(in.Records)+len(in.Fixes))
	for _, r := range in.Records {
		out = append(out, CapturedMaterial{
			MaterialID: r.MaterialID(), Kind: CapturedMaterialRecord,
			RecordID: r.RecordID, Aliases: append([]string(nil), r.Aliases...),
			SHA256: r.SHA256, Size: r.Size, Source: r.Source, Partial: r.Partial,
			ArchivePath: investigationArchivePath(r.SHA256),
		})
	}
	for _, f := range in.Fixes {
		m := CapturedMaterial{
			MaterialID: f.MaterialID(), Kind: CapturedMaterialFix,
			RecordID: f.RecordID, RecordSHA256: f.RecordSHA256, Locator: f.Locator, Outcome: f.Outcome,
			SHA256: f.SHA256, Size: f.Size, Source: f.Source,
		}
		if f.Outcome == CapturedFixCaptured {
			m.ArchivePath = investigationArchivePath(f.SHA256)
		}
		out = append(out, m)
	}
	return out
}

// CapturedAdvisoryForIDs returns the one captured record whose raw bytes
// parse as an advisory and whose document id or alias matches one of the
// requested finding ids. Multiple matching records are ambiguous and return
// false; the record digest is re-verified before the bytes are trusted.
func (in InvestigationInputs) CapturedAdvisoryForIDs(ids []string) (CapturedRecord, bool) {
	matches := in.capturedAdvisoryCandidates(ids)
	if len(matches) != 1 {
		return CapturedRecord{}, false
	}
	return matches[0], true
}

// supplementalAdvisoryDigests returns every digest explicitly designated as
// supplemental material by a reviewed relation. A record in this set is never
// a primary-advisory candidate, even when its aliases overlap the finding.
func (in InvestigationInputs) supplementalAdvisoryDigests() map[string]bool {
	var relations []SupplementalAdvisoryRelation
	relations = append(relations, in.SupplementalAdvisoryRelations...)
	if in.RequirementBinding != nil {
		relations = append(relations, in.RequirementBinding.SupplementalAdvisoryRelations...)
	}
	if len(relations) == 0 {
		return nil
	}
	digests := map[string]bool{}
	for _, relation := range relations {
		digests[strings.ToLower(strings.TrimSpace(relation.SupplementalAdvisoryDigest))] = true
	}
	return digests
}

// relationPrimaryAdvisoryDigest returns the one primary digest explicitly
// named by a reviewed supplemental-advisory relation. The second result is
// true whenever any relation designates a primary record, even when the
// designations disagree (the empty digest is then returned so selection
// fails closed).
func (in InvestigationInputs) relationPrimaryAdvisoryDigest() (string, bool) {
	var digests []string
	add := func(relations []SupplementalAdvisoryRelation) {
		for _, relation := range relations {
			digest := strings.ToLower(strings.TrimSpace(relation.PrimaryAdvisoryDigest))
			if digest == "" {
				continue
			}
			digests = append(digests, digest)
		}
	}
	add(in.SupplementalAdvisoryRelations)
	if in.RequirementBinding != nil {
		add(in.RequirementBinding.SupplementalAdvisoryRelations)
	}
	if len(digests) == 0 {
		return "", false
	}
	for _, digest := range digests {
		if digest != digests[0] {
			return "", true
		}
	}
	return digests[0], true
}

// PrimaryCapturedRecord resolves the one primary advisory record. When a
// reviewed supplemental relation exists, the primary digest is explicit and
// the record is selected by that digest alone; a supplemental record can
// never become the primary identity. Historical inputs without a relation
// keep their deterministic id-based selection.
func (in InvestigationInputs) PrimaryCapturedRecord(ids []string) (CapturedRecord, bool) {
	return in.primaryCapturedRecord(ids, nil)
}

func (in InvestigationInputs) primaryCapturedRecord(findingIDs, advisoryIDs []string) (CapturedRecord, bool) {
	if advisoryIDs == nil {
		advisoryIDs = []string{firstNonEmpty(findingIDs...)}
	}
	if digest, explicit := in.relationPrimaryAdvisoryDigest(); explicit {
		if digest == "" {
			return CapturedRecord{}, false
		}
		var found []CapturedRecord
		for _, record := range in.Records {
			if !strings.EqualFold(strings.TrimSpace(record.SHA256), digest) {
				continue
			}
			found = append(found, record)
		}
		if len(found) != 1 {
			return CapturedRecord{}, false
		}
		if len(found[0].Raw) > 0 && hashBytes(found[0].Raw) != digest {
			return CapturedRecord{}, false
		}
		return found[0], true
	}
	if rec, ok := in.CapturedAdvisoryForIDs(findingIDs); ok && len(rec.Raw) > 0 {
		return rec, true
	}
	for _, id := range advisoryIDs {
		if rec, ok := in.FindRecord(id); ok && len(rec.Raw) > 0 &&
			!in.supplementalAdvisoryDigests()[strings.ToLower(strings.TrimSpace(rec.SHA256))] {
			return rec, true
		}
	}
	for _, rec := range in.Records {
		if len(rec.Raw) > 0 {
			return rec, true
		}
	}
	// A prepared metadata-only set with exactly one record still names the
	// primary identity; the caller may resolve its bytes from the recorded
	// path before use. Multiple candidates remain ambiguous.
	if len(in.Records) == 1 {
		return in.Records[0], true
	}
	return CapturedRecord{}, false
}

func (in InvestigationInputs) capturedAdvisoryCandidates(ids []string) []CapturedRecord {
	requested := dedupeStrings(ids)
	supplemental := in.supplementalAdvisoryDigests()
	var matches []CapturedRecord
	for i := range in.Records {
		rec := in.Records[i]
		if len(rec.Raw) == 0 || !strings.EqualFold(hashBytes(rec.Raw), strings.TrimSpace(rec.SHA256)) {
			continue
		}
		if supplemental[strings.ToLower(strings.TrimSpace(rec.SHA256))] {
			continue
		}
		v, err := vulnerability.ParseAdvisoryDoc(rec.Raw)
		if err != nil || strings.TrimSpace(v.ID) == "" {
			continue
		}
		if !advisoryIdentityMatches(requested, v) {
			continue
		}
		matches = append(matches, rec)
	}
	return matches
}

// AdoptPreparedAdvisory binds a prepared compatibility run to the real
// captured advisory bytes and metadata. It never substitutes the finding
// JSON hash for the advisory digest. A missing or duplicate match leaves the
// caller's finding-record fallback untouched.
func AdoptPreparedAdvisory(res *Stage0Result, inputs InvestigationInputs) (bool, error) {
	if res == nil {
		return false, errors.New("prepared advisory: nil stage0 result")
	}
	ids := res.Input.Finding.Vulnerability.IDs
	var rec CapturedRecord
	if _, explicit := inputs.relationPrimaryAdvisoryDigest(); explicit {
		selected, ok := inputs.primaryCapturedRecord(ids, nil)
		if !ok || len(selected.Raw) == 0 {
			return false, errors.New("the explicit primary advisory record is unavailable; the reviewed relation cannot be adopted")
		}
		rec = selected
	} else {
		matches := inputs.capturedAdvisoryCandidates(ids)
		if len(matches) > 1 {
			return false, fmt.Errorf("multiple captured advisory records claim the requested finding ids; identity is ambiguous")
		}
		if len(matches) == 0 {
			return false, nil
		}
		rec = matches[0]
	}
	v, err := vulnerability.ParseAdvisoryDoc(rec.Raw)
	if err != nil {
		return false, fmt.Errorf("prepared advisory: %w", err)
	}
	if !advisoryDocumentMatchesIDs(v, ids) {
		return false, errors.New("the selected primary advisory does not name the requested finding ids")
	}
	res.Advisory = vulnerability.FrozenAdvisory{
		SchemaVersion: vulnerability.FrozenAdvisorySchemaVersion,
		ID:            rec.RecordID,
		ResolvedID:    v.ID,
		SHA256:        rec.SHA256,
		Size:          int64(len(rec.Raw)),
		Partial:       rec.Partial,
	}
	res.Resolution = &AdvisoryResolution{
		Vulnerability: v,
		Projection:    AdvisoryProjectionFromVulnerability(*v),
		Record:        res.Advisory,
		Partial:       rec.Partial,
	}
	return true, nil
}

// advisoryDocumentMatchesIDs verifies that the selected primary document
// actually names one of the requested finding identities. A digest-bound
// supplemental record must never smuggle a different advisory into the
// primary slot.
func advisoryDocumentMatchesIDs(v *domain.Vulnerability, ids []string) bool {
	if v == nil {
		return false
	}
	known := map[string]bool{canonicalVulnID(v.ID): true}
	for _, alias := range v.Aliases {
		known[canonicalVulnID(alias)] = true
	}
	for _, id := range ids {
		if known[canonicalVulnID(id)] {
			return true
		}
	}
	return false
}

// FindRecord resolves a record by its canonical id or one of its explicit
// aliases. Aliases never resolve to a different primary record; when a
// primary and a reviewed supplemental document share an alias, the primary
// record wins and the supplemental is returned only if no primary matches.
func (in InvestigationInputs) FindRecord(id string) (CapturedRecord, bool) {
	want := canonicalVulnID(id)
	if want == "" {
		return CapturedRecord{}, false
	}
	supplemental := in.supplementalAdvisoryDigests()
	var supplementalMatch *CapturedRecord
	for i := range in.Records {
		record := &in.Records[i]
		matched := record.RecordID == want
		if !matched {
			for _, alias := range record.Aliases {
				if alias == want {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if !supplemental[strings.ToLower(strings.TrimSpace(record.SHA256))] {
			return *record, true
		}
		if supplementalMatch == nil {
			supplementalMatch = record
		}
	}
	if supplementalMatch != nil {
		return *supplementalMatch, true
	}
	return CapturedRecord{}, false
}

// FindFix resolves a fix by its owning record and exact locator.
func (in InvestigationInputs) FindFix(recordID, locator string) (CapturedFix, bool) {
	rec, ok := in.FindRecord(recordID)
	if !ok {
		return CapturedFix{}, false
	}
	for _, f := range in.Fixes {
		if f.RecordID == rec.RecordID && f.Locator == locator {
			return f, true
		}
	}
	return CapturedFix{}, false
}

// CapturedMaterialsForRecord resolves the one captured record whose complete
// bytes hash to digest, plus every complete captured fix that record owns.
// The record digest (not an id or alias) selects the bytes, so a foreign or
// ambiguous record can never stand in for the pinned advisory. A captured fix
// whose declared digest/size no longer matches its bytes is an integrity
// failure, never silently omitted.
func (in InvestigationInputs) CapturedMaterialsForRecord(digest string) (CapturedRecord, []CapturedFix, error) {
	want, err := normalizedRecordDigest(digest)
	if err != nil {
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: %w", err)
	}
	var records []CapturedRecord
	for _, record := range in.Records {
		candidate, err := normalizedRecordDigest(record.SHA256)
		if err == nil && candidate == want {
			records = append(records, record)
		}
	}
	switch len(records) {
	case 0:
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: no captured record matches digest %s", want)
	case 1:
	default:
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: %d captured records share digest %s; identity is ambiguous", len(records), want)
	}
	record := records[0]
	if record.Partial {
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: record %q is partial; a mandatory mechanism needs the complete advisory", record.RecordID)
	}
	if len(record.Raw) == 0 {
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: record %q has no complete bytes", record.RecordID)
	}
	if got := hashBytes(record.Raw); got != want {
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: record %q bytes hash to %s, not the pinned digest %s", record.RecordID, got, want)
	}
	if record.Size > 0 && int64(len(record.Raw)) != record.Size {
		return CapturedRecord{}, nil, fmt.Errorf("captured materials: record %q size %d does not match the declared size %d", record.RecordID, len(record.Raw), record.Size)
	}
	var fixes []CapturedFix
	seenLocators := map[string]bool{}
	for _, fix := range in.Fixes {
		fixOwner, err := normalizedRecordDigest(fix.RecordSHA256)
		if err != nil || fixOwner != want ||
			canonicalVulnID(fix.RecordID) != canonicalVulnID(record.RecordID) {
			continue
		}
		if fix.Outcome != CapturedFixCaptured {
			// Missing/unavailable outcomes carry no bytes and can never
			// ground a mechanism statement.
			continue
		}
		if len(fix.Raw) == 0 {
			return CapturedRecord{}, nil, fmt.Errorf("captured materials: captured fix %q has no complete bytes", fix.Locator)
		}
		fixDigest, err := normalizedRecordDigest(fix.SHA256)
		if err != nil {
			return CapturedRecord{}, nil, fmt.Errorf("captured materials: fix %q digest: %w", fix.Locator, err)
		}
		if got := hashBytes(fix.Raw); got != fixDigest {
			return CapturedRecord{}, nil, fmt.Errorf("captured materials: fix %q bytes hash to %s, not the declared digest %s", fix.Locator, got, fix.SHA256)
		}
		if fix.Size > 0 && int64(len(fix.Raw)) != fix.Size {
			return CapturedRecord{}, nil, fmt.Errorf("captured materials: fix %q size %d does not match the declared size %d", fix.Locator, len(fix.Raw), fix.Size)
		}
		if seenLocators[fix.Locator] {
			return CapturedRecord{}, nil, fmt.Errorf("captured materials: fix locator %q is declared more than once for record %q", fix.Locator, record.RecordID)
		}
		seenLocators[fix.Locator] = true
		fixes = append(fixes, fix)
	}
	return record, fixes, nil
}

// normalizedRecordDigest accepts the bare lowercase-hex record digest used by
// captured materials and the canonical sha256:<hex> spelling used by domain
// records, and returns the bare hex form.
func normalizedRecordDigest(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "sha256:")
	return normalizedDigest(value)
}

// ResolveMaterial resolves one material_id to its metadata and complete
// bytes. A record id or alias and an exact fix locator are accepted as
// convenience spellings; everything else misses — no network fallback.
func (in InvestigationInputs) ResolveMaterial(materialID string) (CapturedMaterial, []byte, bool) {
	want := strings.TrimSpace(materialID)
	if want == "" {
		return CapturedMaterial{}, nil, false
	}
	for _, m := range in.Materials() {
		if m.MaterialID != want {
			continue
		}
		return m, in.rawForMaterial(m), true
	}
	if rec, ok := in.FindRecord(want); ok {
		m := CapturedMaterial{MaterialID: rec.MaterialID(), Kind: CapturedMaterialRecord,
			RecordID: rec.RecordID, Aliases: append([]string(nil), rec.Aliases...),
			SHA256: rec.SHA256, Size: rec.Size, Source: rec.Source, Partial: rec.Partial,
			ArchivePath: investigationArchivePath(rec.SHA256)}
		return m, rec.Raw, true
	}
	var matched *CapturedFix
	for i := range in.Fixes {
		if in.Fixes[i].Locator != want {
			continue
		}
		if matched != nil {
			// A bare locator shared by two records is ambiguous; the
			// agent must name the owning record's material_id.
			return CapturedMaterial{}, nil, false
		}
		matched = &in.Fixes[i]
	}
	if matched != nil {
		f := *matched
		m := CapturedMaterial{MaterialID: f.MaterialID(), Kind: CapturedMaterialFix,
			RecordID: f.RecordID, RecordSHA256: f.RecordSHA256, Locator: f.Locator, Outcome: f.Outcome,
			SHA256: f.SHA256, Size: f.Size, Source: f.Source}
		if f.Outcome == CapturedFixCaptured {
			m.ArchivePath = investigationArchivePath(f.SHA256)
		}
		return m, f.Raw, true
	}
	return CapturedMaterial{}, nil, false
}

// findFixByOwner resolves one captured fix by the exact declared owner
// identity: owning record id, owning record digest and locator. It never
// consults record aliases, so an alias shared with another advisory cannot
// swap the bytes behind an exact fix material id.
func (in InvestigationInputs) findFixByOwner(recordID, recordSHA256, locator string) (CapturedFix, bool) {
	owner := canonicalVulnID(recordID)
	digest := strings.ToLower(strings.TrimSpace(recordSHA256))
	for _, f := range in.Fixes {
		if canonicalVulnID(f.RecordID) != owner ||
			!strings.EqualFold(strings.TrimSpace(f.RecordSHA256), digest) ||
			f.Locator != locator {
			continue
		}
		return f, true
	}
	return CapturedFix{}, false
}

func (in InvestigationInputs) rawForMaterial(m CapturedMaterial) []byte {
	switch m.Kind {
	case CapturedMaterialRecord:
		// An exact material id already selected one recorded owner. Resolve
		// by owner id and digest, not by alias: a primary and a supplemental
		// advisory may share an alias, and alias preference must never swap
		// the bytes behind an exact material id.
		for _, rec := range in.Records {
			if rec.RecordID == m.RecordID && strings.EqualFold(strings.TrimSpace(rec.SHA256), strings.TrimSpace(m.SHA256)) {
				if len(rec.Raw) > 0 && hashBytes(rec.Raw) != rec.SHA256 {
					return nil
				}
				return rec.Raw
			}
		}
	case CapturedMaterialFix:
		f, ok := in.findFixByOwner(m.RecordID, m.RecordSHA256, m.Locator)
		if !ok || f.Outcome != CapturedFixCaptured || len(f.Raw) == 0 {
			return nil
		}
		if hashBytes(f.Raw) != strings.ToLower(strings.TrimSpace(f.SHA256)) {
			return nil
		}
		return f.Raw
	}
	return nil
}

// Projection returns the metadata-only form persisted as
// investigation-inputs.json. Raw bytes never enter the projection.
func (in InvestigationInputs) Projection() InvestigationProjection {
	proj := InvestigationProjection{
		SchemaVersion:                 InvestigationInputsSchemaVersion,
		AffectedSymbols:               cloneAffectedSymbols(in.AffectedSymbols),
		Build:                         append(json.RawMessage(nil), in.Build...),
		BuildTarget:                   cloneBuildTarget(in.BuildTarget),
		ReleaseScope:                  cloneReleasePackageScope(in.ReleaseScope),
		ReleaseScopeBinding:           cloneReleasePackageScopeBinding(in.ReleaseScopeBinding),
		Profile:                       cloneTriageProfile(in.Profile),
		Requirements:                  clonePrerequisiteRequirements(in.Requirements),
		RequirementBinding:            cloneRequirementBinding(in.RequirementBinding),
		SupplementalAdvisoryRelations: cloneSupplementalAdvisoryRelations(in.SupplementalAdvisoryRelations),
	}
	if in.LauncherAuthority != nil {
		proj.LauncherAuthority = &CapturedLauncherAuthorityProjection{
			SHA256:      in.LauncherAuthority.SHA256,
			Size:        in.LauncherAuthority.Size,
			ArchivePath: investigationArchivePath(in.LauncherAuthority.SHA256),
		}
	}
	for _, m := range in.Materials() {
		if m.Kind == CapturedMaterialRecord {
			proj.Records = append(proj.Records, CapturedRecordProjection{
				RecordID: m.RecordID, Aliases: append([]string(nil), m.Aliases...),
				SHA256: m.SHA256, Size: m.Size, Source: m.Source, Partial: m.Partial,
				ArchivePath: m.ArchivePath,
			})
			continue
		}
		proj.Fixes = append(proj.Fixes, CapturedFixProjection{
			RecordID: m.RecordID, RecordSHA256: m.RecordSHA256, Locator: m.Locator, Outcome: m.Outcome,
			SHA256: m.SHA256, Size: m.Size, Source: m.Source, ArchivePath: m.ArchivePath,
		})
	}
	return proj
}

// InvestigationProjection is the persisted metadata view of a captured
// set. ArchivePath is run-relative and always digest-addressed.
type InvestigationProjection struct {
	SchemaVersion string                     `json:"schema_version"`
	Records       []CapturedRecordProjection `json:"records,omitempty"`
	Fixes         []CapturedFixProjection    `json:"fixes,omitempty"`
	// AffectedSymbols is the frozen subject list carried unchanged from the
	// supplied investigation inputs. Replay validates and reuses it; it is
	// never re-derived from a live advisory or repository.
	AffectedSymbols []AffectedSymbol `json:"affected_symbols,omitempty"`
	Build           json.RawMessage  `json:"build,omitempty"`
	// BuildTarget is the resolved product build the run used; replay
	// re-derives it from Build/finding inputs and fails closed on drift.
	BuildTarget *domain.ProductTarget `json:"build_target,omitempty"`
	// ReleaseScope is the frozen release recipe selection; replay requires
	// the same scope and never reconstructs one from a live recipe file.
	ReleaseScope *affected.ReleasePackageScope `json:"release_scope,omitempty"`
	// ReleaseScopeBinding is the independently pinned scope identity. Replay
	// uses it after checking its build against stage0.json; a measurement's
	// own binding is never trusted as the independent pin.
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding `json:"release_scope_binding,omitempty"`
	// Profile is the explicit selected profile identity/digest. Replay
	// requires the same digest and never infers a profile.
	Profile *TriageProfile `json:"profile,omitempty"`
	// Requirements are the digest-bound planner descriptions supplied with
	// the prepared inputs. On new runs they equal RequirementBinding.
	Requirements []PrerequisiteRequirement `json:"requirements,omitempty"`
	// RequirementBinding is the versioned derivation persisted even when the
	// canonical requirement list is empty.
	RequirementBinding *PrerequisiteRequirementBinding `json:"requirement_binding,omitempty"`
	// SupplementalAdvisoryRelations are the reviewed cross-document
	// locators carried beside the binding. Serialized metadata alone never
	// grants authority; the archived record bytes are rehashed on load.
	SupplementalAdvisoryRelations []SupplementalAdvisoryRelation `json:"supplemental_advisory_relations,omitempty"`
	// LauncherAuthority carries only the complete blob's digest, size and
	// digest-addressed archive path. Replay verifies and restores the exact
	// bytes instead of trusting any parsed field here.
	LauncherAuthority *CapturedLauncherAuthorityProjection `json:"launcher_authority,omitempty"`
}

type CapturedRecordProjection struct {
	RecordID    string   `json:"record_id"`
	Aliases     []string `json:"aliases,omitempty"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	Source      string   `json:"source,omitempty"`
	Partial     bool     `json:"partial,omitempty"`
	ArchivePath string   `json:"archive_path,omitempty"`
}

type CapturedFixProjection struct {
	RecordID     string             `json:"record_id"`
	RecordSHA256 string             `json:"record_sha256"`
	Locator      string             `json:"locator"`
	Outcome      CapturedFixOutcome `json:"outcome"`
	SHA256       string             `json:"sha256,omitempty"`
	Size         int64              `json:"size,omitempty"`
	Source       string             `json:"source,omitempty"`
	ArchivePath  string             `json:"archive_path,omitempty"`
}

// Empty reports whether the projection carries no captured material, frozen
// subject list, build input or resolved build target.
func (p InvestigationProjection) Empty() bool {
	return len(p.Records) == 0 && len(p.Fixes) == 0 && len(p.AffectedSymbols) == 0 && len(p.Build) == 0 &&
		p.BuildTarget == nil && p.ReleaseScope == nil && p.ReleaseScopeBinding == nil && p.Profile == nil &&
		len(p.Requirements) == 0 && p.RequirementBinding == nil &&
		len(p.SupplementalAdvisoryRelations) == 0 && p.LauncherAuthority == nil
}

// Inputs rebuilds the metadata-only captured set from a persisted
// projection. Raw bytes are absent; decision-scope derivation and archive
// verification only need identity, digest and provenance.
func (p InvestigationProjection) Inputs() (InvestigationInputs, error) {
	if p.SchemaVersion != InvestigationInputsSchemaVersion {
		return InvestigationInputs{}, fmt.Errorf("investigation inputs projection schema %q is not %s", p.SchemaVersion, InvestigationInputsSchemaVersion)
	}
	in := InvestigationInputs{
		AffectedSymbols:               cloneAffectedSymbols(p.AffectedSymbols),
		Build:                         append(json.RawMessage(nil), p.Build...),
		BuildTarget:                   cloneBuildTarget(p.BuildTarget),
		ReleaseScope:                  cloneReleasePackageScope(p.ReleaseScope),
		ReleaseScopeBinding:           cloneReleasePackageScopeBinding(p.ReleaseScopeBinding),
		Profile:                       cloneTriageProfile(p.Profile),
		Requirements:                  clonePrerequisiteRequirements(p.Requirements),
		RequirementBinding:            cloneRequirementBinding(p.RequirementBinding),
		SupplementalAdvisoryRelations: cloneSupplementalAdvisoryRelations(p.SupplementalAdvisoryRelations),
	}
	if p.LauncherAuthority != nil {
		in.LauncherAuthority = &CapturedLauncherAuthority{
			SHA256: p.LauncherAuthority.SHA256,
			Size:   p.LauncherAuthority.Size,
		}
	}
	for _, r := range p.Records {
		in.Records = append(in.Records, CapturedRecord{
			RecordID: r.RecordID, Aliases: append([]string(nil), r.Aliases...),
			SHA256: r.SHA256, Size: r.Size, Source: r.Source, Partial: r.Partial,
		})
	}
	for _, f := range p.Fixes {
		in.Fixes = append(in.Fixes, CapturedFix{
			RecordID: f.RecordID, RecordSHA256: f.RecordSHA256, Locator: f.Locator, Outcome: f.Outcome,
			SHA256: f.SHA256, Size: f.Size, Source: f.Source,
		})
	}
	if in.RequirementBinding != nil && len(in.Requirements) == 0 {
		in.Requirements = clonePrerequisiteRequirements(in.RequirementBinding.Requirements)
	}
	if in.RequirementBinding != nil && len(in.SupplementalAdvisoryRelations) == 0 {
		in.SupplementalAdvisoryRelations = cloneSupplementalAdvisoryRelations(in.RequirementBinding.SupplementalAdvisoryRelations)
	}
	if err := in.Validate(); err != nil {
		return InvestigationInputs{}, err
	}
	return in, nil
}

// Validate checks the captured-set contract: canonical unique identities,
// declared digests and sizes, complete captured bytes when they are present,
// fix ownership by a declared record digest and explicit fix outcomes. A
// metadata-only set (rebuilt from a persisted projection) validates the same
// identity/ownership rules; it never invents bytes.
func (in InvestigationInputs) Validate() error {
	if err := validateAffectedSymbols(in.AffectedSymbols); err != nil {
		return fmt.Errorf("investigation inputs: %w", err)
	}
	if in.Profile != nil {
		if err := in.Profile.Validate(); err != nil {
			return fmt.Errorf("investigation inputs: profile: %w", err)
		}
	}
	if in.RequirementBinding != nil {
		if err := ValidatePrerequisiteRequirementBinding(*in.RequirementBinding); err != nil {
			return fmt.Errorf("investigation inputs: requirement binding: %w", err)
		}
		if in.Profile != nil && profileDigestOf(in.Profile) != in.RequirementBinding.ProfileDigest {
			return fmt.Errorf("investigation inputs: profile digest %s does not match the requirement binding %s", profileDigestOf(in.Profile), in.RequirementBinding.ProfileDigest)
		}
		if len(in.Requirements) > 0 && CanonicalPrerequisiteRequirementsHash(in.Requirements) != in.RequirementBinding.RequirementsHash {
			return fmt.Errorf("investigation inputs: requirements do not match the requirement binding")
		}
		if len(in.SupplementalAdvisoryRelations) > 0 &&
			hashCanonical(canonicalSupplementalAdvisoryRelations(in.SupplementalAdvisoryRelations)) !=
				hashCanonical(canonicalSupplementalAdvisoryRelations(in.RequirementBinding.SupplementalAdvisoryRelations)) {
			return fmt.Errorf("investigation inputs: supplemental advisory relations do not match the requirement binding")
		}
	}
	relations := in.SupplementalAdvisoryRelations
	if len(relations) == 0 && in.RequirementBinding != nil {
		relations = in.RequirementBinding.SupplementalAdvisoryRelations
	}
	if len(relations) > 0 {
		if err := validateSupplementalRelationRoles(relations); err != nil {
			return fmt.Errorf("investigation inputs: supplemental advisory relation: %w", err)
		}
		digests := map[string]bool{}
		for _, record := range in.Records {
			digests[strings.ToLower(strings.TrimSpace(record.SHA256))] = true
		}
		seen := map[string]bool{}
		for i, relation := range relations {
			if err := relation.validate(); err != nil {
				return fmt.Errorf("investigation inputs: supplemental advisory relation %d: %w", i, err)
			}
			if in.RequirementBinding != nil &&
				!strings.EqualFold(relation.PrimaryAdvisoryDigest, in.RequirementBinding.PrimaryAdvisoryDigest) {
				return fmt.Errorf("investigation inputs: supplemental advisory relation %d is bound to a different primary advisory", i)
			}
			supplementalDigest, err := normalizedDigest(relation.SupplementalAdvisoryDigest)
			if err != nil {
				return fmt.Errorf("investigation inputs: supplemental advisory relation %d: %w", i, err)
			}
			if !digests[supplementalDigest] {
				return fmt.Errorf("investigation inputs: supplemental advisory relation %d supplemental digest is not in the captured record set", i)
			}
			if seen[relation.canonicalKey()] {
				return fmt.Errorf("investigation inputs: supplemental advisory relation %d is ambiguous: an identical relation is declared more than once", i)
			}
			seen[relation.canonicalKey()] = true
		}
	}
	for _, requirement := range in.Requirements {
		if !requirement.Kind.Valid() {
			return fmt.Errorf("investigation inputs: invalid prerequisite requirement kind %q", requirement.Kind)
		}
		if requirement.effectiveSubject() == "" {
			return fmt.Errorf("investigation inputs: prerequisite requirement %q has no subject", requirement.Kind)
		}
		if requirement.Descriptor != nil {
			if err := requirement.Descriptor.Validate(); err != nil {
				return fmt.Errorf("investigation inputs: prerequisite requirement descriptor: %w", err)
			}
		}
		if requirement.AdvisoryDigest != "" && len(in.Records) > 0 {
			matched := false
			for _, rec := range in.Records {
				if rec.SHA256 == requirement.AdvisoryDigest {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("investigation inputs: prerequisite requirement is bound to an advisory digest not present in the captured record set")
			}
		}
	}
	if len(in.Build) > 0 {
		trimmed := bytes.TrimSpace(in.Build)
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return errors.New("investigation inputs: build input must be a JSON object")
		}
	}
	if in.BuildTarget != nil {
		if err := in.BuildTarget.Validate(); err != nil {
			return fmt.Errorf("investigation inputs: build target: %w", err)
		}
		if !in.BuildTarget.Scoped() {
			return fmt.Errorf("investigation inputs: build target source %q is analysis context, not a product build", in.BuildTarget.Source)
		}
	}
	if in.ReleaseScope != nil {
		if err := in.ReleaseScope.Validate(); err != nil {
			return fmt.Errorf("investigation inputs: release scope: %w", err)
		}
		if in.BuildTarget != nil {
			target := in.ReleaseScope.Target
			if target.GOOS != in.BuildTarget.GOOS || target.GOARCH != in.BuildTarget.GOARCH ||
				target.CGOEnabled != in.BuildTarget.CGOEnabled ||
				!sameBuildTags(target.BuildTags, in.BuildTarget.BuildTags) {
				return fmt.Errorf("investigation inputs: release scope target %s/%s cgo=%t tags=%v does not match the resolved build target %s/%s cgo=%t tags=%v",
					target.GOOS, target.GOARCH, target.CGOEnabled, target.BuildTags,
					in.BuildTarget.GOOS, in.BuildTarget.GOARCH, in.BuildTarget.CGOEnabled, in.BuildTarget.BuildTags)
			}
		}
	}
	if in.ReleaseScopeBinding != nil {
		if in.ReleaseScope == nil {
			return errors.New("investigation inputs: release scope binding is present without a release scope")
		}
		if err := in.ReleaseScopeBinding.Validate(); err != nil {
			return fmt.Errorf("investigation inputs: release scope binding: %w", err)
		}
		if hashCanonical(in.ReleaseScopeBinding.Scope) != hashCanonical(*in.ReleaseScope) {
			return errors.New("investigation inputs: release scope binding does not describe the pinned release scope")
		}
	}
	identity := map[string]CapturedRecord{}
	byID := map[string]CapturedRecord{}
	supplementalRecords := in.supplementalAdvisoryDigests()
	for i, rec := range in.Records {
		id := canonicalVulnID(rec.RecordID)
		if err := validateCapturedIdentity("record_id", id); err != nil {
			return fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		sha, err := normalizedDigest(rec.SHA256)
		if err != nil {
			return fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		if len(rec.Raw) > 0 {
			if rec.Size != 0 && rec.Size != int64(len(rec.Raw)) {
				return fmt.Errorf("investigation inputs: record %q size %d does not match captured bytes %d", id, rec.Size, len(rec.Raw))
			}
			if got := hashBytes(rec.Raw); got != sha {
				return fmt.Errorf("investigation inputs: record %q digest %s does not match captured bytes %s", id, sha, got)
			}
		} else if rec.Size < 0 {
			return fmt.Errorf("investigation inputs: record %q size %d is negative", id, rec.Size)
		}
		norm := CapturedRecord{RecordID: id, SHA256: sha, Size: rec.Size, Source: rec.Source, Partial: rec.Partial, Raw: rec.Raw}
		seenAliases := map[string]bool{id: true}
		for _, raw := range rec.Aliases {
			alias := canonicalVulnID(raw)
			if err := validateCapturedIdentity("alias", alias); err != nil {
				return fmt.Errorf("investigation inputs: record %q: %w", id, err)
			}
			if seenAliases[alias] {
				return fmt.Errorf("investigation inputs: record %q declares duplicate identity %q", id, alias)
			}
			seenAliases[alias] = true
			norm.Aliases = append(norm.Aliases, alias)
		}
		for _, identityID := range append([]string{id}, norm.Aliases...) {
			if prior, ok := identity[identityID]; ok {
				// A primary advisory and an explicitly designated
				// supplemental document legitimately share aliases. Keep the
				// primary identity mapping; two primaries still conflict.
				if supplementalRecords[prior.SHA256] || supplementalRecords[norm.SHA256] {
					if supplementalRecords[prior.SHA256] && !supplementalRecords[norm.SHA256] {
						identity[identityID] = norm
					}
					continue
				}
				return fmt.Errorf("investigation inputs: duplicate identity %q is declared by records %q and %q (digests %s and %s)", identityID, prior.RecordID, norm.RecordID, prior.SHA256, norm.SHA256)
			}
			identity[identityID] = norm
		}
		if prior, ok := byID[id]; ok {
			return fmt.Errorf("investigation inputs: record %q is declared twice (digests %s and %s)", id, prior.SHA256, sha)
		}
		byID[id] = norm
	}
	fixIdentity := map[string]bool{}
	for i, fix := range in.Fixes {
		id := canonicalVulnID(fix.RecordID)
		if err := validateCapturedIdentity("fix record_id", id); err != nil {
			return fmt.Errorf("investigation inputs: fix %d: %w", i, err)
		}
		if strings.TrimSpace(fix.Locator) == "" {
			return fmt.Errorf("investigation inputs: fix %d: locator is required", i)
		}
		if strings.ContainsAny(fix.Locator, "\r\n\x00") {
			return fmt.Errorf("investigation inputs: fix %d: locator contains control characters", i)
		}
		outcome, err := parseCapturedFixOutcome(string(fix.Outcome))
		if err != nil {
			return fmt.Errorf("investigation inputs: fix %d: %w", i, err)
		}
		owner, ok := byID[id]
		if !ok {
			return fmt.Errorf("investigation inputs: fix %d names undeclared owning record %q", i, id)
		}
		ownerSHA, err := normalizedDigest(fix.RecordSHA256)
		if err != nil {
			return fmt.Errorf("investigation inputs: fix %d: owning record digest: %w", i, err)
		}
		if owner.SHA256 != ownerSHA {
			return fmt.Errorf("investigation inputs: fix %d declares owning record digest %s but record %q has digest %s", i, ownerSHA, id, owner.SHA256)
		}
		switch outcome {
		case CapturedFixCaptured:
			sha, derr := normalizedDigest(fix.SHA256)
			if derr != nil {
				return fmt.Errorf("investigation inputs: fix %d: %w", i, derr)
			}
			if len(fix.Raw) > 0 {
				if got := hashBytes(fix.Raw); got != sha {
					return fmt.Errorf("investigation inputs: fix %q digest %s does not match captured bytes %s", fix.Locator, sha, got)
				}
				if fix.Size != 0 && fix.Size != int64(len(fix.Raw)) {
					return fmt.Errorf("investigation inputs: fix %q size %d does not match captured bytes %d", fix.Locator, fix.Size, len(fix.Raw))
				}
			}
		default:
			if len(fix.Raw) != 0 || strings.TrimSpace(fix.SHA256) != "" {
				return fmt.Errorf("investigation inputs: fix %q with outcome %s must not carry bytes or a digest", fix.Locator, outcome)
			}
		}
		key := id + "\x00" + fix.Locator
		if fixIdentity[key] {
			return fmt.Errorf("investigation inputs: fix locator %q is declared twice for record %q", fix.Locator, id)
		}
		fixIdentity[key] = true
	}
	if err := in.validateLauncherAuthority(); err != nil {
		return fmt.Errorf("investigation inputs: %w", err)
	}
	return nil
}

// WithRecord returns the set extended by one captured record. Re-declaring
// the same identity with the same digest is a no-op (aliases merge);
// conflicting identities fail closed so a foreign document can never
// shadow the selected one.
func (in InvestigationInputs) WithRecord(rec CapturedRecord) (InvestigationInputs, error) {
	norm, err := normalizeCapturedRecord(rec)
	if err != nil {
		return in, err
	}
	out := InvestigationInputs{
		Records:                       append([]CapturedRecord(nil), in.Records...),
		Fixes:                         append([]CapturedFix(nil), in.Fixes...),
		AffectedSymbols:               cloneAffectedSymbols(in.AffectedSymbols),
		Build:                         append(json.RawMessage(nil), in.Build...),
		BuildTarget:                   cloneBuildTarget(in.BuildTarget),
		ReleaseScope:                  cloneReleasePackageScope(in.ReleaseScope),
		ReleaseScopeBinding:           cloneReleasePackageScopeBinding(in.ReleaseScopeBinding),
		Profile:                       cloneTriageProfile(in.Profile),
		Requirements:                  clonePrerequisiteRequirements(in.Requirements),
		SupplementalAdvisoryRelations: cloneSupplementalAdvisoryRelations(in.SupplementalAdvisoryRelations),
		LauncherAuthority:             cloneCapturedLauncherAuthority(in.LauncherAuthority),
	}
	ids := append([]string{norm.RecordID}, norm.Aliases...)
	for _, existing := range out.Records {
		if existing.RecordID == norm.RecordID {
			if existing.SHA256 != norm.SHA256 {
				return in, fmt.Errorf("investigation inputs: record %q already captured with digest %s; refusing different bytes %s", norm.RecordID, existing.SHA256, norm.SHA256)
			}
			merged := existing
			for _, id := range norm.Aliases {
				if !containsString(merged.Aliases, id) && id != merged.RecordID {
					merged.Aliases = append(merged.Aliases, id)
				}
			}
			out.Records = replaceRecord(out.Records, merged)
			return out, out.Validate()
		}
		for _, id := range ids {
			if existing.RecordID == id || containsString(existing.Aliases, id) {
				return in, fmt.Errorf("investigation inputs: identity %q already belongs to record %q with digest %s", id, existing.RecordID, existing.SHA256)
			}
		}
	}
	out.Records = append(out.Records, norm)
	if err := out.Validate(); err != nil {
		return in, err
	}
	return out, nil
}

func replaceRecord(records []CapturedRecord, rec CapturedRecord) []CapturedRecord {
	out := append([]CapturedRecord(nil), records...)
	for i := range out {
		if out[i].RecordID == rec.RecordID {
			out[i] = rec
			return out
		}
	}
	return append(out, rec)
}

// CapturedRecordFromFrozen projects a Stage 0 frozen advisory document into
// a captured record. The complete bytes are required and must reproduce the
// frozen digest exactly; a mismatch is drift, never a different advisory.
func CapturedRecordFromFrozen(rec vulnerability.FrozenAdvisory, raw []byte) (CapturedRecord, error) {
	id := firstNonEmpty(strings.TrimSpace(rec.ResolvedID), strings.TrimSpace(rec.ID))
	if id == "" {
		return CapturedRecord{}, errors.New("investigation inputs: frozen advisory has no identity")
	}
	if strings.TrimSpace(rec.SHA256) == "" {
		return CapturedRecord{}, fmt.Errorf("investigation inputs: frozen advisory %q carries no digest", id)
	}
	if len(raw) == 0 {
		return CapturedRecord{}, fmt.Errorf("investigation inputs: frozen advisory %q carries no bytes", id)
	}
	if rec.Size > 0 && int64(len(raw)) != rec.Size {
		return CapturedRecord{}, fmt.Errorf("investigation inputs: frozen advisory %q size %d does not match recorded size %d", id, len(raw), rec.Size)
	}
	if got := hashBytes(raw); !strings.EqualFold(got, rec.SHA256) {
		return CapturedRecord{}, fmt.Errorf("investigation inputs: frozen advisory %q digest %s does not match recorded digest %s", id, got, rec.SHA256)
	}
	source := "stage0"
	if rec.Source != "" {
		source = "stage0:" + string(rec.Source)
	}
	return normalizeCapturedRecord(CapturedRecord{
		RecordID: id, SHA256: rec.SHA256, Size: int64(len(raw)),
		Source: source, Partial: rec.Partial, Raw: append([]byte(nil), raw...),
	})
}

// LoadInvestigationInputs reads and strictly validates an
// investigation-inputs.v1 manifest. Referenced files resolve relative to
// the manifest directory; absolute paths, traversal and symlink escapes are
// rejected, and every declared digest and size is checked against the bytes.
func LoadInvestigationInputs(path string) (InvestigationInputs, error) {
	var out InvestigationInputs
	manifestPath := strings.TrimSpace(path)
	if manifestPath == "" {
		return out, errors.New("investigation inputs: manifest path is empty")
	}
	abs, err := filepath.Abs(manifestPath)
	if err != nil {
		return out, fmt.Errorf("investigation inputs: resolve manifest path: %w", err)
	}
	base := filepath.Dir(abs)
	baseReal, err := filepath.EvalSymlinks(base)
	if err != nil {
		return out, fmt.Errorf("investigation inputs: resolve manifest directory: %w", err)
	}
	data, err := readFileCapped(abs, maxInvestigationManifestBytes)
	if err != nil {
		return out, fmt.Errorf("investigation inputs: read manifest: %w", err)
	}
	var manifest investigationManifest
	if err := decodeStrictJSON(data, &manifest); err != nil {
		return out, fmt.Errorf("investigation inputs: manifest: %w", err)
	}
	if manifest.SchemaVersion != InvestigationInputsSchemaVersion {
		return out, fmt.Errorf("investigation inputs: manifest schema %q is not %s", manifest.SchemaVersion, InvestigationInputsSchemaVersion)
	}
	out.Build = append(json.RawMessage(nil), manifest.Build...)
	out.ReleaseScope = cloneReleasePackageScope(manifest.ReleaseScope)
	out.ReleaseScopeBinding = cloneReleasePackageScopeBinding(manifest.ReleaseScopeBinding)
	out.AffectedSymbols = cloneAffectedSymbols(manifest.AffectedSymbols)
	out.Requirements = clonePrerequisiteRequirements(manifest.Requirements)
	out.RequirementBinding = cloneRequirementBinding(manifest.RequirementBinding)
	out.SupplementalAdvisoryRelations = cloneSupplementalAdvisoryRelations(manifest.SupplementalAdvisoryRelations)
	if len(out.SupplementalAdvisoryRelations) == 0 && out.RequirementBinding != nil {
		out.SupplementalAdvisoryRelations = cloneSupplementalAdvisoryRelations(out.RequirementBinding.SupplementalAdvisoryRelations)
	}
	if manifest.Profile != nil {
		profile := *manifest.Profile
		suppliedDigest := strings.TrimSpace(profile.SHA256)
		profile = NewTriageProfile(profile)
		if suppliedDigest != "" && suppliedDigest != profile.SHA256 {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: profile %q digest %s does not match its recomputed identity %s", profile.ID, suppliedDigest, profile.SHA256)
		}
		if profile.Kind == TriageProfileDeployment && profile.Verified {
			return InvestigationInputs{}, errors.New("investigation inputs: an operator-supplied profile cannot mark a deployment verified; deployment verification requires observed evidence")
		}
		out.Profile = &profile
	}
	// Derived requirements and a binding are code-owned. A manifest may
	// round-trip an already prepared projection, but it may not hand in
	// structured requirements as if derivation had produced them.
	for i, requirement := range out.Requirements {
		if requirement.Provenance == PrerequisiteRequirementStructured {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: requirement %d declares structured provenance; structured requirements must be derived from the pinned advisory", i)
		}
		if requirement.Provenance == "" {
			requirement.Provenance = PrerequisiteRequirementReviewed
		}
		if requirement.Descriptor == nil {
			requirement.Descriptor = &ReviewedRequirementDescriptor{
				Source: "investigation-inputs", Locator: "requirement:" + requirement.effectiveSubject(),
			}
		}
		out.Requirements[i] = requirement
	}
	if manifest.LauncherAuthority != nil {
		ref, err := resolveContainedFile(baseReal, manifest.LauncherAuthority.Path)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: launcher authority: %w", err)
		}
		raw, err := readFileCapped(ref, maxLauncherAuthorityBytes)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: launcher authority: %w", err)
		}
		sha, err := normalizedDigest(manifest.LauncherAuthority.SHA256)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: launcher authority: %w", err)
		}
		if got := hashBytes(raw); got != sha {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: launcher authority: digest %s does not match declared %s", got, sha)
		}
		if manifest.LauncherAuthority.Size != nil && *manifest.LauncherAuthority.Size != int64(len(raw)) {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: launcher authority: size %d does not match declared %d", len(raw), *manifest.LauncherAuthority.Size)
		}
		out.LauncherAuthority = &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw}
	}
	for i, mr := range manifest.Records {
		ref, err := resolveContainedFile(baseReal, mr.Path)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		raw, err := readFileCapped(ref, maxInvestigationMaterialBytes)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		sha, err := normalizedDigest(mr.SHA256)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		if got := hashBytes(raw); got != sha {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d (%s): digest %s does not match declared %s", i, mr.RecordID, got, sha)
		}
		if mr.Size != nil && *mr.Size != int64(len(raw)) {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d (%s): size %d does not match declared %d", i, mr.RecordID, len(raw), *mr.Size)
		}
		rec, err := normalizeCapturedRecord(CapturedRecord{
			RecordID: mr.RecordID, Aliases: mr.Aliases, SHA256: sha,
			Size: int64(len(raw)), Source: mr.Source, Partial: mr.Partial, Raw: raw,
		})
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: record %d: %w", i, err)
		}
		out.Records = append(out.Records, rec)
	}
	for i, mf := range manifest.Fixes {
		outcome, err := parseCapturedFixOutcome(mf.Outcome)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d: %w", i, err)
		}
		fix := CapturedFix{
			RecordID: mf.RecordID, RecordSHA256: mf.RecordSHA256,
			Locator: mf.Locator, Outcome: outcome, Source: mf.Source,
		}
		switch outcome {
		case CapturedFixCaptured:
			if strings.TrimSpace(mf.Path) == "" {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d (%s): captured outcome requires a path", i, mf.Locator)
			}
			sha, derr := normalizedDigest(mf.SHA256)
			if derr != nil {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d: %w", i, derr)
			}
			ref, rerr := resolveContainedFile(baseReal, mf.Path)
			if rerr != nil {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d: %w", i, rerr)
			}
			raw, rerr := readFileCapped(ref, maxInvestigationMaterialBytes)
			if rerr != nil {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d: %w", i, rerr)
			}
			if got := hashBytes(raw); got != sha {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d (%s): digest %s does not match declared %s", i, mf.Locator, got, sha)
			}
			if mf.Size != nil && *mf.Size != int64(len(raw)) {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d (%s): size %d does not match declared %d", i, mf.Locator, len(raw), *mf.Size)
			}
			fix.SHA256, fix.Size, fix.Raw = sha, int64(len(raw)), raw
		default:
			if mf.Path != "" || mf.SHA256 != "" || mf.Size != nil {
				return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d (%s): %s outcome must not carry a path or digest", i, mf.Locator, outcome)
			}
		}
		norm, err := normalizeCapturedFix(fix)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("investigation inputs: fix %d: %w", i, err)
		}
		out.Fixes = append(out.Fixes, norm)
	}
	if err := out.Validate(); err != nil {
		return InvestigationInputs{}, err
	}
	return out, nil
}

type investigationManifest struct {
	SchemaVersion   string                        `json:"schema_version"`
	Records         []investigationManifestRecord `json:"records,omitempty"`
	Fixes           []investigationManifestFix    `json:"fixes,omitempty"`
	AffectedSymbols []AffectedSymbol              `json:"affected_symbols,omitempty"`
	Build           json.RawMessage               `json:"build,omitempty"`
	ReleaseScope    *affected.ReleasePackageScope `json:"release_scope,omitempty"`
	// ReleaseScopeBinding is accepted only as the exact prepared identity of
	// ReleaseScope; it is revalidated and never reconstructed here.
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding `json:"release_scope_binding,omitempty"`
	// Profile is the one selected profile definition. Its digest is
	// recomputed from the identity and pinned material and must match any
	// supplied digest.
	Profile *TriageProfile `json:"profile,omitempty"`
	// Requirements are reviewed necessity descriptors, not derived
	// structured requirements. Derivation remains code-owned.
	Requirements []PrerequisiteRequirement `json:"requirements,omitempty"`
	// RequirementBinding is accepted only for a strictly verified prepared
	// projection round-trip; a manifest that supplies it must match the
	// captured bytes, profile and requirement list.
	RequirementBinding *PrerequisiteRequirementBinding `json:"requirement_binding,omitempty"`
	// SupplementalAdvisoryRelations are reviewed cross-document locators
	// resolved only against captured records by requirement derivation.
	SupplementalAdvisoryRelations []SupplementalAdvisoryRelation `json:"supplemental_advisory_relations,omitempty"`
	// LauncherAuthority is the optional exact reviewed authority blob. It
	// resolves like every other contained material and is never source text.
	LauncherAuthority *investigationManifestMaterialRef `json:"launcher_authority,omitempty"`
}

type investigationManifestMaterialRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   *int64 `json:"size,omitempty"`
}

type investigationManifestRecord struct {
	RecordID string   `json:"record_id"`
	Aliases  []string `json:"aliases,omitempty"`
	Path     string   `json:"path"`
	SHA256   string   `json:"sha256"`
	Size     *int64   `json:"size,omitempty"`
	Source   string   `json:"source,omitempty"`
	Partial  bool     `json:"partial,omitempty"`
}

type investigationManifestFix struct {
	RecordID     string `json:"record_id"`
	RecordSHA256 string `json:"record_sha256"`
	Locator      string `json:"locator"`
	Outcome      string `json:"outcome"`
	Path         string `json:"path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Size         *int64 `json:"size,omitempty"`
	Source       string `json:"source,omitempty"`
}

func normalizeCapturedRecord(rec CapturedRecord) (CapturedRecord, error) {
	id := canonicalVulnID(rec.RecordID)
	if err := validateCapturedIdentity("record_id", id); err != nil {
		return CapturedRecord{}, err
	}
	sha, err := normalizedDigest(rec.SHA256)
	if err != nil {
		return CapturedRecord{}, err
	}
	if len(rec.Raw) == 0 {
		return CapturedRecord{}, fmt.Errorf("record %q carries no captured bytes", id)
	}
	if rec.Size != 0 && rec.Size != int64(len(rec.Raw)) {
		return CapturedRecord{}, fmt.Errorf("record %q size %d does not match captured bytes %d", id, rec.Size, len(rec.Raw))
	}
	if got := hashBytes(rec.Raw); got != sha {
		return CapturedRecord{}, fmt.Errorf("record %q digest %s does not match captured bytes %s", id, sha, got)
	}
	aliases := make([]string, 0, len(rec.Aliases))
	seen := map[string]bool{id: true}
	for _, raw := range rec.Aliases {
		alias := canonicalVulnID(raw)
		if err := validateCapturedIdentity("alias", alias); err != nil {
			return CapturedRecord{}, err
		}
		if seen[alias] {
			continue
		}
		seen[alias] = true
		aliases = append(aliases, alias)
	}
	source := strings.TrimSpace(rec.Source)
	if source == "" {
		source = "investigation-inputs"
	}
	return CapturedRecord{
		RecordID: id, Aliases: aliases, SHA256: sha, Size: int64(len(rec.Raw)),
		Source: source, Partial: rec.Partial, Raw: append([]byte(nil), rec.Raw...),
	}, nil
}

func normalizeCapturedFix(fix CapturedFix) (CapturedFix, error) {
	recID := canonicalVulnID(fix.RecordID)
	if err := validateCapturedIdentity("fix record_id", recID); err != nil {
		return CapturedFix{}, err
	}
	if strings.TrimSpace(fix.Locator) == "" {
		return CapturedFix{}, errors.New("fix locator is required")
	}
	if len(fix.Locator) > 2048 {
		return CapturedFix{}, errors.New("fix locator is longer than 2048 bytes")
	}
	if strings.ContainsAny(fix.Locator, "\r\n\x00") {
		return CapturedFix{}, errors.New("fix locator contains control characters")
	}
	outcome, err := parseCapturedFixOutcome(string(fix.Outcome))
	if err != nil {
		return CapturedFix{}, err
	}
	out := CapturedFix{
		RecordID: recID, Locator: strings.TrimSpace(fix.Locator), Outcome: outcome,
		Source: strings.TrimSpace(fix.Source),
	}
	switch outcome {
	case CapturedFixCaptured:
		sha, derr := normalizedDigest(fix.SHA256)
		if derr != nil {
			return CapturedFix{}, derr
		}
		if len(fix.Raw) == 0 {
			return CapturedFix{}, fmt.Errorf("fix %q for record %q carries no captured bytes", out.Locator, recID)
		}
		if got := hashBytes(fix.Raw); got != sha {
			return CapturedFix{}, fmt.Errorf("fix %q digest %s does not match captured bytes %s", out.Locator, sha, got)
		}
		out.RecordSHA256 = strings.TrimSpace(fix.RecordSHA256)
		out.SHA256, out.Size, out.Raw = sha, int64(len(fix.Raw)), append([]byte(nil), fix.Raw...)
	default:
		if len(fix.Raw) != 0 || strings.TrimSpace(fix.SHA256) != "" {
			return CapturedFix{}, fmt.Errorf("fix %q with outcome %s must not carry bytes or a digest", out.Locator, outcome)
		}
		out.RecordSHA256 = strings.TrimSpace(fix.RecordSHA256)
	}
	ownerSHA, derr := normalizedDigest(out.RecordSHA256)
	if derr != nil {
		return CapturedFix{}, fmt.Errorf("fix %q: owning record digest: %w", out.Locator, derr)
	}
	out.RecordSHA256 = ownerSHA
	return out, nil
}

func parseCapturedFixOutcome(raw string) (CapturedFixOutcome, error) {
	switch CapturedFixOutcome(strings.TrimSpace(strings.ToLower(raw))) {
	case CapturedFixCaptured:
		return CapturedFixCaptured, nil
	case CapturedFixMissing:
		return CapturedFixMissing, nil
	case CapturedFixUnavailable:
		return CapturedFixUnavailable, nil
	default:
		return "", fmt.Errorf("fix outcome %q is not one of captured, missing, unavailable", raw)
	}
}

func validateCapturedIdentity(field, id string) error {
	if id == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(id) > 200 {
		return fmt.Errorf("%s is longer than 200 bytes", field)
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%s %q contains whitespace or control characters", field, id)
		}
	}
	return nil
}

func normalizedDigest(raw string) (string, error) {
	sha := strings.ToLower(strings.TrimSpace(raw))
	if len(sha) != 64 {
		return "", fmt.Errorf("sha256 %q is not 64 hex characters", raw)
	}
	for _, c := range sha {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("sha256 %q is not lowercase hex", raw)
		}
	}
	return sha, nil
}

func investigationArchivePath(sha string) string {
	if strings.TrimSpace(sha) == "" {
		return ""
	}
	return filepath.ToSlash(filepath.Join(investigationArchiveDir, sha))
}

func resolveContainedFile(baseReal, rel string) (string, error) {
	raw := strings.TrimSpace(rel)
	if raw == "" {
		return "", errors.New("referenced path is required")
	}
	if filepath.IsAbs(raw) || filepath.VolumeName(raw) != "" {
		return "", fmt.Errorf("referenced path %q is absolute; paths resolve relative to the manifest", raw)
	}
	clean := filepath.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("referenced path %q escapes the manifest directory", raw)
	}
	joined := filepath.Join(baseReal, clean)
	if !pathContains(baseReal, joined) {
		return "", fmt.Errorf("referenced path %q escapes the manifest directory", raw)
	}
	real, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", fmt.Errorf("referenced path %q: %w", raw, err)
	}
	if !pathContains(baseReal, real) {
		return "", fmt.Errorf("referenced path %q resolves outside the manifest directory (symlink escape)", raw)
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("referenced path %q: %w", raw, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("referenced path %q is not a regular file", raw)
	}
	return real, nil
}

func readFileCapped(path string, max int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s is %d bytes, above the %d byte limit", path, info.Size(), max)
	}
	return os.ReadFile(path)
}

func decodeStrictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value after the manifest object")
		}
		return fmt.Errorf("trailing data after the manifest object: %w", err)
	}
	return nil
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// InvestigationInputsArtifactName is the run-relative metadata projection
// of the captured set. Complete bytes live beside it under
// materials/<sha256>; neither artifact grants proof authority.
const InvestigationInputsArtifactName = "investigation-inputs.json"

// PromptInputArtifactName is the run-relative copy of the exact prompt
// surface the first investigator exchange used.
const PromptInputArtifactName = "prompt-input.json"

// WriteInvestigationInputs preserves the complete captured material bytes
// in the digest-addressed archive under dir and writes the metadata
// projection next to them. The archive is independent of the transport
// read bound: a bounded read_material slice never truncates the source.
func (w ArtifactWriter) WriteInvestigationInputs(ctx context.Context, dir string, in InvestigationInputs) error {
	return writeInvestigationArtifacts(ctx, dir, in)
}

func writeInvestigationArtifacts(ctx context.Context, dir string, in InvestigationInputs) error {
	if in.Empty() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	proj := in.Projection()
	if err := verifyProjectionShape(proj); err != nil {
		return err
	}
	if err := in.validateLauncherAuthority(); err != nil {
		return fmt.Errorf("agenttriage: %w", err)
	}
	if in.LauncherAuthority != nil && len(in.LauncherAuthority.Raw) == 0 {
		return errors.New("agenttriage: launcher authority has no captured bytes")
	}
	written := map[string]bool{}
	writeBlob := func(sha string, raw []byte) error {
		if written[sha] {
			return nil
		}
		if len(raw) == 0 {
			return fmt.Errorf("agenttriage: captured material %s has no bytes", sha)
		}
		if got := hashBytes(raw); got != sha {
			return fmt.Errorf("agenttriage: captured material digest %s does not match bytes %s", sha, got)
		}
		written[sha] = true
		if err := os.MkdirAll(filepath.Join(dir, investigationArchiveDir), 0o755); err != nil {
			return fmt.Errorf("agenttriage: create material archive: %w", err)
		}
		return writeFileAtomic(ctx, filepath.Join(dir, investigationArchiveDir, sha), raw)
	}
	for _, r := range in.Records {
		if err := writeBlob(r.SHA256, r.Raw); err != nil {
			return err
		}
	}
	for _, f := range in.Fixes {
		if f.Outcome != CapturedFixCaptured {
			continue
		}
		if err := writeBlob(f.SHA256, f.Raw); err != nil {
			return err
		}
	}
	if in.LauncherAuthority != nil {
		if err := writeBlob(in.LauncherAuthority.SHA256, in.LauncherAuthority.Raw); err != nil {
			return err
		}
	}
	if err := writeJSONAtomic(ctx, filepath.Join(dir, InvestigationInputsArtifactName), proj); err != nil {
		return err
	}
	return nil
}

func verifyProjectionShape(proj InvestigationProjection) error {
	if proj.SchemaVersion != InvestigationInputsSchemaVersion {
		return fmt.Errorf("agenttriage: investigation inputs projection schema %q is not %s", proj.SchemaVersion, InvestigationInputsSchemaVersion)
	}
	if _, err := proj.Inputs(); err != nil {
		return fmt.Errorf("agenttriage: %w", err)
	}
	if proj.RequirementBinding != nil {
		if err := ValidatePrerequisiteRequirementBinding(*proj.RequirementBinding); err != nil {
			return fmt.Errorf("agenttriage: requirement binding: %w", err)
		}
		if proj.Profile != nil && profileDigestOf(proj.Profile) != proj.RequirementBinding.ProfileDigest {
			return fmt.Errorf("agenttriage: requirement binding profile digest does not match the projection profile")
		}
		if len(proj.Requirements) > 0 && CanonicalPrerequisiteRequirementsHash(proj.Requirements) != proj.RequirementBinding.RequirementsHash {
			return fmt.Errorf("agenttriage: requirements do not match the requirement binding")
		}
	}
	for _, r := range proj.Records {
		want := investigationArchivePath(r.SHA256)
		if r.ArchivePath != want {
			return fmt.Errorf("agenttriage: record %q archive path %q is not the digest-addressed %q", r.RecordID, r.ArchivePath, want)
		}
	}
	for _, f := range proj.Fixes {
		switch f.Outcome {
		case CapturedFixCaptured:
			want := investigationArchivePath(f.SHA256)
			if f.ArchivePath != want {
				return fmt.Errorf("agenttriage: fix %q archive path %q is not the digest-addressed %q", f.Locator, f.ArchivePath, want)
			}
		default:
			if f.ArchivePath != "" || f.SHA256 != "" {
				return fmt.Errorf("agenttriage: fix %q with outcome %s must not carry an archive path or digest", f.Locator, f.Outcome)
			}
		}
	}
	if proj.LauncherAuthority != nil {
		sha, err := normalizedDigest(proj.LauncherAuthority.SHA256)
		if err != nil {
			return fmt.Errorf("agenttriage: launcher authority: %w", err)
		}
		if proj.LauncherAuthority.Size <= 0 || proj.LauncherAuthority.Size > maxLauncherAuthorityBytes {
			return fmt.Errorf("agenttriage: launcher authority size %d is outside the 1..%d byte bound", proj.LauncherAuthority.Size, maxLauncherAuthorityBytes)
		}
		if want := investigationArchivePath(sha); proj.LauncherAuthority.ArchivePath != want {
			return fmt.Errorf("agenttriage: launcher authority archive path %q is not the digest-addressed %q", proj.LauncherAuthority.ArchivePath, want)
		}
	}
	return nil
}

// ReadInvestigationProjection loads and fully verifies the persisted
// metadata projection plus every archived material blob. A missing
// projection returns (nil, nil): historical runs predate it. A present but
// tampered projection or archive is a technical error.
func ReadInvestigationProjection(dir string) (*InvestigationProjection, error) {
	path := filepath.Join(dir, InvestigationInputsArtifactName)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agenttriage: read %s: %w", InvestigationInputsArtifactName, err)
	}
	var proj InvestigationProjection
	if err := decodeStrictJSON(data, &proj); err != nil {
		return nil, fmt.Errorf("agenttriage: %s does not parse: %w", InvestigationInputsArtifactName, err)
	}
	if err := verifyProjectionShape(proj); err != nil {
		return nil, err
	}
	for _, r := range proj.Records {
		if err := verifyArchivedBlob(dir, r.ArchivePath, r.SHA256, r.Size, "record", r.RecordID); err != nil {
			return nil, err
		}
	}
	for _, f := range proj.Fixes {
		if f.Outcome != CapturedFixCaptured {
			continue
		}
		if err := verifyArchivedBlob(dir, f.ArchivePath, f.SHA256, f.Size, "fix", f.Locator); err != nil {
			return nil, err
		}
	}
	if proj.LauncherAuthority != nil {
		raw, err := readVerifiedArchivedBlob(dir, proj.LauncherAuthority.ArchivePath,
			proj.LauncherAuthority.SHA256, proj.LauncherAuthority.Size, maxLauncherAuthorityBytes,
			"launcher authority", LauncherAuthoritySchema)
		if err != nil {
			return nil, err
		}
		in, err := proj.Inputs()
		if err != nil {
			return nil, err
		}
		in.LauncherAuthority.Raw = raw
		if err := in.Validate(); err != nil {
			return nil, fmt.Errorf("agenttriage: launcher authority: %w", err)
		}
	}
	if proj.RequirementBinding != nil {
		for i := range proj.RequirementBinding.SupplementalAdvisoryRelations {
			relation := &proj.RequirementBinding.SupplementalAdvisoryRelations[i]
			var record *CapturedRecordProjection
			for j := range proj.Records {
				if strings.EqualFold(strings.TrimSpace(proj.Records[j].SHA256), relation.SupplementalAdvisoryDigest) {
					record = &proj.Records[j]
					break
				}
			}
			if record == nil {
				return nil, fmt.Errorf("agenttriage: supplemental advisory relation %d has no archived captured record for digest %s",
					i, relation.SupplementalAdvisoryDigest)
			}
			raw, err := readVerifiedArchivedBlob(dir, record.ArchivePath, record.SHA256, record.Size,
				maxInvestigationMaterialBytes, "record", record.RecordID)
			if err != nil {
				return nil, err
			}
			relation.Raw = raw
			if err := relation.validate(); err != nil {
				return nil, fmt.Errorf("agenttriage: supplemental advisory relation %d: %w", i, err)
			}
		}
	}
	return &proj, nil
}

// ReadInvestigationInputs loads a persisted projection and resolves every
// digest-addressed archive blob back into Raw. It is the self-contained case
// reader: no operator manifest or neighboring case is consulted.
func ReadInvestigationInputs(dir string) (InvestigationInputs, error) {
	proj, err := ReadInvestigationProjection(dir)
	if err != nil {
		return InvestigationInputs{}, err
	}
	if proj == nil {
		return InvestigationInputs{}, nil
	}
	in, err := proj.Inputs()
	if err != nil {
		return InvestigationInputs{}, err
	}
	for i := range in.Records {
		if strings.TrimSpace(in.Records[i].SHA256) == "" {
			continue
		}
		data, err := readFileCapped(filepath.Join(dir, filepath.FromSlash(investigationArchivePath(in.Records[i].SHA256))), maxInvestigationMaterialBytes)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: read archived record %q: %w", in.Records[i].RecordID, err)
		}
		if got := hashBytes(data); got != in.Records[i].SHA256 {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: archived record %q drifted: %s != %s", in.Records[i].RecordID, got, in.Records[i].SHA256)
		}
		in.Records[i].Raw = data
	}
	for i := range in.Fixes {
		if in.Fixes[i].Outcome != CapturedFixCaptured {
			continue
		}
		data, err := readFileCapped(filepath.Join(dir, filepath.FromSlash(investigationArchivePath(in.Fixes[i].SHA256))), maxInvestigationMaterialBytes)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: read archived fix %q: %w", in.Fixes[i].Locator, err)
		}
		if got := hashBytes(data); got != in.Fixes[i].SHA256 {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: archived fix %q drifted: %s != %s", in.Fixes[i].Locator, got, in.Fixes[i].SHA256)
		}
		in.Fixes[i].Raw = data
	}
	if in.LauncherAuthority != nil {
		data, err := readFileCapped(filepath.Join(dir, filepath.FromSlash(investigationArchivePath(in.LauncherAuthority.SHA256))), maxLauncherAuthorityBytes)
		if err != nil {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: read archived launcher authority: %w", err)
		}
		if got := hashBytes(data); got != in.LauncherAuthority.SHA256 {
			return InvestigationInputs{}, fmt.Errorf("agenttriage: archived launcher authority drifted: %s != %s", got, in.LauncherAuthority.SHA256)
		}
		in.LauncherAuthority.Raw = data
	}
	if err := in.Validate(); err != nil {
		return InvestigationInputs{}, fmt.Errorf("agenttriage: %w", err)
	}
	return in, nil
}

func verifyArchivedBlob(dir, archivePath, sha string, size int64, kind, identity string) error {
	_, err := readVerifiedArchivedBlob(dir, archivePath, sha, size, maxInvestigationMaterialBytes, kind, identity)
	return err
}

// readVerifiedArchivedBlob resolves one digest-addressed blob inside the
// material archive, verifies its recorded size and digest, and returns the
// complete bytes. A caller-specific cap can be tighter than the general
// material limit (the launcher authority is 64 KiB).
func readVerifiedArchivedBlob(dir, archivePath, sha string, size, max int64, kind, identity string) ([]byte, error) {
	rel := filepath.FromSlash(archivePath)
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "..") || !pathContains(filepath.Join(dir, investigationArchiveDir), filepath.Join(dir, rel)) {
		return nil, fmt.Errorf("agenttriage: %s %q archive path %q escapes the material archive", kind, identity, archivePath)
	}
	data, err := readFileCapped(filepath.Join(dir, rel), max)
	if err != nil {
		return nil, fmt.Errorf("agenttriage: %s %q archived material %s is missing or unreadable: %w", kind, identity, archivePath, err)
	}
	if size > 0 && int64(len(data)) != size {
		return nil, fmt.Errorf("agenttriage: %s %q archived material drifted: recorded size %d, now %d", kind, identity, size, len(data))
	}
	if got := hashBytes(data); got != sha {
		return nil, fmt.Errorf("agenttriage: %s %q archived material drifted: recorded sha256 %s, recomputed %s", kind, identity, sha, got)
	}
	return data, nil
}

// CopyInvestigationArchive copies every digest-addressed material blob from
// one run directory into another, preserving the archive as recorded. A
// replay output is itself replayable only when the captured bytes travel
// with it.
func CopyInvestigationArchive(sourceDir, destDir string) error {
	src := filepath.Join(sourceDir, investigationArchiveDir)
	entries, err := os.ReadDir(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agenttriage: read material archive: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if _, err := normalizedDigest(name); err != nil {
			return fmt.Errorf("agenttriage: material archive entry %q is not a digest-addressed blob", name)
		}
		data, rerr := readFileCapped(filepath.Join(src, name), maxInvestigationMaterialBytes)
		if rerr != nil {
			return fmt.Errorf("agenttriage: read archived material %s: %w", name, rerr)
		}
		if got := hashBytes(data); got != name {
			return fmt.Errorf("agenttriage: archived material %s drifted: recomputed %s", name, got)
		}
		if err := os.MkdirAll(filepath.Join(destDir, investigationArchiveDir), 0o755); err != nil {
			return fmt.Errorf("agenttriage: create replay material archive: %w", err)
		}
		if err := writeFileAtomic(context.Background(), filepath.Join(destDir, investigationArchiveDir, name), data); err != nil {
			return err
		}
	}
	return nil
}

func investigationProjectionPtr(in InvestigationInputs) *InvestigationProjection {
	if in.Empty() {
		return nil
	}
	proj := in.Projection()
	return &proj
}

// cloneReleasePackageScope copies a prepared release selection so a decoded
// projection or a caller cannot mutate the pinned fixture state.
// ReleasePackageScope is the adapter-local name for the canonical prepared
// release-recipe selection.
type ReleasePackageScope = affected.ReleasePackageScope

func cloneReleasePackageScope(scope *ReleasePackageScope) *ReleasePackageScope {
	if scope == nil {
		return nil
	}
	out := *scope
	out.Target.BuildTags = append([]string(nil), scope.Target.BuildTags...)
	return &out
}

// cloneReleasePackageScopeBinding copies the independently pinned identity so
// decoded projections and in-memory callers cannot mutate it.
func cloneReleasePackageScopeBinding(binding *affected.ReleasePackageScopeBinding) *affected.ReleasePackageScopeBinding {
	if binding == nil {
		return nil
	}
	out := *binding
	out.Scope.Target.BuildTags = append([]string(nil), binding.Scope.Target.BuildTags...)
	out.Argv = append([]string(nil), binding.Argv...)
	out.Build.BuildTags = append([]string(nil), binding.Build.BuildTags...)
	out.Build.ReplaceDirectives = append([]domain.ReplaceDirective(nil), binding.Build.ReplaceDirectives...)
	return &out
}

// EnsureInvestigationReleaseScopeBinding pins the literal release scope to
// the independently measured Stage 0 build. It never invents a scope or a
// build: an absent scope, an unmetered build or a derivation failure leaves
// the binding absent (module membership then stays UNKNOWN). A prepared
// binding that does not reproduce the measured scope is cleared and reported
// as an input error rather than admitted.
func EnsureInvestigationReleaseScopeBinding(s0 *Stage0Result) error {
	if s0 == nil {
		return errors.New("release scope binding: stage0 result is required")
	}
	inv := &s0.Investigation
	if inv.ReleaseScope == nil {
		if inv.ReleaseScopeBinding != nil {
			inv.ReleaseScopeBinding = nil
			return errors.New("release scope binding is present without a pinned release scope")
		}
		return nil
	}
	measured := s0.Materials.PackageBuild
	if measured == nil || strings.TrimSpace(measured.Repository) == "" || strings.TrimSpace(s0.Snapshot.ContentHash) == "" ||
		measured.ContentHash != s0.Snapshot.ContentHash {
		if inv.ReleaseScopeBinding != nil {
			inv.ReleaseScopeBinding = nil
			return errors.New("prepared release scope binding has no independently measured build for this snapshot")
		}
		return nil
	}
	snapshot := productSnapshotFromMeasuredBuild(*measured, inv.ReleaseScope.Target)
	binding, err := affected.BindReleasePackageScope(measured.Repository, snapshot, *inv.ReleaseScope)
	if err != nil {
		inv.ReleaseScopeBinding = nil
		return fmt.Errorf("release scope binding: %w", err)
	}
	if hashCanonical(binding.Build) != hashCanonical(*measured) {
		inv.ReleaseScopeBinding = nil
		return errors.New("release scope binding does not carry the independently measured build")
	}
	if inv.ReleaseScopeBinding != nil {
		if hashCanonical(*inv.ReleaseScopeBinding) != hashCanonical(binding) {
			inv.ReleaseScopeBinding = nil
			return errors.New("prepared release scope binding does not reproduce from the pinned scope and measured build")
		}
		return nil
	}
	inv.ReleaseScopeBinding = &binding
	return nil
}

// productSnapshotFromMeasuredBuild reconstructs the build-selection snapshot
// an independently measured identity describes. The target is the pinned
// release target with the measured artifact digest, so EffectiveBuildContext
// reproduces the measured identity instead of substituting a local host fact.
func productSnapshotFromMeasuredBuild(build domain.BuildContext, target domain.ProductTarget) domain.ProductSnapshot {
	target.BuildTags = append([]string(nil), target.BuildTags...)
	target.ArtifactSHA256 = build.BinarySHA256
	return domain.ProductSnapshot{
		Repository:        build.Repository,
		Commit:            build.Commit,
		ExternalCommitSHA: build.ExternalCommitSHA,
		ContentHash:       build.ContentHash,
		GoVersion:         build.GoVersion,
		GoModDirective:    build.GoModDirective,
		GOOS:              build.GOOS,
		GOARCH:            build.GOARCH,
		BuildTags:         append([]string(nil), build.BuildTags...),
		CGOEnabled:        build.CGOEnabled,
		VendorMode:        build.VendorMode,
		GoWorkFile:        build.GoWorkFile,
		GoFlags:           build.GoFlags,
		ReplaceDirectives: append([]domain.ReplaceDirective(nil), build.ReplaceDirectives...),
		BinaryPath:        build.BinaryPath,
		Target:            &target,
	}
}

func cloneRequirementBinding(binding *PrerequisiteRequirementBinding) *PrerequisiteRequirementBinding {
	if binding == nil {
		return nil
	}
	cloned := *binding
	cloned.RequestedTarget = cloneTriageTarget(binding.RequestedTarget)
	cloned.Profile = cloneTriageProfile(binding.Profile)
	cloned.Requirements = clonePrerequisiteRequirements(binding.Requirements)
	cloned.SupplementalAdvisoryRelations = cloneSupplementalAdvisoryRelations(binding.SupplementalAdvisoryRelations)
	cloned.Entries = append([]PrerequisiteEntryBinding(nil), binding.Entries...)
	for i := range cloned.Entries {
		cloned.Entries[i].RequirementIndexes = append([]int(nil), binding.Entries[i].RequirementIndexes...)
		cloned.Entries[i].Residual = append([]PrerequisiteObligation(nil), binding.Entries[i].Residual...)
	}
	cloned.ResidualObligations = append([]PrerequisiteObligation(nil), binding.ResidualObligations...)
	return &cloned
}
