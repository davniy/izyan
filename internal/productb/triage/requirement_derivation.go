package triage

// This file owns the one pure derivation of planner requirements from the
// pinned finding, advisory bytes, affected-entry inventory, frozen symbols,
// requested target and selected profile. It is a planning record, never
// evidence: a structured entry says which exact advisory subjects exist, and
// a reviewed descriptor says why a condition not encoded in the advisory is
// necessary. Neither form proves that the condition holds.

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	domain "github.com/davniy/izyan/internal/productb/domain"
)

const (
	// PrerequisiteRequirementsSchemaVersion identifies the persisted
	// prerequisite-requirements.v1 binding.
	PrerequisiteRequirementsSchemaVersion = "prerequisite-requirements.v1"
	// PrerequisiteRequirementDerivationPolicy names the exact inventory
	// rule. Older bindings remain readable as historical artifacts.
	PrerequisiteRequirementDerivationPolicy       = "pinned-advisory-affected-inventory.v2"
	legacyPrerequisiteRequirementDerivationPolicy = "pinned-advisory-affected-inventory.v1"

	// SupplementalAdvisoryRelationSchemaVersion identifies the only
	// accepted supplemental-advisory relation shape. The relation is a
	// reviewed cross-document locator, never a second primary advisory and
	// never evidence that the named operation occurs.
	SupplementalAdvisoryRelationSchemaVersion = "supplemental-advisory-relation.v1"
)

// SupplementalAdvisoryRelation binds one original affected entry of the
// primary advisory to the exact imports[ImportIndex].symbols[SymbolIndex]
// locator of a distinct captured supplemental advisory. It is consulted only
// when the primary entry carries no structured symbol path. Raw is never
// serialized: it is populated from a captured record whose digest must match
// SupplementalAdvisoryDigest, and the complete bytes are rehashed before any
// grounding decision.
type SupplementalAdvisoryRelation struct {
	SchemaVersion              string `json:"schema_version"`
	PrimaryAdvisoryDigest      string `json:"primary_advisory_digest"`
	PrimaryAffectedEntry       string `json:"primary_affected_entry"`
	PrimaryEntryIndex          int    `json:"primary_entry_index"`
	SupplementalAdvisoryDigest string `json:"supplemental_advisory_digest"`
	SupplementalAffectedEntry  string `json:"supplemental_affected_entry"`
	SupplementalEntryIndex     int    `json:"supplemental_entry_index"`
	ImportIndex                int    `json:"import_index"`
	SymbolIndex                int    `json:"symbol_index"`
	Package                    string `json:"package"`
	Receiver                   string `json:"receiver"`
	Member                     string `json:"member"`
	// Raw is complete supplemental-advisory material loaded from the
	// captured record addressed by SupplementalAdvisoryDigest. It is
	// deliberately excluded from every serialized artifact.
	Raw []byte `json:"-"`
}

// Symbol returns the exact declared value-receiver symbol the relation
// names. A pointer receiver never matches this shape.
func (r SupplementalAdvisoryRelation) Symbol() string { return r.Receiver + "." + r.Member }

func (r SupplementalAdvisoryRelation) validate() error {
	if r.SchemaVersion != SupplementalAdvisoryRelationSchemaVersion {
		return fmt.Errorf("supplemental advisory relation schema %q is not %s", r.SchemaVersion, SupplementalAdvisoryRelationSchemaVersion)
	}
	primary, err := normalizedDigest(r.PrimaryAdvisoryDigest)
	if err != nil {
		return fmt.Errorf("supplemental advisory relation primary digest: %w", err)
	}
	supplemental, err := normalizedDigest(r.SupplementalAdvisoryDigest)
	if err != nil {
		return fmt.Errorf("supplemental advisory relation supplemental digest: %w", err)
	}
	if primary == supplemental {
		return errors.New("supplemental advisory relation must name a distinct supplemental advisory")
	}
	if r.PrimaryEntryIndex < 0 || r.SupplementalEntryIndex < 0 || r.ImportIndex < 0 || r.SymbolIndex < 0 {
		return errors.New("supplemental advisory relation indices must be non-negative")
	}
	if r.PrimaryAffectedEntry != fmt.Sprintf("affected[%d]", r.PrimaryEntryIndex) {
		return fmt.Errorf("supplemental advisory relation primary entry %q disagrees with index %d", r.PrimaryAffectedEntry, r.PrimaryEntryIndex)
	}
	if r.SupplementalAffectedEntry != fmt.Sprintf("affected[%d]", r.SupplementalEntryIndex) {
		return fmt.Errorf("supplemental advisory relation supplemental entry %q disagrees with index %d", r.SupplementalAffectedEntry, r.SupplementalEntryIndex)
	}
	if err := validateAffectedPackage(r.Package); err != nil {
		return fmt.Errorf("supplemental advisory relation package: %w", err)
	}
	if err := validateSupplementalRelationIdentifier("receiver", r.Receiver); err != nil {
		return err
	}
	if err := validateSupplementalRelationIdentifier("member", r.Member); err != nil {
		return err
	}
	if len(r.Raw) > 0 && hashBytes(r.Raw) != supplemental {
		return fmt.Errorf("supplemental advisory relation bytes do not match digest %s", supplemental)
	}
	return nil
}

func validateSupplementalRelationIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("supplemental advisory relation %s is required", field)
	}
	if len(value) > 512 {
		return fmt.Errorf("supplemental advisory relation %s is longer than 512 bytes", field)
	}
	for i := range value {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
			continue
		}
		return fmt.Errorf("supplemental advisory relation %s %q must be a plain value-receiver identifier", field, value)
	}
	return nil
}

func (r SupplementalAdvisoryRelation) canonicalKey() string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(r.PrimaryAdvisoryDigest)),
		fmt.Sprintf("%d", r.PrimaryEntryIndex),
		strings.ToLower(strings.TrimSpace(r.SupplementalAdvisoryDigest)),
		fmt.Sprintf("%d", r.SupplementalEntryIndex),
		fmt.Sprintf("%d", r.ImportIndex),
		fmt.Sprintf("%d", r.SymbolIndex),
		r.Package, r.Receiver, r.Member,
	}, "\x00")
}

func cloneSupplementalAdvisoryRelations(in []SupplementalAdvisoryRelation) []SupplementalAdvisoryRelation {
	if len(in) == 0 {
		return nil
	}
	out := make([]SupplementalAdvisoryRelation, len(in))
	for i, relation := range in {
		out[i] = relation
		out[i].Raw = append([]byte(nil), relation.Raw...)
	}
	return out
}

func canonicalSupplementalAdvisoryRelations(in []SupplementalAdvisoryRelation) []SupplementalAdvisoryRelation {
	if len(in) == 0 {
		return nil
	}
	out := cloneSupplementalAdvisoryRelations(in)
	for i := range out {
		out[i].PrimaryAdvisoryDigest = strings.ToLower(strings.TrimSpace(out[i].PrimaryAdvisoryDigest))
		out[i].SupplementalAdvisoryDigest = strings.ToLower(strings.TrimSpace(out[i].SupplementalAdvisoryDigest))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].canonicalKey() < out[j].canonicalKey() })
	return out
}

// validateSupplementalRelationRoles rejects a digest that one relation
// declares primary and another declares supplemental. The same document can
// never occupy both roles.
func validateSupplementalRelationRoles(relations []SupplementalAdvisoryRelation) error {
	primary, supplemental := map[string]bool{}, map[string]bool{}
	for _, relation := range relations {
		if digest, err := normalizedDigest(relation.PrimaryAdvisoryDigest); err == nil {
			primary[digest] = true
		}
		if digest, err := normalizedDigest(relation.SupplementalAdvisoryDigest); err == nil {
			supplemental[digest] = true
		}
	}
	for digest := range primary {
		if supplemental[digest] {
			return fmt.Errorf("advisory digest %s is declared both primary and supplemental", digest)
		}
	}
	return nil
}

func rawAdvisoryEntryHasStructuredSymbolPath(entry rawAdvisoryEntry) bool {
	for _, imported := range entry.Imports {
		if len(imported.Symbols) > 0 {
			return true
		}
	}
	return false
}

func supplementalRelationPackageOwnedByModule(module, pkg string) bool {
	module, pkg = strings.TrimSpace(module), strings.TrimSpace(pkg)
	if module == "" || pkg == "" {
		return false
	}
	return pkg == module || strings.HasPrefix(pkg, module+"/")
}

// prepareSupplementalAdvisoryRelations validates every reviewed relation
// against the primary advisory entry and the captured supplemental record
// bytes, then attaches the exact bytes for in-memory grounding. A relation
// without a matching captured record is rejected: the serialized locator
// alone never grants authority.
func prepareSupplementalAdvisoryRelations(
	relations []SupplementalAdvisoryRelation,
	records []CapturedRecord,
	primaryDigest string,
	primaryEntries []rawAdvisoryEntry,
) ([]SupplementalAdvisoryRelation, error) {
	if len(relations) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(primaryDigest) == "" {
		return nil, errors.New("supplemental advisory relation requires a primary advisory digest")
	}
	if err := validateSupplementalRelationRoles(relations); err != nil {
		return nil, fmt.Errorf("supplemental advisory relation: %w", err)
	}
	out := cloneSupplementalAdvisoryRelations(relations)
	for i := range out {
		relation := &out[i]
		if err := relation.validate(); err != nil {
			return nil, fmt.Errorf("supplemental advisory relation %d: %w", i, err)
		}
		if !strings.EqualFold(relation.PrimaryAdvisoryDigest, primaryDigest) {
			return nil, fmt.Errorf("supplemental advisory relation %d is bound to a different primary advisory", i)
		}
		var primaryEntry *rawAdvisoryEntry
		for j := range primaryEntries {
			if primaryEntries[j].Index == relation.PrimaryEntryIndex {
				primaryEntry = &primaryEntries[j]
				break
			}
		}
		if primaryEntry == nil {
			return nil, fmt.Errorf("supplemental advisory relation %d names primary entry %q outside the affected inventory",
				i, relation.PrimaryAffectedEntry)
		}
		if rawAdvisoryEntryHasStructuredSymbolPath(*primaryEntry) {
			return nil, fmt.Errorf("supplemental advisory relation %d is not admissible: primary entry %s has a structured symbol path",
				i, relation.PrimaryAffectedEntry)
		}
		if !supplementalRelationPackageOwnedByModule(primaryEntry.Module, relation.Package) {
			return nil, fmt.Errorf("supplemental advisory relation %d package %q is not owned by primary entry %s module %q",
				i, relation.Package, relation.PrimaryAffectedEntry, primaryEntry.Module)
		}
		var captured *CapturedRecord
		for j := range records {
			record := &records[j]
			if !strings.EqualFold(strings.TrimSpace(record.SHA256), relation.SupplementalAdvisoryDigest) {
				continue
			}
			if captured != nil && hashBytes(captured.Raw) != hashBytes(record.Raw) {
				return nil, fmt.Errorf("supplemental advisory relation %d is ambiguous: captured records share a digest but not bytes", i)
			}
			captured = record
		}
		if captured == nil || len(captured.Raw) == 0 {
			return nil, fmt.Errorf("supplemental advisory relation %d has no captured supplemental bytes for digest %s",
				i, relation.SupplementalAdvisoryDigest)
		}
		expected, err := normalizedDigest(relation.SupplementalAdvisoryDigest)
		if err != nil {
			return nil, fmt.Errorf("supplemental advisory relation %d: %w", i, err)
		}
		if got := hashBytes(captured.Raw); got != expected {
			return nil, fmt.Errorf("supplemental advisory relation %d captured bytes hash to %s, not the declared digest", i, got)
		}
		relation.Raw = append([]byte(nil), captured.Raw...)
		if err := verifySupplementalAdvisoryRelationBytes(*relation, *primaryEntry); err != nil {
			return nil, fmt.Errorf("supplemental advisory relation %d: %w", i, err)
		}
	}
	return canonicalSupplementalAdvisoryRelations(out), nil
}

// verifySupplementalAdvisoryRelationBytes rehashes the relation bytes and
// resolves its exact original supplemental affected index and import/symbol
// locator. It never reads supplemental ranges and never creates a bare
// symbol branch.
func verifySupplementalAdvisoryRelationBytes(relation SupplementalAdvisoryRelation, primaryEntry rawAdvisoryEntry) error {
	if err := relation.validate(); err != nil {
		return err
	}
	if rawAdvisoryEntryHasStructuredSymbolPath(primaryEntry) {
		return fmt.Errorf("primary entry %s already carries a structured symbol path", relation.PrimaryAffectedEntry)
	}
	if !supplementalRelationPackageOwnedByModule(primaryEntry.Module, relation.Package) {
		return fmt.Errorf("relation package %q is not owned by primary entry module %q", relation.Package, primaryEntry.Module)
	}
	if len(relation.Raw) == 0 {
		return fmt.Errorf("supplemental advisory bytes for digest %s are not available from a captured record", relation.SupplementalAdvisoryDigest)
	}
	expected, err := normalizedDigest(relation.SupplementalAdvisoryDigest)
	if err != nil {
		return fmt.Errorf("supplemental advisory digest: %w", err)
	}
	if got := hashBytes(relation.Raw); got != expected {
		return fmt.Errorf("supplemental advisory bytes hash to %s, not the pinned digest %s", got, relation.SupplementalAdvisoryDigest)
	}
	entries, err := parseAdvisoryAffectedEntries(relation.Raw)
	if err != nil {
		return fmt.Errorf("supplemental advisory does not parse: %w", err)
	}
	var entry *rawAdvisoryEntry
	for i := range entries {
		if entries[i].Index == relation.SupplementalEntryIndex {
			entry = &entries[i]
			break
		}
	}
	if entry == nil {
		return fmt.Errorf("supplemental affected index %d is absent from the supplemental advisory", relation.SupplementalEntryIndex)
	}
	if entry.Index != relation.SupplementalEntryIndex || relation.SupplementalAffectedEntry != fmt.Sprintf("affected[%d]", entry.Index) {
		return fmt.Errorf("supplemental affected entry %q does not name original index %d", relation.SupplementalAffectedEntry, entry.Index)
	}
	if strings.TrimSpace(entry.Module) != strings.TrimSpace(primaryEntry.Module) {
		return fmt.Errorf("supplemental entry module %q does not match primary entry module %q", entry.Module, primaryEntry.Module)
	}
	if relation.ImportIndex >= len(entry.Imports) {
		return fmt.Errorf("supplemental affected entry %s has no import[%d]", relation.SupplementalAffectedEntry, relation.ImportIndex)
	}
	imported := entry.Imports[relation.ImportIndex]
	if imported.Path != relation.Package {
		return fmt.Errorf("supplemental import[%d] path %q does not match relation package %q", relation.ImportIndex, imported.Path, relation.Package)
	}
	if relation.SymbolIndex >= len(imported.Symbols) {
		return fmt.Errorf("supplemental import[%d] has no symbols[%d]", relation.ImportIndex, relation.SymbolIndex)
	}
	declared := imported.Symbols[relation.SymbolIndex]
	if declared != relation.Symbol() {
		return fmt.Errorf("supplemental symbol %q does not match the reviewed value receiver %q", declared, relation.Symbol())
	}
	return nil
}

// validateSupplementalRelationsAgainstRequirements rejects a relation that
// has no exact reviewed operation to ground or that overlaps a primary
// structured requirement. It runs after requirement canonicalization.
func validateSupplementalRelationsAgainstRequirements(relations []SupplementalAdvisoryRelation,
	requirements []PrerequisiteRequirement, entries []rawAdvisoryEntry) error {
	if len(relations) == 0 {
		return nil
	}
	byIndex := map[int]rawAdvisoryEntry{}
	for _, entry := range entries {
		byIndex[entry.Index] = entry
	}
	for i, relation := range relations {
		if err := relation.validate(); err != nil {
			return fmt.Errorf("supplemental advisory relation %d: %w", i, err)
		}
		primary, ok := byIndex[relation.PrimaryEntryIndex]
		if !ok {
			return fmt.Errorf("supplemental advisory relation %d names an absent primary affected entry", i)
		}
		if rawAdvisoryEntryHasStructuredSymbolPath(primary) {
			return fmt.Errorf("supplemental advisory relation %d is used on a primary entry with a structured symbol path", i)
		}
		matched := false
		for _, requirement := range requirements {
			if requirement.AffectedEntryIndex == nil || *requirement.AffectedEntryIndex != relation.PrimaryEntryIndex {
				continue
			}
			selector, ok := operationSelectorFromRequirement(requirement)
			if !ok || selector.Pointer || selector.Package != relation.Package ||
				selector.Receiver != relation.Receiver || selector.Member != relation.Member {
				continue
			}
			if requirement.Provenance == PrerequisiteRequirementStructured {
				return fmt.Errorf("supplemental advisory relation %d is used on an ordinary primary-grounded requirement", i)
			}
			if requirement.Provenance == PrerequisiteRequirementReviewed && requirement.Kind == PrerequisiteRequirementOperation {
				matched = true
			}
		}
		if !matched {
			return fmt.Errorf("supplemental advisory relation %d grounds no reviewed value-receiver operation requirement", i)
		}
	}
	seen := map[string]bool{}
	for i, relation := range relations {
		key := relation.canonicalKey()
		if seen[key] {
			return fmt.Errorf("supplemental advisory relation %d is ambiguous: an identical relation is declared more than once", i)
		}
		seen[key] = true
	}
	return nil
}

// PrerequisiteRequirementProvenance is the closed provenance vocabulary.
type PrerequisiteRequirementProvenance string

const (
	// PrerequisiteRequirementStructured names a locator into the original
	// advisory affected entry and its imports/symbols.
	PrerequisiteRequirementStructured PrerequisiteRequirementProvenance = "STRUCTURED_RECORD"
	// PrerequisiteRequirementReviewed names bounded, reviewed material
	// supplied before the run. Review establishes necessity, not truth.
	PrerequisiteRequirementReviewed PrerequisiteRequirementProvenance = "REVIEWED_DESCRIPTOR"
)

// ReviewedRequirementDescriptor identifies the reviewed source of a
// requirement that the advisory's structured fields do not express. The
// locator must be verifiable against an archived advisory/fix/source
// material, not a product or benchmark label.
type ReviewedRequirementDescriptor struct {
	ID      string `json:"id,omitempty"`
	Author  string `json:"author,omitempty"`
	Source  string `json:"source,omitempty"`
	Locator string `json:"locator,omitempty"`
	// DefectSemantics optionally carries the typed, advisory-grounded
	// mechanism contract the reviewed requirement was selected for. It is
	// binder input, never authority: a run may only bind a mandatory
	// condition when the archived advisory/fix bytes re-verify the exact
	// declaration and every cited ground.
	DefectSemantics *domain.DefectSemanticsContract `json:"defect_semantics,omitempty"`
}

// Validate enforces the bounded descriptor surface. An empty descriptor is
// tolerated for historical hand-supplied requirements; a present one must
// name its source and carry no control characters.
func (d ReviewedRequirementDescriptor) Validate() error {
	for field, value := range map[string]string{
		"id": d.ID, "author": d.Author, "source": d.Source, "locator": d.Locator,
	} {
		if len(value) > 512 {
			return fmt.Errorf("descriptor %s is longer than 512 bytes", field)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("descriptor %s contains control characters", field)
		}
	}
	if d.Source != "" && strings.TrimSpace(d.Locator) == "" {
		return errors.New("descriptor source requires a verifiable locator")
	}
	if d.DefectSemantics != nil {
		if err := validateMandatoryConditionContractShape(*d.DefectSemantics); err != nil {
			return fmt.Errorf("descriptor defect semantics: %w", err)
		}
	}
	return nil
}

// PrerequisiteEntryBinding records one original advisory affected entry and
// whether its subjects are enumerated, reviewed, discharged, or still open.
type PrerequisiteEntryBinding struct {
	AffectedEntry string `json:"affected_entry"`
	EntryIndex    int    `json:"entry_index"`
	Module        string `json:"module,omitempty"`
	Ecosystem     string `json:"ecosystem,omitempty"`
	ImportCount   int    `json:"import_count,omitempty"`
	SymbolCount   int    `json:"symbol_count,omitempty"`
	// Disposition is STRUCTURED, REVIEWED_DESCRIPTOR, NO_STRUCTURED_SUBJECT
	// or DISCHARGED.
	Disposition        string                   `json:"disposition"`
	RequirementIndexes []int                    `json:"requirement_indexes,omitempty"`
	Residual           []PrerequisiteObligation `json:"residual_obligations,omitempty"`
}

func (e PrerequisiteEntryBinding) validate() error {
	if !strings.HasPrefix(e.AffectedEntry, "affected[") || !strings.HasSuffix(e.AffectedEntry, "]") {
		return fmt.Errorf("entry %q is not an original affected selector", e.AffectedEntry)
	}
	switch e.Disposition {
	case "STRUCTURED", "REVIEWED_DESCRIPTOR", "NO_STRUCTURED_SUBJECT", "DISCHARGED":
	default:
		return fmt.Errorf("entry %q has invalid disposition %q", e.AffectedEntry, e.Disposition)
	}
	if e.EntryIndex < 0 {
		return fmt.Errorf("entry %q has negative index", e.AffectedEntry)
	}
	for _, obligation := range e.Residual {
		if strings.TrimSpace(obligation.MissingMeasurement) == "" {
			return fmt.Errorf("entry %q has a residual obligation without a missing measurement", e.AffectedEntry)
		}
	}
	return nil
}

// PrerequisiteRequirementBinding is the versioned, digest-bound planning
// record persisted in investigation-inputs.json. It is present even when the
// canonical requirement list is empty; an empty list with open obligations is
// not historical absence and never proof of safety.
type PrerequisiteRequirementBinding struct {
	SchemaVersion    string `json:"schema_version"`
	DerivationPolicy string `json:"derivation_policy"`
	FindingID        string `json:"finding_id"`
	FindingInputHash string `json:"finding_input_hash"`
	SnapshotHash     string `json:"snapshot_hash,omitempty"`
	// RequestedTarget and its hash identify the question. Absence is
	// explicit: an absent target is not the same as a source snapshot.
	RequestedTarget       *TriageTarget `json:"requested_target,omitempty"`
	RequestedTargetHash   string        `json:"requested_target_hash,omitempty"`
	RequestedTargetAbsent bool          `json:"requested_target_absent"`
	// Profile and ProfileAbsent carry the selected profile identity or an
	// explicit absence. A nil profile never means vendor defaults.
	Profile                     *TriageProfile             `json:"profile,omitempty"`
	ProfileDigest               string                     `json:"profile_digest,omitempty"`
	ProfileAbsent               bool                       `json:"profile_absent"`
	PrimaryAdvisoryDigest       string                     `json:"primary_advisory_digest,omitempty"`
	PrimaryAdvisoryAbsent       bool                       `json:"primary_advisory_absent"`
	AffectedEntryInventoryCount int                        `json:"affected_entry_inventory_count"`
	Requirements                []PrerequisiteRequirement  `json:"requirements"`
	RequirementsHash            string                     `json:"requirements_hash"`
	Entries                     []PrerequisiteEntryBinding `json:"entries"`
	// SupplementalAdvisoryRelations are reviewed cross-document locators
	// that may corroborate a reviewed operation only when its primary
	// affected entry has no structured symbol path. The serialized relation
	// never carries bytes; grounding rehashes captured supplemental bytes.
	SupplementalAdvisoryRelations []SupplementalAdvisoryRelation `json:"supplemental_advisory_relations,omitempty"`
	// ResidualObligations are binding-wide open obligations (for example an
	// advisory document with no affected entries at all).
	ResidualObligations []PrerequisiteObligation `json:"residual_obligations,omitempty"`
	Hash                string                   `json:"hash"`
}

// CanonicalPrerequisiteRequirementHash is the stable identity of one
// requirement. Every semantic field participates; provenance fields are part
// of identity so a structured locator can never be swapped for a descriptor.
func CanonicalPrerequisiteRequirementHash(r PrerequisiteRequirement) string {
	return hashCanonical(r)
}

// CanonicalPrerequisiteRequirementsHash hashes the canonical ordered list.
func CanonicalPrerequisiteRequirementsHash(requirements []PrerequisiteRequirement) string {
	return hashCanonical(CanonicalPrerequisiteRequirements(requirements))
}

// CanonicalPrerequisiteRequirements returns a stable copy suitable for
// hashing and persistence. Exact duplicate requirements collapse; the same
// branch/kind/subject with different content is a contradiction and remains
// visible to validation (the caller must reject it before this is used).
func CanonicalPrerequisiteRequirements(in []PrerequisiteRequirement) []PrerequisiteRequirement {
	out := clonePrerequisiteRequirements(in)
	for i := range out {
		out[i].AdvisoryDigest = strings.TrimSpace(out[i].AdvisoryDigest)
		out[i].AffectedEntry = strings.TrimSpace(out[i].AffectedEntry)
		out[i].Branch = strings.TrimSpace(out[i].Branch)
		out[i].Subject = strings.TrimSpace(out[i].Subject)
		out[i].Package = strings.TrimSpace(out[i].Package)
		out[i].Symbol = strings.TrimSpace(out[i].Symbol)
		out[i].Receiver = strings.TrimSpace(out[i].Receiver)
		out[i].Operation = strings.TrimSpace(out[i].Operation)
		out[i].Descriptor = cloneReviewedDescriptor(out[i].Descriptor)
		out[i].EntrySubjects = dedupeSortedStrings(out[i].EntrySubjects)
		out[i].ConfigurationSubjects = dedupeSortedStrings(out[i].ConfigurationSubjects)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return prerequisiteRequirementOrderKey(out[i]) < prerequisiteRequirementOrderKey(out[j])
	})
	deduped := out[:0]
	for _, requirement := range out {
		if len(deduped) > 0 && hashCanonical(deduped[len(deduped)-1]) == hashCanonical(requirement) {
			continue
		}
		deduped = append(deduped, requirement)
	}
	return append([]PrerequisiteRequirement(nil), deduped...)
}

func prerequisiteRequirementOrderKey(r PrerequisiteRequirement) string {
	index := -1
	if r.AffectedEntryIndex != nil {
		index = *r.AffectedEntryIndex
	}
	return strings.Join([]string{
		fmt.Sprintf("%06d", index+1), r.AffectedEntry, string(r.Provenance), string(r.Kind),
		r.Branch, r.Package, r.Symbol, r.Receiver, r.Operation, r.Subject,
		strings.Join(r.EntrySubjects, ","), strings.Join(r.ConfigurationSubjects, ","),
	}, "\x00")
}

func cloneReviewedDescriptor(d *ReviewedRequirementDescriptor) *ReviewedRequirementDescriptor {
	if d == nil {
		return nil
	}
	cloned := *d
	if d.DefectSemantics != nil {
		contract := cloneDefectSemanticsContract(*d.DefectSemantics)
		cloned.DefectSemantics = &contract
	}
	return &cloned
}

// CanonicalPrerequisiteRequirementBindingHash excludes the stored hash.
func CanonicalPrerequisiteRequirementBindingHash(b PrerequisiteRequirementBinding) string {
	b.Hash = ""
	// Normalize nil and empty canonical lists so a JSON round trip (which
	// may encode null as []) never changes the binding identity.
	b.Requirements = CanonicalPrerequisiteRequirements(b.Requirements)
	b.SupplementalAdvisoryRelations = canonicalSupplementalAdvisoryRelations(b.SupplementalAdvisoryRelations)
	if b.Entries == nil {
		b.Entries = []PrerequisiteEntryBinding{}
	}
	sort.SliceStable(b.ResidualObligations, func(i, j int) bool {
		a, c := b.ResidualObligations[i], b.ResidualObligations[j]
		return a.AffectedEntry+a.Kind+a.MissingMeasurement < c.AffectedEntry+c.Kind+c.MissingMeasurement
	})
	return hashCanonical(b)
}

// ValidatePrerequisiteRequirementBinding checks the stored binding's
// self-identity and its consistency with the canonical requirement list.
func ValidatePrerequisiteRequirementBinding(b PrerequisiteRequirementBinding) error {
	if b.SchemaVersion != PrerequisiteRequirementsSchemaVersion {
		return fmt.Errorf("requirement binding schema %q is not %s", b.SchemaVersion, PrerequisiteRequirementsSchemaVersion)
	}
	if b.DerivationPolicy != PrerequisiteRequirementDerivationPolicy && b.DerivationPolicy != legacyPrerequisiteRequirementDerivationPolicy {
		return fmt.Errorf("requirement derivation policy %q is not %s", b.DerivationPolicy, PrerequisiteRequirementDerivationPolicy)
	}
	if strings.TrimSpace(b.FindingID) == "" || strings.TrimSpace(b.FindingInputHash) == "" {
		return errors.New("requirement binding requires finding_id and finding_input_hash")
	}
	if b.Profile == nil != b.ProfileAbsent {
		return errors.New("requirement binding must carry either a profile or explicit absence")
	}
	if b.Profile != nil {
		if err := b.Profile.Validate(); err != nil {
			return fmt.Errorf("requirement binding profile: %w", err)
		}
		if profileDigestOf(b.Profile) != b.ProfileDigest {
			return errors.New("requirement binding profile_digest does not match the profile identity")
		}
	}
	if b.RequestedTarget == nil != b.RequestedTargetAbsent {
		return errors.New("requirement binding must carry either a requested target or explicit absence")
	}
	if b.RequestedTarget != nil {
		if err := b.RequestedTarget.Validate(); err != nil {
			return fmt.Errorf("requirement binding requested target: %w", err)
		}
		if hashCanonical(*b.RequestedTarget) != b.RequestedTargetHash {
			return errors.New("requirement binding requested_target_hash does not match the target")
		}
	}
	if b.PrimaryAdvisoryDigest == "" != b.PrimaryAdvisoryAbsent {
		return errors.New("requirement binding must carry either an advisory digest or explicit absence")
	}
	if b.PrimaryAdvisoryDigest != "" {
		if _, err := normalizedDigest(b.PrimaryAdvisoryDigest); err != nil {
			return fmt.Errorf("requirement binding primary advisory digest: %w", err)
		}
	}
	if got := CanonicalPrerequisiteRequirementsHash(b.Requirements); got != b.RequirementsHash {
		return fmt.Errorf("requirement list hash %s does not match the canonical list %s", b.RequirementsHash, got)
	}
	if len(CanonicalPrerequisiteRequirements(b.Requirements)) != len(b.Requirements) {
		return errors.New("requirement binding carries duplicate canonical requirements")
	}
	seenEntries := map[string]bool{}
	if b.DerivationPolicy == PrerequisiteRequirementDerivationPolicy && b.AffectedEntryInventoryCount != len(b.Entries) {
		return errors.New("requirement binding does not carry the complete entry inventory")
	}
	seenRequirementIndex := map[int]bool{}
	for _, entry := range b.Entries {
		if err := entry.validate(); err != nil {
			return err
		}
		if b.DerivationPolicy == PrerequisiteRequirementDerivationPolicy && entry.AffectedEntry != fmt.Sprintf("affected[%d]", entry.EntryIndex) {
			return fmt.Errorf("entry %q disagrees with original index %d", entry.AffectedEntry, entry.EntryIndex)
		}
		if seenEntries[entry.AffectedEntry] {
			return fmt.Errorf("requirement binding repeats affected entry %q", entry.AffectedEntry)
		}
		seenEntries[entry.AffectedEntry] = true
		for _, index := range entry.RequirementIndexes {
			if index < 0 || index >= len(b.Requirements) {
				return fmt.Errorf("entry %q names requirement index %d outside the canonical list", entry.AffectedEntry, index)
			}
			if seenRequirementIndex[index] {
				return fmt.Errorf("requirement index %d is claimed by more than one affected entry", index)
			}
			if b.DerivationPolicy == PrerequisiteRequirementDerivationPolicy {
				requirement := b.Requirements[index]
				if requirement.AffectedEntry != entry.AffectedEntry || requirement.AffectedEntryIndex == nil ||
					*requirement.AffectedEntryIndex != entry.EntryIndex || requirement.AdvisoryDigest != b.PrimaryAdvisoryDigest {
					return fmt.Errorf("requirement %d is not bound to its owning entry and advisory", index)
				}
			}
			seenRequirementIndex[index] = true
		}
	}
	for i, requirement := range b.Requirements {
		if b.DerivationPolicy == PrerequisiteRequirementDerivationPolicy && !seenRequirementIndex[i] {
			return fmt.Errorf("requirement %d is not in the affected entry inventory", i)
		}
		if requirement.Provenance != PrerequisiteRequirementStructured && requirement.Provenance != PrerequisiteRequirementReviewed {
			return fmt.Errorf("requirement %d has invalid provenance %q", i, requirement.Provenance)
		}
		if requirement.Provenance == PrerequisiteRequirementReviewed && requirement.Descriptor == nil {
			return fmt.Errorf("requirement %d is reviewed but carries no descriptor", i)
		}
		if requirement.Provenance == PrerequisiteRequirementStructured && requirement.AffectedEntry == "" {
			return fmt.Errorf("requirement %d is structured but carries no affected entry", i)
		}
	}
	if len(b.SupplementalAdvisoryRelations) > 0 {
		if b.PrimaryAdvisoryAbsent || strings.TrimSpace(b.PrimaryAdvisoryDigest) == "" {
			return errors.New("supplemental advisory relations require a primary advisory digest")
		}
		if b.DerivationPolicy != PrerequisiteRequirementDerivationPolicy {
			return errors.New("supplemental advisory relations require the current derivation policy")
		}
		if err := validateSupplementalRelationRoles(b.SupplementalAdvisoryRelations); err != nil {
			return fmt.Errorf("supplemental advisory relation: %w", err)
		}
		entriesByIndex := map[int]PrerequisiteEntryBinding{}
		for _, entry := range b.Entries {
			entriesByIndex[entry.EntryIndex] = entry
		}
		seenRelations := map[string]bool{}
		for i, relation := range b.SupplementalAdvisoryRelations {
			if err := relation.validate(); err != nil {
				return fmt.Errorf("supplemental advisory relation %d: %w", i, err)
			}
			if !strings.EqualFold(relation.PrimaryAdvisoryDigest, b.PrimaryAdvisoryDigest) {
				return fmt.Errorf("supplemental advisory relation %d is bound to a different primary advisory", i)
			}
			entry, ok := entriesByIndex[relation.PrimaryEntryIndex]
			if !ok || entry.AffectedEntry != relation.PrimaryAffectedEntry {
				return fmt.Errorf("supplemental advisory relation %d does not name a bound primary affected entry", i)
			}
			if entry.SymbolCount != 0 {
				return fmt.Errorf("supplemental advisory relation %d is used on primary entry %s with a structured symbol path", i, entry.AffectedEntry)
			}
			if !supplementalRelationPackageOwnedByModule(entry.Module, relation.Package) {
				return fmt.Errorf("supplemental advisory relation %d package is not owned by the primary entry module", i)
			}
			matched := false
			for _, index := range entry.RequirementIndexes {
				requirement := b.Requirements[index]
				selector, ok := operationSelectorFromRequirement(requirement)
				if !ok || selector.Pointer || selector.Package != relation.Package ||
					selector.Receiver != relation.Receiver || selector.Member != relation.Member {
					continue
				}
				if requirement.Provenance == PrerequisiteRequirementStructured {
					return fmt.Errorf("supplemental advisory relation %d is used on an ordinary primary-grounded requirement", i)
				}
				if requirement.Provenance == PrerequisiteRequirementReviewed && requirement.Kind == PrerequisiteRequirementOperation {
					matched = true
				}
			}
			if !matched {
				return fmt.Errorf("supplemental advisory relation %d grounds no reviewed value-receiver operation requirement", i)
			}
			key := relation.canonicalKey()
			if seenRelations[key] {
				return fmt.Errorf("supplemental advisory relation %d is ambiguous: an identical relation is declared more than once", i)
			}
			seenRelations[key] = true
		}
	}
	if got := CanonicalPrerequisiteRequirementBindingHash(b); got != b.Hash {
		return fmt.Errorf("requirement binding hash %s does not match its content %s", b.Hash, got)
	}
	return nil
}

// RequirementDerivationInput is everything the pure derivation may read.
// AdvisoryRaw is the pinned document; AdvisoryDigest is its expected digest.
// An absent advisory document is represented explicitly and yields residual
// obligations rather than invented requirements.
type RequirementDerivationInput struct {
	Finding         FindingInput
	FindingID       string
	AdvisoryRaw     []byte
	AdvisoryDigest  string
	SnapshotHash    string
	RequestedTarget *TriageTarget
	Profile         *TriageProfile
	AffectedSymbols []AffectedSymbol
	// ReviewedDescriptors are reviewed necessity descriptors supplied before
	// the run. Their provenance is completed here from the descriptor.
	ReviewedDescriptors []PrerequisiteRequirement
	// SupplementalAdvisoryRelations are reviewed cross-document locators.
	// Their bytes are resolved only from SupplementalAdvisoryRecords and are
	// rehashed here; a relation alone grants nothing.
	SupplementalAdvisoryRelations []SupplementalAdvisoryRelation
	SupplementalAdvisoryRecords   []CapturedRecord
	Dependency                    *DependencyApplicability
}

// DerivePrerequisiteRequirementBinding enumerates every original Go affected
// entry, derives structured locator requirements, binds reviewed descriptors
// to exactly one entry, and persists per-entry residual obligations. It never
// consults product names, advisory IDs, fixture paths or benchmark labels.
func DerivePrerequisiteRequirementBinding(in RequirementDerivationInput) (PrerequisiteRequirementBinding, error) {
	findingID := firstNonEmpty(in.FindingID, in.Finding.Finding.FindingID)
	if strings.TrimSpace(findingID) == "" {
		return PrerequisiteRequirementBinding{}, errors.New("requirement derivation: finding_id is required")
	}
	findingHash := firstNonEmpty(strings.TrimSpace(in.Finding.SHA256), hashCanonical(in.Finding.Finding))
	if strings.TrimSpace(findingHash) == "" {
		return PrerequisiteRequirementBinding{}, errors.New("requirement derivation: finding input hash is required")
	}
	digest := strings.TrimSpace(in.AdvisoryDigest)
	if len(in.AdvisoryRaw) > 0 {
		actual := hashBytes(in.AdvisoryRaw)
		if digest != "" && !strings.EqualFold(digest, actual) {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: advisory bytes hash to %s, expected %s", actual, digest)
		}
		digest = actual
	} else if digest != "" {
		if _, err := normalizedDigest(digest); err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: advisory digest: %w", err)
		}
	}
	if in.Profile != nil {
		if err := in.Profile.Validate(); err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: profile: %w", err)
		}
	}
	binding := PrerequisiteRequirementBinding{
		SchemaVersion:         PrerequisiteRequirementsSchemaVersion,
		DerivationPolicy:      PrerequisiteRequirementDerivationPolicy,
		FindingID:             findingID,
		FindingInputHash:      findingHash,
		SnapshotHash:          strings.TrimSpace(in.SnapshotHash),
		RequestedTarget:       cloneTriageTarget(in.RequestedTarget),
		RequestedTargetAbsent: in.RequestedTarget == nil,
		Profile:               cloneTriageProfile(in.Profile),
		ProfileDigest:         profileDigestOf(in.Profile),
		ProfileAbsent:         in.Profile == nil,
		PrimaryAdvisoryDigest: digest,
		PrimaryAdvisoryAbsent: digest == "",
		Requirements:          []PrerequisiteRequirement{},
	}
	if in.RequestedTarget != nil {
		if err := in.RequestedTarget.Validate(); err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: requested target: %w", err)
		}
		binding.RequestedTargetHash = hashCanonical(*in.RequestedTarget)
	}

	var entries []rawAdvisoryEntry
	if len(in.AdvisoryRaw) > 0 {
		parsed, err := parseAdvisoryAffectedEntries(in.AdvisoryRaw)
		if err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: parse advisory affected entries: %w", err)
		}
		entries = parsed
	} else {
		binding.ResidualObligations = append(binding.ResidualObligations, PrerequisiteObligation{
			Kind: "MISSING_ADVISORY_BYTES", MissingMeasurement: "no pinned advisory document is available; structured entries cannot be enumerated",
		})
	}
	binding.AffectedEntryInventoryCount = len(entries)

	supplementalRelations, err := prepareSupplementalAdvisoryRelations(
		in.SupplementalAdvisoryRelations, in.SupplementalAdvisoryRecords, digest, entries)
	if err != nil {
		return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: %w", err)
	}
	binding.SupplementalAdvisoryRelations = supplementalRelations

	symbolOwners := map[string]int{}
	for _, symbol := range in.AffectedSymbols {
		subject := symbol.Package + "." + symbol.Symbol
		if symbol.Package == "" || symbol.Symbol == "" {
			continue
		}
		owners := 0
		for _, entry := range entries {
			if entryOwnsSymbol(entry, symbol.Package, symbol.Symbol) {
				owners++
			}
		}
		symbolOwners[subject] = owners
	}
	entryBindings := make([]PrerequisiteEntryBinding, 0, len(entries))
	structured := make([]PrerequisiteRequirement, 0)
	for _, entry := range entries {
		affectedEntry := fmt.Sprintf("affected[%d]", entry.Index)
		bindingEntry := PrerequisiteEntryBinding{
			AffectedEntry: affectedEntry,
			EntryIndex:    entry.Index,
			Module:        entry.Module,
			Ecosystem:     entry.Ecosystem,
			ImportCount:   len(entry.Imports),
		}
		for _, imp := range entry.Imports {
			bindingEntry.SymbolCount += len(imp.Symbols)
		}
		index := entry.Index
		structuredBranches := map[string]bool{}
		for i, imp := range entry.Imports {
			if len(imp.Symbols) == 0 {
				branch := fmt.Sprintf("%s:import[%d]", affectedEntry, i)
				bindingEntry.Residual = append(bindingEntry.Residual, PrerequisiteObligation{
					AffectedEntry: affectedEntry, Subject: imp.Path, Kind: "PACKAGE_IMPORT_OPEN", Branch: branch,
					Premise:            string(PrerequisitePremiseReleaseClosure),
					MissingMeasurement: "ground the package-only import " + branch + " (" + imp.Path + ") or prove it outside the requested closure",
				})
			}
			for j, symbol := range imp.Symbols {
				if structuredBranches[fmt.Sprintf("%s:%s.%s", affectedEntry, imp.Path, symbol)] {
					continue
				}
				structuredBranches[fmt.Sprintf("%s:%s.%s", affectedEntry, imp.Path, symbol)] = true
				requirement := PrerequisiteRequirement{
					AdvisoryDigest:     digest,
					AffectedEntry:      affectedEntry,
					AffectedEntryIndex: &index,
					Branch:             fmt.Sprintf("%s:%s.%s", affectedEntry, imp.Path, symbol),
					Kind:               PrerequisiteRequirementReachability,
					Subject:            imp.Path + "." + symbol,
					Package:            imp.Path,
					Symbol:             symbol,
					Provenance:         PrerequisiteRequirementStructured,
					Descriptor:         &ReviewedRequirementDescriptor{Locator: fmt.Sprintf("%s.ecosystem_specific.imports[%d].symbols[%d]", affectedEntry, i, j)},
				}
				structured = append(structured, requirement)
			}
		}
		if bindingEntry.SymbolCount == 0 {
			bindingEntry.Disposition = "NO_STRUCTURED_SUBJECT"
		} else {
			bindingEntry.Disposition = "STRUCTURED"
		}
		// A frozen symbol is evidence of a curated subject, not an
		// independent branch. Attach it only when exactly one original entry
		// owns it; an unowned or ambiguous symbol remains an open obligation.
		for _, symbol := range in.AffectedSymbols {
			if symbol.Package == "" || symbol.Symbol == "" {
				continue
			}
			subject := symbol.Package + "." + symbol.Symbol
			if symbolOwners[subject] != 1 || !entryOwnsSymbol(entry, symbol.Package, symbol.Symbol) {
				continue
			}
			branch := fmt.Sprintf("%s:%s.%s", affectedEntry, symbol.Package, symbol.Symbol)
			duplicate := false
			for _, requirement := range structured {
				if requirement.Branch == branch {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			structured = append(structured, PrerequisiteRequirement{
				AdvisoryDigest: digest, AffectedEntry: affectedEntry, AffectedEntryIndex: &index,
				Branch: branch, Kind: PrerequisiteRequirementReachability,
				Subject: symbol.Package + "." + symbol.Symbol, Package: symbol.Package, Symbol: symbol.Symbol,
				Provenance: PrerequisiteRequirementStructured,
				Descriptor: &ReviewedRequirementDescriptor{Locator: affectedEntry + ".package.name + frozen affected symbol"},
			})
		}
		entryBindings = append(entryBindings, bindingEntry)
	}
	for subject, owners := range symbolOwners {
		if owners == 1 {
			continue
		}
		binding.ResidualObligations = append(binding.ResidualObligations, PrerequisiteObligation{
			Subject: subject, Kind: "FROZEN_SYMBOL_UNBOUND",
			MissingMeasurement: fmt.Sprintf("frozen symbol is owned by %d original affected entries; a curated subject must name exactly one", owners),
		})
	}

	// Preserve the original entry inventory even when the dependency binder
	// selected one sibling. A measured out-of-range sibling is discharged by
	// dependencyDischargesEntry; every unmeasured sibling remains open.
	if len(entries) > 1 {
		selected := ""
		if in.Dependency != nil {
			selected = affectedSelector(in.Dependency.AffectedEntry)
			if selected == "" && in.Dependency.ModulePath != "" {
				for _, entry := range entries {
					if entry.Module == in.Dependency.ModulePath {
						selected = fmt.Sprintf("affected[%d]", entry.Index)
						break
					}
				}
			}
		}
		for i := range entryBindings {
			entry := entryBindings[i]
			if entry.Disposition == "DISCHARGED" || entry.AffectedEntry == selected {
				continue
			}
			entry.Residual = append(entry.Residual, PrerequisiteObligation{
				AffectedEntry: entry.AffectedEntry, Subject: entry.Module, Kind: "SIBLING_ENTRY_OPEN",
				Premise:            string(PrerequisitePremiseEntryApplicability),
				MissingMeasurement: "measure or prove inapplicable " + entry.AffectedEntry + " (" + entry.Module + ") independently",
			})
			entryBindings[i] = entry
		}
	}

	// Bind reviewed descriptors to exactly one original entry. A descriptor
	// that disagrees with its entry/digest is a reviewed-input error, never a
	// silently dropped branch.
	reviewed := make([]PrerequisiteRequirement, 0, len(in.ReviewedDescriptors))
	for i, descriptor := range in.ReviewedDescriptors {
		requirement := descriptor
		requirement.AdvisoryDigest = firstNonEmpty(requirement.AdvisoryDigest, digest)
		if requirement.Provenance == "" {
			requirement.Provenance = PrerequisiteRequirementReviewed
		}
		if requirement.Provenance != PrerequisiteRequirementReviewed {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: reviewed descriptor %d declares provenance %q", i, requirement.Provenance)
		}
		if requirement.Descriptor == nil {
			requirement.Descriptor = &ReviewedRequirementDescriptor{Source: "investigation-inputs", Locator: "requirement:" + requirement.effectiveSubject()}
		}
		if err := requirement.Descriptor.Validate(); err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: reviewed descriptor %d: %w", i, err)
		}
		if requirement.AdvisoryDigest != "" && digest != "" && requirement.AdvisoryDigest != digest {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: reviewed descriptor %d is bound to a foreign advisory digest", i)
		}
		affectedEntry, entryIndex, err := bindDescriptorEntry(entries, requirement)
		if err != nil {
			return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: reviewed descriptor %d: %w", i, err)
		}
		requirement.AffectedEntry = affectedEntry
		requirement.AffectedEntryIndex = &entryIndex
		reviewed = append(reviewed, requirement)
	}

	all := append(structured, reviewed...)
	if err := validateNoConflictingRequirements(all); err != nil {
		return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: %w", err)
	}
	all = CanonicalPrerequisiteRequirements(all)
	if err := validateSupplementalRelationsAgainstRequirements(binding.SupplementalAdvisoryRelations, all, entries); err != nil {
		return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: %w", err)
	}

	// Reindex each entry's requirements after canonical ordering.
	indexByEntry := map[string][]int{}
	for i, requirement := range all {
		if requirement.AffectedEntry != "" {
			indexByEntry[requirement.AffectedEntry] = append(indexByEntry[requirement.AffectedEntry], i)
		}
	}
	for i := range entryBindings {
		entryBindings[i].RequirementIndexes = indexByEntry[entryBindings[i].AffectedEntry]
		if entryBindings[i].Disposition == "NO_STRUCTURED_SUBJECT" && len(entryBindings[i].RequirementIndexes) > 0 {
			entryBindings[i].Disposition = "REVIEWED_DESCRIPTOR"
			for _, index := range entryBindings[i].RequirementIndexes {
				if all[index].Provenance == PrerequisiteRequirementStructured {
					entryBindings[i].Disposition = "STRUCTURED"
					break
				}
			}
		}
		if entryBindings[i].Disposition == "STRUCTURED" && len(entryBindings[i].RequirementIndexes) == 0 {
			entryBindings[i].Residual = append(entryBindings[i].Residual, PrerequisiteObligation{
				AffectedEntry: entryBindings[i].AffectedEntry, Kind: "NO_ENUMERATED_BRANCH",
				MissingMeasurement: "the affected entry produced no exact requirement; it remains an open relevant branch",
			})
		}
		if entryBindings[i].Disposition == "NO_STRUCTURED_SUBJECT" {
			entry := &entryBindings[i]
			entry.Residual = append(entry.Residual, PrerequisiteObligation{
				AffectedEntry: entry.AffectedEntry, Subject: entry.Module, Kind: "MISSING_STRUCTURED_SUBJECT",
				Premise:            string(PrerequisitePremiseEntryApplicability),
				MissingMeasurement: "ground the advisory mechanism or prove " + entry.AffectedEntry + " (" + entry.Module + ") inapplicable",
			})
		}
	}
	if len(entryBindings) == 0 && len(binding.ResidualObligations) == 0 {
		binding.ResidualObligations = append(binding.ResidualObligations, PrerequisiteObligation{
			Kind: "NO_ENUMERATED_BRANCH", MissingMeasurement: "no structured subject or reviewed descriptor could be enumerated; an empty list is not absence of a relevant branch",
		})
	}
	for _, entry := range entryBindings {
		binding.ResidualObligations = append(binding.ResidualObligations, entry.Residual...)
	}
	binding.Requirements = all
	binding.RequirementsHash = CanonicalPrerequisiteRequirementsHash(all)
	binding.Entries = entryBindings
	sort.SliceStable(binding.ResidualObligations, func(i, j int) bool {
		a, b := binding.ResidualObligations[i], binding.ResidualObligations[j]
		return a.AffectedEntry+a.Kind+a.MissingMeasurement < b.AffectedEntry+b.Kind+b.MissingMeasurement
	})
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(binding)
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		return PrerequisiteRequirementBinding{}, fmt.Errorf("requirement derivation: %w", err)
	}
	return binding, nil
}

func entryOwnsSymbol(entry rawAdvisoryEntry, pkg, symbol string) bool {
	for _, imp := range entry.Imports {
		if imp.Path != pkg {
			continue
		}
		for _, declared := range imp.Symbols {
			if declared == symbol {
				return true
			}
		}
	}
	// A module-only record can own a curated symbol in the exact named
	// package, but cannot claim a sibling module or arbitrary subpackage.
	return len(entry.Imports) == 0 && entry.Module == pkg
}

func dependencyDischargesEntry(dependency *DependencyApplicability, affectedEntry, module string) bool {
	if dependency == nil || dependency.Result != DependencyRangeOutOfRange {
		return false
	}
	return affectedSelector(dependency.AffectedEntry) == affectedEntry && module != "" && dependency.ModulePath == module
}

func bindDescriptorEntry(entries []rawAdvisoryEntry, requirement PrerequisiteRequirement) (string, int, error) {
	if requirement.AffectedEntryIndex != nil {
		for _, entry := range entries {
			if entry.Index == *requirement.AffectedEntryIndex {
				if requirement.AffectedEntry != "" && requirement.AffectedEntry != fmt.Sprintf("affected[%d]", entry.Index) {
					return "", 0, fmt.Errorf("affected entry %q disagrees with original index affected[%d]", requirement.AffectedEntry, entry.Index)
				}
				return fmt.Sprintf("affected[%d]", entry.Index), entry.Index, nil
			}
		}
		return "", 0, fmt.Errorf("affected entry index %d is not present in the original advisory inventory", *requirement.AffectedEntryIndex)
	}
	if requirement.AffectedEntry != "" {
		for _, entry := range entries {
			if fmt.Sprintf("affected[%d]", entry.Index) == requirement.AffectedEntry {
				return requirement.AffectedEntry, entry.Index, nil
			}
		}
		return "", 0, fmt.Errorf("affected entry %q is not present in the original advisory inventory", requirement.AffectedEntry)
	}
	// No explicit binding: accept only an unambiguous package or module
	// binding. Never choose the first entry by document order.
	var matched []rawAdvisoryEntry
	packagePath := firstNonEmpty(requirement.Package, requirement.Subject)
	for _, entry := range entries {
		if entry.Module != "" && (packagePath == entry.Module || strings.HasPrefix(packagePath, entry.Module+"/")) {
			matched = append(matched, entry)
			continue
		}
		for _, imp := range entry.Imports {
			if imp.Path != "" && (packagePath == imp.Path || strings.HasPrefix(packagePath, imp.Path+".")) {
				matched = append(matched, entry)
				break
			}
		}
	}
	unique := map[int]rawAdvisoryEntry{}
	for _, entry := range matched {
		unique[entry.Index] = entry
	}
	if len(unique) != 1 {
		return "", 0, fmt.Errorf("descriptor must bind to exactly one original affected entry; matched %d", len(unique))
	}
	for _, entry := range unique {
		return fmt.Sprintf("affected[%d]", entry.Index), entry.Index, nil
	}
	return "", 0, errors.New("unreachable")
}

func validateNoConflictingRequirements(requirements []PrerequisiteRequirement) error {
	seen := map[string]string{}
	for _, requirement := range requirements {
		branch := requirement.effectiveBranch()
		key := strings.Join([]string{requirement.AdvisoryDigest, affectedIndexKey(requirement.AffectedEntryIndex), requirement.AffectedEntry, branch, string(requirement.Kind), requirement.effectiveSubject()}, "\x00")
		hash := CanonicalPrerequisiteRequirementHash(requirement)
		if previous, ok := seen[key]; ok && previous != hash {
			return fmt.Errorf("requirements disagree on branch %q for subject %q", branch, requirement.effectiveSubject())
		}
		seen[key] = hash
	}
	return nil
}

// DerivePrerequisiteRequirementsFromInvestigation derives the binding from a
// pinned investigation set and finding. It is shared by preparation, native
// Stage 0 intake and prepared execution.
func DerivePrerequisiteRequirementsFromInvestigation(
	finding FindingInput,
	inputs InvestigationInputs,
	snapshotHash string,
	requestedTarget *TriageTarget,
) (PrerequisiteRequirementBinding, error) {
	advisoryRaw, digest := primaryAdvisoryBytes(finding, inputs)
	return DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding:                       finding,
		AdvisoryRaw:                   advisoryRaw,
		AdvisoryDigest:                digest,
		SnapshotHash:                  snapshotHash,
		RequestedTarget:               requestedTarget,
		Profile:                       inputs.Profile,
		AffectedSymbols:               inputs.AffectedSymbols,
		ReviewedDescriptors:           reviewedDescriptorsFrom(inputs),
		SupplementalAdvisoryRelations: supplementalAdvisoryRelationsForInputs(inputs),
		SupplementalAdvisoryRecords:   inputs.Records,
		Dependency:                    nil,
	})
}

// EnsureRequirementBinding derives the binding after Stage 0 has pinned the
// finding, advisory bytes, snapshot, requested target and profile. When a
// binding is already present (prepared execution), it is rederived and must
// reproduce the recorded hash; changed bytes or a foreign binding fail
// admission before any model role starts.
func EnsureRequirementBinding(s0 *Stage0Result) error {
	if s0 == nil {
		return errors.New("requirement binding: nil stage0 result")
	}
	target := requestedRequirementTarget(*s0)
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding:                       s0.Input,
		AdvisoryRaw:                   primaryAdvisoryRaw(*s0),
		AdvisoryDigest:                strings.TrimSpace(s0.Advisory.SHA256),
		SnapshotHash:                  s0.Snapshot.ContentHash,
		RequestedTarget:               target,
		Profile:                       s0.Investigation.Profile,
		AffectedSymbols:               s0.Investigation.AffectedSymbols,
		ReviewedDescriptors:           reviewedDescriptorsFrom(s0.Investigation),
		SupplementalAdvisoryRelations: supplementalAdvisoryRelationsForInputs(s0.Investigation),
		SupplementalAdvisoryRecords:   s0.Investigation.Records,
	})
	if err != nil {
		return err
	}
	if recorded := s0.Investigation.RequirementBinding; recorded != nil {
		if recorded.Hash != binding.Hash {
			return fmt.Errorf("requirement binding drift: recorded %s does not match the rederived %s", recorded.Hash, binding.Hash)
		}
	}
	s0.Investigation.RequirementBinding = &binding
	s0.Investigation.Requirements = clonePrerequisiteRequirements(binding.Requirements)
	return nil
}

func primaryAdvisoryRaw(s0 Stage0Result) []byte {
	if rec, ok := s0.Investigation.primaryCapturedRecord(
		s0.Input.Finding.Vulnerability.IDs, []string{s0.Advisory.ID, s0.Advisory.ResolvedID}); ok && len(rec.Raw) > 0 {
		return rec.Raw
	}
	return nil
}

// RequestedRequirementTarget returns the canonical requested target used by
// requirement derivation for one pinned Stage 0 result.
func RequestedRequirementTarget(s0 Stage0Result) *TriageTarget {
	return requestedRequirementTarget(s0)
}

func requestedRequirementTarget(s0 Stage0Result) *TriageTarget {
	if s0.Input.Finding.Target.Deployment != "" {
		return &TriageTarget{
			Kind: TriageTargetDeployment, DeploymentID: s0.Input.Finding.Target.Deployment,
			Build: cloneBuildTarget(s0.BuildTarget), Profile: cloneTriageProfile(s0.Investigation.Profile),
		}
	}
	if s0.Investigation.ReleaseScope != nil {
		scope := s0.Investigation.ReleaseScope
		build := scope.Target
		if scope.IsLibraryRoot() {
			return &TriageTarget{
				Kind: TriageTargetSourceSnapshot, SnapshotHash: s0.Snapshot.ContentHash,
				Entrypoint: scope.Entrypoint, Build: &build, ModuleRoot: scope.ModuleRoot,
				Source: "operator-declared", Profile: cloneTriageProfile(s0.Investigation.Profile),
			}
		}
		return &TriageTarget{
			Kind: TriageTargetReleaseBuild, SnapshotHash: s0.Snapshot.ContentHash,
			Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
			RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
			ModuleRoot: scope.ModuleRoot, Source: "operator-declared",
			Profile: cloneTriageProfile(s0.Investigation.Profile),
		}
	}
	return &TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: s0.Snapshot.ContentHash,
		Profile: cloneTriageProfile(s0.Investigation.Profile),
	}
}

func primaryAdvisoryBytes(finding FindingInput, inputs InvestigationInputs) ([]byte, string) {
	if rec, ok := inputs.PrimaryCapturedRecord(finding.Finding.Vulnerability.IDs); ok && len(rec.Raw) > 0 {
		return rec.Raw, rec.SHA256
	}
	return nil, ""
}

// supplementalAdvisoryRelationsForInputs prefers the reviewed top-level
// relation list and falls back to an already prepared binding so a
// round-tripped projection rederives the identical relation set.
func supplementalAdvisoryRelationsForInputs(inputs InvestigationInputs) []SupplementalAdvisoryRelation {
	if len(inputs.SupplementalAdvisoryRelations) > 0 {
		return inputs.SupplementalAdvisoryRelations
	}
	if inputs.RequirementBinding != nil {
		return inputs.RequirementBinding.SupplementalAdvisoryRelations
	}
	return nil
}

func reviewedDescriptorsFrom(inputs InvestigationInputs) []PrerequisiteRequirement {
	var out []PrerequisiteRequirement
	for _, requirement := range inputs.Requirements {
		if requirement.Provenance == PrerequisiteRequirementStructured {
			continue
		}
		out = append(out, requirement)
	}
	return out
}

// Marshal... is intentionally absent: the binding is persisted as part of
// investigation-inputs.json so its bytes travel with the case.

func decodeRequirementBinding(raw json.RawMessage) (PrerequisiteRequirementBinding, error) {
	var binding PrerequisiteRequirementBinding
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&binding); err != nil {
		return binding, err
	}
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		return binding, err
	}
	return binding, nil
}
