package triage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

// ModelMandatoryConditionSource adapts the deterministic exploit model to the
// proof contract. Models are keyed by advisory id; no assessment text is read.
type ModelMandatoryConditionSource struct {
	Models           map[string]domain.ExploitModel
	RuleID           string
	RuleVersion      string
	Module           string
	ResolvedVersion  string
	SnapshotHash     string
	BuildContextHash string
	Ruleset          string
}

func (s ModelMandatoryConditionSource) RuleSetHash() string { return s.Ruleset }

func (s ModelMandatoryConditionSource) Resolve(ctx context.Context, in MandatoryConditionLookup) (MandatoryCondition, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MandatoryCondition{}, err
	}
	if s.Ruleset == "" || s.SnapshotHash == "" || s.BuildContextHash == "" {
		// Fail closed: an unbound source can never support a proof, and
		// saying so explicitly keeps the failure mode honest instead of
		// returning a condition the verifier must then reject.
		return MandatoryCondition{}, ErrMandatorySourceUnbound
	}
	model, ok := s.Models[in.AdvisoryID]
	if !ok {
		return MandatoryCondition{}, fmt.Errorf("mandatory condition source: advisory %q unsupported", in.AdvisoryID)
	}
	if s.Module != "" && s.Module != in.Module {
		return MandatoryCondition{}, fmt.Errorf("module binding mismatch")
	}
	if s.ResolvedVersion != "" && s.ResolvedVersion != in.ResolvedVersion {
		return MandatoryCondition{}, fmt.Errorf("version binding mismatch")
	}
	if s.SnapshotHash != "" && s.SnapshotHash != in.SnapshotHash {
		return MandatoryCondition{}, fmt.Errorf("snapshot binding mismatch")
	}
	for _, c := range model.MandatoryConditions {
		if string(c.ID) != in.Proposal.ConditionID {
			continue
		}
		if c.Subject == nil && len(c.Subjects) == 0 {
			return MandatoryCondition{}, fmt.Errorf("condition %q has no subjects", c.ID)
		}
		subs := append([]domain.SymbolRef(nil), c.Subjects...)
		if c.Subject != nil {
			subs = append([]domain.SymbolRef{*c.Subject}, subs...)
		}
		expected := make([]FalsifierSubject, 0, len(subs))
		for _, x := range subs {
			expected = append(expected, FalsifierSubject{Package: x.Package, Symbol: x.Symbol})
		}
		kind := conditionFalsifierKind(c.Kind)
		if kind == "" {
			return MandatoryCondition{}, fmt.Errorf("condition kind unsupported")
		}
		// A symbol-reachable condition can only be falsified by function
		// deadness. That is a negative only under the model's admitted
		// invocation-necessity premise: DEFECTIVE_CHECK binds the check,
		// OMITTED_CHECK binds the omission site, and UNRESOLVED/nil admits
		// nothing. A check-only subject set never satisfies an omission
		// contract.
		if kind == FalsifierLocusFunctionAbsent {
			if _, perr := domain.RequireDeadnessPremise(model.DefectSemantics, subs); perr != nil {
				return MandatoryCondition{}, fmt.Errorf("condition %q: %w", c.ID, perr)
			}
		}
		return MandatoryCondition{ID: string(c.ID), Kind: kind, Mandatory: c.Mandatory, RuleID: s.RuleID, RuleVersion: s.RuleVersion, ExpectedSubjects: expected, SnapshotHash: s.SnapshotHash, BuildContextHash: s.BuildContextHash, DefectSemantics: model.DefectSemantics}, nil
	}
	return MandatoryCondition{}, fmt.Errorf("condition %q unsupported", in.Proposal.ConditionID)
}

func conditionFalsifierKind(k domain.ConditionKind) FalsifierKind {
	switch k {
	case domain.ConditionMissingCall:
		return FalsifierCodeAbsent
	case domain.ConditionSymbolReachable:
		return FalsifierLocusFunctionAbsent
	case domain.ConditionBuild:
		return FalsifierLocusPackageAbsent
	}
	return ""
}

// MandatoryConditionSourceOptions binds the deterministic adapter to one
// resolved finding: the advisory-keyed exploit models plus the exact
// module/version/snapshot/build identity the proof must be issued against.
// Every field is required — a partially bound source can never admit a proof,
// and NewConfiguredMandatoryConditionSource refuses to create one.
type MandatoryConditionSourceOptions struct {
	Models           map[string]domain.ExploitModel
	RuleID           string
	RuleVersion      string
	RuleSetHash      string
	Module           string
	ResolvedVersion  string
	SnapshotHash     string
	BuildContextHash string
}

// ErrMandatorySourceUnbound marks a source that is not bound to a ruleset,
// snapshot and build context; under the proof contract such a source can only
// ever answer UNKNOWN.
var ErrMandatorySourceUnbound = errors.New("mandatory condition source is not bound to a ruleset, snapshot and build context")

// NewConfiguredMandatoryConditionSource returns the production adapter: it
// fails closed at construction when any binding is missing, so an unbound
// source can never be used to admit a proof by accident.
func NewConfiguredMandatoryConditionSource(o MandatoryConditionSourceOptions) (MandatoryConditionSource, error) {
	switch {
	case len(o.Models) == 0:
		return nil, errors.New("mandatory condition source: no exploit models")
	case o.RuleID == "" || o.RuleVersion == "":
		return nil, errors.New("mandatory condition source: rule id and version are required")
	case o.RuleSetHash == "":
		return nil, errors.New("mandatory condition source: ruleset hash is required")
	case o.Module == "":
		return nil, errors.New("mandatory condition source: module binding is required")
	case o.ResolvedVersion == "":
		return nil, errors.New("mandatory condition source: resolved version binding is required")
	case o.SnapshotHash == "":
		return nil, errors.New("mandatory condition source: snapshot binding is required")
	case o.BuildContextHash == "":
		return nil, errors.New("mandatory condition source: build context binding is required")
	}
	return ModelMandatoryConditionSource{
		Models:           o.Models,
		RuleID:           o.RuleID,
		RuleVersion:      o.RuleVersion,
		Ruleset:          o.RuleSetHash,
		Module:           o.Module,
		ResolvedVersion:  o.ResolvedVersion,
		SnapshotHash:     o.SnapshotHash,
		BuildContextHash: o.BuildContextHash,
	}, nil
}

// NewModelMandatoryConditionSource returns an intentionally unbound adapter:
// it resolves deterministic conditions for tests and diagnostics only and
// never admits a proof, because the ruleset, snapshot and build-context
// bindings are empty. Production callers use
// NewConfiguredMandatoryConditionSource.
func NewModelMandatoryConditionSource(models map[string]domain.ExploitModel, ruleID, ruleVersion string) MandatoryConditionSource {
	return ModelMandatoryConditionSource{Models: models, RuleID: ruleID, RuleVersion: ruleVersion}
}

// The live bound-locus lane is code-owned: these identities never come from
// an investigator proposal, a model answer or a certificate. They name the
// deterministic rule that turns a reviewed symbol-reachable condition into
// the one admissible locus_function_unreached check.
const (
	MandatoryLocusConditionRuleID       = "reviewed-symbol-reachable-locus"
	MandatoryLocusConditionRuleVersion  = "v1"
	MandatoryLocusConditionCheckerID    = "symbol-unreachability"
	MandatoryLocusConditionCoverageRule = "symbol-unreachability-locus-deadness.v1"
	MandatoryLocusConditionKind         = string(domain.ConditionSymbolReachable)
)

// BoundMandatoryLocusProjection is the run-side projection of one
// mechanism-bound mandatory operation: the exact catalog entry that may be
// advertised and admitted, its run binding, and the deterministic source
// that resolves it. Both are derived from the binding; the catalog never
// invents a condition and the source never accepts the proposal's claims.
type BoundMandatoryLocusProjection struct {
	Binding        MandatoryConditionBinding
	Catalog        ConditionCatalog
	CatalogBinding CatalogBinding
	Source         MandatoryConditionSource
}

// ProjectBoundMandatoryLocus projects a successful BindMandatoryCondition
// result into the existing condition-catalog and mandatory-source contracts.
// The bound condition is a SYMBOL_REACHABLE advisory obligation whose only
// admissible falsifier is the deterministic kernel's locus_function_unreached
// proof; AdvisoryConditionSource keeps owning plain code-absence conditions.
//
// module and resolvedVersion must be the selected affected dependency's
// coordinates, and rulesetHash the run's deterministic ruleset. The
// projection fails closed on a partial binding, missing coordinate or an
// unbound source.
func ProjectBoundMandatoryLocus(binding MandatoryConditionBinding, advisoryIDs []string,
	module, resolvedVersion, rulesetHash string) (BoundMandatoryLocusProjection, error) {
	if err := ValidateMandatoryConditionBinding(binding); err != nil {
		return BoundMandatoryLocusProjection{}, fmt.Errorf("bound locus projection: %w", err)
	}
	if strings.TrimSpace(module) == "" || strings.TrimSpace(resolvedVersion) == "" {
		return BoundMandatoryLocusProjection{}, errors.New("bound locus projection: the selected affected dependency module and version are required")
	}
	if strings.TrimSpace(rulesetHash) == "" {
		return BoundMandatoryLocusProjection{}, errors.New("bound locus projection: ruleset hash is required")
	}
	if strings.TrimSpace(binding.Scope.MeasuredBuildHash) == "" {
		return BoundMandatoryLocusProjection{}, errors.New("bound locus projection: the measured build identity is required")
	}

	catalog := ConditionCatalog{
		SchemaVersion:   ConditionCatalogSchemaVersion,
		CatalogID:       "catalog-" + binding.ConditionID,
		AdvisoryID:      binding.Material.RecordID,
		AdvisoryDigest:  binding.Scope.AdvisoryDigest,
		CaseIdentityRef: binding.Scope.FindingID,
		Conditions: []CatalogCondition{{
			ConditionID:           binding.ConditionID,
			Kind:                  MandatoryLocusConditionKind,
			Mandatory:             true,
			Subjects:              []CatalogSubject{{Package: binding.Locus.Package, Symbol: binding.Locus.Symbol, Role: "mandatory-control"}},
			CheckerID:             MandatoryLocusConditionCheckerID,
			CheckerVersion:        MandatoryLocusConditionRuleVersion,
			AllowedFalsifierKinds: []FalsifierKind{FalsifierLocusFunctionAbsent},
			CoverageRule:          MandatoryLocusConditionCoverageRule,
		}},
	}
	catalog.Sign()
	if err := catalog.Validate(); err != nil {
		return BoundMandatoryLocusProjection{}, fmt.Errorf("bound locus projection: %w", err)
	}
	catalogBinding := CatalogBinding{
		AdvisoryID:          catalog.AdvisoryID,
		AdvisoryDigest:      catalog.AdvisoryDigest,
		CaseIdentityRef:     catalog.CaseIdentityRef,
		ExpectedCatalogHash: catalog.CatalogHash,
	}

	models := map[string]domain.ExploitModel{}
	conditionID := domain.ConditionID(binding.ConditionID)
	locus := binding.Locus
	contract := cloneDefectSemanticsContract(binding.DefectSemantics)
	model := domain.ExploitModel{
		MandatoryConditions: []domain.Condition{{
			ID: conditionID, Kind: domain.ConditionSymbolReachable, Mandatory: true,
			Subject: &locus,
		}},
		DefectSemantics: &contract,
	}
	for _, advisoryID := range append(append([]string(nil), advisoryIDs...), binding.Material.RecordID, binding.DefectSemantics.RecordID) {
		advisoryID = strings.TrimSpace(advisoryID)
		if advisoryID != "" {
			models[advisoryID] = model
		}
	}
	if len(models) == 0 {
		return BoundMandatoryLocusProjection{}, errors.New("bound locus projection: no advisory identity is available for the mandatory condition source")
	}
	source, err := NewConfiguredMandatoryConditionSource(MandatoryConditionSourceOptions{
		Models:           models,
		RuleID:           MandatoryLocusConditionRuleID,
		RuleVersion:      MandatoryLocusConditionRuleVersion,
		RuleSetHash:      rulesetHash,
		Module:           module,
		ResolvedVersion:  resolvedVersion,
		SnapshotHash:     binding.Scope.SnapshotHash,
		BuildContextHash: binding.Scope.MeasuredBuildHash,
	})
	if err != nil {
		return BoundMandatoryLocusProjection{}, fmt.Errorf("bound locus projection: %w", err)
	}
	return BoundMandatoryLocusProjection{
		Binding: binding, Catalog: catalog, CatalogBinding: catalogBinding, Source: source,
	}, nil
}

// ReviewedLocusRequirementCount counts reviewed requirements that carry the
// optional typed defect-semantics contract. Only such a descriptor can start
// the bound-locus lane; a locator or a symbol name alone never can.
func ReviewedLocusRequirementCount(inputs InvestigationInputs) int {
	count := 0
	for _, requirement := range inputs.Requirements {
		if requirement.Descriptor != nil && requirement.Descriptor.DefectSemantics != nil {
			count++
		}
	}
	return count
}

// BindReviewedLocus is the single construction path for the reviewed
// mandatory-operation binding: the one reviewed requirement carrying a typed
// defect-semantics contract is rebound through Stage 0's captured advisory
// bytes and projected through the code-owned catalog/source adapter. Live
// composition and offline replay call it, so the trusted rule and condition
// identity are never read back from a saved verdict or certificate. A run
// with no reviewed contract yields no projection; more than one contract is
// ambiguous and fails closed.
func BindReviewedLocus(s0 *Stage0Result, rulesetHash string) (*BoundMandatoryLocusProjection, error) {
	if s0 == nil {
		return nil, errors.New("bound locus: nil stage0 result")
	}
	switch ReviewedLocusRequirementCount(s0.Investigation) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, errors.New("bound locus: more than one reviewed defect-semantics requirement; the mandatory operation is ambiguous")
	}
	if err := EnsureRequirementBinding(s0); err != nil {
		return nil, fmt.Errorf("bound locus: requirement derivation: %w", err)
	}
	requirementBinding := s0.Investigation.RequirementBinding
	if requirementBinding == nil {
		return nil, errors.New("bound locus: requirement binding is unavailable")
	}
	var candidates []PrerequisiteRequirement
	for _, requirement := range requirementBinding.Requirements {
		if requirement.Descriptor != nil && requirement.Descriptor.DefectSemantics != nil {
			candidates = append(candidates, requirement)
		}
	}
	if len(candidates) != 1 {
		return nil, fmt.Errorf("bound locus: %d reviewed defect-semantics requirements after derivation; exactly one is required", len(candidates))
	}
	requirement := candidates[0]
	dependency := s0.Dependency
	if dependency == nil || strings.TrimSpace(dependency.ModulePath) == "" || strings.TrimSpace(dependency.ObservedVersion) == "" {
		return nil, errors.New("bound locus: the selected affected dependency module and version are unavailable")
	}
	binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
		Stage0:          *s0,
		RequirementHash: CanonicalPrerequisiteRequirementHash(requirement),
		DefectSemantics: requirement.Descriptor.DefectSemantics,
	})
	if err != nil {
		return nil, fmt.Errorf("bound locus: %w", err)
	}
	advisoryIDs := append([]string(nil), s0.Input.Finding.Vulnerability.IDs...)
	advisoryIDs = append(advisoryIDs, s0.Advisory.ID, s0.Advisory.ResolvedID)
	projection, err := ProjectBoundMandatoryLocus(binding, advisoryIDs,
		dependency.ModulePath, dependency.ObservedVersion, rulesetHash)
	if err != nil {
		return nil, err
	}
	return &projection, nil
}

// MandatoryConditionSourceSet resolves a proposal from the first bound source
// that accepts its exact condition id. It is the run-side composition of the
// bound-locus source with the existing advisory code-absence source: each
// source keeps its own conditions, subjects and rule identity, and an
// identifier one source does not own falls through instead of being mapped
// onto a different condition.
type MandatoryConditionSourceSet struct {
	Sources []MandatoryConditionSource
	Ruleset string
}

func (s MandatoryConditionSourceSet) RuleSetHash() string { return s.Ruleset }

func (s MandatoryConditionSourceSet) Resolve(ctx context.Context, in MandatoryConditionLookup) (MandatoryCondition, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(s.Ruleset) == "" {
		return MandatoryCondition{}, ErrMandatorySourceUnbound
	}
	var errs []error
	for _, source := range s.Sources {
		if source == nil {
			continue
		}
		if source.RuleSetHash() != s.Ruleset {
			errs = append(errs, errors.New("source ruleset hash mismatch"))
			continue
		}
		condition, err := source.Resolve(ctx, in)
		if err == nil {
			return condition, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return MandatoryCondition{}, ErrMandatorySourceUnbound
	}
	return MandatoryCondition{}, fmt.Errorf("mandatory condition source set: %w", errors.Join(errs...))
}

func canonicalConditionKey(advisory, module, version, snapshot string) string {
	return strings.Join([]string{advisory, module, version, snapshot}, "\x00")
}

const (
	// MandatoryConditionBindingSchemaVersion identifies the code-derived
	// binding between one canonical prerequisite requirement and the exact
	// structured advisory declaration that makes its subject necessary.
	MandatoryConditionBindingSchemaVersion = "mandatory-condition-binding.v1"
	// MandatoryConditionBindingPolicy names the rule that admits a binding:
	// the selected original affected entry must carry the exact typed symbol
	// and an explicit reviewed mechanism (or an exact reviewed supplemental
	// advisory relation) must select it; the exact subject must remain
	// covered by the resulting deadness premise. Prose, raw symbol membership
	// and fix text never establish necessity on their own.
	MandatoryConditionBindingPolicy = "advisory-mechanism-deadness.v1"
	// MandatoryConditionBuildProvenance records that the effective build was
	// derived from the pinned target, not accepted from the caller. A caller
	// value is only an assertion that must equal the derived identity.
	MandatoryConditionBuildProvenance = "pinned-target"
	// MandatoryConditionClaimProvenance records that a claim was attached only
	// after lookup in a scope-bound sealed assessment.
	MandatoryConditionClaimProvenance = "sealed-assessment"
)

// MandatoryConditionMaterialRef is the digest-bound reference to the exact
// advisory record a condition was admitted from. The complete bytes stay in
// the captured material archive; a decision that needs them rehashes the
// referenced document instead of trusting this record.
type MandatoryConditionMaterialRef struct {
	RecordID string `json:"record_id"`
	// Digest is the lowercase hex sha256 of the complete record bytes.
	Digest string `json:"digest"`
	Size   int64  `json:"size,omitempty"`
}

// MandatoryConditionFixRef is the digest-bound reference to one exact fix
// owned by the advisory record. A missing/unavailable fix has no bytes and
// therefore never appears here.
type MandatoryConditionFixRef struct {
	RecordID     string `json:"record_id"`
	RecordDigest string `json:"record_digest"`
	Locator      string `json:"locator"`
	Digest       string `json:"digest"`
	Size         int64  `json:"size,omitempty"`
}

// MandatoryConditionClaim qualifies one agent claim by the sealed assessment
// that declared it. A local claim id such as "c1" is not an identity: the same
// spelling on two roles, sessions or assessments names different claims and
// must never be merged or compared as equal.
type MandatoryConditionClaim struct {
	ClaimID string            `json:"claim_id"`
	Owner   VerificationOwner `json:"owner"`
	// Provenance is code-set after the claim id resolves in the exact sealed
	// assessment bound to this finding and snapshot. A caller cannot label an
	// arbitrary local claim id as sealed evidence.
	Provenance string `json:"provenance"`
}

// MandatoryConditionClaimLookup selects one claim by its owner role, sealed
// session and owner-local claim id. The assessment hash and the claim set are
// never supplied by the caller: they are derived from the sealed document in
// MandatoryConditionSealedAssessment.
type MandatoryConditionClaimLookup struct {
	ClaimID   string           `json:"claim_id"`
	Role      VerificationRole `json:"role"`
	SessionID string           `json:"session_id"`
}

func (l MandatoryConditionClaimLookup) Validate() error {
	if strings.TrimSpace(l.ClaimID) == "" {
		return errors.New("mandatory condition claim id is required")
	}
	if !l.Role.Valid() {
		return fmt.Errorf("mandatory condition claim role %q is not a model role", l.Role)
	}
	if strings.TrimSpace(l.SessionID) == "" {
		return errors.New("mandatory condition claim session id is required")
	}
	return nil
}

// MandatoryConditionSealedAssessment is the scope-bound sealed assessment
// lookup input. Document is the exact code-sealed role assessment; its
// canonical assessment and wrapper hashes must reproduce, and both the owner
// tuple and the claim ids are derived from that document. SnapshotHash binds
// the assessment to the pinned Stage 0 scope.
type MandatoryConditionSealedAssessment struct {
	FindingID    string                      `json:"finding_id"`
	SnapshotHash string                      `json:"snapshot_hash"`
	Document     AgentRoleAssessmentDocument `json:"document"`
}

// Validate enforces the complete sealed-assessment identity and rehashes the
// embedded assessment and document.
func (a MandatoryConditionSealedAssessment) Validate() error {
	if strings.TrimSpace(a.FindingID) == "" {
		return errors.New("sealed assessment finding id is required")
	}
	if strings.TrimSpace(a.SnapshotHash) == "" {
		return errors.New("sealed assessment snapshot hash is required")
	}
	if err := a.Document.Validate(); err != nil {
		return fmt.Errorf("sealed assessment document: %w", err)
	}
	if a.Document.FindingID != a.FindingID {
		return fmt.Errorf("sealed assessment document finding %q is not %q", a.Document.FindingID, a.FindingID)
	}
	if _, err := a.owner(); err != nil {
		return err
	}
	return nil
}

// owner derives the verification owner from the sealed document; the caller
// never supplies the assessment hash or claims.
func (a MandatoryConditionSealedAssessment) owner() (VerificationOwner, error) {
	role, err := verificationRoleForSealedAssessmentDocument(a.Document)
	if err != nil {
		return VerificationOwner{}, err
	}
	owner := VerificationOwner{
		Role:           role,
		AssessmentHash: a.Document.AssessmentHash,
		SessionID:      a.Document.SessionID,
	}
	if err := owner.Validate(); err != nil {
		return VerificationOwner{}, fmt.Errorf("sealed assessment owner: %w", err)
	}
	return owner, nil
}

func verificationRoleForSealedAssessmentDocument(doc AgentRoleAssessmentDocument) (VerificationRole, error) {
	switch {
	case doc.Role == SessionRoleInvestigator && doc.Phase == SessionPhaseInvestigation:
		return VerificationRoleInvestigator, nil
	case doc.Role == SessionRoleReviewer && doc.Phase == SessionPhaseBlindReview:
		return VerificationRoleBlindReviewer, nil
	}
	return "", fmt.Errorf("sealed assessment role/phase %s/%s is not a model claim owner", doc.Role, doc.Phase)
}

// Validate enforces the complete claim identity. A claim id without its role,
// sealed session, assessment hash and sealed-assessment provenance is refused.
func (c MandatoryConditionClaim) Validate() error {
	if strings.TrimSpace(c.ClaimID) == "" {
		return errors.New("mandatory condition claim id is required")
	}
	if err := c.Owner.Validate(); err != nil {
		return fmt.Errorf("mandatory condition claim owner: %w", err)
	}
	if c.Provenance != MandatoryConditionClaimProvenance {
		return fmt.Errorf("mandatory condition claim provenance %q is not %s", c.Provenance, MandatoryConditionClaimProvenance)
	}
	return nil
}

// Key is the complete claim identity. It hashes the structured tuple rather
// than concatenating fields with NULs, so no two role/session/assessment
// combinations can collide through an embedded separator.
func (c MandatoryConditionClaim) Key() string {
	return hashCanonical(struct {
		ClaimID    string `json:"claim_id"`
		Role       string `json:"role"`
		SessionID  string `json:"session_id"`
		Assessment string `json:"assessment_hash"`
		Provenance string `json:"provenance"`
	}{c.ClaimID, string(c.Owner.Role), c.Owner.SessionID, c.Owner.AssessmentHash, c.Provenance})
}

// MandatoryConditionReviewedMechanismSchemaVersion identifies the reviewed
// structured mechanism relation: one exact check declaration and, for
// OMITTED_CHECK, one exact omission-site declaration. It is reviewed input,
// never free text.
const MandatoryConditionReviewedMechanismSchemaVersion = "mandatory-condition-reviewed-mechanism.v1"

// MandatoryConditionReviewedSymbol names one exact Go declaration without
// flattening package or receiver identity.
type MandatoryConditionReviewedSymbol struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver,omitempty"`
	Member   string `json:"member"`
}

func (s MandatoryConditionReviewedSymbol) Symbol() string {
	member := strings.TrimSpace(s.Member)
	if receiver := strings.TrimSpace(s.Receiver); receiver != "" {
		return receiver + "." + member
	}
	return member
}

func (s MandatoryConditionReviewedSymbol) Ref() domain.SymbolRef {
	return domain.SymbolRef{Package: strings.TrimSpace(s.Package), Symbol: s.Symbol()}
}

func (s MandatoryConditionReviewedSymbol) Validate() error {
	if err := validateAffectedPackage(s.Package); err != nil {
		return fmt.Errorf("reviewed mechanism symbol package: %w", err)
	}
	if receiver := strings.TrimSpace(s.Receiver); receiver != "" {
		if err := validateSupplementalRelationIdentifier("receiver", receiver); err != nil {
			return fmt.Errorf("reviewed mechanism symbol %s", err)
		}
	}
	if err := validateSupplementalRelationIdentifier("member", strings.TrimSpace(s.Member)); err != nil {
		return fmt.Errorf("reviewed mechanism symbol %s", err)
	}
	return nil
}

// MandatoryConditionReviewedMechanism is the reviewed structured statement
// that one exact declaration is the advisory mechanism and, for
// OMITTED_CHECK, the exact declaration that contains the omission. Raw
// advisory symbol membership alone never substitutes for this selection.
type MandatoryConditionReviewedMechanism struct {
	SchemaVersion      string                           `json:"schema_version"`
	AdvisoryDigest     string                           `json:"advisory_digest"`
	AffectedEntry      string                           `json:"affected_entry"`
	AffectedEntryIndex int                              `json:"affected_entry_index"`
	Check              MandatoryConditionReviewedSymbol `json:"check"`
	// OmissionSite is required for OMITTED_CHECK and must be nil for
	// DEFECTIVE_CHECK.
	OmissionSite *MandatoryConditionReviewedSymbol `json:"omission_site,omitempty"`
	Descriptor   ReviewedRequirementDescriptor     `json:"descriptor"`
}

func (m MandatoryConditionReviewedMechanism) Validate() error {
	if m.SchemaVersion != MandatoryConditionReviewedMechanismSchemaVersion {
		return fmt.Errorf("reviewed mechanism schema %q is not %s", m.SchemaVersion, MandatoryConditionReviewedMechanismSchemaVersion)
	}
	if _, err := normalizedDigest(m.AdvisoryDigest); err != nil {
		return fmt.Errorf("reviewed mechanism advisory digest: %w", err)
	}
	if m.AffectedEntryIndex < 0 {
		return errors.New("reviewed mechanism affected entry index is negative")
	}
	if m.AffectedEntry != fmt.Sprintf("affected[%d]", m.AffectedEntryIndex) {
		return fmt.Errorf("reviewed mechanism affected entry %q disagrees with index %d", m.AffectedEntry, m.AffectedEntryIndex)
	}
	if err := m.Check.Validate(); err != nil {
		return fmt.Errorf("reviewed mechanism check: %w", err)
	}
	if m.OmissionSite != nil {
		if err := m.OmissionSite.Validate(); err != nil {
			return fmt.Errorf("reviewed mechanism omission site: %w", err)
		}
		if m.OmissionSite.Ref() == m.Check.Ref() {
			return errors.New("reviewed mechanism omission site is the missing check itself")
		}
	}
	if err := m.Descriptor.Validate(); err != nil {
		return fmt.Errorf("reviewed mechanism descriptor: %w", err)
	}
	if strings.TrimSpace(m.Descriptor.Source) == "" || strings.TrimSpace(m.Descriptor.Locator) == "" {
		return errors.New("reviewed mechanism requires a descriptor source and locator")
	}
	return nil
}

// MandatoryConditionBinding is the code-derived record that one canonical
// prerequisite requirement is mandatory for the advisory's mechanism, with
// the exact subject whose non-execution falsifies it. It is planning state:
// it establishes necessity, never that the subject is dead.
//
// The condition id is a pure function of the canonical requirement hash and
// the exact PrerequisiteKey (record digest, original affected[] index,
// branch, premise kind, subject, target and profile). Snapshot, measured and
// effective build identities, the root identity and digest-bound material
// references travel separately, so a proof issued against this binding cannot
// silently migrate to another record, entry, build or scope.
type MandatoryConditionBinding struct {
	SchemaVersion string `json:"schema_version"`
	Policy        string `json:"policy"`
	ConditionID   string `json:"condition_id"`
	// RequirementHash is CanonicalPrerequisiteRequirementHash of Requirement.
	RequirementHash string                  `json:"requirement_hash"`
	Key             PrerequisiteKey         `json:"key"`
	Requirement     PrerequisiteRequirement `json:"requirement"`
	// Scope carries the pinned snapshot/build identities, advisory digest,
	// affected entry, target, profile and requirement-binding hash. Every
	// field is checked against the key and requirement.
	Scope PrerequisiteScope `json:"scope"`
	// EffectiveBuildProvenance is always derived from the pinned target. It
	// labels that the scope's effective build is not an unchecked caller
	// assertion.
	EffectiveBuildProvenance string `json:"effective_build_provenance"`
	// RootIdentity is the canonical identity of the requested roots (target,
	// release scope, entrypoint and module root) the binding was issued
	// against.
	RootIdentity string `json:"root_identity"`
	// DefectSemantics is the admitted mechanism contract. It is kept in full
	// so a later proof can re-verify its grounds against the referenced bytes.
	DefectSemantics domain.DefectSemanticsContract `json:"defect_semantics"`
	// Locus is the exact symbol whose execution the mechanism requires:
	// contract.Check for DEFECTIVE_CHECK, contract.Pipeline for
	// OMITTED_CHECK. The absent check's own deadness is never the premise.
	Locus domain.SymbolRef `json:"locus"`
	// Necessity is the narrower deadness premise derived from the admitted
	// mechanism. For DEFECTIVE_CHECK it is the invocation-necessity premise
	// only: trigger arguments, payload shapes and pipeline fields are not
	// admitted and never travel in the binding.
	Necessity domain.DeadnessPremise        `json:"necessity"`
	Material  MandatoryConditionMaterialRef `json:"material"`
	Fix       *MandatoryConditionFixRef     `json:"fix,omitempty"`
	Claim     *MandatoryConditionClaim      `json:"claim,omitempty"`
	Hash      string                        `json:"hash"`
}

// MandatoryConditionBindingRequest selects one canonical requirement and
// supplies the candidate mechanism and claim. The requirement itself is
// resolved from the Stage 0 requirement binding; a caller cannot inject a new
// requirement, subject or mandatory flag. A reviewed descriptor or model
// proposal may choose the candidate, but only the selected affected entry's
// structured symbol (or a reviewed supplemental advisory relation naming that
// exact package/receiver/member) plus the derived deadness premise make the
// condition mandatory.
type MandatoryConditionBindingRequest struct {
	Stage0             Stage0Result
	RequirementHash    string
	Key                *PrerequisiteKey
	EffectiveBuildHash string
	DefectSemantics    *domain.DefectSemanticsContract
	// ReviewedMechanism is the reviewed structured relation that selects the
	// exact check and, for OMITTED_CHECK, the exact omission site. A
	// DEFECTIVE_CHECK may alternatively be grounded by an exact reviewed
	// supplemental advisory relation. Raw advisory symbol membership or
	// free-text evidence alone never admits the condition.
	ReviewedMechanism *MandatoryConditionReviewedMechanism
	// Claim selects one owner-local claim; the owner tuple and claims resolve
	// from the sealed assessment documents.
	Claim *MandatoryConditionClaimLookup
	// Assessments are the sealed assessment documents bound to this
	// finding/snapshot. A Claim is attached only when its role/session and
	// claim id resolve in exactly one verified document.
	Assessments []MandatoryConditionSealedAssessment
}

// MandatoryConditionID is the deterministic condition identity. It binds the
// canonical requirement hash to the complete plan key, so two neighboring
// affected[] entries, branches, targets or profiles never share a condition
// id even when they spell the same symbol.
func MandatoryConditionID(requirementHash string, key PrerequisiteKey) string {
	return "cond-" + hashCanonical(struct {
		RequirementHash string          `json:"requirement_hash"`
		Key             PrerequisiteKey `json:"key"`
	}{strings.TrimSpace(requirementHash), key})
}

// CanonicalMandatoryConditionBindingHash is the stable content identity of a
// binding. The stored Hash field is excluded and the mechanism grounds are
// order-insensitive.
func CanonicalMandatoryConditionBindingHash(b MandatoryConditionBinding) string {
	b = cloneMandatoryConditionBinding(b)
	b.Hash = ""
	return hashCanonical(b)
}

// ValidateMandatoryConditionBinding checks the binding's self-identity and
// every cross-field relationship that can be verified without the captured
// bytes. Ground verification against the exact advisory/fix bytes happens in
// BindMandatoryCondition; a serialized binding alone never admits a proof.
func ValidateMandatoryConditionBinding(b MandatoryConditionBinding) error {
	if b.SchemaVersion != MandatoryConditionBindingSchemaVersion {
		return fmt.Errorf("mandatory condition binding schema %q is not %s", b.SchemaVersion, MandatoryConditionBindingSchemaVersion)
	}
	if b.Policy != MandatoryConditionBindingPolicy {
		return fmt.Errorf("mandatory condition binding policy %q is not %s", b.Policy, MandatoryConditionBindingPolicy)
	}
	requirementHash := CanonicalPrerequisiteRequirementHash(b.Requirement)
	if strings.TrimSpace(b.RequirementHash) == "" || b.RequirementHash != requirementHash {
		return fmt.Errorf("mandatory condition binding requirement_hash %s does not match the canonical requirement %s", b.RequirementHash, requirementHash)
	}
	if !b.Key.Valid() {
		return errors.New("mandatory condition binding key is incomplete")
	}
	if b.Key.AdvisoryDigest != b.Requirement.AdvisoryDigest {
		return errors.New("mandatory condition binding key is bound to a different advisory digest")
	}
	if b.Key.AffectedEntry != affectedSelector(b.Requirement.AffectedEntry) && affectedSelector(b.Key.AffectedEntry) != affectedSelector(b.Requirement.AffectedEntry) {
		return errors.New("mandatory condition binding key names a different affected entry")
	}
	if b.Requirement.AffectedEntryIndex != nil {
		if b.Key.AffectedEntryIndex == nil || *b.Key.AffectedEntryIndex != *b.Requirement.AffectedEntryIndex {
			return errors.New("mandatory condition binding key names a different original affected index")
		}
	}
	if b.Requirement.AffectedEntry != "" && b.Key.AffectedEntry != b.Requirement.AffectedEntry {
		return errors.New("mandatory condition binding key disagrees with the requirement affected entry")
	}
	if b.Key.Premise != b.Requirement.premise() {
		return fmt.Errorf("mandatory condition binding key premise %q is not the requirement premise %q", b.Key.Premise, b.Requirement.premise())
	}
	if strings.TrimSpace(b.Key.Subject) == "" || b.Key.Subject != b.Requirement.effectiveSubject() {
		return errors.New("mandatory condition binding key names a different exact subject")
	}
	if strings.TrimSpace(b.Key.Branch) == "" {
		return errors.New("mandatory condition binding key has no branch")
	}
	if got := MandatoryConditionID(b.RequirementHash, b.Key); b.ConditionID != got {
		return fmt.Errorf("mandatory condition binding condition_id %q does not match its requirement/key identity %q", b.ConditionID, got)
	}
	if b.Scope.FindingID == "" || b.Scope.SnapshotHash == "" || b.Scope.MeasuredBuildHash == "" ||
		b.Scope.EffectiveBuildHash == "" || b.Scope.RequirementBindingHash == "" || b.Scope.AdvisoryDigest == "" {
		return errors.New("mandatory condition binding scope is incomplete")
	}
	if b.EffectiveBuildProvenance != MandatoryConditionBuildProvenance {
		return fmt.Errorf("mandatory condition binding effective build provenance %q is not %s",
			b.EffectiveBuildProvenance, MandatoryConditionBuildProvenance)
	}
	if b.Scope.AdvisoryDigest != b.Requirement.AdvisoryDigest {
		return errors.New("mandatory condition binding scope is bound to a different advisory digest")
	}
	if b.Scope.AffectedEntry != b.Key.AffectedEntry {
		return errors.New("mandatory condition binding scope names a different affected entry")
	}
	if b.Scope.TargetIdentity != b.Key.TargetIdentity || b.Scope.ProfileDigest != b.Key.ProfileDigest {
		return errors.New("mandatory condition binding scope target/profile does not match the key")
	}
	if strings.TrimSpace(b.RootIdentity) == "" {
		return errors.New("mandatory condition binding root identity is required")
	}
	if err := validateMandatoryConditionMaterialRef(b.Material); err != nil {
		return err
	}
	if b.Material.Digest != b.Scope.AdvisoryDigest {
		return errors.New("mandatory condition binding material is not the scope advisory")
	}
	if b.Fix != nil {
		if err := validateMandatoryConditionFixRef(*b.Fix); err != nil {
			return err
		}
		if b.Fix.RecordDigest != b.Material.Digest || b.Fix.RecordID != b.Material.RecordID {
			return errors.New("mandatory condition binding fix is not owned by the scope advisory")
		}
	}
	if err := validateMandatoryConditionContract(b.DefectSemantics, b.Requirement, b.Locus); err != nil {
		return err
	}
	if canonicalVulnID(b.DefectSemantics.RecordID) != canonicalVulnID(b.Material.RecordID) {
		return fmt.Errorf("mandatory condition binding contract record %q is not material record %q", b.DefectSemantics.RecordID, b.Material.RecordID)
	}
	if strings.TrimSpace(b.DefectSemantics.RecordDigest) == "" {
		return errors.New("mandatory condition binding contract carries no record digest")
	}
	contractDigest, err := normalizedRecordDigest(b.DefectSemantics.RecordDigest)
	if err != nil {
		return fmt.Errorf("mandatory condition binding contract record digest: %w", err)
	}
	if contractDigest != b.Material.Digest {
		return errors.New("mandatory condition binding contract is bound to a different record digest than its material")
	}
	expectedPremise, err := domain.RequireDeadnessPremise(&b.DefectSemantics, []domain.SymbolRef{b.Locus})
	if err != nil {
		return fmt.Errorf("mandatory condition binding necessity: %w", err)
	}
	if b.Necessity.Mode != expectedPremise.Mode ||
		b.Necessity.Locus != expectedPremise.Locus ||
		b.Necessity.RecordID != expectedPremise.RecordID ||
		b.Necessity.RecordDigest != expectedPremise.RecordDigest ||
		b.Necessity.Basis != expectedPremise.Basis {
		return errors.New("mandatory condition binding necessity is not the exact premise derived from its admitted mechanism")
	}
	if b.Claim != nil {
		if err := b.Claim.Validate(); err != nil {
			return err
		}
	}
	if got := CanonicalMandatoryConditionBindingHash(b); got != b.Hash {
		return fmt.Errorf("mandatory condition binding hash %s does not match its content %s", b.Hash, got)
	}
	return nil
}

// BindMandatoryCondition derives one mechanism-bound mandatory condition from
// normal Stage 0 captured material. It rederives the requirement binding from
// the pinned finding/advisory bytes, resolves the selected canonical
// requirement and exact plan key, grounds the declaration in that entry's
// structured imports plus an explicit reviewed mechanism (or an exact
// reviewed supplemental advisory relation), verifies the supplied evidence
// citations against the captured bytes, and applies RequireDeadnessPremise to
// the exact subject. Prose, raw symbol membership, method-name fallbacks,
// package prefixes, fix text and caller-supplied "correct symbol" files never
// establish necessity.
func BindMandatoryCondition(in MandatoryConditionBindingRequest) (MandatoryConditionBinding, error) {
	stage := in.Stage0
	if stage.Snapshot.ContentHash == "" {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: Stage 0 snapshot is not pinned")
	}
	if err := EnsureRequirementBinding(&stage); err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: requirement derivation: %w", err)
	}
	requirementBinding := stage.Investigation.RequirementBinding
	if requirementBinding == nil {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: Stage 0 carries no requirement binding")
	}
	if requirementBinding.PrimaryAdvisoryDigest == "" {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the requirement binding has no primary advisory digest")
	}
	measuredBuildHash := stage.Materials.PrerequisiteBuildHash(stage.Snapshot.ContentHash)
	if measuredBuildHash == "" {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the measured build identity is unavailable")
	}
	target := requestedRequirementTarget(stage)
	effectiveBuildHash, err := mandatoryConditionEffectiveBuildHash(stage, target)
	if err != nil {
		return MandatoryConditionBinding{}, err
	}
	if supplied := strings.TrimSpace(in.EffectiveBuildHash); supplied != "" && supplied != effectiveBuildHash {
		return MandatoryConditionBinding{}, fmt.Errorf(
			"mandatory condition binding: caller effective build %s is foreign to the pinned target %s",
			supplied, effectiveBuildHash)
	}
	planInput := PrerequisitePlanInput{
		FindingID:           requirementBinding.FindingID,
		SnapshotHash:        stage.Snapshot.ContentHash,
		EffectiveBuildHash:  effectiveBuildHash,
		MeasuredBuildHash:   measuredBuildHash,
		AdvisoryDigest:      requirementBinding.PrimaryAdvisoryDigest,
		AdvisoryRaw:         primaryAdvisoryRaw(stage),
		AffectedEntry:       dependencyAffectedEntry(stage.Dependency),
		Target:              target,
		Profile:             stage.Investigation.Profile,
		ReleaseScope:        stage.Investigation.ReleaseScope,
		ReleaseScopeBinding: stage.Investigation.ReleaseScopeBinding,
		Dependency:          stage.Dependency,
		AdvisorySymbols:     advisorySymbolsFromResolution(stage.Resolution),
		AffectedSymbols:     stage.Investigation.AffectedSymbols,
		Requirements:        requirementBinding.Requirements,
		RequirementBinding:  requirementBinding,
	}
	plan := BuildPrerequisitePlan(planInput)

	requirementHash := strings.TrimSpace(in.RequirementHash)
	var requirement PrerequisiteRequirement
	if requirementHash == "" {
		if in.Key == nil {
			return MandatoryConditionBinding{}, errors.New("mandatory condition binding: a requirement hash or exact key is required")
		}
		if !planHasKey(plan, *in.Key) {
			return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the candidate key is not a key of this Stage 0 requirement plan")
		}
		matched, err := uniqueRequirementForPremise(planInput, *in.Key)
		if err != nil {
			return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: %w", err)
		}
		requirement = matched
		requirementHash = CanonicalPrerequisiteRequirementHash(requirement)
	} else {
		var matches []PrerequisiteRequirement
		for _, candidate := range requirementBinding.Requirements {
			if CanonicalPrerequisiteRequirementHash(candidate) == requirementHash {
				matches = append(matches, candidate)
			}
		}
		if len(matches) != 1 {
			return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: requirement hash %s identifies %d canonical requirements", requirementHash, len(matches))
		}
		requirement = matches[0]
	}
	switch requirement.Kind {
	case PrerequisiteRequirementOperation, PrerequisiteRequirementReachability:
	default:
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: requirement kind %q does not name an executable subject", requirement.Kind)
	}

	var matchedKeys []PrerequisiteKey
	for _, key := range plan.Keys {
		owners := requirementsForPremise(planInput, key)
		if len(owners) == 0 {
			continue
		}
		hashes := map[string]bool{}
		for _, owner := range owners {
			hashes[CanonicalPrerequisiteRequirementHash(owner)] = true
		}
		// Ambiguity on a key that does not own the selected requirement is
		// unrelated to this binding and must not reject it.
		if !hashes[requirementHash] {
			continue
		}
		if len(hashes) > 1 {
			return MandatoryConditionBinding{}, fmt.Errorf(
				"mandatory condition binding: exact plan key %s resolves to %d ambiguous canonical requirements",
				mandatoryConditionKeyIdentity(key), len(hashes))
		}
		matchedKeys = append(matchedKeys, key)
	}
	if in.Key != nil {
		selected := mandatoryConditionKeyIdentity(*in.Key)
		var found *PrerequisiteKey
		for i := range matchedKeys {
			if mandatoryConditionKeyIdentity(matchedKeys[i]) == selected {
				found = &matchedKeys[i]
				break
			}
		}
		if found == nil {
			return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the candidate key belongs to a different requirement, affected entry or scope")
		}
		matchedKeys = []PrerequisiteKey{*found}
	}
	switch len(matchedKeys) {
	case 0:
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the requirement contributes no exact plan key")
	case 1:
	default:
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: the requirement contributes %d plan keys; an exact key is required", len(matchedKeys))
	}
	key := matchedKeys[0]
	if key.AdvisoryDigest != requirementBinding.PrimaryAdvisoryDigest || key.AdvisoryDigest != requirement.AdvisoryDigest {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the plan key is bound to a different advisory digest")
	}

	record, fixes, err := stage.Investigation.CapturedMaterialsForRecord(requirementBinding.PrimaryAdvisoryDigest)
	if err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: %w", err)
	}
	locus, usedFix, admitted, err := verifyMandatoryConditionMechanism(
		in.DefectSemantics, in.ReviewedMechanism, requirement, key, requirementBinding, record, fixes)
	if err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: %w", err)
	}
	recordDigest, err := normalizedRecordDigest(record.SHA256)
	if err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: captured record digest: %w", err)
	}

	scope := PrerequisiteScope{
		FindingID:              requirementBinding.FindingID,
		SnapshotHash:           stage.Snapshot.ContentHash,
		EffectiveBuildHash:     effectiveBuildHash,
		MeasuredBuildHash:      measuredBuildHash,
		AdvisoryDigest:         requirementBinding.PrimaryAdvisoryDigest,
		AffectedEntry:          key.AffectedEntry,
		TargetIdentity:         key.TargetIdentity,
		ProfileDigest:          key.ProfileDigest,
		RequirementBindingHash: requirementBinding.Hash,
		ReleaseScopeHash:       plan.Scope.ReleaseScopeHash,
	}
	if scope.TargetIdentity != plan.Scope.TargetIdentity || scope.ProfileDigest != plan.Scope.ProfileDigest {
		return MandatoryConditionBinding{}, errors.New("mandatory condition binding: the plan key target/profile does not match the Stage 0 scope")
	}
	claim, err := mandatoryConditionClaimForBinding(in, stage, requirementBinding)
	if err != nil {
		return MandatoryConditionBinding{}, err
	}
	necessity, err := domain.RequireDeadnessPremise(&admitted, []domain.SymbolRef{locus})
	if err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: %w", err)
	}

	out := MandatoryConditionBinding{
		SchemaVersion:            MandatoryConditionBindingSchemaVersion,
		Policy:                   MandatoryConditionBindingPolicy,
		ConditionID:              MandatoryConditionID(requirementHash, key),
		RequirementHash:          requirementHash,
		Key:                      key,
		Requirement:              clonePrerequisiteRequirement(requirement),
		Scope:                    scope,
		EffectiveBuildProvenance: MandatoryConditionBuildProvenance,
		RootIdentity:             mandatoryConditionRootIdentity(stage, target),
		DefectSemantics:          admitted,
		Locus:                    locus,
		Necessity:                necessity,
		Material: MandatoryConditionMaterialRef{
			RecordID: record.RecordID,
			Digest:   recordDigest,
			Size:     int64(len(record.Raw)),
		},
		Claim: claim,
	}
	if usedFix != nil {
		fixDigest, err := normalizedRecordDigest(usedFix.SHA256)
		if err != nil {
			return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: captured fix digest: %w", err)
		}
		out.Fix = &MandatoryConditionFixRef{
			RecordID:     record.RecordID,
			RecordDigest: recordDigest,
			Locator:      usedFix.Locator,
			Digest:       fixDigest,
			Size:         int64(len(usedFix.Raw)),
		}
	}
	out.Hash = CanonicalMandatoryConditionBindingHash(out)
	if err := ValidateMandatoryConditionBinding(out); err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("mandatory condition binding: %w", err)
	}
	return out, nil
}

func planHasKey(plan PrerequisitePlan, key PrerequisiteKey) bool {
	want := mandatoryConditionKeyIdentity(key)
	for _, candidate := range plan.Keys {
		if mandatoryConditionKeyIdentity(candidate) == want {
			return true
		}
	}
	return false
}

func mandatoryConditionKeyIdentity(key PrerequisiteKey) string {
	return hashCanonical(key)
}

// requirementsForPremise enumerates every canonical requirement that matches
// one exact plan key. The legacy first-match resolver can hide disagreement
// when two selectors normalize to the same affected entry or two reviewed
// branches share one subject; callers that admit necessity must reject such
// ambiguity instead of inheriting map or slice order.
func requirementsForPremise(in PrerequisitePlanInput, key PrerequisiteKey) []PrerequisiteRequirement {
	var matches []PrerequisiteRequirement
	for _, requirement := range in.boundRequirements() {
		if requirement.premise() != key.Premise {
			continue
		}
		if !in.historicalPrerequisitePolicy() && !sameAffectedIndex(requirement.AffectedEntryIndex, key.AffectedEntryIndex) {
			continue
		}
		if requirement.AffectedEntry != "" && affectedSelector(requirement.AffectedEntry) != affectedSelector(key.AffectedEntry) {
			continue
		}
		branches := in.requirementBranchIDs(requirement)
		if !mandatoryConditionContainsString(branches, key.Branch) {
			continue
		}
		if requirement.effectiveSubject() != key.Subject {
			continue
		}
		matches = append(matches, requirement)
	}
	return matches
}

func uniqueRequirementForPremise(in PrerequisitePlanInput, key PrerequisiteKey) (PrerequisiteRequirement, error) {
	matches := requirementsForPremise(in, key)
	if len(matches) == 0 {
		return PrerequisiteRequirement{}, errors.New("the candidate key names no canonical requirement")
	}
	hashes := map[string]bool{}
	for _, requirement := range matches {
		hashes[CanonicalPrerequisiteRequirementHash(requirement)] = true
	}
	if len(hashes) > 1 {
		return PrerequisiteRequirement{}, fmt.Errorf(
			"the candidate key resolves to %d ambiguous canonical requirements", len(hashes))
	}
	return matches[0], nil
}

func mandatoryConditionContainsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func clonePrerequisiteRequirement(requirement PrerequisiteRequirement) PrerequisiteRequirement {
	return clonePrerequisiteRequirements([]PrerequisiteRequirement{requirement})[0]
}

func mandatoryConditionRootIdentity(stage Stage0Result, target *TriageTarget) string {
	var targetHash, releaseScopeHash, releaseBindingHash, entrypoint, moduleRoot string
	if target != nil {
		targetHash = hashCanonical(*target)
		entrypoint, moduleRoot = target.Entrypoint, target.ModuleRoot
	}
	if stage.Investigation.ReleaseScope != nil {
		releaseScopeHash = hashCanonical(*stage.Investigation.ReleaseScope)
	}
	if stage.Investigation.ReleaseScopeBinding != nil {
		releaseBindingHash = stage.Investigation.ReleaseScopeBinding.ScopeHash
	}
	return hashCanonical(struct {
		TargetHash         string `json:"target_hash"`
		ReleaseScopeHash   string `json:"release_scope_hash,omitempty"`
		ReleaseBindingHash string `json:"release_binding_hash,omitempty"`
		Entrypoint         string `json:"entrypoint,omitempty"`
		ModuleRoot         string `json:"module_root,omitempty"`
	}{targetHash, releaseScopeHash, releaseBindingHash, entrypoint, moduleRoot})
}

// mandatoryConditionEffectiveBuildHash derives the effective build identity
// from the authoritative pinned build (Investigation.BuildTarget when
// present) and rejects any other pinned build declaration that disagrees. A
// caller-supplied hash never becomes authoritative; Bind only compares it
// against this value.
func mandatoryConditionEffectiveBuildHash(stage Stage0Result, target *TriageTarget) (string, error) {
	var builds []*domain.ProductTarget
	var provenance string
	if stage.Investigation.BuildTarget != nil {
		builds = append(builds, stage.Investigation.BuildTarget)
		provenance = "Investigation.BuildTarget"
	}
	if stage.BuildTarget != nil {
		builds = append(builds, stage.BuildTarget)
		if provenance == "" {
			provenance = "BuildTarget"
		}
	}
	if target != nil && target.Build != nil {
		builds = append(builds, target.Build)
		if provenance == "" {
			provenance = "requested target build"
		}
	}
	if stage.Investigation.ReleaseScope != nil {
		builds = append(builds, &stage.Investigation.ReleaseScope.Target)
		if provenance == "" {
			provenance = "release scope build"
		}
	}
	if len(builds) == 0 {
		return "", errors.New("mandatory condition binding: the pinned Stage 0 target carries no effective build identity")
	}
	effective := evidencetools.TargetBuildHash(builds[0])
	if strings.TrimSpace(effective) == "" {
		return "", errors.New("mandatory condition binding: the pinned target's effective build identity cannot be derived")
	}
	for _, build := range builds[1:] {
		if got := evidencetools.TargetBuildHash(build); got != effective {
			return "", fmt.Errorf(
				"mandatory condition binding: pinned build declarations disagree (%s %s and another %s); the effective build identity is ambiguous",
				provenance, effective, got)
		}
	}
	return effective, nil
}

// mandatoryConditionClaimForBinding resolves a caller-selected owner-local
// claim id from exactly one sealed assessment document. The assessment hash,
// role and claim set are derived from the rehashed document; the caller
// supplies only the role/session/claim selector.
func mandatoryConditionClaimForBinding(in MandatoryConditionBindingRequest, stage Stage0Result,
	requirementBinding *PrerequisiteRequirementBinding) (*MandatoryConditionClaim, error) {
	lookup := in.Claim
	if lookup == nil {
		return nil, nil
	}
	if err := lookup.Validate(); err != nil {
		return nil, fmt.Errorf("mandatory condition binding: claim lookup: %w", err)
	}
	var matches []MandatoryConditionSealedAssessment
	var owners []VerificationOwner
	for _, assessment := range in.Assessments {
		if err := assessment.Validate(); err != nil {
			return nil, fmt.Errorf("mandatory condition binding: %w", err)
		}
		owner, err := assessment.owner()
		if err != nil {
			return nil, fmt.Errorf("mandatory condition binding: %w", err)
		}
		if owner.Role != lookup.Role || owner.SessionID != lookup.SessionID {
			continue
		}
		matches = append(matches, assessment)
		owners = append(owners, owner)
	}
	if len(matches) == 0 {
		return nil, errors.New("mandatory condition binding: claim is not bound to a scope sealed assessment")
	}
	if len(matches) > 1 {
		return nil, errors.New("mandatory condition binding: claim owner resolves to more than one sealed assessment")
	}
	assessment, owner := matches[0], owners[0]
	if assessment.FindingID != requirementBinding.FindingID {
		return nil, fmt.Errorf("mandatory condition binding: sealed assessment finding %q is foreign to %q",
			assessment.FindingID, requirementBinding.FindingID)
	}
	if assessment.SnapshotHash != stage.Snapshot.ContentHash {
		return nil, fmt.Errorf("mandatory condition binding: sealed assessment snapshot %q is foreign to %q",
			assessment.SnapshotHash, stage.Snapshot.ContentHash)
	}
	found := 0
	for _, claim := range assessment.Document.Assessment.Claims {
		if claim.ID == lookup.ClaimID {
			found++
		}
	}
	if found != 1 {
		return nil, fmt.Errorf("mandatory condition binding: claim %q is declared %d times by the sealed assessment %s/%s",
			lookup.ClaimID, found, owner.Role, owner.SessionID)
	}
	admitted := MandatoryConditionClaim{
		ClaimID:    lookup.ClaimID,
		Owner:      owner,
		Provenance: MandatoryConditionClaimProvenance,
	}
	if err := admitted.Validate(); err != nil {
		return nil, fmt.Errorf("mandatory condition binding: %w", err)
	}
	return &admitted, nil
}

func validateMandatoryConditionMaterialRef(ref MandatoryConditionMaterialRef) error {
	if strings.TrimSpace(ref.RecordID) == "" {
		return errors.New("mandatory condition binding material record id is required")
	}
	if _, err := normalizedRecordDigest(ref.Digest); err != nil {
		return fmt.Errorf("mandatory condition binding material digest: %w", err)
	}
	if ref.Size < 0 {
		return errors.New("mandatory condition binding material size is negative")
	}
	return nil
}

func validateMandatoryConditionFixRef(ref MandatoryConditionFixRef) error {
	if strings.TrimSpace(ref.RecordID) == "" {
		return errors.New("mandatory condition binding fix record id is required")
	}
	if _, err := normalizedRecordDigest(ref.RecordDigest); err != nil {
		return fmt.Errorf("mandatory condition binding fix record digest: %w", err)
	}
	if strings.TrimSpace(ref.Locator) == "" {
		return errors.New("mandatory condition binding fix locator is required")
	}
	if _, err := normalizedRecordDigest(ref.Digest); err != nil {
		return fmt.Errorf("mandatory condition binding fix digest: %w", err)
	}
	if ref.Size < 0 {
		return errors.New("mandatory condition binding fix size is negative")
	}
	return nil
}

func validateMandatoryConditionContract(contract domain.DefectSemanticsContract, requirement PrerequisiteRequirement, locus domain.SymbolRef) error {
	if err := validateMandatoryConditionContractShape(contract); err != nil {
		return fmt.Errorf("mandatory condition binding: %w", err)
	}
	if !contract.Mode.Valid() {
		return fmt.Errorf("mandatory condition binding: invalid defect semantics mode %q", contract.Mode)
	}
	if contract.Mode == domain.DefectSemanticsUnresolved {
		return fmt.Errorf("mandatory condition binding: unresolved defect semantics (%s): %s", contract.UnresolvedReason, contract.UnresolvedDetail)
	}
	if strings.TrimSpace(contract.RecordID) == "" {
		return errors.New("mandatory condition binding: defect semantics carries no record id")
	}
	if strings.TrimSpace(contract.Check.Package) == "" || strings.TrimSpace(contract.Check.Symbol) == "" {
		return errors.New("mandatory condition binding: defect semantics carries no check identity")
	}
	if len(contract.Grounds) == 0 {
		return errors.New("mandatory condition binding: defect semantics carries no grounds")
	}
	var want domain.SymbolRef
	var invocation, omission, fixAdds bool
	for _, ground := range contract.Grounds {
		switch ground.Claim {
		case domain.SemanticsGroundAdvisoryInvocation:
			invocation = true
		case domain.SemanticsGroundAdvisoryOmission:
			omission = true
		case domain.SemanticsGroundFixAddsInvocation:
			fixAdds = true
		}
	}
	switch contract.Mode {
	case domain.DefectSemanticsDefectiveCheck:
		if contract.Pipeline != nil {
			return errors.New("mandatory condition binding: DEFECTIVE_CHECK must not carry an omission pipeline")
		}
		// Invocation necessity does not admit an argument/payload trigger or
		// its condition id. Those predicates are not rederived against the
		// pinned declaration here and must never travel as admitted evidence.
		if contract.Trigger != nil || strings.TrimSpace(string(contract.TriggerConditionID)) != "" {
			return errors.New("mandatory condition binding: DEFECTIVE_CHECK must not carry a trigger spec for invocation necessity")
		}
		if !invocation {
			return errors.New("mandatory condition binding: DEFECTIVE_CHECK has no admitted advisory invocation ground")
		}
		if omission || fixAdds {
			return errors.New("mandatory condition binding: DEFECTIVE_CHECK also carries omission evidence")
		}
		want = contract.Check
	case domain.DefectSemanticsOmittedCheck:
		if contract.Pipeline == nil || strings.TrimSpace(contract.Pipeline.Package) == "" || strings.TrimSpace(contract.Pipeline.Symbol) == "" {
			return errors.New("mandatory condition binding: OMITTED_CHECK carries no omission-site pipeline")
		}
		if contract.Trigger != nil || strings.TrimSpace(string(contract.TriggerConditionID)) != "" {
			return errors.New("mandatory condition binding: OMITTED_CHECK must not carry a trigger spec")
		}
		if mandatoryConditionCanonicalSymbol(*contract.Pipeline) == mandatoryConditionCanonicalSymbol(contract.Check) {
			return errors.New("mandatory condition binding: omission site is the missing check itself")
		}
		if !omission && !fixAdds {
			return errors.New("mandatory condition binding: OMITTED_CHECK has neither an advisory omission nor a fix-added invocation ground")
		}
		want = *contract.Pipeline
	default:
		return fmt.Errorf("mandatory condition binding: unsupported defect semantics mode %q", contract.Mode)
	}
	locus = mandatoryConditionCanonicalSymbol(locus)
	want = mandatoryConditionCanonicalSymbol(want)
	if locus != want {
		return fmt.Errorf("mandatory condition binding: locus %s.%s is not the exact %s subject %s.%s",
			locus.Package, locus.Symbol, contract.Mode, want.Package, want.Symbol)
	}
	if strings.TrimSpace(requirement.Package) != want.Package || strings.TrimSpace(requirement.Symbol) != want.Symbol {
		return fmt.Errorf("mandatory condition binding: requirement package/symbol %q/%q is not the exact %s subject %q/%q",
			strings.TrimSpace(requirement.Package), strings.TrimSpace(requirement.Symbol),
			contract.Mode, want.Package, want.Symbol)
	}
	if subject := strings.TrimSpace(requirement.Subject); subject != "" && subject != want.Package+"."+want.Symbol {
		return fmt.Errorf("mandatory condition binding: requirement subject %q is not the exact %s subject %s.%s",
			subject, contract.Mode, want.Package, want.Symbol)
	}
	premise, err := domain.RequireDeadnessPremise(&contract, []domain.SymbolRef{locus})
	if err != nil {
		return fmt.Errorf("mandatory condition binding: %w", err)
	}
	if premise.Locus != locus {
		return errors.New("mandatory condition binding: deadness premise does not cover the exact subject")
	}
	return nil
}

func verifyMandatoryConditionMechanism(contract *domain.DefectSemanticsContract,
	reviewed *MandatoryConditionReviewedMechanism, requirement PrerequisiteRequirement,
	key PrerequisiteKey, requirementBinding *PrerequisiteRequirementBinding,
	record CapturedRecord, fixes []CapturedFix) (domain.SymbolRef, *CapturedFix, domain.DefectSemanticsContract, error) {
	empty := domain.DefectSemanticsContract{}
	if contract == nil {
		return domain.SymbolRef{}, nil, empty, errors.New("no admitted defect-semantics contract; a locator alone does not establish invocation necessity")
	}
	cloned := cloneDefectSemanticsContract(*contract)
	if err := validateMandatoryConditionContractShape(cloned); err != nil {
		return domain.SymbolRef{}, nil, empty, err
	}
	if record.RecordID == "" || len(record.Raw) == 0 {
		return domain.SymbolRef{}, nil, empty, errors.New("the captured advisory record carries no bytes")
	}
	recordDigest, err := normalizedRecordDigest(record.SHA256)
	if err != nil {
		return domain.SymbolRef{}, nil, empty, fmt.Errorf("captured advisory record digest: %w", err)
	}
	if contract.RecordDigest != "" {
		pinned, err := normalizedRecordDigest(contract.RecordDigest)
		if err != nil {
			return domain.SymbolRef{}, nil, empty, fmt.Errorf("defect semantics record digest: %w", err)
		}
		if pinned != recordDigest {
			return domain.SymbolRef{}, nil, empty, fmt.Errorf("defect semantics is bound to foreign record %s, not the requirement advisory %s", pinned, recordDigest)
		}
	}
	if canonicalVulnID(contract.RecordID) != canonicalVulnID(record.RecordID) {
		matches := false
		for _, alias := range record.Aliases {
			if canonicalVulnID(alias) == canonicalVulnID(contract.RecordID) {
				matches = true
				break
			}
		}
		if !matches {
			return domain.SymbolRef{}, nil, empty, fmt.Errorf("defect semantics is bound to foreign record %q, not %q", contract.RecordID, record.RecordID)
		}
	}
	if requirement.AffectedEntryIndex == nil {
		return domain.SymbolRef{}, nil, empty, errors.New("the selected requirement carries no original affected entry index")
	}
	selectedIndex := *requirement.AffectedEntryIndex
	entries, err := parseAdvisoryAffectedEntries(record.Raw)
	if err != nil {
		return domain.SymbolRef{}, nil, empty, fmt.Errorf("captured advisory affected entries: %w", err)
	}
	var relations []SupplementalAdvisoryRelation
	if requirementBinding != nil {
		relations = requirementBinding.SupplementalAdvisoryRelations
	}

	locus, err := resolveMandatoryConditionMechanismAuthority(
		reviewed, cloned, requirement, key, requirementBinding, entries, relations, recordDigest, selectedIndex)
	if err != nil {
		return domain.SymbolRef{}, nil, empty, err
	}

	usedFix, admittedGrounds, err := verifyMandatoryConditionGrounds(cloned, record, fixes)
	if err != nil {
		return domain.SymbolRef{}, nil, empty, err
	}
	// The admitted contract is serialized against the canonical captured
	// record identity and narrowed to the necessity premise. DEFECTIVE_CHECK
	// trigger arguments/payloads are deliberately dropped: they are not
	// rederived here and must not travel as admitted evidence.
	admitted := cloneDefectSemanticsContract(cloned)
	admitted.RecordID = record.RecordID
	admitted.RecordDigest = "sha256:" + recordDigest
	admitted.Trigger = nil
	admitted.TriggerConditionID = ""
	admitted.Grounds = admittedGrounds
	if cloned.Mode == domain.DefectSemanticsOmittedCheck {
		// The admitted omission site is the structured canonical
		// requirement, never the caller's proposal.
		omissionSite := locus
		admitted.Pipeline = &omissionSite
	}
	if err := validateMandatoryConditionContract(admitted, requirement, locus); err != nil {
		return domain.SymbolRef{}, nil, empty, err
	}
	return locus, usedFix, admitted, nil
}

// resolveMandatoryConditionMechanismAuthority selects the exact locus from an
// explicit reviewed mechanism, or for DEFECTIVE_CHECK from an exact reviewed
// supplemental advisory relation. Raw advisory symbol membership alone is
// never necessity, and an OMITTED_CHECK check/site pair requires the explicit
// reviewed mechanism.
func resolveMandatoryConditionMechanismAuthority(reviewed *MandatoryConditionReviewedMechanism,
	contract domain.DefectSemanticsContract, requirement PrerequisiteRequirement, key PrerequisiteKey,
	requirementBinding *PrerequisiteRequirementBinding, entries []rawAdvisoryEntry,
	relations []SupplementalAdvisoryRelation, recordDigest string, selectedIndex int) (domain.SymbolRef, error) {
	entry, ok := mandatoryConditionAffectedEntry(entries, selectedIndex)
	if !ok {
		return domain.SymbolRef{}, fmt.Errorf("original affected index %d is absent from the captured advisory", selectedIndex)
	}
	if requirement.Provenance != PrerequisiteRequirementReviewed || requirement.Descriptor == nil {
		return domain.SymbolRef{}, fmt.Errorf(
			"selected requirement %s.%s is not a reviewed mechanism descriptor",
			strings.TrimSpace(requirement.Package), strings.TrimSpace(requirement.Symbol))
	}
	switch contract.Mode {
	case domain.DefectSemanticsDefectiveCheck:
		if reviewed != nil {
			check := mandatoryConditionCanonicalSymbol(contract.Check)
			if err := validateMandatoryConditionReviewedMechanism(reviewed, check, nil, selectedIndex, recordDigest); err != nil {
				return domain.SymbolRef{}, err
			}
			if err := mandatoryConditionStructuredDeclaration(check, selectedIndex, entries, relations, recordDigest, requirement); err != nil {
				return domain.SymbolRef{}, err
			}
			if err := mandatoryConditionRequirementMatchesDeclaration(requirement, key, check); err != nil {
				return domain.SymbolRef{}, err
			}
			return check, nil
		}
		selector, ok := operationSelectorFromRequirement(requirement)
		if !ok {
			return domain.SymbolRef{}, errors.New("DEFECTIVE_CHECK requires a reviewed mechanism or an exact reviewed supplemental advisory relation naming the check")
		}
		if selector.Pointer {
			return domain.SymbolRef{}, errors.New("reviewed supplemental advisory relation requires a value receiver; a pointer requirement cannot be admitted")
		}
		relation, err := selectSupplementalAdvisoryRelation(requirementBinding, recordDigest, selectedIndex, selector)
		if err != nil {
			return domain.SymbolRef{}, fmt.Errorf(
				"DEFECTIVE_CHECK requires a reviewed mechanism or an exact reviewed supplemental advisory relation naming %s.%s: %w",
				contract.Check.Package, contract.Check.Symbol, err)
		}
		check := mandatoryConditionCanonicalSymbol(contract.Check)
		if relation.Package != check.Package || relation.Symbol() != check.Symbol {
			return domain.SymbolRef{}, fmt.Errorf("reviewed supplemental relation names %s.%s, not the check %s.%s",
				relation.Package, relation.Symbol(), check.Package, check.Symbol)
		}
		if selector.Package != check.Package || selector.Receiver+"."+selector.Member != check.Symbol {
			return domain.SymbolRef{}, fmt.Errorf("reviewed supplemental relation requirement does not name the check %s.%s", check.Package, check.Symbol)
		}
		if err := verifySupplementalAdvisoryRelationBytes(relation, entry); err != nil {
			return domain.SymbolRef{}, fmt.Errorf("reviewed supplemental relation: %w", err)
		}
		if err := mandatoryConditionStructuredDeclaration(check, selectedIndex, entries, relations, recordDigest, requirement); err != nil {
			return domain.SymbolRef{}, err
		}
		if err := mandatoryConditionRequirementMatchesDeclaration(requirement, key, check); err != nil {
			return domain.SymbolRef{}, err
		}
		return check, nil
	case domain.DefectSemanticsOmittedCheck:
		if contract.Pipeline == nil {
			return domain.SymbolRef{}, errors.New("OMITTED_CHECK carries no omission-site pipeline")
		}
		if reviewed == nil {
			return domain.SymbolRef{}, errors.New("OMITTED_CHECK requires a reviewed mechanism naming the exact check and omission site")
		}
		check := mandatoryConditionCanonicalSymbol(contract.Check)
		site := mandatoryConditionCanonicalSymbol(*contract.Pipeline)
		if site.Package == "" || site.Symbol == "" {
			return domain.SymbolRef{}, errors.New("OMITTED_CHECK carries no exact omission-site identity")
		}
		requiredSite := mandatoryConditionCanonicalSymbol(domain.SymbolRef{
			Package: strings.TrimSpace(requirement.Package),
			Symbol:  strings.TrimSpace(requirement.Symbol),
		})
		if requiredSite.Package == "" || requiredSite.Symbol == "" {
			return domain.SymbolRef{}, errors.New("OMITTED_CHECK canonical requirement carries no exact omission-site identity")
		}
		if site != requiredSite {
			return domain.SymbolRef{}, fmt.Errorf(
				"OMITTED_CHECK proposal pipeline %s is not the canonical omission-site requirement %s.%s",
				pipelineDisplay(contract.Pipeline), requiredSite.Package, requiredSite.Symbol)
		}
		if err := validateMandatoryConditionReviewedMechanism(reviewed, check, &requiredSite, selectedIndex, recordDigest); err != nil {
			return domain.SymbolRef{}, err
		}
		if err := mandatoryConditionRequirementMatchesDeclaration(requirement, key, requiredSite); err != nil {
			return domain.SymbolRef{}, err
		}
		checkRequirement := requirement
		checkRequirement.Package = check.Package
		checkRequirement.Symbol = check.Symbol
		checkRequirement.Subject = check.Package + "." + check.Symbol
		checkRequirement.Receiver = ""
		checkRequirement.Operation = ""
		if err := mandatoryConditionStructuredDeclaration(check, selectedIndex, entries, relations, recordDigest, checkRequirement); err != nil {
			return domain.SymbolRef{}, fmt.Errorf("omitted check: %w", err)
		}
		if err := mandatoryConditionStructuredDeclaration(requiredSite, selectedIndex, entries, relations, recordDigest, requirement); err != nil {
			return domain.SymbolRef{}, fmt.Errorf("omission site: %w", err)
		}
		return requiredSite, nil
	default:
		return domain.SymbolRef{}, fmt.Errorf("unsupported defect semantics mode %q", contract.Mode)
	}
}

func validateMandatoryConditionReviewedMechanism(reviewed *MandatoryConditionReviewedMechanism,
	check domain.SymbolRef, site *domain.SymbolRef, selectedIndex int, recordDigest string) error {
	if err := reviewed.Validate(); err != nil {
		return err
	}
	digest, err := normalizedRecordDigest(reviewed.AdvisoryDigest)
	if err != nil {
		return err
	}
	if digest != recordDigest {
		return fmt.Errorf("reviewed mechanism is bound to advisory %s, not the requirement advisory %s", digest, recordDigest)
	}
	if reviewed.AffectedEntryIndex != selectedIndex ||
		reviewed.AffectedEntry != fmt.Sprintf("affected[%d]", selectedIndex) {
		return fmt.Errorf("reviewed mechanism names %s, not the selected affected[%d] entry",
			reviewed.AffectedEntry, selectedIndex)
	}
	if got := reviewed.Check.Ref(); got != check {
		return fmt.Errorf("reviewed mechanism names check %s.%s, not the selected %s.%s",
			got.Package, got.Symbol, check.Package, check.Symbol)
	}
	if site == nil {
		if reviewed.OmissionSite != nil {
			return errors.New("DEFECTIVE_CHECK reviewed mechanism must not carry an omission site")
		}
		return nil
	}
	if reviewed.OmissionSite == nil {
		return errors.New("OMITTED_CHECK reviewed mechanism carries no omission site")
	}
	if got := reviewed.OmissionSite.Ref(); got != *site {
		return fmt.Errorf("reviewed mechanism names omission site %s.%s, not the selected %s.%s",
			got.Package, got.Symbol, site.Package, site.Symbol)
	}
	return nil
}

// mandatoryConditionRequirementMatchesDeclaration requires the canonical
// requirement and its plan key to name the exact structured declaration.
// Package and symbol are compared separately; the flattened subject is only a
// consistency check and never the declaration identity.
func mandatoryConditionRequirementMatchesDeclaration(requirement PrerequisiteRequirement, key PrerequisiteKey,
	declaration domain.SymbolRef) error {
	if strings.TrimSpace(requirement.Package) != declaration.Package {
		return fmt.Errorf("canonical requirement package %q is not the structured declaration package %q",
			strings.TrimSpace(requirement.Package), declaration.Package)
	}
	if strings.TrimSpace(requirement.Symbol) != declaration.Symbol {
		return fmt.Errorf("canonical requirement symbol %q is not the structured declaration symbol %q",
			strings.TrimSpace(requirement.Symbol), declaration.Symbol)
	}
	if subject := strings.TrimSpace(requirement.Subject); subject != "" && subject != declaration.Package+"."+declaration.Symbol {
		return fmt.Errorf("canonical requirement subject %q is not the structured declaration %s.%s",
			subject, declaration.Package, declaration.Symbol)
	}
	if requirement.AffectedEntryIndex == nil || key.AffectedEntryIndex == nil ||
		*requirement.AffectedEntryIndex != *key.AffectedEntryIndex {
		return errors.New("canonical requirement and plan key do not name the selected original affected entry")
	}
	if strings.TrimSpace(key.Subject) != strings.TrimSpace(requirement.effectiveSubject()) {
		return errors.New("plan key subject does not name the canonical requirement")
	}
	return nil
}

// mandatoryConditionStructuredDeclaration grounds one exact typed symbol in
// the selected original affected entry. The primary advisory's structured
// imports are authoritative whenever that entry declares any symbol path;
// otherwise exactly one reviewed supplemental advisory relation must name the
// same package, receiver and member, with value/pointer identity preserved.
// The canonical requirement's selector supplies that identity. Prose,
// method-name fallbacks, package prefixes and fix text are never consulted.
func mandatoryConditionStructuredDeclaration(check domain.SymbolRef, selectedIndex int,
	entries []rawAdvisoryEntry, relations []SupplementalAdvisoryRelation, advisoryDigest string,
	requirement PrerequisiteRequirement) error {
	packageName := strings.TrimSpace(check.Package)
	symbol := strings.TrimSpace(check.Symbol)
	if packageName == "" || symbol == "" {
		return errors.New("structured declaration carries no exact package/symbol")
	}
	entry, ok := mandatoryConditionAffectedEntry(entries, selectedIndex)
	if !ok {
		return fmt.Errorf("original affected index %d is absent from the captured advisory", selectedIndex)
	}
	selector, selectorOK := operationSelectorFromRequirement(requirement)
	for _, imported := range entry.Imports {
		if imported.Path != packageName {
			continue
		}
		for _, declared := range imported.Symbols {
			declared = strings.TrimSpace(declared)
			if declared != symbol {
				continue
			}
			if selectorOK && mandatoryConditionSymbolHasPointer(declared) != selector.Pointer {
				continue
			}
			return nil
		}
	}
	if rawAdvisoryEntryHasStructuredSymbolPath(entry) {
		return fmt.Errorf("selected affected[%d] entry does not declare the exact check %s.%s",
			selectedIndex, packageName, symbol)
	}
	if selectorOK && selector.Pointer {
		return errors.New("reviewed supplemental advisory relation requires a value receiver; a pointer requirement cannot be admitted")
	}
	receiver, member := splitMandatoryConditionSymbol(symbol)
	if selectorOK {
		receiver, member = selector.Receiver, selector.Member
	}
	if receiver == "" || member == "" {
		return fmt.Errorf("selected affected[%d] entry has no structured symbol for %s.%s",
			selectedIndex, packageName, symbol)
	}
	digest, err := normalizedRecordDigest(advisoryDigest)
	if err != nil {
		return fmt.Errorf("structured declaration advisory digest: %w", err)
	}
	var matched []SupplementalAdvisoryRelation
	for _, relation := range relations {
		relationDigest, err := normalizedRecordDigest(relation.PrimaryAdvisoryDigest)
		if err != nil || relationDigest != digest {
			continue
		}
		if relation.PrimaryEntryIndex != selectedIndex ||
			relation.PrimaryAffectedEntry != fmt.Sprintf("affected[%d]", selectedIndex) {
			continue
		}
		if relation.Package != packageName {
			continue
		}
		if selectorOK && (selector.Package != packageName || selector.Receiver != relation.Receiver ||
			selector.Member != relation.Member) {
			continue
		}
		if relation.Receiver != receiver || relation.Member != member {
			continue
		}
		matched = append(matched, relation)
	}
	switch len(matched) {
	case 0:
		return fmt.Errorf("selected affected[%d] entry has no structured symbol or reviewed supplemental relation for %s.%s",
			selectedIndex, packageName, symbol)
	case 1:
	default:
		return fmt.Errorf("selected affected[%d] entry has %d reviewed supplemental relations for %s.%s; the declaration is ambiguous",
			selectedIndex, len(matched), packageName, symbol)
	}
	if err := verifySupplementalAdvisoryRelationBytes(matched[0], entry); err != nil {
		return fmt.Errorf("reviewed supplemental relation for %s.%s: %w", packageName, symbol, err)
	}
	return nil
}

func mandatoryConditionSymbolHasPointer(symbol string) bool {
	symbol = strings.TrimSpace(symbol)
	return strings.HasPrefix(symbol, "*") || strings.HasPrefix(symbol, "(*")
}

func mandatoryConditionAffectedEntry(entries []rawAdvisoryEntry, index int) (rawAdvisoryEntry, bool) {
	for _, entry := range entries {
		if entry.Index == index {
			return entry, true
		}
	}
	return rawAdvisoryEntry{}, false
}

func pipelineDisplay(pipeline *domain.SymbolRef) string {
	if pipeline == nil {
		return "<none>"
	}
	return pipeline.Package + "." + pipeline.Symbol
}

func validateMandatoryConditionContractShape(contract domain.DefectSemanticsContract) error {
	if !contract.Mode.Valid() {
		return fmt.Errorf("invalid defect semantics mode %q", contract.Mode)
	}
	if strings.TrimSpace(contract.RecordID) == "" {
		return errors.New("defect semantics carries no record id")
	}
	if strings.TrimSpace(contract.Check.Package) == "" || strings.TrimSpace(contract.Check.Symbol) == "" {
		return errors.New("defect semantics carries no check identity")
	}
	if len(contract.Grounds) == 0 {
		return errors.New("defect semantics carries no grounds")
	}
	for i, ground := range contract.Grounds {
		if strings.TrimSpace(string(ground.EvidenceID)) == "" {
			return fmt.Errorf("defect semantics ground %d carries no evidence id", i)
		}
		if _, err := normalizedRecordDigest(ground.EvidenceDigest); err != nil {
			return fmt.Errorf("defect semantics ground %d digest: %w", i, err)
		}
		if strings.TrimSpace(ground.Quote) == "" {
			return fmt.Errorf("defect semantics ground %d carries no exact quote", i)
		}
		switch ground.Claim {
		case domain.SemanticsGroundAdvisoryInvocation, domain.SemanticsGroundAdvisoryOmission:
			if ground.EvidenceKind != domain.EvidenceAdvisory {
				return fmt.Errorf("defect semantics ground %d claim %s is not advisory evidence", i, ground.Claim)
			}
		case domain.SemanticsGroundFixChangesCheck, domain.SemanticsGroundFixAddsInvocation:
			if ground.EvidenceKind != domain.EvidenceFixDiff {
				return fmt.Errorf("defect semantics ground %d claim %s is not fix-diff evidence", i, ground.Claim)
			}
		default:
			return fmt.Errorf("defect semantics ground %d carries unknown claim %q", i, ground.Claim)
		}
	}
	switch contract.Mode {
	case domain.DefectSemanticsUnresolved:
		return fmt.Errorf("unresolved defect semantics (%s): %s", contract.UnresolvedReason, contract.UnresolvedDetail)
	case domain.DefectSemanticsDefectiveCheck:
		if contract.Pipeline != nil {
			return errors.New("DEFECTIVE_CHECK must not carry an omission pipeline")
		}
		// A proposal may carry a trigger, but invocation necessity neither
		// rederives nor admits its argument/payload predicates. The proposed
		// trigger is discarded by the verifier before serialization.
	case domain.DefectSemanticsOmittedCheck:
		if contract.Pipeline == nil || strings.TrimSpace(contract.Pipeline.Package) == "" || strings.TrimSpace(contract.Pipeline.Symbol) == "" {
			return errors.New("OMITTED_CHECK carries no omission-site pipeline")
		}
		if contract.Trigger != nil {
			return errors.New("OMITTED_CHECK must not carry a trigger spec")
		}
		if mandatoryConditionCanonicalSymbol(*contract.Pipeline) == mandatoryConditionCanonicalSymbol(contract.Check) {
			return errors.New("omission site is the missing check itself")
		}
	}
	return nil
}

// verifyMandatoryConditionGrounds checks only the authenticity of the
// supplied evidence citations. It never parses a sentence or a fix hunk to
// decide which declaration is affected; that decision is made exclusively by
// mandatoryConditionStructuredDeclaration. A fix citation is retained as a
// digest-bound reference, not as a source of the declaration or omission site.
func verifyMandatoryConditionGrounds(contract domain.DefectSemanticsContract, record CapturedRecord,
	fixes []CapturedFix) (*CapturedFix, []domain.DefectSemanticsGround, error) {
	var usedFix *CapturedFix
	admitted := make([]domain.DefectSemanticsGround, 0, len(contract.Grounds))
	for i, ground := range contract.Grounds {
		fix, err := verifyMandatoryConditionGround(ground, record, fixes, contract)
		if err != nil {
			return nil, nil, fmt.Errorf("defect semantics ground %d: %w", i, err)
		}
		if fix != nil {
			if usedFix != nil && (usedFix.Locator != fix.Locator ||
				strings.TrimSpace(usedFix.SHA256) != strings.TrimSpace(fix.SHA256)) {
				return nil, nil, errors.New("defect semantics grounds cite more than one captured fix")
			}
			usedFix = fix
		}
		admitted = append(admitted, ground)
	}
	return usedFix, admitted, nil
}

func verifyMandatoryConditionGround(ground domain.DefectSemanticsGround, record CapturedRecord,
	fixes []CapturedFix, contract domain.DefectSemanticsContract) (*CapturedFix, error) {
	if strings.TrimSpace(ground.Quote) == "" {
		return nil, errors.New("ground carries no exact quote")
	}
	if strings.TrimSpace(ground.EvidenceDigest) == "" {
		return nil, errors.New("ground carries no evidence digest")
	}
	if ground.Symbol != nil && *ground.Symbol != contract.Check {
		if contract.Pipeline == nil || *ground.Symbol != *contract.Pipeline {
			return nil, fmt.Errorf("ground names symbol %s.%s, not the contract check or omission site", ground.Symbol.Package, ground.Symbol.Symbol)
		}
	}
	switch ground.EvidenceKind {
	case domain.EvidenceAdvisory:
		advisory, err := vulnerability.ParseAdvisoryDoc(record.Raw)
		if err != nil {
			return nil, fmt.Errorf("captured advisory does not parse: %w", err)
		}
		mechanismText := domain.CheckMechanismText(*advisory)
		if got := domain.EvidenceContentDigest(mechanismText); got != ground.EvidenceDigest {
			return nil, fmt.Errorf("ground digest %s does not match the captured advisory text %s", ground.EvidenceDigest, got)
		}
		if !strings.Contains(mechanismText, ground.Quote) {
			return nil, errors.New("ground quote is not present in the captured advisory text")
		}
		return nil, nil
	case domain.EvidenceFixDiff:
		var matched []CapturedFix
		for _, fix := range fixes {
			content := string(fix.Raw)
			if domain.EvidenceContentDigest(content) != ground.EvidenceDigest {
				continue
			}
			if !strings.Contains(content, ground.Quote) {
				continue
			}
			matched = append(matched, fix)
		}
		if len(matched) == 0 {
			return nil, errors.New("no captured fix owned by the advisory carries the ground bytes")
		}
		if len(matched) > 1 {
			return nil, errors.New("the ground bytes match more than one captured fix; the fix identity is ambiguous")
		}
		return &matched[0], nil
	default:
		return nil, fmt.Errorf("unsupported ground evidence kind %q", ground.EvidenceKind)
	}
}

func splitMandatoryConditionSymbol(symbol string) (string, string) {
	value := strings.TrimPrefix(strings.TrimSpace(symbol), "*")
	if i := strings.Index(value, "."); i >= 0 {
		return value[:i], value[i+1:]
	}
	return "", value
}

func mandatoryConditionCanonicalSymbol(ref domain.SymbolRef) domain.SymbolRef {
	return domain.SymbolRef{
		Package: strings.TrimSpace(ref.Package),
		Symbol:  strings.TrimSpace(ref.Symbol),
	}
}

func cloneDefectSemanticsContract(contract domain.DefectSemanticsContract) domain.DefectSemanticsContract {
	out := contract
	out.Grounds = append([]domain.DefectSemanticsGround(nil), contract.Grounds...)
	for i := range out.Grounds {
		if out.Grounds[i].Symbol != nil {
			symbol := *out.Grounds[i].Symbol
			out.Grounds[i].Symbol = &symbol
		}
	}
	if contract.Pipeline != nil {
		pipeline := *contract.Pipeline
		out.Pipeline = &pipeline
	}
	if contract.Trigger != nil {
		trigger := *contract.Trigger
		trigger.Payload.Shapes = append([]string(nil), contract.Trigger.Payload.Shapes...)
		trigger.Payload.ExcludedShapes = append([]string(nil), contract.Trigger.Payload.ExcludedShapes...)
		out.Trigger = &trigger
	}
	return out
}

func cloneMandatoryConditionClaim(claim *MandatoryConditionClaim) *MandatoryConditionClaim {
	if claim == nil {
		return nil
	}
	cloned := *claim
	return &cloned
}

func cloneMandatoryConditionBinding(b MandatoryConditionBinding) MandatoryConditionBinding {
	out := b
	out.Hash = ""
	out.Key.AdvisoryDigest = strings.ToLower(strings.TrimSpace(out.Key.AdvisoryDigest))
	out.Key.AffectedEntry = strings.TrimSpace(out.Key.AffectedEntry)
	out.Key.TargetIdentity = strings.TrimSpace(out.Key.TargetIdentity)
	out.Key.ProfileDigest = strings.TrimSpace(out.Key.ProfileDigest)
	out.Key.Branch = strings.TrimSpace(out.Key.Branch)
	out.Key.Subject = strings.TrimSpace(out.Key.Subject)
	if out.Key.AffectedEntryIndex != nil {
		index := *out.Key.AffectedEntryIndex
		out.Key.AffectedEntryIndex = &index
	}
	out.Requirement = clonePrerequisiteRequirement(out.Requirement)
	out.Scope.SnapshotHash = strings.TrimSpace(out.Scope.SnapshotHash)
	out.Scope.MeasuredBuildHash = strings.TrimSpace(out.Scope.MeasuredBuildHash)
	out.Scope.EffectiveBuildHash = strings.TrimSpace(out.Scope.EffectiveBuildHash)
	out.Scope.AdvisoryDigest = strings.ToLower(strings.TrimSpace(out.Scope.AdvisoryDigest))
	out.Scope.RequirementBindingHash = strings.TrimSpace(out.Scope.RequirementBindingHash)
	out.Scope.ReleaseScopeHash = strings.TrimSpace(out.Scope.ReleaseScopeHash)
	out.RootIdentity = strings.TrimSpace(out.RootIdentity)
	out.DefectSemantics = cloneDefectSemanticsContract(out.DefectSemantics)
	sort.SliceStable(out.DefectSemantics.Grounds, func(i, j int) bool {
		a, c := out.DefectSemantics.Grounds[i], out.DefectSemantics.Grounds[j]
		return mandatoryConditionGroundKey(a) < mandatoryConditionGroundKey(c)
	})
	out.Material.RecordID = strings.TrimSpace(out.Material.RecordID)
	out.Material.Digest = strings.ToLower(strings.TrimSpace(out.Material.Digest))
	if out.Fix != nil {
		fix := *out.Fix
		fix.RecordID = strings.TrimSpace(fix.RecordID)
		fix.RecordDigest = strings.ToLower(strings.TrimSpace(fix.RecordDigest))
		fix.Locator = strings.TrimSpace(fix.Locator)
		fix.Digest = strings.ToLower(strings.TrimSpace(fix.Digest))
		out.Fix = &fix
	}
	out.Claim = cloneMandatoryConditionClaim(out.Claim)
	return out
}

func mandatoryConditionGroundKey(ground domain.DefectSemanticsGround) string {
	symbol := ""
	if ground.Symbol != nil {
		symbol = ground.Symbol.Package + "." + ground.Symbol.Symbol
	}
	return string(ground.Claim) + "\x00" + string(ground.EvidenceID) + "\x00" + string(ground.EvidenceKind) + "\x00" +
		ground.EvidenceDigest + "\x00" + ground.Quote + "\x00" + symbol
}
