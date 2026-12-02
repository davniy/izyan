package triage

// This file owns the deterministic FORMAL negative-verification path. It is
// not a relaxation of the LLM-first gate: it mints a checker proof from one
// exact reviewed mandatory binding and one current-run COMPLETE
// symbol-unreachability observation, evaluates every relevant prerequisite
// branch, and publishes ANSWERED / NOT_EXPLOITABLE / SUPPORTED / COVERED only
// when the requested scope is fully closed. No model assessment, reviewer
// opinion or synthetic artifact participates.
//
// The persisted inputs are a portable projection: local checkout paths,
// module-cache paths, source locations and the raw checker scope roots are
// removed before anything is written. The proof is minted from that portable
// projection, so replay rederives byte-identical evidence from the archive
// without reading the original repository.

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	canonicalaffected "github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/affected"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

const (
	// FormalNegativeVerificationSchemaVersion identifies the allowlisted
	// deterministic negative-verification artifact.
	FormalNegativeVerificationSchemaVersion = "formal-negative-verification.v1"
	// FormalStage0ProjectionSchemaVersion identifies the portable Stage 0
	// projection replay consumes instead of the raw materials archive.
	FormalStage0ProjectionSchemaVersion = "formal-stage0.v1"
	// FormalObservationSchemaVersion identifies the portable checker
	// observation archive.
	FormalObservationSchemaVersion = "formal-observation.v1"
	// FormalNegativeBasis names the only authority of this path.
	FormalNegativeBasis = "CHECKER_VERIFIED"
	// FormalNegativeVerified marks a fully closed formal verification.
	FormalNegativeVerified = "VERIFIED"
	// FormalNegativeRuleSetHash is the deterministic ruleset identity of the
	// formal negative lane.
	FormalNegativeRuleSetHash = "formal-negative.v1"
)

// FormalNegativeVerification is the persisted allowlisted formal artifact.
type FormalNegativeVerification struct {
	SchemaVersion           string   `json:"schema_version"`
	FindingID               string   `json:"finding_id"`
	ConditionID             string   `json:"condition_id"`
	ProofID                 string   `json:"proof_id"`
	Basis                   string   `json:"basis"`
	Status                  string   `json:"status"`
	SnapshotHash            string   `json:"snapshot_hash"`
	MeasuredBuildHash       string   `json:"measured_build_hash"`
	Stage0MeasuredBuildHash string   `json:"stage0_measured_build_hash,omitempty"`
	RuleID                  string   `json:"rule_id"`
	RuleVersion             string   `json:"rule_version"`
	EvidenceRefs            []string `json:"evidence_refs"`
	ProofHash               string   `json:"proof_hash"`
	ReportHash              string   `json:"report_hash,omitempty"`
	BindingHash             string   `json:"binding_hash"`
	ReviewedBindingHash     string   `json:"reviewed_binding_hash,omitempty"`
	ScopeHash               string   `json:"scope_hash"`
	Hash                    string   `json:"hash"`
}

// CanonicalFormalNegativeVerificationHash excludes the stored hash so a
// tampered artifact cannot keep a valid identity.
func CanonicalFormalNegativeVerificationHash(v FormalNegativeVerification) string {
	v.Hash = ""
	return hashCanonical(v)
}

// Validate enforces the artifact's closed shape and self-hash.
func (v FormalNegativeVerification) Validate() error {
	if v.SchemaVersion != FormalNegativeVerificationSchemaVersion {
		return fmt.Errorf("formal negative: invalid schema_version %q", v.SchemaVersion)
	}
	if strings.TrimSpace(v.FindingID) == "" || strings.TrimSpace(v.ConditionID) == "" ||
		strings.TrimSpace(v.ProofID) == "" || strings.TrimSpace(v.SnapshotHash) == "" ||
		strings.TrimSpace(v.MeasuredBuildHash) == "" || strings.TrimSpace(v.RuleID) == "" ||
		strings.TrimSpace(v.RuleVersion) == "" || strings.TrimSpace(v.ProofHash) == "" ||
		strings.TrimSpace(v.BindingHash) == "" || strings.TrimSpace(v.ScopeHash) == "" ||
		len(v.EvidenceRefs) == 0 {
		return errors.New("formal negative: required identity, hash or evidence field is missing")
	}
	if v.Basis != FormalNegativeBasis || v.Status != FormalNegativeVerified {
		return fmt.Errorf("formal negative: basis/status %s/%s is not the verified checker contract", v.Basis, v.Status)
	}
	if v.Hash == "" || v.Hash != CanonicalFormalNegativeVerificationHash(v) {
		return errors.New("formal negative: artifact hash does not match its content")
	}
	return nil
}

// FormalStage0 is the portable Stage 0 projection replay consumes. It carries
// only the build/module/binding identities the checker contract needs; no
// checkout path, source content, module-cache path or raw checker scope root
// is retained.
type FormalStage0 struct {
	SchemaVersion           string                          `json:"schema_version"`
	FindingID               string                          `json:"finding_id"`
	RequestedIDs            []string                        `json:"requested_ids,omitempty"`
	SnapshotHash            string                          `json:"snapshot_hash"`
	BuildContext            domain.BuildContext             `json:"build_context"`
	BuildContextHash        string                          `json:"build_context_hash"`
	Stage0MeasuredBuildHash string                          `json:"stage0_measured_build_hash,omitempty"`
	BuildTarget             *domain.ProductTarget           `json:"build_target,omitempty"`
	RequestedTarget         *TriageTarget                   `json:"requested_target,omitempty"`
	Dependency              *DependencyApplicability        `json:"dependency,omitempty"`
	Profile                 *TriageProfile                  `json:"profile,omitempty"`
	ReleaseScope            *ReleasePackageScope            `json:"release_scope,omitempty"`
	Requirements            []PrerequisiteRequirement       `json:"requirements,omitempty"`
	RequirementBinding      *PrerequisiteRequirementBinding `json:"requirement_binding,omitempty"`
	AdvisoryDigest          string                          `json:"advisory_digest"`
	AdvisorySymbols         []string                        `json:"advisory_symbols,omitempty"`
	AffectedSymbols         []AffectedSymbol                `json:"affected_symbols,omitempty"`
}

// Validate rejects a partial or path-bearing projection.
func (f FormalStage0) Validate() error {
	if f.SchemaVersion != FormalStage0ProjectionSchemaVersion {
		return fmt.Errorf("formal stage0: invalid schema_version %q", f.SchemaVersion)
	}
	if strings.TrimSpace(f.FindingID) == "" || strings.TrimSpace(f.SnapshotHash) == "" ||
		strings.TrimSpace(f.AdvisoryDigest) == "" || f.RequirementBinding == nil {
		return errors.New("formal stage0: finding, snapshot, advisory and requirement binding are required")
	}
	if f.BuildContext.ContentHash != f.SnapshotHash {
		return fmt.Errorf("formal stage0: build snapshot %q != %q", f.BuildContext.ContentHash, f.SnapshotHash)
	}
	if f.BuildContextHash == "" || f.BuildContextHash != hashCanonical(f.BuildContext) {
		return errors.New("formal stage0: build context hash does not reproduce")
	}
	if err := ValidatePrerequisiteRequirementBinding(*f.RequirementBinding); err != nil {
		return fmt.Errorf("formal stage0: requirement binding: %w", err)
	}
	if f.RequirementBinding.FindingID != f.FindingID || f.RequirementBinding.SnapshotHash != f.SnapshotHash {
		return errors.New("formal stage0: requirement binding is bound to another finding or snapshot")
	}
	if f.RequirementBinding.PrimaryAdvisoryDigest != f.AdvisoryDigest {
		return errors.New("formal stage0: requirement binding is bound to another advisory")
	}
	if f.BuildTarget != nil {
		if err := f.BuildTarget.Validate(); err != nil {
			return fmt.Errorf("formal stage0: build target: %w", err)
		}
	}
	if f.ReleaseScope != nil {
		if err := f.ReleaseScope.Validate(); err != nil {
			return fmt.Errorf("formal stage0: release scope: %w", err)
		}
	}
	if f.Dependency != nil && f.Dependency.SchemaVersion != DependencyApplicabilitySchemaVersion {
		return fmt.Errorf("formal stage0: dependency schema %q", f.Dependency.SchemaVersion)
	}
	if err := rejectPrivateProjectionPaths(f); err != nil {
		return err
	}
	return nil
}

// BuildFormalStage0 projects the live Stage 0 result onto the portable
// artifact surface. The package build is normalized to remove local checkout
// and binary paths; the original measured hash is retained as a hash only.
func BuildFormalStage0(s0 Stage0Result) (FormalStage0, error) {
	snapshot := strings.TrimSpace(s0.Snapshot.ContentHash)
	if snapshot == "" {
		return FormalStage0{}, errors.New("formal stage0: the pinned snapshot has no content identity")
	}
	if s0.Materials.PackageBuild == nil {
		return FormalStage0{}, errors.New("formal stage0: the independently measured package build is missing")
	}
	build := PortableBuildContext(*s0.Materials.PackageBuild)
	if build.ContentHash != snapshot {
		return FormalStage0{}, fmt.Errorf("formal stage0: measured build belongs to snapshot %q, not %q", build.ContentHash, snapshot)
	}
	rb := s0.Investigation.RequirementBinding
	if rb == nil {
		return FormalStage0{}, errors.New("formal stage0: requirement binding is unavailable")
	}
	findingID := firstNonEmpty(s0.Snapshot.FindingID, s0.Input.Finding.FindingID)
	if findingID == "" {
		return FormalStage0{}, errors.New("formal stage0: finding identity is missing")
	}
	digest := firstNonEmpty(strings.TrimPrefix(strings.TrimSpace(s0.Advisory.SHA256), "sha256:"), rb.PrimaryAdvisoryDigest)
	target := s0.BuildTarget
	if target == nil {
		target = s0.Investigation.BuildTarget
	}
	f := FormalStage0{
		SchemaVersion:           FormalStage0ProjectionSchemaVersion,
		FindingID:               findingID,
		RequestedIDs:            append([]string(nil), s0.Input.Finding.Vulnerability.IDs...),
		SnapshotHash:            snapshot,
		BuildContext:            build,
		BuildContextHash:        hashCanonical(build),
		Stage0MeasuredBuildHash: s0.Materials.PrerequisiteBuildHash(snapshot),
		BuildTarget:             cloneBuildTarget(target),
		RequestedTarget:         cloneTriageTarget(RequestedRequirementTarget(s0)),
		Dependency:              s0.Dependency,
		Profile:                 cloneTriageProfile(s0.Investigation.Profile),
		ReleaseScope:            cloneReleasePackageScope(s0.Investigation.ReleaseScope),
		Requirements:            clonePrerequisiteRequirements(rb.Requirements),
		RequirementBinding:      clonePrerequisiteRequirementBinding(rb),
		AdvisoryDigest:          digest,
		AdvisorySymbols:         advisorySymbolsFromResolution(s0.Resolution),
		AffectedSymbols:         append([]AffectedSymbol(nil), s0.Investigation.AffectedSymbols...),
	}
	if f.AdvisorySymbols == nil {
		f.AdvisorySymbols = []string{}
	}
	if err := f.Validate(); err != nil {
		return FormalStage0{}, err
	}
	return f, nil
}

// Stage0Result reconstructs the checker-facing Stage 0 shape from the
// portable projection. Every field is code-derived from the archived
// artifacts; nothing is fetched or re-read from the checkout.
func (f FormalStage0) Stage0Result() Stage0Result {
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion,
			FindingID:     f.FindingID,
			Vulnerability: Vulnerability{IDs: append([]string(nil), f.RequestedIDs...)},
		},
	}
	investigation := InvestigationInputs{
		BuildTarget:        cloneBuildTarget(f.BuildTarget),
		Profile:            cloneTriageProfile(f.Profile),
		ReleaseScope:       cloneReleasePackageScope(f.ReleaseScope),
		Requirements:       clonePrerequisiteRequirements(f.Requirements),
		RequirementBinding: clonePrerequisiteRequirementBinding(f.RequirementBinding),
		AffectedSymbols:    append([]AffectedSymbol(nil), f.AffectedSymbols...),
	}
	if investigation.BuildTarget == nil && f.RequestedTarget != nil {
		investigation.BuildTarget = cloneBuildTarget(f.RequestedTarget.Build)
	}
	advisory := vulnerability.FrozenAdvisory{SHA256: f.AdvisoryDigest}
	if len(f.RequestedIDs) > 0 {
		advisory.ID, advisory.ResolvedID = f.RequestedIDs[0], f.RequestedIDs[0]
	}
	if f.RequirementBinding != nil {
		advisory.ID = firstNonEmpty(advisory.ID, f.RequirementBinding.PrimaryAdvisoryDigest)
	}
	build := f.BuildContext
	return Stage0Result{
		Input:         finding,
		Snapshot:      SnapshotManifest{FindingID: f.FindingID, ContentHash: f.SnapshotHash},
		Materials:     MaterialSet{PackageBuild: &build},
		Investigation: investigation,
		Advisory:      advisory,
		Dependency:    f.Dependency,
		BuildTarget:   cloneBuildTarget(f.BuildTarget),
	}
}

// FormalObservation is the portable checker observation archive. Payload is
// the allowlisted unreachability projection; RecordedObservation excludes it
// from ordinary JSON, so the wrapper carries it explicitly.
type FormalObservation struct {
	SchemaVersion    string                     `json:"schema_version"`
	ID               string                     `json:"id"`
	Tool             string                     `json:"tool"`
	Status           string                     `json:"status"`
	Completeness     evidencetools.Completeness `json:"completeness"`
	Scope            string                     `json:"scope,omitempty"`
	SnapshotHash     string                     `json:"snapshot_hash"`
	BuildContextHash string                     `json:"build_context_hash"`
	RunID            string                     `json:"run_id"`
	Attempt          int                        `json:"attempt"`
	DataSHA256       string                     `json:"data_sha256,omitempty"`
	EvidenceRefs     []string                   `json:"evidence_refs,omitempty"`
	Limitations      []string                   `json:"limitations,omitempty"`
	Payload          json.RawMessage            `json:"payload"`
}

// RecordedObservation reconstructs the archive entry the checker consumes.
func (f FormalObservation) RecordedObservation() RecordedObservation {
	return RecordedObservation{
		ID: f.ID, Tool: f.Tool, Status: f.Status, Completeness: f.Completeness,
		Scope: f.Scope, Payload: append(json.RawMessage(nil), f.Payload...),
		DataSHA256: f.DataSHA256, EvidenceRefs: append([]string(nil), f.EvidenceRefs...),
		Limitations: append([]string(nil), f.Limitations...), SnapshotHash: f.SnapshotHash,
		BuildContextHash: f.BuildContextHash, RunID: f.RunID, Attempt: f.Attempt,
	}
}

// Validate checks the portable observation's closed shape.
func (f FormalObservation) Validate() error {
	if f.SchemaVersion != FormalObservationSchemaVersion {
		return fmt.Errorf("formal observation: invalid schema_version %q", f.SchemaVersion)
	}
	if strings.TrimSpace(f.ID) == "" || f.Tool != evidencetools.SymbolUnreachabilityTool ||
		strings.TrimSpace(f.SnapshotHash) == "" || strings.TrimSpace(f.BuildContextHash) == "" ||
		len(f.Payload) == 0 {
		return errors.New("formal observation: identity, snapshot, build or payload is missing")
	}
	if f.DataSHA256 != "" && f.DataSHA256 != hashBytes(f.Payload) {
		return errors.New("formal observation: payload hash does not reproduce")
	}
	if err := rejectPrivateProjectionPaths(f); err != nil {
		return err
	}
	return nil
}

// BuildFormalObservation sanitizes one checker observation against the
// portable build. The complete closure gates, exact subjects, inventory and
// build identity are preserved; local roots, source locations and cache paths
// are removed. The resulting payload is re-admitted before return.
func BuildFormalObservation(obs RecordedObservation, build domain.BuildContext) (FormalObservation, error) {
	payload, ok := parseUnreachabilityPayload(obs.Payload)
	if !ok {
		return FormalObservation{}, errors.New("formal observation: checker payload does not parse")
	}
	if payload.PayloadRef != nil {
		return FormalObservation{}, errors.New("formal observation: externalized checker payload is not portable")
	}
	if payload.ScopeDetails == nil || payload.ScopeDetails.BuildContext == nil ||
		payload.ScopeDetails.BuildContext.EffectiveBuild == nil {
		return FormalObservation{}, errors.New("formal observation: checker scope details are incomplete")
	}
	if payload.ScopeDetails.SnapshotHash != obs.SnapshotHash {
		return FormalObservation{}, errors.New("formal observation: scope snapshot does not match the archive entry")
	}
	if len(payload.ScopeDetails.SkippedPackages) != 0 || (payload.ScopeDetails.Limits != nil && (payload.ScopeDetails.Limits.Truncated || payload.ScopeDetails.Limits.OutputTruncated)) {
		return FormalObservation{}, errors.New("formal observation: checker scope is open")
	}
	payload.ScopeDetails.SnapshotRoot = ""
	payload.ScopeDetails.ReadRoots = nil
	payload.ScopeDetails.ToolchainEnv = nil
	payload.ScopeDetails.InheritedEnvKeys = nil
	payload.ScopeDetails.Extra = nil
	payload.ScopeDetails.BuildContext.EffectiveBuild = &build
	payload.ScopeDetails.BuildContext.Toolchain = portableToolchainLabel(payload.ScopeDetails.BuildContext.Toolchain)
	payload.Data.Result.Build = build
	if err := sanitizeUnreachabilityInventory(&payload.Data.Result.Inventory, build); err != nil {
		return FormalObservation{}, err
	}
	// File locations are deliberately not portable. The complete result's
	// closure gates already require zero reference/dispatch witnesses; the
	// function-root and entrypoint lists are diagnostic only.
	payload.Data.Result.Entrypoints = nil
	payload.Data.Result.ProductFunctionRoots = nil

	raw, err := json.Marshal(payload)
	if err != nil {
		return FormalObservation{}, fmt.Errorf("formal observation: encode payload: %w", err)
	}
	buildHash := evidencetools.PinnedBuildContextHash(payload.ScopeDetails.BuildContext)
	portableLimitations := make([]string, 0, len(obs.Limitations))
	for _, limitation := range obs.Limitations {
		if strings.Contains(limitation, "/Users/") || strings.Contains(limitation, "/home/") || strings.Contains(limitation, "\\\\Users\\\\") || strings.Contains(limitation, "\\\\home\\\\") {
			continue
		}
		portableLimitations = append(portableLimitations, limitation)
	}
	portableScope := obs.Scope
	if strings.Contains(portableScope, "/") || strings.Contains(portableScope, "\\\\") {
		portableScope = "symbol-unreachability"
	}
	out := FormalObservation{
		SchemaVersion: FormalObservationSchemaVersion,
		ID:            obs.ID, Tool: obs.Tool, Status: obs.Status, Completeness: obs.Completeness,
		Scope: portableScope, SnapshotHash: obs.SnapshotHash, BuildContextHash: buildHash,
		RunID: obs.RunID, Attempt: obs.Attempt, DataSHA256: hashBytes(raw),
		EvidenceRefs: append([]string(nil), obs.EvidenceRefs...),
		Limitations:  portableLimitations,
		Payload:      raw,
	}
	if err := out.Validate(); err != nil {
		return FormalObservation{}, err
	}
	// The portable payload must still satisfy the exact approval contract
	// against the portable Stage 0 build. A sanitizer bug fails here, not in
	// a published decision.
	if ok, why := unreachabilityObservationApproved(out.RecordedObservation(), payload,
		Stage0Result{Snapshot: SnapshotManifest{ContentHash: out.SnapshotHash},
			Materials: MaterialSet{PackageBuild: &build}}); !ok {
		return FormalObservation{}, fmt.Errorf("formal observation: portable payload is not admissible: %s", why)
	}
	if err := payload.Data.Result.ValidateComplete(build); err != nil {
		return FormalObservation{}, fmt.Errorf("formal observation: portable result is not complete: %w", err)
	}
	return out, nil
}

func sanitizeUnreachabilityInventory(inv *affected.PackageInventoryMeasurement, build domain.BuildContext) error {
	if inv == nil || strings.TrimSpace(inv.RawStream) == "" {
		return errors.New("formal observation: package inventory is missing")
	}
	decoded, err := affected.CompletePackageInventory([]byte(inv.RawStream), "go list -deps [-test] -json ./...")
	if err != nil {
		return fmt.Errorf("formal observation: decode package inventory: %w", err)
	}
	packages := append([]canonicalaffected.Package(nil), decoded.Packages...)
	var buf strings.Builder
	for i := range packages {
		pkg := packages[i]
		pkg.Dir = ""
		pkg.CompiledGoFiles = nil
		pkg.Error = nil
		pkg.DepsErrors = nil
		if pkg.Module != nil && pkg.Module.Replace != nil {
			replace := *pkg.Module.Replace
			replace.Path = portableModulePath(replace.Path)
			pkg.Module = &canonicalaffected.Module{Path: pkg.Module.Path, Version: pkg.Module.Version, Main: pkg.Module.Main, Indirect: pkg.Module.Indirect, Replace: &replace}
		}
		packages[i] = pkg
		raw, merr := json.Marshal(pkg)
		if merr != nil {
			return fmt.Errorf("formal observation: encode package inventory: %w", merr)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	stream := buf.String()
	sum := hashBytes([]byte(stream))
	inv.RawStream = stream
	inv.RawSHA256 = sum
	inv.RawReference = "sha256:" + sum
	inv.RawSize = len(stream)
	inv.Packages = packages
	inv.Build = build
	if inv.Run.RawSHA256 != "" {
		inv.Run.RawSHA256 = sum
	}
	if _, err := inv.AdmitBuild(build); err != nil {
		return fmt.Errorf("formal observation: portable inventory is not admissible: %w", err)
	}
	return nil
}

// FormalNegativeInput is the complete portable verification surface.
type FormalNegativeInput struct {
	Stage0              FormalStage0
	Binding             MandatoryConditionBinding
	Observation         FormalObservation
	ReviewedBindingHash string
	RunID               string
	Attempt             int
}

// FormalNegativeResult is the deterministic verification outcome. A nil
// error means the input was structurally valid; Verified=false carries the
// exact open obligations and never a verdict.
type FormalNegativeResult struct {
	Verified     bool
	Verification FormalNegativeVerification
	Proof        FalsifierProof
	Report       FalsifierReport
	Evaluation   PrerequisiteEvaluation
	Triage       TriageAnswer
	Missing      []string
	Reason       string
}

// BuildFormalNegativeInput normalizes the live Stage 0, reviewed binding and
// checker observation into the portable, replayable verification surface.
func BuildFormalNegativeInput(s0 Stage0Result, binding MandatoryConditionBinding, obs RecordedObservation) (FormalNegativeInput, error) {
	// Check the original evidence before projecting local-only metadata.
	if approved, why := UnreachabilityObservationApproved(obs, s0); !approved {
		return FormalNegativeInput{}, fmt.Errorf("formal negative: observation is not approved against Stage 0: %s", why)
	}
	if _, ok := MintCheckerUnreachabilityProof(CheckerUnreachabilityProofInput{Binding: binding, Stage0: s0,
		RunID: obs.RunID, Attempt: obs.Attempt, Observations: []RecordedObservation{obs}}); !ok {
		return FormalNegativeInput{}, errors.New("formal negative: original observation does not prove the exact bound condition")
	}
	stage, err := BuildFormalStage0(s0)
	if err != nil {
		return FormalNegativeInput{}, err
	}
	portableBinding, err := PortablizeMandatoryConditionBinding(binding, stage)
	if err != nil {
		return FormalNegativeInput{}, err
	}
	portableObs, err := BuildFormalObservation(obs, stage.BuildContext)
	if err != nil {
		return FormalNegativeInput{}, err
	}
	return FormalNegativeInput{
		Stage0: stage, Binding: portableBinding, Observation: portableObs,
		ReviewedBindingHash: binding.Hash, RunID: obs.RunID, Attempt: obs.Attempt,
	}, nil
}

// PortablizeMandatoryConditionBinding rewrites the measured-build identity to
// the portable projection and recomputes the binding hash. Every reviewed
// semantic field (requirement, entry, target, profile, locus, contract) is
// unchanged.
func PortablizeMandatoryConditionBinding(binding MandatoryConditionBinding, stage FormalStage0) (MandatoryConditionBinding, error) {
	out := cloneMandatoryConditionBinding(binding)
	out.Scope.MeasuredBuildHash = stage.BuildContextHash
	out.Hash = CanonicalMandatoryConditionBindingHash(out)
	if err := ValidateMandatoryConditionBinding(out); err != nil {
		return MandatoryConditionBinding{}, fmt.Errorf("portable mandatory condition binding: %w", err)
	}
	if out.Scope.RequirementBindingHash != stage.RequirementBinding.Hash {
		return MandatoryConditionBinding{}, errors.New("portable mandatory condition binding is not the Stage 0 requirement binding")
	}
	return out, nil
}

// VerifyFormalNegative re-mints the checker proof, re-admits it against the
// portable Stage 0, evaluates every relevant prerequisite branch and derives
// the v7 answer. A negative is emitted only when every branch is blocked and
// the exact requested scope is closed.
func VerifyFormalNegative(in FormalNegativeInput) (FormalNegativeResult, error) {
	var out FormalNegativeResult
	if err := in.Stage0.Validate(); err != nil {
		return out, err
	}
	if err := in.Observation.Validate(); err != nil {
		return out, err
	}
	binding := in.Binding
	if err := ValidateMandatoryConditionBinding(binding); err != nil {
		return out, fmt.Errorf("formal negative: binding: %w", err)
	}
	stage := in.Stage0
	if binding.Scope.SnapshotHash != stage.SnapshotHash ||
		binding.Scope.MeasuredBuildHash != stage.BuildContextHash ||
		binding.Scope.RequirementBindingHash != stage.RequirementBinding.Hash ||
		binding.Scope.AdvisoryDigest != stage.AdvisoryDigest {
		return out, errors.New("formal negative: binding is not bound to the portable Stage 0")
	}
	if in.RunID == "" || in.Attempt <= 0 || in.Observation.RunID != in.RunID || in.Observation.Attempt != in.Attempt {
		out.Reason = "the checker observation is not from this run/attempt"
		return out, nil
	}
	if reason := formalRequestedScopeGap(stage, binding); reason != "" {
		out.Reason = reason
		return out, nil
	}
	s0 := stage.Stage0Result()
	proof, ok := MintCheckerUnreachabilityProof(CheckerUnreachabilityProofInput{
		Binding: binding, Stage0: s0, RunID: in.RunID, Attempt: in.Attempt,
		Observations: []RecordedObservation{in.Observation.RecordedObservation()},
	})
	if !ok {
		out.Reason = "the exact checker proof was not minted from this run/attempt observation"
		return out, nil
	}
	if violations := ValidateProofCertificateWithStage0(proof, nil, s0); len(violations) > 0 {
		return out, fmt.Errorf("formal negative: checker proof failed its certificate contract: %v", violations)
	}
	out.Proof = proof
	out.Report = NewFalsifierReport(FormalNegativeRuleSetHash, proof)

	// A display module graph is not a replay-admitted rooted exclusion.
	// Leave every sibling in the prerequisite plan unless independently blocked.
	var facts []ReachabilityFact
	eval := EvaluatePrerequisites(formalPrerequisiteInput(stage, binding, proof, facts))
	out.Evaluation = eval
	if !eval.Justified() || eval.Status != PrerequisiteBlocked || eval.Exploitability != ExploitabilityNotExploitable {
		out.Missing = append([]string(nil), eval.Missing...)
		if out.Reason == "" {
			out.Reason = firstNonEmpty(eval.Reason, "the requested prerequisite scope is not fully closed")
		}
		if len(out.Missing) == 0 {
			out.Missing = append(out.Missing, "every relevant prerequisite branch must be measured or deterministically excluded")
		}
		answer, aerr := buildFormalTriageAnswer(stage, binding, proof, facts)
		if aerr == nil {
			out.Triage = answer
		}
		return out, nil
	}

	answer, err := buildFormalTriageAnswer(stage, binding, proof, facts)
	if err != nil {
		return out, err
	}
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityNotExploitable ||
		answer.EvidenceClass != TriageEvidenceSupported || answer.Scope.Coverage != TriageCoverageCovered {
		out.Reason = "the derived answer is not an ANSWERED, COVERED, SUPPORTED NOT_EXPLOITABLE"
		out.Triage = answer
		return out, nil
	}
	// A verified mandatory checker proof is itself the reachability
	// observation. Do not retain the generic "no observation / advisory
	// target unknown" limitations that the unresolved prerequisite builder
	// adds before the proof is applied.
	answer.Limitations = []string{
		"static source analysis is not a claim that exploitation occurred; no deployed binary was verified",
		fmt.Sprintf("checker-minted mandatory locus proof: the reviewed condition %s requires %s.%s, absent from complete symbol-unreachability observation %s; plugins, dynamic dispatch, reflection and runtime-loaded code are outside the analyzed static graph",
			binding.ConditionID, binding.Locus.Package, binding.Locus.Symbol, strings.Join(proof.EvidenceRefs, ",")),
	}
	answer.MissingMeasurements = nil
	answer.StopReason = ""
	artifact := FormalNegativeVerification{
		SchemaVersion: FormalNegativeVerificationSchemaVersion,
		FindingID:     stage.FindingID, ConditionID: binding.ConditionID, ProofID: proof.ID,
		Basis: FormalNegativeBasis, Status: FormalNegativeVerified,
		SnapshotHash: stage.SnapshotHash, MeasuredBuildHash: stage.BuildContextHash,
		Stage0MeasuredBuildHash: stage.Stage0MeasuredBuildHash,
		RuleID:                  proof.RuleID, RuleVersion: proof.RuleVersion,
		EvidenceRefs: append([]string(nil), proof.EvidenceRefs...),
		ProofHash:    hashCanonical(proof), ReportHash: out.Report.Hash,
		BindingHash: binding.Hash, ReviewedBindingHash: in.ReviewedBindingHash,
		ScopeHash: formalScopeHash(stage, binding),
	}
	artifact.Hash = CanonicalFormalNegativeVerificationHash(artifact)
	if err := artifact.Validate(); err != nil {
		return out, err
	}
	out.Verified = true
	out.Verification = artifact
	out.Triage = answer
	return out, nil
}

// VerifyFormalNegativeFromObservation projects one checked observation and
// verifies it against the portable Stage 0 evidence.
func VerifyFormalNegativeFromObservation(s0 Stage0Result, binding MandatoryConditionBinding, obs RecordedObservation) (FormalNegativeResult, error) {
	in, err := BuildFormalNegativeInput(s0, binding, obs)
	if err != nil {
		return FormalNegativeResult{}, err
	}
	return VerifyFormalNegative(in)
}

// formalRequestedScopeGap requires the run to name the reviewed advisory
// record and an explicit reviewed requirement for the bound affected entry.
// A CVE-level finding with an open sibling entry is not narrowed merely
// because the derived requirement indexes omit that sibling.
func formalRequestedScopeGap(stage FormalStage0, binding MandatoryConditionBinding) string {
	recordID := strings.TrimSpace(binding.Material.RecordID)
	if recordID == "" {
		return "the reviewed advisory record is unavailable"
	}
	requestedRecord := false
	for _, id := range stage.RequestedIDs {
		if strings.TrimSpace(id) == recordID {
			requestedRecord = true
			break
		}
	}
	if !requestedRecord {
		return "the requested scope does not name the reviewed advisory record " + recordID + "; a whole-CVE request is not narrowed implicitly"
	}
	for _, requirement := range stage.Requirements {
		if requirement.AffectedEntry == binding.Scope.AffectedEntry {
			return ""
		}
	}
	return "the reviewed affected entry " + binding.Scope.AffectedEntry + " is not an explicit requested requirement"
}

// formalRequestedRequirementBinding limits the formal closure to the
// reviewed requirements actually requested for this run. An advisory may
// carry additional affected entries (for example a sibling module) that are
// not part of the requested reviewed requirement; those rows stay open for a
// whole-CVE question but cannot block the exact requested scope. The filter
// is structural: it keeps only entries whose RequirementIndexes point at the
// run's requirements, never a case-specific selector.
func formalRequestedRequirementBinding(stage FormalStage0) *PrerequisiteRequirementBinding {
	rb := clonePrerequisiteRequirementBinding(stage.RequirementBinding)
	if rb == nil {
		return nil
	}
	entries := make([]PrerequisiteEntryBinding, 0, len(rb.Entries))
	requested := make(map[string]bool, len(rb.Entries))
	for _, entry := range rb.Entries {
		if len(entry.RequirementIndexes) == 0 {
			continue
		}
		entries = append(entries, entry)
		requested[entry.AffectedEntry] = true
	}
	rb.Entries = entries
	residuals := make([]PrerequisiteObligation, 0, len(rb.ResidualObligations))
	for _, residual := range rb.ResidualObligations {
		if residual.AffectedEntry != "" && !requested[residual.AffectedEntry] {
			continue
		}
		residuals = append(residuals, residual)
	}
	rb.ResidualObligations = residuals
	// Keep the reviewed binding identity: the mandatory proof is bound to
	// the original requirement-binding hash. Only the closure rows are
	// narrowed to the requested requirements.
	rb.Hash = stage.RequirementBinding.Hash
	return rb
}

func formalPrerequisiteInput(stage FormalStage0, binding MandatoryConditionBinding,
	proof FalsifierProof, facts []ReachabilityFact) PrerequisiteInput {
	return PrerequisiteInput{
		FindingID: stage.FindingID, SnapshotHash: stage.SnapshotHash,
		EffectiveBuildHash: binding.Scope.EffectiveBuildHash,
		MeasuredBuildHash:  binding.Scope.MeasuredBuildHash,
		AdvisoryDigest:     stage.AdvisoryDigest, AffectedEntry: binding.Scope.AffectedEntry,
		Target: stage.RequestedTarget, Profile: cloneTriageProfile(stage.Profile),
		ReleaseScope: cloneReleasePackageScope(stage.ReleaseScope),
		Dependency:   stage.Dependency, AdvisorySymbols: append([]string(nil), stage.AdvisorySymbols...),
		AffectedSymbols:    append([]AffectedSymbol(nil), stage.AffectedSymbols...),
		Requirements:       clonePrerequisiteRequirements(stage.Requirements),
		RequirementBinding: formalRequestedRequirementBinding(stage),
		Facts:              facts,
		ProofOverride: &ProofOverrideInput{
			Proof: proof, Binding: cloneMandatoryConditionBindingPtr(binding), Stage0: stage.Stage0Result(),
			RuleID: proof.RuleID, RuleVersion: proof.RuleVersion, RuleSetHash: FormalNegativeRuleSetHash,
		},
	}
}

func buildFormalTriageAnswer(stage FormalStage0, binding MandatoryConditionBinding,
	proof FalsifierProof, facts []ReachabilityFact) (TriageAnswer, error) {
	scope := DecisionScope{
		SnapshotHash: stage.SnapshotHash,
		RequestedIDs: append([]string(nil), stage.RequestedIDs...),
		Records:      []AdvisoryRecordRef{{ID: binding.Material.RecordID, SHA256: binding.Material.Digest}},
		Boundary:     DecisionBoundaryExactRecords,
	}
	if len(scope.RequestedIDs) == 0 {
		scope.RequestedIDs = []string{binding.Material.RecordID}
	}
	input := TriageAnswerInput{
		FindingID: stage.FindingID, Scope: scope, SnapshotHash: stage.SnapshotHash,
		ReleaseScope: cloneReleasePackageScope(stage.ReleaseScope), Dependency: stage.Dependency,
		AdvisoryDigest: stage.AdvisoryDigest, AffectedEntry: binding.Scope.AffectedEntry,
		AdvisorySymbols:    append([]string(nil), stage.AdvisorySymbols...),
		AffectedSymbols:    append([]AffectedSymbol(nil), stage.AffectedSymbols...),
		Profile:            cloneTriageProfile(stage.Profile),
		EffectiveBuildHash: binding.Scope.EffectiveBuildHash,
		MeasuredBuildHash:  binding.Scope.MeasuredBuildHash,
		Requirements:       clonePrerequisiteRequirements(stage.Requirements),
		ReachabilityFacts:  facts,
		RequestedTarget:    stage.RequestedTarget,
	}
	return buildTriageAnswerV7FromPrerequisites(TriageAnswerV7Input{
		TriageAnswerInput:  input,
		RequirementBinding: formalRequestedRequirementBinding(stage),
		ProofOverride: &ProofOverrideInput{
			Proof: proof, Binding: cloneMandatoryConditionBindingPtr(binding), Stage0: stage.Stage0Result(),
			RuleID: proof.RuleID, RuleVersion: proof.RuleVersion, RuleSetHash: FormalNegativeRuleSetHash,
		},
	})
}

func formalScopeHash(stage FormalStage0, binding MandatoryConditionBinding) string {
	return hashCanonical(struct {
		SnapshotHash       string             `json:"snapshot_hash"`
		MeasuredBuildHash  string             `json:"measured_build_hash"`
		ConditionID        string             `json:"condition_id"`
		RequirementBinding string             `json:"requirement_binding_hash"`
		AffectedEntry      string             `json:"affected_entry"`
		ExpectedSubjects   []FalsifierSubject `json:"expected_subjects"`
	}{
		SnapshotHash: stage.SnapshotHash, MeasuredBuildHash: stage.BuildContextHash,
		ConditionID: binding.ConditionID, RequirementBinding: stage.RequirementBinding.Hash,
		AffectedEntry:    binding.Scope.AffectedEntry,
		ExpectedSubjects: []FalsifierSubject{{Package: binding.Locus.Package, Symbol: binding.Locus.Symbol}},
	})
}

func clonePrerequisiteRequirementBinding(in *PrerequisiteRequirementBinding) *PrerequisiteRequirementBinding {
	if in == nil {
		return nil
	}
	out := *in
	out.RequestedTarget = cloneTriageTarget(in.RequestedTarget)
	out.Profile = cloneTriageProfile(in.Profile)
	out.Requirements = clonePrerequisiteRequirements(in.Requirements)
	out.ResidualObligations = append([]PrerequisiteObligation(nil), in.ResidualObligations...)
	out.SupplementalAdvisoryRelations = append([]SupplementalAdvisoryRelation(nil), in.SupplementalAdvisoryRelations...)
	out.Entries = make([]PrerequisiteEntryBinding, len(in.Entries))
	for i, entry := range in.Entries {
		out.Entries[i] = entry
		out.Entries[i].RequirementIndexes = append([]int(nil), entry.RequirementIndexes...)
		out.Entries[i].Residual = append([]PrerequisiteObligation(nil), entry.Residual...)
	}
	return &out
}

// PortableBuildContext removes local-only identity from a measured build.
// Hashes over the portable value still pin the snapshot, commit, platform,
// tags, CGO, toolchain, module mode and flags.
func PortableBuildContext(b domain.BuildContext) domain.BuildContext {
	out := b
	out.Repository = ""
	out.BinaryPath = ""
	out.BuildTags = append([]string(nil), b.BuildTags...)
	out.ReplaceDirectives = append([]domain.ReplaceDirective(nil), b.ReplaceDirectives...)
	for i := range out.ReplaceDirectives {
		out.ReplaceDirectives[i].New = portableModulePath(out.ReplaceDirectives[i].New)
	}
	return out
}

func portableModulePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if filepath.IsAbs(path) || strings.HasPrefix(path, ".") || strings.Contains(path, "\\") {
		return "local-replacement-redacted"
	}
	return path
}

func portableToolchainLabel(toolchain string) string {
	toolchain = strings.TrimSpace(toolchain)
	if toolchain == "" {
		return ""
	}
	if filepath.IsAbs(toolchain) || strings.Contains(toolchain, "/") || strings.Contains(toolchain, "\\") {
		return ""
	}
	return toolchain
}

func cloneMandatoryConditionBindingPtr(b MandatoryConditionBinding) *MandatoryConditionBinding {
	out := cloneMandatoryConditionBinding(b)
	return &out
}

// rejectPrivateProjectionPaths is a defense-in-depth check for the portable
// artifact surface. A local checkout, module cache or binary path in any
// string field makes the artifact non-portable and is refused before publish.
func rejectPrivateProjectionPaths(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("portable formal artifact: encode for path scan: %w", err)
	}
	text := string(raw)
	for _, marker := range []string{"/Users/", "/home/", "\\Users\\", "\\home\\", "go/pkg/mod", "\\go\\pkg\\mod"} {
		if strings.Contains(text, marker) {
			return fmt.Errorf("portable formal artifact embeds a private path marker %q", marker)
		}
	}
	return nil
}
