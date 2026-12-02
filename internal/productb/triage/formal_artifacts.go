package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	formalRunSchema        = "formal-run.v1"
	formalRunFile          = "formal-run.json"
	formalVerificationFile = "formal-negative-verification.json"
	formalProofFile        = "falsifier-verification.json"
	formalExecutionMode    = "formal"
)

// FormalRun is the only archived input to formal decision composition. A
// missing exact measurement is recorded without embedding diagnostic stderr.
type FormalRun struct {
	SchemaVersion     string               `json:"schema_version"`
	RunID             string               `json:"run_id"`
	FindingID         string               `json:"finding_id"`
	RequestedIDs      []string             `json:"requested_ids"`
	SnapshotHash      string               `json:"snapshot_hash"`
	Mode              DecisionMode         `json:"decision_mode"`
	ClosureCapReached bool                 `json:"closure_cap_reached,omitempty"`
	Evidence          *FormalNegativeInput `json:"evidence,omitempty"`
	Failure           string               `json:"technical_failure,omitempty"`
	Missing           string               `json:"input_unavailable,omitempty"`
}

func (r FormalRun) compose() (AgentDecisionPackage, FormalNegativeResult, error) {
	var result FormalNegativeResult
	if r.SchemaVersion != formalRunSchema || r.RunID == "" || r.FindingID == "" || !r.Mode.Valid() {
		return AgentDecisionPackage{}, result, errors.New("invalid formal run identity")
	}
	if err := rejectPrivateProjectionPaths(r); err != nil {
		return AgentDecisionPackage{}, result, err
	}
	scope := DecisionScope{SnapshotHash: r.SnapshotHash, RequestedIDs: r.RequestedIDs, Boundary: DecisionBoundaryInputMaterialOnly}
	answer := formalUnresolvedAnswer(r.SnapshotHash, firstNonEmpty(r.Missing, r.Failure))
	resolution := FinalResolution{SchemaVersion: FinalResolutionSchemaVersion, DecisionMode: r.Mode,
		Outcome: ResolutionOutcomeInputUnavailable, Action: ResolutionActionObtainEvidence, Authority: ResolutionAuthorityNone,
		Basis: ResolutionBasisNone, ReasonCodes: []string{ReasonInputUnavailable}}
	pkg := AgentDecisionPackage{SchemaVersion: DecisionPackageV7SchemaVersion, RunID: r.RunID,
		FindingID: r.FindingID, DecisionMode: r.Mode, ExecutionMode: formalExecutionMode,
		TechnicalAssessment: TechnicalAssessment{Status: TechStatusReadyWithLimits},
		Audit:               DecisionAudit{SnapshotHash: r.SnapshotHash, RulesetHash: FormalNegativeRuleSetHash}}
	if r.Evidence == nil {
		if (r.Missing == "") == (r.Failure == "") {
			return pkg, result, errors.New("formal run without evidence needs one terminal reason")
		}
		if r.Failure != "" {
			resolution.Outcome = ResolutionOutcomeFailed
			resolution.Action = ResolutionActionKeepOpen
			resolution.ReasonCodes = []string{ReasonTechnicalFailure}
		}
	} else {
		in := *r.Evidence
		if r.Missing != "" || r.Failure != "" || in.Stage0.FindingID != r.FindingID ||
			in.Stage0.SnapshotHash != r.SnapshotHash || hashCanonical(in.Stage0.RequestedIDs) != hashCanonical(r.RequestedIDs) ||
			in.RunID != r.RunID || in.Attempt != 1 {
			return pkg, result, errors.New("formal checker evidence does not bind this run")
		}
		var err error
		result, err = VerifyFormalNegative(in)
		if err != nil {
			return pkg, result, err
		}
		if result.Proof.ID == "" {
			// The evidence was valid but did not authorize a proof (for
			// example the request did not explicitly name the reviewed
			// advisory/affected entry). This is an honest UNRESOLVED, not a
			// technical failure and not a fabricated negative.
			scope.Boundary = DecisionBoundaryExactRecords
			scope.AffectedEntry = in.Binding.Scope.AffectedEntry
			scope.Records = []AdvisoryRecordRef{{ID: in.Binding.Material.RecordID, SHA256: in.Binding.Material.Digest}}
			pkg.ReleaseScope = in.Stage0.ReleaseScope
			pkg.Audit.AdvisoryHash = in.Binding.Material.Digest
			answer = formalUnresolvedAnswer(r.SnapshotHash, firstNonEmpty(result.Reason,
				"the exact checker proof was not admitted"))
			if len(result.Missing) > 0 {
				answer.MissingMeasurements = append([]string(nil), result.Missing...)
			}
			resolution.Outcome = ResolutionOutcomeHumanRequired
			resolution.Action = ResolutionActionObtainEvidence
			resolution.ReasonCodes = []string{ReasonTriageAnswerUnresolved}
			pkg.Scope, pkg.Resolution, pkg.Triage = scope, resolution, &answer
			return pkg, result, nil
		}
		scope.Boundary = DecisionBoundaryExactRecords
		scope.AffectedEntry = in.Binding.Scope.AffectedEntry
		scope.Records = []AdvisoryRecordRef{{ID: in.Binding.Material.RecordID, SHA256: in.Binding.Material.Digest}}
		pkg.ReleaseScope = in.Stage0.ReleaseScope
		pkg.Audit.AdvisoryHash = in.Binding.Material.Digest
		pkg.Audit.FalsifierHash = result.Report.Hash
		// The proof payload lives in the formal checker archive. Do not
		// duplicate the inventory in the decision or the proof report.
		pkg.FalsifierProofs = result.Report.Proofs
		answer = result.Triage
		if !result.Verified {
			resolution.Outcome = ResolutionOutcomeHumanRequired
			resolution.ReasonCodes = []string{ReasonTriageAnswerUnresolved}
		} else {
			resolution.Outcome = ResolutionOutcomeDecided
			resolution.Action = ResolutionActionClose
			resolution.Verdict = ResolutionVerdictNotExploitable
			resolution.Basis = ResolutionBasisFormal
			resolution.FormalVerificationHash = result.Verification.Hash
			resolution.FormalProofID = result.Proof.ID
			resolution.FormalProofHash = result.Verification.ProofHash
			resolution.ReasonCodes = []string{ReasonVerifiedMandatoryFalsifier}
			if r.Mode == DecisionModeShadow {
				resolution.Authority = ResolutionAuthorityShadow
				resolution.ReasonCodes = append(resolution.ReasonCodes, ReasonShadowOnly)
			} else {
				resolution.Authority = ResolutionAuthorityAgentAuto
				resolution.Authorized = !r.ClosureCapReached
				if resolution.Authorized {
					resolution.ReasonCodes = append(resolution.ReasonCodes, ReasonAutomaticResolutionAuthorized)
				} else {
					resolution.ReasonCodes = append(resolution.ReasonCodes, ReasonClosureCapReached)
				}
			}
			pkg.TechnicalAssessment.Status = TechStatusReady
		}
	}
	resolution.Scope = scope
	pkg.Scope, pkg.Resolution, pkg.Triage = scope, resolution, &answer
	return pkg, result, pkg.Validate()
}

func formalUnresolvedAnswer(snapshot, reason string) TriageAnswer {
	target := TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: snapshot}
	return TriageAnswer{Status: TriageStatusUnresolved, Basis: TriageBasisInsufficientEvidence,
		Scope:  TriageScope{Requested: target, Analyzed: target, Coverage: TriageCoverageUnverified, CoverageReason: "No exact checker measurement was admitted."},
		Reason: reason, Confidence: DecisionConfidenceLow, ConfidenceReason: "The formal evidence is incomplete.",
		MissingMeasurements: []string{reason}, StopReason: reason, Limitations: []string{reason}}
}

// WriteFormalRun publishes a deterministic run without model or source artifacts.
func (w ArtifactWriter) WriteFormalRun(ctx context.Context, out string, run FormalRun) (AgentDecisionPackage, RunArtifacts, error) {
	run.SchemaVersion = formalRunSchema
	var art RunArtifacts
	pkg, result, err := run.compose()
	if err != nil {
		return pkg, art, err
	}
	dir := w.RunDir
	if dir == "" {
		dir, err = ReserveRunDir(out, run.FindingID)
		if err != nil {
			return pkg, art, err
		}
	}
	if err := ensureAgentDecisionIdentity(dir, pkg); err != nil {
		return pkg, art, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "audit"), 0o755); err != nil {
		return pkg, art, err
	}
	art = agentRunArtifacts(dir)
	art.InputPath, art.SnapshotPath, art.AssessmentPath = "", "", ""
	art.RunID = pkg.RunID
	m := AgentManifest{SchemaVersion: AgentManifestSchemaVersion, RunID: pkg.RunID, FindingID: pkg.FindingID,
		DecisionMode: pkg.DecisionMode, SnapshotHash: pkg.Scope.SnapshotHash, Scope: pkg.Scope,
		FinalResolutionHash: hashCanonical(pkg.Resolution)}
	write := func(name, schema string, value any) (*AgentArtifactRef, error) {
		data, ref, err := agentFileFor(value, name, schema)
		if err == nil {
			err = writeFileAtomic(ctx, filepath.Join(dir, name), data)
		}
		if err != nil {
			return nil, err
		}
		m.Artifacts = append(m.Artifacts, ref)
		return &ref, nil
	}
	if m.FormalRun, err = write(formalRunFile, formalRunSchema, run); err != nil {
		return pkg, art, err
	}
	m.SnapshotDocumentHash = m.FormalRun.SHA256
	if m.Resolution, err = write(AgentResolutionFileName, FinalResolutionSchemaVersion, pkg.Resolution); err != nil {
		return pkg, art, err
	}
	if result.Proof.ID != "" {
		if m.FormalProof, err = write(formalProofFile, FalsifierVerificationSchemaVersion, result.Report); err != nil {
			return pkg, art, err
		}
		art.FalsifierPath = filepath.Join(dir, formalProofFile)
	}
	if result.Verified {
		if m.FormalVerification, err = write(formalVerificationFile, FormalNegativeVerificationSchemaVersion, result.Verification); err != nil {
			return pkg, art, err
		}
	}
	m.Hash = CanonicalAgentManifestHash(m)
	if err := m.Validate(); err != nil {
		return pkg, art, err
	}
	if err := writeJSONAtomic(ctx, filepath.Join(dir, AgentManifestFileName), m); err != nil {
		return pkg, art, err
	}
	w.RunDir = dir
	art.AgentManifestPath = filepath.Join(dir, AgentManifestFileName)
	art.AgentResolutionPath = filepath.Join(dir, AgentResolutionFileName)
	return pkg, art, w.WriteAgentDecision(ctx, out, pkg)
}

// rederiveFormalRun is shared by publication and replay; never trust the
// verdict or the proof report as an input to the recomputation.
func rederiveFormalRun(dir string, m AgentManifest, published AgentDecisionPackage) (AgentDecisionPackage, error) {
	read := func(ref *AgentArtifactRef, value any) error {
		if ref == nil {
			return errors.New("formal artifact reference is missing")
		}
		raw, err := readContainedRegularFile(dir, ref.Path)
		if err != nil {
			return err
		}
		if hashBytes(raw) != ref.SHA256 || int64(len(raw)) != ref.Size {
			return errors.New("formal artifact digest drift")
		}
		return strictAgentJSON(raw, value)
	}
	var run FormalRun
	if err := read(m.FormalRun, &run); err != nil {
		return published, err
	}
	pkg, result, err := run.compose()
	if err != nil {
		return pkg, err
	}
	if hashCanonical(pkg) != hashCanonical(published) {
		return pkg, errors.New("formal decision drift: checker evidence does not reproduce the published decision")
	}
	if err := validateAgentDecisionAgainstManifest(pkg, m); err != nil {
		return pkg, err
	}
	var resolution FinalResolution
	if err := read(m.Resolution, &resolution); err != nil {
		return pkg, err
	}
	if hashCanonical(resolution) != hashCanonical(pkg.Resolution) {
		return pkg, errors.New("formal resolution drift")
	}
	if (m.FormalProof != nil) != (result.Proof.ID != "") || (m.FormalVerification != nil) != result.Verified {
		return pkg, errors.New("formal proof or verification artifact is missing or extraneous")
	}
	if m.FormalProof != nil {
		var report FalsifierReport
		if err := read(m.FormalProof, &report); err != nil {
			return pkg, err
		}
		if hashCanonical(report) != hashCanonical(result.Report) {
			return pkg, errors.New("formal proof report drift")
		}
	}
	if m.FormalVerification != nil {
		var verification FormalNegativeVerification
		if err := read(m.FormalVerification, &verification); err != nil {
			return pkg, err
		}
		if err := verification.Validate(); err != nil {
			return pkg, err
		}
		if hashCanonical(verification) != hashCanonical(result.Verification) {
			return pkg, errors.New("formal verification drift")
		}
	}
	return pkg, nil
}

func validateFormalManifest(m AgentManifest) error {
	if m.Investigator != nil || m.Blind != nil || m.Challenge != nil || m.Reveal != nil || m.Review != nil ||
		m.Verification != nil || m.PreliminaryVerification != nil || m.RawReview != nil || m.Reviewer != (ReviewerConfig{}) || m.State.ReviewerConfigured ||
		m.Acquisition != nil || m.Recommendation != nil {
		return errors.New("formal manifest cannot carry model role artifacts")
	}
	allowed := map[string]*AgentArtifactRef{formalRunFile: m.FormalRun, AgentResolutionFileName: m.Resolution,
		formalProofFile: m.FormalProof, formalVerificationFile: m.FormalVerification}
	seen := 0
	for name, ref := range allowed {
		if ref == nil {
			continue
		}
		seen++
		if ref.Path != name {
			return fmt.Errorf("formal manifest: %s names another artifact", name)
		}
		found := false
		for _, entry := range m.Artifacts {
			if entry == *ref {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("formal manifest: %s missing from artifact index", name)
		}
	}
	if len(m.Artifacts) != seen || m.FormalRun.SHA256 != m.SnapshotDocumentHash {
		return errors.New("formal manifest contains an unrecognized artifact or a mismatched Stage 0 pin")
	}
	return nil
}

// formalPayload is archived as bytes, not RawMessage, because indenting the
// enclosing document must not alter the checked payload bytes.
func (f FormalObservation) MarshalJSON() ([]byte, error) {
	type plain FormalObservation
	p := plain(f)
	p.Payload = nil
	return json.Marshal(struct {
		*plain
		PayloadBytes []byte `json:"payload"`
	}{&p, f.Payload})
}

func (f *FormalObservation) UnmarshalJSON(raw []byte) error {
	type plain FormalObservation
	var p plain
	doc := struct {
		*plain
		PayloadBytes []byte `json:"payload"`
	}{plain: &p}
	if err := strictAgentJSON(raw, &doc); err != nil {
		return err
	}
	*f = FormalObservation(p)
	f.Payload = doc.PayloadBytes
	return f.Validate()
}

func formalPackage(p AgentDecisionPackage) bool {
	return strings.TrimSpace(p.ExecutionMode) == formalExecutionMode
}
