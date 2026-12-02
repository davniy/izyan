package triage

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	domain "github.com/davniy/izyan/internal/productb/domain"
)

// UnreachabilityRuleID names an observation capability, not an automatic proof.
const UnreachabilityRuleID = "symbol-unreachability"

// Keep the entire kernel payload: projections must not erase open scope gates.
type unreachabilityPayload struct {
	Tool         string                                 `json:"tool"`
	Status       evidencetools.ToolStatus               `json:"tool_status"`
	Completeness evidencetools.Completeness             `json:"completeness"`
	ScopeDetails *evidencetools.ScopeDetails            `json:"scope_details"`
	PayloadRef   *evidencetools.ObservationPayloadRef   `json:"payload_ref,omitempty"`
	Data         evidencetools.SymbolUnreachabilityData `json:"data"`
}

func parseUnreachabilityPayload(payload []byte) (unreachabilityPayload, bool) {
	var out unreachabilityPayload
	if err := json.Unmarshal(payload, &out); err != nil {
		return out, false
	}
	return out, true
}

func unreachabilityTargetHash(s0 Stage0Result) string {
	if s0.Investigation.ReleaseScope != nil {
		return evidencetools.TargetBuildHash(&s0.Investigation.ReleaseScope.Target)
	}
	if s0.Investigation.BuildTarget != nil {
		return evidencetools.TargetBuildHash(s0.Investigation.BuildTarget)
	}
	return evidencetools.TargetBuildHash(s0.BuildTarget)
}

// UnreachabilityObservationApproved replays full captured evidence against the
// independently acquired material build. Semantic necessity remains the mandatory
// condition source's responsibility; this never mints a Product B proof.
func UnreachabilityObservationApproved(obs RecordedObservation, s0 Stage0Result) (bool, string) {
	payload, ok := parseUnreachabilityPayload(obs.Payload)
	if !ok {
		return false, "observation payload does not parse"
	}
	return unreachabilityObservationApproved(obs, payload, s0)
}

func unreachabilityObservationApproved(obs RecordedObservation, payload unreachabilityPayload, s0 Stage0Result) (bool, string) {
	if obs.Tool != evidencetools.SymbolUnreachabilityTool {
		return false, "not a symbol-unreachability observation"
	}
	if obs.Status != ToolStatusOK || obs.Completeness != evidencetools.CompletenessComplete {
		return false, "observation is not OK/COMPLETE"
	}
	if s0.Snapshot.ContentHash == "" || obs.SnapshotHash != s0.Snapshot.ContentHash {
		return false, "observation is bound to another snapshot"
	}
	if obs.BuildContextHash == "" {
		return false, "observation carries no build context"
	}
	if payload.PayloadRef != nil || payload.ScopeDetails == nil || payload.ScopeDetails.BuildContext == nil || payload.ScopeDetails.BuildContext.EffectiveBuild == nil {
		return false, "full bound scope payload unavailable"
	}
	if payload.ScopeDetails.SnapshotHash != obs.SnapshotHash ||
		evidencetools.PinnedBuildContextHash(payload.ScopeDetails.BuildContext) != obs.BuildContextHash {
		return false, "archived scope binding mismatch"
	}
	if s0.Materials.PackageBuild == nil {
		return false, "independent material build unavailable"
	}
	build := *s0.Materials.PackageBuild
	if build.ContentHash != obs.SnapshotHash {
		return false, "inventory snapshot mismatch"
	}
	if err := payload.ScopeDetails.BuildContext.EffectiveBuild.Matches(build); err != nil {
		return false, err.Error()
	}
	if err := payload.Data.Result.ValidateComplete(build); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// validateAdmittingUnreachabilityCoverageWithStage0 rechecks the persisted
// unreachability proof against the independent Stage 0 it claims to describe.
// The standalone coverage validator proves that the payload is internally complete;
// this one proves that it was measured against the same snapshot and build
// that the decision package uses.
func validateAdmittingUnreachabilityCoverageWithStage0(c FalsifierCoverage, s0 Stage0Result) error {
	if s0.Snapshot.ContentHash == "" || c.SnapshotHash != s0.Snapshot.ContentHash {
		return fmt.Errorf("unreachability payload is bound to snapshot %q, not the decision snapshot %q", c.SnapshotHash, s0.Snapshot.ContentHash)
	}
	if c.UnreachabilityBuild == nil || s0.Materials.PackageBuild == nil ||
		hashCanonical(*c.UnreachabilityBuild) != hashCanonical(*s0.Materials.PackageBuild) {
		return fmt.Errorf("unreachability payload build does not match the independent Stage 0 build")
	}
	return validateUnreachabilityPayloads(c, s0, unreachabilityTargetHash(s0))
}

func validateAdmittingUnreachabilityCoverage(c FalsifierCoverage) error {
	s0 := Stage0Result{Snapshot: SnapshotManifest{ContentHash: c.SnapshotHash}, Materials: MaterialSet{PackageBuild: c.UnreachabilityBuild}}
	return validateUnreachabilityPayloads(c, s0, "")
}

// CheckerUnreachabilityProofInput is the exact input of one checker-owned
// unreachability certificate: the reviewed mandatory locus binding, the
// independent Stage 0 it was issued against, and this attempt's archived
// observations. RunID and Attempt name the current run/attempt explicitly so
// an observation from another run can never be selected.
type CheckerUnreachabilityProofInput struct {
	Binding      MandatoryConditionBinding
	Stage0       Stage0Result
	RunID        string
	Attempt      int
	Observations []RecordedObservation
}

// MintCheckerUnreachabilityProof derives the checker-owned
// locus_function_absent certificate from the exact reviewed mandatory
// binding and this attempt's own complete symbol-unreachability observation.
// It never creates a FalsifierProposal, a claim or an LLM-authored fact: the
// proof is bound to the archived observation and every semantic gate is run
// through the existing observation-approval and Stage 0 certificate
// validators. Any open binding, provenance or subject gate yields no proof.
func MintCheckerUnreachabilityProof(in CheckerUnreachabilityProofInput) (FalsifierProof, bool) {
	if err := ValidateMandatoryConditionBinding(in.Binding); err != nil {
		return FalsifierProof{}, false
	}
	binding := in.Binding
	// Target, profile and affected entry are part of the exact reviewed
	// locus. The binding validator checks their internal consistency; they
	// must also be present before any certificate can name this condition.
	if strings.TrimSpace(binding.Scope.AffectedEntry) == "" ||
		strings.TrimSpace(binding.Scope.TargetIdentity) == "" ||
		strings.TrimSpace(binding.Scope.ProfileDigest) == "" {
		return FalsifierProof{}, false
	}
	// The binding and the independent Stage 0 must describe the same
	// finding, snapshot, measured build, target and profile. A binding
	// carried in from another run cannot mint a proof for this one.
	snapshotHash := in.Stage0.Snapshot.ContentHash
	if snapshotHash == "" || binding.Scope.SnapshotHash != snapshotHash {
		return FalsifierProof{}, false
	}
	if measured := in.Stage0.Materials.PrerequisiteBuildHash(snapshotHash); measured == "" ||
		measured != binding.Scope.MeasuredBuildHash {
		return FalsifierProof{}, false
	}
	target := RequestedRequirementTarget(in.Stage0)
	if target == nil || hashCanonical(*target) != binding.Scope.TargetIdentity {
		return FalsifierProof{}, false
	}
	if profileDigestOf(in.Stage0.Investigation.Profile) != binding.Scope.ProfileDigest {
		return FalsifierProof{}, false
	}
	targetHash := unreachabilityTargetHash(in.Stage0)
	if targetHash == "" || targetHash != binding.Scope.EffectiveBuildHash {
		return FalsifierProof{}, false
	}
	findingMatched := false
	for _, findingID := range []string{in.Stage0.Snapshot.FindingID, in.Stage0.Input.Finding.FindingID} {
		if findingID != "" && binding.Scope.FindingID == findingID {
			findingMatched = true
			break
		}
	}
	if !findingMatched {
		return FalsifierProof{}, false
	}
	if requirementBinding := in.Stage0.Investigation.RequirementBinding; requirementBinding != nil {
		if binding.Scope.RequirementBindingHash != requirementBinding.Hash ||
			binding.Scope.AdvisoryDigest != requirementBinding.PrimaryAdvisoryDigest {
			return FalsifierProof{}, false
		}
	}
	if advisoryDigest := strings.TrimPrefix(strings.TrimSpace(in.Stage0.Advisory.SHA256), "sha256:"); advisoryDigest != "" &&
		advisoryDigest != binding.Scope.AdvisoryDigest {
		return FalsifierProof{}, false
	}
	if strings.TrimSpace(in.RunID) == "" || in.Attempt <= 0 {
		return FalsifierProof{}, false
	}
	expected := []FalsifierSubject{{
		Package: strings.TrimSpace(binding.Locus.Package),
		Symbol:  strings.TrimSpace(binding.Locus.Symbol),
	}}
	if expected[0].Package == "" || expected[0].Symbol == "" {
		return FalsifierProof{}, false
	}
	// Select only this run/attempt's own symbol-unreachability observations
	// that the existing approval path admits over the exact binding locus.
	// Any other observation — foreign run, foreign attempt, a different
	// symbol, another tool, a partial or erroneous check — is not evidence
	// for this condition. More than one admitting observation over the same
	// locus is ambiguous and stays unresolved.
	var selected RecordedObservation
	found := 0
	for _, obs := range in.Observations {
		if obs.Tool != evidencetools.SymbolUnreachabilityTool ||
			obs.RunID != in.RunID || obs.Attempt != in.Attempt {
			continue
		}
		if approved, _ := UnreachabilityObservationApproved(obs, in.Stage0); !approved {
			continue
		}
		payload, ok := parseUnreachabilityPayload(obs.Payload)
		if !ok {
			continue
		}
		checked := make([]FalsifierSubject, 0, len(payload.Data.Result.Subjects))
		for _, subject := range payload.Data.Result.Subjects {
			checked = append(checked, FalsifierSubject{Package: subject.Package, Symbol: subject.Symbol})
		}
		if !sameSubjects(expected, checked) {
			continue
		}
		selected = obs
		found++
	}
	if found != 1 || strings.TrimSpace(selected.ID) == "" || len(selected.Payload) == 0 {
		return FalsifierProof{}, false
	}
	// The cited evidence id must resolve to exactly one archived payload,
	// and any recorded content digest must describe those bytes.
	ids := 0
	for _, obs := range in.Observations {
		if obs.ID == selected.ID {
			ids++
		}
	}
	if ids != 1 {
		return FalsifierProof{}, false
	}
	if selected.DataSHA256 != "" && hashBytes(selected.Payload) != selected.DataSHA256 {
		return FalsifierProof{}, false
	}

	claimID := ""
	if binding.Claim != nil {
		claimID = binding.Claim.ClaimID
	}
	ruleID, ruleVersion := MandatoryLocusConditionRuleID, MandatoryLocusConditionRuleVersion
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(ruleVersion) == "" {
		return FalsifierProof{}, false
	}
	coverage := coverageFor([]RecordedObservation{selected}, expected,
		coverageToolFor(FalsifierLocusFunctionAbsent), true)
	deadness := cloneDefectSemanticsContract(binding.DefectSemantics)
	coverage.DeadnessContract = &deadness
	reason := fmt.Sprintf(
		"checker-minted mandatory locus proof: the reviewed condition %s requires %s.%s, absent from the complete symbol-unreachability observation %s",
		binding.ConditionID, expected[0].Package, expected[0].Symbol, selected.ID)
	proof := FalsifierProof{
		ID: checkerUnreachabilityProofID(binding, coverage, selected.ID),
		// ProposalID and ClaimID stay empty unless the binding itself supplies
		// a sealed claim: the certificate is not a model proposal.
		ProposalID:   "",
		ClaimID:      claimID,
		ConditionID:  binding.ConditionID,
		Kind:         FalsifierLocusFunctionAbsent,
		Status:       FalsifierVerified,
		Basis:        BasisCheckerVerified,
		Mandatory:    true,
		RuleID:       ruleID,
		RuleVersion:  ruleVersion,
		Falsifier:    string(FalsifierLocusFunctionAbsent),
		EvidenceRefs: []string{selected.ID},
		Coverage:     coverage,
		Reason:       reason,
		History: []FalsifierTransition{{
			From: FalsifierUnknown, To: FalsifierVerified, Reason: reason,
			RuleID: ruleID, RuleVersion: ruleVersion, SnapshotHash: snapshotHash,
		}},
	}
	// Re-run the complete certificate contract against the same Stage 0. Any
	// violation — capability coverage, subject set, evidence, provenance —
	// means no proof is added and the condition stays unresolved.
	if len(ValidateProofCertificateWithStage0(proof, nil, in.Stage0)) > 0 {
		return FalsifierProof{}, false
	}
	return proof, true
}

// checkerUnreachabilityProofID is the deterministic certificate identity:
// the reviewed condition, the snapshot/measured-build identity and the one
// archived observation it cites. Replay of the same artifacts reproduces it
// byte-for-byte.
func checkerUnreachabilityProofID(binding MandatoryConditionBinding, coverage FalsifierCoverage, observationID string) string {
	return "proof-checker-" + hashCanonical(struct {
		ConditionID      string `json:"condition_id"`
		SnapshotHash     string `json:"snapshot_hash"`
		BuildContextHash string `json:"build_context_hash"`
		ObservationID    string `json:"observation_id"`
	}{
		ConditionID:      binding.ConditionID,
		SnapshotHash:     coverage.SnapshotHash,
		BuildContextHash: coverage.BuildContextHash,
		ObservationID:    observationID,
	})
}

func validateUnreachabilityPayloads(c FalsifierCoverage, s0 Stage0Result, targetHash string) error {
	if c.Completeness != string(evidencetools.CompletenessComplete) || c.UnreachabilityBuild == nil || len(c.UnreachabilityPayloads) == 0 {
		return fmt.Errorf("complete captured unreachability payload/build missing")
	}
	var checked []FalsifierSubject
	var dead []domain.SymbolRef
	for _, raw := range c.UnreachabilityPayloads {
		payload, ok := parseUnreachabilityPayload(raw)
		if !ok || payload.ScopeDetails == nil || payload.ScopeDetails.BuildContext == nil || payload.ScopeDetails.BuildContext.EffectiveBuild == nil {
			return fmt.Errorf("full bound unreachability scope payload unavailable")
		}
		build := payload.ScopeDetails.BuildContext
		archivedHash := evidencetools.PinnedBuildContextHash(build)
		measuredHash := hashCanonical(*build.EffectiveBuild)
		if targetHash != "" {
			if build.TargetHash != targetHash || c.BuildContextHash != measuredHash ||
				measuredHash != s0.Materials.PrerequisiteBuildHash(c.SnapshotHash) {
				return fmt.Errorf("captured target or measured build does not match its Stage 0 binding")
			}
		} else if c.BuildContextHash != measuredHash && c.BuildContextHash != archivedHash {
			// Historical coverages used the archived scope digest.
			return fmt.Errorf("coverage build does not match the captured build")
		}
		rec := RecordedObservation{
			Tool: payload.Tool, Status: string(payload.Status), Completeness: payload.Completeness,
			SnapshotHash: c.SnapshotHash, BuildContextHash: archivedHash, Payload: raw,
		}
		if ok, why := unreachabilityObservationApproved(rec, payload, s0); !ok {
			return fmt.Errorf("persisted unreachability: %s", why)
		}
		for _, subject := range payload.Data.Result.Subjects {
			checked = append(checked, FalsifierSubject{Package: subject.Package, Symbol: subject.Symbol})
			dead = append(dead, domain.SymbolRef{Package: subject.Package, Symbol: subject.Symbol})
		}
	}
	if !sameSubjects(c.ExpectedSubjects, checked) || !sameSubjects(c.ExpectedSubjects, c.CheckedSubjects) {
		return fmt.Errorf("captured subjects do not exactly cover the mandatory locus")
	}
	if _, err := domain.RequireDeadnessPremise(c.DeadnessContract, dead); err != nil {
		return err
	}
	return nil
}
