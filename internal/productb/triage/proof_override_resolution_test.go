package triage

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
)

const resolverProofOverrideClaimID = "c1"

// resolverProofOverrideKernelRoot is the production kernel fixture used to
// mint the positive certificate.
func resolverProofOverrideKernelRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "unreachability-session"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// resolverProofOverridePairAt mints a real checker-verified,
// proposal-bound mandatory locus-function-absent certificate through the
// production verifier and kernel fixture at root. The observation's
// build-context identity is pinned to the canonical Stage 0 package-build
// hash so the certificate, the independent Stage 0 and the resolution all
// name the same build. The proof keeps its proposal identity: the sealed
// investigator's proposal index is the only binding source.
func resolverProofOverridePairAt(t *testing.T, root string) ProofOverrideInput {
	t.Helper()
	return resolverProofOverridePairWithRuleAt(t, root, "rule-1", "v1")
}

// resolverProofOverridePairWithRuleAt is resolverProofOverridePairAt with an
// explicit trusted mandatory-condition rule identity. Production callers mint
// certificates under the configured source's rule id/version, never under an
// identity read from the certificate.
func resolverProofOverridePairWithRuleAt(t *testing.T, root, ruleID, ruleVersion string) ProofOverrideInput {
	t.Helper()
	session, err := evidencetools.NewSession(evidencetools.SessionConfig{
		SnapshotRoot: root, Audit: evidencetools.NopAudit{}, GOOS: "darwin", GOARCH: "arm64",
	})
	if err != nil {
		t.Fatalf("unreachability session: %v", err)
	}
	obs := kernelObservation(t, session, unreachArgs(t))
	s0 := stage0ForKernel(obs, session)
	if s0.Materials.PackageBuild == nil {
		t.Fatal("kernel fixture has no independent Stage 0 package build")
	}
	buildHash := hashCanonical(*s0.Materials.PackageBuild)
	resolverProofOverridePinBuild(t, &obs, buildHash)
	subjects := unreachSubjects()
	src := sourceFixture()
	src.condition.RuleID = ruleID
	src.condition.RuleVersion = ruleVersion
	src.condition.Kind = FalsifierLocusFunctionAbsent
	src.condition.ExpectedSubjects = append([]FalsifierSubject(nil), subjects...)
	src.condition.SnapshotHash = obs.SnapshotHash
	src.condition.BuildContextHash = buildHash
	src.condition.DefectSemantics = &canonicaldomain.DefectSemanticsContract{
		Mode:     canonicaldomain.DefectSemanticsDefectiveCheck,
		RecordID: "CVE-2099-0001",
		Check:    canonicaldomain.SymbolRef{Package: subjects[0].Package, Symbol: subjects[0].Symbol},
	}
	vin, _ := verifierFixture(FalsifierLocusFunctionAbsent, src)
	vin.Stage0 = s0
	vin.Observations = []RecordedObservation{obs}
	vin.Proposals[0].ClaimID = resolverProofOverrideClaimID
	vin.Proposals[0].EvidenceRefs = []string{obs.ID}
	vin.Proposals[0].Subjects = append([]FalsifierSubject(nil), subjects...)
	vin.Assessment.Claims[0].ID = resolverProofOverrideClaimID
	vin.Assessment.Claims[0].EvidenceRefs = []string{obs.ID}
	vin.FactValidation.References = []ReferenceCheck{{
		EvidenceID: obs.ID, Status: FactValid, SnapshotHash: obs.SnapshotHash,
	}}
	proof := runProof(t, vin, src)
	if proof.Status != FalsifierVerified || proof.Basis != BasisCheckerVerified || !proof.Mandatory {
		t.Fatalf("proof override fixture did not mint a verified mandatory certificate: %+v", proof)
	}
	override := ProofOverrideInput{
		Proof:       proof,
		Stage0:      s0,
		RuleID:      src.condition.RuleID,
		RuleVersion: src.condition.RuleVersion,
		RuleSetHash: src.RuleSetHash(),
	}
	if proof.ID != proof.ProposalID || proof.ClaimID != resolverProofOverrideClaimID || proof.Coverage.BuildContextHash != buildHash {
		t.Fatalf("proof fixture is not proposal-bound to the current claim/build: id=%q proposal=%q claim=%q build=%q want=%q",
			proof.ID, proof.ProposalID, proof.ClaimID, proof.Coverage.BuildContextHash, buildHash)
	}
	proposal := resolverProofOverrideProposalFor(proof)
	if violations := ValidateProofCertificateWithStage0(proof, map[string]FalsifierProposal{proposal.ID: proposal}, s0); len(violations) != 0 {
		t.Fatalf("proof override fixture certificate is invalid: %+v", violations)
	}
	return override
}

// resolverProofOverrideProposalFor reconstructs the sealed investigator
// proposal the production verifier answered. Tests use it only to supply the
// proposal index; production never derives a proposal from a certificate.
func resolverProofOverrideProposalFor(proof FalsifierProof) FalsifierProposal {
	return FalsifierProposal{
		ID:           proof.ProposalID,
		ClaimID:      proof.ClaimID,
		ConditionID:  proof.ConditionID,
		Kind:         proof.Kind,
		Subjects:     append([]FalsifierSubject(nil), proof.Coverage.ExpectedSubjects...),
		EvidenceRefs: append([]string(nil), proof.EvidenceRefs...),
	}
}

func resolverProofOverrideProposalIndex(proof FalsifierProof) map[string]FalsifierProposal {
	proposal := resolverProofOverrideProposalFor(proof)
	return map[string]FalsifierProposal{proposal.ID: proposal}
}

// resolverProofOverrideDeclareProposalEvidence makes the sealed investigator
// cite the recorded observations its proposal named. The ingress requires a
// canonical det:<observation-id> locator on every proposal evidence ref.
func resolverProofOverrideDeclareProposalEvidence(a *AgentAssessment, proposal FalsifierProposal) {
	declared := make(map[string]bool, len(a.Evidence))
	for _, ev := range a.Evidence {
		declared[ev.ID] = true
	}
	for _, ref := range proposal.EvidenceRefs {
		if declared[ref] {
			continue
		}
		a.Evidence = append(a.Evidence, EvidenceRef{
			ID: ref, Kind: "tool_observation", Locator: "det:" + ref,
			Quote: "recorded deterministic observation",
		})
		declared[ref] = true
	}
}

// resolverProofOverridePinBuild pins the observation's recorded build-context
// identity to the canonical package-build hash. The kernel still validates the
// payload's effective build against Stage 0; only the pinned identity is
// changed so the certificate, Stage 0 and resolution share one build hash.
func resolverProofOverridePinBuild(t *testing.T, obs *RecordedObservation, buildHash string) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(obs.Payload, &payload); err != nil {
		t.Fatalf("observation payload does not parse: %v", err)
	}
	scope, ok := payload["scope_details"].(map[string]any)
	if !ok {
		t.Fatal("observation payload has no scope_details object")
	}
	build, ok := scope["build_context"].(map[string]any)
	if !ok {
		t.Fatal("observation payload has no build_context object")
	}
	build["target_hash"] = buildHash
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("observation payload does not encode: %v", err)
	}
	obs.Payload = raw
	obs.BuildContextHash = buildHash
}

// resolverProofOverrideInput binds the certificate pair to the frozen
// resolution: the same finding, pinned snapshot, build identity and decisive
// claim, plus the investigator's mandatory-condition request when one exists.
func resolverProofOverrideInput(t *testing.T, override ProofOverrideInput) ResolutionInput {
	t.Helper()
	in := resolutionTestInput(t)
	override.Stage0.Snapshot.FindingID = in.FindingID
	override.Stage0.Input.Finding.FindingID = in.FindingID
	in.Scope.SnapshotHash = override.Stage0.Snapshot.ContentHash
	in.BuildContext = override.Proof.Coverage.BuildContextHash
	in.ProofOverride = &override
	proposal := resolverProofOverrideProposalFor(override.Proof)
	resolverProofOverrideDeclareProposalEvidence(&in.Investigator, proposal)
	in.Investigator.FalsifierProposals = []FalsifierProposal{proposal}
	resolutionTestRebind(&in, ClaimCheckUnverified)
	answer := v7ResolutionAnswer(in, TriageEvidenceSupported)
	in.Triage = &answer
	return in
}

func resolverProofOverrideFixture(t *testing.T) ResolutionInput {
	t.Helper()
	return resolverProofOverrideInput(t, resolverProofOverridePairAt(t, resolverProofOverrideKernelRoot(t)))
}

// resolverProofOverrideDisagreementInput is the exact intended scenario:
// the investigator has a HIGH-confidence negative, the blind reviewer
// dissents, and the reviewer rejects with the opposite verdict. All three
// blockers are reviewer-pairing consequences, so the proof may replace them.
func resolverProofOverrideDisagreementInput(t *testing.T) ResolutionInput {
	t.Helper()
	in := resolverProofOverrideFixture(t)
	in.BlindAssessment.Verdict = VerdictExploitable
	in.Review.Decision = AdversarialReviewDisagree
	in.Review.Verdict = VerdictExploitable
	resolutionTestRebind(&in, ClaimCheckUnverified)
	return in
}

// resolverProofOverrideForeignPair mints a second valid certificate pair from
// a copied snapshot tree with one extra file. Its certificate and Stage 0 are
// internally valid, but they name another snapshot/build.
func resolverProofOverrideForeignPair(t *testing.T) ProofOverrideInput {
	t.Helper()
	dst := t.TempDir()
	resolverProofOverrideCopyTree(t, resolverProofOverrideKernelRoot(t), dst)
	if err := os.WriteFile(filepath.Join(dst, "foreign-snapshot.txt"), []byte("foreign unreachability snapshot variant"), 0o644); err != nil {
		t.Fatal(err)
	}
	return resolverProofOverridePairAt(t, dst)
}

func resolverProofOverrideCopyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copy kernel fixture: %v", err)
	}
}

func requireResolutionLacks(t *testing.T, r FinalResolution, code string) {
	t.Helper()
	for _, got := range r.ReasonCodes {
		if got == code {
			t.Fatalf("resolution reason codes %v unexpectedly contain %q", r.ReasonCodes, code)
		}
	}
}

func requireProofOverrideDecision(t *testing.T, r FinalResolution, authority ResolutionAuthority, authorized bool) {
	t.Helper()
	requireResolutionValid(t, r)
	if r.Outcome != ResolutionOutcomeDecided ||
		r.Verdict != ResolutionVerdictNotExploitable ||
		r.Action != ResolutionActionClose {
		t.Fatalf("override outcome/verdict/action = %s/%s/%s, want DECIDED/NOT_EXPLOITABLE/CLOSE", r.Outcome, r.Verdict, r.Action)
	}
	if r.Authority != authority || r.Authorized != authorized {
		t.Fatalf("override authority/authorized = %s/%t, want %s/%t", r.Authority, r.Authorized, authority, authorized)
	}
	requireResolutionContains(t, r, ReasonVerifiedMandatoryFalsifier)
	requireResolutionContains(t, r, ReasonProofOverridesDisagreement)
	requireResolutionLacks(t, r, ReasonAgentsAgree)
	requireResolutionLacks(t, r, ReasonReviewerAccepted)
	requireResolutionLacks(t, r, ReasonHighConfidence)
	requireResolutionLacks(t, r, ReasonEvidenceBoundDisconfirmation)
}

func requireNoProofOverride(t *testing.T, r FinalResolution) {
	t.Helper()
	if r.Outcome == ResolutionOutcomeDecided || r.Authorized || r.Verdict != "" {
		t.Fatalf("invalid/blocked override still decided: %+v", r)
	}
	requireResolutionLacks(t, r, ReasonVerifiedMandatoryFalsifier)
	requireResolutionLacks(t, r, ReasonProofOverridesDisagreement)
}

func TestProofOverrideResolution(t *testing.T) {
	t.Run("verified mandatory falsifier overrides reviewer disagreement", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityAgentAuto, true)
		requireResolutionContains(t, got, ReasonAutomaticResolutionAuthorized)
		requireResolutionLacks(t, got, ReasonBlindDisagreement)
		requireResolutionLacks(t, got, ReasonReviewerNotAccept)
		requireResolutionLacks(t, got, ReasonReviewerVerdictMismatch)

		// The three model opinions stay visible in the audit trail even though
		// the proof, not the pairing, carries the decision.
		joined := strings.Join(got.ResidualRisks, "\n")
		for _, want := range []string{
			"investigator verdict NOT_EXPLOITABLE",
			"blind verdict EXPLOITABLE",
			"reviewer decision DISAGREE",
			"checker-minted mandatory falsifier",
			"rule rule-1@v1",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("override residuals %q do not preserve %q", got.ResidualRisks, want)
			}
		}
		for _, hash := range []string{
			got.InvestigatorAssessmentHash,
			got.BlindAssessmentHash,
			got.AdversarialReviewHash,
			got.VerificationReportHash,
		} {
			if strings.TrimSpace(hash) == "" {
				t.Fatal("override decision carries an empty artifact hash")
			}
		}
	})

	t.Run("shadow computes the override without authorization", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Mode = DecisionModeShadow
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityShadow, false)
		requireResolutionContains(t, got, ReasonShadowOnly)
		requireResolutionLacks(t, got, ReasonAutomaticResolutionAuthorized)
	})

	t.Run("closure cap withholds dispatch but keeps the override decision", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.ClosureCapReached = true
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityAgentAuto, false)
		requireResolutionContains(t, got, ReasonClosureCapReached)
		requireResolutionLacks(t, got, ReasonAutomaticResolutionAuthorized)
	})

	t.Run("reviewer not accept alone is overridden", func(t *testing.T) {
		in := resolverProofOverrideFixture(t)
		in.Review.Decision = AdversarialReviewDisagree
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityAgentAuto, true)
	})

	t.Run("blind disagreement alone is overridden", func(t *testing.T) {
		in := resolverProofOverrideFixture(t)
		in.BlindAssessment.Verdict = VerdictExploitable
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityAgentAuto, true)
	})

	t.Run("KEEP_OPEN investigator proposal is overridden to CLOSE", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Investigator.ProposedAction.Kind = HumanActionKeepOpen
		resolutionTestRebind(&in, ClaimCheckUnverified)
		wantInvestigatorHash := CanonicalAgentAssessmentHash(in.Investigator)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireProofOverrideDecision(t, got, ResolutionAuthorityAgentAuto, true)
		if got.InvestigatorAssessmentHash != wantInvestigatorHash {
			t.Fatalf("override did not preserve the modified investigator assessment hash")
		}
		if in.Investigator.ProposedAction.Kind != HumanActionKeepOpen {
			t.Fatal("resolver mutated the investigator proposal")
		}
	})

	t.Run("proposal-less checker proof without the exact binding stays human required", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.ProofOverride.Proof.ProposalID = ""
		in.Investigator.FalsifierProposals = nil
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("claimless checker proof without the exact binding stays human required", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.ProofOverride.Proof.ProposalID = ""
		in.ProofOverride.Proof.ClaimID = ""
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("foreign valid proof from another snapshot/build does not close", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		foreign := resolverProofOverrideForeignPair(t)
		foreign.Stage0.Snapshot.FindingID = in.FindingID
		foreign.Stage0.Input.Finding.FindingID = in.FindingID
		if violations := ValidateProofCertificateWithStage0(foreign.Proof, resolverProofOverrideProposalIndex(foreign.Proof), foreign.Stage0); len(violations) != 0 {
			t.Fatalf("foreign control must be a valid certificate: %+v", violations)
		}
		if foreign.Stage0.Snapshot.ContentHash == in.Scope.SnapshotHash {
			t.Fatal("foreign control must name another snapshot")
		}
		in.ProofOverride = &foreign
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("foreign build-context identity does not close", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		override := *in.ProofOverride
		foreignBuild := hashCanonical("foreign proof-override build context")
		override.Proof.Coverage.BuildContextHash = foreignBuild
		override.Proof.Coverage.UnreachabilityPayloads = append([]json.RawMessage(nil), override.Proof.Coverage.UnreachabilityPayloads...)
		for i, raw := range override.Proof.Coverage.UnreachabilityPayloads {
			var payload map[string]any
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatal(err)
			}
			scope, ok := payload["scope_details"].(map[string]any)
			if !ok {
				t.Fatal("payload has no scope_details")
			}
			build, ok := scope["build_context"].(map[string]any)
			if !ok {
				t.Fatal("payload has no build_context")
			}
			build["target_hash"] = foreignBuild
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			override.Proof.Coverage.UnreachabilityPayloads[i] = encoded
		}
		if violations := ValidateProofCertificateWithStage0(override.Proof, resolverProofOverrideProposalIndex(override.Proof), override.Stage0); len(violations) != 0 {
			t.Fatalf("foreign build-context control must stay certificate-valid: %+v", violations)
		}
		in.ProofOverride = &override
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("valid proof from another finding on the same snapshot/build does not close", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		foreign := *in.ProofOverride
		foreign.Stage0.Snapshot.FindingID = "other-finding"
		foreign.Stage0.Input.Finding.FindingID = "other-finding"
		if violations := ValidateProofCertificateWithStage0(foreign.Proof, resolverProofOverrideProposalIndex(foreign.Proof), foreign.Stage0); len(violations) != 0 {
			t.Fatalf("foreign finding control must stay certificate-valid: %+v", violations)
		}
		in.ProofOverride = &foreign
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("foreign rule identity never closes", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*ProofOverrideInput)
		}{
			{name: "arbitrary nonblank rule id", mutate: func(o *ProofOverrideInput) { o.RuleID = "arbitrary-rule" }},
			{name: "changed rule version", mutate: func(o *ProofOverrideInput) { o.RuleVersion = "v2" }},
			{name: "empty expected rule id", mutate: func(o *ProofOverrideInput) { o.RuleID = "" }},
			{name: "empty expected rule version", mutate: func(o *ProofOverrideInput) { o.RuleVersion = "" }},
			{name: "proof rule id changed", mutate: func(o *ProofOverrideInput) { o.Proof.RuleID = "foreign-rule" }},
			{name: "proof rule version changed", mutate: func(o *ProofOverrideInput) { o.Proof.RuleVersion = "v2" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := resolverProofOverrideDisagreementInput(t)
				tc.mutate(in.ProofOverride)
				got, err := ResolveAgentDecision(in)
				if err != nil {
					t.Fatalf("ResolveAgentDecision: %v", err)
				}
				requireNoProofOverride(t, got)
				if got.Outcome != ResolutionOutcomeHumanRequired {
					t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
				}
			})
		}
	})

	t.Run("foreign condition or subject does not close", func(t *testing.T) {
		t.Run("condition differs from the current proposal", func(t *testing.T) {
			in := resolverProofOverrideDisagreementInput(t)
			in.ProofOverride.Proof.ConditionID = "cond-foreign"
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("ResolveAgentDecision: %v", err)
			}
			requireNoProofOverride(t, got)
			if got.Outcome != ResolutionOutcomeHumanRequired {
				t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
			}
		})
		t.Run("subjects differ from the current proposal", func(t *testing.T) {
			in := resolverProofOverrideDisagreementInput(t)
			in.Investigator.FalsifierProposals[0].Subjects = []FalsifierSubject{{Package: "example.org/other", Symbol: "Foreign"}}
			resolutionTestRebind(&in, ClaimCheckUnverified)
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("ResolveAgentDecision: %v", err)
			}
			requireNoProofOverride(t, got)
			if got.Outcome != ResolutionOutcomeHumanRequired {
				t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
			}
		})
		t.Run("claim is outside the decisive closure", func(t *testing.T) {
			in := resolverProofOverrideDisagreementInput(t)
			in.ProofOverride.Proof.ClaimID = "not-decisive"
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("ResolveAgentDecision: %v", err)
			}
			requireNoProofOverride(t, got)
			if got.Outcome != ResolutionOutcomeHumanRequired {
				t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
			}
		})
	})

	t.Run("swapped proposal ids reject", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*ResolutionInput)
		}{
			{name: "proof id differs from proposal id", mutate: func(in *ResolutionInput) { in.ProofOverride.Proof.ID = "fp-swapped" }},
			{name: "proof names another proposal id", mutate: func(in *ResolutionInput) { in.ProofOverride.Proof.ProposalID = "fp-swapped" }},
			{name: "sealed proposal id changed", mutate: func(in *ResolutionInput) { in.Investigator.FalsifierProposals[0].ID = "fp-swapped" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := resolverProofOverrideDisagreementInput(t)
				tc.mutate(&in)
				resolutionTestRebind(&in, ClaimCheckUnverified)
				got, err := ResolveAgentDecision(in)
				if err != nil {
					t.Fatalf("ResolveAgentDecision: %v", err)
				}
				requireNoProofOverride(t, got)
				if got.Outcome != ResolutionOutcomeHumanRequired {
					t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
				}
			})
		}
	})

	t.Run("partial or foreign payload rejects", func(t *testing.T) {
		t.Run("partial coverage", func(t *testing.T) {
			in := resolverProofOverrideDisagreementInput(t)
			in.ProofOverride.Proof.Coverage.Completeness = "PARTIAL"
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("ResolveAgentDecision: %v", err)
			}
			requireNoProofOverride(t, got)
			if got.Outcome != ResolutionOutcomeHumanRequired {
				t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
			}
		})
		t.Run("foreign kernel payload", func(t *testing.T) {
			in := resolverProofOverrideDisagreementInput(t)
			foreign := resolverProofOverrideForeignPair(t)
			in.ProofOverride.Proof.Coverage.UnreachabilityPayloads =
				append([]json.RawMessage(nil), foreign.Proof.Coverage.UnreachabilityPayloads...)
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("ResolveAgentDecision: %v", err)
			}
			requireNoProofOverride(t, got)
			if got.Outcome != ResolutionOutcomeHumanRequired {
				t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
			}
		})
	})

	t.Run("triage answer must name the resolved snapshot", func(t *testing.T) {
		for _, field := range []string{"requested", "analyzed"} {
			t.Run(field, func(t *testing.T) {
				in := resolverProofOverrideDisagreementInput(t)
				if field == "requested" {
					in.Triage.Scope.Requested.SnapshotHash = "foreign-requested-snapshot"
				} else {
					in.Triage.Scope.Analyzed.SnapshotHash = "foreign-analyzed-snapshot"
				}
				got, err := ResolveAgentDecision(in)
				if err != nil {
					t.Fatalf("ResolveAgentDecision: %v", err)
				}
				requireNoProofOverride(t, got)
				if got.Outcome != ResolutionOutcomeHumanRequired {
					t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
				}
			})
		}
	})

	t.Run("without a proof override the reviewer pairing still abstains", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.ProofOverride = nil
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonBlindDisagreement)
		requireResolutionContains(t, got, ReasonReviewerNotAccept)
	})

	t.Run("invalid certificates never enable the override", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*ProofOverrideInput)
		}{
			{name: "not verified", mutate: func(o *ProofOverrideInput) { o.Proof.Status = FalsifierUnknown }},
			{name: "llm basis", mutate: func(o *ProofOverrideInput) { o.Proof.Basis = BasisLLMProposed }},
			{name: "not mandatory", mutate: func(o *ProofOverrideInput) { o.Proof.Mandatory = false }},
			{name: "wrong kind", mutate: func(o *ProofOverrideInput) { o.Proof.Kind = FalsifierCodeAbsent }},
			{name: "missing rule identity", mutate: func(o *ProofOverrideInput) { o.Proof.RuleID = "" }},
			{name: "proposal bound without a matching proposal", mutate: func(o *ProofOverrideInput) { o.Proof.ProposalID = "fp-missing" }},
			{name: "foreign stage zero", mutate: func(o *ProofOverrideInput) { o.Stage0.Snapshot.ContentHash = "foreign-snapshot" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := resolverProofOverrideDisagreementInput(t)
				tc.mutate(in.ProofOverride)
				got, err := ResolveAgentDecision(in)
				if err != nil {
					t.Fatalf("ResolveAgentDecision: %v", err)
				}
				requireNoProofOverride(t, got)
				if got.Outcome != ResolutionOutcomeHumanRequired {
					t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
				}
			})
		}
	})

	t.Run("material uncertainty still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Investigator.Confidence.MaterialUncertainties = []string{"a generated binding may add an entrypoint"}
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonMaterialUncertainty)
	})

	t.Run("reviewer residual counterexample still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		// Keep the successful decisive-claim attempt: the residual challenge,
		// not a missing disconfirmation, is the only non-pairing blocker.
		in.Review.DisconfirmationAttempts = append(in.Review.DisconfirmationAttempts, DisconfirmationAttempt{
			ClaimID:     resolverProofOverrideClaimID,
			Method:      DisconfirmationTargetedToolCall,
			Description: "searched for an alternative dispatch path into the affected locus",
			ToolCallID:  "review-call-2",
			Outcome:     DisconfirmationCounterexampleFound,
		})
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonResidualCounterexample)
		requireResolutionLacks(t, got, ReasonDisconfirmationMissing)
		requireResolutionLacks(t, got, ReasonMaterialUncertainty)
		requireResolutionLacks(t, got, ReasonUnresolvedPremise)
		requireResolutionLacks(t, got, ReasonConcreteContradiction)
	})

	t.Run("reviewer remaining uncertainty still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Review.RemainingUncertainties = []string{"the generated binding set was not fully enumerated"}
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonMaterialUncertainty)
	})

	t.Run("unresolved premise still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.UnresolvedPremises = []string{"the deployment configuration is unknown"}
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonUnresolvedPremise)
	})

	t.Run("unresolved counterargument still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Investigator.Counterarguments = []Counterargument{{
			ID:        "ca-1",
			Statement: "an alternative dispatch path may reach the affected implementation",
		}}
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonUnresolvedCounterargument)
	})

	t.Run("reviewer low confidence is not a pairing consequence", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Review.Confidence.Level = DecisionConfidenceMedium
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonReviewerConfidence)
	})

	t.Run("blind low confidence is not a pairing consequence", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.BlindAssessment.Confidence.Level = DecisionConfidenceMedium
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonBlindConfidence)
	})

	t.Run("technical failure remains failed", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.TechnicalFailureReason = "provider refused the final response"
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s, want FAILED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTechnicalFailure)
	})

	t.Run("input unavailable remains unavailable", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.InputUnavailableReason = "the exact source snapshot is missing"
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeInputUnavailable {
			t.Fatalf("outcome = %s, want INPUT_UNAVAILABLE", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonInputUnavailable)
	})

	t.Run("artifact persistence failure remains failed", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.ArtifactsPersisted = false
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s, want FAILED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonArtifactsNotPersisted)
	})

	t.Run("evidence integrity failure remains failed", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.EvidenceIntegrityValid = false
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s, want FAILED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonEvidenceIntegrityInvalid)
	})

	t.Run("triage unresolved does not override", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Triage.Status = TriageStatusUnresolved
		in.Triage.Exploitability = ""
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTriageAnswerUnresolved)
	})

	t.Run("triage not covered does not override", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Triage.Scope.Coverage = TriageCoverageNotCovered
		in.Triage.Scope.CoverageReason = "the deployment target was not analyzed"
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTargetCoverageUnverified)
	})

	t.Run("triage inferred does not override", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Triage.EvidenceClass = TriageEvidenceInferred
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTriageEvidenceInferred)
	})

	t.Run("concrete contradiction still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		resolutionTestRebind(&in, ClaimCheckContradicted)
		if !in.Verification.HasConcreteContradiction() {
			t.Fatal("fixture must retain a concrete contradiction")
		}
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonConcreteContradiction)
	})

	t.Run("triage verdict mismatch still blocks", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Triage.Exploitability = ExploitabilityExploitable
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTriageVerdictMismatch)
	})

	t.Run("missing triage answer does not override", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Triage = nil
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
	})

	t.Run("invalid decisive evidence remains input-unavailable", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		resolutionTestRebind(&in, ClaimCheckInvalid)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatalf("ResolveAgentDecision: %v", err)
		}
		requireNoProofOverride(t, got)
		if got.Outcome != ResolutionOutcomeInputUnavailable {
			t.Fatalf("outcome = %s, want INPUT_UNAVAILABLE", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonDecisiveEvidenceInvalid)
	})

	t.Run("missing review remains a contract error", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.Review = nil
		got, err := ResolveAgentDecision(in)
		if err == nil {
			t.Fatal("missing adversarial review was accepted")
		}
		if got.Outcome == ResolutionOutcomeDecided || got.Authorized {
			t.Fatalf("missing review produced a decision: %+v", got)
		}
	})

	t.Run("missing blind assessment remains a contract error", func(t *testing.T) {
		in := resolverProofOverrideDisagreementInput(t)
		in.BlindAssessment = nil
		got, err := ResolveAgentDecision(in)
		if err == nil {
			t.Fatal("missing blind assessment was accepted")
		}
		if got.Outcome == ResolutionOutcomeDecided || got.Authorized {
			t.Fatalf("missing blind assessment produced a decision: %+v", got)
		}
	})
}
