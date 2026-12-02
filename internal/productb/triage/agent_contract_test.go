package triage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The fixtures below are intentionally generic: no product, advisory or case
// identifier selects a rule. They exercise the contract shape only.
const (
	agentContractInvestigatorSession  = "session-investigator"
	agentContractBlindReviewerSession = "session-blind-reviewer"
	agentContractBuildContext         = "build-example"
)

func agentContractValidAssessment() AgentAssessment {
	return AgentAssessment{
		SchemaVersion: AssessmentV4SchemaVersion,
		FindingID:     "finding-example",
		Verdict:       VerdictNotExploitable,
		Summary:       "the vulnerable implementation is not part of the captured build",
		Mechanism:     "the affected package is absent from the shipping module graph",
		Confidence: DecisionConfidence{
			Level:  DecisionConfidenceHigh,
			Reason: "the exclusion is grounded in the captured module graph and inspected source",
		},
		Evidence: []EvidenceRef{{
			ID:      "ev-1",
			Kind:    "source_span",
			Locator: "cmd/app/main.go:1-3",
			Quote:   "package main",
			SHA256:  strings.Repeat("a", 64),
		}},
		Claims: []Claim{{
			ID:               "c1",
			Statement:        "the affected package is absent from the shipping module graph",
			Basis:            PremiseMeasured,
			Subject:          "example.org/library build-graph membership",
			Scope:            "captured build",
			DecisionRelevant: true,
			EvidenceRefs:     []string{"ev-1"},
		}},
		NegativeArgument: &NegativeArgument{
			Prerequisite:           "the affected package is linked into the shipping binary",
			Necessity:              "the advisory requires the vulnerable implementation to be invoked by the product",
			SupportingClaimIDs:     []string{"c1"},
			SupportingEvidenceRefs: []string{"ev-1"},
			AlternativeImplementations: []string{
				"a vendored copy of example.org/library",
			},
			AlternativeEntrypoints: []string{
				"the captured command entrypoint",
			},
			AlternativeDispatchPaths: []string{
				"interface dispatch through a registered plugin",
			},
			AlternativeConfigurationPaths: []string{
				"a configuration switch that enables the library",
			},
			GeneratedArtifactsConsidered: []string{
				"generated bindings under the captured source tree",
			},
			StrongestCounterexample: "a second module-graph edge includes the affected package",
			DisconfirmationAttempts: []DisconfirmationAttempt{{
				ClaimID:      "c1",
				Method:       DisconfirmationTargetedToolCall,
				Description:  "searched the complete captured module graph",
				ToolCallID:   "call-1",
				EvidenceRefs: []string{"ev-1"},
				Outcome:      DisconfirmationNoCounterexample,
			}},
		},
		ClaimCheckAssertions: []ClaimCheckAssertion{{
			ID:           "check-1",
			ClaimID:      "c1",
			Predicate:    "subject.absent",
			Subject:      ClaimCheckSubject{Kind: "package", Name: "example.org/library"},
			Parameters:   map[string]string{"scope": "shipping"},
			Expected:     ClaimCheckHolds,
			Scope:        "captured build",
			EvidenceRefs: []string{"ev-1"},
		}},
		ProposedAction: HumanAction{
			Kind:             HumanActionClose,
			Instruction:      "close the finding",
			Rationale:        "the decisive premise excludes the affected implementation",
			Scope:            "captured build",
			DecisiveClaimIDs: []string{"c1"},
			ReconsiderWhen:   []string{"the affected package appears in the captured build"},
		},
	}
}

func agentContractValidBlindAssessment() AgentAssessment {
	a := agentContractValidAssessment()
	a.Summary = "the blind inspection reached the same exclusion from the shared pinned case"
	a.Confidence.Reason = "independent source inspection found no shipping path"
	return a
}

func agentContractValidReview(candidate, blind AgentAssessment) AdversarialReview {
	return AdversarialReview{
		SchemaVersion:           AdversarialReviewSchemaVersion,
		CandidateAssessmentHash: CanonicalAgentAssessmentHash(candidate),
		BlindAssessmentHash:     CanonicalAgentAssessmentHash(blind),
		ReviewedClaimIDs:        []string{"c1"},
		Decision:                AdversarialReviewAccept,
		Verdict:                 VerdictNotExploitable,
		Confidence: DecisionConfidence{
			Level:  DecisionConfidenceHigh,
			Reason: "the decisive exclusion survived independent inspection",
		},
		DisconfirmationAttempts: []DisconfirmationAttempt{{
			ClaimID:     "c1",
			Method:      DisconfirmationSourceInspection,
			Description: "inspected the module graph and the captured command entrypoints",
			ToolCallID:  "review-call-1",
			Outcome:     DisconfirmationNoCounterexample,
		}},
	}
}

func agentContractCloneAssertion(a ClaimCheckAssertion) ClaimCheckAssertion {
	a.EvidenceRefs = append([]string(nil), a.EvidenceRefs...)
	if a.Parameters != nil {
		params := make(map[string]string, len(a.Parameters))
		for k, v := range a.Parameters {
			params[k] = v
		}
		a.Parameters = params
	}
	return a
}

func agentContractValidVerificationReport() VerificationReport {
	return agentContractValidVerificationReportFor(
		agentContractValidAssessment(),
		agentContractValidBlindAssessment(),
		validDecisionPackage().Scope.SnapshotHash,
	)
}

func agentContractValidVerificationReportFor(candidate, blind AgentAssessment, snapshotHash string) VerificationReport {
	checks := []ClaimCheckResult{}
	if len(candidate.ClaimCheckAssertions) > 0 {
		checks = append(checks, ClaimCheckResult{
			Owner: VerificationOwner{
				Role:           VerificationRoleInvestigator,
				AssessmentHash: CanonicalAgentAssessmentHash(candidate),
				SessionID:      agentContractInvestigatorSession,
			},
			Assertion:    agentContractCloneAssertion(candidate.ClaimCheckAssertions[0]),
			Observed:     ClaimCheckHolds,
			Status:       ClaimCheckConfirmed,
			Reason:       "the investigator request was confirmed against the captured module graph",
			EvidenceRefs: []string{"ev-1"},
		})
	}
	if len(blind.ClaimCheckAssertions) > 0 {
		checks = append(checks, ClaimCheckResult{
			Owner: VerificationOwner{
				Role:           VerificationRoleBlindReviewer,
				AssessmentHash: CanonicalAgentAssessmentHash(blind),
				SessionID:      agentContractBlindReviewerSession,
			},
			Assertion:    agentContractCloneAssertion(blind.ClaimCheckAssertions[0]),
			Observed:     ClaimCheckHolds,
			Status:       ClaimCheckConfirmed,
			Reason:       "the blind reviewer request was independently confirmed",
			EvidenceRefs: []string{"ev-1"},
		})
	}
	return NewVerificationReport(candidate.FindingID, snapshotHash, agentContractBuildContext, checks, nil)
}

func agentContractValidResolution(scope DecisionScope) FinalResolution {
	return FinalResolution{
		SchemaVersion:              FinalResolutionSchemaVersion,
		DecisionMode:               DecisionModeAgentAuto,
		Outcome:                    ResolutionOutcomeDecided,
		Verdict:                    ResolutionVerdictNotExploitable,
		Action:                     ResolutionActionClose,
		Authority:                  ResolutionAuthorityAgentAuto,
		Authorized:                 true,
		Scope:                      scope,
		DecisiveClaimIDs:           []string{"c1"},
		InvestigatorAssessmentHash: "investigator-hash",
		BlindAssessmentHash:        "blind-hash",
		AdversarialReviewHash:      "review-hash",
		VerificationReportHash:     "verification-hash",
		ReasonCodes:                []string{"AGENTS_AGREE"},
		ResidualRisks:              []string{"a residual false-safe risk remains measured by the benchmark"},
		ReassessmentTriggers:       []string{"the affected package appears in the captured build"},
	}
}

func agentContractValidPackage() AgentDecisionPackage {
	legacy := validDecisionPackage()
	deterministic := &DeterministicAssessment{
		Recommendation:     legacy.MachineDisposition.Recommendation,
		RecommendedProfile: legacy.MachineDisposition.RecommendedProfile,
		Rationale:          legacy.MachineDisposition.Rationale,
	}
	return AgentDecisionPackage{
		SchemaVersion:           DecisionPackageV5SchemaVersion,
		RunID:                   legacy.RunID,
		FindingID:               legacy.FindingID,
		ExecutionMode:           legacy.ExecutionMode,
		DecisionMode:            DecisionModeAgentAuto,
		Scope:                   legacy.Scope,
		Judgment:                &legacy.Judgment,
		ProposedAction:          &legacy.ProposedAction,
		Premises:                legacy.Premises,
		Support:                 &legacy.Support,
		TechnicalAssessment:     legacy.TechnicalAssessment,
		DeterministicAssessment: deterministic,
		Resolution:              agentContractValidResolution(legacy.Scope),
	}
}

func agentContractValidInput() ResolutionInput {
	candidate := agentContractValidAssessment()
	blind := agentContractValidBlindAssessment()
	review := agentContractValidReview(candidate, blind)
	scope := validDecisionPackage().Scope
	return ResolutionInput{
		Mode:                   DecisionModeAgentAuto,
		FindingID:              candidate.FindingID,
		Scope:                  scope,
		BuildContext:           agentContractBuildContext,
		InvestigatorSessionID:  agentContractInvestigatorSession,
		BlindReviewerSessionID: agentContractBlindReviewerSession,
		Investigator:           candidate,
		BlindAssessment:        &blind,
		Review:                 &review,
		Verification:           agentContractValidVerificationReportFor(candidate, blind, scope.SnapshotHash),
		EvidenceIntegrityValid: true,
		ArtifactsPersisted:     true,
		ReviewerConfigured:     true,
	}
}

func agentContractValidFailurePackage(outcome ResolutionOutcome) AgentDecisionPackage {
	p := agentContractValidPackage()
	p.Scope = DecisionScope{}
	p.Judgment = nil
	p.ProposedAction = nil
	p.Premises = nil
	p.Support = nil
	p.TechnicalAssessment = TechnicalAssessment{}
	p.DeterministicAssessment = nil
	p.Resolution = FinalResolution{
		SchemaVersion: FinalResolutionSchemaVersion,
		DecisionMode:  DecisionModeAgentAuto,
		Outcome:       outcome,
		Action:        ResolutionActionKeepOpen,
		Authority:     ResolutionAuthorityNone,
		Authorized:    false,
		ReasonCodes:   []string{"TECHNICAL_FAILURE"},
	}
	return p
}

func agentContractJSONMap(t *testing.T, value any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode fixture map: %v", err)
	}
	return out
}

func agentContractJSON(t *testing.T, value map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal fixture map: %v", err)
	}
	return data
}

// TestAgentAssessment covers assessment.v4 ingress: the representable
// source-grounded negative without a falsifier, the required negative
// argument, dangling references, confidence and the verifier-registry
// boundary.
func TestAgentAssessment(t *testing.T) {
	valid := agentContractValidAssessment()
	if len(valid.FalsifierProposals) != 0 {
		t.Fatal("the representative negative must not require a deterministic falsifier")
	}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAgentAssessmentJSON(data, valid.FindingID); err != nil {
		t.Fatalf("valid assessment.v4 rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*AgentAssessment)
		want   string
	}{
		{
			name:   "missing negative argument",
			mutate: func(a *AgentAssessment) { a.NegativeArgument = nil },
			want:   "requires a negative_argument",
		},
		{
			name:   "missing prerequisite",
			mutate: func(a *AgentAssessment) { a.NegativeArgument.Prerequisite = "" },
			want:   "prerequisite is required",
		},
		{
			name:   "missing necessity",
			mutate: func(a *AgentAssessment) { a.NegativeArgument.Necessity = "" },
			want:   "necessity is required",
		},
		{
			name: "dangling supporting claim",
			mutate: func(a *AgentAssessment) {
				a.NegativeArgument.SupportingClaimIDs = append(a.NegativeArgument.SupportingClaimIDs, "c9")
			},
			want: "undeclared supporting claim",
		},
		{
			name: "supporting claim outside the decisive closure",
			mutate: func(a *AgentAssessment) {
				a.Claims = append(a.Claims, Claim{
					ID: "c2", Statement: "a contextual observation", Basis: PremiseInterpreted,
					Subject: "context", Scope: "captured source", DecisionRelevant: false,
				})
				a.NegativeArgument.SupportingClaimIDs = []string{"c2"}
			},
			want: "decisive closure",
		},
		{
			name: "missing disconfirmation attempt",
			mutate: func(a *AgentAssessment) {
				a.NegativeArgument.DisconfirmationAttempts = nil
			},
			want: "at least one disconfirmation",
		},
		{
			name: "counterexample without unresolved remainder",
			mutate: func(a *AgentAssessment) {
				a.NegativeArgument.DisconfirmationAttempts[0].Outcome = DisconfirmationCounterexampleFound
			},
			want: "unresolved_remainder",
		},
		{
			name:   "confidence missing reason",
			mutate: func(a *AgentAssessment) { a.Confidence.Reason = "" },
			want:   "confidence reason",
		},
		{
			name:   "invalid confidence level",
			mutate: func(a *AgentAssessment) { a.Confidence.Level = "CERTAIN" },
			want:   "invalid confidence level",
		},
		{
			name: "inconclusive without material uncertainty",
			mutate: func(a *AgentAssessment) {
				a.Verdict = VerdictInconclusive
				a.Confidence.MaterialUncertainties = nil
			},
			want: "INCONCLUSIVE assessment requires material_uncertainties",
		},
		{
			name: "dangling assertion claim",
			mutate: func(a *AgentAssessment) {
				a.ClaimCheckAssertions[0].ClaimID = "c9"
			},
			want: "undeclared claim",
		},
		{
			name: "dangling assertion evidence",
			mutate: func(a *AgentAssessment) {
				a.ClaimCheckAssertions[0].EvidenceRefs = []string{"ev-9"}
			},
			want: "undeclared evidence",
		},
		{
			name: "duplicate assertion id",
			mutate: func(a *AgentAssessment) {
				a.ClaimCheckAssertions = append(a.ClaimCheckAssertions, a.ClaimCheckAssertions[0])
			},
			want: "duplicate claim_check_assertion",
		},
		{
			name:   "invalid assertion expectation",
			mutate: func(a *AgentAssessment) { a.ClaimCheckAssertions[0].Expected = "" },
			want:   "invalid expected polarity",
		},
		{
			name: "dangling falsifier proposal claim",
			mutate: func(a *AgentAssessment) {
				a.FalsifierProposals = []FalsifierProposal{{
					ID: "fp-1", ClaimID: "c9", ConditionID: "cond-1", Kind: FalsifierCodeAbsent,
					Subjects:     []FalsifierSubject{{Package: "example.org/library", Symbol: "Affected"}},
					EvidenceRefs: []string{"ev-1"},
				}}
			},
			want: "undeclared claim",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := agentContractValidAssessment()
			tc.mutate(&a)
			err := ValidateAgentAssessment(a)
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %q", err, tc.want)
			}
		})
	}

	t.Run("forbidden authority and verification fields", func(t *testing.T) {
		for _, field := range []string{
			"authorization", "authorized", "authority", "resolution", "final_resolution",
			"decision_mode", "verification", "verification_report", "verification_status",
			"automation", "machine_disposition", "support", "audit",
			"deterministic_assessment", "final_outcome", "reason_codes",
		} {
			raw := agentContractJSONMap(t, agentContractValidAssessment())
			raw[field] = "forged"
			_, err := DecodeAgentAssessmentJSON(agentContractJSON(t, raw), "finding-example")
			if err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("%s was not rejected as a forbidden assessment field: %v", field, err)
			}
		}
	})

	t.Run("unknown field", func(t *testing.T) {
		raw := agentContractJSONMap(t, agentContractValidAssessment())
		raw["unknown_field"] = true
		_, err := DecodeAgentAssessmentJSON(agentContractJSON(t, raw), "finding-example")
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown assessment field accepted: %v", err)
		}
	})

	t.Run("unknown nested assertion field", func(t *testing.T) {
		raw := agentContractJSONMap(t, agentContractValidAssessment())
		assertion := raw["claim_check_assertions"].([]any)[0].(map[string]any)
		assertion["status"] = "CONFIRMED"
		_, err := DecodeAgentAssessmentJSON(agentContractJSON(t, raw), "finding-example")
		if err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("self-declared assertion status accepted: %v", err)
		}
	})

	t.Run("wrong schema", func(t *testing.T) {
		raw := agentContractJSONMap(t, agentContractValidAssessment())
		raw["schema_version"] = HistoricalAssessmentV3SchemaVersion
		_, err := DecodeAgentAssessmentJSON(agentContractJSON(t, raw), "finding-example")
		if err == nil || !strings.Contains(err.Error(), "invalid assessment schema_version") {
			t.Fatalf("historical assessment admitted as v4: %v", err)
		}
	})

	t.Run("verifier registry owns predicates", func(t *testing.T) {
		a := agentContractValidAssessment()
		a.ClaimCheckAssertions[0].Predicate = "registry.only.predicate"
		if err := ValidateAgentAssessment(a); err != nil {
			t.Fatalf("triage must not hardcode a predicate allowlist: %v", err)
		}
		rejecting := agentContractClaimRegistry{accepted: map[string]bool{"subject.absent": true}}
		if err := ValidateAgentAssessmentClaimChecks(a, rejecting); err == nil {
			t.Fatal("registry rejected the predicate but triage ignored it")
		}
		accepting := agentContractClaimRegistry{accepted: map[string]bool{"registry.only.predicate": true}}
		if err := ValidateAgentAssessmentClaimChecks(a, accepting); err != nil {
			t.Fatalf("registry accepted the predicate but triage rejected it: %v", err)
		}
		if err := ValidateAgentAssessmentClaimChecks(a, nil); err == nil {
			t.Fatal("nil claim-check registry accepted")
		}
	})
}

type agentContractClaimRegistry struct {
	accepted map[string]bool
}

func (r agentContractClaimRegistry) ValidateClaimCheck(predicate string, _ ClaimCheckSubject, _ map[string]string) error {
	if !r.accepted[predicate] {
		return fmt.Errorf("unknown predicate %q", predicate)
	}
	return nil
}

// TestAgentContract covers review independence/binding, verifier report
// integrity, forged authorization and the code-owned final resolution shape.
func TestAgentContract(t *testing.T) {
	candidate := agentContractValidAssessment()
	blind := agentContractValidBlindAssessment()

	t.Run("review binding", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*AdversarialReview)
			want   string
		}{
			{
				name:   "mismatched candidate hash",
				mutate: func(r *AdversarialReview) { r.CandidateAssessmentHash = "foreign" },
				want:   "candidate_assessment_hash does not match",
			},
			{
				name:   "mismatched blind hash",
				mutate: func(r *AdversarialReview) { r.BlindAssessmentHash = "foreign" },
				want:   "blind_assessment_hash does not match",
			},
			{
				name:   "incomplete decisive review coverage",
				mutate: func(r *AdversarialReview) { r.ReviewedClaimIDs = []string{"c2"} },
				want:   "complete decisive claim closure",
			},
			{
				name:   "no reviewed claims",
				mutate: func(r *AdversarialReview) { r.ReviewedClaimIDs = nil },
				want:   "reviewed_claim_ids requires at least one",
			},
			{
				name: "accept with material unresolved finding",
				mutate: func(r *AdversarialReview) {
					r.Findings = []ReviewFinding{{
						ID: "f1", ClaimID: "c1", Statement: "an unaddressed alternative remains",
						MaterialUnresolved: true, EvidenceRefs: []string{"obs-1"},
					}}
				},
				want: "material unresolved",
			},
			{
				name: "accept with remaining uncertainty",
				mutate: func(r *AdversarialReview) {
					r.RemainingUncertainties = []string{"deployment shape is unknown"}
				},
				want: "remaining_uncertainties",
			},
			{
				name: "no disconfirmation attempt",
				mutate: func(r *AdversarialReview) {
					r.DisconfirmationAttempts = nil
				},
				want: "at least one disconfirmation",
			},
			{
				name: "disconfirmation without inspection",
				mutate: func(r *AdversarialReview) {
					r.DisconfirmationAttempts[0].ToolCallID = ""
					r.DisconfirmationAttempts[0].EvidenceRefs = nil
				},
				want: "independent tool call or evidence",
			},
			{
				name:   "accept verdict disagrees with candidate",
				mutate: func(r *AdversarialReview) { r.Verdict = VerdictExploitable },
				want:   "ACCEPT verdict",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				review := agentContractValidReview(candidate, blind)
				tc.mutate(&review)
				err := ValidateAdversarialReviewBinding(review, candidate, blind)
				if err == nil {
					t.Fatalf("%s accepted", tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %q does not name %q", err, tc.want)
				}
			})
		}
	})

	t.Run("verification report integrity", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*VerificationReport)
			want   string
		}{
			{
				name:   "stale content hash",
				mutate: func(r *VerificationReport) { r.Checks[0].Reason = "rewritten after the verifier ran" },
				want:   "hash does not match",
			},
			{
				name: "confirmed with opposite observation",
				mutate: func(r *VerificationReport) {
					r.Checks[0].Observed = ClaimCheckDisproved
					r.Hash = CanonicalVerificationReportHash(*r)
				},
				want: "CONFIRMED but observed",
			},
			{
				name: "contradicted without evidence",
				mutate: func(r *VerificationReport) {
					r.Checks[0].Status = ClaimCheckContradicted
					r.Checks[0].Observed = ClaimCheckDisproved
					r.Checks[0].EvidenceRefs = nil
					r.Hash = CanonicalVerificationReportHash(*r)
				},
				want: "evidence_refs requires",
			},
			{
				name: "unknown status",
				mutate: func(r *VerificationReport) {
					r.Checks[0].Status = "MAYBE"
					r.Hash = CanonicalVerificationReportHash(*r)
				},
				want: "invalid status",
			},
			{
				name: "unverified with invalid observed polarity",
				mutate: func(r *VerificationReport) {
					r.Checks[0].Status = ClaimCheckUnverified
					r.Checks[0].Observed = "MAYBE"
					r.Checks[0].EvidenceRefs = nil
					r.Hash = CanonicalVerificationReportHash(*r)
				},
				want: "invalid observed polarity",
			},
			{
				name: "contradiction without evidence",
				mutate: func(r *VerificationReport) {
					r.Contradictions = []VerificationContradiction{{
						ID: "vx-1", Summary: "global observations disagree",
					}}
					r.Hash = CanonicalVerificationReportHash(*r)
				},
				want: "evidence_refs requires",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := agentContractValidVerificationReport()
				tc.mutate(&r)
				err := r.Validate()
				if err == nil {
					t.Fatalf("%s accepted", tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %q does not name %q", err, tc.want)
				}
			})
		}

		if agentContractValidVerificationReport().HasConcreteContradiction() {
			t.Fatal("a confirmed-only report is not a contradiction")
		}
		contradicted := agentContractValidVerificationReport()
		contradicted.Checks[0].Status = ClaimCheckContradicted
		contradicted.Checks[0].Observed = ClaimCheckDisproved
		contradicted.Hash = CanonicalVerificationReportHash(contradicted)
		if !contradicted.HasConcreteContradiction() {
			t.Fatal("a contradicted check must be retained as a concrete contradiction")
		}
		unverified := agentContractValidVerificationReport()
		unverified.Checks[0].Status = ClaimCheckUnverified
		unverified.Checks[0].Observed = ""
		unverified.Hash = CanonicalVerificationReportHash(unverified)
		if unverified.HasConcreteContradiction() {
			t.Fatal("UNVERIFIED must not be treated as CONTRADICTED")
		}
	})

	t.Run("final resolution authority", func(t *testing.T) {
		scope := agentContractValidPackage().Scope
		cases := []struct {
			name   string
			mutate func(*FinalResolution)
			want   string
		}{
			{
				name: "shadow authorized closure",
				mutate: func(r *FinalResolution) {
					r.DecisionMode = DecisionModeShadow
					r.Authority = ResolutionAuthorityShadow
					r.Authorized = true
				},
				want: "SHADOW resolution cannot be authorized",
			},
			{
				name: "agent auto in shadow mode",
				mutate: func(r *FinalResolution) {
					r.DecisionMode = DecisionModeShadow
				},
				want: "AGENT_AUTO resolution requires agent_auto decision mode",
			},
			{
				name: "human required publishes a verdict",
				mutate: func(r *FinalResolution) {
					r.Outcome = ResolutionOutcomeHumanRequired
					r.Action = ResolutionActionKeepOpen
					r.Authority = ResolutionAuthorityNone
					r.Authorized = false
				},
				want: "must not publish a verdict",
			},
			{
				name: "human required authorized",
				mutate: func(r *FinalResolution) {
					r.Outcome = ResolutionOutcomeHumanRequired
					r.Verdict = ""
					r.Action = ResolutionActionKeepOpen
					r.Authority = ResolutionAuthorityNone
					r.Authorized = true
				},
				want: "cannot be authorized",
			},
			{
				name:   "decided without review hash",
				mutate: func(r *FinalResolution) { r.AdversarialReviewHash = "" },
				want:   "requires investigator, blind, adversarial-review and verification-report hashes",
			},
			{
				name: "safe verdict with reduction action",
				mutate: func(r *FinalResolution) {
					r.Action = ResolutionActionRemediate
				},
				want: "must CLOSE or KEEP_OPEN",
			},
			{
				name: "exploitable verdict with closure action",
				mutate: func(r *FinalResolution) {
					r.Verdict = ResolutionVerdictExploitable
					r.Action = ResolutionActionClose
				},
				want: "must REMEDIATE or KEEP_OPEN",
			},
			{
				name:   "missing reason code",
				mutate: func(r *FinalResolution) { r.ReasonCodes = nil },
				want:   "reason_codes requires",
			},
			{
				name: "decided without an authority",
				mutate: func(r *FinalResolution) {
					r.Authority = ResolutionAuthorityNone
					r.Authorized = false
				},
				want: "DECIDED resolution requires an authority",
			},
			{
				name:   "decided without a pinned snapshot",
				mutate: func(r *FinalResolution) { r.Scope.SnapshotHash = "" },
				want:   "requires a pinned snapshot",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := agentContractValidResolution(scope)
				tc.mutate(&r)
				err := r.Validate()
				if err == nil {
					t.Fatalf("%s accepted", tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %q does not name %q", err, tc.want)
				}
			})
		}
	})

	t.Run("resolution input bindings", func(t *testing.T) {
		if err := agentContractValidInput().ValidateBindings(); err != nil {
			t.Fatalf("valid resolution input rejected: %v", err)
		}
		t.Run("role-local assertion namespaces coexist", func(t *testing.T) {
			in := agentContractValidInput()
			if len(in.Verification.Checks) != 2 {
				t.Fatalf("fixture must represent both roles, got %d checks", len(in.Verification.Checks))
			}
			if in.Verification.Checks[0].Assertion.ID != in.Verification.Checks[1].Assertion.ID {
				t.Fatal("fixture must exercise identical local assertion ids across roles")
			}
			in.BlindAssessment.ClaimCheckAssertions[0].Predicate = "blind.only.predicate"
			in.Review.BlindAssessmentHash = CanonicalAgentAssessmentHash(*in.BlindAssessment)
			in.Verification = agentContractValidVerificationReportFor(in.Investigator, *in.BlindAssessment, in.Scope.SnapshotHash)
			if err := in.ValidateBindings(); err != nil {
				t.Fatalf("role-local assertions with the same local id were conflated: %v", err)
			}
			if in.Verification.Checks[0].Owner.SessionID == in.Verification.Checks[1].Owner.SessionID {
				t.Fatal("role-local evidence owner was flattened")
			}
		})
		cases := []struct {
			name   string
			mutate func(*ResolutionInput)
			want   string
		}{
			{
				name: "both unavailable and failed",
				mutate: func(in *ResolutionInput) {
					in.InputUnavailableReason = "exact source missing"
					in.TechnicalFailureReason = "provider refused"
				},
				want: "both input-unavailable and a technical failure",
			},
			{
				name:   "missing blind assessment",
				mutate: func(in *ResolutionInput) { in.BlindAssessment = nil },
				want:   "sealed blind assessment",
			},
			{
				name:   "missing review",
				mutate: func(in *ResolutionInput) { in.Review = nil },
				want:   "adversarial review",
			},
			{
				name: "investigator finding mismatch",
				mutate: func(in *ResolutionInput) {
					in.Investigator.FindingID = "finding-other"
				},
				want: "does not match input finding",
			},
			{
				name: "mismatched review hash",
				mutate: func(in *ResolutionInput) {
					in.Review.CandidateAssessmentHash = "foreign"
				},
				want: "candidate_assessment_hash",
			},
			{
				name: "forged verification report",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Reason = "rewritten"
				},
				want: "verification report",
			},
			{
				name: "verification report for an unknown assertion",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.ID = "check-other"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "no declared claim_check_assertion",
			},
			{
				name: "verification report omits a declared assertion",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks = nil
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "no result for owner",
			},
			{
				name: "changed assertion predicate",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.Predicate = "changed.predicate"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "complete declared assertion content",
			},
			{
				name: "changed assertion subject",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.Subject.Name = "a-different-subject"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "complete declared assertion content",
			},
			{
				name: "changed assertion parameters",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.Parameters["scope"] = "a-different-scope"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "complete declared assertion content",
			},
			{
				name: "changed assertion scope",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.Scope = "a-different-scope"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "complete declared assertion content",
			},
			{
				name: "changed assertion evidence refs",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Assertion.EvidenceRefs = []string{"ev-2"}
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "complete declared assertion content",
			},
			{
				name: "foreign assessment hash",
				mutate: func(in *ResolutionInput) {
					in.Verification.Checks[0].Owner.AssessmentHash = "foreign-assessment-hash"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "does not match the pinned assessments",
			},
			{
				name: "foreign snapshot",
				mutate: func(in *ResolutionInput) {
					in.Verification.SnapshotHash = "foreign-snapshot"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "snapshot_hash",
			},
			{
				name: "foreign build context",
				mutate: func(in *ResolutionInput) {
					in.Verification.BuildContext = "foreign-build"
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "build_context",
			},
			{
				name: "reused report on another assessment",
				mutate: func(in *ResolutionInput) {
					in.Investigator.Summary = "a different investigator run"
					in.Review.CandidateAssessmentHash = CanonicalAgentAssessmentHash(in.Investigator)
				},
				want: "does not match the pinned assessments",
			},
			{
				name: "shared role session",
				mutate: func(in *ResolutionInput) {
					in.BlindReviewerSessionID = in.InvestigatorSessionID
				},
				want: "distinct sessions",
			},
			{
				name: "missing build context",
				mutate: func(in *ResolutionInput) {
					in.BuildContext = ""
				},
				want: "build_context is required",
			},
			{
				name: "foreign contradiction assessment",
				mutate: func(in *ResolutionInput) {
					in.Verification.Contradictions = []VerificationContradiction{{
						ID: "vx-foreign-assessment",
						Owner: &VerificationOwner{
							Role:           VerificationRoleInvestigator,
							AssessmentHash: "foreign-assessment-hash",
							SessionID:      agentContractInvestigatorSession,
						},
						ClaimID:      "c1",
						Summary:      "a foreign assessment reported a contradictory observation",
						EvidenceRefs: []string{"ev-1"},
					}}
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "contradiction \"vx-foreign-assessment\" owner",
			},
			{
				name: "foreign contradiction session",
				mutate: func(in *ResolutionInput) {
					in.Verification.Contradictions = []VerificationContradiction{{
						ID: "vx-foreign-session",
						Owner: &VerificationOwner{
							Role:           VerificationRoleInvestigator,
							AssessmentHash: CanonicalAgentAssessmentHash(in.Investigator),
							SessionID:      "foreign-session",
						},
						ClaimID:      "c1",
						Summary:      "a foreign session reported a contradictory observation",
						EvidenceRefs: []string{"ev-1"},
					}}
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "contradiction \"vx-foreign-session\" owner",
			},
			{
				name: "undeclared owner-local contradiction claim",
				mutate: func(in *ResolutionInput) {
					in.Verification.Contradictions = []VerificationContradiction{{
						ID: "vx-undeclared-claim",
						Owner: &VerificationOwner{
							Role:           VerificationRoleInvestigator,
							AssessmentHash: CanonicalAgentAssessmentHash(in.Investigator),
							SessionID:      agentContractInvestigatorSession,
						},
						ClaimID:      "blind-only-claim",
						Summary:      "a claim from the other role's namespace",
						EvidenceRefs: []string{"ev-1"},
					}}
					in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
				},
				want: "undeclared owner-local claim",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := agentContractValidInput()
				tc.mutate(&in)
				err := in.ValidateBindings()
				if err == nil {
					t.Fatalf("%s accepted", tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %q does not name %q", err, tc.want)
				}
			})
		}

		t.Run("ownerless global contradiction remains allowed", func(t *testing.T) {
			in := agentContractValidInput()
			in.Verification.Contradictions = []VerificationContradiction{{
				ID:           "vx-global",
				Summary:      "a global observation differs without naming an owner-local claim",
				EvidenceRefs: []string{"global-observation-1"},
			}}
			in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
			if err := in.ValidateBindings(); err != nil {
				t.Fatalf("ownerless global contradiction rejected: %v", err)
			}
		})

		t.Run("declared owner-qualified contradiction remains allowed", func(t *testing.T) {
			in := agentContractValidInput()
			in.Verification.Contradictions = []VerificationContradiction{{
				ID: "vx-owner-local",
				Owner: &VerificationOwner{
					Role:           VerificationRoleInvestigator,
					AssessmentHash: CanonicalAgentAssessmentHash(in.Investigator),
					SessionID:      agentContractInvestigatorSession,
				},
				ClaimID:      "c1",
				AssertionID:  "check-1",
				Summary:      "the verifier retained a contradictory observation for the declared claim",
				EvidenceRefs: []string{"ev-1"},
			}}
			in.Verification.Hash = CanonicalVerificationReportHash(in.Verification)
			if err := in.ValidateBindings(); err != nil {
				t.Fatalf("declared owner-qualified contradiction rejected: %v", err)
			}
		})
	})
}

// TestAgentResolutionSchema covers decision-package.v5, its code-owned
// resolution, the absence of the historical machine automation field, and
// the version-pinned historical v3/v4 readers.
func TestAgentResolutionSchema(t *testing.T) {
	valid := agentContractValidPackage()
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAgentDecisionPackageJSON(data); err != nil {
		t.Fatalf("valid decision-package.v5 rejected: %v", err)
	}

	t.Run("failure packages retain partial artifacts", func(t *testing.T) {
		for _, outcome := range []ResolutionOutcome{ResolutionOutcomeFailed, ResolutionOutcomeInputUnavailable} {
			t.Run(string(outcome), func(t *testing.T) {
				p := agentContractValidFailurePackage(outcome)
				if err := p.Validate(); err != nil {
					t.Fatalf("minimal %s package rejected: %v", outcome, err)
				}
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := DecodeAgentDecisionPackageJSON(raw); err != nil {
					t.Fatalf("published %s package rejected on decode: %v", outcome, err)
				}
			})
		}

		p := agentContractValidFailurePackage(ResolutionOutcomeFailed)
		p.Judgment = &LLMJudgment{Verdict: VerdictInconclusive, Summary: "the investigator stopped after a provider error"}
		p.Premises = []DecisionPremise{{
			ClaimID:   "partial-c1",
			Statement: "a partial observation was retained",
			Basis:     PremiseUnresolved,
			Subject:   "captured source",
			Scope:     "captured source",
		}}
		p.TechnicalAssessment = TechnicalAssessment{
			Status:      "PARTIAL",
			Limitations: []string{"provider refused before the fact gate ran"},
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("retained partial artifacts rejected: %v", err)
		}

		p = agentContractValidFailurePackage(ResolutionOutcomeFailed)
		p.TechnicalAssessment.FactValidation = "GREEN"
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "partial fact_validation") {
			t.Fatalf("malformed partial fact_validation accepted: %v", err)
		}
	})

	t.Run("human handoff keeps full requirements", func(t *testing.T) {
		p := agentContractValidPackage()
		p.Resolution.Outcome = ResolutionOutcomeHumanRequired
		p.Resolution.Verdict = ""
		p.Resolution.Action = ResolutionActionKeepOpen
		p.Resolution.Authority = ResolutionAuthorityNone
		p.Resolution.Authorized = false
		p.Resolution.DecisiveClaimIDs = nil
		p.Resolution.InvestigatorAssessmentHash = ""
		p.Resolution.BlindAssessmentHash = ""
		p.Resolution.AdversarialReviewHash = ""
		p.Resolution.VerificationReportHash = ""
		p.Premises = nil
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "premises") {
			t.Fatalf("human handoff without assessment premises accepted: %v", err)
		}
	})

	t.Run("package consistency", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*AgentDecisionPackage)
			want   string
		}{
			{
				name:   "missing resolution",
				mutate: func(p *AgentDecisionPackage) { p.Resolution = FinalResolution{} },
				want:   "invalid final resolution schema_version",
			},
			{
				name: "dangling resolution decisive claim",
				mutate: func(p *AgentDecisionPackage) {
					p.Resolution.DecisiveClaimIDs = append(p.Resolution.DecisiveClaimIDs, "c9")
				},
				want: "premise set does not carry",
			},
			{
				name: "package and resolution mode mismatch",
				mutate: func(p *AgentDecisionPackage) {
					p.DecisionMode = DecisionModeShadow
				},
				want: "does not match package decision_mode",
			},
			{
				name: "resolution scope mismatch",
				mutate: func(p *AgentDecisionPackage) {
					p.Resolution.Scope.SnapshotHash = "other-snapshot"
				},
				want: "resolution scope does not match",
			},
			{
				name: "forged shadow authorization",
				mutate: func(p *AgentDecisionPackage) {
					p.Resolution.DecisionMode = DecisionModeShadow
					p.Resolution.Authority = ResolutionAuthorityShadow
					p.Resolution.Authorized = true
				},
				want: "SHADOW resolution cannot be authorized",
			},
			{
				name: "judgment and resolution verdict diverge",
				mutate: func(p *AgentDecisionPackage) {
					p.Judgment.Verdict = VerdictExploitable
				},
				want: "does not match the preserved investigator judgment",
			},
			{
				name: "resolution closure action on exploitable verdict",
				mutate: func(p *AgentDecisionPackage) {
					p.Resolution.Verdict = ResolutionVerdictExploitable
					p.Resolution.Action = ResolutionActionClose
				},
				want: "must REMEDIATE or KEEP_OPEN",
			},
			{
				name: "support closure mismatch",
				mutate: func(p *AgentDecisionPackage) {
					p.Support.DecisiveClaimIDs = nil
				},
				want: "support decisive claim set",
			},
			{
				name: "invalid fact validation",
				mutate: func(p *AgentDecisionPackage) {
					p.TechnicalAssessment.FactValidation = "GREEN"
				},
				want: "invalid fact_validation",
			},
			{
				name: "invalid deterministic assessment",
				mutate: func(p *AgentDecisionPackage) {
					p.DeterministicAssessment.Recommendation = "TAMPERED"
				},
				want: "invalid recommendation",
			},
			{
				name: "missing resolution reason code",
				mutate: func(p *AgentDecisionPackage) {
					p.Resolution.ReasonCodes = nil
				},
				want: "reason_codes requires",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := agentContractValidPackage()
				tc.mutate(&p)
				err := p.Validate()
				if err == nil {
					t.Fatalf("%s accepted", tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %q does not name %q", err, tc.want)
				}
			})
		}
	})

	t.Run("shadow package computes without authorization", func(t *testing.T) {
		p := agentContractValidPackage()
		p.DecisionMode = DecisionModeShadow
		p.Resolution.DecisionMode = DecisionModeShadow
		p.Resolution.Authority = ResolutionAuthorityShadow
		p.Resolution.Authorized = false
		if err := p.Validate(); err != nil {
			t.Fatalf("valid shadow package rejected: %v", err)
		}
	})

	t.Run("human-required package publishes no verdict", func(t *testing.T) {
		p := agentContractValidPackage()
		p.Resolution.Outcome = ResolutionOutcomeHumanRequired
		p.Resolution.Verdict = ""
		p.Resolution.Action = ResolutionActionKeepOpen
		p.Resolution.Authority = ResolutionAuthorityNone
		p.Resolution.Authorized = false
		p.Resolution.DecisiveClaimIDs = nil
		p.Resolution.InvestigatorAssessmentHash = ""
		p.Resolution.BlindAssessmentHash = ""
		p.Resolution.AdversarialReviewHash = ""
		p.Resolution.VerificationReportHash = ""
		if err := p.Validate(); err != nil {
			t.Fatalf("valid human-required package rejected: %v", err)
		}
	})

	t.Run("strict package ingress", func(t *testing.T) {
		t.Run("historical machine_disposition", func(t *testing.T) {
			raw := agentContractJSONMap(t, agentContractValidPackage())
			raw["machine_disposition"] = map[string]any{"recommendation": "UNCHANGED"}
			_, err := DecodeAgentDecisionPackageJSON(agentContractJSON(t, raw))
			if err == nil || !strings.Contains(err.Error(), "machine_disposition") {
				t.Fatalf("v5 admitted machine_disposition: %v", err)
			}
		})
		t.Run("nested automation", func(t *testing.T) {
			raw := agentContractJSONMap(t, agentContractValidPackage())
			raw["deterministic_assessment"].(map[string]any)["automation"] = "ALLOW"
			_, err := DecodeAgentDecisionPackageJSON(agentContractJSON(t, raw))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("v5 admitted deterministic automation field: %v", err)
			}
		})
		t.Run("unknown top-level field", func(t *testing.T) {
			raw := agentContractJSONMap(t, agentContractValidPackage())
			raw["unknown_field"] = true
			_, err := DecodeAgentDecisionPackageJSON(agentContractJSON(t, raw))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("v5 admitted an unknown field: %v", err)
			}
		})
		t.Run("missing resolution", func(t *testing.T) {
			raw := agentContractJSONMap(t, agentContractValidPackage())
			delete(raw, "resolution")
			_, err := DecodeAgentDecisionPackageJSON(agentContractJSON(t, raw))
			if err == nil || !strings.Contains(err.Error(), "final resolution") {
				t.Fatalf("v5 admitted a package without resolution: %v", err)
			}
		})
	})

	t.Run("historical v4 package remains readable", func(t *testing.T) {
		legacy := validDecisionPackage()
		legacyData, err := json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeHistoricalDecisionPackageV4(legacyData)
		if err != nil {
			t.Fatalf("historical decision-package.v4 rejected: %v", err)
		}
		if decoded.SchemaVersion != HistoricalDecisionPackageV4SchemaVersion ||
			decoded.MachineDisposition.Automation != AutomationWarn {
			t.Fatalf("historical v4 meaning changed: %+v", decoded.MachineDisposition)
		}
		if _, err := DecodeAgentDecisionPackageJSON(legacyData); err == nil {
			t.Fatal("historical decision-package.v4 admitted as v5")
		}
	})

	t.Run("historical v3 assessment remains readable", func(t *testing.T) {
		legacy := Assessment{
			SchemaVersion: HistoricalAssessmentV3SchemaVersion,
			FindingID:     "finding-example",
			Verdict:       VerdictInconclusive,
			Summary:       "the available evidence did not settle the question",
			Claims: []Claim{{
				ID: "c1", Statement: "the implementation is present in the captured tree",
				Basis: PremiseInterpreted, Subject: "example.org/library source presence",
				Scope: "captured source", DecisionRelevant: true,
			}},
			ProposedAction: HumanAction{
				Kind: HumanActionKeepOpen, Instruction: "keep the finding open",
				Rationale: "the evidence is incomplete", Scope: "captured source",
				DecisiveClaimIDs: []string{"c1"},
				ReconsiderWhen:   []string{"the exact deployment configuration becomes available"},
			},
		}
		data, err := json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeHistoricalAssessmentV3(string(data), "finding-example"); err != nil {
			t.Fatalf("historical assessment.v3 rejected: %v", err)
		}
	})
}

// TestNegativeArgumentUnresolvedRemainderRequiresIngressPolicy pins the
// boundary: the shared negative-argument decoder is strict, and the singleton
// string is accepted only through the versioned raw-assessment policy.
func TestNegativeArgumentUnresolvedRemainderRequiresIngressPolicy(t *testing.T) {
	const base = `{"prerequisite":"the vulnerable function is reachable","necessity":"reachability is required","supporting_claim_ids":["c1"],"strongest_counterexample":"a generated path","disconfirmation_attempts":[{"claim_id":"c1","method":"SOURCE_INSPECTION","description":"inspected the source","tool_call_id":"call-1","outcome":"NO_COUNTEREXAMPLE_FOUND"}]`
	raw := []byte(`{"negative_argument":` + base + `,"unresolved_remainder":"one generated branch remained uninspected"}}`)
	var strict NegativeArgument
	if err := json.Unmarshal([]byte(base+`,"unresolved_remainder":"one generated branch remained uninspected"}`), &strict); err == nil {
		t.Fatal("the shared negative-argument decoder accepted a bare string")
	}
	derived, derivations, err := applyAssessmentIngressPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		NegativeArgument NegativeArgument `json:"negative_argument"`
	}
	if err := json.Unmarshal(derived, &root); err != nil {
		t.Fatal(err)
	}
	if len(root.NegativeArgument.UnresolvedRemainder) != 1 ||
		root.NegativeArgument.UnresolvedRemainder[0] != "one generated branch remained uninspected" {
		t.Fatalf("unresolved_remainder = %#v", root.NegativeArgument.UnresolvedRemainder)
	}
	if len(derivations) != 1 || derivations[0] != "WRAP_SINGLETON_STRING /negative_argument/unresolved_remainder" {
		t.Fatalf("derivations = %#v", derivations)
	}
	t.Run("array stays array", func(t *testing.T) {
		var n NegativeArgument
		if err := json.Unmarshal([]byte(base+`,"unresolved_remainder":["one","two"]}`), &n); err != nil {
			t.Fatal(err)
		}
		if len(n.UnresolvedRemainder) != 2 {
			t.Fatalf("unresolved_remainder = %#v", n.UnresolvedRemainder)
		}
	})
	t.Run("null stays empty", func(t *testing.T) {
		var n NegativeArgument
		if err := json.Unmarshal([]byte(base+`,"unresolved_remainder":null}`), &n); err != nil {
			t.Fatal(err)
		}
		if len(n.UnresolvedRemainder) != 0 {
			t.Fatalf("unresolved_remainder = %#v", n.UnresolvedRemainder)
		}
	})
	for _, malformed := range []string{`7`, `{"value":"one"}`, `true`, `[["one"]]`} {
		var n NegativeArgument
		if err := json.Unmarshal([]byte(base+`,"unresolved_remainder":`+malformed+`}`), &n); err == nil {
			t.Fatalf("malformed unresolved_remainder shape %s was accepted", malformed)
		}
	}
}
