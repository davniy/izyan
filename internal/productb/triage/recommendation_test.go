package triage

import (
	"encoding/json"
	"strings"
	"testing"
)

func recommendationScope() DecisionScope {
	return DecisionScope{
		Boundary:     DecisionBoundaryExactRecords,
		SnapshotHash: "snapshot-caddy",
		Records:      []AdvisoryRecordRef{{ID: "GHSA-j972-j939-p2v3", SHA256: strings.Repeat("a", 64)}},
	}
}

func recommendationAssessment(kind HumanActionKind) AgentAssessment {
	action := HumanAction{
		Kind:             kind,
		Instruction:      "keep the finding open pending an observed instance fact",
		Rationale:        "the pinned dependency is affected but the deployment build is unrecorded",
		Scope:            "captured product snapshot",
		DecisiveClaimIDs: []string{"c1", "c2"},
		ReconsiderWhen:   []string{"a recorded build resolves the fixed dependency"},
	}
	return AgentAssessment{
		SchemaVersion: AssessmentV4SchemaVersion,
		FindingID:     "vex-caddy",
		Verdict:       VerdictExploitable,
		Claims: []Claim{
			{ID: "c1", Statement: "go.mod requires the dependency", Basis: PremiseMeasured, Subject: "dependency", Scope: "source", DecisionRelevant: true},
			{ID: "c2", Statement: "github.com/quic-go/quic-go v0.50.0 is within the advisory's affected range", Basis: PremiseMeasured, Subject: "github.com/quic-go/quic-go", Scope: "advisory", DecisionRelevant: true},
			{ID: "c5", Statement: "the HTTP/3 listener is reachable by untrusted clients", Basis: PremiseInterpreted, Subject: "modules/caddyhttp", Scope: "source", DecisionRelevant: true},
		},
		Evidence:       []EvidenceRef{{ID: "e1", Kind: "observation", Locator: "obs:obs-0001"}},
		ProposedAction: action,
	}
}

func TestBuildRecommendationArtifactCaddy(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-caddy",
		RunID:                      "run-caddy",
		SnapshotHash:               "snapshot-caddy",
		Scope:                      recommendationScope(),
		InvestigatorAssessment:     recommendationAssessment(HumanActionKeepOpen),
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 &fact,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("kind = %s, want REMEDIATE", rec.RecommendationKind)
	}
	if !strings.Contains(rec.Instruction, "v0.50.1") {
		t.Fatalf("instruction does not name the fixed version: %s", rec.Instruction)
	}
	if !strings.Contains(rec.Rationale, "DECLARED_REQUIREMENT") {
		t.Fatalf("rationale does not carry the version basis: %s", rec.Rationale)
	}
	if len(rec.ConditionalAlternatives) != 3 {
		t.Fatalf("alternatives = %d, want 3", len(rec.ConditionalAlternatives))
	}
	wantPredicates := []RecommendationAlternativePredicate{
		RecommendationAlternativeAffectedReachable,
		RecommendationAlternativeAffectedInaccessible,
		RecommendationAlternativeFixedOrUnknown,
	}
	for i, want := range wantPredicates {
		if rec.ConditionalAlternatives[i].Predicate != want {
			t.Fatalf("alternative %d = %s, want %s", i, rec.ConditionalAlternatives[i].Predicate, want)
		}
		if !rec.ConditionalAlternatives[i].Hypothetical {
			t.Fatalf("alternative %d is not hypothetical", i)
		}
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("recommendation invalid: %v", err)
	}
}

func TestBuildRecommendationArtifactContradictionGate(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	contradicted := func(assessment AgentAssessment, claimID, subject, basis, role string) *VerificationReport {
		assertion := ClaimCheckAssertion{
			ID: "check-" + claimID, ClaimID: claimID,
			Predicate: "applicability.version_in_range",
			Subject:   ClaimCheckSubject{Kind: "module", Name: subject},
			Parameters: map[string]string{
				"module": subject, "resolved_version": "v0.50.0", "version_basis": basis,
			},
		}
		return &VerificationReport{Checks: []ClaimCheckResult{{
			Owner: VerificationOwner{
				Role:           VerificationRole(role),
				AssessmentHash: CanonicalAgentAssessmentHash(assessment),
			},
			Assertion: assertion,
			Status:    ClaimCheckContradicted,
		}}}
	}
	input := func(assessment AgentAssessment, report *VerificationReport) RecommendationBuildInput {
		return RecommendationBuildInput{
			FindingID: "vex-caddy", RunID: "run-caddy", SnapshotHash: "snapshot-caddy",
			Scope: recommendationScope(), InvestigatorAssessment: assessment,
			InvestigatorAssessmentHash: CanonicalAgentAssessmentHash(assessment),
			VerificationReportHash:     "verification-hash",
			Dependency:                 &fact, Verification: report,
		}
	}
	source := recommendationAssessment(HumanActionKeepOpen)
	if _, err := BuildRecommendationArtifact(input(source, contradicted(source, "c2", fact.ModulePath, string(fact.VersionBasis), "INVESTIGATOR"))); err == nil || !strings.Contains(err.Error(), "source premise") {
		t.Fatalf("source contradiction err = %v", err)
	}

	assessment := recommendationAssessment(HumanActionKeepOpen)
	assessment.ProposedAction.DecisiveClaimIDs = []string{"c1", "c2", "c5"}
	rec, err := BuildRecommendationArtifact(input(assessment, contradicted(assessment, "c5", "modules/caddyhttp", "DECLARED_REQUIREMENT", "INVESTIGATOR")))
	if err != nil {
		t.Fatalf("listener contradiction blocked REMEDIATE: %v", err)
	}
	if rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("listener contradiction changed kind to %s", rec.RecommendationKind)
	}

	blind := contradicted(assessment, "c2", fact.ModulePath, string(fact.VersionBasis), "BLIND_REVIEWER")
	rec, err = BuildRecommendationArtifact(input(assessment, blind))
	if err != nil || rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("blind claim-id collision changed REMEDIATE: kind=%s err=%v", rec.RecommendationKind, err)
	}

	buildScoped := contradicted(assessment, "c2", fact.ModulePath, string(DependencyBasisResolvedBuild), "INVESTIGATOR")
	rec, err = BuildRecommendationArtifact(input(assessment, buildScoped))
	if err != nil || rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("build-scoped contradiction suppressed REMEDIATE: kind=%s err=%v", rec.RecommendationKind, err)
	}

	assessment.ClaimCheckAssertions = []ClaimCheckAssertion{{
		ID: "check-c2", ClaimID: "c2", Predicate: "applicability.version_in_range",
		Subject:    ClaimCheckSubject{Kind: "module", Name: fact.ModulePath},
		Parameters: map[string]string{"version_basis": string(fact.VersionBasis)},
	}}
	merged := &VerificationReport{Contradictions: []VerificationContradiction{{
		ID: "challenge-check:check-c2", ClaimID: "c2", AssertionID: "check-c2",
		Summary: "challenge evidence", EvidenceRefs: []string{"obs-dep"},
	}}}
	if _, err := BuildRecommendationArtifact(input(assessment, merged)); err == nil || !strings.Contains(err.Error(), "source premise") {
		t.Fatalf("challenge-linked contradiction err = %v", err)
	}
}

func TestMergeChallengeContradictionsPreservesAssertionLink(t *testing.T) {
	// The preliminary report owns the candidate assertion namespace; the
	// challenge check is evaluated from the same frozen assertions.
	baseOwner := VerificationOwner{
		Role:           VerificationRoleInvestigator,
		AssessmentHash: "investigator-assessment",
		SessionID:      "investigator-session",
	}
	base := NewVerificationReport("vex-caddy", "snapshot-caddy", "build", []ClaimCheckResult{{
		Owner:     baseOwner,
		Assertion: ClaimCheckAssertion{ID: "check-c2", ClaimID: "c2"},
		Status:    ClaimCheckConfirmed,
		Reason:    "fixture check",
	}}, nil)
	challenge := NewVerificationReport("vex-caddy", "snapshot-caddy", "build", []ClaimCheckResult{{
		Assertion:    ClaimCheckAssertion{ID: "check-c2", ClaimID: "c2"},
		Status:       ClaimCheckContradicted,
		EvidenceRefs: []string{"obs-challenge"},
	}}, nil)
	merged := MergeChallengeContradictions(base, challenge)
	if len(merged.Contradictions) != 1 {
		t.Fatalf("merged contradictions = %+v", merged.Contradictions)
	}
	contradiction := merged.Contradictions[0]
	if contradiction.AssertionID != "check-c2" || contradiction.ClaimID != "c2" {
		t.Fatalf("challenge assertion link lost: %+v", contradiction)
	}
	if contradiction.Owner == nil || contradiction.Owner.key() != baseOwner.key() {
		t.Fatalf("challenge assertion owner not resolved to the preliminary report: %+v", contradiction.Owner)
	}
}

func TestBuildRecommendationArtifactRefusesContradictoryReduction(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	_, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-caddy",
		RunID:                      "run-caddy",
		SnapshotHash:               "snapshot-caddy",
		Scope:                      recommendationScope(),
		InvestigatorAssessment:     recommendationAssessment(HumanActionClose),
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 &fact,
	})
	if err == nil || !strings.Contains(err.Error(), "contradicts") {
		t.Fatalf("contradictory reduction err = %v", err)
	}
}

func TestBuildRecommendationArtifactRejectsUndeclaredAlternativeRef(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	assessment := recommendationAssessment(HumanActionKeepOpen)
	assessment.ProposedAction.DecisiveClaimIDs = []string{"c-missing"}
	_, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-caddy",
		RunID:                      "run-caddy",
		SnapshotHash:               "snapshot-caddy",
		Scope:                      recommendationScope(),
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 &fact,
	})
	if err == nil || !strings.Contains(err.Error(), "undeclared evidence reference") {
		t.Fatalf("undeclared reference err = %v", err)
	}
}

func TestRecommendationArtifactRejectsAuthorityAndStaysHypothetical(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-caddy",
		RunID:                      "run-caddy",
		SnapshotHash:               "snapshot-caddy",
		Scope:                      recommendationScope(),
		InvestigatorAssessment:     recommendationAssessment(HumanActionKeepOpen),
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 &fact,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["authority"] = "NONE"
	bad, _ := json.Marshal(doc)
	var decoded RecommendationArtifact
	if err := json.Unmarshal(bad, &decoded); err == nil || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("authority field accepted: %v", err)
	}

	rec.ConditionalAlternatives[0].Hypothetical = false
	rec.Hash = CanonicalRecommendationHash(rec)
	if err := rec.Validate(); err == nil || !strings.Contains(err.Error(), "hypothetical") {
		t.Fatalf("non-hypothetical alternative accepted: %v", err)
	}
}

func TestRenderAgentDecisionRecommendationFirst(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-caddy",
		RunID:                      "run-caddy",
		SnapshotHash:               "snapshot-caddy",
		Scope:                      recommendationScope(),
		InvestigatorAssessment:     recommendationAssessment(HumanActionKeepOpen),
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 &fact,
	})
	if err != nil {
		t.Fatal(err)
	}
	pkg := AgentDecisionPackage{
		SchemaVersion: DecisionPackageV5SchemaVersion,
		RunID:         "run-caddy",
		FindingID:     "vex-caddy",
		ExecutionMode: "ci",
		DecisionMode:  DecisionModeAgentAuto,
		Scope:         recommendationScope(),
		Resolution: FinalResolution{
			SchemaVersion:              FinalResolutionSchemaVersion,
			DecisionMode:               DecisionModeAgentAuto,
			Outcome:                    ResolutionOutcomeHumanRequired,
			Action:                     ResolutionActionObtainEvidence,
			Authority:                  ResolutionAuthorityNone,
			Scope:                      recommendationScope(),
			ReasonCodes:                []string{ReasonHumanReviewRequired},
			InvestigatorAssessmentHash: "investigator-hash",
			VerificationReportHash:     "verification-hash",
		},
		Recommendation: &rec,
	}
	md := string(RenderAgentDecisionMarkdown(pkg))
	recIndex := strings.Index(md, "## Recommendation (non-dispatchable)")
	finalIndex := strings.Index(md, "## Final resolution (code-owned)")
	if recIndex < 0 || finalIndex < 0 || recIndex > finalIndex {
		t.Fatalf("recommendation is not rendered first:\n%s", md)
	}
	for _, want := range []string{"REMEDIATE", "v0.50.1", "BUILD_AFFECTED_LISTENER_REACHABLE", "BUILD_AFFECTED_LISTENER_DISABLED_OR_INACCESSIBLE", "BUILD_FIXED_OR_LISTENER_UNKNOWN", "HUMAN_REQUIRED", "OBTAIN_EVIDENCE"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "outbox") {
		t.Fatalf("report exposes an outbox representation:\n%s", md)
	}
	if strings.Contains(md, "recommendation: **CLOSE**") || strings.Contains(md, "Recommendation: **CLOSE**") {
		t.Fatalf("report presents a reduction as the recommendation:\n%s", md)
	}
}

func TestDependencyRecommendationPromptHasNoVersionQuestion(t *testing.T) {
	p := BuildAssessmentV4Prompt(nil, false)
	if !strings.Contains(p, "check_dependency_applicability") {
		t.Fatal("prompt does not advertise the pinned dependency tool")
	}
	if !strings.Contains(p, "never comes from the operator") {
		t.Fatal("prompt does not forbid a version question")
	}
	for _, banned := range []string{"which version", "provide the version", "ask the operator for the version", "supply the dependency version"} {
		if strings.Contains(strings.ToLower(p), banned) {
			t.Fatalf("prompt asks for a version: %q", banned)
		}
	}
}
