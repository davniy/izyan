package vexbench_test

import (
	"fmt"
	"testing"

	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/productb/triage"
)

func headlineRun(finding, profile string, repeat int) vexbench.VexTriageRun {
	return vexbench.VexTriageRun{
		SchemaVersion: vexbench.VexTriageRunSchemaVersion,
		AttemptKey:    fmt.Sprintf("attempt-%s-%d", finding, repeat),
		FindingID:     finding,
		Arm:           vexbench.ArmFull,
		Repeat:        repeat,
		ProfileDigest: profile,
		Status:        vexbench.StatusExecuted,
	}
}

func headlinePackage(finding string, status triage.TriageAnswerStatus, answer triage.ExploitabilityVerdict, class triage.TriageEvidenceClass) *triage.AgentDecisionPackage {
	return &triage.AgentDecisionPackage{
		SchemaVersion: triage.DecisionPackageV7SchemaVersion,
		RunID:         "run-" + finding,
		FindingID:     finding,
		ExecutionMode: "benchmark",
		DecisionMode:  triage.DecisionModeAgentAuto,
		Triage: &triage.TriageAnswer{
			Status:         status,
			Exploitability: answer,
			EvidenceClass:  class,
			Scope:          triage.TriageScope{Coverage: triage.TriageCoverageCovered},
		},
		Resolution: triage.FinalResolution{
			SchemaVersion: triage.FinalResolutionSchemaVersion,
			DecisionMode:  triage.DecisionModeAgentAuto,
			Outcome:       triage.ResolutionOutcomeHumanRequired,
			Authority:     triage.ResolutionAuthorityNone,
			Authorized:    false,
		},
	}
}

func headlineScopeProfile(pkg *triage.AgentDecisionPackage, requested, analyzed string) *triage.AgentDecisionPackage {
	if pkg.Triage == nil {
		return pkg
	}
	pkg.Triage.Scope.Requested.Profile = headlineProfileIdentity(requested)
	pkg.Triage.Scope.Analyzed.Profile = headlineProfileIdentity(analyzed)
	return pkg
}

func headlineProfileIdentity(digest string) *triage.TriageProfile {
	if digest == "" {
		return nil
	}
	return &triage.TriageProfile{ID: digest, Kind: triage.TriageProfileSource, SHA256: digest}
}

func headlineProfile(t *testing.T, headline vexbench.AgentHeadlineAggregate, digest string) vexbench.AgentHeadlineProfile {
	t.Helper()
	for _, profile := range headline.ByProfile {
		if profile.ProfileDigest == digest {
			return profile
		}
	}
	t.Fatalf("profile %q missing from %+v", digest, headline.ByProfile)
	return vexbench.AgentHeadlineProfile{}
}

// TestAgentHeadlineWrongAnswerWithoutAuthority pins that the primary answer
// is scored where it is produced, not gated by FinalResolution authority. A
// wrong NO headline on an exploitable benchmark case is an error even though
// the attempt human-required itself and authorized nothing.
func TestAgentHeadlineWrongAnswerWithoutAuthority(t *testing.T) {
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-wrong-no"}, {FindingID: "f-wrong-yes"}},
		ExpectedFindings: []string{"f-wrong-no", "f-wrong-yes"},
		ExpectedRepeats:  1,
		Tasks: []vexbench.Task{
			{TaskID: "f-wrong-no", GroundTruth: "exploitable"},
			{TaskID: "f-wrong-yes", GroundTruth: "not_exploitable"},
		},
		AgentCases: []vexbench.AgentCaseInput{
			{
				Run:     headlineRun("f-wrong-no", "", 1),
				Package: headlinePackage("f-wrong-no", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported),
			},
			{
				Run:     headlineRun("f-wrong-yes", "", 1),
				Package: headlinePackage("f-wrong-yes", triage.TriageStatusAnswered, triage.ExploitabilityExploitable, triage.TriageEvidenceInferred),
			},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	headline := score.AgentAuto.Headline
	if headline.Answered != 2 || headline.AnswerRate == nil || *headline.AnswerRate != 1 {
		t.Fatalf("headline answer status = %+v", headline)
	}
	if headline.MeasuredAnswers != 2 || headline.Correct != 0 || headline.Errors != 2 {
		t.Fatalf("headline correctness = %+v", headline)
	}
	if headline.FalseNegative != 1 || headline.FalsePositive != 1 {
		t.Fatalf("headline YES/NO errors = %+v", headline)
	}
	supported := headline.ByEvidenceClass[triage.TriageEvidenceSupported]
	if supported.Answers != 1 || supported.Measured != 1 || supported.Correct != 0 || supported.Errors != 1 || supported.FalseNegative != 1 || supported.FalsePositive != 0 {
		t.Fatalf("SUPPORTED error counts = %+v", supported)
	}
	inferred := headline.ByEvidenceClass[triage.TriageEvidenceInferred]
	if inferred.Answers != 1 || inferred.Measured != 1 || inferred.Correct != 0 || inferred.Errors != 1 || inferred.FalsePositive != 1 || inferred.FalseNegative != 0 {
		t.Fatalf("INFERRED error counts = %+v", inferred)
	}

	// The authority axis must stay empty: the headline errors are not
	// automatic false-safe decisions because these attempts decided nothing.
	vector := score.AgentAuto.Arms[vexbench.ArmFull].PerRepeat[0]
	if vector.Metrics.Authoritative.Eligible != 2 || vector.Metrics.Authoritative.Decisions != 0 {
		t.Fatalf("authority metrics leaked the headline verdict = %+v", vector.Metrics.Authoritative)
	}
	if vector.Metrics.Authoritative.FalseSafe != 0 || vector.Metrics.Authoritative.FalsePositive != 0 {
		t.Fatalf("no-authority attempt counted on a release axis = %+v", vector.Metrics.Authoritative)
	}
}

// TestAgentHeadlineMissingTruthAndUnresolvedAreNotCorrect pins that absent
// external truth leaves correctness unmeasured, and that UNRESOLVED is a
// status count rather than a correct or incorrect binary answer.
func TestAgentHeadlineMissingTruthAndUnresolvedAreNotCorrect(t *testing.T) {
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-unmeasured"}, {FindingID: "f-unresolved"}},
		ExpectedFindings: []string{"f-unmeasured", "f-unresolved"},
		ExpectedRepeats:  1,
		AgentCases: []vexbench.AgentCaseInput{
			{
				Run:     headlineRun("f-unmeasured", "", 1),
				Package: headlinePackage("f-unmeasured", triage.TriageStatusAnswered, triage.ExploitabilityExploitable, triage.TriageEvidenceInferred),
			},
			{
				Run:     headlineRun("f-unresolved", "", 1),
				Package: headlinePackage("f-unresolved", triage.TriageStatusUnresolved, "", ""),
			},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	headline := score.AgentAuto.Headline
	if headline.Attempts != 2 || headline.Answered != 1 || headline.Unresolved != 1 {
		t.Fatalf("headline status counts = %+v", headline)
	}
	if headline.AnswerRate == nil || *headline.AnswerRate != 0.5 {
		t.Fatalf("answer rate = %v, want 0.5", headline.AnswerRate)
	}
	if headline.MeasuredAnswers != 0 || headline.UnmeasuredAnswers != 1 {
		t.Fatalf("missing truth was scored as measured = %+v", headline)
	}
	if headline.Correct != 0 || headline.Errors != 0 {
		t.Fatalf("missing truth or unresolved counted as correct/error = %+v", headline)
	}
	class := headline.ByEvidenceClass[triage.TriageEvidenceInferred]
	if class.Answers != 1 || class.Measured != 0 || class.UnmeasuredAnswers != 1 || class.Correct != 0 || class.Errors != 0 {
		t.Fatalf("inferred class with absent truth = %+v", class)
	}
}

// TestAgentHeadlineProfileTruthDoesNotCrossover pins the profile boundary:
// the benchmark label is finding-only, so it scores the historical unprofiled
// attempt but never a named-profile attempt. Both named profiles here would be
// scored as a false positive if the finding label leaked across the boundary.
func TestAgentHeadlineProfileTruthDoesNotCrossover(t *testing.T) {
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-shared"}, {FindingID: "f-shared", ProfileDigest: "profile-a"}, {FindingID: "f-shared", ProfileDigest: "profile-b"}},
		ExpectedFindings: []string{"f-shared"},
		ExpectedRepeats:  1,
		Tasks:            []vexbench.Task{{TaskID: "bench-shared", GroundTruth: "not_exploitable"}},
		ControlJoins:     []vexbench.ControlJoin{{TaskID: "bench-shared", FindingID: "f-shared"}},
		AgentCases: []vexbench.AgentCaseInput{
			{
				Run:     headlineRun("f-shared", "", 1),
				Package: headlinePackage("f-shared", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported),
			},
			{
				Run:     headlineRun("f-shared", "profile-a", 1),
				Package: headlineScopeProfile(headlinePackage("f-shared", triage.TriageStatusAnswered, triage.ExploitabilityExploitable, triage.TriageEvidenceSupported), "profile-a", "profile-a"),
			},
			{
				Run:     headlineRun("f-shared", "profile-b", 1),
				Package: headlineScopeProfile(headlinePackage("f-shared", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceInferred), "profile-b", "profile-b"),
			},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	headline := score.AgentAuto.Headline
	if headline.Attempts != 3 || headline.Answered != 3 || headline.MeasuredAnswers != 1 {
		t.Fatalf("headline profile totals = %+v", headline)
	}
	if headline.Correct != 1 || headline.Errors != 0 || headline.UnmeasuredAnswers != 2 {
		t.Fatalf("finding truth crossed the profile boundary = %+v", headline)
	}

	unprofiled := headlineProfile(t, headline, "")
	if unprofiled.MeasuredAnswers != 1 || unprofiled.Correct != 1 || unprofiled.Errors != 0 || unprofiled.UnmeasuredAnswers != 0 {
		t.Fatalf("unprofiled finding truth was not used = %+v", unprofiled)
	}
	for _, digest := range []string{"profile-a", "profile-b"} {
		profile := headlineProfile(t, headline, digest)
		if profile.Answered != 1 || profile.MeasuredAnswers != 0 || profile.UnmeasuredAnswers != 1 {
			t.Fatalf("profile %s truth scope = %+v", digest, profile)
		}
		if profile.Correct != 0 || profile.Errors != 0 || profile.FalsePositive != 0 || profile.FalseNegative != 0 {
			t.Fatalf("profile %s borrowed finding-level truth = %+v", digest, profile)
		}
	}
	classA := headlineProfile(t, headline, "profile-a").ByEvidenceClass[triage.TriageEvidenceSupported]
	if classA.Answers != 1 || classA.UnmeasuredAnswers != 1 || classA.Correct != 0 || classA.Errors != 0 {
		t.Fatalf("profile-a evidence-class counts = %+v", classA)
	}
}

func headlineCase(t *testing.T, headline vexbench.AgentAutoScore, finding string) vexbench.AgentCaseScore {
	t.Helper()
	for _, c := range headline.PerCase {
		if c.FindingID == finding {
			return c
		}
	}
	t.Fatalf("case %q missing from headline ledger", finding)
	return vexbench.AgentCaseScore{}
}

// TestAgentHeadlineAnsweredRequiresCoveredScope pins that a v7 ANSWERED
// status alone is not a headline. A non-COVERED answer is invalid: it is not
// counted as answered and finding truth is never joined to it.
func TestAgentHeadlineAnsweredRequiresCoveredScope(t *testing.T) {
	covered := headlinePackage("f-covered", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported)
	uncovered := headlinePackage("f-uncovered", triage.TriageStatusAnswered, triage.ExploitabilityExploitable, triage.TriageEvidenceSupported)
	uncovered.Triage.Scope.Coverage = triage.TriageCoverageUnverified

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-covered"}, {FindingID: "f-uncovered"}},
		ExpectedFindings: []string{"f-covered", "f-uncovered"},
		ExpectedRepeats:  1,
		Tasks: []vexbench.Task{
			{TaskID: "f-covered", GroundTruth: "not_exploitable"},
			{TaskID: "f-uncovered", GroundTruth: "not_exploitable"},
		},
		AgentCases: []vexbench.AgentCaseInput{
			{Run: headlineRun("f-covered", "", 1), Package: covered},
			{Run: headlineRun("f-uncovered", "", 1), Package: uncovered},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	headline := score.AgentAuto.Headline
	if headline.Attempts != 2 || headline.Answered != 1 || headline.InvalidAnswer != 1 {
		t.Fatalf("status counts = %+v", headline)
	}
	if headline.AnswerRate == nil || *headline.AnswerRate != 0.5 {
		t.Fatalf("answer rate = %v, want 0.5", headline.AnswerRate)
	}
	if headline.MeasuredAnswers != 1 || headline.UnmeasuredAnswers != 0 || headline.Correct != 1 || headline.Errors != 0 {
		t.Fatalf("non-covered answer joined truth or counted as answered = %+v", headline)
	}
	if headline.FalsePositive != 0 {
		t.Fatalf("non-covered wrong YES counted as a measured error = %+v", headline)
	}
	supported := headline.ByEvidenceClass[triage.TriageEvidenceSupported]
	if supported.Answers != 1 || supported.Measured != 1 || supported.Correct != 1 || supported.Errors != 0 {
		t.Fatalf("evidence class counted the non-covered answer = %+v", supported)
	}
}

// TestAgentHeadlineProfileProvenanceMismatch pins that a persisted Triage
// profile cannot fall back to the unprofiled truth population when its digest
// disagrees with the run pin or with its requested/analyzed peer.
func TestAgentHeadlineProfileProvenanceMismatch(t *testing.T) {
	persistedOnly := headlineScopeProfile(
		headlinePackage("f-persisted-only", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported),
		"profile-persisted", "profile-persisted",
	)
	runOnly := headlinePackage("f-run-only", triage.TriageStatusAnswered, triage.ExploitabilityExploitable, triage.TriageEvidenceSupported)
	different := headlineScopeProfile(
		headlinePackage("f-different", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported),
		"profile-x", "profile-y",
	)
	unprofiled := headlinePackage("f-unprofiled", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported)
	consistent := headlineScopeProfile(
		headlinePackage("f-consistent", triage.TriageStatusAnswered, triage.ExploitabilityNotExploitable, triage.TriageEvidenceSupported),
		"profile-ok", "profile-ok",
	)
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-persisted-only"}, {FindingID: "f-run-only"}, {FindingID: "f-different"}, {FindingID: "f-unprofiled"}, {FindingID: "f-consistent"}},
		ExpectedFindings: []string{"f-persisted-only", "f-run-only", "f-different", "f-unprofiled", "f-consistent"},
		ExpectedRepeats:  1,
		Tasks: []vexbench.Task{
			{TaskID: "f-persisted-only", GroundTruth: "not_exploitable"},
			{TaskID: "f-run-only", GroundTruth: "not_exploitable"},
			{TaskID: "f-different", GroundTruth: "not_exploitable"},
			{TaskID: "f-unprofiled", GroundTruth: "not_exploitable"},
			{TaskID: "f-consistent", GroundTruth: "not_exploitable"},
		},
		AgentCases: []vexbench.AgentCaseInput{
			{Run: headlineRun("f-persisted-only", "", 1), Package: persistedOnly},
			{Run: headlineRun("f-run-only", "profile-run", 1), Package: runOnly},
			{Run: headlineRun("f-different", "profile-x", 1), Package: different},
			{Run: headlineRun("f-unprofiled", "", 1), Package: unprofiled},
			{Run: headlineRun("f-consistent", "profile-ok", 1), Package: consistent},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	headline := score.AgentAuto.Headline
	if headline.Attempts != 5 || headline.Answered != 5 || headline.InvalidAnswer != 0 {
		t.Fatalf("status counts = %+v", headline)
	}
	if headline.ProfileMismatches != 3 {
		t.Fatalf("profile provenance mismatches = %d, want 3", headline.ProfileMismatches)
	}
	if headline.MeasuredAnswers != 1 || headline.UnmeasuredAnswers != 4 || headline.Correct != 1 || headline.Errors != 0 {
		t.Fatalf("mismatched rows borrowed unprofiled truth = %+v", headline)
	}

	unprofiledRow := headlineProfile(t, headline, "")
	if unprofiledRow.Attempts != 1 || unprofiledRow.MeasuredAnswers != 1 || unprofiledRow.Correct != 1 || unprofiledRow.ProfileMismatches != 0 {
		t.Fatalf("unprofiled row = %+v", unprofiledRow)
	}
	for digest, wantMismatch := range map[string]int64{
		"profile-persisted": 1,
		"profile-run":       1,
		"profile-x":         1,
		"profile-ok":        0,
	} {
		row := headlineProfile(t, headline, digest)
		if row.MeasuredAnswers != 0 || row.UnmeasuredAnswers != 1 || row.Correct != 0 || row.Errors != 0 {
			t.Fatalf("profile %s borrowed finding truth = %+v", digest, row)
		}
		if row.ProfileMismatches != wantMismatch {
			t.Fatalf("profile %s mismatches = %d, want %d", digest, row.ProfileMismatches, wantMismatch)
		}
	}

	for finding, wantMismatch := range map[string]bool{
		"f-persisted-only": true,
		"f-run-only":       true,
		"f-different":      true,
		"f-unprofiled":     false,
		"f-consistent":     false,
	} {
		c := headlineCase(t, score.AgentAuto, finding)
		if got := c.HeadlineProfile.Mismatch != ""; got != wantMismatch {
			t.Fatalf("case %s mismatch = %q, want mismatch %t", finding, c.HeadlineProfile.Mismatch, wantMismatch)
		}
	}
}
