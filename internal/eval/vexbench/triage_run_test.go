package vexbench_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/triage"
)

func promptForTest(t *testing.T, findingID string) triage.PromptInput {
	t.Helper()
	return triage.NewPromptInput("system instruction for "+findingID, []llm.ChatMessage{{Role: "user", Content: "pinned case data"}}, nil)
}

func roleForTest(t *testing.T, role, phase, model, family string) vexbench.VexTriageRoleRun {
	t.Helper()
	prompt := promptForTest(t, role)
	return vexbench.VexTriageRoleRun{
		Role:           role,
		Phase:          phase,
		SessionID:      role + "-session",
		RequestedModel: model,
		ReturnedModel:  model + "-rev",
		Family:         family,
		Attempts:       1,
		PromptHash:     prompt.PromptHash,
		PromptInput:    prompt,
		FinalContent:   `{"schema_version":"assessment.v4"}`,
		HasUsage:       true,
		Exchanges: []llm.ChatExchange{{
			RequestedModel: model,
			ReturnedModel:  model + "-rev",
			HasUsage:       true,
			Usage:          &llm.TokenUsage{PromptTokens: int64Ptr(10), CompletionTokens: int64Ptr(5), TotalTokens: int64Ptr(15)},
		}},
	}
}

func int64Ptr(v int64) *int64 { return &v }

func TestAgentRunProvenance(t *testing.T) {
	run := vexbench.VexTriageRun{
		SchemaVersion:       vexbench.VexTriageRunSchemaVersion,
		AttemptKey:          vexbench.ComputeAttemptKey(vexbench.AttemptKeyInput{FindingID: "vex-case", Arm: vexbench.ArmFull, Repeat: 1, InputBundleHash: "bundle", PreparedCaseHash: "case", FreezeHash: "freeze"}),
		FindingID:           "vex-case",
		Arm:                 vexbench.ArmFull,
		Repeat:              1,
		InputBundleHash:     "bundle",
		PreparedCaseHash:    "case",
		FreezeHash:          "freeze",
		CodeCommit:          "abc",
		Toolchain:           "go1.26",
		ToolRegistryVersion: "triage-readonly-tools/1",
		PromptHash:          promptForTest(t, "investigator").PromptHash,
		Model:               vexbench.ModelPin{RequestedModel: "investigator-model", Family: "family-a"},
		ReviewerModel:       &vexbench.ModelPin{RequestedModel: "reviewer-model", Family: "family-b"},
		Authorized:          true,
		Attempted:           true,
		Executed:            true,
		Status:              vexbench.StatusExecuted,
		Roles: []vexbench.VexTriageRoleRun{
			roleForTest(t, string(triage.SessionRoleInvestigator), string(triage.SessionPhaseInvestigation), "investigator-model", "family-a"),
			roleForTest(t, string(triage.SessionRoleReviewer), string(triage.SessionPhaseBlindReview), "reviewer-model", "family-b"),
			roleForTest(t, string(triage.SessionRoleReviewer), string(triage.SessionPhaseChallengeReview), "reviewer-model", "family-b"),
		},
		ExecutedAt: time.Now().UTC(),
	}
	run.ComputeUsage()
	if err := run.Validate(); err != nil {
		t.Fatalf("valid provenance rejected: %v", err)
	}
	if run.TotalTokens == nil || *run.TotalTokens != 45 {
		t.Fatalf("expected aggregated total tokens 45, got %v", run.TotalTokens)
	}
	if run.CostStatus != "unassessed" {
		t.Fatalf("expected unassessed cost without pricing, got %q", run.CostStatus)
	}
	// Role-specific models/families survive validation and are distinct.
	if run.Roles[0].RequestedModel == run.Roles[1].RequestedModel || run.Roles[0].Family == run.Roles[1].Family {
		t.Fatalf("role provenance collapsed to one model/family")
	}

	// A missing family must be rejected, never inferred from the model name.
	broken := run
	broken.Roles = append([]vexbench.VexTriageRoleRun(nil), run.Roles...)
	broken.Roles[1].Family = ""
	if err := broken.Validate(); err == nil || !strings.Contains(err.Error(), "family") {
		t.Fatalf("expected missing-family rejection, got %v", err)
	}

	// The single-agent arm cannot claim reviewer provenance.
	single := run
	single.Arm = vexbench.ArmSingleAgent
	if err := single.Validate(); err == nil {
		t.Fatal("expected single-agent record with reviewer roles to be rejected")
	}
}

func TestExecutionRunNeverClaimsUnattemptedExecution(t *testing.T) {
	run := vexbench.VexTriageRun{
		SchemaVersion:       vexbench.VexTriageRunSchemaVersion,
		AttemptKey:          "key",
		FindingID:           "vex-case",
		Arm:                 vexbench.ArmFull,
		Repeat:              1,
		ToolRegistryVersion: "tools",
		Model:               vexbench.ModelPin{RequestedModel: "m", Family: "f"},
		Authorized:          true,
		Status:              vexbench.StatusExecuted,
		Executed:            true,
	}
	if err := run.Validate(); err == nil {
		t.Fatal("expected executed status without attempted=true to be rejected")
	}
	run.Attempted = true
	if err := run.Validate(); err == nil {
		t.Fatal("expected executed status without role provenance to be rejected")
	}
}

func TestAttemptKeyImmutable(t *testing.T) {
	base := vexbench.AttemptKeyInput{FindingID: "vex-case", Arm: vexbench.ArmFull, Repeat: 1, InputBundleHash: "bundle", PreparedCaseHash: "case", FreezeHash: "freeze"}
	key := vexbench.ComputeAttemptKey(base)
	if key != vexbench.ComputeAttemptKey(base) {
		t.Fatal("attempt key is not deterministic")
	}
	for name, mutate := range map[string]func(*vexbench.AttemptKeyInput){
		"finding": func(in *vexbench.AttemptKeyInput) { in.FindingID = "other" },
		"arm":     func(in *vexbench.AttemptKeyInput) { in.Arm = vexbench.ArmSingleAgent },
		"repeat":  func(in *vexbench.AttemptKeyInput) { in.Repeat = 2 },
		"bundle":  func(in *vexbench.AttemptKeyInput) { in.InputBundleHash = "other" },
		"case":    func(in *vexbench.AttemptKeyInput) { in.PreparedCaseHash = "other" },
		"freeze":  func(in *vexbench.AttemptKeyInput) { in.FreezeHash = "other" },
	} {
		changed := base
		mutate(&changed)
		if got := vexbench.ComputeAttemptKey(changed); got == key {
			t.Fatalf("%s change did not change the attempt key", name)
		}
	}
}

func TestRunSaveRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vex-triage-run.json")
	run := vexbench.VexTriageRun{
		SchemaVersion:       vexbench.VexTriageRunSchemaVersion,
		AttemptKey:          "key",
		FindingID:           "vex-case",
		Arm:                 vexbench.ArmFull,
		Repeat:              1,
		ToolRegistryVersion: "tools",
		Model:               vexbench.ModelPin{RequestedModel: "m", Family: "f"},
		Authorized:          true,
		Attempted:           true,
		Executed:            true,
		Status:              vexbench.StatusExecuted,
		PromptHash:          "hash",
		Roles: []vexbench.VexTriageRoleRun{{
			Role: "investigator", Phase: "investigation", RequestedModel: "m", Family: "f",
			PromptHash: promptForTest(t, "x").PromptHash, PromptInput: promptForTest(t, "x"),
		}},
	}
	run.ComputeUsage()
	if err := run.Save(path); err != nil {
		t.Fatalf("first save: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run.FindingID = "other"
	if err := run.Save(path); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("overwrite refusal still changed the record")
	}
}

func TestFreezePinsBeforeScoredRuns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "freeze.json")
	want := vexbench.ExecutionFreeze{
		SchemaVersion:           "vex-triage-freeze.v1",
		InputBundleHash:         "bundle",
		CodeCommit:              "revision",
		ExecutableSHA256:        "exe",
		Image:                   "local-process",
		Toolchain:               "go1.26",
		ToolRegistryVersion:     "tools",
		PromptContract:          "prompt",
		PromptSchemaVersion:     "prompt-input.v1",
		AssessmentSchemaVersion: "assessment.v4",
		PolicyHash:              "policy",
		ScorerVersion:           "triage-score.v1",
		Investigator:            vexbench.ModelPin{RequestedModel: "investigator", Family: "a"},
		Reviewer:                &vexbench.ModelPin{RequestedModel: "reviewer", Family: "b"},
		Repeats:                 3,
		Arms:                    []string{vexbench.ArmFull, vexbench.ArmSingleAgent},
	}
	got, err := vexbench.LoadOrCreateFreeze(path, want)
	if err != nil {
		t.Fatalf("create freeze: %v", err)
	}
	if got.FrozenAt.IsZero() {
		t.Fatal("expected frozen_at to be pinned")
	}
	if _, err := vexbench.LoadOrCreateFreeze(path, want); err != nil {
		t.Fatalf("identical freeze must be admitted: %v", err)
	}
	changed := want
	changed.Reviewer = &vexbench.ModelPin{RequestedModel: "reviewer", Family: "c"}
	if _, err := vexbench.LoadOrCreateFreeze(path, changed); err == nil {
		t.Fatal("expected changed pin to be refused")
	}
	changed = want
	changed.Repeats = 2
	if _, err := vexbench.LoadOrCreateFreeze(path, changed); err == nil {
		t.Fatal("expected changed repeat count to be refused")
	}
}

type singleAgentScriptClient struct {
	reply string
	model string
	calls int
}

func (c *singleAgentScriptClient) Chat(context.Context, llm.ModelRole, string, []llm.ChatMessage, []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	c.calls++
	return llm.ChatMessage{Role: "assistant", Content: c.reply}, "stop", nil
}

func (c *singleAgentScriptClient) EffectiveModel(llm.ModelRole) string { return c.model }

func TestSingleAgentArmExecutesMatchedInvestigator(t *testing.T) {
	assessment := triage.AgentAssessment{
		SchemaVersion: triage.AssessmentV4SchemaVersion,
		FindingID:     "vex-single",
		Verdict:       triage.VerdictExploitable,
		Summary:       "fixture summary",
		Mechanism:     "fixture mechanism",
		Confidence:    triage.DecisionConfidence{Level: triage.DecisionConfidenceHigh, Reason: "direct inspection"},
		Claims: []triage.Claim{{
			ID: "c1", Statement: "the fixture source decides the conclusion",
			Basis: triage.PremiseInterpreted, Subject: "example.org/fixture", Scope: "captured snapshot",
			DecisionRelevant: true,
		}},
		ProposedAction: triage.HumanAction{
			Kind:             triage.HumanActionKeepOpen,
			Instruction:      "inspect further",
			Rationale:        "fixture",
			Scope:            "captured snapshot",
			DecisiveClaimIDs: []string{"c1"},
			ReconsiderWhen:   []string{"the captured snapshot changes"},
		},
	}
	reply, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	finding := triage.FindingInput{
		Finding: triage.Finding{
			SchemaVersion: triage.FindingSchemaVersion,
			FindingID:     "vex-single",
			Vulnerability: triage.Vulnerability{IDs: []string{"CVE-2026-9999"}},
			Component:     triage.Component{Name: "fixture", Package: "example.org/fixture", Version: "v1", Ecosystem: "go"},
			Target:        triage.Target{Repository: root, Revision: "rev1"},
		},
		SHA256: triage.ContentHash(`{"finding_id":"vex-single"}`),
	}
	snapshot := triage.SnapshotManifest{
		SchemaVersion:  triage.SnapshotSchemaVersion,
		FindingID:      "vex-single",
		Repository:     root,
		Revision:       "rev1",
		RevisionStatus: triage.FactValid,
		ContentHash:    "snap-hash",
		CreatedAt:      "2026-11-17T00:00:00Z",
	}
	pinned := triage.NewPinnedCase(finding, snapshot, triage.AgentMaterials{})
	tools := &triage.ReadOnlyTools{Snapshot: snapshot, Finding: finding}
	client := &singleAgentScriptClient{reply: string(reply), model: "investigator-model"}
	run, got, validation, err := vexbench.RunSingleAgent(context.Background(), vexbench.SingleAgentInput{
		Finding:  finding,
		Snapshot: snapshot,
		Pinned:   pinned,
		Tools:    tools,
		Client:   client,
		Model:    triage.SessionModel{RequestedModel: "investigator-model", Family: "family-a"},
		Limits:   triage.AgentLimits{MaxSteps: 1, MaxToolCalls: 2, MaxSourceBytes: 1 << 20, Timeout: 30 * time.Second},
	})
	if err != nil {
		t.Fatalf("single-agent run failed: %v", err)
	}
	if got.FindingID != "vex-single" || got.Verdict != triage.VerdictExploitable {
		t.Fatalf("unexpected assessment: %+v", got)
	}
	if validation.Status == triage.ValidationFailed {
		t.Fatalf("fact validation unexpectedly failed: %+v", validation.References)
	}
	if run.PromptHash == "" || run.FinalContent == "" {
		t.Fatal("single-agent prompt/output was not recorded")
	}
	role := vexbench.RoleFromSession(run)
	if err := role.Validate(); err != nil {
		t.Fatalf("single-agent role provenance invalid: %v", err)
	}
	if role.RequestedModel != "investigator-model" || role.Family != "family-a" {
		t.Fatalf("single-agent role model/family mismatch: %+v", role)
	}
	if !strings.Contains(run.PromptInput.System, "assessment.v4 ADDITIONS") {
		t.Fatal("single-agent prompt is not the shared assessment.v4 contract")
	}
	if !strings.Contains(run.PromptInput.System, "read_file") {
		t.Fatal("single-agent prompt does not carry the frozen tool surface")
	}
}
