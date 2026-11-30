package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reportFixtureDecision(verdict Verdict, category Category) *Decision {
	return &Decision{
		SchemaVersion: SchemaVersion,
		Case: CaseInfo{
			CVE:        "CVE-2024-0001",
			RepoPath:   "/repos/product",
			Commit:     "0123456789abcdef",
			MainModule: "example.com/product",
		},
		Verdict:    verdict,
		Category:   category,
		Summary:    "The vulnerable symbol is not reachable from first-party code.",
		Confidence: "high",
		Claims: []Claim{{
			ID:        "c1",
			Statement: "ServeAgent | pipeline is absent from first party",
			Role:      RoleDecisive,
			Check:     CheckAbsence,
			Subject:   "ServeAgent",
			Scope:     ScopeFirstParty,
			Status:    StatusVerified,
			Reason:    `search ServeAgent scope=first_party hits=0`,
		}},
		OpenQuestions: []string{"Is the binary built with the affected tags?"},
		Policy: PolicyResult{
			Accepted:         verdict != VerdictUnknown,
			DecisiveVerified: 1,
			Reasons:          []string{"decisive claim c1 refuted"},
		},
		Model:     ModelInfo{Requested: "requested-model", Returned: "returned-model"},
		Usage:     Usage{LLMCalls: 3, ToolCalls: 2, PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120, SlowestCallMS: 400},
		ElapsedMS: 1234,
		Timing:    Timing{ScanMS: 100, ModelMS: 1000, FallbackMS: 134},
	}
}

func TestWriteReportArtifacts(t *testing.T) {
	cases := []struct {
		name          string
		verdict       Verdict
		category      Category
		wantStatus    string
		justification string
		action        string
	}{
		{
			name:       "exploitable",
			verdict:    VerdictExploitable,
			category:   CategoryVulnerable,
			wantStatus: "affected",
			action:     "Patch: update the affected module to a fixed version and re-check the call site.",
		},
		{
			name:          "not present",
			verdict:       VerdictNotAffected,
			category:      CategoryCodeNotPresent,
			wantStatus:    "not_affected",
			justification: "component_not_present",
			action:        "Close the ticket: code_not_present is verified by the cited measurements.",
		},
		{
			name:          "not reachable",
			verdict:       VerdictNotAffected,
			category:      CategoryCodeNotReachable,
			wantStatus:    "not_affected",
			justification: "vulnerable_code_not_in_execute_path",
			action:        "Close the ticket: code_not_reachable is verified by the cited measurements.",
		},
		{
			name:          "runtime protected",
			verdict:       VerdictNotAffected,
			category:      CategoryRuntimeProtected,
			wantStatus:    "not_affected",
			justification: "vulnerable_code_cannot_be_controlled_by_adversary",
			action:        "Close the ticket: runtime_protected is verified by the cited measurements.",
		},
		{
			name:       "unknown",
			verdict:    VerdictUnknown,
			category:   CategoryCodeNotReachable,
			wantStatus: "under_investigation",
			action:     "Needs human review: decisive claim c1 refuted.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			d := reportFixtureDecision(tc.verdict, tc.category)
			if tc.verdict != VerdictUnknown {
				d.Policy.Reasons = nil
			}
			if err := WriteReport(dir, d); err != nil {
				t.Fatalf("WriteReport: %v", err)
			}
			for _, name := range []string{"decision.json", "decision.md", "vex.json"} {
				path := filepath.Join(dir, name)
				info, err := os.Stat(path)
				if err != nil {
					t.Fatalf("%s missing: %v", name, err)
				}
				if info.Size() == 0 {
					t.Fatalf("%s is empty", name)
				}
			}

			var got Decision
			raw, err := os.ReadFile(filepath.Join(dir, "decision.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("decision.json: %v", err)
			}
			if got.Verdict != tc.verdict || got.Category != tc.category {
				t.Fatalf("decision.json verdict/category = %s/%s", got.Verdict, got.Category)
			}
			if len(got.Claims) != 1 || got.Claims[0].Status != StatusVerified {
				t.Fatalf("claim status lost in decision.json: %+v", got.Claims)
			}

			md, err := os.ReadFile(filepath.Join(dir, "decision.md"))
			if err != nil {
				t.Fatal(err)
			}
			card := string(md)
			for _, want := range []string{
				"# CVE-2024-0001 — " + string(tc.verdict) + " (" + string(tc.category) + ")",
				"**Action:** " + tc.action,
				"| # | claim | check | scope | status | reason |",
				"| c1 |",
				"## Open questions",
				"## Measurement",
				"- llm calls: 3",
				"- tool calls: 2",
				"- tokens: prompt=100 completion=20 total=120",
				"- elapsed: 1234 ms (scan 100, model 1000, second investigators 134)",
				"- slowest model call: 400 ms",
			} {
				if !strings.Contains(card, want) {
					t.Fatalf("decision.md missing %q\n%s", want, card)
				}
			}
			if !strings.Contains(card, `\|`) {
				t.Fatalf("table pipe in claim text was not escaped:\n%s", card)
			}

			var vex vexDocument
			raw, err = os.ReadFile(filepath.Join(dir, "vex.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &vex); err != nil {
				t.Fatalf("vex.json: %v", err)
			}
			if vex.Context != "https://openvex.dev/ns/v0.2.0" || vex.Version != 1 {
				t.Fatalf("vex header = %+v", vex)
			}
			if len(vex.Statements) != 1 {
				t.Fatalf("vex statements = %d", len(vex.Statements))
			}
			st := vex.Statements[0]
			if st.Vulnerability.Name != "CVE-2024-0001" {
				t.Fatalf("vex vulnerability = %+v", st.Vulnerability)
			}
			if st.Status != tc.wantStatus {
				t.Fatalf("vex status = %q want %q", st.Status, tc.wantStatus)
			}
			if st.Justification != tc.justification {
				t.Fatalf("vex justification = %q want %q", st.Justification, tc.justification)
			}
			if len(st.Products) != 1 || !strings.HasPrefix(st.Products[0].ID, "pkg:golang/example.com/product@") {
				t.Fatalf("vex product = %+v", st.Products)
			}
		})
	}
}

func TestReportShowsWarning(t *testing.T) {
	d := reportFixtureDecision(VerdictNotAffected, CategoryCodeNotReachable)
	d.Warning = "case deadline passed before the verdict was published"
	card := decisionMarkdown(d)
	if !strings.Contains(card, "**Warning:** case deadline passed before the verdict was published") {
		t.Fatalf("decision.md hides the warning:\n%s", card)
	}
	if d := decisionMarkdown(reportFixtureDecision(VerdictNotAffected, CategoryCodeNotReachable)); strings.Contains(d, "Warning:") {
		t.Fatalf("decision.md shows a warning the decision does not carry:\n%s", d)
	}
}

func TestFallbackTranscriptFileName(t *testing.T) {
	for _, tc := range []struct {
		index int
		model string
		want  string
	}{
		{0, "deepseek/model v1", "transcript-fallback-0-deepseek_model_v1.jsonl"},
		{2, `org\model`, "transcript-fallback-2-org_model.jsonl"},
		{1, "  ", "transcript-fallback-1-unknown.jsonl"},
	} {
		if got := fallbackTranscriptFileName(tc.index, tc.model); got != tc.want {
			t.Errorf("fallbackTranscriptFileName(%d, %q) = %q, want %q", tc.index, tc.model, got, tc.want)
		}
	}
}

func TestDecisionMarkdownFallbackSection(t *testing.T) {
	d := reportFixtureDecision(VerdictUnknown, CategoryUncertain)
	d.Policy = PolicyResult{Accepted: false, Reasons: []string{"no decisive claims"}}
	d.Fallbacks = []FallbackResult{
		{
			Model:    ModelInfo{Requested: "fallback-model", Returned: "fallback-model-2026"},
			Category: CategoryVulnerable,
			Accepted: true,
			Verdict:  VerdictExploitable,
			Reasons:  []string{"decisive claim c1 verified"},
			Summary:  "The fallback measured the call site.",
			Usage:    Usage{LLMCalls: 2, ToolCalls: 1},
		},
		{
			Model:   ModelInfo{Requested: "fallback-b"},
			Verdict: VerdictUnknown,
			Error:   "no time left",
		},
	}
	card := decisionMarkdown(d)
	for _, want := range []string{
		"## Second investigators",
		"| model | category | accepted | reasons / error |",
		"| fallback-model | vulnerable | true | decisive claim c1 verified |",
		"| fallback-b | (none) | false | no time left |",
	} {
		if !strings.Contains(card, want) {
			t.Fatalf("decision.md missing %q\n%s", want, card)
		}
	}

	d.Fallbacks = nil
	if strings.Contains(decisionMarkdown(d), "## Second investigators") {
		t.Fatal("decision.md wrote a second-investigator section without fallback results")
	}
}

func TestDecisionMarkdownFallbackConflict(t *testing.T) {
	d := reportFixtureDecision(VerdictUnknown, CategoryUncertain)
	d.Policy = PolicyResult{Accepted: false, Reasons: []string{"category uncertain always yields UNKNOWN"}}
	d.OpenQuestions = []string{"accepted fallback investigators disagree: 0:vulnerable-model (vulnerable), 1:gated-model (requires_configuration)"}
	d.Fallbacks = []FallbackResult{
		{
			Model:    ModelInfo{Requested: "vulnerable-model"},
			Category: CategoryVulnerable,
			Accepted: true,
			Verdict:  VerdictExploitable,
			Claims: []Claim{{
				ID: "c1", Statement: "Run occurs in first-party code", Role: RoleDecisive,
				Check: CheckOccurrence, Subject: "Run", Scope: ScopeFirstParty,
				Status: StatusVerified, Observations: []string{"obs-4"},
				Reason: "occurrence Run scope=first_party hits=1",
			}},
		},
		{
			Model:    ModelInfo{Requested: "gated-model"},
			Category: CategoryRequiresConfiguration,
			Accepted: true,
			Verdict:  VerdictNotAffected,
			Claims: []Claim{{
				ID: "c1", Statement: "main.go states the gate", Role: RoleDecisive,
				Check: CheckQuote, Subject: "main.go",
				Status: StatusVerified, Observations: []string{"obs-1"},
				Reason: `quote found verbatim in main.go`,
			}},
		},
	}
	card := decisionMarkdown(d)
	for _, want := range []string{
		"| model | category | accepted | reasons / error |",
		"### Second investigator 0: vulnerable-model (vulnerable, EXPLOITABLE)",
		"### Second investigator 1: gated-model (requires_configuration, NOT_AFFECTED)",
		"| # | claim | check | scope | status | citations | reason |",
		"| c1 | Run occurs in first-party code | occurrence | first_party | VERIFIED | obs-4 |",
		"| c1 | main.go states the gate | quote |  | VERIFIED | obs-1 |",
		"accepted fallback investigators disagree: 0:vulnerable-model (vulnerable), 1:gated-model (requires_configuration)",
	} {
		if !strings.Contains(card, want) {
			t.Fatalf("decision.md missing %q\n%s", want, card)
		}
	}
}

func TestVexJustificationMapping(t *testing.T) {
	want := map[Category]string{
		CategoryCodeNotPresent:             "component_not_present",
		CategoryFalsePositive:              "component_not_present",
		CategoryCodeNotReachable:           "vulnerable_code_not_in_execute_path",
		CategoryRequiresConfiguration:      "vulnerable_code_not_in_execute_path",
		CategoryRequiresDependency:         "vulnerable_code_not_in_execute_path",
		CategoryRequiresEnvironment:        "vulnerable_code_not_in_execute_path",
		CategoryCompilerProtected:          "vulnerable_code_cannot_be_controlled_by_adversary",
		CategoryRuntimeProtected:           "vulnerable_code_cannot_be_controlled_by_adversary",
		CategoryPerimeterProtected:         "vulnerable_code_cannot_be_controlled_by_adversary",
		CategoryMitigatingControlProtected: "vulnerable_code_cannot_be_controlled_by_adversary",
	}
	for category, justification := range want {
		if got := vexJustification(category); got != justification {
			t.Errorf("vexJustification(%s) = %q want %q", category, got, justification)
		}
	}
	for _, category := range []Category{CategoryVulnerable, CategoryUncertain, ""} {
		if got := vexJustification(category); got != "" {
			t.Errorf("vexJustification(%q) = %q want empty", category, got)
		}
	}
}

func TestWriteReportNilDecision(t *testing.T) {
	if err := WriteReport(t.TempDir(), nil); err == nil {
		t.Fatal("nil decision must be rejected")
	}
	if err := WriteReport("", reportFixtureDecision(VerdictUnknown, CategoryUncertain)); err == nil {
		t.Fatal("empty directory must be rejected")
	}
}

func TestReportMeasurementGateVerified(t *testing.T) {
	base := reportFixtureDecision(VerdictNotAffected, CategoryRequiresConfiguration)
	base.Policy.Accepted = true
	base.Policy.Basis = []string{"lexical:quote+presence"}
	base.Claims = []Claim{{
		ID: "q1", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go",
		Status:       StatusVerified,
		Reason:       "quote found verbatim in main.go; runtime: opt-in flag gate verified",
		GateVerified: true,
	}}
	md := decisionMarkdown(base)
	if !strings.Contains(md, "- gate_verified: true") {
		t.Fatalf("decision.md lacks gate_verified true:\n%s", md)
	}
	if !strings.Contains(md, "runtime: opt-in flag gate verified") {
		t.Fatalf("evidence table lost the gate reason suffix:\n%s", md)
	}

	base.Claims[0].GateVerified = false
	base.Claims[0].Reason = "quote found verbatim in main.go; runtime: quote verified; the gate is not machine-verified"
	md = decisionMarkdown(base)
	if !strings.Contains(md, "- gate_verified: false") {
		t.Fatalf("decision.md lacks gate_verified false:\n%s", md)
	}
	if !strings.Contains(md, "runtime: quote verified; the gate is not machine-verified") {
		t.Fatalf("evidence table lost the unverified gate suffix:\n%s", md)
	}

	base.Policy.Accepted = false
	base.Verdict = VerdictUnknown
	if md := decisionMarkdown(base); strings.Contains(md, "gate_verified:") {
		t.Fatalf("rejected answer reported a gate measurement:\n%s", md)
	}
}
