package harness

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTriageInputNormalizeMergeAndStdin(t *testing.T) {
	raw := `{
		"case_id": "  case-42 ",
		"vuln_ids": ["CVE-2024-1111", "GO-2024-2222", "CVE-2024-1111"],
		"repo_path": "/tmp/demo",
		"commit": "deadbeef",
		"component": "edge-gw",
		"build_tags": [" linux ", ""],
		"context_note": "Authorization: Bearer super-secret-token-value-12345"
	}`
	in, err := ReadInputFrom("-", strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadInputFrom stdin: %v", err)
	}
	if in.SchemaVersion != InputSchemaVersion {
		t.Fatalf("schema_version=%q want %q", in.SchemaVersion, InputSchemaVersion)
	}
	if in.PrimaryVulnID() != "CVE-2024-1111" {
		t.Fatalf("primary vuln=%q", in.PrimaryVulnID())
	}
	if len(in.VulnIDs) != 2 {
		t.Fatalf("expected deduplicated vuln_ids, got %+v", in.VulnIDs)
	}
	if strings.Contains(in.ContextNote, "super-secret-token") {
		t.Fatalf("context_note must redact secrets, got %q", in.ContextNote)
	}
	if !strings.Contains(in.ContextNote, "[REDACTED]") {
		t.Fatalf("expected redaction marker in context_note, got %q", in.ContextNote)
	}

	merged := MergeInput(in, TriageInput{
		VulnID: "GO-2024-9999",
		GOOS:   "linux",
	})
	if merged.PrimaryVulnID() != "GO-2024-9999" || merged.RepoPath != "/tmp/demo" || merged.GOOS != "linux" {
		t.Fatalf("unexpected merged input: %+v", merged)
	}
	if err := merged.Validate(); err != nil {
		t.Fatalf("merged.Validate: %v", err)
	}
}

func TestExternalIntakeAndArtifactResolverCommands(t *testing.T) {
	dir := t.TempDir()
	binFile := filepath.Join(dir, "service-bin")
	if err := os.WriteFile(binFile, []byte("ELF-placeholder"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	in, err := RunIntakeCommand(ctx, `printf '{"case_id":"ext-1","vuln_id":"GO-2021-0061","repo_path":"/repo","artifact_url":"https://artifacts.example/pkg.zip","context_note":"token=ghp_1234567890abcdefghij"}'`, nil)
	if err != nil {
		t.Fatalf("RunIntakeCommand: %v", err)
	}
	if in.CaseID != "ext-1" || in.PrimaryVulnID() != "GO-2021-0061" {
		t.Fatalf("unexpected intake result: %+v", in)
	}
	if strings.Contains(in.ContextNote, "ghp_1234567890") {
		t.Fatalf("RunIntakeCommand must redact context_note: %q", in.ContextNote)
	}

	// JSON output from artifact resolver.
	resolved, err := RunArtifactResolverCommand(ctx, `printf '{"binary_path":"`+binFile+`"}'`, in)
	if err != nil {
		t.Fatalf("RunArtifactResolverCommand JSON: %v", err)
	}
	if resolved != binFile {
		t.Fatalf("resolved=%q want %q", resolved, binFile)
	}

	// Plain text path output from artifact resolver.
	resolved2, err := RunArtifactResolverCommand(ctx, `printf '%s\n' "`+binFile+`"`, in)
	if err != nil {
		t.Fatalf("RunArtifactResolverCommand plain: %v", err)
	}
	if resolved2 != binFile {
		t.Fatalf("resolved2=%q want %q", resolved2, binFile)
	}

	// Missing file must fail cleanly.
	if _, err := RunArtifactResolverCommand(ctx, `printf '/nonexistent/path/bin'`, in); err == nil {
		t.Fatalf("expected error for missing resolved binary path")
	}
}

func TestRenderOpenVEXSafetyInvariant(t *testing.T) {
	now := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	baseFacts := Facts{
		CaseID:  "case/demo-1",
		RepoDir: "/tmp/demo",
		Advisory: AdvisoryBrief{
			ID:      "GO-2021-0061",
			Aliases: []string{"CVE-2019-11254"},
			Module:  "gopkg.in/yaml.v2",
		},
		Product: ProductBrief{
			MainModule:      "example.com/app",
			Commit:          "abcdef1",
			DepVersion:      "gopkg.in/yaml.v2@v2.2.2",
			VersionAffected: "TRUE",
		},
	}

	type vexOut struct {
		Context    string `json:"@context"`
		ID         string `json:"@id"`
		Statements []struct {
			Status          string `json:"status"`
			Justification   string `json:"justification"`
			ImpactStatement string `json:"impact_statement"`
			ActionStatement string `json:"action_statement"`
			Vulnerability   struct {
				ID   string `json:"@id"`
				Name string `json:"name"`
			} `json:"vulnerability"`
			Products []struct {
				ID string `json:"@id"`
			} `json:"products"`
			Subcomponents []struct {
				ID string `json:"@id"`
			} `json:"subcomponents"`
		} `json:"statements"`
	}

	parse := func(t *testing.T, f Facts, v Verdict) vexOut {
		t.Helper()
		raw, err := RenderOpenVEX(f, v, now)
		if err != nil {
			t.Fatalf("RenderOpenVEX: %v", err)
		}
		var out vexOut
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal OpenVEX: %v\n%s", err, string(raw))
		}
		if out.Context != OpenVEXContext || len(out.Statements) != 1 {
			t.Fatalf("unexpected OpenVEX header: %+v", out)
		}
		return out
	}

	// 1. Deterministic NOT_AFFECTED (version outside range, even when downstream flags are FALSE).
	fFixed := baseFacts
	fFixed.Product.ModulePresent = "TRUE"
	fFixed.Product.VersionAffected = "FALSE"
	fFixed.Product.PackagePresent = "FALSE"
	fFixed.Product.BuildRelevant = "FALSE"
	out := parse(t, fFixed, Verdict{
		AdvisoryID:           "GO-2021-0061",
		FinalVerdict:         VerdictNotAffected,
		DeterministicClosure: true,
		ClosureBasis:         "affected_chain",
		Reason:               "version outside affected range",
	})
	st := out.Statements[0]
	if st.Status != "not_affected" || st.Justification != "vulnerable_code_not_present" {
		t.Fatalf("fixed NOT_AFFECTED got %+v", st)
	}
	if st.Products[0].ID != "pkg:golang/example.com/app@abcdef1" {
		t.Fatalf("product purl=%q", st.Products[0].ID)
	}
	if st.Subcomponents[0].ID != "pkg:golang/gopkg.in/yaml.v2@v2.2.2" {
		t.Fatalf("subcomponent purl=%q", st.Subcomponents[0].ID)
	}

	// 2. Deterministic NO_EXPLOIT_PATH_FOUND (all_constant_input vs zero_product_refs).
	outConst := parse(t, baseFacts, Verdict{
		AdvisoryID:           "GO-2021-0061",
		FinalVerdict:         VerdictNoExploitPathFound,
		DeterministicClosure: true,
		ClosureBasis:         "all_constant_input",
		Reason:               "all call sites pass constant input",
	})
	if outConst.Statements[0].Status != "not_affected" ||
		outConst.Statements[0].Justification != "vulnerable_code_cannot_be_controlled_by_adversary" {
		t.Fatalf("const NEPF got %+v", outConst.Statements[0])
	}

	outZero := parse(t, baseFacts, Verdict{
		AdvisoryID:           "GO-2021-0061",
		FinalVerdict:         VerdictNoExploitPathFound,
		DeterministicClosure: true,
		ClosureBasis:         "zero_product_refs",
		Reason:               "zero references",
	})
	if outZero.Statements[0].Status != "not_affected" ||
		outZero.Statements[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("zero_refs NEPF got %+v", outZero.Statements[0])
	}

	// 3. Non-deterministic negative MUST NEVER emit not_affected (false-safe = 0).
	outNonDet := parse(t, baseFacts, Verdict{
		AdvisoryID:           "GO-2021-0061",
		FinalVerdict:         VerdictNoExploitPathFound,
		DeterministicClosure: false,
		Reason:               "unverified",
	})
	if outNonDet.Statements[0].Status != "under_investigation" || outNonDet.Statements[0].Justification != "" {
		t.Fatalf("non-deterministic closure must map to under_investigation, got %+v", outNonDet.Statements[0])
	}

	// 4. EXPLOITABLE -> affected.
	outExp := parse(t, baseFacts, Verdict{
		AdvisoryID:   "GO-2021-0061",
		FinalVerdict: VerdictExploitable,
		Reason:       "HTTP body flows to yaml.Unmarshal",
	})
	if outExp.Statements[0].Status != "affected" {
		t.Fatalf("EXPLOITABLE got %+v", outExp.Statements[0])
	}

	// 5. NEEDS_ENV_CONFIRMATION -> under_investigation with action_statement.
	outEnv := parse(t, baseFacts, Verdict{
		AdvisoryID:       "GO-2021-0061",
		FinalVerdict:     VerdictNeedsEnvConfirmation,
		Reason:           "reads local file",
		ExternalQuestion: "Is -config writable only by trusted admins?",
	})
	if outEnv.Statements[0].Status != "under_investigation" ||
		!strings.Contains(outEnv.Statements[0].ActionStatement, "-config") ||
		outEnv.Statements[0].Justification != "" {
		t.Fatalf("NEEDS_ENV_CONFIRMATION got %+v", outEnv.Statements[0])
	}
}

func TestRenderDecisionMarkdownPreservesDemotionAndCitations(t *testing.T) {
	facts := Facts{
		CaseID:  "case-jwt",
		RepoDir: "/repo",
		Advisory: AdvisoryBrief{
			ID:      "GO-2020-0017",
			Aliases: []string{"CVE-2020-26160"},
			Summary: "JWT audience bypass",
		},
		Product: ProductBrief{
			MainModule:      "example.com/auth",
			GoVersion:       "1.25.0",
			DepVersion:      "github.com/dgrijalva/jwt-go@v3.2.0",
			ModulePresent:   "TRUE",
			VersionAffected: "TRUE",
			PackagePresent:  "TRUE",
			BuildRelevant:   "TRUE",
			GovulncheckNote: "REACHABLE (1 finding)",
		},
		CallSites: []CallSite{{File: "main.go", Line: 22, Function: "handleAuth", Symbol: "jwt.ParseWithClaims", Source: "goanalysis"}},
	}
	verdict := Verdict{
		CaseID:         "case-jwt",
		AdvisoryID:     "GO-2020-0017",
		FinalVerdict:   VerdictUnknown,
		DemotedFrom:    "not_exploitable",
		DemotionReason: "blocked by deterministic missing-call guard",
		Reason:         "blocked by deterministic missing-call guard; LLM summary preserved",
		GuardNotes:     []string{"VerifyAudience has 0 calls, sibling methods live"},
		Citations:      []Citation{{EvID: "ev-1", File: "main.go", Line: 22, Quote: "jwt.ParseWithClaims(tok, &claims, keyFn)"}},
		Critic:         &CriticResult{Verdict: "DISAGREE", Gap: "audience not validated", RefinedQuestion: "Is aud enforced upstream?"},
	}
	analysis := &Result{
		Model:     "test-model",
		Steps:     3,
		ToolCalls: 4,
		Usage:     Usage{PromptTokens: 2000, CachedTokens: 1200, CompletionTokens: 300},
		ElapsedMS: 1500,
		Submission: &Submission{
			Assessment:       "not_exploitable",
			Entrypoint:       "HTTP /auth",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
		},
	}

	md := RenderDecisionMarkdown(facts, verdict, analysis)
	for _, want := range []string{
		"# Vulnerability Triage: `GO-2020-0017` — **under_investigation** (`UNKNOWN`)",
		"| OpenVEX Status | **under_investigation** |",
		"### Demotion History",
		"blocked by deterministic missing-call guard",
		"jwt.ParseWithClaims(tok, &claims, keyFn)",
		"## Independent Critic Review",
		"model=`test-model`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("decision.md missing %q:\n%s", want, md)
		}
	}

	outDir := t.TempDir()
	mdPath, vexPath, err := WriteReports(outDir, facts, verdict, analysis)
	if err != nil {
		t.Fatalf("WriteReports: %v", err)
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("decision.md missing: %v", err)
	}
	if _, err := os.Stat(vexPath); err != nil {
		t.Fatalf("openvex.json missing: %v", err)
	}
}
