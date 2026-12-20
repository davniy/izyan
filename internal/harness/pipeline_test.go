package harness

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func TestVerifyFastPathNotAffected(t *testing.T) {
	facts := Facts{
		CaseID:          "fixed-case",
		Advisory:        AdvisoryBrief{ID: "GO-2021-0061"},
		FastPathVerdict: VerdictNotAffected,
		FastPathReason:  "resolved version v2.4.0 is outside affected version range",
	}
	v := Verify(facts, nil)
	if v.FinalVerdict != VerdictNotAffected || !v.DeterministicClosure || v.ClosureBasis != "affected_chain" {
		t.Fatalf("unexpected fast-path verdict: %+v", v)
	}
}

func TestVerifyBlocksFalseSafeOnMissingCallGuard(t *testing.T) {
	facts := Facts{
		CaseID:   "jwt-missing-call",
		Advisory: AdvisoryBrief{ID: "GO-2020-0017"},
		Guards: GuardFlags{
			MissingCall:      true,
			MissingCallNotes: []string{"MapClaims.VerifyAudience has 0 calls, but sibling methods run"},
		},
	}
	res := &Result{
		Submitted: true,
		Observations: []Observation{
			{
				ID:        "ev-1",
				Tool:      "read_file",
				RawOutput: "read_file main.go:1-30\n24: _, err := jwt.ParseWithClaims(raw, claims, keyfunc)",
				ReadRange: &ReadRange{File: "main.go", StartLine: 1, EndLine: 30},
			},
		},
		Submission: &Submission{
			Assessment:       "not_exploitable",
			Summary:          "VerifyAudience is never called",
			Entrypoint:       "HTTP /me",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 24, Quote: "jwt.ParseWithClaims(raw, claims, keyfunc)"}},
		},
	}

	v := Verify(facts, res)
	if v.FinalVerdict != VerdictUnknown {
		t.Fatalf("expected UNKNOWN demotion on missing-call guard, got %+v", v)
	}
	if v.DemotedFrom != "not_exploitable" || !strings.Contains(v.DemotionReason, "missing-call") {
		t.Fatalf("expected missing-call demotion history, got %+v", v)
	}
}

func TestVerifyBlocksLLMOnlyNotExploitableWithoutDeterministicFalsifier(t *testing.T) {
	facts := Facts{
		CaseID:   "plain-no-falsifier",
		Advisory: AdvisoryBrief{ID: "GO-2026-6443"},
		Product:  ProductBrief{GovulncheckReachable: true},
	}
	res := &Result{
		Submitted: true,
		Observations: []Observation{
			{
				ID:        "ev-1",
				Tool:      "read_file",
				RawOutput: "read_file main.go:1-28\n22: srv := grpc.NewServer()",
				ReadRange: &ReadRange{File: "main.go", StartLine: 1, EndLine: 28},
			},
		},
		Submission: &Submission{
			Assessment:       "not_exploitable",
			Summary:          "plain grpc.NewServer without xDS",
			Entrypoint:       "main",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "no xDS",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 22, Quote: "srv := grpc.NewServer()"}},
		},
	}

	v := Verify(facts, res)
	if v.FinalVerdict != VerdictUnknown {
		t.Fatalf("LLM-only not_exploitable must be demoted to UNKNOWN without deterministic falsifier, got %+v", v)
	}
	if v.DemotedFrom != "not_exploitable" {
		t.Fatalf("expected DemotedFrom=not_exploitable, got %+v", v)
	}
}

func TestVerifyAllowsNoExploitPathFoundWithDeterministicFalsifier(t *testing.T) {
	facts := Facts{
		CaseID:   "const-yaml",
		Advisory: AdvisoryBrief{ID: "GO-2021-0061"},
		Guards: GuardFlags{
			AllConstantInput:    true,
			ConstantInputReason: "all 1 direct call site(s) pass constant input with safe ingress closure",
		},
	}
	// Works both deterministically (analysis == nil) and corroborated by Step 3.
	vDet := Verify(facts, nil)
	if vDet.FinalVerdict != VerdictNoExploitPathFound || !vDet.DeterministicClosure || vDet.ClosureBasis != "all_constant_input" {
		t.Fatalf("unexpected deterministic NEPF verdict: %+v", vDet)
	}

	res := &Result{
		Submitted: true,
		Observations: []Observation{
			{
				ID:        "ev-1",
				Tool:      "read_file",
				RawOutput: "read_file main.go:1-30\n26: yaml.Unmarshal([]byte(baseline), &cfg)",
				ReadRange: &ReadRange{File: "main.go", StartLine: 1, EndLine: 30},
			},
		},
		Submission: &Submission{
			Assessment:       "not_exploitable",
			Summary:          "parses compile-time constant only",
			Entrypoint:       "main",
			InputOrigin:      "constant",
			MitigationOrGate: "constant",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 26, Quote: "yaml.Unmarshal([]byte(baseline), &cfg)"}},
		},
	}
	vCorroborated := Verify(facts, res)
	if vCorroborated.FinalVerdict != VerdictNoExploitPathFound || !vCorroborated.DeterministicClosure {
		t.Fatalf("unexpected corroborated NEPF verdict: %+v", vCorroborated)
	}
}

func TestVerifyReplaysCallSiteAndQuoteGates(t *testing.T) {
	facts := Facts{
		CaseID:    "uninspected-site",
		Advisory:  AdvisoryBrief{ID: "GO-2021-0061"},
		CallSites: []CallSite{{File: "main.go", Line: 39, Function: "update"}},
	}
	res := &Result{
		Submitted: true,
		Observations: []Observation{
			{
				ID:        "ev-1",
				Tool:      "read_file",
				RawOutput: "read_file main.go:1-20\n1: package main",
				ReadRange: &ReadRange{File: "main.go", StartLine: 1, EndLine: 20},
			},
		},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "exploitable",
			Entrypoint:       "main",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 1, Quote: "package main"}},
		},
	}
	v := Verify(facts, res)
	if v.FinalVerdict != VerdictUnknown || len(v.ProofGateErrors) == 0 {
		t.Fatalf("expected Proof Gate replay to reject uninspected call site, got %+v", v)
	}
}

func TestRunCriticAgreeAndDisagreeDemotion(t *testing.T) {
	facts := Facts{
		CaseID:   "critic-case",
		Advisory: AdvisoryBrief{ID: "GO-2021-0061", Summary: "YAML DoS"},
	}
	analysis := &Result{
		Submitted: true,
		Observations: []Observation{
			{ID: "ev-1", Tool: "read_file", RawOutput: "read_file main.go:1-10\n5: yaml.Unmarshal(body, &cfg)"},
		},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "HTTP body reaches yaml.Unmarshal",
			Entrypoint:       "POST /config",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 5, Quote: "yaml.Unmarshal(body, &cfg)"}},
		},
	}
	baseVerdict := Verify(facts, analysis)
	if baseVerdict.FinalVerdict != VerdictExploitable {
		t.Fatalf("expected EXPLOITABLE before critic, got %+v", baseVerdict)
	}

	agreeJSON, _ := json.Marshal(map[string]string{"verdict": "AGREE", "gap": "", "refined_question": ""})
	agreeClient := &scriptedCompleter{
		replies: []ChatResponse{{Model: "mock-critic", Message: Message{Role: "assistant", Content: string(agreeJSON)}}},
	}
	vAgree, err := RunCritic(context.Background(), agreeClient, facts, analysis, baseVerdict)
	if err != nil {
		t.Fatalf("RunCritic AGREE error: %v", err)
	}
	if vAgree.FinalVerdict != VerdictExploitable || vAgree.Critic == nil || vAgree.Critic.Verdict != "AGREE" {
		t.Fatalf("unexpected AGREE verdict: %+v", vAgree)
	}

	disagreeJSON, _ := json.Marshal(map[string]string{
		"verdict":          "DISAGREE",
		"gap":              "handler may be internal-only behind admin auth",
		"refined_question": "Is POST /config exposed to untrusted clients?",
	})
	disagreeClient := &scriptedCompleter{
		replies: []ChatResponse{{Model: "mock-critic", Message: Message{Role: "assistant", Content: string(disagreeJSON)}}},
	}
	vDisagree, err := RunCritic(context.Background(), disagreeClient, facts, analysis, baseVerdict)
	if err != nil {
		t.Fatalf("RunCritic DISAGREE error: %v", err)
	}
	if vDisagree.FinalVerdict != VerdictNeedsEnvConfirmation || vDisagree.DemotedFrom != VerdictExploitable {
		t.Fatalf("expected demotion to NEEDS_ENV_CONFIRMATION, got %+v", vDisagree)
	}
	if vDisagree.ExternalQuestion != "Is POST /config exposed to untrusted clients?" {
		t.Fatalf("expected refined question, got %q", vDisagree.ExternalQuestion)
	}
}

func TestWriteReadFactsAndVerdictRoundTrip(t *testing.T) {
	dir := t.TempDir()
	fPath := filepath.Join(dir, "facts.json")
	origF := Facts{
		SchemaVersion: FactsSchemaVersion,
		CaseID:        "roundtrip",
		RepoDir:       "/tmp/repo",
		Advisory:      AdvisoryBrief{ID: "GO-2021-0061", Summary: "YAML DoS"},
		CallSites:     []CallSite{{File: "main.go", Line: 39, Function: "update"}},
		Guards:        GuardFlags{MissingCall: true, MissingCallNotes: []string{"note"}},
	}
	if err := WriteFacts(fPath, origF); err != nil {
		t.Fatalf("WriteFacts: %v", err)
	}
	gotF, err := ReadFacts(fPath)
	if err != nil {
		t.Fatalf("ReadFacts: %v", err)
	}
	if gotF.Advisory.ID != origF.Advisory.ID || !gotF.Guards.MissingCall || len(gotF.CallSites) != 1 {
		t.Fatalf("Facts roundtrip mismatch: %+v", gotF)
	}

	vPath := filepath.Join(dir, "verdict.json")
	origV := Verdict{
		SchemaVersion: VerdictSchemaVersion,
		AdvisoryID:    "GO-2021-0061",
		FinalVerdict:  VerdictUnknown,
		Reason:        "conservative",
	}
	if err := WriteVerdict(vPath, origV); err != nil {
		t.Fatalf("WriteVerdict: %v", err)
	}
	gotV, err := ReadVerdict(vPath)
	if err != nil {
		t.Fatalf("ReadVerdict: %v", err)
	}
	if gotV.FinalVerdict != VerdictUnknown || gotV.Reason != "conservative" {
		t.Fatalf("Verdict roundtrip mismatch: %+v", gotV)
	}
}

type staticVulnSource struct {
	vuln domain.Vulnerability
}

func (s staticVulnSource) Get(context.Context, string) (*domain.Vulnerability, error) {
	v := s.vuln
	return &v, nil
}

type capturingAffectedResolver struct {
	got domain.ProductSnapshot
	res domain.AffectedResult
}

func (r *capturingAffectedResolver) Resolve(_ context.Context, _ domain.Vulnerability, product domain.ProductSnapshot) (domain.AffectedResult, []domain.Evidence, error) {
	r.got = product
	return r.res, nil, nil
}

func TestCollectFactsPopulatesToolchainSnapshotForStdlib(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/srv\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	res := &capturingAffectedResolver{
		res: domain.AffectedResult{
			ModulePresent:   domain.ClaimTrue,
			VersionAffected: domain.ClaimFalse,
			PackagePresent:  domain.ClaimFalse,
			BuildRelevant:   domain.ClaimFalse,
			ResolvedVersion: "go1.23",
		},
	}
	facts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:          "stdlib-ver",
		RepoDir:         dir,
		VulnID:          "GO-2023-2102",
		SkipGovulncheck: true,
		VulnSource: staticVulnSource{
			vuln: domain.Vulnerability{
				ID:     "GO-2023-2102",
				Module: "stdlib",
			},
		},
		AffectedResolver: res,
	})
	if err != nil {
		t.Fatalf("CollectFacts: %v", err)
	}
	if res.got.GoModDirective != "1.23" {
		t.Fatalf("expected GoModDirective=1.23, got %q", res.got.GoModDirective)
	}
	if !strings.Contains(res.got.GoVersion, "go1.") && !strings.Contains(res.got.GoVersion, "go2.") {
		t.Fatalf("expected host GoVersion in snapshot, got %q", res.got.GoVersion)
	}
	if facts.FastPathVerdict != VerdictNotAffected {
		t.Fatalf("expected NOT_AFFECTED fast path, got %+v", facts)
	}
}

func TestVerifyAllConstantInputsRejectsStdlibAndUnusableIngress(t *testing.T) {
	for _, mod := range []string{"", "stdlib", "std", "net/http", "syscall", "toolchain"} {
		if isThirdPartyModulePath(mod) {
			t.Fatalf("expected %q to NOT be treated as a third-party module", mod)
		}
		ok, _ := verifyAllConstantInputs(context.Background(), nil, mod, nil, []directCallEntry{
			{sym: domain.SymbolRef{Package: "net/http", Symbol: "Server.ListenAndServeTLS"}},
		})
		if ok {
			t.Fatalf("expected verifyAllConstantInputs to reject module %q", mod)
		}
	}
	if !isThirdPartyModulePath("gopkg.in/yaml.v2") || !isThirdPartyModulePath("google.golang.org/protobuf") {
		t.Fatalf("third-party module misclassified as non-third-party")
	}
	if ingressClosureUsable(domain.IngressClosure{}) {
		t.Fatalf("empty IngressClosure must not be usable")
	}
	if ingressClosureUsable(domain.IngressClosure{
		Items:    []domain.IngressItem{{Kind: domain.IngressBoundaryArg}},
		Blockers: []string{"module source load failed: exit status 1"},
	}) {
		t.Fatalf("IngressClosure with load failure blocker must not be usable")
	}
}

func TestBuildCriticPromptIncludesMeasuredFacts(t *testing.T) {
	facts := Facts{
		Advisory: AdvisoryBrief{
			ID:      "GO-2023-2074",
			Summary: "OOB read in markdown parser",
			Module:  "github.com/gomarkdown/markdown",
		},
		Product: ProductBrief{
			DepVersion:      "github.com/gomarkdown/markdown@v0.0.0-20230916125811-7478c230c7cd",
			ModulePresent:   "TRUE",
			VersionAffected: "TRUE",
			PackagePresent:  "TRUE",
			BuildRelevant:   "TRUE",
			GovulncheckNote: "REACHABLE (2 call-graph finding(s) in ./...)",
		},
		Deterministic: []FactLine{
			{ID: "gv-trace-1", Text: "govulncheck call path: markdown.ToHTML -> main.handle"},
		},
	}
	analysis := &Result{
		Submitted: true,
		Observations: []Observation{
			{ID: "ev-1", Tool: "read_file", RawOutput: "1: markdown.ToHTML(body, nil, nil)"},
		},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "HTTP body passed directly to markdown.ToHTML",
			Entrypoint:       "POST /render",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "main.go", Line: 1, Quote: "markdown.ToHTML(body, nil, nil)"}},
		},
	}
	verdict := Verify(facts, analysis)
	prompt := buildCriticPrompt(facts, analysis, verdict)
	for _, want := range []string{
		"<measured_facts>",
		"Installed dependency: github.com/gomarkdown/markdown@v0.0.0-20230916125811-7478c230c7cd",
		"version_affected=TRUE",
		"Govulncheck: REACHABLE",
		"Fact [gv-trace-1]:",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("critic prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestTriageTierAndAdversarialNegativeCritic(t *testing.T) {
	facts := Facts{
		CaseID:   "adv-neg-1",
		RepoDir:  "/tmp/repo",
		Advisory: AdvisoryBrief{ID: "GO-2021-0053", Summary: "Skippy protobuf panic"},
		Product: ProductBrief{
			MainModule:      "example.com/app",
			DepVersion:      "github.com/gogo/protobuf@v1.3.1",
			ModulePresent:   "TRUE",
			VersionAffected: "TRUE",
			PackagePresent:  "TRUE",
			BuildRelevant:   "TRUE",
			GovulncheckNote: "unavailable (OOM)",
		},
		Limitations: []string{"govulncheck failed: memory cap exceeded"},
	}

	// 1. Deterministic NOT_AFFECTED -> auto_not_affected.
	vAuto := Verify(Facts{
		Advisory:        facts.Advisory,
		FastPathVerdict: VerdictNotAffected,
		FastPathReason:  "version outside range",
	}, nil)
	if vAuto.TriageTier != TriageTierAutoNotAffected || vAuto.VEXStatus != VEXStatusNotAffected {
		t.Fatalf("expected auto_not_affected/not_affected, got tier=%q vex=%q", vAuto.TriageTier, vAuto.VEXStatus)
	}

	// 2. Demoted not_exploitable starts as needs_review + under_investigation.
	analysis := &Result{
		Submitted: true,
		Observations: []Observation{
			{ID: "ev-1", Tool: "grep", RawOutput: "0 matches for proto.Unmarshal in main.go"},
		},
		Submission: &Submission{
			Assessment:       "not_exploitable",
			Summary:          "No direct proto.Unmarshal calls in main.go",
			Entrypoint:       "none",
			InputOrigin:      "internal",
			MitigationOrGate: "not called",
			Citations:        []Citation{{EvID: "ev-1", Quote: "0 matches for proto.Unmarshal"}},
		},
	}
	base := Verify(facts, analysis)
	if base.FinalVerdict != VerdictUnknown || base.DemotedFrom != "not_exploitable" {
		t.Fatalf("expected demoted UNKNOWN, got %+v", base)
	}
	if base.VEXStatus != VEXStatusUnderInvestigation || base.TriageTier != TriageTierNeedsReview {
		t.Fatalf("expected under_investigation + needs_review before critic, got vex=%q tier=%q", base.VEXStatus, base.TriageTier)
	}
	if !ShouldRunCritic(facts, base) {
		t.Fatalf("expected ShouldRunCritic=true for demoted not_exploitable without guards")
	}

	// 3. Adversarial Critic DISAGREE -> stays needs_review + under_investigation with gap recorded.
	disagreeJSON, _ := json.Marshal(map[string]string{
		"verdict":          "DISAGREE",
		"gap":              "generated *.pb.go files invoke gogo protobuf Unmarshal without direct proto.Unmarshal calls",
		"refined_question": "",
	})
	disagreeClient := &scriptedCompleter{
		replies: []ChatResponse{{Model: "mock-adv-critic", Message: Message{Role: "assistant", Content: string(disagreeJSON)}}},
	}
	vDis, err := RunCritic(context.Background(), disagreeClient, facts, analysis, base)
	if err != nil {
		t.Fatalf("RunCritic adversarial DISAGREE: %v", err)
	}
	if vDis.Critic == nil || vDis.Critic.Mode != CriticModeAdversarialNegative || vDis.Critic.Verdict != "DISAGREE" {
		t.Fatalf("unexpected adversarial DISAGREE critic: %+v", vDis.Critic)
	}
	if vDis.VEXStatus != VEXStatusUnderInvestigation || vDis.FinalVerdict != VerdictUnknown || vDis.TriageTier != TriageTierNeedsReview {
		t.Fatalf("adversarial DISAGREE must stay under_investigation/UNKNOWN/needs_review, got %+v", vDis)
	}
	if len(disagreeClient.seen) != 1 || !strings.Contains(disagreeClient.seen[0][0].Content, "adversarial Go security auditor") {
		t.Fatalf("expected adversarialNegativeCriticPrompt system prompt")
	}

	// 4. Adversarial Critic AGREE -> likely_not_affected, while OpenVEX stays strictly under_investigation!
	agreeJSON, _ := json.Marshal(map[string]string{
		"verdict":          "AGREE",
		"gap":              "",
		"refined_question": "",
	})
	agreeClient := &scriptedCompleter{
		replies: []ChatResponse{{Model: "mock-adv-critic", Message: Message{Role: "assistant", Content: string(agreeJSON)}}},
	}
	vAgree, err := RunCritic(context.Background(), agreeClient, facts, analysis, base)
	if err != nil {
		t.Fatalf("RunCritic adversarial AGREE: %v", err)
	}
	if vAgree.Critic == nil || vAgree.Critic.Mode != CriticModeAdversarialNegative || vAgree.Critic.Verdict != "AGREE" {
		t.Fatalf("unexpected adversarial AGREE critic: %+v", vAgree.Critic)
	}
	if vAgree.TriageTier != TriageTierLikelyNotAffected {
		t.Fatalf("expected triage_tier=likely_not_affected, got %q", vAgree.TriageTier)
	}
	if vAgree.VEXStatus != VEXStatusUnderInvestigation || vAgree.VEXJustification != "" || vAgree.FinalVerdict != VerdictUnknown || vAgree.DeterministicClosure {
		t.Fatalf("SAFETY VIOLATION: adversarial AGREE must NEVER emit not_affected or deterministic closure, got %+v", vAgree)
	}
	md := RenderDecisionMarkdown(facts, vAgree, analysis)
	if !strings.Contains(md, "| Triage Tier | `likely_not_affected` |") || !strings.Contains(md, "`AGREE` (adversarial_negative)") {
		t.Fatalf("decision.md missing triage_tier or critic mode:\n%s", md)
	}

	// 5. MissingCall guard blocks adversarial negative critic AND likely_not_affected unconditionally.
	guardedFacts := facts
	guardedFacts.Guards.MissingCall = true
	vGuard := Verify(guardedFacts, analysis)
	if ShouldRunCritic(guardedFacts, vGuard) {
		t.Fatalf("MissingCall guard must block adversarial negative critic")
	}
	vGuard.Critic = &CriticResult{Mode: CriticModeAdversarialNegative, Verdict: "AGREE"}
	if got := ComputeTriageTier(guardedFacts, vGuard); got != TriageTierNeedsReview {
		t.Fatalf("MissingCall guard must force needs_review even with critic AGREE, got %q", got)
	}

	// 6. CodeGenerator guard blocks adversarial negative critic, likely_not_affected, and deterministic falsifiers.
	codegenFacts := facts
	codegenFacts.Guards.CodeGenerator = true
	codegenFacts.Guards.CodeGeneratorNotes = []string{"code-generator plugin package(s) detected: github.com/gogo/protobuf/plugin/unmarshal"}
	codegenFacts.Guards.AllGoASTUnreferenced = true
	vCodegen := Verify(codegenFacts, analysis)
	if vCodegen.FinalVerdict != VerdictUnknown || vCodegen.DemotedFrom != "not_exploitable" || !strings.Contains(vCodegen.DemotionReason, "code-generator") {
		t.Fatalf("CodeGenerator guard must demote not_exploitable to UNKNOWN, got %+v", vCodegen)
	}
	if ShouldRunCritic(codegenFacts, vCodegen) {
		t.Fatalf("CodeGenerator guard must block adversarial negative critic")
	}
	vCodegen.Critic = &CriticResult{Mode: CriticModeAdversarialNegative, Verdict: "AGREE"}
	if got := ComputeTriageTier(codegenFacts, vCodegen); got != TriageTierNeedsReview {
		t.Fatalf("CodeGenerator guard must force needs_review, got %q", got)
	}
}

func TestVerifyMultiModuleStdlibFallbackExemption(t *testing.T) {
	baseFacts := Facts{
		CaseID:   "multi-mod-h2",
		Advisory: AdvisoryBrief{ID: "CVE-2023-44487", Module: "stdlib"},
		Product: ProductBrief{
			MainModule:      "k8s.io/kubernetes",
			GoVersion:       "1.20",
			DepVersion:      "stdlib@go1.20",
			SelectedModules: []string{"stdlib", "google.golang.org/grpc"},
		},
		Limitations: []string{
			"stdlib version check fell back to the go.mod minimum — actual release toolchain unknown",
		},
	}

	grpcAnalysis := &Result{
		Submitted: true,
		Observations: []Observation{{
			ID:        "ev-1",
			Tool:      "read_file",
			RawOutput: "read_file server.go:1-20\n10: s := grpc.NewServer(opts...)",
			ReadRange: &ReadRange{File: "server.go", StartLine: 1, EndLine: 20},
		}},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "Server exposes HTTP/2 gRPC listener via google.golang.org/grpc@v1.55.0",
			Entrypoint:       "grpc.NewServer",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "server.go", Line: 10, Quote: "s := grpc.NewServer(opts...)"}},
		},
	}

	// Grounded third-party module in multi-module advisory -> stays EXPLOITABLE/affected.
	vGRPC := Verify(baseFacts, grpcAnalysis)
	if vGRPC.FinalVerdict != VerdictExploitable || vGRPC.VEXStatus != VEXStatusAffected {
		t.Fatalf("multi-module advisory grounded on third-party grpc must stay EXPLOITABLE/affected, got %+v", vGRPC)
	}

	// Submission referencing only stdlib net/http -> still demotes to NEEDS_ENV_CONFIRMATION.
	stdlibOnlyAnalysis := &Result{
		Submitted: true,
		Observations: []Observation{{
			ID:        "ev-1",
			Tool:      "read_file",
			RawOutput: "read_file http.go:1-20\n10: http.ListenAndServeTLS(addr, cert, key, mux)",
			ReadRange: &ReadRange{File: "http.go", StartLine: 1, EndLine: 20},
		}},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "Standard library net/http server accepts HTTP/2 connections",
			Entrypoint:       "http.ListenAndServeTLS",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "http.go", Line: 10, Quote: "http.ListenAndServeTLS(addr, cert, key, mux)"}},
		},
	}
	vStdlib := Verify(baseFacts, stdlibOnlyAnalysis)
	if vStdlib.FinalVerdict != VerdictNeedsEnvConfirmation || vStdlib.DemotedFrom != VerdictExploitable {
		t.Fatalf("multi-module advisory grounded only on stdlib must demote to NEEDS_ENV_CONFIRMATION, got %+v", vStdlib)
	}

	// Submission citing go.mod for a third-party module while reasoning about stdlib net/http
	// must still demote to NEEDS_ENV_CONFIRMATION (manifest citations alone do not exempt stdlib fallback).
	goModOnlyAnalysis := &Result{
		Submitted: true,
		Observations: []Observation{
			{
				ID:        "ev-1",
				Tool:      "read_file",
				RawOutput: "read_file http.go:1-20\n10: http.ListenAndServeTLS(addr, cert, key, mux)",
				ReadRange: &ReadRange{File: "http.go", StartLine: 1, EndLine: 20},
			},
			{
				ID:        "ev-2",
				Tool:      "read_file",
				RawOutput: "read_file go.mod:1-20\n12: google.golang.org/grpc v1.55.0",
				ReadRange: &ReadRange{File: "go.mod", StartLine: 1, EndLine: 20},
			},
		},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "Standard library net/http server accepts HTTP/2 connections on go1.20",
			Entrypoint:       "http.ListenAndServeTLS",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations: []Citation{
				{EvID: "ev-1", File: "http.go", Line: 10, Quote: "http.ListenAndServeTLS(addr, cert, key, mux)"},
				{EvID: "ev-2", File: "go.mod", Line: 12, Quote: "google.golang.org/grpc v1.55.0"},
			},
		},
	}
	vGoModOnly := Verify(baseFacts, goModOnlyAnalysis)
	if vGoModOnly.FinalVerdict != VerdictNeedsEnvConfirmation || vGoModOnly.DemotedFrom != VerdictExploitable {
		t.Fatalf("go.mod-only citation must not exempt stdlib fallback demotion, got %+v", vGoModOnly)
	}

	// Regression: multi-module advisory [stdlib, golang.org/x/net] where the
	// submission talks about stdlib "net/http" MUST NOT falsely match "golang.org/x/net"
	// via the base segment "net/".
	xNetFacts := baseFacts
	xNetFacts.Product.SelectedModules = []string{"stdlib", "golang.org/x/net"}
	vXNetCollision := Verify(xNetFacts, stdlibOnlyAnalysis)
	if vXNetCollision.FinalVerdict != VerdictNeedsEnvConfirmation || vXNetCollision.DemotedFrom != VerdictExploitable {
		t.Fatalf("stdlib net/http summary must NOT collide with golang.org/x/net, got %+v", vXNetCollision)
	}
}

func TestShouldRetryLinuxGOOSAndCriticPromptRules(t *testing.T) {
	for _, lim := range []string{
		"go list -deps failed: exit status 1",
		"build constraints exclude all Go files in /repo/pkg",
		"can't load test package: pkg_linux_test.go",
		"undefined: unix.Statfs",
	} {
		aff := domain.AffectedResult{
			ModulePresent:   domain.ClaimTrue,
			VersionAffected: domain.ClaimTrue,
			PackagePresent:  domain.ClaimUnknown,
			Limitations:     []string{lim},
		}
		if !shouldRetryLinuxGOOS(aff) {
			t.Fatalf("expected shouldRetryLinuxGOOS=true for limitation %q", lim)
		}
	}
	// Already resolved PackagePresent=TRUE should not trigger retry.
	if shouldRetryLinuxGOOS(domain.AffectedResult{
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
		Limitations:     []string{"can't load test package"},
	}) {
		t.Fatal("expected shouldRetryLinuxGOOS=false when PackagePresent is already TRUE")
	}

	if !strings.Contains(criticSystemPrompt, "CRITICAL MISSING-CALL GUARD") {
		t.Fatal("criticSystemPrompt must explicitly instruct critic about CRITICAL MISSING-CALL GUARD")
	}
	if !strings.Contains(DefaultSystemPrompt, "*.pb.go") {
		t.Fatal("DefaultSystemPrompt must instruct investigator to inspect generated *.pb.go code")
	}
}

func TestCriticRetryUsesLowReasoningEffortOnLengthExhaustion(t *testing.T) {
	var seenEfforts []string
	client := &captureChoiceCompleter{
		replies: []ChatResponse{
			{
				Model:        "mock-reasoner",
				FinishReason: "length",
				Usage:        Usage{ReasoningTokens: 8192, CompletionTokens: 8192},
				Message:      Message{Role: "assistant", Content: ""},
			},
			{
				Model:        "mock-reasoner",
				FinishReason: "stop",
				Usage:        Usage{CompletionTokens: 64},
				Message:      Message{Role: "assistant", Content: `{"verdict":"AGREE","gap":"","refined_question":""}`},
			},
		},
		onCall: func(req ChatRequest) {
			seenEfforts = append(seenEfforts, req.ReasoningEffort)
		},
	}

	facts := Facts{
		CaseID:   "critic-length-retry",
		Advisory: AdvisoryBrief{ID: "GO-TEST-CRITIC", Summary: "sample"},
	}
	analysis := &Result{
		Submitted: true,
		Observations: []Observation{
			{ID: "ev-1", Tool: "read_file", RawOutput: "1: func f() {}"},
		},
		Submission: &Submission{
			Assessment:       "needs_env_confirmation",
			Summary:          "depends on deployment",
			Entrypoint:       "f",
			InputOrigin:      "unknown",
			MitigationOrGate: "none",
			ExternalQuestion: "Is this exposed?",
			Citations:        []Citation{{EvID: "ev-1", Quote: "func f() {}"}},
		},
	}
	verdict := Verify(facts, analysis)
	updated, err := RunCritic(context.Background(), client, facts, analysis, verdict)
	if err != nil {
		t.Fatalf("RunCritic retry failed: %v", err)
	}
	if updated.Critic == nil || updated.Critic.Verdict != "AGREE" {
		t.Fatalf("expected AGREE after length retry, got %+v", updated.Critic)
	}
	if len(seenEfforts) != 2 || seenEfforts[0] != "" || seenEfforts[1] != "low" {
		t.Fatalf("expected ReasoningEffort ['', 'low'], got %#v", seenEfforts)
	}
}
