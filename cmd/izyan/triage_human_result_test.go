package main

// Phase 1 human-result workflow: run triage, read the action-first card,
// record Accept then Reject, replay offline from the saved artifacts alone,
// and compare the result with a deliberately disagreeing external control
// in the separate offline evaluator.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	triage "github.com/davniy/izyan/internal/productb/triage"
)

// copyTestTree duplicates a source fixture so the workflow can delete its
// working repository before replay and prove the saved run is self-contained.
func copyTestTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		if entry.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture tree: %v", err)
	}
	return dst
}

func sha256TestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// clearTriageLLMEnv removes every model setting: record and replay modes
// must work with no credentials and no endpoint.
func clearTriageLLMEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"LLM_ENABLED", "LLM_BASE_URL", "LLM_API_KEY",
		"LLM_ANALYZE_MODEL", "LLM_BUILD_MODEL",
		"LLM_TIMEOUT_SEC", "LLM_MAX_TOKENS", "LLM_INSECURE_TLS",
		"LLM_BUILD_MAX_RETRIES",
	} {
		t.Setenv(key, "")
	}
}

func findReplayDir(t *testing.T, out string) string {
	t.Helper()
	entries, err := filepath.Glob(filepath.Join(out, "*-replay-*"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("replay output dir = %v, err=%v", entries, err)
	}
	return entries[0]
}

// TestTriageHumanResultAcceptRejectReplay is the complete v7 human-review
// workflow: live delivery, append-only Accept/Reject history, offline replay
// with no model/repository, and human decisions surviving replay.
func TestTriageHumanResultAcceptRejectReplay(t *testing.T) {
	srv := fakeAgentAutoLLM(t, agentAutoBudgetScript(t))
	repo := copyTestTree(t, cliFixtureRepo(t))
	input := writeFindings(t, triageFinding("human-workflow-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	var runErr error
	stdout := captureStdout(t, func() {
		runErr = runTriage([]string{"--input", input, "--out", out, "--vex-projection"})
	})
	if runErr != nil {
		t.Fatalf("live triage: %v", runErr)
	}
	line := strings.TrimSpace(stdout)
	if line == "" || strings.Contains(line, "\n") {
		t.Fatalf("completed triage did not print one primary-result line: %q", stdout)
	}

	dir := runDir(t, out, "human-workflow-1")
	promptInput := assertFile(t, filepath.Join(dir, triage.PromptInputArtifactName))
	if !strings.Contains(string(promptInput), "prompt-input.v1") || !strings.Contains(string(promptInput), "read_material") {
		t.Fatalf("prompt-input.v1 does not carry the advertised surface: %s", promptInput)
	}
	sourceDecision := assertFile(t, filepath.Join(dir, "decision.json"))
	pkg, err := triage.DecodeAgentDecisionPackageJSON(sourceDecision)
	if err != nil {
		t.Fatalf("live decision package: %v", err)
	}
	if pkg.SchemaVersion != triage.DecisionPackageV7SchemaVersion || pkg.Triage == nil {
		t.Fatalf("live package is not decision-package.v7: %+v", pkg)
	}

	// 2. The v7 answer-first card and the preserved human axes.
	if pkg.Judgment == nil || pkg.ProposedAction == nil ||
		pkg.ProposedAction.Kind != triage.HumanActionClose || pkg.ProposedAction.Instruction == "" ||
		pkg.ProposedAction.Rationale == "" {
		t.Fatalf("human axes missing: judgment=%+v action=%+v", pkg.Judgment, pkg.ProposedAction)
	}
	if len(pkg.Premises) == 0 || pkg.Support == nil || pkg.Support.Level == "" {
		t.Fatalf("structured premises/support missing: premises=%+v support=%+v", pkg.Premises, pkg.Support)
	}
	premiseIDs := map[string]bool{}
	for _, premise := range pkg.Premises {
		premiseIDs[premise.ClaimID] = true
	}
	for _, id := range pkg.ProposedAction.DecisiveClaimIDs {
		if !premiseIDs[id] {
			t.Fatalf("action cites decisive claim %q that the package does not carry", id)
		}
	}
	if pkg.Scope.Boundary != triage.DecisionBoundaryExactRecords || len(pkg.Scope.Records) != 1 ||
		pkg.Scope.Records[0].ID != "CVE-2099-0001" || pkg.Scope.Records[0].SHA256 == "" {
		t.Fatalf("scope = %+v, want the captured record", pkg.Scope)
	}
	card := string(assertFile(t, filepath.Join(dir, "decision.md")))
	cardOrder := []string{
		"# Triage answer:",
		"## Audit detail",
		"### Resolution (operational, not the primary answer)",
		"## Human review packet",
		"### Investigator opinion (preserved, not rewritten)",
		"### Proposed action (human, preserved)",
	}
	previous := -1
	for _, section := range cardOrder {
		idx := strings.Index(card, section)
		if idx < 0 || idx <= previous {
			t.Fatalf("card section %q missing or out of order:\n%s", section, card)
		}
		previous = idx
	}
	for _, want := range []string{
		"Assessment: **UNRESOLVED**",
		pkg.ProposedAction.Instruction,
		pkg.ProposedAction.Rationale,
		string(pkg.Support.Level),
		pkg.Scope.Records[0].ID,
		pkg.Scope.Records[0].SHA256,
		pkg.Scope.SnapshotHash,
		"--record-decision",
		"--decision accept",
		"--decision reject",
	} {
		if !strings.Contains(card, want) {
			t.Fatalf("card lacks %q:\n%s", want, card)
		}
	}
	if pkg.DeterministicAssessment == nil ||
		pkg.DeterministicAssessment.Recommendation != triage.RecommendationUnchanged {
		t.Fatalf("deterministic diagnostic = %+v, want UNCHANGED", pkg.DeterministicAssessment)
	}
	if len(pkg.FalsifierProofs) != 0 {
		t.Fatalf("compatibility run produced proofs: %+v", pkg.FalsifierProofs)
	}

	// 3. Record Accept, then Reject, as two append-only history entries.
	clearTriageLLMEnv(t)
	record := func(args ...string) string {
		var recordErr error
		text := captureStdout(t, func() { recordErr = runTriage(args) })
		if recordErr != nil {
			t.Fatalf("record decision: %v", recordErr)
		}
		return text
	}
	acceptLine := strings.TrimSpace(record("--record-decision", dir, "--decision", "accept", "--actor", "alice", "--reason", "reviewed the captured build graph"))
	rejectLine := strings.TrimSpace(record("--record-decision", dir, "--decision", "reject", "--actor", "bob", "--reason", "deployment evidence is still missing"))
	if !strings.Contains(acceptLine, "decision=ACCEPT") || !strings.Contains(rejectLine, "decision=REJECT") {
		t.Fatalf("record output = %q / %q", acceptLine, rejectLine)
	}
	history, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil {
		t.Fatalf("ReadAgentHumanDecisions: %v", err)
	}
	if len(history) != 2 || history[0].Decision != triage.HumanDecisionAccept ||
		history[1].Decision != triage.HumanDecisionReject {
		t.Fatalf("review history = %+v", history)
	}
	sourceRecords := map[string][]byte{}
	for _, rec := range history {
		sourceRecords[rec.ID] = assertFile(t, filepath.Join(dir, "human-decisions", rec.ID+".json"))
	}

	// 4./5. Replay with no model credentials and no original repository.
	if err := os.RemoveAll(repo); err != nil {
		t.Fatalf("remove working repository: %v", err)
	}
	replayOut := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", dir, "--out", replayOut, "--vex-projection"}); err != nil {
		t.Fatalf("offline replay without model or repository: %v", err)
	}
	replayDir := findReplayDir(t, replayOut)
	var replayDoc struct {
		SchemaVersion string `json:"schema_version"`
		DecisionHash  string `json:"decision_hash"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(replayDir, triage.AgentReplayFileName)), &replayDoc); err != nil {
		t.Fatalf("agent replay: %v", err)
	}
	if replayDoc.SchemaVersion != triage.AgentReplaySchemaVersion ||
		replayDoc.DecisionHash != triage.CanonicalAgentDecisionPackageHash(pkg) {
		t.Fatalf("decision hash changed across replay: %+v", replayDoc)
	}
	if got := assertFile(t, filepath.Join(dir, "decision.json")); string(got) != string(sourceDecision) {
		t.Fatal("replay modified the source decision package")
	}
	// Human decisions are append-only and survive replay untouched.
	afterReplay, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil {
		t.Fatalf("human decisions after replay: %v", err)
	}
	if len(afterReplay) != 2 || afterReplay[0].Decision != triage.HumanDecisionAccept ||
		afterReplay[1].Decision != triage.HumanDecisionReject {
		t.Fatalf("replay lost the review history: %+v", afterReplay)
	}
	for _, rec := range afterReplay {
		copied := assertFile(t, filepath.Join(dir, "human-decisions", rec.ID+".json"))
		if string(copied) != string(sourceRecords[rec.ID]) {
			t.Fatalf("replay rewrote review record %s", rec.ID)
		}
	}

	// 6. No new machine reduction and no VEX permission appeared.
	assertNoFile(t, filepath.Join(dir, "vex.json"))
	assertNoFile(t, filepath.Join(replayDir, "vex.json"))
	if _, err := triage.ProjectAgentVEX(pkg); err == nil {
		t.Fatal("a package without a machine reduction produced a VEX permission")
	}

	// 7. Offline evaluation against a deliberately disagreeing control is
	// a separate error channel; machine counters do not absorb human
	// comparison failures.
	baselinePath := filepath.Join(t.TempDir(), "baselines.json")
	baseline := `{"schema_version":"triage-baselines.v1","baselines":[
		{"finding_id":"human-workflow-1","disposition":"UNCHANGED","expected_judgment":"EXPLOITABLE","source":"disagreeing-external-control"}]}`
	if err := os.WriteFile(baselinePath, []byte(baseline), 0o644); err != nil {
		t.Fatal(err)
	}
	evalOut := filepath.Join(t.TempDir(), "eval")
	evalErr := runTriageEval([]string{"--run", dir, "--baseline", baselinePath, "--out", evalOut})
	if evalErr != nil {
		t.Fatalf("offline evaluation of a delivered human package: %v", evalErr)
	}
	var evaluation triage.AgentDecisionEvaluation
	if err := json.Unmarshal(assertFile(t, filepath.Join(evalOut, "evaluation.json")), &evaluation); err != nil {
		t.Fatalf("evaluation.json: %v", err)
	}
	if evaluation.FindingID != "human-workflow-1" ||
		evaluation.DecisionPackageHash != triage.CanonicalAgentDecisionPackageHash(pkg) ||
		evaluation.Coverage.ControlDisposition != triage.ComparisonAssessed ||
		evaluation.Coverage.ExpectedJudgment != triage.ComparisonAssessed {
		t.Fatalf("evaluation identity/coverage = %+v", evaluation)
	}
	if evaluation.Automatic.FalseSafe != 0 || evaluation.Automatic.AuthorizedFalseSafe != 0 ||
		evaluation.Human.AuthoritativeResolutionClosed != 0 {
		t.Fatalf("human comparison leaked into automatic authority counters: automatic=%+v human=%+v", evaluation.Automatic, evaluation.Human)
	}
	if !evaluation.Abstention {
		t.Fatalf("an UNRESOLVED answer must remain an abstention in evaluation: %+v", evaluation)
	}
	if got := assertFile(t, filepath.Join(dir, "decision.json")); string(got) != string(sourceDecision) {
		t.Fatal("offline evaluation modified the saved decision package")
	}
}

// TestTriageHumanResultDoesNotPublishMachineSafe pins the exit-code
// boundary: exit 0 means the human package was delivered, not that a
// machine reduction or VEX statement was established. The same package
// still trips an explicitly requested CI threshold, and no human or
// model-authored field can turn it into a machine-safe result.
func TestTriageHumanResultDoesNotPublishMachineSafe(t *testing.T) {
	// A context-only negative is deliverable, but the machine basis stays
	// partial: no model-authored field can make it a machine-safe result.
	srv := fakeAgentAutoLLM(t, agentAutoBudgetScript(t))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("human-not-safe-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	var runErr error
	_ = captureStdout(t, func() {
		runErr = runTriage([]string{"--input", input, "--out", out, "--vex-projection"})
	})
	if runErr != nil {
		t.Fatalf("a delivered human package must exit 0: %v", runErr)
	}
	dir := runDir(t, out, "human-not-safe-1")
	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(dir, "decision.json")))
	if err != nil {
		t.Fatalf("decision package: %v", err)
	}
	if pkg.ProposedAction == nil || pkg.ProposedAction.Kind != triage.HumanActionClose || pkg.ProposedAction.Instruction == "" {
		t.Fatalf("human action was not delivered: %+v", pkg.ProposedAction)
	}
	if pkg.DeterministicAssessment == nil || pkg.DeterministicAssessment.Recommendation != triage.RecommendationUnchanged {
		t.Fatalf("budgeted run produced a non-unchanged diagnostic: %+v", pkg.DeterministicAssessment)
	}

	// No human/model field can satisfy the VEX prerequisite or a machine
	// reduction, and the projection stays default-off/denied.
	assertNoFile(t, filepath.Join(dir, "vex.json"))
	if _, err := triage.ProjectAgentVEX(pkg); err == nil {
		t.Fatal("an UNCHANGED package produced a VEX not_affected statement")
	}
	for _, path := range []string{filepath.Join(dir, "decision.json"), filepath.Join(dir, "decision.md")} {
		body := string(assertFile(t, path))
		for _, forbidden := range []string{"NOT_AFFECTED", "NO_EXPLOIT_PATH_FOUND"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("%s presents a Product A authority verdict %q", path, forbidden)
			}
		}
	}
	audit := string(assertFile(t, filepath.Join(dir, "audit", "events.jsonl")))
	if !strings.Contains(audit, `"type":"vex_projection"`) || !strings.Contains(audit, `"status":"denied"`) {
		t.Fatalf("denied VEX projection was not recorded: %s", audit)
	}
}

// TestTriageHumanResultBudgetFinalization records a run whose initial
// exchange budget forced the bounded finalization turn. The package must
// carry that budget outcome, keep the delivered action, and replay it
// byte-identically — a finalized run is never presented as an investigation
// that ran to completion.
func TestTriageHumanResultBudgetFinalization(t *testing.T) {
	srv := fakeAgentAutoLLM(t, agentAutoBudgetScript(t))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("human-budget-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out, "--max-steps", "1"}); err != nil {
		t.Fatalf("budgeted triage: %v", err)
	}
	dir := runDir(t, out, "human-budget-1")
	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(dir, "decision.json")))
	if err != nil {
		t.Fatalf("decision package: %v", err)
	}
	if pkg.SchemaVersion != triage.DecisionPackageV7SchemaVersion {
		t.Fatalf("decision schema = %q", pkg.SchemaVersion)
	}
	if pkg.Resolution.Outcome == triage.ResolutionOutcomeFailed ||
		pkg.Resolution.Outcome == triage.ResolutionOutcomeInputUnavailable {
		t.Fatalf("budgeted run was not delivered: %+v", pkg.Resolution)
	}
	if pkg.TechnicalAssessment.BudgetResult != "finalized_after_step_budget" {
		t.Fatalf("budget result = %q", pkg.TechnicalAssessment.BudgetResult)
	}
	if pkg.ProposedAction == nil || pkg.ProposedAction.Kind != triage.HumanActionClose || pkg.ProposedAction.Instruction == "" {
		t.Fatalf("finalization did not deliver an action: %+v", pkg.ProposedAction)
	}
	if pkg.DeterministicAssessment == nil || pkg.DeterministicAssessment.Recommendation != triage.RecommendationUnchanged {
		t.Fatalf("budgeted run produced a non-unchanged diagnostic: %+v", pkg.DeterministicAssessment)
	}
	card := string(assertFile(t, filepath.Join(dir, "decision.md")))
	if !strings.Contains(card, "finalized_after_step_budget") {
		t.Fatalf("card hides the budget outcome:\n%s", card)
	}
	if strings.Contains(strings.ToLower(card), "investigation complete") {
		t.Fatalf("card claims the budgeted investigation was complete:\n%s", card)
	}
	if pkg.Triage == nil {
		t.Fatal("budgeted v7 package carries no primary answer")
	}

	clearTriageLLMEnv(t)
	replayOut := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", dir, "--out", replayOut}); err != nil {
		t.Fatalf("replay budgeted run: %v", err)
	}
	replayDir := findReplayDir(t, replayOut)
	var replayDoc struct {
		SchemaVersion string `json:"schema_version"`
		DecisionHash  string `json:"decision_hash"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(replayDir, triage.AgentReplayFileName)), &replayDoc); err != nil {
		t.Fatalf("agent replay document: %v", err)
	}
	if replayDoc.SchemaVersion != triage.AgentReplaySchemaVersion ||
		replayDoc.DecisionHash != triage.CanonicalAgentDecisionPackageHash(pkg) {
		t.Fatalf("replay changed the budgeted decision package: %+v", replayDoc)
	}
}

// TestTriageHumanResultCopiedCompatibilityRunReplays: the compatibility
// binding stores the captured finding record as the run-relative
// input.json. A completed run copied elsewhere replays from its own bytes
// after the original directory (and source repository) is gone.
func TestTriageHumanResultCopiedCompatibilityRunReplays(t *testing.T) {
	srv := fakeAgentAutoLLM(t, agentAutoBudgetScript(t))
	repo := copyTestTree(t, cliFixtureRepo(t))
	input := writeFindings(t, triageFinding("human-copy-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatalf("live triage: %v", err)
	}
	sourceDir := runDir(t, out, "human-copy-1")
	sourceDecision := assertFile(t, filepath.Join(sourceDir, "decision.json"))
	sourcePkg, err := triage.DecodeAgentDecisionPackageJSON(sourceDecision)
	if err != nil {
		t.Fatalf("source decision: %v", err)
	}

	var stage0 struct {
		Advisory struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"advisory"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(sourceDir, "stage0.json")), &stage0); err != nil {
		t.Fatalf("stage0.json: %v", err)
	}
	if stage0.Advisory.Path != "input.json" || stage0.Advisory.SHA256 == "" {
		t.Fatalf("captured record binding = %+v, want run-relative input.json with a digest", stage0.Advisory)
	}
	inputBytes := assertFile(t, filepath.Join(sourceDir, "input.json"))
	if stage0.Advisory.Size > 0 && int64(len(inputBytes)) != stage0.Advisory.Size {
		t.Fatalf("captured record size = %d, input.json = %d", stage0.Advisory.Size, len(inputBytes))
	}

	copiedDir := copyTestTree(t, sourceDir)
	clearTriageLLMEnv(t)
	if err := os.RemoveAll(out); err != nil {
		t.Fatalf("remove original run: %v", err)
	}
	if err := os.RemoveAll(repo); err != nil {
		t.Fatalf("remove source repository: %v", err)
	}
	replayOut := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", copiedDir, "--out", replayOut}); err != nil {
		t.Fatalf("replay copied run: %v", err)
	}
	replayDir := findReplayDir(t, replayOut)
	var replayDoc struct {
		DecisionHash string `json:"decision_hash"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(replayDir, triage.AgentReplayFileName)), &replayDoc); err != nil {
		t.Fatalf("agent replay: %v", err)
	}
	if replayDoc.DecisionHash != triage.CanonicalAgentDecisionPackageHash(sourcePkg) {
		t.Fatal("copied-run replay changed the decision package")
	}
}

// cliAssessmentCataloglessProposal carries a falsifier proposal even though
// the run supplies no condition catalog. The assessment is otherwise valid:
// the packet, evidence and claim are complete, so only catalog admission can
// refuse the proposal.
const cliAssessmentCataloglessProposal = `{
  "schema_version": "assessment.v4",
  "verdict": "NOT_EXPLOITABLE",
  "summary": "the declared vulnerable module is absent from the product snapshot",
  "mechanism": "the captured product snapshot carries no vulnerable component",
  "confidence": {"level": "HIGH", "reason": "direct inspection of the captured deterministic observation"},
  "claims": [
    {"id": "c1", "statement": "the product snapshot carries no vulnerable component", "basis": "INTERPRETED", "subject": "vulnerable component presence", "scope": "captured product snapshot", "decision_relevant": true, "evidence_refs": ["ev-1"]}
  ],
  "evidence": [
    {"id": "ev-1", "kind": "det", "locator": "det:det-0001"}
  ],
  "negative_argument": {
    "prerequisite": "the vulnerable component is present in the product snapshot",
    "necessity": "the advisory requires the affected component to be present",
    "supporting_claim_ids": ["c1"],
    "supporting_evidence_refs": ["ev-1"],
    "alternative_implementations": ["none identified in the captured snapshot"],
    "strongest_counterexample": "a different snapshot could carry the component",
    "disconfirmation_attempts": [
      {"claim_id": "c1", "method": "TARGETED_TOOL_CALL", "description": "read the captured product snapshot", "evidence_refs": ["ev-1"], "outcome": "NO_COUNTEREXAMPLE_FOUND"}
    ]
  },
  "proposed_action": {"kind": "CLOSE", "instruction": "close the ticket as not exploitable", "rationale": "the recorded snapshot carries no vulnerable component", "scope": "captured product snapshot", "decisive_claim_ids": ["c1"], "reconsider_when": ["the vulnerable component appears in a captured snapshot"]},
  "falsifier_proposals": [
    {"id": "fp-1", "claim_id": "c1", "condition_id": "cond-CVE-2099-0001", "kind": "code_absent", "subjects": [{"package": "example.org/ghostpkg", "symbol": "GhostFn"}], "evidence_refs": ["ev-1"]}
  ]
}`

// TestNoCatalogRequiresNoProposalRepair: without a supplied condition
// catalog the prompt says machine falsifier proposals are unavailable, the
// run terminates after the agent's answer (no repair turn for a missing run
// binding), and the human action still ships with no machine reduction.
func TestNoCatalogRequiresNoProposalRepair(t *testing.T) {
	assessment := cliAssessmentCataloglessProposal
	review := cliAgentAutoJSON(t, cliAgentAutoReview())
	investigatorCalls := 0
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			investigatorCalls++
			if call == 0 {
				return autoReply{toolCalls: cliAgentAutoToolCall("investigator-1", "get_product_snapshot")}
			}
			return autoReply{content: assessment}
		}
		switch call {
		case 0:
			return autoReply{toolCalls: cliAgentAutoToolCall("blind-1", "get_product_snapshot")}
		case 1:
			return autoReply{content: assessment}
		case 2:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: review}
		}
	})
	repo := copyTestTree(t, cliFixtureRepo(t))
	input := writeFindings(t, triageFinding("no-catalog-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatalf("no-catalog triage: %v", err)
	}
	if investigatorCalls != 2 {
		t.Fatalf("no-catalog investigator made %d model call(s), want 2 (no proposal repair turn)", investigatorCalls)
	}

	dir := runDir(t, out, "no-catalog-1")
	promptInput := string(assertFile(t, filepath.Join(dir, triage.PromptInputArtifactName)))
	for _, want := range []string{
		"Machine falsifier proposals are unavailable in this run",
		"no condition catalog is bound to this run",
		"Proposals are optional",
	} {
		if !strings.Contains(promptInput, want) {
			t.Fatalf("no-catalog prompt missing %q", want)
		}
	}
	if strings.Contains(promptInput, `"condition_id":"cond-CVE-2099-0001"`) {
		t.Fatal("no-catalog prompt advertises the advisory-derived condition id")
	}

	pkg := readAgentDecision(t, dir)
	if pkg.ProposedAction == nil || pkg.ProposedAction.Kind != triage.HumanActionClose || pkg.ProposedAction.Instruction == "" {
		t.Fatalf("human action lost without a catalog: %+v", pkg.ProposedAction)
	}
	if pkg.DeterministicAssessment == nil ||
		pkg.DeterministicAssessment.Recommendation != triage.RecommendationUnchanged {
		t.Fatalf("no-catalog run minted a machine reduction: %+v", pkg.DeterministicAssessment)
	}
	if pkg.Resolution.Authorized {
		t.Fatalf("no-catalog run authorized a resolution: %+v", pkg.Resolution)
	}
	if len(pkg.FalsifierProofs) != 0 {
		t.Fatalf("no-catalog run published falsifier proofs: %+v", pkg.FalsifierProofs)
	}
}

// TestBranchReviewCLIOfflineSmoke executes the real CLI after closing the only
// scripted model endpoint and deleting the original checkout. Answer, decision
// and replay can therefore use only the captured contract and run artifacts.
func branchReviewCLIFixture(t *testing.T) (string, triage.AgentDecisionPackage) {
	t.Helper()
	// Keep the captured v4 assessment intact (confidence, negative argument
	// and evidence) while adding the one prepared human question and its
	// conditional actions.
	var raw map[string]any
	if err := json.Unmarshal([]byte(cliAssessmentDet), &raw); err != nil {
		t.Fatal(err)
	}
	raw["finding_id"] = "branch-review-cli"
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	var assessment triage.AgentAssessment
	if err := json.Unmarshal(data, &assessment); err != nil {
		t.Fatal(err)
	}
	assessment.ProposedAction.Kind = triage.HumanActionKeepOpen
	assessment.EnvironmentVariables = []triage.EnvironmentVariableProposal{{ID: triage.VariableDeploymentPerimeter}}
	for _, value := range []string{"cluster-internal", "public", triage.EnvironmentUnknown} {
		action := assessment.ProposedAction
		if value == "cluster-internal" {
			action.Kind = triage.HumanActionAcceptEnvironmentalMitigation
		}
		assessment.ConditionalActions = append(assessment.ConditionalActions, triage.ConditionalActionProposal{Assignments: map[string]string{triage.VariableDeploymentPerimeter: value}, Judgment: triage.LLMJudgment{Verdict: triage.VerdictInconclusive}, Action: action})
	}
	response, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	review := cliAgentAutoJSON(t, cliAgentAutoReview())
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			if call == 0 {
				return autoReply{toolCalls: cliAgentAutoToolCall("investigator-1", "get_product_snapshot")}
			}
			return autoReply{content: string(response)}
		}
		// The reviewer roles observe the snapshot in their own sessions, so
		// the shared det:det-0001 citation is role-local and admissible.
		switch call {
		case 0:
			return autoReply{toolCalls: cliAgentAutoToolCall("blind-1", "get_product_snapshot")}
		case 1:
			return autoReply{content: string(response)}
		case 2:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: review}
		}
	})
	repo := copyTestTree(t, cliFixtureRepo(t))
	input := writeFindings(t, triageFinding("branch-review-cli", repo))
	out := filepath.Join(t.TempDir(), "live")
	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatal(err)
	}
	dir := runDir(t, out, "branch-review-cli")
	pkg := readAgentDecision(t, dir)
	if pkg.HumanReviewPlan == nil || len(pkg.HumanReviewPlan.Variables) != 1 {
		t.Fatalf("missing captured question: %+v", pkg.HumanReviewPlan)
	}
	srv.Close()
	if err := os.RemoveAll(repo); err != nil {
		t.Fatal(err)
	}
	clearTriageLLMEnv(t)
	return dir, pkg
}

func TestBranchReviewCLIOfflineSmoke(t *testing.T) {
	dir, pkg := branchReviewCLIFixture(t)
	binary := filepath.Join(t.TempDir(), "izyan")
	build := exec.Command("go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build smoke binary: %s: %v", output, err)
	}
	run := func(args ...string) string {
		t.Helper()
		command := exec.Command(binary, append([]string{"triage"}, args...)...)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("CLI %v: %s: %v", args, output, err)
		}
		t.Logf("CLI %v\n%s", args, output)
		return string(output)
	}
	selected := run("--record-decision", dir, "--actor", "operator", "--answer", "deployment_perimeter=cluster-internal")
	if !strings.Contains(selected, "action=ACCEPT_ENVIRONMENTAL_MITIGATION") || !strings.Contains(selected, "status=COMPLETE") {
		t.Fatal(selected)
	}
	pin := presentedReviewProjection(t, selected)
	run("--record-decision", dir, "--actor", "operator", "--decision", "accept", "--projection-hash", pin)
	run("--record-decision", dir, "--actor", "operator", "--decision", "reject", "--projection-hash", pin)
	// The v7 agent replay writes only agent-replay.json/md and its audit
	// event; review history stays an append-only source artifact that replay
	// must not rewrite or re-create.
	sourceReview := map[string][]byte{}
	for _, collection := range []string{"environment-assertions", "human-decisions"} {
		entries, err := os.ReadDir(filepath.Join(dir, collection))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			sourceReview[filepath.Join(collection, e.Name())] = assertFile(t, filepath.Join(dir, collection, e.Name()))
		}
	}
	sourceDecision := assertFile(t, filepath.Join(dir, "decision.json"))
	replayOut := filepath.Join(t.TempDir(), "replay")
	run("--replay-run", dir, "--out", replayOut)
	replayDir := findReplayDir(t, replayOut)
	for path, before := range sourceReview {
		if after := assertFile(t, filepath.Join(dir, path)); string(before) != string(after) {
			t.Fatalf("replay rewrote original review bytes %s", path)
		}
	}
	if after := assertFile(t, filepath.Join(dir, "decision.json")); string(after) != string(sourceDecision) {
		t.Fatal("review changed machine/package claims")
	}
	history, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil || len(history) != 2 {
		t.Fatalf("replayed history: %+v %v", history, err)
	}
	var replayDoc struct {
		HumanDecisionCreated bool `json:"human_decision_created"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(replayDir, triage.AgentReplayFileName)), &replayDoc); err != nil {
		t.Fatalf("agent replay: %v", err)
	}
	if replayDoc.HumanDecisionCreated {
		t.Fatal("replay claimed to create a human decision")
	}
}

func presentedReviewProjection(t *testing.T, output string) string {
	t.Helper()
	for _, field := range strings.Fields(output) {
		if value, ok := strings.CutPrefix(field, "projection="); ok && len(value) == 64 {
			return value
		}
	}
	t.Fatalf("missing presented projection: %s", output)
	return ""
}

func TestBranchReviewCLIRejectsInterleavedSelection(t *testing.T) {
	dir, pkg := branchReviewCLIFixture(t)
	var reviewErr error
	first := captureStdout(t, func() {
		reviewErr = runTriage([]string{"--record-decision", dir, "--actor", "alice", "--answer", "deployment_perimeter=public"})
	})
	if reviewErr != nil || !strings.Contains(first, "action=KEEP_OPEN") {
		t.Fatalf("Alice presentation: %s %v", first, reviewErr)
	}
	oldPin := presentedReviewProjection(t, first)
	if !strings.Contains(first, "--decision accept --projection-hash "+oldPin) || !strings.Contains(first, "--decision reject --projection-hash "+oldPin) {
		t.Fatalf("missing copy-safe commands: %s", first)
	}
	second := captureStdout(t, func() {
		reviewErr = runTriage([]string{"--record-decision", dir, "--actor", "bob", "--answer", "deployment_perimeter=cluster-internal"})
	})
	if reviewErr != nil || !strings.Contains(second, "action=ACCEPT_ENVIRONMENTAL_MITIGATION") {
		t.Fatalf("Bob presentation: %s %v", second, reviewErr)
	}
	newPin := presentedReviewProjection(t, second)
	if oldPin == newPin {
		t.Fatal("supersession did not change projection")
	}
	for _, choice := range []string{"accept", "reject"} {
		err := runTriage([]string{"--record-decision", dir, "--actor", "alice", "--decision", choice, "--projection-hash", oldPin})
		wantExit(t, err, triage.ExitCodeError)
		if !strings.Contains(err.Error(), "projection changed") {
			t.Fatalf("stale decision not rejected by writer: %v", err)
		}
	}
	err := runTriage([]string{"--record-decision", dir, "--actor", "alice", "--decision", "accept"})
	wantExit(t, err, triage.ExitCodeError)
	if !strings.Contains(err.Error(), "requires --projection-hash") {
		t.Fatal(err)
	}
	if history, err := triage.ReadAgentHumanDecisions(dir, pkg); err != nil || len(history) != 0 {
		t.Fatalf("stale or unpinned decision persisted: %+v %v", history, err)
	}
	if err := runTriage([]string{"--record-decision", dir, "--actor", "bob", "--decision", "accept", "--projection-hash", newPin}); err != nil {
		t.Fatal(err)
	}
	// Explicitly restating every answer is the supported one-step alternative;
	// it uses the selected hash and the same locked writer check.
	if err := runTriage([]string{"--record-decision", dir, "--actor", "alice", "--answer", "deployment_perimeter=public", "--decision", "reject"}); err != nil {
		t.Fatal(err)
	}
	history, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil || len(history) != 2 {
		t.Fatalf("valid pinned/one-step decisions: %+v %v", history, err)
	}
}

// cliAgentAutoHumanRequired is a grounded negative assessment.v4 whose
// investigator confidence stays below the automatic threshold and whose
// prepared plan carries one deployment-perimeter question. It produces a
// substantive HUMAN_REQUIRED handoff without asking a human to investigate.
func cliAgentAutoHumanRequired() map[string]any {
	assessment := cliAgentAutoNegative(nil)
	assessment["confidence"] = map[string]any{
		"level":  "LOW",
		"reason": "the deployment perimeter is not recorded",
	}
	proposed := assessment["proposed_action"].(map[string]any)
	proposed["kind"] = "KEEP_OPEN"
	proposed["instruction"] = "keep the finding open pending the prepared environment answer"
	assessment["environment_variables"] = []any{map[string]any{"id": "deployment_perimeter"}}
	var actions []any
	for _, value := range []string{"cluster-internal", "public", "unknown"} {
		action := map[string]any{}
		for key, item := range proposed {
			action[key] = item
		}
		if value == "cluster-internal" {
			action["kind"] = "ACCEPT_ENVIRONMENTAL_MITIGATION"
			action["instruction"] = "accept the prepared cluster-internal mitigation"
		}
		actions = append(actions, map[string]any{
			"assignments": map[string]string{"deployment_perimeter": value},
			"judgment":    map[string]any{"verdict": "INCONCLUSIVE", "summary": "prepared branch for " + value},
			"action":      action,
		})
	}
	assessment["conditional_actions"] = actions
	return assessment
}

// runCLIHumanRequired executes the live agent_auto route and returns one
// HUMAN_REQUIRED v5 run. The model endpoint is closed before return so every
// subsequent review-mode assertion also proves offline operation.
func runCLIHumanRequired(t *testing.T, findingID string) (dir string, pkg triage.AgentDecisionPackage, out string) {
	t.Helper()
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoHumanRequired())}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding(findingID, repo))
	out = filepath.Join(t.TempDir(), "out")
	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out, "--decision-mode", "agent_auto"}); err != nil {
		t.Fatalf("live human-required triage: %v", err)
	}
	srv.Close()
	clearTriageLLMEnv(t)
	dir = runDir(t, out, findingID)
	data := assertFile(t, filepath.Join(dir, "decision.json"))
	decoded, err := triage.DecodeAgentDecisionPackageJSON(data)
	if err != nil {
		t.Fatalf("human-required decision.json: %v", err)
	}
	if decoded.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired {
		t.Fatalf("resolution outcome = %s, want HUMAN_REQUIRED", decoded.Resolution.Outcome)
	}
	return dir, decoded, out
}

func presentedReviewSession(t *testing.T, output string) string {
	t.Helper()
	for _, field := range strings.Fields(output) {
		if value, ok := strings.CutPrefix(field, "session=rs-"); ok {
			return "rs-" + value
		}
	}
	t.Fatalf("missing presented review session: %s", output)
	return ""
}

// TestTriageCLIReviewSession records explicit START/FINISH and touch/reopen/
// rerun/follow-up events through the real CLI, and reports them as measured
// work without creating any machine result.
func TestTriageCLIReviewSession(t *testing.T) {
	dir, pkg, _ := runCLIHumanRequired(t, "review-session-cli")
	record := func(args ...string) string {
		t.Helper()
		var runErr error
		stdout := captureStdout(t, func() { runErr = runTriage(args) })
		if runErr != nil {
			t.Fatalf("runTriage %v: %v", args, runErr)
		}
		return stdout
	}
	startOut := record("--record-decision", dir, "--actor", "alice", "--review-start")
	session := presentedReviewSession(t, startOut)
	if !strings.Contains(startOut, "event=START") {
		t.Fatalf("start output = %q", startOut)
	}
	for _, flag := range []string{"--review-touch", "--review-reopen", "--review-tool-rerun", "--review-follow-up"} {
		output := record("--record-decision", dir, "--actor", "alice", flag, "--review-session", session)
		if !strings.Contains(output, "session="+session) {
			t.Fatalf("%s output = %q", flag, output)
		}
	}
	finishOut := record("--record-decision", dir, "--actor", "alice", "--review-finish", "--review-session", session)
	if !strings.Contains(finishOut, "event=FINISH") || !strings.Contains(finishOut, "active_ms=") {
		t.Fatalf("finish output = %q", finishOut)
	}
	work, err := triage.ReadAgentReviewWorkload(dir, pkg)
	if err != nil {
		t.Fatalf("ReadAgentReviewWorkload: %v", err)
	}
	if !work.Measured || work.Sessions != 1 || work.Completed != 1 || work.Open != 0 ||
		work.Touches != 1 || work.Reopens != 1 || work.ToolReruns != 1 || work.FollowUps != 1 {
		t.Fatalf("measured workload = %+v", work)
	}
	if work.ActiveReview < 0 {
		t.Fatalf("negative active time = %s", work.ActiveReview)
	}
}

// TestTriageCLINoPlanHumanHandoff pins the no-prepared-plan HUMAN_REQUIRED
// path: the packet's package-only Accept/Reject/review commands must actually
// record, without inventing environment questions or machine authority.
func TestTriageCLINoPlanHumanHandoff(t *testing.T) {
	dir, pkg, _ := runCLIHumanRequired(t, "no-plan-cli")
	pkg.HumanReviewPlan = nil
	if err := pkg.Validate(); err != nil {
		t.Fatalf("no-plan human-required package: %v", err)
	}
	data, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(dir, "decision.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "decision.md"), triage.RenderAgentDecisionMarkdown(pkg), 0o644); err != nil {
		t.Fatal(err)
	}
	record := func(args ...string) string {
		t.Helper()
		var runErr error
		stdout := captureStdout(t, func() { runErr = runTriage(args) })
		if runErr != nil {
			t.Fatalf("runTriage %v: %v", args, runErr)
		}
		return stdout
	}
	startOut := record("--record-decision", dir, "--actor", "alice", "--review-start")
	session := presentedReviewSession(t, startOut)
	decisionOut := record("--record-decision", dir, "--actor", "alice", "--decision", "accept")
	if !strings.Contains(decisionOut, "branch="+triage.HumanPackageOnlyBranchID) {
		t.Fatalf("package-only decision output = %q", decisionOut)
	}
	finishOut := record("--record-decision", dir, "--actor", "alice", "--review-finish", "--review-session", session)
	if !strings.Contains(finishOut, "event=FINISH") {
		t.Fatalf("package-only finish output = %q", finishOut)
	}
	history, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil || len(history) != 1 || history[0].BranchID != triage.HumanPackageOnlyBranchID {
		t.Fatalf("package-only history = %+v %v", history, err)
	}
	work, err := triage.ReadAgentReviewWorkload(dir, pkg)
	if err != nil || !work.Measured || work.Completed != 1 {
		t.Fatalf("package-only workload = %+v %v", work, err)
	}
	projection, err := triage.ApplyAgentEnvironmentAssertions(pkg, nil)
	if err != nil || projection.BranchID != triage.HumanPackageOnlyBranchID {
		t.Fatalf("package-only projection = %+v %v", projection, err)
	}
}
