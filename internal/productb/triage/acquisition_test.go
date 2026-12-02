package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/triage/triagefixture"
	"github.com/davniy/izyan/internal/toolchain"
)

type acquisitionFakeCall struct {
	Tool string
	Args string
}

type acquisitionFakeTool struct {
	defs    []string
	calls   []acquisitionFakeCall
	payload map[string]string
}

func (f *acquisitionFakeTool) Definitions() []llm.ToolDefinition {
	defs := make([]llm.ToolDefinition, 0, len(f.defs))
	for _, name := range f.defs {
		defs = append(defs, llm.ToolDefinition{Type: "function", Function: llm.FunctionSpec{Name: name}})
	}
	return defs
}

func (f *acquisitionFakeTool) Call(_ context.Context, name string, args json.RawMessage) ToolObservation {
	f.calls = append(f.calls, acquisitionFakeCall{Tool: name, Args: string(args)})
	payload := f.payload[name]
	return ToolObservation{
		ID: fmt.Sprintf("det-%04d", len(f.calls)), Tool: name, Status: ToolStatusOK,
		Coverage: "COMPLETE", Data: json.RawMessage(payload), DataSHA256: hashBytes([]byte(payload)),
	}
}

func TestAcquisitionBudgetAndDedup(t *testing.T) {
	fake := &acquisitionFakeTool{defs: []string{"find_callers"}, payload: map[string]string{"find_callers": `{"tool":"find_callers","tool_status":"OK","completeness":"COMPLETE","data":{"call_sites":[],"count":0}}`}}
	state := &acquisitionState{
		tools: fake, started: time.Now(), deadline: time.Now().Add(time.Minute),
		seen: map[string]bool{}, defined: map[string]bool{"find_callers": true}, observed: map[string]bool{},
		acq:  EvidenceAcquisition{Passes: []AcquisitionPass{{Number: 1}, {Number: 2}}},
		pass: 1, traceClosed: map[string]bool{}, tracePath: map[string]bool{},
	}
	ctx := context.Background()
	state.call(ctx, 1, "find_callers", map[string]any{"package": "a", "symbol": "one"})
	state.call(ctx, 1, "find_callers", map[string]any{"package": "a", "symbol": "one"})
	if len(fake.calls) != 1 {
		t.Fatalf("duplicate call executed %d times, want 1", len(fake.calls))
	}
	if len(state.acq.Passes[0].Calls) != 2 || !state.acq.Passes[0].Calls[1].Duplicate {
		t.Fatalf("duplicate was not recorded: %+v", state.acq.Passes[0].Calls)
	}
	for i := 0; i < 12; i++ {
		state.call(ctx, 1, "find_callers", map[string]any{"package": "a", "symbol": fmt.Sprintf("s%d", i)})
	}
	executed := 0
	for _, call := range state.acq.Passes[0].Calls {
		if call.Executed {
			executed++
		}
	}
	if executed > AcquisitionMaxCalls || len(fake.calls) > AcquisitionMaxCalls {
		t.Fatalf("budget exceeded: executed=%d tool calls=%d cap=%d", executed, len(fake.calls), AcquisitionMaxCalls)
	}
	if executed != AcquisitionMaxCalls {
		t.Fatalf("executed = %d, want the hard cap %d", executed, AcquisitionMaxCalls)
	}
	last := state.acq.Passes[0].Calls[len(state.acq.Passes[0].Calls)-1]
	if last.Refused == "" {
		t.Fatalf("budget-refused call lacks a reason: %+v", last)
	}
}

// TestHeadscaleCapturedClosedGraphYieldsV7Negative replays the blind role's
// archived four-symbol batch. A complete closed graph plus a failed duplicate
// trace is ANSWERED NOT_EXPLOITABLE SUPPORTED; the failed neighbour is not
// turned into negative evidence and does not erase the complete measurement.
func TestHeadscaleCapturedClosedGraphYieldsV7Negative(t *testing.T) {
	archivePath := filepath.Join("..", "..", "..", "eval", "agent_auto", "runs",
		"v6-live-headscale4-20261121", "attempts",
		"vex-attempt-3a705acee6b735517aecbe7ea4740be91036e5036f1a419c1419843c98728386",
		"run", "agent-observations-blind-reviewer.json")
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		t.Skipf("optional saved Headscale archive not present: %v", err)
	}
	var archive ObservationArchive
	if err := json.Unmarshal(raw, &archive); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if err := archive.resolvePayloads(); err != nil {
		t.Fatal(err)
	}
	scopeRaw, err := os.ReadFile(filepath.Join("testdata", "headscale-release-scope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var scope affected.ReleasePackageScope
	if err := json.Unmarshal(scopeRaw, &scope); err != nil {
		t.Fatal(err)
	}
	release := ReleasePackageScope{
		Target: scope.Target, RecipeRef: scope.RecipeRef, RecipeSHA256: scope.RecipeSHA256,
		RecipeBuildID: scope.RecipeBuildID, ModuleRoot: scope.ModuleRoot, Entrypoint: scope.Entrypoint,
	}
	subjects := []AffectedSymbol{
		{Package: "golang.org/x/net/html", Symbol: "Parse"},
		{Package: "golang.org/x/net/html", Symbol: "ParseFragment"},
		{Package: "golang.org/x/net/html", Symbol: "ParseFragmentWithOptions"},
		{Package: "golang.org/x/net/html", Symbol: "ParseWithOptions"},
	}
	snapshotHash := ""
	for _, obs := range archive.Observations {
		if obs.SnapshotHash != "" {
			snapshotHash = obs.SnapshotHash
			break
		}
	}
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID:         "vex-f4de04efe5b8a9153502047c",
		Scope:             DecisionScope{SnapshotHash: snapshotHash, Boundary: DecisionBoundaryExactRecords},
		SnapshotHash:      snapshotHash,
		ReleaseScope:      &release,
		AffectedSymbols:   subjects,
		BlindObservations: archive.Observations,
	})
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{
		TriageAnswerInput: TriageAnswerInput{
			FindingID:         "vex-f4de04efe5b8a9153502047c",
			Scope:             DecisionScope{SnapshotHash: snapshotHash, Boundary: DecisionBoundaryExactRecords},
			SnapshotHash:      snapshotHash,
			ReleaseScope:      &release,
			AffectedSymbols:   subjects,
			ReachabilityFacts: facts,
			BlindObservations: archive.Observations,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityNotExploitable ||
		answer.EvidenceClass != TriageEvidenceSupported {
		t.Fatalf("Headscale captured answer = %+v", answer)
	}
	if !strings.Contains(answer.Reason, "closed static caller graph") {
		t.Fatalf("reason = %s", answer.Reason)
	}
}

func liveAcquisitionTools(t *testing.T, group string) (*DeterministicTools, func(), triagefixture.Fixture, string) {
	t.Helper()
	fixture := requireTriageFixture(t, group)
	ctx, cancel := context.WithTimeout(t.Context(), fixtureSessionTimeout)
	defer cancel()
	tc, notes := toolchain.Resolve(ctx, "")
	if tc.Mismatch {
		t.Fatalf("%s fixture toolchain mismatch: %v", group, notes)
	}
	sess, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID: fixture.CVEID, SnapshotRoot: fixture.Root, ExternalSHA: fixture.CommitSHA,
		ToolchainBin: tc.GoBin, ToolchainEnv: tc.Env, ToolchainVer: tc.Version,
		AllowExec: false, AllowNet: false, Audit: evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("%s evidence session: %v", group, err)
	}
	client, err := sess.Connect(ctx)
	if err != nil {
		t.Fatalf("%s connect: %v", group, err)
	}
	return &DeterministicTools{
		Caller:           ClientCaller{Client: client},
		Catalog:          CatalogFromCheckCatalog(sess.CheckCatalog()),
		ObservationStore: NewObservationStore(0),
	}, func() { _ = client.Close() }, fixture, fixture.ContentSHA256
}

func runLiveAcquisition(t *testing.T, group string, descriptors []PrerequisiteRequirement, module string) (EvidenceAcquisition, TriageAnswer) {
	t.Helper()
	tools, closeFn, fixture, snapshotHash := liveAcquisitionTools(t, group)
	defer closeFn()
	scope := DecisionScope{SnapshotHash: snapshotHash, Boundary: DecisionBoundaryExactRecords}
	advisory, err := os.ReadFile(fixture.AdvisoryPath)
	if err != nil {
		t.Fatalf("%s captured advisory: %v", group, err)
	}
	findingID := "live-" + fixture.CVEID
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion, FindingID: findingID,
			Vulnerability: Vulnerability{IDs: []string{fixture.CVEID}},
			Target:        Target{Repository: fixture.Root, Revision: fixture.CommitSHA},
		},
		Raw: []byte("live acquisition fixture " + fixture.CVEID),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: snapshotHash}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, AdvisoryRaw: advisory, SnapshotHash: snapshotHash,
		RequestedTarget: target, ReviewedDescriptors: descriptors,
	})
	if err != nil {
		t.Fatalf("%s requirement derivation: %v", group, err)
	}
	var dep *DependencyApplicability
	if module != "" {
		dep = &DependencyApplicability{
			SchemaVersion: DependencyApplicabilitySchemaVersion, ModulePath: module,
			ObservedVersion: "prepared-version", VersionBasis: DependencyBasisDeclaredRequirement,
			Result: DependencyRangeInRange, SnapshotHash: snapshotHash,
		}
	}
	in := AcquisitionInput{
		FindingID: findingID, SnapshotHash: snapshotHash, Scope: scope,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, RequestedTarget: target,
		Dependency: dep, RequirementBinding: &binding, Requirements: binding.Requirements,
	}
	acqCtx, acqCancel := context.WithTimeout(t.Context(), fixtureCallTimeout)
	defer acqCancel()
	acq := AcquireEvidence(acqCtx, tools, in)
	archive, acq, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatalf("%s acquisition archive: %v", group, err)
	}
	if _, err := RederiveAcquisitionFindings(acq, archive, AcquisitionReplayInput{
		FindingID: findingID, SnapshotHash: snapshotHash, Scope: scope,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, Target: target,
		Dependency: dep, Requirements: binding.Requirements,
		RequirementBinding: &binding,
	}); err != nil {
		t.Fatalf("%s acquisition replay rederivation: %v", group, err)
	}
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{
		TriageAnswerInput: TriageAnswerInput{
			FindingID: findingID, Scope: scope, SnapshotHash: snapshotHash, Dependency: dep,
			AdvisoryDigest: binding.PrimaryAdvisoryDigest, Requirements: binding.Requirements,
			RequestedTarget: target,
		},
		RequirementBinding: &binding,
		Acquisition:        &acq,
	})
	if err != nil {
		t.Fatal(err)
	}
	if acq.Calls > AcquisitionMaxCalls || len(acq.Passes) > AcquisitionMaxPasses {
		t.Fatalf("acquisition budget exceeded: calls=%d passes=%d", acq.Calls, len(acq.Passes))
	}
	return acq, answer
}

func TestCaddyLiveAcquisitionAnswersExploitableInferred(t *testing.T) {
	const module = "github.com/quic-go/quic-go"
	acq, answer := runLiveAcquisition(t, "caddy", []PrerequisiteRequirement{{
		Kind: PrerequisiteRequirementServerRole, Subject: module, Package: module,
		EntrySubjects: []string{module + "/http3.Server.ServeListener", module + "/http3.Server.ServeQUICConn"},
		Descriptor:    &ReviewedRequirementDescriptor{Source: "pinned advisory", Locator: "GHSA-j972-j939-p2v3 server role"},
	}}, module)
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityExploitable ||
		answer.EvidenceClass != TriageEvidenceInferred {
		t.Fatalf("Caddy answer = %+v\nfindings=%+v", answer, acq.Findings)
	}
}

func TestEchoAcquisitionLeavesOperationAndSiblingOpen(t *testing.T) {
	const module = "github.com/dgrijalva/jwt-go"
	acq, answer := runLiveAcquisition(t, "echo", []PrerequisiteRequirement{
		{Kind: PrerequisiteRequirementProductUse, Branch: "jwt-default-claims", Subject: module, Package: module, AffectedEntry: "affected[0]"},
		{
			Kind: PrerequisiteRequirementOperation, Branch: "jwt-default-claims",
			Subject: module + ".MapClaims.VerifyAudience", Package: module, Symbol: "MapClaims.VerifyAudience",
			EntrySubjects: []string{module + ".MapClaims.Valid"}, AffectedEntry: "affected[0]",
			Descriptor: &ReviewedRequirementDescriptor{ID: "echo-mapclaims", Source: "advisory", Locator: "GHSA-w73w-5m7g-f7qc#MapClaims"},
		},
	}, module)
	if answer.Status != TriageStatusUnresolved || answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("Echo answer = %+v\nfindings=%+v", answer, acq.Findings)
	}
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingDefectOperationAbsent && finding.Qualified {
			t.Fatalf("legacy locator qualified operation absence: %+v", finding)
		}
	}
}

func TestGitleaksAcquisitionLeavesCensusOpen(t *testing.T) {
	acq, answer := runLiveAcquisition(t, "gitleaks", []PrerequisiteRequirement{{
		Kind: PrerequisiteRequirementLauncherCensus, Branch: "default-launcher-census",
		Subject: "product-listener-census", Package: "net/http", AffectedEntry: "affected[0]",
		ConfigurationSubjects: []string{"github.com/zricethezav/gitleaks/v8/cmd.DiagnosticsManager.Enabled"},
		Descriptor:            &ReviewedRequirementDescriptor{ID: "gitleaks-http-role", Source: "advisory", Locator: "GO-2025-3563#affected[0]"},
	}}, "")
	if answer.Status != TriageStatusUnresolved || answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("Gitleaks answer = %+v\nfindings=%+v", answer, acq.Findings)
	}
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingHTTPEntrypointGated && finding.Qualified {
			t.Fatalf("legacy locator qualified launcher absence: %+v", finding)
		}
	}
}
