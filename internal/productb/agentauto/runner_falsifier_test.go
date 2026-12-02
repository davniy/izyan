package agentauto_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/agentauto"
	"github.com/davniy/izyan/internal/productb/triage"
	pbvuln "github.com/davniy/izyan/internal/productb/vulnerability"
)

const (
	// The bound-locus lane mints its certificates under the code-owned
	// reviewed-locus rule identity, never under a rule read from a proposal
	// or certificate.
	runnerFalsifierRuleID      = triage.MandatoryLocusConditionRuleID
	runnerFalsifierRuleVersion = triage.MandatoryLocusConditionRuleVersion
	runnerFalsifierRuleset     = "runner-falsifier-ruleset"

	runnerKernelAdvisoryID       = "CVE-2026-0401"
	runnerKernelSupplementalID   = "GO-TEST-0402"
	runnerKernelModule           = "example.com/sessiondep"
	runnerKernelPackage          = "example.com/sessiondep/vulnlib"
	runnerKernelSymbol           = "Claims.VerifyAudience"
	runnerKernelReceiver         = "Claims"
	runnerKernelMember           = "VerifyAudience"
	runnerKernelMechanismQuote   = "Claims.VerifyAudience is called with the audience check disabled"
	runnerKernelPrimaryDetails   = "Claims.VerifyAudience is called with the audience check disabled, so any audience value is accepted."
	runnerKernelRequirementID    = "runner-kernel-locus"
	runnerKernelRequirementLabel = "sessiondep-verify-audience"
)

// runnerKernelSource binds the production mandatory-condition shape to the
// kernel fixture. It is a test double only for the source interface; the
// proof itself is minted by the production verifier from a real
// symbol-unreachability observation.
type runnerKernelSource struct {
	condition triage.MandatoryCondition
	ruleset   string
}

func (s runnerKernelSource) RuleSetHash() string { return s.ruleset }

func (s runnerKernelSource) Resolve(context.Context, triage.MandatoryConditionLookup) (triage.MandatoryCondition, error) {
	return s.condition, nil
}

type liveBuildVerifier struct {
	t                *testing.T
	measured, target string
	calls            int
}

func (v *liveBuildVerifier) VerifyClaims(_ context.Context, req triage.ClaimVerificationRequest) (triage.VerificationReport, error) {
	v.t.Helper()
	v.calls++
	if req.BuildContext != v.measured || req.BuildContextHash != v.target || v.measured == v.target {
		v.t.Fatalf("verification identities: context=%q target=%q, want measured=%q target=%q", req.BuildContext, req.BuildContextHash, v.measured, v.target)
	}
	return triage.NewVerificationReport(req.FindingID, req.SnapshotHash, req.BuildContext, nil, nil), nil
}

func runnerKernelSubjects() []triage.FalsifierSubject {
	return []triage.FalsifierSubject{
		{Package: runnerKernelPackage, Symbol: runnerKernelSymbol},
	}
}

// runnerKernelPrimaryAdvisory is the tracked primary advisory shape: its
// affected entry names the vulnerable module but not the exact operation, so
// the reviewed supplemental relation has to ground the locus.
func runnerKernelPrimaryAdvisory() []byte {
	return []byte(`{
  "schema_version": "1.3.1",
  "id": "CVE-2026-0401",
  "aliases": ["GO-TEST-0401"],
  "summary": "Authorization bypass in example.com/sessiondep/vulnlib",
  "details": "` + runnerKernelPrimaryDetails + `",
  "affected": [
    {
      "package": {"name": "example.com/sessiondep", "ecosystem": "Go"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0"}]}]
    }
  ]
}`)
}

// runnerKernelSupplementalAdvisory carries the exact value-receiver symbol
// declaration the reviewed relation names.
func runnerKernelSupplementalAdvisory() []byte {
	return []byte(`{
  "schema_version": "1.3.1",
  "id": "GO-TEST-0402",
  "summary": "Supplemental declaration of the affected operation",
  "details": "Claims.VerifyAudience is the affected value-receiver method.",
  "affected": [
    {
      "package": {"name": "example.com/sessiondep", "ecosystem": "Go"},
      "ecosystem_specific": {"imports": [{"path": "example.com/sessiondep/vulnlib", "symbols": ["Claims.VerifyAudience"]}]}
    }
  ]
}`)
}

func runnerKernelCheck() canonicaldomain.SymbolRef {
	return canonicaldomain.SymbolRef{Package: runnerKernelPackage, Symbol: runnerKernelSymbol}
}

func runnerKernelContract(t *testing.T, primary []byte) *canonicaldomain.DefectSemanticsContract {
	t.Helper()
	advisory, err := pbvuln.ParseAdvisoryDoc(primary)
	if err != nil {
		t.Fatalf("parse kernel advisory: %v", err)
	}
	text := canonicaldomain.CheckMechanismText(*advisory)
	if !strings.Contains(text, runnerKernelMechanismQuote) {
		t.Fatalf("kernel advisory mechanism text does not carry the grounded quote: %s", text)
	}
	check := runnerKernelCheck()
	return &canonicaldomain.DefectSemanticsContract{
		Mode:         canonicaldomain.DefectSemanticsDefectiveCheck,
		RecordID:     runnerKernelAdvisoryID,
		RecordDigest: "sha256:" + triage.ContentHash(string(primary)),
		Check:        check,
		Grounds: []canonicaldomain.DefectSemanticsGround{{
			Claim:          canonicaldomain.SemanticsGroundAdvisoryInvocation,
			EvidenceID:     canonicaldomain.EvidenceID("record:" + runnerKernelAdvisoryID),
			EvidenceKind:   canonicaldomain.EvidenceAdvisory,
			EvidenceDigest: canonicaldomain.EvidenceContentDigest(text),
			Quote:          runnerKernelMechanismQuote,
			Symbol:         &check,
		}},
	}
}

func runnerKernelRequirement(t *testing.T, primary []byte) triage.PrerequisiteRequirement {
	t.Helper()
	index := 0
	return triage.PrerequisiteRequirement{
		Kind:               triage.PrerequisiteRequirementOperation,
		Branch:             runnerKernelRequirementLabel,
		Subject:            runnerKernelPackage + "." + runnerKernelSymbol,
		Package:            runnerKernelPackage,
		Symbol:             runnerKernelSymbol,
		Receiver:           runnerKernelReceiver,
		Operation:          runnerKernelMember,
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: &index,
		Provenance:         triage.PrerequisiteRequirementReviewed,
		Descriptor: &triage.ReviewedRequirementDescriptor{
			ID:              runnerKernelRequirementID,
			Author:          "reviewed",
			Source:          "archived advisory",
			Locator:         runnerKernelSupplementalID + "#affected[0].ecosystem_specific.imports[0].symbols[0]",
			DefectSemantics: runnerKernelContract(t, primary),
		},
	}
}

func runnerKernelRelation(primary, supplemental []byte) triage.SupplementalAdvisoryRelation {
	return triage.SupplementalAdvisoryRelation{
		SchemaVersion:              triage.SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest:      triage.ContentHash(string(primary)),
		PrimaryAffectedEntry:       "affected[0]",
		PrimaryEntryIndex:          0,
		SupplementalAdvisoryDigest: triage.ContentHash(string(supplemental)),
		SupplementalAffectedEntry:  "affected[0]",
		SupplementalEntryIndex:     0,
		ImportIndex:                0,
		SymbolIndex:                0,
		Package:                    runnerKernelPackage,
		Receiver:                   runnerKernelReceiver,
		Member:                     runnerKernelMember,
	}
}

// runnerKernelFixture pins the case before any call runs. The tool factory
// will open a fresh session on those same inputs for each role.
func runnerKernelFixture(t *testing.T) (agentauto.PinnedCase, evidencetools.SessionConfig, triage.MandatoryCondition, string, triage.MandatoryConditionBinding) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "unreachability-session"))
	if err != nil {
		t.Fatal(err)
	}
	c := autoCaseWithExactRangeBlocker(t)
	c.BuildTarget.GOOS, c.BuildTarget.GOARCH = runtime.GOOS, runtime.GOARCH
	c.BuildTarget.CGOEnabled = false
	cfg := evidencetools.SessionConfig{
		SnapshotRoot: root, Audit: evidencetools.NopAudit{}, Target: c.BuildTarget,
		GOOS: c.BuildTarget.GOOS, GOARCH: c.BuildTarget.GOARCH, CGOEnabled: c.BuildTarget.CGOEnabled,
	}
	session, err := evidencetools.NewSession(cfg)
	if err != nil {
		t.Fatalf("kernel session: %v", err)
	}
	subjects := runnerKernelSubjects()
	snapshotHash := session.SnapshotHash
	for _, snapshot := range []*triage.SnapshotManifest{&c.Stage0.Snapshot, &c.Snapshot} {
		snapshot.ContentHash = snapshotHash
		snapshot.Repository = root
		snapshot.Revision = "rev-kernel"
		snapshot.RevisionStatus = triage.FactValid
	}
	build := canonicaldomain.EffectiveBuildContext(session.Build)
	cfg.MeasuredBuild = &build
	c.Stage0.Materials.PackageBuild = &build
	c.Stage0.Materials.ModuleGraph = &triage.ModuleGraph{
		Source: "go list -m -json all", Complete: true,
		Modules: []triage.ModuleVersion{{Path: runnerKernelModule, Version: "v0.0.0"}},
	}
	c.Stage0.Materials.Materials = []triage.Material{{
		ID: "module-graph", Kind: triage.MaterialModuleGraph, Source: "go list -m -json all",
		Scope: "dependency", Availability: triage.MaterialAvailable,
	}}

	primary := runnerKernelPrimaryAdvisory()
	supplemental := runnerKernelSupplementalAdvisory()
	relation := runnerKernelRelation(primary, supplemental)
	requirement := runnerKernelRequirement(t, primary)
	profile := triage.NewTriageProfile(triage.TriageProfile{
		ID: "kernel-source", Kind: triage.TriageProfileSource, Source: "library-source",
	})
	c.Stage0.Advisory = pbvuln.FrozenAdvisory{
		SchemaVersion: pbvuln.FrozenAdvisorySchemaVersion,
		ID:            runnerKernelAdvisoryID,
		ResolvedID:    runnerKernelAdvisoryID,
		Source:        pbvuln.AdvisoryTicket,
		SHA256:        triage.ContentHash(string(primary)),
		Size:          int64(len(primary)),
	}
	c.Stage0.Investigation = triage.InvestigationInputs{
		Records: []triage.CapturedRecord{
			{
				RecordID: runnerKernelAdvisoryID, Aliases: []string{"GO-TEST-0401"},
				SHA256: triage.ContentHash(string(primary)), Size: int64(len(primary)), Raw: primary,
			},
			{
				RecordID: runnerKernelSupplementalID,
				SHA256:   triage.ContentHash(string(supplemental)), Size: int64(len(supplemental)), Raw: supplemental,
			},
		},
		Profile:                       &profile,
		BuildTarget:                   c.BuildTarget,
		Requirements:                  []triage.PrerequisiteRequirement{requirement},
		SupplementalAdvisoryRelations: []triage.SupplementalAdvisoryRelation{relation},
	}
	canonicalBuild := c.Stage0.Materials.PrerequisiteBuildHash(snapshotHash)
	if canonicalBuild == "" {
		t.Fatal("kernel fixture has no canonical prerequisite build hash")
	}
	dependency, err := triage.BindDependencyApplicability(triage.DependencyApplicabilityInput{
		Snapshot: c.Snapshot, Materials: c.Stage0.Materials, Advisory: c.Stage0.Advisory,
		AdvisoryRaw: primary, RequestedIDs: c.Finding.Finding.Vulnerability.IDs,
		BuildContext: c.Stage0.Materials.PackageBuild,
	})
	if err != nil || dependency.Result != triage.DependencyRangeInRange ||
		dependency.ModulePath != runnerKernelModule || dependency.ObservedVersion != "v0.0.0" {
		t.Fatalf("kernel dependency fact = %+v (%v)", dependency, err)
	}
	c.Stage0.Dependency = &dependency
	// The runner rederives this binding internally; record it on the returned
	// case so a direct composer recomposition binds the same prerequisite
	// scope the live acquisition was issued against.
	if err := triage.EnsureRequirementBinding(&c.Stage0); err != nil {
		t.Fatalf("requirement binding: %v", err)
	}
	projection, err := triage.BindReviewedLocus(&c.Stage0, runnerFalsifierRuleset)
	if err != nil || projection == nil {
		t.Fatalf("reviewed locus binding: %+v (%v)", projection, err)
	}
	binding := projection.Binding
	if binding.ConditionID == "" || binding.Scope.MeasuredBuildHash != canonicalBuild {
		t.Fatalf("reviewed locus binding lost its identity: %+v", binding)
	}
	return c, cfg, triage.MandatoryCondition{
		ID:               binding.ConditionID,
		Kind:             triage.FalsifierLocusFunctionAbsent,
		Mandatory:        true,
		RuleID:           triage.MandatoryLocusConditionRuleID,
		RuleVersion:      triage.MandatoryLocusConditionRuleVersion,
		ExpectedSubjects: append([]triage.FalsifierSubject(nil), subjects...),
		SnapshotHash:     binding.Scope.SnapshotHash,
		BuildContextHash: binding.Scope.MeasuredBuildHash,
		DefectSemantics:  cloneKernelContract(binding.DefectSemantics),
	}, canonicalBuild, binding
}

func cloneKernelContract(contract canonicaldomain.DefectSemanticsContract) *canonicaldomain.DefectSemanticsContract {
	grounds := append([]canonicaldomain.DefectSemanticsGround(nil), contract.Grounds...)
	for i := range grounds {
		if grounds[i].Symbol != nil {
			symbol := *grounds[i].Symbol
			grounds[i].Symbol = &symbol
		}
	}
	contract.Grounds = grounds
	return &contract
}

// runnerKernelAssessment is the investigator's supported negative with one
// proposal for the kernel condition. Its evidence cites the kernel
// observation the session recorded.
func runnerKernelAssessment(condition triage.MandatoryCondition) triage.AgentAssessment {
	a := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	a.Evidence = []triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "det:det-0001"}}
	a.Claims[0].EvidenceRefs = []string{"ev-1"}
	a.FalsifierProposals = []triage.FalsifierProposal{{
		ID: "fp-kernel", ClaimID: a.Claims[0].ID, ConditionID: condition.ID, Kind: condition.Kind,
		Subjects:     append([]triage.FalsifierSubject(nil), condition.ExpectedSubjects...),
		EvidenceRefs: []string{"ev-1"},
	}}
	return a
}

func runnerDisagreementReview(t *testing.T) map[string]any {
	t.Helper()
	review := reviewDraft(triage.VerdictExploitable, triage.AdversarialReviewDisagree, false)
	attempts, _ := review["disconfirmation_attempts"].([]map[string]any)
	if len(attempts) == 0 {
		t.Fatal("review fixture has no disconfirmation attempt")
	}
	attempts[0]["evidence_refs"] = []string{"det:det-0001"}
	return review
}

// Run the live sequence against real role-local sessions. Controls only
// change the source rule or the indicated identity boundary.
func runKernelFalsifier(t *testing.T, sourceRule string, control string) (agentauto.RunResult, agentauto.PinnedCase, string) {
	t.Helper()
	res, c, measured, err := runKernelFalsifierRun(t, sourceRule, control)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, c, measured
}

func runKernelFalsifierRun(t *testing.T, sourceRule string, control string) (agentauto.RunResult, agentauto.PinnedCase, string, error) {
	t.Helper()
	c, cfg, condition, canonicalBuild, binding := runnerKernelFixture(t)
	var source triage.MandatoryConditionSource
	if sourceRule != "" {
		condition.RuleID = sourceRule
		source = runnerKernelSource{condition: condition, ruleset: runnerFalsifierRuleset}
	}
	if control == "foreign measured build" {
		foreign := *c.Stage0.Materials.PackageBuild
		foreign.GoVersion += "-foreign"
		c.Stage0.Materials.PackageBuild = &foreign
		canonicalBuild = c.Stage0.Materials.PrerequisiteBuildHash(c.Snapshot.ContentHash)
		condition.BuildContextHash = canonicalBuild
		source = runnerKernelSource{condition: condition, ruleset: runnerFalsifierRuleset}
	}
	inv := runnerKernelAssessment(condition)
	// The checker-owned lane is the exact failure shape: the investigator
	// completed the measurement but emitted no falsifier proposal.
	if control == "checker only" || strings.HasPrefix(control, "checker/") {
		inv.FalsifierProposals = nil
	}
	blind := assessment(triage.VerdictExploitable, triage.HumanActionClose, true)
	blind.Evidence = []triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "det:det-0001"}}
	review := runnerDisagreementReview(t)
	kernelCall := func(id string) llm.ChatMessage {
		call := toolCall(id, evidencetools.SymbolUnreachabilityTool)
		call.ToolCalls[0].Function.Arguments = mustJSON(t, struct {
			Module   string                    `json:"module"`
			Subjects []triage.FalsifierSubject `json:"subjects"`
		}{"example.com/sessiondep", condition.ExpectedSubjects})
		return call
	}
	investigatorCall := kernelCall("i-1")
	if control == "foreign role" || control == "checker/missing" {
		// The investigator's det-0001 is not the kernel observation with
		// the same local ID in the reviewer's session.
		investigatorCall = toolCall("i-1", evidencetools.PackageUsageTool)
		investigatorCall.ToolCalls[0].Function.Arguments = `{"module":"example.com/sessiondep","package":"example.com/sessiondep/vulnlib"}`
	}
	observationEdit := checkerObservationEditFor(control)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		investigatorCall,
		contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		kernelCall("b-1"), contentMessage(mustJSON(t, blind)),
		kernelCall("c-1"), contentMessage(mustJSON(t, review)),
	}}
	out := t.TempDir()
	targetHash := evidencetools.TargetBuildHash(c.BuildTarget)
	verifier := &liveBuildVerifier{t: t, measured: canonicalBuild, target: targetHash}
	runner := agentauto.Runner{
		Mode:               triage.DecisionModeAgentAuto,
		Reviewer:           triage.ReviewerConfig{InvestigatorModel: "investigator-model", InvestigatorFamily: "family-a", ReviewerModel: "reviewer-model", ReviewerFamily: "family-b"},
		Budget:             triage.NewFindingBudget(),
		InvestigatorClient: investigatorClient,
		ReviewerClient:     reviewerClient,
		Tools: func(ctx context.Context, req agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
			roleCfg := cfg
			if control == "foreign target" && (req.Role == triage.SessionRoleInvestigator || req.Phase == triage.SessionPhaseChallengeReview) {
				foreign := *cfg.Target
				foreign.Source = canonicaldomain.ProductTargetSourceHostDefault
				roleCfg.Target = &foreign
			}
			session, err := evidencetools.NewSession(roleCfg)
			if err != nil {
				return nil, nil, err
			}
			client, err := session.Connect(ctx)
			if err != nil {
				return nil, nil, err
			}
			var tools triage.ToolExecutor = &triage.DeterministicTools{
				Caller:  triage.ClientCaller{Client: client},
				Catalog: triage.CatalogFromCheckCatalog(session.CheckCatalog()),
			}
			if observationEdit != nil && req.Role == triage.SessionRoleInvestigator {
				tools = mutatingObservationTool{inner: tools, edit: *observationEdit}
			}
			if control == "foreign attempt" && req.Role == triage.SessionRoleInvestigator {
				tools = foreignAttemptTool{tools}
			}
			return tools, func() { client.Close() }, nil
		},
		Verifier:                 verifier,
		Writer:                   triage.ArtifactWriter{},
		OutDir:                   out,
		Limits:                   triage.AgentLimits{MaxSteps: 4, MaxToolCalls: 8, MaxSourceBytes: 1 << 20},
		RulesetHash:              runnerFalsifierRuleset,
		ProofOverrideRuleID:      runnerFalsifierRuleID,
		ProofOverrideRuleVersion: runnerFalsifierRuleVersion,
		FalsifierSource:          source,
		BoundMandatoryLocus:      &binding,
	}
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		return res, c, canonicalBuild, err
	}
	if verifier.calls != 2 || res.PreliminaryVerification.BuildContext != canonicalBuild || res.Verification.BuildContext != canonicalBuild {
		t.Fatalf("expected two verification calls and canonical live reports, got %d calls", verifier.calls)
	}
	return res, c, canonicalBuild, nil
}

type foreignAttemptTool struct{ triage.ToolExecutor }

func (t foreignAttemptTool) Call(ctx context.Context, name string, args json.RawMessage) triage.ToolObservation {
	obs := t.ToolExecutor.Call(ctx, name, args)
	obs.Attempt = 2
	return obs
}

// checkerObservationDocument decodes the archived payload with its typed
// symbol-unreachability data, so a test can alter exactly one provenance
// field and leave the rest of the observation intact.
type checkerObservationDocument struct {
	evidencetools.Observation
	Data evidencetools.SymbolUnreachabilityData `json:"data"`
}

// checkerObservationEdit names the one field a negative control corrupts.
// Every unset field keeps the real measurement byte-identical.
type checkerObservationEdit struct {
	status       string
	completeness evidencetools.Completeness
	runID        string
	snapshotHash string
	foreignBuild bool
	subject      *triage.FalsifierSubject
}

// checkerObservationEditFor returns the edit for one checker-lane control.
func checkerObservationEditFor(control string) *checkerObservationEdit {
	switch control {
	case "checker/status":
		return &checkerObservationEdit{status: string(triage.ToolStatusError)}
	case "checker/completeness":
		return &checkerObservationEdit{completeness: evidencetools.CompletenessPartial}
	case "checker/run":
		return &checkerObservationEdit{runID: "foreign-run@attempt-1"}
	case "checker/snapshot":
		return &checkerObservationEdit{snapshotHash: "foreign-snapshot"}
	case "checker/build":
		return &checkerObservationEdit{foreignBuild: true}
	case "checker/subject":
		return &checkerObservationEdit{subject: &triage.FalsifierSubject{
			Package: "example.com/foreigndep/vulnlib", Symbol: "Claims.VerifyIssuer",
		}}
	}
	return nil
}

// mutatingObservationTool corrupts the investigator's real unreachability
// measurement after the evidence session produced it. The rebuilt
// observation carries no internal archive copy, so the recorded archive is
// exactly the mutated payload the checker will read.
type mutatingObservationTool struct {
	inner triage.ToolExecutor
	edit  checkerObservationEdit
}

func (m mutatingObservationTool) Definitions() []llm.ToolDefinition {
	return m.inner.Definitions()
}

func (m mutatingObservationTool) Call(ctx context.Context, name string, args json.RawMessage) triage.ToolObservation {
	obs := m.inner.Call(ctx, name, args)
	if name != evidencetools.SymbolUnreachabilityTool || obs.Status != string(triage.ToolStatusOK) {
		return obs
	}
	var doc checkerObservationDocument
	if err := json.Unmarshal(obs.Data, &doc); err != nil {
		return obs
	}
	status, coverage := obs.Status, obs.Coverage
	if m.edit.status != "" {
		status = m.edit.status
	}
	if m.edit.completeness != "" {
		coverage = string(m.edit.completeness)
	}
	if m.edit.runID != "" {
		obs.RunID = m.edit.runID
	}
	if m.edit.snapshotHash != "" && doc.ScopeDetails != nil {
		doc.ScopeDetails.SnapshotHash = m.edit.snapshotHash
	}
	if m.edit.foreignBuild && doc.ScopeDetails != nil && doc.ScopeDetails.BuildContext != nil &&
		doc.ScopeDetails.BuildContext.EffectiveBuild != nil {
		doc.ScopeDetails.BuildContext.EffectiveBuild.GoVersion += "-foreign"
	}
	if m.edit.subject != nil && len(doc.Data.Result.Subjects) > 0 {
		doc.Data.Result.Subjects[0].Package = m.edit.subject.Package
		doc.Data.Result.Subjects[0].Symbol = m.edit.subject.Symbol
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return obs
	}
	return triage.ToolObservation{
		ID: obs.ID, Tool: obs.Tool, Status: status, Scope: obs.Scope, Coverage: coverage,
		Data: data, Limitations: append([]string(nil), obs.Limitations...),
		RunID: obs.RunID, Attempt: obs.Attempt,
	}
}

func TestAgentAutoFalsifierReportPassesToComposer(t *testing.T) {
	res, c, measured := runKernelFalsifier(t, runnerFalsifierRuleID, "")

	if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
		t.Fatalf("runner report = %+v", res.Falsifiers)
	}
	proof := res.Falsifiers.Proofs[0]
	if proof.Status != triage.FalsifierVerified || proof.Basis != triage.BasisCheckerVerified ||
		proof.Kind != triage.FalsifierLocusFunctionAbsent || !proof.Mandatory {
		t.Fatalf("proof status %s basis %s: %s; want a checker-verified mandatory function-absence proof", proof.Status, proof.Basis, proof.Reason)
	}
	if len(res.Decision.FalsifierProofs) != 1 || res.Decision.FalsifierProofs[0].ID != proof.ID {
		t.Fatalf("composed falsifier proofs = %+v", res.Decision.FalsifierProofs)
	}
	observations := res.Investigator.Run.Observations.Observations()
	if len(observations) != 1 {
		t.Fatalf("investigator role archive = %+v", observations)
	}
	obs := observations[0]
	target := evidencetools.TargetBuildHash(c.BuildTarget)
	if obs.ID != "det-0001" || obs.RunID != triage.AttemptRunID(autoFindingID, 1) || obs.Attempt != 1 || obs.BuildContextHash != target ||
		proof.Coverage.BuildContextHash != measured || target == measured {
		t.Fatalf("archive identities: ID=%s run=%s attempt=%d target=%s measured=%s", obs.ID, obs.RunID, obs.Attempt, obs.BuildContextHash, proof.Coverage.BuildContextHash)
	}
	var payload evidencetools.Observation
	if err := json.Unmarshal(obs.Payload, &payload); err != nil || payload.ScopeDetails == nil || payload.ScopeDetails.BuildContext == nil {
		t.Fatalf("full archived payload is unavailable: %v", err)
	}
	build := payload.ScopeDetails.BuildContext
	if build.TargetHash != target || build.EffectiveBuild == nil ||
		(triage.MaterialSet{PackageBuild: build.EffectiveBuild}).PrerequisiteBuildHash(c.Snapshot.ContentHash) != measured {
		t.Fatalf("archived scope did not retain the two build identities: %+v", build)
	}
	manifest, err := triage.ReadAgentManifest(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.BuildContext != measured || manifest.BuildContextHash != target {
		t.Fatalf("persisted report context=%q target=%q; want %q and %q", manifest.BuildContext, manifest.BuildContextHash, measured, target)
	}
	archive, err := triage.ReadObservationArchive(res.Artifacts.AgentObservationPaths[string(triage.SessionRoleInvestigator)])
	if err != nil {
		t.Fatal(err)
	}
	if len(archive.Observations) != 1 {
		t.Fatalf("persisted investigator archive has %d observations", len(archive.Observations))
	}
	saved := archive.Observations[0]
	if saved.RunID != obs.RunID || saved.Attempt != obs.Attempt || saved.Role != triage.VerificationRoleInvestigator ||
		saved.BuildContextHash != target || !bytes.Equal(saved.Payload, obs.Payload) {
		t.Fatal("persisted investigator archive did not preserve the full run-owned observation")
	}
	// The proposal-bound mandatory proof is the admitted override: the live
	// report keeps its proposal identity and closes only the reviewer pairing.
	assertClosedOverrideResolution(t, res.Decision.Resolution, proof.ID, proof.ProposalID)
}

// TestAgentAutoFalsifierCheckerMintsWithoutProposal is the code-owned lane:
// the investigator completed the exact measurement but emitted no falsifier
// proposal, so the runner mints the certificate itself from the reviewed
// binding and this attempt's archived observation.
func TestAgentAutoFalsifierCheckerMintsWithoutProposal(t *testing.T) {
	res, c, measured := runKernelFalsifier(t, runnerFalsifierRuleID, "checker only")
	if len(res.Investigator.Assessment.FalsifierProposals) != 0 {
		t.Fatalf("checker lane carried a model proposal: %+v", res.Investigator.Assessment.FalsifierProposals)
	}
	if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
		t.Fatalf("runner report = %+v", res.Falsifiers)
	}
	proof := res.Falsifiers.Proofs[0]
	if proof.ProposalID != "" || proof.ClaimID != "" {
		t.Fatalf("checker proof carries a proposal/claim identity: %+v", proof)
	}
	if proof.Status != triage.FalsifierVerified || proof.Basis != triage.BasisCheckerVerified ||
		proof.Kind != triage.FalsifierLocusFunctionAbsent || !proof.Mandatory ||
		proof.ConditionID == "" || proof.RuleID != runnerFalsifierRuleID {
		t.Fatalf("checker proof = %+v", proof)
	}
	if !strings.HasPrefix(proof.ID, "proof-checker-") {
		t.Fatalf("checker proof id = %q", proof.ID)
	}
	if len(proof.EvidenceRefs) != 1 || proof.EvidenceRefs[0] != "det-0001" {
		t.Fatalf("checker proof evidence = %v", proof.EvidenceRefs)
	}
	if proof.Coverage.SnapshotHash != c.Snapshot.ContentHash ||
		proof.Coverage.BuildContextHash != measured ||
		proof.Coverage.Completeness != "COMPLETE" {
		t.Fatalf("checker proof coverage = %+v", proof.Coverage)
	}
	if res.Falsifiers.Hash == "" || res.Decision.Audit.FalsifierHash != res.Falsifiers.Hash {
		t.Fatalf("report hash = %q, package audit = %q", res.Falsifiers.Hash, res.Decision.Audit.FalsifierHash)
	}
	if len(res.Decision.FalsifierProofs) != 1 ||
		res.Decision.FalsifierProofs[0].ID != proof.ID ||
		res.Decision.FalsifierProofs[0].ProposalID != "" {
		t.Fatalf("published proofs = %+v", res.Decision.FalsifierProofs)
	}
	assertCheckerOverrideResolution(t, res.Decision.Resolution, proof.ID)
}

// TestAgentAutoFalsifierCheckerEvidenceMutationsStayUnresolved pins every
// provenance gate at the runner boundary: the same no-proposal case with one
// altered observation field must not mint a certificate or authorize an
// action.
func TestAgentAutoFalsifierCheckerEvidenceMutationsStayUnresolved(t *testing.T) {
	for _, control := range []string{
		"checker/missing",
		"checker/status",
		"checker/completeness",
		"checker/snapshot",
		"checker/build",
		"checker/subject",
	} {
		t.Run(control, func(t *testing.T) {
			res, _, _ := runKernelFalsifier(t, runnerFalsifierRuleID, control)
			if len(res.Investigator.Assessment.FalsifierProposals) != 0 {
				t.Fatalf("mutation control carried a model proposal: %+v", res.Investigator.Assessment.FalsifierProposals)
			}
			if res.Falsifiers != nil && len(res.Falsifiers.Proofs) != 0 {
				t.Fatalf("mutated evidence minted a certificate: %+v", res.Falsifiers)
			}
			if len(res.Decision.FalsifierProofs) != 0 {
				t.Fatalf("mutated evidence reached the package: %+v", res.Decision.FalsifierProofs)
			}
			resolution := res.Decision.Resolution
			if resolution.Authorized || resolution.Verdict != "" ||
				resolution.Outcome != triage.ResolutionOutcomeHumanRequired {
				t.Fatalf("mutation resolution = %+v, want an unauthorized HUMAN_REQUIRED gate", resolution)
			}
		})
	}

	// A foreign run identity breaks the role archive's ownership pin, so the
	// runner refuses to publish the observation at all. Either way the
	// altered evidence never mints a certificate or authorizes an action.
	t.Run("checker/run", func(t *testing.T) {
		res, _, _, err := runKernelFalsifierRun(t, runnerFalsifierRuleID, "checker/run")
		if res.Falsifiers != nil && len(res.Falsifiers.Proofs) != 0 {
			t.Fatalf("foreign run evidence minted a certificate: %+v", res.Falsifiers)
		}
		if len(res.Decision.FalsifierProofs) != 0 || res.Decision.Resolution.Authorized {
			t.Fatalf("foreign run evidence was published: proofs=%+v resolution=%+v",
				res.Decision.FalsifierProofs, res.Decision.Resolution)
		}
		if err == nil && res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired {
			t.Fatalf("foreign run evidence composed %+v without a publication rejection", res.Decision.Resolution)
		}
	})
}

func assertCheckerOverrideResolution(t *testing.T, resolution triage.FinalResolution, proofID string) {
	t.Helper()
	if resolution.Outcome != triage.ResolutionOutcomeDecided ||
		resolution.Verdict != triage.ResolutionVerdictNotExploitable ||
		resolution.Action != triage.ResolutionActionClose ||
		resolution.Authority != triage.ResolutionAuthorityAgentAuto ||
		!resolution.Authorized {
		t.Fatalf("resolution = %+v, want an authorized DECIDED/NOT_EXPLOITABLE/CLOSE", resolution)
	}
	if proofID == "" {
		t.Fatal("checker override carries no certificate identity")
	}
	for _, code := range []string{
		triage.ReasonVerifiedMandatoryFalsifier,
		triage.ReasonProofOverridesDisagreement,
		triage.ReasonAutomaticResolutionAuthorized,
	} {
		if !slices.Contains(resolution.ReasonCodes, code) {
			t.Fatalf("resolution reason codes = %v, missing %s", resolution.ReasonCodes, code)
		}
	}
}

func assertClosedOverrideResolution(t *testing.T, resolution triage.FinalResolution, proofID, proposalID string) {
	t.Helper()
	if resolution.Outcome != triage.ResolutionOutcomeDecided ||
		resolution.Verdict != triage.ResolutionVerdictNotExploitable ||
		resolution.Action != triage.ResolutionActionClose ||
		resolution.Authority != triage.ResolutionAuthorityAgentAuto ||
		!resolution.Authorized {
		t.Fatalf("resolution = %+v, want an authorized DECIDED/NOT_EXPLOITABLE/CLOSE", resolution)
	}
	if proofID == "" || proposalID == "" || proofID != proposalID {
		t.Fatalf("proof identity = %q/%q, want the proposal-bound certificate", proofID, proposalID)
	}
	for _, code := range []string{
		triage.ReasonVerifiedMandatoryFalsifier,
		triage.ReasonProofOverridesDisagreement,
		triage.ReasonAutomaticResolutionAuthorized,
	} {
		if !slices.Contains(resolution.ReasonCodes, code) {
			t.Fatalf("resolution reason codes = %v, missing %s", resolution.ReasonCodes, code)
		}
	}
}

// TestAgentAutoFalsifierCheckerProofDoesNotRequireFalsifierSource pins the
// Task 2 split: a nil proposal verifier removes the model-proposal track, not
// the code-owned certificate. The reviewed binding plus this attempt's
// complete observation still mint the proof.
func TestAgentAutoFalsifierCheckerProofDoesNotRequireFalsifierSource(t *testing.T) {
	res, _, _ := runKernelFalsifier(t, "", "")
	if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
		t.Fatalf("nil source checker report = %+v", res.Falsifiers)
	}
	proof := res.Falsifiers.Proofs[0]
	if proof.ProposalID != "" || proof.Status != triage.FalsifierVerified ||
		proof.Basis != triage.BasisCheckerVerified {
		t.Fatalf("nil source checker proof = %+v", proof)
	}
	if len(res.Decision.FalsifierProofs) != 1 || res.Decision.FalsifierProofs[0].ID != proof.ID {
		t.Fatalf("nil source package proofs = %+v", res.Decision.FalsifierProofs)
	}
	assertCheckerOverrideResolution(t, res.Decision.Resolution, proof.ID)

	t.Run("without the complete observation stays human required", func(t *testing.T) {
		res, _, _ := runKernelFalsifier(t, "", "checker/missing")
		if res.Falsifiers != nil {
			t.Fatalf("missing observation produced a report: %+v", res.Falsifiers)
		}
		if len(res.Decision.FalsifierProofs) != 0 {
			t.Fatalf("missing observation passed proofs to the composer: %+v", res.Decision.FalsifierProofs)
		}
		if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
			res.Decision.Resolution.Authorized ||
			res.Decision.Resolution.Verdict != "" {
			t.Fatalf("resolution = %+v, want an unauthorized HUMAN_REQUIRED gate", res.Decision.Resolution)
		}
	})
}

func TestAgentAutoFalsifierForeignProofDoesNotClose(t *testing.T) {
	res, _, _ := runKernelFalsifier(t, "foreign-rule", "")
	if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
		t.Fatalf("foreign proof report = %+v", res.Falsifiers)
	}
	if res.Falsifiers.Proofs[0].RuleID != "foreign-rule" {
		t.Fatalf("proof rule = %q", res.Falsifiers.Proofs[0].RuleID)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired || res.Decision.Resolution.Authorized {
		t.Fatalf("foreign proof closed the disagreement: %+v", res.Decision.Resolution)
	}
}

func TestAgentAutoFalsifierDeniesForeignEvidence(t *testing.T) {
	for control, reason := range map[string]string{
		"foreign target":         "Stage 0 binding",
		"foreign measured build": "independent Stage 0 build",
		"foreign attempt":        "attempt provenance mismatch",
		"foreign role":           "evidence reference is not VALID",
	} {
		t.Run(control, func(t *testing.T) {
			res, _, _ := runKernelFalsifier(t, runnerFalsifierRuleID, control)
			if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
				t.Fatalf("falsifier report = %+v", res.Falsifiers)
			}
			proof := res.Falsifiers.Proofs[0]
			if proof.Status == triage.FalsifierVerified || !strings.Contains(proof.Reason, reason) {
				t.Fatalf("proof status %s, reason %q, want denial containing %q", proof.Status, proof.Reason, reason)
			}
			if control == "foreign role" {
				inv, invOK := res.Investigator.Run.Observations.Resolve("det-0001")
				blind, blindOK := res.Blind.Session.Observations.Resolve("det-0001")
				if !invOK || !blindOK || inv.Tool != evidencetools.PackageUsageTool ||
					blind.Tool != evidencetools.SymbolUnreachabilityTool || blind.Completeness != evidencetools.CompletenessComplete {
					t.Fatal("foreign-role control did not record distinct observations with the same local id")
				}
			}
			if res.Decision.Resolution.Authorized {
				t.Fatal("foreign evidence authorized an action")
			}
		})
	}
}

// replayKernelRun replays one published kernel run through the offline
// agent-replay path and returns its report. Replay re-runs deterministic
// claim verification against the archived role evidence; it never calls a
// model, the network or a live source.
func replayKernelRun(t *testing.T, res agentauto.RunResult, c agentauto.PinnedCase, measured string) triage.AgentReplayReport {
	t.Helper()
	verifier := &liveBuildVerifier{t: t, measured: measured, target: evidencetools.TargetBuildHash(c.BuildTarget)}
	rep, err := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{Verifier: verifier})
	if err != nil {
		t.Fatalf("offline replay: %v", err)
	}
	if verifier.calls != 2 {
		t.Fatalf("replay verification calls = %d, want preliminary and challenge checks", verifier.calls)
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated ||
		rep.ModelCalls != 0 || rep.NetworkCalls != 0 || rep.LiveSourceCalls != 0 {
		t.Fatalf("replay created authority or made a live call: %+v", rep)
	}
	return rep
}

// TestAgentAutoFalsifierRunnerWriterReplay is the end-to-end authority gate:
// the live runner composes the override, the writer re-publishes only a
// resolution that reproduces from the captured artifacts, and offline replay
// reproduces the same proof, proposal, verdict, authorization and reasons.
// The negative control must publish and replay an unresolved answer instead.
func TestAgentAutoFalsifierRunnerWriterReplay(t *testing.T) {
	res, c, measured := runKernelFalsifier(t, runnerFalsifierRuleID, "")
	if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
		t.Fatalf("runner report = %+v", res.Falsifiers)
	}
	proof := res.Falsifiers.Proofs[0]
	if proof.ProposalID != proof.ID {
		t.Fatalf("proof %s is not bound to its proposal %s", proof.ID, proof.ProposalID)
	}
	assertClosedOverrideResolution(t, res.Decision.Resolution, proof.ID, proof.ProposalID)
	if len(res.Decision.FalsifierProofs) != 1 ||
		res.Decision.FalsifierProofs[0].ID != proof.ID ||
		res.Decision.FalsifierProofs[0].ProposalID != proof.ProposalID {
		t.Fatalf("published proofs = %+v", res.Decision.FalsifierProofs)
	}

	rep := replayKernelRun(t, res, c, measured)
	assertClosedOverrideResolution(t, rep.Resolution, proof.ID, proof.ProposalID)
	if got, want := triage.CanonicalAgentFinalResolutionHash(rep.Resolution),
		triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution); got != want {
		t.Fatalf("replayed resolution %s does not match the published %s", got, want)
	}
	if len(rep.Decision.FalsifierProofs) != 1 ||
		rep.Decision.FalsifierProofs[0].ID != proof.ID ||
		rep.Decision.FalsifierProofs[0].ProposalID != proof.ProposalID {
		t.Fatalf("replayed proofs = %+v", rep.Decision.FalsifierProofs)
	}

	t.Run("checker-owned proof replays from archived evidence and rejects tampering", func(t *testing.T) {
		res, c, measured := runKernelFalsifier(t, runnerFalsifierRuleID, "checker only")
		if res.Falsifiers == nil || len(res.Falsifiers.Proofs) != 1 {
			t.Fatalf("checker runner report = %+v", res.Falsifiers)
		}
		proof := res.Falsifiers.Proofs[0]
		if proof.ProposalID != "" {
			t.Fatalf("checker proof carries proposal %s", proof.ProposalID)
		}
		assertCheckerOverrideResolution(t, res.Decision.Resolution, proof.ID)

		rep := replayKernelRun(t, res, c, measured)
		assertCheckerOverrideResolution(t, rep.Resolution, proof.ID)
		if got, want := triage.CanonicalAgentFinalResolutionHash(rep.Resolution),
			triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution); got != want {
			t.Fatalf("replayed resolution %s does not match the published %s", got, want)
		}
		if len(rep.Decision.FalsifierProofs) != 1 ||
			rep.Decision.FalsifierProofs[0].ID != proof.ID ||
			rep.Decision.FalsifierProofs[0].ProposalID != "" {
			t.Fatalf("replayed checker proofs = %+v", rep.Decision.FalsifierProofs)
		}

		decisionPath := filepath.Join(res.RunDir, "decision.json")
		original, err := os.ReadFile(decisionPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(decisionPath, original, 0o644); err != nil {
				t.Fatalf("restore decision.json: %v", err)
			}
		}()
		mutations := map[string]func(*triage.AgentDecisionPackage){
			"foreign evidence": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].EvidenceRefs = []string{"det-9999"}
			},
			"foreign subject": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].Coverage.ExpectedSubjects = []triage.FalsifierSubject{{
					Package: "example.com/foreigndep/vulnlib", Symbol: "Claims.VerifyIssuer",
				}}
			},
			"foreign rule": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].RuleID = "foreign-rule"
			},
			"foreign condition": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].ConditionID = "cond-foreign"
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				pkg, err := triage.DecodeAgentDecisionPackageJSON(original)
				if err != nil {
					t.Fatal(err)
				}
				mutate(&pkg)
				data, err := json.MarshalIndent(pkg, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(decisionPath, append(data, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				verifier := &liveBuildVerifier{t: t, measured: measured, target: evidencetools.TargetBuildHash(c.BuildTarget)}
				if _, err := triage.PrepareAgentReplay(context.Background(), res.RunDir,
					triage.AgentReplayOptions{Verifier: verifier}); err == nil {
					t.Fatal("replay accepted a checker-owned decision whose certificate no longer reproduces")
				}
			})
		}
	})

	t.Run("negative control publishes and replays an unresolved answer", func(t *testing.T) {
		res, c, measured := runKernelFalsifier(t, "", "checker/missing")
		if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
			res.Decision.Resolution.Authorized ||
			res.Decision.Resolution.Verdict != "" ||
			res.Decision.Resolution.Action == triage.ResolutionActionClose ||
			len(res.Decision.FalsifierProofs) != 0 {
			t.Fatalf("negative control resolution = %+v", res.Decision.Resolution)
		}
		rep := replayKernelRun(t, res, c, measured)
		if triage.CanonicalAgentFinalResolutionHash(rep.Resolution) !=
			triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution) {
			t.Fatalf("negative-control replay drifted: %+v", rep.Resolution)
		}
		if rep.Resolution.Authorized || rep.Resolution.Verdict != "" ||
			rep.Resolution.Action == triage.ResolutionActionClose {
			t.Fatalf("negative control replay authorized an action: %+v", rep.Resolution)
		}
	})

	t.Run("tampered certificate and foreign rule are rejected on replay", func(t *testing.T) {
		res, c, measured := runKernelFalsifier(t, runnerFalsifierRuleID, "")
		decisionPath := filepath.Join(res.RunDir, "decision.json")
		original, err := os.ReadFile(decisionPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(decisionPath, original, 0o644); err != nil {
				t.Fatalf("restore decision.json: %v", err)
			}
		}()
		mutations := map[string]func(*triage.AgentDecisionPackage){
			"tampered status": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].Status = triage.FalsifierUnknown
			},
			"foreign rule": func(pkg *triage.AgentDecisionPackage) {
				pkg.FalsifierProofs[0].RuleID = "foreign-rule"
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				pkg, err := triage.DecodeAgentDecisionPackageJSON(original)
				if err != nil {
					t.Fatal(err)
				}
				mutate(&pkg)
				data, err := json.MarshalIndent(pkg, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(decisionPath, append(data, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				verifier := &liveBuildVerifier{t: t, measured: measured, target: evidencetools.TargetBuildHash(c.BuildTarget)}
				if _, err := triage.PrepareAgentReplay(context.Background(), res.RunDir,
					triage.AgentReplayOptions{Verifier: verifier}); err == nil {
					t.Fatal("replay accepted a decision whose admitted proof no longer reproduces")
				}
			})
		}
	})
}
