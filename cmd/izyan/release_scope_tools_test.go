package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/agentauto"
	"github.com/davniy/izyan/internal/productb/claimshape"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

func releaseScopeToolRoot(t *testing.T, importDependency bool) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "go.mod"), `module example.com/release

go 1.23.1

require example.com/dep v0.0.0

replace example.com/dep => ./dep
`)
	write(filepath.Join(root, "dep", "go.mod"), "module example.com/dep\n\ngo 1.23.1\n")
	write(filepath.Join(root, "dep", "html", "html.go"), "package html\n\nfunc Parse() {}\n\nfunc Render() { Parse() }\n")
	write(filepath.Join(root, "dep", "gated", "only_linux.go"), "//go:build linux\n\npackage gated\n\nfunc OnlyLinux() {}\n")
	write(filepath.Join(root, "dep", "gated", "only_other.go"), "//go:build !linux\n\npackage gated\n\nfunc OnlyOther() {}\n")
	main := "package main\n\nfunc main() {}\n"
	if importDependency {
		main = "package main\n\nimport html \"example.com/dep/html\"\n\nfunc main() { html.Parse() }\n"
	}
	write(filepath.Join(root, "cmd", "app", "main.go"), main)
	write(filepath.Join(root, ".goreleaser.yml"), "version: 2\nbuilds:\n  - id: release\n    main: ./cmd/app\n")
	return root
}

func releaseScopeToolPinned(t *testing.T, root string) agentauto.PinnedCase {
	t.Helper()
	recipe, err := os.ReadFile(filepath.Join(root, ".goreleaser.yml"))
	if err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	advisory := []byte(`{"id":"GHSA-test-0000-0001","aliases":["CVE-2026-9999"],"affected":[{"package":{"name":"example.com/dep/html","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
	sum := sha256.Sum256(advisory)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"}, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "release",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	return agentauto.PinnedCase{
		Snapshot: triage.SnapshotManifest{Repository: root, Revision: "fixture", ResolvedRevision: "fixture"},
		Finding: triage.FindingInput{Finding: triage.Finding{
			SchemaVersion: triage.FindingSchemaVersion,
			FindingID:     "vex-release-tools",
			Vulnerability: triage.Vulnerability{IDs: []string{"CVE-2026-9999"}},
			Target:        triage.Target{Repository: root, Revision: "fixture"},
		}},
		BuildTarget: &target,
		Stage0: triage.Stage0Result{
			Investigation: triage.InvestigationInputs{
				Records: []triage.CapturedRecord{{
					RecordID: "GHSA-test-0000-0001", Aliases: []string{"CVE-2026-9999"},
					SHA256: hex.EncodeToString(sum[:]), Size: int64(len(advisory)), Raw: advisory,
				}},
				ReleaseScope: &scope,
			},
			BuildTarget: &target,
		},
	}
}

func releaseScopeToolStatus(t *testing.T, tools triage.ToolExecutor) (string, string) {
	t.Helper()
	found := false
	for _, def := range tools.Definitions() {
		if def.Function.Name != "package-inventory" {
			continue
		}
		found = true
		if !strings.Contains(def.Function.Description, "release_entrypoint") {
			t.Fatalf("package-inventory definition does not name release_entrypoint: %q", def.Function.Description)
		}
	}
	if !found {
		t.Fatalf("tool definitions do not include package-inventory: %+v", tools.Definitions())
	}
	obs := tools.Call(context.Background(), "package-inventory", json.RawMessage(`{"scope":"release_entrypoint"}`))
	if obs.Status != string(triage.ToolStatusOK) {
		t.Fatalf("package-inventory status = %q limitations=%v data=%s", obs.Status, obs.Limitations, obs.Data)
	}
	var envelope struct {
		Data struct {
			Scope            string `json:"scope"`
			RootImportPath   string `json:"root_import_path"`
			ClosureComplete  bool   `json:"closure_complete"`
			AffectedPackages []struct {
				ImportPath string `json:"import_path"`
				Status     string `json:"status"`
			} `json:"affected_packages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(obs.Data, &envelope); err != nil {
		t.Fatalf("package-inventory payload: %v", err)
	}
	if envelope.Data.Scope != "release_entrypoint" || envelope.Data.RootImportPath != "example.com/release/cmd/app" ||
		!envelope.Data.ClosureComplete || len(envelope.Data.AffectedPackages) != 1 {
		t.Fatalf("release summary = %+v", envelope.Data)
	}
	return envelope.Data.AffectedPackages[0].ImportPath, envelope.Data.AffectedPackages[0].Status
}

func releaseToolData(t *testing.T, tools triage.ToolExecutor, tool string, args string) (string, map[string]any) {
	t.Helper()
	obs := tools.Call(context.Background(), tool, json.RawMessage(args))
	if obs.Status != string(triage.ToolStatusOK) {
		t.Fatalf("%s = %q %v data=%s", tool, obs.Status, obs.Limitations, obs.Data)
	}
	var full struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(obs.Data, &full); err != nil {
		t.Fatalf("%s payload: %v", tool, err)
	}
	return obs.Coverage, full.Data
}

func TestAgentAutoReleaseScopeASTSymbols(t *testing.T) {
	root := releaseScopeToolRoot(t, true)
	pinned := releaseScopeToolPinned(t, root)
	tools, closeFn, err := (&agentAutoBenchmarkExecutor{}).tools(pinned, vexTriageAttempt{Limits: triage.AgentLimits{MaxToolCalls: 16, MaxSourceBytes: 1 << 20}})(
		context.Background(), agentauto.ToolRequest{SessionID: "release-ast", Role: triage.SessionRoleInvestigator, Phase: triage.SessionPhaseInvestigation})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	names := map[string]bool{}
	for _, def := range tools.Definitions() {
		names[def.Function.Name] = true
	}
	for _, want := range []string{"package-inventory", "find_symbol", "find_references", "find_callers", "find_may_callers", "find_dep_callers", "trace_call_path"} {
		if !names[want] {
			t.Fatalf("release tool definitions lack %s: %v", want, names)
		}
	}
	coverage, data := releaseToolData(t, tools, "find_dep_callers", `{"package":"example.com/dep/html","symbol":"Parse"}`)
	if coverage != string(evidencetools.CompletenessPartial) {
		t.Fatalf("first AST call coverage = %s", coverage)
	}
	if count, _ := data["count"].(float64); count <= 0 {
		t.Fatalf("dependency-internal Parse call not visible before probe ordering: %+v", data)
	}
	coverage, data = releaseToolData(t, tools, "find_symbol", `{"package":"example.com/dep/html","symbol":"Parse"}`)
	if coverage != string(evidencetools.CompletenessComplete) || data["found"] != true {
		t.Fatalf("find_symbol present = coverage %s data %+v", coverage, data)
	}
	coverage, data = releaseToolData(t, tools, "find_symbol", `{"package":"example.com/dep/gated","symbol":"OnlyLinux"}`)
	if coverage != string(evidencetools.CompletenessComplete) || data["found"] != true {
		t.Fatalf("build-scoped find_symbol present = coverage %s data %+v", coverage, data)
	}
	coverage, data = releaseToolData(t, tools, "find_symbol", `{"package":"example.com/dep/gated","symbol":"OnlyOther"}`)
	if coverage != string(evidencetools.CompletenessComplete) || data["found"] != false {
		t.Fatalf("build-scoped find_symbol absent = coverage %s data %+v", coverage, data)
	}
	for _, tool := range []string{"find_references", "find_callers", "find_may_callers"} {
		coverage, data = releaseToolData(t, tools, tool, `{"package":"example.com/dep/html","symbol":"Parse"}`)
		count, _ := data["count"].(float64)
		if count <= 0 || coverage != string(evidencetools.CompletenessPartial) {
			t.Fatalf("%s = coverage %s count %v", tool, coverage, data["count"])
		}
	}
	coverage, data = releaseToolData(t, tools, "trace_call_path", `{"package":"example.com/dep/html","symbol":"Parse"}`)
	if coverage != string(evidencetools.CompletenessComplete) {
		t.Fatalf("trace_call_path coverage = %s data %+v", coverage, data)
	}
	if resolved, _ := data["resolved"].(bool); !resolved {
		t.Fatalf("trace_call_path did not resolve product main -> dep Parse: %+v", data)
	}
	path, _ := data["path"].(map[string]any)
	source, _ := path["source"].(map[string]any)
	if source["package"] != "example.com/release/cmd/app" || source["symbol"] != "main" ||
		source["entrypoint"] != true || source["product"] != true {
		t.Fatalf("trace_call_path source is not the pinned release entrypoint: %+v", source)
	}
}

func TestAgentAutoReleaseScopePackageInventory(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		imported bool
		status   string
	}{
		{name: "present", imported: true, status: "present"},
		{name: "absent", imported: false, status: "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := releaseScopeToolRoot(t, tc.imported)
			pinned := releaseScopeToolPinned(t, root)
			det, closeFn, err := releaseScopeInventoryTools(ctx, pinned, triage.NewObservationStore(0), false, nil)
			if err != nil {
				t.Fatalf("release tools: %v", err)
			}
			defer closeFn()
			if det == nil {
				t.Fatal("release tools not exposed for a bound scope")
			}
			affectedPath, status := releaseScopeToolStatus(t, det)
			if affectedPath != "example.com/dep/html" || status != tc.status {
				t.Fatalf("affected package = %s/%s, want example.com/dep/html/%s", affectedPath, status, tc.status)
			}
		})
	}
}

func TestAgentAutoBenchmarkToolFactoryExposesReleaseInventory(t *testing.T) {
	root := releaseScopeToolRoot(t, true)
	pinned := releaseScopeToolPinned(t, root)
	executor := &agentAutoBenchmarkExecutor{}
	factory := executor.tools(pinned, vexTriageAttempt{Limits: triage.AgentLimits{MaxToolCalls: 8, MaxSourceBytes: 1 << 20}})
	tools, closeFn, err := factory(context.Background(), agentauto.ToolRequest{
		SessionID: "release-tools", Role: triage.SessionRoleInvestigator, Phase: triage.SessionPhaseInvestigation,
	})
	if err != nil {
		t.Fatalf("tool factory: %v", err)
	}
	defer closeFn()
	if !triage.HasDeterministicTools(tools) {
		t.Fatal("agentauto tool set does not advertise a deterministic tool")
	}
	affectedPath, status := releaseScopeToolStatus(t, tools)
	if affectedPath != "example.com/dep/html" || status != "present" {
		t.Fatalf("factory package-inventory = %s/%s", affectedPath, status)
	}
	empty := tools.Call(context.Background(), "package-inventory", json.RawMessage(`{}`))
	if empty.Status != string(triage.ToolStatusOK) {
		t.Fatalf("scoped empty request = %q %v", empty.Status, empty.Limitations)
	}
	var envelope struct {
		Data struct {
			Scope           string `json:"scope"`
			RootImportPath  string `json:"root_import_path"`
			ClosureComplete bool   `json:"closure_complete"`
		} `json:"data"`
	}
	if err := json.Unmarshal(empty.Data, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Scope != "release_entrypoint" || envelope.Data.RootImportPath != "example.com/release/cmd/app" || !envelope.Data.ClosureComplete {
		t.Fatalf("scoped empty request enumerated the repository: %+v", envelope.Data)
	}
}

func TestAgentAutoAcquisitionToolsAvailableWithoutReleaseScope(t *testing.T) {
	pinned := releaseScopeToolPinned(t, releaseScopeToolRoot(t, true))
	pinned.Stage0.Investigation.ReleaseScope = nil
	det, closeFn, err := releaseScopeInventoryTools(context.Background(), pinned, triage.NewObservationStore(0), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if det == nil {
		t.Fatal("unscoped run advertised no deterministic acquisition tools")
	}
	names := map[string]bool{}
	for _, def := range det.Definitions() {
		names[def.Function.Name] = true
	}
	for _, want := range []string{"module_usage", "find_callers", "find_symbol", "trace_call_path", "read_source", "find_entrypoints"} {
		if !names[want] {
			t.Fatalf("unscoped acquisition surface lacks %q: %v", want, names)
		}
	}
}

func TestAgentAutoReleaseScopeVerifierBuildIdentity(t *testing.T) {
	root := releaseScopeToolRoot(t, true)
	pinned := releaseScopeToolPinned(t, root)
	executor := &agentAutoBenchmarkExecutor{}
	tools, closeFn, err := executor.tools(pinned, vexTriageAttempt{Limits: triage.AgentLimits{MaxToolCalls: 8, MaxSourceBytes: 1 << 20}})(context.Background(), agentauto.ToolRequest{
		SessionID: "release-live", Role: triage.SessionRoleInvestigator, Phase: triage.SessionPhaseInvestigation,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	obs := tools.Call(context.Background(), "package-inventory", json.RawMessage(`{"scope":"release_entrypoint"}`))
	if obs.Status != string(triage.ToolStatusOK) {
		t.Fatalf("package-inventory = %q %v", obs.Status, obs.Limitations)
	}
	var full evidencetools.Observation
	if err := json.Unmarshal(obs.Data, &full); err != nil {
		t.Fatalf("full observation: %v", err)
	}
	if full.ScopeDetails == nil || full.ScopeDetails.BuildContext == nil {
		t.Fatalf("live observation has no build context: %+v", full.ScopeDetails)
	}
	archivedHash := evidencetools.PinnedBuildContextHash(full.ScopeDetails.BuildContext)
	requestHash := evidencetools.TargetBuildHash(pinned.BuildTarget)
	if archivedHash == "" || archivedHash != requestHash {
		t.Fatalf("archive build hash %q != independently pinned target hash %q", archivedHash, requestHash)
	}
	scope := pinned.Stage0.Investigation.ReleaseScope
	recorded := triage.RecordedObservation{
		ID: "det-release-live", Tool: "package-inventory", Status: "OK",
		Completeness: full.Completeness, Payload: obs.Data,
		SnapshotHash: full.ScopeDetails.SnapshotHash, BuildContextHash: archivedHash,
		RunID: "release-live", Attempt: 1,
	}
	assertion := triage.ClaimCheckAssertion{
		ID: "check-release-live", ClaimID: "c1",
		Predicate: string(claimshape.ShapeBuildPackageInImportClosure),
		Subject:   triage.ClaimCheckSubject{Kind: "package", Name: "example.com/dep/html"},
		Parameters: map[string]string{
			"entrypoint": scope.Entrypoint, "module_root": scope.ModuleRoot,
			"recipe_ref": scope.RecipeRef, "recipe_sha256": scope.RecipeSHA256, "recipe_build_id": scope.RecipeBuildID,
			"scope_hash": full.ScopeDetails.Extra["release_scope_hash"],
		},
		Expected: triage.ClaimCheckDisproved, Scope: "release entrypoint",
		EvidenceRefs: []string{"ev-live"},
	}
	assessment := triage.AgentAssessment{
		SchemaVersion:        triage.AssessmentV4SchemaVersion,
		FindingID:            "vex-release-tools",
		Verdict:              triage.VerdictInconclusive,
		Claims:               []triage.Claim{{ID: "c1", Basis: triage.PremiseMeasured, Subject: "example.com/dep/html", Scope: "release entrypoint", DecisionRelevant: true}},
		Evidence:             []triage.EvidenceRef{{ID: "ev-live", Kind: "observation", Locator: "obs:det-release-live"}},
		ClaimCheckAssertions: []triage.ClaimCheckAssertion{assertion},
	}
	report, err := verify.AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), triage.ClaimVerificationRequest{
		FindingID:        "vex-release-tools",
		SnapshotHash:     recorded.SnapshotHash,
		BuildContext:     "release entrypoint target",
		BuildContextHash: requestHash,
		Investigator: triage.ClaimVerificationRole{
			Role: triage.VerificationRoleInvestigator, SessionID: "release-live",
			RunID: "release-live", Assessment: assessment,
			Observations: []triage.RecordedObservation{recorded},
		},
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, check := range report.Checks {
		if check.Assertion.ID != assertion.ID {
			continue
		}
		if check.Status != triage.ClaimCheckContradicted {
			t.Fatalf("live-cited present import = %+v, want CONTRADICTED (not INVALID)", check)
		}
		return
	}
	t.Fatal("verification report has no release assertion check")
}

// releaseScopeLauncherCensusPin prepares the one code-owned admission tuple a
// CLI factory may install. The authority blob itself is never re-derived by
// the factory; only this pin travels on the acquisition ToolRequest.
func releaseScopeLauncherCensusPin(t *testing.T, pinned agentauto.PinnedCase) *evidencetools.PreparedLauncherCensus {
	t.Helper()
	scope := pinned.Stage0.Investigation.ReleaseScope
	if scope == nil {
		t.Fatal("launcher pin fixture requires a release scope")
	}
	sess, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:                  "CVE-2026-9999",
		SnapshotRoot:           pinned.Snapshot.Repository,
		ExternalSHA:            pinned.Snapshot.ResolvedRevision,
		GOOS:                   pinned.BuildTarget.GOOS,
		GOARCH:                 pinned.BuildTarget.GOARCH,
		CGOEnabled:             pinned.BuildTarget.CGOEnabled,
		BuildTags:              append([]string(nil), pinned.BuildTarget.BuildTags...),
		Target:                 pinned.BuildTarget,
		ReleaseScope:           scope,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		GoTool:                 affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:                  evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("prepared launcher session: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(pinned.Snapshot.Repository, sess.Build, *scope)
	if err != nil {
		t.Fatalf("bind launcher release scope: %v", err)
	}
	if len(pinned.Stage0.Investigation.Records) == 0 {
		t.Fatal("launcher pin fixture requires a captured advisory")
	}
	requirementHash := strings.Repeat("a", 64)
	authority := triage.LauncherAuthority{
		SchemaVersion:         triage.LauncherAuthoritySchema,
		ReleaseScopeHash:      binding.ScopeHash,
		ProfileID:             "factory-launcher-profile",
		PrimaryAdvisoryDigest: pinned.Stage0.Investigation.Records[0].SHA256,
		Configuration: triage.LauncherAuthorityConfiguration{
			Mode:          triage.LauncherAuthoritySourceDefaultsOnly,
			SourceProfile: goanalysis.LauncherCensusSourceProfile,
		},
		Catalogue: []goanalysis.LauncherSymbol{{Package: "example.com/dep/html", Member: "Parse"}},
		Requirements: []triage.LauncherAuthorityRequirement{{
			RequirementSHA256: requirementHash, AffectedEntryIndex: 0,
			Subject: "factory-launcher-role", Branches: []string{"affected[0]:factory"},
		}},
	}
	raw, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	sha := sha256.Sum256(raw)
	return &evidencetools.PreparedLauncherCensus{
		Binding:           binding,
		AuthoritySHA256:   hex.EncodeToString(sha[:]),
		Catalogue:         authority.Catalogue,
		RequirementHashes: []string{requirementHash},
	}
}

func launcherToolNames(tools triage.ToolExecutor) map[string]bool {
	names := map[string]bool{}
	for _, def := range tools.Definitions() {
		names[def.Function.Name] = true
	}
	return names
}

func TestLauncherCensusToolFactoryAdmission(t *testing.T) {
	root := releaseScopeToolRoot(t, true)
	pinned := releaseScopeToolPinned(t, root)
	pin := releaseScopeLauncherCensusPin(t, pinned)
	ctx := context.Background()
	limits := triage.AgentLimits{MaxToolCalls: 8, MaxSourceBytes: 1 << 20}
	factory := (&agentAutoBenchmarkExecutor{}).tools(pinned, vexTriageAttempt{Limits: limits})

	t.Run("benchmark acquisition request", func(t *testing.T) {
		tools, closeFn, err := factory(ctx, agentauto.ToolRequest{
			SessionID: "launcher-acquisition", Role: triage.SessionRoleAcquisition,
			Phase: triage.SessionPhaseAcquisition, LauncherCensus: pin,
		})
		if err != nil {
			t.Fatalf("benchmark factory: %v", err)
		}
		defer closeFn()
		if names := launcherToolNames(tools); !names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("acquisition request does not advertise the launcher census: %v", names)
		}
	})

	t.Run("benchmark role request ignores pin", func(t *testing.T) {
		tools, closeFn, err := factory(ctx, agentauto.ToolRequest{
			SessionID: "launcher-investigator", Role: triage.SessionRoleInvestigator,
			Phase: triage.SessionPhaseInvestigation, LauncherCensus: pin,
		})
		if err != nil {
			t.Fatalf("benchmark factory: %v", err)
		}
		defer closeFn()
		if names := launcherToolNames(tools); names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("a role request received launcher authority: %v", names)
		}
	})

	t.Run("benchmark acquisition without pin", func(t *testing.T) {
		// The factory's captured case carries a stale authority-looking blob.
		// Without the request pin it must not derive authority from that copy.
		stale := pinned
		stale.Stage0.Investigation.LauncherAuthority = &triage.CapturedLauncherAuthority{
			SHA256: strings.Repeat("0", 64), Size: 1, Raw: []byte("stale"),
		}
		staleFactory := (&agentAutoBenchmarkExecutor{}).tools(stale, vexTriageAttempt{Limits: limits})
		tools, closeFn, err := staleFactory(ctx, agentauto.ToolRequest{
			SessionID: "launcher-unprepared", Role: triage.SessionRoleAcquisition,
			Phase: triage.SessionPhaseAcquisition,
		})
		if err != nil {
			t.Fatalf("benchmark factory: %v", err)
		}
		defer closeFn()
		if names := launcherToolNames(tools); names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("an unprepared acquisition session advertised the launcher census: %v", names)
		}
	})

	t.Run("triage acquisition request", func(t *testing.T) {
		det, audit, closeFn := detToolExecutor(ctx, pinned.Finding, pinned.Snapshot, pinned.Stage0,
			pinned.BuildTarget, true, pin, false)
		defer closeFn()
		if det == nil || !audit.Enabled {
			t.Fatalf("triage factory did not start: det=%v audit=%+v", det != nil, audit)
		}
		if names := launcherToolNames(det); !names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("acquisition request does not advertise the launcher census: %v", names)
		}
	})

	t.Run("triage role request ignores pin", func(t *testing.T) {
		det, _, closeFn := detToolExecutor(ctx, pinned.Finding, pinned.Snapshot, pinned.Stage0,
			pinned.BuildTarget, false, pin, false)
		defer closeFn()
		if det == nil {
			t.Fatal("triage factory returned no deterministic tools")
		}
		if names := launcherToolNames(det); names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("a role request received launcher authority: %v", names)
		}
	})

	t.Run("triage acquisition ignores captured authority", func(t *testing.T) {
		stale := pinned
		stale.Stage0.Investigation.LauncherAuthority = &triage.CapturedLauncherAuthority{
			SHA256: strings.Repeat("0", 64), Size: 1, Raw: []byte("stale"),
		}
		det, audit, closeFn := detToolExecutor(ctx, stale.Finding, stale.Snapshot, stale.Stage0,
			stale.BuildTarget, true, nil, false)
		defer closeFn()
		if det == nil || !audit.Enabled {
			t.Fatalf("triage factory did not start: det=%v audit=%+v", det != nil, audit)
		}
		if names := launcherToolNames(det); names[evidencetools.RootedLauncherCensusTool] {
			t.Fatalf("the captured Stage 0 copy supplied launcher authority without a request pin: %v", names)
		}
	})
}
