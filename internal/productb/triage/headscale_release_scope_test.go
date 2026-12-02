package triage_test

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
	"github.com/davniy/izyan/internal/productb/claimshape"
	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/triage/triagefixture"
	"github.com/davniy/izyan/internal/productb/verify"
	"github.com/davniy/izyan/internal/toolchain"
)

// TestHeadscaleReleaseEntrypointInventory binds the frozen release recipe
// selection to the pinned fixture snapshot, runs the one literal entrypoint
// closure, and feeds the recorded observation through the typed verifier. The
// test reports what the graph establishes: the selected Headscale entrypoint
// does import golang.org/x/net/html, so an absence assertion is contradicted
// rather than forced to match a historical negative label.
func TestHeadscaleReleaseEntrypointInventory(t *testing.T) {
	fixture := requireExternalTriageFixture(t, "headscale")
	scopeRaw, err := os.ReadFile(filepath.Join("testdata", "headscale-release-scope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var scope affected.ReleasePackageScope
	if err := json.Unmarshal(scopeRaw, &scope); err != nil {
		t.Fatalf("release scope fixture: %v", err)
	}
	if err := scope.Validate(); err != nil {
		t.Fatalf("release scope fixture invalid: %v", err)
	}
	recipe, err := os.ReadFile(fixture.RecipePath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(recipe)
	if hex.EncodeToString(sum[:]) != scope.RecipeSHA256 {
		t.Fatalf("recipe digest drifted: fixture %s, snapshot %x", scope.RecipeSHA256, sum)
	}

	advisoryPath := fixture.AdvisoryPath
	advisoryRaw, err := os.ReadFile(advisoryPath)
	if err != nil {
		t.Fatal(err)
	}
	advisorySum := sha256.Sum256(advisoryRaw)
	inputs := triage.InvestigationInputs{
		Records: []triage.CapturedRecord{{
			RecordID: "GHSA-w32m-9786-jp63",
			Aliases:  []string{fixture.CVEID, "GO-2024-3333"},
			SHA256:   hex.EncodeToString(advisorySum[:]),
			Size:     int64(len(advisoryRaw)),
			Source:   "prepared-headscale-fixture",
			Raw:      advisoryRaw,
		}},
		ReleaseScope: &scope,
	}
	if err := inputs.Validate(); err != nil {
		t.Fatalf("investigation inputs: %v", err)
	}

	rawFinding, _ := json.Marshal(map[string]string{"finding_id": fixture.FindingID})
	findingSum := sha256.Sum256(rawFinding)
	manifest, err := (triage.LocalSnapshotBuilder{}).Build(context.Background(), triage.FindingInput{
		Finding: triage.Finding{
			SchemaVersion: triage.FindingSchemaVersion,
			FindingID:     fixture.FindingID,
			Target: triage.Target{
				Repository: fixture.Root,
				Revision:   fixture.CommitSHA,
			},
		},
		Raw:    rawFinding,
		SHA256: hex.EncodeToString(findingSum[:]),
	})
	if err != nil {
		t.Fatalf("snapshot manifest: %v", err)
	}
	if manifest.ContentHash != fixture.ContentSHA256 {
		t.Fatalf("snapshot manifest content = %s, fixture pin = %s", manifest.ContentHash, fixture.ContentSHA256)
	}

	ctx, cancel := context.WithTimeout(t.Context(), triagefixture.SessionTimeout)
	defer cancel()
	tc, notes := toolchain.Resolve(ctx, "")
	if tc.Mismatch {
		t.Fatalf("Headscale fixture toolchain mismatch: %v", notes)
	}
	target := scope.Target
	session, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:        fixture.CVEID,
		SnapshotRoot: manifest.Repository,
		ExternalSHA:  fixture.CommitSHA,
		GOOS:         target.GOOS,
		GOARCH:       target.GOARCH,
		BuildTags:    append([]string(nil), target.BuildTags...),
		CGOEnabled:   target.CGOEnabled,
		Target:       &target,
		ReleaseScope: &scope,
		VulnSource:   triage.CapturedAdvisorySource{Inputs: inputs},
		ToolchainBin: tc.GoBin,
		ToolchainEnv: tc.Env,
		ToolchainVer: tc.Version,
		Audit:        evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("evidence session: %v", err)
	}
	client, err := session.Connect(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	callCtx, callCancel := context.WithTimeout(t.Context(), triagefixture.CallTimeout)
	defer callCancel()
	obs, err := client.Call(callCtx, "package-inventory", json.RawMessage(`{"scope":"release_entrypoint"}`))
	if err != nil {
		t.Fatalf("package-inventory on Headscale fixture: %v", err)
	}
	if obs.ToolStatus != evidencetools.StatusOK || obs.Completeness != evidencetools.CompletenessComplete {
		t.Fatalf("release inventory = %+v", obs)
	}
	payloadRaw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Data struct {
			Scope            string `json:"scope"`
			ScopeHash        string `json:"scope_hash"`
			RootImportPath   string `json:"root_import_path"`
			ClosureComplete  bool   `json:"closure_complete"`
			InventoryRef     string `json:"inventory_ref"`
			AffectedPackages []struct {
				ImportPath string `json:"import_path"`
				Status     string `json:"status"`
			} `json:"affected_packages"`
			Binding   affected.ReleasePackageScopeBinding  `json:"binding"`
			Inventory affected.PackageInventoryMeasurement `json:"inventory"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		t.Fatalf("observation payload: %v", err)
	}
	if payload.Data.Scope != evidencetools.PackageInventoryScopeReleaseEntrypoint ||
		payload.Data.ScopeHash == "" || !payload.Data.ClosureComplete ||
		payload.Data.RootImportPath != "github.com/juanfont/headscale/cmd/headscale" {
		t.Fatalf("release summary = %+v", payload.Data)
	}
	if payload.Data.InventoryRef != "sha256:"+payload.Data.Inventory.RawSHA256 {
		t.Fatalf("inventory ref %q != raw digest %q", payload.Data.InventoryRef, payload.Data.Inventory.RawSHA256)
	}
	if _, err := payload.Data.Inventory.AdmitEntrypoint(payload.Data.Binding); err != nil {
		t.Fatalf("recorded closure does not replay: %v", err)
	}
	found := false
	for _, pkg := range payload.Data.AffectedPackages {
		if pkg.ImportPath != "golang.org/x/net/html" {
			continue
		}
		found = true
		if pkg.Status != "present" {
			t.Fatalf("golang.org/x/net/html status = %q, want the witnessed present import", pkg.Status)
		}
	}
	if !found {
		t.Fatalf("advisory affected package missing from release summary: %+v", payload.Data.AffectedPackages)
	}
	if !containsAny(obs.Limitations, "recipe-based analysis") {
		t.Fatalf("release observation lacks the recipe-based limitation: %v", obs.Limitations)
	}

	symbolObs, err := client.Call(context.Background(), "find_symbol", json.RawMessage(`{"package":"golang.org/x/net/html","symbol":"Parse"}`))
	if err != nil {
		t.Fatalf("find_symbol: %v", err)
	}
	if symbolObs.ToolStatus != evidencetools.StatusOK || symbolObs.Completeness != evidencetools.CompletenessComplete {
		t.Fatalf("Headscale symbol observation = %+v", symbolObs)
	}
	var symbolPayload struct {
		Data struct {
			Found bool `json:"found"`
		} `json:"data"`
	}
	symbolRaw, err := json.Marshal(symbolObs)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(symbolRaw, &symbolPayload); err != nil {
		t.Fatalf("symbol payload: %v", err)
	}
	if !symbolPayload.Data.Found {
		t.Fatal("golang.org/x/net/html.Parse was not found by the AST tool")
	}

	// Feed the exact recorded observation through the typed verifier. The
	// graph establishes import presence, so an absence assertion must be
	// contradicted and never silently confirmed.
	buildRaw, _ := json.Marshal(obs.ScopeDetails.BuildContext)
	buildSum := sha256.Sum256(buildRaw)
	recorded := triage.RecordedObservation{
		ID: "det-headscale-closure", Tool: "package-inventory", Status: "OK",
		Completeness: obs.Completeness, Payload: payloadRaw,
		DataSHA256:       hex.EncodeToString(sha256Sum(payloadRaw)),
		SnapshotHash:     obs.ScopeDetails.SnapshotHash,
		BuildContextHash: hex.EncodeToString(buildSum[:]),
		RunID:            "headscale-prepared", Attempt: 1,
	}
	assertion := triage.ClaimCheckAssertion{
		ID: "check-headscale-closure", ClaimID: "c1",
		Predicate: string(claimshape.ShapeBuildPackageInImportClosure),
		Subject:   triage.ClaimCheckSubject{Kind: "package", Name: "golang.org/x/net/html"},
		Parameters: map[string]string{
			"entrypoint":       payload.Data.Binding.Scope.Entrypoint,
			"module_root":      payload.Data.Binding.Scope.ModuleRoot,
			"recipe_ref":       payload.Data.Binding.Scope.RecipeRef,
			"recipe_sha256":    payload.Data.Binding.Scope.RecipeSHA256,
			"recipe_build_id":  payload.Data.Binding.Scope.RecipeBuildID,
			"scope_hash":       payload.Data.ScopeHash,
			"root_import_path": payload.Data.RootImportPath,
		},
		Expected:     triage.ClaimCheckDisproved,
		Scope:        "release entrypoint " + payload.Data.RootImportPath,
		EvidenceRefs: []string{"ev-closure"},
	}
	assessment := triage.AgentAssessment{
		SchemaVersion:        triage.AssessmentV4SchemaVersion,
		FindingID:            "vex-f4de04efe5b8a9153502047c",
		Verdict:              triage.VerdictInconclusive,
		Claims:               []triage.Claim{{ID: "c1", Statement: "package absent", Basis: triage.PremiseMeasured, Subject: "golang.org/x/net/html", Scope: "release entrypoint", DecisionRelevant: true}},
		Evidence:             []triage.EvidenceRef{{ID: "ev-closure", Kind: "observation", Locator: "obs:det-headscale-closure"}},
		ClaimCheckAssertions: []triage.ClaimCheckAssertion{assertion},
	}
	report, err := verify.AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), triage.ClaimVerificationRequest{
		FindingID:        "vex-f4de04efe5b8a9153502047c",
		SnapshotHash:     recorded.SnapshotHash,
		BuildContext:     "release entrypoint build",
		BuildContextHash: recorded.BuildContextHash,
		Investigator: triage.ClaimVerificationRole{
			Role: triage.VerificationRoleInvestigator, SessionID: "headscale-prepared",
			RunID: "headscale-prepared", Assessment: assessment,
			Observations: []triage.RecordedObservation{recorded},
		},
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	status := ""
	for _, check := range report.Checks {
		if check.Assertion.ID == assertion.ID {
			status = string(check.Status)
		}
	}
	if status != string(triage.ClaimCheckContradicted) {
		t.Fatalf("absence assertion against a present import = %q, want CONTRADICTED", status)
	}
}

func sha256Sum(raw []byte) []byte {
	sum := sha256.Sum256(raw)
	return sum[:]
}

func containsAny(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}
