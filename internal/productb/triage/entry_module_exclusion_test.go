package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	canonicalaffected "github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/affected"
)

// entryModuleFixture builds one literal release scope over unrelated
// synthetic modules. The parent module is linked in the product closure; its
// /v2 sibling is intentionally absent, so a parent match can never stand in
// for the sibling.
type entryModuleFixture struct {
	root     string
	snapshot domain.ProductSnapshot
	scope    affected.ReleasePackageScope
	binding  affected.ReleasePackageScopeBinding
	advisory []byte
}

const (
	entryModuleParent  = "example.test/lib"
	entryModuleSibling = "example.test/lib/v2"
	entryModuleRoot    = "example.com/release/cmd/app"
)

func newEntryModuleFixture(t *testing.T) entryModuleFixture {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: app\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
		CGOEnabled: false, Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "snapshot-entry-module",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: append([]string(nil), target.BuildTags...),
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "app",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind entry-module fixture: %v", err)
	}
	advisory, err := json.Marshal(map[string]any{
		"affected": []map[string]any{
			{
				"package": map[string]string{"name": entryModuleParent, "ecosystem": "Go"},
				"ecosystem_specific": map[string]any{"imports": []map[string]any{{
					"path": entryModuleParent, "symbols": []string{"Read"},
				}}},
			},
			{"package": map[string]string{"name": entryModuleSibling, "ecosystem": "Go"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return entryModuleFixture{root: root, snapshot: snapshot, scope: scope, binding: binding, advisory: advisory}
}

func (f entryModuleFixture) requirementBinding(t *testing.T) PrerequisiteRequirementBinding {
	t.Helper()
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		FindingID: "entry-module-finding", AdvisoryRaw: f.advisory, SnapshotHash: f.snapshot.ContentHash,
	})
	if err != nil {
		t.Fatalf("derive requirement binding: %v", err)
	}
	return binding
}

func (f entryModuleFixture) inventory(t *testing.T) affected.PackageInventoryMeasurement {
	return f.inventoryWithSibling(t, false)
}

func (f entryModuleFixture) inventoryWithSibling(t *testing.T, includeSibling bool) affected.PackageInventoryMeasurement {
	t.Helper()
	deps := []string{entryModuleParent + "/impl"}
	if includeSibling {
		deps = append(deps, entryModuleSibling+"/impl")
	}
	root := affected.Package{
		ImportPath: entryModuleRoot, Name: "main",
		Imports: append([]string(nil), deps...), Deps: append([]string(nil), deps...),
		Module: &affected.Module{Path: "example.com/release", Main: true},
	}
	dep := affected.Package{
		ImportPath: entryModuleParent + "/impl", Name: "impl", DepOnly: true,
		Imports: []string{}, Deps: []string{},
		Module: &affected.Module{Path: entryModuleParent, Version: "v1.0.0"},
	}
	pkgs := []affected.Package{root, dep}
	if includeSibling {
		pkgs = append(pkgs, affected.Package{
			ImportPath: entryModuleSibling + "/impl", Name: "impl", DepOnly: true,
			Imports: []string{}, Deps: []string{},
			Module: &affected.Module{Path: entryModuleSibling, Version: "v2.0.0"},
		})
	}
	lines := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		raw, err := json.Marshal(pkg)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	return canonicalaffected.RecordEntrypointPackageInventory([]byte(strings.Join(lines, "\n")+"\n"), nil, f.snapshot, f.binding)
}

func (f entryModuleFixture) selection(t *testing.T, mods ...affected.Module) affected.ModuleSelectionMeasurement {
	t.Helper()
	lines := make([]string, 0, len(mods))
	for _, mod := range mods {
		raw, err := json.Marshal(mod)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	m := affected.RecordReleaseModuleSelection([]byte(strings.Join(lines, "\n")+"\n"), nil, ".", f.snapshot, f.binding)
	return m
}

func (f entryModuleFixture) defaultSelection(t *testing.T) affected.ModuleSelectionMeasurement {
	t.Helper()
	return f.selection(t,
		affected.Module{Path: "example.com/release", Main: true},
		affected.Module{Path: entryModuleParent, Version: "v1.0.0"},
	)
}

func entryModuleObservation(t *testing.T, f entryModuleFixture, inventory affected.PackageInventoryMeasurement,
	selection *affected.ModuleSelectionMeasurement, mutate func(map[string]any)) RecordedObservation {
	t.Helper()
	var selectionValue any
	if selection != nil {
		selectionValue = *selection
	}
	data := map[string]any{
		"scope":             evidencetools.PackageInventoryScopeReleaseEntrypoint,
		"scope_hash":        f.binding.ScopeHash,
		"root_import_path":  f.binding.RootImportPath,
		"entrypoint":        f.scope.Entrypoint,
		"module_root":       f.scope.ModuleRoot,
		"recipe_ref":        f.scope.RecipeRef,
		"recipe_sha256":     f.scope.RecipeSHA256,
		"recipe_build_id":   f.scope.RecipeBuildID,
		"closure_complete":  true,
		"argv":              f.binding.Argv,
		"binding":           f.binding,
		"selection":         selectionValue,
		"inventory":         inventory,
		"affected_packages": []map[string]string{},
	}
	payload := map[string]any{
		"tool":         "package-inventory",
		"fact":         "release entrypoint closure",
		"scope":        "release entrypoint " + f.scope.Entrypoint + " plus its transitive dependencies",
		"completeness": "COMPLETE",
		"tool_status":  "OK",
		"scope_details": map[string]any{
			"snapshot_hash": f.snapshot.ContentHash,
			"build_context": map[string]any{
				"goos": f.snapshot.GOOS, "goarch": f.snapshot.GOARCH,
				"go_version": f.snapshot.GoVersion, "target_hash": "target-hash",
			},
			"extra": map[string]string{"release_scope_hash": f.binding.ScopeHash},
		},
		"data": data,
	}
	if mutate != nil {
		mutate(payload)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	key := ObservationKey{
		RunID: "run-entry-module", Attempt: 1, SessionID: "session-1",
		Role: SessionRoleInvestigator, Phase: SessionPhaseInvestigation,
		Tool: "package-inventory", ObservationID: "det-0001",
	}
	return RecordedObservation{
		ID: "det-0001", Tool: "package-inventory", Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessComplete, Payload: raw, DataSHA256: hex.EncodeToString(sum[:]),
		SnapshotHash: f.snapshot.ContentHash, Role: VerificationRoleInvestigator, SessionID: "session-1",
		RunID: key.RunID, Attempt: key.Attempt, Key: &key,
	}
}

func entryModuleFacts(t *testing.T, f entryModuleFixture, binding *PrerequisiteRequirementBinding,
	observations []RecordedObservation, policy string, measured *domain.BuildContext,
	releaseBinding *affected.ReleasePackageScopeBinding, scope *affected.ReleasePackageScope) []ReachabilityFact {
	t.Helper()
	var measuredHash string
	if measured != nil {
		measuredHash = hashCanonical(*measured)
	}
	if releaseBinding == nil {
		releaseBinding = &f.binding
	}
	if scope == nil {
		scope = &f.scope
	}
	return BuildReachabilityFacts(ReachabilityFactInput{
		FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
		ReleaseScope: scope, ReleaseScopeBinding: releaseBinding, MeasuredBuildHash: measuredHash,
		EffectiveBuildHash: "target-hash",
		EntryModulePolicy:  policy, RequirementBinding: binding,
		AffectedSymbols: []AffectedSymbol{{Package: entryModuleParent, Symbol: "Read"}},
		Observations:    observations,
	})
}

func findEntryModuleFact(facts []ReachabilityFact, kind ReachabilityFactKind, entry string) *ReachabilityFact {
	for i := range facts {
		if facts[i].Kind == kind && facts[i].AffectedEntry == entry {
			return &facts[i]
		}
	}
	return nil
}

func TestEntryModuleExclusionSameNameSibling(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	inventory := f.inventory(t)
	selection := f.defaultSelection(t)
	if _, err := selection.AdmitRelease(f.binding); err != nil {
		t.Fatalf("control release selection admission: %v", err)
	}
	obs := entryModuleObservation(t, f, inventory, &selection, nil)
	measured := f.binding.Build
	facts := entryModuleFacts(t, f, &binding, []RecordedObservation{obs}, EntryModuleExclusionPolicyVersion, &measured, &f.binding, &f.scope)

	sibling := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]")
	if sibling == nil {
		t.Fatalf("sibling module was not excluded; facts=%+v", facts)
	}
	if sibling.Subject != entryModuleSibling || sibling.ModuleSelection != affected.ModuleNotSelected ||
		sibling.ModuleLinkage != affected.ModuleNotLinked || !sibling.Qualified {
		t.Fatalf("unexpected sibling exclusion: %+v", sibling)
	}
	if len(sibling.CoveredBranches) == 0 {
		t.Fatalf("exclusion lacks covered branch keys: %+v", sibling)
	}
	if len(sibling.ObservationRefs) != 1 || !sibling.ObservationRefs[0].FullKey() ||
		sibling.ObservationRefs[0].PayloadHash == "" || sibling.ObservationRefs[0].SessionID == "" {
		t.Fatalf("exclusion lacks full role/session/payload ref: %+v", sibling.ObservationRefs)
	}
	if parent := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[0]"); parent != nil {
		t.Fatalf("linked parent was excluded as the /v2 sibling: %+v", parent)
	}
	if err := sibling.Validate(); err != nil {
		t.Fatalf("exclusion fact does not validate: %v", err)
	}

	eval := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
		MeasuredBuildHash: hashCanonical(f.binding.Build), EffectiveBuildHash: "target-hash",
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, ReleaseScope: &f.scope, ReleaseScopeComplete: true,
		Requirements: binding.Requirements, RequirementBinding: &binding, Facts: facts,
	})
	if hasInventoryObligation(eval.Obligations, "affected[1]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("excluded sibling residual was not discharged: %+v", eval.Obligations)
	}
	if !hasInventoryObligation(eval.Obligations, "affected[0]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("linked parent sibling residual was wrongly discharged: %+v", eval.Obligations)
	}
	if eval.Justified() {
		t.Fatalf("a linked parent must keep the advisory open: %+v", eval)
	}
}

func TestEntryModuleExclusionForeignBindingAndBuildStayUnknown(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	inventory := f.inventory(t)
	selection := f.defaultSelection(t)
	obs := entryModuleObservation(t, f, inventory, &selection, nil)

	t.Run("foreign scope", func(t *testing.T) {
		foreign := f.scope
		foreign.RecipeBuildID = "other-build"
		measured := f.binding.Build
		facts := entryModuleFacts(t, f, &binding, []RecordedObservation{obs}, EntryModuleExclusionPolicyVersion,
			&measured, &f.binding, &foreign)
		if fact := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
			t.Fatalf("foreign scope grounded an exclusion: %+v", fact)
		}
		unknown := findEntryModuleFact(facts, ReachabilityFactUnresolved, "affected[1]")
		if unknown == nil || !strings.Contains(unknown.Reason, "foreign release scope") {
			t.Fatalf("foreign scope did not leave a typed UNKNOWN: %+v", unknown)
		}
	})

	t.Run("foreign measured build", func(t *testing.T) {
		measured := f.binding.Build
		measured.GoFlags = "-mod=mod"
		facts := entryModuleFacts(t, f, &binding, []RecordedObservation{obs}, EntryModuleExclusionPolicyVersion,
			&measured, &f.binding, &f.scope)
		if fact := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
			t.Fatalf("foreign measured build grounded an exclusion: %+v", fact)
		}
		unknown := findEntryModuleFact(facts, ReachabilityFactUnresolved, "affected[1]")
		if unknown == nil || !strings.Contains(unknown.Reason, "measured-build hash") {
			t.Fatalf("foreign build did not leave a typed UNKNOWN: %+v", unknown)
		}
	})

	t.Run("historical policy off", func(t *testing.T) {
		measured := f.binding.Build
		facts := entryModuleFacts(t, f, &binding, []RecordedObservation{obs}, "", &measured, &f.binding, &f.scope)
		if fact := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
			t.Fatalf("historical projection gained an exclusion: %+v", fact)
		}
	})
}

func TestEntryModuleConflictingRoleAndAcquisitionInventoriesStayUnknown(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	// Role evidence says the sibling module is linked.
	linkedInventory := f.inventoryWithSibling(t, true)
	linkedSelection := f.selection(t,
		affected.Module{Path: "example.com/release", Main: true},
		affected.Module{Path: entryModuleParent, Version: "v1.0.0"},
		affected.Module{Path: entryModuleSibling, Version: "v2.0.0"},
	)
	roleObs := entryModuleObservation(t, f, linkedInventory, &linkedSelection, nil)
	// Acquisition evidence says it is not selected and not linked.
	unlinkedSelection := f.defaultSelection(t)
	probeObs := entryModuleObservation(t, f, f.inventory(t), &unlinkedSelection, nil)
	probeObs.ID = "det-0002"
	if probeObs.Key != nil {
		key := *probeObs.Key
		key.ObservationID = probeObs.ID
		probeObs.Key = &key
	}
	probeObs.Role = VerificationRoleAcquisition
	probeObs.SessionID = "acquisition-session"

	measured := f.binding.Build
	facts := entryModuleFacts(t, f, &binding, []RecordedObservation{roleObs, probeObs}, EntryModuleExclusionPolicyVersion,
		&measured, &f.binding, &f.scope)
	if fact := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
		t.Fatalf("conflicting role probe closed the entry: %+v", fact)
	}
	unknown := findEntryModuleFact(facts, ReachabilityFactUnresolved, "affected[1]")
	if unknown == nil || !strings.Contains(unknown.Reason, "disagree") {
		t.Fatalf("conflict did not become a typed UNKNOWN: %+v", unknown)
	}

	// Replacement must remove a probe-only exclusion when role evidence
	// disagrees. Role says linked, so role alone produces no exclusion.
	base := entryModuleFacts(t, f, &binding, []RecordedObservation{probeObs}, EntryModuleExclusionPolicyVersion,
		&measured, &f.binding, &f.scope)
	if fact := findEntryModuleFact(base, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact == nil {
		t.Fatalf("probe-only fixture did not produce the control exclusion")
	}
	merged := ReplaceEntryModuleFacts(base, ReachabilityFactInput{
		FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
		ReleaseScope: &f.scope, ReleaseScopeBinding: &f.binding, MeasuredBuildHash: hashCanonical(measured),
		EffectiveBuildHash: "target-hash", EntryModulePolicy: EntryModuleExclusionPolicyVersion,
		RequirementBinding: &binding, AffectedSymbols: []AffectedSymbol{{Package: entryModuleParent, Symbol: "Read"}},
		Observations: []RecordedObservation{roleObs},
	}, nil)
	if fact := findEntryModuleFact(merged, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
		t.Fatalf("replacement kept a conflicting probe exclusion: %+v", fact)
	}
}

func TestEntryModuleExclusionMissingTruncatedTampered(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	inventory := f.inventory(t)
	selection := f.defaultSelection(t)

	cases := []struct {
		name string
		obs  func(t *testing.T) RecordedObservation
		want string
	}{
		{
			name: "missing archived inventory",
			obs:  func(t *testing.T) RecordedObservation { return RecordedObservation{} },
			want: "no archived complete",
		},
		{
			name: "missing selection",
			obs: func(t *testing.T) RecordedObservation {
				return entryModuleObservation(t, f, inventory, nil, nil)
			},
			want: "no archived complete",
		},
		{
			name: "truncated selection stream",
			obs: func(t *testing.T) RecordedObservation {
				truncated := f.selection(t, affected.Module{Path: "example.com/release", Main: true})
				truncated.RawStream = strings.TrimSuffix(strings.TrimSpace(truncated.RawStream), "}")
				return entryModuleObservation(t, f, inventory, &truncated, nil)
			},
			want: "no archived complete",
		},
		{
			name: "tampered envelope payload",
			obs: func(t *testing.T) RecordedObservation {
				obs := entryModuleObservation(t, f, inventory, &selection, nil)
				obs.Payload = json.RawMessage(strings.Replace(string(obs.Payload), "target-hash", "other-hash", 1))
				return obs
			},
			want: "no archived complete",
		},
		{
			name: "tampered selection digest",
			obs: func(t *testing.T) RecordedObservation {
				tampered := selection
				tampered.RawSHA256 = strings.Repeat("0", 64)
				return entryModuleObservation(t, f, inventory, &tampered, nil)
			},
			want: "no archived complete",
		},
		{
			name: "tampered inventory digest",
			obs: func(t *testing.T) RecordedObservation {
				tampered := inventory
				tampered.RawSHA256 = strings.Repeat("0", 64)
				return entryModuleObservation(t, f, tampered, &selection, nil)
			},
			want: "no archived complete",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			measured := f.binding.Build
			obs := tc.obs(t)
			var observations []RecordedObservation
			if obs.ID != "" {
				observations = []RecordedObservation{obs}
			}
			facts := entryModuleFacts(t, f, &binding, observations, EntryModuleExclusionPolicyVersion,
				&measured, &f.binding, &f.scope)
			if fact := findEntryModuleFact(facts, ReachabilityFactEntryModuleExcluded, "affected[1]"); fact != nil {
				t.Fatalf("unadmitted evidence grounded an exclusion: %+v", fact)
			}
			unknown := findEntryModuleFact(facts, ReachabilityFactUnresolved, "affected[1]")
			if unknown == nil || !strings.Contains(unknown.Reason, tc.want) {
				t.Fatalf("missing evidence did not leave the expected UNKNOWN: %+v", unknown)
			}
			eval := EvaluatePrerequisites(PrerequisiteInput{
				FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
				MeasuredBuildHash: hashCanonical(f.binding.Build), EffectiveBuildHash: "target-hash",
				AdvisoryDigest: binding.PrimaryAdvisoryDigest, ReleaseScope: &f.scope, ReleaseScopeComplete: true,
				Requirements: binding.Requirements, RequirementBinding: &binding, Facts: facts,
			})
			if !hasInventoryObligation(eval.Obligations, "affected[1]", "SIBLING_ENTRY_OPEN") {
				t.Fatalf("UNKNOWN entry did not keep its typed residual: %+v", eval.Obligations)
			}
			if eval.Justified() {
				t.Fatalf("absent measurements forced an answer: %+v", eval)
			}
		})
	}
}

type entryModuleFakeTool struct {
	observations []ToolObservation
	calls        int
}

func (f *entryModuleFakeTool) Definitions() []llm.ToolDefinition {
	return []llm.ToolDefinition{{
		Type: "function", Function: llm.FunctionSpec{Name: "package-inventory"},
	}}
}

func (f *entryModuleFakeTool) Call(_ context.Context, name string, _ json.RawMessage) ToolObservation {
	f.calls++
	if len(f.observations) == 0 {
		return ToolObservation{Tool: name, Status: ToolStatusError, Limitations: []string{"no scripted observation"}}
	}
	obs := f.observations[0]
	if len(f.observations) > 1 {
		f.observations = f.observations[1:]
	}
	return obs
}

func TestEntryModuleExclusionRecordedReplayEquality(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	inventory := f.inventory(t)
	selection := f.defaultSelection(t)
	recorded := entryModuleObservation(t, f, inventory, &selection, nil)
	toolObservation := ToolObservation{
		ID: recorded.ID, Tool: recorded.Tool, Status: recorded.Status,
		Coverage: string(recorded.Completeness), Data: append(json.RawMessage(nil), recorded.Payload...),
		DataSHA256: recorded.DataSHA256,
	}
	tool := &entryModuleFakeTool{observations: []ToolObservation{toolObservation}}
	measured := f.binding.Build
	acq := AcquireEvidence(t.Context(), tool, AcquisitionInput{
		FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
		Scope:                DecisionScope{SnapshotHash: f.snapshot.ContentHash, Boundary: DecisionBoundaryExactRecords},
		AcquisitionSessionID: "acquisition-session", RunID: "run-entry-module",
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AdvisoryEntry: "affected[1]",
		RequirementBinding: &binding, Requirements: binding.Requirements,
		EffectiveBuildHash: "target-hash", MeasuredBuildHash: hashCanonical(measured),
		ReleaseScope: &f.scope, ReleaseScopeBinding: &f.binding,
		AffectedSymbols: []AffectedSymbol{{Package: entryModuleParent, Symbol: "Read"}},
	})
	if acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		t.Fatalf("live acquisition did not opt into entry-module policy: %+v", acq)
	}
	var excluded []AcquisitionFinding
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingEntryModuleExcluded {
			excluded = append(excluded, finding)
		}
	}
	if len(excluded) != 1 || excluded[0].AffectedEntry != "affected[1]" ||
		excluded[0].Subject != entryModuleSibling || len(excluded[0].CoveredBranches) == 0 {
		t.Fatalf("live acquisition did not record the exact sibling exclusion: %+v", acq.Findings)
	}
	if len(excluded[0].ObservationRefs) != 1 || !excluded[0].ObservationRefs[0].FullKey() {
		t.Fatalf("live exclusion lacks its full observation ref: %+v", excluded[0])
	}

	archive, bound, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatalf("build acquisition archive: %v", err)
	}
	rederived, err := RederiveAcquisitionFindings(bound, archive, AcquisitionReplayInput{
		FindingID: "entry-module-finding", SnapshotHash: f.snapshot.ContentHash,
		Scope:          DecisionScope{SnapshotHash: f.snapshot.ContentHash, Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AdvisoryEntry: "affected[1]",
		EffectiveBuildHash: "target-hash", MeasuredBuildHash: hashCanonical(measured),
		ReleaseScope: &f.scope, ReleaseScopeBinding: &f.binding,
		RequirementBinding: &binding, Requirements: binding.Requirements,
		AffectedSymbols: []AffectedSymbol{{Package: entryModuleParent, Symbol: "Read"}},
	})
	if err != nil {
		t.Fatalf("independent rederivation: %v", err)
	}
	if rederived.FindingsHash != bound.FindingsHash {
		t.Fatalf("replay witness drift: recorded %s, rederived %s", bound.FindingsHash, rederived.FindingsHash)
	}
	if msgs := CanonicalAcquisitionFindingsHash(rederived.Findings); msgs != CanonicalAcquisitionFindingsHash(bound.Findings) {
		t.Fatalf("replay findings differ: %s != %s", msgs, CanonicalAcquisitionFindingsHash(bound.Findings))
	}
	var replayExcluded []AcquisitionFinding
	for _, finding := range rederived.Findings {
		if finding.Kind == AcquisitionFindingEntryModuleExcluded {
			replayExcluded = append(replayExcluded, finding)
		}
	}
	if len(replayExcluded) != 1 || hashCanonical(replayExcluded[0]) != hashCanonical(excluded[0]) {
		t.Fatalf("recorded and replay exclusion witnesses differ: recorded=%+v replay=%+v", excluded, replayExcluded)
	}
}

func TestEntryModuleBindingPinsMeasuredBuildAndRoundTrips(t *testing.T) {
	f := newEntryModuleFixture(t)
	binding := f.requirementBinding(t)
	inputs := InvestigationInputs{ReleaseScope: &f.scope}
	s0 := Stage0Result{
		Snapshot:      SnapshotManifest{ContentHash: f.snapshot.ContentHash},
		Materials:     MaterialSet{PackageBuild: &f.binding.Build},
		Investigation: inputs,
	}
	if err := EnsureInvestigationReleaseScopeBinding(&s0); err != nil {
		t.Fatalf("pin release binding: %v", err)
	}
	if s0.Investigation.ReleaseScopeBinding == nil ||
		hashCanonical(*s0.Investigation.ReleaseScopeBinding) != hashCanonical(f.binding) {
		t.Fatalf("pinned binding does not reproduce the fixture: %+v", s0.Investigation.ReleaseScopeBinding)
	}
	projection := s0.Investigation.Projection()
	roundTripped, err := projection.Inputs()
	if err != nil {
		t.Fatalf("projection inputs: %v", err)
	}
	if roundTripped.ReleaseScopeBinding == nil ||
		hashCanonical(*roundTripped.ReleaseScopeBinding) != hashCanonical(f.binding) {
		t.Fatalf("projection lost the binding: %+v", roundTripped.ReleaseScopeBinding)
	}
	if err := EnsureInvestigationReleaseScopeBinding(&s0); err != nil {
		t.Fatalf("idempotent pin: %v", err)
	}
	if s0.Investigation.RequirementBinding != nil || len(binding.Entries) != 2 {
		t.Fatalf("fixture requirement binding is invalid")
	}
	_ = binding
}
