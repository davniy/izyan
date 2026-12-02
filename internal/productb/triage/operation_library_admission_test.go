package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/repository"
)

func TestOperationInventoryAdmissionUsesScope(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/lib\n\ngo 1.23\n")
	write("lib/lib.go", "package lib\n\ntype Thing struct{}\n\nfunc (Thing) Do() {}\n")
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "library-admission", ContentHash: hash,
		GoVersion:      "go version go1.25.0 " + runtime.GOOS + "/" + runtime.GOARCH,
		GoModDirective: "1.23", GOOS: target.GOOS, GOARCH: target.GOARCH,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./lib",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind library scope: %v", err)
	}
	packages := []affected.Package{{
		ImportPath: binding.RootImportPath, Name: "lib",
		Dir:     filepath.Join(root, "lib"),
		GoFiles: []string{"lib.go"},
		Module:  &affected.Module{Path: binding.ModulePath, Main: true},
	}}
	var raw []byte
	for i := range packages {
		encoded, err := json.Marshal(packages[i])
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, encoded...)
		raw = append(raw, '\n')
	}
	measurement := affected.RecordEntrypointPackageInventory(raw, nil, snapshot, binding)
	if _, err := measurement.AdmitEntrypoint(binding); err == nil {
		t.Fatal("executable-only admission accepted a library-root inventory")
	}
	if _, err := measurement.AdmitScope(binding); err != nil {
		t.Fatalf("library-root inventory admission: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"tool": "package-inventory", "tool_status": "OK", "completeness": "COMPLETE",
		"data": map[string]any{"inventory": measurement, "binding": binding},
	})
	if err != nil {
		t.Fatal(err)
	}
	observation := RecordedObservation{
		ID: "det-0001", Tool: "package-inventory", Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessComplete, Payload: payload,
	}
	records, err := operationCensusInventories(binding, []RecordedObservation{observation})
	if err != nil {
		t.Fatalf("operation inventory records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("operation inventory records = %d, want one library-root record", len(records))
	}
	state := &acquisitionState{
		in:                AcquisitionInput{ReleaseScopeBinding: &binding},
		probeObservations: []RecordedObservation{observation},
	}
	found, ref, ok := state.admittedReleaseInventory()
	if !ok || ref != measurement.RawReference || found.RawReference != measurement.RawReference {
		t.Fatalf("library-root inventory was not admitted: ok=%t ref=%q", ok, ref)
	}
}
