package triage

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestBuildArgumentsReportsTypedPrerequisite(t *testing.T) {
	const id = "GO-2000-0001"
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.24\n")
	writeLeanTriageFile(t, repo, "dep/dep.go", "package dep\ntype Service struct{}\nfunc (*Service) Read(any) {}\n")
	cache := t.TempDir()
	advisory := &Advisory{ID: id, Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/product/dep",
		ImportPaths: []string{"example.com/product/dep"}, Symbols: []string{"Service.Read"}}}}
	data, err := json.Marshal(advisory)
	if err != nil {
		t.Fatal(err)
	}
	writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(id)+advisoryCacheSuffix)), string(data))
	index := 0
	cfg := Config{
		Case: Case{CVE: id, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache,
		Govulncheck:   GovulncheckConfig{Target: ".", Mode: GovulncheckModeOff},
		ArgumentCheck: &ArgumentCheck{Package: "example.com/product/dep", Symbol: "Service.Read", Index: &index, Shape: "slice_of_struct"},
	}
	for _, tc := range []struct{ name, code, want string }{
		{"absent", `(&dep.Service{}).Read(&struct{ Values []string }{})`, "absent"},
		{"present", `(*dep.Service).Read(&dep.Service{}, &struct{ Values []*struct{ Label string } }{})`, "present"},
		{"interface", `var s interface{ Read(any) } = &dep.Service{}; s.Read(&struct{}{})`, "unresolved"},
		{"method value", `s := (&dep.Service{}).Read; s(&struct{}{})`, "unresolved"},
		{"unknown type", `var v any = &struct{}{}; (&dep.Service{}).Read(v)`, "unresolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeLeanTriageFile(t, repo, "main.go", "package main\nimport \"example.com/product/dep\"\nfunc main(){"+tc.code+"}\n")
			d, err := Run(context.Background(), cfg)
			if err != nil || d.Error != "" || d.Arguments == nil || d.Arguments.Outcome != tc.want {
				t.Fatalf("argument evidence = %+v, error = %s (%v)", d.Arguments, d.Error, err)
			}
			if d.Case.BuildScope == nil || d.Case.BuildScope.GoVersion == "" || d.Verdict != VerdictUnknown ||
				d.BuildVerdict != VerdictUnknown || d.Policy.Accepted || vexDocumentFor(d).Statements[0].Status != "under_investigation" {
				t.Fatalf("analyst evidence escaped its scope: %+v", d)
			}
		})
	}
}
