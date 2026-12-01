package triage

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fixedDistributionCompleter answers every turn with the same final answer,
// so a Run test never depends on how many repair turns the session requests.
type fixedDistributionCompleter struct {
	content string
}

func (c fixedDistributionCompleter) Complete(context.Context, string, []Message) (Reply, error) {
	return Reply{Content: c.content}, nil
}

// buildDistributionFixture builds one main binary with the host toolchain.
// With vcs set, the module is a git repository and the build stamps
// vcs.revision; otherwise buildvcs is disabled. The binary is written outside
// the module so it never enters the snapshot walk.
func buildDistributionFixture(t *testing.T, modulePath string, vcs bool) (repo, binary string) {
	t.Helper()
	repo = t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module "+modulePath+"\n\ngo 1.20\n")
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	env := append(os.Environ(), "GOTOOLCHAIN=local", "GOWORK=off", "GO111MODULE=on")
	if vcs {
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git is required for the vcs revision fixture")
		}
		for _, args := range [][]string{
			{"init", "-q"},
			{"config", "user.email", "test@example.com"},
			{"config", "user.name", "distribution test"},
			{"add", "."},
			{"commit", "-q", "-m", "fixture"},
		} {
			cmd := exec.Command("git", args...)
			cmd.Dir = repo
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
	}
	binary = filepath.Join(t.TempDir(), "tool")
	args := []string{"build", "-o", binary}
	if vcs {
		args = append(args, "-buildvcs=true")
	} else {
		args = append(args, "-buildvcs=false")
	}
	args = append(args, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = repo
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return repo, binary
}

func writeDistributionZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// writeDistributionZipStore writes every entry with method Store, so a
// fixture's archive size is the sum of its members and can exceed the leaf
// bound without building a large compressed payload.
func writeDistributionZipStore(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func scanSingleDistributionBinary(t *testing.T, binary string) (DistributionScan, BinaryRecord) {
	t.Helper()
	scan, err := scanDistribution(binary)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 1 {
		t.Fatalf("records = %d, want 1: %+v", len(scan.Records), scan.Records)
	}
	return scan, scan.Records[0]
}

// Fixture (a): a bare binary measured from example.com/product contributes
// the toolchain fact, and module_version stdlib verifies against its ranges.
func TestDistributionBinaryStdlibFact(t *testing.T) {
	repo, binary := buildDistributionFixture(t, "example.com/product", false)
	scan, record := scanSingleDistributionBinary(t, binary)
	if record.GoVersion == "" || record.MainPath != "example.com/product" || record.SHA256 == "" {
		t.Fatalf("record = %+v, want a Go version, module main path and digest", record)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20",
		&Shipped{Complete: true, Roots: []string{"."}})
	if !res.Fact.binary || res.Fact.ticket != record.GoVersion || res.Limitation != "" {
		t.Fatalf("resolution = %+v, want one binary fact and no limitation", res)
	}
	if res.Records[0].Binding != binaryBindingModule {
		t.Fatalf("binding = %q, want module", res.Records[0].Binding)
	}
	env := Env{
		Repo:            repo,
		Advisory:        singleFixStdlibAdvisory("1.30.0"),
		GoVersion:       res.Fact.ticket,
		GoVersionSource: goVersionSourceBinary,
	}
	obs := entryObservation(t, context.Background(), env, "pre-1", KindToolchain, map[string]any{})
	if !strings.HasPrefix(obs.Result, "toolchain minimum=1.20 toolchain=binary go="+res.Fact.ticket+" status=minimum toolchain_status=binary") {
		t.Fatalf("toolchain observation = %q", obs.Result)
	}
	claims := VerifyClaims(context.Background(), env, []Claim{{
		ID: "c1", Role: RoleDecisive, Check: CheckModuleVersion, Subject: stdlibPackage,
		Want: string(VersionAffected), Observations: []string{"pre-1"},
	}}, map[string]Observation{"pre-1": obs})
	if claims[0].Status != StatusVerified || claims[0].VersionStatus != VersionAffected {
		t.Fatalf("stdlib claim = %s/%s (%s), want VERIFIED/affected", claims[0].Status, claims[0].VersionStatus, claims[0].Reason)
	}
}

// Fixture (b): bundle.zip → dist/component.zip → pkg/tool keeps the nested
// member identity.
func TestDistributionNestedMemberIdentity(t *testing.T) {
	_, binary := buildDistributionFixture(t, "example.com/product", false)
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	inner := filepath.Join(dir, "component.zip")
	writeDistributionZip(t, inner, map[string][]byte{"pkg/tool": data})
	innerBytes, err := os.ReadFile(inner)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.zip")
	writeDistributionZip(t, bundle, map[string][]byte{"dist/component.zip": innerBytes})
	scan, err := scanDistribution(bundle)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 1 {
		t.Fatalf("records = %+v, want one", scan.Records)
	}
	record := scan.Records[0]
	if record.Member != "dist/component.zip/pkg/tool" {
		t.Fatalf("member = %q, want dist/component.zip/pkg/tool", record.Member)
	}
	if record.GoVersion == "" || record.SHA256 == "" || record.Error != "" {
		t.Fatalf("record = %+v, want a contributing binary", record)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if !res.Fact.binary || res.Records[0].Binding != binaryBindingModule {
		t.Fatalf("resolution = %+v", res)
	}
}

// The measured distribution binary can be a command-line-arguments build with
// no main module. It is unbound but still measures the toolchain.
func TestDistributionUnboundBinaryContributes(t *testing.T) {
	dir := t.TempDir()
	writeLeanTriageFile(t, dir, "main.go", "package main\n\nfunc main() {}\n")
	binary := filepath.Join(t.TempDir(), "tool")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", binary, "main.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOWORK=off", "GO111MODULE=on")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	scan, record := scanSingleDistributionBinary(t, binary)
	if record.MainPath != "" || record.GoVersion == "" {
		t.Fatalf("record = %+v, want no main module and a Go release", record)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20",
		&Shipped{Complete: true, Roots: []string{"."}})
	if !res.Fact.binary || res.Records[0].Binding != binaryBindingNone || res.Limitation != "" {
		t.Fatalf("resolution = %+v, want an unbound binary fact", res)
	}
}

// Fixture (c): a binary whose main module is another module is excluded and
// recorded.
func TestDistributionOtherModuleExcluded(t *testing.T) {
	_, binary := buildDistributionFixture(t, "example.com/other", false)
	scan, record := scanSingleDistributionBinary(t, binary)
	if record.MainPath != "example.com/other" {
		t.Fatalf("main path = %q", record.MainPath)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if res.Fact.binary {
		t.Fatalf("other-module binary became a fact: %+v", res.Fact)
	}
	if got := res.Records[0].Error; !strings.Contains(got, "example.com/other") || !strings.Contains(got, "example.com/product") {
		t.Fatalf("error = %q, want both module paths", got)
	}
	if !strings.Contains(res.Limitation, "0 of 1 supplied binaries contributed") || !strings.Contains(res.Limitation, "excluded") {
		t.Fatalf("limitation = %q", res.Limitation)
	}
}

// A module-root main package binds only as a fallback: a complete shipped
// surface with another root admits that root and excludes the root-main
// record as a same-module helper; when no shipped-root binary exists the
// root-main record binds with the layout question; an incomplete surface
// restricts nothing.
func TestDistributionRootMainFallback(t *testing.T) {
	shipped := &Shipped{Complete: true, Roots: []string{"cmd/product"}}
	scan := DistributionScan{Records: []BinaryRecord{
		{Member: "dist/cmd/product", GoVersion: "1.26.3", MainPath: "example.com/product/cmd/product"},
		{Member: "dist/helper", GoVersion: "1.26.3", MainPath: "example.com/product"},
	}}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", shipped)
	if !res.Fact.binary || res.Fact.ticket != "1.26.3" {
		t.Fatalf("resolution = %+v, want the shipped-root binary's fact", res)
	}
	if res.Records[0].Error != "" || res.Records[0].Binding != binaryBindingModule {
		t.Fatalf("shipped-root record = %+v, want a module binding", res.Records[0])
	}
	wantError := "main module example.com/product is not a shipped root"
	if got := res.Records[1].Error; got != wantError {
		t.Fatalf("root-main record error = %q, want %q", got, wantError)
	}
	if len(res.OpenQuestions) != 0 {
		t.Fatalf("open questions = %#v, want none", res.OpenQuestions)
	}
	if !strings.Contains(res.Limitation, "1 of 2 supplied binaries contributed") ||
		!strings.Contains(res.Limitation, wantError) {
		t.Fatalf("limitation = %q", res.Limitation)
	}

	t.Run("only root-main binds with the layout question", func(t *testing.T) {
		scan := DistributionScan{Records: []BinaryRecord{{
			Member: "dist/product", GoVersion: "1.26.3", MainPath: "example.com/product",
		}}}
		res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", shipped)
		if !res.Fact.binary || res.Fact.ticket != "1.26.3" || res.Records[0].Error != "" {
			t.Fatalf("resolution = %+v, want the root-main fallback fact", res)
		}
		want := "the binary dist/product has its main package at the module root, which the snapshot does not ship as a root; the built revision's layout may differ"
		if len(res.OpenQuestions) != 1 || res.OpenQuestions[0] != want {
			t.Fatalf("open questions = %#v, want %q", res.OpenQuestions, want)
		}
		if res.Limitation != "" {
			t.Fatalf("limitation = %q, want none", res.Limitation)
		}
	})

	t.Run("incomplete surface does not restrict the root main", func(t *testing.T) {
		scan := DistributionScan{Records: []BinaryRecord{{
			Member: "dist/product", GoVersion: "1.26.3", MainPath: "example.com/product",
		}}}
		res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20",
			&Shipped{Complete: false, Roots: []string{"cmd/product"}})
		if !res.Fact.binary || res.Records[0].Error != "" || len(res.OpenQuestions) != 0 {
			t.Fatalf("resolution = %+v, want an unrestricted root-main fact", res)
		}
	})
}

// Fixture (d): a stamped binary from another revision is excluded and raises
// the open question about the snapshot.
func TestDistributionRevisionMismatch(t *testing.T) {
	repo, binary := buildDistributionFixture(t, "example.com/product", true)
	scan, record := scanSingleDistributionBinary(t, binary)
	if record.Revision == "" {
		t.Fatalf("record carries no vcs.revision: %+v", record)
	}
	commit := strings.Repeat("0", 40)
	if strings.EqualFold(commit, record.Revision) {
		commit = strings.Repeat("1", 40)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", commit, "1.20", nil)
	if res.Fact.binary {
		t.Fatalf("revision-mismatched binary became a fact: %+v", res.Fact)
	}
	if got := res.Records[0].Error; !strings.Contains(got, "revision") {
		t.Fatalf("error = %q, want a revision mismatch", got)
	}
	wantQuestion := fmt.Sprintf("the supplied binary %s was built from revision %s, not the snapshot's %s",
		record.Member, record.Revision, commit)
	if len(res.OpenQuestions) != 1 || res.OpenQuestions[0] != wantQuestion {
		t.Fatalf("open questions = %#v, want %q", res.OpenQuestions, wantQuestion)
	}
	matched := resolveDistributionGoVersion(scan, "example.com/product", record.Revision, "1.20", nil)
	if !matched.Fact.binary || matched.Records[0].Binding != binaryBindingRevision {
		t.Fatalf("matching revision resolution = %+v, want a revision-bound fact", matched)
	}
	if len(matched.OpenQuestions) != 0 || matched.Limitation != "" {
		t.Fatalf("matching revision questions/limitation = %#v/%q", matched.OpenQuestions, matched.Limitation)
	}
	_, client := leanAdvisoryServer(t)
	d, err := Run(context.Background(), Config{
		Case: Case{
			CVE:          "CVE-2024-0001",
			RepoPath:     repo,
			Commit:       commit,
			Distribution: binary,
		},
		Completer: fixedDistributionCompleter{content: `{"final":{"category":"uncertain","confidence":"low","summary":"no verified form","claims":[]}}`},
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Govulncheck: GovulncheckConfig{
			Mode: GovulncheckModeOff,
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if len(d.Case.Binaries) != 1 || d.Case.Binaries[0].Error == "" {
		t.Fatalf("case binaries = %+v, want the excluded record", d.Case.Binaries)
	}
	if !containsString(d.OpenQuestions, wantQuestion) {
		t.Fatalf("decision open questions = %#v, want %q", d.OpenQuestions, wantQuestion)
	}
	if d.Case.GoVersionSource == goVersionSourceBinary {
		t.Fatalf("excluded binary supplied the fact: %+v", d.Case)
	}
}

// A vcs.revision that is not 7–40 hex characters is not a Git revision: it
// neither matches the commit by prefix nor contributes the fact; the
// snapshot doubt stays recorded. A valid prefix of the commit binds.
func TestDistributionRevisionValidation(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	scan := DistributionScan{Records: []BinaryRecord{{
		Member: "dist/product", GoVersion: "1.26.3", MainPath: "example.com/product",
		Revision: commit + "-not-a-hash",
	}}}
	res := resolveDistributionGoVersion(scan, "example.com/product", commit, "1.20", nil)
	if res.Fact.binary {
		t.Fatalf("malformed revision became a fact: %+v", res.Fact)
	}
	wantError := "revision " + commit + "-not-a-hash is not a Git revision"
	if got := res.Records[0].Error; got != wantError {
		t.Fatalf("error = %q, want %q", got, wantError)
	}
	wantQuestion := fmt.Sprintf("the supplied binary dist/product was built from revision %s-not-a-hash, not the snapshot's %s", commit, commit)
	if len(res.OpenQuestions) != 1 || res.OpenQuestions[0] != wantQuestion {
		t.Fatalf("open questions = %#v, want %q", res.OpenQuestions, wantQuestion)
	}

	scan = DistributionScan{Records: []BinaryRecord{{
		Member: "dist/product", GoVersion: "1.26.3", MainPath: "example.com/product",
		Revision: "0123456789ab",
	}}}
	res = resolveDistributionGoVersion(scan, "example.com/product", commit, "1.20", nil)
	if !res.Fact.binary || res.Records[0].Error != "" || res.Records[0].Binding != binaryBindingRevision {
		t.Fatalf("prefix resolution = %+v, want a revision-bound fact", res)
	}
	if len(res.OpenQuestions) != 0 || res.Limitation != "" {
		t.Fatalf("prefix questions/limitation = %#v/%q", res.OpenQuestions, res.Limitation)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// Fixture (e): a binary below the go directive's language minimum contributes
// nothing; the equal release does.
func TestDistributionBelowGoDirective(t *testing.T) {
	scan := DistributionScan{Records: []BinaryRecord{{
		Member: "tool", GoVersion: "1.24.9", MainPath: "example.com/product",
	}}}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.25", nil)
	if res.Fact.binary || !strings.Contains(res.Records[0].Error, "below the go directive minimum 1.25") {
		t.Fatalf("resolution = %+v", res)
	}
	scan = DistributionScan{Records: []BinaryRecord{{
		Member: "tool", GoVersion: "1.25.0", MainPath: "example.com/product",
	}}}
	res = resolveDistributionGoVersion(scan, "example.com/product", "", "1.25", nil)
	if !res.Fact.binary || res.Fact.ticket != "1.25.0" {
		t.Fatalf("equal-minimum resolution = %+v", res)
	}
}

// Fixture (f): two contributing releases are ambiguous, with the disagreement
// named.
func TestDistributionDisagreement(t *testing.T) {
	scan := DistributionScan{Records: []BinaryRecord{
		{Member: "a/tool", GoVersion: "1.25.1", MainPath: "example.com/product"},
		{Member: "b/tool", GoVersion: "1.26.1", MainPath: "example.com/product"},
	}}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if res.Fact.binary {
		t.Fatalf("disagreement became a fact: %+v", res.Fact)
	}
	want := "the supplied binaries disagree on the Go release: 1.25.1, 1.26.1"
	if res.Limitation != want {
		t.Fatalf("limitation = %q, want %q", res.Limitation, want)
	}
	for _, record := range res.Records {
		if record.Binding != binaryBindingModule || record.Error != "" {
			t.Fatalf("record = %+v, want a contributing module binding", record)
		}
	}
	agreed := DistributionScan{Records: []BinaryRecord{
		{Member: "a/tool", GoVersion: "1.26.1", MainPath: "example.com/product"},
		{Member: "b/tool", GoVersion: "1.26.1", MainPath: "example.com/product"},
	}}
	res = resolveDistributionGoVersion(agreed, "example.com/product", "", "1.20", nil)
	if !res.Fact.binary || res.Fact.ticket != "1.26.1" || res.Limitation != "" {
		t.Fatalf("agreeing resolution = %+v", res)
	}
}

// A module- or revision-bound binary outranks unbound component binaries;
// unbound binaries decide only when nothing is bound.
func TestDistributionBoundOutranksUnbound(t *testing.T) {
	t.Run("module binding wins", func(t *testing.T) {
		scan := DistributionScan{Records: []BinaryRecord{
			{Member: "component-bin/package/app/product", GoVersion: "1.26.3", MainPath: "example.com/product"},
			{Member: "component/a", GoVersion: "1.25.1"},
			{Member: "component/b", GoVersion: "1.25.10"},
		}}
		res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
		if !res.Fact.binary || res.Fact.ticket != "1.26.3" {
			t.Fatalf("fact = %+v, want 1.26.3", res.Fact)
		}
		if res.Records[0].Binding != binaryBindingModule || res.Records[0].Error != "" {
			t.Fatalf("bound record = %+v", res.Records[0])
		}
		for _, rec := range res.Records[1:] {
			if rec.Binding != binaryBindingNone || rec.Error != binaryUnboundExclusion {
				t.Fatalf("unbound record = %+v, want %q", rec, binaryUnboundExclusion)
			}
		}
		if !strings.Contains(res.Limitation, "1 of 3 supplied binaries contributed") ||
			!strings.Contains(res.Limitation, binaryUnboundExclusion) {
			t.Fatalf("limitation = %q", res.Limitation)
		}
	})

	t.Run("only unbound agree", func(t *testing.T) {
		scan := DistributionScan{Records: []BinaryRecord{
			{Member: "component/a", GoVersion: "1.26.3"},
			{Member: "component/b", GoVersion: "1.26.3"},
		}}
		res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
		if !res.Fact.binary || res.Fact.ticket != "1.26.3" || res.Limitation != "" {
			t.Fatalf("resolution = %+v, want the agreeing unbound fact", res)
		}
		for _, rec := range res.Records {
			if rec.Binding != binaryBindingNone || rec.Error != "" {
				t.Fatalf("record = %+v, want an unbound contributor", rec)
			}
		}
	})

	t.Run("only unbound disagree", func(t *testing.T) {
		scan := DistributionScan{Records: []BinaryRecord{
			{Member: "component/a", GoVersion: "1.25.1"},
			{Member: "component/b", GoVersion: "1.26.3"},
		}}
		res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
		if res.Fact.binary {
			t.Fatalf("disagreement became a fact: %+v", res.Fact)
		}
		want := "the supplied binaries disagree on the Go release: 1.25.1, 1.26.3"
		if res.Limitation != want {
			t.Fatalf("limitation = %q, want %q", res.Limitation, want)
		}
		for _, rec := range res.Records {
			if rec.Binding != binaryBindingNone || rec.Error != "" {
				t.Fatalf("record = %+v, want an unbound contributor", rec)
			}
		}
	})
}

// Fixture (g): an explicitly supplied non-Go file is recorded with an error
// and no fact.
func TestDistributionNonGoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("not a Go binary\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scan, err := scanDistribution(path)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 1 {
		t.Fatalf("records = %+v", scan.Records)
	}
	record := scan.Records[0]
	if record.Error == "" || record.GoVersion != "" || len(record.SHA256) != 64 {
		t.Fatalf("record = %+v, want an error, no release and a digest", record)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if res.Fact.binary || !strings.Contains(res.Limitation, "0 of 1 supplied binaries contributed") {
		t.Fatalf("resolution = %+v", res)
	}
}

// Fixture (h): a member over a bound is recorded and the walk continues.
func TestDistributionBoundEvent(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, 2048), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scan, err := scanDistributionWithLimits(dir, distributionLimits{
		depth: 6, members: 10, totalBytes: 1 << 20, memberBytes: 1024,
	})
	if err != nil {
		t.Fatalf("scanDistributionWithLimits: %v", err)
	}
	if len(scan.Records) != 0 {
		t.Fatalf("records = %+v, want none", scan.Records)
	}
	want := []string{
		"distribution bound: member bytes 1 KiB exceeded by a.txt",
		"distribution bound: member bytes 1 KiB exceeded by b.txt",
	}
	if len(scan.Events) != len(want) {
		t.Fatalf("events = %#v, want %#v", scan.Events, want)
	}
	for i := range want {
		if scan.Events[i] != want[i] {
			t.Fatalf("event %d = %q, want %q", i, scan.Events[i], want[i])
		}
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	wantLimitation := "0 of 0 supplied binaries contributed; " + strings.Join(want, "; ")
	if res.Limitation != wantLimitation {
		t.Fatalf("limitation = %q, want %q", res.Limitation, wantLimitation)
	}
}

// A ZIP whose central directory cannot fit the remaining member budget is
// skipped before any member is visited: one bound event names the archive and
// no record is published from it, even when its first entry is a Go binary.
func TestDistributionCentralDirectoryMemberBound(t *testing.T) {
	_, binary := buildDistributionFixture(t, "example.com/product", false)
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeDistributionZip(t, filepath.Join(dir, "bulk.zip"), map[string][]byte{
		"0tool": data,
		"a.txt": []byte("a"),
		"b.txt": []byte("b"),
		"c.txt": []byte("c"),
	})
	scan, err := scanDistributionWithLimits(dir, distributionLimits{
		depth: 6, members: 2, totalBytes: 256 << 20, memberBytes: 64 << 20,
	})
	if err != nil {
		t.Fatalf("scanDistributionWithLimits: %v", err)
	}
	if len(scan.Records) != 0 {
		t.Fatalf("records = %+v, want none from the skipped archive", scan.Records)
	}
	want := "distribution bound: members 2 exceeded by bulk.zip"
	if len(scan.Events) != 1 || scan.Events[0] != want {
		t.Fatalf("events = %#v, want %q", scan.Events, want)
	}
}

// The default member bound is named exactly and detected without reading the
// member (a sparse file is enough).
func TestDistributionDefaultMemberBoundText(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.Truncate(big, distributionMaxMemberBytes+1); err != nil {
		t.Fatal(err)
	}
	scan, err := scanDistribution(dir)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	want := "distribution bound: member bytes 1 GiB exceeded by big.bin"
	if len(scan.Events) != 1 || scan.Events[0] != want {
		t.Fatalf("events = %#v, want %q", scan.Events, want)
	}
}

// A .class member is never a Go binary and is skipped before any probe.
func TestDistributionJavaClassMembersSkipped(t *testing.T) {
	dir := t.TempDir()
	classBody := append([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52}, make([]byte, 32)...)
	writeLeanTriageFile(t, dir, "com/example/Foo.class", string(classBody))
	// The extension wins over an executable-looking header.
	writeLeanTriageFile(t, dir, "Evil.class", string(append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 32)...)))
	scan, err := scanDistribution(dir)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 0 || len(scan.Events) != 0 {
		t.Fatalf("scan = %+v, want no records and no events", scan)
	}
}

// CAFEBABE is accepted as a fat Mach-O only when nfat_arch is in [1, 32]; a
// class body is skipped silently.
func TestDistributionCafeBabeNeedsFatHeader(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "mixed.zip")
	writeDistributionZip(t, archive, map[string][]byte{
		"a-class.bin": {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0},
		"b-fat.bin":   {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1, 0, 0, 0, 0},
	})
	scan, err := scanDistribution(archive)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 1 || scan.Records[0].Member != "b-fat.bin" || scan.Records[0].Error == "" {
		t.Fatalf("records = %+v, want only the fat-header member probed", scan.Records)
	}
	if len(scan.Events) != 0 {
		t.Fatalf("events = %#v, want none", scan.Events)
	}
}

// A Java archive is counted once and not entered; one summary event names it.
func TestDistributionJavaArchiveNotEntered(t *testing.T) {
	_, binary := buildDistributionFixture(t, "example.com/product", false)
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jar := filepath.Join(dir, "app.jar")
	writeDistributionZip(t, jar, map[string][]byte{"pkg/tool": data})
	jarBytes, err := os.ReadFile(jar)
	if err != nil {
		t.Fatal(err)
	}
	outer := filepath.Join(dir, "outer.zip")
	writeDistributionZip(t, outer, map[string][]byte{"lib/app.jar": jarBytes})
	scan, err := scanDistribution(outer)
	if err != nil {
		t.Fatalf("scanDistribution: %v", err)
	}
	if len(scan.Records) != 0 {
		t.Fatalf("records = %+v, want no records from a Java archive", scan.Records)
	}
	want := "distribution skip: java archive not entered lib/app.jar"
	if len(scan.Events) != 1 || scan.Events[0] != want {
		t.Fatalf("events = %#v, want %q", scan.Events, want)
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if res.Limitation != "" {
		t.Fatalf("skip-only scan produced limitation %q", res.Limitation)
	}
}

// A nested archive larger than the leaf bound is still entered; the leaf
// bound applies to the members inside it.
func TestDistributionNestedArchiveOverLeafBound(t *testing.T) {
	_, binary := buildDistributionFixture(t, "example.com/product", false)
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	bound := int64(len(data)) + 1024
	padding := make([]byte, 2<<20)
	for i := range padding {
		padding[i] = byte(i*31 + 7)
	}
	dir := t.TempDir()
	nested := filepath.Join(dir, "nested.zip")
	writeDistributionZipStore(t, nested, map[string][]byte{
		"pkg/tool":    data,
		"zzz-pad.bin": padding,
	})
	nestedBytes, err := os.ReadFile(nested)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(nestedBytes)) <= bound {
		t.Fatalf("fixture nested archive %d bytes is not over the leaf bound %d", len(nestedBytes), bound)
	}
	outer := filepath.Join(dir, "outer.zip")
	writeDistributionZip(t, outer, map[string][]byte{"nested.zip": nestedBytes})
	scan, err := scanDistributionWithLimits(outer, distributionLimits{
		depth: 6, members: 100, totalBytes: 64 << 20, memberBytes: bound,
	})
	if err != nil {
		t.Fatalf("scanDistributionWithLimits: %v", err)
	}
	if len(scan.Records) != 1 || scan.Records[0].Member != "nested.zip/pkg/tool" {
		t.Fatalf("records = %+v, want the nested binary", scan.Records)
	}
	for _, event := range scan.Events {
		if strings.HasSuffix(event, "exceeded by nested.zip") {
			t.Fatalf("nested archive itself hit the leaf bound: %q", event)
		}
	}
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if !res.Fact.binary || res.Fact.ticket != scan.Records[0].GoVersion {
		t.Fatalf("resolution = %+v, want the nested binary's fact", res)
	}
}

// Fixture (i): the binary outranks a different ticket spelling and the
// conflict stays recorded.
func TestDistributionRunBinaryBeatsTicket(t *testing.T) {
	repo, binary := buildDistributionFixture(t, "example.com/product", false)
	_, record := scanSingleDistributionBinary(t, binary)
	named := "1.20.0"
	if named == record.GoVersion {
		named = "1.21.0"
	}
	_, client := leanAdvisoryServer(t)
	d, err := Run(context.Background(), Config{
		Case: Case{
			CVE:          "CVE-2024-0001",
			RepoPath:     repo,
			Ticket:       "the product was built with go" + named,
			Distribution: binary,
		},
		Completer: fixedDistributionCompleter{content: `{"final":{"category":"uncertain","confidence":"low","summary":"no verified form","claims":[]}}`},
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Govulncheck: GovulncheckConfig{
			Mode: GovulncheckModeOff,
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Case.GoVersion != record.GoVersion || d.Case.GoVersionSource != goVersionSourceBinary {
		t.Fatalf("case go version = %q/%q, want %q/binary", d.Case.GoVersion, d.Case.GoVersionSource, record.GoVersion)
	}
	wantConflict := fmt.Sprintf("binary=%s ticket=%s", record.GoVersion, named)
	if d.Case.GoVersionConflict != wantConflict {
		t.Fatalf("conflict = %q, want %q", d.Case.GoVersionConflict, wantConflict)
	}
	if len(d.Case.Binaries) != 1 || d.Case.Binaries[0].Binding != binaryBindingModule || d.Case.Binaries[0].Error != "" {
		t.Fatalf("case binaries = %+v", d.Case.Binaries)
	}
	raw, err := json.Marshal(d.Case)
	if err != nil {
		t.Fatalf("marshal case: %v", err)
	}
	for _, key := range []string{`"binaries":[`, `"go_version_conflict":"binary=`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("case JSON %s lacks %s", raw, key)
		}
	}
}

// Fixture (j): a missing distribution path is an error.
func TestDistributionMissingPath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := scanDistribution(missing); err == nil {
		t.Fatal("scanDistribution accepted a missing path")
	}
	repo, _ := buildDistributionFixture(t, "example.com/product", false)
	_, client := leanAdvisoryServer(t)
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, Distribution: missing},
		Completer: fixedDistributionCompleter{content: `{"final":{"category":"uncertain","confidence":"low","summary":"no verified form","claims":[]}}`},
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Govulncheck: GovulncheckConfig{
			Mode: GovulncheckModeOff,
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(d.Error, "distribution") || !strings.Contains(d.Error, "missing") {
		t.Fatalf("decision error = %q, want the missing distribution path", d.Error)
	}
}

// Fixture (k): the toolchain observation names the binary source.
func TestDistributionToolchainObservation(t *testing.T) {
	repo, binary := buildDistributionFixture(t, "example.com/product", false)
	scan, record := scanSingleDistributionBinary(t, binary)
	res := resolveDistributionGoVersion(scan, "example.com/product", "", "1.20", nil)
	if !res.Fact.binary {
		t.Fatalf("resolution = %+v", res)
	}
	text, err := executeToolchain(Env{
		Repo:            repo,
		GoVersion:       res.Fact.ticket,
		GoVersionSource: goVersionSourceBinary,
	}, nil)
	if err != nil {
		t.Fatalf("executeToolchain: %v", err)
	}
	want := "toolchain minimum=1.20 toolchain=binary go=" + record.GoVersion + " status=minimum toolchain_status=binary"
	if text != want {
		t.Fatalf("toolchain = %q, want %q", text, want)
	}
	text, err = executeToolchain(Env{
		Repo:                repo,
		GoVersion:           res.Fact.ticket,
		GoVersionSource:     goVersionSourceBinary,
		ToolchainLimitation: "1 of 2 supplied binaries contributed; excluded helper: another module",
	}, nil)
	if err != nil {
		t.Fatalf("executeToolchain: %v", err)
	}
	if !strings.HasPrefix(text, want+"\nlimitation ") {
		t.Fatalf("toolchain with limitation = %q", text)
	}
}
