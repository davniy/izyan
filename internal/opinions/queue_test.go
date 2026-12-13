package opinions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func putFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func sampleTask(id string) Task {
	task := Task{ID: id, Repo: "example", Revision: strings.Repeat("a", 40), CVE: "notice", Truth: "not_exploitable"}
	task.Metadata.Language = "go"
	return task
}

func TestDeliveryBindings(t *testing.T) {
	dir, boms, files := t.TempDir(), t.TempDir(), t.TempDir()
	task := sampleTask("one")
	putFile(t, files, "local", "distribution")
	hash := hashBytes([]byte("distribution"))
	other := strings.Repeat("d", 64)
	makeBuild := func(id string) string {
		return fmt.Sprintf(`{"repo_url":"example","commit_sha":%q,"artifact_sha256":%q}`+"\n", task.Revision, id)
	}
	bom := fmt.Sprintf(`{"bomFormat":"CycloneDX","metadata":{"component":{"hashes":[{"alg":"SHA-256","content":%q}]}},"components":[{"name":"local-module","description":"private"}]}`, strings.ToUpper(hash))
	putFile(t, boms, "bom.json", bom)
	putFile(t, boms, "copy.json", bom)
	for _, tc := range []struct{ pin, catalog, want string }{
		{"", "", "missing_build"}, {"", makeBuild(other), "missing_bom"},
		{"", makeBuild(hash) + makeBuild(other), "ambiguous_build"},
		{hash, makeBuild(other), "conflicting_build"}, {hash, "", "matched"},
		{"", makeBuild(hash) + makeBuild(hash), "matched"}, {hash, makeBuild(hash) + makeBuild(other), "matched"},
	} {
		task.Metadata.Artifact = tc.pin
		c, err := Delivery([]Task{task}, putFile(t, dir, "catalog", tc.catalog), boms, files)
		if err != nil || c.Counts[tc.want] != 1 {
			t.Fatalf("%+v: %v %v", tc, c.Counts, err)
		}
		s := c.Tickets[0]
		if tc.want != "matched" {
			if s.Inventory != nil || s.Artifact != nil || len(c.Requests) != 1 {
				t.Fatal(s)
			}
			continue
		}
		if s.Inventory == nil || s.Artifact == nil || s.Artifact.Hash != hash || len(c.Requests) != 0 {
			t.Fatal(s)
		}
		base := Document{nil, task.ID, task.scope(), "ticket", "public"}
		docs, err := c.Documents([]Document{base})
		if err != nil || len(docs) != 2 || strings.Contains(docs[1].Text, "private") || !strings.Contains(docs[1].Text, "local-module") {
			t.Fatal(err, docs)
		}
		for _, bad := range [][]Document{{}, {base, base}, docs, {{nil, task.ID, "elsewhere", "ticket", "text"}}} {
			if _, err = c.Documents(bad); err == nil {
				t.Fatal("merged invalid documents")
			}
		}
		rows, p, err := PrepareQueue([]Task{task}, c, "", []Packet{{TaskID: task.ID, Scope: task.scope(), Material: "public"}})
		wire, _ := json.Marshal(p)
		if err != nil || bytes.Contains(wire, []byte("local-module")) || rows[0].Inventory == nil {
			t.Fatal(err)
		}
	}
	empty := strings.Replace(bom, `[{"name":"local-module","description":"private"}]`, "[]", 1)
	putFile(t, boms, "empty.json", empty)
	for _, want := range []string{"ambiguous_bom", "empty_bom"} {
		c, err := Delivery([]Task{task}, "", boms, "")
		if err != nil || c.Counts[want] != 1 {
			t.Fatal(c, err)
		}
		putFile(t, boms, "bom.json", empty)
		putFile(t, boms, "copy.json", empty)
	}
	if _, err := Delivery([]Task{task}, putFile(t, dir, "catalog", makeBuild("short")), "", ""); err == nil {
		t.Fatal("short hash")
	}
	c, err := Delivery([]Task{sampleTask("one"), sampleTask("two")}, "", "", "")
	if err != nil || len(c.Requests) != 1 || len(c.Requests[0].IDs) != 2 || c.Requests[0].Digest != nil {
		t.Fatal(c, err)
	}
}

func TestArchiveReview(t *testing.T) {
	dir := t.TempDir()
	tasks := []Task{sampleTask("one"), sampleTask("two")}
	c, err := Delivery(tasks, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	path := "one/cases/one/decision.json"
	report := fmt.Sprintf(`{"case":{"commit":%q,"cve":"notice"},"verdict":"UNKNOWN","summary":"prior </script>","advisory":{"details":"a & b"},"claims":[{"statement":"NOT_AFFECTED status=verified","other":"private"}]}`, tasks[0].Revision)
	putFile(t, dir, path, report)
	rows, p, err := PrepareQueue(tasks, c, dir, nil)
	if err != nil || len(p) != 1 {
		t.Fatal(err, p)
	}
	for _, s := range []string{"private", "UNKNOWN", "NOT_AFFECTED", "verified", "prior", "ground_truth"} {
		if strings.Contains(p[0].Material, s) {
			t.Fatal(p)
		}
	}
	run := Run{Source: Source{Model: "demo", RunID: "r", Forecast: true}, Cases: []Opinion{{TaskID: "one", Scope: tasks[0].scope(), InputSHA256: rows[0].InputHash, Verdict: "NOT_AFFECTED", Reason: "review"}}}
	q, err := Reconcile(rows, p, run, nil)
	if err != nil || q.Summary.States["new"] != 1 || q.Summary.States["no_report"] != 1 {
		t.Fatal(err, q)
	}
	b, err := q.Benchmark(tasks)
	if err != nil || b["go"].Proposal.Missing != 1 || b["go"].Proposal.Observed.Correct != 1 {
		t.Fatal(err, b)
	}
	page, err := json.Marshal(q)
	if err != nil || bytes.Contains(page, []byte("prior </script>")) || bytes.Contains(page, []byte("ground_truth")) {
		t.Fatal("unsafe review")
	}
	a := Selection{"one", q.Rows[0].ReviewHash, Decision{"review", "check"}}
	for _, tc := range []struct{ action, result string }{{"review", "review"}, {"dismiss", "agreed"}, {"priority", "changed"}} {
		a.Action = tc.action
		reviewed, err := Reconcile(rows, p, run, []Selection{a})
		if err != nil || reviewed.Summary.Review[tc.result] != 1 || reviewed.Rows[0].Original != "UNKNOWN" {
			t.Fatal(err, reviewed)
		}
		metrics, err := reviewed.Benchmark(tasks)
		if err != nil {
			t.Fatal(err)
		}
		human := metrics["go"].Human
		if human == nil || human.Missing != 1 || human.Observed.Tasks != 1 || (tc.action == "review") != (human.Observed.Abstain == 1) || metrics["go"].Proposal.Observed.Correct != 1 {
			t.Fatal(human)
		}
	}
	for _, bad := range [][]Selection{{a, a}, {{a.ID, a.Hash, Decision{"review", " "}}}, {{a.ID, a.Hash, Decision{"other", "x"}}}} {
		if _, err = Reconcile(rows, p, run, bad); err == nil {
			t.Fatal("invalid import")
		}
	}
	run.RunID = "other"
	if _, err = Reconcile(rows, p, run, []Selection{a}); err == nil {
		t.Fatal("stale decision")
	}
	run.Cases[0].InputSHA256 = "other"
	if _, err = Reconcile(rows, p, run, nil); err == nil {
		t.Fatal("stale proposal")
	}
	putFile(t, dir, path, strings.Replace(report, "notice", "other", 1))
	if _, _, err = PrepareQueue(tasks, c, dir, nil); err == nil {
		t.Fatal("foreign report")
	}
	putFile(t, dir, path, strings.Replace(report, "a & b", "", 1))
	rows, p, err = PrepareQueue(tasks, c, dir, nil)
	if err != nil || len(p) != 0 || rows[0].state() != "no_material" || rows[0].Original != "UNKNOWN" {
		t.Fatal(err, rows)
	}
}

func TestIndependentDocuments(t *testing.T) {
	tasks := []Task{sampleTask("one")}
	c, err := Delivery(tasks, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	packet := Packet{TaskID: "one", Scope: tasks[0].scope(), Documents: map[string]string{"ticket": "text"}}
	rows, p, err := PrepareQueue(tasks, c, "", []Packet{packet})
	if err != nil {
		t.Fatal(err)
	}
	run := Run{Source: Source{RunID: "r", Model: "demo", Forecast: true}, Cases: []Opinion{{TaskID: "one", Scope: packet.Scope, InputSHA256: rows[0].InputHash, SourceSHA256: packet.sourceHashes(), Sources: []string{"ticket"}, Verdict: "EXPLOITABLE", Reason: "review", Missing: "gap"}}}
	q, err := Reconcile(rows, p, run, nil)
	if err != nil || q.Rows[0].State != "independent" || q.Rows[0].Missing != "gap" {
		t.Fatal(err, q)
	}
	run.Cases[0].Sources = []string{"other"}
	if _, err = Reconcile(rows, p, run, nil); err == nil {
		t.Fatal("unknown citation")
	}
	packet.Scope = "foreign"
	if _, _, err = PrepareQueue(tasks, c, "", []Packet{packet}); err == nil {
		t.Fatal("foreign material")
	}
}
