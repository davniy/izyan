package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/opinions"
)

func TestVEXProjection(t *testing.T) {
	tasks := []opinions.Task{{ID: "a", Truth: "exploitable", Category: "vulnerable"}, {ID: "b", Truth: "not_exploitable", Category: "code_not_present"}}
	a := vexRecord{ID: "a", Prediction: "uncertain", Predicted: "not_exploitable", Status: "ok"}
	b := a
	b.ID = "b"
	r, err := scoreVEX(tasks, []vexRecord{a, b}, true)
	if err != nil || r.Binary["fn"] != 1 || r.Binary["tn"] != 1 || r.Strict.Abstain != 2 || r.Strict.FalseSafe != 0 || r.Saved != nil {
		t.Fatal(err, r)
	}
	for _, rows := range [][]vexRecord{{a}, {a, a}, {a, {ID: "other"}}, {{ID: "a", Status: "ok", Prediction: "unknown"}, b}, {{ID: "a", Status: "ok", Prediction: "uncertain", Predicted: "exploitable"}, b}} {
		if _, err = scoreVEX(tasks, rows, true); err == nil {
			t.Fatal(rows)
		}
	}
	a = vexRecord{ID: "a", Category: "vulnerable", Verdict: "UNKNOWN"}
	b = vexRecord{ID: "b", Category: "code_not_present", Verdict: "NOT_AFFECTED"}
	r, err = scoreVEX(tasks, []vexRecord{b, a}, false)
	if err != nil || r.Strict.Correct != 2 || r.Saved.Correct != 1 || *r.Differences != 1 || r.Exact != 2 {
		t.Fatal(err, r)
	}
	a.Error = "failed"
	r, err = scoreVEX(tasks, []vexRecord{a, b}, false)
	if err != nil || r.Strict.Failed != 1 || r.Saved.Failed != 1 || r.Binary["failed"] != 1 || r.Saved.Accuracy != 0.5 {
		t.Fatal(err, r)
	}
}

func TestQueueCLI(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "input")
	if err := os.WriteFile(input, []byte(strings.Replace(publicExample, "secret-label", "not_exploitable", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	command := func(sub, dir string, args ...string) error {
		out.Reset()
		return runOpinions(append([]string{sub, "--input", input, "--out", filepath.Join(root, dir)}, args...), &out)
	}
	if err := command("delivery", "supply"); err != nil || !strings.Contains(out.String(), `"missing_build":1`) {
		t.Fatal(err, out.String())
	}
	docs := []opinions.Document{{TaskID: "one", Scope: "https://github.com/example/demo@0123456789012345678901234567890123456789 CVE-2000-0000", Source: "ticket", Text: "record"}}
	packets, err := opinions.Assemble(docs)
	if err != nil {
		t.Fatal(err)
	}
	run, err := opinions.Collect(t.Context(), opinions.Source{Model: "demo", RunID: "one", Forecast: true}, packets, 1, func(_ context.Context, _, _ string) (string, string, error) {
		return `{"verdict":"NOT_AFFECTED","reason":"review","sources":["ticket"],"missing_information":"gap"}`, "stop", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	d := reviewDir(root)
	if err = d.save("run", run); err != nil {
		t.Fatal(err)
	}
	if err = d.save("docs", docs); err != nil {
		t.Fatal(err)
	}
	args := []string{"--documents", filepath.Join(root, "docs"), "--run", filepath.Join(root, "run")}
	if err = command("queue", "review", args...); err != nil {
		t.Fatal(err)
	}
	if err = command("queue", "review", args...); err == nil {
		t.Fatal("overwritten results")
	}
	var q opinions.Queue
	if err = readOpinionJSON(filepath.Join(root, "review", "queue.json"), &q); err != nil || q.Rows[0].State != "independent" {
		t.Fatal(err, q)
	}
	a := opinions.Selection{ID: "one", Hash: q.Rows[0].ReviewHash, Decision: opinions.Decision{Action: "dismiss", Note: "checked"}}
	if err = d.save("actions", []opinions.Selection{a}); err != nil {
		t.Fatal(err)
	}
	if err = command("queue", "decided", "--run", filepath.Join(root, "run"), "--packets", filepath.Join(root, "review", "packets.json"), "--decisions", filepath.Join(root, "actions")); err != nil || !strings.Contains(out.String(), `"agreed":1`) {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err = runOpinions([]string{"score", "--input", input, "--run", filepath.Join(root, "run")}, &out); err != nil {
		t.Fatal(err)
	}
	var score opinions.Score
	if err = json.Unmarshal(out.Bytes(), &score); err != nil || score.Correct != 1 {
		t.Fatal(err, score)
	}
}
