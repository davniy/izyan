package opinions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFactsOriginsAndScope(t *testing.T) {
	tasks := []Task{sampleTask("a"), sampleTask("b")}
	dir := t.TempDir()
	input := fmt.Sprintf(`{"task_id":"a","scope":%q,"build":{"module":"app","components":[{"name":"example","version":"1"}]},"deployment":{"profile":"worker"},"checks":[{"name":"module_count","subject":"snapshot","count":0}]}`, tasks[0].scope())
	src := RecordedFacts{Path: putFile(t, dir, "input", input)}
	docs, packets, err := PrepareFacts(tasks, ticketsWithNotice(tasks), src)
	if err != nil || len(packets) != 2 || len(docs) != 7 {
		t.Fatal(err, packets)
	}
	first := packets[0]
	if first.Origins["checks"].Basis != "recorded" || !strings.Contains(first.Documents["checks"], `"count":0`) || len(packets[1].Documents) != 2 {
		t.Fatal(packets)
	}
	raw, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []Document
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	replay, err := Assemble(decoded)
	if err != nil {
		t.Fatal(err)
	}
	_, a := first.encode()
	_, b := replay[0].encode()
	if a != b {
		t.Fatal("different input hash")
	}
	run, err := Collect(context.Background(), Source{RunID: "demo", Model: "demo", Forecast: true}, packets, 1, func(_ context.Context, _, _ string) (string, string, error) {
		return `{"verdict":"UNKNOWN","reason":"gap","sources":["ticket"]}`, "stop", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Review(run, docs); err != nil {
		t.Fatal(err)
	}
	decoded[0].Origin.Basis = "changed"
	if _, err = Review(run, decoded); err == nil {
		t.Fatal("stale provenance accepted")
	}
	if _, _, err = PrepareFacts(tasks, TicketDocuments(tasks), src, src); err == nil {
		t.Fatal("duplicate facts accepted")
	}
	src.Filter = true
	if _, p, err := PrepareFacts(tasks[1:], TicketDocuments(tasks[1:]), src); err != nil || len(p[0].Documents) != 1 {
		t.Fatal(err, p)
	}
	src.Filter = false
	for _, bad := range []string{"", input + "\n" + input,
		strings.Replace(input, "app", "NOT_AFFECTED", 1),
		strings.Replace(input, "example@", "wrong@", 1),
		strings.Replace(input, `"a"`, `"unknown"`, 1),
		strings.Replace(input, `"count":0`, `"count":-1`, 1),
		strings.Replace(input, `"count":0`, `"verdict":"prior"`, 1),
		strings.Replace(input, `"module":"app"`, `"go_directive":"go1.24"`, 1),
		strings.Replace(input, `"module"`, `"ground_truth"`, 1)} {
		putFile(t, dir, "input", bad)
		if _, _, err := PrepareFacts(tasks, TicketDocuments(tasks), src); err == nil {
			t.Fatal("invalid input accepted", bad)
		}
	}
}

func TestAdvisoryAndTicketProjection(t *testing.T) {
	raw := `{"id":"one","vulnerability":"notice","product":"app","summary":"prior NOT_AFFECTED","description":"component affected by change","rationale":"private","verdict":"private"}`
	tasks, docs, err := TrackerDocuments(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	data := `{"id":"notice","summary":"public","details":"details","affected":[{"package":{"name":"lib","ecosystem":"Go"},"extra":"private"}],"references":["private"],"verdict":"private"}`
	putFile(t, dir, "notice.json", data)
	_, p, err := PrepareFacts(tasks, docs, AdvisoryDirectory(dir))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := p[0].encode()
	if strings.Contains(body, "private") || strings.Contains(body, "NOT_AFFECTED") || !strings.Contains(body, "component affected by change") || p[0].Origins["notice"].Provider != "osv" || !strings.Contains(p[0].Documents["notice_metadata"], "Go lib") {
		t.Fatal(body)
	}
	for _, bad := range []string{"{}", strings.Replace(data, "notice", "another", 1), strings.Replace(data, `"summary"`, `"withdrawn":"date","summary"`, 1)} {
		putFile(t, dir, "notice.json", bad)
		if _, _, err := PrepareFacts(tasks, docs, AdvisoryDirectory(dir)); err == nil {
			t.Fatal("bad advisory accepted")
		}
	}
}
