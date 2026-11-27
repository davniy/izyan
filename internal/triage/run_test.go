package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const leanTestOSV = `{
  "id": "CVE-2024-0001",
  "summary": "vulnlib command injection",
  "details": "The Run function does not escape input.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vulnlib"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/vulnlib", "symbols": ["Run"]}]}
    }
  ],
  "references": [{"type": "WEB", "url": "https://example.test/advisory"}]
}`

// advisoryRewriteTransport sends api.osv.dev requests to the httptest server,
// so Run exercises the real advisory loader without external network.
type advisoryRewriteTransport struct {
	target *url.URL
}

func (t advisoryRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if req.URL.Host == "api.osv.dev" || strings.HasSuffix(req.URL.Host, ".osv.dev") {
		u := *req.URL
		u.Scheme = t.target.Scheme
		u.Host = t.target.Host
		clone.URL = &u
	}
	return http.DefaultTransport.RoundTrip(clone)
}

func leanAdvisoryServer(t *testing.T) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/CVE-2024-0001" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(leanTestOSV))
	}))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, &http.Client{Transport: advisoryRewriteTransport{target: target}}
}

func TestRunWithStubCompleter(t *testing.T) {
	t.Run("exploitable end to end", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		out := filepath.Join(t.TempDir(), "out")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"confirm the installed version"}`},
			{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
				`"summary":"First-party code calls the affected vulnlib.Run.",` +
				`"claims":[` +
				`{"id":"c1","statement":"Run occurs in first-party code",` +
				`"role":"decisive","check":"occurrence","subject":"Run",` +
				`"scope":"first_party","observations":["obs-1"]},` +
				`{"id":"c2","statement":"vulnlib is pinned at an affected version",` +
				`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
				`"want":"v1.0.0","observations":["obs-2"]}` +
				`],"open_questions":["Is the call reachable in production?"]}}`},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, Commit: "cafebabe", OutDir: out},
			Completer: stub,
			HTTP:      client,
			Model:     "test-model",
			CacheDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable {
			t.Fatalf("verdict/category = %s/%s, want EXPLOITABLE/vulnerable", d.Verdict, d.Category)
		}
		if !d.Policy.Accepted {
			t.Fatalf("policy rejected: %+v", d.Policy)
		}
		if len(d.Claims) != 2 {
			t.Fatalf("claims = %d", len(d.Claims))
		}
		for _, c := range d.Claims {
			if c.Status != StatusVerified {
				t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
			}
		}
		if d.Advisory == nil || len(d.Advisory.GoPackages()) != 1 {
			t.Fatalf("advisory = %+v", d.Advisory)
		}
		if d.Case.MainModule != "example.com/product" || d.Case.Vendored {
			t.Fatalf("case facts = %+v", d.Case)
		}
		if d.Usage.LLMCalls != 3 || d.Usage.ToolCalls != 2 {
			t.Fatalf("usage = %+v", d.Usage)
		}
		if d.Model.Requested != "test-model" {
			t.Fatalf("model = %+v", d.Model)
		}
		if len(d.OpenQuestions) != 1 {
			t.Fatalf("open questions = %v", d.OpenQuestions)
		}
		for _, name := range []string{"decision.json", "decision.md", "vex.json"} {
			if _, err := os.Stat(filepath.Join(out, name)); err != nil {
				t.Fatalf("%s missing: %v", name, err)
			}
		}
		raw, err := os.ReadFile(filepath.Join(out, "decision.json"))
		if err != nil {
			t.Fatal(err)
		}
		var reread Decision
		if err := json.Unmarshal(raw, &reread); err != nil {
			t.Fatalf("decision.json: %v", err)
		}
		if reread.Verdict != VerdictExploitable || !reread.Policy.Accepted {
			t.Fatalf("decision.json lost verdict: %+v", reread)
		}
	})

	t.Run("intake error writes unknown decision", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		d, err := Run(context.Background(), Config{
			Case: Case{CVE: "CVE-2024-0001", RepoPath: missing, OutDir: out},
		})
		if err != nil {
			t.Fatalf("Run returned error for intake failure: %v", err)
		}
		if d.Verdict != VerdictUnknown || d.Category != CategoryUncertain {
			t.Fatalf("verdict/category = %s/%s", d.Verdict, d.Category)
		}
		if !strings.Contains(d.Error, "repository path") {
			t.Fatalf("error = %q", d.Error)
		}
		if d.Policy.Accepted {
			t.Fatal("intake failure accepted a policy")
		}
		if _, err := os.Stat(filepath.Join(out, "decision.json")); err != nil {
			t.Fatalf("decision.json missing for intake error: %v", err)
		}
	})

	t.Run("session error writes unknown decision", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		out := filepath.Join(t.TempDir(), "out")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: "not json"}, {Content: "still not json"}, {Content: "never json"}, {Content: "never ever json"},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("Run returned error for session failure: %v", err)
		}
		if d.Verdict != VerdictUnknown || d.Category != CategoryUncertain {
			t.Fatalf("verdict/category = %s/%s", d.Verdict, d.Category)
		}
		if !strings.Contains(d.Error, "after 2 repairs") {
			t.Fatalf("error = %q", d.Error)
		}
		if d.Advisory == nil {
			t.Fatal("advisory missing from failed decision")
		}
		if d.Usage.LLMCalls != 4 {
			t.Fatalf("usage = %+v", d.Usage)
		}
		for _, name := range []string{"decision.json", "decision.md", "vex.json"} {
			if _, err := os.Stat(filepath.Join(out, name)); err != nil {
				t.Fatalf("%s missing for session error: %v", name, err)
			}
		}
	})

	t.Run("rejected negative is unknown", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		out := filepath.Join(t.TempDir(), "out")
		refutedNegative := `{"final":{"category":"code_not_reachable","confidence":"high",` +
			`"summary":"Run is absent from first-party code.",` +
			`"claims":[{"id":"c1","statement":"Run is absent from first-party code",` +
			`"role":"decisive","check":"absence","subject":"Run",` +
			`"scope":"first_party","observations":["obs-1"]}],"open_questions":[]}}`
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: refutedNegative},
			// The evidence repair asks for a reconsideration; the model keeps
			// the refuted answer, and the policy still refuses it.
			{Content: refutedNegative},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if turns := evidenceFeedbackTurns(stub.calls[len(stub.calls)-1]); len(turns) != 1 {
			t.Fatalf("evidence feedback turns = %d, want exactly one", len(turns))
		}
		if d.Verdict != VerdictUnknown {
			t.Fatalf("rejected negative verdict = %s, want UNKNOWN", d.Verdict)
		}
		if d.Category != CategoryCodeNotReachable {
			t.Fatalf("model category was not preserved: %s", d.Category)
		}
		if d.Policy.Accepted || len(d.Policy.Reasons) == 0 {
			t.Fatalf("policy = %+v", d.Policy)
		}
		if len(d.Claims) != 1 || d.Claims[0].Status != StatusRefuted {
			t.Fatalf("claims = %+v, want one refuted claim", d.Claims)
		}
	})

	t.Run("vulnerable without module fact is unknown", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: `{"final":{"category":"vulnerable","confidence":"medium",` +
				`"summary":"The symbol is called but the version was not measured.",` +
				`"claims":[{"id":"c1","statement":"Run occurs in first-party code",` +
				`"role":"decisive","check":"occurrence","subject":"Run",` +
				`"scope":"first_party","observations":["obs-1"]}],"open_questions":[]}}`},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Verdict != VerdictUnknown || d.Policy.Accepted {
			t.Fatalf("verdict/policy = %s/%+v, want UNKNOWN rejection", d.Verdict, d.Policy)
		}
		if !strings.Contains(strings.Join(d.Policy.Reasons, " "), "module_version") {
			t.Fatalf("reasons do not name the missing module fact: %v", d.Policy.Reasons)
		}
	})
}

func TestRunSeedsObservations(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	// Seed ids are an implementation detail; locate the first-party search of
	// the advisory symbol the same way Run builds the seed.
	cache := t.TempDir()
	ctx := context.Background()
	adv, err := LoadAdvisory(ctx, client, "CVE-2024-0001", cache)
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	if _, err := LoadModuleGraph(repo); err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	seed := PreMeasure(ctx, Env{Repo: repo, CacheDir: cache, Sources: &ModuleSources{}, Advisory: adv}, adv, nil)
	runID := ""
	for _, o := range seed {
		if o.Kind == KindSearch && o.Args["subject"] == "Run" && o.Args["scope"] == string(ScopeFirstParty) {
			runID = o.ID
			break
		}
	}
	if runID == "" {
		t.Fatalf("seed has no first-party search of Run: %+v", seed)
	}
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: fmt.Sprintf(`{"final":{"category":"vulnerable","confidence":"high",`+
			`"summary":"The pre-measured module and call-site facts settle the case.",`+
			`"claims":[`+
			`{"id":"c1","statement":"first-party code calls vulnlib.Run",`+
			`"role":"decisive","check":"occurrence","subject":"Run",`+
			`"scope":"first_party","observations":[%q]},`+
			`{"id":"c2","statement":"vulnlib is pinned at an affected version",`+
			`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",`+
			`"want":"v1.0.0","observations":["pre-1"]}`+
			`],"open_questions":[]}}`, runID)},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want EXPLOITABLE", d.Verdict, d.Category, d.Policy)
	}
	if len(d.Claims) != 2 {
		t.Fatalf("claims = %d", len(d.Claims))
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
	if d.Usage.ToolCalls != 0 || d.Usage.LLMCalls != 1 {
		t.Fatalf("usage = %+v, want only the final model call", d.Usage)
	}
	prompt := lastUserMessage(t, stub.calls[0])
	for _, want := range []string{
		"## Pre-measured observations",
		"pre-1 | modules |",
		`{"path":"example.com/vulnlib"}`,
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("user prompt missing %q:\n%s", want, prompt)
		}
	}
}

// evidenceFeedbackTurns returns the evidence-repair user turns in one model
// call's transcript. Every later call repeats the transcript, so the last call
// shows all feedback turns the run sent.
func evidenceFeedbackTurns(call triageScriptCall) []string {
	var out []string
	for _, m := range call.Messages {
		if m.Role == "user" && strings.Contains(m.Content, `"evidence_feedback"`) {
			out = append(out, m.Content)
		}
	}
	return out
}

// singleEvidenceFeedback asserts exactly one repair turn was sent and decodes
// it, checking the instruction names both ways out.
func singleEvidenceFeedback(t *testing.T, stub *scriptedTriageCompleter) evidenceFeedbackEnvelope {
	t.Helper()
	if len(stub.calls) == 0 {
		t.Fatal("completer was never called")
	}
	turns := evidenceFeedbackTurns(stub.calls[len(stub.calls)-1])
	if len(turns) != 1 {
		t.Fatalf("evidence feedback turns = %d, want exactly one", len(turns))
	}
	var envelope evidenceFeedbackEnvelope
	if err := json.Unmarshal([]byte(turns[0]), &envelope); err != nil {
		t.Fatalf("evidence feedback is not JSON: %v\n%s", err, turns[0])
	}
	for _, want := range []string{
		"re-ran your decisive claims",
		"drop the claim",
		"complete corrected final answer",
	} {
		if !strings.Contains(envelope.Instruction, want) {
			t.Fatalf("evidence instruction missing %q: %s", want, envelope.Instruction)
		}
	}
	return envelope
}

func TestRunEvidenceRepairRecoversDecision(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	firstFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"Run is called and the version is affected.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
		`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
		`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":[]}` +
		`],"open_questions":[]}}`
	secondFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"Both facts re-measured against the snapshot.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]},` +
		`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
		`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-3"]}` +
		`],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		// The decisive claim cited a search for a different subject.
		{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"look around"}`},
		{Content: firstFinal},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"re-measure the claim"}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"re-measure the version"}`},
		{Content: secondFinal},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want EXPLOITABLE", d.Verdict, d.Category, d.Policy)
	}
	if len(d.Claims) != 2 {
		t.Fatalf("claims = %d, want the corrected answer's two claims", len(d.Claims))
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED after repair", c.ID, c.Status, c.Reason)
		}
	}
	if d.Usage.LLMCalls != 5 || d.Usage.ToolCalls != 3 {
		t.Fatalf("usage = %+v, want 5 model calls and 3 tool calls", d.Usage)
	}
	// The first continuation call must follow the first final with feedback.
	if got := lastUserMessage(t, stub.calls[2]); !strings.Contains(got, `"evidence_feedback"`) {
		t.Fatalf("continuation was not started by evidence feedback: %s", got)
	}
	envelope := singleEvidenceFeedback(t, stub)
	if len(envelope.EvidenceFeedback) != 2 {
		t.Fatalf("feedback items = %+v, want the two unverified decisive claims", envelope.EvidenceFeedback)
	}
	byID := map[string]evidenceFeedbackItem{}
	for _, item := range envelope.EvidenceFeedback {
		byID[item.ID] = item
	}
	c1, ok := byID["c1"]
	if !ok {
		t.Fatalf("feedback does not name c1: %+v", envelope.EvidenceFeedback)
	}
	if c1.Status != StatusUnverified || c1.Check != CheckOccurrence ||
		c1.Subject != "Run" || c1.Scope != ScopeFirstParty {
		t.Fatalf("c1 feedback = %+v, want the claim's check, subject and scope", c1)
	}
	if !strings.Contains(c1.Reason, "no cited observation supports this check") {
		t.Fatalf("c1 feedback reason = %q", c1.Reason)
	}
	c2, ok := byID["c2"]
	if !ok {
		t.Fatalf("feedback does not name c2: %+v", envelope.EvidenceFeedback)
	}
	if c2.Status != StatusUnverified || c2.Check != CheckModuleVersion ||
		c2.Subject != "example.com/vulnlib" || c2.Scope != "" {
		t.Fatalf("c2 feedback = %+v, want the module path and no scope", c2)
	}
}

func TestRunEvidenceRepairRefutedReconsidersCategory(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	firstFinal := `{"final":{"category":"code_not_reachable","confidence":"high",` +
		`"summary":"Run is absent from first-party code.",` +
		`"claims":[{"id":"c1","statement":"Run is absent from first-party code","role":"decisive",` +
		`"check":"absence","subject":"Run","scope":"first_party","observations":["obs-1"]}],` +
		`"open_questions":[]}}`
	secondFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"The snapshot refuted the absence; the call is present and the version is affected.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
		`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
		`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
		`],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"prove the absence"}`},
		{Content: firstFinal},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
		{Content: secondFinal},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	envelope := singleEvidenceFeedback(t, stub)
	if len(envelope.EvidenceFeedback) != 1 {
		t.Fatalf("feedback items = %+v, want the one refuted claim", envelope.EvidenceFeedback)
	}
	item := envelope.EvidenceFeedback[0]
	if item.ID != "c1" || item.Status != StatusRefuted || item.Check != CheckAbsence ||
		item.Subject != "Run" || item.Scope != ScopeFirstParty {
		t.Fatalf("refuted feedback = %+v, want a REFUTED absence of Run in first_party", item)
	}
	if item.Reason == "" {
		t.Fatal("refuted feedback does not carry the runtime's reason")
	}
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want EXPLOITABLE after reconsidering",
			d.Verdict, d.Category, d.Policy)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
	if d.Usage.LLMCalls != 4 || d.Usage.ToolCalls != 2 {
		t.Fatalf("usage = %+v, want 4 model calls and 2 tool calls", d.Usage)
	}
}

func TestRunEvidenceRepairFailureKeepsFirstAnswer(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	firstFinal := `{"final":{"category":"vulnerable","confidence":"medium",` +
		`"summary":"Run is called in first-party code.",` +
		`"claims":[{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]}],` +
		`"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"look around"}`},
		{Content: firstFinal},
		// The repair turn has no scripted reply: the continuation fails.
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(d.Error, "evidence repair failed") {
		t.Fatalf("error = %q, want the evidence repair failure", d.Error)
	}
	if !strings.Contains(d.Error, "script exhausted") {
		t.Fatalf("error = %q, want the continuation's cause", d.Error)
	}
	if d.Verdict != VerdictUnknown {
		t.Fatalf("verdict = %s, want the first answer's rejected policy outcome", d.Verdict)
	}
	if d.Category != CategoryVulnerable || d.Confidence != "medium" ||
		d.Summary != "Run is called in first-party code." {
		t.Fatalf("first answer lost: category=%q confidence=%q summary=%q",
			d.Category, d.Confidence, d.Summary)
	}
	if d.Policy.Accepted {
		t.Fatalf("policy = %+v, want the first answer still rejected", d.Policy)
	}
	if got := strings.Join(d.Policy.Reasons, " "); !strings.Contains(got, "decisive claims unverified: c1") {
		t.Fatalf("reasons = %v, want the first answer's unverified claim", d.Policy.Reasons)
	}
	if len(d.Claims) != 1 || d.Claims[0].Status != StatusUnverified {
		t.Fatalf("claims = %+v, want the first answer's unverified claim", d.Claims)
	}
	if !strings.Contains(d.Claims[0].Reason, "no cited observation supports this check") {
		t.Fatalf("claim reason = %q", d.Claims[0].Reason)
	}
	if d.Usage.LLMCalls != 2 || d.Usage.ToolCalls != 1 {
		t.Fatalf("usage = %+v, want only the first answer's calls counted", d.Usage)
	}
}

func TestRunRejectsEmptyCVE(t *testing.T) {
	d, err := Run(context.Background(), Config{Case: Case{RepoPath: leanTriageFixtureRepo(t)}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown || !strings.Contains(d.Error, "CVE is required") {
		t.Fatalf("decision = %+v", d)
	}
}

func TestRunResolvesSymlinkedRoot(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	link := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	root, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if root == link {
		t.Fatalf("fixture did not produce a symlinked path: %q", root)
	}
	_, client := leanAdvisoryServer(t)
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code calls the affected vulnlib.Run.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code",` +
			`"role":"decisive","check":"occurrence","subject":"Run",` +
			`"scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version",` +
			`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
			`"want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: link, Commit: "cafebabe"},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Case.RepoPath != link {
		t.Fatalf("decision repo path = %q, want the caller's path %q", d.Case.RepoPath, link)
	}
	if d.Case.MainModule != "example.com/product" {
		t.Fatalf("main module = %q, want the graph of the resolved snapshot", d.Case.MainModule)
	}
	prompt := lastUserMessage(t, stub.calls[0])
	if !strings.Contains(prompt, "Repository: "+root+"\n") {
		t.Fatalf("session did not see the resolved root %q:\n%s", root, prompt)
	}
	if strings.Contains(prompt, "Repository: "+link+"\n") {
		t.Fatalf("session saw the symlink path instead of its root:\n%s", prompt)
	}
	if d.Verdict != VerdictExploitable || !d.Policy.Accepted {
		t.Fatalf("verdict/policy = %s/%+v, want EXPLOITABLE", d.Verdict, d.Policy)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
}

// deadlineCompleter answers with a final turn only after the run's deadline
// has passed: the session succeeds, the verdict must not.
type deadlineCompleter struct {
	content string
}

func (c *deadlineCompleter) Complete(ctx context.Context, _ string, _ []Message) (Reply, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if wait := time.Until(deadline) + 10*time.Millisecond; wait > 0 {
			time.Sleep(wait)
		}
	}
	return Reply{Content: c.content}, nil
}

func TestRunDeadlineExceededIsUnknown(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	cacheDir := t.TempDir()
	if _, err := LoadAdvisory(context.Background(), client, "CVE-2024-0001", cacheDir); err != nil {
		t.Fatalf("seed advisory cache: %v", err)
	}
	// Warm the process-wide module-cache lookup so the short case deadline is
	// spent on the session, not on `go env`.
	_ = GoModCache()
	out := filepath.Join(t.TempDir(), "out")
	completer := &deadlineCompleter{content: `{"final":{"category":"vulnerable","confidence":"low",` +
		`"summary":"late answer after the deadline",` +
		`"claims":[{"id":"c1","statement":"Run occurs in first-party code",` +
		`"role":"decisive","check":"occurrence","subject":"Run","scope":"first_party"}],` +
		`"open_questions":[]}}`}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
		Completer: completer,
		HTTP:      client,
		CacheDir:  cacheDir,
		Timeout:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown {
		t.Fatalf("verdict = %s, want UNKNOWN after the deadline", d.Verdict)
	}
	if d.Error != "deadline exceeded" {
		t.Fatalf("error = %q, want \"deadline exceeded\"", d.Error)
	}
	if len(d.Claims) != 1 {
		t.Fatalf("claims = %d, want the session's claim kept", len(d.Claims))
	}
	if d.Confidence != "low" || d.Category != CategoryVulnerable {
		t.Fatalf("session facts lost: confidence=%q category=%q", d.Confidence, d.Category)
	}
	var stored Decision
	raw, err := os.ReadFile(filepath.Join(out, "decision.json"))
	if err != nil {
		t.Fatalf("decision.json: %v", err)
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("decision.json decode: %v", err)
	}
	if stored.Verdict != VerdictUnknown || stored.Error != "deadline exceeded" {
		t.Fatalf("decision.json = %+v", stored)
	}
}

func TestRunReturnsReportWriteError(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	out := filepath.Join(blocker, "out")
	missing := filepath.Join(t.TempDir(), "no-snapshot")
	d, err := Run(context.Background(), Config{
		Case: Case{CVE: "CVE-2024-0001", RepoPath: missing, OutDir: out},
	})
	if err == nil {
		t.Fatal("Run swallowed the report write error")
	}
	if !strings.Contains(err.Error(), "report directory") {
		t.Fatalf("error = %v, want the report write error", err)
	}
	if d == nil || d.Verdict != VerdictUnknown || d.Category != CategoryUncertain {
		t.Fatalf("decision = %+v", d)
	}
	if !strings.Contains(d.Error, "repository path") {
		t.Fatalf("decision error = %q", d.Error)
	}
}
