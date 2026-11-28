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
	"sync"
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
	seed, _ := PreMeasure(ctx, Env{Repo: repo, CacheDir: cache, Sources: &ModuleSources{}, Advisory: adv}, adv, GovulncheckConfig{}, nil)
	runID := ""
	modulesID := ""
	for _, o := range seed {
		if o.Kind == KindModules && modulesID == "" {
			modulesID = o.ID
		}
		if o.Kind == KindSearch && o.Args["subject"] == "Run" && o.Args["scope"] == string(ScopeFirstParty) {
			runID = o.ID
		}
	}
	if runID == "" {
		t.Fatalf("seed has no first-party search of Run: %+v", seed)
	}
	if modulesID == "" {
		t.Fatalf("seed has no modules observation: %+v", seed)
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
			`"want":"v1.0.0","observations":[%q]}`+
			`],"open_questions":[]}}`, runID, modulesID)},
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
		modulesID + " | modules |",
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
	// The first answer stays published; the failed continuation is a warning,
	// not a run error, so the case still counts as an abstention.
	if !strings.Contains(d.Warning, "evidence repair failed") || d.Error != "" {
		t.Fatalf("warning/error = %q/%q, want the evidence repair failure as a warning", d.Warning, d.Error)
	}
	if !strings.Contains(d.Warning, "script exhausted") {
		t.Fatalf("warning = %q, want the continuation's cause", d.Warning)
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

// leanAdvisoryServerFor serves one OSV record at its own id and rewrites
// api.osv.dev requests to the test server.
func leanAdvisoryServerFor(t *testing.T, id, body string) *http.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/"+id {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: advisoryRewriteTransport{target: target}}
}

// transitiveFixtureRepo writes a vendored product: first-party code imports
// github.com/third/tool, whose source imports the advisory package
// github.com/moby/spdystream.
func transitiveFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	github.com/moby/spdystream v0.2.0
	github.com/third/tool v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# github.com/moby/spdystream v0.2.0
## explicit; go 1.22
github.com/moby/spdystream
# github.com/third/tool v1.0.0
## explicit; go 1.22
github.com/third/tool
`)
	writeLeanTriageFile(t, repo, "vendor/github.com/moby/spdystream/stream.go", `package spdystream

func NewStream() {}
`)
	writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/tool.go", `package tool

import "github.com/moby/spdystream"

func Use() {
	spdystream.NewStream()
}
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "github.com/third/tool"

var _ = tool.Use
`)
	return repo
}

const transitiveTestOSV = `{
  "id": "CVE-2024-0002",
  "summary": "spdystream vulnerability",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "github.com/moby/spdystream"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "github.com/moby/spdystream", "symbols": ["NewStream"]}]}
    }
  ]
}`

func TestRunSynthesizesTransitiveClaim(t *testing.T) {
	repo := transitiveFixtureRepo(t)
	client := leanAdvisoryServerFor(t, "CVE-2024-0002", transitiveTestOSV)
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"github.com/third/tool","scope":"first_party"},"why":"find the dependency import"}`},
		{Content: `{"tool":"modules","args":{"path":"github.com/moby/spdystream"},"why":"measure the affected version"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code uses a vendored dependency that imports spdystream.",` +
			`"claims":[` +
			`{"id":"c1","statement":"first-party code imports the vendored third-party tool",` +
			`"role":"decisive","check":"occurrence","subject":"github.com/third/tool",` +
			`"scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"spdystream is pinned at an affected version",` +
			`"role":"decisive","check":"module_version","subject":"github.com/moby/spdystream",` +
			`"want":"v0.2.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0002", RepoPath: repo},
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
	var synth *Claim
	for i := range d.Claims {
		if d.Claims[i].ID == "c1-transitive" {
			synth = &d.Claims[i]
		}
	}
	if synth == nil {
		t.Fatalf("synthesized transitive claim missing from %+v", d.Claims)
	}
	if synth.Check != CheckTransitiveImport || synth.Subject != "github.com/third/tool" ||
		synth.Scope != ScopeVendor || synth.Status != StatusVerified {
		t.Fatalf("synthesized claim = %+v", synth)
	}
	if len(synth.Observations) != 1 || synth.Observations[0] != "obs-1" {
		t.Fatalf("synthesized claim observations = %v, want the occurrence's citation", synth.Observations)
	}
}

func TestRunCommitContinuation(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	uncertain := `{"final":{"category":"uncertain","confidence":"low",` +
		`"summary":"The run function looks dangerous but I did not commit to a category.",` +
		`"claims":[],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: uncertain},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"measure the call site"}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"Run is called and the version is affected.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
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
	if d.Verdict != VerdictExploitable || !d.Policy.Accepted {
		t.Fatalf("verdict/policy = %s/%+v, want EXPLOITABLE after the commit turn", d.Verdict, d.Policy)
	}
	turns := commitTurns(stub.calls[1])
	if len(turns) != 1 {
		t.Fatalf("commit turns = %d, want exactly one", len(turns))
	}
	for _, want := range []string{`"commit"`, "code_not_present", "code_not_reachable", "keep uncertain", "complete final answer"} {
		if !strings.Contains(turns[0], want) {
			t.Fatalf("commit turn missing %q: %s", want, turns[0])
		}
	}
	if d.Usage.LLMCalls != 4 || d.Usage.ToolCalls != 2 {
		t.Fatalf("usage = %+v, want 4 model calls and 2 tool calls", d.Usage)
	}
}

// commitTurns returns the commit-continuation user turns in one call.
func commitTurns(call triageScriptCall) []string {
	var out []string
	for _, m := range call.Messages {
		if m.Role == "user" && strings.Contains(m.Content, `{"commit":`) {
			out = append(out, m.Content)
		}
	}
	return out
}

func TestRunFallbackDecides(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	out := filepath.Join(t.TempDir(), "out")
	uncertain := `{"final":{"category":"uncertain","confidence":"low",` +
		`"summary":"I could not settle the reachability question.",` +
		`"claims":[],"open_questions":[]}}`
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: uncertain},
		{Content: uncertain},
	}}
	fallback := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"confirm the version"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code calls the affected vulnlib.Run.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
		Completer: primary,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Fallbacks: []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want the fallback's EXPLOITABLE", d.Verdict, d.Category, d.Policy)
	}
	if !strings.HasPrefix(d.Summary, "[fallback fallback-model] ") {
		t.Fatalf("summary = %q, want the fallback prefix", d.Summary)
	}
	if d.Model.Requested != "fallback-model" {
		t.Fatalf("decision model = %+v, want the fallback model", d.Model)
	}
	if len(d.Fallbacks) != 1 {
		t.Fatalf("fallback results = %d, want 1", len(d.Fallbacks))
	}
	fb := d.Fallbacks[0]
	if !fb.Accepted || fb.Category != CategoryVulnerable || fb.Verdict != VerdictExploitable {
		t.Fatalf("fallback result = %+v", fb)
	}
	if fb.Model.Requested != "fallback-model" {
		t.Fatalf("fallback model = %+v", fb.Model)
	}
	if fb.Usage.LLMCalls != 3 || fb.Usage.ToolCalls != 2 {
		t.Fatalf("fallback usage = %+v", fb.Usage)
	}
	if d.Usage.LLMCalls != 5 || d.Usage.ToolCalls != 2 {
		t.Fatalf("decision usage = %+v, want both investigators counted", d.Usage)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("fallback claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
	name := fallbackTranscriptFileName(0, "fallback-model")
	if _, err := os.Stat(filepath.Join(out, name)); err != nil {
		t.Fatalf("%s missing: %v", name, err)
	}
	raw, err := os.ReadFile(filepath.Join(out, decisionJSONName))
	if err != nil {
		t.Fatal(err)
	}
	var stored Decision
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("decision.json: %v", err)
	}
	if len(stored.Fallbacks) != 1 || !stored.Fallbacks[0].Accepted {
		t.Fatalf("decision.json lost the fallback result: %+v", stored.Fallbacks)
	}
}

func TestRunFallbackSkippedWhenPrimaryDecides(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code calls the affected vulnlib.Run.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}}
	fallback := &scriptedTriageCompleter{}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: primary,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Fallbacks: []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictExploitable {
		t.Fatalf("verdict = %s, want the primary's EXPLOITABLE", d.Verdict)
	}
	if len(d.Fallbacks) != 0 {
		t.Fatalf("fallback ran although the primary decided: %+v", d.Fallbacks)
	}
	if len(fallback.calls) != 0 {
		t.Fatalf("fallback completer called %d times", len(fallback.calls))
	}
	if d.Model.Requested != "" {
		t.Fatalf("decision model = %+v, want the primary's model", d.Model)
	}
}

func TestRunFallbackNoTimeLeft(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	uncertain := `{"final":{"category":"uncertain","confidence":"low",` +
		`"summary":"Not enough evidence yet.",` +
		`"claims":[],"open_questions":[]}}`
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: uncertain},
		{Content: uncertain},
	}}
	fallback := &scriptedTriageCompleter{}
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: primary,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Timeout:   55 * time.Second, // under the fallback's 60s minimum
		Fallbacks: []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown {
		t.Fatalf("verdict = %s, want UNKNOWN", d.Verdict)
	}
	if len(d.Fallbacks) != 1 {
		t.Fatalf("fallback results = %d, want the skip recorded", len(d.Fallbacks))
	}
	if d.Fallbacks[0].Error != "no time left" {
		t.Fatalf("fallback error = %q, want \"no time left\"", d.Fallbacks[0].Error)
	}
	if d.Fallbacks[0].Accepted {
		t.Fatalf("fallback = %+v, want not accepted", d.Fallbacks[0])
	}
	if len(fallback.calls) != 0 {
		t.Fatalf("fallback completer called %d times without time left", len(fallback.calls))
	}
}

// fallbackUncertainFinal abstains without claims. The session's commit
// continuation asks once more, so an abstaining stub repeats this reply.
const fallbackUncertainFinal = `{"final":{"category":"uncertain","confidence":"low",` +
	`"summary":"I could not settle the reachability question.",` +
	`"claims":[],"open_questions":[]}}`

// fallbackVulnerableReplies measures a present advisory module and a
// first-party occurrence, the evidence the vulnerable policy form needs.
func fallbackVulnerableReplies() []Reply {
	return []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"confirm the version"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code calls the affected vulnlib.Run.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}
}

// fallbackRequiresConfigurationReplies quotes a first-party gate and measures
// the vulnerable call site, a different accepted category.
func fallbackRequiresConfigurationReplies() []Reply {
	return []Reply{
		{Content: `{"tool":"read","args":{"path":"main.go","start":1,"end":20},"why":"quote the gate"}`},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
		{Content: `{"final":{"category":"requires_configuration","confidence":"high",` +
			`"summary":"The call site is gated by first-party configuration.",` +
			`"claims":[` +
			`{"id":"c1","statement":"main.go states the gate","role":"decisive",` +
			`"check":"quote","subject":"main.go","quote":"func ServeAgent","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}
}

// barrierCompleter holds each investigator's first model call until both have
// arrived, so a serial fallback path fails the test instead of passing by
// accident.
type barrierCompleter struct {
	inner   *scriptedTriageCompleter
	arrive  chan<- struct{}
	release <-chan struct{}
	once    sync.Once
}

func (c *barrierCompleter) Complete(ctx context.Context, system string, messages []Message) (Reply, error) {
	c.once.Do(func() {
		c.arrive <- struct{}{}
		select {
		case <-c.release:
		case <-time.After(5 * time.Second):
		}
	})
	return c.inner.Complete(ctx, system, messages)
}

func TestRunFallbacksParallelFirstAccepted(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	out := filepath.Join(t.TempDir(), "out")
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
	}}
	abstain := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
	}}
	decide := &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}

	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	parallel := make(chan struct{})
	go func() {
		<-arrived
		<-arrived
		close(parallel)
		close(release)
	}()

	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
		Completer: primary,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Fallbacks: []FallbackSpec{
			{Model: "fallback-a", Completer: &barrierCompleter{inner: abstain, arrive: arrived, release: release}},
			{Model: "fallback-b", Completer: &barrierCompleter{inner: decide, arrive: arrived, release: release}},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	select {
	case <-parallel:
	default:
		t.Fatal("fallback investigators did not run concurrently")
	}
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want the second fallback's EXPLOITABLE", d.Verdict, d.Category, d.Policy)
	}
	if !strings.HasPrefix(d.Summary, "[fallback fallback-b] ") {
		t.Fatalf("summary = %q, want the deciding fallback's prefix", d.Summary)
	}
	if d.Model.Requested != "fallback-b" {
		t.Fatalf("decision model = %+v, want the deciding fallback", d.Model)
	}
	if len(d.Fallbacks) != 2 {
		t.Fatalf("fallback results = %d, want 2", len(d.Fallbacks))
	}
	if d.Fallbacks[0].Model.Requested != "fallback-a" || d.Fallbacks[0].Accepted {
		t.Fatalf("fallback[0] = %+v, want the abstaining investigator first", d.Fallbacks[0])
	}
	if d.Fallbacks[1].Model.Requested != "fallback-b" || !d.Fallbacks[1].Accepted || d.Fallbacks[1].Verdict != VerdictExploitable {
		t.Fatalf("fallback[1] = %+v, want the accepting investigator", d.Fallbacks[1])
	}
	if d.Usage.LLMCalls != 7 || d.Usage.ToolCalls != 2 {
		t.Fatalf("usage = %+v, want every investigator counted", d.Usage)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
	for i, model := range []string{"fallback-a", "fallback-b"} {
		name := fallbackTranscriptFileName(i, model)
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
	}
}

func TestRunFallbacksOrderMatters(t *testing.T) {
	run := func(t *testing.T, specs []FallbackSpec) *Decision {
		t.Helper()
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		primary := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer: primary,
			HTTP:      client,
			CacheDir:  t.TempDir(),
			Fallbacks: specs,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(d.Fallbacks) != 2 || !d.Fallbacks[0].Accepted || !d.Fallbacks[1].Accepted {
			t.Fatalf("fallback results = %+v, want both accepted", d.Fallbacks)
		}
		return d
	}

	t.Run("vulnerable listed first", func(t *testing.T) {
		d := run(t, []FallbackSpec{
			{Model: "vulnerable-model", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
			{Model: "gated-model", Completer: &scriptedTriageCompleter{replies: fallbackRequiresConfigurationReplies()}},
		})
		if d.Category != CategoryVulnerable || d.Verdict != VerdictExploitable {
			t.Fatalf("decision = %s/%s, want the first-listed vulnerable answer", d.Verdict, d.Category)
		}
		if !strings.HasPrefix(d.Summary, "[fallback vulnerable-model] ") {
			t.Fatalf("summary = %q, want the first-listed model", d.Summary)
		}
	})

	t.Run("requires_configuration listed first", func(t *testing.T) {
		d := run(t, []FallbackSpec{
			{Model: "gated-model", Completer: &scriptedTriageCompleter{replies: fallbackRequiresConfigurationReplies()}},
			{Model: "vulnerable-model", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
		})
		if d.Category != CategoryRequiresConfiguration || d.Verdict != VerdictNotAffected {
			t.Fatalf("decision = %s/%s, want the first-listed gated answer", d.Verdict, d.Category)
		}
		if !strings.HasPrefix(d.Summary, "[fallback gated-model] ") {
			t.Fatalf("summary = %q, want the first-listed model", d.Summary)
		}
	})
}

func TestRunFallbacksNoneAccepted(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
	}}
	abstain := func() *scriptedTriageCompleter {
		return &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
	}
	first, second := abstain(), abstain()
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: primary,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Fallbacks: []FallbackSpec{
			{Model: "fallback-a", Completer: first},
			{Model: "fallback-b", Completer: second},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown || d.Category != CategoryUncertain {
		t.Fatalf("decision = %s/%s, want the primary's UNKNOWN kept", d.Verdict, d.Category)
	}
	if len(d.Fallbacks) != 2 {
		t.Fatalf("fallback results = %d, want 2", len(d.Fallbacks))
	}
	for i, model := range []string{"fallback-a", "fallback-b"} {
		fb := d.Fallbacks[i]
		if fb.Model.Requested != model || fb.Accepted || fb.Verdict != VerdictUnknown {
			t.Fatalf("fallback[%d] = %+v, want the abstaining result in order", i, fb)
		}
	}
	if d.Usage.LLMCalls != 6 {
		t.Fatalf("usage = %+v, want the primary and both fallbacks counted", d.Usage)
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

func TestSettleDeadlineKeepsAcceptedVerdict(t *testing.T) {
	// The deadline passed during the last verification pass of an answer the
	// policy accepted: its claims were verified in time, so it is published.
	accepted := &Decision{
		Verdict: VerdictNotAffected, Category: CategoryCodeNotReachable,
		Policy: PolicyResult{Accepted: true}, Warning: "repair turn failed",
	}
	if settleDeadline(accepted) {
		t.Fatal("an accepted answer was reported as unsettled")
	}
	if accepted.Verdict != VerdictNotAffected || accepted.Error != "" {
		t.Fatalf("accepted verdict = %s error = %q, want the verdict kept and no error", accepted.Verdict, accepted.Error)
	}
	want := "repair turn failed; case deadline passed before the verdict was published"
	if accepted.Warning != want {
		t.Fatalf("warning = %q, want %q", accepted.Warning, want)
	}

	rejected := &Decision{Verdict: VerdictUnknown, Category: CategoryVulnerable, Policy: PolicyResult{}}
	if !settleDeadline(rejected) {
		t.Fatal("a rejected answer survived the deadline")
	}
	if rejected.Verdict != VerdictUnknown || rejected.Error != "deadline exceeded" || rejected.Warning != "" {
		t.Fatalf("rejected verdict = %+v", rejected)
	}
}

func TestRunLabelsLogLinesWithCaseName(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: `{"final":{"category":"uncertain",` +
		`"confidence":"low","summary":"Nothing was measured.","claims":[],"open_questions":[]}}`}}}
	var lines []string
	d, err := Run(context.Background(), Config{
		Case: Case{CVE: "CVE-2024-0001", RepoPath: repo, Name: "product-abc123-CVE-2024-0001"},
		Completer: delayedCompleter{
			inner: stub, delay: 5 * time.Millisecond,
		},
		HTTP:     client,
		CacheDir: t.TempDir(),
		Log:      func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	})
	if err != nil || d.Error != "" {
		t.Fatalf("Run: err = %v, decision error = %q", err, d.Error)
	}
	if len(lines) == 0 {
		t.Fatal("the run logged nothing")
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "triage: [product-abc123-CVE-2024-0001] ") {
			t.Fatalf("unlabeled log line: %q", line)
		}
	}
	if d.Timing.ScanMS <= 0 || d.Timing.ModelMS < 5 || d.Timing.FallbackMS != 0 || d.Usage.SlowestCallMS < 5 {
		t.Fatalf("timing = %+v, want the scan and model phases measured and no fallback", d.Timing)
	}
}

// delayedCompleter answers from another completer after a fixed pause, so a
// session takes measurable time.
type delayedCompleter struct {
	inner Completer
	delay time.Duration
}

func (c delayedCompleter) Complete(ctx context.Context, system string, messages []Message) (Reply, error) {
	time.Sleep(c.delay)
	return c.inner.Complete(ctx, system, messages)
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
