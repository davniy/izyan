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
	"reflect"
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
	seed, _ := PreMeasure(ctx, Env{Repo: repo, CacheDir: cache, Sources: &ModuleSources{}, Advisory: adv}, adv, GovulncheckConfig{Mode: GovulncheckModeAlways}, nil)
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
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeAlways},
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
	// The first answer cites a search for another subject and leaves the
	// module citation empty. The seeded observations already measure both
	// claims, so re-citation accepts the first answer without a repair turn.
	firstFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"Run is called and the version is affected.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
		`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
		`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":[]}` +
		`],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		// The decisive claim cited a search for a different subject.
		{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"look around"}`},
		{Content: firstFinal},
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
		t.Fatalf("claims = %d, want the initial answer's two claims", len(d.Claims))
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED by recitation", c.ID, c.Status, c.Reason)
		}
	}

	// Locate the seeded observations the initial answer is re-cited to.
	cache := t.TempDir()
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-0001", cache)
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	seed, _ := PreMeasure(context.Background(),
		Env{Repo: repo, CacheDir: cache, Sources: &ModuleSources{}, Advisory: adv},
		adv, GovulncheckConfig{}, nil)
	runID, modulesID := "", ""
	for _, o := range seed {
		if o.Kind == KindSearch && o.Args["subject"] == "Run" && o.Args["scope"] == string(ScopeFirstParty) {
			runID = o.ID
		}
		if o.Kind == KindModules && o.Args["path"] == "example.com/vulnlib" {
			modulesID = o.ID
		}
	}
	if runID == "" || modulesID == "" {
		t.Fatalf("seed lacks the Run or module observation: %+v", seed)
	}
	if got := d.Claims[0].Observations; len(got) != 1 || got[0] != runID {
		t.Fatalf("c1 citations = %v, want the seeded Run search %s", got, runID)
	}
	if got := d.Claims[1].Observations; len(got) != 1 || got[0] != modulesID {
		t.Fatalf("c2 citations = %v, want the seeded modules observation %s", got, modulesID)
	}

	if d.Usage.LLMCalls != 2 || d.Usage.ToolCalls != 1 {
		t.Fatalf("usage = %+v, want only the initial tool and final turns", d.Usage)
	}
	if turns := evidenceFeedbackTurns(stub.calls[len(stub.calls)-1]); len(turns) != 0 {
		t.Fatalf("evidence feedback turns = %d, want none after recitation", len(turns))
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
		`"claims":[{"id":"c1","statement":"the marker the policy needs is present","role":"decisive",` +
		`"check":"occurrence","subject":"NotInCode","scope":"first_party","observations":["obs-1"]}],` +
		`"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"look around"}`},
		{Content: firstFinal},
		// The repair turn has no scripted reply: the continuation fails.
	}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
		Completer:   primary,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   primary,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   primary,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Timeout:     55 * time.Second, // under the fallback's 60s minimum
		Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   primary,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Fallbacks:   specs,
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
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
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		Log:         func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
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
	// Mode off starts no scan, so only the model phase and the slowest call
	// are asserted to be measurable; the scan and fallback phases stay zero.
	if d.Timing.ModelMS < 5 || d.Timing.ScanMS != 0 || d.Timing.FallbackMS != 0 || d.Usage.SlowestCallMS < 5 {
		t.Fatalf("timing = %+v, want the model phase and slowest call measured, scan and fallback zero", d.Timing)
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

// lazyAbsentRepo is a snapshot whose module graph requires the advisory module
// but whose Go files never import it: an all_go absence is a verified lexical
// negative there.
func lazyAbsentRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeLeanTriageFile(t, dir, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, dir, "main.go", `package product

func ServeAgent() {}
`)
	return dir
}

// lazyGovulncheckSymbolStream names the vulnerable symbol in its OSV record,
// so a first-party trace verifies govulncheck_reachable and the policy veto
// applies to a lexical negative.
const lazyGovulncheckSymbolStream = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/vulnlib","version":"v1.0.0"}]}}
{"osv":{"id":"GO-2024-0001","aliases":["CVE-2024-0001"],"affected":[{"package":{"ecosystem":"Go","name":"example.com/vulnlib"},"ecosystem_specific":{"imports":[{"path":"example.com/vulnlib","symbols":["Run"]}]}}]}}
{"finding":{"osv":"GO-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib","function":"Run","position":{"filename":"run.go","line":10}},{"module":"example.com/product","function":"ServeAgent","position":{"filename":"main.go","line":5}}]}}
`

// lazyNoSymbolOSV is the same advisory package without a symbol list: the
// existing policy exception says a call graph trace must not veto a negative
// when the advisory names no symbols.
const lazyNoSymbolOSV = `{
  "id": "CVE-2024-0001",
  "summary": "vulnlib command injection",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vulnlib"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]
    }
  ]
}`

// lazyUndecidedNegative proposes code_not_reachable with no decisive claim.
const lazyUndecidedNegative = `{"final":{"category":"code_not_reachable","confidence":"high",` +
	`"summary":"The call graph does not reach the vulnerable symbol.",` +
	`"claims":[{"id":"c1","statement":"explanation only","role":"supporting",` +
	`"check":"other","subject":"example.com/vulnlib"}],"open_questions":[]}}`

// lazyAbsenceFinal proposes code_not_reachable backed by one verified absence.
const lazyAbsenceFinal = `{"final":{"category":"code_not_reachable","confidence":"high",` +
	`"summary":"Nothing in the build closure imports the advisory package.",` +
	`"claims":[{"id":"c1","statement":"example.com/vulnlib is absent from all Go files",` +
	`"role":"decisive","check":"absence","subject":"example.com/vulnlib",` +
	`"scope":"all_go","observations":["obs-1"]}],"open_questions":[]}}`

func hasCallGraphMessage(call triageScriptCall) bool {
	for _, m := range call.Messages {
		if strings.Contains(m.Content, `"call_graph"`) {
			return true
		}
	}
	return false
}

func claimWithCheck(claims []Claim, check CheckKind) *Claim {
	for i := range claims {
		if claims[i].Check == check {
			return &claims[i]
		}
	}
	return nil
}

func TestRunGovulncheckModes(t *testing.T) {
	t.Run("off never probes the binary", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"govulncheck","args":{"modules":["example.com/vulnlib"]},"why":"ask for the call graph"}`},
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Fatalf("off mode invoked the fake govulncheck (log stat error: %v)", err)
		}
		if d.Timing.ScanMS != 0 {
			t.Fatalf("scan timing = %d ms, want zero in off mode", d.Timing.ScanMS)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("model calls = %d, want the tool call, the final answer and the commit turn", len(stub.calls))
		}
		if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, govulncheckUnavailableReason) {
			t.Fatalf("tool observation lost the unavailable reason:\n%s", got)
		}
	})

	t.Run("off reports a cited graph as unavailable", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		final := `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"The call graph reaches the vulnerable function.",` +
			`"claims":[{"id":"c1","statement":"govulncheck reaches Run",` +
			`"role":"decisive","check":"govulncheck_reachable","subject":"CVE-2024-0001",` +
			`"observations":["pre-1"]}],"open_questions":[]}}`
		stub := &scriptedTriageCompleter{replies: []Reply{{Content: final}, {Content: final}}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff, Bin: bin},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Verdict != VerdictUnknown || d.Policy.Accepted {
			t.Fatalf("verdict/policy = %s/%+v, want UNKNOWN rejected", d.Verdict, d.Policy)
		}
		claim := claimWithCheck(d.Claims, CheckGovulncheckReachable)
		if claim == nil || claim.Status != StatusUnverified || claim.Reason != govulncheckUnavailableReason {
			t.Fatalf("graph claim = %+v, want UNVERIFIED with %q", claim, govulncheckUnavailableReason)
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Fatalf("off mode invoked the fake govulncheck (log stat error: %v)", err)
		}
		if d.Timing.ScanMS != 0 {
			t.Fatalf("scan timing = %d ms, want zero in off mode", d.Timing.ScanMS)
		}
	})

	for _, tc := range []struct {
		name string
		mode GovulncheckMode
	}{
		{name: "empty mode", mode: ""},
		{name: "explicit lazy", mode: GovulncheckModeLazy},
	} {
		t.Run(tc.name+" corroborates an accepted vulnerable answer", func(t *testing.T) {
			repo := leanTriageFixtureRepo(t)
			_, client := leanAdvisoryServer(t)
			bin, logPath := writeFakeGovulncheck(t, t.TempDir(), lazyGovulncheckSymbolStream)
			stub := &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}
			d, err := Run(context.Background(), Config{
				Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
				Completer:   stub,
				HTTP:        client,
				CacheDir:    t.TempDir(),
				Govulncheck: GovulncheckConfig{Mode: tc.mode, Bin: bin, Timeout: time.Minute},
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !d.Policy.Accepted || d.Category != CategoryVulnerable || d.Verdict != VerdictExploitable {
				t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
			}
			if len(stub.calls) != 3 {
				t.Fatalf("model calls = %d, want the two tool calls and the accepted answer, no continuation", len(stub.calls))
			}
			for _, call := range stub.calls {
				if hasCallGraphMessage(call) {
					t.Fatal("an accepted answer received a call-graph continuation")
				}
			}
			if prompt := stub.calls[0].Messages[0].Content; strings.Contains(prompt, "| govulncheck |") {
				t.Fatalf("lazy mode pre-measured a scan:\n%s", prompt)
			}
			if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
				t.Fatalf("%s mode executed %d scans, want one best-effort scan", tc.name, n)
			}
			for _, check := range []CheckKind{CheckOccurrence, CheckModuleVersion} {
				claim := claimWithCheck(d.Claims, check)
				if claim == nil || claim.Status != StatusVerified {
					t.Fatalf("lexical %s claim = %+v, want the original verified evidence kept", check, claim)
				}
			}
			reachable := claimWithCheck(d.Claims, CheckGovulncheckReachable)
			if reachable == nil || reachable.Status != StatusVerified ||
				!reflect.DeepEqual(reachable.Observations, []string{"gov-1"}) {
				t.Fatalf("reachable claim = %+v, want VERIFIED citing gov-1", reachable)
			}
		})
	}

	t.Run("lazy below the minimum has no time to scan", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Timeout:     2 * time.Second,
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("model calls = %d, want the final and commit turns only", len(stub.calls))
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 0 {
			t.Fatalf("a lazy scan ran below the 30s minimum: %d", n)
		}
		if d.Timing.ScanMS != 0 {
			t.Fatalf("scan timing = %d ms, want zero", d.Timing.ScanMS)
		}
	})

	t.Run("always pre-measures and never continues", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		// The scan sleeps so its wall time crosses a millisecond and the
		// eager ScanMS assertion proves the phase was measured, not rounded.
		bin, logPath := writeGovulncheckFake(t, t.TempDir(),
			"sleep 0.05\ncat <<'GOVULNCHECK_STREAM'\n"+govulncheckLeanStream+"GOVULNCHECK_STREAM\n")
		stub := &scriptedTriageCompleter{replies: []Reply{{Content: lazyUndecidedNegative}}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeAlways, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable {
			t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if len(stub.calls) != 1 {
			t.Fatalf("model calls = %d, want the eager scan to decide without a continuation", len(stub.calls))
		}
		if prompt := stub.calls[0].Messages[0].Content; !strings.Contains(prompt, "pre-1 | govulncheck |") {
			t.Fatalf("always mode did not pre-measure pre-1:\n%s", prompt)
		}
		if hasCallGraphMessage(stub.calls[0]) {
			t.Fatal("always mode sent a lazy call-graph continuation")
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
			t.Fatalf("scans = %d, want one eager scan", n)
		}
		if d.Timing.ScanMS <= 0 {
			t.Fatalf("scan timing = %d ms, want the eager scan measured", d.Timing.ScanMS)
		}
	})
}

func TestRunLazyGovulncheckVerification(t *testing.T) {
	t.Run("undecided negative is accepted by unreachable without a graph turn", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: lazyUndecidedNegative},
			{Content: lazyUndecidedNegative},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable {
			t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("model calls = %d, want the final and commit turns, no graph turn", len(stub.calls))
		}
		if hasCallGraphMessage(stub.calls[1]) {
			t.Fatal("the accepted answer received a call-graph continuation")
		}
		synth := claimWithCheck(d.Claims, CheckGovulncheckUnreachable)
		if synth == nil || synth.Status != StatusVerified || !reflect.DeepEqual(synth.Observations, []string{"gov-1"}) {
			t.Fatalf("synthesized unreachable = %+v", synth)
		}
	})

	t.Run("accepted lexical negative is corroborated by unreachable", func(t *testing.T) {
		repo := lazyAbsentRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"example.com/vulnlib","scope":"all_go"},"why":"prove the import absence"}`},
			{Content: lazyAbsenceFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable {
			t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("model calls = %d, want no graph turn", len(stub.calls))
		}
		synth := claimWithCheck(d.Claims, CheckGovulncheckUnreachable)
		if synth == nil || synth.Status != StatusVerified || !reflect.DeepEqual(synth.Observations, []string{"gov-1"}) {
			t.Fatalf("synthesized unreachable = %+v", synth)
		}
		if !hasReason(d.Policy.Basis, "govulncheck_unreachable") {
			t.Fatalf("policy basis = %v, want the unreachable corroboration", d.Policy.Basis)
		}
	})

	t.Run("unreachable contradicts an accepted lexical vulnerable", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		primary := &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}
		fallbackFinal := `{"final":{"category":"code_not_reachable","confidence":"high",` +
			`"summary":"The measured call graph does not call the vulnerable symbol.",` +
			`"claims":[{"id":"c1","statement":"govulncheck found no symbol-level call path",` +
			`"role":"decisive","check":"govulncheck_unreachable","subject":"CVE-2024-0001",` +
			`"observations":["gov-1"]}],"open_questions":[]}}`
		fallback := &scriptedTriageCompleter{replies: []Reply{{Content: fallbackFinal}}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   primary,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable || d.Verdict != VerdictNotAffected {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the fallback's NOT_AFFECTED", d.Verdict, d.Category, d.Policy)
		}
		if len(primary.calls) != 3 {
			t.Fatalf("primary calls = %d, want two tools and the accepted answer, no continuation", len(primary.calls))
		}
		for _, call := range primary.calls {
			if hasCallGraphMessage(call) {
				t.Fatal("the vetoed primary answer received a call-graph continuation")
			}
		}
		if len(fallback.calls) == 0 {
			t.Fatal("the vetoed answer did not reach the second investigator")
		}
		if prompt := fallback.calls[0].Messages[0].Content; !strings.Contains(prompt, "gov-1 | govulncheck |") {
			t.Fatalf("fallback's first prompt lacks gov-1:\n%s", prompt)
		}
		if !hasReason(d.Policy.Basis, "govulncheck_unreachable") {
			t.Fatalf("policy basis = %v, want the fallback's unreachable claim", d.Policy.Basis)
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
			t.Fatalf("scans = %d, want one best-effort scan", n)
		}
	})

	t.Run("symbol-specific reachable vetoes the negative", func(t *testing.T) {
		repo := lazyAbsentRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), lazyGovulncheckSymbolStream)
		primary := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"example.com/vulnlib","scope":"all_go"},"why":"prove the import absence"}`},
			{Content: lazyAbsenceFinal},
		}}
		fallback := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   primary,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Policy.Accepted || d.Category != CategoryCodeNotReachable || d.Verdict != VerdictUnknown {
			t.Fatalf("negative survived the reachable veto: %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if !hasReason(d.Policy.Reasons, "govulncheck finds a reachable vulnerable symbol") {
			t.Fatalf("policy reasons = %v", d.Policy.Reasons)
		}
		if len(primary.calls) != 2 {
			t.Fatalf("primary calls = %d, want no graph continuation", len(primary.calls))
		}
		for _, call := range primary.calls {
			if hasCallGraphMessage(call) {
				t.Fatal("the vetoed primary answer received a call-graph continuation")
			}
		}
		if len(fallback.calls) == 0 {
			t.Fatal("the vetoed answer did not reach the second investigator")
		}
		if prompt := fallback.calls[0].Messages[0].Content; !strings.Contains(prompt, "gov-1 | govulncheck |") {
			t.Fatalf("fallback's first prompt lacks gov-1:\n%s", prompt)
		}
		reachable := claimWithCheck(d.Claims, CheckGovulncheckReachable)
		if reachable == nil || reachable.Status != StatusVerified || !reflect.DeepEqual(reachable.Observations, []string{"gov-1"}) {
			t.Fatalf("reachable claim = %+v", reachable)
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
			t.Fatalf("scans = %d, want one best-effort scan", n)
		}
	})

	t.Run("no-advisory-symbol exception still stands", func(t *testing.T) {
		repo := lazyAbsentRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2024-0001", lazyNoSymbolOSV)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), lazyGovulncheckSymbolStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"example.com/vulnlib","scope":"all_go"},"why":"prove the import absence"}`},
			{Content: lazyAbsenceFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable {
			t.Fatalf("an advisory without symbols lost its exception: %s/%+v", d.Category, d.Policy)
		}
		reachable := claimWithCheck(d.Claims, CheckGovulncheckReachable)
		if reachable == nil || reachable.Status != StatusVerified {
			t.Fatalf("reachable claim = %+v, want the measured reachable trace kept as corroboration", reachable)
		}
	})
}

func TestRunLazyGovulncheckContinuation(t *testing.T) {
	t.Run("graph turn decides on unreachable", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
			{Content: lazyUndecidedNegative},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
			Govulncheck: GovulncheckConfig{
				Mode:    GovulncheckModeLazy,
				Bin:     bin,
				Timeout: time.Minute,
				// A rejected answer gets a deciding scan; the best-effort
				// override must not constrain it.
				bestEffortScanTimeout: time.Nanosecond,
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable {
			t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("model calls = %d, want one call-graph continuation", len(stub.calls))
		}
		var envelope callGraphFeedbackEnvelope
		feedback := lastUserMessage(t, stub.calls[2])
		if err := json.Unmarshal([]byte(feedback), &envelope); err != nil {
			t.Fatalf("call-graph feedback is not JSON: %v\n%s", err, feedback)
		}
		if envelope.CallGraph.ID != "gov-1" || envelope.CallGraph.Instruction != callGraphInstruction {
			t.Fatalf("call-graph feedback = %+v", envelope.CallGraph)
		}
		if !strings.Contains(envelope.CallGraph.Result, "govulncheck status=ok") ||
			!strings.Contains(envelope.CallGraph.Result, "CVE-2024-0001: level=package") {
			t.Fatalf("call-graph feedback lost the observation:\n%s", envelope.CallGraph.Result)
		}
		synth := claimWithCheck(d.Claims, CheckGovulncheckUnreachable)
		if synth == nil || !reflect.DeepEqual(synth.Observations, []string{"gov-1"}) {
			t.Fatalf("synthesized unreachable = %+v", synth)
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
			t.Fatalf("scans = %d, want exactly one lazy scan", n)
		}
	})

	t.Run("rejected replacement does not trigger a second turn", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Policy.Accepted {
			t.Fatalf("policy = %+v, want the uncertain replacement rejected", d.Policy)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("model calls = %d, want exactly one graph turn", len(stub.calls))
		}
		if strings.Contains(d.Warning, "call-graph continuation failed") {
			t.Fatalf("a valid rejected replacement became a warning: %q", d.Warning)
		}
	})

	t.Run("failed continuation keeps the previous answer", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !strings.Contains(d.Warning, "call-graph continuation failed") || !strings.Contains(d.Warning, "script exhausted") {
			t.Fatalf("warning = %q, want the failed continuation and its cause", d.Warning)
		}
		if d.Category != CategoryUncertain || d.Policy.Accepted {
			t.Fatalf("previous answer lost: category=%s policy=%+v", d.Category, d.Policy)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("completer calls = %d, want the failed graph turn recorded", len(stub.calls))
		}
	})
}

func TestRunLazyGovulncheckBestEffortSlotWait(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
	cache := t.TempDir()
	// Hold the only slot: a best-effort scan must give up instead of
	// consuming the case deadline behind another case's scan.
	release, err := acquireGovulncheckSlot(context.Background(), 1)
	if err != nil {
		t.Fatalf("hold govulncheck slot: %v", err)
	}
	t.Cleanup(release)
	stub := &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}
	cfg := Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
		HTTP:      client,
		CacheDir:  cache,
		Timeout:   10 * time.Minute,
		Govulncheck: GovulncheckConfig{
			Mode:                  GovulncheckModeLazy,
			Bin:                   bin,
			Timeout:               time.Minute,
			MaxConcurrent:         1,
			bestEffortSlotWait:    50 * time.Millisecond,
			bestEffortScanTimeout: time.Minute,
		},
	}
	d, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !d.Policy.Accepted || d.Category != CategoryVulnerable || d.Verdict != VerdictExploitable {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want the accepted answer to stand", d.Verdict, d.Category, d.Policy)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want the original verification kept", c.ID, c.Status, c.Reason)
		}
	}
	if len(stub.calls) != 3 {
		t.Fatalf("primary calls = %d, want no continuation or fallback", len(stub.calls))
	}
	for _, call := range stub.calls {
		if hasCallGraphMessage(call) {
			t.Fatal("the accepted answer received a call-graph continuation")
		}
	}
	if n := fakeGovulncheckScanCount(t, logPath); n != 0 {
		t.Fatalf("a scan ran while the only slot was held: %d", n)
	}
	key := govulncheckTestKey(t, repo, cfg.Govulncheck, "")
	_, failedPath := govulncheckCachePaths(cache, key)
	if _, err := os.Stat(failedPath); !os.IsNotExist(err) {
		t.Fatalf("a scan that never started wrote %s: %v", failedPath, err)
	}
	want := "gov-1: govulncheck status=timeout reason=govulncheck did not start: context deadline exceeded"
	if !strings.Contains(d.Warning, want) {
		t.Fatalf("warning = %q, want %q", d.Warning, want)
	}
}

func TestRunLazyGovulncheckFallback(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
	primary := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
	}}
	// The fallback cites gov-1 itself: the measurement must verify the
	// fallback's own claim, not merely a synthesized one.
	fallbackFinal := `{"final":{"category":"code_not_reachable","confidence":"high",` +
		`"summary":"The measured call graph shows no reachable vulnerable symbol.",` +
		`"claims":[{"id":"c1","statement":"govulncheck did not reach the vulnerable symbol",` +
		`"role":"decisive","check":"govulncheck_unreachable","subject":"CVE-2024-0001",` +
		`"observations":["gov-1"]}],"open_questions":[]}}`
	fallback := &scriptedTriageCompleter{replies: []Reply{{Content: fallbackFinal}}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   primary,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !d.Policy.Accepted || d.Category != CategoryCodeNotReachable || !strings.HasPrefix(d.Summary, "[fallback fallback-model] ") {
		t.Fatalf("verdict/category/summary/policy = %s/%s/%q/%+v", d.Verdict, d.Category, d.Summary, d.Policy)
	}
	if len(fallback.calls) != 1 {
		t.Fatalf("fallback model calls = %d, want the scan to decide on the first answer", len(fallback.calls))
	}
	if prompt := fallback.calls[0].Messages[0].Content; !strings.Contains(prompt, "gov-1 | govulncheck |") {
		t.Fatalf("fallback's first prompt lacks gov-1:\n%s", prompt)
	}
	cited := claimWithCheck(d.Claims, CheckGovulncheckUnreachable)
	if cited == nil || cited.ID != "c1" || cited.Status != StatusVerified ||
		!reflect.DeepEqual(cited.Observations, []string{"gov-1"}) {
		t.Fatalf("fallback-authored claim = %+v, want c1 VERIFIED citing gov-1", cited)
	}
	if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
		t.Fatalf("scans = %d, want one lazy scan reused by the fallback", n)
	}
}

func TestRunLazyGovulncheckFailure(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	script := "printf 'govulncheck: loading packages: \\n' >&2\n" +
		"echo 'load failed' >&2\n" +
		"exit 1\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"measure the call site"}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"A lexical call path exists even though the scan failed.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`},
	}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !d.Policy.Accepted || d.Category != CategoryVulnerable {
		t.Fatalf("a failed scan blocked a lexical answer: %s/%+v", d.Category, d.Policy)
	}
	if !strings.Contains(d.Warning, "gov-1: govulncheck status=failed") ||
		!strings.Contains(d.Warning, "load failed") {
		t.Fatalf("decision warning = %q, want the failed scan status", d.Warning)
	}
	if len(stub.calls) < 3 {
		t.Fatalf("model calls = %d", len(stub.calls))
	}
	feedback := lastUserMessage(t, stub.calls[2])
	if !strings.Contains(feedback, `"call_graph"`) || !strings.Contains(feedback, "status=failed") ||
		!strings.Contains(feedback, "load failed") {
		t.Fatalf("graph feedback lost the failed measurement:\n%s", feedback)
	}
	if claim := claimWithCheck(d.Claims, CheckGovulncheckReachable); claim != nil && claim.Status == StatusVerified {
		t.Fatalf("a failed scan verified a reachable claim: %+v", claim)
	}
}

func TestRunLazyGovulncheckFailureGraphCitation(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	script := "printf 'govulncheck: loading packages: \\n' >&2\n" +
		"echo 'load failed' >&2\n" +
		"exit 1\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	graphFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"The call graph reaches the vulnerable function.",` +
		`"claims":[{"id":"c1","statement":"govulncheck reaches the vulnerable symbol",` +
		`"role":"decisive","check":"govulncheck_reachable","subject":"CVE-2024-0001",` +
		`"observations":["gov-1"]}],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: fallbackUncertainFinal},
		{Content: graphFinal},
	}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown || d.Policy.Accepted {
		t.Fatalf("verdict/policy = %s/%+v, want UNKNOWN rejected from a failed scan", d.Verdict, d.Policy)
	}
	claim := claimWithCheck(d.Claims, CheckGovulncheckReachable)
	if claim == nil || claim.Status != StatusUnverified ||
		!reflect.DeepEqual(claim.Observations, []string{"gov-1"}) || claim.Reason == "" {
		t.Fatalf("failed-scan graph claim = %+v, want UNVERIFIED with a reason citing gov-1", claim)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("model calls = %d, want exactly one graph continuation", len(stub.calls))
	}
	if !strings.Contains(d.Warning, "gov-1: govulncheck status=failed") {
		t.Fatalf("warning = %q, want the failed scan status", d.Warning)
	}
}

func TestLazyGovulncheckDeadline(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	fakeDir := t.TempDir()
	started := filepath.Join(fakeDir, "scan-started")
	// The child outlives the allowed return window by far: a regression to a
	// shell-only kill must not be masked by the child finishing naturally.
	bin, _ := writeGovulncheckFake(t, fakeDir, fmt.Sprintf("touch %q\nsleep 60\n", started))
	adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Symbols:   []string{"Run"},
	}}}
	env := Env{
		Repo:        repo,
		CacheDir:    t.TempDir(),
		Advisory:    adv,
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute},
	}
	answer := verifiedAnswer{
		Category: CategoryCodeNotReachable,
		Claims: []Claim{{
			ID: "c1", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckAbsence, Subject: "example.com/vulnlib", Scope: ScopeAllGo,
		}},
		Policy: PolicyResult{Accepted: true, Basis: []string{"lexical:import_absence_all_go"}},
	}
	completer := &scriptedTriageCompleter{}
	cfg := Config{Case: Case{CVE: "CVE-2024-0001", RepoPath: repo}, Completer: completer, Govulncheck: env.Govulncheck}
	res := &sessionResult{
		session:      &session{cfg: cfg, env: env},
		Observations: map[string]Observation{},
		Final:        &finalAnswer{Category: CategoryCodeNotReachable},
	}
	pre := []Observation{{ID: "pre-1", Kind: KindModules, Args: map[string]any{"path": "example.com/vulnlib"}}}
	d := &Decision{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := answer
	done := make(chan struct{})
	go func() {
		defer close(done)
		applyLazyGovulncheck(ctx, cfg, &env, adv, res, &pre, &answer, d)
	}()

	// The helper must be inside the scanner when the case context ends, or
	// the test only proves that a canceled context starts no scan.
	waitUntil := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatal("the fake scanner never wrote its start marker")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Let the started scan cross a millisecond, so the recorded duration is
	// unambiguous rather than a rounded zero.
	time.Sleep(10 * time.Millisecond)
	cancel()

	returned := time.NewTimer(5 * time.Second)
	defer returned.Stop()
	select {
	case <-done:
	case <-returned.C:
		t.Fatal("applyLazyGovulncheck did not return after the case context ended")
	}

	if !reflect.DeepEqual(answer, before) {
		t.Fatalf("deadline-interrupted scan replaced the answer: %+v", answer)
	}
	if env.GovulncheckScan == nil || env.GovulncheckScan.Status != govulncheckStatusTimeout {
		t.Fatalf("scan = %+v, want a measured timeout", env.GovulncheckScan)
	}
	if res.session.env.GovulncheckScan != env.GovulncheckScan {
		t.Fatal("the live session did not receive the measured scan")
	}
	if d.Timing.ScanMS <= 0 {
		t.Fatalf("scan timing = %d ms, want the lazy scan recorded", d.Timing.ScanMS)
	}
	if len(pre) != 2 || pre[0].ID != "gov-1" || pre[1].ID != "pre-1" {
		t.Fatalf("seed = %+v, want gov-1 prepended without renumbering", pre)
	}
	if !strings.Contains(d.Warning, "gov-1: govulncheck status=timeout") {
		t.Fatalf("warning = %q, want the timeout status", d.Warning)
	}
	for _, m := range res.session.messages {
		if m.Role == "user" && strings.Contains(m.Content, `"call_graph"`) {
			t.Fatalf("call-graph feedback was appended after the deadline:\n%s", m.Content)
		}
	}
	if len(completer.calls) != 0 {
		t.Fatalf("completer calls = %d, want no call-graph continuation after the deadline", len(completer.calls))
	}
	if res.Usage.LLMCalls != 0 {
		t.Fatalf("model calls = %d, want no graph turn after the deadline", res.Usage.LLMCalls)
	}
	d.setAnswer(answer)
	d.Verdict = answer.Category.Verdict()
	if settleDeadline(d) {
		t.Fatal("an accepted answer was discarded after the scan deadline")
	}
	if d.Verdict != VerdictNotAffected || !d.Policy.Accepted || !strings.Contains(d.Warning, "case deadline passed") {
		t.Fatalf("settlement = %+v", d)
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

// TestRunReleaseNotAffected exercises the release-not-affected form end to
// end: the local advisory is cached, the verifier measures the installed
// version and the first-party symbol absence, and the policy reads the same
// module graph Run loaded.
func TestRunReleaseNotAffected(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.3.0
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

func ServeAgent() {}
`)
	cacheDir := t.TempDir()
	adv := &Advisory{
		ID:            "CVE-2024-0001",
		SchemaVersion: AdvisorySchemaVersion,
		Summary:       "vulnlib command injection",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Run"},
		}},
	}
	raw, err := json.Marshal(adv)
	if err != nil {
		t.Fatalf("marshal advisory: %v", err)
	}
	cachePath := filepath.Join(cacheDir, "advisory", advisoryFileID(adv.ID)+advisoryCacheSuffix)
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		t.Fatalf("advisory cache dir: %v", err)
	}
	if err := os.WriteFile(cachePath, raw, 0o644); err != nil {
		t.Fatalf("advisory cache: %v", err)
	}

	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"symbols","args":{"subject":"Run","scope":"first_party"},"why":"prove the symbol is absent"}`},
		{Content: `{"final":{"category":"code_not_present","confidence":"high",` +
			`"summary":"The installed release is outside the affected ranges and first-party code does not reference the vulnerable symbol.",` +
			`"claims":[` +
			`{"id":"c1","statement":"vulnlib is installed at v1.3.0, outside the affected ranges","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.3.0"},` +
			`{"id":"c2","statement":"Run is not declared in first-party code","role":"decisive",` +
			`"check":"symbol_absent","subject":"Run","scope":"first_party","observations":["obs-1"]}` +
			`],"open_questions":[]}}`},
	}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		CacheDir:    cacheDir,
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Verdict != VerdictNotAffected || d.Category != CategoryCodeNotPresent || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want NOT_AFFECTED code_not_present", d.Verdict, d.Category, d.Policy)
	}
	if d.Case.Vendored {
		t.Fatal("fixture graph unexpectedly vendored")
	}
	if !basisContains(d.Policy.Basis, "module_version:not_affected") {
		t.Fatalf("basis = %v, want module_version:not_affected", d.Policy.Basis)
	}
	if len(d.Claims) != 2 {
		t.Fatalf("claims = %d, want 2", len(d.Claims))
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}
	if d.Claims[0].VersionStatus != VersionNotAffected || d.Claims[0].ReplacedBy != "" {
		t.Fatalf("version annotation = %q/%q, want not_affected/empty", d.Claims[0].VersionStatus, d.Claims[0].ReplacedBy)
	}
}
