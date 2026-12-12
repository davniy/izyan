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

	t.Run("vulnerable without module fact is completed", func(t *testing.T) {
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
		// The runtime completes the version half the model left out; the
		// category it proposed is unchanged.
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the completed EXPLOITABLE", d.Verdict, d.Category, d.Policy)
		}
		if d.Policy.Closed != "completed" {
			t.Fatalf("closed = %q, want completed", d.Policy.Closed)
		}
		version := claimForSubject(d, CheckModuleVersion, "example.com/vulnlib")
		if version == nil || version.Status != StatusVerified || version.VersionStatus != VersionAffected {
			t.Fatalf("runtime module_version = %+v, want the measured affected version", version)
		}
		if !strings.HasPrefix(d.Summary, "[runtime] completed by measurement") {
			t.Fatalf("summary = %q, want the completion prefix", d.Summary)
		}
	})
}

const generatedTestOSV = `{
  "id": "CVE-2024-0099",
  "summary": "the generator emits vulnerable code",
  "details": "The generated output must be regenerated with the fixed release.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/gen"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.2"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/gen/plugin/emit", "symbols": ["emit.Generate"]}]}
    }
  ],
  "references": []
}`

func TestRunGeneratedCode(t *testing.T) {
	const dependency = "example.com/gen/wrapper/command"
	const module = "example.com/gen"
	run := func(t *testing.T, artifactLine string) *Decision {
		t.Helper()
		f := newGeneratedFixture(t)
		// Run materializes the installed generator from the vendored tree and
		// the fixed release from the cache layout.
		writeLeanTriageFile(t, f.repo, "vendor/example.com/gen/plugin/emit/emit.go", generatedEmitterBody(generatedPrefixLine))
		f.writeArtifact(t, artifactLine)
		cacheDir := t.TempDir()
		fixedDir := moduleCacheDir(filepath.Join(cacheDir, "gomod"), module, f.fixedVersion)
		writeLeanTriageFile(t, fixedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedFixedLine))
		client := leanAdvisoryServerFor(t, "CVE-2024-0099", generatedTestOSV)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"generated","args":{"dependency":"` + dependency + `"},"why":"measure the generator output"}`},
			{Content: `{"tool":"modules","args":{"path":"` + module + `"},"why":"confirm the affected version"}`},
			{Content: `{"tool":"search","args":{"subject":"` + dependency + `","scope":"first_party"},"why":"find the wrapper use"}`},
			{Content: `{"final":{"category":"vulnerable","confidence":"medium",` +
				`"summary":"The checked-in generated artifact carries the installed generator emission.",` +
				`"claims":[` +
				`{"id":"c1","statement":"the generator module is affected","role":"decisive","check":"module_version",` +
				`"subject":"` + module + `","want":"v1.3.1","observations":["obs-2"]},` +
				`{"id":"c2","statement":"the wrapper imports the generator package","role":"decisive","check":"transitive_import",` +
				`"subject":"` + dependency + `","observations":["obs-3"]},` +
				`{"id":"c3","statement":"first-party code imports the wrapper","role":"decisive","check":"occurrence",` +
				`"subject":"` + dependency + `","scope":"first_party","observations":["obs-3"]},` +
				`{"id":"c4","statement":"the artifact carries the pre-fix emission","role":"decisive","check":"generated_code",` +
				`"subject":"` + dependency + `","observations":["obs-1"]}` +
				`],"open_questions":[]}}`},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0099", RepoPath: f.repo},
			Completer:   stub,
			HTTP:        client,
			Model:       "test-model",
			CacheDir:    cacheDir,
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		return d
	}

	d := run(t, generatedPrefixLine)
	if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
		t.Fatalf("verdict/category/policy = %s/%s/%+v, want EXPLOITABLE", d.Verdict, d.Category, d.Policy)
	}
	if !strings.Contains(strings.Join(d.Policy.Basis, ","), "generated_code") {
		t.Fatalf("basis = %v, want generated_code", d.Policy.Basis)
	}
	for _, c := range d.Claims {
		if c.Status != StatusVerified {
			t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
		}
	}

	// A fixed emission refutes the generated claim. The product cannot be
	// cleared by that fact either: the answer becomes UNKNOWN, never a
	// negative category.
	d = run(t, generatedFixedLine)
	if d.Verdict != VerdictUnknown || d.Policy.Accepted {
		t.Fatalf("fixed artifact verdict/policy = %s/%+v, want UNKNOWN", d.Verdict, d.Policy)
	}
	if !strings.Contains(strings.Join(d.Policy.Reasons, " "), "decisive claims refuted") {
		t.Fatalf("reasons = %v, want the refuted generated claim", d.Policy.Reasons)
	}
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

// A failed supporting transitive claim is not evidence against the
// independently measurable dependency edge: it must not suppress synthesis.
func TestAppendSynthesizedTransitiveIgnoresUnverifiedEdge(t *testing.T) {
	repo := transitiveFixtureRepo(t)
	adv := &Advisory{ID: "CVE-2024-0002", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/moby/spdystream",
		ImportPaths: []string{"github.com/moby/spdystream"},
		Symbols:     []string{"NewStream"},
	}}}
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	ctx := context.Background()
	args := map[string]any{"subject": "github.com/third/tool", "scope": string(ScopeFirstParty)}
	result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
	if err != nil {
		t.Fatalf("search observation: %v", err)
	}
	obs := map[string]Observation{
		"obs-1": {ID: "obs-1", Kind: KindSearch, Args: args, Result: result, Hash: hash},
	}
	claims := []Claim{
		{ID: "occ", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
			Subject: "github.com/third/tool", Scope: ScopeFirstParty, Observations: []string{"obs-1"}},
		{ID: "bad", Role: RoleSupporting, Status: StatusUnverified, Check: CheckTransitiveImport,
			Subject: "github.com/third/tool", Scope: ScopeVendor},
	}
	got := appendSynthesizedTransitiveClaims(ctx, env, adv, claims, obs)
	for _, c := range got {
		if c.Check == CheckTransitiveImport && c.Status == StatusVerified &&
			strings.TrimSpace(c.Subject) == "github.com/third/tool" {
			return
		}
	}
	t.Fatalf("a failed supporting transitive claim suppressed synthesis: %+v", got)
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
	for _, want := range []string{
		`"commit"`,
		"Your claims complete no shape",
		"answer uncertain only with the missing fact named",
		"complete final answer",
	} {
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

// continuationObligations is a rejected negative's one unmeasured entry: a
// path and the symbol the record attributes to it.
func continuationObligations() PolicyResult {
	return PolicyResult{Obligations: []Obligation{{
		Entry:   0,
		Package: "example.com/dep",
		Paths: []PathObligation{{
			Path:    "example.com/dep/sub",
			Symbols: []string{"Run"},
		}},
	}}}
}

// commitContinuation is the decoded commit turn.
type commitContinuation struct {
	Commit struct {
		Unmeasured       string `json:"unmeasured"`
		PreconditionHint string `json:"precondition_hint"`
		Instruction      string `json:"instruction"`
	} `json:"commit"`
}

func decodeCommitContinuation(t *testing.T, rendered string) commitContinuation {
	t.Helper()
	var envelope commitContinuation
	if err := json.Unmarshal([]byte(rendered), &envelope); err != nil {
		t.Fatalf("commit turn is not JSON: %v\n%s", err, rendered)
	}
	return envelope
}

func TestCommitFeedbackCarriesUnmeasuredObligations(t *testing.T) {
	const wantInstruction = "The runtime lists what your claims left unmeasured. " +
		"Measure each listed path (absence of the path over all_go) or its symbols " +
		"(symbol_absent in first_party, symbol_not_live in all_go) with the tools, " +
		"then reply with the complete final answer."

	rendered := commitFeedback(verifiedAnswer{Policy: continuationObligations()}, "", nil, Env{})
	envelope := decodeCommitContinuation(t, rendered)
	for _, want := range []string{
		"- example.com/dep: unmeasured path example.com/dep/sub (symbols Run)",
		"measure absence of the path over all_go",
	} {
		if !strings.Contains(envelope.Commit.Unmeasured, want) {
			t.Fatalf("commit unmeasured = %q, want %q", envelope.Commit.Unmeasured, want)
		}
	}
	if !strings.HasPrefix(envelope.Commit.Instruction, wantInstruction+" ") ||
		!strings.Contains(envelope.Commit.Instruction, "Your claims complete no shape") {
		t.Fatalf("commit instruction with obligations = %q, want the prefix ahead of the row", envelope.Commit.Instruction)
	}

	plain := commitFeedback(verifiedAnswer{Policy: PolicyResult{
		Reasons: []string{"the missing module_version", "a later reason"},
	}}, "", nil, Env{})
	envelope = decodeCommitContinuation(t, plain)
	if envelope.Commit.Unmeasured != "" {
		t.Fatalf("an answer without obligations carried unmeasured = %q", envelope.Commit.Unmeasured)
	}
	if strings.Contains(plain, `"unmeasured"`) {
		t.Fatalf("an answer without obligations rendered an unmeasured field: %s", plain)
	}
	for _, want := range []string{
		"Your claims complete no shape",
		"answer uncertain only with the missing fact named: the missing module_version",
	} {
		if !strings.Contains(envelope.Commit.Instruction, want) {
			t.Fatalf("commit instruction without obligations = %q, want %q", envelope.Commit.Instruction, want)
		}
	}
	if strings.Contains(envelope.Commit.Instruction, "a later reason") {
		t.Fatalf("commit instruction named more than the first reason: %q", envelope.Commit.Instruction)
	}
}

// TestCommitFeedbackNamesTheCompletedRow is E17.3(b)-(d) and E17.4's
// deterministic row selection: the first complete shape the verified claims
// satisfy is named, higher row precedence wins, and a missing fact falls back
// to uncertain with the policy's first reason.
func TestCommitFeedbackNamesTheCompletedRow(t *testing.T) {
	adv := policyAdvisory()
	version := claimOn("m", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	version.Want = "v1.0.0"
	version.VersionStatus = VersionAffected
	trace := claimOn("g", RoleDecisive, StatusVerified, CheckGovulncheckReachable, "", "CVE-2026-9001")
	presence := claimOn("o", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	allGoPath := claimOn("a", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
	allGoSymbol := claimOn("s", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ServeAgent")
	absentModule := claimOn("am", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	absentModule.Want = "absent"
	firstPartyPath := claimOn("fp", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	firstPartySymbol := claimOn("fs", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")

	instruction := func(t *testing.T, a *Advisory, answer verifiedAnswer) string {
		t.Helper()
		return decodeCommitContinuation(t, commitFeedback(answer, "", a, Env{})).Commit.Instruction
	}

	t.Run("govulncheck trace with the lexical half names vulnerable", func(t *testing.T) {
		got := instruction(t, adv, verifiedAnswer{Claims: []Claim{version, presence, trace}})
		for _, want := range []string{
			"complete the vulnerable shape",
			"restate the answer as vulnerable",
			"module_version example.com/vulnlib want=v1.0.0",
			"occurrence ServeAgent first_party",
			"govulncheck_reachable CVE-2026-9001",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("commit row lacks %q: %s", want, got)
			}
		}
		if strings.Contains(got, "code_not_present") || strings.Contains(got, "code_not_reachable") {
			t.Fatalf("the all-forms dump survived: %s", got)
		}
	})

	t.Run("all-go absences name code_not_present", func(t *testing.T) {
		got := instruction(t, adv, verifiedAnswer{Claims: []Claim{allGoPath, allGoSymbol}})
		for _, want := range []string{
			"complete the code_not_present shape",
			"restate the answer as code_not_present",
			"absence example.com/vulnlib/agent all_go",
			"symbol_absent ServeAgent all_go",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("commit row lacks %q: %s", want, got)
			}
		}
	})

	t.Run("two complete rows name the higher precedence", func(t *testing.T) {
		got := instruction(t, adv, verifiedAnswer{Claims: []Claim{
			allGoPath, absentModule, firstPartyPath, firstPartySymbol,
		}})
		if !strings.Contains(got, "restate the answer as code_not_present") {
			t.Fatalf("the higher-precedence row was not named: %s", got)
		}
		if strings.Contains(got, "restate the answer as code_not_reachable") {
			t.Fatalf("a lower-precedence row was named too: %s", got)
		}
	})

	t.Run("precondition_not_used with same-entry presence names requires_configuration", func(t *testing.T) {
		precondition := claimOn("p", RoleDecisive, StatusVerified, CheckPreconditionNotUsed, "", "xds.NewGRPCServer")
		precondition.Quote = preconditionSentence
		precondition.Entry = 0
		presence := claimOn("pp", RoleDecisive, StatusVerified, CheckSymbolPresent,
			Scope(moduleScopePrefix+"example.com/grpc"), "RouteAndProcess")
		presence.Entry = 0
		presence.Bound = true
		got := instruction(t, preconditionAdvisory(), verifiedAnswer{Claims: []Claim{precondition, presence}})
		for _, want := range []string{
			"complete the requires_configuration shape",
			"restate the answer as requires_configuration",
			"precondition_not_used xds.NewGRPCServer",
			"symbol_present RouteAndProcess module:example.com/grpc",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("commit row lacks %q: %s", want, got)
			}
		}
	})

	t.Run("no complete row names the policy's first reason", func(t *testing.T) {
		got := instruction(t, adv, verifiedAnswer{
			Claims: []Claim{presence},
			Policy: PolicyResult{Reasons: []string{
				"the missing module_version", "a later reason",
			}},
		})
		for _, want := range []string{
			"Your claims complete no shape",
			"the missing module_version",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("uncertain row lacks %q: %s", want, got)
			}
		}
		if strings.Contains(got, "a later reason") {
			t.Fatalf("uncertain row named more than the first reason: %s", got)
		}
	})
}

func verifiedPreconditionCandidate() Claim {
	return Claim{Check: CheckPreconditionNotUsed, Subject: "xds.NewGRPCServer", Role: RoleDecisive,
		Status: StatusVerified, Reason: "advisory precondition xds.NewGRPCServer: quoted in details",
		Quote: "HTTP/2 servers created with xds.NewGRPCServer() to accept an RPC may allow authorization bypass."}
}

func TestPreconditionHintRendersTheVerifiedClaimAndTheModelsCitation(t *testing.T) {
	obs := map[string]Observation{
		"obs-7": {ID: "obs-7", Kind: KindSearch, Args: map[string]any{"subject": "NewGRPCServer(", "scope": "first_party"}},
		"obs-2": {ID: "obs-2", Kind: KindSearch, Args: map[string]any{"subject": "xds.NewGRPCServer", "scope": "first_party"}},
		"obs-9": {ID: "obs-9", Kind: KindSearch, Args: map[string]any{"subject": "RouteAndProcess", "scope": "all_go"}},
	}
	hint := preconditionHint([]Claim{verifiedPreconditionCandidate()}, obs)
	for _, want := range []string{
		"The runtime verified the advisory's precondition form for xds.NewGRPCServer " +
			"(advisory precondition xds.NewGRPCServer: quoted in details).",
		`"check":"precondition_not_used","observations":["obs-2","obs-7"],"quote":"HTTP/2 servers created with xds.NewGRPCServer() to accept an RPC may allow authorization bypass.","role":"decisive","subject":"xds.NewGRPCServer"`,
		"Keep the cited observation.",
		"answer requires_configuration",
		"The precondition form does not need the vulnerable code to be absent or not live; " +
			"do not restate a symbol-level negative for it.",
	} {
		if !strings.Contains(hint, want) {
			t.Fatalf("precondition hint lacks %q:\n%s", want, hint)
		}
	}
	uncited := preconditionHint([]Claim{verifiedPreconditionCandidate()}, nil)
	if !strings.Contains(uncited, `"observations":[]`) ||
		!strings.Contains(uncited, "Cite a search of the token over first_party") {
		t.Fatalf("a hint without the model's measurement must ask for the citation: %s", uncited)
	}
	if preconditionHint(nil, obs) != "" {
		t.Fatal("no verified candidate rendered a hint")
	}

	envelope := decodeCommitContinuation(t, commitFeedback(verifiedAnswer{Policy: PolicyResult{
		Reasons: []string{"the missing presence claim"},
	}}, hint, nil, Env{}))
	if envelope.Commit.PreconditionHint != hint ||
		!strings.HasPrefix(envelope.Commit.Instruction, "Read precondition_hint before answering. ") ||
		!strings.Contains(envelope.Commit.Instruction, "answer uncertain only with the missing fact named") {
		t.Fatalf("commit turn = %s, want the hint carried ahead of the selected row", envelope.Commit.Instruction)
	}
}

func TestEvidenceRepairFeedbackCarriesThePreconditionHint(t *testing.T) {
	answer := verifiedAnswer{Claims: []Claim{{Role: RoleDecisive, Status: StatusRefuted, Check: CheckSymbolAbsent,
		Subject: "RouteAndProcess", Scope: ScopeAllGo, Reason: "symbol is live"}}}
	rendered, ok := evidenceRepairFeedback(answer, map[string]Observation{},
		preconditionHint([]Claim{verifiedPreconditionCandidate()}, nil))
	if !ok {
		t.Fatal("evidenceRepairFeedback reported nothing to repair")
	}
	for _, want := range []string{
		`"precondition_hint":"The runtime verified the advisory's precondition form for xds.NewGRPCServer`,
		`"instruction":"Read precondition_hint before answering. `,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("repair turn lacks %q:\n%s", want, rendered)
		}
	}
}

func TestAdvisoryPreconditionSentenceKeepsVersionsAndFileNamesInside(t *testing.T) {
	adv := &Advisory{Details: "A flaw in google.golang.org/grpc v1.58.2. HTTP/2 servers created with " +
		"xds.NewGRPCServer() allow internal/transport/http2_server.go to accept an RPC. Fixed in v1.82.2."}
	sentence, ok := advisoryPreconditionSentence(adv, "xds.NewGRPCServer")
	if !ok || sentence != "HTTP/2 servers created with xds.NewGRPCServer() allow internal/transport/http2_server.go to accept an RPC." {
		t.Fatalf("sentence = %q (ok=%v)", sentence, ok)
	}
	if _, ok := advisoryPreconditionSentence(adv, "grpc.NewClient"); ok {
		t.Fatal("a token the advisory does not name produced a sentence")
	}
}

func TestEvidenceRepairFeedbackCarriesObligationsAndGeneratorLimit(t *testing.T) {
	const generatorSentence = "govulncheck cannot see a generator's output, so that claim cannot verify here: " +
		"role it supporting or drop it, and decide with the lexical forms (for a negative: absence of every " +
		"advisory path over all_go, or the symbol_absent / symbol_not_live pair)."
	failed := func(role ClaimRole, reason string) Claim {
		return Claim{
			ID:      "c1",
			Role:    role,
			Status:  StatusUnverified,
			Reason:  reason,
			Check:   CheckGovulncheckUnreachable,
			Subject: "CVE-2024-0001",
			Scope:   ScopeAllGo,
		}
	}
	decode := func(t *testing.T, answer verifiedAnswer) (evidenceFeedbackEnvelope, string) {
		t.Helper()
		rendered, ok := evidenceRepairFeedback(answer, map[string]Observation{}, "")
		if !ok {
			t.Fatal("evidenceRepairFeedback reported nothing to repair")
		}
		var envelope evidenceFeedbackEnvelope
		if err := json.Unmarshal([]byte(rendered), &envelope); err != nil {
			t.Fatalf("evidence feedback is not JSON: %v\n%s", err, rendered)
		}
		return envelope, rendered
	}

	t.Run("generator veto", func(t *testing.T) {
		envelope, rendered := decode(t, verifiedAnswer{
			Claims: []Claim{failed(RoleDecisive, govulncheckGeneratorReason)},
		})
		if !strings.HasPrefix(envelope.Instruction, evidenceRepairInstruction+" ") ||
			!strings.Contains(envelope.Instruction, generatorSentence) {
			t.Fatalf("generator repair instruction = %q", envelope.Instruction)
		}
		if envelope.Unmeasured != "" || strings.Contains(rendered, `"unmeasured"`) {
			t.Fatalf("a generator repair without obligations carried unmeasured: %s", rendered)
		}
	})

	t.Run("obligations", func(t *testing.T) {
		envelope, _ := decode(t, verifiedAnswer{
			Claims: []Claim{failed(RoleDecisive, "the runtime measured the opposite")},
			Policy: continuationObligations(),
		})
		for _, want := range []string{
			"- example.com/dep: unmeasured path example.com/dep/sub (symbols Run)",
			"measure absence of the path over all_go",
		} {
			if !strings.Contains(envelope.Unmeasured, want) {
				t.Fatalf("repair unmeasured = %q, want %q", envelope.Unmeasured, want)
			}
		}
		if envelope.Instruction != evidenceRepairInstruction {
			t.Fatalf("repair with obligations extended the instruction: %q", envelope.Instruction)
		}
	})

	t.Run("neither", func(t *testing.T) {
		envelope, rendered := decode(t, verifiedAnswer{
			Claims: []Claim{failed(RoleDecisive, "the runtime measured the opposite")},
		})
		if envelope.Unmeasured != "" || strings.Contains(rendered, `"unmeasured"`) {
			t.Fatalf("a plain repair carried unmeasured: %s", rendered)
		}
		if envelope.Instruction != evidenceRepairInstruction {
			t.Fatalf("plain repair instruction = %q, want the previous text", envelope.Instruction)
		}
	})

	t.Run("supporting generator reason does not extend", func(t *testing.T) {
		envelope, _ := decode(t, verifiedAnswer{
			Claims: []Claim{
				failed(RoleDecisive, "the runtime measured the opposite"),
				failed(RoleSupporting, govulncheckGeneratorReason),
			},
		})
		if strings.Contains(envelope.Instruction, "cannot see a generator's output") {
			t.Fatalf("a supporting generator reason extended the repair: %q", envelope.Instruction)
		}
	})
}

func TestRunFallbackAfterPrimaryError(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	const primaryFailure = "primary response unavailable"
	for _, tc := range []struct {
		name    string
		replies []Reply
		want    Verdict
	}{
		{"verified", fallbackVulnerableReplies(), VerdictExploitable},
		{"unresolved", []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}, VerdictUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := Run(context.Background(), Config{
				Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: t.TempDir()},
				Completer:   &scriptedTriageCompleter{errs: []error{fmt.Errorf("%s", primaryFailure)}},
				HTTP:        client,
				CacheDir:    t.TempDir(),
				Fallbacks:   []FallbackSpec{{Model: "second", Completer: &scriptedTriageCompleter{replies: tc.replies}}},
				Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
			})
			if err != nil {
				t.Fatal(err)
			}
			if d.Verdict != tc.want || len(d.Fallbacks) != 1 {
				t.Fatalf("verdict = %s, fallbacks = %d, want %s and one fallback", d.Verdict, len(d.Fallbacks), tc.want)
			}
			if tc.want == VerdictUnknown {
				if !strings.Contains(d.Error, primaryFailure) {
					t.Fatalf("decision error = %q, want primary failure", d.Error)
				}
			} else if d.Error != "" || !strings.Contains(d.Warning, primaryFailure) || !d.Policy.Accepted {
				t.Fatalf("error = %q, warning = %q, accepted = %t", d.Error, d.Warning, d.Policy.Accepted)
			}
		})
	}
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

// leanTriageGatedFixtureRepo is the fallback fixture for the requires_*
// answer: a vendored advisory package reached inside a false-default opt-in
// condition, so the runtime can verify both the gate and the call.
func leanTriageGatedFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import (
	"flag"

	"example.com/vulnlib"
)

var enableBeta = flag.Bool("enable-beta", false, "")

func ServeAgent() {
	if flag.GetBool("enable-beta") {
		vuln.Run()
	}
}
`)
	return repo
}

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
	return fallbackGatedReplies(CategoryRequiresConfiguration)
}

// fallbackGatedReplies is the same quote-and-presence form under any
// requires_* category, so a test can pair two negative categories that agree on
// the verdict.
func fallbackGatedReplies(category Category) []Reply {
	return []Reply{
		{Content: `{"tool":"read","args":{"path":"main.go","start":1,"end":20},"why":"quote the gate"}`},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
		{Content: `{"final":{"category":"` + string(category) + `","confidence":"high",` +
			`"summary":"The call site is gated by first-party configuration.",` +
			`"claims":[` +
			`{"id":"c1","statement":"main.go states the gate","role":"decisive",` +
			`"check":"quote","subject":"main.go","quote":"flag.GetBool(\"enable-beta\")","observations":["obs-1"]},` +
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
	run := func(t *testing.T, specs []FallbackSpec, wantCategories []Category) *Decision {
		t.Helper()
		repo := leanTriageGatedFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		out := filepath.Join(t.TempDir(), "out")
		primary := &scriptedTriageCompleter{replies: []Reply{
			{Content: fallbackUncertainFinal},
			{Content: fallbackUncertainFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: out},
			Completer:   primary,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Fallbacks:   specs,
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Verdict != VerdictUnknown {
			t.Fatalf("verdict = %s, want UNKNOWN when accepted verdicts disagree", d.Verdict)
		}
		if d.Policy.Accepted {
			t.Fatalf("top-level policy accepted a conflicting answer: %+v", d.Policy)
		}
		if !strings.HasPrefix(d.Summary, "I could not settle the reachability question.") {
			t.Fatalf("summary = %q, want the primary's unaccepted summary kept", d.Summary)
		}
		if len(d.Claims) != 0 || len(d.RuntimeObservations) != 0 {
			t.Fatalf("decision evidence = %v / %v, want the primary's unaccepted evidence kept", d.Claims, d.RuntimeObservations)
		}
		if d.Model.Requested != "" {
			t.Fatalf("decision model = %+v, want the primary's model kept", d.Model)
		}
		if len(d.Fallbacks) != 2 || !d.Fallbacks[0].Accepted || !d.Fallbacks[1].Accepted {
			t.Fatalf("fallback results = %+v, want both accepted", d.Fallbacks)
		}
		for i, want := range wantCategories {
			fb := d.Fallbacks[i]
			if fb.Category != want || fb.Verdict != want.Verdict() {
				t.Fatalf("fallback[%d] = %s/%s, want %s/%s", i, fb.Category, fb.Verdict, want, want.Verdict())
			}
			if len(fb.Claims) == 0 {
				t.Fatalf("fallback[%d] retained no verified claims: %+v", i, fb)
			}
			for _, c := range fb.Claims {
				if c.Status != StatusVerified {
					t.Fatalf("fallback[%d] claim %s = %s (%s), want VERIFIED", i, c.ID, c.Status, c.Reason)
				}
			}
		}
		wantQuestion := fmt.Sprintf("accepted fallback investigators disagree: 0:%s (%s), 1:%s (%s)",
			specs[0].Model, wantCategories[0], specs[1].Model, wantCategories[1])
		questionSeen := false
		for _, q := range d.OpenQuestions {
			if q == wantQuestion {
				questionSeen = true
			}
		}
		if !questionSeen {
			t.Fatalf("open questions = %v, want %q", d.OpenQuestions, wantQuestion)
		}

		raw, err := os.ReadFile(filepath.Join(out, decisionJSONName))
		if err != nil {
			t.Fatalf("read decision.json: %v", err)
		}
		var stored Decision
		if err := json.Unmarshal(raw, &stored); err != nil {
			t.Fatalf("decision.json: %v", err)
		}
		if stored.Verdict != VerdictUnknown || stored.Policy.Accepted {
			t.Fatalf("decision.json = %s/%+v, want UNKNOWN with no accepted policy", stored.Verdict, stored.Policy)
		}
		if len(stored.Fallbacks) != 2 {
			t.Fatalf("decision.json fallbacks = %d, want both investigators", len(stored.Fallbacks))
		}
		for i := range stored.Fallbacks {
			if !stored.Fallbacks[i].Accepted || len(stored.Fallbacks[i].Claims) == 0 {
				t.Fatalf("decision.json lost fallback[%d]'s accepted evidence: %+v", i, stored.Fallbacks[i])
			}
		}

		card, err := os.ReadFile(filepath.Join(out, "decision.md"))
		if err != nil {
			t.Fatalf("read decision.md: %v", err)
		}
		for i, want := range wantCategories {
			heading := fmt.Sprintf("### Second investigator %d: %s (%s, %s)",
				i, specs[i].Model, want, want.Verdict())
			if !strings.Contains(string(card), heading) {
				t.Fatalf("decision.md missing %q:\n%s", heading, card)
			}
		}
		for _, want := range []string{"Run occurs in first-party code", "main.go states the gate", wantQuestion} {
			if !strings.Contains(string(card), want) {
				t.Fatalf("decision.md missing %q:\n%s", want, card)
			}
		}
		return d
	}

	t.Run("vulnerable listed first", func(t *testing.T) {
		d := run(t, []FallbackSpec{
			{Model: "vulnerable-model", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
			{Model: "gated-model", Completer: &scriptedTriageCompleter{replies: fallbackRequiresConfigurationReplies()}},
		}, []Category{CategoryVulnerable, CategoryRequiresConfiguration})
		if d.Category != CategoryUncertain {
			t.Fatalf("category = %s, want the primary's unaccepted category kept", d.Category)
		}
	})

	t.Run("requires_configuration listed first", func(t *testing.T) {
		d := run(t, []FallbackSpec{
			{Model: "gated-model", Completer: &scriptedTriageCompleter{replies: fallbackRequiresConfigurationReplies()}},
			{Model: "vulnerable-model", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
		}, []Category{CategoryRequiresConfiguration, CategoryVulnerable})
		if d.Category != CategoryUncertain {
			t.Fatalf("category = %s, want the primary's unaccepted category kept", d.Category)
		}
	})
}

func TestRunFallbacksAgree(t *testing.T) {
	run := func(t *testing.T, repo string, specs []FallbackSpec) *Decision {
		t.Helper()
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

	t.Run("two accepted positives", func(t *testing.T) {
		d := run(t, leanTriageFixtureRepo(t), []FallbackSpec{
			{Model: "positive-a", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
			{Model: "positive-b", Completer: &scriptedTriageCompleter{replies: fallbackVulnerableReplies()}},
		})
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s/%+v, want the first accepted positive", d.Verdict, d.Category, d.Policy)
		}
		if want := "[fallback positive-a] First-party code calls the affected vulnlib.Run."; d.Summary != want {
			t.Fatalf("summary = %q, want the first investigator's %q", d.Summary, want)
		}
		if d.Model.Requested != "positive-a" {
			t.Fatalf("decision model = %+v, want the first investigator", d.Model)
		}
		if len(d.Claims) != 2 || d.Claims[0].Check != CheckOccurrence || d.Claims[1].Check != CheckModuleVersion {
			t.Fatalf("published claims = %+v, want the first investigator's two claims", d.Claims)
		}
		if !reflect.DeepEqual(d.Claims, d.Fallbacks[0].Claims) {
			t.Fatalf("published claims = %+v, want the first investigator's %+v", d.Claims, d.Fallbacks[0].Claims)
		}
		for _, c := range d.Claims {
			if c.Status != StatusVerified {
				t.Fatalf("claim %s = %s (%s), want VERIFIED", c.ID, c.Status, c.Reason)
			}
		}
	})

	t.Run("two negative categories", func(t *testing.T) {
		d := run(t, leanTriageGatedFixtureRepo(t), []FallbackSpec{
			{Model: "gated-a", Completer: &scriptedTriageCompleter{replies: fallbackRequiresConfigurationReplies()}},
			{Model: "env-b", Completer: &scriptedTriageCompleter{replies: fallbackGatedReplies(CategoryRequiresEnvironment)}},
		})
		if d.Fallbacks[1].Category != CategoryRequiresEnvironment {
			t.Fatalf("fallback[1] category = %s, want requires_environment", d.Fallbacks[1].Category)
		}
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s/%+v, want the first accepted negative", d.Verdict, d.Category, d.Policy)
		}
		if !strings.HasPrefix(d.Summary, "[fallback gated-a] ") {
			t.Fatalf("summary = %q, want the first investigator's prefix", d.Summary)
		}
		if d.Model.Requested != "gated-a" {
			t.Fatalf("decision model = %+v, want the first investigator", d.Model)
		}
		for _, q := range d.OpenQuestions {
			if strings.HasPrefix(q, "accepted fallback investigators disagree") {
				t.Fatalf("open questions = %v, want no conflict for agreeing verdicts", d.OpenQuestions)
			}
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

// TestRunAdvisoryIdentifiers carries the ordered request through intake: the
// decision records every given id on success and on failure, keeps the first
// id in the legacy cve field, and names the resolved record in advisory.id.
func TestRunAdvisoryIdentifiers(t *testing.T) {
	const goID = "GO-2024-0002"
	final := `{"final":{"category":"uncertain","confidence":"low",` +
		`"summary":"No verified evidence.","claims":[],"open_questions":[]}}`
	repo := leanTriageFixtureRepo(t)

	t.Run("success records the request and the resolving id", func(t *testing.T) {
		client := leanAdvisoryServerFor(t, goID, `{"id":"GO-2024-0002","summary":"list candidate"}`)
		stub := &scriptedTriageCompleter{replies: []Reply{{Content: final}}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-9999, " + goID, RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		wantIDs := []string{"CVE-2024-9999", goID}
		if got := strings.Join(d.Case.Identifiers, ","); got != strings.Join(wantIDs, ",") {
			t.Fatalf("case identifiers = %v, want %v", d.Case.Identifiers, wantIDs)
		}
		if d.Case.CVE != "CVE-2024-9999" {
			t.Fatalf("case cve = %q, want the first requested id", d.Case.CVE)
		}
		if d.Advisory == nil || d.Advisory.ID != goID {
			t.Fatalf("advisory = %+v, want the resolving id %s", d.Advisory, goID)
		}
	})

	t.Run("failure still records every requested identifier", func(t *testing.T) {
		client := leanAdvisoryServerFor(t, "CVE-2024-0001", leanTestOSV)
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-9999,CVE-2024-9998", RepoPath: repo},
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !strings.Contains(d.Error, "load advisory") || !strings.Contains(d.Error, "CVE-2024-9999") {
			t.Fatalf("decision error = %q, want the first identifier's failure", d.Error)
		}
		wantIDs := []string{"CVE-2024-9999", "CVE-2024-9998"}
		if got := strings.Join(d.Case.Identifiers, ","); got != strings.Join(wantIDs, ",") {
			t.Fatalf("case identifiers = %v, want %v", d.Case.Identifiers, wantIDs)
		}
		if d.Case.CVE != "CVE-2024-9999" {
			t.Fatalf("case cve = %q, want the first requested id", d.Case.CVE)
		}
		if d.Advisory != nil {
			t.Fatalf("advisory = %+v, want none on a failed lookup", d.Advisory)
		}
	})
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

// lazyAbsentRepo is a vendored snapshot whose module graph requires the
// advisory module but whose Go files never import it: all_go covers the build
// closure and the absence is a verified lexical negative there.
func lazyAbsentRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeLeanTriageFile(t, dir, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, dir, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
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
{"osv":{"id":"CVE-2024-0001","aliases":["GO-2024-0001"],"affected":[{"package":{"ecosystem":"Go","name":"example.com/vulnlib"},"ecosystem_specific":{"imports":[{"path":"example.com/vulnlib","symbols":["Run"]}]}}]}}
{"finding":{"osv":"CVE-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib","function":"Run","position":{"filename":"run.go","line":10}},{"module":"example.com/product","function":"ServeAgent","position":{"filename":"main.go","line":5}}]}}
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
	if strings.HasPrefix(d.Summary, "[runtime] ") {
		t.Fatalf("an established model release proof was replaced by the runtime: %q", d.Summary)
	}
	for _, c := range d.Claims {
		if strings.HasPrefix(c.ID, "rt-") {
			t.Fatalf("an established model release proof gained runtime claim %s", c.ID)
		}
	}
}

// releaseClosureAdvisory is one Go affected entry at v1.3.0, outside the
// advisory's fixed range, with the requested symbol list.
func releaseClosureAdvisory(symbols ...string) *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2024-0001",
		Summary:       "vulnlib command injection",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   symbols,
		}},
	}
}

func releaseClosureRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.3.0
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func ServeAgent() {
	vulnlib.Run("x")
}
`)
	return repo
}

func releaseClosureVendoredRepo(t *testing.T, body string) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.3.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.3.0
## explicit; go 1.22
example.com/vulnlib
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func ServeAgent() {
	vulnlib.Run("x")
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", body)
	return repo
}

func cacheReleaseClosureAdvisory(t *testing.T, cacheDir string, adv *Advisory) {
	t.Helper()
	raw, err := json.Marshal(adv)
	if err != nil {
		t.Fatalf("marshal advisory: %v", err)
	}
	path := filepath.Join(cacheDir, "advisory", advisoryFileID(adv.ID)+advisoryCacheSuffix)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("advisory cache dir: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("advisory cache: %v", err)
	}
}

func runReleaseClosure(t *testing.T, repo, cacheDir string, adv *Advisory, replies []Reply, cfg Config) *Decision {
	t.Helper()
	cacheReleaseClosureAdvisory(t, cacheDir, adv)
	cfg.Case = Case{CVE: adv.ID, RepoPath: repo, OutDir: cfg.Case.OutDir}
	cfg.Completer = &scriptedTriageCompleter{replies: replies}
	cfg.CacheDir = cacheDir
	if cfg.Govulncheck.Mode == "" {
		cfg.Govulncheck.Mode = GovulncheckModeOff
	}
	d, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	return d
}

func claimForSubject(d *Decision, check CheckKind, subject string) *Claim {
	for i := range d.Claims {
		if d.Claims[i].Check == check && strings.TrimSpace(d.Claims[i].Subject) == subject {
			return &d.Claims[i]
		}
	}
	return nil
}

// openQuestionNames reports whether one open question contains every wanted
// fragment.
func openQuestionNames(questions []string, wants ...string) bool {
	for _, q := range questions {
		matched := true
		for _, want := range wants {
			if !strings.Contains(q, want) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// TestRunReleaseClosure covers the runtime release proof at the publication
// boundary: an abstention or an otherwise rejected answer is replaced when the
// complete verified proof covers every entry, a partial one records the
// uncovered module without publishing anything, and an already accepted
// answer is complete before the proof runs.
func TestRunReleaseClosure(t *testing.T) {
	uncertain := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}

	t.Run("uncertain answer closes", func(t *testing.T) {
		adv := releaseClosureAdvisory("Run")
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), adv, uncertain, Config{})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryCodeNotPresent || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want NOT_AFFECTED code_not_present", d.Verdict, d.Category, d.Policy)
		}
		if !strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("summary = %q, want the runtime prefix", d.Summary)
		}
		if !basisContains(d.Policy.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", d.Policy.Basis)
		}
		version := claimForSubject(d, CheckModuleVersion, "example.com/vulnlib")
		if version == nil || version.Status != StatusVerified || version.Want != "v1.3.0" ||
			version.VersionStatus != VersionNotAffected {
			t.Fatalf("runtime module_version = %+v", version)
		}
		symbol := claimForSubject(d, CheckSymbolAbsent, "Run")
		if symbol == nil || symbol.Status != StatusVerified || symbol.Scope != ScopeFirstParty {
			t.Fatalf("runtime symbol_absent = %+v", symbol)
		}
	})

	t.Run("accepted code_not_reachable is kept", func(t *testing.T) {
		adv := releaseClosureAdvisory("Run")
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "main.go", "package product\n\nfunc ServeAgent() {}\n")
		replies := []Reply{
			{Content: `{"tool":"search","args":{"subject":"example.com/vulnlib","scope":"all_go"},"why":"show the package is absent"}`},
			{Content: `{"final":{"category":"code_not_reachable","confidence":"high",` +
				`"summary":"Nothing in the build closure imports the package.",` +
				`"claims":[{"id":"c1","statement":"example.com/vulnlib is absent from all Go files",` +
				`"role":"decisive","check":"absence","subject":"example.com/vulnlib",` +
				`"scope":"all_go","observations":["obs-1"]}],"open_questions":[]}}`},
		}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		// A settled answer is complete: every runtime step returns on
		// Accepted, so the release proof cannot replace the category the
		// model already proved.
		if d.Verdict != VerdictNotAffected || d.Category != CategoryCodeNotReachable || !d.Policy.Accepted {
			t.Fatalf("verdict/category = %s/%s (policy %+v, warning %q), want the accepted proposal",
				d.Verdict, d.Category, d.Policy, d.Warning)
		}
		if d.Policy.Closed != "" {
			t.Fatalf("closed = %q, want no runtime closure after an accepted answer", d.Policy.Closed)
		}
		if !basisContains(d.Policy.Basis, "lexical:import_absence_all_go (checkout only)") {
			t.Fatalf("basis = %v, want the model's lexical import absence", d.Policy.Basis)
		}
	})

	t.Run("vendored identical bytes close", func(t *testing.T) {
		const body = "package vuln\n\nfunc Run(s string) {\n\t_ = s\n}\n"
		repo := releaseClosureVendoredRepo(t, body)
		cacheDir := t.TempDir()
		writeLeanTriageFile(t, cacheDir, "gomod/example.com/vulnlib@v1.3.0/vuln.go", body)
		d := runReleaseClosure(t, repo, cacheDir, releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryCodeNotPresent || d.Verdict != VerdictNotAffected {
			t.Fatalf("verdict/category = %s/%s, want the vendored release proof", d.Verdict, d.Category)
		}
		release := claimForSubject(d, CheckReleaseCodeMatches, "example.com/vulnlib")
		if release == nil || release.Status != StatusVerified {
			t.Fatalf("runtime release_code_matches = %+v", release)
		}
	})

	t.Run("vendored different bytes do not close", func(t *testing.T) {
		repo := releaseClosureVendoredRepo(t, "package vuln\n\nfunc Run(s string) {\n\t_ = s\n}\n")
		cacheDir := t.TempDir()
		writeLeanTriageFile(t, cacheDir, "gomod/example.com/vulnlib@v1.3.0/vuln.go",
			"package vuln\n\nfunc Run(s string) {\n\t_ = s + s\n}\n")
		d := runReleaseClosure(t, repo, cacheDir, releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("verdict/category = %s/%s, want the original abstention", d.Verdict, d.Category)
		}
		if strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("patched vendor tree closed the case: %q", d.Summary)
		}
		if claimForSubject(d, CheckReleaseCodeMatches, "example.com/vulnlib") != nil {
			t.Fatal("a failed release measurement became evidence")
		}
		if !openQuestionNames(d.OpenQuestions, "release_code_matches") {
			t.Fatalf("open questions = %v, want the failed release requirement named", d.OpenQuestions)
		}
	})

	t.Run("vendored identical release closes over a first-party New declaration", func(t *testing.T) {
		const body = "package vuln\n\nfunc Run(s string) {\n\t_ = s\n}\n"
		repo := releaseClosureVendoredRepo(t, body)
		writeLeanTriageFile(t, repo, "new.go", "package product\n\nfunc New() {}\n")
		cacheDir := t.TempDir()
		writeLeanTriageFile(t, cacheDir, "gomod/example.com/vulnlib@v1.3.0/vuln.go", body)
		d := runReleaseClosure(t, repo, cacheDir, releaseClosureAdvisory("New"), uncertain, Config{})
		if d.Category != CategoryCodeNotPresent || d.Verdict != VerdictNotAffected || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the vendored release proof", d.Verdict, d.Category, d.Policy)
		}
		if !basisContains(d.Policy.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", d.Policy.Basis)
		}
		release := claimForSubject(d, CheckReleaseCodeMatches, "example.com/vulnlib")
		if release == nil || release.Status != StatusVerified {
			t.Fatalf("runtime release_code_matches = %+v", release)
		}
	})

	t.Run("unvendored present symbol stays open and names the requirement", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "new.go", "package product\n\nfunc New() {}\n")
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("New"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("an unvendored present symbol closed: %s/%s", d.Verdict, d.Category)
		}
		if !openQuestionNames(d.OpenQuestions, "symbol_absent", "New", "example.com/vulnlib") {
			t.Fatalf("open questions = %v, want the failed symbol requirement named", d.OpenQuestions)
		}
	})

	t.Run("replaced module does not close", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.3.0

replace example.com/vulnlib => ../vulnlib
`)
		writeLeanTriageFile(t, repo, "main.go", "package product\n\nfunc ServeAgent() {}\n")
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a replaced module closed the case: %s/%s", d.Verdict, d.Category)
		}
	})

	t.Run("present vulnerable symbol blocks the code proof", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "run.go", "package product\n\nfunc Run() {}\n")
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a present symbol closed the release form: %s/%s", d.Verdict, d.Category)
		}
	})

	t.Run("package-qualified symbol cannot hide a bare declaration", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "run.go", "package product\n\nfunc ServeAgent() {}\n")
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("vulnlib.ServeAgent"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a qualified symbol spelling closed over the bare declaration: %s/%s", d.Verdict, d.Category)
		}
	})

	t.Run("partial coverage records the uncovered module", func(t *testing.T) {
		adv := releaseClosureAdvisory("Run")
		adv.Affected = append(adv.Affected, AffectedPackage{
			Ecosystem: "Go",
			Package:   "example.com/affected",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}},
		})
		// The second entry's module must be selected for the product to own
		// an obligation: a module outside the build is closed by absence, not
		// reported as uncovered. The selected release lies inside the range,
		// so the release form cannot clear it.
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/affected v0.9.0
	example.com/vulnlib v1.3.0
)
`)
		d := runReleaseClosure(t, repo, t.TempDir(), adv, uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a partial release proof decided the case: %s/%s", d.Verdict, d.Category)
		}
		if d.Policy.Accepted || len(d.Policy.Reasons) == 0 {
			t.Fatalf("original policy was not preserved: %+v", d.Policy)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "example.com/affected") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the uncovered module named", d.OpenQuestions)
		}
	})

	t.Run("an unresolved named path blocks closure and is named", func(t *testing.T) {
		adv := releaseClosureAdvisory("Run")
		adv.Affected[0].ImportPaths = []string{"example.com/unresolved/pkg"}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), adv, uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("an unresolved import path was dropped: %s/%s", d.Verdict, d.Category)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "example.com/unresolved/pkg") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the unresolved path named", d.OpenQuestions)
		}
	})

	t.Run("a go.work snapshot is not closed", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "go.work", "go 1.22\n\nuse .\n")
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a go.work snapshot was closed: %s/%s", d.Verdict, d.Category)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "go.work") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the workspace reason", d.OpenQuestions)
		}
	})

	t.Run("a GOWORK file blocks closure", func(t *testing.T) {
		workspace := filepath.Join(t.TempDir(), "go.work")
		if err := os.WriteFile(workspace, []byte("go 1.22\n"), 0o644); err != nil {
			t.Fatalf("write go.work: %v", err)
		}
		t.Setenv("GOWORK", workspace)
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory("Run"), uncertain, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a GOWORK snapshot was closed: %s/%s", d.Verdict, d.Category)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "go.work") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the workspace reason", d.OpenQuestions)
		}
	})

	t.Run("a model release proof on go.work is rejected", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		writeLeanTriageFile(t, repo, "go.work", "go 1.22\n\nuse .\n")
		proof := `{"final":{"category":"code_not_present","confidence":"high",` +
			`"summary":"the installed release is outside the affected ranges",` +
			`"claims":[` +
			`{"id":"c1","statement":"vulnlib is installed at v1.3.0",` +
			`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
			`"want":"v1.3.0","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run is not declared in first-party code",` +
			`"role":"decisive","check":"symbol_absent","subject":"Run",` +
			`"scope":"first_party","observations":["obs-2"]}` +
			`],"open_questions":[]}}`
		replies := []Reply{
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
			{Content: `{"tool":"symbols","args":{"subject":"Run","scope":"first_party"},"why":"measure the symbol"}`},
			{Content: proof},
			{Content: proof},
		}
		d := runReleaseClosure(t, repo, t.TempDir(), releaseClosureAdvisory("Run"), replies, Config{})
		if d.Policy.Accepted || d.Verdict != VerdictUnknown || d.Category != CategoryCodeNotPresent {
			t.Fatalf("a workspace release proof was accepted: %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		version := claimForSubject(d, CheckModuleVersion, "example.com/vulnlib")
		if version == nil || version.Status != StatusUnverified || version.Reason != workspaceSelectionReason {
			t.Fatalf("workspace module_version = %+v, want UNVERIFIED with %q", version, workspaceSelectionReason)
		}
		if !hasReason(d.Policy.Reasons, "decisive claims unverified") {
			t.Fatalf("policy reasons = %v, want the unverified veto", d.Policy.Reasons)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "go.work") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the workspace reason", d.OpenQuestions)
		}
	})

	t.Run("an uncertain answer with the complete proof is closed", func(t *testing.T) {
		proofFinal := `{"final":{"category":"uncertain","confidence":"low",` +
			`"summary":"the release proof is already measured",` +
			`"claims":[` +
			`{"id":"c1","statement":"vulnlib is installed at v1.3.0, outside the affected ranges",` +
			`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
			`"want":"v1.3.0","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run is not declared in first-party code",` +
			`"role":"decisive","check":"symbol_absent","subject":"Run",` +
			`"scope":"first_party","observations":["obs-2"]}` +
			`],"open_questions":[]}}`
		replies := []Reply{
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
			{Content: `{"tool":"symbols","args":{"subject":"Run","scope":"first_party"},"why":"measure the symbol"}`},
			{Content: proofFinal},
			{Content: proofFinal},
		}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory("Run"), replies, Config{})
		if d.Category != CategoryCodeNotPresent || !strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("an already-complete proof was not published: %s %q", d.Category, d.Summary)
		}
		if len(d.Claims) != 2 {
			t.Fatalf("claims = %d, want the original two and no synthesized duplicate", len(d.Claims))
		}
	})

	t.Run("an already-proven partial set still records the question", func(t *testing.T) {
		adv := releaseClosureAdvisory("Run")
		adv.Affected[0].ImportPaths = []string{"example.com/unresolved/pkg"}
		proofFinal := `{"final":{"category":"uncertain","confidence":"low",` +
			`"summary":"one module is proven, one path is unresolved",` +
			`"claims":[` +
			`{"id":"c1","statement":"vulnlib is installed at v1.3.0, outside the affected ranges",` +
			`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
			`"want":"v1.3.0","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run is not declared in first-party code",` +
			`"role":"decisive","check":"symbol_absent","subject":"Run",` +
			`"scope":"first_party","observations":["obs-2"]}` +
			`],"open_questions":[]}}`
		replies := []Reply{
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
			{Content: `{"tool":"symbols","args":{"subject":"Run","scope":"first_party"},"why":"measure the symbol"}`},
			{Content: proofFinal},
			{Content: proofFinal},
		}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), adv, replies, Config{})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a zero-candidate partial proof decided: %s/%s", d.Verdict, d.Category)
		}
		if len(d.Claims) != 2 {
			t.Fatalf("original claims changed: %+v", d.Claims)
		}
		found := false
		for _, q := range d.OpenQuestions {
			if strings.Contains(q, "example.com/unresolved/pkg") {
				found = true
			}
		}
		if !found {
			t.Fatalf("open questions = %v, want the partial-coverage question", d.OpenQuestions)
		}
	})

	t.Run("decision.json carries the runtime observations", func(t *testing.T) {
		symbols := make([]string, 12)
		for i := range symbols {
			symbols[i] = fmt.Sprintf("RuntimeSymbol%02d", i)
		}
		out := filepath.Join(t.TempDir(), "out")
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory(symbols...),
			uncertain, Config{Case: Case{OutDir: out}})
		if d.Category != CategoryCodeNotPresent {
			t.Fatalf("category = %s, want the runtime release proof", d.Category)
		}
		raw, err := os.ReadFile(filepath.Join(out, "decision.json"))
		if err != nil {
			t.Fatalf("read decision.json: %v", err)
		}
		var reread Decision
		if err := json.Unmarshal(raw, &reread); err != nil {
			t.Fatalf("decision.json: %v", err)
		}
		if len(reread.RuntimeObservations) == 0 {
			t.Fatalf("decision.json carries no runtime observations: %s", raw)
		}
		cited := map[string]bool{}
		for _, c := range reread.Claims {
			for _, id := range c.Observations {
				cited[id] = true
			}
		}
		for _, o := range reread.RuntimeObservations {
			if !strings.HasPrefix(o.ID, "rt-") || o.Kind == "" || o.Hash == "" || o.Args == nil {
				t.Fatalf("incomplete runtime observation = %+v", o)
			}
			if !cited[o.ID] {
				t.Fatalf("runtime observation %s is not cited by a claim", o.ID)
			}
		}
	})

	t.Run("capped seeds do not cap the runtime proof", func(t *testing.T) {
		symbols := make([]string, 12)
		for i := range symbols {
			symbols[i] = fmt.Sprintf("Symbol%02d", i)
		}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory(symbols...), uncertain, Config{})
		if d.Category != CategoryCodeNotPresent || d.Verdict != VerdictNotAffected {
			t.Fatalf("verdict/category = %s/%s, want the complete runtime proof", d.Verdict, d.Category)
		}
		for _, symbol := range symbols {
			c := claimForSubject(d, CheckSymbolAbsent, symbol)
			if c == nil || c.Status != StatusVerified {
				t.Fatalf("symbol %s missing from the runtime proof: %+v", symbol, c)
			}
		}
	})

	t.Run("package cap does not omit an advisory module", func(t *testing.T) {
		repo := t.TempDir()
		var requires strings.Builder
		adv := &Advisory{SchemaVersion: AdvisorySchemaVersion, ID: "CVE-2024-0001", Summary: "multi-module"}
		modules := []string{"example.com/vulnlib"}
		for i := 2; i <= 5; i++ {
			modules = append(modules, fmt.Sprintf("example.com/dep%d", i))
		}
		for _, module := range modules {
			fmt.Fprintf(&requires, "require %s v1.3.0\n", module)
			adv.Affected = append(adv.Affected, AffectedPackage{
				Ecosystem: "Go",
				Package:   module,
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
				Symbols:   []string{"Run"},
			})
		}
		writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\n"+requires.String())
		writeLeanTriageFile(t, repo, "main.go", "package product\n\nfunc ServeAgent() {}\n")
		d := runReleaseClosure(t, repo, t.TempDir(), adv, uncertain, Config{})
		if d.Category != CategoryCodeNotPresent || d.Verdict != VerdictNotAffected {
			t.Fatalf("verdict/category = %s/%s, want every advisory module covered", d.Verdict, d.Category)
		}
		for _, module := range modules {
			c := claimForSubject(d, CheckModuleVersion, module)
			if c == nil || c.Status != StatusVerified || c.Want != "v1.3.0" {
				t.Fatalf("module %s missing from the runtime proof: %+v", module, c)
			}
		}
	})

	t.Run("a lazy reachable trace blocks the closure", func(t *testing.T) {
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), lazyGovulncheckSymbolStream)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory("Run"), replies,
			Config{Govulncheck: GovulncheckConfig{Mode: GovulncheckModeLazy, Bin: bin, Timeout: time.Minute}})
		if d.Category != CategoryUncertain || d.Verdict != VerdictUnknown {
			t.Fatalf("a reachable trace was overridden: %s/%s", d.Verdict, d.Category)
		}
		reachable := claimForSubject(d, CheckGovulncheckReachable, "CVE-2024-0001")
		if reachable == nil || reachable.Status != StatusVerified {
			t.Fatalf("reachable claim = %+v, want the late verified trace", reachable)
		}
	})

	t.Run("a repaired answer still closes", func(t *testing.T) {
		const failed = `{"final":{"category":"uncertain","confidence":"low",` +
			`"summary":"evidence did not verify",` +
			`"claims":[{"id":"bad","statement":"Run is declared","role":"decisive",` +
			`"check":"symbol_present","subject":"Run","scope":"first_party","observations":[]}],` +
			`"open_questions":[]}}`
		replies := []Reply{{Content: failed}, {Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, releaseClosureRepo(t), t.TempDir(), releaseClosureAdvisory("Run"), replies, Config{})
		if d.Category != CategoryCodeNotPresent || !strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("repaired answer was not closed: %s %q", d.Category, d.Summary)
		}
	})

	t.Run("a fallback publishes the runtime decision", func(t *testing.T) {
		const failed = `{"final":{"category":"uncertain","confidence":"low",` +
			`"summary":"no verified evidence",` +
			`"claims":[{"id":"bad","statement":"Run is declared","role":"decisive",` +
			`"check":"symbol_present","subject":"Run","scope":"first_party","observations":[]}],` +
			`"open_questions":[]}}`
		primary := &scriptedTriageCompleter{replies: []Reply{{Content: failed}, {Content: failed}}}
		fallback := &scriptedTriageCompleter{replies: uncertain}
		cacheDir := t.TempDir()
		cacheReleaseClosureAdvisory(t, cacheDir, releaseClosureAdvisory("Run"))
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2024-0001", RepoPath: releaseClosureRepo(t)},
			Completer:   primary,
			CacheDir:    cacheDir,
			Fallbacks:   []FallbackSpec{{Model: "fallback-model", Completer: fallback}},
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Verdict != VerdictNotAffected || d.Category != CategoryCodeNotPresent || !d.Policy.Accepted {
			t.Fatalf("fallback did not publish the runtime decision: %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if !strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("summary = %q, want the runtime marker before any fallback marker", d.Summary)
		}
		if d.Model.Requested != "fallback-model" {
			t.Fatalf("published model = %q, want the fallback that decided", d.Model.Requested)
		}
		if len(d.Fallbacks) != 1 || !d.Fallbacks[0].Accepted {
			t.Fatalf("fallbacks = %+v, want the accepted runtime decision", d.Fallbacks)
		}
	})

	t.Run("a failed supporting duplicate does not discard fresh proof", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		adv := releaseClosureAdvisory("Run")
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
		failed := Claim{
			ID: "failed", Role: RoleSupporting, Status: StatusUnverified,
			Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.3.0",
		}
		answer := verifiedAnswer{
			Category: CategoryUncertain,
			Summary:  "abstained",
			Claims:   []Claim{failed},
			Policy:   PolicyResult{Reasons: []string{"uncertain"}},
		}
		applyReleaseClosure(context.Background(), env, adv, map[string]Observation{}, &answer)
		if answer.Category != CategoryCodeNotPresent {
			t.Fatalf("a failed supporting duplicate discarded the runtime proof: %s %+v", answer.Category, answer.Policy)
		}
		kept, fresh := false, false
		for _, c := range answer.Claims {
			if c.ID == "failed" && c.Status == StatusUnverified {
				kept = true
			}
			if c.Check == CheckModuleVersion && c.Status == StatusVerified {
				fresh = true
			}
		}
		if !kept || !fresh {
			t.Fatalf("claims = %+v, want the failed claim kept beside the fresh proof", answer.Claims)
		}
	})

	t.Run("prose-only version evidence cannot carry coverage", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		adv := &Advisory{
			SchemaVersion: AdvisorySchemaVersion,
			ID:            "CVE-2024-0001",
			Summary:       "prose-only module path",
			Details:       "The exploit requires `example.com/prose-token`.",
			Affected: []AffectedPackage{{
				Ecosystem:   "Go",
				Package:     "example.com/prose-token/sub",
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
				ImportPaths: []string{"example.com/prose-token/structured"},
				Symbols:     []string{"Run"},
			}},
		}
		graph := &ModuleGraph{
			MainPath: "example.com/product",
			Source:   "gomod",
			Modules:  []Module{{Path: "example.com/prose-token", Version: "v1.3.0"}},
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
		proseVersion := Claim{
			ID: "prose", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckModuleVersion, Subject: "example.com/prose-token", Want: "v1.3.0",
			VersionStatus: VersionNotAffected,
		}
		symbol := Claim{
			ID: "symbol", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckSymbolAbsent, Subject: "Run", Scope: ScopeAllGo,
		}
		absence := Claim{
			ID: "absence", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckAbsence, Subject: "example.com/prose-token/structured", Scope: ScopeAllGo,
		}
		answer := verifiedAnswer{
			Category: CategoryUncertain,
			Summary:  "abstained",
			Claims:   []Claim{proseVersion, symbol, absence},
			Policy:   PolicyResult{Reasons: []string{"uncertain"}},
		}
		applyReleaseClosure(context.Background(), env, adv, map[string]Observation{}, &answer)
		if answer.Category != CategoryUncertain || answer.Policy.Accepted ||
			strings.HasPrefix(answer.Summary, "[runtime] ") {
			t.Fatalf("a prose-only version claim satisfied coverage: %s %+v", answer.Category, answer.Policy)
		}
	})

	t.Run("runtime publishes exactly the policy release basis", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		adv := releaseClosureAdvisory("Run")
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
		version := Claim{
			ID: "v", Role: RoleSupporting, Status: StatusVerified,
			Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.3.0",
			VersionStatus: VersionNotAffected,
		}
		symbol := Claim{
			ID: "s", Role: RoleSupporting, Status: StatusVerified,
			Check: CheckSymbolAbsent, Subject: "Run", Scope: ScopeFirstParty,
		}
		answer := verifiedAnswer{
			Category: CategoryUncertain,
			Summary:  "abstained",
			Claims:   []Claim{version, symbol},
			Policy:   PolicyResult{Reasons: []string{"uncertain"}},
		}
		applyReleaseClosure(context.Background(), env, adv, map[string]Observation{}, &answer)
		want := []string{"module_version:not_affected (supporting claims)"}
		if answer.Category != CategoryCodeNotPresent || !answer.Policy.Accepted ||
			!reflect.DeepEqual(answer.Policy.Basis, want) {
			t.Fatalf("runtime policy = %s %+v, want basis %v", answer.Category, answer.Policy, want)
		}
	})

	t.Run("a not_affected version does not carry a positive; closure still closes", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		adv := releaseClosureAdvisory("Run")
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
		ctx := context.Background()
		obs := map[string]Observation{}
		record := func(id string, kind ObservationKind, args map[string]any) {
			result, hash, err := ExecuteObservation(ctx, env, kind, args)
			if err != nil {
				t.Fatalf("ExecuteObservation(%s): %v", kind, err)
			}
			obs[id] = Observation{ID: id, Kind: kind, Args: args, Result: result, Hash: hash}
		}
		record("s1", KindSearch, map[string]any{"subject": "Run", "scope": string(ScopeFirstParty)})
		record("m1", KindModules, map[string]any{"path": "example.com/vulnlib"})
		claims := verifyClaimsForCategory(ctx, env, CategoryVulnerable, []Claim{
			{ID: "occ", Role: RoleDecisive, Check: CheckOccurrence, Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"s1"}},
			{ID: "ver", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.3.0", Observations: []string{"m1"}},
		}, obs)
		answer := verifiedAnswer{
			Category: CategoryVulnerable,
			Summary:  "first-party code calls the vulnerable symbol",
			Claims:   claims,
			Policy:   decide(CategoryVulnerable, claims, adv, nil),
		}
		if answer.Policy.Accepted {
			t.Fatalf("a known not_affected version carried a positive: %+v", answer.Policy)
		}
		if !strings.Contains(strings.Join(answer.Policy.Reasons, " "), "vulnerable needs the module version and the reachability from one advisory entry") {
			t.Fatalf("positive rejection = %v, want the entry-eligibility reason", answer.Policy.Reasons)
		}
		applyReleaseClosure(ctx, env, adv, obs, &answer)
		if answer.Category != CategoryCodeNotPresent || !answer.Policy.Accepted {
			t.Fatalf("accepted positive was not replaced: %s %+v", answer.Category, answer.Policy)
		}
		if !strings.HasPrefix(answer.Summary, "[runtime] ") {
			t.Fatalf("summary = %q, want the runtime prefix", answer.Summary)
		}
		if !basisContains(answer.Policy.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want the release basis", answer.Policy.Basis)
		}
		if len(answer.Claims) < 3 {
			t.Fatalf("runtime proof not appended: %+v", answer.Claims)
		}
	})

	t.Run("interrupted or blocked closure leaves the answer intact", func(t *testing.T) {
		repo := releaseClosureRepo(t)
		adv := releaseClosureAdvisory("Run")
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
		obs := map[string]Observation{}
		base := verifiedAnswer{
			Category: CategoryUncertain,
			Summary:  "abstained",
			Claims: []Claim{{
				ID: "probe", Role: RoleDecisive, Check: CheckModuleVersion,
				Subject: "example.com/vulnlib", Want: "v1.3.0", Status: StatusVerified,
				VersionStatus: VersionNotAffected,
			}},
			Policy: PolicyResult{Reasons: []string{"uncertain"}},
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		got := base
		got.Claims = append([]Claim(nil), base.Claims...)
		applyReleaseClosure(cancelled, env, adv, obs, &got)
		if !reflect.DeepEqual(got, base) {
			t.Fatalf("an interrupted closure mutated the answer:\n got %+v\nwant %+v", got, base)
		}
		blocked := base
		blocked.Claims = append([]Claim{{
			ID: "reach", Role: RoleSupporting, Status: StatusVerified,
			Check: CheckGovulncheckReachable, Subject: "CVE-2024-0001",
		}}, base.Claims...)
		got = blocked
		got.Claims = append([]Claim(nil), blocked.Claims...)
		applyReleaseClosure(context.Background(), env, adv, obs, &got)
		if !reflect.DeepEqual(got, blocked) {
			t.Fatalf("a supporting reachable trace did not block closure:\n got %+v\nwant %+v", got, blocked)
		}
	})
}

// gateRunRepo writes a vendored product whose only reaching call sits inside
// a condition testing an opt-in flag with the requested literal default.
func gateRunRepo(t *testing.T, defaultOn bool) string {
	t.Helper()
	repo := reachingVendoredRepo(t)
	value := "false"
	if defaultOn {
		value = "true"
	}
	writeLeanTriageFile(t, repo, "main.go", fmt.Sprintf(`package product

import "example.com/vulnlib"

var enableBeta = flag.Bool("enable-beta", %s, "")

func ServeAgent() {
	if flag.GetBool("enable-beta") {
		vuln.Run()
	}
}
`, value))
	return repo
}

// configGateRunRepo places the false-default flag registration in a config
// package; the condition in main reads it through the import alias.
func configGateRunRepo(t *testing.T) string {
	t.Helper()
	repo := reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "config/config.go", `package config

import "flag"

var EnableBeta = flag.Bool("enable-beta", false, "")
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import (
	"example.com/product/config"
	"example.com/vulnlib"
)

func ServeAgent() {
	if config.GetBool("enable-beta") {
		vuln.Run()
	}
}
`)
	return repo
}

// prerequisiteRunRepo writes a vendored product with a reaching function and
// no opt-in condition. Its reaching-function line is never a gate.
func prerequisiteRunRepo(t *testing.T) string {
	t.Helper()
	repo := reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func ServeAgent() {
	vuln.Run()
}
`)
	return repo
}

// gateTestOSV names the advisory package and a required mechanism in prose.
const gateTestOSV = `{
  "id": "CVE-2024-0001",
  "summary": "vulnlib command injection",
  "details": "The exploit requires ` + "`example.com/mechanism/authz`" + `.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vulnlib"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/vulnlib", "symbols": ["Run"]}]}
    }
  ]
}`

func runGateCase(t *testing.T, repo, osv string, replies []Reply) *Decision {
	t.Helper()
	client := leanAdvisoryServerFor(t, "CVE-2024-0001", osv)
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   &scriptedTriageCompleter{replies: replies},
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return d
}

func TestRunGateVerdicts(t *testing.T) {
	readMain := `{"tool":"read","args":{"path":"main.go","start":1,"end":30},"why":"read the gate site"}`
	searchRun := `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"find the vulnerable call"}`
	modules := `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`
	searchPrerequisite := `{"tool":"search","args":{"subject":"example.com/mechanism/authz","scope":"all_go"},"why":"measure the prerequisite"}`
	gatedFinal := `{"final":{"category":"requires_configuration","confidence":"high",` +
		`"summary":"The only reaching call is behind a false-default option.",` +
		`"claims":[` +
		`{"id":"c1","statement":"the option encloses the vulnerable call","role":"decisive",` +
		`"check":"quote","subject":"main.go","quote":"flag.GetBool(\"enable-beta\")","observations":["obs-1"]},` +
		`{"id":"c2","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]}` +
		`],"open_questions":[]}}`
	vulnerableFinal := `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"First-party code calls the affected vulnlib.Run and no gate disables it.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
		`{"id":"c2","statement":"vulnlib is installed at an affected version","role":"decisive",` +
		`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
		`],"open_questions":[]}}`
	reachingFinal := `{"final":{"category":"requires_dependency","confidence":"high",` +
		`"summary":"The reaching function requires a mechanism the build closure does not contain.",` +
		`"claims":[` +
		`{"id":"c1","statement":"ServeAgent is the reaching function","role":"decisive",` +
		`"check":"quote","subject":"main.go","quote":"func ServeAgent() {","observations":["obs-1"]},` +
		`{"id":"c2","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]},` +
		`{"id":"c3","statement":"the advisory prerequisite has no occurrence","role":"decisive",` +
		`"check":"absence","subject":"example.com/mechanism/authz","scope":"all_go","observations":["obs-3"]}` +
		`],"open_questions":[]}}`
	quoteClaim := func(d *Decision, id string) Claim {
		t.Helper()
		for _, c := range d.Claims {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("claim %s missing from %+v", id, d.Claims)
		return Claim{}
	}

	t.Run("false-default opt-in gate closes", func(t *testing.T) {
		d := runGateCase(t, gateRunRepo(t, false), leanTestOSV, []Reply{
			{Content: readMain}, {Content: searchRun}, {Content: gatedFinal},
		})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if c := quoteClaim(d, "c1"); !c.GateVerified || !strings.HasSuffix(c.Reason, "; runtime: opt-in flag gate verified") {
			t.Fatalf("gate claim = %+v, want the verified narrow-gate annotation", c)
		}
	})

	t.Run("config-package opt-in gate closes", func(t *testing.T) {
		final := `{"final":{"category":"requires_configuration","confidence":"high",` +
			`"summary":"The only reaching call is behind a false-default config flag.",` +
			`"claims":[` +
			`{"id":"c1","statement":"the config flag encloses the vulnerable call","role":"decisive",` +
			`"check":"quote","subject":"main.go","quote":"config.GetBool(\"enable-beta\")","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]}` +
			`],"open_questions":[]}}`
		d := runGateCase(t, configGateRunRepo(t), leanTestOSV, []Reply{
			{Content: readMain}, {Content: searchRun}, {Content: final},
		})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if c := quoteClaim(d, "c1"); !c.GateVerified || !strings.HasSuffix(c.Reason, "; runtime: opt-in flag gate verified") {
			t.Fatalf("gate claim = %+v, want the verified narrow-gate annotation", c)
		}
	})

	t.Run("true-default feature stays exploitable", func(t *testing.T) {
		d := runGateCase(t, gateRunRepo(t, true), leanTestOSV, []Reply{
			{Content: searchRun}, {Content: modules}, {Content: vulnerableFinal},
		})
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
	})

	t.Run("forced gate on a true default is annotated, not rejected", func(t *testing.T) {
		d := runGateCase(t, gateRunRepo(t, true), leanTestOSV, []Reply{
			{Content: readMain}, {Content: searchRun}, {Content: gatedFinal},
		})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if c := quoteClaim(d, "c1"); c.GateVerified || !strings.HasSuffix(c.Reason, "; runtime: quote verified; the gate is not machine-verified") {
			t.Fatalf("gate claim = %+v, want the unverified gate annotation and admission", c)
		}
	})

	t.Run("failed R1 fact does not veto a valid gate", func(t *testing.T) {
		repo := gateRunRepo(t, false)
		writeLeanTriageFile(t, repo, "notes.go", "package product\n\nconst guard = \"example.com/mechanism/authz\"\n")
		final := `{"final":{"category":"requires_configuration","confidence":"high",` +
			`"summary":"The opt-in gate blocks the call; the R1 search is a report fact.",` +
			`"claims":[` +
			`{"id":"c1","statement":"the flag condition encloses the call","role":"decisive",` +
			`"check":"quote","subject":"main.go","quote":"flag.GetBool(\"enable-beta\")","observations":["obs-1"]},` +
			`{"id":"c2","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]},` +
			`{"id":"c3","statement":"the advisory prerequisite has no occurrence","role":"decisive",` +
			`"check":"absence","subject":"example.com/mechanism/authz","scope":"all_go","observations":["obs-3"]}` +
			`],"open_questions":[]}}`
		d := runGateCase(t, repo, gateTestOSV, []Reply{
			{Content: readMain}, {Content: searchRun}, {Content: searchPrerequisite}, {Content: final},
		})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if c := quoteClaim(d, "c3"); c.Role != RoleDecisive || c.Status != StatusRefuted {
			t.Fatalf("R1 fact = role %s status %s, want the submitted role and the fact-level refutation", c.Role, c.Status)
		}
		if d.Error != "" {
			t.Fatalf("a failed R1 fact triggered repair/error: %q", d.Error)
		}
	})

	t.Run("non-gate quote and prerequisite absence are admitted with annotation", func(t *testing.T) {
		d := runGateCase(t, prerequisiteRunRepo(t), gateTestOSV, []Reply{
			{Content: readMain}, {Content: searchRun}, {Content: searchPrerequisite}, {Content: reachingFinal},
		})
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresDependency || !d.Policy.Accepted {
			t.Fatalf("decision = %s/%s accepted=%v reasons=%v", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if c := quoteClaim(d, "c1"); c.GateVerified || !strings.HasSuffix(c.Reason, "; runtime: quote verified; the gate is not machine-verified") {
			t.Fatalf("quote claim = %+v, want the unverified gate annotation and admission", c)
		}
		if c := quoteClaim(d, "c3"); c.Role != RoleDecisive {
			t.Fatalf("prerequisite absence role = %s, want the submitted decisive role", c.Role)
		}
	})
}

// --- control check (E6/E7) ----------------------------------------------

const controlHitOSV = `{
  "id": "CVE-2027-0001",
  "summary": "vulnlib command injection; MinVersion is the safe setting",
  "details": "The Run function does not escape input.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vulnlib"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/vulnlib", "symbols": ["Run"]}]}
    }
  ],
  "references": []
}`

const controlPlainOSV = `{
  "id": "CVE-2027-0002",
  "summary": "vulnlib command injection",
  "details": "The Run function does not escape input.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vulnlib"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/vulnlib", "symbols": ["Run"]}]}
    }
  ],
  "references": []
}`

// controlHitFixtureRepo is leanTriageFixtureRepo plus a first-party
// MinVersion occurrence, the advisory prose's control token.
func controlHitFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := leanTriageFixtureRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import vulnlib "example.com/vulnlib"

const MinVersion = "1.2"

func ServeAgent() {
	vulnlib.Run()
}
`)
	return repo
}

// controlArgFixtureRepo has no control token in the advisory prose, but the
// reaching call receives one argument from a proven first-party builder and
// one from a config-tagged field.
func controlArgFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := leanTriageFixtureRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import vulnlib "example.com/vulnlib"

type version string

type serverConfig struct {
	MinVersion version `+"`yaml:\"min_version\"`"+`
}

func ServeAgent(cfg serverConfig) {
	vulnlib.Run(buildConfig(), cfg.MinVersion)
}

func buildConfig() string {
	return "x"
}
`)
	return repo
}

// controlVulnerableFinal is an accepted vulnerable proposal: a first-party
// occurrence of the advisory symbol plus the affected module version.
func controlVulnerableFinal(occurrenceID, moduleID string) string {
	return fmt.Sprintf(`{"final":{"category":"vulnerable","confidence":"high",`+
		`"summary":"First-party code calls the affected vulnlib.Run.",`+
		`"claims":[`+
		`{"id":"c1","statement":"Run occurs in first-party code",`+
		`"role":"decisive","check":"occurrence","subject":"Run",`+
		`"scope":"first_party","observations":[%q]},`+
		`{"id":"c2","statement":"vulnlib is pinned at an affected version",`+
		`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",`+
		`"want":"v1.0.0","observations":[%q]}`+
		`],"open_questions":[]}}`, occurrenceID, moduleID)
}

// controlCheckTurns returns the control-check user turns in one call's
// transcript. The session repeats the transcript, so the last call shows every
// turn the run sent.
func controlCheckTurns(call triageScriptCall) []string {
	var out []string
	for _, m := range call.Messages {
		if m.Role == "user" && strings.Contains(m.Content, `"control_check"`) {
			out = append(out, m.Content)
		}
	}
	return out
}

// singleControlCheck asserts exactly one control-check turn was sent and
// decodes it.
func singleControlCheck(t *testing.T, stub *scriptedTriageCompleter) (controlCheckEnvelope, string) {
	t.Helper()
	if len(stub.calls) == 0 {
		t.Fatal("completer was never called")
	}
	turns := controlCheckTurns(stub.calls[len(stub.calls)-1])
	if len(turns) != 1 {
		t.Fatalf("control-check turns = %d, want exactly one", len(turns))
	}
	var envelope controlCheckEnvelope
	if err := json.Unmarshal([]byte(turns[0]), &envelope); err != nil {
		t.Fatalf("control-check turn is not JSON: %v\n%s", err, turns[0])
	}
	return envelope, turns[0]
}

func TestRunControlCheck(t *testing.T) {
	t.Run("hit-only positive is challenged once and the question recorded", func(t *testing.T) {
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		final := controlVulnerableFinal("obs-1", "obs-2")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call"}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"measure the version"}`},
			{Content: final},
			{Content: final},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if len(stub.calls) != 4 {
			t.Fatalf("provider calls = %d, want 3 primary and 1 control-check", len(stub.calls))
		}
		if d.Usage.LLMCalls != 4 || d.Usage.ToolCalls != 2 {
			t.Fatalf("usage = %+v, want 4 model calls and 2 tool calls", d.Usage)
		}
		if turns := controlCheckTurns(stub.calls[2]); len(turns) != 0 {
			t.Fatalf("the accepted answer was challenged before it was published: %v", turns)
		}
		envelope, raw := singleControlCheck(t, stub)
		if !strings.Contains(raw, `"hits":["MinVersion at main.go:5"]`) {
			t.Fatalf("control-check hits are not the ordered measured witness:\n%s", raw)
		}
		if !strings.Contains(raw, `"args":[]`) {
			t.Fatalf("a missing side must encode as [] not null:\n%s", raw)
		}
		if len(envelope.ControlCheck.Hits) != 1 || envelope.ControlCheck.Hits[0] != "MinVersion at main.go:5" {
			t.Fatalf("hits = %v", envelope.ControlCheck.Hits)
		}
		if len(envelope.ControlCheck.Args) != 0 {
			t.Fatalf("args = %v, want none", envelope.ControlCheck.Args)
		}
		const wantInstruction = "The advisory names MinVersion; first-party code sets or reads them at main.go:5, " +
			"and the reaching call receives none from none. Before answering vulnerable, decide whether a control " +
			"the product applies at that site, or the origin of that input, makes the vulnerability not " +
			"exploitable; if so answer the matching requires_* or *_protected category and quote the " +
			"construction or the configuration load. Reply with the complete final answer."
		if envelope.ControlCheck.Instruction != wantInstruction {
			t.Fatalf("control-check instruction = %q, want the spec text", envelope.ControlCheck.Instruction)
		}
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the retained positive", d.Verdict, d.Category, d.Policy)
		}
		wantQuestion := "control candidates were not addressed: MinVersion at main.go:5"
		if len(d.OpenQuestions) != 1 || d.OpenQuestions[0] != wantQuestion {
			t.Fatalf("open questions = %v, want %q", d.OpenQuestions, wantQuestion)
		}
	})

	t.Run("no signal means no continuation", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		final := controlVulnerableFinal("obs-1", "obs-2")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
			{Content: final},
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
		if len(stub.calls) != 3 {
			t.Fatalf("provider calls = %d, want no continuation", len(stub.calls))
		}
		if turns := controlCheckTurns(stub.calls[len(stub.calls)-1]); len(turns) != 0 {
			t.Fatalf("a case without measures issued a control turn: %v", turns)
		}
		if len(d.OpenQuestions) != 0 {
			t.Fatalf("open questions = %v, want none", d.OpenQuestions)
		}
		if !d.Policy.Accepted {
			t.Fatalf("policy = %+v", d.Policy)
		}
	})

	t.Run("argument-only signal carries the builder and configuration field", func(t *testing.T) {
		repo := controlArgFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0002", controlPlainOSV)
		final := controlVulnerableFinal("obs-1", "obs-2")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
			{Content: final},
			{Content: final},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0002", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 4 {
			t.Fatalf("provider calls = %d, want 3 primary and 1 control-check", len(stub.calls))
		}
		envelope, raw := singleControlCheck(t, stub)
		if !strings.Contains(raw, `"hits":[]`) {
			t.Fatalf("a missing hit side must encode as []:\n%s", raw)
		}
		wantArgs := []string{
			"arg 1: buildConfig() <- call first-party call buildConfig at main.go:15 (reaching call main.go:12)",
			"arg 2: cfg.MinVersion <- field configuration field cfg.MinVersion (reaching call main.go:12)",
		}
		if !reflect.DeepEqual(envelope.ControlCheck.Args, wantArgs) {
			t.Fatalf("args = %v, want %v", envelope.ControlCheck.Args, wantArgs)
		}
		for _, want := range []string{
			"The advisory names none; first-party code sets or reads them at none, and the reaching call receives arg 1: buildConfig(), arg 2: cfg.MinVersion",
			"from first-party call buildConfig at main.go:15 (reaching call main.go:12), configuration field cfg.MinVersion (reaching call main.go:12).",
		} {
			if !strings.Contains(envelope.ControlCheck.Instruction, want) {
				t.Fatalf("instruction lacks %q: %s", want, envelope.ControlCheck.Instruction)
			}
		}
		wantQuestion := "control candidates were not addressed: arg 1 at main.go:15, arg 2 at main.go:12"
		if len(d.OpenQuestions) != 1 || d.OpenQuestions[0] != wantQuestion {
			t.Fatalf("open questions = %v, want %q", d.OpenQuestions, wantQuestion)
		}
	})

	t.Run("verified replacement replaces the positive", func(t *testing.T) {
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: `{"tool":"read","args":{"path":"main.go","start":1,"end":20}}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
			{Content: controlVulnerableFinal("obs-1", "obs-3")},
			{Content: `{"final":{"category":"requires_environment","confidence":"high",` +
				`"summary":"The control is loaded from configuration; trust in that configuration is an assumption.",` +
				`"claims":[` +
				`{"id":"q1","statement":"MinVersion is set at the reaching site","role":"decisive",` +
				`"check":"quote","subject":"main.go","quote":"vulnlib.Run()","observations":["obs-2"]},` +
				`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
				`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]}` +
				`],"open_questions":[]}}`},
		}}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 5 {
			t.Fatalf("provider calls = %d, want one control turn", len(stub.calls))
		}
		if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresEnvironment || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the replacement", d.Verdict, d.Category, d.Policy)
		}
		if len(d.OpenQuestions) != 0 {
			t.Fatalf("a successful mitigation kept the control question: %v", d.OpenQuestions)
		}
		var quote *Claim
		for i := range d.Claims {
			if d.Claims[i].Check == CheckQuote {
				quote = &d.Claims[i]
			}
		}
		if quote == nil || quote.Status != StatusVerified || !quote.ControlOnPath {
			t.Fatalf("control quote = %+v, want verified and on the reaching path", quote)
		}
	})

	failedFinal := controlVulnerableFinal("obs-1", "obs-2")
	primaryReplies := []Reply{
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
		{Content: failedFinal},
	}
	runControlFailure := func(t *testing.T, replies []Reply, errs []error, wantWarning string, wantCalls, wantTools int) *Decision {
		t.Helper()
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		stub := &scriptedTriageCompleter{replies: replies, errs: errs}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != wantCalls {
			t.Fatalf("provider calls = %d, want %d", len(stub.calls), wantCalls)
		}
		if d.Usage.ToolCalls != wantTools {
			t.Fatalf("tool calls = %d, want %d (the control turn executes no tool)", d.Usage.ToolCalls, wantTools)
		}
		if !strings.Contains(d.Warning, "control-check continuation failed") || !strings.Contains(d.Warning, wantWarning) {
			t.Fatalf("warning = %q, want the control failure %q", d.Warning, wantWarning)
		}
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("the previous positive was not retained: %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		wantQuestion := "control candidates were not addressed: MinVersion at main.go:5"
		if len(d.OpenQuestions) != 1 || d.OpenQuestions[0] != wantQuestion {
			t.Fatalf("open questions = %v, want the unresolved candidates", d.OpenQuestions)
		}
		return d
	}

	t.Run("tool request in the control turn fails without executing it", func(t *testing.T) {
		replies := append(append([]Reply(nil), primaryReplies...),
			Reply{Content: `{"tool":"read","args":{"path":"main.go","start":1,"end":5}}`})
		runControlFailure(t, replies, nil, "a final answer is required", 4, 2)
	})

	t.Run("invalid control reply keeps the prior answer", func(t *testing.T) {
		replies := append(append([]Reply(nil), primaryReplies...), Reply{Content: "not a JSON object"})
		runControlFailure(t, replies, nil, "final reply", 4, 2)
	})

	t.Run("provider failure keeps the prior answer", func(t *testing.T) {
		replies := append(append([]Reply(nil), primaryReplies...), Reply{})
		errs := []error{nil, nil, nil, fmt.Errorf("gateway down")}
		runControlFailure(t, replies, errs, "gateway down", 4, 2)
	})

	t.Run("exhausted budget sends no turn", func(t *testing.T) {
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		stub := &scriptedTriageCompleter{replies: append([]Reply(nil), primaryReplies...)}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			MaxLLMCalls: 3,
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("provider calls = %d, want no call beyond the budget", len(stub.calls))
		}
		if turns := controlCheckTurns(stub.calls[len(stub.calls)-1]); len(turns) != 0 {
			t.Fatalf("an unspendable turn entered the transcript: %v", turns)
		}
		if !strings.Contains(d.Warning, "control-check continuation failed") ||
			!strings.Contains(d.Warning, "completion budget exhausted") {
			t.Fatalf("warning = %q", d.Warning)
		}
		if d.Verdict != VerdictExploitable || !d.Policy.Accepted {
			t.Fatalf("previous positive lost: %s/%+v", d.Verdict, d.Policy)
		}
		wantQuestion := "control candidates were not addressed: MinVersion at main.go:5"
		if len(d.OpenQuestions) != 1 || d.OpenQuestions[0] != wantQuestion {
			t.Fatalf("open questions = %v", d.OpenQuestions)
		}
	})

	t.Run("valid replacement with a failed decisive claim is UNKNOWN", func(t *testing.T) {
		replies := append(append([]Reply(nil), primaryReplies...), Reply{Content: `{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"The installed version is the fixed one.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at the fixed version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v9.9.9","observations":["obs-2"]}` +
			`],"open_questions":[]}}`})
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		stub := &scriptedTriageCompleter{replies: replies}
		d, err := Run(context.Background(), Config{
			Case:        Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer:   stub,
			HTTP:        client,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 4 {
			t.Fatalf("provider calls = %d, want one control turn", len(stub.calls))
		}
		if d.Policy.Accepted || d.Verdict != VerdictUnknown {
			t.Fatalf("a failed decisive claim did not veto the replacement: %s/%+v", d.Verdict, d.Policy)
		}
		if d.Category != CategoryVulnerable {
			t.Fatalf("category = %s, want the model's replacement category preserved", d.Category)
		}
		var version *Claim
		for i := range d.Claims {
			if d.Claims[i].Check == CheckModuleVersion {
				version = &d.Claims[i]
			}
		}
		if version == nil || version.Status != StatusRefuted || version.Want != "v9.9.9" {
			t.Fatalf("failed decisive claim = %+v, want it published as REFUTED", version)
		}
		if len(d.OpenQuestions) != 0 {
			t.Fatalf("a rejected replacement kept the control question: %v", d.OpenQuestions)
		}
	})

	t.Run("positive reached through the lazy continuation is challenged after it", func(t *testing.T) {
		repo := controlHitFixtureRepo(t)
		client := leanAdvisoryServerFor(t, "CVE-2027-0001", controlHitOSV)
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), lazyGovulncheckSymbolStream)
		uncertain := `{"final":{"category":"uncertain","confidence":"low","summary":"not decided yet",` +
			`"claims":[{"id":"c1","statement":"explanation","role":"supporting","check":"other","subject":"none"}],` +
			`"open_questions":[]}}`
		vulnerable := controlVulnerableFinal("obs-1", "obs-2")
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
			{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
			{Content: uncertain},
			{Content: uncertain},
			{Content: vulnerable},
			{Content: vulnerable},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2027-0001", RepoPath: repo},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
			Govulncheck: GovulncheckConfig{
				Mode:    GovulncheckModeLazy,
				Bin:     bin,
				Timeout: time.Minute,
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(stub.calls) != 6 {
			t.Fatalf("provider calls = %d, want tools, commit, call-graph and the control turn", len(stub.calls))
		}
		if turns := controlCheckTurns(stub.calls[4]); len(turns) != 0 {
			t.Fatalf("the control check preempted the call-graph turn: %v", turns)
		}
		singleControlCheck(t, stub)
		if d.Verdict != VerdictExploitable || d.Category != CategoryVulnerable || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v, want the lazy positive", d.Verdict, d.Category, d.Policy)
		}
		wantQuestion := "control candidates were not addressed: MinVersion at main.go:5"
		if len(d.OpenQuestions) != 1 || d.OpenQuestions[0] != wantQuestion {
			t.Fatalf("open questions = %v, want the unresolved candidates", d.OpenQuestions)
		}
		if n := fakeGovulncheckScanCount(t, logPath); n != 1 {
			t.Fatalf("scans = %d, want exactly one", n)
		}
	})
}

// TestControlCheckFeedbackSignals pins what does and does not nominate the
// one challenge: a plain parameter, an untagged field, an unknown, a literal,
// a context or builder read and a zero-hit search never trigger alone.
func TestControlCheckFeedbackSignals(t *testing.T) {
	builder := &reachingDeclRef{path: "main.go", name: "build", declLine: 20, endLine: 22}
	noSignal := []Observation{
		{
			ID: "pre-1", Kind: KindRead,
			Args: map[string]any{"path": "main.go"},
			readMeta: &reachingReadMeta{
				callLine: 5,
				args: []reachingArg{
					{pos: 1, text: "x", kind: reachingArgUnknown, description: "parameter x", callLine: 5},
					{pos: 2, text: "1", kind: reachingArgLiteral, description: "basic literal", callLine: 5},
					{pos: 3, text: "cfg.Other", kind: reachingArgField, description: "field cfg.Other", callLine: 5},
				},
			},
		},
		{
			ID: "pre-2", Kind: KindSearch,
			Args:   map[string]any{"subject": "MinVersion", "scope": string(ScopeFirstParty)},
			Result: "search MinVersion first_party\nexample.com/vulnlib: no hits\n",
		},
		{
			ID: "pre-3", Kind: KindRead,
			Args: map[string]any{"path": "main.go"},
			readMeta: &reachingReadMeta{
				built: true,
				args:  []reachingArg{{pos: 1, text: "build()", kind: reachingArgCall, description: "first-party call build", builder: builder, callLine: 5}},
			},
		},
		{
			ID: "pre-4", Kind: KindRead,
			Args: map[string]any{"path": "main.go"},
			readMeta: &reachingReadMeta{
				context: true,
				args:    []reachingArg{{pos: 1, text: "cfg.TLS", kind: reachingArgField, description: "configuration field cfg.TLS", config: true, callLine: 5}},
			},
		},
		{
			ID: "obs-1", Kind: KindRead,
			Args: map[string]any{"path": "main.go"},
			readMeta: &reachingReadMeta{
				args: []reachingArg{{pos: 1, text: "cfg.TLS", kind: reachingArgField, description: "configuration field cfg.TLS", config: true, callLine: 5}},
			},
		},
	}
	if feedback, ok := controlCheckFeedbackFor(nil, noSignal); ok {
		t.Fatalf("a case without a measured signal nominated a challenge: %+v", feedback)
	}

	signal := append(append([]Observation(nil), noSignal...), Observation{
		ID: "pre-5", Kind: KindRead,
		Args: map[string]any{"path": "main.go"},
		readMeta: &reachingReadMeta{
			callLine: 5,
			args:     []reachingArg{{pos: 1, text: "build()", kind: reachingArgCall, description: "first-party call build", builder: builder, callLine: 5}},
		},
	})
	feedback, ok := controlCheckFeedbackFor(nil, signal)
	if !ok {
		t.Fatal("a proven first-party builder argument did not nominate a challenge")
	}
	if len(feedback.Hits) != 0 || len(feedback.Args) != 1 {
		t.Fatalf("feedback = %+v, want one argument source and no hits", feedback)
	}
	raw, err := json.Marshal(controlCheckEnvelope{ControlCheck: feedback})
	if err != nil {
		t.Fatalf("marshal feedback: %v", err)
	}
	if !strings.Contains(string(raw), `"hits":[]`) || strings.Contains(string(raw), `"hits":null`) {
		t.Fatalf("a missing hit side is not []: %s", raw)
	}
	if !strings.Contains(feedback.Instruction, "The advisory names none; first-party code sets or reads them at none, ") {
		t.Fatalf("empty substitutions are not prose 'none': %s", feedback.Instruction)
	}
	if got := feedback.question(); !strings.Contains(got, "arg 1 at main.go:20") {
		t.Fatalf("question = %q, want the builder declaration location", got)
	}
}
