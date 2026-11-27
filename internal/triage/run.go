package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultCaseTimeout = 10 * time.Minute

// evidenceRepairInstruction is the one continuation turn the runtime sends
// after a decisive claim failed replay. It names the two ways out — re-measure
// and cite, or drop the claim — and asks for a complete replacement answer.
const evidenceRepairInstruction = "The runtime re-ran your decisive claims. For each listed claim either " +
	"(a) cite the observation named in \"cite\" when present — it already measured exactly this check — " +
	"or run that exact measurement yourself (search/symbols with this subject and scope, modules with " +
	"this module path, read of this file) and cite its id, or (b) drop the claim. A REFUTED claim means " +
	"the runtime measured the opposite of the statement; correct the claim, and change the category only " +
	"if that correction changes your conclusion. Then reply with the complete corrected final answer."

// evidenceFeedbackItem is one decisive claim the verifier left REFUTED or
// UNVERIFIED. It restates the check verbatim so the model can re-run exactly
// that measurement instead of guessing which fact failed.
type evidenceFeedbackItem struct {
	ID      string       `json:"id"`
	Status  VerifyStatus `json:"status"`
	Reason  string       `json:"reason,omitempty"`
	Check   CheckKind    `json:"check"`
	Subject string       `json:"subject"`
	Scope   Scope        `json:"scope,omitempty"`
	// Cite names an existing observation that already measured this check,
	// so the model can repair the claim without another tool call.
	Cite string `json:"cite,omitempty"`
}

// evidenceFeedbackEnvelope is the user turn that starts an evidence repair.
type evidenceFeedbackEnvelope struct {
	EvidenceFeedback []evidenceFeedbackItem `json:"evidence_feedback"`
	Instruction      string                 `json:"instruction"`
}

// verifiedAnswer is one final answer after replay: exactly the decision fields
// the policy and the report consume.
type verifiedAnswer struct {
	Category      Category
	Confidence    string
	Summary       string
	Claims        []Claim
	OpenQuestions []string
	Policy        PolicyResult
}

// Run executes one triage case: intake, bounded model session, replay and
// verification of the cited claims, deterministic policy, then the report.
// Every failure still yields a Decision; a report write error is returned
// alongside that Decision.
func Run(ctx context.Context, cfg Config) (*Decision, error) {
	started := time.Now()
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.MaxToolCalls <= 0 {
		cfg.MaxToolCalls = defaultMaxToolCalls
	}
	if cfg.MaxLLMCalls <= 0 {
		cfg.MaxLLMCalls = defaultMaxLLMCalls
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultCaseTimeout
	}

	cve := strings.TrimSpace(cfg.Case.CVE)
	repoPath := strings.TrimSpace(cfg.Case.RepoPath)
	d := &Decision{
		SchemaVersion: SchemaVersion,
		Case: CaseInfo{
			CVE:      cve,
			RepoPath: repoPath,
			Commit:   strings.TrimSpace(cfg.Case.Commit),
		},
		Verdict:  VerdictUnknown,
		Category: CategoryUncertain,
		Model:    ModelInfo{Requested: strings.TrimSpace(cfg.Model)},
	}

	fail := func(err error) (*Decision, error) {
		d.Error = err.Error()
		d.ElapsedMS = time.Since(started).Milliseconds()
		var reportErr error
		if cfg.Case.OutDir != "" {
			reportErr = WriteReport(cfg.Case.OutDir, d)
			if reportErr != nil {
				logf(cfg, "triage: report: %v", reportErr)
			}
		}
		logf(cfg, "triage: %s: %v", cve, err)
		return d, reportErr
	}

	if cve == "" {
		return fail(fmt.Errorf("triage: CVE is required"))
	}
	if repoPath == "" {
		return fail(fmt.Errorf("triage: repository path is required"))
	}
	st, err := os.Stat(repoPath)
	if err != nil {
		return fail(fmt.Errorf("triage: repository path %s: %w", repoPath, err))
	}
	if !st.IsDir() {
		return fail(fmt.Errorf("triage: repository path %s is not a directory", repoPath))
	}
	root, err := filepath.EvalSymlinks(repoPath)
	if err != nil {
		return fail(fmt.Errorf("triage: resolve repository path %s: %w", repoPath, err))
	}
	// Every measurement and prompt path uses the resolved root, so a symlinked
	// snapshot is walked as its target; the decision keeps the caller's path.
	cfg.Case.RepoPath = root

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	adv, err := LoadAdvisory(runCtx, cfg.HTTP, cve, cfg.CacheDir)
	if err != nil {
		return fail(fmt.Errorf("triage: load advisory: %w", err))
	}
	d.Advisory = adv

	g, err := LoadModuleGraph(root)
	if err != nil {
		return fail(fmt.Errorf("triage: load module graph: %w", err))
	}
	d.Case.MainModule = g.MainPath
	d.Case.Vendored = g.Vendored
	// Dependency sources are advisory material, not a precondition: a module
	// that cannot be found is logged and left to the first-party measurements.
	cfg.Sources = MaterializeAdvisoryModules(runCtx, root, cfg.CacheDir, g, adv, cfg.DownloadModules, cfg.Log)
	env := Env{Repo: root, CacheDir: cfg.CacheDir, Sources: cfg.Sources, Advisory: adv}
	preStarted := time.Now()
	pre := PreMeasure(runCtx, env, adv, cfg.Log)
	logf(cfg, "triage: %s pre-measured %d observations in %s",
		cve, len(pre), time.Since(preStarted).Round(time.Millisecond))

	res, err := runSession(runCtx, cfg, adv, g, pre)
	if err != nil {
		if res != nil {
			d.Usage = res.Usage
			d.Model.Requested = firstNonEmpty(res.Model.Requested, d.Model.Requested)
			d.Model.Returned = res.Model.Returned
		}
		writeTranscript(cfg, res)
		return fail(err)
	}

	final := res.Final
	if final == nil {
		return fail(fmt.Errorf("triage: session finished without a final answer"))
	}
	d.setAnswer(verifyAnswer(runCtx, env, adv, final, res.Observations))

	// One evidence-repair round: a decisive claim the verifier could not
	// confirm earns the model a single turn to re-measure and cite it or drop
	// it. A failed continuation never discards the first answer: its verified
	// claims and policy outcome stay published, and the failure is recorded.
	if feedback, ok := evidenceRepairFeedback(d.Claims, res.Observations); ok {
		firstCategory := d.Category
		if cerr := res.Continue(runCtx, feedback); cerr != nil {
			d.Error = appendDecisionError(d.Error, "evidence repair failed: "+cerr.Error())
			logf(cfg, "triage: %s: evidence repair failed, keeping the first answer: %v", cve, cerr)
		} else if res.Final == nil {
			d.Error = appendDecisionError(d.Error, "evidence repair failed: session finished without a final answer")
		} else {
			d.setAnswer(verifyAnswer(runCtx, env, adv, res.Final, res.Observations))
			logf(cfg, "triage: %s: evidence repair replaced the %s answer with %s",
				cve, firstCategory, d.Category)
		}
	}
	d.Usage = res.Usage
	d.Model.Requested = firstNonEmpty(res.Model.Requested, d.Model.Requested)
	d.Model.Returned = res.Model.Returned

	if d.Policy.Accepted {
		d.Verdict = d.Category.Verdict()
	} else {
		d.Verdict = VerdictUnknown
	}
	// A run whose deadline passed before the verdict is not evidence: publish
	// UNKNOWN with the verified claims kept for the human reader.
	if err := runCtx.Err(); err != nil {
		d.Verdict = VerdictUnknown
		d.Error = "deadline exceeded"
		logf(cfg, "triage: %s: %v before the verdict; publishing UNKNOWN", cve, err)
	}
	logf(cfg, "triage: %s verdict=%s category=%s accepted=%t claims=%d",
		cve, d.Verdict, d.Category, d.Policy.Accepted, len(d.Claims))

	d.ElapsedMS = time.Since(started).Milliseconds()
	writeTranscript(cfg, res)
	if cfg.Case.OutDir != "" {
		if err := WriteReport(cfg.Case.OutDir, d); err != nil {
			return d, err
		}
	}
	return d, nil
}

// writeTranscript persists the session turns next to the decision. A failed
// transcript write is logged and never fails the run.
func writeTranscript(cfg Config, res *sessionResult) {
	if cfg.Case.OutDir == "" {
		return
	}
	msgs := res.Transcript()
	if len(msgs) == 0 {
		return
	}
	if err := WriteTranscript(cfg.Case.OutDir, msgs); err != nil {
		logf(cfg, "triage: transcript: %v", err)
	}
}

// evidenceRepairFeedback renders the continuation request for every decisive
// claim the verifier left REFUTED or UNVERIFIED. It reports false when nothing
// needs repair, so a clean answer never spends a turn.
func evidenceRepairFeedback(claims []Claim, obs map[string]Observation) (string, bool) {
	var items []evidenceFeedbackItem
	for i, c := range claims {
		if !isDecisive(c) || (c.Status != StatusRefuted && c.Status != StatusUnverified) {
			continue
		}
		items = append(items, evidenceFeedbackItem{
			ID:      claimLabel(c, i),
			Status:  c.Status,
			Reason:  c.Reason,
			Check:   c.Check,
			Subject: strings.TrimSpace(c.Subject),
			Scope:   c.Scope,
			Cite:    supportingObservation(c, obs),
		})
	}
	if len(items) == 0 {
		return "", false
	}
	raw, err := json.Marshal(evidenceFeedbackEnvelope{
		EvidenceFeedback: items,
		Instruction:      evidenceRepairInstruction,
	})
	if err != nil {
		// The envelope holds only strings and a string enum; encoding cannot
		// fail, and a broken request must not turn into a fabricated answer.
		return "", false
	}
	return string(raw), true
}

// verifyAnswer replays one final answer's claims and applies the policy. The
// model's category is kept even when the policy rejects it.
func verifyAnswer(ctx context.Context, env Env, adv *Advisory, final *finalAnswer, obs map[string]Observation) verifiedAnswer {
	category := final.Category
	if strings.TrimSpace(string(category)) == "" {
		category = CategoryUncertain
	}
	claims := VerifyClaims(ctx, env, final.Claims, obs)
	return verifiedAnswer{
		Category:      category,
		Confidence:    strings.TrimSpace(final.Confidence),
		Summary:       strings.TrimSpace(final.Summary),
		Claims:        claims,
		OpenQuestions: cleanStrings(final.OpenQuestions),
		Policy:        decide(category, claims, adv),
	}
}

// setAnswer publishes one verified answer on the decision. The verdict is
// derived separately, after any evidence repair.
func (d *Decision) setAnswer(a verifiedAnswer) {
	d.Category = a.Category
	d.Confidence = a.Confidence
	d.Summary = a.Summary
	d.Claims = a.Claims
	d.OpenQuestions = a.OpenQuestions
	d.Policy = a.Policy
}

// appendDecisionError adds a failure to the decision error without dropping an
// earlier one.
func appendDecisionError(base, extra string) string {
	base = strings.TrimSpace(base)
	if base == "" {
		return extra
	}
	return base + "; " + extra
}

func logf(cfg Config, format string, args ...any) {
	if cfg.Log != nil {
		cfg.Log(format, args...)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func cleanStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// supportingObservation returns the id of a recorded observation that measured
// exactly the claim's check, or "". The lowest pre-measured id wins so the
// repair can cite a fact the model already saw.
func supportingObservation(c Claim, obs map[string]Observation) string {
	best := ""
	for id, o := range obs {
		if o.Error != "" || !observationSupports(c, o) {
			continue
		}
		if best == "" || observationIDLess(id, best) {
			best = id
		}
	}
	return best
}

// observationIDLess orders pre-measured ids before tool ids, then by number.
func observationIDLess(a, b string) bool {
	pa, na := observationIDParts(a)
	pb, nb := observationIDParts(b)
	if pa != pb {
		return pa < pb
	}
	return na < nb
}

func observationIDParts(id string) (string, int) {
	i := strings.IndexByte(id, '-')
	if i < 0 {
		return id, 0
	}
	n, err := strconv.Atoi(id[i+1:])
	if err != nil {
		return id[:i], 0
	}
	return id[:i], n
}
