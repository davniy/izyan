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
	"sync"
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

// commitInstruction asks for a decisive answer when the model's summary states
// a conclusion but its claims do not carry it. It names the accepted forms
// once, briefly, so the model can restate what it already measured.
const commitInstruction = "Your summary states a conclusion but no decisive claim. " +
	"If your measurements support one category, answer with that category and the decisive claims in the forms the policy accepts: " +
	"vulnerable — module_version of a present advisory module plus a first-party occurrence of an advisory symbol or import path " +
	"(or symbol_live with the first-party import, or transitive_import with the first-party use); " +
	"code_not_present — absence of an advisory import or package path over all_go/vendor/repo plus module_version want=absent " +
	"or symbol_absent over that scope; " +
	"code_not_reachable — absence of an importable advisory import path in first_party/all_go plus symbol_absent in first_party; " +
	"vulnerable also — a verified govulncheck_reachable finding corroborating those lexical forms; code_not_reachable also — a verified govulncheck_unreachable finding " +
	"(cite the govulncheck observation); " +
	"requires_configuration / requires_dependency / requires_environment — quote of the gate from a first-party file " +
	"plus an occurrence or symbol_present of advisory code. " +
	"Otherwise keep uncertain. Reply with the complete final answer."

// fallbackMinTime is how much of the case deadline must remain before the
// second investigator runs.
const fallbackMinTime = 60 * time.Second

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
	// Every log line of the run carries the case name, so the lines of
	// parallel cases stay distinguishable in one stream.
	if cfg.Log != nil && cfg.Case.Name != "" {
		inner := cfg.Log
		name := cfg.Case.Name
		cfg.Log = func(format string, args ...any) {
			inner("triage: ["+name+"] "+strings.TrimPrefix(format, "triage: "), args...)
		}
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
	MaterializeFixedVersions(runCtx, root, cfg.CacheDir, g, adv, cfg.Sources, cfg.DownloadModules, cfg.Log)
	// The vendor/release comparison needs the published copy of the version
	// the product actually selected, not the fixed release.
	MaterializeInstalledReleases(runCtx, cfg.CacheDir, g, adv, cfg.Sources, cfg.DownloadModules, cfg.Log)
	env := Env{
		Repo:        root,
		CacheDir:    cfg.CacheDir,
		Sources:     cfg.Sources,
		Advisory:    adv,
		Govulncheck: cfg.Govulncheck,
		Graph:       g,
	}
	preStarted := time.Now()
	pre, gvScan := PreMeasure(runCtx, env, adv, cfg.Govulncheck, cfg.Log)
	env.GovulncheckScan = gvScan
	if gvScan != nil {
		reason := ""
		if gvScan.Reason != "" {
			reason = " reason=" + gvScan.Reason
		}
		logf(cfg, "triage: %s govulncheck status=%s findings=%d patterns=%q%s",
			cve, gvScan.Status, len(gvScan.Findings), gvScan.Patterns, reason)
	}
	logf(cfg, "triage: %s pre-measured %d observations in %s",
		cve, len(pre), time.Since(preStarted).Round(time.Millisecond))
	// The eager scan is part of pre-measurement only in always mode. A lazy
	// scan records its own duration, and a skipped one stays zero.
	if cfg.Govulncheck.Mode.effective() == GovulncheckModeAlways {
		d.Timing.ScanMS = time.Since(preStarted).Milliseconds()
	}

	// One evidence-repair round and one commit round run inside investigate:
	// each re-measures what the model already measured. A failed continuation
	// never discards the previous answer; its verified claims and policy
	// outcome stay published.
	modelStarted := time.Now()
	res, answer, warn, err := investigate(runCtx, cfg, env, adv, g, pre)
	d.Timing.ModelMS = time.Since(modelStarted).Milliseconds()
	if err != nil {
		if res != nil {
			d.Usage = res.Usage
			d.Model.Requested = firstNonEmpty(res.Model.Requested, d.Model.Requested)
			d.Model.Returned = res.Model.Returned
			d.Model.ReasoningEffort = firstNonEmpty(res.Model.ReasoningEffort, d.Model.ReasoningEffort)
		}
		writeTranscript(cfg, res)
		return fail(err)
	}
	if warn != "" {
		d.Warning = appendDecisionError(d.Warning, warn)
	}
	// Lazy mode scans only here, after the primary session's verification and
	// repair turns are done, and only when a scan can still start: every
	// admitted answer gets one measurement. An accepted answer gets a bounded
	// best-effort scan that can only corroborate or veto it; a rejected one
	// gets a deciding scan with the case budget. A scan that cannot start
	// before the case deadline would only burn its share.
	if cfg.Govulncheck.Mode.effective() == GovulncheckModeLazy &&
		runCtx.Err() == nil &&
		time.Until(deadlineOf(runCtx)) >= govulncheckMinTimeout {
		applyLazyGovulncheck(runCtx, cfg, &env, adv, res, &pre, &answer, d)
	}
	d.setAnswer(answer)
	d.Usage = res.Usage
	d.Model.Requested = firstNonEmpty(res.Model.Requested, d.Model.Requested)
	d.Model.Returned = res.Model.Returned
	d.Model.ReasoningEffort = firstNonEmpty(res.Model.ReasoningEffort, d.Model.ReasoningEffort)

	if d.Policy.Accepted {
		d.Verdict = d.Category.Verdict()
	} else {
		d.Verdict = VerdictUnknown
	}
	// A deadline that passes after the answer was judged leaves an accepted
	// verdict standing: its claims were verified before the deadline, so the
	// decision is complete. Without an accepted answer the deadline publishes
	// UNKNOWN; the verified claims stay in the report for the human reader.
	if err := runCtx.Err(); err != nil && settleDeadline(d) {
		logf(cfg, "triage: %s: %v before the verdict; publishing UNKNOWN", cve, err)
	}
	// When the primary model could not decide and no technical error blocks
	// the run, every second investigator measures the same case independently.
	if d.Verdict == VerdictUnknown && d.Error == "" && len(cfg.Fallbacks) > 0 {
		fallbackStarted := time.Now()
		runFallbackInvestigators(runCtx, cfg, env, adv, g, pre, d)
		d.Timing.FallbackMS = time.Since(fallbackStarted).Milliseconds()
	}
	logf(cfg, "triage: %s verdict=%s category=%s accepted=%t claims=%d scan=%dms model=%dms fallback=%dms",
		cve, d.Verdict, d.Category, d.Policy.Accepted, len(d.Claims),
		d.Timing.ScanMS, d.Timing.ModelMS, d.Timing.FallbackMS)

	d.ElapsedMS = time.Since(started).Milliseconds()
	writeTranscript(cfg, res)
	if cfg.Case.OutDir != "" {
		if err := WriteReport(cfg.Case.OutDir, d); err != nil {
			return d, err
		}
	}
	return d, nil
}

// investigate runs one model session and the post-session path every
// investigator shares: verify the final answer, spend at most one evidence
// repair and one commit turn, then verify again. A continuation failure is
// returned as a warning; the answer the policy judged stays published.
func investigate(ctx context.Context, cfg Config, env Env, adv *Advisory, g *ModuleGraph, seed []Observation) (*sessionResult, verifiedAnswer, string, error) {
	res, err := runSession(ctx, cfg, env, g, seed)
	if err != nil {
		return res, verifiedAnswer{}, "", err
	}
	if res.Final == nil {
		return res, verifiedAnswer{}, "", fmt.Errorf("triage: session finished without a final answer")
	}
	answer := verifyAnswer(ctx, env, adv, res.Final, res.Observations)
	warn := refineAnswer(ctx, cfg, env, adv, res, &answer)
	return res, answer, warn, nil
}

// callGraphInstruction names the rules a call-graph continuation turn must
// apply. It is the same asymmetry the verifier and policy implement: an
// unreachable finding alone decides code_not_reachable, a reachable one only
// corroborates vulnerable, and a package-wide record is no evidence at all.
const callGraphInstruction = "A verified govulncheck_unreachable alone decides code_not_reachable. " +
	"A verified govulncheck_reachable only corroborates vulnerable and never replaces lexical evidence. " +
	"A record=package-level line is not reachability evidence. Reply with the complete final answer."

// callGraphFeedbackEnvelope is the one user turn that hands the lazy scan to
// the session. It carries the full canonical observation, not a prompt-bounded
// view: the model must be able to cite the same text the verifier replays.
type callGraphFeedbackEnvelope struct {
	CallGraph struct {
		ID          string `json:"id"`
		Result      string `json:"result"`
		Instruction string `json:"instruction"`
	} `json:"call_graph"`
}

// callGraphFeedback renders the continuation request for a measured scan.
func callGraphFeedback(o Observation) string {
	var envelope callGraphFeedbackEnvelope
	envelope.CallGraph.ID = o.ID
	envelope.CallGraph.Result = o.Result
	envelope.CallGraph.Instruction = callGraphInstruction
	raw, err := json.Marshal(envelope)
	if err != nil {
		// The envelope holds only strings; encoding cannot fail. A broken
		// request must not become a fabricated answer.
		return ""
	}
	return string(raw)
}

// applyLazyGovulncheck runs the one lazy scan after the primary session and
// applies it as one observation. The purpose is fixed before the scan: an
// answer the policy already accepted gets a bounded best-effort scan that can
// only corroborate it or trigger the symbol-gated veto; any other answer gets
// a deciding scan and, when it is still not accepted, exactly one call-graph
// continuation. A best-effort scan never spends the continuation and a scan
// cut by the case deadline keeps the last verified answer.
func applyLazyGovulncheck(ctx context.Context, cfg Config, env *Env, adv *Advisory, res *sessionResult, pre *[]Observation, answer *verifiedAnswer, d *Decision) {
	if res == nil || env == nil || answer == nil || d == nil || res.Final == nil {
		return
	}
	purpose := GovulncheckDeciding
	if answer.Policy.Accepted {
		purpose = GovulncheckBestEffort
	}
	scanStarted := time.Now()
	scan := RunGovulncheck(ctx, *env, cfg.Govulncheck, purpose, cfg.Log)
	d.Timing.ScanMS = time.Since(scanStarted).Milliseconds()
	reason := ""
	if scan.Reason != "" {
		reason = " reason=" + scan.Reason
	}
	logf(cfg, "triage: govulncheck (lazy) purpose=%s status=%s findings=%d patterns=%q%s",
		govulncheckPurposeLabel(purpose), scan.Status, len(scan.Findings), scan.Patterns, reason)

	env.GovulncheckScan = scan
	if res.session != nil {
		res.session.env.GovulncheckScan = scan
	}
	o := govulncheckObservation("gov-1", adv, scan)
	if res.Observations == nil {
		res.Observations = map[string]Observation{}
	}
	res.Observations[o.ID] = o
	if pre != nil {
		// Prepend without renumbering the lexical seeds: the fallback prompt
		// cap must never elide the one measurement that can decide the case.
		*pre = append([]Observation{o}, *pre...)
	}
	if scan.Status != govulncheckStatusOK {
		d.Warning = appendDecisionError(d.Warning, "gov-1: "+RenderGovulncheck(adv, scan))
	}
	if purpose == GovulncheckBestEffort {
		// A failed, partial or interrupted corroboration is not a
		// measurement of the whole build: the accepted answer and its
		// evidence stand untouched, and a veto travels through the normal
		// UNKNOWN path to the second investigators without a continuation.
		if scan.Status != govulncheckStatusOK || len(scan.FailedRoots) > 0 || ctx.Err() != nil {
			return
		}
		candidate := verifyAnswer(ctx, *env, adv, res.Final, res.Observations)
		if ctx.Err() != nil {
			return
		}
		*answer = candidate
		return
	}
	if ctx.Err() != nil {
		return
	}
	candidate := verifyAnswer(ctx, *env, adv, res.Final, res.Observations)
	if ctx.Err() != nil {
		return
	}
	*answer = candidate
	if candidate.Policy.Accepted {
		return
	}

	feedback := callGraphFeedback(o)
	if feedback == "" {
		d.Warning = appendDecisionError(d.Warning, "call-graph continuation failed: feedback could not be rendered")
		return
	}
	previousFinal := res.Final
	if err := res.Continue(ctx, feedback); err != nil {
		d.Warning = appendDecisionError(d.Warning, "call-graph continuation failed: "+err.Error())
		logf(cfg, "triage: call-graph continuation failed, keeping the previous answer: %v", err)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if res.Final == nil || res.Final == previousFinal {
		d.Warning = appendDecisionError(d.Warning, "call-graph continuation failed: session finished without a new final answer")
		return
	}
	replacement := verifyAnswer(ctx, *env, adv, res.Final, res.Observations)
	if ctx.Err() != nil {
		return
	}
	*answer = replacement
}

// settleDeadline applies a case deadline that passed while the answer was
// judged. An accepted answer is published and the overrun recorded as a
// warning; it returns true when no accepted answer existed and the verdict
// became UNKNOWN with the deadline as its error.
func settleDeadline(d *Decision) bool {
	if d.Policy.Accepted {
		d.Warning = appendDecisionError(d.Warning, "case deadline passed before the verdict was published")
		return false
	}
	d.Verdict = VerdictUnknown
	d.Error = "deadline exceeded"
	return true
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
	claims = appendSynthesizedTransitiveClaims(ctx, env, adv, claims, obs)
	claims = appendSynthesizedGovulncheckClaims(ctx, env, adv, claims, obs)
	return verifiedAnswer{
		Category:      category,
		Confidence:    strings.TrimSpace(final.Confidence),
		Summary:       strings.TrimSpace(final.Summary),
		Claims:        claims,
		OpenQuestions: cleanStrings(final.OpenQuestions),
		Policy:        decide(category, claims, adv, env.Graph),
	}
}

// appendSynthesizedTransitiveClaims turns a verified first-party occurrence of
// a vendored dependency path into the third evidence form the policy accepts:
// when that dependency's own source imports an advisory package, the product
// reaches the vulnerable code through it. The synthesized claim cites the same
// observations and must verify on its own; a failed synthesis is dropped.
func appendSynthesizedTransitiveClaims(ctx context.Context, env Env, adv *Advisory, claims []Claim, obs map[string]Observation) []Claim {
	seen := map[string]bool{}
	for _, c := range claims {
		if isDecisive(c) && c.Check == CheckTransitiveImport {
			if subject := strings.TrimSpace(c.Subject); subject != "" {
				seen[subject] = true
			}
		}
	}
	names := advisoryNames(adv)
	var candidates []Claim
	for i, c := range claims {
		if !isDecisive(c) || c.Status != StatusVerified || c.Check != CheckOccurrence || c.Scope != ScopeFirstParty {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" || seen[subject] || boundToNames(subject, names) || !vendoredPath(env.Repo, subject) {
			continue
		}
		candidates = append(candidates, Claim{
			ID:           claimLabel(c, i) + "-transitive",
			Statement:    fmt.Sprintf("%s is a vendored dependency used by first-party code and its source imports the affected package", subject),
			Role:         RoleDecisive,
			Check:        CheckTransitiveImport,
			Subject:      subject,
			Scope:        ScopeVendor,
			Observations: append([]string(nil), c.Observations...),
		})
		seen[subject] = true
	}
	for _, candidate := range candidates {
		verified := VerifyClaims(ctx, env, []Claim{candidate}, obs)
		if len(verified) == 1 && verified[0].Status == StatusVerified {
			claims = append(claims, verified[0])
		}
	}
	return claims
}

// vendoredPath reports whether subject names a directory in the snapshot's
// vendor tree.
func vendoredPath(repo, subject string) bool {
	if repo == "" || !validModulePath(subject) {
		return false
	}
	return isSourceDir(filepath.Join(repo, "vendor", filepath.FromSlash(subject)))
}

// appendSynthesizedGovulncheckClaims translates the case's one govulncheck
// scan into the decisive claims the policy reads. For every OSV id the
// advisory covers, a reachable call path wins over an unreachable module; only
// a claim the verifier re-runs to VERIFIED is appended, and it cites the same
// pre-measured observation. A package-wide record never synthesizes reachable:
// govulncheck counted every function of the module, so its trace is no
// evidence; a module/package negative is still a fact. The model need not
// restate the call graph.
func appendSynthesizedGovulncheckClaims(ctx context.Context, env Env, adv *Advisory, claims []Claim, obs map[string]Observation) []Claim {
	if adv == nil || env.GovulncheckScan == nil {
		return claims
	}
	ids := AdvisoryOSVIDs(adv)
	if len(ids) == 0 {
		return claims
	}
	observationID := govulncheckObservationID(obs)
	if observationID == "" {
		return claims
	}
	covered := map[string]bool{}
	for _, c := range claims {
		if !isDecisive(c) || c.Status != StatusVerified {
			continue
		}
		if c.Check != CheckGovulncheckReachable && c.Check != CheckGovulncheckUnreachable {
			continue
		}
		covered[strings.TrimSpace(c.Subject)] = true
	}
	for _, id := range ids {
		if covered[id] {
			continue
		}
		packageLevel := govulncheckPackageLevel(env.GovulncheckScan, id)
		for _, check := range []CheckKind{CheckGovulncheckReachable, CheckGovulncheckUnreachable} {
			if check == CheckGovulncheckReachable && packageLevel {
				continue
			}
			candidate := Claim{
				Role:         RoleDecisive,
				Check:        check,
				Subject:      id,
				Observations: []string{observationID},
			}
			verified := VerifyClaims(ctx, env, []Claim{candidate}, obs)
			if len(verified) != 1 || verified[0].Status != StatusVerified {
				continue
			}
			claim := verified[0]
			claim.ID = fmt.Sprintf("c%d-gvc", len(claims)+1)
			claim.Statement = claim.Reason
			claims = append(claims, claim)
			covered[id] = true
			break
		}
	}
	return claims
}

// govulncheckObservationID returns the id of the govulncheck observation the
// session can cite: the pre-measured one first, then any recorded scan.
func govulncheckObservationID(obs map[string]Observation) string {
	best := ""
	for id, o := range obs {
		if o.Kind != KindGovulncheck || o.Error != "" {
			continue
		}
		if !strings.Contains(o.Result, "govulncheck status=") {
			continue
		}
		if best == "" || observationIDLess(id, best) {
			best = id
		}
	}
	return best
}

// refineAnswer runs at most one evidence repair and, afterwards, at most one
// commit continuation. Evidence repair fires only when a decisive claim failed;
// commit fires only when no decisive claim failed but the answer still does not
// decide. Each may replace the answer on success; failures are returned for the
// decision's error field and never discard the previous answer.
func refineAnswer(ctx context.Context, cfg Config, env Env, adv *Advisory, res *sessionResult, answer *verifiedAnswer) string {
	var problems []string
	if feedback, ok := evidenceRepairFeedback(answer.Claims, res.Observations); ok {
		firstCategory := answer.Category
		if cerr := res.Continue(ctx, feedback); cerr != nil {
			problems = append(problems, "evidence repair failed: "+cerr.Error())
			logf(cfg, "triage: evidence repair failed, keeping the first answer: %v", cerr)
		} else if res.Final == nil {
			problems = append(problems, "evidence repair failed: session finished without a final answer")
		} else {
			*answer = verifyAnswer(ctx, env, adv, res.Final, res.Observations)
			logf(cfg, "triage: evidence repair replaced the %s answer with %s",
				firstCategory, answer.Category)
		}
	}
	if hasFailedDecisive(answer.Claims) {
		return strings.Join(problems, "; ")
	}
	if answer.Category != CategoryUncertain && answer.Policy.Accepted {
		return strings.Join(problems, "; ")
	}
	if cerr := res.Continue(ctx, commitFeedback()); cerr != nil {
		problems = append(problems, "commit continuation failed: "+cerr.Error())
		logf(cfg, "triage: commit continuation failed, keeping the previous answer: %v", cerr)
	} else if res.Final == nil {
		problems = append(problems, "commit continuation failed: session finished without a final answer")
	} else {
		*answer = verifyAnswer(ctx, env, adv, res.Final, res.Observations)
	}
	return strings.Join(problems, "; ")
}

// commitFeedback renders the one continuation turn that asks a model whose
// summary states a conclusion to restate it as decisive claims.
func commitFeedback() string {
	raw, err := json.Marshal(map[string]any{
		"commit": map[string]string{"instruction": commitInstruction},
	})
	if err != nil {
		return `{"commit":{"instruction":"Your summary states a conclusion but no decisive claim. Reply with the complete final answer."}}`
	}
	return string(raw)
}

// hasFailedDecisive reports whether any decisive claim is REFUTED or
// UNVERIFIED: such a claim needs an evidence repair, not a commit turn.
func hasFailedDecisive(claims []Claim) bool {
	for _, c := range claims {
		if isDecisive(c) && (c.Status == StatusRefuted || c.Status == StatusUnverified) {
			return true
		}
	}
	return false
}

// fallbackOutcome is one second investigator's result plus the verified
// answer the decision needs when that result is the first accepted one.
type fallbackOutcome struct {
	result FallbackResult
	answer verifiedAnswer
}

// runFallbackInvestigators runs every configured second investigator in
// parallel on the primary's abstention, records each outcome in list order and
// publishes the first accepted answer. Usage is added for every investigator;
// a per-investigator failure is recorded and never fails the run.
func runFallbackInvestigators(ctx context.Context, cfg Config, env Env, adv *Advisory, g *ModuleGraph, seed []Observation, d *Decision) {
	outcomes := make([]fallbackOutcome, len(cfg.Fallbacks))
	for i, spec := range cfg.Fallbacks {
		outcomes[i].result.Model.Requested = strings.TrimSpace(spec.Model)
		outcomes[i].result.Verdict = VerdictUnknown
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < fallbackMinTime {
		for i := range cfg.Fallbacks {
			outcomes[i].result.Error = "no time left"
			logf(cfg, "triage: fallback %d (%s) skipped: no time left", i, cfg.Fallbacks[i].Model)
		}
	} else {
		var wg sync.WaitGroup
		for i, spec := range cfg.Fallbacks {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outcomes[i] = investigateFallback(ctx, cfg, env, adv, g, seed, i, spec)
			}()
		}
		wg.Wait()
	}

	d.Fallbacks = make([]FallbackResult, 0, len(outcomes))
	for i := range outcomes {
		d.Fallbacks = append(d.Fallbacks, outcomes[i].result)
		addUsage(&d.Usage, outcomes[i].result.Usage)
	}
	for i := range outcomes {
		out := outcomes[i]
		if !out.result.Accepted {
			continue
		}
		model := firstNonEmpty(out.result.Model.Requested, cfg.Fallbacks[i].Model, "unknown")
		d.setAnswer(out.answer)
		d.Summary = "[fallback " + model + "] " + out.answer.Summary
		d.Model = out.result.Model
		d.Verdict = out.result.Verdict
		logf(cfg, "triage: fallback %s decided %s", model, out.result.Category)
		return
	}
	logf(cfg, "triage: none of %d fallbacks decided", len(outcomes))
}

// investigateFallback runs one second investigator through the same session,
// verification, repair and policy path as the primary. It never returns an
// error: every failure is recorded in the result so the other investigators
// keep their chance to decide.
func investigateFallback(ctx context.Context, cfg Config, env Env, adv *Advisory, g *ModuleGraph, seed []Observation, index int, spec FallbackSpec) fallbackOutcome {
	out := fallbackOutcome{result: FallbackResult{
		Model:   ModelInfo{Requested: strings.TrimSpace(spec.Model)},
		Verdict: VerdictUnknown,
	}}
	fbCfg := cfg
	fbCfg.Completer = spec.Completer
	fbCfg.Model = spec.Model
	fbCfg.Fallbacks = nil
	fbCtx, cancel := context.WithTimeout(ctx, time.Until(deadlineOf(ctx)))
	defer cancel()

	res, answer, warn, err := investigate(fbCtx, fbCfg, env, adv, g, seed)
	if res != nil {
		out.result.Model.Requested = firstNonEmpty(res.Model.Requested, out.result.Model.Requested)
		out.result.Model.Returned = res.Model.Returned
		out.result.Model.ReasoningEffort = res.Model.ReasoningEffort
		out.result.Usage = res.Usage
		writeFallbackTranscript(cfg, index, firstNonEmpty(out.result.Model.Requested, spec.Model), res)
	}
	if err != nil {
		out.result.Error = err.Error()
		logf(cfg, "triage: fallback %d (%s) failed: %v", index, spec.Model, err)
		return out
	}
	if warn != "" {
		out.result.Error = appendDecisionError(out.result.Error, warn)
	}
	if fbCtx.Err() != nil {
		answer.Policy = PolicyResult{Reasons: []string{"deadline exceeded"}}
		out.result.Error = appendDecisionError(out.result.Error, "deadline exceeded")
	}
	out.answer = answer
	out.result.Category = answer.Category
	out.result.Accepted = answer.Policy.Accepted
	out.result.Reasons = answer.Policy.Reasons
	out.result.Summary = answer.Summary
	if answer.Policy.Accepted {
		out.result.Verdict = answer.Category.Verdict()
	}
	logf(cfg, "triage: fallback %d (%s) verdict=%s category=%s accepted=%t",
		index, spec.Model, out.result.Verdict, out.result.Category, out.result.Accepted)
	return out
}

// deadlineOf returns the context deadline, or now when the context carries
// none: the fallback path is only entered with time left, so the zero
// duration is a safety net rather than a policy decision.
func deadlineOf(ctx context.Context) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return time.Now()
}

// addUsage folds one investigator's accounting into another; the slowest
// call is a maximum, everything else a sum.
func addUsage(dst *Usage, src Usage) {
	dst.PromptTokens += src.PromptTokens
	dst.CompletionTokens += src.CompletionTokens
	dst.TotalTokens += src.TotalTokens
	dst.LLMCalls += src.LLMCalls
	dst.ToolCalls += src.ToolCalls
	if src.SlowestCallMS > dst.SlowestCallMS {
		dst.SlowestCallMS = src.SlowestCallMS
	}
}

// writeFallbackTranscript persists one investigator's turns next to the
// decision under a name unique to its list position and model. A failed write
// is logged and never fails the run.
func writeFallbackTranscript(cfg Config, index int, model string, res *sessionResult) {
	if cfg.Case.OutDir == "" || res == nil {
		return
	}
	msgs := res.Transcript()
	if len(msgs) == 0 {
		return
	}
	if err := WriteFallbackTranscript(cfg.Case.OutDir, index, model, msgs); err != nil {
		logf(cfg, "triage: fallback transcript: %v", err)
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
