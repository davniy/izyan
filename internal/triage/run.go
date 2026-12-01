package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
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
	"this module path, toolchain for a stdlib version, read of this file) and cite its id, or (b) drop the claim. A REFUTED claim means " +
	"the runtime measured the opposite of the statement; correct the claim, and change the category only " +
	"if that correction changes your conclusion. Then reply with the complete corrected final answer."

// evidenceRepairGeneratorInstruction is appended to the evidence repair when a
// failed decisive claim is a govulncheck_unreachable vetoed by a generator
// package: the claim cannot be repaired, so the model must switch evidence.
const evidenceRepairGeneratorInstruction = "govulncheck cannot see a generator's output, so that claim cannot verify here: " +
	"role it supporting or drop it, and decide with the lexical forms (for a negative: absence of every " +
	"advisory path over all_go, or the symbol_absent / symbol_not_live pair)."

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
	// Unmeasured restates the rejected answer's unmeasured obligations so the
	// repair turn can measure them alongside the failed claims.
	Unmeasured string `json:"unmeasured,omitempty"`
	// PreconditionHint names the precondition form when the rejected answer
	// already measured an advisory-named callable absent from first-party code:
	// the symbol-level negative cannot verify, but the evidence is in hand.
	PreconditionHint string `json:"precondition_hint,omitempty"`
	Instruction      string `json:"instruction"`
}

// commitInstruction asks for a decisive answer when the model's summary states
// a conclusion but its claims do not carry it. It names the accepted forms
// once, briefly, so the model can restate what it already measured.
const commitInstruction = "Your summary states a conclusion but no decisive claim. " +
	"If your measurements support one category, answer with that category and the claims in the forms the policy accepts; the runtime counts every verified claim, whatever its role. " +
	"vulnerable — module_version of a present advisory module plus a first-party occurrence of an advisory symbol or import path " +
	"(or symbol_live with the first-party import, or transitive_import with the first-party use, or generated_code(D) with transitive_import(D), " +
	"a first-party occurrence of D, and an affected module_version of the module that owns the generator package); " +
	"code_not_present — absence of an advisory import or package path over all_go/vendor/repo plus module_version want=absent " +
	"or symbol_absent over that scope, or the complete release-not-affected form; " +
	"code_not_reachable — on a vendored snapshot, absence of every advisory import path over all_go, or an importable advisory import path in first_party/all_go plus symbol_absent in first_party; " +
	"vulnerable also — a verified govulncheck_reachable finding corroborating those lexical forms; code_not_reachable also — a verified govulncheck_unreachable finding " +
	"(cite the govulncheck observation); " +
	"requires_configuration / requires_dependency / requires_environment — a verified quote of the blocking condition or control from a first-party file " +
	"plus an occurrence or symbol_present of advisory code (or a transitive_import with its first-party occurrence). " +
	"requires_configuration also — precondition_not_used: the advisory sentence naming the callable token as the quote, the exact token as the subject, " +
	"plus a symbol_present or occurrence of the vulnerable code in module:<path> or vendor. " +
	"A refuted or unverified decisive claim vetoes the answer. " +
	"Every vulnerable form must pair the module_version and the reachability of one advisory entry; code_not_present and code_not_reachable must close every advisory Go entry by its own claims. " +
	"For a stdlib entry use subject stdlib and the toolchain observation; a go directive alone supports want not_affected only when it is at or above every fixed release. " +
	"Otherwise keep uncertain. Reply with the complete final answer."

// commitObligationInstruction precedes commitInstruction when the policy
// listed unmeasured obligations: the model must measure the named paths and
// symbols before committing, not restate the same incomplete negative.
const commitObligationInstruction = "The runtime lists what your claims left unmeasured. " +
	"Measure each listed path (absence of the path over all_go) or its symbols " +
	"(symbol_absent in first_party, symbol_not_live in all_go) with the tools, " +
	"then reply with the complete final answer."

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
	// RuntimeObservations are the runtime-synthesized observations cited by
	// Claims. They travel into the published decision so a reader can resolve
	// the rt-* citations.
	RuntimeObservations []Observation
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

	// The request is an ordered identifier list; the report keeps the whole
	// list and the first requested id in the legacy single-id field. The
	// loader resolves the list in order, and d.Advisory.ID names the winner.
	requested := ParseAdvisoryIdentifiers(cfg.Case.CVE)
	cve := strings.TrimSpace(cfg.Case.CVE)
	if len(requested) > 0 {
		cve = requested[0]
	}
	repoPath := strings.TrimSpace(cfg.Case.RepoPath)
	d := &Decision{
		SchemaVersion: SchemaVersion,
		Case: CaseInfo{
			CVE:         cve,
			Identifiers: requested,
			RepoPath:    repoPath,
			Commit:      strings.TrimSpace(cfg.Case.Commit),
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

	if len(requested) == 0 {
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

	adv, err := LoadAdvisory(runCtx, cfg.HTTP, cfg.Case.CVE, cfg.CacheDir)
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
	// The Go version fact is resolved before any measurement: the typed caller
	// value outranks the single release the ticket states, and the go.mod
	// directives remain the fallback. A ticket release below the enforced
	// language minimum is impossible and is ignored by the fact itself; the
	// case block then records the directive fact that was used.
	goVersion, goVersionSource := resolveCaseGoVersion(cfg.Case)
	versionFact := newToolchainFact(g.GoVersion, g.Toolchain, goVersion)
	switch {
	case versionFact.ticket != "":
		d.Case.GoVersion = versionFact.ticket
		d.Case.GoVersionSource = goVersionSource
	case validGoLanguage(g.GoVersion):
		d.Case.GoVersion = strings.TrimSpace(g.GoVersion)
		d.Case.GoVersionSource = goVersionSourceGoMod
	}
	// The shipped surface is measured from the root module's main packages.
	// A measurement error is incomplete, never fatal: an incomplete closure
	// leaves first_party unrestricted.
	shipped, shippedErr := shippedPackages(root, g)
	if shippedErr != nil {
		shipped = Shipped{UnknownReasons: []string{shippedErr.Error()}}
	}
	d.Case.ShippedRoots = shipped.Roots
	d.Case.OutsideShipped = shipped.OutsideDirs()
	d.Case.ShippedComplete = shipped.Complete
	d.Case.ShippedUnknownReasons = shipped.UnknownReasons
	d.Case.ProductShape = shipped.ProductShape()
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
		GoVersion:   goVersion,
		Govulncheck: cfg.Govulncheck,
		Graph:       g,
		Shipped:     &shipped,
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
	// An accepted positive gets at most one control-check continuation after
	// the lazy scan and any call-graph turn have settled which primary answer
	// survived. The release closure judges the replacement afterwards.
	controlQuestion := applyControlCheck(runCtx, cfg, env, adv, res, pre, &answer, d)
	// The runtime closures judge the settled answer before any release proof:
	// every advisory entry absent from the build, then every present entry's
	// vulnerable code byte-identical to the fixed release. Both rest on the
	// answer's verified claims alone and add no observation or turn.
	applyAbsentModulesClosure(runCtx, env, adv, &answer)
	applyFixedCodeClosure(runCtx, env, adv, &answer)
	// The runtime closes a complete release proof at the publication
	// boundary: after every primary, repair, call-graph and fallback
	// verification, and before the verdict or a fallback is considered.
	applyReleaseClosure(runCtx, env, adv, res.Observations, &answer)
	if controlQuestion != "" && answer.Policy.Accepted && answer.Category == CategoryVulnerable {
		answer.OpenQuestions = appendOpenQuestion(answer.OpenQuestions, controlQuestion)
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

// applyControlCheck challenges an accepted positive once when the pre-measured
// seeds carry a control signal: a first-party control-search hit or a reaching
// call argument supplied by a proven first-party builder or a measured
// configuration field. Exactly one single-reply continuation is issued; the
// reply is verified like any final answer and a failed turn keeps the previous
// answer with a warning. The returned question names the unresolved candidates
// while an accepted vulnerable answer still stands after the continuation; the
// caller repeats it only after the release closure has judged the replacement.
func applyControlCheck(ctx context.Context, cfg Config, env Env, adv *Advisory, res *sessionResult, seed []Observation, answer *verifiedAnswer, d *Decision) string {
	if res == nil || answer == nil || d == nil || res.Final == nil {
		return ""
	}
	if !answer.Policy.Accepted || answer.Category != CategoryVulnerable {
		return ""
	}
	feedback, ok := controlCheckFeedbackFor(adv, seed)
	if !ok {
		return ""
	}
	question := feedback.question()
	raw, err := json.Marshal(controlCheckEnvelope{ControlCheck: feedback})
	if err != nil {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: feedback could not be rendered")
		return question
	}
	controlStarted := time.Now()
	defer func() {
		// The control turn is a model call, never part of the scan.
		d.Timing.ModelMS += time.Since(controlStarted).Milliseconds()
	}()
	if err := ctx.Err(); err != nil {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: "+err.Error())
		return question
	}
	logf(cfg, "triage: control check: %d hit(s), %d argument source(s)",
		len(feedback.Hits), len(feedback.Args))
	previousFinal := res.Final
	if err := res.ContinueFinalOnce(ctx, string(raw)); err != nil {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: "+err.Error())
		logf(cfg, "triage: control-check continuation failed, keeping the previous answer: %v", err)
		return question
	}
	if err := ctx.Err(); err != nil {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: "+err.Error())
		return question
	}
	if res.Final == nil || res.Final == previousFinal {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: session finished without a new final answer")
		return question
	}
	replacement := verifyAnswer(ctx, env, adv, res.Final, res.Observations)
	if err := ctx.Err(); err != nil {
		d.Warning = appendDecisionError(d.Warning, "control-check continuation failed: "+err.Error())
		return question
	}
	// A valid but policy-rejected replacement travels the ordinary UNKNOWN
	// path: its failed decisive claim stays visible instead of being discarded.
	*answer = replacement
	if !answer.Policy.Accepted || answer.Category != CategoryVulnerable {
		return ""
	}
	return question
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
// claim the verifier left REFUTED or UNVERIFIED, together with the rejected
// answer's unmeasured obligations and the generator limit when they apply. It
// reports false when nothing needs repair, so a clean answer never spends a
// turn.
func evidenceRepairFeedback(answer verifiedAnswer, obs map[string]Observation, hint string) (string, bool) {
	var items []evidenceFeedbackItem
	for i, c := range answer.Claims {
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
	instruction := evidenceRepairInstruction
	if generatorDecisiveFailed(answer.Claims) {
		instruction += " " + evidenceRepairGeneratorInstruction
	}
	if hint != "" {
		instruction = "Read precondition_hint before answering. " + instruction
	}
	raw, err := json.Marshal(evidenceFeedbackEnvelope{
		EvidenceFeedback: items,
		Unmeasured:       answer.Policy.ObligationInstructions(),
		PreconditionHint: hint,
		Instruction:      instruction,
	})
	if err != nil {
		// The envelope holds only strings, a string enum and the rendered
		// obligations; encoding cannot fail, and a broken request must not
		// turn into a fabricated answer.
		return "", false
	}
	return string(raw), true
}

// generatorDecisiveFailed reports whether a failed decisive claim was vetoed
// because the vulnerable code is a generator: govulncheck cannot measure the
// generator's output, so the repair must switch to the lexical forms.
func generatorDecisiveFailed(claims []Claim) bool {
	for _, c := range claims {
		if isDecisive(c) && (c.Status == StatusRefuted || c.Status == StatusUnverified) &&
			strings.Contains(c.Reason, govulncheckGeneratorReason) {
			return true
		}
	}
	return false
}

// verifyAnswer replays one final answer's claims and applies the policy. The
// model's category is kept even when the policy rejects it.
func verifyAnswer(ctx context.Context, env Env, adv *Advisory, final *finalAnswer, obs map[string]Observation) verifiedAnswer {
	category := final.Category
	if strings.TrimSpace(string(category)) == "" {
		category = CategoryUncertain
	}
	claims := verifyClaimsForCategory(ctx, env, category, final.Claims, obs)
	claims = appendSynthesizedTransitiveClaims(ctx, env, adv, claims, obs)
	claims = appendSynthesizedGovulncheckClaims(ctx, env, adv, claims, obs)
	// The wrapper-use half of the transitive form inherits its entry only
	// after every explicit and synthesized edge is available.
	bindTransitiveUseEntries(claims)
	return verifiedAnswer{
		Category:      category,
		Confidence:    strings.TrimSpace(final.Confidence),
		Summary:       strings.TrimSpace(final.Summary),
		Claims:        claims,
		OpenQuestions: cleanStrings(final.OpenQuestions),
		Policy:        decideWithGoVersion(category, claims, adv, env.Graph, env.Shipped, env.GoVersion),
	}
}

// closureFailedDecisive reports whether a decisive claim forbids a runtime
// closure: a REFUTED finding contradicts the facts and a non-tool-limit
// UNVERIFIED claim leaves the evidence incomplete. An unmeasured govulncheck
// claim is a tool limit, not a failure, and never forbids a closure built on
// independent verified facts.
func closureFailedDecisive(claims []Claim) bool {
	for _, c := range claims {
		if !isDecisive(c) {
			continue
		}
		switch {
		case c.Status == StatusRefuted:
			return true
		case c.Status == StatusUnverified && !govulncheckUnmeasured(c):
			return true
		}
	}
	return false
}

// closurePolicy is the policy result a runtime closure publishes: the
// closure's own basis and category, the model's category it replaced, the
// decisive counters of the answer's claims, and the unmeasured/superseded
// records the answer accumulated.
func closurePolicy(claims []Claim, model Category, closed string, basis []string, previous PolicyResult, superseded []string) PolicyResult {
	res := PolicyResult{
		Accepted:      true,
		Basis:         basis,
		Closed:        closed,
		ModelCategory: model,
		Unmeasured:    append([]string(nil), previous.Unmeasured...),
		Superseded:    superseded,
	}
	for _, c := range claims {
		if !isDecisive(c) {
			continue
		}
		switch c.Status {
		case StatusVerified:
			res.DecisiveVerified++
		case StatusRefuted:
			res.DecisiveRefuted++
		default:
			res.DecisiveUnverified++
		}
	}
	return res
}

// verifiedReachableClaims lists the verified govulncheck_reachable findings of
// one answer, whatever their role: the reachability fact is measured, not
// proposed.
func verifiedReachableClaims(claims []Claim) []Claim {
	var out []Claim
	for _, c := range claims {
		if c.Status == StatusVerified && c.Check == CheckGovulncheckReachable {
			out = append(out, c)
		}
	}
	return out
}

// verifiedAllGoAbsence reports whether one exact path has a verified absence
// over all_go. It is the path half of closure (a), measured by subject rather
// than by entry stamp: an absent entry stamps no owner.
func verifiedAllGoAbsence(claims []Claim, path string) bool {
	path = normalizeSubject(path)
	if path == "" {
		return false
	}
	for _, c := range claims {
		if c.Status == StatusVerified && c.Check == CheckAbsence &&
			c.Scope == ScopeAllGo && normalizeSubject(c.Subject) == path {
			return true
		}
	}
	return false
}

// absentModuleOwnsPath reports whether a verified absent module_version names
// the module that owns one closure path: the selected module when the graph
// resolves the path, otherwise the absent claim's own module prefix. A parent
// claim never answers for a selected nested module.
func absentModuleOwnsPath(claims []Claim, path string, graph *ModuleGraph) bool {
	path = normalizeSubject(path)
	if path == "" {
		return false
	}
	selected, selectedOK := advisoryModuleFor(graph, path)
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != CheckModuleVersion ||
			!strings.EqualFold(strings.TrimSpace(c.Want), "absent") {
			continue
		}
		subject := normalizeSubject(c.Subject)
		if subject == "" {
			continue
		}
		if selectedOK {
			if strings.TrimSpace(selected.Path) == subject {
				return true
			}
			continue
		}
		if path == subject || strings.HasPrefix(path, subject+"/") {
			return true
		}
	}
	return false
}

// absentModuleClosesEntry is closure (a)'s condition for one entry: every
// closure path is verified absent over all_go and owned by a module verified
// absent. A stdlib entry is covered by its complete toolchain proof instead:
// the enforced release outside every affected range plus first-party absence
// of every listed symbol.
func absentModuleClosesEntry(claims []Claim, adv *Advisory, graph *ModuleGraph, entry int, requirements map[releaseKey][]Claim) bool {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return false
	}
	if strings.TrimSpace(p.Package) == stdlibPackage {
		return releaseFormForEntry(requirements, entry, claims, adv, graph)
	}
	paths := entryClosurePaths(adv, entry)
	if len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		if !verifiedAllGoAbsence(claims, path) || !absentModuleOwnsPath(claims, path, graph) {
			return false
		}
	}
	return true
}

// fixedCodeClosesEntry is closure (b)'s condition for one present entry:
// every closure path is owned by a module with a verified, complete,
// byte-identical fixed-code comparison and a verified present module_version
// for that same owner. A version need not be not_affected: a backport inside
// an affected range is exactly the fact the closure exists for.
func fixedCodeClosesEntry(claims []Claim, adv *Advisory, graph *ModuleGraph, entry int) bool {
	paths := entryClosurePaths(adv, entry)
	if len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		covered := false
		for _, fixed := range claims {
			if fixed.Status != StatusVerified || fixed.Check != CheckFixedCodePresent || !fixed.fixedCodeComplete {
				continue
			}
			module := strings.TrimSpace(fixed.Subject)
			if module == "" || !subjectOwnsEntryPath(module, path, graph) ||
				!claimCoversEntry(fixed, entry, adv, graph) {
				continue
			}
			for _, version := range claims {
				if version.Status != StatusVerified || version.Check != CheckModuleVersion ||
					strings.TrimSpace(version.Subject) != module ||
					strings.EqualFold(strings.TrimSpace(version.Want), "absent") ||
					!claimCoversEntry(version, entry, adv, graph) ||
					!moduleClaimForEntry(version, entry, adv, graph) {
					continue
				}
				if replaced := strings.TrimSpace(version.ReplacedBy); replaced != "" && !replacementKeepsModule(version) {
					continue
				}
				covered = true
				break
			}
			if covered {
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// entryVulnerableCodeIsGenerator reports whether one advisory entry's
// vulnerable package is a source generator. The same inspection that guards
// govulncheck silence guards the fixed-code closure: generated output may
// carry a copy of the vulnerable code no comparison of the generator package
// sees.
func entryVulnerableCodeIsGenerator(ctx context.Context, env Env, adv *Advisory, entry int) bool {
	return generatorPathsOnly(ctx, env, entryClosurePaths(adv, entry))
}

// applyAbsentModulesClosure closes a case no model category carried when the
// answer's verified claims prove every advisory entry absent: each entry's
// module is verifiably absent and each closure path is verifiably absent over
// all_go, or a stdlib entry has its complete toolchain proof. It never
// overrides a refuted or non-tool-limit unverified decisive claim, or a
// verified reachable trace.
func applyAbsentModulesClosure(ctx context.Context, env Env, adv *Advisory, answer *verifiedAnswer) {
	if answer == nil || ctx.Err() != nil || adv == nil || env.Graph == nil {
		return
	}
	if !answer.Category.Valid() || answer.Policy.Accepted {
		return
	}
	if closureFailedDecisive(answer.Claims) || len(verifiedReachableClaims(answer.Claims)) > 0 {
		return
	}
	entries := advisoryEntries(adv)
	if len(entries) == 0 {
		return
	}
	requirements := releaseProofRequirements(adv, env.Graph, env.GoVersion)
	for entry := range entries {
		if !absentModuleClosesEntry(answer.Claims, adv, env.Graph, entry, requirements) {
			return
		}
	}
	model := answer.Category
	answer.Category = CategoryCodeNotPresent
	answer.Policy = closurePolicy(answer.Claims, model, "absent_modules",
		[]string{"lexical:import_absence_all_go", "module_not_in_build"},
		answer.Policy, nil)
	answer.Summary = "[runtime] closed on verified facts: every advisory entry's module is absent from the build"
}

// applyFixedCodeClosure closes a case no model category carried when every
// present advisory entry's vulnerable packages are byte-identical to the
// fixed release and a verified present module_version names the same owner.
// It supersedes a verified govulncheck_reachable finding (the tool flags by
// version range, the code is the fact) but never a refuted or non-tool-limit
// unverified decisive claim, a verified generated_code positive, or a present
// entry whose vulnerable package is a generator.
func applyFixedCodeClosure(ctx context.Context, env Env, adv *Advisory, answer *verifiedAnswer) {
	if answer == nil || ctx.Err() != nil || adv == nil || env.Graph == nil {
		return
	}
	if !answer.Category.Valid() || answer.Policy.Accepted {
		return
	}
	if closureFailedDecisive(answer.Claims) {
		return
	}
	for _, c := range answer.Claims {
		if c.Status == StatusVerified && c.Check == CheckGeneratedCode {
			return
		}
	}
	entries := advisoryEntries(adv)
	if len(entries) == 0 {
		return
	}
	present := 0
	var absent []int
	for entry := range entries {
		if !entryPresentInProduct(adv, env.Graph, entry) {
			absent = append(absent, entry)
			continue
		}
		present++
		if entryVulnerableCodeIsGenerator(ctx, env, adv, entry) {
			return
		}
		if !fixedCodeClosesEntry(answer.Claims, adv, env.Graph, entry) {
			return
		}
	}
	if present == 0 {
		// No present entry means closure (a) owns the case.
		return
	}
	var requirements map[releaseKey][]Claim
	if len(absent) > 0 {
		requirements = releaseProofRequirements(adv, env.Graph, env.GoVersion)
	}
	for _, entry := range absent {
		if !absentModuleClosesEntry(answer.Claims, adv, env.Graph, entry, requirements) {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	superseded := make([]string, 0, len(answer.Claims))
	for i, c := range verifiedReachableClaims(answer.Claims) {
		superseded = append(superseded, unmeasuredClaimLabel(c, i))
	}
	model := answer.Category
	answer.Category = CategoryCodeNotPresent
	answer.Policy = closurePolicy(answer.Claims, model, "fixed_code",
		[]string{"fixed_code_present+module_version"}, answer.Policy, superseded)
	answer.Summary = "[runtime] closed on verified facts: every present advisory module carries the fixed release's vulnerable code"
}

// applyReleaseClosure tries the release-not-affected proof after the answer's
// own verification. It never overrides a failed decisive claim, a verified
// reachable trace or a technical failure with no verified answer, and it
// replaces the model's category (including an accepted positive) only when
// every advisory entry is covered by a nonempty, fully verified proof. A
// partial proof decides nothing and is recorded as one open question.
func applyReleaseClosure(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	if answer == nil || ctx.Err() != nil || adv == nil || env.Graph == nil || obs == nil {
		return
	}
	// A zero verifiedAnswer is a technical failure, not a proposal: there is
	// nothing to replace. A valid abstention with no claims is exactly the
	// case the runtime proof exists for. An answer a runtime closure already
	// decided is complete; the release proof adds nothing.
	if !answer.Category.Valid() || answer.Policy.Closed != "" {
		return
	}
	requirements := releaseProofRequirements(adv, env.Graph, env.GoVersion)
	if len(requirements) == 0 {
		return
	}
	// A ticket release that the go directive contradicts is not a fact; the
	// synthesized wording and the policy use the release the fact admitted.
	effectiveGoRelease := newToolchainFact(env.Graph.GoVersion, env.Graph.Toolchain, env.GoVersion).ticket
	if releaseWorkspaceUnmeasured(env.Repo) {
		// The loader reads vendor/modules.txt or go.mod, not go.work. An
		// active workspace can replace or exclude modules without either file
		// showing it, so the selected release is not measured and no release
		// closure may publish.
		answer.OpenQuestions = appendOpenQuestion(answer.OpenQuestions,
			"release closure skipped: the build's module selection is not measured because a go.work workspace is active")
		return
	}
	if hasFailedDecisive(answer.Claims) {
		return
	}
	if completedReleaseProof(*answer) {
		return
	}
	for _, c := range answer.Claims {
		if c.Status == StatusVerified && c.Check == CheckGovulncheckReachable {
			return
		}
	}
	keys := sortedReleaseKeys(requirements)

	// Synthesize only the requirements the model's eligible verified evidence
	// does not already meet. The eligible set is exactly what decide evaluates:
	// prose-only prerequisite facts keep their report role but supply no
	// release fact. A supporting claim that meets a requirement is kept as it
	// is; the runtime does not promote it just to obtain an unsuffixed basis.
	eligibleAnswer := dropUnstructuredPrerequisiteClaims(answer.Claims, adv)
	var candidates []Claim
	for _, key := range keys {
		for _, req := range releaseRequiredProof(requirements[key], key, eligibleAnswer, env.Graph) {
			if releaseRequirementMet(req, eligibleAnswer, env.Graph) {
				continue
			}
			c := req
			c.ID = runtimeClaimID(append(append([]Claim(nil), answer.Claims...), candidates...), len(candidates)+1)
			c.Statement = releaseRequirementStatement(req, effectiveGoRelease)
			c.Role = RoleDecisive
			c.Observations = nil
			id, ok := releaseMeasurementObservation(ctx, env, obs, c)
			if !ok {
				continue
			}
			c.Observations = []string{id}
			candidates = append(candidates, c)
		}
	}
	if ctx.Err() != nil {
		return
	}
	evidence := append([]Claim(nil), answer.Claims...)
	if len(candidates) > 0 {
		// Each synthesized claim is verified at its own entry: a shared
		// measurement supports several entries only through separate,
		// entry-scoped claims with distinct ids.
		for _, candidate := range candidates {
			verified := verifyClaimsAtEntry(ctx, env, []Claim{candidate}, obs, candidate.Entry)
			if ctx.Err() != nil {
				return
			}
			if len(verified) != 1 || verified[0].Status != StatusVerified {
				continue
			}
			if claimDuplicate(verified[0], dropUnstructuredPrerequisiteClaims(evidence, adv)) {
				continue
			}
			evidence = append(evidence, verified[0])
		}
	}
	// Coverage is computed even with no candidates: an uncertain answer may
	// already carry the complete proof, and an already-covered entry beside
	// an unresolved obligation still needs the partial-coverage question. The
	// claim set is exactly the one decide evaluates.
	coverageEvidence := dropUnstructuredPrerequisiteClaims(evidence, adv)
	covered, uncovered := releaseProofCoverage(requirements, coverageEvidence, env.Graph)
	if len(covered) == 0 {
		// An entry with no requirements has no release proof to attempt:
		// affected, replaced, unresolved or unclassifiable entries never
		// reach the closure. Only an entry whose release is outside its
		// ranges and whose code proof can be formed makes it an attempt.
		attempted := false
		for _, required := range requirements {
			if len(required) > 0 {
				attempted = true
				break
			}
		}
		if !attempted {
			return
		}
		// The closure was attempted and no entry qualified. Name the first
		// unmet requirement per entry so a human sees why the fixed release
		// did not close the case; the model's outcome stands.
		answer.OpenQuestions = appendOpenQuestion(answer.OpenQuestions,
			"release closure incomplete: no advisory entry qualified: "+
				strings.Join(releaseUnmetReasons(requirements, coverageEvidence, env.Graph, effectiveGoRelease), "; "))
		return
	}
	if len(uncovered) > 0 {
		if ctx.Err() != nil {
			return
		}
		answer.OpenQuestions = appendOpenQuestion(answer.OpenQuestions,
			"release closure incomplete: the installed release of "+
				strings.Join(releaseKeyLabels(uncovered, requirements), ", ")+" is not proven outside the advisory's affected ranges")
		return
	}
	if ctx.Err() != nil {
		return
	}
	policy := decideWithGoVersion(CategoryCodeNotPresent, evidence, adv, env.Graph, nil, env.GoVersion)
	if !policy.Accepted || !basisHasRelease(policy.Basis) {
		// Publish only when the policy accepted the release form itself, with
		// the basis (and suffix) the policy computed. Never prepend a basis to
		// a verdict another form carried.
		return
	}
	answer.Category = CategoryCodeNotPresent
	answer.Claims = evidence
	answer.Policy = policy
	answer.RuntimeObservations = citedRuntimeObservations(obs, evidence)
	answer.Summary = "[runtime] " + releaseClosureSummary(covered, requirements, effectiveGoRelease)
}

// releaseKeyLabel names one obligation in a reason. A single-entry module
// keeps its module name; a module shared by several entries is disambiguated
// by the entry number. The standard library is named as such.
func releaseKeyLabel(key releaseKey, requirements map[releaseKey][]Claim) string {
	if key.module == stdlibPackage {
		return "the standard library (entry " + itoa(key.entry) + ")"
	}
	sameModule := 0
	for other := range requirements {
		if other.module == key.module {
			sameModule++
		}
	}
	if sameModule <= 1 {
		return key.module
	}
	return key.module + " (entry " + itoa(key.entry) + ")"
}

// releaseKeyLabels renders keys in stable order for a reason.
func releaseKeyLabels(keys []releaseKey, requirements map[releaseKey][]Claim) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, releaseKeyLabel(key, requirements))
	}
	return out
}

// releaseClosureSummary states what the runtime measured. A stdlib proof is
// the measured ticket release when one was admitted; otherwise it is the
// enforced go language minimum, never an installed patch release.
func releaseClosureSummary(covered []releaseKey, requirements map[releaseKey][]Claim, goRelease string) string {
	var modules, stdlib []string
	seenModule := map[string]bool{}
	for _, key := range covered {
		if key.module == stdlibPackage {
			stdlib = append(stdlib, releaseKeyLabel(key, requirements))
			continue
		}
		if !seenModule[key.module] {
			seenModule[key.module] = true
			modules = append(modules, key.module)
		}
	}
	sort.Strings(modules)
	parts := make([]string, 0, 2)
	if len(modules) > 0 {
		parts = append(parts, "every advisory module is installed at an unreplaced release outside the advisory's affected ranges ("+
			strings.Join(modules, ", ")+") and the advisory code is absent from first-party code or, on a vendored snapshot, byte-identical to the published release")
	}
	if len(stdlib) > 0 {
		if goRelease != "" {
			parts = append(parts, "the measured Go release go"+goRelease+" is outside the advisory's affected ranges of "+
				strings.Join(stdlib, ", ")+" and the listed standard-library code is absent from first-party code")
		} else {
			parts = append(parts, "the snapshot's go directive is at or above every fixed release of "+strings.Join(stdlib, ", ")+" and the listed standard-library code is absent from first-party code")
		}
	}
	return strings.Join(parts, "; ")
}

// releaseUnmetReasons names, per entry, the first requirement the evidence
// did not meet. An entry whose requirements could not be formed (unresolved
// advisory path, replaced module, release not outside every affected range)
// names the release itself as unproven. Entries are listed in stable order.
func releaseUnmetReasons(requirements map[releaseKey][]Claim, claims []Claim, graph *ModuleGraph, goRelease string) []string {
	var reasons []string
	for _, key := range sortedReleaseKeys(requirements) {
		label := releaseKeyLabel(key, requirements)
		required := releaseRequiredProof(requirements[key], key, claims, graph)
		if graph == nil || len(required) == 0 ||
			(key.module != stdlibPackage && strings.TrimSpace(graph.Replacements[key.module]) != "") {
			if key.module == stdlibPackage {
				reasons = append(reasons, fmt.Sprintf(
					"%s: the measured toolchain is not proven outside the advisory's affected ranges", label))
				continue
			}
			reasons = append(reasons, fmt.Sprintf(
				"%s: the installed release is not proven outside the advisory's affected ranges", label))
			continue
		}
		for _, req := range required {
			if releaseRequirementMet(req, claims, graph) {
				continue
			}
			reasons = append(reasons, releaseRequirementFailure(label, req, goRelease))
			break
		}
	}
	return reasons
}

// releaseRequirementFailure words the first unmet requirement of one module.
func releaseRequirementFailure(module string, req Claim, goRelease string) string {
	subject := normalizeSubject(req.Subject)
	switch req.Check {
	case CheckModuleVersion:
		if normalizeSubject(req.Subject) == stdlibPackage {
			if strings.EqualFold(strings.TrimSpace(req.Want), string(VersionNotAffected)) {
				if goRelease != "" {
					return fmt.Sprintf("%s: the measured Go release go%s does not clear every fixed release", module, goRelease)
				}
				return fmt.Sprintf("%s: the go directive does not clear every fixed release", module)
			}
			return fmt.Sprintf("%s: the measured toolchain at %s is not verified", module, strings.TrimSpace(req.Want))
		}
		return fmt.Sprintf("%s: module_version at %s is not verified", module, strings.TrimSpace(req.Want))
	case CheckReleaseCodeMatches:
		return fmt.Sprintf("%s: release_code_matches is not verified", module)
	case CheckSymbolAbsent:
		return fmt.Sprintf("%s: symbol_absent %s over %s is not verified", module, subject, req.Scope)
	case CheckAbsence:
		return fmt.Sprintf("%s: absence %s over %s is not verified", module, subject, req.Scope)
	default:
		return fmt.Sprintf("%s: %s is not verified", module, req.Check)
	}
}

// citedRuntimeObservations returns the runtime-synthesized observations the
// published claims cite, in stable id order. They are the only observations
// that no pre-measurement or transcript entry otherwise carries.
func citedRuntimeObservations(obs map[string]Observation, claims []Claim) []Observation {
	seen := map[string]bool{}
	var out []Observation
	for _, c := range claims {
		for _, id := range c.Observations {
			id = strings.TrimSpace(id)
			if seen[id] || !strings.HasPrefix(id, "rt-") {
				continue
			}
			o, ok := obs[id]
			if !ok {
				continue
			}
			seen[id] = true
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// completedReleaseProof reports whether the answer already decided the case
// through the release-not-affected form. Such an answer keeps exactly its
// original evidence; the runtime does not add a second proof for it.
func completedReleaseProof(answer verifiedAnswer) bool {
	if answer.Category != CategoryCodeNotPresent || !answer.Policy.Accepted {
		return false
	}
	return basisHasRelease(answer.Policy.Basis)
}

func basisHasRelease(basis []string) bool {
	for _, b := range basis {
		if b == "module_version:not_affected" || strings.HasPrefix(b, "module_version:not_affected ") {
			return true
		}
	}
	return false
}

// releaseMeasurementObservation returns a replayed observation that measures
// the requirement or executes and records a fresh one under a collision-free
// runtime id. A failed measurement is not recorded: the requirement stays
// uncovered.
func releaseMeasurementObservation(ctx context.Context, env Env, obs map[string]Observation, c Claim) (string, bool) {
	if id := replayingSupportID(ctx, env, c, obs); id != "" {
		return id, true
	}
	if ctx.Err() != nil {
		return "", false
	}
	kind, args, ok := releaseObservation(c)
	if !ok {
		return "", false
	}
	result, hash, err := ExecuteObservation(ctx, env, kind, args)
	if err != nil || ctx.Err() != nil {
		return "", false
	}
	id := nextRuntimeObservationID(obs)
	obs[id] = Observation{ID: id, Kind: kind, Args: args, Result: result, Hash: hash}
	return id, true
}

// releaseObservation names the measurement primitive behind one requirement.
func releaseObservation(c Claim) (ObservationKind, map[string]any, bool) {
	subject := strings.TrimSpace(c.Subject)
	if subject == "" {
		return "", nil, false
	}
	switch c.Check {
	case CheckModuleVersion:
		if subject == stdlibPackage {
			return KindToolchain, map[string]any{}, true
		}
		return KindModules, map[string]any{"path": subject}, true
	case CheckReleaseCodeMatches:
		return KindReleaseCheck, map[string]any{"module": subject}, true
	case CheckSymbolAbsent:
		return KindSymbols, map[string]any{"subject": subject, "scope": string(c.Scope)}, true
	case CheckAbsence:
		return KindSearch, map[string]any{"subject": subject, "scope": string(c.Scope)}, true
	}
	return "", nil, false
}

// releaseRequirementStatement words a synthesized claim so the report reads
// what the runtime measured. A stdlib fact from the ticket is the exact
// release; without one it is the enforced language minimum.
func releaseRequirementStatement(c Claim, goRelease string) string {
	subject := strings.TrimSpace(c.Subject)
	switch c.Check {
	case CheckModuleVersion:
		if subject == stdlibPackage {
			if goRelease != "" {
				return "the measured Go release go" + goRelease + " is outside the standard library advisory's affected ranges"
			}
			return "the snapshot's go directive is at or above every fixed release of the standard library, outside the advisory's affected ranges"
		}
		return fmt.Sprintf("%s is installed at %s, outside the advisory's affected ranges", subject, strings.TrimSpace(c.Want))
	case CheckReleaseCodeMatches:
		return fmt.Sprintf("the vendored %s source is byte-identical to the published release", subject)
	case CheckSymbolAbsent:
		return fmt.Sprintf("%s is not declared in first-party code", subject)
	case CheckAbsence:
		return fmt.Sprintf("%s is absent from first-party code", subject)
	}
	return subject
}

func runtimeClaimID(claims []Claim, index int) string {
	used := map[string]bool{}
	for _, c := range claims {
		if id := strings.TrimSpace(c.ID); id != "" {
			used[id] = true
		}
	}
	for {
		id := fmt.Sprintf("rt-c%d", index)
		if !used[id] {
			return id
		}
		index++
	}
}

func nextRuntimeObservationID(obs map[string]Observation) string {
	for i := 1; ; i++ {
		id := fmt.Sprintf("rt-%d", i)
		if _, ok := obs[id]; !ok {
			return id
		}
	}
}

func appendOpenQuestion(questions []string, question string) []string {
	for _, q := range questions {
		if strings.TrimSpace(q) == question {
			return questions
		}
	}
	return append(questions, question)
}

// claimDuplicate reports whether the same predicate is already present. It
// keeps the appended runtime proof free of repeated claims across modules.
func claimDuplicate(c Claim, claims []Claim) bool {
	for _, other := range claims {
		// Only verified evidence can replace a freshly verified measurement.
		// A failed supporting claim must not discard independent proof.
		if other.Status != StatusVerified {
			continue
		}
		if other.Check != c.Check ||
			strings.TrimSpace(other.Subject) != strings.TrimSpace(c.Subject) ||
			other.Scope != c.Scope ||
			other.Entry != c.Entry ||
			strings.TrimSpace(other.coverageModule) != strings.TrimSpace(c.coverageModule) ||
			!versionEqual(other.Want, c.Want) ||
			other.Quote != c.Quote {
			continue
		}
		return true
	}
	return false
}

// appendSynthesizedTransitiveClaims turns a verified first-party occurrence of
// a vendored dependency path into the third evidence form the policy accepts:
// when that dependency's own source imports an advisory package, the product
// reaches the vulnerable code through it. The synthesized claim cites the same
// observations and must verify on its own; a failed synthesis is dropped.
func appendSynthesizedTransitiveClaims(ctx context.Context, env Env, adv *Advisory, claims []Claim, obs map[string]Observation) []Claim {
	seen := map[string]bool{}
	for _, c := range claims {
		// Only a verified transitive claim suppresses synthesis. An
		// unverified or refuted supporting claim is not evidence against the
		// independently measurable dependency edge.
		if c.Status == StatusVerified && c.Check == CheckTransitiveImport {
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
		if c.Status != StatusVerified {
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
	hint := ""
	if answer.Category != CategoryVulnerable && (!answer.Policy.Accepted || answer.Category == CategoryUncertain) {
		hint = preconditionHint(preconditionCandidates(ctx, env), res.Observations)
	}
	if feedback, ok := evidenceRepairFeedback(*answer, res.Observations, hint); ok {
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
	if cerr := res.Continue(ctx, commitFeedback(*answer, hint)); cerr != nil {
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
// summary states a conclusion to restate it as decisive claims. When the
// rejected answer left obligations unmeasured, the turn lists them and puts
// the measurement instruction first, so the model measures instead of
// restating the same incomplete negative. When the runtime verified the
// precondition form for an advisory-named callable, the turn names it: the
// evidence is in hand, only the answer shape is wrong.
func commitFeedback(answer verifiedAnswer, hint string) string {
	commit := map[string]string{"instruction": commitInstruction}
	if unmeasured := answer.Policy.ObligationInstructions(); unmeasured != "" {
		commit["unmeasured"] = unmeasured
		commit["instruction"] = commitObligationInstruction + " " + commitInstruction
	}
	if hint != "" {
		commit["precondition_hint"] = hint
		commit["instruction"] = "Read precondition_hint before answering. " + commit["instruction"]
	}
	raw, err := json.Marshal(map[string]any{
		"commit": commit,
	})
	if err != nil {
		return `{"commit":{"instruction":"Your summary states a conclusion but no decisive claim. Reply with the complete final answer."}}`
	}
	return string(raw)
}

// preconditionHint renders the verified precondition claim for the first
// runtime-verified candidate, citing the model's own measurement of the token
// when it ran one, or "" when no candidate verified. Whether the advisory
// sentence makes the callable a precondition stays the model's call.
func preconditionHint(candidates []Claim, obs map[string]Observation) string {
	if len(candidates) == 0 {
		return ""
	}
	c := candidates[0]
	token := normalizeSubject(strings.TrimSpace(c.Subject))
	name := lastSegment(token, ".")
	cites := []string{}
	for id, o := range obs {
		got := normalizeSubject(obsStringArg(o.Args, "subject"))
		switch o.Kind {
		case KindSearch:
			if got == token || got == name || got == name+"(" {
				cites = append(cites, id)
			}
		case KindSymbols:
			scope := Scope(obsStringArg(o.Args, "scope"))
			if (got == token || got == name) &&
				(scope == ScopeVendor || scope == ScopeAllGo || dependencySourceScope(scope)) {
				cites = append(cites, id)
			}
		}
	}
	sort.Strings(cites)
	claim, err := json.Marshal(map[string]any{
		"check": c.Check, "subject": token, "quote": c.Quote,
		"role": "decisive", "observations": cites,
	})
	if err != nil {
		return ""
	}
	cite := "Cite a search of the token over first_party (run it if you have not)."
	if len(cites) > 0 {
		cite = "Keep the cited observation."
	}
	return fmt.Sprintf("The runtime verified the advisory's precondition form for %s (%s). "+
		"The advisory sentence naming it: %q. If that sentence makes %s a precondition the vulnerability "+
		"requires (an API, server or constructor the product would have to use), answer requires_configuration "+
		"with the decisive claim %s — %s — plus a decisive symbol_present or occurrence claim for the "+
		"vulnerable code in module:<path>. The precondition form does not need the vulnerable code "+
		"to be absent or not live; do not restate a symbol-level negative for it.", token, c.Reason, c.Quote, token, claim, cite)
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
// answer the decision publishes when that result wins.
type fallbackOutcome struct {
	result FallbackResult
	answer verifiedAnswer
}

// runFallbackInvestigators runs every configured second investigator in
// parallel on the primary's abstention, records each outcome in configuration
// order and publishes an accepted answer only when the accepted verdicts
// agree. Usage is added for every investigator; a per-investigator failure is
// recorded and never fails the run.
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
	accepted := fallbackAcceptedIndices(d.Fallbacks)
	if len(accepted) == 0 {
		logf(cfg, "triage: none of %d fallbacks decided", len(outcomes))
		return
	}
	if fallbackConflict(d.Fallbacks) {
		// Accepted investigators with opposite verdicts decide nothing. The
		// primary's unaccepted answer, evidence and model stay published; each
		// investigator's own proof stays in its FallbackResult.
		d.Verdict = VerdictUnknown
		d.OpenQuestions = appendOpenQuestion(d.OpenQuestions, fallbackConflictQuestion(d.Fallbacks))
		logf(cfg, "triage: %d accepted fallbacks disagree; publishing UNKNOWN", len(accepted))
		return
	}
	i := accepted[0]
	out := outcomes[i]
	model := firstNonEmpty(out.result.Model.Requested, cfg.Fallbacks[i].Model, "unknown")
	d.setAnswer(out.answer)
	if strings.HasPrefix(out.answer.Summary, "[runtime] ") {
		// A runtime decision keeps its marker; the fallback identity is
		// recorded in d.Model and d.Fallbacks.
		d.Summary = out.answer.Summary
	} else {
		d.Summary = "[fallback " + model + "] " + out.answer.Summary
	}
	d.Model = out.result.Model
	d.Verdict = out.result.Verdict
	logf(cfg, "triage: fallback %s decided %s", model, out.result.Category)
}

// fallbackAcceptedIndices lists the accepted investigators in configuration
// order.
func fallbackAcceptedIndices(fallbacks []FallbackResult) []int {
	var accepted []int
	for i, fb := range fallbacks {
		if fb.Accepted {
			accepted = append(accepted, i)
		}
	}
	return accepted
}

// fallbackConflict reports whether accepted investigators published different
// verdicts. Categories are not compared: requires_configuration and
// code_not_reachable are both NOT_AFFECTED and agree.
func fallbackConflict(fallbacks []FallbackResult) bool {
	first := -1
	for i, fb := range fallbacks {
		if !fb.Accepted {
			continue
		}
		if first < 0 {
			first = i
			continue
		}
		if fb.Verdict != fallbacks[first].Verdict {
			return true
		}
	}
	return false
}

// fallbackConflictQuestion names every accepted investigator in configuration
// order. The zero-based position keeps investigators with the same model name
// distinguishable.
func fallbackConflictQuestion(fallbacks []FallbackResult) string {
	parts := make([]string, 0, len(fallbacks))
	for i, fb := range fallbacks {
		if !fb.Accepted {
			continue
		}
		parts = append(parts, fmt.Sprintf("%d:%s (%s)",
			i, firstNonEmpty(fb.Model.Requested, "unknown"), fb.Category))
	}
	return "accepted fallback investigators disagree: " + strings.Join(parts, ", ")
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
	applyAbsentModulesClosure(fbCtx, env, adv, &answer)
	applyFixedCodeClosure(fbCtx, env, adv, &answer)
	applyReleaseClosure(fbCtx, env, adv, res.Observations, &answer)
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
	// The evidence is captured after this investigator's release closure and
	// deadline handling. It stays local to the result: a conflicting answer is
	// never merged into the published decision's claims, and its rt-*
	// citations stay resolvable from the report.
	out.result.Claims = answer.Claims
	out.result.RuntimeObservations = citedRuntimeObservations(res.Observations, answer.Claims)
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
	d.RuntimeObservations = a.RuntimeObservations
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
