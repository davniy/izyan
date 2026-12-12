package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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

// commitObligationInstruction precedes the selected decision-table row when
// the policy listed unmeasured obligations: the model must measure the named
// paths and symbols before committing, not restate the same incomplete
// negative.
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
	// A distribution binary from another revision raises its question before
	// any answer exists; the error path and the final decision both publish it.
	var distributionQuestions []string

	finish := func(err error) (*Decision, error) {
		if err != nil {
			d.Error = err.Error()
			logf(cfg, "triage: %s: %v", cve, err)
		}
		for _, question := range distributionQuestions {
			d.OpenQuestions = appendOpenQuestion(d.OpenQuestions, question)
		}
		d.ElapsedMS = time.Since(started).Milliseconds()
		var reportErr error
		if cfg.Case.OutDir != "" {
			reportErr = WriteReport(cfg.Case.OutDir, d)
			if reportErr != nil {
				logf(cfg, "triage: report: %v", reportErr)
			}
		}
		return d, reportErr
	}

	if len(requested) == 0 {
		return finish(fmt.Errorf("triage: CVE is required"))
	}
	if repoPath == "" {
		return finish(fmt.Errorf("triage: repository path is required"))
	}
	st, err := os.Stat(repoPath)
	if err != nil {
		return finish(fmt.Errorf("triage: repository path %s: %w", repoPath, err))
	}
	if !st.IsDir() {
		return finish(fmt.Errorf("triage: repository path %s is not a directory", repoPath))
	}
	root, err := filepath.EvalSymlinks(repoPath)
	if err != nil {
		return finish(fmt.Errorf("triage: resolve repository path %s: %w", repoPath, err))
	}
	// Every measurement and prompt path uses the resolved root, so a symlinked
	// snapshot is walked as its target; the decision keeps the caller's path.
	cfg.Case.RepoPath = root

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	adv, err := LoadAdvisory(runCtx, cfg.HTTP, cfg.Case.CVE, cfg.CacheDir)
	if err != nil {
		return finish(fmt.Errorf("triage: load advisory: %w", err))
	}
	d.Advisory = adv

	g, err := LoadModuleGraph(root)
	if err != nil && cfg.Govulncheck.BuildProfiles == nil {
		return finish(fmt.Errorf("triage: load module graph: %w", err))
	}
	if g != nil {
		d.Case.MainModule = g.MainPath
		d.Case.Vendored = g.Vendored
	}
	if cfg.ArgumentCheck != nil || cfg.Govulncheck.Target != "" || cfg.Govulncheck.BuildProfiles != nil {
		env := Env{Repo: root, CacheDir: cfg.CacheDir, Advisory: adv, Graph: g}
		if cfg.ArgumentCheck != nil {
			if err := runBuildArguments(runCtx, cfg, env, d); err != nil {
				return finish(err)
			}
		} else if cfg.Govulncheck.BuildProfiles != nil {
			if err := runBuildMatrix(runCtx, cfg, env, d); err != nil {
				return finish(err)
			}
		} else if err := runBuildScan(runCtx, cfg, env, d); err != nil {
			return finish(err)
		}
		d.ElapsedMS = time.Since(started).Milliseconds()
		if cfg.Case.OutDir != "" {
			return d, WriteReport(cfg.Case.OutDir, d)
		}
		return d, nil
	}
	// The shipped surface is measured from the root module's main packages.
	// A measurement error is incomplete, never fatal: an incomplete closure
	// leaves first_party unrestricted. It is measured before the distribution
	// guard, which excludes binary helpers that match no shipped root.
	shipped, shippedErr := shippedPackages(root, g)
	if shippedErr != nil {
		shipped = Shipped{UnknownReasons: []string{shippedErr.Error()}}
	}
	d.Case.ShippedRoots = shipped.Roots
	d.Case.OutsideShipped = shipped.OutsideDirs()
	d.Case.ShippedComplete = shipped.Complete
	d.Case.ShippedUnknownReasons = shipped.UnknownReasons
	d.Case.ProductShape = shipped.ProductShape()
	// The Go version fact is resolved narrowest first: a bound distribution
	// binary is a measurement, then the typed caller value, then the single
	// release the ticket states, then the go.mod directives. A ticket release
	// below the enforced language minimum is impossible and is ignored by
	// the fact itself; the case block then records the directive fact used.
	goVersion, goVersionSource := resolveCaseGoVersion(cfg.Case)
	versionFact := toolchainFactFromGraph(g, goVersion, goVersionSource)
	distributionLimitation := ""
	if path := strings.TrimSpace(cfg.Case.Distribution); path != "" {
		scan, scanErr := scanDistribution(path)
		if scanErr != nil {
			return finish(fmt.Errorf("triage: distribution: %w", scanErr))
		}
		resolved := resolveDistributionGoVersion(scan, g.MainPath, d.Case.Commit, g.GoVersion, &shipped)
		d.Case.Binaries = resolved.Records
		distributionLimitation = resolved.Limitation
		distributionQuestions = resolved.OpenQuestions
		if resolved.Fact.binary {
			versionFact = resolved.Fact
			goVersion = resolved.Fact.ticket
			goVersionSource = goVersionSourceBinary
			// A declaration that names another release stays visible beside
			// the measurement; it never weakens the binary fact.
			if named, namedSource := resolveCaseGoVersion(cfg.Case); named != "" && named != versionFact.ticket {
				d.Case.GoVersionConflict = fmt.Sprintf("binary=%s %s=%s", versionFact.ticket, namedSource, named)
			}
		}
	}
	switch {
	case versionFact.ticket != "":
		d.Case.GoVersion = versionFact.ticket
		d.Case.GoVersionSource = goVersionSource
	case validGoLanguage(g.GoVersion):
		d.Case.GoVersion = strings.TrimSpace(g.GoVersion)
		d.Case.GoVersionSource = goVersionSourceGoMod
	}
	// Dependency sources are advisory material, not a precondition: a module
	// that cannot be found is logged and left to the first-party measurements.
	cfg.Sources = MaterializeAdvisoryModules(runCtx, root, cfg.CacheDir, g, adv, cfg.DownloadModules, cfg.Log)
	MaterializeFixedVersions(runCtx, root, cfg.CacheDir, g, adv, cfg.Sources, cfg.DownloadModules, cfg.Log)
	// The vendor/release comparison needs the published copy of the version
	// the product actually selected, not the fixed release.
	MaterializeInstalledReleases(runCtx, cfg.CacheDir, g, adv, cfg.Sources, cfg.DownloadModules, cfg.Log)
	env := Env{
		Repo:                root,
		CacheDir:            cfg.CacheDir,
		Sources:             cfg.Sources,
		Advisory:            adv,
		GoVersion:           goVersion,
		GoVersionSource:     goVersionSource,
		ToolchainLimitation: distributionLimitation,
		Govulncheck:         cfg.Govulncheck,
		Graph:               g,
		Shipped:             &shipped,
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

	if cfg.SemanticReviewer != nil {
		d.Semantic = &SemanticReview{}
		if cfg.Govulncheck.Mode.effective() == GovulncheckModeLazy && runCtx.Err() == nil && time.Until(deadlineOf(runCtx)) >= govulncheckMinTimeout {
			scanStarted := time.Now()
			scan := RunGovulncheck(runCtx, env, cfg.Govulncheck, GovulncheckDeciding, cfg.Log)
			d.Timing.ScanMS = time.Since(scanStarted).Milliseconds()
			env.GovulncheckScan = scan
			pre = append([]Observation{govulncheckObservation("gov-1", adv, scan)}, pre...)
		}
		if cfg.DownloadModules {
			if graph := measureSemanticPackageGraph(runCtx, env, cfg); graph != nil {
				pre = append([]Observation{*graph}, pre...)
			}
		}
		semanticStarted := time.Now()
		runSemantic(runCtx, cfg, env, g, pre, d)
		d.Timing.ModelMS = time.Since(semanticStarted).Milliseconds() - d.Timing.FallbackMS
		for _, question := range distributionQuestions {
			d.OpenQuestions = appendOpenQuestion(d.OpenQuestions, question)
		}
		d.ElapsedMS = time.Since(started).Milliseconds()
		if cfg.Case.OutDir != "" {
			if err := WriteReport(cfg.Case.OutDir, d); err != nil {
				return d, err
			}
		}
		return d, nil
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
		if len(cfg.Fallbacks) > 0 && runCtx.Err() == nil {
			fallbackStarted := time.Now()
			runFallbackInvestigators(runCtx, cfg, env, adv, g, pre, d)
			d.Timing.FallbackMS = time.Since(fallbackStarted).Milliseconds()
			if d.Verdict != VerdictUnknown {
				d.Warning = appendDecisionError(d.Warning, err.Error())
				return finish(nil)
			}
		}
		return finish(err)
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
	// every advisory entry absent from the build, every present entry's
	// vulnerable code byte-identical to the fixed release, then the model's
	// category completed by the facts its own claims admit. All measure and
	// verify the facts themselves and add no model turn; the release proof
	// runs only when none of them settled the case.
	applyRuntimeClosures(runCtx, env, adv, res.Observations, &answer)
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

	writeTranscript(cfg, res)
	return finish(nil)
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
		Policy:        decideWithGoVersionSource(category, claims, adv, env.Graph, env.Shipped, env.GoVersion, env.GoVersionSource),
	}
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

// closureGap records one runtime closure that did not fire and the first
// condition that stopped it.
func closureGap(answer *verifiedAnswer, name, gap string) {
	if answer == nil || strings.TrimSpace(gap) == "" {
		return
	}
	answer.Policy.Closures = append(answer.Policy.Closures, ClosureNote{Name: name, Gap: gap})
}

// closureDecisiveGap names the first decisive claim that forbids a closure.
func closureDecisiveGap(claims []Claim) string {
	for i, c := range claims {
		if !isDecisive(c) {
			continue
		}
		switch {
		case c.Status == StatusRefuted:
			return "a refuted decisive claim " + claimLabel(c, i)
		case c.Status == StatusUnverified && !govulncheckUnmeasured(c):
			return "a non-tool-limit unverified decisive claim " + claimLabel(c, i)
		}
	}
	return ""
}

// entryGapLabel names one advisory entry in a closure diagnostic.
func entryGapLabel(adv *Advisory, entry int) string {
	p, _ := advisoryEntryAt(adv, entry)
	return fmt.Sprintf("entry %d (%s)", entry, entryPackageLabel(p))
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

// entryVulnerableCodeIsGenerator reports whether one advisory entry's
// vulnerable package is a source generator. The same inspection that guards
// govulncheck silence guards the fixed-code closure: generated output may
// carry a copy of the vulnerable code no comparison of the generator package
// sees.
func entryVulnerableCodeIsGenerator(ctx context.Context, env Env, adv *Advisory, entry int) bool {
	return generatorPathsOnly(ctx, env, entryClosurePaths(adv, entry))
}

// --- runtime closure facts -------------------------------------------------

// verifiedClosureFact returns the first verified claim of this check and
// subject (and scope for absences) in the evidence, so a synthesized fact is
// never appended beside the model's own measurement.
func verifiedClosureFact(claims []Claim, check CheckKind, subject string, scope Scope) (Claim, bool) {
	subject = normalizeSubject(subject)
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != check ||
			normalizeSubject(c.Subject) != subject {
			continue
		}
		// For these checks the scope is part of the measured predicate: a
		// first_party fact is not the all_go fact the caller needs.
		switch check {
		case CheckAbsence, CheckSymbolAbsent, CheckSymbolNotLive:
			if c.Scope != scope {
				continue
			}
		}
		return c, true
	}
	return Claim{}, false
}

// closureClaimStatement words a runtime-synthesized closure fact for the
// report. Verified-only claims are published, so the statement is a fact.
func closureClaimStatement(c Claim) string {
	subject := strings.TrimSpace(c.Subject)
	switch c.Check {
	case CheckModuleVersion:
		if subject == stdlibPackage {
			return "the measured Go release clears the standard library advisory's affected ranges"
		}
		if strings.EqualFold(strings.TrimSpace(c.Want), "absent") {
			return subject + " is absent from the module build"
		}
		return fmt.Sprintf("%s is installed at %s", subject, strings.TrimSpace(c.Want))
	case CheckAbsence:
		return fmt.Sprintf("%s is absent from %s", subject, c.Scope)
	case CheckSymbolAbsent:
		return fmt.Sprintf("%s is not declared in %s", subject, c.Scope)
	case CheckSymbolNotLive:
		return fmt.Sprintf("%s has no call site in %s", subject, c.Scope)
	case CheckSymbolLive:
		return fmt.Sprintf("%s has a call site in %s", subject, c.Scope)
	case CheckFixedCodePresent:
		return fmt.Sprintf("the installed %s packages are byte-identical to the fixed release", subject)
	}
	return subject
}

// synthesizeClosureFact resolves one candidate through the same observation
// and citation plumbing the release closure uses, then verifies it. A verified
// claim of the same check and subject (and scope, where scope is part of the
// predicate) already in the evidence is reused instead. The second result
// reports whether a usable verified fact is in the returned evidence.
func synthesizeClosureFact(ctx context.Context, env Env, obs map[string]Observation, evidence []Claim, entry int, scoped bool, candidate Claim) ([]Claim, bool) {
	evidence, _, _, ok := synthesizeClosureFactResult(ctx, env, obs, evidence, entry, scoped, candidate)
	return evidence, ok
}

// synthesizeClosureFactResult is synthesizeClosureFact with the measured
// outcome: the returned claim is the reused or verified fact, or the failed
// verification when one ran, so a runtime pass can record what it attempted.
// appended is true only when a new verified claim joined the evidence.
func synthesizeClosureFactResult(ctx context.Context, env Env, obs map[string]Observation, evidence []Claim, entry int, scoped bool, candidate Claim) ([]Claim, Claim, bool, bool) {
	if ctx.Err() != nil {
		return evidence, Claim{}, false, false
	}
	if existing, ok := verifiedClosureFact(evidence, candidate.Check, candidate.Subject, candidate.Scope); ok {
		return evidence, existing, false, true
	}
	if obs == nil {
		return evidence, Claim{}, false, false
	}
	candidate.Role = RoleDecisive
	candidate.Statement = closureClaimStatement(candidate)
	if strings.TrimSpace(candidate.ID) == "" {
		candidate.ID = runtimeClaimID(evidence, len(evidence)+1)
	}
	candidate.Observations = nil
	id, ok := releaseMeasurementObservation(ctx, env, obs, candidate)
	if !ok {
		return evidence, candidate, false, false
	}
	candidate.Observations = []string{id}
	var verified []Claim
	if scoped {
		verified = verifyClaimsAtEntry(ctx, env, []Claim{candidate}, obs, entry)
	} else {
		verified = VerifyClaims(ctx, env, []Claim{candidate}, obs)
	}
	if len(verified) != 1 {
		return evidence, candidate, false, false
	}
	if verified[0].Status != StatusVerified {
		return evidence, verified[0], false, false
	}
	return append(evidence, verified[0]), verified[0], true, true
}

// absentModuleCandidate names the module a closure (a) absent claim should
// measure for one closure path: the advisory package when it is the path's
// module prefix. An advisory named package that does not own the import path
// leaves the module unmeasured; a package path is never guessed to be a
// module.
func absentModuleCandidate(p AffectedPackage, path string) string {
	path = strings.TrimSpace(path)
	base := strings.TrimSpace(p.Package)
	if base != "" && (path == base || strings.HasPrefix(path, base+"/")) {
		return base
	}
	return ""
}

// absentEntryStructuralGap names the first condition closure (a) already
// knows cannot hold for one entry: a selected module owns a closure path, or
// the entry names no path at all.
func absentEntryStructuralGap(adv *Advisory, graph *ModuleGraph, entry int) string {
	label := entryGapLabel(adv, entry)
	paths := entryClosurePaths(adv, entry)
	if len(paths) == 0 {
		return label + ": no advisory package path"
	}
	for _, path := range paths {
		if mod, ok := advisoryModuleFor(graph, path); ok && strings.TrimSpace(mod.Path) != "" {
			return label + ": module present"
		}
	}
	return ""
}

// synthesizeAbsentEntry resolves the absent module and every all_go path
// absence of one entry. It stops at the first fact the snapshot does not
// verify; the entry gap then names it.
func synthesizeAbsentEntry(ctx context.Context, env Env, obs map[string]Observation, evidence []Claim, adv *Advisory, entry int) []Claim {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return evidence
	}
	for _, path := range entryClosurePaths(adv, entry) {
		module := absentModuleCandidate(p, path)
		if module == "" {
			return evidence
		}
		evidence, ok = synthesizeClosureFact(ctx, env, obs, evidence, entry, false,
			Claim{Check: CheckModuleVersion, Subject: module, Want: "absent", Entry: entry})
		if !ok {
			return evidence
		}
		evidence, ok = synthesizeClosureFact(ctx, env, obs, evidence, entry, false,
			Claim{Check: CheckAbsence, Subject: path, Scope: ScopeAllGo, Entry: entry})
		if !ok {
			return evidence
		}
	}
	return evidence
}

// absentEntryGapAfter names the first unmet condition of closure (a) for one
// entry after synthesis.
func absentEntryGapAfter(claims []Claim, adv *Advisory, graph *ModuleGraph, entry int) string {
	label := entryGapLabel(adv, entry)
	for _, path := range entryClosurePaths(adv, entry) {
		if !verifiedAllGoAbsence(claims, path) {
			return fmt.Sprintf("%s: absence %s over %s not verified", label, path, ScopeAllGo)
		}
		if !absentModuleOwnsPath(claims, path, graph) {
			return fmt.Sprintf("%s: module absent not verified for %s", label, path)
		}
	}
	return ""
}

// synthesizeReleaseEntryFacts resolves the release requirements of one stdlib
// entry in requirement order and stops at the first fact the snapshot does not
// verify.
func synthesizeReleaseEntryFacts(ctx context.Context, env Env, obs map[string]Observation, evidence []Claim, adv *Advisory, requirements map[releaseKey][]Claim, entry int) []Claim {
	for _, key := range sortedReleaseKeys(requirements) {
		if key.entry != entry || len(requirements[key]) == 0 {
			continue
		}
		for _, req := range releaseRequiredProof(requirements[key], key, evidence, env.Graph) {
			if releaseRequirementMet(req, evidence, env.Graph) {
				continue
			}
			var ok bool
			evidence, ok = synthesizeClosureFact(ctx, env, obs, evidence, entry, true, req)
			if !ok || !releaseRequirementMet(req, evidence, env.Graph) {
				return evidence
			}
		}
	}
	return evidence
}

// closureRequirementGap words one unmet release requirement without the module
// prefix the release-closure diagnostic adds.
func closureRequirementGap(req Claim, goRelease string) string {
	subject := normalizeSubject(req.Subject)
	switch req.Check {
	case CheckModuleVersion:
		if subject == stdlibPackage {
			if goRelease != "" {
				return fmt.Sprintf("the measured Go release go%s does not clear every fixed release", goRelease)
			}
			return "the go directive does not clear every fixed release"
		}
		return fmt.Sprintf("module_version %s at %s not verified", subject, strings.TrimSpace(req.Want))
	case CheckReleaseCodeMatches:
		return "release_code_matches " + subject + " not verified"
	case CheckSymbolAbsent:
		return fmt.Sprintf("symbol_absent %s over %s not verified", subject, req.Scope)
	case CheckAbsence:
		return fmt.Sprintf("absence %s over %s not verified", subject, req.Scope)
	default:
		return fmt.Sprintf("%s not verified", req.Check)
	}
}

// stdlibClosureProof reports whether one stdlib entry's complete toolchain
// proof is met. Unlike releaseFormForEntry it does not veto on a verified
// reachable trace: the measured release is the version fact that supersedes a
// range-based finding for the standard library.
func stdlibClosureProof(claims []Claim, requirements map[releaseKey][]Claim, graph *ModuleGraph, entry int) bool {
	keys := 0
	for _, key := range sortedReleaseKeys(requirements) {
		if key.entry != entry {
			continue
		}
		keys++
		required := releaseRequiredProof(requirements[key], key, claims, graph)
		if graph == nil || len(required) == 0 {
			return false
		}
		for _, req := range required {
			if !releaseRequirementMet(req, claims, graph) {
				return false
			}
		}
	}
	return keys > 0
}

// stdlibEntryGap names the first unmet requirement of one stdlib entry's
// complete toolchain proof.
func stdlibEntryGap(claims []Claim, adv *Advisory, requirements map[releaseKey][]Claim, graph *ModuleGraph, entry int, goRelease string) string {
	if stdlibClosureProof(claims, requirements, graph, entry) {
		return ""
	}
	label := fmt.Sprintf("entry %d (%s)", entry, stdlibPackage)
	for _, key := range sortedReleaseKeys(requirements) {
		if key.entry != entry {
			continue
		}
		required := releaseRequiredProof(requirements[key], key, claims, graph)
		if graph == nil || len(required) == 0 {
			if goRelease != "" {
				return fmt.Sprintf("%s: the measured Go release go%s is not proven outside the advisory's affected ranges", label, goRelease)
			}
			return label + ": the go directive is not proven outside the advisory's affected ranges"
		}
		for _, req := range required {
			if releaseRequirementMet(req, claims, graph) {
				continue
			}
			return label + ": " + closureRequirementGap(req, goRelease)
		}
	}
	return label + ": standard-library toolchain proof incomplete"
}

// closureFixedCandidates names the present module_version and fixed_code
// facts closure (b) needs for one present non-stdlib entry: one pair per
// selected module owner of the entry's closure paths.
func closureFixedCandidates(adv *Advisory, graph *ModuleGraph, entry int) ([]Claim, string) {
	paths := entryClosurePaths(adv, entry)
	if len(paths) == 0 {
		return nil, "no advisory package path"
	}
	owners := map[string]Module{}
	for _, path := range paths {
		mod, ok := advisoryModuleFor(graph, path)
		if !ok || strings.TrimSpace(mod.Path) == "" {
			return nil, "no selected module owns " + path
		}
		if strings.TrimSpace(mod.Version) == "" {
			return nil, "module " + mod.Path + " has no installed version"
		}
		if replaced := strings.Fields(strings.TrimSpace(graph.Replacements[mod.Path])); len(replaced) > 0 && replaced[0] != mod.Path {
			return nil, "module " + mod.Path + " is replaced"
		}
		owners[mod.Path] = mod
	}
	modules := make([]string, 0, len(owners))
	for module := range owners {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	var out []Claim
	for _, module := range modules {
		out = append(out,
			Claim{Check: CheckModuleVersion, Subject: module, Want: owners[module].Version, Entry: entry},
			Claim{Check: CheckFixedCodePresent, Subject: module, Scope: Scope(moduleScopePrefix + module), Entry: entry})
	}
	return out, ""
}

// fixedEntryGapAfter names the first unmet condition of closure (b) for one
// present non-stdlib entry after synthesis.
func fixedEntryGapAfter(claims []Claim, adv *Advisory, graph *ModuleGraph, entry int) string {
	label := entryGapLabel(adv, entry)
	paths := entryClosurePaths(adv, entry)
	if len(paths) == 0 {
		return label + ": no advisory package path"
	}
	for _, path := range paths {
		mod, ok := advisoryModuleFor(graph, path)
		if !ok || strings.TrimSpace(mod.Path) == "" {
			return label + ": no selected module owns " + path
		}
		var fixed *Claim
		for i := range claims {
			c := &claims[i]
			if c.Status != StatusVerified || c.Check != CheckFixedCodePresent ||
				strings.TrimSpace(c.Subject) != strings.TrimSpace(mod.Path) ||
				!claimCoversEntry(*c, entry, adv, graph) {
				continue
			}
			fixed = c
			break
		}
		if fixed == nil {
			return label + ": fixed_code_present " + mod.Path + " not verified"
		}
		if !fixed.fixedCodeComplete {
			return fmt.Sprintf("%s: advisory paths compared %d of %d",
				label, fixed.fixedCodeCompared, fixed.fixedCodeExpected)
		}
		versionOK := false
		for _, v := range claims {
			if v.Status != StatusVerified || v.Check != CheckModuleVersion ||
				strings.TrimSpace(v.Subject) != strings.TrimSpace(mod.Path) ||
				strings.EqualFold(strings.TrimSpace(v.Want), "absent") ||
				!claimCoversEntry(v, entry, adv, graph) ||
				!moduleClaimForEntry(v, entry, adv, graph) {
				continue
			}
			if replaced := strings.TrimSpace(v.ReplacedBy); replaced != "" && !replacementKeepsModule(v) {
				continue
			}
			versionOK = true
			break
		}
		if !versionOK {
			return fmt.Sprintf("%s: module_version %s at %s not verified", label, mod.Path, mod.Version)
		}
	}
	return ""
}

// applyRuntimeClosures runs the deterministic passes that judge the settled
// answer, in order: every advisory entry absent from the build, every present
// entry's vulnerable code identical to the fixed release, the model's
// category completed by the facts its own claims admit, then the
// release-not-affected proof. A pass stops the sequence once the answer is
// accepted or a closure decided the category, so no later pass can veto an
// earlier runtime decision.
func applyRuntimeClosures(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	if answer == nil {
		return
	}
	settled := func() bool { return answer.Policy.Accepted || answer.Policy.Closed != "" }
	applyAbsentModulesClosure(ctx, env, adv, obs, answer)
	if settled() {
		return
	}
	applyFixedCodeClosure(ctx, env, adv, obs, answer)
	if settled() {
		return
	}
	applyCompletionPass(ctx, env, adv, obs, answer)
	if settled() {
		return
	}
	applyReleaseClosure(ctx, env, adv, obs, answer)
}

// applyAbsentModulesClosure measures and verifies the absent-module facts
// itself, then closes the case when every advisory entry is covered: each
// entry's module is verifiably absent and each closure path is verifiably
// absent over all_go, or a stdlib entry has its complete toolchain proof. It
// never overrides a refuted or non-tool-limit unverified decisive claim, or a
// verified reachable trace.
func applyAbsentModulesClosure(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	const name = "absent_modules"
	if answer == nil || ctx.Err() != nil {
		return
	}
	if !answer.Category.Valid() {
		return
	}
	if answer.Policy.Closed != "" {
		return
	}
	if adv == nil || env.Graph == nil {
		closureGap(answer, name, "the module graph is not measured")
		return
	}
	if answer.Policy.Accepted {
		closureGap(answer, name, "the answer's category was accepted")
		return
	}
	if gap := closureDecisiveGap(answer.Claims); gap != "" {
		closureGap(answer, name, gap)
		return
	}
	if len(verifiedReachableClaims(answer.Claims)) > 0 {
		closureGap(answer, name, "a verified govulncheck_reachable trace")
		return
	}
	// E11.4: on an unvendored checkout all_go is the product tree alone, so
	// the absence this closure measures is checkout-only and cannot waive a
	// tool limit; a partial scan may have missed a first-party wrapper in a
	// dependency's source. A vendored snapshot's all_go covers the build
	// closure, so the waiver is allowed there.
	if !env.Graph.Vendored {
		for i, c := range answer.Claims {
			if govulncheckUnmeasured(c) {
				closureGap(answer, name,
					"unvendored checkout: the checkout-only absence cannot waive the unmeasured govulncheck claim "+
						unmeasuredClaimLabel(c, i))
				return
			}
		}
	}
	entries := advisoryEntries(adv)
	if len(entries) == 0 {
		closureGap(answer, name, "the advisory names no Go entry")
		return
	}
	requirements := releaseProofRequirements(adv, env.Graph, env.GoVersion, env.GoVersionSource)
	goRelease := envToolchainFact(env).ticket
	evidence := append([]Claim(nil), answer.Claims...)
	modules := 0
	for entry := range entries {
		p, _ := advisoryEntryAt(adv, entry)
		if strings.TrimSpace(p.Package) == stdlibPackage {
			evidence = synthesizeReleaseEntryFacts(ctx, env, obs, evidence, adv, requirements, entry)
			if ctx.Err() != nil {
				return
			}
			if gap := stdlibEntryGap(evidence, adv, requirements, env.Graph, entry, goRelease); gap != "" {
				closureGap(answer, name, gap)
				return
			}
			continue
		}
		if gap := absentEntryStructuralGap(adv, env.Graph, entry); gap != "" {
			closureGap(answer, name, gap)
			return
		}
		evidence = synthesizeAbsentEntry(ctx, env, obs, evidence, adv, entry)
		if ctx.Err() != nil {
			return
		}
		if gap := absentEntryGapAfter(evidence, adv, env.Graph, entry); gap != "" {
			closureGap(answer, name, gap)
			return
		}
		modules++
	}
	if modules == 0 {
		// A stdlib-only advisory is the release closure's case: its basis
		// names the toolchain proof, not a module absence.
		closureGap(answer, name, "no non-stdlib advisory entry")
		return
	}
	model := answer.Category
	answer.Category = CategoryCodeNotPresent
	answer.Claims = evidence
	answer.Policy = closurePolicy(evidence, model, "absent_modules",
		[]string{"lexical:import_absence_all_go", "module_not_in_build"},
		answer.Policy, nil)
	answer.RuntimeObservations = citedRuntimeObservations(obs, evidence)
	answer.Summary = "[runtime] closed on verified facts: every advisory entry's module is absent from the build"
}

// applyFixedCodeClosure measures and verifies the fixed-code facts itself,
// then closes the case when every present advisory entry's vulnerable packages
// are byte-identical to the fixed release and a verified present
// module_version names the same owner. It supersedes a verified
// govulncheck_reachable finding (the tool flags by version range, the code is
// the fact) but never a refuted or non-tool-limit unverified decisive claim, a
// verified generated_code positive, or a present entry whose vulnerable
// package is a generator.
func applyFixedCodeClosure(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	const name = "fixed_code"
	if answer == nil || ctx.Err() != nil {
		return
	}
	if !answer.Category.Valid() {
		return
	}
	if answer.Policy.Closed != "" {
		return
	}
	if adv == nil || env.Graph == nil {
		closureGap(answer, name, "the module graph is not measured")
		return
	}
	if answer.Policy.Accepted {
		closureGap(answer, name, "the answer's category was accepted")
		return
	}
	if gap := closureDecisiveGap(answer.Claims); gap != "" {
		closureGap(answer, name, gap)
		return
	}
	for _, c := range answer.Claims {
		if c.Status == StatusVerified && c.Check == CheckGeneratedCode {
			closureGap(answer, name, "a verified generated_code positive")
			return
		}
	}
	entries := advisoryEntries(adv)
	if len(entries) == 0 {
		closureGap(answer, name, "the advisory names no Go entry")
		return
	}
	requirements := releaseProofRequirements(adv, env.Graph, env.GoVersion, env.GoVersionSource)
	goRelease := envToolchainFact(env).ticket
	evidence := append([]Claim(nil), answer.Claims...)
	present := 0
	fixedPresent := 0
	for entry := range entries {
		p, _ := advisoryEntryAt(adv, entry)
		if !entryPresentInProduct(adv, env.Graph, entry) {
			if gap := absentEntryStructuralGap(adv, env.Graph, entry); gap != "" {
				closureGap(answer, name, gap)
				return
			}
			evidence = synthesizeAbsentEntry(ctx, env, obs, evidence, adv, entry)
			if ctx.Err() != nil {
				return
			}
			if gap := absentEntryGapAfter(evidence, adv, env.Graph, entry); gap != "" {
				closureGap(answer, name, gap)
				return
			}
			continue
		}
		present++
		if strings.TrimSpace(p.Package) == stdlibPackage {
			if env.GoVersionSource == goVersionSourceBuild && len(p.ImportPaths) > 0 && !slices.ContainsFunc(p.ImportPaths, func(path string) bool {
				return !slices.Contains(env.buildStdlibPaths, path)
			}) {
				var verified bool
				evidence, verified = synthesizeClosureFact(ctx, env, obs, evidence, entry, true, Claim{
					Check: CheckModuleVersion, Subject: stdlibPackage, Want: string(VersionNotAffected), Entry: entry,
				})
				if !verified {
					closureGap(answer, name, entryGapLabel(adv, entry)+": measured build toolchain is not proven fixed")
					return
				}
				continue
			}
			evidence = synthesizeReleaseEntryFacts(ctx, env, obs, evidence, adv, requirements, entry)
			if ctx.Err() != nil {
				return
			}
			if gap := stdlibEntryGap(evidence, adv, requirements, env.Graph, entry, goRelease); gap != "" {
				closureGap(answer, name, gap)
				return
			}
			continue
		}
		if entryVulnerableCodeIsGenerator(ctx, env, adv, entry) {
			closureGap(answer, name, entryGapLabel(adv, entry)+": vulnerable package is a generator")
			return
		}
		candidates, gap := closureFixedCandidates(adv, env.Graph, entry)
		if gap != "" {
			closureGap(answer, name, entryGapLabel(adv, entry)+": "+gap)
			return
		}
		for _, candidate := range candidates {
			var ok bool
			evidence, ok = synthesizeClosureFact(ctx, env, obs, evidence, entry, true, candidate)
			if !ok {
				break
			}
		}
		if ctx.Err() != nil {
			return
		}
		if gap := fixedEntryGapAfter(evidence, adv, env.Graph, entry); gap != "" {
			if len(verifiedReachableClaims(evidence)) > 0 && strings.Contains(gap, "advisory paths compared") {
				gap = "verified govulncheck_reachable without complete fixed-code proof"
			}
			closureGap(answer, name, gap)
			return
		}
		fixedPresent++
	}
	if present == 0 || fixedPresent == 0 {
		// A stdlib-only advisory is the release closure's case: its basis
		// names the toolchain proof, not a fixed module comparison.
		closureGap(answer, name, "no present advisory module")
		return
	}
	superseded := make([]string, 0, len(answer.Claims))
	for i, c := range verifiedReachableClaims(evidence) {
		superseded = append(superseded, unmeasuredClaimLabel(c, i))
	}
	model := answer.Category
	answer.Category = CategoryCodeNotPresent
	answer.Claims = evidence
	answer.Policy = closurePolicy(evidence, model, "fixed_code",
		[]string{"fixed_code_present+module_version"}, answer.Policy, superseded)
	answer.RuntimeObservations = citedRuntimeObservations(obs, evidence)
	answer.Summary = "[runtime] closed on verified facts: every present advisory module carries the fixed release's vulnerable code"
}

// completionClaimKey identifies the fact a model claim states, so the
// completion pass can pair a decisive UNVERIFIED claim with the synthesized
// fact that measures the same check, subject and scope.
type completionClaimKey struct {
	check   CheckKind
	subject string
	scope   Scope
}

// completionSynthesisKey returns the key of the fact the completion pass may
// measure in place of a model claim, and false for a check outside the E14.4
// authoring set. symbol_not_live, symbol_absent and absence are synthesized at
// the scope their forms read; module_version and fixed_code_present are entry
// facts, attempted for the installed module (the version check ignores scope,
// the fixed-code check reads the module's own tree).
func completionSynthesisKey(c Claim) (completionClaimKey, bool) {
	subject := normalizeSubject(c.Subject)
	if subject == "" {
		return completionClaimKey{}, false
	}
	switch c.Check {
	case CheckAbsence:
		if c.Scope != ScopeAllGo {
			return completionClaimKey{}, false
		}
		return completionClaimKey{check: CheckAbsence, subject: subject, scope: ScopeAllGo}, true
	case CheckSymbolAbsent:
		if c.Scope != ScopeFirstParty {
			return completionClaimKey{}, false
		}
		return completionClaimKey{check: CheckSymbolAbsent, subject: subject, scope: ScopeFirstParty}, true
	case CheckSymbolNotLive:
		if c.Scope != ScopeAllGo {
			return completionClaimKey{}, false
		}
		return completionClaimKey{check: CheckSymbolNotLive, subject: subject, scope: ScopeAllGo}, true
	case CheckModuleVersion:
		return completionClaimKey{check: CheckModuleVersion, subject: subject}, true
	case CheckFixedCodePresent:
		scope := c.Scope
		if scope == "" {
			scope = Scope(moduleScopePrefix + subject)
		}
		if scope != Scope(moduleScopePrefix+subject) {
			return completionClaimKey{}, false
		}
		return completionClaimKey{check: CheckFixedCodePresent, subject: subject, scope: scope}, true
	}
	return completionClaimKey{}, false
}

// completionDecisiveGap names the first decisive claim that forbids the
// completion pass. A REFUTED claim always vetoes. An UNVERIFIED non-tool-limit
// claim vetoes unless the pass is authorized to synthesize the same check,
// subject and scope in its place: the synthesized result then stands in for
// the model's claim, and one the pass cannot measure leaves the model claim
// vetoing. The E11 tool-limit rule is unchanged.
func completionDecisiveGap(claims []Claim) string {
	for i, c := range claims {
		if !isDecisive(c) {
			continue
		}
		if c.Status == StatusRefuted {
			return "a refuted decisive claim " + claimLabel(c, i)
		}
		if c.Status != StatusUnverified || govulncheckUnmeasured(c) {
			continue
		}
		if _, ok := completionSynthesisKey(c); !ok {
			return "a non-tool-limit unverified decisive claim " + claimLabel(c, i)
		}
	}
	return ""
}

// applyCompletionPass completes the category the model proposed with the facts
// its own claims admit: a module version for the entries its route claims
// name (else every present entry) and the standard library with the measured
// toolchain, a fixed-code comparison for every present entry's module, and an
// all_go absence, first_party symbol absence or all_go symbol-not-live fact
// only for a subject the model already claimed under that check. A decisive
// UNVERIFIED model claim of a fact the pass measures is replaced by that
// synthesized fact and recorded as the replacement. The runtime adds no model
// turn and never changes the category; it closes with "completed" only when
// the re-judged category becomes accepted.
func applyCompletionPass(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	const name = "completion"
	if answer == nil || ctx.Err() != nil {
		return
	}
	if !answer.Category.Valid() || answer.Policy.Accepted || answer.Policy.Closed != "" {
		return
	}
	// An abstention has no category to complete: the E12 closures own it.
	if answer.Category == CategoryUncertain {
		return
	}
	if adv == nil || env.Graph == nil {
		closureGap(answer, name, "the module graph is not measured")
		return
	}
	if gap := completionDecisiveGap(answer.Claims); gap != "" {
		closureGap(answer, name, gap)
		return
	}

	evidence := append([]Claim(nil), answer.Claims...)
	var synthesized []SynthesizedClaim
	seen := map[string]bool{}
	// standIns names the measured fact that can replace one decisive model
	// claim: the synthesized claim or the verified fact the pass reused. A
	// failed or refused attempt records no stand-in.
	standIns := map[completionClaimKey]SynthesizedClaim{}

	recordAttempt := func(check CheckKind, subject string, scope Scope, id, reason string, status VerifyStatus) SynthesizedClaim {
		if strings.TrimSpace(id) == "" {
			id = nextCompletionClaimID(evidence, synthesized)
		}
		if strings.TrimSpace(reason) == "" {
			reason = "the runtime could not measure this fact"
		}
		if status == "" {
			status = StatusUnverified
		}
		record := SynthesizedClaim{
			ID: id, Check: check, Subject: subject, Scope: scope,
			Status: status, Reason: reason,
		}
		synthesized = append(synthesized, record)
		return record
	}

	// attempt measures one candidate through the shared closure plumbing and
	// records the verified fact or the reason it could not join the evidence.
	// A refusal is the guard policy: the claim is recorded but never measured.
	attempt := func(candidate Claim, scoped bool, refusal string) {
		if ctx.Err() != nil {
			return
		}
		key := completionClaimKey{
			check:   candidate.Check,
			subject: normalizeSubject(candidate.Subject),
			scope:   candidate.Scope,
		}
		seenKey := string(key.check) + "\x00" + key.subject + "\x00" + string(key.scope)
		if seen[seenKey] {
			return
		}
		seen[seenKey] = true
		// The model's own verified fact of this check and subject (and scope)
		// is reused by the policy; it is not a runtime synthesis.
		if fact, ok := verifiedClosureFact(evidence, candidate.Check, candidate.Subject, candidate.Scope); ok {
			standIns[key] = SynthesizedClaim{
				ID: fact.ID, Check: fact.Check, Subject: fact.Subject,
				Scope: fact.Scope, Status: fact.Status,
			}
			return
		}
		if refusal != "" {
			recordAttempt(candidate.Check, candidate.Subject, candidate.Scope, "", refusal, StatusUnverified)
			return
		}
		candidate.ID = nextCompletionClaimID(evidence, synthesized)
		var fact Claim
		var appended, ok bool
		evidence, fact, appended, ok = synthesizeClosureFactResult(ctx, env, obs, evidence, candidate.Entry, scoped, candidate)
		if appended {
			if fact.Check == CheckFixedCodePresent && !fact.fixedCodeComplete {
				// The E12 condition needs a complete comparison: a verified
				// identical subset proves nothing about the paths it did not
				// compare, so the claim is recorded and kept out of the form.
				evidence = evidence[:len(evidence)-1]
				reason := "the fixed-code form needs a complete comparison"
				if fact.fixedCodeExpected > 0 {
					reason = fmt.Sprintf("advisory paths compared %d of %d; the fixed-code form needs a complete comparison",
						fact.fixedCodeCompared, fact.fixedCodeExpected)
				}
				synthesized = append(synthesized, SynthesizedClaim{
					ID: fact.ID, Check: fact.Check, Subject: fact.Subject,
					Scope: fact.Scope, Status: fact.Status, Reason: reason,
				})
				return
			}
			record := SynthesizedClaim{
				ID: fact.ID, Check: fact.Check, Subject: fact.Subject,
				Scope: fact.Scope, Status: fact.Status, Reason: fact.Reason,
			}
			synthesized = append(synthesized, record)
			standIns[key] = record
			return
		}
		if ok {
			standIns[key] = SynthesizedClaim{
				ID: fact.ID, Check: fact.Check, Subject: fact.Subject,
				Scope: fact.Scope, Status: fact.Status,
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		record := recordAttempt(candidate.Check, candidate.Subject, candidate.Scope, fact.ID, fact.Reason, fact.Status)
		if record.Status == StatusRefuted {
			standIns[key] = record
		}
	}

	// (i) module_version for the entries the model's route claims name, else
	// every present entry. The standard library uses the measured toolchain;
	// an entry the toolchain cannot classify records the failed attempt.
	targets := completionRouteEntries(answer.Claims, adv, env.Graph)
	if len(targets) == 0 {
		for entry := range advisoryEntries(adv) {
			if entryPresentInProduct(adv, env.Graph, entry) {
				targets[entry] = true
			}
		}
	}
	var targetEntries []int
	for entry := range targets {
		targetEntries = append(targetEntries, entry)
	}
	sort.Ints(targetEntries)
	measureLiveSymbols := answer.Category == CategoryVulnerable && len(verifiedReachableClaims(answer.Claims)) > 0
	for _, entry := range targetEntries {
		p, ok := advisoryEntryAt(adv, entry)
		if !ok {
			continue
		}
		if strings.TrimSpace(p.Package) == stdlibPackage {
			if want := completionStdlibWant(env, p); want != "" {
				attempt(Claim{Check: CheckModuleVersion, Subject: stdlibPackage, Want: want, Entry: entry}, true, "")
			}
			continue
		}
		versions := completionVersionCandidates(adv, env.Graph, entry)
		for _, candidate := range versions {
			attempt(candidate, true, "")
		}
		if measureLiveSymbols && slices.ContainsFunc(answer.Claims, func(c Claim) bool {
			return c.Status == StatusVerified && c.Check == CheckOccurrence && c.Scope == ScopeFirstParty &&
				isImportSubject(c, adv) && claimCoversEntry(c, entry, adv, env.Graph)
		}) {
			for _, module := range versions {
				for _, symbol := range p.Symbols {
					attempt(Claim{Check: CheckSymbolLive, Subject: symbol, Scope: Scope(moduleScopePrefix + module.Subject), Entry: entry}, true, "")
				}
			}
		}
	}

	// (ii) fixed_code_present for every present entry's module. A generator
	// entry is excluded by the E12 condition: the comparison sees the
	// generator's source, never the output it emits into the product. A
	// verified generated_code positive keeps the fixed-code form off for the
	// same reason.
	generatedPositive := false
	for _, c := range answer.Claims {
		if c.Status == StatusVerified && c.Check == CheckGeneratedCode {
			generatedPositive = true
			break
		}
	}
	if !generatedPositive {
		for entry := range advisoryEntries(adv) {
			p, ok := advisoryEntryAt(adv, entry)
			if !ok || strings.TrimSpace(p.Package) == stdlibPackage ||
				!entryPresentInProduct(adv, env.Graph, entry) {
				continue
			}
			if entryVulnerableCodeIsGenerator(ctx, env, adv, entry) {
				continue
			}
			candidates, gap := closureFixedCandidates(adv, env.Graph, entry)
			if gap != "" {
				continue
			}
			for _, candidate := range candidates {
				if candidate.Check == CheckFixedCodePresent {
					attempt(candidate, true, "")
				}
			}
		}
	}

	// (iii)-(v) the model's own reachability subjects, completed at the scope
	// the category's forms read. A subject the model never claimed under the
	// check is never introduced.
	for _, c := range answer.Claims {
		subject := normalizeSubject(c.Subject)
		if subject == "" {
			continue
		}
		switch c.Check {
		case CheckAbsence:
			attempt(Claim{Check: CheckAbsence, Subject: subject, Scope: ScopeAllGo}, false, "")
		case CheckSymbolAbsent:
			attempt(Claim{Check: CheckSymbolAbsent, Subject: subject, Scope: ScopeFirstParty}, false, "")
		case CheckSymbolNotLive:
			candidate := Claim{Check: CheckSymbolNotLive, Subject: subject, Scope: ScopeAllGo}
			if fact, ok := verifiedClosureFact(evidence, candidate.Check, candidate.Subject, candidate.Scope); ok {
				standIns[completionClaimKey{check: candidate.Check, subject: subject, scope: candidate.Scope}] =
					SynthesizedClaim{ID: fact.ID, Check: fact.Check, Subject: fact.Subject,
						Scope: fact.Scope, Status: fact.Status}
				continue
			}
			attempt(candidate, false, completionSymbolNotLiveRefusal(ctx, env, adv, c, subject))
		}
	}

	// A decisive UNVERIFIED model claim whose fact the pass measured is
	// replaced by the synthesized claim: E14.4 completes a half the model
	// attempted. The model claim is recorded as the replacement and removed
	// from the evidence. A stand-in the product refutes still rejects the
	// answer, and a claim with no measured stand-in stays in place and vetoes.
	refutedReplacement := false
	replaced := make([]bool, len(answer.Claims))
	var replacements []SynthesizedClaim
	for i, c := range answer.Claims {
		if c.Status != StatusUnverified || !isDecisive(c) || govulncheckUnmeasured(c) {
			continue
		}
		key, ok := completionSynthesisKey(c)
		if !ok {
			continue
		}
		standIn, ok := standIns[key]
		if !ok {
			continue
		}
		replaced[i] = true
		if standIn.Status == StatusRefuted {
			refutedReplacement = true
		}
		id := strings.TrimSpace(c.ID)
		if id == "" {
			id = claimLabel(c, i)
		}
		replacements = append(replacements, SynthesizedClaim{
			ID: id, Check: c.Check, Subject: c.Subject, Scope: c.Scope,
			Status: StatusUnverified, Used: false,
			Reason: "replaced by " + strings.TrimSpace(standIn.ID),
		})
	}
	if len(replacements) > 0 {
		kept := make([]Claim, 0, len(evidence)-len(replacements))
		for i, c := range evidence {
			if i < len(replaced) && replaced[i] {
				continue
			}
			kept = append(kept, c)
		}
		evidence = kept
		synthesized = append(synthesized, replacements...)
	}

	if len(synthesized) == 0 {
		return
	}
	if ctx.Err() != nil {
		return
	}
	policy := decideWithGoVersionSource(answer.Category, evidence, adv, env.Graph,
		env.Shipped, env.GoVersion, env.GoVersionSource)
	answer.Claims = evidence
	answer.RuntimeObservations = citedRuntimeObservations(obs, evidence)
	if !policy.Accepted || refutedReplacement {
		// The model's category still fails under every existing gate. The
		// verified runtime facts stay published and every attempt stays
		// recorded; no closure fired. A refuted stand-in rejects even when the
		// remaining evidence would satisfy the category.
		answer.Policy.Synthesized = synthesized
		return
	}
	// The pass changes no category: it completes the one the model proposed.
	model := answer.Category
	policy.Closed = "completed"
	policy.ModelCategory = model
	markCompletionUsed(answer.Category, evidence, adv, env, synthesized, policy.Accepted)
	policy.Synthesized = synthesized
	answer.Policy = policy
	if summary := strings.TrimSpace(answer.Summary); summary != "" {
		answer.Summary = "[runtime] completed by measurement: " + summary
	} else {
		answer.Summary = "[runtime] completed by measurement"
	}
}

// completionRouteEntries lists the present entries the model's verified
// reachability claims name. An empty set means the model offered no route, so
// the version facts cover every present entry.
func completionRouteEntries(claims []Claim, adv *Advisory, graph *ModuleGraph) map[int]bool {
	targets := map[int]bool{}
	for _, c := range claims {
		if c.Status != StatusVerified || !completionReachabilityClaim(c, adv) {
			continue
		}
		for _, entry := range claimEntryOwners(c) {
			if entry >= 0 && entryPresentInProduct(adv, graph, entry) {
				targets[entry] = true
			}
		}
	}
	return targets
}

// completionReachabilityClaim mirrors the policy's vulnerable-form routes: a
// claim that names code the product reaches.
func completionReachabilityClaim(c Claim, adv *Advisory) bool {
	switch c.Check {
	case CheckSymbolLive, CheckGovulncheckReachable, CheckTransitiveImport, CheckGeneratedCode:
		return true
	case CheckOccurrence, CheckSymbolPresent:
		return c.Scope == ScopeFirstParty && (isSymbolSubject(c, adv) || isImportSubject(c, adv))
	}
	return false
}

// completionVersionCandidates names the installed module_version facts of one
// present entry: one per selected module owner of its closure paths. A
// replacement is a fact of the version claim (ReplacedBy), not a reason to
// suppress the measurement; the policy decides what the replacement means.
func completionVersionCandidates(adv *Advisory, graph *ModuleGraph, entry int) []Claim {
	versions := map[string]string{}
	for _, path := range entryClosurePaths(adv, entry) {
		mod, ok := advisoryModuleFor(graph, path)
		if !ok {
			continue
		}
		module := strings.TrimSpace(mod.Path)
		version := strings.TrimSpace(mod.Version)
		if module == "" || version == "" {
			continue
		}
		versions[module] = version
	}
	modules := make([]string, 0, len(versions))
	for module := range versions {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	out := make([]Claim, 0, len(modules))
	for _, module := range modules {
		out = append(out, Claim{
			Check: CheckModuleVersion, Subject: module,
			Want: versions[module], Entry: entry,
		})
	}
	return out
}

// completionStdlibWant names the direction the measured toolchain supports for
// one stdlib entry: affected or not_affected when an exact release classifies
// it, and the directive's not_affected proof attempt otherwise.
func completionStdlibWant(env Env, p AffectedPackage) string {
	switch stdlibVersionStatus(p, envToolchainFact(env)) {
	case VersionAffected:
		return string(VersionAffected)
	case VersionNotAffected:
		return string(VersionNotAffected)
	}
	// Neither the directives nor an exact release classify the entry: attempt
	// the only proof the directives can carry. Verification records the
	// limitation, so the attempt stays visible without joining a form.
	return string(VersionNotAffected)
}

// completionSymbolNotLiveRefusal names the guard that forbids synthesizing a
// symbol_not_live fact for the model's subject, or "" when both guards pass.
func completionSymbolNotLiveRefusal(ctx context.Context, env Env, adv *Advisory, c Claim, subject string) string {
	entries := claimEntryOwners(c)
	if len(entries) == 0 {
		entries = advisoryEntriesForSubject(adv, c, subject)
	}
	if len(entries) == 0 {
		for entry := range advisoryEntries(adv) {
			entries = append(entries, entry)
		}
	}
	for _, entry := range entries {
		if entry < 0 {
			continue
		}
		if entryVulnerableCodeIsGenerator(ctx, env, adv, entry) {
			return entryGapLabel(adv, entry) + ": vulnerable package is a generator"
		}
	}
	if hidden, reason := completionReflectHidesSymbol(ctx, env, subject); hidden {
		return reason
	}
	return ""
}

// completionReflectHidesSymbol reports whether a first-party file that imports
// reflect carries the symbol's last segment as a quoted string: a dispatch by
// name is a call the lexical check cannot see. An unmeasured scan refuses the
// synthesis rather than publish a zero the guard cannot stand behind.
func completionReflectHidesSymbol(ctx context.Context, env Env, subject string) (bool, string) {
	name := lastSegment(subject, ".")
	if name == "" {
		return true, "the symbol has no last segment"
	}
	// The guard covers the whole first-party tree, not the shipped surface:
	// a helper outside the shipped roots can still dispatch by name.
	guardEnv := env
	guardEnv.Shipped = nil
	hits, cov, err := SearchHits(ctx, guardEnv, ScopeFirstParty, `"`+name+`"`)
	if err != nil {
		return true, "the reflect-string guard could not be measured: " + err.Error()
	}
	if cov.Skipped > 0 {
		return true, fmt.Sprintf("the reflect-string guard scan skipped %d files", cov.Skipped)
	}
	for _, hit := range hits {
		imports, ok := completionFileImportsReflect(env.Repo, hit.Path)
		if !ok {
			return true, "the reflect imports of " + hit.Path + " are not measured"
		}
		if imports {
			return true, "first-party file " + hit.Path + " imports reflect and carries " +
				strconv.Quote(name) + " as a string"
		}
	}
	return false, ""
}

// completionFileImportsReflect reads one first-party hit file's import block.
// ok is false when the file or its imports cannot be measured.
func completionFileImportsReflect(repo, path string) (imports, ok bool) {
	_, full, err := snapshotPath(repo, path)
	if err != nil {
		return false, false
	}
	edges, ok := fileImportEdges(full)
	if !ok {
		return false, false
	}
	for _, edge := range edges {
		if edge.path == "reflect" {
			return true, true
		}
	}
	return false, true
}

// nextCompletionClaimID returns the first unused runtime claim id over the
// evidence and the recorded attempts, so a dropped measurement never collides
// with a later synthesized claim.
func nextCompletionClaimID(evidence []Claim, synthesized []SynthesizedClaim) string {
	used := map[string]bool{}
	for _, c := range evidence {
		if id := strings.TrimSpace(c.ID); id != "" {
			used[id] = true
		}
	}
	for _, c := range synthesized {
		if id := strings.TrimSpace(c.ID); id != "" {
			used[id] = true
		}
	}
	for i := 1; ; i++ {
		id := fmt.Sprintf("rt-c%d", i)
		if !used[id] {
			return id
		}
	}
}

// markCompletionUsed sets Used on every verified attempt whose removal from
// the evidence makes the accepted category fail. A fact another complete form
// covers is measured but not part of the accepted basis.
func markCompletionUsed(category Category, evidence []Claim, adv *Advisory, env Env, synthesized []SynthesizedClaim, accepted bool) {
	if !accepted {
		return
	}
	for i := range synthesized {
		if synthesized[i].Status != StatusVerified {
			continue
		}
		without := make([]Claim, 0, len(evidence)-1)
		for _, c := range evidence {
			if c.ID == synthesized[i].ID {
				continue
			}
			without = append(without, c)
		}
		alt := decideWithGoVersionSource(category, without, adv, env.Graph,
			env.Shipped, env.GoVersion, env.GoVersionSource)
		synthesized[i].Used = !alt.Accepted
	}
}

// applyReleaseClosure tries the release-not-affected proof after the answer's
// own verification. It never overrides a failed decisive claim, a verified
// reachable trace, a technical failure with no verified answer or an answer
// another step already settled, and it replaces the model's category only when
// every advisory entry is covered by a nonempty, fully verified proof. A
// partial proof decides nothing and is recorded as one open question.
func applyReleaseClosure(ctx context.Context, env Env, adv *Advisory, obs map[string]Observation, answer *verifiedAnswer) {
	if answer == nil || ctx.Err() != nil || adv == nil || env.Graph == nil || obs == nil {
		return
	}
	// A zero verifiedAnswer is a technical failure, not a proposal: there is
	// nothing to replace. A valid abstention with no claims is exactly the
	// case the runtime proof exists for. An accepted answer is complete, and
	// an answer a runtime closure already decided is complete too.
	if !answer.Category.Valid() || answer.Policy.Closed != "" || answer.Policy.Accepted {
		return
	}
	requirements := releaseProofRequirements(adv, env.Graph, env.GoVersion, env.GoVersionSource)
	if len(requirements) == 0 {
		return
	}
	// A declared release that the go directive contradicts is not a fact; the
	// synthesized wording and the policy use the release the fact admitted.
	effectiveGoRelease := envToolchainFact(env).ticket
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
	policy := decideWithGoVersionSource(CategoryCodeNotPresent, evidence, adv, env.Graph, nil, env.GoVersion, env.GoVersionSource)
	if !policy.Accepted || !basisHasRelease(policy.Basis) {
		// Publish only when the policy accepted the release form itself, with
		// the basis (and suffix) the policy computed. Never prepend a basis to
		// a verdict another form carried.
		return
	}
	answer.Category = CategoryCodeNotPresent
	answer.Claims = evidence
	previousSynthesized := answer.Policy.Synthesized
	answer.Policy = policy
	answer.RuntimeObservations = citedRuntimeObservations(obs, evidence)
	answer.Summary = "[runtime] " + releaseClosureSummary(covered, requirements, effectiveGoRelease)
	if len(previousSynthesized) > 0 {
		// The completion pass already measured the model's half; its record
		// survives the release decision, with the used flag re-read against
		// the accepted release basis.
		releaseEnv := env
		releaseEnv.Shipped = nil
		markCompletionUsed(CategoryCodeNotPresent, evidence, adv, releaseEnv, previousSynthesized, true)
		answer.Policy.Synthesized = previousSynthesized
	}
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
	case CheckSymbolLive, CheckSymbolNotLive:
		// The verifier searches the symbol's name and decides the call sites
		// itself; the citation is the conventional call-site search.
		return KindSearch, map[string]any{"subject": lastSegment(subject, ".") + "(", "scope": string(c.Scope)}, true
	case CheckAbsence:
		return KindSearch, map[string]any{"subject": subject, "scope": string(c.Scope)}, true
	case CheckFixedCodePresent:
		return KindFixCheck, map[string]any{"module": subject}, true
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
	if cerr := res.Continue(ctx, commitFeedback(*answer, hint, adv, env)); cerr != nil {
		problems = append(problems, "commit continuation failed: "+cerr.Error())
		logf(cfg, "triage: commit continuation failed, keeping the previous answer: %v", cerr)
	} else if res.Final == nil {
		problems = append(problems, "commit continuation failed: session finished without a final answer")
	} else {
		*answer = verifyAnswer(ctx, env, adv, res.Final, res.Observations)
	}
	return strings.Join(problems, "; ")
}

// commitRowOrder is the decision-table order the commit turn selects rows in:
// the first complete shape the verified claims supply wins.
var commitRowOrder = []Category{
	CategoryCodeNotPresent,
	CategoryCodeNotReachable,
	CategoryRequiresConfiguration,
	CategoryVulnerable,
}

// commitFeedback renders the one continuation turn that asks a model whose
// answer the policy did not accept to restate it as the first decision-table
// row its verified claims already complete. The row is chosen deterministically
// from the policy's own per-entry closures and positive form, never from the
// model's stated category. When the rejected answer left obligations
// unmeasured, the turn lists them and puts the measurement instruction first;
// when the runtime verified the precondition form, its hint precedes the row.
func commitFeedback(answer verifiedAnswer, hint string, adv *Advisory, env Env) string {
	row, claims := commitRow(answer, adv, env)
	instruction := commitRowInstruction(row, claims, answer.Policy)
	if hint != "" {
		instruction = "Read precondition_hint before answering. " + instruction
	}
	commit := map[string]string{"instruction": instruction}
	if unmeasured := answer.Policy.ObligationInstructions(); unmeasured != "" {
		commit["unmeasured"] = unmeasured
		commit["instruction"] = commitObligationInstruction + " " + instruction
	}
	if hint != "" {
		commit["precondition_hint"] = hint
	}
	raw, err := json.Marshal(map[string]any{
		"commit": commit,
	})
	if err != nil {
		return `{"commit":{"instruction":"Your claims complete no shape; answer uncertain only with the missing fact named: the runtime could not render the commit turn."}}`
	}
	return string(raw)
}

// commitRow returns the first decision-table category whose complete form the
// verified claims satisfy, in commitRowOrder, and the claims the restated
// answer must carry. It falls back to uncertain when no form is complete.
func commitRow(answer verifiedAnswer, adv *Advisory, env Env) (Category, string) {
	for _, row := range commitRowOrder {
		if commitRowComplete(answer.Claims, adv, env, row) {
			return row, commitClaimLabels(answer.Claims)
		}
	}
	return CategoryUncertain, ""
}

// commitRowComplete reports whether the policy accepts the category on these
// claims and the category's per-entry forms are complete. The policy acceptance
// keeps a row from being named when an independent veto (a failed decisive
// claim, a reachable trace against a negative, a fixed-code contradiction)
// would reject the restated answer.
func commitRowComplete(claims []Claim, adv *Advisory, env Env, category Category) bool {
	if !decideWithGoVersionSource(category, claims, adv, env.Graph, env.Shipped, env.GoVersion, env.GoVersionSource).Accepted {
		return false
	}
	switch category {
	case CategoryCodeNotPresent:
		closed, open, _ := codeNotPresentClosures(claims, adv, env.Graph,
			releaseProofRequirements(adv, env.Graph, env.GoVersion, env.GoVersionSource), nil)
		return len(closed) > 0 && len(open) == 0
	case CategoryCodeNotReachable:
		closed, open, _, _ := codeNotReachableClosures(claims, adv, env.Graph, nil, env.Shipped)
		return len(closed) > 0 && len(open) == 0
	case CategoryRequiresConfiguration:
		var preconditions []Claim
		for _, c := range claims {
			if c.Check == CheckPreconditionNotUsed && isDecisive(c) && c.Status == StatusVerified {
				preconditions = append(preconditions, c)
			}
		}
		if len(preconditions) == 0 {
			return false
		}
		_, open, _, presentClosed, _ := preconditionClosures(preconditions, claims, adv, env.Graph)
		return presentClosed > 0 && len(open) == 0
	}
	return true
}

// commitRowInstruction renders the one selected row. The uncertain row names
// the policy's first reason as the missing fact; every other row carries the
// verified claims' check, subject and scope so the restatement is exact.
func commitRowInstruction(row Category, claims string, policy PolicyResult) string {
	if row == CategoryUncertain {
		missing := "the snapshot does not settle the case"
		if len(policy.Reasons) > 0 {
			missing = policy.Reasons[0]
		}
		return fmt.Sprintf("Your claims complete no shape; answer uncertain only with the missing fact named: %s. Reply with the complete final answer.", missing)
	}
	if claims == "" {
		claims = "none"
	}
	return fmt.Sprintf("Your verified claims complete the %s shape: restate the answer as %s with exactly these claims: %s. Reply with the complete final answer.", row, row, claims)
}

// commitClaimLabels lists the verified decisive claims in the check/subject/
// scope form the restatement must carry. When every verified claim is
// supporting, the supporting labels are listed instead: a form the policy
// accepts counts any role.
func commitClaimLabels(claims []Claim) string {
	decisive := make([]string, 0, len(claims))
	supporting := make([]string, 0, len(claims))
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check == CheckOther {
			continue
		}
		label := commitClaimLabel(c)
		if isDecisive(c) {
			decisive = append(decisive, label)
			continue
		}
		supporting = append(supporting, label)
	}
	if len(decisive) > 0 {
		return strings.Join(decisive, "; ")
	}
	return strings.Join(supporting, "; ")
}

// commitClaimLabel renders one claim as check, subject, scope and, for a
// version claim, its want.
func commitClaimLabel(c Claim) string {
	parts := []string{string(c.Check)}
	if subject := normalizeSubject(c.Subject); subject != "" {
		parts = append(parts, subject)
	}
	if scope := strings.TrimSpace(string(c.Scope)); scope != "" {
		parts = append(parts, scope)
	}
	if want := strings.TrimSpace(c.Want); want != "" {
		parts = append(parts, "want="+want)
	}
	return strings.Join(parts, " ")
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
	applyRuntimeClosures(fbCtx, env, adv, res.Observations, &answer)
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
