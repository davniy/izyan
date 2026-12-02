// Package agentauto orchestrates the complete LLM-first triage run: the
// investigator session, the sealed blind review, the forced challenge, the
// deterministic claim verification and the one code-composed
// decision-package.v5. It deliberately owns no prompt content of its own
// beyond the investigator's assessment.v4 response instructions, and no
// authority: authorization is produced only by triage.ResolveAgentDecision
// through the composer.
package agentauto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/triage"
)

// PinnedCase is one finding after Stage 0: the normalized intake result, the
// exact snapshot and captured materials, the resolved product build and the
// fallback decision scope. Both transports (--input and --ticket) construct
// this same value and pass it to Runner.Run.
type PinnedCase struct {
	// Stage0 is the Stage 0 resolution. For the --input compatibility
	// transport the caller builds the record-bound equivalent; the runner
	// never invents a source resolution.
	Stage0 triage.Stage0Result
	// Finding is the agent-facing finding: Stage0AgentFinding plus the
	// resolved build target. It is the only finding text the pinned case
	// carries.
	Finding triage.FindingInput
	// Snapshot is the immutable snapshot both agents inspect.
	Snapshot triage.SnapshotManifest
	// Materials is the deterministic material projection shown to both
	// agents. It never carries authority.
	Materials triage.AgentMaterials
	// BuildTarget is the one product build selection, or nil when the
	// evidence session has no product build declaration.
	BuildTarget *domain.ProductTarget
	// Scope is a fallback package scope for terminal outcomes; a successful
	// deterministic composition pins its own scope.
	Scope triage.DecisionScope
	// Prologue preserves earlier pipeline messages (Stage 0 intake/ref
	// selection) in the investigator transcript. It is never re-sent.
	Prologue []llm.ChatMessage
	// InputUnavailableReason marks a missing exact required input. It is a
	// terminal INPUT_UNAVAILABLE result, not a safe answer and not an agent
	// abstention.
	InputUnavailableReason string
	// RunID pins the run identity. Empty selects a deterministic identity
	// from the finding and intake hash.
	RunID string
}

// ToolRequest identifies the role and phase a fresh tool executor serves.
// Each session receives its own executor and observation store: no mutable
// tool state is shared between the investigator, the blind reviewer and the
// challenge reviewer.
type ToolRequest struct {
	SessionID string
	Role      triage.SessionRole
	Phase     triage.SessionPhase
	// Deadline is the minimum of the finding deadline and the phase's own
	// bound. A factory that owns long-lived resources must not outlive it.
	Deadline time.Time
	// LauncherCensus is the prepared launcher-census pin for the one
	// acquisition request that may carry it. The runner derives it from the
	// Stage 0 result after the requirement and release bindings are ensured;
	// investigator, blind and challenge requests always leave it nil. A
	// factory installs it as a session input and never derives authority from
	// its own captured Stage 0 copy.
	LauncherCensus *evidencetools.PreparedLauncherCensus
}

// ToolFactory builds one session-local read-only tool executor. The returned
// close function retires the executor (and any evidence session it owns).
type ToolFactory func(ctx context.Context, req ToolRequest) (triage.ToolExecutor, func(), error)

// Runner executes the fixed LLM-first sequence for one pinned finding. All
// fields are inputs: the runner owns no global state and performs no retry
// or outcome-driven reselection. A nil ClosureCap means the caller applied no
// rollout cap.
type Runner struct {
	Mode     triage.DecisionMode
	Reviewer triage.ReviewerConfig

	// Budget is the finding-wide bounded session budget. It is shared by
	// the investigator, blind and challenge sessions; the stage partition
	// protects the reviewer's allocation from the investigator.
	Budget *triage.FindingBudget
	// Sessions optionally carries the engine configuration. When zero, the
	// runner builds one from Budget and a fresh observation namespace.
	Sessions triage.SessionRunner

	// InvestigatorClient and ReviewerClient are the two provider surfaces.
	// The reviewer client must be configured for the reviewer model; the
	// session engine rejects a requested/effective model mismatch before
	// any provider traffic.
	InvestigatorClient triage.ChatClient
	ReviewerClient     triage.ChatClient

	Tools ToolFactory
	// RootedEvidence optionally acquires the two-pass rooted census admission
	// for the pinned case. Nil keeps the legacy/v4-only path. The provider
	// owns the private worker, pins and trust policy; the runner never derives
	// them from model output.
	RootedEvidence func(context.Context, PinnedCase) (*triage.RootedCensusAdmission, error)
	// Verifier is the deterministic claim verifier. It is mandatory: a
	// missing verifier is a technical failure, never permission to skip
	// verification.
	Verifier triage.ClaimVerifier

	// Writer persists the provenance package and publishes decision.json.
	// RunDir, when set, selects the already-reserved Stage 0 directory.
	Writer triage.ArtifactWriter
	OutDir string

	Limits triage.AgentLimits
	// DefaultBaselineSeverity is the diagnostic composer's configured
	// severity fallback. It never authorizes anything.
	DefaultBaselineSeverity string
	// RulesetHash identifies the deterministic decision ruleset the run
	// composes under. It is carried into the package audit and the trusted
	// falsifier-proof override identity.
	RulesetHash string
	// ProofOverrideRuleID and ProofOverrideRuleVersion are the trusted
	// mandatory-condition rule identity the deterministic falsifier source
	// mints certificates under. Empty values leave the resolution proof
	// override inert.
	ProofOverrideRuleID      string
	ProofOverrideRuleVersion string
	// FalsifierSource deterministically resolves the mandatory condition the
	// investigator's falsifier proposals are checked against. When set, the
	// runner verifies the accepted assessment and hands the report to the
	// composer; a nil source disables only the model-proposal track and does
	// not suppress the code-owned certificate. The source never supplies
	// authority: only a checker-minted proof the composer independently
	// re-admits can override a reviewer disagreement.
	FalsifierSource triage.MandatoryConditionSource
	// BoundMandatoryLocus is the reviewed Stage 0 binding, when available.
	// Only this lane binds new verification reports to the measured build
	// and mints the checker-owned unreachability certificate directly from
	// this attempt's own observation archive.
	BoundMandatoryLocus *triage.MandatoryConditionBinding
	// FalsifierCatalog and FalsifierCatalogBinding are the run-pinned
	// admission contract for investigator proposals. GateFalsifierProposals
	// enables the gate: proposals are checked against the exact catalog and
	// binding before the verifier sees them, and every rejected proposal is
	// recorded as a non-admitted proof instead of being silently dropped. A
	// nil catalog or partial binding rejects every proposal — never an empty
	// pass-through gate. The gate stays disabled only for historical callers
	// that predate the catalog contract.
	FalsifierCatalog        *triage.ConditionCatalog
	FalsifierCatalogBinding triage.CatalogBinding
	GateFalsifierProposals  bool
	// ProposalCapabilities is the catalog-bound falsifier-proposal surface
	// the investigator prompt reports. The zero value keeps the historical
	// prompt for replay reconstruction; live runs report a catalog or the
	// reason one is unavailable.
	ProposalCapabilities triage.ProposalCapabilities
	// ClosureCap applies the rollout cap. A reached cap withholds
	// authorization while retaining the substantive decided outcome.
	ClosureCap interface {
		WouldExceed() bool
		RecordAuthorized()
	}
	// ActionOutbox controls emission of authorized actions. Nil uses
	// triage.AppendClosureAction against OutDir; tests may inject a sink.
	ActionOutbox func(context.Context, triage.AgentDecisionPackage) (*triage.ClosureAction, bool, error)
}

// RunResult is the complete in-memory outcome of one run. It is returned
// even when the published resolution is FAILED, so the batch can record the
// terminal package before reporting the error.
type RunResult struct {
	Mode      triage.DecisionMode
	FindingID string
	RunID     string
	RunDir    string

	Investigator            *triage.AgentSessionArtifact
	InvestigatorFact        *triage.FactValidation
	Blind                   *triage.BlindResult
	BlindFact               *triage.FactValidation
	BlindArchive            *triage.AgentBlindArchive
	Challenge               *triage.ChallengeResult
	Verification            *triage.VerificationReport
	PreliminaryVerification *triage.VerificationReport
	// Acquisition is the bounded pre-composition evidence probe record.
	Acquisition *triage.EvidenceAcquisition
	// RootedCensus is the private two-pass rooted admission, never serialized.
	RootedCensus *triage.RootedCensusAdmission
	// Falsifiers is the deterministic verifier report for this run's accepted
	// investigator assessment. It is nil when no source was configured; the
	// composer receives it as evidence and independently decides whether a
	// checker-minted proof may override a reviewer disagreement.
	Falsifiers *triage.FalsifierReport

	Decision  triage.AgentDecisionPackage
	Artifacts triage.RunArtifacts
	Action    *triage.ClosureAction
	Outcome   triage.ResolutionOutcome
	// Failed is true for a terminal FAILED or INPUT_UNAVAILABLE resolution.
	Failed bool
	// ErrorClass is the stable technical failure class when the run died.
	ErrorClass string
}

// Run executes one complete investigation/review/verification/publication
// sequence. The caller supplies the pinned case; the same implementation
// serves both input transports.
func (r Runner) Run(ctx context.Context, c PinnedCase) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && r.Limits.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Limits.Timeout)
		defer cancel()
	}
	res := RunResult{Mode: r.Mode}
	if !r.Mode.Valid() {
		return res, fmt.Errorf("agentauto: invalid decision mode %q", r.Mode)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	caseC, findingID, runID, err := r.prepareCase(c)
	if err != nil {
		return res, err
	}
	caseC.RunID = runID
	res.FindingID, res.RunID = findingID, runID
	// The requirement binding and the release-scope binding are code-owned
	// and derived after pinning. A prepared case carries its recorded
	// bindings; the identical derivation must reproduce them before any model
	// role starts. A release binding that cannot reproduce the measured build
	// is cleared so module membership stays UNKNOWN rather than admitted.
	if err := triage.EnsureRequirementBinding(&caseC.Stage0); err != nil {
		return res, fmt.Errorf("agentauto: requirement binding: %w", err)
	}
	if err := triage.EnsureInvestigationReleaseScopeBinding(&caseC.Stage0); err != nil {
		caseC.Stage0.Limitations = append(caseC.Stage0.Limitations, "release scope binding: "+err.Error())
	}
	dir, err := r.prepareRunDir(ctx, &caseC)
	if err != nil {
		return res, err
	}
	r.Writer.RunDir = dir
	res.RunDir = dir

	// Persist the code-owned projection before any role starts. Publication
	// and replay must see the same canonical requirements and pinned release
	// identity the live answer consumes; Stage 0's earlier projection
	// predates the derivation.
	if err := (triage.ArtifactWriter{}).WriteInvestigationInputs(ctx, dir, caseC.Stage0.Investigation); err != nil {
		return res, fmt.Errorf("agentauto: persist requirement binding: %w", err)
	}

	plan, planErr := triage.NewReviewPlan(r.Mode, r.Reviewer)
	reviewerOK := planErr == nil

	if reason := strings.TrimSpace(caseC.InputUnavailableReason); reason != "" {
		return r.publishTerminal(ctx, caseC, res, reason, true, nil, nil)
	}
	if !reviewerOK {
		return r.publishTerminal(ctx, caseC, res,
			fmt.Sprintf("reviewer configuration: %v", planErr), false, nil, planErr)
	}
	if r.Verifier == nil {
		err := errors.New("deterministic claim verifier is not configured")
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, nil, err)
	}
	if r.InvestigatorClient == nil || r.ReviewerClient == nil {
		err := errors.New("investigator and reviewer clients are required")
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, nil, err)
	}
	if r.Tools == nil {
		err := errors.New("session tool factory is required")
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, nil, err)
	}
	if strings.TrimSpace(caseC.Snapshot.ContentHash) == "" {
		return r.publishTerminal(ctx, caseC, res,
			"the pinned snapshot has no content identity", true, nil, nil)
	}

	pinned := triage.NewPinnedCase(caseC.Finding, caseC.Snapshot, caseC.Materials)
	if strings.TrimSpace(pinned.DataMessage()) == "" {
		err := errors.New("pinned case data is empty")
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, nil, err)
	}

	agent := r.sessionRunner(findingID)
	inv, invFV, err := r.investigate(ctx, agent, pinned, caseC)
	res.Investigator = inv
	res.InvestigatorFact = invFV
	if err != nil {
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, artifactRun(inv), err)
	}

	blind, blindFV, blindArchive, err := r.blindReview(ctx, agent, pinned, caseC, plan, inv)
	res.Blind, res.BlindArchive = blind, blindArchive
	res.BlindFact = &blindFV
	if err != nil {
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, lastRun(blind), err)
	}

	verificationRequest := triage.ClaimVerificationRequest{
		FindingID:                 findingID,
		SnapshotHash:              caseC.Snapshot.ContentHash,
		BuildContext:              r.verificationBuildContext(caseC),
		BuildContextHash:          caseC.buildContextHash(),
		Snapshot:                  caseC.Snapshot,
		Dependency:                caseC.Stage0.Dependency,
		ChallengeObservationRunID: inv.ObservationRunID,
	}
	verification, err := r.verify(ctx, verificationRequest, inv, blind, *invFV, blindFV)
	res.Verification = verification
	if err != nil {
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, lastRun(blind), err)
	}

	preliminaryVerification := *verification
	res.PreliminaryVerification = &preliminaryVerification
	challengeFacts := triage.BuildReachabilityFacts(triage.ReachabilityFactInput{
		FindingID:       findingID,
		Scope:           caseC.effectiveScope(),
		SnapshotHash:    caseC.Snapshot.ContentHash,
		ProfileDigest:   caseC.Stage0.Investigation.ProfileDigest(),
		Dependency:      caseC.Stage0.Dependency,
		AdvisorySymbols: advisorySymbols(caseC.Stage0.Resolution),
		AffectedSymbols: caseC.Stage0.Investigation.AffectedSymbols,
		Observations:    inv.Run.Observations.Observations(),
		Verification:    verification,
		Assessment:      &inv.Assessment,
	})
	challenge, err := r.challenge(ctx, agent, pinned, caseC, plan, inv, blind, *verification, challengeFacts)
	res.Challenge = challenge
	if err != nil {
		return r.publishTerminal(ctx, caseC, res, err.Error(), false, challengeRun(challenge), err)
	}
	// Final verification and contradiction aggregation: the preliminary
	// report was revealed to the challenge reviewer, but authorization also
	// considers what the reviewer's own evidence established. A challenge
	// observation that concretely contradicts a candidate assertion blocks
	// automatic resolution even when the report prose says ACCEPT.
	challengeReport, cerr := triage.VerifyChallengeEvidence(ctx, r.Verifier, verificationRequest,
		inv.Assessment, challenge.SessionID, challenge.Session.Observations.Observations())
	if cerr != nil {
		return r.publishTerminal(ctx, caseC, res, cerr.Error(), false, challengeRun(challenge), cerr)
	}
	merged := triage.MergeChallengeContradictions(*verification, challengeReport)
	verification = &merged
	res.Verification = verification

	// Code-owned bounded acquisition: after the role archives and the
	// adversarial review exist, and before decision composition, check the
	// remaining decisive prerequisites and run at most eight read-only
	// probes. It never calls a model and never acquires authority.
	acquisition, acquisitionArchive, acqErr := r.acquireEvidence(ctx, caseC, inv, blind, challenge, *verification, runID)
	if acqErr != nil {
		return r.publishTerminal(ctx, caseC, res, fmt.Sprintf("evidence acquisition: %v", acqErr), false, challengeRun(challenge), acqErr)
	}
	res.Acquisition = &acquisition
	if r.RootedEvidence != nil {
		rooted, rootedErr := r.RootedEvidence(ctx, caseC)
		if rootedErr != nil {
			return r.publishTerminal(ctx, caseC, res, fmt.Sprintf("rooted census: %v", rootedErr), false, challengeRun(challenge), rootedErr)
		}
		res.RootedCensus = rooted
	}

	// Deterministic falsifier verification: the accepted investigator
	// assessment and its fact validation are the only proposal source. When
	// the run pins a catalog, GateFalsifierProposals is the single admission
	// point before the verifier; rejected proposals remain in the report as
	// explicit non-admitted proofs. The report is composed into the package
	// as evidence; the verifier never authorizes anything, and a nil source
	// disables only the model-proposal track. The runner executes one
	// attempt.
	const attempt = 1
	var report *triage.FalsifierReport
	if r.FalsifierSource != nil {
		proposals := inv.Assessment.FalsifierProposals
		var rejected []triage.FalsifierProof
		if r.GateFalsifierProposals {
			admission := triage.GateFalsifierProposals(r.FalsifierCatalog, r.FalsifierCatalogBinding, proposals)
			proposals = admission.Admitted
			rejected = admission.Rejected
		}
		verified := triage.NewFalsifierVerifier(r.FalsifierSource).Verify(ctx, triage.FalsifierVerificationInput{
			Stage0:              caseC.Stage0,
			Assessment:          falsifierAssessment(inv.Assessment),
			FactValidation:      *invFV,
			Proposals:           proposals,
			Observations:        inv.Run.Observations.Observations(),
			RulesetHash:         r.RulesetHash,
			ExpectedRulesetHash: r.RulesetHash,
			RunID:               triage.AttemptRunID(findingID, attempt),
			Attempt:             attempt,
		})
		if len(rejected) > 0 {
			verified.Proofs = append(verified.Proofs, rejected...)
			verified = triage.NewFalsifierReport(verified.RuleSetHash, verified.Proofs...)
		}
		report = &verified
	}
	// The reviewed mandatory locus is code-owned evidence, not a model
	// proposal: when this attempt's own observation archive contains the one
	// complete, exact-locus symbol-unreachability measurement, the checker
	// mints the certificate directly. A condition the proposal verifier
	// already admitted a VERIFIED proof for is never duplicated. The proof
	// enters the report only — it is never fed back to a model.
	if r.BoundMandatoryLocus != nil {
		proof, ok := triage.MintCheckerUnreachabilityProof(triage.CheckerUnreachabilityProofInput{
			Binding:      *r.BoundMandatoryLocus,
			Stage0:       caseC.Stage0,
			RunID:        triage.AttemptRunID(findingID, attempt),
			Attempt:      attempt,
			Observations: inv.Run.Observations.Observations(),
		})
		if ok && !reportHasVerifiedProofForCondition(report, proof.ConditionID) {
			proofs := []triage.FalsifierProof(nil)
			if report != nil {
				proofs = append(proofs, report.Proofs...)
			}
			minted := triage.NewFalsifierReport(r.RulesetHash, append(proofs, proof)...)
			report = &minted
		}
	}
	if report != nil && len(report.Proofs) > 0 {
		res.Falsifiers = report
	}

	capReached := r.ClosureCap != nil && r.ClosureCap.WouldExceed()
	composer := triage.Composer{
		DecisionMode:             r.Mode,
		RunID:                    runID,
		ExecutionMode:            "ci",
		EffectiveBuildHash:       caseC.buildContextHash(),
		RulesetHash:              r.RulesetHash,
		ProofOverrideRuleID:      r.ProofOverrideRuleID,
		ProofOverrideRuleVersion: r.ProofOverrideRuleVersion,
		DefaultBaselineSeverity:  r.DefaultBaselineSeverity,
		Limits: triage.BudgetConfig{
			MaxLLMSteps:     r.Limits.MaxSteps,
			MaxToolCalls:    r.Limits.MaxToolCalls,
			MaxSourceBytes:  r.Limits.MaxSourceBytes,
			TimeoutSeconds:  int(r.Limits.Timeout / time.Second),
			MaxOutputTokens: 0,
		},
		BudgetResult: sessionBudgetResult(inv, blind, challenge),
	}
	pkg, err := composer.ComposeAgentDecision(ctx, caseC.Stage0, inv.Assessment, *invFV, triage.AgentEvidenceInput{
		EvidenceInput: triage.EvidenceInput{
			Observations: inv.Run.Observations.Observations(),
			Falsifiers:   res.Falsifiers,
		},
		BlindAssessment:        &blind.Assessment,
		Review:                 &challenge.Review,
		Verification:           *verification,
		BlindObservations:      blind.Session.Observations.Observations(),
		ChallengeObservations:  challenge.Session.Observations.Observations(),
		InvestigatorSessionID:  inv.Run.SessionID,
		BlindReviewerSessionID: blind.SessionID,
		BuildContext:           verificationRequest.BuildContext,
		EvidenceIntegrityValid: true,
		ArtifactsPersisted:     true,
		ReviewerConfigured:     true,
		ClosureCapReached:      capReached,
		Scope:                  caseC.effectiveScope(),
		Acquisition:            &acquisition,
		RootedCensus:           res.RootedCensus,
		MandatoryCondition:     r.BoundMandatoryLocus,
		AdvisorySummary:        advisorySummary(caseC),
		AdvisoryDetails:        advisoryDetails(caseC),
	})
	if err != nil {
		return r.publishTerminal(ctx, caseC, res, fmt.Sprintf("decision composition: %v", err), false, artifactRun(inv), err)
	}
	if terminalOutcome(pkg.Resolution.Outcome) && !triageAnswered(pkg.Triage) {
		// A terminal qualification with no answered headline is final.
		// Sending it through the substantive writer would reject the
		// terminal state and replace the original reason with the writer's
		// publication error. Preserve it through the terminal path.
		reason := strings.Join(pkg.Resolution.ReasonCodes, ", ")
		if strings.TrimSpace(reason) == "" {
			reason = string(pkg.Resolution.Outcome)
		}
		return r.publishTerminal(ctx, caseC, res, reason,
			pkg.Resolution.Outcome == triage.ResolutionOutcomeInputUnavailable,
			artifactRun(inv), fmt.Errorf("decision composition returned terminal outcome %s", pkg.Resolution.Outcome))
	}
	if !terminalOutcome(pkg.Resolution.Outcome) || triageAnswered(pkg.Triage) {
		// The recommendation-only artifact is built at the same
		// investigator/verifier boundary as the resolution, from the signed
		// assessment and the typed dependency fact. It never rewrites the
		// assessment and carries no authority.
		recommendationFacts := triage.BuildReachabilityFacts(triage.ReachabilityFactInput{
			FindingID:             pkg.FindingID,
			Scope:                 pkg.Scope,
			SnapshotHash:          pkg.Scope.SnapshotHash,
			ProfileDigest:         caseC.Stage0.Investigation.ProfileDigest(),
			ReleaseScope:          caseC.Stage0.Investigation.ReleaseScope,
			Dependency:            caseC.Stage0.Dependency,
			AdvisorySymbols:       advisorySymbols(caseC.Stage0.Resolution),
			AffectedSymbols:       caseC.Stage0.Investigation.AffectedSymbols,
			Observations:          inv.Run.Observations.Observations(),
			BlindObservations:     blind.Session.Observations.Observations(),
			ChallengeObservations: challenge.Session.Observations.Observations(),
			Verification:          verification,
			Assessment:            &inv.Assessment,
		})
		recommendation, rerr := triage.BuildTriageRecommendation(triage.RecommendationBuildInput{
			FindingID:                  pkg.FindingID,
			RunID:                      pkg.RunID,
			SnapshotHash:               pkg.Scope.SnapshotHash,
			Scope:                      pkg.Scope,
			InvestigatorAssessment:     inv.Assessment,
			InvestigatorAssessmentHash: pkg.Resolution.InvestigatorAssessmentHash,
			VerificationReportHash:     pkg.Resolution.VerificationReportHash,
			Dependency:                 caseC.Stage0.Dependency,
			Verification:               verification,
			BlindAssessment:            &blind.Assessment,
			Review:                     &challenge.Review,
			Observations:               inv.Run.Observations.Observations(),
			BlindObservations:          blind.Session.Observations.Observations(),
			ChallengeObservations:      challenge.Session.Observations.Observations(),
			AdvisorySymbols:            advisorySymbols(caseC.Stage0.Resolution),
			AffectedSymbols:            caseC.Stage0.Investigation.AffectedSymbols,
			ReachabilityFacts:          recommendationFacts,
			Triage:                     pkg.Triage,
			ReleaseScope:               caseC.Stage0.Investigation.ReleaseScope,
		})
		if rerr != nil {
			return r.publishTerminal(ctx, caseC, res, fmt.Sprintf("recommendation: %v", rerr), false, artifactRun(inv), rerr)
		}
		pkg.Recommendation = &recommendation
	}
	res.Decision = pkg
	res.Outcome = pkg.Resolution.Outcome
	res.Failed = terminalOutcome(pkg.Resolution.Outcome)

	record := triage.AgentRunRecord{
		BuildContext:     verificationRequest.BuildContext,
		BuildContextHash: verificationRequest.BuildContextHash,
		Reviewer:         r.Reviewer,
		State: triage.AgentResolutionState{
			ArtifactsPersisted:     true,
			EvidenceIntegrityValid: true,
			ReviewerConfigured:     true,
			ClosureCapReached:      capReached,
		},
		Investigator:              inv,
		Blind:                     blind,
		BlindArchive:              blindArchive,
		BlindObservations:         blind.Session.Observations.Observations(),
		BlindCapturedSpans:        blindFV.CapturedSourceSpans(),
		BlindObservationRunID:     inv.ObservationRunID,
		Challenge:                 challenge,
		ChallengeObservations:     challenge.Session.Observations.Observations(),
		ChallengeObservationRunID: inv.ObservationRunID,
		Verification:              verification,
		PreliminaryVerification:   &preliminaryVerification,
		Acquisition:               &acquisition,
		AcquisitionArchive:        &acquisitionArchive,
		Decision:                  pkg,
	}
	art, err := r.Writer.WriteAgentArtifacts(ctx, r.OutDir, record)
	if err != nil {
		if ctx.Err() != nil || terminalOutcome(pkg.Resolution.Outcome) {
			cerr := fmt.Errorf("publish decision: %w", err)
			return r.publishTerminal(ctx, caseC, res, cerr.Error(), pkg.Resolution.Outcome == triage.ResolutionOutcomeInputUnavailable, artifactRun(inv), cerr)
		}
		return res, fmt.Errorf("agentauto: publish decision: %w", err)
	}
	res.Artifacts = art

	if pkg.Resolution.Authorized && pkg.Resolution.Action != triage.ResolutionActionKeepOpen {
		action, duplicate, aerr := r.appendAction(ctx, pkg)
		if aerr != nil {
			return res, fmt.Errorf("agentauto: publish authorized action: %w", aerr)
		}
		res.Action = action
		if !duplicate && r.ClosureCap != nil {
			r.ClosureCap.RecordAuthorized()
		}
	}
	return res, nil
}

// acquireEvidence builds the preliminary v7 answer from the already
// recorded evidence and runs the bounded acquisition phase. The acquisition
// tool session is isolated from the model role sessions and never consumes
// their protected budget.
func (r Runner) acquireEvidence(
	ctx context.Context,
	c PinnedCase,
	inv *triage.AgentSessionArtifact,
	blind *triage.BlindResult,
	challenge *triage.ChallengeResult,
	verification triage.VerificationReport,
	runID string,
) (triage.EvidenceAcquisition, triage.ObservationArchive, error) {
	var emptyArchive triage.ObservationArchive
	findingID := c.Stage0.Input.Finding.FindingID
	snapshotHash := c.Snapshot.ContentHash
	sessionID := triage.DeriveSessionID(findingID, snapshotHash, triage.SessionRoleAcquisition, triage.SessionPhaseAcquisition)
	acquisitionDeadline := time.Now().Add(triage.AcquisitionMaxDuration)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(acquisitionDeadline) {
		acquisitionDeadline = deadline
	}
	// The launcher pin is derived from the pinned Stage 0 result after Run
	// has reproduced the requirement and release bindings. It travels only on
	// this acquisition request; the role sessions never receive it, and a
	// CLI factory must not re-derive it from its own earlier Stage 0 closure.
	launcherCensus, err := triage.PrepareLauncherCensusForStage0(c.Stage0)
	if err != nil {
		return triage.EvidenceAcquisition{}, emptyArchive, fmt.Errorf("launcher census pin: %w", err)
	}
	tools, closeTools, err := r.Tools(ctx, ToolRequest{
		SessionID:      sessionID,
		Role:           triage.SessionRoleAcquisition,
		Phase:          triage.SessionPhaseAcquisition,
		Deadline:       acquisitionDeadline,
		LauncherCensus: launcherCensus,
	})
	if err != nil {
		return triage.EvidenceAcquisition{}, emptyArchive, fmt.Errorf("acquisition tools: %w", err)
	}
	if closeTools != nil {
		defer closeTools()
	}
	var observations, blindObs, challengeObs []triage.RecordedObservation
	if inv != nil {
		observations = inv.Run.Observations.Observations()
	}
	if blind != nil {
		blindObs = blind.Session.Observations.Observations()
	}
	if challenge != nil {
		challengeObs = challenge.Session.Observations.Observations()
	}
	rolePools := acquisitionRolePools(inv, blind, challenge, runID)
	measuredBuildHash := c.Stage0.Materials.PrerequisiteBuildHash(snapshotHash)
	modulePolicy := triage.EntryModulePolicyFor(c.Stage0.Investigation.ReleaseScope, c.Stage0.Investigation.RequirementBinding)
	facts := triage.BuildReachabilityFacts(triage.ReachabilityFactInput{
		FindingID:             findingID,
		Scope:                 c.effectiveScope(),
		SnapshotHash:          snapshotHash,
		ProfileDigest:         c.Stage0.Investigation.ProfileDigest(),
		ReleaseScope:          c.Stage0.Investigation.ReleaseScope,
		ReleaseScopeBinding:   c.Stage0.Investigation.ReleaseScopeBinding,
		MeasuredBuildHash:     measuredBuildHash,
		EffectiveBuildHash:    c.buildContextHash(),
		EntryModulePolicy:     modulePolicy,
		Dependency:            c.Stage0.Dependency,
		AdvisorySymbols:       advisorySymbols(c.Stage0.Resolution),
		RequirementBinding:    c.Stage0.Investigation.RequirementBinding,
		AffectedSymbols:       c.Stage0.Investigation.AffectedSymbols,
		Observations:          observations,
		BlindObservations:     blindObs,
		ChallengeObservations: challengeObs,
		Verification:          &verification,
	})
	var investigator triage.AgentAssessment
	if inv != nil {
		investigator = inv.Assessment
	}
	var blindAssessment *triage.AgentAssessment
	if blind != nil {
		a := blind.Assessment
		blindAssessment = &a
	}
	var review *triage.AdversarialReview
	if challenge != nil {
		review = &challenge.Review
	}
	preliminary, _ := triage.BuildTriageAnswerV7(triage.TriageAnswerV7Input{
		TriageAnswerInput: triage.TriageAnswerInput{
			FindingID:              findingID,
			Scope:                  c.effectiveScope(),
			SnapshotHash:           snapshotHash,
			ReleaseScope:           c.Stage0.Investigation.ReleaseScope,
			Dependency:             c.Stage0.Dependency,
			AdvisoryDigest:         c.Stage0.Advisory.SHA256,
			AffectedEntry:          advisoryEntry(c),
			Profile:                c.Stage0.Investigation.Profile,
			EffectiveBuildHash:     c.buildContextHash(),
			MeasuredBuildHash:      measuredBuildHash,
			Requirements:           c.Stage0.Investigation.Requirements,
			AdvisorySymbols:        advisorySymbols(c.Stage0.Resolution),
			AffectedSymbols:        c.Stage0.Investigation.AffectedSymbols,
			Observations:           observations,
			BlindObservations:      blindObs,
			ChallengeObservations:  challengeObs,
			Verification:           &verification,
			InvestigatorAssessment: investigator,
			BlindAssessment:        blindAssessment,
			Review:                 review,
			ReachabilityFacts:      facts,
			RequestedTarget:        requestedDeploymentTargetForRunner(c),
		},
		AdvisorySummary: advisorySummary(c),
		AdvisoryDetails: advisoryDetails(c),
	})
	// The same pure evaluation is handed to acquisition and later used by
	// the writer. Acquisition may add admitted witnesses; it never derives
	// a different answer from a resolution verdict.
	evaluation := triage.EvaluatePrerequisites(triage.PrerequisiteInput{
		FindingID:          findingID,
		SnapshotHash:       snapshotHash,
		EffectiveBuildHash: c.buildContextHash(),
		MeasuredBuildHash:  measuredBuildHash,
		AdvisoryDigest:     c.Stage0.Advisory.SHA256,
		AffectedEntry:      advisoryEntry(c),
		Target:             targetForAcquisition(c),
		Profile:            c.Stage0.Investigation.Profile,
		ReleaseScope:       c.Stage0.Investigation.ReleaseScope,
		Dependency:         c.Stage0.Dependency,
		AdvisorySymbols:    advisorySymbols(c.Stage0.Resolution),
		AffectedSymbols:    c.Stage0.Investigation.AffectedSymbols,
		Requirements:       c.Stage0.Investigation.Requirements,
		RequirementBinding: c.Stage0.Investigation.RequirementBinding,
		Facts:              facts,
	})
	acquisition := triage.AcquireEvidence(ctx, tools, triage.AcquisitionInput{
		FindingID:             findingID,
		SnapshotHash:          snapshotHash,
		Scope:                 c.effectiveScope(),
		AcquisitionSessionID:  sessionID,
		RunID:                 runID,
		RolePools:             rolePools,
		AdvisoryDigest:        c.Stage0.Advisory.SHA256,
		AdvisoryEntry:         advisoryEntry(c),
		AdvisoryRaw:           advisoryRawForRunner(c),
		RequestedTarget:       targetForAcquisition(c),
		RequestedProfile:      profileForAcquisition(c),
		Profile:               c.Stage0.Investigation.Profile,
		RequirementBinding:    c.Stage0.Investigation.RequirementBinding,
		Requirements:          c.Stage0.Investigation.Requirements,
		LauncherAuthority:     c.Stage0.Investigation.LauncherAuthority,
		EffectiveBuildHash:    c.buildContextHash(),
		MeasuredBuildHash:     measuredBuildHash,
		Budget:                r.Budget,
		ReleaseScope:          c.Stage0.Investigation.ReleaseScope,
		ReleaseScopeBinding:   c.Stage0.Investigation.ReleaseScopeBinding,
		Dependency:            c.Stage0.Dependency,
		AdvisorySymbols:       advisorySymbols(c.Stage0.Resolution),
		AffectedSymbols:       c.Stage0.Investigation.AffectedSymbols,
		Observations:          observations,
		BlindObservations:     blindObs,
		ChallengeObservations: challengeObs,
		ReachabilityFacts:     facts,
		PreliminaryEvaluation: &evaluation,
		Preliminary:           preliminary,
		AdvisorySummary:       advisorySummary(c),
		AdvisoryDetails:       advisoryDetails(c),
	})
	var probeObservations []triage.RecordedObservation
	if len(acquisition.WitnessPayloads) > 0 {
		probeObservations = acquisition.WitnessPayloads
	} else if observable, ok := tools.(interface {
		Observations() []triage.RecordedObservation
	}); ok {
		probeObservations = observable.Observations()
	}
	archive, acquisition, err := triage.BuildAcquisitionArchive(acquisition, probeObservations)
	if err != nil {
		return triage.EvidenceAcquisition{}, emptyArchive, fmt.Errorf("acquisition archive: %w", err)
	}
	return acquisition, archive, nil
}

// acquisitionRolePools binds every reused role observation to the manifest
// session and run envelope that owns it. The local observation id alone is
// never accepted as identity.
func acquisitionRolePools(inv *triage.AgentSessionArtifact, blind *triage.BlindResult, challenge *triage.ChallengeResult, runID string) []triage.AcquisitionRolePool {
	var pools []triage.AcquisitionRolePool
	if inv != nil {
		pools = append(pools, triage.AcquisitionRolePool{
			Owner:        triage.VerificationRoleInvestigator,
			SessionRole:  triage.SessionRoleInvestigator,
			Phase:        triage.SessionPhaseInvestigation,
			SessionID:    inv.Run.SessionID,
			RunID:        runID,
			Observations: append([]triage.RecordedObservation(nil), inv.Run.Observations.Observations()...),
		})
	}
	if blind != nil {
		pools = append(pools, triage.AcquisitionRolePool{
			Owner:        triage.VerificationRoleBlindReviewer,
			SessionRole:  triage.SessionRoleReviewer,
			Phase:        triage.SessionPhaseBlindReview,
			SessionID:    blind.SessionID,
			RunID:        runID,
			Observations: append([]triage.RecordedObservation(nil), blind.Session.Observations.Observations()...),
		})
	}
	if challenge != nil {
		pools = append(pools, triage.AcquisitionRolePool{
			Owner:        triage.VerificationRoleChallengeReviewer,
			SessionRole:  triage.SessionRoleReviewer,
			Phase:        triage.SessionPhaseChallengeReview,
			SessionID:    challenge.SessionID,
			RunID:        runID,
			Observations: append([]triage.RecordedObservation(nil), challenge.Session.Observations.Observations()...),
		})
	}
	return pools
}

// advisoryRawForRunner returns the archived primary advisory bytes the
// reviewed operation requirement is corroborated against. It is deterministic
// input material, never probe output; an absent record leaves the authority
// check open.
func advisoryRawForRunner(c PinnedCase) []byte {
	ids := append([]string(nil), c.Stage0.Input.Finding.Vulnerability.IDs...)
	if rec, ok := c.Stage0.Investigation.CapturedAdvisoryForIDs(ids); ok && len(rec.Raw) > 0 {
		return append([]byte(nil), rec.Raw...)
	}
	for _, rec := range c.Stage0.Investigation.Records {
		if len(rec.Raw) > 0 {
			return append([]byte(nil), rec.Raw...)
		}
	}
	return nil
}

func advisoryEntry(c PinnedCase) string {
	if c.Stage0.Dependency != nil {
		return c.Stage0.Dependency.AffectedEntry
	}
	return ""
}

func profileForAcquisition(c PinnedCase) string {
	if profile := c.Stage0.Investigation.Profile; profile != nil {
		return profile.ID + "@" + profile.SHA256
	}
	if c.Stage0.Investigation.ReleaseScope != nil {
		return "release:" + c.Stage0.Investigation.ReleaseScope.Entrypoint
	}
	if c.BuildTarget != nil {
		return "build:" + triage.ContentHash(c.buildContext())
	}
	return "source-snapshot"
}

// targetForAcquisition binds the same requested question as the planner.
func targetForAcquisition(c PinnedCase) *triage.TriageTarget {
	if binding := c.Stage0.Investigation.RequirementBinding; binding != nil {
		return binding.RequestedTarget
	}
	return requestedDeploymentTargetForRunner(c)
}

func cloneTriageProfileForRunner(profile *triage.TriageProfile) *triage.TriageProfile {
	if profile == nil {
		return nil
	}
	cloned := *profile
	return &cloned
}

// sessionBudgetResult records that one of the v7 role sessions needed the
// bounded finalization turn after the initial exchange budget. The value is
// descriptive: a finalized run is delivered, but never presented as an
// investigation that ran to completion.
func sessionBudgetResult(inv *triage.AgentSessionArtifact, blind *triage.BlindResult, challenge *triage.ChallengeResult) string {
	if inv != nil && inv.Run.Finalized {
		return "finalized_after_step_budget"
	}
	if blind != nil && blind.Session.Finalized {
		return "finalized_after_step_budget"
	}
	if challenge != nil && challenge.Session.Finalized {
		return "finalized_after_step_budget"
	}
	return ""
}

func advisorySummary(c PinnedCase) string {
	if c.Stage0.Resolution == nil || c.Stage0.Resolution.Vulnerability == nil {
		return ""
	}
	return c.Stage0.Resolution.Vulnerability.Summary
}

func advisoryDetails(c PinnedCase) string {
	if c.Stage0.Resolution == nil || c.Stage0.Resolution.Vulnerability == nil {
		return ""
	}
	return c.Stage0.Resolution.Vulnerability.Description
}

func requestedDeploymentTargetForRunner(c PinnedCase) *triage.TriageTarget {
	if strings.TrimSpace(c.Finding.Finding.Target.Deployment) == "" {
		return nil
	}
	return &triage.TriageTarget{
		Kind:         triage.TriageTargetDeployment,
		DeploymentID: c.Finding.Finding.Target.Deployment,
		Build:        c.Finding.Finding.Target.Build,
		Profile:      cloneTriageProfileForRunner(c.Stage0.Investigation.Profile),
	}
}

func (r Runner) roleObservationRunID(findingID string) string {
	if r.BoundMandatoryLocus != nil {
		return triage.AttemptRunID(findingID, 1)
	}
	return ""
}

func (r Runner) sessionRunner(findingID string) triage.SessionRunner {
	sessions := r.Sessions
	if sessions.Budget == nil {
		sessions.Budget = r.Budget
	}
	if runID := r.roleObservationRunID(findingID); runID != "" {
		sessions.Observations = triage.NewRunObservationNamespace(runID, 1)
	} else if sessions.Observations == nil {
		sessions.Observations = triage.NewObservationNamespace()
	}
	return sessions
}

// prepareCase normalizes the pinned case without adding any case content.
func (r Runner) prepareCase(c PinnedCase) (PinnedCase, string, string, error) {
	if c.Stage0.Input.Finding.FindingID == "" {
		c.Stage0.Input = c.Finding
	}
	if c.Finding.Finding.FindingID == "" {
		c.Finding = c.Stage0.Input
	}
	findingID := strings.TrimSpace(c.Stage0.Input.Finding.FindingID)
	if findingID == "" {
		return c, "", "", errors.New("agentauto: pinned case carries no finding_id")
	}
	if strings.TrimSpace(c.Finding.Finding.FindingID) == "" {
		c.Finding.Finding.FindingID = findingID
	}
	if c.Snapshot.ContentHash == "" {
		c.Snapshot = c.Stage0.Snapshot
	}
	if c.Stage0.Snapshot.ContentHash == "" {
		c.Stage0.Snapshot = c.Snapshot
	}
	if len(c.Stage0.Raw.Raw) == 0 && len(c.Finding.Raw) > 0 {
		c.Stage0.Raw.Raw = c.Finding.Raw
	}
	if c.BuildTarget == nil {
		c.BuildTarget = c.Stage0.BuildTarget
	}
	runID := strings.TrimSpace(c.RunID)
	if runID == "" {
		runID = deriveRunID(findingID, c.Stage0.Raw.TicketHash, c.Snapshot.ContentHash)
	}
	return c, findingID, runID, nil
}

func (r Runner) prepareRunDir(ctx context.Context, c *PinnedCase) (string, error) {
	dir := strings.TrimSpace(r.Writer.RunDir)
	if dir == "" {
		if strings.TrimSpace(r.OutDir) == "" {
			return "", errors.New("agentauto: writer run directory or out directory is required")
		}
		reserved, err := triage.ReserveRunDir(r.OutDir, c.Stage0.Input.Finding.FindingID)
		if err != nil {
			return "", fmt.Errorf("agentauto: reserve run directory: %w", err)
		}
		dir = reserved
	}
	if _, err := os.Stat(filepath.Join(dir, "input.json")); errors.Is(err, os.ErrNotExist) {
		writer := r.Writer
		writer.RunDir = dir
		if _, werr := writer.WriteStage0Artifacts(ctx, r.OutDir, c.Stage0); werr != nil {
			return "", fmt.Errorf("agentauto: stage0 artifacts: %w", werr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "snapshot.json")); errors.Is(err, os.ErrNotExist) {
		writer := r.Writer
		writer.RunDir = dir
		if _, werr := writer.WriteStage0Artifacts(ctx, r.OutDir, c.Stage0); werr != nil {
			return "", fmt.Errorf("agentauto: stage0 artifacts: %w", werr)
		}
	}
	for _, required := range []string{"input.json", "snapshot.json"} {
		if _, err := os.Stat(filepath.Join(dir, required)); err != nil {
			return "", fmt.Errorf("agentauto: %s is required before publication: %w", required, err)
		}
	}
	return dir, nil
}

// investigate runs the one investigator session. The initial exchange loop
// uses the caller's step limit; the bounded finalization and repair turns
// consume the same reviewer-protected finding budget.
func (r Runner) investigate(ctx context.Context, agent triage.SessionRunner, pinned *triage.PinnedCase, c PinnedCase) (*triage.AgentSessionArtifact, *triage.FactValidation, error) {
	sessionID := triage.DeriveSessionID(pinned.FindingID(), pinned.SnapshotHash(), triage.SessionRoleInvestigator, triage.SessionPhaseInvestigation)
	tools, closeTools, err := r.Tools(ctx, ToolRequest{
		SessionID: sessionID,
		Role:      triage.SessionRoleInvestigator,
		Phase:     triage.SessionPhaseInvestigation,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("investigator tools: %w", err)
	}
	if closeTools != nil {
		defer closeTools()
	}
	if tools == nil {
		return nil, nil, errors.New("investigator tool factory returned no executor")
	}
	defs := tools.Definitions()
	system := investigatorPrompt(defs, triage.HasDeterministicTools(tools), r.ProposalCapabilities)
	initial := []llm.ChatMessage{
		{Role: "user", Content: pinned.DataMessage()},
		{Role: "user", Content: "Assess the finding using the available read-only snapshot tools."},
	}
	maxSteps := r.Limits.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 8
	}
	if agent.Observations == nil {
		agent.Observations = triage.NewObservationNamespace()
	}
	observations := agent.Observations
	// The single pre-seal admission point: strict decode (session decoder),
	// observation-quote derivation (NormalizeFinal), role-local evidence and
	// the finding fact gate all run before the assessment is accepted. The
	// gate caches the accepted FactValidation and captured spans by effective
	// assessment hash for handoff; the writer and replay re-derive their own
	// archive validation independently.
	admission := triage.NewRoleAdmission(triage.RoleAdmissionInput{
		Name:      "investigator",
		SessionID: sessionID,
		Finding:   c.Finding,
		Snapshot:  c.Snapshot,
		// The typed dependency fact is shown only to distinguish it from the
		// finding component in repair diagnostics; it is not evidence.
		Dependency: c.Stage0.Dependency,
		Observations: func() []triage.RecordedObservation {
			return observations.SessionObservations(sessionID)
		},
	})
	run, err := agent.Run(ctx, triage.SessionInput{
		SessionID:    sessionID,
		Role:         triage.SessionRoleInvestigator,
		Phase:        triage.SessionPhaseInvestigation,
		Model:        triage.SessionModel{RequestedModel: r.Reviewer.InvestigatorModel, Family: r.Reviewer.InvestigatorFamily},
		Reviewer:     reviewerPointer(r.Reviewer),
		SystemPrompt: system,
		Messages:     initial,
		Tools:        tools,
		Client:       r.InvestigatorClient,
		// Observation quotes are optional. An inexact optional quote is
		// dropped by code with a deterministic derivation before the shared
		// evidence validator runs. Source citations keep the exact-quote
		// requirement and are never normalized.
		NormalizeFinal: func(value any) (any, []string) {
			assessment, ok := value.(triage.AgentAssessment)
			if !ok {
				return value, nil
			}
			return triage.NormalizeObservationEvidenceQuotes(assessment, observations.SessionObservations(sessionID))
		},
		// Evidence is validated from the same captured observation/span
		// rules publication uses, plus the finding fact gate, after
		// normalization and before the assessment is accepted. A rejection is
		// repairable unless it is an integrity/authority failure.
		ValidateFinal: admission.Validate,
		// MaxSteps bounds exploration; the extra three exchanges reserve the
		// bounded finalization and two decode-repair turns. Without them a
		// malformed final JSON has no room to be corrected.
		MaxExchanges:     maxSteps + 3,
		InitialExchanges: maxSteps,
		MaxToolCalls:     r.Limits.MaxToolCalls,
		MaxSourceBytes:   r.Limits.MaxSourceBytes,
		Timeout:          r.Limits.Timeout,
		PromptSink: func(pi triage.PromptInput) error {
			return r.Writer.WritePromptInput(ctx, r.Writer.RunDir, pi)
		},
		FinalSchemaName: triage.AssessmentV4SchemaVersion,
		RepairMessage: func(parseErr error, finish string, truncated bool) string {
			return "Repair exactly once: the previous response did not decode as assessment.v4: " + parseErr.Error() + ". Return only the JSON object."
		},
		FinalizationMessage: "Finalization: return one complete assessment.v4 JSON object for this finding as message content only — no tool calls, no prose, no markdown fences. A response that is not a valid JSON object is a technical failure.",
	}, func(content string) (any, error) {
		return triage.DecodeAgentAssessmentJSON([]byte(content), pinned.FindingID())
	})
	if err != nil {
		return &triage.AgentSessionArtifact{Run: run}, nil, fmt.Errorf("investigator session: %w", err)
	}
	assessment, ok := run.Final.(triage.AgentAssessment)
	if !ok {
		return &triage.AgentSessionArtifact{Run: run}, nil, errors.New("investigator session produced no assessment.v4 object")
	}
	raw, ingress, derr := triage.DecodeAgentAssessmentWithIngress([]byte(run.FinalContent), pinned.FindingID())
	if derr != nil {
		return &triage.AgentSessionArtifact{Run: run}, nil, fmt.Errorf("investigator final content does not decode as assessment.v4: %w", derr)
	}
	effective, observationDerivation := triage.NormalizeObservationEvidenceQuotes(raw, run.Observations.Observations())
	if got := triage.CanonicalAgentAssessmentHash(effective); got != triage.CanonicalAgentAssessmentHash(assessment) {
		return &triage.AgentSessionArtifact{Run: run}, nil,
			errors.New("investigator accepted assessment does not reproduce from its final content after assessment derivation")
	}
	if !slices.Equal(run.NormalizationDiagnostics, observationDerivation) {
		return &triage.AgentSessionArtifact{Run: run}, nil,
			errors.New("investigator observation normalization diagnostics do not reproduce from its final content")
	}
	derivation := make([]string, 0, len(ingress.Derivations)+len(observationDerivation))
	derivation = append(derivation, ingress.Derivations...)
	derivation = append(derivation, observationDerivation...)
	assessment = effective
	fv, admitted := admission.Accepted(assessment)
	if !admitted {
		return &triage.AgentSessionArtifact{Run: run}, nil,
			errors.New("investigator admission cache is missing the accepted assessment")
	}
	artifact := &triage.AgentSessionArtifact{
		Run:                     run,
		Assessment:              assessment,
		Observations:            run.Observations.Observations(),
		CapturedSpans:           fv.CapturedSourceSpans(),
		ObservationRunID:        r.roleObservationRunID(pinned.FindingID()),
		RawFinalHash:            triage.ContentHash(run.FinalContent),
		AssessmentDerivation:    append([]string(nil), derivation...),
		AssessmentIngressPolicy: ingress.Policy,
	}
	return artifact, &fv, nil
}

// blindReview runs the sealed blind session and archives it before the
// challenge can be constructed. The archive call is deliberately between the
// blind run and the challenge: a challenge without the durable sealed blind
// artifact is never attempted.
func (r Runner) blindReview(ctx context.Context, agent triage.SessionRunner, pinned *triage.PinnedCase, c PinnedCase, plan triage.ReviewPlan, inv *triage.AgentSessionArtifact) (*triage.BlindResult, triage.FactValidation, *triage.AgentBlindArchive, error) {
	var blind triage.BlindResult
	var fv triage.FactValidation
	sessionID := triage.DeriveSessionID(pinned.FindingID(), pinned.SnapshotHash(), triage.SessionRoleReviewer, triage.SessionPhaseBlindReview)
	tools, closeTools, err := r.Tools(ctx, ToolRequest{SessionID: sessionID, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseBlindReview})
	if err != nil {
		return nil, fv, nil, fmt.Errorf("blind reviewer tools: %w", err)
	}
	if closeTools != nil {
		defer closeTools()
	}
	if tools == nil {
		return nil, fv, nil, errors.New("blind reviewer tool factory returned no executor")
	}
	maxSteps := r.Limits.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 8
	}
	// The blind role receives the same single pre-seal admission gate as the
	// investigator, but over its own session observations only. A rejection
	// is repaired (or finalizes/fails) before anything can be sealed.
	admission := triage.NewRoleAdmission(triage.RoleAdmissionInput{
		Name:       "blind reviewer",
		SessionID:  sessionID,
		Finding:    c.Finding,
		Snapshot:   c.Snapshot,
		Dependency: c.Stage0.Dependency,
		Observations: func() []triage.RecordedObservation {
			return agent.Observations.SessionObservations(sessionID)
		},
	})
	blind, err = (triage.AdversaryRunner{Sessions: agent, Reviewer: r.Reviewer}).RunBlind(ctx, pinned, triage.SessionInput{
		SessionID:             sessionID,
		Role:                  triage.SessionRoleReviewer,
		Phase:                 triage.SessionPhaseBlindReview,
		Model:                 plan.BlindReviewer,
		Reviewer:              &r.Reviewer,
		Tools:                 tools,
		Client:                r.ReviewerClient,
		MaxExchanges:          maxSteps + 3,
		InitialExchanges:      maxSteps,
		WithheldContentHashes: withheldInvestigator(&inv.Run, pinned),
		Timeout:               r.Limits.Timeout,
		ValidateFinal:         admission.Validate,
	})
	if err != nil {
		if derr := r.persistBlindFailure(ctx, c, blind.Session, err); derr != nil {
			return &blind, fv, nil, fmt.Errorf("blind review: %w (%v)", err, derr)
		}
		return &blind, fv, nil, fmt.Errorf("blind review: %w", err)
	}
	var admitted bool
	fv, admitted = admission.Accepted(blind.Assessment)
	if !admitted {
		ferr := errors.New("blind reviewer admission cache is missing the sealed assessment")
		if derr := r.persistBlindFailure(ctx, c, blind.Session, ferr); derr != nil {
			return &blind, fv, nil, fmt.Errorf("%w (%v)", ferr, derr)
		}
		return &blind, fv, nil, ferr
	}
	archive, err := r.Writer.ArchiveBlind(ctx, r.OutDir, c.RunID, blind,
		blind.Session.Observations.Observations(), fv.CapturedSourceSpans(), r.roleObservationRunID(pinned.FindingID()))
	if err != nil {
		return &blind, fv, nil, fmt.Errorf("archive sealed blind assessment: %w", err)
	}
	return &blind, fv, &archive, nil
}

// persistBlindFailure writes the diagnostic transcript for a blind phase that
// failed before sealing. It is diagnostic evidence only: it never writes a
// sealed blind artifact, an effective review or a manifest reference. A
// persistence failure is returned so the terminal reason records both the
// review and the diagnostic failure.
func (r Runner) persistBlindFailure(ctx context.Context, c PinnedCase, run triage.SessionRun, cause error) error {
	if strings.TrimSpace(run.SessionID) == "" {
		return nil
	}
	pctx, cancel := findingPersistenceContext(ctx)
	defer cancel()
	if err := r.Writer.WriteFailedBlindTranscript(pctx, r.OutDir, c.Stage0.Input.Finding.FindingID, run, cause); err != nil {
		return fmt.Errorf("persist failed blind diagnostic: %w", err)
	}
	return nil
}

// verify runs the deterministic verifier over both frozen role assessments
// and their role-local evidence. It never consumes a compiled disposition as
// a triage answer.
func (r Runner) verify(ctx context.Context, req triage.ClaimVerificationRequest, inv *triage.AgentSessionArtifact, blind *triage.BlindResult, invFV, blindFV triage.FactValidation) (*triage.VerificationReport, error) {
	req.Investigator = triage.ClaimVerificationRole{
		Role:          triage.VerificationRoleInvestigator,
		SessionID:     inv.Run.SessionID,
		RunID:         inv.ObservationRunID,
		Assessment:    inv.Assessment,
		Observations:  inv.Run.Observations.Observations(),
		CapturedSpans: invFV.CapturedSourceSpans(),
	}
	req.BlindReviewer = &triage.ClaimVerificationRole{
		Role:          triage.VerificationRoleBlindReviewer,
		SessionID:     blind.SessionID,
		RunID:         inv.ObservationRunID,
		Assessment:    blind.Assessment,
		Observations:  blind.Session.Observations.Observations(),
		CapturedSpans: blindFV.CapturedSourceSpans(),
	}
	report, err := r.Verifier.VerifyClaims(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("deterministic claim verification: %w", err)
	}
	return &report, nil
}

// mergeChallengeContradictions keeps the preliminary report's checks and
// owner-qualified findings intact and appends challenge-derived concrete
// contradictions as ownerless global notes. Ownerless notes cannot point at
// a candidate claim/assertion, so the frozen role assessment namespaces stay
// unambiguous while the contradiction still blocks authorization.
func (r Runner) challenge(ctx context.Context, agent triage.SessionRunner, pinned *triage.PinnedCase, c PinnedCase, plan triage.ReviewPlan, inv *triage.AgentSessionArtifact, blind *triage.BlindResult, verification triage.VerificationReport, facts []triage.ReachabilityFact) (*triage.ChallengeResult, error) {
	sessionID := triage.DeriveSessionID(pinned.FindingID(), pinned.SnapshotHash(), triage.SessionRoleReviewer, triage.SessionPhaseChallengeReview)
	tools, closeTools, err := r.Tools(ctx, ToolRequest{SessionID: sessionID, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseChallengeReview})
	if err != nil {
		return nil, fmt.Errorf("challenge reviewer tools: %w", err)
	}
	if closeTools != nil {
		defer closeTools()
	}
	if tools == nil {
		return nil, errors.New("challenge reviewer tool factory returned no executor")
	}
	result, err := (triage.AdversaryRunner{Sessions: agent, Reviewer: r.Reviewer, ReachabilityFacts: facts}).Challenge(
		ctx, pinned, inv.Assessment, *blind, verification,
		triage.SessionInput{
			SessionID: sessionID,
			Role:      triage.SessionRoleReviewer,
			Phase:     triage.SessionPhaseChallengeReview,
			Model:     plan.ChallengeReviewer,
			Reviewer:  &r.Reviewer,
			Tools:     tools,
			Client:    r.ReviewerClient,
			Timeout:   r.Limits.Timeout,
		},
	)
	if err != nil {
		// Retain the failed challenge and its bounded correction attempt.
		// The result is diagnostic evidence only: ChallengeResult.Validate
		// still fails, so no persistence path can publish it as an accepted
		// review or bind it to the final resolution.
		if result.SessionID != "" || result.Session.SessionID != "" {
			return &result, fmt.Errorf("adversarial challenge: %w", err)
		}
		return nil, fmt.Errorf("adversarial challenge: %w", err)
	}
	return &result, nil
}

// publishTerminal persists the terminal FAILED/INPUT_UNAVAILABLE package. A
// terminal package carries no fabricated judgment or authority. Any partial
// session state is written separately as error/partial transcript artifacts.
func (r Runner) publishTerminal(ctx context.Context, c PinnedCase, res RunResult, reason string, inputUnavailable bool, partial *triage.SessionRun, cause error) (RunResult, error) {
	// Terminal persistence is deliberately decoupled from the finding
	// deadline: a run that exhausted its budget still has to record the
	// terminal package and the partial evidence it produced.
	persistCtx, cancel := findingPersistenceContext(ctx)
	defer cancel()
	res.Outcome = triage.ResolutionOutcomeFailed
	if inputUnavailable {
		res.Outcome = triage.ResolutionOutcomeInputUnavailable
	}
	res.Failed = true
	if cause != nil {
		if run := partial; run != nil && run.ErrorClass != "" {
			res.ErrorClass = run.ErrorClass
		} else {
			res.ErrorClass = triage.ErrClassInternal
		}
	}
	composer := triage.Composer{
		DecisionMode:            r.Mode,
		RunID:                   res.RunID,
		ExecutionMode:           "ci",
		DefaultBaselineSeverity: r.DefaultBaselineSeverity,
	}
	evidence := triage.AgentEvidenceInput{
		InputUnavailableReason: reason,
		ReviewerConfigured:     false,
		Scope:                  c.effectiveScope(),
	}
	if !inputUnavailable {
		evidence.InputUnavailableReason = ""
		evidence.TechnicalFailureReason = reason
	}
	pkg, err := composer.ComposeAgentDecision(persistCtx, c.Stage0, triage.AgentAssessment{}, triage.FactValidation{}, evidence)
	if err != nil {
		if cause != nil {
			return res, fmt.Errorf("agentauto: terminal decision: %w (original: %v)", err, cause)
		}
		return res, fmt.Errorf("agentauto: terminal decision: %w", err)
	}
	res.Decision = pkg
	reviewerOK := r.Reviewer.Validate() == nil
	record := triage.AgentRunRecord{
		BuildContext:     r.verificationBuildContext(c),
		BuildContextHash: c.buildContextHash(),
		Reviewer:         r.Reviewer,
		State: triage.AgentResolutionState{
			ArtifactsPersisted:     false,
			EvidenceIntegrityValid: false,
			ReviewerConfigured:     reviewerOK,
			InputUnavailableReason: evidence.InputUnavailableReason,
			TechnicalFailureReason: evidence.TechnicalFailureReason,
		},
		Decision: pkg,
	}
	if inv := res.Investigator; inv != nil && triage.ValidateAgentAssessment(inv.Assessment) == nil {
		record.Investigator = inv
	}
	if res.Blind != nil && res.BlindArchive != nil && res.Blind.ValidateSealed() == nil {
		record.Blind = res.Blind
		record.BlindArchive = res.BlindArchive
		record.BlindObservations = res.Blind.Session.Observations.Observations()
		if res.BlindFact != nil {
			record.BlindCapturedSpans = res.BlindFact.CapturedSourceSpans()
		}
	}
	if res.Challenge != nil && res.Challenge.Validate() == nil {
		record.Challenge = res.Challenge
		record.ChallengeObservations = res.Challenge.Session.Observations.Observations()
	}
	if res.Verification != nil && res.Verification.Validate() == nil {
		record.Verification = res.Verification
	}
	if res.PreliminaryVerification != nil && res.PreliminaryVerification.Validate() == nil {
		record.PreliminaryVerification = res.PreliminaryVerification
	}
	if _, werr := r.Writer.WriteAgentArtifacts(persistCtx, r.OutDir, record); werr != nil {
		if cause != nil {
			return res, fmt.Errorf("agentauto: publish terminal decision: %w (original: %v)", werr, cause)
		}
		return res, fmt.Errorf("agentauto: publish terminal decision: %w", werr)
	}
	// The terminal package cannot reference completed role artifacts: its
	// code-composed resolution carries no assessment hashes. Persist the
	// completed evidence as standalone partial artifacts instead of
	// fabricating a substantive judgment or authority for it.
	persistErr := r.persistCompletedArtifacts(persistCtx, res, c)
	if cause != nil {
		var partialErr error
		if partial != nil {
			if _, werr := r.Writer.WriteFailure(persistCtx, r.OutDir, c.Stage0.Input, agentRunFromSession(*partial), cause, nil); werr != nil {
				partialErr = werr
			}
		}
		switch {
		case persistErr != nil && partialErr != nil:
			return res, fmt.Errorf("agentauto: %w (completed artifacts: %v; partial failure artifacts: %v)", cause, persistErr, partialErr)
		case persistErr != nil:
			return res, fmt.Errorf("agentauto: %w (completed artifacts: %v)", cause, persistErr)
		case partialErr != nil:
			return res, fmt.Errorf("agentauto: %w (partial failure artifacts: %v)", cause, partialErr)
		}
		return res, cause
	}
	if persistErr != nil {
		return res, persistErr
	}
	return res, nil
}

// persistCompletedArtifacts retains the investigator assessment, the sealed
// verification report and any completed review as standalone partial
// artifacts under the run directory. They are not referenced by the terminal
// manifest and are never presented as a final judgment or authorization.
func (r Runner) persistCompletedArtifacts(ctx context.Context, res RunResult, c PinnedCase) error {
	dir := strings.TrimSpace(r.Writer.RunDir)
	if dir == "" {
		return nil
	}
	if inv := res.Investigator; inv != nil {
		rawFinalHash := inv.RawFinalHash
		if rawFinalHash == "" {
			rawFinalHash = triage.ContentHash(inv.Run.FinalContent)
		}
		doc := triage.AgentRoleAssessmentDocument{
			SchemaVersion:           triage.AgentRoleAssessmentSchemaVersion,
			RunID:                   res.RunID,
			FindingID:               c.Stage0.Input.Finding.FindingID,
			SessionID:               inv.Run.SessionID,
			Role:                    triage.SessionRoleInvestigator,
			Phase:                   triage.SessionPhaseInvestigation,
			AssessmentHash:          triage.CanonicalAgentAssessmentHash(inv.Assessment),
			Assessment:              inv.Assessment,
			RawFinalHash:            rawFinalHash,
			AssessmentDerivation:    append([]string(nil), inv.AssessmentDerivation...),
			AssessmentIngressPolicy: inv.AssessmentIngressPolicy,
		}
		doc.Hash = triage.CanonicalAgentRoleAssessmentHash(doc)
		if err := writeJSONAtomicLocal(ctx, filepath.Join(dir, triage.AgentInvestigatorFileName), doc); err != nil {
			return fmt.Errorf("persist investigator assessment: %w", err)
		}
	}
	if res.Verification != nil {
		if err := writeJSONAtomicLocal(ctx, filepath.Join(dir, triage.AgentVerificationFileName), *res.Verification); err != nil {
			return fmt.Errorf("persist verification report: %w", err)
		}
	}
	if res.Challenge != nil {
		if err := res.Challenge.Validate(); err == nil {
			if err := writeJSONAtomicLocal(ctx, filepath.Join(dir, triage.AgentReviewFileName), res.Challenge.Review); err != nil {
				return fmt.Errorf("persist adversarial review: %w", err)
			}
		} else if res.Challenge.Session.SessionID != "" {
			// A failed challenge is retained as a diagnostic transcript and
			// observation archive, never as an accepted review.
			if err := r.Writer.WriteFailedChallengeTranscript(ctx, r.OutDir,
				c.Stage0.Input.Finding.FindingID, res.Challenge.Session); err != nil {
				return fmt.Errorf("persist failed challenge transcript: %w", err)
			}
		}
	}
	return nil
}

func findingPersistenceContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
}

func writeJSONAtomicLocal(ctx context.Context, finalPath string, value any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Stat(finalPath); err == nil {
		return nil
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(finalPath)
	tmp, err := os.CreateTemp(dir, ".agentauto-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, finalPath)
}

func (r Runner) appendAction(ctx context.Context, pkg triage.AgentDecisionPackage) (*triage.ClosureAction, bool, error) {
	if r.ActionOutbox != nil {
		return r.ActionOutbox(ctx, pkg)
	}
	action, duplicate, err := triage.AppendClosureAction(ctx, r.OutDir, pkg)
	if err != nil {
		return nil, false, err
	}
	return &action, duplicate, nil
}

func reviewerPointer(c triage.ReviewerConfig) *triage.ReviewerConfig {
	if c.IsZero() {
		return nil
	}
	return &c
}

// falsifierAssessment projects the accepted assessment.v4 value onto the
// legacy assessment shape the deterministic falsifier verifier consumes. The
// two role assessments are deliberately not interchangeable: this bridge
// carries the investigator's frozen claims, evidence and proposals only.
func falsifierAssessment(a triage.AgentAssessment) triage.Assessment {
	return triage.Assessment{
		FindingID:            a.FindingID,
		Verdict:              a.Verdict,
		VerdictSubtype:       a.VerdictSubtype,
		Summary:              a.Summary,
		Mechanism:            a.Mechanism,
		Claims:               a.Claims,
		Evidence:             a.Evidence,
		Unknowns:             a.Unknowns,
		Counterarguments:     a.Counterarguments,
		FalsifierProposals:   a.FalsifierProposals,
		ProposedAction:       a.ProposedAction,
		EnvironmentVariables: a.EnvironmentVariables,
		ConditionalActions:   a.ConditionalActions,
	}
}

// reportHasVerifiedProofForCondition reports whether the deterministic report
// already carries a VERIFIED mandatory proof for the condition. The checker
// never appends a second certificate for a condition the proposal verifier
// already admitted.
func reportHasVerifiedProofForCondition(report *triage.FalsifierReport, conditionID string) bool {
	if report == nil || conditionID == "" {
		return false
	}
	for _, proof := range report.Proofs {
		if proof.ConditionID == conditionID &&
			proof.Status == triage.FalsifierVerified &&
			proof.Mandatory {
			return true
		}
	}
	return false
}

func deriveRunID(findingID, ticketHash, snapshotHash string) string {
	token := triage.ContentHash("agentauto.run.v1\x00" + findingID + "\x00" + ticketHash + "\x00" + snapshotHash)
	if len(token) > 16 {
		token = token[:16]
	}
	return "agentauto-" + findingID + "-" + token
}

func triageAnswered(answer *triage.TriageAnswer) bool {
	return answer != nil && answer.Status == triage.TriageStatusAnswered
}

func terminalOutcome(o triage.ResolutionOutcome) bool {
	return o == triage.ResolutionOutcomeFailed || o == triage.ResolutionOutcomeInputUnavailable
}

func artifactRun(a *triage.AgentSessionArtifact) *triage.SessionRun {
	if a == nil || a.Run.SessionID == "" {
		return nil
	}
	run := a.Run
	return &run
}

func lastRun(b *triage.BlindResult) *triage.SessionRun {
	if b == nil || b.Session.SessionID == "" {
		return nil
	}
	run := b.Session
	return &run
}

func challengeRun(c *triage.ChallengeResult) *triage.SessionRun {
	if c == nil || c.Session.SessionID == "" {
		return nil
	}
	run := c.Session
	return &run
}

func agentRunFromSession(run triage.SessionRun) triage.AgentRun {
	return triage.AgentRun{
		RawMessages:  run.Messages,
		PromptInput:  run.PromptInput,
		PromptHash:   run.PromptHash,
		ResponseHash: run.ResponseHash,
		Steps:        run.Steps,
		ToolCalls:    run.ToolCalls,
		Observations: run.Observations.Observations(),
		ErrorClass:   run.ErrorClass,
	}
}

func withheldInvestigator(inv *triage.SessionRun, pinned *triage.PinnedCase) []string {
	if inv == nil {
		return nil
	}
	// The blind phase must never see the investigator's system prompt or
	// its initial investigator messages. The frozen final answer is withheld
	// by the role/session split itself, not by a content hash.
	return triage.WithheldSessionInput(inv.SystemPrompt, inv.Messages)
}

func (r Runner) verificationBuildContext(c PinnedCase) string {
	if r.BoundMandatoryLocus != nil {
		return c.Stage0.Materials.PrerequisiteBuildHash(c.Snapshot.ContentHash)
	}
	return c.buildContext()
}

func (c PinnedCase) buildContext() string {
	target := c.buildContextTarget()
	if target == nil {
		return "analysis-platform-only"
	}
	data, err := json.Marshal(target)
	if err != nil {
		return "build-target-unencodable"
	}
	return string(data)
}

func (c PinnedCase) buildContextHash() string {
	if target := c.buildContextTarget(); target != nil {
		// The archive records the same independently pinned target digest in
		// scope_details.build_context.target_hash; do not hash a different
		// session-local build context here.
		if hash := evidencetools.TargetBuildHash(target); hash != "" {
			return hash
		}
	}
	return triage.ContentHash(c.buildContext())
}

// buildContextTarget is the target the evidence session actually measured:
// the prepared release scope when one is bound, otherwise the resolved build
// target. Using one selection for report identity and archive identity keeps
// a live-cited release observation admissible.
func (c PinnedCase) buildContextTarget() *domain.ProductTarget {
	if c.Stage0.Investigation.ReleaseScope != nil {
		target := c.Stage0.Investigation.ReleaseScope.Target
		return &target
	}
	return c.BuildTarget
}

func (c PinnedCase) effectiveScope() triage.DecisionScope {
	scope := c.Scope
	if scope.SnapshotHash == "" {
		scope.SnapshotHash = c.Snapshot.ContentHash
	}
	if scope.Boundary == "" {
		scope.Boundary = triage.DecisionBoundaryExactRecords
	}
	if len(scope.RequestedIDs) == 0 {
		scope.RequestedIDs = append([]string(nil), c.Finding.Finding.Vulnerability.IDs...)
	}
	return scope
}

// advisorySymbols projects the captured advisory's declared symbol refs into
// the flat names the recommendation derivation matches against its probes.
func advisorySymbols(res *triage.AdvisoryResolution) []string {
	if res == nil || res.Vulnerability == nil {
		return nil
	}
	var out []string
	for _, symbol := range res.Vulnerability.AffectedSymbols {
		name := symbol.Symbol
		if symbol.Package != "" && name != "" {
			name = symbol.Package + "." + name
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// investigatorPrompt starts from the shared tool/evidence contract and
// replaces the historical assessment vocabulary with the v4 ingress the
// runner actually accepts. The added contract is generic: it names no case,
// product or expected verdict.
func investigatorPrompt(defs []llm.ToolDefinition, detTools bool, caps triage.ProposalCapabilities) string {
	return triage.BuildAssessmentV4Prompt(defs, detTools, caps)
}
