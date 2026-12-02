package triage

// This file implements the fixed two-phase adversarial review sequence:
//
//  1. RunBlind executes one reviewer session against the shared PinnedCase
//     only. The returned blind assessment is sealed by its canonical content
//     hash before the frozen investigator candidate is revealed.
//  2. Challenge executes exactly one reviewer session against the pinned
//     case, the frozen candidate, the sealed blind assessment and the
//     deterministic verification report. It requires complete decisive-claim
//     coverage and independent, evidence-bound disconfirmation for ACCEPT.
//
// The phases never share a session identity or an observation view; the
// caller supplies each phase's independent tool executor. There is no retry,
// best-of-N selection, committee vote or outcome-driven re-review: a review
// that fails its contract is a technical failure.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/davniy/izyan/internal/llm"
)

// BlindResult is the sealed output of RunBlind. SealedHash is computed by code
// before the investigator candidate is revealed. A caller that mutates the
// assessment (or supplies a different hash) fails ValidateSealed and Challenge
// rejects it before provider traffic.
type BlindResult struct {
	// Assessment is the effective, normalized assessment.
	Assessment AgentAssessment
	// SealedHash is the canonical hash of Assessment only. It never binds the
	// raw model content.
	SealedHash string
	// RawFinalHash is ContentHash of the exact raw model final content. It is
	// independent of SealedHash; AssessmentDerivation maps one to the other.
	RawFinalHash string
	// AssessmentDerivation is the exact code-owned normalization applied to
	// the raw final content before sealing. It is not model text and never
	// adds evidence: the pinned ingress policy may record accepted singleton
	// list wraps, followed by dropped optional observation quotes whose text
	// did not occur in the recorded payload. Historical results leave the
	// policy empty and carry only the observation-quote diagnostics.
	AssessmentDerivation []string
	// AssessmentIngressPolicy pins the raw-assessment representation policy
	// that produced Assessment. Empty selects the exact historical path.
	AssessmentIngressPolicy string
	SessionID               string
	PinnedCaseHash          string
	Session                 SessionRun
}

// ValidateSealed checks that the blind assessment is a valid assessment.v4
// document, that its content still matches the sealed hash, and that it came
// from a blind reviewer session bound to one pinned case. It reconstructs the
// effective assessment from the session's observation view.
func (b BlindResult) ValidateSealed() error {
	return b.validateSealed(b.Session.Observations.Observations())
}

// validateSealed is the archive/replay-aware form: callers that loaded the
// role archive from disk must pass those observations, never an empty or
// partially populated Session view. The raw content is normalized against the
// same archived payloads that produced the sealed derivation.
func (b BlindResult) validateSealed(observations []RecordedObservation) error {
	if observations == nil {
		observations = b.Session.Observations.Observations()
	}
	if strings.TrimSpace(b.SessionID) == "" {
		return fmt.Errorf("sealed blind assessment requires a reviewer session id")
	}
	if strings.TrimSpace(b.PinnedCaseHash) == "" {
		return fmt.Errorf("sealed blind assessment requires a pinned case hash")
	}
	if err := ValidateAgentAssessment(b.Assessment); err != nil {
		return fmt.Errorf("sealed blind assessment: %w", err)
	}
	if strings.TrimSpace(b.SealedHash) == "" {
		return fmt.Errorf("sealed blind assessment requires a sealed hash")
	}
	if got := CanonicalAgentAssessmentHash(b.Assessment); got != b.SealedHash {
		return fmt.Errorf("sealed blind assessment hash %s does not match its content %s", b.SealedHash, got)
	}
	for _, reason := range b.AssessmentDerivation {
		if strings.TrimSpace(reason) == "" {
			return fmt.Errorf("sealed blind assessment derivation reason is empty")
		}
	}
	if len(b.AssessmentDerivation) > 0 && strings.TrimSpace(b.RawFinalHash) == "" {
		return fmt.Errorf("sealed blind assessment derivation requires a raw final hash")
	}
	if strings.TrimSpace(b.RawFinalHash) != "" {
		if got := ContentHash(b.Session.FinalContent); got != b.RawFinalHash {
			return fmt.Errorf("sealed blind final content does not match its raw final hash %s (content %s)", b.RawFinalHash, got)
		}
	}
	if b.Session.SessionID != "" && b.Session.SessionID != b.SessionID {
		return fmt.Errorf("sealed blind assessment session %q does not match recorded session %q", b.SessionID, b.Session.SessionID)
	}
	if b.Session.Role != "" && b.Session.Role != SessionRoleReviewer {
		return fmt.Errorf("sealed blind assessment was produced by role %q, not a reviewer", b.Session.Role)
	}
	if b.Session.Phase != "" && b.Session.Phase != SessionPhaseBlindReview {
		return fmt.Errorf("sealed blind assessment was produced in phase %q, not the blind phase", b.Session.Phase)
	}
	if b.Session.PinnedCaseHash != "" && b.Session.PinnedCaseHash != b.PinnedCaseHash {
		return fmt.Errorf("sealed blind assessment is bound to a different pinned case")
	}
	if b.Session.SessionID != "" {
		final, ok := b.Session.Final.(AgentAssessment)
		if !ok {
			return fmt.Errorf("sealed blind assessment session did not produce an assessment")
		}
		if got := CanonicalAgentAssessmentHash(final); got != b.SealedHash {
			return fmt.Errorf("sealed blind assessment does not match the session's final assessment")
		}
		if strings.TrimSpace(b.Session.FinalContent) != "" {
			effective, derivation, err := DeriveEffectiveAssessment(
				[]byte(b.Session.FinalContent), b.Assessment.FindingID, b.AssessmentIngressPolicy, observations)
			if err != nil {
				return fmt.Errorf("sealed blind final content does not decode as assessment.v4: %w", err)
			}
			if got := CanonicalAgentAssessmentHash(effective); got != b.SealedHash {
				return fmt.Errorf("sealed blind final content does not match its sealed hash after assessment derivation")
			}
			if !slices.Equal(derivation, b.AssessmentDerivation) {
				return fmt.Errorf("sealed blind final content derivation does not reproduce from its recorded policy and observations")
			}
		} else if len(b.AssessmentDerivation) > 0 {
			return fmt.Errorf("sealed blind assessment carries a derivation without final content")
		}
		if !isCodeOwnedBlindSystemPrompt(b.Session.PromptInput.System, b.Session.PromptInput.Tools) {
			return fmt.Errorf("sealed blind assessment session did not use the code-owned blind instruction")
		}
		if len(b.Session.PromptInput.Messages) != 1 || ContentHash(b.Session.PromptInput.Messages[0].Content) != b.PinnedCaseHash {
			return fmt.Errorf("sealed blind assessment initial prompt is not exactly the bound pinned case")
		}
		if err := validateBlindUserMessages(b.Session.Messages, b.Session.PromptInput.Messages[0].Content); err != nil {
			return err
		}
	}
	return nil
}

// ChallengeResult is one completed fixpoint-free adversarial challenge. The
// review is the model opinion; ReviewHash is its code-computed identity.
// BlindDissentReasons are preserved even when the review's prose verdict
// agrees with the candidate.
type ChallengeResult struct {
	// Review is the code-owned effective review used by the resolution gate.
	Review     AdversarialReview
	ReviewHash string
	// RawReview is the reviewer's decoded final content before any
	// code-owned normalization. RawReviewHash pins it independently; the
	// effective Review may differ only through ReviewDerivation.
	RawReview           AdversarialReview
	RawReviewHash       string
	ReviewDerivation    []string
	SessionID           string
	Session             SessionRun
	BlindDissented      bool
	BlindDissentReasons []string
}

// Validate checks the result without re-deriving the candidate closure. The
// full review/candidate binding is enforced by Challenge and stored in the
// returned review.
func (r ChallengeResult) Validate() error {
	if strings.TrimSpace(r.SessionID) == "" {
		return fmt.Errorf("challenge result requires a session id")
	}
	if err := r.Review.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(r.ReviewHash) == "" {
		return fmt.Errorf("challenge result requires a review hash")
	}
	if got := CanonicalAdversarialReviewHash(r.Review); got != r.ReviewHash {
		return fmt.Errorf("challenge review hash %s does not match its content %s", r.ReviewHash, got)
	}
	if strings.TrimSpace(r.RawReviewHash) == "" {
		if !rawReviewIsZero(r.RawReview) || len(r.ReviewDerivation) != 0 {
			return fmt.Errorf("challenge result carries raw-review fields without a raw review hash")
		}
	} else {
		if got := CanonicalAdversarialReviewHash(r.RawReview); got != r.RawReviewHash {
			return fmt.Errorf("challenge raw review hash %s does not match its content %s", r.RawReviewHash, got)
		}
		if r.RawReview.SchemaVersion != AdversarialReviewSchemaVersion ||
			!r.RawReview.Decision.Valid() || !r.RawReview.Verdict.Valid() {
			return fmt.Errorf("challenge raw review is not a parseable adversarial-review.v1 decision")
		}
		if r.RawReview.CandidateAssessmentHash != r.Review.CandidateAssessmentHash ||
			r.RawReview.BlindAssessmentHash != r.Review.BlindAssessmentHash ||
			!sameStringSetList(r.RawReview.ReviewedClaimIDs, r.Review.ReviewedClaimIDs) {
			return fmt.Errorf("challenge raw and effective reviews do not describe the same frozen binding")
		}
		if len(r.ReviewDerivation) == 0 && r.RawReviewHash != r.ReviewHash {
			return fmt.Errorf("challenge effective review differs from raw without a derivation reason")
		}
		if len(r.ReviewDerivation) > 0 && r.RawReviewHash == r.ReviewHash {
			return fmt.Errorf("challenge review carries a derivation reason without a change")
		}
		for _, reason := range r.ReviewDerivation {
			if strings.TrimSpace(reason) == "" {
				return fmt.Errorf("challenge review derivation reason is empty")
			}
		}
	}
	if r.Session.SessionID != "" && r.Session.SessionID != r.SessionID {
		return fmt.Errorf("challenge result session %q does not match recorded session %q", r.SessionID, r.Session.SessionID)
	}
	if r.BlindDissented && r.Review.Decision == AdversarialReviewAccept {
		return fmt.Errorf("challenge result cannot ACCEPT while blind dissent remains")
	}
	return nil
}

// AdversaryRunner executes the reviewer's fixed two-phase sequence on the
// shared bounded session engine. Reviewer configuration is mandatory: missing
// or unapproved same-family infrastructure is a technical failure, never a
// reason to skip review.
type AdversaryRunner struct {
	Sessions SessionRunner
	Reviewer ReviewerConfig
	// ReachabilityFacts are investigator-derived typed measurements shown in
	// the challenge reveal. They are never supplied to the blind phase and
	// carry no conclusion.
	ReachabilityFacts []ReachabilityFact
}

// RunBlind runs the one blind reviewer session. The only case surface admitted
// is the supplied PinnedCase; the caller's session may carry client, tools and
// budget resources but no initial messages, system prompt, repair text,
// finalization text or nudge text. The returned assessment is sealed by its
// canonical content hash.
func (r AdversaryRunner) RunBlind(ctx context.Context, pinned *PinnedCase, session SessionInput) (BlindResult, error) {
	var result BlindResult
	if pinned == nil || strings.TrimSpace(pinned.DataMessage()) == "" {
		return result, errors.New("blind review requires a non-empty PinnedCase")
	}
	plan, err := r.reviewPlan()
	if err != nil {
		return result, err
	}
	if strings.TrimSpace(session.SessionID) == "" {
		return result, errors.New("blind review requires a reviewer session id")
	}
	if session.Role != "" && session.Role != SessionRoleReviewer {
		return result, fmt.Errorf("blind review session role %q is not a reviewer role", session.Role)
	}
	if session.Phase != "" && session.Phase != SessionPhaseBlindReview {
		return result, fmt.Errorf("blind review session phase %q is not the blind phase", session.Phase)
	}
	if len(session.Messages) != 0 {
		return result, errors.New("blind review rejects caller-supplied messages; the pinned case is the only case surface")
	}
	if system := strings.TrimSpace(session.SystemPrompt); system != "" && system != BlindReviewerSystemPrompt {
		return result, errors.New("blind review rejects caller-supplied system text; the blind instruction surface is code-owned")
	}
	if err := rejectCallerControlledSessionMessages(session); err != nil {
		return result, fmt.Errorf("blind review: %w", err)
	}
	if session.PinnedCase != nil && session.PinnedCase != pinned {
		return result, errors.New("blind review session carries a different PinnedCase")
	}
	if session.Tools == nil {
		return result, errors.New("blind review requires its own read-only tool executor")
	}
	if session.Reviewer != nil && *session.Reviewer != r.Reviewer {
		return result, errors.New("blind review session reviewer configuration does not match the adversary configuration")
	}
	if !session.Model.IsZero() && (session.Model.RequestedModel != plan.BlindReviewer.RequestedModel || session.Model.Family != plan.BlindReviewer.Family) {
		return result, fmt.Errorf("blind review session model %q/%q does not match the configured reviewer %q/%q",
			session.Model.RequestedModel, session.Model.Family, plan.BlindReviewer.RequestedModel, plan.BlindReviewer.Family)
	}
	if r.Sessions.Observations == nil {
		r.Sessions.Observations = NewObservationNamespace()
	}
	observations := r.Sessions.Observations

	in := session
	in.Role = SessionRoleReviewer
	in.Phase = SessionPhaseBlindReview
	in.Model = plan.BlindReviewer
	in.Reviewer = &r.Reviewer
	in.SystemPrompt = ""
	in.Messages = nil
	in.PinnedCase = pinned
	in.FinalSchemaName = AssessmentV4SchemaVersion
	in.RepairMessage = nil
	in.FinalizationMessage = ""
	in.NudgeMessage = ""
	// Observation quotes are optional. An inexact optional quote is dropped
	// by code with a recorded derivation before the shared evidence validator
	// runs, so it costs neither a model repair turn nor the observation. Source
	// citations are untouched and keep the exact-quote requirement.
	in.NormalizeFinal = func(value any) (any, []string) {
		assessment, ok := value.(AgentAssessment)
		if !ok {
			return value, nil
		}
		return NormalizeObservationEvidenceQuotes(assessment, observations.SessionObservations(in.SessionID))
	}

	findingID := pinned.FindingID()
	run, err := r.Sessions.Run(ctx, in, func(content string) (any, error) {
		return DecodeAgentAssessmentJSON([]byte(content), findingID)
	})
	result.Session = run
	if err != nil {
		return result, err
	}
	assessment, ok := run.Final.(AgentAssessment)
	if !ok {
		return result, fmt.Errorf("blind review did not produce an assessment.v4 object")
	}
	// The accepted value is the normalized assessment; reproduce it from the
	// session's raw final content so the effective/sealed bytes have an exact
	// code-owned derivation and the raw model output stays in the transcript.
	raw, ingress, err := DecodeAgentAssessmentWithIngress([]byte(run.FinalContent), findingID)
	if err != nil {
		return result, fmt.Errorf("blind review final content does not decode as assessment.v4: %w", err)
	}
	effective, observationDerivation := NormalizeObservationEvidenceQuotes(raw, run.Observations.Observations())
	if got := CanonicalAgentAssessmentHash(effective); got != CanonicalAgentAssessmentHash(assessment) {
		return result, errors.New("blind review accepted assessment does not reproduce from its final content after assessment derivation")
	}
	if !slices.Equal(run.NormalizationDiagnostics, observationDerivation) {
		return result, errors.New("blind review observation normalization diagnostics do not reproduce from its final content")
	}
	derivation := make([]string, 0, len(ingress.Derivations)+len(observationDerivation))
	derivation = append(derivation, ingress.Derivations...)
	derivation = append(derivation, observationDerivation...)
	assessment = effective
	if !isCodeOwnedBlindSystemPrompt(run.SystemPrompt, run.PromptInput.Tools) ||
		!isCodeOwnedBlindSystemPrompt(run.PromptInput.System, run.PromptInput.Tools) {
		return result, fmt.Errorf("blind review ran with system text %q, not the code-owned blind instruction", run.SystemPrompt)
	}
	if run.PinnedCaseHash != pinned.Hash() {
		return result, fmt.Errorf("blind review pinned case hash %q does not match the supplied case %q", run.PinnedCaseHash, pinned.Hash())
	}
	if len(run.PromptInput.Messages) != 1 || run.PromptInput.Messages[0].Content != pinned.DataMessage() {
		return result, errors.New("blind review initial surface is not exactly the shared pinned case")
	}
	if err := validateBlindRunMessages(run, pinned); err != nil {
		return result, err
	}
	result = BlindResult{
		Assessment:              assessment,
		SealedHash:              CanonicalAgentAssessmentHash(assessment),
		RawFinalHash:            ContentHash(run.FinalContent),
		AssessmentDerivation:    append([]string(nil), derivation...),
		AssessmentIngressPolicy: ingress.Policy,
		SessionID:               in.SessionID,
		PinnedCaseHash:          pinned.Hash(),
		Session:                 run,
	}
	if err := result.ValidateSealed(); err != nil {
		return result, err
	}
	return result, nil
}

// challengeMinimumExchangeShare is the smallest protected challenge exchange
// share that can hold one exploration exchange, the forced no-tool final
// review response and the one bounded no-tool correction turn. A smaller
// share fails closed before provider traffic instead of running a challenge
// that cannot deliver a review within its allocation.
const challengeMinimumExchangeShare = 3

// Challenge runs the one fixed challenge session. The candidate, blind result
// and verification report are revalidated and hash-bound before the reviewer
// sees any of them. A review that omits a decisive claim, accepts without a
// meaningful independent disconfirmation, or discards blind dissent is
// rejected; no second review sequence is started.
func (r AdversaryRunner) Challenge(
	ctx context.Context,
	pinned *PinnedCase,
	candidate AgentAssessment,
	blind BlindResult,
	verification VerificationReport,
	session SessionInput,
) (ChallengeResult, error) {
	var result ChallengeResult
	if pinned == nil || strings.TrimSpace(pinned.DataMessage()) == "" {
		return result, errors.New("adversarial challenge requires a non-empty PinnedCase")
	}
	plan, err := r.reviewPlan()
	if err != nil {
		return result, err
	}
	if err := ValidateAgentAssessment(candidate); err != nil {
		return result, fmt.Errorf("frozen candidate assessment: %w", err)
	}
	if candidate.FindingID != pinned.FindingID() {
		return result, fmt.Errorf("frozen candidate finding %q does not match the pinned finding %q", candidate.FindingID, pinned.FindingID())
	}
	if err := blind.ValidateSealed(); err != nil {
		return result, err
	}
	if blind.Assessment.FindingID != candidate.FindingID {
		return result, fmt.Errorf("blind finding %q does not match candidate finding %q", blind.Assessment.FindingID, candidate.FindingID)
	}
	if blind.PinnedCaseHash != pinned.Hash() {
		return result, errors.New("sealed blind assessment was formed from a different pinned case")
	}
	if err := verification.Validate(); err != nil {
		return result, fmt.Errorf("deterministic verification report: %w", err)
	}
	if verification.FindingID != candidate.FindingID {
		return result, fmt.Errorf("verification report finding %q does not match candidate finding %q", verification.FindingID, candidate.FindingID)
	}
	if snapshotHash := pinned.SnapshotHash(); snapshotHash != "" && verification.SnapshotHash != snapshotHash {
		return result, fmt.Errorf("verification report snapshot %q does not match the pinned snapshot %q", verification.SnapshotHash, snapshotHash)
	}
	if strings.TrimSpace(session.SessionID) == "" {
		return result, errors.New("adversarial challenge requires a reviewer session id")
	}
	if session.SessionID == blind.SessionID {
		return result, errors.New("blind and challenge phases must use distinct reviewer sessions")
	}
	if session.Role != "" && session.Role != SessionRoleReviewer {
		return result, fmt.Errorf("adversarial challenge session role %q is not a reviewer role", session.Role)
	}
	if session.Phase != "" && session.Phase != SessionPhaseChallengeReview {
		return result, fmt.Errorf("adversarial challenge session phase %q is not the challenge phase", session.Phase)
	}
	if len(session.Messages) != 0 {
		return result, errors.New("adversarial challenge rejects caller-supplied messages; the reveal packet is code-composed")
	}
	if strings.TrimSpace(session.SystemPrompt) != "" {
		return result, errors.New("adversarial challenge rejects caller-supplied system text; the challenge instruction surface is code-owned")
	}
	if err := rejectCallerControlledSessionMessages(session); err != nil {
		return result, fmt.Errorf("adversarial challenge: %w", err)
	}
	if session.PinnedCase != nil && session.PinnedCase != pinned {
		return result, errors.New("adversarial challenge session carries a different PinnedCase")
	}
	if session.Tools == nil {
		return result, errors.New("adversarial challenge requires its own read-only tool executor")
	}
	if session.Reviewer != nil && *session.Reviewer != r.Reviewer {
		return result, errors.New("adversarial challenge session reviewer configuration does not match the adversary configuration")
	}
	if !session.Model.IsZero() && (session.Model.RequestedModel != plan.ChallengeReviewer.RequestedModel || session.Model.Family != plan.ChallengeReviewer.Family) {
		return result, fmt.Errorf("adversarial challenge session model %q/%q does not match the configured reviewer %q/%q",
			session.Model.RequestedModel, session.Model.Family, plan.ChallengeReviewer.RequestedModel, plan.ChallengeReviewer.Family)
	}

	// The session identity is known before the first provider attempt. A
	// failed challenge still carries it so the caller can retain the
	// diagnostic transcript instead of discarding the only record.
	result.SessionID = session.SessionID

	route, err := buildAdversaryChallengeRoute(pinned, candidate, blind, verification, session.Tools, r.ReachabilityFacts)
	if err != nil {
		return result, err
	}
	in := session
	// The no-tool final review response and the one bounded correction turn
	// are part of this challenge phase, not separate sessions. Reserve both
	// from the protected exchange share before the first provider attempt:
	// the session cap is share-1 so the final exchange stays available for the
	// bounded correction, and exploration is capped at share-2 so the engine
	// still has one exchange for its no-tools finalization response. A share
	// that cannot hold exploration plus both responses fails closed instead of
	// running an incomplete challenge (the recorded 8/8 attempt proves the
	// loss is real, not hypothetical).
	if r.Sessions.Budget != nil {
		share := sessionPhaseCap(r.Sessions.Budget.Limits(), SessionRoleReviewer, SessionPhaseChallengeReview).exchanges
		// A caller may lower the effective share further; it may never
		// enlarge it or spend the reserved responses on exploration.
		if in.MaxExchanges > 0 && in.MaxExchanges < share {
			share = in.MaxExchanges
		}
		if in.Reservation != nil && in.Reservation.MaxExchanges > 0 && in.Reservation.MaxExchanges < share {
			share = in.Reservation.MaxExchanges
		}
		if share < challengeMinimumExchangeShare {
			// The failure is a budget denial before any provider traffic. Keep
			// the session identity and the stable step-budget class so the
			// caller records a diagnosable technical failure, never a partial
			// review.
			result.Session = SessionRun{
				SessionID:  session.SessionID,
				Role:       SessionRoleReviewer,
				Phase:      SessionPhaseChallengeReview,
				ErrorClass: ErrClassStepBudget,
			}
			return result, fmt.Errorf(
				"adversarial challenge needs %d protected exchanges (exploration, final no-tool review, bounded correction) but its protected share is %d: %w",
				challengeMinimumExchangeShare, share,
				&BudgetExhaustedError{
					Kind:    BudgetExchange,
					Role:    SessionRoleReviewer,
					Phase:   SessionPhaseChallengeReview,
					Limit:   int64(share),
					Used:    0,
					Session: session.SessionID,
				})
		}
		in.MaxExchanges = share - 1
		if in.InitialExchanges <= 0 || in.InitialExchanges > share-2 {
			in.InitialExchanges = share - 2
		}
	}
	in.Role = SessionRoleReviewer
	in.Phase = SessionPhaseChallengeReview
	in.Model = plan.ChallengeReviewer
	in.Reviewer = &r.Reviewer
	in.SystemPrompt = route.system
	in.Messages = route.messages
	in.PinnedCase = nil
	in.FinalSchemaName = AdversarialReviewSchemaVersion
	in.RepairMessage = nil
	in.FinalizationMessage = ""
	in.NudgeMessage = ""

	candidateHash := CanonicalAgentAssessmentHash(candidate)
	blindHash := blind.SealedHash
	blindDissented, dissentReasons := blindDissent(candidate, blind.Assessment)
	decode := func(content string) (any, error) {
		return decodeAdversarialReviewDraft(content)
	}
	run, err := r.Sessions.Run(ctx, in, decode)
	result.Session = run
	if err != nil {
		return result, err
	}
	validateRun := func(run SessionRun) (AdversarialReview, AdversarialReview, []string, error) {
		draft, ok := run.Final.(adversarialReviewDraft)
		if !ok {
			return AdversarialReview{}, AdversarialReview{}, nil, fmt.Errorf("adversarial challenge did not produce an adversarial-review.v1 object")
		}
		raw := draft.review(candidateHash, blindHash)
		claims := claimIndex(candidate.Claims)
		if err := validateDecisiveClaimCoverage(candidate.ProposedAction, claims, raw.ReviewedClaimIDs); err != nil {
			return raw, raw, nil, fmt.Errorf("adversarial review rejected: %w", err)
		}
		review, derivation, derr := deriveEffectiveChallengeReview(raw, candidate, blind.Assessment)
		if derr != nil {
			return raw, raw, nil, fmt.Errorf("adversarial review rejected: %w", derr)
		}
		if err := ValidateAdversarialReviewBinding(review, candidate, blind.Assessment); err != nil {
			return raw, review, derivation, fmt.Errorf("adversarial review rejected: %w", err)
		}
		if err := validateChallengeDisconfirmation(review, candidate, run); err != nil {
			return raw, review, derivation, fmt.Errorf("adversarial review rejected: %w", err)
		}
		return raw, review, derivation, nil
	}
	correct := func(base SessionRun, message string) (SessionRun, error) {
		repairIn := in
		repairMessage := llm.ChatMessage{Role: "user", Content: message}
		repairIn.Messages = append(append([]llm.ChatMessage(nil), base.Messages...), repairMessage)
		// One bounded correction turn, no tools, one response. It cannot
		// manufacture a witness or consume challenge exploration budget.
		repairIn.Tools = nil
		repairIn.MaxExchanges = 1
		repairIn.InitialExchanges = 1
		repairIn.DisableFinalization = true
		repairIn.DisableNudge = true
		repairIn.RepairMessage = nil
		// The seeded transcript was charged by the initial challenge run;
		// only the correction instruction is new source material.
		repairIn.continuationCharge = []llm.ChatMessage{repairMessage}
		repairRun, repairErr := r.Sessions.Run(ctx, repairIn, decode)
		// Preserve both the initial challenge and the correction attempt in
		// one diagnostic/accounted transcript.
		merged := mergeContinuationRun(base, repairRun)
		result.Session = merged
		return merged, repairErr
	}
	rawReview, review, derivation, err := validateRun(run)
	if err != nil {
		switch {
		case isChallengeCoverageError(err):
			missing, expected := missingDecisiveClaimIDs(candidate, rawReview.ReviewedClaimIDs)
			if len(missing) == 0 {
				return result, err
			}
			originalRaw := rawReview
			run, err = correct(run, challengeCoverageRepairMessage(missing, expected))
			if err != nil {
				return result, fmt.Errorf("adversarial review rejected after coverage correction: %w", err)
			}
			rawReview, review, derivation, err = validateRun(run)
			if err != nil {
				return result, fmt.Errorf("adversarial review rejected after coverage correction: %w", err)
			}
			if !sameReviewExceptCoverage(originalRaw, rawReview) {
				return result, errors.New("adversarial review coverage correction changed the review content")
			}
		case review.Decision == AdversarialReviewAccept && isChallengeWitnessError(err):
			rejection := err
			var repairErr error
			run, repairErr = correct(run, challengeWitnessRepairMessage(rejection, run))
			if repairErr != nil {
				return result, fmt.Errorf("adversarial review rejected: %w (witness repair failed: %v)", rejection, repairErr)
			}
			rawReview, review, derivation, err = validateRun(run)
			if err != nil {
				return result, fmt.Errorf("adversarial review rejected after witness repair: %w", err)
			}
		default:
			return result, err
		}
	}
	result = ChallengeResult{
		Review:              review,
		ReviewHash:          CanonicalAdversarialReviewHash(review),
		RawReview:           rawReview,
		RawReviewHash:       CanonicalAdversarialReviewHash(rawReview),
		ReviewDerivation:    append([]string(nil), derivation...),
		SessionID:           in.SessionID,
		Session:             run,
		BlindDissented:      blindDissented,
		BlindDissentReasons: dissentReasons,
	}
	if err := result.Validate(); err != nil {
		return result, err
	}
	return result, nil
}

// reviewPlan validates the reviewer pairing before any reviewer traffic.
func (r AdversaryRunner) reviewPlan() (ReviewPlan, error) {
	plan, err := NewReviewPlan(DecisionModeAgentAuto, r.Reviewer)
	if err != nil {
		return ReviewPlan{}, fmt.Errorf("reviewer configuration: %w", err)
	}
	return plan, nil
}

// FindingID returns the finding identity pinned into the blind case. It is a
// read-only accessor: the case content remains unexported so callers cannot
// inject arbitrary prompt text.
func (p *PinnedCase) FindingID() string {
	if p == nil {
		return ""
	}
	return p.finding.Finding.FindingID
}

// SnapshotHash returns the pinned snapshot content identity, when the case
// manifest records one. It lets the challenge reject a verification report
// about a different snapshot without exposing the manifest to prompt text.
func (p *PinnedCase) SnapshotHash() string {
	if p == nil {
		return ""
	}
	return p.manifest.ContentHash
}

// adversarialReviewDraft is the model-authored review without the two hash
// fields. Hashes are code-owned: accepting them from the model would let a
// review claim a candidate or blind assessment it never saw. The strict
// decoder rejects authority fields and unknown fields, and review() binds the
// hashes only after the session completes.
type adversarialReviewDraft struct {
	SchemaVersion           string                    `json:"schema_version"`
	ReviewedClaimIDs        []string                  `json:"reviewed_claim_ids"`
	Decision                AdversarialReviewDecision `json:"decision"`
	Verdict                 Verdict                   `json:"verdict"`
	Confidence              DecisionConfidence        `json:"confidence"`
	DisconfirmationAttempts []DisconfirmationAttempt  `json:"disconfirmation_attempts"`
	Findings                []ReviewFinding           `json:"findings,omitempty"`
	RemainingUncertainties  []string                  `json:"remaining_uncertainties,omitempty"`
	EvidenceRefs            []string                  `json:"evidence_refs,omitempty"`
}

var adversarialReviewDraftForbiddenFields = map[string]string{
	"candidate_assessment_hash": "assessment hashes are bound by code after the review session",
	"blind_assessment_hash":     "assessment hashes are bound by code after the review session",
	"candidate_hash":            "assessment hashes are bound by code after the review session",
	"blind_hash":                "assessment hashes are bound by code after the review session",
}

// UnmarshalJSON decodes the reviewer's draft strictly. Cross-artifact binding,
// coverage and disconfirmation checks run after the one session completes.
func (d *adversarialReviewDraft) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, adversarialReviewForbiddenFields); err != nil {
		return err
	}
	if err := rejectForbiddenObjectFields(data, adversarialReviewDraftForbiddenFields); err != nil {
		return err
	}
	type plain adversarialReviewDraft
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*d = adversarialReviewDraft(x)
	if d.SchemaVersion != AdversarialReviewSchemaVersion {
		return fmt.Errorf("invalid adversarial review schema_version %q", d.SchemaVersion)
	}
	return nil
}

// review stamps the code-owned hashes onto the model draft.
func (d adversarialReviewDraft) review(candidateHash, blindHash string) AdversarialReview {
	return AdversarialReview{
		SchemaVersion:           d.SchemaVersion,
		CandidateAssessmentHash: candidateHash,
		BlindAssessmentHash:     blindHash,
		ReviewedClaimIDs:        append([]string(nil), d.ReviewedClaimIDs...),
		Decision:                d.Decision,
		Verdict:                 d.Verdict,
		Confidence:              d.Confidence,
		DisconfirmationAttempts: append([]DisconfirmationAttempt(nil), d.DisconfirmationAttempts...),
		Findings:                append([]ReviewFinding(nil), d.Findings...),
		RemainingUncertainties:  append([]string(nil), d.RemainingUncertainties...),
		EvidenceRefs:            append([]string(nil), d.EvidenceRefs...),
	}
}

// decodeAdversarialReviewDraft is the session's final decoder. It validates
// JSON shape only; a semantically invalid ACCEPT is rejected after the single
// session completes, so it cannot trigger a second review sequence.
func decodeAdversarialReviewDraft(content string) (any, error) {
	var draft adversarialReviewDraft
	if err := json.Unmarshal([]byte(content), &draft); err != nil {
		return nil, err
	}
	return draft, nil
}

// blindRepairMessagePrefix is the code-owned repair-turn prefix. The default
// repair text interpolates the parse error, so the dynamic part is checked by
// prefix rather than equality.
const blindRepairMessagePrefix = "Repair exactly once: the previous response did not decode:"

// rejectCallerControlledSessionMessages closes the dynamic prompt channels a
// caller could otherwise use to append arbitrary text after the blind or
// challenge prompt. Repair, finalization and nudge instructions are
// code-owned; only the session engine may supply them.
func rejectCallerControlledSessionMessages(in SessionInput) error {
	if in.RepairMessage != nil {
		return errors.New("caller-supplied RepairMessage is not admitted; repair text is code-owned")
	}
	if in.FinalizationMessage != "" {
		return errors.New("caller-supplied FinalizationMessage is not admitted; finalization text is code-owned")
	}
	if in.NudgeMessage != "" {
		return errors.New("caller-supplied NudgeMessage is not admitted; nudge text is code-owned")
	}
	if in.NormalizeFinal != nil {
		return errors.New("caller-supplied NormalizeFinal is not admitted; value normalization is code-owned")
	}
	return nil
}

// validateBlindRunMessages proves that no caller-controlled user message
// entered the blind transcript after the pinned case. The initial pinned case
// is the only non-code-owned user text; repair, nudge and finalization user
// messages must match the bounded engine's code-owned forms.
func validateBlindRunMessages(run SessionRun, pinned *PinnedCase) error {
	if pinned == nil {
		return errors.New("blind transcript isolation requires the pinned case")
	}
	return validateBlindUserMessages(run.Messages, pinned.DataMessage())
}

// validateBlindUserMessages applies the same dynamic-message whitelist to any
// recorded blind transcript: the bound pinned case first, then only the
// engine's code-owned repair, nudge or finalization user messages.
func validateBlindUserMessages(messages []llm.ChatMessage, initial string) error {
	seenInitial := false
	for i, msg := range messages {
		if msg.Role != "user" {
			continue
		}
		if !seenInitial {
			if msg.Content != initial {
				return fmt.Errorf("blind transcript user message %d is not the shared pinned case", i)
			}
			seenInitial = true
			continue
		}
		if msg.Content == sessionDefaultNudge || msg.Content == sessionDefaultFinalization ||
			strings.HasPrefix(msg.Content, "Finalization: ") ||
			strings.HasPrefix(msg.Content, blindRepairMessagePrefix) {
			continue
		}
		return fmt.Errorf("blind transcript user message %d is not code-owned; caller text is not admitted", i)
	}
	if !seenInitial {
		return errors.New("blind transcript does not contain the shared pinned case")
	}
	return nil
}

// claimIndex builds the candidate claim map. ValidateAgentAssessment already
// guaranteed unique ids.
func claimIndex(claims []Claim) map[string]*Claim {
	out := make(map[string]*Claim, len(claims))
	for i := range claims {
		out[claims[i].ID] = &claims[i]
	}
	return out
}

// validateChallengeDisconfirmation enforces the disconfirmation bar for an
// ACCEPT: at least one attempt on a decisive claim must be backed by a real
// tool call from this challenge session or by an observation this session
// recorded. A prose statement, a candidate evidence id or an id from another
// session is not independent verification. Evidence references attached to an
// ACCEPT review must resolve in the challenge session for the same reason.
// degradeContradictoryAccept turns an ACCEPT that itself declares remaining
// uncertainty into an UNCERTAIN review. This is not acceptance: the model has
// supplied the material uncertainty that forbids ACCEPT, so the code records
// the conservative decision instead of failing the whole attempt.
// deriveEffectiveChallengeReview applies the closed set of code-owned
// normalizations to the reviewer's raw final content: an ACCEPT that retained
// remaining uncertainties or a material unresolved finding becomes UNCERTAIN,
// and an ACCEPT over a sealed blind dissent becomes UNCERTAIN. The returned
// reasons are the exact derivation the artifact/replay validation recomputes.
func deriveEffectiveChallengeReview(raw AdversarialReview, candidate, blind AgentAssessment) (AdversarialReview, []string, error) {
	out := raw
	var reasons []string
	if err := out.Validate(); err != nil {
		if !degradeContradictoryAccept(&out, err) {
			return AdversarialReview{}, nil, err
		}
		reasons = append(reasons, "code-normalized ACCEPT: "+err.Error())
	}
	blindDissented, dissentReasons := blindDissent(candidate, blind)
	if out.Decision == AdversarialReviewAccept && blindDissented {
		out.Decision = AdversarialReviewUncertain
		if len(out.RemainingUncertainties) == 0 {
			out.RemainingUncertainties = append([]string(nil), dissentReasons...)
		}
		reasons = append(reasons, "sealed blind dissent: "+strings.Join(dissentReasons, "; "))
	}
	return out, reasons, nil
}

func degradeContradictoryAccept(review *AdversarialReview, err error) bool {
	if review == nil || review.Decision != AdversarialReviewAccept || err == nil {
		return false
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "ACCEPT with remaining_uncertainties"):
		if len(review.RemainingUncertainties) == 0 {
			return false
		}
	case strings.Contains(msg, "ACCEPT with material unresolved finding"):
		if len(review.RemainingUncertainties) == 0 {
			for _, finding := range review.Findings {
				if finding.MaterialUnresolved && strings.TrimSpace(finding.Statement) != "" {
					review.RemainingUncertainties = append(review.RemainingUncertainties, finding.Statement)
				}
			}
		}
		if len(review.RemainingUncertainties) == 0 {
			review.RemainingUncertainties = []string{"the challenge review retained a material unresolved finding"}
		}
	default:
		return false
	}
	review.Decision = AdversarialReviewUncertain
	return true
}

// isChallengeCoverageError selects the one bounded coverage-correction turn:
// the review omitted decisive claim ids. Foreign ids, duplicates and every
// other structural failure remain terminal.
func isChallengeCoverageError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "adversarial review omits decisive claim ids")
}

// missingDecisiveClaimIDs returns the omitted ids and the complete decisive
// closure. The correction turn must supply exactly the expected set; code
// never adds ids on the model's behalf or accepts partial coverage.
func missingDecisiveClaimIDs(candidate AgentAssessment, reviewed []string) ([]string, []string) {
	claims := claimIndex(candidate.Claims)
	closure, err := decisiveClaimSet(candidate.ProposedAction, claims)
	if err != nil {
		return nil, nil
	}
	expected := sortedIDs(closure)
	covered := make(map[string]bool, len(reviewed))
	for _, id := range reviewed {
		covered[id] = true
	}
	var missing []string
	for _, id := range expected {
		if !covered[id] {
			missing = append(missing, id)
		}
	}
	return missing, expected
}

// sameReviewExceptCoverage requires the coverage correction to preserve the
// reviewer's substantive content exactly; only reviewed_claim_ids may change.
func sameReviewExceptCoverage(a, b AdversarialReview) bool {
	a.ReviewedClaimIDs = nil
	b.ReviewedClaimIDs = nil
	return hashCanonical(a) == hashCanonical(b)
}

func challengeCoverageRepairMessage(missing, expected []string) string {
	return "Repair exactly once: the previous adversarial-review.v1 omitted decisive claim ids " +
		strings.Join(missing, ", ") + ". The complete decisive claim closure is exactly " +
		strings.Join(expected, ", ") + ". Return one adversarial-review.v1 JSON object as message content only, " +
		"with no tools and no prose. reviewed_claim_ids must equal exactly the complete closure. " +
		"Preserve every other field exactly as in the previous review (decision, verdict, confidence, findings, " +
		"disconfirmation_attempts, evidence_refs, remaining_uncertainties). Do not add non-decisive ids."
}

// isChallengeWitnessError limits the correction turn to an ACCEPT whose
// independent witness is missing or foreign. Structural schema or coverage
// failures are never repaired into a different decision.
func isChallengeWitnessError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, marker := range []string{
		"cites a tool_call_id this challenge session did not execute",
		"cites evidence outside this challenge session",
		"requires an independent, tool-backed or challenge-observation-backed disconfirmation",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// challengeWitnessRepairMessage gives the model only its own recorded
// witnesses. It must still change the decision to UNCERTAIN if no independent
// witness exists; code never substitutes a candidate or blind id.
func challengeWitnessRepairMessage(rejection error, run SessionRun) string {
	var calls []string
	seenCall := map[string]bool{}
	for _, msg := range run.Messages {
		if msg.Role != "tool" || strings.TrimSpace(msg.ToolCallID) == "" || seenCall[msg.ToolCallID] {
			continue
		}
		seenCall[msg.ToolCallID] = true
		calls = append(calls, msg.ToolCallID)
	}
	var observations []string
	for _, key := range run.Observations.Keys() {
		if key.ObservationID != "" {
			observations = append(observations, "obs:"+key.ObservationID)
		}
	}
	available := "none"
	if len(calls) > 0 || len(observations) > 0 {
		parts := make([]string, 0, 2)
		if len(calls) > 0 {
			parts = append(parts, "tool_call_ids: "+strings.Join(calls, ", "))
		}
		if len(observations) > 0 {
			parts = append(parts, "observation refs: "+strings.Join(observations, ", "))
		}
		available = strings.Join(parts, "; ")
	}
	return "Repair exactly once: the previous adversarial-review.v1 was rejected because " + rejection.Error() +
		". Your own successful witnesses in this challenge session are " + available +
		". Use only those ids. This correction turn has no tools: do not ACCEPT unless one of the listed witnesses backs the decisive claim. " +
		"If no listed witness backs ACCEPT, you MUST return decision UNCERTAIN and preserve the uncertainty. " +
		"Return one complete adversarial-review.v1 JSON object as message content only."
}

func validateChallengeDisconfirmation(review AdversarialReview, candidate AgentAssessment, run SessionRun) error {
	if review.Decision != AdversarialReviewAccept {
		return nil
	}
	if review.Confidence.Level != DecisionConfidenceHigh {
		return fmt.Errorf("ACCEPT requires HIGH confidence, got %s", review.Confidence.Level)
	}
	claims := claimIndex(candidate.Claims)
	closure, err := decisiveClaimSet(candidate.ProposedAction, claims)
	if err != nil {
		return err
	}
	for _, attempt := range review.DisconfirmationAttempts {
		if attempt.Outcome != DisconfirmationNoCounterexample {
			return fmt.Errorf("ACCEPT cannot ignore unresolved disconfirmation outcome %s for claim %q; return DISAGREE or UNCERTAIN", attempt.Outcome, attempt.ClaimID)
		}
	}
	meaningful := false
	for _, attempt := range review.DisconfirmationAttempts {
		if !closure[attempt.ClaimID] {
			continue
		}
		if attempt.ToolCallID != "" {
			obs, ok := toolCallObservation(run, attempt.ToolCallID)
			if !ok || obs.Status != ToolStatusOK {
				return fmt.Errorf("ACCEPT attempt for claim %q cites a tool_call_id this challenge session did not execute as a successful observation; disconfirmation must be independent and actual", attempt.ClaimID)
			}
			meaningful = true
		}
		if len(attempt.EvidenceRefs) > 0 {
			if !observationRefsAllResolve(run, attempt.EvidenceRefs) {
				return fmt.Errorf("ACCEPT attempt for claim %q cites evidence outside this challenge session; disconfirmation must be independent", attempt.ClaimID)
			}
			meaningful = true
		}
	}
	if !meaningful {
		return errors.New("ACCEPT requires an independent, tool-backed or challenge-observation-backed disconfirmation of a decisive claim")
	}
	if len(review.EvidenceRefs) > 0 && !observationRefsAllResolve(run, review.EvidenceRefs) {
		return errors.New("ACCEPT review evidence_refs must name observations this challenge session recorded")
	}
	for _, finding := range review.Findings {
		if len(finding.EvidenceRefs) > 0 && !observationRefsAllResolve(run, finding.EvidenceRefs) {
			return fmt.Errorf("ACCEPT finding %q cites evidence outside this challenge session", finding.ID)
		}
	}
	return nil
}

// toolCallObservation returns the recorded tool result for one provider call
// id. A malformed or absent result is not evidence; the caller also requires a
// successful status before treating the call as inspection.
func toolCallObservation(run SessionRun, callID string) (ToolObservation, bool) {
	if strings.TrimSpace(callID) == "" {
		return ToolObservation{}, false
	}
	for _, msg := range run.Messages {
		if msg.Role != "tool" || msg.ToolCallID != callID {
			continue
		}
		var obs ToolObservation
		if err := json.Unmarshal([]byte(msg.Content), &obs); err != nil {
			return ToolObservation{}, false
		}
		return obs, true
	}
	return ToolObservation{}, false
}

// observationRefID strips the canonical role-local prefixes. A bare id is also
// accepted because the session transcript prints observation ids verbatim.
func observationRefID(ref string) string {
	ref = strings.TrimSpace(ref)
	for _, prefix := range []string{"obs:", "det:"} {
		if strings.HasPrefix(ref, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(ref, prefix))
		}
	}
	return ref
}

// observationRefUsable resolves one role-local reference and requires a
// successful observation. A candidate evidence id, another session's id or an
// ERROR/UNSUPPORTED observation is not independent evidence.
func observationRefUsable(run SessionRun, ref string) bool {
	id := observationRefID(ref)
	if id == "" {
		return false
	}
	obs, ok := run.Observations.Resolve(id)
	return ok && obs.Status == ToolStatusOK
}

// observationRefsAllResolve requires every provided reference to be usable in
// this challenge session. An empty list is vacuously true; callers guard the
// fields where an empty list is not meaningful.
func observationRefsAllResolve(run SessionRun, refs []string) bool {
	for _, ref := range refs {
		if !observationRefUsable(run, ref) {
			return false
		}
	}
	return true
}

// mergeContinuationRun folds a bounded correction turn into the run it
// continues. Messages and the final response belong to the correction turn
// (they already contain the seeded transcript); accounting and provider
// provenance are summed so the correction cannot erase the initial
// challenge's actual attempts. The prompt surface stays the initial one: a
// continuation is not a new challenge prompt.
func mergeContinuationRun(first, continuation SessionRun) SessionRun {
	if continuation.SessionID == "" || len(continuation.Messages) == 0 {
		return first
	}
	out := continuation
	out.Steps = first.Steps + continuation.Steps
	out.ProviderAttempts = first.ProviderAttempts + continuation.ProviderAttempts
	out.ToolCalls = first.ToolCalls + continuation.ToolCalls
	out.SourceBytes = first.SourceBytes + continuation.SourceBytes
	out.PromptInput = first.PromptInput
	out.SystemPrompt = first.SystemPrompt
	out.PromptHash = first.PromptHash
	out.PinnedCaseHash = first.PinnedCaseHash
	out.Provenance = mergeSessionProvenance(first.Provenance, continuation.Provenance)
	if out.ErrorClass == "" {
		out.ErrorClass = first.ErrorClass
	}
	return out
}

// mergeSessionProvenance combines the provider attempt histories of a
// continued session. It keeps every exchange and fingerprint from both
// turns; usage totals stay available only when both halves reported usage.
func mergeSessionProvenance(first, second SessionProvenance) SessionProvenance {
	out := second
	out.Attempts = first.Attempts + second.Attempts
	out.Exchanges = append(append([]llm.ChatExchange(nil), first.Exchanges...), second.Exchanges...)
	out.RequestedModels = mergeStringSets(first.RequestedModels, second.RequestedModels)
	out.ReturnedModels = mergeStringSets(first.ReturnedModels, second.ReturnedModels)
	out.ProviderFingerprints = mergeStringSets(first.ProviderFingerprints, second.ProviderFingerprints)
	if out.RequestedModel == "" {
		out.RequestedModel = first.RequestedModel
	}
	if out.DeclaredFamily == "" {
		out.DeclaredFamily = first.DeclaredFamily
	}
	if out.ReturnedModel == "" {
		out.ReturnedModel = first.ReturnedModel
	}
	out.UsageAvailable = first.UsageAvailable && second.UsageAvailable
	if out.UsageAvailable {
		out.PromptTokens = sumTokenPointers(first.PromptTokens, second.PromptTokens)
		out.CompletionTokens = sumTokenPointers(first.CompletionTokens, second.CompletionTokens)
		out.TotalTokens = sumTokenPointers(first.TotalTokens, second.TotalTokens)
	} else {
		out.PromptTokens, out.CompletionTokens, out.TotalTokens = nil, nil, nil
	}
	return out
}

func mergeStringSets(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]bool, len(a)+len(b))
	for _, set := range [][]string{a, b} {
		for _, value := range set {
			if value == "" || seen[value] {
				continue
			}
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func sumTokenPointers(a, b *int64) *int64 {
	if a == nil || b == nil {
		return nil
	}
	sum := *a + *b
	return &sum
}

// blindDissent identifies material blind disagreement that a review prose
// verdict must not silently absorb. A differing verdict or an unresolved
// negative remainder is preserved even when the review's final verdict agrees.
func blindDissent(candidate, blind AgentAssessment) (bool, []string) {
	var reasons []string
	if blind.Verdict != candidate.Verdict {
		reasons = append(reasons, fmt.Sprintf("blind verdict %s differs from candidate verdict %s", blind.Verdict, candidate.Verdict))
	}
	if blind.NegativeArgument != nil && len(blind.NegativeArgument.UnresolvedRemainder) > 0 {
		reasons = append(reasons, "blind negative argument retains an unresolved remainder")
	}
	if len(blind.Confidence.MaterialUncertainties) > 0 {
		reasons = append(reasons, "blind assessment retains material uncertainties: "+strings.Join(blind.Confidence.MaterialUncertainties, "; "))
	}
	claims := claimIndex(blind.Claims)
	if closure, err := decisiveClaimSet(blind.ProposedAction, claims); err == nil {
		var unresolved []string
		for _, id := range sortedIDs(closure) {
			claim := claims[id]
			if claim.Basis == PremiseUnresolved || claim.Basis == PremiseConflicting {
				unresolved = append(unresolved, id)
			}
		}
		if len(unresolved) > 0 {
			reasons = append(reasons, "blind decisive claims remain "+strings.Join(unresolved, ", "))
		}
	}
	return len(reasons) > 0, reasons
}

func rawReviewIsZero(r AdversarialReview) bool {
	return r.SchemaVersion == "" && r.Decision == "" && r.Verdict == "" &&
		len(r.ReviewedClaimIDs) == 0 && len(r.DisconfirmationAttempts) == 0 &&
		len(r.Findings) == 0 && len(r.RemainingUncertainties) == 0
}
