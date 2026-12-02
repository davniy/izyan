package triage

// This file persists the LLM-first multi-agent provenance package. One
// automatic run produces a role/session manifest that binds the exact
// prompts, provider exchanges, transcripts, assessments, role-local
// observation namespaces, sealed blind output, reveal packet, adversarial
// review, deterministic verification report and final resolution.
//
// The write order is part of the contract:
//
//  1. the blind phase calls ArchiveBlind, which writes the sealed blind
//     assessment and its role-local observations before any challenge/reveal;
//  2. final publication writes the investigator assessment and observations;
//  3. the verification report, then the reveal packet bound to the sealed
//     blind hash and deterministic report;
//  4. the adversarial review and challenge observations;
//  5. the final resolution;
//  6. transcripts and the manifest, after every referenced artifact exists;
//  7. decision.json last, so publication never precedes provenance.
//
// Every file uses the existing temp-file + rename convention. Blind output is
// never visible to the investigator role; the manifest carries role-local
// session ownership so replay resolves observation references only inside the
// session that recorded them.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/llm"
	productbaffected "github.com/davniy/izyan/internal/productb/affected"
)

const (
	// AgentManifestSchemaVersion is the role/session provenance manifest.
	AgentManifestSchemaVersion = "agent-manifest.v1"
	// AgentTranscriptsSchemaVersion stores the exact role/phase transcripts.
	AgentTranscriptsSchemaVersion = "agent-transcripts.v1"
	// AgentRoleAssessmentSchemaVersion binds one role assessment to its
	// session, prompt and canonical content hash.
	AgentRoleAssessmentSchemaVersion = "agent-role-assessment.v1"
	// AgentSealedBlindSchemaVersion is the blind reviewer's sealed output.
	// It is written before the reveal packet exists.
	AgentSealedBlindSchemaVersion = "agent-sealed-blind.v1"
	// AgentRevealPacketSchemaVersion binds the exact candidate, sealed blind
	// assessment and verification report revealed to the challenge reviewer.
	AgentRevealPacketSchemaVersion = "agent-reveal.v1"
)

const (
	AgentManifestFileName        = "agent-manifest.json"
	AgentTranscriptsFileName     = "agent-transcripts.json"
	AgentInvestigatorFileName    = "agent-investigator-assessment.json"
	AgentBlindAssessmentFileName = "agent-blind-assessment.json"
	AgentRevealFileName          = "agent-reveal-packet.json"
	AgentReviewFileName          = "agent-adversarial-review.json"
	// AgentReviewRawFileName preserves the reviewer's decoded final content
	// before any code-owned normalization. It is distinct from the effective
	// review that the resolution gate consumes.
	AgentReviewRawFileName = "agent-adversarial-review-raw.json"
	// AgentChallengeFailedFileName retains a challenge transcript that never
	// produced a valid review. It is a diagnostic sibling, never an accepted
	// review or a manifest artifact.
	AgentChallengeFailedFileName = "agent-challenge-transcripts-failed.json"
	// AgentBlindFailedFileName retains a blind-review transcript that never
	// produced a sealed assessment. It is a diagnostic sibling, never a
	// sealed blind artifact, an accepted review or a manifest reference.
	AgentBlindFailedFileName  = "agent-blind-transcripts-failed.json"
	AgentVerificationFileName = "agent-verification-report.json"
	// AgentPreliminaryVerificationFileName is the report revealed to the
	// challenge reviewer. The final resolution binds the aggregated report,
	// so both identities must be retained and replay must re-derive the
	// aggregation from the challenge observations.
	AgentPreliminaryVerificationFileName = "agent-verification-preliminary.json"
	// AgentRecommendationFileName is the recommendation-only artifact. It
	// is published before decision.json and is rendered first in the report.
	AgentRecommendationFileName   = "recommendation.json"
	AgentResolutionFileName       = "agent-final-resolution.json"
	AgentInvestigatorObsFileName  = "agent-observations-investigator.json"
	AgentBlindReviewerObsFileName = "agent-observations-blind-reviewer.json"
	AgentChallengeRevObsFileName  = "agent-observations-challenge-reviewer.json"
	// AgentAcquisitionFileName is the manifest-bound evidence-acquisition.v2
	// record; the decision package carries the same record.
	AgentAcquisitionFileName = "agent-acquisition.json"
	// AgentAcquisitionObsFileName is the selected witness archive for the
	// bounded acquisition phase. It is never merged into a model role's
	// observation archive.
	AgentAcquisitionObsFileName = "agent-observations-acquisition.json"
)

// AgentArtifactRef is one file reference inside the manifest. Path is
// run-directory relative; SHA256 names the exact file bytes so replay never
// re-encodes a recorded artifact to compare it.
type AgentArtifactRef struct {
	Path          string `json:"path"`
	SchemaVersion string `json:"schema_version"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size,omitempty"`
}

// Validate checks that the reference names a contained relative path with a
// pinned digest.
func (r AgentArtifactRef) Validate() error {
	path := strings.TrimSpace(r.Path)
	if path == "" {
		return errors.New("agent artifact path is required")
	}
	if filepath.IsAbs(path) || strings.HasPrefix(path, "/") {
		return fmt.Errorf("agent artifact path %q is absolute", r.Path)
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("agent artifact path %q escapes the run directory", r.Path)
	}
	if clean == "." || clean != filepath.ToSlash(path) {
		return fmt.Errorf("agent artifact path %q is not a canonical relative path", r.Path)
	}
	if strings.TrimSpace(r.SHA256) == "" {
		return fmt.Errorf("agent artifact %q has no sha256", r.Path)
	}
	if strings.TrimSpace(r.SchemaVersion) == "" {
		return fmt.Errorf("agent artifact %q has no schema_version", r.Path)
	}
	return nil
}

// AgentObservationKey is the unambiguous, role-local observation identity:
// the observation id alone is never a key, because two sessions may
// legitimately record equal-looking ids.
type AgentObservationKey struct {
	SessionID     string `json:"session_id"`
	ObservationID string `json:"observation_id"`
	DataSHA256    string `json:"data_sha256,omitempty"`
}

// AgentRoleManifest binds one role/phase session to its prompts, model
// identity, transcript, assessment (when it owns one) and its own observation
// archive. The archive is session-scoped; observations are never merged or
// rehomed across roles.
type AgentRoleManifest struct {
	SessionID        string                `json:"session_id"`
	Role             SessionRole           `json:"role"`
	Phase            SessionPhase          `json:"phase"`
	ObservationRunID string                `json:"observation_run_id,omitempty"`
	Model            SessionProvenance     `json:"model"`
	PromptHash       string                `json:"prompt_hash"`
	PromptInputHash  string                `json:"prompt_input_hash"`
	TranscriptHash   string                `json:"transcript_hash"`
	ResponseHash     string                `json:"response_hash"`
	FinalHash        string                `json:"final_hash"`
	AssessmentHash   string                `json:"assessment_hash,omitempty"`
	Assessment       *AgentArtifactRef     `json:"assessment,omitempty"`
	ReviewHash       string                `json:"review_hash,omitempty"`
	RawReviewHash    string                `json:"raw_review_hash,omitempty"`
	ReviewDerivation []string              `json:"review_derivation,omitempty"`
	Observations     AgentArtifactRef      `json:"observations"`
	ObservationKeys  []AgentObservationKey `json:"observation_keys,omitempty"`
}

// AgentResolutionState is the recorded runtime input to the pure resolution
// gate. It is provenance state, not a second authority: replay reuses the
// recorded policy flags and re-derives the decision itself.
type AgentResolutionState struct {
	ArtifactsPersisted     bool     `json:"artifacts_persisted"`
	EvidenceIntegrityValid bool     `json:"evidence_integrity_valid"`
	ReviewerConfigured     bool     `json:"reviewer_configured"`
	ClosureCapReached      bool     `json:"closure_cap_reached,omitempty"`
	UnresolvedPremises     []string `json:"unresolved_premises,omitempty"`
	InputUnavailableReason string   `json:"input_unavailable_reason,omitempty"`
	TechnicalFailureReason string   `json:"technical_failure_reason,omitempty"`
}

// AgentManifest is the role/session provenance manifest. It binds the exact
// case identity, the runtime resolution state and every referenced artifact
// by file digest. It never expands the decision's authority.
type AgentManifest struct {
	SchemaVersion               string               `json:"schema_version"`
	RunID                       string               `json:"run_id"`
	FindingID                   string               `json:"finding_id"`
	DecisionMode                DecisionMode         `json:"decision_mode"`
	SnapshotHash                string               `json:"snapshot_hash"`
	SnapshotDocumentHash        string               `json:"snapshot_document_hash"`
	InputHash                   string               `json:"input_hash"`
	InvestigationProjectionHash string               `json:"investigation_projection_hash,omitempty"`
	Stage0DocumentHash          string               `json:"stage0_document_hash,omitempty"`
	Scope                       DecisionScope        `json:"scope"`
	BuildContext                string               `json:"build_context,omitempty"`
	BuildContextHash            string               `json:"build_context_hash,omitempty"`
	Reviewer                    ReviewerConfig       `json:"reviewer"`
	State                       AgentResolutionState `json:"resolution_state"`

	Investigator *AgentRoleManifest `json:"investigator,omitempty"`
	Blind        *AgentRoleManifest `json:"blind_reviewer,omitempty"`
	Challenge    *AgentRoleManifest `json:"challenge_reviewer,omitempty"`

	Reveal                  *AgentArtifactRef `json:"reveal,omitempty"`
	Review                  *AgentArtifactRef `json:"adversarial_review,omitempty"`
	RawReview               *AgentArtifactRef `json:"raw_adversarial_review,omitempty"`
	RawReviewHash           string            `json:"raw_adversarial_review_hash,omitempty"`
	ReviewDerivation        []string          `json:"review_derivation,omitempty"`
	Verification            *AgentArtifactRef `json:"verification_report,omitempty"`
	PreliminaryVerification *AgentArtifactRef `json:"preliminary_verification_report,omitempty"`
	Resolution              *AgentArtifactRef `json:"final_resolution,omitempty"`
	FormalRun               *AgentArtifactRef `json:"formal_run,omitempty"`
	FormalProof             *AgentArtifactRef `json:"formal_proof,omitempty"`
	FormalVerification      *AgentArtifactRef `json:"formal_verification,omitempty"`
	Recommendation          *AgentArtifactRef `json:"recommendation,omitempty"`
	// Acquisition binds the decision-package.v7 bounded probe record and its
	// selected witness archive. Both are absent on historical v5/v6 packages
	// and on already-recorded v7/v1 runs.
	Acquisition                       *AgentArtifactRef `json:"acquisition,omitempty"`
	AcquisitionObservations           *AgentArtifactRef `json:"acquisition_observations,omitempty"`
	AcquisitionHash                   string            `json:"acquisition_hash,omitempty"`
	AcquisitionArchiveHash            string            `json:"acquisition_archive_hash,omitempty"`
	AdversarialReviewHash             string            `json:"adversarial_review_hash,omitempty"`
	VerificationReportHash            string            `json:"verification_report_hash,omitempty"`
	PreliminaryVerificationReportHash string            `json:"preliminary_verification_report_hash,omitempty"`
	FinalResolutionHash               string            `json:"final_resolution_hash,omitempty"`
	RecommendationHash                string            `json:"recommendation_hash,omitempty"`

	// Artifacts is the complete referenced-file index, sorted by path.
	Artifacts []AgentArtifactRef `json:"artifacts"`
	Hash      string             `json:"hash"`
}

// CanonicalAgentManifestHash excludes the stored hash field so a tampered
// manifest cannot keep a valid identity.
func CanonicalAgentManifestHash(m AgentManifest) string {
	m.Hash = ""
	return hashCanonical(m)
}

// Validate checks the manifest's identity, role/session separation and its
// internal ownership bindings. Artifact existence and content are checked by
// the artifact verifier, which also has the run directory.
func (m AgentManifest) Validate() error {
	if m.SchemaVersion != AgentManifestSchemaVersion {
		return fmt.Errorf("invalid agent manifest schema_version %q", m.SchemaVersion)
	}
	if strings.TrimSpace(m.RunID) == "" || strings.TrimSpace(m.FindingID) == "" {
		return errors.New("agent manifest run_id and finding_id are required")
	}
	if !m.DecisionMode.Valid() {
		return fmt.Errorf("invalid agent manifest decision_mode %q", m.DecisionMode)
	}
	if strings.TrimSpace(m.Hash) == "" {
		return errors.New("agent manifest hash is required")
	}
	if strings.TrimSpace(m.SnapshotDocumentHash) == "" {
		return errors.New("agent manifest snapshot_document_hash is required")
	}
	if m.Hash != CanonicalAgentManifestHash(m) {
		return errors.New("agent manifest hash does not match its content")
	}
	if err := validateStringList("agent manifest unresolved_premises", m.State.UnresolvedPremises, false); err != nil {
		return err
	}
	if m.State.InputUnavailableReason != "" && m.State.TechnicalFailureReason != "" {
		return errors.New("agent manifest cannot record both input-unavailable and technical-failure reasons")
	}
	if m.State.ReviewerConfigured {
		if err := m.Reviewer.ValidateForMode(m.DecisionMode); err != nil {
			return fmt.Errorf("agent manifest reviewer: %w", err)
		}
	}
	if (m.Acquisition == nil) != (m.AcquisitionHash == "") {
		return errors.New("agent manifest acquisition record and hash must be present together")
	}
	if m.Acquisition != nil {
		if err := m.Acquisition.Validate(); err != nil {
			return fmt.Errorf("agent manifest acquisition: %w", err)
		}
	}
	if (m.AcquisitionObservations == nil) != (m.AcquisitionArchiveHash == "") {
		return errors.New("agent manifest acquisition archive and hash must be present together")
	}
	if m.AcquisitionObservations != nil {
		if err := m.AcquisitionObservations.Validate(); err != nil {
			return fmt.Errorf("agent manifest acquisition observations: %w", err)
		}
		if m.Acquisition == nil {
			return errors.New("agent manifest acquisition archive requires the acquisition record")
		}
	}
	seenSessions := map[string]string{}
	checkRole := func(name string, role *AgentRoleManifest) error {
		if role == nil {
			return nil
		}
		if strings.TrimSpace(role.SessionID) == "" {
			return fmt.Errorf("%s session_id is required", name)
		}
		if !validSessionRolePhase(role.Role, role.Phase) {
			return fmt.Errorf("%s invalid role/phase %s/%s", name, role.Role, role.Phase)
		}
		if role.Model.SessionID != role.SessionID || role.Model.Role != role.Role || role.Model.Phase != role.Phase {
			return fmt.Errorf("%s model provenance is not bound to the recorded session", name)
		}
		if strings.TrimSpace(role.Model.RequestedModel) == "" || strings.TrimSpace(role.Model.DeclaredFamily) == "" {
			return fmt.Errorf("%s model identity/family is missing", name)
		}
		if strings.TrimSpace(role.PromptHash) == "" || strings.TrimSpace(role.PromptInputHash) == "" ||
			strings.TrimSpace(role.TranscriptHash) == "" || strings.TrimSpace(role.FinalHash) == "" {
			return fmt.Errorf("%s prompt/transcript/final hashes are required", name)
		}
		if err := role.Observations.Validate(); err != nil {
			return fmt.Errorf("%s observations: %w", name, err)
		}
		if role.Assessment != nil {
			if err := role.Assessment.Validate(); err != nil {
				return fmt.Errorf("%s assessment: %w", name, err)
			}
			if strings.TrimSpace(role.AssessmentHash) == "" {
				return fmt.Errorf("%s assessment_hash is required beside its artifact", name)
			}
		}
		keys := map[string]bool{}
		for _, key := range role.ObservationKeys {
			if key.SessionID != role.SessionID || strings.TrimSpace(key.ObservationID) == "" {
				return fmt.Errorf("%s observation key %s/%s is not session-local", name, key.SessionID, key.ObservationID)
			}
			uk := key.SessionID + "\x00" + key.ObservationID
			if keys[uk] {
				return fmt.Errorf("%s repeats observation key %q", name, key.ObservationID)
			}
			keys[uk] = true
		}
		if previous, ok := seenSessions[role.SessionID]; ok {
			return fmt.Errorf("%s session %q is already owned by %s", name, role.SessionID, previous)
		}
		seenSessions[role.SessionID] = name
		return nil
	}
	if err := checkRole("investigator", m.Investigator); err != nil {
		return err
	}
	if err := checkRole("blind reviewer", m.Blind); err != nil {
		return err
	}
	if err := checkRole("challenge reviewer", m.Challenge); err != nil {
		return err
	}
	if m.Blind != nil && m.Blind.Role != SessionRoleReviewer {
		return errors.New("blind reviewer must use the reviewer role")
	}
	if m.Blind != nil && m.Blind.Phase != SessionPhaseBlindReview {
		return errors.New("blind reviewer must use the blind-review phase")
	}
	if m.Challenge != nil && m.Challenge.Role != SessionRoleReviewer {
		return errors.New("challenge reviewer must use the reviewer role")
	}
	if m.Challenge != nil && m.Challenge.Phase != SessionPhaseChallengeReview {
		return errors.New("challenge reviewer must use the challenge-review phase")
	}
	if m.Investigator != nil && m.Investigator.Role != SessionRoleInvestigator {
		return errors.New("investigator must use the investigator role")
	}
	if m.Blind != nil && m.Challenge != nil && m.Blind.SessionID == m.Challenge.SessionID {
		return errors.New("blind and challenge phases must use distinct sessions")
	}
	if m.Challenge != nil && (m.Investigator == nil || m.Blind == nil) {
		return errors.New("challenge reviewer requires investigator and sealed blind artifacts")
	}
	if m.Review != nil && m.Challenge == nil {
		return errors.New("adversarial review artifact exists without a challenge reviewer")
	}
	if m.RawReviewHash == "" {
		if m.RawReview != nil {
			return errors.New("agent manifest carries a raw review artifact without a raw review hash")
		}
	} else {
		if m.RawReview == nil {
			return errors.New("agent manifest carries a raw review hash without a raw review artifact")
		}
		if m.Challenge == nil || m.Challenge.RawReviewHash != m.RawReviewHash {
			return errors.New("agent manifest raw review hash is not bound to the challenge role")
		}
	}
	if m.Reveal != nil && (m.Investigator == nil || m.Blind == nil || m.Challenge == nil || m.Verification == nil) {
		return errors.New("reveal packet requires investigator, blind, challenge and verification artifacts")
	}
	if m.Resolution == nil {
		return errors.New("final resolution artifact is required")
	}
	if m.FormalRun != nil {
		return validateFormalManifest(m)
	}
	if m.FormalProof != nil || m.FormalVerification != nil {
		return errors.New("formal evidence requires a formal run artifact")
	}
	if (m.Recommendation == nil) != (m.RecommendationHash == "") {
		return errors.New("recommendation artifact and hash must be recorded together")
	}
	if m.State.ReviewerConfigured && m.Blind != nil {
		if !strings.EqualFold(m.Blind.Model.RequestedModel, m.Reviewer.ReviewerModel) ||
			!strings.EqualFold(m.Blind.Model.DeclaredFamily, m.Reviewer.ReviewerFamily) {
			return errors.New("blind reviewer model/family does not match the recorded reviewer configuration")
		}
	}
	if m.State.ReviewerConfigured && m.Investigator != nil {
		if !strings.EqualFold(m.Investigator.Model.RequestedModel, m.Reviewer.InvestigatorModel) ||
			!strings.EqualFold(m.Investigator.Model.DeclaredFamily, m.Reviewer.InvestigatorFamily) {
			return errors.New("investigator model/family does not match the recorded reviewer configuration")
		}
	}
	if m.State.ReviewerConfigured && m.Challenge != nil {
		if !strings.EqualFold(m.Challenge.Model.RequestedModel, m.Reviewer.ReviewerModel) ||
			!strings.EqualFold(m.Challenge.Model.DeclaredFamily, m.Reviewer.ReviewerFamily) {
			return errors.New("challenge reviewer model/family does not match the recorded reviewer configuration")
		}
	}
	paths := map[string]bool{}
	for _, ref := range m.Artifacts {
		if err := ref.Validate(); err != nil {
			return err
		}
		if paths[ref.Path] {
			return fmt.Errorf("agent manifest repeats artifact path %q", ref.Path)
		}
		paths[ref.Path] = true
	}
	for name, ref := range map[string]*AgentArtifactRef{
		"reveal": m.Reveal, "adversarial_review": m.Review,
		"verification_report": m.Verification, "preliminary_verification_report": m.PreliminaryVerification,
		"final_resolution": m.Resolution, "recommendation": m.Recommendation,
	} {
		if ref == nil {
			continue
		}
		if err := ref.Validate(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !paths[ref.Path] {
			return fmt.Errorf("%s artifact %q is not in the artifact index", name, ref.Path)
		}
	}
	for _, role := range []*AgentRoleManifest{m.Investigator, m.Blind, m.Challenge} {
		if role == nil {
			continue
		}
		if !paths[role.Observations.Path] {
			return fmt.Errorf("role %s observation archive %q is not in the artifact index", role.SessionID, role.Observations.Path)
		}
		if role.Assessment != nil && !paths[role.Assessment.Path] {
			return fmt.Errorf("role %s assessment %q is not in the artifact index", role.SessionID, role.Assessment.Path)
		}
	}
	return nil
}

// AgentTranscript is the exact, replayable record of one bounded session.
type AgentTranscript struct {
	SessionID        string            `json:"session_id"`
	Role             SessionRole       `json:"role"`
	Phase            SessionPhase      `json:"phase"`
	SystemPrompt     string            `json:"system_prompt"`
	PromptInput      PromptInput       `json:"prompt_input"`
	Messages         []llm.ChatMessage `json:"messages"`
	FinalContent     string            `json:"final_content"`
	PromptHash       string            `json:"prompt_hash"`
	ResponseHash     string            `json:"response_hash"`
	FinalHash        string            `json:"final_hash"`
	TranscriptHash   string            `json:"transcript_hash"`
	PinnedCaseHash   string            `json:"pinned_case_hash,omitempty"`
	Steps            int               `json:"steps,omitempty"`
	ProviderAttempts int               `json:"provider_attempts,omitempty"`
	ToolCalls        int               `json:"tool_calls,omitempty"`
	SourceBytes      int64             `json:"source_bytes,omitempty"`
	ErrorClass       string            `json:"error_class,omitempty"`
	Provenance       SessionProvenance `json:"provenance"`
}

// AgentTranscriptsDocument is agent-transcripts.json.
type AgentTranscriptsDocument struct {
	SchemaVersion string            `json:"schema_version"`
	Sessions      []AgentTranscript `json:"sessions"`
	Hash          string            `json:"hash"`
}

// CanonicalAgentTranscriptsHash excludes the stored document hash.
func CanonicalAgentTranscriptsHash(d AgentTranscriptsDocument) string {
	d.Hash = ""
	return hashCanonical(d)
}

// Validate checks the transcript document's schema and content hash.
func (d AgentTranscriptsDocument) Validate() error {
	if d.SchemaVersion != AgentTranscriptsSchemaVersion {
		return fmt.Errorf("invalid agent transcripts schema_version %q", d.SchemaVersion)
	}
	if strings.TrimSpace(d.Hash) == "" {
		return errors.New("agent transcripts hash is required")
	}
	if d.Hash != CanonicalAgentTranscriptsHash(d) {
		return errors.New("agent transcripts hash does not match their content")
	}
	seen := map[string]bool{}
	for _, s := range d.Sessions {
		if strings.TrimSpace(s.SessionID) == "" {
			return errors.New("agent transcript session_id is required")
		}
		if seen[s.SessionID] {
			return fmt.Errorf("agent transcript repeats session %q", s.SessionID)
		}
		seen[s.SessionID] = true
		if !validSessionRolePhase(s.Role, s.Phase) {
			return fmt.Errorf("agent transcript %q has invalid role/phase %s/%s", s.SessionID, s.Role, s.Phase)
		}
		if s.SystemPrompt != s.PromptInput.System {
			return fmt.Errorf("agent transcript %q system prompt does not match prompt-input", s.SessionID)
		}
		if s.PromptInput.SchemaVersion != PromptInputSchemaVersion {
			return fmt.Errorf("agent transcript %q prompt-input schema %q is not %s", s.SessionID, s.PromptInput.SchemaVersion, PromptInputSchemaVersion)
		}
		if err := s.PromptInput.Validate(); err != nil {
			return fmt.Errorf("agent transcript %q prompt-input: %w", s.SessionID, err)
		}
		wantPrompt := PromptHash(s.PromptInput.System, s.PromptInput.Messages)
		if s.PromptHash != wantPrompt || s.PromptInput.PromptHash != wantPrompt {
			return fmt.Errorf("agent transcript %q prompt hash does not reproduce", s.SessionID)
		}
		wantFinal := ContentHash(s.FinalContent)
		if s.FinalHash != wantFinal || (s.ResponseHash != "" && s.ResponseHash != wantFinal) {
			return fmt.Errorf("agent transcript %q final/response hash does not reproduce", s.SessionID)
		}
		messageBytes, err := json.Marshal(s.Messages)
		if err != nil {
			return fmt.Errorf("agent transcript %q messages: %w", s.SessionID, err)
		}
		if s.TranscriptHash != hashBytes(messageBytes) {
			return fmt.Errorf("agent transcript %q transcript hash does not reproduce", s.SessionID)
		}
		if len(s.Messages) < len(s.PromptInput.Messages) {
			return fmt.Errorf("agent transcript %q is shorter than its initial prompt", s.SessionID)
		}
		for i := range s.PromptInput.Messages {
			if hashCanonical(s.Messages[i]) != hashCanonical(s.PromptInput.Messages[i]) {
				return fmt.Errorf("agent transcript %q initial message %d drifts from prompt-input", s.SessionID, i)
			}
		}
		if s.Provenance.SessionID != s.SessionID || s.Provenance.Role != s.Role || s.Provenance.Phase != s.Phase {
			return fmt.Errorf("agent transcript %q model provenance is not bound to its session", s.SessionID)
		}
		if strings.TrimSpace(s.Provenance.RequestedModel) == "" || strings.TrimSpace(s.Provenance.DeclaredFamily) == "" {
			return fmt.Errorf("agent transcript %q model identity/family is missing", s.SessionID)
		}
		for i, exchange := range s.Provenance.Exchanges {
			if exchange.RequestedModel != "" && !strings.EqualFold(exchange.RequestedModel, s.Provenance.RequestedModel) {
				return fmt.Errorf("agent transcript %q exchange %d requests model %q, not the recorded %q", s.SessionID, i, exchange.RequestedModel, s.Provenance.RequestedModel)
			}
			if exchange.ReturnedModel != "" && !strings.EqualFold(exchange.ReturnedModel, s.Provenance.RequestedModel) {
				return fmt.Errorf("agent transcript %q exchange %d returned model %q, not the bound %q", s.SessionID, i, exchange.ReturnedModel, s.Provenance.RequestedModel)
			}
		}
	}
	return nil
}

// AgentRoleAssessmentDocument binds one model-owned assessment to its
// role/session and canonical content identity.
type AgentRoleAssessmentDocument struct {
	SchemaVersion string       `json:"schema_version"`
	RunID         string       `json:"run_id"`
	FindingID     string       `json:"finding_id"`
	SessionID     string       `json:"session_id"`
	Role          SessionRole  `json:"role"`
	Phase         SessionPhase `json:"phase"`
	// AssessmentHash is the canonical hash of the effective, normalized
	// Assessment below.
	AssessmentHash string          `json:"assessment_hash"`
	Assessment     AgentAssessment `json:"assessment"`
	// RawFinalHash is ContentHash of the exact raw model final content.
	// It is independent of AssessmentHash; AssessmentDerivation maps the raw
	// object to the effective assessment. Legacy artifacts omit it.
	RawFinalHash            string   `json:"raw_final_hash,omitempty"`
	AssessmentDerivation    []string `json:"assessment_derivation,omitempty"`
	AssessmentIngressPolicy string   `json:"assessment_ingress_policy,omitempty"`
	Hash                    string   `json:"hash"`
}

// CanonicalAgentRoleAssessmentHash excludes the wrapper hash.
func CanonicalAgentRoleAssessmentHash(d AgentRoleAssessmentDocument) string {
	d.Hash = ""
	return hashCanonical(d)
}

// Validate checks the document binding and embedded assessment.
func (d AgentRoleAssessmentDocument) Validate() error {
	if d.SchemaVersion != AgentRoleAssessmentSchemaVersion {
		return fmt.Errorf("invalid agent role assessment schema_version %q", d.SchemaVersion)
	}
	if strings.TrimSpace(d.RunID) == "" || strings.TrimSpace(d.FindingID) == "" || strings.TrimSpace(d.SessionID) == "" {
		return errors.New("agent role assessment run_id, finding_id and session_id are required")
	}
	if !validSessionRolePhase(d.Role, d.Phase) {
		return fmt.Errorf("agent role assessment invalid role/phase %s/%s", d.Role, d.Phase)
	}
	if err := ValidateAgentAssessment(d.Assessment); err != nil {
		return err
	}
	if d.Assessment.FindingID != d.FindingID {
		return fmt.Errorf("agent role assessment finding %q does not match document %q", d.Assessment.FindingID, d.FindingID)
	}
	if d.AssessmentHash != CanonicalAgentAssessmentHash(d.Assessment) {
		return errors.New("agent role assessment hash does not match the embedded assessment")
	}
	if err := ValidateAssessmentIngressPolicy(d.AssessmentIngressPolicy); err != nil {
		return err
	}
	for _, reason := range d.AssessmentDerivation {
		if strings.TrimSpace(reason) == "" {
			return errors.New("agent role assessment derivation reason is empty")
		}
	}
	if len(d.AssessmentDerivation) > 0 && strings.TrimSpace(d.RawFinalHash) == "" {
		return errors.New("agent role assessment derivation requires a raw final hash")
	}
	if strings.TrimSpace(d.AssessmentIngressPolicy) == "" && hasIngressDerivation(d.AssessmentDerivation) {
		return errors.New("agent role assessment carries an ingress conversion without a policy pin")
	}
	if strings.TrimSpace(d.Hash) == "" || d.Hash != CanonicalAgentRoleAssessmentHash(d) {
		return errors.New("agent role assessment document hash does not match its content")
	}
	return nil
}

// AgentSealedBlindDocument is the blind reviewer's sealed output. It is
// written before the reveal packet exists; the sealed content hash is what
// the challenge review and final resolution bind.
type AgentSealedBlindDocument struct {
	SchemaVersion  string `json:"schema_version"`
	RunID          string `json:"run_id"`
	FindingID      string `json:"finding_id"`
	SessionID      string `json:"session_id"`
	PinnedCaseHash string `json:"pinned_case_hash"`
	// AssessmentHash is the canonical hash of the effective, normalized
	// Assessment below. It is what the challenge review binds.
	AssessmentHash string          `json:"assessment_hash"`
	Assessment     AgentAssessment `json:"assessment"`
	// RawFinalHash is ContentHash of the exact raw model final content.
	// It is independent of AssessmentHash: only the derivation maps the raw
	// object to the effective assessment. Legacy artifacts omit it.
	RawFinalHash            string   `json:"raw_final_hash,omitempty"`
	AssessmentDerivation    []string `json:"assessment_derivation,omitempty"`
	AssessmentIngressPolicy string   `json:"assessment_ingress_policy,omitempty"`
	Hash                    string   `json:"hash"`
}

// CanonicalAgentSealedBlindHash excludes the stored document hash.
func CanonicalAgentSealedBlindHash(d AgentSealedBlindDocument) string {
	d.Hash = ""
	return hashCanonical(d)
}

// Validate checks the sealed blind document.
func (d AgentSealedBlindDocument) Validate() error {
	if d.SchemaVersion != AgentSealedBlindSchemaVersion {
		return fmt.Errorf("invalid sealed blind schema_version %q", d.SchemaVersion)
	}
	if strings.TrimSpace(d.RunID) == "" || strings.TrimSpace(d.FindingID) == "" {
		return errors.New("sealed blind run_id and finding_id are required")
	}
	if strings.TrimSpace(d.SessionID) == "" || strings.TrimSpace(d.PinnedCaseHash) == "" {
		return errors.New("sealed blind session_id and pinned_case_hash are required")
	}
	if err := ValidateAgentAssessment(d.Assessment); err != nil {
		return err
	}
	if d.Assessment.FindingID != d.FindingID {
		return fmt.Errorf("sealed blind finding %q does not match document %q", d.Assessment.FindingID, d.FindingID)
	}
	if d.AssessmentHash != CanonicalAgentAssessmentHash(d.Assessment) {
		return errors.New("sealed blind assessment hash does not match the embedded assessment")
	}
	if err := ValidateAssessmentIngressPolicy(d.AssessmentIngressPolicy); err != nil {
		return err
	}
	for _, reason := range d.AssessmentDerivation {
		if strings.TrimSpace(reason) == "" {
			return errors.New("sealed blind assessment derivation reason is empty")
		}
	}
	if len(d.AssessmentDerivation) > 0 && strings.TrimSpace(d.RawFinalHash) == "" {
		return errors.New("sealed blind assessment derivation requires a raw final hash")
	}
	if strings.TrimSpace(d.AssessmentIngressPolicy) == "" && hasIngressDerivation(d.AssessmentDerivation) {
		return errors.New("sealed blind assessment carries an ingress conversion without a policy pin")
	}
	if strings.TrimSpace(d.Hash) == "" || d.Hash != CanonicalAgentSealedBlindHash(d) {
		return errors.New("sealed blind document hash does not match its content")
	}
	return nil
}

// AgentRevealPacket is the exact reveal surface of the challenge phase. It
// binds the sealed blind hash before the reviewer sees the candidate.
type AgentRevealPacket struct {
	SchemaVersion           string `json:"schema_version"`
	RunID                   string `json:"run_id"`
	FindingID               string `json:"finding_id"`
	ChallengeSessionID      string `json:"challenge_session_id"`
	CandidateAssessmentHash string `json:"candidate_assessment_hash"`
	BlindAssessmentHash     string `json:"blind_assessment_hash"`
	VerificationReportHash  string `json:"verification_report_hash"`
	ChallengePromptHash     string `json:"challenge_prompt_hash"`
	CandidateJSONSHA256     string `json:"candidate_json_sha256"`
	BlindJSONSHA256         string `json:"blind_json_sha256"`
	VerificationJSONSHA256  string `json:"verification_json_sha256"`
	Hash                    string `json:"hash"`
}

// CanonicalAgentRevealHash excludes the stored packet hash.
func CanonicalAgentRevealHash(p AgentRevealPacket) string {
	p.Hash = ""
	return hashCanonical(p)
}

// Validate checks the reveal packet. The reveal may only be written after
// the sealed blind assessment it names.
func (p AgentRevealPacket) Validate() error {
	if p.SchemaVersion != AgentRevealPacketSchemaVersion {
		return fmt.Errorf("invalid reveal packet schema_version %q", p.SchemaVersion)
	}
	if strings.TrimSpace(p.RunID) == "" || strings.TrimSpace(p.FindingID) == "" || strings.TrimSpace(p.ChallengeSessionID) == "" {
		return errors.New("reveal packet run_id, finding_id and challenge_session_id are required")
	}
	if strings.TrimSpace(p.CandidateAssessmentHash) == "" || strings.TrimSpace(p.BlindAssessmentHash) == "" ||
		strings.TrimSpace(p.VerificationReportHash) == "" {
		return errors.New("reveal packet candidate, blind and verification hashes are required")
	}
	if strings.TrimSpace(p.ChallengePromptHash) == "" {
		return errors.New("reveal packet challenge prompt hash is required")
	}
	if strings.TrimSpace(p.Hash) == "" || p.Hash != CanonicalAgentRevealHash(p) {
		return errors.New("reveal packet hash does not match its content")
	}
	return nil
}

// AgentBlindArchive is the immutable handle returned by ArchiveBlind. Callers
// must archive the blind reviewer's sealed output and role-local observations
// before constructing or executing the challenge phase, then pass this handle
// in AgentRunRecord.BlindArchive. The final writer verifies the referenced
// bytes and refuses to build a reveal packet without it.
type AgentBlindArchive struct {
	SessionID      string
	FindingID      string
	RunID          string
	SealedHash     string
	PinnedCaseHash string
	Document       AgentArtifactRef
	Observations   AgentArtifactRef
	TranscriptHash string
	Hash           string

	assessment     AgentAssessment
	role           AgentRoleManifest
	transcript     AgentTranscript
	observationRun string
}

// CanonicalAgentBlindArchiveHash binds an archive handle's identity and file
// references. The unexported archived content is verified through those refs.
func CanonicalAgentBlindArchiveHash(a AgentBlindArchive) string {
	a.Hash = ""
	return hashCanonical(a)
}

// ArchiveBlind persists the sealed blind assessment and its role-local
// observation archive before a challenge session can be constructed. It is
// idempotent for identical bytes and refuses to replace a different archive
// or a published decision.
func (w ArtifactWriter) ArchiveBlind(ctx context.Context, outDir, runID string, blind BlindResult, observations []RecordedObservation, spans []CapturedSourceSpan, observationRunID string) (AgentBlindArchive, error) {
	var archive AgentBlindArchive
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return archive, err
	}
	findingID := strings.TrimSpace(blind.Assessment.FindingID)
	if findingID == "" || strings.TrimSpace(runID) == "" {
		return archive, errors.New("agenttriage: archive blind: finding_id and run_id are required")
	}
	dir, err := agentRunDir(w.RunDir, outDir, findingID)
	if err != nil {
		return archive, err
	}
	if err := ensureNoPublishedDecision(dir); err != nil {
		return archive, err
	}
	if err := validateAgentBlindForRecord(blind, findingID, observationRunID, observations, spans); err != nil {
		return archive, fmt.Errorf("agenttriage: archive blind: %w", err)
	}
	artifact := AgentSessionArtifact{
		Run: blind.Session, Assessment: blind.Assessment,
		Observations: observations, CapturedSpans: spans, ObservationRunID: observationRunID,
		RawFinalHash:            blind.RawFinalHash,
		AssessmentDerivation:    append([]string(nil), blind.AssessmentDerivation...),
		AssessmentIngressPolicy: blind.AssessmentIngressPolicy,
	}
	role, err := prepareAgentRole(artifact, SessionRoleReviewer, SessionPhaseBlindReview, VerificationRoleBlindReviewer, false, ReviewerConfig{}, true)
	if err != nil {
		return archive, fmt.Errorf("agenttriage: archive blind: %w", err)
	}
	if len(role.observation) != 1 {
		return archive, errors.New("agenttriage: archive blind: expected one observation archive")
	}
	rawFinalHash := blind.RawFinalHash
	if strings.TrimSpace(rawFinalHash) == "" {
		rawFinalHash = ContentHash(blind.Session.FinalContent)
	}
	doc := AgentSealedBlindDocument{
		SchemaVersion:           AgentSealedBlindSchemaVersion,
		RunID:                   runID,
		FindingID:               findingID,
		SessionID:               blind.SessionID,
		PinnedCaseHash:          blind.PinnedCaseHash,
		AssessmentHash:          blind.SealedHash,
		Assessment:              blind.Assessment,
		RawFinalHash:            rawFinalHash,
		AssessmentDerivation:    append([]string(nil), blind.AssessmentDerivation...),
		AssessmentIngressPolicy: blind.AssessmentIngressPolicy,
	}
	doc.Hash = CanonicalAgentSealedBlindHash(doc)
	if err := doc.Validate(); err != nil {
		return archive, err
	}
	docData, docRef, err := agentFileFor(doc, AgentBlindAssessmentFileName, AgentSealedBlindSchemaVersion)
	if err != nil {
		return archive, err
	}
	role.manifest.AssessmentHash = blind.SealedHash
	role.manifest.Assessment = &docRef
	obsFile := role.observation[0]
	archive = AgentBlindArchive{
		SessionID:      blind.SessionID,
		FindingID:      findingID,
		RunID:          runID,
		SealedHash:     blind.SealedHash,
		PinnedCaseHash: blind.PinnedCaseHash,
		Document:       docRef,
		Observations:   role.manifest.Observations,
		TranscriptHash: role.transcript.TranscriptHash,
		assessment:     blind.Assessment,
		role:           role.manifest,
		transcript:     role.transcript,
		observationRun: observationRunID,
	}
	archive.Hash = CanonicalAgentBlindArchiveHash(archive)
	if err := ensureArchiveFile(dir, AgentBlindAssessmentFileName, docData); err != nil {
		return archive, err
	}
	if err := ensureArchiveFile(dir, obsFile.path, obsFile.data); err != nil {
		return archive, err
	}
	if err := claimRunDir(dir, findingID); err != nil {
		return archive, err
	}
	if err := writeFileAtomic(ctx, filepath.Join(dir, AgentBlindAssessmentFileName), docData); err != nil {
		return archive, err
	}
	if err := writeFileAtomic(ctx, filepath.Join(dir, filepath.FromSlash(obsFile.path)), obsFile.data); err != nil {
		return archive, err
	}
	return archive, nil
}

// ArchiveBlind is the package-level form of ArtifactWriter.ArchiveBlind.
func ArchiveBlind(ctx context.Context, outDir, runID string, blind BlindResult, observations []RecordedObservation, spans []CapturedSourceSpan, observationRunID string) (AgentBlindArchive, error) {
	return ArtifactWriter{}.ArchiveBlind(ctx, outDir, runID, blind, observations, spans, observationRunID)
}

// agentChallengeFailureDocument is the diagnostic-only shape for a challenge
// session that never produced a valid review. It deliberately does not use
// AgentTranscriptsDocument: the accepted-review validator must keep rejecting
// a returned-model mismatch, while this artifact must preserve the mismatch
// that explains the failure.
type agentChallengeFailureDocument struct {
	SchemaVersion string           `json:"schema_version"`
	FindingID     string           `json:"finding_id"`
	SessionID     string           `json:"session_id"`
	Role          SessionRole      `json:"role"`
	Phase         SessionPhase     `json:"phase"`
	ErrorClass    string           `json:"error_class,omitempty"`
	Session       AgentTranscript  `json:"session"`
	Observations  AgentArtifactRef `json:"observations"`
	Hash          string           `json:"hash"`
}

func canonicalAgentChallengeFailureHash(d agentChallengeFailureDocument) string {
	d.Hash = ""
	return hashCanonical(d)
}

// WriteFailedChallengeTranscript persists the exact transcript, provider
// provenance and full observation archive of a challenge session that never
// produced a valid review. It writes a diagnostic transcript document and the
// role-local observation archive; it never writes agent-review.json, never
// returns a manifest reference and never marks the attempt accepted. The
// primary failure text is written by WriteFailure as error.json.
func (w ArtifactWriter) WriteFailedChallengeTranscript(ctx context.Context, outDir, findingID string, run SessionRun) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(run.SessionID) == "" {
		return nil
	}
	dir, err := agentRunDir(w.RunDir, outDir, findingID)
	if err != nil {
		return err
	}
	observations, _, err := prepareRoleObservations(run.SessionID, "", "", run.Observations.Observations())
	if err != nil {
		return fmt.Errorf("failed challenge observations: %w", err)
	}
	archiveData, err := encodeAgentObservationArchive(observations, nil)
	if err != nil {
		return fmt.Errorf("failed challenge observations: %w", err)
	}
	obsRef, err := agentRefForBytes(AgentChallengeRevObsFileName, ObservationArchiveSchemaVersion, archiveData)
	if err != nil {
		return err
	}
	transcript, err := buildDiagnosticAgentTranscript(run)
	if err != nil {
		return fmt.Errorf("failed challenge transcript: %w", err)
	}
	doc := agentChallengeFailureDocument{
		SchemaVersion: "agent-challenge-failure.v1",
		FindingID:     findingID,
		SessionID:     run.SessionID,
		Role:          run.Role,
		Phase:         run.Phase,
		ErrorClass:    run.ErrorClass,
		Session:       transcript,
		Observations:  obsRef,
	}
	doc.Hash = canonicalAgentChallengeFailureHash(doc)
	docData, err := encodeAgentDocument(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeFileAtomic(ctx, filepath.Join(dir, filepath.FromSlash(obsRef.Path)), archiveData); err != nil {
		return err
	}
	return writeFileAtomic(ctx, filepath.Join(dir, AgentChallengeFailedFileName), docData)
}

// agentBlindFailureDocument is the diagnostic-only shape for a blind review
// that never produced a sealed assessment. It deliberately has no assessment,
// sealed hash or review field: the exact transcript, final content, model
// provenance, observations and validation error are enough to diagnose the
// failure, and nothing here can be published as blind authority.
type agentBlindFailureDocument struct {
	SchemaVersion string           `json:"schema_version"`
	Diagnostic    bool             `json:"diagnostic"`
	Authority     string           `json:"authority"`
	FindingID     string           `json:"finding_id"`
	SessionID     string           `json:"session_id"`
	Role          SessionRole      `json:"role"`
	Phase         SessionPhase     `json:"phase"`
	ErrorClass    string           `json:"error_class,omitempty"`
	Error         string           `json:"error"`
	Session       AgentTranscript  `json:"session"`
	Observations  AgentArtifactRef `json:"observations"`
	Hash          string           `json:"hash"`
}

func canonicalAgentBlindFailureHash(d agentBlindFailureDocument) string {
	d.Hash = ""
	return hashCanonical(d)
}

// WriteFailedBlindTranscript persists the exact transcript, provider
// provenance, full observation archive and validation error of a blind
// reviewer session that never produced a sealed assessment. It writes a
// diagnostic document and the role-local observation archive; it never writes
// agent-blind-assessment.json, never returns a manifest reference and never
// marks the attempt accepted or authoritative.
func (w ArtifactWriter) WriteFailedBlindTranscript(ctx context.Context, outDir, findingID string, run SessionRun, cause error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(run.SessionID) == "" {
		return nil
	}
	dir, err := agentRunDir(w.RunDir, outDir, findingID)
	if err != nil {
		return err
	}
	observations, _, err := prepareRoleObservations(run.SessionID, "", "", run.Observations.Observations())
	if err != nil {
		return fmt.Errorf("failed blind observations: %w", err)
	}
	archiveData, err := encodeAgentObservationArchive(observations, nil)
	if err != nil {
		return fmt.Errorf("failed blind observations: %w", err)
	}
	obsRef, err := agentRefForBytes(AgentBlindReviewerObsFileName, ObservationArchiveSchemaVersion, archiveData)
	if err != nil {
		return err
	}
	// A failed session records its last model content in Messages and
	// ResponseHash, but FinalContent is only set on acceptance. Recover the
	// exact last non-empty assistant content for the diagnostic so the
	// artifact states what the model actually returned.
	diagRun := run
	if strings.TrimSpace(diagRun.FinalContent) == "" {
		for i := len(diagRun.Messages) - 1; i >= 0; i-- {
			if diagRun.Messages[i].Role == "assistant" && diagRun.Messages[i].Content != "" {
				diagRun.FinalContent = diagRun.Messages[i].Content
				break
			}
		}
	}
	transcript, err := buildDiagnosticAgentTranscript(diagRun)
	if err != nil {
		// A preflight failure can leave a session identity and error class
		// before any prompt or exchange exists. Persist that minimal exact
		// state; never discard a real transcript because its validator
		// rejected a field.
		if len(run.Messages) != 0 || strings.TrimSpace(run.FinalContent) != "" {
			return fmt.Errorf("failed blind transcript: %w", err)
		}
		transcript = AgentTranscript{
			SessionID:  run.SessionID,
			Role:       run.Role,
			Phase:      run.Phase,
			ErrorClass: run.ErrorClass,
			Provenance: run.Provenance,
		}
	}
	errText := ""
	if cause != nil {
		errText = redactSecrets(cause.Error())
	}
	doc := agentBlindFailureDocument{
		SchemaVersion: "agent-blind-failure.v1",
		Diagnostic:    true,
		Authority:     "NONE",
		FindingID:     findingID,
		SessionID:     run.SessionID,
		Role:          run.Role,
		Phase:         run.Phase,
		ErrorClass:    run.ErrorClass,
		Error:         errText,
		Session:       transcript,
		Observations:  obsRef,
	}
	doc.Hash = canonicalAgentBlindFailureHash(doc)
	docData, err := encodeAgentDocument(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeFileAtomic(ctx, filepath.Join(dir, filepath.FromSlash(obsRef.Path)), archiveData); err != nil {
		return err
	}
	return writeFileAtomic(ctx, filepath.Join(dir, AgentBlindFailedFileName), docData)
}

func agentRunDir(runDir, outDir, findingID string) (string, error) {
	if dir := strings.TrimSpace(runDir); dir != "" {
		return dir, nil
	}
	name, err := RunDirName(findingID)
	if err != nil {
		return "", err
	}
	return filepath.Join(outDir, name), nil
}

func ensureNoPublishedDecision(dir string) error {
	_, err := readContainedRegularFile(dir, "decision.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agenttriage: inspect decision.json: %w", err)
	}
	return errors.New("agenttriage: decision.json is already published")
}

func ensureArchiveFile(dir, rel string, data []byte) error {
	current, err := readContainedRegularFile(dir, rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agenttriage: inspect archived %s: %w", rel, err)
	}
	if !bytes.Equal(current, data) {
		return fmt.Errorf("agenttriage: %s is already archived with different bytes", rel)
	}
	return nil
}

func validateAgentBlindArchive(dir string, archive AgentBlindArchive, blind BlindResult, pkg AgentDecisionPackage) error {
	if archive.Hash == "" || archive.Hash != CanonicalAgentBlindArchiveHash(archive) {
		return errors.New("blind archive hash does not match its handle")
	}
	if err := archive.Document.Validate(); err != nil {
		return fmt.Errorf("blind archive assessment ref: %w", err)
	}
	if err := archive.Observations.Validate(); err != nil {
		return fmt.Errorf("blind archive observations ref: %w", err)
	}
	if archive.FindingID != pkg.FindingID || archive.RunID != pkg.RunID ||
		archive.SessionID != blind.SessionID || archive.SealedHash != blind.SealedHash ||
		archive.PinnedCaseHash != blind.PinnedCaseHash {
		return errors.New("blind archive identity does not match the decision or sealed blind result")
	}
	if archive.observationRun != archive.role.ObservationRunID {
		return errors.New("blind archive observation run does not match its role manifest")
	}
	if archive.role.SessionID != blind.SessionID || archive.role.AssessmentHash != blind.SealedHash ||
		archive.role.TranscriptHash != archive.TranscriptHash ||
		CanonicalAgentAssessmentHash(archive.assessment) != blind.SealedHash ||
		archive.role.Assessment == nil || *archive.role.Assessment != archive.Document ||
		archive.role.Observations != archive.Observations ||
		hashCanonical(archive.role.Model) != hashCanonical(archive.transcript.Provenance) {
		return errors.New("blind archive role manifest does not match its transcript")
	}
	wantTranscript, err := buildAgentTranscript(blind.Session)
	if err != nil {
		return fmt.Errorf("blind archive transcript: %w", err)
	}
	if wantTranscript.TranscriptHash != archive.transcript.TranscriptHash ||
		wantTranscript.PromptHash != archive.transcript.PromptHash ||
		wantTranscript.FinalHash != archive.transcript.FinalHash ||
		wantTranscript.PinnedCaseHash != archive.transcript.PinnedCaseHash {
		return errors.New("blind archive transcript does not match the sealed session")
	}
	docData, err := readAgentArtifact(dir, archive.Document)
	if err != nil {
		return fmt.Errorf("blind archive assessment: %w", err)
	}
	var doc AgentSealedBlindDocument
	if err := strictAgentJSON(docData, &doc); err != nil {
		return fmt.Errorf("blind archive assessment: %w", err)
	}
	if err := doc.Validate(); err != nil {
		return fmt.Errorf("blind archive assessment: %w", err)
	}
	rawFinalHash := ContentHash(blind.Session.FinalContent)
	if doc.RawFinalHash != "" && doc.RawFinalHash != rawFinalHash {
		return errors.New("blind archive raw final hash does not match its transcript final content")
	}
	if blind.RawFinalHash != "" && doc.RawFinalHash != blind.RawFinalHash {
		return errors.New("blind archive raw final hash does not match the sealed blind result")
	}
	if len(doc.AssessmentDerivation) > 0 && doc.RawFinalHash == "" {
		return errors.New("blind archive assessment derivation requires a raw final hash")
	}
	if doc.RunID != pkg.RunID || doc.FindingID != pkg.FindingID || doc.SessionID != blind.SessionID ||
		doc.AssessmentHash != blind.SealedHash || CanonicalAgentAssessmentHash(doc.Assessment) != blind.SealedHash ||
		doc.PinnedCaseHash != blind.PinnedCaseHash ||
		!slices.Equal(doc.AssessmentDerivation, blind.AssessmentDerivation) {
		return errors.New("blind archive assessment does not match the sealed blind result")
	}
	obsData, err := readAgentArtifact(dir, archive.Observations)
	if err != nil {
		return fmt.Errorf("blind archive observations: %w", err)
	}
	var observations ObservationArchive
	if err := strictAgentJSON(obsData, &observations); err != nil {
		return fmt.Errorf("blind archive observations: %w", err)
	}
	if observations.SchemaVersion != ObservationArchiveSchemaVersion {
		return fmt.Errorf("blind archive observations schema %q is not %s", observations.SchemaVersion, ObservationArchiveSchemaVersion)
	}
	if err := observations.resolvePayloads(); err != nil {
		return fmt.Errorf("blind archive observations: %w", err)
	}
	if err := observations.validateSourceSpans(); err != nil {
		return fmt.Errorf("blind archive observations: %w", err)
	}
	if err := validateRoleObservations(&archive.role, observations, VerificationRoleBlindReviewer); err != nil {
		return fmt.Errorf("blind archive observations: %w", err)
	}
	return nil
}

// AgentSessionArtifact is one recorded role session plus the exact
// corroborating material the writer cannot recover from SessionRun alone.
type AgentSessionArtifact struct {
	Run              SessionRun
	Assessment       AgentAssessment
	Observations     []RecordedObservation
	CapturedSpans    []CapturedSourceSpan
	ObservationRunID string
	// RawFinalHash is ContentHash of the session's exact raw final content.
	// It is empty for legacy artifacts that predate the effective/raw split.
	RawFinalHash string
	// AssessmentDerivation is the code-owned normalization that produced
	// Assessment from the session's raw final content: accepted ingress wraps
	// first, then observation-quote drops. It is empty when the accepted
	// assessment already equals the decoded final content.
	AssessmentDerivation []string
	// AssessmentIngressPolicy pins the raw-assessment policy used to derive
	// Assessment. Empty is the historical path.
	AssessmentIngressPolicy string
}

// artifactRawFinalHash returns the recorded raw-content hash, deriving it
// from the session's exact final content for older in-memory fixtures.
func artifactRawFinalHash(a *AgentSessionArtifact) string {
	if a == nil {
		return ""
	}
	if strings.TrimSpace(a.RawFinalHash) != "" {
		return a.RawFinalHash
	}
	return ContentHash(a.Run.FinalContent)
}

// AgentRunRecord is everything one LLM-first run persists. Blind and
// Challenge are pointers because a terminal FAILED/INPUT_UNAVAILABLE package
// may be published before a reviewer phase ran; a substantive decision
// requires both. A non-nil Blind always requires the handle returned by
// ArchiveBlind; final publication never creates a new sealed blind artifact.
type AgentRunRecord struct {
	BuildContext     string
	BuildContextHash string
	Reviewer         ReviewerConfig
	State            AgentResolutionState

	Investigator *AgentSessionArtifact

	Blind                 *BlindResult
	BlindArchive          *AgentBlindArchive
	BlindObservations     []RecordedObservation
	BlindCapturedSpans    []CapturedSourceSpan
	BlindObservationRunID string

	Challenge                 *ChallengeResult
	ChallengeObservations     []RecordedObservation
	ChallengeCapturedSpans    []CapturedSourceSpan
	ChallengeObservationRunID string

	Verification *VerificationReport
	// PreliminaryVerification is the report the challenge reviewer saw.
	// Verification is the final aggregated report bound by the resolution.
	PreliminaryVerification *VerificationReport
	// Acquisition is the code-owned probe record and its selected witness
	// archive. New v7 runs always carry both; historical records do not.
	Acquisition        *EvidenceAcquisition
	AcquisitionArchive *ObservationArchive
	Decision           AgentDecisionPackage
}

type agentRoleData struct {
	manifest    AgentRoleManifest
	transcript  AgentTranscript
	observation []agentEncodedFile
	spans       []CapturedSourceSpan
}

type agentEncodedFile struct {
	path   string
	schema string
	data   []byte
}

type agentArtifactFiles struct {
	files    []agentEncodedFile
	manifest AgentManifest
	doc      AgentDecisionPackage
}

// ensureAgentDecisionIdentity refuses to replace a published decision with a
// different package before any provenance file is overwritten.
func ensureAgentDecisionIdentity(dir string, pkg AgentDecisionPackage) error {
	data, err := readContainedRegularFile(dir, "decision.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agenttriage: inspect existing decision.json: %w", err)
	}
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return fmt.Errorf("agenttriage: existing decision.json does not parse: %w", err)
	}
	if head.SchemaVersion != pkg.SchemaVersion {
		return fmt.Errorf("agenttriage: run directory already carries decision schema %q; refusing to replace it with %s", head.SchemaVersion, pkg.SchemaVersion)
	}
	current, err := DecodeAgentDecisionPackageJSON(data)
	if err != nil {
		return fmt.Errorf("agenttriage: existing %s is invalid: %w", head.SchemaVersion, err)
	}
	if CanonicalAgentDecisionPackageHash(current) != CanonicalAgentDecisionPackageHash(pkg) {
		return fmt.Errorf("agenttriage: a different %s is already published", head.SchemaVersion)
	}
	return nil
}

// WriteAgentArtifacts persists the complete provenance package of one
// LLM-first run and publishes decision.json only after every referenced
// artifact exists and verifies. The run directory must already carry
// input.json and snapshot.json; no other input is read from the working tree
// or a live source.
func (w ArtifactWriter) WriteAgentArtifacts(ctx context.Context, outDir string, record AgentRunRecord) (RunArtifacts, error) {
	var art RunArtifacts
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return art, err
	}
	findingID := strings.TrimSpace(record.Decision.FindingID)
	if findingID == "" {
		return art, errors.New("agenttriage: agent artifacts: finding_id is required")
	}
	dir := strings.TrimSpace(w.RunDir)
	if dir == "" {
		name, err := RunDirName(findingID)
		if err != nil {
			return art, err
		}
		dir = filepath.Join(outDir, name)
	}
	if err := ensureAgentDecisionIdentity(dir, record.Decision); err != nil {
		return art, err
	}
	if err := claimRunDir(dir, findingID); err != nil {
		return art, err
	}
	art = agentRunArtifacts(dir)
	art.RunID = record.Decision.RunID
	if err := os.MkdirAll(filepath.Join(dir, "audit"), 0o755); err != nil {
		return art, fmt.Errorf("agenttriage: agent artifacts: create run directory: %w", err)
	}

	prepared, err := prepareAgentRunRecord(dir, record)
	if err != nil {
		return art, fmt.Errorf("agenttriage: agent artifacts: %w", err)
	}

	for _, file := range prepared.files {
		if err := writeFileAtomic(ctx, filepath.Join(dir, filepath.FromSlash(file.path)), file.data); err != nil {
			return art, err
		}
	}
	manifestBytes, err := encodeAgentDocument(prepared.manifest)
	if err != nil {
		return art, err
	}
	if err := writeFileAtomic(ctx, filepath.Join(dir, AgentManifestFileName), manifestBytes); err != nil {
		return art, err
	}
	art.AgentManifestPath = filepath.Join(dir, AgentManifestFileName)
	if prepared.manifest.Recommendation != nil {
		art.AgentRecommendationPath = filepath.Join(dir, AgentRecommendationFileName)
	}
	art.AgentTranscriptsPath = filepath.Join(dir, AgentTranscriptsFileName)
	art.AgentResolutionPath = filepath.Join(dir, AgentResolutionFileName)
	if record.Blind != nil {
		art.AgentBlindAssessmentPath = filepath.Join(dir, AgentBlindAssessmentFileName)
	}
	if record.Investigator != nil && record.Blind != nil && record.Challenge != nil && record.Verification != nil {
		art.AgentRevealPath = filepath.Join(dir, AgentRevealFileName)
	}
	if record.Challenge != nil {
		art.AgentReviewPath = filepath.Join(dir, AgentReviewFileName)
		if record.Challenge.RawReviewHash != "" {
			art.AgentRawReviewPath = filepath.Join(dir, AgentReviewRawFileName)
		}
	}
	if record.Verification != nil {
		art.AgentVerificationPath = filepath.Join(dir, AgentVerificationFileName)
	}
	art.AgentObservationPaths = map[string]string{}
	if record.Investigator != nil {
		art.AgentObservationPaths[string(SessionRoleInvestigator)] = filepath.Join(dir, AgentInvestigatorObsFileName)
	}
	if record.Blind != nil {
		art.AgentObservationPaths["reviewer/blind_review"] = filepath.Join(dir, AgentBlindReviewerObsFileName)
	}
	if record.Challenge != nil {
		art.AgentObservationPaths["reviewer/challenge_review"] = filepath.Join(dir, AgentChallengeRevObsFileName)
	}

	if err := verifyAgentManifestArtifacts(dir, prepared.manifest); err != nil {
		return art, fmt.Errorf("agenttriage: agent artifacts: %w", err)
	}
	decisionWriter := w
	decisionWriter.RunDir = dir
	if err := decisionWriter.WriteAgentDecision(ctx, dir, prepared.doc); err != nil {
		return art, err
	}
	return art, nil
}

// validateAgentPublicationArtifacts is the decision-publication gate. It not
// only checks file hashes: it rebuilds the semantic artifact graph and proves
// the exact final-resolution artifact is the one the manifest and decision
// name. A manifest whose transcript reference was removed therefore cannot be
// made publishable by recomputing its self-hash.
func validateAgentPublicationArtifacts(dir string, manifest AgentManifest, pkg AgentDecisionPackage) error {
	if formalPackage(pkg) || manifest.FormalRun != nil {
		if !formalPackage(pkg) || manifest.FormalRun == nil {
			return errors.New("formal package and manifest do not match")
		}
		_, err := rederiveFormalRun(dir, manifest, pkg)
		return err
	}
	inputBytes, err := readContainedRegularFile(dir, "input.json")
	if err != nil {
		return fmt.Errorf("input.json is required: %w", err)
	}
	if manifest.InputHash != hashBytes(inputBytes) {
		return errors.New("input.json bytes do not match the recorded input_hash")
	}
	snapshotBytes, err := readContainedRegularFile(dir, "snapshot.json")
	if err != nil {
		return fmt.Errorf("snapshot.json is required: %w", err)
	}
	if manifest.SnapshotDocumentHash != hashBytes(snapshotBytes) {
		return errors.New("snapshot.json bytes do not match the recorded snapshot_document_hash")
	}
	if err := verifyAgentManifestArtifacts(dir, manifest); err != nil {
		return err
	}
	if err := validateAgentDecisionAgainstManifest(pkg, manifest); err != nil {
		return err
	}
	loaded, err := loadAgentArtifacts(dir, manifest)
	if err != nil {
		return err
	}
	if err := validateLoadedAgentSemantics(manifest, &loaded); err != nil {
		return err
	}
	if !loaded.hasResolution {
		return errors.New("final resolution artifact is missing from the manifest")
	}
	if hashCanonical(loaded.resolution) != manifest.FinalResolutionHash {
		return errors.New("final resolution artifact does not match final_resolution_hash")
	}
	if hashCanonical(loaded.resolution) != hashCanonical(pkg.Resolution) {
		return errors.New("final resolution artifact does not match decision.json")
	}
	if !terminalAgentOutcome(pkg.Resolution.Outcome) {
		if !loaded.hasInvestigator || !loaded.hasBlind || !loaded.hasChallenge || !loaded.hasVerification || !loaded.hasReveal {
			return errors.New("substantive decision requires investigator, blind, challenge, verification and reveal artifacts")
		}
	}
	return nil
}

// WriteAgentDecision publishes decision.json only after the manifest and
// every artifact it references are present and content-verified. The manifest
// hash and the decision hash are appended to the audit trail in the same
// atomic publication step; a failed audit append rolls the decision files
// back.
func (w ArtifactWriter) WriteAgentDecision(ctx context.Context, outDir string, pkg AgentDecisionPackage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pkg.SchemaVersion != DecisionPackageV7SchemaVersion &&
		pkg.SchemaVersion != DecisionPackageV6SchemaVersion &&
		pkg.SchemaVersion != DecisionPackageV5SchemaVersion {
		return fmt.Errorf("agenttriage: agent decision: %w", unsupportedLiveSchema("decision.json", pkg.SchemaVersion, DecisionPackageV7SchemaVersion))
	}
	if err := pkg.Validate(); err != nil {
		return fmt.Errorf("agenttriage: agent decision: %w", err)
	}
	dir := strings.TrimSpace(w.RunDir)
	if dir == "" {
		name, err := RunDirName(pkg.FindingID)
		if err != nil {
			return err
		}
		dir = filepath.Join(outDir, name)
	}
	manifest, err := ReadAgentManifest(dir)
	if err != nil {
		return fmt.Errorf("agenttriage: agent decision: %w", err)
	}
	if err := validateAgentPublicationArtifacts(dir, manifest, pkg); err != nil {
		return fmt.Errorf("agenttriage: agent decision: %w", err)
	}
	decisionPath := filepath.Join(dir, "decision.json")
	decisionMDPath := filepath.Join(dir, "decision.md")
	auditPath := filepath.Join(dir, "audit", "events.jsonl")
	oldJSON, oldJSONErr := readContainedRegularFile(dir, "decision.json")
	if oldJSONErr != nil && !errors.Is(oldJSONErr, os.ErrNotExist) {
		return fmt.Errorf("agenttriage: agent decision: existing decision.json is not readable: %w", oldJSONErr)
	}
	if oldJSONErr == nil {
		var head struct {
			SchemaVersion string `json:"schema_version"`
		}
		if json.Unmarshal(oldJSON, &head) == nil && head.SchemaVersion == pkg.SchemaVersion {
			var current AgentDecisionPackage
			if err := json.Unmarshal(oldJSON, &current); err == nil && CanonicalAgentDecisionPackageHash(current) != CanonicalAgentDecisionPackageHash(pkg) {
				return fmt.Errorf("agenttriage: agent decision: a different %s is already published", head.SchemaVersion)
			}
		}
	}
	oldMD, oldMDErr := os.ReadFile(decisionMDPath)
	oldAudit, oldAuditErr := os.ReadFile(auditPath)
	restore := func() {
		if oldJSONErr == nil {
			_ = os.WriteFile(decisionPath, oldJSON, 0o644)
		} else if errors.Is(oldJSONErr, os.ErrNotExist) {
			_ = os.Remove(decisionPath)
		}
		if oldMDErr == nil {
			_ = os.WriteFile(decisionMDPath, oldMD, 0o644)
		} else if errors.Is(oldMDErr, os.ErrNotExist) {
			_ = os.Remove(decisionMDPath)
		}
		if oldAuditErr == nil {
			_ = os.WriteFile(auditPath, oldAudit, 0o644)
		} else if errors.Is(oldAuditErr, os.ErrNotExist) {
			_ = os.Remove(auditPath)
		}
	}
	decisionBytes, err := encodeAgentDocument(pkg)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(ctx, decisionPath, decisionBytes); err != nil {
		restore()
		return err
	}
	if err := writeFileAtomic(ctx, decisionMDPath, RenderAgentDecisionMarkdown(pkg)); err != nil {
		restore()
		return err
	}
	stamp := w.now().UTC()
	if err := appendAuditLog(ctx, auditPath, []AuditEvent{AgentDecisionAuditEvent(pkg, manifest, stamp)}, pkg.RunID, stamp); err != nil {
		restore()
		return err
	}
	if w.Stdout != nil {
		answer := "INCONCLUSIVE"
		coverage := string(TriageCoverageUnverified)
		recommendation := "none"
		if pkg.Triage != nil {
			if pkg.Triage.Status != "" {
				answer = StatusLabel(*pkg.Triage)
			} else {
				answer = ExploitabilityLabel(pkg.Triage.Exploitability)
			}
			coverage = string(pkg.Triage.Scope.Coverage)
		}
		if pkg.Recommendation != nil && pkg.Recommendation.RecommendationKind != "" {
			recommendation = string(pkg.Recommendation.RecommendationKind)
		}
		label := "answer"
		if pkg.Triage != nil && pkg.Triage.Status != "" && pkg.Triage.Status != TriageStatusAnswered {
			label = "assessment"
			answer = string(pkg.Triage.Status)
		} else {
			label = "exploitability"
		}
		fmt.Fprintf(w.Stdout, "triage %s %s=%s coverage=%s recommended_action=%s authority=%s authorized=%t decision=%s\n",
			pkg.FindingID, label, answer, coverage, recommendation,
			orDash(string(pkg.Resolution.Authority)), pkg.Resolution.Authorized, decisionMDPath)
	}
	return nil
}

// ReadAgentManifest loads and validates agent-manifest.json.
func containedRegularFilePath(dir, rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", errors.New("agent artifact path is empty")
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("agent artifact path %q escapes the run directory", rel)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve run directory %s: %w", dir, err)
	}
	current := root
	parts := strings.Split(clean, "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return "", fmt.Errorf("inspect contained path %q: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("agent artifact path %q contains a symlink component", rel)
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("agent artifact path %q is not a regular file", rel)
			}
		} else if !info.IsDir() {
			return "", fmt.Errorf("agent artifact path %q has a non-directory component", rel)
		}
	}
	return current, nil
}

func readContainedRegularFile(dir, rel string) ([]byte, error) {
	path, err := containedRegularFilePath(dir, rel)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read contained path %q: %w", rel, err)
	}
	return data, nil
}

func ReadAgentManifest(dir string) (AgentManifest, error) {
	var manifest AgentManifest
	data, err := readContainedRegularFile(dir, AgentManifestFileName)
	if err != nil {
		return manifest, fmt.Errorf("agent manifest is required: %w", err)
	}
	if err := strictAgentJSON(data, &manifest); err != nil {
		return manifest, fmt.Errorf("agent manifest does not parse: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return manifest, err
	}
	return manifest, nil
}

func agentRunArtifacts(dir string) RunArtifacts {
	return RunArtifacts{
		RootDir:              dir,
		InputPath:            filepath.Join(dir, "input.json"),
		SnapshotPath:         filepath.Join(dir, "snapshot.json"),
		AssessmentPath:       filepath.Join(dir, "assessment.json"),
		DecisionPath:         filepath.Join(dir, "decision.json"),
		DecisionMarkdownPath: filepath.Join(dir, "decision.md"),
		AuditPath:            filepath.Join(dir, "audit", "events.jsonl"),
	}
}

func encodeAgentDocument(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func agentRefForBytes(path, schema string, data []byte) (AgentArtifactRef, error) {
	ref := AgentArtifactRef{Path: path, SchemaVersion: schema, SHA256: hashBytes(data), Size: int64(len(data))}
	if err := ref.Validate(); err != nil {
		return AgentArtifactRef{}, err
	}
	return ref, nil
}

// publicationPrimaryAdvisory resolves the exact primary-advisory bytes for a
// v7 publication rebind with the same digest-bound selection adoption and
// replay use. A reviewed relation names the primary digest, so an overlapping
// alias on a supplemental capture can never supply different bytes; only a
// historical relation-free artifact keeps the deterministic id/alias
// fallback. The explicit-relation miss is an error, never a silent empty
// answer.
func publicationPrimaryAdvisory(inputs InvestigationInputs, ids []string) ([]byte, error) {
	rec, ok := inputs.PrimaryCapturedRecord(ids)
	if !ok {
		if _, explicit := inputs.relationPrimaryAdvisoryDigest(); explicit {
			return nil, errors.New("the explicit primary advisory record is unavailable")
		}
		return nil, nil
	}
	return append([]byte(nil), rec.Raw...), nil
}

func prepareAgentRunRecord(dir string, record AgentRunRecord) (agentArtifactFiles, error) {
	var out agentArtifactFiles
	pkg := record.Decision
	if err := pkg.Validate(); err != nil {
		return out, fmt.Errorf("decision package: %w", err)
	}
	if pkg.FindingID == "" || pkg.RunID == "" {
		return out, errors.New("decision run_id and finding_id are required")
	}
	inputBytes, err := readContainedRegularFile(dir, "input.json")
	if err != nil {
		return out, fmt.Errorf("input.json is required: %w", err)
	}
	snapshotBytes, err := readContainedRegularFile(dir, "snapshot.json")
	if err != nil {
		return out, fmt.Errorf("snapshot.json is required: %w", err)
	}
	var snapshot SnapshotManifest
	if err := json.Unmarshal(snapshotBytes, &snapshot); err != nil {
		return out, fmt.Errorf("snapshot.json does not parse: %w", err)
	}
	if snapshot.FindingID != "" && snapshot.FindingID != pkg.FindingID {
		return out, fmt.Errorf("snapshot finding_id %q does not match decision finding_id %q", snapshot.FindingID, pkg.FindingID)
	}
	if snapshot.InputHash != "" && snapshot.InputHash != hashBytes(inputBytes) {
		return out, errors.New("snapshot input_hash does not match input.json bytes")
	}
	if pkg.Scope.SnapshotHash != "" {
		if snapshot.ContentHash == "" {
			return out, errors.New("snapshot.json has no content_hash for the recorded decision scope")
		}
		if pkg.Scope.SnapshotHash != snapshot.ContentHash {
			return out, errors.New("decision scope snapshot_hash does not match snapshot.json")
		}
	}
	substantive := substantiveAgentPackage(pkg)
	manifest := AgentManifest{
		SchemaVersion:        AgentManifestSchemaVersion,
		RunID:                pkg.RunID,
		FindingID:            pkg.FindingID,
		DecisionMode:         pkg.DecisionMode,
		SnapshotHash:         snapshot.ContentHash,
		SnapshotDocumentHash: hashBytes(snapshotBytes),
		InputHash:            hashBytes(inputBytes),
		Scope:                pkg.Scope,
		BuildContext:         record.BuildContext,
		BuildContextHash:     record.BuildContextHash,
		Reviewer:             record.Reviewer,
		State:                record.State,
	}
	if pkg.SchemaVersion == DecisionPackageV7SchemaVersion || pkg.SchemaVersion == DecisionPackageV6SchemaVersion {
		for name, dst := range map[string]*string{InvestigationInputsArtifactName: &manifest.InvestigationProjectionHash, "stage0.json": &manifest.Stage0DocumentHash} {
			data, err := readContainedRegularFile(dir, name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return out, err
			}
			*dst = hashBytes(data)
		}
	}
	if manifest.State.ReviewerConfigured {
		if err := manifest.Reviewer.ValidateForMode(manifest.DecisionMode); err != nil {
			return out, fmt.Errorf("reviewer configuration: %w", err)
		}
	}

	// Verify the recorded resolution against the captured artifacts before
	// anything is written. The same pure gate is re-run on replay. A
	// terminal package carries no assessment/review/report hashes; completed
	// role artifacts may still be retained, but they are evidence, never
	// authority.
	if substantive && record.Investigator != nil {
		if got := CanonicalAgentAssessmentHash(record.Investigator.Assessment); got != pkg.Resolution.InvestigatorAssessmentHash {
			return out, errors.New("resolution investigator_assessment_hash does not match the recorded assessment")
		}
	}
	if record.Blind != nil {
		if record.BlindArchive == nil {
			return out, errors.New("sealed blind assessment must be archived with ArchiveBlind before challenge construction or final publication")
		}
		if err := validateAgentBlindArchive(dir, *record.BlindArchive, *record.Blind, pkg); err != nil {
			return out, err
		}
		if err := validateAgentBlindForRecord(*record.Blind, pkg.FindingID, record.BlindObservationRunID, record.BlindObservations, record.BlindCapturedSpans); err != nil {
			return out, err
		}
		if substantive {
			if got := CanonicalAgentAssessmentHash(record.Blind.Assessment); got != pkg.Resolution.BlindAssessmentHash {
				return out, errors.New("resolution blind_assessment_hash does not match the sealed blind assessment")
			}
		}
	}
	if record.Challenge != nil {
		if err := record.Challenge.Validate(); err != nil {
			return out, fmt.Errorf("challenge: %w", err)
		}
		if substantive {
			if got := CanonicalAdversarialReviewHash(record.Challenge.Review); got != pkg.Resolution.AdversarialReviewHash {
				return out, errors.New("resolution adversarial_review_hash does not match the recorded review")
			}
		}
	}
	if record.Verification != nil {
		if err := record.Verification.Validate(); err != nil {
			return out, fmt.Errorf("verification report: %w", err)
		}
		if substantive {
			if got := CanonicalVerificationReportHash(*record.Verification); got != pkg.Resolution.VerificationReportHash {
				return out, errors.New("resolution verification_report_hash does not match the recorded report")
			}
		}
	}
	var proofOverride *ProofOverrideInput
	if substantive {
		if record.Investigator == nil || record.Blind == nil || record.Challenge == nil || record.Verification == nil {
			return out, errors.New("a substantive agent decision requires investigator, blind, challenge and verification artifacts")
		}
		if err := ValidateAdversarialReviewBinding(record.Challenge.Review, record.Investigator.Assessment, record.Blind.Assessment); err != nil {
			return out, fmt.Errorf("adversarial review binding: %w", err)
		}
		challengeRun, err := challengeRunForRecord(*record.Challenge, record.ChallengeObservations)
		if err != nil {
			return out, err
		}
		if err := validateChallengeDisconfirmation(record.Challenge.Review, record.Investigator.Assessment, challengeRun); err != nil {
			return out, fmt.Errorf("adversarial challenge: %w", err)
		}
		// The override the resolver may apply is rebuilt from the same
		// archived Stage 0/investigation inputs replay reads, never from the
		// published verdict or certificate fields. Composition and the
		// independent gate then share one resolution-input assembly.
		proofOverride, err = readAgentProofOverride(dir, pkg, record.Investigator.Assessment,
			record.Investigator.Observations)
		if err != nil {
			return out, fmt.Errorf("proof override: %w", err)
		}
		if recomputed, err := recomputeAgentResolution(record, true, proofOverride); err != nil {
			return out, fmt.Errorf("resolution recomputation: %w", err)
		} else if hashCanonical(recomputed) != hashCanonical(pkg.Resolution) {
			return out, errors.New("recorded final resolution does not reproduce from its captured artifacts")
		}
		integrityOK, err := validateAgentEvidence(record, snapshot, substantive)
		if err != nil {
			return out, err
		}
		if record.State.EvidenceIntegrityValid != integrityOK {
			return out, errors.New("recorded evidence_integrity_valid does not match the captured evidence")
		}
	} else {
		if record.State.EvidenceIntegrityValid {
			return out, errors.New("terminal decision cannot claim valid evidence integrity")
		}
		ri := ResolutionInput{
			Mode:                   pkg.DecisionMode,
			FindingID:              pkg.FindingID,
			Scope:                  pkg.Scope,
			ArtifactsPersisted:     record.State.ArtifactsPersisted,
			ReviewerConfigured:     record.State.ReviewerConfigured,
			InputUnavailableReason: record.State.InputUnavailableReason,
			TechnicalFailureReason: record.State.TechnicalFailureReason,
		}
		if recomputed, err := ResolveAgentDecision(ri); err != nil {
			return out, fmt.Errorf("terminal resolution recomputation: %w", err)
		} else if hashCanonical(recomputed) != hashCanonical(pkg.Resolution) {
			return out, errors.New("recorded terminal resolution does not reproduce from its recorded state")
		}
	}

	// A v2 acquisition package must carry the same record and the selected
	// witness archive. The writer resolves every decisive reference in that
	// archive before anything is published; an unrelated probe is never
	// copied and a tampered payload is never accepted.
	if pkg.Acquisition != nil {
		if pkg.SchemaVersion != DecisionPackageV7SchemaVersion {
			return out, errors.New("only decision-package.v7 may carry an acquisition record")
		}
		if err := pkg.Acquisition.Validate(); err != nil {
			return out, fmt.Errorf("acquisition: %w", err)
		}
		if record.Acquisition != nil && hashCanonical(*record.Acquisition) != hashCanonical(*pkg.Acquisition) {
			return out, errors.New("recorded acquisition does not match the decision package")
		}
		if acquisitionSchemaUsesPrerequisiteWriter(pkg.Acquisition.SchemaVersion) {
			if record.AcquisitionArchive == nil {
				return out, errors.New("archived acquisition requires the selected witness archive")
			}
			rolePools, err := normalizeAcquisitionRolePools(agentRecordRolePools(record, pkg.RunID))
			if err != nil {
				return out, fmt.Errorf("acquisition role pools: %w", err)
			}
			if err := ValidateAcquisitionArchive(*pkg.Acquisition, *record.AcquisitionArchive, rolePools); err != nil {
				return out, fmt.Errorf("acquisition archive: %w", err)
			}
			dependency, derr := readStage0Dependency(dir)
			if derr != nil {
				return out, derr
			}
			symbols, serr := readStage0AdvisorySymbols(dir)
			if serr != nil {
				return out, serr
			}
			var affected []AffectedSymbol
			var profile *TriageProfile
			var requirements []PrerequisiteRequirement
			var binding *PrerequisiteRequirementBinding
			var releaseBinding *productbaffected.ReleasePackageScopeBinding
			if projection, perr := ReadInvestigationProjection(dir); perr != nil {
				return out, perr
			} else if projection != nil {
				affected = projection.AffectedSymbols
				profile = projection.Profile
				requirements = projection.Requirements
				binding = projection.RequirementBinding
				releaseBinding = cloneReleasePackageScopeBinding(projection.ReleaseScopeBinding)
			}
			findings, ferr := ParseFindings(bytes.NewReader(inputBytes))
			if ferr != nil || len(findings) != 1 {
				return out, errors.New("input.json does not carry exactly one finding for the v7 answer rebind")
			}
			measuredBuildHash, err := readStage0MeasuredBuildHash(dir, pkg.Acquisition.SchemaVersion)
			if err != nil {
				return out, err
			}
			inputs, ierr := ReadInvestigationInputs(dir)
			if ierr != nil {
				return out, ierr
			}
			advisoryRaw, aerr := publicationPrimaryAdvisory(inputs, findings[0].Finding.Vulnerability.IDs)
			if aerr != nil {
				return out, fmt.Errorf("v7 answer rebind: %w", aerr)
			}
			// The launcher authority is the independently archived blob
			// restored by ReadInvestigationInputs. The acquisition record and
			// its proof payload never supply authority.
			built, berr := rebuildV7AnswerFromRecord(record, pkg, snapshot.ContentHash, dependency, symbols,
				affected, profile, requirements, requestedDeploymentTarget(findings[0].Finding.Target),
				record.AcquisitionArchive, binding, releaseBinding, measuredBuildHash, advisoryRaw,
				inputs.LauncherAuthority, proofOverride)
			if berr != nil {
				return out, fmt.Errorf("v7 answer rebind: %w", berr)
			}
			if pkg.Triage == nil || hashCanonical(built) != hashCanonical(*pkg.Triage) {
				return out, errors.New("v7 primary answer does not reproduce from its captured payloads")
			}
		}
	}

	var sessions []AgentTranscript
	var artifacts []AgentArtifactRef

	if record.Investigator != nil {
		role, err := prepareAgentRole(*record.Investigator, SessionRoleInvestigator, SessionPhaseInvestigation, VerificationRoleInvestigator, manifest.State.ReviewerConfigured, manifest.Reviewer, true)
		if err != nil {
			return out, fmt.Errorf("investigator: %w", err)
		}
		doc := AgentRoleAssessmentDocument{
			SchemaVersion:           AgentRoleAssessmentSchemaVersion,
			RunID:                   pkg.RunID,
			FindingID:               pkg.FindingID,
			SessionID:               role.manifest.SessionID,
			Role:                    role.manifest.Role,
			Phase:                   role.manifest.Phase,
			AssessmentHash:          CanonicalAgentAssessmentHash(record.Investigator.Assessment),
			Assessment:              record.Investigator.Assessment,
			RawFinalHash:            artifactRawFinalHash(record.Investigator),
			AssessmentDerivation:    append([]string(nil), record.Investigator.AssessmentDerivation...),
			AssessmentIngressPolicy: record.Investigator.AssessmentIngressPolicy,
		}
		doc.Hash = CanonicalAgentRoleAssessmentHash(doc)
		if err := doc.Validate(); err != nil {
			return out, err
		}
		data, ref, err := agentFileFor(doc, AgentInvestigatorFileName, AgentRoleAssessmentSchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentInvestigatorFileName, schema: AgentRoleAssessmentSchemaVersion, data: data})
		role.manifest.AssessmentHash = doc.AssessmentHash
		role.manifest.Assessment = &ref
		manifest.Investigator = &role.manifest
		sessions = append(sessions, role.transcript)
		artifacts = append(artifacts, ref)
		out.files = append(out.files, role.observation...)
		artifacts = append(artifacts, role.manifest.Observations)
	}

	if record.Blind != nil {
		role := record.BlindArchive.role
		manifest.Blind = &role
		sessions = append(sessions, record.BlindArchive.transcript)
		artifacts = append(artifacts, record.BlindArchive.Document)
		artifacts = append(artifacts, record.BlindArchive.Observations)
	}

	if record.Verification != nil {
		data, ref, err := agentFileFor(*record.Verification, AgentVerificationFileName, VerificationReportSchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentVerificationFileName, schema: VerificationReportSchemaVersion, data: data})
		manifest.Verification = &ref
		manifest.VerificationReportHash = CanonicalVerificationReportHash(*record.Verification)
		artifacts = append(artifacts, ref)
	}
	if record.PreliminaryVerification != nil {
		if err := record.PreliminaryVerification.Validate(); err != nil {
			return out, fmt.Errorf("preliminary verification report: %w", err)
		}
		data, ref, err := agentFileFor(*record.PreliminaryVerification, AgentPreliminaryVerificationFileName, VerificationReportSchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentPreliminaryVerificationFileName, schema: VerificationReportSchemaVersion, data: data})
		manifest.PreliminaryVerification = &ref
		manifest.PreliminaryVerificationReportHash = CanonicalVerificationReportHash(*record.PreliminaryVerification)
		artifacts = append(artifacts, ref)
	}

	if record.Investigator != nil && record.Blind != nil && record.Challenge != nil && record.Verification != nil {
		revealVerification := *record.Verification
		if record.PreliminaryVerification != nil {
			revealVerification = *record.PreliminaryVerification
		}
		p := AgentRevealPacket{
			SchemaVersion:           AgentRevealPacketSchemaVersion,
			RunID:                   pkg.RunID,
			FindingID:               pkg.FindingID,
			ChallengeSessionID:      record.Challenge.SessionID,
			CandidateAssessmentHash: CanonicalAgentAssessmentHash(record.Investigator.Assessment),
			BlindAssessmentHash:     record.Blind.SealedHash,
			VerificationReportHash:  CanonicalVerificationReportHash(revealVerification),
			ChallengePromptHash:     record.Challenge.Session.PromptHash,
			CandidateJSONSHA256:     hashCanonical(record.Investigator.Assessment),
			BlindJSONSHA256:         hashCanonical(record.Blind.Assessment),
			VerificationJSONSHA256:  hashCanonical(revealVerification),
		}
		if p.ChallengePromptHash == "" {
			p.ChallengePromptHash = PromptHash(record.Challenge.Session.PromptInput.System, record.Challenge.Session.PromptInput.Messages)
		}
		p.Hash = CanonicalAgentRevealHash(p)
		if err := p.Validate(); err != nil {
			return out, err
		}
		data, ref, err := agentFileFor(p, AgentRevealFileName, AgentRevealPacketSchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentRevealFileName, schema: AgentRevealPacketSchemaVersion, data: data})
		manifest.Reveal = &ref
		artifacts = append(artifacts, ref)
	}

	if record.Challenge != nil {
		if record.Investigator == nil || record.Blind == nil {
			return out, errors.New("challenge artifacts require investigator and sealed blind results")
		}
		artifact := AgentSessionArtifact{
			Run: record.Challenge.Session, Observations: record.ChallengeObservations,
			CapturedSpans: record.ChallengeCapturedSpans, ObservationRunID: record.ChallengeObservationRunID,
		}
		role, err := prepareAgentRole(artifact, SessionRoleReviewer, SessionPhaseChallengeReview, "", manifest.State.ReviewerConfigured, manifest.Reviewer, false)
		if err != nil {
			return out, fmt.Errorf("challenge reviewer: %w", err)
		}
		if err := validateChallengeFinalContent(*record.Challenge, record.Investigator.Assessment, record.Blind.Assessment); err != nil {
			return out, err
		}
		reviewData, reviewRef, err := agentFileFor(record.Challenge.Review, AgentReviewFileName, AdversarialReviewSchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentReviewFileName, schema: AdversarialReviewSchemaVersion, data: reviewData})
		role.manifest.ReviewHash = CanonicalAdversarialReviewHash(record.Challenge.Review)
		role.manifest.RawReviewHash = record.Challenge.RawReviewHash
		role.manifest.ReviewDerivation = append([]string(nil), record.Challenge.ReviewDerivation...)
		manifest.Challenge = &role.manifest
		manifest.Review = &reviewRef
		manifest.AdversarialReviewHash = role.manifest.ReviewHash
		manifest.RawReviewHash = record.Challenge.RawReviewHash
		manifest.ReviewDerivation = append([]string(nil), record.Challenge.ReviewDerivation...)
		if record.Challenge.RawReviewHash != "" {
			rawData, rawRef, err := agentFileFor(record.Challenge.RawReview, AgentReviewRawFileName, AdversarialReviewSchemaVersion)
			if err != nil {
				return out, err
			}
			out.files = append(out.files, agentEncodedFile{path: AgentReviewRawFileName, schema: AdversarialReviewSchemaVersion, data: rawData})
			manifest.RawReview = &rawRef
			artifacts = append(artifacts, rawRef)
		}
		sessions = append(sessions, role.transcript)
		artifacts = append(artifacts, reviewRef)
		out.files = append(out.files, role.observation...)
		artifacts = append(artifacts, role.manifest.Observations)
	}

	if pkg.Recommendation != nil {
		if err := pkg.Recommendation.Validate(); err != nil {
			return out, fmt.Errorf("recommendation: %w", err)
		}
		data, ref, err := agentFileFor(*pkg.Recommendation, AgentRecommendationFileName, pkg.Recommendation.SchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentRecommendationFileName, schema: ref.SchemaVersion, data: data})
		manifest.Recommendation = &ref
		manifest.RecommendationHash = CanonicalRecommendationHash(*pkg.Recommendation)
		artifacts = append(artifacts, ref)
	}

	if pkg.Acquisition != nil {
		acquisitionData, acquisitionRef, err := agentFileFor(*pkg.Acquisition, AgentAcquisitionFileName, pkg.Acquisition.SchemaVersion)
		if err != nil {
			return out, err
		}
		out.files = append(out.files, agentEncodedFile{path: AgentAcquisitionFileName, schema: pkg.Acquisition.SchemaVersion, data: acquisitionData})
		manifest.Acquisition = &acquisitionRef
		manifest.AcquisitionHash = hashCanonical(*pkg.Acquisition)
		artifacts = append(artifacts, acquisitionRef)
		if acquisitionSchemaUsesPrerequisiteWriter(pkg.Acquisition.SchemaVersion) {
			if record.AcquisitionArchive == nil {
				return out, errors.New("archived acquisition requires the selected witness archive")
			}
			archiveSchema := record.AcquisitionArchive.SchemaVersion
			if archiveSchema == "" {
				archiveSchema = ObservationArchiveSchemaVersion
			}
			archiveData, archiveRef, err := agentFileFor(*record.AcquisitionArchive, AgentAcquisitionObsFileName, archiveSchema)
			if err != nil {
				return out, err
			}
			out.files = append(out.files, agentEncodedFile{path: AgentAcquisitionObsFileName, schema: archiveSchema, data: archiveData})
			manifest.AcquisitionObservations = &archiveRef
			manifest.AcquisitionArchiveHash = pkg.Acquisition.ArchiveHash
			artifacts = append(artifacts, archiveRef)
		}
	}

	resolutionData, resolutionRef, err := agentFileFor(pkg.Resolution, AgentResolutionFileName, FinalResolutionSchemaVersion)
	if err != nil {
		return out, err
	}
	out.files = append(out.files, agentEncodedFile{path: AgentResolutionFileName, schema: FinalResolutionSchemaVersion, data: resolutionData})
	manifest.Resolution = &resolutionRef
	manifest.FinalResolutionHash = hashCanonical(pkg.Resolution)
	artifacts = append(artifacts, resolutionRef)

	transcripts := AgentTranscriptsDocument{SchemaVersion: AgentTranscriptsSchemaVersion, Sessions: sessions}
	sort.Slice(transcripts.Sessions, func(i, j int) bool {
		if transcripts.Sessions[i].Role != transcripts.Sessions[j].Role {
			return transcripts.Sessions[i].Role < transcripts.Sessions[j].Role
		}
		return transcripts.Sessions[i].Phase < transcripts.Sessions[j].Phase
	})
	transcripts.Hash = CanonicalAgentTranscriptsHash(transcripts)
	if err := transcripts.Validate(); err != nil {
		return out, err
	}
	transcriptData, transcriptRef, err := agentFileFor(transcripts, AgentTranscriptsFileName, AgentTranscriptsSchemaVersion)
	if err != nil {
		return out, err
	}
	out.files = append(out.files, agentEncodedFile{path: AgentTranscriptsFileName, schema: AgentTranscriptsSchemaVersion, data: transcriptData})
	artifacts = append(artifacts, transcriptRef)

	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Path < artifacts[j].Path })
	manifest.Artifacts = artifacts
	manifest.Hash = CanonicalAgentManifestHash(manifest)
	if err := manifest.Validate(); err != nil {
		return out, err
	}
	if substantive {
		if manifest.Blind == nil || manifest.Review == nil || manifest.Verification == nil {
			return out, errors.New("substantive decision manifest is missing reviewer or verification artifacts")
		}
	}
	out.manifest = manifest
	out.doc = pkg
	return out, nil
}

func agentFileFor(value any, path, schema string) ([]byte, AgentArtifactRef, error) {
	data, err := encodeAgentDocument(value)
	if err != nil {
		return nil, AgentArtifactRef{}, err
	}
	ref, err := agentRefForBytes(path, schema, data)
	if err != nil {
		return nil, AgentArtifactRef{}, err
	}
	return data, ref, nil
}

func validateAgentBlindForRecord(blind BlindResult, findingID, runID string, observations []RecordedObservation, spans []CapturedSourceSpan) error {
	if err := blind.validateSealed(observations); err != nil {
		return fmt.Errorf("sealed blind: %w", err)
	}
	if blind.Assessment.FindingID != findingID {
		return fmt.Errorf("sealed blind finding %q does not match decision finding %q", blind.Assessment.FindingID, findingID)
	}
	if blind.SessionID == "" || blind.Session.Role != SessionRoleReviewer || blind.Session.Phase != SessionPhaseBlindReview {
		return errors.New("sealed blind must come from a blind reviewer session")
	}
	if blind.Session.SessionID != blind.SessionID {
		return errors.New("sealed blind session identity does not match its result")
	}
	if blind.PinnedCaseHash != blind.Session.PinnedCaseHash {
		return errors.New("sealed blind pinned case hash does not match its session")
	}
	if strings.TrimSpace(blind.Session.FinalContent) == "" {
		return errors.New("sealed blind final content is missing")
	}
	rawFinalHash := ContentHash(blind.Session.FinalContent)
	if strings.TrimSpace(blind.RawFinalHash) != "" && blind.RawFinalHash != rawFinalHash {
		return fmt.Errorf("sealed blind final content does not match its raw final hash")
	}
	if len(blind.AssessmentDerivation) > 0 && strings.TrimSpace(blind.RawFinalHash) == "" {
		return errors.New("sealed blind assessment derivation requires a raw final hash")
	}
	effective, derivation, err := DeriveEffectiveAssessment(
		[]byte(blind.Session.FinalContent), findingID, blind.AssessmentIngressPolicy, observations)
	if err != nil {
		return fmt.Errorf("sealed blind final content does not decode as assessment.v4: %w", err)
	}
	if CanonicalAgentAssessmentHash(effective) != blind.SealedHash {
		return errors.New("sealed blind final content does not match its sealed hash")
	}
	if !slices.Equal(derivation, blind.AssessmentDerivation) {
		return errors.New("sealed blind assessment derivation does not reproduce from its final content and recorded observations")
	}
	if _, _, err := prepareRoleObservations(blind.SessionID, runID, VerificationRoleBlindReviewer, observations); err != nil {
		return fmt.Errorf("sealed blind observations: %w", err)
	}
	for _, span := range spans {
		if err := span.Validate(); err != nil {
			return fmt.Errorf("sealed blind captured span: %w", err)
		}
	}
	return nil
}

func challengeRunForRecord(challenge ChallengeResult, observations []RecordedObservation) (SessionRun, error) {
	run := challenge.Session
	if run.SessionID == "" {
		return run, errors.New("challenge result session is missing")
	}
	store := &observationStore{observations: append([]RecordedObservation(nil), observations...)}
	namespace := &ObservationNamespace{stores: map[string]*observationStore{run.SessionID: store}}
	run.Observations = namespace.SessionView(run.SessionID)
	return run, nil
}

func validateChallengeFinalContent(challenge ChallengeResult, candidate, blind AgentAssessment) error {
	if strings.TrimSpace(challenge.Session.FinalContent) == "" {
		return errors.New("challenge reviewer has no recorded final content")
	}
	decoded, err := decodeAdversarialReviewDraft(challenge.Session.FinalContent)
	if err != nil {
		return fmt.Errorf("challenge final content does not decode as adversarial-review.v1: %w", err)
	}
	draft, ok := decoded.(adversarialReviewDraft)
	if !ok {
		return errors.New("challenge final content is not a reviewer draft")
	}
	raw := draft.review(CanonicalAgentAssessmentHash(candidate), CanonicalAgentAssessmentHash(blind))
	rawHash := CanonicalAdversarialReviewHash(raw)
	if challenge.RawReviewHash == "" {
		if !rawReviewIsZero(challenge.RawReview) || len(challenge.ReviewDerivation) != 0 {
			return errors.New("challenge artifact carries raw-review fields without a raw review hash")
		}
	} else {
		if rawHash != challenge.RawReviewHash {
			return errors.New("challenge review artifact does not reproduce from its final content (raw reviewer output)")
		}
		if hashCanonical(raw) != hashCanonical(challenge.RawReview) {
			return errors.New("challenge raw review artifact does not match the recorded raw review")
		}
	}
	effective, derivation, err := deriveEffectiveChallengeReview(raw, candidate, blind)
	if err != nil {
		return fmt.Errorf("challenge effective review cannot be derived: %w", err)
	}
	if hashCanonical(effective) != CanonicalAdversarialReviewHash(challenge.Review) {
		return errors.New("challenge review artifact does not reproduce from its final content and frozen hashes")
	}
	if challenge.RawReviewHash != "" && !slices.Equal(derivation, challenge.ReviewDerivation) {
		return errors.New("challenge review derivation does not reproduce from its final content and frozen hashes")
	}
	return nil
}

// prepareAgentRole validates one role session, builds its exact transcript
// and encodes its role-local observation archive. Observations are stamped
// with the owning session only when unattributed; a foreign attribution is a
// hard error, never a silent rehome.
func prepareAgentRole(
	artifact AgentSessionArtifact,
	role SessionRole,
	phase SessionPhase,
	verificationRole VerificationRole,
	reviewerConfigured bool,
	reviewer ReviewerConfig,
	requireAssessment bool,
) (agentRoleData, error) {
	var out agentRoleData
	run := artifact.Run
	if strings.TrimSpace(run.SessionID) == "" {
		return out, errors.New("session id is required")
	}
	if run.Role == "" {
		run.Role = role
	}
	if run.Phase == "" {
		run.Phase = phase
	}
	if run.Role != role || run.Phase != phase {
		return out, fmt.Errorf("session %q role/phase %s/%s does not match %s/%s", run.SessionID, run.Role, run.Phase, role, phase)
	}
	if requireAssessment || artifact.Assessment.SchemaVersion != "" {
		if err := ValidateAgentAssessment(artifact.Assessment); err != nil {
			return out, fmt.Errorf("session %q assessment: %w", run.SessionID, err)
		}
		if strings.TrimSpace(run.FinalContent) == "" {
			return out, fmt.Errorf("session %q has no final content for its assessment", run.SessionID)
		}
		if artifact.RawFinalHash != "" && artifact.RawFinalHash != ContentHash(run.FinalContent) {
			return out, fmt.Errorf("session %q raw final hash does not match its final content", run.SessionID)
		}
		if len(artifact.AssessmentDerivation) > 0 && strings.TrimSpace(artifact.RawFinalHash) == "" {
			return out, fmt.Errorf("session %q assessment derivation requires a raw final hash", run.SessionID)
		}
		finalObservations := artifact.Observations
		if finalObservations == nil {
			finalObservations = run.Observations.Observations()
		}
		effective, derivation, err := DeriveEffectiveAssessment(
			[]byte(run.FinalContent), artifact.Assessment.FindingID, artifact.AssessmentIngressPolicy, finalObservations)
		if err != nil {
			return out, fmt.Errorf("session %q final content does not decode as assessment.v4: %w", run.SessionID, err)
		}
		if CanonicalAgentAssessmentHash(effective) != CanonicalAgentAssessmentHash(artifact.Assessment) {
			return out, fmt.Errorf("session %q assessment does not match its final content", run.SessionID)
		}
		if !slices.Equal(derivation, artifact.AssessmentDerivation) {
			return out, fmt.Errorf("session %q assessment derivation does not reproduce from its final content", run.SessionID)
		}
	}
	transcript, err := buildAgentTranscript(run)
	if err != nil {
		return out, err
	}
	if reviewerConfigured {
		expected := reviewer.InvestigatorModel
		expectedFamily := reviewer.InvestigatorFamily
		if role == SessionRoleReviewer {
			expected = reviewer.ReviewerModel
			expectedFamily = reviewer.ReviewerFamily
		}
		if !strings.EqualFold(run.Provenance.RequestedModel, expected) ||
			!strings.EqualFold(run.Provenance.DeclaredFamily, expectedFamily) {
			return out, fmt.Errorf("session %q model %q/%q does not match the configured %q/%q",
				run.SessionID, run.Provenance.RequestedModel, run.Provenance.DeclaredFamily, expected, expectedFamily)
		}
	}
	observations := artifact.Observations
	if observations == nil {
		observations = run.Observations.Observations()
	}
	observations, keys, err := prepareRoleObservations(run.SessionID, artifact.ObservationRunID, verificationRole, observations)
	if err != nil {
		return out, err
	}
	spans := append([]CapturedSourceSpan(nil), artifact.CapturedSpans...)
	for _, span := range spans {
		if err := span.Validate(); err != nil {
			return out, fmt.Errorf("session %q captured span: %w", run.SessionID, err)
		}
	}
	observationData, err := encodeAgentObservationArchive(observations, spans)
	if err != nil {
		return out, fmt.Errorf("session %q observations: %w", run.SessionID, err)
	}
	observationPath := observationPathFor(role, phase)
	obsRef, err := agentRefForBytes(observationPath, ObservationArchiveSchemaVersion, observationData)
	if err != nil {
		return out, err
	}
	out.manifest = AgentRoleManifest{
		SessionID:        run.SessionID,
		Role:             run.Role,
		Phase:            run.Phase,
		ObservationRunID: artifact.ObservationRunID,
		Model:            transcript.Provenance,
		PromptHash:       transcript.PromptHash,
		PromptInputHash:  transcript.PromptInput.PromptHash,
		TranscriptHash:   transcript.TranscriptHash,
		ResponseHash:     transcript.ResponseHash,
		FinalHash:        transcript.FinalHash,
		Observations:     obsRef,
		ObservationKeys:  keys,
	}
	out.transcript = transcript
	out.spans = spans
	out.observation = []agentEncodedFile{{path: observationPath, schema: ObservationArchiveSchemaVersion, data: observationData}}
	return out, nil
}

func observationPathFor(role SessionRole, phase SessionPhase) string {
	if role == SessionRoleInvestigator {
		return AgentInvestigatorObsFileName
	}
	if phase == SessionPhaseBlindReview {
		return AgentBlindReviewerObsFileName
	}
	return AgentChallengeRevObsFileName
}

func buildAgentTranscript(run SessionRun) (AgentTranscript, error) {
	return buildAgentTranscriptChecked(run, true)
}

// buildDiagnosticAgentTranscript preserves a failed session's exact messages
// and provider provenance without the accepted-review model-binding gate. It
// is used only for diagnostic artifacts, never for publication.
func buildDiagnosticAgentTranscript(run SessionRun) (AgentTranscript, error) {
	return buildAgentTranscriptChecked(run, false)
}

func buildAgentTranscriptChecked(run SessionRun, checkModelBinding bool) (AgentTranscript, error) {
	if run.PromptInput.SchemaVersion == "" {
		run.PromptInput.SchemaVersion = PromptInputSchemaVersion
	}
	if run.PromptInput.SchemaVersion != PromptInputSchemaVersion {
		return AgentTranscript{}, fmt.Errorf("session %q prompt-input schema %q is not %s", run.SessionID, run.PromptInput.SchemaVersion, PromptInputSchemaVersion)
	}
	if run.SystemPrompt != "" && run.SystemPrompt != run.PromptInput.System {
		return AgentTranscript{}, fmt.Errorf("session %q system prompt does not match its prompt input", run.SessionID)
	}
	wantPrompt := PromptHash(run.PromptInput.System, run.PromptInput.Messages)
	if run.PromptInput.PromptHash == "" {
		run.PromptInput.PromptHash = wantPrompt
	}
	if run.PromptInput.PromptHash != wantPrompt {
		return AgentTranscript{}, fmt.Errorf("session %q prompt-input hash does not reproduce", run.SessionID)
	}
	if err := run.PromptInput.Validate(); err != nil {
		return AgentTranscript{}, fmt.Errorf("session %q prompt-input: %w", run.SessionID, err)
	}
	if run.PromptHash != "" && run.PromptHash != wantPrompt {
		return AgentTranscript{}, fmt.Errorf("session %q prompt hash does not reproduce", run.SessionID)
	}
	if len(run.Messages) < len(run.PromptInput.Messages) {
		return AgentTranscript{}, fmt.Errorf("session %q transcript is shorter than its initial prompt", run.SessionID)
	}
	for i := range run.PromptInput.Messages {
		if hashCanonical(run.Messages[i]) != hashCanonical(run.PromptInput.Messages[i]) {
			return AgentTranscript{}, fmt.Errorf("session %q initial message %d drifts from prompt-input", run.SessionID, i)
		}
	}
	wantFinal := ContentHash(run.FinalContent)
	if run.FinalHash != "" && run.FinalHash != wantFinal {
		return AgentTranscript{}, fmt.Errorf("session %q final hash does not reproduce", run.SessionID)
	}
	if run.ResponseHash != "" && run.ResponseHash != wantFinal {
		return AgentTranscript{}, fmt.Errorf("session %q response hash does not reproduce", run.SessionID)
	}
	messageBytes, err := json.Marshal(run.Messages)
	if err != nil {
		return AgentTranscript{}, err
	}
	wantTranscript := hashBytes(messageBytes)
	if run.TranscriptHash != "" && run.TranscriptHash != wantTranscript {
		return AgentTranscript{}, fmt.Errorf("session %q transcript hash does not reproduce", run.SessionID)
	}
	provenance := run.Provenance
	if provenance.SessionID == "" {
		provenance.SessionID = run.SessionID
	}
	if provenance.Role == "" {
		provenance.Role = run.Role
	}
	if provenance.Phase == "" {
		provenance.Phase = run.Phase
	}
	if provenance.SessionID != run.SessionID || provenance.Role != run.Role || provenance.Phase != run.Phase {
		return AgentTranscript{}, fmt.Errorf("session %q model provenance is not bound to it", run.SessionID)
	}
	if strings.TrimSpace(provenance.RequestedModel) == "" || strings.TrimSpace(provenance.DeclaredFamily) == "" {
		return AgentTranscript{}, fmt.Errorf("session %q model identity/family is missing", run.SessionID)
	}
	if checkModelBinding {
		for i, exchange := range provenance.Exchanges {
			if exchange.RequestedModel != "" && !strings.EqualFold(exchange.RequestedModel, provenance.RequestedModel) {
				return AgentTranscript{}, fmt.Errorf("session %q exchange %d requests model %q, not %q", run.SessionID, i, exchange.RequestedModel, provenance.RequestedModel)
			}
			if exchange.ReturnedModel != "" && !strings.EqualFold(exchange.ReturnedModel, provenance.RequestedModel) {
				return AgentTranscript{}, fmt.Errorf("session %q exchange %d returned model %q, not %q", run.SessionID, i, exchange.ReturnedModel, provenance.RequestedModel)
			}
		}
	}
	return AgentTranscript{
		SessionID:        run.SessionID,
		Role:             run.Role,
		Phase:            run.Phase,
		SystemPrompt:     run.PromptInput.System,
		PromptInput:      run.PromptInput,
		Messages:         append([]llm.ChatMessage(nil), run.Messages...),
		FinalContent:     run.FinalContent,
		PromptHash:       wantPrompt,
		ResponseHash:     wantFinal,
		FinalHash:        wantFinal,
		TranscriptHash:   wantTranscript,
		PinnedCaseHash:   run.PinnedCaseHash,
		Steps:            run.Steps,
		ProviderAttempts: run.ProviderAttempts,
		ToolCalls:        run.ToolCalls,
		SourceBytes:      run.SourceBytes,
		ErrorClass:       run.ErrorClass,
		Provenance:       provenance,
	}, nil
}

// prepareRoleObservations stamps empty role/session ownership onto the owning
// session and rejects every foreign attribution. An observation is never
// moved from one role or session to another to make a reference resolve.
// agentRecordRolePools rebuilds the manifest-bound role pools from a run
// record. It never invents ownership: the session identity comes from the
// recorded role artifact, and the run namespace from the verified envelope.
func agentRecordRolePools(record AgentRunRecord, runID string) []AcquisitionRolePool {
	var pools []AcquisitionRolePool
	if record.Investigator != nil {
		observations := record.Investigator.Observations
		if observations == nil {
			observations = record.Investigator.Run.Observations.Observations()
		}
		pools = append(pools, AcquisitionRolePool{
			Owner: VerificationRoleInvestigator, SessionRole: SessionRoleInvestigator, Phase: SessionPhaseInvestigation,
			SessionID: record.Investigator.Run.SessionID, RunID: runID,
			Observations: append([]RecordedObservation(nil), observations...),
		})
	}
	if record.Blind != nil {
		pools = append(pools, AcquisitionRolePool{
			Owner: VerificationRoleBlindReviewer, SessionRole: SessionRoleReviewer, Phase: SessionPhaseBlindReview,
			SessionID: record.Blind.SessionID, RunID: runID,
			Observations: append([]RecordedObservation(nil), record.BlindObservations...),
		})
	}
	if record.Challenge != nil {
		pools = append(pools, AcquisitionRolePool{
			Owner: VerificationRoleChallengeReviewer, SessionRole: SessionRoleReviewer, Phase: SessionPhaseChallengeReview,
			SessionID: record.Challenge.SessionID, RunID: runID,
			Observations: append([]RecordedObservation(nil), record.ChallengeObservations...),
		})
	}
	return pools
}

func prepareRoleObservations(sessionID, runID string, role VerificationRole, in []RecordedObservation) ([]RecordedObservation, []AgentObservationKey, error) {
	out := make([]RecordedObservation, 0, len(in))
	seen := map[string]bool{}
	for _, o := range in {
		if strings.TrimSpace(o.ID) == "" {
			return nil, nil, fmt.Errorf("session %q has an observation without id", sessionID)
		}
		if seen[o.ID] {
			return nil, nil, fmt.Errorf("session %q repeats observation id %q", sessionID, o.ID)
		}
		seen[o.ID] = true
		if o.Role != "" && role != "" && o.Role != role {
			return nil, nil, fmt.Errorf("observation %q belongs to role %q, not %s", o.ID, o.Role, role)
		}
		if o.Role != "" && role == "" {
			return nil, nil, fmt.Errorf("observation %q carries verification role %q in a session without one", o.ID, o.Role)
		}
		if o.SessionID != "" && o.SessionID != sessionID {
			return nil, nil, fmt.Errorf("observation %q belongs to session %q, not %q", o.ID, o.SessionID, sessionID)
		}
		if runID != "" && o.RunID != "" && o.RunID != runID {
			return nil, nil, fmt.Errorf("observation %q belongs to run %q, not %q", o.ID, o.RunID, runID)
		}
		if o.DataSHA256 != "" && len(o.Payload) == 0 {
			return nil, nil, fmt.Errorf("observation %q has a data hash but no payload to archive", o.ID)
		}
		if len(o.Payload) > 0 && o.DataSHA256 == "" {
			o.DataSHA256 = hashBytes(compactPayload(o.Payload))
		}
		if role != "" {
			o.Role = role
		}
		o.SessionID = sessionID
		if runID != "" {
			o.RunID = runID
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	keys := make([]AgentObservationKey, 0, len(out))
	for _, o := range out {
		keys = append(keys, AgentObservationKey{SessionID: sessionID, ObservationID: o.ID, DataSHA256: o.DataSHA256})
	}
	return out, keys, nil
}

func encodeAgentObservationArchive(observations []RecordedObservation, spans []CapturedSourceSpan) ([]byte, error) {
	archive := ObservationArchive{
		SchemaVersion: ObservationArchiveSchemaVersion,
		Payloads:      map[string]json.RawMessage{},
	}
	seen := map[string]bool{}
	for _, o := range observations {
		if o.ID != "" && seen[o.ID] {
			continue
		}
		seen[o.ID] = true
		archive.projectPayload(&o)
		archive.Observations = append(archive.Observations, o)
	}
	for _, span := range spans {
		if err := archive.AddSourceSpan(span); err != nil {
			return nil, err
		}
	}
	if err := archive.validateSourceSpans(); err != nil {
		return nil, err
	}
	return encodeAgentDocument(archive)
}

// NormalizeObservationEvidenceQuotes applies the one code-owned repair to a
// decoded role assessment: an observation's quote is optional, so a supplied
// quote that does not occur in that observation's recorded payload is dropped
// instead of spending a model repair turn or discarding the observation. The
// locator, evidence id, kind and sha256 are retained, and every drop is
// returned as a deterministic diagnostic. Source, file, advisory, component,
// revision and artifact citations are never changed: a source_span quote
// remains a hard requirement and is still verified byte-for-byte by
// ValidateRoleEvidence.
//
// A locator that does not resolve to this session's observation is left
// untouched so the shared validator still rejects foreign or missing
// observations. The scan is one pass over the assessment evidence; it never
// rewrites claims, verdicts, confidence or the assessment hash inputs beyond
// the dropped quote.
func NormalizeObservationEvidenceQuotes(assessment AgentAssessment, observations []RecordedObservation) (AgentAssessment, []string) {
	var diagnostics []string
	cloned := false
	for i := range assessment.Evidence {
		ev := assessment.Evidence[i]
		locator := strings.TrimSpace(ev.Locator)
		if _, isObservation := ObservationLocatorID(locator); !isObservation {
			continue
		}
		if strings.TrimSpace(ev.Quote) == "" {
			continue
		}
		obs, ok := FindRecordedObservation(observations, locator)
		if !ok || observationPayloadContainsQuote(obs.Payload, ev.Quote) {
			continue
		}
		if !cloned {
			assessment.Evidence = append([]EvidenceRef(nil), assessment.Evidence...)
			cloned = true
		}
		assessment.Evidence[i].Quote = ""
		diagnostics = append(diagnostics, fmt.Sprintf(
			"evidence %q: dropped optional observation quote that does not occur in the recorded payload of observation %q; locator and data hash retained",
			ev.ID, obs.ID))
	}
	return assessment, diagnostics
}

// observationPayloadContainsQuote reports whether the quote occurs in the
// observation payload in either its recorded bytes or canonical compact form.
// The archive is persisted with indentation while live tool payloads are
// compact; comparing only the recorded bytes would make the same quote valid
// in the live session and invalid after an archive reload. This still requires
// the exact quote text, never a status/coverage summary.
func observationPayloadContainsQuote(payload json.RawMessage, quote string) bool {
	if quote == "" {
		return false
	}
	if strings.Contains(string(payload), quote) {
		return true
	}
	return strings.Contains(string(compactPayload(payload)), quote)
}

// ValidateRoleEvidence re-derives the exact quote and observation bindings
// for one role assessment. It is the single evidence rule shared by live
// role acceptance, blind sealing, the writer's publication gate and replay:
//   - an observation locator must resolve in this role/session archive, and a
//     supplied quote must occur in that exact payload;
//   - source evidence requires a verbatim quote, except a whole-file identity
//     citation (kind "file", bare path);
//   - the cited span must exist, be declared by the snapshot and contain the
//     quote verbatim.
//
// Offline callers pass the captured spans; live callers pass nil and let the
// same span validator read the pinned snapshot, never an unrelated tree.
// It never fills or rewrites evidence.
func ValidateRoleEvidence(
	ctx context.Context,
	name string,
	assessment AgentAssessment,
	snapshot SnapshotManifest,
	observations []RecordedObservation,
	spans []CapturedSourceSpan,
	sessionID string,
	runID string,
	offline bool,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	out := make([]RecordedObservation, 0, len(observations))
	for _, o := range observations {
		if o.SessionID != "" && o.SessionID != sessionID {
			return fmt.Errorf("%s observation %q belongs to session %q, not %q", name, o.ID, o.SessionID, sessionID)
		}
		if runID != "" && o.RunID != "" && o.RunID != runID {
			return fmt.Errorf("%s observation %q belongs to run %q, not %q", name, o.ID, o.RunID, runID)
		}
		out = append(out, o)
	}
	for _, ev := range assessment.Evidence {
		loc := strings.TrimSpace(ev.Locator)
		if loc == "" {
			return fmt.Errorf("%s evidence %q has no locator", name, ev.ID)
		}
		if _, isObservation := ObservationLocatorID(loc); isObservation {
			obs, ok := FindRecordedObservation(out, loc)
			if !ok {
				return fmt.Errorf("%s evidence %q cites observation %q that the role session did not record", name, ev.ID, loc)
			}
			if strings.TrimSpace(ev.Quote) != "" && !observationPayloadContainsQuote(obs.Payload, ev.Quote) {
				return fmt.Errorf("%s evidence %q: quoted text does not occur in the captured observation payload; quote exact observation `data` payload text, or omit the quote (coverage/status summaries are not payload bytes)", name, ev.ID)
			}
			continue
		}
		if !IsSourceEvidence(ev.Kind, loc) {
			continue
		}
		canon, known := evidenceKindAliases[normalizeKind(ev.Kind)]
		fileIdentityOnly := known && canon == kindFile && strings.TrimSpace(ev.Quote) == ""
		if strings.TrimSpace(ev.Quote) == "" && !fileIdentityOnly {
			return fmt.Errorf("%s source evidence %q requires a verbatim quote; quote the exact cited lines or cite a whole file with kind \"file\" and its sha256", name, ev.ID)
		}
		rc, err := ValidateEvidenceSpan(ctx, snapshot, ev, spans, offline)
		if err != nil {
			return fmt.Errorf("%s evidence %q: %w", name, ev.ID, err)
		}
		if rc.Status != FactValid {
			return fmt.Errorf("%s evidence %q: %s", name, ev.ID, rc.Reason)
		}
		if !rc.QuoteVerified && !fileIdentityOnly {
			return fmt.Errorf("%s evidence %q: quotation was not verified against captured bytes", name, ev.ID)
		}
	}
	return nil
}

// validateAgentEvidence re-derives the exact quote/observation bindings from
// the captured artifacts. It is shared by the writer's publication gate and
// by replay; neither path reads a working tree or a live source.
func validateAgentEvidence(record AgentRunRecord, snapshot SnapshotManifest, substantive bool) (bool, error) {
	if !substantive {
		return false, nil
	}
	ctx := context.Background()
	if err := ValidateRoleEvidence(ctx, "investigator", record.Investigator.Assessment, snapshot, record.Investigator.Observations, record.Investigator.CapturedSpans, record.Investigator.Run.SessionID, record.Investigator.ObservationRunID, true); err != nil {
		return false, err
	}
	if err := ValidateRoleEvidence(ctx, "blind reviewer", record.Blind.Assessment, snapshot, record.BlindObservations, record.BlindCapturedSpans, record.Blind.SessionID, record.BlindObservationRunID, true); err != nil {
		return false, err
	}
	return true, nil
}

// verifyAgentManifestArtifacts is the publication gate: every referenced
// artifact must exist, hash to its recorded bytes and decode as the schema the
// reference names.
func verifyAgentManifestArtifacts(dir string, manifest AgentManifest) error {
	for _, pin := range []struct{ name, hash string }{
		{InvestigationInputsArtifactName, manifest.InvestigationProjectionHash},
		{"stage0.json", manifest.Stage0DocumentHash},
	} {
		if pin.hash == "" {
			continue
		}
		data, err := readContainedRegularFile(dir, pin.name)
		if err != nil {
			return fmt.Errorf("%s: %w", pin.name, err)
		}
		if hashBytes(data) != pin.hash {
			return fmt.Errorf("%s does not match its manifest hash", pin.name)
		}
	}
	if err := manifest.Validate(); err != nil {
		return err
	}
	for _, ref := range manifest.Artifacts {
		data, err := readContainedRegularFile(dir, ref.Path)
		if err != nil {
			return fmt.Errorf("referenced artifact %q is missing or not a contained regular file: %w", ref.Path, err)
		}
		if int64(len(data)) != ref.Size {
			return fmt.Errorf("referenced artifact %q size %d does not match recorded %d", ref.Path, len(data), ref.Size)
		}
		if hashBytes(data) != ref.SHA256 {
			return fmt.Errorf("referenced artifact %q sha256 does not match its recorded bytes", ref.Path)
		}
		if err := verifyAgentArtifactContent(ref, data); err != nil {
			return fmt.Errorf("referenced artifact %q: %w", ref.Path, err)
		}
	}
	return nil
}

func verifyAgentArtifactContent(ref AgentArtifactRef, data []byte) error {
	switch ref.SchemaVersion {
	case AgentTranscriptsSchemaVersion:
		var doc AgentTranscriptsDocument
		if err := strictAgentJSON(data, &doc); err != nil {
			return err
		}
		return doc.Validate()
	case AgentRoleAssessmentSchemaVersion:
		var doc AgentRoleAssessmentDocument
		if err := strictAgentJSON(data, &doc); err != nil {
			return err
		}
		return doc.Validate()
	case AgentSealedBlindSchemaVersion:
		var doc AgentSealedBlindDocument
		if err := strictAgentJSON(data, &doc); err != nil {
			return err
		}
		return doc.Validate()
	case AgentRevealPacketSchemaVersion:
		var doc AgentRevealPacket
		if err := strictAgentJSON(data, &doc); err != nil {
			return err
		}
		return doc.Validate()
	case AdversarialReviewSchemaVersion:
		if ref.Path == AgentReviewRawFileName {
			// The raw artifact is model evidence, not an effective acceptance:
			// it may retain remaining uncertainties or a material unresolved
			// finding that code normalizes only in the effective review.
			_, err := decodeRawAdversarialReview(data)
			return err
		}
		var review AdversarialReview
		if err := strictAgentJSON(data, &review); err != nil {
			return err
		}
		return review.Validate()
	case VerificationReportSchemaVersion:
		var report VerificationReport
		if err := strictAgentJSON(data, &report); err != nil {
			return err
		}
		return report.Validate()
	case FinalResolutionSchemaVersion:
		var resolution FinalResolution
		if err := strictAgentJSON(data, &resolution); err != nil {
			return err
		}
		return resolution.Validate()
	case RecommendationSchemaVersionV4, RecommendationSchemaVersion, RecommendationSchemaVersionV2, RecommendationSchemaVersionV1:
		var recommendation RecommendationArtifact
		if err := strictAgentJSON(data, &recommendation); err != nil {
			return err
		}
		return recommendation.Validate()
	case EvidenceAcquisitionSchemaVersionV4, EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV1:
		var acquisition EvidenceAcquisition
		if err := strictAgentJSON(data, &acquisition); err != nil {
			return err
		}
		return acquisition.Validate()
	case ObservationArchiveSchemaVersion, AcquisitionObservationArchiveSchemaVersion:
		var archive ObservationArchive
		if err := json.Unmarshal(data, &archive); err != nil {
			return err
		}
		if archive.SchemaVersion != ref.SchemaVersion {
			return fmt.Errorf("schema_version %q is not %s", archive.SchemaVersion, ref.SchemaVersion)
		}
		if archive.SchemaVersion == AcquisitionObservationArchiveSchemaVersion {
			for _, obs := range archive.Observations {
				if obs.Key == nil || !obs.Key.Complete() {
					return fmt.Errorf("acquisition observation %q has no complete v4 key", obs.ID)
				}
				if obs.Key.ObservationID != obs.ID || obs.Key.Tool != obs.Tool {
					return fmt.Errorf("acquisition observation %q key does not match its entry", obs.ID)
				}
			}
		}
		if err := archive.resolvePayloads(); err != nil {
			return err
		}
		return archive.validateSourceSpans()
	default:
		return fmt.Errorf("unsupported agent artifact schema_version %q", ref.SchemaVersion)
	}
}

func strictAgentJSON(data []byte, value any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing data after the JSON document")
		}
		return fmt.Errorf("trailing data after the JSON document: %w", err)
	}
	return nil
}

func validateAgentDecisionAgainstManifest(pkg AgentDecisionPackage, manifest AgentManifest) error {
	if pkg.RunID != manifest.RunID || pkg.FindingID != manifest.FindingID {
		return errors.New("decision run/finding identity does not match the manifest")
	}
	if pkg.DecisionMode != manifest.DecisionMode {
		return errors.New("decision_mode does not match the manifest")
	}
	if !sameDecisionScope(pkg.Scope, manifest.Scope) {
		return errors.New("decision scope does not match the manifest")
	}
	r := pkg.Resolution
	if r.InvestigatorAssessmentHash != "" {
		if manifest.Investigator == nil || r.InvestigatorAssessmentHash != manifest.Investigator.AssessmentHash {
			return errors.New("resolution investigator_assessment_hash does not match the manifest")
		}
	}
	if r.BlindAssessmentHash != "" {
		if manifest.Blind == nil || r.BlindAssessmentHash != manifest.Blind.AssessmentHash {
			return errors.New("resolution blind_assessment_hash does not match the manifest")
		}
	}
	if r.AdversarialReviewHash != "" {
		if manifest.Challenge == nil || r.AdversarialReviewHash != manifest.AdversarialReviewHash ||
			r.AdversarialReviewHash != manifest.Challenge.ReviewHash {
			return errors.New("resolution adversarial_review_hash does not match the manifest")
		}
	}
	if r.VerificationReportHash != "" {
		if manifest.Verification == nil || r.VerificationReportHash != manifest.VerificationReportHash {
			return errors.New("resolution verification_report_hash does not match the manifest")
		}
	}
	if hashCanonical(r) != manifest.FinalResolutionHash {
		return errors.New("final resolution content hash does not match the manifest")
	}
	if pkg.Acquisition != nil {
		if acquisitionSchemaUsesPrerequisiteWriter(pkg.Acquisition.SchemaVersion) {
			if manifest.Acquisition == nil || manifest.AcquisitionHash == "" {
				return errors.New("acquisition artifact is missing from the manifest")
			}
			if hashCanonical(*pkg.Acquisition) != manifest.AcquisitionHash {
				return errors.New("acquisition content hash does not match the manifest")
			}
			if manifest.AcquisitionObservations == nil || manifest.AcquisitionArchiveHash == "" {
				return errors.New("acquisition observation archive is missing from the manifest")
			}
			if pkg.Acquisition.ArchiveHash != manifest.AcquisitionArchiveHash {
				return errors.New("acquisition archive hash does not match the manifest")
			}
		} else if manifest.Acquisition != nil && hashCanonical(*pkg.Acquisition) != manifest.AcquisitionHash {
			return errors.New("historical acquisition content hash does not match the manifest")
		}
	} else if manifest.Acquisition != nil || manifest.AcquisitionObservations != nil {
		return errors.New("manifest carries an acquisition record the decision does not")
	}
	if pkg.Recommendation != nil {
		if manifest.Recommendation == nil || manifest.RecommendationHash == "" {
			return errors.New("recommendation artifact is missing from the manifest")
		}
		if CanonicalRecommendationHash(*pkg.Recommendation) != manifest.RecommendationHash {
			return errors.New("recommendation content hash does not match the manifest")
		}
	} else if manifest.Recommendation != nil {
		return errors.New("manifest carries a recommendation the decision does not")
	}
	return nil
}

func terminalAgentOutcome(outcome ResolutionOutcome) bool {
	return outcome == ResolutionOutcomeFailed || outcome == ResolutionOutcomeInputUnavailable
}

// substantiveAgentPackage reports whether the package carries a real
// investigation/review result. An acquisition-supported ANSWERED headline
// remains substantive even when its resolution is operationally terminal;
// only a terminal package with no answered headline is exempt from the role
// artifact and hash checks.
func substantiveAgentPackage(pkg AgentDecisionPackage) bool {
	return !terminalAgentOutcome(pkg.Resolution.Outcome) ||
		(pkg.Triage != nil && pkg.Triage.Status == TriageStatusAnswered)
}
