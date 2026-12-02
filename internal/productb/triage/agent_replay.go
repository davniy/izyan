package triage

// This file implements the isolated, authority-preserving replay of an
// LLM-first decision-package.v5 run. Replay reads only the recorded run
// directory: it never calls a model, opens a network connection, resolves a
// ref or reads the repository the snapshot names. It verifies every manifest
// artifact byte, rebuilds the role transcripts and assessments from those
// bytes, re-runs the deterministic verifier against the recorded role-local
// evidence, re-composes the final resolution through the same pure gate, and
// compares the result with the published decision.
//
// Replay is an audit operation, not a new decision. It creates no
// authorization, no executable action and no human decision; its output is
// agent-replay.json plus an append-only agent_replay audit event.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/llm"
	productbaffected "github.com/davniy/izyan/internal/productb/affected"
)

// AgentReplaySchemaVersion is the schema of agent-replay.json.
const AgentReplaySchemaVersion = "agent-replay.v1"

// CanonicalAgentFinalResolutionHash is the semantic identity of a
// code-composed final resolution. It excludes no fields: unlike the report
// and manifest wrappers, FinalResolution has no stored self-hash.
func CanonicalAgentFinalResolutionHash(r FinalResolution) string {
	return hashCanonical(r)
}

const (
	AgentReplayFileName         = "agent-replay.json"
	AgentReplayMarkdownFileName = "agent-replay.md"
)

// ErrHistoricalAgentSchema names the refusal to replay a v3/v4 decision
// through the LLM-first path. Those packages are history: they carry no
// role/session provenance and must never be upgraded into a v5 replay.
var ErrHistoricalAgentSchema = errors.New("agenttriage: historical decision schema has no multi-agent provenance")

// ErrAgentReplayRequired names the refusal of the legacy v3/v4 replay path
// when it encounters decision-package.v5. The caller must use
// PrepareAgentReplay, which verifies role/session provenance and never creates
// a human decision or executable action.
var ErrAgentReplayRequired = errors.New("agenttriage: decision-package.v5 requires the LLM-first agent replay path")

// AgentReplayOptions configures PrepareAgentReplay. Verifier is mandatory for
// any substantive decision: replay re-runs deterministic claim verification
// against the recorded role-local evidence. Production wires
// verify.AssessmentVerifier{Offline: true}; terminal FAILED /
// INPUT_UNAVAILABLE runs need no verifier.
type AgentReplayOptions struct {
	Verifier ClaimVerifier
}

// AgentReplayCheck is one named replay assertion.
type AgentReplayCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// AgentReplaySession is the hash-only projection of one verified role
// session in a replay report.
type AgentReplaySession struct {
	SessionID      string `json:"session_id"`
	Role           string `json:"role"`
	Phase          string `json:"phase"`
	RequestedModel string `json:"requested_model"`
	DeclaredFamily string `json:"declared_family"`
	PromptHash     string `json:"prompt_hash"`
	TranscriptHash string `json:"transcript_hash"`
	FinalHash      string `json:"final_hash"`
	AssessmentHash string `json:"assessment_hash,omitempty"`
	ReviewHash     string `json:"review_hash,omitempty"`
}

// AgentReplayReport is the in-memory result of PrepareAgentReplay and the
// persisted content of agent-replay.json. Manifest and Decision are retained
// for the writer/auditor but excluded from the encoded document; the report
// itself carries their hashes and the verified resolution.
type AgentReplayReport struct {
	SchemaVersion          string `json:"schema_version"`
	ReplayRunID            string `json:"replay_run_id,omitempty"`
	SourceRunID            string `json:"source_run_id"`
	FindingID              string `json:"finding_id"`
	SourceDir              string `json:"source_dir"`
	DecisionMode           string `json:"decision_mode"`
	ManifestHash           string `json:"manifest_hash"`
	DecisionHash           string `json:"decision_hash"`
	ResolutionHash         string `json:"resolution_hash"`
	VerificationReportHash string `json:"verification_report_hash,omitempty"`
	AdversarialReviewHash  string `json:"adversarial_review_hash,omitempty"`
	InputHash              string `json:"input_hash,omitempty"`
	SnapshotHash           string `json:"snapshot_hash,omitempty"`
	// Triage is the recomputed primary answer for a decision-package.v6/v7
	// source run. Historical v5 replays leave it nil.
	Triage *TriageAnswer `json:"triage,omitempty"`
	// AcquisitionHash is the recorded v7 acquisition identity. Replay reads
	// the record; it never executes a probe.
	AcquisitionHash string `json:"acquisition_hash,omitempty"`
	// RecordedRecommendation is the historical recommendation.v1/v2 answer
	// when the replay has no v6 triage object. It is labeled historical and
	// is never recomputed into a new answer.
	RecordedRecommendation *RecommendationArtifact `json:"recorded_recommendation,omitempty"`
	Resolution             FinalResolution         `json:"resolution"`
	Sessions               []AgentReplaySession    `json:"sessions,omitempty"`
	Artifacts              []AgentArtifactRef      `json:"artifacts,omitempty"`
	Checks                 []AgentReplayCheck      `json:"checks,omitempty"`
	Limitations            []string                `json:"limitations,omitempty"`
	// RecordedAuthorized and RecordedAction describe what the source run
	// actually published. The three Created flags below are always false:
	// replay itself creates no authority, action or human decision.
	RecordedAuthorized      bool   `json:"recorded_authorized"`
	RecordedAction          string `json:"recorded_action,omitempty"`
	AuthorizationCreated    bool   `json:"authorization_created"`
	ExecutableActionCreated bool   `json:"executable_action_created"`
	HumanDecisionCreated    bool   `json:"human_decision_created"`
	ModelCalls              int    `json:"model_calls"`
	NetworkCalls            int    `json:"network_calls"`
	LiveSourceCalls         int    `json:"live_source_calls"`
	GeneratedAt             string `json:"generated_at,omitempty"`
	Hash                    string `json:"hash"`

	Manifest AgentManifest        `json:"-"`
	Decision AgentDecisionPackage `json:"-"`
}

// CanonicalAgentReplayHash excludes the stored report hash.
func CanonicalAgentReplayHash(r AgentReplayReport) string {
	r.Hash = ""
	return hashCanonical(r)
}

// Validate checks a persisted replay report. It refuses any report that
// claims replay created authority, an executable action or a human decision,
// or that claims a live call.
func (r AgentReplayReport) Validate() error {
	if r.SchemaVersion != AgentReplaySchemaVersion {
		return fmt.Errorf("invalid agent replay schema_version %q", r.SchemaVersion)
	}
	if strings.TrimSpace(r.SourceRunID) == "" || strings.TrimSpace(r.FindingID) == "" {
		return errors.New("agent replay source_run_id and finding_id are required")
	}
	if strings.TrimSpace(r.ManifestHash) == "" || strings.TrimSpace(r.DecisionHash) == "" ||
		strings.TrimSpace(r.ResolutionHash) == "" {
		return errors.New("agent replay manifest, decision and resolution hashes are required")
	}
	if err := r.Resolution.Validate(); err != nil {
		return fmt.Errorf("agent replay resolution: %w", err)
	}
	if hashCanonical(r.Resolution) != r.ResolutionHash {
		return errors.New("agent replay resolution hash does not match its content")
	}
	if r.AdversarialReviewHash != "" && r.Resolution.AdversarialReviewHash != "" && r.AdversarialReviewHash != r.Resolution.AdversarialReviewHash {
		return errors.New("agent replay adversarial review hash does not match the recorded resolution")
	}
	if r.VerificationReportHash != "" && r.Resolution.VerificationReportHash != "" && r.VerificationReportHash != r.Resolution.VerificationReportHash {
		return errors.New("agent replay verification report hash does not match the recorded resolution")
	}
	if r.AuthorizationCreated || r.ExecutableActionCreated || r.HumanDecisionCreated {
		return errors.New("agent replay must not create authorization, an executable action or a human decision")
	}
	if r.ModelCalls != 0 || r.NetworkCalls != 0 || r.LiveSourceCalls != 0 {
		return errors.New("agent replay must not call a model, the network or a live source")
	}
	if strings.TrimSpace(r.Hash) == "" || r.Hash != CanonicalAgentReplayHash(r) {
		return errors.New("agent replay hash does not match its content")
	}
	return nil
}

// AgentReplayAudit is the hash-only audit projection of one agent replay.
type AgentReplayAudit struct {
	ReplayHash              string `json:"replay_hash"`
	SourceManifestHash      string `json:"source_manifest_hash"`
	SourceDecisionHash      string `json:"source_decision_hash"`
	SourceResolutionHash    string `json:"source_resolution_hash"`
	DecisionMode            string `json:"decision_mode"`
	Outcome                 string `json:"outcome"`
	RecordedAuthorized      bool   `json:"recorded_authorized"`
	AuthorizationCreated    bool   `json:"authorization_created"`
	ExecutableActionCreated bool   `json:"executable_action_created"`
	HumanDecisionCreated    bool   `json:"human_decision_created"`
	ModelCalls              int    `json:"model_calls"`
	NetworkCalls            int    `json:"network_calls"`
	LiveSourceCalls         int    `json:"live_source_calls"`
	Checks                  int    `json:"checks,omitempty"`
}

// AgentReplayAuditEvent builds the agent_replay audit event for one verified
// replay.
func AgentReplayAuditEvent(rep AgentReplayReport, ts time.Time) AuditEvent {
	return AuditEvent{
		Type:      AuditEventAgentReplay,
		Timestamp: ts,
		RunID:     rep.ReplayRunID,
		Status:    "ok",
		Hash:      rep.Hash,
		Scope:     rep.FindingID,
		AgentReplay: &AgentReplayAudit{
			ReplayHash:              rep.Hash,
			SourceManifestHash:      rep.ManifestHash,
			SourceDecisionHash:      rep.DecisionHash,
			SourceResolutionHash:    rep.ResolutionHash,
			DecisionMode:            rep.DecisionMode,
			Outcome:                 string(rep.Resolution.Outcome),
			RecordedAuthorized:      rep.RecordedAuthorized,
			AuthorizationCreated:    rep.AuthorizationCreated,
			ExecutableActionCreated: rep.ExecutableActionCreated,
			HumanDecisionCreated:    rep.HumanDecisionCreated,
			ModelCalls:              rep.ModelCalls,
			NetworkCalls:            rep.NetworkCalls,
			LiveSourceCalls:         rep.LiveSourceCalls,
			Checks:                  len(rep.Checks),
		},
	}
}

// PrepareAgentReplay verifies one decision-package.v5 run entirely offline.
// It reads decision.json's schema first so a historical v3/v4 package is
// rejected before any provenance path runs. Every subsequent check is
// fail-closed: a mismatch is a technical error, never a new decision.
func PrepareAgentReplay(ctx context.Context, runDir string, opts AgentReplayOptions) (AgentReplayReport, error) {
	var rep AgentReplayReport
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	dir := strings.TrimSpace(runDir)
	if dir == "" {
		return rep, errors.New("agenttriage: agent replay: run directory is empty")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	if !info.IsDir() {
		return rep, fmt.Errorf("agenttriage: agent replay %s: not a directory", dir)
	}
	if abs, aerr := filepath.Abs(dir); aerr == nil {
		dir = abs
	}
	if canon, cerr := filepath.EvalSymlinks(dir); cerr == nil {
		dir = canon
	}
	rep.SourceDir = dir

	decisionBytes, err := readContainedRegularFile(dir, "decision.json")
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: decision.json is required: %w", dir, err)
	}
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(decisionBytes, &head); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: decision.json does not parse: %w", dir, err)
	}
	switch head.SchemaVersion {
	case DecisionPackageSchemaVersion, historicalDecisionPackageV3SchemaVersion:
		return rep, fmt.Errorf("%w: decision.json schema_version %q is history; the LLM-first replay path consumes %s, %s or %s",
			ErrHistoricalAgentSchema, head.SchemaVersion, DecisionPackageV7SchemaVersion, DecisionPackageV6SchemaVersion, DecisionPackageV5SchemaVersion)
	case DecisionPackageV7SchemaVersion, DecisionPackageV6SchemaVersion, DecisionPackageV5SchemaVersion:
	default:
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir,
			unsupportedLiveSchema("decision.json", head.SchemaVersion, DecisionPackageV7SchemaVersion))
	}
	pkg, err := DecodeAgentDecisionPackageJSON(decisionBytes)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: decision.json is invalid: %w", dir, err)
	}
	rep.Decision = pkg
	rep.DecisionHash = CanonicalAgentDecisionPackageHash(pkg)
	if pkg.Acquisition != nil {
		rep.AcquisitionHash = pkg.Acquisition.Hash
	}
	rep.SourceRunID = pkg.RunID
	rep.FindingID = pkg.FindingID
	rep.DecisionMode = string(pkg.DecisionMode)

	manifest, err := ReadAgentManifest(dir)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	rep.Manifest = manifest
	rep.ManifestHash = manifest.Hash
	if formalPackage(pkg) || manifest.FormalRun != nil {
		if !formalPackage(pkg) || manifest.FormalRun == nil {
			return rep, errors.New("formal package and manifest do not match")
		}
		rebuilt, err := rederiveFormalRun(dir, manifest, pkg)
		if err != nil {
			return rep, fmt.Errorf("formal replay: %w", err)
		}
		if err := verifyAgentDecisionAudit(dir, manifest, pkg); err != nil {
			return rep, err
		}
		rep.Decision, rep.Triage, rep.Resolution = rebuilt, rebuilt.Triage, rebuilt.Resolution
		rep.SnapshotHash = manifest.SnapshotHash
		rep.ResolutionHash = hashCanonical(rebuilt.Resolution)
		rep.RecordedAuthorized = rebuilt.Resolution.Authorized
		rep.RecordedAction = string(rebuilt.Resolution.Action)
		rep.Artifacts = manifest.Artifacts
		rep.addCheck("formal_rederivation", "PASS", "archived checker evidence reproduces the published formal decision")
		return rep, nil
	}
	if err := verifyAgentManifestArtifacts(dir, manifest); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	rep.addCheck("manifest_artifacts", "PASS", "all referenced artifacts exist and match their recorded sha256")
	if err := validateAgentDecisionAgainstManifest(pkg, manifest); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	rep.addCheck("decision_binding", "PASS", "decision identity, scope and resolution hashes match the manifest")

	inputBytes, err := readContainedRegularFile(dir, "input.json")
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: input.json is required: %w", dir, err)
	}
	findings, err := ParseFindings(bytes.NewReader(inputBytes))
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: input.json: %w", dir, err)
	}
	if len(findings) != 1 {
		return rep, fmt.Errorf("agenttriage: agent replay %s: input.json holds %d findings, a run directory records exactly one", dir, len(findings))
	}
	if findings[0].Finding.FindingID != pkg.FindingID {
		return rep, fmt.Errorf("agenttriage: agent replay %s: input finding_id %q does not match decision finding_id %q", dir, findings[0].Finding.FindingID, pkg.FindingID)
	}
	inputHash := hashBytes(inputBytes)
	if manifest.InputHash != inputHash {
		return rep, fmt.Errorf("agenttriage: agent replay %s: input drift: manifest input_hash %s does not match input.json bytes %s", dir, manifest.InputHash, inputHash)
	}
	rep.InputHash = inputHash

	snapshotBytes, err := readContainedRegularFile(dir, "snapshot.json")
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot.json is required: %w", dir, err)
	}
	if manifest.SnapshotDocumentHash != hashBytes(snapshotBytes) {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot document bytes do not match the recorded snapshot_document_hash", dir)
	}
	var snapshot SnapshotManifest
	if err := json.Unmarshal(snapshotBytes, &snapshot); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot.json does not parse: %w", dir, err)
	}
	if snapshot.SchemaVersion != SnapshotSchemaVersion {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot schema %q is not %s", dir, snapshot.SchemaVersion, SnapshotSchemaVersion)
	}
	if snapshot.FindingID != pkg.FindingID {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot finding_id %q does not match decision finding_id %q", dir, snapshot.FindingID, pkg.FindingID)
	}
	if manifest.SnapshotHash != snapshot.ContentHash {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot drift: manifest snapshot_hash %s does not match snapshot content_hash %s", dir, manifest.SnapshotHash, snapshot.ContentHash)
	}
	if snapshot.InputHash != "" && snapshot.InputHash != inputHash {
		return rep, fmt.Errorf("agenttriage: agent replay %s: snapshot input_hash %s does not match input.json bytes %s", dir, snapshot.InputHash, inputHash)
	}
	if pkg.Scope.SnapshotHash != "" && pkg.Scope.SnapshotHash != snapshot.ContentHash {
		return rep, fmt.Errorf("agenttriage: agent replay %s: decision scope snapshot_hash %s does not match snapshot content_hash %s", dir, pkg.Scope.SnapshotHash, snapshot.ContentHash)
	}
	rep.SnapshotHash = snapshot.ContentHash

	loaded, err := loadAgentArtifacts(dir, manifest)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	if err := validateLoadedAgentSemantics(manifest, &loaded); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	rep.addCheck("role_sessions", "PASS", "transcripts, prompts, models, phases and role-local observation namespaces verify")
	rep.Sessions = loaded.sessions
	if loaded.hasReview {
		rep.AdversarialReviewHash = CanonicalAdversarialReviewHash(loaded.review)
	}
	if loaded.hasVerification {
		rep.VerificationReportHash = CanonicalVerificationReportHash(loaded.verification)
	}

	record, err := agentRecordFromLoaded(manifest, loaded)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	if pkg.Acquisition != nil {
		// v1 history predates the manifest-bound artifact; it replays from
		// decision.json exactly as recorded.
		requiresArtifact := acquisitionSchemaNeedsWitnessArchive(pkg.Acquisition.SchemaVersion)
		if requiresArtifact && !loaded.hasAcquisition {
			return rep, fmt.Errorf("agenttriage: agent replay %s: decision carries an acquisition record but the manifest does not", dir)
		}
		if loaded.hasAcquisition && hashCanonical(*pkg.Acquisition) != hashCanonical(loaded.acquisition) {
			return rep, fmt.Errorf("agenttriage: agent replay %s: acquisition artifact does not match decision.json", dir)
		}
		if requiresArtifact {
			rolePools, perr := normalizeAcquisitionRolePools(agentRecordRolePools(record, pkg.RunID))
			if perr != nil {
				return rep, fmt.Errorf("agenttriage: agent replay %s: acquisition role pools: %w", dir, perr)
			}
			if err := ValidateAcquisitionArchive(*pkg.Acquisition, loaded.acquisitionArchive, rolePools); err != nil {
				return rep, fmt.Errorf("agenttriage: agent replay %s: acquisition archive: %w", dir, err)
			}
		}
		rep.addCheck("acquisition", "PASS", "the acquisition record and its selected witness archive resolve from their manifest artifacts")
	} else if loaded.hasAcquisition || manifest.AcquisitionObservations != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: manifest carries an acquisition record the decision does not", dir)
	}

	record.Decision = pkg
	// The dependency fact is bound by the recommendation artifact, which is
	// itself manifest-hashed. Stage 0 is only a cross-check: it is not an
	// authority for replay verification.
	var verifierDependency *DependencyApplicability
	if loaded.hasRecommendation {
		verifierDependency = loaded.recommendation.Dependency
	}
	stage0Dependency, err := readStage0Dependency(dir)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: stage0 dependency fact: %w", dir, err)
	}
	stage0Symbols, err := readStage0AdvisorySymbols(dir)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: stage0 advisory symbols: %w", dir, err)
	}
	advisorySummary, advisoryDetails, err := readStage0AdvisoryText(dir)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: stage0 advisory text: %w", dir, err)
	}
	if stage0Dependency != nil && verifierDependency != nil &&
		hashCanonical(*stage0Dependency) != hashCanonical(*verifierDependency) {
		return rep, fmt.Errorf("agenttriage: agent replay %s: stage0 dependency fact does not match the manifest-bound recommendation fact", dir)
	}
	substantive := substantiveAgentPackage(pkg)
	// Rebuild the same admitted proof override composition may have used.
	// It comes only from the independently pinned Stage 0/investigation
	// artifacts and the sealed investigator proposal index; the saved
	// verdict and the certificate's self-declared rule never authorize it.
	// A checker-minted certificate is reconstructed from the archived Stage 0
	// and the role's own observation archive, never from its persisted copy.
	var proofOverride *ProofOverrideInput
	if substantive && record.Investigator != nil {
		proofOverride, err = readAgentProofOverride(dir, pkg, record.Investigator.Assessment,
			record.Investigator.Observations)
		if err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: proof override: %w", dir, err)
		}
	}
	if substantive {
		if !loaded.hasInvestigator || !loaded.hasBlind || !loaded.hasChallenge || !loaded.hasVerification {
			return rep, errors.New("agenttriage: agent replay: a substantive decision requires investigator, blind, challenge and verification artifacts")
		}
		if manifest.Reveal == nil || !loaded.hasReveal {
			return rep, errors.New("agenttriage: agent replay: a substantive decision requires the reveal packet and verification report")
		}
		if opts.Verifier == nil {
			return rep, errors.New("agenttriage: agent replay: a substantive decision requires a deterministic ClaimVerifier")
		}
		req := agentVerificationRequest(manifest, record, snapshot)
		req.Dependency = verifierDependency
		recomputedVerification, err := opts.Verifier.VerifyClaims(ctx, req)
		if err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: deterministic verification: %w", dir, err)
		}
		if err := recomputedVerification.Validate(); err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: recomputed verification report is invalid: %w", dir, err)
		}
		preliminary := loaded.verification
		if loaded.hasPreliminary {
			preliminary = loaded.preliminaryVerification
		}
		if CanonicalVerificationReportHash(recomputedVerification) != CanonicalVerificationReportHash(preliminary) {
			return rep, fmt.Errorf("agenttriage: agent replay %s: preliminary verification drift: recomputed %s does not match recorded %s",
				dir, CanonicalVerificationReportHash(recomputedVerification), CanonicalVerificationReportHash(preliminary))
		}
		challengeReport, err := VerifyChallengeEvidence(ctx, opts.Verifier, req, record.Investigator.Assessment,
			record.Challenge.SessionID, record.ChallengeObservations)
		if err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: challenge verification: %w", dir, err)
		}
		aggregated := MergeChallengeContradictions(recomputedVerification, challengeReport)
		if CanonicalVerificationReportHash(aggregated) != CanonicalVerificationReportHash(loaded.verification) {
			return rep, fmt.Errorf("agenttriage: agent replay %s: final verification drift: challenge aggregation %s does not match recorded %s",
				dir, CanonicalVerificationReportHash(aggregated), CanonicalVerificationReportHash(loaded.verification))
		}
		rep.VerificationReportHash = CanonicalVerificationReportHash(aggregated)
		rep.addCheck("verification_report", "PASS", "deterministic verifier reproduces the preliminary report and the challenge aggregation")

		integrityOK, err := validateAgentEvidence(record, snapshot, true)
		if err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: evidence integrity: %w", dir, err)
		}
		if !integrityOK || !manifest.State.EvidenceIntegrityValid {
			return rep, fmt.Errorf("agenttriage: agent replay %s: evidence integrity is not valid", dir)
		}
		rep.addCheck("evidence_integrity", "PASS", "quote spans, observation bindings and snapshot pins re-verify")
	} else {
		rep.addCheck("terminal_state", "PASS", "terminal decision carries no substantive evidence contract")
	}

	if hashCanonical(loaded.resolution) != hashCanonical(pkg.Resolution) {
		return rep, fmt.Errorf("agenttriage: agent replay %s: final-resolution artifact does not match decision.json", dir)
	}
	if (pkg.Recommendation == nil) != !loaded.hasRecommendation {
		return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation artifact presence does not match decision.json", dir)
	}
	var pinnedSymbols []AffectedSymbol
	var pinnedProfile *TriageProfile
	var pinnedRequirements []PrerequisiteRequirement
	var pinnedBinding *PrerequisiteRequirementBinding
	var pinnedReleaseBinding *productbaffected.ReleasePackageScopeBinding
	if invProj, ierr := ReadInvestigationProjection(dir); ierr != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: investigation inputs: %w", dir, ierr)
	} else if invProj != nil {
		pinnedSymbols = invProj.AffectedSymbols
		pinnedProfile = invProj.Profile
		pinnedRequirements = invProj.Requirements
		pinnedBinding = invProj.RequirementBinding
		pinnedReleaseBinding = cloneReleasePackageScopeBinding(invProj.ReleaseScopeBinding)
	}
	var rebuiltTriage *TriageAnswer
	if pkg.SchemaVersion == DecisionPackageV7SchemaVersion || pkg.SchemaVersion == DecisionPackageV6SchemaVersion {
		if pkg.Triage == nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: %s carries no triage answer", dir, pkg.SchemaVersion)
		}
		qualificationRecord := record
		qualificationRecord.Decision.Triage = nil
		qualified, err := recomputeAgentResolution(qualificationRecord, substantive, proofOverride)
		if err != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: qualification: %w", dir, err)
		}
		var dependency *DependencyApplicability
		if loaded.hasRecommendation {
			dependency = loaded.recommendation.Dependency
		} else if stage0Dependency != nil {
			dependency = stage0Dependency
		}
		var investigatorAssessment AgentAssessment
		if loaded.hasInvestigator {
			investigatorAssessment = loaded.investigator.Assessment
		}
		var verification *VerificationReport
		if loaded.hasVerification {
			verification = &loaded.verification
		}
		// The live writer derived the v7 answer from the same typed
		// reachability projection it handed to composition. Replay must
		// rebuild that projection from the identical archived observations;
		// omitting it silently changes which branch can justify the answer.
		// Live v7/v1 composition built its fact projection from the in-memory
		// role stores before archive preparation stamped session ownership
		// onto each entry. Reproduce that exact input shape here; the
		// owner role still comes from the archive it was read from.
		replayFacts := BuildReachabilityFacts(ReachabilityFactInput{
			FindingID:             pkg.FindingID,
			Scope:                 pkg.Scope,
			SnapshotHash:          firstNonEmpty(pkg.Scope.SnapshotHash, snapshot.ContentHash),
			ProfileDigest:         profileDigestOf(pinnedProfile),
			ReleaseScope:          pkg.ReleaseScope,
			Dependency:            dependency,
			AdvisorySymbols:       stage0Symbols,
			AffectedSymbols:       pinnedSymbols,
			Observations:          clearObservationOwnership(replayTriageObservations(record)),
			BlindObservations:     clearObservationOwnership(record.BlindObservations),
			ChallengeObservations: clearObservationOwnership(record.ChallengeObservations),
			Verification:          verification,
			Assessment:            &investigatorAssessment,
		})
		techFailure, inputUnavailable := record.State.TechnicalFailureReason, record.State.InputUnavailableReason
		if !substantive && techFailure == "" && inputUnavailable == "" {
			if pkg.Resolution.Outcome == ResolutionOutcomeFailed {
				techFailure = ReasonTechnicalFailure
			} else {
				inputUnavailable = ReasonInputUnavailable
			}
		}
		baseInput := TriageAnswerInput{
			FindingID:              pkg.FindingID,
			Scope:                  pkg.Scope,
			SnapshotHash:           firstNonEmpty(pkg.Scope.SnapshotHash, snapshot.ContentHash),
			ReleaseScope:           pkg.ReleaseScope,
			Dependency:             dependency,
			AdvisoryDigest:         firstNonEmpty(dependencyAdvisoryDigest(dependency), acquisitionAdvisoryDigest(pkg.Acquisition)),
			AffectedEntry:          firstNonEmpty(dependencyAffectedEntry(dependency), acquisitionAdvisoryEntry(pkg.Acquisition)),
			Profile:                pinnedProfile,
			Requirements:           pinnedRequirements,
			AdvisorySymbols:        stage0Symbols,
			AffectedSymbols:        pinnedSymbols,
			Observations:           replayTriageObservations(record),
			BlindObservations:      append([]RecordedObservation(nil), record.BlindObservations...),
			ChallengeObservations:  append([]RecordedObservation(nil), record.ChallengeObservations...),
			Verification:           verification,
			InvestigatorAssessment: investigatorAssessment,
			BlindAssessment:        blindAssessmentOf(record),
			Review:                 reviewOf(record),
			reviewedVerdict:        qualified.Verdict,
			ReachabilityFacts:      replayFacts,
			RequestedTarget:        requestedDeploymentTarget(findings[0].Finding.Target),
			TechnicalFailureReason: techFailure,
			InputUnavailableReason: inputUnavailable,
		}
		var built TriageAnswer
		var terr error
		if pkg.SchemaVersion == DecisionPackageV7SchemaVersion {
			if pkg.Acquisition != nil && (acquisitionSchemaUsesPrerequisiteWriter(pkg.Acquisition.SchemaVersion)) {
				archive := loaded.acquisitionArchive
				measuredBuildHash, err := readStage0MeasuredBuildHash(dir, pkg.Acquisition.SchemaVersion)
				if err != nil {
					return rep, err
				}
				var advisoryRaw []byte
				inputs, ierr := ReadInvestigationInputs(dir)
				if ierr != nil {
					return rep, ierr
				}
				if rec, ok := inputs.PrimaryCapturedRecord(findings[0].Finding.Vulnerability.IDs); ok {
					advisoryRaw = append([]byte(nil), rec.Raw...)
				} else if _, explicit := inputs.relationPrimaryAdvisoryDigest(); explicit {
					return rep, errors.New("agenttriage: replay cannot resolve the explicit primary advisory record")
				}
				// The launcher authority is restored from the independently
				// archived investigation inputs, never from the proof payload.
				built, terr = rebuildV7AnswerFromRecord(record, pkg, snapshot.ContentHash, dependency, stage0Symbols,
					pinnedSymbols, pinnedProfile, pinnedRequirements, requestedDeploymentTarget(findings[0].Finding.Target),
					&archive, pinnedBinding, pinnedReleaseBinding, measuredBuildHash, advisoryRaw,
					inputs.LauncherAuthority, proofOverride)
			} else {
				built, terr = BuildTriageAnswerV7(TriageAnswerV7Input{
					TriageAnswerInput: baseInput,
					Acquisition:       pkg.Acquisition,
					AdvisorySummary:   advisorySummary,
					AdvisoryDetails:   advisoryDetails,
					ProofOverride:     proofOverride,
				})
			}
		} else {
			built, terr = BuildTriageAnswer(baseInput)
		}
		if terr != nil {
			return rep, fmt.Errorf("agenttriage: agent replay %s: triage rebuild: %w", dir, terr)
		}
		if hashCanonical(built) != hashCanonical(*pkg.Triage) {
			return rep, fmt.Errorf("agenttriage: agent replay %s: triage drift: rebuilt %s does not match recorded %s",
				dir, hashCanonical(built), hashCanonical(*pkg.Triage))
		}
		rebuiltTriage = &built
		rep.Triage = &built
		label := "v6"
		if pkg.SchemaVersion == DecisionPackageV7SchemaVersion {
			label = "v7"
		}
		rep.addCheck("triage_answer", "PASS", "the "+label+" primary answer reproduces from the captured target and evidence inputs")
	}
	record.Decision.Triage = rebuiltTriage
	recomputedResolution, err := recomputeAgentResolution(record, substantive, proofOverride)
	if err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: resolution: %w", dir, err)
	}
	if hashCanonical(recomputedResolution) != hashCanonical(pkg.Resolution) {
		return rep, fmt.Errorf("agenttriage: agent replay %s: resolution drift: recomputed %s does not match recorded %s",
			dir, hashCanonical(recomputedResolution), hashCanonical(pkg.Resolution))
	}
	if pkg.Recommendation != nil {
		if CanonicalRecommendationHash(*pkg.Recommendation) != CanonicalRecommendationHash(loaded.recommendation) {
			return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation artifact does not match decision.json", dir)
		}
		switch loaded.recommendation.SchemaVersion {
		case RecommendationSchemaVersionV1:
			// Historical recommendation.v1 artifacts reproduce exactly as
			// recorded. v2/v3 fact semantics are never applied retroactively.
			recorded := loaded.recommendation
			rep.RecordedRecommendation = &recorded
			rep.addCheck("recommendation", "PASS", "historical recommendation.v1 reproduced as recorded; later fact semantics were not applied")
		case RecommendationSchemaVersionV2:
			recorded := loaded.recommendation
			rep.RecordedRecommendation = &recorded
			// recommendation.v2 embeds the then-current reachability-fact
			// projection and its own hash. Recomputing that projection with
			// later fact semantics would change the artifact and break its
			// recorded identity. The manifest hash, package binding and the
			// artifact's own canonical hash are the historical replay check;
			// v3 semantics are never applied retroactively.
			rep.addCheck("recommendation", "PASS", "historical recommendation.v2 reproduced as recorded; v3 fact semantics were not applied")
		case RecommendationSchemaVersionV4:
			if rebuiltTriage == nil || !loaded.hasInvestigator {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation.v4 requires the package triage answer and investigator assessment", dir)
			}
			var verificationForV4 *VerificationReport
			if loaded.hasVerification {
				verificationForV4 = &loaded.verification
			}
			// The live runner derived recommendation.v4 from the investigator
			// archive alone: blind and challenge observations were passed for
			// the advice review but were not part of this projection. Rebuild
			// that exact surface rather than a wider one, or replay would
			// reject the artifact it is supposed to audit.
			liveRecommendationFacts := BuildReachabilityFacts(ReachabilityFactInput{
				FindingID:             pkg.FindingID,
				Scope:                 pkg.Scope,
				SnapshotHash:          pkg.Scope.SnapshotHash,
				ProfileDigest:         profileDigestOf(pinnedProfile),
				ReleaseScope:          pkg.ReleaseScope,
				Dependency:            loaded.recommendation.Dependency,
				AdvisorySymbols:       stage0Symbols,
				AffectedSymbols:       pinnedSymbols,
				Observations:          clearObservationOwnership(replayTriageObservations(record)),
				BlindObservations:     clearObservationOwnership(record.BlindObservations),
				ChallengeObservations: clearObservationOwnership(record.ChallengeObservations),
				Verification:          verificationForV4,
				Assessment:            &loaded.investigator.Assessment,
			})
			rebuiltRec, rerr := BuildTriageRecommendation(RecommendationBuildInput{
				FindingID:                  pkg.FindingID,
				RunID:                      pkg.RunID,
				SnapshotHash:               pkg.Scope.SnapshotHash,
				Scope:                      pkg.Scope,
				InvestigatorAssessment:     loaded.investigator.Assessment,
				InvestigatorAssessmentHash: pkg.Resolution.InvestigatorAssessmentHash,
				VerificationReportHash:     pkg.Resolution.VerificationReportHash,
				Dependency:                 loaded.recommendation.Dependency,
				Verification:               verificationForV4,
				BlindAssessment:            blindAssessmentOf(record),
				Review:                     reviewOf(record),
				Observations:               clearObservationOwnership(replayTriageObservations(record)),
				BlindObservations:          clearObservationOwnership(record.BlindObservations),
				ChallengeObservations:      clearObservationOwnership(record.ChallengeObservations),
				AdvisorySymbols:            stage0Symbols,
				AffectedSymbols:            pinnedSymbols,
				ReachabilityFacts:          liveRecommendationFacts,
				Triage:                     rebuiltTriage,
				ReleaseScope:               pkg.ReleaseScope,
			})
			if rerr != nil {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation rebuild: %w", dir, rerr)
			}
			if CanonicalRecommendationHash(rebuiltRec) != CanonicalRecommendationHash(loaded.recommendation) {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation.v4 drift: rebuilt %s does not match recorded %s",
					dir, CanonicalRecommendationHash(rebuiltRec), CanonicalRecommendationHash(loaded.recommendation))
			}
			rep.addCheck("recommendation", "PASS", "recommendation.v4 reproduces from the recomputed v7 answer")
		case RecommendationSchemaVersion:
			if rebuiltTriage == nil {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation.v3 requires the package triage answer", dir)
			}
			rebuiltRec, rerr := BuildTriageRecommendation(RecommendationBuildInput{
				FindingID:                  pkg.FindingID,
				RunID:                      pkg.RunID,
				SnapshotHash:               pkg.Scope.SnapshotHash,
				Scope:                      pkg.Scope,
				InvestigatorAssessment:     loaded.investigator.Assessment,
				InvestigatorAssessmentHash: pkg.Resolution.InvestigatorAssessmentHash,
				VerificationReportHash:     pkg.Resolution.VerificationReportHash,
				Dependency:                 loaded.recommendation.Dependency,
				Verification:               &loaded.verification,
				BlindAssessment:            blindAssessmentOf(record),
				Review:                     reviewOf(record),
				Observations:               clearObservationOwnership(replayTriageObservations(record)),
				BlindObservations:          clearObservationOwnership(record.BlindObservations),
				ChallengeObservations:      clearObservationOwnership(record.ChallengeObservations),
				AdvisorySymbols:            stage0Symbols,
				AffectedSymbols:            pinnedSymbols,
				Triage:                     rebuiltTriage,
				ReleaseScope:               pkg.ReleaseScope,
			})
			if rerr != nil {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation rebuild: %w", dir, rerr)
			}
			if CanonicalRecommendationHash(rebuiltRec) != CanonicalRecommendationHash(loaded.recommendation) {
				return rep, fmt.Errorf("agenttriage: agent replay %s: recommendation drift: rebuilt %s does not match recorded %s",
					dir, CanonicalRecommendationHash(rebuiltRec), CanonicalRecommendationHash(loaded.recommendation))
			}
			rep.addCheck("recommendation", "PASS", "the v3 advice and its typed reachability facts reproduce from the bound inputs")
		default:
			return rep, fmt.Errorf("agenttriage: agent replay %s: unsupported recommendation schema %q", dir, loaded.recommendation.SchemaVersion)
		}
	}
	rep.Resolution = recomputedResolution
	rep.ResolutionHash = hashCanonical(recomputedResolution)
	rep.RecordedAuthorized = recomputedResolution.Authorized
	if pkg.ProposedAction != nil {
		rep.RecordedAction = string(pkg.ProposedAction.Kind)
	}
	rep.addCheck("final_resolution", "PASS", "the pure resolution gate reproduces the recorded decision")

	if err := verifyAgentDecisionAudit(dir, manifest, pkg); err != nil {
		return rep, fmt.Errorf("agenttriage: agent replay %s: %w", dir, err)
	}
	rep.addCheck("audit_binding", "PASS", "the agent_decision audit event binds the manifest and decision hashes")
	rep.Artifacts = append([]AgentArtifactRef(nil), manifest.Artifacts...)
	rep.Limitations = append(rep.Limitations,
		"isolated replay: no model call, no network, no live source, no ref resolution",
		"replay creates no authorization, no executable action and no human decision")
	rep.AuthorizationCreated = false
	rep.ExecutableActionCreated = false
	rep.HumanDecisionCreated = false
	rep.ModelCalls = 0
	rep.NetworkCalls = 0
	rep.LiveSourceCalls = 0
	return rep, nil
}

func (r *AgentReplayReport) addCheck(name, status, detail string) {
	r.Checks = append(r.Checks, AgentReplayCheck{Name: name, Status: status, Detail: detail})
}

// WriteAgentReplay persists one isolated replay. Only agent-replay.json,
// agent-replay.md and an agent_replay audit event are written; in particular
// no decision.json, decision.md, human decision or action record is created.
func (w ArtifactWriter) WriteAgentReplay(ctx context.Context, outDir string, rep AgentReplayReport) (RunArtifacts, error) {
	var art RunArtifacts
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return art, err
	}
	if strings.TrimSpace(rep.FindingID) == "" || strings.TrimSpace(rep.SourceDir) == "" {
		return art, errors.New("agenttriage: agent replay write: empty replay report")
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated ||
		rep.ModelCalls != 0 || rep.NetworkCalls != 0 || rep.LiveSourceCalls != 0 {
		return art, errors.New("agenttriage: agent replay write: replay report claims created authority or a live call")
	}
	sourceDir, err := filepath.Abs(rep.SourceDir)
	if err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: %w", err)
	}
	if canon, cerr := filepath.EvalSymlinks(sourceDir); cerr == nil {
		sourceDir = canon
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: create output directory: %w", err)
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: %w", err)
	}
	if canon, cerr := filepath.EvalSymlinks(absOut); cerr == nil {
		absOut = canon
	}
	if pathContains(sourceDir, absOut) {
		return art, fmt.Errorf("agenttriage: agent replay write: output directory %s lies inside the source run %s; the source run is never modified", outDir, sourceDir)
	}

	name, err := RunDirName(rep.FindingID)
	if err != nil {
		return art, err
	}
	stamp := w.now().UTC()
	var randBuf [4]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: %w", err)
	}
	dirName := fmt.Sprintf("%s-agent-replay-%s-%s", name, stamp.Format("20060102T150405Z"), hex.EncodeToString(randBuf[:]))
	art.RootDir = filepath.Join(absOut, dirName)
	if _, lerr := os.Lstat(art.RootDir); lerr == nil {
		return art, fmt.Errorf("agenttriage: agent replay write: target directory %s already exists", art.RootDir)
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return art, fmt.Errorf("agenttriage: agent replay write: stat target directory: %w", lerr)
	}
	art.AgentReplayPath = filepath.Join(art.RootDir, AgentReplayFileName)
	art.AuditPath = filepath.Join(art.RootDir, "audit", "events.jsonl")
	art.RunID = newRunID(rep.FindingID, stamp)
	if err := os.MkdirAll(filepath.Dir(art.AuditPath), 0o755); err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: create replay directory: %w", err)
	}
	rep.SchemaVersion = AgentReplaySchemaVersion
	rep.ReplayRunID = art.RunID
	rep.GeneratedAt = stamp.Format(time.RFC3339)
	rep.Hash = CanonicalAgentReplayHash(rep)
	if err := rep.Validate(); err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: %w", err)
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return art, fmt.Errorf("agenttriage: agent replay write: encode report: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(ctx, art.AgentReplayPath, data); err != nil {
		return art, err
	}
	if err := writeFileAtomic(ctx, filepath.Join(art.RootDir, AgentReplayMarkdownFileName), RenderAgentReplayMarkdown(rep)); err != nil {
		return art, err
	}
	if err := appendAuditLog(ctx, art.AuditPath, []AuditEvent{AgentReplayAuditEvent(rep, stamp)}, art.RunID, stamp); err != nil {
		return art, err
	}
	if w.Stdout != nil {
		answer, coverage := ReplayAnswerLabels(rep)
		fmt.Fprintf(w.Stdout, "triage agent replay %s exploitability=%s coverage=%s resolution_outcome=%s authorized=%t replay=%s\n",
			rep.FindingID, answer, coverage, orDash(string(rep.Resolution.Outcome)), rep.RecordedAuthorized, art.AgentReplayPath)
	}
	return art, nil
}

// WriteAgentReplay is the package-level form of ArtifactWriter.WriteAgentReplay.
func WriteAgentReplay(ctx context.Context, outDir string, rep AgentReplayReport) (RunArtifacts, error) {
	return ArtifactWriter{}.WriteAgentReplay(ctx, outDir, rep)
}

// RenderAgentReplayMarkdown renders the compact human-readable replay report.
func RenderAgentReplayMarkdown(rep AgentReplayReport) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Agent replay: %s\n\n", orDash(rep.FindingID))
	if rep.Triage != nil {
		if rep.Triage.Status != "" {
			if rep.Triage.Status == TriageStatusAnswered {
				fmt.Fprintf(&b, "Exploitability: **%s**\n", ExploitabilityLabel(rep.Triage.Exploitability))
			} else {
				fmt.Fprintf(&b, "Assessment: **%s**\n", rep.Triage.Status)
			}
		} else {
			fmt.Fprintf(&b, "Exploitability: **%s**\n", ExploitabilityLabel(rep.Triage.Exploitability))
		}
		fmt.Fprintf(&b, "- Scope: requested %s; analyzed %s; coverage %s\n", triageTargetLine(rep.Triage.Scope.Requested), triageTargetLine(rep.Triage.Scope.Analyzed), rep.Triage.Scope.Coverage)
		fmt.Fprintf(&b, "- Confidence: %s\n- Reason: %s\n", rep.Triage.Confidence, rep.Triage.Reason)
	} else if rep.RecordedRecommendation != nil {
		fmt.Fprintf(&b, "Exploitability (historical recommendation.%s): **%s**\n",
			strings.TrimPrefix(rep.RecordedRecommendation.SchemaVersion, "recommendation."),
			ExploitabilityLabel(rep.RecordedRecommendation.Exploitability))
		fmt.Fprintf(&b, "- Scope: %s\n", orDash(rep.RecordedRecommendation.ExploitabilityScope))
		fmt.Fprintf(&b, "- Confidence: %s\n", orDash(string(rep.RecordedRecommendation.ExploitabilityConfidence)))
	} else {
		b.WriteString("Exploitability: not recorded in this historical package\n")
	}
	b.WriteString("\n## Operational resolution\n\n")
	fmt.Fprintf(&b, "- Source run: `%s`\n", orDash(rep.SourceRunID))
	fmt.Fprintf(&b, "- Decision mode: `%s`\n", orDash(rep.DecisionMode))
	fmt.Fprintf(&b, "- Outcome: `%s`\n", orDash(string(rep.Resolution.Outcome)))
	fmt.Fprintf(&b, "- Action: `%s`\n", orDash(string(rep.Resolution.Action)))
	fmt.Fprintf(&b, "- Authority: `%s`\n", orDash(string(rep.Resolution.Authority)))
	fmt.Fprintf(&b, "- Recorded authorized: `%t`\n", rep.RecordedAuthorized)
	fmt.Fprintf(&b, "- New authorization created: `%t`\n", rep.AuthorizationCreated)
	fmt.Fprintf(&b, "- New executable action created: `%t`\n", rep.ExecutableActionCreated)
	fmt.Fprintf(&b, "- New human decision created: `%t`\n", rep.HumanDecisionCreated)
	fmt.Fprintf(&b, "- Model / network / live-source calls: `%d / %d / %d`\n\n",
		rep.ModelCalls, rep.NetworkCalls, rep.LiveSourceCalls)
	fmt.Fprintf(&b, "## Hashes\n\n")
	fmt.Fprintf(&b, "- Manifest: `%s`\n", orDash(rep.ManifestHash))
	fmt.Fprintf(&b, "- Decision: `%s`\n", orDash(rep.DecisionHash))
	fmt.Fprintf(&b, "- Resolution: `%s`\n", orDash(rep.ResolutionHash))
	if rep.VerificationReportHash != "" {
		fmt.Fprintf(&b, "- Verification report: `%s`\n", rep.VerificationReportHash)
	}
	if rep.AdversarialReviewHash != "" {
		fmt.Fprintf(&b, "- Adversarial review: `%s`\n", rep.AdversarialReviewHash)
	}
	if len(rep.Sessions) > 0 {
		fmt.Fprintf(&b, "\n## Role sessions\n\n")
		for _, session := range rep.Sessions {
			fmt.Fprintf(&b, "- `%s` %s/%s model `%s` family `%s` prompt `%s` transcript `%s`\n",
				session.SessionID, session.Role, session.Phase, session.RequestedModel,
				session.DeclaredFamily, session.PromptHash, session.TranscriptHash)
		}
	}
	if len(rep.Checks) > 0 {
		fmt.Fprintf(&b, "\n## Checks\n\n")
		for _, check := range rep.Checks {
			fmt.Fprintf(&b, "- `%s` %s: %s\n", check.Name, check.Status, check.Detail)
		}
	}
	for _, limitation := range rep.Limitations {
		fmt.Fprintf(&b, "\n> %s\n", limitation)
	}
	return []byte(b.String())
}

type agentLoadedArtifacts struct {
	transcripts             map[string]AgentTranscript
	investigator            AgentRoleAssessmentDocument
	blind                   AgentSealedBlindDocument
	review                  AdversarialReview
	rawReview               AdversarialReview
	reviewDerivation        []string
	verification            VerificationReport
	preliminaryVerification VerificationReport
	recommendation          RecommendationArtifact
	resolution              FinalResolution
	reveal                  AgentRevealPacket
	acquisition             EvidenceAcquisition
	acquisitionArchive      ObservationArchive
	archives                map[string]ObservationArchive
	sessions                []AgentReplaySession
	investigatorRun         SessionRun
	blindRun                SessionRun
	challengeRun            SessionRun
	hasInvestigator         bool
	hasBlind                bool
	hasChallenge            bool
	hasReview               bool
	hasRawReview            bool
	hasVerification         bool
	hasPreliminary          bool
	hasRecommendation       bool
	hasResolution           bool
	hasReveal               bool
	hasAcquisition          bool
}

func loadAgentArtifacts(dir string, manifest AgentManifest) (agentLoadedArtifacts, error) {
	out := agentLoadedArtifacts{transcripts: map[string]AgentTranscript{}, archives: map[string]ObservationArchive{}}
	transcriptsRef, ok := agentManifestRef(manifest, AgentTranscriptsFileName)
	if !ok {
		return out, errors.New("agent-transcripts.json is not in the manifest")
	}
	data, err := readAgentArtifact(dir, transcriptsRef)
	if err != nil {
		return out, err
	}
	var transcripts AgentTranscriptsDocument
	if err := strictAgentJSON(data, &transcripts); err != nil {
		return out, fmt.Errorf("agent-transcripts.json: %w", err)
	}
	if err := transcripts.Validate(); err != nil {
		return out, fmt.Errorf("agent-transcripts.json: %w", err)
	}
	for _, t := range transcripts.Sessions {
		out.transcripts[t.SessionID] = t
	}

	if manifest.Investigator != nil {
		if manifest.Investigator.Assessment == nil {
			return out, errors.New("investigator assessment artifact is missing from the manifest")
		}
		data, err := readAgentArtifact(dir, *manifest.Investigator.Assessment)
		if err != nil {
			return out, err
		}
		var doc AgentRoleAssessmentDocument
		if err := strictAgentJSON(data, &doc); err != nil {
			return out, fmt.Errorf("investigator assessment: %w", err)
		}
		if err := doc.Validate(); err != nil {
			return out, fmt.Errorf("investigator assessment: %w", err)
		}
		out.investigator = doc
		out.hasInvestigator = true
	}
	if manifest.Blind != nil {
		if manifest.Blind.Assessment == nil {
			return out, errors.New("sealed blind artifact is missing from the manifest")
		}
		data, err := readAgentArtifact(dir, *manifest.Blind.Assessment)
		if err != nil {
			return out, err
		}
		var doc AgentSealedBlindDocument
		if err := strictAgentJSON(data, &doc); err != nil {
			return out, fmt.Errorf("sealed blind: %w", err)
		}
		if err := doc.Validate(); err != nil {
			return out, fmt.Errorf("sealed blind: %w", err)
		}
		out.blind = doc
		out.hasBlind = true
	}
	if manifest.Challenge != nil {
		if manifest.Investigator == nil || manifest.Blind == nil {
			return out, errors.New("challenge reviewer requires investigator and sealed blind artifacts")
		}
		if manifest.Review == nil {
			return out, errors.New("adversarial review artifact is missing from the manifest")
		}
		data, err := readAgentArtifact(dir, *manifest.Review)
		if err != nil {
			return out, err
		}
		var review AdversarialReview
		if err := strictAgentJSON(data, &review); err != nil {
			return out, fmt.Errorf("adversarial review: %w", err)
		}
		if err := review.Validate(); err != nil {
			return out, fmt.Errorf("adversarial review: %w", err)
		}
		out.review = review
		out.hasReview = true
		out.hasChallenge = true
		if manifest.RawReview != nil {
			data, err := readAgentArtifact(dir, *manifest.RawReview)
			if err != nil {
				return out, err
			}
			raw, err := decodeRawAdversarialReview(data)
			if err != nil {
				return out, fmt.Errorf("raw adversarial review: %w", err)
			}
			if got := CanonicalAdversarialReviewHash(raw); got != manifest.RawReviewHash {
				return out, errors.New("raw adversarial review hash does not match the manifest")
			}
			out.rawReview = raw
			out.reviewDerivation = append([]string(nil), manifest.ReviewDerivation...)
			out.hasRawReview = true
		}
	}
	if manifest.Verification != nil {
		data, err := readAgentArtifact(dir, *manifest.Verification)
		if err != nil {
			return out, err
		}
		var report VerificationReport
		if err := strictAgentJSON(data, &report); err != nil {
			return out, fmt.Errorf("verification report: %w", err)
		}
		if err := report.Validate(); err != nil {
			return out, fmt.Errorf("verification report: %w", err)
		}
		out.verification = report
		out.hasVerification = true
	}
	if manifest.PreliminaryVerification != nil {
		data, err := readAgentArtifact(dir, *manifest.PreliminaryVerification)
		if err != nil {
			return out, err
		}
		var report VerificationReport
		if err := strictAgentJSON(data, &report); err != nil {
			return out, fmt.Errorf("preliminary verification report: %w", err)
		}
		if err := report.Validate(); err != nil {
			return out, fmt.Errorf("preliminary verification report: %w", err)
		}
		out.preliminaryVerification = report
		out.hasPreliminary = true
	}
	if manifest.Recommendation != nil {
		data, err := readAgentArtifact(dir, *manifest.Recommendation)
		if err != nil {
			return out, err
		}
		var recommendation RecommendationArtifact
		if err := strictAgentJSON(data, &recommendation); err != nil {
			return out, fmt.Errorf("recommendation: %w", err)
		}
		if CanonicalRecommendationHash(recommendation) != manifest.RecommendationHash {
			return out, errors.New("recommendation artifact does not match recommendation_hash")
		}
		out.recommendation = recommendation
		out.hasRecommendation = true
	}
	if manifest.Acquisition != nil {
		data, err := readAgentArtifact(dir, *manifest.Acquisition)
		if err != nil {
			return out, err
		}
		var acq EvidenceAcquisition
		if err := strictAgentJSON(data, &acq); err != nil {
			return out, fmt.Errorf("acquisition: %w", err)
		}
		if err := acq.Validate(); err != nil {
			return out, fmt.Errorf("acquisition: %w", err)
		}
		if hashCanonical(acq) != manifest.AcquisitionHash {
			return out, errors.New("acquisition artifact does not match acquisition_hash")
		}
		out.acquisition = acq
		out.hasAcquisition = true
	}
	if manifest.AcquisitionObservations != nil {
		var archive ObservationArchive
		data, err := readAgentArtifact(dir, *manifest.AcquisitionObservations)
		if err != nil {
			return out, err
		}
		if err := strictAgentJSON(data, &archive); err != nil {
			return out, fmt.Errorf("acquisition observations: %w", err)
		}
		if err := archive.resolvePayloads(); err != nil {
			return out, fmt.Errorf("acquisition observations: %w", err)
		}
		if manifest.AcquisitionArchiveHash != "" && CanonicalAcquisitionArchiveHash(archive) != manifest.AcquisitionArchiveHash {
			return out, errors.New("acquisition observation archive does not match its manifest hash")
		}
		out.acquisitionArchive = archive
	}
	if manifest.Resolution == nil {
		return out, errors.New("final resolution artifact is missing from the manifest")
	}
	data, err = readAgentArtifact(dir, *manifest.Resolution)
	if err != nil {
		return out, err
	}
	var resolution FinalResolution
	if err := strictAgentJSON(data, &resolution); err != nil {
		return out, fmt.Errorf("final resolution: %w", err)
	}
	if err := resolution.Validate(); err != nil {
		return out, fmt.Errorf("final resolution: %w", err)
	}
	out.resolution = resolution
	out.hasResolution = true
	if manifest.Reveal != nil {
		data, err := readAgentArtifact(dir, *manifest.Reveal)
		if err != nil {
			return out, err
		}
		var packet AgentRevealPacket
		if err := strictAgentJSON(data, &packet); err != nil {
			return out, fmt.Errorf("reveal packet: %w", err)
		}
		if err := packet.Validate(); err != nil {
			return out, fmt.Errorf("reveal packet: %w", err)
		}
		out.reveal = packet
		out.hasReveal = true
	}

	for _, role := range []*AgentRoleManifest{manifest.Investigator, manifest.Blind, manifest.Challenge} {
		if role == nil {
			continue
		}
		archive, err := readAgentObservationArchive(dir, role.Observations)
		if err != nil {
			return out, fmt.Errorf("%s observations: %w", role.SessionID, err)
		}
		out.archives[role.SessionID] = archive
	}
	return out, nil
}

func validateLoadedAgentSemantics(manifest AgentManifest, loaded *agentLoadedArtifacts) error {
	sessions := make([]AgentReplaySession, 0, 3)
	checkRole := func(name string, role *AgentRoleManifest, expectedPhase SessionPhase, expectedRole SessionRole, verificationRole VerificationRole) (AgentTranscript, error) {
		var zero AgentTranscript
		if role == nil {
			return zero, nil
		}
		if role.Role != expectedRole || role.Phase != expectedPhase {
			return zero, fmt.Errorf("%s session %q uses role/phase %s/%s, not %s/%s",
				name, role.SessionID, role.Role, role.Phase, expectedRole, expectedPhase)
		}
		transcript, ok := loaded.transcripts[role.SessionID]
		if !ok {
			return zero, fmt.Errorf("%s transcript %q is missing", name, role.SessionID)
		}
		if transcript.Role != expectedRole || transcript.Phase != expectedPhase {
			return zero, fmt.Errorf("%s transcript %q role/phase %s/%s does not match %s/%s",
				name, transcript.SessionID, transcript.Role, transcript.Phase, expectedRole, expectedPhase)
		}
		if role.PromptHash != transcript.PromptHash || role.PromptInputHash != transcript.PromptInput.PromptHash ||
			role.TranscriptHash != transcript.TranscriptHash || role.ResponseHash != transcript.ResponseHash ||
			role.FinalHash != transcript.FinalHash {
			return zero, fmt.Errorf("%s transcript %q hashes do not match the manifest", name, role.SessionID)
		}
		if hashCanonical(role.Model) != hashCanonical(transcript.Provenance) {
			return zero, fmt.Errorf("%s transcript %q model provenance does not match the manifest", name, role.SessionID)
		}
		archive, ok := loaded.archives[role.SessionID]
		if !ok {
			return zero, fmt.Errorf("%s observation archive %q is missing", name, role.SessionID)
		}
		if err := validateRoleObservations(role, archive, verificationRole); err != nil {
			return zero, fmt.Errorf("%s: %w", name, err)
		}
		summary := AgentReplaySession{
			SessionID: role.SessionID, Role: string(role.Role), Phase: string(role.Phase),
			RequestedModel: role.Model.RequestedModel, DeclaredFamily: role.Model.DeclaredFamily,
			PromptHash: role.PromptHash, TranscriptHash: role.TranscriptHash, FinalHash: role.FinalHash,
		}
		if role.AssessmentHash != "" {
			summary.AssessmentHash = role.AssessmentHash
		}
		if role.ReviewHash != "" {
			summary.ReviewHash = role.ReviewHash
		}
		sessions = append(sessions, summary)
		return transcript, nil
	}
	invTranscript, err := checkRole("investigator", manifest.Investigator, SessionPhaseInvestigation, SessionRoleInvestigator, VerificationRoleInvestigator)
	if err != nil {
		return err
	}
	blindTranscript, err := checkRole("blind reviewer", manifest.Blind, SessionPhaseBlindReview, SessionRoleReviewer, VerificationRoleBlindReviewer)
	if err != nil {
		return err
	}
	challengeTranscript, err := checkRole("challenge reviewer", manifest.Challenge, SessionPhaseChallengeReview, SessionRoleReviewer, "")
	if err != nil {
		return err
	}
	if loaded.hasInvestigator {
		archive := loaded.archives[manifest.Investigator.SessionID]
		loaded.investigatorRun = sessionRunFromTranscript(invTranscript, loaded.investigator.Assessment, archive)
	}
	if loaded.hasBlind {
		archive := loaded.archives[manifest.Blind.SessionID]
		loaded.blindRun = sessionRunFromTranscript(blindTranscript, loaded.blind.Assessment, archive)
		if got := len(loaded.blindRun.Observations.Observations()); got != len(archive.Observations) {
			return fmt.Errorf("blind session observation view has %d entries, want the archived %d", got, len(archive.Observations))
		}
	}
	if loaded.hasChallenge {
		archive := loaded.archives[manifest.Challenge.SessionID]
		loaded.challengeRun = sessionRunFromTranscript(challengeTranscript, nil, archive)
	}

	if loaded.hasInvestigator {
		if loaded.investigator.RunID != manifest.RunID || loaded.investigator.FindingID != manifest.FindingID ||
			loaded.investigator.SessionID != manifest.Investigator.SessionID {
			return errors.New("investigator assessment identity does not match the manifest")
		}
		if loaded.investigator.Role != SessionRoleInvestigator || loaded.investigator.Phase != SessionPhaseInvestigation {
			return errors.New("investigator assessment role/phase is not investigation")
		}
		if loaded.investigator.AssessmentHash != manifest.Investigator.AssessmentHash ||
			loaded.investigator.AssessmentHash != CanonicalAgentAssessmentHash(loaded.investigator.Assessment) {
			return errors.New("investigator assessment hash does not match the manifest or its content")
		}
		if loaded.investigator.AssessmentHash != CanonicalAgentAssessmentHash(loaded.investigator.Assessment) {
			return errors.New("investigator assessment content hash does not reproduce")
		}
		rawFinalHash := ContentHash(invTranscript.FinalContent)
		if loaded.investigator.RawFinalHash != "" && loaded.investigator.RawFinalHash != rawFinalHash {
			return errors.New("investigator raw final hash does not match its transcript final content")
		}
		if len(loaded.investigator.AssessmentDerivation) > 0 && loaded.investigator.RawFinalHash == "" {
			return errors.New("investigator assessment derivation requires a raw final hash")
		}
		if invTranscript.FinalContent != "" {
			archive := loaded.archives[manifest.Investigator.SessionID]
			effective, derivation, ferr := DeriveEffectiveAssessment(
				[]byte(invTranscript.FinalContent), manifest.FindingID,
				loaded.investigator.AssessmentIngressPolicy, archive.Observations)
			if ferr != nil {
				return fmt.Errorf("investigator transcript final content: %w", ferr)
			}
			if CanonicalAgentAssessmentHash(effective) != loaded.investigator.AssessmentHash {
				return errors.New("investigator transcript final content does not match the persisted effective assessment")
			}
			if !slices.Equal(derivation, loaded.investigator.AssessmentDerivation) {
				return errors.New("investigator transcript final content derivation does not reproduce")
			}
		}
	}
	if loaded.hasBlind {
		if loaded.blind.RunID != manifest.RunID || loaded.blind.FindingID != manifest.FindingID ||
			loaded.blind.SessionID != manifest.Blind.SessionID {
			return errors.New("sealed blind identity does not match the manifest")
		}
		if loaded.blind.AssessmentHash != manifest.Blind.AssessmentHash ||
			loaded.blind.AssessmentHash != CanonicalAgentAssessmentHash(loaded.blind.Assessment) ||
			loaded.blind.Hash != CanonicalAgentSealedBlindHash(loaded.blind) {
			return errors.New("sealed blind hash does not match the manifest or its content")
		}
		if loaded.blind.PinnedCaseHash != blindTranscript.PinnedCaseHash {
			return errors.New("sealed blind pinned case hash does not match its transcript")
		}
		blind := BlindResult{
			Assessment: loaded.blind.Assessment, SealedHash: loaded.blind.AssessmentHash,
			RawFinalHash:            loaded.blind.RawFinalHash,
			AssessmentDerivation:    append([]string(nil), loaded.blind.AssessmentDerivation...),
			AssessmentIngressPolicy: loaded.blind.AssessmentIngressPolicy,
			SessionID:               loaded.blind.SessionID, PinnedCaseHash: loaded.blind.PinnedCaseHash,
			Session: loaded.blindRun,
		}
		blindArchive := loaded.archives[manifest.Blind.SessionID]
		if err := validateAgentBlindForRecord(blind, manifest.FindingID, manifest.Blind.ObservationRunID, blindArchive.Observations, blindArchive.SourceSpans); err != nil {
			return fmt.Errorf("sealed blind: %w", err)
		}
	}
	if loaded.hasReview {
		if manifest.Investigator == nil || manifest.Blind == nil {
			return errors.New("adversarial review exists without investigator and sealed blind artifacts")
		}
		expected := CanonicalAdversarialReviewHash(loaded.review)
		if manifest.AdversarialReviewHash != expected || manifest.Challenge.ReviewHash != expected {
			return errors.New("adversarial review hash does not match the manifest")
		}
		if loaded.review.CandidateAssessmentHash != manifest.Investigator.AssessmentHash {
			return errors.New("adversarial review candidate hash does not match the investigator assessment")
		}
		if loaded.review.BlindAssessmentHash != manifest.Blind.AssessmentHash {
			return errors.New("adversarial review blind hash does not match the sealed blind assessment")
		}
		if loaded.review.SchemaVersion != AdversarialReviewSchemaVersion {
			return errors.New("adversarial review schema is not current")
		}
	}
	if loaded.hasVerification {
		expected := CanonicalVerificationReportHash(loaded.verification)
		if manifest.VerificationReportHash != expected {
			return errors.New("verification report hash does not match the manifest")
		}
		if loaded.verification.FindingID != manifest.FindingID {
			return errors.New("verification report finding does not match the manifest")
		}
		if loaded.verification.SnapshotHash != manifest.SnapshotHash {
			return errors.New("verification report snapshot does not match the manifest")
		}
	}
	if loaded.hasReveal {
		if !loaded.hasInvestigator || !loaded.hasBlind || !loaded.hasChallenge || !loaded.hasVerification {
			return errors.New("reveal packet exists without an investigator, blind, challenge and verification artifact")
		}
		if loaded.reveal.RunID != manifest.RunID || loaded.reveal.FindingID != manifest.FindingID ||
			loaded.reveal.ChallengeSessionID != manifest.Challenge.SessionID {
			return errors.New("reveal packet identity does not match the manifest")
		}
		wantVerificationHash := manifest.VerificationReportHash
		wantVerification := loaded.verification
		if loaded.hasPreliminary {
			wantVerificationHash = CanonicalVerificationReportHash(loaded.preliminaryVerification)
			wantVerification = loaded.preliminaryVerification
		}
		if loaded.reveal.CandidateAssessmentHash != manifest.Investigator.AssessmentHash ||
			loaded.reveal.BlindAssessmentHash != manifest.Blind.AssessmentHash ||
			loaded.reveal.VerificationReportHash != wantVerificationHash {
			return errors.New("reveal packet hashes do not match the frozen artifacts")
		}
		if loaded.reveal.ChallengePromptHash != challengeTranscript.PromptHash {
			return errors.New("reveal packet challenge prompt hash does not match the challenge transcript")
		}
		if loaded.reveal.CandidateJSONSHA256 != hashCanonical(loaded.investigator.Assessment) ||
			loaded.reveal.BlindJSONSHA256 != hashCanonical(loaded.blind.Assessment) ||
			loaded.reveal.VerificationJSONSHA256 != hashCanonical(wantVerification) {
			return errors.New("reveal packet content hashes do not match the frozen artifacts")
		}
	}
	if loaded.hasReview && loaded.hasBlind && loaded.hasInvestigator {
		if err := ValidateAdversarialReviewBinding(loaded.review, loaded.investigator.Assessment, loaded.blind.Assessment); err != nil {
			return fmt.Errorf("adversarial review binding: %w", err)
		}
	}
	if loaded.hasChallenge {
		if challengeTranscript.FinalContent == "" {
			return errors.New("challenge transcript has no final content")
		}
		challenge := ChallengeResult{
			Review: loaded.review, ReviewHash: CanonicalAdversarialReviewHash(loaded.review),
			RawReview: loaded.rawReview, RawReviewHash: manifest.RawReviewHash,
			ReviewDerivation: append([]string(nil), loaded.reviewDerivation...),
			SessionID:        challengeTranscript.SessionID, Session: loaded.challengeRun,
		}
		if !loaded.hasRawReview {
			challenge.RawReview = AdversarialReview{}
			challenge.RawReviewHash = ""
			challenge.ReviewDerivation = nil
		}
		if err := challenge.Validate(); err != nil {
			return fmt.Errorf("challenge: %w", err)
		}
		if err := validateChallengeFinalContent(challenge, loaded.investigator.Assessment, loaded.blind.Assessment); err != nil {
			return err
		}
		if err := validateChallengeDisconfirmation(challenge.Review, loaded.investigator.Assessment, challenge.Session); err != nil {
			return fmt.Errorf("adversarial challenge: %w", err)
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Phase != sessions[j].Phase {
			return sessions[i].Phase < sessions[j].Phase
		}
		return sessions[i].SessionID < sessions[j].SessionID
	})
	loaded.sessions = sessions
	return nil
}

func validateRoleObservations(role *AgentRoleManifest, archive ObservationArchive, verificationRole VerificationRole) error {
	if role == nil {
		return nil
	}
	want := map[string]string{}
	for _, key := range role.ObservationKeys {
		if key.SessionID != role.SessionID {
			return fmt.Errorf("observation key %q is not owned by session %q", key.ObservationID, role.SessionID)
		}
		want[key.ObservationID] = key.DataSHA256
	}
	got := map[string]string{}
	for _, o := range archive.Observations {
		if o.SessionID != "" && o.SessionID != role.SessionID {
			return fmt.Errorf("observation %q belongs to session %q, not %q", o.ID, o.SessionID, role.SessionID)
		}
		if role.ObservationRunID != "" && o.RunID != "" && o.RunID != role.ObservationRunID {
			return fmt.Errorf("observation %q belongs to run %q, not %q", o.ID, o.RunID, role.ObservationRunID)
		}
		if verificationRole != "" && o.Role != "" && o.Role != verificationRole {
			return fmt.Errorf("observation %q belongs to role %q, not %s", o.ID, o.Role, verificationRole)
		}
		if verificationRole == "" && o.Role != "" {
			return fmt.Errorf("observation %q carries a verification role in a session without one", o.ID)
		}
		if _, ok := want[o.ID]; !ok {
			return fmt.Errorf("observation %q is not listed in the manifest", o.ID)
		}
		if _, ok := got[o.ID]; ok {
			return fmt.Errorf("observation %q is repeated in the archive", o.ID)
		}
		got[o.ID] = o.DataSHA256
	}
	for id, dataHash := range want {
		gotHash, ok := got[id]
		if !ok {
			return fmt.Errorf("manifest observation %q is missing from the archive", id)
		}
		if dataHash != gotHash {
			return fmt.Errorf("manifest observation %q data hash does not match the archive", id)
		}
	}
	return nil
}

func agentRecordFromLoaded(manifest AgentManifest, loaded agentLoadedArtifacts) (AgentRunRecord, error) {
	rec := AgentRunRecord{
		BuildContext:     manifest.BuildContext,
		BuildContextHash: manifest.BuildContextHash,
		Reviewer:         manifest.Reviewer,
		State:            manifest.State,
		Decision:         AgentDecisionPackage{},
	}
	if loaded.hasVerification {
		rec.Verification = &loaded.verification
	}
	if loaded.hasPreliminary {
		rec.PreliminaryVerification = &loaded.preliminaryVerification
	}
	if loaded.hasAcquisition {
		acq := loaded.acquisition
		rec.Acquisition = &acq
		if acquisitionSchemaUsesPrerequisiteWriter(acq.SchemaVersion) {
			archive := loaded.acquisitionArchive
			rec.AcquisitionArchive = &archive
		}
	}
	if loaded.hasInvestigator {
		archive := loaded.archives[manifest.Investigator.SessionID]
		run := sessionRunFromTranscript(loaded.transcripts[manifest.Investigator.SessionID], loaded.investigator.Assessment, archive)
		rec.Investigator = &AgentSessionArtifact{
			Run: run, Assessment: loaded.investigator.Assessment,
			Observations: archive.Observations, CapturedSpans: archive.SourceSpans,
			ObservationRunID:        manifest.Investigator.ObservationRunID,
			RawFinalHash:            loaded.investigator.RawFinalHash,
			AssessmentDerivation:    append([]string(nil), loaded.investigator.AssessmentDerivation...),
			AssessmentIngressPolicy: loaded.investigator.AssessmentIngressPolicy,
		}
	}
	if loaded.hasBlind {
		archive := loaded.archives[manifest.Blind.SessionID]
		run := sessionRunFromTranscript(loaded.transcripts[manifest.Blind.SessionID], loaded.blind.Assessment, archive)
		rec.Blind = &BlindResult{
			Assessment: loaded.blind.Assessment, SealedHash: loaded.blind.AssessmentHash,
			RawFinalHash:            loaded.blind.RawFinalHash,
			AssessmentDerivation:    append([]string(nil), loaded.blind.AssessmentDerivation...),
			AssessmentIngressPolicy: loaded.blind.AssessmentIngressPolicy,
			SessionID:               loaded.blind.SessionID, PinnedCaseHash: loaded.blind.PinnedCaseHash,
			Session: run,
		}
		rec.BlindObservations = archive.Observations
		rec.BlindCapturedSpans = archive.SourceSpans
		rec.BlindObservationRunID = manifest.Blind.ObservationRunID
	}
	if loaded.hasChallenge {
		archive := loaded.archives[manifest.Challenge.SessionID]
		run := sessionRunFromTranscript(loaded.transcripts[manifest.Challenge.SessionID], nil, archive)
		rec.Challenge = &ChallengeResult{
			Review: loaded.review, ReviewHash: CanonicalAdversarialReviewHash(loaded.review),
			RawReview: loaded.rawReview, RawReviewHash: manifest.RawReviewHash,
			ReviewDerivation: append([]string(nil), loaded.reviewDerivation...),
			SessionID:        manifest.Challenge.SessionID, Session: run,
		}
		if !loaded.hasRawReview {
			rec.Challenge.RawReview = AdversarialReview{}
			rec.Challenge.RawReviewHash = ""
			rec.Challenge.ReviewDerivation = nil
		}
		rec.ChallengeObservations = archive.Observations
		rec.ChallengeCapturedSpans = archive.SourceSpans
		rec.ChallengeObservationRunID = manifest.Challenge.ObservationRunID
	}
	return rec, nil
}

func sessionRunFromTranscript(t AgentTranscript, final any, archive ObservationArchive) SessionRun {
	store := &observationStore{observations: append([]RecordedObservation(nil), archive.Observations...)}
	namespace := &ObservationNamespace{stores: map[string]*observationStore{t.SessionID: store}}
	return SessionRun{
		SessionID:        t.SessionID,
		Role:             t.Role,
		Phase:            t.Phase,
		Final:            final,
		FinalContent:     t.FinalContent,
		FinalHash:        t.FinalHash,
		SystemPrompt:     t.SystemPrompt,
		Messages:         append([]llm.ChatMessage(nil), t.Messages...),
		PromptInput:      t.PromptInput,
		PromptHash:       t.PromptHash,
		PinnedCaseHash:   t.PinnedCaseHash,
		ResponseHash:     t.ResponseHash,
		TranscriptHash:   t.TranscriptHash,
		Steps:            t.Steps,
		ProviderAttempts: t.ProviderAttempts,
		ToolCalls:        t.ToolCalls,
		SourceBytes:      t.SourceBytes,
		ErrorClass:       t.ErrorClass,
		Provenance:       t.Provenance,
		Observations:     namespace.SessionView(t.SessionID),
	}
}

// readStage0Dependency recovers the typed dependency fact persisted by Stage 0
// so replay re-runs the same applicability comparison from captured inputs.
// Older runs without the optional fact simply replay with no dependency
// context; a present malformed fact is a replay error.
func readStage0Dependency(dir string) (*DependencyApplicability, error) {
	data, err := readContainedRegularFile(dir, "stage0.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var doc struct {
		Dependency *DependencyApplicability `json:"dependency_applicability,omitempty"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("stage0.json does not parse: %w", err)
	}
	if doc.Dependency == nil {
		return nil, nil
	}
	if doc.Dependency.SchemaVersion != DependencyApplicabilitySchemaVersion {
		return nil, fmt.Errorf("dependency fact schema %q is not %s", doc.Dependency.SchemaVersion, DependencyApplicabilitySchemaVersion)
	}
	if !doc.Dependency.Result.Valid() {
		return nil, fmt.Errorf("dependency fact result %q is invalid", doc.Dependency.Result)
	}
	return doc.Dependency, nil
}

func readStage0MeasuredBuildHash(dir, acquisitionSchema string) (string, error) {
	if !acquisitionSchemaIsV4(acquisitionSchema) {
		return "", nil
	}
	data, err := readContainedRegularFile(dir, "stage0.json")
	if err != nil {
		return "", err
	}
	var doc struct {
		MeasuredBuildHash string `json:"measured_build_hash"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("stage0.json measured build: %w", err)
	}
	return doc.MeasuredBuildHash, nil
}

// readStage0AdvisorySymbols recovers the advisory's declared symbols from the
// captured Stage 0 projection. Absence is not an error: a symbol-less advisory
// or an older run without the projection yields no symbols.
func readStage0AdvisorySymbols(dir string) ([]string, error) {
	data, err := readContainedRegularFile(dir, "stage0.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var doc struct {
		ResolutionVulnerability struct {
			AffectedSymbols []struct {
				Package string `json:"package"`
				Symbol  string `json:"symbol"`
			} `json:"affected_symbols"`
		} `json:"resolution_vulnerability"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("stage0.json does not parse: %w", err)
	}
	var out []string
	for _, symbol := range doc.ResolutionVulnerability.AffectedSymbols {
		name := symbol.Symbol
		if symbol.Package != "" && name != "" {
			name = symbol.Package + "." + name
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

func blindAssessmentOf(record AgentRunRecord) *AgentAssessment {
	if record.Blind == nil {
		return nil
	}
	a := record.Blind.Assessment
	return &a
}

func reviewOf(record AgentRunRecord) *AdversarialReview {
	if record.Challenge == nil {
		return nil
	}
	r := record.Challenge.Review
	return &r
}

// replayTriageObservations returns the investigator archive, matching the
// live builder's evidence scope. Reviewer observations are separate role-local
// stores and are not merged into the investigator's AST evidence.
func replayTriageObservations(record AgentRunRecord) []RecordedObservation {
	if record.Investigator == nil {
		return nil
	}
	return append([]RecordedObservation(nil), record.Investigator.Observations...)
}

// clearObservationOwnership restores the in-memory observation shape that
// live v7/v1 composition saw. Session archives stamp role/session ownership
// when they are prepared; the live fact projection ran before that stamp, so
// replay must not add provenance the recorded answer never contained.
func clearObservationOwnership(in []RecordedObservation) []RecordedObservation {
	out := append([]RecordedObservation(nil), in...)
	for i := range out {
		out[i].Role = ""
		out[i].SessionID = ""
	}
	return out
}

func agentVerificationRequest(manifest AgentManifest, rec AgentRunRecord, snapshot SnapshotManifest) ClaimVerificationRequest {
	req := ClaimVerificationRequest{
		FindingID:        manifest.FindingID,
		SnapshotHash:     manifest.SnapshotHash,
		BuildContext:     manifest.BuildContext,
		BuildContextHash: manifest.BuildContextHash,
		Snapshot:         snapshot,
		Investigator: ClaimVerificationRole{
			Role:          VerificationRoleInvestigator,
			SessionID:     rec.Investigator.Run.SessionID,
			RunID:         rec.Investigator.ObservationRunID,
			Assessment:    rec.Investigator.Assessment,
			Observations:  rec.Investigator.Observations,
			CapturedSpans: rec.Investigator.CapturedSpans,
		},
	}
	if rec.Blind != nil {
		req.BlindReviewer = &ClaimVerificationRole{
			Role:          VerificationRoleBlindReviewer,
			SessionID:     rec.Blind.SessionID,
			RunID:         rec.BlindObservationRunID,
			Assessment:    rec.Blind.Assessment,
			Observations:  rec.BlindObservations,
			CapturedSpans: rec.BlindCapturedSpans,
		}
	}
	// A new stamped challenge archive carries its own run/attempt identity.
	// Replay must pass that persisted pin into challenge verification instead
	// of letting the historical session-id fallback restamp it. An older run
	// without the stamp keeps the original fallback path.
	req.ChallengeObservationRunID = rec.ChallengeObservationRunID
	return req
}

// rebuildV7AnswerFromRecord re-derives the v7 primary answer from the same
// captured surfaces the live writer consumed. It is used by publication and
// replay, so an answer cannot be accepted unless both paths reproduce it.
func acquisitionAdvisoryDigest(acq *EvidenceAcquisition) string {
	if acq == nil {
		return ""
	}
	return acq.AdvisoryDigest
}

func acquisitionAdvisoryEntry(acq *EvidenceAcquisition) string {
	if acq == nil {
		return ""
	}
	return acq.AdvisoryEntry
}

func rebuildV7AnswerFromRecord(
	record AgentRunRecord,
	pkg AgentDecisionPackage,
	snapshotHash string,
	dependency *DependencyApplicability,
	advisorySymbols []string,
	affected []AffectedSymbol,
	profile *TriageProfile,
	requirements []PrerequisiteRequirement,
	requestedTarget *TriageTarget,
	archive *ObservationArchive,
	binding *PrerequisiteRequirementBinding,
	releaseBinding *productbaffected.ReleasePackageScopeBinding,
	measuredBuildHash string,
	advisoryRaw []byte,
	launcherAuthority *CapturedLauncherAuthority,
	proofOverride *ProofOverrideInput,
) (TriageAnswer, error) {
	buildHash := pkg.Acquisition.EffectiveBuildHash
	advisoryDigest := firstNonEmpty(dependencyAdvisoryDigest(dependency), pkg.Acquisition.AdvisoryDigest)
	advisoryEntry := firstNonEmpty(dependencyAffectedEntry(dependency), pkg.Acquisition.AdvisoryEntry)
	prerequisiteTarget := requestedTarget
	if acquisitionSchemaIsV4(pkg.Acquisition.SchemaVersion) {
		buildHash = record.BuildContextHash
		if binding == nil {
			return TriageAnswer{}, errors.New("v4 acquisition requires the archived requirement inventory")
		}
		prerequisiteTarget, profile = binding.RequestedTarget, binding.Profile
		advisoryDigest, advisoryEntry = binding.PrimaryAdvisoryDigest, dependencyAffectedEntry(dependency)
	} else {
		binding = nil
		measuredBuildHash = ""
	}
	var observations, blindObs, challengeObs []RecordedObservation
	if record.Investigator != nil {
		observations = record.Investigator.Observations
	}
	blindObs, challengeObs = record.BlindObservations, record.ChallengeObservations
	if !acquisitionSchemaIsV4(pkg.Acquisition.SchemaVersion) {
		observations = clearObservationOwnership(observations)
		blindObs = clearObservationOwnership(blindObs)
		challengeObs = clearObservationOwnership(challengeObs)
	}
	var investigator AgentAssessment
	if record.Investigator != nil {
		investigator = record.Investigator.Assessment
	}
	var blindAssessment *AgentAssessment
	if record.Blind != nil {
		a := record.Blind.Assessment
		blindAssessment = &a
	}
	var review *AdversarialReview
	if record.Challenge != nil {
		r := record.Challenge.Review
		review = &r
	}
	factInput := ReachabilityFactInput{
		FindingID:             pkg.FindingID,
		Scope:                 pkg.Scope,
		SnapshotHash:          firstNonEmpty(pkg.Scope.SnapshotHash, snapshotHash),
		ProfileDigest:         profileDigestOf(profile),
		ReleaseScope:          pkg.ReleaseScope,
		ReleaseScopeBinding:   releaseBinding,
		MeasuredBuildHash:     measuredBuildHash,
		EffectiveBuildHash:    buildHash,
		EntryModulePolicy:     evidenceAcquisitionPolicy(pkg.Acquisition),
		Dependency:            dependency,
		AdvisorySymbols:       advisorySymbols,
		RequirementBinding:    binding,
		AffectedSymbols:       affected,
		Observations:          observations,
		BlindObservations:     blindObs,
		ChallengeObservations: challengeObs,
		Verification:          record.Verification,
		Assessment:            &investigator,
	}
	facts := BuildReachabilityFacts(factInput)
	if archive != nil {
		facts = ReplaceEntryModuleFacts(facts, factInput, archive.Observations)
	}
	acquisition := pkg.Acquisition
	if acquisition != nil && acquisitionSchemaNeedsRederive(acquisition.SchemaVersion) {
		if archive == nil {
			return TriageAnswer{}, errors.New("acquisition rederivation requires the selected witness archive")
		}
		rederived, err := RederiveAcquisitionFindings(*acquisition, *archive, AcquisitionReplayInput{
			FindingID: pkg.FindingID, SnapshotHash: firstNonEmpty(pkg.Scope.SnapshotHash, snapshotHash),
			Scope: pkg.Scope, AdvisoryDigest: advisoryDigest,
			AdvisoryEntry: advisoryEntry,
			AdvisoryRaw:   append([]byte(nil), advisoryRaw...),
			Target:        prerequisiteTarget, Profile: profile, EffectiveBuildHash: buildHash,
			MeasuredBuildHash: measuredBuildHash,
			ReleaseScope:      pkg.ReleaseScope, ReleaseScopeBinding: releaseBinding, Dependency: dependency, AdvisorySymbols: advisorySymbols,
			AffectedSymbols: affected, Requirements: requirements, Facts: facts,
			RequirementBinding: binding,
			// The reviewed authority is an independent input restored from
			// investigation-inputs.json, never a field of the acquisition
			// record or its proof payload.
			LauncherAuthority: cloneCapturedLauncherAuthority(launcherAuthority),
			Observations:      observations, BlindObservations: blindObs, ChallengeObservations: challengeObs,
			RolePools: agentRecordRolePools(record, pkg.RunID),
		})
		if err != nil {
			return TriageAnswer{}, err
		}
		acquisition = &rederived
		record.Acquisition = &rederived
	}
	return BuildTriageAnswerV7(TriageAnswerV7Input{
		TriageAnswerInput: TriageAnswerInput{
			FindingID:              pkg.FindingID,
			Scope:                  pkg.Scope,
			SnapshotHash:           firstNonEmpty(pkg.Scope.SnapshotHash, snapshotHash),
			ReleaseScope:           pkg.ReleaseScope,
			Dependency:             dependency,
			AdvisoryDigest:         advisoryDigest,
			AffectedEntry:          advisoryEntry,
			Profile:                profile,
			EffectiveBuildHash:     buildHash,
			MeasuredBuildHash:      measuredBuildHash,
			Requirements:           requirements,
			AdvisorySymbols:        advisorySymbols,
			AffectedSymbols:        affected,
			Observations:           observations,
			BlindObservations:      blindObs,
			ChallengeObservations:  challengeObs,
			Verification:           record.Verification,
			InvestigatorAssessment: investigator,
			BlindAssessment:        blindAssessment,
			Review:                 review,
			ReachabilityFacts:      facts,
			RequestedTarget:        requestedTarget,
		},
		RequirementBinding: binding,
		Acquisition:        acquisition,
		ProofOverride:      proofOverride,
	})
}

// agentResolutionInput is the one resolution-input assembly the live writer
// and offline replay both use. It binds the recorded role artifacts, the
// recorded primary answer and, when the run established one, the same
// independently recomputed proof override composition consumed. The override
// is never read from the saved verdict or certificate: its rule/condition
// identity and Stage 0 came from BindReviewedLocus over the archived inputs.
func agentResolutionInput(record AgentRunRecord, substantive bool, override *ProofOverrideInput) (ResolutionInput, error) {
	if substantive {
		if record.Investigator == nil || record.Blind == nil || record.Challenge == nil || record.Verification == nil {
			return ResolutionInput{}, errors.New("substantive resolution requires investigator, blind, challenge and verification artifacts")
		}
		ri := ResolutionInput{
			Mode:                   record.Decision.DecisionMode,
			FindingID:              record.Decision.FindingID,
			Scope:                  record.Decision.Scope,
			BuildContext:           record.BuildContext,
			ReleaseScope:           cloneReleasePackageScope(record.Decision.ReleaseScope),
			InvestigatorSessionID:  record.Investigator.Run.SessionID,
			BlindReviewerSessionID: record.Blind.SessionID,
			Investigator:           record.Investigator.Assessment,
			BlindAssessment:        &record.Blind.Assessment,
			Review:                 &record.Challenge.Review,
			Verification:           *record.Verification,
			EvidenceIntegrityValid: record.State.EvidenceIntegrityValid,
			ArtifactsPersisted:     record.State.ArtifactsPersisted,
			ReviewerConfigured:     record.State.ReviewerConfigured,
			ClosureCapReached:      record.State.ClosureCapReached,
			UnresolvedPremises:     record.State.UnresolvedPremises,
			InputUnavailableReason: record.State.InputUnavailableReason,
			TechnicalFailureReason: record.State.TechnicalFailureReason,
			Triage:                 record.Decision.Triage,
			ProofOverride:          override,
		}
		return ri, nil
	}
	ri := ResolutionInput{
		Mode:                   record.Decision.DecisionMode,
		FindingID:              record.Decision.FindingID,
		Scope:                  record.Decision.Scope,
		ArtifactsPersisted:     record.State.ArtifactsPersisted,
		ReviewerConfigured:     record.State.ReviewerConfigured,
		InputUnavailableReason: record.State.InputUnavailableReason,
		TechnicalFailureReason: record.State.TechnicalFailureReason,
		Triage:                 record.Decision.Triage,
	}
	return ri, nil
}

func recomputeAgentResolution(record AgentRunRecord, substantive bool, override *ProofOverrideInput) (FinalResolution, error) {
	ri, err := agentResolutionInput(record, substantive, override)
	if err != nil {
		return FinalResolution{}, err
	}
	return ResolveAgentDecision(ri)
}

func readAgentArtifact(dir string, ref AgentArtifactRef) ([]byte, error) {
	data, err := readContainedRegularFile(dir, ref.Path)
	if err != nil {
		return nil, fmt.Errorf("artifact %q is missing or not a contained regular file: %w", ref.Path, err)
	}
	if int64(len(data)) != ref.Size {
		return nil, fmt.Errorf("artifact %q size %d does not match recorded %d", ref.Path, len(data), ref.Size)
	}
	if hashBytes(data) != ref.SHA256 {
		return nil, fmt.Errorf("artifact %q sha256 does not match its recorded bytes", ref.Path)
	}
	return data, nil
}

func agentManifestRef(manifest AgentManifest, path string) (AgentArtifactRef, bool) {
	for _, ref := range manifest.Artifacts {
		if ref.Path == path {
			return ref, true
		}
	}
	return AgentArtifactRef{}, false
}

func readAgentObservationArchive(dir string, ref AgentArtifactRef) (ObservationArchive, error) {
	data, err := readAgentArtifact(dir, ref)
	if err != nil {
		return ObservationArchive{}, err
	}
	var archive ObservationArchive
	if err := strictAgentJSON(data, &archive); err != nil {
		return archive, err
	}
	if archive.SchemaVersion != ObservationArchiveSchemaVersion {
		return archive, fmt.Errorf("observation archive schema %q is not %s", archive.SchemaVersion, ObservationArchiveSchemaVersion)
	}
	if err := archive.resolvePayloads(); err != nil {
		return archive, err
	}
	if err := archive.validateSourceSpans(); err != nil {
		return archive, err
	}
	return archive, nil
}

func verifyAgentDecisionAudit(dir string, manifest AgentManifest, pkg AgentDecisionPackage) error {
	data, err := readContainedRegularFile(dir, filepath.Join("audit", "events.jsonl"))
	if err != nil {
		return fmt.Errorf("agent_decision audit event is required: %w", err)
	}
	var found *AuditEvent
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Type != AuditEventAgentDecision {
			continue
		}
		if ev.RunID != pkg.RunID || ev.Scope != pkg.FindingID || ev.Agent == nil {
			continue
		}
		if found != nil {
			return errors.New("multiple agent_decision audit events bind this run")
		}
		copy := ev
		found = &copy
	}
	if found == nil {
		return errors.New("agent_decision audit event is missing")
	}
	a := found.Agent
	if a.ManifestHash != manifest.Hash {
		return errors.New("agent_decision audit manifest hash does not match agent-manifest.json")
	}
	if a.DecisionHash != CanonicalAgentDecisionPackageHash(pkg) {
		return errors.New("agent_decision audit decision hash does not match decision.json")
	}
	if a.ResolutionHash != hashCanonical(pkg.Resolution) {
		return errors.New("agent_decision audit resolution hash does not match decision.json")
	}
	if a.Authorized != pkg.Resolution.Authorized {
		return errors.New("agent_decision audit authorization flag does not match the recorded resolution")
	}
	if a.Outcome != string(pkg.Resolution.Outcome) || a.Verdict != string(pkg.Resolution.Verdict) ||
		a.Action != string(pkg.Resolution.Action) || a.Authority != string(pkg.Resolution.Authority) {
		return errors.New("agent_decision audit resolution axes do not match decision.json")
	}
	if len(a.Artifacts) != len(manifest.Artifacts) {
		return errors.New("agent_decision audit artifact count does not match the manifest")
	}
	for i, ref := range manifest.Artifacts {
		got := a.Artifacts[i]
		if got.Path != ref.Path || got.SchemaVersion != ref.SchemaVersion || got.SHA256 != ref.SHA256 || got.Size != ref.Size {
			return fmt.Errorf("agent_decision audit artifact %q does not match the manifest", ref.Path)
		}
	}
	if a.InvestigatorID != roleSessionID(manifest.Investigator) ||
		a.BlindReviewerID != roleSessionID(manifest.Blind) ||
		a.ChallengeID != roleSessionID(manifest.Challenge) {
		return errors.New("agent_decision audit role sessions do not match the manifest")
	}
	var models []AgentModelAudit
	for _, role := range []*AgentRoleManifest{manifest.Investigator, manifest.Blind, manifest.Challenge} {
		if role == nil {
			continue
		}
		models = append(models, AgentModelAudit{
			SessionID: role.SessionID, Role: string(role.Role), Phase: string(role.Phase),
			RequestedModel: role.Model.RequestedModel, DeclaredFamily: role.Model.DeclaredFamily,
			ReturnedModel: role.Model.ReturnedModel,
			Providers:     append([]string(nil), role.Model.ProviderFingerprints...),
			Exchanges:     len(role.Model.Exchanges),
		})
	}
	if len(a.Models) != len(models) {
		return errors.New("agent_decision audit model count does not match the manifest")
	}
	for i := range models {
		got, want := a.Models[i], models[i]
		if got.SessionID != want.SessionID || got.Role != want.Role || got.Phase != want.Phase ||
			got.RequestedModel != want.RequestedModel || got.DeclaredFamily != want.DeclaredFamily ||
			got.ReturnedModel != want.ReturnedModel || got.Exchanges != want.Exchanges ||
			len(got.Providers) != len(want.Providers) {
			return fmt.Errorf("agent_decision audit model %d does not match the manifest", i)
		}
		for j := range want.Providers {
			if got.Providers[j] != want.Providers[j] {
				return fmt.Errorf("agent_decision audit model %d provider fingerprint %d does not match the manifest", i, j)
			}
		}
	}
	return nil
}

func roleSessionID(role *AgentRoleManifest) string {
	if role == nil {
		return ""
	}
	return role.SessionID
}

// ReplayAnswerLabels returns the answer axis of a replay report. A v6
// report uses its recomputed triage object; a historical v5 package uses the
// recorded recommendation.v1/v2 verdict and never fabricates INCONCLUSIVE.
func ReplayAnswerLabels(rep AgentReplayReport) (answer, coverage string) {
	if rep.Triage != nil {
		if rep.Triage.Status != "" {
			return StatusLabel(*rep.Triage), string(rep.Triage.Scope.Coverage)
		}
		return ExploitabilityLabel(rep.Triage.Exploitability), string(rep.Triage.Scope.Coverage)
	}
	if rep.RecordedRecommendation != nil && rep.RecordedRecommendation.Exploitability.Valid() {
		return ExploitabilityLabel(rep.RecordedRecommendation.Exploitability), "HISTORICAL_RECORDED"
	}
	return "INCONCLUSIVE", string(TriageCoverageUnverified)
}

// readStage0AdvisoryText recovers the frozen advisory summary and description
// from the captured Stage 0 projection. They never become evidence; the v7
// acquisition planner uses them only to select a generic mechanism class, so
// replay must pass the same recorded text the live composition received.
func readStage0AdvisoryText(dir string) (string, string, error) {
	data, err := readContainedRegularFile(dir, "stage0.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", nil
		}
		return "", "", err
	}
	var doc struct {
		ResolutionVulnerability struct {
			Summary     string `json:"summary"`
			Description string `json:"description"`
		} `json:"resolution_vulnerability"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", fmt.Errorf("stage0.json does not parse: %w", err)
	}
	return doc.ResolutionVulnerability.Summary, doc.ResolutionVulnerability.Description, nil
}

// loadAgentRunStage0 rebuilds the Stage 0 result a live run published
// against, from the run directory alone. The investigation inputs are read
// with ReadInvestigationInputs so the captured advisory/fix bytes and the
// derived requirement binding are present; the metadata-only stage0.json
// projection is never used as a stand-in for those bytes. A run without a
// stage0.json predates the pinned Stage 0 contract and yields nil.
func loadAgentRunStage0(dir string) (*Stage0Result, error) {
	data, err := readContainedRegularFile(dir, "stage0.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stage0.json is required: %w", err)
	}
	var doc stage0Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("stage0.json does not parse: %w", err)
	}
	if doc.SchemaVersion != Stage0DocumentSchemaVersion {
		return nil, fmt.Errorf("stage0.json schema %q is not %s", doc.SchemaVersion, Stage0DocumentSchemaVersion)
	}
	inputBytes, err := readContainedRegularFile(dir, "input.json")
	if err != nil {
		return nil, fmt.Errorf("input.json is required: %w", err)
	}
	findings, err := ParseFindings(bytes.NewReader(inputBytes))
	if err != nil || len(findings) != 1 {
		return nil, fmt.Errorf("input.json does not hold exactly one finding: %w", err)
	}
	snapshotBytes, err := readContainedRegularFile(dir, "snapshot.json")
	if err != nil {
		return nil, fmt.Errorf("snapshot.json is required: %w", err)
	}
	var snapshot SnapshotManifest
	if err := json.Unmarshal(snapshotBytes, &snapshot); err != nil {
		return nil, fmt.Errorf("snapshot.json does not parse: %w", err)
	}
	dependency, err := readStage0Dependency(dir)
	if err != nil {
		return nil, err
	}
	s0 := Stage0Result{
		Input: findings[0], Snapshot: snapshot, Advisory: doc.Advisory,
		Dependency: dependency, BuildTarget: cloneBuildTarget(doc.BuildTarget),
		ReleaseToolchain: doc.ReleaseToolchain, Toolchain: doc.Toolchain,
	}
	if doc.ResolutionVuln != nil || doc.ResolutionProjection.AffectedSymbols != nil {
		s0.Resolution = &AdvisoryResolution{
			Vulnerability: doc.ResolutionVuln, Projection: doc.ResolutionProjection, Record: doc.Advisory,
		}
	}
	if materialsBytes, merr := readContainedRegularFile(dir, "materials.json"); merr == nil {
		if err := json.Unmarshal(materialsBytes, &s0.Materials); err != nil {
			return nil, fmt.Errorf("materials.json does not parse: %w", err)
		}
	} else if !errors.Is(merr, os.ErrNotExist) {
		return nil, merr
	}
	inputs, err := ReadInvestigationInputs(dir)
	if err != nil {
		return nil, err
	}
	if !inputs.Empty() {
		s0.Investigation = inputs
	}
	if s0.Investigation.BuildTarget == nil {
		s0.Investigation.BuildTarget = cloneBuildTarget(doc.BuildTarget)
	}
	if s0.BuildTarget == nil {
		s0.BuildTarget = cloneBuildTarget(s0.Investigation.BuildTarget)
	}
	return &s0, nil
}

// readAgentProofOverride reconstructs the admitted mandatory falsifier a
// published decision may have used, from the same independently pinned
// artifacts composition consumed: the sealed investigator assessment (its
// proposal index), decision.json's recorded proofs, the Stage 0 materials and
// the captured investigation bytes. The trusted rule and condition binding
// are recomputed through BindReviewedLocus; the certificate's own rule and
// condition fields are only used to select a candidate and are re-verified
// against that recomputation. A checker-minted certificate is re-minted from
// the archived Stage 0 and the investigator's own observation archive and
// must equal the persisted copy; the persisted copy never authorizes by
// itself. It performs no kernel/tool call and writes nothing.
func readAgentProofOverride(dir string, pkg AgentDecisionPackage, investigator AgentAssessment,
	observations []RecordedObservation) (*ProofOverrideInput, error) {
	if len(pkg.FalsifierProofs) == 0 {
		return nil, nil
	}
	snapshotHash := pkg.Scope.SnapshotHash
	if snapshotHash == "" {
		return nil, nil
	}
	s0, err := loadAgentRunStage0(dir)
	if err != nil {
		return nil, err
	}
	if s0 == nil || s0.Snapshot.ContentHash == "" || s0.Snapshot.ContentHash != snapshotHash {
		return nil, nil
	}
	projection, err := BindReviewedLocus(s0, pkg.Audit.RulesetHash)
	if err != nil || projection == nil {
		// A run without a reviewed mandatory operation has no trusted
		// binding to reduce, so no certificate can authorize an override.
		// The recorded resolution still has to reproduce without it.
		return nil, nil
	}
	binding := projection.Binding
	if err := ValidateMandatoryConditionBinding(binding); err != nil {
		return nil, fmt.Errorf("recomputed mandatory condition binding: %w", err)
	}
	checkerProof, err := reconstructCheckerProof(pkg, binding, *s0, observations)
	if err != nil {
		return nil, err
	}
	proofs := append([]FalsifierProof(nil), pkg.FalsifierProofs...)
	sort.Slice(proofs, func(i, j int) bool { return proofs[i].ID < proofs[j].ID })
	for _, proof := range proofs {
		if proof.Status != FalsifierVerified || !proof.Mandatory ||
			proof.Kind != FalsifierLocusFunctionAbsent ||
			proof.ConditionID != binding.ConditionID {
			continue
		}
		selected := proof
		if proof.ProposalID == "" {
			// Only the certificate re-minted from the archived evidence may
			// authorize the override; the persisted checker copy has already
			// been required to match it byte-for-byte.
			if checkerProof == nil {
				continue
			}
			selected = *checkerProof
		}
		if !proofOverrideCandidateAdmitted(selected, investigator, *s0, &binding,
			MandatoryLocusConditionRuleID, MandatoryLocusConditionRuleVersion,
			snapshotHash, binding.Scope.MeasuredBuildHash) {
			continue
		}
		return &ProofOverrideInput{
			Proof:       selected,
			Binding:     &binding,
			Stage0:      *s0,
			RuleID:      MandatoryLocusConditionRuleID,
			RuleVersion: MandatoryLocusConditionRuleVersion,
			RuleSetHash: pkg.Audit.RulesetHash,
		}, nil
	}
	return nil, nil
}

// reconstructCheckerProof re-derives the checker-owned unreachability
// certificate from the archived Stage 0 and the investigator's archived
// observations. It runs only when the published decision claims such a
// certificate for the recomputed condition: the persisted proof must then be
// exactly reproducible, and its report hash must reproduce from the archived
// proofs. Any missing, partial or altered observation yields an error rather
// than a silently weaker resolution.
func reconstructCheckerProof(pkg AgentDecisionPackage, binding MandatoryConditionBinding,
	s0 Stage0Result, observations []RecordedObservation) (*FalsifierProof, error) {
	claimed := 0
	for _, proof := range pkg.FalsifierProofs {
		if proof.ConditionID == binding.ConditionID && CheckerMintedProof(proof) && proof.Status == FalsifierVerified {
			claimed++
		}
	}
	if claimed == 0 {
		return nil, nil
	}
	minted, ok := MintCheckerUnreachabilityProof(CheckerUnreachabilityProofInput{
		Binding:      binding,
		Stage0:       s0,
		RunID:        AttemptRunID(pkg.FindingID, 1),
		Attempt:      1,
		Observations: observations,
	})
	if !ok {
		return nil, fmt.Errorf("checker-owned certificate for condition %s does not reconstruct from the archived Stage 0 and role observations", binding.ConditionID)
	}
	matched := 0
	for _, proof := range pkg.FalsifierProofs {
		if proof.ID != minted.ID {
			continue
		}
		if hashCanonical(proof) != hashCanonical(minted) {
			return nil, fmt.Errorf("persisted certificate %s does not match the reconstructed checker-owned proof", minted.ID)
		}
		matched++
	}
	if claimed != 1 || matched != 1 {
		return nil, fmt.Errorf("checker-owned certificates for condition %s: %d claimed, %d reconstruct; exactly one is required",
			binding.ConditionID, claimed, matched)
	}
	if pkg.Audit.FalsifierHash != "" {
		report := NewFalsifierReport(pkg.Audit.RulesetHash, pkg.FalsifierProofs...)
		if report.Hash != pkg.Audit.FalsifierHash {
			return nil, fmt.Errorf("falsifier report hash %s does not reproduce from the archived proofs (%s)",
				pkg.Audit.FalsifierHash, report.Hash)
		}
	}
	return &minted, nil
}
