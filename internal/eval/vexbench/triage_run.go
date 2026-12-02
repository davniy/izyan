package vexbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/triage"
)

// VexTriageRunSchemaVersion pins the execution run schema. v2 is the
// real-execution record: it carries the immutable attempt identity, the arm,
// the repeat index and per-role provenance. A v2 record is only written
// after the executor actually ran; there is no metadata-only placeholder.
const VexTriageRunSchemaVersion = "vex-triage-run.v2"

// Execution arm names. The full arm is investigator + blind reviewer +
// challenge reviewer + deterministic verification. The single-agent arm is
// the matched evaluation-only control: the same investigator model, prompt,
// tools, limits and pinned inputs, without the reviewer.
const (
	ArmFull           = "full"
	ArmSingleAgent    = "single_agent"
	StatusExecuted    = "executed"
	StatusFailed      = "failed"
	StatusUnavailable = "input_unavailable"
)

// ModelPricing records version-pinned pricing per token.
type ModelPricing struct {
	VersionID          string  `json:"version_id"`
	PromptPerToken     float64 `json:"prompt_per_token"`
	CompletionPerToken float64 `json:"completion_per_token"`
}

// ModelPin pins the exact model configuration and observed identity. Family
// is the declared model family the reviewer-diversity policy evaluates; it is
// never inferred from the model name.
type ModelPin struct {
	RequestedModel      string        `json:"requested_model"`
	ReturnedModel       string        `json:"returned_model,omitempty"`
	Family              string        `json:"family"`
	ProviderFingerprint string        `json:"provider_fingerprint,omitempty"`
	MutableAlias        bool          `json:"mutable_alias"`
	Pricing             *ModelPricing `json:"pricing,omitempty"`
}

// VexTriageRoleRun is the exact provenance of one role/phase session. It
// carries the model/family actually requested, the verbatim prompt surface,
// every provider exchange (including failed attempts), the observed usage
// and the final content. A role that never ran is absent; it is never
// synthesized from another role's result.
type VexTriageRoleRun struct {
	Role             string             `json:"role"`
	Phase            string             `json:"phase"`
	SessionID        string             `json:"session_id"`
	RequestedModel   string             `json:"requested_model"`
	ReturnedModel    string             `json:"returned_model,omitempty"`
	Family           string             `json:"family"`
	Attempts         int                `json:"attempts"`
	PromptHash       string             `json:"prompt_hash"`
	PromptInput      triage.PromptInput `json:"prompt_input"`
	ResponseHash     string             `json:"response_hash,omitempty"`
	TranscriptHash   string             `json:"transcript_hash,omitempty"`
	FinalContent     string             `json:"final_content,omitempty"`
	HasUsage         bool               `json:"has_usage"`
	PromptTokens     *int64             `json:"prompt_tokens,omitempty"`
	CompletionTokens *int64             `json:"completion_tokens,omitempty"`
	TotalTokens      *int64             `json:"total_tokens,omitempty"`
	Exchanges        []llm.ChatExchange `json:"exchanges,omitempty"`
	ErrorClass       string             `json:"error_class,omitempty"`
	// ArtifactPath is the run-directory-relative transcript artifact when one
	// was persisted by the producer.
	ArtifactPath string `json:"artifact_path,omitempty"`
}

// Validate checks that a role record can stand as provenance: it names the
// role, model and family and carries the exact prompt identity. A role with a
// model but no family would silently defeat the reviewer-diversity contract.
func (r VexTriageRoleRun) Validate() error {
	if strings.TrimSpace(r.Role) == "" || strings.TrimSpace(r.Phase) == "" {
		return errors.New("vex-triage-run: role and phase are required")
	}
	if strings.TrimSpace(r.RequestedModel) == "" {
		return fmt.Errorf("vex-triage-run: role %s/%s has no requested model", r.Role, r.Phase)
	}
	if strings.TrimSpace(r.Family) == "" {
		return fmt.Errorf("vex-triage-run: role %s/%s has no declared model family", r.Role, r.Phase)
	}
	if strings.TrimSpace(r.PromptHash) == "" {
		return fmt.Errorf("vex-triage-run: role %s/%s has no prompt hash", r.Role, r.Phase)
	}
	if err := r.PromptInput.Validate(); err != nil {
		return fmt.Errorf("vex-triage-run: role %s/%s prompt input: %w", r.Role, r.Phase, err)
	}
	if r.PromptInput.PromptHash != r.PromptHash {
		return fmt.Errorf("vex-triage-run: role %s/%s prompt hash does not match the stored prompt", r.Role, r.Phase)
	}
	return nil
}

// VexTriageRun pins the complete execution provenance and accounts for real
// model usage. The attempt key is immutable: it hashes the finding, arm,
// repeat, prepared case, input bundle and freeze, so a changed pin or a
// retried overwrite is a different attempt rather than a silent replacement.
type VexTriageRun struct {
	SchemaVersion         string             `json:"schema_version"`
	AttemptKey            string             `json:"attempt_key"`
	FindingID             string             `json:"finding_id"`
	Arm                   string             `json:"arm"`
	Repeat                int                `json:"repeat"`
	InputBundleHash       string             `json:"input_bundle_hash"`
	PreparedCaseHash      string             `json:"prepared_case_hash"`
	FreezeHash            string             `json:"freeze_hash"`
	ProfileDigest         string             `json:"profile_digest,omitempty"`
	CodeCommit            string             `json:"code_commit"`
	Toolchain             string             `json:"toolchain"`
	ToolRegistryVersion   string             `json:"tool_registry_version"`
	PromptHash            string             `json:"prompt_hash,omitempty"`
	PromptInput           triage.PromptInput `json:"prompt_input,omitempty"`
	Model                 ModelPin           `json:"model"`
	ReviewerModel         *ModelPin          `json:"reviewer_model,omitempty"`
	ConfigHash            string             `json:"config_hash"`
	Authorized            bool               `json:"authorized"`
	Attempted             bool               `json:"attempted"`
	Executed              bool               `json:"executed"`
	Status                string             `json:"status"`
	Roles                 []VexTriageRoleRun `json:"roles,omitempty"`
	Exchanges             []llm.ChatExchange `json:"exchanges,omitempty"`
	TotalPromptTokens     *int64             `json:"total_prompt_tokens,omitempty"`
	TotalCompletionTokens *int64             `json:"total_completion_tokens,omitempty"`
	TotalTokens           *int64             `json:"total_tokens,omitempty"`
	CostUSD               *float64           `json:"cost_usd,omitempty"`
	CostStatus            string             `json:"cost_status"` // "assessed" | "unassessed"
	Outcome               string             `json:"outcome,omitempty"`
	Verdict               string             `json:"verdict,omitempty"`
	Action                string             `json:"action,omitempty"`
	Authority             string             `json:"authority,omitempty"`
	RunDir                string             `json:"run_dir,omitempty"`
	ArmResultRef          string             `json:"arm_result_ref,omitempty"`
	ErrorClass            string             `json:"error_class,omitempty"`
	Error                 string             `json:"error,omitempty"`
	ElapsedMS             int64              `json:"elapsed_ms"`
	ExecutedAt            time.Time          `json:"executed_at"`
}

// Validate validates that required pins are present and that the record's
// status cannot claim execution without a real role transcript.
func (r VexTriageRun) Validate() error {
	if r.SchemaVersion != VexTriageRunSchemaVersion {
		return fmt.Errorf("unexpected schema version %q, want %q", r.SchemaVersion, VexTriageRunSchemaVersion)
	}
	if strings.TrimSpace(r.AttemptKey) == "" {
		return errors.New("vex-triage-run: attempt_key is required")
	}
	if strings.TrimSpace(r.FindingID) == "" {
		return errors.New("vex-triage-run: finding_id is required")
	}
	if r.Arm != ArmFull && r.Arm != ArmSingleAgent {
		return fmt.Errorf("vex-triage-run: invalid arm %q", r.Arm)
	}
	if r.Repeat < 1 {
		return errors.New("vex-triage-run: repeat must be >= 1")
	}
	if strings.TrimSpace(r.ToolRegistryVersion) == "" {
		return errors.New("vex-triage-run: tool_registry_version is required")
	}
	if strings.TrimSpace(r.Model.RequestedModel) == "" {
		return errors.New("vex-triage-run: requested model is required")
	}
	if strings.TrimSpace(r.Model.Family) == "" {
		return errors.New("vex-triage-run: investigator model family is required")
	}
	if r.Arm == ArmFull && r.ReviewerModel != nil && strings.TrimSpace(r.ReviewerModel.Family) == "" {
		return errors.New("vex-triage-run: reviewer model family is required")
	}
	switch r.Status {
	case StatusExecuted:
		if !r.Attempted || !r.Executed {
			return errors.New("vex-triage-run: executed status requires attempted=true and executed=true")
		}
	case StatusFailed, StatusUnavailable:
		if !r.Attempted {
			return errors.New("vex-triage-run: a terminal status requires an actual attempt")
		}
		if r.Executed {
			return errors.New("vex-triage-run: a terminal status cannot claim executed")
		}
	default:
		return fmt.Errorf("vex-triage-run: invalid status %q", r.Status)
	}
	if r.Attempted && !r.Authorized {
		return errors.New("vex-triage-run: an attempt requires explicit authorization")
	}
	if r.Status == StatusExecuted {
		if strings.TrimSpace(r.PromptHash) == "" {
			return errors.New("vex-triage-run: prompt_hash is required")
		}
		if len(r.Roles) == 0 {
			return errors.New("vex-triage-run: executed status requires role provenance")
		}
	}
	seen := map[string]bool{}
	for _, role := range r.Roles {
		if r.Status == StatusExecuted {
			if err := role.Validate(); err != nil {
				return err
			}
		} else if strings.TrimSpace(role.Role) == "" || strings.TrimSpace(role.Phase) == "" {
			return errors.New("vex-triage-run: partial role provenance has no role/phase")
		}
		key := role.Role + "/" + role.Phase
		if seen[key] {
			return fmt.Errorf("vex-triage-run: duplicate role provenance %s", key)
		}
		seen[key] = true
	}
	if r.Arm == ArmSingleAgent && len(r.Roles) > 1 {
		return errors.New("vex-triage-run: single_agent arm cannot carry reviewer roles")
	}
	return nil
}

// RoleFromSession converts a completed session run into role provenance.
func RoleFromSession(run triage.SessionRun) VexTriageRoleRun {
	role := VexTriageRoleRun{
		Role:             string(run.Role),
		Phase:            string(run.Phase),
		SessionID:        run.SessionID,
		RequestedModel:   run.Provenance.RequestedModel,
		ReturnedModel:    run.Provenance.ReturnedModel,
		Family:           run.Provenance.DeclaredFamily,
		Attempts:         run.Provenance.Attempts,
		PromptHash:       run.PromptHash,
		PromptInput:      run.PromptInput,
		ResponseHash:     run.ResponseHash,
		TranscriptHash:   run.TranscriptHash,
		FinalContent:     run.FinalContent,
		HasUsage:         run.Provenance.UsageAvailable,
		PromptTokens:     run.Provenance.PromptTokens,
		CompletionTokens: run.Provenance.CompletionTokens,
		TotalTokens:      run.Provenance.TotalTokens,
		Exchanges:        append([]llm.ChatExchange(nil), run.Provenance.Exchanges...),
		ErrorClass:       run.ErrorClass,
	}
	if role.RequestedModel == "" {
		role.RequestedModel = run.Provenance.RequestedModel
	}
	if role.Family == "" {
		role.Family = run.Provenance.DeclaredFamily
	}
	return role
}

// ComputeUsage sums up observed token counts across role exchanges (or the
// legacy top-level exchanges when no roles are present) and computes cost if
// pricing is pinned. Missing or partial usage is never reported as measured.
func (r *VexTriageRun) ComputeUsage() {
	var exchanges []llm.ChatExchange
	if len(r.Roles) > 0 {
		for _, role := range r.Roles {
			exchanges = append(exchanges, role.Exchanges...)
		}
		r.Exchanges = append([]llm.ChatExchange(nil), exchanges...)
	} else {
		exchanges = r.Exchanges
	}
	var pTokens, cTokens, tTokens int64
	hasAnyUsage := false
	allAttemptsHaveUsage := len(exchanges) > 0
	for _, ex := range exchanges {
		if ex.HasUsage && ex.Usage != nil {
			hasAnyUsage = true
			if ex.Usage.PromptTokens != nil {
				pTokens += *ex.Usage.PromptTokens
			}
			if ex.Usage.CompletionTokens != nil {
				cTokens += *ex.Usage.CompletionTokens
			}
			if ex.Usage.TotalTokens != nil {
				tTokens += *ex.Usage.TotalTokens
			}
		} else {
			allAttemptsHaveUsage = false
		}
	}
	if hasAnyUsage && allAttemptsHaveUsage {
		r.TotalPromptTokens = &pTokens
		r.TotalCompletionTokens = &cTokens
		r.TotalTokens = &tTokens
		if r.Model.Pricing != nil && r.Model.Pricing.VersionID != "" {
			cost := float64(pTokens)*r.Model.Pricing.PromptPerToken + float64(cTokens)*r.Model.Pricing.CompletionPerToken
			r.CostUSD = &cost
			r.CostStatus = "assessed"
		} else {
			r.CostStatus = "unassessed"
		}
		return
	}
	r.CostStatus = "unassessed"
}

// Save writes vex-triage-run.v2 exclusively. An existing record is never
// overwritten: a retry must use a new attempt key/out directory.
func (r VexTriageRun) Save(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal vex-triage-run: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("vex-triage-run: refusing to overwrite existing record %s", path)
		}
		return fmt.Errorf("create vex-triage-run: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write vex-triage-run: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close vex-triage-run: %w", err)
	}
	return nil
}

// LoadRun reads one execution record.
func LoadRun(path string) (VexTriageRun, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return VexTriageRun{}, err
	}
	var run VexTriageRun
	if err := json.Unmarshal(data, &run); err != nil {
		return VexTriageRun{}, fmt.Errorf("decode %s: %w", path, err)
	}
	return run, nil
}

// AttemptKeyInput is the immutable identity of one benchmark attempt.
type AttemptKeyInput struct {
	FindingID        string `json:"finding_id"`
	Arm              string `json:"arm"`
	Repeat           int    `json:"repeat"`
	InputBundleHash  string `json:"input_bundle_hash"`
	PreparedCaseHash string `json:"prepared_case_hash"`
	FreezeHash       string `json:"freeze_hash"`
	ProfileDigest    string `json:"profile_digest,omitempty"`
}

// ComputeAttemptKey returns the deterministic attempt identity. Repeating an
// execution with any changed pin produces a different key; reusing a key in
// the same results root is a duplicate attempt and is refused by Save.
func ComputeAttemptKey(in AttemptKeyInput) string {
	data, _ := json.Marshal(in)
	sum := sha256.Sum256(data)
	return "vex-attempt-" + hex.EncodeToString(sum[:])
}

// ExecutionFreeze pins everything that must not change between scored
// attempts: prompts/schemas, models and families, tools, limits, policy,
// scorer version, runtime image and code identity.
type ExecutionFreeze struct {
	SchemaVersion           string                `json:"schema_version"`
	FrozenAt                time.Time             `json:"frozen_at"`
	InputBundleHash         string                `json:"input_bundle_hash"`
	CodeCommit              string                `json:"code_commit"`
	ExecutableSHA256        string                `json:"executable_sha256"`
	Image                   string                `json:"image"`
	Toolchain               string                `json:"toolchain"`
	ToolRegistryVersion     string                `json:"tool_registry_version"`
	PromptContract          string                `json:"prompt_contract"`
	PromptSchemaVersion     string                `json:"prompt_schema_version"`
	AssessmentSchemaVersion string                `json:"assessment_schema_version"`
	PolicyHash              string                `json:"policy_hash"`
	ScorerVersion           string                `json:"scorer_version"`
	Investigator            ModelPin              `json:"investigator"`
	Reviewer                *ModelPin             `json:"reviewer,omitempty"`
	ReviewerConfig          triage.ReviewerConfig `json:"reviewer_config,omitempty"`
	MaxSteps                int                   `json:"max_steps"`
	MaxToolCalls            int                   `json:"max_tool_calls"`
	MaxSourceBytes          int64                 `json:"max_source_bytes"`
	TimeoutSeconds          int                   `json:"timeout_seconds"`
	Repeats                 int                   `json:"repeats"`
	Arms                    []string              `json:"arms"`
}

// IdentityHash hashes the freeze without its wall-clock timestamp, so a
// second invocation with identical pins is admitted while any changed pin is
// rejected.
func (f ExecutionFreeze) IdentityHash() string {
	copy := f
	copy.FrozenAt = time.Time{}
	data, _ := json.Marshal(copy)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Validate checks required freeze pins.
func (f ExecutionFreeze) Validate() error {
	if strings.TrimSpace(f.SchemaVersion) == "" {
		return errors.New("execution freeze: schema_version is required")
	}
	if strings.TrimSpace(f.InputBundleHash) == "" {
		return errors.New("execution freeze: input_bundle_hash is required")
	}
	if strings.TrimSpace(f.ExecutableSHA256) == "" {
		return errors.New("execution freeze: executable_sha256 is required")
	}
	if strings.TrimSpace(f.Toolchain) == "" {
		return errors.New("execution freeze: toolchain is required")
	}
	if strings.TrimSpace(f.ToolRegistryVersion) == "" {
		return errors.New("execution freeze: tool_registry_version is required")
	}
	if strings.TrimSpace(f.PolicyHash) == "" {
		return errors.New("execution freeze: policy_hash is required")
	}
	if strings.TrimSpace(f.ScorerVersion) == "" {
		return errors.New("execution freeze: scorer_version is required")
	}
	if strings.TrimSpace(f.Investigator.RequestedModel) == "" || strings.TrimSpace(f.Investigator.Family) == "" {
		return errors.New("execution freeze: investigator model and family are required")
	}
	if f.Repeats < 1 {
		return errors.New("execution freeze: repeats must be >= 1")
	}
	if len(f.Arms) == 0 {
		return errors.New("execution freeze: at least one arm is required")
	}
	return nil
}

// LoadOrCreateFreeze writes the freeze once and admits later invocations only
// when every pin (except the timestamp) matches. It returns the persisted
// freeze so callers use the original FrozenAt, not a new one.
func LoadOrCreateFreeze(path string, want ExecutionFreeze) (ExecutionFreeze, error) {
	if err := want.Validate(); err != nil {
		return ExecutionFreeze{}, err
	}
	if data, err := os.ReadFile(path); err == nil {
		var existing ExecutionFreeze
		if err := json.Unmarshal(data, &existing); err != nil {
			return ExecutionFreeze{}, fmt.Errorf("decode execution freeze %s: %w", path, err)
		}
		if existing.IdentityHash() != want.IdentityHash() {
			return ExecutionFreeze{}, fmt.Errorf("execution freeze %s already fixed with different pins (existing %s, requested %s)", path, existing.IdentityHash(), want.IdentityHash())
		}
		return existing, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return ExecutionFreeze{}, fmt.Errorf("read execution freeze: %w", err)
	}
	if want.FrozenAt.IsZero() {
		want.FrozenAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		return ExecutionFreeze{}, fmt.Errorf("marshal execution freeze: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return ExecutionFreeze{}, fmt.Errorf("create execution freeze: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return ExecutionFreeze{}, fmt.Errorf("write execution freeze: %w", err)
	}
	if err := f.Close(); err != nil {
		return ExecutionFreeze{}, fmt.Errorf("close execution freeze: %w", err)
	}
	return want, nil
}

// HashInputBundle computes a stable sha256 hash over prepared case bytes.
func HashInputBundle(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// AssessmentV4Additions is the benchmark-visible investigator prompt
// extension. It is identical to the live agentauto investigator contract;
// the matched single-agent control uses the same text so a review effect can
// never be confused with a prompt or tool difference.
const AssessmentV4Additions = "\n[assessment.v4 ADDITIONS]\n" +
	"Every response must carry `confidence`: {level: HIGH|MEDIUM|LOW, reason, material_uncertainties}. " +
	"A NOT_EXPLOITABLE verdict must also carry `negative_argument` with the absent prerequisite, its necessity, supporting claims/evidence, alternatives considered, the strongest counterexample, disconfirmation attempts and any unresolved remainder. " +
	"Optional `claim_check_assertions` request narrow typed checks: {id, claim_id, predicate, subject{kind,name,package,symbol}, parameters, expected: HOLDS|DISPROVED, scope, evidence_refs}. " +
	"Never emit authorization, verification status, resolution or machine-disposition fields; code owns them.\n"

// BuildBenchmarkInvestigatorPrompt reproduces the investigator system prompt
// for the pinned tool surface. It is the exact matched prompt contract for the
// full and single-agent arms.
func BuildBenchmarkInvestigatorPrompt(defs []llm.ToolDefinition, detTools bool) string {
	base := triage.BuildPrompt(defs, detTools)
	base = strings.ReplaceAll(base, triage.AssessmentSchemaVersion, triage.AssessmentV4SchemaVersion)
	return base + AssessmentV4Additions
}

// SingleAgentInput is the matched investigator-only control execution. The
// caller supplies the same pinned case, tools, model and limits as the full
// arm; there is no reviewer client, blind assessment or challenge.
type SingleAgentInput struct {
	Finding   triage.FindingInput
	Snapshot  triage.SnapshotManifest
	Materials triage.AgentMaterials
	Pinned    *triage.PinnedCase
	Tools     triage.ToolExecutor
	Client    triage.ChatClient
	Model     triage.SessionModel
	Limits    triage.AgentLimits
}

// RunSingleAgent executes the evaluation-only investigator arm. It returns
// the session transcript, the decoded assessment and the deterministic fact
// validation. The run is real: the same session engine, tool executor and
// provider client as the full arm, minus every reviewer phase.
func RunSingleAgent(ctx context.Context, in SingleAgentInput) (triage.SessionRun, triage.AgentAssessment, triage.FactValidation, error) {
	var zero triage.AgentAssessment
	if in.Pinned == nil {
		return triage.SessionRun{}, zero, triage.FactValidation{}, errors.New("single-agent: pinned case is required")
	}
	if in.Tools == nil || in.Client == nil {
		return triage.SessionRun{}, zero, triage.FactValidation{}, errors.New("single-agent: tools and client are required")
	}
	defs := in.Tools.Definitions()
	system := BuildBenchmarkInvestigatorPrompt(defs, triage.HasDeterministicTools(in.Tools))
	initial := []llm.ChatMessage{
		{Role: "user", Content: in.Pinned.DataMessage()},
		{Role: "user", Content: "Assess the finding using the available read-only snapshot tools."},
	}
	maxSteps := in.Limits.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 8
	}
	sessionID := triage.DeriveSessionID(in.Pinned.FindingID(), in.Pinned.Hash(), triage.SessionRoleInvestigator, triage.SessionPhaseInvestigation)
	run, err := (triage.SessionRunner{}).Run(ctx, triage.SessionInput{
		SessionID:        sessionID,
		Role:             triage.SessionRoleInvestigator,
		Phase:            triage.SessionPhaseInvestigation,
		Model:            in.Model,
		SystemPrompt:     system,
		Messages:         initial,
		Tools:            in.Tools,
		Client:           in.Client,
		MaxExchanges:     maxSteps + 1,
		InitialExchanges: maxSteps,
		MaxToolCalls:     in.Limits.MaxToolCalls,
		MaxSourceBytes:   in.Limits.MaxSourceBytes,
		Timeout:          in.Limits.Timeout,
		FinalSchemaName:  triage.AssessmentV4SchemaVersion,
		RepairMessage: func(parseErr error, finish string, truncated bool) string {
			return "Repair exactly once: the previous response did not decode as assessment.v4: " + parseErr.Error() + ". Return only the JSON object."
		},
		FinalizationMessage: "Finalization: return one complete assessment.v4 JSON object for this finding as message content only — no tool calls, no prose, no markdown fences. A response that is not a valid JSON object is a technical failure.",
	}, func(content string) (any, error) {
		return triage.DecodeAgentAssessmentJSON([]byte(content), in.Pinned.FindingID())
	})
	if err != nil {
		return run, zero, triage.FactValidation{}, err
	}
	assessment, ok := run.Final.(triage.AgentAssessment)
	if !ok {
		return run, zero, triage.FactValidation{}, errors.New("single-agent: session produced no assessment.v4 object")
	}
	gate := triage.FactGate{Observations: ObservationPins(run)}
	fv := gate.Validate(ctx, in.Finding, in.Snapshot, LegacyAssessment(assessment))
	return run, assessment, fv, nil
}

// ObservationPins rebuilds the fact gate's observation index from a
// session-local archive.
func ObservationPins(run triage.SessionRun) map[string]triage.ObservationPin {
	observations := run.Observations.Observations()
	pins := make(map[string]triage.ObservationPin, len(observations))
	for _, o := range observations {
		if o.ID == "" {
			continue
		}
		if _, exists := pins[o.ID]; exists {
			continue
		}
		pins[o.ID] = triage.ObservationPin{
			Status:     o.Status,
			Coverage:   string(o.Completeness),
			DataSHA256: o.DataSHA256,
			Tool:       o.Tool,
		}
	}
	return pins
}

// LegacyAssessment adapts assessment.v4 to the fact gate's v3-shaped input.
func LegacyAssessment(a triage.AgentAssessment) triage.Assessment {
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
