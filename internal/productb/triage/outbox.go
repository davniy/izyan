package triage

// Batch publication artifacts for the LLM-first triage pipeline:
//
//   - results.jsonl is the machine-readable per-finding result stream;
//   - actions.jsonl is the authorized-action outbox. It is emitted only
//     after decision-package.v5 has been durably published, it contains only
//     authorized dispatchable actions, and it never claims that a remote
//     tracker transition happened. Duplicate delivery is recognised by a
//     stable idempotency key.
//
// The outbox is an outbox, not a tracker client: an entry means "this action
// is authorized", never "the ticket was closed".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// ResultsJSONLFileName is the batch result stream.
	ResultsJSONLFileName = "results.jsonl"
	// ActionsOutboxFileName is the authorized-action outbox.
	ActionsOutboxFileName = "actions.jsonl"
	// ClosureActionSchemaVersion is the action entry schema.
	ClosureActionSchemaVersion = "closure-action.v1"
	// BatchResultSchemaVersion is the result entry schema. v2 makes the
	// primary exploitability answer the first-class field and groups the
	// resolution fields under an explicitly operational object. Historical
	// v1 lines are read as recorded by their consumers, not upgraded.
	BatchResultSchemaVersion = "triage-result.v3"
	// BatchResultSchemaVersionV2 is the historical projection returned by
	// decision-package.v6. It carried an exploitability value for every
	// answer, including INCONCLUSIVE.
	BatchResultSchemaVersionV2 = "triage-result.v2"
	// DefaultMaxAuthorizedClosures is the initial rollout cap: ten
	// authorized closures per batch unless policy overrides it.
	DefaultMaxAuthorizedClosures = 10
)

// ClosureAction is one authorized operational action in the batch outbox.
// Every field binds the action to the exact published package and its input,
// scope and snapshot. RemoteTrackerTransitionApplied is always false: the
// entry records authorization, not an applied external transition.
type ClosureAction struct {
	SchemaVersion                  string           `json:"schema_version"`
	IdempotencyKey                 string           `json:"idempotency_key"`
	FindingID                      string           `json:"finding_id"`
	RunID                          string           `json:"run_id"`
	DecisionMode                   DecisionMode     `json:"decision_mode"`
	Action                         ResolutionAction `json:"action"`
	Authorized                     bool             `json:"authorized"`
	PackageHash                    string           `json:"package_hash"`
	ResolutionHash                 string           `json:"resolution_hash"`
	InputHash                      string           `json:"input_hash,omitempty"`
	SnapshotHash                   string           `json:"snapshot_hash,omitempty"`
	ScopeHash                      string           `json:"scope_hash,omitempty"`
	RemoteTrackerTransitionApplied bool             `json:"remote_tracker_transition_applied"`
}

// IdempotencyKeyForDecision derives the stable delivery key of one authorized
// package action. Rerunning the same package produces the same key.
func IdempotencyKeyForDecision(p AgentDecisionPackage) string {
	return hashBytes([]byte("closure-action.v1\x00" + p.FindingID + "\x00" + p.RunID + "\x00" +
		CanonicalAgentDecisionPackageHash(p) + "\x00" + string(p.Resolution.Action)))
}

// NewClosureAction builds the outbox entry for one authorized package. It is
// a pure projection: the package validity and authorization are checked by
// AppendClosureAction before anything is written.
func NewClosureAction(p AgentDecisionPackage) ClosureAction {
	inputHash := p.Audit.Stage0.InputHash
	snapshotHash := p.Scope.SnapshotHash
	if snapshotHash == "" {
		snapshotHash = p.Audit.Stage0.SnapshotHash
	}
	return ClosureAction{
		SchemaVersion:                  ClosureActionSchemaVersion,
		IdempotencyKey:                 IdempotencyKeyForDecision(p),
		FindingID:                      p.FindingID,
		RunID:                          p.RunID,
		DecisionMode:                   p.DecisionMode,
		Action:                         p.Resolution.Action,
		Authorized:                     true,
		PackageHash:                    CanonicalAgentDecisionPackageHash(p),
		ResolutionHash:                 hashCanonical(p.Resolution),
		InputHash:                      inputHash,
		SnapshotHash:                   snapshotHash,
		ScopeHash:                      hashCanonical(p.Scope),
		RemoteTrackerTransitionApplied: false,
	}
}

// Validate checks the outbox entry's binding and its honest delivery state.
func (a ClosureAction) Validate() error {
	if a.SchemaVersion != ClosureActionSchemaVersion {
		return fmt.Errorf("invalid schema_version %q", a.SchemaVersion)
	}
	if strings.TrimSpace(a.IdempotencyKey) == "" || strings.TrimSpace(a.FindingID) == "" || strings.TrimSpace(a.RunID) == "" {
		return errors.New("idempotency_key, finding_id and run_id are required")
	}
	if !a.DecisionMode.Valid() {
		return fmt.Errorf("invalid decision_mode %q", a.DecisionMode)
	}
	if a.Action != ResolutionActionClose && a.Action != ResolutionActionRemediate {
		return fmt.Errorf("action %q is not a dispatchable operational action", a.Action)
	}
	if !a.Authorized {
		return errors.New("only an authorized action can enter the outbox")
	}
	if strings.TrimSpace(a.PackageHash) == "" || strings.TrimSpace(a.ResolutionHash) == "" {
		return errors.New("package_hash and resolution_hash are required")
	}
	if a.RemoteTrackerTransitionApplied {
		return errors.New("an outbox entry cannot claim that a remote tracker transition was applied")
	}
	return nil
}

// AppendClosureAction appends one authorized action to <outDir>/actions.jsonl.
// It refuses a package that is not authorized, is not a dispatchable action,
// or is invalid. The write happens after the caller has durably published the
// package; this function never publishes one itself.
//
// A repeated delivery of the same idempotency key is a no-op and reports
// duplicate=true. The same key bound to different content is a contract
// error rather than a second action.
func AppendClosureAction(ctx context.Context, outDir string, p AgentDecisionPackage) (ClosureAction, bool, error) {
	var zero ClosureAction
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	if err := p.Validate(); err != nil {
		return zero, false, fmt.Errorf("actions outbox: decision package: %w", err)
	}
	if !p.Resolution.Authorized {
		return zero, false, errors.New("actions outbox: decision is not authorized")
	}
	action := NewClosureAction(p)
	if err := action.Validate(); err != nil {
		return zero, false, fmt.Errorf("actions outbox: %w", err)
	}
	if strings.TrimSpace(outDir) == "" {
		return zero, false, errors.New("actions outbox: output directory is required")
	}
	path := filepath.Join(outDir, ActionsOutboxFileName)
	existing, err := readClosureActions(path)
	if err != nil {
		return zero, false, err
	}
	for _, current := range existing {
		if current.IdempotencyKey != action.IdempotencyKey {
			continue
		}
		if current.PackageHash == action.PackageHash && current.Action == action.Action &&
			current.FindingID == action.FindingID && current.RunID == action.RunID {
			return current, true, nil
		}
		return zero, false, fmt.Errorf("actions outbox: idempotency key %q is already bound to different content", action.IdempotencyKey)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return zero, false, fmt.Errorf("actions outbox: create directory: %w", err)
	}
	data, err := json.Marshal(action)
	if err != nil {
		return zero, false, err
	}
	data = append(data, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return zero, false, fmt.Errorf("actions outbox: open: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return zero, false, fmt.Errorf("actions outbox: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return zero, false, fmt.Errorf("actions outbox: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return zero, false, fmt.Errorf("actions outbox: close: %w", err)
	}
	return action, false, nil
}

func readClosureActions(path string) ([]ClosureAction, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("actions outbox: read: %w", err)
	}
	var out []ClosureAction
	for lineNo, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var action ClosureAction
		if err := json.Unmarshal([]byte(line), &action); err != nil {
			return nil, fmt.Errorf("actions outbox: line %d: %w", lineNo+1, err)
		}
		if err := action.Validate(); err != nil {
			return nil, fmt.Errorf("actions outbox: line %d: %w", lineNo+1, err)
		}
		out = append(out, action)
	}
	return out, nil
}

// ClosureCap is the serial batch rollout cap. It counts only dispatchable
// authorized actions that were actually queued; it never relabels a withheld
// decision as uncertain.
type ClosureCap struct {
	mu   sync.Mutex
	max  int
	used int
}

// NewClosureCap returns a cap with the given maximum. Zero means no
// authorized action may be queued; a negative value also fails closed.
func NewClosureCap(max int) *ClosureCap {
	if max < 0 {
		max = 0
	}
	return &ClosureCap{max: max}
}

// WouldExceed reports whether another authorized action must be withheld.
func (c *ClosureCap) WouldExceed() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used >= c.max
}

// RecordAuthorized consumes one cap slot after an authorized action was
// durably queued. A duplicate delivery must not be counted twice.
func (c *ClosureCap) RecordAuthorized() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.used++
	c.mu.Unlock()
}

// Used returns the number of queued authorized actions.
func (c *ClosureCap) Used() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

// Limit returns the configured maximum.
func (c *ClosureCap) Limit() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max
}

// BatchResolutionView is the operational resolution projection. It is
// explicitly not the exploitability answer: outcome, action, authority and
// the authorization bit describe what the dispatch layer did with the answer.
type BatchResolutionView struct {
	Outcome     string   `json:"outcome,omitempty"`
	Action      string   `json:"action,omitempty"`
	Authority   string   `json:"authority,omitempty"`
	Authorized  bool     `json:"authorized"`
	ReasonCodes []string `json:"reason_codes,omitempty"`
}

// BatchResult is one machine-readable per-finding result. The primary
// `exploitability` answer comes first; resolution fields are grouped under
// `resolution` because they are operational, not a second verdict.
type BatchResult struct {
	SchemaVersion       string                  `json:"schema_version"`
	FindingID           string                  `json:"finding_id"`
	RunID               string                  `json:"run_id,omitempty"`
	RunDir              string                  `json:"run_dir,omitempty"`
	DecisionMode        DecisionMode            `json:"decision_mode"`
	AnswerStatus        TriageAnswerStatus      `json:"answer_status,omitempty"`
	EvidenceClass       TriageEvidenceClass     `json:"evidence_class,omitempty"`
	Exploitability      ExploitabilityVerdict   `json:"exploitability,omitempty"`
	Coverage            TriageCoverage          `json:"coverage,omitempty"`
	MissingMeasurements []string                `json:"missing_measurements,omitempty"`
	Confidence          DecisionConfidenceLevel `json:"confidence,omitempty"`
	Reason              string                  `json:"reason,omitempty"`
	RequestedTarget     *TriageTarget           `json:"requested_target,omitempty"`
	AnalyzedTarget      *TriageTarget           `json:"analyzed_target,omitempty"`
	Assumptions         []TriageAssumption      `json:"assumptions,omitempty"`
	Limitations         []string                `json:"limitations,omitempty"`
	EvidenceRefs        []string                `json:"evidence_refs,omitempty"`
	RecommendedAction   string                  `json:"recommended_action,omitempty"`
	Resolution          BatchResolutionView     `json:"resolution"`
	Failed              bool                    `json:"failed"`
	ErrorClass          string                  `json:"error_class,omitempty"`
	PackageHash         string                  `json:"package_hash,omitempty"`
	ResolutionHash      string                  `json:"resolution_hash,omitempty"`
	InputHash           string                  `json:"input_hash,omitempty"`
	SnapshotHash        string                  `json:"snapshot_hash,omitempty"`
	ScopeHash           string                  `json:"scope_hash,omitempty"`
	ActionQueued        bool                    `json:"action_queued"`
	ActionID            string                  `json:"action_id,omitempty"`
}

// NewBatchResult projects a published package into the result stream. action
// is the queued outbox entry, or nil when authorization was withheld or the
// action is not dispatchable.
func NewBatchResult(p AgentDecisionPackage, runDir string, errorClass string, action *ClosureAction) BatchResult {
	res := BatchResult{
		SchemaVersion:  BatchResultSchemaVersion,
		FindingID:      p.FindingID,
		RunID:          p.RunID,
		RunDir:         runDir,
		DecisionMode:   p.DecisionMode,
		Failed:         p.Resolution.Outcome == ResolutionOutcomeFailed || p.Resolution.Outcome == ResolutionOutcomeInputUnavailable,
		ErrorClass:     errorClass,
		PackageHash:    CanonicalAgentDecisionPackageHash(p),
		ResolutionHash: hashCanonical(p.Resolution),
		SnapshotHash:   p.Scope.SnapshotHash,
		InputHash:      p.Audit.Stage0.InputHash,
		ScopeHash:      hashCanonical(p.Scope),
		Resolution: BatchResolutionView{
			Outcome:     string(p.Resolution.Outcome),
			Action:      string(p.Resolution.Action),
			Authority:   string(p.Resolution.Authority),
			Authorized:  p.Resolution.Authorized,
			ReasonCodes: append([]string(nil), p.Resolution.ReasonCodes...),
		},
	}
	if p.Triage != nil {
		res.AnswerStatus = p.Triage.Status
		res.EvidenceClass = p.Triage.EvidenceClass
		if p.Triage.Status == "" || p.Triage.Status == TriageStatusAnswered {
			res.Exploitability = p.Triage.Exploitability
		}
		res.Coverage = p.Triage.Scope.Coverage
		res.MissingMeasurements = append([]string(nil), p.Triage.MissingMeasurements...)
		res.Confidence = p.Triage.Confidence
		res.Reason = p.Triage.Reason
		requested := p.Triage.Scope.Requested
		analyzed := p.Triage.Scope.Analyzed
		res.RequestedTarget = &requested
		res.AnalyzedTarget = &analyzed
		res.Assumptions = append([]TriageAssumption(nil), p.Triage.Assumptions...)
		res.Limitations = append([]string(nil), p.Triage.Limitations...)
		res.EvidenceRefs = append([]string(nil), p.Triage.EvidenceRefs...)
	}
	if p.Recommendation != nil && p.Recommendation.RecommendationKind != "" {
		res.RecommendedAction = string(p.Recommendation.RecommendationKind)
	}
	if res.SnapshotHash == "" {
		res.SnapshotHash = p.Audit.Stage0.SnapshotHash
	}
	if action != nil {
		res.ActionQueued = true
		res.ActionID = action.IdempotencyKey
	}
	return res
}

// AppendBatchResult appends one result to <outDir>/results.jsonl.
func AppendBatchResult(ctx context.Context, outDir string, result BatchResult) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if result.SchemaVersion == "" {
		result.SchemaVersion = BatchResultSchemaVersion
	}
	if result.SchemaVersion != BatchResultSchemaVersion && result.SchemaVersion != BatchResultSchemaVersionV2 {
		return fmt.Errorf("results stream: invalid schema_version %q", result.SchemaVersion)
	}
	if strings.TrimSpace(result.FindingID) == "" {
		return errors.New("results stream: finding_id is required")
	}
	if strings.TrimSpace(outDir) == "" {
		return errors.New("results stream: output directory is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("results stream: create directory: %w", err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(outDir, ResultsJSONLFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("results stream: open: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("results stream: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("results stream: sync: %w", err)
	}
	return f.Close()
}
