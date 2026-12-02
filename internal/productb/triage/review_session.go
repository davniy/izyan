package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/flock"
)

// ReviewSessionSchemaVersion is the schema of one review-session event.
const ReviewSessionSchemaVersion = "review-session.v1"

const (
	reviewSessionsDirName  = "review-sessions"
	reviewSessionsLockName = "review-sessions.lock"

	// AuditEventReviewSession records one human review-work event. It is a
	// measurement projection only; it never changes a decision package.
	AuditEventReviewSession = "review_session"
)

// ErrReviewSessionLockMissing marks a review-session collection restored
// without its lock file. Readers never create the lock: without it the
// collection's integrity cannot be established.
var ErrReviewSessionLockMissing = errors.New("review session: review collection is missing its lock file")

// ReviewSessionEventKind is one measured human review action. START/FINISH
// bound an active-time interval; the remaining kinds are honest counts, not
// inferred timestamps.
type ReviewSessionEventKind string

const (
	ReviewEventStart     ReviewSessionEventKind = "START"
	ReviewEventFinish    ReviewSessionEventKind = "FINISH"
	ReviewEventTouch     ReviewSessionEventKind = "TOUCH"
	ReviewEventReopen    ReviewSessionEventKind = "REOPEN"
	ReviewEventToolRerun ReviewSessionEventKind = "TOOL_RERUN"
	ReviewEventFollowUp  ReviewSessionEventKind = "FOLLOW_UP"
)

// Valid reports whether kind is one of the recorded review events.
func (k ReviewSessionEventKind) Valid() bool {
	switch k {
	case ReviewEventStart, ReviewEventFinish, ReviewEventTouch, ReviewEventReopen, ReviewEventToolRerun, ReviewEventFollowUp:
		return true
	default:
		return false
	}
}

// ReviewSessionEvent is one immutable entry of
// review-sessions/<event-id>.json. Every event binds the exact decision
// package and the projection in force when it was recorded. It carries no
// verdict, proof or authority.
type ReviewSessionEvent struct {
	SchemaVersion  string                 `json:"schema_version"`
	ID             string                 `json:"id"`
	SessionID      string                 `json:"session_id"`
	Kind           ReviewSessionEventKind `json:"kind"`
	RunID          string                 `json:"run_id"`
	FindingID      string                 `json:"finding_id"`
	PackageHash    string                 `json:"package_hash"`
	ProjectionHash string                 `json:"projection_hash"`
	// AssertionIDs is the complete environment-assertion closure that
	// produced ProjectionHash: active answers plus every superseded answer
	// they replaced. It is what makes the projection replayable without
	// depending on today's "latest answer wins" state.
	AssertionIDs []string  `json:"assertion_ids,omitempty"`
	Actor        string    `json:"actor"`
	RecordedAt   time.Time `json:"recorded_at"`
	StartedAt    time.Time `json:"started_at,omitempty"`
	FinishedAt   time.Time `json:"finished_at,omitempty"`
	DurationMS   int64     `json:"duration_ms,omitempty"`
	Reference    string    `json:"reference,omitempty"`
}

// ReviewSessionInput is the operator input of one review-work event.
type ReviewSessionInput struct {
	Kind      ReviewSessionEventKind
	Actor     string
	SessionID string
	Reference string
}

// ReviewSession is one START/FINISH interval with its measured touch events.
type ReviewSession struct {
	SessionID        string
	Actor            string
	PackageHash      string
	StartProjection  string
	FinishProjection string
	StartedAt        time.Time
	FinishedAt       *time.Time
	Duration         time.Duration
	Open             bool
	Events           []ReviewSessionEvent
}

// ReviewWorkload is the honest, event-derived human workload of one decision
// package. Measured is false when no review events exist or when any started
// session was never finished: missing events mean unmeasured, not zero.
type ReviewWorkload struct {
	Measured     bool
	Sessions     int
	Completed    int
	Open         int
	ActiveReview time.Duration
	Touches      int
	Reopens      int
	ToolReruns   int
	FollowUps    int
}

func reviewSessionEventID(e ReviewSessionEvent) string {
	e.ID = ""
	return "rse-" + projectionHash(e)
}

// reviewAssertionClosure expands active assertion ids over their supersession
// parents so a stored event can rebuild the exact projection it recorded.
func reviewAssertionClosure(history []EnvironmentAssertion, active []string) []string {
	byID := make(map[string]EnvironmentAssertion, len(history))
	for _, a := range history {
		byID[a.ID] = a
	}
	selected := map[string]bool{}
	var out []string
	var add func(string)
	add = func(id string) {
		if selected[id] {
			return
		}
		a, ok := byID[id]
		if !ok {
			return
		}
		selected[id] = true
		for _, parent := range a.Supersedes {
			add(parent)
		}
		out = append(out, id)
	}
	for _, id := range active {
		add(id)
	}
	sort.Strings(out)
	return out
}

func (e ReviewSessionEvent) validate(binding reviewBinding, files []environmentAssertionFile) error {
	if e.SchemaVersion != ReviewSessionSchemaVersion {
		return fmt.Errorf("unsupported review-session schema %q", e.SchemaVersion)
	}
	if !e.Kind.Valid() {
		return fmt.Errorf("invalid review-session event kind %q", e.Kind)
	}
	if strings.TrimSpace(e.ID) == "" || e.ID != reviewSessionEventID(e) {
		return fmt.Errorf("review-session event id %q does not match its canonical content", e.ID)
	}
	if strings.TrimSpace(e.SessionID) == "" {
		return fmt.Errorf("review-session event has no session id")
	}
	if e.RunID != binding.RunID || e.FindingID != binding.FindingID {
		return fmt.Errorf("review-session event run/finding does not match the decision package")
	}
	if e.PackageHash != binding.PackageHash {
		return fmt.Errorf("review-session event package_hash %q does not match the decision package hash %q", e.PackageHash, binding.PackageHash)
	}
	if strings.TrimSpace(e.Actor) == "" {
		return fmt.Errorf("review-session actor is required")
	}
	if e.RecordedAt.IsZero() || e.RecordedAt.Location() != time.UTC {
		return fmt.Errorf("review-session recorded_at must be a non-zero UTC timestamp")
	}
	byID := map[string]EnvironmentAssertion{}
	for _, f := range files {
		byID[f.Assertion.ID] = f.Assertion
	}
	var selected []EnvironmentAssertion
	for _, id := range e.AssertionIDs {
		a, ok := byID[id]
		if !ok {
			return fmt.Errorf("review-session event names missing environment assertion %q", id)
		}
		selected = append(selected, a)
	}
	projection, err := applyEnvironmentAssertionsToBinding(binding, selected)
	if err != nil {
		return fmt.Errorf("review-session projection: %w", err)
	}
	if projection.ProjectionHash != e.ProjectionHash {
		return fmt.Errorf("review-session event projection_hash does not match the recorded package/assertions")
	}
	switch e.Kind {
	case ReviewEventStart:
		if !e.StartedAt.Equal(e.RecordedAt) || !e.FinishedAt.IsZero() || e.DurationMS != 0 {
			return fmt.Errorf("review-session START must record only its start time")
		}
	case ReviewEventFinish:
		if e.StartedAt.IsZero() || e.FinishedAt.IsZero() {
			return fmt.Errorf("review-session FINISH requires start and finish timestamps")
		}
		if !e.FinishedAt.Equal(e.RecordedAt) {
			return fmt.Errorf("review-session FINISH recorded_at does not match finished_at")
		}
		if e.FinishedAt.Before(e.StartedAt) || e.DurationMS < 0 {
			return fmt.Errorf("review-session FINISH has a negative active duration")
		}
		if want := e.FinishedAt.Sub(e.StartedAt).Milliseconds(); e.DurationMS != want {
			return fmt.Errorf("review-session FINISH duration %d ms does not match its timestamps (%d ms)", e.DurationMS, want)
		}
	default:
		if !e.StartedAt.IsZero() || !e.FinishedAt.IsZero() || e.DurationMS != 0 {
			return fmt.Errorf("review-session %s must not carry session timing", e.Kind)
		}
	}
	return nil
}

func findReviewSessionStart(events []ReviewSessionEvent, sessionID string) *ReviewSessionEvent {
	for i := range events {
		if events[i].Kind == ReviewEventStart && events[i].SessionID == sessionID {
			return &events[i]
		}
	}
	return nil
}

func reviewSessionFinished(events []ReviewSessionEvent, sessionID string) bool {
	for _, e := range events {
		if e.Kind == ReviewEventFinish && e.SessionID == sessionID {
			return true
		}
	}
	return false
}

func latestReviewSessionID(events []ReviewSessionEvent, actor string, onlyOpen bool) string {
	var candidates []ReviewSessionEvent
	for _, e := range events {
		if e.Kind != ReviewEventStart || e.Actor != actor {
			continue
		}
		if onlyOpen && reviewSessionFinished(events, e.SessionID) {
			continue
		}
		candidates = append(candidates, e)
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].RecordedAt.Equal(candidates[j].RecordedAt) {
			return candidates[i].SessionID < candidates[j].SessionID
		}
		return candidates[i].RecordedAt.Before(candidates[j].RecordedAt)
	})
	return candidates[len(candidates)-1].SessionID
}

// lockReviewCollections acquires the environment/human-decision lock first
// and the review-session lock second. This is the single lock order used by
// every review reader and writer: environment and human-decision writers take
// only the human lock, so there is no cycle. Holding the human lock across
// projection capture makes the O_EXCL environment-assertion filename visible
// only after its bytes are complete and keeps event validation on the exact
// assertion set the event recorded.
//
// A reader may proceed without the human lock only when no environment
// collection exists; the absence of review-session events backed by
// assertions then makes the package-only snapshot valid. The check is repeated
// under the review lock so a concurrently created environment collection is
// never read without its lock.
func lockReviewCollections(dir string, write bool) (unlock func(), environmentLocked bool, err error) {
	humanPath := filepath.Join(dir, humanDecisionsLockName)
	environmentDir := filepath.Join(dir, environmentAssertionsDirName)
	for {
		var unlockHuman func()
		humanLocked := false
		unlockHuman, err = flock.Shared(humanPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, false, fmt.Errorf("review session: lock environment collection %s: %w", humanPath, err)
			}
			if _, statErr := os.Stat(environmentDir); statErr == nil {
				return nil, false, fmt.Errorf("review session: %s exists but %s is missing: %w", environmentDir, humanDecisionsLockName, ErrHumanDecisionLockMissing)
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return nil, false, fmt.Errorf("review session: inspect %s: %w", environmentDir, statErr)
			}
			if !write {
				// No environment collection exists and no review event can
				// reference an assertion. The re-check below happens under the
				// review lock; if a collection appears, the loop acquires its
				// human lock before reading it.
				environmentLocked = false
			} else {
				unlockHuman, err = flock.Exclusive(humanPath, 0o600)
				if err != nil {
					return nil, false, fmt.Errorf("review session: lock environment collection %s: %w", humanPath, err)
				}
				humanLocked = true
				environmentLocked = true
			}
		} else {
			humanLocked = true
			environmentLocked = true
		}

		reviewPath := filepath.Join(dir, reviewSessionsLockName)
		var unlockReview func()
		if write {
			unlockReview, err = flock.Exclusive(reviewPath, 0o600)
		} else {
			unlockReview, err = flock.Shared(reviewPath)
		}
		if err != nil {
			if humanLocked {
				unlockHuman()
			}
			if !write && errors.Is(err, os.ErrNotExist) {
				return nil, false, fmt.Errorf("review session: %s exists but %s is missing: %w", reviewSessionsDirName, reviewSessionsLockName, ErrReviewSessionLockMissing)
			}
			return nil, false, fmt.Errorf("review session: lock review collection %s: %w", reviewPath, err)
		}
		if humanLocked {
			return func() {
				unlockReview()
				unlockHuman()
			}, true, nil
		}
		// Re-check under the review lock: the environment writer creates its
		// lock file before publishing any assertion.
		if _, statErr := os.Stat(environmentDir); errors.Is(statErr, os.ErrNotExist) {
			return unlockReview, false, nil
		} else if statErr != nil {
			unlockReview()
			return nil, false, fmt.Errorf("review session: inspect %s: %w", environmentDir, statErr)
		}
		unlockReview()
		// The collection appeared concurrently; retry and acquire its lock.
	}
}

// WriteReviewSessionEvent appends one immutable review-work event bound to
// the current decision package and projection. START creates the session and
// prints a deterministic id; FINISH records the actual active interval; the
// touch/reopen/rerun/follow-up kinds record counts without inferred timing.
func (w ArtifactWriter) WriteReviewSessionEvent(ctx context.Context, runDir string, in ReviewSessionInput) (ReviewSessionEvent, string, error) {
	var zero ReviewSessionEvent
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, "", err
	}
	dir := strings.TrimSpace(runDir)
	if dir == "" {
		return zero, "", errors.New("review session: empty run directory")
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		return zero, "", errors.New("review session: actor is required")
	}
	if !in.Kind.Valid() {
		return zero, "", fmt.Errorf("review session: invalid event kind %q", in.Kind)
	}
	binding, err := loadReviewBinding(dir)
	if err != nil {
		return zero, "", fmt.Errorf("review session: %w", err)
	}
	unlock, environmentLocked, err := lockReviewCollections(dir, true)
	if err != nil {
		return zero, "", err
	}
	defer unlock()

	var files []environmentAssertionFile
	if environmentLocked {
		files, err = readEnvironmentAssertionFilesUnlockedForBinding(dir, binding)
		if err != nil {
			return zero, "", err
		}
	}
	history := environmentAssertionsOf(files)
	projection, err := applyEnvironmentAssertionsToBinding(binding, history)
	if err != nil {
		return zero, "", err
	}
	events, err := readReviewEventFilesUnlocked(dir, binding, files)
	if err != nil {
		return zero, "", err
	}
	now := w.now().UTC()
	event := ReviewSessionEvent{
		SchemaVersion:  ReviewSessionSchemaVersion,
		Kind:           in.Kind,
		RunID:          binding.RunID,
		FindingID:      binding.FindingID,
		PackageHash:    binding.PackageHash,
		ProjectionHash: projection.ProjectionHash,
		AssertionIDs:   reviewAssertionClosure(history, projection.AssertionIDs),
		Actor:          actor,
		RecordedAt:     now,
		Reference:      strings.TrimSpace(in.Reference),
	}
	switch in.Kind {
	case ReviewEventStart:
		if strings.TrimSpace(in.SessionID) != "" {
			return zero, "", errors.New("review session: START does not accept an existing session id")
		}
		event.StartedAt = now
		event.SessionID = "rs-" + projectionHash(struct {
			PackageHash    string
			ProjectionHash string
			Actor          string
			StartedAt      time.Time
		}{binding.PackageHash, projection.ProjectionHash, actor, now})
	case ReviewEventFinish:
		sessionID := strings.TrimSpace(in.SessionID)
		if sessionID == "" {
			sessionID = latestReviewSessionID(events, actor, true)
		}
		start := findReviewSessionStart(events, sessionID)
		if start == nil {
			return zero, "", fmt.Errorf("review session: no START event for session %q", sessionID)
		}
		if start.Actor != actor {
			return zero, "", fmt.Errorf("review session: actor %q does not own session %q started by %q", actor, sessionID, start.Actor)
		}
		if reviewSessionFinished(events, sessionID) {
			return zero, "", fmt.Errorf("review session: session %q is already finished", sessionID)
		}
		if now.Before(start.RecordedAt) {
			return zero, "", fmt.Errorf("review session: negative active duration for session %q", sessionID)
		}
		event.SessionID = sessionID
		event.StartedAt = start.RecordedAt
		event.FinishedAt = now
		event.DurationMS = now.Sub(start.RecordedAt).Milliseconds()
	default:
		sessionID := strings.TrimSpace(in.SessionID)
		if sessionID == "" {
			sessionID = latestReviewSessionID(events, actor, false)
		}
		start := findReviewSessionStart(events, sessionID)
		if start == nil {
			return zero, "", fmt.Errorf("review session: no START event for session %q", sessionID)
		}
		if start.Actor != actor {
			return zero, "", fmt.Errorf("review session: actor %q does not own session %q started by %q", actor, sessionID, start.Actor)
		}
		event.SessionID = sessionID
	}
	event.ID = reviewSessionEventID(event)
	if event.ID == "" {
		return zero, "", errors.New("review session: cannot derive an event id")
	}
	if err := event.validate(binding, files); err != nil {
		return zero, "", err
	}
	data, err := json.MarshalIndent(event, "", "  ")
	if err != nil {
		return zero, "", fmt.Errorf("review session: encode event: %w", err)
	}
	data = append(data, '\n')
	path, err := w.appendReviewRecord(ctx, dir, reviewSessionsDirName, event.ID, data)
	if err != nil {
		return event, path, err
	}
	audit := AuditEvent{
		Type:      AuditEventReviewSession,
		Timestamp: event.RecordedAt,
		RunID:     binding.RunID,
		Status:    string(event.Kind),
		Hash:      hashBytes(data),
		Tool:      "review-session",
		Scope:     event.SessionID,
	}
	if err := appendAuditLog(ctx, filepath.Join(dir, "audit", "events.jsonl"), []AuditEvent{audit}, binding.RunID, event.RecordedAt); err != nil {
		return event, path, fmt.Errorf("review session event %s persisted at %s but the audit append failed: %w", event.ID, path, err)
	}
	return event, path, nil
}

// readReviewEventFilesUnlocked reads and cross-validates every event of the
// collection. The caller holds the review-session lock and, when an
// environment collection exists, the human-decision lock that protects the
// supplied assertion files.
func readReviewEventFilesUnlocked(dir string, binding reviewBinding, files []environmentAssertionFile) ([]ReviewSessionEvent, error) {
	recordsDir := filepath.Join(dir, reviewSessionsDirName)
	entries, err := os.ReadDir(recordsDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("review session: read %s: %w", recordsDir, err)
	}
	var events []ReviewSessionEvent
	ids := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("review session: unexpected file %q in the review collection", name)
		}
		data, err := os.ReadFile(filepath.Join(recordsDir, name))
		if err != nil {
			return nil, fmt.Errorf("review session: read %s: %w", name, err)
		}
		var event ReviewSessionEvent
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&event); err != nil {
			return nil, fmt.Errorf("review session: %s does not parse: %w", name, err)
		}
		if err := event.validate(binding, files); err != nil {
			return nil, fmt.Errorf("review session: %s: %w", name, err)
		}
		if want := event.ID + ".json"; name != want {
			return nil, fmt.Errorf("review session: file name %q does not match event id %q", name, event.ID)
		}
		if ids[event.ID] {
			return nil, fmt.Errorf("review session: duplicate event id %q", event.ID)
		}
		ids[event.ID] = true
		events = append(events, event)
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].RecordedAt.Equal(events[j].RecordedAt) {
			return events[i].ID < events[j].ID
		}
		return events[i].RecordedAt.Before(events[j].RecordedAt)
	})
	starts := map[string]ReviewSessionEvent{}
	finished := map[string]bool{}
	for _, event := range events {
		if event.Kind == ReviewEventStart {
			if _, dup := starts[event.SessionID]; dup {
				return nil, fmt.Errorf("review session: duplicate START for session %q", event.SessionID)
			}
			starts[event.SessionID] = event
		}
	}
	for _, event := range events {
		if event.Kind == ReviewEventStart {
			continue
		}
		start, ok := starts[event.SessionID]
		if !ok {
			return nil, fmt.Errorf("review session: event %s has no START for session %q", event.Kind, event.SessionID)
		}
		if event.Actor != start.Actor {
			return nil, fmt.Errorf("review session: event %s actor %q does not own session %q started by %q", event.Kind, event.Actor, event.SessionID, start.Actor)
		}
		if event.RecordedAt.Before(start.RecordedAt) {
			return nil, fmt.Errorf("review session: %s for session %q precedes its START", event.Kind, event.SessionID)
		}
		if event.Kind != ReviewEventFinish {
			continue
		}
		if finished[event.SessionID] {
			return nil, fmt.Errorf("review session: duplicate FINISH for session %q", event.SessionID)
		}
		if !event.StartedAt.Equal(start.RecordedAt) {
			return nil, fmt.Errorf("review session: FINISH start time does not match its START event")
		}
		if event.FinishedAt.Before(start.RecordedAt) || event.DurationMS < 0 {
			return nil, fmt.Errorf("review session: negative active duration for session %q", event.SessionID)
		}
		if want := event.FinishedAt.Sub(start.RecordedAt).Milliseconds(); event.DurationMS != want {
			return nil, fmt.Errorf("review session: FINISH duration does not match the recorded interval")
		}
		finished[event.SessionID] = true
	}
	return events, nil
}

func reviewSessionsFromEvents(events []ReviewSessionEvent) []ReviewSession {
	byID := map[string]*ReviewSession{}
	for _, event := range events {
		if event.Kind == ReviewEventStart {
			session := &ReviewSession{
				SessionID:       event.SessionID,
				Actor:           event.Actor,
				PackageHash:     event.PackageHash,
				StartProjection: event.ProjectionHash,
				StartedAt:       event.StartedAt,
				Open:            true,
			}
			byID[event.SessionID] = session
		}
	}
	for _, event := range events {
		session := byID[event.SessionID]
		if session == nil {
			continue
		}
		session.Events = append(session.Events, event)
		if event.Kind == ReviewEventFinish {
			finished := event.FinishedAt
			session.FinishedAt = &finished
			session.Duration = time.Duration(event.DurationMS) * time.Millisecond
			session.FinishProjection = event.ProjectionHash
			session.Open = false
		}
	}
	out := make([]ReviewSession, 0, len(byID))
	for _, session := range byID {
		out = append(out, *session)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].StartedAt.Before(out[j].StartedAt)
	})
	return out
}

func reviewWorkloadOf(sessions []ReviewSession) ReviewWorkload {
	work := ReviewWorkload{Sessions: len(sessions)}
	for _, session := range sessions {
		if session.FinishedAt == nil {
			work.Open++
		} else {
			work.Completed++
			work.ActiveReview += session.Duration
		}
		for _, event := range session.Events {
			switch event.Kind {
			case ReviewEventTouch:
				work.Touches++
			case ReviewEventReopen:
				work.Reopens++
			case ReviewEventToolRerun:
				work.ToolReruns++
			case ReviewEventFollowUp:
				work.FollowUps++
			}
		}
	}
	// Only complete START/FINISH intervals measure active time. A collection
	// with no events, or with an open session, is unmeasured rather than zero.
	work.Measured = work.Sessions > 0 && work.Open == 0
	return work
}

func reviewBindingForRead(pkg DecisionPackage) (reviewBinding, error) {
	if pkg.SchemaVersion == "decision-package.v3" {
		return decisionReviewBinding(pkg), nil
	}
	return reviewBindingFromDecisionPackage(pkg)
}

// ReadReviewSessions returns the verified review sessions of one live
// decision-package.v4. Historical decision-package.v3 has no live review
// session and returns an empty collection unless foreign events exist.
func ReadReviewSessions(runDir string, pkg DecisionPackage) ([]ReviewSession, error) {
	binding, err := reviewBindingForRead(pkg)
	if err != nil {
		return nil, err
	}
	return readReviewSessionsForBinding(runDir, binding)
}

// ReadAgentReviewSessions returns the verified review sessions of one
// decision-package.v5.
func ReadAgentReviewSessions(runDir string, pkg AgentDecisionPackage) ([]ReviewSession, error) {
	binding, err := reviewBindingFromAgentDecisionPackage(pkg)
	if err != nil {
		return nil, err
	}
	return readReviewSessionsForBinding(runDir, binding)
}

func readReviewSessionsForBinding(runDir string, binding reviewBinding) ([]ReviewSession, error) {
	dir := strings.TrimSpace(runDir)
	if dir == "" {
		return nil, errors.New("review session: empty run directory")
	}
	recordsDir := filepath.Join(dir, reviewSessionsDirName)
	if _, err := os.Stat(recordsDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("review session: inspect %s: %w", recordsDir, err)
	}
	unlock, environmentLocked, err := lockReviewCollections(dir, false)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var files []environmentAssertionFile
	if environmentLocked {
		files, err = readEnvironmentAssertionFilesUnlockedForBinding(dir, binding)
		if err != nil {
			return nil, err
		}
	}
	events, err := readReviewEventFilesUnlocked(dir, binding, files)
	if err != nil {
		return nil, err
	}
	return reviewSessionsFromEvents(events), nil
}

// ReadReviewWorkload returns event-derived human workload for one
// decision-package.v4. Missing events mean unmeasured, never zero.
func ReadReviewWorkload(runDir string, pkg DecisionPackage) (ReviewWorkload, error) {
	sessions, err := ReadReviewSessions(runDir, pkg)
	if err != nil {
		return ReviewWorkload{}, err
	}
	return reviewWorkloadOf(sessions), nil
}

// ReadAgentReviewWorkload returns event-derived human workload for one
// decision-package.v5. Missing events mean unmeasured, never zero.
func ReadAgentReviewWorkload(runDir string, pkg AgentDecisionPackage) (ReviewWorkload, error) {
	sessions, err := ReadAgentReviewSessions(runDir, pkg)
	if err != nil {
		return ReviewWorkload{}, err
	}
	return reviewWorkloadOf(sessions), nil
}
