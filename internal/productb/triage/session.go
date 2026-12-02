package triage

// This file defines the bounded, role-isolated session engine shared by the
// investigator, the blind reviewer and the challenge reviewer.
//
// One SessionRunner executes every model exchange of a finding through the
// same accounting rules:
//
//   - a session has an explicit role/phase identity, its own tool executor and
//     its own observation namespace keyed by (session_id, observation_id);
//   - the blind phase is structurally unable to receive an investigator
//     transcript: it carries only the code-owned blind role instruction and
//     pinned-case user messages, caller system/message text is rejected, and
//     any withheld content hash is rejected before the first provider attempt;
//   - a FindingBudget owns the total and role/phase exchange caps, the
//     separate provider-attempt count, the shared tool-call cap and the
//     source-byte cap. Logical exchanges and transient wire attempts are
//     counted independently; exhaustion is a technical failure, never an
//     assessment;
//   - requested/returned model identity, provider fingerprint, declared
//     family and usage availability are recorded per session. Missing usage
//     telemetry is recorded as unavailable, not as zero cost.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/davniy/izyan/internal/llm"
)

// Design rollout caps. They are conservative defaults, not empirically
// optimized values; a finding budget may lower them but never raise them.
const (
	DefaultFindingDeadline           = 1800 * time.Second
	MaxFindingExchanges              = 64
	MaxFindingProviderAttempts       = 96
	MaxFindingToolCalls              = 192
	MaxFindingSourceBytes      int64 = 4 << 20
	MaxSessionOutputTokens           = 16000
	// sessionMaxDecodeRepairs bounds the validation repair turns after an
	// invalid assessment. One finalization turn follows; together they are
	// the complete salvage sequence, never an unbounded retry loop.
	sessionMaxDecodeRepairs = 2
	// maxToolContextBytes bounds one tool result in the model context. The
	// complete payload is retained in the observation archive; only the
	// transcript view is compacted.
	maxToolContextBytes  = 16 << 10
	toolContextHeadChars = 6 << 10
)

// SessionRole names the independent actor that owns a session.
type SessionRole string

const (
	SessionRoleStage0       SessionRole = "stage0"
	SessionRoleInvestigator SessionRole = "investigator"
	SessionRoleReviewer     SessionRole = "reviewer"
	// SessionRoleAcquisition owns the code-side bounded evidence probe
	// phase. It never exchanges model messages and never receives an
	// assessment response.
	SessionRoleAcquisition SessionRole = "acquisition"
)

func (r SessionRole) Valid() bool {
	return r == SessionRoleStage0 || r == SessionRoleInvestigator || r == SessionRoleReviewer || r == SessionRoleAcquisition
}

// SessionPhase names the review/execution phase inside a role. Role and phase
// are both recorded because a reviewer runs two isolated phases with separate
// sessions, tools and observation namespaces.
type SessionPhase string

const (
	SessionPhaseStage0          SessionPhase = "stage0"
	SessionPhaseInvestigation   SessionPhase = "investigation"
	SessionPhaseBlindReview     SessionPhase = "blind_review"
	SessionPhaseChallengeReview SessionPhase = "challenge_review"
	// SessionPhaseAcquisition is the code-owned bounded acquisition phase
	// after review and before composition.
	SessionPhaseAcquisition SessionPhase = "acquisition"
)

func (p SessionPhase) Valid() bool {
	switch p {
	case SessionPhaseStage0, SessionPhaseInvestigation, SessionPhaseBlindReview, SessionPhaseChallengeReview, SessionPhaseAcquisition:
		return true
	}
	return false
}

func validSessionRolePhase(role SessionRole, phase SessionPhase) bool {
	switch role {
	case SessionRoleStage0:
		return phase == SessionPhaseStage0
	case SessionRoleInvestigator:
		return phase == SessionPhaseInvestigation
	case SessionRoleReviewer:
		return phase == SessionPhaseBlindReview || phase == SessionPhaseChallengeReview
	case SessionRoleAcquisition:
		return phase == SessionPhaseAcquisition
	}
	return false
}

// SessionBudgetKey identifies one role/phase allocation in a FindingBudget.
type SessionBudgetKey struct {
	Role  SessionRole
	Phase SessionPhase
}

func (k SessionBudgetKey) String() string {
	return string(k.Role) + "/" + string(k.Phase)
}

// sessionPhaseOrder is the finding's execution order. The weights are the
// design exchange partition (8/24/24/8); the same weights partition provider
// attempts, tool calls and source bytes so no earlier phase can consume the
// reviewer's protected reserve.
var (
	sessionPhaseOrder = [...]SessionBudgetKey{
		{Role: SessionRoleStage0, Phase: SessionPhaseStage0},
		{Role: SessionRoleInvestigator, Phase: SessionPhaseInvestigation},
		{Role: SessionRoleReviewer, Phase: SessionPhaseBlindReview},
		{Role: SessionRoleReviewer, Phase: SessionPhaseChallengeReview},
	}
	sessionPhaseWeights = [...]int64{8, 24, 24, 8}
)

// sessionPhaseLimits is one phase's protected share of every budgeted
// resource, not only logical exchanges.
type sessionPhaseLimits struct {
	exchanges   int
	attempts    int
	tools       int
	sourceBytes int64
}

// partitionProtectedBudget splits total across the four phases. The default
// totals divide exactly by the design weights. Lowered totals keep a minimum
// for each phase when possible, with the investigator first and both reviewer
// phases next, then distribute the remainder by the design weights and largest
// remainder. The result always sums to total.
func partitionProtectedBudget(total int64) [4]int64 {
	var out [4]int64
	if total <= 0 {
		return out
	}
	if total < 4 {
		// A finding too small for all phases still gives the investigator a
		// slot first, then the blind and challenge reserves.
		out[1] = 1
		if total >= 2 {
			out[2] = 1
		}
		if total >= 3 {
			out[3] = 1
		}
		return out
	}
	if total%8 == 0 {
		unit := total / 8
		return [4]int64{unit, 3 * unit, 3 * unit, unit}
	}
	remaining := total - 4
	out = [4]int64{1, 1, 1, 1}
	var fractions [4]int64
	used := int64(4)
	for i, weight := range sessionPhaseWeights {
		share := remaining * weight
		out[i] += share / 64
		fractions[i] = share % 64
		used += share / 64
	}
	for used < total {
		best := 0
		for i := 1; i < len(fractions); i++ {
			if fractions[i] > fractions[best] {
				best = i
			}
		}
		out[best]++
		fractions[best] = -1
		used++
	}
	return out
}

// sessionPhaseCaps partitions the finding limits into protected phase shares.
func sessionPhaseCaps(limits FindingBudgetLimits) [4]sessionPhaseLimits {
	exchanges := partitionProtectedBudget(int64(limits.MaxExchanges))
	attempts := partitionProtectedBudget(int64(limits.MaxProviderAttempts))
	tools := partitionProtectedBudget(int64(limits.MaxToolCalls))
	source := partitionProtectedBudget(limits.MaxSourceBytes)
	var out [4]sessionPhaseLimits
	for i := range out {
		out[i] = sessionPhaseLimits{
			exchanges:   int(exchanges[i]),
			attempts:    int(attempts[i]),
			tools:       int(tools[i]),
			sourceBytes: source[i],
		}
	}
	return out
}

func sessionPhaseIndex(role SessionRole, phase SessionPhase) int {
	for i, key := range sessionPhaseOrder {
		if key.Role == role && key.Phase == phase {
			return i
		}
	}
	return -1
}

func sessionPhaseCap(limits FindingBudgetLimits, role SessionRole, phase SessionPhase) sessionPhaseLimits {
	i := sessionPhaseIndex(role, phase)
	if i < 0 {
		return sessionPhaseLimits{}
	}
	caps := sessionPhaseCaps(limits)
	return caps[i]
}

// FindingBudgetLimits are the finding-wide caps. Zero-valued fields keep the
// design defaults; values above a design cap are clamped down.
type FindingBudgetLimits struct {
	MaxExchanges        int
	MaxProviderAttempts int
	MaxToolCalls        int
	MaxSourceBytes      int64
	MaxOutputTokens     int
	Deadline            time.Duration
}

func normalizeFindingBudgetLimits(l FindingBudgetLimits) FindingBudgetLimits {
	if l.MaxExchanges <= 0 || l.MaxExchanges > MaxFindingExchanges {
		l.MaxExchanges = MaxFindingExchanges
	}
	if l.MaxProviderAttempts <= 0 || l.MaxProviderAttempts > MaxFindingProviderAttempts {
		l.MaxProviderAttempts = MaxFindingProviderAttempts
	}
	if l.MaxToolCalls <= 0 || l.MaxToolCalls > MaxFindingToolCalls {
		l.MaxToolCalls = MaxFindingToolCalls
	}
	if l.MaxSourceBytes <= 0 || l.MaxSourceBytes > MaxFindingSourceBytes {
		l.MaxSourceBytes = MaxFindingSourceBytes
	}
	if l.MaxOutputTokens <= 0 || l.MaxOutputTokens > MaxSessionOutputTokens {
		l.MaxOutputTokens = MaxSessionOutputTokens
	}
	if l.Deadline <= 0 || l.Deadline > DefaultFindingDeadline {
		l.Deadline = DefaultFindingDeadline
	}
	return l
}

// sessionAllocation is one role/phase allocation. Its counters are
// role-local; the finding-wide totals live on FindingBudget.
type sessionAllocation struct {
	role        SessionRole
	phase       SessionPhase
	sessionID   string
	exchanges   int
	attempts    int
	tools       int
	sourceBytes int64
}

// FindingBudget is the single finding-wide budget shared by every session.
// It is safe for concurrent use; sequential execution is expected but not
// required.
type FindingBudget struct {
	mu     sync.Mutex
	limits FindingBudgetLimits
	// startedAt and deadline implement the end-to-end finding deadline.
	startedAt time.Time
	deadline  time.Time
	sessions  map[string]*sessionAllocation
	byKey     map[SessionBudgetKey]*sessionAllocation
	// acquisition is the one post-review code-owned probe reservation. It
	// is reserved after every role session has finished, so it can only use
	// the allowance those sessions left unspent.
	acquisition *acquisitionAllocation

	usedExchanges   int
	usedAttempts    int
	usedTools       int
	usedSourceBytes int64
}

// acquisitionAllocation is the atomic post-review reservation. Reserved
// values are caps; used values are charged as calls complete. Unused reserve
// is released by clearing the allocation.
type acquisitionAllocation struct {
	sessionID      string
	maxCalls       int
	maxSourceBytes int64
	deadline       time.Time
	calls          int
	sourceBytes    int64
	exclusive      bool
}

// AcquisitionReservation is the bounded probe allowance handed to the
// code-owned acquisition phase. The unexported allocation pointer is the
// owner token: only the exact allocation installed by the reserve call can be
// charged or released through the token-aware methods.
type AcquisitionReservation struct {
	SessionID      string
	MaxToolCalls   int
	MaxSourceBytes int64
	Deadline       time.Time
	MaxPasses      int
	allocation     *acquisitionAllocation
}

// ErrAcquisitionReserved reports a second acquisition reservation for one
// finding. The phase is a singleton by construction.
var ErrAcquisitionReserved = errors.New("acquisition budget is already reserved")

// ReserveAcquisition atomically reserves only the tool-call and source-byte
// allowance that remains after the role sessions, capped by the configured
// limits and by the caller's hard caps. A nil budget returns the caller caps
// with no shared accounting.
func (b *FindingBudget) ReserveAcquisition(sessionID string, maxCalls int, maxBytes int64, maxDuration time.Duration) (AcquisitionReservation, error) {
	return b.reserveAcquisition(sessionID, maxCalls, maxBytes, maxDuration, false)
}

// ReserveAcquisitionExclusive reserves one outer two-pass allocation that no
// same-session caller may reuse or release. The returned reservation must be
// released with ReleaseAcquisitionReservation.
func (b *FindingBudget) ReserveAcquisitionExclusive(sessionID string, maxCalls int, maxBytes int64, maxDuration time.Duration) (AcquisitionReservation, error) {
	return b.reserveAcquisition(sessionID, maxCalls, maxBytes, maxDuration, true)
}

func (b *FindingBudget) reserveAcquisition(sessionID string, maxCalls int, maxBytes int64, maxDuration time.Duration,
	exclusive bool,
) (AcquisitionReservation, error) {
	if strings.TrimSpace(sessionID) == "" {
		return AcquisitionReservation{}, errors.New("acquisition session id is required")
	}
	if maxCalls <= 0 || maxCalls > AcquisitionMaxCalls {
		maxCalls = AcquisitionMaxCalls
	}
	if maxBytes <= 0 || maxBytes > AcquisitionMaxSourceBytes {
		maxBytes = AcquisitionMaxSourceBytes
	}
	if maxDuration <= 0 || maxDuration > AcquisitionMaxDuration {
		maxDuration = AcquisitionMaxDuration
	}
	if b == nil {
		return AcquisitionReservation{SessionID: sessionID, MaxToolCalls: maxCalls, MaxSourceBytes: maxBytes,
			Deadline: time.Now().Add(maxDuration), MaxPasses: AcquisitionMaxPasses}, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	if b.acquisition != nil {
		if b.acquisition.sessionID == sessionID && !exclusive && !b.acquisition.exclusive {
			return AcquisitionReservation{SessionID: sessionID, MaxToolCalls: b.acquisition.maxCalls,
				MaxSourceBytes: b.acquisition.maxSourceBytes, Deadline: b.acquisition.deadline,
				MaxPasses: AcquisitionMaxPasses, allocation: b.acquisition}, nil
		}
		return AcquisitionReservation{}, ErrAcquisitionReserved
	}
	remainingCalls := b.limits.MaxToolCalls - b.usedTools
	if remainingCalls < 0 {
		remainingCalls = 0
	}
	if remainingCalls < maxCalls {
		maxCalls = remainingCalls
	}
	remainingBytes := b.limits.MaxSourceBytes - b.usedSourceBytes
	if remainingBytes < 0 {
		remainingBytes = 0
	}
	if remainingBytes < maxBytes {
		maxBytes = remainingBytes
	}
	deadline := time.Now().Add(maxDuration)
	if b.deadline.Before(deadline) {
		deadline = b.deadline
	}
	if maxCalls <= 0 || maxBytes <= 0 || !deadline.After(time.Now()) {
		return AcquisitionReservation{}, &BudgetExhaustedError{
			Kind: BudgetToolCall, Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Limit: int64(maxCalls), Used: int64(b.usedTools), Session: sessionID,
		}
	}
	b.acquisition = &acquisitionAllocation{sessionID: sessionID, maxCalls: maxCalls,
		maxSourceBytes: maxBytes, deadline: deadline, exclusive: exclusive}
	return AcquisitionReservation{SessionID: sessionID, MaxToolCalls: maxCalls, MaxSourceBytes: maxBytes,
		Deadline: deadline, MaxPasses: AcquisitionMaxPasses, allocation: b.acquisition}, nil
}

var (
	// errAcquisitionReservationStale reports a reservation token that no
	// longer names the allocation currently installed on the budget.
	errAcquisitionReservationStale = errors.New("acquisition reservation is no longer active")
	// errAcquisitionReservationExclusive reports a legacy session-only charge
	// against an exclusive reservation, which only the allocation token may
	// charge.
	errAcquisitionReservationExclusive = errors.New("acquisition reservation is exclusive; use its allocation token")
)

func (b *FindingBudget) acquisitionLocked(sessionID string) (*acquisitionAllocation, error) {
	if b.acquisition == nil || b.acquisition.sessionID != sessionID {
		return nil, errors.New("acquisition budget has not been reserved for this session")
	}
	return b.acquisition, nil
}

// acquisitionTokenLocked resolves a reservation only when its token is the
// exact allocation currently installed on this budget. A stale token or a
// reservation minted by another budget never resolves.
func (b *FindingBudget) acquisitionTokenLocked(reservation AcquisitionReservation) (*acquisitionAllocation, error) {
	if b.acquisition == nil || reservation.allocation == nil || b.acquisition != reservation.allocation {
		return nil, errAcquisitionReservationStale
	}
	return b.acquisition, nil
}

// ChargeAcquisitionCall records one executed acquisition probe against both
// the reservation and the finding-wide totals. It never admits a call whose
// reservation is exhausted and refuses an exclusive reservation, which only
// its allocation token may charge.
func (b *FindingBudget) ChargeAcquisitionCall(sessionID string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.acquisitionLocked(sessionID)
	if err != nil {
		return err
	}
	if alloc.exclusive {
		return errAcquisitionReservationExclusive
	}
	return b.chargeAcquisitionAllocationCallLocked(alloc)
}

func (b *FindingBudget) chargeAcquisitionAllocationCallLocked(alloc *acquisitionAllocation) error {
	if alloc.calls >= alloc.maxCalls {
		return &BudgetExhaustedError{Kind: BudgetToolCall, Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Limit: int64(alloc.maxCalls), Used: int64(alloc.calls), Session: alloc.sessionID}
	}
	if b.usedTools >= b.limits.MaxToolCalls {
		return &BudgetExhaustedError{Kind: BudgetToolCall, Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Limit: int64(b.limits.MaxToolCalls), Used: int64(b.usedTools), Session: alloc.sessionID}
	}
	alloc.calls++
	b.usedTools++
	return nil
}

// ChargeAcquisitionSourceBytes records accepted response bytes against the
// reservation and the finding-wide totals. The producer enforces the only
// cap that can refuse a response before it is admitted. It refuses an
// exclusive reservation, which only its allocation token may charge.
func (b *FindingBudget) ChargeAcquisitionSourceBytes(sessionID string, n int64) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	if n <= 0 {
		if b.acquisition != nil && b.acquisition.exclusive {
			return errAcquisitionReservationExclusive
		}
		return nil
	}
	alloc, err := b.acquisitionLocked(sessionID)
	if err != nil {
		return err
	}
	if alloc.exclusive {
		return errAcquisitionReservationExclusive
	}
	return b.chargeAcquisitionAllocationSourceBytesLocked(alloc, n)
}

func (b *FindingBudget) chargeAcquisitionAllocationSourceBytesLocked(alloc *acquisitionAllocation, n int64) error {
	if alloc.sourceBytes+n > alloc.maxSourceBytes {
		return &BudgetExhaustedError{Kind: BudgetSourceBytes, Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Limit: alloc.maxSourceBytes, Used: alloc.sourceBytes, Session: alloc.sessionID}
	}
	if b.usedSourceBytes+n > b.limits.MaxSourceBytes {
		return &BudgetExhaustedError{Kind: BudgetSourceBytes, Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Limit: b.limits.MaxSourceBytes, Used: b.usedSourceBytes, Session: alloc.sessionID}
	}
	alloc.sourceBytes += n
	b.usedSourceBytes += n
	return nil
}

// ReleaseAcquisition clears a non-exclusive reservation. Charged usage stays
// on the finding-wide totals; the unused allowance is immediately available
// again. An exclusive reservation is only cleared by its owner through
// ReleaseAcquisitionReservation.
func (b *FindingBudget) ReleaseAcquisition(sessionID string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.acquisition != nil && b.acquisition.sessionID == sessionID && !b.acquisition.exclusive {
		b.acquisition = nil
	}
}

// ReleaseAcquisitionReservation clears the reservation only when the caller
// presents the exact allocation token returned by the reserve call. A stale
// token or a token minted by another budget never clears this budget.
func (b *FindingBudget) ReleaseAcquisitionReservation(reservation AcquisitionReservation) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.acquisition == nil || reservation.allocation == nil || b.acquisition != reservation.allocation {
		return
	}
	b.acquisition = nil
}

// acquisitionRemainingSourceBytes reports the exact reservation's uncharged
// source-byte allowance. The token must still name the installed allocation.
func (b *FindingBudget) acquisitionRemainingSourceBytes(reservation AcquisitionReservation) (int64, bool) {
	if b == nil {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.acquisitionTokenLocked(reservation); err != nil {
		return 0, false
	}
	remaining := reservation.allocation.maxSourceBytes - reservation.allocation.sourceBytes
	if remaining < 0 {
		remaining = 0
	}
	return remaining, true
}

// AcquisitionUsage reports reservation consumption. The bool is false when
// no reservation is active or it belongs to another session.
func (b *FindingBudget) AcquisitionUsage(sessionID string) (calls int, sourceBytes int64, reservedCalls int, reservedBytes int64, ok bool) {
	if b == nil {
		return 0, 0, 0, 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.acquisition == nil || b.acquisition.sessionID != sessionID {
		return 0, 0, 0, 0, false
	}
	return b.acquisition.calls, b.acquisition.sourceBytes, b.acquisition.maxCalls, b.acquisition.maxSourceBytes, true
}

// NewFindingBudget returns a budget with the design rollout caps.
func NewFindingBudget() *FindingBudget { return NewFindingBudgetWithLimits(FindingBudgetLimits{}) }

// NewFindingBudgetWithLimits returns a budget with normalized limits. A nil
// deadline starts the finding's end-to-end clock now.
func NewFindingBudgetWithLimits(l FindingBudgetLimits) *FindingBudget {
	l = normalizeFindingBudgetLimits(l)
	now := time.Now()
	return &FindingBudget{
		limits:    l,
		startedAt: now,
		deadline:  now.Add(l.Deadline),
		sessions:  make(map[string]*sessionAllocation),
		byKey:     make(map[SessionBudgetKey]*sessionAllocation),
	}
}

// ensureInitLocked fills a zero-valued FindingBudget with the design
// defaults. Callers must hold b.mu.
func (b *FindingBudget) ensureInitLocked() {
	if b.limits.MaxExchanges == 0 {
		b.limits = normalizeFindingBudgetLimits(b.limits)
	}
	if b.deadline.IsZero() {
		b.startedAt = time.Now()
		b.deadline = b.startedAt.Add(b.limits.Deadline)
	}
	if b.sessions == nil {
		b.sessions = make(map[string]*sessionAllocation)
	}
	if b.byKey == nil {
		b.byKey = make(map[SessionBudgetKey]*sessionAllocation)
	}
}

// Limits returns the normalized finding-wide caps.
func (b *FindingBudget) Limits() FindingBudgetLimits {
	if b == nil {
		return normalizeFindingBudgetLimits(FindingBudgetLimits{})
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	return b.limits
}

// SessionReservation is the bounded allocation handed to one session. It is
// derived from the finding budget (or supplied explicitly for a session run
// without a shared budget).
type SessionReservation struct {
	Role                SessionRole
	Phase               SessionPhase
	SessionID           string
	MaxExchanges        int
	MaxProviderAttempts int
	MaxToolCalls        int
	MaxSourceBytes      int64
	MaxOutputTokens     int
}

// Reserve binds one session identity to its role/phase allocation. Reserving
// the same (role, phase, session) again is idempotent; reusing a session id
// for another role/phase, or a role/phase for another session, is rejected:
// role-local observation namespaces must never collapse into one identity.
func (b *FindingBudget) Reserve(role SessionRole, phase SessionPhase, sessionID string) (SessionReservation, error) {
	if b == nil {
		return SessionReservation{}, errors.New("session reservation requires a finding budget")
	}
	if !validSessionRolePhase(role, phase) {
		return SessionReservation{}, fmt.Errorf("invalid session role/phase %s/%s", role, phase)
	}
	if strings.TrimSpace(sessionID) == "" {
		return SessionReservation{}, errors.New("session id is required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	key := SessionBudgetKey{Role: role, Phase: phase}
	if existing, ok := b.sessions[sessionID]; ok {
		if existing.role != role || existing.phase != phase {
			return SessionReservation{}, fmt.Errorf(
				"session %q is bound to %s/%s, cannot reuse it for %s/%s",
				sessionID, existing.role, existing.phase, role, phase)
		}
		return b.reservationLocked(existing), nil
	}
	if existing, ok := b.byKey[key]; ok {
		return SessionReservation{}, fmt.Errorf(
			"role/phase %s is already reserved by session %q; reviewer and investigator allocations cannot merge",
			key, existing.sessionID)
	}
	alloc := &sessionAllocation{role: role, phase: phase, sessionID: sessionID}
	b.sessions[sessionID] = alloc
	b.byKey[key] = alloc
	return b.reservationLocked(alloc), nil
}

func (b *FindingBudget) reservationLocked(alloc *sessionAllocation) SessionReservation {
	caps := sessionPhaseCap(b.limits, alloc.role, alloc.phase)
	return SessionReservation{
		Role:                alloc.role,
		Phase:               alloc.phase,
		SessionID:           alloc.sessionID,
		MaxExchanges:        caps.exchanges,
		MaxProviderAttempts: caps.attempts,
		MaxToolCalls:        caps.tools,
		MaxSourceBytes:      caps.sourceBytes,
		MaxOutputTokens:     b.limits.MaxOutputTokens,
	}
}

func (b *FindingBudget) allocationLocked(role SessionRole, phase SessionPhase, sessionID string) (*sessionAllocation, error) {
	if alloc, ok := b.sessions[sessionID]; ok {
		if alloc.role != role || alloc.phase != phase {
			return nil, fmt.Errorf("session %q is bound to %s/%s, not %s/%s", sessionID, alloc.role, alloc.phase, role, phase)
		}
		return alloc, nil
	}
	key := SessionBudgetKey{Role: role, Phase: phase}
	if existing, ok := b.byKey[key]; ok {
		return nil, fmt.Errorf(
			"role/phase %s is already reserved by session %q; reviewer and investigator allocations cannot merge",
			key, existing.sessionID)
	}
	alloc := &sessionAllocation{role: role, phase: phase, sessionID: sessionID}
	b.sessions[sessionID] = alloc
	b.byKey[key] = alloc
	return alloc, nil
}

// BudgetKind names the exhausted allocation. Exhaustion is a technical
// failure; it is never an assessment outcome.
type BudgetKind string

const (
	BudgetExchange        BudgetKind = "logical_exchanges"
	BudgetProviderAttempt BudgetKind = "provider_attempts"
	BudgetToolCall        BudgetKind = "tool_calls"
	BudgetSourceBytes     BudgetKind = "source_bytes"
	BudgetDeadline        BudgetKind = "deadline"
)

// ErrBudgetExhausted is the sentinel every budget denial wraps.
var ErrBudgetExhausted = errors.New("finding budget exhausted")

// BudgetExhaustedError describes which allocation was exhausted and where.
type BudgetExhaustedError struct {
	Kind    BudgetKind
	Role    SessionRole
	Phase   SessionPhase
	Limit   int64
	Used    int64
	Session string
}

func (e *BudgetExhaustedError) Error() string {
	where := string(e.Role) + "/" + string(e.Phase)
	if e.Session != "" {
		where += " session " + e.Session
	}
	return fmt.Sprintf("%s budget exhausted for %s (used %d of %d)", e.Kind, where, e.Used, e.Limit)
}

// Is makes errors.Is(err, ErrBudgetExhausted) true for every budget denial.
func (e *BudgetExhaustedError) Is(target error) bool { return target == ErrBudgetExhausted }

// remainingDeadline reports the time left in the finding deadline.
func (b *FindingBudget) remainingDeadline() (time.Duration, error) {
	if b == nil {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	remaining := time.Until(b.deadline)
	if remaining <= 0 {
		return 0, &BudgetExhaustedError{Kind: BudgetDeadline, Limit: int64(b.limits.Deadline), Used: int64(b.limits.Deadline)}
	}
	return remaining, nil
}

func (b *FindingBudget) acquireExchange(role SessionRole, phase SessionPhase, sessionID string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.allocationLocked(role, phase, sessionID)
	if err != nil {
		return err
	}
	cap := sessionPhaseCap(b.limits, role, phase).exchanges
	if alloc.exchanges >= cap {
		return &BudgetExhaustedError{Kind: BudgetExchange, Role: role, Phase: phase, Limit: int64(cap), Used: int64(alloc.exchanges), Session: sessionID}
	}
	if b.usedExchanges >= b.limits.MaxExchanges {
		return &BudgetExhaustedError{Kind: BudgetExchange, Role: role, Phase: phase, Limit: int64(b.limits.MaxExchanges), Used: int64(b.usedExchanges)}
	}
	alloc.exchanges++
	b.usedExchanges++
	return nil
}

func (b *FindingBudget) acquireProviderAttempt(role SessionRole, phase SessionPhase, sessionID string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.allocationLocked(role, phase, sessionID)
	if err != nil {
		return err
	}
	if cap := sessionPhaseCap(b.limits, role, phase).attempts; alloc.attempts >= cap {
		return &BudgetExhaustedError{Kind: BudgetProviderAttempt, Role: role, Phase: phase, Limit: int64(cap), Used: int64(alloc.attempts), Session: sessionID}
	}
	if b.usedAttempts >= b.limits.MaxProviderAttempts {
		return &BudgetExhaustedError{Kind: BudgetProviderAttempt, Role: role, Phase: phase, Limit: int64(b.limits.MaxProviderAttempts), Used: int64(b.usedAttempts), Session: sessionID}
	}
	alloc.attempts++
	b.usedAttempts++
	return nil
}

func (b *FindingBudget) acquireToolCall(role SessionRole, phase SessionPhase, sessionID string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.allocationLocked(role, phase, sessionID)
	if err != nil {
		return err
	}
	if cap := sessionPhaseCap(b.limits, role, phase).tools; alloc.tools >= cap {
		return &BudgetExhaustedError{Kind: BudgetToolCall, Role: role, Phase: phase, Limit: int64(cap), Used: int64(alloc.tools), Session: sessionID}
	}
	if b.usedTools >= b.limits.MaxToolCalls {
		return &BudgetExhaustedError{Kind: BudgetToolCall, Role: role, Phase: phase, Limit: int64(b.limits.MaxToolCalls), Used: int64(b.usedTools), Session: sessionID}
	}
	alloc.tools++
	b.usedTools++
	return nil
}

func (b *FindingBudget) chargeSourceBytes(role SessionRole, phase SessionPhase, sessionID string, n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.allocationLocked(role, phase, sessionID)
	if err != nil {
		return err
	}
	if cap := sessionPhaseCap(b.limits, role, phase).sourceBytes; alloc.sourceBytes+n > cap {
		return &BudgetExhaustedError{Kind: BudgetSourceBytes, Role: role, Phase: phase, Limit: cap, Used: alloc.sourceBytes, Session: sessionID}
	}
	if b.usedSourceBytes+n > b.limits.MaxSourceBytes {
		return &BudgetExhaustedError{Kind: BudgetSourceBytes, Role: role, Phase: phase, Limit: b.limits.MaxSourceBytes, Used: b.usedSourceBytes, Session: sessionID}
	}
	alloc.sourceBytes += n
	b.usedSourceBytes += n
	return nil
}

// Usage is a point-in-time accounting snapshot. Missing provider usage
// telemetry is not represented here as zero cost; this is exchange and
// material accounting only.
type FindingBudgetUsage struct {
	MaxExchanges        int
	MaxProviderAttempts int
	MaxToolCalls        int
	MaxSourceBytes      int64
	Exchanges           int
	ProviderAttempts    int
	ToolCalls           int
	SourceBytes         int64
}

func (b *FindingBudget) Usage() FindingBudgetUsage {
	if b == nil {
		return FindingBudgetUsage{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	return FindingBudgetUsage{
		MaxExchanges:        b.limits.MaxExchanges,
		MaxProviderAttempts: b.limits.MaxProviderAttempts,
		MaxToolCalls:        b.limits.MaxToolCalls,
		MaxSourceBytes:      b.limits.MaxSourceBytes,
		Exchanges:           b.usedExchanges,
		ProviderAttempts:    b.usedAttempts,
		ToolCalls:           b.usedTools,
		SourceBytes:         b.usedSourceBytes,
	}
}

// PhaseUsage reports the role/phase-local consumption without merging the
// investigator and reviewer namespaces.
func (b *FindingBudget) PhaseUsage(role SessionRole, phase SessionPhase) (exchanges, attempts, tools int, sourceBytes int64, _ bool) {
	if b == nil {
		return 0, 0, 0, 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, ok := b.byKey[SessionBudgetKey{Role: role, Phase: phase}]
	if !ok {
		return 0, 0, 0, 0, false
	}
	return alloc.exchanges, alloc.attempts, alloc.tools, alloc.sourceBytes, true
}

// SessionModel is the configured model identity for one session. Family is a
// declared grouping used to reject accidental same-family review; it is not a
// claim of statistical independence.
type SessionModel struct {
	RequestedModel string `json:"requested_model" yaml:"requested_model"`
	Family         string `json:"family" yaml:"family"`
}

func (m SessionModel) Validate() error {
	if strings.TrimSpace(m.RequestedModel) == "" {
		return errors.New("session model requested_model is required")
	}
	if strings.TrimSpace(m.Family) == "" {
		return errors.New("session model family is required")
	}
	return nil
}

// ReviewerConfig is the explicit adversarial-review pairing. It is required
// before any reviewer session starts. A same-family (or same-model) pairing
// is accepted only through AllowCorrelatedReview and is recorded as
// correlated; the investigator model is never used as a silent fallback.
type ReviewerConfig struct {
	InvestigatorModel     string `json:"investigator_model" yaml:"investigator_model"`
	InvestigatorFamily    string `json:"investigator_family" yaml:"investigator_family"`
	ReviewerModel         string `json:"reviewer_model" yaml:"reviewer_model"`
	ReviewerFamily        string `json:"reviewer_family" yaml:"reviewer_family"`
	AllowCorrelatedReview bool   `json:"allow_correlated_review" yaml:"allow_correlated_review"`
}

// IsZero reports an entirely absent reviewer block.
func (c ReviewerConfig) IsZero() bool {
	return c == ReviewerConfig{}
}

// Correlated reports whether the configured pairing shares a model or a
// declared family. Configured diversity is not proven independence.
func (c ReviewerConfig) Correlated() bool {
	return strings.EqualFold(strings.TrimSpace(c.ReviewerModel), strings.TrimSpace(c.InvestigatorModel)) ||
		strings.EqualFold(strings.TrimSpace(c.ReviewerFamily), strings.TrimSpace(c.InvestigatorFamily))
}

// Validate rejects missing reviewer infrastructure and unapproved correlated
// pairings. A zero config is a hard error: missing reviewer infrastructure is
// a technical failure, never permission to skip review.
func (c ReviewerConfig) Validate() error {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"reviewer.investigator_model", c.InvestigatorModel},
		{"reviewer.investigator_family", c.InvestigatorFamily},
		{"reviewer.reviewer_model", c.ReviewerModel},
		{"reviewer.reviewer_family", c.ReviewerFamily},
	} {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("%s is required before live execution", field.name)
		}
	}
	if c.Correlated() && !c.AllowCorrelatedReview {
		return errors.New("reviewer pairing shares a model or family with the investigator; set allow_correlated_review explicitly to permit it")
	}
	return nil
}

// ValidateForMode applies the policy gate for the requested decision mode.
// agent_auto requires the complete reviewer pairing; shadow mode still fails
// on a configured-but-invalid pairing.
func (c ReviewerConfig) ValidateForMode(mode DecisionMode) error {
	if !mode.Valid() {
		return fmt.Errorf("invalid decision mode %q", mode)
	}
	if mode == DecisionModeAgentAuto && c.IsZero() {
		return errors.New("agent_auto requires an explicitly configured reviewer")
	}
	if c.IsZero() {
		return nil
	}
	return c.Validate()
}

// Models returns the two configured session models. It never substitutes the
// investigator model for a missing reviewer model.
func (c ReviewerConfig) Models() (SessionModel, SessionModel, error) {
	if err := c.Validate(); err != nil {
		return SessionModel{}, SessionModel{}, err
	}
	return SessionModel{RequestedModel: c.InvestigatorModel, Family: c.InvestigatorFamily},
		SessionModel{RequestedModel: c.ReviewerModel, Family: c.ReviewerFamily}, nil
}

// ReviewPlan is the validated model/session assignment for one finding. The
// blind and challenge phases use the reviewer model but distinct session
// identities and tool surfaces.
type ReviewPlan struct {
	Investigator      SessionModel
	BlindReviewer     SessionModel
	ChallengeReviewer SessionModel
	CorrelatedReview  bool
	AllowCorrelated   bool
}

// NewReviewPlan validates the pairing before a live session can start.
func NewReviewPlan(mode DecisionMode, cfg ReviewerConfig) (ReviewPlan, error) {
	if err := cfg.ValidateForMode(mode); err != nil {
		return ReviewPlan{}, err
	}
	if cfg.IsZero() {
		return ReviewPlan{}, errors.New("reviewer configuration is required before live execution")
	}
	inv, rev, err := cfg.Models()
	if err != nil {
		return ReviewPlan{}, err
	}
	return ReviewPlan{
		Investigator:      inv,
		BlindReviewer:     rev,
		ChallengeReviewer: rev,
		CorrelatedReview:  cfg.Correlated(),
		AllowCorrelated:   cfg.AllowCorrelatedReview,
	}, nil
}

// SessionProvenance records model identity and usage availability for one
// role/phase session. Credentials never enter this structure.
type SessionProvenance struct {
	SessionID            string             `json:"session_id"`
	Role                 SessionRole        `json:"role"`
	Phase                SessionPhase       `json:"phase"`
	RequestedModel       string             `json:"requested_model"`
	ReturnedModel        string             `json:"returned_model,omitempty"`
	ProviderFingerprints []string           `json:"provider_fingerprints,omitempty"`
	DeclaredFamily       string             `json:"declared_family,omitempty"`
	RequestedModels      []string           `json:"requested_models,omitempty"`
	ReturnedModels       []string           `json:"returned_models,omitempty"`
	PinnedCaseHash       string             `json:"pinned_case_hash,omitempty"`
	Attempts             int                `json:"attempts"`
	Exchanges            []llm.ChatExchange `json:"exchanges,omitempty"`
	UsageAvailable       bool               `json:"usage_available"`
	PromptTokens         *int64             `json:"prompt_tokens,omitempty"`
	CompletionTokens     *int64             `json:"completion_tokens,omitempty"`
	TotalTokens          *int64             `json:"total_tokens,omitempty"`
}

// BlindReviewerSystemPrompt is the only system instruction accepted by a
// blind reviewer session. It is code-owned role text, never case or
// investigator content. Callers may leave SessionInput.SystemPrompt empty
// (the runner installs this value) or pass this exact value; any other system
// text is rejected before provider traffic.
const BlindReviewerSystemPrompt = BlindAdversarySystemPrompt

// PinnedCase is the only case surface admitted to a blind reviewer. It is
// built by the orchestrator from the pinned finding/snapshot/material objects,
// never from investigator messages, and produces the blind phase's sole user
// message. Fields are unexported so callers cannot inject arbitrary prompt
// text through a struct literal.
type PinnedCase struct {
	finding   FindingInput
	manifest  SnapshotManifest
	materials AgentMaterials
	data      string
}

// NewPinnedCase builds the trusted blind-case surface. The data message is
// formatted by BuildDataMessage, the same pinned-case projection used by the
// investigator prompt; it carries only finding/snapshot/material data.
func NewPinnedCase(f FindingInput, m SnapshotManifest, materials AgentMaterials) *PinnedCase {
	return &PinnedCase{
		finding:   f,
		manifest:  m,
		materials: materials,
		data:      BuildDataMessage(f, m, materials),
	}
}

// DataMessage returns the exact pinned-case user message.
func (p *PinnedCase) DataMessage() string {
	if p == nil {
		return ""
	}
	return p.data
}

// Hash binds a blind session to the exact pinned-case content it received.
func (p *PinnedCase) Hash() string {
	if p == nil {
		return ""
	}
	return ContentHash(p.data)
}

// Messages returns the blind phase's initial prompt surface. It is always one
// user message built from the pinned case.
func (p *PinnedCase) Messages() []llm.ChatMessage {
	if p == nil {
		return nil
	}
	return []llm.ChatMessage{{Role: "user", Content: p.data}}
}

// SystemPrompt returns the code-owned blind role instruction. It is not
// derived from caller text and never carries case or investigator material.
func (p *PinnedCase) SystemPrompt() string { return BlindReviewerSystemPrompt }

// ObservationKey is the only admissible evidence key: observation ids are
// role/session-local and equal-looking ids from another session never merge.
//
// The first two fields are the historical session-local key. Evidence
// acquisition v4 additionally binds the run/attempt namespace, the owning
// role/phase, and the canonical tool id, so an equal local id under another
// tool, attempt or role is a distinct observation. Empty optional components
// preserve the recorded identity of historical role archives.
type ObservationKey struct {
	RunID         string       `json:"run_id,omitempty"`
	Attempt       int          `json:"attempt,omitempty"`
	SessionID     string       `json:"session_id"`
	Role          SessionRole  `json:"role,omitempty"`
	Phase         SessionPhase `json:"phase,omitempty"`
	Tool          string       `json:"tool,omitempty"`
	ObservationID string       `json:"observation_id"`
}

// String is the stable, exact identity of one observation. Components use a
// separator that cannot occur in any recorded identity field.
func (k ObservationKey) String() string {
	return strings.Join([]string{
		k.RunID, fmt.Sprintf("%d", k.Attempt), k.SessionID, string(k.Role),
		string(k.Phase), k.Tool, k.ObservationID,
	}, "\x00")
}

// Valid reports whether the key names the mandatory local identity.
func (k ObservationKey) Valid() bool {
	return strings.TrimSpace(k.SessionID) != "" && strings.TrimSpace(k.ObservationID) != ""
}

// Complete reports whether the key carries every component acquisition v4
// requires. A partial key never resolves against a v4 archive.
func (k ObservationKey) Complete() bool {
	return k.Valid() && strings.TrimSpace(k.RunID) != "" &&
		k.Role != "" && k.Phase != "" && strings.TrimSpace(k.Tool) != ""
}

// ObservationNamespace stores recorded observations per session. There is no
// unqualified lookup: every resolution names the owning session, and a
// SessionObservationView bound to one session cannot see another session's
// ids.
type ObservationNamespace struct {
	mu      sync.Mutex
	stores  map[string]*observationStore
	runID   string
	attempt int
}

// NewObservationNamespace returns an empty multi-session namespace.
func NewObservationNamespace() *ObservationNamespace {
	return &ObservationNamespace{stores: make(map[string]*observationStore)}
}

// NewRunObservationNamespace isolates each role archive and supplies the
// owning run and attempt when its tools return unstamped observations.
func NewRunObservationNamespace(runID string, attempt int) *ObservationNamespace {
	return &ObservationNamespace{runID: runID, attempt: attempt}
}

func (n *ObservationNamespace) storeFor(sessionID string) *observationStore {
	if n.stores == nil {
		n.stores = make(map[string]*observationStore)
	}
	store, ok := n.stores[sessionID]
	if !ok {
		store = NewRunObservationStore(n.runID, n.attempt).(*observationStore)
		n.stores[sessionID] = store
	}
	return store
}

// Record stores one tool observation under its owning session.
func (n *ObservationNamespace) Record(sessionID string, obs ToolObservation) ObservationKey {
	if n == nil || strings.TrimSpace(sessionID) == "" || obs.ID == "" {
		return ObservationKey{SessionID: sessionID, ObservationID: obs.ID}
	}
	n.mu.Lock()
	store := n.storeFor(sessionID)
	n.mu.Unlock()
	recordObservation(store, obs)
	return ObservationKey{SessionID: sessionID, ObservationID: obs.ID}
}

// Resolve returns an observation only when both the session and the
// observation id match. A foreign session id never resolves.
func (n *ObservationNamespace) Resolve(sessionID, observationID string) (RecordedObservation, bool) {
	if n == nil {
		return RecordedObservation{}, false
	}
	n.mu.Lock()
	store, ok := n.stores[sessionID]
	n.mu.Unlock()
	if !ok {
		return RecordedObservation{}, false
	}
	for _, obs := range store.Observations() {
		if obs.ID == observationID {
			return obs, true
		}
	}
	return RecordedObservation{}, false
}

// SessionObservations returns the session-local archive only.
func (n *ObservationNamespace) SessionObservations(sessionID string) []RecordedObservation {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	store, ok := n.stores[sessionID]
	n.mu.Unlock()
	if !ok {
		return nil
	}
	return store.Observations()
}

// SessionView binds a view to one session. It is the only observation handle
// a session run exposes.
func (n *ObservationNamespace) SessionView(sessionID string) SessionObservationView {
	return SessionObservationView{namespace: n, sessionID: sessionID}
}

// SessionObservationView is a session-bound read handle.
type SessionObservationView struct {
	namespace *ObservationNamespace
	sessionID string
}

// SessionID returns the owning session identity.
func (v SessionObservationView) SessionID() string { return v.sessionID }

// Resolve resolves an observation id inside the owning session only.
func (v SessionObservationView) Resolve(observationID string) (RecordedObservation, bool) {
	return v.namespace.Resolve(v.sessionID, observationID)
}

// Observations returns the session-local archive.
func (v SessionObservationView) Observations() []RecordedObservation {
	return v.namespace.SessionObservations(v.sessionID)
}

// Keys returns the session-local observation keys present in the namespace.
func (v SessionObservationView) Keys() []ObservationKey {
	obs := v.Observations()
	keys := make([]ObservationKey, 0, len(obs))
	for _, o := range obs {
		keys = append(keys, ObservationKey{SessionID: v.sessionID, ObservationID: o.ID})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].ObservationID < keys[j].ObservationID })
	return keys
}

// FinalDecoder turns one model response into the phase's terminal value. A
// decode error is repairable; refusal and budget failures are terminal.
type FinalDecoder func(content string) (any, error)

// SessionInput is everything one bounded session needs. Client, tools and
// messages are role/phase-local: the blind reviewer receives the pinned case,
// never the investigator transcript.
type SessionInput struct {
	SessionID string
	Role      SessionRole
	Phase     SessionPhase
	// Model is the configured model/family this session must use. Reviewer
	// sessions require it to match Reviewer exactly; a mismatch is rejected
	// before the first provider attempt.
	Model SessionModel
	// Reviewer is required for reviewer roles and is validated before live
	// execution. It is optional for investigator sessions.
	Reviewer *ReviewerConfig
	// SystemPrompt and Messages are the exact prompt surface for this
	// session. For the blind phase SystemPrompt must be empty or exactly
	// BlindReviewerSystemPrompt, and Messages must be empty: the runner
	// installs the code-owned role instruction and PinnedCase supplies the
	// case content.
	SystemPrompt string
	Messages     []llm.ChatMessage
	// PinnedCase is required for the blind phase. It is the only case
	// surface admitted there; arbitrary caller-supplied user messages are
	// rejected before provider traffic.
	PinnedCase *PinnedCase
	// WithheldContentHashes are content digests the session must never see.
	// A match against the system prompt or an initial message is a technical
	// failure before any provider traffic.
	WithheldContentHashes []string
	Tools                 ToolExecutor
	Client                ChatClient
	// Reservation is the role/phase allocation from the shared
	// FindingBudget. It is validated against the runner's budget; a nil
	// reservation is derived from the budget.
	Reservation *SessionReservation
	// MaxExchanges is a session-local cap. A positive value lowers the
	// reservation's exchange allocation; zero keeps the reservation.
	MaxExchanges   int
	MaxToolCalls   int
	MaxSourceBytes int64
	Timeout        time.Duration
	PromptSink     func(PromptInput) error
	// NormalizeFinal runs on a decoded terminal value before ValidateFinal.
	// It is the only code-owned rewrite point: it may return a value that
	// differs from the model's raw content, together with the exact
	// diagnostics that explain the difference. FinalContent always retains the
	// raw model bytes; normalization never grants authority and never replaces
	// an absent required fact. Returning nil keeps the decoded value.
	NormalizeFinal func(value any) (any, []string)
	// ValidateFinal runs on a decoded terminal value after normalization and
	// before the session accepts it. Returning an error is a repairable
	// contract failure: the concrete error reaches the bounded repair and
	// finalization turns. It never rewrites the value and never grants
	// authority.
	ValidateFinal func(value any) error
	// InitialExchanges bounds the exploration loop. Zero means the whole
	// exchange allocation; repairs and the bounded finalization round
	// consume the same allocation.
	InitialExchanges int
	// DisableFinalization removes the final no-tools salvage turn.
	DisableFinalization bool
	// DisableNudge removes the one-shot near-budget finalization nudge.
	DisableNudge bool
	// FinalSchemaName is the message format the phase must return. Naming it
	// as a tool call is answered in-band once and is a protocol violation on
	// repetition.
	FinalSchemaName string
	// RepairMessage composes the single repair-turn user message. Nil uses
	// the generic bounded repair text.
	RepairMessage func(parseErr error, finish string, truncated bool) string
	// FinalizationMessage is the no-tools salvage instruction.
	FinalizationMessage string
	// NudgeMessage is the near-budget finalization instruction.
	NudgeMessage string
	// ModelRole selects the configured provider role; zero is llm.Analyze.
	ModelRole llm.ModelRole

	// continuationCharge marks a continuation of an already-charged
	// transcript: only these newly appended messages are charged to the
	// source budget. It is set by the package-internal bounded correction
	// turn, never by callers outside triage.
	continuationCharge []llm.ChatMessage
}

// SessionRun is the complete, self-describing result of one bounded session.
type SessionRun struct {
	SessionID        string
	Role             SessionRole
	Phase            SessionPhase
	Final            any
	FinalContent     string
	FinalHash        string
	SystemPrompt     string
	Messages         []llm.ChatMessage
	PromptInput      PromptInput
	PromptHash       string
	PinnedCaseHash   string
	ResponseHash     string
	TranscriptHash   string
	Steps            int
	ProviderAttempts int
	ToolCalls        int
	SourceBytes      int64
	Finalized        bool
	ErrorClass       string
	Reservation      SessionReservation
	Provenance       SessionProvenance
	Observations     SessionObservationView
	ObservationKeys  []ObservationKey
	// NormalizationDiagnostics are the exact code-owned rewrites applied to
	// the accepted final value. They are empty when FinalContent equals the
	// accepted value's source. Raw model content remains in FinalContent and
	// Messages; a diagnostic never adds authority.
	NormalizationDiagnostics []string
}

// SessionRunner is the one bounded engine shared by every role/phase. Its
// budget and observation namespace are finding-wide; sessions remain
// isolated by identity.
type SessionRunner struct {
	Budget       *FindingBudget
	Observations *ObservationNamespace
	Sleep        func(context.Context, time.Duration) error
}

const (
	sessionDefaultRepair       = "Repair exactly once: the previous response did not decode: %v. Return only the required JSON object and nothing else."
	sessionDefaultFinalization = "Finalization: return one complete JSON object for this session as message content only — no tool calls, no prose, no markdown fences. A response that is not a valid JSON object is a technical failure."
	sessionDefaultNudge        = "Step budget is nearly exhausted. Respond now with only the final JSON object for this session and no further tool calls."
)

// ContentHash is the digest used to prove that withheld investigator content
// never entered a blind session.
func ContentHash(content string) string { return hashBytes([]byte(content)) }

// MessageContentHashes returns the content digest of every message.
func MessageContentHashes(msgs []llm.ChatMessage) []string {
	out := make([]string, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, ContentHash(m.Content))
	}
	return out
}

// WithheldSessionInput builds the digest set a phase must never see. It
// covers the system prompt and every non-empty message of another session, so
// a caller can bind a blind run to the investigator surface without copying
// it. Empty content carries no information and is not withheld.
func WithheldSessionInput(system string, msgs []llm.ChatMessage) []string {
	var out []string
	if system != "" {
		out = append(out, ContentHash(system))
	}
	for _, m := range msgs {
		if m.Content != "" {
			out = append(out, ContentHash(m.Content))
		}
	}
	return out
}

// DeriveSessionID builds a deterministic role/phase session identity for one
// pinned finding. It is a hash, not a per-case rule.
func DeriveSessionID(findingID, snapshotHash string, role SessionRole, phase SessionPhase) string {
	return hashBytes([]byte("session.v1\x00" + findingID + "\x00" + snapshotHash + "\x00" + string(role) + "\x00" + string(phase)))
}

func hadBudgetDenial(err error) *BudgetExhaustedError {
	var be *BudgetExhaustedError
	if errors.As(err, &be) {
		return be
	}
	return nil
}

func budgetErrorClass(err error) string {
	if be := hadBudgetDenial(err); be != nil {
		switch be.Kind {
		case BudgetExchange:
			return ErrClassStepBudget
		case BudgetProviderAttempt:
			return ErrClassAttemptBudget
		case BudgetToolCall:
			return ErrClassToolBudget
		case BudgetSourceBytes:
			return ErrClassSourceBudget
		case BudgetDeadline:
			return ErrClassTimeout
		}
	}
	return ErrClassInternal
}

func classifySessionPreflightError(err error) string {
	if mbe := hadModelBinding(err); mbe != nil {
		return ErrClassModelBinding
	}
	if be := hadBudgetDenial(err); be != nil {
		return budgetErrorClass(err)
	}
	return ErrClassInternal
}

// sessionModelBindingError means the model declared for a role is not the
// model the client will actually request. It is a technical failure: a review
// must never silently run on another role's model.
type sessionModelBindingError struct {
	Role      SessionRole
	Phase     SessionPhase
	Declared  string
	Effective string
	Returned  string
}

func (e *sessionModelBindingError) Error() string {
	if e.Returned != "" && !strings.EqualFold(e.Returned, e.Declared) {
		return fmt.Sprintf("session %s/%s is bound to model %q but the provider returned %q; model binding is not optional", e.Role, e.Phase, e.Declared, e.Returned)
	}
	return fmt.Sprintf("session %s/%s is bound to model %q but the client requests %q; model binding is not optional", e.Role, e.Phase, e.Declared, e.Effective)
}

// isProviderRefusalError reports a provider-side content-filter, safety or
// refusal error. Such a failure is terminal: the same prompt is not retried.
func isProviderRefusalError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	for _, marker := range []string{"content_filter", "content filter", "safety filter", "safety policy", "blocked by content", "refusal"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func hadModelBinding(err error) *sessionModelBindingError {
	var mbe *sessionModelBindingError
	if errors.As(err, &mbe) {
		return mbe
	}
	return nil
}

// validateSessionInput is the preflight gate: identity, role/phase pairing,
// model/reviewer configuration, and blind no-leak checks all run before any
// provider traffic.
func validateSessionInput(in SessionInput) error {
	if !validSessionRolePhase(in.Role, in.Phase) {
		return fmt.Errorf("invalid session role/phase %s/%s", in.Role, in.Phase)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return errors.New("session id is required")
	}
	if in.Client == nil {
		return errors.New("session requires a chat client")
	}
	if in.Role == SessionRoleReviewer {
		if in.Reviewer == nil {
			return errors.New("reviewer configuration is required before a reviewer session starts")
		}
		if err := in.Reviewer.Validate(); err != nil {
			return err
		}
		if err := in.Model.Validate(); err != nil {
			return fmt.Errorf("reviewer session model: %w", err)
		}
		if !strings.EqualFold(strings.TrimSpace(in.Model.RequestedModel), strings.TrimSpace(in.Reviewer.ReviewerModel)) ||
			!strings.EqualFold(strings.TrimSpace(in.Model.Family), strings.TrimSpace(in.Reviewer.ReviewerFamily)) {
			return fmt.Errorf("reviewer session model %q/%q does not match the configured reviewer %q/%q; no same-model fallback is permitted",
				in.Model.RequestedModel, in.Model.Family, in.Reviewer.ReviewerModel, in.Reviewer.ReviewerFamily)
		}
	}
	if in.Role == SessionRoleInvestigator && in.Reviewer != nil && !in.Reviewer.IsZero() {
		inv, _, err := in.Reviewer.Models()
		if err != nil {
			return err
		}
		if !in.Model.IsZero() &&
			(!strings.EqualFold(strings.TrimSpace(in.Model.RequestedModel), inv.RequestedModel) ||
				!strings.EqualFold(strings.TrimSpace(in.Model.Family), inv.Family)) {
			return fmt.Errorf("investigator session model %q/%q does not match the configured investigator %q/%q",
				in.Model.RequestedModel, in.Model.Family, inv.RequestedModel, inv.Family)
		}
	}
	// A declared model identity must be the model this client will actually
	// request. llm.Client exposes its effective role model; a mismatch is a
	// technical failure before any provider traffic, not a provenance note.
	if declared := strings.TrimSpace(in.Model.RequestedModel); declared != "" {
		if selector, ok := in.Client.(ChatModelSelector); ok {
			effective := strings.TrimSpace(selector.EffectiveModel(in.ModelRole))
			if !strings.EqualFold(effective, declared) {
				return &sessionModelBindingError{Role: in.Role, Phase: in.Phase, Declared: declared, Effective: effective}
			}
		}
	}
	if in.Phase == SessionPhaseBlindReview {
		if systemPrompt := strings.TrimSpace(in.SystemPrompt); systemPrompt != "" && systemPrompt != BlindReviewerSystemPrompt {
			return errors.New("blind reviewer rejects caller-supplied system prompt; the blind instruction surface is code-owned")
		}
		if in.PinnedCase == nil {
			return errors.New("blind reviewer requires a PinnedCase; caller-supplied messages are not a trusted blind surface")
		}
		if strings.TrimSpace(in.PinnedCase.DataMessage()) == "" {
			return errors.New("blind reviewer PinnedCase is empty; the case must be built from pinned finding/snapshot material")
		}
		if len(in.Messages) > 0 {
			return errors.New("blind reviewer rejects caller-supplied messages; the case content must come from PinnedCase")
		}
	}
	withheld := make(map[string]bool, len(in.WithheldContentHashes))
	for _, h := range in.WithheldContentHashes {
		if h != "" {
			withheld[h] = true
		}
	}
	if len(withheld) > 0 {
		if withheld[ContentHash(in.SystemPrompt)] {
			return errors.New("session system prompt matches withheld content; the blind phase cannot receive it")
		}
		for i, msg := range in.Messages {
			if withheld[ContentHash(msg.Content)] {
				return fmt.Errorf("session input message %d matches withheld content from another session", i)
			}
		}
	}
	return nil
}

// IsZero reports an unset declared model.
func (m SessionModel) IsZero() bool { return m.RequestedModel == "" && m.Family == "" }

// Run executes one bounded session. Identity, reviewer and blind-isolation
// checks fail before the first provider attempt.
func (r SessionRunner) Run(ctx context.Context, in SessionInput, decode FinalDecoder) (SessionRun, error) {
	st, err := r.newState(ctx, in, decode)
	if err != nil {
		return SessionRun{
			SessionID:  in.SessionID,
			Role:       in.Role,
			Phase:      in.Phase,
			ErrorClass: classifySessionPreflightError(err),
		}, err
	}
	defer st.cancel()
	if err := st.runInitial(); err != nil {
		return st.snapshot(), err
	}
	return st.snapshot(), nil
}

// sessionState is the mutable state of one SessionRunner execution. It is
// intentionally not shared between sessions; only the FindingBudget and the
// ObservationNamespace are finding-wide.
type sessionState struct {
	runner SessionRunner
	input  SessionInput
	decode FinalDecoder

	ctx    context.Context
	cancel context.CancelFunc

	reservation      SessionReservation
	maxExchanges     int
	initialExchanges int
	maxOutputTokens  int

	messages         []llm.ChatMessage
	defs             []llm.ToolDefinition
	pinnedCaseHash   string
	exchanges        []llm.ChatExchange
	nudged           bool
	protocolNudged   bool
	lastContent      string
	lastFinish       string
	lastParseErr     error
	normalization    []string
	accepted         bool
	finalized        bool
	outputOverBudget bool

	out SessionRun

	steps       int
	attempts    int
	toolCalls   int
	sourceBytes int64
}

func (r SessionRunner) newState(parent context.Context, in SessionInput, decode FinalDecoder) (*sessionState, error) {
	if parent == nil {
		parent = context.Background()
	}
	if decode == nil {
		return nil, errors.New("session requires a final decoder")
	}
	if err := validateSessionInput(in); err != nil {
		return nil, err
	}
	var defs []llm.ToolDefinition
	if in.Tools != nil {
		defs = in.Tools.Definitions()
	}
	pinnedCaseHash := ""
	if in.Phase == SessionPhaseBlindReview {
		in.SystemPrompt = BuildBlindAdversarySystemPrompt(defs)
		in.Messages = in.PinnedCase.Messages()
		pinnedCaseHash = in.PinnedCase.Hash()
	}
	if r.Observations == nil {
		r.Observations = NewObservationNamespace()
	}

	if in.Reservation != nil {
		explicit := *in.Reservation
		if explicit.Role != in.Role || explicit.Phase != in.Phase || explicit.SessionID != in.SessionID {
			return nil, fmt.Errorf("session reservation identity %s/%s/%s does not match input %s/%s/%s",
				explicit.Role, explicit.Phase, explicit.SessionID, in.Role, in.Phase, in.SessionID)
		}
	}
	reservation := SessionReservation{
		Role:            in.Role,
		Phase:           in.Phase,
		SessionID:       in.SessionID,
		MaxExchanges:    in.MaxExchanges,
		MaxToolCalls:    in.MaxToolCalls,
		MaxSourceBytes:  in.MaxSourceBytes,
		MaxOutputTokens: MaxSessionOutputTokens,
	}
	fromBudget := r.Budget != nil
	if fromBudget {
		br, err := r.Budget.Reserve(in.Role, in.Phase, in.SessionID)
		if err != nil {
			return nil, err
		}
		reservation = br
	}
	if in.Reservation != nil {
		if fromBudget {
			reservation = lowerSessionReservation(reservation, *in.Reservation)
		} else {
			reservation = minSessionReservation(reservation, *in.Reservation)
		}
	}
	if fromBudget {
		// Session-local limits and explicit reservations may only lower the
		// protected phase allocation; they can never reopen a zero reserve.
		if in.MaxExchanges > 0 && reservation.MaxExchanges > 0 && in.MaxExchanges < reservation.MaxExchanges {
			reservation.MaxExchanges = in.MaxExchanges
		}
		if in.MaxToolCalls > 0 && reservation.MaxToolCalls > 0 && in.MaxToolCalls < reservation.MaxToolCalls {
			reservation.MaxToolCalls = in.MaxToolCalls
		}
		if in.MaxSourceBytes > 0 && reservation.MaxSourceBytes > 0 && in.MaxSourceBytes < reservation.MaxSourceBytes {
			reservation.MaxSourceBytes = in.MaxSourceBytes
		}
	}
	if fromBudget && reservation.MaxExchanges <= 0 {
		return nil, &BudgetExhaustedError{Kind: BudgetExchange, Role: in.Role, Phase: in.Phase, Limit: 0, Used: 0, Session: in.SessionID}
	}
	if reservation.MaxExchanges <= 0 {
		reservation.MaxExchanges = MaxFindingExchanges
	}
	if reservation.MaxOutputTokens <= 0 {
		reservation.MaxOutputTokens = MaxSessionOutputTokens
	}
	// A caller-supplied reservation may lower a cap but never raise the
	// design rollout maximum, with or without a shared FindingBudget. A zero
	// cap coming from the finding budget is a protected zero reserve and is
	// preserved.
	if reservation.MaxExchanges > MaxFindingExchanges {
		reservation.MaxExchanges = MaxFindingExchanges
	}
	if reservation.MaxProviderAttempts <= 0 {
		if !fromBudget {
			reservation.MaxProviderAttempts = MaxFindingProviderAttempts
		}
	} else if reservation.MaxProviderAttempts > MaxFindingProviderAttempts {
		reservation.MaxProviderAttempts = MaxFindingProviderAttempts
	}
	if reservation.MaxToolCalls <= 0 {
		if !fromBudget {
			reservation.MaxToolCalls = MaxFindingToolCalls
		}
	} else if reservation.MaxToolCalls > MaxFindingToolCalls {
		reservation.MaxToolCalls = MaxFindingToolCalls
	}
	if reservation.MaxSourceBytes <= 0 {
		if !fromBudget {
			reservation.MaxSourceBytes = MaxFindingSourceBytes
		}
	} else if reservation.MaxSourceBytes > MaxFindingSourceBytes {
		reservation.MaxSourceBytes = MaxFindingSourceBytes
	}
	if reservation.MaxOutputTokens > MaxSessionOutputTokens {
		reservation.MaxOutputTokens = MaxSessionOutputTokens
	}

	timeout := in.Timeout
	if r.Budget != nil {
		remaining, err := r.Budget.remainingDeadline()
		if err != nil {
			return nil, err
		}
		if remaining > 0 && (timeout <= 0 || remaining < timeout) {
			timeout = remaining
		}
	}
	ctx := parent
	cancel := func() {}
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, timeout)
	}

	initialExchanges := in.InitialExchanges
	if initialExchanges <= 0 || initialExchanges > reservation.MaxExchanges {
		initialExchanges = reservation.MaxExchanges
	}

	st := &sessionState{
		runner:           r,
		input:            in,
		decode:           decode,
		ctx:              ctx,
		cancel:           cancel,
		reservation:      reservation,
		maxExchanges:     reservation.MaxExchanges,
		initialExchanges: initialExchanges,
		maxOutputTokens:  reservation.MaxOutputTokens,
		messages:         append([]llm.ChatMessage(nil), in.Messages...),
		pinnedCaseHash:   pinnedCaseHash,
	}
	if !st.input.DisableNudge && st.input.NudgeMessage == "" {
		st.input.NudgeMessage = sessionDefaultNudge
	}
	st.defs = defs
	st.out = SessionRun{
		SessionID:      in.SessionID,
		Role:           in.Role,
		Phase:          in.Phase,
		SystemPrompt:   in.SystemPrompt,
		PromptInput:    NewPromptInput(in.SystemPrompt, in.Messages, st.defs),
		PinnedCaseHash: pinnedCaseHash,
		Reservation:    reservation,
		Observations:   r.Observations.SessionView(in.SessionID),
	}
	st.out.PromptHash = st.out.PromptInput.PromptHash
	if in.PromptSink != nil {
		if err := in.PromptSink(st.out.PromptInput); err != nil {
			st.cancel()
			return nil, fmt.Errorf("persist prompt input before the first exchange: %w", err)
		}
	}
	if in.continuationCharge != nil {
		if err := st.chargeSource("", in.continuationCharge...); err != nil {
			st.cancel()
			return nil, err
		}
	} else if err := st.chargeSource(in.SystemPrompt, in.Messages...); err != nil {
		st.cancel()
		return nil, err
	}
	return st, nil
}

// lowerSessionReservation applies an explicit reservation to a protected
// budget allocation. Unlike minSessionReservation it treats every zero as a
// protected zero reserve, so a caller cannot reopen a phase share by passing a
// larger explicit value.
func lowerSessionReservation(base, lower SessionReservation) SessionReservation {
	out := base
	if lower.MaxExchanges > 0 && out.MaxExchanges > 0 && lower.MaxExchanges < out.MaxExchanges {
		out.MaxExchanges = lower.MaxExchanges
	}
	if lower.MaxProviderAttempts > 0 && out.MaxProviderAttempts > 0 && lower.MaxProviderAttempts < out.MaxProviderAttempts {
		out.MaxProviderAttempts = lower.MaxProviderAttempts
	}
	if lower.MaxToolCalls > 0 && out.MaxToolCalls > 0 && lower.MaxToolCalls < out.MaxToolCalls {
		out.MaxToolCalls = lower.MaxToolCalls
	}
	if lower.MaxSourceBytes > 0 && out.MaxSourceBytes > 0 && lower.MaxSourceBytes < out.MaxSourceBytes {
		out.MaxSourceBytes = lower.MaxSourceBytes
	}
	if lower.MaxOutputTokens > 0 && out.MaxOutputTokens > 0 && lower.MaxOutputTokens < out.MaxOutputTokens {
		out.MaxOutputTokens = lower.MaxOutputTokens
	}
	return out
}

func minSessionReservation(a, b SessionReservation) SessionReservation {
	out := a
	if b.MaxExchanges > 0 && (out.MaxExchanges <= 0 || b.MaxExchanges < out.MaxExchanges) {
		out.MaxExchanges = b.MaxExchanges
	}
	if b.MaxProviderAttempts > 0 && (out.MaxProviderAttempts <= 0 || b.MaxProviderAttempts < out.MaxProviderAttempts) {
		out.MaxProviderAttempts = b.MaxProviderAttempts
	}
	if b.MaxToolCalls > 0 && (out.MaxToolCalls <= 0 || b.MaxToolCalls < out.MaxToolCalls) {
		out.MaxToolCalls = b.MaxToolCalls
	}
	if b.MaxSourceBytes > 0 && (out.MaxSourceBytes <= 0 || b.MaxSourceBytes < out.MaxSourceBytes) {
		out.MaxSourceBytes = b.MaxSourceBytes
	}
	if b.MaxOutputTokens > 0 && (out.MaxOutputTokens <= 0 || b.MaxOutputTokens < out.MaxOutputTokens) {
		out.MaxOutputTokens = b.MaxOutputTokens
	}
	return out
}

func (s *sessionState) chargeSource(system string, msgs ...llm.ChatMessage) error {
	var total int64
	parts := make([]string, 0, len(msgs)+1)
	parts = append(parts, system)
	for _, m := range msgs {
		parts = append(parts, m.Content)
	}
	for _, p := range parts {
		total += int64(len(p))
	}
	if s.reservation.MaxSourceBytes > 0 && s.sourceBytes+total > s.reservation.MaxSourceBytes {
		return &BudgetExhaustedError{Kind: BudgetSourceBytes, Role: s.input.Role, Phase: s.input.Phase, Limit: s.reservation.MaxSourceBytes, Used: s.sourceBytes, Session: s.input.SessionID}
	}
	if s.runner.Budget != nil {
		if err := s.runner.Budget.chargeSourceBytes(s.input.Role, s.input.Phase, s.input.SessionID, total); err != nil {
			return err
		}
	}
	s.sourceBytes += total
	return nil
}

func (s *sessionState) acquireExchange() error {
	if s.steps >= s.maxExchanges {
		return &BudgetExhaustedError{Kind: BudgetExchange, Role: s.input.Role, Phase: s.input.Phase, Limit: int64(s.maxExchanges), Used: int64(s.steps), Session: s.input.SessionID}
	}
	if s.runner.Budget != nil {
		if err := s.runner.Budget.acquireExchange(s.input.Role, s.input.Phase, s.input.SessionID); err != nil {
			return err
		}
	}
	s.steps++
	return nil
}

func (s *sessionState) acquireAttempt() error {
	if s.reservation.MaxProviderAttempts > 0 && s.attempts >= s.reservation.MaxProviderAttempts {
		return &BudgetExhaustedError{Kind: BudgetProviderAttempt, Role: s.input.Role, Phase: s.input.Phase, Limit: int64(s.reservation.MaxProviderAttempts), Used: int64(s.attempts), Session: s.input.SessionID}
	}
	if s.runner.Budget != nil {
		if err := s.runner.Budget.acquireProviderAttempt(s.input.Role, s.input.Phase, s.input.SessionID); err != nil {
			return err
		}
	}
	s.attempts++
	return nil
}

func (s *sessionState) acquireToolCall() error {
	if s.reservation.MaxToolCalls > 0 && s.toolCalls >= s.reservation.MaxToolCalls {
		return &BudgetExhaustedError{Kind: BudgetToolCall, Role: s.input.Role, Phase: s.input.Phase, Limit: int64(s.reservation.MaxToolCalls), Used: int64(s.toolCalls), Session: s.input.SessionID}
	}
	if s.runner.Budget != nil {
		if err := s.runner.Budget.acquireToolCall(s.input.Role, s.input.Phase, s.input.SessionID); err != nil {
			return err
		}
	}
	s.toolCalls++
	return nil
}

func (s *sessionState) recordExchange(ex llm.ChatExchange, err error) {
	if err != nil && ex.Error == "" {
		ex.Error = err.Error()
	}
	// Provider errors may echo request material; provenance is persisted and
	// must never carry credentials or authorization material.
	ex.Error = llm.RedactSecrets(ex.Error)
	s.exchanges = append(s.exchanges, ex)
	if ex.HasUsage && ex.Usage != nil && ex.Usage.CompletionTokens != nil &&
		s.maxOutputTokens > 0 && *ex.Usage.CompletionTokens > int64(s.maxOutputTokens) {
		s.outputOverBudget = true
	}
}

// validateExchange rejects provider metadata that contradicts the validated
// model assignment. It runs before the retry policy, so a mismatched model can
// never be retried into an accepted review.
func (s *sessionState) validateExchange(ex llm.ChatExchange, err error) error {
	if err != nil && isProviderRefusalError(err) {
		// A provider content-filter/safety refusal is terminal: resending the
		// same prompt cannot heal it, and every retry would only spend another
		// provider attempt.
		return err
	}
	declared := strings.TrimSpace(s.input.Model.RequestedModel)
	if declared == "" {
		return nil
	}
	if actual := strings.TrimSpace(ex.RequestedModel); actual != "" && !strings.EqualFold(actual, declared) {
		return &sessionModelBindingError{Role: s.input.Role, Phase: s.input.Phase, Declared: declared, Effective: actual}
	}
	if returned := strings.TrimSpace(ex.ReturnedModel); returned != "" && !strings.EqualFold(returned, declared) {
		// A provider-returned model that is exactly the other configured role's
		// model is a cross-role binding failure, not a harmless provider alias.
		if other := s.crossRoleModel(); other != "" && strings.EqualFold(returned, other) {
			return &sessionModelBindingError{
				Role:      s.input.Role,
				Phase:     s.input.Phase,
				Declared:  declared,
				Effective: strings.TrimSpace(ex.RequestedModel),
				Returned:  returned,
			}
		}
	}
	return nil
}

// crossRoleModel returns the other configured role's model, if any. It is
// used only to reject provider metadata that names the wrong role's model;
// ordinary provider aliases for the configured model remain acceptable.
func (s *sessionState) crossRoleModel() string {
	if s.input.Reviewer == nil || s.input.Reviewer.IsZero() {
		return ""
	}
	switch s.input.Role {
	case SessionRoleReviewer:
		return strings.TrimSpace(s.input.Reviewer.InvestigatorModel)
	case SessionRoleInvestigator:
		return strings.TrimSpace(s.input.Reviewer.ReviewerModel)
	}
	return ""
}

func (s *sessionState) chat(label string, defs []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	if err := s.acquireExchange(); err != nil {
		return llm.ChatMessage{}, "", s.classErr(budgetErrorClass(err), fmt.Errorf("agenttriage: step budget exceeded: %w", err))
	}
	role := s.input.ModelRole
	hooks := ChatAttemptHooks{
		BeforeAttempt:   func() error { return s.acquireAttempt() },
		AfterAttempt:    s.recordExchange,
		ValidateAttempt: s.validateExchange,
	}
	msg, finish, err := chatWithTransientRetryHooks(s.ctx, s.runner.Sleep, s.input.Client, role, s.input.SystemPrompt, s.messages, defs, s.maxOutputTokens, hooks)
	if err != nil {
		if mbe := hadModelBinding(err); mbe != nil {
			return llm.ChatMessage{}, "", s.classErr(ErrClassModelBinding, fmt.Errorf("agenttriage: %w", err))
		}
		if ctxErr := s.ctx.Err(); ctxErr != nil {
			return llm.ChatMessage{}, "", s.classErr(classifyRunErr(ctxErr), fmt.Errorf("agenttriage: technical termination: %w", ctxErr))
		}
		if be := hadBudgetDenial(err); be != nil {
			switch be.Kind {
			case BudgetProviderAttempt:
				return llm.ChatMessage{}, "", s.classErr(ErrClassAttemptBudget, fmt.Errorf("agenttriage: provider attempt budget exceeded: %w", err))
			case BudgetExchange:
				return llm.ChatMessage{}, "", s.classErr(ErrClassStepBudget, fmt.Errorf("agenttriage: step budget exceeded: %w", err))
			}
			return llm.ChatMessage{}, "", s.classErr(budgetErrorClass(err), err)
		}
		if isProviderRefusalError(err) {
			return llm.ChatMessage{}, "", s.classErr(ErrClassProvider, fmt.Errorf("agenttriage: provider refusal (%s): %w", label, err))
		}
		return llm.ChatMessage{}, "", s.classErr(ErrClassProvider, fmt.Errorf("agenttriage: %s: %w", label, err))
	}
	if s.outputOverBudget {
		return llm.ChatMessage{}, "", s.classErr(ErrClassOutputBudget, fmt.Errorf("agenttriage: provider returned more than %d completion tokens", s.maxOutputTokens))
	}
	return msg, finish, nil
}

func (s *sessionState) accept(value any) {
	s.accepted = true
	s.out.Final = value
	s.out.FinalContent = s.lastContent
	s.out.FinalHash = ContentHash(s.lastContent)
}

// decodeFinal applies the phase decoder, the code-owned terminal-value
// normalizer and then the caller's final validator. A validator error is a
// decode failure: the bounded repair and finalization sequence receives the
// concrete rejection and the session never accepts the invalid value.
func (s *sessionState) decodeFinal(content string) (any, error) {
	value, err := s.decode(content)
	if err != nil {
		return nil, err
	}
	if s.input.NormalizeFinal != nil {
		normalized, diagnostics := s.input.NormalizeFinal(value)
		if normalized != nil {
			value = normalized
		}
		s.normalization = append([]string(nil), diagnostics...)
	}
	if s.input.ValidateFinal != nil {
		if err := s.input.ValidateFinal(value); err != nil {
			return nil, err
		}
	}
	return value, nil
}

// terminalDecodeClass recognizes a decode/validation error that must stop the
// session instead of consuming a repair turn. Authority-field injection,
// corrupted evidence and archive/observation ownership failures implement
// TerminalClass; malformed or invalid model citations do not.
func terminalDecodeClass(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	var terminal interface{ TerminalClass() string }
	if errors.As(err, &terminal) {
		if class := strings.TrimSpace(terminal.TerminalClass()); class != "" {
			return class, true
		}
	}
	return "", false
}

// terminalDecodeFailure converts a terminal admission rejection into the
// session's stable error class. It is called before any repair/finalization
// turn is reserved.
func (s *sessionState) terminalDecodeFailure(err error) error {
	class, ok := terminalDecodeClass(err)
	if !ok {
		return nil
	}
	return s.classErr(class, fmt.Errorf("agenttriage: terminal admission failure: %w", err))
}

func (s *sessionState) runInitial() error {
	for step := 0; step < s.initialExchanges; step++ {
		if err := s.ctx.Err(); err != nil {
			return s.classErr(classifyRunErr(err), fmt.Errorf("agenttriage: technical termination: %w", err))
		}
		msg, finish, err := s.chat("chat", s.defs)
		if err != nil {
			return err
		}
		s.messages = append(s.messages, msg)
		s.lastContent, s.lastFinish = msg.Content, finish
		if llm.IsRefusal("", finish) {
			return s.providerRefusal("chat", msg.Content, finish)
		}
		if len(msg.ToolCalls) > 0 {
			if err := s.execToolCalls(msg); err != nil {
				return err
			}
			if !s.input.DisableNudge && !s.nudged && s.input.NudgeMessage != "" {
				if remaining := s.initialExchanges - (step + 1); remaining > 0 && remaining <= budgetNudgeSteps {
					s.messages = append(s.messages, llm.ChatMessage{Role: "user", Content: s.input.NudgeMessage})
					s.nudged = true
				}
			}
			continue
		}
		value, parseErr := s.decodeFinal(msg.Content)
		if parseErr == nil {
			s.accept(value)
			return nil
		}
		if terminal := s.terminalDecodeFailure(parseErr); terminal != nil {
			return terminal
		}
		s.lastParseErr = parseErr
		if llm.IsRefusal(msg.Content, finish) {
			return s.providerRefusal("chat", msg.Content, finish)
		}
		break
	}
	if !s.accepted {
		// Last-chance salvage: the final assistant message may have carried
		// the terminal value alongside tool calls, so its content was never
		// decoded inside the loop.
		if strings.TrimSpace(s.lastContent) != "" {
			value, err := s.decodeFinal(s.lastContent)
			if err == nil {
				s.accept(value)
				return nil
			}
			if terminal := s.terminalDecodeFailure(err); terminal != nil {
				return terminal
			}
		}
	}
	if !s.accepted {
		if err := s.salvageTurn(); err != nil {
			return err
		}
	}
	if !s.accepted {
		if s.steps >= s.maxExchanges {
			be := &BudgetExhaustedError{Kind: BudgetExchange, Role: s.input.Role, Phase: s.input.Phase, Limit: int64(s.maxExchanges), Used: int64(s.steps), Session: s.input.SessionID}
			if s.lastParseErr != nil {
				return s.classErr(ErrClassStepBudget, fmt.Errorf("agenttriage: step budget exceeded (%d): %s (last decode error: %v): %w", s.initialExchanges, llm.DescribeBadOutput(s.lastContent, s.lastFinish), s.lastParseErr, be))
			}
			return s.classErr(ErrClassStepBudget, fmt.Errorf("agenttriage: step budget exceeded (%d): %s: %w", s.initialExchanges, llm.DescribeBadOutput(s.lastContent, s.lastFinish), be))
		}
		if s.lastParseErr != nil {
			return s.classErr(ErrClassStepBudget, fmt.Errorf("agenttriage: step budget exceeded (%d): %s (last decode error: %v)", s.initialExchanges, llm.DescribeBadOutput(s.lastContent, s.lastFinish), s.lastParseErr))
		}
		return s.classErr(ErrClassStepBudget, fmt.Errorf("agenttriage: step budget exceeded (%d): %s", s.initialExchanges, llm.DescribeBadOutput(s.lastContent, s.lastFinish)))
	}
	return nil
}

// salvageTurn is the complete bounded recovery sequence after an invalid
// assessment: at most sessionMaxDecodeRepairs no-tools repair turns followed
// by exactly one no-tools finalization turn. A truncated response gets at
// most one compact repair; an identical invalid response is not resent. The
// sequence never loops on provider refusals or on the same failure.
func (s *sessionState) salvageTurn() error {
	invalid := ""
	if s.lastParseErr != nil {
		invalid = s.lastContent
	}
	lastInvalid := ""
	compactRepairUsed := false
	for repaired := 0; repaired < sessionMaxDecodeRepairs && s.lastParseErr != nil && s.steps < s.maxExchanges; repaired++ {
		truncated := s.lastFinish == "length" || looksTruncatedJSON(invalid)
		if truncated {
			if compactRepairUsed {
				break
			}
			compactRepairUsed = true
		}
		if invalid != "" && invalid == lastInvalid {
			break
		}
		lastInvalid = invalid
		s.messages = append(s.messages, llm.ChatMessage{Role: "user", Content: s.repairMessage(s.lastParseErr, s.lastFinish, invalid)})
		msg, finish, err := s.chat("repair chat", nil)
		if err != nil {
			return err
		}
		s.messages = append(s.messages, msg)
		s.lastContent, s.lastFinish = msg.Content, finish
		if llm.IsRefusal("", finish) {
			return s.providerRefusal("repair chat", msg.Content, finish)
		}
		if len(msg.ToolCalls) > 0 {
			s.lastParseErr = errors.New("repair response requested tool calls; the repair turn has no tools")
			invalid = msg.Content
			continue
		}
		value, err := s.decodeFinal(msg.Content)
		if err == nil {
			s.accept(value)
			return nil
		}
		if terminal := s.terminalDecodeFailure(err); terminal != nil {
			return terminal
		}
		s.lastParseErr = err
		invalid = msg.Content
		if llm.IsRefusal(msg.Content, finish) {
			return s.providerRefusal("repair chat", msg.Content, finish)
		}
	}
	if s.input.DisableFinalization || s.steps >= s.maxExchanges {
		return nil
	}
	s.messages = append(s.messages, llm.ChatMessage{Role: "user", Content: s.finalizationMessage()})
	msg, finish, err := s.chat("finalization chat", nil)
	if err != nil {
		return err
	}
	s.messages = append(s.messages, msg)
	s.lastContent, s.lastFinish = msg.Content, finish
	if llm.IsRefusal("", finish) {
		return s.providerRefusal("finalization chat", msg.Content, finish)
	}
	if len(msg.ToolCalls) > 0 {
		s.lastParseErr = errors.New("finalization response requested tool calls; the finalization turn has no tools")
		return nil
	}
	value, parseErr := s.decodeFinal(msg.Content)
	if parseErr != nil {
		if terminal := s.terminalDecodeFailure(parseErr); terminal != nil {
			return terminal
		}
		if llm.IsRefusal(msg.Content, finish) {
			return s.providerRefusal("finalization chat", msg.Content, finish)
		}
		s.lastParseErr = parseErr
		return nil
	}
	s.finalized = true
	s.out.Finalized = true
	s.accept(value)
	return nil
}

// providerRefusal classifies a provider-side refusal as a provider technical
// failure. It is terminal: no repair or finalization retry is attempted.
func (s *sessionState) providerRefusal(label, content, finish string) error {
	return s.classErr(ErrClassProvider, fmt.Errorf("agenttriage: provider refusal (%s): %s", label, llm.DescribeBadOutput(content, finish)))
}

// feedbackTurn runs one bounded fact/falsifier feedback repair turn: at most
// factFeedbackMaxToolRounds tool rounds plus exactly one shape repair per
// turn. It consumes the same finding budget as every other exchange and
// never starts a second review sequence.
func (s *sessionState) feedbackTurn(label string) (bool, string, error) {
	for round := 0; round <= factFeedbackMaxToolRounds; round++ {
		msg, finish, err := s.chat(label+" chat", s.defs)
		if err != nil {
			return false, s.out.ErrorClass, err
		}
		s.messages = append(s.messages, msg)
		s.lastContent, s.lastFinish = msg.Content, finish
		if llm.IsRefusal("", finish) {
			err := s.providerRefusal(label+" chat", msg.Content, finish)
			return false, ErrClassProvider, err
		}
		if len(msg.ToolCalls) > 0 {
			if err := s.execToolCalls(msg); err != nil {
				return false, s.out.ErrorClass, err
			}
			continue
		}
		value, parseErr := s.decodeFinal(msg.Content)
		if parseErr == nil {
			s.accept(value)
			return true, "", nil
		}
		if terminal := s.terminalDecodeFailure(parseErr); terminal != nil {
			return false, s.out.ErrorClass, terminal
		}
		if llm.IsRefusal(msg.Content, finish) {
			err := s.providerRefusal(label+" chat", msg.Content, finish)
			return false, ErrClassProvider, err
		}
		s.messages = append(s.messages, llm.ChatMessage{Role: "user", Content: s.repairMessage(parseErr, finish, msg.Content)})
		msg, finish, err = s.chat(label+" repair chat", s.defs)
		if err != nil {
			return false, s.out.ErrorClass, err
		}
		s.messages = append(s.messages, msg)
		s.lastContent, s.lastFinish = msg.Content, finish
		if llm.IsRefusal("", finish) {
			err := s.providerRefusal(label+" repair chat", msg.Content, finish)
			return false, ErrClassProvider, err
		}
		value, parseErr = s.decodeFinal(msg.Content)
		if parseErr == nil {
			s.accept(value)
			return true, "", nil
		}
		if terminal := s.terminalDecodeFailure(parseErr); terminal != nil {
			return false, s.out.ErrorClass, terminal
		}
		s.lastParseErr = parseErr
		break
	}
	return false, "", nil
}

func (s *sessionState) repairMessage(parseErr error, finish, content string) string {
	truncated := finish == "length" || looksTruncatedJSON(content)
	var message string
	if s.input.RepairMessage != nil {
		message = s.input.RepairMessage(parseErr, finish, truncated)
	} else {
		message = fmt.Sprintf(sessionDefaultRepair, parseErr)
	}
	if s.input.FinalSchemaName == AssessmentV4SchemaVersion {
		message = strings.TrimSpace(message)
		if message != "" {
			message += "\n\n"
		}
		message += assessmentV4RepairGuidance(parseErr, content, truncated, s.observationIDs(), sessionRepairRole(s.input.Role, s.input.Phase))
	}
	return message
}

// observationIDs returns the session-local observation ids a repair turn may
// cite. They are listed by id only; the model must still declare an evidence
// entry with the matching obs:/det: locator.
func (s *sessionState) observationIDs() []string {
	if s.runner.Observations == nil {
		return nil
	}
	observations := s.runner.Observations.SessionObservations(s.input.SessionID)
	ids := make([]string, 0, len(observations))
	for _, observation := range observations {
		if observation.ID != "" {
			ids = append(ids, observation.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func (s *sessionState) finalizationMessage() string {
	message := s.input.FinalizationMessage
	if message == "" {
		message = sessionDefaultFinalization
	}
	if s.input.FinalSchemaName == AssessmentV4SchemaVersion {
		message = strings.TrimSpace(message) + "\n\n" + assessmentV4FinalizationGuidance()
	}
	return message
}

func (s *sessionState) execToolCalls(msg llm.ChatMessage) error {
	violation := false
	for _, call := range msg.ToolCalls {
		if s.input.FinalSchemaName != "" && call.Function.Name == s.input.FinalSchemaName {
			if s.protocolNudged || violation {
				s.out.ErrorClass = ErrClassProtocol
				return fmt.Errorf("agenttriage: repeated %s tool call after protocol feedback", s.input.FinalSchemaName)
			}
			violation = true
			s.messages = append(s.messages, llm.ChatMessage{Role: "tool", ToolCallID: call.ID, Content: s.protocolFeedback()})
			continue
		}
		if err := s.acquireToolCall(); err != nil {
			if be := hadBudgetDenial(err); be != nil {
				return s.classErr(budgetErrorClass(err), fmt.Errorf("agenttriage: tool budget exceeded: %w", err))
			}
			return s.classErr(ErrClassInternal, err)
		}
		if s.input.Tools == nil {
			return s.classErr(ErrClassInternal, errors.New("agenttriage: tool requested without executor"))
		}
		obs := s.input.Tools.Call(s.ctx, call.Function.Name, json.RawMessage(call.Function.Arguments))
		if s.runner.Observations != nil {
			key := s.runner.Observations.Record(s.input.SessionID, obs)
			if key.ObservationID != "" {
				s.out.ObservationKeys = append(s.out.ObservationKeys, key)
			}
		}
		data := toolObservationMessage(obs)
		if err := s.chargeSource("", llm.ChatMessage{Role: "tool", Content: data}); err != nil {
			return s.classErr(budgetErrorClass(err), fmt.Errorf("agenttriage: source budget exceeded: %w", err))
		}
		s.messages = append(s.messages, llm.ChatMessage{Role: "tool", ToolCallID: call.ID, Content: data})
	}
	if violation {
		s.protocolNudged = true
	}
	return nil
}

// observationContextView is the transcript projection of a tool response.
// Metadata and provenance stay intact; only the payload can be replaced by a
// bounded preview.
type observationContextView struct {
	ID          string          `json:"id"`
	Tool        string          `json:"tool"`
	Status      string          `json:"status"`
	Scope       string          `json:"scope,omitempty"`
	Coverage    string          `json:"coverage,omitempty"`
	DataSHA256  string          `json:"data_sha256,omitempty"`
	Limitations []string        `json:"limitations,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
}

// toolObservationMessage bounds one tool response in the model context. The
// full payload was recorded in the observation archive before this call, so
// compaction cannot lose evidence; it only stops one large read/list result
// from consuming the remaining context and output budget.
func toolObservationMessage(obs ToolObservation) string {
	raw, err := json.Marshal(obs)
	if err == nil && len(raw) <= maxToolContextBytes {
		return string(raw)
	}
	view := observationContextView{
		ID:          obs.ID,
		Tool:        obs.Tool,
		Status:      obs.Status,
		Scope:       obs.Scope,
		Coverage:    obs.Coverage,
		DataSHA256:  obs.DataSHA256,
		Limitations: append([]string(nil), obs.Limitations...),
	}
	view.Limitations = append(view.Limitations, "tool output truncated in the model context by size cap; the complete payload is in the run observation archive")
	envelope, _ := json.Marshal(struct {
		Truncated bool   `json:"truncated"`
		Bytes     int    `json:"bytes"`
		Head      string `json:"head"`
		Note      string `json:"note"`
	}{
		Truncated: true,
		Bytes:     len(obs.Data),
		Head:      boundedHead(string(obs.Data), toolContextHeadChars),
		Note:      "re-query a narrower path, line range, prefix or limit; do not treat this preview as the complete result or as evidence of absence",
	})
	view.Data = envelope
	compact, err := json.Marshal(view)
	if err == nil && len(compact) <= maxToolContextBytes {
		return string(compact)
	}
	// Pathological escaping can still exceed the cap; retain provenance and
	// the size/shape signal, never a partial payload.
	view.Limitations = nil
	view.Data, _ = json.Marshal(struct {
		Truncated bool   `json:"truncated"`
		Bytes     int    `json:"bytes"`
		Note      string `json:"note"`
	}{
		Truncated: true,
		Bytes:     len(obs.Data),
		Note:      "tool output omitted from the model context by size cap; the complete payload is in the run observation archive; re-query a narrower scope",
	})
	compact, err = json.Marshal(view)
	if err != nil {
		return `{"status":"ERROR","limitations":["tool observation could not be serialized for the model context"]}`
	}
	return string(compact)
}

// boundedHead returns at most max runes of s on a valid UTF-8 boundary.
func boundedHead(s string, max int) string {
	if max <= 0 {
		return ""
	}
	end := 0
	for range max {
		if end >= len(s) {
			break
		}
		_, size := utf8.DecodeRuneInString(s[end:])
		end += size
	}
	return s[:end]
}

func (s *sessionState) protocolFeedback() string {
	schema := s.input.FinalSchemaName
	return schema + " is a message format, not a tool. This tool call was not executed. Respond with the " + schema + " JSON object as message content."
}

func (s *sessionState) classErr(class string, err error) error {
	if class != "" {
		s.out.ErrorClass = class
	}
	return err
}

func (s *sessionState) snapshot() SessionRun {
	s.out.Messages = append([]llm.ChatMessage(nil), s.messages...)
	s.out.PromptHash = s.out.PromptInput.PromptHash
	if s.lastContent != "" {
		s.out.ResponseHash = ContentHash(s.lastContent)
	}
	if len(s.messages) > 0 {
		b, _ := json.Marshal(s.messages)
		s.out.TranscriptHash = hashBytes(b)
	}
	s.out.Steps = s.steps
	s.out.ProviderAttempts = s.attempts
	s.out.ToolCalls = s.toolCalls
	s.out.SourceBytes = s.sourceBytes
	s.out.Finalized = s.finalized
	s.out.NormalizationDiagnostics = append([]string(nil), s.normalization...)
	s.out.Provenance = s.provenance()
	s.out.Observations = s.runner.Observations.SessionView(s.input.SessionID)
	return s.out
}

func (s *sessionState) provenance() SessionProvenance {
	p := SessionProvenance{
		SessionID:      s.input.SessionID,
		Role:           s.input.Role,
		Phase:          s.input.Phase,
		RequestedModel: s.input.Model.RequestedModel,
		DeclaredFamily: s.input.Model.Family,
		PinnedCaseHash: s.pinnedCaseHash,
		Attempts:       s.attempts,
		Exchanges:      append([]llm.ChatExchange(nil), s.exchanges...),
	}
	requested := map[string]bool{}
	returned := map[string]bool{}
	fingerprints := map[string]bool{}
	allUsage := len(s.exchanges) > 0
	var promptTokens, completionTokens, totalTokens int64
	var promptKnown, completionKnown, totalKnown = true, true, true
	for _, ex := range s.exchanges {
		if ex.RequestedModel != "" && !requested[ex.RequestedModel] {
			requested[ex.RequestedModel] = true
			p.RequestedModels = append(p.RequestedModels, ex.RequestedModel)
		}
		if ex.ReturnedModel != "" {
			p.ReturnedModel = ex.ReturnedModel
			if !returned[ex.ReturnedModel] {
				returned[ex.ReturnedModel] = true
				p.ReturnedModels = append(p.ReturnedModels, ex.ReturnedModel)
			}
		}
		if ex.ProviderFingerprint != "" && !fingerprints[ex.ProviderFingerprint] {
			fingerprints[ex.ProviderFingerprint] = true
			p.ProviderFingerprints = append(p.ProviderFingerprints, ex.ProviderFingerprint)
		}
		if !ex.HasUsage || ex.Usage == nil {
			allUsage = false
			continue
		}
		if ex.Usage.PromptTokens == nil {
			promptKnown = false
		} else {
			promptTokens += *ex.Usage.PromptTokens
		}
		if ex.Usage.CompletionTokens == nil {
			completionKnown = false
		} else {
			completionTokens += *ex.Usage.CompletionTokens
		}
		if ex.Usage.TotalTokens == nil {
			totalKnown = false
		} else {
			totalTokens += *ex.Usage.TotalTokens
		}
	}
	if p.RequestedModel == "" && len(p.RequestedModels) > 0 {
		p.RequestedModel = p.RequestedModels[0]
	}
	p.UsageAvailable = allUsage
	if allUsage {
		if promptKnown {
			p.PromptTokens = &promptTokens
		}
		if completionKnown {
			p.CompletionTokens = &completionTokens
		}
		if totalKnown {
			p.TotalTokens = &totalTokens
		}
	}
	return p
}

// agentRun projects a session state onto the legacy investigator AgentRun.
// It exists only so existing fact-gate/falsifier orchestration can consume the
// shared engine without duplicating its transport, budget or transcript
// handling.
func (s *sessionState) agentRun(prologue []llm.ChatMessage) AgentRun {
	out := AgentRun{
		RawMessages:  append(append([]llm.ChatMessage(nil), prologue...), s.messages...),
		PromptInput:  s.out.PromptInput,
		PromptHash:   s.out.PromptInput.PromptHash,
		ResponseHash: "",
		Steps:        s.steps,
		ToolCalls:    s.toolCalls,
		DetTools:     HasDeterministicTools(s.input.Tools),
		Finalized:    s.finalized,
		ErrorClass:   s.out.ErrorClass,
		Observations: s.toolObservations(),
	}
	if s.lastContent != "" {
		out.ResponseHash = ContentHash(s.lastContent)
	}
	if a, ok := s.out.Final.(Assessment); ok {
		out.Assessment = a
	}
	return out
}

func (s *sessionState) toolObservations() []RecordedObservation {
	if store, ok := s.input.Tools.(ObservationStore); ok {
		return store.Observations()
	}
	if s.runner.Observations != nil {
		return s.runner.Observations.SessionObservations(s.input.SessionID)
	}
	return nil
}
