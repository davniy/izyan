package triage

// This file owns the live two-pass orchestration for one independently pinned
// rooted case. It is the seam the agent runner's provisioned provider calls:
// it derives pins, performs pass one, verifies the complete build, derives the
// census request, performs pass two, and returns only the qualifier-owned
// admission. A typed stop preserves legacy evidence and yields no admission.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedCensusLiveInput is the complete live provisioning surface. The caller
// owns the worker clients, trust policy and finding budget; nothing here is
// derived from a model response.
type RootedCensusLiveInput struct {
	Case         RootedCaseInput
	BuildClient  evidencetools.RootedMeasurementClient
	CensusClient evidencetools.RootedCensusMeasurementClient
	Policy       rootedproof.TrustPolicy
	Budget       *FindingBudget
	Options      rootedproof.CensusRuleOptions
	// MaxCensusBytes optionally tightens the returned census allowance. Zero
	// uses the effective ceiling.
	MaxCensusBytes int64
	// LiveCensusBytes opts into the private live census answer path. Zero
	// keeps the portable 1 MiB ceiling and never silently falls back to the
	// live path. A nonzero value must be greater than the portable ceiling and
	// no greater than rootedproof.RootedCensusLiveBytes. The live result is
	// non-replayable and cannot be published.
	LiveCensusBytes int64
}

// RootedCensusLiveResult carries the derived admission and the typed stop.
// Stop is non-empty when pass one or pass two did not produce a blocker; the
// legacy acquisition remains independently valid.
type RootedCensusLiveResult struct {
	Admission  *RootedCensusAdmission
	Projection RootedCensusProjection
	Stop       string
}

// AcquireRootedCensusAdmission performs one live two-pass rooted acquisition.
// Integrity failures are errors; typed capability, budget, size and open
// outcomes are stops with no admission.
func AcquireRootedCensusAdmission(ctx context.Context, in RootedCensusLiveInput) (RootedCensusLiveResult, error) {
	var out RootedCensusLiveResult
	if ctx == nil {
		ctx = context.Background()
	}
	ceiling, err := rootedCensusLiveCeiling(in.LiveCensusBytes)
	if err != nil {
		return out, err
	}
	pins, err := PrepareRootedCasePins(in.Case)
	if err != nil {
		return out, err
	}
	if in.CensusClient == nil {
		out.Stop = string(RootedAcquisitionUnavailable)
		return out, nil
	}
	if in.Budget == nil {
		in.Budget = NewFindingBudget()
	}
	sessionID := pins.Request.Observation.SessionID
	reservation, reserveErr := in.Budget.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if reserveErr != nil {
		out.Stop = string(RootedAcquisitionBudgetExhausted)
		return out, nil
	}
	defer in.Budget.ReleaseAcquisitionReservation(reservation)
	record, archive, err := acquireRootedBuild(ctx, in.BuildClient, pins, in.Policy, in.Budget, &reservation)
	if err != nil {
		return out, err
	}
	if record.StopReason != RootedAcquisitionQualified || record.Selection == nil {
		out.Stop = string(record.StopReason)
		return out, nil
	}
	envelope, ok := archive.Payloads[record.Selection.EnvelopeDigest]
	if !ok {
		return out, errors.New("rooted census live: pass-one archive payload is absent")
	}
	verified, err := rootedproof.VerifyBuildAttestation(pins.Request, in.Policy, envelope)
	if err != nil {
		return out, err
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		out.Stop = string(RootedAcquisitionTypedGap)
		return out, nil
	}
	request, err := PrepareRootedCensusRequest(pins, verified)
	if err != nil {
		return out, err
	}
	allowance := in.MaxCensusBytes
	if allowance <= 0 || allowance > ceiling {
		allowance = ceiling
	}
	live := allowance > rootedproof.MaxCensusWireBytes
	passTwoCtx, cancelPassTwo := context.WithDeadline(ctx, reservation.Deadline)
	defer cancelPassTwo()
	passTwoDeadline, hasPassTwoDeadline := passTwoCtx.Deadline()
	if !hasPassTwoDeadline || passTwoCtx.Err() != nil || !passTwoDeadline.After(time.Now()) {
		out.Stop = string(RootedAcquisitionInterrupted)
		return out, nil
	}
	// The request is a bounded artifact in both modes. Canonicalize it once
	// and prove it fits the shared reservation before any dispatch; the bytes
	// are charged only at the final commit, so a refused pass two leaves no
	// pass-two byte debit.
	canonicalRequest, err := rootedproof.EncodeCensusCanonical(request)
	if err != nil {
		return out, fmt.Errorf("rooted census live: request encoding: %w", err)
	}
	requestBytes := int64(len(canonicalRequest))
	remaining, ok := in.Budget.acquisitionRemainingSourceBytes(reservation)
	if !ok {
		return out, errors.New("rooted census live: shared acquisition reservation is not active")
	}
	if live {
		if remaining < requestBytes {
			out.Stop = string(RootedAcquisitionBudgetExhausted)
			return out, nil
		}
	} else {
		certificateRoom := remaining - requestBytes
		if certificateRoom <= 0 {
			out.Stop = string(RootedAcquisitionBudgetExhausted)
			return out, nil
		}
		if allowance > certificateRoom {
			allowance = certificateRoom
		}
	}
	// Last pre-dispatch check: a cancelled or expired attempt must not reach
	// the worker.
	if passTwoCtx.Err() != nil || !passTwoDeadline.After(time.Now()) {
		out.Stop = string(RootedAcquisitionInterrupted)
		return out, nil
	}
	beforeDispatch := func() error {
		return in.Budget.chargeRootedAcquisitionCall(passTwoCtx, reservation, passTwoDeadline)
	}
	acquire := evidencetools.AcquireRootedCensusEvidencePreparedWithDispatch
	if live {
		acquire = evidencetools.AcquireRootedCensusEvidencePreparedLiveWithDispatch
	}
	evidence, err := acquire(passTwoCtx, in.CensusClient,
		pins.Request, request, canonicalRequest, verified,
		rootedproof.CallIdentity{Observation: request.Observation, CallID: request.Observation.ObservationID},
		in.Policy, in.Options, allowance, beforeDispatch)
	if err != nil {
		var budgetErr *BudgetExhaustedError
		switch {
		case passTwoCtx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, errRootedAcquisitionDeadline):
			out.Stop = string(RootedAcquisitionInterrupted)
			return out, nil
		case errors.Is(err, errAcquisitionReservationStale) || errors.As(err, &budgetErr):
			out.Stop = string(RootedAcquisitionBudgetExhausted)
			return out, nil
		case errors.Is(err, evidencetools.ErrRootedCensusUnavailable):
			out.Stop = string(RootedAcquisitionUnavailable)
			return out, nil
		case errors.Is(err, evidencetools.ErrRootedCensusUnsupportedClosure):
			out.Stop = string(RootedAcquisitionUnavailable)
			return out, nil
		case errors.Is(err, evidencetools.ErrRootedCensusTooLarge):
			out.Stop = string(RootedAcquisitionWireLimit)
			return out, nil
		default:
			return out, err
		}
	}
	return commitRootedCensusPassTwo(passTwoCtx, in.Budget, reservation, passTwoDeadline,
		pins, request, verified, evidence, requestBytes, live)
}

// commitRootedCensusPassTwo stages the exact references, projection and
// admission before the deadline-aware pass-two byte charge. Portable charges
// the request plus the accepted certificate; live charges the request only.
// The charge is the final fallible step, so cancellation, deadline expiry or a
// projection error never leaves a pass-two byte charge behind.
func commitRootedCensusPassTwo(ctx context.Context, budget *FindingBudget, reservation AcquisitionReservation,
	deadline time.Time, pins RootedCasePins, request rootedproof.CensusRequest, verified rootedproof.VerifiedBuild,
	evidence evidencetools.RootedCensusEvidence, requestBytes int64, live bool,
) (RootedCensusLiveResult, error) {
	var out RootedCensusLiveResult
	buildRef := rootedBuildObservationRef(pins.Request.Observation, verified.EnvelopeDigest(),
		rootedBuildRefCompleteness(verified))
	censusRef := rootedCensusObservationRef(request.Observation, rootedproof.BuildEnvelopeDigest(evidence.Envelope))
	projection, err := ProjectRootedCensusFindings(pins, request, evidence.Result, buildRef, censusRef)
	if err != nil {
		return out, err
	}
	admission := projection.AsAdmission()
	if ctx.Err() != nil || !deadline.After(time.Now()) {
		out.Stop = string(RootedAcquisitionInterrupted)
		return out, nil
	}
	chargedBytes := requestBytes
	if !live {
		chargedBytes += int64(len(evidence.Envelope))
	}
	if chargeErr := budget.chargeRootedAcquisitionSourceBytes(ctx, reservation, chargedBytes, deadline); chargeErr != nil {
		if errors.Is(chargeErr, errRootedAcquisitionDeadline) {
			out.Stop = string(RootedAcquisitionInterrupted)
		} else {
			out.Stop = string(RootedAcquisitionBudgetExhausted)
		}
		return out, nil
	}
	out.Projection = projection
	out.Admission = admission
	if out.Admission == nil {
		out.Stop = string(evidence.Result.Status)
	}
	return out, nil
}

// rootedCensusLiveCeiling validates the explicit live switch. Zero means the
// portable ceiling; a nonzero value must identify a genuinely larger private
// live ceiling. There is no implicit upgrade from portable to live.
func rootedCensusLiveCeiling(live int64) (int64, error) {
	if live == 0 {
		return rootedproof.MaxCensusWireBytes, nil
	}
	if live <= rootedproof.MaxCensusWireBytes || live > rootedproof.RootedCensusLiveBytes {
		return 0, fmt.Errorf("rooted census live: live ceiling %d is outside the private live range (%d, %d]",
			live, rootedproof.MaxCensusWireBytes, rootedproof.RootedCensusLiveBytes)
	}
	return live, nil
}

func rootedCensusObservationRef(observation rootedproof.ObservationIdentity, envelopeDigest string) ReachabilityObservationRef {
	return ReachabilityObservationRef{
		ID: observation.ObservationID, Tool: observation.Tool, Owner: VerificationRoleAcquisition,
		SessionID: observation.SessionID, RunID: observation.RunID, Attempt: observation.Attempt,
		SessionRole: SessionRole(observation.Role), Phase: SessionPhase(observation.Phase),
		PayloadHash: envelopeDigest, Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessComplete,
	}
}

// RootedCensusStage0Input is the full Stage 0 plus operator provisioning
// surface for the live two-pass lane.
type RootedCensusStage0Input struct {
	Stage0          Stage0Result
	RunID           string
	Provision       RootedCaseProvision
	BuildClient     evidencetools.RootedMeasurementClient
	CensusClient    evidencetools.RootedCensusMeasurementClient
	Policy          rootedproof.TrustPolicy
	Budget          *FindingBudget
	Options         rootedproof.CensusRuleOptions
	MaxCensusBytes  int64
	LiveCensusBytes int64
}

// AcquireRootedCensusFromStage0 maps the frozen Stage 0 result and operator
// provisioning to the rooted case, then runs the live two-pass acquisition.
// This is the one function a runner provider needs.
func AcquireRootedCensusFromStage0(ctx context.Context, in RootedCensusStage0Input) (RootedCensusLiveResult, error) {
	var out RootedCensusLiveResult
	if in.CensusClient == nil {
		out.Stop = string(RootedAcquisitionUnavailable)
		return out, nil
	}
	caseInput, err := RootedCaseInputFromStage0(in.Stage0, in.RunID, in.Provision)
	if err != nil {
		return out, err
	}
	return AcquireRootedCensusAdmission(ctx, RootedCensusLiveInput{
		Case: caseInput, BuildClient: in.BuildClient, CensusClient: in.CensusClient,
		Policy: in.Policy, Budget: in.Budget, Options: in.Options,
		MaxCensusBytes: in.MaxCensusBytes, LiveCensusBytes: in.LiveCensusBytes,
	})
}
