package triage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

// rootedCensusReservationClient stops pass two before any certificate is
// verified, so these tests measure reservation and deadline behaviour only.
type rootedCensusReservationClient struct {
	calls            int
	maxReturnedBytes int64
	inspect          func(context.Context)
}

func (c *rootedCensusReservationClient) MeasureRootedCensus(ctx context.Context, _ []byte,
	maxReturnedBytes int64,
) ([]byte, error) {
	c.calls++
	c.maxReturnedBytes = maxReturnedBytes
	if c.inspect != nil {
		c.inspect(ctx)
	}
	return nil, evidencetools.ErrRootedCensusUnavailable
}

type rootedCensusReservationFixture struct {
	Case             RootedCaseInput
	Pins             RootedCasePins
	Signer           rootedV5Signer
	PassOneEnvelope  []byte
	Verified         rootedproof.VerifiedBuild
	Request          rootedproof.CensusRequest
	CanonicalRequest []byte
}

// newRootedCensusReservationFixture builds one complete, signed pass-one
// fixture and its exact pass-two request without the pinned fixture root.
func newRootedCensusReservationFixture(t *testing.T) rootedCensusReservationFixture {
	t.Helper()
	caseInput := rootedOperationCase(t, 0)
	pins, err := PrepareRootedCasePins(caseInput)
	if err != nil {
		t.Fatalf("prepare rooted reservation case: %v", err)
	}
	signer := newRootedV5Signer(t, pins.Request.PolicyEpoch)
	module0 := rootedV5ModuleForEntry(t, pins, 0)
	module1 := rootedV5ModuleForEntry(t, pins, 1)
	row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
	row1, path1 := rootedV5SelectedModule(t, pins, 1, module1)
	set := rootedproof.BuildTableSet{
		SelectedModules:     []rootedproof.SelectedModuleRow{row0, row1},
		SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0, path1},
	}
	envelope := signer.completeEnvelope(t, pins.Request, set)
	verified, err := rootedproof.VerifyBuildAttestation(pins.Request, signer.policy, envelope)
	if err != nil {
		t.Fatalf("verify reservation pass one: %v", err)
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		t.Fatalf("reservation pass one outcome = %s, want complete", verified.Outcome())
	}
	request, err := PrepareRootedCensusRequest(pins, verified)
	if err != nil {
		t.Fatalf("prepare reservation census request: %v", err)
	}
	canonical, err := rootedproof.EncodeCensusCanonical(request)
	if err != nil {
		t.Fatalf("canonical reservation census request: %v", err)
	}
	return rootedCensusReservationFixture{
		Case: caseInput, Pins: pins, Signer: signer, PassOneEnvelope: envelope,
		Verified: verified, Request: request, CanonicalRequest: canonical,
	}
}

func (f rootedCensusReservationFixture) passOneBytes(t *testing.T) int64 {
	t.Helper()
	return int64(len(f.PassOneEnvelope))
}

func (f rootedCensusReservationFixture) requestBytes(t *testing.T) int64 {
	t.Helper()
	return int64(len(f.CanonicalRequest))
}

func TestAcquisitionExclusiveReservationOwnership(t *testing.T) {
	budget := NewFindingBudget()
	sessionID := "exclusive-owner-session"
	reservation, err := budget.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatalf("exclusive reserve: %v", err)
	}
	if _, err := budget.ReserveAcquisition(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration); !errors.Is(err, ErrAcquisitionReserved) {
		t.Fatalf("same-session reserve error = %v, want ErrAcquisitionReserved", err)
	}
	if _, err := budget.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration); !errors.Is(err, ErrAcquisitionReserved) {
		t.Fatalf("same-session exclusive reserve error = %v, want ErrAcquisitionReserved", err)
	}
	budget.ReleaseAcquisition(sessionID)
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
		t.Fatal("standalone release cleared an exclusive reservation")
	}
	budget.ReleaseAcquisitionReservation(AcquisitionReservation{SessionID: sessionID})
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
		t.Fatal("foreign owner release cleared an exclusive reservation")
	}
	budget.ReleaseAcquisitionReservation(reservation)
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); ok {
		t.Fatal("owner release did not clear the exclusive reservation")
	}

	normalSession := "standalone-session"
	normal, err := budget.ReserveAcquisition(normalSession, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatalf("standalone reserve: %v", err)
	}
	reused, err := budget.ReserveAcquisition(normalSession, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil || reused.MaxToolCalls != normal.MaxToolCalls {
		t.Fatalf("standalone same-session reuse = %+v, %v", reused, err)
	}
	budget.ReleaseAcquisition(normalSession)
	if _, _, _, _, ok := budget.AcquisitionUsage(normalSession); ok {
		t.Fatal("standalone release did not clear a non-exclusive reservation")
	}
}

func TestAcquisitionExclusiveReservationTokenIdentity(t *testing.T) {
	sessionID := "exclusive-token-session"
	budget := NewFindingBudget()
	standalone, err := budget.ReserveAcquisition(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatal(err)
	}
	budget.ReleaseAcquisition(sessionID)
	exclusive, err := budget.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatal(err)
	}
	defer budget.ReleaseAcquisitionReservation(exclusive)

	// A stale standalone token must not release or charge the installed
	// exclusive allocation.
	budget.ReleaseAcquisitionReservation(standalone)
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
		t.Fatal("stale standalone token cleared the exclusive reservation")
	}
	if err := budget.ChargeAcquisitionCall(sessionID); !errors.Is(err, errAcquisitionReservationExclusive) {
		t.Fatalf("legacy call charge error = %v, want exclusive refusal", err)
	}
	if err := budget.ChargeAcquisitionSourceBytes(sessionID, 10); !errors.Is(err, errAcquisitionReservationExclusive) {
		t.Fatalf("legacy byte charge error = %v, want exclusive refusal", err)
	}

	// A token minted by another budget with the same session id must not
	// release or charge this budget's exclusive allocation.
	other := NewFindingBudget()
	otherReservation, err := other.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatal(err)
	}
	defer other.ReleaseAcquisitionReservation(otherReservation)
	budget.ReleaseAcquisitionReservation(otherReservation)
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
		t.Fatal("foreign-budget token cleared the exclusive reservation")
	}
	if err := budget.chargeRootedAcquisitionCall(context.Background(), otherReservation,
		time.Now().Add(time.Minute)); !errors.Is(err, errAcquisitionReservationStale) {
		t.Fatalf("foreign-budget call charge error = %v, want stale refusal", err)
	}
	if err := budget.chargeRootedAcquisitionSourceBytes(context.Background(), otherReservation,
		10, time.Now().Add(time.Minute)); !errors.Is(err, errAcquisitionReservationStale) {
		t.Fatalf("foreign-budget byte charge error = %v, want stale refusal", err)
	}
	if calls, sourceBytes, _, _, _ := budget.AcquisitionUsage(sessionID); calls != 0 || sourceBytes != 0 {
		t.Fatalf("refused charges recorded %d calls/%d bytes", calls, sourceBytes)
	}

	// The exact token still charges and releases its own allocation.
	if err := budget.chargeRootedAcquisitionCall(context.Background(), exclusive,
		time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("owner call charge: %v", err)
	}
	if err := budget.chargeRootedAcquisitionSourceBytes(context.Background(), exclusive,
		10, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("owner byte charge: %v", err)
	}
	if calls, sourceBytes, _, _, _ := budget.AcquisitionUsage(sessionID); calls != 1 || sourceBytes != 10 {
		t.Fatalf("owner charges = %d calls/%d bytes, want 1/10", calls, sourceBytes)
	}
	budget.ReleaseAcquisitionReservation(exclusive)
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); ok {
		t.Fatal("owner token did not clear its exclusive reservation")
	}
}

func TestRootedCensusDispatchCallChargeRefusesCancelled(t *testing.T) {
	budget := NewFindingBudget()
	sessionID := "dispatch-call-session"
	reservation, err := budget.ReserveAcquisitionExclusive(sessionID, AcquisitionMaxCalls,
		AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatal(err)
	}
	defer budget.ReleaseAcquisitionReservation(reservation)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := budget.chargeRootedAcquisitionCall(ctx, reservation, time.Now().Add(time.Minute)); !errors.Is(err, errRootedAcquisitionDeadline) {
		t.Fatalf("cancelled dispatch charge error = %v, want deadline refusal", err)
	}
	if err := budget.chargeRootedAcquisitionCall(context.Background(), reservation, time.Now().Add(-time.Second)); !errors.Is(err, errRootedAcquisitionDeadline) {
		t.Fatalf("expired dispatch charge error = %v, want deadline refusal", err)
	}
	if calls, _, _, _, _ := budget.AcquisitionUsage(sessionID); calls != 0 {
		t.Fatalf("refused dispatch charges recorded %d calls", calls)
	}
	if used := budget.Usage().ToolCalls; used != 0 {
		t.Fatalf("refused dispatch charges recorded %d finding calls", used)
	}
}

func TestRootedCensusAdmissionOneCallRefusesPassTwo(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	buildClient := &rootedV5Client{envelope: fixture.PassOneEnvelope}
	censusClient := &rootedCensusReservationClient{}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls:   1,
		MaxSourceBytes: 128 << 10,
	})
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case: fixture.Case, BuildClient: buildClient, CensusClient: censusClient,
		Policy: fixture.Signer.policy, Budget: budget,
	})
	if err != nil {
		t.Fatalf("one-call admission: %v", err)
	}
	if result.Stop != string(RootedAcquisitionBudgetExhausted) || result.Admission != nil {
		t.Fatalf("one-call result = %+v", result)
	}
	if buildClient.calls != 1 {
		t.Fatalf("pass-one calls = %d, want 1", buildClient.calls)
	}
	if censusClient.calls != 0 {
		t.Fatalf("pass two dispatched %d census calls without a call permit", censusClient.calls)
	}
	usage := budget.Usage()
	if usage.ToolCalls != 1 {
		t.Fatalf("finding tool calls = %d, want the single pass-one call", usage.ToolCalls)
	}
	if want := fixture.passOneBytes(t); usage.SourceBytes != want {
		t.Fatalf("finding source bytes = %d, want the pass-one envelope only %d", usage.SourceBytes, want)
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(fixture.Pins.Request.Observation.SessionID); ok {
		t.Fatal("acquisition reservation was not released after the pass-two refusal")
	}
}

func TestRootedCensusAdmissionTwoCallsShareOneReservation(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	sessionID := fixture.Pins.Request.Observation.SessionID
	buildClient := &rootedV5Client{envelope: fixture.PassOneEnvelope}
	censusClient := &rootedCensusReservationClient{}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls:   2,
		MaxSourceBytes: 128 << 10,
	})
	censusClient.inspect = func(context.Context) {
		calls, usedBytes, reservedCalls, reservedBytes, ok := budget.AcquisitionUsage(sessionID)
		if !ok {
			t.Error("census callback ran without an active shared reservation")
			return
		}
		if calls != 2 {
			t.Errorf("active reservation calls = %d, want pass one plus pass two", calls)
		}
		if want := fixture.passOneBytes(t); usedBytes != want {
			t.Errorf("active reservation source bytes = %d, want pass-one only %d", usedBytes, want)
		}
		if reservedCalls != 2 || reservedBytes != 128<<10 {
			t.Errorf("active reservation caps = %d calls/%d bytes, want 2/%d",
				reservedCalls, reservedBytes, int64(128<<10))
		}
	}
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case: fixture.Case, BuildClient: buildClient, CensusClient: censusClient,
		Policy: fixture.Signer.policy, Budget: budget,
	})
	if err != nil {
		t.Fatalf("two-call admission: %v", err)
	}
	if result.Stop != string(RootedAcquisitionUnavailable) || result.Admission != nil {
		t.Fatalf("two-call result = %+v", result)
	}
	if buildClient.calls != 1 || censusClient.calls != 1 {
		t.Fatalf("worker calls = build %d census %d, want 1/1", buildClient.calls, censusClient.calls)
	}
	usage := budget.Usage()
	if usage.ToolCalls != 2 {
		t.Fatalf("finding tool calls = %d, want pass one plus pass two", usage.ToolCalls)
	}
	if want := fixture.passOneBytes(t); usage.SourceBytes != want {
		t.Fatalf("finding source bytes = %d, want pass-one only %d", usage.SourceBytes, want)
	}
	// The portable census allowance is what pass one and the request left on
	// the shared reservation, not a fresh 256 KiB allocation.
	wantAllowance := int64(128<<10) - fixture.passOneBytes(t) - fixture.requestBytes(t)
	if censusClient.maxReturnedBytes != wantAllowance {
		t.Fatalf("census allowance = %d, want remaining shared bytes %d",
			censusClient.maxReturnedBytes, wantAllowance)
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(fixture.Pins.Request.Observation.SessionID); ok {
		t.Fatal("acquisition reservation was not released after pass two")
	}
}

func TestRootedCensusAdmissionPortableAllowanceBoundary(t *testing.T) {
	const certificateAllowance = int64(512)
	cases := []struct {
		name      string
		total     func(passOne, request int64) int64
		wantCalls int
		wantAllow int64
		wantStop  RootedAcquisitionStopReason
	}{
		{
			name: "exact fit",
			total: func(passOne, request int64) int64 {
				return passOne + request + certificateAllowance
			},
			wantCalls: 1, wantAllow: certificateAllowance, wantStop: RootedAcquisitionUnavailable,
		},
		{
			// A certificate sized for the exact-fit allowance would be one byte
			// over this budget.
			name: "one byte short",
			total: func(passOne, request int64) int64 {
				return passOne + request + certificateAllowance - 1
			},
			wantCalls: 1, wantAllow: certificateAllowance - 1, wantStop: RootedAcquisitionUnavailable,
		},
		{
			name: "no certificate room",
			total: func(passOne, request int64) int64 {
				return passOne + request
			},
			wantCalls: 0, wantStop: RootedAcquisitionBudgetExhausted,
		},
		{
			name: "request over budget",
			total: func(passOne, request int64) int64 {
				return passOne + request - 1
			},
			wantCalls: 0, wantStop: RootedAcquisitionBudgetExhausted,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRootedCensusReservationFixture(t)
			passOne := fixture.passOneBytes(t)
			request := fixture.requestBytes(t)
			budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
				MaxToolCalls: 2, MaxSourceBytes: tc.total(passOne, request),
			})
			censusClient := &rootedCensusReservationClient{}
			result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
				Case: fixture.Case, BuildClient: &rootedV5Client{envelope: fixture.PassOneEnvelope},
				CensusClient: censusClient, Policy: fixture.Signer.policy, Budget: budget,
			})
			if err != nil {
				t.Fatalf("boundary admission: %v", err)
			}
			if result.Stop != string(tc.wantStop) || result.Admission != nil {
				t.Fatalf("boundary result = %+v", result)
			}
			if censusClient.calls != tc.wantCalls {
				t.Fatalf("census calls = %d, want %d", censusClient.calls, tc.wantCalls)
			}
			if tc.wantCalls > 0 && censusClient.maxReturnedBytes != tc.wantAllow {
				t.Fatalf("census allowance = %d, want %d", censusClient.maxReturnedBytes, tc.wantAllow)
			}
			if used := budget.Usage().SourceBytes; used != passOne {
				t.Fatalf("finding source bytes = %d, want pass-one only %d", used, passOne)
			}
			if _, _, _, _, ok := budget.AcquisitionUsage(fixture.Pins.Request.Observation.SessionID); ok {
				t.Fatal("acquisition reservation was not released")
			}
		})
	}
}

func TestRootedCensusAdmissionLiveUsesExplicitCeiling(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	passOne := fixture.passOneBytes(t)
	request := fixture.requestBytes(t)
	sessionID := fixture.Pins.Request.Observation.SessionID
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls: 2, MaxSourceBytes: passOne + request,
	})
	buildClient := &rootedV5Client{envelope: fixture.PassOneEnvelope}
	censusClient := &rootedCensusReservationClient{}
	censusClient.inspect = func(context.Context) {
		calls, usedBytes, _, _, ok := budget.AcquisitionUsage(sessionID)
		if !ok || calls != 2 || usedBytes != passOne {
			t.Errorf("live dispatch allocation = %d calls/%d bytes (active %v), want 2/%d",
				calls, usedBytes, ok, passOne)
		}
	}
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case: fixture.Case, BuildClient: buildClient, CensusClient: censusClient,
		Policy: fixture.Signer.policy, Budget: budget,
		LiveCensusBytes: rootedproof.RootedCensusLiveBytes,
	})
	if err != nil {
		t.Fatalf("live admission: %v", err)
	}
	if result.Stop != string(RootedAcquisitionUnavailable) || result.Admission != nil {
		t.Fatalf("live result = %+v", result)
	}
	if censusClient.calls != 1 {
		t.Fatalf("live census calls = %d, want 1", censusClient.calls)
	}
	if censusClient.maxReturnedBytes != rootedproof.RootedCensusLiveBytes {
		t.Fatalf("live census allowance = %d, want %d",
			censusClient.maxReturnedBytes, rootedproof.RootedCensusLiveBytes)
	}
	usage := budget.Usage()
	if usage.ToolCalls != 2 {
		t.Fatalf("live finding tool calls = %d, want 2", usage.ToolCalls)
	}
	if usage.SourceBytes != passOne {
		t.Fatalf("live finding source bytes = %d, want pass-one only %d", usage.SourceBytes, passOne)
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(fixture.Pins.Request.Observation.SessionID); ok {
		t.Fatal("acquisition reservation was not released after the live stop")
	}
}

func TestRootedCensusAdmissionLiveRequestMustFitBeforeDispatch(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	passOne := fixture.passOneBytes(t)
	request := fixture.requestBytes(t)
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls: 2, MaxSourceBytes: passOne + request - 1,
	})
	censusClient := &rootedCensusReservationClient{}
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case: fixture.Case, BuildClient: &rootedV5Client{envelope: fixture.PassOneEnvelope},
		CensusClient: censusClient, Policy: fixture.Signer.policy, Budget: budget,
		LiveCensusBytes: rootedproof.RootedCensusLiveBytes,
	})
	if err != nil {
		t.Fatalf("live request-fit admission: %v", err)
	}
	if result.Stop != string(RootedAcquisitionBudgetExhausted) || result.Admission != nil {
		t.Fatalf("live request-fit result = %+v", result)
	}
	if censusClient.calls != 0 {
		t.Fatalf("live request-fit dispatched %d census calls", censusClient.calls)
	}
	if used := budget.Usage().SourceBytes; used != passOne {
		t.Fatalf("live request-fit source bytes = %d, want pass-one only %d", used, passOne)
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(fixture.Pins.Request.Observation.SessionID); ok {
		t.Fatal("live request-fit reservation was not released")
	}
}

func TestRootedCensusAdmissionPassTwoUsesSharedDeadline(t *testing.T) {
	t.Run("reservation deadline", func(t *testing.T) {
		fixture := newRootedCensusReservationFixture(t)
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
			MaxToolCalls: 2, Deadline: 30 * time.Second,
		})
		want := budget.deadline
		censusClient := &rootedCensusReservationClient{}
		censusClient.inspect = func(ctx context.Context) {
			got, ok := ctx.Deadline()
			if !ok || !got.Equal(want) {
				t.Errorf("pass-two deadline = %v (set %v), want shared reservation deadline %v", got, ok, want)
			}
		}
		result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
			Case: fixture.Case, BuildClient: &rootedV5Client{envelope: fixture.PassOneEnvelope},
			CensusClient: censusClient, Policy: fixture.Signer.policy, Budget: budget,
		})
		if err != nil {
			t.Fatalf("reservation-deadline admission: %v", err)
		}
		if result.Stop != string(RootedAcquisitionUnavailable) || censusClient.calls != 1 {
			t.Fatalf("reservation-deadline result = %+v, calls=%d", result, censusClient.calls)
		}
	})

	t.Run("earlier caller deadline", func(t *testing.T) {
		fixture := newRootedCensusReservationFixture(t)
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
			MaxToolCalls: 2, Deadline: 40 * time.Second,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		want, _ := ctx.Deadline()
		censusClient := &rootedCensusReservationClient{}
		censusClient.inspect = func(passTwoCtx context.Context) {
			got, ok := passTwoCtx.Deadline()
			if !ok || !got.Equal(want) {
				t.Errorf("pass-two deadline = %v (set %v), want earlier caller deadline %v", got, ok, want)
			}
		}
		result, err := AcquireRootedCensusAdmission(ctx, RootedCensusLiveInput{
			Case: fixture.Case, BuildClient: &rootedV5Client{envelope: fixture.PassOneEnvelope},
			CensusClient: censusClient, Policy: fixture.Signer.policy, Budget: budget,
		})
		if err != nil {
			t.Fatalf("caller-deadline admission: %v", err)
		}
		if result.Stop != string(RootedAcquisitionUnavailable) || censusClient.calls != 1 {
			t.Fatalf("caller-deadline result = %+v, calls=%d", result, censusClient.calls)
		}
	})
}

func TestRootedCensusAdmissionExclusiveReservationOverlap(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	sessionID := fixture.Pins.Request.Observation.SessionID
	buildClient := &rootedV5Client{envelope: fixture.PassOneEnvelope}
	censusClient := &rootedCensusReservationClient{}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls: 2, MaxSourceBytes: fixture.passOneBytes(t) + fixture.requestBytes(t) + 512,
	})
	censusClient.inspect = func(ctx context.Context) {
		budget.ReleaseAcquisition(sessionID)
		if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
			t.Error("standalone release cleared the outer exclusive reservation")
		}
		if _, err := budget.ReserveAcquisition(sessionID, AcquisitionMaxCalls,
			AcquisitionMaxSourceBytes, AcquisitionMaxDuration); !errors.Is(err, ErrAcquisitionReserved) {
			t.Errorf("same-session standalone reserve error = %v, want ErrAcquisitionReserved", err)
		}
		secondBuild := &rootedV5Client{envelope: fixture.PassOneEnvelope}
		record, _, err := AcquireRootedBuild(ctx, secondBuild, fixture.Pins, fixture.Signer.policy, budget)
		if err != nil {
			t.Errorf("overlapping standalone pass one: %v", err)
		} else if record.StopReason != RootedAcquisitionBudgetExhausted {
			t.Errorf("overlapping pass-one stop = %s, want budget exhausted", record.StopReason)
		}
		if secondBuild.calls != 0 {
			t.Errorf("overlapping pass one reached its worker %d times", secondBuild.calls)
		}
		if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); !ok {
			t.Error("overlapping standalone pass one released the outer reservation")
		}
	}
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case: fixture.Case, BuildClient: buildClient, CensusClient: censusClient,
		Policy: fixture.Signer.policy, Budget: budget,
	})
	if err != nil {
		t.Fatalf("exclusive overlap admission: %v", err)
	}
	if result.Stop != string(RootedAcquisitionUnavailable) || censusClient.calls != 1 {
		t.Fatalf("exclusive overlap result = %+v, calls=%d", result, censusClient.calls)
	}
	if usage := budget.Usage(); usage.ToolCalls != 2 {
		t.Fatalf("exclusive overlap finding tool calls = %d, want 2", usage.ToolCalls)
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(sessionID); ok {
		t.Fatal("outer exclusive reservation was not released")
	}
}

func TestRootedCensusPassTwoCommitLast(t *testing.T) {
	fixture := newRootedCensusReservationFixture(t)
	evidence := evidencetools.RootedCensusEvidence{
		Request: fixture.Request, CanonicalRequest: fixture.CanonicalRequest,
		Envelope: []byte("synthetic-census-certificate"),
		Result:   rootedCensusReservationResult(fixture.Pins),
	}
	acceptedBytes := int64(len(evidence.Envelope))
	requestBytes := fixture.requestBytes(t)
	commitReserved := func(t *testing.T, maxSourceBytes int64) (*FindingBudget, AcquisitionReservation) {
		t.Helper()
		budget := NewFindingBudget()
		reservation, err := budget.ReserveAcquisitionExclusive(fixture.Pins.Request.Observation.SessionID,
			AcquisitionMaxCalls, maxSourceBytes, AcquisitionMaxDuration)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { budget.ReleaseAcquisitionReservation(reservation) })
		return budget, reservation
	}

	t.Run("exact fit charges request and certificate at commit", func(t *testing.T) {
		budget, reservation := commitReserved(t, requestBytes+acceptedBytes)
		result, err := commitRootedCensusPassTwo(context.Background(), budget, reservation,
			time.Now().Add(time.Minute), fixture.Pins, fixture.Request, fixture.Verified,
			evidence, requestBytes, false)
		if err != nil {
			t.Fatalf("commit exact fit: %v", err)
		}
		if result.Admission == nil || result.Stop != "" {
			t.Fatalf("commit exact fit result = %+v", result)
		}
		if used := budget.Usage().SourceBytes; used != requestBytes+acceptedBytes {
			t.Fatalf("commit exact fit source bytes = %d, want %d", used, requestBytes+acceptedBytes)
		}
	})

	t.Run("one byte over refuses before charge", func(t *testing.T) {
		budget, reservation := commitReserved(t, requestBytes+acceptedBytes-1)
		result, err := commitRootedCensusPassTwo(context.Background(), budget, reservation,
			time.Now().Add(time.Minute), fixture.Pins, fixture.Request, fixture.Verified,
			evidence, requestBytes, false)
		if err != nil {
			t.Fatalf("commit one-byte-over: %v", err)
		}
		if result.Admission != nil || result.Stop != string(RootedAcquisitionBudgetExhausted) {
			t.Fatalf("commit one-byte-over result = %+v", result)
		}
		if used := budget.Usage().SourceBytes; used != 0 {
			t.Fatalf("commit one-byte-over left %d charged bytes", used)
		}
	})

	t.Run("cancellation before commit leaves no charge", func(t *testing.T) {
		budget, reservation := commitReserved(t, requestBytes+acceptedBytes)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, err := commitRootedCensusPassTwo(ctx, budget, reservation,
			time.Now().Add(time.Minute), fixture.Pins, fixture.Request, fixture.Verified,
			evidence, requestBytes, false)
		if err != nil {
			t.Fatalf("commit cancellation: %v", err)
		}
		if result.Admission != nil || result.Stop != string(RootedAcquisitionInterrupted) {
			t.Fatalf("commit cancellation result = %+v", result)
		}
		if used := budget.Usage().SourceBytes; used != 0 {
			t.Fatalf("commit cancellation left %d charged bytes", used)
		}
	})

	t.Run("projection error leaves no charge", func(t *testing.T) {
		budget, reservation := commitReserved(t, requestBytes+acceptedBytes)
		badRequest := fixture.Request
		badRequest.Variant = rootedproof.VariantLauncher
		_, err := commitRootedCensusPassTwo(context.Background(), budget, reservation,
			time.Now().Add(time.Minute), fixture.Pins, badRequest, fixture.Verified,
			evidence, requestBytes, false)
		if err == nil {
			t.Fatal("projection with a foreign variant succeeded")
		}
		if used := budget.Usage().SourceBytes; used != 0 {
			t.Fatalf("projection error left %d charged bytes", used)
		}
	})

	t.Run("live charges the request only", func(t *testing.T) {
		budget, reservation := commitReserved(t, requestBytes)
		result, err := commitRootedCensusPassTwo(context.Background(), budget, reservation,
			time.Now().Add(time.Minute), fixture.Pins, fixture.Request, fixture.Verified,
			evidence, requestBytes, true)
		if err != nil {
			t.Fatalf("commit live: %v", err)
		}
		if result.Admission == nil || result.Stop != "" {
			t.Fatalf("commit live result = %+v", result)
		}
		if used := budget.Usage().SourceBytes; used != requestBytes {
			t.Fatalf("commit live source bytes = %d, want request-only %d", used, requestBytes)
		}
	})
}

func rootedCensusReservationResult(pins RootedCasePins) rootedproof.CensusResult {
	selector := pins.Batch.OperationRequirements[0].Selector
	return rootedproof.CensusResult{
		Variant: rootedproof.VariantOperation, Status: rootedproof.CensusNoInvocationRoute,
		Coverage: rootedproof.CensusCoverage{Closed: true, Roots: 1, Units: 2},
		Subjects: []rootedproof.CensusSubjectResult{{
			Operation: &rootedproof.OperationSelector{
				Package: selector.Package, Receiver: selector.Receiver,
				Pointer: selector.Pointer, Member: selector.Member,
			},
		}},
	}
}
