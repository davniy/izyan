package triage

import (
	"context"
	"errors"
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

type rootedCensusUnexpectedClient struct{}

func (rootedCensusUnexpectedClient) MeasureRootedCensus(context.Context, []byte, int64) ([]byte, error) {
	return nil, errors.New("unexpected census call")
}

func TestRootedCensusLiveNoBuildWorker(t *testing.T) {
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case:         rootedLauncherCase(t),
		CensusClient: rootedCensusUnexpectedClient{},
		Policy:       rootedproof.TrustPolicy{Schema: rootedproof.TrustPolicySchema},
		Budget:       NewFindingBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Admission != nil || result.Stop != string(RootedAcquisitionUnavailable) {
		t.Fatalf("result = %+v", result)
	}
}

// TestRootedCensusLiveCeiling pins the explicit switch: an invalid live
// ceiling is refused before any worker runs, and a valid one does not replace
// the portable lane by itself.
func TestRootedCensusLiveCeiling(t *testing.T) {
	for _, invalid := range []int64{rootedproof.MaxCensusWireBytes, rootedproof.RootedCensusLiveBytes + 1} {
		_, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
			Case:            rootedLauncherCase(t),
			LiveCensusBytes: invalid,
		})
		if err == nil {
			t.Fatalf("live ceiling %d was accepted", invalid)
		}
	}
	result, err := AcquireRootedCensusAdmission(context.Background(), RootedCensusLiveInput{
		Case:            rootedLauncherCase(t),
		LiveCensusBytes: rootedproof.RootedCensusLiveBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Admission != nil || result.Stop != string(RootedAcquisitionUnavailable) {
		t.Fatalf("live input without workers = %+v", result)
	}
}

func TestRootedCensusFromStage0NoClient(t *testing.T) {
	result, err := AcquireRootedCensusFromStage0(context.Background(), RootedCensusStage0Input{
		Stage0: Stage0Result{}, RunID: "run-stage0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Admission != nil || result.Stop != string(RootedAcquisitionUnavailable) {
		t.Fatalf("result = %+v", result)
	}
}
