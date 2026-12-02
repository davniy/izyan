package rootedproof

import "testing"

func TestRootedCensusSoftHardLimits(t *testing.T) {
	if _, err := CheckCensusLimits(RootedCensusStatementSoftBytes, RootedCensusCertificateSoftBytes, -1); err != nil {
		t.Fatalf("exact soft fit refused: %v", err)
	}
	notices, err := CheckCensusLimits(RootedCensusStatementSoftBytes+1, RootedCensusCertificateSoftBytes, -1)
	if err != nil || len(notices) == 0 {
		t.Fatalf("soft+1 = %v, notices=%v", err, notices)
	}
	if _, err := CheckCensusLimits(0, RootedCensusCertificateHardBytes+1, -1); err == nil {
		t.Fatal("hard+1 certificate accepted")
	}
	if _, err := CheckCensusLimits(0, 0, -1); err != nil {
		t.Fatalf("empty census refused: %v", err)
	}
	if _, err := CheckCensusLimits(0, 1, 0); err == nil {
		t.Fatal("remaining reservation was not enforced")
	}
}
