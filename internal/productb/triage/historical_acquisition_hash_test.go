package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestHistoricalV1AcquisitionHashSemantics pins the recorded v1 identity of
// the two live v7 captures. The v3 requirement/argument fields must not
// change how a historical record hashes; artifacts are never rewritten.
func TestHistoricalV1AcquisitionHashSemantics(t *testing.T) {
	paths := []string{
		filepath.Join("..", "..", "..", "eval", "agent_auto", "runs",
			"v7-live-caddy-fix-20261121", "attempts",
			"vex-attempt-5b02a1d2761c953f3ef5a20b3fa95816b7ac9d0100aeabae77e6676780a7a26c",
			"run", "decision.json"),
		filepath.Join("..", "..", "..", "eval", "agent_auto", "runs",
			"headscale-live-ingress-20261121", "attempts",
			"vex-attempt-f75eba5d63fc68e09003bdca7b071bab8caaaee5b14a7878758ba01b2b150296",
			"run", "decision.json"),
	}
	for _, path := range paths {
		t.Run(filepath.Base(filepath.Dir(path)), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				t.Skipf("historical capture %s is not present", path)
			}
			if err != nil {
				t.Fatal(err)
			}
			var pkg struct {
				Acquisition *EvidenceAcquisition `json:"acquisition"`
			}
			if err := json.Unmarshal(raw, &pkg); err != nil {
				t.Fatal(err)
			}
			if pkg.Acquisition == nil {
				t.Fatal("decision carries no acquisition record")
			}
			if pkg.Acquisition.SchemaVersion != EvidenceAcquisitionSchemaVersionV1 {
				t.Fatalf("schema = %s, want v1", pkg.Acquisition.SchemaVersion)
			}
			if err := pkg.Acquisition.Validate(); err != nil {
				t.Fatalf("historical v1 acquisition no longer validates: %v", err)
			}
			if got := CanonicalAcquisitionHash(*pkg.Acquisition); got != pkg.Acquisition.Hash {
				t.Fatalf("v1 canonical hash %s does not match recorded %s", got, pkg.Acquisition.Hash)
			}
		})
	}
}
