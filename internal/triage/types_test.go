package triage

import (
	"encoding/json"
	"testing"
)

// TestClaimInputBoundary pins both sides of the annotation boundary: a model
// response cannot inject runtime annotations, while a saved decision read back
// from disk keeps the annotations the runtime published.
func TestClaimInputBoundary(t *testing.T) {
	var final finalAnswer
	raw := `{"category":"vulnerable","claims":[{"id":"c1","statement":"s","role":"decisive",` +
		`"check":"quote","subject":"main.go","gate_verified":true,"control_on_path":true,` +
		`"entry":3,"bound":true,"status":"VERIFIED","version_status":"affected"}]}`
	if err := json.Unmarshal([]byte(raw), &final); err != nil {
		t.Fatalf("decode model final answer: %v", err)
	}
	if len(final.Claims) != 1 {
		t.Fatalf("claims = %+v", final.Claims)
	}
	c := final.Claims[0]
	if c.GateVerified || c.ControlOnPath || c.Bound || c.Entry != noAdvisoryEntry ||
		c.Status != "" || c.VersionStatus != "" || c.OwnerModule != "" {
		t.Fatalf("model intake kept runtime fields: %+v", c)
	}

	saved := Decision{
		SchemaVersion: SchemaVersion,
		Claims: []Claim{{
			ID: "c1", Role: RoleDecisive, Status: StatusVerified, Check: CheckQuote,
			Subject: "main.go", GateVerified: true, ControlOnPath: true,
		}},
	}
	encoded, err := json.Marshal(saved)
	if err != nil {
		t.Fatalf("marshal decision: %v", err)
	}
	var reread Decision
	if err := json.Unmarshal(encoded, &reread); err != nil {
		t.Fatalf("decode saved decision: %v", err)
	}
	if len(reread.Claims) != 1 || !reread.Claims[0].GateVerified || !reread.Claims[0].ControlOnPath {
		t.Fatalf("saved decision lost annotations: %+v", reread.Claims)
	}
}
