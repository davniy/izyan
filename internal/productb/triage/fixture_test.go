package triage

import (
	"context"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage/triagefixture"
)

var (
	fixtureSessionTimeout = triagefixture.SessionTimeout
	fixtureCallTimeout    = triagefixture.CallTimeout
)

// requireTriageFixture resolves a pinned external fixture for tests in this
// package. The canonical snapshot content hash is the commit pin: prepared
// snapshots are exported trees without git metadata.
func requireTriageFixture(t *testing.T, group string) triagefixture.Fixture {
	t.Helper()
	return triagefixture.Require(t, group, func(root string) (string, error) {
		manifest, err := (LocalSnapshotBuilder{}).Build(context.Background(), FindingInput{
			Finding: Finding{
				SchemaVersion: FindingSchemaVersion,
				FindingID:     "fixture-" + group,
				Target:        Target{Repository: root, Revision: "fixture"},
			},
			Raw: []byte("triage integration fixture " + group),
		})
		if err != nil {
			return "", err
		}
		return manifest.ContentHash, nil
	})
}
