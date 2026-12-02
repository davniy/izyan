package triage_test

import (
	"context"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/triage/triagefixture"
)

// requireExternalTriageFixture resolves a pinned external fixture for tests
// in the external triage_test package.
func requireExternalTriageFixture(t *testing.T, group string) triagefixture.Fixture {
	t.Helper()
	return triagefixture.Require(t, group, func(root string) (string, error) {
		manifest, err := (triage.LocalSnapshotBuilder{}).Build(context.Background(), triage.FindingInput{
			Finding: triage.Finding{
				SchemaVersion: triage.FindingSchemaVersion,
				FindingID:     "fixture-" + group,
				Target:        triage.Target{Repository: root, Revision: "fixture"},
			},
			Raw: []byte("triage integration fixture " + group),
		})
		if err != nil {
			return "", err
		}
		return manifest.ContentHash, nil
	})
}
