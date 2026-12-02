package triage_test

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage"
)

// TestClosureOutbox pins the batch publication contract: an authorized
// closure is queued once with a stable key, a duplicate delivery is a no-op,
// a shadow decision never enters the outbox, and the cap counts only actions
// actually queued.
func TestClosureOutbox(t *testing.T) {
	ctx := context.Background()
	out := t.TempDir()
	auto := newAgentFixture(t, triage.DecisionModeAgentAuto)

	action, duplicate, err := triage.AppendClosureAction(ctx, out, auto.pkg)
	if err != nil {
		t.Fatalf("append authorized action: %v", err)
	}
	if duplicate {
		t.Fatal("first delivery reported duplicate")
	}
	if action.IdempotencyKey == "" || action.PackageHash != triage.CanonicalAgentDecisionPackageHash(auto.pkg) {
		t.Fatalf("action binding = %+v", action)
	}
	if action.RemoteTrackerTransitionApplied {
		t.Fatal("outbox entry claims an applied remote transition")
	}
	if action.Action != triage.ResolutionActionRemediate {
		t.Fatalf("action = %q, want REMEDIATE", action.Action)
	}

	repeated, duplicate, err := triage.AppendClosureAction(ctx, out, auto.pkg)
	if err != nil {
		t.Fatalf("repeat delivery: %v", err)
	}
	if !duplicate || repeated.IdempotencyKey != action.IdempotencyKey {
		t.Fatalf("repeat delivery = %+v duplicate=%t", repeated, duplicate)
	}
	if lines := countLines(t, filepath.Join(out, triage.ActionsOutboxFileName)); lines != 1 {
		t.Fatalf("actions.jsonl lines = %d, want 1", lines)
	}

	shadow := newAgentFixture(t, triage.DecisionModeShadow)
	if _, _, err := triage.AppendClosureAction(ctx, out, shadow.pkg); err == nil {
		t.Fatal("shadow decision entered the authorized-action outbox")
	}

	result := triage.NewBatchResult(auto.pkg, "/run/auto", "", &action)
	if !result.ActionQueued || result.ActionID != action.IdempotencyKey || !result.Resolution.Authorized {
		t.Fatalf("batch result = %+v", result)
	}
	if err := triage.AppendBatchResult(ctx, out, result); err != nil {
		t.Fatalf("append batch result: %v", err)
	}
	if lines := countLines(t, filepath.Join(out, triage.ResultsJSONLFileName)); lines != 1 {
		t.Fatalf("results.jsonl lines = %d, want 1", lines)
	}

	cap := triage.NewClosureCap(1)
	if cap.WouldExceed() {
		t.Fatal("fresh cap already withheld")
	}
	cap.RecordAuthorized()
	if !cap.WouldExceed() {
		t.Fatal("cap did not withhold after its single authorized action")
	}
	if cap.Used() != 1 || cap.Limit() != 1 {
		t.Fatalf("cap used/limit = %d/%d", cap.Used(), cap.Limit())
	}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return n
}
