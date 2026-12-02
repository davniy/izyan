package evidencetools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/goanalysis"
)

func TestTraceCallPathResolvedFromProductEntrypoint(t *testing.T) {
	s := newTestSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	o := s.invoke(ctx, "trace_call_path", nil, func(c context.Context) (*Observation, error) {
		return s.traceCallPath(c, traceCallPathArgs{
			Package: "example.com/snapdep/vuln",
			Symbol:  "Parse",
		})
	})
	assertObs(t, o, StatusOK, CompletenessComplete)
	res, ok := o.Data.(goanalysis.TraceCallPathResult)
	if !ok {
		t.Fatalf("trace data type = %T", o.Data)
	}
	if !res.Resolved || res.Path == nil || !res.Path.Complete || !res.Path.EntrypointQualified {
		t.Fatalf("trace result is not a resolved entrypoint path: %+v", res)
	}
	if res.Path.Source.Package != "example.com/evidencesnap" || res.Path.Source.Symbol != "main" {
		t.Fatalf("path source = %+v", res.Path.Source)
	}
	if !strings.Contains(o.Fact, "COMPLETE call path from product entrypoint") {
		t.Fatalf("fact = %q", o.Fact)
	}
	if !PositiveEvidence(EvidenceCallPath, o) {
		t.Fatal("a resolved complete entrypoint path must be call-path positive evidence")
	}
}

func TestTraceCallPathCapsAndPartialNeverPositive(t *testing.T) {
	s := newTestSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	o := s.invoke(ctx, "trace_call_path", nil, func(c context.Context) (*Observation, error) {
		return s.traceCallPath(c, traceCallPathArgs{
			Package:  "example.com/snapdep/vuln",
			Symbol:   "Parse",
			MaxDepth: 1,
		})
	})
	assertObs(t, o, StatusOK, CompletenessPartial)
	if PositiveEvidence(EvidenceCallPath, o) {
		t.Fatal("a depth-capped search must never count as call-path positive evidence")
	}
	res, ok := o.Data.(goanalysis.TraceCallPathResult)
	if !ok {
		t.Fatalf("trace data type = %T", o.Data)
	}
	if res.Resolved || !res.Truncated {
		t.Fatalf("depth-capped result = resolved:%t truncated:%t", res.Resolved, res.Truncated)
	}
	if !strings.Contains(strings.Join(o.Limitations, "\n"), "no complete product-entrypoint path") {
		t.Fatalf("limitations lost the non-proof: %v", o.Limitations)
	}
}

func TestTraceCallPathsBatchKeepsTargetsIndependent(t *testing.T) {
	s := newTestSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	o := s.invoke(ctx, "trace_call_path", nil, func(c context.Context) (*Observation, error) {
		return s.traceCallPath(c, traceCallPathArgs{
			Package: "example.com/snapdep/vuln",
			Symbols: []string{"Parse", "helper", "Nope"},
		})
	})
	assertObs(t, o, StatusOK, CompletenessPartial)
	data, ok := o.Data.(traceCallPathsData)
	if !ok {
		t.Fatalf("batch data type = %T", o.Data)
	}
	if data.Stats.GraphWalks != 1 || data.Stats.BatchedCallerScans == 0 {
		t.Fatalf("batch stats = %+v, want one shared walk with a batched caller scan", data.Stats)
	}
	if len(data.Targets) != 3 {
		t.Fatalf("batch targets = %d, want one entry per symbol", len(data.Targets))
	}
	bySymbol := map[string]traceCallPathTargetData{}
	for _, target := range data.Targets {
		bySymbol[target.Symbol] = target
	}
	parsed := bySymbol["Parse"]
	if parsed.Error != "" || parsed.Result == nil || !parsed.Result.Resolved || parsed.Result.Path == nil ||
		!parsed.Result.Path.Complete {
		t.Fatalf("Parse lost its resolved path: %+v", parsed)
	}
	helper := bySymbol["helper"]
	if helper.Error != "" || helper.Result == nil || helper.Result.Resolved || helper.Result.StaticPathAbsent {
		t.Fatalf("helper inherited Parse's outcome: %+v", helper)
	}
	missing := bySymbol["Nope"]
	if missing.Error == "" || missing.Result != nil {
		t.Fatalf("an unknown target must carry an error and no result: %+v", missing)
	}
	if !strings.Contains(o.Fact, "batched reverse trace") || !strings.Contains(o.Fact, "one shared caller walk") {
		t.Fatalf("batch fact = %q", o.Fact)
	}
}

func TestTraceCallPathsSingleSymbolKeepsSingleShape(t *testing.T) {
	s := newTestSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	o := s.invoke(ctx, "trace_call_path", nil, func(c context.Context) (*Observation, error) {
		return s.traceCallPath(c, traceCallPathArgs{
			Package: "example.com/snapdep/vuln",
			Symbols: []string{"Parse"},
		})
	})
	assertObs(t, o, StatusOK, CompletenessComplete)
	res, ok := o.Data.(goanalysis.TraceCallPathResult)
	if !ok {
		t.Fatalf("one-symbol batch data type = %T, want the historical single-target result", o.Data)
	}
	if !res.Resolved || res.Path == nil || !res.Path.Complete {
		t.Fatalf("one-symbol batch did not take the single-target path: %+v", res)
	}
}

func TestTraceCallPathRejectsAmbiguousSymbolSelection(t *testing.T) {
	s := newTestSession(t)
	ctx := context.Background()
	for _, args := range []traceCallPathArgs{
		{Package: "example.com/snapdep/vuln"},
		{Package: "example.com/snapdep/vuln", Symbol: "Parse", Symbols: []string{"helper"}},
		{Package: "example.com/snapdep/vuln", Symbols: []string{"Parse", "Parse"}},
	} {
		if _, err := s.traceCallPath(ctx, args); err == nil {
			t.Fatalf("ambiguous args %+v were accepted", args)
		}
	}
}
