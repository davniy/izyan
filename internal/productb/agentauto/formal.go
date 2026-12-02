package agentauto

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/triage"
)

// RunFormal runs one deterministic checker attempt and publishes its evidence.
// Model clients, model roles and reviewer configuration are never used.
func (r Runner) RunFormal(ctx context.Context, c PinnedCase) (RunResult, error) {
	res := RunResult{Mode: r.Mode}
	c, findingID, runID, err := r.prepareCase(c)
	if err != nil {
		return res, err
	}
	res.FindingID, res.RunID = findingID, runID
	run := triage.FormalRun{RunID: runID, FindingID: findingID, Mode: r.Mode,
		RequestedIDs: c.Stage0.Input.Finding.Vulnerability.IDs, SnapshotHash: c.Snapshot.ContentHash,
		ClosureCapReached: r.ClosureCap != nil && r.ClosureCap.WouldExceed()}
	stage := c.Stage0
	switch {
	case stage.Materials.PrerequisiteBuildHash(c.Snapshot.ContentHash) == "":
		run.Missing = "The exact Stage 0 package build is unavailable."
	case r.BoundMandatoryLocus == nil || stage.Dependency == nil || stage.Dependency.ModulePath == "":
		run.Missing = "No exact reviewed mandatory locus is bound to the requested record and build."
	case r.Tools == nil:
		run.Missing = "The deterministic checker session is unavailable."
	default:
		run.Evidence, run.Missing, run.Failure = r.measureFormal(ctx, stage, runID)
	}
	persistCtx, cancel := findingPersistenceContext(ctx)
	defer cancel()
	pkg, art, err := r.Writer.WriteFormalRun(persistCtx, r.OutDir, run)
	res.Decision, res.Artifacts, res.RunDir = pkg, art, art.RootDir
	res.Outcome = pkg.Resolution.Outcome
	res.Failed = terminalOutcome(res.Outcome)
	if err != nil {
		return res, fmt.Errorf("agentauto: publish formal decision: %w", err)
	}
	if pkg.Resolution.Authorized {
		action, duplicate, err := r.appendAction(persistCtx, pkg)
		if err != nil {
			return res, err
		}
		res.Action = action
		if !duplicate && r.ClosureCap != nil {
			r.ClosureCap.RecordAuthorized()
		}
	}
	return res, nil
}

func (r Runner) measureFormal(ctx context.Context, stage triage.Stage0Result, runID string) (*triage.FormalNegativeInput, string, string) {
	tools, closeTools, err := r.Tools(ctx, ToolRequest{SessionID: runID})
	if closeTools != nil {
		defer closeTools()
	}
	if err != nil || tools == nil {
		return nil, "The target-bound deterministic checker session is unavailable.", ""
	}
	locus := r.BoundMandatoryLocus.Locus
	args, err := json.Marshal(evidencetools.SymbolUnreachabilityArgs{
		Module:   stage.Dependency.ModulePath,
		Subjects: []domain.SymbolRef{{Package: locus.Package, Symbol: locus.Symbol}},
	})
	if err != nil {
		return nil, "", "The exact checker request could not be encoded."
	}
	obs := tools.Call(ctx, evidencetools.SymbolUnreachabilityTool, args)
	if obs.Status == triage.ToolStatusError || obs.Status == triage.ToolStatusTimeout {
		return nil, "", "The deterministic checker failed or timed out."
	}
	store, ok := tools.(triage.ObservationStore)
	if !ok {
		return nil, "", "The checker did not expose its observation archive."
	}
	recorded := store.Observations()
	if len(recorded) != 1 || recorded[0].ID != obs.ID || recorded[0].RunID != runID || recorded[0].Attempt != 1 {
		return nil, "The checker observation is not uniquely bound to this run and attempt.", ""
	}
	if recorded[0].Completeness != evidencetools.CompletenessComplete || recorded[0].Status != triage.ToolStatusOK {
		return nil, "The checker did not produce a complete symbol-unreachability observation.", ""
	}
	if recorded[0].DataSHA256 == "" {
		return nil, "", "The checker payload digest was absent."
	}
	in, err := triage.BuildFormalNegativeInput(stage, *r.BoundMandatoryLocus, recorded[0])
	if err != nil {
		return nil, "", "No exact portable checker proof was admitted: " + err.Error()
	}
	return &in, "", ""
}
